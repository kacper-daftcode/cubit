//! Decoder: 128-bit instruction binary → structured DecodedInst.
//!
//! Matching algorithm: for each (key, mod_group) entry in the table,
//! check if `(code & ~variable_mask) == and_base`.
//!
//! For performance, we build a two-level index:
//! 1. Opcode bits `[11:0]` bucket lookup.
//! 2. O(1) secondary-mask sub-bucketing (`strict_common_mask` -> `strict_sub`)
//!    with precomputed candidate metadata, zero per-decode `table.get` calls,
//!    zero-allocation `can_decode`, and fail-closed `decode_to_instruction_fast`.

use crate::ir::{ControlCode, Guard, Instruction, Operand};
use crate::table::{Extraction, Field, IsaTable};
use anyhow::Result;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

/// Fast non-cryptographic hasher for internal `u128` secondary-mask sub-buckets
/// (avoids SipHash-1-3 overhead on every `decode` / `can_decode` lookup).
#[derive(Default, Clone, Copy)]
struct FastU128BuildHasher;

#[derive(Default)]
struct FastU128Hasher(u64);

impl BuildHasher for FastU128BuildHasher {
    type Hasher = FastU128Hasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastU128Hasher(0)
    }
}

impl Hasher for FastU128Hasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut z = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(5).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (b as u64);
        }
    }
    #[inline]
    fn write_u128(&mut self, i: u128) {
        let lo = i as u64;
        let hi = (i >> 64) as u64;
        self.0 = lo ^ hi.rotate_left(17).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

const SCHED_MASK: u128 = 0xFFFF_FFFF_u128 << 96;
const GUARD_MASK: u128 = 0xF000; // bits [15:12] = predicate guard
const STD_SLOTS: u128 = (0xFF_u128 << 16)
    | (0xFF_u128 << 24)
    | (0xFFFF_FFFF_u128 << 32)
    | (0xFF_u128 << 64);
const SIGN_BITS: u128 = (3u128 << 62) | (3u128 << 72) | (3u128 << 74);

#[inline]
fn debug_decode() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("CUBIT_DEBUG_DECODE").is_some())
}

/// A decoded operand field.
#[derive(Debug, Clone)]
pub struct DecodedField {
    /// Field name derived from extraction type and shift.
    pub name: String,
    /// Bit position.
    pub shift: u32,
    /// Number of bits.
    pub bits: u32,
    /// Raw extracted value.
    pub value: u64,
    /// Which operand token this field belongs to.
    pub token_idx: i32,
    /// Extraction type used.
    pub extraction: String,
}

/// A fully decoded instruction.
#[derive(Debug, Clone)]
pub struct DecodedInst {
    /// Instruction key (e.g., "IADD3_R_P_P_R_R_R").
    pub key: String,
    /// Modifier group (e.g., "X", "64,E", "").
    pub mod_group: String,
    /// Base opcode (e.g., "IADD3").
    pub opcode: String,
    /// Decoded fields with values.
    pub fields: Vec<DecodedField>,
    /// Control code (scheduling).
    pub ctrl: scheduling_decode::DecodedCtrl,
    /// Raw 128-bit code.
    pub raw_code: u128,
    /// Instruction address.
    pub addr: u32,
    /// Table ef_flags this instruction was decoded against (BUG-181: per-arch
    /// printer laws, e.g. ATOMS ARI glyph split sm120 vs sm103a-family).
    pub ef_flags: u32,
}

/// Result of [`DecodeIndex::decode_to_instruction_fast`].
///
/// Canonical instructions decode directly into [`Instruction`] without
/// string formatting or regex reparsing. Any non-canonical row, degenerate
/// encoding, or unhandled edge case fails closed into [`FastDecode::Fallback`].
#[derive(Debug, Clone)]
pub enum FastDecode {
    Direct(crate::Instruction),
    Fallback(DecodedInst),
}

/// Decoded scheduling/control information.
pub mod scheduling_decode {
    #[derive(Debug, Clone)]
    pub struct DecodedCtrl {
        pub stall: u8,
        pub yield_flag: bool,
        pub write_bar: u8,
        pub read_bar: u8,
        pub wait_mask: u8,
    }
}

/// Pre-built decode index for fast matching.
pub struct DecodeIndex {
    /// Deterministic sorted pool of all decode-visible candidates (sorted by `(key, mod_group)`).
    /// Because candidates are strictly ordered by `(key, mod_group)`, candidate index `u32`
    /// preserves the exact BUG-068 terminal total-order tiebreak with zero String clones.
    candidates: Vec<DecodeCandidate>,
    /// Direct 4096-entry lookup table indexed by opcode bits `[11:0]`.
    opcode_map: Box<[Option<OpcodeBucket>]>,
}

struct OpcodeBucket {
    /// All candidate indices in this 12-bit opcode bucket.
    all: Vec<u32>,
    /// Pre-filtered subset of `all` where `row_probe == true` (avoids O(|bucket|^2) `departs` scans).
    measured_indices: Vec<u32>,
    /// Common fixed bits across ALL candidates in this bucket: `AND_{c in bucket} c.strict_mask`.
    strict_common_mask: u128,
    /// O(1) secondary-mask sub-buckets for strict matches, keyed by `c.and_base & strict_common_mask`.
    strict_sub: HashMap<u128, Vec<u32>, FastU128BuildHasher>,
    /// True iff ANY candidate in this bucket belongs to an opcode family whose
    /// `select_best_candidate` divert does not enforce `cand_strict`
    /// (`F2I`, `BRA`, `LEA`/`ULEA`, `ULOP3`/`UPLOP3`).
    has_cross_prio_divert: bool,
}

#[derive(Clone, Copy)]
struct GhostSign {
    bit: u8,
    tok: i32,
    is_neg: bool,
    check_hadd2_f32: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FastOpType {
    R,
    UR,
    P,
    UP,
    II,
    FI,
    Ari,
    DAri,
    CAi,
    CAuri,
    SR,
    B,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FastBraKind {
    None,
    Measured, // BRA_II, BRA_P_II, BRA_UR_II, BRA_P_UR_II, BRA_UP_II, BRA_P_UP_II
    BraU,     // BRA.U_UP_II
}

struct FastPlan {
    base_op: String,
    opcode_full: String,
    modifiers: Vec<String>,
    op_types: Vec<FastOpType>,
    is_uni_guard: bool,
    has_guard_field: bool,
    is_fp_ins: bool,
    is_s2r: bool,
    bra_kind: FastBraKind,
    is_unsigned_imm_op: bool,
    is_signed_imm_op: bool,
    is_sel_64: bool,
    is_lop3_family: bool,
    is_lea_family: bool,
    is_ulop3_elide_head: bool,
    is_ulea_elide_tok2: bool,
    has_lds_sts_scale: bool,
    reuse_slot_toks: [Option<i32>; 3],
}

struct DecodeCandidate {
    key: String,
    mod_group: String,
    opcode: String,
    key_root_len: u16,
    and_base: u128,
    claim_forbid: Vec<crate::table::ClaimForbid>, // BUG-452 claim-guard
    fields: Vec<Field>,
    match_mask: u128,            // ~variable_mask & !field_mask (kept for exact popcount tiebreak)
    strict_mask: u128,           // match_mask & !GUARD_MASK & !SCHED_MASK
    strict_expected: u128,       // and_base & strict_mask
    relaxed_mask: u128,          // relaxed_match_mask & !GUARD_MASK & !SCHED_MASK
    relaxed_expected: u128,      // and_base & relaxed_mask
    broad_mask: u128,            // broad_relaxed_match_mask & !GUARD_MASK & !SCHED_MASK
    broad_expected: u128,        // and_base & broad_mask
    prio3_mask: u128,            // strict_mask & !SIGN_BITS
    prio3_expected: u128,        // and_base & prio3_mask
    near_measured_mask: u128,    // strict_mask & !STD_SLOTS
    bakes_sign_mask: u128,       // and_base & SIGN_BITS & match_mask
    unexplained_free_mask: u128, // variable_mask & !field_mask & !SCHED_MASK
    field_ab_probe_mask: u128,   // field_mask & !variable_mask & !SCHED_MASK
    row_probe: bool,
    allow_broad: bool,
    allow_prio3: bool,
    cross_prio_divert: bool,
    // Precomputed static sort-key components:
    is_negative: i64,
    opaque_penalty: i64,
    plain_addr_penalty: i64,
    undiscovered_penalty: i64,
    is_bra_ii: bool,
    adjusted_len: i64,
    neg_score: i64,
    neg_popcount: i64,
    neg_mg_len: i64,
    // Precomputed select_best_candidate flags:
    is_f2i_r_ur: bool,
    is_f2i_r_r: bool,
    is_bra: bool,
    bra_explicit_modes: u8, // bit0=U, bit1=DIV, bit2=CONV
    bra_grouped_modes: u8,  // bit0=U, bit1=DIV, bit2=CONV
    first_output_pred: Option<(u32, u64)>, // (shift, mask)
    has_undiscovered_q: bool,
    has_any_output_pred_field: bool,
    explains_trailing: bool,
    is_lea_or_ulea: bool,
    ends_p_or_up: bool,
    has_mid_p: bool,
    has_trailing_pred: bool,
    has_trailing_inv4: bool,
    is_ulop3: bool,
    ends_up: bool,
    covers_81_83: bool,
    is_ldc_cari_s16: bool,
    is_ldc_cai_s16: bool,
    // Precomputed post-match BUG-271 pairs: (h0nh1_shift, h0nh1_mask, hsel_shift, hsel_mask, tok)
    bug271_pairs: Vec<(u32, u64, u32, u64, i32)>,
    // Precomputed generic ALU ghost-sign descriptors
    ghost_signs: [Option<GhostSign>; 4],
    ghost_sign_len: u8,
    // Precomputed direct-to-Instruction fast-decode plan (None => fail-closed Fallback)
    fast_plan: Option<FastPlan>,
}

impl DecodeCandidate {
    #[inline]
    fn key_root(&self) -> &str {
        &self.key[..self.key_root_len as usize]
    }

    #[inline]
    fn is_strict(&self, code_clean: u128) -> bool {
        (code_clean & self.strict_mask) == self.strict_expected
    }

    #[inline]
    fn claim_forbid_rejects(&self, code: u128) -> bool {
        !self.claim_forbid.is_empty() && self.claim_forbid.iter().any(|cf| cf.rejects(code))
    }

    #[inline]
    fn check_bug271(&self, code: u128) -> Option<i32> {
        for &(h_shift, h_mask, s_shift, s_mask, tok) in &self.bug271_pairs {
            if (((code >> h_shift) as u64) & h_mask) != 0
                && (((code >> s_shift) as u64) & s_mask) != 0
            {
                return Some(tok);
            }
        }
        None
    }

    #[inline]
    fn sort_nums(&self, priority: u8, code_clean: u128) -> [i64; 12] {
        let bra_p_penalty: i64 = if self.is_bra_ii
            && (((code_clean >> 87) & 0x7) != 0x7 || ((code_clean >> 90) & 1) != 0)
        {
            5
        } else {
            0
        };
        let unexplained_var =
            ((code_clean ^ self.and_base) & self.unexplained_free_mask).count_ones() as i64;
        let field_ab_disagree =
            ((code_clean ^ self.and_base) & self.field_ab_probe_mask).count_ones() as i64;
        let neg_andbase_in_code = -(((self.and_base & code_clean).count_ones()) as i64);
        [
            priority as i64,
            self.is_negative,
            self.opaque_penalty,
            self.plain_addr_penalty,
            self.undiscovered_penalty + bra_p_penalty,
            unexplained_var,
            self.adjusted_len,
            self.neg_score,
            field_ab_disagree,
            neg_andbase_in_code,
            self.neg_popcount,
            self.neg_mg_len,
        ]
    }
}

impl DecodeIndex {
    /// Build a decode index from the ISA table.
    pub fn build(table: &IsaTable) -> Self {
        let target_sm = table.target_sm();

        // BUG-068: iterate the table in a *deterministic* order. `table.entries`
        // is a HashMap with a per-process random iteration order; sorted
        // (key, mod_group) iteration + the terminal tiebreak make decode a pure
        // function of (table, word).
        let mut ordered: Vec<(&String, &_, &String, &_)> = Vec::new();
        for (key, ike) in &table.entries {
            // BUG-090: encode_only rows (frozen-era text compatibility) are
            // invisible to the decoder.
            if ike.encode_only {
                continue;
            }
            for (mods, mg) in &ike.mod_groups {
                // BUG-092: mod-group-level encode_only retention rows are
                // likewise decode-invisible.
                if mg.encode_only {
                    continue;
                }
                ordered.push((key, ike, mods, mg));
            }
        }
        for (key, ike) in &table.supplemental_entries {
            if ike.encode_only {
                continue;
            }
            for (mods, mg) in &ike.mod_groups {
                if mg.encode_only {
                    continue;
                }
                // Canonical JSON table rows always take priority over supplemental rows.
                if table.entries.get(key).is_some_and(|e| e.mod_groups.contains_key(mods)) {
                    continue;
                }
                ordered.push((key, ike, mods, mg));
            }
        }
        ordered.sort_by(|a, b| (a.0, a.2).cmp(&(b.0, b.2)));

        let mut candidates: Vec<DecodeCandidate> = Vec::with_capacity(ordered.len());
        let mut raw_buckets: HashMap<u16, Vec<u32>> = HashMap::new();

        for (key, _ike, mods, mg) in ordered {
            let opcode_lo16 = (mg.and_base & 0x0FFF) as u16;
            let mut field_mask: u128 = 0;
            let mut imm_extra_mask: u128 = 0;
            for f in &mg.fields {
                let fm: u128 = if f.bits >= 128 {
                    u128::MAX
                } else {
                    ((1u128 << f.bits) - 1) << f.shift
                };
                field_mask |= fm;
                let is_imm = matches!(
                    f.extraction,
                    Extraction::Imm
                        | Extraction::ImmShr(_)
                        | Extraction::ImmDec
                        | Extraction::ImmDecU32
                        | Extraction::F32
                        | Extraction::F16
                        | Extraction::F16d
                        | Extraction::F64hi
                        | Extraction::F32Cast
                        | Extraction::SubR(_)
                        | Extraction::SubUR(_)
                        | Extraction::SubImm(_)
                        | Extraction::SubImmS24(_)
                        | Extraction::SubRShr(_, _)
                        | Extraction::SubURShr(_, _)
                        | Extraction::SubImmShr(_, _)
                        | Extraction::SubImmShrU(_, _)
                );
                if is_imm {
                    imm_extra_mask |= fm;
                }
            }
            let match_mask = !mg.variable_mask & !field_mask;
            let relaxed_match_mask = match_mask & !imm_extra_mask;
            let broad_relaxed_match_mask = relaxed_match_mask & !STD_SLOTS;

            // Derived sm_103a tables AND the corpus' scheduling words into
            // the high32 of and_base; strip and_base too so compares stay in [95:0].
            let and_base = mg.and_base & !SCHED_MASK;

            let strict_mask = match_mask & !GUARD_MASK & !SCHED_MASK;
            let strict_expected = and_base & strict_mask;
            let relaxed_mask = relaxed_match_mask & !GUARD_MASK & !SCHED_MASK;
            let relaxed_expected = and_base & relaxed_mask;
            let broad_mask = broad_relaxed_match_mask & !GUARD_MASK & !SCHED_MASK;
            let broad_expected = and_base & broad_mask;
            let prio3_mask = strict_mask & !SIGN_BITS;
            let prio3_expected = and_base & prio3_mask;
            let near_measured_mask = strict_mask & !STD_SLOTS;
            let bakes_sign_mask = and_base & SIGN_BITS & match_mask;
            let unexplained_free_mask = mg.variable_mask & !field_mask & !SCHED_MASK;
            let field_ab_probe_mask = field_mask & !mg.variable_mask & !SCHED_MASK;

            let base = key
                .split('_')
                .next()
                .unwrap_or("")
                .split('.')
                .next()
                .unwrap_or("");
            let opcode = extract_opcode_from_key(key);
            let op_types = parse_ins_key_op_types(key);

            let no_fields = mg.fields.is_empty();
            let row_probe = mg.row_probe;
            let is_mem_addr = (key.contains("_ARI")
                || key.contains("_AI")
                || key.contains("dARI")
                || key.contains("ARURI"))
                && !row_probe
                && !matches!(key.as_str(), "REDG_ARURI_R" | "REDG_ARURI64_R");
            let allow_broad = no_fields || is_mem_addr;

            let is_memlike = is_prio3_memlike_base(base);
            let is_225_armed = is_prio3_225_base(base);
            let native_hi = target_sm == 120 && base == "IMAD";
            let sign_law_base = (target_sm == 120 && matches!(base, "BMSK" | "I2FP" | "UIADD3"))
                || base == "DSETP"
                || (matches!(target_sm, 100 | 103) && base == "VIMNMX");
            let allow_prio3 =
                !(is_memlike || is_225_armed || native_hi || sign_law_base || row_probe);

            let cross_prio_divert = key.starts_with("F2I")
                || key.starts_with("BRA")
                || key.starts_with("LEA")
                || key.starts_with("ULEA")
                || key.starts_with("ULOP3")
                || key.starts_with("UPLOP3");

            let score = key_field_consistency_score_fields(&op_types, &mg.fields);
            let is_negative = (score < 0) as i64;
            let opaque_penalty = mg
                .fields
                .iter()
                .any(|f| matches!(f.extraction, Extraction::OpaqueModifier))
                as i64;
            let is_global_mem = key.starts_with("LDG")
                || key.starts_with("STG")
                || key.starts_with("LDGSTS")
                || key.starts_with("ATOMG")
                || key.starts_with("REDG");
            let plain_addr_penalty: i64 =
                if !is_global_mem || key.contains("dARI") || key.contains("dAI") {
                    0
                } else if key.contains("_ARI") || key.contains("_AI") {
                    1
                } else {
                    0
                };
            let bonus: i32 = if score >= 3 { 10 } else { 0 };
            let adjusted_len = (key.len() as i32 - bonus) as i64;
            let neg_popcount = -(match_mask.count_ones() as i64);
            let neg_mg_len = -(mods.len() as i64);

            let has_undiscovered =
                key.ends_with("_?") || key.contains("_?_") || key.contains("_II_?");
            let has_excess_trailing = key.contains("_II_II_UR")
                || key.contains("_II_UR")
                || key.contains("_UR_II")
                || key.contains("_II_II_?")
                || key.contains("_R_II_?")
                || key.contains("_P_II_II");
            let undiscovered_penalty: i64 = if has_undiscovered {
                50
            } else if has_excess_trailing {
                30
            } else {
                0
            };
            let is_bra_ii = key.starts_with("BRA_II");

            // select_best_candidate precomputed flags
            let is_f2i_r_ur = key.starts_with("F2I") && key.ends_with("_R_UR");
            let is_f2i_r_r = key.starts_with("F2I") && key.ends_with("_R_R");
            let is_bra = key.starts_with("BRA");
            let mut bra_explicit_modes: u8 = 0;
            let mut bra_grouped_modes: u8 = 0;
            if is_bra {
                for m in key.split('_').next().unwrap_or("").split('.').skip(1) {
                    match m {
                        "U" => bra_explicit_modes |= 1,
                        "DIV" => bra_explicit_modes |= 2,
                        "CONV" => bra_explicit_modes |= 4,
                        _ => {}
                    }
                }
                for m in mods.split(',').map(str::trim) {
                    match m {
                        "U" => bra_grouped_modes |= 1,
                        "DIV" => bra_grouped_modes |= 2,
                        "CONV" => bra_grouped_modes |= 4,
                        _ => {}
                    }
                }
            }

            let first_output_pred = mg.fields.iter().find_map(|f| {
                if f.token_idx >= 1
                    && f.token_idx <= 3
                    && f.shift >= 80
                    && f.shift <= 85
                    && matches!(
                        f.extraction,
                        Extraction::Pred | Extraction::UPred | Extraction::PredInv4
                    )
                {
                    let mask = if f.bits >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << f.bits) - 1
                    };
                    Some((f.shift, mask))
                } else {
                    None
                }
            });
            let has_undiscovered_q = key.ends_with("_?") || key.contains("_?_");
            let has_any_output_pred_field = (op_types.len() > 1
                && op_types[1..].iter().any(|t| t == "P" || t == "UP"))
                || mg.fields.iter().any(|f| {
                    f.token_idx >= 1
                        && matches!(
                            f.extraction,
                            Extraction::Pred | Extraction::UPred | Extraction::PredInv4
                        )
                });
            let last_tok = op_types.len() as i32;
            let explains_trailing = mg.fields.iter().any(|f| {
                f.token_idx >= last_tok
                    && matches!(
                        f.extraction,
                        Extraction::Pred | Extraction::UPred | Extraction::PredInv4
                    )
            });
            let is_lea_or_ulea = key.starts_with("LEA_") || key.starts_with("ULEA_");
            let ends_p_or_up = key.ends_with("_P") || key.ends_with("_UP");
            let has_mid_p = op_types.len() > 2
                && op_types[1..op_types.len() - 1]
                    .iter()
                    .any(|t| t == "P" || t == "UP");
            let has_trailing_pred = mg.fields.iter().any(|f| {
                f.shift >= 87
                    && matches!(
                        f.extraction,
                        Extraction::Pred | Extraction::UPred | Extraction::PredInv4
                    )
            });
            let has_trailing_inv4 = mg
                .fields
                .iter()
                .any(|f| f.shift >= 87 && matches!(f.extraction, Extraction::PredInv4));
            let is_ulop3 = key.starts_with("ULOP3") || key.starts_with("UPLOP3");
            let ends_up = key.ends_with("_UP");
            let covers_81_83 = mg
                .fields
                .iter()
                .any(|f| f.shift <= 81 && f.shift + f.bits >= 84);
            let is_ldc_cari_s16 = key == "LDC_R_cARI" && mods == "S16";
            let is_ldc_cai_s16 = key == "LDC_R_cAI" && mods == "S16";

            // Precompute BUG-271 pairs: (h0nh1_shift, h0nh1_mask, hsel_shift, hsel_mask, tok)
            let mut bug271_pairs: Vec<(u32, u64, u32, u64, i32)> = Vec::new();
            for hf in &mg.fields {
                let is_h0nh1 = matches!(hf.extraction, Extraction::H0NH1)
                    || matches!(&hf.extraction, Extraction::OpModFlag(s) if s == "H0_NH1");
                if is_h0nh1 {
                    let h_mask = if hf.bits >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << hf.bits) - 1
                    };
                    for sf in &mg.fields {
                        if matches!(sf.extraction, Extraction::HalfSel)
                            && sf.token_idx == hf.token_idx
                        {
                            let s_mask = if sf.bits >= 64 {
                                u64::MAX
                            } else {
                                (1u64 << sf.bits) - 1
                            };
                            bug271_pairs.push((hf.shift, h_mask, sf.shift, s_mask, hf.token_idx));
                        }
                    }
                }
            }

            // Precompute generic ALU ghost-sign synthesis descriptors
            let (ghost_signs, ghost_sign_len) =
                precompute_ghost_signs(key, mods, base, target_sm, and_base, &op_types, &mg.fields);

            // Precompute fail-closed direct-to-Instruction plan
            let fast_plan = FastPlan::try_build(key, mods, &opcode, &op_types, &mg.fields);

            let cand_idx = candidates.len() as u32;
            candidates.push(DecodeCandidate {
                key: key.clone(),
                mod_group: mods.clone(),
                opcode,
                key_root_len: key_root(key).len() as u16,
                and_base,
                claim_forbid: mg.claim_forbid.clone(),
                fields: mg.fields.clone(),
                match_mask,
                strict_mask,
                strict_expected,
                relaxed_mask,
                relaxed_expected,
                broad_mask,
                broad_expected,
                prio3_mask,
                prio3_expected,
                near_measured_mask,
                bakes_sign_mask,
                unexplained_free_mask,
                field_ab_probe_mask,
                row_probe,
                allow_broad,
                allow_prio3,
                cross_prio_divert,
                is_negative,
                opaque_penalty,
                plain_addr_penalty,
                undiscovered_penalty,
                is_bra_ii,
                adjusted_len,
                neg_score: -(score as i64),
                neg_popcount,
                neg_mg_len,
                is_f2i_r_ur,
                is_f2i_r_r,
                is_bra,
                bra_explicit_modes,
                bra_grouped_modes,
                first_output_pred,
                has_undiscovered_q,
                has_any_output_pred_field,
                explains_trailing,
                is_lea_or_ulea,
                ends_p_or_up,
                has_mid_p,
                has_trailing_pred,
                has_trailing_inv4,
                is_ulop3,
                ends_up,
                covers_81_83,
                is_ldc_cari_s16,
                is_ldc_cai_s16,
                bug271_pairs,
                ghost_signs,
                ghost_sign_len,
                fast_plan,
            });

            // Register under every opcode-key variant reachable by toggling field-owned bits < 12.
            let fm12 = field_mask & 0x0FFF;
            let varbits: Vec<u32> = (0..12).filter(|b| (fm12 >> b) & 1 == 1).collect();
            if !varbits.is_empty() && varbits.len() <= 8 {
                let base12 = opcode_lo16 & !(fm12 as u16);
                for comb in 0u32..(1u32 << varbits.len()) {
                    let mut k = base12;
                    for (i, b) in varbits.iter().enumerate() {
                        if (comb >> i) & 1 == 1 {
                            k |= 1 << b;
                        }
                    }
                    raw_buckets.entry(k).or_default().push(cand_idx);
                }
            } else {
                raw_buckets.entry(opcode_lo16).or_default().push(cand_idx);
            }
        }

        // Build per-bucket secondary-mask sub-buckets and precomputed measured lists.
        let mut opcode_vec: Vec<Option<OpcodeBucket>> = (0..4096).map(|_| None).collect();
        for (op12, all) in raw_buckets {
            let mut measured_indices = Vec::new();
            let mut strict_common_mask: u128 = !SCHED_MASK & !GUARD_MASK;
            let mut has_cross_prio_divert = false;

            for &idx in &all {
                let c = &candidates[idx as usize];
                if c.row_probe {
                    measured_indices.push(idx);
                }
                strict_common_mask &= c.strict_mask;
                if c.cross_prio_divert {
                    has_cross_prio_divert = true;
                }
            }

            let mut strict_sub: HashMap<u128, Vec<u32>, FastU128BuildHasher> =
                HashMap::with_hasher(FastU128BuildHasher);
            for &idx in &all {
                let c = &candidates[idx as usize];
                strict_sub
                    .entry(c.and_base & strict_common_mask)
                    .or_default()
                    .push(idx);
            }

            opcode_vec[(op12 & 0x0FFF) as usize] = Some(OpcodeBucket {
                all,
                measured_indices,
                strict_common_mask,
                strict_sub,
                has_cross_prio_divert,
            });
        }

        DecodeIndex {
            candidates,
            opcode_map: opcode_vec.into_boxed_slice(),
        }
    }

    /// Core candidate matcher shared by `decode`, `can_decode`, and `decode_to_instruction_fast`.
    /// Zero heap allocations on the common strict-match fast path (`<= 16` matches).
    fn match_candidate(&self, code: u128) -> Option<&DecodeCandidate> {
        let code_clean = code & !SCHED_MASK;
        let opcode_lo16 = (code_clean & 0x0FFF) as usize;
        let bucket = self.opcode_map[opcode_lo16].as_ref()?;
        let dbg = debug_decode();

        // O(1) secondary-mask strict sub-bucket fast path:
        // When `!bucket.has_cross_prio_divert`, no prio 1/2/3 candidate can ever beat
        // a strict (prio 0) match in sort or in select_best_candidate.
        if !bucket.has_cross_prio_divert && !dbg {
            if let Some(sub) = bucket
                .strict_sub
                .get(&(code_clean & bucket.strict_common_mask))
            {
                let mut stack_buf = [0u32; 16];
                let mut count: usize = 0;
                let mut overflow: Option<Vec<u32>> = None;

                for &idx in sub {
                    let c = &self.candidates[idx as usize];
                    if c.is_strict(code_clean) && !c.claim_forbid_rejects(code) {
                        if let Some(ref mut v) = overflow {
                            v.push(idx);
                        } else if count < stack_buf.len() {
                            stack_buf[count] = idx;
                            count += 1;
                        } else {
                            let mut v = Vec::with_capacity(32);
                            v.extend_from_slice(&stack_buf);
                            v.push(idx);
                            overflow = Some(v);
                        }
                    }
                }

                if let Some(mut v) = overflow {
                    v.sort_by_key(|&idx| {
                        (self.candidates[idx as usize].sort_nums(0, code_clean), idx)
                    });
                    return self.select_best_candidate_indices(&v, code_clean);
                } else if count == 1 {
                    // Single strict match: skip sort_by_key and select_best_candidate completely!
                    return Some(&self.candidates[stack_buf[0] as usize]);
                } else if count > 1 {
                    let slice = &mut stack_buf[..count];
                    slice.sort_by_key(|&idx| {
                        (self.candidates[idx as usize].sort_nums(0, code_clean), idx)
                    });
                    return self.select_best_candidate_indices(slice, code_clean);
                }
            }
        }

        // Fallback path: prio 0/1/2/3 over bucket.all (or cross-prio-divert / debug buckets).
        // Compute near_measured and the union of departure bitmasks ONCE before the candidate loop,
        // fixing the O(|bucket|^2) `departs` inner loop.
        let mut near_measured = false;
        let mut near_measured_diff_or: u128 = 0;
        for &mi in &bucket.measured_indices {
            let m = &self.candidates[mi as usize];
            if ((code_clean ^ m.and_base) & m.near_measured_mask).count_ones() <= 1 {
                near_measured = true;
                near_measured_diff_or |= (code_clean ^ m.and_base) & m.strict_mask;
            }
        }

        let mut stack_buf = [(0u32, 0u8); 16];
        let mut count: usize = 0;
        let mut overflow: Option<Vec<(u32, u8)>> = None;

        for &idx in &bucket.all {
            let c = &self.candidates[idx as usize];
            if c.claim_forbid_rejects(code) {
                continue;
            }
            let prio = if (code_clean & c.strict_mask) == c.strict_expected {
                Some(0u8)
            } else if (code_clean & c.relaxed_mask) == c.relaxed_expected {
                Some(1u8)
            } else if c.allow_broad
                && (c.row_probe || !near_measured)
                && (code_clean & c.broad_mask) == c.broad_expected
            {
                Some(2u8)
            } else {
                if near_measured && !c.row_probe {
                    let departs =
                        ((code_clean ^ c.and_base) & c.match_mask & near_measured_diff_or) != 0;
                    let bakes_missing = (c.bakes_sign_mask & !code_clean) != 0;
                    if departs || bakes_missing {
                        continue;
                    }
                }
                if c.allow_prio3 && (code_clean & c.prio3_mask) == c.prio3_expected {
                    Some(3u8)
                } else {
                    None
                }
            };

            if let Some(p) = prio {
                if let Some(ref mut v) = overflow {
                    v.push((idx, p));
                } else if count < stack_buf.len() {
                    stack_buf[count] = (idx, p);
                    count += 1;
                } else {
                    let mut v = Vec::with_capacity(32);
                    v.extend_from_slice(&stack_buf);
                    v.push((idx, p));
                    overflow = Some(v);
                }
            }
        }

        if let Some(mut v) = overflow {
            v.sort_by_key(|&(idx, prio)| {
                let c = &self.candidates[idx as usize];
                let nums = c.sort_nums(prio, code_clean);
                if dbg {
                    eprintln!(
                        "CAND {:?} prio={:?} tup={:?}",
                        (c.key.as_str(), c.mod_group.as_str()),
                        prio,
                        (nums, c.key.as_str(), c.mod_group.as_str())
                    );
                }
                (nums, idx)
            });
            let indices: Vec<u32> = v.into_iter().map(|(idx, _)| idx).collect();
            self.select_best_candidate_indices(&indices, code_clean)
        } else if count == 0 {
            None
        } else if count == 1 && !dbg {
            Some(&self.candidates[stack_buf[0].0 as usize])
        } else {
            let slice = &mut stack_buf[..count];
            slice.sort_by_key(|&(idx, prio)| {
                let c = &self.candidates[idx as usize];
                let nums = c.sort_nums(prio, code_clean);
                if dbg {
                    eprintln!(
                        "CAND {:?} prio={:?} tup={:?}",
                        (c.key.as_str(), c.mod_group.as_str()),
                        prio,
                        (nums, c.key.as_str(), c.mod_group.as_str())
                    );
                }
                (nums, idx)
            });
            let mut idx_buf = [0u32; 16];
            for i in 0..count {
                idx_buf[i] = slice[i].0;
            }
            self.select_best_candidate_indices(&idx_buf[..count], code_clean)
        }
    }

    /// Select the best matching candidate from a sorted slice of candidate indices.
    fn select_best_candidate_indices(
        &self,
        matches: &[u32],
        code_clean: u128,
    ) -> Option<&DecodeCandidate> {
        let first_idx = *matches.first()?;
        let first = &self.candidates[first_idx as usize];
        if matches.len() == 1 {
            return Some(first);
        }

        // BUG-363: F2I R_UR vs F2I R_R shared window preference.
        if matches.iter().any(|&i| self.candidates[i as usize].is_f2i_r_ur) {
            if let Some(&rr_idx) = matches
                .iter()
                .find(|&&i| self.candidates[i as usize].is_f2i_r_r)
            {
                return Some(&self.candidates[rr_idx as usize]);
            }
        }

        // BRA mode is encoded in bits[33:32]: 0=plain, 1=U, 2=DIV, 3=CONV.
        if matches.iter().any(|&i| self.candidates[i as usize].is_bra) {
            let mode_bit: u8 = match (code_clean >> 32) & 0x3 {
                1 => 1, // U
                2 => 2, // DIV
                3 => 4, // CONV
                _ => 0,
            };
            if mode_bit != 0 {
                if let Some(&i) = matches
                    .iter()
                    .find(|&&i| (self.candidates[i as usize].bra_explicit_modes & mode_bit) != 0)
                {
                    return Some(&self.candidates[i as usize]);
                }
                if let Some(&i) = matches
                    .iter()
                    .find(|&&i| (self.candidates[i as usize].bra_grouped_modes & mode_bit) != 0)
                {
                    return Some(&self.candidates[i as usize]);
                }
            } else if let Some(&i) = matches.iter().find(|&&i| {
                let c = &self.candidates[i as usize];
                (c.bra_explicit_modes | c.bra_grouped_modes) == 0
            }) {
                return Some(&self.candidates[i as usize]);
            }
        }

        // Output predicate == PT fallback (shift 80-85, tok 1-3).
        if let Some((shift, mask)) = first.first_output_pred {
            let pred_val = ((code_clean >> shift) as u64) & mask;
            if pred_val == mask {
                for &alt_idx in matches {
                    let alt = &self.candidates[alt_idx as usize];
                    if !alt.is_strict(code_clean) {
                        continue;
                    }
                    if alt.key_root() != first.key_root() {
                        continue; // BUG-007
                    }
                    if alt.has_undiscovered_q {
                        continue; // BUG-012
                    }
                    if !alt.has_any_output_pred_field {
                        return Some(alt);
                    }
                }
            }
        }

        // Trailing pred disambiguation (bits [90:87]).
        let trailing_pred_bits = (code_clean >> 87) & 0xF;
        if trailing_pred_bits != 0x7 && trailing_pred_bits != 0xF && !first.explains_trailing {
            if first.is_lea_or_ulea {
                let output_is_pt = ((code_clean >> 81) & 0x7) == 7;
                for &cand_idx in matches {
                    let candidate = &self.candidates[cand_idx as usize];
                    if !candidate.ends_p_or_up {
                        continue;
                    }
                    if output_is_pt && candidate.has_mid_p {
                        continue;
                    }
                    if candidate.has_trailing_pred {
                        return Some(candidate);
                    }
                }
            }
            // General fallback: any candidate with pred field at shift >= 87.
            for &cand_idx in matches {
                let candidate = &self.candidates[cand_idx as usize];
                if !candidate.is_strict(code_clean) {
                    continue;
                }
                if candidate.key_root() != first.key_root() {
                    continue; // BUG-007
                }
                if candidate.mod_group != first.mod_group {
                    continue; // BUG-012
                }
                if candidate.has_undiscovered_q {
                    continue;
                }
                if candidate.has_trailing_pred {
                    if candidate.has_trailing_inv4 && trailing_pred_bits == 0 {
                        continue;
                    }
                    return Some(candidate);
                }
            }
        }

        // ULOP3/UPLOP3: prefer _UP over _P.
        if first.is_ulop3 {
            for &cand_idx in matches {
                let candidate = &self.candidates[cand_idx as usize];
                if candidate.ends_up {
                    return Some(candidate);
                }
            }
        }

        // Output pred disambiguation: bits[83:81] != 7.
        let output_pred_bits = (code_clean >> 81) & 0x7;
        if output_pred_bits != 7 && !first.covers_81_83 {
            for &cand_idx in matches {
                let candidate = &self.candidates[cand_idx as usize];
                if !candidate.is_strict(code_clean) {
                    continue;
                }
                if candidate.key_root() != first.key_root() {
                    continue; // BUG-007
                }
                if candidate.first_output_pred.is_some() {
                    return Some(candidate);
                }
            }
        }

        // P-in-middle disambiguation when output_pred_bits == 7 (PT).
        if output_pred_bits == 7 && first.has_mid_p {
            for &alt_idx in matches {
                let alt = &self.candidates[alt_idx as usize];
                if !alt.is_strict(code_clean) {
                    continue;
                }
                if alt.key_root() != first.key_root() {
                    continue; // BUG-007
                }
                if !alt.has_mid_p {
                    return Some(alt);
                }
            }
        }

        // BUG-409: LDC_R_cARI::S16 vs LDC_R_cAI::S16 claim priority.
        if first.is_ldc_cari_s16 {
            for &cand_idx in matches {
                let candidate = &self.candidates[cand_idx as usize];
                if candidate.is_ldc_cai_s16 && candidate.is_strict(code_clean) {
                    return Some(candidate);
                }
            }
        }

        Some(first)
    }

    /// Build a full [`DecodedInst`] from an already-matched candidate.
    fn materialize_decoded(
        matched: &DecodeCandidate,
        code: u128,
        addr: u32,
        ef_flags: u32,
    ) -> Result<DecodedInst> {
        // BUG-271: fail closed on vendor-INVALID b86/hsel window combo.
        if let Some(tok) = matched.check_bug271(code) {
            return Err(anyhow::anyhow!(
                "vendor-INVALID b86/hsel window combo at tok{} (code 0x{:032x})",
                tok,
                code
            ));
        }

        let code_clean = code & !SCHED_MASK;

        // Extract fields from the FULL word (bits [127:96] hold reuse/pred fields).
        let mut fields = Vec::with_capacity(matched.fields.len() + matched.ghost_sign_len as usize);
        for f in &matched.fields {
            let mask = if f.bits >= 64 {
                u64::MAX
            } else {
                (1u64 << f.bits) - 1
            };
            let value = ((code >> f.shift) as u64) & mask;
            let name = field_name(f);
            let extraction = extraction_name(&f.extraction);
            fields.push(DecodedField {
                name,
                shift: f.shift,
                bits: f.bits,
                value,
                token_idx: f.token_idx,
                extraction,
            });
        }

        // Generic ALU register abs/neg bits (precomputed eligible slots).
        for i in 0..matched.ghost_sign_len as usize {
            if let Some(gs) = matched.ghost_signs[i] {
                if ((code_clean >> gs.bit) & 1) == 1
                    && (!gs.check_hadd2_f32
                        || !crate::table::hadd2_f32_abs_inert(&matched.key, code_clean))
                {
                    let ext = if gs.is_neg { "neg" } else { "abs" };
                    fields.push(DecodedField {
                        name: ext.to_string(),
                        shift: gs.bit as u32,
                        bits: 1,
                        value: 1,
                        token_idx: gs.tok,
                        extraction: ext.to_string(),
                    });
                }
            }
        }

        let ctrl = decode_ctrl(code);
        Ok(DecodedInst {
            key: matched.key.clone(),
            mod_group: matched.mod_group.clone(),
            opcode: matched.opcode.clone(),
            fields,
            ctrl,
            raw_code: code,
            addr,
            ef_flags,
        })
    }

    /// Zero-allocation decodeability oracle for encoder BUG-303 verification.
    ///
    /// Returns `true` iff [`Self::decode`] would return `Ok(..)` for `(code, table)`,
    /// applying the exact same candidate matching, disambiguation, `claim_forbid`,
    /// and BUG-271 `b86/hsel` checks with zero `DecodedInst`/`String` allocations.
    pub fn can_decode(&self, code: u128, _table: &IsaTable) -> bool {
        match self.match_candidate(code) {
            Some(c) => c.check_bug271(code).is_none(),
            None => false,
        }
    }

    /// Decode a 128-bit instruction.
    pub fn decode(&self, code: u128, addr: u32, table: &IsaTable) -> Result<DecodedInst> {
        let code_clean = code & !SCHED_MASK;
        let opcode_lo16 = (code_clean & 0x0FFF) as u16;
        if self.opcode_map[opcode_lo16 as usize].is_none() {
            return Err(anyhow::anyhow!(
                "no instruction matches opcode 0x{:04x}",
                opcode_lo16
            ));
        }
        let matched = self.match_candidate(code).ok_or_else(|| {
            anyhow::anyhow!(
                "no instruction matches code 0x{:032x} at opcode 0x{:04x}",
                code_clean,
                opcode_lo16
            )
        })?;
        Self::materialize_decoded(matched, code, addr, table.ef_flags)
    }

    /// Fail-closed fast decode directly to [`Instruction`] without formatting to SASS text
    /// or invoking the regex parser.
    ///
    /// Returns:
    /// - `Ok(FastDecode::Direct(inst))` on canonical instructions where every field
    ///   (`guard`, `opcode`, `opcode_full`, `modifiers`, `operands`, `key`, `ctrl`, `addr`)
    ///   is guaranteed to match `parse_sass(&printer::to_sass(&decoded), addr)`.
    /// - `Ok(FastDecode::Fallback(decoded))` on any non-canonical opcode, `'?'`/`"???"` row,
    ///   `OpaqueModifier`/`LblPat`/`MnemMod`, degenerate `base_reg == 255` on `dARI`, NaN
    ///   immediate, or unhandled operand class.
    /// - `Err(..)` when the word itself fails to decode.
    pub fn decode_to_instruction_fast(
        &self,
        code: u128,
        addr: u32,
        table: &IsaTable,
    ) -> Result<FastDecode> {
        let code_clean = code & !SCHED_MASK;
        let opcode_lo16 = (code_clean & 0x0FFF) as u16;
        if self.opcode_map[opcode_lo16 as usize].is_none() {
            return Err(anyhow::anyhow!(
                "no instruction matches opcode 0x{:04x}",
                opcode_lo16
            ));
        }
        let matched = self.match_candidate(code).ok_or_else(|| {
            anyhow::anyhow!(
                "no instruction matches code 0x{:032x} at opcode 0x{:04x}",
                code_clean,
                opcode_lo16
            )
        })?;
        if let Some(tok) = matched.check_bug271(code) {
            return Err(anyhow::anyhow!(
                "vendor-INVALID b86/hsel window combo at tok{} (code 0x{:032x})",
                tok,
                code
            ));
        }

        if let Some(plan) = &matched.fast_plan {
            if let Some(inst) = build_fast_instruction(matched, plan, code, addr) {
                return Ok(FastDecode::Direct(inst));
            }
        }

        Ok(FastDecode::Fallback(Self::materialize_decoded(
            matched,
            code,
            addr,
            table.ef_flags,
        )?))
    }
}

#[inline]
fn decode_ctrl(code: u128) -> scheduling_decode::DecodedCtrl {
    let ctrl_bits = ((code >> (64 + 41)) & 0x1FFFF) as u32;
    scheduling_decode::DecodedCtrl {
        stall: (ctrl_bits & 0xF) as u8,
        yield_flag: (ctrl_bits >> 4) & 1 != 0,
        write_bar: ((ctrl_bits >> 5) & 0x7) as u8,
        read_bar: ((ctrl_bits >> 8) & 0x7) as u8,
        wait_mask: ((ctrl_bits >> 11) & 0x3F) as u8,
    }
}

impl FastPlan {
    fn try_build(
        key: &str,
        mod_group: &str,
        opcode: &str,
        op_types_str: &[String],
        fields: &[Field],
    ) -> Option<Self> {
        if key.contains('?') || mod_group.contains("???") {
            return None;
        }
        // Fail-closed on any exotic/opaque/label-pattern/mnemonic-mod/f64hi extraction.
        for f in fields {
            match &f.extraction {
                Extraction::OpaqueModifier
                | Extraction::LblPat(_)
                | Extraction::MnemMod(_, _)
                | Extraction::F64hi
                | Extraction::ImmDec
                | Extraction::ImmDecU32
                | Extraction::SubURm1(_)
                | Extraction::UrExpl
                | Extraction::UrExplInv
                | Extraction::YieldInv
                | Extraction::None => return None,
                _ => {}
            }
        }

        let opcode_full = crate::printer::format_opcode(opcode, mod_group, key);
        if opcode_full.contains('?') {
            return None;
        }
        let base_op = opcode_full.split('.').next().unwrap_or("");
        let is_canonical = matches!(
            base_op,
            "IADD3"
                | "UIADD3"
                | "FFMA"
                | "FMUL"
                | "FADD"
                | "F2FP"
                | "PRMT"
                | "MOV"
                | "UMOV"
                | "SHF"
                | "USHF"
                | "LEA"
                | "ULEA"
                | "LOP3"
                | "ULOP3"
                | "ISETP"
                | "UISETP"
                | "FSETP"
                | "UFSETP"
                | "SEL"
                | "USEL"
                | "MUFU"
                | "S2R"
                | "S2UR"
                | "R2UR"
                | "SHFL"
                | "LDG"
                | "STG"
                | "LDS"
                | "STS"
                | "LDC"
                | "LDCU"
                | "BRA"
                | "BAR"
                | "NOP"
        );
        if !is_canonical {
            return None;
        }

        // Fail-closed on F2FP era special rewrites (pt-dest elide / 4-op UNPACK_B collapse).
        if base_op == "F2FP"
            && (crate::table::f2fp_p_dest_pt_elide_key(key)
                || (opcode == "F2FP"
                    && key.ends_with("_R_R_R_R")
                    && mod_group.split(',').any(|m| m.trim() == "UNPACK_B")))
        {
            return None;
        }

        // BRA: only canonical measured forms and BRA.U_UP_II.
        let bra_kind = if base_op == "BRA" {
            if opcode == "BRA"
                && matches!(
                    key,
                    "BRA_II"
                        | "BRA_P_II"
                        | "BRA_UR_II"
                        | "BRA_P_UR_II"
                        | "BRA_UP_II"
                        | "BRA_P_UP_II"
                )
            {
                FastBraKind::Measured
            } else if opcode == "BRA.U" && key == "BRA.U_UP_II" {
                FastBraKind::BraU
            } else {
                return None;
            }
        } else {
            FastBraKind::None
        };

        // Fail-closed if a `.X` carry row has extra pred fields beyond key arity.
        let is_carry_x = mod_group.split(',').any(|m| m.trim() == "X");
        let max_tok = op_types_str.len() as i32;
        if is_carry_x && fields.iter().any(|f| f.token_idx > max_tok) {
            return None;
        }

        let is_s2r = matches!(opcode, "S2R" | "S2UR");
        let is_float_ctx = matches!(
            base_op,
            "FFMA" | "FMUL" | "FADD" | "FSETP" | "UFSETP" | "MUFU"
        );

        let mut op_types = Vec::with_capacity(op_types_str.len());
        for (i, t) in op_types_str.iter().enumerate() {
            let ft = match t.as_str() {
                "R" => FastOpType::R,
                "UR" => FastOpType::UR,
                "P" => FastOpType::P,
                "UP" => FastOpType::UP,
                "II" => FastOpType::II,
                "FI" => FastOpType::FI,
                "ARI" => FastOpType::Ari,
                "dARI" => FastOpType::DAri,
                "cAI" => FastOpType::CAi,
                "cAURI" => FastOpType::CAuri,
                "SR" => FastOpType::SR,
                "B" => FastOpType::B,
                // S2R_R_L / S2UR_UR_L carry the system register as an "L" slot in the table.
                "L" if is_s2r && i >= 1 => FastOpType::SR,
                _ => return None,
            };
            op_types.push(ft);
        }

        // Per-token field shape verification (fail-closed on mismatched harvest shapes).
        if bra_kind == FastBraKind::None {
            for (i, &ft) in op_types.iter().enumerate() {
                let tok = (i + 1) as i32;
                let mut any_field = false;
                for f in fields.iter().filter(|f| f.token_idx == tok) {
                    any_field = true;
                    match ft {
                        FastOpType::R | FastOpType::UR => {
                            if matches!(f.extraction, Extraction::Imm) {
                                return None;
                            }
                        }
                        FastOpType::II => {
                            if matches!(
                                f.extraction,
                                Extraction::Reg
                                    | Extraction::RegFf
                                    | Extraction::RegShr(_)
                                    | Extraction::UReg
                                    | Extraction::URegFf
                                    | Extraction::URegShr(_)
                            ) {
                                return None;
                            }
                            if matches!(
                                f.extraction,
                                Extraction::F32
                                    | Extraction::F32Cast
                                    | Extraction::F16
                                    | Extraction::F16d
                                    | Extraction::BF16
                            ) && !is_float_ctx
                            {
                                return None;
                            }
                        }
                        FastOpType::FI => {
                            if !is_float_ctx {
                                return None;
                            }
                        }
                        _ => {}
                    }
                }
                if ft == FastOpType::FI && !is_float_ctx {
                    return None;
                }
                // MUFU / SHF / USHF empty-field II slots use special raw fallbacks -> Fallback.
                if ft == FastOpType::II
                    && !any_field
                    && matches!(base_op, "MUFU" | "SHF" | "USHF")
                {
                    return None;
                }
            }
        }

        let modifiers: Vec<String> = opcode_full
            .split('.')
            .skip(1)
            .flat_map(|s| s.split(','))
            .filter(|s| !s.is_empty())
            .map(|s| format!(".{s}"))
            .collect();

        let has_guard_field = fields.iter().any(|f| {
            f.token_idx == 0 && matches!(f.extraction, Extraction::Guard | Extraction::GuardNeg)
        });

        let is_unsigned_imm_op = matches!(
            base_op,
            "MOV" | "UMOV" | "SHF" | "USHF" | "SEL" | "USEL" | "LEA" | "ULEA" | "LOP3" | "ULOP3"
        );
        let has_mod_64 = mod_group.split(',').any(|m| m == "64");
        let is_signed_imm_op = matches!(base_op, "ISETP" | "UISETP" | "IADD3" | "UIADD3")
            || (base_op == "USEL" && (has_mod_64 || key.starts_with("USEL.64")));
        let is_sel_64 = base_op == "SEL" && (has_mod_64 || key.starts_with("SEL.64"));

        let is_lop3_family = key.starts_with("LOP3") || key.starts_with("ULOP3");
        let is_lea_family = matches!(key.split('_').next().unwrap_or(""), "LEA" | "ULEA");
        let is_ulop3_elide_head =
            opcode == "ULOP3" && op_types.first() == Some(&FastOpType::UP);
        let is_ulea_elide_tok2 =
            opcode == "ULEA" && op_types.get(1) == Some(&FastOpType::UP);
        let has_lds_sts_scale = (key.starts_with("LDS") || key.starts_with("STS"))
            && fields
                .iter()
                .any(|f| matches!(f.extraction, Extraction::AddrScale));

        let find_reuse_slot = |slot_shift: u32| -> Option<i32> {
            fields
                .iter()
                .find(|f| {
                    f.shift == slot_shift
                        && f.bits == 8
                        && matches!(f.extraction, Extraction::Reg | Extraction::RegFf)
                })
                .map(|f| f.token_idx)
        };
        let reuse_slot_toks = [
            find_reuse_slot(24),
            find_reuse_slot(32),
            find_reuse_slot(64),
        ];

        Some(FastPlan {
            base_op: base_op.to_string(),
            opcode_full,
            modifiers,
            op_types,
            is_uni_guard: crate::printer::guard_is_uniform_family(key),
            has_guard_field,
            is_fp_ins: crate::printer::is_fp_ins(key),
            is_s2r,
            bra_kind,
            is_unsigned_imm_op,
            is_signed_imm_op,
            is_sel_64,
            is_lop3_family,
            is_lea_family,
            is_ulop3_elide_head,
            is_ulea_elide_tok2,
            has_lds_sts_scale,
            reuse_slot_toks,
        })
    }
}

#[inline]
fn extract_field_val(code: u128, f: &Field) -> u64 {
    let mask = if f.bits >= 64 {
        u64::MAX
    } else {
        (1u64 << f.bits) - 1
    };
    ((code >> f.shift) as u64) & mask
}

/// Convert a float immediate value `(f32_bits, neg)` into the exact `Operand::FloatImm`
/// that `parse_sass(&format_float(f, neg), _)` produces. Returns `None` on NaN or
/// ambiguous sign-composition so the caller fails closed to `Fallback`.
fn fast_f32_to_operand(bits: u32, neg: bool) -> Option<Operand> {
    let f = f32::from_bits(bits);
    if f.is_nan() {
        // nvdisasm prints "+QNAN "/"SNAN " which parser turns into Operand::Label -> Fallback.
        return None;
    }
    if f.is_infinite() {
        let sneg = neg != f.is_sign_negative();
        return Some(Operand::FloatImm(if sneg {
            f64::NEG_INFINITY.to_bits()
        } else {
            f64::INFINITY.to_bits()
        }));
    }
    if f == 0.0 {
        let neg0 = neg || f.is_sign_negative();
        return Some(Operand::FloatImm(if neg0 {
            (-0.0f64).to_bits()
        } else {
            0.0f64.to_bits()
        }));
    }
    if neg && f.is_sign_negative() {
        // Avoid double-minus corner case on integral print -> Fallback.
        return None;
    }
    let val = if neg { -f } else { f };
    Some(Operand::FloatImm((val as f64).to_bits()))
}

fn build_fast_instruction(
    matched: &DecodeCandidate,
    plan: &FastPlan,
    code: u128,
    addr: u32,
) -> Option<Instruction> {
    let code_clean = code & !SCHED_MASK;

    // 1. Guard
    let guard = if plan.has_guard_field {
        let mut guard_val: Option<u64> = None;
        let mut extra_neg = false;
        for f in &matched.fields {
            if f.token_idx != 0 {
                continue;
            }
            match f.extraction {
                Extraction::Guard => guard_val = Some(extract_field_val(code, f)),
                Extraction::GuardNeg => extra_neg = extract_field_val(code, f) != 0,
                _ => {}
            }
        }
        let v = guard_val.unwrap_or(7);
        let pred = (v & 0x7) as u8;
        let negated = ((v >> 3) & 1) != 0 || extra_neg;
        if pred == 7 && !negated {
            None
        } else {
            Some(Guard {
                pred,
                negated,
                uniform: plan.is_uni_guard,
            })
        }
    } else {
        let raw_guard = ((code >> 12) & 0xF) as u8;
        let pred = raw_guard & 0x7;
        let negated = ((raw_guard >> 3) & 1) != 0;
        if pred == 7 && !negated {
            None
        } else {
            Some(Guard {
                pred,
                negated,
                uniform: plan.is_uni_guard,
            })
        }
    };

    // 2. Operands
    let mut operands: Vec<Operand> = Vec::with_capacity(plan.op_types.len());

    if plan.bra_kind != FastBraKind::None {
        let low = (code >> 16) & 0xff;
        let high = (code >> 34) & 0xffff_ffff_ffff;
        let rel = crate::printer::sign_extend_pub((low | (high << 8)) as u64, 56) << 2;
        let target = (addr as i64).checked_add(16)?.checked_add(rel)?;
        if target == i64::MIN {
            return None;
        }
        match plan.bra_kind {
            FastBraKind::Measured => {
                if matched.key.starts_with("BRA_P_") {
                    let p = ((code >> 87) & 0x7) as u8;
                    let n = ((code >> 90) & 1) != 0;
                    if !(p == 7 && !n) {
                        operands.push(Operand::Pred { num: p, neg: n });
                    }
                }
                if matched.key.contains("_UP_") {
                    let up = ((code >> 24) & 0x7) as u8;
                    let n = ((code >> 27) & 1) != 0;
                    operands.push(Operand::UPred { num: up, neg: n });
                } else if matched.key.contains("_UR_") {
                    let ur = ((code >> 24) & 0xff) as u8;
                    let inv = ((code >> 82) & 1) != 0;
                    operands.push(Operand::UReg {
                        num: if ur == 255 { 63 } else { ur },
                        neg: false,
                        abs: false,
                        inv,
                        reuse: false,
                        is_zero: ur == 255,
                    });
                }
                operands.push(Operand::Imm32(target));
            }
            FastBraKind::BraU => {
                let up = ((code >> 24) & 0x7) as u8;
                let n = ((code >> 27) & 1) != 0;
                operands.push(Operand::UPred { num: up, neg: n });
                operands.push(Operand::Imm32(target));
            }
            FastBraKind::None => unreachable!(),
        }
    } else {
        let num_ops = plan.op_types.len();
        let reuse_visible = crate::printer::reuse_print_visible(code);

        // Pre-scan active generic ALU ghost signs (at most 4 entries).
        let mut active_ghosts = [(0i32, false); 4]; // (tok, is_neg)
        let mut n_ghosts = 0usize;
        for i in 0..matched.ghost_sign_len as usize {
            if let Some(gs) = matched.ghost_signs[i] {
                if ((code_clean >> gs.bit) & 1) == 1
                    && (!gs.check_hadd2_f32
                        || !crate::table::hadd2_f32_abs_inert(&matched.key, code_clean))
                {
                    active_ghosts[n_ghosts] = (gs.tok, gs.is_neg);
                    n_ghosts += 1;
                }
            }
        }

        for (i, &ft) in plan.op_types.iter().enumerate() {
            let tok = (i + 1) as i32;
            let is_last = i + 1 == num_ops;

            if plan.is_s2r && i >= 1 {
                operands.push(fast_decode_sysreg(&matched.fields, tok, code));
                continue;
            }

            match ft {
                FastOpType::R => {
                    let mut reg: Option<u64> = None;
                    let mut reg_shift: Option<u32> = None;
                    let mut neg = false;
                    let mut abs = false;
                    let mut inv = false;
                    let mut reuse = false;

                    for f in &matched.fields {
                        if f.token_idx != tok {
                            continue;
                        }
                        let v = extract_field_val(code, f);
                        match f.extraction {
                            Extraction::Reg => {
                                reg = Some(v);
                                if reg_shift.is_none() {
                                    reg_shift = Some(f.shift);
                                }
                            }
                            Extraction::RegShr(n) => {
                                reg = Some(v << n);
                                if reg_shift.is_none() {
                                    reg_shift = Some(f.shift);
                                }
                            }
                            Extraction::Neg => neg = v != 0,
                            Extraction::NegShl1 => neg = ((v >> 1) & 1) != 0,
                            Extraction::NegAbs => {
                                neg = (v & 1) != 0;
                                abs = ((v >> 1) & 1) != 0;
                            }
                            Extraction::Abs => abs = v != 0,
                            Extraction::Inv => inv = v != 0,
                            Extraction::Reuse => reuse = v != 0 && reuse_visible,
                            _ => {}
                        }
                    }
                    // Apply ghost signs for this token
                    for g in &active_ghosts[..n_ghosts] {
                        if g.0 == tok {
                            if g.1 {
                                neg = true;
                            } else {
                                abs = true;
                            }
                        }
                    }
                    if reg.is_none() {
                        let (shift, bits) = crate::printer::reg_bits_for_tok(tok, &matched.key);
                        let mask = (1u128 << bits) - 1;
                        reg = Some(((code >> shift) & mask) as u64);
                        if !neg && plan.is_fp_ins {
                            if let Some(neg_shift) =
                                crate::printer::neg_bit_for_tok(tok, &matched.key)
                            {
                                neg = ((code >> neg_shift) & 1) != 0;
                            }
                        }
                    }
                    let rn = reg.unwrap_or(255);
                    if rn > 255 {
                        return None;
                    }
                    if !abs && rn != 255 && plan.is_fp_ins {
                        let abs_shift = match reg_shift {
                            Some(24) => Some(73u32),
                            Some(32) => Some(62u32),
                            Some(64) => Some(74u32),
                            _ => None,
                        };
                        if let Some(s) = abs_shift {
                            abs = ((code >> s) & 1) != 0;
                        }
                    }
                    // Printer precedence: inv prints `~R` and suppresses `-` and `|...|`.
                    if inv {
                        neg = false;
                        abs = false;
                    }
                    operands.push(Operand::Reg {
                        num: rn as u8,
                        neg,
                        abs,
                        inv,
                        reuse,
                    });
                }

                FastOpType::UR => {
                    let mut ureg: Option<u64> = None;
                    let mut neg = false;
                    let mut abs = false;
                    let mut inv = false;
                    let mut reuse = false;
                    let mut ureg_parts = 0usize;
                    for f in &matched.fields {
                        if f.token_idx == tok
                            && matches!(
                                f.extraction,
                                Extraction::UReg | Extraction::URegFf | Extraction::URegShr(_)
                            )
                        {
                            ureg_parts += 1;
                        }
                    }
                    let composite_ureg = ureg_parts > 1;
                    for f in &matched.fields {
                        if f.token_idx != tok {
                            continue;
                        }
                        let v = extract_field_val(code, f);
                        match f.extraction {
                            Extraction::UReg => {
                                ureg = Some(if composite_ureg {
                                    ureg.unwrap_or(0x100) | v
                                } else {
                                    v | (if f.bits >= 8 { 0x100 } else { 0 })
                                });
                            }
                            Extraction::URegFf => {
                                ureg = Some(if composite_ureg {
                                    ureg.unwrap_or(0x100) | v
                                } else {
                                    v | 0x100
                                });
                            }
                            Extraction::URegShr(n) => {
                                ureg = Some(if composite_ureg {
                                    ureg.unwrap_or(0x100) | (v << n)
                                } else {
                                    v << n
                                });
                            }
                            Extraction::Neg => neg = v != 0,
                            Extraction::Abs => abs = v != 0,
                            Extraction::Inv => inv = v != 0,
                            Extraction::Reuse => reuse = v != 0, // UR explicit reuse is NOT yield-gated
                            _ => {}
                        }
                    }
                    for g in &active_ghosts[..n_ghosts] {
                        if g.0 == tok {
                            if g.1 {
                                neg = true;
                            } else {
                                abs = true;
                            }
                        }
                    }
                    if ureg.is_none() && code != 0 {
                        let raw_ur = ((code >> 64) & 0xFF) as u64;
                        if raw_ur <= 63 {
                            ureg = Some(raw_ur);
                        }
                    }
                    let un = ureg.unwrap_or(63);
                    let (num, is_zero) = if (un & 0x100) != 0 {
                        let v = un & 0xFF;
                        if v == 255 {
                            (63u8, true)
                        } else {
                            (v as u8, false)
                        }
                    } else if un == 63 {
                        (63u8, true)
                    } else if un <= 255 {
                        (un as u8, false)
                    } else {
                        return None;
                    };
                    if inv {
                        neg = false;
                        abs = false;
                    }
                    operands.push(Operand::UReg {
                        num,
                        neg,
                        abs,
                        inv,
                        reuse,
                        is_zero,
                    });
                }

                FastOpType::P | FastOpType::UP => {
                    let uniform = ft == FastOpType::UP;
                    if plan.is_lop3_family && is_last {
                        let mut pred: Option<u64> = None;
                        let mut inv_from_field = false;
                        for f in &matched.fields {
                            if f.token_idx != tok {
                                continue;
                            }
                            let v = extract_field_val(code, f);
                            match f.extraction {
                                Extraction::Pred | Extraction::UPred => pred = Some(v),
                                Extraction::Inv => inv_from_field = v != 0,
                                _ => {}
                            }
                        }
                        let raw4 = ((code >> 87) & 0xF) as u64;
                        let (pn, inv) = if let Some(p) = pred {
                            (p as u8, inv_from_field || ((raw4 >> 3) & 1) != 0)
                        } else {
                            ((raw4 & 0x7) as u8, ((raw4 >> 3) & 1) != 0)
                        };
                        operands.push(if uniform {
                            Operand::UPred { num: pn, neg: inv }
                        } else {
                            Operand::Pred { num: pn, neg: inv }
                        });
                    } else if !uniform
                        && plan.is_lea_family
                        && is_last
                        && !matched.fields.iter().any(|f| f.token_idx == tok)
                    {
                        let pn = ((code >> 87) & 0x7) as u8;
                        let inv = ((code >> 90) & 1) != 0;
                        operands.push(Operand::Pred { num: pn, neg: inv });
                    } else {
                        // Standard predicate decoding (including PredInv4 and UPredGate)
                        let mut inv4_val: Option<u64> = None;
                        let mut pred: Option<u64> = None;
                        let mut inv = false;
                        let mut gate = false;
                        for f in &matched.fields {
                            if f.token_idx != tok {
                                continue;
                            }
                            let v = extract_field_val(code, f);
                            match f.extraction {
                                Extraction::PredInv4 => {
                                    inv4_val = Some(v);
                                    break;
                                }
                                Extraction::Pred | Extraction::UPred => pred = Some(v),
                                Extraction::UPredGate => {
                                    pred = Some(v);
                                    gate = true;
                                }
                                Extraction::Inv | Extraction::Neg => inv = v != 0,
                                _ => {}
                            }
                        }
                        if let Some(v) = inv4_val {
                            if v == 0 {
                                // pred_inv4 zero window omits the operand token.
                                continue;
                            }
                            let (n, ng) = match v {
                                8 => (7u8, true),
                                1..=7 => ((7 - v) as u8, false),
                                _ => ((15 - v) as u8, true),
                            };
                            operands.push(if uniform {
                                Operand::UPred { num: n, neg: ng }
                            } else {
                                Operand::Pred { num: n, neg: ng }
                            });
                        } else if gate {
                            let sel = pred.unwrap_or(0);
                            let pn = if sel == 0 { 7u8 } else { (7 - sel) as u8 };
                            operands.push(if uniform {
                                Operand::UPred { num: pn, neg: inv }
                            } else {
                                Operand::Pred { num: pn, neg: inv }
                            });
                        } else {
                            let pn = pred.unwrap_or(7) as u8;
                            operands.push(if uniform {
                                Operand::UPred { num: pn, neg: inv }
                            } else {
                                Operand::Pred { num: pn, neg: inv }
                            });
                        }
                    }
                }

                FastOpType::II => {
                    let mut imm: i64 = 0;
                    let mut has_imm = false;
                    let mut imm_bits: u32 = 0;
                    let mut is_f32 = false;
                    let mut f32_bits: u32 = 0;
                    let mut neg = false;
                    let mut any_field = false;

                    for f in &matched.fields {
                        if f.token_idx != tok {
                            continue;
                        }
                        any_field = true;
                        let v = extract_field_val(code, f);
                        match f.extraction {
                            Extraction::Imm => {
                                let val = if f.bits >= 12 && f.bits < 64 {
                                    crate::printer::sign_extend_pub(v, f.bits)
                                } else {
                                    v as i64
                                };
                                imm |= val;
                                imm_bits = imm_bits.max(f.bits);
                                has_imm = true;
                            }
                            Extraction::ImmShr(sh) => {
                                imm |= (v as i64) << sh;
                                imm_bits = imm_bits.max(f.bits + sh as u32);
                                has_imm = true;
                            }
                            Extraction::F32 | Extraction::F32Cast => {
                                is_f32 = true;
                                f32_bits = v as u32;
                            }
                            Extraction::F16 | Extraction::F16d => {
                                is_f32 = true;
                                f32_bits = crate::printer::half_to_f32_bits(v as u16);
                            }
                            Extraction::BF16 => {
                                is_f32 = true;
                                f32_bits = (v as u32) << 16;
                            }
                            Extraction::Neg => neg = v != 0,
                            _ => {}
                        }
                    }

                    if !any_field {
                        if plan.is_lea_family && matched.mod_group.contains("HI") {
                            let scale = ((code >> 75) & 0x1F) as i64;
                            operands.push(Operand::Imm32(scale));
                        } else if plan.is_lop3_family && matched.mod_group.contains("LUT") {
                            let lut = ((code >> 72) & 0xFF) as i64;
                            operands.push(Operand::Imm32(lut));
                        } else {
                            operands.push(Operand::Imm32(0));
                        }
                    } else if is_f32 {
                        operands.push(fast_f32_to_operand(f32_bits, neg)?);
                    } else if has_imm {
                        // Mirror format_imm's exact signed-vs-unsigned hex printing law so
                        // `Imm32` matches `parse_immediate` bit-for-bit.
                        let parsed_val = if imm < 0 {
                            let abs_val = imm.unsigned_abs();
                            let is_setp =
                                plan.is_signed_imm_op || (plan.is_sel_64 && imm_bits == 33);
                            if is_setp {
                                -(abs_val as i64)
                            } else if plan.is_unsigned_imm_op {
                                let mask = if imm_bits >= 64 {
                                    u64::MAX
                                } else {
                                    (1u64 << imm_bits) - 1
                                };
                                ((imm as u64) & mask) as i64
                            } else if abs_val <= 0xFF_FFFF {
                                -(abs_val as i64)
                            } else {
                                let bits = imm_bits.min(32);
                                let mask = if bits >= 64 {
                                    u64::MAX
                                } else {
                                    (1u64 << bits) - 1
                                };
                                ((imm as u64) & mask) as i64
                            }
                        } else {
                            imm
                        };
                        operands.push(Operand::Imm32(parsed_val));
                    } else {
                        operands.push(Operand::Imm32(0));
                    }
                }

                FastOpType::FI => {
                    let mut bits: Option<u32> = None;
                    let mut neg = false;
                    for f in &matched.fields {
                        if f.token_idx != tok {
                            continue;
                        }
                        let v = extract_field_val(code, f);
                        match f.extraction {
                            Extraction::F16 | Extraction::F16d => {
                                bits = Some(crate::printer::half_to_f32_bits(v as u16));
                            }
                            Extraction::BF16 => bits = Some((v as u32) << 16),
                            Extraction::F32 | Extraction::F32Cast => bits = Some(v as u32),
                            Extraction::Imm => {
                                if f.bits >= 32 {
                                    bits = Some(v as u32);
                                } else {
                                    bits = Some(crate::printer::half_to_f32_bits(v as u16));
                                }
                            }
                            Extraction::Neg => neg = v != 0,
                            _ => {}
                        }
                    }
                    match bits {
                        Some(b) => operands.push(fast_f32_to_operand(b, neg)?),
                        None => operands.push(Operand::FloatImm(0.0f64.to_bits())),
                    }
                }

                FastOpType::Ari => {
                    if plan.has_lds_sts_scale {
                        // Mirror format_lds_scaled_addr + parse_address
                        let mut base: Option<u64> = None;
                        let mut off: i64 = 0;
                        let mut has_off = false;
                        let mut scale: u64 = 0;
                        let mut imm_width: u32 = 0;
                        for f in &matched.fields {
                            if f.token_idx != tok {
                                continue;
                            }
                            let v = extract_field_val(code, f);
                            match f.extraction {
                                Extraction::Reg | Extraction::SubR(0) | Extraction::SubR(1) => {
                                    if base.is_none() {
                                        base = Some(v);
                                    }
                                }
                                Extraction::AddrScale => scale = v,
                                Extraction::SubImm(_)
                                | Extraction::SubImmS24(_)
                                | Extraction::SubImmShr(_, _)
                                | Extraction::SubImmShrU(_, _) => {
                                    off |= sub_imm_field_off(&f.extraction, v, f.bits);
                                    has_off = true;
                                    imm_width += f.bits;
                                }
                                Extraction::Imm => {
                                    off = v as i64;
                                    has_off = true;
                                    imm_width += f.bits;
                                }
                                _ => {}
                            }
                        }
                        let rn = base.unwrap_or(0);
                        if rn > 255 {
                            return None;
                        }
                        if rn == 255 && has_off && off != 0 {
                            // elide_rz_base -> `[0x<masked>]` -> parse_single_operand canonicalizes to base=255, suffix=None
                            let mask = if imm_width == 0 || imm_width >= 64 {
                                u64::MAX
                            } else {
                                (1u64 << imm_width) - 1
                            };
                            operands.push(Operand::Addr {
                                base_reg: Some(255),
                                base_reg_suffix: None,
                                ur_reg: None,
                                offset: ((off as u64) & mask) as i64,
                            });
                        } else {
                            let sfx = match scale {
                                1 => Some("X4".to_string()),
                                2 => Some("X8".to_string()),
                                3 => Some("X16".to_string()),
                                _ => None,
                            };
                            operands.push(Operand::Addr {
                                base_reg: Some(rn as u8),
                                base_reg_suffix: sfx,
                                ur_reg: None,
                                offset: if has_off { off } else { 0 },
                            });
                        }
                    } else {
                        // Mirror format_addr + parse_address
                        let mut base_reg: Option<u64> = None;
                        let mut base_wide = false;
                        let mut ur_reg: Option<u64> = None;
                        let mut ur_bits: u32 = 0;
                        let mut offset: i64 = 0;
                        let mut has_offset = false;
                        let mut imm_width: u32 = 0;
                        for f in &matched.fields {
                            if f.token_idx != tok {
                                continue;
                            }
                            let v = extract_field_val(code, f);
                            match f.extraction {
                                Extraction::SubR(0) | Extraction::SubR(1) => base_reg = Some(v),
                                Extraction::SubRShr(0, 1) | Extraction::SubRShr(1, 1) => {
                                    base_reg = Some(v << 1);
                                    base_wide = true;
                                }
                                Extraction::Reg => {
                                    if base_reg.is_none() {
                                        base_reg = Some(v);
                                    }
                                }
                                Extraction::SubURShr(0, 1) | Extraction::SubURShr(1, 1) => {
                                    ur_reg = Some(v << 1);
                                }
                                Extraction::SubUR(0)
                                | Extraction::SubUR(1)
                                | Extraction::UReg => {
                                    ur_reg = Some(v);
                                    ur_bits = f.bits;
                                }
                                Extraction::SubImm(_)
                                | Extraction::SubImmS24(_)
                                | Extraction::SubImmShr(_, _)
                                | Extraction::SubImmShrU(_, _) => {
                                    offset |= sub_imm_field_off(&f.extraction, v, f.bits);
                                    has_offset = true;
                                    imm_width += f.bits;
                                }
                                Extraction::Imm => {
                                    offset = v as i64;
                                    has_offset = true;
                                    imm_width += f.bits;
                                }
                                _ => {}
                            }
                        }
                        if base_reg.is_none() {
                            base_reg = Some(((code >> 24) & 0xFF) as u64);
                            let raw_off = ((code >> 40) & 0xFF) as i64;
                            if raw_off != 0 {
                                offset = raw_off;
                                has_offset = true;
                                imm_width = 8;
                            }
                        }
                        let rn = base_reg.unwrap_or(0);
                        if rn > 255 {
                            return None;
                        }
                        if rn == 255 && ur_reg.is_none() && has_offset && offset != 0 {
                            let mask = if imm_width == 0 || imm_width >= 64 {
                                u64::MAX
                            } else {
                                (1u64 << imm_width) - 1
                            };
                            operands.push(Operand::Addr {
                                base_reg: Some(255),
                                base_reg_suffix: None,
                                ur_reg: None,
                                offset: ((offset as u64) & mask) as i64,
                            });
                        } else {
                            let parsed_ur = match ur_reg {
                                Some(un) => {
                                    let is_urz = if ur_bits == 8 { un == 255 } else { un == 63 };
                                    if is_urz {
                                        Some(255u8)
                                    } else if un <= 255 {
                                        Some(un as u8)
                                    } else {
                                        return None;
                                    }
                                }
                                None => None,
                            };
                            operands.push(Operand::Addr {
                                base_reg: Some(rn as u8),
                                base_reg_suffix: if base_wide {
                                    Some("64".to_string())
                                } else {
                                    None
                                },
                                ur_reg: parsed_ur,
                                offset: if has_offset { offset } else { 0 },
                            });
                        }
                    }
                }

                FastOpType::DAri => {
                    // Mirror format_desc_addr -> format_aruri, fail-closed on base_reg == 255.
                    let mut base_reg: Option<u64> = None;
                    let mut ur_reg: Option<u64> = None;
                    let mut ur_wide = false;
                    let mut offset: i64 = 0;
                    let mut has_off = false;
                    for f in &matched.fields {
                        if f.token_idx != tok {
                            continue;
                        }
                        let v = extract_field_val(code, f);
                        match f.extraction {
                            Extraction::SubR(0) | Extraction::SubR(1) => base_reg = Some(v),
                            Extraction::SubRShr(0, 1) | Extraction::SubRShr(1, 1) => {
                                base_reg = Some(v << 1)
                            }
                            Extraction::Reg => {
                                if base_reg.is_none() {
                                    base_reg = Some(v);
                                }
                            }
                            Extraction::SubUR(0)
                            | Extraction::SubUR(1)
                            | Extraction::UReg => {
                                ur_reg = Some(v);
                                ur_wide = f.bits >= 8;
                            }
                            Extraction::SubURShr(0, 1) | Extraction::SubURShr(1, 1) => {
                                ur_reg = Some(v << 1);
                            }
                            Extraction::SubImm(_)
                            | Extraction::SubImmS24(_)
                            | Extraction::SubImmShr(_, _)
                            | Extraction::SubImmShrU(_, _) => {
                                offset |= sub_imm_field_off(&f.extraction, v, f.bits);
                                has_off = true;
                            }
                            Extraction::Imm if f.bits >= 8 => {
                                offset = crate::printer::sign_extend_pub(v, f.bits);
                                has_off = offset != 0;
                            }
                            _ => {}
                        }
                    }
                    if base_reg.is_none() {
                        base_reg = Some(((code >> 24) & 0xFF) as u64);
                    }
                    let rn = base_reg.unwrap_or(0);
                    // Fail-closed on degenerate base_reg == 255.
                    if rn >= 255 {
                        return None;
                    }
                    let un = ur_reg.unwrap_or(63);
                    let ur_idx = if un == 255 || (un == 63 && !ur_wide) {
                        255u8
                    } else if un <= 255 {
                        un as u8
                    } else {
                        return None;
                    };
                    operands.push(Operand::Desc {
                        ur_idx,
                        base_reg: Some(rn as u8),
                        base_reg_suffix: Some("64".to_string()),
                        offset: if has_off { offset } else { 0 },
                    });
                }

                FastOpType::CAi | FastOpType::CAuri => {
                    // Mirror format_const_addr + parse_single_operand(RE_CMEM)
                    let mut cm_val: Option<u64> = None;
                    let mut bank_shift: u32 = 16;
                    let mut is_cm17 = false;
                    let mut bank_field: Option<(u32, u64)> = None;
                    let mut off_field: Option<(u32, u64, u8)> = None;
                    let mut base_reg: Option<u64> = None;
                    let mut ur_reg: Option<(u64, u32)> = None;

                    for f in &matched.fields {
                        if f.token_idx != tok {
                            continue;
                        }
                        let v = extract_field_val(code, f);
                        match f.extraction {
                            Extraction::Cm17Off => {
                                cm_val = Some(v);
                                bank_shift = 17;
                                is_cm17 = true;
                            }
                            Extraction::Cm16Off => {
                                cm_val = Some(v);
                                bank_shift = 16;
                            }
                            Extraction::SubImm(idx)
                            | Extraction::SubImmS24(idx)
                            | Extraction::SubImmShr(idx, _)
                            | Extraction::SubImmShrU(idx, _) => {
                                if idx == 0 {
                                    bank_field = Some((f.bits, v));
                                } else {
                                    let better =
                                        off_field.map(|(_, _, ok)| idx >= ok).unwrap_or(true);
                                    if better {
                                        off_field = Some((f.bits, v, idx));
                                    }
                                }
                            }
                            Extraction::SubR(_) => base_reg = Some(v),
                            Extraction::SubRShr(_, 1) => base_reg = Some(v << 1),
                            Extraction::SubRShr(_, _) => base_reg = Some(v),
                            Extraction::SubUR(_) => ur_reg = Some((v, f.bits)),
                            Extraction::SubURShr(_, 1) => ur_reg = Some((v << 1, f.bits)),
                            Extraction::SubURShr(_, _) => ur_reg = Some((v, f.bits)),
                            _ => {}
                        }
                    }

                    let off_mask = (1u64 << bank_shift) - 1;
                    let cm_signed = off_field.is_none() && cm_val.is_some();
                    let (bank, offset) = if let Some((_bits, v, _k)) = off_field {
                        let bank = bank_field
                            .map(|(_, b)| b)
                            .or_else(|| cm_val.map(|cv| (cv >> bank_shift) & 0x1f))
                            .unwrap_or(0);
                        (bank, v & off_mask)
                    } else if let Some(cv) = cm_val {
                        ((cv >> bank_shift) & 0x1f, cv & off_mask)
                    } else if let Some((_, b)) = bank_field {
                        (b, 0)
                    } else {
                        (0, 0)
                    };
                    let off_neg: Option<i64> =
                        if cm_signed && ((offset >> (bank_shift - 1)) & 1) == 1 {
                            Some(offset as i64 - (1i64 << bank_shift))
                        } else {
                            None
                        };

                    let bank16 = bank as u16;
                    if let Some(reg) = base_reg {
                        if reg != 255 {
                            if reg > 255 {
                                return None;
                            }
                            operands.push(Operand::ConstMem {
                                bank: bank16,
                                base_reg: Some(reg as u8),
                                ur_reg: None,
                                offset: off_neg.unwrap_or(offset as i64),
                            });
                            continue;
                        }
                    }
                    if let Some((un, ubits)) = ur_reg {
                        let is_zero_reg = un == 255 || (un == 63 && ubits < 8);
                        if !is_zero_reg {
                            if un > 255 {
                                return None;
                            }
                            operands.push(Operand::ConstMem {
                                bank: bank16,
                                base_reg: None,
                                ur_reg: Some(un as u8),
                                offset: off_neg.unwrap_or(offset as i64),
                            });
                            continue;
                        }
                    }
                    if let Some(neg_off) = off_neg {
                        operands.push(Operand::ConstMem {
                            bank: bank16,
                            base_reg: None,
                            ur_reg: None,
                            offset: neg_off,
                        });
                    } else if is_cm17 && offset == 0 {
                        // Prints `c[0x{bank}][URZ]` -> parser produces ur_reg: Some(255)
                        operands.push(Operand::ConstMem {
                            bank: bank16,
                            base_reg: None,
                            ur_reg: Some(255),
                            offset: 0,
                        });
                    } else if offset == 0
                        && matched.key.starts_with("LDC")
                        && !matched.key.starts_with("LDCU")
                    {
                        // Prints `c[0x{bank}][RZ]` -> parser produces base_reg: Some(255)
                        operands.push(Operand::ConstMem {
                            bank: bank16,
                            base_reg: Some(255),
                            ur_reg: None,
                            offset: 0,
                        });
                    } else {
                        operands.push(Operand::ConstMem {
                            bank: bank16,
                            base_reg: None,
                            ur_reg: None,
                            offset: offset as i64,
                        });
                    }
                }

                FastOpType::SR => {
                    operands.push(fast_decode_sysreg(&matched.fields, tok, code));
                }

                FastOpType::B => {
                    let mut b: Option<u64> = None;
                    for f in &matched.fields {
                        if f.token_idx != tok {
                            continue;
                        }
                        if matches!(f.extraction, Extraction::Barrier | Extraction::Imm) {
                            b = Some(extract_field_val(code, f));
                        }
                    }
                    let n = b.unwrap_or(0);
                    if n > 15 {
                        return None;
                    }
                    operands.push(Operand::Barrier(n as u8));
                }
            }
        }

        // Raw-bit reuse sideband (bits 122/123/124 -> slots 24/32/64), gated by yield (b109).
        if reuse_visible && ((code >> 122) & 0x7) != 0 {
            const REUSE_BITS: [u32; 3] = [122, 123, 124];
            for (slot_i, &rb) in REUSE_BITS.iter().enumerate() {
                if ((code >> rb) & 1) != 0 {
                    if let Some(tok) = plan.reuse_slot_toks[slot_i] {
                        let idx = (tok - 1) as usize;
                        match operands.get_mut(idx) {
                            Some(Operand::Reg { reuse, .. }) => *reuse = true,
                            Some(_) => return None, // fail-closed if non-R operand hit
                            None => {}
                        }
                    }
                }
            }
        }

        // ULOP3 leading UPT elision (BUG-045)
        if plan.is_ulop3_elide_head
            && matches!(operands.first(), Some(Operand::UPred { num: 7, neg: false }))
        {
            operands.remove(0);
        }
        // ULEA tok2 UPT elision (T-11)
        if plan.is_ulea_elide_tok2
            && matches!(operands.get(1), Some(Operand::UPred { num: 7, neg: false }))
        {
            operands.remove(1);
        }
    }

    // 3. Recompute InsKey from base_op + final operands (exact match with parse_sass).
    let mut key = String::with_capacity(plan.base_op.len() + operands.len() * 4);
    key.push_str(&plan.base_op);
    for op in &operands {
        key.push('_');
        key.push_str(crate::parser::operand_type_label_pub(op));
    }

    // 4. Control word
    let dc = decode_ctrl(code);
    let ctrl = ControlCode {
        stall: dc.stall,
        yield_flag: dc.yield_flag,
        write_bar: dc.write_bar,
        read_bar: dc.read_bar,
        wait_mask: dc.wait_mask,
    };

    Some(Instruction {
        addr,
        opcode: plan.base_op.clone(),
        opcode_full: plan.opcode_full.clone(),
        key,
        guard,
        operands,
        modifiers: plan.modifiers.clone(),
        ctrl,
        hand_sched: true,
        rsd: None,
        raw_text: String::new(),
    })
}

fn fast_decode_sysreg(fields: &[Field], tok: i32, raw: u128) -> Operand {
    let raw_id = ((raw >> 72) & 0xFF) as u32;
    if raw_id != 0 {
        let name = crate::printer::sysreg_name_from_id(raw_id);
        let is_fallback_num = name.len() > 2
            && name.starts_with("SR")
            && name.as_bytes()[2..].iter().all(|b| b.is_ascii_digit());
        if !is_fallback_num {
            return Operand::SysReg(name);
        }
    }
    let mut id: u32 = raw_id;
    for f in fields {
        if f.token_idx != tok {
            continue;
        }
        let v = extract_field_val(raw, f) as u32;
        match f.extraction {
            Extraction::SysReg | Extraction::SysRegLo7 => id = (id & !0x7F) | (v & 0x7F),
            Extraction::SysRegLo4 => id = (id & !0x0F) | (v & 0x0F),
            Extraction::SysRegHi4 => id = (id & !0xF0) | ((v & 0xF) << 4),
            Extraction::SysRegHi1 => id = (id & !0x80) | ((v & 1) << 7),
            _ => {}
        }
    }
    Operand::SysReg(crate::printer::sysreg_name_from_id(id))
}

#[inline]
fn sub_imm_field_off(ext: &Extraction, value: u64, bits: u32) -> i64 {
    match *ext {
        Extraction::SubImmShrU(_, sh) => (value as i64) << sh,
        Extraction::SubImmShr(_, sh) => crate::printer::sign_extend_pub(value, bits) << sh,
        Extraction::SubImm(_) | Extraction::SubImmS24(_) => {
            crate::printer::sign_extend_pub(value, bits)
        }
        _ => 0,
    }
}

fn is_prio3_memlike_base(base: &str) -> bool {
    matches!(
        base,
        "LD" | "ST"
            | "LDG"
            | "LDL"
            | "LDS"
            | "LDC"
            | "LDCU"
            | "STG"
            | "STL"
            | "STS"
            | "ATOM"
            | "RED"
            | "ATOMG"
            | "REDG"
            | "BRA"
            | "BSSY"
            | "BSYNC"
            | "EXIT"
            | "RET"
            | "WARPSYNC"
            | "ATOMS"
            | "ARRIVES"
            | "PRMT"
            | "F2FP"
            | "MUFU"
            | "BAR"
            | "S2R"
            | "S2UR"
            | "LDSM"
            | "LDGSTS"
            | "QMMA"
            | "QADD4"
            | "QFMA4"
            | "LDGMC"
            | "STSM"
            | "IMMA"
            | "HMMA"
            | "DMMA"
            | "OMMA"
            | "IDP"
            | "USETMAXREG"
            | "SYNCS"
            | "F2I"
            | "F2IP"
            | "USHF"
            | "SHF"
            | "ISETP"
            | "UISETP"
            | "UIMNMX"
            | "UMEMSETS"
            | "UTMAPF"
            | "FSETP"
            | "UFSETP"
            | "LEA"
            | "I2IP"
            | "FADD"
            | "FMUL"
            | "FFMA"
            | "FHFMA"
            | "FHADD"
            | "FMNMX"
            | "UFADD"
            | "UFMUL"
            | "UFFMA"
            | "UFSEL"
            | "I2F"
            | "FRND"
            | "FSET"
            | "FSEL"
            | "FCHK"
            | "MOVM"
    )
}

fn is_prio3_225_base(base: &str) -> bool {
    matches!(
        base,
        "NANOSLEEP"
            | "DEPBAR"
            | "LDGDEPBAR"
            | "ERRBAR"
            | "CGAERRBAR"
            | "UCGABAR"
            | "UTCBAR"
            | "BPT"
            | "MEMBAR"
            | "ACQBULK"
            | "ACQSHMINIT"
            | "ENDCOLLECTIVE"
            | "CCTL"
            | "YIELD"
            | "PREEXIT"
            | "WARPSYNC"
            | "ELECT"
            | "MATCH"
            | "B2R"
            | "CS2R"
            | "CS2UR"
            | "P2R"
            | "BREAK"
            | "BRX"
            | "CALL"
            | "BMOV"
            | "PLOP3"
            | "VIMNMX3"
            | "FENCE"
            | "VOTE"
            | "VOTEU"
            | "USETMAXREG"
            | "UGETNEXTWORKID"
            | "UVIRTCOUNT"
            | "QSPC"
            | "RPCMOV"
            | "SHFL"
            | "UBLKCP"
            | "UBLKPF"
            | "UBLKRED"
            | "R2P"
            | "R2UR"
            | "UP2UR"
            | "LDTM"
            | "STTM"
            | "STAS"
            | "STSM"
            | "UTCCP"
            | "UTMALDG"
            | "UTMAPF"
            | "UTMAREDG"
            | "UTMASTG"
            | "UTMACCTL"
            | "UTMACMDFLUSH"
            | "UTCATOMSWS"
            | "UTCHMMA"
            | "UTCIMMA"
            | "UTCQMMA"
            | "SULD"
    )
}

fn precompute_ghost_signs(
    key: &str,
    mod_group: &str,
    base_op: &str,
    target_sm: u32,
    and_base: u128,
    optypes: &[String],
    fields: &[Field],
) -> ([Option<GhostSign>; 4], u8) {
    let mut out = [None; 4];
    let mut len = 0u8;

    let is_alu = !matches!(
        base_op,
        "LDG"
            | "LDL"
            | "LDS"
            | "LDC"
            | "LDCU"
            | "STG"
            | "STL"
            | "STS"
            | "ATOM"
            | "RED"
            | "BRA"
            | "BSSY"
            | "BSYNC"
            | "EXIT"
            | "RET"
            | "BAR"
            | "S2R"
            | "S2UR"
            | "LDSM"
            | "LDGSTS"
            | "SYNCS"
            | "QMMA"
            | "QADD4"
            | "QFMA4"
            | "I2IP"
            | "I2I"
            | "MOVM"
            | "F2I"
            | "F2IP"
            | "USHF"
            | "IDP"
    );
    let is_225_armed = matches!(
        base_op,
        "NANOSLEEP"
            | "DEPBAR"
            | "LDGDEPBAR"
            | "ERRBAR"
            | "CGAERRBAR"
            | "UCGABAR"
            | "UTCBAR"
            | "BPT"
            | "MEMBAR"
            | "ACQBULK"
            | "ACQSHMINIT"
            | "ENDCOLLECTIVE"
            | "CCTL"
            | "YIELD"
            | "PREEXIT"
            | "WARPSYNC"
            | "ELECT"
            | "MATCH"
            | "B2R"
            | "CS2R"
            | "CS2UR"
            | "P2R"
            | "BREAK"
            | "BRX"
            | "CALL"
            | "BMOV"
            | "PLOP3"
            | "VIMNMX3"
            | "UGETNEXTWORKID"
            | "UVIRTCOUNT"
            | "QSPC"
            | "RPCMOV"
            | "SHFL"
            | "UBLKCP"
            | "UBLKPF"
            | "UBLKRED"
            | "R2P"
            | "R2UR"
            | "UP2UR"
            | "LDTM"
            | "STTM"
            | "STAS"
            | "STSM"
            | "UTCCP"
            | "UTMALDG"
            | "UTMAPF"
            | "UTMAREDG"
            | "UTMASTG"
            | "UTMACCTL"
            | "UTMACMDFLUSH"
            | "UTCATOMSWS"
            | "UTCHMMA"
            | "UTCIMMA"
            | "UTCQMMA"
            | "SULD"
    );
    let native_hi = target_sm == 120 && base_op == "IMAD";
    let sign_law_base = target_sm == 120 && matches!(base_op, "BMSK" | "I2FP");

    if !(is_alu && !(is_225_armed || native_hi || sign_law_base)) {
        return (out, 0);
    }

    let skip_preds = optypes
        .iter()
        .take_while(|t| *t == "P" || *t == "UP")
        .count();
    let reg_class = |tok: i32| -> bool {
        if tok < 1 {
            return false;
        }
        let idx = (tok - 1) as usize;
        matches!(
            optypes.get(idx).map(String::as_str),
            Some("R") | Some("UR") | Some("SR")
        )
    };
    let dest_is_reg = optypes
        .first()
        .map(|t| t == "R" || t == "UR")
        .unwrap_or(false);
    let ra_tok = if dest_is_reg {
        (skip_preds + 2) as i32
    } else {
        (skip_preds + 1) as i32
    };
    let rb_tok = if dest_is_reg {
        (skip_preds + 3) as i32
    } else {
        (skip_preds + 2) as i32
    };

    let bit_covered = |bit: u64| {
        fields
            .iter()
            .any(|f| (f.shift as u64) <= bit && bit < (f.shift as u64) + f.bits as u64)
    };
    let mut push_if = |bit: u8, tok: i32, is_neg: bool, check_hadd2_f32: bool| {
        let baked = ((and_base >> bit) & 1) == 1;
        if !baked && !bit_covered(bit as u64) {
            out[len as usize] = Some(GhostSign {
                bit,
                tok,
                is_neg,
                check_hadd2_f32,
            });
            len += 1;
        }
    };

    let f2fp_arm = |bit: u32| crate::table::f2fp_sign_arm(key, mod_group, bit);
    if reg_class(rb_tok) {
        if !f2fp_arm(63) {
            push_if(63, rb_tok, true, false);
        }
        if !f2fp_arm(62) && !crate::table::viadd_sign_arm(key, 62) {
            push_if(62, rb_tok, false, false);
        }
    }
    if reg_class(ra_tok) {
        if !f2fp_arm(72) {
            push_if(72, ra_tok, true, false);
        }
        if !crate::table::hadd2_f32_abs_inert_key(key) && !f2fp_arm(73) {
            push_if(73, ra_tok, false, key == "HADD2_R_R_R");
        }
    }

    (out, len)
}

fn extract_opcode_from_key(key: &str) -> String {
    let parts: Vec<&str> = key.split('_').collect();
    let mut op_parts: Vec<&str> = Vec::new();
    for part in &parts {
        if OP_TYPES.contains(part) {
            let pack_b = *part == "B" && op_parts.last().is_some_and(|p| p.ends_with("PACK"));
            if !pack_b {
                break;
            }
        }
        op_parts.push(part);
    }
    if op_parts.is_empty() {
        parts[0].to_string()
    } else {
        op_parts.join("_")
    }
}

/// Opcode-family root of an InsKey (text up to the first '_' or '.').
fn key_root(key: &str) -> &str {
    let before_ops = key.split('_').next().unwrap_or(key);
    before_ops.split('.').next().unwrap_or(before_ops)
}

/// Operand type tokens parsed from an InsKey (same logic as in printer.rs).
const OP_TYPES: &[&str] = &[
    "ARURR", "ARURI64", "ARURI", "ARUR", "AURI", "AURR", "AUR", "cAURI", "cAI", "dARI", "ARI",
    "UP", "UR", "SR", "FI", "II", "IM", "LO", "R", "P", "L", "B", "?",
];

fn parse_ins_key_op_types(key: &str) -> Vec<String> {
    let parts: Vec<&str> = key.split('_').collect();
    let mut op_parts: Vec<String> = Vec::new();
    let mut in_ops = false;
    for part in &parts {
        if !in_ops && OP_TYPES.contains(part) {
            in_ops = true;
        }
        if in_ops {
            op_parts.push(part.to_string());
        }
    }
    op_parts
}

/// Compute a consistency score for a key: how well do the field token_idx assignments
/// match the expected operand types declared in the InsKey?
/// Returns higher values for more consistent keys. Negative = bad match.
fn key_field_consistency_score_fields(op_types: &[String], fields: &[Field]) -> i32 {
    let mut score: i32 = 0;

    for f in fields {
        if f.token_idx <= 0 {
            continue;
        }
        let idx = (f.token_idx - 1) as usize;
        let op_type = op_types.get(idx).map(|s| s.as_str()).unwrap_or("");
        let ext_lower = extraction_name(&f.extraction);
        let is_pred = ext_lower == "pred" || ext_lower == "guard";
        let is_upred = ext_lower == "upred";
        let is_reg = matches!(
            ext_lower.as_str(),
            "reg" | "ureg" | "ureg_ff" | "reg_ff" | "reg_shr1" | "reg_shr2" | "reg_shr3"
        );
        let is_imm = ext_lower.starts_with("imm")
            || matches!(
                ext_lower.as_str(),
                "f32" | "f16" | "f16_d" | "f64hi" | "f32cast" | "bf16"
            );
        let is_barrier = ext_lower == "barrier";
        let expected_pred = op_type == "P";
        let expected_upred = op_type == "UP";
        let expected_reg = matches!(op_type, "R" | "UR");
        let expected_imm = matches!(op_type, "II" | "IM" | "LO" | "FI");
        let expected_barrier = op_type == "B";

        if (expected_pred && is_pred) || (expected_reg && is_reg) || (expected_imm && is_imm) {
            score += 2;
        } else if (expected_upred && is_upred) || (expected_barrier && is_barrier) {
            score += 4;
        } else if (expected_upred && is_pred) || (expected_pred && is_upred) {
            score -= 2;
        } else if (expected_pred && is_reg) || (expected_reg && is_pred) {
            score -= 5;
        } else if expected_reg && is_imm {
            score -= 4;
        } else if expected_imm && is_reg {
            score -= 2;
        } else if expected_barrier && is_pred {
            score -= 5;
        }
        let is_subur = ext_lower.starts_with("sub_ur");
        let expected_desc = matches!(op_type, "dARI" | "ARURI");
        if expected_desc && is_subur {
            score += 3;
        }
    }
    score
}

fn field_name(f: &Field) -> String {
    match f.shift {
        16 if f.bits == 8 => "Rd".to_string(),
        24 if f.bits == 8 => "Ra".to_string(),
        32 if f.bits == 8 => "Rb".to_string(),
        64 if f.bits == 8 => "Rc".to_string(),
        12 if f.bits == 4 => "guard".to_string(),
        _ => format!("[{}:{}]", f.shift + f.bits - 1, f.shift),
    }
}

fn extraction_name(e: &Extraction) -> String {
    match e {
        Extraction::Guard => "guard".into(),
        Extraction::Reg => "reg".into(),
        Extraction::UReg => "ureg".into(),
        Extraction::URegFf => "ureg_ff".into(),
        Extraction::RegFf => "reg_ff".into(),
        Extraction::RegShr(n) => format!("reg_shr{n}"),
        Extraction::URegShr(n) => format!("ureg_shr{n}"),
        Extraction::Pred => "pred".into(),
        Extraction::PredInv4 => "pred_inv4".into(),
        Extraction::UPredGate => "upred_gate".into(),
        Extraction::Imm => "imm".into(),
        Extraction::ImmShr(n) => format!("imm_shr{n}"),
        Extraction::Reuse => "reuse".into(),
        Extraction::F2fpScaleSel => "f2fp_scale_sel".into(),
        Extraction::F2fpRaByteSel => "f2fp_ra_byte_sel".into(),
        Extraction::Qmul4Sel => "qmul4_sel".into(),
        Extraction::Qadd4RaSel => "qadd4_ra_sel".into(),
        Extraction::Qadd4RcSel => "qadd4_rc_sel".into(),
        Extraction::Neg => "neg".into(),
        Extraction::NegAbs => "neg_abs".into(),
        Extraction::NegShl1 => "neg_shl1".into(),
        Extraction::F32 => "f32".into(),
        Extraction::F32Cast => "f32cast".into(),
        Extraction::F16d => "f16_d".into(),
        Extraction::SubR(n) => format!("sub_r{n}"),
        Extraction::SubUR(n) => format!("sub_ur{n}"),
        Extraction::SubImm(n) => format!("sub_imm{n}"),
        Extraction::SubRShr(n, s) => format!("sub_r{n}_shr{s}"),
        Extraction::SubURShr(n, s) => format!("sub_ur{n}_shr{s}"),
        Extraction::SubImmShr(n, s) => format!("sub_imm{n}_shr{s}"),
        Extraction::SubImmShrU(n, s) => format!("sub_imm{n}_shr{s}u"),
        Extraction::SubImmS24(n) => format!("sub_imm{n}_s24"),
        Extraction::OpaqueModifier => "opaque_mod".into(),
        Extraction::OpModFlag(n) => format!("opmod:{n}"),
        Extraction::HalfSel => "hsel".into(),
        Extraction::H0NH1 => "h0nh1".into(),
        Extraction::AddrScale => "addr_scale".into(),
        Extraction::BF16 => "bf16".into(),
        Extraction::MnemMod(i, n) => format!("mnemod{}:{}", i, n),
        Extraction::LblPat(p) => p.clone(),
        _ => format!("{:?}", e).to_lowercase(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoder::encode_instruction;
    use crate::parser::parse_sass;
    use crate::printer;
    use std::path::PathBuf;

    fn load_sm103a_table() -> IsaTable {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tables/sm103a.json.gz");
        IsaTable::load(&p).expect("load tables/sm103a.json.gz")
    }

    #[test]
    fn decode_to_instruction_fast_matches_printer_and_parser_field_for_field() {
        let table = load_sm103a_table();
        let idx = table.decode_index_ref();

        // 55+ diverse sm_103a instructions spanning all canonical opcodes, guards,
        // modifiers, signs, immediates, reuse hints, memory forms, branches, and
        // non-canonical fallbacks.
        let samples: &[&str] = &[
            // Integer & uniform ALU
            "IADD3 R4, PT, PT, R2, R3, RZ",
            "IADD3 R5, PT, PT, R4, 0x10, RZ",
            "IADD3 R6, PT, PT, R4, -0x8, R5",
            "IADD3 R7, P0, PT, -R4, R5, R6",
            "IADD3.X R8, PT, PT, R4, R5, R6, P0, !PT",
            "@P1 IADD3 R9, PT, PT, R2, R3, RZ",
            "@!P2 IADD3 R10, PT, PT, R2, UR4, RZ",
            "UIADD3 UR4, UPT, UPT, UR2, UR3, URZ",
            "UIADD3 UR5, UPT, UPT, UR4, 0x20, URZ",
            "UIADD3 UR6, UP0, UPT, UR4, -0x4, UR5",
            "@UP0 UIADD3 UR7, UPT, UPT, UR4, UR5, URZ",
            "UIADD3.X UR8, UPT, UPT, UR4, UR5, UR6, UP0, !UPT",
            // Float ALU
            "FFMA R4, R2, R3, R5",
            "FFMA R6, -R2, |R3|, R5",
            "FFMA R7, R2, 0.5, R5",
            "FFMA R8, R2, R3, -1.0",
            "FFMA R9, R2, UR4, R5",
            "FMUL R10, R2, R3",
            "FMUL R11, |R2|, -R3",
            "FMUL R12, R2, 2.0",
            "FMUL.FTZ R13, R2, UR4",
            "FADD R14, R2, R3",
            "FADD R15, R2, -0.0",
            "FADD R16, R2, 1.5",
            "FADD R17, R2, UR4",
            "F2FP.F16.F32.PACK_AB R4, R2, R3",
            "F2FP.BF16.F32.PACK_AB R5, R2, R3",
            // PRMT / MOV / UMOV / SHF / USHF
            "PRMT R4, R2, 0x3210, R3",
            "PRMT R5, R2, R3, R6",
            "MOV R4, R2",
            "MOV R5, 0x12345678",
            "MOV R6, 0xffffffff",
            "MOV R7, UR4",
            "UMOV UR4, 0xdeadbeef",
            "UMOV UR5, UR6",
            "SHF.L.U32 R4, R2, 0x4, R3",
            "SHF.R.U32.HI R5, R2, 0x3, R3",
            "SHF.R.S32.HI R6, R2, R3, R7",
            "USHF.L.U32.HI UR4, URZ, 0x2, UR5",
            "USHF.R.U32.HI UR6, UR4, 0x5, UR5",
            // LEA / ULEA / LOP3 / ULOP3
            "LEA R4, P0, R2, R3, 0x2",
            "LEA.HI R5, P0, R2, R3, R6, 0x1",
            "ULEA UR4, UR2, UR3, 0x2",
            "ULEA UR5, UP0, UR2, UR3, 0x3",
            "LOP3.LUT R4, R2, R3, R5, 0xf0, !PT",
            "LOP3.LUT P0, R4, R2, 0xff, R5, 0xc0, !PT",
            "ULOP3.LUT UR4, UR2, UR3, UR5, 0x80, !UPT",
            "ULOP3.LUT UP0, UR4, UR2, 0x1f, UR5, 0xfe, !UPT",
            // Comparisons & select
            "ISETP.GT.AND P0, PT, R2, R3, PT",
            "ISETP.LT.U32.AND P1, P2, R2, 0x10, PT",
            "ISETP.EQ.AND P3, PT, R2, -0x1, PT",
            "UISETP.GT.U32.AND UP0, UPT, UR4, UR5, UPT",
            "UISETP.NE.AND UP1, UPT, UR4, 0x0, UPT",
            "FSETP.GE.AND P0, PT, R2, R3, PT",
            "FSETP.LT.AND P1, PT, R2, 0.0, PT",
            "SEL R4, R2, R3, P0",
            "SEL R5, R2, 0x42, !P0",
            "USEL UR4, UR2, UR3, UP0",
            "USEL UR5, UR2, 0x7, !UP0",
            // Reuse hints (yield=1 makes .reuse visible)
            "FFMA R4, R2.reuse, R3, R5",
            "IADD3 R6, PT, PT, R2.reuse, R3.reuse, RZ",
            // MUFU / S2R / S2UR / R2UR / SHFL
            "MUFU.RCP R4, R2",
            "MUFU.EX2 R5, R2",
            "S2R R2, SR_TID.X",
            "S2R R3, SR_CTAID.X",
            "S2UR UR4, SR_CTAID.Y",
            "R2UR UR4, R2",
            "SHFL.BFLY PT, R4, R2, 0x1, 0x1f",
            // Memory (including ARI, dARI, cAI, cAURI)
            "LDG.E R4, [R2.64]",
            "LDG.E.128 R4, [R2.64+0x10]",
            "LDG.E.LTC64B P0, R4, desc[UR4][R2.64+0x10]",
            "STG.E [R2.64+0x20], R4",
            "LDS R4, [R2+0x40]",
            "LDS.128 R4, [R2+0x80]",
            "STS [R2+0x40], R4",
            "LDC R4, c[0x0][0x160]",
            "LDC.64 R4, c[0x0][0x180]",
            "LDCU UR4, c[0x0][0x160]",
            "LDCU.64 UR4, c[0x0][0x180]",
            "LDCU.64 UR4, c[0x0][UR8+0x10]",
            // Control & sync
            "BRA 0x100",
            "BRA.U UP0, 0x120",
            "BAR.SYNC.DEFER_BLOCKING 0x0",
            "NOP",
            // Non-canonical opcodes (must fail-closed to Fallback)
            "IMAD R4, R2, 0x3, R5",
            "IMAD.MOV.U32 R4, RZ, RZ, R5",
        ];

        assert!(samples.len() >= 50, "expected >= 50 test instructions");

        let mut direct_count = 0usize;
        let mut fallback_count = 0usize;

        for (i, &src) in samples.iter().enumerate() {
            let addr = (i as u32) * 16;
            let mut parsed_in = parse_sass(src, addr)
                .unwrap_or_else(|e| panic!("failed to parse sample {i} ({src}): {e:#}"));
            // Set a non-trivial control word to verify ctrl propagation too.
            parsed_in.ctrl = ControlCode {
                stall: ((i % 11) + 1) as u8,
                yield_flag: i % 2 == 0,
                write_bar: if i % 5 == 0 { 2 } else { 7 },
                read_bar: if i % 7 == 0 { 3 } else { 7 },
                wait_mask: if i % 3 == 0 { 0x05 } else { 0 },
            };
            parsed_in.hand_sched = true;

            let code = encode_instruction(&parsed_in, &table)
                .unwrap_or_else(|e| panic!("failed to encode sample {i} ({src}): {e:#}"));

            // Verify can_decode agrees with decode.
            let decoded = idx
                .decode(code, addr, &table)
                .unwrap_or_else(|e| panic!("decode failed for sample {i} ({src}): {e:#}"));
            assert!(
                idx.can_decode(code, &table),
                "can_decode returned false for decodable sample {i} ({src})"
            );

            // Build reference Instruction via printer::to_sass -> parse_sass.
            let printed = printer::to_sass(&decoded);
            let mut reference = parse_sass(&printed, addr).unwrap_or_else(|e| {
                panic!("parse_sass failed on printed {printed:?} (from {src}): {e:#}")
            });
            reference.ctrl = ControlCode {
                stall: decoded.ctrl.stall,
                yield_flag: decoded.ctrl.yield_flag,
                write_bar: decoded.ctrl.write_bar,
                read_bar: decoded.ctrl.read_bar,
                wait_mask: decoded.ctrl.wait_mask,
            };

            match idx
                .decode_to_instruction_fast(code, addr, &table)
                .unwrap_or_else(|e| panic!("fast decode failed for sample {i} ({src}): {e:#}"))
            {
                FastDecode::Direct(inst) => {
                    direct_count += 1;
                    assert!(inst.hand_sched, "hand_sched must be true ({src})");
                    assert!(inst.raw_text.is_empty(), "raw_text must be empty ({src})");
                    assert_eq!(inst.addr, reference.addr, "addr mismatch for {src} (printed: {printed})");
                    assert_eq!(inst.guard, reference.guard, "guard mismatch for {src} (printed: {printed})");
                    assert_eq!(inst.opcode, reference.opcode, "opcode mismatch for {src} (printed: {printed})");
                    assert_eq!(
                        inst.opcode_full, reference.opcode_full,
                        "opcode_full mismatch for {src} (printed: {printed})"
                    );
                    assert_eq!(
                        inst.modifiers, reference.modifiers,
                        "modifiers mismatch for {src} (printed: {printed})"
                    );
                    assert_eq!(
                        inst.operands, reference.operands,
                        "operands mismatch for {src} (printed: {printed})"
                    );
                    assert_eq!(inst.key, reference.key, "key mismatch for {src} (printed: {printed})");
                    assert_eq!(inst.ctrl, reference.ctrl, "ctrl mismatch for {src} (printed: {printed})");
                }
                FastDecode::Fallback(fb) => {
                    fallback_count += 1;
                    assert_eq!(fb.key, decoded.key);
                    assert_eq!(fb.mod_group, decoded.mod_group);
                }
            }
        }

        assert!(
            direct_count >= 75,
            "expected >= 75 Direct fast decodes, got direct={direct_count}, fallback={fallback_count}"
        );
        assert!(
            fallback_count >= 2,
            "expected non-canonical IMAD instructions to fail-closed to Fallback, got {fallback_count}"
        );

        // Fail-closed check: degenerate base_reg == 255 on dARI must NOT take Direct.
        let dari_in = parse_sass("LDG.E.LTC64B P0, R4, desc[UR4][R2.64+0x10]", 0).unwrap();
        let dari_code = encode_instruction(&dari_in, &table).unwrap();
        assert!(matches!(
            idx.decode_to_instruction_fast(dari_code, 0, &table).unwrap(),
            FastDecode::Direct(_)
        ));
        let dari_rz_code = (dari_code & !(0xFFu128 << 24)) | (0xFFu128 << 24);
        if let Ok(res) = idx.decode_to_instruction_fast(dari_rz_code, 0, &table) {
            assert!(
                matches!(res, FastDecode::Fallback(_)),
                "degenerate base_reg == 255 on dARI must fail-closed to Fallback"
            );
        }

        // Fail-closed check: NaN float immediate must NOT take Direct (printer emits QNAN).
        let fma_in = parse_sass("FFMA R4, R2, 0.5, R5", 0).unwrap();
        let fma_code = encode_instruction(&fma_in, &table).unwrap();
        let fma_nan = (fma_code & !(0xFFFF_FFFFu128 << 32)) | (0x7FC0_0000u128 << 32);
        assert!(
            matches!(
                idx.decode_to_instruction_fast(fma_nan, 0, &table).unwrap(),
                FastDecode::Fallback(_)
            ),
            "NaN float immediate must fail-closed to Fallback"
        );
    }

    #[test]
    fn can_decode_returns_false_on_undecodable_word() {
        let table = load_sm103a_table();
        let idx = table.decode_index_ref();
        // Opcode 0x0FFF does not exist in sm_103a.
        let bad = 0x0000_0000_0000_0000_0000_0000_0000_0FFF_u128;
        assert!(idx.decode(bad, 0, &table).is_err());
        assert!(!idx.can_decode(bad, &table));
    }
}
