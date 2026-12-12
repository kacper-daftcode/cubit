//! Decoder: 128-bit instruction binary → structured DecodedInst.
//!
//! Matching algorithm: for each (key, mod_group) entry in the table,
//! check if `(code & ~variable_mask) == and_base`. Since all 379 bases
//! are unique, this gives an unambiguous match.
//!
//! For performance, we build an index on the opcode bits \[15:0\] for O(1) lookup.

use crate::table::{IsaTable, Field, Extraction};
use anyhow::Result;
use std::collections::HashMap;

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
    /// Map from (and_base & 0x0FFF) -> pre-indexed candidate bucket.
    opcode_map: HashMap<u16, OpcodeBucket>,
}

struct OpcodeBucket {
    candidates: Vec<DecodeCandidate>,
    /// Indices of `candidates` where `c.row_probe` is true (avoids O(N^2) scans in fallback).
    measured_indices: Vec<u32>,
    /// True if any candidate in this opcode bucket can trigger a non-strict
    /// `select_best_candidate` rule (F2I / BRA / LEA / ULEA / ULOP3 / UPLOP3).
    has_special_select: bool,
    /// Exact strict sub-index bitmask (set in `match_mask_no_guard` of >= 85% of candidates).
    strict_sub_mask: u128,
    /// Exact strict sub-index: `(c.and_base & strict_sub_mask)` -> candidate indices.
    strict_sub_map: HashMap<u128, Vec<u32>>,
    /// Candidate indices not covered by `strict_sub_mask` (always checked during strict match).
    strict_fallback: Vec<u32>,
}

impl OpcodeBucket {
    fn from_candidates(candidates: Vec<DecodeCandidate>) -> Self {
        let measured_indices: Vec<u32> = candidates
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.row_probe.then_some(i as u32))
            .collect();
        let has_special_select = candidates.iter().any(|c| {
            c.key.starts_with("F2I")
                || c.key.starts_with("BRA")
                || c.key.starts_with("LEA_")
                || c.key.starts_with("ULEA_")
                || c.key.starts_with("ULOP3")
                || c.key.starts_with("UPLOP3")
        });

        let mut strict_sub_mask = 0u128;
        let mut strict_sub_map: HashMap<u128, Vec<u32>> = HashMap::new();
        let mut strict_fallback: Vec<u32> = Vec::new();

        if candidates.len() > 16 {
            let mut bit_counts = [0usize; 96];
            for c in &candidates {
                let m = c.match_mask_no_guard;
                for (b, cnt) in bit_counts.iter_mut().enumerate() {
                    if ((m >> b) & 1) != 0 {
                        *cnt += 1;
                    }
                }
            }
            let threshold = (candidates.len() * 85) / 100;
            for (b, &cnt) in bit_counts.iter().enumerate() {
                if cnt >= threshold {
                    strict_sub_mask |= 1u128 << b;
                }
            }
            // Bits [11:0] are already partitioned by opcode_lo16; only use strict_sub_map
            // if additional discriminating bits above bit 11 exist.
            if (strict_sub_mask & !0x0FFFu128) != 0 {
                for (i, c) in candidates.iter().enumerate() {
                    if (c.match_mask_no_guard & strict_sub_mask) == strict_sub_mask {
                        strict_sub_map
                            .entry(c.and_base & strict_sub_mask)
                            .or_default()
                            .push(i as u32);
                    } else {
                        strict_fallback.push(i as u32);
                    }
                }
            } else {
                strict_sub_mask = 0;
                strict_fallback.extend(0..candidates.len() as u32);
            }
        } else {
            strict_fallback.extend(0..candidates.len() as u32);
        }

        OpcodeBucket {
            candidates,
            measured_indices,
            has_special_select,
            strict_sub_mask,
            strict_sub_map,
            strict_fallback,
        }
    }
}

#[derive(Clone)]
struct DecodeCandidate {
    key: String,
    mod_group: String,
    and_base: u128,
    claim_forbid: Vec<crate::table::ClaimForbid>, // BUG-452 claim-guard
    match_mask: u128,              // ~variable_mask: bits that must match
    match_mask_no_guard: u128,     // match_mask & !0xF000
    and_base_strict: u128,         // and_base & match_mask_no_guard
    relaxed_mask_no_guard: u128,   // relaxed_match_mask & !0xF000
    and_base_relaxed: u128,        // and_base & relaxed_mask_no_guard
    broad_mask_no_guard: u128,     // broad_relaxed_match_mask & !0xF000
    and_base_broad: u128,          // and_base & broad_mask_no_guard
    prio3_mask_no_guard: u128,     // match_mask & !sign_bits & !0xF000
    and_base_prio3: u128,          // and_base & prio3_mask_no_guard
    no_fields: bool,
    is_mem_addr: bool,
    skip_prio3: bool,
    /// Precomputed static sort-key terms (exact mirror of legacy sort_by_key).
    score: i32,
    opaque_penalty: i32,
    plain_addr_penalty: i32,
    undiscovered_penalty: i32,
    is_bra_ii: bool,
    adjusted_len: i32,
    neg_popcount: i32,
    neg_mg_len: i32,
    free_var_mask: u128,
    field_probe_mask: u128,
    #[allow(dead_code)]
    record_count: usize,           // for disambiguation
    /// The row was verified field by field over the whole word (`_src` = `rows-<family>-…`): its mask is its fields
    /// and it fails closed on every other bit (T-24: closes the broad fallback in its neighbourhood).
    row_probe: bool,
}

fn is_skip_prio3_base(key: &str, row_probe: bool, target_sm: u32) -> bool {
    if row_probe {
        return true;
    }
    let base = key.split('_').next().unwrap_or("").split('.').next().unwrap_or("");
    let is_memlike = matches!(base,
        "LD" | "ST" |
        "LDG" | "LDL" | "LDS" | "LDC" | "LDCU" | "STG" | "STL" | "STS" |
        "ATOM" | "RED" | "ATOMG" | "REDG" | "BRA" | "BSSY" | "BSYNC" | "EXIT" | "RET" | "WARPSYNC" |
        "ATOMS" | "ARRIVES" | "PRMT" | "F2FP" | "MUFU" |
        "BAR" | "S2R" | "S2UR" | "LDSM" | "LDGSTS" | "QMMA" | "QADD4" |
        "LDGMC" | "STSM" | "IMMA" | "HMMA" | "DMMA" | "OMMA" | "IDP" |
        "USETMAXREG" | "SYNCS" | "F2I" | "F2IP" | "USHF" | "SHF" |
        "ISETP" | "UISETP" | "UIMNMX" | "UMEMSETS" | "UTMAPF" |
        "FSETP" | "UFSETP" | "LEA" | "I2IP" |
        "FADD" | "FMUL" | "FFMA" | "FMNMX" | "UFADD" | "UFMUL" | "UFFMA" | "UFSEL" |
        "I2F" | "FRND" | "FSET" | "FSEL" | "FCHK" | "MOVM"
    );
    if is_memlike {
        return true;
    }
    let is_225_armed = matches!(base,
        "NANOSLEEP" | "DEPBAR" | "LDGDEPBAR" | "ERRBAR" | "CGAERRBAR" |
        "UCGABAR" | "UTCBAR" | "BPT" | "MEMBAR" | "ACQBULK" |
        "ACQSHMINIT" | "ENDCOLLECTIVE" | "CCTL" | "YIELD" | "PREEXIT" |
        "WARPSYNC" | "ELECT" | "MATCH" | "B2R" | "CS2R" | "CS2UR" |
        "P2R" | "BREAK" | "BRX" | "CALL" | "BMOV" |
        "PLOP3" | "VIMNMX3" | "FENCE" | "VOTE" | "VOTEU" | "USETMAXREG" |
        "UGETNEXTWORKID" | "UVIRTCOUNT" | "QSPC" | "RPCMOV" | "SHFL" |
        "UBLKCP" | "UBLKPF" | "UBLKRED" | "R2P" | "R2UR" | "UP2UR" |
        "LDTM" | "STTM" | "STAS" | "STSM" | "UTCCP" | "UTMALDG" |
        "UTMAPF" | "UTMAREDG" | "UTMASTG" | "UTMACCTL" |
        "UTMACMDFLUSH" | "UTCATOMSWS" | "UTCHMMA" | "UTCIMMA" |
        "UTCQMMA" | "SULD"
    );
    if is_225_armed {
        return true;
    }
    let native_hi = target_sm == 120 && base == "IMAD";
    let sign_law_base = (target_sm == 120 && matches!(base, "BMSK" | "I2FP" | "UIADD3"))
        || base == "DSETP"
        || (matches!(target_sm, 100 | 103) && base == "VIMNMX");
    native_hi || sign_law_base
}

fn debug_decode_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("CUBIT_DEBUG_DECODE").is_some())
}

impl DecodeIndex {
    /// Build a decode index from the ISA table.
    pub fn build(table: &IsaTable) -> Self {
        let mut raw_map: HashMap<u16, Vec<DecodeCandidate>> = HashMap::new();
        let target_sm = table.target_sm();
        let guard_mask: u128 = 0xF000;
        let sign_bits: u128 = (3u128 << 62) | (3u128 << 72) | (3u128 << 74);

        // BUG-068: iterate the table in a *deterministic* order. `table.entries`
        // is a HashMap with a per-process random iteration order; candidates were
        // pushed in that order and the stable tie sort below preserved it, so
        // equal-score ties resolved differently across processes (FSETP.NEU
        // AND/XOR, FMUL.FTZ 0/0x0/UR0, HFMA2 RZ-imma, IMAD.MOV/ISETP rsd runs).
        // Sorted (key, mod_group) iteration + the terminal tiebreak make decode
        // a pure function of (table, word).
        let mut ordered: Vec<(&String, &_, &String, &_)> = Vec::new();
        for (key, ike) in &table.entries {
            // BUG-090: encode_only rows (frozen-era text compatibility) are
            // invisible to the decoder -- canonical rows own the decode
            // surface; these exist only so pinned legacy text re-encodes
            // byte-exact (silicon-proven published words).
            if ike.encode_only {
                continue;
            }
            for (mods, mg) in &ike.mod_groups {
                // BUG-092: mod-group-level encode_only retention rows are
                // likewise decode-invisible; canonical mod groups on the same
                // key own decode, the retention exists only so pinned legacy
                // '(base_key, "")' text re-encodes byte-exact.
                if mg.encode_only {
                    continue;
                }
                ordered.push((key, ike, mods, mg));
            }
        }
        ordered.sort_by(|a, b| (a.0, a.2).cmp(&(b.0, b.2)));
        for (key, _ike, mods, mg) in ordered {
            {
                // Use bits [11:0] as opcode key (bits [15:12] are predicate guard, variable)
                let opcode_lo16 = (mg.and_base & 0x0FFF) as u16;
                // A declared field occupies OPERAND bits, which are variable by definition.
                // The learned `variable_mask` can be too narrow when the training records
                // lacked operand diversity — e.g. QMMA.SF's scale-register field at [59:52]
                // only saw registers <16, so bits [59:56] looked constant and decode failed
                // for any R>=16. Treat every declared field's full bit-range as variable so
                // encode/decode round-trips for all operand values.
                let mut field_mask: u128 = 0;
                for f in &mg.fields {
                    let fm: u128 = if f.bits >= 128 { u128::MAX }
                        else { ((1u128 << f.bits) - 1) << f.shift };
                    field_mask |= fm;
                }
                let match_mask = !mg.variable_mask & !field_mask;

                // Relaxed match: also treat imm-typed field bits as variable.
                // This handles cases where the variable_mask learned from records was too
                // narrow (e.g. IMAD_R_R_II_R with a 32-bit immediate where some bits
                // appeared constant in training data but aren't truly constant).
                let mut imm_extra_mask: u128 = 0;
                for f in &mg.fields {
                    // Treat imm-like, sub-register, AND flag fields as variable in the relaxed mask.
                // These may be missing from variable_mask when training data lacked diversity.
                let is_imm = matches!(f.extraction,
                        crate::table::Extraction::Imm
                        | crate::table::Extraction::ImmShr(_)
                        | crate::table::Extraction::ImmDec
                        | crate::table::Extraction::ImmDecU32
                        | crate::table::Extraction::F32
                        | crate::table::Extraction::F16
                        | crate::table::Extraction::F16d
                        | crate::table::Extraction::F64hi
                        | crate::table::Extraction::F32Cast
                        // Sub-register fields for address expressions
                        | crate::table::Extraction::SubR(_)
                        | crate::table::Extraction::SubUR(_)
                        | crate::table::Extraction::SubImm(_)
                        | crate::table::Extraction::SubImmS24(_)
                        | crate::table::Extraction::SubRShr(_, _)
                        | crate::table::Extraction::SubURShr(_, _)
                        | crate::table::Extraction::SubImmShr(_, _)
                        | crate::table::Extraction::SubImmShrU(_, _)
                        );
                    if is_imm {
                        let fm: u128 = if f.bits >= 128 { u128::MAX }
                            else { ((1u128 << f.bits) - 1) << f.shift };
                        imm_extra_mask |= fm;
                    }
                }
                let relaxed_match_mask = match_mask & !imm_extra_mask;

                // For entries with very few variable bits (likely learned from a single record
                // or small corpus), also build a broad relaxed mask that treats all standard
                // register slots as variable. This handles InsKeys like LDL_R_ARI::LU where
                // the variable_mask covers almost nothing because all training records had
                // the same register values.
                let std_reg_mask: u128 = (0xFF_u128 << 16)   // Rd [23:16]
                    | (0xFF_u128 << 24)  // Ra [31:24]
                    | (0xFFFFFFFF_u128 << 32)  // Rb/imm [63:32]
                    | (0xFF_u128 << 64); // Rc [71:64]
                let _ = std_reg_mask; // used below in broad_relaxed_match_mask
                let broad_relaxed_match_mask = relaxed_match_mask & !std_reg_mask;

                // Derived sm_103a tables AND the corpus' scheduling words into
                // the high32 of and_base (e.g. mode bits 113..115), but decode()
                // strips code's upper32 before matching. Strip and_base too, so
                // the strict mask compare is over operand/opcode bits only.
                let and_base = mg.and_base & !(0xFFFFFFFF_u128 << 96);
                let match_mask_no_guard = match_mask & !guard_mask;
                let and_base_strict = and_base & match_mask_no_guard;
                let relaxed_mask_no_guard = relaxed_match_mask & !guard_mask;
                let and_base_relaxed = and_base & relaxed_mask_no_guard;
                let broad_mask_no_guard = broad_relaxed_match_mask & !guard_mask;
                let and_base_broad = and_base & broad_mask_no_guard;
                let prio3_mask_no_guard = match_mask & !sign_bits & !guard_mask;
                let and_base_prio3 = and_base & prio3_mask_no_guard;
                let no_fields = mg.fields.is_empty();
                let is_mem_addr = (key.contains("_ARI") || key.contains("_AI")
                    || key.contains("dARI") || key.contains("ARURI"))
                    && !mg.row_probe
                    && !matches!(key.as_str(), "REDG_ARURI_R" | "REDG_ARURI64_R");
                let skip_prio3 = is_skip_prio3_base(key, mg.row_probe, target_sm);
                let score = key_field_consistency_score(key, mods, table);
                let opaque_penalty = mg.fields.iter().any(|f| {
                    matches!(f.extraction, crate::table::Extraction::OpaqueModifier)
                }) as i32;
                let is_global_mem = key.starts_with("LDG") || key.starts_with("STG")
                    || key.starts_with("LDGSTS") || key.starts_with("ATOMG")
                    || key.starts_with("REDG");
                let plain_addr_penalty: i32 = if !is_global_mem
                    || key.contains("dARI") || key.contains("dAI") {
                    0
                } else if key.contains("_ARI") || key.contains("_AI") {
                    1
                } else {
                    0
                };
                let has_undiscovered = key.ends_with("_?")
                    || key.contains("_?_")
                    || key.contains("_II_?");
                let has_excess_trailing = key.contains("_II_II_UR")
                    || key.contains("_II_UR")
                    || key.contains("_UR_II")
                    || key.contains("_II_II_?")
                    || key.contains("_R_II_?")
                    || key.contains("_P_II_II");
                let undiscovered_penalty: i32 = if has_undiscovered { 50 }
                    else if has_excess_trailing { 30 }
                    else { 0 };
                let is_bra_ii = key.starts_with("BRA_II");
                let bonus: i32 = if score >= 3 { 10 } else { 0 };
                let adjusted_len = key.len() as i32 - bonus;
                let neg_popcount = -(match_mask.count_ones() as i32);
                let neg_mg_len = -(mods.len() as i32);
                let free_var_mask = mg.variable_mask & !field_mask;
                let field_probe_mask = field_mask & !mg.variable_mask & !(0xFFFFFFFF_u128 << 96);

                let c = DecodeCandidate {
                    key: key.clone(),
                    mod_group: mods.clone(),
                    and_base,
                    claim_forbid: mg.claim_forbid.clone(),
                    match_mask,
                    match_mask_no_guard,
                    and_base_strict,
                    relaxed_mask_no_guard,
                    and_base_relaxed,
                    broad_mask_no_guard,
                    and_base_broad,
                    prio3_mask_no_guard,
                    and_base_prio3,
                    no_fields,
                    is_mem_addr,
                    skip_prio3,
                    score,
                    opaque_penalty,
                    plain_addr_penalty,
                    undiscovered_penalty,
                    is_bra_ii,
                    adjusted_len,
                    neg_popcount,
                    neg_mg_len,
                    free_var_mask,
                    field_probe_mask,
                    record_count: 0,
                    row_probe: mg.row_probe,
                };
                // The opcode map key uses and_base bits [11:0], but declared
                // fields may own some of those bits (e.g. UTCHMMA dsel2@10):
                // real instructions then carry different opcode-key values and
                // would INDEX-MISS entirely. Register the candidate under every
                // key variant reachable by toggling field-owned bits < 12.
                let fm12 = field_mask & 0x0FFF;
                let varbits: Vec<u32> = (0..12).filter(|b| (fm12 >> b) & 1 == 1).collect();
                if !varbits.is_empty() && varbits.len() <= 8 {
                    let base12 = opcode_lo16 & !fm12 as u16;
                    for comb in 0u32..(1u32 << varbits.len()) {
                        let mut k = base12;
                        for (i, b) in varbits.iter().enumerate() {
                            if (comb >> i) & 1 == 1 { k |= 1 << b; }
                        }
                        raw_map.entry(k).or_default().push(c.clone());
                    }
                } else {
                    raw_map.entry(opcode_lo16).or_default().push(c);
                }
            }
        }

        let opcode_map = raw_map
            .into_iter()
            .map(|(k, v)| (k, OpcodeBucket::from_candidates(v)))
            .collect();
        DecodeIndex { opcode_map }
    }

    /// Decode a 128-bit instruction.
    pub fn decode(&self, code: u128, addr: u32, table: &IsaTable) -> Result<DecodedInst> {
        // Strip upper32 (scheduling + mode bits) for matching.
        // SM120 upper32 contains only scheduling/mode/reuse — no opcode encoding.
        let sched_mask: u128 = 0xFFFFFFFF_u128 << 96;
        let code_clean = code & !sched_mask;

        // Look up by opcode bits [15:0]
        // Use bits [11:0] as opcode key (bits [15:12] are predicate guard)
        let opcode_lo16 = (code_clean & 0x0FFF) as u16;
        let bucket = self.opcode_map.get(&opcode_lo16)
            .ok_or_else(|| anyhow::anyhow!("no instruction matches opcode 0x{:04x}", opcode_lo16))?;
        let candidates = &bucket.candidates;

        // Fast exact strict match pass via precomputed strict sub-index.
        // Whenever any strict (priority 0) match exists and the opcode bucket contains
        // no non-strict special-select keys (F2I/BRA/LEA/ULEA/ULOP3/UPLOP3), no priority
        // 1/2/3 candidate can ever win disambiguation — skipping the full bucket scan.
        let mut matches: Vec<(&DecodeCandidate, u8)> = Vec::new();
        if !bucket.has_special_select {
            if bucket.strict_sub_mask != 0 {
                if let Some(idxs) = bucket.strict_sub_map.get(&(code_clean & bucket.strict_sub_mask)) {
                    for &idx in idxs {
                        let c = &candidates[idx as usize];
                        if (code_clean & c.match_mask_no_guard) == c.and_base_strict
                            && (c.claim_forbid.is_empty() || !c.claim_forbid.iter().any(|cf| cf.rejects(code)))
                        {
                            matches.push((c, 0u8));
                        }
                    }
                }
            }
            for &idx in &bucket.strict_fallback {
                let c = &candidates[idx as usize];
                if (code_clean & c.match_mask_no_guard) == c.and_base_strict
                    && (c.claim_forbid.is_empty() || !c.claim_forbid.iter().any(|cf| cf.rejects(code)))
                {
                    matches.push((c, 0u8));
                }
            }
        }

        // Full priority 0..3 fallback when no strict match fired (or bucket has special-select rules).
        if matches.is_empty() {
            let std_slots: u128 = (0xFF_u128 << 16) | (0xFF_u128 << 24) | (0xFFFFFFFF_u128 << 32) | (0xFF_u128 << 64);
            let sign_bits: u128 = (3u128 << 62) | (3u128 << 72) | (3u128 << 74);
            let near_measured_idxs: Vec<u32> = bucket.measured_indices.iter().copied().filter(|&mi| {
                let m = &candidates[mi as usize];
                ((code_clean ^ m.and_base) & m.match_mask_no_guard & !std_slots).count_ones() <= 1
            }).collect();
            let near_measured = !near_measured_idxs.is_empty();

            for c in candidates {
                if !c.claim_forbid.is_empty() && c.claim_forbid.iter().any(|cf| cf.rejects(code)) {
                    continue;
                }
                if (code_clean & c.match_mask_no_guard) == c.and_base_strict {
                    matches.push((c, 0u8));
                    continue;
                }
                if (code_clean & c.relaxed_mask_no_guard) == c.and_base_relaxed {
                    matches.push((c, 1u8));
                    continue;
                }
                if (c.no_fields || c.is_mem_addr) && (c.row_probe || !near_measured) {
                    if (code_clean & c.broad_mask_no_guard) == c.and_base_broad {
                        matches.push((c, 2u8));
                        continue;
                    }
                }
                if near_measured && !c.row_probe {
                    let departs = near_measured_idxs.iter().any(|&mi| {
                        let m = &candidates[mi as usize];
                        let d = (code_clean ^ m.and_base) & m.match_mask_no_guard;
                        (code_clean ^ c.and_base) & d & c.match_mask != 0
                    });
                    let bakes_missing = c.and_base & !code_clean & sign_bits & c.match_mask != 0;
                    if departs || bakes_missing {
                        continue;
                    }
                }
                if !c.skip_prio3 && (code_clean & c.prio3_mask_no_guard) == c.and_base_prio3 {
                    matches.push((c, 3u8));
                }
            }
        }

        if matches.is_empty() {
            return Err(anyhow::anyhow!(
                "no instruction matches code 0x{:032x} at opcode 0x{:04x}",
                code_clean,
                opcode_lo16
            ));
        }

        let dbg = debug_decode_enabled();
        let matched = if matches.len() == 1 && !dbg {
            matches[0].0
        } else {
            let bra_p_active = ((code_clean >> 87) & 0x7) != 0x7 || ((code_clean >> 90) & 1) != 0;
            let cand_nums = |c: &DecodeCandidate, priority: u8| -> [i64; 12] {
                let is_negative = c.score < 0;
                let bra_p_penalty: i32 = if c.is_bra_ii && bra_p_active { 5 } else { 0 };
                let unexplained_var = ((code_clean ^ c.and_base) & c.free_var_mask).count_ones() as i32;
                let field_ab_disagree = ((code_clean ^ c.and_base) & c.field_probe_mask).count_ones() as i32;
                let neg_andbase_in_code = -(((c.and_base & code_clean).count_ones()) as i32);
                [
                    priority as i64,
                    is_negative as i64,
                    c.opaque_penalty as i64,
                    c.plain_addr_penalty as i64,
                    (c.undiscovered_penalty + bra_p_penalty) as i64,
                    unexplained_var as i64,
                    c.adjusted_len as i64,
                    -c.score as i64,
                    field_ab_disagree as i64,
                    neg_andbase_in_code as i64,
                    c.neg_popcount as i64,
                    c.neg_mg_len as i64,
                ]
            };
            let mut keyed: Vec<(&DecodeCandidate, [i64; 12])> = matches
                .into_iter()
                .map(|(c, prio)| {
                    let nums = cand_nums(c, prio);
                    if dbg {
                        eprintln!("CAND {:?} prio={:?} tup={:?}", (&c.key, &c.mod_group), prio, (&nums, &c.key, &c.mod_group));
                    }
                    (c, nums)
                })
                .collect();
            keyed.sort_by(|(ca, na), (cb, nb)| {
                na.cmp(nb)
                    .then_with(|| ca.key.cmp(&cb.key))
                    .then_with(|| ca.mod_group.cmp(&cb.mod_group))
            });
            let ordered_matches: Vec<&DecodeCandidate> = keyed.into_iter().map(|(c, _)| c).collect();
            select_best_candidate(&ordered_matches, code_clean, table)
                .ok_or_else(|| anyhow::anyhow!("no instruction matches code 0x{:032x} at opcode 0x{:04x}", code_clean, opcode_lo16))?
        };

        // Get the entry from the table
        let entry = table.get(&matched.key, &matched.mod_group)
            .ok_or_else(|| anyhow::anyhow!("table entry not found for {}::{}", matched.key, matched.mod_group))?;

        // BUG-362a, closed on silicon 2026-11-03. nvdisasm (13.1 and 13.3) refuses every F2I
        // word with a reuse bit [124:122] set ("Opclass 'f2i_...', undefined value for table
        // 'TABLES_opex_0'": the opex value is the reuse/yield byte), and from 2026-09 to
        // 2026-11-03 the decoder treated that as a legality verdict and refused the whole F2I
        // lattice with any reuse bit set (BUG-362/363/380/390/403, a ~130-row match list that
        // lived here). The silicon arm answered on 2026-11-03 (T/gpu probes `f2i_reuse_362a_b122/
        // b123/b124`, 4x RTX PRO 6000 Server Edition, test host, 18:05Z): a cubit-assembled kernel
        // executing `F2I.U64.F64.TRUNC R6, R4` with bit 122, 123 or 124 set stores the plain result
        // (0xe8d4a51000 for 1e12); no launch error. nvdisasm is a text oracle, not the legality
        // oracle: the reuse bits are register-cache hints that F2I ignores, as on every other
        // opcode. The words decode like any other word; the bit of the slot the source occupies
        // (123 for the [39:32] slot F2I reads) prints as `.reuse` through the generic sideband and
        // re-encodes bit-exact, the bits of slots F2I has no operand in are text-inert and ride
        // the `!rsd` residue of the frozen path like every other text-inert bit.
        // Evidence: tests/fixtures/sm120_f2i_reuse_362a_nvdisasm.jsonl (both nvdisasm verdicts,
        // the silicon verdict per word), tests/sm120_f2i_reuse_362a.rs; docs/KNOWN_ISSUES.md A12.

        // Extract fields
        let mut fields = Vec::with_capacity(entry.fields.len());
        for f in &entry.fields {
            let mask = if f.bits >= 64 { u64::MAX } else { (1u64 << f.bits) - 1 };
            // Fields are extracted from the FULL word (not code_clean, which has
            // bits [127:96] stripped): reuse/pred fields live at 122..124 and would
            // otherwise decode as constant 0 (lost in decode->text->encode).
            let value = ((code >> f.shift) as u64) & mask;
            let name = field_name(f);
            let extraction = extraction_name(&f.extraction);
            fields.push(DecodedField {
                name, shift: f.shift, bits: f.bits, value,
                token_idx: f.token_idx, extraction,
            });
        }

        // BUG-271: b86 '.H0_NH1' is the third bit of a tok3 hsel-suffix window
        // on the armed rows (imm family [82:81]+b86; sm121a BF16_V2 hosts
        // [61:60]+b86; era opmod:H0_NH1@86 rows armed by the same law).
        // arb271 x4 models: window values 5..7 (b86 set with nonzero hsel) are
        // vendor '.INVALID{5,6,7}' markers, never legal text. Fail closed
        // (decode hole; 282-INVALID3 doctrine) instead of printing a garbage
        // double-suffix operand. Corpus exposure measured ZERO for every armed
        // surface (routex271 FULL 2,406-cubin battery; the 32 pre-armed era
        // R4-row words all carry hsel=0).
        for hf in fields
            .iter()
            .filter(|f| f.value != 0 && (f.extraction == "h0nh1" || f.extraction == "opmod:H0_NH1"))
        {
            let tok = hf.token_idx;
            if fields
                .iter()
                .any(|f| f.extraction == "hsel" && f.token_idx == tok && f.value != 0)
            {
                return Err(anyhow::anyhow!(
                    "vendor-INVALID b86/hsel window combo at tok{} (code 0x{:032x})",
                    tok, code
                ));
            }
        }

        // Generic ALU register abs/neg bits — exact inverse of the encoder's generic
        // path (encoder.rs ~line 79): for an ALU op whose table entry has NO field-level
        // abs/neg for an operand, the modifier lives at fixed bits
        //   62 = abs Rb, 63 = neg Rb, 72 = neg Ra, 73 = abs Ra.
        // Without this, the decoder drops e.g. `-Rb` on FFMA/FADD/FMUL/HMMA/... and the
        // round-trip loses bit 62/63/72/73 (the single biggest lo64 fidelity gap).
        {
            let base_op = matched.key.split('_').next().unwrap_or("")
                .split('.').next().unwrap_or("");
            let is_alu = !matches!(base_op,
                "LDG" | "LDL" | "LDS" | "LDC" | "LDCU" | "STG" | "STL" | "STS" |
                "ATOM" | "RED" | "BRA" | "BSSY" | "BSYNC" | "EXIT" | "RET" |
                // BUG-224: SYNCS has no sign-modifiable register operands
                // (state dst / address uses); the generic neg arm polluted
                // SYNCS.CCTL decodes with a phantom neg@72 field (arb224).
                "BAR" | "S2R" | "S2UR" | "LDSM" | "LDGSTS" | "SYNCS" | "QMMA" |
                // QADD4 names every legal sign explicitly; do not invent Rb signs.
                "QADD4" |
                // BUG-282: I2IP has no sign-modifiable register operands -
                // vendor x4 prints b62/b63 text-inert across the family
                // (arb282 E2: plain / regs payloads / with-suffix combos).
                // The generic post-pass printed ghost '-Rb'/'|Rb|' =
                // vendor-WRONG. b73 stays table-side (vm don't-care bit;
                // 275-kand opaque 2-bit enum [73:72] on tok4).
                "I2IP" |
                // BUG-281: I2I (2-op .SAT family on the 0x238 lattice) has
                // no sign-modifiable register operands either -- arb281
                // x4 models print b62/b63/b72/b73 text-INERT there
                // (singles + guard/payload compositions). The ghost arm
                // printed '-R38'/'|R38|' for b72/b73 = vendor-WRONG.
                "I2I" |
                // BUG-283: MOVM has no sign-modifiable register operands --
                // arb283 D x4 models print b62/b63/b72/b73 text-INERT on the
                // 0x23a MT88 lane (b74/b75 + b78/b79 = the [79:75] sub-op
                // name-space, armed care-side). The post-graft lane row is
                // strict-matched on the inert band, so the ghost post-pass
                // printed '-R0' (b72) / '|R0|' (b73) = vendor-WRONG (measured
                // on the canonical-1beab0f tables pre-arm). Fail closed.
                "MOVM" |
                // BUG-308: F2I/F2IP/USHF sign-window bits carry family law
                // (type S/U idx b72, USHF size/W b73..b75, F2IP hsel-H1 b72 /
                // .RELU b75; b62/b63/b73 vendor-inert on F2IP) -- arb308 x4
                // models on the full measure308b mint census. Corpus
                // exposure ZERO (census308 x4 legs: no claimed word prints a
                // ghost sign). Field-carried era F2I.*_R_R rows (neg@63/
                // abs@62 tok2, vendor-parity) are bit_covered and never pass
                // through here. Fail closed on the bare ghost glyphs.
                "F2I" | "F2IP" | "USHF" |
                // wave 11 (2026-11-04): IDP carries the type selector [74:73],
                // the 2A form selector b76 and the illegal b77 in the very
                // window this post-pass reads as sign modifiers, and it has no
                // sign-modifiable register operand at all: nvdisasm 13.4 over
                // all 256 values of [79:72] prints `|Ra|`/`-Ra` for NONE of
                // them (the only modifier it ever prints is `-Rc` from b75,
                // now a neg field on the row). Without the arm, b72 rendered a
                // ghost `-R15` -- measured on the enum sweep fixture.
                "IDP"
            );
            // BUG-225: same census-driven family as the prio-3 gate above —
            // control/sync + tmem/tensor bases have no sign-modifiable
            // register operands; the generic neg/abs post-pass printed
            // phantom modifiers on absorbed words (R2UR `-UR4`, ELECT
            // `-URZ`/`|URZ|`, B2R `!P0` at b72 — all bogus; census
            // prio3_same_glyphjunk class). Corpus exposure of the prio-3
            // path is measured zero for these bases x3 tables.
            let is_225_armed = matches!(base_op,
                "NANOSLEEP" | "DEPBAR" | "LDGDEPBAR" | "ERRBAR" | "CGAERRBAR" |
                "UCGABAR" | "UTCBAR" | "BPT" | "MEMBAR" | "ACQBULK" |
                "ACQSHMINIT" | "ENDCOLLECTIVE" | "CCTL" | "YIELD" | "PREEXIT" |
                "WARPSYNC" | "ELECT" | "MATCH" | "B2R" | "CS2R" | "CS2UR" |
                "P2R" | "BREAK" | "BRX" | "CALL" | "BMOV" | "PLOP3" | "VIMNMX3" |
                "UGETNEXTWORKID" | "UVIRTCOUNT" | "QSPC" | "RPCMOV" | "SHFL" |
                "UBLKCP" | "UBLKPF" | "UBLKRED" | "R2P" | "R2UR" | "UP2UR" |
                "LDTM" | "STTM" | "STAS" | "STSM" | "UTCCP" | "UTMALDG" |
                "UTMAPF" | "UTMAREDG" | "UTMASTG" | "UTMACCTL" |
                "UTMACMDFLUSH" | "UTCATOMSWS" | "UTCHMMA" | "UTCIMMA" |
                "UTCQMMA" | "SULD");
            // BMSK's generic sign band is text-inert on native SM120.
            // Global109 is schedule yield, never arithmetic negation.
            // IMAD on SM120: no ghost signs on any group (session T-20, 2026-11-08 -- NEEDS 53: bit 72 is
            // compute-inert on sm_120 silicon and text-inert for nvdisasm on every IMAD form; 62 / 63 text-inert,
            // 73 = `.U32`). The measured rows carry the real `-Rc` / `-URc` signs as fields (printed by the field
            // path); the `.HI` groups were excluded since T-17 (`tests/sm120_oracle_semantics.rs`).
            let native_hi = table.target_sm() == 120 && base_op == "IMAD";
            let sign_law_base = table.target_sm() == 120 && matches!(base_op, "BMSK" | "I2FP");
            if is_alu && !(is_225_armed || native_hi || sign_law_base) {
                // BUG-392: derive operand types from the robust key parser
                // (parse_ins_key_op_types), not a naive split('_').skip(1):
                // multi-component dotted prefixes ('HFMA2.BF16_V2.RELU_*',
                // 'F2FP.*PACK_AB_*', 'DMMA.8x8x4_P0_*') left a non-op head
                // component ('V2.RELU'/'AB'/'P0') as fake op-type[0], so
                // ghost ra/rb token indices shifted by one and sign bits
                // (neg@63/abs@62/neg@72/abs@73) were PRINTED ON THE WRONG
                // OPERAND = silent wrong-text decode of vendor-legal words
                // (extent392: 230/532 probes MISS on the BF16_V2 dotted
                // family, x4 legs; sweep392f for full inventory).
                let optypes_v = parse_ins_key_op_types(&matched.key);
                let optypes: Vec<&str> =
                    optypes_v.iter().map(String::as_str).collect();
                let skip_preds = optypes.iter().take_while(|t| **t == "P" || **t == "UP").count();
                // BUG-392b: ghost signs only ever attach to REGISTER-class
                // source slots. On II/FI-typed slots the sign bits are
                // immediate payload (vendor re-reads them inside the imm,
                // e.g. HFMA2.BF16_V2 II family '+INF'/'-1'), never operand
                // signs -- the ghost glyph '|R128|' there = silent wrong.
                let reg_class = |tok: i32| -> bool {
                    if tok < 1 {
                        return false;
                    }
                    let idx = (tok - 1) as usize; // tok1 -> optypes[0]
                    matches!(optypes.get(idx), Some(&"R") | Some(&"UR") | Some(&"SR"))
                };
                // Token indexing mirrors the encoder (ra_idx/rb_idx there), including
                // the predicate-dest offset: [..P, Ra, Rb..] — Ra = ops[skip_preds].
                // (Previously skip+2/skip+3, off-by-one for _P_/_P_P_-prefixed keys —
                // FSETP/DSETP raise/abs then landed on the adjacent operand.)
                let dest_is_reg = optypes.first().map(|t| *t == "R" || *t == "UR").unwrap_or(false);
                let ra_tok = if dest_is_reg { (skip_preds + 2) as i32 } else { (skip_preds + 1) as i32 };
                let rb_tok = if dest_is_reg { (skip_preds + 3) as i32 } else { (skip_preds + 2) as i32 };
                // A table field already covers this bit (immediate, named modifier, …) —
                // leave it to that field (mirrors encoder's has_field_* guard + avoids
                // double-decoding an immediate bit as a sign flag).
                let bit_covered = |bit: u64| entry.fields.iter()
                    .any(|f| (f.shift as u64) <= bit && bit < (f.shift as u64) + f.bits as u64);
                let mut add = |bit: u64, tok: i32, ext: &str| {
                    // Skip bits baked into the modgroup's and_base: those are constant
                    // variant identity bits, not a per-instruction sign modifier.
                    let baked = ((matched.and_base >> bit) & 1) == 1;
                    if (code_clean >> bit) & 1 == 1 && !baked && !bit_covered(bit) {
                        fields.push(DecodedField {
                            name: ext.to_string(), shift: bit as u32, bits: 1, value: 1,
                            token_idx: tok, extraction: ext.to_string(),
                        });
                    }
                };
                // BUG-458b: F2FP family ghost-sign synthesis is vendor-WRONG
                // (arb458bf law x4 AGREE EVERY: b62/b63/b72/b73 inert; b73
                // REFUSE-side handled table-side by claim_forbid; b72 on
                // MERGE_C-semantic forms = real '.H1' selector, D-h1 item,
                // legacy glyph kept there). Suppress per bit via table arm.
                let f2fp_arm = |bit: u32| crate::table::f2fp_sign_arm(&matched.key, &matched.mod_group, bit);
                if reg_class(rb_tok) {
                    // BUG-505b FLIP-B (GHOST62-505A): vendor NEVER prints
                    // abs bars on the VIADD family (arb505b_law 171 sond x4;
                    // 16 ghost sondy {62,63,72} x fmt{0,3} x2 nogi era --
                    // b62 = ghost '|R|'/'|UR|'; b63 '-UR' / b72 neg stay:
                    // real vendor signs era). Suppress b62 synth via arm.
                    if !f2fp_arm(63) { add(63, rb_tok, "neg"); }
                    if !f2fp_arm(62) && !crate::table::viadd_sign_arm(&matched.key, 62) {
                        add(62, rb_tok, "abs");
                    }
                }
                if reg_class(ra_tok) {
                    if !f2fp_arm(72) { add(72, ra_tok, "neg"); }
                    // BUG-419: b73 is vendor-INERT on the HADD2 `.F32`
                    // 3-token dotted rows (0x430 FI FI frame; arb419
                    // A.F32.bit73 x4 models: no `|Ra|` print) -- block the
                    // generic synth there.
                    if !crate::table::hadd2_f32_abs_inert(&matched.key, code_clean) && !f2fp_arm(73) {
                        add(73, ra_tok, "abs");
                    }
                }
            }
        }

        // Decode scheduling
        let ctrl_bits = ((code >> (64 + 41)) & 0x1FFFF) as u32;
        let ctrl = scheduling_decode::DecodedCtrl {
            stall: (ctrl_bits & 0xF) as u8,
            yield_flag: (ctrl_bits >> 4) & 1 != 0,
            write_bar: ((ctrl_bits >> 5) & 0x7) as u8,
            read_bar: ((ctrl_bits >> 8) & 0x7) as u8,
            wait_mask: ((ctrl_bits >> 11) & 0x3F) as u8,
        };

        let opcode = {
            let parts: Vec<&str> = matched.key.split('_').collect();
            let mut op_parts: Vec<&str> = Vec::new();
            for part in &parts {
                if OP_TYPES.contains(part) {
                    // "_B" right after a (UN)PACK opcode is a lane suffix
                    // (F2FP...PACK_B / UNPACK_B), not a Barrier operand.
                    let pack_b = *part == "B"
                        && op_parts.last().is_some_and(|p| p.ends_with("PACK"));
                    if !pack_b { break; }
                }
                op_parts.push(part);
            }
            if op_parts.is_empty() { parts[0].to_string() } else { op_parts.join("_") }
        };

        Ok(DecodedInst {
            key: matched.key.clone(),
            mod_group: matched.mod_group.clone(),
            opcode,
            fields,
            ctrl,
            raw_code: code,
            addr,
            ef_flags: table.ef_flags,
        })
    }
}

/// Recompute the prio-0 strict mask-match for a candidate (as in decode()'s
/// candidate filter). Used by select_best_candidate fallbacks: a heuristic may
/// only swap `first` for an alternative that ALSO strictly matches the word —
/// never for a weaker relaxed/prio3 match (e.g. DSETP AND,LT [prio0] must not
/// be displaced by LT,OR [prio3] through the trailing-pred heuristic).
fn cand_strict(c: &DecodeCandidate, code_clean: u128) -> bool {
    let guard_mask: u128 = 0xF000;
    (code_clean & c.match_mask & !guard_mask) == (c.and_base & c.match_mask & !guard_mask)
}

/// Select the best matching candidate from a sorted list.
///
/// The sorted list already prefers shorter keys. This function applies one additional
/// heuristic: if the first candidate has a variable output-predicate operand but the
/// actual predicate value in the instruction is PT (7 = always true / no predicate),
/// try to find a candidate without the output-predicate operand instead.
fn select_best_candidate<'a>(
    matches: &[&'a DecodeCandidate],
    code_clean: u128,
    table: &IsaTable,
) -> Option<&'a DecodeCandidate> {
    let first = matches.first()?;

    // BUG-363: F2I R_UR harvest rows (UR-src sisters) claim the SAME window as
    // the _R_R keyed era rows on the shared FTZ lanes (`F2I_R_UR::FTZ,NTZ` /
    // `FTZ,NTZ,TRUNC,U32` x `F2I.FTZ[.U32[.TRUNC]].NTZ_R_R` on sm120/121a --
    // lane 0xf0 row pairs a live reg@16 dst with a ureg src, so the generic
    // score bonus routes R-sourced words to the UR print). nvdisasm's
    // canonical display on the shared window is the R form (arb341b G/H +
    // arb363, x4 models AGREE on every lane): when BOTH the _R_UR harvest row
    // and a _R_R keyed row match, prefer the _R_R row. Words authored through
    // the UR row still re-derive the same bits (shared window), so the UR
    // text path stays encodable; decode is vendor-true.
    if matches
        .iter()
        .any(|c| c.key.starts_with("F2I") && c.key.ends_with("_R_UR"))
    {
        if let Some(rr) = matches
            .iter()
            .copied()
            .find(|c| c.key.starts_with("F2I") && c.key.ends_with("_R_R"))
        {
            return Some(rr);
        }
    }

    // BRA mode is encoded in bits[33:32]: 0=plain, 1=U, 2=DIV, 3=CONV.
    // Broad legacy entries mask these bits and can otherwise outrank the
    // explicit dotted-opcode records by key length.
    if matches.iter().any(|candidate| candidate.key.starts_with("BRA")) {
        let mode_name = match (code_clean >> 32) & 0x3 {
            1 => Some("U"),
            2 => Some("DIV"),
            3 => Some("CONV"),
            _ => None,
        };
        let explicit_mode = |candidate: &DecodeCandidate, expected: &str| {
            candidate.key.split('_').next().unwrap_or("").split('.').skip(1)
                .any(|modifier| modifier == expected)
        };
        let grouped_mode = |candidate: &DecodeCandidate, expected: &str| {
            candidate.mod_group.split(',').any(|modifier| modifier.trim() == expected)
        };

        if let Some(expected) = mode_name {
            if let Some(candidate) = matches.iter().copied()
                .find(|candidate| explicit_mode(candidate, expected)) {
                return Some(candidate);
            }
            if let Some(candidate) = matches.iter().copied()
                .find(|candidate| grouped_mode(candidate, expected)) {
                return Some(candidate);
            }
        } else if let Some(candidate) = matches.iter().copied().find(|candidate| {
            !["U", "DIV", "CONV"].iter()
                .any(|mode| explicit_mode(candidate, mode) || grouped_mode(candidate, mode))
        }) {
            return Some(candidate);
        }
    }

    // Check if the first candidate has an OUTPUT predicate field (shift 80-85, tok 1-3).
    // This handles P-prefix InsKeys like LOP3_P_... where PT means "no pred result".
    // Deliberately exclude trailing pred fields (shift > 85) like IMAD_R_R_R_R's
    // pred@shift=87, which is NOT an output pred and shouldn't trigger this fallback.
    if let Some(entry) = table.get(&first.key, &first.mod_group) {
        for f in &entry.fields {
            if f.token_idx >= 1 && f.token_idx <= 3
                && f.shift >= 80 && f.shift <= 85
                && matches!(f.extraction, crate::table::Extraction::Pred
                        | crate::table::Extraction::UPred | crate::table::Extraction::PredInv4)
            {
                let mask = (1u64 << f.bits) - 1;
                let pred_val = ((code_clean >> f.shift) as u64) & mask;
                // PT = 7 for 3-bit pred, or 63/127 for wider pred
                let pt_val = mask; // all 1s = PT
                if pred_val == pt_val {
                    // The instruction has no real output predicate.
                    // Try to find a matching candidate without an output-pred operand.
                    for alt in matches {
                        if !cand_strict(alt, code_clean) { continue; }
                        if key_root(&alt.key) != key_root(&first.key) { continue; } // BUG-007
                        // BUG-012: underdiscovered `_?` keys have incomplete field
                        // coverage — diverting to them drops/halves operands (SHFL.BFLY
                        // dst [23:16] printed as [24:17], imm slot lost, phantom UR0).
                        if alt.key.ends_with("_?") || alt.key.contains("_?_") { continue; }
                        if !key_has_output_pred_field(&alt.key, &alt.mod_group, table) {
                            return Some(alt);
                        }
                    }
                }
                break; // Only check the first output-pred field
            }
        }
    }

    // BUG-083: the former "SHL disambiguation" (Rc==RZ => prefer mg SHL) was a
    // category error: plain `IMAD Rd, Rs, imm, RZ` (bit73=1, signed-id bit) also
    // carries Rc=RZ and was hijacked into `IMAD.SHL.U32 ... |Ra|` (4,080 uniq in
    // the 2049-cubin vendor census). SHL vs plain is fully decided by the row
    // masks (SHL,U32 requires bit73=0; '' requires bit73=1, prio0 beats the
    // sign-tolerant prio3 on ''), so no override is needed here.

    // Trailing pred disambiguation: if the instruction has a non-PT/non-!PT trailing
    // predicate at bits[90:87], prefer candidates with an explicit field covering those bits.
    // "Trailing" means shift in [87, 90] range (distinct from output pred at bits[83:81]).
    let trailing_pred_bits = (code_clean >> 87) & 0xF;  // 4 bits at [90:87]
    if trailing_pred_bits != 0x7 && trailing_pred_bits != 0xF {
        // If `first` already decodes a pred field on its LAST operand token
        // (any shift — e.g. SM103a DSETP AND,LT carries the combine pred at
        // [22:19], not [90:87]), nothing is lost: do not divert to a sibling
        // (e.g. LT,OR) just because it has a literal [90:87] field.
        let first_explains_trailing = table.get(&first.key, &first.mod_group)
            .map(|e| {
                let last_tok = parse_ins_key_op_types(&first.key).len() as i32;
                e.fields.iter().any(|f| {
                    f.token_idx >= last_tok
                        && matches!(f.extraction, crate::table::Extraction::Pred
                        | crate::table::Extraction::UPred | crate::table::Extraction::PredInv4)
                })
            })
            .unwrap_or(false);
        // For LEA/ULEA: prefer _P suffix variant whose trailing pred field has a
        // unique high token_idx (dedicated trailing-pred operand, not shared with
        // output pred). This avoids the _II variant where tok=2 is shared.
        let is_lea = first.key.starts_with("LEA_") || first.key.starts_with("ULEA_");
        if !first_explains_trailing {
        if is_lea {
            let output_is_pt = ((code_clean >> 81) & 0x7) == 7;
            for candidate in matches {
                let ends_p = candidate.key.ends_with("_P") || candidate.key.ends_with("_UP");
                if !ends_p { continue; }
                // When output pred is PT, skip candidates with middle P
                if output_is_pt {
                    let op_types = parse_ins_key_op_types(&candidate.key);
                    let has_mid_p = op_types.len() > 2
                        && op_types[1..op_types.len()-1].iter().any(|t| t == "P" || t == "UP");
                    if has_mid_p { continue; }
                }
                if let Some(entry) = table.get(&candidate.key, &candidate.mod_group) {
                    let has_tp = entry.fields.iter().any(|f| {
                        f.shift >= 87 && matches!(f.extraction, crate::table::Extraction::Pred
                        | crate::table::Extraction::UPred | crate::table::Extraction::PredInv4)
                    });
                    if has_tp { return Some(candidate); }
                }
            }
        }
        // General fallback: any candidate with pred field at shift >= 87.
        for candidate in matches {
            if !cand_strict(candidate, code_clean) { continue; }
            if key_root(&candidate.key) != key_root(&first.key) { continue; } // BUG-007
            // BUG-012: the divert must stay inside the SAME mod_group — a sibling mg
            // is a different instruction variant whose discriminator bits also live at
            // [90:87] (BAR RED.OR stole SYNC words under the "trailing pred" claim).
            if candidate.mod_group != first.mod_group { continue; }
            if candidate.key.ends_with("_?") || candidate.key.contains("_?_") { continue; }
            if let Some(entry) = table.get(&candidate.key, &candidate.mod_group) {
                let has_trailing_pred = entry.fields.iter().any(|f| {
                    f.shift >= 87 && matches!(f.extraction, crate::table::Extraction::Pred
                        | crate::table::Extraction::UPred | crate::table::Extraction::PredInv4)
                });
                if has_trailing_pred {
                    // sm_121a inv4 convention: trailing window == 0 means "no
                    // guard pred" (PT) — diverting into the _P row would print
                    // a phantom ", PT". Skip inv4 candidates on zero window.
                    let inv4_zero = entry.fields.iter().any(|f| {
                        f.shift >= 87
                            && matches!(f.extraction, crate::table::Extraction::PredInv4)
                    }) && trailing_pred_bits == 0;
                    if inv4_zero { continue; }
                    return Some(candidate);
                }
            }
        }
        }
    }

    // ULOP3/uniform instruction disambiguation: for uniform instructions (starting with U
    // e.g. ULOP3), prefer InsKeys ending with _UP (uniform pred) over _P (vector pred)
    // when they otherwise tie. This handles ULOP3_UP_UR..._UP vs ULOP3_UP_UR..._P.
    if first.key.starts_with("ULOP3") || first.key.starts_with("UPLOP3") {
        for candidate in matches {
            if candidate.key.ends_with("_UP") {
                return Some(candidate);
            }
        }
    }

    // Output pred disambiguation: if bits[83:81] (standard output pred slot) is non-PT,
    // prefer candidates with an output-pred field at an EARLY token position (tok <= 3)
    // at the output pred bit range (shift 80..85).
    // - tok=1 covers P-prefix InsKeys (e.g. LOP3_P_..., LOP3.LUT P0, Rd, ...)
    // - tok=2 covers P-middle InsKeys (e.g. LEA_R_P_R_R_II_P)
    // Explicitly exclude large tok values (tok >= 4) which encode non-output preds.
    //
    // BUT: when the leading candidate already has ANY field covering [83:81] (e.g. the
    // ISETP/UISETP `_P_P` EX-form with a second dest-pred at tok5/6 on [83:81]), those
    // bits are semantically claimed by it and nothing is lost — do NOT divert to a
    // shorter sibling (e.g. plain `UISETP_UP_UP_UR_UR_UP`), which would drop the EX
    // operand and misrender the second pred slot as a fabricated `-URn`.
    let output_pred_bits = (code_clean >> 81) & 0x7;
    if output_pred_bits != 7 {  // P0..P6 = real output pred
        let first_covers = table.get(&first.key, &first.mod_group).map(|e| {
            e.fields.iter().any(|f| f.shift <= 81 && f.shift + f.bits >= 84)
        }).unwrap_or(false);
        if !first_covers {
        for candidate in matches {
            if !cand_strict(candidate, code_clean) { continue; }
            if key_root(&candidate.key) != key_root(&first.key) { continue; } // BUG-007
            if let Some(entry) = table.get(&candidate.key, &candidate.mod_group) {
                let has_output_pred = entry.fields.iter().any(|f| {
                    f.token_idx >= 1 && f.token_idx <= 3
                        && matches!(f.extraction, crate::table::Extraction::Pred
                        | crate::table::Extraction::UPred | crate::table::Extraction::PredInv4)
                        && f.shift >= 80 && f.shift <= 85
                });
                if has_output_pred {
                    return Some(candidate);
                }
            }
        }
        }
    }

    // P-in-middle disambiguation: when the best candidate has a predicate operand in the
    // MIDDLE of its InsKey (neither first nor last), but bits[83:81]=PT (no real output pred),
    // prefer a candidate without that middle predicate (typically a shorter, cleaner form).
    // Example: IMAD_R_P_R_R_R wins by variable_mask width but IMAD_R_R_II_R is the correct
    // form when no output predicate is actually encoded.
    if output_pred_bits == 7 {
        let first_key_op_types = parse_ins_key_op_types(&first.key);
        let first_has_middle_pred = first_key_op_types.len() > 2
            && first_key_op_types[1..first_key_op_types.len()-1]
               .iter().any(|t| t == "P" || t == "UP");
        if first_has_middle_pred {
            for alt in matches {
                if !cand_strict(alt, code_clean) { continue; }
                if key_root(&alt.key) != key_root(&first.key) { continue; } // BUG-007
                let alt_op_types = parse_ins_key_op_types(&alt.key);
                let alt_has_middle_pred = alt_op_types.len() > 2
                    && alt_op_types[1..alt_op_types.len()-1]
                       .iter().any(|t| t == "P" || t == "UP");
                if !alt_has_middle_pred {
                    return Some(alt);
                }
            }
        }
    }

    // BUG-409: LDC_R_cAI vs LDC_R_cARI claim priority on the S16 row pair
    // (vendor law arb402 C-row x4 + arb409 34 probes x4, DIVERGENT=0): S16
    // words with the sub_r1 slot at the RZ sentinel (0xff) render in the
    // pure-imm cAI form (`LDC.S16 Rn, c[bank][off]`; b37/b59 vendor-inert,
    // dropped from the print). The 172-era cARI sibling strict-matches the
    // SAME window (its sub_imm0/sub_imm2 fields exclude the cAI family bits
    // b39/b43 from match_mask) and won the unexplained-variance tiebreak on
    // any word whose diff-from-cAI-and_base sat in the cAI variable-only
    // zone {b37 (post-graft), b59 (bug402)} -- folding inert bits into a
    // bogus cARI print (e.g. b59 word printed `c[0x20][R0+0x880]`).
    // Divert to the strict cAI candidate when both rows match: true
    // cARI-shaped words fail the cAI care window [31:24]==0xff and are
    // unaffected. Corpus exposure ZERO (census402: no S16 claims on either
    // row, ab240 battery). sm103a/sm120/sm121a: the arm can only fire where
    // both S16 rows exist and both strict-match; the sibling leg HOLE/posture
    // classes (411/413/418-kand) are untouched.
    if first.key == "LDC_R_cARI" && first.mod_group == "S16" {
        for candidate in matches {
            if candidate.key == "LDC_R_cAI"
                && candidate.mod_group == "S16"
                && cand_strict(candidate, code_clean)
            {
                return Some(candidate);
            }
        }
    }

    Some(first)
}

/// Check if this key/mod_group has a variable output-predicate field (tok >= 2, pred/upred).
///
/// Also returns true if the InsKey itself declares P/UP operand tokens — this handles
/// underdiscovered `_?` entries that have P tokens in the key name but missing pred fields
/// in the table (so they shouldn't be treated as "simpler/no-pred" variants).
/// Opcode-family root of an InsKey (text up to the first '_' or '.').
/// Used to confine the disambiguation diverts below to SAME-family siblings:
/// the output/trailing/middle-pred diverts were built for LOP3_P_ vs LOP3_,
/// IMAD variants, LEA _P forms — but they once diverted an STG.E word to an
/// LDG.E.LTC128B key (BUG-007): the store's desc/size bits alias the
/// "output predicate" slot [83:81], the LDG candidate had a pred field there,
/// and the unscoped divert picked it, printing a load that never re-assembles
/// back. Cross-family diverts are never legitimate when both candidates match
/// the SAME word strictly: same-family preference is enforced instead.
fn key_root(key: &str) -> &str {
    let before_ops = key.split('_').next().unwrap_or(key);
    before_ops.split('.').next().unwrap_or(before_ops)
}

fn key_has_output_pred_field(key: &str, mod_group: &str, table: &IsaTable) -> bool {
    // Check key structure: if key declares P or UP operand tokens, treat as having pred.
    // This prevents underdiscovered _? entries (with P in key but no field in table) from
    // being preferred over fully-specified entries that have an actual pred field.
    let op_types = parse_ins_key_op_types(key);
    if op_types.len() > 1 && op_types[1..].iter().any(|t| t == "P" || t == "UP") {
        return true;
    }
    if let Some(entry) = table.get(key, mod_group) {
        for f in &entry.fields {
            if f.token_idx >= 1 && matches!(f.extraction,
                crate::table::Extraction::Pred | crate::table::Extraction::UPred | crate::table::Extraction::PredInv4)
            {
                return true;
            }
        }
    }
    false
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
        if !in_ops && OP_TYPES.contains(part) { in_ops = true; }
        if in_ops { op_parts.push(part.to_string()); }
    }
    op_parts
}

/// Compute a consistency score for a key: how well do the field token_idx assignments
/// match the expected operand types declared in the InsKey?
/// Returns higher values for more consistent keys. Negative = bad match.
fn key_field_consistency_score(key: &str, mod_group: &str, table: &IsaTable) -> i32 {
    let entry = match table.get(key, mod_group) {
        Some(e) => e,
        None => return 0,
    };
    let op_types = parse_ins_key_op_types(key);
    let mut score: i32 = 0;

    for f in &entry.fields {
        if f.token_idx <= 0 { continue; }
        let idx = (f.token_idx - 1) as usize;
        let op_type = op_types.get(idx).map(|s| s.as_str()).unwrap_or("");
        let ext_lower = extraction_name(&f.extraction);
        let is_pred    = ext_lower == "pred" || ext_lower == "guard";
        let is_upred   = ext_lower == "upred";
        let is_reg     = matches!(ext_lower.as_str(), "reg" | "ureg" | "ureg_ff" | "reg_ff"
            | "reg_shr1" | "reg_shr2" | "reg_shr3");
        // BUG-288: "bf16" is an immediate format too (HFMA2.BF16_V2 imm rows);
        // without it the armed keys lost the (II-slot x BF16-field) consistency
        // score and the decode route fell back to the II_FI_P "0x0" printer.
        let is_imm = ext_lower.starts_with("imm")
            || matches!(
                ext_lower.as_str(),
                "f32" | "f16" | "f16_d" | "f64hi" | "f32cast" | "bf16"
            );
        let is_barrier = ext_lower == "barrier";
        let expected_pred    = op_type == "P";
        let expected_upred   = op_type == "UP";
        let expected_reg     = matches!(op_type, "R" | "UR");
        let expected_imm     = matches!(op_type, "II" | "IM" | "LO" | "FI");
        let expected_barrier = op_type == "B";

        if (expected_pred && is_pred) || (expected_reg && is_reg) || (expected_imm && is_imm) { score += 2; }
        else if (expected_upred && is_upred) || (expected_barrier && is_barrier) { score += 4; } // UP/B slot with a matching field = strong match
        else if (expected_upred && is_pred) || (expected_pred && is_upred) { score -= 2; }
        else if (expected_pred && is_reg) || (expected_reg && is_pred)    { score -= 5; }
        else if expected_reg  && is_imm     { score -= 4; }  // R/UR slot has imm field — significant mismatch
        else if expected_imm  && is_reg     { score -= 2; }  // II slot has reg field
        // Penalize: expected barrier slot but found pred field (BREAK_P_B instead of BREAK_B)
        else if expected_barrier && is_pred { score -= 5; }
        // ARI/dARI type operands: give bonus to dARI/ARURI keys (descriptor addressing)
        // when they have a sub_ur field in the address, vs plain ARI with no such field.
        let is_subur = ext_lower.starts_with("sub_ur");
        let expected_desc = matches!(op_type, "dARI" | "ARURI");
        if expected_desc && is_subur { score += 3; }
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
        // BUG-251: NegAbs must not fall to the catch-all ("negabs" from Debug
        // lowercase never matches the printer's "neg_abs" arm) — the sm121a DSETP
        // rows' sign window would be silently dropped from decoded text.
        Extraction::NegAbs => "neg_abs".into(),
        // BUG-253: NegShl1 must not fall to the catch-all either ("negshl1"
        // never matches the printer's "neg_shl1" arm): the sm121a DFMA rows'
        // sign windows (tok3 2b@62 / tok4 2b@74; II_R/FI-RM/RP/UR_R forms)
        // were silently dropped from decoded text (61,436 uniq corpus words).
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
