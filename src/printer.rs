//! SASS instruction printer: DecodedInst → text.
//!
//! Reconstructs the SASS assembly text from a decoded instruction, producing
//! output equivalent to `cuobjdump -sass` (without the scheduling annotations).

use crate::decoder::{DecodedField, DecodedInst};
use std::collections::BTreeMap;

// ── public entry point ────────────────────────────────────────────────────────

/// Uniform-guard family law (BUG-171, census evidence hexdb 32.2M + sm120
/// nv-harvest: vendor prints @UPn/@!UPn/@!UPT guards ONLY for these families —
/// all `U*` uniform-datapath ops, LDCU (uniform constant load), SYNCS_UR
/// (uniform-domain SYNCS, e.g. EXCH), S2UR, CS2UR). Guard bits [15:12] carry
/// just (pred,neg); uniformness follows the family, both print paths agree.
/// CS2UR: nvdisasm 13.1 renders all 16 guard codes as @UPn/@!UPn/@!UPT
/// (tools/probes/re_sm120_cs2ur.py sweep, tests/fixtures/sm120_cs2ur_nvdisasm.jsonl).
/// LDTM / STTM (tcgen05 tensor-memory load / store, sm_100a / sm_103a): nvdisasm 13.1 prints
/// all 16 guard codes as `@UPn` / `@!UPn` / `@!UPT` (`tools/probes/re_sm100_ldtm_sttm.py`,
/// `tests/fixtures/sm100a_ldtm_sttm_nvdisasm.jsonl`, 2026-11-05).
pub(crate) fn guard_is_uniform_family(key: &str) -> bool {
    key.starts_with('U')
        || key.starts_with("LDCU")
        || key.starts_with("SYNCS_UR")
        || key.starts_with("S2UR")
        || key.starts_with("CS2UR")
        || key.starts_with("LDTM")
        || key.starts_with("STTM")
}

/// BUG-325/326: vendor `.reuse` PRINT law -- the printer-side personality of
/// the reuse bits [124:122] is gated by the control-word YIELD bit (global
/// bit 109 = upper32 bit 13 = packed sched bit 4, `scheduling.rs` layout).
/// arb325 (nvdisasm 13.3.73 raw -b, 264 probes x4 models SM120/121a/100a/
/// 103a -- agree on EVERY probe; work/bug325/arb325_verdicts.json) +
/// census325 (full 2,406-cubin battery, 2,545,138 reuse-bit words): every
/// vendor-printed `.reuse` sits in a yield=1 word, and on ALL 1,309 words
/// with a reuse bit set but yield=0 the vendor print is PLAIN (bit
/// print-inert, rc=0 -- e.g. the 1,288 IMAD.WIDE.U32 words across
/// rt98_pub/rt83_final/r055_* batteries). Pre-fix this printer stamped
/// `.reuse` from the raw bits regardless of yield, diverging from vendor on
/// exactly those word classes. The minted bit still carries through
/// re-encode: fidelity flows surface it via `!rsd[...]` (rsd_annotation
/// measures the drop) -- byte authority is preserved, vendor text parity is
/// restored. UR-domain prints (format_ureg_raw) are intentionally NOT gated
/// here: vendor never prints UR.reuse at all (BUG-226d pop-census), the
/// table-taught explicit UR reuse field pins its own authored spelling
/// (tests/bug144 t144_4) and has zero corpus exposure either direction.
pub(crate) fn reuse_print_visible(raw: u128) -> bool {
    (raw >> 109) & 1 != 0
}

/// Format a decoded instruction as NVIDIA-compatible SASS text (without ` ;`).
pub fn to_sass(insn: &DecodedInst) -> String {
    to_sass_impl(insn, false)
}

/// Format editable SASS with complete reuse hints and exact f32 NaN literals.
///
/// NVIDIA's display suppresses R-source reuse when the scheduling yield bit
/// is clear. The hint still occupies a real, independently editable encoding
/// field. Semantic round-trips print `.reuse` in that case too, without any
/// residue annotations, raw words or changes to the decoded instruction.
/// NaN payloads use the existing hexadecimal float operand syntax.
pub fn to_sass_lossless(insn: &DecodedInst) -> String {
    to_sass_impl(insn, true)
}

fn to_sass_impl(insn: &DecodedInst, all_reuse: bool) -> String {
    let by_token = group_by_token(&insn.fields);
    let raw = insn.raw_code;

    // Format guard: prefer decoded fields; fall back to raw bits [15:12] when the
    // table entry has no guard field (e.g. some uniform/special-purpose instructions
    // whose variable_mask was learned from PT-only training records).
    let tok0_fields = by_token.get(&0).map(Vec::as_slice).unwrap_or(&[]);
    let has_guard_field = tok0_fields.iter().any(|f| {
        let e = norm_ext(&f.extraction);
        e == "guard" || e == "guard_neg"
    });
    // Uniform-datapath instructions print their guard as @UPn/@!UPn (nvdisasm);
    // the guard bits [15:12] encode only (pred, neg) — uniformness follows the family.
    // BUG-171: single source of truth for both the field and the raw-fallback
    // path (the fallback copy below lacked "LDCU" → @Pn printed for LDCU rows
    // without a guard field, e.g. sm120 LDCU_UR_cAI * 565 battery anchors).
    let is_uni = guard_is_uniform_family(&insn.key);
    let guard = if has_guard_field {
        format_guard_uni(tok0_fields, is_uni)
    } else {
        // Extract 4-bit guard from raw bits [15:12] directly.
        let raw_guard = (raw >> 12) & 0xF;
        let pred = raw_guard & 0x7;
        let neg = (raw_guard >> 3) & 1;
        if pred == 7 && neg == 0 {
            String::new() // PT = no guard (unconditional)
        } else if pred == 7 && neg != 0 {
            // @!UPT (uniform) or @!PT (regular) — QMMA drain pattern
            if is_uni {
                "@!UPT".to_string()
            } else {
                "@!PT".to_string()
            }
        } else {
            let neg_s = if neg != 0 { "!" } else { "" };
            if is_uni {
                format!("@{neg_s}UP{pred}")
            } else {
                format!("@{neg_s}P{pred}")
            }
        }
    };
    let opcode = format_opcode(&insn.opcode, &insn.mod_group, &insn.key);

    // Collect opaque modifier fields (tok=0) — these encode comparison modes,
    // reduction functions, etc. as raw values that become part of the opcode text.
    // Resolve to human-readable names when possible (e.g. ?6 → ?GE for comparison).
    let opaque_suffix = {
        let mut parts = Vec::new();
        for f in tok0_fields {
            if norm_ext(&f.extraction) == "opaque_mod" {
                parts.push(resolve_opaque_mod(f.shift, f.bits, f.value));
            }
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!(".{}", parts.join("."))
        }
    };
    let opcode = if opaque_suffix.is_empty() {
        opcode
    } else {
        format!("{opcode}{opaque_suffix}")
    };

    let (_, op_types) = parse_ins_key(&insn.key);

    // Special handling for branch instructions: decode target from raw bits
    if is_branch_op(&insn.opcode) {
        let branch_base = insn.opcode.split('.').next().unwrap_or(&insn.opcode);
        let target = fmt_branch_target(decode_branch_target(insn));
        let guard_prefix = if guard.is_empty() {
            String::new()
        } else {
            format!("{guard} ")
        };
        // The measured BRA family (`bra-family-2026-11-06`, tools/probes/re_sm120_bra.py): six keys
        // `BRA[_P][_UR|_UP]_II`. Operands in the vendor's order: the predicate [89:87] + `!` 90 (PT
        // elided, `!PT` printed), then `[~]URn` ([31:24], `~` = bit 82, 255 = URZ) or `[!]UPn`
        // ([26:24], `!` 27, 7 = UPT) on the frame-bit forms, then the target as nvdisasm prints it
        // at this address: PC + 16 + the signed 56-bit dword offset, negative as `-0x…` (the old
        // path wrapped it to 32 bits: `BRA 0xffffeb60` for `BRA -0x14a0`).
        if branch_base == "BRA"
            && matches!(
                insn.key.as_str(),
                "BRA_II" | "BRA_P_II" | "BRA_UR_II" | "BRA_P_UR_II" | "BRA_UP_II" | "BRA_P_UP_II"
            )
        {
            let mut ops: Vec<String> = Vec::new();
            if insn.key.starts_with("BRA_P_") {
                let p = ((insn.raw_code >> 87) & 0x7) as u8;
                let n = ((insn.raw_code >> 90) & 1) as u8;
                if !(p == 7 && n == 0) {
                    ops.push(format!("{}{}", if n == 1 { "!" } else { "" }, if p == 7 { "PT".to_string() } else { format!("P{p}") }));
                }
            }
            if insn.key.contains("_UP_") {
                let up = ((insn.raw_code >> 24) & 0x7) as u8;
                let n = ((insn.raw_code >> 27) & 1) as u8;
                ops.push(format!("{}{}", if n == 1 { "!" } else { "" }, if up == 7 { "UPT".to_string() } else { format!("UP{up}") }));
            } else if insn.key.contains("_UR_") {
                let ur = ((insn.raw_code >> 24) & 0xff) as u8;
                let inv = ((insn.raw_code >> 82) & 1) == 1;
                ops.push(format!("{}{}", if inv { "~" } else { "" }, if ur == 255 { "URZ".to_string() } else { format!("UR{ur}") }));
            }
            ops.push(signed_branch_target(insn));
            return format!("{guard_prefix}{opcode} {}", ops.join(", "));
        }
        // BRA/CALL/JMP: format as "opcode target"
        // BSSY/BSYNC/BREAK: format as "opcode [barrier,] target"
        if is_bssy_op(&insn.opcode) {
            // BSSY has a barrier operand (B0..B7) and a target
            // The barrier is typically from the first R/B operand field
            let barrier_str = if let Some(fields) = by_token.get(&1) {
                format_barrier(fields)
            } else {
                "B0".to_string()
            };
            return format!("{guard_prefix}{opcode} {barrier_str}, {target}");
        }
        // BRA.U: uniform predicate at bits[26:24], negation at bit 27.
        // DecodedInst.opcode is the base "BRA" (the .U suffix lives in the
        // mod group), so key off the InsKey which carries the UP operand sig.
        if insn.opcode == "BRA.U" || insn.key.starts_with("BRA_UP_") {
            let lo64 = insn.raw_code as u64;
            let upred = (lo64 >> 24) & 0x7;
            let upred_neg = (lo64 >> 27) & 1;
            let upred_str = if upred == 7 && upred_neg == 0 {
                "UPT".to_string()
            } else if upred == 7 && upred_neg == 1 {
                "!UPT".to_string()
            } else if upred_neg != 0 {
                format!("!UP{upred}")
            } else {
                format!("UP{upred}")
            };
            return format!("{guard_prefix}{opcode} {upred_str}, {target}");
        }
        // The measured BRX / BRXU / RET family (`brx-ret-family-2026-11-06`, tools/probes/
        // re_sm120_brx_ret.py, nvdisasm 13.1): eight keys `{BRX,BRXU,RET}[_P]_{R,UR}_II` whose rows
        // carry the 56-bit dword offset as `imm_shr2@16` + `imm_shr10@34`. The vendor spells the
        // register and the target as ONE operand (`BRX R8 -0x3f00`, `RET.REL.NODEC R2 0x0`,
        // `BRXU.U !P4, UR8 0x100`): no comma between them; a predicate operand precedes with a
        // comma; BRX / BRXU print the offset relative to the register (`off * 4`, elided when 0),
        // RET.REL the absolute target (PC + 16 + off * 4), RET.ABS `off * 4` always.
        if matches!(branch_base, "BRX" | "BRXU" | "RET")
            && matches!(
                insn.key.as_str(),
                "BRX_R_II" | "BRX_P_R_II" | "BRXU_UR_II" | "BRXU_P_UR_II"
                    | "RET_R_II" | "RET_P_R_II" | "RET_UR_II" | "RET_P_UR_II"
            )
            && insn.fields.iter().any(|f| f.extraction == "imm_shr10" && f.shift == 34 && f.bits == 48)
            && insn.fields.iter().any(|f| f.extraction == "imm_shr2" && f.shift == 16 && f.bits == 8)
        {
            let mut head = String::new();
            if insn.key.contains("_P_") {
                let p = ((insn.raw_code >> 87) & 0x7) as u8;
                let n = ((insn.raw_code >> 90) & 1) as u8;
                if !(p == 7 && n == 0) {
                    head = format!("{}{}, ", if n == 1 { "!" } else { "" }, if p == 7 { "PT".to_string() } else { format!("P{p}") });
                }
            }
            let reg = ((insn.raw_code >> 24) & 0xff) as u8;
            let uniform = insn.key.contains("_UR_");
            let reg_s = match (uniform, reg) {
                (true, 255) => "URZ".to_string(),
                (true, n) => format!("UR{n}"),
                (false, 255) => "RZ".to_string(),
                (false, n) => format!("R{n}"),
            };
            let is_ret_rel = branch_base == "RET" && !insn.mod_group.split(',').any(|m| m == "ABS");
            let tgt = if is_ret_rel {
                format!(" {}", signed_branch_target(insn))
            } else {
                let low = (insn.raw_code >> 16) & 0xff;
                let high = (insn.raw_code >> 34) & 0xffff_ffff_ffff;
                let off = sign_extend((low | (high << 8)) as u64, 56) << 2;
                if off == 0 && branch_base != "RET" {
                    String::new()
                } else if off < 0 {
                    format!(" -0x{:x}", -off)
                } else {
                    format!(" 0x{off:x}")
                }
            };
            return format!("{guard_prefix}{opcode} {head}{reg_s}{tgt}");
        }
        // The canonical SM120 indirect branch rows describe a register plus
        // a signed byte offset, without the PC adjustment of direct branches.
        if (branch_base == "BRX" && insn.key == "BRX_R_II")
            || (branch_base == "BRXU" && matches!(insn.key.as_str(), "BRXU_UR_II" | "BRXU.U_UR_II"))
        {
            // The legacy SM103a BRXU.U row has the same hardware payload;
            // NVIDIA's raw SM103a/SM120 disassemblers agree on both anchors.
            let reg = (insn.raw_code >> 24) & 0xff;
            let prefix = if branch_base == "BRXU" { "UR" } else { "R" };
            let reg_s = if reg == 255 { format!("{prefix}Z") } else { format!("{prefix}{reg}") };
            return format!("{guard_prefix}{opcode} {reg_s}, {}", absolute_dword_target(insn.raw_code));
        }
        // BRX: register at bits[31:24] plus signed byte offset; sm_103a layout
        // imm17 = rq[5:0]@[23:18] | rq[16:6]@[50:34], sext [63:45], off=rq<<4
        // (inverse of the encoder's verified BRX path; corpus prints
        // "BRX R2 -0x890" with an optional BRANCH_TARGETS comment).
        if branch_base == "BRX" {
            let lo64 = insn.raw_code as u64;
            let reg = (lo64 >> 24) & 0xFF;
            let rq = ((lo64 >> 18) & 0x3F) | (((lo64 >> 34) & 0x7FF) << 6);
            let rq = if rq & 0x10000 != 0 {
                rq | !0x1FFFFu64
            } else {
                rq
            } as i64;
            let off = rq << 4;
            let off_s = if off < 0 {
                format!("-0x{:x}", -off)
            } else {
                format!("0x{off:x}")
            };
            return format!("{guard_prefix}{opcode} R{reg}, {off_s}");
        }
        // RET/RET.NODEC: register at bits[31:24], then branch target
        if branch_base == "RET" {
            let lo64 = insn.raw_code as u64;
            let reg = (lo64 >> 24) & 0xFF;
            if insn.mod_group.split(',').any(|m| m == "ABS") || insn.opcode.contains(".ABS") {
                let reg_s = if reg == 255 { "RZ".into() } else { format!("R{reg}") };
                return format!("{guard_prefix}{opcode} {reg_s}, {}", absolute_dword_target(insn.raw_code));
            }
            if reg != 0 && reg != 255 {
                return format!("{guard_prefix}{opcode} R{reg}, {target}");
            }
        }
        // BRA-with-predicate-AND-uniform-register operands (InsKey
        // BRA_P_UR_II — the sm_120 DIV/CONV diverge/converge form): nvdisasm
        // prints "@Pg BRA.DIV [!]Pn, URn, target". The generic BRA_P_ arm
        // below prints only two tokens, silently dropping the UR operand
        // (BUG-022) — re-assembling that render lands on the BRA_P_II entry
        // and fails encode-verify (-> __raw__). UR field: 8 bits at [31:24];
        // 0xff is the URZ sink by the same convention as format_ureg_raw.
        if insn.key.starts_with("BRA_P_UR_") {
            let p = ((insn.raw_code >> 87) & 0x7) as u8;
            let n = ((insn.raw_code >> 90) & 1) as u8;
            let pred = if p == 7 && n == 0 {
                "PT".to_string()
            } else {
                format!("{}P{}", if n == 1 { "!" } else { "" }, p)
            };
            let ur = ((insn.raw_code >> 24) & 0xFF) as u64;
            let ur_s = if ur == 0xFF {
                "URZ".to_string()
            } else {
                format!("UR{ur}")
            };
            return format!("{guard_prefix}{opcode} {pred}, {ur_s}, {target}");
        }
        // BRA-with-predicate-operand (InsKey BRA_P_II): nvdisasm prints
        // "@Pg BRA [!]Pn, target" — Pn = bits[89:87], neg = bit90.
        if insn.key.starts_with("BRA_P_") {
            let p = ((insn.raw_code >> 87) & 0x7) as u8;
            let n = ((insn.raw_code >> 90) & 1) as u8;
            let pred = if p == 7 && n == 0 {
                "PT".to_string()
            } else {
                format!("{}P{}", if n == 1 { "!" } else { "" }, p)
            };
            return format!("{guard_prefix}{opcode} {pred}, {target}");
        }
        // BRA.DIV URn, target (InsKey BRA_UR_II, mg "DIV"): the exception-weight
        // uniform register operand lives at bits[31:24]; without this the text
        // silently drops it and the round-trip loses the operand.
        if branch_base == "BRA" && op_types.first().is_some_and(|t| t == "UR") {
            let lo64 = insn.raw_code as u64;
            let ur = (lo64 >> 24) & 0xFF;
            return format!("{guard_prefix}{opcode} UR{ur}, {target}");
        }
        // CALL.ABS has distinct immediate (0x943) and register (0x343)
        // encodings. The immediate is an absolute signed56-bit dword
        // address, so it does not receive the relative pc+16 adjustment.
        // Register-indirect calls take their register from bits[31:24].
        if branch_base == "CALL" && (insn.mod_group.contains("ABS") || insn.opcode.contains(".ABS")) {
            if insn.raw_code & 0xfff == 0x943 {
                return format!("{guard_prefix}{opcode} {}", absolute_dword_target(insn.raw_code));
            }
            let lo64 = insn.raw_code as u64;
            let reg = (lo64 >> 24) & 0xFF;
            let reg_s = if reg == 255 {
                "RZ".to_string()
            } else {
                format!("R{reg}")
            };
            return format!("{guard_prefix}{opcode} {reg_s}");
        }
        return format!("{guard_prefix}{opcode} {target}");
    }

    let is_s2r = matches!(insn.base_opcode(), "S2R" | "S2UR" | "CS2R" | "CS2UR");

    // Instruction-level descriptor-family marker: true when ANY token carries
    // a tcgen05 descriptor field (used to route the field-less UTC idesc tok5).
    let inst_is_utc_desc = insn.fields.iter().any(|f| {
        let e = norm_ext(&f.extraction);
        matches!(
            e.as_str(),
            "tdesc_ur"
                | "gdesc_ur"
                | "tmem_ur"
                | "idesc_ur"
                | "gdesc_off"
                | "tmem_off"
                | "idesc_off"
                | "tdesc_off"
        )
    });

    let mut operands: Vec<String> = Vec::new();
    for (i, op_type) in op_types.iter().enumerate() {
        let tok = (i + 1) as i32;
        let fields = by_token.get(&tok).map(Vec::as_slice).unwrap_or(&[]);
        let has_desc_family = fields.iter().any(|f| {
            let e = norm_ext(&f.extraction);
            matches!(
                e.as_str(),
                "tdesc_ur"
                    | "gdesc_ur"
                    | "tmem_ur"
                    | "idesc_ur"
                    | "dsel2"
                    | "gdesc_off"
                    | "tmem_off"
                    | "idesc_off"
                    | "tdesc_off"
                    | "desc_ur"
                    | "desc_off"
            )
        });
        // S2R/S2UR: second operand is always a system register
        // (may be stored as '?', 'II', or 'L' in InsKey depending on decoder match)
        let mut s = if is_s2r && (i >= 1 || op_type == "?") {
            format_sysreg(fields, raw)
        } else if op_type == "dARI" {
            // Descriptor-with-base form: must print the full desc[UR][R.64+off]
            // pair (a lone desc[URn] loses base_reg/offset on the round-trip).
            format_desc_addr(fields, raw)
        } else if op_type == "II"
            && insn.opcode == "WARPSYNC"
            && insn.mod_group.split(',').any(|m| m.trim() == "COLLECTIVE")
            || (op_type == "II"
                && insn.opcode == "WARPSYNC.COLLECTIVE"
                && fields.iter().any(|f| {
                    norm_ext(&f.extraction) == "imm" && f.shift == 16 && f.bits == 8
                }))
        {
            // WARPSYNC.COLLECTIVE[.ALL] [Rn,] <partner target>: the encoded field
            // is the number of 16-byte slots ahead; nvdisasm prints the RESOLVED
            // address target = addr + 16 + (field << 4) as a label. Corpus proof
            // (BUG-116): 230,944 labelled WARPSYNC words over 2,145 cubins, per-
            // sample target == addr+16+(v<<4), v = [23:18]|[43:34]<<6 (rq16).
            // Printing the raw field (e.g. "0x5", the WARPSYNC_II/ALL form used
            // to) breaks our own text->encode roundtrip (encoder treats operands
            // as absolute targets), so resolve both collective forms here.
            // BUG-496 arm: there are TWO WARPSYNC.COLLECTIVE target families,
            // era-distinguished by the sched-band marker (0x..fc.. frames ->
            // sm120/sm121 natives, 0x..ea.. frames -> sm100a/sm103 natives).
            // The measured 496-frame rows (key WARPSYNC.COLLECTIVE_* under
            // mod_group "", so the legacy condition above cannot see them --
            // DecodedInst.opcode carries the row's base_op there) express the
            // target as rq = byte2@[23:16] | bits[80:34]<<8 with sign at
            // rq55=word81: vendor law target = addr + 0x10 + (sext56(rq) << 2)
            // (arb496+496b+496c: 1228/1228 fit-exact; byte2 sweep 256/256).
            // The law is picked by the matched row's FIELD SIGNATURE (no new
            // extraction type): imm field at (shift 16, bits 8) => 496-law,
            // else the 116-law. On the OLD tables the alternate branch below
            // reproduces the legacy output bit-exactly (inert guard: rows such
            // as the pre-fix WARPSYNC.COLLECTIVE_R_II raw-printed the field and
            // still do -- the widened condition only fires on the 496 rows).
            let sig496 = (insn.opcode == "WARPSYNC.COLLECTIVE"
                && fields
                    .iter()
                    .any(|f| norm_ext(&f.extraction) == "imm" && f.shift == 16 && f.bits == 8))
                || (fields
                    .iter()
                    .any(|f| norm_ext(&f.extraction) == "imm_shr2" && f.shift == 16 && f.bits == 8)
                    && fields.iter().any(|f| {
                        norm_ext(&f.extraction) == "imm_shr10" && f.shift == 34 && f.bits == 48
                    }));
            if sig496 {
                let rq56: i64 = (((raw >> 16) & 0xFF) as i64)
                    | ((((raw >> 34) & 0xFFFF_FFFF_FFFF) as i64) << 8);
                let rq = (rq56 << 8) >> 8; // sext56 (sign at bit 55 = word 81)
                let target = (insn.addr as i64).wrapping_add(0x10 + (rq << 2));
                if target < 0 {
                    format!("-0x{:x}", target.unsigned_abs())
                } else {
                    format!("0x{target:x}")
                }
            } else {
                let v = (((raw >> 18) & 0x3F) as u64) | ((((raw >> 34) & 0x3FF) as u64) << 6);
                format!("0x{:x}", insn.addr as u64 + 16 + (v << 4))
            }
        } else if op_type == "II" && insn.opcode == "LEPC" {
            // LEPC (BUG-184): the II operand is a PC-relative code address.
            // Vendor law arbitrated with nvdisasm-13.3.73 bit-scan on the
            // mla gold cubin (work/i86/lepc/arb184*.py): single signed window
            // x = sext58(w[24:82)), target = addr + 0x10 + x -- the same
            // pc-relative form as the REL16 branch law, but byte-granular.
            // The vendor text renders the resolved target as a label
            // (backtick form) whenever it hits a 16-aligned in-section
            // address, otherwise as a number. Print the resolved absolute
            // target in cubit's numeric convention (same as branch targets);
            // the encoder maps it back through the same law. All 2,884 hexdb
            // anchors carry x=0x10 (target = addr + 0x20, the instruction
            // after the following CALL's return slot).
            let mut x = ((raw >> 24) & 0x3FF_FFFF_FFFF_FFFF) as i64;
            if x & (1i64 << 57) != 0 {
                x -= 1i64 << 58;
            }
            let target = (insn.addr as i64).wrapping_add(0x10 + x);
            if target < 0 {
                format!("-0x{:x}", target.unsigned_abs())
            } else {
                format!("0x{target:x}")
            }
        } else if has_desc_family || (inst_is_utc_desc && tok == 5) {
            // tcgen05 descriptor operand: InsKey sig may read II but the text
            // form is kind[URN(+0xoff)] — gdesc[]/tmem[]/idesc[] (UTCHMMA,
            // UTCQMMA, LDTM, STTM, …). UTC tok5 (idesc) may have NO field:
            // hardware then derives UR_idesc == UR_tmem2 + 1 (run27 rule).
            // The empty-fields tok5 still must route here (else the generic
            // operand path prints "0x0" — F3).
            format_utc_desc(
                tok,
                by_token.get(&tok).map(Vec::as_slice).unwrap_or(&[]),
                by_token.get(&4).map(Vec::as_slice).unwrap_or(&[]),
            )
        } else {
            format_operand(
                op_type,
                fields,
                &insn.mod_group,
                &insn.key,
                tok,
                raw,
                insn.ef_flags,
                all_reuse,
                &insn.fields,
            )
        };
        // BUG-255: an f64 special literal (+/-INF, +/-QNAN via the f64hi
        // window) is the only operand class whose token text can carry a
        // trailing space at the END of the printed line. Mid-line the pad
        // must stay (DSETP "+INF , PT", 582-corpus match); at the tail it
        // is dead weight for every downstream text consumer (census glyphs
        // are whitespace-collapsed and stripped). f16/f32 literals keep
        // their token-level trailing space in all slots (BUG-177 L4 /
        // BUG-245 L3 mid-slot laws, BUG-159 no-pad precedent stands).
        if is_last_token(tok, &insn.key)
            && (fields.iter().any(|f| norm_ext(&f.extraction) == "f64hi")
                // BUG-419 (arb419 x4): the special float glyphs ("+INF ",
                // "-0.0 ", QNAN/SNAN) keep their pad MID-LINE (DSETP
                // precedent), but the VENDOR drops the pad when the glyph
                // is the tail token of the line ("HFMA2.BF16_V2 ... -0.0").
                || matches!(
                    s.trim_end(),
                    "+INF"
                        | "-INF"
                        | "-0.0"
                        | "+QNAN"
                        | "-QNAN"
                        | "+SNAN"
                        | "-SNAN"
                ))
        {
            s = s.trim_end().to_string();
        }
        // pred_inv4 zero window = no guard pred: nvdisasm OMITS the token,
        // so an empty format result for a P slot is dropped here (not ", ").
        // wave 11: the lane's three elision laws compose. relu_pt_elide (BUG-419,
        // sm121a RELU dest-PT), endc_pt_elide (BUG-495: vendor elides the trailing
        // PT on ENDCOLLECTIVE_P -- nvdisasm x4 AGREE, the only native form is bare)
        // and f2fp_p_dest_pt_elide (BUG-458b/F5: the five PACK_AB_P_R_R_R keys).
        let pt_elide = op_type == "P"
            && (crate::table::relu_pt_elide_key(&insn.key)
                || crate::table::endc_pt_elide_key(&insn.key)
                || crate::table::f2fp_p_dest_pt_elide_key(&insn.key));
        let inv4_omitted = s.is_empty()
            && matches!(op_type.as_str(), "P" | "UP")
            && (pt_elide
                || fields
                    .iter()
                    .any(|f| norm_ext(&f.extraction) == "pred_inv4"));
        // R2P (session G, 2026-11-06, tools/probes/re_sm120_plop3_p2r_r2p.py, nvdisasm 13.1 on SM120 /
        // SM103 / SM100): the vendor ELIDES the byte mask when it is 0xff -- `R2P PR, R0`, `R2P PR, R0.B1`;
        // every other value prints (`R2P PR, R0, 0x6`, `0x0`, `0x1ff`). The bare spelling encodes through
        // the encode-only `R2P_II_R` row (0xff baked); the explicit `0xff` stays a bitwise alias.
        let r2p_mask_elided = op_type == "II" && tok == 3 && insn.key.starts_with("R2P_II_R_II") && s == "0xff";
        if !inv4_omitted && !r2p_mask_elided {
            operands.push(s);
        }
    }

    // Print any extra trailing pred fields (tok > InsKey length).
    // Only for carry-extended (.X) instructions where the carry-in pred is meaningful.
    let is_carry_x = insn.mod_group.split(',').any(|m| m.trim() == "X");
    let max_tok = op_types.len() as i32;
    let mut extra_toks: Vec<i32> = if is_carry_x {
        by_token
            .keys()
            .filter(|&&k| k > max_tok && k > 0)
            .copied()
            .collect()
    } else {
        Vec::new()
    };
    extra_toks.sort_unstable();
    for extra_tok in extra_toks {
        let extra_fields = by_token.get(&extra_tok).map(Vec::as_slice).unwrap_or(&[]);
        let has_pred = extra_fields.iter().any(|f| {
            let e = norm_ext(&f.extraction);
            e == "pred" || e == "upred" || e == "pred_inv4"
        });
        if !has_pred {
            continue;
        }
        let pred_val = extra_fields
            .iter()
            .find(|f| {
                let e = norm_ext(&f.extraction);
                e == "pred" || e == "upred"
            })
            .map(|f| f.value)
            .unwrap_or(7);
        // sm_121a inverted 4-bit pred map (pred_inv4): v==0 -> PT, v==8 -> !PT,
        // v in 1..=7 -> P(7-v), v in 9..=15 -> !P(15-v). Translate into the
        // mainstream (number, inv) pair used below.
        let inv4 = extra_fields
            .iter()
            .any(|f| norm_ext(&f.extraction) == "pred_inv4");
        let inv4_field_val = if inv4 {
            extra_fields
                .iter()
                .find(|f| norm_ext(&f.extraction) == "pred_inv4")
                .map(|f| f.value)
                .unwrap_or(0)
        } else {
            0
        };
        let uniform = extra_fields
            .iter()
            .any(|f| norm_ext(&f.extraction) == "upred");
        // Detect !PT. BUG-089: the negation is PER-SLOT: consult an explicit
        // neg/inv field attached to THIS extra token first (e.g. IADD3.X tail
        // preds: tok7 neg@90, tok8 inv@80). Only when the row declares none,
        // fall back to the legacy heuristic (pred==7 && bit80 of raw), which
        // is correct solely for the combining-pred slot.
        let explicit_neg = extra_fields.iter().find(|f| {
            let e = norm_ext(&f.extraction);
            e == "neg" || e == "inv"
        });
        let (pred_val, inv) = if inv4 {
            // inv4 carries negation inside the 4-bit window; no side fields.
            let (n, ng) = match inv4_field_val {
                0 => (7u64, false),
                8 => (7u64, true),
                v @ 1..=7 => (7 - v, false),
                v => (15 - v, true), // 9..=15
            };
            (n, ng)
        } else {
            let inv = match explicit_neg {
                Some(f) => f.value != 0,
                // legacy heuristic is correct solely for the combining-pred (PT) slot
                None => pred_val == 7 && ((raw >> 80) & 1) != 0,
            };
            (pred_val, inv)
        };
        let s = if pred_val == 7 {
            let pt = if uniform { "UPT" } else { "PT" };
            if inv {
                format!("!{pt}")
            } else {
                pt.to_string()
            }
        } else {
            let prefix = if uniform { "UP" } else { "P" };
            // explicit neg/inv on THIS token also negates non-PT preds (`!P0`):
            // vendor renders tail-pred negation for both carry slots of .X ops
            // (BUG-089 sweep v3/v12: nvdisasm `!P0`, byte-exact encode path).
            if inv {
                format!("!{prefix}{pred_val}")
            } else {
                format!("{prefix}{pred_val}")
            }
        };
        operands.push(s);
    }

    let guard_prefix = if guard.is_empty() {
        String::new()
    } else {
        format!("{guard} ")
    };

    // Post-process: add .reuse from raw bits 122/123/124 if not already present.
    // Reuse bit mapping: bit122→Ra(shift=24), bit123→Rb(shift=32), bit124→Rc(shift=64).
    // Map from register slot shift to operand index (1-based token).
    // BUG-326: the whole sideband is gated by the control yield bit (b109) —
    // with yield=0 the vendor print is plain (reuse_print_visible covers the
    // law + evidence; the dropped bits ride `!rsd[...]` in fidelity flows).
    if all_reuse || reuse_print_visible(raw) {
        let reuse_slots: [(u32, u32); 3] = [(122, 24), (123, 32), (124, 64)];
        for &(reuse_bit, slot_shift) in &reuse_slots {
            if (raw >> reuse_bit) & 1 != 0 {
                // Find which token (1-based) has a reg field at this shift.
                // BUG-226d: a UR-domain token never takes `.reuse` -- vendor
                // prints `IMAD R4, R34.reuse, R3.reuse, UR4` (never `UR4.reuse`;
                // zero UR.reuse in the 545,792-word pop226d census, and inline
                // row reuse fields only target R windows). The sideband used to
                // stamp `.reuse` onto UR tokens at slot32/64 regardless
                // (DFMA_R_R_R_UR ghost `UR12.reuse`, IMAD UR4.reuse class).
                let tok_opt = insn
                    .fields
                    .iter()
                    .find(|f| {
                        f.shift == slot_shift && f.bits == 8 && {
                            let e = norm_ext(&f.extraction);
                            e == "reg" || e == "reg_ff"
                        }
                    })
                    .map(|f| f.token_idx);
                if let Some(tok) = tok_opt {
                    let idx = (tok - 1) as usize;
                    if idx < operands.len() && !operands[idx].contains(".reuse") {
                        // BUG-331: vendor prints .reuse immediately after the
                        // register core, BEFORE lane/type mods
                        // ('R6.reuse.F32x2.HI_LO', 'R12.reuse.H0_H0',
                        // '-R11.reuse.H1_H1'; arb331c x4 models on the FFMA2
                        // tok2/3/4 anchors). The explicit-field path
                        // (format_reg `{s}.reuse{mods}`) already composes
                        // this order; the pre-fix raw-bit sideband appended
                        // AFTER the mods ('R6.F32x2.HI_LO.reuse'), diverging
                        // on every winning row whose reuse bit carries no
                        // explicit row field (e.g. FFMA2 tok2/3/4 donors).
                        if let Some(dot) = operands[idx].find('.') {
                            operands[idx].insert_str(dot, ".reuse");
                        } else {
                            operands[idx] = format!("{}.reuse", operands[idx]);
                        }
                    }
                }
            }
        }
    }

    // Explicit reuse fields need not use the three conventional full-width
    // R slots (e.g. shifted registers and UR sources). Preserve those fields
    // through the ordinary `.reuse` operand syntax as well.
    if all_reuse {
        for field in &insn.fields {
            if norm_ext(&field.extraction) != "reuse" || field.value == 0 || field.token_idx <= 0 {
                continue;
            }
            let idx = (field.token_idx - 1) as usize;
            if idx >= operands.len() || !matches!(op_types.get(idx).map(String::as_str), Some("R" | "UR" | "?"))
                || operands[idx].contains(".reuse") { continue; }
            if let Some(dot) = operands[idx].find('.') {
                operands[idx].insert_str(dot, ".reuse");
            } else {
                operands[idx].push_str(".reuse");
            }
        }
    }

    // BUG-012 / BUG-083 / 2026-11-04 (tools/probes/re_sm120_imad_alias.py, 144 words, nvdisasm 13.1):
    // the `.MOV` / `.IADD` / `.SHL` names of a four-operand IMAD are a print of its operands, not
    // an encoding. The law: `.MOV` when the product is identically zero or one times a (a = RZ, or
    // b = RZ, or b = imm 0, or b = imm 1 with c = RZ) and c is a register or an immediate; `.IADD`
    // when b = imm 1 and c is a register other than RZ; `.SHL` when b is an immediate power of two
    // in 2..=2^30 and c = RZ; a UR c never takes an alias (BUG-083); `.U32` follows the alias.
    // The table carries no alias-named groups any more (a 'MOV' / 'SHL' / 'IADD' mod from an older
    // table is dropped here and re-derived).
    let opcode = if insn.opcode == "IMAD"
        && operands.len() == 4
        && insn.mod_group.split(',').all(|m| matches!(m.trim(), "" | "U32" | "MOV" | "SHL" | "IADD"))
    {
        let u32 = insn.mod_group.split(',').any(|m| m.trim() == "U32");
        match imad_alias_of_text(&operands[1], &operands[2], &operands[3]) {
            Some(alias) => format!("IMAD.{alias}{}", if u32 { ".U32" } else { "" }),
            None => format!("IMAD{}", if u32 { ".U32" } else { "" }),
        }
    } else {
        opcode
    };

    // BUG-045: ULOP3 UP-dest == UPT is the hardware encoding of the
    // dest-less form — every i93 no-dest golden word has dest-sel 7 (UPT)
    // baked. nvdisasm omits the operand; drop the leading "UPT" so render
    // matches nvdisasm and the text re-encodes through the UR_* rows
    // byte-identically (their and_base fixes sel=7). Data: 7 gold words,
    // class "cosmetic" in the gold census.
    if insn.opcode == "ULOP3"
        && op_types.first().map(|t| t == "UP").unwrap_or(false)
        && operands.first().map(|s| s == "UPT").unwrap_or(false)
    {
        operands.remove(0);
    }
    // ULEA's optional UP operand (T-11, 2026-11-06, nvdisasm 13.1 on the four targets): the field
    // [83:81] prints `UP0..UP6` and is elided at 7 (UPT) -- `ULEA UR0, -UR7, UR0, 0x1` is the vendor's
    // text for the `_UP_` row's UPT word, the same word the 4-operand row owns (123 census witnesses of
    // the `_UP_` row carry UP0..UP2; the 649 of the 4-operand row carry 7). Same alias doctrine as
    // BUG-045: the explicit `UPT,` spelling still assembles to the same bits.
    if insn.opcode == "ULEA"
        && op_types.get(1).map(|t| t == "UP").unwrap_or(false)
        && operands.get(1).map(|s| s == "UPT").unwrap_or(false)
    {
        operands.remove(1);
    }

    // BUG-104 (ur-up URZ elision): the *_UR_UP enable-UR slot encodes URZ as
    // 0xFF; nvdisasm then prints the SHORT form without the UR token entirely
    // (harvest-2049 bi8_hop class, 164 words, cuobjdump-verified). Re-encode
    // is byte-identical: the elided text routes to the 6II row whose and_base
    // carries the same 0xFF in that slot. Elide the URZ token so render ==
    // vendor spelling.
    if insn.opcode.starts_with("UTC")
        && (insn.key.ends_with("_UR_UP") || insn.key.contains("_UR_UP_II"))
    {
        let last_is_upred = operands
            .last()
            .map(|s| {
                let t = s.trim_start_matches('!');
                t == "UPT"
                    || (t.starts_with("UP")
                        && t[2..].chars().all(|c| c.is_ascii_digit())
                        && t.len() > 2)
            })
            .unwrap_or(false);
        if last_is_upred && operands.len() >= 2 {
            let urz_tok = insn
                .fields
                .iter()
                .find(|f| norm_ext(&f.extraction) == "ureg" && f.value == 255)
                .map(|f| f.token_idx);
            if let Some(tok) = urz_tok {
                let idx = (tok - 1) as usize;
                if idx + 1 == operands.len() - 1 {
                    operands.remove(idx);
                }
            }
        }
    }

    // IMMA tensor-core operands carry the matrix layout in the mnemonic text:
    // nvdisasm always prints the A source `.ROW` and the B source `.COL`
    // (sm_120 and sm_121a; GB10 census 2026-11-04 flagged the 121a IMMA words).
    // The layout bits sit at [73]/[74] baked ROW/COL (0) in and_base, so the
    // parser already accepts the suffix and re-encodes the identical word.
    if insn.opcode.starts_with("IMMA") && operands.len() >= 3 {
        operands[1].push_str(".ROW");
        operands[2].push_str(".COL");
    }

    // BUG-458c/499 (F2FP UNPACK_B arity-collapse): generyczne wiersze
    // F2FP_R_R_R_R (sm120/sm121a) niosa mg UNPACK_B z polami TYLKO na tok1
    // (Rd) i tok3 (Rb); tok2/tok4 sa syntezowane RZ. Vendor drukuje UNPACK_B
    // zawsze 2-op 'Rd, Rb' (census iter332: 386 junk slow/noga x2,
    // verbatim-collapse == vendor 386/386 x2, VNONUNPACK=0; arm martwy na x3 --
    // UNPACK_B mieszka tam pod F2FP_R_R). Kolaps 'Rd, RZ, Rb, RZ' -> [op0, op2]
    // verbatim (niosa .reuse/.H*); encode nietkniety (mint routuje do
    // era-wierszy *_R_R; mint==korpus EXACT 386/386 x2 na [0:96)).
    if insn.base_opcode() == "F2FP"
        && insn.key.ends_with("_R_R_R_R")
        && insn.mod_group.split(',').any(|m| m.trim() == "UNPACK_B")
        && operands.len() == 4
        && operands[1] == "RZ"
        && operands[3] == "RZ"
    {
        operands = vec![operands[0].clone(), operands[2].clone()];
    }

    // BUG-458b-D1 (MERGE_C '.H1' selektor): arb458bf law x4 AGREE (128
    // sond H1-PENDING) -- na MERGE_C-semantyce (era klucze *MERGE_C* lub
    // mg *MERGE_C* na x3) b72 to selektor .H1 OSTATNIEGO operandu; vendor
    // drukuje 'Rz.H1'/'RZ.H1'. Ghost '-Ra'@b72 jest tlumiony decoder-side
    // (f2fp_sign_arm bit72 -> suppress wszedzie); tu doklejamy glyph.
    // Encode-side '.H1' mint = HOLE standing (128/128 None na det458b --
    // ledger D1-L1, era-encoder hsel brak pola; nie zakres armu).
    if insn.base_opcode() == "F2FP"
        && (insn.key.contains("MERGE_C") || insn.mod_group.contains("MERGE_C"))
        && ((insn.raw_code >> 72) & 1) == 1
    {
        if let Some(last) = operands.last_mut() {
            let is_plain_reg = last.starts_with('R')
                && (last == "RZ"
                    || (last[1..].chars().all(|c| c.is_ascii_digit()) && last.len() > 1));
            if is_plain_reg {
                last.push_str(".H1");
            }
        }
    }

    if operands.is_empty() {
        format!("{guard_prefix}{opcode}")
    } else {
        format!("{guard_prefix}{opcode} {}", operands.join(", "))
    }
}

/// Check if tok is the last token in the instruction's operand list.
fn is_last_token(tok: i32, ins_key: &str) -> bool {
    let (_, op_types) = parse_ins_key(ins_key);
    tok == op_types.len() as i32
}

fn is_branch_op(opcode: &str) -> bool {
    // BRA, CALL, JMP, RET, BSSY need branch target decoding
    // BSYNC/BREAK do NOT have target addresses (just barrier operands)
    matches!(
        opcode.split('.').next().unwrap_or(opcode),
        "BRA" | "BRX" | "BRXU" | "CALL" | "JMP" | "RET" | "BSSY"
    )
}

fn is_bssy_op(opcode: &str) -> bool {
    matches!(opcode, "BSSY")
}

/// Absolute CALL/RET targets use the same signed dword field as relative
/// branches, with the address supplied directly instead of adding pc+16.
fn absolute_dword_target(raw: u128) -> String {
    let quotient = ((raw >> 16) & 0xff) | (((raw >> 34) & ((1u128 << 48) - 1)) << 8);
    let absolute = sign_extend(quotient as u64, 56) << 2;
    if absolute < 0 {
        format!("-0x{:x}", absolute.unsigned_abs())
    } else {
        format!("0x{absolute:x}")
    }
}

/// The direct-branch target as nvdisasm prints it: PC + 16 + the signed 56-bit dword offset
/// ([23:16] + [81:34]), negative as `-0x…` (an isolated word at address 0 with a backward target).
fn signed_branch_target(insn: &DecodedInst) -> String {
    let raw = insn.raw_code;
    let low = (raw >> 16) & 0xff;
    let high = (raw >> 34) & 0xffff_ffff_ffff;
    let rel = sign_extend((low | (high << 8)) as u64, 56) << 2;
    let t = insn.addr as i64 + 16 + rel;
    if t < 0 { format!("-0x{:x}", -t) } else { format!("0x{t:x}") }
}

/// Decode branch target address from raw instruction bits.
/// BRA/CALL/JMP/RET: split-word encoding with dword offset.
/// BSSY/BSYNC/BREAK: byte offset at [63:32].
fn decode_branch_target(insn: &DecodedInst) -> i64 {
    let raw = insn.raw_code;
    let lo64 = raw as u64;
    if is_bssy_op(&insn.opcode) {
        // BSSY (measured 2026-11-08, T-19, tools/probes/re_sm120_rows.py): the target is the signed 30-bit dword
        // offset at [63:34] (`imm_shr2`), bits 32 / 33 are text-inert for nvdisasm; PC + 16 + offset * 4
        let rel = sign_extend((lo64 >> 34) & 0x3FFF_FFFF, 30) << 2;
        return insn.addr as i64 + 16 + rel;
    }

    // NVIDIA SM120 bit sweeps: low8@[23:16] and high48@[81:34]
    // form a signed 56-bit quotient in four-byte units. This includes
    // DIV/CONV and relative CALL/RET. Compiler targets are usually aligned
    // to sixteen bytes, but bits16/17 are real +4/+8 displacement bits.
    let low = (raw >> 16) & 0xff;
    let high = (raw >> 34) & 0xffff_ffff_ffff;
    let rel = sign_extend((low | (high << 8)) as u64, 56) << 2;
    insn.addr as i64 + 16 + rel
}

/// A branch target as nvdisasm prints it: the full signed value (`-0x…` for a backward target of an isolated word
/// at address 0; the old print wrapped it to 32 bits -- `0xe9696978` for `-0x16969688`, T-19 2026-11-08).
fn fmt_branch_target(t: i64) -> String {
    if t < 0 { format!("-0x{:x}", t.unsigned_abs()) } else { format!("0x{t:x}") }
}

// ── helpers ───────────────────────────────────────────────────────────────────

type TokenMap<'a> = BTreeMap<i32, Vec<&'a DecodedField>>;

fn group_by_token(fields: &[DecodedField]) -> TokenMap<'_> {
    let mut m: TokenMap = BTreeMap::new();
    for f in fields {
        m.entry(f.token_idx).or_default().push(f);
    }
    m
}

/// Resolve an opaque_mod field to a human-readable `?NAME` string.
/// Uses shift/bits to identify the field's semantic role:
///   shift=78, bits=3 → REDUX function: AND/OR/XOR/SUM/MIN/MAX
///   shift=76, bits=3 → ISETP/UISETP comparison: LT/EQ/LE/GT/NE/GE
///   shift=73, bits=1 → signed flag: U32 (0) / S32 (1)
///   shift=91, bits=2 → combine mode: AND/OR/XOR
fn resolve_opaque_mod(shift: u32, bits: u32, value: u64) -> String {
    let name = match (shift, bits) {
        (78, 3) => match value {
            0 => "AND",
            1 => "OR",
            2 => "XOR",
            3 => "SUM",
            4 => "MIN",
            5 => "MAX",
            _ => return format!("?{:x}", value),
        },
        (76, 3) => match value {
            1 => "LT",
            2 => "EQ",
            3 => "LE",
            4 => "GT",
            5 => "NE",
            6 => "GE",
            _ => return format!("?{:x}", value),
        },
        (73, 1) => match value {
            0 => "U32",
            1 => "S32",
            _ => return format!("?{:x}", value),
        },
        (91, 2) => match value {
            0 => "AND",
            1 => "OR",
            2 => "XOR",
            _ => return format!("?{:x}", value),
        },
        _ => return format!("?{:x}", value),
    };
    format!("?{name}")
}

/// Normalise extraction type name to lowercase snake_case.
fn norm_ext(s: &str) -> String {
    // Explicit known mappings (PascalCase from decoder → snake_case for matching)
    match s {
        "SysReg" => return "sysreg".to_string(),
        "SysRegLo7" => return "sysreg_lo7".to_string(),
        "SysRegLo4" => return "sysreg_lo4".to_string(),
        "SysRegHi4" => return "sysreg_hi4".to_string(),
        "SysRegHi1" => return "sysreg_hi1".to_string(),
        "None" => return "none".to_string(),
        "F2fpScaleSel" => return "f2fp_scale_sel".to_string(),
        "F2fpRaByteSel" => return "f2fp_ra_byte_sel".to_string(),
        "Qmul4Sel" => return "qmul4_sel".to_string(),
        "Qadd4RaSel" => return "qadd4_ra_sel".to_string(),
        "Qadd4RcSel" => return "qadd4_rc_sel".to_string(),
        "Cm16Off" => return "cm16off".to_string(),
        "Cm17Off" => return "cm17off".to_string(),
        _ => {}
    }
    // Parameterised forms: SubImm(1) → sub_imm1, SubR(0) → sub_r0
    if let Some(rest) = s.strip_prefix("SubImm") {
        let n = rest.trim_matches(|c: char| c == '(' || c == ')');
        return format!("sub_imm{n}");
    }
    if let Some(rest) = s.strip_prefix("SubImmS24") {
        let n = rest.trim_matches(|c: char| c == '(' || c == ')');
        return format!("sub_imm_s24_{n}");
    }
    if let Some(rest) = s.strip_prefix("SubR(") {
        let n = rest.trim_end_matches(')');
        return format!("sub_r{n}");
    }
    if let Some(rest) = s.strip_prefix("SubUR(") {
        let n = rest.trim_end_matches(')');
        return format!("sub_ur{n}");
    }
    if let Some(rest) = s.strip_prefix("RegShr(") {
        let n = rest.trim_end_matches(')');
        return format!("reg_shr{n}");
    }
    if let Some(rest) = s.strip_prefix("URegShr(") {
        let n = rest.trim_end_matches(')');
        return format!("ureg_shr{n}");
    }
    // Already snake_case: guard, reg, imm, ureg, pred, neg, abs, inv, reuse, f32, f16, etc.
    s.to_lowercase()
}

/// Known operand-type segments in InsKey (longer first to avoid prefix conflicts).
const OP_TYPES: &[&str] = &[
    "ARURR", "ARURI64", "ARURI", "ARUR", "AURI", "AURR", "AUR", "cAURI", "cAI", "dARI", "ARI",
    "UP", "UR", "SR", "FI", "II", "IM", "LO", "R", "P", "L", "B", "?",
];

fn parse_ins_key(key: &str) -> (String, Vec<String>) {
    let parts: Vec<&str> = key.split('_').collect();
    let mut opcode_parts: Vec<&str> = Vec::new();
    let mut op_parts: Vec<String> = Vec::new();
    let mut in_ops = false;

    for part in &parts {
        if !in_ops && OP_TYPES.contains(part) {
            // "_B" right after a (UN)PACK opcode is a lane suffix
            // (F2FP...PACK_B / UNPACK_B), not a Barrier operand — keep it in the opcode.
            let pack_b = *part == "B" && opcode_parts.last().is_some_and(|p| p.ends_with("PACK"));
            if !pack_b {
                in_ops = true;
            }
        }
        if in_ops {
            op_parts.push(part.to_string());
        } else {
            opcode_parts.push(part);
        }
    }
    (opcode_parts.join("_"), op_parts)
}

/// Priority ordering for CUDA instruction modifiers.
/// Lower number = appears earlier in the mnemonic (e.g. IMAD.WIDE.U32.AND).
fn mod_priority(m: &str) -> u8 {
    match m {
        // Comparison operators (ISETP, FSETP etc.)
        "GE" | "GT" | "LT" | "LE" | "NE" | "EQ" | "GEU" | "GTU" | "LTU" | "LEU" | "NEU" | "EQU"
        | "NAN" | "NUM" | "GEF" | "NEF" => 1,
        // Wrap/mode qualifiers (SHF.R.W = wrap comes AFTER direction): priority 4
        "W" => 4,
        // CALL.REL.NOINC / RET.REL.NODEC — nvdisasm prints the addr form (REL/ABS)
        // before the control qualifier (NOINC/NODEC).
        "REL" | "ABS" => 2,
        "NOINC" | "NODEC" => 8,
        // Direction qualifiers (SHF.R = right, SHF.L = left, WIDE, etc.)
        // Note: HI (half result) comes AFTER data-size modifiers (e.g. SHF.R.S32.HI, USHF.L.U64.HI)
        // Note: X (carry-in/out) comes AFTER data-size/type modifiers (e.g. IADD.64.X, IMAD.WIDE.U32.X)
        "R" | "L" | "WIDE" | "SHL" | "SX32" | "LO" | "FTZ" | "SAT" => 3,
        // Memory access mode
        "E" | "LTC128B" | "BYPASS" | "STRONG" | "GPU" | "SYS" | "CTA" | "GL" | "IL" | "MMU" => 3,
        // Synchronisation
        "SYNC" => 4,
        // Data types
        "U32" | "S32" | "U64" | "S64" | "U16" | "S16" | "F32" | "F64" | "F16" | "BF16" | "E4M3"
        | "E5M2" | "NTZ" | "NTB" | "TRUNC" | "F32X2" | "F16X2" | "BF16X2" => 5,
        // Data size
        "256" | "128" | "64" | "32" | "16" | "8" => 6,
        // HI modifier (high half): comes after data size (SHF.R.S32.HI, USHF.L.U64.HI)
        "HI" => 7,
        // Boolean operators
        "AND" | "OR" | "XOR" => 7,
        // EX (second-output-predicate present) prints LAST in nvdisasm syntax:
        // "ISETP.GE.U32.AND.EX", never "ISETP.GE.EX.U32.AND".
        "EX" => 9,
        // Barrier/convergence qualifiers
        "DEFER_BLOCKING" | "RECONVERGENT" | "RELIABLE" | "NODEP" => 8,
        // X (carry-in) comes after data types/sizes
        "X" => 8,
        // LUT and similar always last
        "LUT" | "MT88" | "4" => 9,
        _ => 5, // unknown → treat like data type
    }
}

pub(crate) fn format_opcode(base: &str, mod_group: &str, key: &str) -> String {
    if mod_group.is_empty() {
        return base.to_string();
    }
    let base_mods: std::collections::HashSet<&str> = base.split('.').skip(1).collect();
    let mut mods: Vec<&str> = mod_group
        .split(',')
        .filter(|m| !base_mods.contains(m))
        .collect();
    if mods.is_empty() {
        return base.to_string();
    }
    // 2026-11-06 (dynamic audit T1, 96 words of the 8 BF16 `UNPACK_B_MERGE_C` groups, nvdisasm 13.1):
    // the FP8 -> half unpack-with-merge prints the SOURCE type before the destination type —
    // `F2FP.SATFINITE.RELU.E4M3.BF16.UNPACK_B_MERGE_C`, `F2FP.E5M2.F16.UNPACK_B_MERGE_C` — the reverse
    // of the pack forms (`F2FP.BF16.F32.PACK_AB` = destination first). The alphabetical group key put
    // BF16 before E4M3 (the F16 twins happened to sort right).
    let unpack_merge = base == "F2FP" && mods.contains(&"UNPACK_B_MERGE_C");
    mods.sort_by_key(|m| {
        if unpack_merge && matches!(*m, "E4M3" | "E5M2" | "E2M1" | "E0M3" | "E3M4" | "S2_6") {
            return 4;
        }
        mod_priority_for_key(base, key, m)
    });
    let suffix: String = mods.iter().map(|m| format!(".{m}")).collect();
    format!("{base}{suffix}")
}

/// Key-aware modifier priority wrapper. BUG-125: the fresh nvcc-13.3 f32-imm
/// form of F2I (key F2I_R_FI) prints vendor order FTZ < dst-type < rounding <
/// NTZ (`F2I.FTZ.U32.CEIL.NTZ R0, 16`, nvdisasm-13.3 oracle sweep x96), while
/// the legacy register-form F2I_R_R rows keep their alphabetical/priority
/// prints (gold-locked pre-125 renders — do NOT unify silently).
fn mod_priority_for_key(base: &str, key: &str, m: &str) -> u8 {
    // F2FP.F16.{E2M1,E0M3}.UNPACK_B prints destination type before source type.
    if base == "F2FP" && key == "F2FP_R_R" && m == "F16" {
        return 4;
    }
    // VIMNMX3 prints its scalar/packed integer type before the independent clamp.
    if base == "VIMNMX3" && matches!(m, "U32" | "U16x2" | "S16x2") {
        return 4;
    }
    // BUG-226d: IDP prints the accumulate form before the low/high selector
    // (vendor `IDP.2A.LO.U16.U8`, never `IDP.LO.2A...`, 27 corpus witnesses).
    if base == "IDP" && (m == "2A" || m == "4A") {
        return 2;
    }
    // 2026-11-06 (T-11, tools/probes/re_sm120_idp.py, nvdisasm 13.1 on the four targets): the high
    // half selector follows the accumulate form like `LO` does -- `IDP.2A.HI.U16.U8`, never
    // `IDP.2A.U16.U8.HI` (the generic rank puts `HI` after the types for SHF / USHF).
    if base == "IDP" && m == "HI" {
        return 3;
    }
    // The BUG-125 key-scoped F2I_R_FI arm (dst-type < rounding < NTZ, no source type) is gone: the measured
    // F2I_R_FI key (2026-11-07, session G, tools/probes/re_sm120_conv.py) carries the F16 / F64 / BF16 sources too
    // and follows the BUG-361 law of the whole mnemonic below (dst-type < src-type < rounding < NTZ).
    mod_priority_for(base, m)
}

/// Opcode-aware modifier priority (overrides generic mod_priority for specific cases).
fn mod_priority_for(base: &str, m: &str) -> u8 {
    // K1's uniform CCTL deep-invalidate form uses the vendor order
    // CCTL.E.C.LDCU.IV.DEEP; the group key stays alphabetically sorted.
    if base == "CCTL" {
        match m {
            "C" => return 4,
            "LDCU" => return 5,
            "IV" => return 6,
            "DEEP" => return 7,
            _ => {}
        }
    }
    // NVIDIA places the memory-order mode before its scope.
    if base == "MEMBAR" && matches!(m, "SC" | "ALL") {
        return 0;
    }
    // BRA (measured 2026-11-06, tools/probes/re_sm120_bra.py): `BRA[.INC|.DEC][.U|.DIV|.CONV][.ANY][.NOT_TID0]`;
    // BRXU the same (`BRXU.INC.DIV`, tools/probes/re_sm120_brx_ret.py).
    if base == "BRA" || base == "BRXU" {
        match m {
            "INC" | "DEC" => return 0,
            "U" | "DIV" | "CONV" => return 1,
            "ANY" => return 2,
            "NOT_TID0" => return 3,
            _ => {}
        }
    }
    // NVIDIA packed min/max places the vector type before its independent
    // mode flags (HMNMX2.BF16_V2.FTZ.NAN.XORSIGN).
    if matches!(base, "HMNMX2" | "VHMNMX") {
        match m {
            "BF16_V2" => return 0,
            "FTZ" => return 1,
            "NAN" => return 2,
            "XORSIGN" => return 3,
            _ => {}
        }
    }
    // NVIDIA SM120 FMNMX uses independent FTZ, NAN, XORSIGN modifiers in
    // this order; NAN here is a mode rather than a comparison predicate.
    if base == "FMNMX" {
        match m {
            "FTZ" => return 0,
            "NAN" => return 1,
            "XORSIGN" => return 2,
            _ => {}
        }
    }
    // 2026-11-07 (session G, tools/probes/re_sm120_fp32_alu.py + re_sm120_ufp32_alu.py, nvdisasm 13.1): the FP32
    // ALU and its uniform twin print the denormal mode, then FMUL's scale, then the rounding, then SAT --
    // `FMUL.FTZ.D2.RM.SAT`, `UFFMA.FMZ.RZ.SAT`, `FADD.FTZ.RP.SAT`; the generic ranks put SAT (3) before the
    // rounding (5) and the scale (5).
    if matches!(base, "FADD" | "FMUL" | "FFMA" | "UFADD" | "UFMUL" | "UFFMA") {
        match m {
            "FTZ" | "FMZ" => return 0,
            "D8" | "D4" | "D2" | "M2" | "M4" | "M8" => return 1,
            "RM" | "RP" | "RZ" => return 2,
            "SAT" => return 3,
            _ => {}
        }
    }
    // 2026-11-07 (session G run 5, tools/probes/re_sm120_rows.py --family intalu, nvdisasm 13.1): the mixed-precision
    // FHADD and the production-anchored FHFMA print type, rounding, then SAT -- `FHADD.BF16.RM.SAT`,
    // `FHFMA.BF16.RZ.SAT` (the generic ranks put SAT before the rounding).
    if matches!(base, "FHADD" | "FHFMA") {
        match m {
            "BF16" => return 0,
            "RM" | "RP" | "RZ" => return 1,
            "SAT" => return 2,
            _ => {}
        }
    }
    // 2026-11-07 (session G run 5, re_sm120_rows.py --family half, nvdisasm 13.1): I2FP prints the destination type,
    // the source type, then the rounding -- `I2FP.F32.U32.RZ` (the generic ranks put RZ before the source type).
    if base == "I2FP" || base == "UI2FP" {
        match m {
            "F32" | "F16" | "BF16" => return 0,
            "S32" | "U32" | "S16" | "U16" | "S8" | "U8" => return 1,
            "RM" | "RP" | "RZ" => return 2,
            _ => {}
        }
    }
    // 2026-11-07 (session G run 5, re_sm120_rows.py --family memory, nvdisasm 13.1): the multicast reduction load
    // prints `E`, the operation, the type / width, the rounding, then the strength and scope --
    // `LDGMC.E.ADD.F32.RN.STRONG.SYS`, `LDGMC.E.MIN.64.STRONG.SYS` (the generic ranks put the scope first).
    if base == "LDGMC" {
        match m {
            "E" => return 0,
            "ADD" | "MIN" | "MAX" | "HPADD" | "AND" | "OR" | "XOR" | "INC" | "DEC" => return 1,
            "32" | "64" | "S32" | "S64" | "U32" | "U64" | "F32" | "F32x2" | "F32x4" | "F64" | "F16x2" | "F16x8" | "BF16x2" | "BF16x4" | "BF16x8" => return 2,
            "RN" => return 3,
            "STRONG" | "CONSTANT" | "WEAK" | "MMIO" => return 4,
            "SYS" | "GPU" | "CTA" | "SM" => return 5,
            _ => {}
        }
    }
    if matches!(base, "VIMNMX" | "UVIMNMX") && m == "RELU" {
        return 8;
    }
    if base == "UFLO" && m == "SH" {
        return 8;
    }
    if base == "ULOP3" {
        match m {
            "LUT" => return 3,
            "PAND" => return 8,
            _ => {}
        }
    }
    // BUG-361: F2I prints dst-type < src-type < rounding < NTZ -- vendor law
    // `F2I.U64.TRUNC` / `F2I.U64.F64.TRUNC` / `F2I.FTZ.U32.TRUNC.NTZ` /
    // `F2I.U32.NTZ` / `F2I.S16.NTZ` (arb339 arb362 + mint probes on every
    // changed class, nvdisasm 13.3.73 raw -b, x4 models AGREE). The generic
    // tie at priority 5 kept the mg's alphabetical order and printed the
    // pre-361 wrong-text classes `F2I.TRUNC.U64` / `F2I.F64.TRUNC.U64` /
    // `F2I.NTZ.S16` etc. on the R_R/R_UR rows (4 legs; render-parity b11
    // lane). F2I_R_FI resolves through its own key-scoped BUG-125 arm
    // before reaching this code; its law is identical, so its texts stand.
    // F2IP (base `F2IP`) is untouched.
    if base == "F2I" || base == "UF2I" {
        match m {
            "U8" | "S8" | "U16" | "S16" | "U32" | "S32" | "U64" | "S64" => return 4,
            "F16" | "F32" | "F64" | "BF16" => return 5,
            "FLOOR" | "CEIL" | "RN" | "TRUNC" => return 6,
            "NTZ" => return 7,
            _ => {}
        }
    }
    // FRND (2026-11-07, session G, tools/probes/re_sm120_conv.py, nvdisasm 13.1 on SM120 / SM103 / SM100): FTZ, then
    // the type, then the rounding -- `FRND.FTZ.F64.FLOOR`, `FRND.BF16.TRUNC`; the generic ranks put the rounding
    // (unknown = 5) level with the type and the group name's alphabetical order printed `FRND.CEIL.F16`.
    if base == "FRND" {
        match m {
            "FTZ" => return 0,
            "F16" | "F64" | "BF16" => return 1,
            "FLOOR" | "CEIL" | "TRUNC" => return 2,
            _ => {}
        }
    }
    // F2IP: same vendor order as F2I -- dst-type < src-type < rounding < NTZ < RELU
    // (GB10 census 2026-11-04: `F2IP.U8.F32.TRUNC.NTZ`, cubit printed
    // `F2IP.F32.NTZ.TRUNC.U8`; nvdisasm -b SM121/SM120 agree). RELU trails (the
    // RELU'd F2IP words carry it last in the vendor text).
    if base == "F2IP" {
        match m {
            "U8" | "S8" | "U16" | "S16" | "U32" | "S32" | "U64" | "S64" => return 4,
            "F16" | "F32" | "F64" | "BF16" => return 5,
            "FLOOR" | "CEIL" | "RN" | "TRUNC" => return 6,
            "NTZ" => return 7,
            "RELU" => return 8,
            _ => {}
        }
    }
    // BUG-274: HFMA2 packed-f16-imm op-suffix lattice — vendor prints the
    // modifiers in the order `.F32 .FMZ .SAT` (arb274: all 8 legal bit
    // combos of the [79:76] window, nvdisasm 13.3.73 raw -b, x4 models).
    // The generic priorities put SAT (3) before F32/FMZ (5), i.e. backwards.
    // BUG-324: the same first-position window law holds on the HMUL2
    // pure-reg/clustered lattices (0x232/0xc32; vendor
    // `HMUL2.BF16_V2.FTZ.SAT` / `HMUL2.BF16_V2.FMZ.SAT`, arb324 C-sweep x4
    // models). HMUL2 never arms F32 (INVALID1) / OOB (INVALID3) / RELU, so
    // the F32/OOB prio arms below stay inert for it.
    // BUG-419: the same first-position window law extends to the HADD2 FI FI
    // frame (0x430; arb419 route-combo sweep x4 models AGREE EVERY: vendor
    // `HADD2.F32.SAT` / `HADD2.FTZ.SAT` / `HADD2.BF16_V2.FTZ.SAT`; route bits
    // b77=.SAT b78=.F32 b80=.FTZ b85=.BF16_V2). RELU/OOB inert on HADD2
    // (b79/b76 vendor-inert there) -- those prio arms stay dead for it.
    if base == "HFMA2" || base == "HMUL2" || base == "HADD2" {
        match m {
            // BUG-285: the b85 cross-key prints FIRST on the packed-f16 imm
            // family (vendor `HFMA2.BF16_V2.FTZ.SAT` / `.BF16_V2.FMZ.RELU`,
            // arb285 F/G/R sets x4 models; b85+b78 = vendor INVALID3 so
            // BF16_V2 never co-occurs with F32, prio-0 is safe). Same
            // first-position law as the HSETP/HSETP2 arm below.
            "BF16_V2" => return 0,
            "F32" => return 1,
            // BUG-279: {b80,b76} is a 2-bit vendor enum printing FMZ / FTZ /
            // OOB in the same slot (arb279b full [80:76] sweep x4 models) —
            // the three never co-occur in one mod-group, so prio-2 is safe.
            "FMZ" | "FTZ" | "OOB" => return 2,
            "SAT" => return 3,
            _ => {}
        }
    }
    // HSET2 register-result ordering, measured over the full 384-group B300
    // matrix on nvdisasm 13.3: BF16_V2, BF, comparison, FTZ, boolean.
    if base == "HSET2" {
        match m {
            "BF16_V2" => return 0,
            "BF" => return 1,
            "F" | "T" => return 2,
            _ => {}
        }
    }
    // HSETP2.BF16_V2.NEU.AND — the vector-width modifier precedes the comparison
    // in nvdisasm output for the half-precision setp family.
    if m == "BF16_V2" && matches!(base, "HSETP" | "HSETP2") {
        return 0;
    }
    // 2026-11-02 (tools/audit_dynamic.py, 3 584 HSETP2 probe words): nvdisasm 13.1
    // prints `HSETP2.F.H_AND.FTZ.AND` - the comparison, then the half-combine
    // H_AND/H_OR, then FTZ, then the boolean op; the generic buckets put FTZ first.
    if matches!(base, "HSETP" | "HSETP2") {
        match m {
            "F" | "T" => return 1,
            "H_AND" | "H_OR" => return 2,
            "FTZ" => return 4,
            _ => {}
        }
    }
    // 2026-11-02 (audit_dynamic, 144 ISETP words): `ISETP.T.S64.AND` - the
    // constant-true comparison precedes the width like the other comparisons.
    if matches!(base, "ISETP" | "UISETP") && m == "T" {
        return 1;
    }
    // 2026-11-06 (session G, tools/probes/re_sm120_fsetp_dsetp.py + re_sm120_ufsetp.py, nvdisasm 13.1): the
    // constant comparisons of the float setp family precede FTZ like the other comparisons -- `FSETP.F.FTZ.AND`,
    // `UFSETP.T.FTZ.OR`; DSETP names the codes 0 / 15 `MIN` / `MAX` (`DSETP.MIN.AND`, `DSETP.MAX.XOR`) and has no FTZ.
    if matches!(base, "FSETP" | "UFSETP" | "DSETP") && matches!(m, "F" | "T" | "MIN" | "MAX") {
        return 1;
    }
    // 2026-11-07 (session G, tools/probes/re_sm120_fset_fsel_fchk.py, nvdisasm 13.1 on SM120 / SM103 / SM100): the
    // register-destination compare prints `FSET.BF.<cmp>[.FTZ].<bool>` -- BF first, then the comparison (F and T like
    // the others), FTZ, the boolean; the generic ranks printed `FSET.NEU.FTZ.BF.XOR`.
    if base == "FSET" {
        match m {
            "BF" => return 0,
            "F" | "T" => return 1,
            "FTZ" => return 2,
            "AND" | "OR" | "XOR" => return 3,
            _ => {}
        }
    }
    // 2026-11-02 (audit_dynamic, 247 F2FP words): `F2FP.RELU.BF16.F32.PACK_AB` -
    // RELU is the first modifier of the pack conversions.
    // 2026-11-04 (PACK_AB lattice sweep, nvdisasm 13.1: bit 77): `F2FP.SATFINITE.F16.F32.PACK_AB`,
    // `F2FP.SATFINITE.RELU.F16.F32.PACK_AB` - SATFINITE precedes RELU, both precede the types.
    // 2026-11-08 (T-19, tools/probes/re_sm120_rows.py --family half, nvdisasm 13.1): the uniform pack conversion
    // spells its modifiers like F2FP -- `UF2FP.SATFINITE.E4M3.F32.PACK_AB_MERGE_C`, `UF2FP.SATFINITE.RELU.E4M3.…`.
    if matches!(base, "F2FP" | "UF2FP") && m == "SATFINITE" {
        return 0;
    }
    if matches!(base, "F2FP" | "UF2FP") && m == "RELU" {
        return 1;
    }
    if matches!(base, "F2FP" | "UF2FP") && matches!(m, "PACK_AB" | "MERGE_C" | "PACK_AB_MERGE_C") {
        return 6;
    }
    if matches!(base, "F2FP" | "UF2FP") && matches!(m, "RM" | "RP" | "RZ") {
        return 8;
    }
    if base == "F2FP" && m == "RS" {
        return 9;
    }
    if base == "BAR" {
        match m {
            "RED" => return 3,
            "POPC" | "AND" | "OR" => return 4,
            "DEFER_BLOCKING" => return 8,
            _ => {}
        }
    }
    // 2026-11-08 (T-19, tools/probes/re_sm120_rows.py --family memory, nvdisasm 13.1): the bulk reduction prints the
    // two address spaces first (destination, then source -- `UBLKRED.G.S.ADD`, `UBLKRED.G.S.ADD.S32`), then the
    // operation, then the element type and the rounding mode (`UBLKRED.G.INVALID0.ADD.F16.RN` on the sweep).
    if base == "UBLKRED" {
        match m {
            "G" => return 0,
            "S" => return 1,
            "ADD" | "MIN" | "MAX" | "INC" | "DEC" | "AND" | "OR" | "XOR" => return 4,
            "S32" | "U64" | "F16" | "BF16" => return 5,
            "RN" => return 6,
            _ => {}
        }
    }
    // 2026-11-05 (tools/probes/re_sm100_ldtm_sttm.py, 576 words, nvdisasm 13.1 -b SM100/SM103):
    // `LDTM.16dp32bit_t16_t31.x8.PACK16BIT`, `STTM.16dp256bit.x8.EXPAND16BIT` - the shape, then the
    // count, then PACK16BIT / EXPAND16BIT last (the sorted group key puts them before `xN`).
    // 2026-12-12 (isa8): `LDTM.STAT[.16dp32bit_*].xN.{MAX,MIN,MAXABS,MINABS}.F32[.NAN]`.
    if matches!(base, "LDTM" | "STTM") {
        match m {
            "STAT" => return 0,
            s if s.contains("dp") && s.contains("bit") => return 1,
            "x1" | "x2" | "x4" | "x8" | "x16" | "x32" | "x64" | "x128" => return 2,
            "MAX" | "MIN" | "MAXABS" | "MINABS" => return 3,
            "F32" | "S32" | "U32" => return 4,
            "NAN" => return 6,
            "PACK16BIT" | "EXPAND16BIT" => return 9,
            _ => {}
        }
    }
    // 2026-11-04 (tools/probes/re_sm120_mufu_ur.py, 494 words): `MUFU.EX2.F16`, `MUFU.COS.BF16` -
    // the function precedes the half type.
    if base == "MUFU" && matches!(m, "COS" | "SIN" | "EX2" | "LG2" | "RCP" | "RSQ" | "RCP64H" | "RSQ64H" | "SQRT" | "TANH") {
        return 0;
    }
    // op18: UTCATOMSWS — nvdisasm order: 2CTA < op (FIND_AND_SET/AND) < ALIGN
    // (UTCATOMSWS.2CTA.FIND_AND_SET.ALIGN, UTCATOMSWS.FIND_AND_SET.ALIGN).
    if base == "UTCATOMSWS" {
        match m {
            "2CTA" => return 1,
            "FIND_AND_SET" | "AND" | "OR" | "XOR" | "EXCH" => return 4,
            "ALIGN" => return 5,
            _ => {}
        }
    }
    // UIMAD high-half mode precedes signedness (NVIDIA SM120 corpus).
    if base == "UIMAD" && m == "HI" { return 3; }
    // BUG-226e: I2F prints the source width-type BEFORE the rounding mode
    // (vendor `I2F.U32.RP` / `I2F.U64.RP`, 1,467 pop226e witnesses; donor mg
    // names are alphabetical `RP,U32` so the stable sort used to keep the
    // rounding mod first; donor-side print-order defect left for the donor
    // stream).
    if base == "I2F" {
        match m {
            "RP" | "RM" | "RN" | "RZ" => return 7,
            _ => {}
        }
    }
    // BUG-241: UI2F prints the source width-type BEFORE the rounding mode
    // (vendor `UI2F.U32.RP`; arb241-crafted word + I2F law precedent 226e).
    if base == "UI2F" {
        match m {
            "RP" | "RM" | "RN" | "RZ" => return 7,
            _ => {}
        }
    }
    // BUG-226e: FENCE prints the VIEW qualifier first (vendor
    // `FENCE.VIEW.ASYNC.T`; 8 T + 23 S pop226e corpus words).
    if base == "FENCE" && m == "VIEW" {
        return 0;
    }
    // BUG-226e: USETMAXREG prints the operation before the pool qualifier
    // (`USETMAXREG.DEALLOC.CTAPOOL 0x18` / `USETMAXREG.TRY_ALLOC.CTAPOOL UP0,
    // 0xe0`; 11/4 pop226e witnesses).
    if base == "USETMAXREG" {
        match m {
            "DEALLOC" | "TRY_ALLOC" => return 1,
            "CTAPOOL" => return 2,
            _ => {}
        }
    }
    // BUG-157: SYNCS — nvdisasm order is ARRIVE/PHASECHK < TRANS64 < RED <
    // OPTOUT < A-selector (vendor corpus: SYNCS.ARRIVE.TRANS64.RED.A1T0, never
    // .ARRIVE.RED.TRANS64); TRYWAIT follows TRANS64 on the PHASECHK side.
    // HIDDEN-B300 measured A0T1/A0TR/A0TX/ART0 and OPTOUT on SM103/SM100.
    if base == "SYNCS" {
        match m {
            "TRANS64" => return 6,
            "RED" | "TRYWAIT" => return 7,
            "OPTOUT" => return 8,
            "A1T0" | "A0T1" | "A0TR" | "A0TX" | "ART0" => return 9,
            _ => {}
        }
    }
    // IMAD.HI means "high-half product" and appears BEFORE the data type: IMAD.HI.U32
    if m == "HI" && matches!(base, "IMAD" | "IMAD_U32" | "IMAD_S32") {
        return 4;
    }
    // SH (shift-count hint) in FLO comes AFTER the data type: FLO.U32.SH
    if m == "SH" {
        return 6;
    }
    // LEA.HI.X.SX32 — SX32 is a suffix that comes AFTER HI and X
    if m == "SX32" && base == "LEA" {
        return 9;
    }
    // ULEA.HI.X.SX32 — same
    if m == "SX32" && base == "ULEA" {
        return 9;
    }
    // UTMA* (TMEM/tensor descriptor ops): nvdisasm order is
    // L2 hint < dimensionality < MULTICAST < 2CTA < op
    // (UTMAPF.L2.3D, UTMALDG.3D.MULTICAST.2CTA, UTMAREDG.3D.ADD).
    if matches!(
        base,
        "UTMALDG" | "UTMASTG" | "UTMAPF" | "UTMAREDG" | "UTMACCTL"
    ) {
        match m {
            "L2" => return 1,
            "1D" | "2D" | "3D" | "4D" | "5D" => return 2,
            "MULTICAST" | "GATHER4" | "SCATTER4" | "IM2COL" | "W" | "W128" => return 3,
            "2CTA" => return 4,
            _ => {}
        }
    }
    // ATOMG/REDG/ATOMS: E first, then operation, then SIZE (BUG-094: vendor
    // prints ATOMG.E.CAS.64.STRONG.SYS, not ATOMG.E.CAS.STRONG.64.SYS), then
    // consistency (STRONG), then scope (GPU/SYS)
    if matches!(base, "ATOMG" | "REDG" | "ATOMS" | "ATOM" | "RED") {
        match m {
            "ADD" | "MIN" | "MAX" | "CAS" | "INC" | "DEC" | "EXCH"
            // mk35: booleans as a subop too (REDG.E.AND.STRONG.GPU; AND/AND? not LOP3)
            | "AND" | "OR" | "XOR"
            // 2026-11-08 (session T-22, tools/probes/re_sm120_atom_aruri.py, nvdisasm 13.1 -b SM121 = SM120 = SM103 =
            // SM100): SAFEADD is the ATOMG op 9 of the 4-bit op field [90:87] (ATOM prints INVALID9 there) and sits in the
            // op slot like the others -- `ATOMG.E.SAFEADD.EF.64.STRONG.GPU`, never `.E.EF.SAFEADD`
            | "SAFEADD"
            // BUG-094b: CAST/SPIN are also an operation name (ATOM.E.CAST.SPIN.64:
            // the size PRINTS after them, before STRONG)
            | "CAST" | "SPIN" => return 4,
            // 2026-11-05 (wave-11 ATOM/ATOMG `_P_R_dARI_R` lattices, 5 777 groups measured against
            // nvdisasm 13.1 one word per group, T/t6/atom_lattice_audit.py): the cache policy
            // prints right after the operation and BEFORE the type / size
            // (ATOMG.E.ADD.EF.64.STRONG.SYS, ATOMG.E.AND.EL.S32.CONSTANT.GPU); the generic bucket
            // (5) sorted it alphabetically among the sizes (`.64.EF`). 925 of the first 1 287
            // lattice groups printed out of order before this arm.
            "EF" | "EL" | "EU" | "LU" | "NA" | "EN" => return 5,
            // BUG-203: nvdisasm prints FTZ/RN in the data-type bucket, between
            // the type and STRONG (ATOMG.E.ADD.F32x2.FTZ.RN.STRONG.GPU, never
            // .E.FTZ.ADD.F32x2...); old generic bucket pinned FTZ to 3 (before
            // the op) — 18 probe203 witnesses (scalar F32 + F32x2/x4 lanes).
            // The types share the bucket (alphabetical within it: F32.FTZ.RN).
            "FTZ" | "RN" | "64" | "128" | "S32" | "U32" | "S64" | "U64" | "F32" | "F64" | "F16x2"
            | "F16x4" | "F16x8" | "BF16x2" | "F32x2" | "F32x4" | "F16" | "BF16" => return 6,
            // BUG-179: nvdisasm prints the POPC return-count qualifier BEFORE
            // the operation (ATOMS.POPC.INC.32, never .INC.POPC); it is the
            // only POPC-bearing row in either table (iter83 whole-table scan).
            // (BUG-181 carried the identical arm; compose keeps one copy.)
            "POPC" => return 3,
            // consistency / memory kind: STRONG, CONSTANT, MMIO (2026-11-05: MMIO and CONSTANT
            // sit in the STRONG slot -- ATOMG.E.EXCH.EF.S32.MMIO.GPU, ATOMG.E.XOR.EF.128.CONSTANT.PRIVATE)
            "STRONG" | "WEAK" | "ACQUIRE" | "RELEASE" | "CONSTANT" | "MMIO" => return 7,
            // BUG-195: SM is a scope too (probe195 g3 sweep: [77:81)=0x5) and
            // prints last like the other scopes (ATOM.E.AND.STRONG.SM, never
            // .AND.SM.STRONG — 3 hexdb anchors, 142-era row render-parity fix).
            // 2026-11-05: VC is a scope as well (ATOMG.E.EXCH.EF.CONSTANT.VC).
            "GPU" | "SYS" | "SM" | "CTA" | "VC" | "GL" | "IL" | "MMU" => return 8,
            // 2026-11-05: PRIVATE prints after the scope (ATOMG.E.ADD.EF.128.STRONG.SM.PRIVATE,
            // ATOMG.E.INC.EL.64.CONSTANT.CTA.PRIVATE), like the LDG/STG arm below.
            "PRIVATE" => return 9,
            _ => {}
        }
    }
    // BUG-098: LDSM (matrix load from shared) - nvdisasm prints tile width
    // BEFORE layout and matrix count LAST: LDSM.16.M88.4 / LDSM.16.M88.2
    // (was LDSM.M88.16.4 / LDSM.2.M88.16 via generic buckets). Vendor anchors:
    // 32 slots in the 2049-cubin census.
    if base == "LDSM" || base == "STSM" {
        // b9p11: STSM shares the LDSM vendor order (BUG-098 anchors; STSM
        // anchor corpus_p12_stmatrix O0 0x190 = STSM.16.M88.4 [R0], R4).
        // 2026-10-29: the 8-bit datatype sits in the same slot as 16
        // (nvdisasm 13.1: STSM.8.MT168.4 [R111+0x10800], R68 and
        // LDSM.8.MT1616.2 R12, [R0+UR5]); the generic size bucket (6)
        // printed it after the shape and the count (STSM.MT168.4.8).
        // 2026-11-02: the FP4/FP6 unpacking datatypes share the slot
        // (nvdisasm 13.1: LDSM.U4x16P64TO8.M816.2 R66, [R72+0xa000]).
        match m {
            "16" | "8" | "U4x16P64TO8" | "U6x16P32TO8" => return 4,
            "M88" | "MT88" | "M816" | "M832" | "MT168" | "MT1616" => return 5,
            "2" | "4" => return 6,
            _ => {}
        }
    }
    // ARRIVES.LDGSTSBAR.64.ARVCNT (nvdisasm 13.1 sweeps 2026-11-02): barrier
    // kind, then the size, then the arrive-count flag.
    if base == "ARRIVES" {
        match m {
            "LDGSTSBAR" => return 4,
            "64" => return 5,
            "ARVCNT" => return 6,
            _ => {}
        }
    }
    // b9p11: UBLKCP.S.G — vendor prints dst space (.S) BEFORE src space (.G)
    // (anchor corpus_b_bulk_cp O0 0x410); generic buckets sorted G first.
    if base == "UBLKCP" {
        match m {
            "S" => return 4,
            "G" => return 5,
            _ => {}
        }
    }
    // b4fill: IMAD.WIDE.U32.X.B90 — the B90 tag prints after X (IMAD.WIDE.U32.X.B90)
    if m == "B90" && base.starts_with("IMAD") {
        return 9;
    }
    // b4fill: LDG cache-policy family — nvdisasm order is
    // E < L1-hint(EL/EF/NA/EU/EN) < L2-hint(ELL2/ENL2/EFL2) < size(256) < consistency < scope
    // (LDG.E.EL.ELL2.256.STRONG.GPU).
    // render-parity (b11, era rt98 anchor): trailing .HINT prints AFTER scope:
    // LDG.E.NA.EFL2.256.STRONG.GPU.HINT (was mis-ordered EFL2.HINT.256...).
    if base == "LDG" || base == "STG" {
        match m {
            // (LU joined the cache slot 2026-11-07 with the 256-bit load's plain keys: `LDG.E.LU.EFL2.256`)
            "EL" | "NA" | "EN" | "EF" | "EU" | "LU" => return 3,
            "ELL2" | "ENL2" | "EFL2" | "RML2" => return 4,
            // 2026-11-07 (session G, tools/probes/re_sm120_ldg256.py, nvdisasm 13.1 on SM120 / SM103 / SM100,
            // the 4 608 groups of the 256-bit load per address form): the LTC width prints after the L2 hint
            // and before the size (`LDG.E.EF.EFL2.LTC128B.256.CONSTANT.CTA`; the generic rank put LTC128B
            // before EFL2 and LTC64B / LTC256B after the size), MMIO sits in the STRONG / CONSTANT slot
            // (`LDG.E.EF.EFL2.256.MMIO.GPU`) and VC is a scope (`LDG.E.EF.EFL2.256.CONSTANT.VC.PRIVATE`) --
            // the plain keys `LDG_R_R_{dARI,ARURI,ARURI64}[_II][_P]` carry these groups (the dotted harvest
            // keys spelled the order in their base_op). 2 590 of the 4 888 dARI fixture words printed out of
            // order before this arm.
            "LTC64B" | "LTC128B" | "LTC256B" => return 5,
            "CONSTANT" | "MMIO" => return 7,
            // BUG-443: STG base (noE offlane) prints scope-class LAST --
            // vendor `STG.CONSTANT.PRIVATE [Rx.U32+URy]` (arb443 noE.CPRIV
            // cross x4 models AGREE); generic bucket 5 would put PRIVATE
            // before CONSTANT(6). Inert for every PRE-443 row: all LDG/STG
            // corpus rows carry PRIVATE verbatim in base_op (machine-emptied
            // mg filter; census x4 legs) -- the only non-verbatim PRIVATE is
            // the BUG-443 noE cross row itself.
            "PRIVATE" => return 9,
            "STRONG" | "WEAK" | "ACQUIRE" | "RELEASE" => return 7,
            "GPU" | "SYS" | "SM" | "CTA" | "VC" => return 8,
            "HINT" => return 9,
            // 2026-11-07 (session G, batch 13, tools/probes/re_sm120_stg256.py, nvdisasm 13.1 on SM120 / SM103 /
            // SM100): the 256-bit store's scope enum has three ORDERED values that print after the scope --
            // `STG.E.EFL2.256.SYS.ORDERED`, `.STRONG.SYS.ORDERED`, `.MMIO.SYS.ORDERED` (the generic rank put the
            // token before the size). Never together with PRIVATE on a measured word.
            "ORDERED" => return 9,
            _ => {}
        }
    }
    // WAVE-11 INTEGRATION (2026-11-05, coldface `b12b226e` / `3eab74e2`): the ATOM/ATOMG/REDG
    // family printed its residency class before the scope class (`ATOMG.E.EXCH.CONSTANT.PRIVATE.CTA`
    // for the vendor's `ATOMG.E.EXCH.CONSTANT.CTA.PRIVATE`). The diagnosis stands; the ranking now
    // lives in the family arm above (T-6 measured the whole wave-11 `ATOM_P_R_dARI_R` /
    // `ATOMG_P_R_dARI_R` lattice, 5 777 groups, against nvdisasm 13.1: cache kind < type/size <
    // STRONG/CONSTANT/MMIO < scope incl. VC < PRIVATE), so no separate arm is needed here.
    // BUG-097: generic-memory LD/ST share the global family order — nvdisasm
    // prints size BEFORE consistency/scope (LD.E.128.STRONG.SYS, ST.E.64.STRONG.GPU),
    // while the generic priority bucketed STRONG/GPU/SYS together with E (all 3) and
    // sizes after (6): a stable sort then kept the table's alphabetical mg order
    // (LD.E.GPU.STRONG, LD.E.STRONG.SYS.128). Without an explicit arm the 2,478-word
    // corpus class diverges from cuobjdump text on the sm103a canon table.
    if base == "LD" || base == "ST" {
        match m {
            "STRONG" | "WEAK" | "ACQUIRE" | "RELEASE" => return 7,
            "GPU" | "SYS" | "SM" | "CTA" => return 8,
            _ => {}
        }
    }
    // BUG-180: LDGSTS — nvdisasm order is E < BYPASS < LTC128B/LTC256B < size
    // (LDGSTS.E.BYPASS.LTC128B.128 [R94], ...; census hexdb 32.2M: mod-order
    // class; table mg strings are alpha "128,BYPASS,E,...").
    if base == "LDGSTS" {
        match m {
            "BYPASS" => return 4,
            "LTC128B" | "LTC256B" => return 5,
            // BUG-359: nvdisasm prints ZFILL after the transfer size
            // (LDGSTS.E.128.ZFILL / LDGSTS.E.BYPASS.128.ZFILL /
            // LDGSTS.E.LTC128B.128.ZFILL; arb359 N2/N5/Z x4 agree; matches
            // the documented order in ptx_lower.rs:3467). Pre-fix the
            // default bucket (5, data-type) printed ".128" AFTER ".ZFILL"
            // on the 100a/103a-era BYPASS+ZFILL donor rows (pre-existing
            // wrong-text class, corpus-invisible: 0 claimed words in the
            // 30,049-slot desc battery); the 359 alloc-cross graft inherits
            // the same string mechanism. ZFILL occurs under LDGSTS only.
            "ZFILL" => return 7,
            _ => {}
        }
    }
    // render-parity (b11, era rt98 anchor: LOP3.LUT.PAND): in the LOP3 family the
    // PAND boolean qualifier prints AFTER LUT, not before (generic LUT=9 would
    // still lose to PAND's default 5 — pin explicitly per family).
    if matches!(base, "LOP3" | "ULOP3" | "PLOP3" | "UPLOP3") && m == "PAND" {
        return 10;
    }
    // BUG-192 / b11 (RP-2): REDUX/CREDUX — nvdisasm prints the reduction
    // function BEFORE the data type (REDUX.SUM.S32, REDUX.MAX.S32,
    // CREDUX.MAX.S32; vendor census 9,190 words, zero .S32-first). The stable
    // alphabetical key order ("S32,SUM") rendered the wrong S32-first glyph.
    if matches!(base, "REDUX" | "CREDUX") {
        match m {
            "AND" | "OR" | "XOR" | "SUM" | "MIN" | "MAX" | "ANY" | "ALL" => return 4,
            _ => {}
        }
    }
    // 2026-11-03 (dynamic audit, nvdisasm 13.1 x 30 BRA words): the uniform
    // branch prints `.U` before the convergence qualifier - `BRA.U.ANY`, not
    // `BRA.ANY.U` (the alphabetical group name "ANY,U").
    if base == "BRA" {
        match m {
            "U" => return 2,
            "ANY" | "ALL" => return 5,
            _ => {}
        }
    }
    // BUG-192 / b11 (RP-2): UTCCP — nvdisasm prints the direction pair T.S
    // before 2CTA and the shape (UTCCP.T.S.2CTA.128dp128bit; arb190a
    // nvdisasm-13.3.73 bit-scan + 192-b battery anchors). Legacy key order
    // ("...shape,S,T") rendered "UTCCP.128dp128bit.S.T".
    if base == "UTCCP" {
        match m {
            "T" => return 1,
            "S" => return 2,
            "2CTA" => return 3,
            _ => {}
        }
    }
    mod_priority(m)
}

// ── guard ─────────────────────────────────────────────────────────────────────

fn format_guard_uni(fields: &[&DecodedField], uni: bool) -> String {
    let mut guard_val: Option<u64> = None;
    let mut extra_neg = false;

    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "guard" => guard_val = Some(f.value),
            "guard_neg" => extra_neg = f.value != 0,
            _ => {}
        }
    }

    let v = guard_val.unwrap_or(7);
    let pred = v & 0x7;
    let neg = ((v >> 3) & 1) != 0 || extra_neg;

    if pred == 7 && !neg {
        return String::new(); // PT (unconditional, no negation)
    }
    let neg_s = if neg { "!" } else { "" };
    // pred==7 + neg → @!PT or @!UPT (uniform)
    let pt_name = if pred == 7 {
        if uni {
            "UPT".to_string()
        } else {
            "PT".to_string()
        }
    } else if uni {
        format!("UP{pred}")
    } else {
        format!("P{pred}")
    };
    format!("@{neg_s}{pt_name}")
}

// ── operand dispatch ──────────────────────────────────────────────────────────

// One call site (to_sass_impl); the eight inputs are the decoded row's
// context and bundling them into a struct would only move the same values.
#[allow(clippy::too_many_arguments)]
fn format_operand(
    op_type: &str,
    fields: &[&DecodedField],
    mod_group: &str,
    ins_key: &str,
    tok: i32,
    raw: u128,
    ef_flags: u32,
    lossless: bool,
    all_fields: &[DecodedField],
) -> String {
    match op_type {
        // R/UR type: when the field has imm extraction instead of reg/ureg
        // (e.g. IMAD.SHL Rb=imm, USHF shift=imm), format as immediate.
        "R" | "UR"
            if fields.iter().any(|f| {
                let e = norm_ext(&f.extraction);
                e.starts_with("imm") && !e.contains("shr")
            }) =>
        {
            format_imm(fields, mod_group, ins_key, lossless)
        }
        // R with a byte_sel field (R2P/I2F "R0.B1" form): append .B<n> when set.
        "R" => {
            let s = format_reg(fields, mod_group, tok, raw, ins_key, ef_flags);
            let bsel = fields
                .iter()
                .find(|f| {
                    matches!(norm_ext(&f.extraction).as_str(), "byte_sel" | "bytesel")
                        && f.value != 0
                })
                .map(|f| f.value);
            match bsel {
                Some(b) => format!("{s}.B{b}"),
                None => s,
            }
        }
        // RPCMOV's implicit PC register is the literal symbol Rpc.LO. Its
        // canonical rows fix the selector bit instead of modeling an integer.
        "II" if ins_key.starts_with("RPCMOV_") => "Rpc.LO".to_string(),
        // BMOV.64's first operand is the special register ATEXIT_PC: nvdisasm 13.1 prints it for every
        // value of [23:16] on the four targets (T-11, 2026-11-06, T/t11/exc_probe.py); the harvest row
        // `BMOV.64_II_UR [64]` carried the token without a field and cubit printed `0x0`.
        "II" if ins_key.starts_with("BMOV.64_II_UR") => "ATEXIT_PC".to_string(),
        // R2P destination: always the predicate-register file token "PR"
        // (parsed as imm-0 in the corpus; printing the numeral round-trips
        // but loses the architectural form nvdisasm emits).
        "II" if ins_key.starts_with("R2P") && tok == 1 => "PR".to_string(),
        // P2R second operand (mirror of R2P above): vendor always prints the
        // literal "PR" for the baked imm slot. Measured x4 models on 6 imm
        // values (arb313 D, BUG-313): 'P2R R6, PR, R12, 0x80000000'.
        "II" if ins_key.starts_with("P2R") && tok == 2 => "PR".to_string(),
        // Uniform-predicate bank token: UPR is the architectural destination
        // of UR2UP and the second operand of UP2UR, never the numeral zero.
        "II" if (ins_key.starts_with("UP2UR") && tok == 2)
            || (ins_key.starts_with("UR2UP") && tok == 1) => "UPR".to_string(),
        // The plain K1 DEPBAR operand is a six-bit dependency mask printed as one brace list.
        "II" if ins_key == "DEPBAR_II" && tok == 1 => {
            let mask = fields.first().map(|f| f.value as u8).unwrap_or(0);
            let ids: Vec<String> = (0..=5).rev().filter(|id| mask & (1 << id) != 0)
                .map(|id| id.to_string()).collect();
            format!("{{{}}}", ids.join(","))
        }
        // DEPBAR.LE's first operand is a scoreboard id; nvdisasm prints SB<n>.
        "II" if ins_key.starts_with("DEPBAR") && tok == 1 => {
            let n = fields
                .iter()
                .find(|f| norm_ext(&f.extraction) == "imm")
                .map(|f| f.value)
                .unwrap_or(0);
            format!("SB{n}")
        }
        // For LOP3/LOP2/ULOP3 last P/UP operand: decode inv from bit 90 (not bit 87).
        // The trailing pred for these instructions uses bits[90:87]: bit90=inv, bits[89:87]=pred.
        // Only applies to LOP3/LOP2/ULOP3 (NOT PLOP3 which has different pred layout).
        "P" | "UP"
            if (ins_key.starts_with("LOP3")
                || ins_key.starts_with("LOP2")
                || ins_key.starts_with("ULOP3"))
                && is_last_token(tok, ins_key) =>
        {
            format_lop3_pred_with_fields(fields, raw, op_type == "UP")
        }
        // LEA/ULEA trailing pred: when table maps both output+trailing pred to same
        // token_idx, the trailing P slot has no fields. Extract from bits[89:87]+bit[90].
        "P" if fields.is_empty()
            && is_last_token(tok, ins_key)
            && matches!(ins_key.split('_').next().unwrap_or(""), "LEA" | "ULEA") =>
        {
            let pred = ((raw >> 87) & 0x7) as u64;
            let inv = ((raw >> 90) & 1) != 0;
            let inv_s = if inv { "!" } else { "" };
            if pred == 7 {
                format!("{inv_s}PT")
            } else {
                format!("{inv_s}P{pred}")
            }
        }
        // BUG-419: HFMA2 two-imm R-final RELU trailing slot -- PT elided
        // (arb419 x4 models); non-TP values print as-is.
        "P" if crate::table::relu_pt_elide_key(ins_key) => {
            let s = format_pred_with_raw(fields, false, 0);
            if s == "PT" {
                String::new()
            } else {
                s
            }
        }
        // BUG-458b F5: era P-dest F2FP keys (no pred field anywhere in the
        // row set) -- vendor elides a PT dest (arb458bf fresh law x2 legs);
        // non-PT values print as-is. Mirror of the 419 arm above.
        "P" if crate::table::f2fp_p_dest_pt_elide_key(ins_key) => {
            let s = format_pred_with_raw(fields, false, 0);
            if s == "PT" {
                String::new()
            } else {
                s
            }
        }
        "P" => format_pred_with_raw(fields, false, 0),
        "UP" => format_pred_with_raw(fields, true, 0),
        // UR slot: if no ureg field present, use raw fallback (for USHF II-typed UR slots)
        "UR" => {
            let s = format_ureg_raw(fields, raw, ins_key);
            // BUG-234: FFMA2 UR-form t3 lane decoration. The donor UR row
            // pins b88=1 (other cells fail-closed), so .F32 is the only
            // reachable shape (graft arb234z x{100a,103a}, corpus 512/512).
            // Donor UR rows have no opmod fields for this slot.
            let opcode = ins_key.split('_').next().unwrap_or("");
            if crate::table::is_sm103a_encoding_family(ef_flags) {
                if let Some(suffix) = crate::table::fp32x2_shape_suffix(opcode, tok, raw) {
                    let base = s.split('.').filter(|part| {
                        !matches!(part.trim_end_matches('|'), "F32" | "F32x2" | "HI_LO" | "LO_HI" | "NP" | "INVALID3")
                    }).collect::<Vec<_>>().join(".");
                    return if s.ends_with('|') {
                        format!("{}.{}|", base.trim_end_matches('|'), suffix.join("."))
                    } else {
                        format!("{base}.{}", suffix.join("."))
                    };
                }
            }
            // SM120's donor UR form has no B300 row and keeps its old text.
            if ins_key == "FFMA2_R_R_UR_R" && tok == 3 {
                format!("{s}.F32")
            } else {
                s
            }
        }
        "II" | "IM" | "LO" => format_imm_or_reg(fields, mod_group, ins_key, tok, raw, ef_flags, lossless),
        "FI" => format_float_imm(fields, lossless),
        "L" | "SR" => format_lit_or_sysreg(fields, mod_group, raw),
        // BUG-179 (superset of parked-BUG-157): SYNCS- and ATOMS-family ARI
        // rows carry the uniform-register window baked as URZ in and_base
        // (0xff @ [64:72)) and have no UR field. These two families PRINT the
        // sink explicitly in vendor output (`SYNCS.ARRIVE.TRANS64.A1T0 RZ,
        // [R5+URZ+0x130], RZ`; `ATOMS.POPC.INC.32 RZ, [R0+URZ+0x3c]`), while
        // the other baked-sink families (LDGSTS_ARI_ARI{,_P}, STAS_ARI_R)
        // elide it (iter83 census: 2,183 LDGSTS + 5 STAS machine anchors,
        // zero vendor `+URZ`; nvdisasm arb179 D/E). Self-guarded on the raw
        // window so relaxed/broad fallback matches stay legacy-shaped.
        // 2026-11-06 (audit): the window must really be the baked sink -- when a register operand
        // of the row lives at [71:64] (`ATOMS.CAST.SPIN PT, [R7+0x10], R8, RZ`: the fourth operand),
        // its RZ is an operand, not a uniform sink, and the vendor prints no `+URZ`.
        "ARI"
            if (ins_key.starts_with("SYNCS") || ins_key.starts_with("ATOMS"))
                && !fields.iter().any(|f| {
                    matches!(
                        norm_ext(&f.extraction).as_str(),
                        "sub_ur0" | "sub_ur1" | "ureg"
                    )
                })
                && !all_fields.iter().any(|f| f.shift == 64 && f.bits == 8 && norm_ext(&f.extraction) == "reg")
                && ((raw >> 64) & 0xFF) == 0xFF =>
        {
            format_syncs_ari(fields, raw, ins_key)
        }
        // BUG-038/017: LDS/STS with a scaled-index address ([R9.X8+..]/
        // [R9.X16+..]) — the addr_scale field carries the suffix. Scale=0
        // prints exactly like format_addr (historical shape preserved for
        // every existing entry).
        "ARI"
            if (ins_key.starts_with("LDS") || ins_key.starts_with("STS"))
                && fields
                    .iter()
                    .any(|f| norm_ext(&f.extraction) == "addr_scale") =>
        {
            format_lds_scaled_addr(fields, rz_signed_elide(ins_key))
        }
        // BUG-180: LDGSTS second (global-src) address is 64-bit
        // [Rn.64(+URm)(+s12off)] (arb180c t1/u2); STAS prints its shared
        // address with .64 unconditionally ([R3.64] odd legal, arb180 s3).
        "ARI" | "AI" if ins_key.starts_with("LDGSTS") && tok == 2 => format_ldgsts_src(fields, raw,
            ef_flags == crate::elf_builder::EF_CUDA_SM120 && matches!(raw & 0xfff, 0xdae | 0xfae)),
        "ARI" | "AI" | "ARURI" if ins_key.starts_with("STAS") && tok == 1 => format_addr_wide64(fields, raw),
        "ARI" | "AI" => format_addr(fields, raw, rz_signed_elide(ins_key)),
        // STS/LDS/LDSM use [R+UR+off] format, not desc[UR][R.64+off].
        // starts_with covers size-suffixed variants: STS.64, LDS.128, etc.
        // 2026-11-04: LDL/STL (local memory) print the same plain sum - nvdisasm 13.1
        // `LDL.64 R14, [R18+UR12+0x20]` (sm120 row LDL_R_ARURI measured by
        // tools/probes/re_sm120_ldl_aruri.py; the sm121a twin printed the fabricated
        // desc[UR][R.64+off] form for 95 words of the GB10 census).
        "ARURI"
            if {
                let op = ins_key.split('_').next().unwrap_or("");
                op.starts_with("STS") || op.starts_with("LDS") || op.starts_with("LDSM")
                    || op.starts_with("LDL") || op.starts_with("STL")
            } =>
        {
            format_sts_lds_addr(fields, raw)
        }
        // BUG-180: LDGSTS splits ARURI by slot — tok1 is the SHARED-memory
        // destination and prints like STS/LDS [Rn+URm(+off)] (vendor
        // [R140+UR32]; pre-fix this was a fabricated desc[UR..][R..64] form);
        // tok2 is the GLOBAL 64-bit source [Rn.64(+URm)(+s12off)].
        "ARURI" if ins_key.starts_with("LDGSTS") && tok == 1 => format_ldgsts_shdst(fields, raw),
        "ARURI" if ins_key.starts_with("LDGSTS") && tok == 2 => format_ldgsts_src(fields, raw,
            ef_flags == crate::elf_builder::EF_CUDA_SM120 && matches!(raw & 0xfff, 0xdae | 0xfae)),
        // 2026-11-08 (session T-22, tools/probes/re_sm120_atom_aruri.py, nvdisasm 13.1 -b SM121 = SM120 = SM103 = SM100):
        // the global atomics' plain uniform-indexed U32 form -- the measured keys `ATOM_P_R_ARURI_R` / `ATOMG_P_R_ARURI_R`
        // (8 640 + 9 600 groups on sm121a) and the dotted `ATOM.E.*` / `ATOMG.E.*` harvest / `.EL` keys of the other tables --
        // prints `[Ra.U32+URb(+off)]` with RZ printed (`[RZ.U32+URb]`, never elided, never the `???255` glyph) and the signed
        // 23-bit offset. The width is the key's (bit 63 clear; the `.64` base is the `_ARURI64_R` twin) and is NOT read from
        // bits [91:90]: on the atomics bit 90 is the top bit of the 4-bit op field ([90:87]: 8 EXCH, 9 SAFEADD), so the BUG-099
        // width rule of the generic arm below would print a false `.64` for every EXCH / SAFEADD word -- bit 90 is masked
        // out of the word handed to the formatter, which then has no width mode to read.
        "ARURI"
            if ins_key == "ATOM_P_R_ARURI_R"
                || ins_key == "ATOMG_P_R_ARURI_R"
                || ins_key.starts_with("ATOM.E.")
                || ins_key.starts_with("ATOMG.E.") =>
        {
            format_plain_u32_ur(fields, raw & !(1u128 << 90), false, false, false, false, lossless)
        }
        // BUG-038: plain uniform-indexed LDG.E/STG.E forms (class bytes 0x81/0x86)
        // render as [Rn.U32+URm(+0xoff)], not desc[UR][R.64] (that's the dARI world).
        // BUG-097: same plain-u32-ur shape on generic-memory LD_R_ARURI/ST_ARURI_R
        // (nvdisasm: `LD.E R0, [RZ.U32+UR4]`); the desc-form print mislabels the UR
        // index as a descriptor selector and silently changes the instruction's
        // meaning for RE text.
        // 2026-11-07 (session G, batch 12, tools/probes/re_sm120_ldg256.py): the measured plain keys of the
        // 256-bit load's U32 uniform-indexed form (`LDG_R_R_ARURI[_II][_P]`, 1 152 groups each, bit 75 clear)
        // print the BUG-474 law -- `[Ra.U32+URb(+off)]`, base 255 elided to `[URb(+off)]` in the display print
        // and `[RZ.U32+URb(+off)]` in the lossless one (nvdisasm 13.1 on SM120 / SM103 / SM100). Batch 13
        // (tools/probes/re_sm120_stg256.py): the 256-bit store's plain keys `STG_ARURI_R_R[_II]` the same way.
        "ARURI"
            if ins_key.starts_with("LDG.E")
                || ins_key.starts_with("STG.E")
                || ins_key.starts_with("REDG.E")
                || ins_key.starts_with("ATOMG.E")
                || ins_key.starts_with("LD_")
                || ins_key.starts_with("ST_")
                || ins_key == "LDG_R_R_ARURI"
                || ins_key.starts_with("LDG_R_R_ARURI_")
                || ins_key.starts_with("STG_ARURI_R_R")
                // 2026-11-07 (session G, batch 14, tools/probes/re_sm120_redg.py): the measured plain key
                // `REDG_ARURI_R` (6 144 groups, bit 90 clear) -- `[Ra.U32+URb(+off)]`, RZ printed (`[RZ.U32+URb]`)
                || ins_key == "REDG_ARURI_R" =>
        {
            // BUG-446: EFL2.256 NA family (121a-only keys) prints the address
            // width-fixed U32 + <<5-scaled signed offset (arb446 law).
            // BUG-466: x3 ELL2.256 dARI-era graft keys (.ELL2. x LDG.E./STG.E.)
            // ride the same efl2_na mode (arb466/466b x3: width U32 fixed,
            // base255 elide [URm], UR URZ@0xff, imm17/19 signed<<5, b76 kill).
            // BUG-474: plain (nNA) E*L2.256 U32-sibling rows ('_ARURI',
            // b75=0; blizniaki calej rodziny 464/465/468 strona .64) -- width
            // zawsze 'U32' (STG surowe [91:90]==3 NIE moze leakowac '.64'
            // regula 099; LDG [91:90]==2), baza 255 -> czysta elizja
            // '[URm(+off)]' (arb474/474b/474c/474d 250 sond nvdisasm 13.3.73
            // raw -b x4 AGREE EVERY/DIVERGENT=0). Scopowane kluczem (graft
            // canonical) + bitem ramki b75==0; R3-469-style: flaga efl2_na
            // NIE hijackowana (inna semantyka NA); ELL2-celle spelniaja oba
            // warunki (efl2_na || plain_u32) -- wynik identyczny, zero zmiany
            // zachowania pre-key (claim-space tych komorek przed graftem =
            // HOLE, claim474 218/218 x noga).
            let plain_u32 = ((ins_key.starts_with("LDG.E.") || ins_key.starts_with("STG.E."))
                && (ins_key.contains(".EFL2.")
                    || ins_key.contains(".ENL2.")
                    || ins_key.contains(".ELL2."))
                && !ins_key.contains(".NA.")
                && (raw >> 75) & 1 == 0)
                // session G batch 12: the measured plain keys (every group incl. the NA ones; bit 75 is clear on all)
                || ins_key == "LDG_R_R_ARURI"
                || ins_key.starts_with("LDG_R_R_ARURI_")
                // session G batch 13: the 256-bit store's measured U32 keys (the same law, bit 75 clear)
                || ins_key.starts_with("STG_ARURI_R_R");
            let efl2_na = ins_key.starts_with("LDG.E.NA.EFL2")
                || ins_key.starts_with("STG.E.NA.EFL2")
                || (ins_key.contains(".ELL2.")
                    && (ins_key.starts_with("LDG.E.") || ins_key.starts_with("STG.E.")));
            // BUG-461 doctrine, applied to the whole plain 64-bit-base family (T-11, 2026-11-06,
            // nvdisasm 13.1 -b SM120 = SM103: `LDG.E.LTC128B.128 R4, [???255.64+UR6+0x10]`,
            // `STG.E.128 [???255.64+UR5+0x10], R6`, `ST.E.64 [???255.64+UR5+0x10], R6`; the U32
            // width prints `[RZ.U32+UR6+0x10]` normally): base 255 under the `.64` width is the
            // vendor's degenerate glyph, printed text-faithfully like the REDG / ATOMG `.EL`
            // twins; the encoder refuses to mint it (BUG-461 mint-side).
            let glyph255 = !efl2_na && !plain_u32 && (raw >> 90) & 0b11 == 0b11;
            format_plain_u32_ur(fields, raw, efl2_na, glyph255, false, plain_u32, lossless)
        }
        // BUG-454: REDG plain uniform-indexed 64-bit address family
        // (_ARURI64_R rows; ERR-268 recanon fleet-side). Same bracket law
        // as the BUG-038 arm (arb454, 157 gated probes x4 AGREE EVERY /
        // DIVERGENT=0: URZ@0xff, imm24 signed win24, RZ kept visible).
        // Every claimed word pins b90=1 & b91=1, so the BUG-099 raw width
        // rule (.64 iff [91:90]==3) already prints the '.64' glyph.
        // BUG-461 (text-parity, rejestr 452 sec.5): vendor nvdisasm 13.3.73
        // era-gated x4 AGREE EVERY renders the REDG .64 ARURI64 form with
        // base[24:32)==255 as the degenerate glyph '[???255.64+UR..]' (rc=0;
        // 452 swiadomie wybral HOLE-parity -- claim_forbid zdjety data-side
        // przez patch461 = canonical f58ed16; mint-side nadal refuse = arm
        // encodera BUG-461). Bazy 0..254 drukuja 'R{n}.64' jak dotychczas;
        // U32-form (b90=0) nie przechodzi przez ta galaz.
        // 2026-11-07 (session G, batch 14, tools/probes/re_sm120_redg.py): the measured plain key `REDG_ARURI64_R`
        // (3 072 groups) prints the same law -- `[Ra.64+URb(+off)]`, base 255 as the vendor's `???255` glyph.
        "ARURI64" if ins_key.starts_with("REDG.E") || ins_key == "REDG_ARURI64_R" => format_plain_u32_ur(fields, raw, false, true, false, false, lossless),
        // 2026-11-06 (tools/probes/re_sm120_atomg_el_aruri64.py, nvdisasm 13.1 -b SM120/SM103/SM100):
        // the 64-bit-base twin of the plain `.EL` atomic, `ATOMG.E.<op>.EL.STRONG.GPU Pd, Rd,
        // [Ra.64+URb(+off)], Rb` (width bit 63 set, rows `..._P_R_ARURI64_R`): the `.64` glyph is part
        // of the frame (bits 90/91 are not the width here), base 255 prints the degenerate `???255`
        // like the REDG twin (BUG-461), the offset is the signed 23-bit window of the U32 row.
        "ARURI64" if ins_key.starts_with("ATOMG.E.") || ins_key == "ATOMG_P_R_ARURI64_R" => {
            format_plain_u32_ur(fields, raw, false, true, true, false, lossless)
        }
        // BUG-464: plain (nNA) EFL2.256 ARURI64 family (klucze graftu
        // LDG.E.EFL2.256_R_R_ARURI64{,_P,_II,_II_P} / STG.E.EFL2.256_ARURI64_R_R{,_II}).
        // Tekst vendora: '[R{n}.64+UR{m}(+-off)]' zawsze z '.64' (b75 frame),
        // baza 255 -> elizja '[URm(+off)]' (czysta, mintowalna; 448-pattern).
        // BUG-465: modsub lattice nad ta sama frame -- L1 [85:84] {EF,EL,LU}
        // + L2-hint [82:81] {EFL2,ENL2,ELL2} zastepuje zawsze wklada
        // 'EFL2' w base_op (np. 'LDG.E.ENL2.256', 'LDG.E.LU.ELL2.256.CONSTANT.CTA'),
        // wiec guard != starts_with('*_EFL2'). Warte pola adresu klonuja
        // donorskie wiersze 464 verbatim (tylko piny [77:86) + base_op),
        // wiec kazdy ARURI64-klucz niosacy token L2-hintu drukuje ten sam
        // law-text vendora (arb465b 382 slowa x4 AGREE EVERY). Outer-scope
        // audyt key-setu: pre keys z '_ARURI64' pod LDG.E/STG.E == rodzina
        // 464 (6/noga), post == +1146/noga (wszystkie z '.E*L2.256').
        // NA-side zostaje na armie BUG-446 (sig 'ARURI', inny zmecz).
        // 2026-11-07 (session G, batch 11, tools/probes/re_sm120_ldg256.py): the measured plain keys of the
        // 256-bit load's `.64` uniform-indexed form (`LDG_R_R_ARURI64[_II][_P]`, 1 152 groups each) print the same
        // law -- `[Ra.64+URb(+off)]`, base 255 elided to `[URb(+off)]` (nvdisasm 13.1 on SM120 / SM103 / SM100).
        // Batch 13 (tools/probes/re_sm120_stg256.py): the 256-bit store's plain keys `STG_ARURI64_R_R[_II]` too.
        "ARURI64"
            if ((ins_key.starts_with("LDG.E.") || ins_key.starts_with("STG.E."))
                && (ins_key.contains(".EFL2.")
                    || ins_key.contains(".ENL2.")
                    || ins_key.contains(".ELL2.")))
                || ins_key.starts_with("LDG_R_R_ARURI64")
                || ins_key.starts_with("STG_ARURI64_R_R") =>
        {
            format_plain_u32_ur(fields, raw, false, false, true, false, lossless)
        }
        // BUG-099/095: canon-era key names LDG_R_ARURI / STG_ARURI_R whose
        // repaired mod groups carry the same plain (reg/ureg/imm) field shape
        // as the sm120-native rows above must print the same bracket form
        // (pre-fix they printed desc[UR][R.64] = fabricated semantics for
        // raw-UR words, e.g. corpus `LDG.E R10, [R12.64+UR12+0x80]`). Junk
        // desc-form sibling mod groups keep sub_* fields and stay on
        // format_aruri below, so legit desc claims are untouched.
        // BUG-442: same plain bracket for the canon-era sub_*-shaped plain
        // rows (STG_ARURI_R 'E'/'64,E'/'128,E': sub_r0/sub_ur1/sub_imm1 =
        // base/UR/offset slots; the decoding token carries no 'reg' field, so
        // the pre-442 guard never fired and the (1,1) free-form printed the
        // fabricated desc form). The desc-shape siblings (sub_r1+sub_ur0)
        // still fail the guard and stay on format_aruri.
        // LDGMC uses a plain extended global address, with a separate
        // uniform index. It does not use the descriptor spelling.
        "ARURI" if ins_key.starts_with("LDGMC_") =>
            format_plain_u32_ur(fields, raw, false, false, true, false, lossless),
        "ARURI"
            // BUG-469: widthless-ARURI graft sm121a covers pred-dest arms too
            // ('LDG_P_R_ARURI{,_P}' plain band, 'LDG.E.EF{,.LTCnm}_P_R_ARURI_P'
            // EF band b84=0) -- same plain bracket law [Rn.U32/.64+URm+off]
            // (arb469/arb469b x4 AGREE); ef pred-elide at 7 excluded via
            // claim_forbid in tables (standing 483).
            if (ins_key.starts_with("LDG_R_ARURI")
                    || ins_key.starts_with("STG_ARURI_R")
                    || ins_key.starts_with("LDG_P_R_ARURI")
                    || (ins_key.starts_with("LDG.E.EF") && ins_key.contains("_P_R_ARURI")))
                && fields
                    .iter()
                    .any(|f| matches!(norm_ext(&f.extraction).as_str(), "ureg" | "sub_ur1"))
                && fields
                    .iter()
                    .any(|f| matches!(norm_ext(&f.extraction).as_str(), "reg" | "sub_r0")) =>
        {
            // the same BUG-461 glyph law as the LDG.E / STG.E arm above (T-11): `.64` + base 255
            format_plain_u32_ur(fields, raw, false, (raw >> 90) & 0b11 == 0b11, false, false, lossless)
        }
        // BUG-154: SYNCS.PHASECHK.TRANS64[.TRYWAIT] ARURI rows are plain
        // uniform-datapath bracket addresses in vendor text --
        // [Rn+URm(+0xoff)] with the UR part printed explicitly (0xff = URZ,
        // vendor never prints bare [Rn] here). The generic desc[UR][R.64]
        // print below fabricates descriptor semantics (149/150-class).
        "ARURI" if ins_key.starts_with("SYNCS") => format_syncs_addr(fields),
        // Per-arch ATOMS uniform-window address law (BUG-181 made the split
        // explicit): sm120 vendor glyph [URn+off] (RZ base elided) /
        // [Rm+URn+off] (arb181d A_*/B_* probes, nvdisasm 13.3.73 sm_120a);
        // the sm103a family keeps the BUG-143 plain bracket [R+UR+off] with
        // the base sentinel printed (130 vendor anchors; documented
        // render-parity delta vs nvdisasm's RZ elision).
        // ARRIVES.LDGSTSBAR (2026-11-02, nvdisasm 13.1 sweeps) prints the same
        // sm120 glyph: [URn(+off)] with the RZ base elided, [Rm+URn(+off)] otherwise.
        "AURI" | "ARURI"
            if (ins_key.starts_with("ATOMS") || ins_key.starts_with("ARRIVES"))
                && crate::table::is_sm120_encoding_family(ef_flags) =>
        {
            // sm_121a (GB10) shares the sm_120 glyph: the GB10 census of 2026-11-04
            // showed `ATOMS.ADD RZ, [R14+UR7], R3` rendered as the descriptor form
            // `desc[UR7][R14.64]` because this arm was gated on sm_120 only.
            format_atoms_auri(fields, raw)
        }
        "ARURI"
            if ins_key.starts_with("ATOMS")
                && crate::table::is_sm103a_encoding_family(ef_flags) =>
        {
            format_shared_atom_addr(fields, raw)
        }
        "ARURI" => format_aruri(fields, raw),
        // No-immediate / UR-only address variants (ARUR/AUR/AURI/AURR/ARURR).
        // These are the same bracket address forms as ARURI (the address entry
        // may still carry an `imm` offset field). STS/LDS/LDSM print [R+UR+off];
        // everything else mirrors ARURI's desc[UR][R.64+off] form.
        // BUG-425: STS AURI-space rows (RZ-baked base = AURI-space law) carrying
        // the addr-scale field -- vendor prints the base glyph RZ VISIBLE when
        // the scale window is live: "[RZ.X4+UR4+0x55]" (arb425 law x4 AGREE on
        // every width carrier; stsm contract = enum, no field -> arm cold).
        // scale==0 delegates to the legacy printer byte-for-byte. Granted to
        // the STS/LDS/LDSM shared-memory families only (mirror of the BUG-420
        // ARURI-frame arm inside format_sts_lds_addr).
        "AURI"
            if {
                let op = ins_key.split('_').next().unwrap_or("");
                (op.starts_with("STS") || op.starts_with("LDS") || op.starts_with("LDSM"))
                    && fields.iter().any(|f| norm_ext(&f.extraction) == "addr_scale")
            } =>
        {
            format_sts_auri_addr(fields, raw)
        }
        "AURI" => format_auri_uronly(fields, raw),
        "ARUR" | "AUR" | "AURR" | "ARURR"
            if {
                let op = ins_key.split('_').next().unwrap_or("");
                op.starts_with("STS") || op.starts_with("LDS") || op.starts_with("LDSM")
            } =>
        {
            format_sts_lds_addr(fields, raw)
        }
        "ARUR" | "AUR" | "AURR" | "ARURR" => format_aruri(fields, raw),
        "dARI" => format_desc_addr(fields, raw),
        // BUG-398: "cAURI" (sm121a LDCU_UR_cAURI world: const addr carrying a
        // plain 8-bit UR index sub_ur1@24 + cm17_off) renders through the same
        // const-addr law as cAI/cARI (arb398 x4 AGREE; idx plain-valued,
        // 255 = elide sentinel; sign/bank law == BUG-401 legacy glyph).
        "cAURI" | "cAI" | "cARI" => format_const_addr(fields, ins_key),
        "B" => format_barrier(fields),
        // Unknown token type "?" — treat as UR register (raw fallback)
        "?" => format_ureg_raw(fields, raw, ins_key),
        _ => format!("?{op_type}"),
    }
}

// ── R — register ──────────────────────────────────────────────────────────────

/// Check if instruction is a half-float HFMA/HADD etc. where Rb=0 means RZ.
fn is_hfma_ins(ins_key: &str) -> bool {
    let op = ins_key.split('_').next().unwrap_or("");
    matches!(
        op,
        "HFMA2" | "HFMA" | "HADD2" | "HMUL2" | "HSET2" | "HSETP2" | "HFMA2_F32" | "HMNMX2"
    )
}

/// Floating-point instructions where neg modifier on src registers is meaningful.
pub(crate) fn is_fp_ins(ins_key: &str) -> bool {
    let op = ins_key.split('_').next().unwrap_or("");
    matches!(
        op,
        "HFMA2"
            | "HFMA"
            | "HADD2"
            | "HMUL2"
            | "HSET2"
            | "HSETP2"
            | "HFMA2_F32"
            | "HMNMX2"
            | "FFMA"
            | "FADD"
            | "FMUL"
            | "FSET"
            | "FSETP"
            | "FMNMX"
            | "DFMA"
            | "DADD"
            | "DMUL"
            | "DSET"
            | "DSETP"
            | "MUFU"
    )
}

/// Standard register bit positions by token index (most instructions).
/// For P-prefix InsKeys (first operand is a predicate), register tokens start at tok=2
/// but map to the SAME physical bit positions as tok=1,2,3,4 in non-prefix instructions.
pub(crate) fn reg_bits_for_tok(tok: i32, ins_key: &str) -> (u32, u32) {
    // Detect P-prefix: if first operand type is P or UP, registers shift
    let (_, op_types) = parse_ins_key(ins_key);
    let p_prefix = op_types
        .first()
        .map(|t| t == "P" || t == "UP")
        .unwrap_or(false);
    // Adjust tok: for P-prefix, tok=2 → position 1 (Rd), tok=3 → position 2 (Ra), etc.
    let reg_pos = if p_prefix { tok - 1 } else { tok };
    match reg_pos {
        1 => (16, 8), // Rd
        2 => (24, 8), // Ra
        3 => (32, 8), // Rb
        4 => (64, 8), // Rc
        _ => (16, 8),
    }
}

/// Neg bit positions for Ra/Rb/Rc (used when field is baked into and_base).
pub(crate) fn neg_bit_for_tok(tok: i32, _ins_key: &str) -> Option<u32> {
    match tok {
        2 => Some(72),
        3 => Some(73),
        4 => Some(74),
        _ => None,
    }
}

/// For LOP3/ULOP3 etc.: decode the trailing predicate operand from raw bits[90:87].
/// Encoding: bit90 = inv, bits[89:87] = predicate register number.
/// `uniform` = true for ULOP3 (UP/UPT), false for LOP3/LOP2 (P/PT).
fn format_lop3_pred_with_fields(fields: &[&DecodedField], raw: u128, uniform: bool) -> String {
    let (pt_name, pred_prefix) = if uniform { ("UPT", "UP") } else { ("PT", "P") };

    // If the table has explicit pred/inv fields for this token, use them.
    let mut pred: Option<u64> = None;
    let mut inv_from_field = false;
    for f in fields {
        let e = norm_ext(&f.extraction);
        if e == "pred" || e == "upred" {
            pred = Some(f.value);
        } else if e == "inv" {
            inv_from_field = f.value != 0;
        }
    }

    // Trailing pred is encoded at bits[90:87]: bit90 = inv, bits[89:87] = pred_num.
    let raw4 = ((raw >> 87) & 0xF) as u64;
    let (pn, inv) = if let Some(p) = pred {
        (p, inv_from_field || (raw4 >> 3) & 1 != 0)
    } else {
        (raw4 & 0x7, (raw4 >> 3) & 1 != 0)
    };

    if pn == 7 {
        if inv {
            format!("!{pt_name}")
        } else {
            pt_name.to_string()
        }
    } else {
        let inv_s = if inv { "!" } else { "" };
        format!("{inv_s}{pred_prefix}{pn}")
    }
}

fn format_reg(
    fields: &[&DecodedField],
    _mod_group: &str,
    tok: i32,
    raw: u128,
    ins_key: &str,
    ef_flags: u32,
) -> String {
    let mut reg: Option<u64> = None;
    let mut neg = false;
    let mut abs = false;
    let mut inv = false;
    let mut reuse = false;
    let mut opmods: Vec<String> = Vec::new();
    let mut f2fp_b1 = false;
    let mut f2fp_b2 = false;

    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "reg" => reg = Some(f.value),
            "reg_shr1" => reg = Some(f.value << 1),
            "reg_shr2" => reg = Some(f.value << 2),
            "reg_shr3" => reg = Some(f.value << 3),
            "neg" => neg = f.value != 0,
            "neg_shl1" => neg = (f.value >> 1) & 1 != 0,
            "neg_abs" => {
                neg = f.value & 1 != 0;
                abs = (f.value >> 1) & 1 != 0;
            }
            "abs" => abs = f.value != 0,
            "inv" => inv = f.value != 0,
            // BUG-326: explicit row reuse field print is yield-gated exactly
            // like the raw-bit sideband (same vendor law — see
            // reuse_print_visible).
            "reuse" => reuse = f.value != 0 && reuse_print_visible(raw),
            "f2fp_scale_sel" => {
                let selector = ["H0", "H1", "B0", "B1", "B2", "B3"];
                if let Some(name) = selector.get(f.value as usize) {
                    opmods.push((*name).to_string());
                }
            }
            "f2fp_ra_byte_sel" => {
                if f.shift == 72 {
                    f2fp_b1 = f.value != 0;
                } else if f.shift == 88 {
                    f2fp_b2 = f.value != 0;
                }
            }
            "qmul4_sel" => opmods.push(crate::table::QMUL4_SELECTORS[f.value as usize].to_string()),
            "qadd4_ra_sel" => opmods.push(crate::table::QADD4_RA_SELECTORS[f.value as usize].to_string()),
            "qadd4_rc_sel" => {
                if let Some(selector) = crate::table::QADD4_RC_SELECTORS.get(f.value as usize) {
                    opmods.push(selector.to_string());
                } else {
                    opmods.push(format!("INVALID{}", f.value));
                }
            }
            _ => {}
        }
        // Operand-level modifier flags (.F32x2.HI_LO etc.) live as opmod:NAME
        // fields; when set non-zero they must be printed, else the encoder
        // drops the bits (FMUL2 Rn, Rn.F32x2.HI_LO, R0.reuse.F32).
        // NOTE: take the RAW extraction string (norm_ext lowercases
        // "opmod:F32x2" → "opmod:f32x2"); the parser is case-sensitive here.
        // Half-selectors (.H0_H0/.H0_H1/.H1_H1) come from the field-level
        // "hsel" extraction (encoder op_hsel maps the same strings back).
        if norm_ext(&f.extraction) == "hsel" && f.value != 0 {
            let h = match f.value {
                3 => "H1_H1",
                2 => "H0_H0",
                1 => "H0_H1",
                _ => "",
            };
            // Value-1 laws are slot-scoped by BUG-306 (arb306 census x4):
            // HFMA2 tok3 -> ".F32" (subsuming the BUG-279 imm-family arm,
            // arb279 B-set), everything else R-domain -> ".INVALID1" (the
            // 279-era tok2 "registered residual" is thus CLOSED: arb279 C
            // key set is inside the arb306 win@74 INVALID1 lattice).
            let h = if f.value == 1 {
                if crate::table::r_hsel_f32_slot(ins_key, tok) {
                    // BUG-306 (F2-iter154): every R-class hsel slot of the
                    // HFMA2 tok3 position reads value 1 as the vendor ".F32"
                    // operand modifier (arb297 K1 + arb306 census x4 models;
                    // subsumes the BUG-279 imm-family arm above on its
                    // R-class tokens -- that arm's twin slot here).
                    "F32"
                } else if crate::table::r_hsel_invalid1_slot(ins_key, tok) {
                    // BUG-306: value 1 everywhere else in the R domain is
                    // vendor-ILLEGAL and prints ".INVALID1" (arb306 census:
                    // HADD2/HMUL2/HMNMX2/HSETP2 all slots + HFMA2 tok2/tok4;
                    // x4 models agree on all 171 lattice groups).
                    "INVALID1"
                } else {
                    h
                }
            } else {
                h
            };
            if !h.is_empty() {
                opmods.push(h.to_string());
            }
        }
        // BUG-271: tok3 b86 '.H0_NH1' (field extraction "h0nh1", grafted on the
        // HFMA2 packed-f16 imm family + sm121a BF16_V2 HFMA2 host). Single-bit
        // opmod; combos with a nonzero hsel on the same token never reach here
        // (decode gate = hole, encoder = fail-closed). Vendor print order on
        // the imm family: '|RZ|.H0_NH1' outside the pipes (arb271 A2 x4) =
        // this compositor's natural position.
        if norm_ext(&f.extraction) == "h0nh1" && f.value != 0 {
            opmods.push("H0_NH1".to_string());
        }
        if let Some(name) = f.extraction.strip_prefix("opmod:") {
            if f.value != 0 {
                opmods.push(name.to_string());
            }
        }
    }

    if f2fp_b1 || f2fp_b2 {
        let suffix = if f2fp_b1 && f2fp_b2 { "B3" } else if f2fp_b1 { "B1" } else { "B2" };
        opmods.push(suffix.to_string());
    }

    // HSETP/HSETP2 with no hsel field: nvdisasm prints the default half-selector
    // ".H0_H0" on every R operand (corpus: 100% of HSETP2 records).
    if ins_key.starts_with("HSETP") && !fields.iter().any(|f| norm_ext(&f.extraction) == "hsel") {
        opmods.push("H0_H0".to_string());
    }

    // BUG-234: FFMA2 lane decorations are vendor defaults, not row fields
    // (census ana234: 5 cells over bits {81,82,83,88}, 122,432/122,432;
    // graft arb234x/arb234y x{100a,103a} print-identical; sm_120a vendor
    // decoder rejects FFMA2 outright, so the law is proven on the sm_100
    // population + donor tables). The table rows only carry t2's non-default
    // mods (opmod:F32@82 / F32x2@88 / LO_HI@81 / NP@83). Default law:
    //   t2:  b82 set    -> .F32 only (b82 dominates b88); b83 -> .NP stays
    //        b82 & b81  -> vendor prints .INVALID3 (zero corpus exposure)
    //        else       -> .F32x2 + .LO_HI(b81) or .HI_LO(default) [+ .NP(b83)]
    //   t3:  b88        -> .F32
    //        else       -> .F32x2.HI_LO
    //   t4:             -> .F32x2.HI_LO always (neg@75/abs@74/reuse@124 are
    //                      row fields, graft-proven)
    if crate::table::is_sm103a_encoding_family(ef_flags) {
        if let Some(shape) = crate::table::fp32x2_shape_suffix(
            ins_key.split('_').next().unwrap_or(""), tok, raw,
        ) {
            opmods.retain(|m| !matches!(m.as_str(), "F32" | "F32x2" | "HI_LO" | "LO_HI" | "NP" | "INVALID3"));
            opmods.extend(shape.into_iter().map(str::to_string));
        }
    } else if ins_key.starts_with("FFMA2") {
        let b81 = (raw >> 81) & 1 != 0;
        let b82 = (raw >> 82) & 1 != 0;
        let b88 = (raw >> 88) & 1 != 0;
        let ur_form = ins_key == "FFMA2_R_R_UR_R";
        match tok {
            2 => {
                if !ur_form {
                    // R-form: non-default mods come from row fields here
                    if b82 && b81 {
                        opmods.clear();
                        opmods.push("INVALID3".to_string());
                    } else if b82 {
                        // b82 dominates: keep .F32 [+.NP], drop any F32x2/LO_HI
                        opmods.retain(|m| m == "F32" || m == "NP");
                    } else {
                        if !opmods.iter().any(|m| m == "F32x2") {
                            opmods.push("F32x2".to_string());
                        }
                        if !opmods.iter().any(|m| m == "LO_HI" || m == "HI_LO") {
                            // vendor order: lane select precedes .NP (rank-tied
                            // mods print in insertion order)
                            let pos = opmods
                                .iter()
                                .position(|m| m == "NP")
                                .unwrap_or(opmods.len());
                            opmods.insert(pos, "HI_LO".to_string());
                        }
                    }
                } else {
                    // UR-form donor row pins b88=1 / b81=b82=b83=0 in and_base
                    // (off-cell words are fail-closed HOLEs; graft arb234z
                    // corners measured, deliberately unexposed): the only
                    // reachable t2 shape is .F32x2.HI_LO, constant here.
                    opmods.clear();
                    opmods.push("F32x2".to_string());
                    opmods.push("HI_LO".to_string());
                }
            }
            3 => {
                // R-form t3 (UR-form t3 handled in the UR branch of
                // format_operand): bit law b88 -> .F32 else .F32x2.HI_LO
                if b88 {
                    opmods.push("F32".to_string());
                } else {
                    opmods.push("F32x2".to_string());
                    opmods.push("HI_LO".to_string());
                }
            }
            4 => {
                if ur_form {
                    // UR-form t4 = .F32 always (corpus 512/512 + graft corners)
                    opmods.push("F32".to_string());
                } else {
                    opmods.push("F32x2".to_string());
                    opmods.push("HI_LO".to_string());
                }
            }
            _ => {}
        }
    }

    // Fallback: when the register is baked into and_base (no variable field),
    // extract it from the raw instruction at the standard bit position.
    if reg.is_none() {
        let (shift, bits) = reg_bits_for_tok(tok, ins_key);
        let mask = (1u128 << bits) - 1;
        let v = ((raw >> shift) & mask) as u64;
        // For HFMA2/HFMA family with FI (float immediate) Rb operand:
        // The Rb register slot bits[39:32] is repurposed for the float immediate.
        // The Rb operand is always displayed as RZ in this format.
        let v = if tok == 3 && is_hfma_ins(ins_key) && (ins_key.contains("FI") || v == 0) {
            255 // RZ
        } else {
            v
        };
        reg = Some(v);
        if !neg && is_fp_ins(ins_key) {
            // Also for RZ: nvdisasm prints "-RZ" when the sign bit is set, and the
            // encoder must see it to reproduce the bit (HADD2.F32 Rn, -RZ, …).
            if let Some(neg_shift) = neg_bit_for_tok(tok, ins_key) {
                neg = ((raw >> neg_shift) & 1) != 0;
            }
        }
    }

    // Recover abs from raw instruction bits (FP instructions; RZ excluded)
    let rn = reg.unwrap_or(255);
    if !abs && rn != 255 && is_fp_ins(ins_key) && !crate::table::hadd2_f32_abs_inert(ins_key, raw) {
        // The abs flag position depends on which register SLOT this operand occupies,
        // determined by the field's actual shift (NOT the token index):
        //   Ra @[31:24] -> abs at bit 73;  Rb @[39:32] -> abs at bit 62.
        // Using the shift is correct for predicate-prefixed keys (e.g. FSETP_P_P_R_FI_P,
        // where tok3 is Ra@24, not Rb@32) and avoids misreading bit 62 when [63:32] holds
        // an f32/II immediate (Rb slot is the immediate, so there is no reg field at 32).
        let reg_shift = fields
            .iter()
            .find(|f| {
                let e = norm_ext(&f.extraction);
                e == "reg" || e.starts_with("reg_shr")
            })
            .map(|f| f.shift);
        let abs_shift: Option<u32> = match reg_shift {
            Some(24) => Some(73), // Ra abs at hi bit 9 (overall bit 73)
            Some(32) => Some(62), // Rb abs at lo bit 62
            // BUG-243: on HFMA2 rows b74 is the src1 (tok2) hsel low bit
            // (hsel law L2: .H1_H1 = 3), never an Rc abs flag -- a 33,972-uniq-
            // word vendor census shows zero HFMA2 abs glyph. Skipping here
            // kills the |Rc| ghost printed next to .H1_H1 src1 words.
            Some(64) if ins_key.starts_with("HFMA2") => None,
            Some(64) => Some(74), // Rc abs at bit 74 (FSETP/DSETP third source)
            _ => None,
        };
        if let Some(s) = abs_shift {
            abs = ((raw >> s) & 1) != 0;
        }
    }
    let mut base = if rn == 255 {
        "RZ".to_string()
    } else {
        format!("R{rn}")
    };
    // 2026-11-07 (session G, tools/probes/re_sm120_conv.py, nvdisasm 13.1): on the F16 / BF16 sources of F2I /
    // FRND / MUFU the half selector `.H1` (bit 60) composes INSIDE the sign wrapper -- `|R2.H1|`, `-|R2.H1|` --
    // like every lane suffix on the UR path (BUG-273); the generic R tail below would print `|R2|.H1`.
    if opmods.iter().any(|m| m == "H1") && ["F2I", "FRND", "MUFU"].iter().any(|p| ins_key.starts_with(p)) {
        base.push_str(".H1");
        opmods.retain(|m| m != "H1");
    }

    let s = if inv {
        format!("~{base}")
    } else if neg && abs {
        format!("-|{base}|")
    } else if abs {
        format!("|{base}|")
    } else if neg {
        format!("-{base}")
    } else {
        base
    };

    // Canonical operand-mod order in SASS text: data-type modifiers first
    // (F32x2/BF16x2/…), lane/selector mods last (HI_LO, LO_HI, H0, H1).
    let rank = |m: &str| -> u8 {
        if m.ends_with("X2") || m.ends_with("x2") {
            0
        } else if matches!(
            m,
            "F32"
                | "F16"
                | "BF16"
                | "TF32"
                | "F64"
                | "E4M3"
                | "E5M2"
                | "E3M2"
                | "E2M3"
                | "E2M1"
                | "E0M3"
                | "E3M4"
                | "S32"
                | "U32"
                | "S64"
                | "U64"
                | "S16"
                | "U16"
                | "S8"
                | "U8"
                | "FP8"
                | "BF16x2"
        ) {
            1
        } else {
            2
        }
    };
    opmods.sort_by_key(|m| rank(m));
    let mods = if opmods.is_empty() {
        String::new()
    } else {
        format!(".{}", opmods.join("."))
    };
    if reuse {
        format!("{s}.reuse{mods}")
    } else {
        format!("{s}{mods}")
    }
}

/// Format an "II" operand — can be immediate OR register (when IMAD.SHL uses
/// an immediate in an R-typed slot).
fn format_imm_or_reg(
    fields: &[&DecodedField],
    mod_group: &str,
    ins_key: &str,
    tok: i32,
    raw: u128,
    ef_flags: u32,
    lossless: bool,
) -> String {
    // If any imm-like extraction is present → format as immediate
    let has_imm = fields.iter().any(|f| {
        let e = norm_ext(&f.extraction);
        e.starts_with("imm")
            || e == "f32"
            || e == "f16"
            || e == "f16_d"
            || e == "f64hi"
            || e == "f32cast"
            || e == "bf16" // BUG-288: bf16 immediate is imm-like
    });

    // If no fields: check if raw bits at UR position look like a UR/URZ register.
    // This handles USHF/SHF II-typed UR slots where URZ is baked into and_base.
    if fields.is_empty() && raw != 0 {
        // BUG-159: MUFU II rows (MUFU.RSQ) carry the immediate as a constant
        // baked into and_base — no field exists. The decoder only matches
        // words whose [32:64) equal that constant, so print the constant
        // itself as the f32 literal, sign folded in the value bits
        // (corpus: the sole value is 0xFFC00000 = "-QNAN", 1,235 vendor
        // anchors, archs sm_100/sm_103). Without this arm the generic
        // fallback printed "0x0", losing nvdisasm parity and breaking the
        // round-trip ("0x0" fail-closes at encode, BUG-071 guard).
        let op = ins_key.split('_').next().unwrap_or("");
        if op == "MUFU" {
            let bits = ((raw >> 32) & 0xFFFF_FFFF) as u32;
            let f = f32::from_bits(bits);
            return format_float(f.abs(), f.is_sign_negative())
                .trim_end()
                .to_string();
        }
        let raw_ur = ((raw >> 64) & 0xFF) as u64;
        // UR registers are 0-62 for real UR regs, 63 = URZ. Value > 63 = not a UR reg.
        // Only use UR fallback for USHF/SHF-family instructions.
        let is_ushf = {
            let op = ins_key.split('_').next().unwrap_or("");
            matches!(op, "USHF" | "SHF")
        };
        if is_ushf && raw_ur <= 63 {
            let base = if raw_ur == 63 {
                "URZ".to_string()
            } else {
                format!("UR{raw_ur}")
            };
            return base;
        }
    }

    if has_imm || fields.is_empty() {
        // LEA/ULEA scale_imm: when no imm field exists, extract bits[79:75] (5-bit scale).
        let op = ins_key.split('_').next().unwrap_or("");
        if fields.is_empty() && matches!(op, "LEA" | "ULEA") && mod_group.contains("HI") {
            let scale = ((raw >> 75) & 0x1F) as u64;
            return format!("0x{scale:x}");
        }
        // LOP3/ULOP3/PLOP3/UPLOP3 LUT: when no imm field for LUT token, extract bits[79:72].
        if fields.is_empty() && mod_group.contains("LUT") {
            let is_lop = matches!(op, "LOP3" | "ULOP3" | "PLOP3" | "UPLOP3" | "LOP2");
            if is_lop {
                let lut = ((raw >> 72) & 0xFF) as u64;
                return format!("0x{lut:x}");
            }
        }
        return format_imm(fields, mod_group, ins_key, lossless);
    }
    // Might also be an R slot formatted as II (IMAD.SHL case)
    format_reg(fields, mod_group, tok, raw, ins_key, ef_flags)
}

// ── P — predicate ─────────────────────────────────────────────────────────────

fn format_pred_with_raw(fields: &[&DecodedField], uniform: bool, raw: u128) -> String {
    format_pred_raw(fields, uniform, raw)
}

fn format_pred_raw(fields: &[&DecodedField], uniform: bool, raw: u128) -> String {
    let prefix = if uniform { "UP" } else { "P" };
    let pt_name = if uniform { "UPT" } else { "PT" };

    // sm_121a pred_inv4: inverted 4-bit window carries the predicate AND its
    // negation; v==0 means "no guard pred" and nvdisasm omits the token, so
    // the caller drops it — signal via an empty string.
    for f in fields {
        if norm_ext(&f.extraction) == "pred_inv4" {
            let v = f.value;
            if v == 0 {
                return String::new();
            }
            let (n, neg) = match v {
                8 => (7u64, true),
                v @ 1..=7 => (7 - v, false),
                v => (15 - v, true), // 9..=15
            };
            let inv_s = if neg { "!" } else { "" };
            if n == 7 {
                return format!("{inv_s}{pt_name}");
            }
            return format!("{inv_s}{prefix}{n}");
        }
    }

    let mut pred: Option<u64> = None;
    let mut inv = false;
    let mut gate = false;

    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "pred" | "upred" => pred = Some(f.value),
            // BUG-032: MMA gate slot carries nvdisasm-INVERTED names
            // (sel = 7 - n, UPT = sel 0); straight everywhere else.
            "upred_gate" => {
                pred = Some(f.value);
                gate = true;
            }
            "inv" | "neg" => inv = f.value != 0,
            _ => {}
        }
    }

    if gate {
        let sel = pred.unwrap_or(0);
        let inv_s = if inv { "!" } else { "" };
        if sel == 0 {
            return if inv {
                format!("!{pt_name}")
            } else {
                pt_name.to_string()
            };
        }
        return format!("{inv_s}{prefix}{}", 7 - sel);
    }

    // Raw fallback: extract pred from bits [83:81] and inv from bit [87].
    // Only used when the caller explicitly passes a non-zero raw (targeted use).
    if pred.is_none() && raw != 0 {
        pred = Some(((raw >> 81) & 0x7) as u64);
        inv = ((raw >> 87) & 1) != 0;
    }

    let pn = pred.unwrap_or(7);
    if pn == 7 {
        return if inv {
            format!("!{pt_name}")
        } else {
            pt_name.to_string()
        };
    }
    let inv_s = if inv { "!" } else { "" };
    format!("{inv_s}{prefix}{pn}")
}

// ── UR — uniform register ─────────────────────────────────────────────────────

fn format_ureg_raw(fields: &[&DecodedField], raw: u128, ins_key: &str) -> String {
    let mut ureg: Option<u64> = None;
    let mut neg = false;
    let mut abs_u = false;
    let mut inv = false;
    let mut reuse = false;
    let mut hsel: u64 = 0;
    let mut h0nh1 = false;
    let mut bsel: u64 = 0;
    let mut opmods: Vec<String> = Vec::new();
    // Some operands (SM120 tensor scale selectors) split one eight-bit
    // uniform-register number across disjoint fields. Reconstruct the
    // logical operand before applying the URZ sentinel spelling.
    let ureg_parts = fields.iter().filter(|f| norm_ext(&f.extraction).starts_with("ureg")).count();
    let composite_ureg = ureg_parts > 1;

    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            // 8-bit ureg fields: 255 = URZ (sink), 63 = UR63 (a real architectural
            // register — e.g. "ULEA UR63, ...", "LDS.128 R8, [UR63]").
            // 6-bit ureg fields: 63 = URZ. Keep the source width to tell them apart.
            "ureg" => {
                ureg = Some(if composite_ureg { ureg.unwrap_or(0x100) | f.value }
                    else { f.value | (if f.bits >= 8 { 0x100 } else { 0 }) });
            }
            "ureg_ff" => {
                ureg = Some(if composite_ureg { ureg.unwrap_or(0x100) | f.value } else { f.value | 0x100 });
            }
            "ureg_shr1" | "ureg_shr2" | "ureg_shr3" => {
                let shift = e.strip_prefix("ureg_shr").unwrap().parse::<u32>().unwrap();
                ureg = Some(if composite_ureg { ureg.unwrap_or(0x100) | (f.value << shift) }
                    else { f.value << shift });
            }
            "neg" => neg = f.value != 0,
            "abs" => abs_u = f.value != 0,
            "inv" => inv = f.value != 0,
            "reuse" => reuse = f.value != 0,
            "hsel" => hsel = f.value,
            // BUG-271: tok3 b86 '.H0_NH1' (sm121a BF16_V2 HFMA2 host; the
            // b86+nonzero-hsel INVALID combos never reach print — decode
            // gate holes them). Print position mirrors the hsel suffix
            // (BUG-273 closed the pipe cosmetics: the suffix composes
            // INSIDE the sign wrapper below — vendor "|UR6.H0_NH1|").
            "h0nh1" => h0nh1 = f.value != 0,
            // 2026-11-07 (session G, tools/probes/re_sm120_conv.py, nvdisasm 13.1): the I2F uniform source carries
            // the 8-bit byte selector (`I2F.S8 R4, UR2.B1`) and the 16-bit `.H1` (`I2F.S16 R4, UR3.H1`) exactly like
            // the register source -- the UR path did not render them.
            "byte_sel" | "bytesel" => bsel = f.value,
            _ => {}
        }
        if let Some(name) = f.extraction.strip_prefix("opmod:") {
            if f.value != 0 {
                opmods.push(format!(".{name}"));
            }
        }
    }

    // Raw fallback: when UR slot has no ureg field (baked into and_base or II-typed UR slot),
    // extract UR register from raw bits at Rc position [71:64].
    if ureg.is_none() && raw != 0 {
        let raw_ur = ((raw >> 64) & 0xFF) as u64;
        // UR registers: 0-62 are real UR regs, 63 = URZ
        if raw_ur <= 63 {
            ureg = Some(raw_ur);
        }
    }

    // ureg stores (value | 0x100) when it came from an 8-bit field: 255 = URZ
    // there; 63 is then the real UR63 register. 6-bit/none: 63 = URZ.
    let un = ureg.unwrap_or(63);
    let base = if un & 0x100 != 0 {
        let v = un & 0xFF;
        if v == 255 {
            "URZ".to_string()
        } else {
            format!("UR{v}")
        }
    } else if un == 63 {
        "URZ".to_string()
    } else {
        format!("UR{un}")
    };
    // HMUL2.BF16_V2 prints lane selection on the uniform source too ("UR8.H1_H1").
    // nvdisasm prints |URn| / -|URn| on uniform ALU sources (e.g. "FFMA R8, R3, |UR16|, RZ").
    // BUG-273 (arb273: 132 probes, x4 models SM100a/SM103a/SM120/SM121a agree
    // on every probe): on UR operands the lane suffix composes INSIDE the abs
    // pipes -- vendor prints "|UR4.H0_H0|", "-|UR4.H0_NH1|", "|UR4.H1_H1|" --
    // while on R operands it stays OUTSIDE ("|R3|.H0_H0", format_reg rank/mod
    // tail above). Pre-fix this printer emitted the R-domain tail form on the
    // UR path ("|UR8|.H0_H0"); registered as 273-kand from arb271 evidence.
    // hsel value-validity law (BUG-297): on the rows whose UR token carries
    // an hsel field -- HFMA2_R_R_R_UR tok4, HMUL2_R_R_UR tok3,
    // HSETP2_P_P_R_UR_P tok4 (iter151 tables census: the only such rows) --
    // value 1 is vendor-ILLEGAL and nvdisasm prints the operand
    // `URn.INVALID1` (arb273 A1/A5/C4 + arb297 G/H/J/J2 sets, x4 models);
    // values 2/3 keep the generic mapping. The INVALID1 marker composes
    // INSIDE the sign wrapper like any lane suffix (arb297 J4..J6:
    // '|UR4.INVALID1|', '-UR4.INVALID1', '-|UR4.INVALID1|'), which is this
    // compositor's natural post-273 position. Sibling laws NOT armed here:
    // HFMA2_R_R_UR_R tok3 v1 = vendor '.F32' (305-kand), R-domain tokens
    // per-window v1 laws (306-kand).
    // BUG-305 (iter152): on the `HFMA2_R_R_UR_R` rows (UR tok3, window
    // [61:60]) hsel value 1 prints as the vendor `.F32` modifier (arb297
    // G1/I1 + arb297b G41, x4 models; sign wraps compose inside the pipes
    // via the natural post-273 position below: '|UR4.F32|', '-UR4.F32').
    // Values 2/3 keep the generic mapping; the BF16-lattice rows of this
    // key also carry h0nh1/abs/neg/reuse on tok3, all orthogonal fields.
    let hs = match hsel {
        3 => ".H1_H1",
        2 => ".H0_H0",
        1 => {
            if crate::table::ur_hsel_invalid1_key(ins_key) {
                ".INVALID1"
            } else if crate::table::ur_hsel_f32_key(ins_key) {
                ".F32"
            } else {
                ".H0_H1"
            }
        }
        _ => "",
    };
    let nh1 = if h0nh1 { ".H0_NH1" } else { "" };
    let bs = if bsel != 0 { format!(".B{bsel}") } else { String::new() };
    let core = format!("{base}{hs}{nh1}{bs}{}", opmods.concat());
    let s = if inv {
        format!("~{core}")
    } else if neg && abs_u {
        format!("-|{core}|")
    } else if abs_u {
        format!("|{core}|")
    } else if neg {
        format!("-{core}")
    } else {
        core
    };
    if reuse {
        format!("{s}.reuse")
    } else {
        s
    }
}

// ── II / IM / LO — immediate ──────────────────────────────────────────────────

fn format_imm(fields: &[&DecodedField], _mod_group: &str, ins_key: &str, lossless: bool) -> String {
    let mut imm: i64 = 0;
    let mut has_imm = false;
    let mut is_f32 = false;
    let mut f32_bits: u32 = 0;
    let mut is_f64 = false;
    let mut f64_hi: u32 = 0;
    let mut neg = false;

    let mut imm_bits: u32 = 0; // total bits for sign extension
    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "imm" => {
                // Sign-extend for "medium" immediates (12-62 bits).
                // Small fields (<12 bits: shift amounts, LUT values) stay unsigned.
                // Large 64-bit fields stay as raw unsigned.
                // OR-accumulate (not overwrite): split-window immediates pair a
                // plain "imm" slice with an "imm_shrN" sibling on one token
                // (PLOP3.LUT tok6 = [66:64] | [76:72]<<3 -> "0x80").
                let val = if f.bits >= 12 && f.bits < 64 {
                    sign_extend(f.value, f.bits)
                } else {
                    f.value as i64
                };
                imm |= val;
                imm_bits = imm_bits.max(f.bits);
                has_imm = true;
            }
            s if s.starts_with("imm_shr") => {
                let shift: u32 = s["imm_shr".len()..].parse().unwrap_or(0);
                imm |= (f.value as i64) << shift;
                imm_bits = imm_bits.max(f.bits + shift);
                has_imm = true;
            }
            "f32" | "f32cast" => {
                is_f32 = true;
                f32_bits = f.value as u32;
            }
            "f64hi" => {
                is_f64 = true;
                f64_hi = f.value as u32;
            }
            "f16" | "f16_d" => {
                is_f32 = true;
                f32_bits = half_to_f32_bits(f.value as u16);
            }
            // BUG-330-Db: bf16 immediates under an "II"-typed token (HFMA2
            // II-family BF16_V2 rows) — top-half of an f32, identical law
            // to format_float_imm ("0x3f80" -> "1"). Without the arm the
            // value fell to the hfma "0" fallback and the print silently
            // dropped the immediate; reachable pre-330 via II_II BF16 mgs,
            // and the default print route for 330-armed II_FI BF16 rows.
            "bf16" => {
                is_f32 = true;
                f32_bits = (f.value as u32) << 16;
            }
            "neg" => neg = f.value != 0,
            _ => {}
        }
    }

    if is_f64 {
        let bits64 = (f64_hi as u64) << 32;
        // A8: a NaN high dword keeps its payload in the lossless print (see format_float_imm)
        if lossless && !neg && f64::from_bits(bits64).is_nan() {
            return format!("0x{f64_hi:08x}D");
        }
        return format_double(f64::from_bits(bits64), neg);
    }
    if is_f32 {
        // A8: the fp16 / bf16 halves and f32 values under an `II`-typed token print the
        // vendor's payload-less NaN glyph by default; the lossless print keeps the payload
        // as the f32 hex literal the parser and the half lanes read back bit-exactly
        // (the half <-> f32 <-> f64 conversions are payload-preserving shifts).
        if lossless && !neg && f32::from_bits(f32_bits).is_nan() {
            return format!("0x{f32_bits:08x}F");
        }
        return format_float(f32::from_bits(f32_bits), neg);
    }
    if has_imm {
        // Integer immediates: always hex.
        // Negative integer immediates:
        // MOV always shows values as unsigned (bit-copy semantics, 32-bit mask).
        // For other instructions: show as signed hex if abs <= 0xFFFFFF, else unsigned.
        if imm < 0 {
            let abs_val = (-imm) as u64;
            // Whole-mnemonic sign families measured on the sm_103a corpus (op16):
            // unsigned always: VIADD-family (prefix order matters:
            // VIADDMNMX before VIADD), LOP3/ULOP3, SEL/USEL, LEA/ULEA, MOV/UMOV,
            // SHF/USHF. Signed always (incl abs > 0xFFFFFF): *SETP, IADD3/UIADD3,
            // IMAD/UIMAD, VIMNMX.
            // UCLEA / UBMSK: nvdisasm prints their immediates unsigned too (2026-11-06, T-10:
            // `UCLEA UR0, UPT, UR0, 0x8000, 0x1`, `UBMSK.W UR0, UR0, 0xffffffff`).
            // P2R / R2P: the 32-bit predicate masks print unsigned too (session G, 2026-11-06,
            // tools/probes/re_sm120_plop3_p2r_r2p.py: `P2R R17, PR, RZ, 0xffffffff`, `R2P PR, R0, 0x80000000`).
            // UP2UR's immediate is likewise a uniform predicate mask: `UP2UR.B3 UR0, UPR, UR0, 0xffffffff` (the B300 lane's
            // measurement of the B3 form, nvdisasm 13.3) and the same on the plain, B1 and B2 words (nvdisasm 13.1 on the four
            // targets, session T-26 2026-11-10) -- every group of the key, not B3 alone.
            let is_unsigned_op = ins_key.starts_with("VIADDMNMX")
                || ins_key.starts_with("UCLEA")
                || ins_key.starts_with("UBMSK")
                || ins_key.starts_with("P2R")
                || ins_key.starts_with("R2P")
                || ins_key.starts_with("UP2UR")
                || ins_key.starts_with("MOV")
                || ins_key.starts_with("UMOV")
                || ins_key.starts_with("SHF")
                || ins_key.starts_with("USHF")
                || ins_key.starts_with("VIADD")
                || ins_key.starts_with("SEL")
                || ins_key.starts_with("USEL")
                || ins_key.starts_with("LEA")
                || ins_key.starts_with("ULEA")
                // USGXT has an independent, measured unsigned imm32.
                || ins_key.starts_with("USGXT")
                || ins_key.starts_with("LOP3")
                || ins_key.starts_with("ULOP3");
            let is_setp = ins_key.starts_with("ISETP")
                || ins_key.starts_with("UISETP")
                || ins_key.starts_with("IADD_")
                || (ins_key.starts_with("USEL") && (_mod_group.split(',').any(|m| m == "64") || ins_key.starts_with("USEL.64")))
                || (ins_key.starts_with("SEL") && imm_bits == 33 &&
                    (_mod_group.split(',').any(|m| m == "64") || ins_key.starts_with("SEL.64")))
                || ins_key.starts_with("IADD3")
                || ins_key.starts_with("UIADD3")
                || ins_key.starts_with("IMAD")
                || ins_key.starts_with("UIMAD")
                || ins_key.starts_with("VIMNMX")
                || ins_key.starts_with("UIMNMX");
            // I2F (2026-11-07, session G, tools/probes/re_sm120_conv.py, nvdisasm 13.1): the integer immediate prints
            // as a signed hexadecimal for the signed source types (`I2F R4, -0x80000000`, `I2F.S64 R4, -0x10`) and
            // unsigned for U8 .. U64 (`I2F.U32 R4, 0xfffffff0`).
            let i2f_unsigned = ins_key.starts_with("I2F")
                && _mod_group.split(',').any(|m| matches!(m, "U8" | "U16" | "U32" | "U64"));
            if ins_key.starts_with("I2F") && !i2f_unsigned {
                return format!("-0x{abs_val:x}");
            }
            if is_setp {
                return format!("-0x{abs_val:x}");
            } else if is_unsigned_op || i2f_unsigned {
                // MOV/UMOV: show as unsigned hex, using full immediate field width
                let mask = if imm_bits >= 64 {
                    u64::MAX
                } else {
                    (1u64 << imm_bits) - 1
                };
                return format!("0x{:x}", imm as u64 & mask);
            } else if abs_val <= 0xFFFFFF {
                return format!("-0x{abs_val:x}");
            } else {
                // Large negative → show as unsigned, masked to field size
                let bits = imm_bits.min(32);
                let mask = if bits >= 64 {
                    u64::MAX
                } else {
                    (1u64 << bits) - 1
                };
                return format!("0x{:x}", imm as u64 & mask);
            }
        }
        return format!("0x{imm:x}");
    }
    // Fallback when no immediate field found (value baked into and_base).
    // For half-float instruction families the zero immediate is printed as decimal.
    if is_hfma_ins(ins_key) {
        "0".to_string()
    } else {
        "0x0".to_string()
    }
}

// ── FI — float immediate (half-float in HFMA2 etc.) ──────────────────────────

fn format_float_imm(fields: &[&DecodedField], lossless: bool) -> String {
    let mut bits: Option<u32> = None;
    let mut f64_hi: Option<u32> = None;
    let mut neg = false;

    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "f16" | "f16_d" => bits = Some(half_to_f32_bits(f.value as u16)),
            // BF16 immediate: top-half of an f32 (HFMA2.BF16_V2 0x3f80 -> "1").
            "bf16" => bits = Some((f.value as u32) << 16),
            "f32" | "f32cast" => bits = Some(f.value as u32),
            // FP64 immediate carried as its high dword (DFMA/DADD/etc.);
            // low 32 bits are zero in this encoding.
            "f64hi" => f64_hi = Some(f.value as u32),
            "imm" => {
                if f.bits >= 32 {
                    bits = Some(f.value as u32);
                } else {
                    bits = Some(half_to_f32_bits(f.value as u16));
                }
            }
            "neg" => neg = f.value != 0,
            _ => {}
        }
    }

    if let Some(h) = f64_hi {
        // A8 (2026-11-06): the f64 immediate is its high dword in the word; nvdisasm's
        // `+/-QNAN` / `+/-SNAN` carry only the sign and the quiet bit (measured: every payload
        // of the hi dword prints the same glyph on SM120 / SM103). The lossless print spells a
        // NaN high dword as `0x<8 hex>D` (`D` = the high word of an f64), which the parser
        // reads back bit-exactly.
        if lossless && !neg && f64::from_bits((h as u64) << 32).is_nan() {
            return format!("0x{h:08x}D");
        }
        return format_double(f64::from_bits((h as u64) << 32), neg);
    }
    // NVIDIA's QNAN glyph omits the literal's payload. Exact hexadecimal
    // float operands are ordinary editable SASS and preserve that payload
    // without a residue overlay. Keep vendor display unchanged by default.
    if lossless && !neg && fields.iter().any(|f| matches!(norm_ext(&f.extraction).as_str(), "f32" | "f32cast" | "f16" | "f16_d" | "bf16")) {
        if let Some(b) = bits.filter(|b| f32::from_bits(*b).is_nan()) {
            return format!("0x{b:08x}F");
        }
    }
    match bits {
        Some(b) => format_float(f32::from_bits(b), neg),
        None => "0".to_string(),
    }
}

// ── L / SR — literal or system register ──────────────────────────────────────

fn format_lit_or_sysreg(fields: &[&DecodedField], mod_group: &str, raw: u128) -> String {
    let has_sysreg = fields
        .iter()
        .any(|f| norm_ext(&f.extraction).starts_with("sysreg"));
    if has_sysreg {
        return format_sysreg(fields, raw);
    }
    // If the only non-neg/abs/reuse field is "reg", format as register instead of
    // immediate — the "L" operand type sometimes maps to a register-encoded slot.
    let reg_field = fields.iter().find(|f| {
        let e = norm_ext(&f.extraction);
        e == "reg" || e == "ureg"
    });
    let has_imm_field = fields.iter().any(|f| {
        let e = norm_ext(&f.extraction);
        e == "imm"
            || e.starts_with("imm_shr")
            || e == "f32"
            || e == "f16"
            || e == "f64hi"
            || e == "f32cast"
            || e == "bf16" // BUG-288
    });
    if !has_imm_field {
        if let Some(rf) = reg_field {
            let neg = fields
                .iter()
                .any(|f| norm_ext(&f.extraction) == "neg" && f.value != 0);
            let prefix = if neg { "-" } else { "" };
            let e = norm_ext(&rf.extraction);
            if e == "ureg" {
                return if rf.value == 63 {
                    format!("{prefix}URZ")
                } else {
                    format!("{prefix}UR{}", rf.value)
                };
            }
            return if rf.value == 255 {
                format!("{prefix}RZ")
            } else {
                format!("{prefix}R{}", rf.value)
            };
        }
    }
    format_imm(fields, mod_group, "", false)
}

// ── ARI — address expression [R+off] or [R.64+UR+off] ───────────────────────

/// BUG-038 plain uniform-indexed global address: LDG.E/STG.E of class bytes
/// 0x81/0x86 render natively as "[Rn.U32+URm(+0xoff)]" (i108 goldens).
fn format_plain_u32_ur(
    fields: &[&DecodedField],
    raw: u128,
    efl2_na: bool,
    glyph255: bool,
    plain64: bool,
    plain_u32: bool,
    lossless: bool,
) -> String {
    let mut base: Option<u64> = None;
    let mut ur: Option<u64> = None;
    let mut off: i64 = 0;
    // BUG-438: vendor law (arb438b/arb438c nvdisasm 13.3.73 raw -b, x4 models
    // AGREE EVERY/DIVERGENT=0): the 24-bit offset window [63:40] on the
    // [Rn.U32+URm(+0xoff)] plain form is SIGNED -- raw 0x800000 prints
    // '+-0x800000', 0xffffff prints '+-0x1' (neg_off_glyph win24 class,
    // 399v2-doctrine). Pre-fix folded the sign bit into '+0x800000' /
    // '+0xffffff' on all x4 legs. Narrower/other-width 'imm' windows stay
    // byte-exact legacy unsigned (unmeasured there).
    let mut off_win24 = false;
    for f in fields {
        match norm_ext(&f.extraction).as_str() {
            "reg" | "sub_r0" | "sub_r1" => {
                if base.is_none() {
                    base = Some(f.value);
                }
            }
            "ureg" | "sub_ur1" => ur = Some(f.value),
            // BUG-442: canon-era plain rows carry the address-embedded offset
            // as sub_imm1 (same 24b@[63:40] window, same signed law as 'imm').
            // 2026-11-05 (tools/probes/re_sm120_atomg_el_aruri.py, nvdisasm 13.1 -b SM120/SM103/SM100):
            // the plain `.EL` ATOMG form `[Ra.U32+URb+off]` carries a SIGNED 23-bit offset at
            // [62:40] -- bit 63 is the address width, not the sign -- and prints it with the same
            // `+-0x..` glyph (bit 62 set = `+-0x400000`, 0x7fffff = `+-0x1`). No other row on this
            // print path has a 23-bit window (checked over the four tables), so the arm is inert
            // elsewhere.
            "imm" | "sub_imm1" | "sub_imm2" => {
                if f.bits == 24 || (f.bits == 23 && f.shift == 40) {
                    off = sign_extend(f.value, f.bits);
                    off_win24 = true;
                } else {
                    off = f.value as i64;
                }
            }
            // BUG-446: the 121a-only EFL2.256 NA family (LDG/STG *_EFL2*_ARURI
            // rows) carries the address offset in a SIGNED <<5-scaled window
            // (STG 19b@[58:40], LDG 17b@[56:40]): arb446 x4 AGREE EVERY /
            // DIVERGENT=0 ('[Rx.U32+URy+-0x800000]' at raw sign-bit, '+-0x20'
            // at all-ones). Pre-fix the extraction fell through to `_` and the
            // offset was silently dropped from the printed address. The '+-'
            // glyph matches the neg_off_glyph win24 class.
            "sub_imm2_shr5" => {
                off = sign_extend(f.value, f.bits) << 5;
                off_win24 = true;
            }
            _ => {}
        }
    }
    // BUG-461: glyph255 = arm REDG.E *_ARURI64_R; vendor drukuje zdegradowany
    // glif '???255' (potem suffiks szerokosci '.64' dolacza regula b90&&b91).
    let b = match base {
        Some(255) if glyph255 => "???255".to_string(),
        Some(255) => "RZ".to_string(),
        Some(v) => format!("R{v}"),
        None => "R0".to_string(),
    };
    // BUG-444: vendor URZ-elide on this plain ARURI arm -- 0xff in an 8-bit
    // UR window prints URZ, not UR255 (arb444/arb444b nvdisasm 13.3.73 raw -b
    // x4 AGREE EVERY/DIVERGENT=0: STG.E plain (1,0)/.64 + desc rides,
    // ATOMG.E.ADD.64 carrier; UR63/UR0/UR254 print literally x4). Same
    // 8-bit 0xff=URZ law as the BUG-160 desc window and the BUG-412 shared
    // bracket (format_sts_lds_addr); narrow (b6) UR windows (LDG.E x3,
    // STG.E.128 x3, REDG x3) can never extract 255 => unaffected.
    let u = match ur {
        Some(255) => "URZ".to_string(),
        v => format!("UR{}", v.unwrap_or(0)),
    };
    let o = if off != 0 {
        neg_off_glyph(off, off_win24)
    } else {
        String::new()
    };
    // BUG-099: the plain UR-indexed global form carries a real width mode in
    // bits [92:90]: vendor prints `[Rn.U32+URm]` for modes 2/6 (era anchors,
    // 82/82) and `[Rn.64+URm]` for mode 3 (corpus anchors, 15/15). Modes with
    // bit90=1 && bit91=1 print ".64"; everything else observed prints ".U32".
    // BUG-446: the EFL2.256 NA ARURI family (121a-only rows) has NO width
    // bit in the address -- STG bits [90:88]+[63:59] are the policy-imm byte,
    // LDG bits [90:87] the pred-out code; the BUG-099 raw-b90&&b91 rule leaks
    // those into a fabricated '.64' glyph. arb446 x4 AGREE EVERY/DIVERGENT=0:
    // '[Rx.U32+URy]' invariant across full policy-byte and pred_inv4 sweeps.
    // BUG-448: vendor base-RZ elision on the EFL2.256 NA ARURI family --
    // ra=255 prints bare "[URm(+off)]" with no "RZ.U32+" prefix (arb448
    // 34 probes, nvdisasm 13.3.73 raw -b x4 AGREE EVERY/DIVERGENT=0:
    // invariant under policy-byte 0x00/0xfe/0xbf/0xff, signed<<5 offset
    // +/-, pred_inv4, LTC64B.CONSTANT ride, URZ/UR0 sweeps; "[URZ]" and
    // "[UR0]" render bare too). Every measured LEGACY plain family keeps
    // "[RZ.U32+URm]" x4 (bug149/bug099/038a/arb444 carriers re-probed
    // arb448 K-family: LDG.E/.64/.128, LD.E, STG.E/.64, .EL x2, ATOMG.E.64
    // -- even "[RZ.U32+URZ]"), so the elide stays gated on the efl2_na
    // flag exactly like the BUG-446 width law; NA-width plain (.128/U16)
    // unmeasured there and untouched by construction.
    // BUG-464: plain64 = arm rodziny plain (nNA) EFL2.256 ARURI64 (LDG/STG
    // *_ARURI64{,_II,_II_P,_P}; graft canonical). Szerokosc '.64' JEST
    // czescia frame'u (b75 pinned w and_base; drukujemy ja zawsze, jak
    // vendor x4), a baza 255 eliduje sie czysto do '[URm(+off)]'/'[URZ]'
    // (arb464/464b/464c 496 sond x4 AGREE EVERY/DIVERGENT=0: elizja pod
    // pol 0x00/0x99/0xff, imm signed<<5, pred4; NIE glif 461-REDG). Band
    // [92:96) jest vendor-inert na tym frame (vm go kryje) -- surowe bity
    // raw nigdy nie wplywaja na wybor szerokosci tutaj.
    // (2026-11-06: `glyph255` wins over the elision -- the ATOMG `.EL` 64-bit-base twin prints the
    // degenerate `[???255.64+URm]` for base 255 like the REDG twin, measured on the three targets.)
    if (efl2_na || plain64 || plain_u32) && base == Some(255) && ur.is_some() && !glyph255 {
        // 2026-11-03 (dynamic audit, 1 129 LDG/STG `_ARURI` rows): the vendor
        // text "[URm(+off)]" is shared by the b75=0 (`_ARURI`, U32 base) and
        // b75=1 (`_ARURI64`) twins once the base is RZ, and the assembler
        // mints the .64 word for it (BUG-464). The display print follows the
        // vendor; the lossless print keeps the U32 twin distinguishable as
        // "[RZ.U32+URm(+off)]", which the encoder routes to the `_ARURI` row.
        // 2026-11-07 (session G, batch 11): the NA family has a `.64` twin for every group too (the measured
        // `LDG_R_R_ARURI64` rows), so its U32 words need the same lossless spelling to re-encode bit-exact --
        // the bare `[URm]` mints the `.64` word for the whole 256-bit family (BUG-464's rule).
        if (plain_u32 || efl2_na) && lossless {
            return format!("[RZ.U32+{u}{o}]");
        }
        return format!("[{u}{o}]");
    }
    // BUG-474: plain_u32 (blizniaki b75=0) ma width zawsze 'U32' -- surowa
    // regula 099 [91:90]==3 dalaby falszywe '.64' na STG (ramka pinnuje tam
    // b90=b91=1); arb474c x4 potwierdza '.U32' na obu ramkach.
    let width = if plain64 || (!efl2_na && !plain_u32 && (raw >> 90) & 0b11 == 0b11) {
        "64"
    } else {
        "U32"
    };
    format!("[{b}.{width}+{u}{o}]")
}

/// BUG-164 (port spark ERR-249 ze sm_121a; law vendor nvdisasm 13.0.88 +
/// potwierdzone flotowo na 13.3.73, arbitraz work/i77/arb): for a plain
/// ARI/AI address with base == RZ, no UR component and imm != 0 nvdisasm
/// prints ONLY the raw immediate window (unsigned hex, width-masked);
/// base, .Xn scale suffix and the "+-" sign notation disappear together.
/// Exceptions: imm == 0 prints "[RZ]"; a UR component or base != RZ keeps
/// the full form; LDSM/STSM print the elided immediate SIGNED ("[-0x10]").
/// Returns None when no elision applies.
fn rz_signed_elide(ins_key: &str) -> bool {
    let op = ins_key.split('_').next().unwrap_or("");
    op.starts_with("LDSM") || op.starts_with("STSM")
}

fn elide_rz_base(
    rn: u64,
    ur_reg: Option<u64>,
    offset: i64,
    has_offset: bool,
    imm_width: u32,
    signed: bool,
) -> Option<String> {
    if rn != 255 || ur_reg.is_some() || !has_offset || offset == 0 {
        return None;
    }
    if signed {
        return Some(if offset < 0 {
            format!("[-0x{:x}]", (-offset) as u64)
        } else {
            format!("[0x{:x}]", offset as u64)
        });
    }
    let mask = if imm_width == 0 || imm_width >= 64 {
        !0u64
    } else {
        (1u64 << imm_width) - 1
    };
    Some(format!("[0x{:x}]", (offset as u64) & mask))
}

/// BUG-143: shared-atom UR address "[R+UR+off]" (ATOMS family). Same shape as
/// format_sts_lds_addr, but the URZ sink carried as 0xFF prints "URZ"
/// (vendor spelling), while narrow-window 63 stays URZ and wide 63 = UR63.
fn format_shared_atom_addr(fields: &[&DecodedField], _raw: u128) -> String {
    let mut base_reg: Option<u64> = None;
    let mut ur_reg: Option<u64> = None;
    let mut ur_bits: u32 = 8;
    let mut offset: i64 = 0;
    let mut has_off = false;
    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "sub_r1" | "sub_r0" => base_reg = Some(f.value),
            "reg" => {
                if base_reg.is_none() {
                    base_reg = Some(f.value);
                }
            }
            "sub_ur0" | "sub_ur1" | "ureg" => {
                ur_reg = Some(f.value);
                ur_bits = f.bits;
            }
            s if s.starts_with("sub_imm") => {
                offset |= sub_imm_off(s, f.value, f.bits);
                has_off = true;
            }
            "imm" if f.bits >= 8 => {
                offset = sign_extend(f.value, f.bits);
                has_off = offset != 0;
            }
            _ => {}
        }
    }
    let rn = base_reg.unwrap_or(255);
    let reg_s = if rn == 255 {
        "RZ".to_string()
    } else {
        format!("R{rn}")
    };
    let mut inner = reg_s;
    if let Some(un) = ur_reg {
        // width law (BUG-157/151): 8-bit window => 255=URZ, 63 is real UR63;
        // narrower legacy windows keep the 63=URZ alias.
        let is_urz = if ur_bits >= 8 {
            un == 0xFF
        } else {
            un == 0xFF || un == 63
        };
        let ur_s = if is_urz {
            "URZ".to_string()
        } else {
            format!("UR{un}")
        };
        inner.push('+');
        inner.push_str(&ur_s);
    }
    if has_off && offset != 0 {
        if offset < 0 {
            inner.push_str(&format!("+-0x{:x}", (-offset) as u64));
        } else {
            inner.push_str(&format!("+0x{offset:x}"));
        }
    }
    format!("[{inner}]")
}

/// BUG-038 LDS scaled shared address: "[R9.X16+0xc000]". The scale suffix comes
/// from the addr_scale field (2=X8, 3=X16; 1=X4 structural inverse). Scale=0
/// intentionally reproduces format_addr's plain output byte-for-byte.
fn format_lds_scaled_addr(fields: &[&DecodedField], signed_elide: bool) -> String {
    let mut base: Option<u64> = None;
    let mut off: i64 = 0;
    let mut has_off = false;
    let mut scale = 0u64;
    let mut imm_width: u32 = 0;
    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "reg" | "sub_r0" | "sub_r1" => {
                if base.is_none() {
                    base = Some(f.value);
                }
            }
            "addr_scale" => scale = f.value,
            s if s.starts_with("sub_imm") => {
                off |= sub_imm_off(s, f.value, f.bits);
                has_off = true;
                imm_width += f.bits;
            }
            "imm" => {
                off = f.value as i64;
                has_off = true;
                imm_width += f.bits;
            }
            _ => {}
        }
    }
    let rn = base.unwrap_or(0);
    // BUG-164 (port spark ERR-249): base RZ + imm != 0 elides to the bare
    // window (scale suffix removed with the base).
    if let Some(el) = elide_rz_base(rn, None, off, has_off, imm_width, signed_elide) {
        return el;
    }
    let reg_s = if rn == 255 {
        "RZ".to_string()
    } else {
        format!("R{rn}")
    };
    let sfx = match scale {
        1 => ".X4",
        2 => ".X8",
        3 => ".X16",
        _ => "",
    };
    let mut inner = format!("{reg_s}{sfx}");
    if has_off && off != 0 {
        if off < 0 {
            inner.push_str(&format!("+-0x{:x}", (-off) as u64));
        } else {
            inner.push_str(&format!("+0x{off:x}"));
        }
    }
    format!("[{inner}]")
}

/// BUG-181: ATOMS address with a live uniform window — vendor prints
/// `[URn+off]` when the base is RZ and `[Rm+URn+off]` otherwise
/// (arb181d A_base_*/B_base_* probes, nvdisasm 13.3.73 sm_120a).
/// The 8-bit window keeps the wide law: 255 = URZ, 63 = real UR63.
fn format_atoms_auri(fields: &[&DecodedField], raw: u128) -> String {
    let mut base_reg: Option<u64> = None;
    let mut ur_reg: Option<u64> = None;
    let mut offset: i64 = 0;
    let mut has_off = false;
    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "sub_r0" | "sub_r1" => base_reg = Some(f.value),
            "sub_ur0" | "sub_ur1" | "ureg" => ur_reg = Some(f.value),
            "sub_ur0_shr1" | "sub_ur1_shr1" => ur_reg = Some(f.value << 1),
            s if s.starts_with("sub_imm") => {
                offset |= sub_imm_off(s, f.value, f.bits);
                has_off = true;
            }
            _ => {}
        }
    }
    if ur_reg.is_none() {
        // No UR field on the winning row — keep the legacy format_addr glyph.
        return format_addr(fields, raw, false);
    }
    let un = ur_reg.unwrap();
    let ur_s = if un == 255 {
        "URZ".to_string()
    } else {
        format!("UR{un}")
    };
    let mut inner = String::new();
    if let Some(bn) = base_reg {
        if bn != 255 {
            inner = format!("R{bn}");
            inner.push('+');
        }
    }
    inner.push_str(&ur_s);
    if has_off && offset != 0 {
        if offset < 0 {
            inner.push_str(&format!("+-0x{:x}", (-offset) as u64));
        } else {
            inner.push_str(&format!("+0x{offset:x}"));
        }
    }
    format!("[{inner}]")
}

fn format_addr(fields: &[&DecodedField], raw: u128, signed_elide: bool) -> String {
    let mut base_reg: Option<u64> = None;
    let mut base_wide = false;
    let mut ur_reg: Option<u64> = None;
    // BUG-157: width of the UR window picks the URZ-sink law: 8-bit windows
    // carry 255=URZ (63 = real UR63, same law as format_aruri post-BUG-160);
    // narrower legacy windows keep 63=URZ.
    let mut ur_bits: u32 = 0;
    let mut offset: i64 = 0;
    let mut has_offset = false;
    let mut imm_width: u32 = 0;

    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "sub_r0" | "sub_r1" => base_reg = Some(f.value),
            "sub_r0_shr1" | "sub_r1_shr1" => {
                base_reg = Some(f.value << 1);
                base_wide = true;
            }
            "reg" => {
                if base_reg.is_none() {
                    base_reg = Some(f.value);
                }
            }
            "sub_ur0_shr1" | "sub_ur1_shr1" => ur_reg = Some(f.value << 1),
            "sub_ur0" | "sub_ur1" | "ureg" => {
                ur_reg = Some(f.value);
                ur_bits = f.bits;
            }
            s if s.starts_with("sub_imm") => {
                offset |= sub_imm_off(s, f.value, f.bits);
                has_offset = true;
                imm_width += f.bits;
            }
            "imm" => {
                offset = f.value as i64;
                has_offset = true;
                imm_width += f.bits;
            }
            _ => {}
        }
    }

    // Raw fallback: when no fields provided (e.g. InsKey with no learned field positions),
    // use standard register/offset positions. For LDL/STL and similar:
    // base register at bits[31:24] (Ra slot), offset at bits[47:40].
    if base_reg.is_none() {
        base_reg = Some((raw >> 24) as u64 & 0xFF);
        let raw_off = ((raw >> 40) & 0xFF) as i64;
        if raw_off != 0 {
            offset = raw_off;
            has_offset = true;
            imm_width = 8;
        }
    }

    // .64 only when explicitly bit-shifted sub-register extraction (64-bit addressing)
    let rn = base_reg.unwrap_or(0);
    // BUG-164 (port spark ERR-249): plain-ARI/AI with base RZ, no UR and
    // imm != 0 elides the base (and the .Xn scale suffix with it).
    if let Some(el) = elide_rz_base(rn, ur_reg, offset, has_offset, imm_width, signed_elide) {
        return el;
    }
    let reg_s = if rn == 255 {
        "RZ".to_string()
    } else {
        format!("R{rn}")
    };
    let wide_s = if base_wide { ".64" } else { "" };

    let mut inner = format!("{reg_s}{wide_s}");

    if let Some(un) = ur_reg {
        // BUG-157 width law (supersedes the BUG-143 alias for format_addr):
        // 8-bit UR windows carry 255=URZ (63 = real UR63, same law as
        // format_aruri post-BUG-160); narrower legacy windows keep 63=URZ.
        let is_urz = if ur_bits == 8 { un == 255 } else { un == 63 };
        let ur_s = if is_urz {
            "URZ".to_string()
        } else {
            format!("UR{un}")
        };
        inner.push('+');
        inner.push_str(&ur_s);
    }

    if has_offset && offset != 0 {
        if offset < 0 {
            inner.push_str(&format!("+-0x{:x}", (-offset) as u64));
        } else {
            inner.push_str(&format!("+0x{offset:x}"));
        }
    }

    format!("[{inner}]")
}

/// BUG-179/157: format_addr plus a spliced `+URZ` for ARI rows whose uniform
/// window is a baked sink constant (see the dispatch arm above).
fn format_syncs_ari(fields: &[&DecodedField], raw: u128, ins_key: &str) -> String {
    // An RZ base prints as the uniform sink alone (2026-11-06, nvdisasm 13.1 `-b SM120`:
    // `SYNCS.ARRIVE.TRANS64.A1T0 R4, [URZ+0x10], R8`, `… [URZ], R8`, `… [URZ+-0x800000], R8`),
    // never `[0x10+URZ]` / `[RZ+URZ]`; a negative offset carries the family's `+-0x` glyph.
    let mut base: Option<u64> = None;
    let mut offset: i64 = 0;
    let mut has_off = false;
    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "sub_r0" | "sub_r1" => base = Some(f.value),
            "reg" if base.is_none() => base = Some(f.value),
            s if s.starts_with("sub_imm") => {
                offset |= sub_imm_off(s, f.value, f.bits);
                has_off = true;
            }
            _ => {}
        }
    }
    if base == Some(255) {
        let off_s = if has_off && offset != 0 {
            if offset < 0 {
                format!("+-0x{:x}", (-offset) as u64)
            } else {
                format!("+0x{offset:x}")
            }
        } else {
            String::new()
        };
        return format!("[URZ{off_s}]");
    }
    let s = format_addr(fields, raw, rz_signed_elide(ins_key));
    let Some(inner) = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')) else {
        return s;
    };
    let cut = inner.find("+0x").or_else(|| inner.find("+-0x"));
    match cut {
        Some(i) => format!("[{}+URZ{}]", &inner[..i], &inner[i..]),
        None => format!("[{inner}+URZ]"),
    }
}

/// BUG-180: STAS shared-memory address prints with the 64-bit marker
/// unconditionally (nvdisasm `STAS [R2.64], R9`; arb180 s3: odd bases keep
/// `.64` too — glyph law, not a pairing claim). Layout otherwise identical
/// to format_addr.
fn format_addr_wide64(fields: &[&DecodedField], raw: u128) -> String {
    let mut base_reg: Option<u64> = None;
    let mut ur_reg: Option<u64> = None;
    let mut offset: i64 = 0;
    let mut has_offset = false;
    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "sub_r0" | "sub_r1" => base_reg = Some(f.value),
            "sub_r0_shr1" | "sub_r1_shr1" => base_reg = Some(f.value << 1),
            "reg" => {
                if base_reg.is_none() {
                    base_reg = Some(f.value);
                }
            }
            "sub_ur0" | "sub_ur1" | "ureg" => ur_reg = Some(f.value),
            "sub_ur0_shr1" | "sub_ur1_shr1" => ur_reg = Some(f.value << 1),
            s if s.starts_with("sub_imm") => {
                offset |= sub_imm_off(s, f.value, f.bits);
                has_offset = true;
            }
            "imm" => {
                offset = f.value as i64;
                has_offset = true;
            }
            _ => {}
        }
    }
    if base_reg.is_none() {
        base_reg = Some((raw >> 24) as u64 & 0xFF);
        let raw_off = ((raw >> 40) & 0xFF) as i64;
        if raw_off != 0 {
            offset = raw_off;
            has_offset = true;
        }
    }
    let rn = base_reg.unwrap_or(0);
    let reg_s = if rn == 255 {
        "RZ".to_string()
    } else {
        format!("R{rn}")
    };
    let mut inner = format!("{reg_s}.64");
    if let Some(un) = ur_reg {
        // HIDDEN-B300 STAS.64/128: 0xff means the separate no-UR form;
        // UR63 is an ordinary named register here, not the URZ glyph.
        let ur_s = format!("UR{un}");
        inner.push('+');
        inner.push_str(&ur_s);
    }
    if has_offset && offset != 0 {
        if offset < 0 {
            inner.push_str(&format!("+-0x{:x}", (-offset) as u64));
        } else {
            inner.push_str(&format!("+0x{offset:x}"));
        }
    }
    format!("[{inner}]")
}

/// BUG-180: LDGSTS shared-memory destination (tok1) — same [Rn+URm(+off)]
/// form as STS/LDS, but the negative offset glyph is the vendor `+-0x`
/// convention for indexed forms (census: [R187+UR26+-0x4000] x32; STS/LDS
/// keep their established `-0x` glyph, untouched).
fn format_ldgsts_shdst(fields: &[&DecodedField], raw: u128) -> String {
    let s = format_sts_lds_addr(fields, raw);
    // rewrite the single negative-offset glyph variant "n-0x" -> "n+-0x"
    // (LDGSTS shdst carries its own census law on the 20-bit sub_imm1
    // window -- [R187+UR26+-0x4000] x32 -- independent of the BUG-399
    // 24-bit STS/LDS/LDSM law; never double an existing '+-').
    if let Some(pos) = s.find("-0x") {
        if pos == 0 || s.as_bytes()[pos - 1] != b'+' {
            let mut out = s.clone();
            out.insert(pos, '+');
            return out;
        }
    }
    s
}

/// BUG-180: LDGSTS global-source address (tok2) — vendor law measured by
/// nvdisasm 13.3.73 word probes (arb180/arb180b): `[Rn.64(+URm)(+off)]`.
/// The UR token prints ONLY when the uniform field is present and != 0xFF
/// (the desc-sink elision, e.g. `desc[UR255][..]`-era words render
/// `[R212.64]`); UR63 prints literally (arb180c t1_urf). Offset is the
/// s12 window @[32:44), `+-0x` sign glyph (s2/u2 probes).
fn format_ldgsts_src(fields: &[&DecodedField], raw: u128, keep_rz: bool) -> String {
    let mut base_reg: Option<u64> = None;
    let mut ur_reg: Option<u64> = None;
    let mut offset: i64 = 0;
    let mut has_offset = false;
    let mut imm_width: u32 = 0;
    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "sub_r0" | "sub_r1" => base_reg = Some(f.value),
            "sub_r0_shr1" | "sub_r1_shr1" => base_reg = Some(f.value << 1),
            "reg" => {
                if base_reg.is_none() {
                    base_reg = Some(f.value);
                }
            }
            "sub_ur0" | "sub_ur1" | "ureg" => ur_reg = Some(f.value),
            "sub_ur0_shr1" | "sub_ur1_shr1" => ur_reg = Some(f.value << 1),
            s if s.starts_with("sub_imm") => {
                offset |= sub_imm_off(s, f.value, f.bits);
                has_offset = true;
                imm_width += f.bits;
            }
            "imm" => {
                offset = f.value as i64;
                has_offset = true;
                imm_width += f.bits;
            }
            _ => {}
        }
    }
    if base_reg.is_none() {
        base_reg = Some((raw >> 24) as u64 & 0xFF);
    }
    let rn = base_reg.unwrap_or(0);
    // Native SM120 0xdae/0xfae retain the global RZ.64 pointer, including
    // nonzero offsets. Other packets retain their existing display law.
    if !keep_rz {
        if let Some(el) = elide_rz_base(rn, ur_reg, offset, has_offset, imm_width, true) {
            return el;
        }
    }
    let reg_s = if rn == 255 {
        "RZ".to_string()
    } else {
        format!("R{rn}")
    };
    let mut inner = format!("{reg_s}.64");
    match ur_reg {
        Some(0xFF) | None => {}
        Some(un) => {
            let ur_s = format!("UR{un}");
            inner.push('+');
            inner.push_str(&ur_s);
        }
    }
    if has_offset && offset != 0 {
        if offset < 0 {
            inner.push_str(&format!("+-0x{:x}", (-offset) as u64));
        } else {
            inner.push_str(&format!("+0x{offset:x}"));
        }
    }
    format!("[{inner}]")
}

// ── UTC* — tcgen05 MMA descriptor operands (gdesc/tmem/idesc) ───────────────

fn format_utc_desc(tok: i32, fields: &[&DecodedField], tok4_fields: &[&DecodedField]) -> String {
    let mut ur: Option<u64> = None;
    let mut off: u64 = 0;
    let mut dsel: Option<u64> = None;
    let mut a_keep = false;
    let mut a_reuse = false;
    let mut extra_opmods: Vec<String> = Vec::new();
    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "tdesc_ur" | "gdesc_ur" | "tmem_ur" | "idesc_ur" => ur = Some(f.value),
            // plain desc_ur (UTMALDG/UTMASTG single-bracket desc[URn]) carried
            // the value but never assigned it — desc[URZ] was printed always.
            "desc_ur" => ur = Some(f.value),
            "dsel2" => dsel = Some(f.value),
            s if s.ends_with("_off") => off |= f.value,
            _ => {
                if let Some(name) = f.extraction.strip_prefix("opmod:") {
                    if f.value != 0 {
                        match name {
                            "A_KEEP" => a_keep = true,
                            "A_REUSE" => a_reuse = true,
                            other => extra_opmods.push(other.to_string()),
                        }
                    }
                }
            }
        }
    }
    // Kind selection: tok1 may be mixed-kind (dsel2: gdesc=1, tmem=2);
    // idesc slot defaults to UR_tmem2+1 when hardware holds no own field.
    // Kind: prefer the extraction family actually present on this token
    // (works for LDTM/STTM tmem[] tokens as well); UTC tok1 is mixed-kind
    // and selects via dsel2 (gdesc=1, tmem=2).
    let kind = if fields
        .iter()
        .any(|f| norm_ext(&f.extraction).starts_with("gdesc"))
    {
        "gdesc"
    } else if fields
        .iter()
        .any(|f| norm_ext(&f.extraction).starts_with("tmem"))
    {
        "tmem"
    } else if fields
        .iter()
        .any(|f| norm_ext(&f.extraction).starts_with("idesc"))
    {
        "idesc"
    } else if fields
        .iter()
        .any(|f| norm_ext(&f.extraction).starts_with("desc_"))
    {
        // UTMALDG/UTMASTG single-bracket desc[URx(+0xoff)] operand.
        "desc"
    } else {
        match tok {
            1 => {
                if dsel == Some(2) {
                    "tmem"
                } else {
                    "gdesc"
                }
            }
            2 => "gdesc",
            3 | 4 => "tmem",
            _ => "idesc",
        }
    };
    if ur.is_none() && tok == 5 {
        for f in tok4_fields {
            if norm_ext(&f.extraction) == "tmem_ur" {
                // BUG-186 (arb186b/c, nvdisasm 13.3.73): hardware derives
                // idesc == tok4 tmem UR + 1, but the 0xff elision sentinel
                // PROPAGATES (tok4 = tmem[URZ] prints idesc[URZ], not UR0).
                ur = Some(if f.value == 255 {
                    255
                } else {
                    f.value.wrapping_add(1)
                });
                break;
            }
        }
    }
    // nvdisasm prints UR63 literally for desc operands (idesc[UR63]); only
    // 255 aliases to URZ in this family.
    let ur_s = match ur {
        Some(255) | None => "URZ".to_string(),
        Some(n) => format!("UR{n}"),
    };
    let mut sfx = String::new();
    // nvdisasm 13.3 prints `.A_REUSE.A_KEEP` when both A-Collector bits (86 & 84) are set.
    if a_reuse {
        sfx.push_str(".A_REUSE");
    }
    if a_keep {
        sfx.push_str(".A_KEEP");
    }
    for m in extra_opmods {
        sfx.push('.');
        sfx.push_str(&m);
    }
    if off != 0 {
        // BUG-190 (arb190a off-sweep): for tmem operands the vendor elides the
        // URZ base entirely when an offset is present: `tmem[0x800]`, never
        // `tmem[URZ+0x800]` (0 hits for tmem[URZ+0x in hexdb 32.2M). Scoped to
        // kind == "tmem"; gdesc/idesc carry no offset field in this family.
        if kind == "tmem" && ur == Some(255) {
            return format!("{kind}[0x{off:x}]{sfx}");
        }
        format!("{kind}[{ur_s}+0x{off:x}]{sfx}")
    } else {
        format!("{kind}[{ur_s}]{sfx}")
    }
}

// ── AURI — UR-only indirect address ──────────────────────────────────────────
// Records store this form literally as "[URN]" / "[URN+0xN]" (UTMALDG/UTMASTG/
// SYNCS/UTMACCTL); the parser maps that bracket text back to an AURI operand.
// Printing the ARURI desc[UR][R.64] form here would fabricate a base register
// (raw-fallback reads the UR slot as R!) and produces text that re-parses as
// Desc — unencodable under an _AURI key.
fn format_auri_uronly(fields: &[&DecodedField], raw: u128) -> String {
    let mut ur: Option<u64> = None;
    let mut ur_wide = false; // the field exists and is 8-bit: then 63 means UR63, not URZ
    let mut offset: i64 = 0;
    let mut has_off_from_field = false;
    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            // SubURm1(i): sibling-UR token = shared raw + 1 (UGETNEXTWORKID
            // [URn],[URn+1] pair; BUG-388 arb388b pair law x4 models:
            // zero/unit/v127/v200 on the widened 8b@24 window). The printer
            // side was missing until BUG-388 and rendered [URn],[URn].
            s if s.starts_with("suburm1") => {
                let mask = (1u64 << f.bits.min(63)) - 1;
                ur = Some(f.value.wrapping_add(1) & mask);
                ur_wide = f.bits >= 8;
            }
            "sub_ur0" | "sub_ur1" | "ureg" | "tdesc_ur" | "gdesc_ur" => {
                ur = Some(f.value);
                ur_wide = f.bits >= 8;
            }
            "sub_ur0_shr1" | "sub_ur1_shr1" => ur = Some(f.value << 1),
            s if s.starts_with("sub_imm") => {
                offset |= sub_imm_off(s, f.value, f.bits);
                has_off_from_field = true;
            }
            "imm" if f.bits >= 8 => {
                offset = sign_extend(f.value, f.bits);
                has_off_from_field = true;
            }
            _ => {}
        }
    }
    // UR index fallback: uniform datapath register field at bits[31:24].
    let un = ur.unwrap_or(((raw >> 24) as u64) & 0xFF);
    // 255 = URZ always. 63 = URZ unless it came from a wide (8-bit) field,
    // where it is the real UR63 register (corpus: "LDS.128 R8, [UR63]").
    let ur_s = if un == 255 || (un == 63 && !ur_wide) {
        "URZ".to_string()
    } else {
        format!("UR{un}")
    };
    if !has_off_from_field {
        offset = 0;
    }
    if offset != 0 {
        if offset < 0 {
            return format!("[{ur_s}+-0x{:x}]", (-offset) as u64);
        }
        return format!("[{ur_s}+0x{offset:x}]");
    }
    format!("[{ur_s}]")
}

/// BUG-425: STS/LDS/LDSM AURI-space scaled address. The base register slot
/// ([31:24]) is RZ-baked on these rows; per arb425 (x4 models AGREE EVERY)
/// the vendor printer KEEPS the RZ glyph visible exactly when the addr-scale
/// window [79:78] is non-zero: "[RZ.X4+UR4+0x55]", negative offset keeps the
/// "+-0x" glyph. scale==0 (or any inert-only flip) delegates to
/// format_auri_uronly above byte-for-byte -- every pre-existing text and pin
/// rides the legacy path.
fn format_sts_auri_addr(fields: &[&DecodedField], raw: u128) -> String {
    let mut scale: u64 = 0;
    for f in fields {
        if norm_ext(&f.extraction) == "addr_scale" {
            scale = f.value;
        }
    }
    if scale == 0 {
        return format_auri_uronly(fields, raw);
    }
    let sfx = match scale {
        1 => ".X4",
        2 => ".X8",
        _ => ".X16",
    };
    let mut ur_reg: Option<u64> = None;
    let mut ur_wide = false;
    let mut offset: i64 = 0;
    let mut has_off = false;
    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "sub_ur0" | "sub_ur1" | "ureg" => {
                ur_reg = Some(f.value);
                ur_wide = f.bits >= 8;
            }
            "sub_ur0_shr1" | "sub_ur1_shr1" => ur_reg = Some(f.value << 1),
            s if s.starts_with("sub_imm") => {
                offset |= sub_imm_off(s, f.value, f.bits);
                has_off = true;
            }
            "imm" if f.bits >= 8 => {
                offset = sign_extend(f.value, f.bits);
                has_off = true;
            }
            _ => {}
        }
    }
    let un = ur_reg.unwrap_or(255);
    let ur_s = if un == 255 || (un == 63 && !ur_wide) {
        "URZ".to_string()
    } else {
        format!("UR{un}")
    };
    let off_s = if has_off && offset != 0 {
        if offset < 0 {
            format!("+-0x{:x}", (-offset) as u64)
        } else {
            format!("+0x{offset:x}")
        }
    } else {
        String::new()
    };
    format!("[RZ{sfx}+{ur_s}{off_s}]")
}

// ── SYNCS ARURI — plain uniform-datapath address (BUG-154) ──────────────────
// Format: [Rn+URm+0xoff]; UR window is 8-bit @64 with 0xff = URZ (printed
// explicitly, nvdisasm-parity), base Rn always present in these rows.

fn format_syncs_addr(fields: &[&DecodedField]) -> String {
    let mut base_reg: Option<u64> = None;
    let mut ur_reg: Option<u64> = None;
    let mut offset: i64 = 0;
    let mut has_off = false;

    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "sub_r1" | "sub_r0" => base_reg = Some(f.value),
            "reg" => {
                if base_reg.is_none() {
                    base_reg = Some(f.value);
                }
            }
            "sub_ur0" | "sub_ur1" | "ureg" => ur_reg = Some(f.value),
            s if s.starts_with("sub_imm") => {
                offset |= sub_imm_off(s, f.value, f.bits);
                has_off = true;
            }
            "imm" if f.bits >= 8 => {
                offset = sign_extend(f.value, f.bits);
                has_off = offset != 0;
            }
            _ => {}
        }
    }

    let rn = base_reg.unwrap_or(0);
    let reg_s = if rn == 255 {
        "RZ".to_string()
    } else {
        format!("R{rn}")
    };
    let ur_s = match ur_reg {
        Some(255) | None => "URZ".to_string(),
        Some(un) => format!("UR{un}"),
    };
    let off_s = if has_off && offset != 0 {
        if offset < 0 {
            // nvdisasm's glyph for a negative UR-indexed offset is `+-0x..` on this family too
            // (2026-11-06, `SYNCS.ARRIVE.TRANS64.RED R4, [R7+UR6+-0x1], R8`), as on the
            // descriptor forms (`desc[UR6][R2.64+-0x80]`).
            format!("+-0x{:x}", (-offset) as u64)
        } else {
            format!("+0x{offset:x}")
        }
    } else {
        String::new()
    };
    if rn == 255 {
        // defensive: RZ base is a silent sink; vendor prints the UR form alone
        format!("[{ur_s}{off_s}]")
    } else {
        format!("[{reg_s}+{ur_s}{off_s}]")
    }
}

// ── ARURI — descriptor address via UR ────────────────────────────────────────
// Format: desc[UR][R.64+off]

fn format_aruri(fields: &[&DecodedField], raw: u128) -> String {
    let mut base_reg: Option<u64> = None;
    let mut ur_reg: Option<u64> = None;
    let mut ur_wide = false; // ureg/sub_ur*/desc_ur field of >= 8 bits: 63 = UR63 (real register)
    let mut offset: i64 = 0;
    let mut has_off = false;

    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            // SubR(1) = main base register in desc[UR][R.64+off]
            "sub_r1" | "sub_r0" => base_reg = Some(f.value),
            "sub_r1_shr1" | "sub_r0_shr1" => base_reg = Some(f.value << 1),
            "reg" => {
                if base_reg.is_none() {
                    base_reg = Some(f.value);
                }
            }
            "sub_ur0" | "sub_ur1" | "ureg" | "desc_ur" => {
                ur_reg = Some(f.value);
                ur_wide = f.bits >= 8;
            }
            "sub_ur0_shr1" | "sub_ur1_shr1" => ur_reg = Some(f.value << 1),
            s if s.starts_with("sub_imm") => {
                offset |= sub_imm_off(s, f.value, f.bits);
                has_off = true;
            }
            // Plain imm field in ARURI = address offset (large signed value)
            "imm" if f.bits >= 8 => {
                offset = sign_extend(f.value, f.bits);
                has_off = offset != 0;
            }
            _ => {}
        }
    }

    // Raw fallback: when no base register field is provided, use bits[31:24] (standard Ra slot).
    // Happens when the ISA table entry is missing the sub_r field (e.g. LDG_R_dARI::128,E).
    if base_reg.is_none() {
        base_reg = Some((raw >> 24) as u64 & 0xFF);
    }

    let rn = base_reg.unwrap_or(0);
    let reg_s = if rn == 255 {
        "RZ".to_string()
    } else {
        format!("R{rn}")
    };
    // BUG-160: vendor law for the 8-bit descriptor-UR window (nvdisasm 13.3.73
    // probes on sm_120a/sm_103a): 255 = URZ (the zero uniform register), 63 =
    // UR63 (a real register, printed literally; vendor corpus even carries
    // desc[UR64..76] in this window). Narrow (<8-bit) UR windows cap at
    // all-ones, which IS the URZ encoding there. Missing field: URZ default
    // (unchanged historical render for field-less rows).
    let un = ur_reg.unwrap_or(63);
    let ur_s = if un == 255 || (un == 63 && !ur_wide) {
        "URZ".to_string()
    } else {
        format!("UR{un}")
    };

    let off_s = if has_off && offset != 0 {
        if offset < 0 {
            format!("+-0x{:x}", (-offset) as u64)
        } else {
            format!("+0x{offset:x}")
        }
    } else {
        String::new()
    };

    format!("desc[{ur_s}][{reg_s}.64{off_s}]")
}

// ── dARI — descriptor address ────────────────────────────────────────────────

fn format_desc_addr(fields: &[&DecodedField], raw: u128) -> String {
    format_aruri(fields, raw)
}

// ── STS/LDS/LDSM address — [R+UR+off] ────────────────────────────────────────
// STS and LDS use [R+UR+off] format instead of desc[UR][R.64+off].
// The base register and UR are encoded the same way but formatted differently.

/// BUG-399: negative shared-bracket offset sign glyph. The vendor '+-0x'
/// law is measured (arb399a, nvdisasm x4 AGREE) for the 24-bit SIGNED
/// offset window [63:40] ONLY; every other width keeps the legacy '-0x'
/// glyph (unmeasured classes stay posture-untouched: 414-kand).
fn neg_off_glyph(offset: i64, off_win24: bool) -> String {
    if offset < 0 {
        if off_win24 {
            format!("+-0x{:x}", (-offset) as u64)
        } else {
            format!("-0x{:x}", (-offset) as u64)
        }
    } else {
        format!("+0x{offset:x}")
    }
}

fn format_sts_lds_addr(fields: &[&DecodedField], raw: u128) -> String {
    let mut base_reg: Option<u64> = None;
    let mut ur_reg: Option<u64> = None;
    let mut ur_wide = false; // pole ureg/sub_ur* o >= 8 bitach: 63 = UR63 (realny)
    let mut ur_bits: Option<u32> = None;
    let mut offset: i64 = 0;
    let mut has_off = false;
    // BUG-420: the LDS addr-scale window [79:78] (arb420 law x4 uniform:
    // b78=.X4 b79=.X8 both=.X16 on every width carrier x UR-frame; grafted
    // as an addr_scale field on LDS_R_ARURI / LDS_R_AURI rows).
    let mut scale: u64 = 0;
    // BUG-399v2: the vendor '+-0x' glyph law (arb399a x4 AGREE) is measured
    // ONLY for the 24-bit SIGNED offset window [63:40] (sub_imm1 24b rows).
    // Narrower imm windows (sm121a dedicated STS.U8/LDS.128-II rows, 1..21b)
    // are a DIFFERENT, unmeasured class -- they keep the legacy '-0x' glyph
    // (414-kand posture UNTOUCHED: vendor reads a wider window there, e.g.
    // corpus word -> vendor 'STS.U8 [R5+UR6+0x1001], RZ').
    let mut off_win24 = false;

    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "sub_r1" | "sub_r0" => base_reg = Some(f.value),
            "sub_r1_shr1" | "sub_r0_shr1" => base_reg = Some(f.value << 1),
            "reg" => {
                if base_reg.is_none() {
                    base_reg = Some(f.value);
                }
            }
            "sub_ur0" | "sub_ur1" | "ureg" => {
                ur_reg = Some(f.value);
                ur_wide = f.bits >= 8;
                ur_bits = Some(f.bits);
            }
            "sub_ur0_shr1" | "sub_ur1_shr1" => ur_reg = Some(f.value << 1),
            s if s.starts_with("sub_imm") => {
                offset |= sub_imm_off(s, f.value, f.bits);
                has_off = true;
                if f.bits == 24 {
                    off_win24 = true;
                }
            }
            "imm" if f.bits >= 8 => {
                offset = sign_extend(f.value, f.bits);
                has_off = offset != 0;
                off_win24 = f.bits == 24;
            }
            "addr_scale" => scale = f.value,
            _ => {}
        }
    }

    // Raw fallback for UR when no ur field provided (sub_ur fields at hi64 positions)
    if ur_reg.is_none() {
        let raw_ur = ((raw >> 64) & 0xFF) as u64;
        if raw_ur != 255 {
            ur_reg = Some(if raw_ur == 63 { 63 } else { raw_ur });
        }
    }
    // Raw fallback for offset: STS/LDS encode shared memory offset at bits[55:40] (16-bit).
    // This handles cases where the offset field is missing from the ISA table.
    if !has_off {
        let raw_off = ((raw >> 40) & 0xFFFF) as i64;
        if raw_off != 0 {
            offset = raw_off;
            has_off = true;
        }
    }

    let rn = base_reg.unwrap_or(0);
    let reg_s = if rn == 255 {
        "RZ".to_string()
    } else {
        format!("R{rn}")
    };
    // BUG-420: with a live scale the base glyph stays visible -- vendor
    // prints "[RZ.X4+UR4+off]" (arb420 f3/f2, x4 AGREE), i.e. the silent-RZ
    // elision below pins ONLY for scale==0. Scale=0 reproduces the historic
    // text byte-for-byte on every pre-existing entry.
    let sfx = match scale {
        1 => ".X4",
        2 => ".X8",
        3 => ".X16",
        _ => "",
    };
    let keep_rz = !sfx.is_empty();
    let un = ur_reg.unwrap_or(63);
    // BUG-412: width-aware URZ law on the shared-bracket UR window
    // (arb412 96 sond + arb412b 40 rz-sond + arb399a 60 komorek, nvdisasm
    // 13.3.73 raw -b, x4 modele AGREE EVERY / DIVERGENT=0): the printed
    // numeral is the LOW 8 bits of the window and all-ones (0xff) IS the
    // URZ sink. The STS 9-bit window's b72 is print-inert (0x100+v prints
    // "UR{v}", e.g. 0x17e -> "UR126", 0x1ff -> "URZ"). Vendor prints the
    // numerals 0..254 literally (UR63/UR64/UR127/UR128/UR254 anchors).
    // Narrow (<8-bit) windows keep the historical 63 = URZ convention.
    let ur_s = match ur_bits {
        Some(b) if b >= 8 => {
            let lo = un & 0xFF;
            if lo == 0xFF {
                "URZ".to_string()
            } else {
                format!("UR{lo}")
            }
        }
        _ => {
            if un == 63 && !ur_wide {
                "URZ".to_string()
            } else {
                format!("UR{un}")
            }
        }
    };

    // No UR component at all -> print base only ("[RZ]", "[R10]", "[R66+0x80]").
    if ur_reg.is_none() {
        if has_off && offset != 0 {
            let off_s = neg_off_glyph(offset, off_win24);
            return format!("[{reg_s}{sfx}{off_s}]");
        }
        return format!("[{reg_s}{sfx}]");
    }

    if has_off && offset != 0 {
        let off_s = neg_off_glyph(offset, off_win24);
        if rn == 255 && !keep_rz {
            // nvdisasm never prints "[RZ+UR…]" — RZ is a silent sink in addresses:
            // "[UR63]", "[UR63+0x10]".
            format!("[{ur_s}{off_s}]")
        } else {
            format!("[{reg_s}{sfx}+{ur_s}{off_s}]")
        }
    } else {
        if rn == 255 && !keep_rz {
            return format!("[{ur_s}]");
        }
        format!("[{reg_s}{sfx}+{ur_s}]")
    }
}

// ── cAI — constant memory ─────────────────────────────────────────────────────

fn format_const_addr(fields: &[&DecodedField], ins_key: &str) -> String {
    // Encoder-side inverse: bank = SubImm(0), offset = highest-index SubImm(k)
    // (c[B][off] → k=1, c[B][R+off] → k=2), cm16_off/cm17_off carry the
    // combined bank<<shift|offset when no split fields exist. Multiple fields
    // per token are common (e.g. LDC.64: cm16_off@38 + sub_imm0@50), so the
    // naive "last write wins" loses the offset whenever sub_imm0 (=bank) is
    // listed last. Compose instead of overwrite.
    let mut cm_val: Option<u64> = None;
    let mut bank_shift: u32 = 16;
    let mut is_cm17 = false;
    let mut bank_field: Option<(u32, u64)> = None; // (bits, value) of SubImm(0)
    let mut off_field: Option<(u32, u64, u8)> = None; // (bits, value, idx) best so far
    let mut base_reg: Option<u64> = None;
    let mut ur_reg: Option<(u64, u32)> = None; // (value, bits) of SubUR(*) token part

    for f in fields {
        let e = norm_ext(&f.extraction);
        if e == "cm17off" {
            cm_val = Some(f.value);
            bank_shift = 17;
            is_cm17 = true;
        } else if e == "cm16off" {
            cm_val = Some(f.value);
            bank_shift = 16;
        } else if e.starts_with("sub_imm") {
            // sub_imm{i}[...] — extract the leading sub-index digit.
            let idx = e
                .trim_start_matches("sub_imm")
                .chars()
                .next()
                .and_then(|ch| ch.to_digit(10))
                .map(|d| d as u8);
            match idx {
                Some(0) => bank_field = Some((f.bits, f.value)),
                Some(k) => {
                    let better = off_field.map(|(_, _, ok)| k >= ok).unwrap_or(true);
                    if better {
                        off_field = Some((f.bits, f.value, k));
                    }
                }
                None => {
                    // generic sub_imm{...} without parseable index: treat as offset
                    off_field = Some((f.bits, f.value, 99));
                }
            }
        }
        // SubR(1) = base register for indirect constant access (c[bank][R+off])
        if e.starts_with("sub_r") {
            let v = if e.contains("shr1") {
                f.value << 1
            } else {
                f.value
            };
            base_reg = Some(v);
        }
        // SubUR(0/1) = uniform index register for c[bank][UR+off] (BUG-151;
        // "sub_ur" prefix disjunct from "sub_r": 5th char is 'u')
        if e.starts_with("sub_ur") {
            let v = if e.contains("shr1") {
                f.value << 1
            } else {
                f.value
            };
            ur_reg = Some((v, f.bits));
        }
    }

    let off_mask = (1u64 << bank_shift) - 1;
    // BUG-162: the composed cm16/cm17 window carries a *signed* offset
    // (s16 for LDC*, s17 for LDCU*; nvdisasm-13.3.73 bit-walk on sm_103a:
    // sign = bit (bank_shift-1); negatives render "[-0xX]" for the plain
    // form and "[R3+-0xX]" / "[URn+-0xX]" for indexed forms).
    let cm_signed = off_field.is_none() && cm_val.is_some();
    let (bank, offset) = if let Some((_bits, v, _k)) = off_field {
        // Offset window may include bank copies in its high bits (widened fits);
        // bank itself comes from the dedicated SubImm(0) or the combined field.
        let bank = bank_field
            .map(|(_, b)| b)
            .or_else(|| cm_val.map(|cv| (cv >> bank_shift) & 0x1f))
            .unwrap_or(0);
        // Canonical form: window high bits can hold a widened copy of the
        // bank (the encoder rebuilds them via SubImm(0) anyway).
        (bank, v & off_mask)
    } else if let Some(cv) = cm_val {
        ((cv >> bank_shift) & 0x1f, cv & off_mask)
    } else if let Some((_, b)) = bank_field {
        (b, 0)
    } else {
        (0, 0)
    };

    // Sign of the cm-composed offset (see BUG-162 note above).
    let off_neg: Option<i64> = if cm_signed && (offset >> (bank_shift - 1)) & 1 == 1 {
        Some(offset as i64 - (1i64 << bank_shift))
    } else {
        None
    };
    // If base register is present and non-RZ (255), include it: c[bank][R+off]
    if let Some(reg) = base_reg {
        if reg != 255 {
            let reg_s = format!("R{reg}");
            if let Some(neg) = off_neg {
                return format!("c[0x{bank:x}][{reg_s}+-0x{:x}]", -neg);
            }
            if offset == 0 {
                return format!("c[0x{bank:x}][{reg_s}]");
            } else {
                return format!("c[0x{bank:x}][{reg_s}+0x{offset:x}]");
            }
        }
    }
    // BUG-151: uniform-register indexed constant access, c[bank][UR+off].
    // The only sm103a const-addr row carrying a sub_ur* token field is
    // LDCU_UR_cAI[""] (census 2026-08-25, work/i71: 101 live corpus
    // witnesses, UR numeral == bits[24:32), URZ sentinel 255 on all plain
    // forms). Sentinel/width rule mirrors format_auri_uronly: an 8-bit-wide
    // field reads 63 as real UR63, narrower fields keep 63 == URZ.
    if let Some((un, ubits)) = ur_reg {
        let is_zero_reg = un == 255 || (un == 63 && ubits < 8);
        if !is_zero_reg {
            // BUG-401: the UR-carried cm window is SIGNED exactly like the
            // R-carried one (arb402 per-bit law: [54:37) SIGNED-17 on the
            // cm17_off 22b@37 shape, x4 nvdisasm models AGREE; arb389 x4).
            // Vendor prints negatives as `UR5+-0xfc6c`; pre-fix this branch
            // reprinted the sign-window raw UNSIGNED (`UR5+0x10394`), a
            // decode-side render divergence that also made such words
            // un-round-trippable (encode of the unsigned spelling refuses,
            // BUG-389 fail-closed). off_neg is Some exactly when the
            // composed cm slice is the signed one (cm16/cm17, no split
            // sub_imm offset field) -- same law the R-carried branch above
            // and the plain form below already follow.
            return if let Some(neg) = off_neg {
                format!("c[0x{bank:x}][UR{un}+-0x{:x}]", -neg)
            } else if offset == 0 {
                format!("c[0x{bank:x}][UR{un}]")
            } else {
                format!("c[0x{bank:x}][UR{un}+0x{offset:x}]")
            };
        }
    }
    if let Some(neg) = off_neg {
        return format!("c[0x{bank:x}][-0x{:x}]", -neg);
    }
    // For cm17_off with offset=0, print URZ (uniform zero register, the default offset)
    if is_cm17 && offset == 0 {
        return format!("c[0x{bank:x}][URZ]");
    }
    // BUG-174 (F2): LDC-family zero offset prints the RZ sentinel glyph.
    // nvdisasm never prints `[0x0]` on the LDC const slot (0/32.2M vendor
    // anchors); every off==0 LDC const address comes out as `[RZ]`
    // (12/12 hexdb anchors + W1 U8 probe; the idx byte 0xff is structurally
    // the RZ sink on these rows). Scoped to the R-dest LDC family: LDCU
    // keeps its cm17 `[URZ]` convention above, and non-LDC const users
    // (zero anchors for off==0 anywhere) keep the legacy `[0x0]` print.
    if offset == 0 && ins_key.starts_with("LDC") && !ins_key.starts_with("LDCU") {
        return format!("c[0x{bank:x}][RZ]");
    }
    format!("c[0x{bank:x}][0x{offset:x}]")
}

// ── SR / L — system register ─────────────────────────────────────────────────

/// Sysreg names keyed by the RAW encoded value from the instruction field
/// (as returned by the decoder).  Names match the nvdisasm-13.3 sm_120
/// render verbatim (BUG-r043 sweep of all 256 codes through SR_0x<hex>;
/// SR_NTID additionally silicon-verified on sm120, i120).  The earlier
/// literature block was wrong for this arch: 0x29/0x2a are
/// SR_CirQueueIncrMinusOne / SR_NLATC (not NTID.Y/.Z), 0x2c..0x2e are
/// SR_SM_SPA_VERSION / SR_MULTIPASSSHADERINFO / SR_LWINHI (not NCTAID.*),
/// and 0x40/0x42/0x44 are *ERRORSTATUS / VIRTUALENGINEID (not
/// WARPID/SMID/GRIDID).  The 62 further names (SR_CLOCK, SR_PM*, SR_SNAP_PM*,
/// SM_SHADER_TYPE, __HIR0X000, ...) and the bare `SR<decimal>` spelling of
/// unnamed codes come from the nvdisasm-13.1 full 256-code sweep on CS2UR, S2R,
/// CS2R and S2UR (tools/probes/re_sm120_cs2ur.py; identical names on all four).
static SYSREG_NAMES: &[(u32, &str)] = &[
    (0x00, "SR_LANEID"),
    (0x01, "SR_CLOCK"),
    (0x02, "SR_VIRTCFG"),
    (0x03, "SR_VIRTID"),
    (0x0f, "SR_ORDERING_TICKET"),
    (0x10, "SR_PRIM_TYPE"),
    (0x11, "SR_INVOCATION_ID"),
    (0x12, "SR_Y_DIRECTION"),
    (0x13, "SR_THREAD_KILL"),
    (0x14, "SM_SHADER_TYPE"),
    (0x15, "SR_DIRECTCBEWRITEADDRESSLOW"),
    (0x16, "SR_DIRECTCBEWRITEADDRESSHIGH"),
    (0x17, "SR_DIRECTCBEWRITEENABLED"),
    (0x18, "SR_SW_SCRATCH"),
    (0x19, "SR_MACHINE_ID_1"),
    (0x1a, "SR_MACHINE_ID_2"),
    (0x1b, "SR_MACHINE_ID_3"),
    (0x1c, "SR_AFFINITY"),
    (0x1d, "SR_INVOCATION_INFO"),
    (0x1e, "SR_WSCALEFACTOR_XY"),
    (0x1f, "SR_WSCALEFACTOR_Z"),
    (0x20, "SR_TID"),
    (0x21, "SR_TID.X"),
    (0x22, "SR_TID.Y"),
    (0x23, "SR_TID.Z"),
    (0x25, "SR_CTAID.X"),
    (0x26, "SR_CTAID.Y"),
    (0x27, "SR_CTAID.Z"),
    (0x28, "SR_NTID"),
    (0x29, "SR_CirQueueIncrMinusOne"),
    (0x2a, "SR_NLATC"),
    (0x2c, "SR_SM_SPA_VERSION"),
    (0x2d, "SR_MULTIPASSSHADERINFO"),
    (0x2e, "SR_LWINHI"),
    (0x2f, "SR_SWINHI"),
    (0x30, "SR_SWINLO"),
    (0x31, "SR_SWINSZ"),
    (0x32, "SR_SMEMSZ"),
    (0x33, "SR_SMEMBANKS"),
    (0x34, "SR_LWINLO"),
    (0x35, "SR_LWINSZ"),
    (0x36, "SR_LMEMLOSZ"),
    (0x37, "SR_LMEMHIOFF"),
    (0x38, "SR_EQMASK"),
    (0x39, "SR_LTMASK"),
    (0x3a, "SR_LEMASK"),
    (0x3b, "SR_GTMASK"),
    (0x3c, "SR_GEMASK"),
    (0x3d, "SR_REGALLOC"),
    (0x3e, "SR_BARRIERALLOC"),
    (0x40, "SR_GLOBALERRORSTATUS"),
    (0x41, "SR_CGAERRORSTATUS"),
    (0x42, "SR_WARPERRORSTATUS"),
    (0x43, "SR_VIRTUALSMID"),
    (0x44, "SR_VIRTUALENGINEID"),
    (0x50, "SR_CLOCKLO"),
    (0x51, "SR_CLOCKHI"),
    (0x52, "SR_GLOBALTIMERLO"),
    (0x53, "SR_GLOBALTIMERHI"),
    (0x54, "SR_ESR_PC"),
    (0x55, "SR_ESR_PC_HI"),
    (0x60, "SR_HWTASKID"),
    (0x61, "SR_CIRCULARQUEUEENTRYINDEX"),
    (0x62, "SR_CIRCULARQUEUEENTRYADDRESSLOW"),
    (0x63, "SR_CIRCULARQUEUEENTRYADDRESSHIGH"),
    (0x64, "SR_PM0"),
    (0x65, "SR_PM_HI0"),
    (0x66, "SR_PM1"),
    (0x67, "SR_PM_HI1"),
    (0x68, "SR_PM2"),
    (0x69, "SR_PM_HI2"),
    (0x6a, "SR_PM3"),
    (0x6b, "SR_PM_HI3"),
    (0x6c, "SR_PM4"),
    (0x6d, "SR_PM_HI4"),
    (0x6e, "SR_PM5"),
    (0x6f, "SR_PM_HI5"),
    (0x70, "SR_PM6"),
    (0x71, "SR_PM_HI6"),
    (0x72, "SR_PM7"),
    (0x73, "SR_PM_HI7"),
    (0x74, "SR_SNAP_PM0"),
    (0x75, "SR_SNAP_PM_HI0"),
    (0x76, "SR_SNAP_PM1"),
    (0x77, "SR_SNAP_PM_HI1"),
    (0x78, "SR_SNAP_PM2"),
    (0x79, "SR_SNAP_PM_HI2"),
    (0x7a, "SR_SNAP_PM3"),
    (0x7b, "SR_SNAP_PM_HI3"),
    (0x7c, "SR_SNAP_PM4"),
    (0x7d, "SR_SNAP_PM_HI4"),
    (0x7e, "SR_SNAP_PM5"),
    (0x7f, "SR_SNAP_PM_HI5"),
    (0x80, "SR_SNAP_PM6"),
    (0x81, "SR_SNAP_PM_HI6"),
    (0x82, "SR_SNAP_PM7"),
    (0x83, "SR_SNAP_PM_HI7"),
    (0x84, "SR_VARIABLE_RATE"),
    (0x85, "__HIR0X000"),
    (0x88, "SR_CgaCtaId"),
    (0x89, "SR_GpcLocalCgaId"),
    (0x8a, "SR_CgaSize"),
    (0x8b, "SR_CTARegPoolSz"),
    (0x8d, "SR_TMemSz"),
    (0x8e, "SR_CONTEXT_SAVE_ADDR_LO"),
    (0x8f, "SR_CONTEXT_SAVE_ADDR_HI"),
    (0xff, "SRZ"),
];

pub(crate) fn sysreg_name_from_id(id: u32) -> String {
    for (code, name) in SYSREG_NAMES {
        if *code == id {
            return (*name).to_string();
        }
    }
    format!("SR{id}")
}

fn format_sysreg(fields: &[&DecodedField], raw: u128) -> String {
    // Most reliable: read bits [79:72] of the raw instruction directly.
    // For S2R and S2UR, the full sysreg ID is always encoded in this byte.
    let raw_id = ((raw >> 72) & 0xFF) as u32;
    if raw_id != 0 {
        for (code, name) in SYSREG_NAMES {
            if *code == raw_id {
                return name.to_string();
            }
        }
        // Fallback to field reconstruction if raw_id not in table
    }

    // Field-based reconstruction (used when raw bits are not the sysreg byte)
    let mut id: u32 = raw_id; // start from raw, fill in
    for f in fields {
        let e = norm_ext(&f.extraction);
        match e.as_str() {
            "sysreg" | "sysreg_lo7" => id = (id & !0x7F) | (f.value as u32 & 0x7F),
            "sysreg_lo4" => id = (id & !0x0F) | (f.value as u32 & 0x0F),
            "sysreg_hi4" => id = (id & !0xF0) | ((f.value as u32 & 0xF) << 4),
            "sysreg_hi1" => id = (id & !0x80) | ((f.value as u32 & 1) << 7),
            _ => {}
        }
    }
    for (code, name) in SYSREG_NAMES {
        if *code == id {
            return name.to_string();
        }
    }
    format!("SR{id}")
}

// ── B — barrier ───────────────────────────────────────────────────────────────

fn format_barrier(fields: &[&DecodedField]) -> String {
    let mut b: Option<u64> = None;
    for f in fields {
        let e = norm_ext(&f.extraction);
        if e == "barrier" || e == "imm" {
            b = Some(f.value);
        }
    }
    match b {
        Some(n) => format!("B{n}"),
        None => "B0".to_string(),
    }
}

// ── float formatting ──────────────────────────────────────────────────────────

pub(crate) fn half_to_f32_bits(hf: u16) -> u32 {
    let sign = (hf >> 15) as u32;
    let exp = ((hf >> 10) & 0x1f) as u32;
    let mant = (hf & 0x3ff) as u32;
    if exp == 0 && mant == 0 {
        sign << 31 // ±0.0
    } else if exp == 0 {
        // Subnormal half-float: (-1)^sign × 2^(-14) × (mant/1024)
        // Normalize for f32 representation
        let mut m = mant;
        let mut e: i32 = -14;
        while m & 0x200 == 0 {
            m <<= 1;
            e -= 1;
        }
        m = (m << 1) & 0x3ff; // remove implicit leading 1
                              // After the loop: m = 0x200, with implicit leading 1 at bit 9.
                              // The normal form exponent n = e - 1 (since 2^e × 2^9 × 2^(-10) = 2^(e-1)).
        let f32_exp = (e - 1 + 127) as u32;
        (sign << 31) | (f32_exp << 23) | (m << 13)
    } else if exp == 31 {
        (sign << 31) | 0x7f800000 | (mant << 13) // ±Inf or NaN
    } else {
        (sign << 31) | ((exp + 127 - 15) << 23) | (mant << 13)
    }
}

fn format_float(f: f32, neg: bool) -> String {
    let neg_s = if neg { "-" } else { "" };
    if f.is_infinite() {
        // Sign lives in the value bits themselves (e.g. FSEL's literal
        // 0xff800000 = -INF); a bare "+INF" would re-encode as +INF and drop
        // bit31. Compose with the explicit neg flag when present.
        let sneg = neg != f.is_sign_negative();
        return if sneg {
            "-INF ".to_string()
        } else {
            "+INF ".to_string()
        };
    }
    // NaN glyph law (BUG-177; nvdisasm 13.3.73 arbitration on FSEL+FMUL
    // skeletons, sm_103a + sm_120a, work/bug177/arb/arb177.json): sign bit
    // picks "+"/"-" (composed with the explicit neg flag like the INF arm);
    // quiet bit (f32 mantissa bit 22) picks QNAN vs SNAN; the rest of the
    // payload is glyph-irrelevant (vendor: 0x7FC00000 and 0x7FF80000 both
    // render "+QNAN"). Decode-side render parity only: re-encode of any
    // *NAN token stays parked (bimodal bit lanes, see parser.rs comment).
    if f.is_nan() {
        let sneg = if neg != f.is_sign_negative() {
            "-"
        } else {
            "+"
        };
        let kind = if f.to_bits() & 0x0040_0000 != 0 {
            "QNAN"
        } else {
            "SNAN"
        };
        return format!("{sneg}{kind} ");
    }
    if f == 0.0 {
        // -0.0 is a distinct bit pattern (0x80000000); nvdisasm prints "-0.0 "
        // WITH a trailing space — same special-token law as INF/QNAN above
        // (BUG-245: arb245 probes on the corpus witness word, nvdisasm
        // 13.3.73: lo=-0.0 -> "-0.0 , 0", lo=-1/-2.5/-sub -> no space,
        // bf16 halves identical law). Encoder must hear the sign: HFMA2 imm
        // pair "0, -0").
        let neg0 = neg || (f.is_sign_negative());
        return if neg0 {
            "-0.0 ".to_string()
        } else {
            "0".to_string()
        };
    }
    // Integral values print bare (nvdisasm: "FFMA R0, R1, R2, 1" not "1.0e+00").
    if f == f.trunc() && f.abs() < 16_777_216.0 {
        return format!("{neg_s}{}", f as i64);
    }
    // Non-integral: nvdisasm prints C %.20g of the value ("4.1917929649353027344").
    let s = format_g20((if neg { -f } else { f }) as f64);
    if !s.is_empty() {
        return s;
    }
    let s = normalize_sci_exp(format!("{neg_s}{:.18e}", f));
    // Verify roundtrip: string→f64→f32 must give same bits
    let rt: f32 = s.parse::<f64>().map(|d| d as f32).unwrap_or(0.0);
    if rt.to_bits() == f.to_bits() {
        s
    } else {
        // Use hex literal for exact roundtrip
        format!("{neg_s}0x{:08x}F", f.to_bits())
    }
}

fn format_double(f: f64, neg: bool) -> String {
    let neg_s = if neg { "-" } else { "" };
    // nvdisasm always signs INF ("+INF"/"-INF") in FP64-immediate context.
    if f.is_infinite() {
        return format!(
            "{}INF ",
            if neg || f.is_sign_negative() {
                "-"
            } else {
                "+"
            }
        );
    }
    // FP64 NaN glyph law (BUG-255, arb255 nvdisasm 13.3.73 raw -b SM103a ==
    // SM121a on corpus DFMA/DSETP witnesses with a patched f64hi window):
    // sign = explicit neg field XOR the value's own sign bit (same compose
    // rule as the INF arm; the hitherto neg-only arm silently dropped the
    // sign of 0xFFF80000-class lanes); quiet bit 51 (f64hi bit 19) picks
    // QNAN vs SNAN. Render-parity only: encode-side NaN stays parked
    // (bimodal lanes, t177_5/178 posture). The token-level trailing space
    // stays on the glyph exactly like INF; the to_sass tail-trim (BUG-255)
    // shaves it only when this immediate is the LAST operand.
    if f.is_nan() {
        let sneg = if neg != f.is_sign_negative() {
            "-"
        } else {
            "+"
        };
        let kind = if f.to_bits() & 0x0008_0000_0000_0000 != 0 {
            "QNAN"
        } else {
            "SNAN"
        };
        return format!("{sneg}{kind} ");
    }
    // Zero prints as nvdisasm prints it (2026-11-06, nvdisasm 13.1 `-b SM120` on the DFMA / MUFU.RCP64H
    // f64hi window): `0` for +0.0, `-0.0` for a negative zero (sign bit 63 or an explicit neg field).
    // The historical arm returned "1" for every zero immediate ("integer 1 used as double constant"),
    // which printed `DFMA R4, R6, R8, 1` for a word whose immediate is 0 and re-encoded it as 1.0.
    // The negative zero carries the vendor's token-level pad like the INF / NaN glyphs (session G,
    // 2026-11-06, tools/probes/re_sm120_fsetp_dsetp.py: `DSETP.GT.AND P0, PT, R2, -0.0 , PT` mid-line;
    // the BUG-255 tail-trim above shaves it when the immediate is the last operand -- `DFMA R4, R6, R8, -0.0`).
    if f == 0.0 {
        return if neg != f.is_sign_negative() { "-0.0 ".to_string() } else { "0".to_string() };
    }
    if f == f.trunc() && f.abs() < 16_777_216.0 {
        return format!("{neg_s}{}", f as i64);
    }
    let s = format_g20(if neg { -f } else { f });
    if !s.is_empty() {
        // BUG-146: format_g20 already applies the nvdisasm sci law
        // (%.20e untrimmed for exp>=0); normalize_sci_exp would trim the
        // zero padding back off. Only the exponent padding is re-applied.
        return pad_sci_exp(s);
    }
    normalize_sci_exp(format!("{neg_s}{:.16e}", f))
}

/// nvdisasm float-immediate style: C `%.20g` on the f64 value
/// ("4.1917929649353027344", "0.0034000000450760126114", "1.1641532182693481445e-10").
fn format_g20(f: f64) -> String {
    if f == 0.0 || !f.is_finite() {
        return String::new();
    }
    let a = f.abs();
    if (1e-4..1e9).contains(&a) {
        // fixed notation with 20 significant digits: decimals = 20 - floor(log10(a)) - 1
        let f10 = a.log10().floor() as i32;
        let dec = (19 - f10).max(0) as usize;
        let s = format!("{:.*}", dec, f);
        // strip trailing zeros but keep the number parseable
        if s.contains('.') {
            let t = s.trim_end_matches('0').trim_end_matches('.');
            return t.to_string();
        }
        s
    } else {
        // nvdisasm scientific-notation law (BUG-146 census 2026-08-25, 32M
        // nvdisasm-13.3 lines): exponent >= 0 prints C %.20e UNTRIMMED
        // (21 significant digits, zero padding kept: 0x5e2aaaab ->
        // "3.07445743724422758400e+18"); exponent < 0 rounds to 20
        // significant digits with trailing zeros stripped ("...e-07").
        let e20 = format!("{:.20e}", f);
        let epos = e20.rfind('e').unwrap();
        let exp: i32 = e20[epos + 1..].parse().unwrap();
        if exp >= 0 {
            let mantissa = &e20[..epos];
            return format!("{}e+{:02}", mantissa, exp);
        }
        let s = format!("{:.19e}", f);
        normalize_sci_exp(s)
    }
}

/// Exponent padding only (no trailing-zero trim). Used where the sci law
/// requires the %.20e padding preserved ("...840000e+16").
fn pad_sci_exp(s: String) -> String {
    if let Some(e_pos) = s.rfind('e') {
        let mantissa = &s[..e_pos];
        let exp = &s[e_pos + 1..];
        let (esign, edigits) = if let Some(rest) = exp.strip_prefix('-') {
            ("-", rest)
        } else if let Some(rest) = exp.strip_prefix('+') {
            ("+", rest)
        } else {
            ("+", exp)
        };
        let edigits_padded = if edigits.len() < 2 {
            format!("{:0>2}", edigits)
        } else {
            edigits.to_string()
        };
        return format!("{}e{}{}", mantissa, esign, edigits_padded);
    }
    s
}

/// Normalize scientific notation: pad exponent to 2 digits and strip trailing zeros.
/// "1.370906829833984375000e-06" → "1.370906829833984375e-06"
fn normalize_sci_exp(s: String) -> String {
    if let Some(e_pos) = s.rfind('e') {
        let mantissa = &s[..e_pos];
        let exp = &s[e_pos + 1..];
        let (esign, edigits) = if let Some(rest) = exp.strip_prefix('-') {
            ("-", rest)
        } else if let Some(rest) = exp.strip_prefix('+') {
            ("+", rest)
        } else {
            ("+", exp)
        };
        let edigits_padded = if edigits.len() < 2 {
            format!("{:0>2}", edigits)
        } else {
            edigits.to_string()
        };
        // Strip trailing zeros from mantissa decimal part
        let mantissa_stripped = if mantissa.contains('.') {
            let trimmed = mantissa.trim_end_matches('0');
            // Keep at least one digit after the decimal point
            if trimmed.ends_with('.') {
                &mantissa[..trimmed.len() + 1]
            } else {
                trimmed
            }
        } else {
            mantissa
        };
        return format!("{}e{}{}", mantissa_stripped, esign, edigits_padded);
    }
    s
}

// ── misc helpers ──────────────────────────────────────────────────────────────

fn parse_shr_suffix(s: &str) -> u32 {
    // "sub_imm0_shr3" → 3, "sub_imm1" → 0, "imm_shr8" → 8
    if let Some(pos) = s.rfind("shr") {
        s[pos + 3..].parse().unwrap_or(0)
    } else {
        0
    }
}

/// sub_imm* field -> address-offset contribution. `_shr{n}u` marks the
/// unsigned scaled window (BUG-070: STG.256 desc offset is an unsigned
/// 16-bit field per nvdisasm-13.3 oracle) — no sign extension; every other
/// sub_imm variant keeps sign-extending from its top bit.
fn sub_imm_off(s: &str, value: u64, bits: u32) -> i64 {
    let unsigned = s.ends_with('u') && s.contains("_shr");
    let sh = parse_shr_suffix(s.strip_suffix('u').unwrap_or(s));
    let v = if unsigned {
        value as i64
    } else {
        sign_extend(value, bits)
    };
    v << sh
}

/// Public sign-extension for the encoder's scaled-window validation (BUG-070
/// fail-closed checks reuse the decoder's sign model verbatim).
pub fn sign_extend_pub(val: u64, bits: u32) -> i64 {
    sign_extend(val, bits)
}

fn sign_extend(val: u64, bits: u32) -> i64 {
    if bits == 0 || bits >= 64 {
        return val as i64;
    }
    let sign_bit = 1u64 << (bits - 1);
    if val & sign_bit != 0 {
        (val | !((1u64 << bits) - 1)) as i64
    } else {
        val as i64
    }
}

// ── impl Display for DecodedInst ──────────────────────────────────────────────

impl std::fmt::Display for DecodedInst {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ;", to_sass(self))
    }
}

/// nvdisasm's display alias of a four-operand `IMAD Rd, a, b, c` (SM120, measured 2026-11-04,
/// `tests/fixtures/sm120_imad_alias_nvdisasm.jsonl`): `MOV` / `IADD` / `SHL` or none. Operands are the
/// printed strings (`RZ`, `R6`, `-R10`, `0x10`, `-0x80000000`, `UR8`).
pub fn imad_alias_of_text(a: &str, b: &str, c: &str) -> Option<&'static str> {
    let is_rz = |s: &str| matches!(s.trim_start_matches('-'), "RZ");
    let imm = |s: &str| -> Option<i64> {
        let (neg, body) = match s.strip_prefix('-') { Some(r) => (true, r), None => (false, s) };
        let v = i64::from_str_radix(body.strip_prefix("0x")?, 16).ok()?;
        Some(if neg { -v } else { v })
    };
    // A uniform register in the b slot takes no alias either (2026-11-06, T-10, nvdisasm 13.1:
    // `IMAD R4, RZ, UR7, R10`, `IMAD R4, R6, UR7, RZ`, `IMAD R4, RZ, UR7, RZ` -- never `IMAD.MOV`).
    if b.trim_start_matches('-').starts_with("UR") {
        return None;
    }
    imad_alias(is_rz(a), is_rz(b), imm(b), is_rz(c), c.trim_start_matches('-').starts_with("UR"))
}

/// The alias law on operand facts (shared by the printer and the encoder).
pub fn imad_alias(a_rz: bool, b_rz: bool, b_imm: Option<i64>, c_rz: bool, c_ur: bool) -> Option<&'static str> {
    if c_ur {
        return None;
    }
    if a_rz || b_rz || b_imm == Some(0) || (b_imm == Some(1) && c_rz) {
        Some("MOV")
    } else if b_imm == Some(1) && !c_rz {
        Some("IADD")
    } else if matches!(b_imm, Some(v) if (2..=(1i64 << 30)).contains(&v) && v & (v - 1) == 0) && c_rz {
        Some("SHL")
    } else {
        None
    }
}


// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ins_key_basic() {
        let (op, ops) = parse_ins_key("IADD3_R_P_P_R_R_R");
        assert_eq!(op, "IADD3");
        assert_eq!(ops, &["R", "P", "P", "R", "R", "R"]);
    }

    #[test]
    fn test_parse_ins_key_addr() {
        let (op, ops) = parse_ins_key("LDG_R_dARI");
        assert_eq!(op, "LDG");
        assert_eq!(ops, &["R", "dARI"]);
    }

    #[test]
    fn test_parse_ins_key_aruri() {
        let (op, ops) = parse_ins_key("LDG_R_ARURI");
        assert_eq!(op, "LDG");
        assert_eq!(ops, &["R", "ARURI"]);
    }

    #[test]
    fn test_parse_ins_key_cai() {
        let (op, ops) = parse_ins_key("LDC_R_cAI");
        assert_eq!(op, "LDC");
        assert_eq!(ops, &["R", "cAI"]);
    }

    #[test]
    fn test_norm_ext_sysreg() {
        assert_eq!(norm_ext("SysReg"), "sysreg");
        assert_eq!(norm_ext("SysRegHi1"), "sysreg_hi1");
        assert_eq!(norm_ext("SubImm(1)"), "sub_imm1");
        assert_eq!(norm_ext("guard"), "guard");
    }

    #[test]
    fn test_sign_extend() {
        assert_eq!(sign_extend(0xffffff8, 24), -8);
        assert_eq!(sign_extend(0x100, 32), 256);
        assert_eq!(sign_extend(0x80000000, 32), i32::MIN as i64);
    }
}
