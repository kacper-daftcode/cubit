//! Per-modifier-group field-based encoder.
//!
//! Encoding pipeline:
//! 1. Look up (InsKey, mod_group) → {and_base, fields}
//! 2. enc = and_base
//! 3. For each field: enc |= extract(operand, extraction) << shift
//! 4. Apply branch encoding (BRA/BSSY/BRX/RET)
//! 5. Inject scheduling bits \[127:105\]

use crate::ir::{Instruction, Operand};
use crate::scheduling;
use crate::table::{Extraction, Field, IsaTable, QADD4_RA_SELECTORS, QADD4_RC_SELECTORS, QMUL4_SELECTORS};
use anyhow::{Context, Result};
use std::sync::{LazyLock, OnceLock};

#[inline]
fn debug_lookup_enabled() -> bool {
    if crate::scheduling_pass::is_env_free() {
        return false;
    }
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("CUBIT_DEBUG_LOOKUP").is_some())
}

#[inline]
fn debug_encode_enabled() -> bool {
    if crate::scheduling_pass::is_env_free() {
        return false;
    }
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("CUBIT_DEBUG_ENCODE").is_some())
}

#[inline]
fn debug_encdbg_enabled() -> bool {
    if crate::scheduling_pass::is_env_free() {
        return false;
    }
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("CUBIT_ENCDBG").is_some())
}

/// Zero-allocation equivalent of `GUARD_PREFIX_RE.replace(t, "")` (`^@!?\w+\s+`).
#[inline]
fn strip_guard_prefix(t: &str) -> &str {
    if let Some(rest) = t.strip_prefix('@') {
        let rest = rest.strip_prefix('!').unwrap_or(rest);
        let word_end = rest
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        if word_end > 0 {
            let after_word = &rest[word_end..];
            let trimmed = after_word.trim_start();
            if trimmed.len() < after_word.len() {
                return trimmed;
            }
        }
    }
    t
}

fn env_os_gated(key: &str) -> Option<std::ffi::OsString> {
    if crate::scheduling_pass::is_env_free() {
        None
    } else {
        std::env::var_os(key)
    }
}

fn errata_enabled() -> bool {
    env_os_gated("CUBIT_DISABLE_ERRATA").is_none()
}

// These raw-text scrapers are called repeatedly for each instruction and
// operand suffix. Compile the fixed patterns once; every match and every
// semantic/fit/errata check still runs for every instruction.
static GUARD_PREFIX_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^@!?\w+\s+").unwrap()
});
static BYTE_SELECTOR_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"\.B(\d)").unwrap()
});
static QMUL4_SELECTOR_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"\.(B3210|N3210|N7654|N6420|B[0-3])(?:$|[^A-Za-z0-9_])").unwrap()
});
static QADD4_SELECTOR_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"\.(B3210|N3210|N7654|N6420|B[0-3])(?:$|[^A-Za-z0-9_])").unwrap()
});

// ---------------------------------------------------------------------------
// System register IDs
// ---------------------------------------------------------------------------
/// Name -> raw encoded value. Grounded in an nvdisasm-13.3 sm_120 name sweep
/// (BUG-r043, F2-iter7): all 256 codes probed through the encoder's SR_0x<hex>
/// escape hatch and read back with nvdisasm; every name below matches the
/// nvdisasm render word-for-word. SR_NTID (0x28) additionally silicon-verified
/// (sm120 i120: returns blockDim). sm_120 has NO codes for SR_NTID.Y/.Z,
/// SR_NCTAID.*, SR_WARPID, SR_SMID or SR_GRIDID — literature values (0x29/0x2a,
/// 0x2c..0x2e, 0x40/0x42/0x44) name OTHER registers in the nvdisasm sm_120
/// table, so mapping them there would re-create the BUG it fixes. Unknown
/// names are fail-closed (None) instead of silently encoding as SR_LANEID(0).
fn sysreg_id(name: &str) -> Option<u64> {
    let id = match name {
        "SR_LANEID" => 0x00,
        "SR_ORDERING_TICKET" => 0x0f,
        "SR_TID" => 0x20,
        "SR_TID.X" | "SR_TID_X" => 0x21,
        "SR_TID.Y" | "SR_TID_Y" => 0x22,
        "SR_TID.Z" | "SR_TID_Z" => 0x23,
        "SR_CTAID.X" | "SR_CTAID_X" => 0x25,
        "SR_CTAID.Y" | "SR_CTAID_Y" => 0x26,
        "SR_CTAID.Z" | "SR_CTAID_Z" => 0x27,
        "SR_NTID" | "SR_NTID.X" | "SR_NTID_X" => 0x28,
        "SR_SWINHI" => 0x2f,
        "SR_SWINLO" => 0x30,
        "SR_SWINSZ" => 0x31,
        "SR_SMEMSZ" => 0x32,
        "SR_SMEMBANKS" => 0x33,
        "SR_LWINLO" => 0x34,
        "SR_LWINSZ" => 0x35,
        "SR_LMEMLOSZ" => 0x36,
        "SR_LMEMHIOFF" => 0x37,
        "SR_EQMASK" => 0x38,
        "SR_LTMASK" => 0x39,
        "SR_LEMASK" => 0x3a,
        "SR_GTMASK" => 0x3b,
        "SR_GEMASK" => 0x3c,
        "SR_GLOBALERRORSTATUS" => 0x40,
        "SR_CGAERRORSTATUS" => 0x41,
        "SR_WARPERRORSTATUS" => 0x42,
        "SR_VIRTUALSMID" => 0x43,
        "SR_VIRTUALENGINEID" => 0x44,
        "SR_CLOCKLO" => 0x50,
        "SR_CLOCKHI" => 0x51,
        "SR_GLOBALTIMERLO" => 0x52,
        "SR_GLOBALTIMERHI" => 0x53,
        "SR_VARIABLE_RATE" => 0x84,
        "SR_CgaCtaId" => 0x88,
        "SR_GpcLocalCgaId" => 0x89,
        "SR_CgaSize" => 0x8a,
        "SR_CTARegPoolSz" => 0x8b,
        "SR_TMemSz" => 0x8d,
        "SRZ" => 0xff,
        // Names the printer already rendered (nvdisasm-13.3 sweep) but the
        // encoder could not read back.
        "SR_CirQueueIncrMinusOne" => 0x29,
        "SR_NLATC" => 0x2a,
        "SR_SM_SPA_VERSION" => 0x2c,
        "SR_MULTIPASSSHADERINFO" => 0x2d,
        "SR_LWINHI" => 0x2e,
        // nvdisasm-13.1 names (tools/probes/re_sm120_cs2ur.py sweep; same on S2R/CS2R/S2UR).
        "SR_CLOCK" => 0x01,
        "SR_VIRTCFG" => 0x02,
        "SR_VIRTID" => 0x03,
        "SR_PRIM_TYPE" => 0x10,
        "SR_INVOCATION_ID" => 0x11,
        "SR_Y_DIRECTION" => 0x12,
        "SR_THREAD_KILL" => 0x13,
        "SM_SHADER_TYPE" => 0x14,
        "SR_DIRECTCBEWRITEADDRESSLOW" => 0x15,
        "SR_DIRECTCBEWRITEADDRESSHIGH" => 0x16,
        "SR_DIRECTCBEWRITEENABLED" => 0x17,
        "SR_SW_SCRATCH" => 0x18,
        "SR_MACHINE_ID_1" => 0x19,
        "SR_MACHINE_ID_2" => 0x1a,
        "SR_MACHINE_ID_3" => 0x1b,
        "SR_AFFINITY" => 0x1c,
        "SR_INVOCATION_INFO" => 0x1d,
        "SR_WSCALEFACTOR_XY" => 0x1e,
        "SR_WSCALEFACTOR_Z" => 0x1f,
        "SR_REGALLOC" => 0x3d,
        "SR_BARRIERALLOC" => 0x3e,
        "SR_ESR_PC" => 0x54,
        "SR_ESR_PC_HI" => 0x55,
        "SR_HWTASKID" => 0x60,
        "SR_CIRCULARQUEUEENTRYINDEX" => 0x61,
        "SR_CIRCULARQUEUEENTRYADDRESSLOW" => 0x62,
        "SR_CIRCULARQUEUEENTRYADDRESSHIGH" => 0x63,
        "SR_PM0" => 0x64,
        "SR_PM_HI0" => 0x65,
        "SR_PM1" => 0x66,
        "SR_PM_HI1" => 0x67,
        "SR_PM2" => 0x68,
        "SR_PM_HI2" => 0x69,
        "SR_PM3" => 0x6a,
        "SR_PM_HI3" => 0x6b,
        "SR_PM4" => 0x6c,
        "SR_PM_HI4" => 0x6d,
        "SR_PM5" => 0x6e,
        "SR_PM_HI5" => 0x6f,
        "SR_PM6" => 0x70,
        "SR_PM_HI6" => 0x71,
        "SR_PM7" => 0x72,
        "SR_PM_HI7" => 0x73,
        "SR_SNAP_PM0" => 0x74,
        "SR_SNAP_PM_HI0" => 0x75,
        "SR_SNAP_PM1" => 0x76,
        "SR_SNAP_PM_HI1" => 0x77,
        "SR_SNAP_PM2" => 0x78,
        "SR_SNAP_PM_HI2" => 0x79,
        "SR_SNAP_PM3" => 0x7a,
        "SR_SNAP_PM_HI3" => 0x7b,
        "SR_SNAP_PM4" => 0x7c,
        "SR_SNAP_PM_HI4" => 0x7d,
        "SR_SNAP_PM5" => 0x7e,
        "SR_SNAP_PM_HI5" => 0x7f,
        "SR_SNAP_PM6" => 0x80,
        "SR_SNAP_PM_HI6" => 0x81,
        "SR_SNAP_PM7" => 0x82,
        "SR_SNAP_PM_HI7" => 0x83,
        "__HIR0X000" => 0x85,
        "SR_CONTEXT_SAVE_ADDR_LO" => 0x8e,
        "SR_CONTEXT_SAVE_ADDR_HI" => 0x8f,
        // Numeric spellings: nvdisasm renders unnamed codes as SR<decimal>;
        // SR_0x<hex> stays as the escape hatch for any raw code.
        _ => {
            if let Some(h) = name.strip_prefix("SR_0x") {
                u64::from_str_radix(h, 16).ok()?
            } else {
                let d = name.strip_prefix("SR")?;
                if d.is_empty() || !d.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let id: u64 = d.parse().ok()?;
                if id > 0xff { return None; }
                id
            }
        }
    };
    Some(id)
}

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

/// Build the "full key" variant: opcode_full (with dots) + operand type suffixes.
/// E.g. "HMMA.16816.F32 R16, R8, R12, RZ" → "HMMA.16816.F32_R_R_R_R"
fn full_key(insn: &Instruction) -> String {
    // Strip ?N opaque modifier parts from the opcode (e.g. "ISETP.EQ.AND.?6.?0" → "ISETP.EQ.AND")
    let mut key = String::with_capacity(insn.opcode_full.len() + insn.operands.len() * 4);
    if !insn.opcode_full.contains('?')
        && !insn.opcode_full.contains("..")
        && !insn.opcode_full.starts_with('.')
        && !insn.opcode_full.ends_with('.')
    {
        key.push_str(&insn.opcode_full);
    } else {
        let mut first = true;
        for p in insn
            .opcode_full
            .split('.')
            .filter(|p| !p.is_empty() && !p.starts_with('?'))
        {
            if !first {
                key.push('.');
            }
            key.push_str(p);
            first = false;
        }
    }
    for op in &insn.operands {
        key.push('_');
        key.push_str(crate::parser::operand_type_label_pub(op));
    }
    key
}

/// Operand kinds acceptable for a value-carrying extraction. Mirrors exactly what
/// the `op_*` helpers below handle; any other combination would silently fall into
/// the helper's `_ => 0` default and encode garbage (hardware-confirmed: an imm-form
/// ISETP picking a register-form table entry encodes the immediate as R0).
fn extraction_accepts(ext: &Extraction, op: &Operand) -> bool {
    use Extraction::*;
    match ext {
        // Flags / guard / opaque mods are non-discriminating: they read optional
        // attributes (neg/abs/reuse/...) and legitimately default to 0.
        Guard | GuardLo3 | GuardNeg | Neg | NegShl1 | Reuse | Inv | Abs | NegAbs | ByteSel
        | F2fpScaleSel | F2fpRaByteSel | Qmul4Sel | Qadd4RaSel | Qadd4RcSel
        | HalfSel | H0NH1 | OpaqueModifier | OpModFlag(_) | MnemMod(..) | UrExpl | UrExplInv
        | YieldInv | AddrScale | None => true,

        // Float immediates / value-cast float: read the value itself.
        NegF32 | F32Cast => matches!(op, Operand::FloatImm(_) | Operand::Imm32(_)),

        Reg | RegShr(_) => matches!(
            op,
            Operand::Reg { .. } | Operand::Addr { .. } | Operand::Desc { .. }
        ),
        RegFf => matches!(op, Operand::Reg { .. } | Operand::UReg { .. }),
        UReg | URegShr(_) => matches!(
            op,
            Operand::UReg { .. } | Operand::Addr { .. } | Operand::Desc { .. }
        ),
        URegFf => matches!(op, Operand::UReg { .. }),
        Pred => matches!(op, Operand::Pred { .. } | Operand::UPred { .. }),
        PredInv4 => matches!(op, Operand::Pred { .. } | Operand::UPred { .. }),
        UPred => matches!(op, Operand::UPred { .. } | Operand::Pred { .. }),
        UPredGate => matches!(op, Operand::UPred { .. } | Operand::Pred { .. }),
        Barrier => matches!(op, Operand::Barrier(_)),

        // RZ/URZ are accepted by imm extractions: the helper returns 0, which is
        // exactly the register's architectural value (several harvested entries
        // are imm-form encodings that production kernels feed RZ through).
        Imm | ImmShr(_) => matches!(
            op,
            Operand::Imm32(_)
                | Operand::Imm64(_)
                | Operand::BranchTarget(_)
                | Operand::FloatImm(_)
                | Operand::Desc { .. }
                | Operand::Addr { .. }
                | Operand::Label(_)
                | Operand::Reg { num: 255, .. }
                | Operand::UReg { is_zero: true, .. }
        ),
        ImmDec | ImmDecU32 => matches!(
            op,
            Operand::Imm32(_)
                | Operand::Label(_)
                | Operand::Reg { num: 255, .. }
                | Operand::UReg { is_zero: true, .. }
        ),

        F32 | F64hi => matches!(op, Operand::FloatImm(_) | Operand::Imm32(_)),
        LblPat(_) => matches!(op, Operand::Label(_) | Operand::Desc { .. }),
        F16 | F16d | BF16 => matches!(op, Operand::FloatImm(_)),

        SysReg | SysRegLo7 | SysRegLo4 | SysRegHi4 | SysRegHi1 => matches!(op, Operand::SysReg(_)),

        SubR(_) | SubRShr(..) | SubUR(_) | SubURShr(..) | SubURm1(_) | SubImm(_) | SubImmS24(_)
        | SubImmShr(..) | SubImmShrU(..) => matches!(
            op,
            Operand::Addr { .. } | Operand::Desc { .. } | Operand::ConstMem { .. }
        ),
        Cm16Off | Cm17Off => matches!(op, Operand::ConstMem { .. }),
    }
}

/// BUG-071: detect harvest-artifact rows that would emit baked junk for a
/// default-payload operand. `key` is the table key that matched (the sibling
/// set); `entry` the concrete mod-group entry. Returns Some(reason) when an
/// operand is default (immediate 0 or URZ) on a token the entry has NO field
/// for, while a same-key sibling owns an imm/ureg-class field for that token
/// and this entry's and_base carries non-zero bits inside the sibling window
/// (that window is genuinely the operand's payload slot).
/// BUG-179: true when `entry` pins the uniform-register sink window of the
/// address token `tok` structurally: the 8-bit window [64:72) lies fully
/// outside variable_mask and every field mask, and and_base carries 0xff
/// there. Sink law (BUG-160, nvdisasm arb179 B): 0xff = URZ, 63 = UR63 — so
/// on such a row a textual `+URZ` carries zero information and encoding
/// without a UR field reproduces the vendor word bit-for-bit (census:
/// 478/478 ATOMS.POPC.INC anchors, 0 vendor counterexamples).
fn urz_sink_baked(entry: &crate::table::ModGroupEntry, tok: i32) -> bool {
    const WIN: u128 = 0xFFu128 << 64;
    let mut fm_all: u128 = 0;
    for f in &entry.fields {
        let m = if f.bits >= 128 {
            u128::MAX
        } else {
            ((1u128 << f.bits) - 1) << f.shift
        };
        fm_all |= m;
    }
    if fm_all & WIN != 0 {
        return false; // window is field-carried (a real UR field exists)
    }
    let pinned = !entry.variable_mask & !(0xFFFFFFFFu128 << 96);
    if pinned & WIN != WIN {
        return false; // window not fully pinned by this row
    }
    if entry.and_base & !(0xFFFFFFFFu128 << 96) & WIN != WIN {
        return false; // window pinned to something other than the sink
    }
    entry.fields.iter().any(|f| f.token_idx == tok)
}

fn zero_payload_junk(
    insn: &Instruction,
    key: &str,
    entry: &crate::table::ModGroupEntry,
    table: &IsaTable,
) -> Option<String> {
    // Branch targets (and other fixup-owned payloads) are encoded by
    // apply_branch_encoding; and_base bits there are placeholders by design.
    if BRANCH_OPS.iter().any(|&o| insn.opcode == o) {
        return None;
    }
    // Fast path: check FIRST whether any operand carries an uncovered default
    // payload (`Imm32(0) | Imm64(0) | UReg { is_zero: true, .. }`) before
    // allocating a HashMap or scanning sibling mod_groups.
    let has_uncovered_default = insn.operands.iter().enumerate().any(|(oi, op)| {
        matches!(
            op,
            Operand::Imm32(0) | Operand::Imm64(0) | Operand::UReg { is_zero: true, .. }
        ) && !entry.fields.iter().any(|f| f.token_idx == (oi + 1) as i32)
    });
    if !has_uncovered_default {
        return None;
    }
    let ike = table.get_key(key)?;
    // Sibling-proven imm/ureg payload windows per token.
    let mut win: std::collections::HashMap<i32, u128> = std::collections::HashMap::new();
    for sib in ike.mod_groups.values() {
        for f in &sib.fields {
            if f.token_idx <= 0 {
                continue;
            }
            if ext_encodes_imm(&f.extraction) || ext_encodes_ureg(&f.extraction) {
                let m: u128 = if f.bits >= 128 {
                    u128::MAX
                } else {
                    ((1u128 << f.bits) - 1) << f.shift
                };
                *win.entry(f.token_idx).or_default() |= m;
            }
        }
    }
    if win.is_empty() {
        return None;
    }
    for (oi, op) in insn.operands.iter().enumerate() {
        let tok = (oi + 1) as i32;
        let Some(w) = win.get(&tok) else { continue };
        // Only default payloads are at risk (non-zero immediates are rejected by
        // completeness when no field exists for their token).
        let is_default = matches!(
            op,
            Operand::Imm32(0) | Operand::Imm64(0) | Operand::UReg { is_zero: true, .. }
        );
        if !is_default {
            continue;
        }
        if entry.fields.iter().any(|f| f.token_idx == tok) {
            continue; // entry covers the token
        }
        let junk = entry.and_base & !(0xFFFFFFFF_u128 << 96) & w;
        if junk != 0 {
            return Some(format!(
                "BUG-071-class: operand {tok} (default payload) has no field in \
                 this entry, and and_base carries junk bits 0x{junk:x} in the \
                 sibling-proven payload window; row would emit baked constants \
                 (harvest artefact — needs a table repair, not assembly)"
            ));
        }
    }
    None
}

/// True when `ext` can encode a register NUMBER for the operand (not just RZ-ness).
fn ext_encodes_reg(ext: &Extraction) -> bool {
    matches!(
        ext,
        Extraction::Reg | Extraction::RegShr(_) | Extraction::SubR(_) | Extraction::SubRShr(..)
    )
}

fn ext_encodes_ureg(ext: &Extraction) -> bool {
    matches!(
        ext,
        Extraction::UReg
            | Extraction::URegShr(_)
            | Extraction::URegFf
            | Extraction::SubUR(_)
            | Extraction::SubURShr(..)
            | Extraction::SubURm1(_)
    )
}

fn ext_encodes_imm(ext: &Extraction) -> bool {
    matches!(
        ext,
        Extraction::Imm | Extraction::ImmShr(_) | Extraction::ImmDec
        | Extraction::ImmDecU32 | Extraction::F32 | Extraction::F64hi
        | Extraction::SubImm(_) | Extraction::SubImmS24(_) | Extraction::SubImmShr(..)
        | Extraction::SubImmShrU(..)
        | Extraction::Cm16Off | Extraction::Cm17Off
        | Extraction::F16 | Extraction::F16d | Extraction::BF16
        // KAND-058: value-cast f32 payload carrier for float/int-immediates.
        | Extraction::F32Cast
    )
}

/// Validate that a table entry's field extractions are compatible with the
/// instruction's actual operands. Two checks:
///
/// 1. TYPE: every field whose token references an existing operand must use an
///    extraction that can read that operand kind (see `extraction_accepts`).
/// 2. COMPLETENESS: every operand carrying a non-default payload (a non-RZ
///    register, non-PT predicate, non-zero immediate, ...) must have at least one
///    field able to encode that payload. Catches fully-baked bad harvests (e.g. a
///    count=2 FSETP entry with register numbers baked into and_base) that would
///    otherwise silently encode the harvest-time operands instead of the real ones.
///
/// Fields referencing tokens beyond the operand list are ignored — that is the
/// documented `{fk}_?` wildcard-suffix behavior (extra trailing operand defaults).
fn entry_matches_operands(
    insn: &Instruction,
    entry: &crate::table::ModGroupEntry,
) -> std::result::Result<(), String> {
    // Branch-family targets (and the RET register / BRA.U upred) are encoded by
    // apply_branch_encoding, not by table fields. Until BUG-023 this skipped
    // ALL checks for branch ops, which let wrong-shape harvest artifacts (a
    // stale `BRA.DIV_P_UR_II` key carrying UR_II-shaped fields) shadow the
    // correct entry in the fk-first lookup chain and silently drop predicate /
    // uniform-register operands (encode "BRA.DIV P0, URZ, 0x.." wrote the
    // artifact's and_base: pred=7, ureg=0). Branch ops therefore skip only what
    // the fixup owns (imm/label targets, RET's register, BRA.U's upred); the
    // register-class completeness below still applies. The per-field type
    // check stays skipped for branches: legacy fixup-shadowed entries carry
    // intentionally loose field/token pairings (BRXU_L, BRXU_II) that only the
    // fixup makes coherent.
    let is_branch = BRANCH_OPS.iter().any(|&o| insn.opcode == o);
    // Raw-address LDG/STG bypass the field system entirely (full lo64 rebuild).
    if (insn.opcode == "LDG" || insn.opcode == "STG")
        && insn
            .operands
            .iter()
            .any(|op| matches!(op, Operand::Addr { .. }))
        && !insn
            .operands
            .iter()
            .any(|op| matches!(op, Operand::Desc { .. }))
    {
        // BUG-099/095: uniform-indexed GLOBAL addresses ([Rn.U32+URm..] vs
        // [Rn.64+URm..]) differ in a REAL encoding mode (bits [92:90]); rows
        // for both textual forms sit under the same key+mg, so the bracket
        // suffix is the only discriminator. A row pinning `addr_width` must
        // match the textual suffix — pre-fix the ".64" text silently encoded
        // the ".U32" mode word. Runs BEFORE the raw-address Ok bypass: LOUD
        // rejection here steers the lookup chain to the sibling row.
        if let Some(Operand::Addr {
            ur_reg: Some(_),
            base_reg_suffix: Some(sfx),
            ..
        }) = insn
            .operands
            .iter()
            .find(|op| matches!(op, Operand::Addr { .. }))
        {
            if let Some(w) = entry.addr_width.as_deref() {
                if matches!(sfx.as_str(), "U32" | "64") && sfx.as_str() != w {
                    return Err(format!(
                        "addr width .{sfx} (row pins .{w}; pick the sibling row)"
                    ));
                }
            }
        }
        return Ok(());
    }

    // 1. Type check (non-branch ops only, see above)
    if !is_branch {
        for field in &entry.fields {
            if let Some(op) = get_op(insn, field.token_idx) {
                if !extraction_accepts(&field.extraction, op) {
                    return Err(format!(
                        "field (shift={} ext={:?}) expects a different operand kind than \
                     operand {} ({})",
                        field.shift,
                        field.extraction,
                        field.token_idx,
                        crate::parser::operand_type_label_pub(op)
                    ));
                }
            }
        }
    }

    // 2. Completeness check
    let is_mem_load = matches!(
        insn.opcode.as_str(),
        "LDG"
            | "LDL"
            | "LDS"
            | "LDC"
            | "LDCU"
            | "ATOM"
            | "ATOMS"
            | "ATOMG"
            | "RED"
            | "REDG"
            | "LDSM"
            | "LDGSTS"
            | "LD"
            | "LDGX"
    );
    for (oi, op) in insn.operands.iter().enumerate() {
        let tok = (oi + 1) as i32;
        let fields_for_tok = || entry.fields.iter().filter(move |f| f.token_idx == tok);
        let missing = |what: &str| {
            Err(format!(
                "operand {tok} ({what}) has no field able to encode it"
            ))
        };
        match op {
            // BUG-023: operands owned by apply_branch_encoding are exempt from
            // field-carry requirements (their bits come from the fixup).
            Operand::Imm32(_) | Operand::Imm64(_) | Operand::Label(_) if is_branch => continue,
            Operand::Reg { .. } if is_branch && insn.opcode.starts_with("RET") => continue,
            Operand::UPred { .. }
                if is_branch && (insn.opcode == "BRA" || insn.opcode == "BRA.U") =>
            {
                continue
            }
            Operand::Reg { num, .. } if *num != 255 => {
                // Memory-load destination (operand 1) is placed at bits[23:16] by the
                // encoder fixup even when the entry lacks the field.
                if is_mem_load && oi == 0 {
                    continue;
                }
                if !fields_for_tok().any(|f| ext_encodes_reg(&f.extraction)) {
                    return missing(&format!("R{num}"));
                }
            }
            Operand::UReg {
                num,
                is_zero: false,
                ..
            } => {
                if !fields_for_tok().any(|f| ext_encodes_ureg(&f.extraction)) {
                    return missing(&format!("UR{num}"));
                }
            }
            Operand::Pred { num, .. } | Operand::UPred { num, .. } if *num != 7 => {
                if !fields_for_tok().any(|f| {
                    matches!(
                        f.extraction,
                        Extraction::Pred
                            | Extraction::UPred
                            | Extraction::UPredGate
                            | Extraction::PredInv4
                    )
                }) {
                    return missing(&format!("P{num}"));
                }
            }
            Operand::Imm32(v) if *v != 0 => {
                if !fields_for_tok().any(|f| ext_encodes_imm(&f.extraction)) {
                    return missing(&format!("imm 0x{v:x}"));
                }
            }
            Operand::Imm64(v) if *v != 0 => {
                if !fields_for_tok().any(|f| ext_encodes_imm(&f.extraction)) {
                    return missing(&format!("imm 0x{v:x}"));
                }
            }
            Operand::FloatImm(bits) if *bits != 0 => {
                if !fields_for_tok().any(|f| {
                    ext_encodes_imm(&f.extraction)
                        || matches!(f.extraction, Extraction::F16 | Extraction::F16d)
                }) {
                    return missing("float imm");
                }
            }
            Operand::SysReg(name) => {
                // BUG-r043 fail-closed: an unknown SR name must NOT degrade to
                // SR_LANEID (0). Numeric escape hatch remains SR_0x<hex>.
                let id = sysreg_id(name).ok_or_else(|| format!(
                    "unknown sysreg {name:?} for this arch (encode the raw code                      as SR_0x<hex> if intentional)"))?;
                if id != 0
                    && !fields_for_tok().any(|f| {
                        matches!(
                            f.extraction,
                            Extraction::SysReg
                                | Extraction::SysRegLo7
                                | Extraction::SysRegLo4
                                | Extraction::SysRegHi4
                                | Extraction::SysRegHi1
                        )
                    })
                {
                    return missing(name);
                }
            }
            Operand::Barrier(b) if *b != 0 => {
                if !fields_for_tok().any(|f| matches!(f.extraction, Extraction::Barrier)) {
                    return missing(&format!("B{b}"));
                }
            }
            Operand::Addr {
                ur_reg,
                offset,
                base_reg_suffix,
                ..
            } => {
                // base_reg is placed at bits[31:24] by the encoder fixup when the
                // entry lacks the field, so it is always encodable.
                // BUG-099/095: same width-pin rule as the raw-address fast path
                // above, for LDG/STG forms WITH desc or non-global Addr users.
                if let (Some(sfx), Some(w)) =
                    (base_reg_suffix.as_deref(), entry.addr_width.as_deref())
                {
                    if ur_reg.is_some() && matches!(sfx, "U32" | "64") && sfx != w {
                        return missing(&format!(
                            "addr width .{sfx} (row pins .{w}; pick the sibling row)"
                        ));
                    }
                }
                if ur_reg.is_some_and(|u| u != 63)
                    && !fields_for_tok().any(|f| ext_encodes_ureg(&f.extraction))
                {
                    // BUG-179: a URZ payload is honestly encodable on a row
                    // that BAKES the uniform sink window of this address —
                    // the emitted word carries URZ by construction (vendor
                    // prints it back on SYNCS/ATOMS; elided on LDGSTS/STAS).
                    // A real UR (or a row without the structural sink) stays
                    // fail-closed.
                    if !(ur_reg == &Some(255) && urz_sink_baked(entry, tok)) {
                        return missing("addr UR");
                    }
                }
                if *offset != 0 && !fields_for_tok().any(|f| ext_encodes_imm(&f.extraction)) {
                    return missing(&format!("addr offset 0x{offset:x}"));
                }
                // BUG-017: a scaled-index suffix (.X4/.X8/.X16) is real silicon
                // state (addr_scale field [79:78]); an entry without the field
                // would DROP it silently — refuse instead of miss-encoding.
                if let Some(sfx) = base_reg_suffix.as_deref() {
                    if matches!(sfx, "X4" | "X8" | "X16")
                        && !fields_for_tok().any(|f| matches!(f.extraction, Extraction::AddrScale))
                    {
                        return missing(&format!("addr scale suffix .{sfx}"));
                    }
                }
            }
            Operand::Desc {
                base_reg, offset, ..
            } => {
                // ur_idx defaults via op_ureg/op_sub_ureg; base_reg via the Addr-style
                // fixup does NOT apply to Desc, so require fields for the varying parts.
                if base_reg.is_some_and(|r| r != 255)
                    && !fields_for_tok().any(|f| ext_encodes_reg(&f.extraction))
                {
                    return missing("desc base reg");
                }
                if *offset != 0 && !fields_for_tok().any(|f| ext_encodes_imm(&f.extraction)) {
                    return missing(&format!("desc offset 0x{offset:x}"));
                }
            }
            Operand::ConstMem {
                bank,
                offset,
                base_reg,
                ur_reg,
                ..
            } => {
                let has_cm =
                    |f: &&Field| matches!(f.extraction, Extraction::Cm16Off | Extraction::Cm17Off);
                if *bank != 0
                    && !fields_for_tok()
                        .any(|f| has_cm(&f) || matches!(f.extraction, Extraction::SubImm(0)))
                {
                    return missing(&format!("c[0x{bank:x}] bank"));
                }
                if *offset != 0 && !fields_for_tok().any(|f| ext_encodes_imm(&f.extraction)) {
                    return missing(&format!("c[][0x{offset:x}] offset"));
                }
                if base_reg.is_some_and(|r| r != 255)
                    && !fields_for_tok().any(|f| ext_encodes_reg(&f.extraction))
                {
                    return missing("constmem base reg");
                }
                if ur_reg.is_some_and(|u| u != 63)
                    && !fields_for_tok().any(|f| ext_encodes_ureg(&f.extraction))
                {
                    return missing("constmem UR");
                }
            }
            _ => {}
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Errata guards — silicon findings (BUG-001..011).
// Each rule converts a previously SILENT mis-encode into a hard
// assembler error (fail-closed) or, where the encoding exists, a table fix.
// ---------------------------------------------------------------------------

/// BUG-004 (+guards): predicate literals >= 7 are not real predicates. Index 7
/// is the always-true PT/UPT; text `P7` used to alias to it SILENTLY
/// (3-bit field), making every @P7 / ->P7 fire on all lanes. `P8+` is worse:
/// the parser produced a truncated/garbage index. Scan raw_text (the IR alone
/// cannot tell `PT` from literal `P7`) and refuse with a clear message.
fn check_pred_literal_errata(insn: &Instruction) -> Result<()> {
    // Exact zero-allocation byte scan equivalent to `r"!?(?:UP|P)[0-9]+"` with
    // left boundary (start / whitespace / ',' / '@' / '!') and right boundary
    // (end / non-[A-Za-z0-9_]). Labels like `P8_loop` and opcodes like `R2P`
    // are rejected by the boundary tests below.
    let bytes = insn.raw_text.as_bytes();
    let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'P' {
            let digits_start = i + 1;
            let mut end = digits_start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > digits_start {
                let right_ok = end == bytes.len() || !is_ident(bytes[end]);
                if right_ok {
                    let tok_start = if i >= 1 && bytes[i - 1] == b'U' {
                        i - 1
                    } else {
                        i
                    };
                    let m_start = if tok_start >= 1 && bytes[tok_start - 1] == b'!' {
                        tok_start - 1
                    } else {
                        tok_start
                    };
                    let left_ok = m_start == 0
                        || matches!(bytes[m_start - 1], b' ' | b'\t' | b',' | b'@' | b'!');
                    if left_ok {
                        let mut n: u32 = 0;
                        let mut overflow = false;
                        for &d in &bytes[digits_start..end] {
                            match n
                                .checked_mul(10)
                                .and_then(|x| x.checked_add((d - b'0') as u32))
                            {
                                Some(v) => n = v,
                                None => {
                                    overflow = true;
                                    break;
                                }
                            }
                        }
                        if !overflow && n >= 7 {
                            let tok = &insn.raw_text[tok_start..end];
                            anyhow::bail!(
                                "invalid predicate literal `{tok}` in {:?}: predicate space is P0..P6                  plus PT (always-true). Predicate index 7 *is* PT — writing `{tok}` used                  to alias to PT silently, firing on ALL lanes (BUG-004). Use PT (or a real                  predicate P0..P6).",
                                insn.raw_text.trim()
                            );
                        }
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    // IR-level belt: operand/guard predicate indices >= 8 can also arrive via
    // programmatic IR construction (no raw_text token to catch them).
    for op in &insn.operands {
        let n = match op {
            Operand::Pred { num, .. } | Operand::UPred { num, .. } => Some(*num),
            _ => None,
        };
        if let Some(n) = n {
            if n > 7 {
                anyhow::bail!(
                    "predicate index {n} out of range (P0..P6 + PT=7) in {:?}",
                    insn.raw_text.trim()
                );
            }
        }
    }
    Ok(())
}

/// Guard the historical HI-to-WIDE fallback, not the genuine HI opcode.
/// SM120 ptxas emits opcode 0x227 for mad.hi.u32. A fresh silicon probe
/// (1004 random/boundary triples) verifies high32(a*b)+c. The old blanket
/// rejection conflated that instruction with the bad fallback opcode 0x225.
fn check_imad_hi_erratum(
    insn: &Instruction, table: &IsaTable, entry: &crate::table::ModGroupEntry,
) -> Result<()> {
    if insn.opcode != "IMAD" || !insn.modifiers.iter().any(|m| m == ".HI")
        || table.target_sm() != 120 {
        return Ok(());
    }
    if entry.and_base & 0xff != 0x27 {
        anyhow::bail!(
            "BUG-002: IMAD.HI requires its dedicated HI opcode (low byte 0x27) on SM120; \
             selected row carries opcode {:#x}. Refusing HI-to-WIDE fallback \
             (0x225 writes the low product and clobbers Rd+1).",
            entry.and_base & 0xfff
        );
    }
    Ok(())
}

/// The LEA family (rows rebuilt from measurement 2026-11-06, `tools/probes/re_sm120_lea.py`):
/// the sign bits 72 (Ra) and 63 (Rb / URb) are the arithmetic negation `-R` on the forms
/// without `.X` and the bitwise inverse `~R` on the `.X` forms — nvdisasm names them that way
/// on SM120 / SM103 / SM100, and the rows carry the glyph's own field (`neg` or `inv`). The
/// generic encoder maps `-` to `neg` fields and `~` to `inv` fields only; a glyph the selected
/// row has no field for used to be DROPPED silently (`LEA.HI.X R4, ~R8, UR10, R6, 0x1, PT`
/// minted the word without bit 72 through the B300-4 row). Refuse instead, naming the law.
fn check_lea_sign_glyphs(insn: &Instruction, entry: &crate::table::ModGroupEntry) -> Result<()> {
    if insn.opcode != "LEA" {
        return Ok(());
    }
    let is_x = insn.modifiers.iter().any(|m| m == ".X");
    for (index, operand) in insn.operands.iter().enumerate() {
        let (neg, abs, inv) = match operand {
            Operand::Reg { neg, abs, inv, .. } | Operand::UReg { neg, abs, inv, .. } => (*neg, *abs, *inv),
            _ => continue,
        };
        for (authored, name, want) in [
            (neg, "negation `-`", Extraction::Neg),
            (abs, "absolute value `|…|`", Extraction::Abs),
            (inv, "bitwise inverse `~`", Extraction::Inv),
        ] {
            if !authored {
                continue;
            }
            let named = entry.fields.iter().any(|field| {
                field.token_idx == index as i32 + 1 && field.bits > 0 && field.extraction == want
            });
            if !named {
                anyhow::bail!(
                    "LEA operand {} carries a {name} the selected row has no field for; the measured law \
                     (nvdisasm 13.1, SM120 / SM103 / SM100): the sign bits of Ra and Rb/URb print `-` on the \
                     forms without .X and the bitwise inverse `~` on the .X forms (this text is {}), an immediate \
                     <b> has no sign bit, and LEA has no absolute-value glyph: {}",
                    index + 1,
                    if is_x { "an .X form: write `~R`" } else { "not an .X form: write `-R`" },
                    insn.raw_text.trim()
                );
            }
        }
    }
    Ok(())
}

/// Dedicated native HI packets use only named operand modifiers. The generic
/// ALU sign convention is not valid here: e.g. bit72 is text-inert, while
/// Rc75 changes from arithmetic negation to bitwise inverse when X is set.
fn check_native_imad_hi_modifiers(
    insn: &Instruction, table: &IsaTable, entry: &crate::table::ModGroupEntry,
) -> Result<()> {
    if table.target_sm() != 120 || insn.opcode != "IMAD"
        || !insn.modifiers.iter().any(|m| m == ".HI") {
        return Ok(());
    }
    for (index, operand) in insn.operands.iter().enumerate() {
        let (neg, abs, inv) = match operand {
            Operand::Reg { neg, abs, inv, .. } | Operand::UReg { neg, abs, inv, .. } => (*neg, *abs, *inv),
            _ => continue,
        };
        for (authored, name) in [(neg, "negation"), (abs, "absolute value"), (inv, "bitwise inverse")] {
            if !authored { continue; }
            let named = entry.fields.iter().any(|field| {
                field.token_idx == index as i32 + 1 && field.bits > 0
                    && match name {
                        "negation" => matches!(field.extraction, Extraction::Neg | Extraction::NegShl1),
                        "absolute value" => matches!(field.extraction, Extraction::Abs),
                        _ => matches!(field.extraction, Extraction::Inv),
                    }
            });
            if !named {
                anyhow::bail!("IMAD.HI operand {} {name} has no explicit named field on SM120: {}", index + 1, insn.raw_text.trim());
            }
        }
    }
    Ok(())
}


/// BUG-008 shape detector: a wide IMAD on sm_120 in either spelling --
/// `IMAD.WIDE[.U32][.X] Rd, Ra, Rb, Rc` or `IMAD.WIDE[.U32][.X] Rd, Pn, Ra, Rb, Rc`
/// (the carry-out spelling; with `PT` it is the 4-operand machine word, bit for bit).
///
/// A wide IMAD computes `Rd:Rd+1 = Ra * Rb + Rc:Rc+1`: the c operand and the
/// destination are 64-bit register PAIRS named by their base register -- the
/// standard SASS spelling, the one nvcc emits for every 64-bit address
/// computation (190 sites in the served MoE kernels, the `LDC.64` pair
/// idiom). The pair semantics are not a defect of the text; the trap is a pair
/// on an ODD register.
/// Measured 2026-11-03 (4x RTX PRO 6000 Server Edition, cubit-assembled probes
/// `bug008_{even,odd,pt,rz}`): even c reads the pair c:c+1
/// (`IMAD.WIDE.U32 R10, R4, R5, R6` with R6:R7 = 0x11151113:0x22222222 stores
/// 0x2222222411151113), the 5-operand PT form equals it, c = RZ zero-extends,
/// and an ODD c (`IMAD.WIDE.U32 R10, R4, R5, R7`) faults the launch with
/// CUDA_ERROR_ILLEGAL_INSTRUCTION (715).
/// Measured 2026-11-10 (RTX PRO 6000 Blackwell Server Edition, the register-grid
/// probes of `tools/ra/`, one warp, one process per kernel): the odd addend in
/// the 5-operand spelling (`IMAD.WIDE.U32 R12, PT, R0, 0x10000, R9`) faults the
/// same way -- until then that spelling was accepted, and the full register
/// allocation produced 55 such words in one kernel -- and so does an ODD
/// DESTINATION pair with an even addend (`IMAD.WIDE.U32 R13, PT, R0, 0x10000, R8`),
/// which had been a warning. Both are refused by `check_imad_wide_odd_pair`.
///
/// Measured 2026-11-10, second set (`tools/ra/gen_carry_probes.py`, results
/// `tools/ra/carry_probes_sm120_20261110.json`; 16 kernels, the first set's pair
/// `imadw_c_b8` exact / `imadw_c_b9` 715 again as the harness's proof): the pair
/// law does not depend on the form --
///
/// * a REAL carry-out predicate: `IMAD.WIDE.U32 R12, P0, R6, 0x10000, R9` -> 715,
///   `IMAD.WIDE.U32 R13, P0, R6, 0x10000, R8` -> 715 (even controls: the product);
/// * the carry-in form: `IMAD.WIDE.U32.X R12, R6, 0x10000, R9, P0` -> 715,
///   `IMAD.WIDE.U32.X R13, R6, 0x10000, R8, P0` -> 715 (controls: sum + carry-in);
/// * a uniform addend: `IMAD.WIDE.U32 R13, R6, R7, UR6` -> 715, and the uniform
///   addend is a 64-bit pair itself: `IMAD.WIDE.U32 R12, R6, R7, UR7` -> 715
///   (control with UR6: pair(UR6:UR7) + a*b).
///
/// Returns `(Rd, register addend, uniform addend)`; an addend is `None` when it
/// is RZ / URZ, an immediate, or the other kind.
fn imad_wide_pairs(insn: &Instruction, table: &IsaTable) -> Option<(u8, Option<u8>, Option<u8>)> {
    if insn.opcode != "IMAD" || !insn.modifiers.iter().any(|m| m == ".WIDE") {
        return None;
    }
    if table.target_sm() != 120 {
        return None;
    }
    let d = match insn.operands.first() {
        Some(Operand::Reg { num, .. }) if *num != 255 => *num,
        _ => return None,
    };
    // the sources: everything behind the destination that is not a predicate
    // (the carry-out behind Rd, the carry-in of the .X forms at the end)
    let srcs: Vec<&Operand> = insn.operands[1..]
        .iter()
        .filter(|o| !matches!(o, Operand::Pred { .. } | Operand::UPred { .. }))
        .collect();
    if srcs.len() < 3 {
        return None;
    }
    // the addend is the last source: a register pair, or a uniform pair (`Rd, Ra, Rb, URc`)
    let (c, uc) = match srcs[srcs.len() - 1] {
        Operand::Reg { num, .. } if *num != 255 => (Some(*num), None),
        Operand::UReg { num, is_zero: false, .. } => (None, Some(*num)),
        _ => (None, None),
    };
    Some((d, c, uc))
}

/// BUG-132: reject when the lookup chain's selected row cannot express every
/// requested mnemonic modifier. The claim set is computed from the PRINTER's
/// render of the produced word (not the raw InsKey, whose mods may contain
/// '_' themselves, e.g. `BAR.SYNC.DEFER_BLOCKING_II`): the printed text is
/// exactly what a human would re-feed, and corpus roundtrips pin the printer
/// to claim every bit the row encodes. Every requested mod must be claimed
/// (superset rule — see the call-site comment). A miss means the author's
/// modifiers were silently dropped into a different variant: fail loudly.
fn verify_mod_group_retained(
    insn: &Instruction,
    table: &IsaTable,
    out: u128,
    requested_mg: &str,
    selected_mg: &str,
) -> Result<()> {
    let idx = table.decode_index_ref();
    let decoded = idx.decode(out, insn.addr, table).with_context(|| {
        format!(
            "encoded word does not decode back under this table              (requested mod-group {requested_mg:?} fell back to row              {selected_mg:?}; insn: {})",
            insn.raw_text.trim()
        )
    })?;
    let back_text = crate::printer::to_sass(&decoded);
    let claimed_mg = crate::table::extract_mod_group(&back_text);
    let claimed: std::collections::BTreeSet<&str> =
        claimed_mg.split(',').filter(|m| !m.is_empty()).collect();
    let mut missing: Vec<&str> = requested_mg
        .split(',')
        .filter(|m| !m.is_empty() && !claimed.contains(*m))
        .collect();
    missing.sort_unstable();
    missing.dedup();
    // Tolerated mod-drop idioms: load-bearing authoring forms whose produced
    // word is pinned byte-exact elsewhere while the DECODER cannot claim the
    // mods (render-claim gap / mod-baked wildcard row era). Scoped to
    // (opcode, missing-mod-set) — anything outside fails closed below.
    //   F2FP ...PACK_AB_MERGE_C via the `{fk}_?` wildcard row (sm120; qpack
    //     production kernel, tests/encoding::test_wildcard_suffix_chain_):
    //     render splits the token into PACK_AB + MERGE_C (plus RZ tail).
    //   (REDUX.ADD.U32 entry REMOVED by BUG-191: no longer a drop-tolerated
    //     idiom -- it is now a real ADD->SUM alias seated at the lookup, so
    //     the produced word is the vendor REDUX.SUM row byte-for-byte.
    //     Pinned by tests/bug191_redux_add_alias.rs.)
    // NOTE: `LDC.128` R-domain forms were REMOVED from this list (BUG-135):
    //   the pre-132 encoder silently dropped the width and the pinned word
    //   (bug088 t5, W_LDC128_R53) is in fact a PLAIN 32-bit LDC word —
    //   nvdisasm renders it as plain `LDC`, the R-domain width enum
    //   [74:73] has codes 2/3 rendered INVALID6/INVALID7 by nvdisasm
    //   (graft probes ldc_graft.cubin, sm_103a + sm_120a alike), ptxas
    //   decomposes 128-bit constant loads into 2x LDC.64, and the 2049-cubin
    //   vendor corpus contains ZERO R-domain `LDC.128` renders (only the
    //   uniform-domain LDCU.128 exists, width bit74). The BUG-088 silicon
    //   campaign's "LDC.128 unconstrained" conclusion is vacuous: those
    //   probes executed width-dropped 32-bit LDC words. Authoring guidance:
    //   use 2x LDC.64 — there is no R-domain 128-bit constant load.
    const MOD_DROP_TOLERATED: &[(&str, &[&str])] = &[("F2FP", &["PACK_AB_MERGE_C"])];
    for &(op, mods) in MOD_DROP_TOLERATED {
        if insn.opcode == op && missing.iter().all(|m| mods.contains(m)) {
            return Ok(());
        }
    }
    anyhow::ensure!(
        missing.is_empty(),
        "silent modifier drop (BUG-132): {} requested mod-group {:?} but the          selected row {:?} does not encode it — the produced word decodes          back as {:?} (mod-group {:?}; missing: [{}]). No table row expresses          this modifier combination; continuing would emit a DIFFERENT variant          silently. Write a supported combination (see the table's {} groups)          or extend the table.",
        insn.raw_text.trim(), requested_mg, selected_mg,
        back_text.trim(), claimed_mg, missing.join(","), insn.opcode_full,
    );
    Ok(())
}

/// BUG-006: a NEGATED predicate operand whose slot has no negation encoding in
/// the selected form must never silently degrade to the non-negated predicate
/// (silicon then reads the un-negated value — measured exactly that on
/// IMAD.WIDE.U32.X carry-in). Re-encode with the negation flipped; a
/// bit-identical word proves the neg bit has no representation here.
fn check_pred_neg_encoded(insn: &Instruction, table: &IsaTable, out: u128) -> Result<()> {
    // Scoped to `.X` carry-chain forms: their tail carry-in predicate is a
    // REAL architectural operand (silicon reads cin — measured the
    // dropped-neg failure). Elsewhere a trailing `!PT` is a vestigial
    // print-convention (LOP3.LUT's operand 6 is always !PT in production
    // cubins and is not silicon-read), so dropping neg there is pre-existing,
    // harmless behavior that must not become a hard error.
    if !insn.modifiers.iter().any(|m| m == ".X") {
        return Ok(());
    }
    for (i, op) in insn.operands.iter().enumerate() {
        let negated = matches!(
            op,
            Operand::Pred { neg: true, .. } | Operand::UPred { neg: true, .. }
        );
        if !negated {
            continue;
        }
        let mut flipped = insn.clone();
        match &mut flipped.operands[i] {
            Operand::Pred { neg, .. } | Operand::UPred { neg, .. } => *neg = false,
            _ => unreachable!(),
        }
        if let Ok(other) = encode_instruction_inner(&flipped, table, false) {
            if other == out {
                anyhow::bail!(
                    "operand {} of {:?} is a negated predicate but this form has no                      negation bit for that slot: the `!` would be silently DROPPED                      (BUG-006; silicon reads the UN-negated predicate). Negate the                      producer instead (e.g. ISETP into a dedicated always-false                      predicate), or pick a form whose carry/predicate slot supports                      negation.",
                    i + 1,
                    insn.raw_text.trim()
                );
            }
        }
    }
    Ok(())
}

/// BUG-037: warp-level MMA register-operand alignment. Multi-register MMA
/// operands must be aligned to their register-tuple width; silicon runs
/// misaligned forms as ILLEGAL_INSTRUCTION while the encoder used to accept
/// them silently (sm120 measured tables; BUG-037 repro:
/// `IMMA.16832.S8.S8 R8, R42, R44, R8` with A=R42 -> silicon ILLEGAL).
///
/// Fail-closed ONLY on silicon/compiler-measured (opcode, shape, accum) combos;
/// unmeasured space (SP/SF forms, F16 accumulators, IMMA.16816, QMMA.16816,
/// HMMA.1684, UR-space UTC*/DMMA) keeps its previous accept-behavior:
///   IMMA.16832.* (acc S32):   D%4 A%4 B%2 C%4
///   QMMA.16832.F32.*:         D%4 A%4 B%2 C%4   (E4M3 measured)
///   HMMA.16816.F32:           D%4 A%4 B%2 C%4
///   HMMA.1688.F32:            D%4 A%2 Bany C%4  (2-reg A, single-reg B; ptxas 13.3 & GB10 cuBLASLt)
fn check_mma_reg_alignment(insn: &Instruction) -> Result<()> {
    let has_mod = |m: &str| insn.modifiers.iter().any(|x| x == m);
    // Dense warp-level forms only: .SP. (sparse, extra metadata operands) and
    // .SF. (scale-factor) layouts are not silicon-mapped for alignment.
    if has_mod(".SP") || has_mod(".SF") {
        return Ok(());
    }
    // (D align, A align, B align, C align)
    let (d_al, a_al, b_al, c_al) = match insn.opcode.as_str() {
        "IMMA" if has_mod(".16832") => (Some(4), Some(4), Some(2), Some(4)),
        "QMMA" if has_mod(".16832") && has_mod(".F32") => (Some(4), Some(4), Some(2), Some(4)),
        "HMMA"
            if (has_mod(".16816") || has_mod(".1688"))
                && has_mod(".F32")
                && !has_mod(".BF16")
                && !has_mod(".TF32") =>
        {
            // 16816: 4-reg A (A%4), 2-reg B (B%2);
            // 1688:  2-reg A (A%2), 1-reg B (B any).
            if has_mod(".16816") {
                (Some(4), Some(4), Some(2), Some(4))
            } else {
                (Some(4), Some(2), None, Some(4))
            }
        }
        _ => return Ok(()),
    };
    // First four top-level R operands are D, A, B, C (leading/interspersed
    // predicates and UP gates are not Reg operands, so position in the
    // reg-only stream is stable; forms with fewer regs are unmapped here).
    let regs: Vec<u32> = insn
        .operands
        .iter()
        .filter_map(|o| match o {
            Operand::Reg { num, .. } => Some(*num as u32),
            _ => None,
        })
        .collect();
    if regs.len() < 4 {
        return Ok(());
    }
    let (d, a, b, c) = (regs[0], regs[1], regs[2], regs[3]);
    for (name, val, rule) in [
        ("D", d, d_al),
        ("A", a, a_al),
        ("B", b, b_al),
        ("C", c, c_al),
    ] {
        if let Some(align) = rule {
            // RZ in the C slot initializes the accumulator to zero; it is
            // a sentinel, not the first register of a misaligned tuple.
            // ptxas emits this form in the production SM120 GEMV kernels.
            if name == "C" && val == 255 {
                continue;
            }
            if val % align != 0 {
                anyhow::bail!(
                    "{:?} is ILLEGAL on silicon (BUG-037): the {name} operand of {} \
                     spans {align} registers and @{val} is not {align}-aligned \
                     (R{}..R{}). Multi-register MMA operands must start at \
                     reg%{align}==0 (sm120 measured).",
                    insn.raw_text.trim(),
                    insn.opcode_full,
                    val,
                    val + align - 1,
                );
            }
        }
    }
    Ok(())
}

/// BUG-185: the tcgen05 UTC*MMA `idesc[URn]` operand is a DERIVED glyph with
/// no word window of its own. Vendor arbitration (nvdisasm 13.3.73,
/// 2026-08-26, 8/8 single-bit probes on gold UTCQMMA '' and 2CTA anchors,
/// sm103a): every corpus anchor prints idesc == tok4 tmem UR + 1 (1,362/1,362
/// hexdb, both arch tables), and no bit outside the tok4 window moves the
/// printed value. The rows therefore carry NO idesc_ur field, and any textual
/// idesc value used to be SILENTLY BAKED at encode (`idesc[UR9]` vs
/// `idesc[UR31]` produced byte-identical words; an `+0x` offset was dropped
/// the same way). Refuse a mismatching / offset-carrying idesc with
/// attribution; the only decoder-produced shape (the derived value, zero
/// offset) encodes unchanged. Structural skip: a future row that genuinely
/// owns an idesc_ur/idesc_off LblPat field is exempt by construction.
fn check_idesc_derived(insn: &Instruction, entry: &crate::table::ModGroupEntry) -> Result<()> {
    let owns_idesc = entry.fields.iter().any(|f| {
        matches!(&f.extraction,
        Extraction::LblPat(p) if p == "idesc_ur" || p == "idesc_off")
    });
    if owns_idesc {
        return Ok(());
    }
    let parse_desc_label = |s: &str, prefix: &str| -> Option<(u64, u64)> {
        let body = s.strip_prefix(prefix)?.strip_suffix(']')?;
        let (num_s, off_s) = match body.split_once('+') {
            Some((a, b)) => (a, Some(b)),
            None => (body, None),
        };
        let n = if num_s == "Z" {
            255
        } else {
            num_s.parse::<u64>().ok()?
        };
        let off = match off_s {
            Some(o) => o
                .strip_prefix("0x")
                .and_then(|h| u64::from_str_radix(h, 16).ok())
                .or_else(|| o.parse::<u64>().ok())?,
            None => 0,
        };
        Some((n, off))
    };
    let mut idesc: Option<(usize, u64, u64)> = None;
    for (i, op) in insn.operands.iter().enumerate() {
        if let Operand::Label(s) = op {
            if let Some((n, off)) = parse_desc_label(s, "idesc[UR") {
                idesc = Some((i, n, off));
            }
        }
    }
    let Some((pos, n, off)) = idesc else {
        return Ok(());
    };
    // Derivation: idesc UR == (UR of the tmem token immediately preceding
    // idesc) + 1, mod 256 (run27 rule; URZ=255 leaf-wraps to UR0 exactly like
    // the printer's wrapping_add). Fail closed when the predecessor is not a
    // parseable tmem[UR..]: on a field-less row the value would bake silently.
    let derived = insn
        .operands
        .get(pos.wrapping_sub(1))
        .and_then(|op| match op {
            Operand::Label(s) => Some(s.as_str()),
            _ => None,
        })
        .and_then(|s| parse_desc_label(s, "tmem[UR"))
        // BUG-186 arb186c: the 0xff tmem sink propagates URZ to idesc
        // (idesc = tok4+1 for real URs, 0xff => URZ; the run27 (255+1)->0
        // wrap was the pre-arbitration approximation).
        .map(|(m, _)| if m == 0xff { 0xff } else { (m + 1) & 0xff });
    let Some(exp) = derived else {
        anyhow::bail!(
            "idesc[UR{}] on {} has no encoding window and its derivation anchor \
             (tmem token right before it) is not a tmem[UR..] operand (BUG-185; \
             on the tcgen05 UTC*MMA rows idesc is a derived glyph == that tmem \
             UR + 1, per nvdisasm 13.3.73 arbitration 2026-08-26). Write the \
             derived value or drop the token.",
            n,
            insn.opcode_full
        );
    };
    if off != 0 || n != exp {
        anyhow::bail!(
            "idesc[UR{}{}] on {} has NO encoding window -- the word stores no \
             idesc field; silicon/nvdisasm derive idesc == tok4 tmem UR + 1. \
             Here that is idesc[UR{}], so the textual value would be SILENTLY \
             dropped (BUG-185; 1,362/1,362 hexdb anchors derived-consistent, \
             8/8 single-bit vendor probes 2026-08-26). Fix the text to \
             idesc[UR{}] (or renumber the tmem token).",
            n,
            if off != 0 {
                format!("+0x{off:x}")
            } else {
                String::new()
            },
            insn.opcode_full,
            exp,
            exp
        );
    }
    Ok(())
}

/// BUG-030 (rev. BUG-168): UPLOP3.LUT's two trailing immediates are NOT 8-bit
/// LUTs. The 030-era model (2-bit @75 rendered value<<6 + 2-bit @18 rendered
/// value<<2) was over-fit to the i93 subset {0x40,0x80} — the fuller corpus
/// (107 uniq words, hexdb 32.2M; 8/44 uniq texts, 64 lines fail-closed) shows
/// real pairs (0xf8,0x8f) and (0x2,0x20). Vendor law (nvdisasm 13.3.73,
/// sm_103a+sm_120a probe matrix on a corpus skeleton, work/i78):
///   tok5 (v1) = shr1@[65:67)<<1 | shr2@[71:77)<<2  => v1 in [0,0xfe], EVEN
///      (bit0 has no storage; vendor OR-merges the two fields);
///   tok6 (v2) = 8-bit @[16:24), fully independent of v1 (probes (0x40,0x14)/
///      (0x40,0x44)/(0x40,0x9) print as-is; the corpus-wide nibble-swap
///      relation v2==rot4(v1) is semantic, not structural).
/// The legacy scale fields truncate silently (fit_soft), so out-of-lattice
/// values are refused here. The rule below covers the UP-predicate form
/// (all four source operands UPred); the legacy P-form row
/// (UPLOP3_UP_P_P_P_P_II_II, zero witnesses in both corpora) keeps the
/// 030-era strict 2-bit rule — relaxing it there would open silent
/// truncation through its 3-bit imm field (fit_soft never bails).
fn check_uplop3_lut_lattice(insn: &Instruction) -> Result<()> {
    if insn.opcode != "UPLOP3" || insn.operands.len() < 7 {
        return Ok(());
    }
    let up_form = insn.operands[1..5]
        .iter()
        .all(|o| matches!(o, Operand::UPred { .. }));
    if up_form {
        for (oi, max, even) in [(5usize, 0xffi64, false), (6usize, 0xff, false)] {
            let v = match &insn.operands[oi] {
                Operand::Imm32(v) => *v,
                Operand::Imm64(v) => *v as i64,
                _ => continue,
            };
            if v < 0 || v > max || (even && v % 2 != 0) {
                anyhow::bail!(
                    "{:?}: operand {} of UPLOP3.LUT is out of the {} lattice \
                     (BUG-168 rev BUG-030: {}{:#x} max).",
                    insn.raw_text.trim(),
                    oi + 1,
                    if even {
                        "shr1|shr2 8-bit even"
                    } else {
                        "8-bit"
                    },
                    if even { "even, " } else { "" },
                    max,
                );
            }
        }
        return Ok(());
    }
    for (oi, shift) in [(5usize, 6u32), (6usize, 2u32)] {
        let v = match &insn.operands[oi] {
            Operand::Imm32(v) => *v,
            Operand::Imm64(v) => *v as i64,
            _ => continue,
        };
        let bad = v < 0 || (v & ((1 << shift) - 1)) != 0 || (v >> shift) > 3;
        if bad {
            anyhow::bail!(
                "{:?}: operand {} of UPLOP3.LUT is a 2-BIT lattice immediate, \\
                 rendered as value<<{shift} — only {{0x0, {:#x}, {:#x}, {:#x}}} \\
                 are representable in this form (BUG-030; the previous encoder \\
                 silently emitted an undecodable word).",
                insn.raw_text.trim(),
                oi + 1,
                1u64 << shift,
                2u64 << shift,
                3u64 << shift,
            );
        }
    }
    Ok(())
}

/// Soft errata (warn, don't refuse): conditions that encode fine but are
/// silicon traps on specific targets. Human-facing drivers print these
/// BUG-034 (HW quirk, sm_120 silicon, results/s4/i94_b34): the dest-UP
/// selector (3 bits @[83:81]) is encodable and nvdisasm-renderable for every
/// value 0..7, but on the UIADD3 cout slot values 0 and 1 are DEAD WRITES
/// (the carry result silently never lands in UP0/UP1), and on the UFSETP dest
/// slot value 0 is a DEAD WRITE. VOTEU writes UP0..UP3 fine — the quirk is
/// specific to the UIADD3/UFSETP dest slots. The encoding itself is legal and
/// corpus-nvcc emits it, so this is a WARN, not a hard error.
fn bug034_dead_write_dest_up(insn: &Instruction, table: &IsaTable) -> Option<String> {
    if table.target_sm() != 120 {
        return None;
    }
    let (idx, dead_max) = match insn.opcode.as_str() {
        "UIADD3" => (1usize, 1u8), // cout slot: UP0 and UP1 dead
        "UFSETP" => (0usize, 0u8), // dest slot: UP0 dead
        _ => return None,
    };
    if let Some(Operand::UPred { num, .. }) = insn.operands.get(idx) {
        if *num <= dead_max {
            return Some(format!(
                "{:?} writes its result to UP{num}, a DEAD WRITE on sm_120 silicon                  (BUG-034: encodable and rendered, but the hardware silently drops                  the write on the {op} dest slot). Move the result to UP2..UP6, or                  sink it to UPT.",
                insn.raw_text.trim(), num = num, op = insn.opcode));
        }
    }
    None
}

/// (deduplicated). Hard errata live in the encode path itself.
pub fn errata_warnings(insn: &Instruction, table: &IsaTable) -> Vec<String> {
    let mut out = Vec::new();
    // BUG-005: plain `WARPSYNC R<n>` (register membermask) on sm_120. cubit and
    // nvdisasm both accept the word, but sm_120 silicon measured ILLEGAL_INSTRUCTION on
    // silicon depending on the surrounding schedule (context-sensitive). The
    // immediate-mask form is the safe spelling.
    if table.target_sm() == 120
        && insn.opcode == "WARPSYNC"
        && insn.modifiers.is_empty()
        && insn.operands.len() == 1
        && matches!(insn.operands[0], Operand::Reg { num, .. } if num != 255)
    {
        out.push(format!(
            "WARPSYNC with a register membermask ({:?}) is context-sensitive on sm_120              silicon (BUG-005: accepted by cubit+nvdisasm, ILLEGAL depending on              surrounding schedule). Safer: the corpus-blessed barrier-wide form `WARPSYNC.ALL ;`, or drop WARPSYNC entirely when intra-warp ordering suffices (sm_120 honors STS->LDS without a sync)",
            insn.raw_text.trim()));
    }
    // BUG-008: a wide IMAD's destination and addend are 64-bit pairs named by their
    // base register (`Rd:Rd+1 = Ra * Rb + Rc:Rc+1`) -- the spelling nvcc emits for every
    // 64-bit address computation, so the even-register idiom is not reported. An odd
    // base of any of its pairs is refused by check_imad_wide_odd_pair (measured to fault
    // in every form). CUBIT_NOTE_IDIOMS=1 prints an informational note for the even idiom.
    if errata_enabled() && env_os_gated("CUBIT_NOTE_IDIOMS").is_some() {
        if let Some((d, Some(c), _)) = imad_wide_pairs(insn, table) {
            if d % 2 == 0 && c % 2 == 0 {
                out.push(format!(
                    "note: {:?} accumulates the 64-bit pair R{c}:R{} (IMAD.WIDE pair idiom, \
                     as nvcc spells it); the text names the pair by its base register.",
                    insn.raw_text.trim(),
                    c + 1
                ));
            }
        }
    }
    // BUG-034: dead-write dest-UP selector (see helper; corpus-legal, so WARN).
    if errata_enabled() {
        if let Some(w) = bug034_dead_write_dest_up(insn, table) {
            out.push(w);
        }
    }
    out
}

/// BUG-059 (silicon, B300/sm_103a): the consumer IMNMX opcode class
/// (and_base 0x*817-family; era words such as
/// `IMNMX.S64 P0, P0, |R218|, R218, 0x3ffff, PT, P0` from the sm120-era
/// rt98 lineage) is ENCODABLE/DECODABLE per table but ILLEGAL on sm_103a
/// silicon -- capsule KernelA+0x4640 traps CUDA_ERROR_ILLEGAL_INSTRUCTION
/// even with every predicate slot forced PT (m48 probes P1-P3), and probe P5
/// shows the sibling VIMNMX-with-predicate-output form is likewise illegal.
/// ptxas never emits consumer IMNMX for sm_103a (u32 min/max -> VIMNMX.U32,
/// s64 -> UISETP+USEL emulation), so there is no 1:1 legal substitute the
/// tool could auto-apply. The table row stays DECODE-ONLY (RE of legacy
/// sm120 cubins keeps working); the encoder fails closed here, scoped to the
/// target with silicon evidence (sm_103a). UIMNMX/UVIMNMX (uniform path) are
/// NOT covered -- no silicon probe either way.
/// BUG-060 (silicon, B300/sm_103a): LDG.E.NA.EFL2.256.STRONG.GPU[.HINT] in the
/// 32-bit uniform-indexed addressing form (`[Rn.U32+URm]`, historically
/// mis-decoded pre-BUG-447 as `desc[URm][Rn.64]`) requires an ODD address base
/// register Rn on sm_103a. krun probes 7/7, 100% correlation with Rn LSB
/// (bit24 of the word): even Rn -> CUDA_ERROR_ILLEGAL_INSTRUCTION, odd Rn ->
/// executes (faults only on the dereference). Scoped strictly to 32-bit
/// (`.U32` / non-`.64`) address forms on sm_103a: 64-bit pointer pairs
/// `desc[UR][Rn.64]` and `[Rn.64+URm]` use even Rn (`nvcc 13.3.73` legally
/// emits `LDG.E.EF.EFL2.256 R20, R16, desc[UR8][R34.64]` on sm_103a, executing
/// cleanly with 0 bad bits, 0 memcheck errors, and 0 Xids).
/// The table rows stay decode-capable (RE of legacy cubins works); the encoder
/// fails closed on the even-Rn `.U32` form, scoped to sm_103a (the only target
/// with silicon evidence). Sibling classes (ELL2/ENL2/LTC128B) are NOT covered.
fn check_efl2_addr_parity_sm103(insn: &Instruction, table: &IsaTable) -> Result<()> {
    if insn.opcode != "LDG" {
        return Ok(());
    }
    if table.target_sm() != 103 {
        return Ok(());
    }
    let mods = crate::table::extract_mod_group(&insn.raw_text);
    let efl2_256 = mods.split(',').any(|m| m == "EFL2") && mods.split(',').any(|m| m == "256");
    if !efl2_256 {
        return Ok(());
    }
    for op in &insn.operands {
        if let Operand::Desc {
            base_reg: Some(r),
            base_reg_suffix,
            ..
        } = op
        {
            let is_64 = base_reg_suffix
                .as_deref()
                .is_some_and(|s| s.trim_start_matches('.') == "64");
            if !is_64 && r % 2 == 0 {
                anyhow::bail!(
                    "LDG.E.NA.EFL2.256 desc-form address base R{} is EVEN -- SILICON-ILLEGAL on sm_103a \
                     (BUG-060; B300 krun probes 7/7: the 32-bit [Rn.U32+URm] form requires an ODD Rn on sm_103a, \
                     even Rn traps CUDA_ERROR_ILLEGAL_INSTRUCTION; 64-bit desc[UR][Rn.64] pairs are exempt). \
                     Renumber the address register (RA pin) instead of assembling the era word; decode stays full-fidelity for RE.",
                    r
                );
            }
        }
    }
    // BUG-447 companion arm (F2-iter252): the canonical graft 099faa0 moved the
    // x3 EFL2.256 NA family off the era dARI desc rows onto the plain
    // `[Rn.U32+URm]` donor keys cloned from sm121a. Scoped strictly to 32-bit
    // (`.U32` / non-`.64`) address forms on sm_103a so 64-bit `[Rn.64+URm]`
    // pairs are not falsely refused. Escape hatch `CUBIT_DISABLE_ERRATA`
    // unchanged (RE/probe byte-mapping).
    for op in &insn.operands {
        if let Operand::Addr {
            base_reg: Some(r),
            base_reg_suffix,
            ur_reg: Some(_),
            ..
        } = op
        {
            let is_64 = base_reg_suffix
                .as_deref()
                .is_some_and(|s| s.trim_start_matches('.') == "64");
            if !is_64 && r % 2 == 0 {
                anyhow::bail!(
                    "LDG.E.NA.EFL2.256 address base R{} is EVEN -- SILICON-ILLEGAL on sm_103a \
                     (BUG-060 word-level, keeper arm added F2-iter252 alongside canonical graft 099faa0: \
                     B300 krun probes 7/7 -- the [Rn.U32+URm] form requires an ODD Rn on sm_103a; even Rn \
                     traps CUDA_ERROR_ILLEGAL_INSTRUCTION; 64-bit `.64` pairs are exempt). \
                     Renumber the address register (RA pin) instead of assembling the era word; \
                     CUBIT_DISABLE_ERRATA=1 stays available for RE tooling; decode full-fidelity.",
                    r
                );
            }
        }
    }
    Ok(())
}

/// BUG-076 (silicon, B300/sm_103a): STG desc-form with a 64-bit address
/// pair (desc[URm][Rn.64], the vendor render for these rows) requires an
/// EVEN pair base Rn on sm_103a -- OPPOSITE polarity to BUG-060
/// (LDG.E.NA.EFL2.256 needs an ODD base). krun/krunp probe series on B300
/// (measured on B300): odd Rn
/// -> CUDA_ERROR_ILLEGAL_INSTRUCTION (rejected before the memory stage),
/// even Rn -> executes (the paramless probe env faults ILLEGAL_ADDRESS only
/// on the dereference). Matrix over width/mod classes:
///   deterministic trap (II):   STG.E (9/9), STG.E.64 (9/9),
///                              STG.E.128 (~16/17), STG.E.STRONG.GPU (9/9),
///                              STG.E.ENL2.256 (12/17)
///   flaky trap (II in some device-state epochs, II/IA mixes observed):
///                              STG.E.EF (4/6), STG.E.EL.ENL2.256.STRONG.GPU
///                              (3/4) -- same fail-closed policy as the
///                              (flaky = poison; must-not-emit)
///   never trapped (0 II in 20+ runs across epochs): the ELL2/EFL2 L2-policy
///                              classes (EL.ELL2.256, NA.ELL2.256,
///                              NA.EFL2.256, all STRONG.GPU). These render
///                              [Rn.U32+URm] vendor-side = a different desc
///                              addressing mode (encoded word bit84=0), and
///                              their transactions are default-desc-rejected
///                              at the memory stage on sm_103a anyway (B12).
/// First seen by the B12 A/B O3 wrapper (work/o3/y_ur4_r59.sass R59.64
/// ILLEGAL vs y_e58.sass R58.64 EXACT). The guard fails closed on every
/// desc-pair STG with an odd base EXCEPT the ELL2/EFL2 classes (nvdisasm's
/// own render split matches the exemption: desc[UR][Rn.64] vs [Rn.U32+URm]).
/// LDG (non-EFL2) desc pairs are NOT covered (ENL2-load odd = 066-kand
/// flaky, parked), REDG/ATOMG desc pairs likewise (era corpus carries odd
/// bases, untested). Decode untouched: era odd-base words (3 x EL.ELL2 in
/// rt98_ref.s103, exempt class) still disassemble; expected encoder-census
/// delta = 0.
fn check_stg_desc_pair_parity_sm103(insn: &Instruction, table: &IsaTable) -> Result<()> {
    if insn.opcode != "STG" {
        return Ok(());
    }
    if table.target_sm() != 103 {
        return Ok(());
    }
    let mods = crate::table::extract_mod_group(&insn.raw_text);
    // Evidenced exempt classes (silicon 2026-08-22: execute with any base
    // parity; desc addressing mode bit 84 = 0 in the encoded word).
    const EXEMPT: [&str; 2] = ["ELL2", "EFL2"];
    if mods.split(',').any(|m| EXEMPT.contains(&m)) {
        return Ok(());
    }
    for op in &insn.operands {
        if let Operand::Desc {
            base_reg: Some(r),
            base_reg_suffix: Some(sfx),
            ..
        } = op
        {
            if sfx == "64" && r % 2 == 1 {
                anyhow::bail!(
                    "STG desc-form address pair R{}.64 has an ODD base -- SILICON-ILLEGAL on sm_103a                     (BUG-076; measured on B300: odd base -> CUDA_ERROR_ILLEGAL_INSTRUCTION                     before the memory stage -- deterministic for E/64/128/STRONG/ENL2 desc-pair classes,                     flaky-epochal for EF/EL.ENL2 (fail-closed: flaky counts as poison); even base                     executes. Opposite polarity to BUG-060 LDG-EFL2 (odd required there); only the                     ELL2/EFL2 L2-policy classes stay exempt (different desc addressing mode, vendor                     render [Rn.U32+URm], never trapped in silicon runs; their transactions are                     default-desc-rejected at the memory stage on sm_103a anyway). Renumber the address                     pair to an even base (RA pin) instead of assembling the odd-base word; decode                     stays full-fidelity for RE."
                , r);
            }
        }
    }
    Ok(())
}

/// BUG-077 (silicon, B300/sm_103a): LDG desc-form with a 64-bit address
/// pair (desc[URm][Rn.64]) requires an EVEN pair base Rn for every class
/// whose addressing mode is the true register pair (encoded word bit84=1).
/// krunp probe matrix 2026-08-22 (idle windows; records in
/// measured on B300): odd base -> CUDA_ERROR_ILLEGAL_INSTRUCTION
/// (pre-memory stage), even base -> executes.
///   odd trap (deterministic or flaky-by-epoch; flaky counts as poison
///   policy): LDG.E 4/8 II, LDG.E.64 7/8, LDG.E.128 7/8, LDG.E.STRONG.GPU
///   5/6, LDG.E.EF 5/6, LDG.E.U16 5/6, LDG.E.256.ENL2 8/8 this window
///   (066-kand already showed ~50/80 flaky II for ENL2-load odd).
///   odd executes (exempt): LTC128B class (0/7 II; era corpus carries 69
///   such words), ELL2 256 (066: 20/20 both parities), EFL2 256
///   (BUG-060: odd base REQUIRED there -- the even side already fails
///   closed under check_efl2_addr_parity_sm103).
/// Untested sub-classes (CONSTANT/SM/SYS/S8/U8/EL.ENL2-load) are guarded
/// by the default rule: every tested non-exempt class traps; the exemptions
/// are exactly the classes with silicon counter-evidence. LDGSTS combos
/// carry LTC128B and ride the same exemption. Era corpus (rt98_ref.s103):
/// odd desc-LDG = 69 LTC128B + 3 ELL2, zero trap-class words -> expected
/// encoder-census delta = 0. Decode untouched.
fn check_ldg_desc_pair_parity_sm103(insn: &Instruction, table: &IsaTable) -> Result<()> {
    if insn.opcode != "LDG" {
        return Ok(());
    }
    if table.target_sm() != 103 {
        return Ok(());
    }
    let mods = crate::table::extract_mod_group(&insn.raw_text);
    // Evidenced exemptions (silicon): LTC128B/ELL2 execute odd bases;
    // EFL2 REQUIRES odd (BUG-060 reverse-polarity guard covers the even side).
    const EXEMPT: [&str; 3] = ["LTC128B", "ELL2", "EFL2"];
    if mods.split(',').any(|m| EXEMPT.contains(&m)) {
        return Ok(());
    }
    for op in &insn.operands {
        if let Operand::Desc {
            base_reg: Some(r),
            base_reg_suffix: Some(sfx),
            ..
        } = op
        {
            if sfx == "64" && r % 2 == 1 {
                anyhow::bail!(
                    "LDG desc-form address pair R{}.64 has an ODD base -- SILICON-ILLEGAL on sm_103a                     (BUG-077; measured on B300: odd base ->                     CUDA_ERROR_ILLEGAL_INSTRUCTION before the memory stage for the true-pair desc                     classes E/64/128/STRONG/EF/U16/ENL2-256; even base executes. Only LTC128B / ELL2                     classes tolerate odd, and EFL2.256 REQUIRES odd under BUG-060 -- the polarity is                     class-specific, not universal; renumber the address pair to an even base (RA pin)                     instead of assembling the odd-base word; decode stays full-fidelity for RE."
                , r);
            }
        }
    }
    Ok(())
}

/// BUG-078 (silicon, B300/sm_103a): ATOMG/REDG desc-form with a 64-bit
/// address pair (desc[URm][Rn.64], non-EL classes -- encoded word uses the
/// true register-pair addressing mode, vendor render `desc[URm][Rn.64]`)
/// requires an EVEN pair base Rn. krunp probe matrix 2026-08-22 (idle
/// windows, measured on B300):
///   odd trap (decisive experiment, valid VA in the pair):
///     ATOMG.E.ADD.STRONG.GPU desc[UR4][R5.64] -> CUDA_ERROR_ILLEGAL_
///     INSTRUCTION 10/10 across epochs; even base R2.64 -> OK 10/10,
///     memory updated (32-lane add-sum exact).
///   FAULT-PRIORITY (differs from STG/LDG!): on the atom path an invalid
///   address faults as ILLEGAL_ADDRESS *before* the pair-parity check, so
///   garbage-address odd probes read IA and CANNOT see the trap -- the
///   valid-address A/B is mandatory for atoms.
///   The plain `.EL` form (ATOMG/REDG *.EL.STRONG.GPU, vendor render
///   `[Rn.U32+URm(+off)]`, same mode family as the BUG-076/077 ELL2/EFL2
///   exemptions) has no register pair, so the parity rule does not apply to
///   it; it is an Addr operand and never reaches the Desc arm below. Until
///   2026-11-05 the era text `desc[URm][Rn.64]` + `.EL` minted that plain word
///   (a textual exemption here); the wave-11 tables carry the real `.EL`
///   descriptor-pair rows, so that text mints the pair word (BUG-041 doctrine
///   lifted 2026-11-05 after the silicon probe) and rides the rule like every
///   other pair word. (The plain .EL transactions are
///   default-desc-rejected at the memory stage on sm_103a regardless -- B12
///   silicon facts -- a separate descriptor-campaign question, b12-full-2.)
/// Untested non-EL atom sub-classes ride the default fail-closed rule; RZ
/// base stays inside the guard like in BUG-076/077 (no era usage, no
/// silicon counter-evidence; era RZ atoms are all .EL hence exempt).
/// Era corpus (rt98_ref.s103): odd desc-atoms = 44 words, ALL .EL ->
/// encoder census delta = 0. Decode untouched.
fn check_atom_desc_pair_parity_sm103(insn: &Instruction, table: &IsaTable) -> Result<()> {
    if insn.opcode != "ATOMG" && insn.opcode != "REDG" {
        return Ok(());
    }
    if table.target_sm() != 103 {
        return Ok(());
    }
    // Until 2026-11-05 the `.EL` classes were exempt here because the only
    // `.EL` rows were the plain single-offset form ([Rn.U32+URm], no pair),
    // which the era text `desc[URm][Rn.64]` silently minted (the BUG-041
    // downcast). The wave-11 tables (blackwell-isa e99598a) carry the real
    // `.EL` descriptor-pair rows (bits 76 + 63): that text mints the pair word
    // (BUG-041 doctrine lifted by the owner 2026-11-05 after the silicon probe:
    // the pair form executes through the 64-bit address) and rides the same
    // odd-base rule as every pair; the plain `.EL` form is spelled
    // `[Rn.U32+URm(+off)]` (an Addr operand, never a Desc one) and is not
    // touched by this guard.
    for op in &insn.operands {
        if let Operand::Desc {
            base_reg: Some(r),
            base_reg_suffix: Some(sfx),
            ..
        } = op
        {
            if sfx == "64" && r % 2 == 1 {
                anyhow::bail!(
                    "ATOMG/REDG desc-form address pair R{}.64 has an ODD base -- SILICON-ILLEGAL on sm_103a                     (BUG-078; B300 krunp A/B 2026-08-22 with a VALID VA in the pair: odd base ->                     CUDA_ERROR_ILLEGAL_INSTRUCTION 10/10 across epochs, even base -> executes, memory                     updated exactly. NOTE the atom-path fault priority masks the trap behind                     ILLEGAL_ADDRESS when the address itself is invalid, so a garbage-address probe                     cannot discriminate -- unlike STG/LDG (BUG-076/077) where odd traps pre-memory.                     The plain `.EL` form is spelled `[Rn.U32+URm(+off)]` (single 32-bit offset, no                     register pair) and is not subject to this rule; a `desc[URm][Rn.64]` text                     with `.EL` mints the pair word (wave-11 rows; executes on silicon, 2026-11-05) and is. Renumber the                     address pair to an even base (RA pin) instead of assembling the odd-base word;                     decode stays full-fidelity for RE."
                , r);
            }
        }
    }
    Ok(())
}

/// BUG-008 (silicon, sm_120): the destination and the register addend of a wide
/// IMAD are 64-bit pairs, and a pair base must be EVEN -- in the 4-operand and in
/// the 5-operand (carry-out) spelling alike.
/// Measured 2026-11-03 on 4x RTX PRO 6000 Server Edition (test host; cubit-
/// assembled probe kernels, driver API launch, `T/gpu/out_testhost/probes.log`):
///
/// * `bug008_even`: `IMAD.WIDE.U32 R10, R4, R5, R6`, R6:R7 = 0x11151113:0x22222222,
///   R4 * R5 = 2 * 1 -> stored 0x2222222411151113 = pair(c_lo, c_hi) + a*b;
/// * `bug008_pt`: the 5-operand `IMAD.WIDE.U32 R10, PT, R4, R5, R6` stores the same;
/// * `bug008_rz`: c = RZ stores 0x0000000200040002 = a*b zero-extended;
/// * `bug008_odd`: `IMAD.WIDE.U32 R10, R4, R5, R7` -> CUDA_ERROR_ILLEGAL_INSTRUCTION
///   (715) at launch; the kernel differs from `bug008_even` only in c = R7.
///
/// Measured 2026-11-10 (RTX PRO 6000 Blackwell Server Edition; `tools/ra/
/// gen_align_probes.py`, `align_probes_sm120_20261110.json`, one process per kernel):
///
/// * `imadw_c_b9`: `IMAD.WIDE.U32 R12, PT, R0, 0x10000, R9` -> 715 (its control with
///   R8 stores pair + a*b in every thread): the 5-operand spelling of the odd
///   addend is the 4-operand machine word and faults like it;
/// * `imadw_d_b13`: `IMAD.WIDE.U32 R13, PT, R0, 0x10000, R8` -> 715 (control: R12):
///   an odd DESTINATION pair faults too.
///
/// The even spelling is nvcc's own idiom (23 339 destinations and 18 437 addends
/// in the sm_120 census, none odd) and encodes silently; an odd pair is refused
/// here (CUBIT_DISABLE_ERRATA keeps the escape hatch for RE tooling; decode stays
/// full-fidelity) -- in every form: with or without a carry-out predicate, the
/// carry-in form, a register or a uniform addend (second probe set, see
/// `imad_wide_pairs`).
fn check_imad_wide_odd_pair(insn: &Instruction, table: &IsaTable) -> Result<()> {
    if let Some((d, c, uc)) = imad_wide_pairs(insn, table) {
        if let Some(u) = uc.filter(|u| u % 2 == 1) {
            anyhow::bail!(
                "{:?}: IMAD.WIDE reads a uniform addend as the 64-bit uniform pair URc:URc+1 and an \
                 ODD pair base faults on sm_120 silicon (BUG-008, measured 2026-11-10 on RTX PRO 6000 \
                 Blackwell: `IMAD.WIDE.U32 R12, R6, R7, UR7` -> CUDA_ERROR_ILLEGAL_INSTRUCTION 715, the \
                 same kernel with UR6 stores pair(UR6:UR7) + a*b). Here c = UR{u} (pair UR{u}:UR{}). \
                 Use an even uniform register; CUBIT_DISABLE_ERRATA=1 assembles the word anyway (RE tooling).",
                insn.raw_text.trim(), u + 1
            );
        }
        if let Some(c) = c.filter(|c| c % 2 == 1) {
            anyhow::bail!(
                "{:?}: IMAD.WIDE reads c as the 64-bit register pair Rc:Rc+1 and an ODD pair base \
                 faults on sm_120 silicon (BUG-008, measured 2026-11-03 on RTX PRO 6000 Server \
                 Edition: `IMAD.WIDE.U32 R10, R4, R5, R7` -> CUDA_ERROR_ILLEGAL_INSTRUCTION 715, the \
                 same kernel with R6 stores pair(R6:R7) + a*b; 2026-11-10: the 5-operand spelling \
                 `IMAD.WIDE.U32 R12, PT, R0, 0x10000, R9` faults alike -- it is the same word -- and so \
                 do the forms with a carry-out predicate and with a carry-in). \
                 Here c = R{c} (pair R{c}:R{}). Use an even base register or c = RZ; \
                 CUBIT_DISABLE_ERRATA=1 assembles the word anyway (RE tooling).",
                insn.raw_text.trim(), c + 1
            );
        }
        if d % 2 == 1 {
            anyhow::bail!(
                "{:?}: IMAD.WIDE writes d as the 64-bit register pair Rd:Rd+1 and an ODD pair base \
                 faults on sm_120 silicon (BUG-008, measured 2026-11-10 on RTX PRO 6000 Blackwell: \
                 `IMAD.WIDE.U32 R13, PT, R0, 0x10000, R8` -> CUDA_ERROR_ILLEGAL_INSTRUCTION 715, the \
                 same kernel with R12 stores the product; with a carry-out predicate, in the carry-in \
                 form and with a uniform addend alike; nvcc: 23 339 destinations in the sm_120 \
                 census, none odd). Here the destination R{d} (pair R{d}:R{}) is odd. Use an even \
                 destination; CUBIT_DISABLE_ERRATA=1 assembles the word anyway (RE tooling).",
                insn.raw_text.trim(), d + 1
            );
        }
    }
    Ok(())
}

/// BUG-488 (silicon, sm_120): an operand that spans several registers starts on its own grid --
/// a pair on an even register, a quad on a multiple of four. Off the grid the word assembles,
/// disassembles and loads, and the kernel ends at its first launch with
/// CUDA_ERROR_ILLEGAL_INSTRUCTION (715) or a trap ("Misaligned Register", Xid 13).
///
/// Measured on live RTX PRO 6000 Blackwell (`sm_120`):
/// * 2026-11-10 (`tools/ra/align_probes_sm120_20261110.json`): 23/23 off-grid kernels trap 715,
///   15/15 on-grid controls pass.
/// * 2026-12-27 Probe-B (310 isolated kernels across 15 families + edge probes): establishes the
///   universal SM120 register-grid law --
///   - Every 64-bit register operand (`R` or `UR`, excluding `RZ=255` and `URZ`) traps 715 unless
///     `reg % 2 == 0`: `LDG`/`STG`/`LD`/`ST`/`LDL`/`STL`/`LDS`/`STS`/`LDC`/`LDCU` `.64`,
///     `LDSM`/`STSM` with exact matrix width 2 (`ldsm_stsm_width == 2`), `ATOMG`/`ATOM`/`ATOMS`/
///     `REDG`/`LDGMC` 64-bit forms, `desc[URn]`, `[Rn.64]`, ARURI `[Rn.U32+URm]` (`URm`),
///     ARURI64 `[Rn.64+URm]` (BOTH `Rn` and `URm`), suffix-less `.E` global/generic `[Rn]` (`Rn`)
///     and `[Rn+URm]` (`URm`), bare `CS2R` / `CS2UR`, `MOV64IUR`, `LEPC`, `SYNCS.EXCH.64`
///     (`URd`/`URsrc`), `BMOV.64`, `IADD.64`, `UIADD3.64`, `UIMAD.WIDE` (`URd`/`URc`),
///     `IMNMX`/`UIMNMX` `.64`/`.S64`/`.U64`, `DADD`/`DMUL`/`DFMA`/`DSETP`, `FRND.F64`,
///     `MOV`/`UMOV`/`SEL`/`USEL` `.64`, `ISETP`/`UISETP` `.S64`/`.U64`, and the 64-bit operand
///     side(s) of `F2F`/`F2I`/`I2F`.
///   - Every 128-bit quad operand (`R` or `UR`, excluding `RZ=255` and `URZ`) traps 715 unless
///     `reg % 4 == 0`: `.128` memory loads/stores, BOTH quad operands of `LDG.E.256`/`STG.E.256`
///     (`%4`, NOT `%8`), `LDCU.128`, `LDSM`/`STSM` with `ldsm_stsm_width >= 4` (including
///     `LDSM.8.MT1616.2` = 4 regs), and 128-bit atomics/reductions/`LDGMC`.
///   - `LDCU.256` (`A111`, `0xdac`) traps 715 / Xid 13 on `sm_120` even with aligned registers and
///     is refused directly here as well as in `check_ldcu256_sm120_erratum`.
///   - Every 32-bit operand on wide/mixed instructions (`CS2R.32`, `CS2UR.32`, `UIMAD.WIDE` `URa`/
///     `URb`, `F2F`/`F2I`/`I2F` 32-bit side, `FRND` non-`F64`, `[Rn.U32+URm]` `Rn.U32`, suffix-less
///     `.E` `[Rn+URm]` 32-bit offset `Rn`, smem/lmem 32-bit address registers/offsets,
///     `STSM`/`LDSM` width 1) and `RZ`/`URZ` are confirmed allowed (`rc=0`).
///   - Bonus silicon finding: `ATOMG.E.ADD.S64`, `ATOM.E.ADD.S64`, and `REDG.E.ADD.S64` trap 715
///     even on aligned registers (64-bit integer atomic add uses sign-agnostic `.ADD.64`; `.S64`
///     is legal on `.MAX.S64`/`.MIN.S64`).
///   - Wide `IMAD.WIDE` pairs remain refused by `check_imad_wide_odd_pair` (BUG-008).
///
/// The guard refuses and never rewrites. `CUBIT_ALLOW_OFF_GRID=1` assembles the word anyway --
/// for a generator of probes that measures this very fault -- and so does `CUBIT_DISABLE_ERRATA=1`.
/// sm_120 only: sm_103a has its own, stricter law (`check_wide_mem_reg_align_sm103`).
///
/// **Where it runs: in `cubit asm`, on the instructions of a KERNEL** (the three assembly paths
/// of the command call it in front of `encode_instruction`). It is not part of the errata
/// battery of `encode_instruction` itself: the word-level encoder stays the full-fidelity
/// inverse of the decoder -- a measured table row is re-assembled with every register number
/// its field can hold, and `cubit encode` / `asm-text` assemble single words for table work.
/// What must not happen is a kernel FILE that faults at launch.
pub fn check_register_grid_sm120(insn: &Instruction, table: &IsaTable) -> Result<()> {
    if table.target_sm() != 120
        || env_os_gated("CUBIT_ALLOW_OFF_GRID").is_some()
        || !errata_enabled()
    {
        return Ok(());
    }
    let op = insn.opcode.as_str();
    let mods = crate::table::extract_mod_group(&insn.raw_text);
    let has = |m: &str| mods.split(',').any(|x| x == m);
    let refuse = |what: &str, reg: String, grid: u8| -> anyhow::Error {
        anyhow::anyhow!(
            "{:?}: {what} {reg} is off its register grid -- a {} starts on {} -- and the word faults at \
             the first launch on sm_120 silicon (BUG-488: CUDA_ERROR_ILLEGAL_INSTRUCTION 715 on RTX PRO \
             6000 Blackwell, 23/23 2026-11-10 + 174/174 Probe-B off-grid kernels; the vendor's assembler \
             emits none). CUBIT_ALLOW_OFF_GRID=1 assembles the word anyway (probe generators).",
            insn.raw_text.trim(),
            if grid == 4 { "128-bit quad" } else { "64-bit pair" },
            if grid == 4 { "a multiple of four" } else { "an even register" },
        )
    };
    let check_reg = |what: &str, opnd: &Operand, grid: u8| -> Result<()> {
        if let Operand::Reg { num, .. } = opnd {
            if *num != 255 && num % grid != 0 {
                return Err(refuse(what, format!("R{num}"), grid));
            }
        }
        Ok(())
    };
    let check_ureg = |what: &str, opnd: &Operand, grid: u8| -> Result<()> {
        if let Operand::UReg { num, is_zero: false, .. } = opnd {
            if *num != 255 && num % grid != 0 {
                return Err(refuse(what, format!("UR{num}"), grid));
            }
        }
        Ok(())
    };
    let check_any_reg = |what: &str, opnd: &Operand, grid: u8| -> Result<()> {
        check_reg(what, opnd, grid)?;
        check_ureg(what, opnd, grid)
    };

    // 1. Descriptor & global/generic 64-bit address alignment (LDG/STG/LD/ST/ATOMG/REDG/ATOM/LDGMC).
    //    32-bit smem/lmem addressing (LDS/STS/LDL/STL/ATOMS/SYNCS/LDSM/STSM) allows odd offsets.
    //    Note: URZ parses/decodes to 255 in Desc::ur_idx and Addr::ur_reg (real UR63 is 63, odd).
    if matches!(op, "LDG" | "STG" | "LD" | "ST" | "ATOMG" | "REDG" | "ATOM" | "LDGMC") {
        for o in &insn.operands {
            match o {
                Operand::Desc { ur_idx, base_reg, base_reg_suffix, .. } => {
                    if *ur_idx != 255 && ur_idx % 2 == 1 {
                        return Err(refuse("the descriptor uniform pair on", format!("UR{ur_idx}"), 2));
                    }
                    if base_reg_suffix.as_deref().is_some_and(|s| s.contains("64")) {
                        if let Some(b) = base_reg {
                            if *b != 255 && b % 2 == 1 {
                                return Err(refuse("the address pair on", format!("R{b}"), 2));
                            }
                        }
                    }
                }
                Operand::Addr { base_reg, base_reg_suffix, ur_reg, .. } => {
                    if let Some(sfx) = base_reg_suffix.as_deref() {
                        if sfx.contains("64") {
                            // ARI [Rn.64] or ARURI64 [Rn.64+URm]: BOTH Rn and URm are 64-bit pairs.
                            if let Some(b) = base_reg {
                                if *b != 255 && b % 2 == 1 {
                                    return Err(refuse("the address pair on", format!("R{b}"), 2));
                                }
                            }
                            if let Some(u) = ur_reg {
                                if *u != 255 && u % 2 == 1 {
                                    return Err(refuse("the uniform address offset pair on", format!("UR{u}"), 2));
                                }
                            }
                        } else if sfx.contains("U32") {
                            // ARURI [Rn.U32+URm]: URm is a 64-bit base pair; Rn.U32 is 32-bit (allowed odd).
                            if let Some(u) = ur_reg {
                                if *u != 255 && u % 2 == 1 {
                                    return Err(refuse("the uniform address base pair on", format!("UR{u}"), 2));
                                }
                            }
                        }
                    } else if has("E") {
                        // Suffix-less `.E` addressing on global/generic ops:
                        //   - `[Rn+URm]` (ur_reg = Some(u)): URm is the 64-bit base pair;
                        //     suffix-less Rn is a 32-bit offset (kept unconstrained).
                        //   - `[Rn]` (ur_reg = None): Rn is a 64-bit global address pair.
                        if let Some(u) = ur_reg {
                            if *u != 255 && u % 2 == 1 {
                                return Err(refuse("the uniform address base pair on", format!("UR{u}"), 2));
                            }
                        } else if let Some(b) = base_reg {
                            if *b != 255 && b % 2 == 1 {
                                return Err(refuse("the address pair on", format!("R{b}"), 2));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 2. Bonus SM120 silicon Trap-715 check: .ADD.S64 on ATOMG/ATOM/REDG traps even on aligned regs.
    if matches!(op, "ATOMG" | "ATOM" | "REDG") && has("ADD") && has("S64") {
        anyhow::bail!(
            "{:?}: {op}.*.ADD.S64 traps CUDA_ERROR_ILLEGAL_INSTRUCTION (715) on sm_120 silicon even \
             with aligned registers (BUG-488 / Probe-B, RTX PRO 6000 Blackwell): use .ADD.64 for \
             64-bit integer atomic add; .S64 is only valid on .MAX.S64/.MIN.S64. \
             CUBIT_ALLOW_OFF_GRID=1 assembles the word anyway (probe generators).",
            insn.raw_text.trim()
        );
    }

    // 3. Data / destination / source register grid alignment (%2 for pairs, %4 for quads).
    match op {
        "LDG" | "STG" => {
            let grid = if has("256") || has("128") {
                4
            } else if has("64") {
                2
            } else {
                0
            };
            if grid > 0 {
                let what = if op == "STG" { "the data register" } else { "the destination register" };
                for o in &insn.operands {
                    check_reg(what, o, grid)?;
                }
            }
        }
        "LD" | "ST" | "LDL" | "STL" | "LDS" | "STS" => {
            let grid = if has("128") {
                4
            } else if has("64") {
                2
            } else {
                0
            };
            if grid > 0 {
                let what = if matches!(op, "ST" | "STL" | "STS") {
                    "the data register"
                } else {
                    "the destination register"
                };
                for o in &insn.operands {
                    check_reg(what, o, grid)?;
                }
            }
        }
        "LDC" => {
            if has("64") {
                for o in &insn.operands {
                    check_reg("the destination register", o, 2)?;
                }
            }
        }
        "LDCU" => {
            if has("256") {
                anyhow::bail!(
                    "{:?}: LDCU.256 (0xdac) is SILICON-ILLEGAL on sm_120 (A111 / BUG-488: GB202GL \
                     traps CUDA_ERROR_ILLEGAL_INSTRUCTION (715) / Xid 13 even with aligned \
                     registers; decode and printing remain intact for reverse engineering). Use \
                     LDCU.128 (0x77ac) on sm_120 instead. CUBIT_ALLOW_OFF_GRID=1 lifts this grid \
                     check (CUBIT_DISABLE_ERRATA=1 also lifts the word-level encoder guard).",
                    insn.raw_text.trim()
                );
            } else if has("128") {
                for o in &insn.operands {
                    check_ureg("the uniform destination quad on", o, 4)?;
                }
            } else if has("64") {
                for o in &insn.operands {
                    check_ureg("the uniform destination pair on", o, 2)?;
                }
            }
        }
        "LDSM" | "STSM" => {
            let w = crate::scheduling_pass::ldsm_stsm_width(insn);
            let grid = if w >= 4 {
                4
            } else if w == 2 {
                2
            } else {
                0
            };
            if grid > 0 {
                let what = if op == "STSM" { "the data register" } else { "the destination register" };
                for o in &insn.operands {
                    check_reg(what, o, grid)?;
                }
            }
        }
        "ATOMG" | "ATOM" | "ATOMS" | "REDG" | "LDGMC" => {
            let grid = if has("128") || has("F32x4") || has("F16x8") || has("BF16x8") {
                4
            } else if has("64")
                || has("S64")
                || has("U64")
                || has("F64")
                || has("F32x2")
                || has("F16x4")
                || has("BF16x4")
            {
                2
            } else {
                0
            };
            if grid > 0 {
                let what = if op == "REDG" {
                    "the data register"
                } else if op == "LDGMC" {
                    "the destination register"
                } else {
                    "the atomic register"
                };
                for o in &insn.operands {
                    check_reg(what, o, grid)?;
                }
            }
        }
        "CS2R" => {
            if !has("32") {
                for o in &insn.operands {
                    check_reg("the destination register", o, 2)?;
                }
            }
        }
        "CS2UR" => {
            if !has("32") {
                for o in &insn.operands {
                    check_ureg("the uniform destination pair on", o, 2)?;
                }
            }
        }
        "MOV64IUR" | "LEPC" => {
            for o in &insn.operands {
                check_reg("the destination register", o, 2)?;
            }
        }
        "SYNCS" => {
            if has("EXCH") && has("64") {
                // Address [URa] is Operand::Addr (32-bit smem offset, allowed odd);
                // only URd and URsrc are Operand::UReg (64-bit pairs).
                for o in &insn.operands {
                    check_ureg("a uniform pair of SYNCS.EXCH.64 on", o, 2)?;
                }
            }
        }
        "BMOV" => {
            if has("64") {
                for o in &insn.operands {
                    check_ureg("a uniform pair of BMOV.64 on", o, 2)?;
                }
            }
        }
        "IADD" => {
            if has("64") {
                for o in &insn.operands {
                    check_any_reg("a pair of IADD.64 on", o, 2)?;
                }
            }
        }
        "UIADD3" => {
            if has("64") {
                for o in &insn.operands {
                    check_ureg("a uniform pair of UIADD3.64 on", o, 2)?;
                }
            }
        }
        "UIMAD" => {
            if has("WIDE") {
                if let Some(dst) = insn.operands.first() {
                    check_ureg("the uniform destination pair of UIMAD.WIDE on", dst, 2)?;
                }
                // Non-predicate sources: [URa, URb/imm, URc]. URa and URb are 32-bit
                // multiplicands (allowed odd); URc (the 3rd source) is a 64-bit addend pair.
                let srcs: Vec<&Operand> = insn.operands[1..]
                    .iter()
                    .filter(|o| !matches!(o, Operand::Pred { .. } | Operand::UPred { .. }))
                    .collect();
                if srcs.len() >= 3 {
                    check_ureg("the uniform addend pair of UIMAD.WIDE on", srcs[srcs.len() - 1], 2)?;
                }
            }
        }
        "IMNMX" | "UIMNMX" => {
            if has("64") || has("S64") || has("U64") {
                for o in &insn.operands {
                    check_any_reg("a 64-bit pair on", o, 2)?;
                }
            }
        }
        "DADD" | "DMUL" | "DFMA" | "DSETP" => {
            for o in &insn.operands {
                check_any_reg("an FP64 pair on", o, 2)?;
            }
        }
        "FRND" => {
            if has("F64") {
                for o in &insn.operands {
                    check_any_reg("an FP64 pair on", o, 2)?;
                }
            }
        }
        "MOV" | "UMOV" | "SEL" | "USEL" => {
            if has("64") {
                for o in &insn.operands {
                    check_any_reg("a 64-bit pair on", o, 2)?;
                }
            }
        }
        "ISETP" | "UISETP" => {
            if has("S64") || has("U64") {
                for o in &insn.operands {
                    check_any_reg("a 64-bit comparison pair on", o, 2)?;
                }
            }
        }
        "F2F" | "F2I" | "I2F" => {
            let (dst_64, src_64) = match op {
                "F2F" => {
                    let ftypes: Vec<&str> = insn
                        .modifiers
                        .iter()
                        .map(String::as_str)
                        .filter(|m| {
                            matches!(
                                *m,
                                ".F64" | ".F32" | ".F16" | ".BF16" | ".TF32"
                                    | ".E4M3" | ".E5M2" | ".E2M1" | ".E2M3" | ".E3M2" | ".E3M4"
                            )
                        })
                        .collect();
                    match ftypes.as_slice() {
                        [dst_t, src_t, ..] => (*dst_t == ".F64", *src_t == ".F64"),
                        [t] => (*t == ".F64", *t == ".F64"),
                        [] => (false, false),
                    }
                }
                // F2I: integer type is always dst (default S32), float type is always src (default F32).
                "F2I" => (has("S64") || has("U64"), has("F64")),
                // I2F: float type is always dst (default F32), integer type is always src (default S32).
                "I2F" => (has("F64"), has("S64") || has("U64")),
                _ => unreachable!(),
            };
            if dst_64 {
                if let Some(dst) = insn.operands.first() {
                    check_any_reg("the 64-bit destination pair on", dst, 2)?;
                }
            }
            if src_64 {
                if let Some(src) = insn.operands.get(1) {
                    check_any_reg("the 64-bit source pair on", src, 2)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// BUG-080 (historical 2026-08-22 encoder refusal of guarded non-EL memory
// atomics on sm_103a — retired 2026-12-06, A88):
// Live B300 sm_103a silicon sweeps (512 unique probe kernels x {1x32, 8x256,
// 148x256} x 4 reps = 6,144 launches, 81.85M thread-executions, 512/512
// compute-sanitizer memcheck 0 errors, 0 new Xids) proved that guarded non-EL
// ATOM/ATOMS/ATOMG/RED/REDG are NOT broken on sm_103a:
//   * 401/401 PASS (0 bad bits) at >= 13 effective cycles (no-Y on S12..S15),
//     including an exact register-for-register replica of the 2026-08-22
//     `x_atomt_d1h` `@P2 ATOMG.E.ADD.STRONG.GPU PT, R22, desc[UR20][R34.64], R44`;
//   * 111/111 FAIL (stale-predicate read, incl. partial writes at 12 cycles)
//     at <= 12 effective cycles — establishing that the 2026-08-22 failure was
//     pre-K4-L sub-13-cycle guard timing (K4-L L6-1: defaults.guard = 13) plus
//     undefined Y=1 on S12..S15 (K4-L L5-2 / TABLES_opex_8 0x1c..0x1f),
//     corroborated by 997 guarded non-EL atomics in shipping CUDA 13.3 sm_103
//     libraries.
//
// Preserved safety guards (UNCHANGED):
//   * `@UPn` on vector-datapath ATOM*/RED* -> refused by A16 predicate-bank mismatch;
//   * odd 64-bit `desc[UR][Rn.64]` base -> refused by BUG-078;
//   * invalid predicate literals P7/P8+ -> refused by BUG-004;
//   * `dep_stall` (`defaults.guard = 13`) and `flag_rule` (`Y=0` on S12..S15 and
//     `guard_sm103a_carry_yield`) enforce >= 13 cycles and no-Y;
//   * `ptx_lower::lower_atomic` remains fail-closed on guarded PTX atomics.

fn check_imnmx_sm103_erratum(insn: &Instruction, table: &IsaTable) -> Result<()> {
    if insn.opcode != "IMNMX" {
        return Ok(());
    }
    if table.target_sm() != 103 {
        return Ok(());
    }
    anyhow::bail!(
        "IMNMX (consumer min/max with predicate outputs) is SILICON-ILLEGAL on sm_103a          (BUG-059; B300 m48 probes P1-P3: CUDA_ERROR_ILLEGAL_INSTRUCTION for the exact          era bytes, guard-forced-PT variants included; P5: pred-output VIMNMX also illegal;          ptxas emits VIMNMX.U32 for 32-bit and UISETP+USEL for 64-bit instead). The table          row is decode-only for reverse engineering; port the text (VIMNMX.U32 + explicit          ISETP predicate materialization) instead of assembling era IMNMX words."
    )
}

/// Fail-closed SM120 silicon trap guard for `LDCU.256` (`0xdac`, A111):
/// live GB202GL / RTX PRO 6000 Blackwell silicon traps `CUDA_ERROR_ILLEGAL_INSTRUCTION (715)`
/// and `Xid 13` on `LDCU.256`. Keep decode & print intact for RE while refusing assembly on
/// `sm_120` (recommend `LDCU.128 (0x77ac)`). `sm_121a` stays allowed.
fn check_ldcu256_sm120_erratum(insn: &Instruction, table: &IsaTable) -> Result<()> {
    if table.target_sm() != 120 || insn.opcode != "LDCU" {
        return Ok(());
    }
    let mods = crate::table::extract_mod_group(&insn.raw_text);
    if !mods.split(',').any(|m| m == "256") {
        return Ok(());
    }
    anyhow::bail!(
        "LDCU.256 (0xdac) is SILICON-ILLEGAL on sm_120 (GB202GL traps \
         CUDA_ERROR_ILLEGAL_INSTRUCTION (715) / Xid 13; decode and printing remain intact for \
         reverse engineering). Use LDCU.128 (0x77ac) on sm_120 instead."
    )
}

/// BUG-088 (silicon, B300/sm_103a; from the b12-full-2
/// preflight, extended into a full probe matrix 2026-08-22): wide
/// const/shared-memory accesses enforce DESTINATION/DATA register alignment
/// laws that the encoder previously accepted silently -- the assembled word
/// then traps CUDA_ERROR_ILLEGAL_INSTRUCTION at execution (same fail-closed
/// doctrine as the BUG-060/076/077/078 family).
///
/// Probe matrix (measured on B300;
/// krunp on B300, 2-3 replications, deterministic across epochs):
///   LDC.64 dest R (cAI imm and cARI register-offset forms): ODD Rn ->
///     II (R53/R201), even OK, RZ(255) exempt. Plain 32-bit LDC unconstrained.
///   LDCU.64 dest UR: ODD URn -> II (UR5/UR61 -- REAL UR63 traps too),
///     even OK, URZ exempt.
///   LDS.64 dest / STS.64 data R: ODD -> II (R5/R201), even OK, RZ exempt.
///   LDS.128 dest / STS.128 data R:
///     - Unscaled `[R]`, `[R+imm]`, `[UR]`, `[UR+imm]`, `[R+UR+imm]` (100% of
///       shipping CUDA 13.3 sm_103 code): legal iff RZ or (Rn%4==0 && Rn<=248).
///       62/62 live sm_103a silicon probes PASS across R36..R248 (0 bad bits,
///       0 sentinel clobbers, 0 memcheck errors) alongside 16,863 native sm_103
///       CUDA 13.3 odd-quad >= 44 instructions; Rn%4!=0 traps everywhere, and
///       R252..R255 overlaps the top-2 shadow registers (R253..R254, BUG-075)
///       and RZ (R255).
///     - Scaled `.X4`/`.X8`/`.X16` address forms: conservative 2026-08-22 law
///       preserved (`Rn%8==0 || (Rn<44 && Rn%4==0)`), keeping `STS.128
///       [R5.X16+0x10], R204` fail-closed.
///   LDC.128 R-form: the 088 campaign's "NO constraint observed" conclusion is
///     VACUOUS (BUG-135): those probes ran width-dropped plain-LDC words (the
///     era encoder silently dropped .128 pre-BUG-132). nvdisasm renders
///     R-domain width codes 2/3 as LDC.INVALID6/INVALID7 on sm_103a and
///     sm_120a alike -- no R-domain LDC.128 encoding exists. Authoring
///     `LDC.128 R...` now fails closed in verify_mod_group_retained (BUG-132;
///     no table row expresses the combination), so this guard never sees it.
///     Write 2x LDC.64 instead. Left deliberately UNGUARDED here only as a
///     documented non-statement; the hard reject lives in the 132 check.
///
/// Era corpus (rt98_ref.s103) carries exactly ONE word that now fails
/// closed: `STS.128 [R5.X16+0x10], R204` in KernelA (R204 = quad 51, odd,
/// >=11). The verbatim era shape traps II on silicon when executed; nothing
/// > observed it because the site is on a dead path at runtime. Encoder census
/// > delta = 1 documented slot (errs 21 -> 22), decode untouched.
/// > Scoped to target_sm()==103 (no sm120 silicon evidence);
/// > CUBIT_DISABLE_ERRATA unlocks for analysis, like the rest of the battery.
fn check_wide_mem_reg_align_sm103(insn: &Instruction, table: &IsaTable) -> Result<()> {
    if table.target_sm() != 103 {
        return Ok(());
    }
    match insn.opcode.as_str() {
        "LDC" | "LDCU" | "LDS" | "STS" => {}
        _ => return Ok(()),
    }
    let mods = crate::table::extract_mod_group(&insn.raw_text);
    let w64 = mods.split(',').any(|m| m == "64");
    let w128 = mods.split(',').any(|m| m == "128");
    if !w64 && !w128 {
        return Ok(());
    }
    // The constrained register is the R-domain destination (LDC/LDS) or the
    // data source (STS); for LDCU the uniform destination. Address registers
    // live inside Addr/ConstMem/Desc operands, so the first Reg/UReg operand
    // IS the data register.
    if insn.opcode == "LDCU" {
        if !w64 {
            return Ok(());
        }
        if let Some((num, is_zero)) = insn.operands.iter().find_map(|o| match o {
            Operand::UReg { num, is_zero, .. } => Some((*num, *is_zero)),
            _ => None,
        }) {
            if !is_zero && num % 2 == 1 {
                anyhow::bail!(
                    "LDCU.64 uniform destination UR{} is ODD -- SILICON-ILLEGAL on sm_103a                     (BUG-088; B300 krunp matrix 2026-08-22: odd URn -> CUDA_ERROR_ILLEGAL_INSTRUCTION                     deterministically (UR5/UR61; note REAL UR63 traps -- only the URZ zero-constant                     encoding is exempt); even URn executes. Renumber to an even UR (RA pin) instead                     of assembling the odd-dest word; the real-constant URZ stays legal; decode                     stays full-fidelity for RE."
                    , num
                );
            }
        }
        return Ok(());
    }
    let Some(num) = insn.operands.iter().find_map(|o| match o {
        Operand::Reg { num, .. } => Some(*num),
        _ => None,
    }) else {
        return Ok(());
    };
    if num == 255 {
        return Ok(()); // RZ zero-constant encoding: silicon-exempt (probed).
    }
    if w64 && num % 2 == 1 {
        anyhow::bail!(
            "{}.64 data/destination register R{} is ODD -- SILICON-ILLEGAL on sm_103a             (BUG-088; B300 krunp matrix 2026-08-22: odd Rn -> CUDA_ERROR_ILLEGAL_INSTRUCTION             deterministically for LDC.64 dest (cAI and cARI forms alike) and LDS.64 dest /             STS.64 data; even Rn executes, RZ is exempt). Renumber to an even register (RA             pin) instead of assembling the odd-register word; decode stays full-fidelity for RE."
            , insn.opcode, num
        );
    }
    if w128 && insn.opcode != "LDC" {
        let has_scaled_addr = insn.operands.iter().any(|o| {
            matches!(
                o,
                Operand::Addr {
                    base_reg_suffix: Some(s),
                    ..
                } if s.starts_with('X') || s.starts_with(".X")
            )
        });
        let legal128 = if has_scaled_addr {
            num % 8 == 0 || (num < 44 && num % 4 == 0)
        } else {
            num % 4 == 0 && num <= 248
        };
        if !legal128 {
            anyhow::bail!(
                "{}.128 data/destination register R{} violates the sm_103a alignment law \
                 -- SILICON-ILLEGAL (BUG-088; unscaled forms legal iff RZ or (Rn%4==0 && Rn<=248) \
                 [62/62 sm_103a silicon probes & 16,863 CUDA 13.3 words; R252..R255 overlaps \
                 BUG-075 shadow R253..R254 & RZ]; scaled .X4/.X8/.X16 forms keep the conservative \
                 2026-08-22 law Rn%8==0 || (Rn<44 && Rn%4==0); Rn%4!=0 traps everywhere). \
                 Renumber (RA pin) instead of assembling the word. LDC.128 R-form is NOT under \
                 this guard -- it is rejected upstream (BUG-135). Decode stays full-fidelity for RE.",
                insn.opcode,
                num
            );
        }
    }
    Ok(())
}

/// BUG-178: symbolic float constants admitted through a baked-immediate row
/// (f32 bit patterns; glyph law of BUG-177: sign bit + quiet bit 22).
/// Returns None for identifiers that are not recognised float symbols.
fn fp_symbol_bits(name: &str) -> Option<u32> {
    if name.eq_ignore_ascii_case("QNAN") || name.eq_ignore_ascii_case("+QNAN") {
        Some(0x7FC0_0000)
    } else if name.eq_ignore_ascii_case("-QNAN") {
        Some(0xFFC0_0000)
    } else if name.eq_ignore_ascii_case("SNAN") || name.eq_ignore_ascii_case("+SNAN") {
        Some(0x7F80_0000)
    } else if name.eq_ignore_ascii_case("-SNAN") {
        Some(0xFF80_0000)
    } else {
        None
    }
}

/// BUG-178 gate (see call-site comment): a Label operand riding a row that
/// owns no field for its token (the constant lives in and_base, "baked-imm
/// row") must be a recognised float symbol equal to the baked value; anything
/// else is a silent fabrication and refuses. Tokens owned by a LblPat field
/// (descriptor label patterns) are legitimate; tokens with an ordinary imm
/// field degrade Label->0 — a separate legacy lane tracked as the 183-kand,
/// deliberately out of scope here.
fn check_label_baked_symbol(insn: &Instruction, entry: &crate::table::ModGroupEntry) -> Result<()> {
    // Fidelity-probe oracle: `cubit disassemble` sets CUBIT_FIT_LINT=allow so
    // its re-encode probes can MEASURE exactly this loss and print it as
    // !rsd[..] (doctrine of the BUG-140 lint channel, main.rs "The probes
    // need the legacy lossy payload: oracle mode"). Byte production stays
    // gated in the default (Hard) mode.
    if matches!(fit_lint_mode(), FitLintMode::Allow) {
        return Ok(());
    }
    for (idx, op) in insn.operands.iter().enumerate() {
        let Operand::Label(name) = op else { continue };
        let tok = idx as i32 + 1;
        let mut has_lbl = false;
        let mut has_field = false;
        for f in &entry.fields {
            if f.token_idx == tok {
                has_field = true;
                if matches!(f.extraction, Extraction::LblPat(_)) {
                    has_lbl = true;
                }
            }
        }
        if has_lbl || has_field {
            continue;
        }
        // Descriptor-pattern labels (desc[/gdesc[/tmem[/idesc[/tdesc[) are
        // the LblPat domain by construction: the parser keeps them as Labels
        // and the encoder's LblPat scrapers dual-read Desc|Label (tc5 crop).
        // A desc-pattern token without a field is the harvested ALARM-baked
        // descriptor lane the bug103/105 guard-law goldens pin — out of
        // scope here (see report 178 sec.5, candidate 184).
        if ["desc[", "gdesc[", "tmem[", "idesc[", "tdesc["]
            .iter()
            .any(|pfx| name.starts_with(pfx))
        {
            continue;
        }
        // Vendor-legit system symbols anchored in the corpus (hexdb census,
        // iter85): they are the ONLY spelling for their operand on these op
        // families — the baked constant IS the symbol, admission is exact by
        // construction. Scoped per opcode so `FSEL .., PR` still refuses.
        let system_symbol = match insn.opcode.as_str() {
            "P2R" | "R2P" => name == "PR",
            "UP2UR" | "UR2UP" => name == "UPR",
            "RPCMOV" => name.eq_ignore_ascii_case("Rpc.LO"),
            // BMOV.64's first operand is the special register ATEXIT_PC (nvdisasm 13.1 on the
            // four targets, T-11 2026-11-06); the row carries the token without a field
            "BMOV" => name == "ATEXIT_PC" && insn.opcode_full.starts_with("BMOV.64"),
            _ => false,
        };
        if system_symbol {
            continue;
        }
        let baked = (entry.and_base >> 32) as u32;
        match fp_symbol_bits(name) {
            Some(bits) if bits == baked => {} // admitted: row carries exactly this constant
            Some(bits) => anyhow::bail!(
                "{:?}: symbolic immediate {name:?} is not encodable on `{}` key `{}`: \
                 the row carries BAKED f32 constant 0x{baked:08x} on [32:64), not 0x{bits:08x} \
                 (BUG-178; pre-fix the encoder silently emitted the baked word and the \
                 requested constant was lost). Use the numeric hex-float form 0x{bits:08x}F \
                 (rides the FI row) or treat the constant as a table gap.",
                insn.raw_text.trim(),
                insn.opcode_full,
                insn.key
            ),
            None => anyhow::bail!(
                "{:?}: unresolved identifier {name:?} on operand {} of `{}` key `{}`: \
                 the winning row carries a BAKED immediate and has no imm field — encoding \
                 would silently fabricate the baked constant (BUG-178). Only the float \
                 constants QNAN/+QNAN/-QNAN/SNAN/+SNAN/-SNAN are admitted symbolically, \
                 and only when they equal the row's baked value; numeric immediates use \
                 the 0x<8-hex>F form.",
                insn.raw_text.trim(),
                idx + 1,
                insn.opcode_full,
                insn.key
            ),
        }
    }
    Ok(())
}

fn check_sm120_brxu_offset(offset: i128) -> Result<()> {
    if offset % 4 != 0 {
        anyhow::bail!("SM120 BRXU byte offset must be a multiple of 4");
    }
    if !(-(1i128 << 57)..=(1i128 << 57) - 4).contains(&offset) {
        anyhow::bail!("SM120 BRXU offset is outside the signed 58-bit byte range");
    }
    Ok(())
}

/// Encode a parsed instruction using the per-modifier-group table.
pub fn encode_instruction(insn: &Instruction, table: &IsaTable) -> Result<u128> {
    if table.target_sm() == 120 {
        crate::scheduling::validate_sm120_control(&insn.ctrl)?;
    }
    // BUG-091 (fail-closed): an unresolved label operand on a branch op must
    // never be encoded. The parser resolves defined labels to BranchTarget;
    // whatever reaches here as Operand::Label has no definition in scope and
    // used to degrade into the immediate path, silently emitting a bogus
    // target. Refuse with full context instead (render-level IR stays
    // lenient -- the check fires only at byte production).
    // b9 phase-3 #7: WARPSYNC.COLLECTIVE carries a label operand like any
    // branch; without this the unresolved label silently encoded a 0 target.
    static BRANCH_OPS: &[&str] = &[
        "BRA", "BSSY", "CALL", "JMP", "RET", "BRX", "BRXU", "WARPSYNC", "LEPC",
    ];
    if BRANCH_OPS.contains(&insn.opcode.as_str()) {
        if let Some(bad) = insn.operands.iter().find_map(|op| match op {
            crate::ir::Operand::Label(name) => Some(name.clone()),
            _ => None,
        }) {
            anyhow::bail!(
                "unresolved branch label {:?} on {} at addr 0x{:x} -- label has no                  definition in this input (BUG-091; nvdisasm `.L_x_N` definitions and                  the backtick-paren form are supported since the fix)",
                bad, insn.opcode_full, insn.addr);
        }
    }
    // The legacy one-target spelling denotes an absolute code address. On
    // SM120 lower it to the ordinary register-plus-offset form BEFORE lookup:
    // old BRXU_II harvest fields overlap the register byte and carry baked
    // sign bits, so a later target fixup cannot repair the selected word.
    // NVIDIA ptxas's brx.idx.uni lowering establishes PC + 16 + UR + offset.
    // Only this shorthand is normalized; native two-operand instructions and
    // other architectures do not enter this lowering.
    if table.target_sm() == 120
        && insn.opcode == "BRXU"
        && insn.opcode_full == "BRXU"
        && insn.modifiers.is_empty()
        && insn.operands.len() == 1
    {
        let target = match &insn.operands[0] {
            Operand::Imm32(value) => Some(*value as i128),
            Operand::Imm64(value) => Some(*value as i128),
            Operand::BranchTarget(value) => Some(*value as i128),
            _ => None,
        };
        if let Some(target) = target {
            if target < 0 {
                anyhow::bail!("BRXU absolute target must be a nonnegative code address");
            }
            let offset = target - insn.addr as i128 - 16;
            check_sm120_brxu_offset(offset)?;
            let mut normalized = insn.clone();
            normalized.operands = vec![
                Operand::UReg {
                    num: 255, neg: false, abs: false, inv: false,
                    reuse: false, is_zero: true,
                },
                Operand::Imm32(offset as i64),
            ];
            normalized.key.clear();
            // (the inner error stays in the message: `anyhow::Context` would hide e.g. the A16
            // predicate-bank refusal behind this note in `to_string()`)
            return encode_instruction_inner(&normalized, table, true).map_err(|e| {
                anyhow::anyhow!("{e} (while encoding the legacy BRXU absolute target as URZ plus a PC-relative offset)")
            });
        }
    }
    // The canonical BRXU operand is a signed byte offset with two implicit
    // low zero bits. Branch immediates bypass the generic table fit check,
    // so validate this family explicitly before a shift can discard bits.
    if table.target_sm() == 120 && insn.opcode == "BRXU" && insn.operands.len() == 2 {
        let offset = match &insn.operands[1] {
            Operand::Imm32(value) => Some(*value as i128),
            Operand::Imm64(value) => Some(*value as i128),
            Operand::BranchTarget(value) => Some(*value as i128),
            _ => None,
        };
        if let Some(offset) = offset {
            check_sm120_brxu_offset(offset)?;
        }
    }
    // BUG-184: LEPC target shape/range gate (always-on like the 091 gate
    // above -- protects byte production; pre-fix the same surfaces silently
    // emitted the baked v=0 word).
    check_lepc_target(insn)?;
    // BUG-454: era-frozen REDG.EL desc+PT text. The canonical graft 4ee8431
    // replaced the fabricated x2 P_dARI rows with the vendor-true plain
    // ARURI rows (era desc+PT was the era decoder's fabrication; vendor x4
    // prints [Rn.U32+URm(+0xoff)], Rv -- arb454 gated x4 AGREE EVERY). The
    // frozen chain inputs (md5 9962e535) still spell the era glyph, so map
    // the operand shape onto the ARURI truth and let the ordinary chain
    // resolve it -- but ONLY as a fallback after the legacy chain failed:
    // pipeline-era tables (tb_i82p3) legitimately keep the era desc rows and
    // must mint them on the old path. Fail-closed shape: exactly [PT sink,
    // Desc{base}, Reg] on REDG.*.EL.* ops (non-sink preds and descriptor
    // classes that still own dARI rows keep the legacy path and legacy
    // errors; the fallback reports the ORIGINAL chain error on double-fail).
    // The PT sink writes the pinch window's pinned value on the donor row
    // (mints verified lo96-exact vs the frozen corpus words, MINT454-pack).
    let legacy = encode_instruction_inner(insn, table, true);
    match legacy {
        Ok(_) => legacy,
        Err(e1) => {
            if insn.opcode.starts_with("REDG")
                && insn.modifiers.iter().any(|m| m == ".EL")
                && insn.operands.len() == 3
            {
                if let (
                    crate::ir::Operand::Pred { num: 7, neg: false },
                    crate::ir::Operand::Desc {
                        ur_idx,
                        base_reg: Some(base),
                        offset,
                        ..
                    },
                    crate::ir::Operand::Reg { .. },
                ) = (
                    &insn.operands[0],
                    &insn.operands[1],
                    insn.operands[2].clone(),
                ) {
                    let mut flat = insn.clone();
                    flat.operands = vec![
                        crate::ir::Operand::Addr {
                            base_reg: Some(*base),
                            base_reg_suffix: None,
                            ur_reg: Some(*ur_idx),
                            offset: *offset,
                        },
                        insn.operands[2].clone(),
                    ];
                    flat.key.clear();
                    if let ok @ Ok(_) = encode_instruction_inner(&flat, table, true) {
                        return ok;
                    }
                }
            }
            Err(e1)
        }
    }
}

/// BUG-184 (fail-closed): LEPC operand 2 is a PC-relative code address whose
/// encodable range is the (sext5, sext53)<<5 split window; the table row
/// carries NO field for it, so pre-fix any numeric/label operand silently
/// encoded the baked v=0 word (render side printed `0x0`). Refuse wrong
/// shapes and out-of-window targets with attribution; the payload itself is
/// injected by apply_branch_encoding's LEPC arm (fixup-owned, BUG-023 law).
/// BUG-496: sm_120/sm_121 WARPSYNC.COLLECTIVE Rn, <target> shape/range gate.
/// Vendor law on this era: target = addr + 0x10 + (byte2 << 2) with byte2 an
/// unsigned 8-bit immediate at [23:16] (arb496 byte2 sweep 256/256 x4 AGREE;
/// native anchors vendor_t120). Pre-fix the target operand silently encoded
/// NOTHING on this family (the apply returned the code unchanged) -- a silent
/// payload loss. Fail-closed, not CUBIT_DISABLE_ERRATA-unlockable: this guards
/// byte production. Fires only on the R-form (Reg operand then a resolved
/// target); bare WARPSYNC.ALL / target-less forms pass through.
/// BUG-496: resolved target of the WARPSYNC [P,] Rn, <target> form: last
/// operand as absolute address, with a Reg (membermask) operand present.
/// Numeric Imm operands are accepted (the printer emits resolved absolute
/// targets; labels come through the BUG-091 pass as BranchTarget).
fn ws496_target(insn: &Instruction) -> Option<i64> {
    if insn.opcode != "WARPSYNC" {
        return None;
    }
    if !insn.operands.iter().any(|o| matches!(o, Operand::Reg { .. })) {
        return None;
    }
    match insn.operands.last() {
        Some(Operand::BranchTarget(t)) => Some(*t as i64),
        Some(Operand::Imm32(v)) => Some(*v),
        Some(Operand::Imm64(v)) => Some(*v as i64),
        _ => None,
    }
}

fn check_warpsync496_target(insn: &Instruction) -> Result<()> {
    let Some(t) = ws496_target(insn) else {
        return Ok(()); // not the [P,] R_II target form -- other shapes keep
                       // their own gates (BUG-005 refuse, bare ALL, etc.)
    };
    let x = t.wrapping_sub(insn.addr as i64).wrapping_sub(0x10);
    let rq = x >> 2;
    if x & 3 != 0 || !(-(1i64 << 55)..=(1i64 << 55) - 1).contains(&rq) {
        anyhow::bail!(
            "WARPSYNC.COLLECTIVE target 0x{:x} at addr 0x{:x} is out of the encodable              window (rq = (target - addr - 0x10) >> 2 must fit s56 on the sm120/sm121              law, BUG-496); pre-fix this encoded a silent stale field",
            t as u64,
            insn.addr
        );
    }
    Ok(())
}

fn check_lepc_target(insn: &Instruction) -> Result<()> {
    if insn.opcode != "LEPC" {
        return Ok(());
    }
    let t: i64 = match insn.operands.get(1) {
        Some(Operand::BranchTarget(t)) => *t as i64,
        Some(Operand::Imm32(v)) => *v,
        Some(Operand::Imm64(v)) => *v as i64,
        other => anyhow::bail!(
            "LEPC operand 2 must resolve to a code address (defined label or \
             absolute numeric target) -- got {:?} on {} at addr 0x{:x} \
             (BUG-184: pre-fix this silently encoded the baked v=0 word; the \
             vendor law is target = pc + 0x20 + sext5(A)@24 + (sext53(B)@29)<<5)",
            other,
            insn.opcode_full,
            insn.addr
        ),
    };
    let x = t.wrapping_sub(insn.addr as i64).wrapping_sub(0x10);
    if !(-(1i64 << 57)..=(1i64 << 57) - 1).contains(&x) {
        anyhow::bail!(
            "LEPC target 0x{:x} at addr 0x{:x} is out of the encodable window \
             (target - pc - 0x10 must fit s58, BUG-184)",
            t as u64,
            insn.addr
        );
    }
    Ok(())
}

/// BUG-183 gate (iter87, front2; queue = fleet note 178 sec.5(b) "183-kand",
/// taken per the oldest-LOW-first precedent of iter82/178): the mirror lane
/// of BUG-178. A non-branch Label operand (parser.rs: `Label -> "II"` key
/// fallback, "unresolved label treated as immediate") that lands on a token
/// the winning entry DOES own via an ordinary immediate extraction
/// (Imm/ImmShr/ImmDec/ImmDecU32 — the only Label-accepting imm family per
/// extraction_matches_operand) contributes op_imm(Label) == 0: the
/// identifier vanishes at byte production and the word silently carries
/// imm 0. Empirical pin on clean 2f579f0: `P2R R6, PR, R12, FOOBAR` and
/// `LEPC R2, .L_x_1` (undefined) both encoded "OK" to the imm-0 word.
///
/// Doctrine: fail-closed with attribution, like BUG-091 (branch labels) and
/// BUG-178 (Label on baked-immediate rows), and likewise NOT
/// CUBIT_DISABLE_ERRATA-unlockable (it guards byte production, not silicon
/// behaviour). Skips, by construction or by deferred sibling lanes:
///   - tokens whose token owns a LblPat field (descriptor label patterns are
///     the legitimate label channel — dual-read Desc|Label scrapers);
///   - desc-pattern spellings (desc[/gdesc[/tmem[/idesc[/tdesc[) — the
///     idesc-baked/semantics lane, tracked as the 185/184 follow-ups;
///   - the CUBIT_FIT_LINT=allow fidelity-probe oracle (doctrine of the
///     BUG-140 lint channel: `cubit disassemble` probes must MEASURE this
///     loss and print !rsd[..]); byte production in the default Hard mode
///     stays gated;
///   - branch ops are unreachable here (BUG-091 bails unresolved branch
///     labels before entry selection; parser-resolved labels arrive as
///     BranchTarget, not Label).
///
/// Census-first (report 183 sec.1): 258 sm103a / 462 sm120 (key,mod_group)
/// token slots expose an imm field on a Label-routable "II" key position,
/// but ZERO corpus text line carries a non-numeric identifier there
/// (sm103 2014-cubin dump: only barrier operands B0/B1/B11; sm120 392-cubin
/// dump: none; rt98_v2 chain: only in-scope resolved branch labels) — the
/// lane is purely defensive, the gate changes no corpus byte.
fn check_label_imm_field(insn: &Instruction, entry: &crate::table::ModGroupEntry) -> Result<()> {
    if matches!(fit_lint_mode(), FitLintMode::Allow) {
        return Ok(());
    }
    for (idx, op) in insn.operands.iter().enumerate() {
        let Operand::Label(name) = op else { continue };
        let tok = idx as i32 + 1;
        let mut has_lbl = false;
        let mut has_imm_field = false;
        for f in &entry.fields {
            if f.token_idx != tok {
                continue;
            }
            match &f.extraction {
                Extraction::LblPat(_) => has_lbl = true,
                Extraction::Imm
                | Extraction::ImmShr(_)
                | Extraction::ImmDec
                | Extraction::ImmDecU32 => has_imm_field = true,
                _ => {}
            }
        }
        if has_lbl || !has_imm_field {
            continue;
        }
        if ["desc[", "gdesc[", "tmem[", "idesc[", "tdesc["]
            .iter()
            .any(|pfx| name.starts_with(pfx))
        {
            continue;
        }
        anyhow::bail!(
            "{:?}: unresolved identifier {name:?} on operand {} of `{}` key `{}`:              the winning row owns an immediate field for this token but a label              carries no value -- encoding would silently degrade it to 0 (BUG-183;              pre-fix the encoder emitted the imm-0 word whatever the identifier              said, e.g. `P2R R6, PR, R12, FOOBAR` == `..., 0x0`). Use the numeric              immediate form (0x...); symbolic spellings on this lane have no              vendor-blessed semantics (LEPC label resolution is the parked              184-candidate; descriptor labels use the desc[...] forms).",
            insn.raw_text.trim(), idx + 1, insn.opcode_full, insn.key);
    }
    Ok(())
}

/// BUG-272 (fail-closed): split insn.raw_text into per-operand raw token
/// strings (scheduling `&` annotation and guard prefix removed,
/// bracket/paren-depth-aware comma split). Written for the BUG-272 suffix
/// audit; the historic per-scraper copies are untouched to keep the diff
/// narrow.
fn raw_op_tokens(raw: &str) -> Vec<String> {
    let t = raw.trim();
    let t = if let Some(pos) = t.find('&') {
        &t[..pos]
    } else {
        t
    };
    let t = t.trim().trim_end_matches(';').trim();
    let t = strip_guard_prefix(t);
    let Some((_, ops_slice)) = t.split_once(char::is_whitespace) else {
        return Vec::new();
    };
    let mut tokens = Vec::new();
    let mut depth = 0;
    let mut cur = String::new();
    for ch in ops_slice.chars() {
        match ch {
            '[' | '(' => {
                depth += 1;
                cur.push(ch);
            }
            ']' | ')' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                tokens.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        tokens.push(cur.trim().to_string());
    }
    tokens
}

/// Extract the operand-suffix segments of a bare R/UR/RZ/URZ token. Returns
/// None for every other channel (address/desc/cmem brackets, immediates,
/// labels, predicates) — those lanes have their own fail-closed gates
/// (BUG-017 addr-scale, BUG-095/099 addr-width, BUG-183 label-imm, and the
/// parse_address duplicate/overflow rules). Handles both vendor spellings:
/// segments INSIDE the pipes (`|UR6.H0_NH1|`, 273-class cosmetics) and the
/// abs tail (`|RZ|.H0_NH1`, arb271 A2; `R2.???2`).
fn reg_token_suffixes(tok: &str) -> Option<Vec<String>> {
    if tok.contains('[') || tok.contains(']') {
        return None;
    }
    let t = tok.trim_start_matches(['-', '~']);
    let mut segs = Vec::new();
    let base: &str;
    if t.contains('|') {
        let i = t.rfind('|')?;
        let inner = t.trim_start_matches('|').trim_end_matches('|');
        let inner_base = inner.split('|').next()?;
        base = inner_base.split('.').next()?;
        for seg in inner_base.split('.').skip(1) {
            segs.push(seg.to_string());
        }
        let tail = &t[i + 1..];
        if !tail.is_empty() {
            let tl = tail.strip_prefix('.')?;
            for seg in tl.split('.') {
                segs.push(seg.to_string());
            }
        }
    } else {
        base = t.split('.').next()?;
        for seg in t.split('.').skip(1) {
            segs.push(seg.to_string());
        }
    }
    let is_reg = base == "RZ"
        || base == "URZ"
        || (base.starts_with('R') && base[1..].chars().all(|c| c.is_ascii_digit()))
        || (base.starts_with("UR") && base[2..].chars().all(|c| c.is_ascii_digit()));
    if is_reg {
        Some(segs)
    } else {
        None
    }
}

/// Validate FP32x2 source suffixes against the shared table law. A field may
/// own a cell explicitly, or the row may fix it in and_base; a spelling that
/// differs from that fixed cell must not fall through to a donor row.
fn check_fp32x2_suffixes(
    insn: &Instruction,
    entry: &crate::table::ModGroupEntry,
    ef_flags: u32,
) -> Result<()> {
    if !matches!(insn.opcode.as_str(), "FADD2" | "FMUL2" | "FFMA2")
        || !crate::table::is_sm103a_encoding_family(ef_flags)
    {
        return Ok(());
    }
    let base = entry.and_base;
    let tokens = raw_op_tokens(&insn.raw_text);
    for (index, operand) in insn.operands.iter().enumerate() {
        if !matches!(operand, Operand::Reg { .. } | Operand::UReg { .. }) {
            continue;
        }
        let token = (index + 1) as i32;
        let Some((lane, scalar, np)) = crate::table::fp32x2_shape_bits(&insn.opcode, token) else {
            continue;
        };
        let Some(text) = tokens.get(index) else { continue };
        let Some(segments) = reg_token_suffixes(text) else { continue };
        let count = |name: &str| segments.iter().filter(|segment| segment.as_str() == name).count();
        let present: Vec<_> = ["F32", "F32x2", "HI_LO", "LO_HI", "NP", "INVALID3"]
            .into_iter().filter(|name| count(name) != 0).collect();
        if present.is_empty() {
            continue;
        }
        if count("INVALID3") != 0 || present.iter().any(|name| count(name) != 1) {
            anyhow::bail!("invalid or repeated FP32x2 shape suffix on operand {token}");
        }
        let has_scalar = count("F32") != 0;
        let packed = count("F32x2") != 0;
        let lo_hi = count("LO_HI") != 0;
        let hi_lo = count("HI_LO") != 0;
        let has_np = count("NP") != 0;
        if has_scalar == packed || (lo_hi && hi_lo) || ((lo_hi || hi_lo) && !packed) {
            anyhow::bail!("invalid combined FP32x2 shape suffix on operand {token}");
        }
        if !has_scalar && !packed {
            anyhow::bail!("incomplete FP32x2 shape suffix on operand {token}");
        }
        for (shift, extraction, wanted) in [
            (lane, "LO_HI", lo_hi),
            (scalar, "F32", has_scalar),
        ] {
            let owned = entry.fields.iter().any(|field| {
                field.token_idx == token && field.shift == shift
                    && matches!(&field.extraction, Extraction::OpModFlag(name) if name == extraction)
            });
            if !owned {
                let fixed = (base >> shift) & 1 != 0;
                if fixed != wanted {
                    anyhow::bail!(
                        "operand {token}: requested shape bit {shift}={wanted:?}, but the row fixes it to {fixed:?}"
                    );
                }
            }
        }
        if has_np {
            let Some(shift) = np else {
                anyhow::bail!("operand {token}: .NP has no measured selector on this bank");
            };
            let owned = entry.fields.iter().any(|field| {
                field.token_idx == token && field.shift == shift
                    && matches!(&field.extraction, Extraction::OpModFlag(name) if name == "NP")
            });
            if !owned {
                anyhow::bail!("operand {token}: table row does not own .NP at bit {shift}");
            }
        }
    }
    Ok(())
}

/// BUG-272 (fail-closed): a bare R/UR/RZ/URZ operand token carrying a suffix
/// chain the WINNING ROW cannot consume was silently DROPPED at byte
/// production (parse_register keeps the register via base classification;
/// no field scrape ever looks at an unknown segment). Measured pre-fix on
/// pub pyo3-f8360bb (measure_pre272): `MOV R1, RZ.INVALID5` (x4 legs),
/// `UMOV UR4, UR6.GARBAGE` (x4 legs), `I2IP.U8.S32 R5, R4, R3, R2.???2` /
/// `.GARBAGE` / `.INVALID1` / `.H0_NH1` (x2 legs) all encoded the exact
/// plain word = silent wrong-code the moment the suffix was meant to carry
/// bits. Registered residual of BUG-264/271/275/284 (tripwires t271_5,
/// t275_5, t284_5 + smoke275/284 — all flipped by this fix).
///
/// Rule: every suffix segment of every bare-register operand token must be
///   (a) CONSUMED by an entry field on THAT token — opmod:NAME, hsel
///       ({H0_H0, H0_H1, H1_H1}), h0nh1 (H0_NH1), reuse — or
///   (b) a vendor-DEFAULT notation the printer emits WITHOUT a row field
///       (printer.rs mirror law, else our own decode output would not
///       re-encode): HSETP* keys print .H0_H0 on every R operand when the
///       row carries no hsel (corpus: 100% of HSETP2 records); FFMA2* keys
///       decorate lanes with {F32, F32x2, HI_LO, LO_HI, NP} from a raw-bit
///       law (BUG-234; donor/UR rows carry no opmod fields on toks 3/4);
///       PLOP3* R-form keys accept the row-carried `.SIGN` spelling
///       (b9p13 phase-3 #11 authored-text surface); IMMA keys accept the
///       vendor `.ROW`/`.COL`/`.???n` sparse-selector notations (rt272
///       corpus attribution: the only 272-gate deltas on the 2,406-cubin
///       roundtrip battery).
/// Anything else fails closed with attribution. `.INVALID3` (FFMA2 b82&b81
/// print law, zero corpus exposure per ana234) is deliberately NOT
/// admitted: pre-fix it encoded the both-bits-clear word (silent
/// wrong-code), post-fix it refuses.
///
/// Predicate-suffixed spells (`SEL ..., P0.BAR`) never classified as a
/// predicate at parse time, reached the Label channel, and already failed
/// closed at key lookup — unchanged here (out of the registered class,
/// which is bare UR/R). Skipped under CUBIT_FIT_LINT=allow (the
/// disassemble re-encode probe oracle must MEASURE exactly this loss;
/// doctrine of BUG-140/178/183). NOT CUBIT_DISABLE_ERRATA-unlockable: this
/// guards byte production, not silicon behaviour.
fn check_operand_suffixes(insn: &Instruction, entry: &crate::table::ModGroupEntry, b300: bool) -> Result<()> {
    if matches!(fit_lint_mode(), FitLintMode::Allow) {
        return Ok(());
    }
    // Fast path: if the operand slice after the mnemonic contains no '.',
    // no bare-register operand can carry any suffix segment.
    {
        let t = insn.raw_text.trim();
        let t = if let Some(pos) = t.find('&') { &t[..pos] } else { t };
        let t = t.trim().trim_end_matches(';').trim();
        let t = strip_guard_prefix(t);
        let Some((_, ops_slice)) = t.split_once(char::is_whitespace) else {
            return Ok(());
        };
        if !ops_slice.contains('.') {
            return Ok(());
        }
    }
    // (b) family vendor-default / row-carried notations without fields
    let hsetp_default = insn.key.starts_with("HSETP");
    let ffma2_default = insn.key.starts_with("FFMA2");
    // PLOP3 R-form (PLOP3_P_P_R_R_R_II_II): nvdisasm spells the row's
    // sign-semantics as `.SIGN` on the R sources; the row carries the
    // semantics (add.sat.s32 family, b9p13 phase-3 #11), no opmod field
    // exists. Mirrors the authored-text acceptance surface.
    let plop3_sign = insn.key.starts_with("PLOP3");
    // IMMA family: cuobjdump prints the sparse source selectors as
    // `.ROW`/`.COL` and unknown selector-nibble values as `.???n`
    // (roundtrip corpus feed; rt272 attribution: every 272-gate delta was
    // an IMMA selector line across IMMA{,.SP,.16816,.16832}[.SAT] shapes
    // of both R_R_R_R and R_R_R_R_R_II keys). Pre-272 these suffixes were
    // silently dropped and the ACCEPTED words carried their sparse state
    // through the row/field law (drop was the behavior under test), so the
    // gate must admit them -- the drop-vs-honest-encode class question for
    // the selector payload is the registered IMMA sparse selector lane
    // (rt baseline keeps the residual mismatch population visible).
    let imma_sel = insn.opcode == "IMMA";
    // HFMA2 R-form era rows: the era '.H0_NH1' print on tok3 drove the
    // same bit (b86) as the era-quirk opmod:H1_H1 twin on tok2@86
    // (BUG-271 registration of the era R4 asymmetry). BUG-293 (arb293/
    // 293b/293c, nvdisasm x4 agree under EVERY guard): the twin never
    // era-bakes -- b86 = tok3 '.H0_NH1' plain under all guards, so the
    // last twin row (HFMA2_R_R_R_R BF16_V2) was re-armed with a real
    // tok3 h0nh1 field and the twins are gone from every table. The
    // lane below now only firewalls LEGACY corpus text on rows whose
    // tok3 has no h0nh1 field but that ALREADY carry a b86-owning field
    // -- and it is per-token (BUG-293: pre-narrowing an '.H0_NH1'
    // spelled on tok2/tok4 of an R-form row was admitted row-wide and
    // then silently DROPPED, e.g. 'HFMA2 R13, R0.H0_NH1, R15, R12'
    // minted the plain word = silent wrong-code; measured on pub
    // pyo3-cac87b7, measure_pre293).
    let hfma2_rform = insn.key.starts_with("HFMA2_R_R_");
    let toks = raw_op_tokens(&insn.raw_text);
    for (oi, op) in insn.operands.iter().enumerate() {
        if !matches!(op, Operand::Reg { .. } | Operand::UReg { .. }) {
            continue;
        }
        let Some(toktxt) = toks.get(oi) else { continue };
        let Some(segs) = reg_token_suffixes(toktxt) else {
            continue;
        };
        if segs.is_empty() {
            continue;
        }
        let tok = (oi + 1) as i32;
        for seg in &segs {
            if b300
                && crate::table::fp32x2_shape_bits(&insn.opcode, tok).is_some()
                && matches!(op, Operand::UReg { .. })
                && seg == "reuse"
                && !entry.fields.iter().any(|field| field.token_idx == tok && matches!(field.extraction, Extraction::Reuse))
            {
                anyhow::bail!("FP32x2 operand {tok}: UR.reuse has no measured encoding field");
            }
            // UR-domain .reuse stays OWNED by the BUG-252 generic fixup
            // guard (its own attributed fail-closed message; rows with an
            // explicit reuse field stay authoritative there). Skipping it
            // here keeps the two gates disjoint (R-domain .reuse is still
            // field-consumption-checked below).
            // .reuse is OWNED by specialist paths, not by this gate:
            // R-domain goes through the generic slot-reuse fallback
            // (fabricates the HW reuse bit per mapped slot even without a
            // row field -- the t266_5 `LEA_P0 ... R19.reuse` pin), UR-domain
            // is fail-closed by the BUG-252 generic guard unless the row
            // carries an explicit reuse field (its own attributed message).
            if seg == "reuse" {
                // BUG-291 (fail-closed, mintability): an authored `.reuse`
                // must reach one of the vendor reuse bits. arb291
                // (nvdisasm 13.3.73 raw -b, x4 models agree on every
                // probe) + census291 (all 2,406 battery cubins, 29.7M
                // words): the ONLY reuse-encoding bits anywhere in the
                // 128-bit word are 122/123/124, wired by default per-row
                // to the 8-bit register slots at bits 24/32/64 (prints
                // land on operand tokens 2..6 only -- NEVER on the dest
                // token; zero prints with bits [124:122] clear). Pre-fix,
                // `.reuse` authored on an operand with no mint channel
                // (dest @bits[23:16], 4-bit/UR-only windows, or a slot
                // suppressed by a row-carried explicit binding, e.g. the
                // donor-grafted `FFMA_R_R_R_R mg='RP'` reuse@124->tok3)
                // was SILENTLY DROPPED -- the encoder emitted the plain
                // word (`IMAD R1.reuse, R2, R3, R4` == plain), the
                // registered 272-era tripwire t272_5 / smoke272
                // 291-residual-trip. Admitted channels (mirror of
                // apply_reuse_encoding + the documented byte-authority
                // lanes):
                const REUSE_SLOTS: [(u32, u32); 3] = [(122, 24), (123, 32), (124, 64)];
                let explicit_fields: Vec<(i32, u32)> = entry
                    .fields
                    .iter()
                    .filter(|f| matches!(f.extraction, Extraction::Reuse))
                    .map(|f| (f.token_idx, f.shift))
                    .collect();
                let explicit_bits: Vec<u32> = explicit_fields.iter().map(|&(_, b)| b).collect();
                let slot8tok = |shift: u32| -> Option<i32> {
                    entry
                        .fields
                        .iter()
                        .find(|f| {
                            f.shift == shift
                                && f.bits == 8
                                && matches!(
                                    f.extraction,
                                    Extraction::Reg
                                        | Extraction::UReg
                                        | Extraction::URegFf
                                        | Extraction::RegFf
                                )
                        })
                        .map(|f| f.token_idx)
                };
                // mint channels of an authored-reuse token, which-side
                // exactly mirrors apply_reuse_encoding: its own explicit
                // fields plus the suppressed-aware generic slot fallback
                let mint_channels = |t: i32| -> Vec<u32> {
                    let mut m: Vec<u32> = explicit_fields
                        .iter()
                        .filter(|&(tt, _)| *tt == t)
                        .map(|&(_, b)| b)
                        .collect();
                    for &(rb, slot_shift) in &REUSE_SLOTS {
                        if explicit_bits.contains(&rb) {
                            continue;
                        }
                        if slot8tok(slot_shift) == Some(t) {
                            m.push(rb);
                        }
                    }
                    m
                };
                // (1) the token mints something itself -> specialist owns
                if !mint_channels(tok).is_empty() {
                    continue;
                }
                // (2) authored `!rsd[...]` overlay = byte-authority escape
                // hatch (overlay application below: "author's explicit bit
                // assignments, applied LAST"); the disassembler attaches it
                // exactly where row quirks would otherwise lose fidelity
                if insn.rsd.as_ref().is_some_and(|r| !r.is_empty()) {
                    continue;
                }
                // (3) covered-alias lane, measured in corpus (roundtrip
                // A/B methodology, attr in the 291 report): quirk rows bind
                // a band bit to a DIFFERENT token, so this token's
                // vendor-slot bit must be produced by ANOTHER authored
                // `.reuse` on the same instruction for the bytes to carry
                // the intent (e.g. `FFMA.RP R23, R3.reuse, R27.reuse,
                // R24.reuse`: tok4@64 has no channel, but tok3 mints
                // b123+b124 via its own fields => word byte-exact). `tok4`
                // alone-authored still fails closed below.
                let my_band_bit = REUSE_SLOTS
                    .iter()
                    .find(|&(_, sh)| slot8tok(*sh) == Some(tok))
                    .map(|&(rb, _)| rb);
                let covered = my_band_bit.is_some_and(|bit| {
                    insn.operands.iter().enumerate().any(|(oj, op)| {
                        let t_other = (oj + 1) as i32;
                        if t_other == tok {
                            return false;
                        }
                        let authored = matches!(
                            op,
                            Operand::Reg { reuse: true, .. } | Operand::UReg { reuse: true, .. }
                        );
                        authored && mint_channels(t_other).contains(&bit)
                    })
                });
                if covered {
                    continue;
                }
                anyhow::bail!(
                    "unknown operand suffix .reuse on operand {} of `{}` key `{}`                      (BUG-291: pre-fix the encoder silently DROPPED a `.reuse` that                      no mint channel reached -- the PLAIN word could be emitted as if                      the suffix had not been written, e.g. `IMAD R1.reuse, R2, R3, R4`                      == `IMAD R1, R2, R3, R4`). Vendor law (arb291: nvdisasm 13.3.73                      raw -b, x4 models; census291: 29.7M corpus words): Blackwell has                      exactly three reuse bits (122/123/124); .reuse never printed on                      a dest token anywhere in the battery. Admitted: explicit row                       field on the token / generic 8-bit slot at 24/32/64 / authored                      !rsd[...] overlay / covered-alias (bit produced by another                      authored .reuse on the same instruction). Remove `.reuse` from                      that operand or move it onto an operand with a mint channel.",
                    oi + 1,
                    insn.opcode_full,
                    insn.key
                );
            }
            // (a) consumed by an entry field on this token?
            let consumed = entry.fields.iter().any(|f| {
                if f.token_idx != tok {
                    return false;
                }
                match &f.extraction {
                    Extraction::OpModFlag(n) => n == seg,
                    Extraction::HalfSel => {
                        matches!(seg.as_str(), "H0_H0" | "H0_H1" | "H1_H1")
                            // BUG-279 arm mirror: on the grafted HFMA2
                            // packed-f16 imm family the tok3 (2,81) hsel
                            // field also reads ".F32" (value 1).
                            || (seg == "F32"
                                && f.bits == 2 && f.shift == 81 && f.token_idx == 3
                                && insn.opcode == "HFMA2"
                                && crate::table::hfma2_immfam_key(&insn.key))
                            // BUG-305 arm mirror: the HFMA2_R_R_UR_R tok3 UR
                            // hsel field [61:60] also reads ".F32" (value 1).
                            || (seg == "F32"
                                && f.bits == 2 && f.shift == 60
                                && matches!(op, Operand::UReg { .. })
                                && crate::table::ur_hsel_f32_key(&insn.key))
                            // BUG-306 arm mirror: every R-class hsel slot of
                            // the HFMA2 tok3 position reads ".F32" (value 1;
                            // arb306 census x4 models, win@60 and win@81).
                            || (seg == "F32"
                                && f.bits == 2
                                && matches!(op, Operand::Reg { .. })
                                && crate::table::r_hsel_f32_slot(&insn.key, f.token_idx))
                    }
                    Extraction::H0NH1 => seg == "H0_NH1",
                    Extraction::Reuse => seg == "reuse",
                    // .B0/.B1/.B2/.B3 bytesel scrape consumers (op_byte_sel
                    // reads the same dotted segment the gate enumerates;
                    // the fit layer enforces the field width afterwards)
                    Extraction::ByteSel => {
                        seg.len() == 2
                            && seg.starts_with('B')
                            && seg[1..].chars().all(|c| c.is_ascii_digit())
                    }
                    Extraction::F2fpScaleSel => F2FP_SCALE_SELECTORS.contains(&seg.as_str()),
                    Extraction::F2fpRaByteSel => matches!(seg.as_str(), "B0" | "B1" | "B2" | "B3"),
                    Extraction::Qmul4Sel => matches!(seg.as_str(),
                        "B3210" | "B3" | "B2" | "B1" | "B0" | "N7654" | "N3210" | "N6420"),
                    Extraction::Qadd4RaSel => QADD4_RA_SELECTORS.contains(&seg.as_str()),
                    Extraction::Qadd4RcSel => QADD4_RC_SELECTORS.contains(&seg.as_str()),
                    _ => false,
                }
            });
            // (b) vendor-default notation without a field (printer mirror)
            let default_notation = (hsetp_default && seg == "H0_H0")
                || (ffma2_default
                    && matches!(seg.as_str(), "F32" | "F32x2" | "HI_LO" | "LO_HI" | "NP"))
                || (b300
                    && crate::table::fp32x2_shape_bits(&insn.opcode, tok).is_some()
                    && matches!(seg.as_str(), "F32" | "F32x2" | "HI_LO" | "LO_HI" | "NP"))
                || (plop3_sign && seg == "SIGN")
                || (imma_sel
                    && (seg == "ROW"
                        || seg == "COL"
                        || (seg.len() == 4
                            && seg.starts_with("???")
                            && seg[3..].chars().all(|c| c.is_ascii_digit()))))
                || (hfma2_rform
                    && seg == "H0_NH1"
                    && entry
                        .fields
                        .iter()
                        .any(|f| f.shift == 86 && f.token_idx == tok));
            if !(consumed || default_notation) {
                anyhow::bail!(
                    "unknown operand suffix .{seg} on operand {} of `{}` key `{}` \
                     (BUG-272: pre-fix the encoder silently DROPPED such suffixes \
                     at byte production — the plain word was emitted as if the \
                     text had carried no suffix at all, e.g. `MOV R1, RZ.INVALID5` \
                     == `MOV R1, RZ`). Known suffixes are the ones the winning \
                     row owns fields for (opmod:*/hsel/h0nh1/reuse on this \
                     operand) plus the vendor default notations of the \
                     HSETP/FFMA2 families, the PLOP3 row-carried .SIGN and \
                     the IMMA sparse selector marks (.ROW/.COL/.???n); \
                     everything else is refused.",
                    oi + 1,
                    insn.opcode_full,
                    insn.key
                );
            }
        }
    }
    Ok(())
}

fn encode_instruction_inner(
    insn: &Instruction,
    table: &IsaTable,
    run_errata_checks: bool,
) -> Result<u128> {
    // NVIDIA's two-register BAR.SYNC / BAR.RED / BAR.ARV encoding aliases both printed tokens
    // onto the same physical byte. Different values have no representation.
    if insn.opcode == "BAR" && insn.modifiers.iter().any(|m| m == ".SYNC" || m == ".RED" || m == ".ARV") {
        let regs: Vec<_> = insn.operands.iter().filter_map(|op| match op {
            Operand::Reg { num, .. } => Some(*num), _ => None,
        }).collect();
        if let [a, b] = regs.as_slice() {
            if a != b {
                anyhow::bail!("BAR register operands share one encoded register field; both must name the same register");
            }
        }
    }
    if insn.opcode == "UGETNEXTWORKID" {
        let uniform_address = |operand: &Operand| match operand {
            Operand::Addr { base_reg: None, base_reg_suffix: None, ur_reg: Some(reg), offset: 0 } => Some(*reg),
            _ => None,
        };
        let pair = match insn.operands.as_slice() {
            [a, b] => uniform_address(a).zip(uniform_address(b)),
            _ => None,
        };
        if !pair.is_some_and(|(a,b)| a <= 253 && a.checked_add(1) == Some(b)) {
            anyhow::bail!("UGETNEXTWORKID addresses share one encoded register field; expected [URn], [URn+1] without offsets");
        }
    }
    if insn.opcode == "RPCMOV" {
        let valid = match insn.operands.as_slice() {
            [Operand::Reg { .. }, Operand::Label(name)] |
            [Operand::Label(name), Operand::Reg { .. }] => name == "Rpc.LO",
            _ => false,
        };
        if !valid {
            anyhow::bail!("RPCMOV requires one general register and the explicit Rpc.LO operand");
        }
    }
    let errata_enabled = errata_enabled();
    // Fail-closed operand errata (parser-level admission can't error here: the
    // .sass file reader silently drops lines whose parse fails — so the encoder
    // is the last place that can refuse a bad instruction noisily).
    if errata_enabled {
        check_pred_literal_errata(insn)?;
        check_mma_reg_alignment(insn)?;
        check_uplop3_lut_lattice(insn)?;
        check_imnmx_sm103_erratum(insn, table)?;
        check_ldcu256_sm120_erratum(insn, table)?;
        check_efl2_addr_parity_sm103(insn, table)?;
        check_stg_desc_pair_parity_sm103(insn, table)?;
        check_ldg_desc_pair_parity_sm103(insn, table)?;
        check_atom_desc_pair_parity_sm103(insn, table)?;
        // BUG-080 guarded-atomic refusal retired 2026-12-06 (A88); A16 / BUG-078 / BUG-004 stay enforced.
        check_wide_mem_reg_align_sm103(insn, table)?;
        check_imad_wide_odd_pair(insn, table)?;
    }
    let mod_group = {
        let t = insn.raw_text.trim();
        let t = if let Some(pos) = t.find('&') { &t[..pos] } else { t };
        let t = t.trim().trim_end_matches(';').trim();
        let t = if t.starts_with('@') {
            t.split_whitespace()
                .nth(1)
                .map(|rest| {
                    let idx = t.find(rest).unwrap_or(0);
                    &t[idx..]
                })
                .unwrap_or(t)
        } else {
            t
        };
        let mnemonic = t.split_whitespace().next().unwrap_or("");
        if !mnemonic.contains('.') {
            String::new()
        } else {
            crate::table::extract_mod_group(&insn.raw_text)
        }
    };

    // BUG-191: authored `REDUX.ADD.U32` IS the vendor `REDUX.SUM` word.
    // Triple evidence (results/cubitfix/191.md): ptxas lowers
    // redux.sync.add.u32 -> REDUX.SUM (op field [78:81)=3, 213 corpus
    // anchors for the .S32 sibling); silicon on B300 pins op=0 to AND
    // (patched-op probes work/i90/silicon: op0 unique-attr [AND] on both
    // input patterns; op1=OR, op2=XOR, op3=SUM); vendor nvdisasm prints
    // op=0 as BARE `REDUX` (glyph-less = AND). Pre-fix the text rode the
    // MOD_DROP_TOLERATED list and silently encoded op=0 -- silicon then
    // computes AND where the author wrote ADD (silent wrong-code).
    // Alias ADD -> SUM here (U32 = default unsigned, no bit) so the SUM
    // table row matches exactly; wider/unknown combos (bare ADD, ADD.S32,
    // U32 alone) stay fail-closed via the BUG-132 gate.
    let mod_group = if insn.opcode == "REDUX" && mod_group == "ADD,U32" {
        String::from("SUM")
    } else {
        mod_group
    };

    // BUG-012 / BUG-083 / 2026-11-04: `IMAD.MOV` / `.IADD` / `.SHL` are nvdisasm's display aliases of
    // the four-operand IMAD (law in crate::printer::imad_alias, measured on 144 words). The text is
    // accepted only in the shape the vendor prints it for (fail-closed otherwise: `IMAD.MOV R4, R6,
    // R14, R10` is not a move) and encodes through the plain / U32 rows - the table carries no
    // alias-named groups since 2026-11-04.
    let mod_group = if insn.opcode == "IMAD" {
        let mods: Vec<&str> = mod_group.split(',').filter(|m| !m.is_empty()).collect();
        let written = mods.iter().find(|m| matches!(**m, "MOV" | "IADD" | "SHL")).copied();
        if let Some(written) = written {
            let rz = |o: &Operand| matches!(o, Operand::Reg { num: 255, .. });
            let imm = |o: &Operand| match o { Operand::Imm32(v) => Some(*v), _ => None };
            let ops = &insn.operands;
            if ops.len() != 4 || mods.iter().any(|m| !matches!(*m, "MOV" | "IADD" | "SHL" | "U32")) {
                anyhow::bail!("IMAD.{written} is a display alias of the four-operand IMAD only (got: {})", insn.raw_text.trim());
            }
            let expected = crate::printer::imad_alias(
                rz(&ops[1]), rz(&ops[2]), imm(&ops[2]), rz(&ops[3]), matches!(ops[3], Operand::UReg { .. }));
            if expected != Some(written) {
                anyhow::bail!(
                    "IMAD.{written} is nvdisasm's name for {} - these operands print as {} (got: {}). The law: .MOV when a = RZ, \
                     b = RZ, b = 0 or b = 1 with c = RZ; .IADD when b = 1 and c is a register; .SHL when b is a power of two \
                     and c = RZ; never with a UR c.",
                    match written { "MOV" => "a move of c", "IADD" => "a + c", _ => "a << log2(b)" },
                    expected.map(|a| format!("IMAD.{a}")).unwrap_or_else(|| "plain IMAD".into()),
                    insn.raw_text.trim()
                );
            }
            let stripped = mods.iter().filter(|m| !matches!(**m, "MOV" | "IADD" | "SHL")).copied().collect::<Vec<_>>().join(",");
            // sm120 carries the plain / U32 rows (2026-11-04); the other tables still hold the
            // alias-named harvest groups - use them there so their words keep encoding
            let key = {
                let mut k = String::from("IMAD");
                for op in &insn.operands {
                    k.push('_');
                    k.push_str(crate::parser::operand_type_label_pub(op));
                }
                k
            };
            if table.get(&key, &stripped).is_some() || table.get(&key, &mod_group).is_none() {
                stripped
            } else {
                mod_group
            }
        } else {
            mod_group
        }
    } else {
        mod_group
    };

    // Lookup chain: compound-opcode key with exact mod_group first, then base key,
    // then compound key with empty mods, then wildcard suffix. An entry whose field
    // extractions don't match the actual operand kinds is REJECTED and the chain
    // continues — a wrong-signature entry (e.g. register-form fields under an
    // immediate-form key from a bad harvest) must never silently encode garbage.
    let fk = full_key(insn);
    // BUG-461 (mint-side policy, kontynuacja BUG-452): adres '.64' ARURI
    // (wiersze ARURI64) z baza R255/RZ dekoduje sie vendorem jako
    // zdegradowany glif '[???255.64+UR..]' (triage461: nvdisasm 13.3.73
    // era-gated x4 AGREE EVERY) -- forma nie-mintowalna. Data-side 461
    // zdjelo claim_forbid z wierszy ARURI64 (decode idzie teraz w glif,
    // text-parity), wiec refuse mint-side przenosi sie tutaj, PRZED
    // jakimkolwiek lookupiem kandydatow (w tym przed fallbackiem U32:
    // tekst z jawnym suffiksem '.64' nigdy nie moze mintowac slowa b90=0).
    // LDGSTS uses a distinct source-address format: NVIDIA renders RZ.64
    // there normally, including a live UR index. The degenerate global-load
    // rule above does not apply to that family.
    if insn.opcode != "LDGSTS" && insn.operands.iter().any(|op| {
        matches!(op,
        Operand::Addr { base_reg: Some(255), ur_reg: Some(_),
                        base_reg_suffix: Some(sfx), .. } if sfx == "64")
    }) {
        anyhow::bail!(
            "encode error at {}: .64 ARURI address with base R255/RZ is claim-forbidden (BUG-461 mint-side: vendor renders the word as the degenerate glyph '[???255.64+..]'; refuse kontynuuje BUG-452 narrowing)",
            insn.raw_text
        );
    }
    let has_aruri64 = insn.operands.iter().any(|op| {
        matches!(
            op,
            Operand::Addr {
                base_reg: Some(_),
                ur_reg: Some(_),
                base_reg_suffix: Some(sfx),
                ..
            } if sfx == "64"
        )
    });

    // Zero-allocation fast path: when neither ARURI64 nor UBLKCP precedes
    // `(fk, mod_group)` in the candidate chain, try `(fk, mod_group)` directly
    // before allocating `candidates: Vec<(String, String)>`.
    let mut aruri64_key_present: Option<String> = None;
    let mut candidates: Vec<(String, String)> = Vec::new();
    let mut entry = Option::<&crate::table::ModGroupEntry>::None;
    let mut selected_mg: &str = "";
    let mut selected_key: &str = "";

    if !has_aruri64 && insn.opcode != "UBLKCP" {
        if let Some(e) = table.get(fk.as_str(), mod_group.as_str()) {
            if entry_matches_operands(insn, e).is_ok()
                && check_fp32x2_suffixes(insn, e, table.ef_flags).is_ok()
                && zero_payload_junk(insn, fk.as_str(), e, table).is_none()
            {
                entry = Some(e);
                selected_mg = mod_group.as_str();
                selected_key = fk.as_str();
            }
        }
    }

    if entry.is_none() {
        // BUG-460 (encoder width-select): ARURI64-shaped candidates go at HIGHEST priority.
        // 2026-11-07 (session G, batch 14, tools/probes/re_sm120_redg.py): when the `_ARURI64` key
        // exists for the mnemonic but has no row for the text's modifier group, remember it so the
        // plain `_ARURI` chain cannot mint the U32 word for a `.64` text.
        if has_aruri64 {
            let sig64: String = insn
                .operands
                .iter()
                .map(|op| match op {
                    Operand::Addr {
                        base_reg: Some(_),
                        ur_reg: Some(_),
                        base_reg_suffix: Some(sfx),
                        ..
                    } if sfx == "64" => "_ARURI64".to_string(),
                    _ => format!("_{}", crate::parser::operand_type_label_pub(op)),
                })
                .collect();
            let clean_opcode: String = insn
                .opcode_full
                .split('.')
                .filter(|p| !p.is_empty() && !p.starts_with('?'))
                .collect::<Vec<_>>()
                .join(".");
            candidates.push((format!("{clean_opcode}{sig64}"), mod_group.clone()));
            candidates.push((format!("{}{sig64}", insn.opcode), mod_group.clone()));
            let plain64 = format!("{}{sig64}", clean_opcode.split('.').next().unwrap_or(""));
            if let Some(ike64) = table.entries.get(&plain64) {
                aruri64_key_present = Some(plain64.clone());
                // Match unsorted modifier-group keys on `_ARURI64` (e.g. `ATOMG_P_R_ARURI64_R`
                // `"E,ADD,GPU,STRONG"` vs sorted `"ADD,E,GPU,STRONG"`) before falling back to `_ARURI`.
                if !mod_group.is_empty() && !ike64.mod_groups.contains_key(&mod_group) {
                    for raw_mg in ike64.mod_groups.keys() {
                        if !raw_mg.is_empty() {
                            let mut parts: Vec<&str> = raw_mg.split(',').collect();
                            parts.sort_unstable();
                            if parts.join(",") == mod_group {
                                candidates.push((plain64.clone(), raw_mg.clone()));
                            }
                        }
                    }
                }
            }
            candidates.push((format!("{clean_opcode}{sig64}"), String::new()));
            candidates.push((format!("{}{sig64}", insn.opcode), String::new()));
        }
        candidates.extend([
            (fk.clone(), mod_group.clone()),
            (insn.key.clone(), mod_group.clone()),
            (fk.clone(), String::new()),
            // base key without mods: the harvest keeps some modified forms under the base
            // key with the "" group (e.g. IMAD.U32 with a UR source = the MOV idiom; ktest sass
            // 2026-08-05: (IMAD_R_R_R_UR, "U32") REJ by kind, (fk,"") absent).
            (insn.key.clone(), String::new()),
            (format!("{fk}_?"), String::new()),
        ]);
        // UBLKCP: the two address-space letters are an ORDERED pair -- destination, then source.
        if insn.opcode == "UBLKCP" {
            let spaces: Vec<&str> = insn
                .modifiers
                .iter()
                .map(|m| m.trim_start_matches('.'))
                .filter(|m| *m == "G" || *m == "S")
                .collect();
            if spaces == ["G", "S"] || spaces == ["S", "S"] {
                let dotted = format!("UBLKCP.{}.{}", spaces[0], spaces[1]);
                candidates.retain(|(k, _)| k.starts_with(&dotted));
                if !candidates.iter().any(|(k, g)| table.entries.get(k).is_some_and(|e| e.mod_groups.contains_key(g))) {
                    anyhow::bail!(
                        "encode error at {}: {dotted} (the bulk copy {}) has no measured row in this table; the \
                         sorted modifier group would select the UBLKCP.S.G word (the load) -- refused",
                        insn.raw_text.trim(),
                        if spaces[0] == "G" { "shared -> global, the TMA bulk store" } else { "shared -> shared" }
                    );
                }
            }
        }
        // cuobjdump prints SM120 LDGSTS.128 as `LDGSTS.E.128`, while the harvested
        // table records the same encoding under the more explicit cache-policy group.
        if insn.opcode == "LDGSTS" && mod_group == "128,E" {
            candidates.push((insn.key.clone(), "128,BYPASS,E,LTC128B".to_string()));
        }
        // BUG-028: trailing immediates with DEFAULT (zero) payload.
        let n_drop = insn
            .operands
            .iter()
            .rev()
            .take_while(|o| matches!(o, Operand::Imm32(0) | Operand::Imm64(0)))
            .count();
        if n_drop > 0 && n_drop < insn.operands.len() {
            let clean_opcode: String = insn
                .opcode_full
                .split('.')
                .filter(|part| !part.is_empty() && !part.starts_with('?'))
                .collect::<Vec<_>>()
                .join(".");
            for d in 1..=n_drop {
                let sig: String = insn.operands[..insn.operands.len() - d]
                    .iter()
                    .map(|op| format!("_{}", crate::parser::operand_type_label_pub(op)))
                    .collect();
                let fk_c = format!("{clean_opcode}{sig}");
                let k_c = format!("{}{}", insn.opcode, sig);
                candidates.push((fk_c.clone(), mod_group.clone()));
                candidates.push((k_c.clone(), mod_group.clone()));
                candidates.push((fk_c, String::new()));
                candidates.push((k_c, String::new()));
            }
        }
        // BUG-179: `[R+URZ+imm]` -> ARI fallback.
        if insn.operands.iter().any(|op| {
            matches!(
                op,
                Operand::Addr {
                    ur_reg: Some(255),
                    ..
                }
            )
        }) {
            let ari_sig: String = insn
                .operands
                .iter()
                .map(|op| match op {
                    Operand::Addr {
                        ur_reg: Some(255), ..
                    } => "_ARI".to_string(),
                    _ => format!("_{}", crate::parser::operand_type_label_pub(op)),
                })
                .collect();
            let clean_opcode: String = insn
                .opcode_full
                .split('.')
                .filter(|p| !p.is_empty() && !p.starts_with('?'))
                .collect::<Vec<_>>()
                .join(".");
            let fk_ari = format!("{clean_opcode}{ari_sig}");
            let k_ari = format!("{}{}", insn.opcode, ari_sig);
            candidates.push((fk_ari, mod_group.clone()));
            candidates.push((k_ari, mod_group.clone()));
        }
        // BUG-398: `c[b][UR+off]` -> cAI fallback.
        if insn.operands.iter().any(|op| {
            matches!(
                op,
                Operand::ConstMem {
                    ur_reg: Some(_),
                    base_reg: None,
                    ..
                }
            )
        }) {
            let cai_sig: String = insn
                .operands
                .iter()
                .map(|op| match op {
                    Operand::ConstMem {
                        ur_reg: Some(_),
                        base_reg: None,
                        ..
                    } => "_cAI".to_string(),
                    _ => format!("_{}", crate::parser::operand_type_label_pub(op)),
                })
                .collect();
            let clean_opcode: String = insn
                .opcode_full
                .split('.')
                .filter(|p| !p.is_empty() && !p.starts_with('?'))
                .collect::<Vec<_>>()
                .join(".");
            let fk_cai = format!("{clean_opcode}{cai_sig}");
            let k_cai = format!("{}{}", insn.opcode, cai_sig);
            candidates.push((fk_cai.clone(), mod_group.clone()));
            candidates.push((k_cai.clone(), mod_group.clone()));
            candidates.push((fk_cai, String::new()));
            candidates.push((k_cai, String::new()));
        }
        // BUG-448 / BUG-464: bare "[URm(+off)]" -> ARURI64 / ARURI fallback.
        if insn.operands.iter().any(|op| {
            matches!(
                op,
                Operand::Addr {
                    ur_reg: Some(_),
                    base_reg: None,
                    ..
                }
            )
        }) {
            let clean_opcode: String = insn
                .opcode_full
                .split('.')
                .filter(|p| !p.is_empty() && !p.starts_with('?'))
                .collect::<Vec<_>>()
                .join(".");
            let aruri64_sig: String = insn
                .operands
                .iter()
                .map(|op| match op {
                    Operand::Addr {
                        ur_reg: Some(_),
                        base_reg: None,
                        ..
                    } => "_ARURI64".to_string(),
                    _ => format!("_{}", crate::parser::operand_type_label_pub(op)),
                })
                .collect();
            let fk_a64 = format!("{clean_opcode}{aruri64_sig}");
            let k_a64 = format!("{}{}", insn.opcode, aruri64_sig);
            candidates.push((fk_a64.clone(), mod_group.clone()));
            candidates.push((k_a64.clone(), mod_group.clone()));
            candidates.push((fk_a64, String::new()));
            candidates.push((k_a64, String::new()));
            let aruri_sig: String = insn
                .operands
                .iter()
                .map(|op| match op {
                    Operand::Addr {
                        ur_reg: Some(_),
                        base_reg: None,
                        ..
                    } => "_ARURI".to_string(),
                    _ => format!("_{}", crate::parser::operand_type_label_pub(op)),
                })
                .collect();
            let fk_aruri = format!("{clean_opcode}{aruri_sig}");
            let k_aruri = format!("{}{}", insn.opcode, aruri_sig);
            candidates.push((fk_aruri.clone(), mod_group.clone()));
            candidates.push((k_aruri.clone(), mod_group.clone()));
            candidates.push((fk_aruri, String::new()));
            candidates.push((k_aruri, String::new()));
        }
        candidates.dedup();

        for (k, mg) in &candidates {
            if let Some(e) = table.get(k, mg) {
                if entry_matches_operands(insn, e).is_ok()
                    && check_fp32x2_suffixes(insn, e, table.ef_flags).is_ok()
                    && zero_payload_junk(insn, k, e, table).is_none()
                {
                    entry = Some(e);
                    selected_mg = mg.as_str();
                    selected_key = k.as_str();
                    break;
                }
            }
        }
    }
    let entry = entry.with_context(|| {
        // Build diagnostic attempts list ONLY on lookup failure.
        let mut attempts: Vec<String> = Vec::with_capacity(candidates.len());
        for (k, mg) in &candidates {
            match table.get(k, mg) {
                Some(e) => match entry_matches_operands(insn, e) {
                    Ok(()) => {
                        if let Err(why) = check_fp32x2_suffixes(insn, e, table.ef_flags) {
                            attempts.push(format!("({k}, \"{mg}\") REJECTED: {why}"));
                        } else if let Some(why) = zero_payload_junk(insn, k, e, table) {
                            attempts.push(format!("({k}, \"{mg}\") REJECTED: {why}"));
                        }
                    }
                    Err(why) => attempts.push(format!("({k}, \"{mg}\") REJECTED: {why}")),
                },
                None => attempts.push(format!("({k}, \"{mg}\") not in table")),
            }
        }
        let mut msg = format!(
            "no operand-compatible table entry; attempted keys: [{}]",
            attempts.join("; "));
        // BUG-001: PRMT's silent swap trap — authors coming from PTX write
        // `prmt.b32 d, a, b, c` (selector LAST), but the SASS/nvdisasm operand
        // order is (d, a, sel, b) — selector THIRD. All-register text is
        // accepted either way and encodes the operands in hardware order, so a
        // PTX-order line silently swaps the selector and b. Say so at the one
        // place the mismatch becomes visible (a failing form lookup).
        if insn.opcode == "PRMT" {
            msg.push_str(
                ". PRMT note: SASS operand order is (d, a, sel, b) — the selector is                  operand 3 (PTX prmt.b32 is d, a, b, c). PTX-order text swaps sel and b                  SILENTLY for the all-register form; write hardware order (see README                  errata, BUG-001)");
        }
        if insn.opcode == "IMAD" && insn.modifiers.iter().any(|m| m == ".HI") {
            if table.target_sm() == 120 {
                msg.push_str(
                    ". IMAD.HI note (BUG-002): on sm_120 the harvested `IMAD.HI` encodings \
                     are executed by silicon as IMAD.WIDE.U32 (Rd = LOW half, Rd+1 \
                     CLOBBERED); the bogus entries were removed, so the text now fails \
                     fail-closed. Use `IMAD.WIDE[.U32] Rd, Ra, Rb, RZ` and read Rd+1, \
                     or the 5-operand pout form");
            } else {
                msg.push_str(
                    ". IMAD.HI note (BUG-049): the BUG-002 hard reject is scoped to \
                     sm_120 silicon; on this target the table simply has no \
                     operand-compatible entry for this IMAD.HI form (harvest gap), \
                     so the text fails honestly here");
            }
        }
        if matches!(insn.opcode.as_str(), "ULOP3" | "UPLOP3") {
            msg.push_str(
                ". UP-write note (BUG-030): the silicon-blessed UP-writing form is \
                 `ULOP3.LUT UPd, URd, URa, imm_b, URc, lut8, !UPx` (7 operands; the \
                 short UP-write shape was a harvest phantom and was removed). \
                 UPLOP3.LUT takes UPd, UPT, UPT, UPT, UPc_src and two tiny lattice \
                 immediates (value<<6 / value<<2), e.g. \
                 `UPLOP3.LUT UP0, UPT, UPT, UPT, UPT, 0x80, 0x8`");
        }
        // RT3A-03 (P0): if any candidate key carries a `"TRAP_715*"` silicon_status quarantine,
        // surface the Trap-715 refusal prominently even when operand suffixes also mismatched.
        for (k, mg) in &candidates {
            if let Some(status) = table.silicon_status_for(k, mg) {
                if status.starts_with("TRAP_715") {
                    return format!(
                        "encode error at {}: instruction `{}` (key `{}`, mod_group `{}`) is quarantined on sm_{} \
                         with silicon_status `{}` (throws unconditional CUDA_ERROR_ILLEGAL_INSTRUCTION / Trap 715 \
                         on physical silicon; retained for decode-only forensic auditing)",
                        insn.raw_text.trim(),
                        insn.opcode_full,
                        k,
                        mg,
                        table.target_sm(),
                        status,
                    );
                }
            }
        }
        msg
    })?;
    // RT3A-03 (P0): fail-closed enforcement of `"silicon_status": "TRAP_715*"` quarantines on byte
    // production (covers `cubit encode`, `cubit asm`, `cubit asm-text`, `cubit::assemble`, etc.;
    // `DecodeIndex::decode` / `cubit disassemble` remain available for forensic auditing).
    if let Some(status) = table.silicon_status_for(selected_key, selected_mg) {
        if status.starts_with("TRAP_715") {
            anyhow::bail!(
                "encode error at {}: instruction `{}` (key `{}`, mod_group `{}`) is quarantined on sm_{} \
                 with silicon_status `{}` (throws unconditional CUDA_ERROR_ILLEGAL_INSTRUCTION / Trap 715 \
                 on physical silicon; retained for decode-only forensic auditing)",
                insn.raw_text.trim(),
                insn.opcode_full,
                selected_key,
                selected_mg,
                table.target_sm(),
                status,
            );
        }
    }
    if let Some(k64) = &aruri64_key_present {
        if !selected_key.contains("ARURI64") {
            anyhow::bail!(
                "encode error at {}: the `.64` uniform-indexed address names the measured {k64} rows, which have no row \
                 for this modifier group (nvdisasm names the word with a `???` glyph or not at all); refusing to mint the \
                 U32 twin ({selected_key}) for a `.64` text",
                insn.raw_text
            );
        }
    }
    // BUG-002 guard: IMAD.HI text must never ride an entry that does not
    // encode the HI modifier (silicon: such words are IMAD.WIDE.U32 and
    // clobber Rd+1).
    if errata_enabled {
        check_imad_hi_erratum(insn, table, entry)?;
    }
    check_native_imad_hi_modifiers(insn, table, entry)?;
    check_lea_sign_glyphs(insn, entry)?;
    // A16 (found 2026-11-05 writing the ARRIVES probe, fixed 2026-11-06, T-11): the guard bits
    // [15:12] carry only (predicate, negation); whether they name `P2` or `UP2` follows the
    // row's family (`printer::guard_is_uniform_family` -- the uniform datapath: U*, LDCU,
    // SYNCS_UR*, S2UR, CS2UR, LDTM, STTM). A vector guard written on a uniform-datapath form
    // (`@!P2 SYNCS.EXCH.64 URZ, [UR8], UR6`) therefore assembled silently as the word nvdisasm
    // names `@!UP2 SYNCS.EXCH.64 ...`, and the init ran under an uninitialised UP2. Refuse the
    // mismatch with the family named; `@PT` / `@UPT` read no register and stay interchangeable.
    if let Some(g) = &insn.guard {
        let family_uniform = crate::printer::guard_is_uniform_family(selected_key);
        if g.pred != 7 && g.uniform != family_uniform {
            let (written, wanted) = if g.uniform { ("UP", "P") } else { ("P", "UP") };
            anyhow::bail!(
                "encode error at {}: predicate bank mismatch (A16) -- the guard @{}{}{} names a {} \
                 predicate, but {} is a {} instruction (table key {}) whose guard bits [15:12] \
                 name {}{}: the word would assemble as @{}{}{} silently. Write the {} guard, or \
                 guard a branch around the instruction",
                insn.raw_text.trim(),
                if g.negated { "!" } else { "" }, written, g.pred,
                if g.uniform { "uniform" } else { "vector" },
                insn.opcode_full,
                if family_uniform { "uniform-datapath" } else { "vector-datapath" },
                selected_key, wanted, g.pred,
                if g.negated { "!" } else { "" }, wanted, g.pred,
                if family_uniform { "@UPn" } else { "@Pn" },
            );
        }
    }
    // BUG-178 (iter85, front MAIN; queue = fleet note 177 sec.5(b) "178-kand"):
    // a non-branch Label operand (any non-numeric identifier) degraded through
    // the `Label -> "II"` key family onto a BAKED-immediate row — a table
    // entry that carries the constant in and_base and owns NO field for that
    // token — and the encoder silently emitted the row's constant, whatever
    // the identifier said. Concrete lane (parser.rs "QNAN intentionally NOT
    // special-cased" quirk): `FSEL R7, RZ, QNAN`, `FSEL R7, RZ, -QNAN` and
    // `FSEL R7, RZ, FOOBAR` all emitted the SAME +QNAN word via the
    // `FSEL_R_R_II_P` row (and_base 0x7FC00000 on [32:64)) — sign and typos
    // vanished at byte production. sm120 has no such row and was already
    // fail-closed. Doctrine after this fix: symbolic float constants are
    // admitted ONLY when the winning row's baked constant equals the symbol;
    // unknown identifiers refuse with attribution. Like BUG-091 (branch
    // labels) this gate is NOT CUBIT_DISABLE_ERRATA-unlockable: it guards
    // against silent word fabrication, not against silicon behaviour.
    check_label_baked_symbol(insn, entry)?;
    // BUG-183 (iter87, front2; queue = fleet note 178 sec.5(b) "183-kand"):
    // Label-on-imm-FIELD silent lane -- sibling of the BUG-178 baked-imm gate
    // (that one owns the no-field rows; this one owns the rows whose entry
    // carries an immediate extraction for the label's token). Both gates
    // refuse at byte production; compose order is irrelevant (disjoint
    // has-field polarity).
    check_label_imm_field(insn, entry)?;
    // BUG-272: bare-register operand suffixes the winning row cannot consume
    // must fail closed instead of being silently dropped (see the gate).
    check_operand_suffixes(insn, entry, crate::table::is_sm103a_encoding_family(table.ef_flags))?;
    if debug_lookup_enabled() {
        eprintln!(
            "[lookup] fk={} key={} mod_group={:?} -> fields={:?}",
            fk,
            insn.key,
            mod_group,
            entry
                .fields
                .iter()
                .map(|f| (format!("{:?}", f.extraction), f.shift, f.bits, f.token_idx))
                .collect::<Vec<_>>()
        );
    }
    // BUG-185: always-on (not CUBIT_DISABLE_ERRATA-gated) — the check compares
    // the textual idesc against its hardware-derived value on rows that have
    // no idesc window; passing text is byte-neutral, refusing prevents a
    // silent fabrication.
    check_idesc_derived(insn, entry)?;

    let mut code = entry.and_base;

    // Apply field extractions
    for field in &entry.fields {
        // b9 phase-3 #7: WARPSYNC.COLLECTIVE's `(label)` payload is owned by
        // apply_branch_encoding's REL16 fixup (same doctrine as BUG-023 for
        // branch ops): the legacy harvest rows carry a bogus imm field over
        // that window which would read the RESOLVED BranchTarget address and
        // smear it across [49:18]. Skip the table field; the fixup writes the
        // real payload afterwards.
        if insn.opcode == "WARPSYNC"
            && matches!(
                get_op(insn, field.token_idx),
                Some(Operand::BranchTarget(_))
                    | Some(Operand::Label(_))
                    | Some(Operand::Imm32(_))
                    | Some(Operand::Imm64(_))
            )
        {
            continue;
        }
        let value = extract_value(insn, field)?;
        let mask128 = (field.mask as u128) << field.shift;
        code = (code & !mask128) | ((value as u128 & field.mask as u128) << field.shift);
    }

    // BUG-452: symmetric mint-side claim-forbid guard. The decoder drops
    // claim candidates carrying these payload values (donor-first narrowing:
    // vendor refuses or '???'-glyphs this shape, e.g. a64/desc base==255);
    // never mint such a word. Fail closed with the guard coordinates.
    for cf in &entry.claim_forbid {
        if cf.rejects(code) {
            anyhow::bail!(
                "encode error at {}: operand payload value at bits [{}:{}) is claim-forbidden (BUG-452 narrowing: vendor-illegal/'???'-glyph shape)",
                insn.opcode_full, cf.shift, cf.shift + cf.bits
            );
        }
    }
    // BUG-140: aggregate per-operand coverage audit (TIER-2 promotion of the
    // BUG-139 soft lint). The field loop keeps the legacy masked payloads;
    // the audit fail-closes on operand bits NOTHING carries (model below).
    aggregate_fit_audit(insn, entry, table)?;

    // (carry pred / drain fixes applied below after guard)

    // SM120 abs/neg modifier bits on register operands.
    // These are separate from the operand key (key always uses "R").
    //   abs on Rb (operand index 2 for ALU): lo bit 62
    //   neg on Rb: lo bit 63
    //   abs on Ra (operand index 1 for ALU): hi bit 9  (bit 73 overall)
    //   neg on Ra: hi bit 8  (bit 72 overall)
    {
        // NVIDIA SM120 BMSK sign bits are inert; they never describe
        // arithmetic operand signs (re_sm120_bmsk_uf2i_nvdisasm.json).
        // I2FP R/UR sources likewise have text-inert62/63/72/73 bits;
        // signedness is a datatype modifier, not a register negation.
        // IMAD on SM120 (the whole base since session T-20, 2026-11-08; the `.HI` groups since T-17): the generic
        // sign window carries no operand sign on IMAD. Bit 72 -- the generic `-Ra` slot, cubit's BUG-296 reading --
        // prints nothing on any IMAD form for nvdisasm 13.1 on SM120 / SM121 / SM103 / SM100 and is compute-inert
        // on sm_120 silicon (NEEDS 53, `pt-needs53`: plain `IMAD` and the same word with bit 72 set both compute
        // a*b+c; the `-Rc` control, bit 75, computes a*b-c); bits 62 / 63 are text-inert on the register forms,
        // 73 is the `.U32` modifier and 74 the `.X` form. Every real sign of the family is a field of its measured
        // row (`-Rc` at 75; `-URc` at 63 on the UR-addend form), so the generic emit has nothing to add -- and a
        // sign without a field is refused below instead of minting a bit the hardware ignores (silent wrong code
        // until T-20: `IMAD R5, -R4, R3, R2` assembled to the plain a*b+c word plus bit 72).
        // 2026-11-09 (session T-25): the same law on every table whose IMAD row is a measured one (`row_probe`, the T-23
        // per-row passes on sm121a / sm103a / sm100a): a measured row names its real signs as fields and fails closed on
        // bit 72, so minting it there assembled a word the decoder rejects (bug296's sm121a leg under the measured rows).
        let native_hi = insn.opcode == "IMAD" && (table.target_sm() == 120 || entry.row_probe);
        let sign_law_base = table.target_sm() == 120 && matches!(insn.opcode.as_str(), "BMSK" | "I2FP");
        let non_alu_base = matches!(
            insn.opcode.as_str(),
            "LDG" | "LDL" | "LDS" | "LDC" | "LDCU" | "STG" | "STL" | "STS" |
            "ATOM" | "RED" | "BRA" | "BSSY" | "BSYNC" | "EXIT" | "RET" |
            "BAR" | "S2R" | "S2UR" | "LDSM" | "LDGSTS" | "QMMA" |
            // BUG-281: I2I sign law measured text-INERT x4 models on the
            // 2-op 0x238 lattice (arb281 singles b62/63/72/73 + comps) --
            // the generic emit minted b72/b73 for '-Ra'/'|Ra|' texts that
            // nvdisasm reads sign-LESS (silent wrong-code, measured pre-fix
            // on pub pyo3-72eaa3e). Excluded: signed texts now fall to the
            // encode-verify roundtrip = fail-closed. Mirror arm: decoder
            // ghost-sign exclusion (I2IP BUG-282 precedent).
            "I2I" |
            // BUG-296: I2IP sign law measured by arb282/arb284 on the
            // 0x7239 4-op lattice (x4 models): b62/b63 text-INERT (arb282
            // E2), b72 = opmod:H1 field on tok4, b73 = BUG-275 opaque enum
            // gap (fail-closed table-side), b74/b75 = sibling ''.SAT'' /
            // ''.SATRELU'' row and_base bits. The generic emit therefore
            // minted SILENT WRONG-CODE in four lanes (measured pre-fix on
            // pub pyo3-4941ec5, work/bug296/measure_pre296): '-Ra' -> b72
            // -> decode ''.H1'' cross-read, '+-Rb' -> b62/b63 -> decode
            // plain (drop), '-Rc' -> b75 -> decode ''.SATRELU'', '|Rc|'
            // -> b74 -> decode ''.SAT''. Excluded: signed texts fall to
            // the encode-verify roundtrip / the BUG-296 bail below.
            // Decoder ghost-sign exclusion for the whole I2IP base was
            // already armed by BUG-282.
            "I2IP" |
            // BUG-283: MOVM sign law measured by arb283 (x4 models) on the
            // 0x23a MT88 lane: b62/b63/b72/b73 text-INERT (D singles), and
            // b74/b75/b78/b79 = the [79:75] sub-op name-space (G sweep) --
            // i.e. NO sign-modifiable register operands. The generic emit
            // minted a ghost bit for authored '-R4' (measured post-graft
            // pre-arm: 0x23a|b80 word for '@P0 MOVM.16.MT88 R0, -R4' =
            // silent wrong-code). Excluded: signed texts hit the BUG-283
            // fail-closed bail below. Decoder mirror arms: prio-3 gate +
            // ghost post-pass exclusion (decoder.rs).
            "MOVM" |
            // BUG-308: F2I/F2IP/USHF sign law measured by arb308 (x4 vendor
            // models, full measure308b shape census on publish pyo3-9436f8c).
            // These bases have sign-modifiable register operands ONLY on the
            // sm120/sm121a era F2I.*_R_R rows with field-carried
            // neg@63/abs@62 on tok2 (vendor prints '-R'/'|R|' there; all
            // other sign-window bits are law bits: dst-type S/U sel b72,
            // USHF size/W b73..b75, F2IP hsel-H1 b72 / .RELU b75 / inert
            // b62,b63,b73). The era rows carry fields, so the generic emit
            // must stay out of the way (has_field_* already skips them,
            // belt-and-braces); every other signed operand text hits the
            // BUG-308 fail-closed bail below. Pre-arm measured silent
            // classes: vm-gated NOOP author-drop (e.g. 'F2I.F64.FLOOR R4,
            // -R6' == plain word) and vm-surviving cross-mints (USHF op1
            // sign -> shift-imm bit63/62 '0x80000006'; USHF '|' on dest ->
            // S32->U32 flip; F2IP '-R6' -> hsel .H1; F2IP '-R10' -> .RELU;
            // F2I F64-rows '-R6' -> dst-type U32 drop).
            "F2I" | "F2IP" | "USHF" |
            // BUG-303 (sign-arm parity): mirror of the decoder arm sets
            // BUG-224 (SYNCS) and BUG-225 (57-base census batch, decoder.rs
            // is_225_armed). These bases have NO sign-modifiable register
            // operands (arb224 graft x3; 225 census x3 tables, corpus
            // exposure ZERO). Pre-fix the generic emit minted ghost
            // abs/neg bits for authored signs on them -- measured live
            // lanes (work/bug303/measure_pre303, pub pyo3-704a17f):
            //   298 P2R '-R12' sm121a        -> b63 -> decode imm
            //      '0x80000000' cross-read (silent wrong-code)
            //   299 SHFL.BFLY '-R10'/'|R21|' sm120 -> word our own decode
            //      REJECTS (CLI asm wrote it silently, rc=0)
            //   300 SHFL.IDX '-R23' sm120/sm121a -> decode reads
            //      imm '0x80001f' + PT glyph / junk tail 'UR0'
            //   301 MATCH.ANY '-R5' / 302 R2UR '-R5' -> undecodable word,
            //      both legs
            //   SYNCS.A1T0.ARRIVE.TRANS64 '-R6' sm120 -> b63 -> decode
            //      imm-neighbor '[R5+URZ+-0x800000]' cross-read
            // Signed texts on these bases now fall to the BUG-303 bail
            // below (field-carried signs stay legal; census iter153:
            // UTCHMMA/UTCIMMA/UTCQMMA neg on II tokens, CCTL/BREAK/ELECT
            // singles -- all non-Reg tokens, unaffected).
            "SYNCS" |
            "NANOSLEEP" | "DEPBAR" | "LDGDEPBAR" | "ERRBAR" | "CGAERRBAR" |
            "UCGABAR" | "UTCBAR" | "BPT" | "MEMBAR" | "ACQBULK" |
            "ACQSHMINIT" | "ENDCOLLECTIVE" | "CCTL" | "YIELD" | "PREEXIT" |
            "WARPSYNC" | "ELECT" | "MATCH" | "B2R" | "CS2R" | "CS2UR" |
            "P2R" | "BREAK" | "BRX" | "CALL" | "BMOV" |
            "UGETNEXTWORKID" | "UVIRTCOUNT" | "QSPC" | "RPCMOV" | "SHFL" |
            "UBLKCP" | "UBLKPF" | "UBLKRED" | "R2P" | "R2UR" | "UP2UR" |
            "LDTM" | "STTM" | "STAS" | "STSM" | "UTCCP" | "UTMALDG" |
            "UTMAPF" | "UTMAREDG" | "UTMASTG" | "UTMACCTL" |
            "UTMACMDFLUSH" | "UTCATOMSWS" | "UTCHMMA" | "UTCIMMA" |
            "UTCQMMA" | "SULD"
        );
        let is_alu = !(native_hi || sign_law_base || non_alu_base);
        if is_alu {
            // Find Ra (typically operand index 1) and Rb (operand index 2)
            // For most ALU: op0=Rd, op1=Ra, op2=Rb
            let skip_preds = insn
                .operands
                .iter()
                .take_while(|o| matches!(o, Operand::Pred { .. } | Operand::UPred { .. }))
                .count();
            // For standard ALU: [Rd, Ra, Rb, ...] — Rd is a Reg, so ra/rb follow it.
            // For predicate-dest instructions (DSETP, FSETP, ISETP): [P, P, Ra, Rb, ...]
            // — the first non-pred is Ra, not Rd.
            let has_reg_dest = matches!(insn.operands.first(), Some(Operand::Reg { .. } | Operand::UReg { .. }));
            let ra_idx = if has_reg_dest {
                skip_preds + 1
            } else {
                skip_preds
            };
            let rb_idx = if has_reg_dest {
                skip_preds + 2
            } else {
                skip_preds + 1
            };
            let ra_tok = (ra_idx + 1) as i32;
            let rb_tok = (rb_idx + 1) as i32;

            // Skip generic neg/abs if the table entry already has a field-level
            // neg/abs for the same operand token. Field-level handling uses the
            // correct bit position for each instruction variant; the generic
            // code assumes fixed positions (72/73 for Ra, 62/63 for Rb) which
            // are wrong for variants where operand indices shift (e.g. _P_ prefix).
            let has_field_neg = |tok: i32| -> bool {
                entry.fields.iter().any(|f| {
                    f.token_idx == tok
                        && matches!(f.extraction, Extraction::Neg | Extraction::NegShl1)
                })
            };
            let has_field_abs = |tok: i32| -> bool {
                entry
                    .fields
                    .iter()
                    .any(|f| f.token_idx == tok && matches!(f.extraction, Extraction::Abs))
            };

            // abs/neg on UR source operands counts too (e.g. FFMA R8, R3, |UR16|, RZ
            // needs abs-Rb bit62 set; the earlier Reg-only match dropped it silently).
            let is_abs = |o: Option<&Operand>| -> bool {
                matches!(
                    o,
                    Some(Operand::Reg { abs: true, .. }) | Some(Operand::UReg { abs: true, .. })
                )
            };
            let is_neg = |o: Option<&Operand>| -> bool {
                matches!(
                    o,
                    Some(Operand::Reg { neg: true, .. }) | Some(Operand::UReg { neg: true, .. })
                )
            };

            if !has_field_abs(rb_tok) && is_abs(insn.operands.get(rb_idx)) {
                code |= 1u128 << 62; // abs Rb
            }
            if !has_field_neg(rb_tok) && is_neg(insn.operands.get(rb_idx)) {
                code |= 1u128 << 63; // neg Rb
            }
            if !has_field_abs(ra_tok) && is_abs(insn.operands.get(ra_idx)) {
                code |= 1u128 << 73; // abs Ra (hi bit 9)
            }
            if !has_field_neg(ra_tok) && is_neg(insn.operands.get(ra_idx)) {
                code |= 1u128 << 72; // neg Ra (hi bit 8)
            }
            // Third source (Rc slot, e.g. Ops[3] in DSETP/FFMA): abs at 74, neg at 75,
            // mirroring the Ra slot pair. Guards via has_field_* as above.
            let rc_idx = rb_idx + 1;
            let rc_tok = rb_tok + 1;
            if !has_field_abs(rc_tok) && is_abs(insn.operands.get(rc_idx)) {
                code |= 1u128 << 74;
            }
            if !has_field_neg(rc_tok) && is_neg(insn.operands.get(rc_idx)) {
                code |= 1u128 << 75;
            }
        }
    }

    if table.target_sm() == 120 && matches!(insn.opcode.as_str(), "BMSK" | "I2FP")
        && insn.operands.iter().any(|operand| matches!(operand,
            Operand::Reg { neg: true, .. } | Operand::Reg { abs: true, .. }
            | Operand::UReg { neg: true, .. } | Operand::UReg { abs: true, .. }))
    {
        anyhow::bail!("{} has no signed or absolute register operand encoding on SM120: {}", insn.opcode, insn.raw_text.trim());
    }

    // NEEDS 53 fail-closed (session T-20, 2026-11-08): on SM120 a sign or abs glyph on an IMAD register operand is
    // legal only where the measured row carries it as a field (`-Rc` at bit 75; `-URc` at bit 63 on the UR-addend
    // form). The generic emit above is off for the base (see `native_hi`), so without this check `-Ra` / `|Ra|` /
    // `-Rb` / `|Rb|` would assemble to the unsigned word -- the silent sign-drop the LEA / I2I / I2IP arms refuse.
    // 2026-11-09 (session T-25): on the other tables the rule follows the row -- a measured IMAD row (`row_probe`) refuses the
    // sign it has no field for, exactly as on sm120; a harvest row keeps the generic window until its measurement.
    if debug_encode_enabled() {
        eprintln!("DBG entry key={} mg={} row_probe={} fields={}", selected_key, selected_mg, entry.row_probe, entry.fields.len());
    }
    if insn.opcode == "IMAD" && (table.target_sm() == 120 || entry.row_probe) {
        for (idx, operand) in insn.operands.iter().enumerate() {
            let (neg, abs) = match operand {
                Operand::Reg { neg, abs, .. } | Operand::UReg { neg, abs, .. } => (*neg, *abs),
                _ => continue,
            };
            let tok = (idx + 1) as i32;
            let carried = |want_abs: bool| {
                entry.fields.iter().any(|f| f.token_idx == tok && if want_abs {
                    matches!(f.extraction, Extraction::Abs | Extraction::NegAbs)
                } else {
                    matches!(f.extraction, Extraction::Neg | Extraction::NegShl1 | Extraction::NegAbs)
                })
            };
            if (neg && !carried(false)) || (abs && !carried(true)) {
                anyhow::bail!(
                    "NEEDS 53: IMAD has no encoding for the signed / absolute operand {} of `{}` -- bit 72 (cubit's former \
                     `-Ra` reading, BUG-296) prints nothing for nvdisasm on any IMAD form and is compute-inert on sm_120 \
                     silicon (pt-needs53, 2026-11-08: a*b+c with and without it); only the addend's sign is encodable \
                     (`-Rc`, bit 75; `-URc`, bit 63 on the UR-addend form). Refusing instead of minting an inert bit.",
                    idx + 1, insn.raw_text.trim()
                );
            }
        }
    }

    // BUG-281 fail-closed: I2I has NO sign-modifiable register operands
    // (arb281 x4 models: b62/63/72/73 text-inert on the 2-op 0x238
    // lattice). The family is excluded from the generic sign emit above;
    // signed operand texts must not fall through as silently-dropped
    // plain words (verify_mod_group_retained sees mnemonic mods only).
    if insn.opcode.as_str() == "I2I"
        && insn.operands.iter().any(|o| {
            matches!(
                o,
                Operand::Reg { neg: true, .. }
                    | Operand::Reg { abs: true, .. }
                    | Operand::UReg { neg: true, .. }
                    | Operand::UReg { abs: true, .. }
            )
        })
    {
        anyhow::bail!(
            "BUG-281: signed register operand on I2I has no vendor encoding \
             (sign window measured text-INERT x4: arb281); refusing silent \
             sign-drop for insn: {}",
            insn.raw_text.trim()
        );
    }

    // BUG-296 fail-closed: I2IP has NO sign-modifiable register operands
    // either (arb282/arb284 x4 models on the 0x7239 4-op lattice; decoder
    // ghost-sign exclusion for the base armed by BUG-282). The family is
    // excluded from the generic sign emit above; signed operand texts must
    // not fall through as silently-dropped plain words nor as cross-reads
    // onto '.H1'/'.SAT'/'.SATRELU' sibling semantics (four silent lanes
    // measured pre-fix on pub pyo3-4941ec5).
    if insn.opcode.as_str() == "I2IP"
        && insn.operands.iter().any(|o| {
            matches!(
                o,
                Operand::Reg { neg: true, .. }
                    | Operand::Reg { abs: true, .. }
                    | Operand::UReg { neg: true, .. }
                    | Operand::UReg { abs: true, .. }
            )
        })
    {
        anyhow::bail!(
            "BUG-296: signed register operand on I2IP has no vendor encoding \
             (sign window measured text-INERT x4: arb282 E2; b72/b74/b75 \
             carry '.H1'/'.SAT'/'.SATRELU' sibling semantics); refusing \
             silent sign-drop / cross-read for insn: {}",
            insn.raw_text.trim()
        );
    }

    // BUG-283 fail-closed: MOVM has NO sign-modifiable register operands
    // (arb283 x4 models on the 0x23a MT88 lane: sign-window bits text-INERT,
    // b74/b75/b78/b79 carry the [79:75] sub-op name-space). The family is
    // excluded from the generic sign emit above; signed operand texts must
    // not fall through as silently-dropped plain words are minted ghost bits
    // (pre-arm measured: '-R4' minted a b80-ghost word).
    if insn.opcode.as_str() == "MOVM"
        && insn.operands.iter().any(|o| {
            matches!(
                o,
                Operand::Reg { neg: true, .. }
                    | Operand::Reg { abs: true, .. }
                    | Operand::UReg { neg: true, .. }
                    | Operand::UReg { abs: true, .. }
            )
        })
    {
        anyhow::bail!(
            "BUG-283: signed register operand on MOVM has no vendor encoding \
             (sign window measured text-INERT x4: arb283 D); refusing silent \
             sign-drop / ghost mint for insn: {}",
            insn.raw_text.trim()
        );
    }

    // BUG-303 fail-closed: encoder sign-arm parity with the decoder arm sets
    // BUG-224 (SYNCS) and BUG-225 (57-base census batch). Those bases have NO
    // sign-modifiable register operands (arb224; 225 census x3 tables, corpus
    // exposure ZERO), so the generic sign emit is excluded above in mirror.
    // A signed Reg/UReg operand that no table field consumes (Neg/NegShl1/Abs
    // extraction on its token) must not survive as a silently-dropped glyph
    // nor mint ghost bits -- see the lane list on the exclusion arm. This
    // single arm closes 298/299/300/301/302; field-carried signs (census
    // iter153: only UTC*MMA II-token negs + CCTL/BREAK/ELECT singles) keep
    // their row-level path.
    {
        let is_303_armed = matches!(
            insn.opcode.as_str(),
            "SYNCS"
                | "NANOSLEEP"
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
        if is_303_armed {
            let field_neg = |tok: i32| -> bool {
                entry.fields.iter().any(|f| {
                    f.token_idx == tok
                        && matches!(f.extraction, Extraction::Neg | Extraction::NegShl1)
                })
            };
            let field_abs = |tok: i32| -> bool {
                entry
                    .fields
                    .iter()
                    .any(|f| f.token_idx == tok && matches!(f.extraction, Extraction::Abs))
            };
            for (oi, op) in insn.operands.iter().enumerate() {
                let (neg, abs) = match op {
                    Operand::Reg { neg, abs, .. } | Operand::UReg { neg, abs, .. } => (*neg, *abs),
                    _ => (false, false),
                };
                if !(neg || abs) {
                    continue;
                }
                let tok = (oi + 1) as i32;
                if (neg && !field_neg(tok)) || (abs && !field_abs(tok)) {
                    anyhow::bail!(
                        "BUG-303: signed register operand on {} has no vendor \
                         encoding (decoder arm sets 224/225: no sign-modifiable \
                         register operands on this base; generic sign emit \
                         excluded in mirror); refusing silent sign-drop / \
                         ghost-bit mint / cross-read for insn: {}",
                        insn.opcode,
                        insn.raw_text.trim()
                    );
                }
            }
        }
    }

    // BUG-308 fail-closed: F2I/F2IP/USHF sign mirror (encoder side of the
    // decoder arms BUG-125 F2I + BUG-126 USHF + this one closes F2IP).
    // Measure: arb308 (nvdisasm raw -b x4 models on every live mint of the
    // measure308b shape census, publish pyo3-9436f8c) + census308 corpus
    // exposure (2,406-cubin battery x4 legs: ZERO authored-sign glyphs on
    // these bases; claimed nz-delta words are imm-window/subtype artifacts,
    // vendor-identical text). Law x4-agreeing on every probe:
    //   * the ONLY vendor-legal operand signs on these bases are the sm120/
    //     sm121a era F2I.*_R_R small-int lanes with field-carried
    //     neg@63/abs@62 on tok2 (e.g. 'F2I.S16.NTZ R4, -R6' prints '-R6' by
    //     nvdisasm too) -- those stay armed through the table field;
    //   * every other signed operand either mints nothing (vm-gated silent
    //     author-drop) or lands on a sibling law bit (type S/U sel,
    //     shift-imm window, hsel-H1, .RELU, W-toggle) = silent wrong-code.
    // Construction: allow only F2I operands whose token carries a field
    // Neg/NegShl1/Abs at shift 62/63 (the era mirror); refuse everything
    // else with attribution.
    {
        let is_308_armed = matches!(insn.opcode.as_str(), "F2I" | "F2IP" | "USHF");
        if is_308_armed {
            for (oi, op) in insn.operands.iter().enumerate() {
                let (neg, abs) = match op {
                    Operand::Reg { neg, abs, .. } | Operand::UReg { neg, abs, .. } => (*neg, *abs),
                    _ => (false, false),
                };
                if !(neg || abs) {
                    continue;
                }
                let tok = (oi + 1) as i32;
                let field_ok = insn.opcode.as_str() == "F2I"
                    && entry.fields.iter().any(|f| {
                        f.token_idx == tok
                            && (f.shift == 62 || f.shift == 63)
                            && matches!(
                                f.extraction,
                                Extraction::Neg | Extraction::NegShl1 | Extraction::Abs
                            )
                    });
                if !field_ok {
                    anyhow::bail!(
                        "BUG-308: signed register operand on {} has no vendor \
                         encoding here (arb308 x4: only era F2I.*_R_R lanes \
                         carry neg@63/abs@62 on tok2; elsewhere the sign \
                         window is type/imm/hsel law, and the pre-arm mint \
                         silently dropped the sign or cross-minted a law \
                         bit); refusing silent sign-drop / cross-mint for \
                         insn: {}",
                        insn.opcode,
                        insn.raw_text.trim()
                    );
                }
            }
        }
    }

    // BUG-352 fail-closed: HFMA2 dest sign has NO vendor encoding on any row
    // of any leg (table census x4: token_idx==1 neg/abs/negshl1 fields = ZERO
    // for the entire HFMA2 base; the only tok1 sign fields anywhere are
    // BRA/BREAK predicate slots, never Reg dests). The generic sign emit
    // above only addresses the Ra/Rb/Rc source slots, so an authored
    // '-Rd'/'|Rd'/'-|Rd|' fell through as the byte-identical PLAIN word
    // minted rc=0 (measured pre-fix on publish cubit-d1f3abc: 134/134
    // signed-dest texts == plain word wherever the plain form is legal;
    // corner327 dest_sign x3 + nvdisasm re-decode reads the minted word
    // back unsigned). arb352 law (nvdisasm 13.3.73 raw -b x4 models,
    // per-bit sweep 0..127 on every legal plain HFMA2 base word among the
    // R_R_R_R / R_R_UR_R / R_R_R_FI_FI / R_R_FI_FI_R / RELU[_P] shapes):
    // no single-bit perturbation of a legal HFMA2 word ever renders a
    // SIGNED DEST glyph on any model, while signed SOURCE glyphs do print
    // from their law bits (sweep self-validation). Src signs stay legal
    // through field/generic paths and are NOT in scope here. A signed dest
    // must therefore be the author's mistake (silicon performs the fma on
    // the unsigned inputs) -- refuse loudly instead of dropping intent.
    if insn.opcode.as_str() == "HFMA2" {
        let dest = insn
            .operands
            .iter()
            .find(|o| matches!(o, Operand::Reg { .. } | Operand::UReg { .. }));
        let (dneg, dabs) = match dest {
            Some(Operand::Reg { neg, abs, .. }) | Some(Operand::UReg { neg, abs, .. }) => {
                (*neg, *abs)
            }
            _ => (false, false),
        };
        if dneg || dabs {
            anyhow::bail!(
                "BUG-352: signed HFMA2 destination has no vendor encoding \\
                 (table census x4: zero tok1 neg/abs fields on HFMA2 rows; \\
                 arb352 per-bit sweep x4 models: no legal word renders a \\
                 signed dest glyph); refusing silent dest-sign drop for \\
                 insn: {}",
                insn.raw_text.trim()
            );
        }
    }

    // SM120: bits[15:12] of lo64 are ALWAYS the guard predicate.
    // Many mod_groups were learned from unconditional instructions only, so they
    // never learned the guard field and their and_base has guard=0 (from AND
    // across examples with different predicates). Force PT (7) as default.
    let has_full_guard_at_12 = entry.fields.iter().any(|f| {
        f.shift <= 12 && (f.shift + f.bits) >= 16 && matches!(f.extraction, Extraction::Guard)
    }) || (entry.fields.iter().any(|f| {
        f.shift <= 14
            && (f.shift + f.bits) >= 15
            && matches!(f.extraction, Extraction::Guard | Extraction::GuardLo3)
    }) && entry.fields.iter().any(|f| {
        f.shift == 15
            && f.bits == 1
            && matches!(
                f.extraction,
                Extraction::GuardNeg | Extraction::Inv | Extraction::Neg
            )
    }));
    if !has_full_guard_at_12 {
        let guard = guard_val(insn) as u128;
        code = (code & !(0xFu128 << 12)) | (guard << 12);
    }
    // Fixup: place operand registers at standard SM120 positions when the ISA
    // table's mod_group is missing the field (learned from limited examples).
    //
    // SM120 memory instruction layout (lo64):
    //   [15:0]  = opcode
    //   [23:16] = Rd (destination register for loads, or source for some ops)
    //   [31:24] = Ra (address base register from Addr/Desc operand)
    //   [39:32] = Rs (source register for stores, or secondary reg)
    {
        let is_mem_load = matches!(
            insn.opcode.as_str(),
            "LDG"
                | "LDL"
                | "LDS"
                | "LDC"
                | "LDCU"
                | "ATOM"
                | "ATOMS"
                | "ATOMG"
                | "RED"
                | "REDG"
                | "LDSM"
                | "LDGSTS"
                | "LD"
                | "LDGX"
        );

        // Rd at shift=16: for memory loads, operand 1 = destination register
        if is_mem_load {
            let has_rd_field = entry
                .fields
                .iter()
                .any(|f| f.shift == 16 && f.bits >= 8 && matches!(f.extraction, Extraction::Reg));
            if !has_rd_field {
                if let Some(Operand::Reg { num, .. }) = insn.operands.first() {
                    let mask = 0xFFu128 << 16;
                    code = (code & !mask) | ((*num as u128) << 16);
                }
            }
        }

        // Ra at shift=24: address base register from Addr operand
        let has_addr_reg_field = entry.fields.iter().any(|f| {
            f.shift == 24
                && f.bits >= 8
                && matches!(f.extraction, Extraction::Reg | Extraction::SubR(_))
        });
        if !has_addr_reg_field {
            for (oi, op) in insn.operands.iter().enumerate() {
                if let Operand::Addr {
                    base_reg: Some(r), ..
                } = op
                {
                    let tok = (oi + 1) as i32;
                    let addr_field_covered = entry.fields.iter().any(|f| {
                        f.token_idx == tok
                            && matches!(f.extraction, Extraction::Reg | Extraction::SubR(_))
                    });
                    if !addr_field_covered {
                        let mask = 0xFFu128 << 24;
                        code = (code & !mask) | ((*r as u128) << 24);
                    }
                    break;
                }
            }
        }
    }

    // Branch encoding (address-dependent, separate from field system)
    let sm120_family = crate::table::is_sm120_encoding_family(table.ef_flags);
    // WAVE-11 note: the 496 law is discriminated inside apply_branch_encoding by
    // ws496_target, which requires a REG operand -- that is exactly the
    // `[P,] Rn, <target>` form. The `ALL,COLLECTIVE` form has no register and keeps
    // the 16-scaled REL16 layout written by the normal field system (imm_shr2 /
    // imm_shr10), which is what main already did. Gating this on the row's field
    // signature alone was wrong: that row carries imm_shr2@16/8 too, so the gate
    // fired on it and re-encoded `0x70` as `0x80` (nvdisasm: 0x187948 is 0x70,
    // 0x1c7948 is 0x80).
    if sm120_family && insn.opcode == "WARPSYNC" {
        check_warpsync496_target(insn)?;
    }
    code = apply_branch_encoding(
        insn,
        code,
        &mod_group,
        crate::table::is_sm103a_encoding_family(table.ef_flags),
        sm120_family,
    );

    // Reuse bits [124:122] (Ra/Rb/Rc register cache reuse flags)
    code = apply_reuse_encoding(insn, code, entry)?;

    // Raw-address LDG/STG full rebuild: the ISA table's _ARI mod_groups for
    // .64/.128 variants have scattered 1-bit register fields and wrong opcodes
    // (the and_base is AND'd across too few examples). Instead of patching
    // individual fields, rebuild lo64 + hi_lower32 entirely using the known
    // SM120 memory instruction layout.
    //
    // SM120 raw-address layout (lo64):
    //   [11:0]  = base opcode (LDG=0x981, STG=0x986)
    //   [15:12] = guard predicate (PT=7)
    //   [23:16] = Rd (load destination) or 0 (store)
    //   [31:24] = Ra (address base register)
    //   [39:32] = Rs (store source register) or 0 (load)
    //   [63:40] = 24-bit signed offset
    //
    // hi_lower32 templates (from dARI entries, nvcc 12.8 SM120):
    //   LDG.E       → 0x0c1e1900    LDG.E.64  → 0x0c1e1b00    LDG.E.128 → 0x0c1e1d00
    //   STG.E       → 0x0c101900    STG.E.64  → 0x0c101b00    STG.E.128 → 0x0c101d00
    // sm_103a tables derived from the B300 corpus carry correct and_base+fields
    // for these variants; the legacy SM120 rebuild would clobber them.
    let sm103a_derived = crate::table::is_sm103a_encoding_family(table.ef_flags);
    {
        let uses_raw_addr = insn
            .operands
            .iter()
            .any(|op| matches!(op, Operand::Addr { .. }));
        let uses_desc = insn
            .operands
            .iter()
            .any(|op| matches!(op, Operand::Desc { .. }));

        // BUG-038: when the selected table entry actually OWNS the address
        // (a ureg field bound to the Addr token — the plain [Rn.U32+URm] form),
        // this hardcoded rebuild must not run: it has no UR slot at all and
        // overwrites the entry's mode/width dword with a desc-era template.
        let addr_tok = insn
            .operands
            .iter()
            .position(|op| matches!(op, Operand::Addr { .. }))
            .map(|i| i as i32 + 1);
        let entry_covers_addr_ur = addr_tok.is_some_and(|tok| {
            entry
                .fields
                .iter()
                .any(|f| f.token_idx == tok && ext_encodes_ureg(&f.extraction))
        });
        // BUG-084: post-re-canonicalization the sm120 table carries complete
        // sm103a-derived address geometry (base-register SubR + SubImm on the
        // Addr token) for the raw-address LDG/STG family -- identical to the
        // sm103a tables the legacy rebuild below already steps aside for
        // ("would clobber them"). When the selected entry fully owns the
        // address operand, its and_base+fields encode the vendor-exact word
        // (2049-cubin census, 676,912 roundtrip anchors). Keep the legacy
        // template only for entries with incomplete address coverage.
        let entry_covers_addr_base_imm = addr_tok.is_some_and(|tok| {
            entry.fields.iter().any(|f| {
                f.token_idx == tok
                    && matches!(f.extraction, Extraction::SubR(..) | Extraction::SubRShr(..))
            }) && entry
                .fields
                .iter()
                .any(|f| f.token_idx == tok && ext_encodes_imm(&f.extraction))
        });

        if !sm103a_derived
            && uses_raw_addr
            && !uses_desc
            && !entry_covers_addr_ur
            && !entry_covers_addr_base_imm
            && (insn.opcode == "LDG" || insn.opcode == "STG")
        {
            let is_64 = insn.opcode_full.contains(".64");
            let is_128 = insn.opcode_full.contains(".128");
            let guard = guard_val(insn) as u128;

            let addr_offset = insn
                .operands
                .iter()
                .find_map(|op| match op {
                    Operand::Addr { offset, .. } => Some(*offset),
                    _ => None,
                })
                .unwrap_or(0);
            let ra = insn
                .operands
                .iter()
                .find_map(|op| match op {
                    Operand::Addr {
                        base_reg: Some(r), ..
                    } => Some(*r as u128),
                    _ => None,
                })
                .unwrap_or(255);

            let hi_upper32 = (code >> 96) & 0xFFFFFFFF;

            if insn.opcode == "LDG" {
                let hi_lo32: u128 = if is_128 {
                    0x0c1e1d00
                } else if is_64 {
                    0x0c1e1b00
                } else {
                    0x0c1e1900
                };
                let rd = insn
                    .operands
                    .first()
                    .and_then(|op| match op {
                        Operand::Reg { num, .. } => Some(*num as u128),
                        _ => None,
                    })
                    .unwrap_or(0);
                code = (hi_upper32 << 96)
                    | (hi_lo32 << 64)
                    | (((addr_offset as u128) & 0xFFFFFF) << 40)
                    | (ra << 24)
                    | (rd << 16)
                    | (guard << 12)
                    | 0x981u128;
            } else {
                let hi_lo32: u128 = if is_128 {
                    0x0c101d00
                } else if is_64 {
                    0x0c101b00
                } else {
                    0x0c101900
                };
                let rs = insn
                    .operands
                    .iter()
                    .find_map(|op| match op {
                        Operand::Reg { num, .. } => Some(*num as u128),
                        _ => None,
                    })
                    .unwrap_or(0);
                code = (hi_upper32 << 96)
                    | (hi_lo32 << 64)
                    | (((addr_offset as u128) & 0xFFFFFF) << 40)
                    | (rs << 32)
                    | (ra << 24)
                    | (guard << 12)
                    | 0x986u128;
            }
        }
    }

    // BUG-311: REMOVED the era FlashAttention LDGSTS.E.128 desc arm that
    //   rebuilt every LDGSTS *.128 desc encode as
    //     code = hi_upper32 | 0x0b9a180e<<64 | desc_r<<24 | shared_r<<16
    //     | guard<<12 | 0x0fae
    // (FlashAttention-era "observed SM120 layout"). The bake pinned UR to
    // 14, dropped BOTH immediates, the trailing pred/neg and the policy
    // bits on EVERY LDGSTS .128 desc form -- silent wrong-code on 8,371
    // corpus slots (LDGSTS.E.BYPASS{.LTC128B}.128, rt303 attribution) and
    // a decode-hole word for anything but the exact FA shape. Post-303 the
    // arm collided with strict-verify (encode emitted undecodable words ->
    // fail-closed). Table authority restored: the sm120 BYPASS rows already
    // carry the full field law (decode vendor-EXACT, arb311 x4 models) and
    // the L1-allocate sibling family '128,E' is now a grafted row pair
    // (canonical blackwell-isa BUG-311, b81 = BYPASS<->alloc vendor law).

    // BUG-028: removed blanket `code &= !(1u128 << 80)` for QMMA.SP. The hack
    // zeroed the Structured-Sparsity gate bit for ALL 144 SP table entries on
    // the claim "RTX 5090 rejects bit80=1 (ILLEGAL 715)" — contradicted by the
    // corpus: nvcc-produced SM120 words carry bit80=1 (all SP and_base rows),
    // nvdisasm renders them as valid SP, and the s4 0x14-form probes ran EXACT
    // on the 5090 (605/605). With the clear active, QMMA.SP.16864 emitted
    // byte10=0, which nvdisasm reads as QMMA.INVALID2 and silicon rejects.
    // Table authority restored: each SP entry's own and_base decides bit80.

    // BSSY/BSYNC convergence barrier bits (bit73 for RECONVERGENT, bit72 for
    // RELIABLE) are encoded in the ISA table and_base per mod_group.
    // No hardcoded fixup needed.

    // SM120 scheduling goes ONLY in upper32[25:9]. hi_lower32 contains
    // instruction-specific fields (register values, modifier bits, SR codes)
    // and must NOT be modified by scheduling. The previous code here injected
    // scheduling at hi_lower32 positions, corrupting baked register values
    // (e.g. SHF's RZ at bits[71:64]) — removed per tungsten reference.

    // SM120 upper32: the entire upper32 is the scheduling word.
    //
    // Layout (from tungsten `buildSchedUpper32`):
    //   bits [31:26] = reuse flags (from apply_reuse_encoding)
    //   bits [25:9]  = 17-bit scheduling: wait[6]|rbar[3]|wbar[3]|yield[1]|stall[4]
    //   bits [8:0]   = always 0
    //
    // The epoch value from the ISA table provides the default scheduling
    // (typically 0x000fc200 = stall=1, wbar=7, rbar=7, yield=0).
    // We replace the scheduling field [25:9] with the scheduling pass result.
    // All standard instructions use 0x000fc200 as upper32 base
    // (stall=1, wbar=7, rbar=7, yield=0). The scheduling pass overrides
    // via insn.ctrl. ISA table epoch values are not used — they encode
    // non-standard defaults that conflict with the scheduling pass.
    // Fully static instructions (EXIT, NOP, BRA) have their own base
    // values from the epoch table.
    let epoch_upper32_static = table
        .epoch_upper32(&insn.key)
        .or_else(|| table.epoch_upper32(&fk))
        .unwrap_or(0x000fc200);
    let epoch_upper32_default: u32 = 0x000fc200;

    let hi64 = (code >> 64) as u64;
    let current_upper32 = (hi64 >> 32) as u32;

    let ctrl_class = table
        .ctrl_class(&insn.key)
        .or_else(|| table.ctrl_class(&fk));

    use crate::ctrl_class::CtrlClass;
    let is_fully_static = matches!(
        ctrl_class,
        Some(CtrlClass::ExitStatic) | Some(CtrlClass::CtrlFlow) | Some(CtrlClass::Barrier)
    );
    let is_nop = matches!(ctrl_class, Some(CtrlClass::Nop));

    // Reuse bits at upper32[28:26] come from apply_reuse_encoding.
    let reuse_bits = current_upper32 & 0x1C00_0000;

    let final_upper32 = if is_nop {
        // NOP: use table upper32 but allow scheduling override if provided
        let non_sched = (epoch_upper32_static & !scheduling::SCHED_UPPER32_MASK) | reuse_bits;
        non_sched | scheduling::encode_sched_upper32(&insn.ctrl)
    } else if is_fully_static {
        if insn.hand_sched {
            // BUG-010: fully_static classes (DEPBAR/MEMBAR/BAR/ctrl-flow/EXIT)
            // used to take the epoch upper32 VERBATIM, discarding the parsed
            // [B..:R..:W..:Y..S..] control word — frozen round-trips of e.g.
            // `DEPBAR.LE SB0, 0x9` lost b104..111 (0x000fe800 orig came back
            // 0x000fe200, and MEMBAR.GPU.SC's 0x000fcc00/0x...01 ctrl word
            // degraded likewise). The disassembler prints the control prefix
            // for these lines precisely so the assembler can reproduce the
            // word; merge it like the NOP path does. Text WITHOUT a control
            // prefix (fresh asm) keeps the table epoch default unchanged.
            let non_sched = (epoch_upper32_static & !scheduling::SCHED_UPPER32_MASK) | reuse_bits;
            non_sched | scheduling::encode_sched_upper32(&insn.ctrl)
        } else {
            epoch_upper32_static | reuse_bits
        }
    } else {
        // Replace scheduling field [25:9] with the scheduling pass result.
        //
        // BUG-103/BUG-105: the tcgen05 c1 UTC*MMA descriptor-form family carries
        // a vendor-CONSTANT ctrl word per (class, guard-presence) — independent of
        // whatever the scheduling pass computed (mk300: 750/750 words split 1:1).
        // An author-owned `[B..:R..:W..:Y..S..]` prefix (hand_sched) always wins.
        let cc = if !insn.hand_sched {
            crate::ctrl_class::utc_mma_vendor_ctrl(insn).unwrap_or(insn.ctrl)
        } else {
            insn.ctrl
        };
        let non_sched = (epoch_upper32_default & !scheduling::SCHED_UPPER32_MASK) | reuse_bits;
        non_sched | scheduling::encode_sched_upper32(&cc)
    };

    let lo64 = code as u64;
    let lo32_hi = hi64 as u32;
    if debug_encdbg_enabled() {
        let sched_encoded = scheduling::encode_sched_upper32(&insn.ctrl);
        eprintln!("[encoder] {} static={is_fully_static} sched=0x{sched_encoded:08x} final=0x{final_upper32:08x} ctrl.wait=0x{:02x} ctrl.wbar={}",
                  insn.opcode, insn.ctrl.wait_mask, insn.ctrl.write_bar);
    }
    let new_hi64 = ((final_upper32 as u64) << 32) | (lo32_hi as u64);
    let mut out = ((new_hi64 as u128) << 64) | (lo64 as u128);
    // !rsd[...] bit-residue overlay: author's explicit bit assignments, applied
    // LAST — after fields, branch/reuse paths, scheduling and epoch merge (the
    // final u128 is fully composed at this point). This is the escape hatch that
    // makes strict round-trips exact even where the ISA table has no field for
    // a hardware detail (disassemble emits !rsd only where text fidelity would
    // otherwise be lost).
    if let Some(rsd) = &insn.rsd {
        for &(bit, val) in rsd {
            if val != 0 {
                out |= 1u128 << bit;
            } else {
                out &= !(1u128 << bit);
            }
        }
    }
    // BUG-006 guard (fail-closed): a negated predicate operand whose slot
    // lacks a negation encoding must not silently degrade to the non-negated
    // predicate. Runs after the full pipeline; skipped for __raw__ (no
    // operands) and for the internal flipped-variant re-encodes.
    if run_errata_checks && errata_enabled {
        check_pred_neg_encoded(insn, table, out)?;
    }
    // BUG-132 (fail-closed): silent modifier drop. The lookup chain falls
    // back to a row whose mod-group is narrower than the requested one when
    // the exact combination row is missing (e.g. FADD_R_R_R carries "RZ" /
    // "SAT" / "FTZ,RZ" but no "RZ,SAT"); the dropped modifiers then silently
    // encode a DIFFERENT variant (pre-fix `FADD.RZ.SAT` encoded bits
    // [80:78]=000 = plain RN — wrong-code). Verified by decode-back: the
    // produced word, decoded through this same table, must claim EVERY
    // requested modifier (claim set = mnemonic mods embedded in the matched
    // InsKey UNION the row's mod-group — both harvest eras: tb_i82* bake
    // mods into the key, modern tables into group names). Decode-back is
    // the only sound equivalence oracle here: documented load-bearing ""
    // fallbacks (IMAD.U32 _UR idiom, BRXU.U / LOP3.LUT.PAND /
    // IADD3.X.RCNEG / BAR.SYNC.DEFER_BLOCKING on tb_i82p3, LDGSTS.128
    // policy-group expansion on sm120) ride rows whose and_base already
    // carries the mod bits, so their words decode back WITH the modifiers
    // and pass. Superset rule (requested <subset-eq> claimed): a chosen row
    // may legitimately claim MORE than requested (the only harvest row for
    // the shape, e.g. LDGSTS "128,E" -> "128,BYPASS,E,LTC128B"), but never
    // silently LESS. Runs after the full pipeline so the `!rsd` overlay is
    // visible to the decoder.
    let mut bug132_decoded = false;
    if run_errata_checks
        && errata_enabled
        && selected_mg != mod_group
    {
        verify_mod_group_retained(insn, table, out, &mod_group, selected_mg)?;
        bug132_decoded = true;
    }
    // BUG-303 verify-strictness (fail-closed): the encoder must never emit a
    // word its own decode REJECTS. Pre-fix the leniency window was real:
    // words minted for signed texts on the 224/225-armed bases left the CLI
    // asm path as undecodable payload with rc=0 ("3/3 encoded, 0 failed";
    // lanes 299/301/302 measured on pub pyo3-704a17f). The arm (a) closes
    // those lanes explicitly with attribution; THIS backstop covers any
    // future mint of the same class regardless of source. Corpus safety is
    // MEASURED, not assumed: full 2,406-cubin battery text census on the
    // post-arm engine (work/bug303/census_strict303, 32,782,347 corpus
    // lines, sm120 leg) produced ZERO encode->decode-reject cases, so the
    // check never fires on real corpus text. Only decodeability is checked
    // here -- modifier CLAIM parity on fallback rows stays with the
    // BUG-132 gate above. Skipped under the fit-lint census/oracle modes
    // (Warn/Allow), where payloads are kept deliberately for measurement
    // (BUG-140/178/183 doctrine: the !rsd annotation oracle must measure
    // exactly this loss class); skipped with CUBIT_DISABLE_ERRATA like the
    // other byte-production gates. Intentional raw words belong in
    // explicit __raw__0x... lines (BUG-043 doctrine), which bypass encode.
    if run_errata_checks
        && errata_enabled
        && !bug132_decoded
        && matches!(fit_lint_mode(), FitLintMode::Hard)
        && insn.rsd.as_ref().map(|v| v.is_empty()).unwrap_or(true)
    {
        // Texts with an explicit `!rsd[...]` frame skip the check: those
        // payload bits are AUTHOR-OWNED (BUG-094 era-retention pins mint
        // era junk words verbatim through the overlay, e.g. bit0=1 on the
        // sm120 LDG.E.LTC128B.128 scout frame -- retained byte-exact by
        // design). The gate guards ENGINE minting only.
        let idx = table.decode_index_ref();
        if !idx.can_decode(out, table) {
            anyhow::bail!(
                "BUG-303: encoded word fails own decode (encoder emitted a \
                 word the strict decoder rejects; refusing to hand out an \
                 undecodable payload -- use an explicit __raw__0x... line \
                 for an intentional raw slot, BUG-043 doctrine): insn: {}",
                insn.raw_text.trim()
            );
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Field value extraction
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// BUG-139 (F2 follow-up of BUG-130): generic encode-lint "value must fit
// field". Every field application used to truncate the operand payload with
// `value & field.mask`, so an operand that did not fit its encoding window
// was silently re-issued as a DIFFERENT value (BUG-130 barrier-alias class;
// BUG-136 mod-4 predicate wrap; BUG-027-class immediate aliasing).
//
// Two tiers, because the harvest model complicates "fits the mask":
//  * TIER-1 (hard, fail-closed): small-domain total payloads — guards,
//    predicates, barriers, reuse + 0/1/2-domain flags. No split windows, no
//    sentinel carriers — any loss is a bug. This closes the BUG-130
//    barrier-alias and BUG-136 predicate-wrap surfaces at the encoder.
//  * TIER-2 (soft audit): value-carrying families (reg/imm/addr/cmem) where
//    truncation can be legitimate: one operand decomposed into sibling
//    fields with disjoint coverage (PLOP3.LUT lattice imm = imm[0:3)
//    @64 + imm_shr3[3:8) @72; LDG.256-desc trailer = imm[0:6) + imm_shr7),
//    payloads and_base-carried or owned by the branch fixup (BRA/WARPSYNC
//    label rows), sentinel mappings (RZ base 0xFF -> 0x7F in a 7-bit
//    window, vendor-confirmed in t123 goldens). Legacy masked payload is
//    always returned; with CUBIT_FIT_LINT=warn the misfit is logged for
//    census. Promotion of tier-2 to hard requires the aggregate
//    per-operand coverage model (see results/cubitfix/139.md).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum FitLint {
    Unsigned,
    Signed,
}

/// Post-BUG-140 audit mode (CUBIT_FIT_LINT):
///   unset / anything else = HARD  — the aggregate audit fail-closes on
///     operand value bits no field union / fixup / sentinel / explicit !rsd
///     overlay carries.
///   "warn"  = census mode — every misfit is reported and the legacy masked
///     payload is kept (report-only escape hatch).
///   "allow" = oracle mode — legacy masked payload kept, NOTHING reported.
///     For the disassembler's internal fidelity probes, which re-encode
///     candidate text only to MEASURE which bits the text cannot carry
///     (!rsd annotation production); bailing there would suppress the
///     annotation and emit silently lossy text instead.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FitLintMode {
    Hard,
    Warn,
    Allow,
}

thread_local! {
    static FIT_LINT_PROBE_ALLOW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run an internal disassembler fidelity probe (`!rsd[...]` generation) under
/// `FitLintMode::Allow` on the current thread without mutating global env vars
/// or poisoning the cached process-wide fit-lint policy.
pub(crate) fn with_fit_lint_probe_allow<R>(f: impl FnOnce() -> R) -> R {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            FIT_LINT_PROBE_ALLOW.with(|c| c.set(self.0));
        }
    }
    let prev = FIT_LINT_PROBE_ALLOW.with(|c| c.replace(true));
    let _guard = Reset(prev);
    f()
}

fn fit_lint_mode() -> FitLintMode {
    if FIT_LINT_PROBE_ALLOW.with(|c| c.get()) {
        return FitLintMode::Allow;
    }
    if crate::scheduling_pass::is_env_free() {
        return FitLintMode::Hard;
    }
    use std::sync::OnceLock;
    static MODE: OnceLock<FitLintMode> = OnceLock::new();
    *MODE.get_or_init(|| match std::env::var("CUBIT_FIT_LINT").as_deref() {
        Ok("warn") => FitLintMode::Warn,
        Ok("allow") => FitLintMode::Allow,
        _ => FitLintMode::Hard,
    })
}

/// The encoder caches its process-wide policy. Strict callers must inspect
/// that actual policy as well as the current environment: removing an escape
/// hatch after a permissive encode must never make the cached mode look hard.
pub(crate) fn strict_fit_lint_active() -> bool {
    matches!(fit_lint_mode(), FitLintMode::Hard)
}

fn fit_lint_warn_enabled() -> bool {
    fit_lint_mode() == FitLintMode::Warn
}

fn fit_lint_msg(insn: &Instruction, field: &Field, raw: u64, kind: FitLint) -> String {
    let what = match kind {
        FitLint::Unsigned => "value",
        FitLint::Signed => "immediate",
    };
    format!(
        "encode-lint: `{}` key `{}` operand {} ({:?}): {} {:#x} does not fit \
         field (shift={} bits={} mask={:#x}); legacy behaviour silently \
         encoded {:#x}",
        insn.opcode_full,
        insn.key,
        field.token_idx,
        field.extraction,
        what,
        raw,
        field.shift,
        field.bits,
        field.mask,
        raw & field.mask
    )
}

/// TIER-1 (hard): the field must carry the value losslessly.
fn fit(insn: &Instruction, field: &Field, v: u64) -> Result<u64> {
    if v & !field.mask == 0 {
        Ok(v)
    } else {
        Err(anyhow::anyhow!(fit_lint_msg(
            insn,
            field,
            v,
            FitLint::Unsigned
        )))
    }
}

/// TIER-1 (hard) with a value-domain guard for extractions that compute
/// `K - v` style transforms — bail when the transform itself is undefined
/// (e.g. 7 - n with n > 7 wrapped on u64, 1 - f with f > 1 folded by the
/// field mask into a valid-looking payload).
fn fit_bail(insn: &Instruction, field: &Field, v: u64) -> anyhow::Error {
    anyhow::anyhow!(fit_lint_msg(insn, field, v, FitLint::Unsigned))
}

/// TIER-2 payload: legacy masked payload always. Post-BUG-140 the per-field
/// audit lives in the aggregate coverage model (aggregate_fit_audit); only
/// the legacy-soft channel (stateful/composite carriers) still reports
/// per-field misfits under CUBIT_FIT_LINT=warn.
fn fit_soft(insn: &Instruction, field: &Field, v: i64, signed: bool) -> Result<u64> {
    let enc = (v as u64) & field.mask;
    let lossless = (v as u64) & !field.mask == 0
        || (signed && crate::printer::sign_extend_pub(enc, field.bits) == v);
    if !lossless && fit_lint_warn_enabled() && fit_legacy_soft(&field.extraction) {
        let kind = if signed {
            FitLint::Signed
        } else {
            FitLint::Unsigned
        };
        eprintln!("[fit-lint] {}", fit_lint_msg(insn, field, v as u64, kind));
    }
    Ok(enc)
}

/// TIER-2 const-mem combined field (bank << shift | offset & window): the
/// offset is sliced into a two's-complement window of `bank_shift` bits.
/// BUG-389 (F2-iter209, 389-kand @ F2-iter201): the slice audit was
/// LINT-ONLY, so a value that does not round-trip through
/// sign_extend(bank_shift) was SILENTLY rewritten by the legacy payload --
/// `c[0x0][R2+0x800000]` minted with the offset DROPPED (slice & win = 0)
/// and `+0x7fffff` came back from the decoder as `+-0x1` (measure_pre389 on
/// publish cubit_py-982c46f1, carriers = LDC/LDCU cAI x4 legs). Same defect
/// shape as BUG-378 (positive slice in the sign range) plus the drop class;
/// the BUG-140 aggregate audit cannot see it (cm16/cm17 stay on the legacy
/// soft channel by design: the combined bank|offset payload is not a
/// modeled scalar coverage). Fail closed (BUG-043 doctrine) unless the
/// authored offset round-trips; `CUBIT_FIT_LINT=warn` keeps the legacy
/// payload as a census report, and an authored !rsd overlay owns the
/// residue (BUG-140(e) doctrine). Exclusion mirrors BUG-378: only texts
/// that were never round-trip-stable can be refused; every byte-exact text
/// (decoder reads the same slice it prints) keeps minting.
fn fit_cm_off_soft(insn: &Instruction, field: &Field, bank_shift: u8) -> Result<u64> {
    let win = (1u64 << bank_shift) - 1;
    if let Some(Operand::ConstMem { offset, .. }) = get_op(insn, field.token_idx) {
        let roundtrip = crate::printer::sign_extend_pub((*offset as u64) & win, bank_shift as u32);
        let payload = op_cm_off(insn, field.token_idx, bank_shift);
        // Degenerate declarations (field narrower than bank_shift + the bank
        // width, e.g. the 12b@37 sm100a LDCU_UR_cAI::'' row = 402-kand) make
        // the masked legacy payload itself lossy: value bits above the field
        // silently drop even when the offset round-trips. Refuse those too.
        let mask_misfit = payload & !field.mask != 0;
        if (roundtrip != *offset || mask_misfit) && insn.rsd.as_ref().is_none_or(|r| r.is_empty()) {
            if fit_lint_warn_enabled() {
                eprintln!(
                    "[fit-lint] {}",
                    fit_lint_msg(insn, field, *offset as u64, FitLint::Signed)
                );
            } else {
                let half = 1i64 << (bank_shift - 1);
                anyhow::bail!(
                    "operand {} const-mem offset {:#x} not encodable in the signed                      {}-bit window of `{}` key `{}` (BUG-389: pre-fix the mint silently                      rewrote it -- bits above the window or the field dropped, or the sign flipped;                      slice round-trip reads {:#x}, payload mask-fit={}. Write the                      vendor spelling `+-0x{:x}` if the sign-window raw is intended, or                      keep the offset within [{:#x}..={:#x}].",
                    field.token_idx,
                    *offset,
                    bank_shift,
                    insn.opcode_full,
                    insn.key,
                    roundtrip,
                    !mask_misfit,
                    roundtrip.unsigned_abs(),
                    -half,
                    half - 1,
                );
            }
        }
    }
    fit_soft(
        insn,
        field,
        op_cm_off(insn, field.token_idx, bank_shift) as i64,
        false,
    )
}

// ---------------------------------------------------------------------------
// BUG-140 (F2-Q, follow-up of BUG-139): TIER-2 promotion — aggregate
// per-operand coverage model. BUG-139's census established that a PER-FIELD
// "value fits mask" is not the table semantics; the harvest truncates
// legitimately in four shapes, all of which the aggregate model recognizes
// in operand-value space (union of the entry's sibling pieces per scalar):
//   (a) SPLIT-WINDOW siblings — one operand scalar decomposed into fields
//       with disjoint normalized coverage (PLOP3.LUT lattice imm =
//       imm[0:3)@64 + imm_shr3[3:8)@72; LDG.256-desc trailer imm + imm_shr7;
//       S2R sysreg = sysreg[0:7)@72 + sysreg_hi1[7:8)@79).
//   (b) AND_BASE-carried bits — outside every field, a value bit may live as
//       an and_base constant at the same operand->word alignment; verified
//       only when the alignment is unambiguous and no applied field owns the
//       probed word bits.
//   (c) FIXUP-OWNED payloads — branch targets (BRA/BRA.DIV/BRA.CONV dead imm
//       windows, WARPSYNC label rows, RET's register) are written by
//       apply_branch_encoding AFTER the field loop; table fields over those
//       windows are placeholders (BUG-023 doctrine).
//   (d) NARROW SENTINELS — RZ/URZ = 0xFF truncating to an all-ones window
//       (URZ -> 0x3F in the certified 6-bit drain row x16; RZ -> 0x7F in the
//       t123-golden LDS.S8 row) and the vendor-blessed DEPBAR.LE count enum
//       0x9 -> 0b1 (rt98 chain witness x10, nvdisasm render-parity).
//   (e) EXPLICIT !rsd OVERLAY — the instruction carries the author's printed
//       bit-residue patch (the disassembler emits !rsd exactly where the text
//       alone cannot reproduce the word, e.g. the harvest-scattered
//       MUFU.RCP64H / FCHK immediate rows; the overlay is applied LAST with
//       absolute authority). The loss is printed in the text, not silent, and
//       the round-trip is byte-exact by construction — no second-guessing.
// A value bit none of (a)-(e) accounts for is real silent loss => fail-closed
// bail (BUG-043 doctrine). CUBIT_FIT_LINT=warn downgrades the bail to a
// census report and keeps the legacy payload either way (report-only escape
// hatch). Stateful or composite carriers stay on the legacy soft channel:
// opaque ?NN replay (stateful reader), cm16/cm17 combined bank|offset
// windows, and the imm_dec carriers (no rows in any shipped table).
// ---------------------------------------------------------------------------

/// One field's contribution to a scalar domain's coverage: operand bits
/// [norm, norm+bits) land at word bits [shift, shift+bits).
#[derive(Clone, Copy, Debug)]
struct FitPiece {
    norm: u32,
    bits: u32,
    shift: u32,
    signed: bool,
}

/// Scalar domain key: which value of which token the sibling pieces read.
/// Distinct extraction families on the same token read DISTINCT scalars
/// (e.g. `reg` = register number vs `reg_ff` = RZ-ness), so they never merge.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum FitDom {
    Imm(i32),
    SubImm(i32, u8),
    SubImmS24(i32, u8),
    Reg(i32),
    RegFf(i32),
    SubR(i32, u8),
    UReg(i32),
    URegFf(i32),
    SubUR(i32, u8),
    SysReg(i32),
    F32Bits(i32),
    F32CastBits(i32),
    F16Bits(i32),
    F16dBits(i32),
    F64Bits(i32),
    BF16Bits(i32),
    LblPat(i32, String),
}

/// Extractions that remain on the legacy SOFT channel (per-field warn under
/// CUBIT_FIT_LINT=warn, never bailed by the aggregate audit).
fn fit_legacy_soft(ext: &Extraction) -> bool {
    matches!(
        ext,
        Extraction::Cm16Off
            | Extraction::Cm17Off
            | Extraction::ImmDec
            | Extraction::ImmDecU32
            | Extraction::OpaqueModifier
    )
}

/// Classify a tier-2 value-carrier field into (domain, coverage piece); None
/// for tier-1 hard extractions, self-checking ones (SubImmShr/SubURm1 bail
/// in extract_value) and the legacy-soft set above.
fn fit_piece(tok: i32, field: &Field) -> Option<(FitDom, FitPiece)> {
    let (b, sh) = (field.bits, field.shift);
    let pc = |norm: u32, bits: u32, signed: bool| FitPiece {
        norm,
        bits,
        shift: sh,
        signed,
    };
    let pu = |norm: u32, bits: u32| pc(norm, bits, false);
    Some(match &field.extraction {
        Extraction::Imm => (FitDom::Imm(tok), pc(0, b, true)),
        Extraction::ImmShr(n) => (FitDom::Imm(tok), pc(u32::from(*n), b, true)),
        Extraction::SubImm(i) => (FitDom::SubImm(tok, *i), pc(0, b, true)),
        // The 24-bit slice pre-mask is the documented semantics; coverage is
        // what the window keeps of it (the beyond-24-bit roundtrip leg stays
        // a warn-only precheck in extract_value).
        Extraction::SubImmS24(i) => (FitDom::SubImmS24(tok, *i), pu(0, b.min(24))),
        Extraction::Reg => (FitDom::Reg(tok), pu(0, b)),
        Extraction::RegShr(n) => (FitDom::Reg(tok), pu(u32::from(*n), b)),
        Extraction::RegFf => (FitDom::RegFf(tok), pu(0, b)),
        Extraction::UReg => (FitDom::UReg(tok), pu(0, b)),
        Extraction::URegShr(n) => (FitDom::UReg(tok), pu(u32::from(*n), b)),
        Extraction::URegFf => (FitDom::URegFf(tok), pu(0, b)),
        Extraction::SubR(i) => (FitDom::SubR(tok, *i), pu(0, b)),
        Extraction::SubRShr(i, n) => (FitDom::SubR(tok, *i), pu(u32::from(*n), b)),
        Extraction::SubUR(i) => (FitDom::SubUR(tok, *i), pu(0, b)),
        Extraction::SubURShr(i, n) => (FitDom::SubUR(tok, *i), pu(u32::from(*n), b)),
        Extraction::SysReg => (FitDom::SysReg(tok), pu(0, b)),
        // Sliced sysreg pieces carry only their slice; the window keeps the
        // narrower of (window bits, slice width).
        Extraction::SysRegLo7 => (FitDom::SysReg(tok), pu(0, b.min(7))),
        Extraction::SysRegLo4 => (FitDom::SysReg(tok), pu(0, b.min(4))),
        Extraction::SysRegHi4 => (FitDom::SysReg(tok), pu(4, b.min(4))),
        Extraction::SysRegHi1 => (FitDom::SysReg(tok), pu(7, b.min(1))),
        Extraction::F32 => (FitDom::F32Bits(tok), pu(0, b)),
        Extraction::F32Cast => (FitDom::F32CastBits(tok), pu(0, b)),
        Extraction::F16 => (FitDom::F16Bits(tok), pu(0, b)),
        Extraction::F16d => (FitDom::F16dBits(tok), pu(0, b)),
        Extraction::F64hi => (FitDom::F64Bits(tok), pu(0, b)),
        Extraction::BF16 => (FitDom::BF16Bits(tok), pu(0, b)),
        Extraction::LblPat(pat) => (FitDom::LblPat(tok, pat.clone()), pu(0, b)),
        _ => return None,
    })
}

/// Canonical scalar value for a domain (pure reads only — the opaque
/// modifier replay is stateful and therefore excluded from the audit).
fn fit_dom_value(insn: &Instruction, dom: &FitDom) -> u64 {
    match dom {
        FitDom::Imm(t) => op_imm(insn, *t),
        FitDom::SubImm(t, i) => op_sub_imm(insn, *t, *i),
        FitDom::SubImmS24(t, i) => op_sub_imm(insn, *t, *i) & 0xFFFFFF,
        FitDom::Reg(t) => op_reg(insn, *t),
        FitDom::RegFf(t) => op_reg_ff(insn, *t),
        FitDom::UReg(t) => op_ureg(insn, *t),
        FitDom::URegFf(t) => op_ureg_ff(insn, *t),
        FitDom::SubR(t, i) => op_sub_reg(insn, *t, *i),
        FitDom::SubUR(t, i) => op_sub_ureg(insn, *t, *i),
        FitDom::SysReg(t) => op_sysreg(insn, *t),
        FitDom::F32Bits(t) => op_f32(insn, *t),
        FitDom::F32CastBits(t) => op_f32_cast(insn, *t),
        FitDom::F16Bits(t) => op_f16_via_f32(insn, *t),
        FitDom::F16dBits(t) => op_f16_via_f64(insn, *t),
        FitDom::F64Bits(t) => op_f64hi(insn, *t),
        FitDom::BF16Bits(t) => op_bf16(insn, *t),
        FitDom::LblPat(t, pat) => {
            // Mirror of the LblPat extraction's dual read (structural UR id
            // on Desc operands, raw scrape on label-shaped descriptors).
            if let Some(Operand::Desc { ur_idx, .. }) = get_op(insn, *t) {
                if matches!(
                    pat.as_str(),
                    "desc_ur" | "gdesc_ur" | "idesc_ur" | "tmem_ur" | "tdesc_ur"
                ) {
                    return *ur_idx as u64;
                }
            }
            op_lbl_scrape(insn, *t, pat)
        }
    }
}

/// Natural width of the scalar (probe ceiling for the and_base leg).
fn fit_dom_width(dom: &FitDom) -> u32 {
    match dom {
        FitDom::Reg(_)
        | FitDom::RegFf(_)
        | FitDom::SubR(..)
        | FitDom::UReg(_)
        | FitDom::URegFf(_)
        | FitDom::SubUR(..)
        | FitDom::SysReg(_) => 8,
        FitDom::F16Bits(_) | FitDom::F16dBits(_) | FitDom::BF16Bits(_) => 16,
        FitDom::SubImmS24(..) => 24,
        FitDom::F32Bits(_) | FitDom::F32CastBits(_) | FitDom::F64Bits(_) => 32,
        FitDom::Imm(_) | FitDom::SubImm(..) | FitDom::LblPat(..) => 64,
    }
}

fn fit_dom_token(dom: &FitDom) -> i32 {
    match *dom {
        FitDom::Imm(t)
        | FitDom::SubImm(t, _)
        | FitDom::SubImmS24(t, _)
        | FitDom::Reg(t)
        | FitDom::RegFf(t)
        | FitDom::SubR(t, _)
        | FitDom::UReg(t)
        | FitDom::URegFf(t)
        | FitDom::SubUR(t, _)
        | FitDom::SysReg(t)
        | FitDom::F32Bits(t)
        | FitDom::F32CastBits(t)
        | FitDom::F16Bits(t)
        | FitDom::F16dBits(t)
        | FitDom::F64Bits(t)
        | FitDom::BF16Bits(t)
        | FitDom::LblPat(t, _) => t,
    }
}

/// Class (c): payloads owned by apply_branch_encoding are exempt from table
/// coverage (BUG-023 doctrine; mirrors entry_matches_operands and the field
/// loop's WARPSYNC skip).
fn fit_fixup_owned(insn: &Instruction, tok: i32, ws_family: bool, w120_ef_flags: u32) -> bool {
    let op = insn.opcode.as_str();
    let is_branch = BRANCH_OPS.contains(&op);
    let operand = get_op(insn, tok);
    // BUG-212: WARPSYNC.COLLECTIVE label payloads are REL16 fixup-owned across
    // the whole sm103a encoding family (BUG-116 law transfers 1:1 to sm100a,
    // whose table is the sm103a derivative). The pre-family exact ef_flags
    // check hard-failed re-encode of every corpus WARPSYNC.COLLECTIVE on
    // sm100a (139,570 instructions of the b4 sm_100 population).
    // BUG-496: same fixup ownership on the sm120/sm121 family (byte2<<2 law).
    let ws = (ws_family || crate::table::is_sm120_encoding_family(w120_ef_flags)) && op == "WARPSYNC";
    if (is_branch || ws)
        && matches!(
            operand,
            Some(Operand::BranchTarget(_)) | Some(Operand::Label(_))
        )
    {
        return true;
    }
    if (is_branch || ws) && matches!(operand, Some(Operand::Imm32(_)) | Some(Operand::Imm64(_))) {
        return true;
    }
    if is_branch && op.starts_with("RET") && matches!(operand, Some(Operand::Reg { .. })) {
        return true;
    }
    false
}

/// Class (d): vendor-blessed narrow carriers. `u_mask`/`top` describe the
/// domain's field union in operand space.
fn fit_sentinel(
    insn: &Instruction,
    dom: &FitDom,
    v: u64,
    u_mask: u128,
    top: u32,
    pieces: &[FitPiece],
) -> bool {
    match dom {
        // RZ/URZ = 0xFF: the all-ones truncation into a contiguous window is
        // the architectural narrow sentinel (witnesses: 8-bit canonical,
        // 7-bit t123-golden LDS.S8, 6-bit certified UIADD3.X drain row).
        FitDom::Reg(_)
        | FitDom::RegFf(_)
        | FitDom::SubR(..)
        | FitDom::UReg(_)
        | FitDom::URegFf(_)
        | FitDom::SubUR(..) => top >= 6 && u_mask == (1u128 << top) - 1 && v == 0xFF,
        // DEPBAR.LE wait-count enum: nvdisasm renders the single-bit payload
        // 0b1 as 0x9 (decode transfer); the rt98 chain certifies the mapping
        // byte-exact x10. Exactly that one-value enum is blessed.
        FitDom::Imm(tok) if insn.opcode == "DEPBAR" && *tok == 2 => {
            pieces.len() == 1 && pieces[0].norm == 0 && pieces[0].bits == 1 && v == 0x9
        }
        _ => false,
    }
}

/// Class (b): bits outside every field, carried by and_base at a single
/// operand->word alignment. Verified bit-exact; dormant unless a table epoch
/// actually relies on it (pre-137 S2R bit79 was the witness shape).
fn fit_and_base_carried(
    entry: &crate::table::ModGroupEntry,
    pieces: &[FitPiece],
    v: u64,
    u_mask: u128,
    width: u32,
) -> bool {
    // signed domains reconstruct through the window, not via constants.
    if pieces.iter().any(|p| p.signed) {
        return false;
    }
    let mut aligns = pieces.iter().map(|p| p.shift as i64 - p.norm as i64);
    let Some(a) = aligns.next() else { return false };
    if a < 0 || aligns.any(|x| x != a) {
        return false;
    }
    let a = a as u32;
    if a >= 128 {
        return false;
    }
    let probe = ((1u128 << width) - 1) & !u_mask;
    if probe == 0 {
        return false;
    }
    // and_base bits survive only where no applied field owns the word.
    let mut word_owned: u128 = 0;
    for f in &entry.fields {
        if f.bits > 0 {
            word_owned |= ((1u128 << f.bits) - 1) << f.shift;
        }
    }
    if ((word_owned >> a) & probe) != 0 {
        return false;
    }
    (v as u128 & probe) == ((entry.and_base >> a) & probe)
}

/// BUG-140 aggregate audit: evaluate every audited scalar domain of the
/// selected entry; fail closed on uncovered bits unless CUBIT_FIT_LINT=warn
/// (census mode: report and keep the legacy payload).
fn aggregate_fit_audit(
    insn: &Instruction,
    entry: &crate::table::ModGroupEntry,
    table: &IsaTable,
) -> Result<()> {
    const DUMMY_PIECE: FitPiece = FitPiece {
        norm: 0,
        bits: 0,
        shift: 0,
        signed: false,
    };
    struct SmallPieces {
        inline: [FitPiece; 4],
        len: usize,
        overflow: Vec<FitPiece>,
    }
    impl SmallPieces {
        #[inline]
        fn new(first: FitPiece) -> Self {
            let mut inline = [DUMMY_PIECE; 4];
            inline[0] = first;
            Self {
                inline,
                len: 1,
                overflow: Vec::new(),
            }
        }
        #[inline]
        fn push(&mut self, p: FitPiece) {
            if self.overflow.is_empty() {
                if self.len < 4 {
                    self.inline[self.len] = p;
                    self.len += 1;
                } else {
                    self.overflow = Vec::with_capacity(8);
                    self.overflow.extend_from_slice(&self.inline);
                    self.overflow.push(p);
                }
            } else {
                self.overflow.push(p);
            }
        }
        #[inline]
        fn as_slice(&self) -> &[FitPiece] {
            if self.overflow.is_empty() {
                &self.inline[..self.len]
            } else {
                &self.overflow
            }
        }
    }

    let sm103a = table.ef_flags == 0x0600_6702;
    let ws_family = crate::table::is_sm103a_encoding_family(table.ef_flags);
    // Raw-address LDG/STG on the legacy-rebuild path: the address operand's
    // fields are template shadow rewritten wholesale below (BUG-084/099).
    let addr_tok = insn
        .operands
        .iter()
        .position(|op| matches!(op, Operand::Addr { .. }))
        .map(|i| i as i32 + 1);
    let raw_rebuild = !sm103a
        && addr_tok.is_some()
        && !insn
            .operands
            .iter()
            .any(|op| matches!(op, Operand::Desc { .. }))
        && matches!(insn.opcode.as_str(), "LDG" | "STG")
        && !addr_tok.is_some_and(|tok| {
            entry
                .fields
                .iter()
                .any(|f| f.token_idx == tok && ext_encodes_ureg(&f.extraction))
        })
        && !addr_tok.is_some_and(|tok| {
            entry.fields.iter().any(|f| {
                f.token_idx == tok
                    && matches!(f.extraction, Extraction::SubR(..) | Extraction::SubRShr(..))
            }) && entry
                .fields
                .iter()
                .any(|f| f.token_idx == tok && ext_encodes_imm(&f.extraction))
        });

    // Stack-backed domain array (zero heap allocations for <= 16 scalar domains
    // with <= 4 pieces each, covering 100% of normal instructions; spills cleanly
    // to a Vec if an exotic instruction exceeds 16 domains).
    const INLINE_DOMS: usize = 16;
    let mut inline_doms: [Option<(FitDom, SmallPieces)>; INLINE_DOMS] =
        std::array::from_fn(|_| None);
    let mut inline_len: usize = 0;
    let mut overflow_doms: Vec<(FitDom, SmallPieces)> = Vec::new();

    for field in &entry.fields {
        if field.token_idx <= 0 {
            continue; // token 0 = guard slot, never operand payload
        }
        // Mirror of the field loop's own skip (fixup-owned WARPSYNC rows).
        if insn.opcode == "WARPSYNC"
            && matches!(
                get_op(insn, field.token_idx),
                Some(Operand::BranchTarget(_))
                    | Some(Operand::Label(_))
                    | Some(Operand::Imm32(_))
                    | Some(Operand::Imm64(_))
            )
        {
            continue;
        }
        if raw_rebuild && Some(field.token_idx) == addr_tok {
            continue;
        }
        let Some((dom, piece)) = fit_piece(field.token_idx, field) else {
            continue;
        };
        if overflow_doms.is_empty() {
            if let Some(slot) = inline_doms[..inline_len]
                .iter_mut()
                .find(|slot| slot.as_ref().is_some_and(|(d, _)| *d == dom))
            {
                slot.as_mut().unwrap().1.push(piece);
            } else if inline_len < INLINE_DOMS {
                inline_doms[inline_len] = Some((dom, SmallPieces::new(piece)));
                inline_len += 1;
            } else {
                overflow_doms = Vec::with_capacity(INLINE_DOMS * 2);
                for slot in &mut inline_doms {
                    if let Some(item) = slot.take() {
                        overflow_doms.push(item);
                    }
                }
                overflow_doms.push((dom, SmallPieces::new(piece)));
            }
        } else if let Some((_, pieces)) = overflow_doms.iter_mut().find(|(d, _)| *d == dom) {
            pieces.push(piece);
        } else {
            overflow_doms.push((dom, SmallPieces::new(piece)));
        }
    }

    // Preserve exact BTreeMap<FitDom, _> deterministic Ord iteration order.
    if overflow_doms.is_empty() {
        inline_doms[..inline_len].sort_by(|a, b| a.as_ref().unwrap().0.cmp(&b.as_ref().unwrap().0));
    } else {
        overflow_doms.sort_by(|a, b| a.0.cmp(&b.0));
    }

    let check_dom = |dom: &FitDom, pieces: &[FitPiece]| -> Result<()> {
        let tok = fit_dom_token(dom);
        if fit_fixup_owned(insn, tok, ws_family, table.ef_flags) {
            return Ok(());
        }
        let v = fit_dom_value(insn, dom);
        let mut u: u128 = 0;
        for p in pieces {
            if p.bits > 0 {
                u |= ((1u128 << p.bits.min(127)) - 1) << p.norm;
            }
        }
        // (a) exact union cover
        if v as u128 & !u == 0 {
            return Ok(());
        }
        let top = pieces.iter().map(|p| p.norm + p.bits).max().unwrap_or(0);
        // (d) narrow sentinels
        if fit_sentinel(insn, dom, v, u, top, pieces) {
            return Ok(());
        }
        // signed leg: the value must be reconstructible from the union bits
        // below the top of the highest signed window via sign extension.
        if let Some(t) = pieces
            .iter()
            .filter(|p| p.signed)
            .map(|p| p.norm + p.bits)
            .max()
        {
            if (1..=127).contains(&t) {
                let m = (1u128 << t) - 1;
                let target = v as i64 as i128;
                let covered = (target as u128) & u & m;
                let recon = if (covered >> (t - 1)) & 1 == 1 {
                    (covered | !m) as i128
                } else {
                    covered as i128
                };
                if recon == target {
                    return Ok(());
                }
            }
        }
        // (b) and_base-carried constants at a single alignment
        if fit_and_base_carried(entry, pieces, v, u, fit_dom_width(dom)) {
            return Ok(());
        }
        let width = fit_dom_width(dom);
        let lost = (v as u128) & !u & ((1u128 << width) - 1);
        let mut payload: u128 = 0;
        for p in pieces {
            let m = (1u128 << p.bits.min(64)) - 1;
            payload |= (((v as u128) >> p.norm) & m) << p.norm;
        }
        let msg = format!(
            "encode-lint: `{}` key `{}` operand {} ({:?}): value {:#x} not              covered by the entry's field union {:#x} (lost {:#x}); legacy              behaviour silently encoded {:#x}",
            insn.opcode_full,
            insn.key,
            tok,
            dom,
            v,
            u,
            lost,
            payload
        );
        // (e) explicit !rsd bit-residue overlay: the loss is printed in the
        // text and re-applied at the end of encode — not silent. Log in
        // census mode, never bail.
        if insn.rsd.is_some() {
            if fit_lint_mode() == FitLintMode::Warn {
                eprintln!("[fit-lint] (rsd-overlay) {msg}");
            }
            return Ok(());
        }
        match fit_lint_mode() {
            FitLintMode::Hard => return Err(anyhow::anyhow!(msg)),
            FitLintMode::Warn => eprintln!("[fit-lint] {msg}"),
            FitLintMode::Allow => {} // internal fidelity probes (disassembler)
        }
        Ok(())
    };

    if overflow_doms.is_empty() {
        for slot in &inline_doms[..inline_len] {
            let (dom, pieces) = slot.as_ref().unwrap();
            check_dom(dom, pieces.as_slice())?;
        }
    } else {
        for (dom, pieces) in &overflow_doms {
            check_dom(dom, pieces.as_slice())?;
        }
    }
    Ok(())
}

fn extract_value(insn: &Instruction, field: &Field) -> Result<u64> {
    let mk = field.mask;

    match &field.extraction {
        // Guard extractions (token 0)
        Extraction::Guard => fit(insn, field, guard_val(insn)),
        Extraction::GuardLo3 => fit(insn, field, guard_val(insn) & 7),
        Extraction::GuardNeg => fit(
            insn,
            field,
            if insn.guard.as_ref().is_some_and(|g| g.negated) {
                1
            } else {
                0
            },
        ),

        // Register
        Extraction::Reg => fit_soft(insn, field, op_reg(insn, field.token_idx) as i64, false),
        Extraction::UReg => {
            // UMOV dest slot: corpus rule "URZ reads as 0xFF in source slots"
            // does not extend to the uniform move destination — FA4 hardware
            // encoding stores URZ as its architectural number 63 there.
            if insn.opcode.starts_with("UMOV") && field.token_idx == 1 {
                if let Some(Operand::UReg { is_zero: true, .. }) = get_op(insn, 1) {
                    return fit_soft(insn, field, 63, false);
                }
            }
            fit_soft(insn, field, op_ureg(insn, field.token_idx) as i64, false)
        }
        Extraction::RegFf => fit_soft(insn, field, op_reg_ff(insn, field.token_idx) as i64, false),
        Extraction::URegFf => {
            fit_soft(insn, field, op_ureg_ff(insn, field.token_idx) as i64, false)
        }
        Extraction::Pred | Extraction::UPred => fit(insn, field, op_pred(insn, field.token_idx)),
        // sm_121a trailing guard-pred inverted 4-bit map (q2 iter38 port):
        // PT/none -> 0, Pn -> 7-n, !PT -> 8, !Pn -> 15-n. The _ => 0 default
        // matches "no pred operand": window stays 0, which decode reads as
        // "no guard pred" (the inv4 zero rule).
        Extraction::PredInv4 => {
            let v = match get_op(insn, field.token_idx) {
                Some(Operand::Pred { num, neg, .. }) | Some(Operand::UPred { num, neg, .. }) => {
                    if *neg {
                        if *num == 7 {
                            8
                        } else {
                            15 - *num as u64
                        }
                    } else if *num == 7 {
                        0
                    } else {
                        7 - *num as u64
                    }
                }
                _ => 0,
            };
            fit(insn, field, v)
        }
        // BUG-032: nvdisasm gate naming is inverted (sel = 7 - n, UPT = sel 0);
        // physical value (sel) is identical, only the name mapping flips.
        Extraction::UPredGate => {
            let n = op_pred(insn, field.token_idx);
            // 7 - n on u64 with n > 7 used to panic (debug) or wrap into a
            // huge payload that the field mask folded back (release).
            let sel: u64 = if n == 7 {
                0
            } else if let Some(s) = 7u64.checked_sub(n) {
                s
            } else {
                return Err(fit_bail(insn, field, n));
            };
            fit(insn, field, sel)
        }
        Extraction::Barrier => fit(insn, field, op_barrier(insn, field.token_idx)),

        // Immediate
        Extraction::Imm => fit_soft(insn, field, op_imm(insn, field.token_idx) as i64, true),
        Extraction::ImmShr(n) => {
            let raw = op_imm(insn, field.token_idx) as i64;
            // The shift consumes the low bits; whether they survive is the
            // aggregate audit's call (BUG-140: they may live in a sibling
            // split window — the per-field granule view was a known false
            // positive of the BUG-139 soft channel).
            fit_soft(insn, field, raw >> n, true)
        }
        Extraction::ImmDec => fit_soft(insn, field, op_imm_dec(insn, field.token_idx) as i64, true),
        Extraction::ImmDecU32 => fit_soft(
            insn,
            field,
            (op_imm_dec(insn, field.token_idx) & 0xFFFFFFFF) as i64,
            false,
        ),

        // Float
        Extraction::F32 => fit_soft(insn, field, op_f32(insn, field.token_idx) as i64, false),
        Extraction::F16 => fit_soft(
            insn,
            field,
            op_f16_via_f32(insn, field.token_idx) as i64,
            false,
        ),
        Extraction::F16d => fit_soft(
            insn,
            field,
            op_f16_via_f64(insn, field.token_idx) as i64,
            false,
        ),
        Extraction::F64hi => fit_soft(insn, field, op_f64hi(insn, field.token_idx) as i64, false),

        // Flags
        Extraction::Neg => {
            let v = op_neg(insn, field.token_idx);
            if v == 0 {
                fit(insn, field, op_inv(insn, field.token_idx))
            } else {
                fit(insn, field, v)
            }
        }
        Extraction::NegF32 => fit(insn, field, op_neg_f32(insn, field.token_idx)),
        Extraction::F32Cast => fit_soft(
            insn,
            field,
            op_f32_cast(insn, field.token_idx) as i64,
            false,
        ),
        Extraction::NegShl1 => {
            let a = op_abs(insn, field.token_idx);
            let n = op_neg(insn, field.token_idx);
            // BUG-253: exact inverse of the printer law (v>>1&1=neg; low bit =
            // abs, which the printer reads from the raw fallback at bit62/74).
            // Vendor prints '-|R|' for both-set (arb253, raw -b SM121a/SM103a
            // identical), so keep both bits: value 3, not neg-only 2. Row
            // scope: NegShl1 exists only on the 12 sm121a DFMA field slots.
            fit(insn, field, (a & 1) | ((n & 1) << 1))
        }
        Extraction::Reuse => fit(insn, field, op_reuse(insn, field.token_idx)),
        Extraction::Inv => {
            let mut v = op_inv(insn, field.token_idx);
            // BUG-048 (2026-08-23), kept on the measured rows (T-19, 2026-11-08): on the carry forms of IADD3 / IADD
            // (`.X`: a + ~b + cin with cin = PT) the author's `-Rn` is the same bit as the vendor's `~Rn`. The measured
            // `IADD3_R_P_P_R_R_R_P_P` `X` row carries one `inv` field per register (nvdisasm 13.1 prints `~` on every
            // one of them; the harvest had `neg` and `inv` stacked on bit 63), so the `-` glyph lands on the inversion.
            if v == 0 && matches!(insn.opcode.as_str(), "IADD3" | "IADD") && insn.modifiers.iter().any(|m| m == ".X" || m == "X") {
                v = op_neg(insn, field.token_idx);
            }
            fit(insn, field, v)
        }
        Extraction::Abs => fit(insn, field, op_abs(insn, field.token_idx)),
        Extraction::NegAbs => {
            let a = op_abs(insn, field.token_idx);
            let n = op_neg(insn, field.token_idx);
            // BUG-251: exact inverse of the printer arm (v&1=neg, v>>1&1=abs) —
            // vendor prints '-|R|' for both bits set (arb251), so keep both:
            // value 3, not abs-only 2. Row scope: NegAbs exists only on the 31
            // sm121a DSETP rows, so this path touches nothing else.
            fit(insn, field, (a & 1) << 1 | (n & 1))
        }
        Extraction::ByteSel => fit(insn, field, op_byte_sel(insn, field.token_idx)),
        Extraction::Qmul4Sel => {
            let value = op_qmul4_sel(insn, field.token_idx).ok_or_else(|| {
                let token = field.token_idx;
                anyhow::anyhow!("missing QMUL4 selector on operand {token}; use one of {QMUL4_SELECTORS:?}")
            })?;
            fit(insn, field, value)
        }
        Extraction::Qadd4RaSel => {
            let value = op_qadd4_sel(insn, field.token_idx, &QADD4_RA_SELECTORS).ok_or_else(|| {
                let token = field.token_idx;
                anyhow::anyhow!("missing QADD4 Ra selector on operand {token}; use one of {QADD4_RA_SELECTORS:?}")
            })?;
            fit(insn, field, value)
        }
        Extraction::Qadd4RcSel => {
            let value = op_qadd4_sel(insn, field.token_idx, &QADD4_RC_SELECTORS).ok_or_else(|| {
                let token = field.token_idx;
                anyhow::anyhow!("missing/invalid QADD4 Rc selector on operand {token}; use one of {QADD4_RC_SELECTORS:?}")
            })?;
            fit(insn, field, value)
        }
        Extraction::F2fpScaleSel => {
            let value = op_f2fp_scale_sel(insn, field.token_idx).ok_or_else(|| {
                anyhow::anyhow!("missing scale selector on F2FP operand {}; use H0,H1,B0,B1,B2,B3", field.token_idx)
            })?;
            fit(insn, field, value)
        }
        Extraction::F2fpRaByteSel => {
            let value = op_f2fp_ra_sel(insn, field.token_idx, field.shift).ok_or_else(|| {
                anyhow::anyhow!("invalid E2M1/E0M3 source byte selector on operand {}", field.token_idx)
            })?;
            fit(insn, field, value)
        }
        Extraction::LblPat(pat) => {
            // Double-bracket operands (Operand::Desc) carry the UR id structurally;
            // raw scraping only understands the single-bracket desc[URn] form.
            if let Some(Operand::Desc { ur_idx, .. }) = get_op(insn, field.token_idx) {
                if matches!(
                    pat.as_str(),
                    "desc_ur" | "gdesc_ur" | "idesc_ur" | "tmem_ur" | "tdesc_ur"
                ) {
                    return fit_soft(insn, field, *ur_idx as i64, false);
                }
            }
            fit_soft(
                insn,
                field,
                op_lbl_scrape(insn, field.token_idx, pat) as i64,
                false,
            )
        }
        Extraction::AddrScale => fit(insn, field, op_addr_scale(insn, field.token_idx)),
        Extraction::UrExpl => fit(insn, field, op_urz_flag(insn, field.token_idx)),
        // 1 - flag on u64 underflows to all-ones for flag > 1, which the mask
        // then folds back into a valid-looking payload: audit before folding.
        Extraction::UrExplInv => {
            let f = op_urz_flag(insn, field.token_idx);
            let Some(inv) = 1u64.checked_sub(f) else {
                return Err(fit_bail(insn, field, f));
            };
            fit(insn, field, inv)
        }
        Extraction::HalfSel => {
            // BUG-279 arm: HFMA2 packed-f16 immediate family, tok3 hsel window
            // [82:81] — vendor value 1 = the ".F32" operand modifier (arb279
            // B-set x4 models), which op_hsel does not scrape. ".H0_H1" on
            // this slot is a vendor-decode-INVALID form (arb279 C x4) and must
            // fail closed instead of aliasing value 1 / being dropped.
            // ".H0_NH1" (arb279 E, v4) was armed by BUG-271: the H0NH1 field
            // at (3,86) owns it (combos with hsel fail closed THERE).
            // Scope = the grafted family keys only; the one pre-existing
            // (bits,shift,tok)=(2,81,3) row outside the family keeps
            // op_hsel behavior.
            if field.bits == 2
                && field.shift == 81
                && field.token_idx == 3
                && insn.opcode == "HFMA2"
                && crate::table::hfma2_immfam_key(&insn.key)
            {
                let t3 = op_token_text(insn, 3);
                if t3.contains(".F32") {
                    return fit(insn, field, 1);
                }
                // '.H0_NH1' on this slot is owned by the BUG-271 H0NH1 field
                // arm (fit 1 at b86; INVALID combos fail closed there).
                if t3.contains(".H0_H1") {
                    return Err(fit_bail(insn, field, 0));
                }
            }
            // BUG-297 arm: on the UR half-select slots of the
            // HFMA2_R_R_R_UR / HMUL2_R_R_UR / HSETP2_P_P_R_UR_P rows the
            // vendor value-validity law reads hsel==1 as `.INVALID1`
            // (arb273 A1/A5/C4 + arb297/297b, x4 models). Authored
            // 'URn.H0_H1' on those slots minted a vendor-ILLEGAL word
            // under the generic op_hsel scrape (silent wrong-code --
            // measured pre-fix on pub pyo3-7f618e4, e.g.
            // 'HMUL2 R2, R0, UR4.H0_H1' -> hsel==1 payload word); fail
            // closed with attribution instead. Values H0_H0/H1_H1 stay
            // legal. '.INVALID1' text itself is refused upstream by the
            // BUG-272 suffix gate. R-domain tokens of the same keys have
            // their own per-window value law (306-kand, not armed); the
            // operand-class guard below keeps this arm UR-only.
            if crate::table::ur_hsel_invalid1_key(&insn.key)
                && matches!(get_op(insn, field.token_idx), Some(Operand::UReg { .. }))
                && op_hsel(insn, field.token_idx) == 1
            {
                return Err(anyhow::anyhow!(
                    "vendor-illegal half-select .H0_H1 on the UR operand {} of `{}` \
                     key `{}` (BUG-297: hsel value 1 on this row decodes as \
                     `.INVALID1` in nvdisasm, arb273 A1/A5/C4 + arb297/297b x4 \
                     models; legal values are .H0_H0/.H1_H1)",
                    field.token_idx,
                    insn.opcode_full,
                    insn.key
                ));
            }
            // BUG-305 arm (iter152): on the `HFMA2_R_R_UR_R` rows the UR
            // tok3 hsel window [61:60] reads vendor value 1 as the ".F32"
            // operand modifier (arb297 G1/I1 + arb297b G41, nvdisasm
            // 13.3.73 raw -b, x4 models) -- the UR-slot mirror of the
            // BUG-279 imm-family arm above. The generic op_hsel scrape does
            // not read ".F32"; authored ".H0_H1" on this slot minted value
            // 1 pre-fix, which nvdisasm reads back as ".F32" (silent
            // text-vs-vendor divergence, measured pub pyo3-5abb6f4) -- fail
            // closed with attribution and direct the author to the vendor
            // spelling. ".INVALID1" text stays refused upstream by the
            // BUG-272 suffix gate.
            if crate::table::ur_hsel_f32_key(&insn.key)
                && field.bits == 2
                && field.shift == 60
                && matches!(get_op(insn, field.token_idx), Some(Operand::UReg { .. }))
            {
                let t = op_token_text(insn, field.token_idx);
                if t.contains(".F32") {
                    return fit(insn, field, 1);
                }
                if t.contains(".H0_H1") {
                    return Err(anyhow::anyhow!(
                        "non-vendor half-select spelling .H0_H1 on the UR operand {} of                          `{}` key `{}` (BUG-305: hsel value 1 on this row decodes as                          the vendor `.F32` operand modifier in nvdisasm, arb297 G1/I1 +                          arb297b G41 x4 models; write .F32 -- the legal half-select                          spellings on this slot are .H0_H0/.H1_H1)",
                        field.token_idx,
                        insn.opcode_full,
                        insn.key
                    ));
                }
            }
            // BUG-306 arm (iter154): R-domain hsel value-1 slot laws
            // (arb306 per-window census: nvdisasm 13.3.73 raw -b, x4 models
            // agree on all 171 decodable lattice groups; corpus exposure
            // ZERO per routex306 x4 legs). On the R-class hsel slots of
            // HADD2/HMUL2/HMNMX2/HSETP2 and HFMA2 tok2/tok4, authored
            // '.H0_H1' minted value 1 pre-fix -- a word vendor reads back
            // as the ILLEGAL marker '.INVALID1' (silent wrong-code,
            // measured pre-fix on pub pyo3-740b191: HADD2 'R2.H0_H1' mint
            // w74=1 etc.) -- fail closed with attribution; the legal
            // half-select spellings on those slots are .H0_H0/.H1_H1 and
            // '.INVALID1' text stays refused upstream by the 272 gate.
            // On the HFMA2 tok3 R-class slots value 1 reads '.F32'
            // (arb297 K1 + arb306 G7/G9/G57 set): authored '.F32' mints
            // value 1 here (279/305 mirror), authored '.H0_H1' fails
            // closed pointing at the vendor spelling.
            if matches!(get_op(insn, field.token_idx), Some(Operand::Reg { .. })) {
                let t = op_token_text(insn, field.token_idx);
                if crate::table::r_hsel_invalid1_slot(&insn.key, field.token_idx)
                    && t.contains(".H0_H1")
                {
                    return Err(anyhow::anyhow!(
                        "vendor-illegal half-select spelling .H0_H1 on the R operand {} of \
                         `{}` key `{}` (BUG-306: hsel value 1 on this slot decodes as the \
                         vendor-illegal `.INVALID1` marker in nvdisasm -- arb306 per-window \
                         census x4 models; the legal half-select spellings here are \
                         .H0_H0/.H1_H1)",
                        field.token_idx,
                        insn.opcode_full,
                        insn.key
                    ));
                }
                if crate::table::r_hsel_f32_slot(&insn.key, field.token_idx) {
                    if t.contains(".F32") {
                        return fit(insn, field, 1);
                    }
                    if t.contains(".H0_H1") {
                        return Err(anyhow::anyhow!(
                            "non-vendor half-select spelling .H0_H1 on the R operand {} of \
                             `{}` key `{}` (BUG-306: hsel value 1 on this slot decodes as \
                             the vendor `.F32` operand modifier in nvdisasm -- arb297 K1 + \
                             arb306 census x4 models; write .F32 -- the legal half-select \
                             spellings on this slot are .H0_H0/.H1_H1)",
                            field.token_idx,
                            insn.opcode_full,
                            insn.key
                        ));
                    }
                }
            }
            fit(insn, field, op_hsel(insn, field.token_idx))
        }
        Extraction::H0NH1 => {
            // BUG-271: b86 '.H0_NH1' operand suffix (HFMA2 packed-f16 imm
            // family tok3 + sm121a BF16_V2 HFMA2 host). arb271 x4 models:
            // b86 composes ONLY with a clear hsel window on the same token —
            // hsel != 0 (incl. '.F32' on the 279-armed imm slot, which the
            // generic op_hsel scrape does not see) = vendor
            // '.INVALID{5,6,7}': fail closed. Signs/abs compose legally and
            // are owned by their own fields.
            let t = op_token_text(insn, field.token_idx);
            if t.contains(".H0_NH1") {
                if op_hsel(insn, field.token_idx) != 0 || t.contains(".F32") {
                    return Err(fit_bail(insn, field, 1));
                }
                return fit(insn, field, 1);
            }
            fit(insn, field, 0)
        }
        Extraction::OpModFlag(name) => {
            fit(insn, field, op_mod_flag_value(insn, field.token_idx, name))
        }
        Extraction::MnemMod(i, name) => fit(insn, field, op_mnemod(insn, *i, name)),
        Extraction::BF16 => fit_soft(insn, field, op_bf16(insn, field.token_idx) as i64, false),

        // System register
        Extraction::SysReg => fit_soft(insn, field, op_sysreg(insn, field.token_idx) as i64, false),
        // Split-field slices: the Lo/Hi decomposition is the documented
        // semantics; the lint checks each slice against its own field mask
        // (a mis-sized table row now fails closed instead of aliasing).
        Extraction::SysRegLo7 => fit_soft(
            insn,
            field,
            (op_sysreg(insn, field.token_idx) & 0x7F) as i64,
            false,
        ),
        Extraction::SysRegLo4 => fit_soft(
            insn,
            field,
            (op_sysreg(insn, field.token_idx) & 0xF) as i64,
            false,
        ),
        Extraction::SysRegHi4 => fit_soft(
            insn,
            field,
            ((op_sysreg(insn, field.token_idx) >> 4) & 0xF) as i64,
            false,
        ),
        Extraction::SysRegHi1 => fit_soft(
            insn,
            field,
            ((op_sysreg(insn, field.token_idx) >> 7) & 1) as i64,
            false,
        ),

        // Register bit-shifted (for double-precision, S64, etc.)
        Extraction::RegShr(n) => fit_soft(
            insn,
            field,
            (op_reg(insn, field.token_idx) >> n) as i64,
            false,
        ),
        Extraction::URegShr(n) => fit_soft(
            insn,
            field,
            (op_ureg(insn, field.token_idx) >> n) as i64,
            false,
        ),

        // Address sub-parts
        Extraction::SubR(i) => fit_soft(
            insn,
            field,
            op_sub_reg(insn, field.token_idx, *i) as i64,
            false,
        ),
        Extraction::SubUR(i) => fit_soft(
            insn,
            field,
            op_sub_ureg(insn, field.token_idx, *i) as i64,
            false,
        ),
        Extraction::SubURm1(i) => {
            let v = op_sub_ureg(insn, field.token_idx, *i);
            // wrapping_sub(1) on 0 silently aliases to all-ones ("sibling UR
            // = first - 1" is undefined for slot 0): audit before folding.
            let Some(m1) = v.checked_sub(1) else {
                return Err(fit_bail(insn, field, v));
            };
            fit(insn, field, m1)
        }
        Extraction::SubImm(i) => {
            let imm = op_sub_imm(insn, field.token_idx, *i) as i64;
            // BUG-378: the plain SubImm windows are SIGNED offsets (the
            // printer sign-extends from the top window bit; vendor print law
            // arb378 x4 models on every corpus-exposed window class). The
            // fit_soft unsigned clause `v & !mask == 0` treats a positive
            // authored offset in the sign window [2^(n-1), 2^n) as lossless,
            // so e.g. '+0x800000' on the 24b@40 LDG.E window minted the raw
            // sign-window word that decodes back as '+-0x800000' -- silent
            // sign flip vs the authored intent (measured pre-fix on publish
            // cubit-7280e5e6: FLIP-SIGN on 149/158 boundary mint cells,
            // measure_pre378). The BUG-140 aggregate audit cannot see it
            // (value bits inside the window). Fail closed unless the value
            // round-trips through sign_extend(bits). The check reads OUR
            // declared window, so it can only refuse texts that were never
            // round-trip-stable (mint(t)'s decode prints a different offset):
            // every byte-exact text today keeps minting. Exclusions: the
            // ConstMem sub_imm0 field carries the BANK (not an offset); the
            // RZ-based UR-less address prints ELIDED-UNSIGNED (BUG-164 pin
            // law -- no sign to flip there); an authored !rsd overlay owns
            // the residue (BUG-140(e) doctrine).
            let is_bank = *i == 0
                && matches!(
                    get_op(insn, field.token_idx),
                    Some(Operand::ConstMem { .. })
                );
            let is_rz_elided = matches!(get_op(insn, field.token_idx),
                Some(Operand::Addr { base_reg, ur_reg: None, .. })
                    if base_reg.is_none_or(|b| b == 255));
            let neg = crate::printer::sign_extend_pub((imm as u64) & field.mask, field.bits);
            if !is_bank
                && !is_rz_elided
                && insn.rsd.as_ref().is_none_or(|r| r.is_empty())
                && neg != imm
            {
                let tok = field.token_idx;
                let opf = &insn.opcode_full;
                let key = &insn.key;
                let bits = field.bits;
                let half = 1i64 << (bits - 1);
                let mag = neg.unsigned_abs();
                anyhow::bail!(
                    "operand {tok} offset {imm:#x} not encodable in the signed {bits}-bit                      SubImm window of `{opf}` key `{key}` (BUG-378: the raw fits the window                      but its vendor/decoder read is the NEGATIVE offset {neg:#x} -- pre-fix                      the mint silently flipped the sign vs the authored intent; arb378                      x4 models). Write the vendor spelling `+-0x{mag:x}` if the sign-window                      raw is intended, or keep the offset within [{lo:#x}..={hi:#x}].",
                    lo = -half,
                    hi = half - 1,
                );
            }
            fit_soft(insn, field, imm, true)
        }
        Extraction::SubImmS24(i) => {
            let raw = op_sub_imm(insn, field.token_idx, *i);
            // Legacy 24-bit slice: bits above the window were silently
            // dropped; require the signed 24-bit window to round-trip first.
            if crate::printer::sign_extend_pub(raw & 0xFFFFFF, 24) != raw as i64
                && fit_lint_warn_enabled()
            {
                eprintln!(
                    "[fit-lint] {}",
                    fit_lint_msg(insn, field, raw, FitLint::Signed)
                );
            }
            fit_soft(insn, field, (raw & 0xFFFFFF) as i64, false)
        }
        // Address sub-parts, bit-shifted (for .64 addresses storing reg/2)
        Extraction::SubRShr(i, n) => fit_soft(
            insn,
            field,
            (op_sub_reg(insn, field.token_idx, *i) >> n) as i64,
            false,
        ),
        Extraction::SubURShr(i, n) => fit_soft(
            insn,
            field,
            (op_sub_ureg(insn, field.token_idx, *i) >> n) as i64,
            false,
        ),
        Extraction::SubImmShr(i, n) => {
            let imm = op_sub_imm(insn, field.token_idx, *i) as i64;
            let gran = 1i64 << n;
            // Fail closed instead of silently wrapping (BUG-070 class): the
            // window is signed-offset, so the value must round-trip through
            // sign-extend(bits) << n and be a granule multiple.
            let shrunk = imm >> n;
            // BUG-493 (INC-291a): the decoder reads the payload through
            // sign_extend(bits+n) of the (scaled<<n) field content -- the
            // legality check must mirror THAT composite law, not
            // sign_extend(bits) of the scaled value. Pre-fix, a scaled
            // value one granule below the signed window min (e.g. 19b<<5:
            // -262145) round-tripped here while the minted word decodes
            // (and the vendor prints, x4 AGREE) as the largest POSITIVE
            // offset (+0x7fffe0): a silent negative-wrap mint in the
            // BUG-070 class, generic to every SubImmShr signed window
            // (475 lattice, 466 plain ELL2.256, LDG 17-bit, ...).
            let wbits = field.bits.saturating_add((*n) as u32).min(63);
            let legmask = (1u64 << wbits) - 1;
            let decoded_read = crate::printer::sign_extend_pub((imm as u64) & legmask, wbits);
            if imm % gran != 0
                || (shrunk << n) != imm
                || decoded_read != imm
            {
                return Err(anyhow::anyhow!(
                    "operand {} offset {imm:#x} not encodable in scaled \
                     (>>{n}) signed {}-bit desc window",
                    field.token_idx,
                    field.bits
                ));
            }
            Ok((shrunk as u64) & mk)
        }
        Extraction::SubImmShrU(i, n) => {
            // BUG-070: unsigned scaled offset window (STG.256 desc). Any of
            // negative / sub-granule / out-of-window was silently truncated
            // by `& mk` (+0x20 -> -0x20, +0x40.. -> 0); fail closed (loud
            // `cubit asm` failure per BUG-043).
            let imm = op_sub_imm(insn, field.token_idx, *i) as i64;
            let gran = 1i64 << n;
            if imm < 0 || imm % gran != 0 || (imm >> n) as u64 > mk {
                return Err(anyhow::anyhow!(
                    "operand {} offset {imm:#x} not encodable in scaled \
                     (>>{n}) unsigned {}-bit desc window (0 <= imm <= {:#x}, \
                     multiple of {gran:#x})",
                    field.token_idx,
                    field.bits,
                    (mk as i64) << n
                ));
            }
            Ok(((imm >> n) as u64) & mk)
        }

        // Constant memory
        Extraction::Cm16Off => fit_cm_off_soft(insn, field, 16),
        Extraction::Cm17Off => fit_cm_off_soft(insn, field, 17),

        // Opaque modifier: extract the ?NN value from the opcode text.
        // The printer formats these as ".?6" (for value 6), and the parser
        // preserves them in opcode_full. Extract the value from there.
        Extraction::OpaqueModifier => {
            let val = extract_opaque_mod(&insn.raw_text, field.shift, field.bits);
            fit_soft(insn, field, val as i64, false)
        }

        Extraction::None => Ok(0),
        Extraction::YieldInv => fit(insn, field, if insn.ctrl.yield_flag { 0 } else { 1 }),
    }
}

// ---------------------------------------------------------------------------
// Operand value helpers
// ---------------------------------------------------------------------------

fn guard_val(insn: &Instruction) -> u64 {
    // SM120 guard encoding at bits[12:15]:
    // - PT (unconditional): 0x7 (0111)
    // - @Pn (non-negated): pred (0000..0110) — bit 15 = 0
    // - @!Pn (negated): pred | 8 (1000..1110) — bit 15 = 1 = negation flag
    // Hardware-verified on RTX 5090: bit 15 is the negation flag, NOT "guard active".
    match &insn.guard {
        Some(g) => (g.pred as u64) | (if g.negated { 8 } else { 0 }),
        None => 7, // PT
    }
}

fn get_op(insn: &Instruction, tok: i32) -> Option<&Operand> {
    if tok <= 0 {
        None
    } else {
        insn.operands.get((tok - 1) as usize)
    }
}

fn op_reg(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::Reg { num, .. }) => *num as u64,
        Some(Operand::Desc { base_reg, .. }) => base_reg.map_or(255, |r| r as u64),
        Some(Operand::Addr { base_reg, .. }) => base_reg.map_or(255, |r| r as u64),
        _ => 0,
    }
}

fn op_ureg(insn: &Instruction, tok: i32) -> u64 {
    // URZ encodes as 0xFF in 8-bit slots on sm_103a; UR63 is a real register
    // and keeps its number (63).
    match get_op(insn, tok) {
        Some(Operand::UReg { is_zero: true, .. }) => 255, // URZ=0xff
        Some(Operand::UReg { num, .. }) => *num as u64,
        Some(Operand::Desc { ur_idx, .. }) => *ur_idx as u64,
        Some(Operand::Addr { ur_reg, .. }) => ur_reg.map_or(255, |r| r as u64),
        _ => 0,
    }
}

fn op_reg_ff(insn: &Instruction, tok: i32) -> u64 {
    // reg_ff: 255 for RZ/URZ, 0 for everything else
    // (NOT the register number — that's what `reg` and `ureg` are for)
    match get_op(insn, tok) {
        Some(Operand::Reg { num: 255, .. }) => 255,       // RZ
        Some(Operand::UReg { is_zero: true, .. }) => 255, // URZ
        _ => 0,
    }
}

fn op_ureg_ff(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::UReg { is_zero: true, .. }) => 255, // URZ → 255
        Some(Operand::UReg { num, .. }) => *num as u64,
        _ => 0,
    }
}

fn op_pred(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::Pred { num, .. }) | Some(Operand::UPred { num, .. }) => *num as u64,
        _ => 7, // PT
    }
}

/// Address scale selector from the base-register suffix of an Addr operand
/// ([R9.X8] / [R9.X16]): none/"U32" = 0, X4 = 1, X8 = 2, X16 = 3.
/// i108 golden attribution (BUG-038): LDS.64 `[R.X8]` carries bits[79:78]=2,
/// LDS.128 `[R.X16]` = 3 at the same window.
fn op_addr_scale(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::Addr {
            base_reg_suffix: Some(sfx),
            ..
        }) => match sfx.as_str() {
            "X4" => 1,
            "X8" => 2,
            "X16" => 3,
            _ => 0,
        },
        _ => 0,
    }
}

fn op_barrier(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::Barrier(b)) => *b as u64,
        _ => 0,
    }
}

fn op_imm(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::Imm32(v)) => *v as u64,
        Some(Operand::Imm64(v)) => *v,
        Some(Operand::BranchTarget(t)) => *t as u64,
        Some(Operand::FloatImm(v)) => {
            crate::ir::f64_bits_to_f32_bits(*v) as u64
        }
        // Desc[UR][R+off]: 'imm' extraction gives the byte offset
        Some(Operand::Desc { offset, .. }) => *offset as u64,
        // Addr[R+off] or Addr[UR+off]: 'imm' gives the offset
        Some(Operand::Addr { offset, .. }) => *offset as u64,
        _ => 0,
    }
}

fn op_imm_dec(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::Imm32(v)) => *v as u64,
        _ => 0,
    }
}

fn op_f32(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::FloatImm(v)) => crate::ir::f64_bits_to_f32_bits(*v) as u64,
        Some(Operand::Imm32(v)) => {
            // Hex immediate in F32 context: treat as raw IEEE754 bits
            // *v is already the IEEE754 bit pattern
            (*v & 0xFFFFFFFF) as u64
        }
        _ => 0,
    }
}

fn op_f64hi(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::FloatImm(v)) => {
            let bits = f64::from_bits(*v).to_bits();
            bits >> 32
        }
        Some(Operand::Imm32(v)) => {
            let bits = (*v as f64).to_bits();
            bits >> 32
        }
        _ => 0,
    }
}

fn f32_to_f16(bits: u32) -> u16 {
    let sign = (bits >> 16) & 0x8000;
    let exp = ((bits >> 23) & 0xFF) as i32;
    let frac = bits & 0x7FFFFF;
    if exp == 0xFF {
        // Exact floating literals carry a NaN payload too. Retain the ten
        // representable fraction bits, rather than replacing every NaN by
        // one canonical quiet NaN. A nonzero truncated payload stays NaN.
        return (sign | 0x7C00 | if frac != 0 { (frac >> 13).max(1) } else { 0 }) as u16;
    }
    if exp == 0 {
        return sign as u16;
    }
    let ne = exp - 127 + 15;
    if ne >= 31 {
        return (sign | 0x7C00) as u16;
    }
    if ne <= 0 {
        if ne >= -10 {
            let f = (frac | 0x800000) >> (1 - ne + 13);
            return (sign | f) as u16;
        }
        return sign as u16;
    }
    (sign | ((ne as u32) << 10) | (frac >> 13)) as u16
}

fn f64_to_f16_direct(bits: u64) -> u16 {
    let sign = ((bits >> 48) & 0x8000) as u32;
    let exp = ((bits >> 52) & 0x7FF) as i32;
    let frac = bits & 0xFFFFFFFFFFFFF;
    if exp == 0x7FF {
        return (sign | 0x7C00 | if frac != 0 { ((frac >> 42) as u32).max(1) } else { 0 }) as u16;
    }
    if exp == 0 {
        return sign as u16;
    }
    let ne = exp - 1023 + 15;
    if ne >= 31 {
        return (sign | 0x7C00) as u16;
    }
    if ne <= 0 {
        if ne >= -10 {
            let f = (frac | (1u64 << 52)) >> (1 - ne + 42);
            return (sign | f as u32) as u16;
        }
        return sign as u16;
    }
    (sign | ((ne as u32) << 10) | ((frac >> 42) as u32 & 0x3FF)) as u16
}

fn op_f16_via_f32(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::FloatImm(v)) => {
            let f32bits = crate::ir::f64_bits_to_f32_bits(*v);
            f32_to_f16(f32bits) as u64
        }
        _ => 0,
    }
}

fn op_f16_via_f64(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::FloatImm(v)) => f64_to_f16_direct(*v) as u64,
        _ => 0,
    }
}

fn op_neg(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::Reg { neg: true, .. }) => 1,
        Some(Operand::UReg { neg: true, .. }) => 1,
        _ => 0,
    }
}

/// KAND-058 (SPARK sm_121a, UFADD.UR imm): hardware mirrors the immediate's
/// sign in a separate bit (UFADD imm bit2). Reachable only via this new
/// extraction, so existing rows (Reg/UReg-only `neg`) are unaffected.
fn op_neg_f32(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::FloatImm(v)) => f64::from_bits(*v).is_sign_negative() as u64,
        Some(Operand::Imm32(v)) => (*v < 0) as u64,
        _ => 0,
    }
}

/// KAND-058: nvdisasm prints integral f32 patterns as decimal-looking ints
/// (e.g. `UFADD UR7, UR6, -12583039` means f32(-12583039.0) = 0xcb40007f).
/// This extraction emits the f32 bit pattern of the token VALUE; FloatImm
/// keeps F32 behavior. Existing rows keep `f32` (raw IEEE bits for Imm32).
fn op_f32_cast(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::FloatImm(v)) => crate::ir::f64_bits_to_f32_bits(*v) as u64,
        Some(Operand::Imm32(v)) => (*v as f32).to_bits() as u64,
        _ => 0,
    }
}

/// Scrape a number from a Label operand's raw text. tcgen05 address forms
/// (tmem[UR4+0x10], gdesc[UR24], idesc[UR23], desc[UR6]) stay labels in the
/// parsed operand list; pat selects the value: "<kind>_ur" reads the UR
/// number, "<kind>_off" the optional offset after '+'. "tdesc_*" patterns
/// accept any descriptor kind (mixed-kind operand positions); "dsel2"
/// returns the kind tag (desc=0, gdesc=1, tmem=2, idesc=3) matching the
/// hardware selector field derived from the B300 corpus (UTCQMMA operand 1).
fn op_lbl_scrape(insn: &Instruction, tok: i32, pat: &str) -> u64 {
    let raw_s = match get_op(insn, tok) {
        Some(Operand::Label(s)) => s.as_str(),
        _ => return 0,
    };
    // Strip trailing descriptor operand modifiers such as `.A_KEEP` / `.A_REUSE` after `]`.
    let s = raw_s.find(']').map(|i| &raw_s[..=i]).unwrap_or(raw_s);
    fn parse_body(s: &str) -> Option<(u64, u64, u64)> {
        // BUG-190: vendor elides the URZ base on tmem when an offset is
        // present (arb190a: `tmem[0x800]`, never `tmem[URZ+0x800]`); the
        // absolute body parses as (URZ=255, off).
        if let Some(b) = s.strip_prefix("tmem[0x").and_then(|r| r.strip_suffix(']')) {
            return u64::from_str_radix(b, 16)
                .ok()
                .map(|off| (255u64, off, 2u64));
        }
        for (pfx, tag) in [
            ("tmem[UR", 2u64),
            ("gdesc[UR", 1),
            ("idesc[UR", 3),
            ("desc[UR", 0),
        ] {
            if let Some(b) = s.strip_prefix(pfx).and_then(|r| r.strip_suffix(']')) {
                let (num_s, off_s) = match b.split_once('+') {
                    Some((a, b)) => (a, Some(b)),
                    None => (b, None),
                };
                // URZ alias: URZ encodes as 0xFF in the 8-bit descriptor slots
                // (same rule as the kind-fixed scrape paths below).
                let n = if num_s == "Z" {
                    255
                } else {
                    num_s.parse::<u64>().unwrap_or(0)
                };
                let off = match off_s {
                    Some(o) => o
                        .strip_prefix("0x")
                        .and_then(|h| u64::from_str_radix(h, 16).ok())
                        .or_else(|| o.parse::<u64>().ok())
                        .unwrap_or(0),
                    None => 0,
                };
                return Some((n, off, tag));
            }
        }
        None
    }
    match pat {
        "tdesc_ur" => return parse_body(s).map(|x| x.0).unwrap_or(0),
        "tdesc_off" => return parse_body(s).map(|x| x.1).unwrap_or(0),
        "dsel2" => return parse_body(s).map(|x| x.2).unwrap_or(0),
        _ => {}
    }
    let (prefix, want_off) = match pat {
        "tmem_ur" => ("tmem[UR", false),
        "tmem_off" => ("tmem[UR", true),
        "gdesc_ur" => ("gdesc[UR", false),
        "gdesc_off" => ("gdesc[UR", true),
        "idesc_ur" => ("idesc[UR", false),
        "desc_ur" => ("desc[UR", false),
        _ => return 0,
    };
    // BUG-190: absolute tmem form `tmem[0x<off>]` (URZ base elided, ur=255).
    if prefix == "tmem[UR" {
        if let Some(b) = s.strip_prefix("tmem[0x").and_then(|r| r.strip_suffix(']')) {
            if !want_off {
                return 255;
            }
            return u64::from_str_radix(b, 16).unwrap_or(0);
        }
    }
    let body = match s.strip_prefix(prefix).and_then(|r| r.strip_suffix(']')) {
        Some(b) => b,
        None => return 0,
    };
    let (num_s, off_s) = match body.split_once('+') {
        Some((a, b)) => (a, Some(b)),
        None => (body, None),
    };
    // UTMALDG/UTMASTG single-bracket desc[URZ]: the 8-bit window at [47:40]
    // carries 0xFF for the zero uniform register (verified on the 4D bucket).
    let n = if num_s == "Z" {
        255
    } else {
        num_s.parse::<u64>().unwrap_or(0)
    };
    if !want_off {
        return n;
    }
    match off_s {
        Some(o) => o
            .strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .or_else(|| o.parse::<u64>().ok())
            .unwrap_or(0),
        None => 0,
    }
}

/// 1 when operand `tok`'s raw text carries an explicit "+URZ" qualifier (an
/// addressing-mode toggle distinct from an omitted UR on sm_103a; STS.64
/// corpus records flip bits 9/11/91 and put 0xFF in the UR slot).
fn op_urz_flag(insn: &Instruction, tok: i32) -> u64 {
    if tok <= 0 {
        return 0;
    }
    let text = insn.raw_text.trim().trim_end_matches(';').trim();
    let text = GUARD_PREFIX_RE.replace(text, "");
    let parts: Vec<&str> = text.splitn(2, char::is_whitespace).collect();
    if parts.len() < 2 {
        return 0;
    }
    let mut depth = 0;
    let mut cur = String::new();
    let mut tokens = Vec::new();
    for ch in parts[1].chars() {
        match ch {
            '[' | '(' => {
                depth += 1;
                cur.push(ch);
            }
            ']' | ')' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                tokens.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        tokens.push(cur.trim().to_string());
    }
    match tokens.get((tok - 1) as usize) {
        Some(t) if t.contains("URZ") => 1,
        _ => 0,
    }
}

fn op_reuse(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::Reg { reuse: true, .. }) => 1,
        Some(Operand::UReg { reuse: true, .. }) => 1,
        _ => 0,
    }
}

/// bf16 (round-to-nearest-even via f32) of the float immediate at `tok`
fn op_bf16(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::FloatImm(v)) => {
            let b = crate::ir::f64_bits_to_f32_bits(*v) as u64;
            let r = (b >> 16) & 1;
            (b.wrapping_add(0x7FFF).wrapping_add(r)) >> 16
        }
        _ => 0,
    }
}

/// 1 when the instruction mnemonic's `idx`-th suffix (1-based, counted after
/// the base op name) equals `name` (F2F.F32.F64 vs F2F.F64.F32 direction).
fn op_mnemod(insn: &Instruction, idx: u8, name: &str) -> u64 {
    let text = insn.raw_text.trim().trim_end_matches(';').trim();
    let text = GUARD_PREFIX_RE.replace(text, "");
    let head = text.split_whitespace().next().unwrap_or("");
    let mods: Vec<&str> = head.split('.').skip(1).collect();
    match mods.get((idx as usize).saturating_sub(1)) {
        Some(m) if m.to_uppercase() == name.to_uppercase() => 1,
        _ => 0,
    }
}

fn op_inv(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::Reg { inv: true, .. }) => 1,
        Some(Operand::UReg { inv: true, .. }) => 1,
        Some(Operand::Pred { neg: true, .. }) | Some(Operand::UPred { neg: true, .. }) => 1,
        _ => 0,
    }
}

fn op_abs(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::Reg { abs: true, .. }) => 1,
        Some(Operand::UReg { abs: true, .. }) => 1,
        _ => 0,
    }
}

fn op_byte_sel(insn: &Instruction, tok: i32) -> u64 {
    // .B0/.B1/.B2/.B3 suffix on register operand
    // Extract from raw_text since it's not in the Operand enum
    if tok <= 0 {
        return 0;
    }
    // Parse the tok-th operand from raw text
    let text = insn.raw_text.trim().trim_end_matches(';').trim();
    let text = GUARD_PREFIX_RE.replace(text, "");
    let parts: Vec<&str> = text.splitn(2, char::is_whitespace).collect();
    if parts.len() < 2 {
        return 0;
    }
    let ops_str = parts[1];
    let mut depth = 0;
    let mut current = String::new();
    let mut tokens = Vec::new();
    for ch in ops_str.chars() {
        match ch {
            '[' | '(' => {
                depth += 1;
                current.push(ch);
            }
            ']' | ')' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                tokens.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        tokens.push(current.trim().to_string());
    }
    if let Some(op_text) = tokens.get((tok - 1) as usize) {
        // Look for .B0, .B1, .B2, .B3
        if let Some(caps) = BYTE_SELECTOR_RE.captures(op_text) {
            return caps[1].parse::<u64>().unwrap_or(0);
        }
    }
    0
}

fn op_qmul4_sel(insn: &Instruction, tok: i32) -> Option<u64> {
    if tok <= 0 || !matches!(insn.opcode.as_str(), "QMUL4" | "QFMA4") {
        return None;
    }
    let text = GUARD_PREFIX_RE.replace(insn.raw_text.trim().trim_end_matches(';').trim(), "");
    let operands = text.split_once(char::is_whitespace)?.1;
    let token = operands.split(',').nth((tok - 1) as usize)?;
    let sel = QMUL4_SELECTOR_RE.captures(token)?.get(1)?.as_str();
    QMUL4_SELECTORS.iter().position(|name| *name == sel).map(|n| n as u64)
}

fn op_qadd4_sel(insn: &Instruction, tok: i32, selectors: &[&str]) -> Option<u64> {
    if tok <= 0 || !matches!(insn.opcode.as_str(), "QADD4" | "QFMA4") {
        return None;
    }
    let text = GUARD_PREFIX_RE.replace(insn.raw_text.trim().trim_end_matches(";").trim(), "");
    let operands = text.split_once(char::is_whitespace)?.1;
    let token = operands.split(',').nth((tok - 1) as usize)?;
    let sel = QADD4_SELECTOR_RE.captures(token)?.get(1)?.as_str();
    selectors.iter().position(|name| *name == sel).map(|n| n as u64)
}

const F2FP_SCALE_SELECTORS: [&str; 6] = ["H0", "H1", "B0", "B1", "B2", "B3"];

/// Selector zero is H0, not an omitted suffix: the scale selector is mandatory.
fn op_f2fp_scale_sel(insn: &Instruction, tok: i32) -> Option<u64> {
    if insn.opcode != "F2FP" {
        return None;
    }
    let token = op_token_text(insn, tok);
    let suffix = token.split('.').next_back();
    F2FP_SCALE_SELECTORS.iter().position(|name| Some(*name) == suffix)
        .map(|n| n as u64)
}

/// E2M1 uses (b88,b72) = B3/B2/B1/B0, with .reuse in either vendor order.
fn op_f2fp_ra_sel(insn: &Instruction, tok: i32, shift: u32) -> Option<u64> {
    if insn.opcode != "F2FP" {
        return None;
    }
    let token = op_token_text(insn, tok);
    let mut selector = None;
    let mut reuse_seen = false;
    for suffix in token.split('.').skip(1) {
        match suffix {
            "reuse" if !reuse_seen => reuse_seen = true,
            "B0" | "B1" | "B2" | "B3" if selector.is_none() => {
                selector = Some(suffix[1..].parse::<u64>().ok()?);
            }
            _ => return None,
        }
    }
    let value = selector.unwrap_or(0);
    match shift {
        72 => Some(value & 1),
        88 => Some((value >> 1) & 1),
        _ => None,
    }
}

/// Raw text of operand `tok` (1-based over the operand list; brackets and
/// guards handled), used by scoped encode arms that must look at operand
/// suffixes the structured parse does not carry.
fn op_token_text(insn: &Instruction, tok: i32) -> String {
    if tok <= 0 {
        return String::new();
    }
    let text = insn.raw_text.trim().trim_end_matches(';').trim();
    let text = GUARD_PREFIX_RE.replace(text, "");
    let parts: Vec<&str> = text.splitn(2, char::is_whitespace).collect();
    if parts.len() < 2 {
        return String::new();
    }
    let mut depth = 0;
    let mut current = String::new();
    let mut tokens = Vec::new();
    for ch in parts[1].chars() {
        match ch {
            '[' | '(' => {
                depth += 1;
                current.push(ch);
            }
            ']' | ')' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                tokens.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        tokens.push(current.trim().to_string());
    }
    tokens.get((tok - 1) as usize).cloned().unwrap_or_default()
}

fn op_hsel(insn: &Instruction, tok: i32) -> u64 {
    // .H0_H0/.H0_H1/.H1_H1 pair-select suffix: none=0, H0_H1=1, H0_H0=2, H1_H1=3
    if tok <= 0 {
        return 0;
    }
    let text = insn.raw_text.trim().trim_end_matches(';').trim();
    let text = GUARD_PREFIX_RE.replace(text, "");
    let parts: Vec<&str> = text.splitn(2, char::is_whitespace).collect();
    if parts.len() < 2 {
        return 0;
    }
    let ops_str = parts[1];
    let mut depth = 0;
    let mut current = String::new();
    let mut tokens = Vec::new();
    for ch in ops_str.chars() {
        match ch {
            '[' | '(' => {
                depth += 1;
                current.push(ch);
            }
            ']' | ')' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                tokens.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        tokens.push(current.trim().to_string());
    }
    if let Some(op_text) = tokens.get((tok - 1) as usize) {
        if op_text.contains(".H0_H1") {
            return 1;
        }
        if op_text.contains(".H0_H0") {
            return 2;
        }
        if op_text.contains(".H1_H1") {
            return 3;
        }
    }
    0
}

/// 1 if the raw text of operand `tok` carries the modifier `.name`
/// (e.g. opmod:HI_LO for `R106.F32x2.HI_LO`). Used by sm_103a tables where
/// operand suffixes control real encoding bits (FFMA2/HADD2 families).
fn op_mod_flag_value(insn: &Instruction, tok: i32, name: &str) -> u64 {
    if tok <= 0 {
        return 0;
    }
    let text = insn.raw_text.trim().trim_end_matches(';').trim();
    let text = GUARD_PREFIX_RE.replace(text, "");
    let parts: Vec<&str> = text.splitn(2, char::is_whitespace).collect();
    if parts.len() < 2 {
        return 0;
    }
    let ops_str = parts[1];
    let mut depth = 0;
    let mut current = String::new();
    let mut tokens = Vec::new();
    for ch in ops_str.chars() {
        match ch {
            '[' | '(' => {
                depth += 1;
                current.push(ch);
            }
            ']' | ')' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                tokens.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        tokens.push(current.trim().to_string());
    }
    if let Some(op_text) = tokens.get((tok - 1) as usize) {
        let needle = format!(".{name}");
        // match at a segment boundary: ".HI_LO" must end a dotted suffix
        let mut rest = op_text.as_str();
        while let Some(i) = rest.find(&needle) {
            let after = &rest[i + needle.len()..];
            // `|R2.H1|`: the conversions' half selector composes inside the abs pipes (2026-11-07, session G,
            // tools/probes/re_sm120_conv.py), so a closing bar ends the segment too
            if after.is_empty() || after.starts_with('.') || after == " " || after.starts_with('|') {
                return 1;
            }
            rest = &rest[i + 1..];
        }
    }
    0
}

fn op_sysreg(insn: &Instruction, tok: i32) -> u64 {
    match get_op(insn, tok) {
        // Unreachable for unknown names: the validation pass above rejects
        // them before field extraction runs.
        Some(Operand::SysReg(name)) => sysreg_id(name).unwrap_or(0),
        _ => 0,
    }
}

/// Sub-part extraction follows Python's sequential bracket parsing order:
/// Desc[UR][R+off]:      sub_ur0=ur_idx, sub_r1=base_reg, sub_imm2=offset
/// Addr[R+off]:          sub_r0=base_reg, sub_imm1=offset
/// Addr[R+UR+off]:       sub_r0=base_reg, sub_ur1=ur_reg, sub_imm2=offset
/// ConstMem c[B][R+off]: sub_imm0=bank, sub_r1=base_reg, sub_imm2=offset
/// ConstMem c[B][UR+off]:sub_imm0=bank, sub_ur1=ur_reg, sub_imm2=offset
fn op_sub_reg(insn: &Instruction, tok: i32, idx: u8) -> u64 {
    match get_op(insn, tok) {
        // Addr[R+off]: R is sub_r0
        Some(Operand::Addr { base_reg, .. }) if idx == 0 => base_reg.map_or(255, |r| r as u64),
        // Desc[UR][R+off]: R is sub_r1 (UR took slot 0)
        Some(Operand::Desc { base_reg, .. }) if idx == 1 => base_reg.map_or(255, |r| r as u64),
        // ConstMem c[B][R+off]: R is sub_r1 (bank took slot 0)
        Some(Operand::ConstMem { base_reg, .. }) if idx == 1 => base_reg.map_or(255, |r| r as u64),
        _ => 0,
    }
}

fn op_sub_ureg(insn: &Instruction, tok: i32, idx: u8) -> u64 {
    match get_op(insn, tok) {
        // Desc[UR][R+off]: UR is sub_ur0
        Some(Operand::Desc { ur_idx, .. }) if idx == 0 => *ur_idx as u64,
        // Addr[R+UR+off]: UR is sub_ur1 (R took slot 0). The elided-base
        // spelling "[URm(+off)]" (BUG-448, vendor EFL2.256 NA ARURI law) keeps
        // sub-slot 1 for the UR: the donor ARURI rows address the UR field as
        // sub_ur1 regardless of the textual "RZ.U32+" prefix, and sub_ur0
        // stays the genuinely uniform-only shape below.
        Some(Operand::Addr { ur_reg, .. }) if ur_reg.is_some() && idx == 1 => {
            ur_reg.map_or(255, |r| r as u64)
        }
        // Addr[UR+off] (no base_reg): UR is sub_ur0
        Some(Operand::Addr {
            base_reg: None,
            ur_reg,
            ..
        }) if idx == 0 => ur_reg.map_or(255, |r| r as u64),
        // ConstMem c[B][UR+off]: UR is sub_ur1 (bank took slot 0)
        Some(Operand::ConstMem { ur_reg, .. }) if idx == 1 => ur_reg.map_or(255, |r| r as u64),
        _ => 0,
    }
}

fn op_sub_imm(insn: &Instruction, tok: i32, idx: u8) -> u64 {
    match get_op(insn, tok) {
        // Addr[R+off]: offset is sub_imm1 (R at 0, off at 1)
        // Addr[UR+off]: offset is sub_imm1 (UR at 0, off at 1)
        // Addr[off]: offset is sub_imm0
        Some(Operand::Addr {
            base_reg: None,
            ur_reg: None,
            offset,
            ..
        }) if idx == 0 => *offset as u64,
        Some(Operand::Addr { offset, .. }) if idx >= 1 => *offset as u64,
        // Desc[UR][R+off]: offset is sub_imm2 (UR=0, R=1, off=2)
        Some(Operand::Desc { offset, .. }) if idx >= 2 => *offset as u64,
        // ConstMem c[B][...]: bank is sub_imm0
        // c[B][R+off]: R takes slot 1, offset is sub_imm2
        // c[B][off]:   no R, offset is sub_imm1
        Some(Operand::ConstMem { bank, .. }) if idx == 0 => *bank as u64,
        Some(Operand::ConstMem {
            base_reg: Some(_),
            offset,
            ..
        }) if idx >= 2 => *offset as u64,
        Some(Operand::ConstMem {
            ur_reg: Some(_),
            offset,
            ..
        }) if idx >= 2 => *offset as u64,
        Some(Operand::ConstMem {
            base_reg: None,
            ur_reg: None,
            offset,
            ..
        }) if idx >= 1 => *offset as u64,
        _ => 0,
    }
}

fn op_cm_off(insn: &Instruction, tok: i32, bank_shift: u8) -> u64 {
    match get_op(insn, tok) {
        Some(Operand::ConstMem { bank, offset, .. }) => {
            let b = (*bank as u64) << bank_shift;
            let o = (*offset as u64) & ((1u64 << bank_shift) - 1);
            b | o
        }
        _ => 0,
    }
}

/// Extract opaque modifier value from SASS text.
/// The printer emits ".?6.?0.?1" for three opaque_mod fields (in field order).
/// Since fields are processed in table order, we use a thread-local counter
/// to map the Nth opaque_mod field to the Nth ?-value in the text.
fn extract_opaque_mod(sass: &str, _shift: u32, _bits: u32) -> u64 {
    use std::cell::RefCell;
    thread_local! {
        static STATE: RefCell<(String, usize)> = const { RefCell::new((String::new(), 0)) };
    }

    let opcode_part = sass.split_whitespace().next().unwrap_or("");
    let opcode_part = if opcode_part.starts_with('@') {
        sass.split_whitespace().nth(1).unwrap_or(opcode_part)
    } else {
        opcode_part
    };

    let mut values: Vec<u64> = Vec::new();
    for part in opcode_part.split('.') {
        if let Some(token) = part.strip_prefix('?') {
            if let Ok(v) = u64::from_str_radix(token, 16) {
                values.push(v);
            } else if let Some(v) = parse_opaque_name(token) {
                values.push(v);
            }
        }
    }

    STATE.with(|cell| {
        let mut state = cell.borrow_mut();
        if state.0 != sass {
            state.0 = sass.to_string();
            state.1 = 0;
        }
        let idx = state.1;
        state.1 += 1;
        values.get(idx).copied().unwrap_or(0)
    })
}

/// Map semantic opaque modifier names back to numeric values.
/// Handles all names emitted by printer's resolve_opaque_mod.
fn parse_opaque_name(name: &str) -> Option<u64> {
    match name {
        // REDUX function codes (shift=78, bits=3)
        // and combine modes (shift=91, bits=2)
        "AND" => Some(0),
        "OR" => Some(1),
        "XOR" => Some(2),
        "SUM" => Some(3),
        "MIN" => Some(4),
        "MAX" => Some(5),
        // Comparison codes (shift=76, bits=3)
        "LT" => Some(1),
        "EQ" => Some(2),
        "LE" => Some(3),
        "GT" => Some(4),
        "NE" => Some(5),
        "GE" => Some(6),
        // Signed flag (shift=73, bits=1)
        "U32" => Some(0),
        "S32" => Some(1),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Branch encoding
// ---------------------------------------------------------------------------

const BSSY_OPS: &[&str] = &["BSSY", "BSYNC", "BREAK"];
// BUG-184: LEPC is not a control-flow op, but its II operand is a PC-relative
// code address (fixup-owned payload, same doctrine as branch targets): the
// entry's mod-group carries no field for it, so the general fit/type checks
// must treat it like a branch operand (see fit_fixup_owned class (c)).
const BRANCH_OPS: &[&str] = &[
    "BRA",
    "BRA.U",
    "BRX",
    "BRXU",
    "CALL",
    "JMP",
    "RET",
    "RET.NODEC",
    "BSSY",
    "BSYNC",
    "BREAK",
    "LEPC",
];

fn apply_branch_encoding(
    insn: &Instruction,
    mut code: u128,
    mod_group: &str,
    sm103a: bool,
    sm120: bool,
) -> u128 {
    if insn.opcode == "LEPC" {
        // BUG-184: LEPC Rn, <target> — vendor law (nvdisasm-13.3.73 bit-scan
        // arbitration, mla gold cubin): target = addr + 0x20 + sext5(A@[24:29))
        // + (sext53(B@[29:82)) << 5). The operand resolves like a branch target
        // (label -> absolute address via the BUG-091 label pass; numeric input
        // = absolute target, matching the printer law). Unsupported shapes were
        // already refused loud by check_lepc_target; the range check below is
        // the same condition re-evaluated (belt-and-braces, unreachable when
        // the gate ran).
        let target: Option<i64> = insn.operands.get(1).and_then(|o| match o {
            Operand::BranchTarget(t) => Some(*t as i64),
            Operand::Imm32(v) => Some(*v),
            Operand::Imm64(v) => Some(*v as i64),
            _ => None,
        });
        if let Some(t) = target {
            let x = t.wrapping_sub(insn.addr as i64).wrapping_sub(0x10);
            if (-(1i64 << 57)..=(1i64 << 57) - 1).contains(&x) {
                const MASK: u128 = (1u128 << 82) - (1u128 << 24);
                code = (code & !MASK) | ((((x as u64) & 0x3FF_FFFF_FFFF_FFFF) as u128) << 24);
            }
        }
        return code;
    }
    // BUG-496: the 496-law WARPSYNC.COLLECTIVE rows live outside the legacy
    // BRANCH_OPS roster; let the sm120/sm121 arm reach them.
    let warpsync_arm = insn.opcode == "WARPSYNC" && (sm103a || sm120);
    if !(BRANCH_OPS.iter().any(|&o| insn.opcode == o) || warpsync_arm) {
        return code;
    }

    let op = insn.opcode.as_str();

    // sm_103a PC-relative 16-bit branch immediate, verified on the B300 corpus
    // (98,821 CALL + 10,346 RET samples): imm = (target - addr - 16) >> 4,
    // imm[5:0] at word bits [23:18], imm[15:6] at [43:34], sign extension into
    // [63:44]. Applies to CALL.REL.NOINC, RET.REL.NODEC and WARPSYNC.COLLECTIVE
    // (the R_II form whose immediate operand is a code address), superseding
    // the SM120 dword-split layout (which lands the offset at [23:16]+[63:32]).
    // sm_103a: BRA.DIV also uses the REL16 layout (imm16@([23:18]|[43:34]),
    // mod_bits=2 at [33:32]) — fitted on 14,924 corpus-gap samples (GF2 exact).
    // 2026-11-06 (T-10): BRA is no longer routed through the sm_103a REL16 arm. nvdisasm 13.1
    // `-b SM103` / `-b SM100` render every word of the measured BRA family (551 probe words,
    // tests/fixtures/sm103a_bra_nvdisasm.jsonl) exactly as `-b SM120` does: the target is the
    // 56-bit dword offset at [23:16] + [81:34] of the dword-split path below. The REL16 arm's
    // 21-bit `rq` (sign extension into [63:49], [81:64] untouched) is a sub-case of that law --
    // identical for every 16-byte-aligned target within 2^24 bytes, which is why the 14 924 corpus
    // samples fitted both -- and wrong beyond it (`BRA.DIV 0x200000000000000` re-encoded with
    // [81:64] clear).
    let rel_mod = mod_group
        .split(',')
        .any(|m| m == "REL" || m == "COLLECTIVE");
    // b9 phase-3 #7: WARPSYNC.COLLECTIVE.ALL `(L)` (no register membermask)
    // is the same REL16 shape as the R-form -- vendor anchors cl1 prove
    // imm=(target-addr-16)>>4 for both; the gate is "has a resolved target",
    // not "has a Reg operand".
    if sm103a
        && rel_mod
        && (op == "CALL"
            || op.starts_with("RET")
            || (op == "WARPSYNC"
                && (insn.operands.iter().any(|o| matches!(o, Operand::Reg { .. }))
                    || find_branch_target(insn).is_some())))
    {
        if let Some(target) = find_branch_target(insn) {
            let rel = target - insn.addr as i64 - 16;
            // BUG-115: rq is a signed 21-bit immediate, not 16+blanket-ones.
            // Corpus proof (11,714/11,714 RET words + anchor CALL/BRA):
            // rq=(target-addr-16)>>4 with rq[5:0]@[23:18], rq[15:6]@[43:34],
            // rq[20:16]@[48:44], true sign-extension into [63:49]. The old
            // "imm16 & 0x8000 -> set [63:44]=1s" folded rq's bit15 into the
            // whole window, losing rq[16] (bit44) for far negative targets
            // (e.g. RET-to-0x0 from addr >1MB: rq=-0x10c71 -> vendor ext
            // 0xFFFFE) and wrapping rq-negative/imm16-positive cases.
            let rq21 = (rel >> 4) & 0x1F_FFFF; // arithmetic shift keeps the sign
            code = (code & !(0x3F_u128 << 18)) | ((rq21 as u128 & 0x3F) << 18);
            code = (code & !(0x3FF_u128 << 34)) | ((((rq21 as u128) >> 6) & 0x3FF) << 34);
            let hi20: u128 =
                (((rq21 as u128) >> 16) & 0x1F) | if rq21 & 0x10_0000 != 0 { 0xF_FFE0 } else { 0 };
            code = (code & !(0x000F_FFFF_u128 << 44)) | (hi20 << 44);
        }
        if op == "WARPSYNC" {
            return code;
        }
        // fall through for CALL/RET: RET register placement below still applies
    } else if op == "WARPSYNC" {
        // BUG-496: sm120/sm121 family WARPSYNC.COLLECTIVE [P,] Rn, <target> --
        // the vendor law is target = addr + 0x10 + (sext56(rq) << 2) with
        // rq = byte2@[23:16] | bits[80:34]<<8, sign at rq55=word81 (arb496 +
        // arb496b + arb496c x4: 1228/1228 fit-exact; native anchors
        // vendor_t120 @0x70/0x100/0x150).
        //
        // WAVE-11 INTEGRATION: the discriminator is the OPERAND SHAPE, not the
        // row's field signature. `ws496_target` already requires a Reg member
        // mask, i.e. exactly the `[P,] Rn, <target>` form. The ALL/COLLECTIVE
        // form has NO register: main let it fall through to the dword-split law
        // below, which writes (target - addr - 0x10) >> 2 -- and that is what
        // nvdisasm agrees with (0x187948 prints `0x70`; re-encoding it through
        // the 496 law yields 0x1c7948, which prints `0x80`).
        if sm120 && rel_mod {
            let target = ws496_target(insn).or_else(|| find_branch_target(insn));
            if let Some(target) = target {
                let x = target.wrapping_sub(insn.addr as i64).wrapping_sub(0x10);
                let rq56 = (x >> 2) & ((1i64 << 56) - 1);
                let rq = rq56 as u64;
                code = (code & !(0xFFu128 << 16)) | (((rq & 0xFF) as u128) << 16);
                code = (code & !(0xFFFF_FFFF_FFFFu128 << 34))
                    | ((((rq >> 8) & 0xFFFF_FFFF_FFFF) as u128) << 34);
                return code;
            }
        }
        if sm103a || !rel_mod {
            return code;
        }
        // SM120 COLLECTIVE without a register: fall through to the dword split.
    }

    // BRX/BRXU: offset from register, second operand
    if op == "BRX" || op == "BRXU" {
        if sm103a && op == "BRX" {
            // sm_103a layout, verified on the 77-record B300 corpus: the
            // immediate operand (signed byte offset as printed; with a label
            // operand, pc-relative target-addr-16) is encoded as the 17-bit
            // instruction-scale value rq = offset >> 4 (arithmetic shift):
            // rq[5:0] at word bits [23:18], rq[16:6] at [44:34], sign
            // extension into [63:45].
            let v = match insn.operands.get(1) {
                Some(Operand::Imm32(x)) => Some(*x),
                Some(Operand::Imm64(x)) => Some(*x as i64),
                // corpus disassembly annotates the numeric offset with a
                // (*"BRANCH_TARGETS ..."*) comment, which the parser keeps as
                // a Label; scrape the leading numeric literal.
                Some(Operand::Label(s)) => {
                    let head = s.split_whitespace().next().unwrap_or("");
                    let sv = head
                        .strip_prefix("-0x")
                        .and_then(|h| u64::from_str_radix(h, 16).ok().map(|v| -(v as i64)))
                        .or_else(|| {
                            head.strip_prefix("0x")
                                .and_then(|h| u64::from_str_radix(h, 16).ok().map(|v| v as i64))
                        })
                        .or_else(|| head.parse::<i64>().ok());
                    sv.or_else(|| find_branch_target(insn).map(|t| t - insn.addr as i64 - 16))
                }
                _ => find_branch_target(insn).map(|t| t - insn.addr as i64 - 16),
            };
            if let Some(v) = v {
                let rq = v >> 4;
                let imm17 = (rq as u64) & 0x1FFFF;
                code &= !((0x3F_u128 << 18) | (0x7FF_u128 << 34));
                code |= ((imm17 & 0x3F) as u128) << 18;
                code |= (((imm17 >> 6) & 0x7FF) as u128) << 34;
                code &= !(0x7FFFF_u128 << 45);
                if imm17 & 0x10000 != 0 {
                    code |= 0x7FFFF_u128 << 45;
                }
            }
            return code;
        }
        // `[Pn, ]Rn <off>` / `[Pn, ]URn <off>`: the register-relative byte offset is the immediate
        // operand after the register (the predicate operand of the measured `_P_` keys precedes it,
        // 2026-11-06, tools/probes/re_sm120_brx_ret.py). Measured layout (sm_120, nvdisasm 13.1,
        // identical on -b SM103 / SM100): a signed 56-bit dword at [23:16] (bits 9:2) + [81:34]
        // (bits 57:10); the mode bits [33:32] (`.U` / `.DIV` / `.CONV` of BRXU) are the row's and
        // stay untouched -- the old write of a 32-bit `t32` into [63:32] cleared them, and the
        // blanket sign fill of [81:64] for a negative offset was wrong below -2^40.
        let reg_pos = insn.operands.iter().position(|o| matches!(o, Operand::Reg { .. } | Operand::UReg { .. }));
        if let Some(Operand::Imm32(offset)) = reg_pos.and_then(|i| insn.operands.get(i + 1)) {
            let rq = if *offset >= 0 {
                *offset >> 2
            } else {
                -((-*offset) >> 2)
            };
            if sm120 || sm103a {
                let rq56 = (rq as u64) & ((1u64 << 56) - 1);
                code = (code & !(0xFF_u128 << 16)) | (((rq56 & 0xFF) as u128) << 16);
                code = (code & !(0xFFFF_FFFF_FFFF_u128 << 34)) | ((((rq56 >> 8) & 0xFFFF_FFFF_FFFF) as u128) << 34);
                return code;
            }
            code = (code & !(0xFF_u128 << 16)) | (((rq & 0xFF) as u128) << 16);
            let t32 = (((rq >> 8) << 2) as u64) & 0xFFFFFFFF;
            code = (code & !(0xFFFFFFFF_u128 << 32)) | ((t32 as u128) << 32);
            if *offset < 0 {
                code |= 0x3FFFF_u128 << 64;
            }
            return code;
        }
        // BUG-027 (sm_120): single-token absolute-target form (`BRXU 0xT` /
        // label). The disassembler renders this form in the nvdisasm absolute
        // convention (`pc + 0x10 + rel`, rel = rq*4, rq at [23:16] with the
        // rest at [63:32]>>2<<8) — the same dword-split layout as BRA. The
        // legacy path only fired on a second immediate operand, so the
        // single-token form fell back to the harvest-artifact BRXU_II table
        // field imm@[39:19], whose absolute-target value aliased into the
        // dword-split region and silently dropped offset bits (observed:
        // rendered target off by -0x200 for (pc,T)=(0x9cc0,0xc840)/
        // (0x9b60,0xc6e0); silicon HANG on a shifted-layout kernel). Encode
        // the absolute target like BRA does, shadowing the bogus table-field
        // write over the branch-owned region.
        if insn.operands.len() == 1 {
            if let Some(target) = find_branch_target(insn) {
                let rel = target - insn.addr as i64 - 16;
                let rq = if rel >= 0 { rel >> 2 } else { -((-rel) >> 2) };
                code = (code & !(0xFF_u128 << 16)) | (((rq & 0xFF) as u128) << 16);
                let t32 = (((rq >> 8) << 2) as u64) & 0xFFFFFFFF;
                code = (code & !(0xFFFFFFFF_u128 << 32)) | ((t32 as u128) << 32);
                if rel < 0 {
                    code |= 0x3FFFF_u128 << 64;
                }
            }
        }
        return code;
    }

    // BSSY/BSYNC/BREAK: byte offset at [63:32]
    if BSSY_OPS.contains(&op) {
        if let Some(target) = find_branch_target(insn) {
            let rel = target - insn.addr as i64 - 16;
            code = (code & !(0xFFFFFFFF_u128 << 32)) | (((rel as u64 & 0xFFFFFFFF) as u128) << 32);
        }
        return code;
    }

    // BRA/CALL/JMP/RET: dword-split encoding (SM120 layout; on sm_103a the
    // REL forms were already handled above and must not be double-written)
    let sm103a_rel_done =
        sm103a && rel_mod && (op == "CALL" || op.starts_with("RET"));
    if let Some(target) = find_branch_target(insn).filter(|_| !sm103a_rel_done) {
        let is_abs = mod_group.split(',').any(|m| m == "ABS");
        if !is_abs {
            let rel = target - insn.addr as i64 - 16;
            let rq = if rel >= 0 { rel >> 2 } else { -((-rel) >> 2) };

            // [23:16] = low byte of rq
            code = (code & !(0xFF_u128 << 16)) | (((rq & 0xFF) as u128) << 16);

            // [63:32] = ((rq >> 8) << 2) | modifier_bits
            let mods: std::collections::HashSet<&str> = mod_group.split(',').collect();
            let mod_bits: u64 = if mods.contains("U") {
                1
            } else if mods.contains("DIV") {
                2
            } else if mods.contains("CONV") {
                3
            } else {
                0
            };
            let t32 = ((((rq >> 8) << 2) as u64) | mod_bits) & 0xFFFFFFFF;
            code = (code & !(0xFFFFFFFF_u128 << 32)) | ((t32 as u128) << 32);

            // Full upper18 bits of the signed56-bit dword quotient.
            // These are address bits, not an original-word fidelity overlay.
            code = (code & !(0x3ffff_u128 << 64))
                | ((((rq >> 38) as u128) & 0x3ffff) << 64);
        }
    }

    // RET: encode register at bits[31:24] for RET with register operand
    if op == "RET" || op.starts_with("RET.") {
        for operand in &insn.operands {
            if let Operand::Reg { num, .. } = operand {
                code = (code & !(0xFF_u128 << 24)) | ((*num as u128) << 24);
                break;
            }
        }
    }

    // BRA.U: encode uniform predicate at bits[26:24] and negation at bit 27
    if op == "BRA" || op == "BRA.U" {
        // Look for a UPred operand among the instruction operands
        for operand in &insn.operands {
            if let Operand::UPred { num, neg, .. } = operand {
                // Clear bits[27:24] first
                code &= !(0xF_u128 << 24);
                // Set uniform pred number at bits[26:24]
                code |= ((*num as u128) & 0x7) << 24;
                // Set negation at bit 27
                if *neg {
                    code |= 1u128 << 27;
                }
                break;
            }
        }
    }

    code
}

// ---------------------------------------------------------------------------
// Format-aware reuse encoding
// ---------------------------------------------------------------------------

/// Reuse bits 122/123/124 correspond to register slots Ra/Rb/Rc.
/// Derive which operand maps to each slot from the field table,
/// then set the reuse bit based on that operand's .reuse flag.
fn apply_reuse_encoding(
    insn: &Instruction,
    mut code: u128,
    entry: &crate::table::ModGroupEntry,
) -> Result<u128> {
    // Reuse bit → register slot shift
    const REUSE_SLOTS: [(u32, u32); 3] = [(122, 24), (123, 32), (124, 64)];

    let explicit_reuse_toks: Vec<i32> = entry
        .fields
        .iter()
        .filter(|f| matches!(f.extraction, Extraction::Reuse))
        .map(|f| f.token_idx)
        .collect();
    // sm_103a tables carry explicit Reuse fields at these bits; when present
    // the field-level value is authoritative and the legacy slot fixup must
    // not touch that bit (its slot_shift->tok mapping misfires on variants
    // like IMAD_UR where shift 32 holds a UR operand, wiping bit 123).
    let explicit_reuse_bits: Vec<u32> = entry
        .fields
        .iter()
        .filter(|f| matches!(f.extraction, Extraction::Reuse))
        .map(|f| f.shift)
        .collect();

    for &(reuse_bit, slot_shift) in &REUSE_SLOTS {
        if explicit_reuse_bits.contains(&reuse_bit) {
            continue;
        }
        let slot_tok = entry
            .fields
            .iter()
            .find(|f| {
                f.shift == slot_shift
                    && f.bits == 8
                    && matches!(
                        f.extraction,
                        Extraction::Reg | Extraction::UReg | Extraction::URegFf | Extraction::RegFf
                    )
            })
            .map(|f| f.token_idx);

        if let Some(tok) = slot_tok {
            if explicit_reuse_toks.contains(&tok) {
                continue;
            }
            let slot_op = get_op(insn, tok);
            let has_reuse = matches!(
                slot_op,
                Some(Operand::Reg { reuse: true, .. }) | Some(Operand::UReg { reuse: true, .. })
            );
            if has_reuse {
                // BUG-252 (fail-closed): never fabricate a reuse bit for a
                // uniform-register operand through this generic slot fallback.
                // arb249b (nvdisasm 13.3.73 raw -b, FSEL R/UR hosts): b123 set
                // on a UR tok3 is decode-ILLEGAL; the 226d census found zero
                // UR.reuse in 545,792 corpus words and the decoder never
                // prints it. Rows that carry a data-taught explicit `reuse`
                // field (e.g. BUG-144 UIADD3 drain) are authoritative and are
                // skipped above; only the unproven fabricated class errors.
                if matches!(slot_op, Some(Operand::UReg { .. })) {
                    anyhow::bail!(
                        "BUG-252: {} operand {} is a uniform register with .reuse; the generic reuse path would fabricate reuse bit {} (vendor-ILLEGAL: arb249b, zero corpus per 226d). Only R-domain reuse is encodable here; a UR reuse requires a table row with an explicit reuse field.",
                        insn.opcode_full, tok, reuse_bit
                    );
                }
                code |= 1u128 << reuse_bit;
            } else {
                code &= !(1u128 << reuse_bit);
            }
        }
    }

    // PLOP3.LUT fixup: bits[64:66] = (lut1 XOR lut2) & 7 when non-trivial preds.
    // Hardware uses this as a fast-evaluation hint for the predicate LUT.
    // sm_103a learns bits 64..66 as the real low-3 slice of LUT imm0; when a
    // table field covers that region, trust the table and skip the fixup.
    let taught_64_66 = entry
        .fields
        .iter()
        .any(|f| f.shift < 67 && f.shift + f.bits > 64);
    if (insn.opcode.starts_with("PLOP3") || insn.opcode.starts_with("LOP3")) && !taught_64_66 {
        // Find LUT values (the two integer immediate operands, typically last two)
        let imms: Vec<u64> = insn
            .operands
            .iter()
            .filter_map(|o| match o {
                Operand::Imm32(v) => Some(*v as u64),
                _ => None,
            })
            .collect();
        // Check if INPUT predicates (Pa, Pb, Pc = operands 2,3,4) are non-PT.
        // Operands: Pd(0), Ps(1), Pa(2), Pb(3), Pc(4), lut1(5), lut2(6)
        let has_real_input_pred = insn.operands.iter().skip(2).any(|o| match o {
            Operand::Pred { num, .. } => *num != 7, // P0-P6 are "real" (PT=7)
            _ => false,
        });
        if imms.len() >= 2 && has_real_input_pred {
            let xor_lo3 = ((imms[0] ^ imms[1]) & 7) as u128;
            code = (code & !(7u128 << 64)) | (xor_lo3 << 64);
        }
    }

    // FADD neg-on-RZ fixup: when Rb is -RZ, encode as abs (bit63) not neg (bit62).
    // nvcc optimization: -0 = |0| = 0, so nvcc uses abs encoding for -RZ.
    // Only apply if -RZ is the operand whose neg/abs bits live at 62/63
    // (i.e., the token_idx of the neg field at shift 62). This avoids
    // clobbering bits that belong to a different operand (e.g. |UR16|).
    if insn.opcode.starts_with("FADD") {
        let neg62_tok = entry
            .fields
            .iter()
            .find(|f| {
                f.shift == 62
                    && f.bits == 1
                    && matches!(f.extraction, Extraction::Neg | Extraction::Abs)
            })
            .map(|f| f.token_idx);
        let rb_tok = neg62_tok.unwrap_or(3); // standard: tok3 = Rb
        if let Some(Operand::Reg {
            num: 255,
            neg: true,
            ..
        }) = get_op(insn, rb_tok)
        {
            // Check if bit62 is set (neg encoding) — swap to bit63 (abs encoding)
            if (code >> 62) & 1 == 1 && (code >> 63) & 1 == 0 {
                code &= !(1u128 << 62); // clear neg bit
                code |= 1u128 << 63; // set abs bit
            }
        }
    }

    Ok(code)
}

fn find_branch_target(insn: &Instruction) -> Option<i64> {
    insn.operands.iter().find_map(|o| match o {
        Operand::BranchTarget(t) => Some(*t as i64),
        Operand::Imm32(v) => Some(*v),
        Operand::Imm64(v) => Some(*v as i64),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// Batch encoding
// ---------------------------------------------------------------------------

pub fn encode_all(insns: &[Instruction], table: &IsaTable) -> Result<Vec<u128>> {
    insns
        .iter()
        .map(|i| {
            encode_instruction(i, table)
                .with_context(|| format!("at 0x{:x}: {}", i.addr, i.raw_text))
        })
        .collect()
}
