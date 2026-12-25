//! SASS instruction parser — text → IR with typed operands.
//!
//! Fresh implementation. No encoding-specific transforms.
//! The parser's job: structural decomposition of SASS text.
//! The encoder's job: mapping values to bit positions.

use crate::ir::{ControlCode, Guard, Instruction, Operand};
use crate::scheduling::parse_control_code;
use anyhow::{Context, Result};
use regex::Regex;
use std::sync::LazyLock;

// ---------------------------------------------------------------------------
// Compiled regexes
// ---------------------------------------------------------------------------

static RE_INS: LazyLock<Regex> = LazyLock::new(|| {
    // BUG-383: the Op token may carry comma-separated multi-mods
    // (`HFMA2.F32,FMZ`) — the table names such mod-groups with commas and
    // authors reasonably write them; without ',' here the regex cut the Op at
    // the first comma and leaked `,FMZ R1` into the operand stream, which
    // degraded to Label operands and a loud `no operand-compatible table
    // entry` (rc=1). Operands always start after whitespace, so adding ','
    // to the class cannot swallow a real operand token.
    Regex::new(r"^(?P<Pred>@!?U?P\w+\s+)?\s*(?P<Op>[\w.\?,]+)(?P<Operands>.*)$").unwrap()
});

static RE_TEXT_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\[(?P<CC>[^\]]+)\]\s*(?P<Asm>.+)$").unwrap()
});

static RE_CMEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^c\[(?P<Bank>0x[0-9a-fA-F]+)\]\[(?P<Inner>[^\]]+)\]$").unwrap()
});

static RE_DESC: LazyLock<Regex> = LazyLock::new(|| {
    // Accept URZ (the zero uniform register) as a descriptor index so that
    // `desc[URZ][Ra]` round-trips: the decoder renders the URZ window value
    // as URZ (BUG-160), and without this the parser would reject it and fall through to the
    // immediate (II) form -> wrong InsKey -> encode failure.
    Regex::new(r"^desc\[(?P<UR>UR\d+|URZ)\]\[(?P<Inner>[^\]]+)\]$").unwrap()
});

// ---------------------------------------------------------------------------
// Operand parsing
// ---------------------------------------------------------------------------

fn parse_guard(s: &str) -> (Option<Guard>, String) {
    let s = s.trim();
    if s.is_empty() {
        return (None, String::new());
    }
    let s = s.trim_start_matches('@').trim();
    let negated = s.starts_with('!');
    let s = s.trim_start_matches('!');
    let uniform = s.starts_with('U') && s.len() > 1 && s.chars().nth(1) == Some('P');

    // Parse register number
    let num_str = if uniform { &s[2..] } else { &s[1..] };
    let pred = if num_str == "T" { 7 } else { num_str.parse::<u8>().unwrap_or(7) };

    (Some(Guard { pred, negated, uniform }), String::new())
}

fn parse_register(s: &str) -> Option<Operand> {
    let s = s.trim();
    let neg = s.starts_with('-');
    let s = s.trim_start_matches('-');
    let inv = s.starts_with('~');
    let s = s.trim_start_matches('~');

    // Strip .reuse wherever it sits in the modifier chain (R5.reuse,
    // |R18|.reuse, R132.reuse.ROW) without allocating when .reuse is absent.
    let (cleaned, reuse) = if s.contains(".reuse") {
        (std::borrow::Cow::Owned(s.replace(".reuse", "")), true)
    } else {
        (std::borrow::Cow::Borrowed(s), false)
    };
    let s = cleaned.as_ref();

    // abs wrapper may carry an operand-modifier chain AFTER the closing bar
    // ("|R56|.F32x2.HI_LO" — BUG-234 t4 FFMA2 abs); previously the bars were
    // only recognized when they bracketed the whole token, so such operands
    // silently degraded to Label and the encode failed at key lookup.
    let (abs, s) = if let Some(r) = s.strip_prefix('|') {
        if let Some(i) = r.find('|') {
            let tail = &r[i + 1..];
            if tail.is_empty() || tail.starts_with('.') {
                (true, &r[..i])
            } else {
                (false, s)
            }
        } else {
            (false, s)
        }
    } else {
        (false, s)
    };

    // Strip other suffixes like .64, .X8, .H1 for classification
    let base = s.split('.').next().unwrap_or(s);

    if base == "RZ" {
        return Some(Operand::Reg { num: 255, neg, abs, inv, reuse });
    }
    if let Some(num_str) = base.strip_prefix('R') {
        if let Ok(num) = num_str.parse::<u8>() {
            return Some(Operand::Reg { num, neg, abs, inv, reuse });
        }
    }
    if base == "URZ" {
        return Some(Operand::UReg { num: 63, neg, abs, inv, reuse, is_zero: true });
    }
    if let Some(num_str) = base.strip_prefix("UR") {
        if let Ok(num) = num_str.parse::<u8>() {
            return Some(Operand::UReg { num, neg, abs, inv, reuse, is_zero: false });
        }
    }
    None
}

fn parse_predicate(s: &str) -> Option<Operand> {
    let s = s.trim();
    let neg = s.starts_with('!');
    let s = s.trim_start_matches('!');

    if s == "PT" {
        return Some(Operand::Pred { num: 7, neg });
    }
    if s == "UPT" {
        return Some(Operand::UPred { num: 7, neg });
    }
    if let Some(num_str) = s.strip_prefix("UP") {
        if let Ok(num) = num_str.parse::<u8>() {
            return Some(Operand::UPred { num, neg });
        }
    }
    if let Some(num_str) = s.strip_prefix('P') {
        if let Ok(num) = num_str.parse::<u8>() {
            return Some(Operand::Pred { num, neg });
        }
    }
    None
}

fn parse_immediate(s: &str, is_float_context: bool) -> Option<Operand> {
    let s = s.trim();

    // Float special values: INF, NAN
    if s.eq_ignore_ascii_case("INF") || s.eq_ignore_ascii_case("+INF") {
        return Some(Operand::FloatImm(f64::INFINITY.to_bits()));
    }
    if s.eq_ignore_ascii_case("-INF") {
        return Some(Operand::FloatImm(f64::NEG_INFINITY.to_bits()));
    }
    if s.eq_ignore_ascii_case("NAN") || s.eq_ignore_ascii_case("+NAN") || s.eq_ignore_ascii_case("-NAN") {
        return Some(Operand::FloatImm(f64::NAN.to_bits()));
    }
    // QNAN intentionally NOT special-cased: corpus shows per-instruction,
    // bimodal QNAN bit lanes (FSEL +QNAN=0x7FC00000/0x7FF80000, MUFU
    // -QNAN=0xFFC00000) with no text-visible discriminator — park as quirk.

    // Hex float: 0x<exactly 8 hex digits>F (trailing 'F' marks f32 raw bits).
    // Only treat as float when EXACTLY 8 hex digits precede the marker — a full
    // f32 bit pattern, which a 32-bit hex *integer* can never have (it would
    // exceed 32 bits). This disambiguates from hex integers that merely end in
    // the digit 'F' (e.g. 0x7F7F7F7F), which were previously stripped of their
    // trailing 'F' and misparsed as floats.
    if (s.starts_with("0x") || s.starts_with("-0x")) && s.ends_with('F') {
        let neg = s.starts_with('-');
        let body = s.trim_start_matches('-').trim_start_matches("0x");
        let hex_part = &body[..body.len() - 1]; // strip exactly one trailing 'F'
        if hex_part.len() == 8 && hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            if let Ok(val) = u32::from_str_radix(hex_part, 16) {
                let bits = val ^ if neg { 1 << 31 } else { 0 };
                return Some(Operand::FloatImm(crate::ir::f32_bits_to_f64_bits(bits)));
            }
        }
    }
    // Hex f64 high word: 0x<exactly 8 hex digits>D — the high dword of an f64 immediate, which
    // is all the instruction word carries (DFMA / DADD / DMUL / DSETP / MUFU.RCP64H: field
    // `f64hi` at [63:32]). The lossless printer spells a NaN f64 immediate this way because
    // nvdisasm's `+/-QNAN` glyph has no payload (A8, 2026-11-06); the same 8-digit rule as `F`.
    if (s.starts_with("0x") || s.starts_with("-0x")) && s.ends_with('D') {
        let neg = s.starts_with('-');
        let body = s.trim_start_matches('-').trim_start_matches("0x");
        let hex_part = &body[..body.len() - 1];
        if hex_part.len() == 8 && hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            if let Ok(hi) = u32::from_str_radix(hex_part, 16) {
                let hi = hi ^ if neg { 1 << 31 } else { 0 };
                return Some(Operand::FloatImm((hi as u64) << 32));
            }
        }
    }
    // Hex integer: 0x..., -0x...
    if s.starts_with("0x") || s.starts_with("0X") || s.starts_with("-0x") || s.starts_with("-0X") {
        let neg = s.starts_with('-');
        let hex_part = s.trim_start_matches('-').trim_start_matches("0x").trim_start_matches("0X");
        if let Ok(val) = u64::from_str_radix(hex_part, 16) {
            let ival = if neg { -(val as i64) } else { val as i64 };
            return Some(Operand::Imm32(ival));
        }
    }

    // Decimal with dot or scientific notation → always float
    if s.contains('.') || s.contains('e') || s.contains('E') {
        if let Ok(f) = s.parse::<f64>() {
            return Some(Operand::FloatImm(f.to_bits()));
        }
    }

    // In float context (DADD, DFMA, FADD, FMUL, HFMA2 etc.), plain integers are float
    if is_float_context {
        if let Ok(val) = s.parse::<i64>() {
            let f = val as f64;
            return Some(Operand::FloatImm(f.to_bits()));
        }
    }

    // Decimal integer
    if let Ok(val) = s.parse::<i64>() {
        return Some(Operand::Imm32(val));
    }

    None
}

fn parse_address(s: &str) -> Option<Operand> {
    let inner = s.trim().trim_start_matches('[').trim_end_matches(']');

    let inner = inner.replace("-0x", "+-0x");
    let inner = inner.replace("++", "+");
    let parts: Vec<&str> = inner.split('+').filter(|p| !p.trim().is_empty()).collect();

    let mut base_reg = None;
    let mut base_reg_suffix = None;
    let mut ur_reg = None;
    let mut offset = 0i64;

    for part in parts {
        let part = part.trim();
        // Check for register with suffix like R4.64, R2.X8
        let base = part.split('.').next().unwrap_or(part);

        // BUG-073: every '+'-separated bracket component must classify exactly
        // once. Previously an immediate assigned `offset = ...` per part (the
        // LAST one silently won, dropping e.g. the 0x8 in `[R26+0x8+0x4]`),
        // and unparseable parts were ignored outright. Both classes silently
        // corrupted the encoded address. Now: immediates fold arithmetically
        // (checked), duplicate registers and unclassifiable parts fail closed.
        if base == "RZ" || base.starts_with('R') {
            let n = if base == "RZ" {
                Some(255u8)
            } else {
                base.strip_prefix('R').and_then(|ns| ns.parse::<u8>().ok())
            };
            if base_reg.is_some() || n.is_none() {
                return None;
            }
            base_reg = n;
            // Check for suffix
            if part.contains('.') {
                base_reg_suffix = Some(part.split('.').skip(1).collect::<Vec<_>>().join("."));
            }
        } else if part == "URZ" {
            // b9 phase-3 #6 vector: nvdisasm prints UR-tied address slots as
            // [Ra+URZ]; the URZ token must classify as the UR component
            // (encodes 0xFF like a bare UReg URZ) or render->parse round-trip
            // fails closed on SYNCS-class ops (mbarrier family). Only as an
            // add-on to an R base: bare [URZ(+off)] stays fail-closed
            // (BUG-073 contract, no vendor-rendering attests it).
            // BUG-444: the base may carry its width suffix -- vendor prints
            // [R4.64+URZ] / [R4.U32+URZ] on the plain ARURI arms (arb444 law
            // x4 unanimous); the suffix belongs to the base component, URZ
            // stays its own '+'-separated slot.
            // BUG-448: bare "[URZ(+off)]" IS vendor-rendered on the EFL2.256
            // NA ARURI family (arb448 e.stg/ldg.rz_ur255[_imm] x4 AGREE
            // EVERY/DIVERGENT=0 -- base-RZ elision), so the BUG-073 bare-URZ
            // fail-closed clause lifts for the admission side; key lookup
            // stays the accept/reject gate (uniform-only AURI rows keep
            // priority, plain-ARURI rows reach via the encoder fallback).
            if ur_reg.is_some() {
                return None;
            }
            ur_reg = Some(255);
        } else if part.starts_with("UR") {
            let num_part = part.strip_prefix("UR").unwrap_or("0");
            let num_str = num_part.split('.').next().unwrap_or(num_part);
            let n = num_str.parse::<u8>().ok();
            if ur_reg.is_some() || n.is_none() {
                return None;
            }
            ur_reg = n;
        } else if part.starts_with("0x") || part.starts_with("0X")
            || part.starts_with("-0x") || part.starts_with("-0X")
        {
            let neg = part.starts_with('-');
            let hex = part.trim_start_matches('-').trim_start_matches("0x").trim_start_matches("0X");
            let v = u64::from_str_radix(hex, 16).ok()?;
            offset = offset.checked_add(if neg { (v as i64).checked_neg()? } else { v as i64 })?;
        } else if let Ok(v) = part.parse::<i64>() {
            offset = offset.checked_add(v)?;
        } else {
            return None;
        }
    }

    Some(Operand::Addr { base_reg, base_reg_suffix, ur_reg, offset })
}

/// Opcodes whose immediate operands are float values.
const FLOAT_OPCODES: &[&str] = &[
    "UFFMA", "UFADD", "UFHADD", "UFHFMA", "UFMUL", "UFMNMX", "UFSEL", "UF2FP", "F2FP",
    "FADD", "FMUL", "FFMA", "FHFMA", "FHADD", "FADD2", "FMUL2", "FFMA2", "FSEL", "FMNMX", "FSET", "FSETP",
    // UFSETP is the uniform-datapath FSETP: its immediate compare value is an
    // f32 (corpus bakes 1.0 as 0x3f800000 at bits[63:32]; nvdisasm prints "1").
    // Without float context the textual `1` parsed to Imm32(1) and silently
    // encoded 0x00000001 (BUG-034, UFSETP.II-form).
    "DADD", "DMUL", "DFMA", "DSET", "DSETP", "UFSETP",
    // MUFU's immediate forms are float (the f64 high half of RCP64H / RSQ64H, f32 otherwise):
    // `MUFU.RCP64H R4, 0` / `, 1` are `MUFU_R_FI` words (2026-11-06, T-10; the integer-typed
    // `MUFU_R_II [RCP64H]` harvest twin is retired).
    "MUFU",
    "HADD2", "HMUL2", "HFMA2", "HSET2", "HSETP2", "HMNMX2",
    // HMNMX2 has two independent f16 immediates at [47:32] and [63:48].
    // nvdisasm prints integral values without a decimal point (65504, -448),
    // so these literals need the same FloatImm context as the other packed-
    // half families above to select HMNMX2_R_R_FI_FI_P (measured on SM103 /
    // SM100, tools/probes/re_b300_hmnmx2.py).
    // F2I imm-form (BUG-125, F2I_R_FI): fresh nvcc-13.3 emit `F2I.U32.CEIL.NTZ
    // R0, 16` bakes the f32 immediate 0x41800000 at bits [63:32]; without float
    // context the textual `16` parsed to Imm32(16) and encoded 0x00000010 in the
    // same trap class as BUG-034 (UFSETP).
    "F2I",
    // FRND's immediate form is float too (2026-11-07, session G, tools/probes/re_sm120_conv.py: `FRND.F16 R4, 1`
    // = the f16 half 0x3c00, `FRND.F64 R4, 1` = the f64 high dword 0x3ff00000, `FRND R4, 1` = 0x3f800000).
    "FRND",
    // FCHK's immediate is an f32 too (2026-11-07, session G, tools/probes/re_sm120_fset_fsel_fchk.py: `FCHK P0, R2, 1`
    // = 0x3f800000 at [63:32]; the harvest's integer-spelling FCHK_P_R_II twin is an alias of FCHK_P_R_FI).
    "FCHK",
    // FMNMX3 imm-form (wave 11, canonical row FMNMX3_R_R_FI_R_P/'' on sm_100a /
    // sm_103a, BUG-508 fields re-keyed II -> FI): the third-operand immediate is
    // an f32 at bits [63:32] (nvdisasm-13.3 prints 0x3f800000 as `1`, 0x40000000
    // as `2`, 0x00000002 as `2.8025969286496341418e-45`; corpus witness cusolver
    // gebal_singleton_kernel `FMNMX3 R2, R8.reuse, 1, R28, !PT` =
    // 0x041fe2000780001c3f80000008027876). The pre-wave-11 harvest key
    // FMNMX3_R_R_II_R_P baked 0x3f800000 into and_base and routed the text
    // immediate into a 6-bit field at [95:90], so every value other than 1.0 was
    // silently mis-encoded; the textual `1` must parse as FloatImm so the FI key
    // is selected (BUG-034 / BUG-125 trap class otherwise).
    "FMNMX3",
];

fn parse_single_operand(s: &str, is_float_context: bool) -> Operand {
    let s = s.trim();

    // DEPBAR's brace list is one mask operand, not a comma-separated operand list.
    // Scoreboard N occupies bit N of the mask; the lossless printer emits descending ids.
    if let Some(inner) = s.strip_prefix('{').and_then(|v| v.strip_suffix('}')) {
        let mut mask = 0u8;
        let mut valid = !inner.trim().is_empty();
        for token in inner.split(',') {
            match token.trim().parse::<u8>() {
                Ok(scoreboard) if scoreboard <= 5 && mask & (1 << scoreboard) == 0 => {
                    mask |= 1 << scoreboard;
                }
                _ => {
                    valid = false;
                    break;
                }
            }
        }
        if valid {
            return Operand::Imm32(mask as i64);
        }
    }

    // BUG-091: nvdisasm branch-target form `\`(.L_x_0)` — the backtick-paren
    // literal must unwrap to the plain label name; previously the whole
    // string (backticks included) became a Label that could never match the
    // definition, and the unresolved-label path then silently encoded a
    // bogus target.
    if s.starts_with('`') && s.ends_with(')') {
        if let Some(open) = s.find('(') {
            let inner = s[open + 1..s.len() - 1].trim();
            if !inner.is_empty()
                && inner.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '.')
            {
                return Operand::Label(inner.to_string());
            }
        }
    }

    // Address: [R0+0x8]
    if s.starts_with('[') {
        // b9 phase-3 #4: a pure-immediate address `[0x400]` is the RZ-based
        // form `[RZ+0x400]` under another spelling (nvdisasm prints the short
        // form; 0 _AI rows exist in the sm103a table). Canonicalize HERE
        // (plain brackets only -- c[bank][inner] and desc[UR][inner] reuse
        // parse_address for their inner part and have real cAI/dAI rows).
        return match parse_address(s) {
            Some(Operand::Addr { base_reg: None, ur_reg: None, offset, .. }) =>
                Operand::Addr { base_reg: Some(255), base_reg_suffix: None, ur_reg: None, offset },
            Some(op) => op,
            None => Operand::Label(s.to_string()),
        };
    }

    // Constant memory: c[0x0][0x37c]
    if s.starts_with("c[") {
        if let Some(caps) = RE_CMEM.captures(s) {
            let bank = u16::from_str_radix(
                caps.name("Bank").unwrap().as_str().trim_start_matches("0x"),
                16,
            ).unwrap_or(0);
            let inner = caps.name("Inner").unwrap().as_str();
            if let Some(Operand::Addr { base_reg, ur_reg, offset, .. }) =
                parse_address(&format!("[{inner}]"))
            {
                return Operand::ConstMem { bank, base_reg, ur_reg, offset };
            }
        }
    }

    // Descriptor: desc[UR4][R2+0x8]
    if s.starts_with("desc[") {
        if let Some(caps) = RE_DESC.captures(s) {
            let ur_str = caps.name("UR").unwrap().as_str();
            // URZ is the zero uniform register. Vendor law for the 8-bit
            // descriptor window is 0xFF (BUG-160 decode-side fix; nvdisasm
            // 13.3.73 probes: 255 renders desc[URZ], 63 renders the real UR63).
            // Preserve that semantic distinction in the IR; narrow table fields
            // already handle truncation of the architectural zero sentinel. A
            // historical residue-bearing source must not redefine URZ as UR63.
            let ur_idx = if ur_str == "URZ" {
                255
            } else {
                ur_str.strip_prefix("UR").and_then(|n| n.parse::<u8>().ok()).unwrap_or(0)
            };
            let inner = caps.name("Inner").unwrap().as_str();
            if let Some(Operand::Addr { base_reg, base_reg_suffix, offset, .. }) =
                parse_address(&format!("[{inner}]"))
            {
                return Operand::Desc { ur_idx, base_reg, base_reg_suffix, offset };
            }
        }
    }

    // Register: R5, -R5, ~R5, |R5|, R5.reuse, UR4, RZ
    if let Some(op) = parse_register(s) {
        return op;
    }

    // Predicate: P0, !P1, PT, UP3
    if let Some(op) = parse_predicate(s) {
        return op;
    }

    // Barrier: B0-B15 (sm_103a BSSY uses B8-B15)
    if let Some(num_str) = s.strip_prefix('B') {
        if let Ok(n) = num_str.parse::<u8>() {
            if n <= 15 {
                return Operand::Barrier(n);
            }
        }
    }

    // Scoreboard barrier: SB0-SB7 (DEPBAR.LE SB<n>, imm). Encoded as a small
    // barrier-number field; treating it as an immediate keeps the II key.
    if let Some(num_str) = s.strip_prefix("SB") {
        if let Ok(n) = num_str.parse::<u8>() {
            if n <= 7 {
                return Operand::Imm32(n as i64);
            }
        }
    }

    // System register: SR_TID.X, SR_CTAID.X, SRZ (zero; encodes as 0xff), the
    // nvdisasm SR<decimal> spelling of unnamed codes and its two non-SR_ names.
    if s.starts_with("SR_") || s == "SRZ" || s == "SM_SHADER_TYPE" || s == "__HIR0X000"
        || (s.len() > 2 && s.starts_with("SR") && s.as_bytes()[2..].iter().all(|b| b.is_ascii_digit()))
    {
        return Operand::SysReg(s.to_string());
    }

    // Immediate: 0x100, -1, 3.14, INF
    if let Some(op) = parse_immediate(s, is_float_context) {
        return op;
    }

    // Fallback: label or unknown
    Operand::Label(s.to_string())
}

// ---------------------------------------------------------------------------
// Operand type for InsKey derivation
// ---------------------------------------------------------------------------

pub fn operand_type_label_pub(op: &Operand) -> &'static str {
    operand_type_label(op)
}

fn operand_type_label(op: &Operand) -> &'static str {
    match op {
        Operand::Reg { .. } => "R",
        Operand::UReg { .. } => "UR",
        Operand::Pred { .. } => "P",
        Operand::UPred { .. } => "UP",
        Operand::Imm32(_) => "II",
        Operand::Imm64(_) => "II",
        Operand::FloatImm(_) => "FI",  // float immediate — uses f32 raw bits encoding
        Operand::Addr { base_reg, ur_reg, .. } => {
            // Distinguish addresses with/without uniform register: the key differs.
            match (base_reg.is_some(), ur_reg.is_some()) {
                (true,  true)  => "ARURI",
                (true,  false) => "ARI",
                (false, true)  => "AURI",
                (false, false) => "AI",
            }
        }
        Operand::ConstMem { base_reg, ur_reg, .. } => {
            // BUG-398: a UR-indexed const slot types as cAURI so the encoder
            // routes c[b][UR+off] to a row carrying the UR index (sm121a
            // LDCU_UR_cAURI). Pre-398 these mints were loud-refused (attempted
            // key LDCU_UR_cAI: "operand 2 (constmem UR) has no place to put
            // the UR index").
            match (base_reg.is_some(), ur_reg.is_some()) {
                (false, true) => "cAURI",
                (true, _) => "cARI",
                (false, false) => "cAI",
            }
        }
        Operand::Desc { base_reg, .. } => {
            if base_reg.is_some() { "dARI" } else { "dAI" }
        }
        Operand::BranchTarget(_) => "II",
        Operand::Barrier(_) => "B",
        Operand::SysReg(_) => "L",
        Operand::Label(_) => "II",  // unresolved label → treated as immediate (branch target)
    }
}

// ---------------------------------------------------------------------------
// Top-level parsing
// ---------------------------------------------------------------------------


/// Parse bare SASS text (no control code prefix).
///
/// Parse `!rsd[b:v, b:v, [hi:lo]=0x..]` — explicit bit-level residue annotations.
/// Forms: single bits `75:1` / `84:0`, or ranges `[31:24]=0x05`.
pub fn parse_rsd_annotations(s: &str) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    for item in s.split(',') {
        let item = item.trim();
        if item.is_empty() { continue; }
        if let Some(rest) = item.strip_prefix('[') {
            // [hi:lo]=0xVAL
            if let Some((rng, val)) = rest.split_once("]=") {
                if let Some((hi, lo)) = rng.split_once(':') {
                    if let (Ok(hi), Ok(lo), Ok(v)) = (hi.parse::<u8>(),
                                                     lo.parse::<u8>(),
                                                     u64::from_str_radix(val.trim_start_matches("0x"), 16)) {
                        for b in lo..=hi {
                            out.push((b, ((v >> (b - lo)) & 1) as u8));
                        }
                    }
                }
            }
        } else if let Some((b, v)) = item.split_once(':') {
            if let (Ok(b), Ok(v)) = (b.parse::<u8>(), v.parse::<u8>()) {
                out.push((b, v & 1));
            }
        }
    }
    out
}

pub fn parse_sass(text: &str, addr: u32) -> Result<Instruction> {
    // Raw verbatim instruction: `__raw__0x<128-bit hex>` — emitted unchanged by the
    // encoder (no re-encode, no rescheduling). Used by `disassemble --frozen` for any
    // instruction whose decoded text would not re-encode byte-faithfully.
    let trimmed = text.trim().trim_end_matches(';').trim();
    if let Some(hex) = trimmed.strip_prefix("__raw__0x") {
        return Ok(Instruction {
            addr,
            opcode: "__raw__".to_string(),
            opcode_full: "__raw__".to_string(),
            key: String::new(),
            guard: None,
            operands: Vec::new(),
            modifiers: Vec::new(),
            ctrl: ControlCode::default(),
            hand_sched: true,
            rsd: None,
            raw_text: format!("__raw__0x{}", hex.trim()),
        });
    }

    // Clean annotations. Only WHITESPACE-SEPARATED `?tok`/`&tok` markers are
    // stripped; `?`-chains ATTACHED to the opcode (`UISETP.?GT.?S32.?OR`) are
    // part of the opcode surface and must survive into opcode_full so the
    // M4.3a renderer can reprint the line byte-exact (the encoder already
    // filters '?' parts from table keys in full_key and scrapes their values
    // from raw_text for opaque fields).
    let text_clean = text.trim().trim_end_matches(';').trim();
    let text_clean: std::borrow::Cow<'_, str> = if text_clean.contains('?') || text_clean.contains('&') {
        static ANNOTATION_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+[?&]\S+").unwrap());
        ANNOTATION_RE.replace_all(text_clean, "")
    } else {
        std::borrow::Cow::Borrowed(text_clean)
    };
    // Bit-residue annotations from `disassemble` (fidelity markers): !rsd[...]
    // carries bits the nvdisasm-compatible text cannot express. Extracted here,
    // applied verbatim by the encoder overlay at the very end of encoding.
    let mut rsd: Option<Vec<(u8, u8)>> = None;
    let text_clean: std::borrow::Cow<'_, str> = if let Some(pos) = text_clean.find("!rsd[") {
        if let Some(end) = text_clean[pos..].find(']') {
            let body = &text_clean[pos + 5..pos + end];
            let v = parse_rsd_annotations(body);
            if !v.is_empty() { rsd = Some(v); }
            let mut t2 = String::with_capacity(text_clean.len());
            t2.push_str(&text_clean[..pos]);
            t2.push_str(&text_clean[pos + end + 1..]);
            std::borrow::Cow::Owned(t2.trim().to_string())
        } else { text_clean }
    } else { text_clean };

    // BUG-042 (fail-closed): two guard predicates on one instruction
    // (`@P2 @P5 MOV ...`) have no encoding (SASS carries a single guard
    // field). RE_INS does not match such a line, and the lenient
    // multi-parser used to drop the whole instruction from the stream
    // under rc=0. Reject explicitly so every caller reports the real cause.
    if text_clean.starts_with('@') {
        static RE_DOUBLE_PRED: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^@!?U?P\w+\s+@!?U?P\w+").unwrap()
        });
        if RE_DOUBLE_PRED.is_match(&text_clean) {
            anyhow::bail!(
                "multiple guard predicates on one instruction are not encodable \
                 (SASS has a single guard field): {text:?}"
            );
        }
    }

    // Fast-path ASCII split for unguarded instructions (avoids RE_INS engine on the hot path);
    // falls back to RE_INS for guarded or non-ASCII lines.
    let (pred_str, op_slice, ops_raw): (&str, &str, &str) =
        if !text_clean.starts_with('@') && text_clean.is_ascii() {
            let bytes = text_clean.as_bytes();
            let mut op_end = 0usize;
            while op_end < bytes.len() {
                let b = bytes[op_end];
                if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'?' | b',') {
                    op_end += 1;
                } else {
                    break;
                }
            }
            if op_end > 0 {
                ("", &text_clean[..op_end], &text_clean[op_end..])
            } else {
                let caps = RE_INS
                    .captures(&text_clean)
                    .with_context(|| format!("unrecognized SASS: {text:?}"))?;
                (
                    caps.name("Pred").map_or("", |m| m.as_str()).trim(),
                    caps.name("Op").unwrap().as_str(),
                    caps.name("Operands").map_or("", |m| m.as_str()),
                )
            }
        } else {
            let caps = RE_INS
                .captures(&text_clean)
                .with_context(|| format!("unrecognized SASS: {text:?}"))?;
            (
                caps.name("Pred").map_or("", |m| m.as_str()).trim(),
                caps.name("Op").unwrap().as_str(),
                caps.name("Operands").map_or("", |m| m.as_str()),
            )
        };

    let mut op_full = op_slice.to_string();

    // Parse predicate guard
    let guard = if !pred_str.is_empty() {
        parse_guard(pred_str).0
    } else {
        None
    };

    // Split opcode into base + modifiers; BUG-383: comma-joined multi-mods
    // (`.F32,FMZ`) normalize to the same per-modifier list as dot-joined ones
    // (`.F32.FMZ`), so downstream modifier scans see a canonical shape.
    let (base_op, mut modifiers) = if let Some((head, tail)) = op_slice.split_once('.') {
        let mods: Vec<String> = tail
            .split('.')
            .flat_map(|s| s.split(','))
            .filter(|s| !s.is_empty())
            .map(|s| format!(".{s}"))
            .collect();
        (head.to_string(), mods)
    } else {
        (op_slice.to_string(), Vec::new())
    };

    // Determine if this is a float-context opcode
    let is_float = FLOAT_OPCODES.iter().any(|f| base_op == *f);

    // Branch opcodes: space-separated register+target → comma-separated
    const BRANCH_OPS: &[&str] = &[
        "BRA", "BRX", "BRXU", "CALL", "JMP", "JMX", "JMXU", "RET",
        "BSSY", "SSY", "CAL", "PRET", "PBK",
    ];
    let ops_trimmed = ops_raw.trim();
    let operands_cow: std::borrow::Cow<'_, str> =
        if !ops_trimmed.is_empty() && BRANCH_OPS.contains(&base_op.as_str()) {
            // "R20 0x60" → "R20, 0x60"  (space between reg and target)
            // Also handles: "UR8 -0x144b0" and negative offsets
            static RE_BRANCH_SPACE: LazyLock<Regex> = LazyLock::new(|| {
                // `RZ` / `URZ` too (`BRX RZ 0x100`, `RET.REL URZ 0x110` -- nvdisasm 13.1, 2026-11-06), and a label
                // in the target slot (the frozen path emits `RET.ABS.NODEC R20 L_0` once it resolves the target).
                Regex::new(r"(U?R(?:\d+|Z))\s+(-?0x[0-9a-fA-F]+|-?\d+|[A-Za-z_.$][\w.$]*)$").unwrap()
            });
            RE_BRANCH_SPACE.replace(ops_trimmed, "$1, $2")
        } else {
            std::borrow::Cow::Borrowed(ops_trimmed)
        };

    // Parse operands
    let operands_str = operands_cow.trim();
    let mut operands = Vec::new();
    // BUG-484: a legacy input spelling rewritten to the vendor text (see below).
    let mut raw_text_override: Option<String> = None;
    if !operands_str.is_empty() {
        let is_hadd2_h1h1a =
            base_op == "HADD2" && modifiers.iter().any(|m| m == ".H1H1A");
        if is_hadd2_h1h1a {
            // Split by comma, respecting brackets (needs mutable tokens for BUG-484 rewrite)
            let mut depth = 0i32;
            let mut start = 0usize;
            let mut tokens: Vec<String> = Vec::new();
            for (idx, ch) in operands_str.char_indices() {
                match ch {
                    '[' | '(' | '{' => depth += 1,
                    ']' | ')' | '}' => depth -= 1,
                    ',' if depth == 0 => {
                        tokens.push(operands_str[start..idx].trim().to_string());
                        start = idx + 1;
                    }
                    _ => {}
                }
            }
            let tail = operands_str[start..].trim();
            if !tail.is_empty() {
                tokens.push(tail.to_string());
            }

            // BUG-484: legacy input spelling `HADD2.H1H1A Rd, Ra, Rb` -> `HADD2 Rd, Ra.H1_H1, Rb`.
            static RE_PLAIN_REG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^R\d+$").unwrap());
            match tokens.get(1) {
                Some(ra) if RE_PLAIN_REG.is_match(ra) => {
                    tokens[1] = format!("{ra}.H1_H1");
                }
                other => anyhow::bail!(
                    "HADD2.H1H1A (legacy spelling of `HADD2 Rd, Ra.H1_H1, Rb`) needs a plain register as Ra, got {other:?}: {text:?}"
                ),
            }
            modifiers.retain(|m| m.as_str() != ".H1H1A");
            op_full = base_op.clone();
            for m in &modifiers { op_full.push_str(m); }
            static RE_H1H1A_RA: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r"^(\s*(?:@!?U?P\w+\s+)?HADD2\S*\s+[^,]+,\s*)(R\d+)(\s*,)").unwrap()
            });
            let t = text.replacen(".H1H1A", "", 1);
            raw_text_override = Some(RE_H1H1A_RA.replace(&t, "${1}${2}.H1_H1${3}").to_string());

            for tok in &tokens {
                let op = parse_single_operand(tok, is_float);
                if tok.starts_with('[') {
                    if let Operand::Label(_) = &op {
                        anyhow::bail!(
                            "unencodable memory address {tok:?}: every bracket component must classify once (base reg / UR / immediate); immediates fold, unknown or duplicate components are rejected"
                        );
                    }
                }
                operands.push(op);
            }
        } else {
            // Zero-allocation bracket-aware comma split directly over &str slices.
            let mut depth = 0i32;
            let mut start = 0usize;
            for (idx, ch) in operands_str.char_indices() {
                match ch {
                    '[' | '(' | '{' => depth += 1,
                    ']' | ')' | '}' => depth -= 1,
                    ',' if depth == 0 => {
                        let tok = operands_str[start..idx].trim();
                        let op = parse_single_operand(tok, is_float);
                        if tok.starts_with('[') {
                            if let Operand::Label(_) = &op {
                                anyhow::bail!(
                                    "unencodable memory address {tok:?}: every bracket component must classify once (base reg / UR / immediate); immediates fold, unknown or duplicate components are rejected"
                                );
                            }
                        }
                        operands.push(op);
                        start = idx + 1;
                    }
                    _ => {}
                }
            }
            let tail = operands_str[start..].trim();
            if !tail.is_empty() {
                let op = parse_single_operand(tail, is_float);
                if tail.starts_with('[') {
                    if let Operand::Label(_) = &op {
                        anyhow::bail!(
                            "unencodable memory address {tail:?}: every bracket component must classify once (base reg / UR / immediate); immediates fold, unknown or duplicate components are rejected"
                        );
                    }
                }
                operands.push(op);
            }
        }
    }

    // BRX / BRXU with a register and no offset: nvdisasm elides a zero offset (`BRX R8`,
    // `BRXU.U UR4`; measured 2026-11-06, tools/probes/re_sm120_brx_ret.py). The operand is the
    // register-relative byte offset 0 -- make it explicit so the text resolves to the `_R_II` /
    // `_UR_II` keys like every other spelling of the family.
    if (base_op == "BRX" || base_op == "BRXU")
        && matches!(operands.last(), Some(Operand::Reg { .. }) | Some(Operand::UReg { .. }))
    {
        operands.push(Operand::Imm32(0));
    }

    // Build InsKey
    let mut key = base_op.clone();
    for op in &operands {
        key.push('_');
        key.push_str(operand_type_label(op));
    }

    Ok(Instruction {
        addr,
        opcode: base_op,
        opcode_full: op_full,
        key,
        guard,
        operands,
        modifiers,
        ctrl: ControlCode::default(),
        hand_sched: false,
        rsd,
        raw_text: raw_text_override.unwrap_or_else(|| text.to_string()),
    })
}

// ── Multi-instruction assembly with label resolution ──────────────────────────

/// A statement in a multi-instruction assembly block.
#[derive(Debug, Clone)]
pub enum Statement {
    Instruction(Instruction),
    Label(String),
    Comment,
}

/// Parse a multi-instruction SASS string into a list of statements.
/// Handles labels (`name:`), comments (`//`, `#`), and instruction lines.
/// Instructions can be separated by `;` or newlines.
pub fn parse_multi_sass(text: &str, base_addr: u32) -> Vec<Statement> {
    parse_multi_sass_impl(text, base_addr, false).unwrap_or_else(|e| {
        // Infallible in non-strict mode by construction; keep the legacy
        // signature for existing callers.
        panic!("parse_multi_sass infallible path errored: {e}")
    })
}

/// Strict sibling: any non-empty, non-directive, non-label segment that
/// fails to parse as an instruction is a hard error (fail-closed; used by
/// the M2 pred-liveness pass so index spaces provably match the source).
pub fn parse_multi_sass_strict(
    text: &str,
    base_addr: u32,
) -> anyhow::Result<Vec<Statement>> {
    parse_multi_sass_impl(text, base_addr, true)
}

fn parse_multi_sass_impl(
    text: &str,
    base_addr: u32,
    strict: bool,
) -> anyhow::Result<Vec<Statement>> {
    let mut stmts: Vec<Statement> = Vec::new();
    let mut addr = base_addr;

    // Iterate line-by-line and strip `//` / `#` comments BEFORE splitting on ';'.
    // A ';' inside a comment (e.g. "// rows 2t,2t+1 ; col d") must NOT split off a
    // bogus statement. Instructions are separated by either ';' or newlines, and a
    // line may hold several `INSTR ;` statements.
    for raw_line in text.lines() {
        let nocomment = if let Some(pos) = raw_line.find("//") { &raw_line[..pos] }
                        else if let Some(pos) = raw_line.find('#') { &raw_line[..pos] }
                        else { raw_line };
        for seg in nocomment.split(';') {
            // Strip /*addr*/ prefix (sasskit disassemble format)
            let seg_trim = seg.trim();
            if seg_trim.is_empty() { continue; }
            let line: std::borrow::Cow<'_, str> = if seg_trim.starts_with("/*") {
                static RE_ADDR: std::sync::LazyLock<regex::Regex> =
                    std::sync::LazyLock::new(|| regex::Regex::new(r"^\s*/\*[0-9a-f]+\*/\s*").unwrap());
                RE_ADDR.replace(seg_trim, "")
            } else {
                std::borrow::Cow::Borrowed(seg_trim)
            };
            let line = line.trim();
            if line.is_empty() { continue; }

            // Check for label definition: "name:" or "name: INSTR"
            // A label is an identifier ending with ':' at the start of the line
            let (label_part, rest_part) = if let Some(pos) = line.find(':') {
                let potential_label = &line[..pos];
                // Valid label: identifier chars only, no spaces.
                // BUG-091: '.' is legal too -- nvdisasm synthesizes `.L_x_N`
                // labels; a dotted label definition used to fall through to an
                // instruction-parse attempt and vanish (non-strict), leaving
                // the referencing branch unresolvable.
                let is_label = !potential_label.is_empty()
                    && potential_label.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '.')
                    && potential_label.chars().any(|c| c.is_alphanumeric());
                if is_label {
                    (Some(potential_label.to_string()), line[pos+1..].trim().to_string())
                } else {
                    (None, line.to_string())
                }
            } else {
                (None, line.to_string())
            };

            if let Some(label) = label_part {
                stmts.push(Statement::Label(label));
                if rest_part.is_empty() { continue; }
                // Fall through to parse the instruction part after the label
                let line = &rest_part;
                if !line.is_empty() {
                    match parse_cuasm_line(line, addr) {
                        Ok(mut insn) => {
                            insn.addr = addr;
                            addr = addr.wrapping_add(16);
                            stmts.push(Statement::Instruction(insn));
                        }
                        Err(e) => {
                            if strict {
                                return Err(e.context(format!(
                                    "strict parse: unparseable label+instr segment at addr 0x{addr:x}: {line:?}"
                                )));
                            }
                        }
                    }
                }
                continue;
            }
            let line = &rest_part;

            // Parse as instruction
            match parse_cuasm_line(line, addr) {
                Ok(mut insn) => {
                    insn.addr = addr;
                    addr = addr.wrapping_add(16);
                    stmts.push(Statement::Instruction(insn));
                }
                Err(e) => {
                    // Skip lines that can't be parsed (directives, etc.)
                    if strict {
                        return Err(e.context(format!(
                            "strict parse: unparseable instruction segment at addr 0x{addr:x}: {line:?}"
                        )));
                    }
                }
            }
        }
    }
    Ok(stmts)
}

/// Resolve labels in a list of statements: replace Operand::Label(name) with
/// Operand::BranchTarget(addr) in branch instructions.
/// Returns only the instruction statements (labels filtered out).
pub fn resolve_labels(stmts: Vec<Statement>, base_addr: u32) -> Vec<Instruction> {
    use std::collections::HashMap;

    // First pass: build label → addr mapping
    let mut label_map: HashMap<String, u32> = HashMap::new();
    let mut addr = base_addr;
    for stmt in &stmts {
        match stmt {
            Statement::Instruction(_) => { addr = addr.wrapping_add(16); }
            Statement::Label(name) => { label_map.insert(name.clone(), addr); }
            Statement::Comment => {}
        }
    }

    // Second pass: resolve and collect instructions.
    // Unresolved labels SURVIVE as Operand::Label here on purpose: text-level
    // consumers (the M4.3a renderer, gate slices) operate on fragments whose
    // branch targets are out of window and must round-trip verbatim. The
    // fail-closed refusal lives at byte production instead (encoder's
    // BUG-091 check rejects a Label operand on any branch op).
    // b9 phase-3 #7: WARPSYNC.COLLECTIVE's `(label)` target is a true
    // pc-relative code address (sm_103a REL16 layout, vendor anchors cl1);
    // resolve it like any branch op so apply_branch_encoding can fit it.
    // BUG-184: LEPC carries a label-shaped code address too (resolved to
    // BranchTarget like any branch; the encoder maps it through the
    // arbitrated PC-relative split-window law).
    let branch_ops = ["BRA", "BSSY", "CALL", "JMP", "RET", "BRX", "BRXU", "WARPSYNC", "LEPC"];
    let mut result = Vec::new();
    for stmt in stmts {
        if let Statement::Instruction(mut insn) = stmt {
            if branch_ops.contains(&insn.opcode.as_str()) {
                for op in &mut insn.operands {
                    if let Operand::Label(name) = op {
                        if let Some(&target) = label_map.get(name.as_str()) {
                            *op = Operand::BranchTarget(target);
                        }
                    }
                }
            }
            result.push(insn);
        }
    }
    result
}

/// Parse a cuasm line: `[B------:R-:W-:-:S01] SASS ;`
pub fn parse_cuasm_line(line: &str, addr: u32) -> Result<Instruction> {
    let line = line.trim();
    if line.starts_with('[') {
        if let Some(caps) = RE_TEXT_LINE.captures(line) {
            let cc_str = caps.name("CC").unwrap().as_str();
            let asm_str = caps.name("Asm").unwrap().as_str();
            let ctrl = parse_control_code(cc_str)?;
            let mut insn = parse_sass(asm_str, addr)?;
            insn.ctrl = ctrl;
            insn.hand_sched = true; // freeze: scheduler + drain pass must not touch this
            return Ok(insn);
        }
    }
    parse_sass(line, addr)
}
