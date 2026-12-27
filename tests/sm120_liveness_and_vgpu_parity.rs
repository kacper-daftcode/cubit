//! Wave 3 WS-B parity & coverage tests for `reg_liveness`, `pred_liveness`, and `vgpu_pipeline`
//! across `sm_120`, `sm_103a`, and `sm_121a`.

use cubit::ir::{ControlCode, Guard, Instruction, Operand};
use cubit::parser::parse_sass;
use cubit::pred_liveness::{pred_xfer, XferMode};
use cubit::reg_liveness::reg_xfer;
use cubit::sass_file::parse_sass_file_str_strict;
use cubit::table::{Extraction, InsKeyEntry, IsaTable};
use cubit::vgpu_pipeline::{assemble_and_legalize, liveness_sm103a, PipelineConfig, SfiError};
use std::collections::BTreeSet;
use std::path::Path;

fn set(xs: &[u8]) -> BTreeSet<u8> {
    xs.iter().copied().collect()
}

fn load_table(rel: &str) -> IsaTable {
    IsaTable::load(Path::new(rel)).unwrap_or_else(|e| panic!("failed to load {rel}: {e}"))
}

fn parse_one(sass: &str) -> Instruction {
    parse_sass(sass, 0).unwrap_or_else(|e| panic!("parse_sass({sass:?}) failed: {e}"))
}

fn parse_kernel(body: &str) -> Vec<Instruction> {
    let src = format!(".entry k\n{body}\n.endentry\n");
    parse_sass_file_str_strict(&src)
        .unwrap_or_else(|e| panic!("parse_kernel failed: {e}\n{src}"))
        .kernels
        .remove(0)
        .instructions
}

/// Construct a synthetic `Instruction` matching a real ISA table `(key, InsKeyEntry)` row,
/// populating its modifiers from the entry's first mod_group and routing guard-baked `_P`
/// legacy alias prefixes into `insn.guard` when token 1 carries no predicate operand field.
fn synth_insn_from_entry(key: &str, entry: &InsKeyEntry) -> Instruction {
    // Handle opcode prefixes that contain underscores (`UCGABAR_ARV`, `UCGABAR_WAIT`,
    // `BAR.*.DEFER_BLOCKING_*`, `F2FP.*.PACK_AB_*`, `F2FP.*.UNPACK_B_*`, `HFMA2.BF16_V2*`).
    let mut parts = key.split('_');
    let head = parts.next().unwrap_or(key);
    let mut opcode_full = head.to_string();
    let mut sig_tokens: Vec<&str> = Vec::new();
    let is_sig_tok = |t: &str| {
        matches!(
            t,
            "R" | "UR"
                | "P"
                | "P0"
                | "P1"
                | "UP"
                | "UP0"
                | "UP1"
                | "B"
                | "II"
                | "FI"
                | "L"
                | "AR"
                | "ARI"
                | "AUR"
                | "AURI"
                | "ARUR"
                | "ARURI"
                | "ARURI64"
                | "dARI"
                | "cAI"
                | "cARI"
                | "cAURI"
                | "?"
        )
    };
    for tok in parts {
        if sig_tokens.is_empty() && !is_sig_tok(tok) {
            opcode_full.push('_');
            opcode_full.push_str(tok);
        } else {
            sig_tokens.push(tok);
        }
    }

    let base_op = opcode_full
        .split('.')
        .next()
        .unwrap_or(&opcode_full)
        .to_string();
    let mut modifiers: Vec<String> = opcode_full
        .split('.')
        .skip(1)
        .map(|m| format!(".{m}"))
        .collect();

    // Attach modifiers from a representative mod_group in O(1) (for IMAD/UIMAD, pick a
    // WIDE/HI/X mod_group when present so predicate-carrying rows carry their real modifiers).
    let rep_mg = if matches!(base_op.as_str(), "IMAD" | "UIMAD") {
        entry
            .mod_groups
            .keys()
            .find(|k| k.split(',').any(|s| matches!(s, "WIDE" | "HI" | "X")))
            .or_else(|| entry.mod_groups.keys().next())
    } else {
        entry.mod_groups.keys().next()
    };
    if let Some(first_mg) = rep_mg {
        if !first_mg.is_empty() {
            for seg in first_mg.split(',') {
                if seg.is_empty() {
                    continue;
                }
                let dm = format!(".{seg}");
                if !modifiers.contains(&dm) {
                    modifiers.push(dm.clone());
                    opcode_full.push_str(&dm);
                }
            }
        }
    }

    // Detect legacy guard-baked alias keys (e.g. `FADD.FTZ_P_R_R_R`, `F2IP.U8.F32_P0_R_R_R_R`)
    // where sig_tokens[0] is `P`/`P0`/`UP0` representing `@guard` (token_idx 0) rather than
    // operand 0 (`token_idx 1`).
    let mut guard = None;
    let mut sig_start = 0usize;
    if let Some(&first_tok) = sig_tokens.first() {
        let is_leading_p = matches!(first_tok, "P" | "P0" | "P1" | "UP" | "UP0" | "UP1");
        if is_leading_p {
            let has_tok1_pred_field = entry.mod_groups.values().take(4).any(|mg| {
                mg.fields.iter().any(|f| {
                    f.token_idx == 1
                        && matches!(
                            f.extraction,
                            Extraction::Pred | Extraction::UPred | Extraction::PredInv4
                        )
                })
            });
            if !has_tok1_pred_field {
                guard = Some(Guard {
                    pred: 0,
                    negated: false,
                    uniform: first_tok.starts_with("UP"),
                });
                sig_start = 1;
            }
        }
    }

    let mut r_cur = 4u8;
    let mut ur_cur = 4u8;
    let mut p_cur = 0u8;
    let mut up_cur = 0u8;

    let mut operands = Vec::new();
    for (idx, tok) in sig_tokens[sig_start..].iter().enumerate() {
        let op = match *tok {
            "R" => {
                let n = r_cur;
                r_cur = r_cur.saturating_add(4).min(240);
                Operand::Reg {
                    num: n,
                    neg: false,
                    abs: false,
                    inv: false,
                    reuse: false,
                }
            }
            "UR" => {
                let n = ur_cur;
                ur_cur = ur_cur.saturating_add(2).min(56);
                Operand::UReg {
                    num: n,
                    neg: false,
                    abs: false,
                    inv: false,
                    reuse: false,
                    is_zero: false,
                }
            }
            "P" | "P0" | "P1" => {
                let n = p_cur % 6;
                p_cur += 1;
                Operand::Pred { num: n, neg: false }
            }
            "UP" | "UP0" | "UP1" => {
                let n = up_cur % 6;
                up_cur += 1;
                Operand::UPred { num: n, neg: false }
            }
            "B" => Operand::Barrier(0),
            "II" => {
                if matches!(
                    base_op.as_str(),
                    "LDTM" | "STTM" | "UTCSHIFT" | "UTCHMMA" | "UTCQMMA" | "UTCIMMA" | "UTCOMMA" | "UTCCP"
                ) {
                    let u = ur_cur;
                    ur_cur = ur_cur.saturating_add(2).min(56);
                    Operand::Label(format!("tmem[UR{u}]"))
                } else if base_op == "BMOV" && idx == 0 {
                    Operand::Label("ATEXIT_PC".into())
                } else if base_op == "RPCMOV" {
                    Operand::Label("Rpc.LO".into())
                } else if matches!(base_op.as_str(), "R2P" | "P2R") && idx <= 1 {
                    Operand::Label("PR".into())
                } else if matches!(base_op.as_str(), "UR2UP" | "UP2UR") && idx <= 1 {
                    Operand::Label("UPR".into())
                } else {
                    Operand::Imm32(0)
                }
            }
            "FI" => Operand::FloatImm(0),
            "L" => Operand::Label("L_0".into()),
            "AR" | "ARI" => {
                let b = r_cur;
                r_cur = r_cur.saturating_add(2).min(240);
                Operand::Addr {
                    base_reg: Some(b),
                    base_reg_suffix: None,
                    ur_reg: None,
                    offset: 0,
                }
            }
            "AUR" | "AURI" => {
                let u = ur_cur;
                ur_cur = ur_cur.saturating_add(2).min(56);
                Operand::Addr {
                    base_reg: None,
                    base_reg_suffix: None,
                    ur_reg: Some(u),
                    offset: 0,
                }
            }
            "ARUR" | "ARURI" | "ARURI64" => {
                let b = r_cur;
                r_cur = r_cur.saturating_add(2).min(240);
                let u = ur_cur;
                ur_cur = ur_cur.saturating_add(2).min(56);
                Operand::Addr {
                    base_reg: Some(b),
                    base_reg_suffix: (*tok == "ARURI64").then(|| ".64".into()),
                    ur_reg: Some(u),
                    offset: 0,
                }
            }
            "dARI" => {
                let b = r_cur;
                r_cur = r_cur.saturating_add(2).min(240);
                let u = ur_cur;
                ur_cur = ur_cur.saturating_add(2).min(56);
                Operand::Desc {
                    ur_idx: u,
                    base_reg: Some(b),
                    base_reg_suffix: Some("64".into()),
                    offset: 0,
                }
            }
            "cAI" => Operand::ConstMem {
                bank: 0,
                base_reg: None,
                ur_reg: None,
                offset: 0x380,
            },
            "cARI" => {
                let b = r_cur;
                r_cur = r_cur.saturating_add(2).min(240);
                Operand::ConstMem {
                    bank: 0,
                    base_reg: Some(b),
                    ur_reg: None,
                    offset: 0x380,
                }
            }
            "cAURI" => {
                let u = ur_cur;
                ur_cur = ur_cur.saturating_add(2).min(56);
                Operand::ConstMem {
                    bank: 0,
                    base_reg: None,
                    ur_reg: Some(u),
                    offset: 0x380,
                }
            }
            _ => Operand::Imm32(0),
        };
        operands.push(op);
    }

    Instruction {
        addr: 0,
        opcode: base_op,
        opcode_full: opcode_full.clone(),
        key: key.to_string(),
        guard,
        operands,
        modifiers,
        ctrl: ControlCode::default(),
        hand_sched: false,
        rsd: None,
        raw_text: opcode_full,
    }
}

/// Keys that are INTENTIONALLY fail-closed in `pred_liveness(Strict)`:
/// - Multi-pred `VIMNMX` (`store_paths.rs:2715`, `ra_sm120_attention.rs:69`: >1 pred operands)
/// - Multi-pred / trailing-junk `FMNMX` (`FMNMX_R_P_*`, `*_?`)
fn is_intentionally_fail_closed_pred_key(key: &str) -> bool {
    key.starts_with("VIMNMX_R_P_P_")
        || (key.starts_with("VIMNMX") && key.ends_with("_P_P"))
        || key.starts_with("FMNMX_R_P_")
        || key.contains("_?")
}

// ---------------------------------------------------------------------------
// 1. Exhaustive Table-Driven Coverage Across SM120, SM103a, and SM121a
// ---------------------------------------------------------------------------

#[test]
fn exhaustive_table_key_coverage_sm120_sm103a_and_sm121a() {
    let exit_insn = parse_one("EXIT ;");

    for rel in [
        "tables/sm120.json.gz",
        "tables/sm103a.json.gz",
        "tables/sm121a.json.gz",
    ] {
        let table = load_table(rel);
        let mut keys: Vec<&String> = table
            .entries
            .keys()
            .filter(|k| !k.starts_with('_'))
            .collect();
        keys.sort();
        assert!(!keys.is_empty(), "{rel} must have instruction keys");

        let mut reg_unknown = Vec::new();
        let mut pred_unknown = Vec::new();
        let mut vgpu_unknown = Vec::new();

        for chunk in keys.chunks(128) {
            let mut insns = Vec::with_capacity(chunk.len() + 1);
            for (j, key) in chunk.iter().enumerate() {
                let entry = &table.entries[*key];
                let mut insn = synth_insn_from_entry(key, entry);
                insn.addr = (j * 16) as u32;

                let r = reg_xfer(&insn);
                if !r.known {
                    reg_unknown.push((*key).clone());
                }

                let p = pred_xfer(&insn, XferMode::Strict);
                if !p.known && !is_intentionally_fail_closed_pred_key(key) {
                    pred_unknown.push((*key).clone());
                }
                insns.push(insn);
            }
            let mut tail_exit = exit_insn.clone();
            tail_exit.addr = (chunk.len() * 16) as u32;
            insns.push(tail_exit);

            let live = liveness_sm103a(&insns, &table);
            for (j, key) in chunk.iter().enumerate() {
                if !live.known[j] && !is_intentionally_fail_closed_pred_key(key) {
                    vgpu_unknown.push((*key).clone());
                }
            }
        }

        assert!(
            reg_unknown.is_empty(),
            "{rel}: reg_liveness::reg_xfer has {} unknown keys: {:?}",
            reg_unknown.len(),
            &reg_unknown[..reg_unknown.len().min(20)]
        );
        assert!(
            pred_unknown.is_empty(),
            "{rel}: pred_liveness(Strict) has {} unexpected unknown keys: {:?}",
            pred_unknown.len(),
            &pred_unknown[..pred_unknown.len().min(20)]
        );
        assert!(
            vgpu_unknown.is_empty(),
            "{rel}: vgpu_pipeline::liveness_sm103a has {} unexpected unknown keys: {:?}",
            vgpu_unknown.len(),
            &vgpu_unknown[..vgpu_unknown.len().min(20)]
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Unit Tests for Every Fixed Silent Bug (reg_liveness, pred_liveness, vgpu_pipeline)
// ---------------------------------------------------------------------------

#[test]
fn fixed_silent_bugs_reg_liveness_and_vgpu_parity() {
    let sm120 = load_table("tables/sm120.json.gz");
    let sm103a = load_table("tables/sm103a.json.gz");
    let exit_insn = parse_one("EXIT ;");

    // Helper running both reg_liveness::reg_xfer and vgpu_pipeline::liveness_sm103a on SM120 + SM103a.
    let check_both = |sass: &str,
                      want_rd: &[u8],
                      want_ru: &[u8],
                      want_ud: &[u8],
                      want_uu: &[u8]| {
        let ins = parse_one(sass);
        let r = reg_xfer(&ins);
        assert!(r.known, "reg_xfer unknown on `{sass}`");
        assert_eq!(r.rdefs, set(want_rd), "reg_xfer rdefs on `{sass}`");
        assert_eq!(r.ruses, set(want_ru), "reg_xfer ruses on `{sass}`");
        assert_eq!(r.udefs, set(want_ud), "reg_xfer udefs on `{sass}`");
        assert_eq!(r.uuses, set(want_uu), "reg_xfer uuses on `{sass}`");

        for (tag, tbl) in [("sm120", &sm120), ("sm103a", &sm103a)] {
            let live = liveness_sm103a(&[ins.clone(), exit_insn.clone()], tbl);
            assert!(live.known[0], "liveness_sm103a({tag}) unknown on `{sass}`");
            assert_eq!(live.rdefs[0], set(want_rd), "vgpu({tag}) rdefs on `{sass}`");
            assert_eq!(live.ruses[0], set(want_ru), "vgpu({tag}) ruses on `{sass}`");
            assert_eq!(live.udefs[0], set(want_ud), "vgpu({tag}) udefs on `{sass}`");
            assert_eq!(live.uuses[0], set(want_uu), "vgpu({tag}) uuses on `{sass}`");
        }
    };

    // 1. R2UR 2-op & 3-op
    check_both("R2UR UR4, R6 ;", &[], &[6], &[4], &[]);
    check_both("R2UR.BROADCAST P1, UR4, R6 ;", &[], &[6], &[4], &[]);
    check_both("R2UR.OR P1, URZ, R6 ;", &[], &[6], &[], &[]);

    // 2. LOP3 & ULOP3 pred-dest forms
    check_both("LOP3.LUT P1, R10, R2, R3, RZ, 0xc0, !PT ;", &[10], &[2, 3], &[], &[]);
    check_both("LOP3.LUT P1, RZ, R2, R3, RZ, 0xc0, !PT ;", &[], &[2, 3], &[], &[]);
    check_both("ULOP3.LUT UP1, UR10, UR2, UR4, URZ, 0xc0, !UPT ;", &[], &[], &[10], &[2, 4]);
    check_both("MATCH.ALL P2, R10, R6 ;", &[10], &[6], &[], &[]);

    // 3. LDG_P_R_dARI & LDG_P_R_dARI_P (note desc[UR4][R6.64] differs on desc_base 1 vs 2; check reg_xfer & vgpu separately)
    {
        let i1 = parse_one("LDG.E.LTC64B P0, R10, desc[UR4][R6.64] ;");
        let r1 = reg_xfer(&i1);
        assert!(r1.known);
        assert_eq!(r1.rdefs, set(&[10]));
        assert_eq!(r1.ruses, set(&[6]));
        assert_eq!(r1.uuses, set(&[4]));
        let l1 = liveness_sm103a(&[i1.clone(), exit_insn.clone()], &sm120);
        assert!(l1.known[0]);
        assert_eq!(l1.rdefs[0], set(&[10]));
        assert_eq!(l1.ruses[0], set(&[6, 7]));
        assert_eq!(l1.uuses[0], set(&[4, 5]));

        let i2 = parse_one("LDG.E.128.LTC64B P0, R12, desc[UR4][R6.64], P2 ;");
        let r2 = reg_xfer(&i2);
        assert!(r2.known);
        assert_eq!(r2.rdefs, set(&[12, 13, 14, 15]));
        assert_eq!(r2.ruses, set(&[6]));
        let l2 = liveness_sm103a(&[i2.clone(), exit_insn.clone()], &sm120);
        assert!(l2.known[0]);
        assert_eq!(l2.rdefs[0], set(&[12, 13, 14, 15]));
    }

    // 4. DADD / DMUL / DFMA with UR pair sources
    check_both("DADD R4, R6, UR8 ;", &[4, 5], &[6, 7], &[], &[8, 9]);
    check_both("DMUL R4, R6, UR8 ;", &[4, 5], &[6, 7], &[], &[8, 9]);
    check_both("DFMA R4, R6, UR8, R10 ;", &[4, 5], &[6, 7, 10, 11], &[], &[8, 9]);

    // 5. MOV.64 / UMOV.64 / SEL.64 / USEL.64 / UIADD3.64
    check_both("MOV.64 R4, R6 ;", &[4, 5], &[6, 7], &[], &[]);
    check_both("MOV.64 R4, UR8 ;", &[4, 5], &[], &[], &[8, 9]);
    check_both("UMOV.64 UR4, UR8 ;", &[], &[], &[4, 5], &[8, 9]);
    check_both("SEL.64 R4, R6, R8, P0 ;", &[4, 5], &[6, 7, 8, 9], &[], &[]);
    check_both("USEL.64 UR4, UR6, UR8, UP0 ;", &[], &[], &[4, 5], &[6, 7, 8, 9]);
    check_both("UIADD3.64 UR4, UPT, UPT, UR6, UR8, URZ ;", &[], &[], &[4, 5], &[6, 7, 8, 9]);

    // 6. ISETP.{S64,U64} / UISETP.{S64,U64}
    check_both("ISETP.LT.S64.AND P0, PT, R6, R8, PT ;", &[], &[6, 7, 8, 9], &[], &[]);
    check_both("ISETP.GT.U64.AND P0, PT, R6, UR8, PT ;", &[], &[6, 7], &[], &[8, 9]);
    check_both("UISETP.LT.S64.AND UP0, UPT, UR6, UR8, UPT ;", &[], &[], &[], &[6, 7, 8, 9]);
    check_both("UISETP.EQ.U64.AND UP0, UPT, UR6, UR8, UPT ;", &[], &[], &[], &[6, 7, 8, 9]);

    // 7. ATOMG / ATOM / ATOMS / REDG typed widths (.F64, .F32x4, .BF16x8, 32b)
    {
        let af64 = parse_one("ATOMG.E.ADD.F64.RN.STRONG.GPU PT, R10, desc[UR4][R2.64], R20 ;");
        let rf64 = reg_xfer(&af64);
        assert_eq!(rf64.rdefs, set(&[10, 11]));
        assert_eq!(rf64.ruses, set(&[2, 20, 21]));
        let lf64 = liveness_sm103a(&[af64, exit_insn.clone()], &sm120);
        assert_eq!(lf64.rdefs[0], set(&[10, 11]));
        assert_eq!(lf64.ruses[0], set(&[2, 3, 20, 21]));

        let af32x4 = parse_one("ATOMG.E.ADD.F32x4.RN.STRONG.GPU PT, R12, desc[UR4][R2.64], R20 ;");
        let rf32x4 = reg_xfer(&af32x4);
        assert_eq!(rf32x4.rdefs, set(&[12, 13, 14, 15]));
        assert_eq!(rf32x4.ruses, set(&[2, 20, 21, 22, 23]));
        let lf32x4 = liveness_sm103a(&[af32x4, exit_insn.clone()], &sm120);
        assert_eq!(lf32x4.rdefs[0], set(&[12, 13, 14, 15]));
        assert_eq!(lf32x4.ruses[0], set(&[2, 3, 20, 21, 22, 23]));

        // 32b ATOMG: data is width 1 everywhere; vgpu_pipeline dest is width 1;
        // reg_liveness preserves the pinned R0b return-pair convention (width 2, shrunk by ra_target).
        let a32 = parse_one("ATOMG.E.ADD.S32.STRONG.GPU PT, R10, desc[UR4][R2.64], R20 ;");
        let r32 = reg_xfer(&a32);
        assert_eq!(r32.rdefs, set(&[10, 11]));
        assert_eq!(r32.ruses, set(&[2, 20]));
        let l32 = liveness_sm103a(&[a32, exit_insn.clone()], &sm120);
        assert_eq!(l32.rdefs[0], set(&[10]));
        assert_eq!(l32.ruses[0], set(&[2, 3, 20]));

        // REDG .F64 and .F32x4
        let red64 = parse_one("REDG.E.ADD.F64.RN.STRONG.GPU PT, desc[UR4][R2.64], R20 ;");
        assert!(reg_xfer(&red64).rdefs.is_empty());
        assert_eq!(reg_xfer(&red64).ruses, set(&[2, 20, 21]));
        let lred64 = liveness_sm103a(&[red64, exit_insn.clone()], &sm120);
        assert!(lred64.rdefs[0].is_empty());
        assert_eq!(lred64.ruses[0], set(&[2, 3, 20, 21]));

        let red128 = parse_one("REDG.E.ADD.F32x4.RN.STRONG.GPU PT, desc[UR4][R2.64], R20 ;");
        assert_eq!(reg_xfer(&red128).ruses, set(&[2, 20, 21, 22, 23]));
        let lred128 = liveness_sm103a(&[red128, exit_insn.clone()], &sm120);
        assert_eq!(lred128.ruses[0], set(&[2, 3, 20, 21, 22, 23]));

        // ATOMS typed widths
        check_both("ATOMS.ADD.F64 R10, [R2], R20 ;", &[10, 11], &[2, 20, 21], &[], &[]);
        check_both("ATOMS.ADD.F32x4 R12, [R2], R20 ;", &[12, 13, 14, 15], &[2, 20, 21, 22, 23], &[], &[]);
    }

    // 8. F2F / I2F / F2I with leading FTZ / rounding modifiers + 1-type forms
    check_both("F2F.FTZ.F32.F64 R4, R6 ;", &[4], &[6, 7], &[], &[]);
    check_both("F2F.FTZ.F32.F64 R4, UR6 ;", &[4], &[], &[], &[6, 7]);
    check_both("F2F.FTZ.F64.F32.RM R4, R6 ;", &[4, 5], &[6], &[], &[]);
    check_both("I2F.RM.F64.S32 R4, R6 ;", &[4, 5], &[6], &[], &[]);
    check_both("I2F.F64 R4, R6 ;", &[4, 5], &[6], &[], &[]);
    check_both("I2F.S64 R4, R6 ;", &[4], &[6, 7], &[], &[]);
    check_both("F2I.TRUNC.S64.F32 R4, R6 ;", &[4, 5], &[6], &[], &[]);
    check_both("F2I.F64 R4, R6 ;", &[4], &[6, 7], &[], &[]);
    check_both("F2I.S64 R4, R6 ;", &[4, 5], &[6], &[], &[]);
    check_both("F2I.S64.F64.TRUNC R4, UR6 ;", &[4, 5], &[], &[], &[6, 7]);

    // 9. SYNCS.EXCH.64: width 2 on URd and URs, width 1 on [URa]
    check_both("SYNCS.EXCH.64 UR8, [UR6+0x100], UR4 ;", &[], &[], &[8, 9], &[6, 4, 5]);
    check_both("SYNCS.EXCH.64 URZ, [UR6+0x100], UR4 ;", &[], &[], &[], &[6, 4, 5]);

    // 10. MUFU.RCP64H / MUFU.RSQ64H: single 32-bit high-half registers (width 1)
    check_both("MUFU.RCP64H R5, R7 ;", &[5], &[7], &[], &[]);
    check_both("MUFU.RSQ64H R5, UR7 ;", &[5], &[], &[], &[7]);

    // 11. CS2UR bare (width 2) vs .32 (width 1)
    check_both("CS2UR UR4, SR_GLOBALTIMERLO ;", &[], &[], &[4, 5], &[]);
    check_both("CS2UR.32 UR4, SR_CLOCKLO ;", &[], &[], &[4], &[]);

    // 12. MOV64IUR, UCLEA, FHFMA, FRND.F64, LEPC
    check_both("MOV64IUR R4, 0x1234 ;", &[4, 5], &[], &[], &[]);
    check_both("UCLEA UR4, UP1, UR6, UR8, 0x2 ;", &[], &[], &[4], &[6, 8]);
    check_both("FHFMA R4, R6, R8, R10 ;", &[4], &[6, 8, 10], &[], &[]);
    check_both("FRND.F64 R4, R6 ;", &[4, 5], &[6, 7], &[], &[]);
    check_both("LEPC R4, 0x10 ;", &[4, 5], &[], &[], &[]);

    // 13. IMNMX / UIMNMX (.S64 / .U64 / 32b)
    check_both("IMNMX.S64 P0, P1, R10, R12, R14, PT, PT ;", &[10, 11], &[12, 13, 14, 15], &[], &[]);
    check_both("UIMNMX.U64 UP0, UP1, UR10, UR12, UR14, UPT, UPT ;", &[], &[], &[10, 11], &[12, 13, 14, 15]);
    check_both("UIMNMX UP0, UP1, UR10, UR12, UR14, UPT, UPT ;", &[], &[], &[10], &[12, 14]);

    // 14. VOTEU 3-op vs 2-op
    check_both("VOTEU.ANY UR8, UP1, P2 ;", &[], &[], &[8], &[]);
    check_both("VOTEU.ALL UP1, P2 ;", &[], &[], &[], &[]);

    // 15. 2-dest LDTM.STAT & LDSM / STSM exact widths
    check_both(
        "LDTM.F32.MAX.STAT.x8 R2, R8, tmem[UR6] ;",
        &[2, 8, 9, 10, 11, 12, 13, 14, 15],
        &[],
        &[],
        &[6],
    );
    check_both("LDSM.16.M88.2 R16, [R24] ;", &[16, 17], &[24], &[], &[]);
    check_both("LDSM.8.MT1616.2 R64, [R24] ;", &[64, 65, 66, 67], &[24], &[], &[]);
    check_both("STSM.16.MT168 [R24], R16 ;", &[], &[24, 16, 17], &[], &[]);

    // 16. BMOV & RPCMOV
    check_both("BMOV.64 ATEXIT_PC, UR4 ;", &[], &[], &[], &[4, 5]);
    check_both("BMOV.32 B0, R6 ;", &[], &[6], &[], &[]);
    check_both("BMOV.32 R6, B0 ;", &[6], &[], &[], &[]);
    check_both("RPCMOV.32 R6, Rpc.LO ;", &[6], &[], &[], &[]);
    check_both("RPCMOV.32 Rpc.LO, R6 ;", &[], &[6], &[], &[]);

    // 17. DSETP with Reg & UReg pairs
    check_both("DSETP.LT.AND P0, PT, R6, UR8, PT ;", &[], &[6, 7], &[], &[8, 9]);

    // 18. FADD2 / FMUL2 / FFMA2 paired vs scalar `.F32` broadcast
    check_both("FFMA2 R10, R12, R14, R10 ;", &[10, 11], &[10, 11, 12, 13, 14, 15], &[], &[]);
    check_both("FMUL2 R10, R12, R3.F32 ;", &[10, 11], &[12, 13, 3], &[], &[]);
    check_both("FADD2 R10, R12, UR6.F32 ;", &[10, 11], &[12, 13], &[], &[6]);
    check_both("FADD2 R10, R12, UR6 ;", &[10, 11], &[12, 13], &[], &[6, 7]);

    // 19. HMMA.1688 / DMMA / QMMA.SF / OMMA.SF (scalar SFA/SFB/UR = width 1, NOT 4!)
    check_both(
        "HMMA.1688.F32.TF32 R92, R68, R78, RZ ;",
        &[92, 93, 94, 95],
        &[68, 69, 70, 71, 78, 79],
        &[],
        &[],
    );
    check_both(
        "HMMA.1688.F32 R24, R20, R7, R24 ;",
        &[24, 25, 26, 27],
        &[20, 21, 7, 24, 25, 26, 27],
        &[],
        &[],
    );
    check_both(
        "DMMA.8x8x4 R8, R12, R16, R8 ;",
        &[8, 9, 10, 11],
        &[8, 9, 10, 11, 12, 13, 16, 17],
        &[],
        &[],
    );
    check_both(
        "QMMA.SF.16832.F32.E4M3.E2M1.E8 R20, R12, R16, RZ, R70, R66, UR4 ;",
        &[20, 21, 22, 23],
        &[12, 13, 14, 15, 16, 17, 70, 66],
        &[],
        &[4],
    );
    check_both(
        "OMMA.SF.16864.F32.E2M1.E2M1.E8 R12, R32, R40, R12, R48, R50, UR6 ;",
        &[12, 13, 14, 15],
        &[12, 13, 14, 15, 32, 33, 34, 35, 40, 41, 48, 50],
        &[],
        &[6],
    );

    // 20. UTCSHIFT, UTCOMMA, LDGMC, UTMAREDG
    check_both("UTCSHIFT.DOWN tmem[UR12] ;", &[], &[], &[], &[12]);
    check_both(
        "UTCOMMA gdesc[UR38], gdesc[UR36], tmem[UR24], tmem[UR74], idesc[UR75], tmem[UR14], !UP2 ;",
        &[],
        &[],
        &[],
        &[38, 39, 36, 37, 24, 74, 75, 14, 15],
    );
    check_both("LDGMC.E.ADD.F64.RN.STRONG.SYS R4, [R6+UR8] ;", &[4, 5], &[6], &[], &[8, 9]);
    check_both(
        "LDGMC.E.ADD.F32x4.RN.STRONG.SYS R8, [R6+UR8] ;",
        &[8, 9, 10, 11],
        &[6],
        &[],
        &[8, 9],
    );
    check_both(
        "UTMAREDG.3D.ADD [UR32], [UR26] ;",
        &[],
        &[],
        &[],
        &[32, 33, 34, 35, 26, 27],
    );
}

#[test]
fn strict_pred_liveness_closures_and_invariants() {
    let ps = |sass: &str| pred_xfer(&parse_one(sass), XferMode::Strict);
    let pc = |sass: &str| pred_xfer(&parse_one(sass), XferMode::Compat);

    // FCHK / MATCH / R2UR / QSPC: leading op 0 Pred is DEF
    let x = ps("FCHK P1, R4, R6 ;");
    assert!(x.known && x.defs == set(&[1]) && x.uses.is_empty());
    assert!(!pc("FCHK P1, R4, R6 ;").known, "Compat must stay untouched");

    let x = ps("MATCH.ALL P2, R4, R6 ;");
    assert!(x.known && x.defs == set(&[2]) && x.uses.is_empty());

    let x = ps("R2UR.BROADCAST P3, UR4, R6 ;");
    assert!(x.known && x.defs == set(&[3]) && x.uses.is_empty());

    let x = ps("QSPC.E.S P4, RZ, [R6] ;");
    assert!(x.known && x.defs == set(&[4]) && x.uses.is_empty());

    // UCLEA / UFLO: op 1 UPred is DEF
    let x = ps("UCLEA UR4, UP2, UR6, UR8, 0x2 ;");
    assert!(x.known && x.udefs == set(&[2]) && x.uuses.is_empty());
    let x = ps("UFLO.U32 UR4, UP3, UR6 ;");
    assert!(x.known && x.udefs == set(&[3]) && x.uuses.is_empty());

    // VHMNMX / VIMNMX3: trailing Pred is USE
    let x = ps("VHMNMX R4, R6, R8, R10, P2 ;");
    assert!(x.known && x.defs.is_empty() && x.uses == set(&[2]));
    let x = ps("VIMNMX3.U32 R4, R6, R8, R10, !P3 ;");
    assert!(x.known && x.defs.is_empty() && x.uses == set(&[3]));

    // Multi-pred VIMNMX MUST remain fail-closed (store_paths.rs:2715 invariant!)
    let vimnmx_multi = parse_one("VIMNMX.S32 R2, P2, P3, R4, R5, P4 ;");
    assert!(
        !pred_xfer(&vimnmx_multi, XferMode::Strict).known,
        "multi-pred VIMNMX must stay unknown in Strict"
    );

    // LDG / LD: leading op 0 Pred is DEF, trailing Pred is USE
    let x = ps("LDG.E.LTC64B P1, R4, desc[UR4][R6.64] ;");
    assert!(x.known && x.defs == set(&[1]) && x.uses.is_empty());
    let x = ps("LDG.E.LTC64B P1, R4, desc[UR4][R6.64], P3 ;");
    assert!(x.known && x.defs == set(&[1]) && x.uses == set(&[3]));
    let x = ps("LDG.E R4, desc[UR4][R6.64], P2 ;");
    assert!(x.known && x.defs.is_empty() && x.uses == set(&[2]));
    let x = ps("LD.E R4, desc[UR4][R6.64], P5 ;");
    assert!(x.known && x.defs.is_empty() && x.uses == set(&[5]));

    // ATOM / ATOMS: leading op 0 Pred is DEF
    let x = ps("ATOM.E.CAS.STRONG.GPU P1, R4, [R6], R8, R10 ;");
    assert!(x.known && x.defs == set(&[1]) && x.uses.is_empty());
    let x = ps("ATOMS.CAST.SPIN.64 P2, [R6], R8, R10 ;");
    assert!(x.known && x.defs == set(&[2]) && x.uses.is_empty());

    // B2R (result Pd is DEF) & BAR.RED (input Ps is USE) & HFMA2.RELU (trailing P is USE)
    let x = ps("B2R.RESULT RZ, P4 ;");
    assert!(x.known && x.defs == set(&[4]) && x.uses.is_empty());
    let x = ps("BAR.RED.AND.DEFER_BLOCKING 0x0, P5 ;");
    assert!(x.known && x.defs.is_empty() && x.uses == set(&[5]));
    let x = ps("HFMA2.BF16_V2.RELU R4, R6, R8, R10, P2 ;");
    assert!(x.known && x.defs.is_empty() && x.uses == set(&[2]));

    // Warp MMA explicit Pred / UPred operands
    let x = ps("QMMA.16832.F32.E4M3.E4M3 R4, R8, R12, R4, UP2 ;");
    assert!(x.known && x.uuses == set(&[2]) && x.udefs.is_empty());
    let x = ps("OMMA.SF.16864.F32.E2M1.E2M1.E8 R4, R8, R12, R4, !UP3, R20, R22, UR4 ;");
    assert!(x.known && x.uuses == set(&[3]) && x.udefs.is_empty());
    let x = ps("HMMA.16816.F16 P1, R4, R8, R12, R4 ;");
    assert!(x.known && x.uses == set(&[1]) && x.defs.is_empty());

    // Control/sync explicit predicate operand -> USE
    for sass in [
        "BRX P1, R4, 0x0 ;",
        "BRXU P1, UR4, 0x0 ;",
        "RET.REL.NODEC P1, R4, 0x0 ;",
        "EXIT P1 ;",
        "BREAK P1, B0 ;",
        "WARPSYNC.COLLECTIVE P1, R4, 0x10 ;",
        "NANOSLEEP P1, R4 ;",
        "ENDCOLLECTIVE P1 ;",
        "PMTRIG P1, 0x0 ;",
    ] {
        let x = ps(sass);
        assert!(x.known && x.defs.is_empty() && x.uses == set(&[1]), "{sass}: {x:?}");
    }
}

// ---------------------------------------------------------------------------
// 3. Multi-Arch PipelineConfig Ergonomics & Arch Lock
// ---------------------------------------------------------------------------

#[test]
fn pipeline_config_multi_arch_ergonomics() {
    let c120 = PipelineConfig::sm120_default();
    let dt120 = c120.dep_latency_sm103a.as_ref().expect("sm120 dep table");
    assert!(dt120.arch_matches(120), "sm120_default must load SM120 dep table, got {}", dt120.arch);

    let fa120 = PipelineConfig::for_arch(120);
    assert!(fa120.dep_latency_sm103a.as_ref().unwrap().arch_matches(120));

    let fa121 = PipelineConfig::for_arch(121);
    assert!(fa121.dep_latency_sm103a.as_ref().unwrap().arch_matches(120));

    let fa103 = PipelineConfig::for_arch(103);
    assert!(fa103.dep_latency_sm103a.as_ref().unwrap().arch_matches(103));

    let fa100 = PipelineConfig::for_arch(100);
    assert!(fa100.dep_latency_sm103a.as_ref().unwrap().arch_matches(103));

    let fa_fallback = PipelineConfig::for_arch(999);
    assert!(fa_fallback.dep_latency_sm103a.as_ref().unwrap().arch_matches(120));

    // Cross-family mismatch must fail closed with ConfigError.
    let sm120_tbl = load_table("tables/sm120.json.gz");
    let insns = parse_kernel("    MOV R4, RZ ;\n    EXIT ;");
    let err = assemble_and_legalize(&insns, &sm120_tbl, &PipelineConfig::sm103a_default())
        .expect_err("sm103a dep table on sm120 ISA table must fail with ConfigError");
    assert!(matches!(err, SfiError::ConfigError(_)), "unexpected error: {err:?}");
}

// ---------------------------------------------------------------------------
// 4. Target-Aware Uniform Register Bounds (SM120/SM121a <= 62 vs SM103a <= 254)
//    & SM121a operand_roles Fallback
// ---------------------------------------------------------------------------

#[test]
fn liveness_sm103a_ur_bounds_and_sm121a_fallback() {
    let sm120 = load_table("tables/sm120.json.gz");
    let sm121a = load_table("tables/sm121a.json.gz");
    let sm103a = load_table("tables/sm103a.json.gz");

    assert!(
        sm121a.aux_section("operand_roles").is_none(),
        "precondition: sm121a.json.gz omits operand_roles"
    );

    let insns = parse_kernel(
        "    UMOV UR4, 0x1 ;\n\
         MOV R4, 0x2 ;\n\
         IADD3 R6, PT, PT, R4, UR4, RZ ;\n\
         SULD.D.BA.2D.STRONG.SM.TRAP R8, [R6], UR4 ;\n\
         EXIT ;",
    );

    // SM120: target_sm == 120, free URs capped at UR0..=UR62 (never UR63..UR254).
    let l120 = liveness_sm103a(&insns, &sm120);
    assert_eq!(l120.target_sm, 120);
    assert!(l120.unknown_ops.is_empty(), "sm120 unknown_ops: {:?}", l120.unknown_ops);
    let f120 = l120.free_uniform_regs(1);
    let f120_after = l120.free_uniform_regs_after(1);
    assert!(!f120.contains(&4), "live UR4 must be excluded");
    assert_eq!(f120.iter().copied().max(), Some(62));
    assert_eq!(f120_after.iter().copied().max(), Some(62));
    assert!(!f120.contains(&63) && !f120.contains(&254));

    // SM121a: inherits bundled operand_roles (0 unknown ops) AND caps URs at <= 62.
    let l121 = liveness_sm103a(&insns, &sm121a);
    assert_eq!(l121.target_sm, 121);
    assert!(l121.unknown_ops.is_empty(), "sm121a unknown_ops: {:?}", l121.unknown_ops);
    let f121 = l121.free_uniform_regs(1);
    let f121_after = l121.free_uniform_regs_after(1);
    assert!(!f121.contains(&4));
    assert_eq!(f121.iter().copied().max(), Some(62));
    assert_eq!(f121_after.iter().copied().max(), Some(62));

    // SM103a: target_sm == 103, full UR0..=UR254 (UR63 is real!).
    let l103 = liveness_sm103a(&insns, &sm103a);
    assert_eq!(l103.target_sm, 103);
    assert!(l103.unknown_ops.is_empty(), "sm103a unknown_ops: {:?}", l103.unknown_ops);
    let f103 = l103.free_uniform_regs(1);
    let f103_after = l103.free_uniform_regs_after(1);
    assert!(f103.contains(&63) && f103.contains(&254) && !f103.contains(&255));
    assert_eq!(f103.iter().copied().max(), Some(254));
    assert_eq!(f103_after.iter().copied().max(), Some(254));
}

// ---------------------------------------------------------------------------
// 5. BUG-488 Fail-Closed Register-Grid Enforcement in assemble_and_legalize (SM120)
// ---------------------------------------------------------------------------

#[test]
fn assemble_and_legalize_rejects_bug488_off_grid_sm120_fail_closed() {
    let sm120 = load_table("tables/sm120.json.gz");
    let cfg = PipelineConfig::sm120_default();

    let off_grid_cases = [
        ("LDG.E.64 odd dest R5", "    [B------:R-:W0:-:S05] LDG.E.64 R5, desc[UR4][R2.64] ;\n    [B0-----:R-:W-:-:S05] EXIT ;"),
        ("LDG.E.128 off-4 dest R6", "    [B------:R-:W0:-:S05] LDG.E.128 R6, desc[UR4][R2.64] ;\n    [B0-----:R-:W-:-:S05] EXIT ;"),
        ("LDG.E odd desc addr R3", "    [B------:R-:W0:-:S05] LDG.E R4, desc[UR4][R3.64] ;\n    [B0-----:R-:W-:-:S05] EXIT ;"),
        ("LDCU.64 odd dest UR5", "    [B------:R-:W0:-:S05] LDCU.64 UR5, c[0x0][0x380] ;\n    [B0-----:R-:W-:-:S05] EXIT ;"),
        ("CS2R odd dest R5", "    [B------:R-:W-:-:S05] CS2R R5, SRZ ;\n    [B------:R-:W-:-:S05] EXIT ;"),
        ("IADD.64 odd dest R5", "    [B------:R-:W-:-:S05] IADD.64 R5, R4, R6 ;\n    [B------:R-:W-:-:S05] EXIT ;"),
        ("LDSM.16.M88.4 off-4 dest R5", "    [B------:R-:W0:-:S05] LDSM.16.M88.4 R5, [R4] ;\n    [B0-----:R-:W-:-:S05] EXIT ;"),
    ];

    for (label, body) in off_grid_cases {
        let mut insns = parse_kernel(body);
        for ins in &mut insns {
            ins.hand_sched = true;
        }
        let err = assemble_and_legalize(&insns, &sm120, &cfg)
            .expect_err(&format!("{label}: off-grid SM120 word must be rejected fail-closed"));
        match err {
            SfiError::EncodeFailed { reason, .. } => {
                assert!(
                    reason.contains("off its register grid") || reason.contains("BUG-488"),
                    "{label}: expected BUG-488 off-grid diagnostic, got: {reason}"
                );
            }
            other => panic!("{label}: expected SfiError::EncodeFailed, got: {other:?}"),
        }
    }

    // Positive control: grid-aligned SM120 instructions assemble cleanly.
    let mut aligned = parse_kernel(
        "    [B------:R-:W0:-:S05] LDCU.64 UR4, c[0x0][0x358] ;\n\
         [B0-----:R-:W1:-:S05] LDG.E.128 R4, desc[UR4][R2.64] ;\n\
         [B-1----:R-:W-:-:S05] CS2R R8, SRZ ;\n\
         [B------:R-:W-:-:S05] EXIT ;",
    );
    for ins in &mut aligned {
        ins.hand_sched = true;
    }
    let ok = assemble_and_legalize(&aligned, &sm120, &cfg)
        .expect("grid-aligned SM120 kernel must pass assemble_and_legalize");
    assert_eq!(ok.code_bytes.len(), 4 * 16);
}

// ---------------------------------------------------------------------------
// 6. Wave 4.1 Regression Tests: H-1, H-3, M-3, M-4
// ---------------------------------------------------------------------------

#[test]
fn h1_global_64b_ur_addr_upper_half_parity_and_sync_class() {
    use cubit::sync_class::wide_address_uses;

    let sm120 = load_table("tables/sm120.json.gz");
    let sm103a = load_table("tables/sm103a.json.gz");
    let exit_insn = parse_one("EXIT ;");

    let check_all = |sass: &str,
                     want_rd: &[u8],
                     want_ru: &[u8],
                     want_ud: &[u8],
                     want_uu: &[u8],
                     want_wide: &[(bool, u16)]| {
        let ins = parse_one(sass);
        let r = reg_xfer(&ins);
        assert!(r.known, "reg_xfer unknown on `{sass}`");
        assert_eq!(r.rdefs, set(want_rd), "reg_xfer rdefs on `{sass}`");
        assert_eq!(r.ruses, set(want_ru), "reg_xfer ruses on `{sass}`");
        assert_eq!(r.udefs, set(want_ud), "reg_xfer udefs on `{sass}`");
        assert_eq!(r.uuses, set(want_uu), "reg_xfer uuses on `{sass}`");

        for (tag, tbl) in [("sm120", &sm120), ("sm103a", &sm103a)] {
            let live = liveness_sm103a(&[ins.clone(), exit_insn.clone()], tbl);
            assert!(live.known[0], "liveness_sm103a({tag}) unknown on `{sass}`");
            assert_eq!(live.rdefs[0], set(want_rd), "vgpu({tag}) rdefs on `{sass}`");
            assert_eq!(live.ruses[0], set(want_ru), "vgpu({tag}) ruses on `{sass}`");
            assert_eq!(live.udefs[0], set(want_ud), "vgpu({tag}) udefs on `{sass}`");
            assert_eq!(live.uuses[0], set(want_uu), "vgpu({tag}) uuses on `{sass}`");
        }

        assert_eq!(
            wide_address_uses(&ins),
            want_wide,
            "wide_address_uses on `{sass}`"
        );
    };

    // Global/generic 64-bit uniform address forms (ARURI / ARURI64): URm + URm+1.
    check_all(
        "LDG.E R4, [R6.U32+UR8] ;",
        &[4],
        &[6],
        &[],
        &[8, 9],
        &[(true, 9)],
    );
    check_all(
        "LDG.E R4, [R6.64+UR8] ;",
        &[4],
        &[6, 7],
        &[],
        &[8, 9],
        &[(false, 7), (true, 9)],
    );
    check_all(
        "STG.E [R6.U32+UR8], R4 ;",
        &[],
        &[4, 6],
        &[],
        &[8, 9],
        &[(true, 9)],
    );
    check_all(
        "STG.E [R6.64+UR8], R4 ;",
        &[],
        &[4, 6, 7],
        &[],
        &[8, 9],
        &[(false, 7), (true, 9)],
    );
    check_all(
        "LD.E R4, [R6.U32+UR8] ;",
        &[4],
        &[6],
        &[],
        &[8, 9],
        &[(true, 9)],
    );
    check_all(
        "ST.E [R6.U32+UR8], R4 ;",
        &[],
        &[4, 6],
        &[],
        &[8, 9],
        &[(true, 9)],
    );
    check_all(
        "REDG.E.ADD.F64.RN.STRONG.GPU PT, [R6.U32+UR8], R20 ;",
        &[],
        &[6, 20, 21],
        &[],
        &[8, 9],
        &[(true, 9)],
    );
    check_all(
        "ATOM.E.ADD.S32.STRONG.GPU PT, R10, [R6.U32+UR8], R20 ;",
        &[10],
        &[6, 20],
        &[],
        &[8, 9],
        &[(true, 9)],
    );
    // URZ sentinel (`255`) must never expand to UR256.
    check_all("LDG.E R4, [R6.U32+URZ] ;", &[4], &[6], &[], &[], &[]);

    // 32-bit shared/local memory ops MUST stay single-UR (`[8]` only, never `[8, 9]`).
    check_all("LDS R4, [R6+UR8] ;", &[4], &[6], &[], &[8], &[]);
    check_all("STS [R6+UR8], R4 ;", &[], &[4, 6], &[], &[8], &[]);
    check_all("LDL R4, [R6+UR8] ;", &[4], &[6], &[], &[8], &[]);
    check_all("STL [R6+UR8], R4 ;", &[], &[4, 6], &[], &[8], &[]);
    check_all("ATOMS.ADD.S32 R10, [R6+UR8], R20 ;", &[10], &[6, 20], &[], &[8], &[]);
}

#[test]
fn h3_ldcu_256_dual_ur_quad_defs_parity() {
    let sm120 = load_table("tables/sm120.json.gz");
    let sm103a = load_table("tables/sm103a.json.gz");
    let sm121a = load_table("tables/sm121a.json.gz");
    let exit_insn = parse_one("EXIT ;");

    let cases: &[(&str, &[u8], &[u8])] = &[
        (
            "LDCU.256 UR4, UR16, c[0x0][0x380], 0x0 ;",
            &[4, 5, 6, 7, 16, 17, 18, 19],
            &[],
        ),
        (
            "LDCU.256 UR8, UR2, c[0x0][UR4], 0x6 ;",
            &[2, 3, 4, 5, 8, 9, 10, 11],
            &[4],
        ),
        (
            "LDCU.256 UR4, URZ, c[0x0][0x380], 0x0 ;",
            &[4, 5, 6, 7],
            &[],
        ),
    ];

    for &(sass, want_ud, want_uu) in cases {
        let ins = parse_one(sass);
        let r = reg_xfer(&ins);
        assert!(r.known, "reg_xfer unknown on `{sass}`");
        assert!(r.rdefs.is_empty() && r.ruses.is_empty(), "reg_xfer unexpected GPRs on `{sass}`");
        assert_eq!(r.udefs, set(want_ud), "reg_xfer udefs on `{sass}`");
        assert_eq!(r.uuses, set(want_uu), "reg_xfer uuses on `{sass}`");

        for (tag, tbl) in [("sm120", &sm120), ("sm103a", &sm103a), ("sm121a", &sm121a)] {
            let live = liveness_sm103a(&[ins.clone(), exit_insn.clone()], tbl);
            assert!(live.known[0], "liveness_sm103a({tag}) unknown on `{sass}`");
            assert!(live.rdefs[0].is_empty() && live.ruses[0].is_empty());
            assert_eq!(live.udefs[0], set(want_ud), "vgpu({tag}) udefs on `{sass}`");
            assert_eq!(live.uuses[0], set(want_uu), "vgpu({tag}) uuses on `{sass}`");
        }
    }
}

#[test]
fn m3_sm100a_assemble_and_legalize_fallback_selects_sm103a_table() {
    let sm100a = load_table("tables/sm100a.json.gz");
    assert_eq!(sm100a.target_sm(), 100);

    let mut cfg = PipelineConfig::for_arch(100);
    cfg.dep_latency_sm103a = None;

    let insns = parse_kernel("    MOV R4, RZ ;\n    EXIT ;");
    let ok = assemble_and_legalize(&insns, &sm100a, &cfg)
        .expect("sm_100a assemble_and_legalize with fallback dep table must succeed");
    assert_eq!(
        ok.legality_report["dep"]["table"].as_str(),
        Some("sm_103a"),
        "sm_100a fallback dep report table must be sm_103a, got: {}",
        ok.legality_report["dep"]
    );
}

#[test]
fn m4_pred_liveness_exit_and_ret_pred_operand_fallthrough() {
    use cubit::pred_liveness::cfg_successors;

    // 1. Conditional pred-operand `EXIT P0` falls through to the following instruction,
    //    keeping `R8` and `P2` live across `EXIT P0`.
    let exit_cond = parse_kernel(
        "    ISETP.NE.U32.AND P0, PT, R4, RZ, PT ;\n\
         EXIT P0 ;\n\
         @P2 MOV R6, R8 ;\n\
         EXIT ;",
    );
    assert_eq!(cfg_successors(&exit_cond, 1), vec![2], "EXIT P0 must fall through");
    assert!(cfg_successors(&exit_cond, 3).is_empty(), "bare EXIT must terminate");

    let plive = cubit::pred_liveness::liveness(&exit_cond, XferMode::Strict);
    assert!(
        plive[1].live_out.contains(&2) && plive[1].live_in.contains(&2),
        "P2 must stay live across conditional `EXIT P0`: {:?}",
        plive[1]
    );
    let rlive = cubit::reg_liveness::liveness(&exit_cond);
    assert!(
        rlive[1].rlive_out.contains(&8) && rlive[1].rlive_in.contains(&8),
        "R8 must stay live across conditional `EXIT P0`: {:?}",
        rlive[1]
    );

    // 2. Unconditional `EXIT PT` does NOT fall through, while `EXIT !PT` DOES fall through.
    let exit_pt = parse_kernel("    EXIT PT ;\n    MOV R6, R8 ;\n    EXIT ;");
    assert!(cfg_successors(&exit_pt, 0).is_empty(), "EXIT PT is unconditional");
    let exit_not_pt = parse_kernel("    EXIT !PT ;\n    MOV R6, R8 ;\n    EXIT ;");
    assert_eq!(cfg_successors(&exit_not_pt, 0), vec![1], "EXIT !PT never exits and falls through");

    // 3. Conditional pred-operand `RET.REL.NODEC P0, R4, 0x0` falls through; `RET ... PT` does not.
    let ret_cond = parse_kernel(
        "    RET.REL.NODEC P0, R4, 0x0 ;\n\
         MOV R6, R8 ;\n\
         EXIT ;",
    );
    assert_eq!(cfg_successors(&ret_cond, 0), vec![1], "RET P0 must fall through");
    let ret_pt = parse_kernel(
        "    RET.REL.NODEC PT, R4, 0x0 ;\n\
         MOV R6, R8 ;\n\
         EXIT ;",
    );
    assert!(cfg_successors(&ret_pt, 0).is_empty(), "RET PT is unconditional");
}
