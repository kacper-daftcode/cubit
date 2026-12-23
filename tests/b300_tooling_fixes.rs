//! Comprehensive regression tests for the 6 B300 (`sm_103a`) tooling fixes:
//! 1. `extract_shared_and_kparams` proper EIATTR format parsing (`EIFMT_NVAL`/`BVAL`/`HVAL`/`SVAL` + 4B alignment).
//! 2. `reg_liveness` (`LDTM.xN` 1-dest/2-dest, `STTM.xN`, `UPRMT`, `UTMA*`, `UTC*`, `UTCATOMSWS`, `USETMAXREG`,
//!    `UGETNEXTWORKID`), `pred_liveness` (`SYNCS`, `UTC*`, `UTCATOMSWS`, `USETMAXREG`, `UIMAD`), and window-scoped
//!    `sched` (`sched_apply` replay).
//! 3. `STTM` silicon safety (`is_store` + `src_regs_plain` + `reg_liveness` spans) & `blind_spots()` `sync_classes`
//!    awareness.
//! 4. Verified B300 silicon floors (`UISETP -> @UP0 SYNCS` 11c, `LOP3 -> STS` 3c + `STS.128` 5c `a0`,
//!    `F2FP/F2FP.PACK -> STTM` 4c, `UIADD3 -> BAR.SYNC.DEFER_BLOCKING -> LDTM/UTMASTG` 9c,
//!    `STS.64` 2c vs `STS.128` 4c `"mem"` resource spacing).
//! 5. `legality::compare` (`legality_diff`) 1-to-1 local index-shift tolerance (strictly fail-closed on real
//!    new/duplicated/worsened hazards).
//! 6. `cubit roundtrip-strict --kernel <PATTERN>` filtering + host ELF `.so` hint.

use cubit::{
    decoder::DecodeIndex,
    dep_stall::{self, DepLatTable},
    eiattr::{EiFmt, EiRecord, NvInfoSection},
    legality,
    parser::parse_sass,
    pipeline::{self, AsmOptions},
    pred_liveness::{self, XferMode},
    reg_liveness,
    roundtrip_audit,
    sass_file::parse_sass_file_str_strict,
    sched::{run_file_cost, CostModel, SchedMode, SchedPlan},
    sched_config::{with_config, SchedConfig},
    sync_class,
    table::IsaTable,
};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");

fn load_sm103a() -> (IsaTable, DecodeIndex, DepLatTable) {
    let table = IsaTable::load(Path::new(ISA_SM103A)).expect("load sm103a table");
    let index = DecodeIndex::build(&table);
    let dt = DepLatTable::from_spec("sm103a", 103).expect("load sm103a dep table");
    (table, index, dt)
}

fn cubit_cli(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(args)
        .env_clear()
        .output()
        .expect("run cubit");
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

fn legality_sm103a(
    table: &IsaTable,
    index: &DecodeIndex,
    sass: &str,
    sync_classes: bool,
) -> serde_json::Value {
    let cfg = SchedConfig {
        sync_classes: Some(sync_classes),
        verify_flow: Some(true),
        ..Default::default()
    };
    with_config(&cfg, || {
        pipeline::legality_report_for_sass(table, index, sass, Some("sm103a"))
    })
    .expect("legality_report_for_sass")
    .remove(0)
}

// ─────────────────────────── Fix 1: extract_shared_and_kparams ───────────────────────────

#[test]
fn fix1_disassemble_frozen_parses_kparams_past_hval_bval_nval_and_unaligned_sval() {
    let (table, index, _) = load_sm103a();
    let src = r#".entry nvjet_param_probe
    .reg R0-R7
    .param b8[1856] p0 offset=0x0
    [B------:R-:W-:Y:S05] NOP ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
"#;
    let opts = AsmOptions {
        template_bytes: None,
        eiattr_bytes: None,
        only_kernel: None,
        mercury_stub: None,
        allow_regcount_change: false,
        allow_stale_metadata: false,
        relocate_metadata: false,
        driver_abi: 13,
        verbose: false,
        output_label: None,
    };
    let mut cubin_bytes = pipeline::assemble_directive_to_bytes(&table, src, &opts)
        .expect("assemble standalone")
        .cubin_bytes;

    // Craft a realistic nvjet-style `.nv.info.nvjet_param_probe` where NVAL, BVAL, HVAL
    // (CBANK_PARAM_SIZE = 0x0740 = 1856), and a 5-byte SVAL (padded to 8 bytes) precede
    // EIATTR_KPARAM_INFO (0x17). The old broken raw-byte loop jumped by 0x0740 bytes on HVAL
    // and silently dropped `.param b8[1856] p0 offset=0x0`!
    let mut kparam_payload = Vec::new();
    kparam_payload.extend_from_slice(&0u32.to_le_bytes()); // index = 0
    kparam_payload.extend_from_slice(&0u16.to_le_bytes()); // ordinal = 0
    kparam_payload.extend_from_slice(&0u16.to_le_bytes()); // offset = 0
    // size_word: size_bytes << 18 | (log_align & 0xff) | ((space & 0xf) << 8)
    let size_word: u32 = 1856u32 << 18;
    kparam_payload.extend_from_slice(&size_word.to_le_bytes());

    let crafted_info = NvInfoSection {
        name: ".nv.info.nvjet_param_probe".to_string(),
        records: vec![
            EiRecord { attr: 0x003e, fmt: EiFmt::NVal, data: vec![0] },
            EiRecord { attr: 0x001b, fmt: EiFmt::BVal, data: vec![0x80, 0x00] },
            EiRecord { attr: 0x0019, fmt: EiFmt::HVal, data: 1856u16.to_le_bytes().to_vec() },
            EiRecord { attr: 0x0041, fmt: EiFmt::SVal, data: vec![1, 2, 3, 4, 5] }, // 5B -> padded to 8B
            EiRecord { attr: 0x0017, fmt: EiFmt::SVal, data: kparam_payload },
        ],
    }
    .to_bytes();

    // Patch `.nv.info.nvjet_param_probe` in-place (append at EOF and update its sh_offset/sh_size).
    let e_shoff = u64::from_le_bytes(cubin_bytes[40..48].try_into().unwrap()) as usize;
    let e_shentsize = u16::from_le_bytes(cubin_bytes[58..60].try_into().unwrap()) as usize;
    let e_shnum = u16::from_le_bytes(cubin_bytes[60..62].try_into().unwrap()) as usize;
    let e_shstrndx = u16::from_le_bytes(cubin_bytes[62..64].try_into().unwrap()) as usize;
    let shstr_hdr = e_shoff + e_shstrndx * e_shentsize;
    let shstr_off = u64::from_le_bytes(cubin_bytes[shstr_hdr + 24..shstr_hdr + 32].try_into().unwrap()) as usize;
    let shstr_size = u64::from_le_bytes(cubin_bytes[shstr_hdr + 32..shstr_hdr + 40].try_into().unwrap()) as usize;
    let shstr = cubin_bytes[shstr_off..shstr_off + shstr_size].to_vec();

    let mut target_sh = None;
    for i in 0..e_shnum {
        let sh = e_shoff + i * e_shentsize;
        let name_off = u32::from_le_bytes(cubin_bytes[sh..sh + 4].try_into().unwrap()) as usize;
        let end = shstr[name_off..].iter().position(|&b| b == 0).unwrap() + name_off;
        let name = std::str::from_utf8(&shstr[name_off..end]).unwrap();
        if name == ".nv.info.nvjet_param_probe" {
            target_sh = Some(sh);
            break;
        }
    }
    let sh = target_sh.expect("found .nv.info.nvjet_param_probe section");
    while !cubin_bytes.len().is_multiple_of(4) {
        cubin_bytes.push(0);
    }
    let new_off = cubin_bytes.len() as u64;
    let new_sz = crafted_info.len() as u64;
    cubin_bytes.extend_from_slice(&crafted_info);
    cubin_bytes[sh + 24..sh + 32].copy_from_slice(&new_off.to_le_bytes());
    cubin_bytes[sh + 32..sh + 40].copy_from_slice(&new_sz.to_le_bytes());

    let dis = pipeline::disassemble_frozen_kernels(&cubin_bytes, &table, &index, None, false, false)
        .expect("disassemble_frozen_kernels");
    assert_eq!(dis.len(), 1);
    let frozen_sass = &dis[0].1;
    assert!(
        frozen_sass.contains(".param b8[1856] p0 offset=0x0"),
        "disassemble_frozen must emit .param b8[1856] past HVAL/BVAL/NVAL:\n{frozen_sass}"
    );

    // Round-trip through template assembly (preflight_param_footprint_vs_reference must pass!).
    let tpl_opts = AsmOptions {
        template_bytes: Some(&cubin_bytes),
        ..opts
    };
    let rebuilt = pipeline::assemble_directive_to_bytes(&table, frozen_sass, &tpl_opts)
        .expect("asm_template round-trip must pass BUG-044 preflight");
    assert_eq!(rebuilt.cubin_bytes, cubin_bytes);
}

// ─────────────────────────── Fix 2: reg_liveness, pred_liveness, scoped sched ───────────────────────────

#[test]
fn fix2_reg_and_pred_liveness_cover_ldtm_sttm_syncs_and_sm103a_ops() {
    // 1. LDTM.x32 kills R36..R67 across a softmax-style loop and reads tmem[UR12].
    let ldtm32 = reg_liveness::reg_xfer(&parse_sass("LDTM.x32 R36, tmem[UR12] ;", 0).unwrap());
    assert!(ldtm32.known);
    let expected_defs: BTreeSet<u8> = (36..68).collect();
    assert_eq!(ldtm32.rdefs, expected_defs);
    assert_eq!(ldtm32.uuses, BTreeSet::from([12u8]));

    // 2. Two-destination LDTM.F32.MAX.STAT.x32 R2, R4, tmem[UR8] defines R2 + R4..R35.
    let ldtm_stat = reg_liveness::reg_xfer(
        &parse_sass("LDTM.F32.MAX.STAT.x32 R2, R4, tmem[UR8] ;", 0).unwrap(),
    );
    assert!(ldtm_stat.known);
    let mut expected_stat: BTreeSet<u8> = (4..36).collect();
    expected_stat.insert(2);
    assert_eq!(ldtm_stat.rdefs, expected_stat);
    assert_eq!(ldtm_stat.uuses, BTreeSet::from([8u8]));

    // Loop liveness test: LDTM.x32 R36 must kill R36..R67 so they are NOT live-in at loop entry!
    let loop_sass = r#".entry ldtm_kill_loop
    UMOV UR12, 0x0 ;
L_loop:
    LDTM.x32 R36, tmem[UR12] ;
    FADD R36, R36, R67 ;
    ISETP.NE.U32.AND P0, PT, R36, RZ, PT ;
    @P0 BRA L_loop ;
    EXIT ;
.endentry
"#;
    let kl = reg_liveness::liveness_file(loop_sass).expect("reg_liveness loop");
    assert!(kl[0].unknown_ops.is_empty(), "{:?}", kl[0].unknown_ops);
    for r in 36..68u8 {
        assert!(
            !kl[0].ins[1].rlive_in.contains(&r),
            "LDTM.x32 must kill R{r} at loop header, live_in={:?}",
            kl[0].ins[1].rlive_in
        );
    }

    // 3. STTM.x32 reads tmem[UR13] and R4..R35 with a width-32 RegSpan.
    let sttm32 = reg_liveness::reg_xfer(&parse_sass("STTM.x32 tmem[UR13], R4 ;", 0).unwrap());
    assert!(sttm32.known);
    assert!(sttm32.rdefs.is_empty());
    assert_eq!(sttm32.uuses, BTreeSet::from([13u8]));
    assert_eq!(sttm32.ruses, (4..36u8).collect());
    assert!(sttm32.spans.iter().any(|s| s.base == 4 && s.width == 32 && !s.is_def));

    // 4. All missing sm_103a ops known in reg_liveness + pred_liveness(Strict).
    for line in [
        "UPRMT UR6, UR36, 0x654, UR6 ;",
        "UTMASTG.3D [UR32], [UR26] ;",
        "UTMALDG.2D [UR16], [UR36], desc[UR40] ;",
        "UTMAREDG.4D.ADD [UR16], [UR22] ;",
        "UTCHMMA gdesc[UR10], gdesc[UR12], tmem[UR8], tmem[UR20], idesc[UR21], !UP1 ;",
        "UTCQMMA gdesc[UR38], gdesc[UR36], tmem[UR24], tmem[UR74], idesc[UR75], tmem[UR14], UPT ;",
        "UTCIMMA gdesc[UR10], gdesc[UR12], tmem[UR8], tmem[UR20], idesc[UR21], UPT ;",
        "UTCATOMSWS.2CTA.FIND_AND_SET.ALIGN UP1, UR6, UR6 ;",
        "USETMAXREG.TRY_ALLOC.CTAPOOL UP0, 0x90 ;",
        "UGETNEXTWORKID.BROADCAST [UR8], [UR9] ;",
        "SYNCS.PHASECHK.TRANS64.TRYWAIT P0, [UR8], R3 ;",
        "SYNCS.ARRIVE.TRANS64 RZ, [UR6], R3 ;",
        "@UP0 SYNCS.EXCH.64 URZ, [UR7], UR10 ;",
    ] {
        let ins = parse_sass(line, 0).unwrap();
        let rx = reg_liveness::reg_xfer(&ins);
        let px = pred_liveness::pred_xfer(&ins, XferMode::Strict);
        assert!(rx.known, "reg_liveness unknown on `{line}`");
        assert!(px.known, "pred_liveness(Strict) unknown on `{line}`");
    }

    // Verify specific semantic sets on TMA / UMMA / UTCATOMSWS / SYNCS.
    let utma = reg_liveness::reg_xfer(&parse_sass("UTMASTG.3D [UR32], [UR26] ;", 0).unwrap());
    assert_eq!(utma.uuses, BTreeSet::from([32, 33, 34, 35, 26, 27]));
    let utch = pred_liveness::pred_xfer(
        &parse_sass("UTCHMMA gdesc[UR10], gdesc[UR12], tmem[UR8], tmem[UR20], idesc[UR21], !UP1 ;", 0).unwrap(),
        XferMode::Strict,
    );
    assert_eq!(utch.uuses, BTreeSet::from([1u8]));
    let syncs_pc = pred_liveness::pred_xfer(
        &parse_sass("SYNCS.PHASECHK.TRANS64.TRYWAIT P2, [UR8], R3 ;", 0).unwrap(),
        XferMode::Strict,
    );
    assert_eq!(syncs_pc.defs, BTreeSet::from([2u8]));
    let utca_p = pred_liveness::pred_xfer(
        &parse_sass("UTCATOMSWS.2CTA.FIND_AND_SET.ALIGN UP1, UR6, UR6 ;", 0).unwrap(),
        XferMode::Strict,
    );
    assert_eq!(utca_p.udefs, BTreeSet::from([1u8]));
    let utca_r = reg_liveness::reg_xfer(
        &parse_sass("UTCATOMSWS.2CTA.FIND_AND_SET.ALIGN UP1, UR6, UR6 ;", 0).unwrap(),
    );
    assert_eq!(utca_r.udefs, BTreeSet::from([6u8]));
    assert_eq!(utca_r.uuses, BTreeSet::from([6u8]));
}

#[test]
fn fix2c_sched_apply_window_scoped_allows_unknown_outside_and_refuses_inside() {
    let (table, _, _) = load_sm103a();
    let cm = CostModel {
        arch: "sm_103a".into(),
        quantum_cy: 7.9,
        dep_link_latency_slots: 4.0,
        credits_default: 1.0,
        credits: [("IADD3".to_string(), 1.0)].into_iter().collect(),
        dep_latency_cy: None,
        dep_latency_default_cy: None,
        anti_pairing: Vec::new(),
        urf_128b_quad_read_port: None,
        mio_credit_queue: None,
        scoreboard_hw: None,
        energy_pj_warp_v3: None,
        subinsn_physics_v3: None,
        special_value_mult_rd9: None,
        tc_ba_spatial_ratio_rd9: None,
    };

    // idx 0 is an unknown-role op strictly OUTSIDE window [1, 4).
    let sass = "\
.entry scoped_replay
    [B------:R-:W-:Y:S01] HOPZXP9 R1, R2, R3 ;
    [B------:R-:W-:Y:S01] IADD3 R10, PT, PT, R10, 0x1, RZ ;
    [B------:R-:W-:Y:S01] IADD3 R11, PT, PT, R11, 0x1, RZ ;
    [B------:R-:W-:Y:S01] IADD3 R12, PT, PT, R12, 0x1, RZ ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    // Replaying [2, 1, 3] inside [1, 4) succeeds even though idx 0 is unknown!
    let pl: SchedPlan = serde_json::from_str(
        r#"{"kernels":{"scoped_replay":{"windows":[[1,4]],"orders":[[2,1,3]]}}}"#,
    )
    .unwrap();
    let res = run_file_cost(sass, SchedMode::List(pl), &table, Some(&cm))
        .expect("window-scoped replay must not bail on unknown op outside window");
    let lines: Vec<&str> = res.out_text.lines().collect();
    assert!(lines[2].contains("IADD3 R11"), "replayed order must swap idx 1 and 2:\n{}", res.out_text);
    assert!(lines[3].contains("IADD3 R10"), "replayed order must swap idx 1 and 2:\n{}", res.out_text);

    // Identity replay over [1, 4) succeeds verbatim even with unknown idx 0 outside the window.
    let id_pl: SchedPlan = serde_json::from_str(
        r#"{"kernels":{"scoped_replay":{"windows":[[1,4]],"orders":[[1,2,3]]}}}"#,
    )
    .unwrap();
    let id_res = run_file_cost(sass, SchedMode::List(id_pl), &table, Some(&cm))
        .expect("identity replay must succeed verbatim");
    assert_eq!(id_res.out_text, sass);

    // Non-identity reorder WITH unknown-role op (known ctrl_class) INSIDE window [0, 4) MUST fail closed!
    let sass_inside = "\
.entry scoped_inside
    [B------:R-:W-:Y:S01] VIMNMX R11, PT, PT, R11, UR30, PT ;
    [B------:R-:W-:Y:S01] IADD3 R10, PT, PT, R10, 0x1, RZ ;
    [B------:R-:W-:Y:S01] IADD3 R11, PT, PT, R11, 0x1, RZ ;
    [B------:R-:W-:Y:S01] IADD3 R12, PT, PT, R12, 0x1, RZ ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    // Identity replay over [0, 4) even with unknown-role VIMNMX inside succeeds verbatim.
    let id_in: SchedPlan = serde_json::from_str(
        r#"{"kernels":{"scoped_inside":{"windows":[[0,4]],"orders":[[0,1,2,3]]}}}"#,
    )
    .unwrap();
    let id_in_res = run_file_cost(sass_inside, SchedMode::List(id_in), &table, Some(&cm))
        .expect("identity replay with known-class unknown-role op succeeds verbatim");
    assert_eq!(id_in_res.out_text, sass_inside);

    // Non-identity reorder WITH unknown-role op INSIDE [0, 4) fails closed!
    let bad_pl: SchedPlan = serde_json::from_str(
        r#"{"kernels":{"scoped_inside":{"windows":[[0,4]],"orders":[[0,2,1,3]]}}}"#,
    )
    .unwrap();
    let err = run_file_cost(sass_inside, SchedMode::List(bad_pl), &table, Some(&cm))
        .err()
        .expect("unknown op inside reordered window must fail closed");
    assert!(format!("{err:#}").contains("unknown operand roles"), "{err:#}");
}

// ─────────────────────────── Fix 3 & Fix 4: Silicon Floors & blind_spots ───────────────────────────

#[test]
fn fix3_blind_spots_respects_sync_classes() {
    let text = "\
.entry bs_probe
    LOP3.LUT P5, R4, R31, 0xff, RZ, 0xc0, !PT ;
    UISETP.GE.AND UP0, UPT, UR4, 0x40, UPT ;
    VOTEU.ANY UP1, P5 ;
    USETMAXREG.TRY_ALLOC.CTAPOOL UP2, 0x90 ;
    MOV R26, R2 ;
    MOV R27, R3 ;
    STG.E.128 desc[UR8][R26.64], R8 ;
    EXIT ;
.endentry
";
    let insns = parse_sass_file_str_strict(text).unwrap().kernels[0].instructions.clone();

    // Without sync_classes: all 5 blind spots reported.
    let b_off = sync_class::with_enabled(false, || dep_stall::blind_spots(&insns));
    assert_eq!(b_off.len(), 5, "without sync_classes expected 5 blind spots: {b_off:?}");

    // With sync_classes=true: all 5 are actively tracked -> 0 blind spots!
    let b_on = sync_class::with_enabled(true, || dep_stall::blind_spots(&insns));
    assert!(b_on.is_empty(), "with sync_classes=true expected 0 blind spots: {b_on:?}");

    // Genuine flow-graph blind spot (BRA.DIV) is STILL reported even with sync_classes=true!
    let div_insns = parse_sass_file_str_strict(".entry d\nL_0:\n    BRA.DIV UR4, L_0 ;\n    EXIT ;\n.endentry\n")
        .unwrap()
        .kernels[0]
        .instructions
        .clone();
    let b_div = sync_class::with_enabled(true, || dep_stall::blind_spots(&div_insns));
    assert_eq!(b_div.len(), 1, "BRA.DIV must stay reported as blind: {b_div:?}");
}

#[test]
fn fix3_and_fix4_b300_silicon_floors_and_sts64_resource_split() {
    let (table, index, _dt) = load_sm103a();

    // 1. UISETP -> @UP0 SYNCS.EXCH.64: S10 caught (below_cell, need=11), S11 clean!
    let mk_syncs = |stall: u8| {
        format!(
            ".entry k_uisetp_syncs\n    .reg R0-R7\n    .param u64 io\n    \
             [B------:R-:W-:Y:S{stall:02}] UISETP.LT.AND UP0, UPT, UR6, 0x6, UPT ;\n    \
             [B------:R-:W2:Y:S01] @UP0 SYNCS.EXCH.64 URZ, [UR7+0x100], UR10 ;\n    \
             [B--2---:R-:W-:Y:S05] EXIT ;\n.endentry\n"
        )
    };
    let rep10 = legality_sm103a(&table, &index, &mk_syncs(10), true);
    assert_eq!(rep10["dep"]["below_cell"], 1, "UISETP->@UP0 SYNCS at S10 must be below_cell: {rep10}");
    let rep11 = legality_sm103a(&table, &index, &mk_syncs(11), true);
    assert_eq!(rep11["dep"]["below_cell"], 0, "UISETP->@UP0 SYNCS at S11 must be clean: {rep11}");

    // 2. F2FP.BF16.F32.PACK_AB R7 -> STTM.x32 tmem[UR13], R4 (both sync_classes=true and false!):
    //    S01 caught (below_cell, need=4), S04 clean!
    let mk_sttm = |stall: u8| {
        format!(
            ".entry k_f2fp_sttm\n    .reg R0-R47\n    .param u64 io\n    \
             [B------:R-:W-:-:S{stall:02}] F2FP.BF16.F32.PACK_AB R7, R40, R41 ;\n    \
             [B------:R1:W-:Y:S01] STTM.x32 tmem[UR13], R4 ;\n    \
             [B-1----:R-:W-:Y:S05] EXIT ;\n.endentry\n"
        )
    };
    for sc in [true, false] {
        let r1 = legality_sm103a(&table, &index, &mk_sttm(1), sc);
        assert_eq!(r1["dep"]["below_cell"], 1, "F2FP.PACK->STTM.x32 S01 (sync_classes={sc}): {r1}");
        let r4 = legality_sm103a(&table, &index, &mk_sttm(4), sc);
        assert_eq!(r4["dep"]["below_cell"], 0, "F2FP.PACK->STTM.x32 S04 (sync_classes={sc}): {r4}");
    }

    // 3. LOP3 -> STS (a0 and r1): S02 caught (below_cell, need=3), S03 clean!
    //    Meanwhile LOP3 -> STS.128 (a0) still enforces >= 5 (K4L3-e30-sts128 guardrail).
    let mk_lop3_sts = |stall: u8, store: &str| {
        format!(
            ".entry k_lop3_sts\n    .reg R0-R31\n    .param u64 io\n    \
             [B------:R-:W-:Y:S{stall:02}] LOP3.LUT R8, R9, 0x90, RZ, 0x3c, !PT ;\n    \
             [B------:R0:W-:Y:S01] {store} ;\n    \
             [B0-----:R-:W-:Y:S05] EXIT ;\n.endentry\n"
        )
    };
    let r_a0_s2 = legality_sm103a(&table, &index, &mk_lop3_sts(2, "STS [R8+UR32], R16"), true);
    assert_eq!(r_a0_s2["dep"]["below_cell"], 1, "LOP3->STS a0 S02 must fail: {r_a0_s2}");
    let r_a0_s3 = legality_sm103a(&table, &index, &mk_lop3_sts(3, "STS [R8+UR32], R16"), true);
    assert_eq!(r_a0_s3["dep"]["below_cell"], 0, "LOP3->STS a0 S03 must pass: {r_a0_s3}");
    let r_r1_s2 = legality_sm103a(&table, &index, &mk_lop3_sts(2, "STS [R16+UR32], R8"), true);
    assert_eq!(r_r1_s2["dep"]["below_cell"], 1, "LOP3->STS r1 S02 must fail: {r_r1_s2}");
    let r_r1_s3 = legality_sm103a(&table, &index, &mk_lop3_sts(3, "STS [R16+UR32], R8"), true);
    assert_eq!(r_r1_s3["dep"]["below_cell"], 0, "LOP3->STS r1 S03 must pass: {r_r1_s3}");
    let r_128_s4 = legality_sm103a(&table, &index, &mk_lop3_sts(4, "STS.128 [R8+UR32], R16"), true);
    assert_eq!(r_128_s4["dep"]["below_cell"], 1, "LOP3->STS.128 a0 S04 must still fail (need 5): {r_128_s4}");

    // 4. UIADD3 UR -> BAR.SYNC.DEFER_BLOCKING -> LDTM / UTMASTG.3D: S01 + S06 = 7 caught (need=9),
    //    S01 + S08 = 9 clean!
    for (label, ur, consumer) in [
        ("LDTM", "UR7", "LDTM.16dp256bit.x4 R16, tmem[UR7]"),
        ("UTMASTG.3D", "UR34", "@UP2 UTMASTG.3D [UR32], [UR26]"),
    ] {
        let mk_bar = |bar_stall: u8| {
            format!(
                ".entry k_bar_defer\n    .reg R0-R31\n    .param u64 io\n    \
                 [B------:R-:W-:Y:S01] UIADD3 {ur}, UPT, UPT, {ur}, 0x20, URZ ;\n    \
                 [B------:R-:W-:Y:S{bar_stall:02}] BAR.SYNC.DEFER_BLOCKING 0x0, 0x80 ;\n    \
                 [B------:R-:W0:Y:S01] {consumer} ;\n    \
                 [B0-----:R-:W-:Y:S05] EXIT ;\n.endentry\n"
            )
        };
        let bad = legality_sm103a(&table, &index, &mk_bar(6), true);
        assert_eq!(
            bad["dep"]["below_cell"], 1,
            "UIADD3 -> BAR.SYNC.DEFER_BLOCKING (S06) -> {label} (7 < 9) must fail: {bad}"
        );
        let ok = legality_sm103a(&table, &index, &mk_bar(8), true);
        assert_eq!(
            ok["dep"]["below_cell"], 0,
            "UIADD3 -> BAR.SYNC.DEFER_BLOCKING (S08) -> {label} (9 >= 9) must pass: {ok}"
        );
    }

    // 5. STS.64 -> STS.64 at S02 has 0 resource findings; STS.128 -> STS.128 at S02 triggers below_resource!
    let sts64_sass = "\
.entry k_sts64
    .reg R0-R31
    .param u64 io
    [B------:R-:W-:Y:S02] STS.64 [R4+0x0], R8 ;
    [B------:R-:W-:Y:S02] STS.64 [R4+0x10], R10 ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let r64 = legality_sm103a(&table, &index, sts64_sass, true);
    assert_eq!(r64["dep"]["below_resource"], 0, "STS.64 at S02 must have 0 below_resource: {r64}");

    let sts128_sass = "\
.entry k_sts128
    .reg R0-R31
    .param u64 io
    [B------:R-:W-:Y:S02] STS.128 [R4+0x0], R8 ;
    [B------:R-:W-:Y:S02] STS.128 [R4+0x10], R12 ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let r128 = legality_sm103a(&table, &index, sts128_sass, true);
    assert_eq!(r128["dep"]["below_resource"], 1, "STS.128 at S02 must still trigger below_resource: {r128}");
}

// ─────────────────────────── Fix 5: legality::compare index-shift tolerance ───────────────────────────

#[test]
fn fix5_legality_diff_tolerates_shifted_preexisting_and_fails_closed_on_real_regressions() {
    let mk_report = |dep_findings: serde_json::Value, reuse_findings: serde_json::Value| {
        json!({
            "schema": legality::SCHEMA,
            "kernel": "k_shift",
            "instructions": 100,
            "sync_classes": true,
            "scoreboard": { "findings": [] },
            "flow": { "findings": [] },
            "store_paths": { "findings": [] },
            "dep": {
                "table": "sm_103a",
                "findings": dep_findings,
            },
            "reuse": {
                "findings": reuse_findings,
            }
        })
    };

    let seed = mk_report(
        json!([{
            "kind": "raw",
            "defaulted": true,
            "producer": 40,
            "consumer": 43,
            "have": 4,
            "need": 5,
            "text": "[40] [B------:R-:W-:Y:S02] MOV R4, R5 ; -> [43] [B------:R-:W-:Y:S01] IADD3 R6, PT, PT, R4, R5, RZ ; (raw R4): distance 4 < 5 (default: no cell for the pair)"
        }]),
        json!([{
            "flagged": 50,
            "writer": 51,
            "reader": 52,
            "register": "R8",
            "slot": "A",
            "path": "fall-through",
            "distance": 2,
            "flagged_text": "[B------:R-:W-:Y:S01] FFMA R10, R8.reuse, R9, R10 ;",
            "writer_text": "[B------:R-:W-:Y:S01] MOV R8, R12 ;",
            "reader_text": "[B------:R-:W-:Y:S01] FFMA R11, R8, R9, R11 ;"
        }]),
    );

    // 1. Interior block shifted by +3 slots (same distances & texts) -> CLEAN!
    let cand_shifted_ok = mk_report(
        json!([{
            "kind": "raw",
            "defaulted": true,
            "producer": 43,
            "consumer": 46,
            "have": 4,
            "need": 5,
            "text": "[43] [B------:R-:W-:Y:S02] MOV R4, R5 ; -> [46] [B------:R-:W-:Y:S01] IADD3 R6, PT, PT, R4, R5, RZ ; (raw R4): distance 4 < 5 (default: no cell for the pair)"
        }]),
        json!([{
            "flagged": 53,
            "writer": 54,
            "reader": 55,
            "register": "R8",
            "slot": "A",
            "path": "fall-through",
            "distance": 2,
            "flagged_text": "[B------:R-:W-:Y:S01] FFMA R10, R8.reuse, R9, R10 ;",
            "writer_text": "[B------:R-:W-:Y:S01] MOV R8, R12 ;",
            "reader_text": "[B------:R-:W-:Y:S01] FFMA R11, R8, R9, R11 ;"
        }]),
    );
    let d_ok = legality::compare(&seed, &cand_shifted_ok);
    assert!(d_ok.is_clean(), "rigidly shifted pre-existing warnings must be clean: {d_ok:?}");

    // 2. Shifted by +3 slots AND distance worsened (4 -> 3) -> WORSE (`closer`)!
    let cand_shifted_closer = mk_report(
        json!([{
            "kind": "raw",
            "defaulted": true,
            "producer": 43,
            "consumer": 46,
            "have": 3,
            "need": 5,
            "text": "[43] [B------:R-:W-:Y:S01] MOV R4, R5 ; -> [46] [B------:R-:W-:Y:S01] IADD3 R6, PT, PT, R4, R5, RZ ; (raw R4): distance 3 < 5 (default: no cell for the pair)"
        }]),
        json!([]),
    );
    let d_closer = legality::compare(&seed, &cand_shifted_closer);
    assert!(!d_closer.is_clean(), "worsened distance at shifted index must fail");
    assert_eq!(d_closer.closer.len(), 1);
    assert_eq!(d_closer.closer[0].seed, Some(4));
    assert_eq!(d_closer.closer[0].candidate, Some(3));

    // 3. Duplicate violation (original [40]->[43] still present + brand-new [43]->[46]) -> WORSE (`new`)!
    let cand_dup = mk_report(
        json!([
            {
                "kind": "raw",
                "defaulted": true,
                "producer": 40,
                "consumer": 43,
                "have": 4,
                "need": 5,
                "text": "[40] [B------:R-:W-:Y:S02] MOV R4, R5 ; -> [43] [B------:R-:W-:Y:S01] IADD3 R6, PT, PT, R4, R5, RZ ; (raw R4): distance 4 < 5 (default: no cell for the pair)"
            },
            {
                "kind": "raw",
                "defaulted": true,
                "producer": 43,
                "consumer": 46,
                "have": 4,
                "need": 5,
                "text": "[43] [B------:R-:W-:Y:S02] MOV R4, R5 ; -> [46] [B------:R-:W-:Y:S01] IADD3 R6, PT, PT, R4, R5, RZ ; (raw R4): distance 4 < 5 (default: no cell for the pair)"
            }
        ]),
        json!([]),
    );
    let d_dup = legality::compare(&seed, &cand_dup);
    assert!(!d_dup.is_clean(), "duplicated violation must NOT reuse already-matched seed entry");
    assert_eq!(d_dup.new.len(), 1);

    // 4. Different instruction / register at shifted index -> WORSE (`new`)!
    let cand_diff_reg = mk_report(
        json!([{
            "kind": "raw",
            "defaulted": true,
            "producer": 43,
            "consumer": 46,
            "have": 4,
            "need": 5,
            "text": "[43] [B------:R-:W-:Y:S02] MOV R9, R5 ; -> [46] [B------:R-:W-:Y:S01] IADD3 R6, PT, PT, R9, R5, RZ ; (raw R9): distance 4 < 5 (default: no cell for the pair)"
        }]),
        json!([]),
    );
    let d_diff = legality::compare(&seed, &cand_diff_reg);
    assert!(!d_diff.is_clean(), "different register violation must fail as new");
    assert_eq!(d_diff.new.len(), 1);
}

// ─────────────────────────── Fix 6: roundtrip-strict --kernel & host ELF hint ───────────────────────────

#[test]
fn fix6_roundtrip_strict_kernel_filter_and_host_elf_hint() {
    let (table, _, _) = load_sm103a();
    let multi_sass = "\
.entry k_alpha_gemm
    .reg R0-R7
    .param ptr out
    [B------:R-:W-:Y:S01] IADD3 R2, PT, PT, R0, 0x1, RZ ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry

.entry k_beta_epilogue
    .reg R0-R7
    .param ptr out
    [B------:R-:W-:Y:S01] MOV R4, 0x2 ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let opts = AsmOptions {
        template_bytes: None,
        eiattr_bytes: None,
        only_kernel: None,
        mercury_stub: None,
        allow_regcount_change: false,
        allow_stale_metadata: false,
        relocate_metadata: false,
        driver_abi: 13,
        verbose: false,
        output_label: None,
    };
    let cubin = pipeline::assemble_directive_to_bytes(&table, multi_sass, &opts)
        .expect("assemble 2-kernel cubin")
        .cubin_bytes;

    let dir = std::env::temp_dir().join(format!(
        "b300_fix6_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cubin_path = dir.join("multi.cubin");
    let rebuilt_dir = dir.join("rebuilt");
    std::fs::write(&cubin_path, &cubin).unwrap();

    // 1. --kernel k_alpha_gemm audits exactly 1 section and rebuilds byte-identical ELF!
    let (ok, log) = cubit_cli(&[
        "roundtrip-strict",
        "-t",
        ISA_SM103A,
        "--kernel",
        "k_alpha",
        "--rebuilt-dir",
        rebuilt_dir.to_str().unwrap(),
        cubin_path.to_str().unwrap(),
    ]);
    assert!(ok, "roundtrip-strict --kernel k_alpha failed:\n{log}");
    assert!(log.contains("1 sections,"), "expected exactly 1 filtered section:\n{log}");

    // 2. --kernel nonexistent fails closed (0 matched sections)!
    let (ok_miss, log_miss) = cubit_cli(&[
        "roundtrip-strict",
        "-t",
        ISA_SM103A,
        "--kernel",
        "__no_such_kernel__",
        cubin_path.to_str().unwrap(),
    ]);
    assert!(!ok_miss, "unmatched --kernel must fail closed:\n{log_miss}");
    assert!(log_miss.contains("matched 0"), "expected 'matched 0' diagnostic:\n{log_miss}");

    // 3. Passing an x86_64 host ELF (.so) returns a helpful EM_CUDA / extract hint!
    let mut host_elf = vec![0u8; 64];
    host_elf[0..4].copy_from_slice(b"\x7fELF");
    host_elf[4] = 2; // ELFCLASS64
    host_elf[5] = 1; // ELFDATA2LSB
    host_elf[6] = 1; // EV_CURRENT
    host_elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (.so)
    host_elf[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // EM_X86_64
    host_elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    host_elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    let err = roundtrip_audit::validate_cubin_header(&host_elf, &table)
        .expect_err("host x86_64 ELF must be rejected");
    let emsg = format!("{err:#}");
    assert!(emsg.contains("EM_CUDA") && emsg.contains("x86_64 host ELF"), "unexpected error: {emsg}");

    let _ = std::fs::remove_dir_all(&dir);
}
