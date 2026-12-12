//! Commit 1 (`A111`) red-first soundness tests:
//! - `CR16-P0b`: `wait_drained::apply` never elides a wait bit shared by uniform + vector write
//!   pipes, while avoiding forced cross-pipe pre-issue self-drains on `sb_share` overflow
//! - `ISETP.*.S64` / `ISETP.*.U64` guard-role 14-cycle silicon floor (`role == "g" | "gc"`)
//! - `LDCU.256` (`0xdac`) SM120 fail-closed encode guard (decode intact for RE; `sm121a` unaffected)

use cubit::{
    cfg_flow::Cfg,
    decoder::DecodeIndex,
    dep_stall::{self, DepLatTable},
    encoder::encode_instruction,
    ir::Instruction,
    sched_config::{with_config, SchedConfig},
    scheduling_pass::reallocate_barriers,
    table::IsaTable,
    wait_drained::{self, Drained, Written},
};
use std::path::Path;

fn parse_body(body: &str) -> Vec<Instruction> {
    let src = format!(".entry t\n    .reg R0-R63\n    .param u64 io\n{body}.endentry\n");
    let mut insns = cubit::sass_file::parse_sass_file_str_strict(&src)
        .expect("valid sass kernel")
        .kernels[0]
        .instructions
        .clone();
    for ins in &mut insns {
        ins.hand_sched = false;
    }
    insns
}

/// Reproduces the live-silicon Xid 31 overflow pattern (`L_50f0` `@1295 LDC.64 R6`,
/// `@1296 LDCU UR10`, `@1299 ISETP`, `@1300 ISETP.NE.S64.AND`, `@1301 @!P0 BRA`) when all 6
/// scoreboards are occupied by in-flight vector loads (`busy=111111`) under `CUBIT_SM120_PRESET=1`
/// + `CUBIT_WAIT_DRAINED=paths`:
/// - `CR16-P0b` (`wait_drained::apply`) MUST preserve the vector consumer's wait on `wb_ldc`;
/// - `reallocate_barriers` MUST NOT emit a forced cross-pipe self-drain wait on `LDCU` or `LDC.64`.
#[test]
fn cr16_p0_ldc64_ldcu_overflow_keeps_consumer_wait_without_self_drain() {
    let table = IsaTable::load(Path::new("tables/sm120.json")).unwrap();
    let body = "\
    LDG.E R10, desc[UR6][R2.64] ;
    LDG.E R12, desc[UR6][R4.64] ;
    LDG.E R14, desc[UR6][R8.64] ;
    LDG.E R16, desc[UR6][R18.64] ;
    LDG.E R20, desc[UR6][R22.64] ;
    LDG.E R24, desc[UR6][R26.64] ;
    LDC.64 R6, c[0x0][0x3a8] ;
    LDCU UR10, c[0x0][0x3d4] ;
    IADD3 R32, R32, 0x1, RZ ;
    IADD3 R33, R33, 0x1, RZ ;
    ISETP.GE.AND P2, PT, R32, UR10, PT ;
    ISETP.NE.S64.AND P0, PT, R6, RZ, PT ;
    @!P0 BRA L_done ;
    IMAD.WIDE R2, R32, 0x4, R6 ;
    LDG.E R0, desc[UR6][R2.64] ;
L_done:
    IADD3 R40, R10, R12, R14 ;
    IADD3 R41, R16, R20, R24 ;
    IADD3 R42, R40, R41, R0 ;
    EXIT ;
";
    let mut insns = parse_body(body);
    let cfg = SchedConfig {
        sync_classes: Some(true),
        wait_policy: Some(true),
        sb_share: Some(true),
        sb_kind: Some("wide".to_string()),
        wait_drained: Some("paths".to_string()),
        sm120_preset: Some("1".to_string()),
        ..Default::default()
    };

    with_config(&cfg, || {
        reallocate_barriers(&mut insns, Some(&table));
    });

    let i_ldc = insns.iter().position(|x| x.opcode == "LDC").unwrap();
    let i_ldcu = insns.iter().position(|x| x.opcode == "LDCU").unwrap();
    let i_is2 = insns.iter().position(|x| x.opcode_full == "ISETP.NE.S64.AND").unwrap();

    let wb_ldc = insns[i_ldc].ctrl.write_bar;
    let wb_ldcu = insns[i_ldcu].ctrl.write_bar;
    assert!(wb_ldc < 6, "LDC.64 must have a write barrier");
    assert!(wb_ldcu < 6, "LDCU must have a write barrier");

    // No forced cross-pipe pre-issue self-drain on LDCU or LDC.64.
    assert_eq!(
        insns[i_ldcu].ctrl.wait_mask, 0,
        "LDCU must not emit a forced cross-pipe pre-issue drain (mask={:#04x})",
        insns[i_ldcu].ctrl.wait_mask
    );
    assert_eq!(
        insns[i_ldc].ctrl.wait_mask, 0,
        "LDC.64 must not emit a forced cross-pipe pre-issue drain (mask={:#04x})",
        insns[i_ldc].ctrl.wait_mask
    );
    // CR16-P0b preserves the vector consumer's wait on wb_ldc even when LDC.64 and LDCU share a scoreboard.
    assert_ne!(
        insns[i_is2].ctrl.wait_mask & (1u8 << wb_ldc),
        0,
        "CR16-P0b: ISETP.NE.S64.AND must still wait W{wb_ldc} (mask={:#04x})",
        insns[i_is2].ctrl.wait_mask
    );
}

/// Direct `wait_drained::apply` test (`CR16-P0b`): if a vector write barrier (`LDC.64`) and a
/// uniform write barrier (`LDCU`) share scoreboard `W1` and an earlier uniform consumer waits
/// `[B-1----]`, `wait_drained=paths` MUST NOT elide `[B-1----]` on the vector consumer.
#[test]
fn cr16_p0b_wait_drained_preserves_wait_across_cross_pipe_wb() {
    let body = "\
    [B------:R-:W1:Y:S01] LDC.64 R6, c[0x0][0x3a8] ;
    [B------:R-:W1:Y:S01] LDCU UR10, c[0x0][0x3d4] ;
    [B------:R-:W-:Y:S01] IADD3 R32, R32, 0x1, RZ ;
    [B-1----:R-:W-:Y:S01] ISETP.GE.AND P2, PT, R32, UR10, PT ;
    [B-1----:R-:W-:-:S14] ISETP.NE.S64.AND P0, PT, R6, RZ, PT ;
    [B------:R-:W-:Y:S05] @!P0 BRA L_done ;
    [B------:R-:W-:Y:S01] IMAD.WIDE R2, R32, 0x4, R6 ;
L_done:
    [B------:R-:W-:Y:S05] EXIT ;
";
    let src = format!(".entry t\n    .reg R0-R63\n    .param u64 io\n{body}.endentry\n");
    let mut insns = cubit::sass_file::parse_sass_file_str_strict(&src)
        .expect("valid sass kernel")
        .kernels[0]
        .instructions
        .clone();
    insns[3].hand_sched = false;
    insns[4].hand_sched = false;
    let c = Cfg::build(&insns);
    let written = vec![
        Written { word: 3, sb: 1, setters: vec![1] },
        Written { word: 4, sb: 1, setters: vec![0] },
    ];
    let _out = wait_drained::apply(&mut insns, &c, &written, Drained::Paths);
    assert_ne!(
        insns[4].ctrl.wait_mask & (1u8 << 1),
        0,
        "CR16-P0b: wait_drained=paths must NOT drop [B-1----] on vector consumer ISETP.NE.S64.AND when W1 mixes LDC.64 (vector) and LDCU (uniform)"
    );
}

/// `B2b` (`CR16-P0b` dominance/liveness scoping):
/// - Case A: when prologue `LDCU` (uniform) and `LDG` (vector) share `W4` and are drained by
///   dominating same-pipe waits (`U` and `V`) before entering a K-loop, subsequent K-loop uses of
///   those already-drained uniform/vector regs MUST elide redundant `B4` waits (avoiding 400-cycle
///   K-loop DRAM stalls), while the first vector wait behind a uniform-only wait STILL stays kept.
/// - Case B: when prologue `LDCU` (`W5`) and K-loop `LDG` (`W5`) NEVER fly together dynamically
///   (loop-entry `STS` drains `W5` before `LDG`, and the two only meet at a post-loop CFG join via
///   a loop-skip branch), `wait_drained=paths` MUST elide the K-loop consumer's `B5` wait on the
///   already-drained prologue `UR` while keeping the epilogue join's `B5` wait.
#[test]
fn cr16_p0b_wait_drained_elides_after_dominating_same_pipe_drain_and_loop_reuse() {
    // Case A: prologue mixed W4 drained by dominating U wait (@3) & V wait (@4), then K-loop W4.
    let body_a = "\
    [B------:R-:W4:Y:S01] LDCU UR10, c[0x0][0x380] ;
    [B------:R-:W4:Y:S01] LDCU UR12, c[0x0][0x388] ;
    [B------:R-:W4:Y:S01] LDG.E R10, desc[UR6][R2.64] ;
    [B----4-:R-:W-:Y:S01] UIADD3 UR4, UPT, UPT, UR10, 0x1, URZ ;
    [B----4-:R-:W-:Y:S01] IADD3 R11, PT, PT, R10, 0x1, RZ ;
L_loop:
    [B------:R-:W4:Y:S01] LDG.E R20, desc[UR6][R4.64] ;
    [B----4-:R-:W-:Y:S01] IMAD.WIDE R22, R11, UR12, R22 ;
    [B----4-:R-:W-:Y:S01] IADD3 R24, PT, PT, R20, 0x1, RZ ;
    [B----4-:R-:W-:Y:S01] IADD3 R25, PT, PT, R20, 0x2, RZ ;
    [B------:R-:W-:Y:S01] IADD3 R8, PT, PT, R8, -0x1, RZ ;
    [B------:R-:W-:Y:S01] ISETP.NE.AND P0, PT, R8, RZ, PT ;
    [B------:R-:W-:Y:S05] @P0 BRA L_loop ;
    [B------:R-:W-:Y:S05] EXIT ;
";
    let src_a = format!(".entry t_a\n    .reg R0-R63\n    .param u64 io\n{body_a}.endentry\n");
    let mut insns_a = cubit::sass_file::parse_sass_file_str_strict(&src_a)
        .expect("valid sass kernel")
        .kernels[0]
        .instructions
        .clone();
    for idx in [3usize, 4, 6, 7, 8] {
        insns_a[idx].hand_sched = false;
    }
    let cfg_a = Cfg::build(&insns_a);
    let written_a = vec![
        Written { word: 3, sb: 4, setters: vec![0] },
        Written { word: 4, sb: 4, setters: vec![2] },
        Written { word: 6, sb: 4, setters: vec![1] },
        Written { word: 7, sb: 4, setters: vec![5] },
        Written { word: 8, sb: 4, setters: vec![5] },
    ];
    let _ = wait_drained::apply(&mut insns_a, &cfg_a, &written_a, Drained::Paths);
    assert_ne!(
        insns_a[3].ctrl.wait_mask & (1u8 << 4),
        0,
        "first prologue U consumer @3 must keep B4"
    );
    assert_ne!(
        insns_a[4].ctrl.wait_mask & (1u8 << 4),
        0,
        "CR16-P0b: first V consumer @4 behind U-only wait @3 on mixed W4 must STILL keep B4"
    );
    assert_eq!(
        insns_a[6].ctrl.wait_mask & (1u8 << 4),
        0,
        "B2b: K-loop U consumer @6 (UR12 already drained by dominating U wait @3) must ELIDE B4"
    );
    assert_ne!(
        insns_a[7].ctrl.wait_mask & (1u8 << 4),
        0,
        "first K-loop V consumer @7 must keep B4"
    );
    assert_eq!(
        insns_a[8].ctrl.wait_mask & (1u8 << 4),
        0,
        "B2b: second K-loop V consumer @8 behind dominating V wait @7 must ELIDE B4"
    );

    // Case B: disjoint prologue LDCU W5 and K-loop LDG W5 meeting only at post-loop CFG join.
    let body_b = "\
    [B------:R-:W5:Y:S01] LDCU UR20, c[0x0][0x3e0] ;
    [B------:R-:W-:Y:S05] @!P2 BRA L_after ;
L_loop:
    [B-----5:R-:W-:Y:S01] STS.128 [R8], R16 ;
    [B------:R-:W5:Y:S01] LDG.E.128 R16, desc[UR10][R24.64] ;
    [B------:R-:W-:Y:S05] @P5 BRA L_after ;
    [B-----5:R-:W-:Y:S01] MOV R27, UR20 ;
    [B-----5:R-:W-:Y:S01] MOV R28, R16 ;
    [B------:R-:W-:Y:S05] @P4 BRA L_loop ;
L_after:
    [B-----5:R-:W-:Y:S01] MOV R30, UR20 ;
    [B------:R-:W-:Y:S05] EXIT ;
";
    let src_b = format!(".entry t_b\n    .reg R0-R63\n    .param u64 io\n{body_b}.endentry\n");
    let mut insns_b = cubit::sass_file::parse_sass_file_str_strict(&src_b)
        .expect("valid sass kernel")
        .kernels[0]
        .instructions
        .clone();
    for idx in [2usize, 5, 6, 8] {
        insns_b[idx].hand_sched = false;
    }
    let cfg_b = Cfg::build(&insns_b);
    let written_b = vec![
        Written { word: 2, sb: 5, setters: vec![3] },
        Written { word: 5, sb: 5, setters: vec![0] },
        Written { word: 6, sb: 5, setters: vec![3] },
        Written { word: 8, sb: 5, setters: vec![0] },
    ];
    let _ = wait_drained::apply(&mut insns_b, &cfg_b, &written_b, Drained::Paths);
    assert_ne!(
        insns_b[2].ctrl.wait_mask & (1u8 << 5),
        0,
        "loop-entry STS @2 must keep B5 for back-edge LDG @3"
    );
    assert_eq!(
        insns_b[5].ctrl.wait_mask & (1u8 << 5),
        0,
        "B2b: K-loop MOV R27, UR20 @5 (UR20 already drained at @2 with zero co-in-flight V ops) must ELIDE B5"
    );
    assert_ne!(
        insns_b[6].ctrl.wait_mask & (1u8 << 5),
        0,
        "K-loop MOV R28, R16 @6 must keep B5 for LDG @3"
    );
    assert_ne!(
        insns_b[8].ctrl.wait_mask & (1u8 << 5),
        0,
        "epilogue join MOV R30, UR20 @8 must keep B5 for the loop-skip path"
    );
}

/// 64-bit integer predicate compares (`ISETP.*.S64` / `ISETP.*.U64`) require a 14-cycle silicon
/// floor before a predicated branch or guarded instruction (`role == "g" | "gc"`), while 32-bit
/// `ISETP` stays at 13 cycles.
#[test]
fn isetp_s64_u64_guard_floor_is_14_cycles_on_sm120() {
    let dt = DepLatTable::from_spec("sm120", 120).unwrap();

    for (op, expected) in [
        ("ISETP.NE.S64.AND P0, PT, R6, RZ, PT ;", 14u8),
        ("ISETP.LT.U64.AND P0, PT, R6, R8, PT ;", 14u8),
        ("ISETP.NE.AND P0, PT, R6, RZ, PT ;", 13u8),
    ] {
        let body = format!(
            "\
    {op}
    @!P0 BRA L_done ;
    MOV R2, 0x1 ;
L_done:
    EXIT ;
"
        );
        let mut insns = parse_body(&body);
        let _ = dep_stall::apply(&mut insns, &dt);
        assert_eq!(
            insns[0].ctrl.stall, expected,
            "{op} -> @!P0 BRA must schedule at S{expected:02}, got S{:02}",
            insns[0].ctrl.stall
        );
        let viol = dep_stall::check(&insns, &dt);
        assert!(viol.is_empty(), "{op} DEP_VERIFY must be clean: {viol:?}");
    }

    // Also verify non-branch instruction guard (`role == "g"`) gets >= 14 cycles for .S64.
    let mut g_insns = parse_body(
        "\
    ISETP.NE.S64.AND P0, PT, R6, RZ, PT ;
    @P0 MOV R2, 0x1 ;
    EXIT ;
",
    );
    let _ = dep_stall::apply(&mut g_insns, &dt);
    assert_eq!(
        g_insns[0].ctrl.stall, 14,
        "ISETP.NE.S64.AND -> @P0 MOV (role=g) must schedule at S14, got S{:02}",
        g_insns[0].ctrl.stall
    );
}

/// `LDCU.256` (`0xdac`) traps `CUDA_ERROR_ILLEGAL_INSTRUCTION (715) / Xid 13` on SM120 silicon.
/// Encoding for `sm120` MUST fail closed with a clear diagnostic naming `715` / `Xid 13` /
/// `LDCU.128`, while decode & print remain intact for RE and `sm121a` remains encodable.
#[test]
fn ldcu256_sm120_encode_fails_closed_while_decode_stays_intact() {
    let sm120 = IsaTable::load(Path::new("tables/sm120.json")).unwrap();
    let idx120 = DecodeIndex::build(&sm120);
    let sm121a = IsaTable::load(Path::new("tables/sm121a.json")).unwrap();

    let word: u128 = (0x000f_e200u128 << 96)
        | 0xdac
        | (7 << 12)
        | (2 << 16)
        | (4 << 24)
        | (6 << 32)
        | (8 << 72)
        | (1 << 91);

    // Decode & print remain 100% intact on SM120 for RE.
    let dec = idx120.decode(word, 0, &sm120).expect("SM120 decode of LDCU.256 must stay intact");
    assert_eq!(
        cubit::printer::to_sass_lossless(&dec),
        "LDCU.256 UR8, UR2, c[0x0][UR4], 0x6"
    );

    // Encode MUST fail closed on SM120.
    let parsed = cubit::parse_cuasm_line(
        "[B------:R-:W-:Y:S01] LDCU.256 UR8, UR2, c[0x0][UR4], 0x6 ;",
        0,
    )
    .unwrap();
    let err = encode_instruction(&parsed, &sm120)
        .expect_err("LDCU.256 encode on sm120 MUST fail closed (hardware Xid 13 / trap 715)");
    let msg = err.to_string();
    assert!(
        msg.contains("715") && msg.contains("Xid 13") && msg.contains("LDCU.128"),
        "LDCU.256 SM120 error message must cite 715, Xid 13, and LDCU.128: {msg}"
    );

    // SM121a stays encodable.
    let enc121 = encode_instruction(&parsed, &sm121a)
        .expect("sm121a LDCU.256 encode must stay allowed");
    assert_eq!(enc121 & ((1u128 << 96) - 1), word & ((1u128 << 96) - 1));
}
