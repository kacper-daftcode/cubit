//! `sm_103a` `cr15` `CR15-3a/b/c` sound-by-construction interleaved `LDG` + `STS` pipeline
//! allocation (outer-loop `LDC` pre-drain, unguarded self-drain SB handoff + secondary 3-load
//! `P0-4c` de-aliasing, straight-line `STS :R` coalescing onto `MEMBAR :R -> FENCE [B..b..]`)
//! regression tests (`A109`).

use std::collections::BTreeSet;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");
const CLEAN_DEP: &str = "DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default";

#[derive(Debug, Clone)]
struct Word {
    wait_mask: u8,
    rb: Option<u8>,
    wb: Option<u8>,
    text: String,
}

fn parse_bar(c: char) -> Option<u8> {
    c.to_digit(10).map(|d| d as u8)
}

fn parse_frozen(disasm: &str) -> Vec<Word> {
    let mut out = Vec::new();
    for line in disasm.lines() {
        let Some(s) = line.find("[B") else { continue };
        let Some(e) = line[s..].find(']') else { continue };
        let ctrl = &line[s + 1..s + e];
        let parts: Vec<&str> = ctrl.split(':').collect();
        if parts.len() != 5 {
            continue;
        }
        let mut wait_mask = 0u8;
        for ch in parts[0].chars().skip(1) {
            if let Some(b) = parse_bar(ch) {
                wait_mask |= 1 << b;
            }
        }
        let rb = parts[1].chars().nth(1).and_then(parse_bar);
        let wb = parts[2].chars().nth(1).and_then(parse_bar);
        let text = line[s + e + 1..].trim().to_string();
        out.push(Word { wait_mask, rb, wb, text });
    }
    out
}

fn run_mode_a(src_text: &str) -> (String, Vec<Word>, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm103a_cr15_kda_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, src_text).unwrap();
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_DEP_VERIFY", "100"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
    ];
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", "-t", ISA_SM103A, src.to_str().unwrap(), "-o", out.to_str().unwrap()])
        .env_clear()
        .envs(env)
        .output()
        .expect("run cubit asm");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "cubit asm failed:\n{log}");
    assert!(log.contains(CLEAN_DEP), "DEP_VERIFY failed:\n{log}");
    assert!(
        log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,"),
        "CUBIT_VERIFY_FLOW failed:\n{log}"
    );
    let d = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["disassemble", "-t", ISA_SM103A, "--frozen", out.to_str().unwrap()])
        .env_clear()
        .output()
        .expect("run cubit disasm");
    assert!(d.status.success(), "disasm failed: {}", String::from_utf8_lossy(&d.stderr));
    let frozen = String::from_utf8_lossy(&d.stdout).to_string();
    let words = parse_frozen(&frozen);
    let _ = std::fs::remove_dir_all(&dir);
    (frozen, words, log)
}

#[test]
fn sm103a_cr15_3a_outer_loop_ldc_predrains_before_inner_loop() {
    // Outer loop issues unguarded LDC R40 before inner loop L_inner and consumes R40 after L_inner.
    // CR15-3a must pre-drain LDC at an unguarded pre-header instruction before L_inner so LDC's
    // scoreboard is NOT pinned across L_inner, while keeping outer-loop LDG un-drained before L_inner.
    let src = "\
.entry sm103a_cr15_3a_probe
    .reg R0-R63
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R60, 0x4 ;
L_outer:
    LDC R40, c[0x0][0x380] ;
    LDG.E R42, desc[UR6][R56.64+0x40] ;
    MOV R61, 0x8 ;
    IADD3 R58, PT, PT, R60, 0x1, RZ ;
L_inner:
    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;
    LDG.E.128 R8, desc[UR6][R56.64+0x100] ;
    IADD3 R50, PT, PT, R4, R8, RZ ;
    IADD3 R61, PT, PT, R61, -0x1, RZ ;
    ISETP.NE.U32.AND P1, PT, R61, RZ, PT ;
    @P1 BRA L_inner ;
    IADD3 R51, PT, PT, R50, R40, R42 ;
    STG.E desc[UR6][R56.64], R51 ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R60, RZ, PT ;
    @P0 BRA L_outer ;
    EXIT ;
.endentry
";
    let (frozen, words, _) = run_mode_a(src);
    let ldc_i = words.iter().position(|w| w.text.starts_with("LDC R40,")).unwrap();
    let ldg_outer_i = words.iter().position(|w| w.text.starts_with("LDG.E R42,")).unwrap();
    let inner_start = words.iter().position(|w| w.text.starts_with("LDG.E.128 R4,")).unwrap();
    let ldc_wb = words[ldc_i].wb.expect("LDC R40 must have :W");
    let ldg_wb = words[ldg_outer_i].wb.expect("outer LDG R42 must have :W");

    assert!(
        ((ldc_i + 1)..inner_start).any(|k| (words[k].wait_mask & (1 << ldc_wb)) != 0),
        "CR15-3a: outer-loop LDC R40 (W{ldc_wb}) must pre-drain before inner loop:\n{frozen}"
    );
    assert!(
        !((ldg_outer_i + 1)..inner_start).any(|k| (words[k].wait_mask & (1 << ldg_wb)) != 0),
        "CR15-3a: outer-loop LDG R42 (W{ldg_wb}) must NOT pre-drain before inner loop:\n{frozen}"
    );
}

#[test]
fn sm103a_cr15_3b_self_drain_handoff_and_secondary_ldg_wave_p04c() {
    // Interleaved 2-wave KDA producer loop:
    //  Wave 1: 3x LDG.E.128 -> 3x STS.128 (waiting on Wave-1 LDGs)
    //  Wave 2: 3x LDG.E.128 (reusing Wave-1's registers right after STS!) -> 3x STS.128
    // CR15-3b must allow self-drain handoff on STS/LDG and de-alias the 3-load Wave-2 LDG burst
    // across 3 distinct scoreboards (zero aliasing between the 3 secondary loads).
    let src = "\
.entry sm103a_cr15_3b_probe
    .reg R0-R79
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R60, 0x4 ;
    MOV R62, 0x0 ;
L_kloop:
    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;
    LDG.E.128 R8, desc[UR6][R56.64+0x100] ;
    LDG.E.128 R12, desc[UR6][R56.64+0x200] ;
    LDG.E.128 R16, desc[UR6][R56.64+0x300] ;
    LDG.E.128 R20, desc[UR6][R56.64+0x400] ;
    LDG.E.128 R24, desc[UR6][R56.64+0x500] ;
    STS.128 [R62+0x0], R4 ;
    STS.128 [R62+0x100], R8 ;
    STS.128 [R62+0x200], R12 ;
    LDG.E.128 R4, desc[UR6][R56.64+0x600] ;
    LDG.E.128 R8, desc[UR6][R56.64+0x700] ;
    LDG.E.128 R12, desc[UR6][R56.64+0x800] ;
    IADD3 R64, PT, PT, R64, 0x1, RZ ;
    STS.128 [R62+0x300], R16 ;
    STS.128 [R62+0x400], R20 ;
    STS.128 [R62+0x500], R24 ;
    STS.128 [R62+0x600], R4 ;
    STS.128 [R62+0x700], R8 ;
    STS.128 [R62+0x800], R12 ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R60, RZ, PT ;
    @P0 BRA L_kloop ;
    EXIT ;
.endentry
";
    let (frozen, words, _) = run_mode_a(src);
    let wave2: Vec<&Word> = words
        .iter()
        .filter(|w| {
            w.text.contains("+0x600]")
                || w.text.contains("+0x700]")
                || w.text.contains("+0x800]")
        })
        .filter(|w| w.text.starts_with("LDG.E.128"))
        .collect();
    assert_eq!(wave2.len(), 3, "expected 3 wave-2 LDG.E.128:\n{frozen}");
    let wave2_sbs: BTreeSet<u8> = wave2.iter().filter_map(|w| w.wb).collect();
    assert_eq!(
        wave2_sbs.len(),
        3,
        "CR15-3b must de-alias secondary 3-load LDG wave onto 3 distinct SBs (got {wave2_sbs:?}):\n{frozen}"
    );
}

#[test]
fn sm103a_cr15_3c_sts_rb_coalesces_with_membar_fence_freeing_sb0() {
    // Full KDA wave-2 shape: 9x LDG -> 9x STS.128 (first 5 at m_idx-9..m_idx-5, last 4 at
    // m_idx-4..m_idx-1) -> MEMBAR.ALL.CTA -> FENCE.VIEW.ASYNC.S inside a K-loop (non-elide!).
    // CR15-3c must coalesce the early straight-line STS :R (>= 5 insns before MEMBAR) onto
    // MEMBAR's :R while preserving MEMBAR :R -> FENCE [B..b..] untouched and keeping the final 4
    // STS stores disjoint from MEMBAR's :R.
    let src = "\
.entry sm103a_cr15_3c_probe
    .reg R0-R79
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R60, 0x4 ;
    MOV R62, 0x0 ;
L_kloop:
    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;
    LDG.E.128 R8, desc[UR6][R56.64+0x100] ;
    LDG.E.128 R12, desc[UR6][R56.64+0x200] ;
    LDG.E.128 R16, desc[UR6][R56.64+0x300] ;
    LDG.E.128 R20, desc[UR6][R56.64+0x400] ;
    LDG.E.128 R24, desc[UR6][R56.64+0x500] ;
    LDG.E.128 R28, desc[UR6][R56.64+0x600] ;
    LDG.E.128 R32, desc[UR6][R56.64+0x700] ;
    LDG.E.128 R36, desc[UR6][R56.64+0x800] ;
    STS.128 [R62+0x0], R4 ;
    STS.128 [R62+0x100], R8 ;
    STS.128 [R62+0x200], R12 ;
    STS.128 [R62+0x300], R16 ;
    STS.128 [R62+0x400], R20 ;
    STS.128 [R62+0x500], R24 ;
    STS.128 [R62+0x600], R28 ;
    STS.128 [R62+0x700], R32 ;
    STS.128 [R62+0x800], R36 ;
    MEMBAR.ALL.CTA ;
    FENCE.VIEW.ASYNC.S ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R60, RZ, PT ;
    @P0 BRA L_kloop ;
    EXIT ;
.endentry
";
    let (frozen, words, _) = run_mode_a(src);
    let mb_i = words.iter().position(|w| w.text.starts_with("MEMBAR.ALL.CTA")).unwrap();
    let fn_i = mb_i + 1;
    assert!(words[fn_i].text.starts_with("FENCE.VIEW.ASYNC.S"));
    let mb_rb = words[mb_i].rb.expect("MEMBAR.ALL.CTA must keep its :R read barrier");
    assert_eq!(
        words[mb_i].wait_mask & (1 << mb_rb),
        0,
        "MEMBAR.ALL.CTA must NOT redundantly wait on its own coalesced R{mb_rb}:\n{frozen}"
    );
    assert!(
        (words[fn_i].wait_mask & (1 << mb_rb)) != 0,
        "FENCE.VIEW.ASYNC.S must still wait on MEMBAR's R{mb_rb}:\n{frozen}"
    );

    let sts_pcs: Vec<usize> = words
        .iter()
        .enumerate()
        .filter(|(_, w)| w.text.starts_with("STS.128"))
        .map(|(idx, _)| idx)
        .collect();
    assert_eq!(sts_pcs.len(), 9);
    // Early 5 STS (m_idx - s_u >= 5) coalesce onto MEMBAR's R{mb_rb}.
    for &idx in &sts_pcs[..5] {
        assert_eq!(
            words[idx].rb,
            Some(mb_rb),
            "CR15-3c: early straight-line STS @{} (dist {}) must coalesce onto MEMBAR R{mb_rb}:\n{frozen}",
            idx,
            mb_i - idx
        );
    }
    // Final 4 STS (m_idx - s_u <= 4) stay disjoint from MEMBAR's R{mb_rb} (BUG-5 preserved).
    for &idx in &sts_pcs[5..] {
        assert_ne!(
            words[idx].rb,
            Some(mb_rb),
            "CR15-3c: final 4 STS @{} (dist {}) must stay disjoint from MEMBAR R{mb_rb}:\n{frozen}",
            idx,
            mb_i - idx
        );
    }

    // Companion soundness check: an intervening CFG join between STS and MEMBAR blocks coalescing!
    let join_src = "\
.entry sm103a_cr15_3c_join_reject
    .reg R0-R79
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R60, 0x4 ;
    MOV R62, 0x0 ;
    ISETP.NE.U32.AND P2, PT, R60, RZ, PT ;
L_kloop:
    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;
    LDG.E.128 R8, desc[UR6][R56.64+0x100] ;
    LDG.E.128 R12, desc[UR6][R56.64+0x200] ;
    LDG.E.128 R16, desc[UR6][R56.64+0x300] ;
    LDG.E.128 R20, desc[UR6][R56.64+0x400] ;
    STS.128 [R62+0x0], R4 ;
    @P2 BRA L_join ;
    IADD3 R64, PT, PT, R64, 0x1, RZ ;
L_join:
    STS.128 [R62+0x100], R8 ;
    STS.128 [R62+0x200], R12 ;
    STS.128 [R62+0x300], R16 ;
    STS.128 [R62+0x400], R20 ;
    MEMBAR.ALL.CTA ;
    FENCE.VIEW.ASYNC.S ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R60, RZ, PT ;
    @P0 BRA L_kloop ;
    EXIT ;
.endentry
";
    let (jfrozen, jwords, _) = run_mode_a(join_src);
    let jmb = jwords.iter().position(|w| w.text.starts_with("MEMBAR.ALL.CTA")).unwrap();
    let jmb_rb = jwords[jmb].rb.expect("MEMBAR :R");
    let first_sts = jwords
        .iter()
        .position(|w| w.text.starts_with("STS.128") && w.text.ends_with(", R4 ;"))
        .unwrap_or_else(|| panic!("missing first STS R4:\n{jfrozen}"));
    assert_ne!(
        jwords[first_sts].rb,
        Some(jmb_rb),
        "CR15-3c must NOT coalesce STS across a CFG branch/join onto MEMBAR R{jmb_rb}:\n{jfrozen}"
    );
}

fn parse_recycle_stale(log: &str) -> usize {
    for line in log.lines() {
        if let Some(rest) = line.strip_prefix("CUBIT_VERIFY_FLOW:") {
            for part in rest.split(',') {
                let p = part.trim();
                if p.contains("recycle-stale") {
                    if let Some(num) = p.split_whitespace().next() {
                        return num.parse().unwrap();
                    }
                }
            }
        }
    }
    panic!("missing CUBIT_VERIFY_FLOW line in:\n{log}");
}

#[test]
fn sm103a_cr15_3a_3c_reject_unresolved_call_control_flow() {
    // CR15-3c: unresolved CALL.REL.NOINC between STS and MEMBAR->FENCE must block coalescing
    // even when Cfg::build emits fall-through succ[k] == [k + 1].
    let src_3c = "\
.entry sm103a_cr15_3c_call_guard
    .reg R0-R79
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R60, 0x4 ;
    MOV R62, 0x0 ;
L_kloop:
    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;
    LDG.E.128 R8, desc[UR6][R56.64+0x100] ;
    LDG.E.128 R12, desc[UR6][R56.64+0x200] ;
    LDG.E.128 R16, desc[UR6][R56.64+0x300] ;
    LDG.E.128 R20, desc[UR6][R56.64+0x400] ;
    STS.128 [R62+0x0], R4 ;
    CALL.REL.NOINC 0x4000 ;
    STS.128 [R62+0x100], R8 ;
    STS.128 [R62+0x200], R12 ;
    STS.128 [R62+0x300], R16 ;
    STS.128 [R62+0x400], R20 ;
    MEMBAR.ALL.CTA ;
    FENCE.VIEW.ASYNC.S ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R60, RZ, PT ;
    @P0 BRA L_kloop ;
    EXIT ;
.endentry
";
    let (fz3c, w3c, _) = run_mode_a(src_3c);
    let mb = w3c.iter().find(|w| w.text.starts_with("MEMBAR.ALL.CTA")).unwrap();
    let sts0 = w3c.iter().find(|w| w.text.starts_with("STS.128") && w.text.ends_with(", R4 ;")).unwrap();
    assert_ne!(
        sts0.rb, mb.rb,
        "CR15-3c must NOT coalesce STS R4 across unresolved CALL.REL.NOINC onto MEMBAR :R:\n{fz3c}"
    );

    // CR15-3a: unresolved CALL.REL.NOINC in outer-loop pre-header must block pre-drain across CALL.
    let src_3a = "\
.entry sm103a_cr15_3a_call_guard
    .reg R0-R63
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R60, 0x4 ;
L_outer:
    LDC R40, c[0x0][0x380] ;
    CALL.REL.NOINC 0x4000 ;
    MOV R61, 0x8 ;
    IADD3 R58, PT, PT, R60, 0x1, RZ ;
L_inner:
    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;
    IADD3 R50, PT, PT, R4, R58, RZ ;
    IADD3 R61, PT, PT, R61, -0x1, RZ ;
    ISETP.NE.U32.AND P1, PT, R61, RZ, PT ;
    @P1 BRA L_inner ;
    IADD3 R51, PT, PT, R50, R40, RZ ;
    STG.E desc[UR6][R56.64], R51 ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R60, RZ, PT ;
    @P0 BRA L_outer ;
    EXIT ;
.endentry
";
    let (fz3a, w3a, _) = run_mode_a(src_3a);
    let ldc_i = w3a.iter().position(|w| w.text.starts_with("LDC R40,")).unwrap();
    let call_i = w3a.iter().position(|w| w.text.starts_with("CALL.REL.NOINC")).unwrap();
    let inner_i = w3a.iter().position(|w| w.text.starts_with("LDG.E.128 R4,")).unwrap();
    let ldc_wb = w3a[ldc_i].wb.unwrap();
    let waits_after_call = ((call_i + 1)..inner_i).any(|k| (w3a[k].wait_mask & (1 << ldc_wb)) != 0);
    assert!(
        !waits_after_call,
        "CR15-3a must NOT pre-drain outer-loop LDC R40 (W{ldc_wb}) after CALL.REL.NOINC:\n{fz3a}"
    );
}

#[test]
fn sm103a_cr15_3_full_kda_interleaved_wide_k_rb_and_two_by_two_split() {
    // Full KDA K-panel producer loop with outer LDC R40, loop-carried FENCE W5 -> SYNCS.PHASECHK,
    // 9x wave-1 LDG, S2R R55, 3x wave-1 STS (k.rb-tracked under SbKind::Wide), 3x wave-2 LDG,
    // 9x wave-2 STS, MEMBAR.ALL.CTA, FENCE.VIEW.ASYNC.S, and UTCHMMA consumer.
    // Verifies:
    //  1. 0 cross-wave W0/W1 aliasing (STS R4 does not wait on LDG R24; STS R8 does not wait on wave-2 LDG R12),
    //  2. Wave-2 LDG R12/R16/R20 self-drain wave-1 STS R12/R16/R20 onto 3 disjoint SBs (W4/W3/W2),
    //  3. Tail LDG R24/R28/R32/R36 achieve [2, 2] split (W0/W0/W5/W5),
    //  4. CUBIT_VERIFY_FLOW recycle-stale <= 16.
    let src = "\
.entry sm103a_cr15_3_kda_full_loop
    .reg R0-R77
    .regcount 80
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R50, 0x0 ;
    MOV R51, 0x0 ;
    MOV R74, 0x0 ;
    MOV R75, 0x0 ;
    MOV R46, 0x0 ;
    MOV R47, -0x8 ;
    MOV R60, 0x4 ;
    MOV R45, 0x0 ;
    MOV R44, 0x0 ;
    MOV R65, 0x0 ;
    MOV R66, 0x0 ;
    MOV R41, 0x0 ;
    MOV R0, 0x0 ;
    MOV R4, 0x0 ;
    MOV R6, 0x0 ;
    MOV R8, 0x0 ;
    UMOV UR4, 0x0 ;
    UMOV UR5, 0x8100010 ;
    UMOV UR13, 0x0 ;
    UMOV UR14, 0x0 ;
    UMOV UR15, 0x0 ;
    UMOV UR16, 0x0 ;
    UMOV UR17, 0x0 ;
L_outer:
    LDC R40, c[0x0][0x3b0] ;
    IMAD.MOV.U32 R46, RZ, RZ, RZ ;
    IMAD.MOV R47, RZ, RZ, -0x8 ;
L_kloop:
    ISETP.GE.U32.AND P0, PT, R46, 0x2, PT ;
    @!P0 BRA L_ba0 ;
    SHF.L.U32 R5, R57, 0x1f, RZ ;
L_spin:
    SYNCS.PHASECHK.TRANS64.TRYWAIT P0, [R42+URZ], R5 ;
    @!P0 BRA L_spin ;
L_ba0:
    LDG.E.EF.128 R12, desc[UR6][R50.64+-0x800] ;
    LDG.E.EF.128 R16, desc[UR6][R50.64+-0x600] ;
    LDG.E.EF.128 R20, desc[UR6][R50.64+-0x400] ;
    IMAD R44, R41, 0x4, R66 ;
    LDG.E.EF.128 R4, desc[UR6][R50.64+-0x200] ;
    IMAD.SHL.U32 R44, R44, 0x800, RZ ;
    LDG.E.EF.128 R8, desc[UR6][R50.64] ;
    IMAD R43, R44, 0x2, R0 ;
    LDG.E.EF.128 R24, desc[UR6][R74.64] ;
    IMAD R45, R65, 0x10, R43 ;
    LDG.E.EF.128 R28, desc[UR6][R74.64+0x200] ;
    LDG.E.EF.128 R32, desc[UR6][R74.64+0x400] ;
    LDG.E.EF.128 R36, desc[UR6][R74.64+0x600] ;
    S2R R55, SR_CgaCtaId ;
    STS.128 [R45], R12 ;
    STS.128 [R45+0x200], R16 ;
    STS.128 [R45+0x400], R20 ;
    LDG.E.EF.128 R12, desc[UR6][R50.64+0x200] ;
    LDG.E.EF.128 R16, desc[UR6][R50.64+0x400] ;
    LDG.E.EF.128 R20, desc[UR6][R50.64+0x600] ;
    MOV R67, 0x400 ;
    IMAD R44, R66, -0x600, R44 ;
    VIADD R76, R67, 0x8000 ;
    IMAD R44, R65, 0x8, R44 ;
    LEA R77, R55, R76, 0x18 ;
    STS.128 [R45+0x600], R4 ;
    IMAD.U32 R44, R44, 0x2, R77 ;
    STS.128 [R45+0x800], R8 ;
    ISETP.NE.U32.AND P2, PT, R65, RZ, PT ;
    STS.128 [R45+0xa00], R12 ;
    STS.128 [R45+0xc00], R16 ;
    STS.128 [R45+0xe00], R20 ;
    STS.128 [R44], R24 ;
    STS.128 [R44+0x200], R28 ;
    STS.128 [R44+0x2000], R32 ;
    STS.128 [R44+0x2200], R36 ;
    MEMBAR.ALL.CTA ;
    FENCE.VIEW.ASYNC.S ;
    @P2 BRA L_skip_mma ;
    UMOV UR4, 0x0 ;
    UMOV UR5, 0x8100010 ;
    UTCHMMA gdesc[UR16], gdesc[UR14], tmem[UR13], tmem[UR4], idesc[UR5], UPT ;
    R2UR.BROADCAST UR4, R42 ;
L_skip_mma:
    VIADD R47, R47, 0x1 ;
    IADD3 R74, P3, PT, R74, 0x800, RZ ;
    IMAD.WIDE R50, R40, 0x10, R50 ;
    ISETP.NE.U32.AND P0, PT, R47, RZ, PT ;
    IMAD.X R75, RZ, RZ, R75, P3 ;
    VIADD R46, R46, 0x1 ;
    @P0 BRA L_kloop ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.U32.AND P1, PT, R60, RZ, PT ;
    @P1 BRA L_outer ;
    EXIT ;
.endentry
";
    let (fz, w, log) = run_mode_a(src);
    let rs = parse_recycle_stale(&log);
    let find = |pat: &str| w.iter().find(|x| x.text.contains(pat)).unwrap();
    let ldg190 = find("LDG.E.EF.128 R4, desc[UR6][R50.64+-0x200]");
    let ldg192 = find("LDG.E.EF.128 R8, desc[UR6][R50.64]");
    let ldg194 = find("LDG.E.EF.128 R24, desc[UR6][R74.64]");
    let ldg196 = find("LDG.E.EF.128 R28, desc[UR6][R74.64+0x200]");
    let ldg197 = find("LDG.E.EF.128 R32, desc[UR6][R74.64+0x400]");
    let ldg198 = find("LDG.E.EF.128 R36, desc[UR6][R74.64+0x600]");
    let ldg203 = find("LDG.E.EF.128 R12, desc[UR6][R50.64+0x200]");
    let ldg204 = find("LDG.E.EF.128 R16, desc[UR6][R50.64+0x400]");
    let ldg205 = find("LDG.E.EF.128 R20, desc[UR6][R50.64+0x600]");
    let sts211 = find("STS.128 [R45+0x600], R4");
    let sts213 = find("STS.128 [R45+0x800], R8");

    let w2_sbs: BTreeSet<u8> = [ldg203.wb, ldg204.wb, ldg205.wb].into_iter().flatten().collect();
    assert_eq!(
        w2_sbs.len(),
        3,
        "wave-2 LDG R12/R16/R20 must self-drain onto 3 disjoint SBs (got {:?}/{:?}/{:?}):\n{fz}",
        ldg203.wb,
        ldg204.wb,
        ldg205.wb
    );
    assert_eq!(
        sts211.wait_mask & (1 << ldg194.wb.unwrap()),
        0,
        "STS R4 must NOT wait on tail LDG R24 (W{:?}):\n{fz}",
        ldg194.wb
    );
    assert_eq!(
        sts213.wait_mask & (1 << ldg203.wb.unwrap()),
        0,
        "STS R8 must NOT wait on wave-2 LDG R12 (W{:?}):\n{fz}",
        ldg203.wb
    );
    assert!(
        ldg194.wb == ldg196.wb
            && ldg197.wb == ldg198.wb
            && ldg194.wb != ldg197.wb
            && ldg190.wb != ldg194.wb
            && ldg192.wb != ldg203.wb,
        "tail LDG R24..R36 must achieve [2, 2] split disjoint from R4/R8 (got {:?}/{:?} vs {:?}/{:?} vs {:?}/{:?}):\n{fz}",
        ldg190.wb,
        ldg192.wb,
        ldg194.wb,
        ldg196.wb,
        ldg197.wb,
        ldg198.wb
    );
    assert!(
        rs <= 16,
        "KDA producer loop recycle-stale must stay <= 16 (got {rs}):\n{log}\n{fz}"
    );
}

#[test]
fn sm103a_cr15_3a_outer_ldc_preheader_caps_above_4_loads() {
    // Persistent outer-loop pre-header with > 4 (10) outer-loop LDCs before L_inner must NOT
    // pre-drain all 10 onto a single SB (preventing recycle-stale inflation on TMA pre-headers).
    let src = "\
.entry sm103a_cr15_3a_preheader_cap
    .reg R0-R127
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R60, 0x4 ;
    MOV R68, 0x0 ;
L_outer:
    LDC.64 R70, c[0x0][0xc88] ;
    LDC.64 R72, c[0x0][0xc90] ;
    LDC.64 R74, c[0x0][0xc98] ;
    LDC.64 R76, c[0x0][0xca0] ;
    LDC.64 R78, c[0x0][0xca8] ;
    LDC.64 R80, c[0x0][0xcb0] ;
    LDC.64 R82, c[0x0][0xcb8] ;
    LDC.64 R84, c[0x0][0xcc0] ;
    LDC.64 R86, c[0x0][0xcc8] ;
    LDC.64 R88, c[0x0][0xcd0] ;
    MOV R61, 0x8 ;
    IMAD.IADD R68, R68, 0x1, R60 ;
L_inner:
    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;
    IADD3 R50, PT, PT, R4, R68, RZ ;
    IADD3 R61, PT, PT, R61, -0x1, RZ ;
    ISETP.NE.U32.AND P1, PT, R61, RZ, PT ;
    @P1 BRA L_inner ;
    IADD3 R51, PT, PT, R70, R72, R74 ;
    IADD3 R52, PT, PT, R76, R78, R80 ;
    IADD3 R53, PT, PT, R82, R84, R86 ;
    IADD3 R54, PT, PT, R88, R51, R52 ;
    IADD3 R55, PT, PT, R53, R54, R50 ;
    STG.E desc[UR6][R56.64], R55 ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R60, RZ, PT ;
    @P0 BRA L_outer ;
    EXIT ;
.endentry
";
    let (fz, w, log) = run_mode_a(src);
    let inner_i = w.iter().position(|x| x.text.starts_with("LDG.E.128 R4,")).unwrap();
    let pre_imad = w.iter().position(|x| x.text.starts_with("IMAD.IADD R68,")).unwrap();
    let rs = parse_recycle_stale(&log);
    assert!(
        w[pre_imad].wait_mask == 0 && pre_imad < inner_i && rs <= 20,
        "CR15-3a must NOT pre-drain >4 outer-loop LDCs onto pre-header IMAD (wait_mask={:#x}, rs={rs}):\n{fz}",
        w[pre_imad].wait_mask
    );
}
