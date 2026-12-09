//! Opt-in SM120 Tier-2 v2 load-hoisting intra-block list scheduler (`tables/cost_sm120.json`,
//! `CUBIT_SCHED_TIER2=1` / `CUBIT_SCHED2_REORDER=1`, and `cubit sched --arch sm_120 --mode list2`;
//! KNOWN_ISSUES A105).

use cubit::parser::parse_sass;
use cubit::sched::{parse_mode_kind, CostModel};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");

#[derive(Debug, Clone)]
struct Word {
    stall: u32,
    text: String,
}

fn cubit(args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn parse_words(frozen: &str) -> Vec<Word> {
    frozen
        .lines()
        .filter_map(|l| {
            let t = l.trim_start();
            let rest = match t.find('[') {
                Some(0) => t,
                Some(p) if t[..p].trim_end().ends_with(':') => &t[p..],
                _ => return None,
            };
            let close = rest.find(']')?;
            let f: Vec<&str> = rest[1..close].split(':').collect();
            if f.len() != 5 || !f[4].starts_with('S') {
                return None;
            }
            Some(Word {
                stall: f[4][1..].parse().ok()?,
                text: rest[close + 1..].trim().trim_end_matches(';').trim().to_string(),
            })
        })
        .collect()
}

fn stall_sum(words: &[Word]) -> u32 {
    words.iter().map(|w| w.stall).sum()
}

fn build_and_verify(
    src_text: &str,
    env: &[(&str, &str)],
    tag: &str,
) -> (Vec<Word>, Vec<u8>, String, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm120_tier2_{}_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst),
        tag
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let cub = dir.join("k.cubin");
    std::fs::write(&src, src_text).unwrap();
    let (ok, log) = cubit(
        &["asm", "-t", ISA, src.to_str().unwrap(), "-o", cub.to_str().unwrap()],
        env,
    );
    assert!(ok, "asm {tag} failed:\n{log}");
    let (dok, frozen) = cubit(
        &["disassemble", "-t", ISA, "--frozen", cub.to_str().unwrap()],
        &[],
    );
    assert!(dok, "disassemble {tag} failed:\n{frozen}");
    // Re-verify the emitted frozen schedule under CUBIT_VERIFY_FLOW + CUBIT_DEP_VERIFY
    let fz = dir.join("k.frozen.sass");
    std::fs::write(&fz, &frozen).unwrap();
    let (vok, vlog) = cubit(
        &["asm", "-t", ISA, fz.to_str().unwrap(), "-o", "/dev/null"],
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(vok, "verify {tag} failed:\n{vlog}");
    let (rok, rlog) = cubit(&["roundtrip-strict", "-t", ISA, cub.to_str().unwrap()], &[]);
    assert!(rok, "roundtrip-strict {tag} failed:\n{rlog}");
    let bytes = std::fs::read(&cub).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (parse_words(&frozen), bytes, log, vlog)
}

#[test]
fn sm120_cost_model_json_loads_and_covers_smsp_pipes_and_resources() {
    let cm = CostModel::load(Path::new("tables/cost_sm120.json"))
        .expect("tables/cost_sm120.json must load cleanly");
    assert_eq!(cm.arch, "sm_120");
    assert!(cm.quantum_cy > 0.0);

    let raw: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string("tables/cost_sm120.json").expect("read cost_sm120.json"),
    )
    .expect("valid json");
    assert_eq!(raw["arch"], "sm_120");
    assert_eq!(raw["resources"]["mma"]["spacing"], 16);
    assert_eq!(raw["resources"]["mem"]["spacing"], 4);
    assert_eq!(raw["resources"]["ldc"]["spacing"], 8);
    assert!(raw["var_latency_hide_cy"]["LDG"].as_f64().unwrap() >= 20.0);
    assert!(raw["var_latency_hide_cy"]["LDS"].as_f64().unwrap() >= 16.0);

    let samples = [
        "FFMA R4, R4, R5, R6",
        "HFMA2 R4, R4, R5, R6",
        "IADD3 R4, PT, PT, R5, R6, RZ",
        "IMAD R4, R5, R6, R7",
        "IMAD.WIDE.U32 R4, R6, R7, R8",
        "LDS.128 R16, [R4]",
        "LDSM.16.M88.4 R16, [R4]",
        "LDG.E.128 R16, desc[UR8][R2.64]",
        "STS.128 [R4], R16",
        "LDC.64 R2, c[0x0][0x380]",
        "MUFU.EX2 R8, R4",
        "SHFL.IDX PT, R8, R4, 0x1, 0x1f",
        "QMMA.SF.16832.F32.E4M3.E4M3.E8 R12, R32, R40, R12, R48, R50, UR6",
        "UIADD3 UR4, UPT, UPT, UR4, 0x1, URZ",
        "ULEA UR5, UR4, UR5, 0x18",
        "UMOV UR4, 0x10",
    ];
    let mut defaulted = 0usize;
    for s in samples {
        let ins = parse_sass(s, 0).unwrap();
        let c = cm.credit_of(&ins, &mut defaulted);
        assert!(c > 0.0, "credit for `{s}` must be positive");
    }
    assert_eq!(defaulted, 0, "all core SM120 opcodes must be explicitly priced in cost_sm120.json");
}

#[test]
fn sm120_tier2_hoists_independent_lds128_and_interleaves_ffma_chains_with_zero_spills() {
    // Two independent serialized FP32/INT chains plus an independent scoreboarded LDS.128
    // issued sequentially at the back. Tier-2 unpins Scoreboard and interleaves the
    // independent chains + hoists LDS.128, strictly cutting stalls with 0 spills and 0 hazards.
    let src = "\
.entry tier2_hoist_probe
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R6, R3 ;
    MOV R8, R2 ;
    MOV R10, R3 ;
    MOV R12, R2 ;
    MOV R14, R3 ;
    MOV R24, R2 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    IADD3 R12, PT, PT, R12, R14, RZ ;
    IADD3 R12, PT, PT, R12, R14, RZ ;
    IADD3 R12, PT, PT, R12, R14, RZ ;
    IADD3 R12, PT, PT, R12, R14, RZ ;
    LDS.128 R16, [R24] ;
    FADD R4, R4, R8 ;
    FADD R4, R4, R16 ;
    IADD3 R4, PT, PT, R4, R12, R6 ;
    IADD3 R4, PT, PT, R4, R10, R14 ;
    STG.E desc[UR8][R2.64], R4 ;
    EXIT ;
.endentry
";
    let base_env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
    ];
    let mut t2_env = base_env.to_vec();
    t2_env.push(("CUBIT_SCHED_TIER2", "1"));

    let (w_base, _, _, _) = build_and_verify(src, &base_env, "hoist_base");
    let (w_t2, _, log_t2, vlog_t2) = build_and_verify(src, &t2_env, "hoist_t2");

    let s_base = stall_sum(&w_base);
    let s_t2 = stall_sum(&w_t2);
    assert!(
        s_t2 < s_base,
        "Tier-2 must strictly lower stall sum (base={s_base}, tier2={s_t2})\nlog:\n{log_t2}\nwords:\n{w_t2:?}"
    );
    assert!(
        log_t2.contains("tier2 reorder:") && log_t2.contains("0 spills"),
        "expected tier2 reorder summary with 0 spills:\n{log_t2}"
    );
    assert!(
        vlog_t2.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"),
        "expected clean CUBIT_VERIFY_FLOW:\n{vlog_t2}"
    );
    assert!(
        vlog_t2.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "expected clean DEP_VERIFY:\n{vlog_t2}"
    );
    // LDS.128 R16, [R24] must be hoisted ahead of the final FADD consumers (not left at the tail).
    let pos_lds = w_t2.iter().position(|w| w.text.starts_with("LDS.128 R16")).unwrap();
    let pos_last_ffma = w_t2.iter().rposition(|w| w.text.starts_with("FFMA")).unwrap();
    assert!(
        pos_lds < pos_last_ffma,
        "expected LDS.128 (pos {pos_lds}) hoisted ahead of final FFMA (pos {pos_last_ffma}):\n{w_t2:?}"
    );
}

#[test]
fn sm120_tier2_preserves_same_space_sts_lds_order_while_reordering_disjoint_spaces() {
    // Same-space Shared store (`STS [R24], R4`) -> Shared load (`LDS R20, [R25]`) MUST remain
    // strictly ordered (`STS` before `LDS`), while disjoint Global load (`LDG.E R16, ...`)
    // and independent ALU chains may freely interleave/hoist across the Shared store.
    let src = "\
.entry tier2_mem_alias_probe
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R6, R3 ;
    MOV R8, R2 ;
    MOV R10, R3 ;
    MOV R24, R2 ;
    MOV R25, R3 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    STS [R24], R4 ;
    LDS R20, [R25] ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    LDG.E R16, desc[UR8][R2.64] ;
    FADD R20, R20, R8 ;
    FADD R20, R20, R16 ;
    STG.E desc[UR8][R2.64], R20 ;
    EXIT ;
.endentry
";
    let t2_env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
        ("CUBIT_SCHED2_REORDER", "1"),
    ];
    let (w_t2, _, log_t2, vlog_t2) = build_and_verify(src, &t2_env, "mem_alias");

    let pos_sts = w_t2.iter().position(|w| w.text.starts_with("STS [R24]")).unwrap();
    let pos_lds = w_t2.iter().position(|w| w.text.starts_with("LDS R20")).unwrap();
    let pos_ldg = w_t2.iter().position(|w| w.text.starts_with("LDG.E R16")).unwrap();
    assert!(
        pos_sts < pos_lds,
        "same-space STS ({pos_sts}) MUST stay strictly before LDS ({pos_lds}):\n{w_t2:?}"
    );
    assert!(
        pos_ldg < pos_sts,
        "disjoint-space LDG.E ({pos_ldg}) should hoist ahead of Shared STS ({pos_sts}):\n{w_t2:?}\nlog:\n{log_t2}"
    );
    assert!(
        vlog_t2.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"),
        "{vlog_t2}"
    );
    assert!(
        vlog_t2.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{vlog_t2}"
    );
}

#[test]
fn sm120_tier2_is_strictly_opt_in_and_cli_mode_list2_reorders_cleanly() {
    assert_eq!(parse_mode_kind("list2").expect("list2 mode"), "list2");

    let src = "\
.entry tier2_optin_probe
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R6, R3 ;
    MOV R8, R2 ;
    MOV R10, R3 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FADD R4, R4, R8 ;
    STG.E desc[UR8][R2.64], R4 ;
    EXIT ;
.endentry
";
    // Default path and existing CUBIT_SCHED2 path MUST stay byte-identical when Tier-2 is off/0.
    let base_s2 = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
    ];
    let mut base_s2_zero = base_s2.to_vec();
    base_s2_zero.push(("CUBIT_SCHED_TIER2", "0"));
    let (_, b_unset, _, _) = build_and_verify(src, &base_s2, "optin_unset");
    let (_, b_zero, _, _) = build_and_verify(src, &base_s2_zero, "optin_zero");
    assert_eq!(b_unset, b_zero, "CUBIT_SCHED_TIER2=0 must be byte-identical to unset");

    // Invalid env value must fail closed.
    let dir = std::env::temp_dir().join(format!(
        "sm120_tier2_cli_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let src_p = dir.join("in.sass");
    let out_p = dir.join("out.sass");
    let rep_p = dir.join("rep.json");
    std::fs::write(&src_p, src).unwrap();

    let (bad_ok, bad_log) = cubit(
        &["asm", "-t", ISA, src_p.to_str().unwrap(), "-o", "/dev/null"],
        &[("CUBIT_SCHED_TIER2", "2")],
    );
    assert!(!bad_ok && bad_log.contains("CUBIT_SCHED_TIER2"), "invalid value must fail closed:\n{bad_log}");

    // CLI `cubit sched --arch sm_120 --mode list2` works standalone without --plan.
    let (cli_ok, cli_log) = cubit(
        &[
            "sched",
            "--arch",
            "sm_120",
            "--mode",
            "list2",
            "-t",
            ISA,
            "--cost",
            "tables/cost_sm120.json",
            src_p.to_str().unwrap(),
            "-o",
            out_p.to_str().unwrap(),
            "--report",
            rep_p.to_str().unwrap(),
        ],
        &[],
    );
    assert!(cli_ok, "cubit sched --arch sm_120 --mode list2 failed:\n{cli_log}");
    let rep: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&rep_p).unwrap()).unwrap();
    assert_eq!(rep["mode"], "list2");
    assert!(rep["kernels"][0]["moved"].as_u64().unwrap() > 0, "expected list2 moves: {rep}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm120_tier2_f1_lop3_and_ulop3_pd_rd_defs_never_invert_without_sync_classes() {
    // F1: LOP3.LUT Pd, Rd, ... / ULOP3.LUT UPd, URd, ... slot-1 register destination
    // must be tracked by tier2_xfer() EVEN WHEN CUBIT_SYNC_CLASSES is unset (both under
    // `cubit sched --mode list2` and `cubit asm` with `CUBIT_SCHED_TIER2=1` alone).
    let src_lop3 = "\
.entry f1_lop3_rd
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R9, R2 ;
    MOV R10, R3 ;
    MOV R31, R3 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R31, R31, R10, R31 ;
    FFMA R31, R31, R10, R31 ;
    FFMA R31, R31, R10, R31 ;
    FFMA R31, R31, R10, R31 ;
    LOP3.LUT P5, R4, R31, 0xff, RZ, 0xc0, !PT ;
    FFMA R9, R9, R4, R9 ;
    FFMA R9, R9, R10, R9 ;
    FFMA R9, R9, R10, R9 ;
    FFMA R9, R9, R10, R9 ;
    FFMA R9, R9, R10, R9 ;
    STG.E desc[UR8][R2.64], R9 ;
    EXIT ;
.endentry
";
    let dir = std::env::temp_dir().join(format!(
        "sm120_tier2_f1_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let p_in = dir.join("f1_lop3.sass");
    let p_out = dir.join("f1_lop3_list2.sass");
    let p_cub = dir.join("f1_lop3.cubin");
    std::fs::write(&p_in, src_lop3).unwrap();

    // (a) `cubit sched --arch sm_120 --mode list2` (CUBIT_SYNC_CLASSES unset)
    let (ok, log) = cubit(
        &[
            "sched",
            "--arch",
            "sm_120",
            "--mode",
            "list2",
            "-t",
            ISA,
            "--cost",
            "tables/cost_sm120.json",
            p_in.to_str().unwrap(),
            "-o",
            p_out.to_str().unwrap(),
        ],
        &[],
    );
    assert!(ok, "sched list2 failed:\n{log}");
    let out_txt = std::fs::read_to_string(&p_out).unwrap();
    let idx_lop3 = out_txt.lines().position(|l| l.contains("LOP3.LUT")).unwrap();
    let idx_cons = out_txt.lines().position(|l| l.contains("FFMA R9, R9, R4")).unwrap();
    assert!(
        idx_lop3 < idx_cons,
        "F1 list2 RAW inversion: LOP3.LUT ({idx_lop3}) after consumer ({idx_cons}):\n{out_txt}"
    );

    // (b) `cubit asm` with CUBIT_SCHED_TIER2=1 WITHOUT CUBIT_SYNC_CLASSES
    let (aok, alog) = cubit(
        &["asm", "-t", ISA, p_in.to_str().unwrap(), "-o", p_cub.to_str().unwrap()],
        &[("CUBIT_SCHED_TIER2", "1")],
    );
    assert!(aok, "asm TIER2=1 (no SYNC_CLASSES) failed:\n{alog}");
    let (dok, dis) = cubit(&["disassemble", "-t", ISA, "--frozen", p_cub.to_str().unwrap()], &[]);
    assert!(dok, "disassemble failed:\n{dis}");
    let idx_lop3_a = dis.lines().position(|l| l.contains("LOP3.LUT")).unwrap();
    let idx_cons_a = dis.lines().position(|l| l.contains("FFMA R9, R9, R4")).unwrap();
    assert!(
        idx_lop3_a < idx_cons_a,
        "F1 asm(no SYNC_CLASSES) RAW inversion: LOP3.LUT ({idx_lop3_a}) after consumer ({idx_cons_a}):\n{dis}"
    );

    // (c) ULOP3.LUT UP4, UR4, ... under `cubit sched --mode list2` (CUBIT_SYNC_CLASSES unset)
    let src_ulop3 = "\
.entry f1_ulop3_urd
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    UMOV UR4, 0x1 ;
    UMOV UR9, 0x2 ;
    UMOV UR10, 0x3 ;
    UMOV UR31, 0x4 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    UIADD3 UR31, UPT, UPT, UR31, UR10, URZ ;
    UIADD3 UR31, UPT, UPT, UR31, UR10, URZ ;
    UIADD3 UR31, UPT, UPT, UR31, UR10, URZ ;
    UIADD3 UR31, UPT, UPT, UR31, UR10, URZ ;
    ULOP3.LUT UP4, UR4, UR31, 0xff, URZ, 0xc0, !UPT ;
    UIADD3 UR9, UPT, UPT, UR9, UR4, URZ ;
    UIADD3 UR9, UPT, UPT, UR9, UR10, URZ ;
    UIADD3 UR9, UPT, UPT, UR9, UR10, URZ ;
    UIADD3 UR9, UPT, UPT, UR9, UR10, URZ ;
    UIADD3 UR9, UPT, UPT, UR9, UR10, URZ ;
    MOV R4, UR9 ;
    STG.E desc[UR8][R2.64], R4 ;
    EXIT ;
.endentry
";
    let u_in = dir.join("f1_ulop3.sass");
    let u_out = dir.join("f1_ulop3_list2.sass");
    std::fs::write(&u_in, src_ulop3).unwrap();
    let (uok, ulog) = cubit(
        &[
            "sched",
            "--arch",
            "sm_120",
            "--mode",
            "list2",
            "-t",
            ISA,
            "--cost",
            "tables/cost_sm120.json",
            u_in.to_str().unwrap(),
            "-o",
            u_out.to_str().unwrap(),
        ],
        &[],
    );
    assert!(uok, "ULOP3 sched list2 failed:\n{ulog}");
    let u_txt = std::fs::read_to_string(&u_out).unwrap();
    let idx_ulop3 = u_txt.lines().position(|l| l.contains("ULOP3.LUT")).unwrap();
    let idx_ucons = u_txt.lines().position(|l| l.contains("UIADD3 UR9, UPT, UPT, UR9, UR4")).unwrap();
    assert!(
        idx_ulop3 < idx_ucons,
        "F1 ULOP3 RAW inversion: ULOP3.LUT ({idx_ulop3}) after consumer ({idx_ucons}):\n{u_txt}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm120_tier2_f2_list2_refuses_frozen_cc_and_strips_stale_reuse_on_unfrozen() {
    // F2: `cubit sched --mode list2` must fail closed on frozen [CC] scoreboard waits/barriers
    // (never emitting corrupted [B0-----] waits hoisted above their [W0] setter) and must strip
    // stale `.reuse` flags on reordered unfrozen segments.
    let frozen_src = "\
.entry f2_frozen_cc
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R6, R3 ;
    MOV R8, R2 ;
    MOV R10, R3 ;
    MOV R24, R2 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    [B------:R-:W-:Y:S04] FFMA R4, R4, R6, R4 ;
    [B------:R-:W-:Y:S04] FFMA R4, R4, R6, R4 ;
    [B------:R-:W-:Y:S04] FFMA R4, R4, R6, R4 ;
    [B------:R-:W0:Y:S01] LDS.128 R16, [R24] ;
    [B0-----:R-:W-:Y:S04] FFMA R8, R8, R10, R8 ;
    [B------:R-:W-:Y:S04] FFMA R8, R8, R10, R8 ;
    [B------:R-:W-:Y:S04] FFMA R8, R8, R10, R8 ;
    [B------:R-:W-:Y:S04] FFMA R8, R8, R10, R8 ;
    [B------:R-:W-:Y:S04] FADD R4, R4, R16 ;
    [B------:R-:W-:Y:S04] FADD R4, R4, R8 ;
    STG.E desc[UR8][R2.64], R4 ;
    EXIT ;
.endentry
";
    let reuse_src = "\
.entry f2_reuse_unfrozen
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R6, R3 ;
    MOV R8, R2 ;
    MOV R10, R3 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R4, R4, R6.reuse, R4 ;
    FFMA R4, R4, R6.reuse, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R8, R8, R10.reuse, R8 ;
    FFMA R8, R8, R10.reuse, R8 ;
    FFMA R8, R8, R10, R8 ;
    FADD R4, R4, R8 ;
    STG.E desc[UR8][R2.64], R4 ;
    EXIT ;
.endentry
";
    let dir = std::env::temp_dir().join(format!(
        "sm120_tier2_f2_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let fz_in = dir.join("f2_fz.sass");
    let fz_out = dir.join("f2_fz_out.sass");
    std::fs::write(&fz_in, frozen_src).unwrap();

    // (a) Frozen [CC] input MUST fail closed.
    let (fz_ok, fz_log) = cubit(
        &[
            "sched",
            "--arch",
            "sm_120",
            "--mode",
            "list2",
            "-t",
            ISA,
            "--cost",
            "tables/cost_sm120.json",
            fz_in.to_str().unwrap(),
            "-o",
            fz_out.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        !fz_ok,
        "F2: list2 MUST refuse frozen [CC] scoreboard waits instead of emitting corrupted waits:\n{fz_log}"
    );

    // (b) Unfrozen input with `.reuse` reorders cleanly and strips ALL stale `.reuse` flags.
    let ru_in = dir.join("f2_ru.sass");
    let ru_out = dir.join("f2_ru_out.sass");
    let ru_rep = dir.join("f2_ru_rep.json");
    std::fs::write(&ru_in, reuse_src).unwrap();
    let (ru_ok, ru_log) = cubit(
        &[
            "sched",
            "--arch",
            "sm_120",
            "--mode",
            "list2",
            "-t",
            ISA,
            "--cost",
            "tables/cost_sm120.json",
            ru_in.to_str().unwrap(),
            "-o",
            ru_out.to_str().unwrap(),
            "--report",
            ru_rep.to_str().unwrap(),
        ],
        &[],
    );
    assert!(ru_ok, "F2 unfrozen reuse list2 failed:\n{ru_log}");
    let rep: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&ru_rep).unwrap()).unwrap();
    assert!(rep["kernels"][0]["moved"].as_u64().unwrap() > 0, "expected moves: {rep}");
    let ru_txt = std::fs::read_to_string(&ru_out).unwrap();
    assert!(
        !ru_txt.contains(".reuse"),
        "F2: stale `.reuse` survived on reordered lines:\n{ru_txt}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm120_tier2_f3_anchors_strong_acquire_release_and_preserves_cctl_ivall_wait() {
    // F3: .STRONG / .ACQUIRE / .RELEASE / .VOLATILE / .MMIO / .SYS / .GPU / .CTA memory ops
    // MUST be anchored so sync_class::acquire_load() keeps CCTL.IVALL waiting on the .STRONG
    // load's write barrier, and acquire/release ordering across spaces NEVER inverts.
    let base_env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
        ("CUBIT_SCHED_TIER2", "1"),
    ];

    // (a) LDG.E.STRONG.GPU -> CCTL.IVALL must stay adjacent and keep CCTL.IVALL's barrier wait.
    let s_acq = "\
.entry f3_strong_cctl
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R6, R3 ;
    MOV R8, R2 ;
    MOV R10, R3 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    LDG.E.STRONG.GPU R16, desc[UR8][R2.64] ;
    CCTL.IVALL ;
    FADD R4, R4, R8 ;
    FADD R4, R4, R16 ;
    STG.E desc[UR8][R2.64], R4 ;
    EXIT ;
.endentry
";
    let dir = std::env::temp_dir().join(format!(
        "sm120_tier2_f3_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let p_acq = dir.join("f3_acq.sass");
    let c_acq = dir.join("f3_acq.cubin");
    std::fs::write(&p_acq, s_acq).unwrap();
    let (ok, log) = cubit(
        &["asm", "-t", ISA, p_acq.to_str().unwrap(), "-o", c_acq.to_str().unwrap()],
        &base_env,
    );
    assert!(ok, "f3_acq asm failed:\n{log}");
    let (dok, dis_acq) = cubit(&["disassemble", "-t", ISA, "--frozen", c_acq.to_str().unwrap()], &[]);
    assert!(dok, "f3_acq disasm failed:\n{dis_acq}");
    let ldg_line = dis_acq.lines().position(|l| l.contains("LDG.E.STRONG.GPU")).unwrap();
    let cctl_line = dis_acq.lines().position(|l| l.contains("CCTL.IVALL")).unwrap();
    assert_eq!(
        cctl_line,
        ldg_line + 1,
        "F3: LDG.E.STRONG.GPU ({ldg_line}) must stay anchored immediately before CCTL.IVALL ({cctl_line}):\n{dis_acq}"
    );
    let cctl_txt = dis_acq.lines().nth(cctl_line).unwrap();
    assert!(
        !cctl_txt.contains("[B------:"),
        "F3: CCTL.IVALL lost its acquire wait on LDG.E.STRONG.GPU:\n{cctl_txt}\n{dis_acq}"
    );

    // (b) STS [R24], R4 -> STG.E.STRONG.GPU release store must NEVER invert.
    let s_rel = "\
.entry f3_strong_release
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R6, R3 ;
    MOV R8, R2 ;
    MOV R24, R2 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    STS [R24], R4 ;
    STG.E.STRONG.GPU desc[UR8][R2.64], R8 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    STG.E desc[UR8][R2.64+0x10], R4 ;
    EXIT ;
.endentry
";
    let (w_rel, _, _, _) = build_and_verify(s_rel, &base_env, "f3_rel");
    let pos_sts = w_rel.iter().position(|w| w.text.starts_with("STS [R24]")).unwrap();
    let pos_stg = w_rel.iter().position(|w| w.text.starts_with("STG.E.STRONG.GPU")).unwrap();
    assert!(
        pos_sts < pos_stg,
        "F3: STG.E.STRONG.GPU ({pos_stg}) hoisted before STS ({pos_sts}):\n{w_rel:?}"
    );

    // (c) LDG.E.STRONG.GPU -> LDG.E acquire load must NEVER invert.
    let s_ldg = "\
.entry f3_strong_ldg_ldg
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R5, R3 ;
    MOV R6, R3 ;
    MOV R16, R2 ;
    MOV R20, R2 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    LDG.E.STRONG.GPU R16, desc[UR8][R4.64] ;
    LDG.E R20, desc[UR8][R2.64] ;
    FADD R20, R20, R16 ;
    STG.E desc[UR8][R2.64], R20 ;
    EXIT ;
.endentry
";
    let (w_ldg, _, _, _) = build_and_verify(s_ldg, &base_env, "f3_ldg");
    let pos_strong = w_ldg.iter().position(|w| w.text.starts_with("LDG.E.STRONG.GPU")).unwrap();
    let pos_weak = w_ldg.iter().position(|w| w.text.starts_with("LDG.E R20")).unwrap();
    assert!(
        pos_strong < pos_weak,
        "F3: LDG.E ({pos_weak}) hoisted before LDG.E.STRONG.GPU ({pos_strong}):\n{w_ldg:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm120_tier2_f4_omma_upper_lanes_ldsm2_and_unknown_ops_fail_closed() {
    // F4: (a) OMMA.SF upper-lane RAW (R13..R15) must NEVER invert (both with and without
    // CUBIT_SYNC_CLASSES=1); (b) LDSM.16.M88.2 upper-half RAW (R17) must NEVER invert;
    // (c) unmodeled ops with !rx.known || !px.known (e.g. FCHK P0, ...) must anchor fail-closed.
    let base_env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
        ("CUBIT_SCHED_TIER2", "1"),
    ];

    // (a) OMMA.SF upper-lane RAW
    let s_omma = "\
.entry f4_omma_upper
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R6, R2 ;
    MOV R12, RZ ;
    MOV R13, RZ ;
    MOV R14, RZ ;
    MOV R15, RZ ;
    MOV R32, R2 ;
    MOV R33, R3 ;
    MOV R34, R2 ;
    MOV R35, R3 ;
    MOV R40, R2 ;
    MOV R41, R3 ;
    MOV R48, RZ ;
    MOV R50, RZ ;
    UMOV UR6, 0x0 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R32, R32, R2, R32 ;
    FFMA R32, R32, R2, R32 ;
    FFMA R32, R32, R2, R32 ;
    FFMA R32, R32, R2, R32 ;
    OMMA.SF.16864.F32.E0M3.E0M3.E8.4X R12, R32, R40, R12, R48, R50, UR6 ;
    FFMA R6, R6, R13, R14 ;
    FFMA R6, R6, R15, R6 ;
    FFMA R6, R6, R2, R6 ;
    FFMA R6, R6, R2, R6 ;
    FADD R12, R12, R6 ;
    FADD R12, R12, R2 ;
    STG.E desc[UR8][R2.64], R12 ;
    EXIT ;
.endentry
";
    for (tag, env) in [
        ("f4_omma_sync", base_env.as_slice()),
        ("f4_omma_nosync", &[("CUBIT_SCHED_TIER2", "1")][..]),
    ] {
        let dir = std::env::temp_dir().join(format!(
            "sm120_tier2_{}_{}_{}",
            std::process::id(),
            SCRATCH.fetch_add(1, Ordering::SeqCst),
            tag
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let pin = dir.join("k.sass");
        let cub = dir.join("k.cubin");
        std::fs::write(&pin, s_omma).unwrap();
        let (ok, log) = cubit(&["asm", "-t", ISA, pin.to_str().unwrap(), "-o", cub.to_str().unwrap()], env);
        assert!(ok, "{tag} asm failed:\n{log}");
        let (dok, dis) = cubit(&["disassemble", "-t", ISA, "--frozen", cub.to_str().unwrap()], &[]);
        assert!(dok, "{tag} disasm failed:\n{dis}");
        let idx_omma = dis.lines().position(|l| l.contains("OMMA.SF")).unwrap();
        let idx_cons = dis.lines().position(|l| l.contains("FFMA R6, R6, R13")).unwrap();
        assert!(
            idx_omma < idx_cons,
            "F4 ({tag}): OMMA.SF ({idx_omma}) inverted with upper-lane consumer ({idx_cons}):\n{dis}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // (b) LDSM.16.M88.2 writes pair (R16, R17): consumer of R17 must NOT hoist before LDSM.2.
    let s_ldsm2 = "\
.entry f4_ldsm2_upper
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R6, R2 ;
    MOV R16, RZ ;
    MOV R17, RZ ;
    MOV R24, R2 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R24, R24, R2, R24 ;
    FFMA R24, R24, R2, R24 ;
    FFMA R24, R24, R2, R24 ;
    FFMA R24, R24, R2, R24 ;
    LDSM.16.M88.2 R16, [R24] ;
    FFMA R6, R6, R17, R6 ;
    FFMA R6, R6, R2, R6 ;
    FFMA R6, R6, R2, R6 ;
    FFMA R6, R6, R2, R6 ;
    FADD R16, R16, R6 ;
    STG.E desc[UR8][R2.64], R16 ;
    EXIT ;
.endentry
";
    let (w_ldsm2, _, _, _) = build_and_verify(s_ldsm2, &base_env, "f4_ldsm2");
    let pos_ldsm2 = w_ldsm2.iter().position(|w| w.text.starts_with("LDSM.16.M88.2")).unwrap();
    let pos_r17 = w_ldsm2.iter().position(|w| w.text.starts_with("FFMA R6, R6, R17")).unwrap();
    assert!(
        pos_ldsm2 < pos_r17,
        "F4: LDSM.16.M88.2 ({pos_ldsm2}) inverted with R17 consumer ({pos_r17}):\n{w_ldsm2:?}"
    );

    // (c) Unmodeled op with !rx.known || !px.known (`FCHK P0, R31, 448`) anchors fail-closed.
    let s_fchk = "\
.entry f4_fchk_fail_closed
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R9, R2 ;
    MOV R10, R3 ;
    MOV R31, R3 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R31, R31, R10, R31 ;
    FFMA R31, R31, R10, R31 ;
    FFMA R31, R31, R10, R31 ;
    FFMA R31, R31, R10, R31 ;
    FCHK P0, R31, 448 ;
    @P0 FFMA R9, R9, R10, R9 ;
    FFMA R9, R9, R10, R9 ;
    FFMA R9, R9, R10, R9 ;
    FFMA R9, R9, R10, R9 ;
    STG.E desc[UR8][R2.64], R9 ;
    EXIT ;
.endentry
";
    let (w_fchk, _, _, _) = build_and_verify(s_fchk, &base_env, "f4_fchk");
    let pos_fchk = w_fchk.iter().position(|w| w.text.starts_with("FCHK P0")).unwrap();
    let pos_p0 = w_fchk.iter().position(|w| w.text.starts_with("@P0 FFMA R9")).unwrap();
    assert!(
        pos_fchk < pos_p0,
        "F4: FCHK ({pos_fchk}) inverted with @P0 consumer ({pos_p0}):\n{w_fchk:?}"
    );
}

#[test]
fn sm120_tier2_f5a_f64alu_and_fcvt_64bit_ur_pair_reads_never_invert() {
    // F5a: DFMA / DADD / DMUL / DSETP / F2F.F32.F64 / F2I.F64.* / I2F.*.S64 reading a
    // 64-bit uniform pair UR4:UR5 MUST include UR5 in uuses (never hoisting ahead of
    // UIADD3 UR5, ... under either `cubit asm` with CUBIT_SCHED_TIER2=1 or `list2`).
    let base_env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
        ("CUBIT_SCHED_TIER2", "1"),
    ];
    let cases = [
        ("dfma_ur_op2", "DFMA", "DFMA R4, R6, UR4, R4 ;"),
        ("dfma_ur_op3", "DFMA", "DFMA R4, R6, R6, UR4 ;"),
        ("dadd_ur", "DADD", "DADD R4, R6, UR4 ;"),
        ("dmul_ur", "DMUL", "DMUL R4, R6, UR4 ;"),
        ("dsetp_ur", "DSETP", "DSETP.LT.AND P0, PT, R6, UR4, PT ;"),
        ("f2f_f32_f64_ur", "F2F", "F2F.F32.F64 R4, UR4 ;"),
        ("f2i_f64_ur", "F2I", "F2I.F64.TRUNC R4, UR4 ;"),
        ("f2i_s64_f64_ur", "F2I", "F2I.S64.F64.TRUNC R4, UR4 ;"),
        ("i2f_rm_f64_s64_ur", "I2F", "I2F.RM.F64.S64 R4, UR4 ;"),
        ("i2f_s64_ur", "I2F", "I2F.S64 R4, UR4 ;"),
    ];
    let dir = std::env::temp_dir().join(format!(
        "sm120_tier2_f5a_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    for (label, op_head, insn_txt) in cases {
        let src = format!(
            "\
.entry f5a_{label}
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R5, R3 ;
    MOV R6, R2 ;
    MOV R7, R3 ;
    MOV R10, R2 ;
    UMOV UR4, 0x1 ;
    UMOV UR5, 0x2 ;
    UMOV UR10, 0x3 ;
    UMOV UR12, 0x4 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    UIADD3 UR12, UPT, UPT, UR12, UR10, URZ ;
    UIADD3 UR12, UPT, UPT, UR12, UR10, URZ ;
    UIADD3 UR12, UPT, UPT, UR12, UR10, URZ ;
    UIADD3 UR12, UPT, UPT, UR12, UR10, URZ ;
    UIADD3 UR5, UPT, UPT, UR12, UR10, URZ ;
    {insn_txt}
    FFMA R10, R10, R4, R10 ;
    FFMA R10, R10, R2, R10 ;
    FFMA R10, R10, R2, R10 ;
    FFMA R10, R10, R2, R10 ;
    STG.E desc[UR8][R2.64], R10 ;
    EXIT ;
.endentry
"
        );
        let p_in = dir.join(format!("{label}.sass"));
        let p_cub = dir.join(format!("{label}.cubin"));
        let p_l2 = dir.join(format!("{label}_l2.sass"));
        std::fs::write(&p_in, &src).unwrap();

        let (aok, alog) = cubit(
            &["asm", "-t", ISA, p_in.to_str().unwrap(), "-o", p_cub.to_str().unwrap()],
            &base_env,
        );
        assert!(aok, "F5a {label} asm failed:\n{alog}");
        let (dok, dis) = cubit(&["disassemble", "-t", ISA, "--frozen", p_cub.to_str().unwrap()], &[]);
        assert!(dok, "F5a {label} disasm failed:\n{dis}");
        let i_u5 = dis.lines().position(|l| l.contains("UIADD3 UR5")).unwrap();
        let i_op = dis
            .lines()
            .position(|l| l.contains(&format!(" {op_head}")) || l.trim_start().starts_with(op_head))
            .unwrap();
        assert!(
            i_u5 < i_op,
            "F5a {label} asm RAW inversion: {op_head} ({i_op}) hoisted before UIADD3 UR5 ({i_u5}):\n{dis}"
        );

        let (lok, llog) = cubit(
            &[
                "sched",
                "--arch",
                "sm_120",
                "--mode",
                "list2",
                "-t",
                ISA,
                "--cost",
                "tables/cost_sm120.json",
                p_in.to_str().unwrap(),
                "-o",
                p_l2.to_str().unwrap(),
            ],
            &[],
        );
        assert!(lok, "F5a {label} list2 failed:\n{llog}");
        let l2_txt = std::fs::read_to_string(&p_l2).unwrap();
        let i_u5_l = l2_txt.lines().position(|l| l.contains("UIADD3 UR5")).unwrap();
        let i_op_l = l2_txt.lines().position(|l| l.contains(op_head)).unwrap();
        assert!(
            i_u5_l < i_op_l,
            "F5a {label} list2 RAW inversion: {op_head} ({i_op_l}) hoisted before UIADD3 UR5 ({i_u5_l}):\n{l2_txt}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm120_tier2_f5b_f2i_s64_u64_i2f_f64_and_f2f_f64_dest_and_src_spans_never_invert() {
    // F5b: F2I.{S64,U64}*, I2F.*.F64.*, and F2F.F64.* write 64-bit Rd:Rd+1 regardless of
    // modifier ordering (e.g. I2F.RM.F64.S64, F2I.S64.TRUNC, F2I.U64.TRUNC, F2I.S64.F64.TRUNC,
    // F2F.F64.F32), and read 64-bit Rs:Rs+1 when the source type is 64-bit.
    let base_env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
        ("CUBIT_SCHED_TIER2", "1"),
    ];
    let dest_cases = [
        ("f2i_s64_trunc", "F2I", "F2I.S64.TRUNC R4, R6 ;"),
        ("f2i_u64_trunc", "F2I", "F2I.U64.TRUNC R4, R6 ;"),
        ("f2i_s64_f64_trunc", "F2I", "F2I.S64.F64.TRUNC R4, R6 ;"),
        ("i2f_rm_f64_s64", "I2F", "I2F.RM.F64.S64 R4, R6 ;"),
        ("i2f_rm_f64", "I2F", "I2F.RM.F64 R4, R6 ;"),
        ("f2f_f64_f32_r", "F2F", "F2F.F64.F32 R4, R6 ;"),
        ("f2f_f64_f32_ur", "F2F", "F2F.F64.F32 R4, UR4 ;"),
    ];
    let dir = std::env::temp_dir().join(format!(
        "sm120_tier2_f5b_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    for (label, op_head, insn_txt) in dest_cases {
        let src = format!(
            "\
.entry f5b_{label}
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R5, R3 ;
    MOV R6, R2 ;
    MOV R7, R3 ;
    MOV R9, R2 ;
    MOV R10, R3 ;
    UMOV UR4, 0x1 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R6, R6, R10, R6 ;
    FFMA R6, R6, R10, R6 ;
    FFMA R6, R6, R10, R6 ;
    FFMA R6, R6, R10, R6 ;
    {insn_txt}
    FFMA R9, R9, R5, R9 ;
    FFMA R9, R9, R10, R9 ;
    FFMA R9, R9, R10, R9 ;
    FFMA R9, R9, R10, R9 ;
    FFMA R9, R9, R4, R9 ;
    STG.E desc[UR8][R2.64], R9 ;
    EXIT ;
.endentry
"
        );
        let p_in = dir.join(format!("{label}.sass"));
        let p_cub = dir.join(format!("{label}.cubin"));
        let p_l2 = dir.join(format!("{label}_l2.sass"));
        std::fs::write(&p_in, &src).unwrap();

        let (aok, alog) = cubit(
            &["asm", "-t", ISA, p_in.to_str().unwrap(), "-o", p_cub.to_str().unwrap()],
            &base_env,
        );
        assert!(aok, "F5b {label} asm failed:\n{alog}");
        let (dok, dis) = cubit(&["disassemble", "-t", ISA, "--frozen", p_cub.to_str().unwrap()], &[]);
        assert!(dok, "F5b {label} disasm failed:\n{dis}");
        let i_op = dis
            .lines()
            .position(|l| l.contains(&format!(" {op_head}")) || l.trim_start().starts_with(op_head))
            .unwrap();
        let i_r5 = dis.lines().position(|l| l.contains("FFMA R9, R9, R5")).unwrap();
        assert!(
            i_op < i_r5,
            "F5b {label} asm RAW inversion: consumer of R5 ({i_r5}) hoisted before {op_head} ({i_op}):\n{dis}"
        );

        let (lok, llog) = cubit(
            &[
                "sched",
                "--arch",
                "sm_120",
                "--mode",
                "list2",
                "-t",
                ISA,
                "--cost",
                "tables/cost_sm120.json",
                p_in.to_str().unwrap(),
                "-o",
                p_l2.to_str().unwrap(),
            ],
            &[],
        );
        assert!(lok, "F5b {label} list2 failed:\n{llog}");
        let l2_txt = std::fs::read_to_string(&p_l2).unwrap();
        let i_op_l = l2_txt.lines().position(|l| l.contains(op_head)).unwrap();
        let i_r5_l = l2_txt.lines().position(|l| l.contains("FFMA R9, R9, R5")).unwrap();
        assert!(
            i_op_l < i_r5_l,
            "F5b {label} list2 RAW inversion: consumer of R5 ({i_r5_l}) hoisted before {op_head} ({i_op_l}):\n{l2_txt}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm120_tier2_f5c_ldsm_stsm_wide_shapes_spans_and_anchoring_never_invert() {
    // F5c: Wide LDSM / STSM matrix shapes outside modeled .16.{M88,MT88} x1/.4
    // (LDSM.8.MT1616, LDSM.8.MT1616.2 [4 regs], LDSM.16.M816, LDSM.16.M832, LDSM.16.MT1616,
    // STSM.16.MT168, STSM.16.MT168.2) must never invert upper-lane RAW edges in asm or list2.
    let base_env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
        ("CUBIT_SCHED_TIER2", "1"),
    ];
    let dir = std::env::temp_dir().join(format!(
        "sm120_tier2_f5c_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();

    for (label, insn_txt, upper_reg) in [
        ("ldsm_8_mt1616", "LDSM.8.MT1616 R16, [R24] ;", "R17"),
        ("ldsm_8_mt1616_2", "LDSM.8.MT1616.2 R16, [R24] ;", "R19"),
        ("ldsm_16_m816", "LDSM.16.M816 R16, [R24] ;", "R17"),
        ("ldsm_16_m832", "LDSM.16.M832 R16, [R24] ;", "R19"),
        ("ldsm_16_mt1616", "LDSM.16.MT1616 R16, [R24] ;", "R19"),
    ] {
        let src = format!(
            "\
.entry f5c_{label}
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R6, R2 ;
    MOV R16, RZ ;
    MOV R17, RZ ;
    MOV R18, RZ ;
    MOV R19, RZ ;
    MOV R24, R2 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA R24, R24, R2, R24 ;
    FFMA R24, R24, R2, R24 ;
    FFMA R24, R24, R2, R24 ;
    FFMA R24, R24, R2, R24 ;
    {insn_txt}
    FFMA R6, R6, {upper_reg}, R6 ;
    FFMA R6, R6, R2, R6 ;
    FFMA R6, R6, R2, R6 ;
    FFMA R6, R6, R2, R6 ;
    FADD R16, R16, R6 ;
    STG.E desc[UR8][R2.64], R16 ;
    EXIT ;
.endentry
"
        );
        let p_in = dir.join(format!("{label}.sass"));
        let p_cub = dir.join(format!("{label}.cubin"));
        let p_l2 = dir.join(format!("{label}_l2.sass"));
        std::fs::write(&p_in, &src).unwrap();

        let (aok, alog) = cubit(
            &["asm", "-t", ISA, p_in.to_str().unwrap(), "-o", p_cub.to_str().unwrap()],
            &base_env,
        );
        assert!(aok, "F5c {label} asm failed:\n{alog}");
        let (dok, dis) = cubit(&["disassemble", "-t", ISA, "--frozen", p_cub.to_str().unwrap()], &[]);
        assert!(dok, "F5c {label} disasm failed:\n{dis}");
        let i_ld = dis.lines().position(|l| l.contains("LDSM")).unwrap();
        let needle = format!("FFMA R6, R6, {upper_reg}");
        let i_up = dis.lines().position(|l| l.contains(&needle)).unwrap();
        assert!(
            i_ld < i_up,
            "F5c {label} asm RAW inversion: {upper_reg} consumer ({i_up}) hoisted before LDSM ({i_ld}):\n{dis}"
        );

        let (lok, llog) = cubit(
            &[
                "sched",
                "--arch",
                "sm_120",
                "--mode",
                "list2",
                "-t",
                ISA,
                "--cost",
                "tables/cost_sm120.json",
                p_in.to_str().unwrap(),
                "-o",
                p_l2.to_str().unwrap(),
            ],
            &[],
        );
        assert!(lok, "F5c {label} list2 failed:\n{llog}");
        let l2_txt = std::fs::read_to_string(&p_l2).unwrap();
        let i_ld_l = l2_txt.lines().position(|l| l.contains("LDSM")).unwrap();
        let i_up_l = l2_txt.lines().position(|l| l.contains(&needle)).unwrap();
        assert!(
            i_ld_l < i_up_l,
            "F5c {label} list2 RAW inversion: {upper_reg} consumer ({i_up_l}) hoisted before LDSM ({i_ld_l}):\n{l2_txt}"
        );
    }

    // STSM.16.MT168 [R24], R16 (reads R16:R17) and STSM.16.MT168.2 [R24], R16 (reads R16..R19)
    for (label, insn_txt, upper_reg) in [
        ("stsm_16_mt168", "STSM.16.MT168 [R24], R16 ;", "R17"),
        ("stsm_16_mt168_2", "STSM.16.MT168.2 [R24], R16 ;", "R19"),
    ] {
        let src = format!(
            "\
.entry f5c_{label}
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R6, R2 ;
    MOV R16, R2 ;
    MOV R17, R3 ;
    MOV R18, R2 ;
    MOV R19, R3 ;
    MOV R24, R2 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FFMA {upper_reg}, {upper_reg}, R2, {upper_reg} ;
    FFMA {upper_reg}, {upper_reg}, R2, {upper_reg} ;
    FFMA {upper_reg}, {upper_reg}, R2, {upper_reg} ;
    FFMA {upper_reg}, {upper_reg}, R2, {upper_reg} ;
    {insn_txt}
    FFMA R6, R6, R2, R6 ;
    FFMA R6, R6, R2, R6 ;
    FFMA R6, R6, R2, R6 ;
    FFMA R6, R6, R2, R6 ;
    LDS R16, [R24] ;
    FADD R6, R6, R16 ;
    STG.E desc[UR8][R2.64], R6 ;
    EXIT ;
.endentry
"
        );
        let p_in = dir.join(format!("{label}.sass"));
        let p_cub = dir.join(format!("{label}.cubin"));
        let p_l2 = dir.join(format!("{label}_l2.sass"));
        std::fs::write(&p_in, &src).unwrap();

        let (aok, alog) = cubit(
            &["asm", "-t", ISA, p_in.to_str().unwrap(), "-o", p_cub.to_str().unwrap()],
            &base_env,
        );
        assert!(aok, "F5c {label} asm failed:\n{alog}");
        let (dok, dis) = cubit(&["disassemble", "-t", ISA, "--frozen", p_cub.to_str().unwrap()], &[]);
        assert!(dok, "F5c {label} disasm failed:\n{dis}");
        let i_st = dis.lines().position(|l| l.contains("STSM")).unwrap();
        let needle = format!("FFMA {upper_reg}");
        let last_up = dis
            .lines()
            .enumerate()
            .filter(|(_, l)| l.contains(&needle))
            .map(|(i, _)| i)
            .last()
            .unwrap();
        assert!(
            last_up < i_st,
            "F5c {label} asm RAW inversion: STSM ({i_st}) hoisted before last {upper_reg} producer ({last_up}):\n{dis}"
        );

        let (lok, llog) = cubit(
            &[
                "sched",
                "--arch",
                "sm_120",
                "--mode",
                "list2",
                "-t",
                ISA,
                "--cost",
                "tables/cost_sm120.json",
                p_in.to_str().unwrap(),
                "-o",
                p_l2.to_str().unwrap(),
            ],
            &[],
        );
        assert!(lok, "F5c {label} list2 failed:\n{llog}");
        let l2_txt = std::fs::read_to_string(&p_l2).unwrap();
        let i_st_l = l2_txt.lines().position(|l| l.contains("STSM")).unwrap();
        let last_up_l = l2_txt
            .lines()
            .enumerate()
            .filter(|(_, l)| l.contains(&needle))
            .map(|(i, _)| i)
            .last()
            .unwrap();
        assert!(
            last_up_l < i_st_l,
            "F5c {label} list2 RAW inversion: STSM ({i_st_l}) hoisted before last {upper_reg} producer ({last_up_l}):\n{l2_txt}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm120_tier2_v2_cost_model_and_load_hoist_never_sinks_ldg_or_lds() {
    // Tier-2 v2 cost_sm120.json realistic memory-hierarchy hiding targets:
    let raw: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string("tables/cost_sm120.json").expect("read cost_sm120.json"),
    )
    .expect("valid json");
    let hide = &raw["var_latency_hide_cy"];
    assert_eq!(hide["LDG"].as_f64(), Some(300.0), "LDG hide target must be 300.0");
    assert_eq!(hide["LD"].as_f64(), Some(300.0), "LD hide target must be 300.0");
    assert_eq!(hide["LDGSTS"].as_f64(), Some(150.0), "LDGSTS hide target must be 150.0");
    assert_eq!(hide["LDS"].as_f64(), Some(48.0), "LDS hide target must be 48.0");
    assert_eq!(hide["LDSM"].as_f64(), Some(48.0), "LDSM hide target must be 48.0");

    // 4 back-to-back live-out LDG.E.128 loads ahead of two serialized independent FFMA chains:
    // Tier-2 v1 sank LDG behind every 0-bubble ALU op because mem spacing (4) gave bubble=3 > 0;
    // Tier-2 v2 (`height - 4.0*bubble` + per-block load-position guard) keeps ALL LDGs hoisted
    // while still interleaving the independent FFMA chains to cut static stalls.
    let src = "\
.entry tier2_v2_ldg_hoist
    .reg R0-R79
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R6, R3 ;
    MOV R8, R2 ;
    MOV R10, R3 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    LDG.E.128 R16, desc[UR8][R2.64+0x0] ;
    LDG.E.128 R20, desc[UR8][R2.64+0x100] ;
    LDG.E.128 R24, desc[UR8][R2.64+0x200] ;
    LDG.E.128 R28, desc[UR8][R2.64+0x300] ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R4, R4, R6, R4 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    FFMA R8, R8, R10, R8 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    FADD R4, R4, R8 ;
    FADD R4, R4, R16 ;
    FADD R4, R4, R20 ;
    FADD R4, R4, R24 ;
    FADD R4, R4, R28 ;
    STG.E desc[UR8][R2.64], R4 ;
    EXIT ;
.endentry
";
    let base_env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
    ];
    let mut t2_env = base_env.to_vec();
    t2_env.push(("CUBIT_SCHED_TIER2", "1"));

    let (w_base, _, _, _) = build_and_verify(src, &base_env, "v2_hoist_base");
    let (w_t2, _, log_t2, vlog_t2) = build_and_verify(src, &t2_env, "v2_hoist_t2");

    assert!(
        stall_sum(&w_t2) < stall_sum(&w_base),
        "Tier-2 v2 must still interleave FFMA chains and reduce stalls (base={}, t2={}):\n{log_t2}",
        stall_sum(&w_base),
        stall_sum(&w_t2)
    );
    let ldg_issue_cy_sum = |words: &[Word]| -> u32 {
        let mut cy = 0u32;
        let mut sum = 0u32;
        for w in words {
            if w.text.starts_with("LDG.E.128") {
                sum += cy;
            }
            cy += w.stall;
        }
        sum
    };
    let orig_ldg_t = ldg_issue_cy_sum(&w_base);
    let new_ldg_t = ldg_issue_cy_sum(&w_t2);
    assert!(
        new_ldg_t <= orig_ldg_t,
        "Tier-2 v2 must NEVER delay LDG issue cycles (orig_cy_sum={orig_ldg_t}, new_cy_sum={new_ldg_t}):\n{w_t2:?}"
    );
    let last_ldg = w_t2
        .iter()
        .rposition(|w| w.text.starts_with("LDG.E.128"))
        .unwrap();
    let last_ffma = w_t2
        .iter()
        .rposition(|w| w.text.starts_with("FFMA"))
        .unwrap();
    assert!(
        last_ldg < last_ffma,
        "all LDGs (last={last_ldg}) must stay hoisted ahead of trailing FFMAs (last={last_ffma})"
    );
    assert!(
        vlog_t2.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"),
        "expected clean CUBIT_VERIFY_FLOW:\n{vlog_t2}"
    );
    assert!(
        vlog_t2.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "expected clean DEP_VERIFY:\n{vlog_t2}"
    );
}

#[test]
fn sm120_tier2_v2_anchors_dep_verify_blind_ops_and_enforces_mma_waw_25() {
    // (a) Split-producer 64-bit IADD.64 (`R28` from MOV, `R29` from IADD3), predicate-result
    //     LOP3.LUT P1, and uniform predicate UISETP UP0 are reported by `dep_stall::blind_spots()`
    //     and must be hard-anchored in both `CUBIT_SCHED_TIER2=1` and `cubit sched --mode list2`.
    let src_blind = "\
.entry tier2_v2_blind_anchors
    .reg R0-R63
    .param ptr out
    LDCU.64 UR4, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R6, R2 ;
    MOV R7, R3 ;
    MOV R8, R2 ;
    MOV R9, R3 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    MOV R28, R2 ;
    IADD3 R29, PT, PT, R3, 0x4, RZ ;
    FFMA R6, R6, R7, R6 ;
    FFMA R6, R6, R7, R6 ;
    IADD.64 R28, R28, UR4 ;
    FFMA R8, R8, R9, R8 ;
    FFMA R8, R8, R9, R8 ;
    LOP3.LUT P1, RZ, R6, 0x2, RZ, 0xc0, !PT ;
    FFMA R6, R6, R7, R6 ;
    FFMA R8, R8, R9, R8 ;
    UISETP.NE.AND UP0, UPT, UR4, URZ, UPT ;
    FFMA R6, R6, R7, R6 ;
    FFMA R8, R8, R9, R8 ;
    STG.E desc[UR4][R28.64], R6 ;
    EXIT ;
.endentry
";
    let dir = std::env::temp_dir().join(format!(
        "sm120_tier2_v2_blind_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let p_in = dir.join("blind.sass");
    let p_l2 = dir.join("blind_l2.sass");
    std::fs::write(&p_in, src_blind).unwrap();

    let (lok, llog) = cubit(
        &[
            "sched",
            "--arch",
            "sm_120",
            "--mode",
            "list2",
            "-t",
            ISA,
            "--cost",
            "tables/cost_sm120.json",
            p_in.to_str().unwrap(),
            "-o",
            p_l2.to_str().unwrap(),
        ],
        &[],
    );
    assert!(lok, "list2 on blind ops failed:\n{llog}");
    let in_ops: Vec<&str> = src_blind
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('.'))
        .collect();
    let out_txt = std::fs::read_to_string(&p_l2).unwrap();
    let out_ops: Vec<&str> = out_txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('.'))
        .collect();
    for needle in ["IADD.64 R28", "LOP3.LUT P1", "UISETP.NE.AND UP0"] {
        let p0 = in_ops.iter().position(|l| l.contains(needle)).unwrap();
        let p1 = out_ops.iter().position(|l| l.contains(needle)).unwrap();
        assert_eq!(
            p0, p1,
            "blind op `{needle}` must stay hard-anchored at index {p0}, moved to {p1}:\n{out_txt}"
        );
    }

    // (b) MMA -> non-MMA WAW (`QMMA.SF R44..R47` -> `SHF.R.U32.HI R47`) stays >= 25 cyc under Tier-2 v2!
    let src_waw = "\
.entry tier2_v2_mma_waw
    .reg R0-R127
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R32, R2 ;
    MOV R36, R2 ;
    MOV R40, R3 ;
    MOV R44, R2 ;
    MOV R48, R3 ;
    MOV R52, R2 ;
    MOV R56, R3 ;
    MOV R116, R2 ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    QMMA.SF.16832.F32.E4M3.E2M1.E8 R44, R36, R44, RZ, R116, R55, URZ ;
    FFMA R48, R48, R52, R48 ;
    FFMA R48, R48, R52, R48 ;
    FFMA R56, R56, R40, R56 ;
    FFMA R56, R56, R40, R56 ;
    SHF.R.U32.HI R47, RZ, R32, R41 ;
    IADD3 R60, PT, PT, R47, R48, RZ ;
    IADD3 R60, PT, PT, R60, R56, RZ ;
    STG.E desc[UR8][R2.64], R60 ;
    EXIT ;
.endentry
";
    let t2_env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
        ("CUBIT_SCHED_TIER2", "1"),
    ];
    let (w_waw, _, _, vlog_waw) = build_and_verify(src_waw, &t2_env, "v2_mma_waw");
    let q_idx = w_waw.iter().position(|w| w.text.starts_with("QMMA.SF")).unwrap();
    let shf_idx = w_waw.iter().position(|w| w.text.starts_with("SHF.R.U32.HI R47")).unwrap();
    assert!(q_idx < shf_idx, "SHF WAW overwriter must remain after QMMA");
    let gap: u32 = w_waw[q_idx..shf_idx].iter().map(|w| w.stall).sum();
    assert!(gap >= 25, "QMMA->SHF WAW gap must remain >= 25 cyc under Tier-2 v2 (got {gap})");
    assert!(
        vlog_waw.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "expected clean DEP_VERIFY on MMA WAW:\n{vlog_waw}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm120_tier2_v2_preserves_v46_ldg_distance_ge_350_cycles() {
    // v46-representative hot loop: 6 LDG.E.128 prefetches ahead of interleaved FFMA/IADD3
    // chains + 24 HMMAs, with LDG consumers at the bottom of the loop (>= 400 cyc after LDGs).
    // Tier-2 v2 must preserve average LDG issue-to-wait distance >= 350 cyc (never sinking
    // LDGs onto waits like Tier-2 v1 did!) with 0 spills, 0 RAW/WAR, and [0,0,0,0] DEP_VERIFY.
    let mut body = String::new();
    body.push_str("    LDCU.64 UR8, c[0x0][0x358] ;\n");
    body.push_str("    LDC.64 R2, c[0x0][0x380] ;\n");
    body.push_str("    MOV R4, R2 ;\n    MOV R6, R3 ;\n    MOV R8, R2 ;\n    MOV R10, R3 ;\n");
    body.push_str("    MOV R12, 0x10 ;\n    MOV R14, R2 ;\n");
    body.push_str("L_v46_loop:\n");
    for i in 0..6 {
        let dst = 20 + i * 4;
        body.push_str(&format!(
            "    LDG.E.128 R{dst}, desc[UR8][R2.64+{:#x}] ;\n",
            i * 0x100
        ));
    }
    for _ in 0..6 {
        body.push_str("    FFMA R4, R4, R6, R4 ;\n");
    }
    for _ in 0..6 {
        body.push_str("    FFMA R8, R8, R10, R8 ;\n");
    }
    for k in 0..24 {
        let acc = 48 + (k % 4) * 4;
        body.push_str(&format!("    HMMA.16816.F32 R{acc}, R64, R68, R{acc} ;\n"));
        body.push_str("    IADD3 R14, PT, PT, R14, 0x1, RZ ;\n");
    }
    body.push_str("    FADD R4, R4, R20 ;\n    FADD R4, R4, R24 ;\n    FADD R4, R4, R28 ;\n");
    body.push_str("    FADD R8, R8, R32 ;\n    FADD R8, R8, R36 ;\n    FADD R8, R8, R40 ;\n");
    body.push_str("    IADD3 R12, PT, PT, R12, -0x1, RZ ;\n");
    body.push_str("    ISETP.NE.AND P0, PT, R12, RZ, PT ;\n");
    body.push_str("    @P0 BRA L_v46_loop ;\n");
    body.push_str("    STG.E desc[UR8][R2.64], R4 ;\n");
    body.push_str("    EXIT ;\n");
    let src = format!(".entry v46_ldg_dist_probe\n    .reg R0-R95\n    .param ptr out\n{body}.endentry\n");

    let t2_env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_SM120", "v5"),
        ("CUBIT_SCHED_TIER2", "1"),
    ];

    let dir = std::env::temp_dir().join(format!(
        "sm120_tier2_v2_v46_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let p_in = dir.join("v46.sass");
    let p_cub = dir.join("v46.cubin");
    std::fs::write(&p_in, &src).unwrap();

    let (ok, log) = cubit(&["asm", "-t", ISA, p_in.to_str().unwrap(), "-o", p_cub.to_str().unwrap()], &t2_env);
    assert!(ok, "v46 Tier-2 v2 asm failed:\n{log}");
    assert!(log.contains("tier2 reorder:") && log.contains("0 spills"), "expected tier2 log:\n{log}");
    let (dok, frozen) = cubit(&["disassemble", "-t", ISA, "--frozen", p_cub.to_str().unwrap()], &[]);
    assert!(dok, "disasm failed:\n{frozen}");

    // Parse (wait_mask, wb, stall, text) and measure average LDG issue-to-wait distance!
    let mut recs: Vec<(u8, Option<u8>, u32, String)> = Vec::new();
    for line in frozen.lines() {
        let Some(s) = line.find("[B") else { continue };
        let Some(e) = line[s..].find(']') else { continue };
        let f: Vec<&str> = line[s + 1..s + e].split(':').collect();
        if f.len() != 5 { continue; }
        let mut wm = 0u8;
        for ch in f[0].chars().skip(1) {
            if let Some(d) = ch.to_digit(10) { wm |= 1 << d; }
        }
        let wb = f[2].chars().nth(1).and_then(|c| c.to_digit(10)).map(|d| d as u8);
        let st = f[4].trim_start_matches('S').parse::<u32>().unwrap_or(1);
        recs.push((wm, wb, st, line[s + e + 1..].trim().to_string()));
    }
    let mut dists = Vec::new();
    for (i, &(_, wb, _, ref txt)) in recs.iter().enumerate() {
        if txt.starts_with("LDG.E.128") {
            let b = wb.expect("LDG must carry write barrier");
            let mut cy = 0u32;
            for j in (i + 1)..recs.len() {
                cy += recs[j - 1].2;
                if (recs[j].0 & (1 << b)) != 0 {
                    dists.push(cy);
                    break;
                }
            }
        }
    }
    assert_eq!(dists.len(), 6, "expected 6 LDGs with waits, got {dists:?}");
    let avg = dists.iter().sum::<u32>() as f64 / dists.len() as f64;
    assert!(
        avg >= 350.0,
        "v46 average LDG issue-to-wait distance must stay >= 350 cyc under Tier-2 v2 (got {avg:.1} cyc, dists={dists:?})"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
