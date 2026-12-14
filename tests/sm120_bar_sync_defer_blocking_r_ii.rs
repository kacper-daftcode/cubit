//! `BAR.SYNC.DEFER_BLOCKING_R_II` & `BAR.SYNC.DEFER_BLOCKING_R` (`0x51d`) table sync
//! and `BAR.SYNC*` GPR `src_regs` / `late_operands` read-barrier awareness (`A108`).
//!
//! Covers:
//! 1. Exact 128-bit decode & re-encode roundtrip on `sm120.json.gz` and `sm121a.json.gz`
//!    for all 12 production GEMV `0x51d` words (`R4/R5/R32/R45/R52, 0x80` including
//!    predicated `@!P5 BAR.SYNC.DEFER_BLOCKING R32, 0x80`), elided zero-count twin
//!    `BAR.SYNC.DEFER_BLOCKING R0` / `@!P5 BAR.SYNC.DEFER_BLOCKING R32`, and fail-closed
//!    rejection of explicit `, 0x0` via `claim_forbid`.
//! 2. `BAR.SYNC*` with GPR operand(s) (`< 255`) reports those GPRs in `src_regs` and
//!    `late_operands`, so `reallocate_barriers` allocates a read barrier `:R` protecting
//!    the barrier-ID register against subsequent overwriters (matching vendor `12/12`),
//!    `CUBIT_VERIFY_FLOW=1` audits WAR overwrites on `BAR.SYNC*` `:R`, and immediate-only
//!    `BAR.SYNC.DEFER_BLOCKING 0x0` remains untouched (`read_bar = None`, `classify = None`).

use cubit::decoder::DecodeIndex;
use cubit::encoder::encode_instruction;
use cubit::parse_sass;
use cubit::printer::to_sass_lossless;
use cubit::scheduling::{decode_control_code, encode_control_code, inject_sched_into_code128};
use cubit::table::IsaTable;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const TB120: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");
const TB121: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm121a.json.gz");
const CLEAN_DEP: &str = "DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default";

#[derive(Debug, Clone)]
struct Word {
    wait_mask: u8,
    rb: Option<u8>,
    wb: Option<u8>,
    stall: u8,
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
        if parts.len() != 5 || !parts[4].starts_with('S') {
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
        let stall: u8 = parts[4][1..].parse().unwrap_or(0);
        let text = line[s + e + 1..].trim().to_string();
        out.push(Word { wait_mask, rb, wb, stall, text });
    }
    out
}

fn run_cubit(args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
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

#[test]
fn sm120_bar_sync_defer_blocking_r_ii_and_r_roundtrip_all_12_vendor_words() {
    // All 12 verbatim production 0x51d words (mt4 x2, mt3 x2, mt2 x2, mt1 x2, sk1 a x2, sk1 b x2)
    // plus canonical zero-count R0 and guarded zero-count @!P5 R32.
    let cases: &[(u128, &str, &str)] = &[
        (0x0001ec0000010000000200040000751du128, "BAR.SYNC.DEFER_BLOCKING R4, 0x80", "BAR.SYNC.DEFER_BLOCKING_R_II"),
        (0x0001ec0000010000000200040000751du128, "BAR.SYNC.DEFER_BLOCKING R4, 0x80", "BAR.SYNC.DEFER_BLOCKING_R_II"),
        (0x0003ec0000010000000200340000751du128, "BAR.SYNC.DEFER_BLOCKING R52, 0x80", "BAR.SYNC.DEFER_BLOCKING_R_II"),
        (0x0003ec0000010000000200340000751du128, "BAR.SYNC.DEFER_BLOCKING R52, 0x80", "BAR.SYNC.DEFER_BLOCKING_R_II"),
        (0x0001e200000100000002002d0000751du128, "BAR.SYNC.DEFER_BLOCKING R45, 0x80", "BAR.SYNC.DEFER_BLOCKING_R_II"),
        (0x0001e200000100000002002d0000751du128, "BAR.SYNC.DEFER_BLOCKING R45, 0x80", "BAR.SYNC.DEFER_BLOCKING_R_II"),
        (0x0001e20000010000000200050000751du128, "BAR.SYNC.DEFER_BLOCKING R5, 0x80", "BAR.SYNC.DEFER_BLOCKING_R_II"),
        (0x0001e20000010000000200050000751du128, "BAR.SYNC.DEFER_BLOCKING R5, 0x80", "BAR.SYNC.DEFER_BLOCKING_R_II"),
        (0x0001e20000010000000200200000751du128, "BAR.SYNC.DEFER_BLOCKING R32, 0x80", "BAR.SYNC.DEFER_BLOCKING_R_II"),
        (0x0003e20000010000000200200000751du128, "BAR.SYNC.DEFER_BLOCKING R32, 0x80", "BAR.SYNC.DEFER_BLOCKING_R_II"),
        (0x0005e20000010000000200200000d51du128, "@!P5 BAR.SYNC.DEFER_BLOCKING R32, 0x80", "BAR.SYNC.DEFER_BLOCKING_R_II"),
        (0x0001e20000010000000200200000d51du128, "@!P5 BAR.SYNC.DEFER_BLOCKING R32, 0x80", "BAR.SYNC.DEFER_BLOCKING_R_II"),
        (0x000fe20000010000000000000000751du128, "BAR.SYNC.DEFER_BLOCKING R0", "BAR.SYNC.DEFER_BLOCKING_R"),
        (0x000fe20000010000000000200000d51du128, "@!P5 BAR.SYNC.DEFER_BLOCKING R32", "BAR.SYNC.DEFER_BLOCKING_R"),
    ];

    for tb_path in [TB120, TB121] {
        let tbl = IsaTable::load(Path::new(tb_path)).expect("load ISA table");
        let idx = DecodeIndex::build(&tbl);
        for &(word, want_txt, want_key) in cases {
            let d = idx
                .decode(word, 0, &tbl)
                .unwrap_or_else(|e| panic!("{tb_path}: word 0x{word:032x} failed to decode: {e}"));
            assert_eq!(d.key, want_key, "{tb_path}: key mismatch for 0x{word:032x}");
            let got_txt = to_sass_lossless(&d);
            assert_eq!(
                got_txt.trim(),
                want_txt,
                "{tb_path}: text mismatch for 0x{word:032x}"
            );
            let mut insn = parse_sass(&got_txt, 0).expect("parse decoded SASS");
            insn.ctrl = decode_control_code(((word >> 105) & 0x1ffff) as u32);
            insn.hand_sched = true;
            let raw = encode_instruction(&insn, &tbl).expect("re-encode");
            let re = inject_sched_into_code128(raw, encode_control_code(&insn.ctrl));
            assert_eq!(
                re, word,
                "{tb_path}: bit-exact roundtrip mismatch for `{want_txt}`: got 0x{re:032x}, want 0x{word:032x}"
            );
        }
        // Zero-count two-operand spelling must fail closed via claim_forbid.
        let bad = parse_sass("BAR.SYNC.DEFER_BLOCKING R4, 0x0", 0).expect("parse zero-count R_II");
        assert!(
            encode_instruction(&bad, &tbl).is_err(),
            "{tb_path}: BAR.SYNC.DEFER_BLOCKING R4, 0x0 must fail closed via claim_forbid"
        );
    }
}

#[test]
fn sm120_bar_sync_gpr_src_regs_and_late_operands_read_barrier() {
    let dir = std::env::temp_dir().join(format!(
        "sm120_bar051d_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // Unfrozen kernel with:
    //  - BAR.SYNC.DEFER_BLOCKING R32, 0x80 followed by an overwriter of R32 -> MUST get :R + wait
    //  - BAR.SYNC.DEFER_BLOCKING R4 followed by an overwriter of R4 -> MUST get :R + wait
    //  - BAR.SYNC.DEFER_BLOCKING 0x0 (immediate-only) -> MUST keep R- (no read barrier)
    let src = "\
.entry bar_sync_gpr_rb_probe
    .reg R0-R47
    .param ptr out
    MOV R32, 0x1 ;
    MOV R4, 0x2 ;
    BAR.SYNC.DEFER_BLOCKING R32, 0x80 ;
    IADD3 R32, PT, PT, R32, 0x1, RZ ;
    BAR.SYNC.DEFER_BLOCKING R4 ;
    IADD3 R4, PT, PT, R4, 0x1, RZ ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    IADD3 R10, PT, PT, R32, R4, RZ ;
    EXIT ;
.endentry
";
    let src_p = dir.join("k.sass");
    let cub_p = dir.join("k.cubin");
    std::fs::write(&src_p, src).unwrap();

    let modes: &[(&str, &[(&str, &str)])] = &[
        ("default", &[]),
        (
            "sched2_sm120",
            &[
                ("CUBIT_SYNC_CLASSES", "1"),
                ("CUBIT_SCHED2", "1"),
                ("CUBIT_SCHED2_LAT", "sm120"),
                ("CUBIT_SCHED2_MEMSTALL", "table"),
                ("CUBIT_SCHED2_LOWER", "1"),
                ("CUBIT_WAIT_POLICY", "1"),
                ("CUBIT_MMA_PTXAS", "1"),
                ("CUBIT_DEP_VERIFY", "100"),
                ("CUBIT_VERIFY", "1"),
                ("CUBIT_VERIFY_FLOW", "1"),
            ],
        ),
    ];

    for &(tag, env) in modes {
        let (ok, log) = run_cubit(
            &["asm", src_p.to_str().unwrap(), "-t", TB120, "-o", cub_p.to_str().unwrap()],
            env,
        );
        assert!(ok, "{tag}: cubit asm failed:\n{log}");
        if tag == "sched2_sm120" {
            assert!(log.contains(CLEAN_DEP), "{tag}: DEP_VERIFY not clean:\n{log}");
            assert!(
                log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,"),
                "{tag}: CUBIT_VERIFY_FLOW not clean:\n{log}"
            );
        }
        let (dok, fz) = run_cubit(&["disassemble", "--frozen", cub_p.to_str().unwrap(), "-t", TB120], &[]);
        assert!(dok, "{tag}: disassemble failed:\n{fz}");
        assert!(!fz.contains("__raw__"), "{tag}: unexpected __raw__:\n{fz}");
        let words = parse_frozen(&fz);

        let b32 = words
            .iter()
            .position(|w| w.text.starts_with("BAR.SYNC.DEFER_BLOCKING R32, 0x80"))
            .unwrap_or_else(|| panic!("{tag}: missing R32, 0x80 in:\n{fz}"));
        let rb32 = words[b32].rb.unwrap_or_else(|| {
            panic!("{tag}: BAR.SYNC.DEFER_BLOCKING R32, 0x80 must carry a :R read barrier:\n{fz}")
        });
        assert_eq!(words[b32].wb, None, "{tag}: BAR.SYNC must not carry a :W write barrier");
        if tag == "default" {
            assert!(words[b32].stall >= 6, "{tag}: default BAR.SYNC stall must stay >= 6");
        } else {
            assert!(words[b32].stall >= 1, "{tag}: sched2 BAR.SYNC stall must be >= 1");
        }
        let ow32 = words[b32 + 1..]
            .iter()
            .position(|w| w.text.starts_with("IADD3 R32,"))
            .unwrap()
            + b32
            + 1;
        assert!(
            ((b32 + 1)..=ow32).any(|k| (words[k].wait_mask & (1 << rb32)) != 0),
            "{tag}: overwriter of R32 must wait on R{rb32}:\n{fz}"
        );

        let b4 = words
            .iter()
            .position(|w| w.text.starts_with("BAR.SYNC.DEFER_BLOCKING R4 ;"))
            .unwrap_or_else(|| panic!("{tag}: missing BAR.SYNC.DEFER_BLOCKING R4 in:\n{fz}"));
        let rb4 = words[b4].rb.unwrap_or_else(|| {
            panic!("{tag}: BAR.SYNC.DEFER_BLOCKING R4 must carry a :R read barrier:\n{fz}")
        });
        assert_eq!(words[b4].wb, None, "{tag}: BAR.SYNC R4 must not carry a :W write barrier");
        let ow4 = words[b4 + 1..]
            .iter()
            .position(|w| w.text.starts_with("IADD3 R4,"))
            .unwrap()
            + b4
            + 1;
        assert!(
            ((b4 + 1)..=ow4).any(|k| (words[k].wait_mask & (1 << rb4)) != 0),
            "{tag}: overwriter of R4 must wait on R{rb4}:\n{fz}"
        );

        let b0 = words
            .iter()
            .position(|w| w.text.starts_with("BAR.SYNC.DEFER_BLOCKING 0x0"))
            .unwrap();
        assert_eq!(
            words[b0].rb, None,
            "{tag}: immediate-only BAR.SYNC.DEFER_BLOCKING 0x0 must NOT carry :R:\n{fz}"
        );
    }

    // Immediate-only BAR.SYNC still returns None from sync_class::classify.
    let imm_bar = parse_sass("BAR.SYNC.DEFER_BLOCKING 0x0", 0).unwrap();
    assert!(cubit::sync_class::classify(&imm_bar).is_none());

    // Hand-frozen unwaited WAR overwrite of BAR.SYNC.DEFER_BLOCKING R32, 0x80 (:R0) is caught by CUBIT_VERIFY_FLOW=1.
    let bad_war = "\
.entry bar_sync_war_catch
    .reg R0-R47
    .param ptr out
    [B------:R-:W-:Y:S05] MOV R32, 0x1 ;
    [B------:R0:W-:Y:S06] BAR.SYNC.DEFER_BLOCKING R32, 0x80 ;
    [B------:R-:W-:Y:S01] IADD3 R32, PT, PT, R32, 0x1, RZ ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let bad_p = dir.join("bad_war.sass");
    std::fs::write(&bad_p, bad_war).unwrap();
    let (_, wlog) = run_cubit(
        &["asm", bad_p.to_str().unwrap(), "-t", TB120, "-o", cub_p.to_str().unwrap()],
        &[("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_VERIFY", "1"), ("CUBIT_VERIFY_FLOW", "1")],
    );
    assert!(
        wlog.contains("FLOW WAR:") && wlog.contains("BAR.SYNC.DEFER_BLOCKING"),
        "CUBIT_VERIFY_FLOW must catch unwaited WAR overwrite of BAR.SYNC R32:\n{wlog}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm120_bar_sync_defer_blocking_r_ii_s01_non_mem_and_s06_before_lds() {
    // Verify `stall_base == 1` in both sm120.json.gz and sm121a.json.gz on both 0x51d forms.
    for tb_path in [TB120, TB121] {
        let raw = cubit::table::read_table_bytes(Path::new(tb_path)).expect("read table");
        let val: serde_json::Value = serde_json::from_slice(&raw).expect("parse table json");
        for key in ["BAR.SYNC.DEFER_BLOCKING_R_II", "BAR.SYNC.DEFER_BLOCKING_R"] {
            let sb = val["instructions"][key]["scheduling"]["stall_base"].as_u64();
            assert_eq!(sb, Some(1), "{tb_path}: {key} must have stall_base == 1 (got {sb:?})");
        }
    }

    let dir = std::env::temp_dir().join(format!(
        "bar_sync_s01_test_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let sched2_env: &[(&str, &str)] = &[
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
        ("CUBIT_DEP_VERIFY", "100"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
    ];

    // 1. Followed by non-memory ALUs (matching woa_v3c_sk1/mt1/mt2): gets S01 (NOT S06!),
    //    while immediate-only BAR.SYNC.DEFER_BLOCKING 0x0 keeps S06 (0 SM120 baseline drift).
    let non_mem_src = "\
.entry bar_sync_r_ii_s01
    .reg R0-R63
    .param ptr out
    MOV R32, 0x0 ;
    BAR.SYNC.DEFER_BLOCKING R32, 0x80 ;
    IADD3 R10, PT, PT, R10, 0x1, RZ ;
    IADD3 R11, PT, PT, R11, 0x1, RZ ;
    IADD3 R12, PT, PT, R12, 0x1, RZ ;
    IADD3 R13, PT, PT, R13, 0x1, RZ ;
    IADD3 R14, PT, PT, R14, 0x1, RZ ;
    IADD3 R15, PT, PT, R15, 0x1, RZ ;
    LDS R20, [R10] ;
    IADD3 R32, PT, PT, R32, 0x1, RZ ;
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    IADD3 R16, PT, PT, R16, 0x1, RZ ;
    EXIT ;
.endentry
";
    let p1 = dir.join("s01.sass");
    let c1 = dir.join("s01.cubin");
    std::fs::write(&p1, non_mem_src).unwrap();
    let (ok1, log1) = run_cubit(&["asm", p1.to_str().unwrap(), "-t", TB120, "-o", c1.to_str().unwrap()], sched2_env);
    assert!(ok1 && log1.contains(CLEAN_DEP), "s01 asm/dep failed:\n{log1}");
    let (dok1, fz1) = run_cubit(&["disassemble", "--frozen", c1.to_str().unwrap(), "-t", TB120], &[]);
    assert!(dok1, "s01 disasm failed:\n{fz1}");
    let w1 = parse_frozen(&fz1);
    let bar_r = w1.iter().find(|w| w.text.starts_with("BAR.SYNC.DEFER_BLOCKING R32, 0x80")).unwrap();
    let bar_0 = w1.iter().find(|w| w.text.starts_with("BAR.SYNC.DEFER_BLOCKING 0x0")).unwrap();
    assert_eq!(bar_r.stall, 1, "BAR.SYNC.DEFER_BLOCKING R32, 0x80 before non-mem ALUs must get S01:\n{fz1}");
    assert_eq!(bar_0.stall, 6, "Immediate BAR.SYNC.DEFER_BLOCKING 0x0 must keep S06:\n{fz1}");

    // 2. Immediately followed by LDS (BUG-479 `bar -> mem = 6`): dep_stall raises to S06!
    let mem_src = "\
.entry bar_sync_r_ii_s06_mem
    .reg R0-R63
    .param ptr out
    MOV R32, 0x0 ;
    MOV R10, 0x0 ;
    BAR.SYNC.DEFER_BLOCKING R32, 0x80 ;
    LDS R20, [R10] ;
    IADD3 R32, PT, PT, R32, R20, RZ ;
    EXIT ;
.endentry
";
    let p2 = dir.join("s06.sass");
    let c2 = dir.join("s06.cubin");
    std::fs::write(&p2, mem_src).unwrap();
    let (ok2, log2) = run_cubit(&["asm", p2.to_str().unwrap(), "-t", TB120, "-o", c2.to_str().unwrap()], sched2_env);
    assert!(ok2 && log2.contains(CLEAN_DEP), "s06 asm/dep failed:\n{log2}");
    let (dok2, fz2) = run_cubit(&["disassemble", "--frozen", c2.to_str().unwrap(), "-t", TB120], &[]);
    assert!(dok2, "s06 disasm failed:\n{fz2}");
    let w2 = parse_frozen(&fz2);
    let bar_m = w2.iter().find(|w| w.text.starts_with("BAR.SYNC.DEFER_BLOCKING R32, 0x80")).unwrap();
    assert!(bar_m.stall >= 6, "BAR.SYNC.DEFER_BLOCKING R32, 0x80 immediately before LDS must get >= S06:\n{fz2}");

    let _ = std::fs::remove_dir_all(&dir);
}
