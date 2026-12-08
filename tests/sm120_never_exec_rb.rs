//! SM120 `@!PT LDS RZ, [RZ]` phantom read-barrier and `RZ` (`255`) leak fix (KNOWN_ISSUES A98).
//!
//! Previously:
//! 1. `scheduling_pass::load_addr_gprs()` pushed `r == 255` (`RZ`) as a late-latched address GPR
//!    (and could push `r + 1 == 255` for wide loads on `R254`).
//! 2. `reallocate_barriers_in()` did not skip `sync_class::never_executes()` (`@!PT ...`) words
//!    when allocating WAR read barriers under `CUBIT_SYNC_CLASSES=1`.
//!
//! Under `CUBIT_SYNC_CLASSES=1 CUBIT_WAIT_POLICY=1` (or `CUBIT_SB_SHARE=1`), `first_overwriters()`
//! walked `rb_early = 64` instructions from every `@!PT LDS RZ, [RZ]` padding word (since nothing
//! writes `RZ`), emitting synthetic early waiters and arming phantom `:R` read barriers that
//! clogged SM120's non-copy scoreboards and injected phantom barrier-arm stalls.

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");

#[derive(Debug, Clone)]
struct Word {
    wait: u8,
    rb: Option<u8>,
    wb: Option<u8>,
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

fn parse_word(line: &str) -> Option<Word> {
    let t = line.trim_start();
    let rest = match t.find('[') {
        Some(0) => t,
        Some(p) if t[..p].trim_end().ends_with(':') => &t[p..],
        _ => return None,
    };
    let close = rest.find(']')?;
    let f: Vec<&str> = rest[1..close].split(':').collect();
    if f.len() != 5 || !f[0].starts_with('B') || !f[4].starts_with('S') {
        return None;
    }
    let wait = f[0][1..]
        .chars()
        .filter_map(|c| c.to_digit(10))
        .fold(0u8, |m, b| m | (1 << b));
    let bar = |s: &str| s[1..].parse::<u8>().ok();
    Some(Word {
        wait,
        rb: bar(f[1]),
        wb: bar(f[2]),
        stall: f[4][1..].parse().ok()?,
        text: rest[close + 1..].trim().trim_end_matches(';').trim().to_string(),
    })
}

fn build_and_disasm(src_text: &str, env: &[(&str, &str)], tag: &str) -> (Vec<Word>, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm120_never_exec_rb_{}_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst),
        tag
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let cub = dir.join("k.cubin");
    std::fs::write(&src, src_text).unwrap();
    let (ok, log) = cubit(&["asm", "-t", ISA, src.to_str().unwrap(), "-o", cub.to_str().unwrap()], env);
    assert!(ok, "asm {tag} failed:\n{log}");
    let (dok, frozen) = cubit(&["disassemble", "-t", ISA, "--frozen", cub.to_str().unwrap()], &[]);
    assert!(dok, "disassemble {tag} failed:\n{frozen}");
    let _ = std::fs::remove_dir_all(&dir);
    let words: Vec<Word> = frozen.lines().filter_map(parse_word).collect();
    assert!(!words.is_empty(), "no instructions decoded for {tag}:\n{frozen}");
    (words, log)
}

#[test]
fn sm120_at_not_pt_lds_rz_gets_no_read_barrier_and_zero_waiters() {
    // Loop with four @!PT LDS RZ, [RZ] padding words ahead of LDGSTS + LDS.128 + QMMA.
    // Under CUBIT_SYNC_CLASSES=1 CUBIT_WAIT_POLICY=1, none of the never-executed @!PT
    // padding words may arm a read or write barrier, nor trigger synthetic rb_early waiters.
    let mut body = String::from(
        ".entry never_exec_rb_loop\n\
         .reg R0-R63\n\
         .param ptr out\n\
         LDCU.64 UR8, c[0x0][0x358] ;\n\
         LDC.64 R2, c[0x0][0x380] ;\n\
         MOV R4, RZ ;\n\
         MOV R6, RZ ;\n\
         MOV R8, RZ ;\n\
         MOV R12, RZ ;\n\
         MOV R16, RZ ;\n\
         MOV R20, RZ ;\n\
         MOV R24, RZ ;\n\
         MOV R28, RZ ;\n\
         MOV R32, RZ ;\n\
         MOV R40, RZ ;\n\
         MOV R44, RZ ;\n\
         MOV R48, RZ ;\n\
         MOV R50, RZ ;\n\
         UMOV UR6, 0x0 ;\n\
         L_loop:\n\
         @!PT LDS RZ, [RZ] ;\n\
         @!PT LDS RZ, [RZ] ;\n\
         @!PT LDS RZ, [RZ] ;\n\
         @!PT LDS RZ, [RZ] ;\n\
         LDGSTS.E.BYPASS.128 [R4], desc[UR8][R2.64] ;\n\
         LDGDEPBAR ;\n\
         DEPBAR.LE SB0, 0x0 ;\n\
         LDS.128 R32, [R4] ;\n\
         LDS.64 R40, [R4+0x10] ;\n",
    );
    // Enough straight-line ALU work inside the loop to exceed rb_early=64 if RZ leaks.
    for k in 0..68 {
        let r = 8 + (k % 2);
        body.push_str(&format!("    IADD3 R{r}, PT, PT, R{r}, 0x1, RZ ;\n"));
    }
    body.push_str(
        "    QMMA.SF.16832.F32.E4M3.E4M3.E8 R12, R32, R40, R12, R48, R50, UR6 ;\n\
         IADD3 R6, PT, PT, R6, 0x1, RZ ;\n\
         ISETP.LT.AND P0, PT, R6, 0x4, PT ;\n\
         @P0 BRA L_loop ;\n\
         STG.E desc[UR8][R2.64], R12 ;\n\
         EXIT ;\n\
         .endentry\n",
    );

    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
        ("CUBIT_DEP_VERIFY", "1"),
        ("CUBIT_DUMP_COLOUR", "1"),
    ];
    let (words, log) = build_and_disasm(&body, &env, "loop");

    let pad_words: Vec<(usize, &Word)> = words
        .iter()
        .enumerate()
        .filter(|(_, w)| w.text.starts_with("@!PT LDS RZ, [RZ]"))
        .collect();
    assert_eq!(pad_words.len(), 4, "expected 4 @!PT LDS RZ, [RZ] pads:\n{words:?}");

    for (idx, w) in &pad_words {
        assert_eq!(
            w.rb, None,
            "never-executed pad [{idx}] `{}` must NOT arm a read barrier (got R{:?}); log:\n{log}",
            w.text, w.rb
        );
        assert_eq!(
            w.wb, None,
            "never-executed pad [{idx}] `{}` must NOT arm a write barrier (got W{:?}); log:\n{log}",
            w.text, w.wb
        );
        assert_eq!(
            w.wait, 0,
            "never-executed pad [{idx}] `{}` must NOT carry wait bits (got {:06b})",
            w.text, w.wait
        );
        assert_eq!(
            w.stall, 1,
            "never-executed pad [{idx}] `{}` should stay at S01 without phantom barrier-arm stall (got S{:02})",
            w.text, w.stall
        );
    }

    // Confirm allocator colour log contains zero rb[...] entries for any @!PT pad index.
    for (idx, _) in &pad_words {
        let needle = format!("rb[{idx}]");
        assert!(
            !log.contains(&needle),
            "allocator must not allocate a read-barrier use `{needle}` for never-executed @!PT pad:\n{log}"
        );
    }

    assert!(
        log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"),
        "expected clean CUBIT_VERIFY_FLOW:\n{log}"
    );
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "expected clean DEP_VERIFY:\n{log}"
    );
}

#[test]
fn sm120_never_exec_real_addr_and_live_rz_base_arm_no_read_barrier() {
    // Tests both fixes independently:
    //  (a) `@!PT LDS RZ, [R4]` with `R4` overwritten immediately after (never_executes guard).
    //  (b) Live `LDS R6, [RZ+0x10]` inside a long block under CUBIT_WAIT_POLICY=1 (`r < 255` guard).
    let mut body = String::from(
        ".entry rz_and_never_exec_probe\n\
         .reg R0-R31\n\
         .param ptr out\n\
         LDCU.64 UR8, c[0x0][0x358] ;\n\
         LDC.64 R2, c[0x0][0x380] ;\n\
         MOV R4, RZ ;\n\
         @!PT LDS RZ, [R4] ;\n\
         IADD3 R4, PT, PT, R4, 0x4, RZ ;\n\
         LDS R6, [RZ+0x10] ;\n\
         MOV R8, RZ ;\n",
    );
    for _ in 0..70 {
        body.push_str("    IADD3 R8, PT, PT, R8, 0x1, RZ ;\n");
    }
    body.push_str(
        "    IADD3 R8, PT, PT, R8, R6, R4 ;\n\
         STG.E desc[UR8][R2.64], R8 ;\n\
         EXIT ;\n\
         .endentry\n",
    );

    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
        ("CUBIT_DEP_VERIFY", "1"),
    ];
    let (words, log) = build_and_disasm(&body, &env, "rz_and_never_exec");

    let pad = words
        .iter()
        .find(|w| w.text.starts_with("@!PT LDS RZ, [R4]"))
        .expect("missing @!PT LDS RZ, [R4]");
    assert_eq!(
        pad.rb, None,
        "@!PT LDS RZ, [R4] must not arm a read barrier even when R4 is overwritten:\n{words:?}"
    );

    let live_rz = words
        .iter()
        .find(|w| w.text.starts_with("LDS R6,"))
        .expect("missing LDS R6, [0x10] / [RZ+0x10]");
    assert_eq!(
        live_rz.rb, None,
        "LDS R6, [RZ+0x10] has only RZ as base and must not arm a read barrier:\n{words:?}"
    );
    assert!(
        live_rz.wb.is_some(),
        "live LDS R6, [RZ+0x10] must still arm its write barrier for R6:\n{words:?}"
    );

    assert!(
        log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"),
        "expected clean CUBIT_VERIFY_FLOW:\n{log}"
    );
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "expected clean DEP_VERIFY:\n{log}"
    );
}
