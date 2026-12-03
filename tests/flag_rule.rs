//! `CUBIT_FLAG_RULE=<1 | kinds | none>` (opt-in, default off; with `CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>`):
//! one pass behind every stall-moving pass and `settle_reuse`, in front of the encoder, that writes the yield
//! flag bit alone from the written stall counts (and drops `.reuse` marks on words it leaves flagless).
//!
//! Every text is a kernel WITHOUT control codes; `cubit asm` schedules it and `cubit disassemble --frozen`
//! gives the words back with the final `[B......:R.:W.:F:S..]` control codes and operands.

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");
const RECIPE: [(&str, &str); 9] = [
    ("CUBIT_SYNC_CLASSES", "1"),
    ("CUBIT_WAIT_POLICY", "1"),
    ("CUBIT_SB_KIND", "wide"),
    ("CUBIT_WAIT_DRAINED", "paths"),
    ("CUBIT_SCHED2", "1"),
    ("CUBIT_SCHED2_LAT", "sm120"),
    ("CUBIT_SCHED2_MEMSTALL", "table"),
    ("CUBIT_SCHED2_LOWER", "1"),
    ("CUBIT_MMA_PTXAS", "1"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Word {
    wait: String,
    read_bar: String,
    write_bar: String,
    yield_flag: bool,
    stall: u8,
    text: String,
}

struct Build {
    words: Vec<Word>,
    cubin: Vec<u8>,
    log: String,
    ok: bool,
}

impl Build {
    fn find(&self, needle: &str) -> &Word {
        self.words
            .iter()
            .find(|w| w.text.contains(needle))
            .unwrap_or_else(|| panic!("no word containing `{needle}` in:\n{}", self.log))
    }
}

fn build(body: &str, more: &[(&str, &str)]) -> Build {
    let dir = std::env::temp_dir().join(format!(
        "flagrule_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(
        &src,
        format!(".entry flag_rule_probe\n    .reg R0-R63\n    .param ptr out\n{body}.endentry\n"),
    )
    .unwrap();
    let mut env: Vec<(String, String)> = RECIPE
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    for (k, v) in more {
        env.retain(|(have, _)| have != k);
        if !v.is_empty() {
            env.push((k.to_string(), v.to_string()));
        }
    }
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", "-t", TABLE, src.to_str().unwrap(), "-o", out.to_str().unwrap()])
        .env_clear()
        .envs(env)
        .output()
        .expect("run cubit");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let mut b = Build {
        words: Vec::new(),
        cubin: Vec::new(),
        log,
        ok: o.status.success(),
    };
    if b.ok {
        let d = Command::new(env!("CARGO_BIN_EXE_cubit"))
            .args(["disassemble", "--frozen", out.to_str().unwrap(), "-t", TABLE])
            .env_clear()
            .output()
            .expect("run cubit");
        assert!(d.status.success(), "disassemble: {}", String::from_utf8_lossy(&d.stderr));
        for line in String::from_utf8_lossy(&d.stdout).lines() {
            let Some(open) = line.find("[B") else { continue };
            let Some(close) = line[open..].find(']') else { continue };
            let parts: Vec<&str> = line[open + 1..open + close].split(':').collect();
            if parts.len() != 5 {
                continue;
            }
            let Some(stall) = parts[4].strip_prefix('S').and_then(|n| n.parse::<u8>().ok()) else {
                continue;
            };
            b.words.push(Word {
                wait: parts[0].to_string(),
                read_bar: parts[1].to_string(),
                write_bar: parts[2].to_string(),
                yield_flag: parts[3] == "Y",
                stall,
                text: line[open + close + 1..]
                    .trim()
                    .trim_end_matches(';')
                    .trim()
                    .to_string(),
            });
        }
        b.cubin = std::fs::read(&out).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
    b
}

/// Plain ALU hold (S04), plain NOP hold (S03), MMA operand hold (S08), and a non-plain branch (S05).
const KINDS_KERNEL: &str = "    S2R R2, SR_TID.X ;
    S2R R3, SR_CTAID.X ;
    MOV R20, R2 ;
    MOV R12, R3 ;
    MOV R32, RZ ;
    MOV R33, RZ ;
    MOV R34, RZ ;
    MOV R35, RZ ;
    MOV R40, R2 ;
    MOV R42, R3 ;
    IADD3 R10, PT, PT, R2, 0x1, RZ ;
    IADD3 R11, PT, PT, R10, 0x2, RZ ;
    IADD3 R14, PT, PT, R3, 0x3, RZ ;
    NOP ;
    IADD3 R15, PT, PT, R14, 0x4, RZ ;
    QMMA.SF.16832.F32.E4M3.E2M1.E8 R32, R20, R12, R32, R40, R42, URZ ;
    MOV R20, R11 ;
    BRA done ;
done:
    IADD3 R16, PT, PT, R15, R20, RZ ;
    STG.E desc[UR8][R16.64], R32 ;
    EXIT ;
";

/// An unscheduled word raised to S15 (QMMA -> MOV -> QMMA on R32 needs 29 cycles: MOV reaches S15,
/// always flagless by clause 1) and a flagless S15 word directly in front of an unscheduled NOP at S01
/// (flagless by clause 2n only when `nop` is in the datum).
const NOP_AFTER_15_KERNEL: &str = "    S2R R2, SR_TID.X ;
    MOV R20, R2 ;
    MOV R12, R2 ;
    MOV R32, RZ ;
    MOV R33, RZ ;
    MOV R34, RZ ;
    MOV R35, RZ ;
    MOV R40, R2 ;
    MOV R42, R2 ;
    QMMA.SF.16832.F32.E4M3.E2M1.E8 R32, R20, R12, R32, R40, R42, URZ ;
    MOV R18, R2 ;
    QMMA.SF.16832.F32.E4M3.E2M1.E8 R32, R20, R12, R32, R40, R42, URZ ;
    [B------:R-:W-:-:S15] MOV R19, R2 ;
    NOP ;
    MOV R21, R2 ;
    STG.E desc[UR8][R2.64], R32 ;
    EXIT ;
";

/// Build a kernel for clause (3): behind label `blk:` run eight S01 cycles (or seven + `@!PT`),
/// optional block reset (`mid:` or `@P0 BRA skip ;`), then `IADD3 R10` (S01) + `MOV R28` (S01) +
/// `MOV R29, R3` (S02, forced by the 4-cycle `IADD3 R10 -> IADD3 R11` dependency).
fn clause3_kernel(first: &str, before_tail: &str, s02_word: &str) -> String {
    format!(
        "    S2R R2, SR_TID.X ;
    S2R R3, SR_CTAID.X ;
    ISETP.NE.AND P0, PT, R2, RZ, PT ;
blk:
    {first}
    MOV R21, R2 ;
    MOV R22, R2 ;
    MOV R23, R2 ;
    MOV R24, R2 ;
    MOV R25, R2 ;
    MOV R26, R2 ;
    MOV R27, R2 ;
{before_tail}    IADD3 R10, PT, PT, R2, 0x1, RZ ;
    MOV R28, R2 ;
    {s02_word}
    IADD3 R11, PT, PT, R10, R2, RZ ;
skip:
    STG.E desc[UR8][R2.64], R11 ;
    EXIT ;
"
    )
}

#[test]
fn default_off_and_zero_leave_the_cubin_byte_for_byte() {
    let base = build(KINDS_KERNEL, &[]);
    assert!(base.ok, "{}", base.log);
    let zero = build(KINDS_KERNEL, &[("CUBIT_FLAG_RULE", "0")]);
    assert!(zero.ok, "{}", zero.log);
    assert_eq!(base.cubin, zero.cubin, "CUBIT_FLAG_RULE=0 must match default byte for byte");
}

#[test]
fn only_the_flag_bit_and_dropped_reuse_move() {
    let base = build(KINDS_KERNEL, &[]);
    let ruled = build(KINDS_KERNEL, &[("CUBIT_FLAG_RULE", "1")]);
    assert!(base.ok && ruled.ok, "base:\n{}\nruled:\n{}", base.log, ruled.log);
    assert_eq!(base.words.len(), ruled.words.len());
    for (i, (a, b)) in base.words.iter().zip(&ruled.words).enumerate() {
        assert_eq!(a.wait, b.wait, "wait moved at [{i}] {}", a.text);
        assert_eq!(a.read_bar, b.read_bar, "read_bar moved at [{i}] {}", a.text);
        assert_eq!(a.write_bar, b.write_bar, "write_bar moved at [{i}] {}", a.text);
        assert_eq!(a.stall, b.stall, "stall moved at [{i}] {}", a.text);
        assert_eq!(a.text, b.text, "instruction text moved at [{i}]");
    }
    // Under the full rule, the QMMA hold at S08 loses the flag while the parent flagged it.
    let q_base = base.find("QMMA.");
    let q_ruled = ruled.find("QMMA.");
    assert!(q_base.stall >= 3 && q_base.stall <= 11, "expected QMMA hold, got S{:02}", q_base.stall);
    assert!(q_base.yield_flag, "baseline QMMA hold should be flagged");
    assert!(!q_ruled.yield_flag, "CUBIT_FLAG_RULE=1 must clear the flag on the QMMA hold");
    assert!(ruled.find("BRA ").yield_flag, "non-plain branch at S05 keeps its flag");
}

#[test]
fn clause_three_clears_plain_s02_at_ten_cycles_and_resets_at_label_branch_and_never_executed() {
    let straight = build(&clause3_kernel("MOV R20, R2 ;", "", "MOV R29, R3 ;"), &[("CUBIT_FLAG_RULE", "1")]);
    assert!(straight.ok, "{}", straight.log);
    let w_straight = straight.find("MOV R29, R3");
    assert_eq!(w_straight.stall, 2, "setup: MOV R29, R3 must sit at S02 (got S{:02})", w_straight.stall);
    assert!(!w_straight.yield_flag, "clause (3): C=10 cycles in block must clear flag on plain S02");

    // Replacing one S01 word with @!PT drops C from 10 to 9: flag stays ON.
    let never = build(&clause3_kernel("@!PT MOV R20, R2 ;", "", "MOV R29, R3 ;"), &[("CUBIT_FLAG_RULE", "1")]);
    assert!(never.ok, "{}", never.log);
    let w_never = never.find("MOV R29, R3");
    assert_eq!(w_never.stall, 2);
    assert!(w_never.yield_flag, "@!PT adds nothing (C=9 < 10): plain S02 must keep its flag");

    // A label right in front resets C to 0: flag stays ON.
    let labeled = build(&clause3_kernel("MOV R20, R2 ;", "mid:\n", "MOV R29, R3 ;"), &[("CUBIT_FLAG_RULE", "1")]);
    assert!(labeled.ok, "{}", labeled.log);
    let w_lab = labeled.find("MOV R29, R3");
    assert_eq!(w_lab.stall, 2);
    assert!(w_lab.yield_flag, "label resets C to 0: plain S02 must keep its flag");

    // A branch word right in front resets C to 0: flag stays ON.
    let branched = build(
        &clause3_kernel("MOV R20, R2 ;", "    @P0 BRA skip ;\n", "MOV R29, R3 ;"),
        &[("CUBIT_FLAG_RULE", "1")],
    );
    assert!(branched.ok, "{}", branched.log);
    let w_br = branched.find("MOV R29, R3");
    assert_eq!(w_br.stall, 2);
    assert!(w_br.yield_flag, "branch word resets C to 0: plain S02 must keep its flag");
}

#[test]
fn a_word_left_without_the_flag_drops_its_reuse_mark() {
    let body = clause3_kernel("MOV R20, R2.reuse ;", "", "MOV R29, R3.reuse ;");
    let base = build(&body, &[]);
    let ruled = build(&body, &[("CUBIT_FLAG_RULE", "1"), ("CUBIT_VERIFY", "1")]);
    assert!(base.ok && ruled.ok, "base:\n{}\nruled:\n{}", base.log, ruled.log);

    // Without the rule, settle_reuse keeps R3.reuse + yield on the S02 word.
    let b_s02 = base.find("MOV R29, R3");
    assert_eq!(b_s02.stall, 2);
    assert!(b_s02.yield_flag && b_s02.text.contains(".reuse"), "baseline S02 keeps flag and .reuse: {:?}", b_s02);

    // Under the rule, clause (3) clears the flag and drops `.reuse`, while the S01 word keeps both.
    let r_s01 = ruled.find("MOV R20, R2");
    let r_s02 = ruled.find("MOV R29, R3");
    assert!(r_s01.yield_flag && r_s01.text.contains(".reuse"), "S01 word keeps flag and .reuse: {:?}", r_s01);
    assert!(!r_s02.yield_flag, "clause (3) clears the flag on MOV R29, R3");
    assert!(!r_s02.text.contains(".reuse"), "flagless word must drop .reuse: {:?}", r_s02);
    assert!(!ruled.log.contains("without the yield flag"), "no reuse flag on a flagless word: {}", ruled.log);
}

#[test]
fn the_kinds_datum_selects_which_plain_kinds_lose_the_flag() {
    let full = build(KINDS_KERNEL, &[("CUBIT_FLAG_RULE", "1")]);
    let no_mma = build(KINDS_KERNEL, &[("CUBIT_FLAG_RULE", "alu,nop")]);
    let only_mma = build(KINDS_KERNEL, &[("CUBIT_FLAG_RULE", "mma")]);
    let only_qmma = build(KINDS_KERNEL, &[("CUBIT_FLAG_RULE", "qmma")]);
    let none = build(KINDS_KERNEL, &[("CUBIT_FLAG_RULE", "none")]);
    for (name, b) in [("1", &full), ("alu,nop", &no_mma), ("mma", &only_mma), ("qmma", &only_qmma), ("none", &none)] {
        assert!(b.ok, "{name}:\n{}", b.log);
    }

    let check = |b: &Build| {
        let alu = b.find("IADD3 R10,");
        let nop = b.find("NOP");
        let mma = b.find("QMMA.");
        assert!(alu.stall >= 3 && alu.stall <= 11, "alu hold S{:02}", alu.stall);
        assert!(nop.stall >= 3 && nop.stall <= 11, "nop hold S{:02}", nop.stall);
        assert!(mma.stall >= 3 && mma.stall <= 11, "mma hold S{:02}", mma.stall);
        (alu.yield_flag, mma.yield_flag, nop.yield_flag)
    };

    assert_eq!(check(&full), (false, false, false), "1 = alu,mma,nop strips all three");
    assert_eq!(check(&no_mma), (false, true, false), "alu,nop keeps mma flagged");
    assert_eq!(check(&only_mma), (true, false, true), "mma strips mma alone");
    assert_eq!(only_mma.cubin, only_qmma.cubin, "qmma is an exact alias for mma");
    assert_eq!(check(&none), (true, true, true), "none keeps all three flagged at stalls 1..11");
}

#[test]
fn nop_behind_a_flagless_fifteen_follows_the_nop_kind_while_clause_one_always_holds() {
    let full = build(NOP_AFTER_15_KERNEL, &[("CUBIT_FLAG_RULE", "1")]);
    let nop_only = build(NOP_AFTER_15_KERNEL, &[("CUBIT_FLAG_RULE", "nop")]);
    let alu_only = build(NOP_AFTER_15_KERNEL, &[("CUBIT_FLAG_RULE", "alu")]);
    let none = build(NOP_AFTER_15_KERNEL, &[("CUBIT_FLAG_RULE", "none")]);
    for (name, b) in [("1", &full), ("nop", &nop_only), ("alu", &alu_only), ("none", &none)] {
        assert!(b.ok, "{name}:\n{}", b.log);
    }

    for (name, b, expect_nop_yield) in [
        ("1", &full, false),
        ("nop", &nop_only, false),
        ("alu", &alu_only, true),
        ("none", &none, true),
    ] {
        let s15 = b.find("MOV R18, R2");
        let nop = b.find("NOP");
        assert_eq!(s15.stall, 15, "{name}: MOV R18 must stall 15");
        assert!(!s15.yield_flag, "{name}: clause (1) always clears flag at S15");
        assert_eq!(nop.stall, 1, "{name}: NOP behind S15 must stall 1");
        assert_eq!(nop.yield_flag, expect_nop_yield, "{name}: NOP behind S15 yield mismatch");
    }
}

#[test]
fn invalid_values_and_conflicting_switches_are_refused_by_name() {
    // Refused without CUBIT_SCHED2_LAT.
    let no_lat = build(
        KINDS_KERNEL,
        &[
            ("CUBIT_SCHED2_LAT", ""),
            ("CUBIT_SCHED2_MEMSTALL", ""),
            ("CUBIT_SCHED2_LOWER", ""),
            ("CUBIT_MMA_PTXAS", ""),
            ("CUBIT_FLAG_RULE", "1"),
        ],
    );
    assert!(!no_lat.ok, "must refuse without CUBIT_SCHED2_LAT");
    assert!(no_lat.log.contains("CUBIT_FLAG_RULE") && no_lat.log.contains("CUBIT_SCHED2_LAT"), "{}", no_lat.log);

    // Refused beside CUBIT_YIELD_HOLD and CUBIT_TENSOR_YIELD.
    let with_yh = build(KINDS_KERNEL, &[("CUBIT_FLAG_RULE", "1"), ("CUBIT_YIELD_HOLD", "2n")]);
    assert!(!with_yh.ok, "must refuse beside CUBIT_YIELD_HOLD");
    assert!(with_yh.log.contains("CUBIT_YIELD_HOLD"), "{}", with_yh.log);

    let with_ty = build(KINDS_KERNEL, &[("CUBIT_FLAG_RULE", "1"), ("CUBIT_TENSOR_YIELD", "holds")]);
    assert!(!with_ty.ok, "must refuse beside CUBIT_TENSOR_YIELD");
    assert!(with_ty.log.contains("CUBIT_TENSOR_YIELD"), "{}", with_ty.log);

    // Refused on unknown, empty-item, or duplicate kinds.
    for bad in ["bogus", "load", "2", "alu,", "alu,alu", "mma,qmma", "none,alu"] {
        let r = build(KINDS_KERNEL, &[("CUBIT_FLAG_RULE", bad)]);
        assert!(!r.ok, "must refuse CUBIT_FLAG_RULE={bad}");
        assert!(r.log.contains("CUBIT_FLAG_RULE"), "bad={bad}: {}", r.log);
    }
}
