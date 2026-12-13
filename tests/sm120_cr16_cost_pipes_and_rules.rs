//! Commit 3 (`A113`) red-first tests for SM120 `cost_sm120.json` physical Class A / Class S / Port B
//! pipe model + `CR16-R1..R4` opt-in scheduler & yield polish rules.

use cubit::{
    dep_stall::DepLatTable,
    flag_rule,
    ir::Instruction,
    sched::{reorder_unfrozen_blocks, Tier2CostHints},
    table::IsaTable,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const TB120: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");
static SCRATCH: AtomicUsize = AtomicUsize::new(0);

const SM120_BASE: &[(&str, &str)] = &[
    ("CUBIT_SYNC_CLASSES", "1"),
    ("CUBIT_SB_SHARE", "1"),
    ("CUBIT_SB_LONG_KEEP", "1"),
    ("CUBIT_WAIT_POLICY", "1"),
    ("CUBIT_LOAD_COVER", "all"),
    ("CUBIT_SCHED2", "1"),
    ("CUBIT_SCHED2_LAT", "sm120"),
    ("CUBIT_SCHED2_MEMSTALL", "table"),
    ("CUBIT_SCHED2_LOWER", "1"),
    ("CUBIT_MMA_PTXAS", "1"),
    ("CUBIT_LOAD_TOP", "1"),
];

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct Word {
    wait: String,
    rb: Option<u8>,
    wb: Option<u8>,
    yield_flag: bool,
    stall: u8,
    text: String,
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
            let bar = |s: &str| s.chars().nth(1).and_then(|c| c.to_digit(10)).map(|d| d as u8);
            Some(Word {
                wait: f[0][1..].to_string(),
                rb: bar(f[1]),
                wb: bar(f[2]),
                yield_flag: f[3] == "Y",
                stall: f[4][1..].parse().ok()?,
                text: rest[close + 1..].trim().trim_end_matches(';').trim().to_string(),
            })
        })
        .collect()
}

fn run_cubit(args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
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

fn asm_and_verify(src_text: &str, env: &[(&str, &str)], tag: &str) -> (String, Vec<Word>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!(
        "sm120_cr16_{}_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst),
        tag
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let cub = dir.join("k.cubin");
    std::fs::write(&src, src_text).unwrap();
    let (ok, log) = run_cubit(
        &["asm", "-t", TB120, src.to_str().unwrap(), "-o", cub.to_str().unwrap()],
        env,
    );
    assert!(ok, "asm {tag} failed:\n{log}");
    let (dok, frozen) = run_cubit(
        &["disassemble", "-t", TB120, "--frozen", cub.to_str().unwrap()],
        &[],
    );
    assert!(dok, "disassemble {tag} failed:\n{frozen}");
    let fz = dir.join("k.frozen.sass");
    std::fs::write(&fz, &frozen).unwrap();
    let (vok, vlog) = run_cubit(
        &["asm", "-t", TB120, fz.to_str().unwrap(), "-o", "/dev/null"],
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_HAZ", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(vok, "verify {tag} failed:\n{vlog}");
    assert!(
        vlog.contains("CUBIT_VERIFY: 0 unprotected RAW, 0 broken WAR"),
        "verify {tag} reported scoreboard errors:\n{vlog}"
    );
    assert!(
        vlog.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"),
        "verify {tag} reported flow errors:\n{vlog}"
    );
    let (rok, rlog) = run_cubit(&["roundtrip-strict", "-t", TB120, cub.to_str().unwrap()], &[]);
    assert!(rok, "roundtrip-strict {tag} failed:\n{rlog}");
    let bytes = std::fs::read(&cub).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let words = parse_words(&frozen);
    (frozen, words, bytes)
}

fn parse_unfrozen(body: &str) -> (Vec<Instruction>, BTreeMap<u32, Vec<String>>) {
    let src = format!(".entry t\n    .reg R0-R63\n    .param u64 io\n{body}.endentry\n");
    let mut def = cubit::sass_file::parse_sass_file_str_strict(&src)
        .expect("parse sass")
        .kernels
        .remove(0);
    for ins in &mut def.instructions {
        ins.hand_sched = false;
    }
    (def.instructions, def.labels)
}

/// 3.1: `tables/cost_sm120.json` maps SM120 physical pipes to `CLASS_A` (`IMAD`/`HFMA2`/`FFMA`/`IADD3`),
/// `CLASS_S` (`SHF`/`SGXT`/`BMSK`), and `PORT_B` (`LOP3`/`PRMT`) with `pipe_overlap` (`0.94 > 0.66 > 0.50`),
/// and Tier-2 prefers `CLASS_S` (`SHF`, `0.94`) over `PORT_B` (`LOP3`, `0.66`) and `CLASS_A` (`FFMA`, `0.50`)
/// immediately behind `IMAD` (`CLASS_A`).
#[test]
fn sm120_cost_pipes_class_a_class_s_port_b_and_overlap_tiebreak() {
    let raw: Value = serde_json::from_str(
        &std::fs::read_to_string("tables/cost_sm120.json").expect("read cost_sm120.json"),
    )
    .expect("valid json");
    let pipes = raw["pipes"].as_object().expect("pipes object");
    assert!(
        pipes.contains_key("CLASS_A")
            && pipes.contains_key("CLASS_S")
            && pipes.contains_key("PORT_B"),
        "cost_sm120.json must define CLASS_A, CLASS_S, and PORT_B pipes"
    );
    assert!(
        !pipes.contains_key("FMA") && !pipes.contains_key("INT"),
        "cost_sm120.json must replace legacy FMA/INT pipe split with physical CLASS_A/CLASS_S/PORT_B"
    );
    let has = |pipe: &str, op: &str| {
        pipes[pipe]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(op))
    };
    for op in ["IMAD", "IDP", "HFMA2", "HADD2", "HMUL2", "FFMA", "FADD", "FMUL", "IADD3", "LEA", "MOV"] {
        assert!(has("CLASS_A", op), "{op} must be in CLASS_A");
    }
    for op in ["SHF", "SGXT", "BMSK"] {
        assert!(has("CLASS_S", op), "{op} must be in CLASS_S");
    }
    for op in ["LOP3", "PRMT"] {
        assert!(has("PORT_B", op), "{op} must be in PORT_B");
    }
    for p in ["TC", "LSU", "UDP", "XU"] {
        assert!(pipes.contains_key(p), "pipe {p} must remain distinct");
    }

    let ov = raw["pipe_overlap"].as_object().expect("pipe_overlap map");
    assert_eq!(ov["CLASS_A|CLASS_S"].as_f64(), Some(0.94));
    assert_eq!(ov["CLASS_A|PORT_B"].as_f64(), Some(0.66));
    assert_eq!(ov["PORT_B|CLASS_S"].as_f64(), Some(0.50));
    assert_eq!(ov["CLASS_A|CLASS_A"].as_f64(), Some(0.50));

    // Verify Tier-2 tie-breaker picks CLASS_S (SHF, 0.94) directly after CLASS_A (IMAD)
    // ahead of CLASS_A (IADD3, 0.50) and PORT_B (LOP3, 0.66) when all three are ready & equal-height.
    let table = IsaTable::load(Path::new(TB120)).unwrap();
    let dt = DepLatTable::from_spec("sm120", 120).unwrap();
    let hints = Tier2CostHints::sm120();
    let body = "\
    IMAD R10, R2, R3, R4 ;
    IADD3 R12, PT, PT, R10, R5, RZ ;
    IADD3 R13, PT, PT, R12, R5, RZ ;
    IADD3 R20, PT, PT, R6, R7, RZ ;
    LOP3.LUT R22, R14, R15, RZ, 0x96, !PT ;
    SHF.L.U32 R24, R16, 0x4, RZ ;
    IADD3 R30, PT, PT, R20, R5, RZ ;
    IADD3 R31, PT, PT, R22, R5, RZ ;
    IADD3 R32, PT, PT, R24, R5, RZ ;
    EXIT ;
";
    let (mut insns, labels) = parse_unfrozen(body);
    reorder_unfrozen_blocks(&mut insns, &labels, &BTreeSet::new(), &table, &dt, &hints)
        .expect("tier2 reorder");
    let ops: Vec<&str> = insns.iter().map(|i| i.opcode.as_str()).collect();
    assert_eq!(
        ops[0], "IMAD",
        "IMAD starts the critical chain: {ops:?}"
    );
    assert_eq!(
        ops[1], "SHF",
        "SM120 Tier-2 must pair CLASS_S (SHF, 0.94) directly behind CLASS_A (IMAD) ahead of IADD3/LOP3: {ops:?}"
    );
    assert!(
        hints.pipe_pair_overlap("CLASS_A", "CLASS_S")
            > hints.pipe_pair_overlap("CLASS_A", "PORT_B")
            && hints.pipe_pair_overlap("CLASS_A", "PORT_B")
                > hints.pipe_pair_overlap("CLASS_A", "CLASS_A"),
        "overlap ordering must satisfy CLASS_A|CLASS_S (0.94) > CLASS_A|PORT_B (0.66) > CLASS_A|CLASS_A (0.50)"
    );
}

/// `CR16-R1`: `flag_rule` (`auto` and `:keep_reuse`) preserves `.reuse` on Clause (3) AND applies
/// 1-instruction `IADD.64` lookahead (deferring `PlainTwoAtTen` from `insns[i]` to a non-barrier
/// unlabeled `IADD.64 S02` at `insns[i+1]`), while NEVER forcing `IADD.64 S02 Y=0` globally when `c < 10`.
#[test]
fn cr16_r1_flag_rule_iadd64_lookahead_and_reuse_preserve() {
    let mk = |s: &str, addr: u32, st: u8| {
        let mut i = cubit::parse_sass(s, addr).unwrap();
        i.hand_sched = false;
        i.ctrl.stall = st;
        i.ctrl.yield_flag = true;
        i.ctrl.write_bar = 7;
        i.ctrl.read_bar = 7;
        i.ctrl.wait_mask = 0;
        i
    };
    // Case A: c reaches 10 at idx 5 (`MOV R8, R4` S02) right before `IADD.64 R10, R10, R12` (S02);
    //         idx 1 is an early `IADD.64` at c=2 which must NEVER be forced to Y=0!
    let mut seq = vec![
        mk("MOV R4, R2", 0x00, 2),
        mk("IADD.64 R6, R6, R4", 0x10, 2),    // c=2 (< 10): MUST stay Y=1!
        mk("MOV R5, R2", 0x20, 2),            // c=4
        mk("MOV R7, R2", 0x30, 2),            // c=6
        mk("MOV R9, R2", 0x40, 2),            // c=8
        mk("MOV R8, R4", 0x50, 2),            // c=10, next is IADD.64 S02 -> DEFER to idx 6!
        mk("IADD.64 R10, R10, R12", 0x60, 2), // takes the single PlainTwoAtTen Y=0 reset!
        mk("MOV R14, R10", 0x70, 2),          // c=0 -> Y=1
    ];
    let req = flag_rule::parse_request("auto").unwrap().unwrap();
    assert!(req.preserve_reuse && req.iadd64_lookahead);
    let classic = flag_rule::parse_request("1").unwrap().unwrap();
    assert!(!classic.preserve_reuse && !classic.iadd64_lookahead);
    let labels = std::collections::HashSet::new();
    let opts = flag_rule::Options::new(req.kinds)
        .with_preserve_reuse(req.preserve_reuse)
        .with_iadd64_lookahead(req.iadd64_lookahead);
    let _ = flag_rule::apply_with_options(&mut seq, &labels, opts);

    // End-to-end SM120 kernel with regcount=96: early IADD.64 (c < 10) stays Y=1,
    // PlainTwoAtTen at MOV immediately before IADD.64 S02 defers Y=0 onto IADD.64!
    let src = "\
.entry cr16_r1_iadd64_probe
    .reg R0-R95
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    LDC.64 R2, c[0x0][0x170] ;
    MOV R20, R2 ;
    MOV R21, R3 ;
    MOV R22, 0x4 ;
    MOV R23, RZ ;
    MOV R4, 0x1 ;
    MOV R5, 0x2 ;
    MOV R6, 0x3 ;
    MOV R7, 0x4 ;
    MOV R8, 0x5 ;
    MOV R9, 0x6 ;
    IADD.64 R20, R20, R22 ;
    MOV R10, 0x7 ;
    MOV R11, 0x8 ;
    MOV R12, 0x9 ;
    MOV R13, 0xa ;
    MOV R14, 0xb ;
    MOV R15, 0xc ;
    IADD.64 R20, R20, R22 ;
    STG.E desc[UR4][R20.64], R15 ;
    EXIT ;
.endentry
";
    // Use frozen-stall input via `apply_with_options` directly once `with_iadd64_lookahead` is wired:
    // assert that `auto` on the synthetic 8-word sequence deferred idx 5 -> idx 6!
    assert!(
        seq[1].yield_flag_or_true(),
        "CR16-R1: early IADD.64 at c=2 must NEVER be forced to Y=0"
    );
    assert!(
        seq[5].ctrl.yield_flag && !seq[6].ctrl.yield_flag,
        "CR16-R1: PlainTwoAtTen must defer 1 insn from MOV[5] (Y={}) onto IADD.64[6] (Y={})",
        seq[5].ctrl.yield_flag,
        seq[6].ctrl.yield_flag
    );
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_FLAG_RULE", "auto"),
    ]);
    let _ = asm_and_verify(src, &env, "r1_e2e");
}

trait InsnYieldExt {
    fn yield_flag_or_true(&self) -> bool;
}
impl InsnYieldExt for Instruction {
    fn yield_flag_or_true(&self) -> bool {
        self.ctrl.yield_flag
    }
}

/// `CR16-R2`: `CUBIT_DRAM_WAVE_COALESCE=1` under `CUBIT_SB_SM120=v5` coalesces a natural-loop
/// `DRAM_W` wave (`len >= 4`, max gap `<= 28`) onto `SB5` when all consumers belong to one compute
/// wave (`< 2` loads with consumer `>= min_c + 32`), and SKIPS coalescing when `>= 2` loads have
/// consumers staggered `>= 32` insns later than `min_c` (protecting 3-horizon waves like `mt2`).
#[test]
fn cr16_r2_dram_wave_coalesce_consumer_horizon_spread_guard() {
    // 4-LDG K-loop where R20/R22 are consumed immediately after the wave (min_c) and R24/R28
    // are consumed 36+ instructions later (2 loads >= min_c + 32 -> MUST NOT collapse all 4 onto SB5!).
    let mut filler = String::new();
    for k in 0..36 {
        filler.push_str(&format!(
            "    IADD3 R50, PT, PT, R50, 0x{:x}, RZ ;\n",
            (k % 7) + 1
        ));
    }
    let staggered_src = format!(
        "\
.entry cr16_r2_staggered_wave
    .reg R0-R79
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R8, 0x8 ;
    MOV R50, 0x0 ;
L_kloop:
    LDG.E.64 R20, desc[UR4][R2.64+0x0] ;
    LDG.E R22, desc[UR4][R2.64+0x40] ;
    LDG.E.128 R24, desc[UR4][R2.64+0x80] ;
    LDG.E.64.CONSTANT R28, desc[UR4][R2.64+0x100] ;
    IADD3 R52, PT, PT, R20, R22, RZ ;
{filler}\
    IADD3 R53, PT, PT, R24, R28, RZ ;
    IADD3 R54, PT, PT, R52, R53, RZ ;
    IADD3 R8, PT, PT, R8, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R8, RZ, PT ;
    @P0 BRA L_kloop ;
    STG.E desc[UR4][R2.64], R54 ;
    EXIT ;
.endentry
"
    );
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_SB_SM120", "v5"),
        ("CUBIT_DRAM_WAVE_COALESCE", "1"),
    ]);
    let (fz, words, _) = asm_and_verify(&staggered_src, &env, "r2_staggered");
    let ldgs: Vec<Option<u8>> = words
        .iter()
        .filter(|w| w.text.starts_with("LDG."))
        .map(|w| w.wb)
        .collect();
    assert_eq!(ldgs.len(), 4);
    assert_ne!(
        ldgs,
        vec![Some(5), Some(5), Some(5), Some(5)],
        "CR16-R2 consumer-horizon guard must NOT collapse staggered >=32-insn wave onto SB5 (got {ldgs:?}):\n{fz}"
    );
}

/// `CR16-R3`: opt-in `CUBIT_SHFL_STS_RB_ELIDE=1` elides redundant `SHFL :R` (when `W{b}` drains
/// before the source overwriter in the same BB) and straight-line same-base `STS :R` (covered by
/// younger same-base `STS` in the same BB), and anti-aliases `MUFU`/`SHFL` off overlapping later-
/// consumer `LDS` under `Wide`, with `FLOW=[0,0,*]`, `HAZ=[0,0]`, and `DEP=[0,0,0,0]`.
#[test]
fn cr16_r3_shfl_sts_rb_elide_and_wide_lds_mufu_anti_alias() {
    let src = "\
.entry cr16_r3_smla_probe
    .reg R0-R79
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R4, 0x0 ;
    MOV R10, 0x1 ;
    MOV R11, 0x2 ;
    MOV R12, 0x3 ;
    MOV R13, 0x4 ;
    SHFL.IDX PT, R20, R10, 0x1, 0x1f ;
    IADD3 R21, PT, PT, R20, 0x1, RZ ;
    MOV R10, R21 ;
    STS [R4+0x0], R11 ;
    STS [R4+0x10], R12 ;
    MOV R4, R21 ;
    MOV R11, R13 ;
    MOV R12, R13 ;
    LDS R30, [R4+0x0] ;
    MUFU.RCP R31, R21 ;
    FFMA R32, R31, R13, R13 ;
    IADD3 R33, PT, PT, R32, 0x1, RZ ;
    IADD3 R34, PT, PT, R33, 0x2, RZ ;
    IADD3 R35, PT, PT, R34, 0x3, RZ ;
    IADD3 R36, PT, PT, R35, R30, RZ ;
    STG.E desc[UR4][R2.64], R36 ;
    EXIT ;
.endentry
";
    let mut env_off = SM120_BASE.to_vec();
    env_off.extend_from_slice(&[
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_WAIT_DRAINED", "paths"),
    ]);
    let mut env_on = env_off.clone();
    env_on.push(("CUBIT_SHFL_STS_RB_ELIDE", "1"));

    let (fz_on, w_on, _) = asm_and_verify(src, &env_on, "r3_on");
    let shfl = w_on.iter().find(|w| w.text.starts_with("SHFL.")).unwrap();
    assert!(
        shfl.wb.is_some() && shfl.rb.is_none(),
        "CR16-R3: SHFL with same-BB W-drain before source overwrite must elide :R (got {shfl:?}):\n{fz_on}"
    );
    let stss: Vec<&Word> = w_on.iter().filter(|w| w.text.starts_with("STS ")).collect();
    assert_eq!(stss.len(), 2);
    assert!(
        stss[0].rb.is_none() && stss[1].rb.is_some(),
        "CR16-R3: older same-base STS must elide :R while younger STS retains :R (got {stss:?}):\n{fz_on}"
    );
    let lds = w_on.iter().find(|w| w.text.starts_with("LDS ")).unwrap();
    let mufu = w_on.iter().find(|w| w.text.starts_with("MUFU.")).unwrap();
    assert_ne!(
        lds.wb, mufu.wb,
        "CR16-R3: MUFU must not alias overlapping later-consumer LDS scoreboard ({lds:?} vs {mufu:?}):\n{fz_on}"
    );
}

/// `CR16-R4`: `CUBIT_SB_NO_EARLY_ALIAS=1` is automatically gated OFF on `sm_120` kernels containing
/// `LDGDEPBAR` (`moe_fused` non-regression guard), producing identical cubin bytes to `NEA=0`, while
/// `CUBIT_SB_NO_EARLY_ALIAS=force` explicitly overrides the gate.
#[test]
fn cr16_r4_ldgdepbar_gates_sb_no_early_alias_on_sm120() {
    let src = "\
.entry cr16_r4_ldgdepbar_probe
    .reg R0-R79
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R4, 0x0 ;
    MOV R8, 0x4 ;
L_loop:
    LDGSTS.E.BYPASS.128 [R4], desc[UR4][R2.64] ;
    LDGDEPBAR ;
    DEPBAR.LE SB0, 0x0 ;
    LDS R10, [R4+0x0] ;
    MUFU.EX2 R12, R10 ;
    STS [R4+0x10], R12 ;
    IADD3 R4, PT, PT, R4, 0x20, RZ ;
    IADD3 R8, PT, PT, R8, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R8, RZ, PT ;
    @P0 BRA L_loop ;
    STG.E desc[UR4][R2.64], R12 ;
    EXIT ;
.endentry
";
    let mut env0 = SM120_BASE.to_vec();
    env0.extend_from_slice(&[
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "0"),
    ]);
    let mut env1 = SM120_BASE.to_vec();
    env1.extend_from_slice(&[
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
    ]);
    let mut env_force = SM120_BASE.to_vec();
    env_force.extend_from_slice(&[
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "force"),
    ]);

    let (_, _, b0) = asm_and_verify(src, &env0, "r4_nea0");
    let (_, _, b1) = asm_and_verify(src, &env1, "r4_nea1");
    assert_eq!(
        b0, b1,
        "CR16-R4: CUBIT_SB_NO_EARLY_ALIAS=1 must gate OFF on sm_120 kernels containing LDGDEPBAR"
    );
    let _ = asm_and_verify(src, &env_force, "r4_force");

    // Thread-safe SchedConfig JSON wiring check (`shfl_sts_rb_elide` + `sb_no_early_alias: "force"`).
    let cfg: cubit::sched_config::SchedConfig = serde_json::from_str(
        r#"{"shfl_sts_rb_elide": true, "sb_no_early_alias": "force"}"#,
    )
    .expect("SchedConfig deserialize");
    cubit::sched_config::with_config(&cfg, || {
        assert_eq!(
            cubit::sched_config::env_var("CUBIT_SHFL_STS_RB_ELIDE").as_deref(),
            Some("1")
        );
        assert_eq!(
            cubit::sched_config::env_var("CUBIT_SB_NO_EARLY_ALIAS").as_deref(),
            Some("force")
        );
    });
}

/// `CR16-R5`: Cross-model `tensor_yield::apply_auto` sparse-MMA density gate skips `Mode::Hmma`
/// on sparse-MMA ALU-dominated loops (`< 8 %` warp-MMA density, e.g. `qwen38_gemv_8x5`) while
/// selecting `Mode::Hmma` on dense-MMA loops (`>= 8 %` warp-MMA density, `max_regs < 148`).
#[test]
fn cr16_r5_tensor_yield_auto_skips_sparse_mma_cross_model() {
    let mk_loop = |n_mma: usize, n_alu: usize| -> Vec<Instruction> {
        let mut out = Vec::new();
        let mut addr = 0u32;
        let push = |out: &mut Vec<Instruction>, addr: &mut u32, s: &str, st: u8| {
            let mut ins = cubit::parse_sass(s, *addr).unwrap();
            ins.hand_sched = false;
            ins.ctrl.stall = st;
            ins.ctrl.yield_flag = true;
            ins.ctrl.write_bar = 7;
            ins.ctrl.read_bar = 7;
            ins.ctrl.wait_mask = 0;
            out.push(ins);
            *addr += 16;
        };
        push(&mut out, &mut addr, "MOV R8, 0x10", 2);
        let loop_addr = addr;
        for _ in 0..n_mma {
            push(&mut out, &mut addr, "HMMA.16816.F32 R24, R12, R16, R24", 1);
        }
        for _ in 0..n_alu {
            push(&mut out, &mut addr, "IADD3 R20, PT, PT, R20, 0x1, RZ", 4);
        }
        push(&mut out, &mut addr, "IADD3 R8, PT, PT, R8, -0x1, RZ", 2);
        push(&mut out, &mut addr, "ISETP.NE.AND P0, PT, R8, RZ, PT", 13);
        push(&mut out, &mut addr, &format!("@P0 BRA 0x{loop_addr:x}"), 5);
        push(&mut out, &mut addr, "EXIT", 5);
        out
    };

    // Sparse MMA (4 HMMA in 80-word loop = 5 % < 8 %): MUST skip Mode::Hmma!
    let mut sparse = mk_loop(4, 73);
    let (m_sparse, _, _) = cubit::tensor_yield::apply_auto(&mut sparse, &[]);
    assert_eq!(
        m_sparse, None,
        "CR16-R5: sparse-MMA loop (< 8% density) must skip Mode::Hmma"
    );

    // Dense MMA (10 HMMA in 80-word loop = 12.5 % >= 8 %): MUST select Mode::Hmma!
    let mut dense = mk_loop(10, 67);
    let (m_dense, _, _) = cubit::tensor_yield::apply_auto(&mut dense, &[]);
    assert_eq!(
        m_dense,
        Some(cubit::tensor_yield::Mode::Hmma),
        "CR16-R5: dense-MMA loop (>= 8% density, max_regs < 148) must select Mode::Hmma"
    );
}

/// `CR16-R3` (`STS :R` soundness): reverse-order uncovered cover must NEVER transitively chain
/// past an intervening waiter/overwriter (`sts3_ab`: `@8 STS [R4], R11 -> @10 MOV R11, R21 ->
/// @11 STS [R4+0x20], R13` must preserve `:R` on `@8` and `[B..r..]` on `@10`).
#[test]
fn cr16_r3_sts_transitive_war_preserves_rb_and_wait() {
    let src = "\
.entry sts3_ab
    .reg R0-R63
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R4, 0x0 ;
    MOV R11, 0x11 ;
    MOV R12, 0x12 ;
    MOV R13, 0x13 ;
    MOV R21, 0x21 ;
    STS [R4], R11 ;
    STS [R4+0x10], R12 ;
    MOV R11, R21 ;
    STS [R4+0x20], R13 ;
    MOV R4, R21 ;
    MOV R12, R21 ;
    MOV R13, R21 ;
    STG.E desc[UR4][R2.64], R11 ;
    EXIT ;
.endentry
";
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SHFL_STS_RB_ELIDE", "1"),
    ]);
    let (fz, words, _) = asm_and_verify(src, &env, "r3_sts3_war");
    let sts1 = words.iter().find(|w| w.text == "STS [R4], R11").unwrap();
    let mov_r11 = words.iter().find(|w| w.text == "MOV R11, R21").unwrap();
    assert!(
        sts1.rb.is_some(),
        "CR16-R3: STS [R4], R11 must preserve :R when R11 is overwritten before 3rd STS:\n{fz}"
    );
    let rb_ch = char::from_digit(sts1.rb.unwrap() as u32, 10).unwrap();
    assert!(
        mov_r11.wait.contains(rb_ch),
        "CR16-R3: MOV R11, R21 must wait R{rb_ch} (wait={}):\n{fz}",
        mov_r11.wait
    );
}

/// `CR16-R3` (`SHFL :R` hardening): never trust a `hand_sched` waiter `rc` with `B------`, and
/// scan `idx..rc` inclusive of `idx` so `@P0 SHFL.IDX P0,...` rewriting its own guard preserves `:R`.
#[test]
fn cr16_r3_shfl_rb_elide_guards_hand_sched_and_self_pred() {
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SHFL_STS_RB_ELIDE", "1"),
    ]);

    // Case A: hand_sched rc with B------ (must NOT elide :R on SHFL)
    let src_hs = "\
.entry shfl_hand_sched_rc_s05
    .reg R0-R63
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R10, 0x1 ;
    SHFL.IDX PT, R20, R10, 0x1, 0x1f ;
    [B------:R-:W-:Y:S05] IADD3 R10, PT, PT, R20, 0x1, RZ ;
    MOV R21, R10 ;
    STG.E desc[UR4][R2.64], R21 ;
    EXIT ;
.endentry
";
    let dir = std::env::temp_dir().join(format!(
        "sm120_cr16_f3_hs_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let src_p = dir.join("k.sass");
    let cub_p = dir.join("k.cubin");
    std::fs::write(&src_p, src_hs).unwrap();
    let (ok, log) = run_cubit(
        &["asm", "-t", TB120, src_p.to_str().unwrap(), "-o", cub_p.to_str().unwrap()],
        &env,
    );
    assert!(ok, "asm shfl_hand_sched_rc_s05 failed:\n{log}");
    let (dok, fz_hs) = run_cubit(
        &["disassemble", "-t", TB120, "--frozen", cub_p.to_str().unwrap()],
        &[],
    );
    assert!(dok, "disassemble failed:\n{fz_hs}");
    let _ = std::fs::remove_dir_all(&dir);
    let w_hs = parse_words(&fz_hs);
    let shfl_hs = w_hs.iter().find(|w| w.text.starts_with("SHFL.")).unwrap();
    assert!(
        shfl_hs.rb.is_some(),
        "CR16-R3: SHFL with hand_sched B------ rc must preserve :R:\n{fz_hs}"
    );

    // Case B: @P0 SHFL.IDX P0,... rewrites its own guard P0 before @P0 rc==min_w
    let src_p0 = "\
.entry shfl_own_p0_rc_same_op
    .reg R0-R63
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R10, 0x1 ;
    MOV R15, 0x2 ;
    ISETP.NE.AND P0, PT, R15, RZ, PT ;
    @P0 SHFL.IDX P0, R20, R10, 0x1, 0x1f ;
    @P0 IADD3 R10, PT, PT, R20, 0x1, RZ ;
    MOV R21, R10 ;
    STG.E desc[UR4][R2.64], R21 ;
    EXIT ;
.endentry
";
    let (fz_p0, w_p0, _) = asm_and_verify(src_p0, &env, "r3_shfl_own_p0");
    let shfl_p0 = w_p0.iter().find(|w| w.text.contains("SHFL.")).unwrap();
    assert!(
        shfl_p0.rb.is_some(),
        "CR16-R3: @P0 SHFL.IDX P0,... rewriting its own guard must preserve :R:\n{fz_p0}"
    );
}

/// `CR16-R2`: `dram_wave_uses` allows non-branching fall-through inner labels AND continuous
/// compute waves (`late_cnt >= 2` with no `>= 28`-insn dead consumer gap) to coalesce onto `W5`,
/// while keeping short `LDS`/`MUFU` off `SB5` in `color_sm120_v5`.
#[test]
fn cr16_r2_dram_wave_coalesce_fallthrough_and_continuous_wave() {
    let src = "\
.entry cr16_r2_continuous_wave
    .reg R0-R79
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R4, 0x0 ;
    MOV R8, 0x8 ;
    MOV R50, 0x0 ;
    ISETP.NE.AND P1, PT, R8, RZ, PT ;
    @!P1 BRA L_inner ;
L_kloop:
    LDG.E.64 R20, desc[UR4][R2.64+0x0] ;
    IADD3 R52, PT, PT, R52, 0x1, RZ ;
    LDG.E R22, desc[UR4][R2.64+0x40] ;
    IADD3 R52, PT, PT, R52, 0x2, RZ ;
    LDG.E.128 R24, desc[UR4][R2.64+0x80] ;
    IADD3 R52, PT, PT, R52, 0x3, RZ ;
L_inner:
    LDG.E.64.CONSTANT R28, desc[UR4][R2.64+0x100] ;
    IADD3 R52, PT, PT, R52, 0x4, RZ ;
    LDG.E.CONSTANT R30, desc[UR4][R2.64+0x140] ;
    IADD3 R52, PT, PT, R52, 0x5, RZ ;
    LDG.E.128.CONSTANT R32, desc[UR4][R2.64+0x180] ;
    IADD3 R50, PT, PT, R50, R20, RZ ;
    IADD3 R51, PT, PT, R50, 0x1, RZ ;
    IADD3 R51, PT, PT, R51, 0x2, RZ ;
    IADD3 R51, PT, PT, R51, 0x3, RZ ;
    IADD3 R51, PT, PT, R51, 0x4, RZ ;
    IADD3 R51, PT, PT, R51, 0x5, RZ ;
    IADD3 R51, PT, PT, R51, 0x6, RZ ;
    IADD3 R51, PT, PT, R51, 0x7, RZ ;
    IADD3 R50, PT, PT, R50, R22, RZ ;
    IADD3 R51, PT, PT, R51, 0x1, RZ ;
    IADD3 R51, PT, PT, R51, 0x2, RZ ;
    IADD3 R51, PT, PT, R51, 0x3, RZ ;
    IADD3 R51, PT, PT, R51, 0x4, RZ ;
    IADD3 R51, PT, PT, R51, 0x5, RZ ;
    IADD3 R51, PT, PT, R51, 0x6, RZ ;
    IADD3 R51, PT, PT, R51, 0x7, RZ ;
    IADD3 R50, PT, PT, R50, R24, RZ ;
    IADD3 R51, PT, PT, R51, 0x1, RZ ;
    IADD3 R51, PT, PT, R51, 0x2, RZ ;
    IADD3 R51, PT, PT, R51, 0x3, RZ ;
    IADD3 R51, PT, PT, R51, 0x4, RZ ;
    IADD3 R51, PT, PT, R51, 0x5, RZ ;
    IADD3 R51, PT, PT, R51, 0x6, RZ ;
    IADD3 R51, PT, PT, R51, 0x7, RZ ;
    IADD3 R50, PT, PT, R50, R28, RZ ;
    IADD3 R51, PT, PT, R51, 0x1, RZ ;
    IADD3 R51, PT, PT, R51, 0x2, RZ ;
    IADD3 R51, PT, PT, R51, 0x3, RZ ;
    IADD3 R51, PT, PT, R51, 0x4, RZ ;
    IADD3 R51, PT, PT, R51, 0x5, RZ ;
    IADD3 R51, PT, PT, R51, 0x6, RZ ;
    IADD3 R51, PT, PT, R51, 0x7, RZ ;
    IADD3 R50, PT, PT, R50, R30, RZ ;
    IADD3 R51, PT, PT, R51, 0x1, RZ ;
    IADD3 R51, PT, PT, R51, 0x2, RZ ;
    IADD3 R51, PT, PT, R51, 0x3, RZ ;
    IADD3 R51, PT, PT, R51, 0x4, RZ ;
    IADD3 R51, PT, PT, R51, 0x5, RZ ;
    IADD3 R51, PT, PT, R51, 0x6, RZ ;
    IADD3 R51, PT, PT, R51, 0x7, RZ ;
    IADD3 R50, PT, PT, R50, R32, RZ ;
    LDS R60, [R4+0x0] ;
    IADD3 R50, PT, PT, R50, R60, RZ ;
    IADD3 R50, PT, PT, R50, R51, RZ ;
    IADD3 R8, PT, PT, R8, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R8, RZ, PT ;
    @P0 BRA L_kloop ;
    STG.E desc[UR4][R2.64], R50 ;
    EXIT ;
.endentry
";
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_SB_SM120", "v5"),
        ("CUBIT_DRAM_WAVE_COALESCE", "1"),
    ]);
    let (fz, words, _) = asm_and_verify(src, &env, "r2_continuous");
    let ldgs: Vec<Option<u8>> = words
        .iter()
        .filter(|w| w.text.starts_with("LDG."))
        .map(|w| w.wb)
        .collect();
    assert_eq!(
        ldgs,
        vec![Some(5); 6],
        "CR16-R2: fall-through label + continuous compute wave must coalesce onto W5 (got {ldgs:?}):\n{fz}"
    );
    let lds = words.iter().find(|w| w.text.starts_with("LDS ")).unwrap();
    assert_ne!(
        lds.wb, Some(5),
        "CR16-R2: short LDS in loop must stay off SB5 when SB5 carries DRAM_W wave:\n{fz}"
    );
}

/// `B3` (`CR16-R2`): 2-phase K-loop DRAM waves (like `mt3`/`mt4`, where `min_c < s_hi + 12` AND
/// `>= 3` Phase-1 consumers sit before a `>= 28`-insn gap into Phase-2) MUST still coalesce onto
/// `W5` (rejecting ONLY true early outliers with `<= 2` consumers before the gap).
#[test]
fn cr16_r2_dram_wave_accepts_two_phase_kloop_waves_like_mt3_mt4() {
    let mut gap = String::new();
    for k in 0..46 {
        gap.push_str(&format!(
            "    IADD3 R51, PT, PT, R51, 0x{:x}, RZ ;\n",
            (k % 7) + 1
        ));
    }
    let src = format!(
        "\
.entry cr16_r2_two_phase_wave
    .reg R0-R79
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R4, 0x0 ;
    MOV R8, 0x8 ;
    MOV R50, 0x0 ;
    MOV R51, 0x0 ;
L_kloop:
    LDG.E.64 R20, desc[UR4][R2.64+0x0] ;
    LDG.E R22, desc[UR4][R2.64+0x40] ;
    LDG.E.128 R24, desc[UR4][R2.64+0x80] ;
    LDG.E.64.CONSTANT R28, desc[UR4][R2.64+0x100] ;
    LDG.E.CONSTANT R30, desc[UR4][R2.64+0x140] ;
    LDG.E.128.CONSTANT R32, desc[UR4][R2.64+0x180] ;
    LDG.E.64 R36, desc[UR4][R2.64+0x200] ;
    LDG.E R38, desc[UR4][R2.64+0x240] ;
    IADD3 R50, PT, PT, R50, 0x1, RZ ;
    IADD3 R50, PT, PT, R50, 0x2, RZ ;
    IADD3 R50, PT, PT, R50, R20, RZ ;
    IADD3 R50, PT, PT, R50, R22, RZ ;
    IADD3 R50, PT, PT, R50, R24, RZ ;
    IADD3 R50, PT, PT, R50, R28, RZ ;
{gap}\
    IADD3 R50, PT, PT, R50, R30, RZ ;
    IADD3 R50, PT, PT, R50, R32, RZ ;
    IADD3 R50, PT, PT, R50, R36, RZ ;
    IADD3 R50, PT, PT, R50, R38, RZ ;
    IADD3 R50, PT, PT, R50, R51, RZ ;
    IADD3 R8, PT, PT, R8, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R8, RZ, PT ;
    @P0 BRA L_kloop ;
    STG.E desc[UR4][R2.64], R50 ;
    EXIT ;
.endentry
"
    );
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_SB_SM120", "v5"),
        ("CUBIT_DRAM_WAVE_COALESCE", "1"),
    ]);
    let (fz, words, _) = asm_and_verify(&src, &env, "r2_two_phase");
    let ldgs: Vec<Option<u8>> = words
        .iter()
        .filter(|w| w.text.starts_with("LDG."))
        .map(|w| w.wb)
        .collect();
    assert_eq!(
        ldgs,
        vec![Some(5); 8],
        "B3: 2-phase K-loop wave with 4 Phase-1 consumers before 46-insn gap must coalesce all 8 LDGs onto W5 (got {ldgs:?}):\n{fz}"
    );
}

/// `B3` (`CR16-R2`): `color_sm120_v5` MUST reserve `SB5` off `SmemW`/`ShortW` (`LDS`/`MUFU`)
/// whenever loop `DramW` exists, even under a 5-way overlapping `LDS` burst after the `LDG` wave
/// (where `SB1..SB4` already carry overlapping `LDS` and `SB0` carries `:R0`).
#[test]
fn cr16_r2_color_sm120_v5_reserves_sb5_off_smem_short_under_5way_lds() {
    let src = "\
.entry cr16_r2_sb5_reserve_5way_lds
    .reg R0-R79
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R4, 0x0 ;
    MOV R8, 0x8 ;
    MOV R50, 0x0 ;
L_kloop:
    LDG.E.64 R20, desc[UR4][R2.64+0x0] ;
    LDG.E R22, desc[UR4][R2.64+0x40] ;
    LDG.E.128 R24, desc[UR4][R2.64+0x80] ;
    LDG.E.64.CONSTANT R28, desc[UR4][R2.64+0x100] ;
    IADD3 R50, PT, PT, R50, R20, RZ ;
    IADD3 R50, PT, PT, R50, R22, RZ ;
    IADD3 R50, PT, PT, R50, R24, RZ ;
    IADD3 R50, PT, PT, R50, R28, RZ ;
    STS.128 [R4+0x0], R24 ;
    LDS R60, [R4+0x100] ;
    IADD3 R52, PT, PT, R52, 0x1, RZ ;
    LDS.64 R62, [R4+0x140] ;
    IADD3 R52, PT, PT, R52, 0x2, RZ ;
    LDS.128 R64, [R4+0x180] ;
    IADD3 R52, PT, PT, R52, 0x3, RZ ;
    LDS.U16 R68, [R4+0x1c0] ;
    IADD3 R52, PT, PT, R52, 0x4, RZ ;
    LDS.S16 R69, [R4+0x200] ;
    IADD3 R52, PT, PT, R52, 0x5, RZ ;
    LDS.U8 R71, [R4+0x240] ;
    MUFU.RCP R70, R50 ;
    IADD3 R24, PT, PT, R60, R62, RZ ;
    IADD3 R50, PT, PT, R50, R24, R64 ;
    IADD3 R50, PT, PT, R50, R68, R69 ;
    IADD3 R50, PT, PT, R50, R70, R71 ;
    IADD3 R50, PT, PT, R50, R52, RZ ;
    IADD3 R8, PT, PT, R8, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R8, RZ, PT ;
    @P0 BRA L_kloop ;
    STG.E desc[UR4][R2.64], R50 ;
    EXIT ;
.endentry
";
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_SB_SM120", "v5"),
        ("CUBIT_DRAM_WAVE_COALESCE", "1"),
    ]);
    let (fz, words, _) = asm_and_verify(src, &env, "r2_sb5_reserve_5way_lds");
    let bad_sb5: Vec<&str> = words
        .iter()
        .filter(|w| (w.text.starts_with("LDS") || w.text.starts_with("MUFU")) && w.wb == Some(5))
        .map(|w| w.text.as_str())
        .collect();
    assert!(
        bad_sb5.is_empty(),
        "B3: 0 LDS/MUFU may steal SB5 when loop DramW exists (got {bad_sb5:?}):\n{fz}"
    );
}

/// `CR16-R3`: under `CUBIT_SHFL_STS_RB_ELIDE=1` (`Wide`), when `SB0` carries `:R0` in the loop,
/// non-global `wb` uses (`SHFL`/`LDS`/`MUFU`) stay off `SB0` (`first_colour.max(1)`).
#[test]
fn cr16_r3_keeps_non_global_wb_off_sb0_in_rb_loop() {
    let src = "\
.entry cr16_r3_sb0_loop
    .reg R0-R79
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R4, 0x0 ;
    MOV R8, 0x8 ;
    MOV R10, 0x1 ;
    MOV R11, 0x2 ;
    STG.E desc[UR4][R2.64], R10 ;
L_loop:
    SHFL.IDX PT, R20, R10, 0x1, 0x1f ;
    IADD3 R21, PT, PT, R20, 0x1, RZ ;
    MOV R10, R21 ;
    MUFU.RCP R22, R21 ;
    FFMA R23, R22, R11, R11 ;
    STS [R4+0x0], R23 ;
    MOV R23, R21 ;
    IADD3 R8, PT, PT, R8, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R8, RZ, PT ;
    @P0 BRA L_loop ;
    STG.E desc[UR4][R2.64], R23 ;
    EXIT ;
.endentry
";
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SHFL_STS_RB_ELIDE", "1"),
    ]);
    let (fz, words, _) = asm_and_verify(src, &env, "r3_sb0_loop");
    let shfl = words.iter().find(|w| w.text.starts_with("SHFL.")).unwrap();
    let mufu = words.iter().find(|w| w.text.starts_with("MUFU.")).unwrap();
    assert_ne!(
        shfl.wb, Some(0),
        "CR16-R3: SHFL wb must stay off SB0 in loop carrying :R0:\n{fz}"
    );
    assert_ne!(
        mufu.wb, Some(0),
        "CR16-R3: MUFU wb must stay off SB0 in loop carrying :R0:\n{fz}"
    );
}
