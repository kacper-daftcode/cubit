//! BUG-080 (historical 2026-08-22 false encoder ban retired 2026-12-06, A88):
//! Live B300 `sm_103a` silicon sweeps across 512 unique probe kernels
//! (3 geometries {1x32, 8x256, 148x256} x 4 reps = 6,144 launches, 81.85M
//! thread-executions, 512/512 compute-sanitizer memcheck 0 errors, 0 new Xids)
//! proved that guarded non-EL memory atomics (`ATOMS`, `ATOMG`, `REDG`, `ATOM`)
//! are NOT broken on `sm_103a` silicon:
//!   - 401/401 PASS (0 bad bits) at >= 13 effective cycles (`no-Y` on S12..S15),
//!     including an exact register-for-register replica of the 2026-08-22
//!     `x_atomt_d1h` `@P2 ATOMG.E.ADD.STRONG.GPU PT, R22, desc[UR20][R34.64], R44`;
//!   - 111/111 FAIL (stale-predicate read, incl. partial writes at 12 cycles)
//!     at <= 12 effective cycles — proving the 2026-08-22 observation was
//!     pre-K4-L sub-13-cycle guard timing (K4-L L6-1) + invalid `Y=1` on
//!     S12..S15 (K4-L L5-2 / TABLES_opex_8 0x1c..0x1f), corroborated by 997
//!     guarded non-EL atomics shipped in CUDA 13.3 `sm_103` libraries.
//!
//! Real safety guards remain strictly fail-closed:
//!   - `@UPn` on vector-datapath `ATOM*`/`RED*` -> refused by A16 predicate-bank mismatch;
//!   - odd 64-bit `desc[UR][Rn.64]` base -> refused by BUG-078;
//!   - invalid predicate indices `P7`/`P8+` -> refused by BUG-004;
//!   - `dep_stall` (`defaults.guard = 13`) & `flag_rule` (`Y=0` on `S12..S15` and
//!     `guard_sm103a_carry_yield`) enforce >= 13 cycles and no-Y;
//!   - `ptx_lower::lower_atomic` stays fail-closed on guarded PTX atomics;
//!   - hand-corrupted non-canonical `MOV_R_II` (0x0802) and invalid `UMOV_UR_II`
//!     (0x0882, bit 122 = 1) words remain refused.

use cubit::decoder::DecodeIndex;
use cubit::encoder::encode_instruction;
use cubit::parser::parse_sass;
use cubit::printer::to_sass_lossless;
use cubit::table::IsaTable;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");
const SCHED: u128 = 0xFFFF_FFFFu128 << 96;

fn t103a() -> IsaTable {
    IsaTable::load(std::path::Path::new("tables/sm103a.json")).unwrap()
}
fn t120() -> IsaTable {
    IsaTable::load(std::path::Path::new("tables/sm120.json")).unwrap()
}

fn enc(text: &str, t: &IsaTable) -> anyhow::Result<u128> {
    let insn = parse_sass(&format!("{text} ;"), 0).map_err(|e| anyhow::anyhow!("parse: {e}"))?;
    encode_instruction(&insn, t)
}

fn with_guard(word: u128, nibble: u128) -> u128 {
    (word & !(0xFu128 << 12)) | (nibble << 12)
}

// Encoder fixed points (low 96-bit payload + default ctrl 0x000fc200):
const W_ATOMG_PLAIN: u128 = 0x000fc200081ef1148000002c221679a8u128; // unguarded non-EL
const W_ATOMG_EL_GUARDED: u128 = 0x000fc200082ee1260000004d52d639a8u128; // era .EL guarded
const W_REDG_EL_GUARDED: u128 = 0x000fc2000820e10000000051d100498eu128; // era .EL guarded

// (1) Guarded non-EL ATOMG (`@P2`, `@!P2`, `@!PT`) encodes bit-for-bit on sm_103a;
// `@UP2` stays refused by A16 predicate-bank mismatch.
#[test]
fn t1_sm103a_guarded_nonel_atomg_fixed_points() {
    let t = t103a();
    let idx = DecodeIndex::build(&t);
    for (text, nibble) in [
        ("@P2 ATOMG.E.ADD.STRONG.GPU PT, R22, desc[UR20][R34.64], R44", 0x2u128),
        ("@!P2 ATOMG.E.ADD.STRONG.GPU PT, R22, desc[UR20][R34.64], R44", 0xau128),
        ("@!PT ATOMG.E.ADD.STRONG.GPU PT, R22, desc[UR20][R34.64], R44", 0xfu128),
    ] {
        let w = enc(text, &t).unwrap_or_else(|e| panic!("guarded non-EL ATOMG must encode: {text}: {e}"));
        let expected = with_guard(W_ATOMG_PLAIN, nibble);
        assert_eq!(w, expected, "guard nibble mismatch for {text}");
        let dec = idx.decode(w, 0, &t).unwrap_or_else(|e| panic!("decode {text}: {e}"));
        assert_eq!(to_sass_lossless(&dec), text, "decode fixed point for {text}");
    }
    let e = enc("@UP2 ATOMG.E.ADD.STRONG.GPU PT, R22, desc[UR20][R34.64], R44", &t)
        .expect_err("@UP2 on vector-datapath ATOMG must stay refused by A16");
    assert!(format!("{e}").contains("A16"), "expected A16 refusal, got: {e}");
}

// (2) Family fixed points: guarded non-EL ATOMS / REDG / ATOM encode and round-trip
// bit-for-bit on sm_103a; `@UPn` on every family member stays refused by A16.
#[test]
fn t2_sm103a_guarded_nonel_family_fixed_points() {
    let t = t103a();
    let idx = DecodeIndex::build(&t);
    for (guarded, unguarded, nibble) in [
        (
            "@P0 ATOMS.AND RZ, [UR6+0x14], R2",
            "ATOMS.AND RZ, [UR6+0x14], R2",
            0x0u128,
        ),
        (
            "@P0 ATOMS.AND RZ, [R0+0x14], R3",
            "ATOMS.AND RZ, [R0+0x14], R3",
            0x0u128,
        ),
        (
            "@!P0 ATOMS.ADD R10, [R12], R14",
            "ATOMS.ADD R10, [R12], R14",
            0x8u128,
        ),
        (
            "@P4 REDG.E.ADD.64.STRONG.GPU desc[UR20][R34.64], R44",
            "REDG.E.ADD.64.STRONG.GPU desc[UR20][R34.64], R44",
            0x4u128,
        ),
        (
            "@P2 ATOM.E.ADD.STRONG.GPU PT, R10, desc[UR20][R34.64], R44",
            "ATOM.E.ADD.STRONG.GPU PT, R10, desc[UR20][R34.64], R44",
            0x2u128,
        ),
        (
            "@!PT ATOMS.AND RZ, [UR6+0x18], R0",
            "ATOMS.AND RZ, [UR6+0x18], R0",
            0xfu128,
        ),
    ] {
        let base = enc(unguarded, &t).unwrap_or_else(|e| panic!("unguarded {unguarded}: {e}"));
        let w = enc(guarded, &t).unwrap_or_else(|e| panic!("guarded {guarded}: {e}"));
        assert_eq!(w, with_guard(base, nibble), "payload/guard mismatch for {guarded}");
        let dec = idx.decode(w, 0, &t).unwrap_or_else(|e| panic!("decode {guarded}: {e}"));
        assert_eq!(to_sass_lossless(&dec), guarded, "round-trip text mismatch for {guarded}");
    }
    for up_text in [
        "@UP0 ATOMS.AND RZ, [UR6+0x14], R2",
        "@UP4 REDG.E.64.ADD.STRONG.GPU desc[UR20][R34.64], R44",
        "@UP2 ATOM.E.ADD.STRONG.GPU PT, R10, desc[UR20][R34.64], R44",
    ] {
        let e = enc(up_text, &t).expect_err(&format!("@UP guard must stay refused by A16: {up_text}"));
        assert!(format!("{e}").contains("A16"), "{up_text}: got: {e}");
    }
}

// (3) unguarded non-EL stays encodable at the pinned word; explicit @PT is bit-identical to unguarded.
#[test]
fn t3_sm103a_unguarded_nonel_fixed_points() {
    assert_eq!(
        enc("ATOMG.E.ADD.STRONG.GPU PT, R22, desc[UR20][R34.64], R44", &t103a()).unwrap(),
        W_ATOMG_PLAIN
    );
    assert_eq!(
        enc("@PT ATOMG.E.ADD.STRONG.GPU PT, R22, desc[UR20][R34.64], R44", &t103a()).unwrap(),
        W_ATOMG_PLAIN
    );
    enc("REDG.E.64.ADD.STRONG.GPU desc[UR20][R34.64], R44", &t103a())
        .expect("unguarded REDG non-EL unaffected");
    enc("ATOMS.ADD R10, [R12], R14", &t103a()).expect("unguarded ATOMS unaffected");
}

// (4) .EL plain forms keep their pinned era words.
#[test]
fn t4_sm103a_el_guarded_exempt_fixed_points() {
    assert_eq!(
        enc("@P3 ATOMG.E.ADD.EL.STRONG.GPU PT, R214, [R82.U32+UR38], R77", &t103a()).unwrap(),
        W_ATOMG_EL_GUARDED
    );
    assert_eq!(
        enc("@P4 REDG.E.ADD.EL.STRONG.GPU [R209.U32+UR0], R81", &t103a()).unwrap(),
        W_REDG_EL_GUARDED
    );
    assert_eq!(
        enc("@P4 REDG.E.ADD.EL.STRONG.GPU PT, desc[UR0][R209.64], R81", &t103a()).unwrap(),
        W_REDG_EL_GUARDED
    );
}

// (5) Precision + preserved safety guards: REDUX, ALU/LDG/STG, sm120 unaffected;
// BUG-078 odd-base pair parity and BUG-004 invalid predicate literals (`>= 7`) still fail closed.
#[test]
fn t5_precision_and_scope() {
    let t = t103a();
    enc("@P0 REDUX.ADD.U32 UR4, R10", &t).expect("REDUX is register-space, not covered");
    enc("@P0 IMAD R10, R2, R3, RZ", &t).expect("guarded ALU unaffected");
    enc("@P0 STG.E desc[UR20][R34.64], R40", &t).expect("guarded STG unaffected");
    enc("@P0 LDG.E.64 R10, desc[UR20][R34.64]", &t).expect("guarded LDG unaffected");
    enc("@P2 ATOMG.E.ADD.STRONG.GPU PT, R22, desc[UR20][R34.64], R44", &t120())
        .expect("sm120 keeps encoding guarded non-EL ATOMG");
    let e_078 = enc("ATOMG.E.ADD.STRONG.GPU PT, R58, desc[UR4][R5.64], R40", &t)
        .expect_err("BUG-078 odd-base guard untouched");
    assert!(format!("{e_078}").contains("BUG-078"), "got: {e_078}");
    let e_078_guarded = enc("@P2 ATOMG.E.ADD.STRONG.GPU PT, R58, desc[UR4][R5.64], R40", &t)
        .expect_err("BUG-078 odd-base guard still fires on guarded ATOMG");
    assert!(format!("{e_078_guarded}").contains("BUG-078"), "got: {e_078_guarded}");
    for bad_pred in [
        "@P7 ATOMS.AND RZ, [UR6+0x14], R2",
        "@P8 ATOMG.E.ADD.STRONG.GPU PT, R22, desc[UR20][R34.64], R44",
    ] {
        let e_004 = enc(bad_pred, &t).expect_err(&format!("BUG-004 must still refuse {bad_pred}"));
        assert!(format!("{e_004}").contains("BUG-004"), "{bad_pred}: got: {e_004}");
    }
}

type Word = (String, bool, u32, String);

fn parse_words(frozen: &str) -> Vec<Word> {
    frozen
        .lines()
        .filter_map(|l| {
            let t = l.trim_start();
            let t = if t.starts_with('[') {
                t
            } else {
                t.split_once(':').map(|(_, r)| r.trim_start()).filter(|r| r.starts_with('['))?
            };
            let close = t.find(']')?;
            let f: Vec<&str> = t.strip_prefix('[')?[..close - 1].split(':').collect();
            (f.len() == 5 && f[4].starts_with('S')).then(|| {
                (
                    t[..=close].to_string(),
                    f[3] == "Y",
                    f[4][1..].parse().unwrap(),
                    t[close + 1..].trim().trim_end_matches(';').trim().to_string(),
                )
            })
        })
        .collect()
}

fn dist(w: &[Word], from: &str, to: &str) -> u32 {
    let a = w.iter().position(|x| x.3.starts_with(from)).unwrap_or_else(|| panic!("no `{from}` in {w:?}"));
    let b = a + w[a..].iter().position(|x| x.3.starts_with(to)).unwrap_or_else(|| panic!("no `{to}` behind `{from}` in {w:?}"));
    w[a..b].iter().map(|x| x.2).sum()
}

fn run_cubit_sm103a(src_text: &str, env: &[(&str, &str)]) -> (bool, String, Vec<Word>, String) {
    let dir = std::env::temp_dir().join(format!(
        "bug080_sched_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, src_text).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", "-t", ISA_SM103A, src.to_str().unwrap(), "-o", out.to_str().unwrap()])
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit asm");
    let log = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let mut frozen = String::new();
    let mut words = Vec::new();
    if o.status.success() {
        let d = Command::new(env!("CARGO_BIN_EXE_cubit"))
            .args(["disassemble", "-t", ISA_SM103A, "--frozen", out.to_str().unwrap()])
            .env_clear()
            .output()
            .expect("run cubit disassemble");
        assert!(d.status.success(), "disassemble failed: {}", String::from_utf8_lossy(&d.stderr));
        frozen = String::from_utf8_lossy(&d.stdout).into_owned();
        words = parse_words(&frozen);
    }
    let _ = std::fs::remove_dir_all(&dir);
    (o.status.success(), frozen, words, log)
}

// (6) Scheduler & `dep_stall` / `flag_rule` safety regression:
// `ISETP -> @P ATOMS/ATOMG/ATOM/REDG` MUST NEVER be lowered below 13 effective cycles
// (`K4-L L6-1`) and MUST NEVER carry `Y=1` on `S12..S15` (`K4-L L5-2`) or on guard holds
// under `CUBIT_FLAG_RULE=none` (`guard_sm103a_carry_yield`).
#[test]
fn t6_sm103a_dep_stall_enforces_13_cycles_and_no_y_for_guarded_atomics() {
    let kernel = "\
.entry sm103a_guarded_atomic_sched_probe
    .reg R0-R47
    .param ptr out
    LDCU.64 UR20, c[0x0][0x358] ;
    LDC.64 R34, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    UMOV UR6, 0x0 ;
    MOV R2, R4 ;
    MOV R8, RZ ;
    MOV R14, R4 ;
    MOV R44, R4 ;
    ISETP.NE.U32.AND P0, PT, R4, RZ, PT ;
    @P0 ATOMS.AND RZ, [UR6+0x14], R2 ;
    ISETP.NE.U32.AND P1, PT, R4, RZ, PT ;
    @P1 ATOMG.E.ADD.STRONG.GPU PT, R22, desc[UR20][R34.64], R44 ;
    ISETP.NE.U32.AND P2, PT, R4, RZ, PT ;
    @P2 ATOM.E.ADD.STRONG.GPU PT, R10, desc[UR20][R34.64], R44 ;
    ISETP.NE.U32.AND P3, PT, R4, RZ, PT ;
    @P3 REDG.E.ADD.STRONG.GPU desc[UR20][R34.64], R44 ;
    ISETP.NE.U32.AND P4, PT, R4, RZ, PT ;
    IADD3 R16, PT, PT, R4, 0x1, RZ ;
    @P4 ATOMS.ADD R12, [R8], R14 ;
    IADD3 R18, PT, PT, R22, R10, R12 ;
    IADD3 R19, PT, PT, R18, R16, RZ ;
    STG.E desc[UR20][R34.64], R19 ;
    EXIT ;
.endentry
";
    for extra in [
        vec![],
        vec![("CUBIT_SCHED2_MEMSTALL", "table"), ("CUBIT_SCHED2_LOWER", "1"), ("CUBIT_FLAG_RULE", "none")],
    ] {
        let mut env = vec![
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_DEP_VERIFY", "1"),
        ];
        env.extend(extra.iter().copied());
        let (ok, fz, w, log) = run_cubit_sm103a(kernel, &env);
        assert!(ok, "asm failed ({extra:?}):\n{log}");
        assert!(!fz.contains("__raw__"), "guarded atomics must assemble without __raw__:\n{fz}");

        // Every S12..S15 word MUST be yield-free (L5-2 / TABLES_opex_8).
        for word in &w {
            if word.2 >= 12 {
                assert!(!word.1, "L5-2 violation: S>=12 with Y=1 ({extra:?}): {word:?}");
            }
        }

        // All 4 d0 guarded atomic pairs + the d1 guarded ATOMS pair MUST hold >= 13 cycles,
        // and the holding ISETP words MUST be yield-free.
        for (prod, cons) in [
            ("ISETP.NE.U32.AND P0,", "@P0 ATOMS.AND"),
            ("ISETP.NE.U32.AND P1,", "@P1 ATOMG.E.ADD.STRONG.GPU"),
            ("ISETP.NE.U32.AND P2,", "@P2 ATOM.E.ADD.STRONG.GPU"),
            ("ISETP.NE.U32.AND P3,", "@P3 REDG.E.ADD.STRONG.GPU"),
            ("ISETP.NE.U32.AND P4,", "@P4 ATOMS.ADD"),
        ] {
            let d = dist(&w, prod, cons);
            assert!(d >= 13, "K4-L L6-1 violation ({extra:?}): {prod} -> {cons} dist={d} < 13\n{fz}");
            let pw = w.iter().find(|x| x.3.starts_with(prod)).unwrap();
            if pw.2 >= 3 {
                assert!(!pw.1, "guard hold `{prod}` must be flagless ({extra:?}): {pw:?}\n{fz}");
            }
        }
        assert!(
            log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
            "DEP_VERIFY must be clean ({extra:?}):\n{log}"
        );

        // Lowering any d0 ISETP -> @P atomic from S13 to S12 MUST be caught by DEP_VERIFY.
        if extra.is_empty() {
            for needle in [
                "S13] ISETP.NE.U32.AND P0,",
                "S13] ISETP.NE.U32.AND P1,",
                "S13] ISETP.NE.U32.AND P2,",
                "S13] ISETP.NE.U32.AND P3,",
            ] {
                let repl = needle.replacen("S13]", "S12]", 1);
                let broken = fz.replacen(needle, &repl, 1);
                assert_ne!(broken, fz, "expected `{needle}` in:\n{fz}");
                let (vok, _, _, vlog) = run_cubit_sm103a(
                    &broken,
                    &[("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")],
                );
                assert!(vok, "{needle}: {vlog}");
                assert!(
                    vlog.contains("1 below a default") || vlog.contains("1 below a table cell"),
                    "DEP_VERIFY must catch {needle} lowered to S12:\n{vlog}"
                );
            }
        }
    }
}

// (7) Synthetic hand-corrupted fa4lab words remain strictly refused (tables/sm*.json.gz untouched):
// - 4 non-canonical MOV_R_II (0x0802) words with stale CS2R bits [80:64] fail decode;
// - 3 invalid UMOV_UR_II (0x0882) words with stale bit 122 = 1 canonicalize to bit 122 = 0
//   and therefore never pass strict bit-exact round-trip.
#[test]
fn t7_sm103a_synthetic_fa4lab_corrupted_words_stay_refused() {
    let t = t103a();
    let idx = DecodeIndex::build(&t);
    // 3 unique non-canonical MOV_R_II words (4 occurrences across fa4_m8/m11/m12):
    for w in [
        0x000fe20000010f000000000000027802u128, // fa4_m8 @0x1300 & @0x1c40 (stale bit 80)
        0x000fe2000001ff000000000000027802u128, // fa4_m11 @0x1300 (stale 0x1ff00)
        0x000fe20000000f0f0000000000027802u128, // fa4_m12 @0x1300 (stale bits [67:64]=0xf)
    ] {
        assert!(idx.decode(w, 0, &t).is_err(), "non-canonical MOV_R_II {w:032x} must stay refused");
    }
    // Canonical MOV_R_II control passes strict round-trip:
    let canonical_mov = 0x000fe20000000f000000000000027802u128;
    let dm = idx.decode(canonical_mov, 0, &t).expect("canonical MOV_R_II must decode");
    assert_eq!(enc(&to_sass_lossless(&dm), &t).unwrap() & !SCHED, canonical_mov & !SCHED);

    // 2 unique invalid UMOV_UR_II words with stale bit 122 = 1 (3 occurrences in fa4_m9/m10/m15):
    for w in [
        0x040fe200000000000000000000127882u128, // fa4_m9/m10 @0x1370
        0x040fe200000000000000000000137882u128, // fa4_m15 @0x1350
    ] {
        let d = idx.decode(w, 0, &t).expect("UMOV_UR_II decodes canonical text");
        let ctrl = cubit::scheduling::decode_sched_upper32((w >> 96) as u32);
        let src = format!("[{}] {} ;", cubit::scheduling::format_control_code(&ctrl), to_sass_lossless(&d));
        let parsed = cubit::parse_cuasm_line(&src, 0).unwrap();
        let re = encode_instruction(&parsed, &t).unwrap();
        assert_ne!(re, w, "invalid UMOV_UR_II with bit 122=1 ({w:032x}) must NOT round-trip bit 122=1");
        assert_eq!(re & (1u128 << 122), 0, "re-encoded UMOV_UR_II must clear illegal bit 122");
    }
}
