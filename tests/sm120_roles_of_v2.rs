//! SM120 `dep_stall::roles_of()` uniform destination `u0` / false 32-bit `UR+1` pair,
//! wide-operand `"*"` (`IADD.64`, `QMMA`, `BRX`), and GPR guard-cell (`L=13`) poisoning fixes
//! (KNOWN_ISSUES A99).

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

fn dist(words: &[Word], from: &str, to: &str) -> u32 {
    let a = words
        .iter()
        .position(|w| w.text.starts_with(from))
        .unwrap_or_else(|| panic!("no `{from}` in {words:?}"));
    let b = a
        + words[a..]
            .iter()
            .position(|w| w.text.starts_with(to))
            .unwrap_or_else(|| panic!("no `{to}` behind `{from}` in {words:?}"));
    words[a..b].iter().map(|w| w.stall).sum()
}

fn build_with_cells(
    src_text: &str,
    tag: &str,
) -> (Vec<Word>, Vec<serde_json::Value>, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm120_roles_v2_{}_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst),
        tag
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let cub = dir.join("k.cubin");
    let cells_path = dir.join("cells.jsonl");
    std::fs::write(&src, src_text).unwrap();
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_MMA_PTXAS", "1"),
        ("CUBIT_DEP_VERIFY", "1"),
        ("CUBIT_DEP_CELLS", cells_path.to_str().unwrap()),
    ];
    let (ok, log) = cubit(
        &["asm", "-t", ISA, src.to_str().unwrap(), "-o", cub.to_str().unwrap()],
        &env,
    );
    assert!(ok, "asm {tag} failed:\n{log}");
    let (dok, frozen) = cubit(&["disassemble", "-t", ISA, "--frozen", cub.to_str().unwrap()], &[]);
    assert!(dok, "disassemble {tag} failed:\n{frozen}");
    let cells: Vec<serde_json::Value> = std::fs::read_to_string(&cells_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonl"))
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    (parse_words(&frozen), cells, log)
}

#[test]
fn sm120_ulea_32bit_ur_neighbor_does_not_forge_pair_role() {
    // 1. `UMOV UR5, 0x400 -> ULEA UR5, UR4, UR5, 0x18`:
    //    `UR4` at pos=1 is a 32-bit operand; it must NOT match `4+1 == 5` to emit `u1`,
    //    and `UR5` at pos=0 is a destination, so only `u2` matches -> L = 2 (not default 13).
    // 2. `UIMAD.WIDE.U32 UR10, UR10, UR8, URZ -> ULEA.HI.X UR9, UR10, UR13, UR9, 0x2, UP0`:
    //    `UR9` at pos=0 and pos=3 are 32-bit; must NOT match `9+1 == 10` -> only `u1` matches
    //    -> b113 3-column law `(UIMAD, ULEA, u1) = 4` (not default 13).
    // 3. Real 64-bit uniform operand `IADD.64 R28, R28, UR4` reading `UR5` STILL resolves `u2`.
    let src = "\
.entry ulea_ur_pair_probe
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDCU UR4, c[0x0][0x388] ;
    LDCU UR9, c[0x0][0x38c] ;
    LDCU UR10, c[0x0][0x390] ;
    LDCU UR13, c[0x0][0x394] ;
    UISETP.NE.AND UP0, UPT, UR4, URZ, UPT ;
    IADD3 R7, PT, PT, R2, 0x1, RZ ;
    IADD3 R7, PT, PT, R7, 0x1, RZ ;
    IADD3 R7, PT, PT, R7, 0x1, RZ ;
    UMOV UR5, 0x400 ;
    ULEA UR5, UR4, UR5, 0x18 ;
    UIMAD.WIDE.U32 UR10, UR10, UR8, URZ ;
    ULEA.HI.X UR9, UR10, UR13, UR9, 0x2, UP0 ;
    MOV R28, RZ ;
    MOV R29, RZ ;
    UMOV UR5, 0x7 ;
    IADD.64 R28, R28, UR4 ;
    IADD3 R6, PT, PT, R28, UR9, RZ ;
    STG.E desc[UR8][R2.64], R6 ;
    EXIT ;
.endentry
";
    let (words, cells, log) = build_with_cells(src, "ulea_ur");

    assert_eq!(
        dist(&words, "UMOV UR5, 0x400", "ULEA UR5, UR4, UR5"),
        2,
        "UMOV UR5 -> ULEA UR5, UR4, UR5 must resolve u2 (L=2), not 13:\n{words:?}"
    );
    assert_eq!(
        dist(&words, "UIMAD.WIDE.U32 UR10", "ULEA.HI.X UR9, UR10"),
        4,
        "UIMAD.WIDE UR10 -> ULEA.HI.X UR9, UR10 must resolve u1 (L=4), not 13:\n{words:?}"
    );

    let umov_ulea = cells
        .iter()
        .find(|c| c["pc"] == "UMOV" && c["cc"] == "ULEA" && c["kind"] == "raw")
        .expect("missing UMOV -> ULEA cell");
    assert_eq!(umov_ulea["role"], "u2", "expected pure u2 role: {umov_ulea}");
    assert_eq!(umov_ulea["need"], 2, "expected need=2: {umov_ulea}");
    assert_eq!(umov_ulea["defaulted"], false, "must not default: {umov_ulea}");

    let uimad_ulea = cells
        .iter()
        .find(|c| c["pc"] == "UIMAD" && c["cc"] == "ULEA" && c["kind"] == "raw")
        .expect("missing UIMAD -> ULEA cell");
    assert_eq!(uimad_ulea["role"], "u1", "expected pure u1 role: {uimad_ulea}");
    assert_eq!(uimad_ulea["need"], 4, "expected need=4: {uimad_ulea}");
    assert_eq!(uimad_ulea["defaulted"], false, "must not default: {uimad_ulea}");

    let umov_iadd64 = cells
        .iter()
        .find(|c| c["pc"] == "UMOV" && c["cc"] == "IADD" && c["kind"] == "raw")
        .expect("missing UMOV UR5 -> IADD.64 UR4:UR5 cell");
    assert_eq!(umov_iadd64["role"], "u2", "real 64-bit UR pair must still resolve u2: {umov_iadd64}");
    assert_eq!(umov_iadd64["need"], 1, "UMOV -> IADD u2 cell is L=1: {umov_iadd64}");

    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );
}

#[test]
fn sm120_lop3_iadd64_high_half_never_inherits_guard_cell_13() {
    // `LOP3.LUT R11 -> IADD.64 R10, R10, UR8`:
    //   R11 is the high half of 64-bit addend R10:R11 at pos=1 -> must resolve `r1h`
    //   and take `defaults.data = 6` (NOT inherit the guard cell `("LOP3", "IADD", "g") = 13`!).
    // Meanwhile a real predicate guard `LOP3.LUT P0 -> @P0 IADD.64` MUST keep `g = 13`.
    let src = "\
.entry lop3_iadd64_probe
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, R2 ;
    MOV R10, R2 ;
    LOP3.LUT R11, R4, 0xff, RZ, 0xc0, !PT ;
    IADD.64 R10, R10, UR8 ;
    LOP3.LUT P0, RZ, R4, 0x1, RZ, 0xc0, !PT ;
    @P0 IADD.64 R10, R10, UR8 ;
    STG.E desc[UR8][R2.64], R10 ;
    EXIT ;
.endentry
";
    let (words, cells, log) = build_with_cells(src, "lop3_iadd64");

    assert_eq!(
        dist(&words, "LOP3.LUT R11", "IADD.64 R10"),
        6,
        "LOP3 R11 -> IADD.64 R10 high half must NOT inherit guard cell 13:\n{words:?}"
    );
    assert_eq!(
        dist(&words, "LOP3.LUT P0", "@P0 IADD.64 R10"),
        13,
        "LOP3 P0 -> @P0 IADD.64 real guard must keep L=13:\n{words:?}"
    );

    let gpr_edge = cells
        .iter()
        .find(|c| c["pc"] == "LOP3" && c["cc"] == "IADD" && c["role"] != "g")
        .expect("missing LOP3 R11 -> IADD.64 edge");
    assert_eq!(gpr_edge["role"], "r1h", "IADD.64 high half must resolve r1h, not *: {gpr_edge}");
    assert_eq!(gpr_edge["need"], 6, "GPR high half must price at defaults.data=6, not 13: {gpr_edge}");

    let guard_edge = cells
        .iter()
        .find(|c| c["pc"] == "LOP3" && c["cc"] == "IADD" && c["role"] == "g")
        .expect("missing LOP3 P0 -> @P0 IADD.64 guard edge");
    assert_eq!(guard_edge["need"], 13, "guard edge must keep L=13: {guard_edge}");
    assert_eq!(guard_edge["defaulted"], false);

    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );
}

#[test]
fn sm120_qmma_and_brx_high_halves_resolve_explicit_h_roles() {
    // Upper registers of QMMA A/B/C fragments and BRX 64-bit target must resolve `r1h`/`r2h`/`r3h`/`r0h`,
    // never falling back to `*`.
    let src = "\
.entry qmma_brx_roles_probe
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R12, RZ ;
    MOV R13, RZ ;
    MOV R14, RZ ;
    MOV R15, RZ ;
    MOV R32, RZ ;
    MOV R33, R2 ;
    MOV R34, RZ ;
    MOV R35, RZ ;
    MOV R40, RZ ;
    MOV R41, R3 ;
    MOV R48, RZ ;
    MOV R50, RZ ;
    UMOV UR6, 0x0 ;
    QMMA.SF.16832.F32.E4M3.E4M3.E8 R12, R32, R40, R12, R48, R50, UR6 ;
    SHF.R.S32.HI R51, RZ, 0x1f, R50 ;
    BRX R50, 0x0 ;
    STG.E desc[UR8][R2.64], R12 ;
    EXIT ;
.endentry
";
    let (_words, cells, log) = build_with_cells(src, "qmma_brx");

    let qmma_a_hi = cells
        .iter()
        .find(|c| c["pc"] == "MOV" && c["cc"] == "QMMA" && c["role"] == "r1h");
    assert!(
        qmma_a_hi.is_some(),
        "MOV R33 -> QMMA A-quad upper lane must resolve r1h (not *): {cells:?}"
    );

    let qmma_b_hi = cells
        .iter()
        .find(|c| c["pc"] == "MOV" && c["cc"] == "QMMA" && c["role"] == "r2h");
    assert!(
        qmma_b_hi.is_some(),
        "MOV R41 -> QMMA B-pair upper lane must resolve r2h (not *): {cells:?}"
    );

    let brx_hi = cells
        .iter()
        .find(|c| c["pc"] == "SHF" && c["cc"] == "BRX" && c["role"] == "r0h");
    assert!(
        brx_hi.is_some(),
        "SHF R51 -> BRX R50:R51 high half must resolve r0h (not *): {cells:?}"
    );

    let star_qmma_or_brx: Vec<_> = cells
        .iter()
        .filter(|c| c["kind"] == "raw" && (c["cc"] == "QMMA" || c["cc"] == "BRX") && c["role"] == "*")
        .collect();
    assert!(
        star_qmma_or_brx.is_empty(),
        "QMMA / BRX must emit zero '*' fallback roles: {star_qmma_or_brx:?}"
    );

    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );
}
