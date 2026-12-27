//! Probe-B SM120 universal register-grid law tests (BUG-488 expansion).
//!
//! Pinned against live RTX PRO 6000 Blackwell (`sm_120`, GPU 7) Probe-B silicon results
//! (310 isolated kernels across 15 families + edge probes):
//! - Every 64-bit register operand (`R` or `UR`, `RZ`/`URZ` exempt) requires `reg % 2 == 0`.
//! - Every 128-bit quad operand (`R` or `UR`, `RZ`/`URZ` exempt) requires `reg % 4 == 0`
//!   (including both quad operands of `LDG.E.256`/`STG.E.256`, which require `%4`, NOT `%8`).
//! - Every 32-bit operand on wide/mixed instructions and every `RZ`/`URZ` operand is allowed.
//! - Bonus silicon finding: `ATOMG`/`ATOM`/`REDG` with `.ADD.S64` traps 715 even on aligned
//!   registers (hardware uses `.ADD.64`; `.S64` is legal on `.MAX.S64`/`.MIN.S64`).
//! - `CUBIT_ALLOW_OFF_GRID=1` / `CUBIT_DISABLE_ERRATA=1` lift the guard, and non-SM120
//!   architectures (`sm_103a`, `sm_121a`) are unaffected.

use cubit::encoder::check_register_grid_sm120;
use cubit::parser::parse_sass;
use cubit::table::IsaTable;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);

fn table_path(arch: &str) -> String {
    format!("{}/tables/{arch}.json.gz", env!("CARGO_MANIFEST_DIR"))
}

fn load_table(arch: &str) -> IsaTable {
    IsaTable::load(std::path::Path::new(&table_path(arch))).unwrap()
}

fn t120() -> &'static IsaTable {
    static T: std::sync::OnceLock<IsaTable> = std::sync::OnceLock::new();
    T.get_or_init(|| load_table("sm120"))
}

fn t103() -> &'static IsaTable {
    static T: std::sync::OnceLock<IsaTable> = std::sync::OnceLock::new();
    T.get_or_init(|| load_table("sm103a"))
}

fn t121() -> &'static IsaTable {
    static T: std::sync::OnceLock<IsaTable> = std::sync::OnceLock::new();
    T.get_or_init(|| load_table("sm121a"))
}

fn check(text: &str, t: &IsaTable) -> anyhow::Result<()> {
    let insn = parse_sass(&format!("{text} ;"), 0)
        .unwrap_or_else(|e| panic!("parse failed for `{text}`: {e}"));
    check_register_grid_sm120(&insn, t)
}

fn assert_ok(text: &str) {
    check(text, t120()).unwrap_or_else(|e| panic!("expected ALLOWED on sm_120 for `{text}`, got: {e}"));
}

fn assert_refused(text: &str, expected_substrings: &[&str]) -> String {
    match check(text, t120()) {
        Ok(()) => panic!("expected REFUSED on sm_120 for `{text}`, but it passed"),
        Err(e) => {
            let msg = e.to_string();
            assert!(msg.contains("BUG-488"), "`{text}` error missing BUG-488: {msg}");
            assert!(
                msg.contains("CUBIT_ALLOW_OFF_GRID=1"),
                "`{text}` error missing escape hatch hint: {msg}"
            );
            for sub in expected_substrings {
                assert!(msg.contains(sub), "`{text}` error missing `{sub}`: {msg}");
            }
            msg
        }
    }
}

fn asm_many(insns: &[&str], arch: &str, env: &[(&str, &str)]) -> (bool, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm120_bug488_probeb_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let mut body = String::from(
        ".entry k\n    .reg R0-R31\n    .regcount 40\n    .param u64 p0 offset=0x0\n",
    );
    for insn in insns {
        body.push_str(&format!("    [B------:R-:W-:-:S01] {insn} ;\n"));
    }
    body.push_str("    [B------:R-:W-:Y:S05] EXIT ;\n.endentry\n");
    std::fs::write(&src, body).unwrap();
    let out = dir.join("k.cubin");
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args([
            "asm",
            src.to_str().unwrap(),
            "-t",
            &table_path(arch),
            "-o",
            out.to_str().unwrap(),
        ])
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let written = o.status.success() && out.exists();
    assert_eq!(
        o.status.success(),
        out.exists(),
        "cubin presence must match exit status: {log}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    (written, log)
}

fn asm_one(insn: &str, arch: &str, env: &[(&str, &str)]) -> (bool, String) {
    asm_many(&[insn], arch, env)
}

#[test]
fn family_01_stg_ldg_data_desc_ari_aruri_aruri64() {
    // Data width alignment
    assert_ok("STG.E.64 desc[UR4][R2.64], R8");
    assert_refused("STG.E.64 desc[UR4][R2.64], R9", &["R9", "64-bit pair"]);

    assert_ok("STG.E.128 desc[UR4][R2.64], R8");
    assert_refused("STG.E.128 desc[UR4][R2.64], R9", &["R9", "128-bit quad"]);
    assert_refused("STG.E.128 desc[UR4][R2.64], R10", &["R10", "128-bit quad"]);
    assert_refused("STG.E.128 desc[UR4][R2.64], R11", &["R11", "128-bit quad"]);

    // desc[URn] alignment (including 32-bit LDG.E / STG.E!)
    assert_ok("STG.E.64 desc[UR8][R2.64], R8");
    assert_ok("LDG.E.64 R16, desc[UR8][R4.64]");
    assert_ok("LDG.E R16, desc[UR8][R4.64]");
    assert_ok("STG.E desc[UR8][R2.64], R9");
    assert_refused("STG.E.64 desc[UR7][R2.64], R8", &["UR7", "64-bit pair"]);
    assert_refused("LDG.E.64 R16, desc[UR7][R4.64]", &["UR7", "64-bit pair"]);
    assert_refused("LDG.E R16, desc[UR7][R4.64]", &["UR7", "64-bit pair"]);
    assert_refused("STG.E desc[UR7][R2.64], R8", &["UR7", "64-bit pair"]);
    assert_refused("LDG.E.64 R16, desc[UR63][R4.64]", &["UR63", "64-bit pair"]);

    // ARI [Rn.64]
    assert_ok("STG.E.64 [R16.64], R8");
    assert_ok("LDG.E.64 R20, [R16.64]");
    assert_refused("STG.E.64 [R17.64], R8", &["R17", "64-bit pair"]);
    assert_refused("LDG.E.64 R20, [R17.64]", &["R17", "64-bit pair"]);

    // ARURI [Rn.U32+URm]: URm is 64-bit pair, Rn.U32 is 32-bit ALLOWED odd!
    assert_ok("STG.E.64 [R6.U32+UR8], R8");
    assert_ok("LDG.E.64 R16, [R6.U32+UR8]");
    assert_ok("STG.E.64 [R7.U32+UR8], R8");
    assert_ok("LDG.E.64 R16, [R7.U32+UR8]");
    assert_refused("STG.E.64 [R6.U32+UR9], R8", &["UR9", "64-bit pair"]);
    assert_refused("LDG.E.64 R16, [R6.U32+UR9]", &["UR9", "64-bit pair"]);

    // ARURI64 [Rn.64+URm]: BOTH Rn and URm are 64-bit pairs!
    assert_ok("STG.E.64 [R16.64+UR8], R8");
    assert_refused("STG.E.64 [R17.64+UR8], R8", &["R17", "64-bit pair"]);
    assert_refused("STG.E.64 [R16.64+UR9], R8", &["UR9", "64-bit pair"]);
    assert_refused("STG.E.64 [R16.64+UR63], R8", &["UR63", "64-bit pair"]);

    // Suffix-less `.E` addressing on global/generic ops (M-1):
    // - `[Rn]` is a 64-bit global address pair (`Rn % 2 == 0`);
    // - `[Rn+URm]` uses 64-bit base `URm % 2 == 0` with 32-bit offset `Rn` (allowed odd!).
    assert_ok("LDG.E.64 R16, [R16]");
    assert_ok("LDG.E.64 R16, [RZ]");
    assert_refused("LDG.E.64 R16, [R17]", &["R17", "64-bit pair"]);
    assert_ok("STG.E.64 [R16], R8");
    assert_refused("STG.E.64 [R17], R8", &["R17", "64-bit pair"]);
    assert_ok("LDG.E.64 R16, [R7+UR8]");
    assert_ok("LDG.E.64 R16, [R7+URZ]");
    assert_refused("LDG.E.64 R16, [R7+UR9]", &["UR9", "64-bit pair"]);
    assert_ok("STG.E.64 [R7+UR8], R8");
    assert_refused("STG.E.64 [R7+UR9], R8", &["UR9", "64-bit pair"]);

    // RZ / URZ exemptions
    assert_ok("STG.E.64 desc[UR4][R2.64], RZ");
    assert_ok("STG.E.128 desc[UR4][R2.64], RZ");
    assert_ok("LDG.E.64 RZ, desc[UR4][R4.64]");
    assert_ok("LDG.E.128 RZ, desc[UR4][R4.64]");
    assert_ok("LDG.E.64 R16, desc[URZ][R4.64]");
    assert_ok("STG.E.64 [R2.64+URZ], R8");
    assert_ok("STG.E.64 [R7.U32+URZ], R8");
    assert_ok("STG.E.64 [RZ.64+UR8], R8");
}

#[test]
fn family_02_ldg256_stg256_quad_grid() {
    // %4-aligned quads (INCLUDING %4 non-%8 like R12, R16!)
    assert_ok("LDG.E.256.ENL2 R16, R20, desc[UR4][R4.64]");
    assert_ok("LDG.E.256.ENL2 R12, R16, desc[UR4][R4.64]");
    assert_refused("LDG.E.256.ENL2 R18, R24, desc[UR4][R4.64]", &["R18", "128-bit quad"]);
    assert_refused("LDG.E.256.ENL2 R17, R24, desc[UR4][R4.64]", &["R17", "128-bit quad"]);
    assert_refused("LDG.E.256.ENL2 R16, R22, desc[UR4][R4.64]", &["R22", "128-bit quad"]);
    assert_refused("LDG.E.256.ENL2 R16, R21, desc[UR4][R4.64]", &["R21", "128-bit quad"]);
    assert_ok("LDG.E.256.ENL2 R16, R20, desc[UR8][R4.64]");
    assert_refused("LDG.E.256.ENL2 R16, R20, desc[UR7][R4.64]", &["UR7", "64-bit pair"]);
    assert_ok("LDG.E.256.ENL2 R20, R24, [R16.64+UR8]");
    assert_refused("LDG.E.256.ENL2 R20, R24, [R17.64+UR8]", &["R17", "64-bit pair"]);
    assert_refused("LDG.E.256.ENL2 R20, R24, [R16.64+UR9]", &["UR9", "64-bit pair"]);
    assert_ok("LDG.E.256.ENL2 R16, R20, [R4.64+URZ]");
    assert_ok("LDG.E.256.ENL2 RZ, R20, desc[UR4][R4.64]");
    assert_ok("LDG.E.256.ENL2 R16, RZ, desc[UR4][R4.64]");

    assert_ok("STG.E.256.ENL2 desc[UR4][R2.64], R8, R12");
    assert_ok("STG.E.256.ENL2 desc[UR4][R2.64], R12, R16");
    assert_refused("STG.E.256.ENL2 desc[UR4][R2.64], R10, R16", &["R10", "128-bit quad"]);
    assert_refused("STG.E.256.ENL2 desc[UR4][R2.64], R9, R16", &["R9", "128-bit quad"]);
    assert_refused("STG.E.256.ENL2 desc[UR4][R2.64], R8, R14", &["R14", "128-bit quad"]);
    assert_refused("STG.E.256.ENL2 desc[UR4][R2.64], R8, R13", &["R13", "128-bit quad"]);
    assert_ok("STG.E.256.ENL2 [R16.64+UR8], R8, R12");
    assert_refused("STG.E.256.ENL2 [R17.64+UR8], R8, R12", &["R17", "64-bit pair"]);
    assert_refused("STG.E.256.ENL2 [R16.64+UR9], R8, R12", &["UR9", "64-bit pair"]);
    assert_ok("STG.E.256.ENL2 desc[UR4][R2.64], RZ, R12");
    assert_ok("STG.E.256.ENL2 desc[UR4][R2.64], R12, RZ");
}

#[test]
fn family_03_ldcu64_ldcu128() {
    assert_ok("LDCU.128 UR8, c[0x0][0x380]");
    assert_ok("LDCU.128 UR12, c[0x0][0x380]");
    assert_ok("LDCU.128 URZ, c[0x0][0x380]");
    assert_refused("LDCU.128 UR9, c[0x0][0x380]", &["UR9", "128-bit quad"]);
    assert_refused("LDCU.128 UR10, c[0x0][0x380]", &["UR10", "128-bit quad"]);
    assert_refused("LDCU.128 UR11, c[0x0][0x380]", &["UR11", "128-bit quad"]);

    assert_ok("LDCU.64 UR8, c[0x0][0x380]");
    assert_ok("LDCU.64 UR10, c[0x0][0x380]");
    assert_ok("LDCU.64 URZ, c[0x0][0x380]");
    assert_refused("LDCU.64 UR9, c[0x0][0x380]", &["UR9", "64-bit pair"]);
    assert_refused("LDCU.64 UR63, c[0x0][0x380]", &["UR63", "64-bit pair"]);

    // 32-bit LDCU allowed odd
    assert_ok("LDCU UR9, c[0x0][0x380]");

    // H-3: LDCU.256 (0xdac) is silicon-illegal on sm_120 (A111: Trap 715 / Xid 13 even when aligned)
    // and refused directly by check_register_grid_sm120 as well as encode_instruction.
    assert_refused(
        "LDCU.256 UR8, UR2, c[0x0][UR4], 0x6",
        &["A111", "715", "Xid 13", "LDCU.128"],
    );
    check("LDCU.256 UR8, UR2, c[0x0][UR4], 0x6", t121())
        .expect("sm_121a check_register_grid_sm120 must leave LDCU.256 unaffected");
}

#[test]
fn family_04_stsm_ldsm_x1_x2_x4() {
    // STSM x2 (%2), x4 (%4), x1 (unconstrained), 32-bit smem addr odd allowed
    assert_ok("STSM.16.M88.2 [R6], R8");
    assert_ok("STSM.16.M88.2 [R7], R8");
    assert_ok("STSM.16.M88.2 [R7], R10");
    assert_refused("STSM.16.M88.2 [R6], R9", &["R9", "64-bit pair"]);

    assert_ok("STSM.16.M88.4 [R6], R8");
    assert_ok("STSM.16.M88.4 [R7], R12");
    assert_refused("STSM.16.M88.4 [R6], R9", &["R9", "128-bit quad"]);
    assert_refused("STSM.16.M88.4 [R6], R10", &["R10", "128-bit quad"]);
    assert_refused("STSM.16.M88.4 [R6], R11", &["R11", "128-bit quad"]);

    assert_ok("STSM.16.M88 [R6], R9");
    assert_ok("STSM.8.MT168 [R7], R9");

    assert_ok("STSM.8.MT168.2 [R6], R8");
    assert_refused("STSM.8.MT168.2 [R6], R9", &["R9", "64-bit pair"]);
    assert_ok("STSM.8.MT168.4 [R6], R8");
    assert_refused("STSM.8.MT168.4 [R6], R10", &["R10", "128-bit quad"]);
    assert_refused("STSM.8.MT168.4 [R6], R9", &["R9", "128-bit quad"]);

    // LDSM exact matrix-shape width via `ldsm_stsm_width` (H-2):
    // Confirmed on live RTX PRO 6000 Blackwell (sm_120, GPU 7): `LDSM.8.MT1616.2` has
    // `ldsm_stsm_width == 4` (4 regs/thread), so `R16` passes (RC=0) while `R18` traps 715!
    assert_ok("LDSM.8.MT1616.2 R16, [R6]");
    assert_refused("LDSM.8.MT1616.2 R18, [R7]", &["R18", "128-bit quad"]);
    assert_refused("LDSM.8.MT1616.2 R17, [R6]", &["R17", "128-bit quad"]);
    assert_ok("LDSM.8.MT1616 R18, [R7]");
    assert_refused("LDSM.8.MT1616 R17, [R6]", &["R17", "64-bit pair"]);
    assert_ok("LDSM.16.M88.2 R18, [R7]");
    assert_refused("LDSM.16.M88.2 R17, [R6]", &["R17", "64-bit pair"]);
    assert_ok("LDSM.16.M88.4 R16, [R7]");
    assert_refused("LDSM.16.M88.4 R18, [R6]", &["R18", "128-bit quad"]);
    assert_ok("LDSM.16.M88 R9, [R7]");

    // RZ exempt
    assert_ok("STSM.16.M88.4 [R6], RZ");
    assert_ok("STSM.16.M88.2 [R6], RZ");
    assert_ok("LDSM.16.M88.4 RZ, [R6]");
}

#[test]
fn family_05_cs2ur_cs2r_64_vs_32() {
    assert_ok("CS2UR UR8, SR_CLOCKLO");
    assert_ok("CS2UR URZ, SR_CLOCKLO");
    assert_refused("CS2UR UR9, SR_CLOCKLO", &["UR9", "64-bit pair"]);
    assert_ok("CS2UR.32 UR8, SR_CLOCKLO");
    assert_ok("CS2UR.32 UR9, SR_CLOCKLO");

    assert_ok("CS2R R8, SR_CLOCKLO");
    assert_ok("CS2R RZ, SR_CLOCKLO");
    assert_refused("CS2R R9, SR_CLOCKLO", &["R9", "64-bit pair"]);
    assert_ok("CS2R.32 R8, SR_CLOCKLO");
    assert_ok("CS2R.32 R9, SR_CLOCKLO");
}

#[test]
fn family_06_mov64iur() {
    assert_ok("MOV64IUR R16, 0x1122334455667788");
    assert_ok("MOV64IUR RZ, 0x1122334455667788");
    assert_refused("MOV64IUR R17, 0x1122334455667788", &["R17", "64-bit pair"]);
}

#[test]
fn family_07_iadd64_r_and_ur() {
    assert_ok("IADD.64 R16, R8, UR8");
    assert_ok("IADD.64 R16, R8, R12");
    assert_ok("IADD.64 R16, R8, URZ");
    assert_ok("IADD.64 RZ, RZ, URZ");
    assert_refused("IADD.64 R16, R8, UR9", &["UR9", "64-bit pair"]);
    assert_refused("IADD.64 R17, R8, UR8", &["R17", "64-bit pair"]);
    assert_refused("IADD.64 R16, R9, UR8", &["R9", "64-bit pair"]);
    assert_refused("IADD.64 R16, R8, R13", &["R13", "64-bit pair"]);
}

#[test]
fn family_08_uimad_wide() {
    // Aligned
    assert_ok("UIMAD.WIDE.U32 UR8, UR6, UR10, UR12");
    // 32-bit multiplicands URa and URb ALLOWED odd!
    assert_ok("UIMAD.WIDE.U32 UR8, UR7, UR10, UR12");
    assert_ok("UIMAD.WIDE.U32 UR8, UR6, UR11, UR12");
    assert_ok("UIMAD.WIDE.U32 UR8, UR7, UR11, UR12");
    // 64-bit dst URd and addend URc REFUSED odd!
    assert_refused("UIMAD.WIDE.U32 UR9, UR6, UR10, UR12", &["UR9", "64-bit pair"]);
    assert_refused("UIMAD.WIDE.U32 UR8, UR6, UR10, UR13", &["UR13", "64-bit pair"]);

    // Carry-out / carry-in / immediate forms
    assert_ok("UIMAD.WIDE.U32 UR8, UP0, UR7, UR11, UR12");
    assert_refused("UIMAD.WIDE.U32 UR8, UP0, UR7, UR11, UR13", &["UR13", "64-bit pair"]);
    assert_refused("UIMAD.WIDE.U32 UR9, UP0, UR6, 0x10, UR12", &["UR9", "64-bit pair"]);
    assert_refused("UIMAD.WIDE.U32 UR8, UP0, UR7, 0x10, UR13", &["UR13", "64-bit pair"]);
    assert_ok("UIMAD.WIDE.U32.X UR8, UR7, 0x10, UR12, UP0");
    assert_refused("UIMAD.WIDE.U32.X UR8, UR7, 0x10, UR13, UP0", &["UR13", "64-bit pair"]);

    // URZ exempt on URd and URc (and URZ dst still checks URc!)
    assert_ok("UIMAD.WIDE.U32 UR8, UR6, UR10, URZ");
    assert_ok("UIMAD.WIDE.U32 URZ, UR7, UR11, UR12");
    assert_refused("UIMAD.WIDE.U32 URZ, UR7, UR11, UR13", &["UR13", "64-bit pair"]);

    // Non-wide 32-bit UIMAD allowed odd
    assert_ok("UIMAD UR9, UR7, UR11, UR13");
    assert_ok("UIMAD.HI.U32 UR9, UR7, UR11, UR13");
}

#[test]
fn family_09_ld_st_generic() {
    assert_ok("LD.E.64 R16, desc[UR4][R4.64]");
    assert_refused("LD.E.64 R17, desc[UR4][R4.64]", &["R17", "64-bit pair"]);
    assert_ok("LD.E.128 R16, desc[UR4][R4.64]");
    assert_refused("LD.E.128 R17, desc[UR4][R4.64]", &["R17", "128-bit quad"]);
    assert_refused("LD.E.128 R18, desc[UR4][R4.64]", &["R18", "128-bit quad"]);
    assert_refused("LD.E.128 R19, desc[UR4][R4.64]", &["R19", "128-bit quad"]);
    assert_ok("LD.E.64 R20, desc[UR4][R16.64]");
    assert_refused("LD.E.64 R20, desc[UR4][R17.64]", &["R17", "64-bit pair"]);
    assert_ok("LD.E.64 R20, desc[UR8][R4.64]");
    assert_refused("LD.E.64 R20, desc[UR7][R4.64]", &["UR7", "64-bit pair"]);
    assert_ok("LD.E.64 R20, [R16.64]");
    assert_refused("LD.E.64 R20, [R17.64]", &["R17", "64-bit pair"]);
    assert_ok("LD.E.64 RZ, desc[URZ][R4.64]");

    assert_ok("ST.E.64 desc[UR4][R2.64], R8");
    assert_refused("ST.E.64 desc[UR4][R2.64], R9", &["R9", "64-bit pair"]);
    assert_ok("ST.E.128 desc[UR4][R2.64], R8");
    assert_refused("ST.E.128 desc[UR4][R2.64], R9", &["R9", "128-bit quad"]);
    assert_refused("ST.E.128 desc[UR4][R2.64], R10", &["R10", "128-bit quad"]);
    assert_refused("ST.E.128 desc[UR4][R2.64], R11", &["R11", "128-bit quad"]);
    assert_ok("ST.E.64 desc[UR4][R16.64], R8");
    assert_refused("ST.E.64 desc[UR4][R17.64], R8", &["R17", "64-bit pair"]);
    assert_ok("ST.E.64 desc[UR8][R2.64], R8");
    assert_refused("ST.E.64 desc[UR7][R2.64], R8", &["UR7", "64-bit pair"]);
    assert_ok("ST.E.64 [R16.64], R8");
    assert_refused("ST.E.64 [R17.64], R8", &["R17", "64-bit pair"]);
    assert_ok("ST.E.128 desc[UR4][R2.64], RZ");
}

#[test]
fn family_10_ldl_stl_lds_sts_and_32bit_offsets() {
    // 32-bit local/shared address registers (R1, UR9) are ALLOWED odd!
    assert_ok("STL.64 [R1], R8");
    assert_refused("STL.64 [R1], R9", &["R9", "64-bit pair"]);
    assert_ok("STL.128 [R1], R8");
    assert_refused("STL.128 [R1], R9", &["R9", "128-bit quad"]);
    assert_refused("STL.128 [R1], R10", &["R10", "128-bit quad"]);
    assert_refused("STL.128 [R1], R11", &["R11", "128-bit quad"]);

    assert_ok("LDL.64 R16, [R1]");
    assert_ok("LDL.64 R16, [R1+UR8]");
    assert_ok("LDL.64 R16, [R1+UR9]");
    assert_refused("LDL.64 R17, [R1]", &["R17", "64-bit pair"]);
    assert_ok("LDL.128 R16, [R1]");
    assert_refused("LDL.128 R17, [R1]", &["R17", "128-bit quad"]);
    assert_refused("LDL.128 R18, [R1]", &["R18", "128-bit quad"]);
    assert_refused("LDL.128 R19, [R1]", &["R19", "128-bit quad"]);

    assert_ok("LDS.64 R16, [R1+UR9]");
    assert_refused("LDS.64 R17, [R1+UR9]", &["R17", "64-bit pair"]);
    assert_ok("STS.128 [R1+UR9], R8");
    assert_refused("STS.128 [R1+UR9], R10", &["R10", "128-bit quad"]);

    // RZ exempt
    assert_ok("LDL.128 RZ, [R1]");
    assert_ok("STL.128 [R1], RZ");
}

#[test]
fn family_11_atomics_reductions_and_add_s64_trap() {
    // Bonus SM120 silicon Trap-715 check: .ADD.S64 traps even on aligned registers!
    for illegal in [
        "ATOMG.E.ADD.S64.STRONG.GPU PT, R16, desc[UR4][R2.64+0x20], R8",
        "ATOM.E.ADD.S64.STRONG.GPU PT, R16, desc[UR4][R2.64+0x20], R8",
        "REDG.E.ADD.S64.STRONG.GPU [R2.64+UR8+0x20], R8",
    ] {
        assert_refused(illegal, &["715", ".ADD.64", ".MAX.S64"]);
    }

    // ATOMG 64-bit forms
    assert_ok("ATOMG.E.ADD.64.STRONG.GPU PT, R16, desc[UR8][R20.64+0x20], R8");
    assert_ok("ATOMG.E.ADD.64.STRONG.GPU PT, RZ, desc[UR4][R2.64+0x20], R8");
    assert_refused("ATOMG.E.ADD.64.STRONG.GPU PT, R17, desc[UR8][R20.64+0x20], R8", &["R17"]);
    assert_refused("ATOMG.E.ADD.64.STRONG.GPU PT, R16, desc[UR8][R20.64+0x20], R9", &["R9"]);
    assert_refused("ATOMG.E.ADD.64.STRONG.GPU PT, R16, desc[UR8][R21.64+0x20], R8", &["R21"]);
    assert_refused("ATOMG.E.ADD.64.STRONG.GPU PT, R16, desc[UR7][R20.64+0x20], R8", &["UR7"]);

    assert_ok("ATOMG.E.MAX.S64.STRONG.GPU PT, R16, desc[UR4][R20.64+0x20], R8");
    assert_refused("ATOMG.E.MAX.S64.STRONG.GPU PT, R17, desc[UR4][R20.64+0x20], R8", &["R17"]);
    assert_refused("ATOMG.E.MAX.S64.STRONG.GPU PT, R16, desc[UR4][R20.64+0x20], R9", &["R9"]);
    assert_refused("ATOMG.E.MAX.S64.STRONG.GPU PT, R16, desc[UR4][R21.64+0x20], R8", &["R21"]);

    assert_ok("ATOMG.E.ADD.F64.RN.STRONG.GPU PT, R16, desc[UR4][R2.64+0x20], R8");
    assert_refused("ATOMG.E.ADD.F64.RN.STRONG.GPU PT, R17, desc[UR4][R2.64+0x20], R8", &["R17"]);
    assert_refused("ATOMG.E.ADD.F64.RN.STRONG.GPU PT, R16, desc[UR4][R2.64+0x20], R9", &["R9"]);

    assert_ok("ATOMG.E.CAS.64.STRONG.GPU PT, R16, [R20.64+0x20], R8, R12");
    assert_refused("ATOMG.E.CAS.64.STRONG.GPU PT, R17, [R20.64+0x20], R8, R12", &["R17"]);
    assert_refused("ATOMG.E.CAS.64.STRONG.GPU PT, R16, [R21.64+0x20], R8, R12", &["R21"]);
    assert_refused("ATOMG.E.CAS.64.STRONG.GPU PT, R16, [R20.64+0x20], R9, R12", &["R9"]);
    assert_refused("ATOMG.E.CAS.64.STRONG.GPU PT, R16, [R20.64+0x20], R8, R13", &["R13"]);

    assert_ok("ATOMG.E.EXCH.64.STRONG.GPU PT, R16, [R20.64+UR8+0x20], R8");
    assert_refused("ATOMG.E.EXCH.64.STRONG.GPU PT, R16, [R21.64+UR8+0x20], R8", &["R21"]);
    assert_refused("ATOMG.E.EXCH.64.STRONG.GPU PT, R16, [R20.64+UR9+0x20], R8", &["UR9"]);

    // REDG 64-bit forms
    assert_ok("REDG.E.ADD.64.STRONG.GPU desc[UR8][R20.64+0x20], R8");
    assert_refused("REDG.E.ADD.64.STRONG.GPU desc[UR8][R20.64+0x20], R9", &["R9"]);
    assert_refused("REDG.E.ADD.64.STRONG.GPU desc[UR8][R21.64+0x20], R8", &["R21"]);
    assert_refused("REDG.E.ADD.64.STRONG.GPU desc[UR7][R20.64+0x20], R8", &["UR7"]);
    assert_ok("REDG.E.ADD.64.STRONG.GPU [R20.64+UR8+0x20], R8");
    assert_ok("REDG.E.ADD.64.STRONG.GPU [R2.64+URZ+0x20], R8");
    assert_refused("REDG.E.ADD.64.STRONG.GPU [R21.64+UR8+0x20], R8", &["R21"]);
    assert_refused("REDG.E.ADD.64.STRONG.GPU [R20.64+UR9+0x20], R8", &["UR9"]);
    assert_refused("REDG.E.ADD.64.STRONG.GPU [R20.64+UR8+0x20], R9", &["R9"]);
    assert_ok("REDG.E.MAX.S64.STRONG.GPU desc[UR4][R20.64+0x20], R8");
    assert_refused("REDG.E.MAX.S64.STRONG.GPU desc[UR4][R20.64+0x20], R9", &["R9"]);
    assert_ok("REDG.E.ADD.F64.RN.STRONG.GPU desc[UR4][R20.64+0x20], R8");
    assert_refused("REDG.E.ADD.F64.RN.STRONG.GPU desc[UR4][R20.64+0x20], R9", &["R9"]);

    // ATOM generic 64-bit forms
    assert_ok("ATOM.E.ADD.64.STRONG.GPU PT, R16, desc[UR8][R20.64+0x20], R8");
    assert_refused("ATOM.E.ADD.64.STRONG.GPU PT, R17, desc[UR8][R20.64+0x20], R8", &["R17"]);
    assert_refused("ATOM.E.ADD.64.STRONG.GPU PT, R16, desc[UR8][R20.64+0x20], R9", &["R9"]);
    assert_refused("ATOM.E.ADD.64.STRONG.GPU PT, R16, desc[UR8][R21.64+0x20], R8", &["R21"]);
    assert_refused("ATOM.E.ADD.64.STRONG.GPU PT, R16, desc[UR7][R20.64+0x20], R8", &["UR7"]);
    assert_ok("ATOM.E.MAX.S64.STRONG.GPU PT, R16, desc[UR4][R2.64+0x20], R8");
    assert_refused("ATOM.E.MAX.S64.STRONG.GPU PT, R17, desc[UR4][R2.64+0x20], R8", &["R17"]);
    assert_refused("ATOM.E.MAX.S64.STRONG.GPU PT, R16, desc[UR4][R2.64+0x20], R9", &["R9"]);

    // ATOMS 64-bit forms (32-bit smem addr [R1+UR9] ALLOWED odd!)
    assert_ok("ATOMS.ADD.64 R16, [R1+UR8], R10");
    assert_ok("ATOMS.ADD.64 R16, [R1+UR9], R10");
    assert_refused("ATOMS.ADD.64 R17, [R1+UR8], R10", &["R17"]);
    assert_refused("ATOMS.ADD.64 R16, [R1+UR8], R11", &["R11"]);
    assert_ok("ATOMS.EXCH.64 R16, [R1], R10");
    assert_refused("ATOMS.EXCH.64 R17, [R1], R10", &["R17"]);
    assert_refused("ATOMS.EXCH.64 R16, [R1], R11", &["R11"]);
    assert_ok("ATOMS.CAS.64 R16, [R1], R8, R12");
    assert_refused("ATOMS.CAS.64 R17, [R1], R8, R12", &["R17"]);
    assert_refused("ATOMS.CAS.64 R16, [R1], R9, R12", &["R9"]);
    assert_refused("ATOMS.CAS.64 R16, [R1], R8, R13", &["R13"]);

    // 128-bit & vector atomics (%4 vs %2 vs 32-bit)
    assert_ok("ATOMG.E.ADD.F32x4.FTZ.RN.STRONG.GPU PT, R8, desc[UR4][R2.64], R12");
    assert_refused(
        "ATOMG.E.ADD.F32x4.FTZ.RN.STRONG.GPU PT, R10, desc[UR4][R2.64], R12",
        &["R10", "128-bit quad"],
    );
    assert_ok("ATOMG.E.ADD.F32x2.FTZ.RN.STRONG.GPU PT, R10, desc[UR4][R2.64], R6");
    assert_refused(
        "ATOMG.E.ADD.F32x2.FTZ.RN.STRONG.GPU PT, R9, desc[UR4][R2.64], R6",
        &["R9", "64-bit pair"],
    );
    assert_ok("ATOM.E.ADD.F16x8.RN.STRONG.GPU PT, R8, desc[UR4][R2.64], R12");
    assert_refused(
        "ATOM.E.ADD.F16x8.RN.STRONG.GPU PT, R8, desc[UR4][R2.64], R10",
        &["R10", "128-bit quad"],
    );
    assert_ok("ATOM.E.ADD.F16x4.RN.STRONG.GPU PT, R6, desc[UR4][R2.64], R10");
    assert_refused(
        "ATOM.E.ADD.F16x4.RN.STRONG.GPU PT, R6, desc[UR4][R2.64], R9",
        &["R9", "64-bit pair"],
    );
    assert_ok("ATOMS.CAS.128 R8, [R1], R12, R16");
    assert_refused("ATOMS.CAS.128 R10, [R1], R12, R16", &["R10", "128-bit quad"]);
    // 32-bit atomic data/dst allowed odd (addr still even)
    assert_ok("ATOMG.E.ADD.STRONG.GPU PT, R3, desc[UR4][R2.64], R7");
}

#[test]
fn family_12_imnmx_uimnmx() {
    assert_ok("IMNMX.S64 PT, PT, R16, R8, R12, PT, !PT");
    assert_ok("IMNMX.S64 PT, PT, R16, R8, UR8, PT, !PT");
    assert_ok("IMNMX.U64 PT, PT, R16, RZ, URZ, PT, !PT");
    assert_refused("IMNMX.S64 PT, PT, R17, R8, R12, PT, !PT", &["R17", "64-bit pair"]);
    assert_refused("IMNMX.S64 PT, PT, R16, R9, R12, PT, !PT", &["R9", "64-bit pair"]);
    assert_refused("IMNMX.S64 PT, PT, R16, R8, R13, PT, !PT", &["R13", "64-bit pair"]);
    assert_refused("IMNMX.S64 PT, PT, R16, R8, UR9, PT, !PT", &["UR9", "64-bit pair"]);

    assert_ok("UIMNMX.S64 UPT, UPT, UR8, UR10, UR12, UPT, !UPT");
    assert_ok("UIMNMX.U64 UPT, UPT, UR8, URZ, UR12, UPT, !UPT");
    assert_refused("UIMNMX.S64 UPT, UPT, UR9, UR10, UR12, UPT, !UPT", &["UR9", "64-bit pair"]);
    assert_refused("UIMNMX.S64 UPT, UPT, UR8, UR11, UR12, UPT, !UPT", &["UR11", "64-bit pair"]);
    assert_refused("UIMNMX.S64 UPT, UPT, UR8, UR10, UR13, UPT, !UPT", &["UR13", "64-bit pair"]);

    // 32-bit allowed odd
    assert_ok("UIMNMX.U32 UPT, UPT, UR9, UR11, UR13, UPT, !UPT");
}

#[test]
fn family_13_fp64_dadd_dmul_dfma_dsetp() {
    assert_ok("DADD R16, R8, R12");
    assert_ok("DADD R16, R8, UR8");
    assert_ok("DADD R16, R8, URZ");
    assert_ok("DADD RZ, RZ, URZ");
    assert_refused("DADD R17, R8, R12", &["R17", "64-bit pair"]);
    assert_refused("DADD R16, R9, R12", &["R9", "64-bit pair"]);
    assert_refused("DADD R16, R8, R13", &["R13", "64-bit pair"]);
    assert_refused("DADD R16, R8, UR9", &["UR9", "64-bit pair"]);

    assert_ok("DMUL R16, R8, R12");
    assert_ok("DMUL R16, R8, UR8");
    assert_refused("DMUL R17, R8, R12", &["R17", "64-bit pair"]);
    assert_refused("DMUL R16, R9, R12", &["R9", "64-bit pair"]);
    assert_refused("DMUL R16, R8, R13", &["R13", "64-bit pair"]);
    assert_refused("DMUL R16, R8, UR9", &["UR9", "64-bit pair"]);

    assert_ok("DFMA R16, R8, R10, R12");
    assert_ok("DFMA R16, R8, R10, UR8");
    assert_ok("DFMA R16, R8, UR8, R12");
    assert_refused("DFMA R17, R8, R10, R12", &["R17", "64-bit pair"]);
    assert_refused("DFMA R16, R9, R10, R12", &["R9", "64-bit pair"]);
    assert_refused("DFMA R16, R8, R11, R12", &["R11", "64-bit pair"]);
    assert_refused("DFMA R16, R8, R10, R13", &["R13", "64-bit pair"]);
    assert_refused("DFMA R16, R8, R10, UR9", &["UR9", "64-bit pair"]);
    assert_refused("DFMA R16, R8, UR9, R12", &["UR9", "64-bit pair"]);

    assert_ok("DSETP.LT.AND P0, PT, R8, R12, PT");
    assert_ok("DSETP.LT.AND P0, PT, R8, UR8, PT");
    assert_refused("DSETP.LT.AND P0, PT, R9, R12, PT", &["R9", "64-bit pair"]);
    assert_refused("DSETP.LT.AND P0, PT, R8, R13, PT", &["R13", "64-bit pair"]);
    assert_refused("DSETP.LT.AND P0, PT, R8, UR9, PT", &["UR9", "64-bit pair"]);

    // FRND.F64 (M-1, confirmed on live GPU 7 RTX PRO 6000 silicon: R16,R8 & R16,UR8 -> RC=0;
    // R17,R8 / R16,R9 / R16,UR9 -> Trap 715; narrow FRND.F32 / FRND allowed odd).
    assert_ok("FRND.F64 R16, R8");
    assert_ok("FRND.F64 R16, UR8");
    assert_ok("FRND.F64 RZ, URZ");
    assert_refused("FRND.F64 R17, R8", &["R17", "64-bit pair"]);
    assert_refused("FRND.F64 R16, R9", &["R9", "64-bit pair"]);
    assert_refused("FRND.F64 R16, UR9", &["UR9", "64-bit pair"]);
    assert_refused("FRND.F64.FLOOR R17, R8", &["R17", "64-bit pair"]);
    assert_ok("FRND.F32 R17, R9");
    assert_ok("FRND R17, R9");
}

#[test]
fn family_16_ldgmc_address_and_data_grid() {
    // LDGMC 64-bit (.F64 / .64 / .S64): even dest & even UR base (32-bit offset R7 allowed odd)
    assert_ok("LDGMC.E.ADD.F64.RN.STRONG.SYS R16, [R6+UR8]");
    assert_ok("LDGMC.E.ADD.F64.RN.STRONG.SYS R16, [R7+UR8]");
    assert_ok("LDGMC.E.ADD.F64.RN.STRONG.SYS R16, [R6.64+UR8]");
    assert_ok("LDGMC.E.ADD.F64.RN.STRONG.SYS RZ, [R7+URZ]");
    assert_refused("LDGMC.E.ADD.F64.RN.STRONG.SYS R17, [R6+UR8]", &["R17", "64-bit pair"]);
    assert_refused("LDGMC.E.ADD.F64.RN.STRONG.SYS R16, [R6+UR9]", &["UR9", "64-bit pair"]);
    assert_refused("LDGMC.E.ADD.F64.RN.STRONG.SYS R16, [R7.64+UR8]", &["R7", "64-bit pair"]);
    assert_refused("LDGMC.E.ADD.F64.RN.STRONG.SYS R16, [R6.64+UR9]", &["UR9", "64-bit pair"]);

    // LDGMC 128-bit (.F32x4 / .F16x8 / .BF16x8): quad-aligned dest (%4)
    assert_ok("LDGMC.E.ADD.F32x4.RN.STRONG.SYS R8, [R6+UR8]");
    assert_ok("LDGMC.E.ADD.F32x4.RN.STRONG.SYS R12, [R7+UR8]");
    assert_ok("LDGMC.E.ADD.F32x4.RN.STRONG.SYS RZ, [R6.64+URZ]");
    assert_refused("LDGMC.E.ADD.F32x4.RN.STRONG.SYS R9, [R6+UR8]", &["R9", "128-bit quad"]);
    assert_refused("LDGMC.E.ADD.F32x4.RN.STRONG.SYS R10, [R6+UR8]", &["R10", "128-bit quad"]);
    assert_refused("LDGMC.E.ADD.F32x4.RN.STRONG.SYS R11, [R6+UR8]", &["R11", "128-bit quad"]);
    assert_refused("LDGMC.E.ADD.F32x4.RN.STRONG.SYS R8, [R6+UR9]", &["UR9", "64-bit pair"]);
    assert_refused("LDGMC.E.MIN.F16x8.RN.STRONG.SYS R10, [R6.64+UR8]", &["R10", "128-bit quad"]);

    // LDGMC 32-bit: odd dest & odd 32-bit offset allowed, UR base still even
    assert_ok("LDGMC.E.ADD.32.STRONG.SYS R9, [R7+UR8]");
    assert_refused("LDGMC.E.ADD.32.STRONG.SYS R9, [R7+UR9]", &["UR9", "64-bit pair"]);
}

#[test]
fn family_14_f2f_f2i_i2f_mixed_width() {
    // F2F.F64.F32: dst is 64-bit (%2), src is 32-bit (odd ALLOWED!)
    assert_ok("F2F.F64.F32 R16, R8");
    assert_ok("F2F.F64.F32 R16, R9");
    assert_ok("F2F.F64.F32 R16, UR8");
    assert_ok("F2F.F64.F32 R16, UR9");
    assert_ok("F2F.F64.F32 RZ, R9");
    assert_refused("F2F.F64.F32 R17, R8", &["R17", "64-bit pair"]);

    // F2F.F32.F64: dst is 32-bit (odd ALLOWED!), src is 64-bit (%2)
    assert_ok("F2F.F32.F64 R16, R8");
    assert_ok("F2F.F32.F64 R17, R8");
    assert_ok("F2F.F32.F64 R16, UR8");
    assert_ok("F2F.F32.F64 R17, URZ");
    assert_refused("F2F.F32.F64 R16, R9", &["R9", "64-bit pair"]);
    assert_refused("F2F.F32.F64 R16, UR9", &["UR9", "64-bit pair"]);
    // Non-type modifiers (.FTZ, rounding) skipped cleanly
    assert_ok("F2F.FTZ.F32.F64.RN R17, R8");
    assert_refused("F2F.FTZ.F32.F64.RN R17, R9", &["R9", "64-bit pair"]);
    // Narrow F2F both odd allowed
    assert_ok("F2F.F16.F32 R17, R9");
    assert_ok("F2F.BF16.F32 R17, R9");

    // F2I.S64 / F2I.U64 (single int64 mod): dst is 64-bit (%2), src is 32-bit (odd ALLOWED!)
    assert_ok("F2I.S64 R16, R8");
    assert_ok("F2I.S64 R16, R9");
    assert_ok("F2I.U64.TRUNC R16, R9");
    assert_refused("F2I.S64 R17, R8", &["R17", "64-bit pair"]);
    assert_refused("F2I.U64.TRUNC R17, R8", &["R17", "64-bit pair"]);

    // F2I.F64 (single f64 mod): dst is 32-bit (odd ALLOWED!), src is 64-bit (%2)
    assert_ok("F2I.F64 R16, R8");
    assert_ok("F2I.F64 R17, R8");
    assert_ok("F2I.F64 R16, UR8");
    assert_ok("F2I.F64 R17, URZ");
    assert_refused("F2I.F64 R16, R9", &["R9", "64-bit pair"]);
    assert_refused("F2I.F64 R16, UR9", &["UR9", "64-bit pair"]);

    // F2I with BOTH 64-bit types
    assert_ok("F2I.S64.F64.TRUNC R16, R8");
    assert_refused("F2I.S64.F64.TRUNC R17, R8", &["R17", "64-bit pair"]);
    assert_refused("F2I.S64.F64.TRUNC R16, R9", &["R9", "64-bit pair"]);
    // Narrow F2I both odd allowed
    assert_ok("F2I.U32.FTZ.TRUNC R17, R9");

    // I2F.F64 (single f64 mod): dst is 64-bit (%2), src is 32-bit (odd ALLOWED!)
    assert_ok("I2F.F64 R16, R8");
    assert_ok("I2F.F64 R16, R9");
    assert_ok("I2F.F64.U32 R16, R9");
    assert_refused("I2F.F64 R17, R8", &["R17", "64-bit pair"]);

    // I2F.S64 / I2F.U64 (single int64 mod): dst is 32-bit (odd ALLOWED!), src is 64-bit (%2)
    assert_ok("I2F.S64 R16, R8");
    assert_ok("I2F.S64 R17, R8");
    assert_ok("I2F.S64 R16, UR8");
    assert_ok("I2F.U64.RP R17, URZ");
    assert_refused("I2F.S64 R16, R9", &["R9", "64-bit pair"]);
    assert_refused("I2F.S64 R16, UR9", &["UR9", "64-bit pair"]);
    assert_refused("I2F.U64.RP R16, UR9", &["UR9", "64-bit pair"]);

    // I2F with BOTH 64-bit types
    assert_ok("I2F.F64.S64 R16, R8");
    assert_refused("I2F.F64.S64 R17, R8", &["R17", "64-bit pair"]);
    assert_refused("I2F.F64.S64 R16, R9", &["R9", "64-bit pair"]);
    // Narrow I2F both odd allowed
    assert_ok("I2F.U32.RP R17, R9");
}

#[test]
fn family_15_mov_sel_uiadd3_isetp_lepc_syncs_bmov() {
    // MOV.64 / UMOV.64
    assert_ok("MOV.64 R16, R8");
    assert_ok("MOV.64 R16, UR8");
    assert_ok("MOV.64 R16, URZ");
    assert_ok("MOV.64 R16, 0x12345678");
    assert_ok("MOV.64 RZ, RZ");
    assert_refused("MOV.64 R17, R8", &["R17", "64-bit pair"]);
    assert_refused("MOV.64 R16, R9", &["R9", "64-bit pair"]);
    assert_refused("MOV.64 R17, UR8", &["R17", "64-bit pair"]);
    assert_refused("MOV.64 R16, UR9", &["UR9", "64-bit pair"]);
    assert_refused("MOV.64 R17, 0x12345678", &["R17", "64-bit pair"]);
    assert_ok("MOV R17, R9");

    assert_ok("UMOV.64 UR8, UR10");
    assert_ok("UMOV.64 UR8, URZ");
    assert_ok("UMOV.64 UR8, 0x12345678");
    assert_refused("UMOV.64 UR9, UR10", &["UR9", "64-bit pair"]);
    assert_refused("UMOV.64 UR8, UR11", &["UR11", "64-bit pair"]);
    assert_refused("UMOV.64 UR9, 0x12345678", &["UR9", "64-bit pair"]);
    assert_ok("UMOV UR9, UR11");

    // SEL.64 / USEL.64
    assert_ok("SEL.64 R16, R8, R12, PT");
    assert_ok("SEL.64 R16, R8, UR8, PT");
    assert_ok("SEL.64 R16, RZ, URZ, PT");
    assert_refused("SEL.64 R17, R8, R12, PT", &["R17", "64-bit pair"]);
    assert_refused("SEL.64 R16, R9, R12, PT", &["R9", "64-bit pair"]);
    assert_refused("SEL.64 R16, R8, R13, PT", &["R13", "64-bit pair"]);
    assert_refused("SEL.64 R16, R8, UR9, PT", &["UR9", "64-bit pair"]);
    assert_ok("SEL R17, R9, R13, PT");

    assert_ok("USEL.64 UR8, UR10, UR12, UPT");
    assert_ok("USEL.64 UR8, URZ, UR12, UPT");
    assert_refused("USEL.64 UR9, UR10, UR12, UPT", &["UR9", "64-bit pair"]);
    assert_refused("USEL.64 UR8, UR11, UR12, UPT", &["UR11", "64-bit pair"]);
    assert_refused("USEL.64 UR8, UR10, UR13, UPT", &["UR13", "64-bit pair"]);
    assert_ok("USEL UR9, UR11, UR13, UPT");

    // UIADD3.64
    assert_ok("UIADD3.64 UR8, UPT, UPT, UR10, UR12, UR14");
    assert_ok("UIADD3.64 UR8, UPT, UPT, UR10, 0x1, UR12");
    assert_ok("UIADD3.64 UR8, UPT, UPT, UR10, UR12, URZ");
    assert_refused("UIADD3.64 UR9, UPT, UPT, UR10, UR12, UR14", &["UR9"]);
    assert_refused("UIADD3.64 UR8, UPT, UPT, UR11, UR12, UR14", &["UR11"]);
    assert_refused("UIADD3.64 UR8, UPT, UPT, UR10, UR13, UR14", &["UR13"]);
    assert_refused("UIADD3.64 UR8, UPT, UPT, UR10, UR12, UR15", &["UR15"]);
    assert_refused("UIADD3.64 UR9, UPT, UPT, UR10, 0x1, UR12", &["UR9"]);
    assert_refused("UIADD3.64 UR8, UPT, UPT, UR11, 0x1, UR12", &["UR11"]);
    assert_refused("UIADD3.64 UR8, UPT, UPT, UR10, 0x1, UR13", &["UR13"]);
    assert_ok("UIADD3 UR9, UPT, UPT, UR11, UR13, UR15");

    // ISETP / UISETP (.S64 / .U64)
    assert_ok("ISETP.LT.S64.AND P0, PT, R8, R12, PT");
    assert_ok("ISETP.LT.S64.AND P0, PT, R8, UR8, PT");
    assert_ok("ISETP.GT.U64.AND P0, PT, RZ, URZ, PT");
    assert_refused("ISETP.LT.S64.AND P0, PT, R9, R12, PT", &["R9"]);
    assert_refused("ISETP.LT.S64.AND P0, PT, R8, R13, PT", &["R13"]);
    assert_refused("ISETP.LT.S64.AND P0, PT, R8, UR9, PT", &["UR9"]);
    assert_refused("ISETP.NE.U64.AND P0, PT, R9, RZ, PT", &["R9"]);
    assert_ok("ISETP.LT.AND P0, PT, R9, R13, PT");

    assert_ok("UISETP.LT.S64.AND UP0, UPT, UR8, UR10, UPT");
    assert_ok("UISETP.NE.U64.AND UP0, UPT, UR8, URZ, UPT");
    assert_refused("UISETP.LT.S64.AND UP0, UPT, UR9, UR10, UPT", &["UR9"]);
    assert_refused("UISETP.LT.S64.AND UP0, UPT, UR8, UR11, UPT", &["UR11"]);
    assert_refused("UISETP.NE.U64.AND UP0, UPT, UR9, UR10, UPT", &["UR9"]);
    assert_ok("UISETP.LT.AND UP0, UPT, UR9, UR11, UPT");

    // LEPC
    assert_ok("LEPC R16, 0x0");
    assert_ok("LEPC RZ, 0x0");
    assert_refused("LEPC R17, 0x0", &["R17", "64-bit pair"]);

    // SYNCS.EXCH.64 (32-bit smem addr [UR7] ALLOWED odd!)
    assert_ok("SYNCS.EXCH.64 UR8, [UR6], UR10");
    assert_ok("SYNCS.EXCH.64 UR8, [UR7], UR10");
    assert_ok("SYNCS.EXCH.64 URZ, [UR7], UR10");
    assert_ok("SYNCS.EXCH.64 UR8, [UR7], URZ");
    assert_refused("SYNCS.EXCH.64 UR9, [UR6], UR10", &["UR9", "64-bit pair"]);
    assert_refused("SYNCS.EXCH.64 UR8, [UR6], UR11", &["UR11", "64-bit pair"]);

    // BMOV.64 (32-bit BMOV allowed odd)
    assert_ok("BMOV.64 ATEXIT_PC, UR8");
    assert_ok("BMOV.64 ATEXIT_PC, URZ");
    assert_refused("BMOV.64 ATEXIT_PC, UR9", &["UR9", "64-bit pair"]);
    assert_ok("BMOV.32 B0, R9");
}

#[test]
fn escape_hatch_end_to_end_and_non_sm120_unaffected() {
    // End-to-end cubit asm refuses off-grid & .ADD.S64 on sm120, and writes under CUBIT_ALLOW_OFF_GRID=1
    let refused_e2e = [
        "STG.E.64 desc[UR4][R2.64], R9",
        "LDG.E.256.ENL2 R16, R22, desc[UR4][R4.64]",
        "LDCU.128 UR10, c[0x0][0x380]",
        "STSM.16.M88.2 [R6], R9",
        "LDSM.8.MT1616.2 R18, [R6]",
        "CS2UR UR9, SR_CLOCKLO",
        "MOV64IUR R17, 0x1122334455667788",
        "IADD.64 R16, R8, UR9",
        "UIMAD.WIDE.U32 UR8, UR6, UR10, UR13",
        "DFMA R16, R8, UR9, R12",
        "FRND.F64 R17, R8",
        "LDGMC.E.ADD.F64.RN.STRONG.SYS R17, [R6.64+UR8]",
        "F2F.F32.F64 R16, UR9",
        "MOV.64 R16, UR9",
        "SYNCS.EXCH.64 UR8, [UR6], UR11",
        "ATOMG.E.ADD.S64.STRONG.GPU PT, R16, desc[UR4][R2.64+0x20], R8",
    ];
    for insn in refused_e2e {
        let (written, log) = asm_one(insn, "sm120", &[]);
        assert!(!written && log.contains("BUG-488"), "sm120 must refuse `{insn}`:\n{log}");

        // Non-SM120 tables (sm_103a, sm_121a) are completely unaffected by check_register_grid_sm120
        check(insn, t103()).unwrap_or_else(|e| panic!("sm_103a must ignore `{insn}`: {e}"));
        check(insn, t121()).unwrap_or_else(|e| panic!("sm_121a must ignore `{insn}`: {e}"));
    }

    // Both escape hatches assemble every refused instruction cleanly end-to-end
    for var in ["CUBIT_ALLOW_OFF_GRID", "CUBIT_DISABLE_ERRATA"] {
        let (written_esc, log_esc) = asm_many(&refused_e2e, "sm120", &[(var, "1")]);
        assert!(
            written_esc,
            "{var}=1 must allow all refused SM120 instructions:\n{log_esc}"
        );
    }

    // End-to-end cubit asm ALLOWS confirmed-safe SM120 cases with zero false positives
    let allowed_e2e = [
        "STG.E.64 [R7.U32+UR8], R8",
        "LDG.E.256.ENL2 R12, R16, desc[UR4][R4.64]",
        "STG.E.256.ENL2 desc[UR4][R2.64], R12, R16",
        "STSM.16.M88 [R6], R9",
        "CS2UR.32 UR9, SR_CLOCKLO",
        "CS2R.32 R9, SR_CLOCKLO",
        "UIMAD.WIDE.U32 UR8, UR7, UR11, UR12",
        "F2F.F64.F32 R16, UR9",
        "F2F.F32.F64 R17, R8",
        "F2I.S64 R16, R9",
        "F2I.F64 R17, R8",
        "I2F.F64 R16, R9",
        "I2F.S64 R17, R8",
        "SYNCS.EXCH.64 UR8, [UR7], UR10",
        "LDG.E.64 R16, desc[URZ][R4.64]",
        "STG.E.64 [R2.64+URZ], R8",
        "ATOMG.E.ADD.64.STRONG.GPU PT, RZ, desc[UR4][R2.64+0x20], R8",
    ];
    let (written, log) = asm_many(&allowed_e2e, "sm120", &[]);
    assert!(written, "sm120 must allow all confirmed-safe instructions:\n{log}");
}
