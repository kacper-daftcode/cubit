//! BUG-088 (F2Q-088-kand; b12-full-2 preflight + dedicated B300 krunp probe
//! matrix 2026-08-22 + 2026-12-06 sm_103a CUDA 13.3 census & 62/62 live
//! silicon sweep): wide const/shared-memory accesses enforce destination/data
//! register alignment laws that the encoder used to accept silently; illegal
//! words trap CUDA_ERROR_ILLEGAL_INSTRUCTION at execution:
//!   * LDC.64 dest R odd -> II (cAI + cARI; even OK, RZ exempt)
//!   * LDCU.64 dest UR odd -> II (UR5/UR61/REAL UR63; even OK, URZ exempt)
//!   * LDS.64 dest / STS.64 data odd -> II (even OK, RZ exempt)
//!   * LDS.128 dest / STS.128 data:
//!       - unscaled `[R]`, `[R+imm]`, `[UR]`, `[UR+imm]`, `[R+UR+imm]`: legal
//!         iff RZ or (Rn%4==0 && Rn<=248) (62/62 live sm_103a silicon probes
//!         PASS across R36..R248 with 0 bad bits & 16,863 native sm_103 CUDA
//!         13.3 instructions; R252..R255 overlaps BUG-075 shadow R253..R254 &
//!         RZ; %4!=0 traps everywhere)
//!       - scaled `.X4`/`.X8`/`.X16` address forms: conservative historical
//!         law preserved (RZ | Rn%8==0 | (Rn<44 && Rn%4==0))
//!   * LDC.128 R-form: 2026-08-24 BUG-135 nullifies "unguarded/no constraint"
//!     (probes were width-dropped plain loads); authoring is now fail-closed
//!     (no such encoding; nvdisasm INVALID6/7) -- pins in bug135.
//!     Pins both trap classes (fail-closed, BUG-088 message) and the legal-form
//!     byte-exact fixed points (guard is reject/pass-through, never rewrites).
//!     Scope: sm_103a table only; encoder side; decode untouched.

use cubit::encoder::encode_instruction;
use cubit::parser::parse_sass;
use cubit::table::IsaTable;

fn dec_text(t: &IsaTable, w: u128) -> String {
    t.decode_index()
        .decode(w, 0, t)
        .map(|d| cubit::printer::to_sass(&d))
        .expect("decode must succeed")
}

fn t103a() -> &'static IsaTable {
    static TABLE: std::sync::OnceLock<IsaTable> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| IsaTable::load(std::path::Path::new("tables/sm103a.json")).unwrap())
}
/// The env-unlock pin flips process-wide CUBIT_DISABLE_ERRATA; serialize all
/// tests in this binary so no reject-case runs while the guard is off.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn t120() -> &'static IsaTable {
    static TABLE: std::sync::OnceLock<IsaTable> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| IsaTable::load(std::path::Path::new("tables/sm120.json")).unwrap())
}

fn enc(text: &str, t: &IsaTable) -> anyhow::Result<u128> {
    let insn = parse_sass(&format!("{text} ;"), 0).map_err(|e| anyhow::anyhow!("parse: {e}"))?;
    encode_instruction(&insn, t)
}

// Legal-form fixed points captured pre-guard (cubit-9e3ff80); the guard is
// pure reject/pass-through and must never perturb payload bits.
const W_LDC64_R54: u128 = 0x000fc20000000a000000e000ff367b82;
const W_LDC64_RZ: u128 = 0x000fc20000000a000000e000ffff7b82;
const W_LDC128_R53: u128 = 0x000fc200000008000000e000ff357b82;
const W_LDCU64_UR4: u128 = 0x000fc20008000a0000006b00ff0477ac;
const W_LDCU64_UR62: u128 = 0x000fc20008000a0000006b00ff3e77ac;
const W_LDCU64_URZ: u128 = 0x000fc20008000a0000006b00ffff77ac;
const W_LDS64_R6: u128 = 0x000fc20000000a000000000008067984;
const W_STS64_R6: u128 = 0x000fc20000000a000000000608007388;
const W_STS64_RZ: u128 = 0x000fc20000000a00000000ff08007388;
const W_STS128_R200: u128 = 0x000fc2000000cc00000000c805007388;
const W_STS128_R28: u128 = 0x000fc2000000cc000000001c05007388;
const W_STS128_R32_IMM: u128 = 0x000fc2000000cc000000102005007388;
const W_LDS128_R48: u128 = 0x000fc20000000c000000000005307984;
const W_LDS128_R4: u128 = 0x000fc20000000c000000000005047984;
const W_LDC32_R53: u128 = 0x000fc200000008000000e200ff357b82;
const W_LDC64_R53_120: u128 = 0x000fc20000000a000000e000ff357b82;

// (1) the headline trap class (b12-full-2 preflight find): LDC.64 odd dest.
#[test]
fn t1_sm103a_ldc64_odd_dest_rejected() {
    let _env_guard = ENV_LOCK.lock().unwrap();
    for text in [
        "LDC.64 R53, c[0x0][0x380]",  // exact m9a preflight kill
        "LDC.64 R201, c[0x0][0x380]", // odd high
        "LDC.64 R53, c[0x0][R4]",     // cARI register-offset form, same law
    ] {
        let e = enc(text, t103a())
            .expect_err(&format!("LDC.64 odd dest must not encode for sm_103a: {text}"));
        assert!(format!("{e}").contains("BUG-088"), "{text}: got: {e}");
    }
}

// (2) LDCU.64 uniform-domain parity: odd (incl. REAL UR63) rejected,
// even + URZ fixed points legal.
#[test]
fn t2_sm103a_ldcu64_odd_dest_rejected() {
    let _env_guard = ENV_LOCK.lock().unwrap();
    for text in [
        "LDCU.64 UR5, c[0x0][0x358]",
        "LDCU.64 UR61, c[0x0][0x358]",
        "LDCU.64 UR63, c[0x0][0x358]", // real UR63 traps; only URZ exempt
    ] {
        let e = enc(text, t103a())
            .expect_err(&format!("LDCU.64 odd dest must not encode for sm_103a: {text}"));
        assert!(format!("{e}").contains("BUG-088"), "{text}: got: {e}");
    }
    assert_eq!(enc("LDCU.64 UR4, c[0x0][0x358]", t103a()).unwrap(), W_LDCU64_UR4);
    assert_eq!(enc("LDCU.64 UR62, c[0x0][0x358]", t103a()).unwrap(), W_LDCU64_UR62);
    assert_eq!(enc("LDCU.64 URZ, c[0x0][0x358]", t103a()).unwrap(), W_LDCU64_URZ);
}

// (3) LDS.64/STS.64 even-odd law + RZ exemption fixed points.
#[test]
fn t3_sm103a_lds_sts_64_parity() {
    let _env_guard = ENV_LOCK.lock().unwrap();
    for text in [
        "LDS.64 R5, [R8]",
        "LDS.64 R201, [R8]",
        "STS.64 [R8], R5",
        "STS.64 [R8], R201",
    ] {
        let e = enc(text, t103a())
            .expect_err(&format!("64-bit LDS/STS odd register must not encode for sm_103a: {text}"));
        assert!(format!("{e}").contains("BUG-088"), "{text}: got: {e}");
    }
    assert_eq!(enc("LDS.64 R6, [R8]", t103a()).unwrap(), W_LDS64_R6);
    assert_eq!(enc("STS.64 [R8], R6", t103a()).unwrap(), W_STS64_R6);
    assert_eq!(enc("STS.64 [R8], RZ", t103a()).unwrap(), W_STS64_RZ);
}

// (4) the .128 law: %4!=0 and R252 rejected everywhere; scaled .X4/.X8/.X16
// keeps conservative odd-quad >=44 rejection; legal fixed points byte-exact.
#[test]
fn t4_sm103a_lds_sts_128_alignment_law() {
    let _env_guard = ENV_LOCK.lock().unwrap();
    for text in [
        "STS.128 [R5.X16], R44",        // scaled .X16 quad 11 (historical conservative reject)
        "STS.128 [R5.X16+0x10], R204",  // verbatim era word (quad 51; scaled .X16)
        "STS.128 [R5.X8], R44",         // scaled .X8 odd quad >= 44
        "STS.128 [R5.X4], R204",        // scaled .X4 odd quad >= 44
        "LDS.128 R44, [R5.X16]",        // scaled .X16 LDS odd quad >= 44
        "LDS.128 R52, [R5.X8]",         // scaled .X8 LDS odd quad >= 44
        "LDS.128 R204, [R5.X4]",        // scaled .X4 LDS odd quad >= 44
        "STS.128 [R5.X16], R45",        // %4=1
        "STS.128 [R5.X16], R46",        // %4=2
        "STS.128 [R5.X16], R49",        // even quad but %4!=0
        "STS.128 [R5.X16], R13",        // low window does NOT exempt %4!=0
        "LDS.128 R13, [R5]",            // unscaled %4!=0
        "LDS.128 R45, [R5]",            // unscaled %4!=0
        "STS.128 [R8], R46",            // unscaled %4!=0
        "STS.128 [R8], R249",           // unscaled %4!=0
        "LDS.128 R252, [R5]",           // R252..R255 overlaps shadow R253..R254 & RZ
        "STS.128 [R8], R252",           // R252..R255 overlaps shadow R253..R254 & RZ
        "STS.128 [R5.X16], R252",       // R252 rejected on scaled form too
    ] {
        let e = enc(text, t103a())
            .expect_err(&format!("128-bit LDS/STS illegal alignment must not encode: {text}"));
        assert!(format!("{e}").contains("BUG-088"), "{text}: got: {e}");
    }
    assert_eq!(enc("STS.128 [R5.X16], R200", t103a()).unwrap(), W_STS128_R200);
    assert_eq!(enc("STS.128 [R5.X16], R28", t103a()).unwrap(), W_STS128_R28);
    assert_eq!(enc("STS.128 [R5.X16+0x10], R32", t103a()).unwrap(), W_STS128_R32_IMM);
    assert_eq!(enc("LDS.128 R48, [R5]", t103a()).unwrap(), W_LDS128_R48);
    assert_eq!(enc("LDS.128 R4, [R5]", t103a()).unwrap(), W_LDS128_R4);
}

// (5) deliberately unguarded: plain 32-bit LDC, LDC.64 even + RZ fixed points.
// NOTE (BUG-135): `LDC.128 R-form` used to be pinned here as a byte-exact
// fixed point via W_LDC128_R53. That pin recorded the pre-BUG-132 SILENT
// WIDTH DROP: nvdisasm renders W_LDC128_R53 as plain 32-bit `LDC` (probes
// the internal fix archive the R-domain width enum
// [74:73] codes 2/3 are INVALID6/INVALID7 per nvdisasm (graft probes,
// sm_103a+sm_120a), ptxas never emits R-domain LDC.128 (2x LDC.64), and the
// 2049-cubin vendor corpus has ZERO R-domain LDC.128 renders. Authoring
// `LDC.128 R..., c[...]` now fails closed (BUG-132 check; pins in
// tests/bug135_ldc128_reject.rs). The old "LDC.128 unconstrained on silicon"
// claim was vacuous -- those probes executed width-dropped 32-bit loads.
#[test]
fn t5_sm103a_unconstrained_forms_fixed_points() {
    let _env_guard = ENV_LOCK.lock().unwrap();
    assert_eq!(enc("LDC.64 R54, c[0x0][0x380]", t103a()).unwrap(), W_LDC64_R54);
    assert_eq!(enc("LDC.64 RZ, c[0x0][0x380]", t103a()).unwrap(), W_LDC64_RZ);
    // The era W_LDC128_R53 word (width-dropped plain LDC) still DECODES and
    // re-encodes byte-identically as the plain load it actually encodes:
    let t = t103a();
    let plain = dec_text(t, W_LDC128_R53);
    assert!(plain.contains("LDC R53, c[0x0][0x380]"), "era word is plain LDC: {plain}");
    assert!(!plain.contains("128"), "no width may be claimed for W_LDC128_R53: {plain}");
    assert_eq!(enc(&plain, t).unwrap(), W_LDC128_R53,
               "plain decode of the era word stays a byte-exact fixed point");
    assert_eq!(enc("LDC R53, c[0x0][0x388]", t103a()).unwrap(), W_LDC32_R53);
}

// (6) scope + env unlock: sm120 table passes the era-illegal shapes through
// (no sm120 silicon evidence), and CUBIT_DISABLE_ERRATA unlocks the guard on
// the 103a table for analysis.
#[test]
fn t6_scope_and_env_unlock() {
    let _env_guard = ENV_LOCK.lock().unwrap();
    assert_eq!(
        enc("LDC.64 R53, c[0x0][0x380]", t120()).unwrap(),
        W_LDC64_R53_120,
        "guard must stay sm_103a-scoped (no sm120 silicon evidence)"
    );
    // era word encodes fine on the sm120 table as well (frozen-chain safety)
    enc("STS.128 [R5.X16+0x10], R204", t120())
        .expect("sm120 table must stay unguarded");
    unsafe { std::env::set_var("CUBIT_DISABLE_ERRATA", "1") };
    let w = enc("LDC.64 R53, c[0x0][0x380]", t103a());
    unsafe { std::env::remove_var("CUBIT_DISABLE_ERRATA") };
    assert_eq!(w.unwrap(), 0x000fc20000000a000000e000ff357b82, "env unlock must pass through byte-identically");
    // guard active again after env removal
    enc("LDC.64 R53, c[0x0][0x380]", t103a())
        .expect_err("guard must re-engage once CUBIT_DISABLE_ERRATA is unset");
}

// (7) unscaled LDS.128 / STS.128 odd quads >= 44 through R248 are legal on
// sm_103a (62/62 live silicon probes PASS across R36..R248, 0 bad bits, and
// 16,863 native sm_103 CUDA 13.3 words); payload bits match nvcc 13.3.73.
#[test]
fn t7_sm103a_lds_sts_128_unscaled_odd_quad_legal() {
    let _env_guard = ENV_LOCK.lock().unwrap();
    let t = t103a();
    const LO96: u128 = (1u128 << 96) - 1;
    for text in [
        "LDS.128 R44, [R5]",
        "LDS.128 R52, [R5]",
        "LDS.128 R124, [R5]",
        "LDS.128 R204, [R5]",
        "LDS.128 R244, [R5]",
        "LDS.128 R248, [R5]",
        "LDS.128 RZ, [R5]",
        "LDS.128 R52, [R42+0x510]",
        "LDS.128 R44, [R8+UR6+0x10]",
        "LDS.128 R124, [UR4+0x10]",
        "STS.128 [R8], R44",
        "STS.128 [R8], R52",
        "STS.128 [R8], R124",
        "STS.128 [R8], R204",
        "STS.128 [R8], R244",
        "STS.128 [R8], R248",
        "STS.128 [R8], RZ",
        "STS.128 [R64+0x2000], R44",
        "STS.128 [R8+UR6+0x10], R204",
        "STS.128 [UR4+0x10], R244",
    ] {
        let w = enc(text, t).unwrap_or_else(|e| panic!("unscaled .128 quad must encode on sm_103a: {text}: {e}"));
        assert_eq!(dec_text(t, w), text, "round-trip mismatch for {text}");
    }
    // Exact payload match against nvcc 13.3.73 sm_103a encodings.
    assert_eq!(
        enc("LDS.128 R52, [R42+0x510]", t).unwrap() & LO96,
        0x0000_0c00_0005_1000_2a34_7984u128,
        "LDS.128 R52 payload must match nvcc 13.3.73"
    );
    assert_eq!(
        enc("STS.128 [R64+0x2000], R44", t).unwrap() & LO96,
        0x0000_0c00_0020_002c_4000_7388u128,
        "STS.128 R44 payload must match nvcc 13.3.73"
    );
    // R252 and scaled .X4/.X8/.X16 odd-quad >= 44 stay fail-closed with BUG-088.
    for bad in [
        "LDS.128 R252, [R5]",
        "STS.128 [R8], R252",
        "STS.128 [R5.X16], R44",
        "STS.128 [R5.X16+0x10], R204",
        "LDS.128 R44, [R5.X4]",
        "LDS.128 R52, [R5.X8]",
    ] {
        let e = enc(bad, t).expect_err(&format!("must stay refused on sm_103a: {bad}"));
        assert!(format!("{e}").contains("BUG-088"), "{bad}: got: {e}");
    }
}
