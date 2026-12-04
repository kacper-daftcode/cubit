//! BUG-037 (sm120 registry: 037/ / iter46 + iter47): the encoder accepted
//! misaligned multi-register MMA operands which on silicon give
//! ILLEGAL_INSTRUCTION (`IMMA.16832.S8.S8 R8, R42, R44, R8` with A=R42:
//! asm OK without WARN, run = FAIL 27 ILLEGAL; A=R40 works).
//! Fix: an encoder-side legality check on SILICON-MEASURED (op, shape,
//! accum) combinations (iter46/47 tables):
//!   IMMA.16832.* (acc S32):  D%4 A%4 B%2 C%4
//!   QMMA.16832.F32.*:        D%4 A%4 B%2 C%4
//!   HMMA.16816.F32:          D%4 A%4 B%2 C%4
//!   HMMA.1688.F32:           D%4 A%2 Bany C%4 (2-reg A, single-reg B; verified
//!                            by ptxas 13.3.73 `HMMA.1688.F32 R4, R2, R0, R4`
//!                            and production GB10 cuBLASLt `HMMA.1688.F32 R8, R6, R4, RZ`)
//! The rest of the space (SP/SF, F16-acc, IMMA/QMMA.16816, HMMA.1684, UTC*/DMMA)
//! is NOT silicon-mapped and keeps the prior accept.

use cubit::encoder::encode_instruction;
use cubit::parser::parse_sass;
use cubit::table::IsaTable;

fn t120() -> IsaTable {
    IsaTable::load(std::path::Path::new("tables/sm120.json")).unwrap()
}

const SCHED: u128 = 0xFFFF_FFFFu128 << 96;

fn enc(text: &str) -> Result<u128, String> {
    let insn = parse_sass(text, 0).unwrap_or_else(|e| panic!("parse {text:?}: {e}"));
    encode_instruction(&insn, &t120()).map_err(|e| format!("{e}"))
}

fn must_reject(text: &str) {
    let err = enc(text).expect_err(&format!("{text:?} must be refused"));
    assert!(
        err.contains("BUG-037"),
        "{text:?}: error must name BUG-037, got: {err}"
    );
}

#[test]
fn bug037_repro_misaligned_a_rejected() {
    // minimalny repro z karty buga (a_bad.sass): A-quad @R42, 42%4=2
    must_reject("IMMA.16832.S8.S8 R8, R42, R44, R8");
    // pozostale sloty: D quad, C quad
    must_reject("IMMA.16832.S8.S8 R9, R40, R44, R9");
    must_reject("IMMA.16832.S8.S8 R8, R40, R44, R9");
    // B-para na nieparzystym
    must_reject("IMMA.16832.S8.S8 R8, R40, R45, R8");
    must_reject("IMMA.16832.U8.U8 R8, R41, R44, R8");
    must_reject("IMMA.16832.S8.S8.SAT R6, R40, R44, R6");
}

#[test]
fn bug037_aligned_encodes_byte_exact_vs_silicon_ok_cubin() {
    // slowo wyciagniete z rejestrowego b_ok.cubin (krzem-OK; .text @0xa0)
    const B_OK_IMMA: u128 = 0x000ff60000405c080000002c28087237;
    let code = enc("IMMA.16832.S8.S8 R8, R40, R44, R8").expect("aligned form must encode");
    assert_eq!(code & !SCHED, B_OK_IMMA & !SCHED, "IMMA word changed");
    // B-para: obie parzyste bazy legalne
    enc("IMMA.16832.S8.S8 R8, R40, R46, R8").expect("B@R46 legal");
}

#[test]
fn bug037_qmma_hmma_measured_shapes() {
    // iter47: QMMA.16832.F32.E4M3 — A %4 (41,42,43 ILL), B %2 (45,47 ILL),
    // acc %4 (9,10,11,30,33 ILL)
    must_reject("QMMA.16832.F32.E4M3.E4M3 R8, R41, R44, R8");
    must_reject("QMMA.16832.F32.E4M3.E4M3 R8, R40, R45, R8");
    must_reject("QMMA.16832.F32.E4M3.E4M3 R9, R40, R44, R9");
    enc("QMMA.16832.F32.E4M3.E4M3 R8, R40, R44, R8").expect("aligned legal");
    // iter47: HMMA.16816.F32 — A %4 (41,42 ILL), B %2 (45 ILL), acc %4
    must_reject("HMMA.16816.F32 R8, R41, R44, R8");
    must_reject("HMMA.16816.F32 R8, R42, R44, R8");
    must_reject("HMMA.16816.F32 R8, R40, R45, R8");
    enc("HMMA.16816.F32 R8, R40, R44, R8").expect("aligned legal");
    // HMMA.1688.F32 — 2-register A (A % 2: odd 41 ILL, even R2/R6 legal per
    // ptxas 13.3.73 & cuBLASLt GB10), single-register B (odd 45 legal), acc %4.
    must_reject("HMMA.1688.F32 R8, R41, R44, R8");
    must_reject("HMMA.1688.F32 R9, R40, R44, R9");
    enc("HMMA.1688.F32 R8, R40, R45, R8").expect("1688 odd B legal");
    let gb10 = enc("HMMA.1688.F32 R8, R6, R4, RZ").expect("1688 even 2-reg A=R6 legal");
    assert_eq!(
        gb10 & !SCHED,
        0x004fe200000010ff000000040608723cu128 & !SCHED,
        "GB10 cuBLASLt HMMA.1688.F32 R8, R6, R4, RZ word exact"
    );
    enc("HMMA.1688.F32 R4, R2, R0, R4").expect("1688 ptxas-13.3 A=R2 legal");
}

#[test]
fn bug037_unmeasured_space_stays_open() {
    // Scope-dokument: niekrzemiowo-zweryfikowane kombinacje NIE sa odrzucane
    // Scope note: non-silicon-verified combinations are NOT rejected
    // (encoding as before) — hard errors require a measurement.
    enc("IMMA.SP.16832.S8.S8 R8, R42, R44, R8, R12, 0x0, 0x0").expect("SP form out of scope");
}
