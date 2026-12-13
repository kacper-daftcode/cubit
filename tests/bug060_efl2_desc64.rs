//! BUG-060 `.U32`-only scoping on `sm_103a` (A87, 2026-12-06):
//! `check_efl2_addr_parity_sm103` enforces the B300 silicon odd-`Rn` rule
//! strictly on 32-bit `[Rn.U32+URm]` (non-`.64`) address forms of
//! `LDG.E.*.EFL2.256`, while permitting 64-bit even pointer pairs
//! `desc[UR][Rn.64]` (and `[Rn.64+URm]`). `nvcc 13.3.73` legally emits
//! `LDG.E.EF.EFL2.256 R20, R16, desc[UR8][R34.64]` on `sm_103a` (71 words
//! across 6 kernels running cleanly on silicon with 0 bad bits, 0 memcheck
//! errors, and 0 Xids). Preserves all 32-bit `[Rn.U32+URm]` BUG-060 odd-base
//! refusals and all BUG-077 non-exempt `desc[UR][Rn.64]` even-pair refusals.

use cubit::encoder::encode_instruction;
use cubit::ir::Operand;
use cubit::parser::parse_sass;
use cubit::table::IsaTable;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static SCRATCH: AtomicUsize = AtomicUsize::new(0);

fn t103a() -> &'static IsaTable {
    static TABLE: std::sync::OnceLock<IsaTable> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| IsaTable::load(std::path::Path::new("tables/sm103a.json")).unwrap())
}

fn enc(text: &str, t: &IsaTable) -> anyhow::Result<u128> {
    let insn = parse_sass(&format!("{text} ;"), 0).map_err(|e| anyhow::anyhow!("parse: {e}"))?;
    encode_instruction(&insn, t)
}

fn dec_text(t: &IsaTable, w: u128) -> String {
    t.decode_index()
        .decode(w, 0, t)
        .map(|d| cubit::printer::to_sass(&d))
        .expect("decode must succeed")
}

#[test]
fn t1_sm103a_efl2_desc64_even_base_legal() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let t = t103a();
    for text in [
        "LDG.E.EF.EFL2.256 R20, R16, desc[UR8][R34.64]",
        "LDG.E.EF.EFL2.256 R20, R16, desc[UR6][R24.64]",
        "LDG.E.EF.EFL2.256 R20, R16, desc[UR8][R34.64+0x20]",
        "LDG.E.NA.EFL2.256 R20, R16, desc[UR8][R34.64]",
        "LDG.E.NA.EFL2.256.STRONG.GPU R8, R12, desc[UR4][R34.64]",
        "LDG.E.NA.EFL2.256.STRONG.GPU R8, R12, desc[UR4][R4.64]",
        "LDG.E.EFL2.256 R44, R48, desc[UR38][R28.64]",
        "LDG.E.EFL2.256 R44, R48, desc[UR38][R28.64], 0x99",
        "LDG.E.EF.EFL2.256 R20, R16, [R34.64+UR8]",
        "LDG.E.EFL2.256 R44, R48, [R28.64+UR38]",
    ] {
        let w = enc(text, t)
            .unwrap_or_else(|e| panic!("64-bit EFL2.256 even base must encode on sm_103a: {text}: {e}"));
        assert_eq!(dec_text(t, w), text, "round-trip mismatch for {text}");
    }
    // Also accept dot-prefixed `.64` suffix constructed directly in IR (ptx_lower form).
    let mut insn = parse_sass("LDG.E.EF.EFL2.256 R20, R16, desc[UR8][R34.64] ;", 0).unwrap();
    for op in &mut insn.operands {
        if let Operand::Desc {
            base_reg_suffix, ..
        } = op
        {
            *base_reg_suffix = Some(".64".to_string());
        }
    }
    encode_instruction(&insn, t).expect("dot-prefixed .64 desc suffix must encode on sm_103a");
}

#[test]
fn t2_sm103a_efl2_u32_even_base_still_rejected() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let t = t103a();
    // 32-bit [Rn.U32+URm] even bases MUST stay refused with BUG-060.
    for bad in [
        "LDG.E.NA.EFL2.256.STRONG.GPU R204, R200, [R4.U32+UR14]",
        "LDG.E.NA.EFL2.256.STRONG.GPU R64, R60, [R4.U32+UR12], 0x3f",
        "LDG.E.NA.EFL2.256.STRONG.GPU R32, R28, [R24.U32+UR6]",
        "LDG.E.NA.EFL2.256.STRONG.GPU R8, R12, [R4.U32+UR4]",
        "LDG.E.EF.EFL2.256 R20, R16, [R34.U32+UR8]",
        "LDG.E.EFL2.256 R44, R48, [R28.U32+UR38]",
    ] {
        let e = enc(bad, t)
            .expect_err(&format!("32-bit .U32 even-base EFL2.256 must stay refused: {bad}"));
        assert!(format!("{e}").contains("BUG-060"), "{bad}: got: {e}");
    }
    // 32-bit [Rn.U32+URm] odd bases stay legal and round-trip cleanly.
    for good in [
        "LDG.E.NA.EFL2.256.STRONG.GPU R56, R52, [R3.U32+UR12], 0x3f",
        "LDG.E.NA.EFL2.256.STRONG.GPU R8, R12, [R5.U32+UR4]",
        "LDG.E.EF.EFL2.256 R20, R16, [R35.U32+UR8]",
    ] {
        let w = enc(good, t).unwrap_or_else(|e| panic!("32-bit .U32 odd base must encode: {good}: {e}"));
        assert_eq!(dec_text(t, w), good, "round-trip mismatch for {good}");
    }
    // Non-exempt BUG-077 64-bit desc[UR][Rn.64] odd bases stay fail-closed with BUG-077.
    for odd77 in [
        "LDG.E.256.ENL2 R8, R12, desc[UR4][R3.64]",
        "LDG.E.EF R10, desc[UR4][R3.64]",
        "LDG.E.128 R8, desc[UR4][R3.64]",
    ] {
        let e = enc(odd77, t).expect_err(&format!("BUG-077 odd desc pair must stay refused: {odd77}"));
        assert!(format!("{e}").contains("BUG-077"), "{odd77}: got: {e}");
    }
    // CUBIT_DISABLE_ERRATA=1 escape hatch stays functional on 32-bit .U32 even base.
    unsafe { std::env::set_var("CUBIT_DISABLE_ERRATA", "1") };
    let hatch = enc("LDG.E.NA.EFL2.256.STRONG.GPU R204, R200, [R4.U32+UR14]", t);
    unsafe { std::env::remove_var("CUBIT_DISABLE_ERRATA") };
    assert!(hatch.is_ok(), "CUBIT_DISABLE_ERRATA=1 must unlock .U32 even base");
}

#[test]
fn t3_sm103a_efl2_desc64_asm_disassemble_zero_raw() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!(
        "bug060_desc64_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let cubin = dir.join("k.cubin");
    std::fs::write(
        &src,
        ".entry k\n\
         \t.reg R0-R39\n\
         \t.regcount 40\n\
         \t.param u64 p0 offset=0x0\n\
         \t[B------:R-:W-:Y:S01] LDG.E.EF.EFL2.256 R20, R16, desc[UR8][R34.64] ;\n\
         \t[B------:R-:W-:Y:S01] LDG.E.NA.EFL2.256.STRONG.GPU R8, R12, desc[UR4][R34.64] ;\n\
         \t[B------:R-:W-:Y:S05] EXIT ;\n\
         .endentry\n",
    )
    .unwrap();
    let table = format!("{}/tables/sm103a.json.gz", env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_cubit");
    let asm_out = Command::new(bin)
        .args(["asm", src.to_str().unwrap(), "-t", &table, "-o", cubin.to_str().unwrap()])
        .env_clear()
        .output()
        .expect("run cubit asm");
    assert!(
        asm_out.status.success(),
        "cubit asm failed:\n{}\n{}",
        String::from_utf8_lossy(&asm_out.stdout),
        String::from_utf8_lossy(&asm_out.stderr)
    );
    let dis_out = Command::new(bin)
        .args(["disassemble", cubin.to_str().unwrap(), "-t", &table, "--frozen"])
        .env_clear()
        .output()
        .expect("run cubit disassemble");
    assert!(
        dis_out.status.success(),
        "cubit disassemble failed:\n{}",
        String::from_utf8_lossy(&dis_out.stderr)
    );
    let dis_text = String::from_utf8_lossy(&dis_out.stdout);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !dis_text.contains("__raw__"),
        "64-bit desc[UR][Rn.64] EFL2.256 must not fall back to __raw__:\n{dis_text}"
    );
    assert!(
        dis_text.contains("LDG.E.EF.EFL2.256 R20, R16, desc[UR8][R34.64]"),
        "disassembly missing LDG.E.EF.EFL2.256:\n{dis_text}"
    );
    assert!(
        dis_text.contains("LDG.E.NA.EFL2.256.STRONG.GPU R8, R12, desc[UR4][R34.64]"),
        "disassembly missing LDG.E.NA.EFL2.256.STRONG.GPU:\n{dis_text}"
    );
}
