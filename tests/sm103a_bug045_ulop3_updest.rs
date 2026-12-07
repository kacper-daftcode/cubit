//! BUG-045 port to `sm_103a` and `sm_100a` (`ULOP3_UP_UR_UR_UR_UR_II_UP` and
//! `ULOP3_UR_UR_UR_UR_II_UP`, A97) plus unified `ULOP3` `UPd` (slot 0) / `UPin`
//! (trailing operand) tracking across all four Blackwell targets.
//!
//! Previously `sm103a.json` and `sm100a.json` still carried pre-BUG-045 harvest
//! fields for both register-source `ULOP3.LUT` (0x292) rows:
//! - `ULOP3_UP_UR_UR_UR_UR_II_UP` mapped `UPd` to bogus bit 39 and baked `[83:81]=0`,
//!   `[23:16]=0xff`, `[71:64]=0xff`, `[79:72]=0xfc`;
//! - `ULOP3_UR_UR_UR_UR_II_UP` mapped trailing `UPin` to `[84:81]` (`UPd`) instead of
//!   `[90:87]`, causing real `UPd` words (`0x000fe2000f88c0ff0000004209ff7292`) to decode
//!   with inverted syntax (`ULOP3.LUT URZ, UR9, UR66, URZ, 0xc0, !UP4`).

use cubit::decoder::DecodeIndex;
use cubit::encoder::encode_instruction;
use cubit::parser::parse_sass;
use cubit::pred_liveness::{pred_xfer, XferMode};
use cubit::printer::to_sass_lossless;
use cubit::scheduling::{decode_sched_upper32, format_control_code};
use cubit::sync_class::scheduler_xfer;
use cubit::table::IsaTable;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static SYNC_ENV_LOCK: Mutex<()> = Mutex::new(());
const SCHED: u128 = 0xFFFF_FFFFu128 << 96;
const UP: u16 = 256;

fn load_pair(path: &str) -> (IsaTable, DecodeIndex) {
    let table = IsaTable::load(Path::new(path)).unwrap_or_else(|e| panic!("load {path}: {e}"));
    let idx = DecodeIndex::build(&table);
    (table, idx)
}

fn strict_roundtrip(table: &IsaTable, idx: &DecodeIndex, word: u128) -> (String, u128) {
    let d = idx
        .decode(word, 0, table)
        .unwrap_or_else(|e| panic!("decode {word:#034x} failed: {e}"));
    let text = to_sass_lossless(&d);
    let ctrl = format_control_code(&decode_sched_upper32((word >> 96) as u32));
    let line = format!("[{ctrl}] {text} ;");
    let parsed = cubit::parse_cuasm_line(&line, 0)
        .unwrap_or_else(|e| panic!("parse `{line}` failed: {e}"));
    let reencoded = encode_instruction(&parsed, table)
        .unwrap_or_else(|e| panic!("encode `{line}` failed: {e}"));
    (text, reencoded)
}

fn enc_with(table: &IsaTable, text: &str) -> Result<u128, String> {
    let insn = parse_sass(text, 0).unwrap_or_else(|e| panic!("parse {text:?}: {e}"));
    encode_instruction(&insn, table).map_err(|e| format!("{e}"))
}

fn parse_one(line: &str) -> cubit::ir::Instruction {
    let text = format!(".entry k\n    [B------:R-:W-:-:S01] {line} ;\n.endentry\n");
    cubit::sass_file::parse_sass_file_str(&text)
        .unwrap()
        .kernels
        .remove(0)
        .instructions
        .remove(0)
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cubit_sm103a_bug045_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Golden register-source ULOP3.LUT (0x292) words covering UPd [83:81], full 8-bit URs,
/// guards [15:12], and trailing UPin [90:87].
const GOLD_0292: &[(u128, &str)] = &[
    // Real sm_103a UP4-dest word that previously decoded with inverted syntax (`!UP4` last)
    (0x000fe2000f88c0ff0000004209ff7292, "ULOP3.LUT UP4, URZ, UR9, UR66, URZ, 0xc0, !UPT"),
    // BUG-045 golden UP0 / UP1 words
    (0x000fe2000f80c0ff0000000410ff7292, "ULOP3.LUT UP0, URZ, UR16, UR4, URZ, 0xc0, !UPT"),
    (0x000fe2000f80c0ff0000001b26ff7292, "ULOP3.LUT UP0, URZ, UR38, UR27, URZ, 0xc0, !UPT"),
    (0x002fe2000f82c0ff0000000608ff7292, "ULOP3.LUT UP1, URZ, UR8, UR6, URZ, 0xc0, !UPT"),
    // Full 8-bit URd / URc with UPd and guarded form
    (0x000fe2000f80c0ff0000000410057292, "ULOP3.LUT UP0, UR5, UR16, UR4, URZ, 0xc0, !UPT"),
    (0x000fe2000f80c0050000000410ff7292, "ULOP3.LUT UP0, URZ, UR16, UR4, UR5, 0xc0, !UPT"),
    (0x000fe20009865a600000005040307292, "ULOP3.LUT UP3, UR48, UR64, UR80, UR96, 0x5a, UP3"),
    (0x000fe20009865a600000005040306292, "@UP6 ULOP3.LUT UP3, UR48, UR64, UR80, UR96, 0x5a, UP3"),
    // Dest-less ([83:81]=7 baked) with trailing UPin ([90:87])
    (0x000fe2000b8e5a500000004030207292, "ULOP3.LUT UR32, UR48, UR64, UR80, 0x5a, UPT"),
    (0x000fe2000a0eb807000000060a067292, "ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, UP4"),
    (0x000fe2000e0eb807000000060a067292, "ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, !UP4"),
    (0x000fe2000f8eb807000000060a067292, "ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, !UPT"),
    (0x000fe2000f8e3cff0000000705097292, "ULOP3.LUT UR9, UR5, UR7, URZ, 0x3c, !UPT"),
];

#[test]
fn sm103a_and_sm100a_bug045_ulop3_updest_and_upin_decode_and_roundtrip() {
    let (t120, i120) = load_pair("tables/sm120.json");
    for path in ["tables/sm103a.json", "tables/sm100a.json"] {
        let (tab, idx) = load_pair(path);

        for &(word, want) in GOLD_0292 {
            let (got, re) = strict_roundtrip(&tab, &idx, word);
            assert_eq!(got, want, "{path}: decode mismatch for {word:#034x}");
            assert_eq!(re, word, "{path}: 128-bit re-encode mismatch for `{want}`");

            // Exact parity with sm120.json on every BUG-045 word.
            let (got120, re120) = strict_roundtrip(&t120, &i120, word);
            assert_eq!(got, got120, "{path} vs sm120 decode mismatch for {word:#034x}");
            assert_eq!(re, re120, "{path} vs sm120 encode mismatch for `{want}`");
        }

        // Verify exact bit-field placement for UPd [83:81] vs trailing UPin [90:87].
        let w_upd = enc_with(&tab, "ULOP3.LUT UP4, URZ, UR9, UR66, URZ, 0xc0, !UPT").unwrap();
        assert_eq!((w_upd >> 81) & 0x7, 4, "{path}: UP4 dest must occupy [83:81]");
        assert_eq!((w_upd >> 87) & 0xf, 0xf, "{path}: !UPT input must occupy [90:87]");

        let w_upin = enc_with(&tab, "ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, UP4").unwrap();
        assert_eq!((w_upin >> 81) & 0x7, 7, "{path}: dest-less form must bake [83:81]=7 (UPT)");
        assert_eq!((w_upin >> 87) & 0xf, 4, "{path}: trailing UP4 input must occupy [90:87]");

        // Explicit UPT dest encodes identically to the canonical dest-less form and decodes canonically.
        let w_explicit = enc_with(&tab, "ULOP3.LUT UPT, UR6, UR10, UR6, UR7, 0xb8, UP4").unwrap();
        assert_eq!(w_explicit & !SCHED, w_upin & !SCHED, "{path}: explicit UPT dest parity");
        let (canon_text, _) = strict_roundtrip(&tab, &idx, w_explicit);
        assert_eq!(canon_text, "ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, UP4", "{path}");

        // 8-bit uniform register bounds still enforced.
        assert!(enc_with(&tab, "ULOP3.LUT UP0, UR256, UR16, UR4, URZ, 0xc0, !UPT").is_err());
        assert!(enc_with(&tab, "ULOP3.LUT UP0, URZ, UR16, UR4, UR256, 0xc0, !UPT").is_err());
    }
}

#[test]
fn sm103a_ulop3_unified_upd_dest_and_trailing_upin_source_across_scheduler() {
    let _guard = SYNC_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev = std::env::var_os("CUBIT_SYNC_CLASSES");

    let upd_insn = parse_one("ULOP3.LUT UP4, URZ, UR9, UR66, URZ, 0xc0, !UPT");
    let upin_insn = parse_one("ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, UP4");
    let both_insn = parse_one("ULOP3.LUT UP4, URZ, UR9, UR66, URZ, 0xc0, !UP2");

    // 1. pred_liveness Strict mode: slot 0 UP is DEF, trailing UP is ALWAYS USE.
    let px_upd = pred_xfer(&upd_insn, XferMode::Strict);
    assert!(px_upd.known && px_upd.udefs.contains(&4) && px_upd.uuses.is_empty(), "{px_upd:?}");

    let px_upin = pred_xfer(&upin_insn, XferMode::Strict);
    assert!(
        px_upin.known && px_upin.udefs.is_empty() && px_upin.uuses.contains(&4),
        "trailing UP4 on ULOP3_UR_UR_UR_UR_II_UP must be a USE (UPin), not DEF: {px_upin:?}"
    );

    let px_both = pred_xfer(&both_insn, XferMode::Strict);
    assert!(
        px_both.known && px_both.udefs.contains(&4) && px_both.uuses.contains(&2),
        "ULOP3 UP4, ..., !UP2 must def UP4 and use UP2: {px_both:?}"
    );

    // 2. scheduler_xfer with CUBIT_SYNC_CLASSES disabled and enabled:
    //    trailing UP4 is a source on BOTH paths; slot-0 UP4 is a dest under CUBIT_SYNC_CLASSES=1.
    std::env::remove_var("CUBIT_SYNC_CLASSES");
    let (d_upin_off, u_upin_off) = scheduler_xfer(&upin_insn);

    std::env::set_var("CUBIT_SYNC_CLASSES", "1");
    let (d_upin_on, u_upin_on) = scheduler_xfer(&upin_insn);
    let (d_upd_on, u_upd_on) = scheduler_xfer(&upd_insn);
    let (d_both_on, u_both_on) = scheduler_xfer(&both_insn);

    match prev {
        Some(v) => std::env::set_var("CUBIT_SYNC_CLASSES", v),
        None => std::env::remove_var("CUBIT_SYNC_CLASSES"),
    }

    assert!(!d_upin_off.contains(&(true, UP + 4)) && u_upin_off.contains(&(true, UP + 4)),
        "default path trailing UP4: d={d_upin_off:?} u={u_upin_off:?}");
    assert!(!d_upin_on.contains(&(true, UP + 4)) && u_upin_on.contains(&(true, UP + 4)),
        "sync_classes=1 trailing UP4 must be UPin source (not UPd): d={d_upin_on:?} u={u_upin_on:?}");
    assert!(d_upd_on.contains(&(true, UP + 4)) && !u_upd_on.contains(&(true, UP + 4)),
        "sync_classes=1 slot-0 UP4 must be UPd dest: d={d_upd_on:?} u={u_upd_on:?}");
    assert!(d_both_on.contains(&(true, UP + 4)) && u_both_on.contains(&(true, UP + 2)),
        "sync_classes=1 UP4 dest + !UP2 source: d={d_both_on:?} u={u_both_on:?}");

    // 3. End-to-end sm_103a assembly & scheduling:
    //    - ULOP3.LUT UP4, URZ, UR9, UR66, URZ, 0xc0, !UPT encodes [83:81]=4, prices UP4 -> @UP4 UMOV;
    //    - UISETP UP2 -> ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, UP2 prices UP2 source RAW.
    let kernel = "\
.entry sm103a_ulop3_bug045_sched
    .reg R0-R7
    .param ptr out
    UMOV UR6, 0x1 ;
    UMOV UR7, 0x2 ;
    UMOV UR9, 0x3 ;
    UMOV UR10, 0x4 ;
    UMOV UR66, 0x5 ;
    ULOP3.LUT UP4, URZ, UR9, UR66, URZ, 0xc0, !UPT ;
    @UP4 UMOV UR10, 0x1 ;
    UISETP.NE.U32.AND UP2, UPT, UR9, URZ, UPT ;
    ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, UP2 ;
    EXIT ;
.endentry
";
    let dir = unique_tmp_dir("sched");
    let sass_path = dir.join("k.sass");
    let cubin_path = dir.join("k.cubin");
    std::fs::write(&sass_path, kernel).expect("write sass");
    let bin = env!("CARGO_BIN_EXE_cubit");
    let isa = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json");
    let out = Command::new(bin)
        .args(["asm", "--table", isa, sass_path.to_str().unwrap(), "-o", cubin_path.to_str().unwrap()])
        .env("CUBIT_SYNC_CLASSES", "1")
        .env("CUBIT_SCHED2", "1")
        .env("CUBIT_SCHED2_LAT", "sm103a")
        .env("CUBIT_DEP_VERIFY", "1")
        .output()
        .expect("run cubit asm");
    let log = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "sm_103a BUG-045 ULOP3 asm failed:\n{log}");
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "expected clean DEP_VERIFY:\n{log}"
    );
    let dis = Command::new(bin)
        .args(["disassemble", "-t", isa, "--frozen", cubin_path.to_str().unwrap()])
        .output()
        .expect("run cubit disassemble");
    assert!(dis.status.success());
    let fz = String::from_utf8_lossy(&dis.stdout);
    let _ = std::fs::remove_dir_all(&dir);

    let upd_line = fz.lines().find(|l| l.contains("ULOP3.LUT UP4, URZ, UR9, UR66, URZ, 0xc0, !UPT")).unwrap_or_else(|| {
        panic!("expected canonical UP4-dest ULOP3 line in disassembly:\n{fz}")
    });
    assert!(
        upd_line.contains(":S10]"),
        "ULOP3 UP4 -> @UP4 UMOV must be priced at S10 (uguard floor):\n{upd_line}\n{fz}"
    );
    let uisetp_line = fz.lines().find(|l| l.contains("UISETP.NE.U32.AND UP2")).unwrap();
    let uisetp_stall: u32 = uisetp_line
        .split(":S")
        .nth(1)
        .and_then(|s| s.split(']').next())
        .and_then(|s| s.parse().ok())
        .expect("parse UISETP stall");
    assert!(
        uisetp_stall >= 5,
        "UISETP UP2 -> ULOP3 trailing UPin UP2 must be priced (>= 5 cy), got S{uisetp_stall:02}:\n{fz}"
    );
    assert!(
        fz.lines().any(|l| l.contains("ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, UP2")),
        "expected canonical trailing-UPin ULOP3 line in disassembly:\n{fz}"
    );
}
