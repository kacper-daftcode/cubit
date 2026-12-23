//! Red-first tests for `cr20` certified RD7 (`#024-#027`) silicon laws (`A121` / `A122` / `A123`):
//! 1. `A121`: `isa11` vendoring, 128-bit aligned quad URF read port (`UR >> 2`, superseding 64b-pair)
//!    across all 21/21 UDP opcodes, `cost_{sm103a,sm120}.json`, & sorted `MOV` pipe-flip cells
//!    (with mandatory SM120 `w32 = 5c` multi-occupancy soundness guard);
//! 2. `A122`: 4 read-only P0/P1 soundness linters in `src/legality.rs` (`rfc_zero_write_snoop_hazard`,
//!    `proxy_fence_and_sttm_hoist_checks`, `ffma2_six_read_port_wall`, `imad_wide_same_parity_warnings`);
//! 3. `A123`: scalar RF / wide-op cost helpers (`scalar_rf_bank_conflict_cy`, `b300_ffma2_port_wall_cy`,
//!    `imad_wide_same_parity_cy`) & strictly opt-in `CUBIT_ENERGY_HINTS=1` (`SchedConfig.energy_hints`).

use cubit::{
    dep_stall::{self, DepLatTable},
    legality,
    parser::parse_sass,
    sass_file::parse_sass_file_str_strict,
    sched::{
        b300_ffma2_port_wall_cy, imad_wide_same_parity_cy, scalar_rf_bank_conflict_cy,
        urf_distinct_128b_source_quads, CostModel, Tier2CostHints,
    },
    sched_config::{self, SchedConfig},
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;

const COST120_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/cost_sm120.json");
const COST103_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/cost_sm103a.json");
const DEP103_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm103a.json");
const DEP120_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm120.json");
const SOURCE_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/SOURCE.json");

#[test]
fn cr20_urf_128b_quad_port_supersedes_64b_pair_on_sm120_and_sm103a() {
    let raw_src: Value = serde_json::from_str(&std::fs::read_to_string(SOURCE_PATH).unwrap()).unwrap();
    assert_eq!(
        raw_src["base_revision"].as_str(),
        Some("6a8e026f9ed550f0f5e1e0923530bf411ed95376"),
        "SOURCE.json must pin canonical blackwell-isa@ecdfa298 (supersedes isa11 r4 C1)"
    );

    let raw120: Value = serde_json::from_str(&std::fs::read_to_string(COST120_PATH).unwrap()).unwrap();
    let raw103: Value = serde_json::from_str(&std::fs::read_to_string(COST103_PATH).unwrap()).unwrap();
    let raw_tbl103: Value = serde_json::from_slice(
        &cubit::table::read_table_bytes(Path::new("tables/sm103a.json")).unwrap(),
    )
    .unwrap();
    for (k, v) in raw103.as_object().unwrap() {
        assert_eq!(
            raw_tbl103["cost_model"].get(k),
            Some(v),
            "tables/cost_sm103a.json key {k} must equal sm103a.json[cost_model][{k}]"
        );
    }

    for (label, raw) in [("sm120", &raw120), ("sm103a", &raw103)] {
        assert!(
            raw.get("urf_64b_pair_read_port").is_none(),
            "{label}: stale urf_64b_pair_read_port key must be removed"
        );
        let q = raw
            .get("urf_128b_quad_read_port")
            .unwrap_or_else(|| panic!("{label}: missing urf_128b_quad_read_port"));
        assert_eq!(q["enabled"].as_bool(), Some(true), "{label}: quad port enabled");
        assert_eq!(q["quad_alignment"].as_u64(), Some(4), "{label}: quad_alignment == 4");
        assert_eq!(q["index_formula"].as_str(), Some("UR >> 2"), "{label}: index_formula == UR >> 2");
    }

    let cm120 = CostModel::load(Path::new(COST120_PATH)).unwrap();
    let cm103 = CostModel::load(Path::new(COST103_PATH)).unwrap();
    let h120 = Tier2CostHints::sm120();
    let h103 = Tier2CostHints::sm103a();

    let cases = [
        ("UMOV UR8, UR4", 1usize, 1.0f64, 1.0f64),
        ("UIADD3 UR8, UPT, UPT, UR4, UR6, UR7", 1, 1.0, 2.0),
        ("UIADD3 UR8, UPT, UPT, UR4, UR6, UR4", 1, 1.0, 2.0),
        ("UIADD3 UR8, UPT, UPT, UR10, UR12, UR10", 2, 2.0, 2.0),
        ("UIADD3 UR8, UPT, UPT, UR10, UR12, UR14", 2, 2.0, 2.0),
        ("UIADD3 UR8, UPT, UPT, UR4, UR9, UR14", 3, 3.0, 3.0),
    ];
    for (text, want_r128, want120, want103) in cases {
        let ins = parse_sass(text, 0).unwrap();
        assert_eq!(urf_distinct_128b_source_quads(&ins), want_r128, "r_128 for `{text}`");
        let mut d120 = 0usize;
        let mut d103 = 0usize;
        let got120 = cm120.credit_of(&ins, &mut d120);
        let got103 = cm103.credit_of(&ins, &mut d103);
        assert_eq!(d120, 0);
        assert_eq!(d103, 0);
        assert!((got120 - want120).abs() < 1e-9, "sm120 credit_of(`{text}`): want {want120}, got {got120}");
        assert!((got103 - want103).abs() < 1e-9, "sm103a credit_of(`{text}`): want {want103}, got {got103}");
        assert!((h120.urf_port_cy(&ins) - want120).abs() < 1e-9);
        assert!((h103.urf_port_cy(&ins) - want103).abs() < 1e-9);
    }
}

#[test]
fn cr20_mov_pipe_flip_cells_sorted_and_sm120_w32_sound() {
    for (label, path, want_len, want_silicon) in [
        ("sm103a", DEP103_PATH, 961usize, Some(853usize)),
        ("sm120", DEP120_PATH, 647usize, None),
    ] {
        let j: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let cells = j["cells"].as_array().unwrap();
        assert_eq!(cells.len(), want_len, "{label}: expected {want_len} cells, got {}", cells.len());
        let keys: Vec<(String, String, String)> = cells
            .iter()
            .map(|c| (
                c["producer"].as_str().unwrap().to_string(),
                c["consumer"].as_str().unwrap().to_string(),
                c["role"].as_str().unwrap().to_string(),
            ))
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted, "{label}: cells must stay strictly lexicographically sorted");
        let uniq: BTreeSet<_> = keys.into_iter().collect();
        assert_eq!(uniq.len(), want_len, "{label}: 0 duplicate (producer, consumer, role) keys");
        if let Some(want_sil) = want_silicon {
            let sil = cells.iter().filter(|c| c.get("silicon").is_some()).count();
            assert_eq!(sil, want_sil, "{label}: silicon-measured cell count");
        }
    }

    let check_edge = |dt: &DepLatTable, consumer_text: &str, want_need: u8, want_defaulted: bool, label: &str| {
        let src = format!(
            ".entry mov_edge\n    .reg R0-R15\n    .param u64 out\n    [B------:R-:W-:Y:S01] MOV R4, 0x3f800000 ;\n    [B------:R-:W-:Y:S01] {consumer_text}\n    [B------:R-:W-:-:S05] EXIT ;\n.endentry\n"
        );
        let insns = parse_sass_file_str_strict(&src).unwrap().kernels[0].instructions.clone();
        let edges = dep_stall::usage(&insns, dt);
        let e = edges
            .iter()
            .find(|u| u.producer == 0 && u.consumer == 1)
            .unwrap_or_else(|| panic!("{label}: missing edge for `{consumer_text}`: {edges:?}"));
        assert_eq!((e.need, e.defaulted), (want_need, want_defaulted), "{label}: MOV -> `{consumer_text}`");
    };

    let dt103 = DepLatTable::from_spec("sm103a", 103).unwrap();
    for (ctext, need) in [
        ("FADD R10, R4, R8 ;", 5),
        ("FADD R10, R8, R4 ;", 5),
        ("FFMA R10, R4, R8, R12 ;", 5),
        ("FFMA R10, R8, R4, R12 ;", 5),
        ("FFMA R10, R8, R12, R4 ;", 5),
        ("FMUL R10, R4, R8 ;", 5),
        ("FMUL R10, R8, R4 ;", 5),
        ("IADD3 R10, R4, R8, RZ ;", 4),
        ("IADD3 R10, R8, R4, RZ ;", 4),
        ("IADD3 R10, R8, R12, R4 ;", 4),
        ("LOP3.LUT R10, R4, R8, R12, 0xf0, PT ;", 4),
        ("LOP3.LUT R10, R8, R4, R12, 0xf0, PT ;", 4),
        ("LOP3.LUT R10, R8, R12, R4, 0xf0, PT ;", 4),
    ] {
        check_edge(&dt103, ctext, need, false, "sm103a");
    }

    let dt120 = DepLatTable::from_spec("sm120", 120).unwrap();
    for ctext in [
        "FADD R10, R4, R8 ;",
        "FADD R10, R8, R4 ;",
        "FFMA R10, R4, R8, R12 ;",
        "FFMA R10, R8, R4, R12 ;",
        "FFMA R10, R8, R12, R4 ;",
        "FMUL R10, R4, R8 ;",
        "FMUL R10, R8, R4 ;",
        "IADD3 R10, R4, R8, RZ ;",
        "IMAD R10, R4, R8, R12 ;",
        "LOP3.LUT R10, R4, R8, R12, 0xf0, PT ;",
    ] {
        check_edge(&dt120, ctext, 5, false, "sm120");
    }
}

#[test]
fn cr20_rfc_zero_write_snoop_catches_all_pipes_self_overwrite_and_respects_eviction_and_hi45() {
    let dt120 = DepLatTable::from_spec("sm120", 120).unwrap();
    let dt103 = DepLatTable::from_spec("sm103a", 103).unwrap();

    // 1. All 7 execution pipes overwriting R16 (odd sources / no Bank-0 slot-0 eviction) at S06 -> MUST flag "error".
    let writers = [
        ("FADD", "[B------:R-:W-:Y:S06] FADD R16, R21, R23 ;"),
        ("MOV", "[B------:R-:W-:Y:S06] MOV R16, 0x41200000 ;"),
        ("IADD3", "[B------:R-:W-:Y:S06] IADD3 R16, R21, 0x800000, RZ ;"),
        ("IMAD", "[B------:R-:W-:Y:S06] IMAD R16, R21, 0x1, R29 ;"),
        ("LDS", "[B------:R-:W0:Y:S06] LDS R16, [RZ] ;"),
        ("SHFL", "[B------:R-:W0:Y:S06] SHFL.IDX PT, R16, R21, 0x0, 0x1f ;"),
        ("MUFU", "[B------:R-:W0:Y:S06] MUFU.RCP R16, R21 ;"),
    ];
    for (label, writer_line) in writers {
        let src = format!(
            ".entry rfc_{label}\n    .reg R0-R31\n    .param u64 out\n    [B------:R-:W-:Y:S01] FFMA R22, R16.reuse, R18, R20 ;\n    {writer_line}\n    [B------:R-:W-:Y:S01] FFMA R26, R16, R18, R20 ;\n    [B------:R-:W-:-:S05] EXIT ;\n.endentry\n"
        );
        let insns = parse_sass_file_str_strict(&src).unwrap().kernels[0].instructions.clone();
        for (arch, dt) in [("sm120", &dt120), ("sm103a", &dt103)] {
            let rep = legality::report("rfc_pipe", &insns, None, dt);
            let rfc = rep.get("rfc_zero_write_snoop").unwrap_or_else(|| {
                panic!("{arch}/{label}: expected rfc_zero_write_snoop finding: {rep}")
            });
            assert_eq!(rfc["errors"].as_u64(), Some(1), "{arch}/{label}: 1 error");
            let f = &rfc["findings"].as_array().unwrap()[0];
            assert_eq!(f["severity"].as_str(), Some("error"));
            assert_eq!(f["flagged"].as_u64(), Some(0));
            assert_eq!(f["writer"].as_u64(), Some(1));
            assert_eq!(f["reader"].as_u64(), Some(2));
            assert_eq!(f["slot"].as_u64(), Some(0));
            assert_eq!(f["bank"].as_u64(), Some(0));
            assert_eq!(f["reg"].as_u64(), Some(16));
            assert_eq!(f["stall_since_write"].as_u64(), Some(6));
            assert_eq!(f["self_overwrite"].as_bool(), Some(false));
        }
    }

    // 2. Commutative trap: FADD(O, E) leaves (p0, Bank0) armed -> STALE error;
    //    FADD(E, O) reads R18 on slot 0 (Bank 0) -> evicts (p0, Bank0) -> FRESH (0 findings!).
    let comm_stale = "\
.entry comm_stale
    .reg R0-R31
    .param u64 out
    [B------:R-:W-:Y:S01] FFMA R22, R16.reuse, R18, R20 ;
    [B------:R-:W-:Y:S06] FADD R16, R21, R18 ;
    [B------:R-:W-:Y:S01] FFMA R26, R16, R18, R20 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ins_stale = parse_sass_file_str_strict(comm_stale).unwrap().kernels[0].instructions.clone();
    let rep_stale = legality::report("comm_stale", &ins_stale, None, &dt120);
    assert_eq!(
        rep_stale["rfc_zero_write_snoop"]["errors"].as_u64(),
        Some(1),
        "FADD(O,E) must NOT evict (p0, Bank0): {rep_stale}"
    );

    let comm_fresh = "\
.entry comm_fresh
    .reg R0-R31
    .param u64 out
    [B------:R-:W-:Y:S01] FFMA R22, R16.reuse, R18, R20 ;
    [B------:R-:W-:Y:S06] FADD R16, R18, R21 ;
    [B------:R-:W-:Y:S01] FFMA R26, R16, R18, R20 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ins_fresh = parse_sass_file_str_strict(comm_fresh).unwrap().kernels[0].instructions.clone();
    let rep_fresh = legality::report("comm_fresh", &ins_fresh, None, &dt120);
    assert!(
        rep_fresh.get("rfc_zero_write_snoop").is_none(),
        "FADD(E,O) evicts (p0, Bank0) and must report 0 findings: {rep_fresh}"
    );

    // 3. Self-overwrite poisoning: FFMA R16, R16.reuse, R21, R23 (:Y:S06) -> FFMA R26, R16, ...
    let self_ow = "\
.entry self_ow
    .reg R0-R31
    .param u64 out
    [B------:R-:W-:Y:S06] FFMA R16, R16.reuse, R21, R23 ;
    [B------:R-:W-:Y:S01] FFMA R26, R16, R18, R20 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ins_self = parse_sass_file_str_strict(self_ow).unwrap().kernels[0].instructions.clone();
    let rep_self = legality::report("self_ow", &ins_self, None, &dt103);
    let f_self = &rep_self["rfc_zero_write_snoop"]["findings"].as_array().unwrap()[0];
    assert_eq!(f_self["severity"].as_str(), Some("error"));
    assert_eq!(f_self["self_overwrite"].as_bool(), Some(true));
    assert_eq!(f_self["flagged"].as_u64(), Some(0));
    assert_eq!(f_self["writer"].as_u64(), Some(0));

    // 4. hi[45] == 0 (:-:S08) flushes all 6 RFC entries even at W=1 -> 0 findings!
    let hi45_flush = "\
.entry hi45_flush
    .reg R0-R31
    .param u64 out
    [B------:R-:W-:Y:S01] FFMA R22, R16.reuse, R18, R20 ;
    [B------:R-:W-:-:S08] FADD R16, R21, R23 ;
    [B------:R-:W-:Y:S01] FFMA R26, R16, R18, R20 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ins_flush = parse_sass_file_str_strict(hi45_flush).unwrap().kernels[0].instructions.clone();
    let rep_flush = legality::report("hi45_flush", &ins_flush, None, &dt120);
    assert!(
        rep_flush.get("rfc_zero_write_snoop").is_none(),
        "hi[45]==0 must flush RFC cleanly: {rep_flush}"
    );

    // 5. S05 (< 6) -> 0 errors, 1 warn (masked by RAW forwarding).
    let s05_warn = "\
.entry s05_warn
    .reg R0-R31
    .param u64 out
    [B------:R-:W-:Y:S01] FFMA R22, R16.reuse, R18, R20 ;
    [B------:R-:W-:Y:S05] FADD R16, R21, R23 ;
    [B------:R-:W-:Y:S01] FFMA R26, R16, R18, R20 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ins_w = parse_sass_file_str_strict(s05_warn).unwrap().kernels[0].instructions.clone();
    let rep_w = legality::report("s05_warn", &ins_w, None, &dt120);
    let rfc_w = rep_w.get("rfc_zero_write_snoop").expect("expected S05 warn");
    assert_eq!(rfc_w["errors"].as_u64(), Some(0));
    assert_eq!(rfc_w["warnings"].as_u64(), Some(1));
    assert_eq!(rfc_w["findings"][0]["severity"].as_str(), Some("warn"));
}

#[test]
fn cr20_proxy_fence_alias_sts_async_sttm_hoist_ffma2_wall_and_imad_wide_linters() {
    let dt120 = DepLatTable::from_spec("sm120", 120).unwrap();
    let dt103 = DepLatTable::from_spec("sm103a", 103).unwrap();

    // 1. fence.proxy.alias expansion: LDCU c[0x0][0x2d8] + MEMBAR.SC.SYS + CCTL.IVALL
    let alias_src = "\
.entry alias_fence
    .reg R0-R15
    .param u64 out
    [B------:R-:W-:Y:S01] LDCU UR10, c[0x0][0x2d8] ;
    [B------:R-:W-:Y:S01] MEMBAR.SC.SYS ;
    [B------:R-:W-:Y:S01] CCTL.IVALL ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ins_alias = parse_sass_file_str_strict(alias_src).unwrap().kernels[0].instructions.clone();
    let rep_alias = legality::report("alias_fence", &ins_alias, None, &dt103);
    assert!(
        !rep_alias["proxy_fence_audit"]["fence_proxy_alias_expansion"]
            .as_array()
            .unwrap_or(&vec![])
            .is_empty(),
        "expected fence_proxy_alias_expansion finding: {rep_alias}"
    );

    // 2. STS.128 -> MEMBAR.{ALL,SC}.CTA -> UTMASTG / UTCHMMA MUST flag sts_to_async_missing_fence_s;
    //    inserting FENCE.VIEW.ASYNC.S clears it to 0!
    for (membar, consumer) in [
        ("MEMBAR.ALL.CTA ;", "UTMASTG.1D [UR4], [UR6] ;"),
        ("MEMBAR.SC.CTA ;", "UTCHMMA.16x256x16.F32.BF16 tmem[UR4], gdesc[UR6], gdesc[UR8], idesc[UR10], UP0 ;"),
    ] {
        let bad = format!(
            ".entry sts_bad\n    .reg R0-R15\n    .param u64 out\n    [B------:R-:W-:Y:S01] STS.128 [R4], R8 ;\n    [B------:R-:W-:Y:S01] {membar}\n    [B------:R-:W-:Y:S01] {consumer}\n    [B------:R-:W-:-:S05] EXIT ;\n.endentry\n"
        );
        let ins_bad = parse_sass_file_str_strict(&bad).unwrap().kernels[0].instructions.clone();
        let rep_bad = legality::report("sts_bad", &ins_bad, None, &dt103);
        assert_eq!(
            rep_bad["proxy_fence_audit"]["sts_to_async_missing_fence_s"]
                .as_array()
                .map(|a| a.len()),
            Some(1),
            "{membar} must NOT clear sts_to_async_missing_fence_s: {rep_bad}"
        );

        let good = format!(
            ".entry sts_good\n    .reg R0-R15\n    .param u64 out\n    [B------:R-:W-:Y:S01] STS.128 [R4], R8 ;\n    [B------:R-:W-:Y:S01] FENCE.VIEW.ASYNC.S ;\n    [B------:R-:W-:Y:S01] {membar}\n    [B------:R-:W-:Y:S01] {consumer}\n    [B------:R-:W-:-:S05] EXIT ;\n.endentry\n"
        );
        let ins_good = parse_sass_file_str_strict(&good).unwrap().kernels[0].instructions.clone();
        let rep_good = legality::report("sts_good", &ins_good, None, &dt103);
        assert!(
            rep_good.get("proxy_fence_audit").is_none(),
            "FENCE.VIEW.ASYNC.S must clear sts_to_async_missing_fence_s: {rep_good}"
        );
    }

    // 3. sm_103a STTM -> SYNCS.ARRIVE -> STTM flags syncs_arrive_hoisted_above_sttm;
    //    moving SYNCS.ARRIVE after all STTMs with NOP clears it to 0!
    let hoist_bad = "\
.entry sttm_hoist_bad
    .reg R0-R31
    .param u64 out
    [B------:R-:W-:Y:S01] STTM.16dp32bit.x4 0x0, R8 ;
    [B------:R-:W-:Y:S01] SYNCS.ARRIVE.TRANS64.A1T0 RZ, [R7+URZ], RZ ;
    [B------:R-:W-:Y:S01] STTM.16dp32bit.x4 0x8, R16 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ins_hb = parse_sass_file_str_strict(hoist_bad).unwrap().kernels[0].instructions.clone();
    let rep_hb = legality::report("sttm_hoist_bad", &ins_hb, None, &dt103);
    assert_eq!(
        rep_hb["proxy_fence_audit"]["syncs_arrive_hoisted_above_sttm"]
            .as_array()
            .map(|a| a.len()),
        Some(1),
        "hoisted SYNCS.ARRIVE above STTM must flag: {rep_hb}"
    );

    let hoist_ok = "\
.entry sttm_hoist_ok
    .reg R0-R31
    .param u64 out
    [B------:R-:W-:Y:S01] STTM.16dp32bit.x4 0x0, R8 ;
    [B------:R-:W-:Y:S01] STTM.16dp32bit.x4 0x8, R16 ;
    [B------:R-:W-:Y:S01] NOP ;
    [B------:R-:W-:Y:S01] SYNCS.ARRIVE.TRANS64.A1T0 RZ, [R7+URZ], RZ ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ins_ho = parse_sass_file_str_strict(hoist_ok).unwrap().kernels[0].instructions.clone();
    let rep_ho = legality::report("sttm_hoist_ok", &ins_ho, None, &dt103);
    assert!(
        rep_ho.get("proxy_fence_audit").is_none(),
        "properly ordered STTM -> NOP -> SYNCS.ARRIVE must report 0 findings: {rep_ho}"
    );

    // 4. UTMALDG -> UTMACMDFLUSH within 12 insns flags utmacmdflush_behind_inflight_tma
    let tma_flush = "\
.entry tma_flush
    .reg R0-R15
    .param u64 out
    [B------:R-:W-:Y:S01] UTMALDG.1D [UR4], [UR6] ;
    [B------:R-:W-:Y:S01] UTMACMDFLUSH ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ins_tf = parse_sass_file_str_strict(tma_flush).unwrap().kernels[0].instructions.clone();
    let rep_tf = legality::report("tma_flush", &ins_tf, None, &dt120);
    assert_eq!(
        rep_tf["proxy_fence_audit"]["utmacmdflush_behind_inflight_tma"]
            .as_array()
            .map(|a| a.len()),
        Some(1),
        "UTMACMDFLUSH behind in-flight UTMALDG must flag: {rep_tf}"
    );

    // 5. FFMA2 6-read port wall (sm_103a) & IMAD.WIDE.U32 same-parity (incl. 0 src2 dedup!)
    let wide_src = "\
.entry wide_walls
    .reg R0-R31
    .param u64 out
    [B------:R-:W-:Y:S01] FFMA2 R16, R20, R24, R28 ;
    [B------:R-:W-:Y:S01] FFMA2 R16, R20.reuse, R24, R28 ;
    [B------:R-:W-:Y:S01] IMAD.WIDE.U32 R8, R24, R20, R24 ;
    [B------:R-:W-:Y:S01] IMAD.WIDE.U32 R8, R25, R21, R24 ;
    [B------:R-:W-:Y:S01] IMAD.WIDE.U32 R8, R16, R17, R24 ;
    [B------:R-:W-:Y:S01] IMAD.WIDE.U32 R8, R16, R16, R24 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ins_w = parse_sass_file_str_strict(wide_src).unwrap().kernels[0].instructions.clone();
    let rep_w103 = legality::report("wide_walls", &ins_w, None, &dt103);
    let ffma2_hits: Vec<u64> = rep_w103["ffma2_six_read_port_wall"]
        .as_array()
        .expect("ffma2_six_read_port_wall")
        .iter()
        .filter_map(|x| x["at"].as_u64())
        .collect();
    assert_eq!(ffma2_hits, vec![0], "only FFMA2 without .reuse/UR/dup hits 3.0c wall");
    let imad_hits: Vec<u64> = rep_w103["imad_wide_same_parity"]
        .as_array()
        .expect("imad_wide_same_parity")
        .iter()
        .filter_map(|x| x["at"].as_u64())
        .collect();
    assert_eq!(imad_hits, vec![2, 3], "ovl_lo (24,20,24) and ovl_hi (25,21,24) must BOTH flag (0 src2 dedup); EO & dup must not");
    let rep_w120 = legality::report("wide_walls", &ins_w, None, &dt120);
    assert!(rep_w120.get("ffma2_six_read_port_wall").is_none(), "ffma2 wall is sm_103a only");
    assert_eq!(rep_w120["imad_wide_same_parity"].as_array().map(|a| a.len()), Some(2));
}

#[test]
fn cr20_scalar_rf_bank_overlap_ffma2_wall_and_imad_wide_no_src2_dedup() {
    let p = |s: &str, y: bool| {
        let mut ins = parse_sass(s, 0).unwrap();
        ins.ctrl.yield_flag = y;
        ins
    };

    // 1. scalar_rf_bank_conflict_cy: FFMA EEE standalone = 3.0, after FFMA OOO = 2.5,
    //    FADD EE standalone = 2.0, after FADD OO = 1.0, and .reuse RFC bypass.
    let ffma_eee = p("FFMA R2, R4, R6, R8", true);
    let ffma_ooo = p("FFMA R3, R5, R7, R9", true);
    let fadd_ee = p("FADD R2, R4, R6", true);
    let fadd_oo = p("FADD R3, R5, R7", true);
    assert!((scalar_rf_bank_conflict_cy(None, &ffma_eee) - 3.0).abs() < 1e-9);
    assert!((scalar_rf_bank_conflict_cy(Some(&ffma_ooo), &ffma_eee) - 2.5).abs() < 1e-9);
    assert!((scalar_rf_bank_conflict_cy(None, &fadd_ee) - 2.0).abs() < 1e-9);
    assert!((scalar_rf_bank_conflict_cy(Some(&fadd_oo), &fadd_ee) - 1.0).abs() < 1e-9);
    let prev_reuse = p("FFMA R10, R4.reuse, R6, R8", true);
    assert!((scalar_rf_bank_conflict_cy(Some(&prev_reuse), &ffma_eee) - 2.0).abs() < 1e-9);

    // 2. b300_ffma2_port_wall_cy: 3 distinct GPRs -> 3.0; .reuse+Y=1 -> 2.0; .reuse+Y=0 -> 3.0; UR/dup -> 2.0.
    assert!((b300_ffma2_port_wall_cy(&p("FFMA2 R16, R20, R24, R28", true)) - 3.0).abs() < 1e-9);
    assert!((b300_ffma2_port_wall_cy(&p("FFMA2 R16, R20.reuse, R24, R28", true)) - 2.0).abs() < 1e-9);
    assert!((b300_ffma2_port_wall_cy(&p("FFMA2 R16, R20.reuse, R24, R28", false)) - 3.0).abs() < 1e-9);
    assert!((b300_ffma2_port_wall_cy(&p("FFMA2 R16, R20, UR10, R28", true)) - 2.0).abs() < 1e-9);
    assert!((b300_ffma2_port_wall_cy(&p("FFMA2 R16, R20, R20, R28", true)) - 2.0).abs() < 1e-9);

    // 3. imad_wide_same_parity_cy: EO=4.0, EE=5.0, dup=4.0, ovl_lo/ovl_hi=5.0 (0 src2 dedup!),
    //    .reuse+Y=1=4.0, alt_EE_OO=4.0.
    let imad_eo = p("IMAD.WIDE.U32 R8, R16, R17, R24", true);
    let imad_ee = p("IMAD.WIDE.U32 R8, R16, R20, R24", true);
    let imad_oo = p("IMAD.WIDE.U32 R8, R17, R21, R24", true);
    let imad_dup = p("IMAD.WIDE.U32 R8, R16, R16, R24", true);
    let imad_ovl_lo = p("IMAD.WIDE.U32 R8, R24, R20, R24", true);
    let imad_ovl_hi = p("IMAD.WIDE.U32 R8, R25, R21, R24", true);
    let imad_reuse = p("IMAD.WIDE.U32 R8, R16.reuse, R20, R24", true);
    let imad_reuse_y0 = p("IMAD.WIDE.U32 R8, R16.reuse, R20, R24", false);
    assert!((imad_wide_same_parity_cy(None, &imad_eo) - 4.0).abs() < 1e-9);
    assert!((imad_wide_same_parity_cy(None, &imad_ee) - 5.0).abs() < 1e-9);
    assert!((imad_wide_same_parity_cy(None, &imad_dup) - 4.0).abs() < 1e-9);
    assert!((imad_wide_same_parity_cy(None, &imad_ovl_lo) - 5.0).abs() < 1e-9);
    assert!((imad_wide_same_parity_cy(None, &imad_ovl_hi) - 5.0).abs() < 1e-9);
    assert!((imad_wide_same_parity_cy(None, &imad_reuse) - 4.0).abs() < 1e-9);
    assert!((imad_wide_same_parity_cy(None, &imad_reuse_y0) - 5.0).abs() < 1e-9);
    assert!((imad_wide_same_parity_cy(Some(&imad_oo), &imad_ee) - 4.0).abs() < 1e-9);
    assert!((imad_wide_same_parity_cy(Some(&imad_ee), &imad_ee) - 5.0).abs() < 1e-9);
}

#[test]
fn cr20_opt_in_energy_hints_and_zero_default_regression() {
    // 1. Verify cost_sm103a.json & cost_sm120.json carry certified energy_pj_iso_dyn & energy_pj_total_tdp.
    let raw103: Value = serde_json::from_str(&std::fs::read_to_string(COST103_PATH).unwrap()).unwrap();
    let raw120: Value = serde_json::from_str(&std::fs::read_to_string(COST120_PATH).unwrap()).unwrap();
    let b300_udp = raw103["energy_pj_iso_dyn"]["UDP_UIADD3_warp"].as_f64().unwrap();
    let b300_iadd = raw103["energy_pj_iso_dyn"]["IADD3_warp"].as_f64().unwrap();
    assert!(b300_udp * 12.0 < b300_iadd, "B300 UDP must be >12x lower warp dyn energy than IADD3");
    let stg_xdie = raw103["energy_pj_iso_dyn"]["L2_STG_XDIE_NVHBI_byte"].as_f64().unwrap();
    let stg_loc = raw103["energy_pj_iso_dyn"]["L2_STG_LOCAL_byte"].as_f64().unwrap();
    assert!(stg_xdie > 2.5 * stg_loc, "B300 cross-die STG NV-HBI must be >2.5x local");
    let ldg_xdie = raw103["energy_pj_iso_dyn"]["L2_LDG_XDIE_PEER_SHADOW_byte"].as_f64().unwrap();
    let ldg_loc = raw103["energy_pj_iso_dyn"]["L2_LDG_LOCAL_byte"].as_f64().unwrap();
    assert!((ldg_xdie - ldg_loc).abs() < 1.0, "clean LDG peer-L2 shadow cache ~= local");
    let sm120_ffma = raw120["energy_pj_iso_dyn"]["FFMA_op_12sm"].as_f64().unwrap();
    let b300_ffma = raw103["energy_pj_iso_dyn"]["FFMA_op"].as_f64().unwrap();
    assert!(
        ((sm120_ffma - b300_ffma) / b300_ffma).abs() < 0.015,
        "uncapped iso-clock SM120 12-SM FFMA (11.68) must be within 1.5% of B300 FFMA (11.78)"
    );

    // 2. SchedConfig::from_json_value parses energy_hints: true and rejects unknown keys.
    let cfg_on = SchedConfig::from_json_value(&json!({"energy_hints": true}))
        .expect("SchedConfig must accept energy_hints: true");
    assert_eq!(cfg_on.env_value("CUBIT_ENERGY_HINTS").as_deref(), Some("1"));
    assert!(
        SchedConfig::from_json_value(&json!({"energy_hints": true, "bogus_energy_key": 1})).is_err(),
        "SchedConfig must reject unknown keys"
    );

    // 3. Default (energy_hints: None) emits ZERO energy_advisories; CUBIT_ENERGY_HINTS=1 emits
    //    UDP / shadow / CREDUX / HFMA2.BF16 / STS.64 vs STS.128 / MUFU.TANH advisories.
    let dt103 = DepLatTable::from_spec("sm103a", 103).unwrap();
    let dt120 = DepLatTable::from_spec("sm120", 120).unwrap();
    let b300_src = "\
.entry energy_b300
    .reg R0-R31
    .param u64 out
    [B------:R-:W-:Y:S01] UTCHMMA.16x256x16.F32.BF16 tmem[UR4], gdesc[UR6], gdesc[UR8], idesc[UR10], UP0 ;
    [B------:R-:W-:Y:S01] IMAD R4, R6, R8, R10 ;
    [B------:R-:W-:Y:S01] FFMA R12, R14, R16, R18 ;
    [B------:R-:W-:Y:S01] SHFL.BFLY PT, R20, R12, 0x1, 0x1f ;
    [B------:R-:W-:Y:S01] FMNMX R20, R20, R12, PT ;
    [B------:R-:W-:Y:S01] F2FP.BF16.E8.UNPACK_B R22, R24, R26 ;
    [B------:R-:W-:Y:S01] FFMA R22, R22, R14, R16 ;
    [B------:R-:W-:Y:S01] MUFU.EX2 R24, R22 ;
    [B------:R-:W-:Y:S01] MUFU.RCP R24, R24 ;
    [B------:R-:W-:Y:S01] STS.128 [R4+0x0], R8 ;
    [B------:R-:W-:Y:S01] STS.128 [R4+0x10], R8 ;
    [B------:R-:W-:Y:S01] STS.128 [R4+0x20], R8 ;
    [B------:R-:W-:Y:S01] STS.128 [R4+0x30], R8 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ins_b300 = parse_sass_file_str_strict(b300_src).unwrap().kernels[0].instructions.clone();
    let cfg_off = SchedConfig::default();
    let rep_off = sched_config::with_config(&cfg_off, || {
        legality::report("energy_b300", &ins_b300, None, &dt103)
    });
    assert!(
        rep_off.get("energy_advisories").is_none(),
        "default path (energy_hints OFF) must emit ZERO energy_advisories: {rep_off}"
    );
    let rep_on = sched_config::with_config(&cfg_on, || {
        legality::report("energy_b300", &ins_b300, None, &dt103)
    });
    let advs = rep_on["energy_advisories"]
        .as_array()
        .unwrap_or_else(|| panic!("CUBIT_ENERGY_HINTS=1 must surface energy_advisories: {rep_on}"));
    let kinds: BTreeSet<&str> = advs.iter().filter_map(|a| a["kind"].as_str()).collect();
    for want in [
        "udp_address_offload",
        "shadow_power_theft",
        "credux_warp_reduction",
        "hfma2_bf16_fusion",
        "sts_width_energy_choice",
        "mufu_tanh_silu",
    ] {
        assert!(kinds.contains(want), "missing B300 energy advisory `{want}` in {kinds:?}");
    }

    // SM120 shadow MUFU.TANH under HMMA + STS.64 burst -> STS.128 recommendation
    let sm120_src = "\
.entry energy_sm120
    .reg R0-R31
    .param u64 out
    [B------:R-:W-:Y:S01] HMMA.16816.F32.BF16 R16, R4, R8, R16 ;
    [B------:R-:W-:Y:S01] MUFU.TANH R12, R14 ;
    [B------:R-:W-:Y:S01] STS.64 [R4+0x0], R8 ;
    [B------:R-:W-:Y:S01] STS.64 [R4+0x8], R8 ;
    [B------:R-:W-:Y:S01] STS.64 [R4+0x10], R8 ;
    [B------:R-:W-:Y:S01] STS.64 [R4+0x18], R8 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ins_120 = parse_sass_file_str_strict(sm120_src).unwrap().kernels[0].instructions.clone();
    let rep_120_on = sched_config::with_config(&cfg_on, || {
        legality::report("energy_sm120", &ins_120, None, &dt120)
    });
    let kinds120: BTreeSet<&str> = rep_120_on["energy_advisories"]
        .as_array()
        .expect("sm120 energy_advisories")
        .iter()
        .filter_map(|a| a["kind"].as_str())
        .collect();
    assert!(kinds120.contains("shadow_power_theft"), "SM120 HMMA + MUFU.TANH shadow theft: {kinds120:?}");
    assert!(kinds120.contains("sts_width_energy_choice"), "SM120 STS.64 -> STS.128 choice: {kinds120:?}");

    // 4. Tier2CostHints::energy_hint_pj ordering (UDP << CREDUX < REDUX < MUFU.TANH < IADD3 < FFMA2).
    let h103 = Tier2CostHints::sm103a();
    let h120 = Tier2CostHints::sm120();
    let e_udp = h103.energy_hint_pj(&parse_sass("UIADD3 UR8, UPT, UPT, UR4, UR6, UR7", 0).unwrap()).unwrap();
    let e_credux = h103.energy_hint_pj(&parse_sass("CREDUX.MAX.F32 UR4, R8", 0).unwrap()).unwrap();
    let e_redux = h103.energy_hint_pj(&parse_sass("REDUX.SUM.S32 UR4, R8", 0).unwrap()).unwrap();
    let e_tanh = h103.energy_hint_pj(&parse_sass("MUFU.TANH R4, R8", 0).unwrap()).unwrap();
    let e_iadd = h103.energy_hint_pj(&parse_sass("IADD3 R4, R6, R8, RZ", 0).unwrap()).unwrap();
    let e_ffma2 = h103.energy_hint_pj(&parse_sass("FFMA2 R16, R20, R24, R28", 0).unwrap()).unwrap();
    assert!(e_udp < e_credux && e_credux < e_redux && e_redux < e_tanh && e_tanh < e_iadd && e_iadd < e_ffma2,
        "unexpected B300 per-warp pJ ordering: udp={e_udp}, credux={e_credux}, redux={e_redux}, tanh={e_tanh}, iadd={e_iadd}, ffma2={e_ffma2}");
    let e120_udp = h120.energy_hint_pj(&parse_sass("UIADD3 UR8, UPT, UPT, UR4, UR6, UR7", 0).unwrap()).unwrap();
    let e120_ffma = h120.energy_hint_pj(&parse_sass("FFMA R4, R6, R8, R10", 0).unwrap()).unwrap();
    assert!(e120_udp < e120_ffma, "SM120 UDP ({e120_udp}) must be cheaper than vector FFMA ({e120_ffma})");
}
