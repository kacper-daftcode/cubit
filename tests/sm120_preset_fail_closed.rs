//! Fail-closed guard for `CUBIT_SM120_PRESET=1` / `"beat"` (`A126`):
//!
//! Prevents `-r42`-style silent preset fallback where requesting `CUBIT_SM120_PRESET=1` without
//! BOTH `CUBIT_SYNC_CLASSES=1` and `CUBIT_WAIT_POLICY=1` silently evaluated `sm120_preset_active`
//! to `false` instead of refusing loudly.
//!
//! Verifies CLI (`cubit asm` & `cubit asm-text`), library (`sb_dealias::preset_request`,
//! `SchedConfig::from_json_value`, `pipeline::assemble_directive_to_bytes`,
//! `pipeline::legality_report_for_sass`, `cubit::assemble`) refusal for all 3 missing-prerequisite
//! combinations and PASS when all three flags are `1` or when `CUBIT_SM120_PRESET` is `0`/unset.

use cubit::decoder::DecodeIndex;
use cubit::pipeline::{assemble_directive_to_bytes, legality_report_for_sass, AsmOptions};
use cubit::sched_config::{with_config, SchedConfig};
use cubit::IsaTable;
use serde_json::json;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);

const TB120: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");

const SAMPLE_KERNEL: &str = "\
.entry sm120_preset_guard_k
    .reg R0-R31
    .param ptr out offset=0x0
    LDCU.64 UR4, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDG.E R8, desc[UR4][R2.64] ;
    IADD3 R10, PT, PT, R8, 0x1, RZ ;
    STG.E desc[UR4][R2.64], R10 ;
    EXIT ;
.endentry
";

const RAW_SASS: &str = "MOV R2, 0x1 ; IADD3 R3, PT, PT, R2, 0x2, RZ ; EXIT ;";

const REQUIRED_MSG: &str =
    "CUBIT_SM120_PRESET=1 requires CUBIT_SYNC_CLASSES=1 and CUBIT_WAIT_POLICY=1";

fn run_cubit_asm(env: &[(&str, &str)], tag: &str) -> (bool, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm120_preset_fc_{}_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst),
        tag
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let out = dir.join("k.cubin");
    std::fs::write(&src, SAMPLE_KERNEL).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", "-t", TB120, src.to_str().unwrap(), "-o", out.to_str().unwrap()])
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit asm");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
    (o.status.success(), log)
}

fn run_cubit_asm_text(env: &[(&str, &str)]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm-text", "-t", TB120, RAW_SASS])
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit asm-text");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    (o.status.success(), log)
}

type EnvList<'a> = &'a [(&'a str, &'a str)];

#[test]
fn sm120_preset_cli_refuses_missing_sync_classes_or_wait_policy() {
    // All 3 missing-prerequisite combinations (+ explicit `=0` & `beat`) MUST fail closed!
    let bad_cases: &[(&str, EnvList<'_>, &str)] = &[
        (
            "preset_alone",
            &[("CUBIT_SM120_PRESET", "1")],
            REQUIRED_MSG,
        ),
        (
            "preset_sync_without_wait_policy",
            &[
                ("CUBIT_SYNC_CLASSES", "1"),
                ("CUBIT_SCHED2", "1"),
                ("CUBIT_SCHED2_LAT", "sm120"),
                ("CUBIT_SCHED2_MEMSTALL", "table"),
                ("CUBIT_SCHED2_LOWER", "1"),
                ("CUBIT_SM120_PRESET", "1"),
            ],
            REQUIRED_MSG,
        ),
        (
            "preset_wait_policy_without_sync_classes",
            &[
                ("CUBIT_WAIT_POLICY", "1"),
                ("CUBIT_SM120_PRESET", "1"),
            ],
            REQUIRED_MSG,
        ),
        (
            "preset_with_explicit_wait_policy_zero",
            &[
                ("CUBIT_SYNC_CLASSES", "1"),
                ("CUBIT_WAIT_POLICY", "0"),
                ("CUBIT_SM120_PRESET", "1"),
            ],
            REQUIRED_MSG,
        ),
        (
            "preset_beat_without_wait_policy",
            &[
                ("CUBIT_SYNC_CLASSES", "1"),
                ("CUBIT_SM120_PRESET", "beat"),
            ],
            "CUBIT_SM120_PRESET=beat requires CUBIT_SYNC_CLASSES=1 and CUBIT_WAIT_POLICY=1",
        ),
    ];

    for (tag, env, expect_msg) in bad_cases {
        let (ok, log) = run_cubit_asm(env, tag);
        assert!(
            !ok,
            "[{tag}] `cubit asm` MUST fail closed when prerequisites are missing:\n{log}"
        );
        assert!(
            log.contains(expect_msg),
            "[{tag}] refusal must contain `{expect_msg}`, got:\n{log}"
        );

        let (ok_txt, log_txt) = run_cubit_asm_text(env);
        assert!(
            !ok_txt,
            "[{tag}] `cubit asm-text` MUST fail closed when prerequisites are missing:\n{log_txt}"
        );
        assert!(
            log_txt.contains(expect_msg),
            "[{tag}] `asm-text` refusal must contain `{expect_msg}`, got:\n{log_txt}"
        );
    }

    // Valid combinations MUST succeed cleanly.
    let good_cases: &[(&str, EnvList<'_>)] = &[
        (
            "all_three_eq1",
            &[
                ("CUBIT_SYNC_CLASSES", "1"),
                ("CUBIT_WAIT_POLICY", "1"),
                ("CUBIT_SM120_PRESET", "1"),
            ],
        ),
        (
            "all_three_beat",
            &[
                ("CUBIT_SYNC_CLASSES", "1"),
                ("CUBIT_WAIT_POLICY", "1"),
                ("CUBIT_SM120_PRESET", "beat"),
            ],
        ),
        ("preset_zero_alone", &[("CUBIT_SM120_PRESET", "0")]),
        ("preset_empty_alone", &[("CUBIT_SM120_PRESET", "")]),
        ("preset_unset", &[]),
    ];

    for (tag, env) in good_cases {
        let (ok, log) = run_cubit_asm(env, tag);
        assert!(ok, "[{tag}] valid config must succeed:\n{log}");
        let (ok_txt, log_txt) = run_cubit_asm_text(env);
        assert!(ok_txt, "[{tag}] valid `asm-text` config must succeed:\n{log_txt}");
    }
}

#[test]
fn sm120_preset_library_and_json_config_fail_closed() {
    let table = IsaTable::load(Path::new(TB120)).expect("load sm120 table");
    let index = DecodeIndex::build(&table);

    let bad_configs = [
        (
            "preset_alone",
            SchedConfig {
                sm120_preset: Some("1".into()),
                ..Default::default()
            },
            json!({"sm120_preset": "1"}),
        ),
        (
            "preset_bool_alone",
            SchedConfig {
                sm120_preset: Some("1".into()),
                ..Default::default()
            },
            json!({"sm120_preset": true}),
        ),
        (
            "preset_sync_no_wait",
            SchedConfig {
                sync_classes: Some(true),
                sm120_preset: Some("1".into()),
                ..Default::default()
            },
            json!({"sync_classes": true, "sm120_preset": "1"}),
        ),
        (
            "preset_wait_no_sync",
            SchedConfig {
                wait_policy: Some(true),
                sm120_preset: Some("1".into()),
                ..Default::default()
            },
            json!({"wait_policy": true, "sm120_preset": true}),
        ),
    ];

    let opts = AsmOptions {
        template_bytes: None,
        eiattr_bytes: None,
        only_kernel: None,
        mercury_stub: None,
        allow_regcount_change: false,
        allow_stale_metadata: false,
        relocate_metadata: false,
        driver_abi: 13,
        verbose: false,
        output_label: None,
    };

    for (tag, cfg, jv) in &bad_configs {
        // 1. JSON deserialization (`SchedConfig::from_json_value` — also backs PyO3 `parse_py_config`)
        let jerr = SchedConfig::from_json_value(jv)
            .expect_err(&format!("[{tag}] from_json_value must refuse missing prerequisites"));
        let jmsg = format!("{jerr:#}");
        assert!(
            jmsg.contains(REQUIRED_MSG),
            "[{tag}] from_json_value error must name requirement, got: {jmsg}"
        );

        // 2. Direct `with_config` calls across `preset_request`, `assemble_directive_to_bytes`,
        //    `legality_report_for_sass`, and `cubit::assemble`.
        with_config(cfg, || {
            let perr = cubit::sb_dealias::preset_request()
                .expect_err(&format!("[{tag}] preset_request must fail closed"));
            assert!(perr.contains(REQUIRED_MSG), "[{tag}] preset_request err: {perr}");

            let aerr = assemble_directive_to_bytes(&table, SAMPLE_KERNEL, &opts)
                .expect_err(&format!("[{tag}] assemble_directive_to_bytes must fail closed"));
            assert!(
                format!("{aerr:#}").contains(REQUIRED_MSG),
                "[{tag}] assemble_directive_to_bytes err: {aerr:#}"
            );

            let lerr = legality_report_for_sass(&table, &index, SAMPLE_KERNEL, None)
                .expect_err(&format!("[{tag}] legality_report_for_sass must fail closed"));
            assert!(
                format!("{lerr:#}").contains(REQUIRED_MSG),
                "[{tag}] legality_report_for_sass err: {lerr:#}"
            );

            let rerr = cubit::assemble(RAW_SASS, 0, &table)
                .expect_err(&format!("[{tag}] cubit::assemble must fail closed"));
            assert!(
                format!("{rerr:#}").contains(REQUIRED_MSG),
                "[{tag}] cubit::assemble err: {rerr:#}"
            );
        });
    }

    // Valid configs pass across every library and JSON entry point.
    let good_json = [
        json!({"sync_classes": true, "wait_policy": true, "sm120_preset": "1"}),
        json!({"sync_classes": true, "wait_policy": true, "sm120_preset": true}),
        json!({"sync_classes": true, "wait_policy": true, "sm120_preset": "beat"}),
        json!({"sm120_preset": "0"}),
        json!({"sm120_preset": false}),
        json!({}),
    ];
    for jv in &good_json {
        let cfg = SchedConfig::from_json_value(jv)
            .unwrap_or_else(|e| panic!("valid config {jv} rejected: {e:#}"));
        with_config(&cfg, || {
            let req = cubit::sb_dealias::preset_request().expect("valid preset_request");
            let expected_on = matches!(cfg.sm120_preset.as_deref(), Some("1" | "beat"));
            assert_eq!(req, expected_on, "preset_request for {jv}");
            assemble_directive_to_bytes(&table, SAMPLE_KERNEL, &opts)
                .unwrap_or_else(|e| panic!("assemble_directive_to_bytes failed for {jv}: {e:#}"));
            cubit::assemble(RAW_SASS, 0, &table)
                .unwrap_or_else(|e| panic!("cubit::assemble failed for {jv}: {e:#}"));
        });
    }
}
