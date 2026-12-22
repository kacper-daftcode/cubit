"""Integration tests for the cubit PyO3 v2 in-memory API and SchedConfig isolation."""

from __future__ import annotations

import concurrent.futures
import hashlib
import os
import subprocess
from pathlib import Path

import pytest

import cubit

CUBIT_ROOT = Path(__file__).resolve().parents[1]
CUBIT_BIN = CUBIT_ROOT / "target" / "release" / "cubit"
TABLE_SM120 = CUBIT_ROOT / "tables" / "sm120.json.gz"

SM120_CUBINS = [
    Path("/root/workspace/btcpuzzle-cubit/trackA_5090/kernel_sm120_stage10_5090.cubin"),
    Path("/root/workspace/btcpuzzle-cubit/build_rc/kernel_sm120.cubin"),
]

SM120_FROZEN_FIXTURE = CUBIT_ROOT / "tests" / "fixtures" / "store_paths" / "attention_v43b.frozen.sass"
SM103A_FROZEN_FIXTURE = CUBIT_ROOT / "tests" / "fixtures" / "sched" / "alloc_c1_n128.sm103a.frozen.sass"
SM120_UNFROZEN_FIXTURE = CUBIT_ROOT / "tests" / "fixtures" / "dep_latency_corpus" / "moe_kstep.sass"


def _simple_sm120_unfrozen_sass(name: str = "vec_add") -> str:
    return (
        f".entry {name}\n"
        "    .reg R0-R15\n"
        "    .param ptr a offset=0x0\n"
        "    .param ptr b offset=0x8\n"
        "    .param u32 n offset=0x10\n"
        "    S2R R0, SR_TID.X ;\n"
        "    LDC R1, c[0x0][0x390] ;\n"
        "    ISETP.GE.U32.AND P0, PT, R0, R1, PT ;\n"
        "    @P0 EXIT ;\n"
        "    LDCU.64 UR4, c[0x0][0x358] ;\n"
        "    LDC.64 R2, c[0x0][0x380] ;\n"
        "    LDC.64 R4, c[0x0][0x388] ;\n"
        "    IMAD.WIDE.U32 R2, R0, 0x4, R2 ;\n"
        "    IMAD.WIDE.U32 R4, R0, 0x4, R4 ;\n"
        "    LDG.E R6, desc[UR4][R2.64] ;\n"
        "    IADD3 R6, PT, PT, R6, 0x1, RZ ;\n"
        "    STG.E desc[UR4][R4.64], R6 ;\n"
        "    EXIT ;\n"
        ".endentry\n"
    )


def _simple_sm103a_unfrozen_sass(name: str = "b300_add") -> str:
    return (
        f".entry {name}\n"
        "    .reg R0-R15\n"
        "    .param ptr out offset=0x0\n"
        "    S2R R0, SR_TID.X ;\n"
        "    LDCU.64 UR4, c[0x0][0x358] ;\n"
        "    LDC.64 R2, c[0x0][0x380] ;\n"
        "    IMAD.WIDE.U32 R2, R0, 0x4, R2 ;\n"
        "    IADD3 R4, PT, PT, R0, 0x7, RZ ;\n"
        "    STG.E desc[UR4][R2.64], R4 ;\n"
        "    EXIT ;\n"
        ".endentry\n"
    )


def _verify_cfg_invariants(k: dict) -> None:
    tail = k["tail"]
    n_insns = k["n_insns"]
    assert 0 <= tail <= n_insns
    blocks = k["blocks"]
    if tail == 0:
        assert blocks == []
        assert k["loops"] == []
        return
    assert blocks[0]["start"] == 0
    assert blocks[-1]["end"] == tail
    for idx, b in enumerate(blocks):
        assert b["id"] == idx
        assert b["start"] < b["end"]
        if idx > 0:
            assert blocks[idx - 1]["end"] == b["start"]
    # Symmetric succ/pred over block IDs
    for b in blocks:
        for s in b["succ"]:
            assert 0 <= s < len(blocks)
            assert b["id"] in blocks[s]["pred"]
        for p in b["pred"]:
            assert 0 <= p < len(blocks)
            assert b["id"] in blocks[p]["succ"]
    for lp in k["loops"]:
        assert 0 <= lp["header"] < tail
        assert lp["depth"] >= 1
        assert len(lp["backedges"]) >= 1
        for src, hdr in lp["backedges"]:
            assert hdr == lp["header"]
            assert src in lp["body_insns"]
        assert lp["header"] in lp["body_insns"]
        assert lp["body_insns"] == sorted(set(lp["body_insns"]))
        assert lp["start"] == lp["body_insns"][0]
        assert lp["end"] == lp["body_insns"][-1] + 1


# ─────────────────────── 1. cubin_arch + disassemble_frozen + asm_template ───────────────────────


@pytest.mark.parametrize("cubin_path", SM120_CUBINS, ids=lambda p: p.name)
def test_sm120_cubin_byte_exact_roundtrip(cubin_path: Path) -> None:
    if not cubin_path.is_file():
        pytest.skip(f"optional external cubin not present: {cubin_path}")
    cubit.select_table("sm120")

    orig_bytes = cubin_path.read_bytes()
    assert cubit.cubin_arch(orig_bytes) == "sm_120"

    # Full disassembly of all kernels
    kernels = cubit.disassemble_frozen(orig_bytes)
    assert len(kernels) >= 1
    for name, text in kernels.items():
        assert text.startswith(f".entry {name}\n")
        assert text.rstrip().endswith(".endentry")

    # Single-kernel filter must match the same entry verbatim
    first_name = next(iter(kernels))
    single = cubit.disassemble_frozen(orig_bytes, kernel=first_name)
    assert single == {first_name: kernels[first_name]}

    # Must match CLI `cubit disassemble --frozen --kernel <first_name>` byte-for-byte
    if CUBIT_BIN.is_file():
        cli = subprocess.run(
            [
                str(CUBIT_BIN),
                "disassemble",
                "-t",
                str(TABLE_SM120),
                "--frozen",
                "--kernel",
                first_name,
                str(cubin_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        assert single[first_name] == cli.stdout

    # Nonexistent kernel raises ValueError
    with pytest.raises(ValueError, match="not found"):
        cubit.disassemble_frozen(orig_bytes, kernel="__does_not_exist__")

    # Byte-for-byte round-trip via asm_template across ALL kernels
    combined_sass = "\n".join(kernels.values())
    rebuilt_bytes, meta = cubit.asm_template(combined_sass, orig_bytes)
    assert rebuilt_bytes == orig_bytes, f"round-trip diff on {cubin_path.name}"
    assert meta["arch"] == "sm_120"
    assert len(meta["kernels"]) == len(kernels)
    for km in meta["kernels"]:
        assert km["name"] in kernels
        assert km["n_insns"] > 0
        assert km["regcount"] > 0
        assert len(km["text_sha256"]) == 64
        int(km["text_sha256"], 16)  # valid lowercase hex


def test_cubin_arch_errors_and_arch_mismatch_guard() -> None:
    with pytest.raises(ValueError):
        cubit.cubin_arch(b"not an elf at all")
    with pytest.raises(ValueError):
        cubit.cubin_arch(b"\x7fELF" + b"\x00" * 60)

    # Disassembling an SM120 cubin while SM103a table is active must fail unless allow_arch_mismatch=True
    if SM120_CUBINS[1].is_file():
        sm120_bytes = SM120_CUBINS[1].read_bytes()
    else:
        cubit.select_table("sm120")
        sm120_bytes, _ = cubit.asm_standalone(_simple_sm120_unfrozen_sass("arch_guard_k"))
    cubit.select_table("sm103a")
    try:
        with pytest.raises(ValueError, match="arch mismatch"):
            cubit.disassemble_frozen(sm120_bytes)
        # With allow_arch_mismatch=True it runs without raising on arch check
        forced = cubit.disassemble_frozen(sm120_bytes, allow_arch_mismatch=True)
        assert len(forced) >= 1
    finally:
        cubit.select_table("sm120")


# ─────────────────────── 2. asm_standalone on SM120 and SM103a ───────────────────────


def test_asm_standalone_sm120_and_sm103a() -> None:
    # SM120 standalone
    cubit.select_table("sm120")
    sm120_sass = _simple_sm120_unfrozen_sass("sm120_standalone")
    cubin120, meta120 = cubit.asm_standalone(sm120_sass)
    assert cubit.cubin_arch(cubin120) == "sm_120"
    assert meta120["arch"] == "sm_120"
    assert len(meta120["kernels"]) == 1
    k120 = meta120["kernels"][0]
    assert k120["name"] == "sm120_standalone"
    assert k120["n_insns"] >= 12
    assert k120["regcount"] > 0
    assert len(k120["text_sha256"]) == 64

    # Round-trip the standalone SM120 cubin through disassemble_frozen -> asm_template
    frozen120 = cubit.disassemble_frozen(cubin120)
    assert list(frozen120.keys()) == ["sm120_standalone"]
    rt120, rt_meta = cubit.asm_template(frozen120["sm120_standalone"], cubin120, kernel="sm120_standalone")
    assert rt120 == cubin120
    assert rt_meta["kernels"][0]["text_sha256"] == k120["text_sha256"]
    # Verify text_sha256 matches actual raw encoded bytes from cubit.asm()
    raw_insns = "\n".join(
        line.strip()
        for line in frozen120["sm120_standalone"].splitlines()
        if line.strip().startswith("[B") or line.strip().startswith("L_")
    )
    raw_bytes, raw_cnt = cubit.asm(raw_insns)
    assert raw_cnt == k120["n_insns"]
    assert hashlib.sha256(raw_bytes).hexdigest() == k120["text_sha256"]

    # driver_abi=12 produces valid SM120 cubin with CUDA-12 OSABI (0x33)
    cubin120_abi12, _ = cubit.asm_standalone(sm120_sass, driver_abi=12)
    assert cubin120_abi12[7] == 0x33
    assert cubit.cubin_arch(cubin120_abi12) == "sm_120"

    with pytest.raises(ValueError, match="driver-abi"):
        cubit.asm_standalone(sm120_sass, driver_abi=11)

    # SM103a standalone (both frozen fixture and unfrozen directive SASS)
    cubit.select_table("sm103a")
    try:
        frozen_b300_src = SM103A_FROZEN_FIXTURE.read_text()
        cubin103_f, meta103_f = cubit.asm_standalone(frozen_b300_src)
        assert cubit.cubin_arch(cubin103_f) == "sm_103a"
        assert meta103_f["arch"] == "sm_103a"
        assert meta103_f["kernels"][0]["name"] == "_Z14kalloc_c1_n128Py"
        assert meta103_f["kernels"][0]["n_insns"] == 56

        unfrozen_b300_src = _simple_sm103a_unfrozen_sass("b300_standalone")
        cubin103_u, meta103_u = cubit.asm_standalone(
            unfrozen_b300_src,
            config={
                "sync_classes": True,
                "wait_policy": True,
                "sched2": True,
                "sched2_lat": "sm103a",
            },
        )
        assert cubit.cubin_arch(cubin103_u) == "sm_103a"
        assert meta103_u["arch"] == "sm_103a"
        assert meta103_u["kernels"][0]["name"] == "b300_standalone"
        assert meta103_u["kernels"][0]["n_insns"] >= 6
    finally:
        cubit.select_table("sm120")


# ─────────────────────── 3. SchedConfig validation & parallel thread safety ───────────────────────


def test_sched_config_validation_and_env_isolation() -> None:
    cubit.select_table("sm120")
    sass = _simple_sm120_unfrozen_sass("cfg_test")

    # Reject unknown keys fail-closed
    with pytest.raises(ValueError, match="unknown_knob_xyz"):
        cubit.asm_standalone(sass, config={"sync_classes": True, "unknown_knob_xyz": 1})

    with pytest.raises(ValueError, match="bogus_key"):
        cubit.legality_report(sass, config={"bogus_key": True})

    # Invalid value type rejected
    with pytest.raises(ValueError):
        cubit.asm_standalone(sass, config={"sync_classes": "not_a_bool"})

    # Invalid semantic combination rejected (sched2_lat without sched2)
    with pytest.raises(ValueError, match="CUBIT_SCHED2_LAT needs CUBIT_SCHED2=1"):
        cubit.asm_standalone(sass, config={"sched2_lat": "sm120"})

    # Fail-closed guard for sm120_preset without sync_classes=True and wait_policy=True (A126)
    preset_msg = "CUBIT_SM120_PRESET=1 requires CUBIT_SYNC_CLASSES=1 and CUBIT_WAIT_POLICY=1"
    for bad_preset in [
        {"sm120_preset": "1"},
        {"sm120_preset": True},
        {"sm120_preset": "1", "sync_classes": True},
        {"sm120_preset": True, "wait_policy": True},
    ]:
        with pytest.raises(ValueError, match=preset_msg):
            cubit.asm_standalone(sass, config=bad_preset)
        with pytest.raises(ValueError, match=preset_msg):
            cubit.legality_report(sass, config=bad_preset)
    for ok_preset in [
        {"sm120_preset": "1", "sync_classes": True, "wait_policy": True},
        {"sm120_preset": "0"},
        {"sm120_preset": False},
    ]:
        out_b, _ = cubit.asm_standalone(sass, config=ok_preset)
        assert len(out_b) > 0

    # Process env vars must NOT pollute calls that use with_config (config=None or config={})
    base_bytes, _ = cubit.asm_standalone(sass, config=None)
    old_sc = os.environ.get("CUBIT_SYNC_CLASSES")
    old_s2 = os.environ.get("CUBIT_SCHED2")
    try:
        os.environ["CUBIT_SYNC_CLASSES"] = "1"
        os.environ["CUBIT_SCHED2"] = "1"
        isolated_none, _ = cubit.asm_standalone(sass, config=None)
        isolated_empty, _ = cubit.asm_standalone(sass, config={})
        assert isolated_none == base_bytes
        assert isolated_empty == base_bytes
    finally:
        if old_sc is None:
            os.environ.pop("CUBIT_SYNC_CLASSES", None)
        else:
            os.environ["CUBIT_SYNC_CLASSES"] = old_sc
        if old_s2 is None:
            os.environ.pop("CUBIT_SCHED2", None)
        else:
            os.environ["CUBIT_SCHED2"] = old_s2


def test_sched_config_thread_safe_parallel_execution() -> None:
    cubit.select_table("sm120")
    sass = SM120_UNFROZEN_FIXTURE.read_text() if SM120_UNFROZEN_FIXTURE.is_file() else _simple_sm120_unfrozen_sass("par_k")

    cfg_a = {
        "sync_classes": False,
        "sched2": False,
    }
    cfg_b = {
        "sync_classes": True,
        "wait_policy": True,
        "sched2": True,
        "sched2_lat": "sm120",
        "sched2_memstall": "table",
        "sched2_lower": True,
        "sb_sm120": "v5",
        "flag_rule": "1",
    }

    # Reference single-threaded SHA-256 digests under each config
    bytes_a_ref, meta_a_ref = cubit.asm_standalone(sass, config=cfg_a)
    bytes_b_ref, meta_b_ref = cubit.asm_standalone(sass, config=cfg_b)
    sha_a_ref = meta_a_ref["kernels"][0]["text_sha256"]
    sha_b_ref = meta_b_ref["kernels"][0]["text_sha256"]
    assert sha_a_ref != sha_b_ref, "expected distinct schedules for cfg_a vs cfg_b"
    assert bytes_a_ref != bytes_b_ref

    # Run 32 concurrent tasks interleaving cfg_a and cfg_b across 8 threads
    def worker(idx: int) -> tuple[int, str, bytes]:
        cfg = cfg_a if idx % 2 == 0 else cfg_b
        out_bytes, meta = cubit.asm_standalone(sass, config=cfg)
        return idx, meta["kernels"][0]["text_sha256"], out_bytes

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(32)))

    for idx, sha, out_bytes in results:
        if idx % 2 == 0:
            assert sha == sha_a_ref
            assert out_bytes == bytes_a_ref
        else:
            assert sha == sha_b_ref
            assert out_bytes == bytes_b_ref


# ─────────────────────── 4. legality_report + legality_diff ───────────────────────


def test_legality_report_and_diff_hazard_detection() -> None:
    cubit.select_table("sm120")

    seed_sass = (
        ".entry hazard_probe\n"
        "    .reg R0-R15\n"
        "    .param ptr out offset=0x0\n"
        "    [B------:R-:W0:Y:S02] S2R R0, SR_TID.X ;\n"
        "    [B0-----:R-:W-:-:S13] ISETP.NE.U32.AND P0, PT, R0, RZ, PT ;\n"
        "    [B------:R-:W-:Y:S05] @P0 BRA L_end ;\n"
        "    [B------:R-:W-:Y:S01] IADD3 R2, PT, PT, R0, 0x1, RZ ;\n"
        "L_end:\n"
        "    [B------:R-:W-:Y:S05] EXIT ;\n"
        ".endentry\n"
    )

    # Report with flow=True vs flow=False
    reps_flow = cubit.legality_report(seed_sass, flow=True)
    assert len(reps_flow) == 1
    seed_rep = reps_flow[0]
    assert seed_rep["schema"] == "cubit-legality-1"
    assert seed_rep["kernel"] == "hazard_probe"
    assert seed_rep["dep"]["table"] == "sm_120"
    assert "flow" in seed_rep
    assert "reuse" in seed_rep

    reps_noflow = cubit.legality_report(seed_sass, flow=False)
    assert "flow" not in reps_noflow[0]

    # Equal schedule -> clean diff with ok=True
    same_diff = cubit.legality_diff(seed_rep, seed_rep)
    assert same_diff["schema"] == "cubit-legality-diff-1"
    assert same_diff["ok"] is True
    assert same_diff["verdict"] == "clean"
    assert same_diff["new"] == []
    assert same_diff["closer"] == []

    # Better / more conservative schedule (higher stall on IADD3) -> clean diff with ok=True
    safer_sass = seed_sass.replace("[B------:R-:W-:Y:S01] IADD3", "[B------:R-:W-:Y:S04] IADD3")
    safer_rep = cubit.legality_report(safer_sass, flow=True)[0]
    safer_diff = cubit.legality_diff(seed_rep, safer_rep)
    assert safer_diff["ok"] is True
    assert safer_diff["verdict"] == "clean"

    # Injected dependency hazard: lower ISETP -> @P0 BRA stall from S13 to S01
    bad_dep_sass = seed_sass.replace("[B0-----:R-:W-:-:S13] ISETP", "[B0-----:R-:W-:-:S01] ISETP")
    bad_dep_rep = cubit.legality_report(bad_dep_sass, flow=True)[0]
    bad_dep_diff = cubit.legality_diff(seed_rep, bad_dep_rep)
    assert bad_dep_diff["ok"] is False
    assert bad_dep_diff["verdict"] == "worse"
    assert any(f["list"] == "dep" for f in bad_dep_diff["new"] + bad_dep_diff["closer"])

    # Injected scoreboard RAW hazard: remove B0 wait on ISETP reading S2R R0
    bad_sb_sass = seed_sass.replace("[B0-----:R-:W-:-:S13] ISETP", "[B------:R-:W-:-:S13] ISETP")
    bad_sb_rep = cubit.legality_report(bad_sb_sass, flow=True)[0]
    assert bad_sb_rep["scoreboard"]["raw"] >= 1
    assert bad_sb_rep["flow"]["raw"] >= 1
    bad_sb_diff = cubit.legality_diff(seed_rep, bad_sb_rep)
    assert bad_sb_diff["ok"] is False
    assert bad_sb_diff["verdict"] == "worse"
    assert any(f["list"] == "scoreboard" for f in bad_sb_diff["new"])

    # Mismatched dep_table raises ValueError fail-closed
    with pytest.raises(ValueError, match="architecture"):
        cubit.legality_report(seed_sass, dep_table="sm103a")

    # Auto-resolved dep_table on SM103a
    cubit.select_table("sm103a")
    try:
        b300_reps = cubit.legality_report(SM103A_FROZEN_FIXTURE.read_text(), flow=True)
        assert len(b300_reps) == 1
        assert b300_reps[0]["dep"]["table"] == "sm_103a"
        assert "flow" in b300_reps[0]
    finally:
        cubit.select_table("sm120")

    # Unfrozen SASS scheduled under config
    unfrozen_rep = cubit.legality_report(
        _simple_sm120_unfrozen_sass("unfrozen_leg"),
        config={
            "sync_classes": True,
            "wait_policy": True,
            "sched2": True,
            "sched2_lat": "sm120",
            "sched2_memstall": "table",
        },
        flow=True,
    )
    assert len(unfrozen_rep) == 1
    assert unfrozen_rep[0]["sync_classes"] is True
    assert unfrozen_rep[0]["scoreboard"]["raw"] == 0
    assert unfrozen_rep[0]["dep"]["below_cell"] == 0


# ─────────────────────── 5. cfg_analyze on SM120 and SM103a fixtures ───────────────────────


def test_cfg_analyze_sm120_and_sm103a_fixtures() -> None:
    # 1. SM103a frozen fixture: exact spin loop at L_130 and stripped dead tail
    b300_cfgs = cubit.cfg_analyze(SM103A_FROZEN_FIXTURE.read_text())
    assert len(b300_cfgs) == 1
    k103 = b300_cfgs[0]
    assert k103["name"] == "_Z14kalloc_c1_n128Py"
    assert k103["n_insns"] == 56
    assert k103["tail"] == 43
    _verify_cfg_invariants(k103)
    assert len(k103["loops"]) == 1
    lp = k103["loops"][0]
    assert lp["header"] == 19
    assert lp["backedges"] == [(24, 19)]
    assert lp["body_insns"] == [19, 20, 21, 22, 23, 24]
    assert lp["start"] == 19
    assert lp["end"] == 25
    assert lp["depth"] == 1

    # 2. SM120 frozen attention fixture: multi-block kernel with exact main K-loop at L_2380
    sm120_cfgs = cubit.cfg_analyze(SM120_FROZEN_FIXTURE.read_text())
    assert len(sm120_cfgs) == 1
    k120 = sm120_cfgs[0]
    assert k120["name"] == "sparse_mla_prefill_v41"
    assert k120["n_insns"] > 1000
    assert len(k120["blocks"]) > 10
    assert len(k120["loops"]) == 1
    lp120 = k120["loops"][0]
    assert lp120["header"] == 568  # L_2380 (0x2380 // 16)
    assert lp120["backedges"] == [(1351, 568)]
    assert lp120["start"] == 568
    assert lp120["end"] == 1352
    assert lp120["depth"] == 1
    _verify_cfg_invariants(k120)

    # 3. Real SM120 cubin disassembled in memory -> cfg_analyze (when optional cubin exists)
    if SM120_CUBINS[0].is_file():
        cubit.select_table("sm120")
        real_kernels = cubit.disassemble_frozen(SM120_CUBINS[0].read_bytes())
        real_cfgs = cubit.cfg_analyze("\n".join(real_kernels.values()))
        assert len(real_cfgs) == len(real_kernels)
        assert any(len(c["loops"]) >= 1 for c in real_cfgs)
        for c in real_cfgs:
            _verify_cfg_invariants(c)

    # 4. Nested loop depth verification (depth=1 outer, depth=2 inner)
    nested_sass = (
        ".entry nested_test\n"
        "    .reg R0-R7\n"
        "    MOV R0, 0x0 ;\n"
        "L_outer:\n"
        "    MOV R1, 0x0 ;\n"
        "L_inner:\n"
        "    IADD3 R1, PT, PT, R1, 0x1, RZ ;\n"
        "    ISETP.LT.U32.AND P0, PT, R1, 0x4, PT ;\n"
        "    @P0 BRA L_inner ;\n"
        "    IADD3 R0, PT, PT, R0, 0x1, RZ ;\n"
        "    ISETP.LT.U32.AND P1, PT, R0, 0x8, PT ;\n"
        "    @P1 BRA L_outer ;\n"
        "    EXIT ;\n"
        ".endentry\n"
    )
    ncfg = cubit.cfg_analyze(nested_sass)[0]
    _verify_cfg_invariants(ncfg)
    assert len(ncfg["loops"]) == 2
    assert ncfg["loops"][0]["depth"] == 1
    assert ncfg["loops"][1]["depth"] == 2
    assert set(ncfg["loops"][1]["body_insns"]).issubset(set(ncfg["loops"][0]["body_insns"]))
