"""Regression tests (Python PyO3 API) for the 4 B300 (sm_103a) hardware silicon laws:

1. R2UR / R2UR.OR (Pd, URd, Rs) -> Stage-0 64-bit [URn:URn+1] consumers (UBLKPF, UBLKCP, UBLKRED, UMEMSETS) >= 13c.
2. UIMAD.WIDE (URd:URd+1) RAW (both URd and URd+1) and WAW >= 7c.
3. FMUL2 / FFMA2 / FADD2 (Rd:Rd+1) >= 5c on Rd+1 to any non-paired consumer and Rd to cross-pipe consumers (MOV, IADD3, etc.).
4. keep_barriers=True implies safe sync_classes (zero BRA bit-25 corruption, ELECT/UISETP preserved), preserves
   unbarriered (W-) variable-latency ops (MUFU.TANH, LDTM, STTM, LDC) + pre-USETMAXREG drain NOP + BRX, and
   legality_diff(..., flow=True) catches lowering any of them.
"""

from __future__ import annotations

import pytest

import cubit


def _parse_words(frozen: str) -> list[tuple[str, bool, int, str]]:
    words = []
    for ln in frozen.splitlines():
        t = ln.strip()
        if not t.startswith("["):
            if ":" in t:
                _, rest = t.split(":", 1)
                t = rest.strip()
        if not t.startswith("["):
            continue
        close = t.find("]")
        if close < 0:
            continue
        fields = t[1:close].split(":")
        if len(fields) == 5 and fields[4].startswith("S"):
            words.append((t[: close + 1], fields[3] == "Y", int(fields[4][1:]), t[close + 1 :].strip().rstrip(";").strip()))
    return words


def _dist(words: list[tuple[str, bool, int, str]], src_sub: str, dst_sub: str) -> int:
    a = next(i for i, w in enumerate(words) if src_sub in w[3])
    b = next(i for i in range(a + 1, len(words)) if dst_sub in words[i][3])
    return sum(words[k][2] for k in range(a, b))


@pytest.fixture(autouse=True)
def _select_sm103a():
    prev = cubit.current_table()
    cubit.select_table("sm103a")
    try:
        yield
    finally:
        cubit.select_table(prev)


def test_law1_r2ur_or_two_dest_ublkpf_stage0_13c_and_legality_diff() -> None:
    seed = (
        ".entry py_law1\n"
        "    .reg R0-R15\n"
        "    .regcount 32\n"
        "    .param u64 io\n"
        "    [B------:R-:W-:-:S08] @P0 R2UR P1, UR6, R4 ;\n"
        "    [B------:R-:W-:Y:S02] PLOP3.LUT P1, PT, P1, P0, PT, 0xf2, 0x2f ;\n"
        "    [B------:R-:W-:-:S08] @P0 R2UR.OR P1, UR7, R5 ;\n"
        "    [B------:R-:W-:-:S05] @P0 PLOP3.LUT P0, PT, P1, PT, PT, 0x80, 0x8 ;\n"
        "    [B------:R1:W-:Y:S08] @!UP0 UBLKPF.L2 [UR6], UR4 ;\n"
        "    [B------:R-:W-:-:S13] NOP ;\n"
        "    [B------:R-:W-:Y:S05] EXIT ;\n"
        ".endentry\n"
    )
    seed_rep = cubit.legality_report(seed, config={"sync_classes": True}, flow=True, dep_table="sm103a")[0]
    assert seed_rep["dep"]["findings"] == []

    # keep_barriers=True must preserve >= 13c between R2UR.OR P1, UR7, R5 and UBLKPF.L2 [UR6], UR4
    cubin, _ = cubit.asm_standalone(
        seed,
        config={
            "keep_barriers": True,
            "sched2": True,
            "sched2_lat": "sm103a",
            "sched2_memstall": "table",
            "sched2_lower": True,
        },
    )
    dis = cubit.disassemble_frozen(cubin)["py_law1"]
    words = _parse_words(dis)
    assert _dist(words, "R2UR.OR P1, UR7, R5", "UBLKPF.L2 [UR6], UR4") >= 13

    # Lowering to 6c (S05 + S01) must be caught by legality_diff(flow=True)
    bad = seed.replace(
        "[B------:R-:W-:-:S08] @P0 R2UR.OR P1, UR7, R5 ;",
        "[B------:R-:W-:-:S05] @P0 R2UR.OR P1, UR7, R5 ;",
    ).replace(
        "[B------:R-:W-:-:S05] @P0 PLOP3.LUT P0, PT, P1, PT, PT, 0x80, 0x8 ;",
        "[B------:R-:W-:-:S01] @P0 PLOP3.LUT P0, PT, P1, PT, PT, 0x80, 0x8 ;",
    )
    bad_rep = cubit.legality_report(bad, config={"sync_classes": True}, flow=True, dep_table="sm103a")[0]
    diff = cubit.legality_diff(seed_rep, bad_rep)
    assert diff["ok"] is False
    assert diff["verdict"] == "worse"
    assert any(f["list"] == "dep" and "UBLKPF" in f["text"] and "UR7" in f["text"] for f in diff["new"])


def test_law2_uimad_wide_raw_and_waw_7c_and_legality_diff() -> None:
    seed = (
        ".entry py_law2\n"
        "    .reg R0-R15\n"
        "    .regcount 32\n"
        "    .param u64 io\n"
        "    [B------:R-:W-:-:S07] UIMAD.WIDE.U32 UR38, UR39, UR7, URZ ;\n"
        "    [B------:R-:W-:-:S05] UMOV UR38, UR12 ;\n"
        "    [B------:R-:W-:-:S04] UIMAD UR6, UR39, UR6, UR7 ;\n"
        "    [B------:R-:W-:-:S07] NOP ;\n"
        "    [B------:R-:W-:Y:S05] EXIT ;\n"
        ".endentry\n"
    )
    seed_rep = cubit.legality_report(seed, config={"sync_classes": True}, flow=True, dep_table="sm103a")[0]
    assert seed_rep["dep"]["findings"] == []

    cubin, _ = cubit.asm_standalone(
        seed,
        config={
            "keep_barriers": True,
            "sched2": True,
            "sched2_lat": "sm103a",
            "sched2_memstall": "table",
            "sched2_lower": True,
        },
    )
    dis = cubit.disassemble_frozen(cubin)["py_law2"]
    words = _parse_words(dis)
    assert _dist(words, "UIMAD.WIDE.U32 UR38", "UMOV UR38, UR12") >= 7
    assert _dist(words, "UIMAD.WIDE.U32 UR38", "UIMAD UR6, UR39") >= 7

    # Lowering S07 -> S02 breaks both WAW (UR38) and hi-word RAW (UR39)
    bad = seed.replace(
        "[B------:R-:W-:-:S07] UIMAD.WIDE.U32 UR38",
        "[B------:R-:W-:-:S02] UIMAD.WIDE.U32 UR38",
    ).replace(
        "[B------:R-:W-:-:S05] UMOV UR38",
        "[B------:R-:W-:-:S03] UMOV UR38",
    )
    bad_rep = cubit.legality_report(bad, config={"sync_classes": True}, flow=True, dep_table="sm103a")[0]
    diff = cubit.legality_diff(seed_rep, bad_rep)
    assert diff["ok"] is False
    assert any(f["list"] == "dep" and f["key"].startswith("waw ") for f in diff["new"])
    assert any(f["list"] == "dep" and f["key"].startswith("raw ") and "UR39" in f["text"] for f in diff["new"])


def test_law3_fp32x2_hi_word_and_cross_pipe_5c_and_legality_diff() -> None:
    seed = (
        ".entry py_law3\n"
        "    .reg R0-R23\n"
        "    .regcount 32\n"
        "    .param u64 io\n"
        "    [B------:R-:W-:Y:S05] FMUL2 R8, R2.F32x2.HI_LO, R4.F32 ;\n"
        "    [B------:R-:W-:Y:S05] MOV R16, R9 ;\n"
        "    [B------:R-:W-:Y:S05] FMUL2 R10, R2.F32x2.HI_LO, R4.F32 ;\n"
        "    [B------:R-:W-:Y:S05] MOV R17, R10 ;\n"
        "    [B------:R-:W-:Y:S05] FFMA2 R12, R2.F32x2.HI_LO, R4.F32, R5.F32 ;\n"
        "    [B------:R-:W-:Y:S05] MOV R18, R13 ;\n"
        "    [B------:R-:W-:Y:S05] FADD2 R14, R2.F32x2.HI_LO, R4.F32x2.HI_LO ;\n"
        "    [B------:R-:W-:Y:S05] MOV R19, R15 ;\n"
        "    [B------:R-:W-:Y:S07] NOP ;\n"
        "    [B------:R-:W-:Y:S05] EXIT ;\n"
        ".endentry\n"
    )
    seed_rep = cubit.legality_report(seed, config={"sync_classes": True}, flow=True, dep_table="sm103a")[0]
    assert seed_rep["dep"]["findings"] == []

    cubin, _ = cubit.asm_standalone(
        seed,
        config={
            "keep_barriers": True,
            "sched2": True,
            "sched2_lat": "sm103a",
            "sched2_memstall": "table",
            "sched2_lower": True,
        },
    )
    dis = cubit.disassemble_frozen(cubin)["py_law3"]
    words = _parse_words(dis)
    assert _dist(words, "FMUL2 R8,", "MOV R16, R9") >= 5
    assert _dist(words, "FMUL2 R10,", "MOV R17, R10") >= 5
    assert _dist(words, "FFMA2 R12,", "MOV R18, R13") >= 5
    assert _dist(words, "FADD2 R14,", "MOV R19, R15") >= 5

    for target in ("FMUL2 R8,", "FMUL2 R10,", "FFMA2 R12,", "FADD2 R14,"):
        bad = seed.replace(f":S05] {target}", f":S04] {target}")
        bad_rep = cubit.legality_report(bad, config={"sync_classes": True}, flow=True, dep_table="sm103a")[0]
        diff = cubit.legality_diff(seed_rep, bad_rep)
        assert diff["ok"] is False, f"{target} at S04 must fail legality_diff"
        assert any(f["list"] == "dep" for f in diff["new"])


def test_law4_keep_barriers_safety_varlat_usetmaxreg_brx_and_legality_diff() -> None:
    seed = (
        ".entry py_law4\n"
        "    .reg R0-R15\n"
        "    .regcount 32\n"
        "    .param u64 io\n"
        "    [B------:R-:W-:-:S13] ELECT P0, URZ, PT ;\n"
        "    [B------:R-:W-:Y:S05] @P0 IADD3 R4, PT, PT, R2, 0x1, RZ ;\n"
        "    [B------:R-:W-:-:S10] UISETP.NE.U32.AND UP0, UPT, UR4, URZ, UPT ;\n"
        "    [B------:R-:W-:Y:S05] BRA.U UP0, L_end ;\n"
        "    [B------:R-:W-:-:S15] MUFU.TANH R6, R2 ;\n"
        "    [B------:R-:W-:Y:S05] FADD R7, R6, R2 ;\n"
        "    [B------:R-:W-:Y:S08] LDC R5, c[0x0][0x380] ;\n"
        "    [B------:R-:W-:Y:S05] IADD3 R9, PT, PT, R5, R7, RZ ;\n"
        "    [B------:R-:W-:Y:S09] LDTM.x8 R8, tmem[UR4] ;\n"
        "    [B------:R-:W-:Y:S05] FADD R10, R8, R9 ;\n"
        "    [B------:R-:W-:Y:S09] STTM.16dp128bit.x8 tmem[UR4], R8 ;\n"
        "    [B------:R-:W-:-:S08] NOP ;\n"
        "    [B------:R-:W-:-:S00] USETMAXREG.DEALLOC.CTAPOOL 0x20 ;\n"
        "    [B------:R-:W-:Y:S01] BSSY B2, L_end ;\n"
        "    [B------:R-:W-:Y:S05] @P0 BRA L_end ;\n"
        "    [B------:R-:W-:Y:S05] BRX R8 -0x10 ;\n"
        "L_end:\n"
        "    [B------:R-:W-:Y:S05] BSYNC B2 ;\n"
        "    [B------:R-:W-:Y:S05] EXIT ;\n"
        ".endentry\n"
    )

    # keep_barriers=True WITHOUT explicit sync_classes must preserve all sync/varlat/drain/BRX stalls
    # and never corrupt BRA bit 25 into __raw__!
    cubin, _ = cubit.asm_standalone(
        seed,
        config={
            "keep_barriers": True,
            "sched2": True,
            "sched2_lat": "sm103a",
            "sched2_memstall": "table",
            "sched2_lower": True,
        },
    )
    dis = cubit.disassemble_frozen(cubin)["py_law4"]
    assert "__raw__" not in dis
    assert ":-:S13] ELECT P0," in dis
    # RD8 (A131): BRA.U UP0 operand condition (role="p") is silicon-certified 8c
    # while @UP0 BRA guard (role="gc") remains 10c.
    assert ":-:S08] UISETP.NE.U32.AND UP0," in dis
    assert ":S15] MUFU.TANH R6, R2" in dis
    assert ":S08] LDC R5, c[0x0][0x380]" in dis
    assert ":S09] LDTM.x8 R8, tmem[UR4]" in dis
    assert ":S09] STTM.16dp128bit.x8 tmem[UR4], R8" in dis
    assert ":-:S08] NOP ;" in dis
    assert ":-:S00] USETMAXREG.DEALLOC.CTAPOOL 0x20" in dis
    assert ":S05] BRX R8" in dis

    # legality_diff(flow=True) must catch lowering every one of these hazards
    seed_rep = cubit.legality_report(seed, config={"sync_classes": True}, flow=True, dep_table="sm103a")[0]
    for old_tok, new_tok, want_list in [
        (":S15] MUFU.TANH", ":S01] MUFU.TANH", "flow"),
        (":S08] LDC R5", ":S01] LDC R5", "flow"),
        (":S09] LDTM.x8", ":S01] LDTM.x8", "flow"),
        (":S08] NOP ;", ":S01] NOP ;", "dep"),
        (":S05] BRX R8", ":S01] BRX R8", "dep"),
    ]:
        bad = seed.replace(old_tok, new_tok, 1)
        bad_rep = cubit.legality_report(bad, config={"sync_classes": True}, flow=True, dep_table="sm103a")[0]
        diff = cubit.legality_diff(seed_rep, bad_rep)
        assert diff["ok"] is False, f"{old_tok} -> {new_tok} must fail legality_diff"
        assert any(f["list"] == want_list for f in diff["new"] + diff["closer"])
