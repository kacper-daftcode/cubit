//! The read-only legality checks of a scheduled kernel as data: `CUBIT_VERIFY_JSON=<file>`.
//!
//! `CUBIT_VERIFY=1 CUBIT_DEP_VERIFY=1 cubit asm <listing>` prints what the three checks find --
//! the scoreboard simulation (`scheduling_pass::verify_scoreboard_report`), the stores' read
//! barriers on every path (`store_paths`) and the fixed-latency dependencies against the table
//! (`dep_stall::check`). A tool that compares a candidate schedule with its seed had to parse
//! that text. With `CUBIT_VERIFY_JSON=<file>` the assembler appends ONE JSON line per kernel to
//! the file: the same counts and every finding with its instruction indices, so "what is new
//! against the seed" is a set difference. Nothing is printed for it and the bytes written are the
//! same with and without the variable; it does not need `CUBIT_VERIFY` / `CUBIT_DEP_VERIFY`.
//!
//! The counts are not a verdict. A listing of the vendor's assembler has findings of every class
//! (its schedules follow rules the checks do not model: the copy bursts, the idioms of
//! `docs/SM120_ASYNC_IDIOMS.md`); the rule a caller can hold a candidate to is "no finding the
//! seed does not have, and none closer than the seed has it" -- [`compare`], the command
//! `cubit legality-diff` -- and `store_paths.pairs` of a kernel cubit schedules itself is 0.

use crate::dep_stall::{self, DepLatTable};
use crate::ir::Instruction;
use crate::scheduling_pass as sp;
use crate::store_paths;
use crate::table::IsaTable;
use serde_json::{json, Value};

/// Version of the line's layout; a field is only ever added under the same number.
pub const SCHEMA: &str = "cubit-legality-1";

fn text(insns: &[Instruction], i: usize) -> String {
    insns[i].raw_text.trim().to_string()
}

/// Typed read-only legality findings of one kernel (avoids duplicate `store_paths` walks
/// and allows callers like `microjit` to evaluate pass/fail without building a full JSON tree).
pub(crate) struct LegalityCheck {
    pub rep: sp::VerifyReport,
    pub sb: Vec<sp::ScoreboardFinding>,
    pub store_paths: Vec<store_paths::StorePathFinding>,
    pub viol: Vec<dep_stall::Violation>,
    pub blind: Vec<(usize, &'static str)>,
    pub opex_y1_stall_ge12: Vec<usize>,
}

/// Run the three read-only legality checks once on a shared `store_paths::Flow`.
pub(crate) fn check_typed(
    insns: &[Instruction],
    table: Option<&IsaTable>,
    dep_table: &DepLatTable,
) -> LegalityCheck {
    check_typed_with_dep_verified(insns, table, dep_table, false)
}

/// Run the read-only legality checks, skipping redundant `dep_stall::check` ONLY when the caller
/// formally verified `dep_stall::apply` exited with `unresolved.is_empty()` and no stall or
/// scoreboard barrier (`write_bar`/`read_bar`/`wait_mask`) changed downward afterward.
pub(crate) fn check_typed_with_dep_verified(
    insns: &[Instruction],
    table: Option<&IsaTable>,
    dep_table: &DepLatTable,
    dep_already_verified_monotone: bool,
) -> LegalityCheck {
    let (rep, sb, store_paths) = sp::verify_scoreboard_findings_full(insns, table);
    let viol = if dep_already_verified_monotone {
        Vec::new()
    } else {
        dep_stall::check(insns, dep_table)
    };
    let blind = dep_stall::blind_spots(insns);
    let opex_y1_stall_ge12 = opex_y1_stall_ge12(insns);
    LegalityCheck { rep, sb, store_paths, viol, blind, opex_y1_stall_ge12 }
}

/// Environment-free variant of [`report`] taking explicit `sync_classes` and `include_flow`
/// toggles without reading `std::env::var` or shared atomics.
pub fn report_with_config(
    kernel: &str,
    insns: &[Instruction],
    table: Option<&IsaTable>,
    dep_table: &DepLatTable,
    sync_classes: bool,
    include_flow: bool,
) -> Value {
    let scfg = crate::sched_config::SchedConfig {
        sync_classes: Some(sync_classes),
        verify_flow: Some(include_flow),
        ..Default::default()
    };
    crate::scheduling_pass::with_env_free_config(&scfg, || {
        let data = check_typed(insns, table, dep_table);
        format_report_inner(kernel, insns, table, dep_table, &data, include_flow)
    })
}

/// Format precomputed [`LegalityCheck`] findings into the canonical `cubit-legality-1` JSON object.
pub(crate) fn format_report(
    kernel: &str,
    insns: &[Instruction],
    table: Option<&IsaTable>,
    dep_table: &DepLatTable,
    data: &LegalityCheck,
) -> Value {
    format_report_inner(kernel, insns, table, dep_table, data, crate::sb_flow::enabled())
}

fn format_report_inner(
    kernel: &str,
    insns: &[Instruction],
    table: Option<&IsaTable>,
    dep_table: &DepLatTable,
    data: &LegalityCheck,
    include_flow: bool,
) -> Value {
    let rep = &data.rep;
    let scoreboard: Vec<Value> = data
        .sb
        .iter()
        .map(|f| {
            json!({
                "kind": f.kind, "at": f.at, "other": f.other, "register": f.register,
                "at_text": text(insns, f.at), "other_text": text(insns, f.other),
            })
        })
        .collect();

    let paths: Vec<Value> = data
        .store_paths
        .iter()
        .map(|f| {
            json!({
                "store": f.store, "overwriter": f.overwriter, "register": format!("R{}", f.reg),
                "operand": if f.data { "data" } else { "address" },
                "read_barrier": f.read_bar, "distance": f.distance,
                "class": if store_paths::is_shared_store_address(insns, f) { "shared-address" } else { "pair" },
                "store_text": text(insns, f.store), "overwriter_text": text(insns, f.overwriter),
            })
        })
        .collect();

    let viol = &data.viol;
    let cells = viol.iter().filter(|v| !v.defaulted && v.kind == "raw").count();
    let arm = viol.iter().filter(|v| v.kind == "barrier-arm").count();
    let res = viol.iter().filter(|v| v.kind != "raw").count() - arm;
    let dflt = viol.iter().filter(|v| v.defaulted).count();
    let dep: Vec<Value> = viol
        .iter()
        .map(|v| {
            json!({
                "kind": v.kind, "defaulted": v.defaulted, "producer": v.producer, "consumer": v.consumer,
                "have": v.have, "need": v.need, "text": dep_stall::describe(insns, v),
            })
        })
        .collect();
    let blind: Vec<Value> = data
        .blind
        .iter()
        .map(|(i, why)| json!({"at": i, "text": text(insns, *i), "why": why}))
        .collect();

    let mut line = json!({
        "schema": SCHEMA,
        "kernel": kernel,
        "instructions": insns.len(),
        "sync_classes": crate::sync_class::enabled(),
        "scoreboard": {
            "raw": rep.raw, "war": rep.war, "recycle_stale": rep.recycle,
            "wrap_raw": rep.wrap_raw, "wrap_war": rep.wrap_war, "wrap_recycle": rep.wrap_recycle,
            "unresolved_edges": rep.unresolved_edges,
            "waw": rep.waw, "waw_shuffle_into_load": rep.waw_shuffle_into_load,
            "shfl_sources": rep.shfl_sources, "shfl_sources_practice": rep.shfl_sources_practice,
            "findings": scoreboard,
        },
        "store_paths": {
            "pairs": rep.store_paths, "shared_address": rep.store_paths_shared_addr,
            "findings": paths,
        },
        "dep": {
            "table": dep_table.arch.clone(),
            "below_cell": cells, "barrier_arm": arm, "below_resource": res, "below_default": dflt,
            "findings": dep,
            "blind": blind,
        },
    });
    // an edition of the table (`dep_edition`, opt-in by name) is named; without one the line is as before
    if let Some((name, entries)) = &dep_table.edition {
        line["dep"]["edition"] = json!({"name": name, "entries": entries});
    }
    // the three kinds of the simulation on the flow graph (`sb_flow`, opt-in: `CUBIT_VERIFY_FLOW=1`);
    // without the variable the line is as before
    if include_flow {
        let flow = crate::sb_flow::walk(insns, table, false);
        let findings: Vec<Value> = flow
            .findings
            .iter()
            .map(|f| {
                json!({
                    "kind": f.kind, "at": f.at, "other": f.other, "register": crate::sb_flow::reg_name(f.reg),
                    "barrier": f.barrier, "distance": f.distance,
                    "at_text": text(insns, f.at), "other_text": text(insns, f.other),
                })
            })
            .collect();
        line["flow"] = json!({
            "raw": flow.count("raw"), "war": flow.count("war"), "recycle_stale": flow.count("recycle-stale"),
            "ends": flow.ends, "uncorrelated": flow.uncorrelated,
            "war_by_load": flow.war_by_load.len(),
            "store_uniform_apart": flow.store_uniform_apart.len(),
            "store_uniform_nearest": flow.store_uniform_apart.iter().map(|x| x.3).min(),
            "store_uniform_distances": flow.store_uniform_apart.iter().map(|x| x.3).collect::<Vec<u32>>(),
            "load_uniform_apart": flow.load_uniform_apart.len(),
            "load_uniform_distances": flow.load_uniform_apart.iter().map(|x| x.3).collect::<Vec<u32>>(),
            "findings": findings,
        });
    }
    if dep_table.arch == "sm_103a" {
        let hits = ffma2_reuse_without_yield(insns);
        if !hits.is_empty() {
            line["ffma2_reuse_without_yield"] = json!(hits
                .into_iter()
                .map(|i| json!({
                    "at": i,
                    "stall": insns[i].ctrl.stall,
                    "text": text(insns, i),
                    "note": "Y=0 disables .reuse on sm_103a FFMA2/FMUL2/FADD2 (+41.2% RF-port cycles)",
                }))
                .collect::<Vec<_>>());
        }
        let bursts = sm103a_sts128_throttle_bursts(insns);
        if !bursts.is_empty() {
            line["sm103a_sts128_throttle_bursts"] = json!(bursts
                .into_iter()
                .map(|b| json!({
                    "start": b.start,
                    "end": b.end,
                    "count": b.count,
                    "note": "sm_103a 7/8 (112 B/cy, 4.571 cy/op) STS.128/STSM.x4 throttle; split to 2x STS.64 / 2x STSM.x2 for +13.9..15.7% epilogue speedup",
                }))
                .collect::<Vec<_>>());
        }
        if let Some(icache_warn) = sm103a_icache_32kb_warning(insns) {
            line["sm103a_icache_32kb_warning"] = icache_warn;
        }
    }
    let r2ur_sb = r2ur_scoreboard_ignored(insns);
    if !r2ur_sb.is_empty() {
        line["r2ur_scoreboard_ignored"] = json!(r2ur_sb
            .into_iter()
            .map(|i| json!({
                "at": i,
                "write_bar": insns[i].ctrl.write_bar,
                "text": text(insns, i),
                "note": "R2UR ignores hardware W0..W5/B0..B5 scoreboards on Blackwell silicon; enforce fixed stall floor >=8c (UDP), >=10c (Vec), >=12-13c (Stage-0)",
            }))
            .collect::<Vec<_>>());
    }
    let bar_slips = bar_defer_blocking_slip_past(insns);
    if !bar_slips.is_empty() {
        line["bar_defer_blocking_slip_past"] = json!(bar_slips
            .into_iter()
            .map(|f| json!({
                "severity": f.severity,
                "bar_at": f.bar_at,
                "slip_at": f.slip_at,
                "coupled_ops_before_block": f.coupled_ops_before_block,
                "bar_text": text(insns, f.bar_at),
                "slip_text": f.slip_at.map(|j| text(insns, j)),
                "note": f.note,
            }))
            .collect::<Vec<_>>());
    }
    let rfc_hazards = rfc_zero_write_snoop_hazard(insns);
    if !rfc_hazards.is_empty() {
        let errors = rfc_hazards.iter().filter(|f| f.severity == "error").count();
        let warnings = rfc_hazards.len() - errors;
        line["rfc_zero_write_snoop"] = json!({
            "errors": errors,
            "warnings": warnings,
            "findings": rfc_hazards
                .into_iter()
                .map(|f| json!({
                    "kind": f.kind,
                    "severity": f.severity,
                    "flagged": f.flagged,
                    "slot": f.slot,
                    "bank": f.bank,
                    "reg": f.reg,
                    "writer": f.writer,
                    "reader": f.reader,
                    "stall_since_write": f.stall_since_write,
                    "self_overwrite": f.self_overwrite,
                    "var_lat_writer": f.var_lat_writer,
                    "flagged_text": text(insns, f.flagged),
                    "writer_text": text(insns, f.writer),
                    "reader_text": text(insns, f.reader),
                }))
                .collect::<Vec<_>>(),
        });
    }
    let proxy_audit = proxy_fence_and_sttm_hoist_checks(insns, &dep_table.arch);
    if !proxy_audit.is_empty() {
        line["proxy_fence_audit"] = json!({
            "fence_proxy_alias_expansion": proxy_audit
                .fence_proxy_alias_expansion
                .into_iter()
                .map(|i| json!({
                    "severity": "warn",
                    "at": i,
                    "text": text(insns, i),
                    "note": "fence.proxy.alias lowers to LDCU c[0x0][0x2d8]&1 -> MEMBAR.SC.SYS + CCTL.IVALL (1,643c sm_103a / 800c sm_120 + full 64 KB L1D wipe); use narrow FENCE.VIEW.ASYNC.S or ld.relaxed.gpu + LDG.E.CG",
                }))
                .collect::<Vec<_>>(),
            "sts_to_async_missing_fence_s": proxy_audit
                .sts_to_async_missing_fence_s
                .into_iter()
                .map(|(sts, async_op)| json!({
                    "severity": "error",
                    "sts_at": sts,
                    "async_at": async_op,
                    "sts_text": text(insns, sts),
                    "async_text": text(insns, async_op),
                    "note": "Generic STS/STSM -> async TMA/TC requires FENCE.VIEW.ASYNC.S (0x73c6 HI bit 9=0); MEMBAR.{ALL,SC}.CTA corrupts STS.128->UTMASTG (3.8-26.1%) and UTCHMMA (7.3-8.6%) on live Blackwell silicon",
                }))
                .collect::<Vec<_>>(),
            "syncs_arrive_hoisted_above_sttm": proxy_audit
                .syncs_arrive_hoisted_above_sttm
                .into_iter()
                .map(|(sttm_before, arrive, sttm_after)| json!({
                    "severity": "error",
                    "sttm_before": sttm_before,
                    "arrive_at": arrive,
                    "sttm_after": sttm_after,
                    "arrive_text": text(insns, arrive),
                    "sttm_after_text": text(insns, sttm_after),
                    "note": "SYNCS.ARRIVE hoisted above trailing STTM on sm_103a; restore tcgen05.fence::before_thread_sync (NOP) or move SYNCS.ARRIVE strictly after all STTM stores",
                }))
                .collect::<Vec<_>>(),
            "utmacmdflush_behind_inflight_tma": proxy_audit
                .utmacmdflush_behind_inflight_tma
                .into_iter()
                .map(|(tma, flush)| json!({
                    "severity": "info",
                    "tma_at": tma,
                    "flush_at": flush,
                    "tma_text": text(insns, tma),
                    "flush_text": text(insns, flush),
                    "note": "UTMACMDFLUSH behind in-flight TMA stalls +405-847c; prefer pre-allocated tensormap tables (PreAlloc-TMA-2s)",
                }))
                .collect::<Vec<_>>(),
        });
    }
    if dep_table.arch == "sm_103a" {
        let ffma2_wall = ffma2_six_read_port_wall(insns);
        if !ffma2_wall.is_empty() {
            line["ffma2_six_read_port_wall"] = json!(ffma2_wall
                .into_iter()
                .map(|i| json!({
                    "at": i,
                    "text": text(insns, i),
                    "note": "sm_103a FFMA2_R_R_R_R with 3 distinct GPR sources and no effective .reuse (or Y=0) hits the 3.0c 6-read RF port wall (add 1 .reuse with Y=1, UR source, or duplicate GPR for 2.0c)",
                }))
                .collect::<Vec<_>>());
        }
    }
    let imad_wide_hits = imad_wide_same_parity_warnings(insns);
    if !imad_wide_hits.is_empty() {
        line["imad_wide_same_parity"] = json!(imad_wide_hits
            .into_iter()
            .map(|i| json!({
                "at": i,
                "text": text(insns, i),
                "note": "IMAD.WIDE with distinct same-parity (src0, src1) + 64b GPR src2 and 0 .reuse hits 4->5c (+25%) bank wall on both sm_120 and sm_103a (zero hardware dedup against src2; pair EO, add 1 .reuse, or move src2 to UR)",
            }))
            .collect::<Vec<_>>());
    }
    if !data.opex_y1_stall_ge12.is_empty() {
        line["opex_y1_stall_ge12"] = json!({
            "count": data.opex_y1_stall_ge12.len(),
            "findings": data
                .opex_y1_stall_ge12
                .iter()
                .map(|&i| json!({
                    "severity": "error",
                    "at": i,
                    "stall": insns[i].ctrl.stall,
                    "hand_sched": insns[i].hand_sched,
                    "text": text(insns, i),
                    "note": "RD9 P0: [Y=1, S12..S15] collapses to <=1c (S12..S13) or 2..7c (S14..S15 at W=32) on sm_103a and is illegal OPEX on sm_120; enforce Y=0 whenever stall >= 12",
                }))
                .collect::<Vec<_>>(),
        });
    }
    let wx_s01 = wx_yield_s01_to_wait_hazards(insns);
    if !wx_s01.is_empty() {
        line["wx_yield_s01_hazards"] = json!(wx_s01
            .into_iter()
            .map(|f| json!({
                "severity": f.severity,
                "producer": f.producer,
                "waiter": f.waiter,
                "bar": f.bar,
                "is_read_bar": f.is_read_bar,
                "producer_text": text(insns, f.producer),
                "waiter_text": text(insns, f.waiter),
                "note": "RD8 P0 universal Blackwell scoreboard law: [Wx/Rx:Y:S01] -> [Bx] fails 0.0% across S2UR/LDCU/S2R/LDS/LDG/MUFU/SHFL; clear Y (S01:-) or raise to >= S02:Y",
            }))
            .collect::<Vec<_>>());
    }
    let depbar_viol = depbar_stall_floor_violations(insns);
    if !depbar_viol.is_empty() {
        line["depbar_stall_violations"] = json!(depbar_viol
            .into_iter()
            .map(|f| json!({
                "severity": f.severity,
                "at": f.at,
                "stall": f.stall,
                "yield_flag": f.yield_flag,
                "text": text(insns, f.at),
                "note": "RD8 P0: DEPBAR.LE requires stall >= 4 unconditionally for BOTH Y=0 and Y=1 (S03:Y corrupts 12.5-48.8% SM120 / 38.1-55.0% sm_103a at W=32)",
            }))
            .collect::<Vec<_>>());
    }
    let sb54 = scoreboard_54_overflow_warnings(insns);
    if !sb54.is_empty() {
        line["scoreboard_54_overflow"] = json!(sb54
            .into_iter()
            .map(|f| json!({
                "severity": f.severity,
                "at": f.at,
                "bar": f.bar,
                "count": f.count,
                "text": text(insns, f.at),
                "note": "RD8: hardware scoreboard SB0..SB5 saturates at counter depth 54 (0x36) consecutive unwaited increments",
            }))
            .collect::<Vec<_>>());
    }
    let bypass_waw = ldgsts_bypass_waw_hazards(insns);
    if !bypass_waw.is_empty() {
        line["ldgsts_bypass_waw"] = json!(bypass_waw
            .into_iter()
            .map(|f| json!({
                "severity": f.severity,
                "ldgsts_at": f.ldgsts_at,
                "depbar_at": f.depbar_at,
                "sb": f.sb,
                "wait_group": f.wait_group,
                "ldgsts_text": text(insns, f.ldgsts_at),
                "depbar_text": text(insns, f.depbar_at),
                "note": "RD8 P0: single-buffered loop-invariant LDGSTS.E.BYPASS with DEPBAR.LE wait_group >= 1 corrupts 100% (4,096/4,096) overlapping SMEM words; double-buffer >= imm+1 slots or drain with DEPBAR.LE SBx, 0",
            }))
            .collect::<Vec<_>>());
    }
    let s2ur_hits = s2ur_nonuniform_sr_hazards(insns);
    if !s2ur_hits.is_empty() {
        line["s2ur_hazards"] = json!(s2ur_hits
            .into_iter()
            .map(|f| json!({
                "severity": f.severity,
                "kind": f.kind,
                "at": f.at,
                "sr": f.sr,
                "reader": f.reader,
                "text": text(insns, f.at),
                "reader_text": f.reader.map(|j| text(insns, j)),
                "note": "RD8 P0: S2UR reading non-uniform SRs (SR_TID.*/SR_LANEID/SR_VIRTID) silently returns 0 on SM120 & sm_103a; valid CTA-uniform S2UR requires a hardware Wx -> Bx completion barrier",
            }))
            .collect::<Vec<_>>());
    }
    let lds_war = unwaited_lds_addr_overwrites(insns);
    if !lds_war.is_empty() {
        line["lds_addr_war"] = json!(lds_war
            .into_iter()
            .map(|f| json!({
                "severity": f.severity,
                "lds_at": f.lds_at,
                "overwriter_at": f.overwriter_at,
                "register": format!("R{}", f.reg),
                "lds_text": text(insns, f.lds_at),
                "overwriter_text": text(insns, f.overwriter_at),
                "note": "RD8 P0: universal post-FIFO LDS_ADDR WAR on BOTH SM120 & sm_103a (320/320 corruptions through S12 behind slow MIO ops); attach Rx on LDS and wait Bx before overwriting address GPR",
            }))
            .collect::<Vec<_>>());
    }
    if crate::sched_config::energy_hints_enabled() {
        let advs = energy_advisories(insns, &dep_table.arch);
        if !advs.is_empty() {
            line["energy_advisories"] = json!(advs);
        }
        let y0_s01 = y0_s01_floor_warnings(insns);
        if !y0_s01.is_empty() {
            line["y0_s01_floor_warnings"] = json!(y0_s01
                .into_iter()
                .map(|(start, end, count)| json!({
                    "severity": "info",
                    "start": start,
                    "end": end,
                    "count": count,
                    "text": text(insns, start),
                    "note": "RD8 P1: [Y=0, S01] enforces a universal 2.000c per-warp re-issue floor across all pipes (-50% solo FFMA/FADD); set Y=1 inside compute bursts",
                }))
                .collect::<Vec<_>>());
        }
    }
    line
}

/// The JSON object of one kernel (see the module documentation).
pub fn report(kernel: &str, insns: &[Instruction], table: Option<&IsaTable>, dep_table: &DepLatTable) -> Value {
    let data = check_typed(insns, table, dep_table);
    format_report(kernel, insns, table, dep_table, &data)
}

/// Indices of `R2UR` instructions carrying a hardware write barrier (`write_bar != 7`).
/// On Blackwell silicon (`sm_120` & `sm_103a`), `R2UR` ignores `W0..W5`/`B0..B5` scoreboards.
pub fn r2ur_scoreboard_ignored(insns: &[Instruction]) -> Vec<usize> {
    insns
        .iter()
        .enumerate()
        .filter_map(|(i, insn)| {
            if insn.opcode == "R2UR" && insn.ctrl.write_bar != 7 {
                Some(i)
            } else {
                None
            }
        })
        .collect()
}

/// One read-only `BAR.SYNC.DEFER_BLOCKING` slip-past advisory finding (RD5 #017).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarSlipFinding {
    pub severity: &'static str,
    pub bar_at: usize,
    pub slip_at: Option<usize>,
    pub coupled_ops_before_block: usize,
    pub note: &'static str,
}

fn is_mio_or_cbu_barrier_blocker(op: &str) -> bool {
    matches!(
        op,
        // mio_pipe blockers
        "LDS" | "STS" | "LDSM" | "STSM" | "LDG" | "STG" | "LDL" | "STL" | "LD" | "ST"
            | "LDGSTS" | "MEMBAR" | "FENCE" | "SHFL" | "ATOM" | "ATOMG" | "ATOMS" | "RED"
            | "REDG" | "UTMALDG" | "UTMASTG" | "UTMAREDG" | "UTMAPF" | "SYNCS" | "ARRIVES"
            | "LDTM" | "STTM"
            // cbu_pipe blockers
            | "BRA" | "BRX" | "BRXU" | "WARPSYNC" | "NANOSLEEP" | "BAR" | "BSYNC" | "BSSY"
            | "CALL" | "RET" | "EXIT" | "YIELD"
    )
}

fn is_coupled_slip_alu(op: &str) -> bool {
    matches!(op, "FFMA" | "FADD" | "IADD3" | "IMAD" | "UIADD3" | "MOV")
}

/// Detect coupled-pipe timing reads (`CS2R` / `CS2UR`, severity `"high"`) or long
/// coupled ALU chains (`>= 4` ops, severity `"info"`) that slip past an open
/// `BAR.SYNC.DEFER_BLOCKING` before the first `mio_pipe` or `cbu_pipe` blocker.
pub fn bar_defer_blocking_slip_past(insns: &[Instruction]) -> Vec<BarSlipFinding> {
    let mut out = Vec::new();
    for (i, ins) in insns.iter().enumerate() {
        if !ins.opcode_full.starts_with("BAR.SYNC.DEFER_BLOCKING") {
            continue;
        }
        let mut coupled_alu = 0usize;
        let mut flagged_high = false;
        for (j, succ) in insns.iter().enumerate().skip(i + 1) {
            let op = succ.opcode.as_str();
            if is_mio_or_cbu_barrier_blocker(op) {
                break;
            }
            if matches!(op, "CS2R" | "CS2UR") {
                out.push(BarSlipFinding {
                    severity: "high",
                    bar_at: i,
                    slip_at: Some(j),
                    coupled_ops_before_block: coupled_alu,
                    note: "CS2R/CS2UR slips past BAR.SYNC.DEFER_BLOCKING (-50,048 ns); insert MEMBAR.SC.CTA or WARPSYNC.ALL before timing read",
                });
                flagged_high = true;
            } else if is_coupled_slip_alu(op) {
                coupled_alu += 1;
            }
        }
        if !flagged_high && coupled_alu >= 4 {
            out.push(BarSlipFinding {
                severity: "info",
                bar_at: i,
                slip_at: None,
                coupled_ops_before_block: coupled_alu,
                note: "Coupled-pipe ALU ops execute before BAR.SYNC.DEFER_BLOCKING blocks at the first mio_pipe/cbu_pipe instruction",
            });
        }
    }
    out
}

/// One contiguous `sm_103a` `STS.128` / `STSM.*.4` burst finding (`>= 4` stores).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StsBurstFinding {
    pub start: usize,
    pub end: usize,
    pub count: usize,
}

fn is_sts128_or_stsm4(ins: &Instruction) -> bool {
    (ins.opcode == "STS" && ins.modifiers.iter().any(|m| m == ".128"))
        || (ins.opcode == "STSM" && ins.modifiers.iter().any(|m| m == ".4"))
}

fn is_non_aliasing_addr_alu(op: &str) -> bool {
    matches!(
        op,
        "IADD3" | "IADD" | "IMAD" | "LEA" | "LOP3" | "MOV" | "SHF" | "UIADD3" | "ULEA" | "UIMAD" | "UMOV" | "NOP"
    )
}

/// Detect contiguous runs of `>= 4` `STS.128` / `STSM.*.4` stores on `sm_103a`
/// (ignoring up to 2 intervening non-aliasing address-calc ALU instructions).
pub fn sm103a_sts128_throttle_bursts(insns: &[Instruction]) -> Vec<StsBurstFinding> {
    let mut out = Vec::new();
    let mut run_start: Option<usize> = None;
    let mut run_end: usize = 0;
    let mut run_count: usize = 0;
    let mut gap_alu: usize = 0;

    let flush = |start: &mut Option<usize>, end: usize, count: &mut usize, out: &mut Vec<StsBurstFinding>| {
        if let Some(s) = *start {
            if *count >= 4 {
                out.push(StsBurstFinding {
                    start: s,
                    end,
                    count: *count,
                });
            }
        }
        *start = None;
        *count = 0;
    };

    for (i, ins) in insns.iter().enumerate() {
        if is_sts128_or_stsm4(ins) {
            if run_start.is_none() {
                run_start = Some(i);
            }
            run_end = i;
            run_count += 1;
            gap_alu = 0;
        } else if run_start.is_some() && is_non_aliasing_addr_alu(ins.opcode.as_str()) && gap_alu < 2 {
            gap_alu += 1;
        } else {
            flush(&mut run_start, run_end, &mut run_count, &mut out);
            gap_alu = 0;
        }
    }
    flush(&mut run_start, run_end, &mut run_count, &mut out);
    out
}

/// Read-only `sm_103a` 32 KB/TPC L1 I$ advisory when a kernel exceeds `32,768` code bytes.
pub fn sm103a_icache_32kb_warning(insns: &[Instruction]) -> Option<Value> {
    let code_bytes = insns.len() * 16;
    if code_bytes > 32_768 {
        Some(json!({
            "code_bytes": code_bytes,
            "l1_tpc_bytes": 32768,
            "note": "Exceeds sm_103a 32 KB/TPC L1 I$ (halved vs SM120 64 KB); low-occupancy (W=4..8) warp-spec (+7-46%) and branchy state machines (+14-64%) suffer real regressions",
        }))
    } else {
        None
    }
}

/// Indices of `FFMA2`/`FMUL2`/`FADD2` instructions that carry an operand `.reuse` flag while
/// having `Y=0` (`!ctrl.yield_flag`), which disables `.reuse` on `sm_103a` hardware.
pub fn ffma2_reuse_without_yield(insns: &[Instruction]) -> Vec<usize> {
    insns
        .iter()
        .enumerate()
        .filter_map(|(i, insn)| {
            if matches!(insn.opcode.as_str(), "FFMA2" | "FMUL2" | "FADD2")
                && !insn.ctrl.yield_flag
                && insn.raw_text.contains(".reuse")
            {
                Some(i)
            } else {
                None
            }
        })
        .collect()
}

/// One finding of Blackwell's universal zero-write-snoop 6-entry `(3 ports x 2 banks R%2)`
/// Register File Cache (RFC) hazard linter (RD7 #024 + RD8 predicated RFC semantics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RfcHazardFinding {
    /// Finding kind: `"zero_write_snoop"` (RD7) or `"predicated_d8_reuse_clear"` (RD8).
    pub kind: &'static str,
    /// Instruction index that cached `reg` via `.reuse` with `hi[45] == 1` (`yield_flag == true`).
    pub flagged: usize,
    /// Operand source slot `p` in `{0, 1, 2}` (`A / B / C`).
    pub slot: u8,
    /// Register bank `reg % 2` (`0` = Even / Bank 0, `1` = Odd / Bank 1).
    pub bank: u8,
    /// GPR index `R0..R254` (`RZ = 255` excluded).
    pub reg: u8,
    /// Instruction index of ANY execution pipe overwriting `reg` (equals `flagged` on self-overwrite).
    pub writer: usize,
    /// Later instruction reading `reg` on the same operand slot `p`.
    pub reader: usize,
    /// Accumulated stall cycles from `writer` to `reader`.
    pub stall_since_write: u32,
    /// True for self-overwriting `.reuse` instructions (`OP Rd, Rd.reuse, ...`).
    pub self_overwrite: bool,
    /// True if `writer` is a variable-latency pipe (`LDS`, `LDG`, `SHFL`, `MUFU`, ...).
    pub var_lat_writer: bool,
    /// `"error"` when `stall_since_write >= 6 || var_lat_writer` (guaranteed silent stale on
    /// SM120 & sm_103a); `"warn"` when `stall_since_write < 6` (forwarding-masked, brittle) or
    /// for `"predicated_d8_reuse_clear"`.
    pub severity: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct RfcEntry {
    reg: u8,
    flagged: usize,
    stale_writer: Option<(usize, u32, bool)>,
    predicated_reuse: bool,
}

fn is_var_latency_pipe(op: &str) -> bool {
    matches!(
        op,
        "LDS"
            | "LDG"
            | "LDL"
            | "LD"
            | "LDSM"
            | "LDC"
            | "LDTM"
            | "SHFL"
            | "MUFU"
            | "F2F"
            | "I2F"
            | "F2I"
            | "S2R"
            | "ATOM"
            | "ATOMG"
            | "ATOMS"
            | "REDUX"
            | "CREDUX"
            | "POPC"
            | "FLO"
    )
}

fn rfc_written_gprs(ins: &Instruction) -> Vec<u8> {
    let xfer = crate::reg_liveness::reg_xfer(ins);
    if xfer.known {
        return xfer.rdefs.into_iter().filter(|&r| r < 255).collect();
    }
    if let Some((defs, _uses)) = crate::sync_class::certified_xfer(ins) {
        return defs
            .into_iter()
            .filter_map(|(is_u, r)| (!is_u && r < 255).then_some(r as u8))
            .collect();
    }
    // Conservative fallback for unlisted opcodes: skip pure stores/compares/branches/barriers.
    if matches!(
        ins.opcode.as_str(),
        "STS"
            | "STG"
            | "STL"
            | "ST"
            | "STSM"
            | "STTM"
            | "RED"
            | "REDG"
            | "ISETP"
            | "FSETP"
            | "DSETP"
            | "HSETP2"
            | "BRA"
            | "JMP"
            | "BRX"
            | "JMX"
            | "BRXU"
            | "JMXU"
            | "CALL"
            | "JCAL"
            | "RET"
            | "EXIT"
            | "BAR"
            | "BARRIER"
            | "WARPSYNC"
            | "MEMBAR"
            | "FENCE"
            | "CCTL"
            | "NOP"
            | "SYNCS"
            | "ARRIVES"
            | "UTMALDG"
            | "UTMASTG"
            | "UTMAREDG"
            | "UTMAPF"
            | "UTMACMDFLUSH"
    ) {
        return Vec::new();
    }
    for op in &ins.operands {
        match op {
            crate::ir::Operand::Pred { .. } | crate::ir::Operand::UPred { .. } => continue,
            crate::ir::Operand::Reg { num, .. } if *num < 255 => return vec![*num],
            _ => break,
        }
    }
    Vec::new()
}

fn rfc_source_gpr_slots(ins: &Instruction) -> [(Option<u8>, bool); 3] {
    use crate::ir::Operand;
    let mut slots = [(None, false); 3];
    let op = ins.opcode.as_str();

    // MOV_R_R maps its single source GPR onto slot 1 (bit 123), matching store_paths::ReuseSlots.
    if op == "MOV" {
        if let Some(Operand::Reg { num, reuse, .. }) = ins.operands.get(1) {
            if *num < 255 {
                slots[1] = (Some(*num), *reuse);
            }
        }
        return slots;
    }

    let is_store_or_cmp = matches!(
        op,
        "STS"
            | "STG"
            | "STL"
            | "ST"
            | "STSM"
            | "STTM"
            | "RED"
            | "REDG"
            | "ISETP"
            | "FSETP"
            | "DSETP"
            | "HSETP2"
    );

    let mut idx = 0usize;
    if is_store_or_cmp {
        while matches!(
            ins.operands.get(idx),
            Some(Operand::Pred { .. } | Operand::UPred { .. })
        ) {
            idx += 1;
        }
    } else if matches!(op, "SHFL" | "ATOMG" | "ATOMS" | "ATOM") {
        // Leading Pred outputs + first Reg destination
        while matches!(
            ins.operands.get(idx),
            Some(Operand::Pred { .. } | Operand::UPred { .. })
        ) {
            idx += 1;
        }
        if matches!(ins.operands.get(idx), Some(Operand::Reg { .. })) {
            idx += 1;
        }
    } else {
        // General dest-first ALU / load: skip leading Pred/UPred dests, first Reg/UReg dest,
        // and any carry-out Pred/UPred dests (e.g. IADD3 Rd, PT, PT, Ra, Rb, Rc).
        while matches!(
            ins.operands.get(idx),
            Some(Operand::Pred { .. } | Operand::UPred { .. })
        ) {
            idx += 1;
        }
        if matches!(
            ins.operands.get(idx),
            Some(Operand::Reg { .. } | Operand::UReg { .. })
        ) {
            idx += 1;
        }
        while matches!(
            ins.operands.get(idx),
            Some(Operand::Pred { .. } | Operand::UPred { .. })
        ) {
            idx += 1;
        }
    }

    let mut slot = 0usize;
    for operand in ins.operands.iter().skip(idx) {
        if slot >= 3 {
            break;
        }
        match operand {
            Operand::Pred { .. } | Operand::UPred { .. } => continue,
            Operand::Reg { num, reuse, .. } => {
                if *num < 255 {
                    slots[slot] = (Some(*num), *reuse);
                }
                slot += 1;
            }
            Operand::Addr { base_reg: Some(r), .. } | Operand::Desc { base_reg: Some(r), .. } => {
                if *r < 255 {
                    slots[slot] = (Some(*r), false);
                }
                slot += 1;
            }
            _ => {
                slot += 1;
            }
        }
    }
    slots
}

fn branch_target_addrs(insns: &[Instruction]) -> std::collections::BTreeSet<u32> {
    let mut targets = std::collections::BTreeSet::new();
    for ins in insns {
        for op in &ins.operands {
            if let crate::ir::Operand::BranchTarget(addr) = *op {
                targets.insert(addr);
            }
        }
    }
    targets
}

fn is_rfc_block_reset_op(op: &str) -> bool {
    matches!(
        op,
        "BRA"
            | "JMP"
            | "BRX"
            | "JMX"
            | "BRXU"
            | "JMXU"
            | "CALL"
            | "JCAL"
            | "RET"
            | "EXIT"
            | "BAR"
            | "BARRIER"
            | "WARPSYNC"
            | "BSYNC"
    )
}

/// P0 Soundness Linter (RD7 #024 + RD8 Front U C1-C4): models Blackwell's SMSP-shared,
/// warp-switch-flushed 6-entry `(3 ports x 2 banks R%2)` RFC with:
/// - ZERO hardware write-snooping across ALL execution pipes (`MOV`, `FADD`, `FFMA`, `IADD3`,
///   `IMAD`, `LDS`, `SHFL`, `MUFU`, and self-overwriting `OP Rd, Rd.reuse, ...`);
/// - exact `(p, R%2)` read-eviction;
/// - unconditional RFC flush on `hi[45] == 0` (`!ctrl.yield_flag`, even at W=1 and even on `@!PT`),
///   and SMSP warp-switch flush on `BAR`/`WARPSYNC` (while `:Y:S01` back-to-back does NOT flush
///   even at W=32 due to GTO stickiness);
/// - predicated RFC semantics (`SM120 == sm_103a`): conservative may-allocate & may-poison-on-write
///   (`>= 1/32` lanes poisons `32/32` warps via GTO `:Y:S01`), plus `"predicated_d8_reuse_clear"`
///   warning when conditionally predicated `@P`/`@!P` carries `.reuse` or sits between a `.reuse`
///   producer and consumer on the same `(slot, bank)` (`0/32` clears `(port, bank)` even with `.reuse`).
pub fn rfc_zero_write_snoop_hazard(insns: &[Instruction]) -> Vec<RfcHazardFinding> {
    let targets = branch_target_addrs(insns);
    let mut rfc: [[Option<RfcEntry>; 2]; 3] = Default::default();
    let mut findings = Vec::new();

    for (i, ins) in insns.iter().enumerate() {
        if i > 0 && targets.contains(&ins.addr) {
            rfc = Default::default();
        }

        let never_exec = crate::sync_class::never_executes(ins);
        let is_cond_pred = !never_exec && ins.guard.as_ref().is_some_and(|g| g.pred < 7);

        // Phase A — Source Reads (at issue of `i`; skipped on @!PT / @!UPT)
        if !never_exec {
            let slots = rfc_source_gpr_slots(ins);
            for (p, &(opt_r, ru)) in slots.iter().enumerate() {
                if let Some(r) = opt_r {
                    let b = (r % 2) as usize;
                    if let Some(e) = rfc[p][b] {
                        if e.reg == r {
                            if let Some((writer, dist, var_lat)) = e.stale_writer {
                                let severity = if dist >= 6 || var_lat { "error" } else { "warn" };
                                findings.push(RfcHazardFinding {
                                    kind: "zero_write_snoop",
                                    flagged: e.flagged,
                                    slot: p as u8,
                                    bank: b as u8,
                                    reg: r,
                                    writer,
                                    reader: i,
                                    stall_since_write: dist,
                                    self_overwrite: writer == e.flagged,
                                    var_lat_writer: var_lat,
                                    severity,
                                });
                            } else if e.predicated_reuse {
                                findings.push(RfcHazardFinding {
                                    kind: "predicated_d8_reuse_clear",
                                    flagged: e.flagged,
                                    slot: p as u8,
                                    bank: b as u8,
                                    reg: r,
                                    writer: e.flagged,
                                    reader: i,
                                    stall_since_write: 0,
                                    self_overwrite: false,
                                    var_lat_writer: false,
                                    severity: "warn",
                                });
                            }
                        }
                    }
                    // Exact (p, b) Read-Eviction / Latch Update
                    if ru && ins.ctrl.yield_flag {
                        rfc[p][b] = Some(RfcEntry {
                            reg: r,
                            flagged: i,
                            stale_writer: None,
                            predicated_reuse: is_cond_pred,
                        });
                    } else if is_cond_pred {
                        // 0/32 clears (port, bank) even with .reuse (d8); mark any matching armed slot.
                        if let Some(mut prev) = rfc[p][b] {
                            if prev.reg == r && prev.stale_writer.is_none() {
                                prev.predicated_reuse = true;
                                rfc[p][b] = Some(prev);
                            } else {
                                rfc[p][b] = None;
                            }
                        }
                    } else {
                        rfc[p][b] = None;
                    }
                }
            }
        }

        // Phase B — Unconditional hi[45] == 0 Flush (even at W=1 and even on @!PT)
        if !ins.ctrl.yield_flag {
            rfc = Default::default();
        }

        // Phase C — Destination Writes (ZERO Write-Snoop across ALL pipes; skipped on @!PT)
        if !never_exec {
            let var_lat = is_var_latency_pipe(&ins.opcode);
            for rd in rfc_written_gprs(ins) {
                let b = (rd % 2) as usize;
                for slot_entries in &mut rfc {
                    if let Some(e) = &mut slot_entries[b] {
                        if e.reg == rd && e.stale_writer.is_none() {
                            e.stale_writer = Some((i, 0, var_lat));
                        }
                    }
                }
            }
        }

        // Phase D — Stall Advance
        let stall = ins.ctrl.stall as u32;
        for slot_entries in &mut rfc {
            for entry in slot_entries.iter_mut().flatten() {
                if let Some((_, ref mut dist, _)) = entry.stale_writer {
                    *dist = dist.saturating_add(stall);
                }
            }
        }

        if !never_exec && is_rfc_block_reset_op(&ins.opcode) {
            rfc = Default::default();
        }
    }
    findings
}

/// Read-only P0/P1 proxy-fence, `fence.proxy.alias`, `STTM` hoist, and in-flight TMA
/// `UTMACMDFLUSH` audit report (RD7 #025).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyFenceReport {
    /// `LDCU c[0x0][0x2d8]` + `MEMBAR.SC.SYS` + `CCTL.IVALL` (or adjacent `MEMBAR.SC.SYS` + `CCTL.IVALL`).
    pub fence_proxy_alias_expansion: Vec<usize>,
    /// P0: `(sts_idx, async_consumer_idx)` missing `FENCE.VIEW.ASYNC.S` (`MEMBAR.{ALL,SC}.CTA` insufficient!).
    pub sts_to_async_missing_fence_s: Vec<(usize, usize)>,
    /// P0 (`sm_103a`): `(sttm_before, arrive_idx, sttm_after)` where `SYNCS.ARRIVE` was hoisted above `STTM`.
    pub syncs_arrive_hoisted_above_sttm: Vec<(usize, usize, usize)>,
    /// P1: `(tma_idx, flush_idx)` where `UTMACMDFLUSH` follows in-flight `UTMALDG`/`UTMASTG` within 12 insns.
    pub utmacmdflush_behind_inflight_tma: Vec<(usize, usize)>,
}

impl ProxyFenceReport {
    pub fn is_empty(&self) -> bool {
        self.fence_proxy_alias_expansion.is_empty()
            && self.sts_to_async_missing_fence_s.is_empty()
            && self.syncs_arrive_hoisted_above_sttm.is_empty()
            && self.utmacmdflush_behind_inflight_tma.is_empty()
    }
}

fn is_membar_sc_sys(ins: &Instruction) -> bool {
    ins.opcode == "MEMBAR" && ins.opcode_full == "MEMBAR.SC.SYS"
}

fn is_cctl_ivall(ins: &Instruction) -> bool {
    ins.opcode == "CCTL" && ins.opcode_full == "CCTL.IVALL"
}

fn is_fence_view_async_s(ins: &Instruction) -> bool {
    ins.opcode == "FENCE" && ins.opcode_full == "FENCE.VIEW.ASYNC.S"
}

fn is_fence_view_async_t(ins: &Instruction) -> bool {
    ins.opcode == "FENCE" && ins.opcode_full == "FENCE.VIEW.ASYNC.T"
}

/// P0/P1 Soundness Linter #2 (RD7 #025): detects `fence.proxy.alias` expansion,
/// `STS/STSM -> UTMASTG/UTMAREDG/UTC*MMA` missing `FENCE.VIEW.ASYNC.S` (explicitly NOT
/// cleared by `MEMBAR.{ALL,SC}.CTA`), `sm_103a` `SYNCS.ARRIVE` hoisted above `STTM`, and
/// `UTMACMDFLUSH` issued within 12 instructions behind in-flight `UTMALDG`/`UTMASTG`.
pub fn proxy_fence_and_sttm_hoist_checks(insns: &[Instruction], arch: &str) -> ProxyFenceReport {
    let mut rep = ProxyFenceReport::default();
    let n = insns.len();
    let targets = branch_target_addrs(insns);
    let mut flagged_membar = std::collections::BTreeSet::new();

    // 1. fence_proxy_alias_expansion
    for (i, ins) in insns.iter().enumerate() {
        let is_alias_ldcu = matches!(ins.opcode.as_str(), "LDCU" | "LDC")
            && ins.operands.iter().any(|o| {
                matches!(
                    o,
                    crate::ir::Operand::ConstMem {
                        bank: 0,
                        offset: 0x2d8,
                        ..
                    }
                )
            });
        if is_alias_ldcu {
            let end = (i + 8).min(n.saturating_sub(1));
            let mut saw_membar: Option<usize> = None;
            let mut saw_cctl = false;
            for (j, succ) in insns.iter().enumerate().take(end + 1).skip(i + 1) {
                if is_membar_sc_sys(succ) {
                    saw_membar = Some(j);
                } else if saw_membar.is_some() && is_cctl_ivall(succ) {
                    saw_cctl = true;
                    break;
                }
            }
            if let (Some(mj), true) = (saw_membar, saw_cctl) {
                rep.fence_proxy_alias_expansion.push(i);
                flagged_membar.insert(mj);
            }
        }
    }
    for (i, ins) in insns.iter().enumerate() {
        if is_membar_sc_sys(ins) && !flagged_membar.contains(&i) {
            let end = (i + 2).min(n.saturating_sub(1));
            if insns[i + 1..=end].iter().any(is_cctl_ivall) {
                rep.fence_proxy_alias_expansion.push(i);
            }
        }
    }

    // 2. sts_to_async_missing_fence_s (cleared ONLY by FENCE.VIEW.ASYNC.S, never MEMBAR!)
    let mut dirty_sts: Option<usize> = None;
    for (i, ins) in insns.iter().enumerate() {
        if i > 0 && targets.contains(&ins.addr) {
            dirty_sts = None;
        }
        if matches!(ins.opcode.as_str(), "STS" | "STSM") {
            dirty_sts = Some(i);
        } else if is_fence_view_async_s(ins) {
            dirty_sts = None;
        } else if matches!(
            ins.opcode.as_str(),
            "UTMASTG" | "UTMAREDG" | "UTCHMMA" | "UTCQMMA" | "UTCOMMA" | "UTCMMA"
        ) {
            if let Some(sts_i) = dirty_sts {
                rep.sts_to_async_missing_fence_s.push((sts_i, i));
            }
        }
        if matches!(ins.opcode.as_str(), "EXIT" | "RET" | "BRA" | "JMP" | "BRX" | "JMX")
            && ins.guard.is_none()
        {
            dirty_sts = None;
        }
    }

    // 3. syncs_arrive_hoisted_above_sttm (sm_103a only)
    if arch == "sm_103a" {
        let mut sttm_before: Option<usize> = None;
        let mut arrive_after: Option<(usize, usize)> = None;
        for (i, ins) in insns.iter().enumerate() {
            if i > 0 && targets.contains(&ins.addr) {
                sttm_before = None;
                arrive_after = None;
            }
            if is_fence_view_async_t(ins) || is_rfc_block_reset_op(&ins.opcode) {
                sttm_before = None;
                arrive_after = None;
                continue;
            }
            if ins.opcode == "STTM" {
                if let Some((sb, ak)) = arrive_after {
                    rep.syncs_arrive_hoisted_above_sttm.push((sb, ak, i));
                }
                sttm_before = Some(i);
            } else if ins.opcode == "SYNCS" && ins.opcode_full.starts_with("SYNCS.ARRIVE") {
                if let Some(sb) = sttm_before {
                    arrive_after = Some((sb, i));
                }
            }
        }
    }

    // 4. utmacmdflush_behind_inflight_tma
    let mut last_tma: Option<usize> = None;
    for (i, ins) in insns.iter().enumerate() {
        if i > 0 && targets.contains(&ins.addr) {
            last_tma = None;
        }
        if matches!(ins.opcode.as_str(), "UTMALDG" | "UTMASTG") {
            last_tma = Some(i);
        } else if ins.opcode == "DEPBAR"
            || (ins.opcode == "SYNCS" && ins.opcode_full.contains("PHASECHK"))
            || is_rfc_block_reset_op(&ins.opcode)
        {
            last_tma = None;
        } else if ins.opcode == "UTMACMDFLUSH" {
            if let Some(tma_i) = last_tma {
                if i.saturating_sub(tma_i) <= 12 {
                    rep.utmacmdflush_behind_inflight_tma.push((tma_i, i));
                }
            }
        }
    }

    rep
}

/// Indices of `sm_103a` `FFMA2` instructions hitting the `3.0c` 6-read GPR port wall
/// (3 pairwise-distinct non-`RZ` GPR sources, no uniform/immediate source, and zero
/// effective `.reuse` — either no `.reuse` flag or `hi[45] == 0` `!yield_flag`; RD7 #024).
pub fn ffma2_six_read_port_wall(insns: &[Instruction]) -> Vec<usize> {
    use crate::ir::Operand;
    let mut out = Vec::new();
    for (i, ins) in insns.iter().enumerate() {
        if ins.opcode != "FFMA2" {
            continue;
        }
        let mut gprs = Vec::with_capacity(3);
        let mut has_non_gpr_src = false;
        let mut has_reuse = false;
        for op in ins.operands.iter().skip(1) {
            match op {
                Operand::Reg { num, reuse, .. } if *num < 255 => {
                    gprs.push(*num);
                    if *reuse {
                        has_reuse = true;
                    }
                }
                Operand::UReg { .. }
                | Operand::FloatImm(_)
                | Operand::Imm32(_)
                | Operand::Imm64(_)
                | Operand::ConstMem { .. } => {
                    has_non_gpr_src = true;
                }
                _ => {}
            }
        }
        let effective_reuse = has_reuse && ins.ctrl.yield_flag;
        if !has_non_gpr_src
            && gprs.len() == 3
            && gprs[0] != gprs[1]
            && gprs[1] != gprs[2]
            && gprs[0] != gprs[2]
            && !effective_reuse
        {
            out.push(i);
        }
    }
    out
}

/// Indices of `IMAD.WIDE` instructions hitting the Blackwell `4 -> 5c` (`+25%`) same-parity
/// bank wall on both `sm_120` and `sm_103a`: distinct same-parity `(src0, src1)` + 64-bit GPR
/// `src2` with zero effective `.reuse` (zero hardware deduplication against `src2`; RD7 #024).
pub fn imad_wide_same_parity_warnings(insns: &[Instruction]) -> Vec<usize> {
    use crate::ir::Operand;
    let mut out = Vec::new();
    for (i, ins) in insns.iter().enumerate() {
        if ins.opcode != "IMAD" || !ins.modifiers.iter().any(|m| m == ".WIDE") {
            continue;
        }
        // Skip dest Rd at index 0 and any optional predicate dests before (src0, src1, src2).
        let srcs: Vec<&Operand> = ins
            .operands
            .iter()
            .skip(1)
            .filter(|o| !matches!(o, Operand::Pred { .. } | Operand::UPred { .. }))
            .collect();
        if srcs.len() < 3 {
            continue;
        }
        if let (
            Operand::Reg { num: a, reuse: ru0, .. },
            Operand::Reg { num: b, reuse: ru1, .. },
            Operand::Reg { num: c, reuse: ru2, .. },
        ) = (srcs[0], srcs[1], srcs[2])
        {
            let effective_reuse = ins.ctrl.yield_flag && (*ru0 || *ru1 || *ru2);
            if *a < 255
                && *b < 255
                && *c < 255
                && *a != *b
                && (*a % 2) == (*b % 2)
                && !effective_reuse
            {
                out.push(i);
            }
        }
    }
    out
}

/// Opt-in RD7 `#027` calibrated energy advisories (emitted under `line["energy_advisories"]`
/// ONLY when `CUBIT_ENERGY_HINTS=1` / `SchedConfig.energy_hints == Some(true)`).
pub fn energy_advisories(insns: &[Instruction], arch: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let is_sm103a = arch == "sm_103a";
    let has_tcgen05 = insns.iter().any(|ins| {
        matches!(
            ins.opcode.as_str(),
            "UTCHMMA" | "UTCQMMA" | "UTCOMMA" | "UTCMMA"
        )
    });
    let has_hmma = insns
        .iter()
        .any(|ins| matches!(ins.opcode.as_str(), "HMMA" | "QMMA" | "OMMA"));

    // 1. Vector IMAD/IADD3 address chains in TC kernels -> UDP offload
    if has_tcgen05 || has_hmma {
        if let Some(at) = insns
            .iter()
            .position(|ins| matches!(ins.opcode.as_str(), "IMAD" | "IADD3"))
        {
            out.push(json!({
                "kind": "udp_address_offload",
                "at": at,
                "text": text(insns, at),
                "note": "Offload uniform IMAD/IADD3 address chains inside TC loops to UDP (UIMAD/UIADD3): 12-15x lower warp dyn energy on sm_103a (+4.0% @ 0% dCyc), +4.8-8.0% TDP win on sm_120",
            }));
        }
    }

    // 2. Shadow power theft: FFMA under tcgen05 (sm_103a) or MUFU.TANH under HMMA (sm_120)
    if is_sm103a && has_tcgen05 {
        if let Some(at) = insns.iter().position(|ins| ins.opcode == "FFMA") {
            out.push(json!({
                "kind": "shadow_power_theft",
                "at": at,
                "text": text(insns, at),
                "note": "sm_103a vector FFMA co-issued under tcgen05 steals -9.03% (-162.4 TF) at 0% cycle change",
            }));
        }
    } else if !is_sm103a && has_hmma {
        if let Some(at) = insns
            .iter()
            .position(|ins| ins.opcode == "MUFU" && ins.modifiers.iter().any(|m| m == ".TANH"))
        {
            out.push(json!({
                "kind": "shadow_power_theft",
                "at": at,
                "text": text(insns, at),
                "note": "sm_120 MUFU.TANH co-issued under HMMA steals -21.67% (-95.7 TF) under TDP cap",
            }));
        }
    }

    // 3. SHFL.BFLY + FMNMX warp reductions on sm_103a -> CREDUX.MAX.F32
    if is_sm103a {
        for (i, ins) in insns.iter().enumerate() {
            if ins.opcode == "SHFL" && ins.modifiers.iter().any(|m| m == ".BFLY") {
                let end = (i + 6).min(insns.len());
                if insns[i + 1..end].iter().any(|s| s.opcode == "FMNMX") {
                    out.push(json!({
                        "kind": "credux_warp_reduction",
                        "at": i,
                        "text": text(insns, i),
                        "note": "Replace SHFL.BFLY + FMNMX warp max reduction with CREDUX.MAX.F32 on sm_103a (2.47x speedup, -54.1% Joules)",
                    }));
                    break;
                }
            }
        }
    }

    // 4. F2FP.UNPACK + FFMA pairs -> HFMA2.BF16
    for (i, ins) in insns.iter().enumerate() {
        if ins.opcode == "F2FP" && ins.modifiers.iter().any(|m| m.contains("UNPACK")) {
            let end = (i + 6).min(insns.len());
            if insns[i + 1..end].iter().any(|s| s.opcode == "FFMA") {
                out.push(json!({
                    "kind": "hfma2_bf16_fusion",
                    "at": i,
                    "text": text(insns, i),
                    "note": "Fuse F2FP.UNPACK + FFMA into HFMA2.BF16 (+15.2% sm_103a / +26.5% sm_120)",
                }));
                break;
            }
        }
    }

    // 5. STS.128 bursts on sm_103a -> 2x STS.64 (+7.9% wall, -9.8% J); STS.64 bursts on sm_120 -> STS.128 (+6.1%)
    if is_sm103a {
        if let Some(b) = sm103a_sts128_throttle_bursts(insns).first() {
            out.push(json!({
                "kind": "sts_width_energy_choice",
                "at": b.start,
                "count": b.count,
                "text": text(insns, b.start),
                "note": "sm_103a STS.128 bursts lose to 2x STS.64 (+7.9% wall, -9.8% Joules; reversed on sm_120)",
            }));
        }
    } else {
        let mut run = 0usize;
        let mut start = 0usize;
        for (i, ins) in insns.iter().enumerate() {
            if ins.opcode == "STS" && ins.modifiers.iter().any(|m| m == ".64") {
                if run == 0 {
                    start = i;
                }
                run += 1;
                if run == 4 {
                    out.push(json!({
                        "kind": "sts_width_energy_choice",
                        "at": start,
                        "count": run,
                        "text": text(insns, start),
                        "note": "sm_120 STS.128 beats 2x STS.64 (+6.1% throughput, 6.66 vs 6.93 pJ/B TDP)",
                    }));
                    break;
                }
            } else if !is_non_aliasing_addr_alu(ins.opcode.as_str()) {
                run = 0;
            }
        }
    }

    // 6. Multi-op MUFU.EX2 + MUFU.RCP SiLU sequence -> MUFU.TANH
    for (i, ins) in insns.iter().enumerate() {
        if ins.opcode == "MUFU" && ins.modifiers.iter().any(|m| m == ".EX2") {
            let end = (i + 12).min(insns.len());
            if insns[i + 1..end]
                .iter()
                .any(|s| s.opcode == "MUFU" && s.modifiers.iter().any(|m| m == ".RCP"))
            {
                out.push(json!({
                    "kind": "mufu_tanh_silu",
                    "at": i,
                    "text": text(insns, i),
                    "note": "Prefer MUFU.TANH (9.91 pJ/op dyn sm_103a) over multi-op MUFU.EX2 + MUFU.RCP for SiLU on both chips",
                }));
                break;
            }
        }
    }

    out
}

// ───────────────────────── RD8 & RD9 P0/P1 Soundness Linters (A130) ─────────────────────────

/// P0 Soundness Linter (RD9): detect ANY instruction (including `hand_sched`) with
/// `stall >= 12 && yield_flag`. On `sm_103a`, `[Y=1, S12..S13]` collapses to `<= 1c` and
/// `[Y=1, S14..S15]` collapses to `2..7c` at `W=32`; on `sm_120`, `S12..S15` with `Y=1` is illegal OPEX.
pub fn opex_y1_stall_ge12(insns: &[Instruction]) -> Vec<usize> {
    insns
        .iter()
        .enumerate()
        .filter_map(|(i, ins)| (ins.ctrl.stall >= 12 && ins.ctrl.yield_flag).then_some(i))
        .collect()
}

/// One finding of Blackwell's universal `[Wx/Rx:Y:S01] -> [Bx]` scoreboard hazard (RD8 Front U C12 / T C8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WxS01Finding {
    pub producer: usize,
    pub waiter: usize,
    pub bar: u8,
    pub is_read_bar: bool,
    pub severity: &'static str,
}

fn depbar_waits_sb(ins: &Instruction, bar: u8) -> bool {
    ins.opcode == "DEPBAR"
        && matches!(ins.operands.first(), Some(crate::ir::Operand::Imm32(sb)) if *sb == bar as i64)
}

/// P0 Soundness Linter (RD8): universal `[Wx:Y:S01] -> [Bx]` (and `[Rx:Y:S01] -> [Bx]`) ban
/// across ALL producers (`S2UR`, `LDCU`, `S2R`, `LDS`, `LDG`, `MUFU`, `SHFL`, etc.), running
/// unconditionally without requiring `DepLatTable`.
pub fn wx_yield_s01_to_wait_hazards(insns: &[Instruction]) -> Vec<WxS01Finding> {
    let mut addr_to_idx = std::collections::HashMap::with_capacity(insns.len());
    for (idx, ins) in insns.iter().enumerate() {
        addr_to_idx.insert(ins.addr, idx);
    }
    let mut out = Vec::new();
    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins)
            || !ins.ctrl.yield_flag
            || ins.ctrl.stall != 1
        {
            continue;
        }
        let mut bars: Vec<(u8, bool)> = Vec::new();
        if ins.ctrl.write_bar < 6 {
            bars.push((ins.ctrl.write_bar, false));
        }
        if ins.ctrl.read_bar < 6 && ins.ctrl.read_bar != ins.ctrl.write_bar {
            bars.push((ins.ctrl.read_bar, true));
        }
        if bars.is_empty() {
            continue;
        }
        let uncond_transfer = matches!(
            ins.opcode.as_str(),
            "EXIT" | "RET" | "BRA" | "JMP" | "BRX" | "JMX" | "BRXU" | "JMXU"
        ) && ins.guard.as_ref().is_none_or(|g| g.pred >= 7)
            && !ins.operands.iter().any(|o| {
                matches!(
                    o,
                    crate::ir::Operand::Pred { num, .. } | crate::ir::Operand::UPred { num, .. }
                        if *num < 7
                )
            });
        let mut succs: Vec<usize> = Vec::new();
        if !uncond_transfer && i + 1 < insns.len() {
            succs.push(i + 1);
        }
        for op in &ins.operands {
            if let crate::ir::Operand::BranchTarget(addr) = *op {
                if let Some(&tidx) = addr_to_idx.get(&addr) {
                    if !succs.contains(&tidx) {
                        succs.push(tidx);
                    }
                }
            }
        }
        for j in succs {
            if crate::sync_class::never_executes(&insns[j]) {
                continue;
            }
            for &(bar, is_read_bar) in &bars {
                let waits = ((insns[j].ctrl.wait_mask >> bar) & 1 != 0)
                    || depbar_waits_sb(&insns[j], bar);
                if waits {
                    out.push(WxS01Finding {
                        producer: i,
                        waiter: j,
                        bar,
                        is_read_bar,
                        severity: "error",
                    });
                }
            }
        }
    }
    out
}

/// One finding of the unconditional `DEPBAR` `stall >= 4` floor (RD8 Front T C8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepbarViolation {
    pub at: usize,
    pub stall: u8,
    pub yield_flag: bool,
    pub severity: &'static str,
}

/// P0 Soundness Linter (RD8): flags any `DEPBAR` instruction with `ctrl.stall < 4` for BOTH
/// `Y=0` and `Y=1`.
pub fn depbar_stall_floor_violations(insns: &[Instruction]) -> Vec<DepbarViolation> {
    insns
        .iter()
        .enumerate()
        .filter_map(|(i, ins)| {
            if !crate::sync_class::never_executes(ins)
                && ins.opcode == "DEPBAR"
                && ins.ctrl.stall < 4
            {
                Some(DepbarViolation {
                    at: i,
                    stall: ins.ctrl.stall,
                    yield_flag: ins.ctrl.yield_flag,
                    severity: "error",
                })
            } else {
                None
            }
        })
        .collect()
}

/// One finding of Blackwell's `6 x 54 (0x36)` scoreboard counter overflow check (RD8 Front T C4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbOverflowFinding {
    pub at: usize,
    pub bar: u8,
    pub count: usize,
    pub severity: &'static str,
}

/// Advisory Soundness Linter (RD8): warns when consecutive unwaited increments on any hardware
/// scoreboard `SB0..SB5` exceed its exact counter depth of `54 (0x36)`.
pub fn scoreboard_54_overflow_warnings(insns: &[Instruction]) -> Vec<SbOverflowFinding> {
    const SB_DEPTH: usize = 54;
    let targets = branch_target_addrs(insns);
    let mut counts = [0usize; 6];
    let mut reported = [false; 6];
    let mut out = Vec::new();

    for (i, ins) in insns.iter().enumerate() {
        if i > 0 && targets.contains(&ins.addr) {
            counts = [0; 6];
            reported = [false; 6];
        }
        if crate::sync_class::never_executes(ins) {
            continue;
        }
        for b in 0..6u8 {
            if (ins.ctrl.wait_mask >> b) & 1 != 0 {
                counts[b as usize] = 0;
                reported[b as usize] = false;
            }
        }
        if ins.opcode == "DEPBAR" {
            if let Some(crate::ir::Operand::Imm32(sb)) = ins.operands.first() {
                if (0..6).contains(sb) {
                    let threshold = match ins.operands.get(1) {
                        Some(crate::ir::Operand::Imm32(v)) if *v >= 0 => *v as usize,
                        _ => 0,
                    };
                    let idx = *sb as usize;
                    counts[idx] = counts[idx].min(threshold);
                    if counts[idx] <= SB_DEPTH {
                        reported[idx] = false;
                    }
                }
            }
        }
        let wb = ins.ctrl.write_bar;
        if wb < 6 {
            let idx = wb as usize;
            counts[idx] += 1;
            if counts[idx] > SB_DEPTH && !reported[idx] {
                reported[idx] = true;
                out.push(SbOverflowFinding {
                    at: i,
                    bar: wb,
                    count: counts[idx],
                    severity: "warn",
                });
            }
        }
        let rb = ins.ctrl.read_bar;
        if rb < 6 && rb != wb {
            let idx = rb as usize;
            counts[idx] += 1;
            if counts[idx] > SB_DEPTH && !reported[idx] {
                reported[idx] = true;
                out.push(SbOverflowFinding {
                    at: i,
                    bar: rb,
                    count: counts[idx],
                    severity: "warn",
                });
            }
        }
        if matches!(ins.opcode.as_str(), "BAR" | "BARRIER" | "EXIT" | "RET") {
            counts = [0; 6];
            reported = [false; 6];
        }
    }
    out
}

/// One finding of single-buffered `LDGSTS.E.BYPASS` `wait_group >= 1` SMEM-WAW corruption (RD8 Front S C8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdgstsWawFinding {
    pub ldgsts_at: usize,
    pub depbar_at: usize,
    pub sb: u8,
    pub wait_group: u32,
    pub severity: &'static str,
}

/// P0 Soundness Linter (RD8): detects loops containing `LDGSTS.E.BYPASS` + `DEPBAR.LE SBx, imm`
/// (`imm >= 1`) where the SMEM destination is loop-invariant (not ring/XOR-buffered with
/// `>= imm + 1` disjoint slots) and no `DEPBAR.LE SBx, 0` drains before overwrite.
pub fn ldgsts_bypass_waw_hazards(insns: &[Instruction]) -> Vec<LdgstsWawFinding> {
    use crate::ir::Operand;
    let mut addr_to_idx = std::collections::HashMap::with_capacity(insns.len());
    for (idx, ins) in insns.iter().enumerate() {
        addr_to_idx.insert(ins.addr, idx);
    }
    let mut out = Vec::new();
    let mut seen_pairs = std::collections::BTreeSet::new();

    for (br_idx, ins) in insns.iter().enumerate() {
        if !matches!(ins.opcode.as_str(), "BRA" | "JMP") {
            continue;
        }
        let target_idx = ins.operands.iter().find_map(|o| match *o {
            Operand::BranchTarget(addr) => addr_to_idx.get(&addr).copied(),
            Operand::Imm32(addr) if addr >= 0 => addr_to_idx.get(&(addr as u32)).copied(),
            _ => None,
        });
        let Some(top) = target_idx else { continue };
        if top > br_idx {
            continue;
        }
        let mut ldgsts_sites: Vec<(usize, Option<u8>, Option<u8>, i64)> = Vec::new();
        let mut depbars: Vec<(usize, u8, i64)> = Vec::new();
        for (k, w) in insns.iter().enumerate().take(br_idx + 1).skip(top) {
            if crate::sync_class::never_executes(w) {
                continue;
            }
            if w.opcode == "LDGSTS"
                && (w.modifiers.iter().any(|m| m == ".BYPASS")
                    || w.opcode_full.contains(".BYPASS"))
            {
                if let Some(Operand::Addr { base_reg, ur_reg, offset, .. }) = w.operands.first() {
                    ldgsts_sites.push((k, *base_reg, *ur_reg, *offset));
                }
            } else if w.opcode == "DEPBAR" {
                if let Some(Operand::Imm32(sb)) = w.operands.first() {
                    if (0..6).contains(sb) {
                        let imm = match w.operands.get(1) {
                            Some(Operand::Imm32(v)) => *v,
                            _ => 0,
                        };
                        depbars.push((k, *sb as u8, imm));
                    }
                }
            }
        }
        if ldgsts_sites.is_empty() || depbars.is_empty() {
            continue;
        }
        let distinct_slots: std::collections::BTreeSet<(Option<u8>, Option<u8>, i64)> =
            ldgsts_sites.iter().map(|&(_, r, u, o)| (r, u, o)).collect();
        let mut written_regs = std::collections::HashSet::new();
        let mut written_uregs = std::collections::HashSet::new();
        for w in insns.iter().take(br_idx + 1).skip(top) {
            if crate::sync_class::never_executes(w) {
                continue;
            }
            for (is_u, k) in sp::dest_regs_plain(w) {
                if is_u && k < 255 {
                    written_uregs.insert(k as u8);
                } else if !is_u && k < 255 {
                    written_regs.insert(k as u8);
                }
            }
        }
        let any_addr_mutated = ldgsts_sites.iter().any(|&(_, r, u, _)| {
            r.is_some_and(|reg| reg < 255 && written_regs.contains(&reg))
                || u.is_some_and(|ur| ur < 255 && written_uregs.contains(&ur))
        });
        if any_addr_mutated {
            continue;
        }
        for &(dep_idx, sb, imm) in &depbars {
            if imm < 1 || imm == 0x36 {
                continue;
            }
            let has_full_drain = depbars.iter().any(|&(_, s2, i2)| s2 == sb && i2 == 0);
            if has_full_drain {
                continue;
            }
            if distinct_slots.len() >= (imm as usize + 1) {
                continue;
            }
            let ldgsts_at = ldgsts_sites[0].0;
            if seen_pairs.insert((ldgsts_at, dep_idx)) {
                out.push(LdgstsWawFinding {
                    ldgsts_at,
                    depbar_at: dep_idx,
                    sb,
                    wait_group: imm as u32,
                    severity: "error",
                });
            }
        }
    }
    out
}

/// One finding of the `S2UR` non-uniform SR / missing-barrier soundness check (RD8 Front U C12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S2urHazard {
    pub at: usize,
    pub kind: &'static str,
    pub sr: Option<String>,
    pub reader: Option<usize>,
    pub severity: &'static str,
}

fn s2ur_nonuniform_sr_name(ins: &Instruction) -> Option<&'static str> {
    const BAD_SRS: [&str; 5] = ["SR_TID.X", "SR_TID.Y", "SR_TID.Z", "SR_LANEID", "SR_VIRTID"];
    for op in &ins.operands {
        let s = match op {
            crate::ir::Operand::SysReg(s) | crate::ir::Operand::Label(s) => s.as_str(),
            _ => continue,
        };
        for &bad in &BAD_SRS {
            if s.eq_ignore_ascii_case(bad) {
                return Some(bad);
            }
        }
    }
    BAD_SRS
        .iter()
        .copied()
        .find(|bad| ins.raw_text.contains(bad))
}

/// P0 Soundness Linter (RD8): flags `S2UR` reading non-uniform special registers
/// (`SR_TID.{X,Y,Z}`, `SR_LANEID`, `SR_VIRTID`, which silently write `0` on SM120 & sm_103a)
/// AND flags unbarriered `S2UR` (`write_bar >= 6`) whose `URd` is read later.
pub fn s2ur_nonuniform_sr_hazards(insns: &[Instruction]) -> Vec<S2urHazard> {
    let mut out = Vec::new();
    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins) || ins.opcode != "S2UR" {
            continue;
        }
        if let Some(sr) = s2ur_nonuniform_sr_name(ins) {
            out.push(S2urHazard {
                at: i,
                kind: "nonuniform_sr_silent_zero",
                sr: Some(sr.to_string()),
                reader: None,
                severity: "error",
            });
        }
        if ins.ctrl.write_bar >= 6 {
            if let Some(crate::ir::Operand::UReg { num, is_zero: false, .. }) = ins.operands.first() {
                if *num < 255 {
                    let urd = *num as u16;
                    for (j, succ) in insns.iter().enumerate().skip(i + 1) {
                        if crate::sync_class::never_executes(succ) {
                            continue;
                        }
                        if sp::src_regs(succ).contains(&(true, urd)) {
                            out.push(S2urHazard {
                                at: i,
                                kind: "unbarriered_s2ur",
                                sr: None,
                                reader: Some(j),
                                severity: "error",
                            });
                            break;
                        }
                        if matches!(succ.opcode.as_str(), "EXIT" | "RET")
                            && succ.guard.as_ref().is_none_or(|g| g.pred >= 7)
                        {
                            break;
                        }
                        if succ.guard.as_ref().is_none_or(|g| g.pred >= 7)
                            && sp::dest_regs_plain(succ).contains(&(true, urd))
                        {
                            break;
                        }
                    }
                }
            }
        }
    }
    out
}

/// One finding of Blackwell's universal post-FIFO `LDS_ADDR` WAR hazard (RD8 Front T C7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdsAddrWarFinding {
    pub lds_at: usize,
    pub overwriter_at: usize,
    pub reg: u8,
    pub severity: &'static str,
}

fn is_mio_queue_op(op: &str) -> bool {
    matches!(
        op,
        "STG" | "STS" | "ST" | "STL" | "STSM" | "LDG" | "LDS" | "LD" | "LDL" | "LDSM"
            | "LDGSTS" | "ATOM" | "ATOMG" | "ATOMS" | "RED" | "REDG" | "SHFL" | "MUFU"
    )
}

/// P0 Soundness Linter (RD8): detects universal post-FIFO `LDS` address-GPR WAR hazards on BOTH
/// `sm_120` and `sm_103a` (an `LDS` behind any MIO op whose address GPR is overwritten before
/// `LDS`'s read barrier `Rx` or write barrier `Wx` is waited).
pub fn unwaited_lds_addr_overwrites(insns: &[Instruction]) -> Vec<LdsAddrWarFinding> {
    let targets = branch_target_addrs(insns);
    let mut out = Vec::new();
    let mut seen_mio = false;

    for (i, ins) in insns.iter().enumerate() {
        if i > 0 && targets.contains(&ins.addr) {
            seen_mio = false;
        }
        if crate::sync_class::never_executes(ins) {
            continue;
        }
        if ins.opcode == "LDS" && seen_mio {
            let addr_reg = ins.operands.iter().find_map(|o| {
                if let crate::ir::Operand::Addr { base_reg: Some(r), .. } = *o {
                    (r < 255).then_some(r)
                } else {
                    None
                }
            });
            if let Some(r) = addr_reg {
                let wb = ins.ctrl.write_bar;
                let rb = ins.ctrl.read_bar;
                let mut waited_wb = false;
                let mut waited_rb = false;
                for (j, succ) in insns.iter().enumerate().skip(i + 1) {
                    if targets.contains(&succ.addr) {
                        break;
                    }
                    if crate::sync_class::never_executes(succ) {
                        continue;
                    }
                    // Only an unguarded wait guarantees draining the barrier on all active lanes;
                    // ignore guarded `@P0 [Bx]` / `@UP0 [Bx]` waits that may not execute.
                    if succ.guard.as_ref().is_none_or(|g| g.pred >= 7) {
                        if wb < 6 && (((succ.ctrl.wait_mask >> wb) & 1 != 0) || depbar_waits_sb(succ, wb)) {
                            waited_wb = true;
                        }
                        if rb < 6 && (((succ.ctrl.wait_mask >> rb) & 1 != 0) || depbar_waits_sb(succ, rb)) {
                            waited_rb = true;
                        }
                        if waited_wb || waited_rb {
                            break;
                        }
                    }
                    if rfc_written_gprs(succ).contains(&r) {
                        out.push(LdsAddrWarFinding {
                            lds_at: i,
                            overwriter_at: j,
                            reg: r,
                            severity: "error",
                        });
                        break;
                    }
                    if is_rfc_block_reset_op(&succ.opcode)
                        || matches!(succ.opcode.as_str(), "MEMBAR" | "FENCE")
                    {
                        break;
                    }
                }
            }
        }
        if is_mio_queue_op(&ins.opcode) {
            seen_mio = true;
        } else if is_rfc_block_reset_op(&ins.opcode) {
            seen_mio = false;
        }
    }
    out
}

/// Opt-in P1 advisory (RD8 Front T C9, emitted under `CUBIT_ENERGY_HINTS=1`): detects contiguous
/// runs of `>= 4` `FFMA`/`FADD` instructions carrying `[Y=0, S01]` (which clamps per-warp re-issue
/// to a universal `2.000c` floor across all pipes, `-50%` on solo `FFMA`/`FADD`).
pub fn y0_s01_floor_warnings(insns: &[Instruction]) -> Vec<(usize, usize, usize)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut run = 0usize;
    for (i, ins) in insns.iter().enumerate() {
        let hit = !crate::sync_class::never_executes(ins)
            && matches!(ins.opcode.as_str(), "FFMA" | "FADD")
            && !ins.ctrl.yield_flag
            && ins.ctrl.stall == 1;
        if hit {
            if run == 0 {
                start = i;
            }
            run += 1;
        } else {
            if run >= 4 {
                out.push((start, i - 1, run));
            }
            run = 0;
        }
    }
    if run >= 4 {
        out.push((start, insns.len() - 1, run));
    }
    out
}

/// The `reuse` object of a kernel's line: the operand-reuse flags of its final words on every path
/// (`store_paths::reuse_flag_rewrites`) -- what was walked; `rewritten`: the law's findings (a
/// register read through a slot with the flag and written before the next reader through that
/// slot, flagged or not, on the fall-through or behind a taken branch); `apart`: the rows counted
/// apart, by kind of path (behind a word of the slot that does not execute, a wider operand);
/// `flags_apart`: the flags with no finding and such a row, by their cleanest kind;
/// `clean`: the flags with neither. `findings` lists every row (the text of the three words for
/// the law's findings only). `cubit asm` adds the object behind the encoder (the slots are read
/// off the encoded words).
pub fn reuse_json(insns: &[Instruction], findings: &[store_paths::ReuseFlagFinding], count: &store_paths::ReuseFlagCount, undecoded: usize) -> Value {
    use store_paths::ReuseFlagFinding as F;
    let list: Vec<Value> = findings
        .iter()
        .map(|f| {
            let mut row = json!({
                "flagged": f.flagged, "slot": store_paths::ReuseSlots::NAMES[f.slot].to_string(), "register": format!("R{}", f.reg),
                "writer": f.writer, "reader": f.reader, "distance": f.distance, "path": F::path_name(f.path),
            });
            if f.is_finding() {
                row["flagged_text"] = json!(text(insns, f.flagged));
                row["writer_text"] = json!(text(insns, f.writer));
                row["reader_text"] = json!(text(insns, f.reader));
            }
            row
        })
        .collect();
    let mut apart = std::collections::BTreeMap::<String, usize>::new();
    for f in findings.iter().filter(|f| !f.is_finding()) {
        *apart.entry(F::path_name(f.path)).or_default() += 1;
    }
    // per flag (word, slot): a finding, else the cleanest kind of its rows
    let mut per_flag = std::collections::BTreeMap::<(usize, usize), (bool, u32, u8)>::new();
    for f in findings {
        let rank = (!f.is_finding(), f.path.count_ones(), f.path);
        let e = per_flag.entry((f.flagged, f.slot)).or_insert(rank);
        if rank < *e {
            *e = rank;
        }
    }
    let mut flags_apart = std::collections::BTreeMap::<String, usize>::new();
    for (apart_only, _, path) in per_flag.values() {
        if *apart_only {
            *flags_apart.entry(F::path_name(*path)).or_default() += 1;
        }
    }
    json!({
        "flags": count.flags, "words": count.words, "without_yield": count.without_yield,
        "without_register": count.without_register, "uniform": count.uniform, "by_position": count.by_position,
        "to_unflagged": count.to_unflagged, "to_end": count.to_end, "to_wide": count.to_wide, "undecoded": undecoded,
        "rewritten": findings.iter().filter(|f| f.is_finding()).count(),
        "flags_rewritten": per_flag.values().filter(|r| !r.0).count(),
        "clean": count.clean,
        "apart": apart,
        "flags_apart": flags_apart,
        "findings": list,
    })
}

// ───────────────────────── a candidate against its seed ─────────────────────────

/// Version of the comparison's layout (`cubit legality-diff --json`).
pub const DIFF_SCHEMA: &str = "cubit-legality-diff-1";

/// One finding of a candidate that its seed does not have, or has farther apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffFinding {
    /// `scoreboard`, `store_paths` or `dep`
    pub list: &'static str,
    /// the finding's identity: its kind and its instruction indices (and register)
    pub key: String,
    /// the distance the seed has at this key (`None`: the seed has no such finding, or the list carries no distance)
    pub seed: Option<u64>,
    /// the candidate's distance at this key
    pub candidate: Option<u64>,
    /// the two instructions, as the candidate's line names them
    pub text: String,
}

/// What a candidate schedule has that its seed does not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Difference {
    /// the two lines are not reports of one kernel under one model and one table: why
    pub not_comparable: Option<String>,
    /// findings whose key the seed does not have
    pub new: Vec<DiffFinding>,
    /// findings the seed has too, CLOSER in the candidate: a dependency with a smaller `have`, a
    /// store whose overwriter stands at a smaller `distance`
    pub closer: Vec<DiffFinding>,
}

impl Difference {
    /// Nothing the seed does not have, and nothing closer than the seed has it.
    pub fn is_clean(&self) -> bool {
        self.not_comparable.is_none() && self.new.is_empty() && self.closer.is_empty()
    }
}

/// Maximum absolute instruction-index shift tolerated when matching an untouched
/// pre-existing finding across a zero-net-delta interior rewrite.
const MAX_INDEX_SHIFT: i64 = 16;

/// Normalize one SASS instruction line for structural index-shift matching:
/// strip optional label prefix, optional `[B...:Sxx]` control code prefix,
/// trailing `;`, and collapse surrounding whitespace.
fn normalize_insn_text(raw: &str) -> String {
    let mut s = raw.trim().trim_end_matches(';').trim();
    // Strip optional label prefix (`L_1234: ...`)
    if let Some((lbl, rest)) = s.split_once(':') {
        if !lbl.is_empty()
            && !lbl.contains('[')
            && !lbl.contains(char::is_whitespace)
            && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'$')
        {
            s = rest.trim();
        }
    }
    // Strip optional `[B...:Sxx]` control code prefix
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((_, after)) = rest.split_once(']') {
            s = after.trim();
        }
    }
    s.trim_end_matches(';').trim().to_string()
}

/// Extract an index-invariant structural signature from a `dep_stall::describe` string:
/// `"[412] <prod> -> [415] <cons> (<kind> <detail>): distance <have> < <need>..."`
fn dep_shift_signature(f: &Value) -> Option<String> {
    let text = f["text"].as_str()?;
    let (left, _) = text.split_once("): distance ")?;
    let (prod_part, cons_and_detail) = left.split_once(" -> [")?;
    let prod_raw = prod_part.strip_prefix('[')?.split_once("] ")?.1;
    let cons_rest = cons_and_detail.split_once("] ")?.1;
    let (cons_raw, detail) = cons_rest.rsplit_once(" (")?;
    let kind = f["kind"].as_str().unwrap_or("?");
    let defaulted = f["defaulted"].as_bool().unwrap_or(false);
    let need = f["need"].as_u64().unwrap_or(0);
    Some(format!(
        "dep|{kind}|{defaulted}|{need}|{detail}|{}|{}",
        normalize_insn_text(prod_raw),
        normalize_insn_text(cons_raw),
    ))
}

#[derive(Debug, Clone)]
struct KeyedEntry {
    distance: Option<u64>,
    text: String,
    idx_a: Option<u64>,
    idx_b: Option<u64>,
    idx_c: Option<u64>,
    shift_sig: Option<String>,
}

/// The keyed findings of one list of a line: key -> `KeyedEntry` (with smallest distance).
fn keyed(line: &Value, list: &'static str) -> std::collections::BTreeMap<String, KeyedEntry> {
    let mut out: std::collections::BTreeMap<String, KeyedEntry> = std::collections::BTreeMap::new();
    let Some(findings) = line[list]["findings"].as_array() else { return out };
    for f in findings {
        let s = |k: &str| f[k].as_str().unwrap_or("?").to_string();
        let n = |k: &str| f[k].as_u64().map_or("?".to_string(), |v| v.to_string());
        let (key, distance, text, idx_a, idx_b, idx_c, shift_sig) = match list {
            "scoreboard" => {
                let ot = s("other_text");
                let at = s("at_text");
                let sig = (ot != "?" && at != "?").then(|| {
                    format!(
                        "sb|{}|{}|{}|{}",
                        s("kind"),
                        s("register"),
                        normalize_insn_text(&ot),
                        normalize_insn_text(&at),
                    )
                });
                (
                    format!("{} [{}] -> [{}] {}", s("kind"), n("other"), n("at"), s("register")),
                    None,
                    format!("{} ; / {} ;", ot.trim_end_matches(';').trim_end(), at.trim_end_matches(';').trim_end()),
                    f["other"].as_u64(),
                    f["at"].as_u64(),
                    None,
                    sig,
                )
            }
            "flow" => {
                let ot = s("other_text");
                let at = s("at_text");
                let sig = (ot != "?" && at != "?").then(|| {
                    format!(
                        "flow|{}|{}|{}|{}",
                        s("kind"),
                        s("register"),
                        normalize_insn_text(&ot),
                        normalize_insn_text(&at),
                    )
                });
                (
                    format!("{} [{}] -> [{}] {}", s("kind"), n("other"), n("at"), s("register")),
                    f["distance"].as_u64(),
                    format!("{} ; / {} ;", ot.trim_end_matches(';').trim_end(), at.trim_end_matches(';').trim_end()),
                    f["other"].as_u64(),
                    f["at"].as_u64(),
                    None,
                    sig,
                )
            }
            // a flag whose register is written inside its window is wrong at any distance: by key
            "reuse" => {
                let ft = s("flagged_text");
                let rt = s("reader_text");
                let wt = s("writer_text");
                let sig = if ft != "?" && rt != "?" {
                    Some(format!(
                        "reuse|{}|{}|{}|{}|{}|{}",
                        s("path"),
                        s("register"),
                        s("slot"),
                        normalize_insn_text(&ft),
                        normalize_insn_text(&wt),
                        normalize_insn_text(&rt),
                    ))
                } else {
                    Some(format!("reuse-apart|{}|{}|{}", s("path"), s("register"), s("slot")))
                };
                (
                    format!("reuse-flag {} [{}] -> [{}] {} (slot {})", s("path"), n("flagged"), n("reader"), s("register"), s("slot")),
                    None,
                    format!("{} ; / {} ;", ft.trim_end_matches(';').trim_end(), rt.trim_end_matches(';').trim_end()),
                    f["flagged"].as_u64(),
                    f["reader"].as_u64(),
                    f["writer"].as_u64(),
                    sig,
                )
            }
            "store_paths" => {
                let st = s("store_text");
                let ow = s("overwriter_text");
                let sig = (st != "?" && ow != "?").then(|| {
                    format!(
                        "sp|{}|{}|{}|{}|{}",
                        s("class"),
                        s("register"),
                        s("operand"),
                        normalize_insn_text(&st),
                        normalize_insn_text(&ow),
                    )
                });
                (
                    format!("{} [{}] -> [{}] {} ({})", s("class"), n("store"), n("overwriter"), s("register"), s("operand")),
                    f["distance"].as_u64(),
                    format!("{} ; / {} ;", st.trim_end_matches(';').trim_end(), ow.trim_end_matches(';').trim_end()),
                    f["store"].as_u64(),
                    f["overwriter"].as_u64(),
                    None,
                    sig,
                )
            }
            _ => (
                format!("{} [{}] -> [{}]", s("kind"), n("producer"), n("consumer")),
                f["have"].as_u64(),
                s("text"),
                f["producer"].as_u64(),
                f["consumer"].as_u64(),
                None,
                dep_shift_signature(f),
            ),
        };
        let entry = KeyedEntry { distance, text, idx_a, idx_b, idx_c, shift_sig };
        match out.entry(key) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(entry);
            }
            std::collections::btree_map::Entry::Occupied(mut o) => {
                // several findings under one key (a consumer that reads two registers of one producer): the closest
                if let (Some(d), Some(old)) = (entry.distance, o.get().distance) {
                    if d < old {
                        o.insert(entry);
                    }
                }
            }
        }
    }
    out
}

/// A candidate's line against its seed's (two lines of `CUBIT_VERIFY_JSON` for one kernel): the
/// rule a gate can hold a candidate to. The counts of a line are not a verdict -- a listing of the
/// vendor's assembler has findings of every class -- and "no finding the seed does not have" is
/// not enough either: a candidate that takes one cycle off a pair the seed ALREADY reports keeps
/// every key and is one cycle closer to the hazard (12 of 14 such moves on a served kernel left
/// the three key sets identical). So the rule is: **no new key, and no key closer than the seed
/// has it** -- a dependency finding's `have`, a store path's `distance`. The scoreboard findings
/// carry no distance; they are compared by key.
///
/// Exact `[idx] -> [idx]` matching is the primary fast path. When a zero-net-delta interior
/// rewrite shifts an untouched block by a small number of slots (`<= MAX_INDEX_SHIFT`), any
/// remaining unmatched finding whose normalized `(category, register/detail, producer_text,
/// consumer_text)` matches an unconsumed seed finding at a locally shifted index is paired 1-to-1
/// as pre-existing (while still flagging any worsened distance in `closer` and failing closed on
/// any genuinely new or duplicated finding).
pub fn compare(seed: &Value, candidate: &Value) -> Difference {
    let mut d = Difference::default();
    for (what, v) in [("seed", seed), ("candidate", candidate)] {
        if v["schema"].as_str() != Some(SCHEMA) {
            d.not_comparable = Some(format!("the {what}'s line is not a `{SCHEMA}` line"));
            return d;
        }
    }
    for (field, what) in [("kernel", "kernel"), ("instructions", "instruction count"), ("sync_classes", "model (`sync_classes`)")] {
        if seed[field] != candidate[field] {
            d.not_comparable = Some(format!("another {what}: seed {}, candidate {}", seed[field], candidate[field]));
            return d;
        }
    }
    if seed["dep"]["table"] != candidate["dep"]["table"] || seed["dep"].get("edition") != candidate["dep"].get("edition") {
        d.not_comparable = Some("the two lines were made with different dependency tables".to_string());
        return d;
    }
    let lists: &[&'static str] = if seed.get("flow").is_some() && candidate.get("flow").is_some() {
        &["scoreboard", "flow", "store_paths", "dep", "reuse"]
    } else {
        &["scoreboard", "store_paths", "dep", "reuse"]
    };
    for &list in lists {
        let s = keyed(seed, list);
        let c = keyed(candidate, list);
        let mut consumed_seed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut unmatched_cand: Vec<(String, KeyedEntry)> = Vec::new();

        // Phase 1: primary fast path — exact `[idx]` key matching.
        for (key, ce) in c {
            match s.get(&key) {
                Some(se) => {
                    consumed_seed.insert(key.clone());
                    if let (Some(old), Some(cand_d)) = (se.distance, ce.distance) {
                        if cand_d < old {
                            d.closer.push(DiffFinding {
                                list,
                                key,
                                seed: Some(old),
                                candidate: Some(cand_d),
                                text: ce.text,
                            });
                        }
                    }
                }
                None => unmatched_cand.push((key, ce)),
            }
        }

        // Phase 2: 1-to-1 local index-shift matching among remaining unmatched entries.
        if !unmatched_cand.is_empty() {
            let mut rem_seed: Vec<(String, &KeyedEntry)> = s
                .iter()
                .filter(|(k, _)| !consumed_seed.contains(*k))
                .map(|(k, v)| (k.clone(), v))
                .collect();
            let require_rigid = matches!(list, "scoreboard" | "reuse");

            for (key, ce) in unmatched_cand {
                let best_match: Option<(usize, (u8, i64))> =
                    if let (Some(csig), Some(ca), Some(cb)) = (&ce.shift_sig, ce.idx_a, ce.idx_b) {
                        rem_seed
                            .iter()
                            .enumerate()
                            .filter_map(|(si, (_, se))| {
                                if se.shift_sig.as_ref() != Some(csig) {
                                    return None;
                                }
                                let (sa, sb) = (se.idx_a?, se.idx_b?);
                                let da = ca as i64 - sa as i64;
                                let db = cb as i64 - sb as i64;
                                if da.abs() > MAX_INDEX_SHIFT || db.abs() > MAX_INDEX_SHIFT {
                                    return None;
                                }
                                let rigid = da == db;
                                if require_rigid && !rigid {
                                    return None;
                                }
                                if !rigid && (da - db).abs() > 4 {
                                    return None;
                                }
                                if let (Some(cc), Some(sc)) = (ce.idx_c, se.idx_c) {
                                    if cc as i64 - sc as i64 != da {
                                        return None;
                                    }
                                }
                                // Prefer exact rigid shifts first, then smallest total index shift.
                                let rank = (if rigid { 0u8 } else { 1u8 }, da.abs() + db.abs());
                                Some((si, rank))
                            })
                            .min_by_key(|&(_, rank)| rank)
                    } else {
                        None
                    };

                if let Some((si, _)) = best_match {
                    let (_, se) = rem_seed.remove(si);
                    if let (Some(old), Some(cand_d)) = (se.distance, ce.distance) {
                        if cand_d < old {
                            d.closer.push(DiffFinding {
                                list,
                                key,
                                seed: Some(old),
                                candidate: Some(cand_d),
                                text: ce.text,
                            });
                        }
                    }
                } else {
                    d.new.push(DiffFinding {
                        list,
                        key,
                        seed: None,
                        candidate: ce.distance,
                        text: ce.text,
                    });
                }
            }
        }
    }
    // RD9 P0: fail closed whenever candidate introduces any new `[Y=1, S12..S15]` control word.
    let seed_y1 = seed["opex_y1_stall_ge12"]["count"].as_u64().unwrap_or(0);
    let cand_y1 = candidate["opex_y1_stall_ge12"]["count"].as_u64().unwrap_or(0);
    if cand_y1 > seed_y1 {
        let seed_ats: std::collections::HashSet<u64> = seed["opex_y1_stall_ge12"]["findings"]
            .as_array()
            .map(|a| a.iter().filter_map(|f| f["at"].as_u64()).collect())
            .unwrap_or_default();
        let before_new = d.new.len();
        if let Some(arr) = candidate["opex_y1_stall_ge12"]["findings"].as_array() {
            for f in arr {
                let at = f["at"].as_u64().unwrap_or(0);
                if !seed_ats.contains(&at) {
                    let st = f["stall"].as_u64().unwrap_or(12);
                    d.new.push(DiffFinding {
                        list: "opex_y1_stall_ge12",
                        key: format!("y1-stall-ge12 [{at}] S{st}"),
                        seed: None,
                        candidate: Some(st),
                        text: f["text"].as_str().unwrap_or("?").to_string(),
                    });
                }
            }
        }
        if d.new.len() == before_new {
            d.new.push(DiffFinding {
                list: "opex_y1_stall_ge12",
                key: format!("y1-stall-ge12 count {cand_y1} > {seed_y1}"),
                seed: Some(seed_y1),
                candidate: Some(cand_y1),
                text: String::new(),
            });
        }
    }
    d
}

/// The comparison as one JSON object (`cubit legality-diff --json`).
pub fn difference_json(kernel: &str, d: &Difference) -> Value {
    let list = |v: &[DiffFinding]| -> Vec<Value> {
        v.iter().map(|f| json!({"list": f.list, "key": f.key, "seed": f.seed, "candidate": f.candidate, "text": f.text})).collect()
    };
    json!({
        "schema": DIFF_SCHEMA,
        "kernel": kernel,
        "verdict": if d.is_clean() { "clean" } else if d.not_comparable.is_some() { "not-comparable" } else { "worse" },
        "not_comparable": d.not_comparable,
        "new": list(&d.new),
        "closer": list(&d.closer),
    })
}
