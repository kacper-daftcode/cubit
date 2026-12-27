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
                .map(|b| {
                    let has_stsm4 = insns[b.start..=b.end]
                        .iter()
                        .any(|x| x.opcode == "STSM" && x.modifiers.iter().any(|m| m == ".4"));
                    let hint_kind = if has_stsm4 {
                        "stsm4_to_2x_stsm2_hint"
                    } else {
                        "sts128_to_2x_sts64_hint"
                    };
                    json!({
                        "start": b.start,
                        "end": b.end,
                        "count": b.count,
                        "exceeds_mio_q_hw": b.count > 14,
                        "mio_q_hw": 14,
                        "rewrite_hint": hint_kind,
                        "note": "sm_103a 7/8 (111.97 B/cy, 4.5725 cy/op, Q_hw=14) STS.128/STSM.x4 throttle; split to 2x STSM.x2 (-5.63% pJ_tot/B) or 2x STS.64 (-4.68% pJ_tot/B) for +14.28% BW (1:1 LDS+STS interleave already hides throttle)",
                    })
                })
                .collect::<Vec<_>>());
        }
        if let Some(icache_warn) = sm103a_icache_32kb_warning(insns) {
            line["sm103a_icache_32kb_warning"] = icache_warn;
        }
    }
    if matches!(dep_table.arch.as_str(), "sm_103a" | "sm_100a") {
        let bra_hits = sm103a_bra_wrong_path_stall(insns);
        if !bra_hits.is_empty() {
            line["sm103a_bra_wrong_path_stall"] = json!(bra_hits
                .into_iter()
                .map(|i| json!({
                    "severity": "warn",
                    "at": i,
                    "stall": insns[i].ctrl.stall,
                    "text": text(insns, i),
                    "note": "RD11 B300: BRA/BRA.U/@P BRA at S01..S03 triggers 4-cycle speculative wrong-path fetch (+3.00c diagonal cliff at 0x40/0x50/0x60, +141.3% branch pJ_dyn); raise to >= S04 (S05), do NOT pad 0x40",
                }))
                .collect::<Vec<_>>());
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
    let bar_slips = bar_defer_blocking_slip_past_for_arch(insns, &dep_table.arch);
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
    // ── RD10-RD13 P0/P1 Soundness & Microarchitecture Linters ──
    let cctl_rml2 = cctl_rml2_dirty_hazard(insns);
    if !cctl_rml2.is_empty() {
        line["cctl_rml2_dirty_hazard"] = json!(cctl_rml2
            .into_iter()
            .map(|f| json!({
                "severity": f.severity,
                "at": f.at,
                "dirty_at": f.dirty_at,
                "text": text(insns, f.at),
                "dirty_text": f.dirty_at.map(|j| text(insns, j)),
                "note": f.note,
            }))
            .collect::<Vec<_>>());
    }
    let umemsets_hits = umemsets_missing_fence_view(insns);
    if !umemsets_hits.is_empty() {
        line["umemsets_missing_fence_view"] = json!(umemsets_hits
            .into_iter()
            .map(|f| json!({
                "severity": f.severity,
                "kind": f.kind,
                "umemsets_at": f.umemsets_at,
                "consumer_at": f.consumer_at,
                "umemsets_text": text(insns, f.umemsets_at),
                "consumer_text": f.consumer_at.map(|j| text(insns, j)),
                "note": f.note,
            }))
            .collect::<Vec<_>>());
    }
    if matches!(dep_table.arch.as_str(), "sm_103a" | "sm_100a") {
        let utccp_raw = utccp_to_ldtm_raw(insns);
        if !utccp_raw.is_empty() {
            line["utccp_to_ldtm_raw"] = json!(utccp_raw
                .into_iter()
                .map(|(u, l)| json!({
                    "severity": "error",
                    "utccp_at": u,
                    "ldtm_at": l,
                    "utccp_text": text(insns, u),
                    "ldtm_text": text(insns, l),
                    "note": "RD10 P0 B300: UTCCP reaching LDTM without intervening UTCBAR (tcgen05.commit) + SYNCS wait corrupts 200/200 TMEM reads",
                }))
                .collect::<Vec<_>>());
        }
        let tc2_hits = tcgen05_2cta_hazards(insns);
        if !tc2_hits.is_empty() {
            line["tcgen05_2cta_hazards"] = json!(tc2_hits
                .into_iter()
                .map(|(at, kind)| json!({
                    "severity": "error",
                    "at": at,
                    "kind": kind,
                    "text": text(insns, at),
                    "note": if kind == "2cta_multiwarp_alloc_trap719" {
                        "RD10 P0 B300: UTCATOMSWS.2CTA without single-warp election / warp-0 guard throws Trap 719"
                    } else {
                        "RD10 P0 B300: 2CTA UTC*MMA reaching SMEM overwrite or loop back-edge without multicast UTCBAR + SYNCS causes 200/200 sB WAR corruption"
                    },
                }))
                .collect::<Vec<_>>());
        }
    }
    let trap715 = arch_illegal_trap715(insns, &dep_table.arch);
    if !trap715.is_empty() {
        line["arch_illegal_trap715"] = json!(trap715
            .into_iter()
            .map(|(at, reason)| json!({
                "severity": "error",
                "at": at,
                "reason": reason,
                "arch": dep_table.arch,
                "text": text(insns, at),
            }))
            .collect::<Vec<_>>());
    }
    let ws_targets = warpsync_collective_target_hazards(insns);
    if !ws_targets.is_empty() {
        line["warpsync_collective_targets"] = json!(ws_targets
            .into_iter()
            .map(|f| json!({
                "severity": "error",
                "at": f.at,
                "pc": format!("0x{:x}", f.pc),
                "target": f.target.map(|t| if t < 0 { format!("-0x{:x}", t.unsigned_abs()) } else { format!("0x{t:x}") }),
                "endcollective_pc": f.endcollective_pc.map(|p| format!("0x{p:x}")),
                "reason": f.reason,
                "text": text(insns, f.at),
                "note": "P0 SM120 silicon trap: WARPSYNC.COLLECTIVE target must resolve to a valid 16B-aligned instruction PC >= pc + 0x10 (and strictly after its closing ENDCOLLECTIVE); stale targets throw CUDA_ERROR_ILLEGAL_INSTRUCTION (715)",
            }))
            .collect::<Vec<_>>());
    }
    let uset_hits = rd13_usetmaxreg_lint(insns, &dep_table.arch, None);
    if !uset_hits.is_empty() {
        line["usetmaxreg_ungated_inc"] = json!(uset_hits);
    }
    let bar0_hits = rd13_bar0_partial_count_trap715(insns);
    if !bar0_hits.is_empty() {
        line["bar0_partial_count"] = json!(bar0_hits
            .into_iter()
            .map(|(partial_at, full_at)| json!({
                "severity": "error",
                "partial_at": partial_at,
                "full_at": full_at,
                "partial_text": text(insns, partial_at),
                "full_text": text(insns, full_at),
                "note": "RD13 P0: mixing partial-count BAR.{SYNC,RED} 0, <count> with full-CTA BAR.SYNC 0 throws immediate CUDA_ERROR_ILLEGAL_INSTRUCTION (715); reserve BAR 0 for __syncthreads() and use BAR 1..15 for subgroups",
            }))
            .collect::<Vec<_>>());
    }
    let tx20_hits = rd13_mbar_expect_tx_20bit(insns);
    if !tx20_hits.is_empty() {
        line["expect_tx_20bit"] = json!(tx20_hits
            .into_iter()
            .map(|(at, bytes)| json!({
                "severity": "error",
                "at": at,
                "bytes": bytes,
                "max_single_bytes": 1_048_575u64,
                "text": text(insns, at),
                "note": "RD13 P0: mbarrier.expect_tx counter is 20-bit; single or cumulative SYNCS.ARRIVE.TRANS64 >= 2^20 (1,048,576 B) traps rc=719",
            }))
            .collect::<Vec<_>>());
    }
    let smem_part = rd12_tma_smem_partition_check(insns, &dep_table.arch, None);
    if !smem_part.is_empty() {
        line["smem_dual_half_partition"] = json!(smem_part);
    }
    let atoms_lint = rd12_atoms_lint_checks(insns, &dep_table.arch);
    if !atoms_lint.is_empty() {
        line["rd12_atoms_lint"] = json!(atoms_lint);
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
    bar_defer_blocking_slip_past_for_arch(insns, "sm_120")
}

/// Architecture-aware `BAR.SYNC.DEFER_BLOCKING` slip-past & B300 `>= S08` verifier (RD5 #017 + RD11).
/// On `sm_103a`/`sm_100a`, `BAR.SYNC.DEFER_BLOCKING` with `ctrl.stall < 8` STILL bypasses by
/// `8,101` cycles even when immediately followed by `MEMBAR.SC.CTA` (severity `"error"`).
pub fn bar_defer_blocking_slip_past_for_arch(insns: &[Instruction], arch: &str) -> Vec<BarSlipFinding> {
    let mut out = Vec::new();
    let is_sm10x = matches!(arch, "sm_103a" | "sm_100a");
    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins)
            || !ins.opcode_full.starts_with("BAR.SYNC.DEFER_BLOCKING")
        {
            continue;
        }
        if is_sm10x && ins.ctrl.stall < 8 {
            out.push(BarSlipFinding {
                severity: "error",
                bar_at: i,
                slip_at: None,
                coupled_ops_before_block: 0,
                note: "RD11 P0 B300: BAR.SYNC.DEFER_BLOCKING with stall < 8 bypasses by 8,101c even before MEMBAR.SC.CTA; enforce >= S08 ([Y:S08])",
            });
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
                let mut armed_bars: u8 = 0;
                if ins.ctrl.write_bar < 6 {
                    armed_bars |= 1u8 << ins.ctrl.write_bar;
                }
                if ins.ctrl.read_bar < 6 {
                    armed_bars |= 1u8 << ins.ctrl.read_bar;
                }
                let mut drained = false;
                for (j, succ) in insns.iter().enumerate().skip(i + 1) {
                    if targets.contains(&succ.addr) {
                        break;
                    }
                    if crate::sync_class::never_executes(succ) {
                        continue;
                    }
                    // Only an unguarded wait guarantees draining the barrier on all active lanes;
                    // ignore guarded `@P0 [Bx]` / `@UP0 [Bx]` waits that may not execute.
                    let unguarded = succ.guard.as_ref().is_none_or(|g| g.pred >= 7);
                    if unguarded && armed_bars != 0 {
                        for sb in 0..6u8 {
                            if (armed_bars & (1u8 << sb)) != 0
                                && (((succ.ctrl.wait_mask >> sb) & 1 != 0)
                                    || depbar_waits_sb(succ, sb))
                            {
                                drained = true;
                                break;
                            }
                        }
                        if drained {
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
                    // RT3A-09 (P1): in-order MIO batch coalescing — an unguarded later `LDS` in
                    // the same basic block (before any overwrite, branch, or barrier) enters the
                    // MIO/LSU FIFO strictly after `ins`; waiting on its `read_bar` or `write_bar`
                    // before the address overwrite drains `ins` as well.
                    if unguarded && succ.opcode == "LDS" {
                        if succ.ctrl.write_bar < 6 {
                            armed_bars |= 1u8 << succ.ctrl.write_bar;
                        }
                        if succ.ctrl.read_bar < 6 {
                            armed_bars |= 1u8 << succ.ctrl.read_bar;
                        }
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

// ───────────────────────── RD10–RD13 P0 Soundness & Microarch Linters ─────────────────────────

/// One finding of the RD10 P0 `CCTL.E.RML2` (`discard.global.L2`) dirty-write hazard checker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CctlRml2Finding {
    pub at: usize,
    pub dirty_at: Option<usize>,
    pub severity: &'static str,
    pub note: &'static str,
}

fn is_dirty_global_writer(ins: &Instruction) -> bool {
    match ins.opcode.as_str() {
        "STG" | "ATOMG" | "REDG" | "UTMASTG" | "UBLKRED" => true,
        "UBLKCP" => ins.opcode_full.contains(".G.S") || ins.opcode_full.contains(".G.G"),
        _ => false,
    }
}

/// RD10 P0 Soundness Linter: flags `CCTL.E.RML2` (`discard.global.L2`) reachable after any dirty
/// global write (`STG`/`ATOMG`/`REDG`/`UTMASTG`/`UBLKCP.G.S`/`UBLKRED`, severity `"error"`) and
/// emits a warning on standalone `CCTL.E.RML2` requiring explicit clean/dead 128 B line proof.
/// On physical SM120 (512/512) and B300 (5,632/5,632, both b8=0 & b8=1), `CCTL.E.RML2` silently
/// obliterates 100% of dirty global writes across all write modes and invalidates L1D.
pub fn cctl_rml2_dirty_hazard(insns: &[Instruction]) -> Vec<CctlRml2Finding> {
    let mut out = Vec::new();
    let mut last_dirty: Option<usize> = None;
    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins) {
            continue;
        }
        if is_dirty_global_writer(ins) {
            last_dirty = Some(i);
        } else if ins.opcode == "CCTL"
            && (ins.modifiers.iter().any(|m| m == ".RML2") || ins.opcode_full.contains(".RML2"))
        {
            if let Some(d) = last_dirty {
                out.push(CctlRml2Finding {
                    at: i,
                    dirty_at: Some(d),
                    severity: "error",
                    note: "RD10 P0: CCTL.E.RML2 reachable after dirty global write silently drops 100% of dirty writes (SM120 512/512 & B300 5,632/5,632 on b8=0/1) and wipes L1D; safe ONLY on clean/dead whole 128 B lines",
                });
            } else {
                out.push(CctlRml2Finding {
                    at: i,
                    dirty_at: None,
                    severity: "warn",
                    note: "RD10 P0 advisory: standalone CCTL.E.RML2 silently obliterates dirty L2/L1D lines (even across kernels); requires explicit clean/dead whole 128 B line proof",
                });
            }
        }
    }
    out
}

/// One finding of the RD10 P0 `UMEMSETS` missing `FENCE.VIEW.ASYNC.S` / remote-CTA DSMEM linter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UmemsetsFinding {
    pub kind: &'static str,
    pub umemsets_at: usize,
    pub consumer_at: Option<usize>,
    pub severity: &'static str,
    pub note: &'static str,
}

fn is_umemsets_smem_consumer(op: &str) -> bool {
    matches!(
        op,
        "LDS"
            | "LDSM"
            | "STS"
            | "STSM"
            | "UTMASTG"
            | "UBLKCP"
            | "UTCHMMA"
            | "UTCQMMA"
            | "UTCOMMA"
            | "UTCIMMA"
            | "UTCMMA"
    )
}

/// RD10 P0 Soundness Linter: flags `UMEMSETS` reaching SMEM consumers (`LDS`/`LDSM`/`STS`/`STSM`/
/// `UTMASTG`/`UBLKCP`/`UTC*MMA`) without an intervening `FENCE.VIEW.ASYNC.S` (`99/100` SM120,
/// `100/100` B300 cross-warp torn reads — note `BAR.SYNC` alone does NOT fence the async proxy!),
/// and flags constant remote-CTA DSMEM offsets (`>= 0x100_0000`, Trap `715`).
pub fn umemsets_missing_fence_view(insns: &[Instruction]) -> Vec<UmemsetsFinding> {
    use crate::ir::Operand;
    let mut out = Vec::new();
    let mut ur_consts: std::collections::HashMap<u8, i64> = std::collections::HashMap::new();

    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins) {
            continue;
        }
        // Track trivial UMOV URx, imm constants for remote-CTA DSMEM check.
        if ins.opcode == "UMOV" {
            if let (Some(Operand::UReg { num, is_zero: false, .. }), Some(Operand::Imm32(v))) =
                (ins.operands.first(), ins.operands.get(1))
            {
                ur_consts.insert(*num, *v);
            } else if let Some(Operand::UReg { num, is_zero: false, .. }) = ins.operands.first() {
                ur_consts.remove(num);
            }
        } else {
            for (is_u, r) in sp::dest_regs_plain(ins) {
                if is_u && r < 255 {
                    ur_consts.remove(&(r as u8));
                }
            }
        }

        if ins.opcode != "UMEMSETS" {
            continue;
        }
        // Check remote-CTA DSMEM offset (>= 0x100_0000 -> Trap 715).
        if let Some(Operand::Addr { ur_reg, offset, .. }) = ins.operands.first() {
            let base_const = ur_reg.and_then(|u| ur_consts.get(&u).copied()).unwrap_or(0);
            let total_off = base_const.saturating_add(*offset);
            if total_off >= 0x0100_0000 {
                out.push(UmemsetsFinding {
                    kind: "remote_cta_dsmem_trap715",
                    umemsets_at: i,
                    consumer_at: None,
                    severity: "error",
                    note: "RD10 P0: UMEMSETS targeting remote-CTA DSMEM offset >= 0x01000000 throws CUDA_ERROR_ILLEGAL_INSTRUCTION (715)",
                });
            }
        }
        // Forward scan until FENCE.VIEW.ASYNC.S, EXIT/RET, or first SMEM consumer.
        for (j, succ) in insns.iter().enumerate().skip(i + 1) {
            if crate::sync_class::never_executes(succ) {
                continue;
            }
            if is_fence_view_async_s(succ) {
                break;
            }
            if matches!(succ.opcode.as_str(), "EXIT" | "RET")
                && succ.guard.as_ref().is_none_or(|g| g.pred >= 7)
            {
                break;
            }
            if is_umemsets_smem_consumer(succ.opcode.as_str()) {
                out.push(UmemsetsFinding {
                    kind: "missing_fence_view_async_s",
                    umemsets_at: i,
                    consumer_at: Some(j),
                    severity: "error",
                    note: "RD10 P0: UMEMSETS reaching SMEM consumer without intervening FENCE.VIEW.ASYNC.S causes cross-warp torn reads (99/100 SM120, 100/100 B300); BAR.SYNC alone is insufficient",
                });
                break;
            }
        }
    }
    out
}

/// RD10 P0 Soundness Linter (B300 `sm_103a`/`sm_100a`): flags `UTCCP` reaching `LDTM` without an
/// intervening `UTCBAR` (`tcgen05.commit`) followed by a `SYNCS` wait (`200/200` silent RAW corruption).
pub fn utccp_to_ldtm_raw(insns: &[Instruction]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins) || ins.opcode != "UTCCP" {
            continue;
        }
        let mut saw_utcbar = false;
        let mut synced = false;
        for (j, succ) in insns.iter().enumerate().skip(i + 1) {
            if crate::sync_class::never_executes(succ) {
                continue;
            }
            if succ.opcode == "UTCBAR" {
                saw_utcbar = true;
            } else if saw_utcbar && succ.opcode == "SYNCS" {
                synced = true;
                break;
            } else if succ.opcode == "LDTM" {
                out.push((i, j));
                break;
            } else if matches!(succ.opcode.as_str(), "EXIT" | "RET")
                && succ.guard.as_ref().is_none_or(|g| g.pred >= 7)
            {
                break;
            }
        }
        let _ = synced;
    }
    out
}

/// RD10 P0 Soundness Linter (B300 `sm_103a`/`sm_100a`):
/// 1. `cta_group::2` (`2CTA`) `UTC*MMA` reaching SMEM overwrites (`STS`/`STSM`/`UTMALDG`/`UMEMSETS`)
///    or a backward loop branch without multicast `UTCBAR` + `SYNCS` (`200/200` `sB` WAR Heisenbug);
/// 2. `UTCATOMSWS.2CTA` not guarded by a single-warp election / warp-0 predicate (`Trap 719`).
pub fn tcgen05_2cta_hazards(insns: &[Instruction]) -> Vec<(usize, &'static str)> {
    use crate::ir::Operand;
    let mut addr_to_idx = std::collections::HashMap::with_capacity(insns.len());
    for (idx, ins) in insns.iter().enumerate() {
        addr_to_idx.insert(ins.addr, idx);
    }
    let mut out = Vec::new();
    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins) {
            continue;
        }
        let is_2cta = ins.opcode_full.contains(".2CTA")
            || ins.modifiers.iter().any(|m| m == ".2CTA");
        if !is_2cta {
            continue;
        }
        if ins.opcode == "UTCATOMSWS" {
            let guarded = ins.guard.as_ref().is_some_and(|g| g.pred < 7);
            if !guarded {
                out.push((i, "2cta_multiwarp_alloc_trap719"));
            }
            continue;
        }
        if matches!(
            ins.opcode.as_str(),
            "UTCQMMA" | "UTCHMMA" | "UTCOMMA" | "UTCIMMA" | "UTCMMA"
        ) {
            let mut saw_utcbar = false;
            for succ in insns.iter().skip(i + 1) {
                if crate::sync_class::never_executes(succ) {
                    continue;
                }
                if succ.opcode == "UTCBAR" {
                    saw_utcbar = true;
                } else if saw_utcbar && succ.opcode == "SYNCS" {
                    break;
                } else if matches!(
                    succ.opcode.as_str(),
                    "STS" | "STSM" | "UTMALDG" | "UMEMSETS"
                ) {
                    out.push((i, "2cta_smem_war"));
                    break;
                } else if matches!(succ.opcode.as_str(), "BRA" | "JMP") {
                    let is_back = succ.operands.iter().any(|o| match *o {
                        Operand::BranchTarget(a) => addr_to_idx.get(&a).is_some_and(|&t| t <= i),
                        _ => false,
                    });
                    if is_back {
                        out.push((i, "2cta_smem_war"));
                        break;
                    }
                } else if matches!(succ.opcode.as_str(), "EXIT" | "RET")
                    && succ.guard.as_ref().is_none_or(|g| g.pred >= 7)
                {
                    break;
                }
            }
        }
    }
    out
}

/// RD11 B300 wrong-path speculative fetch warning (`sm_103a`/`sm_100a`): flags any taken-capable
/// `BRA` / `@P BRA` / `BRA.U` with `ctrl.stall < 4` (`S01..S03` shifts `+3.00c` diagonally across
/// `0x40/0x50/0x60` and inflates branch `pJ_dyn` `+141.3%`; raise to `>= S04` / `S05`).
pub fn sm103a_bra_wrong_path_stall(insns: &[Instruction]) -> Vec<usize> {
    insns
        .iter()
        .enumerate()
        .filter_map(|(i, ins)| {
            if !crate::sync_class::never_executes(ins)
                && ins.opcode == "BRA"
                && ins.ctrl.stall < 4
            {
                Some(i)
            } else {
                None
            }
        })
        .collect()
}

/// RD10–RD13 Architecture-gated Hardware Trap `715` (and silent alias) verifier:
/// - `sm_120` / `sm_121a`: `FFMA2`, `UTMALDG.3D.W128`, `UFHADD`/`UFHFMA` with `.FTZ`/`.FMZ`,
///   `MUFU.*.F16x2` (Trap 715), `MUFU.*.BF16x2` (silent FP32 alias), `UTCATOMSWS`, `CREDUX`,
///   `VIADDMNMX`, `FMNMX3`.
/// - `sm_103a` / `sm_100a`: `CS2UR` (absent on sm_103a!), all 17 SM120 consumer UFPU/SIMD opcodes
///   (`UFADD`/`UFMUL`/`UFFMA`/`UFHADD`/`UFHFMA`/`UFSEL`/`UFSETP`/`UFMNMX`/`UFSET`/`UFRND`/`UF2I`/
///   `UF2IP`/`UI2F`/`UI2FP`/`UVIADD`/`UVIMNMX`/`MOV64IUR`), and all 14 non-`EX2` packed `MUFU`.
pub fn arch_illegal_trap715(insns: &[Instruction], arch: &str) -> Vec<(usize, &'static str)> {
    let mut out = Vec::new();
    let is_sm12x = matches!(arch, "sm_120" | "sm_121a");
    let is_sm10x = matches!(arch, "sm_103a" | "sm_100a");
    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins) {
            continue;
        }
        let op = ins.opcode.as_str();
        if is_sm12x {
            match op {
                "FFMA2" => out.push((i, "sm120_ffma2_trap715")),
                "UTCATOMSWS" => out.push((i, "sm120_utcatomsws_trap715")),
                "CREDUX" => out.push((i, "sm120_credux_trap715")),
                "VIADDMNMX" => out.push((i, "sm120_viaddmnmx_trap715")),
                "FMNMX3" => out.push((i, "sm120_fmnmx3_trap715")),
                "UTMALDG"
                    if ins.opcode_full.contains(".W128")
                        || ins.modifiers.iter().any(|m| m == ".W128") =>
                {
                    out.push((i, "sm120_utmaldg_w128_trap715"));
                }
                "UFHADD" | "UFHFMA"
                    if ins.modifiers.iter().any(|m| m == ".FTZ" || m == ".FMZ")
                        || ins.opcode_full.contains(".FTZ")
                        || ins.opcode_full.contains(".FMZ") =>
                {
                    out.push((i, "sm120_ufh_ftz_fmz_trap715"));
                }
                "MUFU" => {
                    if ins.opcode_full.contains(".F16x2") || ins.opcode_full.contains(".F16X2") {
                        out.push((i, "sm120_mufu_f16x2_trap715"));
                    } else if ins.opcode_full.contains(".BF16x2")
                        || ins.opcode_full.contains(".BF16X2")
                    {
                        out.push((i, "sm120_mufu_bf16x2_fp32_alias"));
                    }
                }
                _ => {}
            }
        } else if is_sm10x {
            match op {
                "CS2UR" => out.push((i, "sm103a_cs2ur_absent_trap715")),
                "UFADD" | "UFMUL" | "UFFMA" | "UFHADD" | "UFHFMA" | "UFSEL" | "UFSETP"
                | "UFMNMX" | "UFSET" | "UFRND" | "UF2I" | "UF2IP" | "UI2F" | "UI2FP"
                | "UVIADD" | "UVIMNMX" | "MOV64IUR" => {
                    out.push((i, "sm103a_consumer_ufpu_simd_trap715"));
                }
                "MUFU" => {
                    let packed = ins.opcode_full.contains(".F16x2")
                        || ins.opcode_full.contains(".F16X2")
                        || ins.opcode_full.contains(".BF16x2")
                        || ins.opcode_full.contains(".BF16X2");
                    let is_ex2 = ins.opcode_full.contains(".EX2")
                        || ins.modifiers.iter().any(|m| m == ".EX2");
                    if packed && !is_ex2 {
                        out.push((i, "sm103a_mufu_non_ex2_packed_trap715"));
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// P0 Soundness finding for a `WARPSYNC.COLLECTIVE` instruction whose PC-relative target
/// is unresolved, misaligned, out-of-section, `< pc + 0x10`, or lands on/before its closing
/// `ENDCOLLECTIVE` (throws `CUDA_ERROR_ILLEGAL_INSTRUCTION (715)` on live SM120 silicon).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarpsyncTargetFinding {
    pub at: usize,
    pub pc: u32,
    pub target: Option<i64>,
    pub endcollective_pc: Option<u32>,
    pub reason: &'static str,
}

/// P0 Soundness Linter: verify every live `WARPSYNC.COLLECTIVE` target points to a valid
/// in-section 16B-aligned instruction PC `>= pc + 0x10` (and strictly past its closing
/// straight-line `ENDCOLLECTIVE` when present).
pub fn warpsync_collective_target_hazards(insns: &[Instruction]) -> Vec<WarpsyncTargetFinding> {
    use crate::ir::Operand;
    let addr_of = |idx: usize| -> u32 {
        if insns[idx].addr > 0 || idx == 0 {
            insns[idx].addr
        } else {
            (idx * 16) as u32
        }
    };
    let valid_pcs: std::collections::BTreeSet<u32> = (0..insns.len()).map(&addr_of).collect();
    let mut out = Vec::new();
    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins) || ins.opcode != "WARPSYNC" {
            continue;
        }
        let is_collective = ins.opcode_full.contains("COLLECTIVE")
            || ins.modifiers.iter().any(|m| m == ".COLLECTIVE");
        if !is_collective {
            continue;
        }
        let pc = addr_of(i);
        // Locate closing ENDCOLLECTIVE in the immediate straight-line collective region (if any).
        let mut endcollective_pc: Option<u32> = None;
        for j in (i + 1)..insns.len().min(i + 17) {
            let opj = insns[j].opcode.as_str();
            if opj == "ENDCOLLECTIVE" {
                endcollective_pc = Some(addr_of(j));
                break;
            }
            if matches!(
                opj,
                "WARPSYNC" | "EXIT" | "RET" | "BRA" | "BRX" | "BRXU" | "JMP" | "JMX" | "JMXU"
            ) {
                break;
            }
        }
        let raw_target: Option<i64> = match ins.operands.last() {
            Some(Operand::BranchTarget(t)) => Some(*t as i64),
            Some(Operand::Imm32(v)) => Some(*v),
            Some(Operand::Imm64(v)) => Some(*v as i64),
            Some(Operand::Label(_)) => {
                out.push(WarpsyncTargetFinding {
                    at: i,
                    pc,
                    target: None,
                    endcollective_pc,
                    reason: "warpsync_collective_unresolved_label",
                });
                continue;
            }
            _ => {
                out.push(WarpsyncTargetFinding {
                    at: i,
                    pc,
                    target: None,
                    endcollective_pc,
                    reason: "warpsync_collective_missing_target",
                });
                continue;
            }
        };
        let Some(rt) = raw_target else { continue };
        if rt < 0 || rt > u32::MAX as i64 {
            out.push(WarpsyncTargetFinding {
                at: i,
                pc,
                target: Some(rt),
                endcollective_pc,
                reason: "warpsync_collective_target_out_of_range",
            });
            continue;
        }
        let t = rt as u32;
        if t < pc.saturating_add(0x10) {
            out.push(WarpsyncTargetFinding {
                at: i,
                pc,
                target: Some(rt),
                endcollective_pc,
                reason: "warpsync_collective_target_before_next_pc",
            });
        } else if !t.is_multiple_of(16) || !valid_pcs.contains(&t) {
            out.push(WarpsyncTargetFinding {
                at: i,
                pc,
                target: Some(rt),
                endcollective_pc,
                reason: "warpsync_collective_target_invalid_pc",
            });
        } else if let Some(ec_pc) = endcollective_pc {
            if t <= ec_pc {
                out.push(WarpsyncTargetFinding {
                    at: i,
                    pc,
                    target: Some(rt),
                    endcollective_pc: Some(ec_pc),
                    reason: "warpsync_collective_target_before_endcollective",
                });
            }
        }
    }
    out
}

/// RD13 `USETMAXREG` ungated spin-wait (`+21..44 W` leak) & `3-WG CTAPOOL = 504` cap verifier.
pub fn rd13_usetmaxreg_lint(
    insns: &[Instruction],
    arch: &str,
    reqntid_threads: Option<u32>,
) -> Vec<Value> {
    use crate::ir::Operand;
    let mut addr_to_idx = std::collections::HashMap::with_capacity(insns.len());
    for (idx, ins) in insns.iter().enumerate() {
        addr_to_idx.insert(ins.addr, idx);
    }
    let mut out = Vec::new();
    let mut alloc_targets: Vec<(usize, u32)> = Vec::new();

    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins) || ins.opcode != "USETMAXREG" {
            continue;
        }
        let is_try_alloc = ins.opcode_full.contains("TRY_ALLOC")
            || ins.modifiers.iter().any(|m| m == ".TRY_ALLOC");
        if !is_try_alloc {
            continue;
        }
        // Extract target UPx and requested register count N.
        let up_num = ins.operands.iter().find_map(|o| match *o {
            Operand::UPred { num, .. } if num < 7 => Some(num),
            _ => None,
        });
        let req_regs = ins.operands.iter().find_map(|o| match *o {
            Operand::Imm32(v) if v > 0 => Some(v as u32),
            _ => None,
        });
        if let Some(n) = req_regs {
            alloc_targets.push((i, n));
        }

        // Check if followed within 4 instructions by a tight retry `BRA.U !UPx` / `@!UPx BRA` loop.
        // RT3A-08 (P1): strictly require a backward loop branch (`target <= i`); never classify
        // forward branches as spin-wait loops.
        let has_retry_bra = insns
            .iter()
            .enumerate()
            .skip(i + 1)
            .take(4)
            .any(|(_, succ)| {
                if succ.opcode != "BRA" {
                    return false;
                }
                let matches_up = up_num.is_none_or(|u| {
                    succ.guard
                        .as_ref()
                        .is_some_and(|g| g.uniform && g.pred == u && g.negated)
                        || succ.operands.iter().any(|o| {
                            matches!(*o, Operand::UPred { num, neg: true, .. } if num == u)
                        })
                });
                let jumps_back = succ.operands.iter().any(|o| match *o {
                    Operand::BranchTarget(a) => addr_to_idx.get(&a).is_some_and(|&t| t <= i),
                    _ => false,
                });
                matches_up && jumps_back
            });

        if has_retry_bra {
            // Check preceding CFG entry path for any BAR or SYNCS gate before this TRY_ALLOC.
            let has_gate = insns[..i]
                .iter()
                .any(|p| !crate::sync_class::never_executes(p) && matches!(p.opcode.as_str(), "BAR" | "SYNCS"));
            if !has_gate {
                out.push(json!({
                    "kind": "usetmaxreg_ungated_inc",
                    "severity": "warn",
                    "at": i,
                    "arch": arch,
                    "text": text(insns, i),
                    "note": "RD13: ungated USETMAXREG.TRY_ALLOC spin-wait resolves UPx in ~12-14c (no hw backoff) and leaks +32.5..44.1 W (SM120) / +13.8..29.6 W (B300); gate behind producer-consumer BAR.SYNC/BAR.ARV or SYNCS",
                }));
            }
        }
    }

    // P0 3-WG CTAPOOL = 504 cap (384 threads = 3 warpgroups; 3 * 168 = 504 max, stranding 8 regs/thd).
    let round8 = |n: u32| n.div_ceil(8) * 8;
    if reqntid_threads == Some(384) && !alloc_targets.is_empty() {
        let sum: u32 = if alloc_targets.len() >= 3 {
            alloc_targets.iter().map(|&(_, n)| round8(n)).sum()
        } else if alloc_targets.len() == 1 {
            3 * round8(alloc_targets[0].1)
        } else {
            alloc_targets.iter().map(|&(_, n)| round8(n)).sum()
        };
        if sum > 504 {
            out.push(json!({
                "kind": "usetmaxreg_3wg_cap_504",
                "severity": "error",
                "at": alloc_targets[0].0,
                "sum_regs": sum,
                "cap_regs": 504,
                "arch": arch,
                "text": text(insns, alloc_targets[0].0),
                "note": "RD13 P0: 3-WG (384-thread) CTAPOOL hardware cap is strictly 504 regs/thread (3x168, stranding 8 regs); static allocation sum > 504 causes guaranteed silent TRY_ALLOC deadlock",
            }));
        }
    } else if reqntid_threads.is_none() && alloc_targets.len() == 3 {
        let sum: u32 = alloc_targets.iter().map(|&(_, n)| round8(n)).sum();
        if sum > 504 {
            out.push(json!({
                "kind": "usetmaxreg_3wg_cap_504",
                "severity": "warn",
                "at": alloc_targets[0].0,
                "sum_regs": sum,
                "cap_regs": 504,
                "arch": arch,
                "text": text(insns, alloc_targets[0].0),
                "note": "RD13 P0: 3 USETMAXREG.TRY_ALLOC targets sum to > 504 regs (3-WG CTAPOOL cap is 504; deadlocks if 3 warpgroups co-allocate)",
            }));
        }
    }

    out
}

/// RD13 P0 `BAR 0` partial-count mismatch Trap `715`: flags any kernel combining partial-count
/// `BAR.{SYNC,RED} 0x0, <nonzero_count>` with full-CTA `BAR.SYNC 0x0`.
pub fn rd13_bar0_partial_count_trap715(insns: &[Instruction]) -> Vec<(usize, usize)> {
    use crate::ir::Operand;
    let mut partial_bar0: Vec<usize> = Vec::new();
    let mut full_bar0: Vec<usize> = Vec::new();

    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins) || ins.opcode != "BAR" {
            continue;
        }
        let is_sync_or_red = ins.opcode_full.contains(".SYNC") || ins.opcode_full.contains(".RED");
        if !is_sync_or_red {
            continue;
        }
        let Some(Operand::Imm32(bar_id)) = ins.operands.first() else {
            continue;
        };
        if *bar_id != 0 {
            continue;
        }
        // Full-CTA BAR.SYNC 0 has 1 immediate operand (or count == 0); partial-count has 2nd Imm32 > 0 or Reg.
        let count_op = ins.operands.get(1);
        let is_partial = match count_op {
            Some(Operand::Imm32(c)) => *c > 0,
            Some(Operand::Reg { .. }) => true,
            _ => false,
        };
        if is_partial {
            partial_bar0.push(i);
        } else if ins.opcode_full.contains(".SYNC") {
            full_bar0.push(i);
        }
    }

    let mut out = Vec::new();
    if let (Some(&p), Some(&f)) = (partial_bar0.first(), full_bar0.first()) {
        out.push((p, f));
    }
    out
}

/// RD13 P0 `20`-bit `mbarrier.expect_tx` trap (`rc = 719`): flags any `SYNCS.ARRIVE.TRANS64` whose
/// immediate or statically constant-loaded byte count is `>= 1,048,576` (`2^20`).
pub fn rd13_mbar_expect_tx_20bit(insns: &[Instruction]) -> Vec<(usize, u64)> {
    use crate::ir::Operand;
    const LIMIT: u64 = 1_048_576; // 2^20
    let mut reg_consts: std::collections::HashMap<(bool, u8), u64> = std::collections::HashMap::new();
    let mut out = Vec::new();

    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins) {
            continue;
        }
        if ins.opcode == "MOV" {
            if let (Some(Operand::Reg { num, .. }), Some(Operand::Imm32(v))) =
                (ins.operands.first(), ins.operands.get(1))
            {
                if *num < 255 && *v >= 0 {
                    reg_consts.insert((false, *num), *v as u64);
                }
            } else if let Some(Operand::Reg { num, .. }) = ins.operands.first() {
                reg_consts.remove(&(false, *num));
            }
        } else if ins.opcode == "UMOV" {
            if let (Some(Operand::UReg { num, is_zero: false, .. }), Some(Operand::Imm32(v))) =
                (ins.operands.first(), ins.operands.get(1))
            {
                if *num < 255 && *v >= 0 {
                    reg_consts.insert((true, *num), *v as u64);
                }
            } else if let Some(Operand::UReg { num, is_zero: false, .. }) = ins.operands.first() {
                reg_consts.remove(&(true, *num));
            }
        } else if ins.opcode == "SYNCS"
            && (ins.opcode_full.contains("TRANS64") || ins.modifiers.iter().any(|m| m == ".TRANS64"))
            && (ins.opcode_full.contains("ARRIVE") || ins.modifiers.iter().any(|m| m == ".ARRIVE"))
        {
            // Check explicit immediate byte count OR constant-loaded register operand.
            let mut found: Option<u64> = None;
            for o in &ins.operands {
                match *o {
                    Operand::Imm32(v) if v >= LIMIT as i64 => {
                        found = Some(v as u64);
                        break;
                    }
                    Operand::Imm64(v) if v >= LIMIT => {
                        found = Some(v);
                        break;
                    }
                    Operand::Reg { num, .. } => {
                        if let Some(&v) = reg_consts.get(&(false, num)) {
                            if v >= LIMIT {
                                found = Some(v);
                                break;
                            }
                        }
                    }
                    Operand::UReg { num, is_zero: false, .. } => {
                        if let Some(&v) = reg_consts.get(&(true, num)) {
                            if v >= LIMIT {
                                found = Some(v);
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(bytes) = found {
                out.push((i, bytes));
            }
        } else {
            for (is_u, r) in sp::dest_regs_plain(ins) {
                if r < 255 {
                    reg_consts.remove(&(is_u, r as u8));
                }
            }
        }
    }
    out
}

/// RD12 Physical Dual-Half SMEM Partition Checker (`bit 16 / 64 KiB` on SM120/SM121a vs
/// `bit 17 / 128 KiB` on B300 `sm_103a`/`sm_100a`).
/// Flags SAME-direction async TMA/LDGSTS + warp SMEM (`W+W`: `UBLKCP.S.G`/`LDGSTS` + `STS`/`STSM`;
/// `R+R`: `UBLKCP.G.S` + `LDS`/`LDSM`) when known SMEM offsets sit in the SAME physical half.
/// Opposite-direction (`W+R` or `R+W`) is explicitly exempted (`149-217 B/cy` within one half).
pub fn rd12_tma_smem_partition_check(
    insns: &[Instruction],
    arch: &str,
    dyn_smem_bytes: Option<u32>,
) -> Vec<Value> {
    use crate::ir::Operand;
    let (split_bit, split_mask): (u32, u64) = if matches!(arch, "sm_103a" | "sm_100a") {
        (17, 1u64 << 17) // 128 KiB (0x20000)
    } else {
        (16, 1u64 << 16) // 64 KiB (0x10000)
    };
    if let Some(sz) = dyn_smem_bytes {
        if (sz as u64) < split_mask {
            return Vec::new();
        }
    }

    let mut reg_consts: std::collections::HashMap<(bool, u8), i64> = std::collections::HashMap::new();
    // (idx, is_smem_write, known_smem_addr)
    let mut async_ops: Vec<(usize, bool, u64)> = Vec::new();
    let mut warp_ops: Vec<(usize, bool, u64)> = Vec::new();

    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins) {
            continue;
        }
        if ins.opcode == "MOV" {
            if let (Some(Operand::Reg { num, .. }), Some(Operand::Imm32(v))) =
                (ins.operands.first(), ins.operands.get(1))
            {
                if *num < 255 {
                    reg_consts.insert((false, *num), *v);
                }
            } else if let Some(Operand::Reg { num, .. }) = ins.operands.first() {
                reg_consts.remove(&(false, *num));
            }
            continue;
        }
        if ins.opcode == "UMOV" {
            if let (Some(Operand::UReg { num, is_zero: false, .. }), Some(Operand::Imm32(v))) =
                (ins.operands.first(), ins.operands.get(1))
            {
                if *num < 255 {
                    reg_consts.insert((true, *num), *v);
                }
            } else if let Some(Operand::UReg { num, is_zero: false, .. }) = ins.operands.first() {
                reg_consts.remove(&(true, *num));
            }
            continue;
        }

        // RT3A-07 (P1): strictly return `None` whenever `base_reg` or `ur_reg` is dynamic/unknown
        // (never fall through to `Some(offset)` / `Some(0)`).
        let resolve_addr = |op: &Operand, rc: &std::collections::HashMap<(bool, u8), i64>| -> Option<u64> {
            if let Operand::Addr { base_reg, ur_reg, offset, .. } = *op {
                let b = match base_reg {
                    None | Some(255) => 0i64,
                    Some(r) => *rc.get(&(false, r))?,
                };
                let u = match ur_reg {
                    None | Some(255) => 0i64,
                    Some(r) => *rc.get(&(true, r))?,
                };
                let sum = b.checked_add(u)?.checked_add(offset)?;
                if sum >= 0 {
                    return Some(sum as u64);
                }
            }
            None
        };

        match ins.opcode.as_str() {
            "UBLKCP" => {
                // `.S.G` writes SMEM (G2S), `.G.S` reads SMEM (S2G).
                let is_write = ins.opcode_full.contains(".S.G");
                let is_read = ins.opcode_full.contains(".G.S");
                let smem_op = if is_write {
                    ins.operands.first()
                } else if is_read {
                    ins.operands.get(1)
                } else {
                    None
                };
                if let Some(op) = smem_op {
                    if let Some(addr) = resolve_addr(op, &reg_consts) {
                        async_ops.push((i, is_write, addr));
                    }
                }
            }
            "LDGSTS" => {
                // LDGSTS writes SMEM (operand 0).
                if let Some(op) = ins.operands.first() {
                    if let Some(addr) = resolve_addr(op, &reg_consts) {
                        async_ops.push((i, true, addr));
                    }
                }
            }
            "STS" | "STSM" => {
                if let Some(op) = ins.operands.first() {
                    if let Some(addr) = resolve_addr(op, &reg_consts) {
                        warp_ops.push((i, true, addr));
                    }
                }
            }
            "LDS" | "LDSM" => {
                if let Some(op) = ins.operands.iter().find(|o| matches!(o, Operand::Addr { .. })) {
                    if let Some(addr) = resolve_addr(op, &reg_consts) {
                        warp_ops.push((i, false, addr));
                    }
                }
                for (is_u, r) in sp::dest_regs_plain(ins) {
                    if r < 255 {
                        reg_consts.remove(&(is_u, r as u8));
                    }
                }
            }
            _ => {
                for (is_u, r) in sp::dest_regs_plain(ins) {
                    if r < 255 {
                        reg_consts.remove(&(is_u, r as u8));
                    }
                }
            }
        }
    }

    // RT3A-07 (P1): only flag when `dyn_smem_bytes` is known `>= split_bytes` OR resolved SMEM
    // addresses explicitly prove `>= split_bytes` SMEM residency.
    let proven_ge_split = match dyn_smem_bytes {
        Some(sz) => (sz as u64) >= split_mask,
        None => async_ops
            .iter()
            .chain(warp_ops.iter())
            .any(|&(_, _, addr)| addr >= split_mask),
    };
    if !proven_ge_split {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut reported_dirs = std::collections::BTreeSet::new();
    for &(ai, a_wr, a_addr) in &async_ops {
        for &(wi, w_wr, w_addr) in &warp_ops {
            // Opposite direction (W+R or R+W) already breaks 128 B/cy within one half -> exempt!
            if a_wr != w_wr {
                continue;
            }
            if (a_addr & split_mask) == (w_addr & split_mask) {
                let dir = if a_wr { "W+W" } else { "R+R" };
                if reported_dirs.insert((dir, a_addr & split_mask)) {
                    let note = if split_bit == 17 {
                        "RD12 B300: SAME-direction async TMA/LDGSTS + warp SMEM share the same physical half (bit 17 / 128 KiB = 0x20000; note SM120's 64 KiB split FAILS on B300!). Stage across 0x20000 for 157.7 B/cy (R+R) or 174.6-191.6 B/cy (W+W w/ 2x16K mbar batching)"
                    } else {
                        "RD12 SM120: SAME-direction async TMA/LDGSTS + warp SMEM share the same physical half (bit 16 / 64 KiB = 0x10000). Stage across 0x10000 for +47.1% (W+W=146.7 B/cy) / +7.9-11.1% (R+R=156.6 B/cy)"
                    };
                    out.push(json!({
                        "severity": "warn",
                        "direction": dir,
                        "arch": arch,
                        "split_bit": split_bit,
                        "split_bytes": split_mask,
                        "async_at": ai,
                        "warp_at": wi,
                        "async_addr": a_addr,
                        "warp_addr": w_addr,
                        "async_text": text(insns, ai),
                        "warp_text": text(insns, wi),
                        "note": note,
                    }));
                }
            }
        }
    }
    out
}

/// RD12 `ATOMS` silicon-law linter: flags `ATOMS.CAST.SPIN[.64]` spin loops (zero hardware F32/U64
/// SMEM atomic ALUs on SM120 & B300) and `ATOMS.ADD`/`ATOMS.INC` `POPC` cliff candidates.
pub fn rd12_atoms_lint_checks(insns: &[Instruction], arch: &str) -> Vec<Value> {
    use crate::ir::Operand;
    let mut addr_to_idx = std::collections::HashMap::with_capacity(insns.len());
    for (idx, ins) in insns.iter().enumerate() {
        addr_to_idx.insert(ins.addr, idx);
    }
    // Collect instruction indices covered by any backward loop edge.
    let mut in_loop = vec![false; insns.len()];
    for (br_idx, ins) in insns.iter().enumerate() {
        if !matches!(ins.opcode.as_str(), "BRA" | "JMP") {
            continue;
        }
        for o in &ins.operands {
            if let Operand::BranchTarget(a) = *o {
                if let Some(&top) = addr_to_idx.get(&a) {
                    if top <= br_idx {
                        for flag in &mut in_loop[top..=br_idx] {
                            *flag = true;
                        }
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    for (i, ins) in insns.iter().enumerate() {
        if crate::sync_class::never_executes(ins) || ins.opcode != "ATOMS" {
            continue;
        }
        if ins.opcode_full.contains("POPC") {
            continue;
        }
        if ins.opcode_full.contains("CAST") && ins.opcode_full.contains("SPIN") && in_loop[i] {
            out.push(json!({
                "kind": "atoms_cast_spin_loop",
                "severity": "warn",
                "at": i,
                "arch": arch,
                "text": text(insns, i),
                "note": "RD12: SM120 & B300 have ZERO hardware F32/U64 SMEM atomic ALUs (ATOMS.CAST.SPIN = 96c SBDA / 2,828-3,433c SA lat / 1,709-2,239c CTA); replace with SHFL.BFLY + ELECT + 1-lane ATOMS (11-46x speed, 9-17x pJ_dyn)",
            }));
        } else if ins.opcode_full.contains(".INC") {
            out.push(json!({
                "kind": "atoms_popc_cliff_candidate",
                "severity": "info",
                "at": i,
                "arch": arch,
                "text": text(insns, i),
                "note": "RD12: non-POPC ATOMS.INC loses 16x (SM120) / 32x (B300) speed vs red.shared.inc.u32 [a], 0xffffffff (ATOMS.POPC.INC.32 RZ, ZERO cliff!)",
            }));
        } else if ins.opcode_full.contains(".ADD") {
            if let Some(Operand::Reg { num, .. }) = ins.operands.first() {
                if *num < 255 {
                    let rd = *num as u16;
                    let used_later = insns[i + 1..].iter().any(|s| {
                        !crate::sync_class::never_executes(s)
                            && sp::src_regs(s).contains(&(false, rd))
                    });
                    if !used_later {
                        out.push(json!({
                            "kind": "atoms_popc_cliff_candidate",
                            "severity": "warn",
                            "at": i,
                            "arch": arch,
                            "text": text(insns, i),
                            "note": "RD12: ATOMS.ADD with dead destination Rd loses 16x (SM120) / 32x (B300) speed vs ATOMS.POPC.INC.32 RZ (for +1 counters) or REDUX.SUM + ELECT + 1-lane ATOMS (2.8x speed for arbitrary U32)",
                        }));
                    }
                }
            }
        }
    }
    out
}

/// RD13 TMA 7-swizzle period alignment verifier (`% 128 != 0 -> rc=716`, `0x080` phase-shift trap).
pub fn rd13_tma_swizzle_alignment_check(offset: u64, swizzle_mode: &str) -> Option<&'static str> {
    if !offset.is_multiple_of(128) {
        return Some("tma_smem_misaligned_128b_rc716");
    }
    let req = match swizzle_mode {
        "SWZ_NONE" => 128,
        "SWZ_32B" | "ATOM_64B" => 256,
        "SWZ_64B" | "ATOM_32B" | "ATOM_32B_FLIP_8B" => 512,
        "SWZ_128B" => 1024,
        _ => 128,
    };
    if !offset.is_multiple_of(req) {
        Some("tma_swizzle_0x080_phase_shift_trap")
    } else {
        None
    }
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
    // RD10–RD13 P0: fail closed whenever candidate introduces more P0 error findings than seed.
    for p0_list in [
        "cctl_rml2_dirty_hazard",
        "umemsets_missing_fence_view",
        "utccp_to_ldtm_raw",
        "tcgen05_2cta_hazards",
        "arch_illegal_trap715",
        "warpsync_collective_targets",
        "bar0_partial_count",
        "expect_tx_20bit",
        "bar_defer_blocking_slip_past",
        "usetmaxreg_ungated_inc",
    ] {
        let count_errors = |v: &Value| -> u64 {
            v[p0_list]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter(|f| f["severity"].as_str().unwrap_or("error") == "error")
                        .count() as u64
                })
                .unwrap_or(0)
        };
        let sc = count_errors(seed);
        let cc = count_errors(candidate);
        if cc > sc {
            d.new.push(DiffFinding {
                list: p0_list,
                key: format!("{p0_list} count {cc} > {sc}"),
                seed: Some(sc),
                candidate: Some(cc),
                text: candidate[p0_list]
                    .as_array()
                    .and_then(|a| {
                        a.iter()
                            .find(|f| f["severity"].as_str().unwrap_or("error") == "error")
                            .or_else(|| a.first())
                    })
                    .and_then(|f| {
                        f["text"]
                            .as_str()
                            .or_else(|| f["bar_text"].as_str())
                            .or_else(|| f["umemsets_text"].as_str())
                            .or_else(|| f["utccp_text"].as_str())
                            .or_else(|| f["partial_text"].as_str())
                    })
                    .unwrap_or("")
                    .to_string(),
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

#[cfg(test)]
mod warpsync_target_tests {
    use super::*;
    use crate::dep_stall::DepLatTable;
    use crate::sass_file::parse_sass_file_str_strict;
    use std::path::Path;

    fn parse_k(src: &str) -> Vec<Instruction> {
        parse_sass_file_str_strict(src)
            .expect("parse")
            .kernels
            .into_iter()
            .next()
            .unwrap()
            .instructions
    }

    #[test]
    fn warpsync_collective_target_check_and_compare() {
        let dt = DepLatTable::from_json(
            &std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tables/dep_latency_sm120.json"))
                .unwrap(),
        )
        .unwrap();

        // Clean symbolic target strictly after ENDCOLLECTIVE (pc=0x20, ec=0x40, target=0x50)
        let clean = parse_k(
            ".entry k\n\
             [B------:R-:W-:Y:S01] UMOV UR24, URZ ;\n\
             [B------:R-:W-:-:S13] UMOV UR25, 0x12f00000 ;\n\
             [B------:R-:W-:-:S05] WARPSYNC.COLLECTIVE R81, L_50 ;\n\
             [B------:R-:W0:Y:S02] SHFL.IDX P5, R53, R66, R67, R80 ;\n\
             [B0-----:R-:W-:-:S05] ENDCOLLECTIVE ;\n\
             L_50:  [B------:R-:W-:Y:S01] MOV R66, R57 ;\n\
             [B------:R-:W-:-:S05] EXIT ;\n\
             .endentry\n",
        );
        assert!(warpsync_collective_target_hazards(&clean).is_empty());

        // Swarm-6A P0 trap: stale numeric target 0x30 after +0x20 prologue (points to SHFL before ENDCOLLECTIVE@0x40)
        let stale_before_ec = parse_k(
            ".entry k\n\
             [B------:R-:W-:Y:S01] UMOV UR24, URZ ;\n\
             [B------:R-:W-:-:S13] UMOV UR25, 0x12f00000 ;\n\
             [B------:R-:W-:-:S05] WARPSYNC.COLLECTIVE R81, 0x30 ;\n\
             [B------:R-:W0:Y:S02] SHFL.IDX P5, R53, R66, R67, R80 ;\n\
             [B0-----:R-:W-:-:S05] ENDCOLLECTIVE ;\n\
             [B------:R-:W-:Y:S01] MOV R66, R57 ;\n\
             [B------:R-:W-:-:S05] EXIT ;\n\
             .endentry\n",
        );
        let h_ec = warpsync_collective_target_hazards(&stale_before_ec);
        assert_eq!(h_ec.len(), 1);
        assert_eq!(h_ec[0].reason, "warpsync_collective_target_before_endcollective");

        // Compare must fail closed when candidate introduces a corrupted WARPSYNC.COLLECTIVE target
        let rep_clean = report("k", &clean, None, &dt);
        let rep_bad = report("k", &stale_before_ec, None, &dt);
        assert!(rep_clean.get("warpsync_collective_targets").is_none());
        assert_eq!(rep_bad["warpsync_collective_targets"].as_array().unwrap().len(), 1);
        let diff = compare(&rep_clean, &rep_bad);
        assert!(!diff.is_clean(), "legality::compare must fail closed on stale WARPSYNC.COLLECTIVE target");
        assert!(diff.new.iter().any(|f| f.list == "warpsync_collective_targets"));

        // Target < pc + 0x10 (self or backward) -> error
        let backward = parse_k(
            ".entry k\n\
             [B------:R-:W-:Y:S01] MOV R1, 0x1 ;\n\
             [B------:R-:W-:-:S05] WARPSYNC.COLLECTIVE R81, 0x10 ;\n\
             [B------:R-:W-:-:S05] EXIT ;\n\
             .endentry\n",
        );
        let h_bw = warpsync_collective_target_hazards(&backward);
        assert_eq!(h_bw.len(), 1);
        assert_eq!(h_bw[0].reason, "warpsync_collective_target_before_next_pc");

        // Misaligned / out-of-section PC -> error
        let oob = parse_k(
            ".entry k\n\
             [B------:R-:W-:-:S05] WARPSYNC.COLLECTIVE R81, 0x900 ;\n\
             [B------:R-:W-:-:S05] EXIT ;\n\
             .endentry\n",
        );
        let h_oob = warpsync_collective_target_hazards(&oob);
        assert_eq!(h_oob.len(), 1);
        assert_eq!(h_oob[0].reason, "warpsync_collective_target_invalid_pc");
    }
}
