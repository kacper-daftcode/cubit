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
    LegalityCheck { rep, sb, store_paths, viol, blind }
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

/// The keyed findings of one list of a line: key -> (smallest distance, text).
fn keyed(line: &Value, list: &'static str) -> std::collections::BTreeMap<String, (Option<u64>, String)> {
    let mut out: std::collections::BTreeMap<String, (Option<u64>, String)> = std::collections::BTreeMap::new();
    let Some(findings) = line[list]["findings"].as_array() else { return out };
    for f in findings {
        let s = |k: &str| f[k].as_str().unwrap_or("?").to_string();
        let n = |k: &str| f[k].as_u64().map_or("?".to_string(), |v| v.to_string());
        let (key, distance, text) = match list {
            "scoreboard" => (
                format!("{} [{}] -> [{}] {}", s("kind"), n("other"), n("at"), s("register")),
                None,
                format!("{} ; / {} ;", s("other_text").trim_end_matches(';').trim_end(), s("at_text").trim_end_matches(';').trim_end()),
            ),
            // a flag whose register is written inside its window is wrong at any distance: by key
            "reuse" => (
                format!("reuse-flag {} [{}] -> [{}] {} (slot {})", s("path"), n("flagged"), n("reader"), s("register"), s("slot")),
                None,
                format!("{} ; / {} ;", s("flagged_text").trim_end_matches(';').trim_end(), s("reader_text").trim_end_matches(';').trim_end()),
            ),
            "store_paths" => (
                format!("{} [{}] -> [{}] {} ({})", s("class"), n("store"), n("overwriter"), s("register"), s("operand")),
                f["distance"].as_u64(),
                format!("{} ; / {} ;", s("store_text").trim_end_matches(';').trim_end(), s("overwriter_text").trim_end_matches(';').trim_end()),
            ),
            _ => (format!("{} [{}] -> [{}]", s("kind"), n("producer"), n("consumer")), f["have"].as_u64(), s("text")),
        };
        let e = out.entry(key).or_insert((distance, text.clone()));
        // several findings under one key (a consumer that reads two registers of one producer): the closest
        if let (Some(d), Some(old)) = (distance, e.0) {
            if d < old {
                *e = (Some(d), text);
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
/// A key is the finding's kind and its instruction indices, so the two lines must be reports of
/// the same instruction list under the same model: another kernel, instruction count,
/// `sync_classes` or dependency table is `not_comparable`, never clean.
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
    for list in ["scoreboard", "store_paths", "dep", "reuse"] {
        let s = keyed(seed, list);
        for (key, (cand, text)) in keyed(candidate, list) {
            match s.get(&key) {
                None => d.new.push(DiffFinding { list, key, seed: None, candidate: cand, text }),
                Some((Some(old), _)) if cand.is_some_and(|c| c < *old) => {
                    d.closer.push(DiffFinding { list, key, seed: Some(*old), candidate: cand, text })
                }
                Some(_) => {}
            }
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
