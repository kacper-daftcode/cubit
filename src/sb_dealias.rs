//! Generalizable SM120 Beat-Vendor scoreboard de-aliasing & latency-class colouring rules
//! (opt-in, default off; honoured only together with `CUBIT_WAIT_POLICY=1`, KNOWN_ISSUES A104).
//!
//! Three composable, zero-hardcoding mechanisms proven on live SM120 silicon:
//!
//! 1. **`CUBIT_SB_DEALIAS=1`:**
//!    * Latency-class-aware overflow guard inside `reallocate_barriers_in()` (short/SMEM
//!      write-barrier uses never jump onto an in-flight DRAM `LDG`/`LD` or active `:R` scoreboard
//!      when a same-class scoreboard is available).
//!    * Post-colouring 2-pass multi-class `P0-4e` (`dealias_uses`): relocates `DRAM_W` / `SMEM_W` /
//!      `MUFU`/`SHFL`/`LDC` write-barrier uses that suffer early-wait aliasing strictly inside
//!      `(max(setters), min(fwd_waiters))` BEFORE emit and BEFORE `wait_drained::apply()`.
//!    * Consistent `:R` anchor across `LDG` bursts (`unify_ldg_burst_rb`): eliminates mid-burst
//!      `R/W` scoreboard cross-swaps (e.g. `R5:W1 <-> R1:W5`).
//!    * Defaults `CUBIT_RB_EARLY` to `256` (when unset) under `CUBIT_SB_KIND=wide` +
//!      `CUBIT_WAIT_DRAINED`.
//!
//! 2. **`CUBIT_SB_SM120=v5`:**
//!    * CFG-proven dead prologue-waiter pruning before colouring (`prune_dead_prologue_waiters`):
//!      removes in-loop waiters of pre-loop loads already strictly dominated by unguarded pre-loop
//!      waiters of the same scoreboard.
//!    * Early-release of stale in-loop `STS`/`STG` `:R` uses before 5-way `SMEM_W` (`LDS`/`LDSM`)
//!      windows (`early_release_sts_rb`), strictly within straight-line basic blocks.
//!    * Latency-class priority colouring (`color_sm120_v5`) with 1-SB in-loop long-horizon
//!      `DRAM_W` coalescing onto `SB5`, and FIFO LRU free-SB rotation for `SMEM_W` and `RB`
//!      (free `:R` rotation capped to `[0..=3]`).

use crate::cfg_flow::Cfg;
use crate::ir::Instruction;
use crate::scheduling_pass as sp;

/// Coarse latency class of a barrier use (pure opcode structural classification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UseClass {
    DramW,
    CopyW,
    SmemW,
    ShortW,
    Rb,
}

/// View of a barrier use passed between `scheduling_pass` and `sb_dealias`.
#[derive(Debug, Clone)]
pub(crate) struct DealiasUse {
    pub setters: Vec<usize>,
    pub waiters: Vec<usize>,
    pub is_rb: bool,
    pub segs: Vec<(usize, usize)>,
}

/// Validate `CUBIT_SB_DEALIAS` (opt-in): unset / `""` / `"0"` -> `false`, `"1"` -> `true` (when
/// `CUBIT_WAIT_POLICY=1` is active and `CUBIT_SB_KIND` is NOT `narrow`, `CR15-R2`), anything else
/// -> refusal by name.
pub fn request() -> Result<bool, String> {
    match crate::sched_config::env_var("CUBIT_SB_DEALIAS") {
        None => Ok(false),
        Some(v) if v.is_empty() || v == "0" => Ok(false),
        Some(v) if v == "1" => Ok(
            sp::wait_policy()
                && sp::sb_kind_request().ok().flatten() != Some(sp::SbKind::Narrow),
        ),
        Some(v) => Err(format!(
            "CUBIT_SB_DEALIAS={v}: expected `1` or `0` (`1`: latency-class overflow guard, 2-pass multi-class P0-4e de-aliaser, and LDG-burst consistent :R anchor under CUBIT_WAIT_POLICY=1); unset = off"
        )),
    }
}

/// Validate `CUBIT_DRAM_WAVE_COALESCE` (opt-in, `CR15-R5`): unset / `""` / `"0"` -> `false`,
/// `"1"` -> `true` (under `CUBIT_WAIT_POLICY=1`, coalesces straight-line in-loop `>= 4`-load
/// `DRAM_W` waves whose consumers all sit after the burst onto `SB5`), anything else -> refusal.
pub fn dram_wave_coalesce_request() -> Result<bool, String> {
    match crate::sched_config::env_var("CUBIT_DRAM_WAVE_COALESCE") {
        None => Ok(false),
        Some(v) if v.is_empty() || v == "0" => Ok(false),
        Some(v) if v == "1" => Ok(sp::wait_policy()),
        Some(v) => Err(format!(
            "CUBIT_DRAM_WAVE_COALESCE={v}: expected `1` or `0` (`1`: coalesce straight-line in-loop >=4-load DRAM_W waves onto SB5 under CUBIT_WAIT_POLICY=1); unset = off"
        )),
    }
}

/// Validate `CUBIT_LDG_SAMEBASE_RB` (opt-in, `CR15-R5`): unset / `""` -> `None` (enabled under
/// `CUBIT_SM120_PRESET=1`), `"0"` -> `Some(false)`, `"1"` -> `Some(sp::wait_policy())`, else
/// refusal by name.
pub fn ldg_samebase_rb_request() -> Result<Option<bool>, String> {
    match crate::sched_config::env_var("CUBIT_LDG_SAMEBASE_RB") {
        None => Ok(None),
        Some(v) if v.is_empty() => Ok(None),
        Some(v) if v == "0" => Ok(Some(false)),
        Some(v) if v == "1" => Ok(Some(sp::wait_policy())),
        Some(v) => Err(format!(
            "CUBIT_LDG_SAMEBASE_RB={v}: expected `1` or `0` (`1`: straight-line same-base LDG :R cover under CUBIT_WAIT_POLICY=1); unset = follow CUBIT_SM120_PRESET"
        )),
    }
}

/// Validate `CUBIT_SHFL_STS_RB_ELIDE` (opt-in `CR16-R3`, default off): unset / `""` / `"0"` ->
/// `false`, `"1"` -> `true` (elides redundant same-BB `SHFL :R` and straight-line same-base
/// `STS :R`, and anti-aliases `MUFU`/`SHFL` off overlapping later-consumer `LDS` under `Wide`),
/// anything else -> refusal by name.
pub fn shfl_sts_rb_elide_request() -> Result<bool, String> {
    match crate::sched_config::env_var("CUBIT_SHFL_STS_RB_ELIDE") {
        None => Ok(false),
        Some(v) if v.is_empty() || v == "0" => Ok(false),
        Some(v) if v == "1" => Ok(true),
        Some(v) => Err(format!(
            "CUBIT_SHFL_STS_RB_ELIDE={v}: expected `1` or `0` (`1`: opt-in SM120 redundant SHFL/STS :R elision and Wide LDS/MUFU anti-aliasing); unset = off"
        )),
    }
}

/// Validate `CUBIT_LDS_DEBATCH` (opt-in `CR17-R3`, default off): unset / `""` / `"0"` -> `false`,
/// `"1"` -> `true` (under `CUBIT_WAIT_POLICY=1` on `sm_120`, gated on `regcount >= 64`: un-batches
/// staggered-consumer straight-line `LDS` batches across free scoreboards with `DRAM_W`-loop `SB5`
/// protection and tail-sharing fallback), anything else -> refusal by name.
pub fn lds_debatch_request() -> Result<bool, String> {
    match crate::sched_config::env_var("CUBIT_LDS_DEBATCH") {
        None => Ok(false),
        Some(v) if v.is_empty() || v == "0" => Ok(false),
        Some(v) if v == "1" => Ok(sp::wait_policy()),
        Some(v) => Err(format!(
            "CUBIT_LDS_DEBATCH={v}: expected `1` or `0` (`1`: opt-in SM120 regcount>=64 staggered-consumer LDS/MUFU de-batching under CUBIT_WAIT_POLICY=1); unset = off"
        )),
    }
}

/// Validate `CUBIT_SB_SM120` (opt-in): unset / `""` / `"0"` -> `false`, `"v5"` or `"1"` -> `true`
/// (when `CUBIT_WAIT_POLICY=1` is active), anything else -> refusal by name.
pub fn sm120_color_request() -> Result<bool, String> {
    match crate::sched_config::env_var("CUBIT_SB_SM120") {
        None => Ok(false),
        Some(v) if v.is_empty() || v == "0" => Ok(false),
        Some(v) if v == "v5" || v == "1" => Ok(sp::wait_policy()),
        Some(v) => Err(format!(
            "CUBIT_SB_SM120={v}: expected `v5`, `1`, or `0` (`v5`: SM120 latency-class priority colourer with CFG-proven prologue-waiter pruning, 1-SB DRAM_W coalescing, 5-way SMEM_W early-RB release, and FIFO LRU rotation under CUBIT_WAIT_POLICY=1); unset = off"
        )),
    }
}

/// Validate `CUBIT_SM120_PRESET` (opt-in): unset / `""` / `"0"` -> `false`, `"1"` or `"beat"` ->
/// `true` (requiring BOTH `CUBIT_SYNC_CLASSES=1` and `CUBIT_WAIT_POLICY=1`, failing closed
/// instead of silently disabling the preset when either prerequisite is missing), anything else ->
/// refusal by name.
pub fn preset_request() -> Result<bool, String> {
    match crate::sched_config::env_var("CUBIT_SM120_PRESET") {
        None => Ok(false),
        Some(v) if v.is_empty() || v == "0" => Ok(false),
        Some(v) if v == "1" || v == "beat" => {
            let sync_on = crate::sync_class::enabled();
            let wait_on =
                crate::sched_config::env_var("CUBIT_WAIT_POLICY").as_deref() == Some("1");
            if !sync_on || !wait_on {
                let mut missing = Vec::new();
                if !sync_on {
                    missing.push("CUBIT_SYNC_CLASSES=1");
                }
                if !wait_on {
                    missing.push("CUBIT_WAIT_POLICY=1");
                }
                return Err(format!(
                    "CUBIT_SM120_PRESET={v} requires CUBIT_SYNC_CLASSES=1 and CUBIT_WAIT_POLICY=1 (missing: {}; refusing to silently disable SM120 preset)",
                    missing.join(", ")
                ));
            }
            Ok(true)
        }
        Some(v) => Err(format!(
            "CUBIT_SM120_PRESET={v}: expected `1`, `beat`, or `0` (`1`: SM120 Beat-Vendor barrier + auto-yield preset on sm_120 when CUBIT_SYNC_CLASSES=1 CUBIT_WAIT_POLICY=1); unset = off"
        )),
    }
}

/// Classify a barrier use strictly by instruction opcode (zero kernel-specific logic).
pub(crate) fn classify_use(is_rb: bool, setters: &[usize], insns: &[Instruction]) -> UseClass {
    if is_rb {
        return UseClass::Rb;
    }
    if setters
        .iter()
        .any(|&s| s < insns.len() && matches!(insns[s].opcode.as_str(), "LDG" | "LD"))
    {
        return UseClass::DramW;
    }
    if setters
        .iter()
        .any(|&s| s < insns.len() && insns[s].opcode == "LDGSTS")
    {
        return UseClass::CopyW;
    }
    if setters
        .iter()
        .any(|&s| s < insns.len() && matches!(insns[s].opcode.as_str(), "LDS" | "LDSM"))
    {
        return UseClass::SmemW;
    }
    UseClass::ShortW
}

/// Conservative cycle estimate per instruction that remains meaningful both before and after
/// `dep_stall::apply()` (when pre-legaliser stalls are still `1`).
pub(crate) fn est_insn_cy(insn: &Instruction) -> usize {
    let op = insn.opcode.as_str();
    let base = if sp::is_warp_mma(op) {
        16
    } else if matches!(
        op,
        "LDS" | "LDSM" | "STS" | "STSM" | "LDG" | "LD" | "STG" | "LDGSTS"
    ) {
        4
    } else if op == "NOP" {
        1
    } else {
        2
    };
    base.max(insn.ctrl.stall as usize)
}

/// Estimated issue cycles across half-open instruction range `[a, b)`.
pub(crate) fn est_cyc(insns: &[Instruction], a: usize, b: usize) -> usize {
    if a >= b || a >= insns.len() {
        return 0;
    }
    let end = b.min(insns.len());
    (a..end).map(|k| est_insn_cy(&insns[k])).sum()
}

/// True when two segment lists share at least one instruction index.
pub(crate) fn segs_overlap(a: &[(usize, usize)], b: &[(usize, usize)]) -> bool {
    a.iter()
        .any(|&(a0, a1)| b.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1))
}

/// Segment-aware early-wait cut: positive if a wait at `w_hit` falls strictly inside any live
/// segment `(seg_lo, seg_hi)` of `target` (covering both forward flights and backedge prefetches).
fn seg_cut_cyc(insns: &[Instruction], target: &DealiasUse, w_hit: usize) -> usize {
    if target.setters.contains(&w_hit) || target.waiters.contains(&w_hit) {
        return 0;
    }
    let mut best = 0usize;
    for &(seg_lo, seg_hi) in &target.segs {
        if w_hit < seg_lo || w_hit > seg_hi {
            continue;
        }
        let end = if target.waiters.contains(&seg_hi) {
            seg_hi
        } else {
            (seg_hi + 1).min(insns.len())
        };
        if w_hit < end {
            best = best.max(est_cyc(insns, w_hit, end));
        }
    }
    best
}

/// Mutual early-wait cut estimate (cycles) between two `(setters, waiters)` pairs.
pub(crate) fn use_mutual_cut(
    insns: &[Instruction],
    u_setters: &[usize],
    u_waiters: &[usize],
    v_setters: &[usize],
    v_waiters: &[usize],
) -> usize {
    let mut c = 0usize;
    if let Some(&su) = u_setters.iter().max() {
        if let Some(wu) = u_waiters.iter().copied().filter(|&w| w > su).min() {
            if let Some(ev) = v_waiters.iter().copied().filter(|&w| su < w && w < wu).min() {
                c += est_cyc(insns, ev, wu);
            }
        }
    }
    if let Some(&sv) = v_setters.iter().max() {
        if let Some(wv) = v_waiters.iter().copied().filter(|&w| w > sv).min() {
            if let Some(eu) = u_waiters.iter().copied().filter(|&w| sv < w && w < wv).min() {
                c += est_cyc(insns, eu, wv);
            }
        }
    }
    c
}

/// Mutual early-wait cut estimate (cycles) if `u` and `v` share one scoreboard.
pub(crate) fn mutual_cut_cyc(insns: &[Instruction], u: &DealiasUse, v: &DealiasUse) -> usize {
    use_mutual_cut(insns, &u.setters, &u.waiters, &v.setters, &v.waiters)
}

/// CR15-R5 / CR17-R4: Detect in-loop straight-line `DRAM_W` load-issue waves (`>= 4` unpinned
/// `LDG`/`LD` uses inside the same natural loop `[lp, lb]` whose earliest forward consumers all
/// lie strictly after the wave's last load and inside the loop) eligible for `SB5` coalescing
/// under `CUBIT_DRAM_WAVE_COALESCE=1`. Returns a distinct `Some(wave_id)` per qualifying wave so
/// earlier-wave conservative CFG `segs` never block later waves in `color_sm120_v5` or `Wide`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dram_wave_uses(
    insns: &[Instruction],
    cfg: &Cfg,
    ltop: &[usize],
    lback: &[usize],
    uses: &[DealiasUse],
    pin_of: &[Option<u8>],
    covered: &[usize],
    not_written: &[usize],
) -> Vec<Option<usize>> {
    let mut out = vec![None; uses.len()];
    let mut next_wid = 0usize;
    let mut cands: Vec<(usize, usize, usize, usize)> = Vec::new();
    for (u, use_) in uses.iter().enumerate() {
        if use_.is_rb
            || pin_of[u].is_some()
            || covered.contains(&u)
            || not_written.contains(&u)
            || use_.setters.is_empty()
            || classify_use(false, &use_.setters, insns) != UseClass::DramW
        {
            continue;
        }
        let s = *use_.setters.iter().max().unwrap();
        if s >= ltop.len() || ltop[s] == usize::MAX || use_.setters.iter().any(|&k| k >= ltop.len() || ltop[k] != ltop[s] || insns[k].hand_sched) {
            continue;
        }
        let lp = ltop[s];
        let lb = lback[s];
        let Some(min_w) = use_.waiters.iter().copied().filter(|&w| w > s).min() else {
            continue;
        };
        if min_w > lb {
            continue;
        }
        cands.push((s, u, lp, min_w));
    }
    cands.sort_unstable_by_key(|&(s, u, _, _)| (s, u));
    let mut i = 0usize;
    while i < cands.len() {
        let lp = cands[i].2;
        let mut wave_end = i;
        let mut earliest_w = cands[i].3;
        while wave_end + 1 < cands.len() {
            let s_prev = cands[wave_end].0;
            let (s_next, _, lp_next, w_next) = cands[wave_end + 1];
            if lp_next != lp || s_next >= earliest_w || s_next.saturating_sub(s_prev) > 28 {
                break;
            }
            let straight = (s_prev..s_next).all(|k| {
                k < cfg.succ.len()
                    && cfg.succ[k].len() == 1
                    && cfg.succ[k][0] == k + 1
                    && !matches!(
                        insns[k].opcode.as_str(),
                        "BRA" | "JMP" | "BRX" | "JMX" | "BRXU" | "JMXU"
                            | "CALL" | "JCAL" | "RET" | "EXIT"
                            | "BAR" | "BARRIER" | "BSYNC" | "WARPSYNC"
                    )
                    && ltop[k] == lp
                    && ltop[k + 1] == lp
            });
            if !straight {
                break;
            }
            earliest_w = earliest_w.min(w_next);
            wave_end += 1;
        }
        let wave = &cands[i..=wave_end];
        if wave.len() >= 4 {
            let s_hi = wave[wave.len() - 1].0;
            let mut ws: Vec<usize> = wave.iter().map(|&(_, _, _, w)| w).collect();
            ws.sort_unstable();
            let min_c = ws[0];
            // CR16-R2 / CR17-R4 early-outlier + 3-horizon stagger guard: coalesce continuous
            // single- and 2-phase K-loop DRAM bursts onto SB5, rejecting true early outliers
            // (`min_c < s_hi + 12` with `<= 2` consumers before a `>= 28`-insn dead gap) and
            // 3-horizon staggered waves (`>= 3` consumer clusters separated by `>= 25` insns with
            // `min_c < s_hi + 8`, protecting `mt2`-style staggered waves).
            let early_outlier = min_c < s_hi.saturating_add(12)
                && ws
                    .windows(2)
                    .enumerate()
                    .any(|(k, w)| w[1].saturating_sub(w[0]) >= 28 && k < 2);
            let cluster_count = 1 + ws.windows(2).filter(|w| w[1].saturating_sub(w[0]) >= 25).count();
            let staggered_three_horizon = cluster_count >= 3 && min_c < s_hi.saturating_add(8);
            if min_c > s_hi && !early_outlier && !staggered_three_horizon {
                let wid = next_wid;
                next_wid += 1;
                for &(_, u, _, _) in wave {
                    out[u] = Some(wid);
                }
            }
        }
        i = wave_end + 1;
    }
    out
}

/// Latency-class overflow penalty (`SM120_BEAT_VENDOR_SPEC.md` Rule 2A).
pub(crate) fn overflow_tier_penalty(
    is_rb: bool,
    is_dram_wb: bool,
    has_glob: bool,
    has_rb: bool,
    has_wb: bool,
) -> u64 {
    if !is_rb && !is_dram_wb {
        let mut pen = 0u64;
        if has_glob {
            pen += 5_000_000;
        }
        if has_rb {
            pen += 1_000_000;
        }
        pen
    } else if is_dram_wb {
        if has_rb {
            10_000_000
        } else if has_wb && !has_glob {
            1_000_000
        } else {
            0
        }
    } else if has_glob {
        10_000_000
    } else if has_wb {
        500_000
    } else {
        0
    }
}

/// Rule 3 Step 1: prune in-loop waiters of pre-loop write-barrier uses when EVERY CFG path from
/// the use's setters to those in-loop waiters MUST pass through an unguarded pre-loop waiter of
/// the exact same scoreboard use. Mathematically CFG-sound (zero RAW risk).
#[allow(clippy::too_many_arguments)]
pub(crate) fn prune_dead_prologue_waiters(
    insns: &[Instruction],
    cfg: &Cfg,
    ltop: &[usize],
    can_wait: &[bool],
    guarded: &[bool],
    uses: &mut [DealiasUse],
    pin_of: &[Option<u8>],
    covered: &[usize],
    not_written: &[usize],
) -> usize {
    let n = insns.len();
    // Fail-closed on unresolved indirect dispatch (`BRX`/`JMX`/`BRXU`/`JMXU`), matching
    // `wait_drained.rs`: an indirect jump table can bypass `pre_w` and enter the loop directly.
    if insns
        .iter()
        .any(|x| matches!(x.opcode.as_str(), "BRX" | "JMX" | "BRXU" | "JMXU"))
    {
        return 0;
    }
    let mut pruned = 0usize;
    for (u, use_) in uses.iter_mut().enumerate() {
        if use_.is_rb
            || pin_of[u].is_some()
            || covered.contains(&u)
            || not_written.contains(&u)
            || use_.setters.is_empty()
            || use_.waiters.is_empty()
        {
            continue;
        }
        if !use_.setters.iter().all(|&s| ltop[s] == usize::MAX) {
            continue;
        }
        let max_s = *use_.setters.iter().max().unwrap();
        let pre_w: Vec<usize> = use_
            .waiters
            .iter()
            .copied()
            .filter(|&w| {
                w > max_s
                    && ltop[w] == usize::MAX
                    && !guarded[w]
                    && !crate::sync_class::never_executes(&insns[w])
                    && can_wait[w]
                    && !insns[w].hand_sched
            })
            .collect();
        let in_w: Vec<usize> = use_
            .waiters
            .iter()
            .copied()
            .filter(|&w| ltop[w] != usize::MAX)
            .collect();
        if pre_w.is_empty() || in_w.is_empty() {
            continue;
        }
        // Exact CFG reachability from setters stopping at unguarded pre-loop waiters of `u`.
        let mut seen = vec![false; n];
        let mut stack: Vec<usize> = Vec::new();
        for &s in &use_.setters {
            if s < n && !seen[s] {
                seen[s] = true;
                stack.push(s);
            }
        }
        while let Some(k) = stack.pop() {
            if pre_w.contains(&k) {
                continue;
            }
            for &nx in &cfg.succ[k] {
                if nx < n && !seen[nx] {
                    seen[nx] = true;
                    stack.push(nx);
                }
            }
        }
        // Only prune in-loop waiters that are 100% unreachable without crossing `pre_w`.
        let dead_in: Vec<usize> = in_w.into_iter().filter(|&w| !seen[w]).collect();
        if dead_in.is_empty() {
            continue;
        }
        use_.waiters.retain(|w| !dead_in.contains(w));
        if use_.waiters.is_empty() {
            continue;
        }
        let mut visited: Vec<usize> = (0..n).filter(|&k| seen[k]).collect();
        for &w in &use_.waiters {
            if !seen[w] {
                visited.push(w);
            }
        }
        visited.sort_unstable();
        visited.dedup();
        use_.segs = crate::cfg_flow::runs(&visited);
        pruned += 1;
    }
    pruned
}

/// Rule 3 Step 2: early-release single-setter in-loop `STS`/`STG` `:R` uses that span `>= 20`
/// instructions into a 5-way concurrent `SMEM_W` (`LDS`/`LDSM`) block, strictly within a
/// straight-line basic block where the early unguarded waiter strictly post-dominates the store
/// before every overwriter.
#[allow(clippy::too_many_arguments)]
pub(crate) fn early_release_sts_rb(
    insns: &[Instruction],
    cfg: &Cfg,
    ltop: &[usize],
    can_wait: &[bool],
    guarded: &[bool],
    uses: &mut [DealiasUse],
    pin_of: &[Option<u8>],
    covered: &[usize],
    not_written: &[usize],
) -> usize {
    let n = insns.len();
    let mut smem_cov = vec![0usize; n];
    for (u, use_) in uses.iter().enumerate() {
        if covered.contains(&u) || not_written.contains(&u) {
            continue;
        }
        if classify_use(use_.is_rb, &use_.setters, insns) == UseClass::SmemW {
            for &(a, b) in &use_.segs {
                let hi = b.min(n.saturating_sub(1));
                for k in a..=hi {
                    smem_cov[k] += 1;
                }
            }
        }
    }
    let straight = |a: usize, b: usize| {
        (a..b).all(|k| {
            cfg.succ[k].len() == 1 && cfg.succ[k][0] == k + 1 && cfg.pred[k + 1].len() == 1
        })
    };
    let mut released = 0usize;
    for (u, use_) in uses.iter_mut().enumerate() {
        if !use_.is_rb
            || pin_of[u].is_some()
            || covered.contains(&u)
            || not_written.contains(&u)
            || use_.setters.len() != 1
        {
            continue;
        }
        let s = use_.setters[0];
        if s >= n
            || ltop[s] == usize::MAX
            || guarded[s]
            || crate::sync_class::never_executes(&insns[s])
            || insns[s].hand_sched
        {
            continue;
        }
        if !matches!(insns[s].opcode.as_str(), "STS" | "STG") {
            continue;
        }
        let Some(w_min) = use_.waiters.iter().copied().filter(|&w| w > s).min() else {
            continue;
        };
        if w_min.saturating_sub(s) < 20 {
            continue;
        }
        let scan_end = w_min.min(n);
        let peak_smem = ((s + 1)..scan_end)
            .map(|k| smem_cov[k])
            .max()
            .unwrap_or(0);
        if peak_smem < 5 {
            continue;
        }
        let Some(first_5) = ((s + 1)..scan_end).find(|&k| smem_cov[k] >= 5) else {
            continue;
        };
        if first_5 <= s + 2 || !straight(s, first_5) {
            continue;
        }
        // Ensure no waiter of `u` sits inside `s..=first_5` (all overwriters lie strictly after).
        if use_.waiters.iter().any(|&w| w >= s && w <= first_5) {
            continue;
        }
        let hi_try = first_5.saturating_sub(1).min(s + 4);
        let w_early = ((s + 2)..=hi_try).rev().find(|&k| {
            can_wait[k]
                && !guarded[k]
                && !crate::sync_class::never_executes(&insns[k])
                && !insns[k].hand_sched
        });
        if let Some(we) = w_early {
            use_.waiters = vec![we];
            use_.segs = vec![(s, we)];
            released += 1;
        }
    }
    released
}

/// Rule 3 Step 3: SM120 `v5` latency-class priority colourer with 1-SB in-loop long-horizon
/// `DRAM_W` burst coalescing on `SB5`, and FIFO LRU free-SB rotation for `SMEM_W` and `RB`
/// (with free `:R` rotation capped to `[0..=3]`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn color_sm120_v5(
    insns: &[Instruction],
    ltop: &[usize],
    uses: &[DealiasUse],
    pin_of: &[Option<u8>],
    covered: &[usize],
    not_written: &[usize],
    wave_sb5: &[Option<usize>],
    reserved_mask: u8,
) -> Vec<u8> {
    const NB: usize = sp::NUM_BARRIERS;
    let res = reserved_mask & ((1u8 << NB) - 1);
    let lowest: u8 = (0..NB as u8).find(|&b| (res & (1 << b)) == 0).unwrap_or(0);
    let mut assigned = vec![7u8; uses.len()];
    let mut sb_uses: [Vec<usize>; NB] = std::array::from_fn(|_| Vec::new());
    let mut setter_used_sb: Vec<u8> = vec![0u8; insns.len()];

    let classes: Vec<UseClass> = uses
        .iter()
        .map(|u| classify_use(u.is_rb, &u.setters, insns))
        .collect();

    // Seed pinned uses first so every pass strictly respects author-numbered scoreboards.
    for u in 0..uses.len() {
        if covered.contains(&u) || not_written.contains(&u) {
            continue;
        }
        if let Some(b) = pin_of[u] {
            if (b as usize) < NB {
                assigned[u] = b;
                sb_uses[b as usize].push(u);
                for &s in &uses[u].setters {
                    if s < setter_used_sb.len() {
                        setter_used_sb[s] |= 1 << b;
                    }
                }
            }
        }
    }

    let rb_all: Vec<usize> = (0..uses.len())
        .filter(|&u| !covered.contains(&u) && !not_written.contains(&u) && classes[u] == UseClass::Rb)
        .collect();
    let smem_all: Vec<usize> = (0..uses.len())
        .filter(|&u| {
            !covered.contains(&u) && !not_written.contains(&u) && classes[u] == UseClass::SmemW
        })
        .collect();

    let sb0_needed_by_rb = |u: usize| -> bool {
        rb_all
            .iter()
            .any(|&r| segs_overlap(&uses[u].segs, &uses[r].segs))
    };
    let overlaps_smem = |u: usize| -> bool {
        smem_all
            .iter()
            .any(|&s| segs_overlap(&uses[u].segs, &uses[s].segs))
    };
    let in_loop_use = |u: usize| -> bool {
        !uses[u].setters.is_empty()
            && uses[u]
                .setters
                .iter()
                .all(|&s| s < ltop.len() && ltop[s] != usize::MAX)
    };

    let mut last_use = [0usize; NB];
    let mut tick = 0usize;

    // Pass 1: DRAM_W (in-loop first, text order) with 1-SB SB5 coalescing for long-horizon bursts.
    let mut dram_grp: Vec<usize> = (0..uses.len())
        .filter(|&u| {
            assigned[u] >= NB as u8
                && !covered.contains(&u)
                && !not_written.contains(&u)
                && classes[u] == UseClass::DramW
                && !uses[u].setters.is_empty()
        })
        .collect();
    dram_grp.sort_by_key(|&u| {
        (
            !in_loop_use(u),
            *uses[u].setters.iter().min().unwrap_or(&0),
            u,
        )
    });

    for u in dram_grp {
        tick += 1;
        let forb: u8 = res
            | uses[u]
                .setters
                .iter()
                .fold(0u8, |m, &s| m | setter_used_sb.get(s).copied().unwrap_or(0));
        let su = *uses[u].setters.iter().max().unwrap();
        let wfu = uses[u].waiters.iter().copied().filter(|&w| w > su).min();
        let horizon = wfu.map(|w| est_cyc(insns, su, w)).unwrap_or(0);

        let wave_id = wave_sb5.get(u).copied().flatten();
        let is_wave = wave_id.is_some();
        if ((in_loop_use(u) && overlaps_smem(u) && horizon >= 200) || is_wave)
            && (forb & (1 << 5)) == 0
            && lowest <= 5
        {
            let ovs5: Vec<usize> = sb_uses[5]
                .iter()
                .copied()
                .filter(|&v| segs_overlap(&uses[u].segs, &uses[v].segs))
                .collect();
            let all_lp = ovs5
                .iter()
                .all(|&v| classes[v] == UseClass::DramW && in_loop_use(v));
            if all_lp {
                // CR17-R4: for a tagged K-loop wave (`Some(wid)`), check `min_w > max_s` only
                // against same-wave or untagged `DRAM_W` uses so an earlier wave's leaked
                // conservative CFG `segs` (`@P6 LDG` wrapping across the loop) never blocks
                // Wave 1 / Wave 2 coalescing onto `SB5`.
                let check_ovs: Vec<usize> = if let Some(wid) = wave_id {
                    ovs5.iter()
                        .copied()
                        .filter(|&v| wave_sb5.get(v).copied().flatten() == Some(wid))
                        .collect()
                } else {
                    ovs5
                };
                let max_s = std::iter::once(su)
                    .chain(
                        check_ovs
                            .iter()
                            .filter_map(|&v| uses[v].setters.iter().copied().max()),
                    )
                    .max()
                    .unwrap();
                let min_w = std::iter::once(wfu.unwrap_or(usize::MAX))
                    .chain(check_ovs.iter().map(|&v| {
                        let sv = uses[v].setters.iter().copied().max().unwrap_or(0);
                        uses[v]
                            .waiters
                            .iter()
                            .copied()
                            .filter(|&w| w > sv)
                            .min()
                            .unwrap_or(usize::MAX)
                    }))
                    .min()
                    .unwrap();
                if min_w < usize::MAX
                    && min_w > max_s
                    && (is_wave || est_cyc(insns, max_s, min_w) >= 200)
                {
                    assigned[u] = 5;
                    sb_uses[5].push(u);
                    last_use[5] = tick;
                    for &s in &uses[u].setters {
                        if s < setter_used_sb.len() {
                            setter_used_sb[s] |= 1 << 5;
                        }
                    }
                    continue;
                }
            }
        }

        let pref = [5u8, 4, 3, 2, 1, 0];
        let mut best: Option<((u64, u8, usize, usize), u8)> = None;
        for (ri, &b) in pref.iter().enumerate() {
            if b < lowest || (forb & (1 << b)) != 0 {
                continue;
            }
            let ovs: Vec<usize> = sb_uses[b as usize]
                .iter()
                .copied()
                .filter(|&v| segs_overlap(&uses[u].segs, &uses[v].segs))
                .collect();
            let p0: u64 = if b == 0 && sb0_needed_by_rb(u) {
                500_000_000
            } else {
                0
            };
            let key = if ovs.is_empty() {
                (p0, 0u8, ri, last_use[b as usize])
            } else {
                let mut c = p0;
                for &v in &ovs {
                    if classes[v] == UseClass::DramW {
                        c = c.saturating_add(
                            1 + 10_000 * mutual_cut_cyc(insns, &uses[u], &uses[v]) as u64,
                        );
                    } else {
                        c = c.saturating_add(1_000_000_000);
                    }
                }
                (c, 1u8, ri, last_use[b as usize])
            };
            if best.is_none_or(|(bk, _)| key < bk) {
                best = Some((key, b));
            }
        }
        let chosen = best.map(|(_, b)| b).unwrap_or(lowest);
        assigned[u] = chosen;
        sb_uses[chosen as usize].push(u);
        last_use[chosen as usize] = tick;
        for &s in &uses[u].setters {
            if s < setter_used_sb.len() {
                setter_used_sb[s] |= 1 << chosen;
            }
        }
    }

    // Passes 2..5: COPY_W, SMEM_W, SHORT_W, RB (with FIFO LRU free-SB rotation!).
    let has_loop_dram: bool = wave_sb5.iter().any(|w| w.is_some())
        || (0..uses.len()).any(|v| {
            !covered.contains(&v)
                && !not_written.contains(&v)
                && classes[v] == UseClass::DramW
                && in_loop_use(v)
        });
    let groups: [(UseClass, [u8; 6]); 4] = [
        (UseClass::CopyW, [5, 4, 3, 2, 1, 0]),
        (UseClass::SmemW, [1, 2, 3, 4, 0, 5]),
        (UseClass::ShortW, [1, 2, 3, 4, 0, 5]),
        (UseClass::Rb, [0, 1, 2, 3, 4, 5]),
    ];

    for (grp_cls, pref) in groups {
        let mut grp: Vec<usize> = (0..uses.len())
            .filter(|&u| {
                assigned[u] >= NB as u8
                    && !covered.contains(&u)
                    && !not_written.contains(&u)
                    && classes[u] == grp_cls
                    && !uses[u].setters.is_empty()
            })
            .collect();
        grp.sort_by_key(|&u| {
            let s0 = *uses[u].setters.iter().min().unwrap_or(&0);
            let max_span = uses[u]
                .segs
                .iter()
                .map(|&(a, b)| b.saturating_sub(a))
                .max()
                .unwrap_or(0);
            (s0, std::cmp::Reverse(max_span), u)
        });
        for u in grp {
            tick += 1;
            let forb: u8 = res
                | uses[u]
                    .setters
                    .iter()
                    .fold(0u8, |m, &s| m | setter_used_sb.get(s).copied().unwrap_or(0));
            let mut best: Option<((u64, u8, usize, usize), u8)> = None;
            for (ri, &b) in pref.iter().enumerate() {
                if b < lowest || (forb & (1 << b)) != 0 {
                    continue;
                }
                let ovs: Vec<usize> = sb_uses[b as usize]
                    .iter()
                    .copied()
                    .filter(|&v| segs_overlap(&uses[u].segs, &uses[v].segs))
                    .collect();
                let p0: u64 = if grp_cls != UseClass::Rb && b == 0 && sb0_needed_by_rb(u) {
                    500_000_000
                } else {
                    0
                };
                // Cap free RB rotation to [0..=3] so STS.128 bursts stay off SB5/SB4 when [0..=3] are free,
                // and reserve SB5 off SmemW/ShortW (LDS/MUFU/SHFL/LDC) whenever loop DramW exists.
                let rb_hi_pen: u64 = if matches!(grp_cls, UseClass::SmemW | UseClass::ShortW)
                    && b == 5
                    && has_loop_dram
                {
                    500_000_000
                } else if grp_cls == UseClass::Rb && b >= 4 {
                    50_000
                } else {
                    0
                };
                let key = if ovs.is_empty() {
                    (p0 + rb_hi_pen, 0u8, last_use[b as usize], ri)
                } else {
                    let mut c = p0 + rb_hi_pen;
                    for &v in &ovs {
                        let cut = mutual_cut_cyc(insns, &uses[u], &uses[v]) as u64;
                        if grp_cls != UseClass::Rb {
                            match classes[v] {
                                UseClass::DramW => c = c.saturating_add(5_000_000_000),
                                UseClass::Rb => c = c.saturating_add(1_000_000_000),
                                _ => c = c.saturating_add(100_000 + 5_000 * cut),
                            }
                        } else {
                            match classes[v] {
                                UseClass::DramW => c = c.saturating_add(10_000_000_000),
                                UseClass::Rb => c = c.saturating_add(10_000 + 2_000 * cut),
                                _ => c = c.saturating_add(500_000_000),
                            }
                        }
                    }
                    (c, 1u8, last_use[b as usize], ri)
                };
                if best.is_none_or(|(bk, _)| key < bk) {
                    best = Some((key, b));
                }
            }
            // Fallback if all SBs >= lowest were in `forb` (rare): allow lowest non-forb.
            let chosen = best.map(|(_, b)| b).unwrap_or_else(|| {
                pref.into_iter()
                    .find(|&b| (forb & (1 << b)) == 0)
                    .unwrap_or(lowest)
            });
            assigned[u] = chosen;
            sb_uses[chosen as usize].push(u);
            last_use[chosen as usize] = tick;
            for &s in &uses[u].setters {
                if s < setter_used_sb.len() {
                    setter_used_sb[s] |= 1 << chosen;
                }
            }
        }
    }

    assigned
}

/// Rule 2B: post-colouring 2-pass multi-class `P0-4e` (`no_early_wait_alias`) running BEFORE emit
/// and BEFORE `wait_drained::apply()`. Relocates unpinned write-barrier uses (including
/// predicate-guarded setters) suffering early-wait aliasing inside `(max(setters), min(fwd_waiters))`
/// to an admissible scoreboard with zero early waits (strict disjoint first, then same-class zero-cut share).
#[allow(clippy::too_many_arguments)]
pub(crate) fn dealias_uses(
    insns: &[Instruction],
    uses: &[DealiasUse],
    assigned: &mut [u8],
    pin_of: &[Option<u8>],
    covered: &[usize],
    not_written: &[usize],
    topped: &[usize],
    inject_wait: &[u8],
    wave_sb5: &[Option<usize>],
    reserved_mask: u8,
    use_w_min: bool,
) -> usize {
    const NB: usize = sp::NUM_BARRIERS;
    let res = reserved_mask & ((1u8 << NB) - 1);
    let lowest: u8 = (0..NB as u8).find(|&b| (res & (1 << b)) == 0).unwrap_or(0);
    let classes: Vec<UseClass> = uses
        .iter()
        .map(|u| classify_use(u.is_rb, &u.setters, insns))
        .collect();
    let topped_sbs: u8 = topped
        .iter()
        .filter_map(|&t| assigned.get(t).copied())
        .filter(|&b| (b as usize) < NB)
        .fold(0u8, |m, b| m | (1 << b));

    let prio_of = |u: usize| -> u8 {
        if uses[u].is_rb || uses[u].setters.is_empty() {
            return 0;
        }
        match classes[u] {
            UseClass::DramW => 100,
            UseClass::SmemW => 80,
            UseClass::CopyW => 70,
            UseClass::ShortW => {
                let s0 = uses[u].setters[0];
                if s0 < insns.len()
                    && matches!(insns[s0].opcode.as_str(), "MUFU" | "SHFL" | "LDC" | "LDCU")
                {
                    60
                } else {
                    40
                }
            }
            UseClass::Rb => 0,
        }
    };

    let active_use = |v: usize, cur: &[u8]| -> bool {
        (cur[v] as usize) < NB && !covered.contains(&v) && !not_written.contains(&v)
    };

    let earliest_early_wait = |u: usize, b: u8, s_max: usize, w_min: usize, cur: &[u8]| -> Option<usize> {
        let mut best: Option<usize> = None;
        for (v, uv) in uses.iter().enumerate() {
            if v == u || !active_use(v, cur) || cur[v] != b {
                continue;
            }
            for &wv in &uv.waiters {
                if wv > s_max && wv < w_min && best.is_none_or(|cur_b| wv < cur_b) {
                    best = Some(wv);
                }
            }
        }
        let bit = 1u8 << b;
        for (k, &wm) in inject_wait.iter().enumerate().take(w_min).skip(s_max + 1) {
            if (wm & bit) != 0 && best.is_none_or(|cur_b| k < cur_b) {
                best = Some(k);
            }
        }
        best
    };

    let mut total_moved = 0usize;
    for _pass in 0..2 {
        let mut cands: Vec<(u8, usize, usize, usize)> = Vec::new();
        for u in 0..uses.len() {
            if !active_use(u, assigned)
                || pin_of[u].is_some()
                || topped.contains(&u)
                || (wave_sb5.get(u).copied().flatten().is_some() && assigned[u] == 5)
            {
                continue;
            }
            let p = prio_of(u);
            if p == 0 {
                continue;
            }
            let s_min = *uses[u].setters.iter().min().unwrap();
            let s_max = *uses[u].setters.iter().max().unwrap();
            let Some(w_min) = uses[u].waiters.iter().copied().filter(|&w| w > s_max).min() else {
                continue;
            };
            // Under explicit `no_early_alias`, check inner-loop consumer `w_min` (not distant
            // epilogue `w_max`); under default `CUBIT_SM120_PRESET=1`, keep `w_max` so dense
            // GEMM and fused kernels match baseline de-aliasing.
            let w_lim = if use_w_min {
                w_min
            } else {
                uses[u]
                    .waiters
                    .iter()
                    .copied()
                    .filter(|&w| w > s_max)
                    .max()
                    .unwrap_or(w_min)
            };
            if w_lim.saturating_sub(s_min) > 600 {
                continue;
            }
            let b = assigned[u];
            if let Some(ev) = earliest_early_wait(u, b, s_max, w_min, assigned) {
                let cut = est_cyc(insns, ev, w_min);
                if cut >= 6 {
                    cands.push((p, cut, s_min, u));
                }
            }
        }
        cands.sort_by_key(|&(p, cut, s_min, u)| (std::cmp::Reverse(p), std::cmp::Reverse(cut), s_min, u));
        let mut moved_this = 0usize;
        for (p, _cut, s_min, u) in cands {
            let b = assigned[u];
            let s_max = *uses[u].setters.iter().max().unwrap();
            let Some(w_min) = uses[u].waiters.iter().copied().filter(|&w| w > s_max).min() else {
                continue;
            };
            let w_max = uses[u].waiters.iter().copied().filter(|&w| w > s_max).max().unwrap_or(w_min);
            if earliest_early_wait(u, b, s_max, w_min, assigned).is_none() {
                continue;
            }
            let own_other: u8 = (0..uses.len())
                .filter(|&v| {
                    v != u
                        && active_use(v, assigned)
                        && uses[v].is_rb != uses[u].is_rb
                        && uses[v].setters.iter().any(|s| uses[u].setters.contains(s))
                })
                .fold(0u8, |m, v| m | (1 << assigned[v]));
            let order: &[u8] = if classes[u] == UseClass::DramW {
                &[5, 4, 3, 2, 1]
            } else {
                &[5, 4, 3, 2, 1, 0]
            };
            let mut chosen: Option<u8> = None;
            for strict in [true, false] {
                if chosen.is_some() || (!strict && p < 60) {
                    break;
                }
                for &bp in order {
                    if bp == b
                        || bp < lowest
                        || (res & (1 << bp)) != 0
                        || (own_other & (1 << bp)) != 0
                        || (topped_sbs & (1 << bp)) != 0
                    {
                        continue;
                    }
                    if earliest_early_wait(u, bp, s_max, w_min, assigned).is_some() {
                        continue;
                    }
                    let ovs: Vec<usize> = (0..uses.len())
                        .filter(|&v| {
                            v != u
                                && active_use(v, assigned)
                                && assigned[v] == bp
                                && segs_overlap(&uses[u].segs, &uses[v].segs)
                        })
                        .collect();
                    let bit = 1u8 << bp;
                    let inject_hits_seg = uses[u].segs.iter().any(|&(a0, a1)| {
                        let hi = a1.min(inject_wait.len().saturating_sub(1));
                        (a0..=hi).any(|k| (inject_wait[k] & bit) != 0 && !uses[u].waiters.contains(&k))
                    });
                    if strict {
                        if !ovs.is_empty() || inject_hits_seg {
                            continue;
                        }
                        let setter_in_span = (0..uses.len()).any(|v| {
                            v != u
                                && active_use(v, assigned)
                                && assigned[v] == bp
                                && uses[v].setters.iter().any(|&sv| sv >= s_min && sv <= w_max)
                        });
                        if setter_in_span {
                            continue;
                        }
                    } else {
                        if inject_hits_seg {
                            continue;
                        }
                        if ovs.iter().any(|&v| uses[v].is_rb || pin_of[v].is_some()) {
                            continue;
                        }
                        if classes[u] == UseClass::DramW {
                            if ovs.iter().any(|&v| classes[v] != UseClass::DramW) {
                                continue;
                            }
                            // CR17-R2: never share a short-span DRAM_W (<= 16 insns) with a
                            // long-horizon DRAM_W (>= 48 insns, waiter > u's waiter + 15).
                            if use_w_min {
                                let u_span = w_min.saturating_sub(s_max);
                                let sol_clash = ovs.iter().any(|&v| {
                                    let sv = uses[v].setters.iter().copied().max().unwrap_or(0);
                                    let Some(wv) = uses[v].waiters.iter().copied().filter(|&w| w > sv).min() else {
                                        return false;
                                    };
                                    let v_span = wv.saturating_sub(sv);
                                    (u_span <= 16 && v_span >= 48 && wv > w_min.saturating_add(15))
                                        || (u_span >= 48 && v_span <= 16 && w_min > wv.saturating_add(15))
                                });
                                if sol_clash {
                                    continue;
                                }
                            }
                        } else if ovs.iter().any(|&v| classes[v] == UseClass::DramW) {
                            continue;
                        }
                        // Ensure ZERO waiters of `u` cut any live segment of any overlapping `v`.
                        let cuts_v = ovs.iter().any(|&v| {
                            uses[u]
                                .waiters
                                .iter()
                                .any(|&wu| seg_cut_cyc(insns, &uses[v], wu) > 0)
                        });
                        if cuts_v {
                            continue;
                        }
                    }
                    chosen = Some(bp);
                    break;
                }
            }
            if let Some(bp) = chosen {
                assigned[u] = bp;
                moved_this += 1;
                total_moved += 1;
            } else if use_w_min && classes[u] == UseClass::DramW {
                // CR17-R2 fallback: when a `DRAM_W` use is cut early solely by overlapping `:R`
                // uses on `b` (and no clean `DRAM_W` SB was available for `u`), relocate those
                // colliding `:R` uses onto a non-`DRAM_W` scoreboard `bp`.
                let bit_b = 1u8 << b;
                let has_inject = inject_wait
                    .iter()
                    .enumerate()
                    .take(w_min)
                    .skip(s_max + 1)
                    .any(|(_, &wm)| (wm & bit_b) != 0);
                let mut rb_cutters: Vec<usize> = Vec::new();
                let mut non_rb_cutter = has_inject;
                for (v, uv) in uses.iter().enumerate() {
                    if v == u || !active_use(v, assigned) || assigned[v] != b {
                        continue;
                    }
                    if uv.waiters.iter().any(|&wv| wv > s_max && wv < w_min) {
                        if uv.is_rb && pin_of[v].is_none() && !topped.contains(&v) {
                            rb_cutters.push(v);
                        } else {
                            non_rb_cutter = true;
                            break;
                        }
                    }
                }
                if !non_rb_cutter && !rb_cutters.is_empty() {
                    let mut plan: Vec<(usize, u8)> = Vec::new();
                    let mut all_ok = true;
                    for &rv in &rb_cutters {
                        let rv_own_other: u8 = (0..uses.len())
                            .filter(|&w| {
                                w != rv
                                    && active_use(w, assigned)
                                    && uses[w].is_rb != uses[rv].is_rb
                                    && uses[w].setters.iter().any(|s| uses[rv].setters.contains(s))
                            })
                            .fold(0u8, |m, w| m | (1 << assigned[w]));
                        let dest = [0u8, 1, 2, 3, 4, 5].into_iter().find(|&bp| {
                            bp != b
                                && bp >= lowest
                                && (rv_own_other & (1 << bp)) == 0
                                && (topped_sbs & (1 << bp)) == 0
                                && !(0..uses.len()).any(|w| {
                                    w != rv
                                        && active_use(w, assigned)
                                        && assigned[w] == bp
                                        && (classes[w] == UseClass::DramW || pin_of[w].is_some())
                                        && segs_overlap(&uses[rv].segs, &uses[w].segs)
                                })
                        });
                        if let Some(bp) = dest {
                            plan.push((rv, bp));
                        } else {
                            all_ok = false;
                            break;
                        }
                    }
                    if all_ok {
                        for (rv, bp) in plan {
                            assigned[rv] = bp;
                            moved_this += 1;
                            total_moved += 1;
                        }
                    }
                }
            }
        }
        if moved_this == 0 {
            break;
        }
    }
    total_moved
}

/// Rule 4B: consistent `:R` anchor across `LDG`/`LD` bursts (eliminating mid-burst `R/W`
/// scoreboard cross-swaps like `R5:W1 <-> R1:W5` in `moe_fused`). Operates on `assigned` BEFORE
/// emit and `wait_drained::apply()` so every waiter stays 100% CFG-exact.
#[allow(clippy::too_many_arguments)]
pub(crate) fn unify_ldg_burst_rb(
    insns: &[Instruction],
    cfg: &Cfg,
    uses: &[DealiasUse],
    assigned: &mut [u8],
    pin_of: &[Option<u8>],
    covered: &[usize],
    not_written: &[usize],
    guarded: &[bool],
    topped: &[usize],
    inject_wait: &[u8],
    reserved_mask: u8,
) -> usize {
    const NB: usize = sp::NUM_BARRIERS;
    let n = insns.len();
    let res = reserved_mask & ((1u8 << NB) - 1);
    let lowest: u8 = (0..NB as u8).find(|&b| (res & (1 << b)) == 0).unwrap_or(0);
    let topped_sbs: u8 = topped
        .iter()
        .filter_map(|&t| assigned.get(t).copied())
        .filter(|&b| (b as usize) < NB)
        .fold(0u8, |m, b| m | (1 << b));

    let active_use = |v: usize, cur: &[u8]| -> bool {
        (cur[v] as usize) < NB && !covered.contains(&v) && !not_written.contains(&v)
    };

    let mut unified_bursts = 0usize;
    let mut i = 0usize;
    while i < n {
        if !matches!(insns[i].opcode.as_str(), "LDG" | "LD") {
            i += 1;
            continue;
        }
        let mut j = i;
        let mut ldgs: Vec<usize> = Vec::new();
        while j < n && j - i < 64 {
            if j > i && (cfg.pred[j].len() != 1 || cfg.pred[j][0] != j - 1) {
                break;
            }
            let op = insns[j].opcode.as_str();
            if sp::is_control_flow(op) || matches!(op, "BAR" | "BARRIER" | "BSYNC" | "EXIT" | "CALL" | "RET") {
                break;
            }
            if matches!(op, "LDG" | "LD") {
                ldgs.push(j);
            }
            j += 1;
        }
        if ldgs.len() >= 6 {
            let mut w_sbs = 0u8;
            let mut r_sbs = 0u8;
            for (u, use_) in uses.iter().enumerate() {
                if !active_use(u, assigned) {
                    continue;
                }
                if use_.setters.iter().any(|s| ldgs.contains(s)) {
                    if use_.is_rb {
                        r_sbs |= 1 << assigned[u];
                    } else {
                        w_sbs |= 1 << assigned[u];
                    }
                }
            }
            let clash = w_sbs & r_sbs;
            if clash != 0 {
                let colliding_rbs: Vec<usize> = (0..uses.len())
                    .filter(|&u| {
                        active_use(u, assigned)
                            && uses[u].is_rb
                            && pin_of[u].is_none()
                            && !uses[u].setters.iter().any(|&s| s < guarded.len() && guarded[s])
                            && ((1u8 << assigned[u]) & clash) != 0
                            && uses[u].setters.iter().any(|s| ldgs.contains(s))
                    })
                    .collect();
                if !colliding_rbs.is_empty() {
                    let all_segs: Vec<(usize, usize)> = colliding_rbs
                        .iter()
                        .flat_map(|&u| uses[u].segs.iter().copied())
                        .collect();
                    let own_other: u8 = colliding_rbs.iter().fold(0u8, |m, &u| {
                        (0..uses.len())
                            .filter(|&v| {
                                v != u
                                    && active_use(v, assigned)
                                    && !uses[v].is_rb
                                    && uses[v].setters.iter().any(|s| uses[u].setters.contains(s))
                            })
                            .fold(m, |acc, v| acc | (1 << assigned[v]))
                    });
                    let free_rb = (lowest..NB as u8).find(|&b| {
                        let bit = 1u8 << b;
                        if (bit & (res | w_sbs | own_other | topped_sbs)) != 0 {
                            return false;
                        }
                        let wb_or_pin_ov = (0..uses.len()).any(|v| {
                            active_use(v, assigned)
                                && assigned[v] == b
                                && (!uses[v].is_rb || pin_of[v].is_some())
                                && segs_overlap(&all_segs, &uses[v].segs)
                        });
                        if wb_or_pin_ov {
                            return false;
                        }
                        let inject_ov = all_segs.iter().any(|&(a0, a1)| {
                            let hi = a1.min(inject_wait.len().saturating_sub(1));
                            (a0..=hi).any(|k| (inject_wait[k] & bit) != 0)
                        });
                        !inject_ov
                    });
                    if let Some(fb) = free_rb {
                        for u in colliding_rbs {
                            assigned[u] = fb;
                        }
                        unified_bursts += 1;
                    } else {
                        // All scoreboards in `lowest..6` are held by `:W` uses (e.g. `sb0_reserved`
                        // leaves 5 SBs `1..=5` and a long `LDG` burst spans all 5). Dedicate one
                        // scoreboard `rb_sb` cleanly to `:R` by coalescing its unpinned `DRAM_W`
                        // uses onto another `DRAM_W` scoreboard `alt_w != rb_sb` with minimum cut.
                        let mut relocated: Option<(u8, Vec<(usize, u8)>)> = None;
                        for rb_sb in lowest..NB as u8 {
                            let bit = 1u8 << rb_sb;
                            if (bit & (res | topped_sbs)) != 0 {
                                continue;
                            }
                            let inject_ov = all_segs.iter().any(|&(a0, a1)| {
                                let hi = a1.min(inject_wait.len().saturating_sub(1));
                                (a0..=hi).any(|k| (inject_wait[k] & bit) != 0)
                            });
                            if inject_ov {
                                continue;
                            }
                            let blockers: Vec<usize> = (0..uses.len())
                                .filter(|&v| {
                                    active_use(v, assigned)
                                        && assigned[v] == rb_sb
                                        && (!uses[v].is_rb || pin_of[v].is_some())
                                        && segs_overlap(&all_segs, &uses[v].segs)
                                })
                                .collect();
                            let can_evict = blockers.iter().all(|&v| {
                                !uses[v].is_rb
                                    && pin_of[v].is_none()
                                    && !topped.contains(&v)
                                    && classify_use(false, &uses[v].setters, insns)
                                        == UseClass::DramW
                                    && !uses[v].setters.iter().any(|&s| s < guarded.len() && guarded[s])
                            });
                            if !can_evict {
                                continue;
                            }
                            let mut plan: Vec<(usize, u8)> = Vec::with_capacity(blockers.len());
                            let mut ok_all = true;
                            for &v in &blockers {
                                let v_own_r: u8 = (0..uses.len())
                                    .filter(|&r| {
                                        r != v
                                            && active_use(r, assigned)
                                            && uses[r].is_rb
                                            && uses[r].setters.iter().any(|s| uses[v].setters.contains(s))
                                            && !colliding_rbs.contains(&r)
                                    })
                                    .fold(0u8, |m, r| m | (1 << assigned[r]));
                                let best_alt = (lowest..NB as u8)
                                    .filter(|&alt| {
                                        let alt_bit = 1u8 << alt;
                                        alt != rb_sb
                                            && (alt_bit & (res | topped_sbs | v_own_r)) == 0
                                            && !uses[v].segs.iter().any(|&(a0, a1)| {
                                                let hi = a1.min(inject_wait.len().saturating_sub(1));
                                                (a0..=hi).any(|k| {
                                                    (inject_wait[k] & alt_bit) != 0
                                                        && !uses[v].waiters.contains(&k)
                                                })
                                            })
                                            && !(0..uses.len()).any(|w| {
                                                w != v
                                                    && active_use(w, assigned)
                                                    && assigned[w] == alt
                                                    && !colliding_rbs.contains(&w)
                                                    && (uses[w].is_rb || pin_of[w].is_some())
                                                    && segs_overlap(&uses[v].segs, &uses[w].segs)
                                            })
                                    })
                                    .filter(|&alt| {
                                        let non_dram = (0..uses.len()).any(|w| {
                                            w != v
                                                && active_use(w, assigned)
                                                && assigned[w] == alt
                                                && !colliding_rbs.contains(&w)
                                                && classify_use(false, &uses[w].setters, insns)
                                                    != UseClass::DramW
                                                && segs_overlap(&uses[v].segs, &uses[w].segs)
                                        });
                                        if non_dram {
                                            return false;
                                        }
                                        let cut: usize = (0..uses.len())
                                            .filter(|&w| {
                                                w != v
                                                    && active_use(w, assigned)
                                                    && assigned[w] == alt
                                                    && !colliding_rbs.contains(&w)
                                                    && segs_overlap(&uses[v].segs, &uses[w].segs)
                                            })
                                            .map(|w| mutual_cut_cyc(insns, &uses[v], &uses[w]))
                                            .sum();
                                        cut == 0
                                    })
                                    .max();
                                if let Some(alt) = best_alt {
                                    plan.push((v, alt));
                                } else {
                                    ok_all = false;
                                    break;
                                }
                            }
                            if ok_all {
                                relocated = Some((rb_sb, plan));
                                break;
                            }
                        }
                        if let Some((rb_sb, plan)) = relocated {
                            for (v, alt) in plan {
                                assigned[v] = alt;
                            }
                            for u in colliding_rbs {
                                assigned[u] = rb_sb;
                            }
                            unified_bursts += 1;
                        }
                    }
                }
            }
        }
        i = j.max(i + 1);
    }
    unified_bursts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_tier_penalty_keeps_short_wb_off_dram_and_rb() {
        let p_same = overflow_tier_penalty(false, false, false, false, true);
        let p_rb = overflow_tier_penalty(false, false, false, true, false);
        let p_dram = overflow_tier_penalty(false, false, true, false, true);
        assert!(p_same < p_rb && p_rb < p_dram, "{p_same} < {p_rb} < {p_dram}");

        let d_same = overflow_tier_penalty(false, true, true, false, true);
        let d_short = overflow_tier_penalty(false, true, false, false, true);
        let d_rb = overflow_tier_penalty(false, true, false, true, false);
        assert!(d_same < d_short && d_short < d_rb, "{d_same} < {d_short} < {d_rb}");

        let r_same = overflow_tier_penalty(true, false, false, true, false);
        let r_wb = overflow_tier_penalty(true, false, false, false, true);
        let r_dram = overflow_tier_penalty(true, false, true, false, true);
        assert!(r_same < r_wb && r_wb < r_dram, "{r_same} < {r_wb} < {r_dram}");
    }

    #[test]
    fn prune_dead_prologue_waiters_fails_closed_on_indirect_and_never_executes() {
        let mk = |s: &str, addr: u32| -> Instruction {
            let mut i = crate::parse_sass(s, addr).unwrap();
            i.hand_sched = false;
            i
        };
        let run_case = |insns: Vec<Instruction>| -> (usize, Vec<usize>) {
            let n = insns.len();
            let cfg = Cfg::build(&insns);
            let ltop: Vec<usize> = (0..n).map(|k| if (3..=4).contains(&k) { 3 } else { usize::MAX }).collect();
            let can_wait = vec![true; n];
            let guarded: Vec<bool> = insns
                .iter()
                .map(|x| x.guard.as_ref().is_some_and(|g| g.pred < 7))
                .collect();
            let mut uses = vec![DealiasUse {
                setters: vec![0],
                waiters: vec![2, 3],
                is_rb: false,
                segs: vec![(0, 4)],
            }];
            let pin_of = vec![None];
            let pruned = prune_dead_prologue_waiters(
                &insns, &cfg, &ltop, &can_wait, &guarded, &mut uses, &pin_of, &[], &[],
            );
            (pruned, uses[0].waiters.clone())
        };

        // Normal unguarded pre-loop waiter (no indirect branch) -> prunes in-loop waiter 3.
        let (p_ok, w_ok) = run_case(vec![
            mk("LDG.E.128 R12, desc[UR4][R2.64]", 0x00),
            mk("NOP", 0x10),
            mk("IADD3 R6, PT, PT, R12, 0x1, RZ", 0x20),
            mk("IADD3 R7, PT, PT, R14, R6, RZ", 0x30),
            mk("@P0 BRA 0x30", 0x40),
            mk("EXIT", 0x50),
        ]);
        assert_eq!(p_ok, 1);
        assert_eq!(w_ok, vec![2]);

        // Unresolved indirect branch (BRX) -> fail-closed, must NOT prune in-loop waiter 3.
        let (p_brx, w_brx) = run_case(vec![
            mk("LDG.E.128 R12, desc[UR4][R2.64]", 0x00),
            mk("BRX R0", 0x10),
            mk("IADD3 R6, PT, PT, R12, 0x1, RZ", 0x20),
            mk("IADD3 R7, PT, PT, R14, R6, RZ", 0x30),
            mk("@P0 BRA 0x30", 0x40),
            mk("EXIT", 0x50),
        ]);
        assert_eq!(p_brx, 0);
        assert_eq!(w_brx, vec![2, 3]);

        // Never-executing @!PT pre-loop waiter -> must NOT prune in-loop waiter 3.
        let (p_nev, w_nev) = run_case(vec![
            mk("LDG.E.128 R12, desc[UR4][R2.64]", 0x00),
            mk("NOP", 0x10),
            mk("@!PT IADD3 R6, PT, PT, R12, 0x1, RZ", 0x20),
            mk("IADD3 R7, PT, PT, R14, R2, RZ", 0x30),
            mk("@P0 BRA 0x30", 0x40),
            mk("EXIT", 0x50),
        ]);
        assert_eq!(p_nev, 0);
        assert_eq!(w_nev, vec![2, 3]);
    }
}
