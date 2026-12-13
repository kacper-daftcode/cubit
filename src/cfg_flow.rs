//! The control-flow graph of a kernel as nvcc lays it out, and the two scoreboard scans on it
//! (`CUBIT_SYNC_CLASSES=1`; used by `scheduling_pass::reallocate_barriers` and by
//! `dep_stall`'s dataflow under the switch).
//!
//! cubit's own kernels are straight-line code with a few loops, every branch target a label
//! below or above it; the allocator's scans walk the text and treat every backward branch as
//! a loop back-edge. A kernel of nvcc is laid out differently:
//!
//! * the slow paths sit behind the last `EXIT` — the suspend loop of an mbarrier wait, the
//!   fallback of a collective region (`WARPSYNC.COLLECTIVE`), a whole warp group's code —
//!   and return with an unconditional backward `BRA`: not a loop;
//! * `BRA.DIV UR, L` / `BRA.CONV` branch only when the warp diverged: the instruction behind
//!   them is the fast path, not dead text (every `shfl.sync` is `BRA.DIV` + `SHFL`);
//! * a dispatch is a register-indirect `BRX R, base` whose table lives in the constant
//!   section: its targets are the blocks no branch names and no fall-through enters;
//! * `WARPSYNC.COLLECTIVE R, addr` continues at `addr` as well.
//!
//! On this graph the scans are plain searches: the first consumers of a pending result on
//! every path, the first overwriters of a late-latched operand on every path, and the set of
//! instructions the barrier is live on (the occupancy the colouring needs — in execution
//! order, not from the setter's text position to the waiter's).
//!
//! Calibration: a path-aware scoreboard check built on the same graph finds 0 unprotected
//! reads in ptxas's own schedules of the served MoE cubin (36 kernels, 128 528 instructions).

use crate::ir::{Instruction, Operand};
use crate::scheduling_pass as sp;
use std::collections::HashMap;

pub struct Cfg {
    pub succ: Vec<Vec<usize>>,
    pub pred: Vec<Vec<usize>>,
    /// first index of the dead tail (the self-branch and the NOPs behind the kernel)
    pub tail: usize,
    /// blocks only a register-indirect branch can reach
    pub indirect_targets: Vec<usize>,
}

fn addr_of(insns: &[Instruction], i: usize) -> u32 {
    if insns[i].addr > 0 || i == 0 {
        insns[i].addr
    } else {
        (i * 16) as u32
    }
}

/// A branch that may fall through.
pub fn is_conditional(ins: &Instruction) -> bool {
    let guarded = ins.guard.as_ref().is_some_and(|g| g.pred < 7);
    let pred_operand = ins.operands.iter().any(|o| matches!(o, Operand::Pred { num, .. } | Operand::UPred { num, .. } if *num < 7));
    let divergence = ins.opcode == "BRA" && (ins.opcode_full.contains(".DIV") || ins.opcode_full.contains(".CONV"));
    guarded || pred_operand || divergence
}

/// The code address a `WARPSYNC.COLLECTIVE R, addr` names.
fn collective_target(ins: &Instruction) -> Option<u32> {
    if ins.opcode != "WARPSYNC" || !ins.opcode_full.contains("COLLECTIVE") {
        return None;
    }
    ins.operands.iter().find_map(|o| match o {
        Operand::BranchTarget(a) => Some(*a),
        Operand::Imm32(v) => Some(*v as u32),
        _ => None,
    })
}

impl Cfg {
    pub fn build(insns: &[Instruction]) -> Cfg {
        let n = insns.len();
        let mut addr2idx: HashMap<u32, usize> = HashMap::new();
        for i in 0..n {
            addr2idx.entry(addr_of(insns, i)).or_insert(i);
        }
        let target_of = |i: usize| -> Option<usize> {
            let ins = &insns[i];
            match ins.opcode.as_str() {
                "BRA" | "JMP" | "CALL" => sp::branch_target(ins).and_then(|t| addr2idx.get(&t).copied()),
                "WARPSYNC" => collective_target(ins).and_then(|t| addr2idx.get(&t).copied()),
                _ => None,
            }
        };
        let mut tail = n;
        while tail > 0 {
            let x = &insns[tail - 1];
            let dead = x.opcode == "NOP" || (x.opcode == "BRA" && x.guard.is_none() && sp::branch_target(x) == Some(addr_of(insns, tail - 1)));
            if !dead {
                break;
            }
            tail -= 1;
        }
        let ends_path = |i: usize| -> bool {
            let ins = &insns[i];
            matches!(ins.opcode.as_str(), "BRA" | "JMP" | "BRX" | "JMX" | "BRXU" | "JMXU" | "EXIT" | "RET") && !is_conditional(ins)
        };
        let mut named = vec![false; n];
        for i in 0..n {
            if let Some(t) = target_of(i) {
                named[t] = true;
            }
            // a reconvergence point is named by its BSSY, and entered by a fall-through or a branch
            if insns[i].opcode == "BSSY" {
                if let Some(t) = sp::branch_target(&insns[i]).and_then(|t| addr2idx.get(&t).copied()) {
                    named[t] = true;
                }
            }
        }
        let indirect_targets: Vec<usize> = (1..tail).filter(|&i| ends_path(i - 1) && !named[i]).collect();
        let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
        for i in 0..tail {
            let ins = &insns[i];
            let op = ins.opcode.as_str();
            let fall = i + 1 < n;
            let mut s: Vec<usize> = Vec::new();
            match op {
                "EXIT" | "RET" => {
                    if is_conditional(ins) && fall {
                        s.push(i + 1);
                    }
                }
                "BRA" | "JMP" => match target_of(i) {
                    Some(t) => {
                        s.push(t);
                        if is_conditional(ins) && fall {
                            s.push(i + 1);
                        }
                    }
                    None => {
                        if fall {
                            s.push(i + 1);
                        }
                    }
                },
                "BRX" | "JMX" | "BRXU" | "JMXU" => {
                    s.extend(indirect_targets.iter().copied());
                    if fall {
                        s.push(i + 1); // the dispatch base: the first case block follows the branch
                    }
                }
                _ => {
                    if fall {
                        s.push(i + 1);
                    }
                    if let Some(t) = target_of(i) {
                        s.push(t); // CALL, WARPSYNC.COLLECTIVE
                    }
                }
            }
            s.sort_unstable();
            s.dedup();
            succ[i] = s;
        }
        let mut pred: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, ss) in succ.iter().enumerate() {
            for &t in ss {
                if !pred[t].contains(&i) {
                    pred[t].push(i);
                }
            }
        }
        Cfg { succ, pred, tail, indirect_targets }
    }

    /// The first consumers, on every path behind the producers `setters`, of the pending
    /// registers `dsts`: an instruction that reads one — or overwrites one without reading it
    /// (the producer's writeback is asynchronous) — waits. A path ends at an unguarded waiter
    /// (`settles`: at any waiter), when every register was redefined, or back at a setter.
    /// `stops` (`CUBIT_LOAD_TOP`; empty for every other caller): words at which a path ends as
    /// it ends at a reader — a wait put on such a word stands for the consumers behind it, and
    /// the word is returned among the waiters when a path reaches it.
    /// Returns the waiters and the instructions the barrier is live on (setters and waiters
    /// included).
    #[allow(clippy::too_many_arguments)]
    pub fn first_consumers(
        &self,
        reads: &[Vec<u16>],
        writes: &[Vec<u16>],
        guarded: &[bool],
        setters: &[usize],
        dsts: &[u16],
        settles: bool,
        stops: &[usize],
    ) -> (Vec<usize>, Vec<usize>) {
        let n = self.succ.len();
        let mut waiters: Vec<usize> = Vec::new();
        let mut live_on = vec![false; n];
        for &s in setters {
            live_on[s] = true;
        }
        if dsts.is_empty() || setters.is_empty() {
            return (waiters, setters.to_vec());
        }
        let last = *setters.iter().max().unwrap();
        // explored live sets per instruction: a path arriving with a subset adds nothing
        let mut seen: Vec<Vec<Vec<u16>>> = vec![Vec::new(); n];
        let mut work: Vec<(usize, Vec<u16>)> = self.succ[last].iter().map(|&s| (s, dsts.to_vec())).collect();
        while let Some((j, mut live)) = work.pop() {
            if setters.contains(&j) {
                continue; // the producer issues again: a new instance
            }
            if seen[j].iter().any(|l| live.iter().all(|d| l.contains(d))) {
                continue;
            }
            seen[j].push(live.clone());
            live_on[j] = true;
            if stops.contains(&j) {
                if !waiters.contains(&j) {
                    waiters.push(j);
                }
                continue;
            }
            let reads_live = reads[j].iter().any(|r| live.contains(r));
            let overwrites_live = writes[j].iter().any(|w| live.contains(w));
            if reads_live || overwrites_live {
                if !waiters.contains(&j) {
                    waiters.push(j);
                }
                if !guarded[j] || settles {
                    continue;
                }
            }
            live.retain(|d| !writes[j].contains(d));
            if live.is_empty() {
                continue;
            }
            for &s in &self.succ[j] {
                work.push((s, live.clone()));
            }
        }
        waiters.sort_unstable();
        let on: Vec<usize> = (0..n).filter(|&i| live_on[i]).collect();
        (waiters, on)
    }

    /// The readers of a register that TWO guarded scoreboarded producers may have written, which
    /// do not wait the first one's barrier (`CUBIT_WAIT_POLICY`): `(reader, barrier)` pairs.
    ///
    /// A producer under a guard may not write, so the register it may have written stays
    /// pending past a later producer of the same register under another guard; the reader
    /// behind that one waits its own producer's barrier and would rest, for the first, on the
    /// wait of a word under a guard that is not its own. The walk starts behind every guarded
    /// producer with a write barrier (`write_bar`), keeps a register past guarded writers,
    /// drops it at an unguarded one, and ends at an unguarded word that waits the barrier
    /// (`wait_mask`: every result on it has landed), when no register is left, or back at the
    /// producer.
    pub fn stacked_guarded_readers(
        &self,
        reads: &[Vec<u16>],
        writes: &[Vec<u16>],
        guarded: &[bool],
        write_bar: &[Option<u8>],
        wait_mask: &[u8],
    ) -> Vec<(usize, u8)> {
        let n = self.succ.len();
        let mut out: Vec<(usize, u8)> = Vec::new();
        for p in 0..n {
            let Some(b) = write_bar[p] else { continue };
            if !guarded[p] || writes[p].is_empty() {
                continue;
            }
            // per instruction: (pending registers, those a later guarded producer wrote again)
            let mut seen: Vec<Vec<(Vec<u16>, Vec<u16>)>> = vec![Vec::new(); n];
            let mut work: Vec<(usize, Vec<u16>, Vec<u16>)> =
                self.succ[p].iter().map(|&s| (s, writes[p].clone(), Vec::new())).collect();
            while let Some((j, mut live, mut again)) = work.pop() {
                if j == p {
                    continue; // the producer issues again: a new instance
                }
                if seen[j].iter().any(|(l, a)| live.iter().all(|d| l.contains(d)) && again.iter().all(|d| a.contains(d))) {
                    continue;
                }
                seen[j].push((live.clone(), again.clone()));
                let waits = wait_mask[j] & (1 << b) != 0;
                if !waits && reads[j].iter().any(|r| again.contains(r)) {
                    if !out.contains(&(j, b)) {
                        out.push((j, b));
                    }
                    if !guarded[j] {
                        continue; // it will wait the barrier: settled behind it
                    }
                } else if waits && !guarded[j] {
                    continue;
                }
                if guarded[j] {
                    if write_bar[j].is_some() {
                        for w in &writes[j] {
                            if live.contains(w) && !again.contains(w) {
                                again.push(*w);
                            }
                        }
                    }
                } else {
                    live.retain(|d| !writes[j].contains(d));
                    again.retain(|d| live.contains(d));
                }
                if live.is_empty() {
                    continue;
                }
                for &s in &self.succ[j] {
                    work.push((s, live.clone(), again.clone()));
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// The first overwriters, on every path behind instruction `i`, of its late-latched
    /// operands `opk`. A path ends at an overwriter, at an instruction of `stop_at` (behind it
    /// the operand is released), or back at `i`. `early = Some((dist, can_wait))`: a path that
    /// advanced `dist` instructions without an overwriter waits at its first waitable
    /// instruction (the latch is long released; the barrier does not stay reserved).
    pub fn first_overwriters(
        &self,
        writes: &[Vec<u16>],
        i: usize,
        opk: &[u16],
        stop_at: &[usize],
        early: Option<(usize, &[bool])>,
    ) -> (Vec<usize>, Vec<usize>) {
        self.first_overwriters_ex(writes, i, opk, stop_at, early, false)
    }

    /// Extended variant of [`first_overwriters`]: when `skip_immutable` is true and `early` is
    /// `Some`, checks whether any reachable instruction after `i` (before `stop_at` or cycling
    /// back to `i`) writes any register in `opk` (e.g. stack pointer `R1` written only in the
    /// prologue); if none does, returns `(vec![], vec![i])` instead of letting `rb_early`
    /// fabricate phantom `:R` barriers and waits.
    pub(crate) fn first_overwriters_ex(
        &self,
        writes: &[Vec<u16>],
        i: usize,
        opk: &[u16],
        stop_at: &[usize],
        early: Option<(usize, &[bool])>,
        skip_immutable: bool,
    ) -> (Vec<usize>, Vec<usize>) {
        let n = self.succ.len();
        if skip_immutable && early.is_some() {
            let mut seen = vec![false; n];
            let mut stk: Vec<usize> = self.succ[i].clone();
            let mut has_overwriter = false;
            while let Some(j) = stk.pop() {
                if j == i || seen[j] {
                    continue;
                }
                seen[j] = true;
                if writes[j].iter().any(|w| opk.contains(w)) {
                    has_overwriter = true;
                    break;
                }
                if stop_at.contains(&j) {
                    continue;
                }
                stk.extend(self.succ[j].iter().copied());
            }
            if !has_overwriter {
                return (Vec::new(), vec![i]);
            }
        }
        let mut waiters: Vec<usize> = Vec::new();
        let mut live_on = vec![false; n];
        live_on[i] = true;
        let mut depth = vec![usize::MAX; n];
        let mut work: std::collections::VecDeque<(usize, usize)> = self.succ[i].iter().map(|&s| (s, 1usize)).collect();
        while let Some((j, d)) = work.pop_front() {
            if j == i || depth[j] <= d {
                continue;
            }
            depth[j] = d;
            live_on[j] = true;
            if writes[j].iter().any(|w| opk.contains(w)) {
                if !waiters.contains(&j) {
                    waiters.push(j);
                }
                continue;
            }
            if stop_at.contains(&j) {
                continue;
            }
            if let Some((dist, can_wait)) = early {
                if d >= dist && can_wait[j] {
                    if !waiters.contains(&j) {
                        waiters.push(j);
                    }
                    continue;
                }
            }
            for &s in &self.succ[j] {
                work.push_back((s, d + 1));
            }
        }
        waiters.sort_unstable();
        // without an overwriter nothing needs the barrier: no occupancy
        let on: Vec<usize> = if waiters.is_empty() { vec![i] } else { (0..n).filter(|&k| live_on[k]).collect() };
        (waiters, on)
    }

    /// Variant of [`first_overwriters`] for `sm_10x` Mode A stores: when walking out of the
    /// store's loop/region, drain once at an unguarded waitable pre-header `j != i` before
    /// stepping into a foreign inner loop `[ltop[s]..=lback[s]]` that either overwrites `opk`
    /// or would trigger `rb_early` inside that loop (preventing outer/consumer store `:R` edges
    /// from spraying spurious `B0` waits inside an inner producer K-loop). Triggers only when `s`
    /// is an actual inner-loop header (`s == ltop[s]`) and `j` is not a `BRA.DIV` cold exit.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn first_overwriters_with_loop_stop(
        &self,
        writes: &[Vec<u16>],
        i: usize,
        opk: &[u16],
        stop_at: &[usize],
        early: Option<(usize, &[bool])>,
        ltop: &[usize],
        lback: &[usize],
        guarded: &[bool],
        hand_sched: &[bool],
        can_wait: &[bool],
        is_bra_div: &[bool],
    ) -> (Vec<usize>, Vec<usize>) {
        let n = self.succ.len();
        if early.is_some() {
            let mut seen = vec![false; n];
            let mut stk: Vec<usize> = self.succ[i].clone();
            let mut has_overwriter = false;
            while let Some(j) = stk.pop() {
                if j == i || seen[j] {
                    continue;
                }
                seen[j] = true;
                if writes[j].iter().any(|w| opk.contains(w)) {
                    has_overwriter = true;
                    break;
                }
                if stop_at.contains(&j) {
                    continue;
                }
                stk.extend(self.succ[j].iter().copied());
            }
            if !has_overwriter {
                return (Vec::new(), vec![i]);
            }
        }
        let mut waiters: Vec<usize> = Vec::new();
        let mut live_on = vec![false; n];
        live_on[i] = true;
        let mut depth = vec![usize::MAX; n];
        let mut work: std::collections::VecDeque<(usize, usize)> = self.succ[i].iter().map(|&s| (s, 1usize)).collect();
        while let Some((j, d)) = work.pop_front() {
            if j == i || depth[j] <= d {
                continue;
            }
            depth[j] = d;
            live_on[j] = true;
            if writes[j].iter().any(|w| opk.contains(w)) {
                if !waiters.contains(&j) {
                    waiters.push(j);
                }
                continue;
            }
            if stop_at.contains(&j) {
                continue;
            }
            if let Some((dist, cw)) = early {
                if d >= dist && cw[j] {
                    if !waiters.contains(&j) {
                        waiters.push(j);
                    }
                    continue;
                }
            }
            if !guarded[j] && can_wait[j] && !hand_sched[j] && !is_bra_div[j] {
                let enters_foreign_loop = self.succ[j].iter().any(|&s| {
                    let lt = ltop[s];
                    if lt == usize::MAX || lt == ltop[j] || s != lt {
                        return false;
                    }
                    let lb = lback[s];
                    if i >= lt && i <= lb {
                        return false;
                    }
                    let writes_in_loop = (lt..=lb.min(n - 1))
                        .any(|m| writes[m].iter().any(|w| opk.contains(w)));
                    let early_in_loop = early.is_some_and(|(dist, _)| d + (lb.saturating_sub(lt)) >= dist);
                    writes_in_loop || early_in_loop
                });
                if enters_foreign_loop {
                    if !waiters.contains(&j) {
                        waiters.push(j);
                    }
                    continue;
                }
            }
            for &s in &self.succ[j] {
                work.push_back((s, d + 1));
            }
        }
        waiters.sort_unstable();
        let on: Vec<usize> = if waiters.is_empty() { vec![i] } else { (0..n).filter(|&k| live_on[k]).collect() };
        (waiters, on)
    }
}

/// An index set as the runs the colouring iterates (`(first, last)` inclusive).
pub fn runs(on: &[usize]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for &i in on {
        match out.last_mut() {
            Some((_, b)) if *b + 1 == i => *b = i,
            _ => out.push((i, i)),
        }
    }
    out
}

/// One maximal straight-line basic block over `0..Cfg::tail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicBlock {
    pub id: usize,
    /// Inclusive first instruction index in the block.
    pub start: usize,
    /// Exclusive end instruction index (`start..end`).
    pub end: usize,
    /// Successor basic-block IDs (sorted, deduplicated).
    pub succ: Vec<usize>,
    /// Predecessor basic-block IDs (sorted, deduplicated).
    pub pred: Vec<usize>,
}

/// One natural loop identified by a dominating header and its backedge(s) inside `0..Cfg::tail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NaturalLoop {
    /// Header instruction index (start of the header basic block).
    pub header: usize,
    /// Backedges `(latch_insn, header)` whose source is dominated by `header`.
    pub backedges: Vec<(usize, usize)>,
    /// Sorted instruction indices belonging to the loop body (header included).
    pub body_insns: Vec<usize>,
    /// Minimum instruction index in `body_insns`.
    pub start: usize,
    /// Exclusive upper bound (`max(body_insns) + 1`).
    pub end: usize,
    /// 1-based nesting depth (`1` for outermost loops, `2` for directly nested loops, ...).
    pub depth: usize,
}

/// Basic-block decomposition and natural-loop tree computed from a [`Cfg`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfgAnalysis {
    pub blocks: Vec<BasicBlock>,
    pub loops: Vec<NaturalLoop>,
}

impl Cfg {
    /// Partition `0..self.tail` into maximal basic blocks and compute natural loops
    /// via dominator / backedge analysis (Cooper, Harvey, Kennedy) over `self.succ`/`self.pred`.
    pub fn analyze(&self) -> CfgAnalysis {
        let tail = self.tail.min(self.succ.len());
        if tail == 0 {
            return CfgAnalysis {
                blocks: Vec::new(),
                loops: Vec::new(),
            };
        }

        // 1. Identify basic-block leaders inside 0..tail.
        let mut is_leader = vec![false; tail];
        is_leader[0] = true;
        for &t in &self.indirect_targets {
            if t < tail {
                is_leader[t] = true;
            }
        }
        for i in 0..tail {
            let mut has_fallthrough = false;
            let mut has_non_fallthrough = false;
            for &s in &self.succ[i] {
                if s == i + 1 && s < tail {
                    has_fallthrough = true;
                } else {
                    has_non_fallthrough = true;
                    if s < tail {
                        is_leader[s] = true;
                    }
                }
            }
            if (!has_fallthrough || has_non_fallthrough) && i + 1 < tail {
                is_leader[i + 1] = true;
            }
        }

        let leaders: Vec<usize> = (0..tail).filter(|&i| is_leader[i]).collect();
        let nb = leaders.len();
        let mut insn_to_block = vec![0usize; tail];
        let mut blocks: Vec<BasicBlock> = Vec::with_capacity(nb);
        for (bid, &start) in leaders.iter().enumerate() {
            let end = if bid + 1 < nb { leaders[bid + 1] } else { tail };
            for slot in &mut insn_to_block[start..end] {
                *slot = bid;
            }
            blocks.push(BasicBlock {
                id: bid,
                start,
                end,
                succ: Vec::new(),
                pred: Vec::new(),
            });
        }

        for bid in 0..nb {
            let last = blocks[bid].end - 1;
            let mut s: Vec<usize> = self.succ[last]
                .iter()
                .copied()
                .filter(|&t| t < tail)
                .map(|t| insn_to_block[t])
                .collect();
            s.sort_unstable();
            s.dedup();
            blocks[bid].succ = s;
        }
        for bid in 0..nb {
            let succs = blocks[bid].succ.clone();
            for s in succs {
                blocks[s].pred.push(bid);
            }
        }
        for b in &mut blocks {
            b.pred.sort_unstable();
            b.pred.dedup();
        }

        // 2. Reverse postorder from entry block 0 for dominator analysis.
        let mut seen = vec![false; nb];
        let mut rpo: Vec<usize> = Vec::with_capacity(nb);
        let mut dfs: Vec<(usize, usize)> = vec![(0, 0)];
        seen[0] = true;
        while let Some(&(v, k)) = dfs.last() {
            if k < blocks[v].succ.len() {
                dfs.last_mut().unwrap().1 += 1;
                let w = blocks[v].succ[k];
                if !seen[w] {
                    seen[w] = true;
                    dfs.push((w, 0));
                }
            } else {
                rpo.push(v);
                dfs.pop();
            }
        }
        rpo.reverse();
        let mut rpo_num = vec![usize::MAX; nb];
        for (idx, &b) in rpo.iter().enumerate() {
            rpo_num[b] = idx;
        }

        // 3. Immediate dominators (Cooper, Harvey, Kennedy).
        let mut idom = vec![usize::MAX; nb];
        idom[0] = 0;
        let mut changed = true;
        while changed {
            changed = false;
            for &v in rpo.iter().skip(1) {
                let mut new_idom = usize::MAX;
                for &p in &blocks[v].pred {
                    if idom[p] == usize::MAX {
                        continue;
                    }
                    if new_idom == usize::MAX {
                        new_idom = p;
                        continue;
                    }
                    let (mut a, mut b) = (new_idom, p);
                    while a != b {
                        while rpo_num[a] > rpo_num[b] {
                            a = idom[a];
                        }
                        while rpo_num[b] > rpo_num[a] {
                            b = idom[b];
                        }
                    }
                    new_idom = a;
                }
                if new_idom != usize::MAX && idom[v] != new_idom {
                    idom[v] = new_idom;
                    changed = true;
                }
            }
        }

        let dominates = |h: usize, mut n_blk: usize| -> bool {
            loop {
                if n_blk == h {
                    return true;
                }
                let next = idom[n_blk];
                if next == usize::MAX || next == n_blk {
                    return false;
                }
                n_blk = next;
            }
        };

        // 4. Natural loops grouped by header block.
        use std::collections::{BTreeMap, BTreeSet};
        type HeaderLoopEntry = (Vec<(usize, usize)>, BTreeSet<usize>);
        let mut by_header: BTreeMap<usize, HeaderLoopEntry> = BTreeMap::new();
        for latch in (0..nb).filter(|&b| seen[b]) {
            let latch_insn = blocks[latch].end - 1;
            for &hdr in &blocks[latch].succ {
                if !dominates(hdr, latch) {
                    continue;
                }
                let hdr_insn = blocks[hdr].start;
                let entry = by_header.entry(hdr).or_insert_with(|| {
                    let mut set = BTreeSet::new();
                    set.insert(hdr);
                    (Vec::new(), set)
                });
                entry.0.push((latch_insn, hdr_insn));
                if entry.1.insert(latch) {
                    let mut work = vec![latch];
                    while let Some(cur) = work.pop() {
                        for &p in &blocks[cur].pred {
                            if seen[p] && entry.1.insert(p) {
                                work.push(p);
                            }
                        }
                    }
                }
            }
        }

        // Convert to NaturalLoop records and compute nesting depths.
        let mut raw_loops: Vec<(BTreeSet<usize>, NaturalLoop)> = Vec::with_capacity(by_header.len());
        for (hdr_blk, (mut backedges, body_blks)) in by_header {
            backedges.sort_unstable();
            backedges.dedup();
            let mut body_insns: Vec<usize> = Vec::new();
            for &b in &body_blks {
                body_insns.extend(blocks[b].start..blocks[b].end);
            }
            body_insns.sort_unstable();
            let header = blocks[hdr_blk].start;
            let start = body_insns.first().copied().unwrap_or(header);
            let end = body_insns.last().map_or(header + 1, |&x| x + 1);
            raw_loops.push((
                body_blks,
                NaturalLoop {
                    header,
                    backedges,
                    body_insns,
                    start,
                    end,
                    depth: 1,
                },
            ));
        }

        for i in 0..raw_loops.len() {
            let mut depth = 1usize;
            for j in 0..raw_loops.len() {
                if i != j
                    && raw_loops[i].0.len() < raw_loops[j].0.len()
                    && raw_loops[i].0.is_subset(&raw_loops[j].0)
                {
                    depth += 1;
                }
            }
            raw_loops[i].1.depth = depth;
        }

        let mut loops: Vec<NaturalLoop> = raw_loops.into_iter().map(|(_, l)| l).collect();
        loops.sort_by_key(|l| (l.header, l.start));

        CfgAnalysis { blocks, loops }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kernel(body: &str) -> Vec<Instruction> {
        let src = format!(".entry t\n    .param u64 io\n{body}.endentry\n");
        crate::sass_file::parse_sass_file_str_strict(&src).unwrap().kernels[0].instructions.clone()
    }

    #[test]
    fn a_divergence_branch_falls_through() {
        let k = kernel("    UMOV UR4, 0xffffffff ;\n    BRA.DIV UR4, L_slow ;\n    SHFL.IDX PT, R8, R4, RZ, 0x1f ;\nL_join:\n    EXIT ;\nL_slow:\n    MOV R8, R4 ;\n    BRA L_join ;\n");
        let c = Cfg::build(&k);
        assert_eq!(c.succ[1], vec![2, 4], "BRA.DIV reaches its target and the instruction behind it");
        assert_eq!(c.succ[5], vec![3], "the slow path returns with an unconditional backward branch");
        assert!(c.indirect_targets.is_empty());
    }

    #[test]
    fn a_register_indirect_branch_reaches_the_unnamed_blocks() {
        let k = kernel("    LDC R50, c[0x2][R20] ;\n    BRX R50 -0x20 ;\nL_a:\n    MOV R1, R2 ;\n    BRA L_j ;\n    MOV R1, R3 ;\n    BRA L_j ;\nL_j:\n    EXIT ;\n");
        let c = Cfg::build(&k);
        assert_eq!(c.indirect_targets, vec![2, 4], "the case blocks: no branch names them, no fall-through enters them");
        assert_eq!(c.succ[1], vec![2, 4]);
        assert_eq!(c.pred[4], vec![1], "the unnamed block is reached from the dispatch only");
    }

    #[test]
    fn the_dead_tail_is_not_code() {
        let k = kernel("    MOV R1, R2 ;\n    EXIT ;\nL_t:\n    BRA L_t ;\n    NOP ;\n    NOP ;\n");
        let c = Cfg::build(&k);
        assert_eq!(c.tail, 2);
        assert!(c.succ[2].is_empty() && c.succ[1].is_empty());
    }

    #[test]
    fn first_consumers_follow_the_paths() {
        // R4 is produced at 0; the fast path reads it at 3, the slow path at 6
        let k = kernel("    LDG.E R4, desc[UR8][R2.64] ;\n    UMOV UR4, 0xffffffff ;\n    BRA.DIV UR4, L_slow ;\n    SHFL.IDX PT, R8, R4, RZ, 0x1f ;\nL_join:\n    MOV R9, R8 ;\n    EXIT ;\nL_slow:\n    MOV R8, R4 ;\n    BRA L_join ;\n");
        let c = Cfg::build(&k);
        let rk = |u: bool, r: u16| -> u16 { ((u as u16) << 9) | r };
        let reads: Vec<Vec<u16>> = k.iter().map(|x| sp::src_regs(x).into_iter().map(|(u, r)| rk(u, r)).collect()).collect();
        let writes: Vec<Vec<u16>> = k.iter().map(|x| sp::dest_regs(x).into_iter().map(|(u, r)| rk(u, r)).collect()).collect();
        let guarded = vec![false; k.len()];
        let (w, on) = c.first_consumers(&reads, &writes, &guarded, &[0], &[4], false, &[]);
        assert_eq!(w, vec![3, 6]);
        assert_eq!(on, vec![0, 1, 2, 3, 6]);
        assert_eq!(runs(&on), vec![(0, 3), (6, 6)]);
    }

    #[test]
    fn first_consumers_end_at_a_stop_word() {
        // R4 is produced at 0; the fast path reads it at 3, the slow path at 6 (as above). With
        // the branch at 2 as a stop every path ends there: it is the one waiter, and the readers
        // behind it are not reached. A stop no path reaches with the register pending (the EXIT
        // at 5 stands behind both readers) is no waiter.
        let k = kernel("    LDG.E R4, desc[UR8][R2.64] ;\n    UMOV UR4, 0xffffffff ;\n    BRA.DIV UR4, L_slow ;\n    SHFL.IDX PT, R8, R4, RZ, 0x1f ;\nL_join:\n    MOV R9, R8 ;\n    EXIT ;\nL_slow:\n    MOV R8, R4 ;\n    BRA L_join ;\n");
        let c = Cfg::build(&k);
        let rk = |u: bool, r: u16| -> u16 { ((u as u16) << 9) | r };
        let reads: Vec<Vec<u16>> = k.iter().map(|x| sp::src_regs(x).into_iter().map(|(u, r)| rk(u, r)).collect()).collect();
        let writes: Vec<Vec<u16>> = k.iter().map(|x| sp::dest_regs(x).into_iter().map(|(u, r)| rk(u, r)).collect()).collect();
        let guarded = vec![false; k.len()];
        let (w, on) = c.first_consumers(&reads, &writes, &guarded, &[0], &[4], false, &[2]);
        assert_eq!(w, vec![2], "the stop is the waiter; no reader behind it is reached");
        assert_eq!(on, vec![0, 1, 2], "the barrier is live up to the stop");
        let (w, _) = c.first_consumers(&reads, &writes, &guarded, &[0], &[4], false, &[5]);
        assert_eq!(w, vec![3, 6], "a stop no path reaches with a pending register is no waiter");
        let (w, on) = c.first_consumers(&reads, &writes, &guarded, &[0], &[4], false, &[1]);
        assert_eq!((w, on), (vec![1], vec![0, 1]), "a stop in front of the fork ends both paths");
        // a guarded stop ends the path too (the wait of a word is honoured under any guard)
        let guarded_all = vec![true; k.len()];
        let (w, _) = c.first_consumers(&reads, &writes, &guarded_all, &[0], &[4], false, &[2]);
        assert_eq!(w, vec![2]);
    }

    #[test]
    fn analyze_blocks_and_nested_loops() {
        let k = kernel(
            "    MOV R0, 0x0 ;
L_outer:
    MOV R1, 0x0 ;
L_inner:
    IADD3 R1, PT, PT, R1, 0x1, RZ ;
    ISETP.LT.U32.AND P0, PT, R1, 0x4, PT ;
    @P0 BRA L_inner ;
    IADD3 R0, PT, PT, R0, 0x1, RZ ;
    ISETP.LT.U32.AND P1, PT, R0, 0x8, PT ;
    @P1 BRA L_outer ;
    EXIT ;
L_dead:
    BRA L_dead ;
    NOP ;
",
        );
        let c = Cfg::build(&k);
        assert_eq!(c.tail, 9);
        let a = c.analyze();
        // Blocks: [0,1), [1,2), [2,5), [5,8), [8,9)
        assert_eq!(a.blocks.len(), 5);
        assert_eq!(a.blocks[0].start, 0);
        assert_eq!(a.blocks[0].end, 1);
        assert_eq!(a.blocks[4].start, 8);
        assert_eq!(a.blocks[4].end, 9);
        for w in a.blocks.windows(2) {
            assert_eq!(w[0].end, w[1].start);
        }
        assert_eq!(a.loops.len(), 2);
        // Outer loop: header 1, backedge (7, 1), body 1..8, depth 1
        assert_eq!(a.loops[0].header, 1);
        assert_eq!(a.loops[0].backedges, vec![(7, 1)]);
        assert_eq!(a.loops[0].body_insns, (1..8).collect::<Vec<_>>());
        assert_eq!((a.loops[0].start, a.loops[0].end), (1, 8));
        assert_eq!(a.loops[0].depth, 1);
        // Inner loop: header 2, backedge (4, 2), body 2..5, depth 2
        assert_eq!(a.loops[1].header, 2);
        assert_eq!(a.loops[1].backedges, vec![(4, 2)]);
        assert_eq!(a.loops[1].body_insns, vec![2, 3, 4]);
        assert_eq!((a.loops[1].start, a.loops[1].end), (2, 5));
        assert_eq!(a.loops[1].depth, 2);
    }
}
