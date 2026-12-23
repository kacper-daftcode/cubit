//! `CUBIT_TENSOR_YIELD=holds | hmma` (opt-in, honoured only together with `CUBIT_SYNC_CLASSES=1`):
//!
//! * **`holds`** — in a tensor loop every hold of the fixed-latency datapath (stall 3 ..= 11, no
//!   barrier set/waited, not a first reader behind a wait) takes the yield flag.
//! * **`hmma`** — SM120 warp-specialized mode (corroborated by SM120 T3 quadrant-sharing silicon
//!   probes, `pair_8+4` and `pair_8+8` `HMMA.16816.F32 x EXL3-ALU`): warp tensor instructions
//!   (`HMMA`, `QMMA`, `IMMA`, `DMMA`) at stall `1 ..= 11` that do NOT immediately precede a
//!   barrier or control-flow transition take `Y=1`, while non-tensor fixed-latency ALU
//!   instructions (excluding barrier setters and `.reuse` words) keep `Y=0`. A tensor instruction
//!   at stall `>= 12` (reserved SM120 OPEX, e.g. stall-14 branch landing) or directly preceding a
//!   barrier/branch keeps `Y=0`. No stall, wait, or barrier moves; hand-scheduled words and
//!   kernels without tensor instructions are untouched.
//!
//! The scheduler takes the yield flag off a stall that carries a dependency (`dep_stall::apply`:
//! a datapath word at a stall of 3 or more that binds a requirement carries none), and so does
//! the vendor: in his tensor loops a word that holds in front of a tensor word carries no flag.
//! A search on a card found the opposite to be faster there. This clause of the flag pass writes
//! it, on a finished schedule, in the text range of every tensor loop
//! (`scheduling_pass::tensor_loop_words`: the innermost loop around a warp tensor word, first word
//! to backward branch): a **hold** — a word at a stall of 3 ..= 11 that carries no flag — TAKES
//! the flag.
//!
//! A hold is a word cubit scheduled whose opcode is one of the flag rule's datapath opcodes
//! (`scheduling_pass::HOLD_OPCODES`: no tensor word, no branch, convergence, event,
//! variable-latency, load or store word), that sets no barrier, waits on none and is on no path
//! the first word behind a wait on a write barrier that reads a register a setter of that
//! barrier wrote ([`first_readers_behind_a_wait`]). Those three roles are the ones a flag can be
//! more than a hint for: a waiter one cycle behind a setter that carries the flag does not see
//! the barrier, and the first reader behind a wait is the word the wait releases.
//!
//! No stall, no wait and no barrier moves and no flag is taken off under `holds`: a word at a
//! stall of 1 or 2 in front of a hold keeps its flag (a card read its giving up as a cost). A
//! word at a stall of 12 ..= 15 is never given the flag (a reserved code); a hand-scheduled word
//! is not touched; a kernel without a tensor word is not touched.

use crate::ir::{Instruction, Operand};
use crate::scheduling_pass as sp;

/// Selected `CUBIT_TENSOR_YIELD` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `CUBIT_TENSOR_YIELD=holds`: fixed-latency datapath holds (stall 3..=11) in tensor loops take `Y=1`.
    Holds,
    /// `CUBIT_TENSOR_YIELD=hmma`: warp tensor words (stall 1..=11, not immediately before a
    /// barrier/branch transition) take `Y=1` while non-tensor fixed-latency ALU words take `Y=0`.
    Hmma,
    /// `CUBIT_TENSOR_YIELD=auto`: SM120 occupancy & loop-size-aware structural policy
    /// (short tensor loops `<= 512` words -> `Hmma`; low-occupancy long tensor loops
    /// `max_regs >= 148 && loop_words > 512` -> `Holds`; higher-occupancy long loops -> baseline).
    Auto,
}

/// `CUBIT_TENSOR_YIELD` as written: `Ok(None)` when unset, empty or `0`, and when
/// `CUBIT_SYNC_CLASSES=1` is not set (the clause is honoured only with it); `Ok(Some(Mode))` for
/// `holds`, `hmma`, or `auto`; the message of the refusal for any other value.
pub fn mode() -> Result<Option<Mode>, String> {
    match crate::sched_config::env_var("CUBIT_TENSOR_YIELD") {
        None => Ok(None),
        Some(v) if v.is_empty() || v == "0" => Ok(None),
        Some(v) if v == "holds" => Ok(crate::sync_class::enabled().then_some(Mode::Holds)),
        Some(v) if v == "hmma" => Ok(crate::sync_class::enabled().then_some(Mode::Hmma)),
        Some(v) if v == "auto" => Ok(crate::sync_class::enabled().then_some(Mode::Auto)),
        Some(v) => Err(format!(
            "CUBIT_TENSOR_YIELD={v}: expected `holds`, `hmma`, or `auto` (`holds`: in a tensor loop a datapath word that holds at a stall of 3 ..= 11 takes the yield flag; `hmma`: warp tensor words at stall 1 ..= 11 not preceding a barrier/branch take Y=1 while non-tensor ALU words take Y=0; `auto`: SM120 occupancy & loop-size-aware selection); unset = the flags as the scheduler writes them"
        )),
    }
}

/// Backwards-compatible boolean query for `CUBIT_TENSOR_YIELD=holds`.
pub fn request() -> Result<bool, String> {
    Ok(mode()? == Some(Mode::Holds))
}

/// The scoreboards a word waits: its wait mask, and the one a `DEPBAR` drains (operand 0).
fn waits_of(x: &Instruction) -> u8 {
    let mut m = x.ctrl.wait_mask;
    if x.opcode == "DEPBAR" {
        if let Some(Operand::Imm32(v)) = x.operands.first() {
            if (0..sp::NUM_BARRIERS as i64).contains(v) {
                m |= 1 << *v;
            }
        }
    }
    m
}

/// The distance behind a setter at which a wait sees its barrier.
const ARM: u32 = 2;

/// Does a wait `elapsed` issue cycles behind a setter see the setter's barrier? At two cycles
/// always; at one only when the setter carries no yield flag.
fn armed(elapsed: u32, setter_yields: bool) -> bool {
    elapsed >= ARM || (elapsed >= 1 && !setter_yields)
}

/// The words that are, on some path of the flow graph, the FIRST word behind a wait on a write
/// barrier that reads a register a setter of that barrier wrote.
///
/// For every word that sets a write barrier and writes a register: its readers (the paths
/// behind it, a register followed until a word under no guard rewrites it), the waits that
/// release it (on every path the first word that waits the barrier where the barrier is armed
/// — by its wait mask or as the `DEPBAR` of that scoreboard), and behind each such wait, on
/// every path, the first of the readers. A path ends where the setter issues again: a new
/// instance. The flow graph and the operand sets are the legaliser's
/// (`dep_stall::build_flow`, `scheduling_pass::src_regs` / `dest_regs`).
pub fn first_readers_behind_a_wait(insns: &[Instruction]) -> Vec<bool> {
    let n = insns.len();
    let rk = |(u, r): (bool, u16)| -> u16 { ((u as u16) << 9) | r };
    let reads: Vec<Vec<u16>> = insns.iter().map(|x| sp::src_regs(x).into_iter().map(rk).collect()).collect();
    let writes: Vec<Vec<u16>> = insns.iter().map(|x| sp::dest_regs(x).into_iter().map(rk).collect()).collect();
    let guarded: Vec<bool> = insns.iter().map(|x| x.guard.as_ref().is_some_and(|g| g.pred < 7)).collect();
    let waits: Vec<u8> = insns.iter().map(waits_of).collect();
    let flow = crate::dep_stall::build_flow(insns);
    let mut first = vec![false; n];
    for p in 0..n {
        let b = insns[p].ctrl.write_bar;
        if (b as usize) >= sp::NUM_BARRIERS || writes[p].is_empty() {
            continue;
        }
        let bit = 1u8 << b;
        let dsts = &writes[p];
        // the readers of p's result
        let mut reader = vec![false; n];
        {
            let mut seen: Vec<Vec<Vec<u16>>> = vec![Vec::new(); n];
            let mut stack: Vec<(usize, Vec<u16>)> = flow.succ[p].iter().map(|&s| (s, dsts.clone())).collect();
            while let Some((j, mut live)) = stack.pop() {
                if seen[j].iter().any(|l| live.iter().all(|r| l.contains(r))) {
                    continue;
                }
                seen[j].push(live.clone());
                if reads[j].iter().any(|r| live.contains(r)) {
                    reader[j] = true;
                }
                if j == p {
                    continue;
                }
                if !guarded[j] {
                    live.retain(|r| !writes[j].contains(r));
                    if live.is_empty() {
                        continue;
                    }
                }
                for &s in &flow.succ[j] {
                    stack.push((s, live.clone()));
                }
            }
        }
        if !reader.iter().any(|&x| x) {
            continue;
        }
        // the waits that release p
        let mut release: Vec<usize> = Vec::new();
        {
            let yields = insns[p].ctrl.yield_flag;
            let mut seen = vec![[false; ARM as usize + 1]; n];
            let e0 = (insns[p].ctrl.stall as u32).min(ARM);
            let mut stack: Vec<(usize, u32)> = flow.succ[p].iter().map(|&s| (s, e0)).collect();
            while let Some((j, e)) = stack.pop() {
                if seen[j][e as usize] {
                    continue;
                }
                seen[j][e as usize] = true;
                if waits[j] & bit != 0 && armed(e, yields) {
                    if !release.contains(&j) {
                        release.push(j);
                    }
                    continue;
                }
                if j == p {
                    continue;
                }
                let e = (e + insns[j].ctrl.stall as u32).min(ARM);
                for &s in &flow.succ[j] {
                    stack.push((s, e));
                }
            }
        }
        // behind each of them, the first reader of every path
        for &w in &release {
            let mut seen = vec![false; n];
            let mut stack: Vec<usize> = flow.succ[w].clone();
            while let Some(j) = stack.pop() {
                if seen[j] {
                    continue;
                }
                seen[j] = true;
                if reader[j] && reads[j].iter().any(|r| dsts.contains(r)) {
                    first[j] = true;
                    continue;
                }
                if j == p {
                    continue;
                }
                stack.extend(flow.succ[j].iter().copied());
            }
        }
    }
    first
}

/// The holds of the tensor loops of `insns` as the schedule stands, in text order. `keep[i]`
/// (where given) takes word `i` out.
pub fn holds(insns: &[Instruction], keep: &[bool]) -> Vec<usize> {
    let inside = sp::tensor_loop_words(insns);
    let mut out = Vec::new();
    if !inside.iter().any(|&x| x) {
        return out;
    }
    let first = first_readers_behind_a_wait(insns);
    for (i, w) in insns.iter().enumerate() {
        if !inside[i] || first[i] || keep.get(i).copied().unwrap_or(false) || w.hand_sched {
            continue;
        }
        let sets = (w.ctrl.write_bar as usize) < sp::NUM_BARRIERS || (w.ctrl.read_bar as usize) < sp::NUM_BARRIERS;
        if sets || waits_of(w) != 0 || !sp::HOLD_OPCODES.contains(&w.opcode.as_str()) {
            continue;
        }
        if !w.ctrl.yield_flag && (3..=11).contains(&w.ctrl.stall) {
            out.push(i);
        }
    }
    out
}

/// The clause on a finished schedule: every hold of a tensor loop takes the yield flag
/// ([`holds`]). Returns the number of flags set. `keep`: words that keep their flag as it stands
/// (empty = none) — the place of an exception to the clause.
pub fn apply(insns: &mut [Instruction], keep: &[bool]) -> usize {
    let h = holds(insns, keep);
    for &i in &h {
        insns[i].ctrl.yield_flag = true;
    }
    h.len()
}

/// Words that end a tensor run into a synchronization or control-flow transition: the final
/// warp tensor instruction immediately preceding one keeps `Y=0`.
fn is_transition_word(w: &Instruction) -> bool {
    matches!(
        w.opcode.as_str(),
        "BAR" | "BARRIER" | "SYNCS" | "MEMBAR" | "WARPSYNC"
            | "BRA" | "BRX" | "BRXU" | "JMP" | "JMX" | "JMXU"
            | "EXIT" | "RET" | "CALL" | "BSYNC" | "ENDCOLLECTIVE"
    )
}

/// Non-tensor fixed-latency ALU words whose yield flag is cleared (`Y=0`) under
/// `CUBIT_TENSOR_YIELD=hmma`. Excludes barrier setters (clearing `Y` changes barrier arming),
/// `.reuse` words (SM120 requires `Y=1` with `.reuse`), tensor instructions, memory ops,
/// control flow, and synchronization words.
fn is_hmma_alu_word(w: &Instruction) -> bool {
    let op = w.opcode.as_str();
    if sp::is_warp_mma(op)
        || sp::is_control_flow(op)
        || sp::is_long_latency(op)
        || sp::is_store(op)
        || crate::sync_class::classify(w).is_some()
        || matches!(
            op,
            "BAR" | "BARRIER" | "MEMBAR" | "DEPBAR" | "LDGDEPBAR" | "FENCE" | "NOP"
                | "CCTL" | "ARRIVES" | "ERRBAR" | "CGAERRBAR"
                | "UTMACMDFLUSH" | "UTMALDG" | "UTMASTG" | "UBLKCP" | "USETMAXREG"
                | "WARPSYNC" | "ENDCOLLECTIVE" | "YIELD" | "NANOSLEEP"
                | "KILL" | "BPT" | "BREAK" | "PREEXIT"
        )
    {
        return false;
    }
    let sets = (w.ctrl.write_bar as usize) < sp::NUM_BARRIERS
        || (w.ctrl.read_bar as usize) < sp::NUM_BARRIERS;
    if sets {
        return false;
    }
    let has_reuse = w
        .operands
        .iter()
        .any(|o| matches!(o, Operand::Reg { reuse: true, .. } | Operand::UReg { reuse: true, .. }));
    !has_reuse
}

/// Drop `.reuse` flags (and covert `!rsd[122..=124]` reuse residue bits) on `w` (SM120 OPEX forbids `.reuse` with `Y=0`).
fn clear_reuse(w: &mut Instruction) {
    crate::sync_class::drop_reuse(w);
}

/// `CUBIT_TENSOR_YIELD=hmma` on a finished schedule: set `Y=1` on warp tensor instructions
/// (`HMMA`, `QMMA`, `IMMA`, `DMMA`) at stall `1 ..= 11` that do not immediately precede a
/// barrier or control-flow transition and do not set a scoreboard barrier (clearing `Y=0` and
/// any `.reuse` marks on pre-transition / stall-12..15 non-setter tensor words), and clear `Y=0`
/// on non-tensor fixed-latency ALU instructions.
///
/// Returns `(tensor_flags_set, alu_flags_cleared)`. Kernels without warp tensor instructions
/// and hand-scheduled (`hand_sched`) words are not touched. No stall, wait, or barrier moves.
pub fn apply_hmma(insns: &mut [Instruction], keep: &[bool]) -> (usize, usize) {
    if !insns.iter().any(|w| sp::is_warp_mma(w.opcode.as_str())) {
        return (0, 0);
    }
    let cfg = crate::cfg_flow::Cfg::build(insns);
    let before_transition: Vec<bool> = (0..insns.len())
        .map(|i| {
            cfg.succ[i].iter().any(|&s| is_transition_word(&insns[s]))
                || insns.get(i + 1).is_some_and(is_transition_word)
        })
        .collect();
    let mut tensor_set = 0usize;
    let mut alu_cleared = 0usize;
    for (i, w) in insns.iter_mut().enumerate() {
        if w.hand_sched || keep.get(i).copied().unwrap_or(false) {
            continue;
        }
        if sp::is_warp_mma(w.opcode.as_str()) {
            let sets_bar = (w.ctrl.write_bar as usize) < sp::NUM_BARRIERS
                || (w.ctrl.read_bar as usize) < sp::NUM_BARRIERS;
            if sets_bar {
                continue;
            }
            let safe_yield = (1..=11).contains(&w.ctrl.stall) && !before_transition[i];
            if safe_yield {
                if !w.ctrl.yield_flag {
                    w.ctrl.yield_flag = true;
                    tensor_set += 1;
                }
            } else if w.ctrl.yield_flag {
                w.ctrl.yield_flag = false;
                clear_reuse(w);
            }
        } else if is_hmma_alu_word(w) && w.ctrl.yield_flag {
            w.ctrl.yield_flag = false;
            clear_reuse(w);
            alu_cleared += 1;
        }
    }
    (tensor_set, alu_cleared)
}

/// Highest non-RZ general register number referenced in `insns`, plus 1 (0 if no GPRs).
pub fn max_gpr_count(insns: &[Instruction]) -> usize {
    let mut hi: Option<u8> = None;
    for w in insns {
        for o in &w.operands {
            let r = match o {
                Operand::Reg { num, .. } if *num < 255 => Some(*num),
                Operand::Addr { base_reg: Some(b), .. }
                | Operand::ConstMem { base_reg: Some(b), .. }
                | Operand::Desc { base_reg: Some(b), .. }
                    if *b < 255 =>
                {
                    Some(*b)
                }
                _ => None,
            };
            if let Some(n) = r {
                hi = Some(hi.map_or(n, |cur| cur.max(n)));
            }
        }
    }
    hi.map_or(0, |n| n as usize + 1)
}

/// `CUBIT_TENSOR_YIELD=auto`: SM120 occupancy & loop-size-aware yield policy
/// (zero per-kernel hardcoding):
///
/// 1. Low-occupancy tensor loops (`max_regs >= 148`, `tloop_words > 0`): apply [`apply`] (`Holds`)
///    first so high-register persistent GEMMs with compact inner loops keep ALU yields.
/// 2. Higher-occupancy dense short tensor loops (`max_regs < 148`, `0 < tloop_words <= 512`,
///    and warp-MMA density `mma_count / tloop_words >= 0.08`): apply [`apply_hmma`] (`Hmma`).
///    Sparse-MMA ALU-dominated loops (`< 8 %` MMA density) stay on baseline yields (`CR15-R4`).
/// 3. Higher-occupancy long tensor loops (`max_regs < 148`, `tloop_words > 512`): keep baseline yields.
///
/// `sm_103a` `tcgen05` (`UTCHMMA`/`UTCQMMA`/`UTCOMMA`) compatibility: `apply_auto` inspects ONLY
/// warp-synchronous `HMMA`/`QMMA`/`IMMA`/`DMMA` loops (`sp::is_warp_mma`), so `tcgen05` loops on
/// `sm_103a` are untouched (clean no-op) under `CUBIT_TENSOR_YIELD=auto` (never setting `Y=1` on
/// `stall >= 12` or `UP0..UP6` holds). Callers using `sb_kind=wide` + `sched2_pace=tensor` +
/// `tensor_yield=auto` must omit `flag_rule` (which remains fail-closed against `tensor_yield`).
///
/// Returns `(selected_mode, set_count, cleared_count)`.
pub fn apply_auto(insns: &mut [Instruction], keep: &[bool]) -> (Option<Mode>, usize, usize) {
    if !insns.iter().any(|w| sp::is_warp_mma(w.opcode.as_str())) {
        return (None, 0, 0);
    }
    let inside = sp::tensor_loop_words(insns);
    let tloop_words = inside.iter().filter(|&&x| x).count();
    let mma_count = insns
        .iter()
        .enumerate()
        .filter(|&(i, w)| inside[i] && sp::is_warp_mma(w.opcode.as_str()))
        .count();
    let max_regs = max_gpr_count(insns);
    if max_regs >= 148 && tloop_words > 0 {
        let set = apply(insns, keep);
        (Some(Mode::Holds), set, 0)
    } else if tloop_words > 0 && tloop_words <= 512 && mma_count * 100 >= tloop_words * 8 {
        let (t_set, a_clr) = apply_hmma(insns, keep);
        (Some(Mode::Hmma), t_set, a_clr)
    } else {
        (None, 0, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: u8 = 7;

    fn word(s: &str, addr: u32, stall: u8, flag: bool) -> Instruction {
        let mut i = crate::parse_sass(s, addr).unwrap();
        i.hand_sched = false;
        i.ctrl.stall = stall;
        i.ctrl.yield_flag = flag;
        i.ctrl.write_bar = NONE;
        i.ctrl.read_bar = NONE;
        i.ctrl.wait_mask = 0;
        i
    }

    fn flags(k: &[Instruction]) -> Vec<bool> {
        k.iter().map(|x| x.ctrl.yield_flag).collect()
    }

    fn rest(k: &[Instruction]) -> Vec<(u8, u8, u8, u8)> {
        k.iter().map(|x| (x.ctrl.stall, x.ctrl.write_bar, x.ctrl.read_bar, x.ctrl.wait_mask)).collect()
    }

    /// [0] frame | [1 ..= 6] a loop around a tensor word | [7] frame
    fn kernel() -> Vec<Instruction> {
        vec![
            word("MOV R4, R5", 0x00, 4, false),
            word("MOV R12, R9", 0x10, 1, true),
            word("MOV R13, R9", 0x20, 2, true),
            word("MOV R16, R10", 0x30, 7, false),
            word("HMMA.16816.F32 R24, R12, R16, R24", 0x40, 1, true),
            word("IADD3 R20, PT, PT, R20, 0x1, RZ", 0x50, 5, false),
            word("BRA 0x10", 0x60, 5, true),
            word("MOV R9, R10", 0x70, 3, false),
        ]
    }

    #[test]
    fn a_hold_of_a_tensor_loop_takes_the_flag_and_nothing_else_moves() {
        let mut k = kernel();
        let before = rest(&k);
        assert_eq!(holds(&k, &[]), [3, 5]);
        assert_eq!(apply(&mut k, &[]), 2);
        // the holds [3] and [5]; the word [2] in front of a hold keeps its flag; a hold outside the loop keeps none
        assert_eq!(flags(&k), [false, true, true, true, true, true, true, false]);
        assert_eq!(rest(&k), before);
        assert_eq!(apply(&mut k, &[]), 0, "a second pass finds nothing");
    }

    #[test]
    fn a_stall_of_twelve_a_stall_of_two_and_a_word_outside_the_list_are_no_holds() {
        let mut k = kernel();
        k[3].ctrl.stall = 12;
        k[5].ctrl.stall = 2;
        assert_eq!(apply(&mut k, &[]), 0);
        let mut k = kernel();
        k[3].ctrl.stall = 11;
        k[5].ctrl.stall = 3;
        assert_eq!(holds(&k, &[]), [3, 5], "3 and 11 are the ends of the range");
        let mut k = kernel();
        k[3] = word("SHFL.IDX PT, R16, R10, RZ, 0x1f", 0x30, 7, false);
        assert_eq!(holds(&k, &[]), [5]);
    }

    #[test]
    fn a_setter_a_waiting_word_an_authors_word_and_a_kept_word_stay_as_they_are() {
        let mut k = kernel();
        k[3].ctrl.write_bar = 2;
        assert_eq!(holds(&k, &[]), [5], "a word that sets a write barrier");
        let mut k = kernel();
        k[3].ctrl.read_bar = 1;
        assert_eq!(holds(&k, &[]), [5], "a word that sets a read barrier");
        let mut k = kernel();
        k[3].ctrl.wait_mask = 0b100;
        assert_eq!(holds(&k, &[]), [5], "a word that waits");
        let mut k = kernel();
        k[3].hand_sched = true;
        assert_eq!(holds(&k, &[]), [5], "a word that came in with its control word");
        let k = kernel();
        let mut keep = vec![false; k.len()];
        keep[5] = true;
        assert_eq!(holds(&k, &keep), [3], "the list of the words that keep their flag");
    }

    /// [0] a load on scoreboard 2 | [1] its waiting reader | [2] the first reader behind the wait | [3] a later reader | ...
    fn loaded() -> Vec<Instruction> {
        let mut k = vec![
            word("LDG.E R11, desc[UR8][R2.64]", 0x00, 3, true),
            word("IADD3 R14, PT, PT, R11, R9, RZ", 0x10, 1, true),
            word("IADD3 R15, PT, PT, R11, 0x1, RZ", 0x20, 7, false),
            word("IADD3 R17, PT, PT, R11, 0x2, RZ", 0x30, 4, false),
            word("HMMA.16816.F32 R24, R12, R16, R24", 0x40, 1, true),
            word("BRA 0x0", 0x50, 5, true),
        ];
        k[0].ctrl.write_bar = 2;
        k[1].ctrl.wait_mask = 0b100;
        k
    }

    #[test]
    fn the_first_reader_behind_a_wait_is_no_hold_and_the_reader_behind_it_is() {
        let mut k = loaded();
        assert_eq!(first_readers_behind_a_wait(&k), [false, false, true, false, false, false]);
        assert_eq!(apply(&mut k, &[]), 1);
        assert_eq!(flags(&k), [true, true, false, true, true, true]);
    }

    #[test]
    fn a_register_rewritten_in_front_of_the_wait_has_no_first_reader() {
        let mut k = loaded();
        // [1] rewrites R11 itself: what [2] reads is no result of the load
        k[1] = word("IADD3 R11, PT, PT, R11, R9, RZ", 0x10, 1, true);
        k[1].ctrl.wait_mask = 0b100;
        assert_eq!(first_readers_behind_a_wait(&k), [false; 6]);
        assert_eq!(holds(&k, &[]), [2, 3]);
    }

    #[test]
    fn a_wait_one_cycle_behind_a_setter_that_yields_releases_nothing() {
        let mut k = loaded();
        k[0].ctrl.stall = 1;
        // the barrier is not armed for [1]; no other word waits it: no wait releases the load
        assert_eq!(first_readers_behind_a_wait(&k), [false; 6]);
        k[0].ctrl.yield_flag = false;
        assert_eq!(first_readers_behind_a_wait(&k), [false, false, true, false, false, false], "without the flag one cycle arms it");
    }

    #[test]
    fn a_kernel_without_a_tensor_loop_is_not_touched() {
        let mut k = vec![word("MOV R4, R5", 0x00, 4, false), word("IADD3 R6, PT, PT, R4, 0x40, RZ", 0x10, 5, false), word("BRA 0x0", 0x20, 5, true)];
        assert_eq!(apply(&mut k, &[]), 0);
        assert_eq!(flags(&k), [false, false, true]);
    }

    #[test]
    fn hmma_mode_sets_yield_on_interior_tensor_and_clears_alu_and_pre_barrier_tensor() {
        let mut k = vec![
            word("SGXT.U32 R16, R8, 0x10", 0x00, 1, true),
            word("IDP.4A.U8.U8 R16, R16, R6, R33", 0x10, 2, true),
            word("HMMA.16816.F32 R24, R12, R16, R24", 0x20, 4, false),
            word("IADD3 R20, PT, PT, R20, 0x1, RZ", 0x30, 1, true),
            word("HMMA.16816.F32 R28, R12, R16, R28", 0x40, 4, true),
            word("BAR.SYNC.DEFER_BLOCKING 0x0", 0x50, 6, true),
            word("HMMA.16816.F32 R32, R12, R16, R32", 0x60, 14, true),
            word("MOV R4, R5", 0x70, 2, true),
        ];
        let before = rest(&k);
        let (t_set, a_clr) = apply_hmma(&mut k, &[]);
        assert_eq!((t_set, a_clr), (1, 4));
        // [0] SGXT -> false, [1] IDP -> false, [2] interior HMMA S04 -> true,
        // [3] IADD3 -> false, [4] pre-BAR HMMA -> false, [5] BAR -> unchanged true,
        // [6] stall-14 HMMA -> false, [7] MOV -> false.
        assert_eq!(flags(&k), [false, false, true, false, false, true, false, false]);
        assert_eq!(rest(&k), before, "no stall, wait, or barrier moves");
    }

    #[test]
    fn hmma_mode_preserves_hand_scheduled_setters_reuse_and_no_tensor_kernels() {
        let mut k = vec![
            word("MOV R4, R5", 0x00, 1, true),
            word("IADD3 R6, PT, PT, R4, 0x1, RZ", 0x10, 1, true),
            word("MOV R7, R4.reuse", 0x20, 1, true),
            word("HMMA.16816.F32 R24, R12, R16, R24", 0x30, 4, false),
            word("HMMA.16816.F32 R28, R12, R16, R28", 0x40, 4, false),
            word("EXIT", 0x50, 5, true),
        ];
        k[0].hand_sched = true;
        k[1].ctrl.write_bar = 1; // barrier setter keeps Y
        k[3].hand_sched = true;
        let (t_set, a_clr) = apply_hmma(&mut k, &[]);
        assert_eq!((t_set, a_clr), (0, 0));
        // [0] hand_sched kept, [1] setter kept, [2] .reuse kept,
        // [3] hand_sched HMMA kept, [4] pre-EXIT HMMA stays false, [5] EXIT kept.
        assert_eq!(flags(&k), [true, true, true, false, false, true]);

        let mut no_tensor = vec![word("MOV R4, R5", 0x00, 1, true), word("EXIT", 0x10, 5, true)];
        assert_eq!(apply_hmma(&mut no_tensor, &[]), (0, 0));
        assert_eq!(flags(&no_tensor), [true, true]);
    }

    #[test]
    fn hmma_mode_strips_reuse_when_clearing_tensor_yield() {
        let mut k = vec![
            word("HMMA.16816.F32 R28, R12.reuse, R16, R28", 0x00, 4, true),
            word("BAR.SYNC.DEFER_BLOCKING 0x0", 0x10, 6, true),
            word("HMMA.16816.F32 R32, R12.reuse, R16, R32", 0x20, 14, true),
            word("EXIT", 0x30, 5, true),
        ];
        apply_hmma(&mut k, &[]);
        assert_eq!(flags(&k), [false, true, false, true]);
        for idx in [0, 2] {
            assert!(
                k[idx].operands.iter().all(|o| !matches!(
                    o,
                    Operand::Reg { reuse: true, .. } | Operand::UReg { reuse: true, .. }
                )),
                "word [{idx}] cleared to Y=0 must strip .reuse (SM120 OPEX): {:?}",
                k[idx].operands
            );
        }
    }

    #[test]
    fn hmma_mode_excludes_barrier_setting_tensor_words_from_yield() {
        let mut k = vec![
            word("HMMA.16816.F32 R24, R12, R16, R24", 0x00, 1, false),
            word("MOV R4, R5", 0x10, 1, false),
            word("HMMA.16816.F32 R28, R12, R16, R28", 0x20, 1, false),
            word("MOV R6, R7", 0x30, 1, false),
            word("EXIT", 0x40, 5, true),
        ];
        k[0].ctrl.write_bar = 2;
        k[2].ctrl.read_bar = 1;
        let (t_set, _) = apply_hmma(&mut k, &[]);
        assert_eq!(t_set, 0, "barrier-setting tensor words must NOT take Y=1");
        assert!(!k[0].ctrl.yield_flag, "write_bar tensor word at S01 must keep Y=0");
        assert!(!k[2].ctrl.yield_flag, "read_bar tensor word at S01 must keep Y=0");
    }
}
