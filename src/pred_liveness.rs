//! Predicate liveness pass over parsed SASS (M2/BARRACUDA).
//!
//! Tracks two independent predicate domains per instruction:
//!   * P  domain (P0..P6; PT=7 is the constant-true sink and never tracked)
//!   * UP domain (UP0..UP6, uniform warp-invariant; UPT=7 likewise dropped)
//!
//! Two transfer modes:
//!   * Compat: bit-parity with the certified reference `predcheck.py` (s6 /
//!     publish/draft/tools-mit). P domain only; PLOP3.LUT reads only the
//!     first two predicate inputs (reference limitation, kept for the gate).
//!   * Strict: compat + documented deltas:
//!     1. PLOP3.LUT reads all THREE predicate inputs (Pa,Pb,Pc) -- superset;
//!     2. plain BRA carries its predicate operand as a USE (branch
//!        condition; era frozen decodes print `BRA PT, L_x`; the reference
//!        never classifies the operand). The family is KNOWN in both modes,
//!        so Compat tracks it as empty sets exactly like the reference
//!        while Strict conservatively adds the read.
//!
//! Fail-closed: any instruction carrying Pred/UPred OPERANDS outside the
//! known families is reported with known=false (sets empty) and surfaced in
//! the per-kernel unknown list -- no silent pass-through.

use crate::ir::{Instruction, Operand};
use std::collections::{BTreeMap, BTreeSet};

/// Transfer semantics mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XferMode {
    /// Bit-parity with predcheck.py (P domain only).
    Compat,
    /// Compat + documented deltas (superset; also tracks the UP domain).
    Strict,
}

/// Predicate read/write sets for one instruction (one domain kept in
/// defs/uses; the UP domain lives in udefs/uuses). Indices are register
/// numbers (0..6); PT/UPT never appear.
#[derive(Debug, Clone, Default)]
pub struct PredXfer {
    pub defs: BTreeSet<u8>,
    pub uses: BTreeSet<u8>,
    pub udefs: BTreeSet<u8>,
    pub uuses: BTreeSet<u8>,
    /// False when the instruction carries predicate operands the family
    /// rules do not know how to classify (fail-closed signal).
    pub known: bool,
}

/// Collect operand indexes of predicate operands (P or UP) in order.
fn pred_positions(insn: &Instruction, uniform: bool) -> Vec<usize> {
    insn.operands
        .iter()
        .enumerate()
        .filter(|(_, o)| matches!((o, uniform), (Operand::Pred { .. }, false) | (Operand::UPred { .. }, true)))
        .map(|(i, _)| i)
        .collect()
}

/// Predicate number at operand index (num<7 kept; PT/UPT=7 dropped).
fn pred_num_at(insn: &Instruction, idx: usize, uniform: bool) -> Option<u8> {
    let n = match (&insn.operands[idx], uniform) {
        (Operand::Pred { num, .. }, false) => *num,
        (Operand::UPred { num, .. }, true) => *num,
        _ => return None,
    };
    if n < 7 {
        Some(n)
    } else {
        None
    }
}

/// Transfer sets for one instruction.
pub fn pred_xfer(insn: &Instruction, mode: XferMode) -> PredXfer {
    let mut x = PredXfer {
        known: true,
        ..Default::default()
    };
    // Guard reads its predicate. P guards: both modes. UP guards: Strict
    // only -- Compat mirrors predcheck.py, which is blind to the UP domain.
    if let Some(g) = &insn.guard {
        if g.pred < 7 {
            if g.uniform {
                if mode == XferMode::Strict {
                    x.uuses.insert(g.pred);
                }
            } else {
                x.uses.insert(g.pred);
            }
        }
    }
    let has_p = pred_positions(insn, false);
    let has_up = pred_positions(insn, true);
    if has_p.is_empty() && has_up.is_empty() {
        return x; // guard-only or no predicates at all
    }

    let op = insn.opcode.as_str();
    let is_x = insn.modifiers.iter().any(|m| m == ".X");
    let wide = insn.modifiers.iter().any(|m| m == ".WIDE");
    let convdiv = insn
        .modifiers
        .iter()
        .any(|m| m == ".CONV" || m == ".DIV");

    // Helper view over P positions.
    let p = &has_p;
    let def_at = |x: &mut PredXfer, idx: usize| {
        if let Some(n) = pred_num_at(insn, idx, false) {
            x.defs.insert(n);
        }
    };
    let use_at = |x: &mut PredXfer, idx: usize| {
        if let Some(n) = pred_num_at(insn, idx, false) {
            x.uses.insert(n);
        }
    };

    let handled = match op {
        "IADD3" => {
            for (ord, &idx) in p.iter().enumerate() {
                if ord < 2 {
                    def_at(&mut x, idx);
                } else if is_x {
                    use_at(&mut x, idx);
                }
            }
            true
        }
        "IMAD" => {
            if wide || (mode == XferMode::Strict && insn.modifiers.iter().any(|m| m == ".HI")) {
                // IMAD.WIDE.* / IMAD.HI.*: predicate at operand slot 1 is carry-out.
                if matches!(insn.operands.get(1), Some(Operand::Pred { .. })) {
                    def_at(&mut x, 1);
                }
                if is_x {
                    // .X carry-in: predicate in the final operand slot.
                    if let Some(&last) = p.last() {
                        if last == insn.operands.len() - 1 {
                            use_at(&mut x, last);
                        }
                    }
                }
                true
            } else if is_x && (mode == XferMode::Strict || insn.modifiers.len() == 1) {
                // IMAD.X (and IMAD.U32.X in Strict): last predicate is the carry-in (read).
                if let Some(&last) = p.last() {
                    use_at(&mut x, last);
                }
                true
            } else {
                false
            }
        }
        "IADD" if mode == XferMode::Strict => {
            // SM120 IADD[.64][.X]: optional carry-out at slot 1, optional carry-in at last slot.
            if matches!(insn.operands.get(1), Some(Operand::Pred { .. })) {
                def_at(&mut x, 1);
            }
            if is_x {
                if let Some(&last) = p.last() {
                    if last != 1 {
                        use_at(&mut x, last);
                    }
                }
            }
            true
        }
        // FSETP / DSETP / HSETP2 (Strict): ISETP's float/half/double twins, `P_P_..._P`.
        "ISETP" | "FSETP" | "DSETP" | "HSETP2"
            if op == "ISETP" || mode == XferMode::Strict =>
        {
            for (ord, &idx) in p.iter().enumerate() {
                if ord < 2 {
                    def_at(&mut x, idx);
                } else if ord == 2 {
                    use_at(&mut x, idx);
                }
            }
            true
        }
        "FSET" | "ISET" | "DSET" | "HSET2" | "LDGSTS" if mode == XferMode::Strict => {
            for &idx in p {
                use_at(&mut x, idx);
            }
            true
        }
        "USEL" | "UFSEL" | "UVIMNMX" if mode == XferMode::Strict => {
            for &idx in &has_up {
                if let Some(n) = pred_num_at(insn, idx, true) {
                    x.uuses.insert(n);
                }
            }
            for &idx in p {
                use_at(&mut x, idx);
            }
            true
        }
        "UIMNMX" if mode == XferMode::Strict => {
            for (ord, &idx) in has_up.iter().enumerate() {
                if let Some(n) = pred_num_at(insn, idx, true) {
                    if ord < 2 {
                        x.udefs.insert(n);
                    } else {
                        x.uuses.insert(n);
                    }
                }
            }
            true
        }
        "LOP3" => {
            if !p.is_empty() && p[0] == 0 {
                def_at(&mut x, 0);
                for &idx in &p[1..] {
                    use_at(&mut x, idx);
                }
            } else if let Some(&last) = p.last() {
                use_at(&mut x, last);
            }
            true
        }
        "PLOP3" => {
            for (ord, &idx) in p.iter().enumerate() {
                if ord < 2 {
                    def_at(&mut x, idx);
                } else {
                    let limit = if mode == XferMode::Strict { 5 } else { 4 };
                    if ord < limit {
                        use_at(&mut x, idx);
                    }
                }
            }
            true
        }
        "VOTE" => {
            // VOTE.ANY/ALL/EQ Pd, Ps(, ...) (or Rd, Pd, Ps in Strict mode):
            // first predicate destination is the warp-aggregate DEF, remaining
            // predicate operands are vote-source USEs (negation does not change
            // the read; PT drops out via pred_num_at).
            let dst_slot = if p.first() == Some(&0) {
                Some(0)
            } else if mode == XferMode::Strict
                && matches!(insn.operands.first(), Some(Operand::Reg { .. }))
                && p.first() == Some(&1)
            {
                Some(1)
            } else {
                None
            };
            if let Some(ds) = dst_slot {
                def_at(&mut x, ds);
            }
            for &idx in p.iter().skip(if dst_slot.is_some() { 1 } else { 0 }) {
                use_at(&mut x, idx);
            }
            true
        }
        "VOTEU" => {
            // VOTEU.{ANY,ALL,EQ} UPd, Ps (or URd, UPd, Ps): in Strict mode, vector
            // predicate operands (Ps) are ALWAYS vote-source USEs, never DEFs; Compat
            // preserves legacy predcheck.py behavior.
            for &idx in p {
                if mode == XferMode::Strict {
                    use_at(&mut x, idx);
                } else {
                    def_at(&mut x, idx);
                }
            }
            true
        }
        "ELECT" => {
            // ELECT Pd, URd, Pin: operand 0 is the elected lane predicate DEF;
            // remaining predicate operands (Pin) are USEs.
            if p.first() == Some(&0) {
                def_at(&mut x, 0);
            }
            for &idx in p.iter().skip(if p.first() == Some(&0) { 1 } else { 0 }) {
                use_at(&mut x, idx);
            }
            true
        }
        "SHFL" => {
            if matches!(insn.operands.first(), Some(Operand::Pred { .. })) {
                def_at(&mut x, 0);
            }
            true
        }
        "IMNMX" => {
            for (ord, &idx) in p.iter().enumerate() {
                if ord < 2 {
                    def_at(&mut x, idx);
                } else {
                    use_at(&mut x, idx);
                }
            }
            true
        }
        "ATOMG" | "REDG" => {
            if matches!(insn.operands.first(), Some(Operand::Pred { .. })) {
                def_at(&mut x, 0);
            }
            if mode == XferMode::Strict {
                for &idx in p.iter().filter(|&&i| i != 0) {
                    use_at(&mut x, idx);
                }
            }
            true
        }
        // Strict-only ATOM / ATOMS / LDG / LD predicate forms: leading op 0 Pred is a DEF
        // (`LDG_P_R_dARI`, `ATOM_P_R_*`, `ATOMS_P_*`), trailing Pred is a USE (`LDG_P_R_dARI_P`,
        // `LDG_R_dARI_P`, `LD_R_dARI_P`).
        "ATOM" | "ATOMS" | "LDG" | "LD" if mode == XferMode::Strict => {
            if matches!(insn.operands.first(), Some(Operand::Pred { .. })) {
                def_at(&mut x, 0);
            }
            for &idx in p.iter().filter(|&&i| i != 0) {
                use_at(&mut x, idx);
            }
            true
        }
        // Strict-only leading-predicate-dest forms:
        //   - `FCHK Pd, Ra, Rb/URb/FI`
        //   - `MATCH.ALL Pd, Rd, Rs`
        //   - `R2UR Pd, URd, Rs`
        //   - `QSPC.* Pd, Rd, [addr]`
        "FCHK" | "MATCH" | "R2UR" | "QSPC" if mode == XferMode::Strict => {
            if matches!(insn.operands.first(), Some(Operand::Pred { .. })) {
                def_at(&mut x, 0);
            }
            for &idx in p.iter().filter(|&&i| i != 0) {
                use_at(&mut x, idx);
            }
            true
        }
        // Strict-only `B2R.RESULT Rd, Pd` (`B2R_R_P`): trailing Pred at bits [83:81] is the
        // barrier-reduction predicate destination (`bar.red.{and,or}.pred`).
        "B2R" if mode == XferMode::Strict => {
            if let Some(&last) = p.last() {
                def_at(&mut x, last);
            }
            true
        }
        // Strict-only `BAR.RED.* ..., Ps` and `HFMA2.*.RELU ..., P`: trailing Pred is a USE.
        "BAR" | "HFMA2" if mode == XferMode::Strict => {
            for &idx in p {
                use_at(&mut x, idx);
            }
            true
        }
        // Strict-only warp-cooperative MMA explicit predicate / accumulate-gate UP operands
        // (`HMMA.*_P_R_R_R_R`, `DMMA.*_P_R_R_R_*`, `IMMA.*_R_R_R_R_UP`, `QMMA.*_UP`, `OMMA.*_UP`).
        "HMMA" | "DMMA" | "IMMA" | "QMMA" | "OMMA" if mode == XferMode::Strict => {
            for &idx in p {
                use_at(&mut x, idx);
            }
            for &idx in &has_up {
                if let Some(n) = pred_num_at(insn, idx, true) {
                    x.uuses.insert(n);
                }
            }
            true
        }
        // Strict-only control / sync instructions carrying an explicit Pred/UPred operand
        // (`BRX_P_R_II`, `BRXU_P_UR_II`, `RET_P_*`, `EXIT_P`, `BREAK_P_B`, `WARPSYNC_P_*`,
        // `NANOSLEEP_P_*`, `ENDCOLLECTIVE_P`, `PMTRIG_P_II`, `PREEXIT_P`, `CCTL.IVALL_P`).
        "BRX" | "BRXU" | "RET" | "EXIT" | "BREAK" | "WARPSYNC" | "NANOSLEEP"
        | "ENDCOLLECTIVE" | "PMTRIG" | "PREEXIT" | "CCTL"
            if mode == XferMode::Strict =>
        {
            for &idx in p {
                use_at(&mut x, idx);
            }
            for &idx in &has_up {
                if let Some(n) = pred_num_at(insn, idx, true) {
                    x.uuses.insert(n);
                }
            }
            true
        }
        // Strict-only delta (2026-11-04, SM120 stallfix R11): the select family reads its
        // trailing predicate as a data operand (`SEL R8, R4, R5, P0`), the pair the SM120
        // stall-floor measurement calls `pcarry`. Compat stays blind to it (predcheck.py parity).
        "SEL" | "FSEL" | "DSEL" if mode == XferMode::Strict => {
            if let Some(&last) = p.last() {
                use_at(&mut x, last);
            }
            true
        }
        "LEA" | "FLO" if mode == XferMode::Strict => {
            // LEA Rd, Pout, Ra, Rb, imm (carry-out at slot 1); LEA.HI.X Rd, ..., Pin (carry-in at last slot).
            // FLO.U32 Rd, Pout, Ra (sm121a pred-dest form): pred at slot 1 is DEF.
            if matches!(insn.operands.get(1), Some(Operand::Pred { .. })) {
                def_at(&mut x, 1);
            }
            if is_x {
                if let Some(&last) = p.last() {
                    if last != 1 {
                        use_at(&mut x, last);
                    }
                }
            }
            true
        }
        "ULEA" | "UCLEA" | "UFLO" if mode == XferMode::Strict => {
            if matches!(insn.operands.get(1), Some(Operand::UPred { .. })) {
                if let Some(n) = pred_num_at(insn, 1, true) {
                    x.udefs.insert(n);
                }
            }
            if is_x {
                if let Some(&last) = has_up.last() {
                    if last != 1 {
                        if let Some(n) = pred_num_at(insn, last, true) {
                            x.uuses.insert(n);
                        }
                    }
                }
            }
            true
        }
        // Strict-only delta (2026-11-10, the sm_120 attention kernel): the min/max family with
        // ONE predicate operand, in the last slot -- `FMNMX.FTZ R2, R28, R29, !PT`,
        // `VIMNMX.S32 R2, R2, R18, PT`, `HMNMX2 Rd, Ra, Rb, P` (table rows `*_R_R_{R,UR,II,FI}_P`).
        // The predicate selects MIN (true) or MAX (false): a data operand, read like SEL's.
        // Any other shape (sm_103a's `VIMNMX R, P, P, R, R, P` with two predicates behind the
        // destination) stays outside the family: no evidence for the roles of those slots.
        // Compat stays blind (predcheck.py parity), exactly as for SEL.
        "FMNMX" | "VIMNMX" | "HMNMX2" | "FMNMX3" | "VIADDMNMX" | "VHMNMX" | "VIMNMX3"
            if mode == XferMode::Strict
                && p.len() == 1
                && p[0] == insn.operands.len() - 1
                && has_up.is_empty() =>
        {
            use_at(&mut x, p[0]);
            true
        }
        // Blackwell mbarrier / cluster sync (`SYNCS.PHASECHK.* Pd, [addr], Rm`,
        // `SYNCS.ARRIVE.*`, `SYNCS.EXCH.*`): predicate at operand 0 is the phase-check DEF;
        // any later predicate operands are USEs.
        "SYNCS" if mode == XferMode::Strict => {
            if matches!(insn.operands.first(), Some(Operand::Pred { .. })) {
                def_at(&mut x, 0);
            } else if matches!(insn.operands.first(), Some(Operand::UPred { .. })) {
                if let Some(n) = pred_num_at(insn, 0, true) {
                    x.udefs.insert(n);
                }
            }
            for &idx in p.iter().filter(|&&i| i != 0) {
                use_at(&mut x, idx);
            }
            for &idx in has_up.iter().filter(|&&i| i != 0) {
                if let Some(n) = pred_num_at(insn, idx, true) {
                    x.uuses.insert(n);
                }
            }
            true
        }
        // tcgen05 UMMA (`UTCHMMA`, `UTCQMMA`, `UTCIMMA`, `UTCMMA`, `UTCOMMA`): trailing UP is
        // the accumulate/enable predicate USE.
        "UTCHMMA" | "UTCQMMA" | "UTCIMMA" | "UTCMMA" | "UTCOMMA"
            if mode == XferMode::Strict =>
        {
            for &idx in &has_up {
                if let Some(n) = pred_num_at(insn, idx, true) {
                    x.uuses.insert(n);
                }
            }
            true
        }
        // Uniform-predicate-returning tcgen05 / CTA register-pool control ops:
        // `UTCATOMSWS.* UPd, URd, URs` and `USETMAXREG.TRY_ALLOC.CTAPOOL UPd, imm`.
        "UTCATOMSWS" | "USETMAXREG" if mode == XferMode::Strict => {
            if matches!(insn.operands.first(), Some(Operand::UPred { .. })) {
                if let Some(n) = pred_num_at(insn, 0, true) {
                    x.udefs.insert(n);
                }
            }
            for &idx in has_up.iter().filter(|&&i| i != 0) {
                if let Some(n) = pred_num_at(insn, idx, true) {
                    x.uuses.insert(n);
                }
            }
            true
        }
        // Uniform twin of IMAD: `UIMAD.WIDE.* URd, UP_carry_out, ...[, UP_carry_in]`.
        "UIMAD" if mode == XferMode::Strict => {
            if wide || insn.modifiers.iter().any(|m| m == ".HI") {
                if matches!(insn.operands.get(1), Some(Operand::UPred { .. })) {
                    if let Some(n) = pred_num_at(insn, 1, true) {
                        x.udefs.insert(n);
                    }
                }
                if is_x {
                    if let Some(&last) = has_up.last() {
                        if last == insn.operands.len() - 1 && last != 1 {
                            if let Some(n) = pred_num_at(insn, last, true) {
                                x.uuses.insert(n);
                            }
                        }
                    }
                }
                true
            } else if is_x {
                if let Some(&last) = has_up.last() {
                    if let Some(n) = pred_num_at(insn, last, true) {
                        x.uuses.insert(n);
                    }
                }
                true
            } else {
                false
            }
        }
        "BRA" if convdiv => {
            if let Some(&first) = p.first() {
                def_at(&mut x, first);
            }
            true
        }
        "BRA" => {
            // Plain branch with a predicate OPERAND (`BRA PT, L_2160` on the
            // era frozen-decode surface; guarded-only forms never reach
            // here -- the guard is already in uses). The operand is the
            // branch condition: a USE. Strict-only delta (documented
            // superset, like the PLOP3 third input): Compat mirrors
            // predcheck.py, which never classifies this operand (the
            // family is KNOWN in both modes so the fail-closed RA doctrine
            // can reason about it instead of refusing the run).
            if mode == XferMode::Strict {
                for &idx in p {
                    use_at(&mut x, idx);
                }
                for &idx in &has_up {
                    if let Some(n) = pred_num_at(insn, idx, true) {
                        x.uuses.insert(n);
                    }
                }
            }
            true
        }
        // Strict-only uniform twins (UP domain). Compat ignores UP entirely,
        // mirroring predcheck.py.
        "UIADD3" => {
            for (ord, &idx) in has_up.iter().enumerate() {
                if mode != XferMode::Strict { break; }
                if let Some(n) = pred_num_at(insn, idx, true) {
                    if ord < 2 {
                        x.udefs.insert(n);
                    } else if is_x {
                        x.uuses.insert(n);
                    }
                }
            }
            true
        }
        "UISETP" | "UFSETP" => {
            for (ord, &idx) in has_up.iter().enumerate() {
                if mode != XferMode::Strict { break; }
                if let Some(n) = pred_num_at(insn, idx, true) {
                    if ord < 2 {
                        x.udefs.insert(n);
                    } else if ord == 2 {
                        x.uuses.insert(n);
                    }
                }
            }
            true
        }
        "UPLOP3" => {
            for (ord, &idx) in has_up.iter().enumerate() {
                if mode != XferMode::Strict { break; }
                if let Some(n) = pred_num_at(insn, idx, true) {
                    if ord < 2 {
                        x.udefs.insert(n);
                    } else if ord < 5 {
                        x.uuses.insert(n);
                    }
                }
            }
            true
        }
        "ULOP3" => {
            if mode == XferMode::Strict {
                if !has_up.is_empty() && has_up[0] == 0 {
                    if let Some(n) = pred_num_at(insn, 0, true) {
                        x.udefs.insert(n);
                    }
                    for &idx in &has_up[1..] {
                        if let Some(n) = pred_num_at(insn, idx, true) {
                            x.uuses.insert(n);
                        }
                    }
                } else {
                    // Canonical BUG-045 layout across all four Blackwell targets: without a
                    // leading UPd at operand 0, trailing UP at [90:87] is always source UPin.
                    for &idx in &has_up {
                        if let Some(n) = pred_num_at(insn, idx, true) {
                            x.uuses.insert(n);
                        }
                    }
                }
            }
            true
        }
        _ => false,
    };

    if handled && op == "VOTEU" && mode == XferMode::Strict {
        // VOTEU writes its UP destination too (e.g. VOTEU.ANY UP0, P0).
        for &idx in &has_up {
            if let Some(n) = pred_num_at(insn, idx, true) {
                x.udefs.insert(n);
            }
        }
    }
    if !handled {
        // Unknown-family signaling applies only when the instruction carries
        // predicates of a domain this mode is responsible for: Compat tracks
        // P operands, Strict tracks P and UP alike.
        let relevant = match mode {
            XferMode::Compat => !has_p.is_empty(),
            XferMode::Strict => !has_p.is_empty() || !has_up.is_empty(),
        };
        x.known = !relevant;
        x.defs.clear();
        x.uses.clear();
        x.udefs.clear();
        x.uuses.clear();
        // Guard-only knowledge is retained: keep the guard use we recorded.
        if x.known {
            return x;
        }
        if let Some(g) = &insn.guard {
            if g.pred < 7 {
                if g.uniform {
                    x.uuses.insert(g.pred);
                } else {
                    x.uses.insert(g.pred);
                }
            }
        }
    }
    x
}

/// Successor indexes for instruction `i` within a kernel of `n` instructions.
/// Mirrors predcheck.py liveness() edge semantics exactly.
pub fn cfg_successors(insns: &[Instruction], i: usize) -> Vec<usize> {
    let n = insns.len();
    let insn = &insns[i];
    let nxt: Vec<usize> = if i + 1 < n { vec![i + 1] } else { vec![] };
    let addr2idx: BTreeMap<u32, usize> = insns
        .iter()
        .enumerate()
        .map(|(j, x)| (x.addr, j))
        .collect();
    let target_idx = |v: u32| addr2idx.get(&v).copied();

    let branch_target = insn.operands.iter().rev().find_map(|o| match o {
        Operand::BranchTarget(a) => Some(*a),
        _ => None,
    });

    let has_cond_guard = insn
        .guard
        .as_ref()
        .is_some_and(|g| g.pred < 7 || g.negated);
    let has_cond_pred_op = insn.operands.iter().any(|o| {
        matches!(
            o,
            Operand::Pred { num, neg } | Operand::UPred { num, neg }
                if *num < 7 || *neg
        )
    });
    let never_taken = insn.guard.as_ref().is_some_and(|g| g.pred == 7 && g.negated)
        || insn.operands.iter().any(|o| {
            matches!(
                o,
                Operand::Pred { num: 7, neg: true }
                    | Operand::UPred { num: 7, neg: true }
            )
        });

    match insn.opcode.as_str() {
        "EXIT" => {
            // Conditional `@P0 EXIT` / `@!P0 EXIT` / `@UP0 EXIT` or pred-operand `EXIT P0` / `EXIT !PT`
            // falls through when the condition is false!
            if has_cond_guard || has_cond_pred_op {
                nxt
            } else {
                vec![]
            }
        }
        "BRA" => {
            let convdiv = insn
                .modifiers
                .iter()
                .any(|m| m == ".CONV" || m == ".DIV");
            if convdiv {
                let mut e: Vec<usize> = Vec::new();
                if let Some(t) = branch_target.and_then(target_idx) {
                    e.push(t);
                }
                e.extend(nxt);
                e
            } else {
                let mut e: Vec<usize> = Vec::new();
                if !never_taken {
                    if let Some(t) = branch_target.and_then(target_idx) {
                        e.push(t);
                    }
                }
                // Guarded BRA (`@P0 BRA`, `@!P0 BRA`, `@UP0 BRA`) and predicate-operand BRA
                // (`BRA.U UP0, L`, `BRA.U !UP0, L`, `BRA P0, L`, `BRA.U !UPT, L`) also fall through!
                if has_cond_guard || has_cond_pred_op {
                    e.extend(nxt);
                }
                e
            }
        }
        "BRXU" => {
            if insn.modifiers.iter().any(|m| m == ".U") {
                nxt // opaque-dispatch annotation form: fallthrough only
            } else if let Some(t) = branch_target.and_then(target_idx) {
                vec![t]
            } else {
                // Absolute hex target form: last operand Imm32, address/16.
                match insn.operands.last() {
                    Some(Operand::Imm32(v)) if *v >= 0 => {
                        let a = *v as u32;
                        match target_idx(a) {
                            Some(t) => vec![t],
                            None => vec![],
                        }
                    }
                    _ => vec![],
                }
            }
        }
        "BSSY" => {
            // Fall-through ONLY in hardware (declares the reconvergence
            // point; execution continues into the region, there is no skip
            // edge). The earlier conservative both-edges fiction broke
            // entry liveness for the b9p17 atom-f16 CAS lane (BUG-118
            // gate): a post-loop use of the CAS-held value read as
            // entry-live via the phantom BSSY->target edge. The certified
            // corpus contains no BSSY, so no pinned gate observes the
            // model change.
            nxt
        }
        "CALL" | "JMP" => {
            // Not present in the certified corpus; conservative both-edges.
            let mut e: Vec<usize> = Vec::new();
            if let Some(t) = branch_target.and_then(target_idx) {
                e.push(t);
            }
            e.extend(nxt);
            e
        }
        "RET" => {
            if has_cond_guard || has_cond_pred_op {
                nxt
            } else {
                vec![]
            }
        }
        _ => nxt,
    }
}

/// Per-instruction liveness record.
#[derive(Debug, Clone)]
pub struct InsLive {
    pub addr: u32,
    pub opcode_full: String,
    pub raw_text: String,
    pub defs: BTreeSet<u8>,
    pub uses: BTreeSet<u8>,
    pub udefs: BTreeSet<u8>,
    pub uuses: BTreeSet<u8>,
    pub live_in: BTreeSet<u8>,
    pub live_out: BTreeSet<u8>,
    pub ulive_in: BTreeSet<u8>,
    pub known: bool,
}

/// Shared backward dataflow over a CFG: IN = use ∪ (OUT − def),
/// OUT = union of successors' IN. Iterates in reverse order to a fixpoint.
/// Used by both the predicate and register liveness passes.
pub fn backward_liveness(
    succ: &[Vec<usize>],
    defs: &[BTreeSet<u8>],
    uses: &[BTreeSet<u8>],
) -> (Vec<BTreeSet<u8>>, Vec<BTreeSet<u8>>) {
    let n = succ.len();
    let mut live_in: Vec<BTreeSet<u8>> = vec![BTreeSet::new(); n];
    let mut live_out: Vec<BTreeSet<u8>> = vec![BTreeSet::new(); n];
    let mut changed = true;
    while changed {
        changed = false;
        for i in (0..n).rev() {
            let mut o: BTreeSet<u8> = BTreeSet::new();
            for &s2 in &succ[i] {
                for v in &live_in[s2] {
                    o.insert(*v);
                }
            }
            let mut ni = o.clone();
            for v in &defs[i] {
                ni.remove(v);
            }
            for v in &uses[i] {
                ni.insert(*v);
            }
            if o != live_out[i] || ni != live_in[i] {
                live_out[i] = o;
                live_in[i] = ni;
                changed = true;
            }
        }
    }
    (live_in, live_out)
}

/// Run predicate liveness over one kernel's instruction list.
pub fn liveness(insns: &[Instruction], mode: XferMode) -> Vec<InsLive> {
    let n = insns.len();
    let xfer: Vec<PredXfer> = insns.iter().map(|i| pred_xfer(i, mode)).collect();
    let succ: Vec<Vec<usize>> = (0..n).map(|i| cfg_successors(insns, i)).collect();

    let (live_in, live_out) = backward_liveness(
        &succ,
        &xfer.iter().map(|x| x.defs.clone()).collect::<Vec<_>>(),
        &xfer.iter().map(|x| x.uses.clone()).collect::<Vec<_>>(),
    );
    let (ulive_in, _) = backward_liveness(
        &succ,
        &xfer.iter().map(|x| x.udefs.clone()).collect::<Vec<_>>(),
        &xfer.iter().map(|x| x.uuses.clone()).collect::<Vec<_>>(),
    );

    insns
        .iter()
        .enumerate()
        .map(|(i, ins)| InsLive {
            addr: ins.addr,
            opcode_full: ins.opcode_full.clone(),
            raw_text: ins.raw_text.clone(),
            defs: xfer[i].defs.clone(),
            uses: xfer[i].uses.clone(),
            udefs: xfer[i].udefs.clone(),
            uuses: xfer[i].uuses.clone(),
            live_in: live_in[i].clone(),
            live_out: live_out[i].clone(),
            ulive_in: ulive_in[i].clone(),
            known: xfer[i].known,
        })
        .collect()
}

/// Liveness for a whole parsed .sass source: one entry per kernel.
pub struct KernelLiveness {
    pub name: String,
    pub ins: Vec<InsLive>,
    /// Opcode_full of every instruction with unknown predicate xfer.
    pub unknown_ops: Vec<String>,
}

pub fn liveness_file(text: &str, mode: XferMode) -> anyhow::Result<Vec<KernelLiveness>> {
    // Strict parse: the liveness index space must provably match the source
    // (fail-closed; a silently skipped line would corrupt every CFG index).
    let file = crate::sass_file::parse_sass_file_str_strict(text)?;
    let mut out = Vec::new();
    for k in &file.kernels {
        let ins = liveness(&k.instructions, mode);
        let mut unk: Vec<String> = Vec::new();
        for r in &ins {
            if !r.known {
                unk.push(format!("{} @0x{:x}", r.opcode_full, r.addr));
            }
        }
        out.push(KernelLiveness {
            name: k.name.clone(),
            ins,
            unknown_ops: unk,
        });
    }
    Ok(out)
}
