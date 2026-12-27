# Encoder guards

cubit guards a set of measured SM120/SM103a silicon behaviors at the
assembler source: constructs that would mis-encode or mis-execute are a hard
error — or a loud warning, where marked — instead of a silent wrong binary.
Guards are active by default; the ones that shape how you write SASS:

- **PRMT operand order is hardware order `(d, a, sel, b)`** — the selector is
  operand 3, as `nvdisasm` prints it. PTX spells `prmt.b32 d, a, b, c` with
  the selector last; the assembler encodes hardware order and rejects text it
  cannot place unambiguously, never silently swapping sel/b.
- **`IMAD.HI[.U32]` must select its genuine SM120 opcode `0x227`.**
  The historical HI-to-WIDE fallback (`0x225`) remains an error. The previous
  blanket rejection was disproved by fresh ptxas output for `mad.hi.u32` and
  1004 boundary/random triples on SM120 (2026-10-22): high32(a*b)+c was exact.
  `WIDE` writes a register pair; genuine `HI` is a separate instruction.

- **Predicate index 7 is PT** — literal `P7`/`UP7` and above is a hard
  assembler error; index 7 already names the always-true PT.
- **SM120 `BRXU` offsets are signed 58-bit byte values, aligned to four bytes.**
  The legacy `BRXU 0xT` shorthand means a nonnegative absolute code address;
  it is lowered before table lookup to `BRXU URZ, T - PC - 16`.
  Disassembly prints the explicit register and offset. Invalid alignment or
  range is an error, and distant negative offsets retain all address bits.
- **Plain `WARPSYNC R<n>` warns on sm_120** — legality depends on the
  surrounding schedule. Use `WARPSYNC.ALL ;`, or rely on intra-warp
  `STS`→`LDS` ordering.
- **Carry-in negation lives on `.X` forms** — a negated carry-in that has no
  bit in the selected form is a hard error, never a silent downgrade.
- **A wide IMAD's pairs start on even registers (SM120)** — `IMAD.WIDE[.U32][.X] Rd, [Pn,] Ra, Rb, Rc[, Pcin]` computes
  `Rd:Rd+1 = Ra * Rb + Rc:Rc+1`; an odd `Rd`, an odd register `Rc` or an odd uniform `URc` (the uniform addend is a
  pair too) faults the launch (CUDA 715, measured in every form: 4-operand and `PT` spelling, with a real carry-out
  predicate, with a carry-in, with a uniform addend) and is a hard error. The even idiom is silent.
- **Universal multi-register operand grid, `LDCU.256`, and `.ADD.S64` trap guard (SM120, `BUG-488`)** —
  measured across 310+ isolated SM120 silicon kernels (23/23 initial probes + 15 Probe-B families on RTX PRO 6000
  Blackwell): every 64-bit pair (`R` or `UR`) must start on an even register (`%2`), and every 128-bit quad (`R` or
  `UR`) must start on a multiple of four (`%4`). Covered families include:
  - wide memory data/destinations (`LDG`/`STG`/`LD`/`ST`/`LDL`/`STL`/`LDS`/`STS`/`LDC`/`LDCU` `.64`/`.128`, and
    both 128-bit quad operands of `LDG.E.256`/`STG.E.256` at `%4`),
  - global/generic 64-bit address pairs (`desc[URn][Rm.64]`, `[Rn.64]`, `[Rn.U32+URm]` `URm`, `[Rn.64+URm]` both,
    and suffix-less `.E` `[Rn]` / `[Rn+URm]` across `LDG`/`STG`/`LD`/`ST`/`ATOMG`/`REDG`/`ATOM`/`LDGMC`),
  - `LDSM` / `STSM` using exact matrix-shape width (`ldsm_stsm_width`: width 2 -> `%2`, width >= 4 -> `%4`,
    including `LDSM.8.MT1616.2` = 4 regs requiring `%4`; width 1 unconstrained),
  - 64-bit / 128-bit atomics, reductions, and `LDGMC` (`ATOMG`/`ATOM`/`ATOMS`/`REDG`/`LDGMC`),
  - 64-bit ALU/conversion/move/system ops (`CS2R`/`CS2UR`, `MOV64IUR`, `LEPC`, `SYNCS.EXCH.64`, `BMOV.64`, `IADD.64`,
    `UIADD3.64`, `UIMAD.WIDE` `URd`/`URc`, `IMNMX`/`UIMNMX` 64-bit, `DADD`/`DMUL`/`DFMA`/`DSETP`, `FRND.F64`,
    `MOV`/`UMOV`/`SEL`/`USEL` `.64`, `ISETP`/`UISETP` `.S64`/`.U64`, and the 64-bit side(s) of `F2F`/`F2I`/`I2F`).
  - Fail-closed trap guards inside `check_register_grid_sm120`: `LDCU.256` (`0xdac`, `A111`, Trap 715 / Xid 13 —
    also refused in `encode_instruction`; use `LDCU.128`) and `ATOMG`/`ATOM`/`REDG` `.ADD.S64` (Trap 715 even on
    aligned registers — use `.ADD.64`; `.S64` is legal on `.MAX.S64`/`.MIN.S64`).
  Off-grid operands fault at launch (CUDA 715) and `cubit asm` / `assemble_and_legalize` refuse to write the kernel.
  `RZ`/`URZ` and 32-bit operands/offsets are exempt. This guard sits in the kernel assembler (not the word-level
  `cubit encode` / `asm-text` encoder, except `LDCU.256` and `IMAD.WIDE` which remain refused there too).
  `CUBIT_ALLOW_OFF_GRID=1` lifts `check_register_grid_sm120`.
- **Frozen `DEPBAR`/`MEMBAR` keep their control word** — fully-static barrier
  classes retain the `[B:R:W:Y:S]` prefix on re-encode.
- **REGCOUNT follows driver legality** — clamped to the 255 hardware maximum;
  `--eiattr-from` rebuilds treat the template's REGCOUNT as a floor.
- **sm_103a descriptor-pair traps fail closed** — odd-base `desc[UR][R.64]`
  register pairs for LDG/STG/atomics and the consumer `IMNMX` class are
  silicon-illegal there, so the assembler rejects them; the decoder still
  reads such words for reverse engineering of existing binaries.

## Escape hatch

`CUBIT_DISABLE_ERRATA=1` disables the guard layer. This is a table-research
escape hatch only (for assembling known-illegal words on purpose, e.g. when
probing encodings); production flows must not need it.

`CUBIT_ALLOW_OFF_GRID=1` lifts only the register-grid guard of SM120 (BUG-488): for a
generator of probe kernels that measures the fault of an off-grid operand and wants
every other guard to stay on.
