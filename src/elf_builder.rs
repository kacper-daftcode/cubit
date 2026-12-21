//! ELF builder: construct a valid CUDA cubin from instruction bytes + metadata.
//!
//! Produces a minimal SM120 cubin with the sections required by the CUDA
//! driver.  Section layout and symbol table format match nvcc 12.8 output.
//!
//! # Section layout (per N kernels, total 17 + 5*N sections)
//!
//! Fixed sections:
//!   0  NULL
//!   1  .shstrtab
//!   2  .strtab
//!   3  .symtab
//!   4  .debug_frame          (empty PROGBITS)
//!   5  .note.nv.tkinfo       (toolkit version note, CUDA 12.8)
//!   6  .note.nv.cuinfo        (CUDA version note)
//!   7  .nv.info              (global REGCOUNT/FRAME_SIZE per kernel)
//!
//! Per-kernel (N×):
//!   8+ki          .nv.info.K\[i\]    (per-kernel attributes)
//!
//! Fixed after info:
//!   8+N           .nv.compat
//!   9+N           .nv.callgraph
//!  10+N           .rela.debug_frame (empty)
//!
//! Per-kernel (N×):
//!  11+N+ki        .text.K\[i\]       (SASS instructions)
//!
//! Fixed:
//!  11+2N          .nv.shared.reserved.0  (NOBITS, 0x40 minimum)
//!
//! Shared footprint (b10 F-2 → BUG-483): ptxas lays user shared data out
//! at window offset 0x400 (a 1 KB system head, symbol `.nv.reservedSmem.cap`
//! WEAK UND value 0x400) and sizes `.nv.shared.<K>` = user + 0x400 (every
//! one of the 668 nvcc sm_120 census kernels: sh_size >= 0x400, exactly
//! 0x400 for kernels without statics). The section size is the WHOLE
//! per-CTA static allocation — the driver adds nothing (session K,
//! 2026-11-05: 4 CTAs x 8 192 B fit the 32 KB carveout step, 4 x 9 216 do
//! not, 1.4-2.0x on the L1-bound MoE kernels). So `.shared smem[N]` is
//! emitted verbatim as sh_size: the PTX path declares its 0x400-based
//! footprint (ptx_parse `shared_footprint`), hand-written SASS declares
//! what it addresses from 0 (the shipped 2026-06 production cubins). From
//! a0e5438 (2026-08-24) to 2026-11-06 the +0x400 was added HERE for every
//! kernel — right for the b10 PTX kernels (whose STS past `user` faulted
//! with ILLEGAL_ADDRESS when the section was `user` alone), 1 KB/CTA of
//! unused allocation for every hand-written one. `.nv.reservedSmem.offset0`
//! is ALWAYS 0x40 (not the size); PT_LOAD RW memsz = max-kernel footprint +
//! reserved.0 (0x40).
//!  12+2N+ki       .nv.shared.K\[i\]        (NOBITS, per-kernel shared_size)
//!
//! Per-kernel (N×):
//!  13+3N+ki       .nv.constant0.K\[i\]
//!  13+4N+ki       .nv.capmerc.text.K\[i\]  (Mercury EXIT stub)
//!
//! Fixed Mercury:
//!  13+5N          .nv.merc.debug_frame
//!  14+5N          .nv.merc.nv.info
//!
//! Per-kernel Mercury (N×):
//!  15+5N+ki       .nv.merc.nv.info.K\[i\]
//!
//! Fixed Mercury:
//!  15+6N          .nv.merc.rela.debug_frame
//!  16+6N          .nv.merc.nv.shared.reserved.0
//!  17+6N          .nv.merc.symtab

use anyhow::Result;

// ── ELF64 constants ───────────────────────────────────────────────────────────

const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ELFOSABI_CUDA: u8 = 0x41;
const ET_EXEC: u16 = 2;
const EM_CUDA: u16 = 0x00BE;

const SHT_NULL: u32 = 0;
const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_NOTE: u32 = 7;
const SHT_NOBITS: u32 = 8;
const SHT_LOPROC: u32 = 0x7000_0000;

const SHT_CUDA_INFO: u32 = SHT_LOPROC; // 0x70000000
const SHT_CUDA_COMPAT: u32 = SHT_LOPROC + 0x86; // 0x70000086
const SHT_CUDA_CALLGRAPH: u32 = SHT_LOPROC + 0x01; // 0x70000001
const SHT_MERC_INFO: u32 = SHT_LOPROC + 0x83; // 0x70000083
const SHT_MERC_RELA: u32 = SHT_LOPROC + 0x82; // 0x70000082
const SHT_MERC_CAPMERC: u32 = SHT_LOPROC + 0x16; // 0x70000016
const SHT_MERC_RESERVED_SH: u32 = SHT_LOPROC + 0x15; // 0x70000015
const SHT_MERC_SYMTAB: u32 = SHT_LOPROC + 0x85; // 0x70000085

const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const SHF_INFO_LINK: u64 = 0x40;
const SHF_NV_TKINFO: u64 = 0x0200_0000;
const SHF_NV_CUVER: u64 = 0x0100_0040; // includes SHF_INFO_LINK
const SHF_MERC: u64 = 0x1000_0000;
const SHF_MERC_LINK: u64 = SHF_MERC | SHF_INFO_LINK;

const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const STT_NOTYPE: u8 = 0;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STT_SECTION: u8 = 3;
const STV_DEFAULT: u8 = 0;
const STV_HIDDEN: u8 = 0x10; // used in Mercury symtab function entry

pub const EF_CUDA_SM120: u32 = 0x0600_7802;

// ── Hardcoded blobs matching CUDA 12.8 SM120 nvcc output ─────────────────────

/// .note.nv.tkinfo: 168 bytes from nvcc 13.1 ptxas (matches working cubins).
const TKINFO_BYTES: &[u8] = &[
    0x0c, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0xd0, 0x07, 0x00, 0x00, 0x4e, 0x56, 0x49, 0x44,
    0x49, 0x41, 0x20, 0x43, 0x6f, 0x72, 0x70, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x37, 0x00, 0x00, 0x00, 0x61, 0x00, 0x00, 0x00,
    0x00, 0x70, 0x74, 0x78, 0x61, 0x73, 0x00, 0x43, 0x75, 0x64, 0x61, 0x20, 0x63, 0x6f, 0x6d, 0x70,
    0x69, 0x6c, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x20, 0x74, 0x6f, 0x6f, 0x6c, 0x73, 0x2c, 0x20, 0x72,
    0x65, 0x6c, 0x65, 0x61, 0x73, 0x65, 0x20, 0x31, 0x33, 0x2e, 0x31, 0x2c, 0x20, 0x56, 0x31, 0x33,
    0x2e, 0x31, 0x2e, 0x31, 0x31, 0x35, 0x00, 0x42, 0x75, 0x69, 0x6c, 0x64, 0x20, 0x63, 0x75, 0x64,
    0x61, 0x5f, 0x31, 0x33, 0x2e, 0x31, 0x2e, 0x72, 0x31, 0x33, 0x2e, 0x31, 0x2f, 0x63, 0x6f, 0x6d,
    0x70, 0x69, 0x6c, 0x65, 0x72, 0x2e, 0x33, 0x37, 0x30, 0x36, 0x31, 0x39, 0x39, 0x35, 0x5f, 0x30,
    0x00, 0x2d, 0x61, 0x72, 0x63, 0x68, 0x20, 0x73, 0x6d, 0x5f, 0x31, 0x32, 0x30, 0x20, 0x2d, 0x6d,
    0x20, 0x36, 0x34, 0x20, 0x00, 0x00, 0x00, 0x00,
];

/// .nv.compat section: 28 bytes matching working nvcc 13.1 cubins.
/// Format verified on driver 590.48 with SM120 Blackwell.
const NV_COMPAT_LEGACY: &[u8] = &[
    0x02, 0x09, 0x00, 0x00, 0x02, 0x02, 0x02, 0x00, 0x03, 0x07, 0x01, 0x01, 0x02, 0x03, 0x00, 0x00,
    0x04, 0x0b, 0x08, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
/// Per-arch .nv.compat blobs, measured on nvcc 13.3.73 (sm_121a == sm_103a).
const NV_COMPAT_103: &[u8] = &[
    0x02, 0x09, 0x01, 0x00, 0x02, 0x02, 0x01, 0x00, 0x03, 0x0d, 0x01, 0x01, 0x02, 0x03, 0x00, 0x00,
    0x04, 0x0b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const NV_COMPAT_120: &[u8] = &[
    0x02, 0x09, 0x01, 0x00, 0x02, 0x02, 0x01, 0x00, 0x03, 0x0d, 0x01, 0x01, 0x03, 0x07, 0x01, 0x01,
    0x02, 0x03, 0x00, 0x00, 0x04, 0x0b, 0x08, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const NV_COMPAT_100: &[u8] = &[
    0x02, 0x09, 0x01, 0x00, 0x02, 0x02, 0x01, 0x00, 0x02, 0x05, 0x05, 0x00, 0x03, 0x0d, 0x01, 0x01,
    0x03, 0x07, 0x01, 0x01, 0x02, 0x03, 0x00, 0x00, 0x04, 0x0b, 0x08, 0x00, 0x09, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

fn nv_compat_blob(sm: u32) -> &'static [u8] {
    match sm {
        103 | 121 => NV_COMPAT_103,
        120 => NV_COMPAT_120,
        100 => NV_COMPAT_100,
        _ => NV_COMPAT_LEGACY,
    }
}

/// .nv.callgraph: 4 × 8-byte entries (terminators, no kernel entries).
const NV_CALLGRAPH: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xfe, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00, 0xfd, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xfc, 0xff, 0xff, 0xff,
];

/// .nv.capmerc.text.K: Full Mercury stub for kernels using global memory (126 bytes, nvcc 12.8).
/// The GPU runs SASS (.text.K), not this Mercury stub.
/// The driver reads this stub to decide which system resources to set up — in particular,
/// the global memory descriptor at c[0x0][0x358] (needed for STG.E/LDG.E desc[] forms).
/// A minimal EXIT-only stub (30 bytes) causes the driver to skip that setup → STG.E → crash.
#[allow(dead_code)] // reference data, kept for the full global-memory stub path
const CAPMERC_EXIT_STUB: &[u8] = &[
    0x0c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0xc0, 0x0a, 0x00, 0x00, 0x00, 0x4c, 0x01, 0x00, 0x00,
    0x01, 0x0b, 0x04, 0x0a, 0xf8, 0x00, 0x04, 0x00, 0x00, 0x00, 0x41, 0x00, 0x00, 0x04, 0x00, 0x00,
    0x01, 0x0b, 0x04, 0x0a, 0xf8, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x02, 0x00, 0x00,
    0x01, 0x0b, 0x0e, 0x0a, 0xfa, 0x00, 0x05, 0x00, 0x00, 0x00, 0x03, 0x01, 0x39, 0x04, 0x00, 0x00,
    0x02, 0x22, 0x0e, 0x06, 0xf8, 0x00, 0x52, 0x00, 0x00, 0x00, 0x83, 0x00, 0x40, 0x00, 0x02, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x02, 0x38, 0x0e, 0x32, 0xf8, 0x00, 0x40, 0x11, 0x00, 0x00, 0x00, 0x00, 0x82, 0x00, 0x0a, 0x00,
    0x00, 0x02, 0x01, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xd0, 0x07,
];
// ── DWARF debug frames (.debug_frame / .nv.merc.debug_frame), nvcc 13.3 law ──
// Derived empirically on 9 vendor cubins (nvcc 13.3.73 -arch=sm_103a) +
// rc4_kernel_sm120.cubin (12.8); see docs/MERC13_COMPANIONS.md.
//
// Per kernel the section is a sequence of [CIE][FDE] pairs (the CIE is
// repeated per FDE, not factored). CIE = 48 B, FDE = 56 B (SASS) / 64 B
// (merc); FDE.cie_ptr = byte offset of its own CIE block in the section;
// FDE.initial_location = 0 (patched by a .rela[.nv.merc].debug_frame entry
// at block_offset + 0x44, sym = kernel func sym, type = 2 (SASS, PC32) /
// 0x1003d (merc), addend 0). FDE.address_range = .text.K size (SASS) /
// mercury func st_size (merc).

/// Mercury content hash (attr 0x5a, 32 bytes), constant across kernels.
/// Byte-identical in all observed nvcc 13.3.73 sm_103a cubins (one-kernel,
/// multi-kernel, smem, atom, 544-instruction kernel alike).
const MERC_HASH: &[u8] = &[
    0x8a, 0x9d, 0x22, 0xa4, 0xb1, 0x9d, 0x14, 0x6d, 0x00, 0xb4, 0x2a, 0xf3, 0xf7, 0x58, 0x03, 0xa5,
    0x27, 0x2c, 0x21, 0x30, 0xc9, 0x1e, 0xc7, 0x8f, 0x0f, 0x0c, 0x49, 0x6c, 0x0a, 0x2f, 0x00, 0x00,
];

/// Symbol size of the legacy Mercury stub (nvcc 12.8 merc_symtab st_size).
const CAPMERC_STUB_PADDED: u64 = 0x82;

/// Legacy (pre-merc13) Mercury debug_frame: 112 B blob (nvcc 12.8 EXIT-stub
/// variant). Used when CUBIT_MERC13=0 (frozen-chain compatibility).
const MERC_DEBUG_FRAME_LEGACY: &[u8] = &[
    0xff, 0xff, 0xff, 0xff, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0x03, 0x00, 0x01, 0x7c, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x0c, 0x81, 0x80,
    0x80, 0x28, 0x00, 0x08, 0xff, 0x81, 0x80, 0x28, 0x08, 0x81, 0x80, 0x80, 0x28, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x10, 0x00, 0x00, 0x00, 0x04, 0xa0, 0x00, 0x00, 0x00, 0x0c, 0x81, 0x80, 0x80, 0x28, 0x00,
    0x04, 0xf0, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Legacy cuinfo desc (sm120/api 0x83) for the CUBIT_MERC13=0 legacy mode.
const CUVER_DESC_LEGACY: &[u8] = &[0x02, 0x00, 0x78, 0x00, 0x83, 0x00, 0x00, 0x00];

/// Trailing CFA program of every CIE (after ver/aug/align/retreg fields),
/// identical in both domains and across all observed cubins.
const DWARF_CIE_TAIL: [u8; 19] = [
    0x0c, 0x81, 0x80, 0x80, 0x28, 0x00, 0x08, 0xff, 0x81, 0x80, 0x28, 0x08, 0x81, 0x80, 0x80, 0x28,
    0x00, 0x00, 0x00,
];

/// The 6-byte CFA op spliced between advances in every FDE program.
const DWARF_FDE_OP6: [u8; 6] = [0x0c, 0x81, 0x80, 0x80, 0x28, 0x00];

/// Build the 48-byte CIE. `code_align` = 4 for the SASS domain, 1 for Mercury.
fn dwarf_cie(code_align: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // DWARF64 marker
    out.extend_from_slice(&0x24u64.to_le_bytes()); // entry length (excl. 12B hdr)
    out.extend_from_slice(&u64::MAX.to_le_bytes()); // CIE id
    out.push(0x03); // version
    out.push(0x00); // augmentation ""
    out.push(code_align); // code_alignment_factor (ULEB)
    out.push(0x7c); // data_alignment_factor = -4 (SLEB)
    out.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0f]); // ret reg = 0xffffffff (ULEB)
    out.extend_from_slice(&DWARF_CIE_TAIL);
    debug_assert_eq!(out.len(), 48);
    out
}

/// Build one FDE. `cie_ptr` = section offset of its CIE. `range` =
/// address_range. initial_location = 0 (patched via the rela section).
fn dwarf_fde(cie_ptr: u64, range: u64, program: &[u8]) -> Vec<u8> {
    let len = (8 + 8 + 8 + program.len()) as u64; // cie_ptr + init + range + ops
    let mut out = Vec::with_capacity(12 + len as usize);
    out.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // DWARF64 marker
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&cie_ptr.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // initial_location (via rela)
    out.extend_from_slice(&range.to_le_bytes());
    out.extend_from_slice(program);
    out
}

fn adv_loc4(delta: u32, out: &mut Vec<u8>) {
    out.push(0x04); // DW_CFA_advance_loc4
    out.extend_from_slice(&delta.to_le_bytes());
}

/// SASS-domain FDE program (20 bytes), nvcc 13.3 law.
///
/// Driven by the kernel's EXIT (byte) offsets E1<..<En:
///   n == 1 : adv4(E1/4); adv4(4); OP6; nop*4
///   n >= 2 : adv4((E1+0x10)/4); OP6; adv4((En-E1-0x10)/4); nop*4
/// (code_align = 4, so an advance of d moves the location by 4*d bytes.)
fn sass_fde_program(exits: &[u32]) -> Vec<u8> {
    let mut p = Vec::with_capacity(20);
    if exits.len() >= 2 {
        let e1 = exits[0] as u64;
        let en = *exits.last().unwrap() as u64;
        adv_loc4(((e1 + 0x10) / 4) as u32, &mut p);
        p.extend_from_slice(&DWARF_FDE_OP6);
        adv_loc4(((en - e1 - 0x10) / 4) as u32, &mut p);
    } else {
        let e = exits.first().copied().unwrap_or(0) as u64;
        adv_loc4((e / 4) as u32, &mut p);
        adv_loc4(4, &mut p);
        p.extend_from_slice(&DWARF_FDE_OP6);
    }
    while p.len() < 20 {
        p.push(0); // DW_CFA_nop padding
    }
    p
}

/// Mercury-domain FDE program (28 bytes), nvcc 13.3 law: constant shape,
/// parameterised only by the mercury func size `st` (FDE range):
///   adv4(0x10); adv4(st-0x10); OP6; adv4(-0x10); nop*7
/// (merc code_align = 1, so advances are byte-deltas.)
fn merc_fde_program(st_size: u64) -> Vec<u8> {
    let mut p = Vec::with_capacity(28);
    adv_loc4(0x10, &mut p);
    adv_loc4(st_size.saturating_sub(0x10) as u32, &mut p);
    p.extend_from_slice(&DWARF_FDE_OP6);
    adv_loc4(0xffff_fff0, &mut p); // -16
    while p.len() < 28 {
        p.push(0);
    }
    p
}

/// Mercury func st_size (phase-1 law): capsule length aligned to 16.
/// Exact for the nvcc 12.8 stub world (0xae -> 0xb0); on 13.3 the true value
/// is the capsule VM expansion (tracked for phase-2).
fn merc_st_size(capsule_len: usize) -> u64 {
    (capsule_len as u64 + 0xf) & !0xf
}

/// Mercury EXIT_INSTR_OFFSETS (phase-1 law): every SASS EXIT except the last
/// maps to `sass_off + 0x10`; the trailing exit sits at `st_size - 0x10`.
/// (Trailing slot verified on all observed 13.3 samples; leading-slot mapping
/// holds on the 2 observed multi-exit kernels.)
fn merc_exit_offsets(sass_exits: &[u32], st_size: u64) -> Vec<u32> {
    let mut v: Vec<u32> = Vec::new();
    if sass_exits.len() >= 2 {
        for e in &sass_exits[..sass_exits.len() - 1] {
            v.push(e + 0x10);
        }
    }
    v.push(st_size.saturating_sub(0x10) as u32);
    v
}

/// Fallback SASS EXIT scan (same lo12 pattern as sass_file's meta builder).
/// The `.nv.info.<kernel>` records of a kernel entry. A `KernelMeta` whose `exit_offsets` is
/// empty (an entry built from code bytes rather than from text — the `asm` path fills the list
/// while parsing) gets the EXIT words of its code, as nvcc records them (every EXIT, measured on
/// 759 census kernels, A5); until 2026-11-06 the emitter wrote a single `0x0` in that case.
fn kernel_info_records(k: &KernelEntry, func_sym_idx: u32, const0_sym_idx: u32) -> crate::eiattr::NvInfoSection {
    if k.meta.exit_offsets.is_empty() {
        let exits = scan_sass_exits(&k.code);
        if !exits.is_empty() {
            let mut meta = k.meta.clone();
            meta.exit_offsets = exits;
            return meta.to_kernel_records_with_sym_and_const(func_sym_idx, const0_sym_idx);
        }
    }
    k.meta.to_kernel_records_with_sym_and_const(func_sym_idx, const0_sym_idx)
}

fn scan_sass_exits(code: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    for (i, chunk) in code.chunks(16).enumerate() {
        if chunk.len() < 16 {
            break;
        }
        let lo12 = u16::from_le_bytes([chunk[0], chunk[1]]) & 0x0fff;
        if lo12 == 0x094d || lo12 == 0x094e || lo12 == 0x094f {
            out.push((i * 16) as u32);
        }
    }
    out
}

/// Generate Mercury section from SASS code analysis.
///
/// Mercury is a driver-interpreted bytecode that describes kernel resource requirements.
/// Reverse-engineered from nvcc 13.1 SM120 output across 14 test kernels.
///
/// Structure: [12B header] [4B bitstream] [N×16B/32B records] [2B tail]
///
/// Records describe: global memory descriptors, shared memory, barriers, constant bank.
pub fn generate_mercury_from_sass(code: &[u8], kernel_id: u32) -> Vec<u8> {
    generate_mercury_with_ops(code, kernel_id, None)
}

use crate::eiattr::{AtomRec, DfmaImmLane, EdgeLdRec, EdgeLdgRec, F64ImmLane, MmaLane, Store2Rec};

/// Feature switchboard for the grammar-v1 generator (per-feature records,
/// empirisch verankert an nvcc-Mikrolab-Deltas; siehe internal docs
/// MERCURY_UPLIFT_SM103A.md, iter U).
#[derive(Debug, Clone, Default)]
pub struct MercFeatures {
    /// Used 8-byte (pointer-class) kernel parameters -> per-param desc records.
    pub used_params: u32,
    /// Used scalar (<=4B class) parameters -> 02220806-class records.
    pub used_scalar_params: u32,
    pub smem_static: bool,
    /// mk15: smem touched ONLY through ATOMS (no STS/LDS/LDSM and no
    /// .shared) — nvcc emits the 010b060a record at the lane of the first S2UR
    /// (base producer of the smem window; gold p_atoms: between anchor@1 and anchor@6),
    /// while cbank stays in the 0301 variant (not 83).
    pub smem_atoms_only: bool,
    pub s2ur_first_lane: u32,
    /// mk15b: kernel loads parameters via LDCU/ULDC (cbank fa/0e vs f8/0c).
    pub has_ldcu: bool,
    /// mk15b: count of collective blocks (ENDCOLLECTIVE) with plain-BSSY;
    /// each gets the fixed d1-34B record after the main record stream.
    pub bar_count: u32,
    pub n_stg: u32,
    pub n_atom: u32,
    /// Control-flow record (second `01 0b 04 0a`): emitted when the kernel has
    /// >1 EXIT or >1 branch (99.5% corpus rule; known residuals: kernels with
    /// > ABI CALLs suppress it, rare early-exit patterns add it).
    pub cflow: bool,
    /// Atom-variant of the cflow record payload (n_atom > 0).
    pub cflow_atom: bool,
    /// Divergent-branch bit in the cflow record payload (BSSY present).
    pub cflow_bssy: bool,
    /// sm_103a-era: kernel touches S2R / SHFL (41-variant of the cflow record).
    pub os_uses_s2r: bool,
    pub os_shfl: bool,
    pub os_call: bool,
    pub os_mma: bool,
    /// LDG with a register offset (desc-structure) -> cflow 0x40 (sm_103a era).
    pub os_dynldg: bool,
    /// Code positions of BAR/SYNCS.
    pub bar_pos: Vec<u32>,
    /// Code positions of STG.
    pub stg_pos: Vec<u32>,
    /// Shift-region record (51010109): BSSY+BSYNC without BRA.DIV and without
    /// collective epilogues (WARPSYNC/ENDCOLLECTIVE) — microlab: sw*, p_ldsm, b_bulk_cp.
    pub diverge_region: bool,
    /// Emitter dialect: true = sm_100-era (incl. BAR0 before CBANK), false = sm_103a.
    pub era_sm100: bool,
    /// Any wide store transaction (STG.E.64/128) — changes the STG desc.
    pub stg_wide: bool,
    /// STG.E.U8 present (STG desc variant).
    pub stg_u8: bool,
    /// mk35: kernel contains STG.E.128 (record 0238: b6=0x60, dreg flag=6;
    /// nvcc stg128/ld128).
    pub stg_w128: bool,
    /// Per-STG: desc-parameter position (u31 = unknown -> fallback idx-row).
    pub stg_desc_pos: Vec<u32>,
    /// mk32: per-STG low register of the \[R`<num>`.64\] address pair (255 when
    /// absent/unknown). Source of truth for (b12,b13) of record 0238:
    /// u16 = (areg<<6)|2. Supersedes the mk10b..mk31 "position in the
    /// descriptor pool" models (convergent via nvcc-style allocation); 144/144 lab.
    pub stg_areg: Vec<u8>,
    /// Predicate-guarded BAR present.
    pub bar_pred: bool,
    /// First-use order of parameters (from KernelMeta.merc_param_order).
    pub param_order: Option<Vec<u32>>,
    /// Write-first parameter bitmask (KernelMeta.merc_param_write).
    pub param_write: u32,
    /// Bitmask of parameters loaded via LDCU* (uniform datapath) —
    /// 0222 descriptor in the `08 06` + b4=fa variant instead of `0e 06` + f8.
    pub param_uniform: u32,
    /// Bitmask of parameters loaded via LDC* (register path).
    pub param_regpath: u32,
    /// Per-param cbank-load transfer width (1/2/4/8/16 B; 0=unknown->8).
    pub param_width: Vec<u8>,
    /// ELECT code positions (mini-record 41 64 00 0a in the code lane).
    pub elect_pos: Vec<u32>,
    /// 0229 records (C-level `xor Rd, Rs, imm32`; SASS LOP3.LUT lut=0x3c):
    /// (lane, dst, src, imm, b4) with b4 = 0xf8 no predicate / 0x00 @Pn /
    /// 0x01 @!Pn (fs6/fs7-lab 2026-08-05). The lane gets NO bitmap bit.
    pub xor_lanes: Vec<(u32, u32, u32, u32, u8)>,
    /// Per-STG immediate address offset (bytes; byte 28 of the 02 38 record;
    /// fs10-grid 2026-08-05).
    pub stg_off: Vec<i32>,
    /// mk10b: per-STG packet (nulltail<<7)|series_idx-from-blocks (sass scan).
    /// Used ONLY when all dp==0 (same-desc series), legacy otherwise.
    pub stg_ser: Vec<u8>,
    /// mk12: per-STG data register (0238 cursor b19/b20 = dreg<<6, LE).
    pub stg_dreg: Vec<u8>,
    /// wave A: per-STG desc-UR and guard variant (b17/b18, b4).
    pub stg_dur: Vec<u8>,
    pub stg_guard: Vec<u8>,
    /// ACQBULK code positions (record 01 62 00 0a in a lane, no bitmap bit;
    /// gold w_depsync / mk10c).
    pub acqbulk_pos: Vec<u32>,
    /// CCTL.* code positions (marker 51 02 + record 01 49 10 0a in a lane,
    /// no bitmap bit; gold p_fence).
    pub cctl_pos: Vec<u32>,
    /// mk66: CCTL with record (lane, b1, b8) — merclab/mk66 decode (c3..c25,
    /// EXACT both directions on 1931 kernels with context): record ONLY for
    /// ctx-CCTL ([i-2]==ERRBAR && [i-1]==CGAERRBAR); non-ctx CCTL.IVALL never
    /// (find_colors cusparse.318, xmma loops). b1=0x04 when the kernel has cp.async
    /// (LDGSTS or LDGDEPBAR in text — always co-occur corpus-wide),
    /// else 0x02; b8=0x0d when b1==0x04 and [i-3]==MEMBAR.GPU.ALL (cubit
    /// spelling; nvdis: MEMBAR.ALL.GPU — imma_emu in cublasLt.548), else 0x0c.
    pub cctl_rec: Vec<(u32, u8, u8)>,
    /// mk11: MMA instructions -> 025a record in a lane: (lane, cls, d, a, b, c, b8f).
    pub mma_lanes: Vec<MmaLane>,
    /// mk11+mk51: DMUL/DADD with f64 imm -> 020f120e/020c1e0e records in a lane:
    /// (lane, var, d, a, imm_top32, pred, b7=2*negA+4*absA; RZ-src = 0x3ff).
    pub f64_lanes: Vec<F64ImmLane>,
    /// mk51: DFMA with f64 imm -> 020d1c0e (imm-last) / 020d1a0e
    /// (imm-middle) records in a lane: (lane, variant[0=last,1=mid], pred, b7, d, a, b,
    /// imm64bits; b7 = 2*negA+8*negB+4*absA+16*absB). Lane without a bitmap bit.
    pub dfmaim: Vec<DfmaImmLane>,
    /// mk11: UIADD3 lane (uniform killpad) -> d0 00 atom in a lane.
    pub pad_pos: Vec<u32>,
    /// mk12 (iter AD): payload of the cflow-anchor record `01 0b 04 0a`:
    /// (b10,b11) = (f4<<6)|1, where f4 = the ptxas region metric. Model
    /// empirical, fitted on the gold set (70/70 positions; oracle
    /// gdb-measured, see anal/merclab/mk17). Full field semantics
    /// (region-tree node+0x38, class 1) = a separate mk12 thread.
    pub anchor_f4: u32,
    /// mk12: >=2 family MMA instructions (HMMA/IMMA) clear the anchor record's b12.
    pub os_mma_multi: bool,
    /// mk10c: param-window loads from code: (lane, pi, uniform01, width, guard).
    /// Empty = legacy path (desc block).
    pub param_loads: Vec<(u32, u32, u8, u8, u8)>,
    /// mk10c: lane of the c\[0x358\] load (cbank/D record).
    pub cbank_lane: Option<u32>,
    /// mk10c: lane of S2R instructions (010b040a anchor per S2R).
    pub s2r_lanes: Vec<u32>,
    /// mk10c: kernel has predicated memory operations (f4=7 gate suppression).
    pub predmem: bool,
    /// mk13: LOP3 lanes with a predicate destination -> mini-record 42 2a 02 06
    /// in a lane (lanes themselves get no bitmap bits — handled
    /// in generate_mercury_full).
    pub lop3_pdest: Vec<u32>,
    /// mk13: SR enum per anchor-S2R (parallel to s2r_lanes) — b12 of the
    /// 010b040a record (corpus: LANEID=0 -> b12=0 TID.X=1 CTAID.X=4 LTMASK=8).
    pub s2r_sr: Vec<u8>,
    /// mk41: full guard code per S2R (0xf8 default).
    pub s2r_guard: Vec<u8>,
    /// mk17a: R-dest number per anchor-S2R (parallel to s2r_lanes/s2r_sr) —
    /// f4 payload of the 010b040a record, bytes \[10:11\] = (dest<<6)|1. Empirics
    /// mk20-oracle: 90/90 anchors. A short/empty vector = fallback to the
    /// gated MercFeatures.anchor_f4 (iter AE model).
    pub s2r_dest: Vec<u32>,
    /// mk56: LDC geo-anchors 010b040a b13=04: (lane, dest, b12, guard).
    pub ldcgeo: Vec<(u32, u32, u8, u8)>,
    /// mk18: flags per param_loads (bit1 = post-CALL); pool keys (pi,mech)
    /// hit by an atomic address — both drive the desc role (83,00).
    pub load_flags: Vec<u8>,
    pub atom_pool_hits: Vec<(u32, u8)>,
    /// mk13: desc uses by LDG.E.CONSTANT (lane, pi) — a (pi,2) entry in
    /// the STG slot pool (v_ldg_u64 s=2 with 2 wide descriptors).
    pub ldgconst: Vec<(u32, u32)>,
    /// mk13: role variant (03,01) for the uniform-8B descriptor instead of (83,01)
    /// — gold: p_exit2 (exits>=2), p_cas (ATOMG.CAS), p_lds/p_ldsm/p_sts2
    /// (LDS/STS/LDSM). LDGSTS takes precedence and still gives (03,02).
    pub u_role_alt1: bool,
    /// mk13: CCTL.E.RML2 (discard.global.L2) = mini-record 41 0e 02 0c in a lane
    /// INSTEAD OF the 51 02 marker + 01 49 10 0a record (gold p_cctl vs p_fence).
    pub cctl_rml2_pos: Vec<u32>,
    /// mk13: named-barrier arguments per BAR record in the stream (parallel
    /// merc_bar_args by bar_pos index): when id!=0||cnt!=0, bytes b10=id,
    /// b11=01, b12=00, b13=cnt; (0,0) = the REC_BAR template. Gold: p_namedbar
    /// (bar.sync 1,32). ONE gold sample.
    pub bar_args: Vec<(u32, u32)>,
    /// mk13: register-form LOP3-xor (Rd, Ra, Rb, RZ, 0x3c) -> 0129 record
    /// (16B) in a lane; (lane, dst, srcA, srcB, b4 as xor_lanes).
    pub xor_reg_lanes: Vec<(u32, u32, u32, u32, u8)>,
    /// mk13: REDUX.* (warp reduce) -> event record 01 32 10 0a (16B) in a lane;
    /// the lane does NOT get a bitmap bit (the record replaces the t4 node; gold p_redux
    /// slot10). Bytes \[6\]=0x4d + \[10,11\]=(lane bits?) — one gold sample,
    /// model = observed constant + [10..12] adjustment by dest register?
    /// (parked: if a second REDUX pattern shows up, fit b10/11).
    pub redux_pos: Vec<u32>,
    /// mk10c: LDGSTS present — uniform desc record at atomics/async
    /// p_lgsts (03,02).
    pub n_ldgsts: u32,
    /// mk14: atomic records per instruction (lane, cls, guard, dst, addr,
    /// src1, src2, subop_b6); empty = legacy behavior (trailing REC_ATOM).
    pub atoms: Vec<AtomRec>,
    /// mk14: cbank variant 8301 also for CAS.SYS (gold p_cas: kernel without
    /// smem, cbank b10=0x83). Active in Ev::Cbank next to smem_static.
    pub cbank83_cas: bool,
    /// mk14.3: pinned LDGSTS (lane,dst,src) -> 51 02 marker + 02233034 blob;
    /// the host loses its bitmap bit. wait-lane -> 0123400a (host also loses the bit).
    pub ldgsts_pin: Option<(u32, u8, u8)>,
    pub ldgsts_wait: Option<(u32, u8)>,
    /// mk53: 02233034/3434 blobs per LDGSTS desc-form (parent engine).
    pub ldgsts2: Vec<crate::mercury::Ldgsts2Blob>,
    /// mk53-w: (lane, imm) of 0123400a wait events per DEPBAR (mk53 engine).
    pub ldgsts2_waits: Vec<(u32, u8)>,
    /// mk14.3: LDSM lanes -> mini 42 5b 02 06 (record replaces the t4 node).
    pub ldsm_lanes: Vec<u32>,
    /// mk14: __syncwarp ghost lanes (from KernelMeta.merc_syncwarp; EIATTR
    /// 0x28+0x29): 01476c0a record in a lane; the lane does NOT lose its B slot
    /// inside a BSSY span (q_bsync_pair) and behaves like a plain NOP in the bitmap
    /// (outside a span: no bit; inside: bit per the span rule).
    pub syncwarp: Vec<u32>,
    /// mk27: UTCATOMSWS (lane, kind 0=FIND_AND_SET/1=AND/2=other).
    pub utca: Vec<(u32, u8)>,
    /// mk27: ATOMS with imm in the [URx+imm] address: (lane, imm, op 0=OR/1=AND/2=other).
    pub atom_smem: Vec<(u32, u32, u8)>,
    /// mk27: all S2UR lanes (smem-anchor record 010b060a per S2UR,
    /// gold mkvmem: lanes 4 and 27); empty off the 0-param positional path.
    pub s2ur_lanes: Vec<u32>,
    /// mk27: ghost lane covered by a REAL collective instruction (site == non-NOP)
    /// -> mini 41 47 76 0a instead of the full 01 47 6c 0a (mkvmem lane 26).
    pub ghost_mini76: Vec<u32>,
    /// mk27: kernel contains internal functions with RET (guardrail traps) —
    /// ghost stream tail (mkvmem: the fourth 01476c0a ghost).
    pub has_ret_internal: bool,

    // ==== mk30: b_* families (KernelMeta mirror) ====
    pub mc_exch: Vec<(u32, bool, u8, u8)>,
    pub mc_arrive: Vec<(u32, u8)>,
    pub mc_phase: Vec<u32>,
    pub mc_d1: Vec<(u32, bool)>,
    pub mc_ushf_fin: Vec<u32>,
    pub mc_voteu_all: Vec<u32>,
    pub mc_mov400: Vec<u32>,
    pub mc_lea18: Vec<u32>,
    pub ws_minis: Vec<(u32, u8)>,
    pub wsreg_minis: Vec<(u32, u8)>,
    pub uvcount: Vec<u32>,
    pub umov_rr: Vec<u32>,
    pub ublkcp: Vec<u32>,
    pub plop3_tx: Vec<(u32, u8)>,
    pub plop3_rec: Vec<(u32, [u8; 16])>,
    pub plop3u_rec: Vec<(u32, [u8; 32])>,
    pub uplop3_rec: Vec<(u32, [u8; 32])>,
    pub dsetpimm_rec: Vec<(u32, [u8; 32])>,
    pub cs2r_rec: Vec<(u32, [u8; 16])>,
    /// mk47: 012b{00|04}0a records (LOP3.LUT NOT-MOV LUT=0x33).
    pub lop3not_rec: Vec<(u32, [u8; 16])>,
    /// mk58: 012b080a records (ULOP3 NOT-MOV).
    pub ulop3not_rec: Vec<(u32, [u8; 16])>,
    /// mk71: 01291004 records (ULOP3 xor 0x3c, 3xUR).
    pub ulop3xor_rec: Vec<(u32, [u8; 16])>,
    /// mk72: 01290804 records (LOP3 xor 0x3c, R,R,UR).
    pub lop3xorur_rec: Vec<(u32, [u8; 16])>,
    /// mk59: d10102-47 records per WC site (NOP region) — (lane, R mask).
    pub d1wc47: Vec<(u32, u8)>,
    /// mk59: text scan available (Some) vs mk15b-legacy fallback.
    pub d1wc47_scanned: bool,
    /// mk15b-legacy: const record count (fallback when !d1wc47_scanned).
    pub d1wc47_legacy: u32,
    /// mk48: 024d*32 records (REDG desc/non-desc) — (lane, full 32B payload).
    pub redg2_rec: Vec<(u32, [u8; 32])>,
    /// BUG-055: REDG.EL plain-range lanes (nvcc: no record) — disabled
    /// from the placeholder n_atom math (name-count branch below).
    pub redg2_suppressed: Vec<u32>,
    /// mk49: 024e*32 records (ATOM.E/ATOMG/ATOMS) — (lane, full 32B payload).
    pub atomg2_rec: Vec<(u32, [u8; 32])>,
    /// mk46: 010b060a geo-anchor records (lane, full 16B payload).
    pub geo_rec: Vec<(u32, [u8; 16])>,
    pub fence_async: Vec<u32>,
    pub ldgsts_b128: bool,
    /// mk41: (lane, guarded, dst-UR) for S2UR SR_CgaCtaId — payload
    /// of the smem anchor b10/b11 = (dstUR<<6)|1 (corpus-exact smemfit 12151/12151).
    pub s2ur_cga: Vec<(u32, bool, u8)>,
    pub bsync_close: Vec<u32>,
    /// mk62: 51010109 regions from text: (close_lane, barrier); None = legacy.
    pub region09: Option<Vec<(u32, u8)>>,
    pub hfma2_const: Vec<u32>,
    /// mk30b: mbarrier prologue ULEA (dest==addr EXCH) — no bit (cleared).
    pub mc_ulea_x: Vec<u32>,
    /// mk30b: braided BRA without " PT," in the mbarrier family — no bit.
    pub mc_bra_np: Vec<u32>,
    /// mk34 (node model g5b): lanes without capmerc nodes = no bitmap slot.
    pub mc_nodeless: Vec<u32>,
    /// mk35: dst-reg per param-load ((R<<6)|C grid in desc roles).
    pub param_load_dreg: Vec<u8>,
    /// mk35: guard per BAR (parallel bar_pos): 0=none 1=@P 2=@!P.
    pub bar_guard: Vec<u8>,
    /// mk35: ISETP-UR (no .EX) — mini 42 10 32 14, no bit.
    pub isetp_ur: Vec<u32>,
    /// mk41: XSETP EX-pair minis: (head lane, class).
    pub xsetp_pairs: Vec<(u32, u8)>,
    /// mk52: UISETP minis (lane, kind): 0=42103614, 1=42103406, 2=42104014.
    pub usetp_minis: Vec<(u32, u8)>,
    /// mk52: ULEA carry-out -> mini 42254214 (lane).
    pub ulea_upco: Vec<u32>,
    /// mk41: source-era marker.
    pub era100: bool,
    /// mk35: reduction 0132 records: (lane, kind, dreg); kind 0=typed
    /// REDUX, 1=CREDUX. A bare REDUX gets no record (bit kept).
    pub redux: Vec<(u32, u8, u8)>,   // legacy (gold-synth; mk60: redux2)
    /// mk60: 0132100a records from the scan — (lane, full 16B record).
    pub redux2: Vec<(u32, [u8; 16])>,
    /// mk60: scan available (disables legacy-synth from bare opcodes).
    pub redux2_scanned: bool,
    /// mk35: dst-reg of the c\[0x358\] load for the cbank variant (b10,b11).
    pub cbank358_dreg: Option<u8>,
    /// mk40: store matrix of 0238 records for ST.E (2a32) / STL (2006).
    /// (lane, cls 1=ST.E 2=STL, wsel 0=U8/1=U16/2=4B/3=64/4=128,
    /// areg/dur [0xffff=N/A], dreg [0x3ff=RZ], imm, b4).
    pub store2: Vec<Store2Rec>,
    /// mk40: mini dictionary (lane, u32 LE 4B of record); lane without a bit.
    pub mini2: Vec<(u32, u32)>,
    /// mk42: LD-desc edge records (layout: eiattr.rs merc_edge_ld).
    pub edge_ld: Vec<EdgeLdRec>,
    /// mk42: per-kernel constant [19:21) = (edge_v<<6)|2 (max desc-UR).
    pub edge_v: u16,
    /// mk50: edge records 02 22 1e 32 = LDG-desc in annotated_ptr kernels
    /// (gate: sass_file::merc_edge_ldg_scan; tuples (lane,b4,b6,X,Y,C,V,off)).
    pub edge_ldg: Vec<EdgeLdgRec>,
    /// mk40 (mk32 sub-matrix): per-STG width (wsel) parallel to stg_pos;
    /// empty = legacy (kernel-global stg_u8/stg_wide/stg_w128).
    pub stg_wsel: Vec<u8>,
    /// mk63: per-STG semaphore (parallel), see eiattr::merc_stg_sem.
    pub stg_sem: Vec<u8>,
}

/// mk63: STG lane skipped in the 02380e32 record emission (ENL2 park /
/// terminal-STRONG with MEMBAR.ALL in the epilogue; mk63 corpus c17..c25 EXACT).
fn stg_skip(feat: &MercFeatures, stg_i: usize) -> bool {
    feat.stg_sem.get(stg_i).copied().unwrap_or(0) & 0xc0 != 0
}

impl MercFeatures {
    pub fn from_parts(meta: &KernelMeta, opcodes: &[String]) -> Self {
        let mut f = MercFeatures {
            syncwarp: meta.merc_syncwarp.clone(),
            utca: meta.merc_utca.clone(),
            atom_smem: meta.merc_atom_smem.clone(),
            atoms: meta.merc_atoms.clone(),
            ldgsts_pin: meta.merc_ldgsts_pin.first().copied(),
            ldgsts_wait: meta.merc_ldgsts_wait.first().copied(),
            ldgsts2: meta.merc_ldgsts2.clone(),
            ldgsts2_waits: meta.merc_ldgsts2_waits.clone(),
            ldsm_lanes: opcodes
                .iter()
                .enumerate()
                .filter(|(_, o)| o.starts_with("LDSM"))
                .map(|(i, _)| i as u32)
                .collect(),
            used_params: meta.params.iter().filter(|p| p.size > 4).count() as u32,
            used_scalar_params: meta.params.iter().filter(|p| p.size <= 4).count() as u32,
            // mk30: b_* families from meta (sass_file scan / main.rs mirror).
            mc_exch: meta.merc_mc_exch.clone(),
            mc_arrive: meta.merc_mc_arrive.clone(),
            mc_phase: meta.merc_mc_phase.clone(),
            mc_d1: meta.merc_mc_d1.clone(),
            mc_ushf_fin: meta.merc_mc_ushf_fin.clone(),
            mc_voteu_all: meta.merc_mc_voteu_all.clone(),
            mc_mov400: meta.merc_mc_mov400.clone(),
            mc_lea18: meta.merc_mc_lea18.clone(),
            ws_minis: meta.merc_ws_minis.clone(),
            wsreg_minis: meta.merc_wsreg_minis.clone(),
            uvcount: meta.merc_uvcount.clone(),
            umov_rr: meta.merc_umov_rr.clone(),
            ublkcp: meta.merc_ublkcp.clone(),
            plop3_tx: meta.merc_plop3_tx.clone(),
            plop3_rec: meta.merc_plop3_rec.clone(),
            plop3u_rec: meta.merc_plop3u_rec.clone(),
            uplop3_rec: meta.merc_uplop3_rec.clone(),
            dsetpimm_rec: meta.merc_dsetpimm_rec.clone(),
            cs2r_rec: meta.merc_cs2r_rec.clone(),
            lop3not_rec: meta.merc_lop3not_rec.clone(),
            ulop3not_rec: meta.merc_ulop3not_rec.clone(),
            ulop3xor_rec: meta.merc_ulop3xor_rec.clone(),
            lop3xorur_rec: meta.merc_lop3xorur_rec.clone(),
            d1wc47: meta.merc_d1wc47.clone().unwrap_or_default(),
            d1wc47_scanned: meta.merc_d1wc47.is_some(),
            // mk15b-legacy (paths without a text scan, e.g. microlab-gold raw
            // mnemonic lists): d1-34B const (R0 mask) per ENDCOLLECTIVE when BSSY.
            d1wc47_legacy: if opcodes.iter().any(|o| o.as_str() == "BSSY") {
                opcodes.iter().filter(|o| o.starts_with("ENDCOLLECTIVE")).count() as u32
            } else {
                0
            },
            redg2_rec: meta.merc_redg2_rec.clone(),
            redg2_suppressed: meta.merc_redg2_suppressed.clone(),
            atomg2_rec: meta.merc_atomg2_rec.clone(),
            geo_rec: meta.merc_geo_rec.clone(),
            fence_async: meta.merc_fence_async.clone(),
            ldgsts_b128: meta.merc_ldgsts_b128,
            s2ur_cga: meta.merc_s2ur_cga.clone(),
            bsync_close: meta.merc_bsync_close.clone(),
            region09: meta.merc_region09.clone(),
            hfma2_const: meta.merc_hfma2_const.clone(),
            mc_ulea_x: meta.merc_mc_ulea_x.clone(),
            mc_bra_np: meta.merc_mc_bra_np.clone(),
            mc_nodeless: meta.merc_mc_nodeless.clone(),
            param_load_dreg: meta.merc_param_load_dreg.clone(),
            bar_guard: meta.merc_bar_guard.clone(),
            isetp_ur: meta.merc_isetp_ur.clone(),
            xsetp_pairs: meta.merc_xsetp_pairs.clone(),
            usetp_minis: meta.merc_usetp_minis.clone(),
            ulea_upco: meta.merc_ulea_upco.clone(),
            era100: meta.merc_era100,
            redux: meta.merc_redux.clone(),
            redux2: meta.merc_redux2.clone().unwrap_or_default(),
            redux2_scanned: meta.merc_redux2.is_some(),
            cbank358_dreg: meta.merc_cbank358_dreg,
            store2: meta.merc_store2.clone(),
            mini2: meta.merc_mini2.clone(),
            edge_ld: meta.merc_edge_ld.clone(),
            edge_v: meta.merc_edge_maxur,
            edge_ldg: meta.merc_edge_ldg.clone(),
            stg_wsel: meta.merc_stg_wsel.clone(),
            stg_sem: meta.merc_stg_sem.clone(),
            ..Default::default()
        };
        // mk30b: paths without a sass scan (gold/manifest) derive
        // bsync_close/ws_minis from bare opcodes.
        if f.bsync_close.is_empty() {
            f.bsync_close = opcodes
                .iter()
                .enumerate()
                .filter(|(_, o)| o.starts_with("BSYNC"))
                .map(|(i, _)| i as u32)
                .collect();
        }
        if f.ws_minis.is_empty() {
            let bar_lanes: Vec<u32> = opcodes
                .iter()
                .enumerate()
                .filter(|(_, o)| o.starts_with("BAR.SYNC"))
                .map(|(i, _)| i as u32)
                .collect();
            let ws: Vec<u32> = opcodes
                .iter()
                .enumerate()
                .filter(|(_, o)| o.starts_with("WARPSYNC.ALL") && !o.contains("COLLECTIVE"))
                .map(|(i, _)| i as u32)
                .collect();
            for (k, w) in ws.iter().enumerate() {
                let end = ws.get(k + 1).copied().unwrap_or(u32::MAX);
                let has_bar = bar_lanes.iter().any(|&b| b > *w && b < end);
                f.ws_minis.push((*w, if has_bar { 0x6e_u8 } else { 0x76_u8 }));
            }
        }
        let n_bra = opcodes
            .iter()
            .filter(|o| {
                let b = o.split('.').next().unwrap_or(o);
                matches!(b, "BRA" | "BRX" | "JMP" | "JMPX")
            })
            .count();
        // mk49: ATOMS.CAST.SPIN (CAS-emulation spin loop) gets no
        // capmerc records — disabled from n_atom (mk49/c8 corpus: 0 records over 4465 lanes).
        f.n_atom = opcodes
            .iter()
            .filter(|o| {
                (o.starts_with("REDG") || o.starts_with("ATOMS") || o.starts_with("ATOMG"))
                    && !o.contains(".CAST.")
            })
            .count() as u32;
                f.cflow_atom = f.n_atom > 0;
        f.cflow_bssy = opcodes.iter().any(|o| o.starts_with("BSSY"));
        f.os_uses_s2r = opcodes.iter().any(|o| o.starts_with("S2R"));
        f.os_shfl = opcodes.iter().any(|o| o.starts_with("SHFL"));
        f.os_mma = opcodes.iter().any(|o| {
            let b = o.split('.').next().unwrap_or(o);
            matches!(b, "HMMA" | "IMMA" | "DMMA" | "QMMA" | "OMMA")
        });
        // presence: >1 EXIT | >1 BRA | atom | BSSY | SHFL | S2R (103a era
        // LDG-dynamic-path; zero collisions on the gold set)
        f.cflow = (meta.exit_offsets.len() > 1 || n_bra > 1
            || f.n_atom > 0 || f.cflow_bssy || f.os_shfl
            || f.os_uses_s2r || f.os_dynldg)
            && !opcodes.iter().any(|o| o.starts_with("RET"));
        // mk13: smem record for every kernel touching smem — static
        // (.shared -> shared_size>0) OR dynamic (extern __shared__ enters
        // only through STS/LDS/LDSM operations; gold v_dyn_smem: 010b060a +
        // cbank variant 8301 despite shared_size==0 from EIATTR).
        // mk30b: the smem record requires a UR window (S2UR SR_CgaCtaId) — b_ldmatrix
        // (LDSM through generic address, WITHOUT S2UR) gets none (nor
        // the cbank 83 variant). Gold with S2UR stays (p_ldsm, v_dyn_smem).
        let smem_ops = opcodes
            .iter()
            .any(|o| matches!(o.split('.').next(), Some("STS") | Some("LDS") | Some("LDSM")))
            && !meta.merc_s2ur_cga.is_empty();
        // mk17b (2026-08-08): ptxas does NOT promote the smem variant for dead
        // .shared — it gates purely on smem operations in code. Evidence:
        // p_atoms has __shared__ int sh[1] (1028B in .nv.shared) while nvcc
        // emits the atoms-only variant (cbank 0301, smem record @S2UR lane).
        // In gold-src, smem_static == smem_ops anyway (manifest smem:0).
        f.smem_static = smem_ops;
        let atoms_ops = opcodes
            .iter()
            .any(|o| o.split('.').next() == Some("ATOMS"));
        f.smem_atoms_only = atoms_ops && !f.smem_static;
        f.s2ur_first_lane = opcodes
            .iter()
            .position(|o| o.split('.').next() == Some("S2UR"))
            .map(|i| i as u32)
            .unwrap_or(u32::MAX);
        f.s2ur_lanes = opcodes
            .iter()
            .enumerate()
            .filter(|(_, o)| o.split('.').next() == Some("S2UR"))
            .map(|(i, _)| i as u32)
            .collect();
        // ghost covered by a real (non-NOP) instruction -> mini 76-variant
        f.ghost_mini76 = f
            .syncwarp
            .iter()
            .copied()
            .filter(|&l| {
                opcodes
                    .get(l as usize)
                    .map(|o| o.split('.').next() != Some("NOP") && o.as_str() != "NOP")
                    .unwrap_or(false)
            })
            .collect();
        f.has_ldcu = opcodes.iter().any(|o| {
            let b = o.split('.').next().unwrap_or(o.as_str());
            b == "LDCU" || b == "ULDC"
        });
        f.has_ret_internal = opcodes.iter().any(|o| o.split('.').next() == Some("RET"));
        // mk14: cbank 8301 also for ATOMG.E.CAS.STRONG.SYS (gold p_cas).
        f.cbank83_cas = opcodes
            .iter()
            .any(|o| o.starts_with("ATOMG") && o.contains("CAS") && o.contains(".SYS"));
        f.n_stg = opcodes.iter().filter(|o| o.starts_with("STG")).count() as u32;
        f.bar_count = meta.num_barriers as u32;
        f.os_call = opcodes.iter().any(|o| o.starts_with("CALL"));
        f.os_dynldg = meta.merc_dynldg;
        let n_bssy = opcodes.iter().filter(|o| o.starts_with("BSSY")).count();
        let n_bsync = opcodes.iter().filter(|o| o.starts_with("BSYNC")).count();
        let n_bradiv = opcodes.iter().filter(|o| o.starts_with("BRA.DIV")).count();
        let n_ec = opcodes.iter().filter(|o| o.starts_with("ENDCOLLECTIVE")).count();
        let n_ws = opcodes.iter().filter(|o| o.starts_with("WARPSYNC")).count();
        f.diverge_region = n_bssy > 0 && n_bsync > 0 && n_bradiv == 0 && n_ec == 0 && n_ws == 0;
        f.stg_wide = opcodes
            .iter()
            .any(|o| o.starts_with("STG") && (o.contains(".64") || o.contains(".128")));
        f.param_order = meta.merc_param_order.clone();
        f.param_write = meta.merc_param_write;
        f.param_uniform = meta.merc_param_uniform;
        f.param_regpath = meta.merc_param_regpath;
        f.param_width = meta.merc_param_width.clone();
        // mk73: guard byte already final in meta (0xf8 / pred<<3|uni<<1|neg) —
        // the scans (sass_file merc_xor_scan + main.rs mirror) carry the full corpus
        // code; the legacy 0/1/2 mapping is removed.
        f.xor_lanes = meta.merc_xor.clone();
        f.bar_pos = meta.merc_bar_pos.clone();
        f.bar_args = meta.merc_bar_args.clone();
        f.stg_pos = meta.merc_stg_pos.clone();
        f.stg_desc_pos = meta.merc_stg_desc_pos.clone();
        f.bar_pred = meta.merc_bar_pred;
        f.stg_u8 = opcodes.iter().any(|o| o.starts_with("STG") && o.contains(".U8"));
        f.stg_w128 = opcodes
            .iter()
            .any(|o| o.starts_with("STG") && o.contains(".128"));
        f.elect_pos = opcodes
            .iter()
            .enumerate()
            .filter(|(_, o)| o.starts_with("ELECT"))
            .map(|(i, _)| i as u32)
            .collect();
        f.stg_off = meta.merc_stg_off.clone();
        // mk12: anchor#2 f4 metric (full empirical rule from the gold fit+gdb
        // measurements; class gated per presence of opcode classes in the kernel).
        let cnt = |pat: &str| {
            opcodes.iter().filter(|o| o.split('.').next() == Some(pat)).count() as u32
        };
        let ldg = cnt("LDG");
        let stg = cnt("STG");
        let mma_f = cnt("HMMA") + cnt("IMMA");
        f.os_mma_multi = mma_f >= 2;
        let f64g = cnt("DMMA") + cnt("DMUL") + cnt("DADD");
        let ldgsts = cnt("LDGSTS");
        let cctl = cnt("CCTL");
        let membar = cnt("MEMBAR");
        let bssy = cnt("BSSY");
        let sts = cnt("STS");
        let lds = cnt("LDS");
        let bar = cnt("BAR");
        let isetp = cnt("ISETP");
        let i2fp = cnt("I2FP");
        let f2i = cnt("F2I");
        f.anchor_f4 = if f64g > 0 {
            8
        } else if mma_f > 0 {
            if mma_f == 1 { 4 } else { 5 }
        } else if ldgsts > 0 || ldg >= 4 {
            11
        } else if (cctl > 0 && membar == 0)
            || (bssy > 0 && ldg >= 1 && sts >= 1)
            // measured: predicate-gated LDG/STG memory gate wins over the
            // plain ifelse-ld gate (which clamps to 0)
            || (ldg >= 1 && stg >= 1 && ldg + stg >= 3 && !meta.merc_predmem)
        {
            7
        } else if isetp >= 6 && bssy == 0 {
            4
        } else if (sts >= 1 && lds >= 1 && bar >= 1 && bssy == 0)
            || (i2fp >= 1 && f2i >= 1)
        {
            // deliberate measured clamps onto the default anchor
            0
        } else if ldg >= 1 && ldg + stg >= 2 && f.os_dynldg {
            5
        } else {
            0
        };
        f.stg_ser = meta.merc_stg_ser.clone();
        f.stg_dreg = meta.merc_stg_dreg.clone();
        f.stg_dur = meta.merc_stg_dur.clone();
        f.stg_guard = meta.merc_stg_guard.clone();
        f.acqbulk_pos = opcodes
            .iter()
            .enumerate()
            .filter(|(_, o)| o.split('.').next() == Some("ACQBULK"))
            .map(|(i, _)| i as u32)
            .collect();
        // mk13: CCTL.E.RML2 has its own mini atom; other CCTL -> cctl_pos.
        f.cctl_rml2_pos = opcodes
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                o.split('.').next() == Some("CCTL") && o.contains(".RML2")
            })
            .map(|(i, _)| i as u32)
            .collect();
        f.cctl_pos = opcodes
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                o.split('.').next() == Some("CCTL") && !o.contains(".RML2")
            })
            .map(|(i, _)| i as u32)
            .collect();
        // mk66: record only for ctx-CCTL (see field cctl_rec). The 04-variant
        // gate: cp.async in the kernel. Corpus-wide LDGSTS and LDGDEPBAR
        // always appear TOGETHER (c25: 279/279 both, 1652/1652 neither);
        // LDGDEPBAR is the fallback channel, because some LDGSTS (imma_emu49)
        // fall out of table decode into __raw__ (cutlass-80-z884 dial).
        let has_ldgsts = opcodes.iter().any(|o| {
            let b = o.split('.').next();
            b == Some("LDGSTS") || b == Some("LDGDEPBAR")
        });
        f.cctl_rec = f
            .cctl_pos
            .iter()
            .filter_map(|&pos| {
                let i = pos as usize;
                let ctx = i >= 2
                    && opcodes[i - 2].split('.').next() == Some("ERRBAR")
                    && opcodes[i - 1].split('.').next() == Some("CGAERRBAR");
                if !ctx {
                    return None;
                }
                let b1 = if has_ldgsts { 0x04_u8 } else { 0x02_u8 };
                let b8 = if b1 == 0x04
                    && i >= 3
                    && opcodes[i - 3].as_str() == "MEMBAR.GPU.ALL"
                {
                    0x0d_u8
                } else {
                    0x0c_u8
                };
                Some((pos, b1, b8))
            })
            .collect();
        f.pad_pos = meta.merc_pad_pos.clone();
        // mk35: 0132 record only for TYPED REDUX (with a dot/mods)
        // + CREDUX; a bare "REDUX" keeps its bitmap bit (at_and slot6).
        f.redux_pos = opcodes
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                let b = o.split('.').next().unwrap_or(o);
                (b == "REDUX" && o.as_str() != "REDUX") || b == "CREDUX"
            })
            .map(|(i, _)| i as u32)
            .collect();
        // gold/manifest path (no meta.merc_redux): synthesize the entry from
        // opcodes; dreg=6 reproduces the historical template (UR6 shadow).
        if f.redux.is_empty() && !f.redux_pos.is_empty() && !f.redux2_scanned {
            for &pos in &f.redux_pos {
                let kind: u8 = if opcodes[pos as usize].split('.').next() == Some("CREDUX") {
                    1
                } else {
                    0
                };
                f.redux.push((pos, kind, 6));
            }
            f.redux.sort();
        }
        f.xor_reg_lanes = meta.merc_xor_reg.clone();
        f.mma_lanes = meta.merc_mma.clone();
        f.f64_lanes = meta.merc_f64imm.clone();
        f.dfmaim = meta.merc_dfmaimm.clone();
        f.param_loads = meta.merc_param_loads.clone();
        f.cbank_lane = meta.merc_cbank_lane;
        f.s2r_lanes = meta.merc_s2r_lanes.clone();
        f.predmem = meta.merc_predmem;
        f.lop3_pdest = meta.merc_lop3_pdest.clone();
        f.s2r_sr = meta.merc_s2r_sr.clone();
        f.s2r_guard = meta.merc_s2r_guard.clone();
        f.s2r_dest = meta.merc_s2r_dest.clone();
        f.ldcgeo = meta.merc_ldcgeo.clone();
        f.load_flags = meta.merc_load_flags.clone();
        f.atom_pool_hits = meta.merc_atom_pool_hits.clone();
        f.ldgconst = meta.merc_ldgconst.clone();
        f.stg_areg = meta.merc_stg_areg.clone();
        f.n_ldgsts = opcodes.iter().filter(|o| o.starts_with("LDGSTS")).count() as u32;
        // mk13: MercFeatures.u_role_alt1 — opcode classes (full mnemonics
        // contain .CAS) + EXIT count.
        f.u_role_alt1 = meta.exit_offsets.len() >= 2
            || opcodes.iter().any(|o| {
                o.contains(".CAS")
                    || o.split('.').next() == Some("STS")
                    || o.split('.').next() == Some("LDSM")
                    || o.split('.').next() == Some("LDS")
            });

        f
    }
}

const REC_PROLOG: [u8; 16] = [
    0x01, 0x0b, 0x04, 0x0a, 0xf8, 0x00, 0x04, 0x00,
    0x00, 0x00, 0x41, 0x00, 0x00, 0x04, 0x00, 0x00,
];
const REC_PARAM_DESC: [u8; 32] = [
    0x02, 0x22, 0x0e, 0x06, 0xf8, 0x00, 0x52, 0x00,
    0x00, 0x00, 0x83, 0x00, 0x40, 0x00, 0x02, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const REC_CBANK: [u8; 16] = [
    0x01, 0x0b, 0x0e, 0x0a, 0xfa, 0x00, 0x05, 0x00,
    0x00, 0x00, 0x03, 0x01, 0x39, 0x04, 0x00, 0x00,
];
/// cbank variant for kernels with shared memory (payload[6] |= 0x80; lab data:
/// v_sm128/v_dyn_smem/k_lds/k_smem have 83, no-smem 03).
const REC_CBANK_SMEM: [u8; 16] = [
    0x01, 0x0b, 0x0e, 0x0a, 0xfa, 00, 0x05, 0x00,
    0x00, 0x00, 0x83, 0x01, 0x39, 0x04, 0x00, 0x00,
];
/// Divergent-region record (51010109); fixed payload (measured on 5 kernels
/// mk10: sw4..sw64 and b_bulk_cp/p_ldsm); emitted when BSSY+BSYNC without BRX/BRA.DIV
/// and without collective epilogues.
const REC_SHIFT_REGION: [u8; 18] = [
    0x51, 0x01, 0x01, 0x09, 0x02, 0x0a, 0xf8, 0x00, 0x01, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// mk15b: cbank variant for kernels loading parameters via plain LDC
/// (no LDCU): b2=0x0c, b4=0xf8 (gold q_bsync_pair); the corpus-dominant variant.
const REC_CBANK_LDC: [u8; 16] = [
    0x01, 0x0b, 0x0c, 0x0a, 0xf8, 0x00, 0x05, 0x00,
    0x00, 0x00, 0x03, 0x01, 0x39, 0x04, 0x00, 0x00,
];
const REC_BAR: [u8; 16] = [
    0x01, 0x47, 0x5a, 0x16, 0xf8, 0x00, 0x04, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
];
const REC_SMEM: [u8; 16] = [
    0x01, 0x0b, 0x06, 0x0a, 0xfa, 0x00, 0x04, 0x00,
    0x00, 0x00, 0x41, 0x01, 0x2c, 0x02, 0x00, 0x00,
];
/// mk27: mini-ghost under a real collective instruction (mkvmem lane26
/// WARPSYNC): 4B short form of the 0x47 ghost class (instead of MERC_SYNCWARP_GHOST).
const REC_MINI_GHOST76: [u8; 4] = [0x41, 0x47, 0x76, 0x0a];
/// mk27: UTCATOMSWS.FIND_AND_SET — an 18B record (51 01 prefix + body of
/// candidate 0163 04 0a); b17 = 0x02 for the first in code, 0x01 for
/// the later ones (spin retry, mkvmem lanes 11/18).
const REC_UTCA_FNS: [u8; 18] = [
    0x51, 0x01, 0x01, 0x63, 0x04, 0x0a, 0xfa, 0x00,
    0x10, 0x48, 0x01, 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x02,
];
/// mk27: UTCATOMSWS.AND — 4B mini (mkvmem lane 47).
const REC_MINI_UTCA_AND: [u8; 4] = [0x41, 0x63, 0x08, 0x0a];
/// mk27: ATOMS.OR with imm in [URx+imm] — b4=f8 variant (mkvmem lanes 23/24);
/// tail[28:32] = smem imm. ATOMS.AND — b4=00 variant (lanes 48/49).
const REC_ATOMS_SMEM_OR: [u8; 32] = [
    0x02, 0x4e, 0x84, 0x32, 0xf8, 0x00, 0x64, 0x60,
    0x03, 0x00, 0x00, 0x00, 0xc1, 0xff, 0xc0, 0xff,
    0x00, 0xc0, 0x01, 0x0a, 0x00, 0x80, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const REC_ATOMS_SMEM_AND: [u8; 32] = [
    0x02, 0x4e, 0x84, 0x32, 0x00, 0x00, 0x54, 0x60,
    0x03, 0x00, 0x00, 0x00, 0xc1, 0xff, 0xc0, 0xff,
    0x00, 0x40, 0x01, 0x0a, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const REC_STG: [u8; 32] = [
    0x02, 0x38, 0x0e, 0x32, 0xf8, 0x00, 0x40, 0x11,
    0x00, 0x00, 0x00, 0x00, 0x82, 0x00, 0x0a, 0x00,
    0x00, 0x02, 0x01, 0x40, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const REC_ATOM: [u8; 32] = [
    0x02, 0x4d, 0x24, 0x32, 0x00, 0x00, 0x00, 0xa0,
    0x01, 0x00, 0x00, 0x00, 0x82, 0x00, 0x0a, 0x00,
    0x00, 0x02, 0x01, 0x40, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const REC_EXTRA_EXIT: [u8; 16] = [
    0x01, 0x0b, 0x04, 0x0a, 0xf8, 0x00, 0x04, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x01, 0x02, 0x00, 0x00,
];
const REC_SCALAR_PARAM: [u8; 32] = [
    0x02, 0x22, 0x08, 0x06, 0xfa, 0x00, 0x42, 0x00,
    0x00, 0x00, 0x81, 0x01, 0x40, 0x00, 0x02, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
];

/// Canonical nvcc record order (mined on 6.3k corpus sections +
/// microlab mk4-mk7):
///
/// ```text
/// PROLOG
/// [CFLOW]                when exits>1 | bra>1 (residuals: CALL-ABI, early-exit)
/// desc(param0)           role 83 00
/// CBANK
/// [SMEM]
/// desc(param1..)         role 03 01 (last for n=2) / series 83 00+ (n>=3)
/// [BAR x bar_count]
/// scalar-descs
/// STG x n_stg
/// ATOM x n_atom
/// ```
///
/// Known residuals (documented in MERCURY_UPLIFT_SM103A.md): the BAR record's
/// position relative to CBANK deviates in about 4% of kernels (v_bar2 class), the
/// STG-counter and desc-tail fields have exceptions on parameter dependence (k_stg2/k_loop8);
/// tcgen05/FA4-class kernels get separate records (0x31/025a/024e...) whose
/// payload emission is not yet byte-exact.
/// The 0229 record (PTX-level `xor Rd, Rs, imm32` record, fs6-lab):
/// [4]=b4 guard variant (f8 none / 00 @Pn / 01 @!Pn), [12:16]=
/// {u16 LE dst*0x40+1, u16 LE src*0x40}, [28:32]=imm LE (fs7 register
/// grid: R0->0x0001, R4->0x0101, R5->0x0141 ... 0x40/reg).
/// ACQBULK record (gold w_depsync): lane event at GRIDDEPCONTROL acquire.
const REC_ACQBULK: [u8; 16] = [
    0x01, 0x62, 0x00, 0x0a, 0xf8, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// mk40: store-matrix records (sm_100 corpus constants, mk40/stgfields fits of
/// 192k+/56k+/22k+ samples; (R<<6)|flag grid layout as in mk32/35):
/// - STG (0e32; legacy rec_stg — width-ladder b6: 00/20/40/50/60);
/// - ST.E (2a32): like STG but b2=2a and a 10/12/14/15/16 b6 subladder;
///   no desc[URx] -> [17:19] repeats areg; b4=f8 fixed (also under @Pn);
/// - STL (2006): [10:12]=areg<<6 (no |2), [12:14]=0a00, [14:16]=
///   dreg<<6|wflag, b6 subladder 21/31/41/51/61, b4=(pidx<<3)|neg.
///
/// Subladder wflag dreg: (wsel==64b -> 2, ==128b -> 6, else 0).
const STG_B6: [u8; 5] = [0x00, 0x20, 0x40, 0x50, 0x60];
const STE_B6: [u8; 5] = [0x10, 0x12, 0x14, 0x15, 0x16];
const STL_B6: [u8; 5] = [0x21, 0x31, 0x41, 0x51, 0x61];
fn rec_store2(st: (u32, u8, u8, u16, u16, u16, i32, u8, u8)) -> [u8; 32]
{
    let (_lane, cls, wsel, areg, dur, dreg, imm, _b4, sem) = st;
    let mut r = [0u8; 32];
    // the width flag does NOT apply to RZ (corpus: STL.128 [R1], RZ -> c0ff).
    let wflag: u16 = if dreg == 0x3ff {
        0
    } else if wsel == 3 {
        2
    } else if wsel == 4 {
        6
    } else {
        0
    };
    if cls == 1 {
        r[0] = 0x02; r[1] = 0x38; r[2] = 0x2a; r[3] = 0x32;
        r[4] = _b4; // mk41: ST.E b4 = full predicate code (corpus; mk40 f8 was wrong)
        r[6] = STE_B6[(wsel as usize).min(4)];
        // mk63: the mk41-resid park CLOSED — b7 = the semantic qualifier
        // of ST.E (mk63 c17/c13 corpus zip EXACT): STRONG.SYS -> 0x22,
        // STRONG.GPU -> 0x1a, rest 0x01 (b8 = 0 always).
        r[7] = match sem { 2 => 0x22, 3 => 0x1a, _ => 0x01 };
        let a: u16 = ((areg.min(0x3ff)) << 6) | 2;
        r[12..14].copy_from_slice(&a.to_le_bytes());
        r[14] = 0x0a;
        let d2: u16 = ((if dur == 0xffff { areg.min(0x3ff) } else { dur.min(0x3ff) }) << 6) | 2;
        r[17..19].copy_from_slice(&d2.to_le_bytes());
        let dr: u16 = (dreg.min(0x3ff) << 6) | wflag;
        r[19..21].copy_from_slice(&dr.to_le_bytes());
        r[28..32].copy_from_slice(&imm.to_le_bytes());
    } else {
        r[0] = 0x02; r[1] = 0x38; r[2] = 0x20; r[3] = 0x06;
        r[4] = _b4;
        r[6] = STL_B6[(wsel as usize).min(4)];
        r[7] = 0x01;
        let a: u16 = areg.min(0x3ff) << 6;
        r[10..12].copy_from_slice(&a.to_le_bytes());
        r[12] = 0x0a;
        let dr: u16 = (dreg.min(0x3ff) << 6) | wflag;
        r[14..16].copy_from_slice(&dr.to_le_bytes());
        r[28..32].copy_from_slice(&imm.to_le_bytes());
    }
    r
}

/// CCTL.IVALL record (gold p_fence): type-5 marker (f10=2,f20=1) + 16B blob.
const REC_CCTL: [u8; 18] = [
    0x51, 0x02, 0x01, 0x49, 0x10, 0x0a, 0xf8, 0x00, 0x0c, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
/// mk66: CCTL record variant: b1 (0x02/0x04) and b8 (0x0c/0x0d).
fn rec_cctl_v(b1: u8, b8: u8) -> [u8; 18] {
    let mut r = REC_CCTL;
    r[1] = b1;
    r[8] = b8;
    r
}

/// Composition of the 02 38 record (per-STG, fs10-grid/mapping onto the gold manifest):
/// - b6: transfer width ladder (U8=00 / 4B=40 / .64=50 / .128=60)
/// - b12/b13: desc-stream slot index of the bound parameter:
///   even s -> (82, s>>1), odd s -> (02, (s+1)>>1); s=0 -> (82,00)
///   (set: dp0=(82,00) dp1=(02,01) dp2=(82,01); 8B registers differently —
///   resid variant left unchanged until the mk10b wave)
/// - b18/b19: region-run cursor (alt 0x40/0xc0) — OPEN (mk10b resid)
/// - b28: immediate [Rx.64+imm] address offset in bytes (k_bra/e_loop:
///   +0,+4,+8,+c,+0 -> 00,04,08,0c,00)
///
/// mk30b: `wire` — optional dp->slot nvcc map (subpool: REG + LDG.C +
/// UNIF-(83,01)); None = legacy behavior (global pool position).
///
/// mk35: true when the cbank base dye carries the default b10/b11 grid
/// ((03,01)/(83,01) — free to be overridden by the register grid).
///
/// mk42: edge record 02 22 32 32 (mk37/38 decode; gate EXACT mk42/edge9).
///
/// Fields: b4 pred, b6 size class (U8=0x10,S8=0x11,U16=0x12,S16=0x13,
/// 32=0x14,64=0x15,128=0x16), (b7,b8) scope (08,00)/(10,01 STRONG.SYS),
/// b12..13=(X<<6)|C, b14..15=(Y<<6)|2, b17=0x0a, b22=0xf8,
/// [19:21)=(v<<6)|2 (v = max desc-UR kernela), b28..31 = off (u32 LE).
fn rec_edge32(e: (u32, u8, u8, u8, u8, u16, u16, u8, u32), v: u16) -> [u8; 32] {
    let mut d = [0u8; 32];
    d[0] = 0x02;
    d[1] = 0x22;
    d[2] = 0x32;
    d[3] = 0x32;
    d[4] = e.1;
    d[6] = e.2;
    d[7] = e.3;
    d[8] = e.4;
    let xv = (e.5 << 6) | (e.7 as u16);
    d[12] = (xv & 0xff) as u8;
    d[13] = (xv >> 8) as u8;
    let yv = (e.6 << 6) | 2;
    d[14] = (yv & 0xff) as u8;
    d[15] = (yv >> 8) as u8;
    d[17] = 0x0a;
    let vv = (v << 6) | 2;
    d[19] = (vv & 0xff) as u8;
    d[20] = (vv >> 8) as u8;
    d[22] = 0xf8;
    d[28..32].copy_from_slice(&e.8.to_le_bytes());
    d
}

/// mk50: edge record 02 22 1e 32 (LDG desc, "sibling" — mk50 c1..c8 decode).
/// Fields as in rec_edge32 except: b6 = 0x40/0x50/0x60 (4B/8B/16B),
/// (b7,b8) = (0x81,0x40) fixed per kernel, and [19:21) = (V<<6)|2 with
/// V = the desc-UR of THIS lane itself (mk42 holds the kernel max desc-UR).
fn rec_edge1e32(e: (u32, u8, u8, u16, u16, u8, u16, u32)) -> [u8; 32] {
    let mut d = [0u8; 32];
    d[0] = 0x02;
    d[1] = 0x22;
    d[2] = 0x1e;
    d[3] = 0x32;
    d[4] = e.1;
    d[6] = e.2;
    d[7] = 0x81;
    d[8] = 0x40;
    let xv = (e.3 << 6) | (e.5 as u16);
    d[12] = (xv & 0xff) as u8;
    d[13] = (xv >> 8) as u8;
    let yv = (e.4 << 6) | 2;
    d[14] = (yv & 0xff) as u8;
    d[15] = (yv >> 8) as u8;
    d[17] = 0x0a;
    let vv = (e.6 << 6) | 2;
    d[19] = (vv & 0xff) as u8;
    d[20] = (vv >> 8) as u8;
    d[22] = 0xf8;
    d[28..32].copy_from_slice(&e.7.to_le_bytes());
    d
}

fn feature_region_override_is_default(base: &[u8; 16]) -> bool {
    (base[10] == 0x03 || base[10] == 0x83) && base[11] == 0x01
}

fn rec_stg(feat: &MercFeatures, stg_i: usize, wire: Option<&[u32]>) -> [u8; 32] {
    let mut stg = REC_STG;
    // mk63: (b7,b8) = semantic store qualifier (mk63 c13, corpus zip
    // EXACT): STRONG.SYS (0x21,0x02) / STRONG.GPU (0xa1,0x01) /
    // STRONG.SM (0xa1,0x00) / EF (0x10,0x00); plain stays (0x11,0).
    match feat.stg_sem.get(stg_i).copied().unwrap_or(0) & 0x7 {
        1 => { stg[7] = 0x10; stg[8] = 0x00; }
        2 => { stg[7] = 0x21; stg[8] = 0x02; }
        3 => { stg[7] = 0xa1; stg[8] = 0x01; }
        4 => { stg[7] = 0xa1; stg[8] = 0x00; }
        _ => {}
    }
    let stg_narrow = feat.stg_u8;
    // mk40: per-lane width (mixed corpus) overrides the kernel-global.
    let wsel_l: Option<u8> = feat.stg_wsel.get(stg_i).copied();
    if let Some(w) = wsel_l {
        stg[6] = STG_B6[(w as usize).min(4)];
    } else if feat.stg_w128 {
        stg[6] = 0x60;
    } else if stg_narrow {
        stg[6] = 0x00;
    } else if feat.stg_wide {
        stg[6] = 0x50;
    }
    // mk32 CLOSURE of the 0238 grid (recursive register formula r<<6|f,
    // the same as in 0229/0129/atoms 024d/024e; supersedes the correlational
    // "position in the desc pool" (mk10b..mk31) and "series cursor" (mk10b/AC) models):
    // - (b12,b13) = (areg<<6)|2: low register of the STG [R<num>.64]
    //   address pair (mk32 evidence: 144/144 gold+mk-lab; k_mma R4->(02,01),
    //   b_wmma R2->(82,00); same split for s_*/p_*/r2_*/q_*/);
    // - (b17,b18) = (desc_UR<<6)|2 (mk12a);
    // - (b19,b20) = (dreg<<6)|(2 for .64, 0 for narrower) (RZ -> 0x3ff<<6);
    // - b4 = guard variant (mk12a), b28..b30 = address imm offset (mk10b).
    let dp_legacy = match feat.stg_desc_pos.get(stg_i).copied() {
        Some(u32::MAX) | None => stg_i as u32 % 2, // sentinel: nieznane
        Some(v) => v,
    };
    let dp_wire = match wire {
        Some(w) => w.get(stg_i).copied(),
        None => None,
    };
    let areg = feat.stg_areg.get(stg_i).copied().unwrap_or(255);
    if areg != 255 {
        let v = ((areg as u16) << 6) | 2;
        stg[12] = (v & 0xff) as u8;
        stg[13] = (v >> 8) as u8;
    } else {
        let dp = dp_wire.unwrap_or(dp_legacy);
        if !stg_narrow && (feat.n_stg > 1 || dp > 0) {
            // legacy (stg_desc_pos/pool): desc-stream slot (fs10b): even
            // -> (82, s>>1); odd -> (02, (s+1)>>1); 0 -> (82,00).
            if dp % 2 == 1 {
                stg[12] = 0x02;
                stg[13] = ((dp + 1) >> 1) as u8;
            } else {
                stg[13] = (dp >> 1) as u8;
                if stg[13] > 0 {
                    stg[12] = 0x82;
                }
            }
        }
    }
    let dreg: u16 = match feat.stg_dreg.get(stg_i) {
        Some(&d) => {
            if d == 255 { 0x3ff } else { d as u16 }
        }
        None => {
            let pack = feat.stg_ser.get(stg_i).copied().unwrap_or(0);
            if pack >> 7 != 0 { 0x3ff } else { 5 + 2 * ((pack & 0x7f) as u16) }
        }
    };
    // dreg flag (mk35): (w/4-1)*2 -> 4B->0, 8B->2, 16B->6 (nvcc:
    // stg128 R4->0x106, ld128 R8->0x206; mk32: .64 -> |2).
    let wflg: u16 = if let Some(w) = wsel_l {
        if w == 3 { 2 } else if w == 4 { 6 } else { 0 }
    } else if feat.stg_w128 {
        6
    } else if feat.stg_wide {
        2
    } else {
        0
    };
    // mk63: the width flag does NOT apply to RZ-dreg (as in rec_store2 mk41):
    // a corpus of 5899 STG records with an RZ datum always has (b19,b20)=(0xc0,0xff)
    // (c13 zip); OR-ing wflag broke it -> byte diffs kept (c11: c0->c2/c6 x1208).
    let cur = (dreg << 6) | (if dreg == 0x3ff { 0 } else { wflg });
    stg[19] = (cur & 0xff) as u8;
    stg[20] = (cur >> 8) as u8;
    let dur = feat.stg_dur.get(stg_i).copied().unwrap_or(4) as u16;
    stg[17..19].copy_from_slice(&((dur << 6) | 2).to_le_bytes());
    // mk41: full predicate code (0xf8 = none); legacy {0,1,2} mapped.
    match feat.stg_guard.get(stg_i).copied().unwrap_or(0xf8) {
        g if g != 0xf8 => stg[4] = g,
        _ => {}
    }
    let off = feat.stg_off.get(stg_i).copied().unwrap_or(0);
    stg[28..32].copy_from_slice(&off.to_le_bytes());
    stg
}

/// mk13: the 0129 record for the register-form LOP3-xor (0x3c, 3 registers):
/// 16B; dst@[10..12]=(d<<6)|1, srcA@[12..14]=a<<6, srcB@[14..16]=b<<6;
/// b4 = guard variant as in 0229 (f8/00/01). Gold: lp1 lane5
/// (R5,R5,R0 -> ... 41 01 40 01 00 00), p_lds (R7,R6,R5 -> c1 01 80 01 40 01).
fn rec_xor_reg(dst: u32, src_a: u32, src_b: u32, b4: u8) -> [u8; 16] {
    let mut r = [0u8; 16];
    r[0] = 0x01;
    r[1] = 0x29;
    r[3] = 0x04;
    r[4] = b4;
    r[6] = 0x04;
    r[8] = 0x01;
    r[9] = 0xf8;
    r[10..12].copy_from_slice(&(((dst << 6) | 1) as u16).to_le_bytes());
    r[12..14].copy_from_slice(&((src_a << 6) as u16).to_le_bytes());
    r[14..16].copy_from_slice(&((src_b << 6) as u16).to_le_bytes());
    r
}

fn rec_xor(dst: u32, src: u32, imm: u32, b4: u8) -> [u8; 32] {
    let mut r = [0u8; 32];
    r[0] = 0x02; r[1] = 0x29; r[2] = 0x04; r[3] = 0x06;
    r[4] = b4; r[6] = 0x04;
    r[10] = 0x01; r[11] = 0xf8;
    r[12..14].copy_from_slice(&(((dst << 6) | 1) as u16).to_le_bytes());
    r[14..16].copy_from_slice(&((src << 6) as u16).to_le_bytes());
    r[17] = 0x02;
    r[28..32].copy_from_slice(&imm.to_le_bytes());
    r
}


/// mk10c: roles (b10,b11) of the 0222 desc record from the load pool. Table from
/// the full gold-matrix fit, mk10c wave (iter AF2 analysis + mk12a):
/// - uniform (0806): 16B->(07,02), 4B->(81,01), 1/2B->(01,01),
///   8B: atom-async/LDGSTS -> (03,02), else (83,01).
///   [parked: (03,01) for p_cas/p_exit2/p_lds/p_ldsm — mk7 regions, open]
/// - regpath (0e06, w>=8): param also loaded via LDCU -> (03,01);
///   n_w==1 -> (83,00);
///   n_w==2: both STG-bound: first in code (83,00), second (03,01);
///   else read->(83,00), write->(83,01) on STG.64/128 / (03,01);
///   n_w>=3: write->(83,01); lowest pi among reads -> (83,00); remaining reads
///   -> (03,01).
/// - regpath w<=4 (scalar): (41,02) (k_stg2).
///
/// mk35: `feat.param_load_dreg` carries the dst-register numbers of loads
/// (parallel to `feat.param_loads`; 255=unknown). When known ->
/// b10/b11 = (dreg<<6)|C, C = width ladder (16B->7, 8B->3, <8B->1).
/// The earlier mk10c..mk18 role matrix = the shadow of nvcc register allocation
/// (R2/R4/R6...). Empty = legacy.
fn mk10c_roles(
    feat: &MercFeatures,
    stg_write_pis: &std::collections::BTreeSet<u32>,
) -> Vec<(u8, u8)> {
    let mut roles = Vec::with_capacity(feat.param_loads.len());
    // distinctive pi among the wide regpath loads
    let mut wide_r: Vec<u32> = Vec::new();
    for &(_, pi, unif, w, _) in &feat.param_loads {
        if unif == 0 && w >= 8 && !wide_r.contains(&pi) {
            wide_r.push(pi);
        }
    }
    let uni_pis: std::collections::BTreeSet<u32> =
        feat.param_loads.iter().filter(|l| l.2 == 1).map(|l| l.1).collect();
    let atomish = feat.n_atom > 0 || feat.n_ldgsts > 0;
    let n = wide_r.len();
    // first (earliest lane) among wide_r — for the 2-write rule
    let first_lane_pi = wide_r
        .iter()
        .copied()
        .min_by_key(|&piq| {
            feat.param_loads
                .iter()
                .find(|l| l.1 == piq && l.2 == 0)
                .map(|l| l.0)
                .unwrap_or(u32::MAX)
        })
        .unwrap_or(u32::MAX);
    let lowest_read: u32 = wide_r
        .iter()
        .copied()
        .filter(|pi| !stg_write_pis.contains(pi))
        .min()
        .unwrap_or(u32::MAX);
    for (j, &(_, pi, unif, w, _)) in feat.param_loads.iter().enumerate() {
        // mk35: exact rule when the load dst-reg is known.
        if let Some(&rg) = feat.param_load_dreg.get(j) {
            if rg != 255 {
                let cf: u16 = if w == 16 { 7 } else if w >= 8 { 3 } else { 1 };
                let v = ((rg as u16) << 6) | cf;
                roles.push(((v & 0xff) as u8, (v >> 8) as u8));
                continue;
            }
        }
        let role = if unif == 1 {
            match w {
                16 => (0x07u8, 0x02u8),
                // mk31: kernels with UBLKCP (TMA bulk-copy __raw__ class) have
                // a unif-role dialect: 4B scalar via LDCU -> (41,02) as in
                // regpath; 8B LDCU -> (83,02). Evidence: b_bulk_cp (records
                // @68/@134); the 17612 capmerc corpus has no UBLKCP markers
                // (zero regression), single-sample until the grid widens.
                4 if !feat.ublkcp.is_empty() => (0x41, 0x02),
                4 => (0x81, 0x01),
                1 | 2 => (0x01, 0x01),
                _ => {
                    if !feat.ublkcp.is_empty() {
                        (0x83, 0x02)
                    } else
                    // mk13: order matters — the (03,01) group covers CAS/
                    // exits>=2/LDS class; the LDGSTS counter beats it (p_ldgsts
                    // has LDS x3 and stays at 03,02); then the rest of the atomics.
                    if feat.u_role_alt1 && feat.n_ldgsts == 0 {
                        (0x03, 0x01)
                    } else if atomish {
                        (0x03, 0x02)
                    } else {
                        (0x83, 0x01)
                    }
                }
            }
        } else if w <= 4 {
            (0x41, 0x02)
        } else if uni_pis.contains(&pi) {
            // mk18 (2026-08-08, lab v_a..v_d + gold): dual reg+unif for this pi.
            // (83,00) when: (a) the load value feeds an atom-family address
            // [p_atomg; v_b/v_c], (b) the load is AFTER a CALL [q_tail_call + mk14.4 note].
            // Otherwise (03,01) [p_cctl (CCTL), p_stg2/v_d/v_a (STG)].
            let fl = feat.load_flags.get(j).copied().unwrap_or(0);
            if (fl & 2) != 0 || feat.atom_pool_hits.contains(&(pi, 0)) {
                (0x83, 0x00)
            } else {
                (0x03, 0x01)
            }
        } else if n == 1 {
            (0x83, 0x00)
        } else if n == 2 {
            let is_w = stg_write_pis.contains(&pi);
            let other_w = wide_r.iter().any(|&q| q != pi && stg_write_pis.contains(&q));
            if is_w && other_w {
                // both STG-bound: first in code = (83,00)
                if pi == first_lane_pi { (0x83, 0x00) } else { (0x03, 0x01) }
            } else if is_w {
                if feat.stg_wide { (0x83, 0x01) } else { (0x03, 0x01) }
            } else {
                (0x83, 0x00)
            }
        } else {
            let is_w = stg_write_pis.contains(&pi);
            if is_w {
                (0x83, 0x01)
            } else if pi == lowest_read {
                (0x83, 0x00)
            } else {
                (0x03, 0x01)
            }
        };
        roles.push(role);
    }
    roles
}

/// mk10c: building the desc record from a single load (variant by mechanism,
/// b6 width ladder, b4=guard, tail-dw=REL(off-0x380)).
/// mk19: BYTE domain of the key (not 8*pi) — corpus evidence join2/join3
/// (19666/19666 records: tail == c_off - 0x380; 4B params below 0x384 etc.).
fn mk10c_rec_desc(ld: (u32, u32, u8, u8, u8), role: (u8, u8)) -> [u8; 32] {
    // mk41: the `guard` slot carries the full predicate code: 0xf8 = none,
    // @Pn -> (n<<3), @!Pn -> (n<<3)|1, @UPn -> (n<<3)|2, @!UPn -> (n<<3)|3
    // (pred41 corpus: desc/store/BAR 99.5%+ consistent over 570k+ pairs).
    let (_, rel, unif, w, guard) = ld;
    let mut d = REC_PARAM_DESC;
    let b6: u8 = match w {
        1 => 0x02,
        2 => 0x22,
        4 => 0x42,
        16 => 0x62,
        _ => 0x52,
    };
    d[6] = b6;
    if unif == 1 {
        d[2] = 0x08;
        d[4] = if guard == 0xf8 { 0xfa } else { guard | 2 };
    } else {
        d[4] = guard;
    }
    d[10] = role.0;
    d[11] = role.1;
    d[28..32].copy_from_slice(&rel.to_le_bytes());
    d
}

/// mk10c (evidence: mercv3/order_* + mk10c-lane): the record stream is sorted by
/// the code position of its source instruction. Records without instruction roots
/// (cbank D = lane of the c[358] load; smem and pinned after cbank; boot anchor always
/// first — emitted by the caller). Anchors per S2R (lane).
fn emit_feature_records_laned(out: &mut Vec<u8>, feat: &MercFeatures, bar_rec: &[u8; 16]) {
    #[derive(Clone, Copy)]
    // Records map 1:1 to measured .nv.merc record classes; some payloads are
    // kept for construction-time traceability even though emission is fixed.
    #[allow(dead_code)]
    enum Ev {
        Desc(usize),
        Cbank,
        Smem,
        ShiftRegion,
        Anchor(usize),
        // mk56: LDC geo-anchor (b13=04) — index into feat.ldcgeo.
        AnchorGeo(usize),
        Bar(usize),
        Stg(usize),
        Elect(usize),
        Xor(usize),
        AcqBulk,
        Cctl(usize),
        CctlRml2(usize),
        Pad,
        Mma(usize),
        F64i(usize),
        DfmaImm(usize),
        Lop3P,
        XorReg(usize),
        Redux(usize),
        IsetpUr,
        XsetpPair(u8),
        UsetpMini(u8),
        UleaUpco,
        Syncwarp,
        Atom(usize),
        LdgstsPin,
        LdgstsWait,
        Ldgsts2(usize),
        Ldgsts2Wait(usize),
        LdsmMini,
        // mk30: b_* families
        SmemCga(usize),
        // mk46: geo-anchor 010b060a (payload prebaked, b12=role, b13=class)
        GeoRec(usize),
        McD1(usize),
        McExch(usize),
        McArrive(usize),
        McPhase(usize),
        McMiniVoteu(usize),
        McMiniUshf(usize),
        McMiniLea(usize),
        McMiniWs(usize),
        McMiniWsReg(usize),
        McMiniUvirt(usize),
        McMiniUmovRR(usize),
        McUblkcp(usize),
        McPlop3Rec(usize),
        McPlop3uRec(usize),
        McUplop3Rec(usize),
        McDsetpImmRec(usize),
        McCs2rRec(usize),
        McLop3NotRec(usize),
        McUlop3NotRec(usize),
        McUlop3XorRec(usize),
        McLop3XorUrRec(usize),
        McD1Wc47(usize),
        Redux2(usize),
        McRedg2(usize),
        McAtomg2(usize),
        ShiftAt(usize),
        Utca(usize),
        AtomSmem(usize),
        Store2(usize),
        Mini2(usize),
        EdgeLd(usize),
        EdgeLdg(usize),
    }
    // mk10c: set of STG-bound parameters from the descriptor POOL (not the
    // old param_write mask — that one loses read->write when the param is read
    // earlier; r2_wr/r2_ww evidence).
    // mk13: slot pool = (pi, mech) entries in LANE ORDER: wide loads
    // (mech = unif01) + desc uses by LDG.E.CONSTANT (mech = 2).
    // mk10c assumed loads only; LDG.C occupies a slot (v_ldg_u64: s=2).
    let mut pool_ev: Vec<(u32, (u32, u8))> = Vec::new();
    for &(lane, pi, unif, w, _) in &feat.param_loads {
        if w >= 8 {
            pool_ev.push((lane, (pi, unif)));
        }
    }
    for &(lane, pi) in &feat.ldgconst {
        pool_ev.push((lane, (pi, 2)));
    }
    pool_ev.sort_by_key(|&(lane, _)| lane);
    let mut pool: Vec<(u32, u8)> = Vec::new();
    for &(_, k) in &pool_ev {
        if !pool.contains(&k) {
            pool.push(k);
        }
    }
    let mut stg_write_pis: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    for &dp in &feat.stg_desc_pos {
        if dp != u32::MAX {
            if let Some(&(pi, _)) = pool.get(dp as usize) {
                stg_write_pis.insert(pi);
            }
        }
    }
    let roles = mk10c_roles(feat, &stg_write_pis);
    let mut ev: Vec<(u32, u8, Ev)> = Vec::new();
    for (j, ld) in feat.param_loads.iter().enumerate() {
        ev.push((ld.0, 20, Ev::Desc(j)));
    }
    // mk30b (PARKED, counter-verified): subpool-slot model for 0238 —
    // k_mma has an identical structure to b_wmma and nvcc gives s=1 there vs 0 here.
    // Decision: legacy pool position stays; topic = mk30b-next RE oracle.
    // mk15b: when no cbank host lane exists (LDCU c[358]), nvcc places cbank right
    // before the first parameter desc (gold q_bsync_pair: lane=first-load-1 = 3).
    let clane = feat.cbank_lane.unwrap_or_else(|| {
        feat.param_loads
            .iter()
            .map(|l| l.0)
            .min()
            .map(|l0| l0.saturating_sub(1))
            .unwrap_or(u32::MAX - 64)
    });
    // mk35: nvcc emits the cbank record ONLY when the kernel loads c[0x358]
    // (135-kernel zero-falsification on sealed+mk34 labs; at_cas = the only
    // previously-surplus source of divergence — no 358 load). Legacy
    // q_bsync_pair loads via LDC (not LDCU) — presence alone suffices.
    let has358 = feat.cbank358_dreg.is_some() || feat.cbank_lane.is_some();
    // ...but paths without a fresh mk35 scan (gold manifest) keep the
    // previous behavior (q_bsync_pair: clane fallback in mk15b).
    let legacy_emit = feat.param_load_dreg.is_empty();
    if has358 || legacy_emit {
        ev.push((clane, 10, Ev::Cbank));
    }
    // mk14.3: with LDGSTS the smem record precedes cbank (gold p_ldgsts: smem@[3]
    // before cbank@[4]); without LDGSTS: after (p_lds/p_sts2 exact — tier 11).
    // mk30: the 010b060a smem-anchor record at EVERY S2UR CgaCtaId lane
    // (mk15 note generalized; gold consistent: p_ldsm 2x on 2 S2UR etc.).
    // Supersedes legacy-clane when s2ur_cga is non-empty; legacy as before otherwise.
    // mk46: the 010b060a family = geo anchors (S2UR-CTAID.*/CgaCtaId/SWINHI +
    // LDCU of the driver's constant windows; sm_100 corpus 17674/17674 EXACT multiset
    // (class,role,dst), order == lane order). A non-empty geo set
    // retires the legacy smem record (corpus: records == exactly the geo multiset).
    let geo_nonempty = !feat.geo_rec.is_empty();
    let smem_via_s2ur = geo_nonempty || !feat.s2ur_cga.is_empty();
    if geo_nonempty {
        for (k, &(l, _)) in feat.geo_rec.iter().enumerate() {
            ev.push((l, 20, Ev::GeoRec(k)));
        }
    } else if !feat.s2ur_cga.is_empty() {
        for (k, &(l, _g, _d)) in feat.s2ur_cga.iter().enumerate() {
            ev.push((l, 20, Ev::SmemCga(k)));
        }
    } else {
        let smem_tier = if feat.n_ldgsts > 0 { 9 } else { 11 };
        if feat.smem_static {
            ev.push((clane, smem_tier, Ev::Smem));
        } else if feat.smem_atoms_only && feat.s2ur_first_lane < u32::MAX {
            // mk15: smem record hosted at the first S2UR lane (gold p_atoms).
            ev.push((feat.s2ur_first_lane, 20, Ev::Smem));
        }
    }
    if feat.diverge_region {
        // mk62: the 51010109 record PER BSSY.RECONVERGENT region close
        // (corpus: +2001 kernels TLV-exact vs the single path; included
        // are ONLY RECONVERGENT regions; plain flavor = dialect of the old
        // producers — see SM103A_MK62_SHIFT09.md). Payload dw[12:16]=2*b.
        // Without the scan (region09=None) the legacy single record stays.
        match &feat.region09 {
            Some(regs) if !regs.is_empty() => {
                for (k, &(l, _b)) in regs.iter().enumerate() {
                    ev.push((l, 12, Ev::ShiftAt(k)));
                }
            }
            _ => {
                // mk30b: region record at the BSYNC close lane (not at
                // cbank) — gold sw*/p_ldsm: indistinguishable; b_bulk_cp adjudicates.
                let region_lane = feat
                    .bsync_close
                    .first()
                    .copied()
                    .unwrap_or(clane);
                ev.push((region_lane, 12, Ev::ShiftAt(usize::MAX)));
            }
        }
        // mk15 (2026-08-07): reintroduced the 010b060a smem record right after the
        // divergent-region 51010109 record — only when the kernel has static smem.
        // Lab: p_ldsm + b_bulk_cp (1 pin -> exactly 1 dup, bytes identical
        // to the base smem record); sw* (BSSY, no smem): no dup.
        // mk30b: on the per-S2UR path the dup is REDUNDANT (p_ldsm/b_bulk_cp have
        // 2 S2UR = 2 smem records counting the original mk15 dup).
        if feat.smem_static && !smem_via_s2ur {
            ev.push((clane, 13, Ev::Smem));
        }
    }
    for (k, &l) in feat.s2r_lanes.iter().enumerate() {
        ev.push((l, 20, Ev::Anchor(k)));
    }
    // mk56: LDC geo anchors — same tier 20, lane = the LDC instruction lane.
    for (k, &(l, _, _, _)) in feat.ldcgeo.iter().enumerate() {
        ev.push((l, 20, Ev::AnchorGeo(k)));
    }
    for (i, &pos) in feat.bar_pos.iter().enumerate() {
        ev.push((pos, 20, Ev::Bar(i)));
    }
    for (i, &pos) in feat.stg_pos.iter().enumerate() {
        ev.push((pos, 20, Ev::Stg(i)));
    }
    for (i, &pos) in feat.elect_pos.iter().enumerate() {
        ev.push((pos, 20, Ev::Elect(i)));
    }
    for (i, xl) in feat.xor_lanes.iter().enumerate() {
        let _ = xl;
        ev.push((feat.xor_lanes[i].0, 20, Ev::Xor(i)));
    }
    for (i, xr) in feat.xor_reg_lanes.iter().enumerate() {
        let _ = xr;
        ev.push((feat.xor_reg_lanes[i].0, 20, Ev::XorReg(i)));
    }
    for (i, &(lane, _, _)) in feat.redux.iter().enumerate() {
        ev.push((lane, 20, Ev::Redux(i)));
    }
    for &pos in &feat.isetp_ur {
        ev.push((pos, 20, Ev::IsetpUr));
    }
    // mk41: an ISETP(non-EX)+ISETP.EX pair -> ONE mini on the HEAD lane.
    for &(hl, cls) in &feat.xsetp_pairs {
        ev.push((hl, 20, Ev::XsetpPair(cls)));
    }
    // mk52: UISETP minis (order from minis — stable for (class,4014) pairs).
    for &(l, k) in &feat.usetp_minis {
        ev.push((l, 20, Ev::UsetpMini(k)));
    }
    for &l in &feat.ulea_upco {
        ev.push((l, 20, Ev::UleaUpco));
    }
    // mk14: __syncwarp ghost (01476c0a record) — the ghost-NOP lane.
    for &pos in &feat.syncwarp {
        ev.push((pos, 21, Ev::Syncwarp));
    }
    // mk14: atomic records in the lanes of their own instructions (was: trailing append).
    for (i, a) in feat.atoms.iter().enumerate() {
        // mk30b: ATOMS with [URx+imm] handled by AtomSmem (not generic).
        if feat.atom_smem.iter().any(|&(l, _, _)| l == a.0) {
            continue;
        }
        if a.1 != crate::mercury::MERC_ATOM_CLS_RED {
            ev.push((a.0, 20, Ev::Atom(i)));
        }
    }
    // mk14.3: LDGSTS pinned-blob + wait-event + LDSM mini.
    // mk53: full blob engine (lane per LDGSTS desc-form; legacy pin only
    // when the engine is empty).
    // order key = the pin host (killpad) when pinned, else the blob lane —
    // otherwise the 0123400a wait would slip between pin and blob (b_cpasync).
    for (i2, x2) in feat.ldgsts2.iter().enumerate() {
        ev.push((x2.pin_host.unwrap_or(x2.lane), 20, Ev::Ldgsts2(i2)));
    }
    // mk55: multi-wait 0123400a per DEPBAR.SB0 (corpus rule c2/c3:
    // 2619/2619 EXACT; SB5 carries no record). Only on the blob path —
    // legacy single-wait (mk14.3) handles kernels without desc forms.
    for (w2, (wl2, _imm)) in feat.ldgsts2_waits.iter().enumerate() {
        ev.push((*wl2, 20, Ev::Ldgsts2Wait(w2)));
    }
    if feat.ldgsts2.is_empty() {
        if let Some((pl, _, _)) = feat.ldgsts_pin {
            ev.push((pl, 20, Ev::LdgstsPin));
        }
        if let Some((wl, _)) = feat.ldgsts_wait {
            ev.push((wl, 20, Ev::LdgstsWait));
        }
    }
    for &ll in &feat.ldsm_lanes {
        ev.push((ll, 20, Ev::LdsmMini));
    }
    for &pos in &feat.acqbulk_pos {
        ev.push((pos, 20, Ev::AcqBulk));
    }
    for (k, &(pos, _, _)) in feat.cctl_rec.iter().enumerate() {
        ev.push((pos, 20, Ev::Cctl(k)));
    }
    for (k, &pos) in feat.cctl_rml2_pos.iter().enumerate() {
        ev.push((pos, 20, Ev::CctlRml2(k)));
    }
    for &pos in &feat.pad_pos {
        ev.push((pos, 20, Ev::Pad));
    }
    for &pos in &feat.lop3_pdest {
        ev.push((pos, 20, Ev::Lop3P));
    }
    for (i, m) in feat.mma_lanes.iter().enumerate() {
        ev.push((m.0, 20, Ev::Mma(i.min(255))));
    }
    for (i, m) in feat.f64_lanes.iter().enumerate() {
        ev.push((m.0, 20, Ev::F64i(i)));
    }
    // mk51: DFMA-imm 020d1c0e/020d1a0e records — tier 20, stream
    // lane-ascending (corpus emulator c10: 18932/18932 byte-exact).
    for (i, m) in feat.dfmaim.iter().enumerate() {
        ev.push((m.0, 20, Ev::DfmaImm(i)));
    }
    // mk30: b_* families (SYNCS/TMA/minis) — everything in its class lane,
    // tier 20-21 (order as in nvcc's final stream).
    if !smem_via_s2ur {
    } else {
        // (SmemCga records inserted above)
    }
    for (k, _) in feat.mc_d1.iter().enumerate() {
        ev.push((feat.mc_d1[k].0, 20, Ev::McD1(k)));
    }
    for (k, _) in feat.mc_exch.iter().enumerate() {
        ev.push((feat.mc_exch[k].0, 20, Ev::McExch(k)));
    }
    for (k, _) in feat.mc_arrive.iter().enumerate() {
        ev.push((feat.mc_arrive[k].0, 20, Ev::McArrive(k)));
    }
    for (k, _) in feat.mc_phase.iter().enumerate() {
        ev.push((feat.mc_phase[k], 20, Ev::McPhase(k)));
    }
    for (k, _) in feat.mc_voteu_all.iter().enumerate() {
        ev.push((feat.mc_voteu_all[k], 20, Ev::McMiniVoteu(k)));
    }
    // mk30b adjustment: 414c minis ONLY on VOTEU.ALL (m_init/b_mbarrier:
    // 2 VOTEU -> 2 minis; the earlier USHF-fin rule is an artifact
    // of the mk26 capture zip drift). The USHF-fin bit is still cleared.
    for (k, _) in feat.mc_lea18.iter().enumerate() {
        ev.push((feat.mc_lea18[k], 20, Ev::McMiniLea(k)));
    }
    for (k, _) in feat.ws_minis.iter().enumerate() {
        ev.push((feat.ws_minis[k].0, 20, Ev::McMiniWs(k)));
    }
    // mk65: reg-form WARPSYNC (0x78 site / 0x70 non-site).
    for (k, _) in feat.wsreg_minis.iter().enumerate() {
        ev.push((feat.wsreg_minis[k].0, 20, Ev::McMiniWsReg(k)));
    }
    for (k, _) in feat.uvcount.iter().enumerate() {
        ev.push((feat.uvcount[k], 20, Ev::McMiniUvirt(k)));
    }
    for (k, _) in feat.umov_rr.iter().enumerate() {
        ev.push((feat.umov_rr[k], 20, Ev::McMiniUmovRR(k)));
    }
    for (k, _) in feat.ublkcp.iter().enumerate() {
        ev.push((feat.ublkcp[k], 20, Ev::McUblkcp(k)));
    }
    // mk40: store matrix (ST.E/STL) + corpus mini dictionary.
    for (k, _) in feat.store2.iter().enumerate() {
        ev.push((feat.store2[k].0, 20, Ev::Store2(k)));
    }
    for (k, _) in feat.mini2.iter().enumerate() {
        ev.push((feat.mini2[k].0, 20, Ev::Mini2(k)));
    }
    // mk42: edge LD-desc (tier 20, lane-sorted; edge3 corpus: stream
    // order == ascending addresses, 1721/1721 kernels).
    for (k, _) in feat.edge_ld.iter().enumerate() {
        ev.push((feat.edge_ld[k].0, 20, Ev::EdgeLd(k)));
    }
    // mk50: edge LDG-desc in annotated_ptr kernels (tier 20, lane-ascending —
    // mk50/c8b corpus: stream order == ascending addresses, 72/72).
    for (k, _) in feat.edge_ldg.iter().enumerate() {
        ev.push((feat.edge_ldg[k].0, 20, Ev::EdgeLdg(k)));
    }
    // mk44: generic 0110060a records (subsume the legacy A/B/C trio —
    // same bytes); tier 20 as before.
    for (k, _) in feat.plop3_rec.iter().enumerate() {
        ev.push((feat.plop3_rec[k].0, 20, Ev::McPlop3Rec(k)));
    }
    // mk54: 0210* records (PLOP3-UP / UPLOP3 / DSETP-imm); tier 20.
    for (k, _) in feat.plop3u_rec.iter().enumerate() {
        ev.push((feat.plop3u_rec[k].0, 20, Ev::McPlop3uRec(k)));
    }
    for (k, _) in feat.uplop3_rec.iter().enumerate() {
        ev.push((feat.uplop3_rec[k].0, 20, Ev::McUplop3Rec(k)));
    }
    for (k, _) in feat.dsetpimm_rec.iter().enumerate() {
        ev.push((feat.dsetpimm_rec[k].0, 20, Ev::McDsetpImmRec(k)));
    }
    // mk45: 010b0c0a records (CS2R SRZ); tier 20 like PLOP3.
    for (k, _) in feat.cs2r_rec.iter().enumerate() {
        ev.push((feat.cs2r_rec[k].0, 20, Ev::McCs2rRec(k)));
    }
    // mk47: 012b{00|04}0a records (LOP3 NOT-MOV LUT=0x33); tier 20 like mk44/45.
    for (k, _) in feat.lop3not_rec.iter().enumerate() {
        ev.push((feat.lop3not_rec[k].0, 20, Ev::McLop3NotRec(k)));
    }
    // mk58: 012b080a records (ULOP3 NOT-MOV); tier 20 like mk47.
    for (k, _) in feat.ulop3not_rec.iter().enumerate() {
        ev.push((feat.ulop3not_rec[k].0, 20, Ev::McUlop3NotRec(k)));
    }
    for (k, _) in feat.ulop3xor_rec.iter().enumerate() {
        ev.push((feat.ulop3xor_rec[k].0, 20, Ev::McUlop3XorRec(k)));
    }
    // mk72: 01290804 records (LOP3 xor R,R,UR) — tier 20 like mk71.
    for (k, _) in feat.lop3xorur_rec.iter().enumerate() {
        ev.push((feat.lop3xorur_rec[k].0, 20, Ev::McLop3XorUrRec(k)));
    }
    // mk59: d10102-47 records per WC site (NOP region); tier 20, WC lane.
    for (k, _) in feat.d1wc47.iter().enumerate() {
        ev.push((feat.d1wc47[k].0, 20, Ev::McD1Wc47(k)));
    }
    // mk60: 0132100a records (redux2); tier 20, REDUX/CREDUX lane.
    for (k, _) in feat.redux2.iter().enumerate() {
        ev.push((feat.redux2[k].0, 20, Ev::Redux2(k)));
    }
    // mk48: 024d*32 records (REDG); tier 20 like Ev::Atom/mk44-47.
        for (k, _) in feat.redg2_rec.iter().enumerate() {
        ev.push((feat.redg2_rec[k].0, 20, Ev::McRedg2(k)));
    }
    // mk49: 024e*32 records (ATOM family); tier 20 like mk48.
    for (k, _) in feat.atomg2_rec.iter().enumerate() {
        ev.push((feat.atomg2_rec[k].0, 20, Ev::McAtomg2(k)));
    }
    // mk30b: UTCA pins + ATOMS with imm [UR+off] also on the laned path
    // (b_tcgen05; mk27 did this for zero-param mkvmem).
    for (k, _) in feat.utca.iter().enumerate() {
        ev.push((feat.utca[k].0, 4, Ev::Utca(k)));
    }
    for (k, _) in feat.atom_smem.iter().enumerate() {
        ev.push((feat.atom_smem[k].0, 5, Ev::AtomSmem(k)));
    }
    ev.sort_by_key(|&(lane, tier, _)| (lane, tier));
    let mut utca_fns_seen = 0usize;
    // anchor payload (as in cflow_rec legacy)
    // mk13: b13=0x02 fixed; b12 = enum of the SR read by S2R per anchor
    // (supersedes the cf[12]=0 hack for atom/mma — convergent with LANEID=0).
    let anchor_base = {
        let mut cf = REC_EXTRA_EXIT;
        let v: u32 = (feat.anchor_f4 << 6) | 1;
        cf[10] = (v & 0xff) as u8;
        cf[11] = (v >> 8) as u8;
        cf
    };
    let tlv_trace = std::env::var_os("CUBIT_TLV_TRACE").is_some();
    for (tl_lane, tl_tier, kind) in ev {
        let tl_before = out.len();
        match kind {
            Ev::Desc(j) => out.extend_from_slice(&mk10c_rec_desc(feat.param_loads[j], roles[j])),
            Ev::Cbank => {
                // mk30b: family gates (b_*); default (03,01) / (83,01).
                // utca -> (83,02); EXCH -> (03, b11=2 when cbank-early);
                // ARRIVE-only -> (03,01); PHASECHK -> (83,01).
                let base = if !feat.utca.is_empty() {
                    let mut r = REC_CBANK_SMEM;
                    r[11] = 0x02;
                    r
                } else if !feat.mc_exch.is_empty() {
                    let mut r = REC_CBANK;
                    if feat.cbank_lane.map(|l| l <= 8).unwrap_or(false) {
                        r[11] = 0x02;
                    }
                    r
                } else if !feat.mc_arrive.is_empty() {
                    REC_CBANK
                } else if !feat.mc_phase.is_empty() {
                    REC_CBANK_SMEM
                } else if !feat.has_ldcu {
                    REC_CBANK_LDC
                } else if feat.smem_static || feat.cbank83_cas {
                    REC_CBANK_SMEM
                } else {
                    REC_CBANK
                };
                // mk35: (b10,b11) = (dst358 << 6) | 3 when the c[0x358] load
                // register is known (k_atom UR4->03 01; at_and/min UR6->83 01).
                let mut base = base;
                if let Some(d) = feat.cbank358_dreg {
                    if crate::elf_builder::feature_region_override_is_default(&base) {
                        let g: u16 = ((d as u16) << 6) | 3;
                        base[10] = (g & 0xff) as u8;
                        base[11] = (g >> 8) as u8;
                    }
                }
                out.extend_from_slice(&base);
            }
            Ev::Smem => out.extend_from_slice(&REC_SMEM),
            Ev::ShiftRegion => out.extend_from_slice(&REC_SHIFT_REGION),
            Ev::Anchor(k) => {
                let mut cf = anchor_base;
                // mk41: b4 = full predicate code of the S2R lane (corpus: @!Pn -> n<<3|1).
                if let Some(&g) = feat.s2r_guard.get(k) {
                    cf[4] = g;
                }
                cf[12] = feat.s2r_sr.get(k).copied().unwrap_or(1);
                // mk17a: f4 = R-dest number of this anchor's S2R (mk20: 90/90);
                // supersedes the gated anchor_base when meta carries the scan.
                if let Some(&rd) = feat.s2r_dest.get(k) {
                    let v: u32 = (rd << 6) | 1;
                    cf[10] = (v & 0xff) as u8;
                    cf[11] = (v >> 8) as u8;
                }
                out.extend_from_slice(&cf);
            }
            Ev::AnchorGeo(k) => {
                // mk56: b13=04 (geometry class of the c[0x0][0x360..78] window);
                // b12 = geometry, payload = (dest<<6)|1, b4 = guard.
                let (_, d, b12, g) = feat.ldcgeo[k];
                let mut cf = anchor_base;
                cf[4] = g;
                let v: u32 = (d << 6) | 1;
                cf[10] = (v & 0xff) as u8;
                cf[11] = (v >> 8) as u8;
                cf[12] = b12;
                cf[13] = 0x04;
                out.extend_from_slice(&cf);
            }
            Ev::Bar(i) => {
                let mut br = *bar_rec;
                // mk35: b4 = per-lane guard (1=@P->00, 2=@!P->01; 0=f8);
                // nvcc bar_if2 (@P0 BAR -> 00) vs legacy bar_pred-global.
                // mk41: full predicate code (0xf8 = none, Pn<<3|neg...).
                if let Some(&g) = feat.bar_guard.get(i) {
                    br[4] = g;
                }
                if let Some(&(id, cnt)) = feat.bar_args.get(i) {
                    if id != 0 || cnt != 0 {
                        // mk13: named barrier: b11=id, b14=cnt (b12=01 fixed;
                        // gold p_namedbar: bar.sync 1,32 -> b11=01 b14=0x20).
                        br[11] = id as u8;
                        br[14] = cnt as u8;
                    }
                }
                out.extend_from_slice(&br);
            }
            // mk30b: the subpool-slot model b_wmma/b_cpasync COUNTER-VERIFIED
            // by k_mma (identical shape -> nvcc wants s=1 there, 0 here).
            // STG slot is region/dialect-dependent — go back to the gdb oracle.
            Ev::Stg(i) => {
                if !stg_skip(feat, i) {
                    out.extend_from_slice(&rec_stg(feat, i, None));
                }
            }
            Ev::Elect(_) => out.extend_from_slice(&[0x41, 0x64, 0x00, 0x0a]),
            Ev::Xor(i) => {
                let xl = feat.xor_lanes[i];
                out.extend_from_slice(&rec_xor(xl.1, xl.2, xl.3, xl.4));
            }
            Ev::XorReg(i) => {
                let xr = feat.xor_reg_lanes[i];
                out.extend_from_slice(&rec_xor_reg(xr.1, xr.2, xr.3, xr.4));
            }
            Ev::AcqBulk => out.extend_from_slice(&REC_ACQBULK),
            Ev::Cctl(k) => {
                let (_l, b1, b8) = feat.cctl_rec.get(k).copied().unwrap_or((0, 0x02, 0x0c));
                out.extend_from_slice(&rec_cctl_v(b1, b8));
            }
            Ev::CctlRml2(_) => out.extend_from_slice(&[0x41, 0x0e, 0x02, 0x0c]),
            Ev::Pad => out.extend_from_slice(&crate::mercury::MERC_LANE_PAD),
            Ev::Lop3P => out.extend_from_slice(&crate::mercury::MERC_LOP3_PWRITE_MINI),
            Ev::Syncwarp => out.extend_from_slice(&crate::mercury::MERC_SYNCWARP_GHOST),
            Ev::LdgstsPin => {
                let (_, d, sr) = feat.ldgsts_pin.unwrap_or((0, 255, 255));
                let mut blob = crate::mercury::build_ldgsts_blob(d, sr);
                if feat.ldgsts_b128 {
                    // mk30b: LDGSTS.BYPASS.E.128 (cp.async 16B): b8=0x20
                    // (instead of 0x24), b10=0x10. Measured: b_cpasync.
                    blob[8] = 0x20;
                    blob[10] = 0x10;
                }
                out.extend_from_slice(&blob);
            }
            Ev::LdgstsWait => {
                let (_l, imm) = feat.ldgsts_wait.unwrap_or((0, 0));
                out.extend_from_slice(&crate::mercury::build_ldgsts2_wait(imm));
            }
            // mk53: 51 02 marker (when pinned) + 32B blob.
            Ev::Ldgsts2(i2) => {
                let x = &feat.ldgsts2[i2];
                if x.pin {
                    out.extend_from_slice(&[0x51, 0x02]);
                }
                out.extend_from_slice(&crate::mercury::build_ldgsts2_blob(
                    x,
                    feat.ldgsts2.len() == 1,
                ));
            }
            Ev::Ldgsts2Wait(w2) => {
                let (_l2, imm2) = feat.ldgsts2_waits[w2];
                out.extend_from_slice(&crate::mercury::build_ldgsts2_wait(imm2));
            }
            Ev::LdsmMini => out.extend_from_slice(&crate::mercury::MERC_LDSM_MINI),
            Ev::Atom(i) => {
                let a = feat.atoms[i];
                let gb4 = match a.2 { 1 => 0x00, 2 => 0x01, _ => 0xf8 };
                out.extend_from_slice(&crate::mercury::build_atom_rec(
                    a.1, gb4, a.7, a.3, a.4, a.5, a.6,
                ));
            }
            Ev::Redux(i) => {
                // gold p_redux lane10: 0132 100a f8 00 4d 00 00 00 81 01 ...
                // mk35: b6=4d typed REDUX; b6=51,b13=01 CREDUX (at_min);
                // [10:12] = (dstUR<<6)|1 (p_redux UR6 -> 01 81; at_min
                // CREDUX.MIN.S32 UR5 -> 01 41).
                let (lane, kind, dreg) = feat.redux[i];
                let _ = lane;
                let b6: u8 = if kind == 1 { 0x51 } else { 0x4d };
                let b13: u8 = if kind == 1 { 0x01 } else { 0x00 };
                let g: u16 = (((if dreg==255 {6} else {dreg}) as u16) << 6) | 1;
                out.extend_from_slice(&[
                    0x01, 0x32, 0x10, 0x0a, 0xf8, 0x00, b6, 0x00,
                    0x00, 0x00, (g & 0xff) as u8, (g >> 8) as u8, 0x00, b13, 0x00, 0x00,
                ]);
            }
            Ev::IsetpUr => out.extend_from_slice(
                // mk35 (g5b bar_if2 n05): ISETP.NE with a UR operand, without .EX
                // -> mini, the occupied lane gets no bit; 02103214 class flag0.
                &[0x42, 0x10, 0x32, 0x14],
            ),
            // mk41: XSETP-pair mini tags by the head/pair operands
            // (sm_100a and sm_103a labs identical — era-invariant).
            Ev::XsetpPair(0) => out.extend_from_slice(&[0x42, 0x10, 0x2e, 0x14]),
            Ev::XsetpPair(1) => out.extend_from_slice(&[0x42, 0x10, 0x30, 0x06]),
            Ev::XsetpPair(2) => out.extend_from_slice(&[0x42, 0x10, 0x32, 0x14]),
            Ev::XsetpPair(_) => out.extend_from_slice(&[0x42, 0x10, 0x2e, 0x14]),
            // mk52
            Ev::UsetpMini(1) => out.extend_from_slice(&[0x42, 0x10, 0x34, 0x06]),
            Ev::UsetpMini(2) => out.extend_from_slice(&[0x42, 0x10, 0x40, 0x14]),
            Ev::UsetpMini(3) => out.extend_from_slice(&[0x42, 0x10, 0x3e, 0x06]),
            Ev::UsetpMini(_) => out.extend_from_slice(&[0x42, 0x10, 0x36, 0x14]),
            Ev::UleaUpco => out.extend_from_slice(&[0x42, 0x25, 0x42, 0x14]),
            Ev::Mma(i) => {
                let m = feat.mma_lanes[i];
                if crate::mercury::merc_mma_is_mini(m.1) {
                    out.extend_from_slice(&crate::mercury::MERC_MMA_MINI_SAT);
                } else {
                    out.extend_from_slice(&crate::mercury::build_mma_rec(
                        m.1, m.2, m.3, m.4, m.5, m.6,
                    ));
                }
            }
            Ev::F64i(i) => {
                let m = feat.f64_lanes[i];
                out.extend_from_slice(&crate::mercury::build_f64imm_rec(
                    m.1, m.2, m.3, m.4, m.5, m.6,
                ));
            }
            Ev::DfmaImm(i) => {
                let m = feat.dfmaim[i];
                out.extend_from_slice(&crate::mercury::build_dfmaimm_rec(
                    m.1 == 1, m.2, m.3, m.4, m.5, m.6, m.7,
                ));
            }
            // mk30: rodziny b_*
            Ev::GeoRec(k) => {
                let mut r = feat.geo_rec[k].1;
                // mk30-bulk1 carve-out: the first non-predicated CgaCtaId anchor
                // with dst==5 under BSSY and mbarrier-EXCH -> (b10,b11)=(01,02)
                // (gold bulk1; p_ldsm without EXCH stays generic (41,01)).
                let dst = ((r[10] as u16) | ((r[11] as u16) << 8)) >> 6;
                if r[13] == 2 && r[12] == 0x2c
                    && r[4] == 0xfa
                    && dst == 5
                    && feat.geo_rec[..k]
                        .iter()
                        .all(|(_, g)| !(g[13] == 2 && g[12] == 0x2c))
                    && !feat.bsync_close.is_empty()
                    && !(feat.mc_exch.is_empty() && feat.mc_arrive.is_empty()
                        && feat.mc_phase.is_empty())
                {
                    r[10] = 0x01;
                    r[11] = 0x02;
                }
                out.extend_from_slice(&r);
            }
            Ev::SmemCga(k) => {
                let (_l, pred, dst) = feat.s2ur_cga[k];
                let mut r = REC_SMEM;
                if pred {
                    // predicated variant (m_init/b_mbarrier): b4=03, b10=c1
                    r[4] = 0x03;
                    r[10] = 0xc1;
                } else if k == 0 && dst == 5
                    && !feat.bsync_close.is_empty()
                    && !(feat.mc_exch.is_empty() && feat.mc_arrive.is_empty()
                        && feat.mc_phase.is_empty())
                {
                    // first-window variant ONLY in the mbarrier-EXCH family
                    // (bulk1/b_bulk_cp); p_ldsm has BSSY+BSYNC but b10 stays
                    // 0x41 (zgold test p_ldsm = (41,01)).
                    r[10] = 0x01;
                    r[11] = 0x02;
                } else if dst != 5 {
                    // mk41: role grid = (dstUR<<6)|1 (sm_100 corpus; the 0x41,01
                    // default is exactly the dst=5 case — unchanged there).
                    let v: u16 = ((dst as u16) << 6) | 1;
                    r[10] = (v & 0xff) as u8;
                    r[11] = (v >> 8) as u8;
                }
                out.extend_from_slice(&r);
            }
            Ev::McD1(k) => {
                let (_l, g) = feat.mc_d1[k];
                out.extend_from_slice(&crate::mercury::merc_mbar_d1_blob(g));
            }
            Ev::McExch(k) => {
                let (_l, g, addr, val) = feat.mc_exch[k];
                out.extend_from_slice(&crate::mercury::merc_exch_rec(
                    g, feat.cflow_bssy, addr, val,
                ));
            }
            Ev::McArrive(k) => {
                let (_l, b4) = feat.mc_arrive[k];
                out.extend_from_slice(&crate::mercury::merc_arrive_rec(b4));
            }
            Ev::McPhase(_k) => {
                out.extend_from_slice(&crate::mercury::merc_phasechk_rec());
            }
            Ev::McMiniVoteu(_) | Ev::McMiniUshf(_) => {
                out.extend_from_slice(&crate::mercury::MERC_MINI_VOTEU);
            }
            Ev::McMiniLea(_) => out.extend_from_slice(&crate::mercury::MERC_MINI_LEA18),
            Ev::McMiniWs(k) => {
                let (_l, b2) = feat.ws_minis[k];
                out.extend_from_slice(if b2 == 0x6e {
                    &crate::mercury::MERC_MINI_WS6E
                } else {
                    &crate::mercury::MERC_MINI_WS76
                });
            }
            Ev::McMiniWsReg(k) => {
                let (_l, b2) = feat.wsreg_minis[k];
                out.extend_from_slice(if b2 == 0x78 {
                    &crate::mercury::MERC_MINI_WS78
                } else {
                    &crate::mercury::MERC_MINI_WS70
                });
            }
            Ev::McMiniUvirt(_) => out.extend_from_slice(&crate::mercury::MERC_MINI_UVIRT),
            Ev::McMiniUmovRR(_) => out.extend_from_slice(&crate::mercury::MERC_MINI_UMOV_RR),
            Ev::McUblkcp(_) => out.extend_from_slice(&crate::mercury::MERC_UBLKCP),
            Ev::McPlop3Rec(k) => out.extend_from_slice(&feat.plop3_rec[k].1),
            Ev::McPlop3uRec(k) => out.extend_from_slice(&feat.plop3u_rec[k].1),
            Ev::McUplop3Rec(k) => out.extend_from_slice(&feat.uplop3_rec[k].1),
            Ev::McDsetpImmRec(k) => out.extend_from_slice(&feat.dsetpimm_rec[k].1),
            Ev::McCs2rRec(k) => out.extend_from_slice(&feat.cs2r_rec[k].1),
            Ev::McLop3NotRec(k) => out.extend_from_slice(&feat.lop3not_rec[k].1),
            Ev::McUlop3NotRec(k) => out.extend_from_slice(&feat.ulop3not_rec[k].1),
            Ev::McUlop3XorRec(k) => out.extend_from_slice(&feat.ulop3xor_rec[k].1),
            Ev::McLop3XorUrRec(k) => out.extend_from_slice(&feat.lop3xorur_rec[k].1),
            // mk59: d10102-47 with the real mask reg (WC-site lane).
            Ev::McD1Wc47(k) => {
                out.extend_from_slice(&crate::mercury::merc_d1wc47_record(feat.d1wc47[k].1))
            }
            Ev::Redux2(k) => out.extend_from_slice(&feat.redux2[k].1),
            Ev::McRedg2(k) => out.extend_from_slice(&feat.redg2_rec[k].1),
            Ev::McAtomg2(k) => out.extend_from_slice(&feat.atomg2_rec[k].1),
            Ev::ShiftAt(k) => {
                let b = if k == usize::MAX {
                    0u8
                } else {
                    feat.region09.as_ref().map(|v| v[k].1).unwrap_or(0)
                };
                out.extend_from_slice(&crate::mercury::merc_region09_record(b));
            }
            Ev::Store2(k) => out.extend_from_slice(&rec_store2(feat.store2[k])),
            Ev::Mini2(k) => out.extend_from_slice(&feat.mini2[k].1.to_le_bytes()),
            Ev::EdgeLd(k) => out.extend_from_slice(&rec_edge32(feat.edge_ld[k], feat.edge_v)),
            Ev::EdgeLdg(k) => out.extend_from_slice(&rec_edge1e32(feat.edge_ldg[k])),
            Ev::Utca(k) => {
                match feat.utca[k].1 {
                    0 => {
                        // mk27 rule: first FNS b17=0x02, later ones 0x01.
                        let mut rc = REC_UTCA_FNS;
                        rc[17] = if utca_fns_seen == 0 { 0x02 } else { 0x01 };
                        utca_fns_seen += 1;
                        out.extend_from_slice(&rc);
                    }
                    1 => out.extend_from_slice(&REC_MINI_UTCA_AND),
                    _ => {}
                }
            }
            Ev::AtomSmem(k) => {
                let (_l, imm, op) = feat.atom_smem[k];
                let mut rc = if op == 1 {
                    REC_ATOMS_SMEM_AND
                } else {
                    REC_ATOMS_SMEM_OR
                };
                rc[28..32].copy_from_slice(&imm.to_le_bytes());
                out.extend_from_slice(&rc);
            }
        }
        if tlv_trace {
            let rec = &out[tl_before..];
            let tag: String = rec.iter().take(4).map(|b| format!("{b:02x}")).collect();
            eprintln!("TLVTRACE lane={tl_lane} tier={tl_tier} tag={tag} n={}", rec.len());
        }
    }
    // mk15b/mk59-legacy: d1-34B records after plain-BSSY collective blocks
    // ONLY when the path had no text scan (gold q_bsync_pair x2).
    if !feat.d1wc47_scanned {
        for _ in 0..feat.d1wc47_legacy {
            out.extend_from_slice(&crate::mercury::merc_d1wc47_record(0));
        }
    }
    // Legacy ATOM class: after the stream only when per-lane metadata
    // is absent (mk14). Non-RED classes are already emitted in-lane (Ev::Atom); RED stays here.
    if feat.atoms.is_empty() {
        // mk48: REDG lanes with their own records (redg2_rec) do NOT get
        // the legacy trailing REC_ATOM (k_atom/v_atom: a doublet after the mk48 fix).
        let covered = feat.redg2_rec.len() as u32 + feat.atomg2_rec.len() as u32;
        // BUG-055: REDG.EL plain-range lanes are recordless at nvcc level;
        // they must not trigger placeholder backfill either (new-glyph text
        // leaves the legacy tuple scan empty, reaching this name-count
        // branch — era/v2 tuple paths never subtract and stay byte-stable).
        let suppressed = feat.redg2_suppressed.len() as u32;
        for _ in 0..feat
            .n_atom
            .saturating_sub(covered + suppressed) {
            out.extend_from_slice(&REC_ATOM);
        }
    } else {
        for a in &feat.atoms {
            if a.1 == crate::mercury::MERC_ATOM_CLS_RED {
                out.extend_from_slice(&REC_ATOM);
            }
        }
    }
}

/// mk27: zero-param positional path (mkvmem: record order follows lanes).
/// PROLOG already written by the caller. No redux/cbank in this scope
/// (the mkvmem 0132 candidate is rejected by the ptxas merger — see mk26 capture).
fn emit_zero_param_positioned(out: &mut Vec<u8>, feat: &MercFeatures) {
    #[derive(Clone, Copy)]
    enum ZE {
        Elect,
        Ghost,
        Ghost76,
        SmemA,
        Utca(usize),
        AtomSmem(usize),
        S2r(usize),
    }
    let mut ev: Vec<(u32, u8, ZE)> = Vec::new();
    for &l in &feat.elect_pos {
        ev.push((l, 1, ZE::Elect));
    }
    for &l in &feat.syncwarp {
        if feat.ghost_mini76.contains(&l) {
            ev.push((l, 2, ZE::Ghost76));
        } else {
            ev.push((l, 2, ZE::Ghost));
        }
    }
    for &l in &feat.s2ur_lanes {
        ev.push((l, 3, ZE::SmemA));
    }
    for (k, _) in feat.utca.iter().enumerate() {
        ev.push((feat.utca[k].0, 4, ZE::Utca(k)));
    }
    for (k, _x) in feat.atom_smem.iter().enumerate() {
        ev.push((feat.atom_smem[k].0, 5, ZE::AtomSmem(k)));
    }
    for (k, &l) in feat.s2r_lanes.iter().enumerate() {
        ev.push((l, 6, ZE::S2r(k)));
    }
    ev.sort_by_key(|&(l, t, _)| (l, t));
    let anchor_base = {
        let mut cf = REC_EXTRA_EXIT;
        let v: u32 = (feat.anchor_f4 << 6) | 1;
        cf[10] = (v & 0xff) as u8;
        cf[11] = (v >> 8) as u8;
        cf
    };
    let mut utca_fns_idx = 0usize;
    for (_, _, k) in &ev {
        match *k {
            ZE::Elect => out.extend_from_slice(&[0x41, 0x64, 0x00, 0x0a]),
            ZE::Ghost => out.extend_from_slice(&crate::mercury::MERC_SYNCWARP_GHOST),
            ZE::Ghost76 => out.extend_from_slice(&REC_MINI_GHOST76),
            ZE::SmemA => out.extend_from_slice(&REC_SMEM),
            ZE::Utca(i) => {
                match feat.utca[i].1 {
                    0 => {
                        let mut rc = REC_UTCA_FNS;
                        rc[17] = if utca_fns_idx == 0 { 0x02 } else { 0x01 };
                        utca_fns_idx += 1;
                        out.extend_from_slice(&rc);
                    }
                    1 => out.extend_from_slice(&REC_MINI_UTCA_AND),
                    _ => {}
                }
            }
            ZE::AtomSmem(i) => {
                let (_, imm, op) = feat.atom_smem[i];
                let mut rc = if op == 1 { REC_ATOMS_SMEM_AND } else { REC_ATOMS_SMEM_OR };
                rc[28..32].copy_from_slice(&imm.to_le_bytes());
                out.extend_from_slice(&rc);
            }
            ZE::S2r(i) => {
                let mut cf = anchor_base;
                if let Some(&d) = feat.s2r_dest.get(i) {
                    let v: u32 = (d << 6) | 1;
                    cf[10] = (v & 0xff) as u8;
                    cf[11] = (v >> 8) as u8;
                }
                if let Some(&sr) = feat.s2r_sr.get(i) {
                    cf[12] = sr;
                }
                out.extend_from_slice(&cf);
            }
        }
    }
    // mk27: mkvmem has a 4th 01476c0a record after all atomics (mk26 i82
    // candidate, before the trailer) when the kernel has internal fns with RET —
    // exact mechanism mk27-open; empirics: 1x per kernel with RET+utca.
    if feat.has_ret_internal && !feat.utca.is_empty() {
        out.extend_from_slice(&crate::mercury::MERC_SYNCWARP_GHOST);
    }
}

fn emit_feature_records(out: &mut Vec<u8>, feat: &MercFeatures) {
    let bar_bytes: [u8; 16] = if feat.bar_pred {
        let mut br = REC_BAR;
        br[4] = 0x01; // BAR pod predykatem/if: payload[0] = 01 (v_barx-era100)
        br
    } else {
        REC_BAR
    };
    let bar_rec = &bar_bytes;
    // BUG-061: the feature scan computes lane-anchored 024d/024e
    // desc-atom records for every REDG/ATOM lane (mk48/mk49), but only the
    // LANED path emits them. Kernels with no param loads take the
    // zero-param-positioned / legacy paths, which have no lane model and
    // drop the records SILENTLY (repro: zero-param sass with desc[UR4] atom
    // and no LDC/LDCU yields capmerc without the 024d record). nvcc golds
    // (sm_103a, zp/zp3 zero-param probes, 2026-08-21) always pair desc-atoms
    // with lane loads, so gold-world never hits this; the loss affects
    // hand-written minimal kernels. The zero-param paths have no
    // gold-derived POSITION rule for these records, so we WARN (visibility),
    // not fail: blindly appending records would diverge from the sealed
    // corpus without an oracle.
    if feat.param_loads.is_empty() && (!feat.redg2_rec.is_empty() || !feat.atomg2_rec.is_empty()) {
        eprintln!(
            "WARN capmerc (BUG-061): {} 024d/024e desc-atom record(s) computed but NOT emitted: no param loads in this kernel (laned path skipped; zero-param/legacy paths have no lane anchors). Driver descriptor patching may mis-apply; validate the cubin through gpucomp/self-check before silicon runs.",
            feat.redg2_rec.len() + feat.atomg2_rec.len()
        );
    }
    out.extend_from_slice(&REC_PROLOG);
    if !feat.param_loads.is_empty() {
        emit_feature_records_laned(out, feat, bar_rec);
        return;
    }
    // mk27: zero-param kernel with positional families (mkvmem: UTCATOMSWS,
    // imm ATOMS, ghosts, ELECT, per-S2UR smem anchors) — scheduled by
    // code lane, like nvcc (final TLV = the candidate-stream subsequence by
    // soff, measured by the mk26 oracle on FUN_004ad1d0).
    if !feat.utca.is_empty() || !feat.atom_smem.is_empty() {
        emit_zero_param_positioned(out, feat);
        return;
    }
    // (mk27 note: the late 4th ghost 01476c0a after lane 49 in mkvmem — emitted
    // on the zero-param-positional path when the kernel has internal fns with RET)
    let cflow_rec = |feat: &MercFeatures| {
        let mut cf = REC_EXTRA_EXIT;
        // mk12 (iter AD, verified on the gold set 70/70): payload =
        // (f4<<6)|1 on bytes [10:11]; f4 = MercFeatures.anchor_f4.
        // known residuals: multi-anchor seriality (c_ld_dyn2, p_atomg/p_atoms),
        // q_tail_call, d_ifelse_ld (pred-merge LDG), k_ldg2 (STG b20 cursor).
        let v: u32 = (feat.anchor_f4 << 6) | 1;
        cf[10] = (v & 0xff) as u8;
        cf[11] = (v >> 8) as u8;
        // atomic or multi-MMA variant: byte[12]=00, else 01 (template 02 in b13).
        if feat.cflow_atom || feat.os_mma_multi {
            cf[12] = 0x00;
        }
        cf
    };
    let smem_mid = feat.smem_static && feat.cflow;
    if feat.cflow && !smem_mid {
        out.extend_from_slice(&cflow_rec(feat));
    }
    let total_params = feat.used_params + feat.used_scalar_params;
    // mk35: nvcc does NOT emit desc/cbank for kernels whose parameters
    // nothing loads (div3/v_scalar/v_gconst: just an LDC envreg + EXIT).
    // The legacy path fabricates records from param metadata — closed for
    // the native sm103 era (no param loads). The sm100 era stays.
    let legacy_fabricate = feat.era_sm100;
    if total_params > 0 && legacy_fabricate {
        // Descs in first-use order of the parameter (mk8/v_* rule):
        // tail-dw bytes [28..32] = 8 * the parameter's signature idx
        // (legacy path WITHOUT param_loads: order in the pi domain = 8B slots;
        // 8B-aligned params => 8*pi == rel, mk19).
        // roles (b10,b11): (83,00)=first-iterated param; (03,01)=later
        // write-first param for n_ptr<=2; (83,01)=write for n_ptr>=3.
        // The [b2/b4] variant follows the slot's load mechanism (fs-lab 2026-08-05):
        // slot via LDCU* => 08 06 + b4=fa; via LDC* => 0e 06 + f8.
        // One desc PER LOAD INSTRUCTION (repeated => multiple descs;
        // LDCU.128 covers two slots => 1 desc (07,02)).
        let order: Vec<u32> = match &feat.param_order {
            Some(o) if !o.is_empty() => o.clone(),
            _ => (0..feat.used_params).collect(),
        };
        let bar0_pre =
            feat.era_sm100 && !feat.smem_static && feat.bar_count > 0 && !feat.bar_pred;
        let mut descs: Vec<[u8; 32]> = Vec::new();
        let atom_async = feat.n_atom > 0;
        // mk11 (k_mma): a slot covered by the neighbor's 128-bit load (pi-1 has
        // width 16 while having no load of its own [width 0, no unif/reg bits])
        // gets no desc of its own — the data arrives via the neighbor's record.
        let covered = |pi: u32| -> bool {
            let i = pi as usize;
            i > 0
                && feat.param_width.get(i).copied().unwrap_or(0) == 0
                && feat.param_width.get(i - 1).copied().unwrap_or(0) == 16
                && ((feat.param_uniform >> pi) & 1) == 0
                && ((feat.param_regpath >> pi) & 1) == 0
        };
        for (j, &pi) in order.iter().enumerate() {
            if covered(pi) {
                continue;
            }
            let w = feat
                .param_width
                .get(pi as usize)
                .copied()
                .unwrap_or(0);
            let w = if w == 0 { 8 } else { w };
            // width ladder -> b6 (fs-lab): 1=>02, 2=>22, 4=>42, 8=>52, 16=>62
            let b6: u8 = match w {
                1 => 0x02,
                2 => 0x22,
                4 => 0x42,
                16 => 0x62,
                _ => 0x52,
            };
            let uniform = (feat.param_uniform >> pi) & 1 == 1;
            let regp = (feat.param_regpath >> pi) & 1 == 1;
            let regp = regp || !uniform; // no path data => register path
            if uniform {
                let mut d = REC_PARAM_DESC;
                d[2] = 0x08;
                d[4] = 0xfa;
                d[6] = b6;
                let (r0, r1) = match w {
                    16 => (0x07, 0x02),
                    4 => (0x81, 0x01),
                    1 | 2 => (0x01, 0x01),
                    _ => {
                        if atom_async {
                            (0x03, 0x02)
                        } else {
                            (0x83, 0x01)
                        }
                    }
                };
                d[10] = r0;
                d[11] = r1;
                d[28..32].copy_from_slice(&(8 * pi).to_le_bytes());
                descs.push(d);
            }
            if regp {
                let mut d = REC_PARAM_DESC;
                let is_write = (feat.param_write >> pi) & 1 == 1;
                let (b10, b11) = if feat.used_params == 1 {
                    (0x83, 0x00)
                } else if is_write {
                    if feat.used_params <= 2 { (0x03, 0x01) } else { (0x83, 0x01) }
                } else if j == 0 {
                    (0x83, 0x00)
                } else {
                    (0x03, 0x01)
                };
                d[6] = b6;
                if b6 != 0x52 {
                    // scalar-ish reg-path (k_stg2: (41,02) przy b6=42)
                    d[10] = 0x41;
                    d[11] = 0x02;
                } else {
                    d[10] = b10;
                    d[11] = b11;
                }
                d[28..32].copy_from_slice(&(8 * pi).to_le_bytes());
                descs.push(d);
            }
        }
        for (j, d) in descs.iter().enumerate() {
            if j == 0 {
                out.extend_from_slice(d);
                // era sm_100: BAR0 stoi PRZED cbank, reszta po STG.
                if bar0_pre {
                    out.extend_from_slice(bar_rec);
                }
                out.extend_from_slice(if feat.smem_static { &REC_CBANK_SMEM } else { &REC_CBANK });
                if feat.smem_static {
                    out.extend_from_slice(&REC_SMEM);
                }
                if smem_mid {
                    out.extend_from_slice(&cflow_rec(feat));
                }
                if feat.diverge_region {
                    out.extend_from_slice(&REC_SHIFT_REGION);
                    // mk15: see the laned path — dup of the smem record after the region.
                    if feat.smem_static {
                        out.extend_from_slice(&REC_SMEM);
                    }
                }
            } else {
                out.extend_from_slice(d);
            }
        }
        if order.is_empty() {
            // zero-param kerneli z bar/smem (dawniej sciezka else)
        }
        for _ in 0..feat.used_scalar_params {
            out.extend_from_slice(&REC_SCALAR_PARAM);
        }
        // Lane wykonawcza: BAR/STG/ATOM w kolejnosci kodu (nvcc pipeline;
        // dowody: d_2seq, v_bar2, k_smem). Gdy pozycje nieznane -> legacy
        // kolejnosc grupowa (bar-y pierwsze).
        let have_pos = feat.bar_pos.len() == feat.bar_count as usize
            && feat.stg_pos.len() == feat.n_stg as usize
            && (feat.n_stg + feat.bar_count) > 0
            && (!feat.bar_pos.is_empty() || !feat.stg_pos.is_empty());
        if have_pos && !bar0_pre {
            #[derive(Clone, Copy, PartialEq, Eq)]
            #[allow(dead_code)]
            enum Ev { Bar, Stg, Atom, Elect, Xor, AcqBulk, Cctl, CctlRml2, Pad, Mma, F64i, DfmaImm }
            const REC_MINI_ELECT: [u8; 4] = [0x41, 0x64, 0x00, 0x0a];
            let mut ev: Vec<(u32, Ev, u32)> = Vec::new();
            for (i, &pos) in feat.bar_pos.iter().enumerate() {
                ev.push((pos, Ev::Bar, i as u32));
            }
            for (i, &pos) in feat.stg_pos.iter().enumerate() {
                ev.push((pos, Ev::Stg, i as u32));
            }
            for (i, &pos) in feat.elect_pos.iter().enumerate() {
                ev.push((pos, Ev::Elect, i as u32));
            }
            for (i, xl) in feat.xor_lanes.iter().enumerate() {
                ev.push((xl.0, Ev::Xor, i as u32));
            }
            for &pos in &feat.acqbulk_pos {
                ev.push((pos, Ev::AcqBulk, 0));
            }
            for (k, &(pos, _, _)) in feat.cctl_rec.iter().enumerate() {
                ev.push((pos, Ev::Cctl, k as u32));
            }
            for &pos in &feat.cctl_rml2_pos {
                ev.push((pos, Ev::CctlRml2, 0));
            }
            for &pos in &feat.pad_pos {
                ev.push((pos, Ev::Pad, 0));
            }
            for (i, m) in feat.mma_lanes.iter().enumerate() {
                ev.push((m.0, Ev::Mma, i as u32));
            }
            for (i, m) in feat.f64_lanes.iter().enumerate() {
                ev.push((m.0, Ev::F64i, i as u32));
            }
            for (i, m) in feat.dfmaim.iter().enumerate() {
                ev.push((m.0, Ev::DfmaImm, i as u32));
            }
            ev.sort_by_key(|&(pos, kind, _)| (pos, match kind {
                Ev::Bar => 1,
                Ev::Elect => 2,
                _ => 0,
            }));
            // spojnosc: sort stabilny utrzymuje kolejnosc rejestracji przy remisie
            for (_, kind, idx) in ev {
                match kind {
                    Ev::Xor => {
                        let xl = feat.xor_lanes[idx as usize];
                        out.extend_from_slice(&rec_xor(xl.1, xl.2, xl.3, xl.4));
                    }
                    Ev::AcqBulk => out.extend_from_slice(&REC_ACQBULK),
                    Ev::Cctl => {
                        let (_l, b1, b8) =
                            feat.cctl_rec.get(idx as usize).copied().unwrap_or((0, 0x02, 0x0c));
                        out.extend_from_slice(&rec_cctl_v(b1, b8));
                    }
                    Ev::CctlRml2 => out.extend_from_slice(&[0x41, 0x0e, 0x02, 0x0c]),
                    Ev::Pad => out.extend_from_slice(&crate::mercury::MERC_LANE_PAD),
                    Ev::Mma => {
                        let m = feat.mma_lanes[idx as usize];
                        if crate::mercury::merc_mma_is_mini(m.1) {
                            out.extend_from_slice(&crate::mercury::MERC_MMA_MINI_SAT);
                        } else {
                            out.extend_from_slice(&crate::mercury::build_mma_rec(
                                m.1, m.2, m.3, m.4, m.5, m.6,
                            ));
                        }
                    }
                    Ev::F64i => {
                        let m = feat.f64_lanes[idx as usize];
                        out.extend_from_slice(&crate::mercury::build_f64imm_rec(
                            m.1, m.2, m.3, m.4, m.5, m.6,
                        ));
                    }
                    Ev::DfmaImm => {
                        let m = feat.dfmaim[idx as usize];
                        out.extend_from_slice(&crate::mercury::build_dfmaimm_rec(
                            m.1 == 1, m.2, m.3, m.4, m.5, m.6, m.7,
                        ));
                    }
                    Ev::Bar => {
                        let mut br = *bar_rec;
                        if let Some(&(id, cnt)) = feat.bar_args.get(idx as usize) {
                            if id != 0 || cnt != 0 {
                                br[11] = id as u8;
                                br[14] = cnt as u8;
                            }
                        }
                        out.extend_from_slice(&br);
                    }
                    Ev::Elect => out.extend_from_slice(&REC_MINI_ELECT),
                    Ev::Atom => out.extend_from_slice(&REC_ATOM),
                    Ev::Stg => {
                        let stg_i = idx as usize;
                        if !stg_skip(feat, stg_i) {
                            out.extend_from_slice(&rec_stg(feat, stg_i, None));
                        }
                    }
                }
            }
            for _ in 0..feat.n_atom {
                out.extend_from_slice(&REC_ATOM);
            }
        } else {
            // no code positions — grouped behavior: xor records after
            // sekcja prologowa (anchor/desc/cbank), przed grupowym bar/stg.
            for xl in &feat.xor_lanes {
                out.extend_from_slice(&rec_xor(xl.1, xl.2, xl.3, xl.4));
            }
            for _ in 0..feat.acqbulk_pos.len() {
                out.extend_from_slice(&REC_ACQBULK);
            }
            for &(_, b1, b8) in &feat.cctl_rec {
                out.extend_from_slice(&rec_cctl_v(b1, b8));
            }
            if feat.bar_count > 0 && !bar0_pre {
                for _ in 0..feat.bar_count {
                    out.extend_from_slice(bar_rec);
                }
            }
            for stg_i in 0..feat.n_stg {
                if stg_skip(feat, stg_i as usize) {
                    continue;
                }
                out.extend_from_slice(&rec_stg(feat, stg_i as usize, None));
            }
            for _ in 0..feat.n_atom {
                out.extend_from_slice(&REC_ATOM);
            }
            if bar0_pre {
                for _ in 1..feat.bar_count {
                    out.extend_from_slice(bar_rec);
                }
            }
        }
    } else if feat.bar_count > 0 || feat.smem_static {
        if feat.smem_static && feat.bar_count == 0 {
            // smem alone without parameters — unobserved; keep the field
        }
        for _ in 0..feat.bar_count {
            out.extend_from_slice(bar_rec);
        }
        if feat.smem_static {
            out.extend_from_slice(&REC_SMEM);
        }
    }
}

/// Grammar-v1 generator with measured per-feature record emission.
/// Used by cubit's Mercury build path when no external stub is provided.
pub fn generate_mercury_full(
    code: &[u8],
    kernel_id: u32,
    opcodes: Option<&[String]>,
    meta: &KernelMeta,
    era_sm100: bool,
) -> Vec<u8> {
    use crate::mercury::{opcode_tracked_hint, tail_for_instr_count, word_is_nop_hint};
    let n_instr = code.len() / 16;
    // BUG-026: name list must cover every emitted slot (slot i <-> op name i).
    // A shorter list used to index OOB here when producers mixed pre-/post-
    // insertion instruction counts; fail loudly with the sizes instead.
    if let Some(ops) = opcodes {
        assert!(
            ops.len() >= n_instr,
            "generate_mercury_full: opcodes.len()={} < n_instr={} (code {} bytes) —              producer must pass the post-insertion instruction list",
            ops.len(),
            n_instr,
            code.len()
        );
    }
    let is_nop = |i: usize| {
        if let Some(ops) = opcodes {
            if i < ops.len() {
                return ops[i] == "NOP";
            }
        }
        word_is_nop_hint(&code[i * 16..i * 16 + 2])
    };
    let is_w0 = |i: usize| -> bool {
        match opcodes {
            Some(ops) if i < ops.len() => crate::mercury::opcode_bitmap_zero_weight(&ops[i]),
            _ => false,
        }
    };
    // trim: ucinanie WYLACZNIE koncowych NOPow (midstream NOPy zajmuja sloty!)
    let mut end = n_instr;
    while end > 0 && is_nop(end - 1) {
        end -= 1;
    }
    // Region rule (mk9+q_bsync_pair): [WARPSYNC, NOP, ENDCOLLECTIVE] blocks
    // (collective epilogues) lift WARPSYNC and NOP out of the bitmap (2 slots per block;
    // ENDCOLLECTIVE stays, =1). Corpus: +42.8pp exact (40.4 -> 83.2%).
    let region_drop: Vec<bool> = match opcodes {
        Some(ops) => {
            let mut dr = vec![false; n_instr];
            for i in 0..end {
                if ops[i].starts_with("ENDCOLLECTIVE") {
                    // nearest preceding WARPSYNC within 6 and a NOP between
                    let start = i.saturating_sub(6);
                    let mut ws = None;
                    let mut nop = None;
                    for k in (start..i).rev() {
                        if ws.is_none() && ops[k].starts_with("WARPSYNC") {
                            ws = Some(k);
                        }
                        if nop.is_none() && ops[k] == "NOP" {
                            nop = Some(k);
                        }
                    }
                    if let Some(k) = ws { dr[k] = true; }
                    if let Some(k) = nop { dr[k] = true; }
                }
            }
            dr
        }
        None => Vec::new(),
    };
    // mk13d: [BSSY..BSYNC) spans (microlab sw4/8/16/32/64): inside a span
    // ALL instructions get a bitmap bit (incl. BRA/BSSY/...); a NOP
    // in a span occupies no B-space slot (B counts less); BSYNC closes
    // the span (no bit itself, but keeps its slot). Fit agreement: 5/5 rows.
    // mk16.3 (gold q_bsync_pair): TWO span dialects. Raw "BSSY" (without
    // .RECONVERGENT): ghost-NOP in span WITHOUT a bit, BSYNC close WITH a bit,
    // ENDCOLLECTIVE without a bit, BRA right after a collective block/close WITH a bit.
    let plain_bssy = matches!(opcodes, Some(ops) if ops.iter().any(|o| o == "BSSY"));
    let mut bssy_close_lanes: Vec<u32> = Vec::new();
    let in_bssy_span: Vec<bool> = match opcodes {
        Some(ops) => {
            let mut v = vec![false; n_instr];
            let mut st: Option<usize> = None;
            for i in 0..end {
                let b = ops[i].split('.').next().unwrap_or(ops[i].as_str());
                if b == "BSSY" {
                    st = Some(i);
                    v[i] = true;
                } else if let Some(s0) = st {
                    if i > s0 {
                        v[i] = true;
                    }
                }
                if b == "BSYNC" && st.is_some() {
                    v[i] = false;
                    bssy_close_lanes.push(i as u32);
                    st = None;
                }
            }
            v
        }
        None => Vec::new(),
    };
    // mk14: __syncwarp ghost NOPs KEEP their B slots even inside a BSSY span
    // (they are on the EIATTR-0x28 site list -> 01476c0a record).
    let syncwarp_set: Vec<u32> = meta.merc_syncwarp.clone();
    // mk14.3: lanes bitten by LDGSTS events.
    let mut feat_host_zero: Vec<u32> = meta
        .merc_ldgsts_pin
        .iter()
        .map(|p| p.0)
        .chain(meta.merc_ldgsts_wait.iter().map(|&(l, _)| l))
        .collect();
    if !meta.merc_ldgsts2.is_empty() {
        feat_host_zero = meta
            .merc_ldgsts2
            .iter()
            .filter_map(|x| x.pin_host)
            .chain(meta.merc_ldgsts_wait.iter().map(|&(l, _)| l))
            .collect();
    }
    let mut xor_lane_set: Vec<u32> =
        meta.merc_xor.iter().map(|&(lane, _, _, _, _)| lane).collect();
    // mk13: the register xor form also replaces the type-4 node (no bit).
    xor_lane_set.extend(meta.merc_xor_reg.iter().map(|&(lane, _, _, _, _)| lane));
    let feat_f64_set: Vec<u32> = meta
        .merc_f64imm
        .iter()
        .map(|&(lane, ..)| lane)
        .chain(meta.merc_dfmaimm.iter().map(|&(lane, ..)| lane))
        .collect();
    let pad_set: Vec<u32> = meta.merc_pad_pos.clone();
    let bra_guard_set: Vec<u32> = meta.merc_guarded_bra.clone();
    let bra_selfloop_set: Vec<u32> = meta.merc_bra_selfloop.clone();
    let lop3_pdest_set: Vec<u32> = meta.merc_lop3_pdest.clone();
    // mk27: tcgen05/mkvmem dialect (kernel with UTCATOMSWS on the
    // zero-param stack): the bitmap sets BRA.U/REDUX, clears UTCATOMSWS/WARPSYNC
    // (mk27 fit on mkvmem: 9 diverging bits -> class rules).
    let dialect_utca = !meta.merc_utca.is_empty();
    let force_bit: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    // mk30: b_* families — a lane with a candidate record (mini/full) or
    // regionowe kasowanie bitow. m-family == kernel z klasa SYNCS.*.
    let m_family = !meta.merc_mc_exch.is_empty()
        || !meta.merc_mc_arrive.is_empty()
        || !meta.merc_mc_phase.is_empty();
    let mut bit0: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    let mc_nodeless: std::collections::BTreeSet<u32> =
        meta.merc_mc_nodeless.iter().copied().collect();
    for &(l, _) in &meta.merc_mc_d1 {
        bit0.insert(l);
    }
    for &l in &meta.merc_mc_voteu_all {
        bit0.insert(l);
    }
    // mk34: ushf_fin does NOT clear the bit — USHF prologue lanes are NODELESS
    // (mc_nodeless; the whole slot disappears, not just the bit).
    // lea4100-mini: mk26 — node replaced; bit cleared.
    for &l in &meta.merc_mc_lea18 {
        bit0.insert(l);
    }
    for &l in &meta.merc_umov_rr {
        bit0.insert(l);
    }
    for &(l, _) in &meta.merc_ws_minis {
        bit0.insert(l);
    }
    // mk65: minis replace the t4 node (bit cleared) — like ws_minis.
    for &(l, _) in &meta.merc_wsreg_minis {
        bit0.insert(l);
    }
    // mk30b-korekta (slot-space'): HFMA2-const ZACHOWUJE bit (nvcc slot31 =
    // lane33 in b_tcgen05 — the earlier lane-space reading was a mistake).
    // Meanwhile UVIRTCOUNT.DEALLOC with the 4144 mini CLEARS its own lane's bit
    // (nvcc does not set slot 33; the mini replaces the t4 node).
    for &l in &meta.merc_uvcount {
        bit0.insert(l);
    }
    if m_family {
        // mk34 (node model, g5b on b_mbarrier bulk_cp): the full m-family
        // rule set — the nvcc walker gives lanes nodes of type:
        //  * PHASECHK -> 021b4c record — no bit,
        for &l in &meta.merc_mc_phase {
            bit0.insert(l);
        }
        //  * ARRIVE (all b4 variants) -> 021b2c record — no bit,
        for &(l, _b4) in &meta.merc_mc_arrive {
            bit0.insert(l);
        }
        //  * EXCH -> 021b5e record — no bit,
        for &(l, _, _, _) in &meta.merc_mc_exch {
            bit0.insert(l);
        }
        //  * PLOP3 expect_tx -> 0110060a record trio — no bit,
        for &(l, _) in &meta.merc_plop3_tx {
            bit0.insert(l);
        }
        //  * UBLKCP -> 02232826 record — no bit,
        for &l in &meta.merc_ublkcp {
            bit0.insert(l);
        }
        //  * S2UR CgaCtaId -> smem anchor 010b060a — NEVER a bit (the mk30b
        //    s2ur_extra clearing was a lane-space artifact: nvcc node21
        //    b_mbarrier has flag=0);
        //  * MOV R?,0x400 / prologue ULEA / braided BRA: HAVE bits
        //    (g5b: n15/n17/n21/n32/n33) — the mk30b clearing rules removed.
    }
    // mk35: ISETP with a UR operand (no .EX) — mini 42 10 32 14 replaces
    // the t4 node, lane without a bit (nvcc bar_if2 g5b).
    for &l in &meta.merc_isetp_ur {
        bit0.insert(l);
    }
    // mk41: the head of an XSETP pair loses its bit (mini instead of the t4 node; lab bitmap).
    for &(l, _) in &meta.merc_xsetp_pairs {
        bit0.insert(l);
    }
    // mk40: corpus mini dictionary (FFMA2/HADD2/F2I.U64.FT/...): the record
    // replaces the t4 node — lane without a bit (EXACT count-match invariant;
    // residual: FFMA2 22% of lanes carry a bit per corpus = mk41 flag rule).
    for &(l, _) in &meta.merc_mini2 {
        bit0.insert(l);
    }
    // mk44: the 0110060a record (PLOP3 dual-output nibswap LUT) replaces
    // the t4 node — lane without a bit (brute lab k2/k7: slot == record lane,
    // bit=0; only laned records from meta.merc_plop3_rec; non-eligible
    // PLOP3 (UP/odd LUT) keep the prior behavior).
    for &(l, _) in &meta.merc_plop3_rec {
        bit0.insert(l);
    }
    // mk45: the 010b0c0a record replaces the t4 node — CS2R lane without a bit
    // (lanebits: 43621 bit=0 / 6853 bit=1; the bit=1 readings are a misalign
    // artifact of big kernels as in mk44; doctrine: the record replaces the node).
    for &(l, _) in &meta.merc_cs2r_rec {
        bit0.insert(l);
    }
    // mk47: the 012b{00|04}0a record replaces the t4 node — LOP3 lane without a bit
    // (lanebits: 3922 bit=0 / 549 bit=1; the tails = big-kernel misalign).
    for &(l, _) in &meta.merc_lop3not_rec {
        bit0.insert(l);
    }
    // mk58: as mk47 — ULOP3 NOT-MOV lane without a bit (675/134 c5).
    for &(l, _) in &meta.merc_ulop3not_rec {
        bit0.insert(l);
    }
    // mk71: as mk58 — ULOP3 xor-0x3c lane without a bit (host bit=0, c3/c9).
    for &(l, _) in &meta.merc_ulop3xor_rec {
        bit0.insert(l);
    }
    // mk72: as mk71 — mixed LOP3 xor (R,R,UR) lane without a bitmap bit
    // (the 012x family replaces the t4 node; corpus lanes unguarded).
    for &(l, _) in &meta.merc_lop3xorur_rec {
        bit0.insert(l);
    }
    // debug mk30: wypisz bit0/dialekt pod CUBIT_DEBUG_MC=1
    if std::env::var_os("CUBIT_DEBUG_MC").is_some() {
        eprintln!(
            "[mc] {}: m_family={} utca={} bit0={:?} nodeless={:?} hfma2c={:?} utca_meta={:?}",
            meta.name, m_family, dialect_utca, bit0, mc_nodeless, meta.merc_hfma2_const, meta.merc_utca
        );
    }
    // B = number of slots 0..end minus the zero-weight classes (which get no bit)
    let mut bitmap: Vec<u32> = Vec::new();
    let mut cur = 0u32;
    let mut b_index = 0usize;
    for i in 0..end {
        let nop_span_skip = in_bssy_span.get(i).copied().unwrap_or(false)
            && matches!(opcodes, Some(ops) if ops[i] == "NOP")
            && !syncwarp_set.contains(&(i as u32));
        // mk34: lanes without capmerc nodes (mc_nodeless) fall out of
        // the bitmap space entirely — no slot (g5b node count).
        if is_w0(i)
            || region_drop.get(i).copied().unwrap_or(false)
            || nop_span_skip
            || mc_nodeless.contains(&(i as u32))
        {
            continue;
        }
        let tracked = match opcodes {
            Some(ops) if i < ops.len() => {
                let mut t = opcode_tracked_hint(&ops[i]);
                let base_i = ops[i].split('.').next().unwrap_or(ops[i].as_str());
                // mk13: CALL gets a bitmap bit (gold p_call slot11); RET has
                // a bit always — it is not in opcode_tracked_hint-exclude.
                if !t && base_i == "CALL" {
                    t = true;
                }
                // mk27: UTCA dialect (tcgen05/mkvmem): UTCATOMSWS and WARPSYNC
                // without a bit; BRA.U and REDUX with a bit.
                if dialect_utca {
                    if base_i == "UTCATOMSWS" || base_i == "WARPSYNC" {
                        t = false;
                    }
                    if ops[i] == "BRA.U" || base_i == "REDUX" {
                        t = true;
                    }
                    // mk28: a plain BRA in the UTCA dialect also gets the bit
                    // (epilogue: a BRA jumping across CALL-thunk zones to the
                    // shared NOP/EXIT landing; mkvmem slots 48/51).
                    // EXCEPTION: a spin self-loop (BRA L_x -> own address),
                    // i.e. a dead trap past the internal-function area, gets
                    // no bit (mkvmem slot62 BRA L_400; evidence: original
                    // dword1 bitmap 0x3fbf1fdf vs ours 0x3fb61fdf).
                    if base_i == "BRA" && !bra_selfloop_set.contains(&(i as u32)) {
                        t = true;
                    }
                }
                // mk13: a predicated BRA gets a bit (gold q_switch slot5);
                // a trailing unpredicated BRA still gets no bit.
                if !t && base_i == "BRA" && bra_guard_set.contains(&(i as u32)) {
                    t = true;
                }
                // mk34 (node model g5b): in the m family EVERY BRA has a t4 node
                // with flag=1 (b_mbarrier 15/21/34/35, b_bulk_cp 4/28), unless
                // it is a spin self-loop (no node — mk28/mk33).
                if m_family && base_i == "BRA" && !bra_selfloop_set.contains(&(i as u32)) {
                    t = true;
                }
                // mk13: LOP3 with a predicate destination gets no bit (mini record
                // 42 2a 02 06 in the lane, gold d_sw4_store slot6).
                if t && base_i == "LOP3" && lop3_pdest_set.contains(&(i as u32)) {
                    t = false;
                }
                // mk13d: wnetrze spanu BSSY — wszystko tracked (sw*-fit).
                // mk14.3: EXCEPTION — semantically untracked classes (LDC/S2R/
                // S2UR/LDCU config-uniform) get no bit even inside a span
                // (gold p_ldsm slot12 S2UR=0; q_bsync_pair slot4 LDC.64=0).
                if in_bssy_span.get(i).copied().unwrap_or(false) {
                    // mk34: ELECT also gets no bit inside a span (b_bulk_cp lane24:
                    // only mini 41 64 00 0a; g5b n21 flag=0).
                    if !matches!(base_i, "LDC" | "LDCU" | "S2R" | "S2UR" | "ELECT") {
                        t = true;
                    }
                }
                if plain_bssy {
                    if base_i == "NOP" {
                        t = false; // ghost-NOP in a plain span: slot yes, bit no
                    }
                    if bssy_close_lanes.contains(&(i as u32)) {
                        t = true; // BSYNC zamykajacy plain-span: bit tak
                    }
                    if base_i == "ENDCOLLECTIVE" {
                        t = false;
                    }
                    if base_i == "BRA" && i > 0 {
                        let prev_plain_block = matches!(opcodes, Some(ops) if {
                            let p = ops[i - 1].split('.').next().unwrap_or(ops[i - 1].as_str());
                            p == "ENDCOLLECTIVE" || bssy_close_lanes.contains(&((i - 1) as u32))
                        });
                        if prev_plain_block {
                            t = true; // BRA tuz po ENDCOLLECTIVE/BSYNC-close: bit tak
                        }
                    }
                }
                // mk13: typed REDUX -> a 0132 record instead of a bit
                // (gold p_redux). mk35 (node model/g5b): CREDUX is a record too
                // (at_min), but a BARE "REDUX" = t4 node with a bit, without
                // a record (at_and slot6/slot-bit6). mk27: UTCA dialect
                // STAWIA bit z powrotem (mkvmem slot41).
                if base_i == "CREDUX" {
                    t = false;
                }
                if base_i == "REDUX" && !dialect_utca && ops[i] != "REDUX" {
                    t = false;
                }
                // mk14.3: hosty rekordow-event LDGSTS (pinned-blob + wait)
                // lose the bit (the record replaces the t4 node) — m15 lab 3/3.
                if t && feat_host_zero.contains(&(i as u32)) {
                    t = false;
                }
                t
            }
            _ => true,
        };
        // mk30b: forced bit (S2UR#2+ outside a span; region fit mk30b).
        let tracked = tracked || force_bit.contains(&(i as u32));
        // 0229-xor lane: the full record replaces the type-4 node (fs6: no bit);
        // mk11: same for MMA-025a (not needed — MMA is untracked anyway),
        // for DMUL/DADD-imm (020f/020c) and for the UIADD3 lane pads (hint).
        let xor_here = xor_lane_set.contains(&(i as u32));
        let f64_here = feat_f64_set.contains(&(i as u32));
        let pad_here = pad_set.contains(&(i as u32));
        // mk30: b_* families (record replaces the node / region rules).
        let mc_here = bit0.contains(&(i as u32));
        if tracked && !xor_here && !f64_here && !pad_here && !mc_here {
            cur |= 1u32 << (b_index % 32);
        }
        b_index += 1;
        if b_index.is_multiple_of(32) {
            bitmap.push(cur);
            cur = 0;
        }
    }
    if !b_index.is_multiple_of(32) {
        bitmap.push(cur);
    }
    // mk30b: n = last set bit + 2 (HARD producer invariant:
    // 17612/17612 blobs in the capmerc_all corpus). Supersedes the
    // trim-count heuristic — they diverged on post-EXIT tails (m-family:
    // YIELD/PHASECHK/BRA trampolines past EXIT) and on BRA pads.
    let mut bitmax: i64 = -1;
    for (wi, w) in bitmap.iter().enumerate() {
        if *w != 0 {
            bitmax = (wi * 32 + (31 - w.leading_zeros() as usize)) as i64;
        }
    }
    let n_counted = (bitmax + 2).max(0) as u32;
    bitmap.truncate((n_counted as usize).div_ceil(32));

    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&kernel_id.to_le_bytes());
    buf.extend_from_slice(&crate::mercury::CAPMERC_MAGIC.to_le_bytes());
    buf.extend_from_slice(&n_counted.to_le_bytes());
    for w in &bitmap {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    let mut feat = match opcodes {
        Some(ops) => MercFeatures::from_parts(meta, ops),
        None => MercFeatures::default(),
    };
    feat.era_sm100 = era_sm100;
    if std::env::var_os("CUBIT_TLV_TRACE").is_some() {
        eprintln!("TLVKERNEL {}", meta.name);
    }
    emit_feature_records(&mut buf, &feat);
    // tail rule: f(trim-count) — NOT f(B)! (100% on the 27,846 corpus)
    buf.extend_from_slice(&tail_for_instr_count(end as u32).to_le_bytes());
    buf
}

/// Mercury section generator (CUDA 13.x wire format, empirical 2026-08):
/// header {ordinal, 0xC0000001, B=#non-NOP}, bitmap ceil(B/32)*4
/// (bit = instruction tracked by scoreboard/replay, by opcode class),
/// capability records (descriptor shim, constant bank, global store,
/// write-back), tail = f(B).
///
/// `opcodes`: optional base mnemonics per instruction (e.g. "LDG", "IADD3");
/// when absent, NOPs are detected by the sm_100/103 NOP prefix 0x7918 and all
/// non-NOP instructions are marked tracked.
pub fn generate_mercury_with_ops(
    code: &[u8],
    kernel_id: u32,
    opcodes: Option<&[String]>,
) -> Vec<u8> {
    use crate::mercury::{opcode_tracked_hint, tail_for_instr_count, word_is_nop_hint};
    let n_instr = code.len() / 16;
    let is_nop = |i: usize| {
        if let Some(ops) = opcodes {
            if i < ops.len() {
                return ops[i] == "NOP";
            }
        }
        word_is_nop_hint(&code[i * 16..i * 16 + 2])
    };
    // trim: trailing NOPs only (midstream NOPs have bitmap slots).
    let mut end = n_instr;
    while end > 0 && is_nop(end - 1) {
        end -= 1;
    }
    // Bitmap space: sloty 0..end minus klasy zerowej wagi (DEPBAR & co.).
    let mut bitmap_bits: Vec<u8> = Vec::new();
    let mut cur = 0u32;
    let mut b_index = 0usize;
    for i in 0..end {
        if let Some(ops) = opcodes {
            if i < ops.len() && crate::mercury::opcode_bitmap_zero_weight(&ops[i]) {
                continue;
            }
        }
        let tracked = match opcodes {
            Some(ops) if i < ops.len() => opcode_tracked_hint(&ops[i]) && ops[i] != "NOP",
            _ => true,
        };
        if tracked {
            cur |= 1u32 << (b_index % 32);
        }
        b_index += 1;
        if b_index.is_multiple_of(32) {
            bitmap_bits.extend_from_slice(&cur.to_le_bytes());
            cur = 0;
        }
    }
    if !b_index.is_multiple_of(32) {
        bitmap_bits.extend_from_slice(&cur.to_le_bytes());
    }
    let n_nonnop = b_index as u32;

    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&kernel_id.to_le_bytes());
    buf.extend_from_slice(&crate::mercury::CAPMERC_MAGIC.to_le_bytes());
    buf.extend_from_slice(&n_nonnop.to_le_bytes());
    buf.extend_from_slice(&bitmap_bits);

    // Capability records (load-bearing for descriptor addressing, LDG/STG path):
    buf.extend_from_slice(&[
        0x01, 0x0b, 0x04, 0x0a, 0xf8, 0x00, 0x04, 0x00, 0x00, 0x00, 0x41, 0x00, 0x00, 0x04, 0x00,
        0x00,
    ]);
    buf.extend_from_slice(&[
        0x01, 0x0b, 0x04, 0x0a, 0xf8, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x02, 0x00,
        0x00,
    ]);
    buf.extend_from_slice(&[
        0x01, 0x0b, 0x0e, 0x0a, 0xfa, 0x00, 0x05, 0x00, 0x00, 0x00, 0x03, 0x01, 0x39, 0x04, 0x00,
        0x00,
    ]);
    buf.extend_from_slice(&[
        0x02, 0x22, 0x0e, 0x06, 0xf8, 0x00, 0x52, 0x00, 0x00, 0x00, 0x83, 0x00, 0x40, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ]);
    buf.extend_from_slice(&[
        0x02, 0x38, 0x0e, 0x32, 0xf8, 0x00, 0x40, 0x11, 0x00, 0x00, 0x00, 0x00, 0x82, 0x00, 0x0a,
        0x00, 0x00, 0x02, 0x01, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ]);
    buf.extend_from_slice(&tail_for_instr_count(end as u32).to_le_bytes());
    buf
}

// ── public API ────────────────────────────────────────────────────────────────

/// A kernel to be assembled into the cubin.
pub struct KernelEntry {
    pub name: String,
    /// Encoded instruction bytes (16 bytes per instruction).
    pub code: Vec<u8>,
    /// Metadata from parse_cubin_metadata or synthesised from directives.
    pub meta: KernelMeta,
    /// Optional custom Mercury stub (overrides CAPMERC_EXIT_STUB).
    /// Load from an existing cubin's .nv.capmerc.text.* section.
    pub mercury_stub: Option<Vec<u8>>,
    /// Base opcodes per instruction (for Mercury bitmap fidelity).
    pub opcodes: Option<Vec<String>>,
}

/// Build a standalone cubin ELF from a list of kernel entries.
///
/// Uses the Mercury-free layout (8+3N sections).  This is the default because
/// the hardcoded Mercury EXIT stub does not describe QMMA / tensor-core
/// resources, causing the driver to misconfigure register-file mapping —
/// LDG data never reaches QMMA operand registers (Bug 4).
///
/// Without Mercury the driver falls back to analysing the real `.text`
/// section for resource requirements, which works correctly for all
/// instruction types including QMMA.
///
/// For kernels that require descriptor-based addressing (`LDG.E desc[]`),
/// use [`build_cubin_mercury`] with a Mercury stub captured from an
/// nvcc-compiled cubin of the same kernel shape.
pub fn build_cubin(kernels: &[KernelEntry]) -> Result<Vec<u8>> {
    CubinBuilder::new().build_no_mercury(kernels)
}

/// `build_cubin` with explicit target e_flags (e.g. SM103a on B300).
pub fn build_cubin_for_arch(kernels: &[KernelEntry], ef_flags: u32) -> Result<Vec<u8>> {
    CubinBuilder::new()
        .with_ef_flags(ef_flags)
        .build_no_mercury(kernels)
}

/// `build_cubin_for_arch` with optional `.nv.global.init` + `.rela.nv.global.init`
/// exporting `_ZN2mk22g_code_prefetch_nativeE` = `{ uint64_t entry_va; uint64_t code_bytes; }`
/// (patched via `R_CUDA_64` to `kernels[0]`'s function symbol at offset 0) so
/// `cuModuleLoadData` + `cuModuleGetGlobal_v2` works natively on standalone cubit cubins.
pub fn build_cubin_for_arch_with_code_prefetch(
    kernels: &[KernelEntry],
    ef_flags: u32,
    emit_code_prefetch_sym: bool,
) -> Result<Vec<u8>> {
    CubinBuilder::new()
        .with_ef_flags(ef_flags)
        .build_no_mercury_opts(kernels, emit_code_prefetch_sym)
}

/// Build a standalone cubin with Mercury sections.
///
/// Only use this when you have a correct Mercury stub (via
/// `KernelEntry::mercury_stub`) captured from an nvcc cubin that uses
/// the same instruction mix (LDG, QMMA, etc.) as your SASS kernel.
/// The default `CAPMERC_EXIT_STUB` only covers simple STG.E kernels.
pub fn build_cubin_mercury(kernels: &[KernelEntry]) -> Result<Vec<u8>> {
    CubinBuilder::new().build(kernels)
}

/// `build_cubin_mercury` with explicit target e_flags.
pub fn build_cubin_mercury_for_arch(kernels: &[KernelEntry], ef_flags: u32) -> Result<Vec<u8>> {
    CubinBuilder::new().with_ef_flags(ef_flags).build(kernels)
}

/// One patch for [`rebuild_cubin`]: `(kernel name, encoded SASS bytes, optional Mercury stub)`.
pub type CubinPatch<'a> = (&'a str, Vec<u8>, Option<Vec<u8>>);

/// Rebuild an existing cubin by patching .text sections in-place.
///
/// Patches are matched to template kernels by name. When names differ and both
/// the template and the patch list contain exactly one kernel, they are matched
/// by position and the template kernel is renamed in the output ELF.
/// Unpatched kernels are retained. Each supplied patch must have one target;
/// its instruction bytes, including scheduling, are copied without consulting
/// the template instructions.
/// Same-size sections preserve the exact ELF layout. Unchanged instruction
/// payloads, including schedule/reuse-only edits, preserve resource metadata.
/// Other edits retain the legacy register estimate, which is not a substitute
/// for instruction-aware resource analysis.
pub fn rebuild_cubin(template_bytes: &[u8], patches: &[CubinPatch<'_>]) -> Result<Vec<u8>> {
    rebuild_cubin_with_resources(template_bytes, patches, &RebuildResources::default())
}

/// Resource policy for [`rebuild_cubin_with_resources`].
#[derive(Debug, Clone, Default)]
pub struct RebuildResources {
    /// Register count per kernel known from the source (`.regcount N`, or the
    /// `.reg` range): when the instruction payload changed, the EIATTR_REGCOUNT
    /// floor is this value instead of the legacy byte-lane estimate
    /// (raise-only, like before).
    pub declared_regcount: std::collections::BTreeMap<String, u32>,
    /// Refuse to write a cubin whose EIATTR_REGCOUNT moves a kernel into a
    /// different register-allocation class (units of 8 registers per thread
    /// = 256 per warp) than the template recorded: that changes the occupancy
    /// the compiler computed. `false` = the legacy behaviour (raise silently).
    pub refuse_occupancy_change: bool,
    /// Write the cubin even when the template's positional `.nv.info.<kernel>`
    /// records (lists of byte offsets into the kernel's code — see
    /// [`stale_positional_metadata`]) no longer name the instructions they were
    /// recorded for; the default refuses and names the record and offset.
    pub allow_stale_metadata: bool,
    /// Relocate the template's positional `.nv.info.<kernel>` byte-offset records
    /// (`EIATTR_EXIT_INSTR_OFFSETS`, `EIATTR_S2RCTAID_INSTR_OFFSETS`,
    /// `EIATTR_COOP_GROUP_INSTR_OFFSETS`, `EIATTR_INT_WARP_WIDE_INSTR_OFFSETS`,
    /// `EIATTR_MBARRIER_INSTR_OFFSETS`, `EIATTR_ANNOTATIONS`) to match the
    /// rebuilt instruction offsets via exact control-stripped instruction alignment
    /// (fail-closed: refuses if any positional entry cannot be unambiguously mapped
    /// to an instruction with the exact same 12-bit opcode in the rebuilt code, or
    /// if `.rela.text.<kernel>` is non-empty on a length-changed kernel).
    pub relocate_positional_metadata: bool,
    /// Full-ISA-decoded minimum safe `EIATTR_REGCOUNT` per kernel (including
    /// multi-register operand spans and the SM120/SM103a BUG-040/075 granule-shadow
    /// clearance `max_gpr + 3`). When populated AND `!refuse_occupancy_change`,
    /// template rebuilds may safely LOWER `EIATTR_REGCOUNT` down to
    /// `declared_regcount.max(verified_floor)` (never below the decoded hardware floor).
    /// Empty by default so legacy `rebuild_cubin` stays strictly raise-only (BUG-011).
    pub verified_regcount_floor: std::collections::BTreeMap<String, u32>,
}

/// The `.nv.info.<kernel>` records that are lists of byte offsets into the kernel's
/// `.text` (attribute, entry stride; the offset is the first `u32` of each entry).
/// Measured on 759 kernels of the sm_120 census (2026-11-06): `EXIT_INSTR_OFFSETS`
/// (every kernel; exactly the EXIT words of the code, 759 / 759), `COOP_GROUP_INSTR_OFFSETS`
/// (661), `INT_WARP_WIDE_INSTR_OFFSETS` (208), `MBARRIER_INSTR_OFFSETS` (522; 16-byte
/// entries `(offset, 0xff, mbarrier smem address, flags)`). No other record of the census
/// addresses the code, and no census cubin relocates into `.text`.
pub const POSITIONAL_EIATTRS: [(u16, &str, usize); 4] = [
    (0x001c, "EIATTR_EXIT_INSTR_OFFSETS", 4),
    (0x0028, "EIATTR_COOP_GROUP_INSTR_OFFSETS", 4),
    (0x0031, "EIATTR_INT_WARP_WIDE_INSTR_OFFSETS", 4),
    (0x0039, "EIATTR_MBARRIER_INSTR_OFFSETS", 16),
];

/// Full table of positional `.nv.info.<kernel>` records for fail-closed offset relocation:
/// `(attr_id, name, entry_stride, offset_byte_within_entry)`.
/// Includes `EIATTR_S2RCTAID_INSTR_OFFSETS` (0x1d) and `EIATTR_ANNOTATIONS` (0x55: 8-byte
/// entries `(kind: u32, offset: u32)` such as `SpillRefill` in Triton/ptxas 13 cubins).
pub const POSITIONAL_EIATTR_SPECS: [(u16, &str, usize, usize); 6] = [
    (0x001c, "EIATTR_EXIT_INSTR_OFFSETS", 4, 0),
    (0x001d, "EIATTR_S2RCTAID_INSTR_OFFSETS", 4, 0),
    (0x0028, "EIATTR_COOP_GROUP_INSTR_OFFSETS", 4, 0),
    (0x0031, "EIATTR_INT_WARP_WIDE_INSTR_OFFSETS", 4, 0),
    (0x0039, "EIATTR_MBARRIER_INSTR_OFFSETS", 16, 0),
    (0x0055, "EIATTR_ANNOTATIONS", 8, 4),
];

/// Extract every code byte offset pinned by [`POSITIONAL_EIATTRS`] inside
/// `.nv.info.<kernel>` of `template_bytes` (so opt-in reordering passes can keep
/// template-recorded instructions at their exact offsets without stale metadata).
pub fn positional_eiattr_offsets(template_bytes: &[u8], kernel: &str) -> std::collections::BTreeSet<u32> {
    let mut out = std::collections::BTreeSet::new();
    let Ok(cubin) = crate::elf::CubinFile::from_bytes(template_bytes.to_vec()) else {
        return out;
    };
    let Some(idx) = cubin.find_section(&format!(".nv.info.{kernel}")) else {
        return out;
    };
    let Some(bytes) = cubin.section_bytes(idx) else {
        return out;
    };
    let Ok(sec) = crate::eiattr::NvInfoSection::parse(&format!(".nv.info.{kernel}"), bytes) else {
        return out;
    };
    for rec in &sec.records {
        let Some(&(_, _, stride)) = POSITIONAL_EIATTRS.iter().find(|(a, _, _)| *a == rec.attr) else {
            continue;
        };
        let mut i = 0;
        while i + 4 <= rec.data.len() {
            let off = u32::from_le_bytes(rec.data[i..i + 4].try_into().unwrap());
            out.insert(off);
            i += stride;
        }
    }
    out
}

/// The SM120 / SM100-family `EXIT` opcode (bits [11:0] of a word).
const EXIT_OPCODE: u32 = 0x94d;
/// The SM120 / SM100-family `NOP` opcode (bits [11:0] of a word).
const NOP_OPCODE: u32 = 0x918;

fn opcode_at(code: &[u8], off: usize) -> Option<u32> {
    code.get(off..off + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & 0xfff)
}

/// PC-sensitive 12-bit opcodes whose targets or return addresses can be encoded as raw
/// byte-offset immediates (`MOV Rn, 0x... ; CALL.REL.NOINC ; ... RET`), constant-memory
/// jump tables (`BRX`/`BRXU`/`JMX`/`JMXU`), or PC-relative arithmetic (`LEPC`).
/// Verified collision-free across `sm_100a`, `sm_103a`, `sm_120`, and `sm_121a`.
fn pc_sensitive_op_name(lo12: u32) -> Option<&'static str> {
    match lo12 {
        0x343 | 0x943 | 0x944 => Some("CALL"),
        0x949 => Some("BRX"),
        0x94c => Some("JMX"),
        0x94e => Some("LEPC"),
        0x950 => Some("RET"),
        0x951 => Some("PRET"),
        0x958 => Some("BRXU"),
        0x959 => Some("JMXU"),
        _ => None,
    }
}

/// Byte length of `code` excluding trailing 16-byte `NOP` (0x918), zero alignment padding,
/// and the canonical trailing `BRA -0x10` dead-tail self-loop trampoline emitted by nvcc /
/// `build_cubin` at the end of a 128-byte aligned `.text` section.
fn trimmed_code_len(code: &[u8]) -> usize {
    const BRA_SELF_PAYLOAD: u128 = 0x0000_0000_0383_ffff_ffff_fffc_00fc_7947;
    let mut len = code.len() - (code.len() % 16);
    while len >= 16 {
        let off = len - 16;
        let op = opcode_at(code, off).unwrap_or(0);
        let word = u128::from_le_bytes(code[off..len].try_into().unwrap());
        if op == NOP_OPCODE
            || word == 0
            || word_payload_key(word) == BRA_SELF_PAYLOAD
        {
            len -= 16;
        } else {
            break;
        }
    }
    len
}

/// Collect `(byte_offset, lo12, name)` for every PC-sensitive instruction in `code`.
fn scan_pc_sensitive_ops(code: &[u8]) -> Vec<(usize, u32, &'static str)> {
    let mut out = Vec::new();
    for off in (0..code.len()).step_by(16) {
        if let Some(op) = opcode_at(code, off) {
            if let Some(name) = pc_sensitive_op_name(op) {
                out.push((off, op, name));
            }
        }
    }
    out
}

/// The template's positional `.nv.info.<kernel>` records checked against the rebuilt code
/// (KNOWN_ISSUES A5): a template rebuild copies them verbatim, so an edit that moves
/// instructions leaves them pointing at other words. Each returned line names one record
/// entry whose offset no longer holds the kind of instruction the template had there (or
/// lies outside the new code), plus — `EXIT_INSTR_OFFSETS` being exactly the EXIT words on
/// every census kernel — every EXIT of the new code the list does not name. Empty when the
/// listed instructions kept their places (same-length edits, schedule / register changes).
pub fn stale_positional_metadata(
    cubin: &crate::elf::CubinFile,
    kernel: &str,
    template_code: &[u8],
    new_code: &[u8],
) -> Vec<String> {
    let mut out = Vec::new();
    let Some(idx) = cubin.find_section(&format!(".nv.info.{kernel}")) else { return out };
    let Some(bytes) = cubin.section_bytes(idx) else { return out };
    let Ok(sec) = crate::eiattr::NvInfoSection::parse(&format!(".nv.info.{kernel}"), bytes) else { return out };
    for rec in &sec.records {
        let Some(&(_, name, stride)) = POSITIONAL_EIATTRS.iter().find(|(a, _, _)| *a == rec.attr) else { continue };
        let mut listed = Vec::new();
        let mut i = 0;
        while i + 4 <= rec.data.len() {
            let off = u32::from_le_bytes(rec.data[i..i + 4].try_into().unwrap()) as usize;
            listed.push(off);
            match (opcode_at(template_code, off), opcode_at(new_code, off)) {
                (Some(a), Some(b)) if a == b => {}
                (Some(a), Some(b)) => out.push(format!(
                    "{name} names offset {off:#x}: the template had opcode {a:#05x} there, the rebuilt code has {b:#05x}"
                )),
                (Some(a), None) => out.push(format!(
                    "{name} names offset {off:#x} (opcode {a:#05x} in the template), beyond the rebuilt code's {} bytes",
                    new_code.len()
                )),
                (None, _) => {} // a template record outside its own code: not ours to judge
            }
            i += stride;
        }
        if rec.attr == 0x001c {
            for off in (0..new_code.len()).step_by(16) {
                if opcode_at(new_code, off) == Some(EXIT_OPCODE) && !listed.contains(&off) {
                    out.push(format!("{name} does not name the EXIT at offset {off:#x} of the rebuilt code"));
                }
            }
        }
    }
    out
}

/// Strip control-word and reuse bits `[124:105]` from a 128-bit instruction word
/// to obtain its canonical payload identity for instruction alignment.
#[inline]
fn word_payload_key(word: u128) -> u128 {
    const NON_RESOURCE_BITS: u128 = ((1u128 << 20) - 1) << 105;
    word & !NON_RESOURCE_BITS
}

/// Longest increasing subsequence of `(t_idx, n_idx)` pairs ordered by `t_idx`,
/// returning the subsequence strictly increasing in `n_idx`.
fn lis_anchors(pairs: &[(usize, usize)]) -> Vec<(usize, usize)> {
    if pairs.is_empty() {
        return Vec::new();
    }
    let mut tails_val: Vec<usize> = Vec::new();
    let mut tails_pos: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; pairs.len()];

    for (i, &(_t, n)) in pairs.iter().enumerate() {
        let pos = tails_val.partition_point(|&v| v < n);
        if pos > 0 {
            prev[i] = Some(tails_pos[pos - 1]);
        }
        if pos == tails_val.len() {
            tails_val.push(n);
            tails_pos.push(i);
        } else {
            tails_val[pos] = n;
            tails_pos[pos] = i;
        }
    }

    let mut out = Vec::with_capacity(tails_pos.len());
    let mut cur = tails_pos.last().copied();
    while let Some(i) = cur {
        out.push(pairs[i]);
        cur = prev[i];
    }
    out.reverse();
    out
}

/// Align slice `t[t_lo..t_hi]` to `n[n_lo..n_hi]` on keys `T: Eq + Hash + Copy`,
/// filling `mapping[ti] = Some(ni)` for matched elements.
fn align_slice_by_key<T: Eq + std::hash::Hash + Copy>(
    t: &[T],
    n: &[T],
    t_lo: usize,
    t_hi: usize,
    n_lo: usize,
    n_hi: usize,
    mapping: &mut [Option<usize>],
) {
    let mut tl = t_lo;
    let mut th = t_hi;
    let mut nl = n_lo;
    let mut nh = n_hi;

    // Trim matching prefix
    while tl < th && nl < nh && t[tl] == n[nl] {
        mapping[tl] = Some(nl);
        tl += 1;
        nl += 1;
    }
    // Trim matching suffix
    while tl < th && nl < nh && t[th - 1] == n[nh - 1] {
        th -= 1;
        nh -= 1;
        mapping[th] = Some(nh);
    }
    if tl >= th || nl >= nh {
        return;
    }

    // Patience anchors: keys occurring exactly once in t[tl..th] and once in n[nl..nh].
    let mut t_counts: std::collections::HashMap<T, (usize, usize)> = std::collections::HashMap::new();
    for (ti, &val) in t.iter().enumerate().take(th).skip(tl) {
        t_counts
            .entry(val)
            .and_modify(|e| e.0 += 1)
            .or_insert((1, ti));
    }
    let mut n_counts: std::collections::HashMap<T, (usize, usize)> = std::collections::HashMap::new();
    for (ni, &val) in n.iter().enumerate().take(nh).skip(nl) {
        n_counts
            .entry(val)
            .and_modify(|e| e.0 += 1)
            .or_insert((1, ni));
    }

    let mut unique_pairs: Vec<(usize, usize)> = Vec::new();
    for (ti, &val) in t.iter().enumerate().take(th).skip(tl) {
        if t_counts.get(&val).is_some_and(|&(c, _)| c == 1) {
            if let Some(&(1, ni)) = n_counts.get(&val) {
                unique_pairs.push((ti, ni));
            }
        }
    }

    let anchors = lis_anchors(&unique_pairs);
    if !anchors.is_empty() {
        let mut prev_t = tl;
        let mut prev_n = nl;
        for (at, an) in anchors {
            align_slice_by_key(t, n, prev_t, at, prev_n, an, mapping);
            mapping[at] = Some(an);
            prev_t = at + 1;
            prev_n = an + 1;
        }
        align_slice_by_key(t, n, prev_t, th, prev_n, nh, mapping);
        return;
    }

    // Small unmatched gap: exact LCS DP
    let m = th - tl;
    let k = nh - nl;
    if m.saturating_mul(k) <= 2_000_000 {
        let stride = k + 1;
        let mut dp = vec![0u32; (m + 1) * stride];
        for i in (0..m).rev() {
            for j in (0..k).rev() {
                dp[i * stride + j] = if t[tl + i] == n[nl + j] {
                    dp[(i + 1) * stride + (j + 1)] + 1
                } else {
                    dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
                };
            }
        }
        let mut i = 0;
        let mut j = 0;
        while i < m && j < k {
            if t[tl + i] == n[nl + j] {
                mapping[tl + i] = Some(nl + j);
                i += 1;
                j += 1;
            } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
                i += 1;
            } else {
                j += 1;
            }
        }
    } else {
        // Large repetitive gap without unique anchors: greedy forward queue match
        let mut queues: std::collections::HashMap<T, std::collections::VecDeque<usize>> =
            std::collections::HashMap::new();
        for (ni, &val) in n.iter().enumerate().take(nh).skip(nl) {
            queues.entry(val).or_default().push_back(ni);
        }
        let mut cursor = nl;
        for (ti, &val) in t.iter().enumerate().take(th).skip(tl) {
            if let Some(q) = queues.get_mut(&val) {
                while let Some(&front) = q.front() {
                    if front < cursor {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                if let Some(ni) = q.pop_front() {
                    mapping[ti] = Some(ni);
                    cursor = ni + 1;
                }
            }
        }
    }
}

/// Align template 16-byte instruction words to rebuilt 16-byte instruction words.
/// Pass 1 aligns on control/reuse-stripped 128-bit payloads; Pass 2 refines remaining
/// unmatched gaps (e.g. after register reallocation or operand edits) on 12-bit opcodes.
fn align_template_words(template_code: &[u8], new_code: &[u8]) -> Vec<Option<usize>> {
    let t_words: Vec<u128> = template_code
        .chunks_exact(16)
        .map(|c| word_payload_key(u128::from_le_bytes(c.try_into().unwrap())))
        .collect();
    let n_words: Vec<u128> = new_code
        .chunks_exact(16)
        .map(|c| word_payload_key(u128::from_le_bytes(c.try_into().unwrap())))
        .collect();
    let mut mapping = vec![None; t_words.len()];
    align_slice_by_key(&t_words, &n_words, 0, t_words.len(), 0, n_words.len(), &mut mapping);

    // Pass 2: align remaining unmatched gaps by 12-bit opcode (handles in-place register
    // recoloring / desc[UR] retargeting / RA inside otherwise shifted blocks).
    let t_ops: Vec<u32> = t_words.iter().map(|&w| (w & 0xfff) as u32).collect();
    let n_ops: Vec<u32> = n_words.iter().map(|&w| (w & 0xfff) as u32).collect();
    let mut t_cur = 0usize;
    let mut n_cur = 0usize;
    while t_cur < t_words.len() {
        if let Some(ni) = mapping[t_cur] {
            n_cur = ni + 1;
            t_cur += 1;
            continue;
        }
        let gap_t_lo = t_cur;
        while t_cur < t_words.len() && mapping[t_cur].is_none() {
            t_cur += 1;
        }
        let gap_t_hi = t_cur;
        let gap_n_hi = if t_cur < t_words.len() {
            mapping[t_cur].unwrap_or(n_words.len())
        } else {
            n_words.len()
        };
        if n_cur < gap_n_hi {
            align_slice_by_key(&t_ops, &n_ops, gap_t_lo, gap_t_hi, n_cur, gap_n_hi, &mut mapping);
        }
        n_cur = gap_n_hi;
    }

    mapping
}

/// Fail-closed relocation of positional `.nv.info.<kernel>` byte-offset records when
/// `template_code` is replaced by `new_code` (including instruction insertions/deletions).
///
/// Relocates:
/// - `EIATTR_EXIT_INSTR_OFFSETS` (0x1c): recomputed directly from all `EXIT` (0x94d)
///   instructions in `new_code` (supporting both identical and changed EXIT counts).
/// - `EIATTR_S2RCTAID_INSTR_OFFSETS` (0x1d), `EIATTR_COOP_GROUP_INSTR_OFFSETS` (0x28),
///   `EIATTR_INT_WARP_WIDE_INSTR_OFFSETS` (0x31), `EIATTR_MBARRIER_INSTR_OFFSETS` (0x39),
///   `EIATTR_ANNOTATIONS` (0x55): every entry's byte offset is relocated via exact
///   instruction alignment + 1-to-1 bijection + exact 12-bit opcode verification.
///
/// Refuses (returns `Err`) if:
/// - `.rela.text.<kernel>` is non-empty on a shifted kernel,
/// - the template contains PC-sensitive instructions (`CALL`/`RET`/`PRET`/`BRX`/`BRXU`/
///   `JMX`/`JMXU`/`LEPC`) and instructions shifted (length changed, trailing-padding-absorbed
///   shift, or any PC-sensitive / positional offset moved), or
/// - any positional entry cannot be unambiguously mapped to an instruction with
///   the exact same 12-bit opcode in `new_code`.
pub fn relocate_positional_metadata(
    cubin: &mut crate::elf::CubinFile,
    kernel: &str,
    template_code: &[u8],
    new_code: &[u8],
) -> Result<usize> {
    let length_changed = template_code.len() != new_code.len()
        || trimmed_code_len(template_code) != trimmed_code_len(new_code);

    // Fail-closed: refuse relocating shifted code when .rela.text.<kernel> carries entries.
    if length_changed {
        if let Some(rela_idx) = cubin.find_section(&format!(".rela.text.{kernel}")) {
            if let Some(rela_bytes) = cubin.section_bytes(rela_idx) {
                if !rela_bytes.is_empty() {
                    anyhow::bail!(
                        "{kernel}: cannot relocate positional metadata across length-changed code \
                         because .rela.text.{kernel} is non-empty ({} bytes)",
                        rela_bytes.len()
                    );
                }
            }
        }
    }

    // Fail-closed: refuse shifting instruction offsets in kernels containing PC-sensitive
    // instructions (CALL/RET/PRET/BRX/BRXU/JMX/JMXU/LEPC), even when .rela.text is empty
    // or the insertion fits inside 128-byte trailing NOP padding — ptxas encodes CALL return
    // addresses as raw immediates (`MOV Rn, 0x...`) and jump tables as raw offsets, so shifting
    // code offsets turns RET/BRX into an infinite GPU loop.
    let tmpl_pc_ops = scan_pc_sensitive_ops(template_code);
    if !tmpl_pc_ops.is_empty() {
        let new_pc_ops = scan_pc_sensitive_ops(new_code);
        if length_changed || tmpl_pc_ops != new_pc_ops {
            let (off, op, name) = tmpl_pc_ops[0];
            anyhow::bail!(
                "{kernel}: cannot relocate code across instruction offset shift because template \
                 contains PC-sensitive instruction {name} (opcode {op:#05x} at offset {off:#x}): \
                 hardcoded return-PC immediates / jump-table / LEPC offsets cannot be safely shifted"
            );
        }
    }

    let info_name = format!(".nv.info.{kernel}");
    let Some(info_idx) = cubin.find_section(&info_name) else {
        return Ok(0);
    };
    let Some(orig_bytes) = cubin.section_bytes(info_idx).map(|b| b.to_vec()) else {
        return Ok(0);
    };
    let mut sec = crate::eiattr::NvInfoSection::parse(&info_name, &orig_bytes)?;

    let has_positional = sec
        .records
        .iter()
        .any(|r| POSITIONAL_EIATTR_SPECS.iter().any(|(a, _, _, _)| *a == r.attr));
    if !has_positional {
        return Ok(0);
    }

    let mapping = align_template_words(template_code, new_code);
    let n_words = new_code.len() / 16;
    let mut relocated_total = 0usize;
    let mut modified = false;

    for rec in &mut sec.records {
        let Some(&(_attr, name, stride, off_in_entry)) =
            POSITIONAL_EIATTR_SPECS.iter().find(|(a, _, _, _)| *a == rec.attr)
        else {
            continue;
        };

        // EIATTR_EXIT_INSTR_OFFSETS: exact deterministic scan of all EXIT words in new_code.
        if rec.attr == 0x001c {
            let mut new_exits: Vec<u32> = Vec::new();
            for off in (0..new_code.len()).step_by(16) {
                if opcode_at(new_code, off) == Some(EXIT_OPCODE) {
                    new_exits.push(off as u32);
                }
            }
            if new_exits.is_empty() && !rec.data.is_empty() {
                anyhow::bail!(
                    "{kernel}: {name} relocation refused: rebuilt code contains zero EXIT (0x94d) instructions"
                );
            }
            let mut new_data = Vec::with_capacity(new_exits.len() * 4);
            for off in &new_exits {
                new_data.extend_from_slice(&off.to_le_bytes());
            }
            if rec.data != new_data {
                rec.data = new_data;
                modified = true;
            }
            relocated_total += new_exits.len();
            continue;
        }

        // Other positional records: preserve entry count & companion bytes, relocate offset u32.
        let mut used_new_offs: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
        let mut i = 0usize;
        while i + off_in_entry + 4 <= rec.data.len() {
            let old_off = u32::from_le_bytes(
                rec.data[i + off_in_entry..i + off_in_entry + 4]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let Some(old_op) = opcode_at(template_code, old_off) else {
                i += stride;
                continue;
            };
            if !old_off.is_multiple_of(16) {
                anyhow::bail!(
                    "{kernel}: {name} entry at byte +{i} has unaligned template offset {old_off:#x}"
                );
            }
            let old_idx = old_off / 16;

            let mut resolved_idx: Option<usize> = None;
            // Same-length edits (e.g. register reallocation / reg-rescue) keep every
            // instruction at its exact byte offset even when operand register bits change.
            if template_code.len() == new_code.len()
                && opcode_at(new_code, old_off) == Some(old_op)
                && !used_new_offs.contains(&(old_off as u32))
            {
                resolved_idx = Some(old_idx);
            }
            if resolved_idx.is_none() {
                if let Some(ni) = mapping.get(old_idx).copied().flatten() {
                    let cand_off = ni * 16;
                    if opcode_at(new_code, cand_off) == Some(old_op)
                        && !used_new_offs.contains(&(cand_off as u32))
                    {
                        resolved_idx = Some(ni);
                    }
                }
            }

            if resolved_idx.is_none() {
                let t_lo = (0..old_idx)
                    .rev()
                    .find(|&ti| mapping[ti].is_some())
                    .map_or(0, |ti| ti + 1);
                let n_lo = if t_lo == 0 {
                    0
                } else {
                    mapping[t_lo - 1].map_or(0, |ni| ni + 1)
                };
                let t_hi = ((old_idx + 1)..mapping.len())
                    .find(|&ti| mapping[ti].is_some())
                    .unwrap_or(mapping.len());
                let n_hi = if t_hi >= mapping.len() {
                    n_words
                } else {
                    mapping[t_hi].unwrap_or(n_words)
                };

                let claimed_in_gap: std::collections::BTreeSet<usize> = mapping[t_lo..t_hi]
                    .iter()
                    .filter_map(|&m| m)
                    .collect();
                let cand_n: Vec<usize> = (n_lo..n_hi)
                    .filter(|&ni| {
                        !claimed_in_gap.contains(&ni)
                            && !used_new_offs.contains(&((ni * 16) as u32))
                            && opcode_at(new_code, ni * 16) == Some(old_op)
                    })
                    .collect();
                let unmatched_t: Vec<usize> = (t_lo..t_hi)
                    .filter(|&ti| {
                        mapping[ti].is_none() && opcode_at(template_code, ti * 16) == Some(old_op)
                    })
                    .collect();

                if cand_n.len() == 1 && unmatched_t.len() <= 1 {
                    resolved_idx = Some(cand_n[0]);
                } else if cand_n.len() == unmatched_t.len() {
                    if let Some(ord) = unmatched_t.iter().position(|&ti| ti == old_idx) {
                        resolved_idx = Some(cand_n[ord]);
                    }
                }
            }

            let Some(new_idx) = resolved_idx else {
                anyhow::bail!(
                    "{kernel}: failed to relocate {name} offset {old_off:#x} (template opcode {old_op:#05x}): \
                     no unambiguous matching instruction in rebuilt code ({} bytes)",
                    new_code.len()
                );
            };
            let new_off = (new_idx * 16) as u32;
            if new_off as usize != old_off {
                rec.data[i + off_in_entry..i + off_in_entry + 4]
                    .copy_from_slice(&new_off.to_le_bytes());
                modified = true;
            }
            used_new_offs.insert(new_off);
            relocated_total += 1;
            i += stride;
        }
    }

    if modified {
        if !tmpl_pc_ops.is_empty() {
            let (off, op, name) = tmpl_pc_ops[0];
            anyhow::bail!(
                "{kernel}: cannot relocate positional metadata across moved instructions because \
                 template contains PC-sensitive instruction {name} (opcode {op:#05x} at offset {off:#x})"
            );
        }
        let new_bytes = sec.to_bytes();
        cubin.patch_section_resize(info_idx, &new_bytes)?;
    }

    Ok(relocated_total)
}

/// Registers are allocated per warp in units of 256 (8 per thread): the
/// allocation class of a register count, and the resident warps it allows on
/// a 64 K-register SM (SM120: 65 536 registers per SM).
pub fn regcount_allocation(regcount: u32) -> (u32, u32) {
    let units = regcount.div_ceil(8);
    (units, 65_536 / (units.max(1) * 256))
}

/// [`rebuild_cubin`] with an explicit resource policy.
pub fn rebuild_cubin_with_resources(
    template_bytes: &[u8],
    patches: &[CubinPatch<'_>],
    resources: &RebuildResources,
) -> Result<Vec<u8>> {
    use crate::elf::CubinFile;
    let mut cubin = CubinFile::from_bytes(template_bytes.to_vec())?;
    let mut renames: Vec<(String, String)> = Vec::new();

    if patches.is_empty() {
        anyhow::bail!("rebuild requires at least one kernel patch");
    }
    let single_rename = cubin.text_sections.len() == 1 && patches.len() == 1;
    let mut seen = std::collections::BTreeSet::new();
    for (name, code, _) in patches {
        if !seen.insert(*name) {
            anyhow::bail!("duplicate rebuild patch for kernel '{name}'");
        }
        let matches = cubin.text_sections.iter().filter(|(section, _, _)| {
            section.strip_prefix(".text.").unwrap_or(section) == *name
        }).count();
        if matches > 1 || (matches == 0 && !single_rename) {
            anyhow::bail!(
                "rebuild patch '{name}' has {matches} matching template text sections; \
                 each patch must target exactly one kernel"
            );
        }
        if code.is_empty() || code.len() % 16 != 0 {
            anyhow::bail!(
                "rebuild patch '{name}' has {} bytes; expected a nonempty sequence \
                 of complete 16-byte instructions", code.len()
            );
        }
    }
    validate_template_renames(
        template_bytes,
        &patches.iter().map(|(name, _, _)| (*name).to_string()).collect::<Vec<_>>(),
    )?;

    for sec_idx in 0..cubin.text_sections.len() {
        let sec_name = cubin.text_sections[sec_idx].0.clone();
        let kernel_name = sec_name.strip_prefix(".text.").unwrap_or(&sec_name);

        let matched = patches.iter().find(|(n, _, _)| *n == kernel_name);

        let (patch_name, patch_code, patch_merc) = if let Some((name, code, merc)) = matched {
            (*name, code.as_slice(), merc.as_deref())
        } else if cubin.text_sections.len() == 1 && patches.len() == 1 {
            (
                patches[0].0,
                patches[0].1.as_slice(),
                patches[0].2.as_deref(),
            )
        } else {
            continue;
        };

        let original = cubin.text_bytes(sec_idx)?;
        let original_size = original.len();
        let same_payload = instruction_payloads_unchanged(original, patch_code);
        let template_code = original.to_vec();
        let declared_regcount = resources
            .declared_regcount
            .get(patch_name)
            .or_else(|| resources.declared_regcount.get(kernel_name))
            .copied();
        let new_register_estimate = declared_regcount.unwrap_or_else(|| rounded_register_estimate(patch_code));
        let mut code = patch_code.to_vec();
        let nop: [u8; 16] = [
            0x18, 0x79, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0,
            0x0f, 0x00,
        ];
        // A same-size replacement must preserve compiler-selected section
        // sizes, including small local helpers. New sizes retain the existing
        // 128-byte alignment policy.
        let target_size = if code.len() == original_size {
            original_size
        } else {
            code.len().div_ceil(128) * 128
        };
        while code.len() + 16 <= target_size {
            code.extend_from_slice(&nop);
        }
        code.resize(target_size, 0);

        // A5: the template's positional metadata (EXIT / COOP_GROUP / INT_WARP_WIDE /
        // MBARRIER / S2RCTAID / ANNOTATIONS instruction-offset lists) is copied verbatim
        // unless `relocate_positional_metadata` is enabled. Schedule / reuse edits never
        // move anything, so only a changed payload is checked or relocated.
        if !same_payload {
            if resources.relocate_positional_metadata {
                relocate_positional_metadata(&mut cubin, kernel_name, &template_code, &code)?;
            } else {
                let stale = stale_positional_metadata(&cubin, kernel_name, &template_code, &code);
                if !stale.is_empty() {
                    if resources.allow_stale_metadata {
                        for line in &stale {
                            eprintln!("warning: {kernel_name}: {line} (kept as copied: --allow-stale-metadata)");
                        }
                    } else {
                        anyhow::bail!(
                            "{kernel_name}: the rebuilt code moved instructions that the template's \
                             .nv.info.{kernel_name} records address by byte offset, so the copied metadata \
                             would be stale:\n  {}\nKeep the listed instructions at their offsets (same-length \
                             edits; pad with NOP), pass --relocate-metadata to relocate positional records \
                             fail-closed, build the kernel standalone (`asm` without -T regenerates \
                             the records), or pass --allow-stale-metadata to write the cubin with the \
                             template's records as they are.",
                            stale.join("\n  ")
                        );
                    }
                }
            }
        }

        // The byte-lane scan is only a legacy growth estimate, not an ISA
        // decoder: immediate bytes can resemble register numbers. Preserve
        // metadata when only scheduling/reuse changed unless an explicit
        // ISA-verified regcount lowering was requested under `allow_regcount_change`.
        // All other edits retain the legacy raise-only floor (BUG-011).
        let verified_floor = resources
            .verified_regcount_floor
            .get(patch_name)
            .or_else(|| resources.verified_regcount_floor.get(kernel_name))
            .copied();
        let can_lower_verified = !resources.refuse_occupancy_change && verified_floor.is_some();
        if can_lower_verified {
            let mut floor = verified_floor.unwrap();
            // Keep Mercury `.nv.merc.nv.info` (`min(regcount, 16)`) invariant if present.
            if cubin.find_section(".nv.merc.nv.info").is_some() {
                floor = floor.max(16);
            }
            let target_rc = declared_regcount
                .map(|d| d.max(floor))
                .unwrap_or(floor)
                .clamp(8, 255);
            if !same_payload || declared_regcount.is_some() {
                let _ = patch_regcount_in_elf_exact(&mut cubin.bytes, &sec_name, target_rc)?;
            }
        } else if !same_payload {
            let (before, after) = patch_regcount_in_elf_floor(&mut cubin.bytes, &sec_name, new_register_estimate)?;
            let (class_before, warps_before) = regcount_allocation(before);
            let (class_after, warps_after) = regcount_allocation(after);
            if resources.refuse_occupancy_change && class_before != class_after {
                anyhow::bail!(
                    "{kernel_name}: the rebuilt code needs EIATTR_REGCOUNT {after} but the \
                     template records {before}; that moves the kernel from {class_before} to \
                     {class_after} allocation units of 256 registers per warp ({warps_before} -> \
                     {warps_after} resident warps per SM), i.e. a different occupancy than the \
                     compiler computed. Keep the code within {} registers (R0..R{}), declare the \
                     intended `.regcount`, or pass --allow-regcount-change to accept it.",
                    before,
                    before.saturating_sub(3),
                );
            }
        }

        cubin.patch_text(sec_idx, &code)?;

        // Patch Mercury section if stub provided
        if let Some(merc_data) = patch_merc {
            let merc_name = format!(".nv.capmerc.text.{}", patch_name);
            if let Some(merc_idx) = cubin.find_section(&merc_name) {
                cubin.patch_section(merc_idx, merc_data)?;
            } else {
                // Try matching by kernel name from template
                let merc_name2 = format!(".nv.capmerc.text.{}", kernel_name);
                if let Some(merc_idx) = cubin.find_section(&merc_name2) {
                    cubin.patch_section(merc_idx, merc_data)?;
                }
            }
        }

        if patch_name != kernel_name {
            renames.push((kernel_name.to_string(), patch_name.to_string()));
        }
    }

    for (old_name, new_name) in &renames {
        rename_kernel_in_elf(&mut cubin.bytes, old_name, new_name)?;
    }

    Ok(cubin.bytes)
}

/// Legacy register-byte estimate, limited to values below128. Instruction
/// immediates and flags share these byte lanes, so this is not a GPR census.
fn detect_max_register(code: &[u8]) -> u32 {
    let mut max_reg = 0u32;
    for i in (0..code.len()).step_by(16) {
        if i + 8 > code.len() {
            break;
        }
        // Heuristic: scan standard register positions.
        // Retain the existing estimate's treatment of values >=128, including
        // RZ. Actual higher-numbered registers require explicit resource data.
        let rd = code[i + 2] as u32;
        if rd < 128 && rd > max_reg {
            max_reg = rd;
        }
        let rs1 = code[i + 3] as u32;
        if rs1 < 128 && rs1 > max_reg {
            max_reg = rs1;
        }
        let rs2 = code[i + 4] as u32;
        if rs2 < 128 && rs2 > max_reg {
            max_reg = rs2;
        }
        if i + 9 <= code.len() {
            let rs3 = code[i + 8] as u32;
            if rs3 < 128 && rs3 > max_reg {
                max_reg = rs3;
            }
        }
    }
    max_reg
}

fn rounded_register_estimate(code: &[u8]) -> u32 {
    ((detect_max_register(code) + 32) & !31).clamp(32, 255)
}

fn instruction_payloads_unchanged(original: &[u8], replacement: &[u8]) -> bool {
    // ControlCode105..121 and source-register reuse122..124 do not change
    // register allocation. Every other instruction bit remains significant.
    const NON_RESOURCE_BITS: u128 = ((1u128 << 20) - 1) << 105;
    original.len() == replacement.len()
        && original.chunks_exact(16).zip(replacement.chunks_exact(16)).all(|(old, new)| {
            (u128::from_le_bytes(old.try_into().unwrap()) ^ u128::from_le_bytes(new.try_into().unwrap()))
                & !NON_RESOURCE_BITS == 0
        })
}

/// Compute a fail-closed minimum safe `EIATTR_REGCOUNT` by decoding every 16-byte
/// instruction word in `code` through the full ISA decoder + `reg_liveness::reg_xfer`.
///
/// Returns `None` (refusing to lower `EIATTR_REGCOUNT`) if:
/// - `code` is empty or misaligned,
/// - ANY instruction fails full ISA decoding (opaque `__raw__` words),
/// - ANY instruction is `CALL`/`RET`/`USETMAXREG`/`SETMAXREG` (ABI / dynamic reg reconfig),
/// - ANY instruction has unknown operand roles (`!xfer.known`), or
/// - ANY multi-register span overflows the 255-GPR architectural domain.
///
/// Otherwise returns `Some(min_regcount)` enforcing SM120/SM103a BUG-040/075 shadow
/// clearance (`max_gpr + 3`) and QMMA's 48-register minimum, clamped to `[8, 255]`.
pub fn verified_decoded_min_regcount(
    table: &crate::table::IsaTable,
    index: &crate::decoder::DecodeIndex,
    code: &[u8],
) -> Option<u32> {
    use crate::ir::Operand;
    use crate::reg_liveness::{reg_xfer, RegDom};
    use crate::table::Extraction;

    if code.is_empty() || !code.len().is_multiple_of(16) {
        return None;
    }

    let mut max_gpr: Option<u32> = None;
    let mut min_regs: u32 = 8;

    let mut bump = |r: u32| {
        if r < 255 {
            max_gpr = Some(max_gpr.map_or(r, |cur| cur.max(r)));
        }
    };

    for (idx, chunk) in code.chunks_exact(16).enumerate() {
        let word = u128::from_le_bytes(chunk.try_into().ok()?);
        let addr = (idx * 16) as u32;
        let decoded = index.decode(word, addr, table).ok()?;
        let text = crate::printer::to_sass_lossless(&decoded);
        let insn = crate::parser::parse_sass(&text, addr).ok()?;

        if matches!(
            insn.opcode.as_str(),
            "CALL" | "RET" | "USETMAXREG" | "SETMAXREG"
        ) {
            return None;
        }
        if insn.opcode == "QMMA" {
            min_regs = min_regs.max(48);
        }

        let xfer = reg_xfer(&insn);
        if !xfer.known {
            return None;
        }
        for &r in xfer.rdefs.iter().chain(xfer.ruses.iter()) {
            bump(r as u32);
        }
        for sp in &xfer.spans {
            if sp.dom == RegDom::R && sp.base < 255 {
                let end = (sp.base as u32) + (sp.width.saturating_sub(1) as u32);
                if end >= 255 {
                    return None;
                }
                bump(end);
            }
        }
        // Defense-in-depth: also inspect parsed operands and raw decoded GPR fields.
        for o in &insn.operands {
            match *o {
                Operand::Reg { num, .. } => bump(num as u32),
                Operand::Addr { base_reg: Some(b), .. }
                | Operand::Desc { base_reg: Some(b), .. }
                | Operand::ConstMem { base_reg: Some(b), .. } => bump(b as u32),
                _ => {}
            }
        }
        for f in &decoded.fields {
            let ext_is_gpr = matches!(
                f.extraction.as_str(),
                "reg" | "sub_r" | "sub_r0" | "sub_r1" | "sub_r2"
            ) || f.extraction.starts_with("reg_shr:")
                || f.extraction.starts_with("sub_r_shr:");
            if ext_is_gpr && f.value < 255 {
                bump(f.value as u32);
            }
            let _ = Extraction::Reg;
        }
    }

    let raw_floor = match max_gpr {
        Some(hi) if hi > 252 => 255,
        Some(hi) => hi + 3,
        None => min_regs,
    };
    Some(raw_floor.clamp(min_regs, 255))
}

fn find_regcount_eiattr_positions(bytes: &[u8], section_name: &str) -> Result<Vec<usize>> {
    use object::read::elf::{ElfFile, FileHeader, SectionHeader as _, Sym as _};
    use object::{elf, Endianness, SectionIndex};

    let file: ElfFile<'_, elf::FileHeader64<Endianness>> = ElfFile::parse(bytes)?;
    let endian = file.endian();
    let sections = file.elf_header().sections(endian, bytes)?;
    let (target_index, target) = sections
        .enumerate()
        .find(|(_, section)| {
            sections.section_name(endian, section).ok() == Some(section_name.as_bytes())
        })
        .ok_or_else(|| anyhow::anyhow!("missing resource target {section_name}"))?;
    let kernel = section_name.strip_prefix(".text.").unwrap_or(section_name);
    let local_info = format!(".nv.info.{kernel}");
    let mut positions = Vec::new();
    for section in sections.iter() {
        let name = sections.section_name(endian, section)?;
        if name != b".nv.info" && name != local_info.as_bytes() {
            continue;
        }
        let contents = section.data(endian, bytes)?;
        let mut offset = 0usize;
        while offset + 4 <= contents.len() {
            if contents[offset] == 0 && contents[offset..].iter().all(|&byte| byte == 0) {
                break;
            }
            let format = contents[offset];
            let payload = match format {
                4 => u16::from_le_bytes(contents[offset + 2..offset + 4].try_into()?) as usize,
                1..=3 => 0,
                _ => anyhow::bail!(
                    "invalid EIATTR format in {}",
                    String::from_utf8_lossy(name)
                ),
            };
            let end = offset
                .checked_add(4 + payload)
                .filter(|&end| end <= contents.len())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "truncated EIATTR record in {}",
                        String::from_utf8_lossy(name)
                    )
                })?;
            if format == 4 && contents[offset + 1] == 0x2f {
                if payload != 8 {
                    anyhow::bail!(
                        "invalid REGCOUNT record size in {}",
                        String::from_utf8_lossy(name)
                    );
                }
                let symbol = u32::from_le_bytes(contents[offset + 4..offset + 8].try_into()?) as usize;
                let link = match section.sh_link(endian) {
                    0 => target.sh_link(endian),
                    link => link,
                };
                let symbols =
                    sections.symbol_table_by_index(endian, bytes, SectionIndex(link as usize))?;
                let symbol = symbols
                    .symbols()
                    .get(symbol)
                    .ok_or_else(|| anyhow::anyhow!("REGCOUNT symbol index is out of range"))?;
                if symbol.st_shndx(endian) as usize == target_index.0 {
                    positions.push(section.sh_offset(endian) as usize + offset + 8);
                }
            }
            offset = end.div_ceil(4) * 4;
        }
    }
    if positions.is_empty() {
        anyhow::bail!(
            "cannot infer register allocation growth for {section_name}: no symbol-linked REGCOUNT record; explicit resource metadata is required"
        );
    }
    Ok(positions)
}

/// Patch REGCOUNT EIATTR records in the raw ELF bytes.
/// Raise only REGCOUNT records whose symbol belongs to the patched section.
/// Mercury records and allocations for other kernels are independent. Parse
/// EIATTR boundaries so a matching byte pattern inside another payload is
/// never mistaken for a resource record. Missing bindings make growth ambiguous.
/// Returns the register count before and after (the maximum over the records).
fn patch_regcount_in_elf_floor(bytes: &mut [u8], section_name: &str, new_regcount: u32) -> Result<(u32, u32)> {
    let positions = find_regcount_eiattr_positions(bytes, section_name)?;
    let (mut before, mut after) = (0u32, 0u32);
    for position in positions {
        let current = u32::from_le_bytes(bytes[position..position + 4].try_into()?);
        let raised = current.max(new_regcount);
        bytes[position..position + 4].copy_from_slice(&raised.to_le_bytes());
        before = before.max(current);
        after = after.max(raised);
    }
    Ok((before, after))
}

/// Patch symbol-linked `EIATTR_REGCOUNT` records to an exact ISA-verified target
/// register count (allowing safe lowering when `allow_regcount_change` is enabled).
fn patch_regcount_in_elf_exact(bytes: &mut [u8], section_name: &str, new_regcount: u32) -> Result<(u32, u32)> {
    let positions = find_regcount_eiattr_positions(bytes, section_name)?;
    let (mut before, mut after) = (0u32, 0u32);
    for position in positions {
        let current = u32::from_le_bytes(bytes[position..position + 4].try_into()?);
        if current != new_regcount {
            bytes[position..position + 4].copy_from_slice(&new_regcount.to_le_bytes());
        }
        before = before.max(current);
        after = after.max(new_regcount);
    }
    Ok((before, after))
}

/// BUG-039 pre-flight for `-T/--eiattr-from` rebuilds. Kernel renaming patches
/// the template's string tables IN PLACE, so a new name must fit the old span.
/// Older binaries discovered this only at the final rebuild — after printing
/// per-kernel "encoded" lines — and (worst) reported success while writing no
/// file at all. Validate before any encoding work: bail with both names and
/// the real limit (the template name length, not a fixed constant).
///
/// Mirrors the matching rules of `rebuild_cubin` exactly (by section name, or
/// the single-kernel×single-patch fallback rename).
pub fn validate_template_renames(template_bytes: &[u8], patch_names: &[String]) -> Result<()> {
    use crate::elf::CubinFile;
    let cubin = CubinFile::from_bytes(template_bytes.to_vec())?;
    let n_sec = cubin.text_sections.len();
    for (sec_name, _, _) in &cubin.text_sections {
        let kernel_name = sec_name.strip_prefix(".text.").unwrap_or(sec_name);
        let matched = patch_names.iter().find(|n| n.as_str() == kernel_name);
        let patch_name = if let Some(n) = matched {
            n.as_str()
        } else if n_sec == 1 && patch_names.len() == 1 {
            patch_names[0].as_str()
        } else {
            continue;
        };
        if patch_name.len() > kernel_name.len() {
            anyhow::bail!(
                "entry name '{patch_name}' ({} chars) is longer than the template kernel \
                 '{kernel_name}' ({} chars): -T/--eiattr-from renames patch the ELF string \
                 tables in place, so the new name must fit the old span (BUG-039). Rename \
                 the .entry to at most {} character{}, or rebuild against a longer-named \
                 template.",
                patch_name.len(), kernel_name.len(), kernel_name.len(),
                if kernel_name.len() == 1 { "" } else { "s" })
            ;
        }
    }
    Ok(())
}

/// Kernel names the rebuild would silently DROP (BUG-039 tooling trap, soft
/// half): a patch whose name matches no `.text.<name>` section and does not
/// take the single×single fallback never lands in the output file, while the
/// assembler reports "n/n encoded". Caller WARNs; the build proceeds (patch
/// subsets on multi-kernel templates are a legitimate workflow).
pub fn template_dropped_entries(template_bytes: &[u8], patch_names: &[String]) -> Vec<String> {
    use crate::elf::CubinFile;
    let cubin = match CubinFile::from_bytes(template_bytes.to_vec()) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let n_sec = cubin.text_sections.len();
    let single_fallback = n_sec == 1 && patch_names.len() == 1;
    if single_fallback {
        return Vec::new();
    }
    patch_names
        .iter()
        .filter(|n| {
            !cubin.text_sections.iter().any(|(sec, _, _)| {
                sec.strip_prefix(".text.").unwrap_or(sec) == n.as_str()
            })
        })
        .cloned()
        .collect()
}

/// Rename a kernel in the raw ELF bytes (in-place replacement in string tables).
/// New name must be no longer than old name.
fn rename_kernel_in_elf(bytes: &mut [u8], old_name: &str, new_name: &str) -> Result<()> {
    if new_name.len() > old_name.len() {
        anyhow::bail!(
            "cannot rename kernel '{old_name}' → '{new_name}': \
             new name is longer ({} > {})",
            new_name.len(),
            old_name.len()
        );
    }

    let old_bytes = old_name.as_bytes();
    let mut replacement = new_name.as_bytes().to_vec();
    replacement.resize(old_bytes.len(), 0);

    let mut i = 0;
    while i + old_bytes.len() <= bytes.len() {
        if &bytes[i..i + old_bytes.len()] == old_bytes {
            let preceded_ok = i == 0 || bytes[i - 1] == 0 || bytes[i - 1] == b'.';
            let followed_ok = i + old_bytes.len() >= bytes.len() || bytes[i + old_bytes.len()] == 0;
            if preceded_ok && followed_ok {
                bytes[i..i + old_bytes.len()].copy_from_slice(&replacement);
                i += old_bytes.len();
                continue;
            }
        }
        i += 1;
    }

    Ok(())
}

// ── builder ───────────────────────────────────────────────────────────────────

struct CubinBuilder {
    shstrtab: StrTable,
    strtab: StrTable,
    ef_flags: u32,
}

struct StrTable {
    data: Vec<u8>,
}

impl StrTable {
    fn new() -> Self {
        Self { data: vec![0] }
    }
    /// Add a string; return its byte offset.
    fn add(&mut self, s: &str) -> u32 {
        let off = self.data.len() as u32;
        self.data.extend_from_slice(s.as_bytes());
        self.data.push(0);
        off
    }
    /// Find offset of an existing string (only works if already added).
    fn _find(&mut self, s: &str) -> u32 {
        let bytes = s.as_bytes();
        let mut i = 1usize;
        while i + bytes.len() < self.data.len() {
            if &self.data[i..i + bytes.len()] == bytes && self.data[i + bytes.len()] == 0 {
                return i as u32;
            }
            i += 1;
        }
        self.add(s)
    }
}

impl CubinBuilder {
    fn new() -> Self {
        Self {
            shstrtab: StrTable::new(),
            strtab: StrTable::new(),
            ef_flags: EF_CUDA_SM120,
        }
    }

    /// Target a non-default architecture (e.g. SM103a → e_flags 0x06006702).
    pub fn with_ef_flags(mut self, ef_flags: u32) -> Self {
        self.ef_flags = ef_flags;
        self
    }

    /// Build a cubin matching the 11-section layout proven on driver 570.211.
    ///
    /// Layout: NULL, .shstrtab, .strtab, .symtab, .note.nv.tkinfo, .note.nv.cuinfo,
    /// .nv.info, .nv.compat, .nv.info.K, .text.K, .nv.constant0.K
    #[allow(dead_code)]
    fn build_no_mercury(self, kernels: &[KernelEntry]) -> Result<Vec<u8>> {
        self.build_no_mercury_opts(kernels, false)
    }

    /// Mercury-free standalone cubin builder with optional `.nv.global.init` +
    /// `.rela.nv.global.init` exporting `_ZN2mk22g_code_prefetch_nativeE`.
    fn build_no_mercury_opts(
        mut self,
        kernels: &[KernelEntry],
        emit_code_prefetch_sym: bool,
    ) -> Result<Vec<u8>> {
        let n = kernels.len();
        if emit_code_prefetch_sym && n == 0 {
            anyhow::bail!("emit_code_prefetch_sym requires at least one kernel");
        }

        // Section indices — exact match with working cubins (no debug_frame, callgraph, rela, shared)
        const IDX_SHSTR: usize = 1;
        const IDX_STRTAB: usize = 2;
        const IDX_SYMTAB: usize = 3;
        const IDX_TKINFO: usize = 4;
        let base = 8usize; // 0..7 fixed, 8+ per-kernel

        let idx_compat = base - 1; // 7
        let text_k = |ki: usize| base + n + ki; // 8+N .. 8+2N-1
                                                // .nv.shared.reserved.0 at 8+2N
        let idx_shared = base + 2 * n;
        // Per-kernel .nv.shared.<kernel> at 8+2N+1 .. 8+3N
        let shared_k = |ki: usize| base + 2 * n + 1 + ki;
        let const0_k = |ki: usize| base + 3 * n + 1 + ki; // shifted by N+1
        let idx_global_init = base + 4 * n + 1;
        let total_sections = if emit_code_prefetch_sym {
            base + 4 * n + 3
        } else {
            base + 4 * n + 1
        };

        // String tables — only sections that working cubins have
        let shn_shstrtab = self.shstrtab.add(".shstrtab");
        let shn_strtab = self.shstrtab.add(".strtab");
        let shn_symtab = self.shstrtab.add(".symtab");
        let shn_tkinfo = self.shstrtab.add(".note.nv.tkinfo");
        let shn_cuver = self.shstrtab.add(".note.nv.cuinfo");
        let shn_nv_info = self.shstrtab.add(".nv.info");
        let shn_compat = self.shstrtab.add(".nv.compat");

        let mut shn_nv_info_k = Vec::new();
        let mut shn_text_k = Vec::new();
        let mut shn_const0_k = Vec::new();
        let mut shn_shared_k: Vec<u32> = Vec::new();
        for k in kernels {
            shn_nv_info_k.push(self.shstrtab.add(&format!(".nv.info.{}", k.name)));
            shn_text_k.push(self.shstrtab.add(&format!(".text.{}", k.name)));
            shn_const0_k.push(self.shstrtab.add(&format!(".nv.constant0.{}", k.name)));
            shn_shared_k.push(self.shstrtab.add(&format!(".nv.shared.{}", k.name)));
        }
        let shn_shared = self.shstrtab.add(".nv.shared.reserved.0");
        let shn_global_init = if emit_code_prefetch_sym {
            self.shstrtab.add(".nv.global.init")
        } else {
            0
        };
        let shn_rela_global_init = if emit_code_prefetch_sym {
            self.shstrtab.add(".rela.nv.global.init")
        } else {
            0
        };

        // Compute max shared size for PT_LOAD RW memsz
        let max_shared: u64 = kernels
            .iter()
            .map(|k| k.meta.shared_size as u64)
            .max()
            .unwrap_or(0)
            .max(0x40);

        // Symtab layout:
        // - Standard (emit_code_prefetch_sym == false): matches working tungsten cubins verbatim.
        // - Code-prefetch (emit_code_prefetch_sym == true): strict ELF64 local-before-global
        //   ordering so cuModuleGetGlobal_v2 finds `_ZN2mk22g_code_prefetch_nativeE` in the
        //   global slice `[first_global..]`.
        let first_global: u32 = if emit_code_prefetch_sym {
            (4 + 3 * n) as u32
        } else {
            (3 + n) as u32
        };
        let func_sym_idx = |ki: usize| {
            if emit_code_prefetch_sym {
                4 + 3 * n + ki
            } else {
                3 + n + ki
            }
        };
        let const0_sym_idx = |ki: usize| {
            if emit_code_prefetch_sym {
                3 + n + ki
            } else {
                3 + 2 * n + ki
            }
        };
        let _shared_sym_idx = |ki: usize| {
            if emit_code_prefetch_sym {
                3 + 2 * n + ki
            } else {
                3 + 3 * n + ki
            }
        };

        let mut sn_funcs = Vec::new();
        for k in kernels {
            sn_funcs.push(self.strtab.add(&k.name));
        }
        let mut sn_const0 = Vec::new();
        for k in kernels {
            sn_const0.push(self.strtab.add(&format!(".nv.constant0.{}", k.name)));
        }
        let mut sn_shared = Vec::new();
        for k in kernels {
            sn_shared.push(self.strtab.add(&format!(".nv.shared.{}", k.name)));
        }
        let (sn_global_init, sn_code_prefetch) = if emit_code_prefetch_sym {
            (
                self.strtab.add(".nv.global.init"),
                self.strtab.add("_ZN2mk22g_code_prefetch_nativeE"),
            )
        } else {
            (0, 0)
        };

        // Build EIATTR data
        let global_info_data: Vec<u8> = {
            use crate::eiattr::{EiFmt, EiRecord, NvInfoSection};
            let mut records = Vec::new();
            for (ki, k) in kernels.iter().enumerate() {
                let sym = func_sym_idx(ki) as u32;
                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.regcount.to_le_bytes());
                records.push(EiRecord {
                    attr: 0x002f,
                    fmt: EiFmt::SVal,
                    data: d,
                });
                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.frame_size.to_le_bytes());
                records.push(EiRecord {
                    attr: 0x0011,
                    fmt: EiFmt::SVal,
                    data: d,
                });
                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.min_stack_size.to_le_bytes());
                records.push(EiRecord {
                    attr: 0x0012,
                    fmt: EiFmt::SVal,
                    data: d,
                });
            }
            NvInfoSection {
                name: ".nv.info".into(),
                records,
            }
            .to_bytes()
        };

        let mut per_kernel_info = Vec::new();
        for (ki, k) in kernels.iter().enumerate() {
            let sym = func_sym_idx(ki) as u32;
            let csym = const0_sym_idx(ki) as u32;
            let data = kernel_info_records(k, sym, csym);
            per_kernel_info.push(data.to_bytes());
        }

        let mut const0_data = Vec::new();
        for k in kernels {
            let min_size = 0x380
                + k.meta
                    .params
                    .iter()
                    .map(|p| (p.offset + p.size) as usize)
                    .max()
                    .unwrap_or(0);
            const0_data.push(vec![0u8; min_size.div_ceil(4) * 4]);
        }

        // Pad text to 128B alignment
        let nop: &[u8] = &[
            0x18, 0x79, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0,
            0x0f, 0x00,
        ];
        let bra_self: &[u8] = &[
            0x47, 0x79, 0xfc, 0x00, 0xfc, 0xff, 0xff, 0xff, 0xff, 0xff, 0x83, 0x03, 0x00, 0xc0,
            0x0f, 0x00,
        ];
        let mut text_data = Vec::new();
        for k in kernels {
            let mut code = k.code.clone();
            let aligned = code.len().div_ceil(128) * 128;
            while code.len() < aligned {
                if code.len() + 16 == aligned {
                    code.extend_from_slice(bra_self);
                } else {
                    code.extend_from_slice(nop);
                }
            }
            text_data.push(code);
        }

        // Build symtab bytes — matching working tungsten cubins:
        // [0]=null, [1..N]=note section syms, [N+1..2N]=.text.K, [2N+1..3N]=func GLOBAL, [3N+1..4N]=const0
        let mut symtab = vec![0u8; 24]; // null
        macro_rules! sym {
            ($name:expr, $val:expr, $size:expr, $info:expr, $other:expr, $shndx:expr) => {{
                let mut s = vec![0u8; 24];
                s[0..4].copy_from_slice(&($name as u32).to_le_bytes());
                s[4] = $info;
                s[5] = $other;
                s[6..8].copy_from_slice(&($shndx as u16).to_le_bytes());
                s[8..16].copy_from_slice(&($val as u64).to_le_bytes());
                s[16..24].copy_from_slice(&($size as u64).to_le_bytes());
                symtab.extend_from_slice(&s);
            }};
        }
        // locals: note section syms (tkinfo, cuver)
        sym!(0, 0, 0, 0x03, 0, IDX_TKINFO);
        sym!(0, 0, 0, 0x03, 0, IDX_TKINFO + 1);
        // locals: .text.K section syms
        for ki in 0..n {
            sym!(0, 0, 0, 0x03, 0, text_k(ki));
        }
        if emit_code_prefetch_sym {
            // locals: .nv.constant0.K, .nv.shared.K, .nv.global.init section syms
            for (ki, sn) in sn_const0.iter().enumerate() {
                sym!(*sn, 0u64, 0u64, 0x03, 0, const0_k(ki));
            }
            for ki in 0..n {
                sym!(sn_shared[ki], 0u64, 0u64, 0x03, 0, shared_k(ki));
            }
            sym!(sn_global_init, 0u64, 0u64, 0x03, 0, idx_global_init);
            // GLOBAL: kernel function syms
            for ki in 0..n {
                sym!(
                    sn_funcs[ki],
                    0u64,
                    text_data[ki].len() as u64,
                    0x12,
                    0x10,
                    text_k(ki)
                );
            }
            // GLOBAL OBJECT: _ZN2mk22g_code_prefetch_nativeE (16B in .nv.global.init)
            sym!(
                sn_code_prefetch,
                0u64,
                16u64,
                0x11, // (STB_GLOBAL << 4) | STT_OBJECT
                0x00,
                idx_global_init
            );
        } else {
            // GLOBAL: kernel function syms
            for ki in 0..n {
                sym!(
                    sn_funcs[ki],
                    0u64,
                    text_data[ki].len() as u64,
                    0x12,
                    0x10,
                    text_k(ki)
                );
            }
            // locals: .nv.constant0.K section syms
            for (ki, sn) in sn_const0.iter().enumerate() {
                sym!(*sn, 0u64, 0u64, 0x03, 0, const0_k(ki));
            }
            // locals: .nv.shared.K section syms (for kernels with shared_size > 0)
            for ki in 0..n {
                sym!(sn_shared[ki], 0u64, 0u64, 0x03, 0, shared_k(ki));
            }
        }

        // Optional .nv.global.init (16B: { entry_va=0, code_bytes=text_len }) +
        // .rela.nv.global.init (R_CUDA_64 = type 2 pointing to func_sym_idx(0) at offset 0).
        let (global_init_data, rela_global_init_data) = if emit_code_prefetch_sym {
            const R_CUDA_64: u64 = 2;
            let mut gi = Vec::with_capacity(16);
            gi.extend_from_slice(&0u64.to_le_bytes());
            gi.extend_from_slice(&(text_data[0].len() as u64).to_le_bytes());
            let mut rela = Vec::with_capacity(24);
            rela.extend_from_slice(&0u64.to_le_bytes()); // r_offset = 0
            let r_info: u64 = ((func_sym_idx(0) as u64) << 32) | R_CUDA_64;
            rela.extend_from_slice(&r_info.to_le_bytes()); // r_info
            rela.extend_from_slice(&0i64.to_le_bytes()); // r_addend = 0
            (gi, rela)
        } else {
            (Vec::new(), Vec::new())
        };

        // Assemble sections in working cubin order
        type Sec = (u32, u32, u64, Vec<u8>, u64, u32, u32, u64);
        let mut sections: Vec<Sec> = Vec::new();
        macro_rules! sec {
            ($n:expr,$t:expr,$f:expr,$d:expr,$a:expr,$l:expr,$i:expr,$e:expr) => {
                sections.push(($n, $t, $f, $d, $a, $l, $i, $e));
            };
        }

        sec!(0, 0, 0, vec![], 1, 0, 0, 0); // 0: NULL
        sec!(
            shn_shstrtab,
            SHT_STRTAB,
            0,
            self.shstrtab.data.clone(),
            1,
            0,
            0,
            0
        );
        sec!(
            shn_strtab,
            SHT_STRTAB,
            0,
            self.strtab.data.clone(),
            1,
            0,
            0,
            0
        );
        sec!(
            shn_symtab,
            SHT_SYMTAB,
            0,
            symtab,
            8,
            IDX_STRTAB as u32,
            first_global,
            24
        );
        sec!(
            shn_tkinfo,
            SHT_NOTE,
            SHF_NV_TKINFO,
            TKINFO_BYTES.to_vec(),
            4,
            0,
            0,
            0
        );
        sec!(
            shn_cuver,
            SHT_NOTE,
            SHF_NV_CUVER,
            build_cuver_note(crate::elf::sm_from_ef_flags(self.ef_flags)),
            4,
            IDX_TKINFO as u32,
            idx_compat as u32,
            0
        );
        sec!(
            shn_nv_info,
            SHT_CUDA_INFO,
            0,
            global_info_data,
            4,
            IDX_SYMTAB as u32,
            0,
            0
        );
        sec!(
            shn_compat,
            SHT_CUDA_COMPAT,
            0,
            nv_compat_blob(crate::elf::sm_from_ef_flags(self.ef_flags)).to_vec(),
            4,
            0,
            0,
            0
        );
        for ki in 0..n {
            sec!(
                shn_nv_info_k[ki],
                SHT_CUDA_INFO,
                SHF_INFO_LINK,
                per_kernel_info[ki].clone(),
                4,
                IDX_SYMTAB as u32,
                text_k(ki) as u32,
                0
            );
        }
        for ki in 0..n {
            sec!(
                shn_text_k[ki],
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
                text_data[ki].clone(),
                128,
                IDX_SYMTAB as u32,
                func_sym_idx(ki) as u32,
                0
            );
        }
        // .nv.shared.reserved.0 — always 64 bytes minimum
        sections.push((
            shn_shared,
            SHT_NOBITS,
            SHF_WRITE | SHF_ALLOC,
            vec![],
            1,
            0,
            0,
            0,
        ));
        // Per-kernel .nv.shared.<kernel> — actual shared memory size
        // sh_info = text section index (via SHF_INFO_LINK), sh_link = 0 (matches nvcc)
        for ki in 0..n {
            let flags = SHF_WRITE | SHF_ALLOC | SHF_INFO_LINK;
            sections.push((
                shn_shared_k[ki],
                SHT_NOBITS,
                flags,
                vec![],
                4,
                0,
                text_k(ki) as u32,
                0,
            ));
        }
        for ki in 0..n {
            sec!(
                shn_const0_k[ki],
                SHT_PROGBITS,
                SHF_ALLOC | SHF_INFO_LINK,
                const0_data[ki].clone(),
                4,
                0,
                text_k(ki) as u32,
                0
            );
        }
        if emit_code_prefetch_sym {
            sec!(
                shn_global_init,
                SHT_PROGBITS,
                SHF_WRITE | SHF_ALLOC,
                global_init_data.clone(),
                8,
                0,
                0,
                0
            );
            sec!(
                shn_rela_global_init,
                SHT_RELA,
                SHF_INFO_LINK,
                rela_global_init_data,
                8,
                IDX_SYMTAB as u32,
                idx_global_init as u32,
                24
            );
        }

        assert_eq!(sections.len(), total_sections);

        // Program headers: placed right after ELF header (offset 0x40).
        // Layout: PHDR(self) + LOAD(text) + LOAD(notes) + LOAD(shared RW) + LOAD(const0) [+ LOAD(.nv.global.init)]
        let n_phdrs: u16 = (1 + n + 1 + 1 + n + usize::from(emit_code_prefetch_sym)) as u16;
        let ph_offset: u64 = 64; // right after ELF header
        let ph_table_size = (n_phdrs as u64) * 56;

        // Section data starts after program headers
        let mut offset = ph_offset + ph_table_size;
        if !offset.is_multiple_of(4) {
            offset += 4 - (offset % 4);
        }
        let mut sec_offsets = Vec::new();
        for (i, (_, sh_type, _, data, align, _, _, _)) in sections.iter().enumerate() {
            if i == 0 {
                sec_offsets.push(0);
                continue;
            } // NULL section at offset 0
            if *sh_type == SHT_NOBITS {
                sec_offsets.push(offset);
                continue;
            }
            if *align > 1 && !offset.is_multiple_of(*align) {
                offset += *align - (offset % *align);
            }
            sec_offsets.push(offset);
            offset += data.len() as u64;
        }
        if !offset.is_multiple_of(8) {
            offset += 8 - (offset % 8);
        }
        let sh_offset = offset;
        let sh_table_size = (total_sections as u64) * 64;

        let ef_flags = self.ef_flags;
        let total_file_size = (sh_offset + sh_table_size) as usize;
        let mut buf = vec![0u8; total_file_size];
        write_elf_header_flags(
            &mut buf,
            sh_offset,
            total_sections as u16,
            IDX_SHSTR as u16,
            ph_offset,
            n_phdrs,
            ef_flags,
        );

        // Write section data
        for (i, (_, sh_type, _, data, _, _, _, _)) in sections.iter().enumerate() {
            if *sh_type == SHT_NOBITS || data.is_empty() {
                continue;
            }
            let off = sec_offsets[i] as usize;
            buf[off..off + data.len()].copy_from_slice(data);
        }

        // Write section headers
        for (i, (sh_name, sh_type, sh_flags, data, sh_align, sh_link, sh_info, sh_entsize)) in
            sections.iter().enumerate()
        {
            let o = (sh_offset + (i as u64) * 64) as usize;
            let sz = if *sh_type == SHT_NOBITS {
                // Check if this is a per-kernel shared section or reserved.0
                let sec_idx_in_file = i;
                if sec_idx_in_file == idx_shared {
                    0x40u64 // .nv.shared.reserved.0 = 64 bytes
                } else {
                    // Per-kernel .nv.shared.<kernel> — find which kernel
                    let mut found_sz = 0x40u64;
                    for ki in 0..n {
                        if sec_idx_in_file == shared_k(ki) {
                            {
                                let usz = kernels[ki].meta.shared_size as u64;
                                // BUG-483: the declared footprint verbatim (the b10 F-2
                                // `+0x400` lived here from a0e5438 to 2026-11-06; the head is
                                // the PTX path's layout and is declared there now)
                                found_sz = if usz > 0 { usz } else { 0x40 };
                            }
                            break;
                        }
                    }
                    found_sz
                }
            } else {
                data.len() as u64
            };
            buf[o..o + 4].copy_from_slice(&sh_name.to_le_bytes());
            buf[o + 4..o + 8].copy_from_slice(&sh_type.to_le_bytes());
            buf[o + 8..o + 16].copy_from_slice(&sh_flags.to_le_bytes());
            buf[o + 24..o + 32].copy_from_slice(&sec_offsets[i].to_le_bytes());
            buf[o + 32..o + 40].copy_from_slice(&sz.to_le_bytes());
            buf[o + 40..o + 44].copy_from_slice(&sh_link.to_le_bytes());
            buf[o + 44..o + 48].copy_from_slice(&sh_info.to_le_bytes());
            buf[o + 48..o + 56].copy_from_slice(&sh_align.to_le_bytes());
            buf[o + 56..o + 64].copy_from_slice(&sh_entsize.to_le_bytes());
        }

        // Write program headers (matching working tungsten cubins)
        let mut phi = 0usize;
        let write_ph = |buf: &mut Vec<u8>,
                        phi: usize,
                        p_type: u32,
                        p_flags: u32,
                        p_offset: u64,
                        p_filesz: u64,
                        p_memsz: u64,
                        p_align: u64| {
            let o = ph_offset as usize + phi * 56;
            buf[o..o + 4].copy_from_slice(&p_type.to_le_bytes());
            buf[o + 4..o + 8].copy_from_slice(&p_flags.to_le_bytes());
            buf[o + 8..o + 16].copy_from_slice(&p_offset.to_le_bytes());
            // p_vaddr = 0, p_paddr = 0
            buf[o + 32..o + 40].copy_from_slice(&p_filesz.to_le_bytes());
            buf[o + 40..o + 48].copy_from_slice(&p_memsz.to_le_bytes());
            buf[o + 48..o + 56].copy_from_slice(&p_align.to_le_bytes());
        };

        const PT_PHDR: u32 = 6;
        const PT_LOAD: u32 = 1;
        const PF_R: u32 = 4;
        const PF_X: u32 = 1;
        const PF_W: u32 = 2;

        // PHDR: points to the program header table itself
        write_ph(
            &mut buf,
            phi,
            PT_PHDR,
            PF_R,
            ph_offset,
            ph_table_size,
            ph_table_size,
            8,
        );
        phi += 1;

        // PT_LOAD for each .text.K
        for ki in 0..n {
            let t_off = sec_offsets[text_k(ki)];
            let t_sz = text_data[ki].len() as u64;
            write_ph(&mut buf, phi, PT_LOAD, PF_R | PF_X, t_off, t_sz, t_sz, 8);
            phi += 1;
        }

        // PT_LOAD for notes (tkinfo + cuver + nv.info + compat)
        let notes_start = sec_offsets[IDX_TKINFO];
        let notes_end = sec_offsets[idx_compat] + sections[idx_compat].3.len() as u64;
        write_ph(
            &mut buf,
            phi,
            PT_LOAD,
            PF_R,
            notes_start,
            notes_end - notes_start,
            notes_end - notes_start,
            8,
        );
        phi += 1;

        // PT_LOAD RW for shared memory (NOBITS)
        {
            let shared_off = sec_offsets[idx_shared];
            write_ph(
                &mut buf,
                phi,
                PT_LOAD,
                PF_R | PF_W,
                shared_off,
                0,
                // vendor footprint = smem_max>0 ? smem_max + r0 : r0(0x40) (BUG-483: the
                // declared footprint already covers ptxas's 0x400 head where there is one)
                if max_shared > 0x40 { max_shared + 0x40 } else { 0x40 },
                8,
            );
            phi += 1;
        }

        // PT_LOAD for each .nv.constant0.K
        for ki in 0..n {
            let c_off = sec_offsets[const0_k(ki)];
            let c_sz = const0_data[ki].len() as u64;
            write_ph(&mut buf, phi, PT_LOAD, PF_R, c_off, c_sz, c_sz, 8);
            phi += 1;
        }

        // PT_LOAD RW for .nv.global.init
        if emit_code_prefetch_sym {
            let g_off = sec_offsets[idx_global_init];
            let g_sz = global_init_data.len() as u64;
            write_ph(&mut buf, phi, PT_LOAD, PF_R | PF_W, g_off, g_sz, g_sz, 8);
            phi += 1;
        }
        assert_eq!(phi, n_phdrs as usize);

        Ok(buf)
    }

    #[allow(clippy::needless_range_loop)]
    fn build_legacy(mut self, kernels: &[KernelEntry]) -> Result<Vec<u8>> {
        let n = kernels.len();
        // Compute shared memory size: max of 0x40 (minimum) and all kernels' shared_size
        let max_shared: u64 = kernels
            .iter()
            .map(|k| k.meta.shared_size as u64)
            .max()
            .unwrap_or(0)
            .max(0x40);
        // ── Pre-compute section indices ───────────────────────────────────
        // Fixed headers
        const IDX_SHSTR: usize = 1;
        const IDX_STRTAB: usize = 2;
        const IDX_SYMTAB: usize = 3;
        const IDX_DBG: usize = 4;
        const IDX_TKINFO: usize = 5;
        let base = 8usize; // first per-kernel slot

        // mk28: kolejnosc sekcji zgodna z nvcc (sm_103a era):
        //   [7]  .nv.info
        //   [8]  .nv.compat            <- compat PRZED .nv.info.K (bylo po)
        //   [9..9+n) .nv.info.Ki
        //   [9+n]    .nv.callgraph
        //   []       .rela.text.Ki     <- empty section, ONLY when the kernel has
        //                              a CALL or static smem (nvcc rule,
        //                              fit of 119 lab kernels: 0 mistakes)
        //   []       .rela.debug_frame
        //   []       .text.Ki
        //   []       .nv.shared.Ki     <- per-kernel shared PRZED reserved
        //   []       .nv.shared.reserved.0
        //   []       .nv.constant0.Ki, .nv.capmerc.text.Ki, merc-rodzina.
        let kernel_needs_rela_text: Vec<bool> = kernels
            .iter()
            .map(|k| k.meta.has_call || k.meta.shared_size as u64 > 0)
            .collect();
        let n_rela_text = kernel_needs_rela_text.iter().filter(|b| **b).count();

        // .nv.compat pod fixed-numeracja
        let idx_compat = base;
        // Per-kernel: .nv.info.K
        let _nv_info_k = |ki: usize| base + 1 + ki;
        let idx_cg = base + 1 + n;
        // per-kernel .rela.text.Ki (subset transformed into a contiguous block)
        // (indices follow the push order; the rela.text block counted as
        // n_rela_text — see the formulas below)
        let _idx_rela_dbg = idx_cg + 1 + n_rela_text;
        // Per-kernel: .text.K
        let text_k = |ki: usize| idx_cg + 2 + n_rela_text + ki;
        // Per-kernel: .nv.shared.<kernel> (PRZED reserved.0)
        let shared_k = |ki: usize| idx_cg + 2 + n_rela_text + n + ki;
        // Shared reservation
        let idx_shared = idx_cg + 2 + n_rela_text + 2 * n;
        // Per-kernel: .nv.constant0.K
        let const0_k = |ki: usize| idx_cg + 3 + n_rela_text + 2 * n + ki;
        // Per-kernel: .nv.capmerc.text.K
        let capmerc_k = |ki: usize| idx_cg + 3 + n_rela_text + 3 * n + ki;
        // Fixed Mercury
        let idx_merc_dbg = idx_cg + 3 + n_rela_text + 4 * n;
        let _idx_merc_info = idx_merc_dbg + 1;
        // Per-kernel: .nv.merc.nv.info.K
        let _merc_info_k = |ki: usize| idx_merc_dbg + 2 + ki;
        // Fixed Mercury (rest)
        let _idx_merc_rela = idx_merc_dbg + 2 + n;
        let idx_merc_shared = idx_merc_dbg + 3 + n;
        let idx_merc_symtab = idx_merc_dbg + 4 + n;
        let total_sections = idx_merc_dbg + 5 + n;

        // ── Build string tables & symbol tables ───────────────────────────
        // Populate shstrtab with all section names in order.
        // We reserve names first so offsets are stable.
        // (StrTable::add returns offset and won't deduplicate; use find later.)

        // Reserve standard shstrtab names
        let shn_shstrtab = self.shstrtab.add(".shstrtab");
        let shn_strtab = self.shstrtab.add(".strtab");
        let shn_symtab = self.shstrtab.add(".symtab");
        let shn_dbg = self.shstrtab.add(".debug_frame");
        let shn_tkinfo = self.shstrtab.add(".note.nv.tkinfo");
        let shn_cuver = self.shstrtab.add(".note.nv.cuinfo");
        let shn_nv_info = self.shstrtab.add(".nv.info");
        let shn_compat = self.shstrtab.add(".nv.compat");
        let shn_cg = self.shstrtab.add(".nv.callgraph");
        let shn_rela_dbg = self.shstrtab.add(".rela.debug_frame");
        let shn_shared = self.shstrtab.add(".nv.shared.reserved.0");
        let shn_merc_dbg = self.shstrtab.add(".nv.merc.debug_frame");
        let shn_merc_info = self.shstrtab.add(".nv.merc.nv.info");
        let shn_merc_rela = self.shstrtab.add(".nv.merc.rela.debug_frame");
        let shn_merc_sh = self.shstrtab.add(".nv.merc.nv.shared.reserved.0");
        let shn_merc_symt = self.shstrtab.add(".nv.merc.symtab");

        // Per-kernel shstrtab names
        let mut shn_nv_info_k: Vec<u32> = Vec::new();
        let mut shn_text_k: Vec<u32> = Vec::new();
        let mut shn_const0_k: Vec<u32> = Vec::new();
        let mut shn_capmerc_k: Vec<u32> = Vec::new();
        let mut shn_merc_info_k: Vec<u32> = Vec::new();
        let mut shn_shared_k: Vec<u32> = Vec::new();
        let mut shn_rela_text_k: Vec<u32> = Vec::new();
        for k in kernels {
            shn_nv_info_k.push(self.shstrtab.add(&format!(".nv.info.{}", k.name)));
            shn_text_k.push(self.shstrtab.add(&format!(".text.{}", k.name)));
            shn_const0_k.push(self.shstrtab.add(&format!(".nv.constant0.{}", k.name)));
            shn_shared_k.push(self.shstrtab.add(&format!(".nv.shared.{}", k.name)));
            shn_capmerc_k.push(self.shstrtab.add(&format!(".nv.capmerc.text.{}", k.name)));
            shn_merc_info_k.push(self.shstrtab.add(&format!(".nv.merc.nv.info.{}", k.name)));
            shn_rela_text_k.push(self.shstrtab.add(&format!(".rela.text.{}", k.name)));
        }

        // ── Build symbol table ────────────────────────────────────────────
        // Symbol layout (N kernels):
        //   [0]       : null
        //   [1..N]    : .text.Ki section syms  (local)
        //   [N+1]     : .nv.reservedSmem.offset0  (WEAK, OBJECT, abs, val=0x40)
        //   [N+2]     : __nv_reservedSMEM_offset_0_alias  (WEAK, shndx=idx_shared)
        //   [N+3]     : .debug_frame section sym  (local)
        //   [N+4]     : .nv.callgraph section sym (local)
        //   [N+5+ki]  : kernel function syms  (GLOBAL) ← sh_info = N+5
        //   [2N+5+ki] : .nv.constant0.Ki section syms (local)
        // (no note section syms — nvcc doesn't emit them)

        let merc_sym_first_global = n + 5; // first GLOBAL in mercury symtab
        let reg_sym_first_global = n + 5; // first GLOBAL in regular symtab = func syms at [N+5+ki]
        let func_sym_idx = |ki: usize| n + 5 + ki;
        let const0_sym_idx = |ki: usize| 2 * n + 5 + ki;
        let _shared_sym_idx = |ki: usize| 3 * n + 5 + ki;
        let _total_syms = 4 * n + 5;

        // Strtab entries for symbol names
        let _stn_empty = 0u32; // null byte at offset 0
        let mut stn_text_k: Vec<u32> = Vec::new();
        let stn_reserved_smem = self.strtab.add(".nv.reservedSmem.offset0");
        let stn_smem_alias = self.strtab.add("__nv_reservedSMEM_offset_0_alias");
        let stn_debug_frame = self.strtab.add(".debug_frame");
        let stn_callgraph = self.strtab.add(".nv.callgraph");
        let mut stn_func_k: Vec<u32> = Vec::new();
        let mut stn_const0_k: Vec<u32> = Vec::new();
        for k in kernels {
            stn_text_k.push(self.strtab.add(&format!(".text.{}", k.name)));
            stn_func_k.push(self.strtab.add(&k.name));
            stn_const0_k.push(self.strtab.add(&format!(".nv.constant0.{}", k.name)));
        }

        // Build raw symtab bytes
        let mut symtab: Vec<u8> = Vec::new();
        // [0] null
        emit_sym(&mut symtab, 0, 0, 0, 0, 0, 0, 0);
        // NOTE: no section syms for .note.nv.tkinfo/.cuver (nvcc doesn't emit them)
        // [1..N] .text.Ki section syms
        for ki in 0..n {
            emit_sym(
                &mut symtab,
                stn_text_k[ki],
                STB_LOCAL,
                STT_SECTION,
                STV_DEFAULT,
                text_k(ki) as u16,
                0,
                0,
            );
        }
        // [N+1] .nv.reservedSmem.offset0 WEAK OBJECT abs
        emit_sym(
            &mut symtab,
            stn_reserved_smem,
            STB_WEAK,
            STT_OBJECT,
            STV_DEFAULT,
            0,
            0x40,   // b10 F-2: vendor constant (was max_shared)
            4,
        );
        // [N+2] __nv_reservedSMEM_offset_0_alias WEAK NOTYPE shared
        emit_sym(
            &mut symtab,
            stn_smem_alias,
            STB_WEAK,
            STT_NOTYPE,
            0xa0,
            idx_shared as u16,
            0x40,   // b10 F-2: vendor constant (was max_shared)
            0,
        );
        // [N+3] .debug_frame section sym
        emit_sym(
            &mut symtab,
            stn_debug_frame,
            STB_LOCAL,
            STT_SECTION,
            STV_DEFAULT,
            IDX_DBG as u16,
            0,
            0,
        );
        // [N+4] .nv.callgraph section sym
        emit_sym(
            &mut symtab,
            stn_callgraph,
            STB_LOCAL,
            STT_SECTION,
            STV_DEFAULT,
            idx_cg as u16,
            0,
            0,
        );
        // [N+5+ki] kernel function syms (GLOBAL, st_other=0x10 per nvcc SM120)
        for ki in 0..n {
            let code_size = kernels[ki].code.len() as u64;
            emit_sym(
                &mut symtab,
                stn_func_k[ki],
                STB_GLOBAL,
                STT_FUNC,
                STV_HIDDEN,
                text_k(ki) as u16,
                0,
                code_size,
            );
        }
        // [2N+5+ki] .nv.constant0.Ki section syms
        for ki in 0..n {
            emit_sym(
                &mut symtab,
                stn_const0_k[ki],
                STB_LOCAL,
                STT_SECTION,
                STV_DEFAULT,
                const0_k(ki) as u16,
                0,
                0,
            );
        }
        // [3N+5+ki] .nv.shared.Ki section syms (for kernels with shared_size > 0)
        // Note: we add strtab entries for shared section names
        let mut stn_shared_k: Vec<u32> = Vec::new();
        for k in kernels {
            stn_shared_k.push(self.strtab.add(&format!(".nv.shared.{}", k.name)));
        }
        for ki in 0..n {
            emit_sym(
                &mut symtab,
                stn_shared_k[ki],
                STB_LOCAL,
                STT_SECTION,
                STV_DEFAULT,
                shared_k(ki) as u16,
                0,
                0,
            );
        }

        // [b10 F-2] .nv.reservedSmem.cap WEAK OBJECT UND value=0x400 --
        // ptxas emits it whenever any kernel carries static smem. Appended
        // AFTER every index-numbered slot (func_sym_idx must not shift).
        if max_shared > 0x40 {
            let stn_reserved_cap = self.strtab.add(".nv.reservedSmem.cap");
            emit_sym(
                &mut symtab,
                stn_reserved_cap,
                STB_WEAK,
                STT_OBJECT,
                STV_DEFAULT,
                0,
                0x400,
                4,
            );
        }


        // ── Build Mercury symtab ──────────────────────────────────────────
        // Same layout as regular symtab, but for Mercury sections:
        //   [0]      null
        //   [1..N]   .nv.capmerc.text.Ki section syms  (local)
        //   [N+1]    .nv.reservedSmem.offset0  (WEAK, same name offsets from regular strtab)
        //   [N+2]    __nv_reservedSMEM_offset_0_alias  (WEAK, shndx=idx_merc_shared)
        //   [N+3]    .nv.merc.debug_frame section sym
        //   [N+4]    .nv.callgraph section sym (references main section)
        //   [N+5+ki] kernel function syms  (GLOBAL, shndx=capmerc_k, other=STV_HIDDEN)

        // Strtab entries for Mercury-specific section names
        let mut stn_capmerc_k: Vec<u32> = Vec::new();
        let stn_merc_debug = self.strtab.add(".nv.merc.debug_frame");
        for k in kernels {
            stn_capmerc_k.push(self.strtab.add(&format!(".nv.capmerc.text.{}", k.name)));
        }

        let mut merc_symtab: Vec<u8> = Vec::new();
        // [0] null
        emit_sym(&mut merc_symtab, 0, 0, 0, 0, 0, 0, 0); // null
                                                         // [1..N] capmerc section syms
        for ki in 0..n {
            emit_sym(
                &mut merc_symtab,
                stn_capmerc_k[ki],
                STB_LOCAL,
                STT_SECTION,
                STV_DEFAULT,
                capmerc_k(ki) as u16,
                0,
                0,
            );
        }
        // [N+1] .nv.reservedSmem.offset0 WEAK OBJECT abs
        emit_sym(
            &mut merc_symtab,
            stn_reserved_smem,
            STB_WEAK,
            STT_OBJECT,
            STV_DEFAULT,
            0,
            0x40,   // b10 F-2: vendor constant (was max_shared)
            4,
        );
        // [N+2] __nv_reservedSMEM_offset_0_alias WEAK NOTYPE merc_shared
        emit_sym(
            &mut merc_symtab,
            stn_smem_alias,
            STB_WEAK,
            STT_NOTYPE,
            0xa0,
            idx_merc_shared as u16,
            0x40,   // b10 F-2: vendor constant (was max_shared)
            0,
        );
        // [N+3] .nv.merc.debug_frame section sym
        emit_sym(
            &mut merc_symtab,
            stn_merc_debug,
            STB_LOCAL,
            STT_SECTION,
            STV_DEFAULT,
            idx_merc_dbg as u16,
            0,
            0,
        );
        // [N+4] .nv.callgraph section sym (references main callgraph)
        emit_sym(
            &mut merc_symtab,
            stn_callgraph,
            STB_LOCAL,
            STT_SECTION,
            STV_DEFAULT,
            idx_cg as u16,
            0,
            0,
        );
        // [N+5+ki] Mercury kernel function syms (GLOBAL, STV_HIDDEN)
        for ki in 0..n {
            let stub_sz = kernels[ki]
                .mercury_stub
                .as_ref()
                .map(|s| s.len() as u64)
                .unwrap_or(CAPMERC_STUB_PADDED);
            emit_sym(
                &mut merc_symtab,
                stn_func_k[ki],
                STB_GLOBAL,
                STT_FUNC,
                STV_HIDDEN,
                capmerc_k(ki) as u16,
                0,
                stub_sz,
            );
        }

        // [b10 F-2] merc mirror of .nv.reservedSmem.cap (tail-appended)
        if max_shared > 0x40 {
            let stn_reserved_cap = self.strtab.add(".nv.reservedSmem.cap");
            emit_sym(
                &mut merc_symtab,
                stn_reserved_cap,
                STB_WEAK,
                STT_OBJECT,
                STV_DEFAULT,
                0,
                0x400,
                4,
            );
        }


        // ── Build section data ────────────────────────────────────────────
        // Section data for .nv.info (global): REGCOUNT, FRAME_SIZE, MIN_STACK_SIZE
        let global_info_data: Vec<u8> = {
            use crate::eiattr::{EiFmt, EiRecord, NvInfoSection};
            let mut records: Vec<EiRecord> = Vec::new();
            for ki in 0..n {
                let k = &kernels[ki];
                let sym = func_sym_idx(ki) as u32;
                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.regcount.to_le_bytes());
                records.push(EiRecord {
                    attr: 0x002f,
                    fmt: EiFmt::SVal,
                    data: d,
                });

                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.frame_size.to_le_bytes());
                records.push(EiRecord {
                    attr: 0x0011,
                    fmt: EiFmt::SVal,
                    data: d,
                });

                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.min_stack_size.to_le_bytes());
                records.push(EiRecord {
                    attr: 0x0012,
                    fmt: EiFmt::SVal,
                    data: d,
                });
            }
            NvInfoSection {
                name: ".nv.info".into(),
                records,
            }
            .to_bytes()
        };

        // Per-kernel .nv.info.K
        let mut per_kernel_info: Vec<Vec<u8>> = Vec::new();
        for ki in 0..n {
            let k = &kernels[ki];
            let sym = func_sym_idx(ki) as u32;
            let const_sym = const0_sym_idx(ki) as u32;
            let data = kernel_info_records(k, sym, const_sym);
            per_kernel_info.push(data.to_bytes());
        }

        // Per-kernel .nv.merc.nv.info.K (Mercury EIATTR with hash)
        let merc_func_sym_idx = |ki: usize| n + 5 + ki; // same offset as regular
        let mut merc_per_kernel_info: Vec<Vec<u8>> = Vec::new();
        for ki in 0..n {
            let k = &kernels[ki];
            let sym = merc_func_sym_idx(ki) as u32;
            let data = build_merc_nv_info_k_legacy(&k.meta, sym);
            merc_per_kernel_info.push(data);
        }

        // .nv.merc.nv.info (global) — same as .nv.info but references merc sym
        let merc_global_info: Vec<u8> = {
            use crate::eiattr::{EiFmt, EiRecord, NvInfoSection};
            let mut records = Vec::new();
            for ki in 0..n {
                let k = &kernels[ki];
                let sym = merc_func_sym_idx(ki) as u32;
                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.regcount.to_le_bytes());
                records.push(EiRecord {
                    attr: 0x002f,
                    fmt: EiFmt::SVal,
                    data: d,
                });

                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.frame_size.to_le_bytes());
                records.push(EiRecord {
                    attr: 0x0011,
                    fmt: EiFmt::SVal,
                    data: d,
                });

                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.min_stack_size.to_le_bytes());
                records.push(EiRecord {
                    attr: 0x0012,
                    fmt: EiFmt::SVal,
                    data: d,
                });
            }
            NvInfoSection {
                name: ".nv.merc.nv.info".into(),
                records,
            }
            .to_bytes()
        };

        // Per-kernel .nv.constant0.K — minimum 0x388 bytes to match nvcc 12.8 SM120
        let mut const0_data: Vec<Vec<u8>> = Vec::new();
        for k in kernels {
            // Parameters start at offset 0x380 in cbank0.
            // The section must cover bytes 0x0 .. 0x380 + total_param_bytes.
            // mk28: nvcc sm_103a has no 0x3A0 threshold (119-lab fit:
            // 0x380 for parameterless, 0x388..0x3a0 for parameterized).
            let cbank_size = 0x380usize + k.meta.cbank_param_size as usize;
            const0_data.push(vec![0u8; pad_to(cbank_size, 4)]);
        }

        // .nv.merc.rela.debug_frame: one entry per kernel, referencing merc func sym
        let merc_rela_data: Vec<u8> = {
            let mut out = Vec::new();
            for ki in 0..n {
                let sym = merc_func_sym_idx(ki) as u64;
                out.extend_from_slice(&0x44u64.to_le_bytes()); // r_offset
                let r_info = (sym << 32) | 0x0001_003d_u64;
                out.extend_from_slice(&r_info.to_le_bytes());
                out.extend_from_slice(&0u64.to_le_bytes()); // r_addend
            }
            out
        };

        // ── Assemble ELF ──────────────────────────────────────────────────
        // Collect section records:
        // Each entry: (name_off, type, flags, data, align, link, info, entsize, nobits_size)

        type SecSpec = (u32, u32, u64, Vec<u8>, u64, u32, u32, u64, Option<u64>);

        let mut secs: Vec<SecSpec> = Vec::new();

        // Helper to push a section spec
        macro_rules! sec {
            ($name:expr, $ty:expr, $fl:expr, $data:expr, $al:expr, $lk:expr, $inf:expr, $es:expr) => {
                secs.push(($name, $ty, $fl, $data, $al, $lk, $inf, $es, None));
            };
            ($name:expr, $ty:expr, $fl:expr, $data:expr, $al:expr, $lk:expr, $inf:expr, $es:expr, nobits($sz:expr)) => {
                secs.push(($name, $ty, $fl, Vec::new(), $al, $lk, $inf, $es, Some($sz)));
            };
        }

        // Fixed sections 4-7
        sec!(shn_dbg, SHT_PROGBITS, 0, vec![], 1, 0, 0, 0); // 4: .debug_frame
        sec!(
            shn_tkinfo,
            SHT_NOTE,
            SHF_NV_TKINFO,
            TKINFO_BYTES.to_vec(),
            4,
            0,
            0,
            0
        ); // 5
           // 6: .note.nv.cuinfo
        let cuver_data = build_cuver_note_legacy();
        sec!(
            shn_cuver,
            SHT_NOTE,
            SHF_NV_CUVER,
            cuver_data,
            4,
            IDX_TKINFO as u32, // sh_link → .note.nv.tkinfo
            idx_compat as u32, // sh_info → .nv.compat
            0
        );
        // 7: .nv.info
        sec!(
            shn_nv_info,
            SHT_CUDA_INFO,
            0,
            global_info_data.clone(),
            4,
            IDX_SYMTAB as u32,
            0,
            0
        );

        // mk28: .nv.compat PRZED .nv.info.K (kolejnosc nvcc sm_103a;
        // dawniej po — rozjazd listy sekcji z oryginalem).
        sec!(
            shn_compat,
            SHT_CUDA_COMPAT,
            0,
            NV_COMPAT_LEGACY.to_vec(),
            4,
            0,
            0,
            0
        );

        // Per-kernel .nv.info.K
        for ki in 0..n {
            sec!(
                shn_nv_info_k[ki],
                SHT_CUDA_INFO,
                SHF_INFO_LINK,
                per_kernel_info[ki].clone(),
                4,
                IDX_SYMTAB as u32,
                text_k(ki) as u32,
                0
            );
        }

        // .nv.callgraph
        sec!(
            shn_cg,
            SHT_CUDA_CALLGRAPH,
            0,
            NV_CALLGRAPH.to_vec(),
            4,
            IDX_SYMTAB as u32,
            0,
            8
        );

        // mk28: empty .rela.text.K per kernel with a CALL or static smem
        // (nvcc rule: the RELA section is present with zero entries; 119-lab fit).
        for ki in 0..n {
            if kernel_needs_rela_text[ki] {
                sec!(
                    shn_rela_text_k[ki],
                    SHT_RELA,
                    SHF_INFO_LINK,
                    vec![],
                    8,
                    IDX_SYMTAB as u32,
                    text_k(ki) as u32,
                    24
                );
            }
        }

        // .rela.debug_frame (content: mk30 — FDE entries require an even
        // pair of frames/internal symbols; section emitted empty when none)
        sec!(
            shn_rela_dbg,
            SHT_RELA,
            SHF_INFO_LINK,
            vec![],
            8,
            IDX_SYMTAB as u32,
            IDX_DBG as u32,
            24
        );

        // Per-kernel .text.K
        for ki in 0..n {
            sec!(
                shn_text_k[ki],
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
                kernels[ki].code.clone(),
                128,
                IDX_SYMTAB as u32,
                func_sym_idx(ki) as u32,
                0
            );
        }

        // Per-kernel .nv.shared.<kernel> (NOBITS, actual shared memory size)
        // sh_info = text section index (via SHF_INFO_LINK), sh_link = 0 (matches nvcc)
        // mk28: kolejnosc nvcc — per-kernel .nv.shared.K PRZED reserved.0.
        for ki in 0..n {
            let sh_size = kernels[ki].meta.shared_size as u64;
            // BUG-483: the declared footprint verbatim (`.shared smem[N]` == sh_size; the PTX
            // path declares ptxas's 0x400 head itself, hand-written SASS declares what it
            // addresses from 0 — the former unconditional `+0x400` cost every hand-written
            // kernel 1 KB per CTA)
            if sh_size > 0 {
                secs.push((
                    shn_shared_k[ki],
                    SHT_NOBITS,
                    SHF_WRITE | SHF_ALLOC | SHF_INFO_LINK,
                    Vec::new(),
                    4,
                    0,
                    text_k(ki) as u32,
                    0,
                    Some(sh_size),
                ));
            } else {
                // Even if shared_size is 0, we still need the section for index consistency
                secs.push((
                    shn_shared_k[ki],
                    SHT_NOBITS,
                    SHF_WRITE | SHF_ALLOC | SHF_INFO_LINK,
                    Vec::new(),
                    4,
                    0,
                    text_k(ki) as u32,
                    0,
                    Some(0),
                ));
            }
        }

        // mk28: .nv.shared.reserved.0 AFTER the per-kernel sections; 0x60 when the kernel
        // uses tmem (UTCA — mkvmem/b_tcgen05), else 0x40 (corpus fit).
        let reserved_sz: u64 = if kernels.iter().any(|k| !k.meta.merc_utca.is_empty()) {
            0x60
        } else {
            0x40
        };
        sec!(
            shn_shared,
            SHT_NOBITS,
            SHF_WRITE | SHF_ALLOC,
            vec![],
            1,
            0,
            0,
            0,
            nobits(reserved_sz)
        );

        // Per-kernel .nv.constant0.K
        for ki in 0..n {
            sec!(
                shn_const0_k[ki],
                SHT_PROGBITS,
                SHF_ALLOC | SHF_INFO_LINK,
                const0_data[ki].clone(),
                4,
                0,
                text_k(ki) as u32,
                0
            );
        }

        // Per-kernel .nv.capmerc.text.K
        for ki in 0..n {
            let stub_owned: Vec<u8>;
            let stub = if let Some(s) = kernels[ki].mercury_stub.as_deref() {
                s
            } else {
                stub_owned = generate_mercury_full(
                    &kernels[ki].code,
                    text_k(ki) as u32, // mk27: ordinal = shndx .text.K (nvcc: t103=12, mkvmem=13)
                    
                    kernels[ki].opcodes.as_deref(),
                    &kernels[ki].meta,
                    crate::elf::sm_from_ef_flags(self.ef_flags) == 100,
                );
                &stub_owned
            };
            sec!(
                shn_capmerc_k[ki],
                SHT_MERC_CAPMERC,
                SHF_MERC,
                stub.to_vec(),
                16,
                idx_merc_symtab as u32,
                (n + 5 + ki) as u32, // sh_info = Mercury func sym index
                0
            );
        }

        // .nv.merc.debug_frame
        sec!(
            shn_merc_dbg,
            SHT_PROGBITS,
            SHF_MERC,
            MERC_DEBUG_FRAME_LEGACY.to_vec(),
            1,
            0,
            0,
            0
        );
        // .nv.merc.nv.info
        sec!(
            shn_merc_info,
            SHT_MERC_INFO,
            SHF_MERC,
            merc_global_info,
            4,
            idx_merc_symtab as u32,
            0,
            0
        );

        // Per-kernel .nv.merc.nv.info.K
        for ki in 0..n {
            sec!(
                shn_merc_info_k[ki],
                SHT_MERC_INFO,
                SHF_MERC_LINK,
                merc_per_kernel_info[ki].clone(),
                4,
                idx_merc_symtab as u32,
                capmerc_k(ki) as u32,
                0
            );
        }

        // .nv.merc.rela.debug_frame
        sec!(
            shn_merc_rela,
            SHT_MERC_RELA,
            SHF_MERC_LINK,
            merc_rela_data,
            8,
            idx_merc_symtab as u32,
            idx_merc_dbg as u32,
            24
        );
        // .nv.merc.nv.shared.reserved.0 (mk28: nvcc emits 32 zero bytes;
        // dawniej 0)
        sec!(
            shn_merc_sh,
            SHT_MERC_RESERVED_SH,
            SHF_MERC | SHF_WRITE | SHF_ALLOC,
            vec![0u8; 32],
            1,
            0,
            0,
            0
        );
        // .nv.merc.symtab
        sec!(
            shn_merc_symt,
            SHT_MERC_SYMTAB,
            SHF_MERC,
            merc_symtab,
            8,
            IDX_STRTAB as u32, // sh_link = .strtab (regular)
            merc_sym_first_global as u32,
            24
        );

        assert_eq!(
            secs.len() + 4,
            total_sections,
            "section count mismatch: {} + 4 != {}",
            secs.len(),
            total_sections
        );

        // ── Write file ────────────────────────────────────────────────────
        let mut out: Vec<u8> = vec![0u8; 64]; // ELF header placeholder

        // 1. shstrtab
        let shstrtab_off = out.len() as u64;
        let shstrtab_data = self.shstrtab.data.clone();
        out.extend_from_slice(&shstrtab_data);

        // 2. strtab
        let strtab_off = out.len() as u64;
        let strtab_data = self.strtab.data.clone();
        out.extend_from_slice(&strtab_data);

        // 3. symtab (align 8)
        align_to(&mut out, 8);
        let symtab_off = out.len() as u64;
        out.extend_from_slice(&symtab);

        // 4+. content sections
        let mut sec_off: Vec<u64> = vec![0; total_sections];
        let mut sec_size: Vec<u64> = vec![0; total_sections];
        // sec[0] = NULL (off=0, size=0)
        // sec[1] = .shstrtab
        sec_off[IDX_SHSTR] = shstrtab_off;
        sec_size[IDX_SHSTR] = shstrtab_data.len() as u64;
        // sec[2] = .strtab
        sec_off[IDX_STRTAB] = strtab_off;
        sec_size[IDX_STRTAB] = strtab_data.len() as u64;
        // sec[3] = .symtab
        sec_off[IDX_SYMTAB] = symtab_off;
        sec_size[IDX_SYMTAB] = symtab.len() as u64;

        for (si, spec) in secs.iter().enumerate() {
            let abs = si + 4; // absolute section index
            let (_, ty, _, data, align, _, _, _, nobits) = spec;
            if *ty != SHT_NOBITS && *ty != SHT_MERC_RESERVED_SH {
                align_to(&mut out, *align as usize);
            }
            sec_off[abs] = out.len() as u64;
            sec_size[abs] = nobits.unwrap_or(data.len() as u64);
            if *ty != SHT_NOBITS && *ty != SHT_MERC_RESERVED_SH {
                out.extend_from_slice(data);
            }
        }

        // Section header table (align 8)
        align_to(&mut out, 8);
        let e_shoff = out.len() as u64;

        // NULL section
        write_shdr(&mut out, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
        // .shstrtab
        write_shdr(
            &mut out,
            shn_shstrtab,
            SHT_STRTAB,
            0,
            0,
            sec_off[IDX_SHSTR],
            sec_size[IDX_SHSTR],
            0,
            0,
            1,
            0,
        );
        // .strtab
        write_shdr(
            &mut out,
            shn_strtab,
            SHT_STRTAB,
            0,
            0,
            sec_off[IDX_STRTAB],
            sec_size[IDX_STRTAB],
            0,
            0,
            1,
            0,
        );
        // .symtab
        write_shdr(
            &mut out,
            shn_symtab,
            SHT_SYMTAB,
            0,
            0,
            sec_off[IDX_SYMTAB],
            sec_size[IDX_SYMTAB],
            IDX_STRTAB as u32,
            reg_sym_first_global as u32,
            8,
            24,
        );
        // Content sections
        for (si, spec) in secs.iter().enumerate() {
            let abs = si + 4;
            let (name_off, ty, flags, _, align, link, info, entsize, _) = spec;
            write_shdr(
                &mut out,
                *name_off,
                *ty,
                *flags,
                0,
                sec_off[abs],
                sec_size[abs],
                *link,
                *info,
                *align,
                *entsize,
            );
        }

        // ── Program headers ───────────────────────────────────────────────
        // Matching nvcc 12.8 layout:
        //  [0] PT_PHDR(R)  → covers PHDR table itself
        //  [1] PT_LOAD(R)  → same as PHDR table (standard CUDA convention)
        //  [2] PT_LOAD(RX) → .text sections
        //  [3] PT_LOAD(RW) → .nv.shared.reserved.0 (NOBITS, memsz only)
        //  [4] PT_LOAD(R)  → .nv.constant0 sections

        align_to(&mut out, 8);
        let e_phoff = out.len() as u64;

        const PHDR_COUNT: u16 = 5;
        let phdr_size = PHDR_COUNT as u64 * 56;

        // Find file ranges for text and const sections
        let text_start = sec_off[text_k(0)];
        let text_end = text_start + (0..n).map(|ki| sec_size[text_k(ki)]).sum::<u64>();

        // vendor footprint (smem: footprint + 0x40; else 0x40) — BUG-483: the declared
        // footprint already covers ptxas's 0x400 head where the layout has one
        let shared_memsz: u64 = if max_shared > 0x40 { max_shared + 0x40 } else { 0x40 };
        let shared_filesz: u64 = 0;

        let const_start = sec_off[const0_k(0)];
        let const_end = const_start + (0..n).map(|ki| sec_size[const0_k(ki)]).sum::<u64>();

        // PT_PHDR
        write_phdr(&mut out, 0x6, 0x4, e_phoff, 0, phdr_size, phdr_size, 8);
        // PT_LOAD R (same as PHDR, from start of file up to text)
        write_phdr(&mut out, 0x1, 0x4, e_phoff, 0, phdr_size, phdr_size, 8);
        // PT_LOAD RX (.text)
        write_phdr(
            &mut out,
            0x1,
            0x5,
            text_start,
            0,
            text_end - text_start,
            text_end - text_start,
            8,
        );
        // PT_LOAD RW (.nv.shared.reserved.0)
        let shared_file_off = sec_off[idx_shared]; // = text_end (NOBITS shares offset)
        write_phdr(
            &mut out,
            0x1,
            0x6,
            shared_file_off,
            0,
            shared_filesz,
            shared_memsz,
            8,
        );
        // PT_LOAD R (.nv.constant0)
        write_phdr(
            &mut out,
            0x1,
            0x4,
            const_start,
            0,
            const_end - const_start,
            const_end - const_start,
            8,
        );

        // ── Finalise ELF header ───────────────────────────────────────────
        let e_shnum = total_sections as u16;
        write_elf_header_flags(
            &mut out[..64],
            e_shoff,
            e_shnum,
            IDX_SHSTR as u16,
            e_phoff,
            PHDR_COUNT,
            self.ef_flags,
        );

        Ok(out)
    }

    fn build(mut self, kernels: &[KernelEntry]) -> Result<Vec<u8>> {
        // Sovereign nvcc-13.3 companion emission (.debug_frame/.nv.merc.*
        // laws; docs/MERC13_COMPANIONS.md) is the DEFAULT since 2026-08-24
        // (owner decision; chain anchor migrates rt98 3d15ab6a ->
        // 6a58a60642b913697d8ba3a3b9168504, .text bit-identical).
        // CUBIT_MERC13=0 forces the byte-legacy builder (frozen-chain repro).
        if !merc13_enabled() {
            return self.build_legacy(kernels);
        }
        let n = kernels.len();
        // Compute shared memory size: max of 0x40 (minimum) and all kernels' shared_size
        let max_shared: u64 = kernels
            .iter()
            .map(|k| k.meta.shared_size as u64)
            .max()
            .unwrap_or(0)
            .max(0x40);
        // ── Pre-compute section indices ───────────────────────────────────
        // Fixed headers
        const IDX_SHSTR: usize = 1;
        const IDX_STRTAB: usize = 2;
        const IDX_SYMTAB: usize = 3;
        const IDX_DBG: usize = 4;
        const IDX_TKINFO: usize = 5;
        const IDX_CUVER: usize = 6;
        let base = 8usize; // first per-kernel slot

        // mk28: kolejnosc sekcji zgodna z nvcc (sm_103a era):
        //   [7]  .nv.info
        //   [8]  .nv.compat            <- compat PRZED .nv.info.K (bylo po)
        //   [9..9+n) .nv.info.Ki
        //   [9+n]    .nv.callgraph
        //   []       .rela.text.Ki     <- empty section, ONLY when the kernel has
        //                              a CALL or static smem (nvcc rule,
        //                              fit of 119 lab kernels: 0 mistakes)
        //   []       .rela.debug_frame
        //   []       .text.Ki
        //   []       .nv.shared.Ki     <- per-kernel shared PRZED reserved
        //   []       .nv.shared.reserved.0
        //   []       .nv.constant0.Ki, .nv.capmerc.text.Ki, merc-rodzina.
        let kernel_needs_rela_text: Vec<bool> = kernels
            .iter()
            .map(|k| k.meta.has_call || k.meta.shared_size as u64 > 0)
            .collect();
        let n_rela_text = kernel_needs_rela_text.iter().filter(|b| **b).count();
        // nvcc law (13.3 + 12.8): `.nv.shared.<K>` (section and both syms)
        // exists ONLY for kernels with static smem; 0-smem kernels contribute
        // nothing. smem_ki = ordered list of smem-carrying kernel indices.
        let smem_ki: Vec<usize> = (0..n).filter(|&ki| kernels[ki].meta.shared_size > 0).collect();
        let n_smem = smem_ki.len();
        let smem_pos = |ki: usize| smem_ki.iter().position(|&x| x == ki);

        // .nv.compat pod fixed-numeracja
        let idx_compat = base;
        // Per-kernel: .nv.info.K
        let _nv_info_k = |ki: usize| base + 1 + ki;
        let idx_cg = base + 1 + n;
        // per-kernel .rela.text.Ki (subset transformed into a contiguous block)
        // (indices follow the push order; the rela.text block counted as
        // n_rela_text — see the formulas below)
        let _idx_rela_dbg = idx_cg + 1 + n_rela_text;
        // Per-kernel: .text.K
        let text_k = |ki: usize| idx_cg + 2 + n_rela_text + ki;
        // Per-kernel: .nv.shared.<kernel> (PRZED reserved.0; smem kernels only)
        let shared_k = |ki: usize| {
            idx_cg + 2 + n_rela_text + n + smem_pos(ki).expect("smem kernel")
        };
        // Shared reservation
        let idx_shared = idx_cg + 2 + n_rela_text + n + n_smem;
        // Per-kernel: .nv.constant0.K
        let const0_k = |ki: usize| idx_cg + 3 + n_rela_text + n + n_smem + ki;
        // Per-kernel: .nv.capmerc.text.K
        let capmerc_k = |ki: usize| idx_cg + 3 + n_rela_text + 2 * n + n_smem + ki;
        // Fixed Mercury
        let idx_merc_dbg = idx_cg + 3 + n_rela_text + 3 * n + n_smem;
        let _idx_merc_info = idx_merc_dbg + 1;
        // Per-kernel: .nv.merc.nv.info.K
        let _merc_info_k = |ki: usize| idx_merc_dbg + 2 + ki;
        // Fixed Mercury (rest)
        let _idx_merc_rela = idx_merc_dbg + 2 + n;
        let idx_merc_shared = idx_merc_dbg + 3 + n;
        let idx_merc_symtab = idx_merc_dbg + 4 + n;
        let total_sections = idx_merc_dbg + 5 + n;

        // ── Mercury capsules (hoisted): needed up-front for the Mercury
        // func st_size (symtab), FDE ranges (debug frames), EXIT offsets and
        // the section bodies. Law: st_size = align16(capsule len) (phase-1).
        let mut capsules: Vec<Vec<u8>> = Vec::with_capacity(n);
        let mut merc_sizes: Vec<u64> = Vec::with_capacity(n);
        let mut sass_exits: Vec<Vec<u32>> = Vec::with_capacity(n);
        for (ki, k) in kernels.iter().enumerate() {
            let cap: Vec<u8> = if let Some(st) = k.mercury_stub.as_deref() {
                st.to_vec()
            } else {
                generate_mercury_full(
                    &k.code,
                    text_k(ki) as u32, // mk27: ordinal = shndx .text.K (nvcc: t103=12, mkvmem=13)
                    k.opcodes.as_deref(),
                    &k.meta,
                    crate::elf::sm_from_ef_flags(self.ef_flags) == 100,
                )
            };
            merc_sizes.push(merc_st_size(cap.len()));
            capsules.push(cap);
            sass_exits.push(if k.meta.exit_offsets.is_empty() {
                scan_sass_exits(&k.code)
            } else {
                k.meta.exit_offsets.clone()
            });
        }

        // ── Build string tables & symbol tables ───────────────────────────
        // nvcc 13.3 interner law (verified 1- and 2-kernel, smem/no-smem):
        // BOTH tables intern a fixed header, then a per-kernel trio, with the
        // smem-anchor cluster once after kernel 0's trio, then the frame/
        // callgraph names, then func names (strtab only), then const0 names;
        // .rel(.a).text/.debug_frame + .symtab_shndx + .nv.prototype names are
        // interned even when no such section/symbol exists. Names of
        // .nv.shared.K / .rela.text.K are interned per law regardless of the
        // sections' presence.
        let mut sh_order: Vec<String> = [".shstrtab", ".strtab", ".symtab", ".symtab_shndx", ".note.nv.tkinfo",
            ".note.nv.cuinfo", ".nv.info", ".nv.compat"].iter().map(|s| s.to_string()).collect();
        for (ki, k) in kernels.iter().enumerate() {
            sh_order.push(format!(".text.{}", k.name));
            sh_order.push(format!(".nv.info.{}", k.name));
            sh_order.push(format!(".nv.shared.{}", k.name));
            if ki == 0 {
                sh_order.push(".nv.shared.reserved.0".into());
            }
            if kernel_needs_rela_text[ki] {
                sh_order.push(format!(".rel.text.{}", k.name));
                sh_order.push(format!(".rela.text.{}", k.name));
            }
        }
        for nm in [".debug_frame", ".rel.debug_frame", ".rela.debug_frame", ".nv.callgraph", ".nv.prototype"] {
            sh_order.push(nm.into());
        }
        for k in kernels {
            sh_order.push(format!(".nv.constant0.{}", k.name));
        }
        for k in kernels {
            sh_order.push(format!(".nv.capmerc.text.{}", k.name));
        }
        sh_order.push(".nv.merc.debug_frame".into());
        sh_order.push(".nv.merc.nv.info".into());
        for k in kernels {
            sh_order.push(format!(".nv.merc.nv.info.{}", k.name));
        }
        for (ki, k) in kernels.iter().enumerate() {
            if kernel_needs_rela_text[ki] {
                sh_order.push(format!(".nv.merc.rela.text.{}", k.name));
            }
        }
        sh_order.push(".nv.merc.rela.debug_frame".into());
        sh_order.push(".nv.merc.nv.shared.reserved.0".into());
        sh_order.push(".nv.merc.symtab".into());
        let mut sh_map: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
        self.shstrtab = StrTable::new();
        for nm in &sh_order {
            sh_map.insert(nm.clone(), self.shstrtab.add(nm));
        }
        let shn = |name: &str| -> u32 { *sh_map.get(name).unwrap_or_else(|| panic!("shstrtab law missing {name}")) };

        let mut st_order: Vec<String> = [".shstrtab", ".strtab", ".symtab", ".symtab_shndx", ".note.nv.tkinfo",
            ".note.nv.cuinfo", ".nv.info", ".nv.compat"].iter().map(|s| s.to_string()).collect();
        for (ki, k) in kernels.iter().enumerate() {
            st_order.push(format!(".text.{}", k.name));
            st_order.push(format!(".nv.info.{}", k.name));
            st_order.push(format!(".nv.shared.{}", k.name));
            if ki == 0 {
                st_order.push(".nv.reservedSmem.offset0".into());
                st_order.push(".nv.shared.reserved.0".into());
                st_order.push("__nv_reservedSMEM_offset_0_alias".into());
                if n_smem > 0 {
                    st_order.push(".nv.reservedSmem.cap".into());
                }
            }
            if kernel_needs_rela_text[ki] {
                st_order.push(format!(".rel.text.{}", k.name));
                st_order.push(format!(".rela.text.{}", k.name));
            }
        }
        for nm in [".debug_frame", ".rel.debug_frame", ".rela.debug_frame", ".nv.callgraph", ".nv.prototype"] {
            st_order.push(nm.into());
        }
        for k in kernels {
            st_order.push(k.name.clone());
        }
        for k in kernels {
            st_order.push(format!(".nv.constant0.{}", k.name));
        }
        let mut st_map: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
        for nm in &st_order {
            st_map.insert(nm.clone(), self.strtab.add(nm));
        }
        let stn = |name: &str| -> u32 { *st_map.get(name).unwrap_or_else(|| panic!("strtab law missing {name}")) };

        let shn_shstrtab = shn(".shstrtab");
        let shn_strtab = shn(".strtab");
        let shn_symtab = shn(".symtab");
        let shn_dbg = shn(".debug_frame");
        let shn_tkinfo = shn(".note.nv.tkinfo");
        let shn_cuver = shn(".note.nv.cuinfo");
        let shn_nv_info = shn(".nv.info");
        let shn_compat = shn(".nv.compat");
        let shn_cg = shn(".nv.callgraph");
        let shn_rela_dbg = shn(".rela.debug_frame");
        let shn_shared = shn(".nv.shared.reserved.0");
        let shn_merc_dbg = shn(".nv.merc.debug_frame");
        let shn_merc_info = shn(".nv.merc.nv.info");
        let shn_merc_rela = shn(".nv.merc.rela.debug_frame");
        let shn_merc_sh = shn(".nv.merc.nv.shared.reserved.0");
        let shn_merc_symt = shn(".nv.merc.symtab");
        let mut shn_nv_info_k: Vec<u32> = Vec::new();
        let mut shn_text_k: Vec<u32> = Vec::new();
        let mut shn_const0_k: Vec<u32> = Vec::new();
        let mut shn_capmerc_k: Vec<u32> = Vec::new();
        let mut shn_merc_info_k: Vec<u32> = Vec::new();
        let mut shn_shared_k: Vec<u32> = Vec::new();
        let mut shn_rela_text_k: Vec<u32> = Vec::new();
        for k in kernels {
            shn_nv_info_k.push(shn(&format!(".nv.info.{}", k.name)));
            shn_text_k.push(shn(&format!(".text.{}", k.name)));
            shn_const0_k.push(shn(&format!(".nv.constant0.{}", k.name)));
            shn_shared_k.push(shn(&format!(".nv.shared.{}", k.name)));
            shn_capmerc_k.push(shn(&format!(".nv.capmerc.text.{}", k.name)));
            shn_merc_info_k.push(shn(&format!(".nv.merc.nv.info.{}", k.name)));
            if kernel_needs_rela_text[shn_rela_text_k.len()] {
                shn_rela_text_k.push(shn(&format!(".rela.text.{}", k.name)));
            } else {
                shn_rela_text_k.push(0); // unused placeholder (name only interned when needed)
            }
        }

        // ── Build symbol table ────────────────────────────────────────────
        // Symbol layout (nvcc 13.3 law; verified on 9 vendor cubins):
        //   [0]         : null
        //   [1]         : .note.nv.tkinfo section sym  (local)   <- 13.3-only
        //   [2]         : .note.nv.cuinfo section sym  (local)   <- 13.3-only
        //   [3..3+N)    : .text.Ki section syms  (local)
        //   [3+N..+Nsh) : .nv.shared.Ki section syms  (smem kernels only)
        //   [B0]        : .nv.reservedSmem.offset0  (WEAK OBJECT UND val=0x40 size=4)
        //   [B0+1]      : __nv_reservedSMEM_offset_0_alias  (WEAK NOTYPE 0xa0,
        //                 shndx=.nv.shared.reserved.0, val=0x40)
        //   [B0+2]      : .nv.reservedSmem.cap (WEAK OBJECT UND val=0x400 size=4)
        //                 -- only when any kernel carries static smem (b10 F-2)
        //   [B1]        : .debug_frame section sym  (local)
        //   [B1+1]      : .nv.callgraph section sym  (local)
        //   [B1+2+ki]   : kernel func syms  (GLOBAL, hidden, size=code len)
        //   [B2+ki]     : .nv.constant0.Ki section syms  (local)
        // sh_info = total symbol count (13.3 quirk; 12.8 used first-global).
        let has_cap = n_smem > 0;
        // Layout law (13.3, multi-kernel verified): [null,tk,cu, (per kernel:
        // .text.Ki, [.nv.shared.Ki if smem], and right after kernel 0's own
        // entries the anchor cluster: reserved.offset0, alias, [cap if any
        // smem]) , .debug_frame, .nv.callgraph, funcs, const0-syms].
        let sym_dbg = 3 + n + n_smem + 2 + has_cap as usize;
        let sym_cg = sym_dbg + 1;
        let func_sym_idx = |ki: usize| sym_cg + 1 + ki;
        let const0_sym_idx = |ki: usize| sym_cg + 1 + n + ki;
        let sym_total = sym_cg + 1 + 2 * n;

        // Strtab entries for symbol names (from the 13.3 interner law table)
        let stn_tkinfo = stn(".note.nv.tkinfo");
        let stn_cuinfo = stn(".note.nv.cuinfo");
        let mut stn_text_k: Vec<u32> = Vec::new();
        let stn_reserved_smem = stn(".nv.reservedSmem.offset0");
        let stn_smem_alias = stn("__nv_reservedSMEM_offset_0_alias");
        let stn_debug_frame = stn(".debug_frame");
        let stn_callgraph = stn(".nv.callgraph");
        let mut stn_func_k: Vec<u32> = Vec::new();
        let mut stn_const0_k: Vec<u32> = Vec::new();
        let mut stn_shared_k: Vec<u32> = Vec::new();
        for k in kernels {
            stn_text_k.push(stn(&format!(".text.{}", k.name)));
            stn_func_k.push(stn(&k.name.clone()));
            stn_const0_k.push(stn(&format!(".nv.constant0.{}", k.name)));
            stn_shared_k.push(stn(&format!(".nv.shared.{}", k.name)));
        }

        // Build raw symtab bytes
        let mut symtab: Vec<u8> = Vec::new();
        emit_sym(&mut symtab, 0, 0, 0, 0, 0, 0, 0); // [0] null
        emit_sym(&mut symtab, stn_tkinfo, STB_LOCAL, STT_SECTION, STV_DEFAULT, IDX_TKINFO as u16, 0, 0);
        emit_sym(&mut symtab, stn_cuinfo, STB_LOCAL, STT_SECTION, STV_DEFAULT, IDX_CUVER as u16, 0, 0);
        for ki in 0..n {
            emit_sym(
                &mut symtab,
                stn_text_k[ki],
                STB_LOCAL,
                STT_SECTION,
                STV_DEFAULT,
                text_k(ki) as u16,
                0,
                0,
            );
            if kernels[ki].meta.shared_size > 0 {
                emit_sym(
                    &mut symtab,
                    stn_shared_k[ki],
                    STB_LOCAL,
                    STT_SECTION,
                    STV_DEFAULT,
                    shared_k(ki) as u16,
                    0,
                    0,
                );
            }
            if ki == 0 {
                // smem-anchor cluster sits right after kernel 0's own syms
                emit_sym(&mut symtab, stn_reserved_smem, STB_WEAK, STT_OBJECT, STV_DEFAULT, 0, 0x40, 4);
                emit_sym(&mut symtab, stn_smem_alias, STB_WEAK, STT_NOTYPE, 0xa0, idx_shared as u16, 0x40, 0);
                if has_cap {
                    let stn_reserved_cap = stn(".nv.reservedSmem.cap");
                    emit_sym(&mut symtab, stn_reserved_cap, STB_WEAK, STT_OBJECT, STV_DEFAULT, 0, 0x400, 4);
                }
            }
        }
        emit_sym(&mut symtab, stn_debug_frame, STB_LOCAL, STT_SECTION, STV_DEFAULT, IDX_DBG as u16, 0, 0);
        emit_sym(&mut symtab, stn_callgraph, STB_LOCAL, STT_SECTION, STV_DEFAULT, idx_cg as u16, 0, 0);
        // kernel function syms (GLOBAL, st_other=0x10 per nvcc)
        for ki in 0..n {
            emit_sym(
                &mut symtab,
                stn_func_k[ki],
                STB_GLOBAL,
                STT_FUNC,
                STV_HIDDEN,
                text_k(ki) as u16,
                0,
                kernels[ki].code.len() as u64,
            );
        }
        // .nv.constant0.Ki section syms
        for ki in 0..n {
            emit_sym(
                &mut symtab,
                stn_const0_k[ki],
                STB_LOCAL,
                STT_SECTION,
                STV_DEFAULT,
                const0_k(ki) as u16,
                0,
                0,
            );
        }
        debug_assert_eq!(symtab.len(), sym_total * 24);

        // ── Build Mercury symtab ──────────────────────────────────────────
        // nvcc 13.3 law (12.8 agrees except the note syms):
        //   [0]         : null
        //   [1]         : .note.nv.tkinfo section sym
        //   [2]         : .note.nv.cuinfo section sym
        //   [3..3+N)    : ".text.Ki" syms -> .nv.capmerc.text.Ki  (the mercury
        //                 *domain* uses the short name for its text!)
        //   [3+N..+Nsh) : .nv.shared.Ki syms -> *plain* .nv.shared.Ki (smem only)
        //   [M0]        : .nv.reservedSmem.offset0  (WEAK OBJECT UND val=0 size=4)
        //   [M0+1]      : __nv_reservedSMEM_offset_0_alias (WEAK NOTYPE 0xa0,
        //                 shndx=.nv.merc.nv.shared.reserved.0, val=0)
        //   [M0+2]      : .nv.reservedSmem.cap (WEAK OBJECT UND val=0 size=4) if smem
        //   [M1]        : ".debug_frame" sym -> .nv.merc.debug_frame
        //   [M1+1]      : .nv.callgraph sym -> main callgraph
        //   [M1+2+ki]   : Mercury func syms (GLOBAL, hidden, shndx=capmerc,
        //                 size = mercury func st_size)
        // sh_info = first GLOBAL index (both generations).
        let merc_head = 3 + n + n_smem;
        let merc_dbg_sym = merc_head + 2 + has_cap as usize;
        let merc_cg_sym = merc_dbg_sym + 1;
        let merc_func_sym_idx = |ki: usize| merc_cg_sym + 1 + ki;
        let merc_sym_first_global = merc_cg_sym + 1;
        let merc_total = merc_cg_sym + 1 + n;

        let mut merc_symtab: Vec<u8> = Vec::new();
        emit_sym(&mut merc_symtab, 0, 0, 0, 0, 0, 0, 0); // null
        emit_sym(&mut merc_symtab, stn_tkinfo, STB_LOCAL, STT_SECTION, STV_DEFAULT, IDX_TKINFO as u16, 0, 0);
        emit_sym(&mut merc_symtab, stn_cuinfo, STB_LOCAL, STT_SECTION, STV_DEFAULT, IDX_CUVER as u16, 0, 0);
        for ki in 0..n {
            // ".text.K" name pointing at the capmerc section (merc-domain law)
            emit_sym(
                &mut merc_symtab,
                stn_text_k[ki],
                STB_LOCAL,
                STT_SECTION,
                STV_DEFAULT,
                capmerc_k(ki) as u16,
                0,
                0,
            );
            if kernels[ki].meta.shared_size > 0 {
                // .nv.shared.K sym pointing at the *plain* shared section
                emit_sym(
                    &mut merc_symtab,
                    stn_shared_k[ki],
                    STB_LOCAL,
                    STT_SECTION,
                    STV_DEFAULT,
                    shared_k(ki) as u16,
                    0,
                    0,
                );
            }
            if ki == 0 {
                emit_sym(&mut merc_symtab, stn_reserved_smem, STB_WEAK, STT_OBJECT, STV_DEFAULT, 0, 0, 4);
                emit_sym(&mut merc_symtab, stn_smem_alias, STB_WEAK, STT_NOTYPE, 0xa0, idx_merc_shared as u16, 0, 0);
                if has_cap {
                    let stn_reserved_cap = stn(".nv.reservedSmem.cap");
                    emit_sym(&mut merc_symtab, stn_reserved_cap, STB_WEAK, STT_OBJECT, STV_DEFAULT, 0, 0, 4);
                }
            }
        }
        emit_sym(&mut merc_symtab, stn_debug_frame, STB_LOCAL, STT_SECTION, STV_DEFAULT, idx_merc_dbg as u16, 0, 0);
        emit_sym(&mut merc_symtab, stn_callgraph, STB_LOCAL, STT_SECTION, STV_DEFAULT, idx_cg as u16, 0, 0);
        for ki in 0..n {
            emit_sym(
                &mut merc_symtab,
                stn_func_k[ki],
                STB_GLOBAL,
                STT_FUNC,
                STV_HIDDEN,
                capmerc_k(ki) as u16,
                0,
                merc_sizes[ki],
            );
        }
        debug_assert_eq!(merc_symtab.len(), merc_total * 24);

        // ── Build section data ────────────────────────────────────────────
        // Section data for .nv.info (global): REGCOUNT, FRAME_SIZE, MIN_STACK_SIZE
        let global_info_data: Vec<u8> = {
            use crate::eiattr::{EiFmt, EiRecord, NvInfoSection};
            let mut records: Vec<EiRecord> = Vec::new();
            // nvcc 13.3 interleave (multi-kernel law): REGCOUNT(2f) +
            // FRAME_SIZE(11) per kernel in REVERSE order, then
            // MIN_STACK_SIZE(12) in FORWARD order.
            for ki in (0..n).rev() {
                let k = &kernels[ki];
                let sym = func_sym_idx(ki) as u32;
                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.regcount.to_le_bytes());
                records.push(EiRecord {
                    attr: 0x002f,
                    fmt: EiFmt::SVal,
                    data: d,
                });

                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.frame_size.to_le_bytes());
                records.push(EiRecord {
                    attr: 0x0011,
                    fmt: EiFmt::SVal,
                    data: d,
                });
            }
            for ki in 0..n {
                let k = &kernels[ki];
                let sym = func_sym_idx(ki) as u32;
                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.min_stack_size.to_le_bytes());
                records.push(EiRecord {
                    attr: 0x0012,
                    fmt: EiFmt::SVal,
                    data: d,
                });
            }
            NvInfoSection {
                name: ".nv.info".into(),
                records,
            }
            .to_bytes()
        };

        // Per-kernel .nv.info.K
        let mut per_kernel_info: Vec<Vec<u8>> = Vec::new();
        for ki in 0..n {
            let k = &kernels[ki];
            let sym = func_sym_idx(ki) as u32;
            let const_sym = const0_sym_idx(ki) as u32;
            let data = kernel_info_records(k, sym, const_sym);
            per_kernel_info.push(data.to_bytes());
        }

        // Per-kernel .nv.merc.nv.info.K (Mercury EIATTR, nvcc 13.3 law)
        let mut merc_per_kernel_info: Vec<Vec<u8>> = Vec::new();
        for ki in 0..n {
            let k = &kernels[ki];
            let data = build_merc_nv_info_13(&k.meta, merc_sizes[ki], &sass_exits[ki]);
            merc_per_kernel_info.push(data);
        }

        // .nv.merc.nv.info (global), nvcc law (both generations): REGCOUNT(2f)
        // and FRAME_SIZE(11) per Mercury func in REVERSE kernel order, then
        // MIN_STACK_SIZE(12) in FORWARD order. The REGCOUNT value is the
        // SASS regcount capped at 16 (verified 4/8/10/12/16 across vendors;
        // 544-ins kernel: 32 -> 16). Frame/stack of the Mercury func = 0.
        let merc_global_info: Vec<u8> = {
            use crate::eiattr::{EiFmt, EiRecord, NvInfoSection};
            let mut records = Vec::new();
            for ki in (0..n).rev() {
                let k = &kernels[ki];
                let sym = merc_func_sym_idx(ki) as u32;
                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&k.meta.regcount.min(16).to_le_bytes());
                records.push(EiRecord { attr: 0x002f, fmt: EiFmt::SVal, data: d });
                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&0u32.to_le_bytes());
                records.push(EiRecord { attr: 0x0011, fmt: EiFmt::SVal, data: d });
            }
            for ki in 0..n {
                let sym = merc_func_sym_idx(ki) as u32;
                let mut d = sym.to_le_bytes().to_vec();
                d.extend_from_slice(&0u32.to_le_bytes());
                records.push(EiRecord { attr: 0x0012, fmt: EiFmt::SVal, data: d });
            }
            NvInfoSection {
                name: ".nv.merc.nv.info".into(),
                records,
            }
            .to_bytes()
        };

        // .debug_frame + .nv.merc.debug_frame (per-kernel [CIE][FDE] pairs),
        // and their .rela sections. Fallback (documented in merc.md): a kernel
        // with no discovered EXIT keeps an EMPTY .debug_frame/rela (legacy
        // behavior) rather than emitting a wrong CFI program.
        let all_have_exits = sass_exits.iter().all(|e| !e.is_empty());
        let mut debug_frame_data: Vec<u8> = Vec::new();
        let mut merc_debug_frame_data: Vec<u8> = Vec::new();
        let mut fde_block_off: Vec<u64> = Vec::with_capacity(n);
        for ki in 0..n {
            // Mercury domain: always computable (program is range-driven).
            let mcie_off = merc_debug_frame_data.len() as u64;
            merc_debug_frame_data.extend_from_slice(&dwarf_cie(1));
            merc_debug_frame_data
                .extend_from_slice(&dwarf_fde(mcie_off, merc_sizes[ki], &merc_fde_program(merc_sizes[ki])));
            if !all_have_exits {
                continue;
            }
            let cie_off = debug_frame_data.len() as u64;
            fde_block_off.push(cie_off);
            debug_frame_data.extend_from_slice(&dwarf_cie(4));
            debug_frame_data.extend_from_slice(&dwarf_fde(
                cie_off,
                kernels[ki].code.len() as u64,
                &sass_fde_program(&sass_exits[ki]),
            ));
        }
        // .rela.debug_frame entries, REVERSE kernel order (13.3 multi-kernel
        // law), targeting FDE initial_location (block + 0x44, PC32 -> func sym).
        let mut rela_debug_data: Vec<u8> = Vec::new();
        if all_have_exits {
            for ki in (0..n).rev() {
                rela_debug_data.extend_from_slice(&(fde_block_off[ki] + 0x44).to_le_bytes());
                let r_info = ((func_sym_idx(ki) as u64) << 32) | 2; // R_X86_64_PC32
                rela_debug_data.extend_from_slice(&r_info.to_le_bytes());
                rela_debug_data.extend_from_slice(&0u64.to_le_bytes());
            }
        }

        // Per-kernel .nv.constant0.K — minimum 0x388 bytes to match nvcc 12.8 SM120
        let mut const0_data: Vec<Vec<u8>> = Vec::new();
        for k in kernels {
            // Parameters start at offset 0x380 in cbank0.
            // The section must cover bytes 0x0 .. 0x380 + total_param_bytes.
            // mk28: nvcc sm_103a has no 0x3A0 threshold (119-lab fit:
            // 0x380 for parameterless, 0x388..0x3a0 for parameterized).
            // nvcc 13.3 law: exact end, no alignment pad (0x394 for a 0x14 block).
            let cbank_size = 0x380usize + k.meta.cbank_param_size as usize;
            const0_data.push(vec![0u8; cbank_size]);
        }

        // .nv.merc.rela.debug_frame: one entry per kernel in REVERSE kernel
        // order (13.3 law), targeting FDE initial_location (block + 0x44),
        // referencing the merc func sym.
        let merc_rela_data: Vec<u8> = {
            let mut out = Vec::new();
            for ki in (0..n).rev() {
                let sym = merc_func_sym_idx(ki) as u64;
                out.extend_from_slice(&(0x44u64 + 0x70 * ki as u64).to_le_bytes()); // r_offset
                let r_info = (sym << 32) | 0x0001_003d_u64;
                out.extend_from_slice(&r_info.to_le_bytes());
                out.extend_from_slice(&0u64.to_le_bytes()); // r_addend
            }
            out
        };

        // ── Assemble ELF ──────────────────────────────────────────────────
        // Collect section records:
        // Each entry: (name_off, type, flags, data, align, link, info, entsize, nobits_size)

        type SecSpec = (u32, u32, u64, Vec<u8>, u64, u32, u32, u64, Option<u64>);

        let mut secs: Vec<SecSpec> = Vec::new();

        // Helper to push a section spec
        macro_rules! sec {
            ($name:expr, $ty:expr, $fl:expr, $data:expr, $al:expr, $lk:expr, $inf:expr, $es:expr) => {
                secs.push(($name, $ty, $fl, $data, $al, $lk, $inf, $es, None));
            };
            ($name:expr, $ty:expr, $fl:expr, $data:expr, $al:expr, $lk:expr, $inf:expr, $es:expr, nobits($sz:expr)) => {
                secs.push(($name, $ty, $fl, Vec::new(), $al, $lk, $inf, $es, Some($sz)));
            };
        }

        // Fixed sections 4-7
        sec!(shn_dbg, SHT_PROGBITS, 0, debug_frame_data, 1, 0, 0, 0); // 4: .debug_frame
        sec!(
            shn_tkinfo,
            SHT_NOTE,
            SHF_NV_TKINFO,
            TKINFO_BYTES.to_vec(),
            4,
            0,
            0,
            0
        ); // 5
           // 6: .note.nv.cuinfo
        let cuver_data = build_cuver_note(crate::elf::sm_from_ef_flags(self.ef_flags));
        sec!(
            shn_cuver,
            SHT_NOTE,
            SHF_NV_CUVER,
            cuver_data,
            4,
            IDX_TKINFO as u32, // sh_link → .note.nv.tkinfo
            idx_compat as u32, // sh_info → .nv.compat
            0
        );
        // 7: .nv.info
        sec!(
            shn_nv_info,
            SHT_CUDA_INFO,
            0,
            global_info_data.clone(),
            4,
            IDX_SYMTAB as u32,
            0,
            0
        );

        // mk28: .nv.compat PRZED .nv.info.K (kolejnosc nvcc sm_103a;
        // dawniej po — rozjazd listy sekcji z oryginalem).
        sec!(
            shn_compat,
            SHT_CUDA_COMPAT,
            0,
            nv_compat_blob(crate::elf::sm_from_ef_flags(self.ef_flags)).to_vec(),
            4,
            0,
            0,
            0
        );

        // Per-kernel .nv.info.K
        for ki in 0..n {
            sec!(
                shn_nv_info_k[ki],
                SHT_CUDA_INFO,
                SHF_INFO_LINK,
                per_kernel_info[ki].clone(),
                4,
                IDX_SYMTAB as u32,
                text_k(ki) as u32,
                0
            );
        }

        // .nv.callgraph
        sec!(
            shn_cg,
            SHT_CUDA_CALLGRAPH,
            0,
            NV_CALLGRAPH.to_vec(),
            4,
            IDX_SYMTAB as u32,
            0,
            8
        );

        // mk28: empty .rela.text.K per kernel with a CALL or static smem
        // (nvcc rule: the RELA section is present with zero entries; 119-lab fit).
        for ki in 0..n {
            if kernel_needs_rela_text[ki] {
                sec!(
                    shn_rela_text_k[ki],
                    SHT_RELA,
                    SHF_INFO_LINK,
                    vec![],
                    8,
                    IDX_SYMTAB as u32,
                    text_k(ki) as u32,
                    24
                );
            }
        }

        // .rela.debug_frame (content: mk30 — FDE entries require an even
        // pair of frames/internal symbols; section emitted empty when none)
        sec!(
            shn_rela_dbg,
            SHT_RELA,
            SHF_INFO_LINK,
            rela_debug_data,
            8,
            IDX_SYMTAB as u32,
            IDX_DBG as u32,
            24
        );

        // Per-kernel .text.K
        for ki in 0..n {
            sec!(
                shn_text_k[ki],
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
                kernels[ki].code.clone(),
                128,
                IDX_SYMTAB as u32,
                func_sym_idx(ki) as u32,
                0
            );
        }

        // Per-kernel .nv.shared.<kernel> (NOBITS, actual shared memory size)
        // sh_info = text section index (via SHF_INFO_LINK), sh_link = 0 (matches nvcc)
        // mk28: kolejnosc nvcc — per-kernel .nv.shared.K PRZED reserved.0.
        // nvcc law (13.3 + 12.8): section exists ONLY for static-smem kernels.
        for &ki in &smem_ki {
            let sh_size = kernels[ki].meta.shared_size as u64;
            // BUG-483: the declared footprint verbatim (see the legacy builder above)
            secs.push((
                shn_shared_k[ki],
                SHT_NOBITS,
                SHF_WRITE | SHF_ALLOC | SHF_INFO_LINK,
                Vec::new(),
                4,
                0,
                text_k(ki) as u32,
                0,
                Some(sh_size),
            ));
        }

        // mk28: .nv.shared.reserved.0 AFTER the per-kernel sections; 0x60 when the kernel
        // uses tmem (UTCA — mkvmem/b_tcgen05), else 0x40 (corpus fit).
        let reserved_sz: u64 = if kernels.iter().any(|k| !k.meta.merc_utca.is_empty()) {
            0x60
        } else {
            0x40
        };
        sec!(
            shn_shared,
            SHT_NOBITS,
            SHF_WRITE | SHF_ALLOC,
            vec![],
            1,
            0,
            0,
            0,
            nobits(reserved_sz)
        );

        // Per-kernel .nv.constant0.K
        for ki in 0..n {
            sec!(
                shn_const0_k[ki],
                SHT_PROGBITS,
                SHF_ALLOC | SHF_INFO_LINK,
                const0_data[ki].clone(),
                4,
                0,
                text_k(ki) as u32,
                0
            );
        }

        // Per-kernel .nv.capmerc.text.K — hoisted capsules (see build() head:
        // also drive Mercury st_size / FDE ranges / merc EXIT offsets).
        for ki in 0..n {
            let stub: &[u8] = &capsules[ki];
            sec!(
                shn_capmerc_k[ki],
                SHT_MERC_CAPMERC,
                SHF_MERC,
                stub.to_vec(),
                16,
                idx_merc_symtab as u32,
                merc_func_sym_idx(ki) as u32, // sh_info = Mercury func sym index
                0
            );
        }

        // .nv.merc.debug_frame
        sec!(
            shn_merc_dbg,
            SHT_PROGBITS,
            SHF_MERC,
            merc_debug_frame_data,
            1,
            0,
            0,
            0
        );
        // .nv.merc.nv.info
        sec!(
            shn_merc_info,
            SHT_MERC_INFO,
            SHF_MERC,
            merc_global_info,
            4,
            idx_merc_symtab as u32,
            0,
            0
        );

        // Per-kernel .nv.merc.nv.info.K
        for ki in 0..n {
            sec!(
                shn_merc_info_k[ki],
                SHT_MERC_INFO,
                SHF_MERC_LINK,
                merc_per_kernel_info[ki].clone(),
                4,
                idx_merc_symtab as u32,
                capmerc_k(ki) as u32,
                0
            );
        }

        // .nv.merc.rela.debug_frame
        sec!(
            shn_merc_rela,
            SHT_MERC_RELA,
            SHF_MERC_LINK,
            merc_rela_data,
            8,
            idx_merc_symtab as u32,
            idx_merc_dbg as u32,
            24
        );
        // .nv.merc.nv.shared.reserved.0 (vendor law 12.8 + 13.3.73: size 0;
        // mk28's 32-zero reading disconfirmed on 13.3.73 + rc4 donor)
        sec!(
            shn_merc_sh,
            SHT_MERC_RESERVED_SH,
            SHF_MERC | SHF_WRITE | SHF_ALLOC,
            vec![],
            1,
            0,
            0,
            0
        );
        // .nv.merc.symtab
        sec!(
            shn_merc_symt,
            SHT_MERC_SYMTAB,
            SHF_MERC,
            merc_symtab,
            8,
            IDX_STRTAB as u32, // sh_link = .strtab (regular)
            merc_sym_first_global as u32,
            24
        );

        assert_eq!(
            secs.len() + 4,
            total_sections,
            "section count mismatch: {} + 4 != {}",
            secs.len(),
            total_sections
        );

        // ── Write file ────────────────────────────────────────────────────
        let mut out: Vec<u8> = vec![0u8; 64]; // ELF header placeholder

        // 1. shstrtab
        let shstrtab_off = out.len() as u64;
        let shstrtab_data = self.shstrtab.data.clone();
        out.extend_from_slice(&shstrtab_data);

        // 2. strtab
        let strtab_off = out.len() as u64;
        let strtab_data = self.strtab.data.clone();
        out.extend_from_slice(&strtab_data);

        // 3. symtab (align 8)
        align_to(&mut out, 8);
        let symtab_off = out.len() as u64;
        out.extend_from_slice(&symtab);

        // 4+. content sections
        let mut sec_off: Vec<u64> = vec![0; total_sections];
        let mut sec_size: Vec<u64> = vec![0; total_sections];
        // sec[0] = NULL (off=0, size=0)
        // sec[1] = .shstrtab
        sec_off[IDX_SHSTR] = shstrtab_off;
        sec_size[IDX_SHSTR] = shstrtab_data.len() as u64;
        // sec[2] = .strtab
        sec_off[IDX_STRTAB] = strtab_off;
        sec_size[IDX_STRTAB] = strtab_data.len() as u64;
        // sec[3] = .symtab
        sec_off[IDX_SYMTAB] = symtab_off;
        sec_size[IDX_SYMTAB] = symtab.len() as u64;

        for (si, spec) in secs.iter().enumerate() {
            let abs = si + 4; // absolute section index
            let (_, ty, _, data, align, _, _, _, nobits) = spec;
            if *ty != SHT_NOBITS && *ty != SHT_MERC_RESERVED_SH {
                align_to(&mut out, *align as usize);
            }
            sec_off[abs] = out.len() as u64;
            sec_size[abs] = nobits.unwrap_or(data.len() as u64);
            if *ty != SHT_NOBITS && *ty != SHT_MERC_RESERVED_SH {
                out.extend_from_slice(data);
            }
        }

        // Section header table (align 8)
        align_to(&mut out, 8);
        let e_shoff = out.len() as u64;

        // NULL section
        write_shdr(&mut out, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
        // .shstrtab
        write_shdr(
            &mut out,
            shn_shstrtab,
            SHT_STRTAB,
            0,
            0,
            sec_off[IDX_SHSTR],
            sec_size[IDX_SHSTR],
            0,
            0,
            1,
            0,
        );
        // .strtab
        write_shdr(
            &mut out,
            shn_strtab,
            SHT_STRTAB,
            0,
            0,
            sec_off[IDX_STRTAB],
            sec_size[IDX_STRTAB],
            0,
            0,
            1,
            0,
        );
        // .symtab
        write_shdr(
            &mut out,
            shn_symtab,
            SHT_SYMTAB,
            0,
            0,
            sec_off[IDX_SYMTAB],
            sec_size[IDX_SYMTAB],
            IDX_STRTAB as u32,
            sym_total as u32, // 13.3 quirk: sh_info = total symbol count
            8,
            24,
        );
        // Content sections
        for (si, spec) in secs.iter().enumerate() {
            let abs = si + 4;
            let (name_off, ty, flags, _, align, link, info, entsize, _) = spec;
            write_shdr(
                &mut out,
                *name_off,
                *ty,
                *flags,
                0,
                sec_off[abs],
                sec_size[abs],
                *link,
                *info,
                *align,
                *entsize,
            );
        }

        // ── Program headers ───────────────────────────────────────────────
        // Matching nvcc 12.8 layout:
        //  [0] PT_PHDR(R)  → covers PHDR table itself
        //  [1] PT_LOAD(R)  → same as PHDR table (standard CUDA convention)
        //  [2] PT_LOAD(RX) → .text sections
        //  [3] PT_LOAD(RW) → .nv.shared.reserved.0 (NOBITS, memsz only)
        //  [4] PT_LOAD(R)  → .nv.constant0 sections

        align_to(&mut out, 8);
        let e_phoff = out.len() as u64;

        const PHDR_COUNT: u16 = 5;
        let phdr_size = PHDR_COUNT as u64 * 56;

        // Find file ranges for text and const sections
        let text_start = sec_off[text_k(0)];
        let text_end = text_start + (0..n).map(|ki| sec_size[text_k(ki)]).sum::<u64>();

        // vendor footprint (smem: footprint + 0x40; else 0x40) — BUG-483: the declared
        // footprint already covers ptxas's 0x400 head where the layout has one
        let shared_memsz: u64 = if max_shared > 0x40 { max_shared + 0x40 } else { 0x40 };
        let shared_filesz: u64 = 0;

        let const_start = sec_off[const0_k(0)];
        let const_end = const_start + (0..n).map(|ki| sec_size[const0_k(ki)]).sum::<u64>();

        // PT_PHDR
        write_phdr(&mut out, 0x6, 0x4, e_phoff, 0, phdr_size, phdr_size, 8);
        // PT_LOAD R (same as PHDR, from start of file up to text)
        write_phdr(&mut out, 0x1, 0x4, e_phoff, 0, phdr_size, phdr_size, 8);
        // PT_LOAD RX (.text)
        write_phdr(
            &mut out,
            0x1,
            0x5,
            text_start,
            0,
            text_end - text_start,
            text_end - text_start,
            8,
        );
        // PT_LOAD RW (.nv.shared.reserved.0)
        let shared_file_off = sec_off[idx_shared]; // = text_end (NOBITS shares offset)
        write_phdr(
            &mut out,
            0x1,
            0x6,
            shared_file_off,
            0,
            shared_filesz,
            shared_memsz,
            8,
        );
        // PT_LOAD R (.nv.constant0)
        write_phdr(
            &mut out,
            0x1,
            0x4,
            const_start,
            0,
            const_end - const_start,
            const_end - const_start,
            8,
        );

        // ── Finalise ELF header ───────────────────────────────────────────
        let e_shnum = total_sections as u16;
        write_elf_header_flags(
            &mut out[..64],
            e_shoff,
            e_shnum,
            IDX_SHSTR as u16,
            e_phoff,
            PHDR_COUNT,
            self.ef_flags,
        );

        Ok(out)
    }
}

// ── Mercury EIATTR builder ────────────────────────────────────────────────────

/// Build .nv.merc.nv.info.K section data for a single kernel.
///
/// This is the Mercury version of per-kernel attributes.  It contains the
/// hardcoded Mercury EXIT stub hash plus attributes from the kernel metadata.
/// Legacy per-kernel .nv.merc.nv.info.K (pre-merc13 default).
fn build_merc_nv_info_k_legacy(meta: &KernelMeta, _merc_func_sym: u32) -> Vec<u8> {
    use crate::eiattr::{EiFmt, EiRecord, NvInfoSection};
    let mut records = Vec::new();
    let api_ver = if meta.cuda_api_version != 0 {
        meta.cuda_api_version
    } else {
        0x83
    };
    records.push(EiRecord { attr: 0x0037, fmt: EiFmt::SVal, data: api_ver.to_le_bytes().to_vec() });
    records.push(EiRecord { attr: 0x005a, fmt: EiFmt::SVal, data: MERC_HASH.to_vec() });
    let mut d = vec![0u8; 12];
    d[9] = 0xf0;
    d[10] = 0x21;
    records.push(EiRecord { attr: 0x000a, fmt: EiFmt::SVal, data: d });
    records.push(EiRecord { attr: 0x0050, fmt: EiFmt::HVal, data: vec![0] });
    records.push(EiRecord { attr: 0x001b, fmt: EiFmt::HVal, data: vec![0xff] });
    records.push(EiRecord { attr: 0x004a, fmt: EiFmt::BVal, data: vec![0, 0] });
    records.push(EiRecord { attr: 0x001c, fmt: EiFmt::SVal, data: 0xa0u32.to_le_bytes().to_vec() });
    NvInfoSection { name: "".into(), records }.to_bytes()
}

/// Legacy .note.nv.cuinfo builder (pre-merc13 default).
fn build_cuver_note_legacy() -> Vec<u8> {
    let name = b"NVIDIA Corp\0";
    let mut n = Vec::new();
    n.extend_from_slice(&(name.len() as u32).to_le_bytes());
    n.extend_from_slice(&(CUVER_DESC_LEGACY.len() as u32).to_le_bytes());
    n.extend_from_slice(&0x3e8u32.to_le_bytes());
    n.extend_from_slice(name);
    n.extend_from_slice(CUVER_DESC_LEGACY);
    n
}

/// CUBIT_MERC13 switch (default ON since 2026-08-24; set to 0 for legacy).
fn merc13_enabled() -> bool {
    std::env::var_os("CUBIT_MERC13")
        .map(|v| v.to_string_lossy() != "0")
        .unwrap_or(true)
}

/// Per-kernel .nv.merc.nv.info.K, nvcc 13.3 law (9 vendor cubins + rc4/12.8):
///   66 LANGUAGE=PTX(3), 37 API=0x85, 5a HASH32, 17 KPARAM* (rev ordinal,
///   mk28 format), 50 SPARSE=0, 1b MAXREG=ff, [4c NUM_BARRIERS if bars],
///   5f MERC-1.1 (BVAL 0x0101), [31 INT_WARP_WIDE if VOTEU-sites],
///   [29+28 COOP if cgsites], 4a VRC_CTA_INIT, 1c EXIT_OFFS (merc space).
/// The record set is the 13.3 main-side set restricted to the attributes the
/// Mercury domain carries (no param-cbank 19/0a, no SW_WAR 36/6b/1e).
fn build_merc_nv_info_13(meta: &KernelMeta, merc_sz: u64, sass_exits: &[u32]) -> Vec<u8> {
    use crate::eiattr::{EiFmt, EiRecord, NvInfoSection};
    let mut records = Vec::new();

    records.push(EiRecord {
        attr: 0x0066,
        fmt: EiFmt::SVal,
        data: 3u32.to_le_bytes().to_vec(),
    });
    let api_ver = match meta.cuda_api_version {
        0 | 0x83 => 0x85, // 13.x era (0x82/0x83 = older nvcc)
        v => v,
    };
    records.push(EiRecord {
        attr: 0x0037,
        fmt: EiFmt::SVal,
        data: api_ver.to_le_bytes().to_vec(),
    });
    // Mercury content hash — constant across kernels (nvcc 13.3).
    records.push(EiRecord {
        attr: 0x005a,
        fmt: EiFmt::SVal,
        data: MERC_HASH.to_vec(),
    });
    // KPARAM_INFO (0x17), reverse ordinal (same record as the main side).
    for param in meta.params.iter().rev() {
        records.push(EiRecord {
            attr: 0x0017,
            fmt: EiFmt::SVal,
            data: kparam_info_record(param),
        });
    }
    records.push(EiRecord {
        attr: 0x0050,
        fmt: EiFmt::HVal,
        data: vec![0],
    });
    records.push(EiRecord {
        attr: 0x001b,
        fmt: EiFmt::HVal,
        data: vec![0xff],
    });
    if meta.num_barriers > 0 {
        records.push(EiRecord {
            attr: 0x004c,
            fmt: EiFmt::BVal,
            data: vec![meta.num_barriers, 0],
        });
    }
    records.push(EiRecord {
        attr: 0x005f,
        fmt: EiFmt::HVal,
        data: vec![1, 1],
    });
    if !meta.merc_wwide_sites.is_empty() {
        let mut d = Vec::with_capacity(meta.merc_wwide_sites.len() * 4);
        for off in &meta.merc_wwide_sites {
            d.extend_from_slice(&off.to_le_bytes());
        }
        records.push(EiRecord {
            attr: 0x0031,
            fmt: EiFmt::SVal,
            data: d,
        });
    }
    if !meta.merc_cgsites.is_empty() {
        let n = meta.merc_cgsites.len();
        let mut m29 = Vec::with_capacity(4 * n);
        for i in 0..n {
            let m = meta.merc_cgmasks.get(i).copied().unwrap_or(0xffff_ffff);
            m29.extend_from_slice(&m.to_le_bytes());
        }
        records.push(EiRecord {
            attr: 0x0029,
            fmt: EiFmt::SVal,
            data: m29,
        });
        let mut s28 = Vec::with_capacity(4 * n);
        for st in &meta.merc_cgsites {
            s28.extend_from_slice(&st.to_le_bytes());
        }
        records.push(EiRecord {
            attr: 0x0028,
            fmt: EiFmt::SVal,
            data: s28,
        });
    }
    records.push(EiRecord {
        attr: 0x004a,
        fmt: EiFmt::BVal,
        data: vec![0, 0],
    });
    // EXIT_INSTR_OFFSETS in Mercury space (phase-1 divisor law).
    let mut d = Vec::new();
    for off in merc_exit_offsets(sass_exits, merc_sz) {
        d.extend_from_slice(&off.to_le_bytes());
    }
    records.push(EiRecord {
        attr: 0x001c,
        fmt: EiFmt::SVal,
        data: d,
    });

    NvInfoSection {
        name: "".into(),
        records,
    }
    .to_bytes()
}

// ── KernelMeta extension ──────────────────────────────────────────────────────

use crate::eiattr::{KernelMeta, KernelParam};

/// The 12-byte payload of an EIATTR_KPARAM_INFO record:
/// `[u32 index = 0][u16 ordinal][u16 offset][u32 size word]`, where the size
/// word is `size << 18 | 0x1f << 12 | space << 8 | log_align` (see
/// [`KernelParam::size_word`]). Measured on 768 census kernels (sizes 1..2176,
/// 8-byte pointers space 5, scalars and by-value structs space 0).
pub fn kparam_info_record(param: &KernelParam) -> Vec<u8> {
    let mut d = Vec::with_capacity(12);
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&(param.ordinal as u16).to_le_bytes());
    d.extend_from_slice(&(param.offset as u16).to_le_bytes());
    d.extend_from_slice(&param.size_word().to_le_bytes());
    d
}

impl KernelMeta {
    /// Generate per-kernel EIATTR records for .nv.info.K, matching nvcc 12.8.
    ///
    /// `func_sym_idx`  = symbol table index of the kernel function.
    /// `const0_sym_idx`= symbol table index of .nv.constant0.K (for KPARAM_INFO word0).
    pub fn to_kernel_records_with_sym_and_const(
        &self,
        _func_sym_idx: u32,
        const0_sym_idx: u32,
    ) -> crate::eiattr::NvInfoSection {
        use crate::eiattr::{EiFmt, EiRecord, NvInfoSection};
        let mut records = Vec::new();

        // mk28: kanoniczna kolejnosc rekordow nvcc 13.x (era sm_103a) —
        // fitted on 119 lab kernels (per-attribute gates mined):
        //   66 LANGUAGE=PTX(3), 37 API=0x85, 17 KPARAM*, [tmem: 4f,41],
        //   50 SPARSE_MMA, [tmem: 51], 1b MAXREG=ff, [4c NUM_BARRIERS if
        //   barriers], 5f MERC-1.1, [31 INT_WARP_WIDE if VOTEU],
        //   [29+28 COOP_SITE if .merc_cgsites], 4a VRC_CTA_INIT,
        //   1c EXIT_OFFS, [1e CRS_STACK if call/bssy/bar+voteu/utca+bar],
        //   [19 CBANK_SIZE + 0a PARAM_CBANK if params], 36 SW_WAR=8,
        //   6b NVSAL_SW_WAR=1.
        let has_utca = !self.merc_utca.is_empty();
        let has_voteu_sites = !self.merc_wwide_sites.is_empty();

        // 1. EIATTR_LANGUAGE = PTX (0x66, SVAL u32=3)
        records.push(EiRecord {
            attr: 0x0066,
            fmt: EiFmt::SVal,
            data: 3u32.to_le_bytes().to_vec(),
        });

        // 2. CUDA_API_VERSION (attr=0x37); era sm_103a = nvcc 13.1 -> 0x85
        //    (lab: 213/214 kerneli ma 0x85; 0x82/0x83 = starsze nvcc).
        let api_ver = if self.cuda_api_version != 0 {
            self.cuda_api_version
        } else {
            0x85
        };
        let api_ver = if api_ver == 0x83 { 0x85 } else { api_ver };
        records.push(EiRecord {
            attr: 0x0037,
            fmt: EiFmt::SVal,
            data: api_ver.to_le_bytes().to_vec(),
        });

        // 3. KPARAM_INFO (attr=0x17): one 12-byte record per parameter,
        // in REVERSE ordinal order (matching working Tungsten cubins).
        // Format: [u32 index=0][u16 ordinal][u16 offset][u32 size word]
        for param in self.params.iter().rev() {
            records.push(EiRecord {
                attr: 0x0017,
                fmt: EiFmt::SVal,
                data: kparam_info_record(param),
            });
        }

        // 4. TMEM/UTCA (mkvmem, b_tcgen05): 4f AT_ENTRY_FRAGMENTS=TMEM_CTA1_V2,
        //    41 RESERVED_SMEM_USED (NVAL)
        if has_utca {
            records.push(EiRecord {
                attr: 0x004f,
                fmt: EiFmt::SVal,
                data: 6u32.to_le_bytes().to_vec(),
            });
            records.push(EiRecord {
                attr: 0x0041,
                fmt: EiFmt::NVal,
                data: vec![],
            });
        }

        // 5. SPARSE_MMA_MASK (attr 0x50, BVAL 0) — always
        records.push(EiRecord {
            attr: 0x0050,
            fmt: EiFmt::HVal,
            data: vec![0],
        });

        // 6. TCGEN05_1CTA_USED (attr 0x51, NVAL) — tmem only
        if has_utca {
            records.push(EiRecord {
                attr: 0x0051,
                fmt: EiFmt::NVal,
                data: vec![],
            });
        }

        // 7. MAXREG_COUNT (attr 0x1b = 0xff) — always
        records.push(EiRecord {
            attr: 0x001b,
            fmt: EiFmt::HVal,
            data: vec![0xff],
        });

        // 8. NUM_BARRIERS (attr 0x4c, HVAL=num_barriers) — when the kernel has barriers
        //    (mk28: previously val=1 unconditionally; nvcc emits only for
        //    kernels with BAR/SYNCS, val = barrier count, p_namedbar=2)
        if self.num_barriers > 0 {
            records.push(EiRecord {
                attr: 0x004c,
                fmt: EiFmt::BVal,
                data: vec![self.num_barriers, 0],
            });
        }

        // 9. MERCURY_ISA_VERSION 1.1 (attr 0x5f) — always
        records.push(EiRecord {
            attr: 0x005f,
            fmt: EiFmt::HVal,
            data: vec![1, 1],
        });

        // 10. INT_WARP_WIDE_INSTR_OFFSETS (attr 0x31) — sites of
        //     warp-wide ops (VOTEU/SHFL/REDUX/MATCHANY); nvcc: only when VOTEU
        //     is in the kernel (sass_file::kernel_def_to_meta filters)
        if has_voteu_sites {
            let mut d = Vec::with_capacity(self.merc_wwide_sites.len() * 4);
            for off in &self.merc_wwide_sites {
                d.extend_from_slice(&off.to_le_bytes());
            }
            records.push(EiRecord {
                attr: 0x0031,
                fmt: EiFmt::SVal,
                data: d,
            });
        }

        // 11+12. COOP_GROUP masks(0x29) + sites(0x28) — the raw list from
        //        `.merc_cgsites` (disasm --frozen); maski z oryginalu,
        //        missing ones = ff.
        if !self.merc_cgsites.is_empty() {
            let n = self.merc_cgsites.len();
            let mut m29 = Vec::with_capacity(4 * n);
            for i in 0..n {
                let m = self.merc_cgmasks.get(i).copied().unwrap_or(0xffff_ffff);
                m29.extend_from_slice(&m.to_le_bytes());
            }
            records.push(EiRecord {
                attr: 0x0029,
                fmt: EiFmt::SVal,
                data: m29,
            });
            let mut s28 = Vec::with_capacity(4 * n);
            for s in &self.merc_cgsites {
                s28.extend_from_slice(&s.to_le_bytes());
            }
            records.push(EiRecord {
                attr: 0x0028,
                fmt: EiFmt::SVal,
                data: s28,
            });
        }

        // 13. VRC_CTA_INIT_COUNT (attr 0x4a, HVAL = 0x80 for tmem, else 0)
        records.push(EiRecord {
            attr: 0x004a,
            fmt: EiFmt::BVal,
            data: if has_utca { vec![0x80, 0] } else { vec![0, 0] },
        });

        // 14. EXIT_INSTR_OFFSETS
        if self.exit_offsets.is_empty() {
            records.push(EiRecord {
                attr: 0x001c,
                fmt: EiFmt::SVal,
                data: 0u32.to_le_bytes().to_vec(),
            });
        } else {
            let mut data = Vec::new();
            for off in &self.exit_offsets {
                data.extend_from_slice(&off.to_le_bytes());
            }
            records.push(EiRecord {
                attr: 0x001c,
                fmt: EiFmt::SVal,
                data,
            });
        }

        // 15. CRS_STACK_SIZE (attr 0x1e, SVAL 0) — bramka (mk28, fit na
        //     corpus): CALL | BSSY | (barriers & VOTEU) | (UTCA & barriers).
        //     known EXCEPTION: q_switch (switch-select with multi-EXIT) has 1e
        //     without the above traits -> mk30 residual.
        let has_1e = self.has_call
            || self.has_bssy
            || (self.num_barriers > 0 && has_voteu_sites)
            || (has_utca && self.num_barriers > 0);
        if has_1e {
            records.push(EiRecord {
                attr: 0x001e,
                fmt: EiFmt::SVal,
                data: 0u32.to_le_bytes().to_vec(),
            });
        }

        // 16+17. CBANK_PARAM_SIZE + PARAM_CBANK — only for kernels with
        //        parameters (mk28: previously 19 unconditional -> mkvmem carried
        //        a surplus record)
        if !self.params.is_empty() {
            records.push(EiRecord {
                attr: 0x0019,
                fmt: EiFmt::HVal,
                // 16-bit HVAL: the DeepGEMM MQA kernels carry 0x300 bytes of
                // parameters (five CUtensorMaps by value), beyond one byte.
                data: self.cbank_param_size.to_le_bytes().to_vec(),
            });
            let total = self.cbank_param_size as u32;
            let kparam_w1 = (total << 16) | 0x0380u32;
            let mut kparam_data = Vec::with_capacity(8);
            kparam_data.extend_from_slice(&const0_sym_idx.to_le_bytes());
            kparam_data.extend_from_slice(&kparam_w1.to_le_bytes());
            records.push(EiRecord {
                attr: 0x000a,
                fmt: EiFmt::SVal,
                data: kparam_data,
            });
        }

        // 18. SW_WAR (attr 0x36 = 8) — software war na era sm_103a (korpus:
        //     214/214 val=8; cubit dawniej emitowal 0)
        records.push(EiRecord {
            attr: 0x0036,
            fmt: EiFmt::SVal,
            data: 8u32.to_le_bytes().to_vec(),
        });

        // 19. NVSAL_SW_WAR (attr 0x6b = 1) — era sm_103a
        records.push(EiRecord {
            attr: 0x006b,
            fmt: EiFmt::HVal,
            data: vec![1],
        });

        NvInfoSection {
            name: format!(".nv.info.{}", self.name),
            records,
        }
    }
}

// ── ELF writing helpers ───────────────────────────────────────────────────────

#[allow(dead_code)]
fn write_elf_header(
    buf: &mut [u8],
    e_shoff: u64,
    e_shnum: u16,
    e_shstrndx: u16,
    e_phoff: u64,
    e_phnum: u16,
) {
    write_elf_header_flags(
        buf,
        e_shoff,
        e_shnum,
        e_shstrndx,
        e_phoff,
        e_phnum,
        EF_CUDA_SM120,
    );
}

fn write_elf_header_flags(
    buf: &mut [u8],
    e_shoff: u64,
    e_shnum: u16,
    e_shstrndx: u16,
    e_phoff: u64,
    e_phnum: u16,
    e_flags: u32,
) {
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS64;
    buf[5] = ELFDATA2LSB;
    buf[6] = EV_CURRENT;
    buf[7] = ELFOSABI_CUDA;
    buf[8] = 8; // ABI version CUDA 12.8
    buf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    buf[18..20].copy_from_slice(&EM_CUDA.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&0u64.to_le_bytes()); // e_entry
    buf[32..40].copy_from_slice(&e_phoff.to_le_bytes());
    buf[40..48].copy_from_slice(&e_shoff.to_le_bytes());
    buf[48..52].copy_from_slice(&e_flags.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&e_phnum.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&e_shnum.to_le_bytes());
    buf[62..64].copy_from_slice(&e_shstrndx.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn write_shdr(
    out: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
) {
    out.extend_from_slice(&sh_name.to_le_bytes());
    out.extend_from_slice(&sh_type.to_le_bytes());
    out.extend_from_slice(&sh_flags.to_le_bytes());
    out.extend_from_slice(&sh_addr.to_le_bytes());
    out.extend_from_slice(&sh_offset.to_le_bytes());
    out.extend_from_slice(&sh_size.to_le_bytes());
    out.extend_from_slice(&sh_link.to_le_bytes());
    out.extend_from_slice(&sh_info.to_le_bytes());
    out.extend_from_slice(&sh_addralign.to_le_bytes());
    out.extend_from_slice(&sh_entsize.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn write_phdr(
    out: &mut Vec<u8>,
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
) {
    out.extend_from_slice(&p_type.to_le_bytes());
    out.extend_from_slice(&p_flags.to_le_bytes());
    out.extend_from_slice(&p_offset.to_le_bytes());
    out.extend_from_slice(&p_vaddr.to_le_bytes());
    out.extend_from_slice(&p_vaddr.to_le_bytes()); // p_paddr = p_vaddr
    out.extend_from_slice(&p_filesz.to_le_bytes());
    out.extend_from_slice(&p_memsz.to_le_bytes());
    out.extend_from_slice(&p_align.to_le_bytes());
}

/// Emit a 24-byte Elf64_Sym entry.
#[allow(clippy::too_many_arguments)]
fn emit_sym(
    out: &mut Vec<u8>,
    st_name: u32,
    binding: u8,
    sym_type: u8,
    other: u8,
    shndx: u16,
    value: u64,
    size: u64,
) {
    let info = (binding << 4) | (sym_type & 0xf);
    out.extend_from_slice(&st_name.to_le_bytes());
    out.push(info);
    out.push(other);
    out.extend_from_slice(&shndx.to_le_bytes());
    out.extend_from_slice(&value.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
}

fn build_cuver_note(sm: u32) -> Vec<u8> {
    // .note.nv.cuinfo desc (8 bytes), nvcc 13.3 law: [02 00 <sm> 00 <api> 00 00 00]
    // (<sm>: 0x64=sm100, 0x67=sm103, 0x78=sm120, 0x79=sm121; api: 0x85 = 13.3).
    let desc: [u8; 8] = [0x02, 0x00, sm as u8, 0x00, 0x85, 0x00, 0x00, 0x00];
    let name = b"NVIDIA Corp\0"; // 12 bytes
    let mut n = Vec::new();
    n.extend_from_slice(&(name.len() as u32).to_le_bytes()); // namesz = 12
    n.extend_from_slice(&(desc.len() as u32).to_le_bytes()); // descsz = 8
    n.extend_from_slice(&0x3e8u32.to_le_bytes()); // type
    n.extend_from_slice(name);
    // name already 12 bytes = 0 mod 4
    n.extend_from_slice(&desc);
    n
}

fn pad_to(n: usize, align: usize) -> usize {
    (n + align - 1) & !(align - 1)
}

fn align_to(buf: &mut Vec<u8>, align: usize) {
    if align <= 1 {
        return;
    }
    let r = buf.len() % align;
    if r != 0 {
        buf.extend(std::iter::repeat_n(0u8, align - r));
    }
}
