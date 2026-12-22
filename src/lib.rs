//! cubit — SM120 CUDA assembler, table-driven bitfield encoding.
//!
//! # Architecture
//!
//! ```text
//! ┌──────────┐    ┌──────────┐    ┌──────────────┐
//! │  Parser   │───▶│ Encoder  │───▶│ ELF Patcher  │
//! │(SASS→IR)  │    │(bit OR)  │    │ (bits→cubin) │
//! └──────────┘    └──────────┘    └──────────────┘
//!       │               │
//!       ▼               ▼
//! ┌──────────────────────────┐
//! │  Bitfield Table (JSON)   │
//! │  auto-discovered via     │
//! │  nvdisasm bit probing    │
//! └──────────────────────────┘
//! ```

// This is low-level, table- and index-driven assembler code. Explicit range
// loops and match-arm bodies read more clearly here than the iterator/guard
// rewrites these pedantic style lints suggest, so they are allowed crate-wide.
#![allow(clippy::needless_range_loop)]
#![allow(clippy::collapsible_match)]

pub mod cell_rows;
pub mod cfg_flow;
pub mod ctrl_class;
pub mod decoder;
pub mod dep_edition;
pub mod dep_stall;
pub mod directives;
pub mod eiattr;
pub mod elf;
pub mod elf_builder;
pub mod encoder;
pub mod flag_rule;
pub mod guard_cells;
pub mod ir;
pub mod legality;
pub mod load_top;
pub mod mercury;
pub mod microjit;
pub mod parser;
pub mod pipeline;
pub mod pred_liveness;
pub mod ra;
pub mod ra_full;
pub mod ra_target;
pub mod render;
pub mod roundtrip_audit;
pub mod reg_liveness;
pub mod printer;
pub mod prof;
pub mod ptx_parse;
pub mod ptx_map;
pub mod ptx_opt;
pub mod ptx_lower;
#[cfg(feature = "python")]
pub mod python;
pub mod sass_file;
pub mod sb_apart;
pub mod sb_dealias;
pub mod sb_flow;
pub mod sb_near;
pub mod sched;
pub mod sched2_pace;
pub mod sched_config;
pub mod stall_lower;
pub mod stallfix;
pub mod store_paths;
pub mod sync_class;
pub mod scheduling;
pub mod scheduling_pass;
pub mod table;
pub mod tensor_laws;
pub mod tensor_yield;
pub mod vgpu_pipeline;
pub mod wait_drained;

pub use ir::{ControlCode, Instruction};
pub use parser::{
    parse_cuasm_line, parse_multi_sass, parse_multi_sass_strict, parse_sass, resolve_labels,
    Statement,
};
pub use table::IsaTable;

/// Assemble multiple SASS instructions with label resolution.
/// Returns `(bytes, count)` where `bytes` is raw 128-bit instruction bytes (little-endian)
/// and `count` is the number of instructions assembled.
pub fn assemble(code: &str, base_addr: u32, table: &IsaTable) -> anyhow::Result<(Vec<u8>, usize)> {
    sb_dealias::preset_request().map_err(anyhow::Error::msg)?;
    // BUG-042 (fail-closed): strict parsing — an unparseable segment used to
    // vanish from the stream under Ok(..), desynchronising the byte count
    // from the source line count.
    let stmts = parse_multi_sass_strict(code, base_addr)?;
    let mut insns = resolve_labels(stmts, base_addr);
    scheduling_pass::schedule(&mut insns, Some(table));
    scheduling_pass::reallocate_barriers(&mut insns, Some(table));
    // CUBIT_SCHED2: the scoreboard arming rule, as `cubit asm` runs it behind the allocator
    dep_stall::apply_library_path(&mut insns);
    let count = insns.len();
    let mut bytes = Vec::with_capacity(count * 16);
    for insn in &insns {
        let code128 = encoder::encode_instruction(insn, table)
            .map_err(|e| anyhow::anyhow!("encode error at addr 0x{:x}: {}", insn.addr, e))?;
        bytes.extend_from_slice(&code128.to_le_bytes());
    }
    Ok((bytes, count))
}
