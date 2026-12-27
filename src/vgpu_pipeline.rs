//! Track A (`exp01_cubit_api_census`): Environment-free, race-free `sm_103a` Software vGPU
//! library pipeline over `cubit`.
//!
//! Guarantees:
//! - Zero `std::env::var` reads and zero global `AtomicBool` races (`DEP_LEGALISER_FOLLOWS`).
//! - Lossless binary <-> IR cubin decoder preserving `ControlCode`, `hand_sched`, `!rsd[...]`
//!   bit residue, and explicit `__raw__` tracking.
//! - Fail-closed gate (`SfiError::RejectedUnsupportedOp` / `SFI_REJECTED_UNSUPPORTED_OP`).
//! - Public `sm_103a` CFG natural-loop analysis built on `cfg_flow::Cfg` (handles `BRA`,
//!   `BRA.U`, `BRA.DIV`, `BRA.CONV`, `WARPSYNC.COLLECTIVE`, `BRX`/`BRXU`, `JMP`, self-loops).
//! - Table-driven `sm_103a` liveness (`R0..R254`, `UR0..UR254` with `UR63` real and `URZ=0xFF`,
//!   `P0..P6`, `UP0..UP6`) using the passed `IsaTable`'s own `operand_roles` aux section (never
//!   bundled SM120) and strictly respecting `BUG-040/075` (`R(regcount-2)` / `R(regcount-1)`).
//! - Full `sm_103a` scheduling + barrier allocation + `dep_stall::apply` + static control-word
//!   reinjection + encoding + legality check + hard `BUG-040/075` regcount-shadow check.
//! - Relocating cubin `.text.<K>` patcher supporting both same-length and growing code sections,
//!   alignment preservation (`sh_addralign`, 128B for `.text.*`), PHDR / `st_size` / `EIATTR_REGCOUNT`
//!   updates, remapping of all positional `.nv.info.<K>` byte-offset records (`0x1c`, `0x1d`,
//!   `0x28`, `0x31`, `0x34`, `0x39`), newly inserted `EXIT` tracking, and optional `strip_capmerc`.

use crate::cfg_flow::Cfg;
use crate::decoder::DecodeIndex;
use crate::dep_stall::{self, DepLatTable, Report as DepReport, SM103A_TABLE, SM120_TABLE};
use crate::eiattr::{parse_cubin_metadata, EiFmt, EiRecord, KernelMeta, NvInfoSection};
use crate::elf::CubinFile;
use crate::ir::{ControlCode, Instruction, Operand};
use crate::legality;
use crate::pred_liveness::{pred_xfer, XferMode};
use crate::scheduling_pass::{self, SchedPassConfig};
use crate::table::IsaTable;
use object::read::elf::{ElfFile, FileHeader, SectionHeader as _};
use object::{elf, Endianness};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

/// Canonical error tag for fail-closed rejection of raw or unsupported instructions.
pub const SFI_REJECTED_UNSUPPORTED_OP: &str = "SFI_REJECTED_UNSUPPORTED_OP";

/// Blackwell SM100/SM103/SM120 `EXIT` opcode (low 12 bits of instruction word).
const EXIT_OPCODE_LO12: u32 = 0x94d;

/// Blackwell canonical `NOP` word (`[B------:R-:W-:-:S00] NOP ;`).
const BLACKWELL_NOP_LE: [u8; 16] = [
    0x18, 0x79, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0f, 0x00,
];

// ---------------------------------------------------------------------------
// Errors & Configuration
// ---------------------------------------------------------------------------

/// Structured fail-closed error type for the Software vGPU SASS pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SfiError {
    /// Fail-closed gate: `__raw__`, undecoded instruction, or unsupported opcode.
    RejectedUnsupportedOp {
        offset: u32,
        opcode: String,
        reason: String,
    },
    /// `dep_stall::apply` could not resolve all fixed-latency / resource dependencies.
    UnresolvedDependencies {
        count: usize,
        details: Vec<String>,
    },
    /// Encoding an instruction failed.
    EncodeFailed {
        offset: u32,
        opcode: String,
        reason: String,
    },
    /// Legality verification detected a new or unresolved hazard.
    LegalityViolation {
        kind: String,
        details: Vec<String>,
    },
    /// `BUG-040/075`: kernel accesses shadowed registers `R(regcount-2)` / `R(regcount-1)`.
    RegcountShadowViolation {
        regcount: u32,
        shadowed_regs: Vec<u8>,
    },
    /// ELF / cubin parsing or patching error.
    ElfError(String),
    /// Pipeline configuration or architecture mismatch error.
    ConfigError(String),
}

impl fmt::Display for SfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SfiError::RejectedUnsupportedOp { offset, opcode, reason } => write!(
                f,
                "{SFI_REJECTED_UNSUPPORTED_OP}: at 0x{offset:04x} ({opcode}): {reason}"
            ),
            SfiError::UnresolvedDependencies { count, details } => write!(
                f,
                "unresolved dependency-latency violations ({count}): {}",
                details.join("; ")
            ),
            SfiError::EncodeFailed { offset, opcode, reason } => write!(
                f,
                "encode failed at 0x{offset:04x} ({opcode}): {reason}"
            ),
            SfiError::LegalityViolation { kind, details } => write!(
                f,
                "legality violation ({kind}): {}",
                details.join("; ")
            ),
            SfiError::RegcountShadowViolation { regcount, shadowed_regs } => {
                let regs: Vec<String> = shadowed_regs.iter().map(|r| format!("R{r}")).collect();
                write!(
                    f,
                    "BUG-040/075 regcount-2 shadow violation: regcount={regcount} leaves only R0..R{} usable, but kernel accesses [{}]",
                    regcount.saturating_sub(3),
                    regs.join(", ")
                )
            }
            SfiError::ElfError(msg) => write!(f, "cubin ELF error: {msg}"),
            SfiError::ConfigError(msg) => write!(f, "pipeline config error: {msg}"),
        }
    }
}

impl std::error::Error for SfiError {}

/// Explicit, thread-safe, environment-free configuration for the vGPU SASS pipeline.
///
/// Neither `std::env::var` nor global `AtomicBool` flags (`DEP_LEGALISER_FOLLOWS`) are
/// consulted when executing through [`PipelineConfig`].
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    /// Dependency-latency table for `sm_103a` (default: loaded from `dep_stall::SM103A_TABLE`).
    pub dep_latency_sm103a: Option<DepLatTable>,
    /// Enable `sched2` scheduling rules.
    pub enable_sched2: bool,
    /// Enable `sync_class` rules (CFG-aware barrier allocation and sync tokens).
    pub enable_sync_classes: bool,
    /// Fail closed with [`SfiError::RejectedUnsupportedOp`] on any `__raw__` or unsupported op.
    pub fail_closed_on_raw: bool,
    /// Enforce `BUG-040/075` regcount-2 shadow check as a hard error (unless kernel uses `USETMAXREG`).
    pub check_regcount_shadow: bool,
    /// Optional explicit kernel register count for `BUG-040/075` validation.
    /// When `None`, defaults to `(max_used_reg + 3).min(255)` (or `16` when no GPRs are used).
    pub declared_regcount: Option<u32>,
    /// Run `scheduling_pass::schedule_with_config` + `reallocate_barriers_with_config` on
    /// non-frozen instructions before `dep_stall::apply`. Defaults to `true`.
    pub run_scheduler: bool,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self::sm103a_default()
    }
}

impl PipelineConfig {
    /// Default `sm_103a` (B300) pipeline configuration loading `dep_stall::SM103A_TABLE`.
    pub fn sm103a_default() -> Self {
        let dep_table = DepLatTable::from_json(SM103A_TABLE)
            .expect("bundled dep_latency_sm103a.json must parse");
        Self {
            dep_latency_sm103a: Some(dep_table),
            enable_sched2: true,
            enable_sync_classes: true,
            fail_closed_on_raw: true,
            check_regcount_shadow: true,
            declared_regcount: None,
            run_scheduler: true,
        }
    }

    /// Default `sm_120` / `sm_121a` (RTX 5090 / RTX PRO 6000 / GB10) pipeline configuration
    /// loading `dep_stall::SM120_TABLE`.
    pub fn sm120_default() -> Self {
        let dep_table = DepLatTable::from_json(SM120_TABLE)
            .expect("bundled dep_latency_sm120.json must parse");
        Self {
            dep_latency_sm103a: Some(dep_table),
            enable_sched2: true,
            enable_sync_classes: true,
            fail_closed_on_raw: true,
            check_regcount_shadow: true,
            declared_regcount: None,
            run_scheduler: true,
        }
    }

    /// Default pipeline configuration selected by numeric SM architecture
    /// (`103` / `100` -> `sm103a_default()`, `120` / `121` -> `sm120_default()`, fallback `sm120_default()`).
    pub fn for_arch(target_sm: u32) -> Self {
        match target_sm {
            100 | 103 => Self::sm103a_default(),
            120 | 121 => Self::sm120_default(),
            _ => Self::sm120_default(),
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Lossless Binary <-> IR Cubin Decoder & Strict Roundtrip Checker
// ---------------------------------------------------------------------------

/// Detailed diagnostic for any instruction word that did not round-trip strictly exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NonExactWord {
    pub offset: u32,
    pub word_hex: String,
    /// One of `"decode"`, `"parse"`, `"encode"`, `"rsd_residue"`, `"forbidden_glyph"`, `"mismatch"`, `"raw"`.
    pub stage: String,
    pub reason: String,
    pub sass: Option<String>,
    pub decoded_key: Option<String>,
    pub decoded_mod_group: Option<String>,
    pub reencoded_hex: Option<String>,
    pub xor_hex: Option<String>,
}

/// Lossless decoded representation of a single `.text.*` kernel section in a cubin.
#[derive(Debug, Clone)]
pub struct DecodedKernel {
    pub section_name: String,
    pub kernel_name: String,
    pub sm: u32,
    pub regcount: u32,
    pub meta: Option<KernelMeta>,
    /// Decoded instructions preserving `ControlCode`, `hand_sched`, and `!rsd[...]` residue.
    /// Undecodable or un-reencodable words are kept as explicit `opcode == "__raw__"`.
    pub insns: Vec<Instruction>,
    /// Original 128-bit little-endian instruction words for exact round-trip verification.
    pub original_words: Vec<u128>,
    /// `(byte_offset, raw_word)` for every word represented as `__raw__`.
    pub raw_words: Vec<(u32, u128)>,
    /// `(byte_offset, raw_word)` for words that required `!rsd[...]` residue to match bit-exact.
    pub rsd_words: Vec<(u32, u128)>,
    /// Count of words that decoded cleanly without `__raw__`, `!rsd[...]`, or `?`/`&` glyphs
    /// and re-encoded bit-exact to the original 128-bit word.
    /// Remains `0` when `roundtrip_verified` is `false`.
    pub strict_exact_words: usize,
    /// Total 128-bit instruction words in this `.text.*` section.
    pub total_words: usize,
    /// Whether per-word 128-bit re-encode round-trip verification was performed during decode
    /// (`true` for [`decode_cubin_kernels`] / [`decode_cubin_kernels_with_index`], `false` for
    /// [`decode_cubin_kernels_only_with_index`]).
    pub roundtrip_verified: bool,
    /// Detailed records of every non-strict-exact word in this kernel.
    pub non_exact_words: Vec<NonExactWord>,
}

impl DecodedKernel {
    /// Enforce the fail-closed gate under `cfg`: rejects decode-only kernels where round-trip
    /// verification was skipped, as well as any `__raw__` word, `!rsd[...]` residue word, or
    /// unsupported opcode with `SfiError::RejectedUnsupportedOp` (`SFI_REJECTED_UNSUPPORTED_OP`).
    pub fn enforce_fail_closed(&self, cfg: &PipelineConfig) -> Result<(), SfiError> {
        if !cfg.fail_closed_on_raw {
            return Ok(());
        }
        if !self.roundtrip_verified {
            return Err(SfiError::RejectedUnsupportedOp {
                offset: 0,
                opcode: "__unverified__".to_string(),
                reason: format!(
                    "roundtrip_unverified: round-trip verification was skipped for kernel `{}`; cannot enforce fail-closed errata/!rsd checks without strict re-encode verification",
                    self.kernel_name
                ),
            });
        }
        if let Some(&(offset, word)) = self.raw_words.first() {
            let detail = self
                .non_exact_words
                .iter()
                .find(|w| w.offset == offset)
                .map(|w| format!("{}: {}", w.stage, w.reason))
                .unwrap_or_else(|| format!("raw undecodable word 0x{word:032x}"));
            return Err(SfiError::RejectedUnsupportedOp {
                offset,
                opcode: "__raw__".to_string(),
                reason: detail,
            });
        }
        if let Some(&(offset, word)) = self.rsd_words.first() {
            let opcode = self
                .insns
                .iter()
                .find(|i| i.addr == offset)
                .map(|i| i.opcode_full.clone())
                .unwrap_or_else(|| "__rsd__".to_string());
            let detail = self
                .non_exact_words
                .iter()
                .find(|w| w.offset == offset)
                .map(|w| format!("{}: {}", w.stage, w.reason))
                .unwrap_or_else(|| format!("word 0x{word:032x} requires !rsd[...] residue overlay"));
            return Err(SfiError::RejectedUnsupportedOp {
                offset,
                opcode,
                reason: detail,
            });
        }
        for insn in &self.insns {
            check_supported_instruction(insn)?;
        }
        Ok(())
    }
}

/// Summary report from [`check_strict_roundtrip`].
#[derive(Debug, Clone, Serialize)]
pub struct RoundtripReport {
    pub kernel_name: String,
    pub total_words: usize,
    pub decoded_words: usize,
    pub raw_words: usize,
    pub strict_exact_words: usize,
    pub lossless_with_rsd_words: usize,
    pub encode_errors: usize,
    pub mismatches: usize,
    pub passed: bool,
    pub failures: Vec<NonExactWord>,
}

fn has_forbidden_glyphs(text: &str) -> bool {
    let code = text.split("//").next().unwrap_or("").split('#').next().unwrap_or("");
    code.contains('?') || code.contains('&') || code.contains("__raw__") || code.contains("!rsd")
}

fn make_raw_instruction(addr: u32, word: u128, ctrl: ControlCode) -> Instruction {
    Instruction {
        addr,
        opcode: "__raw__".to_string(),
        opcode_full: "__raw__".to_string(),
        key: String::new(),
        guard: None,
        operands: Vec::new(),
        modifiers: Vec::new(),
        ctrl,
        hand_sched: true,
        rsd: None,
        raw_text: format!("__raw__0x{word:032x}"),
    }
}

fn compute_rsd_bits(expected: u128, reenc: u128) -> Vec<(u8, u8)> {
    let diff = expected ^ reenc;
    let mut bits = Vec::new();
    for b in 0..128u8 {
        if ((diff >> b) & 1) == 1 {
            bits.push((b, ((expected >> b) & 1) as u8));
        }
    }
    bits
}

fn check_supported_instruction(insn: &Instruction) -> Result<(), SfiError> {
    if insn.opcode == "__raw__" || insn.raw_text.trim_start().starts_with("__raw__") {
        return Err(SfiError::RejectedUnsupportedOp {
            offset: insn.addr,
            opcode: "__raw__".to_string(),
            reason: format!("raw instruction word forbidden: {}", insn.raw_text.trim()),
        });
    }
    if insn.rsd.as_ref().is_some_and(|r| !r.is_empty()) {
        return Err(SfiError::RejectedUnsupportedOp {
            offset: insn.addr,
            opcode: insn.opcode_full.clone(),
            reason: "bit-residue !rsd[...] overlay forbidden under fail_closed_on_raw".to_string(),
        });
    }
    let code_text = insn
        .raw_text
        .split("//")
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("");
    if code_text.contains("!rsd") {
        return Err(SfiError::RejectedUnsupportedOp {
            offset: insn.addr,
            opcode: insn.opcode_full.clone(),
            reason: format!("bit-residue !rsd[...] annotation forbidden in `{}`", code_text.trim()),
        });
    }
    if code_text.contains('?') || code_text.contains('&') {
        return Err(SfiError::RejectedUnsupportedOp {
            offset: insn.addr,
            opcode: insn.opcode_full.clone(),
            reason: format!("opaque operand/modifier glyph in `{}`", code_text.trim()),
        });
    }
    Ok(())
}

/// Extract fallback global `.nv.info` regcounts keyed by kernel name (in case a cubin omits
/// `.nv.info.<kernel>` while still recording `EIATTR_REGCOUNT` in `.nv.info`).
fn extract_global_regcounts(cubin_bytes: &[u8]) -> BTreeMap<String, u32> {
    let mut out = BTreeMap::new();
    let Ok(file) = ElfFile::<elf::FileHeader64<Endianness>>::parse(cubin_bytes) else {
        return out;
    };
    let endian = file.endian();
    let Ok(sections) = file.elf_header().sections(endian, cubin_bytes) else {
        return out;
    };
    let mut sym_names: HashMap<u32, String> = HashMap::new();
    let mut global_info_bytes: Option<&[u8]> = None;

    for section in sections.iter() {
        let Ok(name_bytes) = sections.section_name(endian, section) else { continue };
        if name_bytes == b".nv.info" {
            if let Ok(d) = section.data(endian, cubin_bytes) {
                global_info_bytes = Some(d);
            }
        } else if section.sh_type(endian) == elf::SHT_SYMTAB {
            let link = section.sh_link(endian) as usize;
            let entsize = section.sh_entsize(endian) as usize;
            if entsize < 24 { continue; }
            if let (Ok(sym_data), Ok(str_sec)) = (
                section.data(endian, cubin_bytes),
                sections.section(object::SectionIndex(link)),
            ) {
                if let Ok(strtab) = str_sec.data(endian, cubin_bytes) {
                    for (idx, sym) in sym_data.chunks_exact(entsize).enumerate() {
                        let st_name = u32::from_le_bytes(sym[..4].try_into().unwrap()) as usize;
                        if st_name == 0 || st_name >= strtab.len() { continue; }
                        let end = strtab[st_name..]
                            .iter()
                            .position(|&b| b == 0)
                            .map_or(strtab.len(), |p| st_name + p);
                        if let Ok(s) = std::str::from_utf8(&strtab[st_name..end]) {
                            sym_names.insert(idx as u32, s.to_string());
                        }
                    }
                }
            }
        }
    }

    if let Some(bytes) = global_info_bytes {
        if let Ok(sec) = NvInfoSection::parse(".nv.info", bytes) {
            for rec in &sec.records {
                if rec.attr == 0x002f {
                    if let Some((sym_idx, rc)) = rec.as_func_val() {
                        if let Some(name) = sym_names.get(&sym_idx) {
                            out.insert(name.clone(), rc);
                        }
                    }
                }
            }
        }
    }
    out
}

/// Lossless binary -> IR cubin decoder.
///
/// Parses every `.text` / `.text.*` section of `cubin_bytes`, extracts `EIATTR_REGCOUNT` and
/// `KernelMeta`, decodes every 128-bit word via `table.decode_index()`, and builds structured
/// [`Instruction`] IR preserving `ControlCode`, `hand_sched`, `!rsd[...]` bit residue, and
/// explicit `__raw__` tracking.
pub fn decode_cubin_kernels(
    cubin_bytes: &[u8],
    table: &IsaTable,
) -> Result<Vec<DecodedKernel>, SfiError> {
    let index = table.decode_index();
    decode_cubin_kernels_with_index(cubin_bytes, table, &index)
}

/// Fast lossless binary -> IR cubin decoder reusing a caller-supplied pre-built [`DecodeIndex`],
/// verifying strict 128-bit round-trip fidelity on every word.
pub fn decode_cubin_kernels_with_index(
    cubin_bytes: &[u8],
    table: &IsaTable,
    index: &DecodeIndex,
) -> Result<Vec<DecodedKernel>, SfiError> {
    decode_cubin_kernels_impl(cubin_bytes, table, index, true)
}

/// Fast decode-only binary -> IR cubin decoder reusing a caller-supplied pre-built [`DecodeIndex`].
///
/// Decodes every 128-bit word into structured [`Instruction`] IR preserving `ControlCode`,
/// `hand_sched`, and `__raw__` / forbidden-glyph tracking without running per-word re-encode
/// verification. Sets `roundtrip_verified = false` and keeps `strict_exact_words = 0`; calling
/// [`DecodedKernel::enforce_fail_closed`] under `fail_closed_on_raw = true` rejects decode-only
/// kernels until full 128-bit re-encode proof is run via [`check_strict_roundtrip`] or
/// [`decode_cubin_kernels_with_index`].
pub fn decode_cubin_kernels_only_with_index(
    cubin_bytes: &[u8],
    table: &IsaTable,
    index: &DecodeIndex,
) -> Result<Vec<DecodedKernel>, SfiError> {
    decode_cubin_kernels_impl(cubin_bytes, table, index, false)
}

fn decode_cubin_kernels_impl(
    cubin_bytes: &[u8],
    table: &IsaTable,
    index: &DecodeIndex,
    verify_roundtrip: bool,
) -> Result<Vec<DecodedKernel>, SfiError> {
    let file: ElfFile<'_, elf::FileHeader64<Endianness>> =
        ElfFile::parse(cubin_bytes).map_err(|e| SfiError::ElfError(format!("ELF parse failed: {e}")))?;
    let endian = file.endian();
    if endian != Endianness::Little {
        return Err(SfiError::ElfError("expected little-endian CUDA ELF64".into()));
    }
    let header = file.elf_header();
    if header.e_machine.get(endian) != 0xbe {
        return Err(SfiError::ElfError(format!(
            "expected EM_CUDA (0xbe), found 0x{:x}",
            header.e_machine.get(endian)
        )));
    }

    let cubin = CubinFile::from_bytes(cubin_bytes.to_vec())
        .map_err(|e| SfiError::ElfError(format!("{e:#}")))?;
    let sm = cubin.sm.sm;
    let metadata_map = parse_cubin_metadata(cubin_bytes)
        .map_err(|e| SfiError::ElfError(format!("parsing .nv.info metadata: {e:#}")))?;
    let global_regcounts = extract_global_regcounts(cubin_bytes);

    let mut kernels = Vec::with_capacity(cubin.text_sections.len());

    scheduling_pass::with_env_free(|| -> Result<(), SfiError> {
        for (sec_idx, (sec_name, _off, size)) in cubin.text_sections.iter().enumerate() {
            let code = cubin
                .text_bytes(sec_idx)
                .map_err(|e| SfiError::ElfError(format!("{e:#}")))?;
            if code.len() % 16 != 0 {
                return Err(SfiError::ElfError(format!(
                    "{sec_name}: size {} is not a multiple of 16 bytes (declared {size})",
                    code.len()
                )));
            }

            let kernel_name = sec_name.strip_prefix(".text.").unwrap_or(sec_name).to_string();
            let meta = metadata_map.get(&kernel_name).cloned();
            let regcount = meta
                .as_ref()
                .map(|m| m.regcount)
                .filter(|&rc| rc > 0)
                .or_else(|| global_regcounts.get(&kernel_name).copied())
                .unwrap_or(0);

            let total_words = code.len() / 16;
            let mut insns = Vec::with_capacity(total_words);
            let mut original_words = Vec::with_capacity(total_words);
            let mut raw_words = Vec::new();
            let mut rsd_words = Vec::new();
            let mut non_exact_words = Vec::new();
            let mut strict_exact_words = 0usize;

            for (i, chunk) in code.chunks_exact(16).enumerate() {
                let addr = (i * 16) as u32;
                let word = u128::from_le_bytes(chunk.try_into().unwrap());
                original_words.push(word);
                let ctrl = crate::scheduling::decode_sched_upper32((word >> 96) as u32);

                let decoded = match index.decode(word, addr, table) {
                    Ok(d) => d,
                    Err(e) => {
                        raw_words.push((addr, word));
                        non_exact_words.push(NonExactWord {
                            offset: addr,
                            word_hex: format!("0x{word:032x}"),
                            stage: "decode".into(),
                            reason: format!("{e:#}"),
                            sass: None,
                            decoded_key: None,
                            decoded_mod_group: None,
                            reencoded_hex: None,
                            xor_hex: None,
                        });
                        insns.push(make_raw_instruction(addr, word, ctrl));
                        continue;
                    }
                };

                let mnemonic = crate::printer::to_sass_lossless(&decoded);
                let mut insn = match crate::parser::parse_sass(&mnemonic, addr) {
                    Ok(p) => p,
                    Err(e) => {
                        raw_words.push((addr, word));
                        non_exact_words.push(NonExactWord {
                            offset: addr,
                            word_hex: format!("0x{word:032x}"),
                            stage: "parse".into(),
                            reason: format!("{e:#}"),
                            sass: Some(mnemonic),
                            decoded_key: Some(decoded.key),
                            decoded_mod_group: Some(decoded.mod_group),
                            reencoded_hex: None,
                            xor_hex: None,
                        });
                        insns.push(make_raw_instruction(addr, word, ctrl));
                        continue;
                    }
                };
                insn.ctrl = ctrl;
                insn.hand_sched = true;

                let forbidden = has_forbidden_glyphs(&mnemonic);
                if !verify_roundtrip {
                    if forbidden {
                        non_exact_words.push(NonExactWord {
                            offset: addr,
                            word_hex: format!("0x{word:032x}"),
                            stage: "forbidden_glyph".into(),
                            reason: "decoded text contains opaque `?`/`&` glyph".into(),
                            sass: Some(mnemonic),
                            decoded_key: Some(decoded.key),
                            decoded_mod_group: Some(decoded.mod_group),
                            reencoded_hex: None,
                            xor_hex: None,
                        });
                    }
                    insns.push(insn);
                    continue;
                }

                let enc_first = crate::encoder::encode_instruction(&insn, table);
                match enc_first {
                    Ok(reenc) if reenc == word && !forbidden => {
                        strict_exact_words += 1;
                        insns.push(insn);
                    }
                    Ok(reenc) if reenc == word && forbidden => {
                        non_exact_words.push(NonExactWord {
                            offset: addr,
                            word_hex: format!("0x{word:032x}"),
                            stage: "forbidden_glyph".into(),
                            reason: "decoded text contains opaque `?`/`&` glyph".into(),
                            sass: Some(mnemonic),
                            decoded_key: Some(decoded.key),
                            decoded_mod_group: Some(decoded.mod_group),
                            reencoded_hex: Some(format!("0x{reenc:032x}")),
                            xor_hex: Some(format!("0x{:032x}", reenc ^ word)),
                        });
                        insns.push(insn);
                    }
                    Ok(reenc) => {
                        // Preserve lossless residue bits in `!rsd[...]` while flagging non-strict-exact.
                        let rsd = compute_rsd_bits(word, reenc);
                        let mut with_rsd = insn.clone();
                        with_rsd.rsd = Some(rsd);
                        let enc_rsd = crate::encoder::encode_instruction(&with_rsd, table);
                        match enc_rsd {
                            Ok(patched) if patched == word => {
                                rsd_words.push((addr, word));
                                non_exact_words.push(NonExactWord {
                                    offset: addr,
                                    word_hex: format!("0x{word:032x}"),
                                    stage: "rsd_residue".into(),
                                    reason: format!(
                                        "re-encode differs in {} bit(s) without !rsd[...] overlay",
                                        (reenc ^ word).count_ones()
                                    ),
                                    sass: Some(mnemonic),
                                    decoded_key: Some(decoded.key),
                                    decoded_mod_group: Some(decoded.mod_group),
                                    reencoded_hex: Some(format!("0x{reenc:032x}")),
                                    xor_hex: Some(format!("0x{:032x}", reenc ^ word)),
                                });
                                insns.push(with_rsd);
                            }
                            Ok(patched) => {
                                raw_words.push((addr, word));
                                non_exact_words.push(NonExactWord {
                                    offset: addr,
                                    word_hex: format!("0x{word:032x}"),
                                    stage: "mismatch".into(),
                                    reason: "re-encode mismatch even after !rsd[...] overlay".into(),
                                    sass: Some(mnemonic),
                                    decoded_key: Some(decoded.key),
                                    decoded_mod_group: Some(decoded.mod_group),
                                    reencoded_hex: Some(format!("0x{patched:032x}")),
                                    xor_hex: Some(format!("0x{:032x}", patched ^ word)),
                                });
                                insns.push(make_raw_instruction(addr, word, ctrl));
                            }
                            Err(e) => {
                                raw_words.push((addr, word));
                                non_exact_words.push(NonExactWord {
                                    offset: addr,
                                    word_hex: format!("0x{word:032x}"),
                                    stage: "encode".into(),
                                    reason: format!("{e:#}"),
                                    sass: Some(mnemonic),
                                    decoded_key: Some(decoded.key),
                                    decoded_mod_group: Some(decoded.mod_group),
                                    reencoded_hex: None,
                                    xor_hex: None,
                                });
                                insns.push(make_raw_instruction(addr, word, ctrl));
                            }
                        }
                    }
                    Err(e) => {
                        raw_words.push((addr, word));
                        non_exact_words.push(NonExactWord {
                            offset: addr,
                            word_hex: format!("0x{word:032x}"),
                            stage: "encode".into(),
                            reason: format!("{e:#}"),
                            sass: Some(mnemonic),
                            decoded_key: Some(decoded.key),
                            decoded_mod_group: Some(decoded.mod_group),
                            reencoded_hex: None,
                            xor_hex: None,
                        });
                        insns.push(make_raw_instruction(addr, word, ctrl));
                    }
                }
            }

            kernels.push(DecodedKernel {
                section_name: sec_name.clone(),
                kernel_name,
                sm,
                regcount,
                meta,
                insns,
                original_words,
                raw_words,
                rsd_words,
                strict_exact_words,
                total_words,
                roundtrip_verified: verify_roundtrip,
                non_exact_words,
            });
        }
        Ok(())
    })?;

    Ok(kernels)
}

/// Decode all kernels in `cubin_bytes` using a pre-built [`DecodeIndex`] and enforce
/// `cfg.fail_closed_on_raw` immediately.
pub fn decode_cubin_kernels_with_index_and_config(
    cubin_bytes: &[u8],
    table: &IsaTable,
    index: &DecodeIndex,
    cfg: &PipelineConfig,
) -> Result<Vec<DecodedKernel>, SfiError> {
    let kernels = decode_cubin_kernels_with_index(cubin_bytes, table, index)?;
    if cfg.fail_closed_on_raw {
        for k in &kernels {
            k.enforce_fail_closed(cfg)?;
        }
    }
    Ok(kernels)
}

/// Decode all kernels in `cubin_bytes` and enforce `cfg.fail_closed_on_raw` immediately.
pub fn decode_cubin_kernels_with_config(
    cubin_bytes: &[u8],
    table: &IsaTable,
    cfg: &PipelineConfig,
) -> Result<Vec<DecodedKernel>, SfiError> {
    let index = table.decode_index();
    decode_cubin_kernels_with_index_and_config(cubin_bytes, table, &index, cfg)
}

/// Re-encode every non-raw instruction of `kernel` and verify exact 128-bit equality against
/// `kernel.original_words`.
///
/// Strict exactness requires zero `__raw__` words, zero `!rsd[...]` overlays, zero opaque
/// `?`/`&` glyphs, and exact 128-bit equality (including scheduling control bits).
pub fn check_strict_roundtrip(kernel: &DecodedKernel, table: &IsaTable) -> RoundtripReport {
    let total_words = kernel.original_words.len().min(kernel.insns.len());
    let mut decoded_words = 0usize;
    let mut raw_words = 0usize;
    let mut strict_exact_words = 0usize;
    let mut lossless_with_rsd_words = 0usize;
    let mut encode_errors = 0usize;
    let mut mismatches = 0usize;
    let mut failures = Vec::new();

    for i in 0..total_words {
        let insn = &kernel.insns[i];
        let expected = kernel.original_words[i];
        let addr = insn.addr;

        if insn.opcode == "__raw__" {
            raw_words += 1;
            if let Some(existing) = kernel.non_exact_words.iter().find(|w| w.offset == addr) {
                failures.push(existing.clone());
            } else {
                failures.push(NonExactWord {
                    offset: addr,
                    word_hex: format!("0x{expected:032x}"),
                    stage: "raw".into(),
                    reason: format!("raw instruction: {}", insn.raw_text),
                    sass: Some(insn.raw_text.clone()),
                    decoded_key: None,
                    decoded_mod_group: None,
                    reencoded_hex: None,
                    xor_hex: None,
                });
            }
            continue;
        }

        decoded_words += 1;

        // 1. Strict check: NO `!rsd[...]` overlay and NO forbidden glyphs.
        let forbidden = has_forbidden_glyphs(&insn.raw_text);
        let mut strict_insn = insn.clone();
        strict_insn.rsd = None;
        let strict_res = scheduling_pass::with_env_free(|| {
            crate::encoder::encode_instruction(&strict_insn, table)
        });

        if !forbidden {
            if let Ok(actual) = strict_res {
                if actual == expected {
                    strict_exact_words += 1;
                    lossless_with_rsd_words += 1;
                    continue;
                }
            }
        }

        // 2. Fallback diagnostic: check lossless with `!rsd[...]` if present.
        if insn.rsd.as_ref().is_some_and(|r| !r.is_empty()) {
            let rsd_res = scheduling_pass::with_env_free(|| {
                crate::encoder::encode_instruction(insn, table)
            });
            match rsd_res {
                Ok(with_rsd) if with_rsd == expected => {
                    lossless_with_rsd_words += 1;
                    mismatches += 1;
                    let strict_actual = strict_res.ok();
                    failures.push(NonExactWord {
                        offset: addr,
                        word_hex: format!("0x{expected:032x}"),
                        stage: "rsd_residue".into(),
                        reason: "requires !rsd[...] residue overlay for exact 128-bit equality".into(),
                        sass: Some(insn.raw_text.clone()),
                        decoded_key: (!insn.key.is_empty()).then(|| insn.key.clone()),
                        decoded_mod_group: None,
                        reencoded_hex: strict_actual.map(|a| format!("0x{a:032x}")),
                        xor_hex: strict_actual.map(|a| format!("0x{:032x}", a ^ expected)),
                    });
                }
                Ok(with_rsd) => {
                    mismatches += 1;
                    failures.push(NonExactWord {
                        offset: addr,
                        word_hex: format!("0x{expected:032x}"),
                        stage: "mismatch".into(),
                        reason: "128-bit word differs from original bytes".into(),
                        sass: Some(insn.raw_text.clone()),
                        decoded_key: (!insn.key.is_empty()).then(|| insn.key.clone()),
                        decoded_mod_group: None,
                        reencoded_hex: Some(format!("0x{with_rsd:032x}")),
                        xor_hex: Some(format!("0x{:032x}", with_rsd ^ expected)),
                    });
                }
                Err(e) => {
                    encode_errors += 1;
                    failures.push(NonExactWord {
                        offset: addr,
                        word_hex: format!("0x{expected:032x}"),
                        stage: "encode".into(),
                        reason: format!("{e:#}"),
                        sass: Some(insn.raw_text.clone()),
                        decoded_key: (!insn.key.is_empty()).then(|| insn.key.clone()),
                        decoded_mod_group: None,
                        reencoded_hex: None,
                        xor_hex: None,
                    });
                }
            }
        } else {
            match strict_res {
                Ok(actual) => {
                    mismatches += 1;
                    let stage = if forbidden && actual == expected {
                        "forbidden_glyph"
                    } else {
                        "mismatch"
                    };
                    let reason = if forbidden && actual == expected {
                        "decoded text contains opaque `?`/`&` glyph"
                    } else {
                        "128-bit word differs from original bytes"
                    };
                    failures.push(NonExactWord {
                        offset: addr,
                        word_hex: format!("0x{expected:032x}"),
                        stage: stage.into(),
                        reason: reason.into(),
                        sass: Some(insn.raw_text.clone()),
                        decoded_key: (!insn.key.is_empty()).then(|| insn.key.clone()),
                        decoded_mod_group: None,
                        reencoded_hex: Some(format!("0x{actual:032x}")),
                        xor_hex: Some(format!("0x{:032x}", actual ^ expected)),
                    });
                }
                Err(e) => {
                    encode_errors += 1;
                    failures.push(NonExactWord {
                        offset: addr,
                        word_hex: format!("0x{expected:032x}"),
                        stage: "encode".into(),
                        reason: format!("{e:#}"),
                        sass: Some(insn.raw_text.clone()),
                        decoded_key: (!insn.key.is_empty()).then(|| insn.key.clone()),
                        decoded_mod_group: None,
                        reencoded_hex: None,
                        xor_hex: None,
                    });
                }
            }
        }
    }

    let passed = total_words > 0
        && raw_words == 0
        && encode_errors == 0
        && mismatches == 0
        && strict_exact_words == total_words;

    RoundtripReport {
        kernel_name: kernel.kernel_name.clone(),
        total_words,
        decoded_words,
        raw_words,
        strict_exact_words,
        lossless_with_rsd_words,
        encode_errors,
        mismatches,
        passed,
        failures,
    }
}

// ---------------------------------------------------------------------------
// 3. Public sm_103a CFG Natural Loops + Scratch Register Liveness Analysis
// ---------------------------------------------------------------------------

/// A natural loop discovered via dominator backedges on `cfg_flow::Cfg`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NaturalLoop {
    /// Instruction index of the loop header (dominates every backedge source).
    pub header: usize,
    /// Sorted instruction indices `u` with a CFG edge `u -> header` where `header` dominates `u`.
    pub backedges: Vec<usize>,
    /// Sorted instruction indices belonging to the natural loop body (includes `header` and all `backedges`).
    pub body: Vec<usize>,
}

fn insn_addr(insns: &[Instruction], i: usize) -> u32 {
    if insns[i].addr > 0 || i == 0 {
        insns[i].addr
    } else {
        (i * 16) as u32
    }
}

/// Build `cfg_flow::Cfg` while also preserving reachable NOP fall-throughs and reachable
/// self-loops that sit at `>= cfg.tail` (e.g., `MOV; NOP; L_inf: BRA L_inf ;`).
/// Unreachable dead trailing spin-traps behind `EXIT` remain excluded.
fn build_cfg_with_reachable_self_loops(insns: &[Instruction]) -> Cfg {
    let mut cfg = Cfg::build(insns);
    let n = insns.len();
    if n == 0 {
        return cfg;
    }

    let mut reachable = vec![false; n];
    let mut stack = vec![0usize];
    reachable[0] = true;
    while let Some(u) = stack.pop() {
        if u >= cfg.tail {
            let x = &insns[u];
            if x.opcode == "NOP" && u + 1 < n {
                if !cfg.succ[u].contains(&(u + 1)) {
                    cfg.succ[u].push(u + 1);
                    cfg.succ[u].sort_unstable();
                }
                if !cfg.pred[u + 1].contains(&u) {
                    cfg.pred[u + 1].push(u);
                    cfg.pred[u + 1].sort_unstable();
                }
            } else if x.opcode == "BRA"
                && scheduling_pass::branch_target(x) == Some(insn_addr(insns, u))
            {
                if !cfg.succ[u].contains(&u) {
                    cfg.succ[u].push(u);
                    cfg.succ[u].sort_unstable();
                }
                if !cfg.pred[u].contains(&u) {
                    cfg.pred[u].push(u);
                    cfg.pred[u].sort_unstable();
                }
            }
        }
        for &v in &cfg.succ[u] {
            if v < n && !reachable[v] {
                reachable[v] = true;
                stack.push(v);
            }
        }
    }

    cfg
}

/// Discover all natural loops in `insns` using exact dominator backedges on `cfg_flow::Cfg`.
///
/// Correctly handles `BRA`, `BRA.U`, `BRA.DIV`, `BRA.CONV`, `WARPSYNC.COLLECTIVE`,
/// `BRX`/`BRXU`/`JMX`/`JMXU`, `JMP`, and reachable self-loops, while ignoring out-of-line
/// slow paths behind `EXIT` whose backward `BRA` returns to a non-dominating join point.
pub fn natural_loops_cfg(insns: &[Instruction]) -> Vec<NaturalLoop> {
    let n = insns.len();
    if n == 0 {
        return Vec::new();
    }

    let cfg = build_cfg_with_reachable_self_loops(insns);

    // 1. Compute reverse postorder (RPO) over reachable nodes from entry 0.
    // Iterative DFS to avoid stack overflow on large kernels.
    let mut visited = vec![false; n];
    let mut postorder = Vec::with_capacity(n);
    let mut dfs_stack: Vec<(usize, usize)> = Vec::new();
    visited[0] = true;
    dfs_stack.push((0, 0));
    while let Some((u, next_idx)) = dfs_stack.pop() {
        if next_idx < cfg.succ[u].len() {
            dfs_stack.push((u, next_idx + 1));
            let v = cfg.succ[u][next_idx];
            if v < n && !visited[v] {
                visited[v] = true;
                dfs_stack.push((v, 0));
            }
        } else {
            postorder.push(u);
        }
    }

    postorder.reverse();
    let rpo = postorder; // rpo[0] == 0
    let mut rpo_num = vec![usize::MAX; n];
    for (idx, &node) in rpo.iter().enumerate() {
        rpo_num[node] = idx;
    }

    // 2. Cooper-Harvey-Kennedy iterative dominator algorithm (O(N) typical).
    const UNDEF: usize = usize::MAX;
    let mut idom = vec![UNDEF; n];
    idom[0] = 0;

    let intersect = |mut b1: usize, mut b2: usize, idom: &[usize], rpo_num: &[usize]| -> usize {
        while b1 != b2 {
            while rpo_num[b1] > rpo_num[b2] {
                b1 = idom[b1];
            }
            while rpo_num[b2] > rpo_num[b1] {
                b2 = idom[b2];
            }
        }
        b1
    };

    let mut changed = true;
    while changed {
        changed = false;
        for &b in rpo.iter().skip(1) {
            let mut new_idom = UNDEF;
            for &p in &cfg.pred[b] {
                if p < n && idom[p] != UNDEF {
                    if new_idom == UNDEF {
                        new_idom = p;
                    } else {
                        new_idom = intersect(p, new_idom, &idom, &rpo_num);
                    }
                }
            }
            if new_idom != UNDEF && idom[b] != new_idom {
                idom[b] = new_idom;
                changed = true;
            }
        }
    }

    let dominates = |a: usize, mut b: usize| -> bool {
        if rpo_num[a] == usize::MAX || rpo_num[b] == usize::MAX {
            return false;
        }
        loop {
            if b == a {
                return true;
            }
            if b == 0 || idom[b] == UNDEF || idom[b] == b {
                return false;
            }
            b = idom[b];
        }
    };

    // 3. Collect dominator backedges `u -> h` grouped by header `h`.
    let mut header_backedges: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &u in &rpo {
        for &h in &cfg.succ[u] {
            if h < n && dominates(h, u) {
                header_backedges.entry(h).or_default().push(u);
            }
        }
    }

    // 4. Construct natural loop body for each header.
    let mut loops = Vec::with_capacity(header_backedges.len());
    for (header, mut backedges) in header_backedges {
        backedges.sort_unstable();
        backedges.dedup();
        let mut body: BTreeSet<usize> = BTreeSet::new();
        body.insert(header);
        let mut work: Vec<usize> = Vec::new();
        for &be in &backedges {
            if body.insert(be) {
                work.push(be);
            }
        }
        while let Some(node) = work.pop() {
            for &p in &cfg.pred[node] {
                if p < n && rpo_num[p] != usize::MAX && body.insert(p) {
                    work.push(p);
                }
            }
        }
        loops.push(NaturalLoop {
            header,
            backedges,
            body: body.into_iter().collect(),
        });
    }

    loops
}

// ---------------------------------------------------------------------------
// Table-Driven sm_103a Liveness (R0..R254, UR0..UR254, P0..P6, UP0..UP6)
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct TableRolesMeta {
    address_suffix_widths: TableAddrWidths,
}

#[derive(serde::Deserialize)]
struct TableAddrWidths {
    #[allow(dead_code)]
    desc_base: usize,
    plain_base_dot64: usize,
    x_scale_suffix: usize,
}

#[derive(serde::Deserialize)]
struct TableRoles {
    #[serde(rename = "_meta")]
    meta: TableRolesMeta,
    base_ops: HashMap<String, TableRoleOp>,
}

#[derive(serde::Deserialize)]
struct TableRoleOp {
    #[serde(rename = "class")]
    cls: String,
}

impl Default for TableRoles {
    fn default() -> Self {
        Self {
            meta: TableRolesMeta {
                address_suffix_widths: TableAddrWidths {
                    desc_base: 1,
                    plain_base_dot64: 2,
                    x_scale_suffix: 1,
                },
            },
            base_ops: HashMap::new(),
        }
    }
}

/// Complete Blackwell (`sm_103a` / `sm_120` / `sm_121a`) register & predicate liveness
/// analysis built from `table`'s own `operand_roles` aux section (falling back to bundled
/// `operand_roles` for loaded tables like `sm121a.json.gz` that omit the section) over `cfg_flow::Cfg`.
#[derive(Debug, Clone)]
pub struct Sm103aLiveness {
    /// Target SM architecture (`table.target_sm()`, e.g. `103`, `120`, `121`).
    pub target_sm: u32,
    pub rdefs: Vec<BTreeSet<u8>>,
    pub ruses: Vec<BTreeSet<u8>>,
    pub udefs: Vec<BTreeSet<u8>>,
    pub uuses: Vec<BTreeSet<u8>>,
    pub rlive_in: Vec<BTreeSet<u8>>,
    pub rlive_out: Vec<BTreeSet<u8>>,
    pub ulive_in: Vec<BTreeSet<u8>>,
    pub ulive_out: Vec<BTreeSet<u8>>,
    /// Predicate liveness (`P0..=P6`, excluding `PT=7`): `(live_in, live_out)` per instruction.
    pub plive: Vec<(BTreeSet<u8>, BTreeSet<u8>)>,
    /// Uniform predicate liveness (`UP0..=UP6`, excluding `UPT=7`): `(live_in, live_out)` per instruction.
    pub uplive: Vec<(BTreeSet<u8>, BTreeSet<u8>)>,
    /// Whether both register and predicate transfers were known for instruction `i`.
    pub known: Vec<bool>,
    /// `(insn_idx, opcode_full)` for any unrecognized register/predicate-carrying opcodes.
    pub unknown_ops: Vec<(usize, String)>,
}

impl Sm103aLiveness {
    /// Free vector registers immediately BEFORE instruction `point`, strictly respecting
    /// `BUG-040/075` (NEVER returns `R(regcount-2)`, `R(regcount-1)`, or `RZ=255`).
    pub fn free_vector_regs(&self, point: usize, regcount: u32) -> Vec<u8> {
        if point >= self.rlive_in.len() || regcount < 3 {
            return Vec::new();
        }
        let usable_excl = regcount.saturating_sub(2).min(255) as u8;
        let live = &self.rlive_in[point];
        (0..usable_excl).filter(|r| !live.contains(r)).collect()
    }

    /// Free vector registers immediately AFTER instruction `point`, strictly respecting
    /// `BUG-040/075`.
    pub fn free_vector_regs_after(&self, point: usize, regcount: u32) -> Vec<u8> {
        if point >= self.rlive_out.len() || regcount < 3 {
            return Vec::new();
        }
        let usable_excl = regcount.saturating_sub(2).min(255) as u8;
        let live = &self.rlive_out[point];
        (0..usable_excl).filter(|r| !live.contains(r)).collect()
    }

    /// Free uniform registers immediately BEFORE instruction `point` over the target's
    /// architectural uniform register file (`UR0..=UR62` on `sm_120`/`sm_121a`,
    /// `UR0..=UR254` on `sm_100a`/`sm_103a` where `UR63` is real; `URZ` is never returned).
    pub fn free_uniform_regs(&self, point: usize) -> Vec<u8> {
        if point >= self.ulive_in.len() {
            return Vec::new();
        }
        let max_ur = if self.target_sm == 120 || self.target_sm == 121 {
            62u8
        } else {
            254u8
        };
        let live = &self.ulive_in[point];
        (0u8..=max_ur).filter(|u| !live.contains(u)).collect()
    }

    /// Free uniform registers immediately AFTER instruction `point` over the target's
    /// architectural uniform register file (`UR0..=UR62` on `sm_120`/`sm_121a`,
    /// `UR0..=UR254` on `sm_100a`/`sm_103a`).
    pub fn free_uniform_regs_after(&self, point: usize) -> Vec<u8> {
        if point >= self.ulive_out.len() {
            return Vec::new();
        }
        let max_ur = if self.target_sm == 120 || self.target_sm == 121 {
            62u8
        } else {
            254u8
        };
        let live = &self.ulive_out[point];
        (0u8..=max_ur).filter(|u| !live.contains(u)).collect()
    }

    /// Free vector predicates (`P0..=P6`, never `PT=7`) immediately BEFORE instruction `point`.
    pub fn free_preds(&self, point: usize) -> Vec<u8> {
        if point >= self.plive.len() {
            return Vec::new();
        }
        let live = &self.plive[point].0;
        (0u8..7u8).filter(|p| !live.contains(p)).collect()
    }

    /// Free uniform predicates (`UP0..=UP6`, never `UPT=7`) immediately BEFORE instruction `point`.
    pub fn free_upreds(&self, point: usize) -> Vec<u8> {
        if point >= self.uplive.len() {
            return Vec::new();
        }
        let live = &self.uplive[point].0;
        (0u8..7u8).filter(|p| !live.contains(p)).collect()
    }
}

fn dest_width_sm103a(insn: &Instruction) -> usize {
    for m in &insn.modifiers {
        match m.as_str() {
            ".256" => return 8,
            ".128" => return 4,
            ".64" | ".WIDE" => return 2,
            _ => {}
        }
    }
    if matches!(insn.opcode.as_str(), "IADD" | "MOV" | "UMOV" | "SEL" | "USEL" | "UIADD3")
        && insn
            .modifiers
            .iter()
            .any(|m| matches!(m.as_str(), ".U64" | ".S64" | ".F64"))
    {
        return 2;
    }
    1
}

/// Parse `LDTM.xN` / `STTM.xN` vector register span (`x1/x2/x4/x8/x16/x32/x64/x128`).
fn ldtm_sttm_width(insn: &Instruction) -> usize {
    insn.opcode_full
        .split('.')
        .find_map(|seg| seg.strip_prefix('x').and_then(|d| d.parse::<usize>().ok()))
        .filter(|&n| n >= 1)
        .unwrap_or(1)
}

/// Atomic / reduction / typed-load access width in 32-bit registers from opcode modifiers.
fn atom_width_sm103a(insn: &Instruction) -> usize {
    let full = insn.opcode_full.as_str();
    let has = |m: &str| full.split('.').any(|seg| seg == m);
    if has("256") {
        8
    } else if has("128") || has("F32x4") || has("F16x8") || has("BF16x8") {
        4
    } else if has("64")
        || has("U64")
        || has("S64")
        || has("F64")
        || has("F32x2")
        || has("F16x4")
        || has("BF16x4")
        || has("WIDE")
    {
        2
    } else {
        1
    }
}

/// Exact `(dest_width, src_width)` in 32-bit registers for `F2F` / `I2F` / `F2I`,
/// scanning type modifiers in order so `.FTZ` / rounding modifiers never misalign widths.
fn fcvt_widths_sm103a(insn: &Instruction) -> (usize, usize) {
    let types: Vec<&str> = insn
        .modifiers
        .iter()
        .map(String::as_str)
        .filter(|m| {
            matches!(
                *m,
                ".F64"
                    | ".F32"
                    | ".F16"
                    | ".BF16"
                    | ".TF32"
                    | ".E4M3"
                    | ".E5M2"
                    | ".E2M1"
                    | ".E2M3"
                    | ".E3M2"
                    | ".E3M4"
                    | ".S64"
                    | ".U64"
                    | ".S32"
                    | ".U32"
                    | ".S16"
                    | ".U16"
                    | ".S8"
                    | ".U8"
            )
        })
        .collect();
    match insn.opcode.as_str() {
        "F2I" => (
            if types.iter().any(|m| matches!(*m, ".S64" | ".U64")) { 2 } else { 1 },
            if types.contains(&".F64") { 2 } else { 1 },
        ),
        "I2F" => (
            if types.contains(&".F64") { 2 } else { 1 },
            if types.iter().any(|m| matches!(*m, ".S64" | ".U64")) { 2 } else { 1 },
        ),
        _ => {
            if types.len() >= 2 {
                (
                    if types[0] == ".F64" { 2 } else { 1 },
                    if types[1] == ".F64" { 2 } else { 1 },
                )
            } else if types.first().is_some_and(|m| *m == ".F64") {
                (2, 2)
            } else {
                (1, 1)
            }
        }
    }
}

/// Coordinate rank for TMA instructions (`UTMALDG`/`UTMASTG`/`UTMAREDG`/`UTMAPF`).
fn tma_rank_sm103a(insn: &Instruction) -> usize {
    if insn.opcode_full.contains(".GATHER4") || insn.opcode_full.contains(".SCATTER4") {
        return 5;
    }
    for (m, r) in [(".5D", 5), (".4D", 4), (".3D", 3), (".2D", 2), (".1D", 1)] {
        if insn.opcode_full.contains(m) {
            return r;
        }
    }
    0
}

fn insert_span(set: &mut BTreeSet<u8>, base: u8, width: usize) {
    for k in 0..width as u32 {
        let r = base as u32 + k;
        if r < 255 {
            set.insert(r as u8);
        }
    }
}

fn use_op_sm103a(
    o: &Operand,
    ruses: &mut BTreeSet<u8>,
    uuses: &mut BTreeSet<u8>,
    width: usize,
    aw: &TableAddrWidths,
    ur_addr_wide: bool,
) {
    match o {
        Operand::Reg { num, .. } => {
            if *num < 255 {
                insert_span(ruses, *num, width);
            }
        }
        Operand::UReg { num, is_zero, .. } => {
            // sm_103a: UR0..=UR254 are ALL real (including UR63); only is_zero / 255 is URZ.
            if !*is_zero && *num < 255 {
                insert_span(uuses, *num, width);
            }
        }
        Operand::Addr {
            base_reg,
            base_reg_suffix,
            ur_reg,
            ..
        } => {
            if let Some(b) = base_reg {
                if *b < 255 {
                    let sw = match base_reg_suffix.as_deref() {
                        Some(".64") | Some("64") => aw.plain_base_dot64.max(2),
                        _ => aw.x_scale_suffix,
                    };
                    insert_span(ruses, *b, sw);
                }
            }
            if let Some(u) = ur_reg {
                if *u < 255 {
                    let uw = if ur_addr_wide && *u < 254 { 2 } else { 1 };
                    insert_span(uuses, *u, uw);
                }
            }
        }
        Operand::Desc {
            ur_idx,
            base_reg,
            base_reg_suffix,
            ..
        } => {
            if *ur_idx < 255 {
                // 64-bit descriptor pair URx:URx+1 (filled by LDCU.64 URx).
                insert_span(uuses, *ur_idx, 2);
            }
            if let Some(b) = base_reg {
                if *b < 255 {
                    // [Rn.64] reads the 64-bit address pair Rn:Rn+1 (unless explicitly 32-bit .U32 offset).
                    let bw = if base_reg_suffix.as_deref().is_some_and(|s| s.contains("U32")) {
                        1
                    } else {
                        2
                    };
                    insert_span(ruses, *b, bw);
                }
            }
        }
        Operand::ConstMem {
            base_reg, ur_reg, ..
        } => {
            if let Some(b) = base_reg {
                if *b < 255 {
                    insert_span(ruses, *b, 1);
                }
            }
            if let Some(u) = ur_reg {
                if *u < 255 {
                    insert_span(uuses, *u, 1);
                }
            }
        }
        Operand::Label(s) => {
            if let Some((u, is_pair)) = crate::sync_class::desc_label_ur(s) {
                insert_span(uuses, u, if is_pair { 2 } else { 1 });
            }
        }
        _ => {}
    }
}

fn def_op0_sm103a(
    insn: &Instruction,
    rdefs: &mut BTreeSet<u8>,
    udefs: &mut BTreeSet<u8>,
    width: usize,
) {
    match insn.operands.first() {
        Some(Operand::Reg { num, .. }) if *num < 255 => insert_span(rdefs, *num, width),
        Some(Operand::UReg { num, is_zero, .. }) if !*is_zero && *num < 255 => {
            insert_span(udefs, *num, width)
        }
        _ => {}
    }
}

fn has_any_reg_operand(insn: &Instruction) -> bool {
    insn.operands.iter().any(|o| {
        matches!(
            o,
            Operand::Reg { .. } | Operand::UReg { .. } | Operand::Addr { .. } | Operand::Desc { .. }
        ) || matches!(
            o,
            Operand::ConstMem { base_reg: Some(_), .. }
                | Operand::ConstMem { ur_reg: Some(_), .. }
        ) || matches!(o, Operand::Label(s) if crate::sync_class::desc_label_ur(s).is_some())
    })
}

fn dest_slot_before_mem(insn: &Instruction, uniform_too: bool) -> Option<usize> {
    let mem = insn
        .operands
        .iter()
        .position(|o| matches!(o, Operand::Addr { .. } | Operand::Desc { .. }));
    insn.operands[..mem.unwrap_or(insn.operands.len())]
        .iter()
        .position(|o| {
            matches!(o, Operand::Reg { .. }) || (uniform_too && matches!(o, Operand::UReg { .. }))
        })
}

/// Fallback role class for well-known Blackwell (`sm_103a` / `sm_120` / `sm_121a`)
/// instructions that are absent from the R0b-derived `operand_roles` table (only consulted
/// when `table.aux_section("operand_roles")` has no entry for `op`).
fn sm103a_extended_role(op: &str) -> Option<&'static str> {
    match op {
        "LDL" | "LDG" | "LDGMC" | "LDTM" | "SULD" | "TEX" | "TLD" | "TLD4" | "TXQ" => {
            Some("load")
        }
        "STL" | "STAS" | "STTM" | "SUST" | "RED" => Some("store"),
        "IADD" | "ULEA" | "UCLEA" | "USHF" | "UPRMT" | "USEL" | "UBMSK" | "UBREV" | "UFLO"
        | "UPOPC" | "USGXT" | "UIABS" | "UIMNMX" | "UVIMNMX" | "UFADD" | "UFMUL" | "UFFMA"
        | "UFSEL" | "UFMNMX" | "UFHADD" | "UFHFMA" | "UF2I" | "UI2F" | "UI2FP" | "UP2UR"
        | "DSEL" | "FSET" | "DSET" | "ISET" | "HSET2" | "HMNMX2" | "VIADD" | "VIADDMNMX"
        | "VSHL" | "BMSK" | "F2IP" | "FHFMA" | "FMNMX3" | "I2I" | "I2IP" | "IDP" | "MOVM"
        | "P2R" | "QADD4" | "QFMA4" | "QMUL4" | "VHMNMX" | "VIMNMX3" => Some("alu"),
        "FRND" => Some("frnd"),
        "LEPC" => Some("lepc"),
        "MOV64IUR" => Some("mov64iur"),
        "BMOV" => Some("bmov"),
        "RPCMOV" => Some("rpcmov"),
        "FADD2" | "FMUL2" | "FFMA2" => Some("fp32x2"),
        "CS2UR" => Some("cs2r"),
        "DSETP" => Some("f64cmp"),
        "ARRIVES" | "FCHK" | "R2P" | "UR2UP" | "UFSETP" | "UPLOP3" | "UTMALDG" | "UTMASTG"
        | "UTMAREDG" | "UTMAPF" | "UTMACCTL" | "UTMACMDFLUSH" | "UTMASWS" | "UTCQMMA"
        | "UTCHMMA" | "UTCIMMA" | "UTCMMA" | "UTCOMMA" | "UTCATOMSWS" | "UTCCP" | "UTCBAR"
        | "UTCSHIFT" | "UBLKPF" | "UBLKRED" | "USETMAXREG" | "UGETNEXTWORKID" | "UMEMSETS"
        | "FENCE" | "YIELD" | "JMX" | "JMXU" | "PRET" | "UVIRTCOUNT" | "ACQSHMINIT"
        | "UCGABAR" | "BREAK" | "PMTRIG" => Some("cmp"),
        "QMMA" | "DMMA" | "OMMA" => Some("mma"),
        "ATOMS" => Some("atom"),
        _ => None,
    }
}

struct Sm103aRegXfer {
    rdefs: BTreeSet<u8>,
    ruses: BTreeSet<u8>,
    udefs: BTreeSet<u8>,
    uuses: BTreeSet<u8>,
    known: bool,
}

fn reg_xfer_sm103a(insn: &Instruction, roles: &TableRoles) -> Sm103aRegXfer {
    let mut rdefs = BTreeSet::new();
    let mut ruses = BTreeSet::new();
    let mut udefs = BTreeSet::new();
    let mut uuses = BTreeSet::new();
    let aw = &roles.meta.address_suffix_widths;
    let w = dest_width_sm103a(insn);
    let op = insn.opcode.as_str();
    let wide = insn.modifiers.iter().any(|m| m == ".WIDE");
    let ur_addr_wide = crate::sync_class::is_global_64b_ur_addr_op(op);

    let merge_wide_uses = |insn: &Instruction, ruses: &mut BTreeSet<u8>, uuses: &mut BTreeSet<u8>| {
        for (is_u, reg) in crate::sync_class::wide_operand_uses(insn)
            .into_iter()
            .chain(crate::sync_class::wide_address_uses(insn))
        {
            if reg < 255 {
                if is_u {
                    uuses.insert(reg as u8);
                } else {
                    ruses.insert(reg as u8);
                }
            }
        }
    };

    // tcgen05 LDTM.xN:
    // - 1-dest `LDTM.xN Rd, tmem[URn]`: writes N consecutive GPRs Rd..Rd+N-1; reads tmem[URn].
    // - 2-dest `LDTM.F32.*.STAT.xN Rd_stat, Rd_vec, tmem[URn]`: writes Rd_stat (width 1) and
    //   Rd_vec..Rd_vec+N-1 (width N); reads tmem[URn].
    if op == "LDTM" {
        let lw = ldtm_sttm_width(insn);
        let two_dest = matches!(insn.operands.first(), Some(Operand::Reg { .. }))
            && matches!(insn.operands.get(1), Some(Operand::Reg { .. }));
        if two_dest {
            def_op0_sm103a(insn, &mut rdefs, &mut udefs, 1);
            if let Some(Operand::Reg { num, .. }) = insn.operands.get(1) {
                if *num < 255 {
                    insert_span(&mut rdefs, *num, lw);
                }
            }
            for o in insn.operands.iter().skip(2) {
                use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
            }
        } else {
            def_op0_sm103a(insn, &mut rdefs, &mut udefs, lw);
            for o in insn.operands.iter().skip(1) {
                use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
            }
        }
        return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
    }

    // tcgen05 STTM.xN tmem[URn], Rs: reads tmem[URn] and N consecutive GPRs Rs..Rs+N.
    if op == "STTM" {
        let sw = ldtm_sttm_width(insn);
        for o in &insn.operands {
            match o {
                Operand::Reg { .. } => use_op_sm103a(o, &mut ruses, &mut uuses, sw, aw, ur_addr_wide),
                _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
            }
        }
        return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
    }

    // VOTEU: 3-op `VOTEU.ANY URd, UPd, Ps` writes uniform destination URd (slot 0);
    // 2-op `VOTEU.ALL UPd, Ps` carries no UReg and produces empty reg xfer.
    if op == "VOTEU" {
        let mut ureg_dst_seen = false;
        for o in &insn.operands {
            match o {
                Operand::UReg { num, is_zero, .. } if !ureg_dst_seen => {
                    if !*is_zero && *num < 255 {
                        udefs.insert(*num);
                    }
                    ureg_dst_seen = true;
                }
                _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
            }
        }
        return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
    }

    // IMNMX[.64|.S64|.U64] / UIMNMX[.64|.S64|.U64]:
    // Leading predicate outputs (P0, P1 / UP0, UP1) precede destination at slot 2;
    // `.64`/`.S64`/`.U64` operate on 64-bit register/UR pairs for dest AND sources.
    if op == "IMNMX" {
        let ew = if insn
            .modifiers
            .iter()
            .any(|m| matches!(m.as_str(), ".64" | ".S64" | ".U64"))
        {
            2
        } else {
            1
        };
        let mut dst_done = false;
        for o in &insn.operands {
            match o {
                Operand::Reg { num, .. } if !dst_done => {
                    if *num < 255 {
                        insert_span(&mut rdefs, *num, ew);
                    }
                    dst_done = true;
                }
                Operand::Reg { .. } | Operand::UReg { .. } => {
                    use_op_sm103a(o, &mut ruses, &mut uuses, ew, aw, ur_addr_wide);
                }
                _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
            }
        }
        return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
    }
    if op == "UIMNMX" {
        let ew = if insn
            .modifiers
            .iter()
            .any(|m| matches!(m.as_str(), ".64" | ".S64" | ".U64"))
        {
            2
        } else {
            1
        };
        let mut dst_done = false;
        for o in &insn.operands {
            match o {
                Operand::UReg { num, is_zero, .. } if !dst_done => {
                    if !*is_zero && *num < 255 {
                        insert_span(&mut udefs, *num, ew);
                    }
                    dst_done = true;
                }
                Operand::UReg { .. } | Operand::Reg { .. } => {
                    use_op_sm103a(o, &mut ruses, &mut uuses, ew, aw, ur_addr_wide);
                }
                _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
            }
        }
        return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
    }

    // tcgen05 UTCATOMSWS:
    //   - `UTCATOMSWS.* UPk, URd, URn`: URd (operand 1) is DEF, operands 2.. are USEs.
    //   - `UTCATOMSWS.* URd, URn`: URd (operand 0) is DEF (URZ defines nothing), operands 1.. are USEs.
    if op == "UTCATOMSWS" {
        match (insn.operands.first(), insn.operands.get(1)) {
            (Some(Operand::UPred { .. }), Some(Operand::UReg { num, is_zero, .. })) => {
                if !*is_zero && *num < 255 {
                    udefs.insert(*num);
                }
                for o in insn.operands.iter().skip(2) {
                    use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
                }
            }
            (Some(Operand::UReg { num, is_zero, .. }), _) => {
                if !*is_zero && *num < 255 {
                    udefs.insert(*num);
                }
                for o in insn.operands.iter().skip(1) {
                    use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
                }
            }
            _ => {
                for o in &insn.operands {
                    use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
                }
            }
        }
        return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
    }

    // TMA async reductions (`UTMAREDG`): addr 0 reads smem + rank coords, addr 1 reads 64-bit tmap pair.
    if op == "UTMAREDG" {
        let rank = tma_rank_sm103a(insn);
        let mut addr_ord = 0usize;
        for o in &insn.operands {
            match o {
                Operand::Addr { ur_reg: Some(u), .. } if *u < 255 => {
                    let uw = if addr_ord == 0 {
                        1 + rank
                    } else if addr_ord == 1 {
                        2
                    } else {
                        1
                    };
                    insert_span(&mut uuses, *u, uw);
                    use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
                    addr_ord += 1;
                }
                Operand::Addr { .. } => {
                    use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
                    addr_ord += 1;
                }
                _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
            }
        }
        return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
    }

    // tcgen05 / TMA / bulk async ops with implicit descriptor / coordinate / tensor-map UR tuples.
    if matches!(
        op,
        "UTCQMMA"
            | "UTCHMMA"
            | "UTCIMMA"
            | "UTCMMA"
            | "UTCOMMA"
            | "UTMALDG"
            | "UTMASTG"
            | "UTMAPF"
            | "UBLKCP"
            | "UBLKPF"
            | "UBLKRED"
            | "UTMACCTL"
            | "UTMACMDFLUSH"
            | "UTCCP"
            | "UTCBAR"
    ) {
        for (is_u, reg) in crate::sync_class::source_regs(insn) {
            if reg < 255 {
                if is_u {
                    uuses.insert(reg as u8);
                } else {
                    ruses.insert(reg as u8);
                }
            }
        }
        for o in &insn.operands {
            use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
        }
        return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
    }

    // Pred-dest forms where operand 1 is the register destination (NOT a source):
    //   - `LOP3.LUT Pd, Rd, Ra, Rb, Rc, lut, Pin`
    //   - `MATCH.ALL Pd, Rd, Rs`
    //   - `ULOP3.LUT UPd, URd, URa, URb, URc, lut, UPin`
    //   - `R2UR Pd, URd, Rs`
    if matches!(op, "LOP3" | "MATCH") {
        if let (Some(Operand::Pred { .. }), Some(Operand::Reg { num, .. })) =
            (insn.operands.first(), insn.operands.get(1))
        {
            if *num < 255 {
                rdefs.insert(*num);
            }
            for o in insn.operands.iter().skip(2) {
                use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
            }
            return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
        }
    }
    if op == "ULOP3" {
        if let (Some(Operand::UPred { .. }), Some(Operand::UReg { num, is_zero, .. })) =
            (insn.operands.first(), insn.operands.get(1))
        {
            if !*is_zero && *num < 255 {
                udefs.insert(*num);
            }
            for o in insn.operands.iter().skip(2) {
                use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
            }
            return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
        }
    }
    if op == "R2UR" {
        if let (Some(Operand::Pred { .. }), Some(Operand::UReg { num, is_zero, .. })) =
            (insn.operands.first(), insn.operands.get(1))
        {
            if !*is_zero && *num < 255 {
                udefs.insert(*num);
            }
            for o in insn.operands.iter().skip(2) {
                use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
            }
            return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
        }
    }

    let cls = roles
        .base_ops
        .get(op)
        .map(|e| e.cls.as_str())
        .or_else(|| sm103a_extended_role(op));

    let Some(cls) = cls else {
        if has_any_reg_operand(insn) {
            // Conservatively treat all touched registers as uses so free_*_regs never clobbers them,
            // while marking known = false so callers can fail-closed.
            for o in &insn.operands {
                use_op_sm103a(o, &mut ruses, &mut uuses, w.max(1), aw, ur_addr_wide);
            }
            merge_wide_uses(insn, &mut ruses, &mut uuses);
            return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: false };
        }
        return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
    };

    if op == "PLOP3" {
        for o in &insn.operands {
            use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
        }
        return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true };
    }

    match cls {
        "alu" => {
            let src_pair = matches!(op, "IADD" | "MOV" | "UMOV" | "SEL" | "USEL" | "UIADD3")
                && insn
                    .modifiers
                    .iter()
                    .any(|m| matches!(m.as_str(), ".64" | ".S64" | ".U64"));
            let sw = if src_pair { 2 } else { 1 };
            def_op0_sm103a(insn, &mut rdefs, &mut udefs, w);
            for o in insn.operands.iter().skip(1) {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => {
                        use_op_sm103a(o, &mut ruses, &mut uuses, sw, aw, ur_addr_wide);
                    }
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
            if wide {
                let c = insn
                    .operands
                    .iter()
                    .skip(1)
                    .rev()
                    .find(|o| !matches!(o, Operand::Pred { .. } | Operand::UPred { .. }));
                if let Some(op_c) = c {
                    use_op_sm103a(op_c, &mut ruses, &mut uuses, 2, aw, ur_addr_wide);
                }
            }
        }
        "frnd" => {
            let ew = if insn.modifiers.iter().any(|m| m == ".F64") { 2 } else { 1 };
            def_op0_sm103a(insn, &mut rdefs, &mut udefs, ew);
            for o in insn.operands.iter().skip(1) {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => {
                        use_op_sm103a(o, &mut ruses, &mut uuses, ew, aw, ur_addr_wide);
                    }
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "lepc" | "mov64iur" => {
            def_op0_sm103a(insn, &mut rdefs, &mut udefs, 2);
        }
        "bmov" => {
            let bw = if insn.modifiers.iter().any(|m| m == ".64") { 2 } else { 1 };
            if matches!(
                insn.operands.first(),
                Some(Operand::Reg { .. } | Operand::UReg { .. })
            ) {
                def_op0_sm103a(insn, &mut rdefs, &mut udefs, bw);
                for o in insn.operands.iter().skip(1) {
                    match o {
                        Operand::Reg { .. } | Operand::UReg { .. } => {
                            use_op_sm103a(o, &mut ruses, &mut uuses, bw, aw, ur_addr_wide);
                        }
                        _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                    }
                }
            } else {
                for o in &insn.operands {
                    match o {
                        Operand::Reg { .. } | Operand::UReg { .. } => {
                            use_op_sm103a(o, &mut ruses, &mut uuses, bw, aw, ur_addr_wide);
                        }
                        _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                    }
                }
            }
        }
        "rpcmov" => {
            if matches!(insn.operands.first(), Some(Operand::Reg { .. })) {
                def_op0_sm103a(insn, &mut rdefs, &mut udefs, 1);
                for o in insn.operands.iter().skip(1) {
                    use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
                }
            } else {
                for o in &insn.operands {
                    use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
                }
            }
        }
        "fp32x2" => {
            def_op0_sm103a(insn, &mut rdefs, &mut udefs, 2);
            for (idx, o) in insn.operands.iter().enumerate().skip(1) {
                let sw = if crate::sync_class::fp32x2_operand_is_pair(insn, idx) {
                    2
                } else {
                    1
                };
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => {
                        use_op_sm103a(o, &mut ruses, &mut uuses, sw, aw, ur_addr_wide);
                    }
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "f64cmp" => {
            for o in &insn.operands {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => {
                        use_op_sm103a(o, &mut ruses, &mut uuses, 2, aw, ur_addr_wide);
                    }
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "load" => {
            let lw = atom_width_sm103a(insn).max(w);
            let nlead = insn
                .operands
                .iter()
                .take_while(|o| matches!(o, Operand::Reg { .. } | Operand::UReg { .. }))
                .count();
            if matches!(insn.operands.first(), Some(Operand::Pred { .. }))
                && matches!(insn.operands.get(1), Some(Operand::Reg { .. }))
            {
                if let Some(Operand::Reg { num, .. }) = insn.operands.get(1) {
                    if *num < 255 {
                        insert_span(&mut rdefs, *num, lw);
                    }
                }
                for o in insn.operands.iter().skip(2) {
                    use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
                }
            } else if lw == 8 && nlead >= 2 {
                def_op0_sm103a(insn, &mut rdefs, &mut udefs, 4);
                match insn.operands.get(1) {
                    Some(Operand::Reg { num, .. }) if *num < 255 => {
                        insert_span(&mut rdefs, *num, 4);
                    }
                    Some(Operand::UReg { num, is_zero, .. }) if !*is_zero && *num < 255 => {
                        insert_span(&mut udefs, *num, 4);
                    }
                    _ => {}
                }
                for o in insn.operands.iter().skip(2) {
                    use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
                }
            } else {
                def_op0_sm103a(insn, &mut rdefs, &mut udefs, lw);
                for o in insn.operands.iter().skip(1) {
                    use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
                }
            }
        }
        "store" => {
            let sw = atom_width_sm103a(insn).max(w);
            let ndata = insn
                .operands
                .iter()
                .filter(|o| matches!(o, Operand::Reg { .. }))
                .count();
            let dw = if sw == 8 && ndata == 2 { 4 } else { sw };
            for o in &insn.operands {
                match o {
                    Operand::Reg { .. } => use_op_sm103a(o, &mut ruses, &mut uuses, dw, aw, ur_addr_wide),
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "atomg" => {
            let atw = atom_width_sm103a(insn);
            let slot = dest_slot_before_mem(insn, false);
            for (i, o) in insn.operands.iter().enumerate() {
                match o {
                    Operand::Reg { num, .. } if Some(i) == slot => {
                        if *num < 255 {
                            insert_span(&mut rdefs, *num, atw);
                        }
                    }
                    Operand::Reg { .. } => use_op_sm103a(o, &mut ruses, &mut uuses, atw, aw, ur_addr_wide),
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "atom" => {
            let atw = atom_width_sm103a(insn);
            let slot = dest_slot_before_mem(insn, false);
            for (i, o) in insn.operands.iter().enumerate() {
                match o {
                    Operand::Reg { num, .. } if Some(i) == slot => {
                        if *num < 255 {
                            insert_span(&mut rdefs, *num, atw);
                        }
                    }
                    Operand::Reg { .. } => use_op_sm103a(o, &mut ruses, &mut uuses, atw, aw, ur_addr_wide),
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "cmp" | "branch" => {
            let cw = if matches!(op, "ISETP" | "UISETP")
                && insn
                    .modifiers
                    .iter()
                    .any(|m| matches!(m.as_str(), ".S64" | ".U64" | ".64"))
            {
                2
            } else {
                1
            };
            for o in &insn.operands {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => {
                        use_op_sm103a(o, &mut ruses, &mut uuses, cw, aw, ur_addr_wide);
                    }
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "shfl" => {
            let mut first_reg_seen = false;
            for o in &insn.operands {
                match o {
                    Operand::Reg { num, .. } if !first_reg_seen => {
                        if *num < 255 {
                            insert_span(&mut rdefs, *num, 1);
                        }
                        first_reg_seen = true;
                    }
                    _ => {
                        if first_reg_seen || matches!(o, Operand::Addr { .. } | Operand::Desc { .. }) {
                            use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
                        }
                    }
                }
            }
        }
        "f64alu" => {
            def_op0_sm103a(insn, &mut rdefs, &mut udefs, 2);
            for o in insn.operands.iter().skip(1) {
                match o {
                    Operand::Reg { num, .. } if *num < 255 => insert_span(&mut ruses, *num, 2),
                    Operand::UReg { num, is_zero: false, .. } if *num < 255 => {
                        insert_span(&mut uuses, *num, 2)
                    }
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "fcvt" => {
            let (wd, ws) = fcvt_widths_sm103a(insn);
            def_op0_sm103a(insn, &mut rdefs, &mut udefs, wd);
            for o in insn.operands.iter().skip(1) {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => {
                        use_op_sm103a(o, &mut ruses, &mut uuses, ws, aw, ur_addr_wide);
                    }
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "urdef_first" => {
            let mut ureg_dst_seen = false;
            for o in &insn.operands {
                match o {
                    Operand::UReg { num, is_zero, .. } if !ureg_dst_seen => {
                        if !*is_zero && *num < 255 {
                            insert_span(&mut udefs, *num, 1);
                        }
                        ureg_dst_seen = true;
                    }
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "syncs" => {
            let sw = if insn.modifiers.iter().any(|m| m == ".64") { 2 } else { 1 };
            let slot = dest_slot_before_mem(insn, true);
            for (i, o) in insn.operands.iter().enumerate() {
                match o {
                    Operand::Reg { num, .. } if Some(i) == slot => {
                        if *num < 255 {
                            insert_span(&mut rdefs, *num, sw);
                        }
                    }
                    Operand::UReg { num, is_zero, .. } if Some(i) == slot => {
                        if !*is_zero && *num < 255 {
                            insert_span(&mut udefs, *num, sw);
                        }
                    }
                    Operand::Reg { .. } | Operand::UReg { .. } => {
                        use_op_sm103a(o, &mut ruses, &mut uuses, sw, aw, ur_addr_wide);
                    }
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "ldsm" => {
            let lw = crate::scheduling_pass::ldsm_stsm_width(insn) as usize;
            def_op0_sm103a(insn, &mut rdefs, &mut udefs, lw);
            for o in insn.operands.iter().skip(1) {
                use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
            }
        }
        "stsm" => {
            let sw = crate::scheduling_pass::ldsm_stsm_width(insn) as usize;
            for o in &insn.operands {
                match o {
                    Operand::Reg { .. } => {
                        use_op_sm103a(o, &mut ruses, &mut uuses, sw, aw, ur_addr_wide)
                    }
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "mma" => {
            let has_mod = |m: &str| insn.modifiers.iter().any(|x| x == m);
            let is_hmma_1688 = op == "HMMA" && has_mod(".1688");
            let is_tf32 = has_mod(".TF32");
            let is_sp = has_mod(".SP");
            let is_f16_acc = matches!(op, "QMMA" | "OMMA") && has_mod(".F16") && !has_mod(".F32");
            let mut reg_ord = 0usize;
            for o in &insn.operands {
                match o {
                    Operand::Reg { num, .. } => {
                        let ord = reg_ord;
                        reg_ord += 1;
                        if *num == 255 {
                            continue;
                        }
                        let is_dest = ord == 0;
                        let bw = if ord >= 4 {
                            1
                        } else if op == "DMMA" {
                            match ord {
                                1 | 2 => 2,
                                _ => 4,
                            }
                        } else if matches!(op, "QMMA" | "OMMA") {
                            let dc_w = if is_f16_acc { 2 } else { 4 };
                            match ord {
                                0 | 3 => dc_w,
                                1 => 4,
                                2 => {
                                    if is_sp || has_mod(".168128") {
                                        4
                                    } else {
                                        2
                                    }
                                }
                                _ => 1,
                            }
                        } else if (op == "HMMA" && has_mod(".16816") && !is_sp && ord == 2)
                            || (is_hmma_1688 && ((is_tf32 && ord == 2) || (!is_tf32 && ord == 1)))
                        {
                            2
                        } else if is_hmma_1688 && !is_tf32 && ord == 2 {
                            1
                        } else {
                            4
                        };
                        if is_dest {
                            insert_span(&mut rdefs, *num, bw);
                        } else {
                            insert_span(&mut ruses, *num, bw);
                        }
                    }
                    Operand::UReg { num, is_zero, .. } if !*is_zero && *num < 255 => {
                        // Scalar metadata / scale-factor selector UR on QMMA.SF / OMMA.SF is width 1.
                        insert_span(&mut uuses, *num, 1);
                    }
                    _ => use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide),
                }
            }
        }
        "dest_only" => {
            def_op0_sm103a(insn, &mut rdefs, &mut udefs, 1);
            // R2UR is tagged dest_only in R0b operand_roles, yet reads its source R operand!
            // S2R/S2UR have SysReg at operand 1 which use_op_sm103a ignores.
            for o in insn.operands.iter().skip(1) {
                use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
            }
        }
        "cs2r" => {
            let pair = !insn.modifiers.iter().any(|m| m == ".32");
            def_op0_sm103a(insn, &mut rdefs, &mut udefs, if pair { 2 } else { 1 });
        }
        "none" => {}
        _ => {
            if has_any_reg_operand(insn) {
                for o in &insn.operands {
                    use_op_sm103a(o, &mut ruses, &mut uuses, 1, aw, ur_addr_wide);
                }
                merge_wide_uses(insn, &mut ruses, &mut uuses);
                return Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: false };
            }
        }
    }

    // Include 64-bit source high halves (`IADD.64`, `MOV.64`, `SEL.64`, `ISETP.*.U64`, `BRX`, `JMX`, `RET`, etc.)
    // and 64-bit address high halves.
    merge_wide_uses(insn, &mut ruses, &mut uuses);

    Sm103aRegXfer { rdefs, ruses, udefs, uuses, known: true }
}

/// Fast 256-bit fixed-point backward liveness solver (`[u64; 4]` bitsets -> `BTreeSet<u8>`),
/// mathematically identical to `pred_liveness::backward_liveness` for `u8` register/predicate IDs
/// while avoiding heap allocations per fixpoint iteration.
fn backward_liveness_bitset(
    succ: &[Vec<usize>],
    defs: &[BTreeSet<u8>],
    uses: &[BTreeSet<u8>],
) -> (Vec<BTreeSet<u8>>, Vec<BTreeSet<u8>>) {
    let n = succ.len();
    let to_bits = |s: &BTreeSet<u8>| -> [u64; 4] {
        let mut b = [0u64; 4];
        for &r in s {
            b[(r >> 6) as usize] |= 1u64 << (r & 63);
        }
        b
    };
    let from_bits = |b: [u64; 4]| -> BTreeSet<u8> {
        let mut s = BTreeSet::new();
        for (word_idx, &mut_w) in b.iter().enumerate() {
            let mut w = mut_w;
            while w != 0 {
                let tz = w.trailing_zeros() as u8;
                s.insert((word_idx as u8) * 64 + tz);
                w &= w - 1;
            }
        }
        s
    };

    let def_bits: Vec<[u64; 4]> = defs.iter().map(to_bits).collect();
    let use_bits: Vec<[u64; 4]> = uses.iter().map(to_bits).collect();
    let mut live_in = vec![[0u64; 4]; n];
    let mut live_out = vec![[0u64; 4]; n];

    let mut changed = true;
    while changed {
        changed = false;
        for i in (0..n).rev() {
            let mut out_b = [0u64; 4];
            for &s in &succ[i] {
                if s < n {
                    let sin = live_in[s];
                    out_b[0] |= sin[0];
                    out_b[1] |= sin[1];
                    out_b[2] |= sin[2];
                    out_b[3] |= sin[3];
                }
            }
            let db = def_bits[i];
            let ub = use_bits[i];
            let in_b = [
                ub[0] | (out_b[0] & !db[0]),
                ub[1] | (out_b[1] & !db[1]),
                ub[2] | (out_b[2] & !db[2]),
                ub[3] | (out_b[3] & !db[3]),
            ];
            if out_b != live_out[i] || in_b != live_in[i] {
                live_out[i] = out_b;
                live_in[i] = in_b;
                changed = true;
            }
        }
    }

    (
        live_in.into_iter().map(from_bits).collect(),
        live_out.into_iter().map(from_bits).collect(),
    )
}

/// Compute complete Blackwell liveness over `insns` using `table`'s own `operand_roles`
/// aux section (falling back to bundled `operand_roles` for loaded tables like `sm121a.json.gz`
/// that omit the section) and `cfg_flow::Cfg` control-flow edges.
pub fn liveness_sm103a(insns: &[Instruction], table: &IsaTable) -> Sm103aLiveness {
    let n = insns.len();
    let roles: TableRoles = table
        .aux_section("operand_roles")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .or_else(|| {
            if table.num_keys() > 0 {
                IsaTable::bundled_aux("operand_roles")
                    .and_then(|v| serde_json::from_value(v).ok())
            } else {
                None
            }
        })
        .unwrap_or_default();

    let cfg = build_cfg_with_reachable_self_loops(insns);

    let mut rdefs = Vec::with_capacity(n);
    let mut ruses = Vec::with_capacity(n);
    let mut udefs = Vec::with_capacity(n);
    let mut uuses = Vec::with_capacity(n);
    let mut pdefs = Vec::with_capacity(n);
    let mut puses = Vec::with_capacity(n);
    let mut updefs = Vec::with_capacity(n);
    let mut upuses = Vec::with_capacity(n);
    let mut known = Vec::with_capacity(n);
    let mut unknown_ops = Vec::new();

    for (i, ins) in insns.iter().enumerate() {
        let rx = reg_xfer_sm103a(ins, &roles);
        let px = pred_xfer(ins, XferMode::Strict);
        let ok = rx.known && px.known;
        if !ok {
            unknown_ops.push((i, ins.opcode_full.clone()));
        }
        rdefs.push(rx.rdefs);
        ruses.push(rx.ruses);
        udefs.push(rx.udefs);
        uuses.push(rx.uuses);
        pdefs.push(px.defs);
        puses.push(px.uses);
        updefs.push(px.udefs);
        upuses.push(px.uuses);
        known.push(ok);
    }

    let (rlive_in, rlive_out) = backward_liveness_bitset(&cfg.succ, &rdefs, &ruses);
    let (ulive_in, ulive_out) = backward_liveness_bitset(&cfg.succ, &udefs, &uuses);
    let (plive_in, plive_out) = backward_liveness_bitset(&cfg.succ, &pdefs, &puses);
    let (uplive_in, uplive_out) = backward_liveness_bitset(&cfg.succ, &updefs, &upuses);

    let plive = plive_in.into_iter().zip(plive_out).collect();
    let uplive = uplive_in.into_iter().zip(uplive_out).collect();

    Sm103aLiveness {
        target_sm: table.target_sm(),
        rdefs,
        ruses,
        udefs,
        uuses,
        rlive_in,
        rlive_out,
        ulive_in,
        ulive_out,
        plive,
        uplive,
        known,
        unknown_ops,
    }
}

// ---------------------------------------------------------------------------
// 4. Full sm_103a Assemble & Legalize Library Pipeline
// ---------------------------------------------------------------------------

/// Output of [`assemble_and_legalize`].
#[derive(Debug, Clone)]
pub struct LegalizedKernel {
    pub instructions: Vec<Instruction>,
    pub code_bytes: Vec<u8>,
    pub dep_report: Option<DepReport>,
    pub legality_report: Value,
    pub regcount: u32,
}

/// Compare candidate legality report against a baseline seed report using `legality::compare`.
pub fn verify_no_new_hazards(seed: &Value, candidate: &Value) -> Result<(), SfiError> {
    let diff = legality::compare(seed, candidate);
    if diff.is_clean() {
        return Ok(());
    }
    let mut details = Vec::new();
    if let Some(nc) = diff.not_comparable {
        details.push(format!("not comparable: {nc}"));
    }
    for f in diff.new {
        details.push(format!("new {}: {} ({})", f.list, f.key, f.text));
    }
    for f in diff.closer {
        details.push(format!(
            "closer {}: {} seed={:?} candidate={:?} ({})",
            f.list, f.key, f.seed, f.candidate, f.text
        ));
    }
    Err(SfiError::LegalityViolation {
        kind: "legality-diff".into(),
        details,
    })
}

/// Collect all vector registers (0..=254) touched across `insns`, including every
/// multi-register span (`LDTM.xN`, `STTM.xN`, `[Rn.64]`, 64-bit sources, atomics, MMA,
/// `FADD2`/`FMUL2`/`FFMA2`, `DFMA`/`DADD`/`DMUL`, `CS2R`, `IMAD.WIDE`, etc.).
fn collect_used_vector_regs(insns: &[Instruction], table: &IsaTable) -> BTreeSet<u8> {
    let live = liveness_sm103a(insns, table);
    let mut used = BTreeSet::new();
    for (i, ins) in insns.iter().enumerate() {
        used.extend(&live.rdefs[i]);
        used.extend(&live.ruses[i]);
        for (is_u, reg) in crate::sync_class::wide_address_uses(ins)
            .into_iter()
            .chain(crate::sync_class::wide_operand_uses(ins))
        {
            if !is_u && reg < 255 {
                used.insert(reg as u8);
            }
        }
        for op in &ins.operands {
            match op {
                Operand::Reg { num, .. } if *num < 255 => {
                    used.insert(*num);
                }
                Operand::Addr { base_reg: Some(b), .. }
                | Operand::Desc { base_reg: Some(b), .. }
                | Operand::ConstMem { base_reg: Some(b), .. }
                    if *b < 255 =>
                {
                    used.insert(*b);
                }
                _ => {}
            }
        }
    }
    used
}

/// Enforce `BUG-040/075`: on `sm_120` & `sm_103a` silicon, declared `regcount = N` leaves only
/// `R0..R(N-3)` usable (the last 2 registers `R(N-2)` and `R(N-1)` are the allocation-granule
/// shadow and fault with `CUDA_ERROR_ILLEGAL_INSTRUCTION`), unless the kernel reconfigures
/// registers at runtime via `USETMAXREG`.
pub fn check_regcount_shadow_hard(
    insns: &[Instruction],
    table: &IsaTable,
    regcount: u32,
) -> Result<(), SfiError> {
    let reconfigures = insns.iter().any(|i| i.opcode.starts_with("USETMAXREG"));
    if reconfigures {
        return Ok(());
    }
    let used = collect_used_vector_regs(insns, table);
    if used.is_empty() {
        return Ok(());
    }
    let usable_limit = regcount.saturating_sub(2);
    let shadowed: Vec<u8> = used
        .into_iter()
        .filter(|&r| (r as u32) >= usable_limit)
        .collect();
    if !shadowed.is_empty() {
        return Err(SfiError::RegcountShadowViolation {
            regcount,
            shadowed_regs: shadowed,
        });
    }
    Ok(())
}

/// Run the full env-free `sm_103a` assemble + legalize pipeline from Rust library code:
/// 1. Fail-closed `__raw__`/unsupported opcode gate (`cfg.fail_closed_on_raw`).
/// 2. Optional `scheduling_pass::schedule_with_config` + `reallocate_barriers_with_config`.
/// 3. `dep_stall::apply` against `cfg.dep_latency_sm103a` (bailing fail-closed on any
///    unresolved dependencies!).
/// 4. Static control-word reinjection + `encoder::encode_instruction`.
/// 5. `legality::report_with_config` asserting 0 new hazards on non-frozen instructions.
/// 6. Hard `BUG-040/075` regcount-2 shadow check (`cfg.check_regcount_shadow`).
pub fn assemble_and_legalize(
    insns: &[Instruction],
    table: &IsaTable,
    cfg: &PipelineConfig,
) -> Result<LegalizedKernel, SfiError> {
    let mut work = insns.to_vec();

    // Normalize contiguous 16-byte addresses if caller supplied unaddressed IR.
    if work.len() > 1 && work.iter().skip(1).all(|x| x.addr == 0) {
        for (i, ins) in work.iter_mut().enumerate() {
            ins.addr = (i * 16) as u32;
        }
    }

    // 1. Fail-closed pre-check on raw / unsupported instructions.
    if cfg.fail_closed_on_raw {
        for ins in &work {
            check_supported_instruction(ins)?;
        }
    }

    // Validate arch lock on dependency table if supplied (allowing consumer-Blackwell sm_121a
    // to share sm_120's dep table and datacenter sm_100a to share sm_103a's dep table).
    if let Some(dt) = &cfg.dep_latency_sm103a {
        let tsm = table.target_sm();
        let family_ok = dt.arch_matches(tsm)
            || (tsm == 121 && dt.arch_matches(120))
            || (tsm == 100 && dt.arch_matches(103));
        if !family_ok {
            return Err(SfiError::ConfigError(format!(
                "dep_latency table is for {} but ISA table targets SM{tsm}",
                dt.arch,
            )));
        }
    }

    let fully_frozen = work.iter().all(|x| x.hand_sched);

    // 2. Optional scheduling & barrier allocation (env-free, race-free).
    if cfg.run_scheduler && !fully_frozen {
        let sched_cfg = SchedPassConfig {
            sched2: cfg.enable_sched2,
            dep_legaliser_follows: cfg.dep_latency_sm103a.is_some(),
            sync_classes: cfg.enable_sync_classes,
        };
        scheduling_pass::schedule_with_config(&mut work, Some(table), sched_cfg);
        scheduling_pass::reallocate_barriers_with_config(&mut work, Some(table), cfg.enable_sync_classes);
        scheduling_pass::legalize_generated_sm120_controls(&mut work);
    }

    // 3. Dependency-latency legaliser (`dep_stall::apply`), fail-closed on unresolved deps.
    let barriers_only_table = DepLatTable::barriers_only(2);
    let active_dep_table: Option<&DepLatTable> = if let Some(dt) = cfg.dep_latency_sm103a.as_ref() {
        Some(dt)
    } else if cfg.enable_sched2 {
        Some(&barriers_only_table)
    } else {
        None
    };

    let dep_report = if let Some(dt) = active_dep_table {
        let scfg = crate::sched_config::SchedConfig {
            sync_classes: Some(cfg.enable_sync_classes),
            ..Default::default()
        };
        let rep = scheduling_pass::with_env_free_config(&scfg, || dep_stall::apply(&mut work, dt));
        if !rep.unresolved.is_empty() {
            let details: Vec<String> = rep
                .unresolved
                .iter()
                .map(|v| dep_stall::describe(&work, v))
                .collect();
            return Err(SfiError::UnresolvedDependencies {
                count: rep.unresolved.len(),
                details,
            });
        }
        scheduling_pass::legalize_generated_sm120_controls(&mut work);
        Some(rep)
    } else {
        None
    };

    // 3b. Enforce operand-hold distances (`sync_class::hold_operands`) and settle `.reuse`
    // flags (`sync_class::settle_reuse`) after `dep_stall::apply`, then re-legalize generated
    // control codes so Y+S00 / Y+S12..S15 can never survive.
    if !fully_frozen && cfg.enable_sync_classes {
        let scfg = crate::sched_config::SchedConfig {
            sync_classes: Some(true),
            ..Default::default()
        };
        scheduling_pass::with_env_free_config(&scfg, || {
            crate::sync_class::hold_operands(&mut work);
            crate::sync_class::settle_reuse(&mut work);
        });
        scheduling_pass::legalize_generated_sm120_controls(&mut work);
    }

    // 4. Encode every instruction (env-free) + static control-word reinjection.
    let mut code_bytes = Vec::with_capacity(work.len() * 16);
    for insn in &work {
        if insn.opcode == "__raw__" {
            let hex = insn
                .raw_text
                .trim()
                .strip_prefix("__raw__0x")
                .ok_or_else(|| SfiError::EncodeFailed {
                    offset: insn.addr,
                    opcode: "__raw__".into(),
                    reason: format!("malformed __raw__ text: {:?}", insn.raw_text),
                })?;
            let raw = u128::from_str_radix(hex, 16).map_err(|e| SfiError::EncodeFailed {
                offset: insn.addr,
                opcode: "__raw__".into(),
                reason: format!("invalid __raw__ hex: {e}"),
            })?;
            code_bytes.extend_from_slice(&raw.to_le_bytes());
            continue;
        }

        let mut code128 = scheduling_pass::with_env_free(|| {
            crate::encoder::check_register_grid_sm120(insn, table)?;
            crate::encoder::encode_instruction(insn, table)
        })
        .map_err(|e| SfiError::EncodeFailed {
            offset: insn.addr,
            opcode: insn.opcode_full.clone(),
            reason: format!("{e:#}"),
        })?;

        // Never overwrite hand-scheduled words (which already merge `insn.ctrl` and `!rsd[...]`
        // inside the encoder) or `BUG-103/105` vendor-constant UTC*MMA control words.
        let has_vendor_utc_ctrl =
            !insn.hand_sched && crate::ctrl_class::utc_mma_vendor_ctrl(insn).is_some();
        let reinject = !insn.hand_sched
            && !fully_frozen
            && !has_vendor_utc_ctrl
            && (scheduling_pass::is_static_sched_reinject(&insn.opcode)
                || cfg.enable_sync_classes
                || (insn.opcode == "DEPBAR" && insn.ctrl.stall >= 4));
        if reinject {
            let sched = crate::scheduling::encode_control_code(&insn.ctrl);
            code128 = crate::scheduling::inject_sched_into_code128(code128, sched);
        }

        code_bytes.extend_from_slice(&code128.to_le_bytes());
    }

    if !fully_frozen && !cfg.enable_sync_classes {
        scheduling_pass::apply_convergence_barriers(&mut code_bytes, &work);
    }

    // 5. Legality report (env-free, flow-graph enabled) and 0-new-hazards check on non-frozen insns.
    let fallback_report_table;
    let report_table: &DepLatTable = if let Some(dt) = cfg.dep_latency_sm103a.as_ref() {
        dt
    } else {
        let src = if matches!(table.target_sm(), 100 | 103) {
            SM103A_TABLE
        } else {
            SM120_TABLE
        };
        fallback_report_table = DepLatTable::from_json(src)
            .map_err(|e| SfiError::ConfigError(format!("failed to parse fallback dep table: {e}")))?;
        &fallback_report_table
    };

    let legality_report = legality::report_with_config(
        "vgpu_kernel",
        &work,
        Some(table),
        report_table,
        cfg.enable_sync_classes,
        true,
    );

    if !fully_frozen {
        let mut violations = Vec::new();
        let is_frozen = |idx: Option<u64>| -> bool {
            idx.and_then(|i| work.get(i as usize))
                .is_some_and(|ins| ins.hand_sched)
        };

        // Scoreboard RAW / WAR / recycle-stale / WAW / shfl-source involving any non-frozen instruction.
        if let Some(sb_findings) = legality_report["scoreboard"]["findings"].as_array() {
            for f in sb_findings {
                let kind = f["kind"].as_str().unwrap_or("");
                if matches!(
                    kind,
                    "raw" | "war" | "recycle-stale" | "waw" | "waw-shuffle-into-load" | "shfl-source"
                ) {
                    let at = f["at"].as_u64();
                    let other = f["other"].as_u64();
                    if !(is_frozen(at) && is_frozen(other)) {
                        violations.push(format!(
                            "scoreboard {kind} [{:?}]->[{:?}] {}",
                            other,
                            at,
                            f["register"].as_str().unwrap_or("?")
                        ));
                    }
                }
            }
        }

        // Flow-graph scoreboard RAW / WAR / recycle-stale involving any non-frozen instruction.
        if let Some(flow_findings) = legality_report["flow"]["findings"].as_array() {
            for f in flow_findings {
                let kind = f["kind"].as_str().unwrap_or("");
                if matches!(kind, "raw" | "war" | "recycle-stale") {
                    let at = f["at"].as_u64();
                    let other = f["other"].as_u64();
                    if !(is_frozen(at) && is_frozen(other)) {
                        violations.push(format!(
                            "flow {kind} [{:?}]->[{:?}] {}",
                            other,
                            at,
                            f["register"].as_str().unwrap_or("?")
                        ));
                    }
                }
            }
        }

        // Unwaited store-path pairs involving any non-frozen instruction.
        if let Some(sp_findings) = legality_report["store_paths"]["findings"].as_array() {
            for f in sp_findings {
                if f["class"].as_str() == Some("pair") {
                    let st = f["store"].as_u64();
                    let ov = f["overwriter"].as_u64();
                    if !(is_frozen(st) && is_frozen(ov)) {
                        violations.push(format!(
                            "store_paths pair [{:?}]->[{:?}] {}",
                            st,
                            ov,
                            f["register"].as_str().unwrap_or("?")
                        ));
                    }
                }
            }
        }

        // Fixed-latency / resource / barrier-arm violations involving any non-frozen instruction.
        if cfg.dep_latency_sm103a.is_some() {
            if let Some(dep_findings) = legality_report["dep"]["findings"].as_array() {
                for f in dep_findings {
                    let prod = f["producer"].as_u64();
                    let cons = f["consumer"].as_u64();
                    if !(is_frozen(prod) && is_frozen(cons)) {
                        violations.push(format!(
                            "dep {}: {}",
                            f["kind"].as_str().unwrap_or("?"),
                            f["text"].as_str().unwrap_or("?")
                        ));
                    }
                }
            }
        }

        if !violations.is_empty() {
            return Err(SfiError::LegalityViolation {
                kind: "post-legalize-hazards".into(),
                details: violations,
            });
        }
    }

    // 6. BUG-040/075 regcount-2 shadow check (HARD error).
    let used_regs = collect_used_vector_regs(&work, table);
    let max_reg = used_regs.iter().next_back().copied();
    let regcount = cfg
        .declared_regcount
        .unwrap_or_else(|| max_reg.map_or(16, |m| ((m as u32) + 3).min(255)));

    if cfg.check_regcount_shadow {
        check_regcount_shadow_hard(&work, table, regcount)?;
    }

    Ok(LegalizedKernel {
        instructions: work,
        code_bytes,
        dep_report,
        legality_report,
        regcount,
    })
}

// ---------------------------------------------------------------------------
// 5. Relocating Cubin Text Patcher (`patch_cubin_text`)
// ---------------------------------------------------------------------------

/// Specification for [`patch_cubin_text`].
#[derive(Debug, Clone)]
pub struct TextPatchSpec<'a> {
    /// Target kernel name (with or without leading `.text.`).
    pub kernel_name: &'a str,
    /// New 128-bit instruction bytes (non-empty, multiple of 16 bytes).
    pub new_code: &'a [u8],
    /// Mapping from original instruction byte offset -> new instruction byte offset for
    /// remapping positional `.nv.info.<K>` records.
    pub old_to_new_pc: &'a BTreeMap<u32, u32>,
    /// Additional newly inserted `EXIT` instruction byte offsets to record in
    /// `EIATTR_EXIT_INSTR_OFFSETS` (all `EXIT` opcodes in `new_code` are also auto-detected).
    pub extra_exit_offsets: &'a [u32],
    /// Optional new register count to write into `EIATTR_REGCOUNT` for this kernel.
    pub new_regcount: Option<u32>,
    /// Strip stale `.nv.capmerc.*` and `.nv.merc.*` sections (and `EIATTR_MERCURY_ISA_VERSION`)
    /// when rewriting `.text`.
    pub strip_capmerc: bool,
}

#[derive(Clone)]
struct RawSection {
    old_index: usize,
    name: String,
    hdr: [u8; 64],
    data: Vec<u8>,
}

impl RawSection {
    fn sh_type(&self) -> u32 {
        u32::from_le_bytes(self.hdr[4..8].try_into().unwrap())
    }
    fn sh_flags(&self) -> u64 {
        u64::from_le_bytes(self.hdr[8..16].try_into().unwrap())
    }
    fn sh_offset(&self) -> u64 {
        u64::from_le_bytes(self.hdr[24..32].try_into().unwrap())
    }
    fn set_sh_offset(&mut self, v: u64) {
        self.hdr[24..32].copy_from_slice(&v.to_le_bytes());
    }
    fn sh_size(&self) -> u64 {
        u64::from_le_bytes(self.hdr[32..40].try_into().unwrap())
    }
    fn set_sh_size(&mut self, v: u64) {
        self.hdr[32..40].copy_from_slice(&v.to_le_bytes());
    }
    fn sh_link(&self) -> u32 {
        u32::from_le_bytes(self.hdr[40..44].try_into().unwrap())
    }
    fn set_sh_link(&mut self, v: u32) {
        self.hdr[40..44].copy_from_slice(&v.to_le_bytes());
    }
    fn sh_info(&self) -> u32 {
        u32::from_le_bytes(self.hdr[44..48].try_into().unwrap())
    }
    fn set_sh_info(&mut self, v: u32) {
        self.hdr[44..48].copy_from_slice(&v.to_le_bytes());
    }
    fn sh_addralign(&self) -> u64 {
        u64::from_le_bytes(self.hdr[48..56].try_into().unwrap())
    }
    fn set_sh_addralign(&mut self, v: u64) {
        self.hdr[48..56].copy_from_slice(&v.to_le_bytes());
    }
    fn sh_entsize(&self) -> u64 {
        u64::from_le_bytes(self.hdr[56..64].try_into().unwrap())
    }
}

fn align_up(val: usize, align: usize) -> usize {
    if align <= 1 {
        val
    } else {
        let rem = val % align;
        if rem == 0 { val } else { val + (align - rem) }
    }
}

fn is_capmerc_or_merc_section(name: &str) -> bool {
    name.starts_with(".nv.capmerc") || name.starts_with(".nv.merc.") || name == ".nv.merc"
}

/// Remap positional `.nv.info.<K>` EIATTR records using `old_to_new_pc` and merge all
/// `EXIT` instruction offsets present in `new_code` + `extra_exit_offsets`.
/// Fails closed with `SfiError::ElfError` whenever any positional offset is absent from
/// `old_to_new_pc` or a record payload is malformed.
fn remap_kernel_nv_info(
    sec_name: &str,
    orig_bytes: &[u8],
    new_code: &[u8],
    old_to_new_pc: &BTreeMap<u32, u32>,
    extra_exit_offsets: &[u32],
    strip_capmerc: bool,
) -> Result<Vec<u8>, SfiError> {
    let mut parsed = NvInfoSection::parse(sec_name, orig_bytes)
        .map_err(|e| SfiError::ElfError(format!("parsing {sec_name}: {e:#}")))?;

    let remap_pc = |attr_name: &str, old: u32| -> Result<u32, SfiError> {
        old_to_new_pc.get(&old).copied().ok_or_else(|| {
            SfiError::ElfError(format!(
                "{sec_name}: {attr_name} offset 0x{old:x} is missing from old_to_new_pc"
            ))
        })
    };

    // Collect every EXIT instruction byte offset in `new_code` + caller-supplied extras.
    let mut all_exits: BTreeSet<u32> = BTreeSet::new();
    for (idx, chunk) in new_code.chunks_exact(16).enumerate() {
        let lo = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if (lo & 0xfff) == EXIT_OPCODE_LO12 {
            all_exits.insert((idx * 16) as u32);
        }
    }
    for &off in extra_exit_offsets {
        all_exits.insert(off);
    }

    let mut had_exit_record = false;
    let mut out_records = Vec::with_capacity(parsed.records.len() + 1);

    for mut rec in parsed.records.drain(..) {
        if strip_capmerc && rec.attr == 0x005f {
            // Strip EIATTR_MERCURY_ISA_VERSION alongside `.nv.capmerc.*`/`.nv.merc.*`.
            continue;
        }
        match rec.attr {
            // 0x1c: EIATTR_EXIT_INSTR_OFFSETS (stride 4B u32 offsets)
            0x001c => {
                if rec.data.len() % 4 != 0 {
                    return Err(SfiError::ElfError(format!(
                        "{sec_name}: malformed EIATTR_EXIT_INSTR_OFFSETS length {}",
                        rec.data.len()
                    )));
                }
                had_exit_record = true;
                let mut exits = all_exits.clone();
                for chunk in rec.data.chunks_exact(4) {
                    let old_off = u32::from_le_bytes(chunk.try_into().unwrap());
                    let new_off = remap_pc("EIATTR_EXIT_INSTR_OFFSETS", old_off)?;
                    let off_usize = new_off as usize;
                    if off_usize + 4 <= new_code.len() {
                        let lo = u32::from_le_bytes(new_code[off_usize..off_usize + 4].try_into().unwrap());
                        if (lo & 0xfff) == EXIT_OPCODE_LO12 {
                            exits.insert(new_off);
                        }
                    }
                }
                let mut data = Vec::with_capacity(exits.len() * 4);
                for off in exits {
                    data.extend_from_slice(&off.to_le_bytes());
                }
                rec.fmt = EiFmt::SVal;
                rec.data = data;
                out_records.push(rec);
            }
            // 0x1d S2RCTAID_INSTR_OFFSETS, 0x28 COOP_GROUP_INSTR_OFFSETS,
            // 0x31 INT_WARP_WIDE_INSTR_OFFSETS: stride 4B u32 offsets
            0x001d | 0x0028 | 0x0031 => {
                let attr_name = match rec.attr {
                    0x001d => "EIATTR_S2RCTAID_INSTR_OFFSETS",
                    0x0028 => "EIATTR_COOP_GROUP_INSTR_OFFSETS",
                    _ => "EIATTR_INT_WARP_WIDE_INSTR_OFFSETS",
                };
                if rec.data.len() % 4 != 0 {
                    return Err(SfiError::ElfError(format!(
                        "{sec_name}: malformed {attr_name} length {}",
                        rec.data.len()
                    )));
                }
                let mut data = Vec::with_capacity(rec.data.len());
                for chunk in rec.data.chunks_exact(4) {
                    let old_off = u32::from_le_bytes(chunk.try_into().unwrap());
                    let new_off = remap_pc(attr_name, old_off)?;
                    data.extend_from_slice(&new_off.to_le_bytes());
                }
                rec.data = data;
                out_records.push(rec);
            }
            // 0x34 EIATTR_INDIRECT_BRANCH_TARGETS:
            // repeating blocks of [u32 branch_off, u32 reserved, u32 count, u32 targets[count]]
            0x0034 => {
                let mut data = Vec::with_capacity(rec.data.len());
                let mut pos = 0usize;
                while pos < rec.data.len() {
                    if pos + 12 > rec.data.len() {
                        return Err(SfiError::ElfError(format!(
                            "{sec_name}: truncated EIATTR_INDIRECT_BRANCH_TARGETS header at byte {pos}"
                        )));
                    }
                    let branch_off = u32::from_le_bytes(rec.data[pos..pos + 4].try_into().unwrap());
                    let reserved = u32::from_le_bytes(rec.data[pos + 4..pos + 8].try_into().unwrap());
                    let count = u32::from_le_bytes(rec.data[pos + 8..pos + 12].try_into().unwrap()) as usize;
                    let block_end = pos
                        .checked_add(12)
                        .and_then(|p| p.checked_add(count.checked_mul(4)?))
                        .ok_or_else(|| {
                            SfiError::ElfError(format!(
                                "{sec_name}: overflow in EIATTR_INDIRECT_BRANCH_TARGETS count {count}"
                            ))
                        })?;
                    if block_end > rec.data.len() {
                        return Err(SfiError::ElfError(format!(
                            "{sec_name}: truncated EIATTR_INDIRECT_BRANCH_TARGETS targets (need {block_end}, have {})",
                            rec.data.len()
                        )));
                    }
                    let new_branch = remap_pc("EIATTR_INDIRECT_BRANCH_TARGETS(branch)", branch_off)?;
                    data.extend_from_slice(&new_branch.to_le_bytes());
                    data.extend_from_slice(&reserved.to_le_bytes());
                    data.extend_from_slice(&(count as u32).to_le_bytes());
                    for j in 0..count {
                        let tpos = pos + 12 + j * 4;
                        let old_tgt = u32::from_le_bytes(rec.data[tpos..tpos + 4].try_into().unwrap());
                        let new_tgt = remap_pc("EIATTR_INDIRECT_BRANCH_TARGETS(target)", old_tgt)?;
                        data.extend_from_slice(&new_tgt.to_le_bytes());
                    }
                    pos = block_end;
                }
                rec.data = data;
                out_records.push(rec);
            }
            // 0x39 EIATTR_MBARRIER_INSTR_OFFSETS: 16-byte entries where first u32 is byte offset.
            0x0039 => {
                if rec.data.len() % 16 != 0 {
                    return Err(SfiError::ElfError(format!(
                        "{sec_name}: malformed EIATTR_MBARRIER_INSTR_OFFSETS length {}",
                        rec.data.len()
                    )));
                }
                let mut data = rec.data.clone();
                let mut pos = 0usize;
                while pos + 16 <= data.len() {
                    let old_off = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                    let new_off = remap_pc("EIATTR_MBARRIER_INSTR_OFFSETS", old_off)?;
                    data[pos..pos + 4].copy_from_slice(&new_off.to_le_bytes());
                    pos += 16;
                }
                rec.data = data;
                out_records.push(rec);
            }
            _ => out_records.push(rec),
        }
    }

    if !had_exit_record && !all_exits.is_empty() {
        let mut data = Vec::with_capacity(all_exits.len() * 4);
        for off in all_exits {
            data.extend_from_slice(&off.to_le_bytes());
        }
        out_records.push(EiRecord {
            attr: 0x001c,
            fmt: EiFmt::SVal,
            data,
        });
    }

    let rebuilt = NvInfoSection {
        name: sec_name.to_string(),
        records: out_records,
    };
    Ok(rebuilt.to_bytes())
}

/// Strip `EIATTR_MERCURY_ISA_VERSION (0x005f)` from any `.nv.info` / `.nv.info.*` section.
fn strip_mercury_isa_attr(sec_name: &str, data: &[u8]) -> Result<Vec<u8>, SfiError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut parsed = NvInfoSection::parse(sec_name, data)
        .map_err(|e| SfiError::ElfError(format!("parsing {sec_name}: {e:#}")))?;
    parsed.records.retain(|r| r.attr != 0x005f);
    Ok(parsed.to_bytes())
}

/// Update `EIATTR_REGCOUNT` (`0x2f`) inside `.nv.info` (or `.nv.info.<K>`) for the matching
/// entry `STT_FUNC` symbol(s).
fn patch_regcount_in_nv_info_data(
    sec_name: &str,
    data: &[u8],
    target_sym_indices: &BTreeSet<u32>,
    new_regcount: u32,
) -> Result<(Vec<u8>, bool), SfiError> {
    let mut parsed = NvInfoSection::parse(sec_name, data)
        .map_err(|e| SfiError::ElfError(format!("parsing {sec_name}: {e:#}")))?;
    let mut updated = false;
    for rec in &mut parsed.records {
        if rec.attr == 0x002f && rec.data.len() >= 8 {
            let sym_idx = u32::from_le_bytes(rec.data[0..4].try_into().unwrap());
            if target_sym_indices.contains(&sym_idx) {
                rec.data[4..8].copy_from_slice(&new_regcount.to_le_bytes());
                updated = true;
            }
        }
    }
    Ok((parsed.to_bytes(), updated))
}

/// Patch `.debug_frame` DWARF64/DWARF32 FDE `addr_range` entries strictly identified by
/// `.rela.debug_frame` relocation offsets (`init_loc_offsets`). When no `.rela.debug_frame`
/// section exists in a single-kernel cubin, falls back only if there is a single FDE.
fn patch_debug_frame_fde(
    data: &mut [u8],
    rela_init_loc_offsets: Option<&BTreeSet<usize>>,
    single_kernel_cubin: bool,
    new_text_size: usize,
) {
    let mut fde_ranges: Vec<(usize, usize, bool)> = Vec::new(); // (init_loc_off, range_off, is_64)
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        let marker = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        if marker == 0xFFFF_FFFF {
            // DWARF64: [0xffffffff:4][length:8][cie_id:8][init_loc:8][addr_range:8]
            if pos + 20 > data.len() {
                break;
            }
            let length = u64::from_le_bytes(data[pos + 4..pos + 12].try_into().unwrap()) as usize;
            let cie_id = u64::from_le_bytes(data[pos + 12..pos + 20].try_into().unwrap());
            if cie_id != u64::MAX && pos + 36 <= data.len() {
                fde_ranges.push((pos + 20, pos + 28, true));
            }
            match pos.checked_add(12).and_then(|p| p.checked_add(length)) {
                Some(next) if next > pos && next <= data.len() => pos = next,
                _ => break,
            }
        } else if marker > 0 {
            // DWARF32: [length:4][cie_id:4][init_loc:8][addr_range:8] (64-bit CUDA addr)
            if pos + 8 > data.len() {
                break;
            }
            let length = marker as usize;
            let cie_id = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap());
            if cie_id != u32::MAX && pos + 24 <= data.len() {
                fde_ranges.push((pos + 8, pos + 16, true));
            }
            match pos.checked_add(4).and_then(|p| p.checked_add(length)) {
                Some(next) if next > pos && next <= data.len() => pos = next,
                _ => break,
            }
        } else {
            break;
        }
    }

    match rela_init_loc_offsets {
        Some(targets) => {
            for (init_loc_off, range_off, is_64) in fde_ranges {
                if targets.contains(&init_loc_off) && is_64 && range_off + 8 <= data.len() {
                    data[range_off..range_off + 8]
                        .copy_from_slice(&(new_text_size as u64).to_le_bytes());
                }
            }
        }
        None if single_kernel_cubin && fde_ranges.len() == 1 => {
            let (_init_loc_off, range_off, is_64) = fde_ranges[0];
            if is_64 && range_off + 8 <= data.len() {
                data[range_off..range_off + 8]
                    .copy_from_slice(&(new_text_size as u64).to_le_bytes());
            }
        }
        None => {}
    }
}

/// Relocating cubin `.text.<K>` patcher.
///
/// Handles both same-length AND growing `.text.<K>` sections while preserving every section's
/// `sh_addralign` (`>= 128` for `.text.*`), updating `sh_size`/`sh_offset`, program headers
/// (`PT_PHDR` & `PT_LOAD`), matching kernel symbol `st_size`, `.debug_frame` FDE ranges,
/// `EIATTR_REGCOUNT`, and remapping all positional `.nv.info.<K>` byte-offset records
/// (`0x1c`, `0x1d`, `0x28`, `0x31`, `0x34`, `0x39`) via `old_to_new_pc` (plus adding any newly
/// inserted `EXIT` offsets). Optionally strips stale `.nv.capmerc.*` / `.nv.merc.*` sections.
pub fn patch_cubin_text(cubin_bytes: &[u8], spec: &TextPatchSpec<'_>) -> Result<Vec<u8>, SfiError> {
    if cubin_bytes.len() < 64 || &cubin_bytes[..4] != b"\x7fELF" {
        return Err(SfiError::ElfError("input is not a valid ELF64 cubin".into()));
    }
    if spec.new_code.is_empty() || !spec.new_code.len().is_multiple_of(16) {
        return Err(SfiError::ElfError(format!(
            "new_code length {} must be a non-empty multiple of 16 bytes",
            spec.new_code.len()
        )));
    }
    if let Some(rc) = spec.new_regcount {
        if rc > 255 {
            return Err(SfiError::ElfError(format!(
                "new_regcount {rc} exceeds architectural maximum 255"
            )));
        }
    }

    let e_phoff = u64::from_le_bytes(cubin_bytes[0x20..0x28].try_into().unwrap()) as usize;
    let e_shoff = u64::from_le_bytes(cubin_bytes[0x28..0x30].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes(cubin_bytes[0x36..0x38].try_into().unwrap()) as usize;
    let e_phnum = u16::from_le_bytes(cubin_bytes[0x38..0x3A].try_into().unwrap()) as usize;
    let e_shentsize = u16::from_le_bytes(cubin_bytes[0x3A..0x3C].try_into().unwrap()) as usize;
    let e_shnum = u16::from_le_bytes(cubin_bytes[0x3C..0x3E].try_into().unwrap()) as usize;
    let e_shstrndx = u16::from_le_bytes(cubin_bytes[0x3E..0x40].try_into().unwrap()) as usize;

    if e_shentsize != 64 || (e_phnum > 0 && e_phentsize != 56) {
        return Err(SfiError::ElfError(format!(
            "unexpected ELF64 entry sizes: shentsize={e_shentsize}, phentsize={e_phentsize}"
        )));
    }
    if e_shoff + e_shnum * 64 > cubin_bytes.len() || e_shstrndx >= e_shnum {
        return Err(SfiError::ElfError("section header table out of bounds".into()));
    }

    // Read .shstrtab to decode section names.
    let shstr_hdr = e_shoff + e_shstrndx * 64;
    let shstr_off = u64::from_le_bytes(cubin_bytes[shstr_hdr + 24..shstr_hdr + 32].try_into().unwrap()) as usize;
    let shstr_sz = u64::from_le_bytes(cubin_bytes[shstr_hdr + 32..shstr_hdr + 40].try_into().unwrap()) as usize;
    if shstr_off + shstr_sz > cubin_bytes.len() {
        return Err(SfiError::ElfError(".shstrtab out of bounds".into()));
    }
    let shstr = &cubin_bytes[shstr_off..shstr_off + shstr_sz];

    let read_name = |off: usize| -> String {
        if off >= shstr.len() {
            return String::new();
        }
        let end = shstr[off..].iter().position(|&b| b == 0).unwrap_or(shstr.len() - off);
        String::from_utf8_lossy(&shstr[off..off + end]).into_owned()
    };

    // Parse all section headers and payloads.
    let mut sections: Vec<RawSection> = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let off = e_shoff + i * 64;
        let mut hdr = [0u8; 64];
        hdr.copy_from_slice(&cubin_bytes[off..off + 64]);
        let name_off = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        let name = read_name(name_off);
        let sh_type = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let sh_offset = u64::from_le_bytes(hdr[24..32].try_into().unwrap()) as usize;
        let sh_size = u64::from_le_bytes(hdr[32..40].try_into().unwrap()) as usize;
        let data = if sh_type == elf::SHT_NULL || sh_type == elf::SHT_NOBITS || sh_size == 0 {
            Vec::new()
        } else {
            if sh_offset + sh_size > cubin_bytes.len() {
                return Err(SfiError::ElfError(format!(
                    "section `{name}` [{sh_offset:#x}..{:#x}] extends past EOF ({})",
                    sh_offset + sh_size,
                    cubin_bytes.len()
                )));
            }
            cubin_bytes[sh_offset..sh_offset + sh_size].to_vec()
        };
        sections.push(RawSection { old_index: i, name, hdr, data });
    }

    // Snapshot original section spans (by old_index) BEFORE any size mutations,
    // so PHDR -> section association and layout ordering match the original ELF exactly.
    let old_spans: Vec<(u64, u64, u32, u64)> = sections
        .iter()
        .map(|s| (s.sh_offset(), s.sh_size(), s.sh_type(), s.sh_flags()))
        .collect();

    // Locate target `.text.<K>` section.
    let target_kernel = spec.kernel_name.strip_prefix(".text.").unwrap_or(spec.kernel_name);
    let target_text_name = format!(".text.{target_kernel}");
    let target_old_idx = sections
        .iter()
        .position(|s| {
            s.sh_type() == elf::SHT_PROGBITS
                && (s.name == target_text_name || (spec.kernel_name == ".text" && s.name == ".text"))
        })
        .ok_or_else(|| SfiError::ElfError(format!("target code section `{target_text_name}` not found")))?;

    let old_text_size = sections[target_old_idx].sh_size() as usize;
    let text_align = (sections[target_old_idx].sh_addralign() as usize).max(128);

    // Prepare new `.text.<K>` bytes: same-size stays exact; growing pads to 128B alignment with NOP.
    let mut padded_code = spec.new_code.to_vec();
    let new_text_size = if padded_code.len() == old_text_size {
        old_text_size
    } else {
        let aligned = align_up(padded_code.len(), text_align);
        while padded_code.len() + 16 <= aligned {
            padded_code.extend_from_slice(&BLACKWELL_NOP_LE);
        }
        padded_code.resize(aligned, 0);
        aligned
    };

    // Fail closed if code shifts while an unrelocated `.nv.constant2.<K>` jump-table section exists.
    let code_shifted =
        old_text_size != new_text_size || spec.old_to_new_pc.iter().any(|(k, v)| k != v);
    let target_const2_name = format!(".nv.constant2.{target_kernel}");
    if code_shifted
        && sections
            .iter()
            .any(|s| s.name == target_const2_name && s.sh_size() > 0)
    {
        return Err(SfiError::ElfError(format!(
            "cannot shift `{target_text_name}` while unrelocated jump-table section `{target_const2_name}` is present"
        )));
    }

    // Collect the matching entry `STT_FUNC` symbol (`st_value == 0` and matching `target_kernel`
    // name) in `.symtab` for `st_size` & `EIATTR_REGCOUNT` updates, plus `STT_SECTION` symbol
    // indices for `.rela.debug_frame` FDE resolution.
    let mut kernel_sym_indices: BTreeSet<u32> = BTreeSet::new();
    let mut text_section_sym_indices: BTreeSet<u32> = BTreeSet::new();
    let symtab_idx = sections
        .iter()
        .position(|s| s.sh_type() == elf::SHT_SYMTAB && s.name == ".symtab");
    if let Some(st_i) = symtab_idx {
        let strtab_idx = sections[st_i].sh_link() as usize;
        let strtab_bytes: Vec<u8> = sections
            .get(strtab_idx)
            .map(|s| s.data.clone())
            .unwrap_or_default();
        let sym_name_of = |st_name: usize| -> String {
            let Some(tail) = strtab_bytes.get(st_name..) else {
                return String::new();
            };
            let len = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            String::from_utf8_lossy(&tail[..len]).into_owned()
        };
        let sec = &mut sections[st_i];
        let entsize = sec.sh_entsize().max(24) as usize;
        for (sym_i, sym) in sec.data.chunks_exact_mut(entsize).enumerate() {
            let st_name = u32::from_le_bytes(sym[0..4].try_into().unwrap()) as usize;
            let st_info = sym[4];
            let st_shndx = u16::from_le_bytes(sym[6..8].try_into().unwrap()) as usize;
            let st_value = u64::from_le_bytes(sym[8..16].try_into().unwrap());
            let st_type = st_info & 0x0f;
            if st_shndx != target_old_idx {
                continue;
            }
            if st_type == elf::STT_SECTION {
                text_section_sym_indices.insert(sym_i as u32);
            } else if st_type == elf::STT_FUNC
                && st_value == 0
                && sym_name_of(st_name) == target_kernel
            {
                sym[16..24].copy_from_slice(&(new_text_size as u64).to_le_bytes());
                kernel_sym_indices.insert(sym_i as u32);
            }
        }
    }

    // Resolve target `.debug_frame` FDE initial_location offsets via `.rela.debug_frame`.
    let debug_frame_old_idx = sections.iter().position(|s| s.name == ".debug_frame");
    let rela_debug_frame_offsets: Option<BTreeSet<usize>> = debug_frame_old_idx.and_then(|df_idx| {
        let rela_sec = sections.iter().find(|s| {
            s.sh_type() == elf::SHT_RELA
                && (s.sh_info() as usize == df_idx || s.name == ".rela.debug_frame")
        })?;
        let mut offsets = BTreeSet::new();
        for chunk in rela_sec.data.chunks_exact(24) {
            let r_offset = u64::from_le_bytes(chunk[0..8].try_into().unwrap()) as usize;
            let r_info = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            let r_addend = i64::from_le_bytes(chunk[16..24].try_into().unwrap());
            let r_sym = (r_info >> 32) as u32;
            if kernel_sym_indices.contains(&r_sym)
                || (text_section_sym_indices.contains(&r_sym) && r_addend == 0)
            {
                offsets.insert(r_offset);
            }
        }
        Some(offsets)
    });
    let num_text_sections = sections
        .iter()
        .filter(|s| {
            s.sh_type() == elf::SHT_PROGBITS
                && (s.name == ".text" || s.name.starts_with(".text."))
                && s.sh_size() > 0
        })
        .count();

    // Update target `.text.<K>` data and size/alignment.
    sections[target_old_idx].data = padded_code;
    sections[target_old_idx].set_sh_size(new_text_size as u64);
    sections[target_old_idx].set_sh_addralign(text_align as u64);

    // Remap `.nv.info.<K>` positional records + EXIT offsets, strip 0x005f from ALL `.nv.info*`
    // when `strip_capmerc = true`, update EIATTR_REGCOUNT, and patch target `.debug_frame` FDE.
    let target_nv_info_name = format!(".nv.info.{target_kernel}");
    let mut regcount_patched = false;
    for sec in &mut sections {
        if sec.name == target_nv_info_name {
            let mut updated = remap_kernel_nv_info(
                &sec.name,
                &sec.data,
                spec.new_code,
                spec.old_to_new_pc,
                spec.extra_exit_offsets,
                spec.strip_capmerc,
            )?;
            if let Some(rc) = spec.new_regcount {
                let (d, hit) =
                    patch_regcount_in_nv_info_data(&sec.name, &updated, &kernel_sym_indices, rc)?;
                updated = d;
                regcount_patched |= hit;
            }
            sec.set_sh_size(updated.len() as u64);
            sec.data = updated;
        } else if sec.name == ".nv.info" {
            let mut cur = sec.data.clone();
            if spec.strip_capmerc {
                cur = strip_mercury_isa_attr(&sec.name, &cur)?;
            }
            if let Some(rc) = spec.new_regcount {
                let (d, hit) =
                    patch_regcount_in_nv_info_data(&sec.name, &cur, &kernel_sym_indices, rc)?;
                cur = d;
                regcount_patched |= hit;
            }
            sec.set_sh_size(cur.len() as u64);
            sec.data = cur;
        } else if spec.strip_capmerc
            && sec.name.starts_with(".nv.info.")
            && !sec.name.contains("merc")
        {
            let stripped = strip_mercury_isa_attr(&sec.name, &sec.data)?;
            sec.set_sh_size(stripped.len() as u64);
            sec.data = stripped;
        } else if sec.name == ".debug_frame" && old_text_size != new_text_size {
            patch_debug_frame_fde(
                &mut sec.data,
                rela_debug_frame_offsets.as_ref(),
                num_text_sections == 1,
                new_text_size,
            );
        }
    }

    if let Some(rc) = spec.new_regcount {
        if !regcount_patched && !kernel_sym_indices.is_empty() {
            // If `.nv.info` existed without a REGCOUNT record for this symbol, append one.
            if let Some(global_info) = sections.iter_mut().find(|s| s.name == ".nv.info") {
                let mut parsed = NvInfoSection::parse(".nv.info", &global_info.data)
                    .map_err(|e| SfiError::ElfError(format!("parsing .nv.info: {e:#}")))?;
                if let Some(&sym_idx) = kernel_sym_indices.iter().next() {
                    let mut payload = Vec::with_capacity(8);
                    payload.extend_from_slice(&sym_idx.to_le_bytes());
                    payload.extend_from_slice(&rc.to_le_bytes());
                    parsed.records.push(EiRecord {
                        attr: 0x002f,
                        fmt: EiFmt::SVal,
                        data: payload,
                    });
                    let bytes = parsed.to_bytes();
                    global_info.set_sh_size(bytes.len() as u64);
                    global_info.data = bytes;
                }
            }
        }
    }

    // Parse original Program Headers before re-layout.
    let mut phdrs: Vec<[u8; 56]> = Vec::with_capacity(e_phnum);
    if e_phnum > 0 {
        if e_phoff + e_phnum * 56 > cubin_bytes.len() {
            return Err(SfiError::ElfError("program header table out of bounds".into()));
        }
        for p in 0..e_phnum {
            let mut ph = [0u8; 56];
            let pos = e_phoff + p * 56;
            ph.copy_from_slice(&cubin_bytes[pos..pos + 56]);
            phdrs.push(ph);
        }
    }

    // Filter out `.nv.capmerc.*` / `.nv.merc.*` if `strip_capmerc` is requested, and build
    // `old_index -> new_index` mapping.
    let mut kept: Vec<RawSection> = Vec::with_capacity(sections.len());
    let mut old_to_new_sec: HashMap<usize, usize> = HashMap::new();
    for s in sections {
        if s.old_index != 0 && spec.strip_capmerc && is_capmerc_or_merc_section(&s.name) {
            continue;
        }
        let new_idx = kept.len();
        old_to_new_sec.insert(s.old_index, new_idx);
        kept.push(s);
    }

    let new_shstrndx = *old_to_new_sec
        .get(&e_shstrndx)
        .ok_or_else(|| SfiError::ElfError(".shstrtab was unexpectedly dropped".into()))?;

    // Remap all ELF section indices inside surviving section headers and `.symtab`.
    const SHF_INFO_LINK: u64 = 0x40;
    const SHN_LORESERVE: u16 = 0xff00;

    for sec in &mut kept {
        if sec.old_index == 0 {
            continue;
        }
        let link = sec.sh_link() as usize;
        if link != 0 {
            let new_link = old_to_new_sec.get(&link).copied().unwrap_or(0) as u32;
            sec.set_sh_link(new_link);
        }
        let sh_type = sec.sh_type();
        let sh_flags = sec.sh_flags();
        if (sh_flags & SHF_INFO_LINK) != 0 || sh_type == elf::SHT_REL || sh_type == elf::SHT_RELA {
            let info = sec.sh_info() as usize;
            if info != 0 {
                let new_info = old_to_new_sec.get(&info).copied().unwrap_or(0) as u32;
                sec.set_sh_info(new_info);
            }
        }
        if sh_type == elf::SHT_SYMTAB {
            let entsize = sec.sh_entsize().max(24) as usize;
            for sym in sec.data.chunks_exact_mut(entsize) {
                let st_shndx = u16::from_le_bytes(sym[6..8].try_into().unwrap());
                if st_shndx != 0 && st_shndx < SHN_LORESERVE {
                    let mapped = old_to_new_sec
                        .get(&(st_shndx as usize))
                        .copied()
                        .unwrap_or(0) as u16;
                    sym[6..8].copy_from_slice(&mapped.to_le_bytes());
                }
            }
        }
    }

    // Re-layout surviving sections in ascending original file-offset order, honoring every
    // section's `sh_addralign` (with >= 128B enforced for `.text` / `.text.*`).
    let mut layout_order: Vec<usize> = (1..kept.len()).collect();
    layout_order.sort_by_key(|&new_i| {
        let old_i = kept[new_i].old_index;
        let is_nobits = kept[new_i].sh_type() == elf::SHT_NOBITS;
        (old_spans[old_i].0, is_nobits as u8, new_i)
    });

    let mut out = Vec::with_capacity(cubin_bytes.len() + new_text_size);
    // Reserve 64-byte ELF header (patched at end).
    out.extend_from_slice(&cubin_bytes[..64]);

    let mut new_spans: HashMap<usize, (u64, u64)> = HashMap::new(); // old_index -> (new_off, new_size)
    for &new_i in &layout_order {
        let sh_type = kept[new_i].sh_type();
        let is_text = kept[new_i].name == ".text" || kept[new_i].name.starts_with(".text.");
        let align = {
            let raw = kept[new_i].sh_addralign() as usize;
            let a = if raw == 0 { 1 } else { raw };
            if is_text { a.max(128) } else { a }
        };
        if is_text {
            kept[new_i].set_sh_addralign(align as u64);
        }

        if sh_type == elf::SHT_NOBITS {
            // NOBITS occupies 0 file bytes; place its sh_offset at current cursor aligned.
            let pos = align_up(out.len(), align);
            kept[new_i].set_sh_offset(pos as u64);
            new_spans.insert(kept[new_i].old_index, (pos as u64, kept[new_i].sh_size()));
        } else {
            let pos = align_up(out.len(), align);
            out.resize(pos, 0);
            kept[new_i].set_sh_offset(pos as u64);
            let sz = kept[new_i].data.len() as u64;
            kept[new_i].set_sh_size(sz);
            out.extend_from_slice(&kept[new_i].data);
            new_spans.insert(kept[new_i].old_index, (pos as u64, sz));
        }
    }

    // Place Section Header Table aligned to 8 bytes.
    let new_shoff = align_up(out.len(), 8);
    out.resize(new_shoff, 0);
    for sec in &kept {
        out.extend_from_slice(&sec.hdr);
    }

    // Update Program Headers and place Program Header Table aligned to 8 bytes.
    let new_phoff = if phdrs.is_empty() {
        0usize
    } else {
        let p = align_up(out.len(), 8);
        out.resize(p, 0);
        p
    };

    let old_phdr_bytes = (e_phnum * 56) as u64;
    let new_phdr_bytes = (phdrs.len() * 56) as u64;

    for ph in &mut phdrs {
        let p_type = u32::from_le_bytes(ph[0..4].try_into().unwrap());
        let old_p_off = u64::from_le_bytes(ph[8..16].try_into().unwrap());
        let old_p_filesz = u64::from_le_bytes(ph[32..40].try_into().unwrap());
        let old_p_memsz = u64::from_le_bytes(ph[40..48].try_into().unwrap());

        if p_type == elf::PT_PHDR {
            ph[8..16].copy_from_slice(&(new_phoff as u64).to_le_bytes());
            ph[32..40].copy_from_slice(&new_phdr_bytes.to_le_bytes());
            ph[40..48].copy_from_slice(&new_phdr_bytes.to_le_bytes());
            continue;
        }

        // PHDR-mirror PT_LOAD (NVIDIA cubin convention: LOAD covering the PHDR table itself).
        if p_type == elf::PT_LOAD
            && e_phoff > 0
            && old_p_off == e_phoff as u64
            && old_p_filesz == old_phdr_bytes
        {
            ph[8..16].copy_from_slice(&(new_phoff as u64).to_le_bytes());
            ph[32..40].copy_from_slice(&new_phdr_bytes.to_le_bytes());
            ph[40..48].copy_from_slice(&new_phdr_bytes.to_le_bytes());
            continue;
        }

        if p_type == elf::PT_LOAD {
            let mem_extra = old_p_memsz.saturating_sub(old_p_filesz);
            if old_p_filesz == 0 && old_p_memsz > 0 {
                // Pure NOBITS LOAD segment (e.g. `.nv.shared.reserved.0`).
                if let Some((new_off, _)) = old_spans
                    .iter()
                    .enumerate()
                    .skip(1)
                    .find(|(_, &(o, sz, ty, flg))| {
                        ty == elf::SHT_NOBITS
                            && (flg & (elf::SHF_ALLOC as u64)) != 0
                            && o == old_p_off
                            && sz > 0
                    })
                    .and_then(|(old_i, _)| new_spans.get(&old_i).copied())
                {
                    ph[8..16].copy_from_slice(&new_off.to_le_bytes());
                }
            } else if old_p_filesz > 0 {
                let seg_end = old_p_off.saturating_add(old_p_filesz);
                let mut min_start = u64::MAX;
                let mut max_end = 0u64;
                // Match ALL surviving file-backed sections within [old_p_off, old_p_off + old_p_filesz),
                // including non-SHF_ALLOC NOTE / PROGBITS / CUDA_INFO sections.
                for (old_i, &(o, sz, ty, _flg)) in old_spans.iter().enumerate().skip(1) {
                    if ty == elf::SHT_NOBITS || ty == elf::SHT_NULL || sz == 0 {
                        continue;
                    }
                    if o >= old_p_off && o.saturating_add(sz) <= seg_end {
                        if let Some(&(no, nsz)) = new_spans.get(&old_i) {
                            min_start = min_start.min(no);
                            max_end = max_end.max(no.saturating_add(nsz));
                        }
                    }
                }
                if min_start != u64::MAX && max_end >= min_start {
                    let new_filesz = max_end - min_start;
                    let new_memsz = new_filesz.saturating_add(mem_extra);
                    ph[8..16].copy_from_slice(&min_start.to_le_bytes());
                    ph[32..40].copy_from_slice(&new_filesz.to_le_bytes());
                    ph[40..48].copy_from_slice(&new_memsz.to_le_bytes());
                }
            }
        }
    }

    for ph in &phdrs {
        out.extend_from_slice(ph);
    }

    // Patch ELF64 file header fields: e_phoff, e_shoff, e_phnum, e_shnum, e_shstrndx.
    out[0x20..0x28].copy_from_slice(&(new_phoff as u64).to_le_bytes());
    out[0x28..0x30].copy_from_slice(&(new_shoff as u64).to_le_bytes());
    out[0x38..0x3A].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
    out[0x3C..0x3E].copy_from_slice(&(kept.len() as u16).to_le_bytes());
    out[0x3E..0x40].copy_from_slice(&(new_shstrndx as u16).to_le_bytes());

    // Final structural validation: confirm `object` parses the rewritten ELF cleanly.
    let _: ElfFile<'_, elf::FileHeader64<Endianness>> = ElfFile::parse(out.as_slice())
        .map_err(|e| SfiError::ElfError(format!("rewritten ELF failed validation: {e}")))?;

    Ok(out)
}
