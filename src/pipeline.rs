//! Reusable in-memory disassembly, directive-format assembly, and legality-report
//! pipelines shared by the CLI (`src/main.rs`) and the PyO3 bindings (`src/python.rs`).
//!
//! Having one implementation guarantees that the PyO3 in-memory v2 API and the CLI
//! (`cubit disassemble --frozen`, `cubit asm -T`, `cubit asm`) produce byte-identical
//! output and enforce identical fail-closed guards.

use anyhow::{bail, Context, Result};
use object::read::elf::{ElfFile, FileHeader, SectionHeader as _};
use object::{elf, Endianness};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use crate::decoder::DecodeIndex;
use crate::dep_stall::DepLatTable;
use crate::eiattr;
use crate::elf::{arch_name_from_sm, cubin_arch, rewrite_driver_abi_12, CubinFile, SmVersion};
use crate::elf_builder::{
    build_cubin_for_arch, build_cubin_mercury_for_arch, positional_eiattr_offsets,
    rebuild_cubin_with_resources, template_dropped_entries, validate_template_renames, CubinPatch,
    KernelEntry, RebuildResources,
};
use crate::ir::Instruction;
use crate::sass_file::{auto_detect_resources, kernel_def_to_meta, parse_sass_file_str_strict, KernelDef};
use crate::sched_config::env_var;
use crate::scheduling_pass;
use crate::table::IsaTable;

pub const SCHED_MASK: u128 = (crate::scheduling::CC_MASK as u128) << 64;

static RE_HEX: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"0x([0-9a-fA-F]+)").expect("valid hex regex"));
static RE_REG: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"\bR(\d+)\b").expect("valid reg regex"));

/// Compute the `!rsd[b:v, ...]` annotation carrying every bit the text cannot
/// reproduce (outside the scheduling window; that one is owned by the
/// control-code prefix / `@sched` comment). Returns `None` when fully faithful.
pub fn rsd_annotation(orig: u128, reenc: u128) -> Option<String> {
    let d = (orig ^ reenc) & !SCHED_MASK;
    if d == 0 {
        return None;
    }
    let mut items: Vec<String> = Vec::new();
    for b in 0..128u32 {
        if (d >> b) & 1 == 1 {
            items.push(format!("{}:{}", b, (orig >> b) & 1));
        }
    }
    if items.is_empty() {
        None
    } else {
        Some(format!("!rsd[{}]", items.join(",")))
    }
}

/// Refuse to process a cubin whose ELF arch differs from the table's target
/// SM arch (mis-decoding cross-arch words silently produces wrong SASS).
pub fn check_arch(table: &IsaTable, sm: SmVersion, source_label: &str, allow: bool) -> Result<()> {
    let want = table.target_sm();
    let got = sm.sm;
    if want == 0 || got == 0 || want == got {
        return Ok(());
    }
    let msg = format!(
        "arch mismatch: {source_label} is sm_{got} but the table targets sm_{want};          pass --allow-arch-mismatch to force"
    );
    if allow {
        eprintln!("warning: {msg}");
        Ok(())
    } else {
        bail!("{msg}")
    }
}

/// Minimal ELF64 section header table reader (tolerant of phdrs).
pub fn elf64_sections(bytes: &[u8]) -> Result<Vec<(String, u64, u64)>> {
    if bytes.len() < 0x40 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 {
        bail!("not an ELF64 file");
    }
    let rd16 = |o: usize| u16::from_le_bytes([bytes[o], bytes[o + 1]]);
    let rd64 = |o: usize| u64::from_le_bytes(bytes[o..o + 8].try_into().unwrap());
    let shoff = rd64(0x28) as usize;
    let shentsize = rd16(0x3a) as usize;
    let shnum = rd16(0x3c) as usize;
    let shstrndx = rd16(0x3e) as usize;
    if shnum == 0 || shoff == 0 || shoff + (shnum + 1) * shentsize > bytes.len() + shentsize {
        bail!("section header table out of range");
    }
    let shdr = |i: usize| -> (u32, u64, u64) {
        let o = shoff + i * shentsize;
        (
            u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap()),
            rd64(o + 0x18), // sh_offset
            rd64(o + 0x20), // sh_size
        )
    };
    let str_off = shdr(shstrndx).1 as usize;
    let mut out = Vec::new();
    for i in 0..shnum {
        let (name_off, off, size) = shdr(i);
        let start = str_off + name_off as usize;
        let end = bytes[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| start + p)
            .unwrap_or(start);
        let name = String::from_utf8_lossy(&bytes[start..end]).to_string();
        out.push((name, off, size));
    }
    Ok(out)
}

/// Number of syncwarp ghost records (`01476c0a`) in `.nv.capmerc.text.<K>`.
pub fn capmerc_ghost_count(bytes: &[u8], kernel_name: &str) -> Option<usize> {
    let sec_name = format!(".nv.capmerc.text.{kernel_name}");
    let Ok(sections) = elf64_sections(bytes) else {
        return None;
    };
    let (_, off, size) = sections.into_iter().find(|(n, _, _)| n == &sec_name)?;
    let (off, size) = (off as usize, size as usize);
    if off + size > bytes.len() {
        return None;
    }
    Some(
        crate::mercury::CapMerc::parse(&bytes[off..off + size], false)
            .ok()?
            .records
            .iter()
            .filter(|r| r.tag == [0x01, 0x47, 0x6c, 0x0a])
            .count(),
    )
}

/// Match EIATTR syncwarp sites to proven capmerc ghost records.
pub fn ghost_lanes_proven(bytes: &[u8], kernel_name: &str, sites: &[u32], verbose: bool) -> Vec<u32> {
    if sites.is_empty() {
        return Vec::new();
    }
    let keep_all = || sites.to_vec();
    let Some(n_ghost) = capmerc_ghost_count(bytes, kernel_name) else {
        return keep_all();
    };
    let n = n_ghost.min(sites.len());
    if verbose && n != sites.len() {
        eprintln!(
            "  note [{kernel_name}]: EIATTR lists {} syncwarp site(s), capmerc proves {n_ghost} ghost record(s); marking first {n}",
            sites.len()
        );
    }
    sites.iter().copied().take(n).collect()
}

/// The `.param` declaration that reproduces one `EIATTR_KPARAM_INFO` record.
pub fn param_decl_from_record(p: &eiattr::KernelParam, index: usize) -> crate::directives::KernelParam {
    use crate::directives::ParamType;
    let ty = match (p.size, p.space) {
        (8, 5) => ParamType::Ptr,
        (8, _) => ParamType::U64,
        (4, _) => ParamType::U32,
        (2, _) => ParamType::U16,
        (1, _) => ParamType::U8,
        (n, _) => ParamType::Bytes(n),
    };
    crate::directives::KernelParam {
        space: Some(p.space).filter(|&s| s != ty.default_space()),
        log_align: Some(p.log_align).filter(|&a| a != 0),
        offset: Some(p.offset),
        ty,
        name: format!("p{index}"),
    }
}

/// Encode one instruction of a kernel, enforcing the SM120 register-grid law (BUG-488).
pub fn encode_for_kernel(insn: &Instruction, table: &IsaTable) -> Result<u128> {
    crate::encoder::check_register_grid_sm120(insn, table)?;
    crate::encoder::encode_instruction(insn, table)
}

/// BUG-044 pre-flight: verify `.param` footprint matches the reference cubin's EIATTR.
pub fn preflight_param_footprint_vs_reference(
    ref_bytes: &[u8],
    entries: &[KernelEntry],
    via: &str,
    verbose: bool,
) -> Result<()> {
    match eiattr::parse_cubin_metadata(ref_bytes) {
        Ok(ref_meta) => {
            for e in entries {
                let sass_size = e.meta.cbank_param_size;
                let Some(rm) = ref_meta.get(&e.name) else {
                    continue;
                };
                let describe = |p: &eiattr::KernelParam| {
                    let mut d = format!("p{} {} byte(s) at +0x{:x}", p.ordinal, p.size, p.offset);
                    if p.space != 0 || p.log_align != 0 {
                        d.push_str(&format!(" (space {}, log-align {})", p.space, p.log_align));
                    }
                    d
                };
                let mut differences = Vec::new();
                if rm.cbank_param_size != sass_size {
                    differences.push(format!(
                        "parameter block {} byte(s) in the .entry vs {} byte(s) in the reference",
                        sass_size, rm.cbank_param_size
                    ));
                }
                if rm.params.len() != e.meta.params.len() {
                    differences.push(format!(
                        "{} .param declaration(s) vs {} EIATTR_KPARAM_INFO record(s)",
                        e.meta.params.len(),
                        rm.params.len()
                    ));
                }
                for (ours, theirs) in e.meta.params.iter().zip(rm.params.iter()) {
                    if (ours.offset, ours.size, ours.space, ours.log_align)
                        != (theirs.offset, theirs.size, theirs.space, theirs.log_align)
                    {
                        differences.push(format!(
                            "{} declared, {} in the reference",
                            describe(ours),
                            describe(theirs)
                        ));
                    }
                }
                if !differences.is_empty() {
                    let reference: Vec<String> = rm
                        .params
                        .iter()
                        .enumerate()
                        .map(|(i, p)| crate::render::param_directive(&param_decl_from_record(p, i)))
                        .collect();
                    bail!(
                        "asm {via}: kernel '{}': the .param declarations do not match the \
                         reference cubin's EIATTR (copied verbatim, so the driver would lay \
                         out the arguments per the REFERENCE and the mismatched parameters \
                         would read garbage):\n  - {}\nDeclare the reference layout \
                         (what `disassemble --frozen` writes):\n    {}\nor assemble without {via}.",
                        e.name,
                        differences.join("\n  - "),
                        reference.join("\n    ")
                    );
                }
            }
        }
        Err(e) => {
            if verbose {
                eprintln!(
                    "note: cannot parse reference EIATTR for the BUG-044 param-size                  pre-flight ({e}); assuming the .param signatures match"
                );
            }
        }
    }
    Ok(())
}

// ─────────────────────────── In-Memory Disassemble (--frozen) ───────────────────────────

fn opcode_of_text(t: &str) -> String {
    let t = t.trim();
    let rest = if let Some(s) = t.strip_prefix('@') {
        s.split_once(char::is_whitespace).map(|x| x.1).unwrap_or("")
    } else {
        t
    };
    rest.trim()
        .split(|c: char| c.is_whitespace() || c == '.')
        .next()
        .unwrap_or("")
        .to_string()
}

fn is_warpsync_collective_text(t: &str) -> bool {
    let t = t.trim();
    let rest = if let Some(s) = t.strip_prefix('@') {
        s.split_once(char::is_whitespace).map(|x| x.1).unwrap_or("")
    } else {
        t
    };
    let full_op = rest.trim().split_whitespace().next().unwrap_or("");
    let mut parts = full_op.split('.');
    matches!(parts.next(), Some("WARPSYNC")) && parts.any(|m| m == "COLLECTIVE")
}

fn is_branch_text(t: &str) -> bool {
    matches!(
        opcode_of_text(t).as_str(),
        "BRA" | "JMP" | "CALL" | "BRX" | "BSSY" | "BSYNC"
    ) || is_warpsync_collective_text(t)
}

fn last_hex_in_text(t: &str) -> Option<u32> {
    let mut found = None;
    for cap in RE_HEX.captures_iter(t) {
        if let Ok(v) = u32::from_str_radix(&cap[1], 16) {
            found = Some(v);
        }
    }
    found
}

fn extract_shared_and_kparams(cubin_bytes: &[u8], kernel_name: &str) -> (u32, Vec<eiattr::KernelParam>) {
    let Ok(elf_obj) = ElfFile::<elf::FileHeader64<Endianness>>::parse(cubin_bytes) else {
        return (0, Vec::new());
    };
    let endian = elf_obj.endian();
    let hdr = elf_obj.elf_header();
    let Ok(sections) = hdr.sections(endian, cubin_bytes) else {
        return (0, Vec::new());
    };
    let mut shared_size: u32 = 0;
    let shared_sec_name = format!(".nv.shared.{kernel_name}");
    for section in sections.iter() {
        let sname = match sections.section_name(endian, section) {
            Ok(n) => std::str::from_utf8(n).unwrap_or(""),
            Err(_) => continue,
        };
        if sname == shared_sec_name {
            let sz = section.sh_size(endian);
            if sz > 0 {
                shared_size = sz as u32;
            }
            break;
        }
    }
    let mut kparams: Vec<eiattr::KernelParam> = Vec::new();
    let info_sec_name = format!(".nv.info.{kernel_name}");
    for section in sections.iter() {
        let sname = match sections.section_name(endian, section) {
            Ok(n) => std::str::from_utf8(n).unwrap_or(""),
            Err(_) => continue,
        };
        if sname == info_sec_name {
            let off = section.sh_offset(endian) as usize;
            let sz = section.sh_size(endian) as usize;
            if let Some(data) = cubin_bytes.get(off..off.saturating_add(sz)) {
                match eiattr::NvInfoSection::parse(&info_sec_name, data) {
                    Ok(sec) => {
                        for rec in &sec.records {
                            if rec.attr == 0x0008 && shared_size == 0 {
                                if let Some(v) = rec.as_u32() {
                                    if v > 0 {
                                        shared_size = v;
                                    }
                                }
                            } else if rec.attr == 0x0017 && rec.data.len() >= 12 {
                                kparams.push(eiattr::KernelParam::from_record(
                                    u32::from_le_bytes(rec.data[0..4].try_into().unwrap()),
                                    u16::from_le_bytes([rec.data[4], rec.data[5]]) as u32,
                                    u16::from_le_bytes([rec.data[6], rec.data[7]]) as u32,
                                    u32::from_le_bytes(rec.data[8..12].try_into().unwrap()),
                                ));
                            }
                        }
                    }
                    Err(_) => {
                        // Resilient fallback matching NvInfoSection::parse format rules
                        // (NVAL/BVAL/HVAL = 4 bytes inline; SVAL = 4 + size, 4-byte aligned).
                        let mut pos = 0usize;
                        while pos + 4 <= data.len() {
                            let fmt = data[pos];
                            if fmt == 0 && data[pos..].iter().all(|&b| b == 0) {
                                break;
                            }
                            let attr = data[pos + 1];
                            match fmt {
                                0x01..=0x03 => {
                                    pos += 4;
                                }
                                0x04 => {
                                    let dsz = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as usize;
                                    let start = pos + 4;
                                    let Some(end) = start.checked_add(dsz) else { break };
                                    if end > data.len() {
                                        break;
                                    }
                                    let payload = &data[start..end];
                                    if attr == 0x08 && dsz >= 4 && shared_size == 0 {
                                        let v = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                                        if v > 0 {
                                            shared_size = v;
                                        }
                                    } else if attr == 0x17 && dsz >= 12 {
                                        kparams.push(eiattr::KernelParam::from_record(
                                            u32::from_le_bytes(payload[0..4].try_into().unwrap()),
                                            u16::from_le_bytes([payload[4], payload[5]]) as u32,
                                            u16::from_le_bytes([payload[6], payload[7]]) as u32,
                                            u32::from_le_bytes(payload[8..12].try_into().unwrap()),
                                        ));
                                    }
                                    pos = (end + 3) & !3;
                                }
                                _ => break,
                            }
                        }
                    }
                }
            }
            break;
        }
    }
    (shared_size, kparams)
}

/// Disassemble one text section of `cubin` into `--frozen` directive SASS lines
/// (`.entry <name>` through `.endentry`).
pub fn disassemble_section_frozen_lines(
    cubin: &CubinFile,
    sec_idx: usize,
    kernel_name: &str,
    table: &IsaTable,
    index: &DecodeIndex,
    eiattr_meta: &BTreeMap<String, eiattr::KernelMeta>,
    warn_stderr: bool,
) -> Result<Vec<String>> {
    struct Dec {
        addr: u32,
        text: String,
        lossless: String,
        sched: u64,
        unknown: bool,
        code: u128,
    }

    let (shared_size, kparams) = extract_shared_and_kparams(&cubin.bytes, kernel_name);
    let bytes = cubin.text_bytes(sec_idx)?;
    let mut decoded: Vec<Dec> = Vec::with_capacity(bytes.len() / 16);
    let mut addr = 0u32;
    for chunk in bytes.chunks(16) {
        if chunk.len() < 16 {
            break;
        }
        let lo = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let hi = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        let code = ((hi as u128) << 64) | lo as u128;
        let (text, lossless, unknown) = match index.decode(code, addr, table) {
            Ok(d) => {
                let ll = crate::printer::to_sass_lossless(&d);
                (format!("{d}"), ll, false)
            }
            Err(_) => {
                let raw = format!("/* ? 0x{code:032x} */");
                (raw.clone(), raw, true)
            }
        };
        let sched = (hi >> 41) & 0x1FFFF;
        let text = text.trim_end_matches(" ;").trim_end_matches(';').to_string();
        let lossless = lossless.trim_end_matches(" ;").trim_end_matches(';').to_string();
        decoded.push(Dec {
            addr,
            text,
            lossless,
            sched,
            unknown,
            code,
        });
        addr += 16;
    }

    let end_addr = (decoded.len() * 16) as u32;
    let mut targets: BTreeSet<u32> = BTreeSet::new();
    for d in &decoded {
        if !d.unknown && is_branch_text(&d.text) {
            if let Some(t) = last_hex_in_text(&d.text) {
                if is_warpsync_collective_text(&d.text) {
                    // Only label valid non-negative in-section 16B-aligned instruction PCs
                    // so unaligned/negative/out-of-section synthetic targets never emit dangling labels.
                    let hexs = format!("0x{t:x}");
                    let is_neg = d
                        .text
                        .rfind(&hexs)
                        .is_some_and(|pos| d.text[..pos].trim_end().ends_with('-'));
                    if !is_neg && t % 16 == 0 && t < end_addr {
                        targets.insert(t);
                    }
                } else {
                    targets.insert(t);
                }
            }
        }
    }
    let mut max_reg = 1u32;
    for d in &decoded {
        for cap in RE_REG.captures_iter(&d.text) {
            if let Ok(n) = cap[1].parse::<u32>() {
                if n != 255 && n > max_reg {
                    max_reg = n;
                }
            }
        }
    }
    let eiattr_regcount = eiattr_meta
        .get(kernel_name)
        .map(|m| m.regcount)
        .filter(|&n| n >= 2);
    let reg_decl = match eiattr_regcount {
        Some(n) => max_reg.min(n.saturating_sub(1)),
        None => (max_reg + 4).min(255),
    };

    let mut params = kparams;
    params.sort_by_key(|p| p.ordinal);

    let mut lines: Vec<String> = Vec::with_capacity(decoded.len() + 16);
    lines.push(format!(".entry {kernel_name}"));
    lines.push(format!("    .reg R0-R{reg_decl}"));
    if let Some(n) = eiattr_regcount {
        lines.push(format!("    .regcount {n}"));
    }
    for (i, p) in params.iter().enumerate() {
        lines.push(format!(
            "    {}",
            crate::render::param_directive(&param_decl_from_record(p, i))
        ));
    }
    if shared_size > 0 {
        lines.push(format!("    .shared smem[{shared_size}]"));
    }
    if let Some(m) = eiattr_meta.get(kernel_name) {
        let laneop: HashMap<u32, String> = decoded
            .iter()
            .map(|d| (d.addr / 16, opcode_of_text(&d.text)))
            .collect();
        let utca_ret =
            laneop.values().any(|o| o == "UTCATOMSWS") && laneop.values().any(|o| o == "RET");
        let proven = crate::mercury::merc_ghost64_lanes(
            &m.merc_cgsites,
            &|ln: u32| laneop.get(&ln).cloned(),
            capmerc_ghost_count(&cubin.bytes, kernel_name),
            utca_ret,
            &m.merc_syncwarp,
        );
        for &gl in &proven {
            lines.push(format!("    .merc_syncwarp 0x{:x}", gl * 16));
        }
        if !m.merc_cgsites.is_empty() {
            let mut toks: Vec<String> = Vec::new();
            for (i, &s) in m.merc_cgsites.iter().enumerate() {
                let mask = m.merc_cgmasks.get(i).copied().unwrap_or(0xffff_ffff);
                toks.push(format!("0x{s:x}:0x{mask:08x}"));
            }
            lines.push(format!("    .merc_cgsites {}", toks.join(" ")));
        }
    }

    for d in &decoded {
        let label = if targets.contains(&d.addr) {
            format!("L_{:x}:  ", d.addr)
        } else {
            "    ".to_string()
        };
        let cc_str = crate::scheduling::format_control_code(
            &crate::scheduling::decode_control_code(d.sched as u32),
        );

        if d.unknown {
            lines.push(format!("{label}__raw__0x{:032x} ;", d.code));
            continue;
        }
        if is_branch_text(&d.text) {
            let mut text = d.text.clone();
            let mut relabeled = false;
            if let Some(t) = last_hex_in_text(&text) {
                let allow_relabel =
                    !is_warpsync_collective_text(&d.text) || targets.contains(&t);
                if allow_relabel {
                    let hexs = format!("0x{t:x}");
                    if let Some(pos) = text.rfind(&hexs) {
                        if !text[..pos].trim_end().ends_with('-') {
                            text.replace_range(pos..pos + hexs.len(), &format!("L_{t:x}"));
                            relabeled = true;
                        }
                    }
                }
            }
            if relabeled {
                let ann = crate::parse_sass(&d.text, d.addr)
                    .and_then(|insn| crate::encoder::encode_instruction(&insn, table))
                    .ok()
                    .and_then(|rc| rsd_annotation(d.code, rc))
                    .map(|a| format!(" {a}"))
                    .unwrap_or_default();
                lines.push(format!("{label}[{cc_str}] {text}{ann} ;"));
                continue;
            }
        }
        let reenc = crate::parse_sass(&d.text, d.addr)
            .and_then(|insn| crate::encoder::encode_instruction(&insn, table));
        match reenc {
            Ok(rc) if (rc & !SCHED_MASK) == (d.code & !SCHED_MASK) => {
                lines.push(format!("{label}[{cc_str}] {} ;", d.text));
            }
            Ok(rc) => {
                let ann = rsd_annotation(d.code, rc).unwrap_or_default();
                lines.push(format!("{label}[{cc_str}] {} {ann} ;", d.text));
            }
            Err(_) => {
                // Retry with lossless spelling (e.g. `MUFU.RSQ R4, 0xffc00000F` for `0x908 -QNAN`,
                // KNOWN_ISSUES A8) before falling back to `__raw__`.
                let reenc_ll = if d.lossless != d.text {
                    crate::parse_sass(&d.lossless, d.addr)
                        .and_then(|insn| crate::encoder::encode_instruction(&insn, table))
                        .ok()
                } else {
                    None
                };
                match reenc_ll {
                    Some(rc) if (rc & !SCHED_MASK) == (d.code & !SCHED_MASK) => {
                        lines.push(format!("{label}[{cc_str}] {} ;", d.lossless));
                    }
                    Some(rc) => {
                        let ann = rsd_annotation(d.code, rc).unwrap_or_default();
                        lines.push(format!("{label}[{cc_str}] {} {ann} ;", d.lossless));
                    }
                    None => {
                        if warn_stderr {
                            eprintln!(
                                "  WARN [{kernel_name}] 0x{:04x}: decode->encode failed, \
                                       emitting __raw__: {:?}",
                                d.addr, d.text
                            );
                        }
                        lines.push(format!("{label}__raw__0x{:032x} ;", d.code));
                    }
                }
            }
        }
    }
    lines.push(".endentry".to_string());
    Ok(lines)
}

/// Disassemble `cubin_bytes` in memory into per-kernel `--frozen` directive SASS strings,
/// preserving `.text.*` section order.
///
/// Fidelity probes run under a thread-local `FitLintMode::Allow` scope so they never mutate
/// process env vars or poison the encoder's cached fit-lint policy.
pub fn disassemble_frozen_kernels(
    cubin_bytes: &[u8],
    table: &IsaTable,
    index: &DecodeIndex,
    only_kernel: Option<&str>,
    allow_arch_mismatch: bool,
    warn_stderr: bool,
) -> Result<Vec<(String, String)>> {
    let cubin = CubinFile::from_bytes(cubin_bytes.to_vec())?;
    check_arch(table, cubin.sm, "<cubin>", allow_arch_mismatch)?;

    let eiattr_meta: BTreeMap<String, eiattr::KernelMeta> =
        eiattr::parse_cubin_metadata(&cubin.bytes).unwrap_or_default();
    let era_hdr = if cubin.sm.sm == 100 { ";; era=sm100\n" } else { "" };

    crate::encoder::with_fit_lint_probe_allow(|| {
        let mut out: Vec<(String, String)> = Vec::new();
        for (sec_idx, (sec_name, _off, _size)) in cubin.text_sections.iter().enumerate() {
            let kernel_name = sec_name.strip_prefix(".text.").unwrap_or(sec_name);
            if let Some(only) = only_kernel {
                if kernel_name != only {
                    continue;
                }
            }
            let klines = disassemble_section_frozen_lines(
                &cubin,
                sec_idx,
                kernel_name,
                table,
                index,
                &eiattr_meta,
                warn_stderr,
            )?;
            let text = format!("{era_hdr}{}\n", klines.join("\n"));
            out.push((kernel_name.to_string(), text));
        }
        if let Some(only) = only_kernel {
            if out.is_empty() {
                let avail: Vec<&str> = cubin
                    .text_sections
                    .iter()
                    .map(|(n, _, _)| n.strip_prefix(".text.").unwrap_or(n.as_str()))
                    .collect();
                bail!("kernel '{only}' not found in cubin. Available: {avail:?}");
            }
        }
        Ok(out)
    })
}

// ─────────────────────────── Shared Directive-Format Assembly ───────────────────────────

/// Options for [`assemble_directive_to_bytes`].
pub struct AsmOptions<'a> {
    pub template_bytes: Option<&'a [u8]>,
    pub eiattr_bytes: Option<&'a [u8]>,
    pub only_kernel: Option<&'a str>,
    pub mercury_stub: Option<&'a [u8]>,
    pub allow_regcount_change: bool,
    pub allow_stale_metadata: bool,
    pub relocate_metadata: bool,
    pub driver_abi: u32,
    /// When `true` (CLI), prints the exact same progress / diagnostic stdout & stderr
    /// messages as `cubit asm`. When `false` (in-memory / PyO3), suppresses chatter.
    pub verbose: bool,
    /// Optional display path for error messages (e.g. CLI `-o <path>`).
    pub output_label: Option<&'a str>,
}

/// Per-kernel summary metadata returned by [`assemble_directive_to_bytes`].
#[derive(Debug, Clone)]
pub struct AssembledKernelMeta {
    pub name: String,
    pub n_insns: usize,
    pub regcount: u32,
    pub declared_regcount: u32,
    pub text_sha256: String,
}

/// Output of [`assemble_directive_to_bytes`].
#[derive(Debug, Clone)]
pub struct AsmResult {
    pub cubin_bytes: Vec<u8>,
    pub arch: String,
    pub kernels: Vec<AssembledKernelMeta>,
    pub total_enc: u64,
    pub total_fail: u64,
}

struct ScheduledKernel {
    insns: Vec<Instruction>,
    fully_frozen: bool,
    sync_classes: bool,
    dep_table: Option<DepLatTable>,
    flag_rule: Option<crate::flag_rule::Request>,
    dump_stall: Option<(Vec<crate::stall_lower::Before>, Vec<crate::stall_lower::Before>)>,
}

/// Execute the scheduling, barrier allocation, and dependency-latency legalisation
/// pipeline for one directive-format kernel (up to the point right before the
/// read-only verification / post-checks in `cubit asm`).
///
/// If `run_post_passes` is `true`, ALSO runs the post-check stall/yield/OPEX/flag
/// passes (`hold_operands`, `yield_hold`, `tensor_yield`, OPEX legalisation,
/// `settle_reuse`, `flag_rule`, SM103a carry-yield guard). Splitting this flag lets
/// `assemble_directive_to_bytes` preserve the exact CLI hook position for
/// `CUBIT_VERIFY_JSON` / `CUBIT_DEP_VERIFY` / `CUBIT_HAZ` while sharing 100% of
/// the scheduling code with `legality_report_for_sass`!
fn schedule_directive_kernel_pre(
    def: &KernelDef,
    table: &IsaTable,
    ref_bytes: Option<&[u8]>,
    verbose: bool,
) -> Result<ScheduledKernel> {
    let mut insns_with_ctrl: Vec<Instruction> = def.instructions.to_vec();
    let fully_frozen = !insns_with_ctrl.is_empty() && insns_with_ctrl.iter().all(|x| x.hand_sched);

    let tier2_reorder = crate::sched::tier2_request()?;
    if tier2_reorder && !fully_frozen {
        let t2_dep = match DepLatTable::from_env()? {
            Some(dt) => dt,
            None if table.target_sm() == 103 => DepLatTable::from_json(crate::dep_stall::SM103A_TABLE)?,
            None => DepLatTable::from_json(crate::dep_stall::SM120_TABLE)?,
        };
        let hints = if table.target_sm() == 103 {
            crate::sched::Tier2CostHints::sm103a()
        } else {
            crate::sched::Tier2CostHints::sm120()
        };
        let pinned_addrs = ref_bytes
            .map(|bytes| positional_eiattr_offsets(bytes, &def.name))
            .unwrap_or_default();
        let t2 = crate::sched::reorder_unfrozen_blocks(
            &mut insns_with_ctrl,
            &def.labels,
            &pinned_addrs,
            table,
            &t2_dep,
            &hints,
        )?;
        if verbose {
            println!(
                "  {}: tier2 reorder: {}/{} block(s) reordered, {} insn(s) moved, span {} -> {} ({:+} cyc), peak R {} -> {}, UR {} -> {} ({} spills)",
                def.name,
                t2.blocks_reordered,
                t2.blocks_considered,
                t2.moved,
                t2.span_before,
                t2.span_after,
                t2.span_after as i64 - t2.span_before as i64,
                t2.peak_r_before,
                t2.peak_r_after,
                t2.peak_ur_before,
                t2.peak_ur_after,
                t2.spills
            );
        }
    }

    let sync_classes = crate::sync_class::enabled();
    scheduling_pass::schedule(&mut insns_with_ctrl, Some(table));
    scheduling_pass::insert_stall_gaps(&mut insns_with_ctrl, Some(table));

    let mma_wait = (env_var("CUBIT_MMA_WAIT").is_some() || env_var("CUBIT_SCHED2").is_some())
        && env_var("CUBIT_NO_MMA_WAIT").is_none();
    let mma_ptxas_env = env_var("CUBIT_MMA_PTXAS");
    let explicit_mma_ptxas = mma_ptxas_env.as_deref() == Some("1");
    let mut dep_table = DepLatTable::from_env()?;
    if dep_table.is_some() && env_var("CUBIT_SCHED2").is_none() {
        bail!("CUBIT_SCHED2_LAT needs CUBIT_SCHED2=1 (the table replaces SCHED2's per-opcode latencies)");
    }
    if explicit_mma_ptxas && dep_table.is_none() {
        bail!("CUBIT_MMA_PTXAS=1 needs CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>: without the legaliser nothing keeps the MMA distances");
    }
    let mma_ptxas = scheduling_pass::mma_ptxas_enabled(Some(table));
    let mma_wait = mma_wait || mma_ptxas;
    let mma_fallback_table: Option<DepLatTable> = if dep_table.is_none() && mma_ptxas {
        let arm = if env_var("CUBIT_SCHED2").is_some() && env_var("CUBIT_SCHED2_NOARM").is_none() {
            2
        } else {
            0
        };
        let mut fb = DepLatTable::mma_and_barriers_sm120(arm);
        fb.apply_mma_overrides()?;
        Some(fb)
    } else {
        None
    };

    let mut cell_rows_plain: Option<DepLatTable> = None;
    if let Some(path) = crate::cell_rows::request() {
        let Some(plain) = dep_table.take() else {
            bail!("CUBIT_CELL_ROWS needs CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>: a row prices a requirement of the legaliser's table");
        };
        dep_table = Some(crate::cell_rows::load(plain.clone(), &path)?);
        cell_rows_plain = Some(plain);
    }

    match scheduling_pass::mem_stall_request() {
        Err(e) => bail!(e),
        Ok(true) if dep_table.is_none() => bail!(
            "CUBIT_SCHED2_MEMSTALL=table needs CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>: without the legaliser nothing holds a memory word to the table's rows on every path"
        ),
        Ok(_) => {}
    }

    let lower_stalls = match crate::stall_lower::request() {
        Err(e) => bail!(e),
        Ok(v) => v,
    };

    let pace_unit = match crate::sched2_pace::request() {
        Err(e) => bail!(e),
        Ok(v) => v,
    };
    if pace_unit && dep_table.is_none() {
        bail!(
            "CUBIT_SCHED2_PACE=tensor needs CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>: the pacing is a floor in front of the legaliser, which places every wait behind it"
        );
    }

    if let Err(e) = crate::wait_drained::request() {
        bail!(e);
    }
    if let Err(e) = scheduling_pass::sb_kind_request() {
        bail!(e);
    }
    if let Err(e) = scheduling_pass::sb_near_request() {
        bail!(e);
    }
    if let Err(e) = scheduling_pass::load_cover_request() {
        bail!(e);
    }
    if let Err(e) = crate::sb_dealias::request() {
        bail!(e);
    }
    if let Err(e) = crate::sb_dealias::sm120_color_request() {
        bail!(e);
    }
    if let Err(e) = crate::sb_dealias::preset_request() {
        bail!(e);
    }
    if let Err(e) = crate::sb_dealias::dram_wave_coalesce_request() {
        bail!(e);
    }
    if let Err(e) = crate::sb_dealias::ldg_samebase_rb_request() {
        bail!(e);
    }
    if let Err(e) = crate::sb_dealias::shfl_sts_rb_elide_request() {
        bail!(e);
    }
    if let Err(e) = crate::sb_dealias::lds_debatch_request() {
        bail!(e);
    }
    if let Err(e) = scheduling_pass::settle_shfl_mufu_request() {
        bail!(e);
    }
    let shfl_ffma_y0 = match scheduling_pass::sm120_shfl_ffma_y0_request() {
        Err(e) => bail!(e),
        Ok(v) => v,
    };
    if shfl_ffma_y0.is_some() && table.target_sm() != 120 {
        bail!(
            "CUBIT_SM120_SHFL_FFMA_Y0 is strictly SM120-only (target_sm={}): never apply on sm_103a where FFMA2 auto-yields and Y=0 breaks .reuse (+41.2% RF-port cycles)",
            table.target_sm()
        );
    }

    let flag_rule = match crate::flag_rule::request_opts() {
        Err(e) => bail!(e),
        Ok(v) => v,
    };
    if flag_rule.is_some() {
        if dep_table.is_none() {
            bail!(
                "CUBIT_FLAG_RULE needs CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>: the rule writes the flag from the table path's written stall counts"
            );
        }
        if env_var("CUBIT_YIELD_HOLD").is_some_and(|v| !v.is_empty() && v != "0") {
            bail!(
                "CUBIT_FLAG_RULE cannot be combined with CUBIT_YIELD_HOLD: the flag rule writes the flag of every word and would overwrite CUBIT_YIELD_HOLD"
            );
        }
        if env_var("CUBIT_TENSOR_YIELD").is_some_and(|v| !v.is_empty() && v != "0") {
            bail!(
                "CUBIT_FLAG_RULE cannot be combined with CUBIT_TENSOR_YIELD: the flag rule writes the flag of every word and would overwrite CUBIT_TENSOR_YIELD"
            );
        }
        if shfl_ffma_y0.is_some() {
            bail!(
                "CUBIT_FLAG_RULE cannot be combined with CUBIT_SM120_SHFL_FFMA_Y0: the flag rule writes the flag of every word and would overwrite CUBIT_SM120_SHFL_FFMA_Y0"
            );
        }
    }

    let mem_table = scheduling_pass::mem_stall_from_table();
    if let Some(dt) = dep_table.as_mut() {
        dt.landing_rows = mem_table;
    }
    if let Some(dt) = cell_rows_plain.as_mut() {
        dt.landing_rows = mem_table;
    }
    if lower_stalls && !mem_table {
        bail!(
            "CUBIT_SCHED2_LOWER=1 needs CUBIT_SCHED2_MEMSTALL=table (with CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>): the pass takes back what the legaliser raised, and only under that variable every distance of the schedule has its requirement by name"
        );
    }
    if let Some(dt) = &dep_table {
        let sm = table.target_sm();
        if !dt.arch_matches(sm) {
            bail!(
                "CUBIT_SCHED2_LAT: the dependency-latency table is for {} but the ISA table is SM{sm} -- latencies are measured per architecture",
                dt.arch
            );
        }
    }

    let keep_barriers = env_var("CUBIT_KEEP_BARRIERS").as_deref() == Some("1");
    if keep_barriers {
        if !fully_frozen {
            bail!(
                "CUBIT_KEEP_BARRIERS=1 requires fully-frozen SASS input carrying original [B:R:W] scoreboards"
            );
        }
        if dep_table.is_none() {
            bail!(
                "CUBIT_KEEP_BARRIERS=1 requires CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>"
            );
        }
    }

    if !fully_frozen {
        {
            let is_mma = |op: &str| matches!(op, "QMMA" | "HMMA" | "IMMA" | "DMMA");
            let mut inserts: Vec<(usize, u8)> = Vec::new();
            for (i, insn) in insns_with_ctrl.iter().enumerate() {
                if is_mma(&insn.opcode) && insn.ctrl.wait_mask != 0 && !insn.hand_sched && !mma_wait
                {
                    inserts.push((i, insn.ctrl.wait_mask));
                }
            }
            for (idx, wm) in inserts.into_iter().rev() {
                let urz = || crate::ir::Operand::UReg {
                    num: 63,
                    neg: false,
                    abs: false,
                    inv: false,
                    reuse: false,
                    is_zero: true,
                };
                let upt = || crate::ir::Operand::UPred { num: 7, neg: false };
                let drain = Instruction {
                    addr: 0,
                    opcode: "UIADD3".into(),
                    opcode_full: "UIADD3".into(),
                    key: "UIADD3_UR_UP_UP_UR_UR_UR/".into(),
                    guard: None,
                    operands: vec![urz(), upt(), upt(), urz(), urz(), urz()],
                    modifiers: vec![],
                    ctrl: crate::ir::ControlCode {
                        stall: 15,
                        wait_mask: wm,
                        ..Default::default()
                    },
                    hand_sched: false,
                    rsd: None,
                    raw_text: "/* QMMA barrier drain */".into(),
                };
                insns_with_ctrl.insert(idx, drain);
            }
            let mma_stall_override: Option<u8> =
                env_var("CUBIT_MMA_STALL").and_then(|s| s.parse().ok());
            for insn in insns_with_ctrl.iter_mut() {
                if is_mma(&insn.opcode) && !insn.hand_sched {
                    insn.ctrl.write_bar = 7;
                    if !mma_wait {
                        insn.ctrl.wait_mask = 0;
                    }
                    insn.ctrl.yield_flag = true;
                    insn.ctrl.stall = match mma_stall_override {
                        Some(v) => v,
                        None => {
                            if mma_ptxas {
                                insn.ctrl.stall.max(1)
                            } else if mma_wait {
                                insn.ctrl.stall.max(2)
                            } else {
                                insn.ctrl.stall.max(11)
                            }
                        }
                    };
                }
            }
            if mma_wait && !mma_ptxas {
                let settle: u8 = env_var("CUBIT_MMA_WAIT_STALL")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(13);
                let mut bumps: Vec<usize> = Vec::new();
                for (i, insn) in insns_with_ctrl.iter().enumerate() {
                    if is_mma(&insn.opcode)
                        && !insn.hand_sched
                        && insns_with_ctrl.get(i + 1).is_some_and(|n| !n.hand_sched)
                    {
                        bumps.push(i + 1);
                    }
                }
                for idx in bumps {
                    insns_with_ctrl[idx].ctrl.stall = insns_with_ctrl[idx].ctrl.stall.max(settle);
                    if env_var("CUBIT_SCHED2").is_some()
                        && env_var("CUBIT_SCHED2_NOYIELD").is_none()
                        && insns_with_ctrl[idx].ctrl.stall >= 12
                    {
                        insns_with_ctrl[idx].ctrl.yield_flag = false;
                    }
                }
            }
            for (i, insn) in insns_with_ctrl.iter_mut().enumerate() {
                insn.addr = (i * 16) as u32;
            }
        }

        // Post-scheduling: @!UPT UIADD3 URZ writeback drains after QMMA.
        {
            let wb_drain = |stall: u8| {
                let urz = || crate::ir::Operand::UReg {
                    num: 63,
                    neg: false,
                    abs: false,
                    inv: false,
                    reuse: false,
                    is_zero: true,
                };
                let upt = || crate::ir::Operand::UPred { num: 7, neg: false };
                Instruction {
                    addr: 0,
                    opcode: "UIADD3".into(),
                    opcode_full: "UIADD3".into(),
                    key: "UIADD3_UR_UP_UP_UR_UR_UR".into(),
                    guard: Some(crate::ir::Guard {
                        pred: 7,
                        negated: true,
                        uniform: true,
                    }),
                    operands: vec![urz(), upt(), upt(), urz(), urz(), urz()],
                    modifiers: vec![],
                    ctrl: crate::ir::ControlCode {
                        stall,
                        wait_mask: 0,
                        ..Default::default()
                    },
                    hand_sched: false,
                    rsd: None,
                    raw_text: "/* QMMA writeback sync drain (@!UPT) */".into(),
                }
            };

            struct LoopRegion {
                target: u32,
                bra_addr: u32,
            }
            let mut loops: Vec<LoopRegion> = Vec::new();
            for insn in insns_with_ctrl.iter() {
                let is_conditional = insn.guard.is_some()
                    || insn.operands.iter().any(|o| match o {
                        crate::ir::Operand::Pred { num, .. }
                        | crate::ir::Operand::UPred { num, .. } => *num != 7,
                        _ => false,
                    });
                if insn.opcode == "BRA" && is_conditional {
                    if let Some(target) = insn.operands.iter().find_map(|o| match o {
                        crate::ir::Operand::Imm32(v) => Some(*v as u32),
                        crate::ir::Operand::BranchTarget(a) => Some(*a),
                        _ => None,
                    }) {
                        if target < insn.addr {
                            loops.push(LoopRegion {
                                target,
                                bra_addr: insn.addr,
                            });
                        }
                    }
                }
            }

            let is_mma = |op: &str| matches!(op, "QMMA" | "HMMA" | "IMMA" | "DMMA");

            if verbose {
                let is_load = |op: &str| matches!(op, "LDG" | "LD" | "LDS" | "LDL" | "LDSM");
                let load_base = |insn: &Instruction| -> Option<u8> {
                    insn.operands.iter().find_map(|o| match o {
                        crate::ir::Operand::Addr { base_reg, .. } => *base_reg,
                        crate::ir::Operand::Desc { base_reg, .. } => *base_reg,
                        crate::ir::Operand::ConstMem { base_reg, .. } => *base_reg,
                        _ => None,
                    })
                };
                let mov_reg_dest = |insn: &Instruction| -> Option<u8> {
                    if insn.opcode != "MOV" {
                        return None;
                    }
                    if !matches!(insn.operands.get(1), Some(crate::ir::Operand::Reg { .. })) {
                        return None;
                    }
                    match insn.operands.first() {
                        Some(crate::ir::Operand::Reg { num, .. }) => Some(*num),
                        _ => None,
                    }
                };
                let inplace_dest = |insn: &Instruction| -> Option<u8> {
                    if !matches!(insn.opcode.as_str(), "IADD" | "IADD3" | "IMAD") {
                        return None;
                    }
                    let dest = match insn.operands.first() {
                        Some(crate::ir::Operand::Reg { num, .. }) => *num,
                        _ => return None,
                    };
                    let self_read = insn
                        .operands
                        .iter()
                        .skip(1)
                        .any(|o| matches!(o, crate::ir::Operand::Reg { num, .. } if *num == dest));
                    if self_read {
                        Some(dest)
                    } else {
                        None
                    }
                };
                let mut warned_loads: HashSet<u32> = HashSet::new();
                for l in loops.iter() {
                    let has_mma = insns_with_ctrl
                        .iter()
                        .any(|x| is_mma(&x.opcode) && l.target <= x.addr && x.addr <= l.bra_addr);
                    if !has_mma {
                        continue;
                    }
                    let mut mov_bases: HashMap<u8, u32> = HashMap::new();
                    let mut inplace: HashSet<u8> = HashSet::new();
                    for x in insns_with_ctrl
                        .iter()
                        .filter(|x| l.target <= x.addr && x.addr <= l.bra_addr)
                    {
                        if let Some(d) = mov_reg_dest(x) {
                            mov_bases.entry(d).or_insert(x.addr);
                        }
                        if let Some(d) = inplace_dest(x) {
                            inplace.insert(d);
                        }
                    }
                    if mov_bases.is_empty() {
                        continue;
                    }
                    for ld in insns_with_ctrl
                        .iter()
                        .filter(|x| is_load(&x.opcode) && l.target <= x.addr && x.addr <= l.bra_addr)
                    {
                        if let Some(b) = load_base(ld) {
                            if inplace.contains(&b) {
                                continue;
                            }
                            if let Some(&mov_addr) = mov_bases.get(&b) {
                                if warned_loads.insert(ld.addr) {
                                    eprintln!(
                                        "  WARN: SM120 MOV->load-address hazard: {} at 0x{:04x} \
                                         reads [R{}] whose address is set by `MOV R{}, <reg>` at \
                                         0x{:04x} (no in-place advance) inside an MMA loop \
                                         [0x{:04x}..0x{:04x}]. This pattern returns WRONG data on \
                                         SM120. Advance the pointer in place instead: \
                                         `IADD[.64] R{}, R{}, <stride>` (matches ptxas \
                                         base+imm / in-place-advance codegen).",
                                        ld.opcode, ld.addr, b, b, mov_addr, l.target, l.bra_addr, b, b
                                    );
                                }
                            }
                        }
                    }
                }
            }

            let pv_backedge = env_var("CUBIT_PV_SETTLE").as_deref() == Some("backedge");
            let backedge_stall: u8 = env_var("CUBIT_PV_SETTLE_STALL")
                .and_then(|s| s.parse().ok())
                .unwrap_or(15);
            let mut backedge_bras: Vec<u32> = Vec::new();
            let mut inserts: Vec<usize> = Vec::new();
            for (i, insn) in insns_with_ctrl.iter().enumerate() {
                if !is_mma(&insn.opcode) || insn.hand_sched {
                    continue;
                }
                let in_loop = loops
                    .iter()
                    .any(|l| l.target <= insn.addr && insn.addr <= l.bra_addr);
                if in_loop {
                    let dest_base = match insn.operands.first() {
                        Some(crate::ir::Operand::Reg { num, .. }) => Some(*num),
                        _ => None,
                    };
                    let bra_addr = loops
                        .iter()
                        .filter(|l| l.target <= insn.addr && insn.addr <= l.bra_addr)
                        .map(|l| l.bra_addr)
                        .min()
                        .unwrap_or(insn.addr);
                    let reads_dest = |x: &Instruction| -> bool {
                        match dest_base {
                            Some(base) => {
                                let hi = base.saturating_add(4);
                                x.operands.iter().skip(1).any(|o| {
                                    matches!(o, crate::ir::Operand::Reg { num, .. } if *num >= base && *num < hi)
                                })
                            }
                            None => false,
                        }
                    };
                    let consumed = insns_with_ctrl
                        .iter()
                        .filter(|x| x.addr > insn.addr && x.addr <= bra_addr)
                        .any(&reads_dest);
                    let bra_idx = insns_with_ctrl.iter().position(|x| x.addr == bra_addr);
                    let post = bra_idx
                        .and_then(|bidx| insns_with_ctrl.get(bidx + 1))
                        .is_some_and(|nxt| !is_mma(&nxt.opcode) && reads_dest(nxt));
                    let accum_needs_settle = if reads_dest(insn) && !consumed && !post {
                        let target = env_var("CUBIT_MMA_WB_DRAIN")
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(46);
                        let loop_top = loops
                            .iter()
                            .filter(|l| l.target <= insn.addr && insn.addr <= l.bra_addr)
                            .map(|l| l.target)
                            .min()
                            .unwrap_or(insn.addr);
                        let natural: u32 = insn.ctrl.stall as u32
                            + insns_with_ctrl
                                .iter()
                                .filter(|x| {
                                    (x.addr > insn.addr && x.addr <= bra_addr)
                                        || (x.addr >= loop_top && x.addr < insn.addr)
                                })
                                .map(|x| x.ctrl.stall as u32 + 1)
                                .sum::<u32>();
                        natural < target
                    } else {
                        false
                    };
                    if consumed || post || accum_needs_settle {
                        inserts.push(i + 1);
                        if pv_backedge {
                            backedge_bras.push(bra_addr);
                        }
                    } else if reads_dest(insn) {
                        // loop-carried accumulator with ample natural settle
                    } else if verbose {
                        eprintln!(
                            "  WARN: {} at 0x{:04x} is inside a loop but its accumulator has \
                             no detected consumer; writeback settle NOT inserted.",
                            insn.opcode, insn.addr
                        );
                    }
                } else {
                    inserts.push(i + 1);
                }
            }
            inserts.sort();
            inserts.dedup();
            let drain_total: u32 = env_var("CUBIT_MMA_WB_DRAIN")
                .and_then(|s| s.parse().ok())
                .unwrap_or(46);
            let mut drains: Vec<u8> = vec![1];
            if !pv_backedge {
                let mut rem = drain_total.saturating_sub(1);
                while rem > 0 {
                    let s = rem.min(15) as u8;
                    drains.push(s);
                    rem -= s as u32;
                }
            }
            if pv_backedge && backedge_stall > 0 {
                backedge_bras.sort();
                backedge_bras.dedup();
                for &ba in &backedge_bras {
                    if let Some(bidx) = insns_with_ctrl
                        .iter()
                        .position(|x| x.addr == ba && x.opcode == "BRA")
                    {
                        insns_with_ctrl[bidx].ctrl.stall =
                            insns_with_ctrl[bidx].ctrl.stall.max(backedge_stall);
                        if bidx > 0 && !insns_with_ctrl[bidx - 1].hand_sched {
                            insns_with_ctrl[bidx - 1].ctrl.stall =
                                insns_with_ctrl[bidx - 1].ctrl.stall.max(backedge_stall);
                        }
                    }
                }
                if verbose && env_var("CUBIT_DEBUG").is_some() {
                    eprintln!(
                        "  [pv_backedge] settle={} on back-edges {:x?}",
                        backedge_stall, backedge_bras
                    );
                }
            }
            if !mma_ptxas {
                for idx in inserts.into_iter().rev() {
                    for &s in drains.iter().rev() {
                        insns_with_ctrl.insert(idx, wb_drain(s));
                    }
                }
            }
            if let Some(dt) = dep_table.as_ref().or(mma_fallback_table.as_ref()) {
                for (idx, k) in crate::dep_stall::pads_needed(&insns_with_ctrl, dt)
                    .into_iter()
                    .rev()
                {
                    for _ in 0..k {
                        let mut nop = crate::parse_sass("NOP", 0)?;
                        nop.hand_sched = false;
                        nop.raw_text =
                            "NOP /* MMA issue spacing (inserted pad, drain class) */".into();
                        insns_with_ctrl.insert(idx, nop);
                    }
                }
            }
            for (i, insn) in insns_with_ctrl.iter_mut().enumerate() {
                insn.addr = (i * 16) as u32;
            }
        }

        // Cooperative-MMA accumulator-store WAR read-barrier
        if env_var("CUBIT_WAR_RB").as_deref() != Some("0") {
            let depbar_res = if sync_classes {
                crate::sync_class::depbar_reserved_mask(&insns_with_ctrl)
            } else {
                0
            };
            let war_rb_opt = (0..6u8).find(|&b| (depbar_res & (1 << b)) == 0);
            if let Some(war_rb) = war_rb_opt {
                let is_mma = |op: &str| matches!(op, "QMMA" | "HMMA" | "IMMA" | "DMMA");
                let accs: Vec<u8> = insns_with_ctrl
                    .iter()
                    .filter(|x| is_mma(&x.opcode))
                    .filter_map(|x| match x.operands.first() {
                        Some(crate::ir::Operand::Reg { num, .. }) => Some(*num),
                        _ => None,
                    })
                    .collect();
                let is_store = |op: &str| matches!(op, "STG" | "STS" | "STL" | "ST" | "STGX" | "STSM");
                let mut any_acc_store = false;
                for insn in insns_with_ctrl.iter_mut() {
                    if sync_classes && insn.hand_sched {
                        continue;
                    }
                    if is_store(&insn.opcode)
                        && insn.operands.iter().any(|o| {
                            matches!(
                                o,
                                crate::ir::Operand::Reg { num, .. }
                                    if accs.iter().any(|&a| *num >= a && *num < a.saturating_add(4))
                            )
                        })
                    {
                        insn.ctrl.read_bar = war_rb;
                        any_acc_store = true;
                    }
                }
                if any_acc_store {
                    for insn in insns_with_ctrl.iter_mut() {
                        let carries_war = insn.raw_text.contains("barrier drain")
                            || (mma_wait && is_mma(&insn.opcode) && !insn.hand_sched);
                        if carries_war {
                            insn.ctrl.wait_mask |= 1 << war_rb;
                        }
                    }
                }
            }
        }

        // Insert UIADD3 URZ drain/pad before backward BRA when !sync_classes
        {
            let mut inserts: Vec<(usize, u8, bool)> = Vec::new();
            for (i, insn) in insns_with_ctrl.iter_mut().enumerate() {
                if sync_classes {
                    break;
                }
                if insn.opcode == "BRA" {
                    if let Some(target) = insn.operands.iter().find_map(|o| match o {
                        crate::ir::Operand::Imm32(v) => Some(*v as u32),
                        crate::ir::Operand::BranchTarget(a) => Some(*a),
                        _ => None,
                    }) {
                        if target < insn.addr {
                            let wm = insn.ctrl.wait_mask;
                            let is_uniform_cond = insn.operands.iter().any(|o| {
                                matches!(o, crate::ir::Operand::UPred { num, .. } if *num != 7)
                            });
                            if wm != 0 {
                                inserts.push((i, wm, false));
                                insn.ctrl.wait_mask = 0;
                            } else if is_uniform_cond {
                                inserts.push((i, 0, true));
                            }
                        }
                    }
                }
            }
            let pad_count: usize = env_var("CUBIT_UNIFORM_PAD")
                .and_then(|s| s.parse().ok())
                .unwrap_or(1);
            for (idx, _wm, is_pad) in inserts.iter().rev() {
                let urz = || crate::ir::Operand::UReg {
                    num: 63,
                    neg: false,
                    abs: false,
                    inv: false,
                    reuse: false,
                    is_zero: true,
                };
                let upt = || crate::ir::Operand::UPred { num: 7, neg: false };
                let mk = |stall: u8, wm: u8, txt: &str| Instruction {
                    opcode: "UIADD3".into(),
                    opcode_full: "UIADD3".into(),
                    key: "UIADD3_UR_UP_UP_UR_UR_UR".into(),
                    addr: 0,
                    guard: None,
                    operands: vec![urz(), upt(), upt(), urz(), urz(), urz()],
                    modifiers: vec![],
                    ctrl: crate::ir::ControlCode {
                        stall,
                        wait_mask: wm,
                        ..Default::default()
                    },
                    hand_sched: false,
                    rsd: None,
                    raw_text: txt.into(),
                };
                if *is_pad {
                    let n = pad_count.max(1);
                    for _ in 0..n {
                        insns_with_ctrl
                            .insert(*idx, mk(2, 0, "/* uniform backward-branch pad (drain) */"));
                    }
                } else {
                    insns_with_ctrl.insert(*idx, mk(12, 0x3F, "/* loop back-edge barrier drain */"));
                }
            }
            if !inserts.is_empty() {
                for (i, insn) in insns_with_ctrl.iter_mut().enumerate() {
                    insn.addr = (i * 16) as u32;
                }
            }
        }

        // Fixup BRA targets after all insertions.
        {
            let mut addr_map: HashMap<u32, u32> = HashMap::new();
            let mut old_addr: u32 = 0;
            for insn in insns_with_ctrl.iter() {
                if insn.raw_text.contains("drain") {
                    addr_map.entry(old_addr).or_insert(insn.addr);
                } else {
                    addr_map.entry(old_addr).or_insert(insn.addr);
                    old_addr += 16;
                }
            }
            for insn in insns_with_ctrl.iter_mut() {
                let abs_imm_branch = insn.opcode == "BRA"
                    || insn.opcode == "BSSY"
                    || (insn.opcode == "WARPSYNC" && insn.opcode_full.contains("COLLECTIVE"))
                    || ((insn.opcode == "BRX" || insn.opcode == "BRXU")
                        && insn.operands.len() == 1);
                for op in insn.operands.iter_mut() {
                    if let crate::ir::Operand::BranchTarget(ref mut target) = op {
                        if let Some(&new_addr) = addr_map.get(target) {
                            *target = new_addr;
                        }
                    }
                    if let crate::ir::Operand::Imm32(ref mut v) = op {
                        if abs_imm_branch {
                            if let Some(&new_addr) = addr_map.get(&(*v as u32)) {
                                *v = new_addr as i64;
                            }
                        }
                    }
                }
            }
        }
    }

    let mut dump_stall: Option<(
        Vec<crate::stall_lower::Before>,
        Vec<crate::stall_lower::Before>,
    )> = None;

    if !fully_frozen {
        if scheduling_pass::effective_wait_drained_mode(Some(table)).is_some() {
            let constants = ref_bytes
                .and_then(|bytes| CubinFile::from_bytes(bytes.to_vec()).ok())
                .and_then(|cubin| crate::wait_drained::constants_of(&cubin, &def.name));
            crate::wait_drained::put_constants(constants);
        }
        scheduling_pass::with_kernel_regcount(def.resources.regcount, || {
            scheduling_pass::reallocate_barriers(&mut insns_with_ctrl, Some(table));
        });
        if let Some((mode, r)) = scheduling_pass::take_kind_report() {
            if verbose {
                let names = |v: &[(bool, usize)]| -> String {
                    let l: Vec<String> = v
                        .iter()
                        .take(8)
                        .map(|(rb, s)| format!("{}[{}]", if *rb { "rb" } else { "wb" }, s))
                        .collect();
                    if l.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", l.join(" "))
                    }
                };
                println!(
                    "  {}: scoreboard by kind ({}): {} read barrier(s) and {} use(s) of global loads by the clause, {} of them on another scoreboard than without it; {} went back for {} use(s) of another kind that lost theirs{}; {} still without a scoreboard of their own{}",
                    def.name,
                    mode.name(),
                    r.read,
                    r.global,
                    r.moved,
                    r.back,
                    r.lost.len(),
                    names(&r.lost),
                    r.still.len(),
                    names(&r.still)
                );
            }
        }
        if let Some((mode, r)) = crate::wait_drained::take_report() {
            if verbose {
                let mut legality = String::new();
                if r.tables > 0 {
                    legality.push_str(&format!("; {} kept for a jump table", r.tables));
                }
                if r.fields > 0 {
                    legality.push_str(&format!(
                        "; {} kept in front of a rewrite of an operand in flight",
                        r.fields
                    ));
                }
                println!(
                    "  {}: wait rule ({}): {} wait bit(s) not written: {} on an empty scoreboard | {} behind a result the word does not need; {} kept for an unmeasured set{}",
                    def.name,
                    mode.name(),
                    r.empty + r.landed,
                    r.empty,
                    r.landed,
                    r.kept,
                    legality
                );
            }
        }
        if scheduling_pass::mem_stall_from_table() {
            let settle_sm = table.target_sm() == 120
                && scheduling_pass::settle_shfl_mufu_request().unwrap_or(false);
            let (lowered, kept, alone) = scheduling_pass::settle_recycle_drains_with_opts(
                &mut insns_with_ctrl,
                settle_sm,
            );
            if verbose && lowered + kept + alone > 0 {
                println!(
                    "  {}: recycle drain: {} word(s) keep the retirement stall (producers in flight on the barrier that are not a measured set), {} take the table's value, {} left as a later pass set them",
                    def.name, kept, lowered, alone
                );
            }
        }
        let has_warp_mma = insns_with_ctrl
            .iter()
            .any(|x| matches!(x.opcode.as_str(), "QMMA" | "HMMA" | "IMMA" | "DMMA"));
        if let Some(mt) = mma_fallback_table.as_ref().filter(|_| has_warp_mma) {
            let rep = crate::dep_stall::apply(&mut insns_with_ctrl, mt);
            if verbose && rep.raised > 0 {
                println!(
                    "  {}: sm120 MMA distance legalisation: {} stalls raised by {} cycles in {} rounds",
                    def.name, rep.raised, rep.added_cycles, rep.rounds
                );
            }
        } else if dep_table.is_none()
            && env_var("CUBIT_SCHED2").is_some()
            && env_var("CUBIT_SCHED2_NOARM").is_none()
        {
            let bt = DepLatTable::barriers_only(2);
            let rep = crate::dep_stall::apply(&mut insns_with_ctrl, &bt);
            if verbose && rep.raised > 0 {
                println!(
                    "  {}: scoreboard arming: {} stalls raised by {} cycles",
                    def.name, rep.raised, rep.added_cycles
                );
            }
        }
        if let Some(dt) = &dep_table {
            let cell_rows_before = cell_rows_plain.as_ref().map(|_| insns_with_ctrl.clone());
            let dump_unpaced = env_var("CUBIT_DUMP_STALL")
                .is_some()
                .then(|| crate::stall_lower::snapshot(&insns_with_ctrl));
            if pace_unit {
                let (words, cycles) = crate::sched2_pace::apply(&mut insns_with_ctrl);
                if verbose && words > 0 {
                    println!(
                        "  {}: unit pacing: {} word(s) of the tensor loops take a stall of 2 in front of a word of their unit ({} cycles)",
                        def.name, words, cycles
                    );
                }
            }
            let before_raises = lower_stalls.then(|| crate::stall_lower::snapshot(&insns_with_ctrl));
            if let Some(unpaced) = dump_unpaced {
                dump_stall = Some((unpaced, crate::stall_lower::snapshot(&insns_with_ctrl)));
            }
            let rep = crate::dep_stall::apply(&mut insns_with_ctrl, dt);
            if verbose {
                println!(
                    "  {}: dep-latency ({}): {} stalls raised by {} cycles in {} rounds, {} pair classes priced with a default{}",
                    def.name,
                    dt.arch,
                    rep.raised,
                    rep.added_cycles,
                    rep.rounds,
                    rep.defaulted.len(),
                    if rep.defaulted.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", rep.defaulted.join(", "))
                    }
                );
                if rep.frozen_pairs > 0 {
                    println!(
                        "  {}: dep-latency: {} requirements between two hand-scheduled instructions are below the table (the author's distances, left as written)",
                        def.name, rep.frozen_pairs
                    );
                }
            }
            if !rep.unresolved.is_empty() {
                if verbose {
                    for v in rep.unresolved.iter().take(12) {
                        eprintln!(
                            "  ERROR [{}] dep-latency unresolved: {}",
                            def.name,
                            crate::dep_stall::describe(&insns_with_ctrl, v)
                        );
                    }
                }
                bail!(
                    "{}: {} fixed-latency dependencies cannot be reached with stalls on the instructions between producer and consumer (padding needed)",
                    def.name,
                    rep.unresolved.len()
                );
            }
            if let Some(before) = &before_raises {
                let raised: Vec<u8> = insns_with_ctrl.iter().map(|x| x.ctrl.stall).collect();
                let (moved, cycles) = crate::sync_class::hold_operands(&mut insns_with_ctrl);
                if verbose && moved > 0 {
                    println!(
                        "  {}: {} overwriters moved behind the operand hold of their reader ({} cycles)",
                        def.name, moved, cycles
                    );
                }
                let lr = crate::stall_lower::run(
                    &mut insns_with_ctrl,
                    dt,
                    Some(table),
                    before,
                    &raised,
                );
                if verbose {
                    println!(
                        "  {}: stall lowering: {} of {} raised word(s) lowered by {} cycles ({} operand-hold and {} simulation distances kept by name); behind it the legaliser raised {} stall(s) by {} cycle(s) and the operand hold moved {} overwriter(s){}",
                        def.name,
                        lr.lowered,
                        lr.candidates,
                        lr.cycles,
                        lr.hold_spans,
                        lr.sim_spans,
                        lr.guard_raised,
                        lr.guard_cycles,
                        lr.guard_hold,
                        match &lr.withdrawn {
                            Some(why) => format!(" -- WITHDRAWN, the schedule is the legaliser's: {why}"),
                            None => String::new(),
                        }
                    );
                }
            }
            if let (Some(plain), Some(mut shadow)) = (&cell_rows_plain, cell_rows_before) {
                let lines = crate::cell_rows::report(
                    &def.name,
                    &mut shadow,
                    &insns_with_ctrl,
                    plain,
                    dt,
                    table,
                    (pace_unit, lower_stalls),
                )?;
                if verbose {
                    for line in lines {
                        println!("{line}");
                    }
                }
            }
        }
        if env_var("CUBIT_SCHED2").is_some() {
            let blind = crate::dep_stall::blind_spots(&insns_with_ctrl);
            if !blind.is_empty() {
                if verbose {
                    println!(
                        "  {}: CUBIT_SCHED2: {} instruction(s) whose results or reads the dependency model does not see - no stall is charged for them:",
                        def.name,
                        blind.len()
                    );
                    for (i, why) in blind.iter().take(8) {
                        println!("    [{}] {} -- {}", i, insns_with_ctrl[*i].raw_text.trim(), why);
                    }
                }
                if env_var("CUBIT_SCHED2_STRICT").is_some_and(|v| !v.is_empty() && v != "0") {
                    bail!(
                        "{}: CUBIT_SCHED2_STRICT: {} instruction(s) outside the dependency model (the first: [{}] {}); build this kernel with the default scheduler",
                        def.name,
                        blind.len(),
                        blind[0].0,
                        insns_with_ctrl[blind[0].0].raw_text.trim()
                    );
                }
            }
        }
    } else if keep_barriers {
        // Barrier-preserving stall & yield re-scheduler (`CUBIT_KEEP_BARRIERS=1`):
        // Keep every instruction's original `[B:R:W]` scoreboards verbatim (0 instruction
        // insertions, 0 barrier reallocation, 0 recycle-stale delta) while re-solving
        // fixed-latency / resource / MMA stalls (`dep_stall` + `stall_lower`) and yield flags
        // (`flag_rule` in post-pass).
        let orig_barriers: Vec<(u8, u8, u8)> = insns_with_ctrl
            .iter()
            .map(|x| (x.ctrl.wait_mask, x.ctrl.read_bar, x.ctrl.write_bar))
            .collect();

        let next_is_setmaxreg: Vec<bool> = (0..insns_with_ctrl.len())
            .map(|i| {
                insns_with_ctrl
                    .get(i + 1)
                    .is_some_and(|w| matches!(w.opcode.as_str(), "USETMAXREG" | "SETMAXREG"))
            })
            .collect();
        let dt_ref = dep_table.as_ref();

        for (i, insn) in insns_with_ctrl.iter_mut().enumerate() {
            if insn.opcode == "__raw__" {
                continue;
            }
            insn.hand_sched = false;
            let op = insn.opcode.as_str();
            let is_unbarriered_varlat = insn.ctrl.write_bar == 7
                && (dt_ref.is_some_and(|dt| dt.is_variable(insn))
                    || matches!(
                        op,
                        "MUFU"
                            | "LDTM"
                            | "STTM"
                            | "LDC"
                            | "LDCU"
                            | "ULDC"
                            | "UBLKCP"
                            | "UBLKPF"
                            | "UBLKRED"
                            | "UMEMSETS"
                            | "UTMALDG"
                            | "UTMASTG"
                            | "UTMAPF"
                            | "UTMACCTL"
                            | "UTMACMDFLUSH"
                            | "UGETNEXTWORKID"
                            | "CCTL"
                            | "REDS"
                            | "CREDUX"
                            | "BREV"
                    ));
            let is_usetmaxreg_drain_nop = op == "NOP" && next_is_setmaxreg[i];
            let preserve_sync_stall = scheduling_pass::is_control_flow(op)
                || crate::sync_class::is_unlisted_transfer(insn)
                || is_unbarriered_varlat
                || is_usetmaxreg_drain_nop
                || matches!(
                    op,
                    "DEPBAR"
                        | "LDGDEPBAR"
                        | "MEMBAR"
                        | "FENCE"
                        | "BAR"
                        | "BARRIER"
                        | "SYNCS"
                        | "ARRIVES"
                        | "WARPSYNC"
                        | "ENDCOLLECTIVE"
                        | "NANOSLEEP"
                        | "YIELD"
                        | "ERRBAR"
                        | "CGAERRBAR"
                        | "USETMAXREG"
                        | "SETMAXREG"
                );
            if !preserve_sync_stall {
                insn.ctrl.stall = 1;
            }
        }

        if let Some(dt) = &dep_table {
            let dump_unpaced = env_var("CUBIT_DUMP_STALL")
                .is_some()
                .then(|| crate::stall_lower::snapshot(&insns_with_ctrl));
            if pace_unit {
                let _ = crate::sched2_pace::apply(&mut insns_with_ctrl);
            }
            let before_raises =
                lower_stalls.then(|| crate::stall_lower::snapshot(&insns_with_ctrl));
            if let Some(unpaced) = dump_unpaced {
                dump_stall = Some((unpaced, crate::stall_lower::snapshot(&insns_with_ctrl)));
            }
            let rep = crate::dep_stall::apply(&mut insns_with_ctrl, dt);
            if !rep.unresolved.is_empty() {
                bail!(
                    "{}: {} fixed-latency dependencies cannot be reached under CUBIT_KEEP_BARRIERS=1",
                    def.name,
                    rep.unresolved.len()
                );
            }
            if let Some(before) = &before_raises {
                let raised: Vec<u8> = insns_with_ctrl.iter().map(|x| x.ctrl.stall).collect();
                let _ = crate::sync_class::hold_operands(&mut insns_with_ctrl);
                let _ = crate::stall_lower::run(
                    &mut insns_with_ctrl,
                    dt,
                    Some(table),
                    before,
                    &raised,
                );
            }
        }

        // Fail-closed invariant: barriers [B:R:W] must be 100% bit-identical to input.
        for (idx, (ins, &(wm, rb, wb))) in
            insns_with_ctrl.iter().zip(orig_barriers.iter()).enumerate()
        {
            if (ins.ctrl.wait_mask, ins.ctrl.read_bar, ins.ctrl.write_bar) != (wm, rb, wb) {
                bail!(
                    "{}: CUBIT_KEEP_BARRIERS=1 internal invariant violated at insn[{idx}]",
                    def.name
                );
            }
        }
    } else if env_var("CUBIT_VERIFY").is_some() {
        scheduling_pass::verify_scoreboard_public(&insns_with_ctrl, Some(table));
    }

    Ok(ScheduledKernel {
        insns: insns_with_ctrl,
        fully_frozen: fully_frozen && !keep_barriers,
        sync_classes,
        dep_table,
        flag_rule,
        dump_stall,
    })
}

/// Apply the post-scheduling operand-hold, yield, OPEX, reuse, and flag passes.
fn schedule_directive_kernel_post(
    def: &KernelDef,
    table: &IsaTable,
    sk: &mut ScheduledKernel,
    verbose: bool,
) -> Result<()> {
    let mem_table = scheduling_pass::mem_stall_from_table();
    if (sk.sync_classes || mem_table) && !sk.fully_frozen {
        let (moved, cycles) = crate::sync_class::hold_operands(&mut sk.insns);
        if verbose && moved > 0 {
            println!(
                "  {}: {} overwriters moved behind the operand hold of their reader ({} cycles)",
                def.name, moved, cycles
            );
        }
    }

    // CR15-R1: `yield_hold_nests()` (`<n>n` / `<n>n:nodiv`) touches only non-tensor loops while
    // `tensor_yield` touches only tensor loops — 100 % disjoint, so `preset_auto_ty` composes.
    let preset_auto_ty = env_var("CUBIT_TENSOR_YIELD").is_none()
        && sk.flag_rule.is_none()
        && (scheduling_pass::yield_hold().is_none() || scheduling_pass::yield_hold_nests())
        && scheduling_pass::sm120_preset_active(Some(table));
    let eff_ty_mode = match crate::tensor_yield::mode().map_err(anyhow::Error::msg)? {
        Some(m) => Some(m),
        None if preset_auto_ty => Some(crate::tensor_yield::Mode::Auto),
        None => None,
    };
    if let Some(ty_mode) = eff_ty_mode {
        if !sk.fully_frozen {
            let keep: Vec<bool> = Vec::new();
            match ty_mode {
                crate::tensor_yield::Mode::Holds => {
                    let set = crate::tensor_yield::apply(&mut sk.insns, &keep);
                    if verbose && set > 0 {
                        println!(
                            "  {}: tensor yield: {} hold(s) of the tensor loops take the yield flag (stall 3 ..= 11)",
                            def.name, set
                        );
                    }
                }
                crate::tensor_yield::Mode::Hmma => {
                    let (t_set, a_clr) = crate::tensor_yield::apply_hmma(&mut sk.insns, &keep);
                    if verbose && (t_set > 0 || a_clr > 0) {
                        println!(
                            "  {}: tensor yield (hmma): {} tensor word(s) take Y=1, {} ALU word(s) clear Y=0",
                            def.name, t_set, a_clr
                        );
                    }
                }
                crate::tensor_yield::Mode::Auto => {
                    let (sel, set, clr) = crate::tensor_yield::apply_auto(&mut sk.insns, &keep);
                    if verbose {
                        match sel {
                            Some(crate::tensor_yield::Mode::Holds) if set > 0 => {
                                println!(
                                    "  {}: tensor yield (auto->holds): {} hold(s) of the tensor loops take the yield flag (stall 3 ..= 11)",
                                    def.name, set
                                );
                            }
                            Some(crate::tensor_yield::Mode::Hmma) if set > 0 || clr > 0 => {
                                println!(
                                    "  {}: tensor yield (auto->hmma): {} tensor word(s) take Y=1, {} ALU word(s) clear Y=0",
                                    def.name, set, clr
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    if table.target_sm() == 120 && !sk.fully_frozen {
        if let Some(y0_mode) =
            scheduling_pass::sm120_shfl_ffma_y0_request().map_err(anyhow::Error::msg)?
        {
            let (flipped, rdrop) =
                scheduling_pass::apply_sm120_shfl_ffma_y0(&mut sk.insns, y0_mode);
            if verbose && flipped > 0 {
                println!(
                    "  {}: sm120 shfl||ffma yield=0 ({:?}): {} FFMA(s) cleared hi[45] (1->0), {} .reuse dropped",
                    def.name, y0_mode, flipped, rdrop
                );
            }
        }
    }

    if table.target_sm() == 120 {
        scheduling_pass::legalize_generated_sm120_controls(&mut sk.insns);
    } else {
        for insn in sk.insns.iter_mut() {
            if insn.hand_sched {
                continue;
            }
            scheduling_pass::opex1_lop3_legalize(&insn.opcode, &mut insn.ctrl);
        }
    }

    if sk.sync_classes && !sk.fully_frozen {
        let dropped = crate::sync_class::settle_reuse(&mut sk.insns);
        if verbose && dropped > 0 {
            println!(
                "  {}: {} reuse flags dropped (the word's stall is not 1 or 2 in this schedule)",
                def.name, dropped
            );
        }
    }

    if let Some(fr) = sk.flag_rule {
        if !sk.fully_frozen {
            let eff_regs = def
                .resources
                .regcount
                .map(|n| n as usize)
                .unwrap_or_else(|| crate::tensor_yield::max_gpr_count(&sk.insns));
            if eff_regs >= fr.min_regcount {
                let labels =
                    crate::flag_rule::label_set(&def.labels, &sk.insns, def.instructions.len());
                let opts = crate::flag_rule::Options::new(fr.kinds)
                    .with_preserve_reuse(fr.preserve_reuse)
                    .with_iadd64_lookahead(fr.iadd64_lookahead)
                    .with_hold_min_stall(fr.hold_min_stall);
                let rep = crate::flag_rule::apply_with_options(&mut sk.insns, &labels, opts);
                if table.target_sm() != 120 {
                    for insn in sk.insns.iter_mut().filter(|x| !x.hand_sched) {
                        scheduling_pass::opex1_lop3_legalize(&insn.opcode, &mut insn.ctrl);
                    }
                }
                if verbose {
                    println!(
                        "  {}: flag rule ({}): {} flag(s) changed (off {} | on {}), {} reuse flag(s) dropped; flagless {} (c1 {} | c2 {} | c2n {} | c3 {})",
                        def.name,
                        fr,
                        rep.changed(),
                        rep.cleared,
                        rep.set,
                        rep.reuse_dropped,
                        rep.flagless(),
                        rep.c1,
                        rep.c2,
                        rep.c2n,
                        rep.c3
                    );
                }
            }
        }
    }

    if table.target_sm() == 103 && !sk.fully_frozen {
        let cy = crate::flag_rule::guard_sm103a_carry_yield(&mut sk.insns);
        if verbose && cy.cleared > 0 {
            println!(
                "  {}: sm_103a carry/guard yield guard: cleared Y on {} fixed-latency hold(s) (stall >= 3), {} reuse flag(s) dropped",
                def.name, cy.cleared, cy.reuse_dropped
            );
        }
    }

    if !sk.fully_frozen {
        let rg = crate::flag_rule::guard_r2ur_stage0_and_stall12_yield(&mut sk.insns);
        if verbose && (rg.cleared_r2ur > 0 || rg.cleared_stall_ge12 > 0) {
            println!(
                "  {}: RD8/RD9 yield guard: cleared Y on {} R2UR->Stage-0 and {} stall>=12 word(s), {} reuse flag(s) dropped",
                def.name, rg.cleared_r2ur, rg.cleared_stall_ge12, rg.reuse_dropped
            );
        }
    }

    // A125: run `apply_yield_hold_opts` strictly AFTER `guard_r2ur_stage0_and_stall12_yield`
    // (and after `tensor_yield` / OPEX legalisation / `settle_reuse` / `flag_rule`):
    // - `apply_yield_hold_opts` only ever clears `yield_flag: true -> false` on non-barrier,
    //   non-`.reuse` words at `stall 1..=n`, so it is monotone in `Y=0` and cannot violate
    //   RD8 (`R2UR -> Stage-0` needs >= 1 `Y=0`) or RD9 (`stall >= 12 => Y=0`).
    // - Running `guard_r2ur` first guarantees THE SWITCH'S LAW: `CUBIT_YIELD_HOLD` never
    //   pre-clears an intervening word causing `guard_r2ur` to skip an `R2UR` that the base
    //   schedule (`s2_wp`) cleared to `Y=0` and stripped `.reuse` from.
    if let Some(n) = scheduling_pass::yield_hold() {
        if !sk.fully_frozen {
            let nests = scheduling_pass::yield_hold_nests();
            let nodiv = scheduling_pass::yield_hold_nodiv();
            let frame = scheduling_pass::yield_hold_frame();
            let cleared =
                scheduling_pass::apply_yield_hold_opts(&mut sk.insns, n, nests, nodiv, frame);
            if verbose && cleared > 0 {
                println!(
                    "  {}: yield hold: {} word(s) give up the yield flag (stall 1 ..= {}{}{}{})",
                    def.name,
                    cleared,
                    n,
                    if nests { ", in the nests alone" } else { "" },
                    if nodiv { ", skipping BRA.DIV loops" } else { "" },
                    if frame { ", the frame's words too" } else { "" }
                );
            }
        }
    } else if env_var("CUBIT_YIELD_HOLD").is_none()
        && sk.flag_rule.is_none()
        && scheduling_pass::sm120_preset_active(Some(table))
        && !sk.fully_frozen
    {
        // CR15-R1: under `CUBIT_SM120_PRESET=1`, warp-specialized persistent GEMMs
        // (`max_regs >= 148`, carrying both tensor loops and non-tensor natural loops)
        // automatically apply disjoint `2n:nodiv` on non-tensor loops alongside `auto->holds`.
        let max_regs = crate::tensor_yield::max_gpr_count(&sk.insns);
        let has_tloop = scheduling_pass::tensor_loop_words(&sk.insns)
            .iter()
            .any(|&x| x);
        if max_regs >= 148 && has_tloop {
            let cleared =
                scheduling_pass::apply_yield_hold_opts(&mut sk.insns, 2, true, true, false);
            if verbose && cleared > 0 {
                println!(
                    "  {}: yield hold (preset 2n:nodiv): {} word(s) give up the yield flag (stall 1 ..= 2, in the nests alone, skipping BRA.DIV loops)",
                    def.name, cleared
                );
            }
        }
    }

    if sk.sync_classes && !sk.fully_frozen {
        for ins in sk.insns.iter_mut().filter(|x| !x.hand_sched) {
            if !(1..=2).contains(&ins.ctrl.stall) || !ins.ctrl.yield_flag {
                crate::sync_class::drop_reuse(ins);
            }
        }
    }

    // RD9 P0 post-pass invariant: zero non-frozen `sm_103a` instructions may leave post-passes
    // with `[Y=1, S12..S15]` (collapses to <=1c / 2..7c on live silicon).
    if table.target_sm() == 103 && !sk.fully_frozen {
        if let Some((idx, bad)) = sk
            .insns
            .iter()
            .enumerate()
            .find(|(_, ins)| !ins.hand_sched && ins.ctrl.stall >= 12 && ins.ctrl.yield_flag)
        {
            anyhow::bail!(
                "{}: internal soundness violation: non-frozen sm_103a instruction #{} `{}` left post-passes with [Y=1, S{:02}]",
                def.name, idx, bad.opcode_full, bad.ctrl.stall
            );
        }
    }

    Ok(())
}

fn encode_scheduled_kernel(
    kernel_name: &str,
    insns: &[Instruction],
    fully_frozen: bool,
    sync_classes: bool,
    table: &IsaTable,
    verbose: bool,
) -> (Vec<u8>, u64, u64) {
    let mut code_bytes = vec![0u8; insns.len() * 16];
    let (mut enc, mut fail) = (0u64, 0u64);

    let lower_or_kb = env_var("CUBIT_SCHED2_LOWER").as_deref() == Some("1")
        || env_var("CUBIT_KEEP_BARRIERS").as_deref() == Some("1");

    for (i, insn) in insns.iter().enumerate() {
        if insn.opcode == "__raw__" {
            if let Some(code) = insn
                .raw_text
                .strip_prefix("__raw__0x")
                .and_then(|h| u128::from_str_radix(h.trim(), 16).ok())
            {
                let off = i * 16;
                code_bytes[off..off + 8].copy_from_slice(&(code as u64).to_le_bytes());
                code_bytes[off + 8..off + 16].copy_from_slice(&((code >> 64) as u64).to_le_bytes());
                enc += 1;
            } else {
                fail += 1;
                if verbose {
                    eprintln!("  WARN [{kernel_name}]: malformed __raw__: {:?}", insn.raw_text);
                }
            }
            continue;
        }
        if verbose {
            for w in crate::encoder::errata_warnings(insn, table) {
                eprintln!("  WARN [{kernel_name}] 0x{:04x}: {w}", insn.addr);
            }
        }
        match encode_for_kernel(insn, table) {
            Ok(mut code128) => {
                let reinject = (scheduling_pass::is_static_sched_reinject(&insn.opcode)
                    && (insn.hand_sched || !fully_frozen))
                    || (sync_classes && !insn.hand_sched && !fully_frozen)
                    || (lower_or_kb
                        && insn.opcode == "DEPBAR"
                        && insn.ctrl.stall >= 4
                        && !insn.hand_sched
                        && !fully_frozen);
                if reinject {
                    let sched = crate::scheduling::encode_control_code(&insn.ctrl);
                    code128 = crate::scheduling::inject_sched_into_code128(code128, sched);
                }
                let off = i * 16;
                code_bytes[off..off + 8].copy_from_slice(&(code128 as u64).to_le_bytes());
                code_bytes[off + 8..off + 16].copy_from_slice(&((code128 >> 64) as u64).to_le_bytes());
                enc += 1;
            }
            Err(e) => {
                fail += 1;
                if verbose && fail <= 5 {
                    eprintln!(
                        "  WARN 0x{:04x} [{kernel_name}]: {e}  |  src: {:?}",
                        insn.addr, insn.raw_text
                    );
                }
            }
        }
    }

    if !fully_frozen && !sync_classes {
        scheduling_pass::apply_convergence_barriers(&mut code_bytes, insns);
    }

    (code_bytes, enc, fail)
}

fn compute_reuse_findings(
    insns: &[Instruction],
    code_bytes: &[u8],
    fail: u64,
    table: &IsaTable,
    index: Option<&DecodeIndex>,
    lazy_index: &mut Option<DecodeIndex>,
) -> (Vec<crate::store_paths::ReuseFlagFinding>, crate::store_paths::ReuseFlagCount, usize) {
    let word = |i: usize| -> u128 {
        let off = i * 16;
        let lo = u64::from_le_bytes(code_bytes[off..off + 8].try_into().unwrap());
        let hi = u64::from_le_bytes(code_bytes[off + 8..off + 16].try_into().unwrap());
        (hi as u128) << 64 | lo as u128
    };
    let n_words = insns.len();
    let flagged = (0..n_words).any(|i| (word(i) >> 122) & 7 != 0);
    let mut findings = Vec::new();
    let mut count = crate::store_paths::ReuseFlagCount::default();
    let mut undecoded = 0usize;
    if flagged && fail == 0 {
        let idx_ref: &DecodeIndex = match index {
            Some(idx) => idx,
            None => lazy_index.get_or_insert_with(|| DecodeIndex::build(table)),
        };
        let mut key_slots: HashMap<String, Vec<(u32, usize)>> = HashMap::new();
        let slots: Vec<crate::store_paths::ReuseSlots> = (0..n_words)
            .map(|i| match idx_ref.decode(word(i), insns[i].addr, table) {
                Ok(d) => {
                    let ks = key_slots.entry(d.key.clone()).or_insert_with(|| {
                        table.get_key(&d.key).map_or_else(Vec::new, |e| {
                            crate::store_paths::ReuseSlots::slots_of_key(e.mod_groups.values())
                        })
                    });
                    let mut sl = crate::store_paths::ReuseSlots::of(&d, ks);
                    sl.widen(&insns[i]);
                    sl
                }
                Err(_) => {
                    undecoded += ((word(i) >> 122) & 7 != 0) as usize;
                    crate::store_paths::ReuseSlots::default()
                }
            })
            .collect();
        (findings, count) = crate::store_paths::reuse_flag_rewrites(insns, &slots);
    }
    (findings, count, undecoded)
}

/// Assemble directive-format `.sass` (`.entry`/`.endentry`) to cubin ELF bytes in memory.
///
/// Shared by both `cubit asm` (CLI, `verbose = true`) and the PyO3 v2 functions
/// `asm_template` / `asm_standalone` (`verbose = false`).
pub fn assemble_directive_to_bytes(
    table: &IsaTable,
    sass_text: &str,
    opts: &AsmOptions<'_>,
) -> Result<AsmResult> {
    if opts.driver_abi != 12 && opts.driver_abi != 13 {
        bail!("--driver-abi must be 12 or 13 (got {})", opts.driver_abi);
    }
    crate::sb_dealias::preset_request().map_err(anyhow::Error::msg)?;

    let mut sass_file =
        parse_sass_file_str_strict(sass_text).context("failed to parse .sass file")?;

    let ref_bytes = opts.template_bytes.or(opts.eiattr_bytes);
    if let Some(bytes) = ref_bytes {
        let names: Vec<String> = sass_file
            .kernels
            .iter()
            .filter(|d| opts.only_kernel.is_none_or(|o| d.name == o))
            .map(|d| d.name.clone())
            .collect();
        validate_template_renames(bytes, &names)?;
    }

    for def in &mut sass_file.kernels {
        auto_detect_resources(def);
    }

    let tensor_class_kernels = sass_file.kernels.iter().any(|def| {
        def.instructions.iter().any(|ins| {
            matches!(
                ins.opcode.as_str(),
                "UTCHMMA"
                    | "UTCQMMA"
                    | "UTCIMMA"
                    | "UTCMXQMMA"
                    | "UDLCQMMA"
                    | "UDLCIMMA"
                    | "UDLCFIMMA"
                    | "QMMA"
                    | "UTMALDG"
                    | "UTMASTG"
                    | "UTCBAR"
                    | "TCBAR"
                    | "TPCOMMIT"
            )
        })
    });

    if sass_file.kernels.is_empty() {
        bail!("no .entry definitions found in sass file");
    }

    let mut entries: Vec<KernelEntry> = Vec::new();
    let mut declared_regcounts: BTreeMap<String, u32> = BTreeMap::new();
    let mut total_enc = 0u64;
    let mut total_fail = 0u64;
    let mut total_insns = 0u64;
    let mut reuse_index: Option<DecodeIndex> = None;

    scheduling_pass::with_dep_legaliser_follows(true, || -> Result<()> {
        for def in &sass_file.kernels {
            if let Some(only) = opts.only_kernel {
                if def.name != only {
                    continue;
                }
            }

            let mut sk = schedule_directive_kernel_pre(def, table, ref_bytes, opts.verbose)?;

            if env_var("CUBIT_DEP_VERIFY").is_some() {
                let dt = DepLatTable::for_checks(sk.dep_table.as_ref(), table.target_sm())?;
                let viol = crate::dep_stall::check(&sk.insns, &dt);
                let cells = viol.iter().filter(|v| !v.defaulted && v.kind == "raw").count();
                let arm = viol.iter().filter(|v| v.kind == "barrier-arm").count();
                let res = viol.iter().filter(|v| v.kind != "raw").count() - arm;
                let dflt = viol.iter().filter(|v| v.defaulted).count();
                if opts.verbose {
                    println!(
                        "  {}: DEP_VERIFY {} below a table cell, {} waits closer than the arming distance to their barrier's setter, {} below a resource spacing, {} below a default ({} instructions, table {})",
                        def.name,
                        cells,
                        arm,
                        res,
                        dflt,
                        sk.insns.len(),
                        dt.label()
                    );
                    let lim: usize = env_var("CUBIT_DEP_VERIFY")
                        .and_then(|s| s.parse().ok())
                        .filter(|n| *n > 1)
                        .unwrap_or(20);
                    for v in viol.iter().filter(|v| !v.defaulted && v.kind == "raw").take(lim) {
                        println!("    DEP cell {}", crate::dep_stall::describe(&sk.insns, v));
                    }
                    for v in viol.iter().filter(|v| v.kind != "raw").take(lim) {
                        println!("    DEP res  {}", crate::dep_stall::describe(&sk.insns, v));
                    }
                    for v in viol.iter().filter(|v| v.defaulted).take(lim) {
                        println!("    DEP dflt {}", crate::dep_stall::describe(&sk.insns, v));
                    }
                    let blind = crate::dep_stall::blind_spots(&sk.insns);
                    if !blind.is_empty() {
                        println!(
                            "  {}: DEP_VERIFY blind: {} instruction(s) whose results or reads the dependency model does not see (not in the counts above)",
                            def.name,
                            blind.len()
                        );
                        for (i, why) in blind.iter().take(lim) {
                            println!(
                                "    DEP blind [{}] {} -- {}",
                                i,
                                sk.insns[*i].raw_text.trim(),
                                why
                            );
                        }
                    }
                }
            }

            let mut verify_json: Option<(String, serde_json::Value)> = None;
            if let Some(path) = env_var("CUBIT_VERIFY_JSON") {
                let dt = DepLatTable::for_checks(sk.dep_table.as_ref(), table.target_sm())?;
                verify_json = Some((
                    path,
                    crate::legality::report(&def.name, &sk.insns, Some(table), &dt),
                ));
            }

            if let Some(path) = env_var("CUBIT_DEP_CELLS") {
                use std::io::Write;
                let dt = DepLatTable::for_checks(sk.dep_table.as_ref(), table.target_sm())?;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)?;
                for e in crate::dep_stall::usage(&sk.insns, &dt) {
                    writeln!(
                        f,
                        "{{\"kernel\":\"{}\",\"prod\":{},\"cons\":{},\"pc\":\"{}\",\"cc\":\"{}\",\"role\":\"{}\",\"need\":{},\"have\":{},\"kind\":\"{}\",\"defaulted\":{}}}",
                        def.name,
                        e.producer,
                        e.consumer,
                        e.producer_class,
                        e.consumer_class,
                        e.role,
                        e.need,
                        e.have,
                        e.kind,
                        e.defaulted
                    )?;
                }
                if let Some(all) = crate::guard_cells::mode().map_err(anyhow::Error::msg)? {
                    for c in crate::guard_cells::barrier_reads(&sk.insns, Some(table), all) {
                        writeln!(
                            f,
                            "{}",
                            crate::guard_cells::json_line(&def.name, &sk.insns, &c)
                        )?;
                    }
                }
            }

            if opts.verbose {
                let haz_all = env_var("CUBIT_HAZ").is_some();
                for h in scheduling_pass::report_hazards(&sk.insns) {
                    if h.frozen || haz_all {
                        eprintln!("  WARN [{}] HAZ {}", def.name, h.msg);
                    }
                }
                if haz_all {
                    let p = scheduling_pass::report_hazards_on_paths(&sk.insns);
                    for h in &p.added {
                        eprintln!("  WARN [{}] HAZ {}", def.name, h.msg);
                    }
                    if p.on_paths > 0 || p.walk_only > 0 {
                        eprintln!(
                            "  WARN [{}] HAZ paths: {} read(s) of a result some path leaves unwaited ({} of them named by the text walk too); {} read(s) the text walk names that no path of the flow graph shows",
                            def.name, p.on_paths, p.both, p.walk_only
                        );
                    }
                    let w = scheduling_pass::report_war_on_paths(&sk.insns);
                    for h in &w.found {
                        eprintln!("  WARN [{}] HAZ {}", def.name, h.msg);
                    }
                    if !w.found.is_empty() || w.not_named != [0, 0] {
                        eprintln!(
                            "  WARN [{}] HAZ paths: {} rewrite(s) of an operand in flight -- the reader a global store {}, a shared or local store {}, a load {}, another word {}; counted and not named: {} by a producer of the reader's own completion class, {} of a uniform register of a reader that is no synchronisation word ({} read barrier(s) in the text)",
                            def.name,
                            w.found.len(),
                            w.by_reader[0],
                            w.by_reader[1],
                            w.by_reader[2],
                            w.by_reader[3],
                            w.not_named[0],
                            w.not_named[1],
                            w.read_barriers
                        );
                    }
                }
            }

            schedule_directive_kernel_post(def, table, &mut sk, opts.verbose)?;

            if opts.verbose && env_var("CUBIT_DUMP_STALL").is_some() {
                match (&sk.dep_table, &sk.dump_stall) {
                    (Some(dt), Some((unpaced, first))) => {
                        for line in crate::stall_lower::dump_lines(
                            &def.name, &sk.insns, dt, first, unpaced,
                        ) {
                            eprintln!("{line}");
                        }
                    }
                    _ if sk.fully_frozen => eprintln!(
                        "STALL {}: a hand-scheduled kernel, its stalls are the author's -- nothing is printed",
                        def.name
                    ),
                    _ => eprintln!(
                        "STALL {}: CUBIT_DUMP_STALL needs CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table> (the reasons are read off the legaliser's requirements) -- nothing is printed",
                        def.name
                    ),
                }
            }

            let (code_bytes, enc, fail) = encode_scheduled_kernel(
                &def.name,
                &sk.insns,
                sk.fully_frozen,
                sk.sync_classes,
                table,
                opts.verbose,
            );

            if verify_json.is_some() || env_var("CUBIT_VERIFY").is_some() {
                let (findings, count, undecoded) = compute_reuse_findings(
                    &sk.insns,
                    &code_bytes,
                    fail,
                    table,
                    None,
                    &mut reuse_index,
                );
                if opts.verbose && env_var("CUBIT_VERIFY").is_some() {
                    use crate::store_paths::ReuseFlagFinding as F;
                    let law = findings.iter().filter(|f| f.is_finding()).count();
                    for f in findings.iter().filter(|f| f.is_finding()) {
                        eprintln!("{}", crate::store_paths::describe_reuse(&sk.insns, f));
                    }
                    if law > 0 {
                        eprintln!(
                            "CUBIT_VERIFY_REUSE: {} register(s) read through a slot with the reuse flag and written before the next reader through that slot ({} flags on {} words walked); not in the counts above",
                            law, count.flags, count.words
                        );
                    }
                    let mut apart: BTreeMap<u8, usize> = BTreeMap::new();
                    for f in findings.iter().filter(|f| !f.is_finding()) {
                        *apart.entry(f.path).or_default() += 1;
                    }
                    if !apart.is_empty() {
                        let list: Vec<String> = apart
                            .iter()
                            .map(|(k, n)| format!("{} {}", F::path_name(*k), n))
                            .collect();
                        eprintln!(
                            "CUBIT_VERIFY_REUSE: counted apart, not findings -- such a write only behind a word of the slot under a guard that does not hold or a wider operand ({} of {} flags clean on every path): {}",
                            count.clean,
                            count.flags,
                            list.join(", ")
                        );
                    }
                    if count.without_yield > 0 {
                        eprintln!(
                            "CUBIT_VERIFY_REUSE: {} of the reuse flags on a word without the yield flag (walked like the others)",
                            count.without_yield
                        );
                    }
                    if undecoded > 0 {
                        eprintln!(
                            "CUBIT_VERIFY_REUSE: {undecoded} word(s) with a reuse flag bit do not decode -- their flags are not walked"
                        );
                    }
                }
                if let Some((path, mut line)) = verify_json.take() {
                    use std::io::Write;
                    line["reuse"] =
                        crate::legality::reuse_json(&sk.insns, &findings, &count, undecoded);
                    let mut f = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&path)?;
                    writeln!(f, "{line}")?;
                }
            }

            if opts.verbose && env_var("CUBIT_VERIFY").is_some() && table.target_sm() == 120 {
                let dt = DepLatTable::for_checks(sk.dep_table.as_ref(), table.target_sm())?;
                let rep = crate::tensor_laws::check(&sk.insns, &dt);
                if rep.tensors > 0 {
                    for s in &rep.sites {
                        eprintln!("{}", crate::tensor_laws::describe(&sk.insns, s));
                    }
                    eprintln!("{}", crate::tensor_laws::summary(&rep));
                }
            }

            total_enc += enc;
            total_fail += fail;
            let n = def.instructions.len() as u64;
            total_insns += n;
            if opts.verbose {
                println!("  {}: {enc}/{n} encoded ({fail} failed)", def.name);
            }

            let meta = kernel_def_to_meta(def, &code_bytes);
            if opts.verbose {
                println!(
                    "  {}: regcount={}, params={}, barriers={}",
                    def.name,
                    meta.regcount,
                    meta.params.len(),
                    meta.num_barriers
                );
            }

            let reconfigures = sk
                .insns
                .iter()
                .any(|i| i.opcode.starts_with("USETMAXREG"));
            if opts.verbose
                && std::env::var_os("CUBIT_DISABLE_ERRATA").is_none()
                && !reconfigures
            {
                let n = meta.regcount;
                if n >= 3 {
                    let mut shadowed = Vec::new();
                    for insn in &sk.insns {
                        for op in &insn.operands {
                            if let crate::ir::Operand::Reg { num, .. } = op {
                                if *num != 255 && (*num as u32) >= n - 2 && (*num as u32) < n {
                                    shadowed.push(*num);
                                }
                            }
                        }
                    }
                    if !shadowed.is_empty() {
                        shadowed.sort_unstable();
                        shadowed.dedup();
                        let regs = shadowed
                            .iter()
                            .map(|r| r.to_string())
                            .collect::<Vec<_>>()
                            .join("/R");
                        eprintln!(
                            "  WARN {}: uses R{} with regcount={} — BUG-040/075: on sm_120 & sm_103a silicon                          only R0..R{} are usable (the last 2 registers are the granule                          shadow); these read/write as ILLEGAL (measured i115: rc=64 ->                          R62/R63 illegal, rc=66 fine). Raise the declared .reg count by 2                          or remap the affected registers.",
                            def.name,
                            regs,
                            n,
                            n - 3
                        );
                    }
                }
            }
            if opts.verbose && env_var("CUBIT_DEBUG_META").is_some() {
                eprintln!(
                    "  DBG meta: loads={:?} load_flags={:?} atom_pool_hits={:?} s2r_dest={:?} stg_desc_pos={:?}",
                    meta.merc_param_loads,
                    meta.merc_load_flags,
                    meta.merc_atom_pool_hits,
                    meta.merc_s2r_dest,
                    meta.merc_stg_desc_pos
                );
            }

            let kops: Vec<String> = sk.insns.iter().map(|i| i.opcode_full.clone()).collect();
            declared_regcounts.insert(def.name.clone(), meta.regcount);
            entries.push(KernelEntry {
                name: def.name.clone(),
                code: code_bytes,
                meta,
                mercury_stub: opts.mercury_stub.map(|s| s.to_vec()),
                opcodes: Some(kops),
            });
        }
        Ok(())
    })?;

    if entries.is_empty() {
        bail!("no kernels assembled (check --kernel filter)");
    }

    if let Some(bytes) = opts.eiattr_bytes {
        if let Ok(refmeta) = eiattr::parse_cubin_metadata(bytes) {
            for e in entries.iter_mut() {
                if let Some(rm) = refmeta.get(&e.name) {
                    if !rm.merc_syncwarp.is_empty() && e.meta.merc_syncwarp.is_empty() {
                        e.meta.merc_syncwarp =
                            ghost_lanes_proven(bytes, &e.name, &rm.merc_syncwarp, opts.verbose);
                    }
                }
            }
        }
    }

    if opts.verbose {
        if let Some(bytes) = ref_bytes {
            let entry_names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
            for dropped in template_dropped_entries(bytes, &entry_names) {
                eprintln!(
                    "  WARN: entry '{dropped}' has no matching .text section in the template \
                     and no single-kernel fallback applies — it will NOT appear in the output \
                     cubin (rename the .entry, use --kernel, or check the template)"
                );
            }
        }
    }
    if total_fail > 0 {
        let out_lbl = opts.output_label.unwrap_or("<in-memory>");
        bail!(
            "asm: {total_fail} of {total_insns} instruction(s) failed to encode;              refusing to write {out_lbl} (per-slot attempted-keys diagnostics above;              use explicit __raw__0x... lines in the sass for an intentional raw slot)"
        );
    }

    let mut verified_regcount_floor: BTreeMap<String, u32> = BTreeMap::new();
    if opts.allow_regcount_change && (opts.template_bytes.is_some() || opts.eiattr_bytes.is_some()) {
        let dec_idx = DecodeIndex::build(table);
        for e in &entries {
            if let Some(floor) = crate::elf_builder::verified_decoded_min_regcount(table, &dec_idx, &e.code) {
                verified_regcount_floor.insert(e.name.clone(), floor);
            }
        }
    }

    let resources = RebuildResources {
        declared_regcount: declared_regcounts,
        refuse_occupancy_change: !opts.allow_regcount_change,
        allow_stale_metadata: opts.allow_stale_metadata,
        relocate_positional_metadata: opts.relocate_metadata,
        verified_regcount_floor,
    };
    let mut cubin_bytes = if let Some(tmpl_bytes) = opts.template_bytes {
        preflight_param_footprint_vs_reference(tmpl_bytes, &entries, "-T", opts.verbose)?;
        let patches: Vec<CubinPatch> = entries
            .iter()
            .map(|e| (e.name.as_str(), e.code.clone(), e.mercury_stub.clone()))
            .collect();
        rebuild_cubin_with_resources(tmpl_bytes, &patches, &resources)?
    } else if let Some(ref_b) = opts.eiattr_bytes {
        preflight_param_footprint_vs_reference(ref_b, &entries, "--eiattr-from", opts.verbose)?;
        let patches: Vec<CubinPatch> = entries
            .iter()
            .map(|e| (e.name.as_str(), e.code.clone(), e.mercury_stub.clone()))
            .collect();
        rebuild_cubin_with_resources(ref_b, &patches, &resources)?
    } else if tensor_class_kernels {
        if opts.verbose {
            eprintln!(
                "note: tcgen05/TMA-class instructions present and no explicit \
                 --mercury-stub — emitting a Mercury-free cubin (driver .text \
                 fallback); the static stub does not describe these resources."
            );
        }
        build_cubin_for_arch(&entries, table.ef_flags)?
    } else {
        build_cubin_mercury_for_arch(&entries, table.ef_flags)?
    };

    if opts.driver_abi == 12 {
        rewrite_driver_abi_12(&mut cubin_bytes);
    }

    let out_meta = eiattr::parse_cubin_metadata(&cubin_bytes).unwrap_or_default();
    let kernels: Vec<AssembledKernelMeta> = entries
        .iter()
        .map(|e| {
            let regcount = out_meta
                .get(&e.name)
                .map(|m| m.regcount)
                .unwrap_or(e.meta.regcount);
            let digest = Sha256::digest(&e.code);
            let mut hex = String::with_capacity(64);
            for b in digest {
                use std::fmt::Write;
                let _ = write!(&mut hex, "{b:02x}");
            }
            AssembledKernelMeta {
                name: e.name.clone(),
                n_insns: e.code.len() / 16,
                regcount,
                declared_regcount: e.meta.regcount,
                text_sha256: hex,
            }
        })
        .collect();

    let arch = cubin_arch(&cubin_bytes)
        .or_else(|_| arch_name_from_sm(table.target_sm()))
        .unwrap_or("unknown")
        .to_string();

    Ok(AsmResult {
        cubin_bytes,
        arch,
        kernels,
        total_enc,
        total_fail,
    })
}

// ─────────────────────────── In-Memory Legality Report ───────────────────────────

/// Parse directive-format `sass_text`, schedule any non-frozen kernels under the active
/// `SchedConfig` (preserving fully-frozen kernels verbatim), and return per-kernel
/// `cubit-legality-1` JSON reports (including `flow` when `CUBIT_VERIFY_FLOW=1` and `reuse`).
pub fn legality_report_for_sass(
    table: &IsaTable,
    index: &DecodeIndex,
    sass_text: &str,
    dep_table_spec: Option<&str>,
) -> Result<Vec<serde_json::Value>> {
    crate::sb_dealias::preset_request().map_err(anyhow::Error::msg)?;
    let mut sass_file =
        parse_sass_file_str_strict(sass_text).context("failed to parse .sass file")?;
    for def in &mut sass_file.kernels {
        auto_detect_resources(def);
    }
    if sass_file.kernels.is_empty() {
        bail!("no .entry definitions found in sass file");
    }

    let explicit_dt: Option<DepLatTable> = match dep_table_spec {
        Some(spec) if !spec.is_empty() && spec != "0" => {
            Some(DepLatTable::from_spec(spec, table.target_sm())?)
        }
        _ => None,
    };

    let mut reports: Vec<serde_json::Value> = Vec::with_capacity(sass_file.kernels.len());
    let mut lazy_index: Option<DecodeIndex> = None;

    scheduling_pass::with_dep_legaliser_follows(true, || -> Result<()> {
        for def in &sass_file.kernels {
            let mut sk = schedule_directive_kernel_pre(def, table, None, false)?;
            schedule_directive_kernel_post(def, table, &mut sk, false)?;

            let check_dt = if let Some(dt) = &explicit_dt {
                dt.clone()
            } else if let Some(dt) = &sk.dep_table {
                dt.clone()
            } else {
                DepLatTable::default_for_sm(table.target_sm())?
            };

            let mut line = crate::legality::report(&def.name, &sk.insns, Some(table), &check_dt);
            let (code_bytes, _enc, fail) = encode_scheduled_kernel(
                &def.name,
                &sk.insns,
                sk.fully_frozen,
                sk.sync_classes,
                table,
                false,
            );
            let (findings, count, undecoded) = compute_reuse_findings(
                &sk.insns,
                &code_bytes,
                fail,
                table,
                Some(index),
                &mut lazy_index,
            );
            line["reuse"] = crate::legality::reuse_json(&sk.insns, &findings, &count, undecoded);
            reports.push(line);
        }
        Ok(())
    })?;

    Ok(reports)
}

#[cfg(test)]
mod warpsync_frozen_label_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn warpsync_collective_disassemble_frozen_emits_label_and_relocates_plus_0x20() {
        let table = IsaTable::load(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tables/sm120.json"),
        )
        .expect("load sm120 table");
        let index = DecodeIndex::build(&table);

        // 1. Assemble a frozen SM120 kernel containing WARPSYNC.COLLECTIVE R81, L_after
        //    and WARPSYNC.ALL.COLLECTIVE L_after2.
        let seed_sass = "\
.entry ws_reloc_test
    .reg R0-R95
    .regcount 96
    [B------:R-:W-:Y:S01] MOV R81, 0xffffffff ;
    [B------:R-:W-:-:S05] WARPSYNC.COLLECTIVE R81, L_after ;
    [B------:R-:W0:Y:S02] SHFL.IDX P5, R53, R66, R67, R80 ;
    [B0-----:R-:W-:-:S05] ENDCOLLECTIVE ;
L_after:  [B------:R-:W-:Y:S01] MOV R66, R57 ;
    [B------:R-:W-:-:S05] WARPSYNC.ALL.COLLECTIVE L_after2 ;
    [B------:R-:W-:-:S05] ENDCOLLECTIVE ;
L_after2:  [B------:R-:W-:-:S05] EXIT ;
.endentry
";
        let opts_standalone = AsmOptions {
            template_bytes: None,
            eiattr_bytes: None,
            only_kernel: None,
            mercury_stub: None,
            allow_regcount_change: false,
            allow_stale_metadata: false,
            relocate_metadata: true,
            driver_abi: 13,
            verbose: false,
            output_label: None,
        };
        let seed_res = assemble_directive_to_bytes(&table, seed_sass, &opts_standalone)
            .expect("assemble seed cubin");
        let seed_cubin = CubinFile::from_bytes(seed_res.cubin_bytes.clone()).unwrap();
        let seed_text = seed_cubin.text_bytes(0).unwrap();
        let orig_ws_word = u128::from_le_bytes(seed_text[0x10..0x20].try_into().unwrap());
        let orig_ws_all_word = u128::from_le_bytes(seed_text[0x50..0x60].try_into().unwrap());

        // 2. disassemble --frozen MUST emit symbolic L_40 and L_70 (no raw numeric targets!)
        let dis_kernels = disassemble_frozen_kernels(
            &seed_res.cubin_bytes,
            &table,
            &index,
            None,
            false,
            false,
        )
        .expect("disassemble --frozen");
        assert_eq!(dis_kernels.len(), 1);
        let frozen = &dis_kernels[0].1;
        assert!(
            frozen.contains("WARPSYNC.COLLECTIVE R81, L_40 ;"),
            "expected symbolic L_40 on WARPSYNC.COLLECTIVE:\n{frozen}"
        );
        assert!(
            frozen.contains("L_40:  [") && !frozen.contains("WARPSYNC.COLLECTIVE R81, 0x40"),
            "expected L_40 label definition and no raw numeric target:\n{frozen}"
        );
        assert!(
            frozen.contains("WARPSYNC.ALL.COLLECTIVE L_70 ;") && frozen.contains("L_70:  ["),
            "expected symbolic L_70 on WARPSYNC.ALL.COLLECTIVE:\n{frozen}"
        );

        // 3. Insert 2 prologue UMOV instructions (+0x20 B) like sasskit l2-policy:evict-first
        let prologue = "\
    [B------:R-:W-:Y:S01] UMOV UR24, URZ ;
    [B------:R-:W-:-:S13] UMOV UR25, 0x12f00000 ;
";
        let anchor = "    [B------:R-:W-:Y:S01] MOV R81, 0xffffffff ;";
        assert!(frozen.contains(anchor), "missing anchor in frozen sass:\n{frozen}");
        let shifted_sass = frozen.replacen(anchor, &format!("{prologue}{anchor}"), 1);

        // 4. Re-assemble with template cubin and verify clean +0x20 relocation
        let opts_tpl = AsmOptions {
            template_bytes: Some(&seed_res.cubin_bytes),
            eiattr_bytes: None,
            only_kernel: Some("ws_reloc_test"),
            mercury_stub: None,
            allow_regcount_change: false,
            allow_stale_metadata: false,
            relocate_metadata: true,
            driver_abi: 13,
            verbose: false,
            output_label: None,
        };
        let reloc_res = assemble_directive_to_bytes(&table, &shifted_sass, &opts_tpl)
            .expect("re-assemble relocated cubin");
        let reloc_cubin = CubinFile::from_bytes(reloc_res.cubin_bytes.clone()).unwrap();
        let reloc_text = reloc_cubin.text_bytes(0).unwrap();
        let reloc_ws_word = u128::from_le_bytes(reloc_text[0x30..0x40].try_into().unwrap());
        let reloc_ws_all_word = u128::from_le_bytes(reloc_text[0x70..0x80].try_into().unwrap());
        assert_eq!(
            reloc_ws_word, orig_ws_word,
            "PC-relative WARPSYNC.COLLECTIVE word must be identical after +0x20 shift"
        );
        assert_eq!(
            reloc_ws_all_word, orig_ws_all_word,
            "PC-relative WARPSYNC.ALL.COLLECTIVE word must be identical after +0x20 shift"
        );

        // 5. Re-disassemble relocated cubin: targets must now be L_60 and L_90!
        let dis_reloc = disassemble_frozen_kernels(
            &reloc_res.cubin_bytes,
            &table,
            &index,
            None,
            false,
            false,
        )
        .expect("re-disassemble relocated cubin");
        let frozen_reloc = &dis_reloc[0].1;
        assert!(
            frozen_reloc.contains("WARPSYNC.COLLECTIVE R81, L_60 ;")
                && frozen_reloc.contains("L_60:  ["),
            "expected relocated L_60:\n{frozen_reloc}"
        );
        assert!(
            frozen_reloc.contains("WARPSYNC.ALL.COLLECTIVE L_90 ;")
                && frozen_reloc.contains("L_90:  ["),
            "expected relocated L_90:\n{frozen_reloc}"
        );

        // 6. Legality report must have 0 warpsync_collective_targets errors on relocated kernel
        let reps = legality_report_for_sass(&table, &index, frozen_reloc, None)
            .expect("legality report");
        assert!(
            reps[0].get("warpsync_collective_targets").is_none(),
            "relocated kernel must have 0 WARPSYNC.COLLECTIVE target hazards: {}",
            reps[0]
        );
    }
}
