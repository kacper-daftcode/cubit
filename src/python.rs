//! PyO3 Python bindings for cubit.
//!
//! Usage:
//! ```python
//! import cubit
//!
//! # Encode
//! lo, hi = cubit.encode("IADD3 R5, PT, PT, R9, R4, R5 ;", addr=0)
//!
//! # Decode
//! info = cubit.decode(lo, hi, addr=0)
//! print(info["key"], info["opcode"], info["fields"])
//!
//! # Decode kernel from cubin
//! insns = cubit.decode_kernel("kernel.cubin", "my_kernel")
//! ```

#[cfg(feature = "python")]
use pyo3::prelude::*;

#[cfg(feature = "python")]
use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};

#[cfg(feature = "python")]
use std::collections::HashMap;

#[cfg(feature = "python")]
use std::path::{Path, PathBuf};

#[cfg(feature = "python")]
use std::sync::{Arc, LazyLock, RwLock};

/// Mutable table registry for the Python bindings.
///
/// M1/BARRACUDA (2026-08-20): historically the bindings loaded exactly one
/// table per process (CUBIT_TABLE env, default tables/sm120.json). BARRACUDA
/// needs native arch selection, so the active table (and its decode index)
/// are held behind a RwLock and can be switched with select_table().
/// Semantics of the legacy path are preserved for the first use.
#[cfg(feature = "python")]
struct TableState {
    /// Cache key of the active table (canonical spec/path), "" before first use.
    current: String,
    tables: HashMap<String, Arc<crate::table::IsaTable>>,
    indexes: HashMap<String, Arc<crate::decoder::DecodeIndex>>,
}

#[cfg(feature = "python")]
static TABLE_STATE: LazyLock<RwLock<TableState>> = LazyLock::new(|| {
    RwLock::new(TableState {
        current: String::new(),
        tables: HashMap::new(),
        indexes: HashMap::new(),
    })
});

/// Resolve a table spec ("sm120", "120a", "sm103a", or a JSON path) to
/// (cache-key, path). Returns Err with the attempted candidates.
#[cfg(feature = "python")]
fn resolve_table_spec(spec: &str) -> Result<(String, PathBuf), String> {
    let mut tried: Vec<String> = Vec::new();
    let p = Path::new(spec);
    // Plain JSON or the vendored `.json.gz` twin (the loader decompresses).
    if crate::table::table_file_available(p) {
        let key = p
            .canonicalize()
            .ok()
            .and_then(|c| c.to_str().map(|s| s.to_string()))
            .unwrap_or_else(|| spec.to_string());
        return Ok((key, p.to_path_buf()));
    }
    // Arch-name forms: "sm120", "120", "sm120a", "120a" -> tables/sm120(a).json
    let mut names: Vec<String> = Vec::new();
    let bare = spec.trim_start_matches("sm");
    for n in [
        spec.to_string(),
        format!("sm{bare}"),
        format!("sm{bare}a"),
        bare.to_string(),
    ] {
        if !names.contains(&n) {
            names.push(n);
        }
    }
    for n in &names {
        for dir in ["tables", concat!(env!("CARGO_MANIFEST_DIR"), "/tables")] {
            let cand = PathBuf::from(dir).join(format!("{n}.json"));
            tried.push(cand.display().to_string());
            if crate::table::table_file_available(&cand) {
                return Ok((n.clone(), cand));
            }
        }
    }
    Err(format!(
        "unknown table spec '{spec}'; tried: {}",
        tried.join(", ")
    ))
}

/// Load (or fetch from cache) the table for `key_path` and make it active.
#[cfg(feature = "python")]
fn activate_table(key: &str, path: &Path) -> Result<Arc<crate::table::IsaTable>, String> {
    let mut st = TABLE_STATE
        .write()
        .map_err(|e| format!("table state lock: {e}"))?;
    if !st.tables.contains_key(key) {
        let t = crate::table::IsaTable::load(path)
            .map_err(|e| format!("load {}: {e}", path.display()))?;
        st.tables.insert(key.to_string(), Arc::new(t));
    }
    st.current = key.to_string();
    Ok(st.tables[&st.current].clone())
}

#[cfg(feature = "python")]
fn get_table() -> Arc<crate::table::IsaTable> {
    // Fast path: an active table is already selected.
    {
        if let Ok(st) = TABLE_STATE.read() {
            if let Some(t) = st.tables.get(&st.current) {
                return t.clone();
            }
        }
    }
    // Legacy first-use semantics: 1. CUBIT_TABLE env, 2. repo tables/sm120.json.
    if let Ok(p) = std::env::var("CUBIT_TABLE") {
        if let Ok((key, path)) = resolve_table_spec(&p) {
            if let Ok(t) = activate_table(&key, &path) {
                return t;
            }
        }
    }
    if let Ok((key, path)) = resolve_table_spec("sm120") {
        if let Ok(t) = activate_table(&key, &path) {
            return t;
        }
    }
    panic!(
        "Cannot find sm120.json. Set the CUBIT_TABLE env var, call cubit.select_table(), \
         or run from the repo root (tables/sm120.json)."
    );
}

#[cfg(feature = "python")]
fn get_index() -> Arc<crate::decoder::DecodeIndex> {
    {
        if let Ok(st) = TABLE_STATE.read() {
            if let Some(i) = st.indexes.get(&st.current) {
                return i.clone();
            }
        }
    }
    let table = get_table();
    let mut st = TABLE_STATE.write().expect("table state lock");
    let cur = st.current.clone();
    st.indexes
        .entry(cur)
        .or_insert_with(|| Arc::new(crate::decoder::DecodeIndex::build(&table)))
        .clone()
}

/// Encode a SASS instruction to a 128-bit code.
/// Returns (lo64, hi64) tuple.
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (sass, addr=0))]
fn encode(sass: &str, addr: u32) -> PyResult<(u64, u64)> {
    let table = get_table();
    let insn = crate::parse_sass(sass, addr)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("parse error: {e}")))?;
    let code = crate::encoder::encode_instruction(&insn, &table)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("encode error: {e}")))?;
    let lo = (code & ((1u128 << 64) - 1)) as u64;
    let hi = (code >> 64) as u64;
    Ok((lo, hi))
}

/// Decode a 128-bit instruction code to a dict with key, opcode, mod_group, fields, scheduling.
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (lo, hi, addr=0))]
fn decode<'py>(py: Python<'py>, lo: u64, hi: u64, addr: u32) -> PyResult<Bound<'py, PyDict>> {
    let code = ((hi as u128) << 64) | (lo as u128);
    let table = get_table();
    let index = get_index();
    let decoded = index.decode(code, addr, &table)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("decode error: {e}")))?;

    let dict = PyDict::new(py);
    dict.set_item("key", &decoded.key)?;
    dict.set_item("mod_group", &decoded.mod_group)?;
    dict.set_item("opcode", &decoded.opcode)?;
    dict.set_item("addr", addr)?;

    // Fields as list of dicts
    let fields: Vec<Bound<'py, PyDict>> = decoded.fields.iter().map(|f| {
        let fd = PyDict::new(py);
        fd.set_item("name", &f.name).unwrap();
        fd.set_item("shift", f.shift).unwrap();
        fd.set_item("bits", f.bits).unwrap();
        fd.set_item("value", f.value).unwrap();
        fd.set_item("token_idx", f.token_idx).unwrap();
        fd.set_item("extraction", &f.extraction).unwrap();
        fd
    }).collect();
    dict.set_item("fields", fields)?;

    // Scheduling
    let sched = PyDict::new(py);
    sched.set_item("stall", decoded.ctrl.stall)?;
    sched.set_item("yield_flag", decoded.ctrl.yield_flag)?;
    sched.set_item("write_bar", decoded.ctrl.write_bar)?;
    sched.set_item("read_bar", decoded.ctrl.read_bar)?;
    sched.set_item("wait_mask", decoded.ctrl.wait_mask)?;
    dict.set_item("scheduling", sched)?;

    Ok(dict)
}

/// Decode all instructions from a cubin file's kernel.
/// Returns list of decoded instruction dicts.
#[cfg(feature = "python")]
#[pyfunction]
fn decode_kernel<'py>(py: Python<'py>, cubin_path: &str, kernel_name: &str) -> PyResult<Vec<Bound<'py, PyDict>>> {
    let table = get_table();
    let index = get_index();
    let cubin = crate::elf::CubinFile::load(std::path::Path::new(cubin_path))
        .map_err(|e| pyo3::exceptions::PyIOError::new_err(format!("load error: {e}")))?;

    // Find the kernel's text section
    let sec_idx = cubin.text_sections.iter()
        .position(|(name, _, _)| name.contains(kernel_name))
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err(
            format!("kernel '{}' not found. Available: {:?}", kernel_name,
                cubin.text_sections.iter().map(|(n, _, _)| n).collect::<Vec<_>>())))?;

    let (_, sec_offset, sec_size) = &cubin.text_sections[sec_idx];
    let sec_offset = *sec_offset as usize;
    let sec_size = *sec_size as usize;
    let data = &cubin.bytes[sec_offset..sec_offset + sec_size];

    let mut results = Vec::new();
    let mut offset = 0u32;
    while (offset as usize) + 16 <= data.len() {
        let lo = u64::from_le_bytes(data[offset as usize..offset as usize + 8].try_into().unwrap());
        let hi = u64::from_le_bytes(data[offset as usize + 8..offset as usize + 16].try_into().unwrap());
        let code = ((hi as u128) << 64) | (lo as u128);

        match index.decode(code, offset, &table) {
            Ok(decoded) => {
                let dict = PyDict::new(py);
                dict.set_item("addr", offset)?;
                dict.set_item("key", &decoded.key)?;
                dict.set_item("mod_group", &decoded.mod_group)?;
                dict.set_item("opcode", &decoded.opcode)?;

                let fields: Vec<Bound<'py, PyDict>> = decoded.fields.iter().map(|f| {
                    let fd = PyDict::new(py);
                    fd.set_item("name", &f.name).unwrap();
                    fd.set_item("shift", f.shift).unwrap();
                    fd.set_item("bits", f.bits).unwrap();
                    fd.set_item("value", f.value).unwrap();
                    fd
                }).collect();
                dict.set_item("fields", fields)?;

                let sched = PyDict::new(py);
                sched.set_item("stall", decoded.ctrl.stall)?;
                sched.set_item("yield_flag", decoded.ctrl.yield_flag)?;
                sched.set_item("wait_mask", decoded.ctrl.wait_mask)?;
                dict.set_item("scheduling", sched)?;

                results.push(dict);
            }
            Err(_) => {
                let dict = PyDict::new(py);
                dict.set_item("addr", offset)?;
                dict.set_item("key", "UNKNOWN")?;
                dict.set_item("raw_lo", lo)?;
                dict.set_item("raw_hi", hi)?;
                results.push(dict);
            }
        }
        offset += 16;
    }
    Ok(results)
}

/// b8 PHASE-1: static control-word readback over all .text sections of a
/// cubin. Returns one dict per kernel:
///   { "name", "n", "n_unknown", "n_canon_err", "credits_defaulted",
///     "rows": [ {addr, known, canon, key, mod_group, opcode, opcode_full,
///                stall, yield_flag, write_bar, read_bar, wait_mask,
///                credits, credits_defaulted} ] }
/// `cost_path`: m9 cost model JSON (same tables/cost_<arch>.json the M4.6
/// list scheduler consumes); pricing is credit_of on the canonical
/// render->reparse chain -- identical candidate set as the scheduler.
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (cubin_path, cost_path))]
fn prof_cubin<'py>(
    py: Python<'py>,
    cubin_path: &str,
    cost_path: &str,
) -> PyResult<Vec<Bound<'py, PyDict>>> {
    let table = get_table();
    let idx = get_index();
    let cost = crate::sched::CostModel::load(std::path::Path::new(cost_path))
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("prof: {e:#}")))?;
    let kernels = crate::prof::prof_cubin(std::path::Path::new(cubin_path), &cost, &table, &idx)
        .map_err(|e| pyo3::exceptions::PyIOError::new_err(format!("prof: {e:#}")))?;
    let mut out = Vec::new();
    for k in &kernels {
        let kd = PyDict::new(py);
        kd.set_item("name", &k.name)?;
        kd.set_item("n", k.rows.len())?;
        kd.set_item("n_unknown", k.n_unknown)?;
        kd.set_item("n_canon_err", k.n_canon_err)?;
        kd.set_item("credits_defaulted", k.credits_defaulted)?;
        let mut rows = Vec::with_capacity(k.rows.len());
        for r in &k.rows {
            let d = PyDict::new(py);
            d.set_item("addr", r.addr)?;
            d.set_item("known", r.known)?;
            d.set_item("canon", r.canon)?;
            d.set_item("key", &r.key)?;
            d.set_item("mod_group", &r.mod_group)?;
            d.set_item("opcode", &r.opcode)?;
            d.set_item("opcode_full", &r.opcode_full)?;
            d.set_item("stall", r.stall)?;
            d.set_item("yield_flag", r.yield_flag)?;
            d.set_item("write_bar", r.write_bar)?;
            d.set_item("read_bar", r.read_bar)?;
            d.set_item("wait_mask", r.wait_mask)?;
            d.set_item("credits", r.credits)?;
            d.set_item("credits_defaulted", r.credits_defaulted)?;
            d.set_item("raw_lo", r.raw_lo)?;
            d.set_item("raw_hi", r.raw_hi)?;
            rows.push(d);
        }
        kd.set_item("rows", rows)?;
        out.push(kd);
    }
    Ok(out)
}

/// Get table info.
#[cfg(feature = "python")]
#[pyfunction]
fn table_info() -> PyResult<(usize, usize)> {
    let table = get_table();
    Ok((table.num_keys(), table.num_groups()))
}

/// Convert a 128-bit instruction code to SASS assembly text.
/// Returns a string like "IADD3 R5, PT, PT, R9, R4, R5" that can be
/// fed back to encode() for a lossless round-trip.
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (lo, hi, addr=0))]
fn to_sass(lo: u64, hi: u64, addr: u32) -> PyResult<String> {
    let table = get_table();
    let index = get_index();
    let code = (lo as u128) | ((hi as u128) << 64);
    let inst = index.decode(code, addr, &table)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(
            format!("decode error: {e}")))?;
    Ok(crate::printer::to_sass(&inst))
}

/// Assemble multiple SASS instructions with label resolution.
/// Returns `(bytes, count)` where bytes is a Python bytes object.
/// Instructions can be separated by `;` or newlines.
/// Labels are supported: `label:` on its own line/token.
///
/// Example:
///   lo_bytes, count = cubit.asm("BRA end; NOP; end: EXIT", addr=0)
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (code, addr=0))]
fn asm<'py>(py: Python<'py>, code: &str, addr: u32) -> PyResult<(Bound<'py, PyBytes>, usize)> {
    let table = get_table();
    let (bytes, count) = crate::assemble(code, addr, &table)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(
            format!("assembly error: {e}")))?;
    let py_bytes = PyBytes::new(py, &bytes);
    Ok((py_bytes, count))
}

/// Select the active ISA table by arch name ("sm120", "sm103a", ...) or an
/// explicit JSON file path. All subsequent encode/decode/asm calls (and their
/// decode index) use this table. Returns `(num_keys, num_groups)`.
///
/// M1/BARRACUDA: native arch selection (previously only CUBIT_TABLE env at
/// first use). Affects the whole process; see cubit.current_table().
#[cfg(feature = "python")]
#[pyfunction]
fn select_table(spec: &str) -> PyResult<(usize, usize)> {
    let (key, path) = resolve_table_spec(spec)
        .map_err(pyo3::exceptions::PyValueError::new_err)?;
    let table = activate_table(&key, &path)
        .map_err(pyo3::exceptions::PyIOError::new_err)?;
    Ok((table.num_keys(), table.num_groups()))
}

/// Identifier (arch name or path) of the currently active ISA table.
#[cfg(feature = "python")]
#[pyfunction]
fn current_table() -> String {
    if let Ok(st) = TABLE_STATE.read() {
        if !st.current.is_empty() {
            return st.current.clone();
        }
    }
    // Materialize the legacy default so callers get a truthful answer.
    let _ = get_table();
    TABLE_STATE.read().unwrap().current.clone()
}

/// Predicate liveness over a whole .sass source (M2/BARRACUDA).
///
/// Returns one dict per kernel:
///   { "name": str, "n": int, "unknown_ops": [str],
///     "ins": [ { "addr", "op", "raw", "defs", "uses", "udefs", "uuses",
///                "live_in", "live_out", "ulive_in", "known" } ] }
/// Predicate sets are register numbers (0..6); PT/UPT never appear.
/// `mode`: "strict" (documented superset semantics, tracks UP domain too)
/// or "compat" (bit-parity with the s6 reference predcheck.py, P only).
/// Parsing is strict: any unparseable instruction line is a hard error
/// (fail-closed; index space provably matches the source).
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (text, mode="strict"))]
fn pred_liveness<'py>(
    py: Python<'py>,
    text: &str,
    mode: &str,
) -> PyResult<Vec<Bound<'py, PyDict>>> {
    let m = match mode {
        "strict" => crate::pred_liveness::XferMode::Strict,
        "compat" => crate::pred_liveness::XferMode::Compat,
        other => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unknown mode '{other}'; expected 'strict' or 'compat'"
            )))
        }
    };
    let kernels = crate::pred_liveness::liveness_file(text, m)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("liveness error: {e}")))?;
    let mut out = Vec::new();
    for k in kernels {
        let kd = PyDict::new(py);
        kd.set_item("name", &k.name)?;
        kd.set_item("n", k.ins.len())?;
        kd.set_item("unknown_ops", k.unknown_ops.clone())?;
        let mut rows = Vec::with_capacity(k.ins.len());
        for r in &k.ins {
            let d = PyDict::new(py);
            d.set_item("addr", r.addr)?;
            d.set_item("op", &r.opcode_full)?;
            d.set_item("raw", &r.raw_text)?;
            d.set_item("defs", r.defs.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("uses", r.uses.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("udefs", r.udefs.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("uuses", r.uuses.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("live_in", r.live_in.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("live_out", r.live_out.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("ulive_in", r.ulive_in.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("known", r.known)?;
            rows.push(d);
        }
        kd.set_item("ins", rows)?;
        out.push(kd);
    }
    Ok(out)
}

/// Register liveness over a whole .sass source (M3/BARRACUDA, RA substrate).
///
/// Same row shape as pred_liveness plus CFG successors. Sets:
///   defs/uses = R domain (0..254), udefs/uuses = UR domain (0..63),
///   live_in/live_out = R, ulive_in = UR, succ = CFG successor indexes.
/// Operand roles are corpus-grounded family rules (see reg_liveness.rs);
/// unknown register-carrying families are fail-closed (known=false,
/// kernel["unknown_ops"]).
#[cfg(feature = "python")]
#[pyfunction]
fn reg_liveness<'py>(py: Python<'py>, text: &str) -> PyResult<Vec<Bound<'py, PyDict>>> {
    let kernels = crate::reg_liveness::liveness_file(text)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("reg liveness error: {e}")))?;
    let mut out = Vec::new();
    for k in kernels {
        let kd = PyDict::new(py);
        kd.set_item("name", &k.name)?;
        kd.set_item("n", k.ins.len())?;
        kd.set_item("unknown_ops", k.unknown_ops.clone())?;
        let mut rows = Vec::with_capacity(k.ins.len());
        for r in &k.ins {
            let d = PyDict::new(py);
            d.set_item("addr", r.addr)?;
            d.set_item("op", &r.opcode_full)?;
            d.set_item("raw", &r.raw_text)?;
            d.set_item("succ", r.succ.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("defs", r.rdefs.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("uses", r.ruses.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("udefs", r.udefs.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("uuses", r.uuses.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("live_in", r.rlive_in.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("live_out", r.rlive_out.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("ulive_in", r.ulive_in.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
            d.set_item("known", r.known)?;
            rows.push(d);
        }
        kd.set_item("ins", rows)?;
        out.push(kd);
    }
    Ok(out)
}

/// Register-allocation pass over a whole .sass source (M4/BARRACUDA).
///
/// Modes: "identity" (M4.1), "pin" (M4.2, requires plan JSON).
/// Returns one dict per kernel:
///   name, n, r_used, ur_used, r_max, ur_max, changed, unknown_ops.
/// Raises ValueError on strict-parse failure, unknown role families,
/// plan gaps, pin-contract violations, or a nonzero change count in
/// identity mode (all fail-closed -- see ra.rs).
#[cfg(feature = "python")]
fn ra_reports<'py>(
    py: Python<'py>,
    rep: &crate::ra::RaRunReport,
) -> PyResult<Vec<Bound<'py, PyDict>>> {
    let mut out = Vec::new();
    for k in &rep.kernels {
        let kd = PyDict::new(py);
        kd.set_item("name", &k.name)?;
        kd.set_item("n", k.n_ins)?;
        kd.set_item("r_used", k.r_used.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
        kd.set_item("ur_used", k.ur_used.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
        kd.set_item("r_max", k.r_max.map(|v| v as u32))?;
        kd.set_item("ur_max", k.ur_max.map(|v| v as u32))?;
        kd.set_item("p_used", k.p_used.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
        kd.set_item("up_used", k.up_used.iter().map(|v| *v as u32).collect::<Vec<u32>>())?;
        kd.set_item("changed", k.changed)?;
        kd.set_item("unknown_ops", k.unknown_ops.clone())?;
        kd.set_item("span_notes", k.span_notes.clone())?;
        kd.set_item("span_notes_total", k.span_notes_total)?;
        out.push(kd);
    }
    Ok(out)
}

#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (text, mode="identity", plan=None))]
fn ra_plan<'py>(
    py: Python<'py>,
    text: &str,
    mode: &str,
    plan: Option<&str>,
) -> PyResult<Vec<Bound<'py, PyDict>>> {
    let parsed = build_ra_mode(mode, plan)?;
    let run = crate::ra::run_file(text, parsed)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("ra error: {e:#}")))?;
    ra_reports(py, &run.report)
}

/// Build an RaMode from the (mode, plan-json) pair, fail-closed.
#[cfg(feature = "python")]
fn build_ra_mode(mode: &str, plan: Option<&str>) -> PyResult<crate::ra::RaMode> {
    let kind = crate::ra::parse_mode_kind(mode)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("{e:#}")))?;
    match (kind, plan) {
        ("identity", None) => Ok(crate::ra::RaMode::Identity),
        ("identity", Some(_)) => Err(pyo3::exceptions::PyValueError::new_err(
            "ra: plan is only valid with mode='pin'",
        )),
        ("pin", Some(pj)) => {
            let plan: crate::ra::PinPlan = serde_json::from_str(pj).map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!("ra: bad plan JSON: {e}"))
            })?;
            Ok(crate::ra::RaMode::Pin(plan))
        }
        ("pin", None) => Err(pyo3::exceptions::PyValueError::new_err(
            "ra: mode='pin' requires a plan JSON",
        )),
        (other, _) => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "ra: mode {other:?} not handled"
        ))),
    }
}

/// M4.2: apply a pin-override plan and return (spliced_text, reports).
/// Fail-closed: validate_pin contract + splice re-parse proof inside
/// ra::run_file; any violation raises ValueError and NO text is produced.
/// M4.5: reordering-scheduler pass (identity mode). Returns
/// (output_text, per-kernel reports). Identity emits the input
/// byte-verbatim; the value is the dependency-graph census the M4.6 list
/// scheduler will consume. Fail-closed doctrine identical to the RA pass
/// (unknown operand roles / ctrl classes stop the run).
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (text, mode="identity"))]
fn sched_run<'py>(
    py: Python<'py>,
    text: &str,
    mode: &str,
) -> PyResult<(String, Vec<Bound<'py, PyDict>>)> {
    match crate::sched::parse_mode_kind(mode)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("{e:#}")))?
    {
        "identity" => {}
        "list" => {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "sched: mode 'list' carries plan+cost -- use sched_apply (M4.6)",
            ))
        }
        other => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "sched: mode {other:?} not handled"
            )))
        }
    }
    let table = get_table();
    let run = crate::sched::run_file(text, crate::sched::SchedMode::Identity, &table)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("sched error: {e:#}")))?;
    let mut out = Vec::new();
    for k in &run.report.kernels {
        let kd = PyDict::new(py);
        kd.set_item("name", &k.name)?;
        kd.set_item("n", k.n_ins)?;
        kd.set_item("anchors", k.anchors)?;
        kd.set_item("hand_sched", k.hand_sched)?;
        kd.set_item("scoreboard_bound", k.scoreboard_bound)?;
        kd.set_item("edges_total", k.edges_total)?;
        let bc = PyDict::new(py);
        for (cls, cnt) in &k.edges_by_class {
            bc.set_item(cls, cnt)?;
        }
        kd.set_item("edges_by_class", bc)?;
        kd.set_item("live_peak_r", k.live_peak_r)?;
        kd.set_item("live_peak_ur", k.live_peak_ur)?;
        kd.set_item("moved", k.moved)?;
        kd.set_item("class_fallback", k.class_fallback)?;
        out.push(kd);
    }
    Ok((run.out_text, out))
}

#[cfg(feature = "python")]
#[pyfunction]
fn ra_apply<'py>(
    py: Python<'py>,
    text: &str,
    plan: &str,
) -> PyResult<(String, Vec<Bound<'py, PyDict>>)> {
    let parsed = build_ra_mode("pin", Some(plan))?;
    let run = crate::ra::run_file(text, parsed)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("ra error: {e:#}")))?;
    let reports = ra_reports(py, &run.report)?;
    Ok((run.out_text, reports))
}

/// M4.3a: standalone IR -> text renderer (pyo3 entry). Strict parse of
/// `text`, render from structured IR, structural self-check ALWAYS on (the
/// python caller never sees unproven text). Returns the rendered text.
#[cfg(feature = "python")]
#[pyfunction]
fn render(text: &str) -> PyResult<String> {
    crate::render::run_file(text, true)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("render error: {e:#}")))
}

/// M4.3b: full allocation FROM ZERO (pyo3 entry). Strict parse -> liveness
/// span-group linear scan -> whole-kernel apply -> M4.3a render + render
/// proof. Returns (output_text, per-kernel reports incl. full stats and the
/// renaming plan maps). Fail-closed like the CLI.
/// Full register allocation from zero (`--mode full`), optionally target-aware (`target="sm120"`)
/// and/or injective (`no_share=True`).
/// Returns `(out_text, reports)` where `reports` is one dict per kernel.
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (text, target=None, no_share=false, allow_uninit_entry=false))]
fn ra_full<'py>(
    py: Python<'py>,
    text: &str,
    target: Option<&str>,
    no_share: bool,
    allow_uninit_entry: bool,
) -> PyResult<(String, Vec<Bound<'py, PyDict>>)> {
    let parsed_target = match target {
        Some(t) => Some(
            crate::ra_target::RaTarget::parse(t)
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("ra full: {e:#}")))?,
        ),
        None => None,
    };
    let opts = crate::ra::RaOptions {
        target: parsed_target,
        no_share,
        allow_uninit_entry,
    };
    let run = crate::ra::run_file_opts(text, crate::ra::RaMode::Full, &opts)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("ra full: {e:#}")))?;
    let mut out = Vec::new();
    for k in &run.report.kernels {
        let kd = PyDict::new(py);
        kd.set_item("name", &k.name)?;
        kd.set_item("n", k.n_ins)?;
        kd.set_item("changed", k.changed)?;
        if let Some(rc) = k.regcount {
            kd.set_item("regcount", rc)?;
        }
        if let Some(pl) = k.peak_live_r {
            kd.set_item("peak_live_r", pl)?;
        }
        if let Some(f) = &k.full {
            let fd = PyDict::new(py);
            fd.set_item("r_watermark", f.r.watermark)?;
            fd.set_item("r_old_max", f.r.old_max)?;
            fd.set_item("r_groups", f.r.groups)?;
            fd.set_item("ur_watermark", f.ur.watermark)?;
            fd.set_item("ur_old_max", f.ur.old_max)?;
            fd.set_item("ur_groups", f.ur.groups)?;
            fd.set_item("p_symbols", f.p.symbols)?;
            fd.set_item("p_edges", f.p.conflict_edges)?;
            fd.set_item("p_permuted", f.p.permuted)?;
            fd.set_item("up_symbols", f.up.symbols)?;
            fd.set_item("up_edges", f.up.conflict_edges)?;
            fd.set_item("up_permuted", f.up.permuted)?;
            fd.set_item("entry_pins", &f.entry_pins)?;
            fd.set_item("renamed", f.renamed)?;
            kd.set_item("full", fd)?;
        }
        if let Some(p) = &k.plan {
            let pd = PyDict::new(py);
            let rd = PyDict::new(py);
            for (a, b) in &p.r {
                rd.set_item(a, b)?;
            }
            let ud = PyDict::new(py);
            for (a, b) in &p.ur {
                ud.set_item(a, b)?;
            }
            pd.set_item("r", rd)?;
            pd.set_item("ur", ud)?;
            kd.set_item("plan", pd)?;
        }
        out.push(kd);
    }
    Ok((run.out_text, out))
}

/// M4.6: windowed list scheduling (pyo3 entry). `plan` /
/// `cost` are INLINE JSON strings (same schema as the CLI --plan/--cost
/// files: {"kernels":{"<name>":{"windows":[[s,e),...]}}} and the m9 cost
/// model section of the arch table). Returns (output_text, per-kernel
/// reports with per-window blocks). Fail-closed like the CLI.
#[cfg(feature = "python")]
#[pyfunction]
fn sched_apply<'py>(
    py: Python<'py>,
    text: &str,
    plan: &str,
    cost: &str,
) -> PyResult<(String, Vec<Bound<'py, PyDict>>)> {
    let plan: crate::sched::SchedPlan = serde_json::from_str(plan)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("sched plan JSON: {e:#}")))?;
    let cm = crate::sched::CostModel::from_str_json(cost)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("sched cost JSON: {e:#}")))?;
    let table = get_table();
    let run = crate::sched::run_file_cost(
        text,
        crate::sched::SchedMode::List(plan),
        &table,
        Some(&cm),
    )
    .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("sched error: {e:#}")))?;
    let mut out = Vec::new();
    for k in &run.report.kernels {
        let kd = PyDict::new(py);
        kd.set_item("name", &k.name)?;
        kd.set_item("n", k.n_ins)?;
        kd.set_item("anchors", k.anchors)?;
        kd.set_item("hand_sched", k.hand_sched)?;
        kd.set_item("scoreboard_bound", k.scoreboard_bound)?;
        kd.set_item("edges_total", k.edges_total)?;
        kd.set_item("live_peak_r", k.live_peak_r)?;
        kd.set_item("live_peak_ur", k.live_peak_ur)?;
        kd.set_item("moved", k.moved)?;
        kd.set_item("class_fallback", k.class_fallback)?;
        kd.set_item("credits_defaulted", k.credits_defaulted)?;
        let wl = pyo3::types::PyList::empty(py);
        for w in &k.windows {
            let wd = PyDict::new(py);
            wd.set_item("start", w.start)?;
            wd.set_item("end", w.end)?;
            wd.set_item("movers", w.movers)?;
            wd.set_item("pinned", w.pinned)?;
            let pr = PyDict::new(py);
            for (reason, cnt) in &w.pin_reasons {
                pr.set_item(reason, cnt)?;
            }
            wd.set_item("pin_reasons", pr)?;
            wd.set_item("segments", w.segments)?;
            wd.set_item("cost_before", w.cost_before)?;
            wd.set_item("cost_after", w.cost_after)?;
            wd.set_item("moved", w.moved)?;
            wd.set_item("replay", w.replay)?;
            wl.append(wd)?;
        }
        kd.set_item("windows", wl)?;
        out.push(kd);
    }
    Ok((run.out_text, out))
}

/// M5 (BARRACUDA author surface): pin/mover introspection for a scheduling
/// plan. JSON contract identical to sched_apply's plan ({"kernels": {name:
/// {"windows": [[s, e), ...]}}}); per window returns kernel/start/end,
/// movable indices, pins {idx: reason} and segments (maximal mover runs).
#[cfg(feature = "python")]
#[pyfunction]
fn sched_pins<'py>(
    py: Python<'py>,
    text: &str,
    plan: &str,
) -> PyResult<Vec<Bound<'py, PyDict>>> {
    let plan: crate::sched::SchedPlan = serde_json::from_str(plan)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("sched plan JSON: {e:#}")))?;
    let table = get_table();
    let reps = crate::sched::window_pins(text, &plan, &table)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("sched error: {e:#}")))?;
    let mut out = Vec::new();
    for w in reps {
        let wd = PyDict::new(py);
        wd.set_item("kernel", &w.kernel)?;
        wd.set_item("start", w.start)?;
        wd.set_item("end", w.end)?;
        wd.set_item("movable", w.movable)?;
        let pd = PyDict::new(py);
        for (i, r) in &w.pins {
            pd.set_item(i, r)?;
        }
        wd.set_item("pins", pd)?;
        let sl = pyo3::types::PyList::empty(py);
        for run in &w.segments {
            sl.append(run)?;
        }
        wd.set_item("segments", sl)?;
        out.push(wd);
    }
    Ok(out)
}

/// POSTFIX-103 v0 (BARRACUDA b1 / STALLSUF-1): stall-sufficiency legalizer
/// for sm_103a. `plan` is {"arch":"sm_103a","kernels":{name:{"windows":
/// [[s,e),...]}}}; `rules` is the measured rules JSON (e.g.
/// stallfix section of the arch table). Returns (output_text, per-kernel reports);
/// the output differs from the input ONLY in the stall digits of the raised
/// instructions (raise-only, cap from rules; re-parse proof inside the
/// pass). Fail-closed like the CLI: arch mismatch, unknown kernel, window
/// violations, naked instruction inside a window, guard-D1 -> ValueError,
/// and no text survives a refusal (the caller gets the exception, not text).
#[cfg(feature = "python")]
#[pyfunction]
fn stallfix_run<'py>(
    py: Python<'py>,
    text: &str,
    plan: &str,
    rules: &str,
) -> PyResult<(String, Vec<Bound<'py, PyDict>>)> {
    let plan: crate::stallfix::StallFixPlan = serde_json::from_str(plan)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("stallfix plan JSON: {e:#}")))?;
    let rules = crate::stallfix::StallRules::from_str_json(rules)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("stallfix rules JSON: {e:#}")))?;
    let run = crate::stallfix::run_file(text, &plan, &rules)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("stallfix error: {e:#}")))?;
    let mut out = Vec::new();
    for k in &run.report.kernels {
        let kd = PyDict::new(py);
        kd.set_item("name", &k.name)?;
        kd.set_item("n", k.n_ins)?;
        kd.set_item("n_annotated", k.n_annotated)?;
        kd.set_item("n_raises", k.n_raises)?;
        let wl = pyo3::types::PyList::empty(py);
        for w in &k.windows {
            wl.append((w.0, w.1))?;
        }
        kd.set_item("windows", wl)?;
        let rl = pyo3::types::PyList::empty(py);
        for r in &k.raises {
            let rd = PyDict::new(py);
            rd.set_item("ins_idx", r.ins_idx)?;
            rd.set_item("old_stall", r.old_stall)?;
            rd.set_item("new_stall", r.new_stall)?;
            let why = pyo3::types::PyList::empty(py);
            for w2 in &r.rules {
                why.append(w2)?;
            }
            rd.set_item("rules", why)?;
            rl.append(rd)?;
        }
        kd.set_item("raises", rl)?;
        let hl = pyo3::types::PyList::empty(py);
        for h in &k.hist {
            hl.append((h.old, h.new, h.count))?;
        }
        kd.set_item("hist", hl)?;
        let ac = pyo3::types::PyList::empty(py);
        for i in &k.input_above_cap {
            ac.append(i)?;
        }
        kd.set_item("input_above_cap", ac)?;
        // v1 (F-ss4): full per-kernel D1 map + legacy high-stall risk rows
        let d1l = pyo3::types::PyList::empty(py);
        for s in &k.d1_sites {
            let sd = PyDict::new(py);
            sd.set_item("prod_idx", s.prod_idx)?;
            sd.set_item("prod_op", &s.prod_op)?;
            sd.set_item("prod_stall", s.prod_stall)?;
            sd.set_item("guard_idx", s.guard_idx)?;
            sd.set_item("guard_op", &s.guard_op)?;
            sd.set_item("class", &s.class)?;
            sd.set_item("action", &s.action)?;
            d1l.append(sd)?;
        }
        kd.set_item("d1_sites", d1l)?;
        let hrl = pyo3::types::PyList::empty(py);
        for r in &k.high_stall_risk {
            let rd = PyDict::new(py);
            rd.set_item("prod_idx", r.prod_idx)?;
            rd.set_item("prod_op", &r.prod_op)?;
            rd.set_item("prod_stall", r.prod_stall)?;
            rd.set_item("guard_idx", r.guard_idx)?;
            rd.set_item("guard_op", &r.guard_op)?;
            rd.set_item("dist", r.dist)?;
            rd.set_item("class", &r.class)?;
            hrl.append(rd)?;
        }
        kd.set_item("high_stall_risk", hrl)?;
        out.push(kd);
    }
    Ok((run.out_text, out))
}

/// Python module definition.
#[cfg(feature = "python")]
/// BUG-347: read-only scoreboard verification as a machine-readable report.
/// Runs the PRODUCTION path (parse -> schedule -> reallocate_barriers) with
/// the currently-selected table, then the loop-aware verifier; per kernel
/// returns {name, n, raw, war, recycle, wrap_* (subset visible only across a
/// resolved back-edge), unresolved_edges (register-indirect / addr-less
/// control flow: loop relations unverified)}. No printing, no mutation.
#[cfg(feature = "python")]
#[pyfunction]
fn verify_report<'py>(py: Python<'py>, text: &str) -> PyResult<Vec<Bound<'py, PyDict>>> {
    crate::sb_dealias::preset_request().map_err(pyo3::exceptions::PyValueError::new_err)?;
    let table = get_table();
    let f = crate::sass_file::parse_sass_file_str_strict(text)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("parse error: {e:#}")))?;
    let mut out = Vec::new();
    for k in &f.kernels {
        let mut insns = k.instructions.clone();
        crate::scheduling_pass::schedule(&mut insns, Some(&table));
        crate::scheduling_pass::reallocate_barriers(&mut insns, Some(&table));
        // CUBIT_SCHED2: the scoreboard arming rule, as `cubit asm` runs it behind the allocator
        crate::dep_stall::apply_library_path(&mut insns);
        let rep = crate::scheduling_pass::verify_scoreboard_report(&insns, Some(&table));
        let kd = PyDict::new(py);
        kd.set_item("name", &k.name)?;
        kd.set_item("n", insns.len())?;
        kd.set_item("raw", rep.raw)?;
        kd.set_item("war", rep.war)?;
        kd.set_item("recycle", rep.recycle)?;
        kd.set_item("wrap_raw", rep.wrap_raw)?;
        kd.set_item("wrap_war", rep.wrap_war)?;
        kd.set_item("wrap_recycle", rep.wrap_recycle)?;
        kd.set_item("unresolved_edges", rep.unresolved_edges)?;
        // BUG-370 additive decomposition of unresolved_edges (347 total kept).
        kd.set_item("unresolved_reg_target", rep.unresolved_reg_target)?;
        kd.set_item("unresolved_const_base", rep.unresolved_const_base)?;
        kd.set_item("unresolved_outtarget", rep.unresolved_outtarget)?;
        kd.set_item("store_paths", rep.store_paths)?;
        kd.set_item("store_paths_bare", rep.store_paths_bare)?;
        kd.set_item("store_paths_shared_addr", rep.store_paths_shared_addr)?;
        out.push(kd);
    }
    Ok(out)
}

// ─────────────────────────── PyO3 v2 In-Memory API ───────────────────────────

#[cfg(feature = "python")]
fn py_to_json(obj: &Bound<'_, PyAny>) -> PyResult<serde_json::Value> {
    if obj.is_none() {
        return Ok(serde_json::Value::Null);
    }
    // Check PyBool before PyInt because Python `bool` is a subclass of `int`.
    if obj.is_instance_of::<PyBool>() {
        return Ok(serde_json::Value::Bool(obj.extract::<bool>()?));
    }
    if obj.is_instance_of::<PyInt>() {
        if let Ok(i) = obj.extract::<i64>() {
            return Ok(serde_json::Value::Number(i.into()));
        }
        if let Ok(u) = obj.extract::<u64>() {
            return Ok(serde_json::Value::Number(u.into()));
        }
        return Err(pyo3::exceptions::PyValueError::new_err(
            "integer out of 64-bit JSON range",
        ));
    }
    if obj.is_instance_of::<PyFloat>() {
        let f = obj.extract::<f64>()?;
        let n = serde_json::Number::from_f64(f).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("non-finite float not allowed in JSON")
        })?;
        return Ok(serde_json::Value::Number(n));
    }
    if obj.is_instance_of::<PyString>() {
        return Ok(serde_json::Value::String(obj.extract::<String>()?));
    }
    if let Ok(list) = obj.downcast::<PyList>() {
        let mut out = Vec::with_capacity(list.len());
        for item in list.iter() {
            out.push(py_to_json(&item)?);
        }
        return Ok(serde_json::Value::Array(out));
    }
    if let Ok(tup) = obj.downcast::<PyTuple>() {
        let mut out = Vec::with_capacity(tup.len());
        for item in tup.iter() {
            out.push(py_to_json(&item)?);
        }
        return Ok(serde_json::Value::Array(out));
    }
    if let Ok(dict) = obj.downcast::<PyDict>() {
        let mut map = serde_json::Map::with_capacity(dict.len());
        for (k, v) in dict.iter() {
            let ks: String = k.extract().map_err(|_| {
                pyo3::exceptions::PyValueError::new_err("JSON object keys must be strings")
            })?;
            map.insert(ks, py_to_json(&v)?);
        }
        return Ok(serde_json::Value::Object(map));
    }
    Err(pyo3::exceptions::PyValueError::new_err(format!(
        "unsupported Python value for JSON conversion: {}",
        obj.get_type().name()?
    )))
}

#[cfg(feature = "python")]
fn json_to_py<'py>(py: Python<'py>, v: &serde_json::Value) -> PyResult<Bound<'py, PyAny>> {
    match v {
        serde_json::Value::Null => Ok(py.None().into_bound(py)),
        serde_json::Value::Bool(b) => Ok(PyBool::new(py, *b).to_owned().into_any()),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any())
            } else {
                Err(pyo3::exceptions::PyValueError::new_err(
                    "invalid JSON number",
                ))
            }
        }
        serde_json::Value::String(s) => Ok(PyString::new(py, s).into_any()),
        serde_json::Value::Array(arr) => {
            let list = PyList::empty(py);
            for item in arr {
                list.append(json_to_py(py, item)?)?;
            }
            Ok(list.into_any())
        }
        serde_json::Value::Object(map) => {
            let dict = PyDict::new(py);
            for (k, val) in map {
                dict.set_item(k, json_to_py(py, val)?)?;
            }
            Ok(dict.into_any())
        }
    }
}

#[cfg(feature = "python")]
fn json_obj_to_pydict<'py>(py: Python<'py>, v: &serde_json::Value) -> PyResult<Bound<'py, PyDict>> {
    let Some(map) = v.as_object() else {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "expected JSON object",
        ));
    };
    let dict = PyDict::new(py);
    for (k, val) in map {
        dict.set_item(k, json_to_py(py, val)?)?;
    }
    Ok(dict)
}

#[cfg(feature = "python")]
fn parse_py_config(config: Option<&Bound<'_, PyDict>>) -> PyResult<crate::sched_config::SchedConfig> {
    match config {
        None => Ok(crate::sched_config::SchedConfig::default()),
        Some(d) => {
            let val = py_to_json(d.as_any())?;
            crate::sched_config::SchedConfig::from_json_value(&val)
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("{e:#}")))
        }
    }
}

#[cfg(feature = "python")]
fn asm_meta_to_py<'py>(
    py: Python<'py>,
    res: &crate::pipeline::AsmResult,
) -> PyResult<Bound<'py, PyDict>> {
    let meta = PyDict::new(py);
    meta.set_item("arch", &res.arch)?;
    let kernels = PyList::empty(py);
    for k in &res.kernels {
        let kd = PyDict::new(py);
        kd.set_item("name", &k.name)?;
        kd.set_item("n_insns", k.n_insns)?;
        kd.set_item("regcount", k.regcount)?;
        kd.set_item("text_sha256", &k.text_sha256)?;
        kernels.append(kd)?;
    }
    meta.set_item("kernels", kernels)?;
    Ok(meta)
}

/// Inspect ELF `e_flags` of a cubin and return its canonical SM architecture name
/// (`"sm_120"`, `"sm_103a"`, `"sm_100a"`, or `"sm_121a"`).
#[cfg(feature = "python")]
#[pyfunction]
fn cubin_arch(cubin_bytes: &[u8]) -> PyResult<String> {
    crate::elf::cubin_arch(cubin_bytes)
        .map(|s| s.to_string())
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("{e:#}")))
}

/// Disassemble `cubin_bytes` in memory using the active table and return
/// `{kernel_name: frozen_sass_text}` matching `cubit disassemble --frozen`.
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (cubin_bytes, kernel=None, allow_arch_mismatch=false))]
fn disassemble_frozen<'py>(
    py: Python<'py>,
    cubin_bytes: &[u8],
    kernel: Option<&str>,
    allow_arch_mismatch: bool,
) -> PyResult<Bound<'py, PyDict>> {
    let table = get_table();
    let index = get_index();
    let pairs = py
        .allow_threads(|| {
            crate::pipeline::disassemble_frozen_kernels(
                cubin_bytes,
                &table,
                &index,
                kernel,
                allow_arch_mismatch,
                false,
            )
        })
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("{e:#}")))?;

    let dict = PyDict::new(py);
    for (name, text) in pairs {
        dict.set_item(name, text)?;
    }
    Ok(dict)
}

/// Assemble directive-format `.sass` against `template_bytes` in memory under an
/// explicit `SchedConfig` dict (isolated per thread via `with_config`).
/// Returns `(cubin_bytes, {"arch": ..., "kernels": [...]})`.
#[cfg(feature = "python")]
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (sass_text, template_bytes, config=None, kernel=None, allow_regcount_change=false, allow_stale_metadata=false, driver_abi=13, relocate_metadata=false))]
fn asm_template<'py>(
    py: Python<'py>,
    sass_text: &str,
    template_bytes: &[u8],
    config: Option<&Bound<'py, PyDict>>,
    kernel: Option<&str>,
    allow_regcount_change: bool,
    allow_stale_metadata: bool,
    driver_abi: u32,
    relocate_metadata: bool,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyDict>)> {
    let cfg = parse_py_config(config)?;
    let table = get_table();
    let res = py
        .allow_threads(|| {
            crate::sched_config::with_config(&cfg, || {
                let opts = crate::pipeline::AsmOptions {
                    template_bytes: Some(template_bytes),
                    eiattr_bytes: None,
                    only_kernel: kernel,
                    mercury_stub: None,
                    allow_regcount_change,
                    allow_stale_metadata,
                    relocate_metadata,
                    driver_abi,
                    verbose: false,
                    output_label: None,
                };
                crate::pipeline::assemble_directive_to_bytes(&table, sass_text, &opts)
            })
        })
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("{e:#}")))?;

    let py_bytes = PyBytes::new(py, &res.cubin_bytes);
    let meta = asm_meta_to_py(py, &res)?;
    Ok((py_bytes, meta))
}

/// Assemble standalone directive-format `.sass` to ELF cubin bytes in memory under
/// an explicit `SchedConfig` dict (isolated per thread via `with_config`).
/// Returns `(cubin_bytes, {"arch": ..., "kernels": [...]})`.
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (sass_text, config=None, driver_abi=13))]
fn asm_standalone<'py>(
    py: Python<'py>,
    sass_text: &str,
    config: Option<&Bound<'py, PyDict>>,
    driver_abi: u32,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyDict>)> {
    let cfg = parse_py_config(config)?;
    let table = get_table();
    let res = py
        .allow_threads(|| {
            crate::sched_config::with_config(&cfg, || {
                let opts = crate::pipeline::AsmOptions {
                    template_bytes: None,
                    eiattr_bytes: None,
                    only_kernel: None,
                    mercury_stub: None,
                    allow_regcount_change: false,
                    allow_stale_metadata: false,
                    relocate_metadata: false,
                    driver_abi,
                    verbose: false,
                    output_label: None,
                };
                crate::pipeline::assemble_directive_to_bytes(&table, sass_text, &opts)
            })
        })
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("{e:#}")))?;

    let py_bytes = PyBytes::new(py, &res.cubin_bytes);
    let meta = asm_meta_to_py(py, &res)?;
    Ok((py_bytes, meta))
}

/// Parse `sass_text`, schedule any non-frozen kernels under `config` (preserving
/// frozen instructions verbatim), and run `legality::report` with `CUBIT_VERIFY_FLOW`
/// controlled by `flow` and `dep_table` (or auto-resolved from the active ISA table).
/// Returns per-kernel `cubit-legality-1` dicts.
#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (sass_text, config=None, flow=true, dep_table=None))]
fn legality_report<'py>(
    py: Python<'py>,
    sass_text: &str,
    config: Option<&Bound<'py, PyDict>>,
    flow: bool,
    dep_table: Option<&str>,
) -> PyResult<Vec<Bound<'py, PyDict>>> {
    let mut cfg = parse_py_config(config)?;
    if cfg.sync_classes.is_none() {
        cfg.sync_classes = Some(true);
    }
    cfg.verify_flow = Some(flow);
    let table = get_table();
    let index = get_index();
    let reports = py
        .allow_threads(|| {
            crate::sched_config::with_config(&cfg, || {
                crate::pipeline::legality_report_for_sass(&table, &index, sass_text, dep_table)
            })
        })
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("{e:#}")))?;

    let mut out = Vec::with_capacity(reports.len());
    for rep in &reports {
        out.push(json_obj_to_pydict(py, rep)?);
    }
    Ok(out)
}

/// Compare two `cubit-legality-1` report dicts (`seed_report` vs `cand_report`)
/// using `legality::compare`, returning the `cubit-legality-diff-1` dict with `"ok": bool`.
#[cfg(feature = "python")]
#[pyfunction]
fn legality_diff<'py>(
    py: Python<'py>,
    seed_report: &Bound<'py, PyDict>,
    cand_report: &Bound<'py, PyDict>,
) -> PyResult<Bound<'py, PyDict>> {
    let seed_val = py_to_json(seed_report.as_any())?;
    let cand_val = py_to_json(cand_report.as_any())?;
    let kernel_name = cand_val
        .get("kernel")
        .and_then(|v| v.as_str())
        .or_else(|| seed_val.get("kernel").and_then(|v| v.as_str()))
        .unwrap_or("");
    let diff = crate::legality::compare(&seed_val, &cand_val);
    let mut out = crate::legality::difference_json(kernel_name, &diff);
    if let Some(obj) = out.as_object_mut() {
        obj.insert("ok".to_string(), serde_json::Value::Bool(diff.is_clean()));
    }
    json_obj_to_pydict(py, &out)
}

/// Analyze control-flow graphs (basic blocks and natural loops) for each kernel
/// in `sass_text` via `cfg_flow::Cfg::build` + dominator/backedge analysis over `0..tail`.
#[cfg(feature = "python")]
#[pyfunction]
fn cfg_analyze<'py>(py: Python<'py>, sass_text: &str) -> PyResult<Vec<Bound<'py, PyDict>>> {
    let kernels_data = py
        .allow_threads(|| -> anyhow::Result<_> {
            let f = crate::sass_file::parse_sass_file_str_strict(sass_text)?;
            let mut res = Vec::with_capacity(f.kernels.len());
            for k in f.kernels {
                let n_insns = k.instructions.len();
                let cfg = crate::cfg_flow::Cfg::build(&k.instructions);
                let analysis = cfg.analyze();
                res.push((k.name, n_insns, cfg.tail, cfg.indirect_targets, analysis));
            }
            Ok(res)
        })
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("{e:#}")))?;

    let mut out = Vec::with_capacity(kernels_data.len());
    for (name, n_insns, tail, indirect_targets, analysis) in kernels_data {
        let kd = PyDict::new(py);
        kd.set_item("name", &name)?;
        kd.set_item("n_insns", n_insns)?;
        kd.set_item("tail", tail)?;
        kd.set_item("indirect_targets", indirect_targets)?;

        let blocks = PyList::empty(py);
        for b in &analysis.blocks {
            let bd = PyDict::new(py);
            bd.set_item("id", b.id)?;
            bd.set_item("start", b.start)?;
            bd.set_item("end", b.end)?;
            bd.set_item("succ", &b.succ)?;
            bd.set_item("pred", &b.pred)?;
            blocks.append(bd)?;
        }
        kd.set_item("blocks", blocks)?;

        let loops = PyList::empty(py);
        for l in &analysis.loops {
            let ld = PyDict::new(py);
            ld.set_item("header", l.header)?;
            let be_list = PyList::empty(py);
            for &(src, hdr) in &l.backedges {
                be_list.append((src, hdr))?;
            }
            ld.set_item("backedges", be_list)?;
            ld.set_item("body_insns", &l.body_insns)?;
            ld.set_item("start", l.start)?;
            ld.set_item("end", l.end)?;
            ld.set_item("depth", l.depth)?;
            loops.append(ld)?;
        }
        kd.set_item("loops", loops)?;
        out.push(kd);
    }
    Ok(out)
}


#[pymodule]
fn cubit(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(encode, m)?)?;
    m.add_function(wrap_pyfunction!(decode, m)?)?;
    m.add_function(wrap_pyfunction!(decode_kernel, m)?)?;
    m.add_function(wrap_pyfunction!(table_info, m)?)?;
    m.add_function(wrap_pyfunction!(select_table, m)?)?;
    m.add_function(wrap_pyfunction!(current_table, m)?)?;
    m.add_function(wrap_pyfunction!(to_sass, m)?)?;
    m.add_function(wrap_pyfunction!(asm, m)?)?;
    m.add_function(wrap_pyfunction!(pred_liveness, m)?)?;
    m.add_function(wrap_pyfunction!(reg_liveness, m)?)?;
    m.add_function(wrap_pyfunction!(ra_plan, m)?)?;
    m.add_function(wrap_pyfunction!(ra_apply, m)?)?;
    m.add_function(wrap_pyfunction!(sched_run, m)?)?;
    m.add_function(wrap_pyfunction!(sched_apply, m)?)?;
    m.add_function(wrap_pyfunction!(sched_pins, m)?)?;
    m.add_function(wrap_pyfunction!(render, m)?)?;
    m.add_function(wrap_pyfunction!(ra_full, m)?)?;
    m.add_function(wrap_pyfunction!(prof_cubin, m)?)?;

    m.add_function(wrap_pyfunction!(stallfix_run, m)?)?;
    m.add_function(wrap_pyfunction!(verify_report, m)?)?;

    m.add_function(wrap_pyfunction!(cubin_arch, m)?)?;
    m.add_function(wrap_pyfunction!(disassemble_frozen, m)?)?;
    m.add_function(wrap_pyfunction!(asm_template, m)?)?;
    m.add_function(wrap_pyfunction!(asm_standalone, m)?)?;
    m.add_function(wrap_pyfunction!(legality_report, m)?)?;
    m.add_function(wrap_pyfunction!(legality_diff, m)?)?;
    m.add_function(wrap_pyfunction!(cfg_analyze, m)?)?;
    Ok(())
}
