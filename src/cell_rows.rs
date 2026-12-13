//! `CUBIT_CELL_ROWS=<file>` (opt-in, default off; with `CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>`): rows that
//! price requirements of the dependency-latency table for ONE assembly, without changing the table.
//!
//! The table of `dep_stall` prices a pair by its cell and, where no dense census gave it a cell, by a default.
//! A default is the largest dense value of its kind: the vendor's own text, and probes of silicon, stand below it
//! at many pairs. A number below a default or a census cell does not go into the table before it is a measured
//! law -- it goes into a file of rows, read only when the variable names it:
//!
//! * **a row is a cell for the build that reads it** -- `producer`, `consumer`, `role`, `L` as in the table.
//!   It prices a requirement as a cell of the table would: the role it names; a role `<r>h` that has no cell of
//!   its own by the row of `<r>`; a role the scan cannot resolve (`*`) by the LARGEST number the pair then
//!   holds. The table file is not touched, and without the variable nothing here runs;
//! * **a row acts on the forms it names** -- `consumer_forms` and `producer_forms` list the words a row was read
//!   at, each as [`form`] writes a word: the opcode with its modifiers and the kinds of its sources
//!   (`IADD.64 R,R`, `IADD.64 R,imm`, `MOV RZ`). A requirement whose consumer is not of the row's forms keeps
//!   today's number. So does one whose producer is not of them -- unless the vendor's own text of the kernel
//!   (`CUBIT_CELL_ROWS_HIS=<file>`: the read-only dump `CUBIT_DEP_CELLS` of that text) holds the same
//!   requirement at the same two words at the row's `L` or nearer: the build then stands nowhere nearer than
//!   the row's number and than the vendor's practice at those words. A row without the lists is as wide as
//!   its class;
//! * **a row only lowers, and never below what is measured** -- refused by name: a row at or above today's
//!   number, a row on a cell that carries a silicon note (for `*`: below any such cell of the pair), a row below
//!   the number of a producer form, a row below its own `floor` (the place of a law the table does not hold),
//!   a key twice, a tensor producer, an unknown kind, role or field;
//! * **two kinds** -- a `law` row names the probe digests it stands on (`evidence`: file, sha256, request) and
//!   the assembly READS them: the digest must be the one named, of the table's architecture, and hold the
//!   request with the row's own key, complete, with a binding floor at or below `L`, a wrong rung below the floor
//!   in every condition and a stale control where the digest holds one; and the runs must be three -- the Server
//!   Edition card, the Workstation Edition card at a fast clock, and that card under its power cap. A `trial`
//!   row carries no evidence; the assembly names the file's trial rows and says that the build is no law.
//!
//! Under the variable `cubit asm` prints the file, one line a row (today's number and the row's, the
//! requirements it prices by the consumer's form), one line a requirement whose need a row changed and that
//! stands nearer than its old need (the two words, the class, the need before and behind, every word between
//! them whose stall moved), and the totals against the same assembly without the file. "Before" is measured:
//! the table path runs once more on a copy of the same words with the table as it is without the rows
//! ([`report`]); the copy writes nothing into the product.

use crate::dep_edition::{CAP_LIMIT_W, CAP_MIN_DRAW_W, FAST_CLOCK_MIN_MHZ};
use crate::dep_stall::{self as ds, DepLatTable};
use crate::ir::{Instruction, Operand};
use crate::table::IsaTable;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

/// The schema word of a rows file.
pub const SCHEMA: &str = "cubit-cell-rows-1";

/// One probe digest a `law` row stands on: a path (absolute, or beside the rows file), the sha256 of its
/// bytes, and the id of the request in it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    pub file: String,
    pub sha256: String,
    pub request: String,
}

/// One row of a file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    /// `law` or `trial`.
    pub kind: String,
    pub producer: String,
    pub consumer: String,
    pub role: String,
    #[serde(rename = "L")]
    pub l: u8,
    /// The forms of the consumer the row was read at (empty: every form of the class).
    #[serde(default)]
    pub consumer_forms: Vec<String>,
    /// The forms of the producer the row was read at (empty: every form of the class).
    #[serde(default)]
    pub producer_forms: Vec<String>,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
    /// A distance the row never goes below, with the name of the law it is (`floor_by`).
    #[serde(default)]
    pub floor: Option<u8>,
    #[serde(default)]
    pub floor_by: Option<String>,
    /// Where a `trial` row's number was read.
    #[serde(default)]
    pub read_at: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileJson {
    schema: String,
    arch: String,
    name: String,
    #[serde(default)]
    #[allow(dead_code)]
    comment: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    sources: Option<serde_json::Value>,
    rows: Vec<Row>,
}

/// The rows of one accepted file, as the table carries them.
#[derive(Debug, Clone)]
pub struct Rows {
    pub name: String,
    /// The sha256 of the file's bytes.
    pub sha256: String,
    pub rows: Vec<Row>,
    /// Today's number of each row's class, read off the table before the rows entered.
    pub today: Vec<u8>,
    /// The table's own cells of every pair a row names: (role, number).
    pair_cells: BTreeMap<(String, String), Vec<(String, u8)>>,
    /// The vendor's own text of the kernel (`CUBIT_CELL_ROWS_HIS`), where one is named.
    pub his: Option<His>,
}

/// `CUBIT_CELL_ROWS_HIS=<file>`: the vendor's own text of the kernel that is assembled, as the read-only dump
/// `CUBIT_DEP_CELLS` gives it (one JSON line a requirement, with the distance his schedule gives the pair).
/// A row that names `producer_forms` reaches a requirement whose producer is of another form only where his
/// text holds the same requirement at the same two words at the row's `L` or nearer: the build then stands
/// nowhere nearer than the measured floor and than the vendor's practice in that kernel.
#[derive(Debug, Clone)]
pub struct His {
    /// The sha256 of the dump's bytes.
    pub sha256: String,
    /// The kernel the dump names.
    pub kernel: String,
    /// (producer word, consumer word) -> (the roles as the dump joins them, his distance).
    have: HashMap<(usize, usize), Vec<(String, u8)>>,
    /// The class the dump gives every word it names.
    classes: HashMap<usize, String>,
}

impl His {
    fn read(path: &str) -> anyhow::Result<His> {
        let bytes = std::fs::read(path).map_err(|e| anyhow::anyhow!("CUBIT_CELL_ROWS_HIS: cannot read {path}: {e}"))?;
        let sha256 = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        let mut his = His { sha256, kernel: String::new(), have: HashMap::new(), classes: HashMap::new() };
        for (n, line) in String::from_utf8_lossy(&bytes).lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
            let v: serde_json::Value = serde_json::from_str(line).map_err(|e| anyhow::anyhow!("CUBIT_CELL_ROWS_HIS {path}, line {}: {e}", n + 1))?;
            if v["kind"].as_str() != Some("raw") {
                continue;
            }
            let field = |k: &str| v[k].as_str().map(str::to_string).ok_or_else(|| anyhow::anyhow!("CUBIT_CELL_ROWS_HIS {path}, line {}: no `{k}`", n + 1));
            let place = |k: &str| v[k].as_u64().map(|x| x as usize).ok_or_else(|| anyhow::anyhow!("CUBIT_CELL_ROWS_HIS {path}, line {}: no `{k}`", n + 1));
            let kernel = field("kernel")?;
            if his.kernel.is_empty() {
                his.kernel = kernel;
            } else if his.kernel != kernel {
                anyhow::bail!("CUBIT_CELL_ROWS_HIS {path}: the dump names two kernels, `{}` and `{kernel}`", his.kernel);
            }
            let (p, c) = (place("prod")?, place("cons")?);
            for (at, class) in [(p, field("pc")?), (c, field("cc")?)] {
                if his.classes.insert(at, class.clone()).is_some_and(|was| was != class) {
                    anyhow::bail!("CUBIT_CELL_ROWS_HIS {path}, line {}: word {at} has two classes", n + 1);
                }
            }
            let have = v["have"].as_u64().ok_or_else(|| anyhow::anyhow!("CUBIT_CELL_ROWS_HIS {path}, line {}: no `have`", n + 1))?;
            his.have.entry((p, c)).or_default().push((field("role")?, have.min(255) as u8));
        }
        Ok(his)
    }

    /// His distance of the requirement between two words in one role (the nearest, where he reads it twice).
    fn distance(&self, at: (usize, usize), role: &str) -> Option<u8> {
        self.have.get(&at)?.iter().filter(|(roles, _)| roles.split('+').any(|r| r == role)).map(|(_, h)| *h).min()
    }
}

/// `CUBIT_CELL_ROWS` as written: the path of the file; `None` when unset, empty or `0`.
pub fn request() -> Option<String> {
    crate::sched_config::env_var("CUBIT_CELL_ROWS").filter(|v| !v.is_empty() && v != "0")
}

/// A word as a row names it: the opcode with its modifiers and the kinds of its sources -- every operand but
/// the destination slot (the first operand of a word that writes it). `R` a register, `RZ` the zero register,
/// `UR` | `URZ` a uniform register, `P` | `UP` a predicate, `imm` an immediate, `mem` | `c[]` | `desc` a memory
/// operand, `L` a target, `B` a barrier, `SR` a system register. A guard is no part of the form.
pub fn form(ins: &Instruction) -> String {
    let dests = crate::scheduling_pass::dest_regs(ins);
    let mut kinds: Vec<&str> = Vec::new();
    for (pos, o) in ins.operands.iter().enumerate() {
        if pos == 0 {
            let written = match o {
                Operand::Reg { num, .. } => dests.contains(&(false, *num as u16)),
                Operand::UReg { num, .. } => dests.contains(&(true, *num as u16)),
                Operand::Pred { num, .. } => dests.contains(&(false, ds::KEY_PRED + *num as u16)),
                Operand::UPred { num, .. } => dests.contains(&(true, crate::scheduling_pass::UPRED_KEY + *num as u16)),
                _ => false,
            };
            if written {
                continue;
            }
        }
        kinds.push(match o {
            Operand::Reg { num: 255, .. } => "RZ",
            Operand::Reg { .. } => "R",
            Operand::UReg { is_zero: true, .. } => "URZ",
            Operand::UReg { .. } => "UR",
            Operand::Pred { .. } => "P",
            Operand::UPred { .. } => "UP",
            Operand::Imm32(_) | Operand::Imm64(_) | Operand::FloatImm(_) => "imm",
            Operand::Addr { .. } => "mem",
            Operand::ConstMem { .. } => "c[]",
            Operand::Desc { .. } => "desc",
            Operand::BranchTarget(_) | Operand::Label(_) => "L",
            Operand::Barrier(_) => "B",
            Operand::SysReg(_) => "SR",
        });
    }
    format!("{} {}", ins.opcode_full, kinds.join(",")).trim_end().to_string()
}

fn key_text(r: &Row) -> String {
    format!("{} -> {} {}", r.producer, r.consumer, r.role)
}

/// A role word of the table: `r<n>`, `a<n>`, either with `h`; `u<n>`; `g`, `gc`, `p`; `*`.
fn is_role(role: &str) -> bool {
    if matches!(role, "*" | "g" | "gc" | "p") {
        return true;
    }
    let (head, digits) = role.split_at(role.len().min(1));
    let plain = digits.strip_suffix('h').filter(|_| head != "u").unwrap_or(digits);
    matches!(head, "r" | "a" | "u") && !plain.is_empty() && plain.bytes().all(|b| b.is_ascii_digit())
}

/// What a row stands on at one requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// Both words are of the forms the row names (or the row names none).
    Forms,
    /// The consumer is of the row's forms, the producer is not, and the vendor's own text holds the same
    /// requirement at the same two words at this distance -- the row's `L` or nearer.
    His(u8),
}

impl Rows {
    /// Whether the row holds a requirement in `role` between the two words, and on what: the consumer's form
    /// must be one the row names; the producer's too -- or the vendor's own text (`his`) holds the requirement
    /// at the same two words (`at`) at the row's `L` or nearer. A list that is empty names every form.
    fn holds(&self, row: &Row, (prod, cons): (&Instruction, &Instruction), at: Option<(usize, usize)>, role: &str) -> Option<Basis> {
        if !(row.consumer_forms.is_empty() || row.consumer_forms.contains(&form(cons))) {
            return None;
        }
        if row.producer_forms.is_empty() || row.producer_forms.contains(&form(prod)) {
            return Some(Basis::Forms);
        }
        let d = self.his.as_ref()?.distance(at?, role)?;
        (d <= row.l).then_some(Basis::His(d))
    }

    /// What the rows say for one role of one requirement -- as cells of the table would: the row of the role;
    /// for `<r>h` without a cell of its own (`own`) the row of `<r>`; for `*` the largest number of the pair --
    /// the rows that hold the two words and the table's cells no such row replaces. `None`: no row speaks,
    /// the table prices the requirement as it does today.
    pub(crate) fn price(&self, pc: &str, cc: &str, role: &str, own: bool, words: (&Instruction, &Instruction), at: Option<(usize, usize)>) -> Option<u8> {
        let of_pair: Vec<&Row> = self.rows.iter().filter(|r| r.producer == pc && r.consumer == cc).collect();
        if of_pair.is_empty() {
            return None;
        }
        let held: Vec<&Row> = of_pair.into_iter().filter(|r| self.holds(r, words, at, role).is_some()).collect();
        if let Some(r) = held.iter().find(|r| r.role == role) {
            return Some(r.l);
        }
        if own {
            return None;
        }
        if let Some(low) = role.strip_suffix('h') {
            return held.iter().find(|r| r.role == low).map(|r| r.l);
        }
        if role == "*" && !held.is_empty() {
            let cells = self.pair_cells.get(&(pc.to_string(), cc.to_string()));
            let kept = cells.into_iter().flatten().filter(|(cr, _)| !held.iter().any(|r| &r.role == cr)).map(|(_, l)| *l);
            return held.iter().map(|r| r.l).chain(kept).max();
        }
        None
    }
}

/// Which run a probe digest is, from its own `conditions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Run {
    Server,
    Fast,
    Capped,
}

fn number(v: &serde_json::Value) -> Option<f64> {
    match v {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.split_whitespace().next().and_then(|x| x.parse().ok()),
        _ => None,
    }
}

fn classify(doc: &serde_json::Value) -> Result<Run, String> {
    let c = &doc["conditions"];
    let gpu = c["gpu"].as_str().unwrap_or("");
    if gpu.contains("Server Edition") {
        return Ok(Run::Server);
    }
    if !gpu.contains("Workstation Edition") {
        return Err(format!("the card `{gpu}` is neither card model of the rule"));
    }
    if number(&c["power_limit"]).is_some_and(|w| (w - CAP_LIMIT_W).abs() < 0.5) && c["power_median_w"].as_f64().is_some_and(|w| w >= CAP_MIN_DRAW_W) {
        return Ok(Run::Capped);
    }
    if c["clock_busy_mean_mhz"].as_f64().is_some_and(|m| m >= FAST_CLOCK_MIN_MHZ) {
        return Ok(Run::Fast);
    }
    Err("a Workstation Edition run in neither clock state (not at a fast clock, not under the power cap)".to_string())
}

/// One digest of one `law` row -> the run it is; `Err` = why the row cannot stand on it.
fn read_run(row: &Row, ev: &EvidenceRef, dir: &Path, arch: &str) -> Result<Run, String> {
    let path = if Path::new(&ev.file).is_absolute() { Path::new(&ev.file).to_path_buf() } else { dir.join(&ev.file) };
    let bytes = std::fs::read(&path).map_err(|e| format!("cannot be read: {e}"))?;
    let digest: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    if digest != ev.sha256 {
        return Err(format!("sha256 is {digest}, the row names {}", ev.sha256));
    }
    let doc: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| format!("not JSON: {e}"))?;
    if doc["arch"].as_str() != Some(arch) {
        return Err(format!("measured for {}, the table is for {arch}", doc["arch"]));
    }
    let run = classify(&doc)?;
    let id = ev.request.as_str();
    let requests = doc["requests"].as_array().ok_or("holds no requests")?;
    let req = requests.iter().find(|q| q["id"].as_str() == Some(id)).ok_or_else(|| format!("has no request `{id}`"))?;
    if req["errors"].as_u64() != Some(0) || req["skipped_kernels"].as_u64() != Some(0) {
        return Err(format!("request `{id}` is incomplete (launch errors or kernels not launched)"));
    }
    let cell = &req["table_cell"];
    let of = |k: &str| cell[k].as_str().unwrap_or("?").to_string();
    if (of("producer"), of("consumer"), of("role")) != (row.producer.clone(), row.consumer.clone(), row.role.clone()) {
        return Err(format!("request `{id}` is of the key {} -> {} {}, not the row's", of("producer"), of("consumer"), of("role")));
    }
    if req["floor"]["oracle_failures"].as_array().is_none_or(|a| !a.is_empty()) {
        return Err(format!("request `{id}` has a failed control"));
    }
    let floor = req["floor"]["binding"].as_u64().ok_or_else(|| format!("request `{id}` shows no floor"))?;
    if floor > u64::from(row.l) {
        return Err(format!("request `{id}` reads a binding floor {floor}, above the row's L {}", row.l));
    }
    let series = req["series"].as_array().filter(|a| !a.is_empty()).ok_or_else(|| format!("request `{id}` has no series"))?;
    for s in series {
        let occ = s["occupancy"].as_str().unwrap_or("?");
        let own = s["floor"].as_u64().ok_or_else(|| format!("request `{id}`, {occ}: no floor"))?;
        let below = s["not_good"].as_object().is_some_and(|m| m.keys().filter_map(|d| d.parse::<u64>().ok()).any(|d| d < own));
        if !below {
            return Err(format!("request `{id}`, {occ}: no wrong rung below the floor -- a ladder without one shows no floor"));
        }
    }
    let control = format!("{id}_c");
    if let Some(c) = requests.iter().find(|q| q["id"].as_str() == Some(control.as_str())) {
        let stale = c["series"].as_array().is_some_and(|a| !a.is_empty() && a.iter().all(|s| s["good_at"].as_array().is_some_and(|g| g.is_empty())));
        if !stale {
            return Err(format!("the control `{control}` is not stale"));
        }
    }
    Ok(run)
}

/// Every reason one row is refused (empty: the row enters).
fn problems_of(base: &DepLatTable, row: &Row, dir: &Path, seen: &mut HashSet<(String, String, String)>) -> Vec<String> {
    let mut out = Vec::new();
    let key = key_text(row);
    let mut no = |why: String| out.push(format!("row {key}: {why}"));
    if !matches!(row.kind.as_str(), "law" | "trial") {
        no(format!("kind `{}` is neither `law` nor `trial`", row.kind));
    }
    if !is_role(&row.role) {
        no(format!("`{}` is no role of the table", row.role));
        return out;
    }
    if !seen.insert((row.producer.clone(), row.consumer.clone(), row.role.clone())) {
        no("the key stands twice".to_string());
    }
    if base.names_tensor_class(&row.producer) {
        no("the results of a tensor word are priced by the tensor rows of the table, never by a cell".to_string());
    }
    let today = base.class_number(&row.producer, &row.consumer, &row.role);
    if row.l == 0 || row.l >= today {
        no(format!("L {} is not below today's {today} -- a row only lowers", row.l));
    }
    for (role, l, measured) in base.pair_cells(&row.producer, &row.consumer) {
        if measured && (role == row.role || (row.role == "*" && row.l < l)) {
            no(format!("the table holds the cell {role} with a silicon note at {l} -- a row never undercuts a measured cell"));
        }
    }
    if let Some(f) = base.form_number(&row.producer, &row.consumer, &row.role).filter(|f| row.l < *f) {
        no(format!("the producer form {} holds {f} -- a row never undercuts it", row.producer));
    }
    if let Some(f) = row.floor.filter(|f| row.l < *f) {
        no(format!("L {} is below the row's own floor {f} ({})", row.l, row.floor_by.as_deref().unwrap_or("no law named")));
    }
    if row.kind == "law" {
        if row.evidence.is_empty() {
            no("a `law` row names no evidence".to_string());
        }
        let mut runs = Vec::new();
        for ev in &row.evidence {
            match read_run(row, ev, dir, &base.arch) {
                Ok(run) => runs.push(run),
                Err(why) => no(format!("evidence {}: {why}", ev.file)),
            }
        }
        if !row.evidence.is_empty() {
            for (run, text) in [
                (Run::Server, "the Server model"),
                (Run::Fast, "the Workstation model at a fast clock"),
                (Run::Capped, "the Workstation model under the power cap"),
            ] {
                if !runs.contains(&run) {
                    no(format!("no run of {text} among its evidence"));
                }
            }
        }
    }
    out
}

/// The table under the rows of the file `path`. Refused: a file that cannot be read or is not of the schema,
/// another architecture, a table that already carries rows, and every row with a reason of the module's list.
pub fn load(mut base: DepLatTable, path: &str) -> anyhow::Result<DepLatTable> {
    let bytes = std::fs::read(path).map_err(|e| anyhow::anyhow!("CUBIT_CELL_ROWS: cannot read {path}: {e}"))?;
    let file: FileJson = serde_json::from_slice(&bytes).map_err(|e| anyhow::anyhow!("CUBIT_CELL_ROWS {path}: {e}"))?;
    if file.schema != SCHEMA {
        anyhow::bail!("CUBIT_CELL_ROWS {path}: schema `{}` is not `{SCHEMA}`", file.schema);
    }
    let mut problems = Vec::new();
    if file.arch != base.arch {
        problems.push(format!("the rows are for {} and the table for {}", file.arch, base.arch));
    }
    if base.rows().is_some() {
        problems.push("the table already carries rows".to_string());
    }
    let dir = Path::new(path).parent().unwrap_or(Path::new("."));
    let mut seen = HashSet::new();
    for row in &file.rows {
        problems.extend(problems_of(&base, row, dir, &mut seen));
    }
    if !problems.is_empty() {
        anyhow::bail!("cell rows `{}` refused: {}", file.name, problems.join("; "));
    }
    let today = file.rows.iter().map(|r| base.class_number(&r.producer, &r.consumer, &r.role)).collect();
    let mut pair_cells = BTreeMap::new();
    for r in &file.rows {
        pair_cells
            .entry((r.producer.clone(), r.consumer.clone()))
            .or_insert_with(|| base.pair_cells(&r.producer, &r.consumer).into_iter().map(|(role, l, _)| (role, l)).collect());
    }
    let sha256 = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    let his = match crate::sched_config::env_var("CUBIT_CELL_ROWS_HIS").filter(|v| !v.is_empty() && v != "0") {
        Some(p) => Some(His::read(&p)?),
        None => None,
    };
    base.set_rows(Rows { name: file.name, sha256, rows: file.rows, today, pair_cells, his });
    Ok(base)
}

fn word(insns: &[Instruction], i: usize) -> String {
    let text = insns[i].raw_text.trim().trim_end_matches(';').trim();
    format!("[{i}] {}", text.chars().take(48).collect::<String>())
}

/// What `cubit asm` prints under the variable. `before` is a copy of the kernel's words as they stood in front
/// of the table path: the path -- the pacing (`pace`), the legaliser, and under `lower` the operand hold and the
/// lowering -- runs on it here with `plain`, the table without the rows, and gives every word the stall it
/// carries without the file. `after` is the kernel as the same path left it under `with`, the table that
/// carries the rows. Nothing of `before` reaches the product.
///
/// Refused here, in front of the product: a dump of `CUBIT_CELL_ROWS_HIS` that is of another kernel, or that
/// gives a word another class than the kernel's word at that place has.
pub fn report(
    name: &str,
    before: &mut [Instruction],
    after: &[Instruction],
    plain: &DepLatTable,
    with: &DepLatTable,
    isa: &IsaTable,
    (pace, lower): (bool, bool),
) -> anyhow::Result<Vec<String>> {
    let Some(rows) = with.rows() else { return Ok(Vec::new()) };
    if let Some(his) = &rows.his {
        if his.kernel != name {
            anyhow::bail!("CUBIT_CELL_ROWS_HIS: the dump is of the kernel `{}`, the assembly of `{name}`", his.kernel);
        }
        if let Some((at, class)) = his.classes.iter().find(|(at, class)| after.get(**at).is_none_or(|w| ds::dep_class(w) != **class)) {
            anyhow::bail!("CUBIT_CELL_ROWS_HIS: word {at} is `{class}` in the dump and not in the kernel -- the dump is not of these words");
        }
    }
    if pace {
        crate::sched2_pace::apply(before);
    }
    let snap = lower.then(|| crate::stall_lower::snapshot(before));
    let _ = ds::apply(before, plain);
    if let Some(snap) = &snap {
        let raised: Vec<u8> = before.iter().map(|x| x.ctrl.stall).collect();
        let _ = crate::sync_class::hold_operands(before);
        let _ = crate::stall_lower::run(before, plain, Some(isa), snap, &raised);
    }
    let (law, trial) = (rows.rows.iter().filter(|r| r.kind == "law").count(), rows.rows.iter().filter(|r| r.kind == "trial").count());
    let mut out = vec![format!(
        "  {name}: cell rows `{}` ({law} law | {trial} trial, sha256 {}{}){}",
        rows.name,
        &rows.sha256[..16],
        rows.his.as_ref().map(|h| format!("; his text sha256 {}", &h.sha256[..16])).unwrap_or_default(),
        if trial > 0 { format!(" -- {trial} trial row(s): this build is no law") } else { String::new() }
    )];
    let (new, old) = (ds::usage(after, with), ds::usage(after, plain));
    if new.len() != old.len() {
        out.push("    the two tables do not name the same requirements -- nothing more is printed".to_string());
        return Ok(out);
    }
    for (row, today) in rows.rows.iter().zip(&rows.today) {
        let (mut priced, mut nearer, mut outside) = (0usize, 0usize, 0usize);
        let mut by_form: BTreeMap<String, usize> = BTreeMap::new();
        for e in new.iter().filter(|e| e.kind == "raw" && e.producer_class == row.producer && e.consumer_class == row.consumer) {
            if !e.role.split('+').any(|r| r == row.role) {
                continue;
            }
            if rows.holds(row, (&after[e.producer], &after[e.consumer]), Some((e.producer, e.consumer)), &row.role).is_some() {
                priced += 1;
                nearer += usize::from(e.have < *today);
                *by_form.entry(form(&after[e.consumer])).or_default() += 1;
            } else {
                outside += 1;
            }
        }
        let forms: Vec<String> = by_form.iter().map(|(f, n)| format!("{f} x{n}")).collect();
        out.push(format!(
            "    row {} {}: {today} -> {} | prices {priced} requirement(s){}{} | {nearer} nearer than {today} | {outside} outside its forms",
            row.kind,
            key_text(row),
            row.l,
            if forms.is_empty() { "" } else { " by the consumer's form: " },
            forms.join(", ")
        ));
    }
    for (e, o) in new.iter().zip(&old) {
        if e.need == o.need || e.have >= o.need {
            continue;
        }
        let moved: Vec<String> = if e.producer < e.consumer {
            (e.producer..e.consumer)
                .filter(|k| before[*k].ctrl.stall != after[*k].ctrl.stall)
                .map(|k| format!("[{k}] S{:02} -> S{:02}", before[k].ctrl.stall, after[k].ctrl.stall))
                .collect()
        } else {
            vec!["the pair stands across a back edge".to_string()]
        };
        // what the rows that price it stand on: their forms, or his distance at these two words
        let his = e
            .role
            .split('+')
            .flat_map(|role| rows.rows.iter().filter(|r| r.producer == e.producer_class && r.consumer == e.consumer_class).map(move |r| (r, role)))
            .find_map(|(r, role)| match rows.holds(r, (&after[e.producer], &after[e.consumer]), Some((e.producer, e.consumer)), role) {
                Some(Basis::His(d)) => Some(d),
                _ => None,
            });
        out.push(format!(
            "    {} -> {} | {} -> {} {} | need {} -> {} | {} | on {}",
            word(after, e.producer),
            word(after, e.consumer),
            e.producer_class,
            e.consumer_class,
            e.role,
            o.need,
            e.need,
            if moved.is_empty() { "no word between them moves".to_string() } else { moved.join(" ") },
            match his {
                Some(d) => format!("his distance {d} at these words"),
                None => "the row's forms".to_string(),
            }
        ));
    }
    let pairs = || before.iter().zip(after).map(|(b, a)| (b.ctrl.stall, a.ctrl.stall));
    let words = pairs().filter(|(b, a)| b != a).count();
    let down: usize = pairs().filter(|(b, a)| a < b).map(|(b, a)| usize::from(b - a)).sum();
    let up: usize = pairs().filter(|(b, a)| a > b).map(|(b, a)| usize::from(a - b)).sum();
    out.push(format!("    against the same assembly without the file: {words} word(s), -{down} +{up} cycle(s)"));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_role_words_of_the_table_are_roles_and_nothing_else_is() {
        for r in ["r1", "r3h", "a0", "a1h", "u6", "g", "gc", "p", "*", "r12"] {
            assert!(is_role(r), "{r}");
        }
        for r in ["", "x1", "r", "rh", "u1h", "r1x", "gch", "**"] {
            assert!(!is_role(r), "{r}");
        }
    }

    #[test]
    fn the_schema_word_and_an_unknown_field_are_checked_by_the_reader() {
        let ok = r#"{"schema":"cubit-cell-rows-1","arch":"sm_120","name":"n","rows":[{"kind":"trial","producer":"MOV","consumer":"IADD","role":"r1","L":5}]}"#;
        let f: FileJson = serde_json::from_str(ok).unwrap();
        assert_eq!((f.schema.as_str(), f.rows.len(), f.rows[0].l), (SCHEMA, 1, 5));
        assert!(serde_json::from_str::<FileJson>(&ok.replace(r#""L":5"#, r#""L":5,"margin":1"#)).is_err());
        assert!(serde_json::from_str::<FileJson>(&ok.replace(r#""name":"n","#, "")).is_err());
    }
}
