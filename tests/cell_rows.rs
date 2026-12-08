//! `CUBIT_CELL_ROWS=<file>` (opt-in, default off; with `CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>`): rows of a file
//! price requirements of the legaliser's table as cells of the table would -- the role named, `<r>h` by the row
//! of `<r>`, a role the scan cannot resolve (`*`) by the largest row of the pair -- where the forms a row names
//! hold the two words. No cell of the table file changes; a row only lowers; a `law` row stands on probe digests
//! the assembly reads; every refusal names its row.
//!
//! Every text is a kernel WITHOUT control codes; `cubit asm` schedules it and `cubit disassemble --frozen`
//! gives the words back with the stall the legaliser left them.

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");
const LAT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm120.json");
const FLOORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/stallfloor/");
const RECIPE: [(&str, &str); 6] = [
    ("CUBIT_SYNC_CLASSES", "1"),
    ("CUBIT_WAIT_POLICY", "1"),
    ("CUBIT_SB_KIND", "wide"),
    ("CUBIT_WAIT_DRAINED", "paths"),
    ("CUBIT_SCHED2", "1"),
    ("CUBIT_SCHED2_LAT", "sm120"),
];
/// The three digests of one probe batch in the tree: the Server model, the Workstation model at a fast clock,
/// the Workstation model under the power cap -- (file, sha256).
const SERVER: (&str, &str) = ("probe_sm120_20261111_b46.json", "3e8630a34103850216c3e9a0c64d36e7d718330bc6dcf71ea77671c216c86232");
const FAST: (&str, &str) = ("probe_sm120_20261111_b46_ws_2eabe5dcdba4_alone.json", "412085708b8d95f1023f551b94ef0268727e59f4576c0d9f4dbbef38a716166c");
const CAPPED: (&str, &str) = ("probe_sm120_20261111_b46_ws_2eabe5dcdba4_capped.json", "811913e69ce9e278b8f61daa5e8a09924767ef1bc23c3eb6ca80c59be459d818");

/// What `cubit asm` gave: the stall of every word by its text, the cubin, the log, and whether it succeeded.
struct Build {
    words: Vec<(u8, String)>,
    cubin: Vec<u8>,
    log: String,
    ok: bool,
    /// What the assembly wrote into `dump.jsonl` of its scratch directory (`CUBIT_DEP_CELLS=@/dump.jsonl`).
    dump: String,
}

impl Build {
    fn stall(&self, starts: &str) -> u8 {
        self.words.iter().find(|w| w.1.starts_with(starts)).unwrap_or_else(|| panic!("no word `{starts}`: {}", self.log)).0
    }
}

/// `cubit asm` of an unscheduled kernel under the recipe, with `files` written beside it (name, text) and `more`
/// in the environment -- `@` in a value stands for the scratch directory --, then `cubit disassemble --frozen`.
fn build(body: &str, files: &[(&str, String)], more: &[(&str, &str)]) -> Build {
    let dir = std::env::temp_dir().join(format!("cellrows_{}_{}", std::process::id(), SCRATCH.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    let at = dir.to_str().unwrap().to_string();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, format!(".entry cell_rows_probe\n    .reg R0-R63\n    .param ptr out\n{body}.endentry\n")).unwrap();
    for (name, text) in files {
        std::fs::write(dir.join(name), text).unwrap();
    }
    let mut env: Vec<(String, String)> = RECIPE.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    for (k, v) in more {
        env.retain(|(have, _)| have != k);
        if !v.is_empty() {
            env.push((k.to_string(), v.replace('@', &at)));
        }
    }
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", "-t", TABLE, src.to_str().unwrap(), "-o", out.to_str().unwrap()])
        .env_clear()
        .envs(env)
        .output()
        .expect("run cubit");
    let log = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let dump = std::fs::read_to_string(dir.join("dump.jsonl")).unwrap_or_default();
    let mut b = Build { words: Vec::new(), cubin: Vec::new(), log, ok: o.status.success(), dump };
    if b.ok {
        let d = Command::new(env!("CARGO_BIN_EXE_cubit"))
            .args(["disassemble", "--frozen", out.to_str().unwrap(), "-t", TABLE])
            .env_clear()
            .output()
            .expect("run cubit");
        assert!(d.status.success(), "disassemble: {}", String::from_utf8_lossy(&d.stderr));
        for line in String::from_utf8_lossy(&d.stdout).lines() {
            // `[B01----:R2:W3:Y:S04] <word> ;`
            let Some(open) = line.find("[B") else { continue };
            let Some(close) = line[open..].find(']') else { continue };
            let tag = &line[open + 1..open + close];
            let Some(s) = tag.rsplit(':').next().and_then(|f| f.strip_prefix('S')).and_then(|n| n.parse::<u8>().ok()) else { continue };
            b.words.push((s, line[open + close + 1..].trim().trim_end_matches(';').trim().to_string()));
        }
        b.cubin = std::fs::read(&out).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
    b
}

/// A cells file of the switch with these rows (each the inside of one JSON object).
fn rows(name: &str, rows: &[&str]) -> String {
    format!(
        r#"{{"schema":"cubit-cell-rows-1","arch":"sm_120","name":"{name}","rows":[{}]}}"#,
        rows.iter().map(|r| format!("{{{r}}}")).collect::<Vec<_>>().join(",")
    )
}

fn with(name: &str, r: &[&str]) -> Vec<(&'static str, String)> {
    vec![("rows.json", rows(name, r))]
}

const SWITCH: [(&str, &str); 1] = [("CUBIT_CELL_ROWS", "@/rows.json")];
const MOV_R1: &str = r#""kind":"trial","producer":"MOV","consumer":"IADD","role":"r1","L":5,"read_at":"a test text""#;

/// A 64-bit sum whose low source `R4` is written by the `MOV` right in front of it (role `r1`: the pair has no cell
/// of the table and the default prices it 6), whose result is read by a sum with an immediate, one word on.
const A_SUM_BEHIND_A_MOVE: &str = "    S2R R2, SR_TID.X ;
    S2R R3, SR_CTAID.X ;
    IADD3 R8, PT, PT, R2, 0x4, RZ ;
    MOV R9, RZ ;
    MOV R5, RZ ;
    MOV R4, R3 ;
    IADD.64 R6, R4, R8 ;
    IADD.64 R10, R6, 0x1000 ;
    STG.E desc[UR8][R10.64], R2 ;
    EXIT ;
";

/// A predicate producer immediately in front of `P2R`: `P2R` reads `P0` implicitly through the `PR`
/// mask operand rather than by a named predicate operand, so the role scan emits `*`.
const AN_UNRESOLVED_PRED_IN_FRONT_OF_P2R: &str = "    S2R R2, SR_TID.X ;
    ISETP.NE.AND P0, PT, R2, RZ, PT ;
    P2R R6, PR, RZ, 0x7f ;
    STG.E desc[UR8][R2.64], R6 ;
    EXIT ;
";

/// The same sum with the `MOV` of the UPPER register of its source right in front of it: with
/// explicit `IADD.64` 64-bit operand widths (`A99`), `R5` resolves to `r1h` and `R9` resolves to `r2h`.
const THE_UPPER_HALF_IN_FRONT_OF_A_SUM: &str = "    S2R R2, SR_TID.X ;
    S2R R3, SR_CTAID.X ;
    MOV R4, R3 ;
    IADD3 R8, PT, PT, R2, 0x4, RZ ;
    MOV R9, RZ ;
    MOV R5, RZ ;
    IADD.64 R6, R4, R8 ;
    STG.E desc[UR8][R6.64], R2 ;
    EXIT ;
";

#[test]
fn without_the_variable_the_default_prices_the_pair() {
    let b = build(A_SUM_BEHIND_A_MOVE, &[], &[]);
    assert!(b.ok, "{}", b.log);
    assert_eq!(b.stall("MOV R4, R3"), 6);
    assert_eq!(b.stall("IADD.64 R6, R4, R8"), 4); // IADD -> IADD r1 = 4 (b115a three-column silicon law)
    assert!(!b.log.contains("cell rows"), "{}", b.log);
}

#[test]
fn a_row_prices_its_class_and_the_word_in_front_of_the_consumer_stalls_less() {
    let plain = build(A_SUM_BEHIND_A_MOVE, &[], &[]);
    let b = build(A_SUM_BEHIND_A_MOVE, &with("one", &[MOV_R1]), &SWITCH);
    assert!(b.ok, "{}", b.log);
    assert_eq!(b.stall("MOV R4, R3"), 5);
    // nothing else moves: one word, one cycle
    let moved: Vec<&str> = plain.words.iter().zip(&b.words).filter(|(x, y)| x != y).map(|(x, _)| x.1.as_str()).collect();
    assert_eq!(moved, ["MOV R4, R3"]);
}

#[test]
fn a_row_is_the_cell_of_a_table_that_holds_it() {
    // the bundled table with the row's key as one more cell, read as a table file
    let mut t: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(LAT).unwrap()).unwrap();
    t["cells"].as_array_mut().unwrap().push(serde_json::json!({"producer": "MOV", "consumer": "IADD", "role": "r1", "L": 5, "basis": "a test"}));
    let dry = build(A_SUM_BEHIND_A_MOVE, &[("table.json", t.to_string())], &[("CUBIT_SCHED2_LAT", "@/table.json")]);
    let b = build(A_SUM_BEHIND_A_MOVE, &with("one", &[MOV_R1]), &SWITCH);
    assert!(dry.ok && b.ok, "{}{}", dry.log, b.log);
    assert_eq!(dry.stall("MOV R4, R3"), 5);
    assert_eq!(b.cubin, dry.cubin, "the build under the switch is the build of a table that holds the row");
}

#[test]
fn a_requirement_outside_the_forms_of_a_row_keeps_todays_number() {
    let row = |forms: &str| format!(r#""kind":"trial","producer":"MOV","consumer":"IADD","role":"r1","L":5,"consumer_forms":[{forms}]"#);
    // the reader of the move is `IADD.64 R6, R4, R8` (two registers): a row restricted to the immediate form leaves it at 6
    let other = build(A_SUM_BEHIND_A_MOVE, &with("ri", &[&row(r#""IADD.64 R,imm""#)]), &SWITCH);
    assert!(other.ok, "{}", other.log);
    assert_eq!(other.stall("MOV R4, R3"), 6);
    let own = build(A_SUM_BEHIND_A_MOVE, &with("rr", &[&row(r#""IADD.64 R,R""#)]), &SWITCH);
    assert!(own.ok, "{}", own.log);
    assert_eq!(own.stall("MOV R4, R3"), 5);
    // and a producer's form likewise: the move of a register is not the move of the zero register
    let zero = format!(r#"{MOV_R1},"producer_forms":["MOV RZ"]"#);
    let b = build(A_SUM_BEHIND_A_MOVE, &with("z", &[&zero]), &SWITCH);
    assert!(b.ok, "{}", b.log);
    assert_eq!(b.stall("MOV R4, R3"), 6);
}

#[test]
fn the_unresolved_role_takes_the_largest_row_whose_forms_hold_the_word() {
    // Unresolved `*` role via `ISETP P0 -> P2R R6, PR, RZ, 0x7f` (implicit `PR` read).
    let plain_p2r = build(AN_UNRESOLVED_PRED_IN_FRONT_OF_P2R, &[], &[]);
    assert_eq!(plain_p2r.stall("ISETP.NE.AND P0"), 6);
    let p_hi = r#""kind":"trial","producer":"ISETP","consumer":"P2R","role":"p","L":5,"read_at":"a test text""#;
    let p_lo = r#""kind":"trial","producer":"ISETP","consumer":"P2R","role":"r1","L":4,"read_at":"a test text""#;
    // the rows p 5 and r1 4: the requirement `*` takes 5, the larger
    let b = build(AN_UNRESOLVED_PRED_IN_FRONT_OF_P2R, &with("two", &[p_hi, p_lo]), &SWITCH);
    assert!(b.ok, "{}", b.log);
    assert_eq!(b.stall("ISETP.NE.AND P0"), 5);
    // a row whose consumer_forms do not hold the word is no row of the pair for it
    let other_form = format!(r#"{p_hi},"consumer_forms":["P2R PR,R,imm"]"#);
    let b = build(AN_UNRESOLVED_PRED_IN_FRONT_OF_P2R, &with("other", &[&other_form, p_lo]), &SWITCH);
    assert!(b.ok, "{}", b.log);
    assert_eq!(b.stall("ISETP.NE.AND P0"), 4);

    // Explicit `IADD.64` upper-half resolution (`A99`): `MOV R5` resolves `r1h` and `MOV R9` resolves `r2h`.
    let plain = build(THE_UPPER_HALF_IN_FRONT_OF_A_SUM, &[], &[]);
    assert_eq!(plain.stall("MOV R5, RZ"), 6);
    let r1h = r#""kind":"trial","producer":"MOV","consumer":"IADD","role":"r1h","L":4,"read_at":"a test text""#;
    let r2h = r#""kind":"trial","producer":"MOV","consumer":"IADD","role":"r2h","L":4,"read_at":"a test text""#;
    let b = build(THE_UPPER_HALF_IN_FRONT_OF_A_SUM, &with("iadd64_hi", &[r1h, r2h]), &SWITCH);
    assert!(b.ok, "{}", b.log);
    assert_eq!(b.stall("MOV R5, RZ"), 4);
}

#[test]
fn a_row_reaches_another_producer_only_where_his_own_text_holds_the_pair_at_the_rows_number() {
    // the row was read at the move of the zero register; the kernel's producer is the move of a register
    let row = format!(r#"{MOV_R1},"producer_forms":["MOV RZ"]"#);
    let b = build(A_SUM_BEHIND_A_MOVE, &with("z", &[&row]), &SWITCH);
    assert!(b.ok, "{}", b.log);
    assert_eq!(b.stall("MOV R4, R3"), 6);
    // a text of the same words as the read-only dump of the table's requirements gives it: the pair at 6
    let own = build(A_SUM_BEHIND_A_MOVE, &[], &[("CUBIT_DEP_CELLS", "@/dump.jsonl")]);
    let pair = r#""prod":5,"cons":6,"pc":"MOV","cc":"IADD","role":"r1","need":6,"have":6"#;
    assert!(own.dump.contains(pair), "{}", own.dump);
    let his = |have: &str| vec![("rows.json", rows("z", &[&row])), ("his.jsonl", own.dump.replace(pair, &pair.replace(r#""have":6"#, have)))];
    let more = [SWITCH[0], ("CUBIT_CELL_ROWS_HIS", "@/his.jsonl")];
    // his text holds the pair at 6: the row has nothing to stand on; at 5: the row reaches the requirement
    let b = build(A_SUM_BEHIND_A_MOVE, &his(r#""have":6"#), &more);
    assert!(b.ok, "{}", b.log);
    assert_eq!(b.stall("MOV R4, R3"), 6);
    let b = build(A_SUM_BEHIND_A_MOVE, &his(r#""have":5"#), &more);
    assert!(b.ok, "{}", b.log);
    assert_eq!(b.stall("MOV R4, R3"), 5);
    assert!(b.log.contains("on his distance 5 at these words"), "{}", b.log);
    // a dump of another kernel is refused
    let other = vec![("rows.json", rows("z", &[&row])), ("his.jsonl", own.dump.replace("cell_rows_probe", "another_kernel"))];
    let b = build(A_SUM_BEHIND_A_MOVE, &other, &more);
    assert!(!b.ok && b.log.contains("CUBIT_CELL_ROWS_HIS"), "{}", b.log);
}

fn law(evidence: &[(&str, &str)], request: &str) -> String {
    let refs: Vec<String> =
        evidence.iter().map(|(f, sha)| format!(r#"{{"file":"{FLOORS}{f}","sha256":"{sha}","request":"{request}"}}"#)).collect();
    format!(r#""kind":"law","producer":"MOV","consumer":"IADD","role":"r1","L":5,"evidence":[{}]"#, refs.join(","))
}

#[test]
fn a_law_row_stands_on_digests_of_two_card_models_and_the_power_cap() {
    let b = build(A_SUM_BEHIND_A_MOVE, &with("law", &[&law(&[SERVER, FAST, CAPPED], "pc_mov_iadd_r1")]), &SWITCH);
    assert!(b.ok, "{}", b.log);
    assert_eq!(b.stall("MOV R4, R3"), 5);
    assert!(b.log.contains("1 law | 0 trial"), "{}", b.log);
    // one run short: refused by the run that is missing
    let b = build(A_SUM_BEHIND_A_MOVE, &with("law", &[&law(&[SERVER, FAST], "pc_mov_iadd_r1")]), &SWITCH);
    assert!(!b.ok && b.log.contains("row MOV -> IADD r1") && b.log.contains("under the power cap"), "{}", b.log);
    let b = build(A_SUM_BEHIND_A_MOVE, &with("law", &[&law(&[FAST, CAPPED], "pc_mov_iadd_r1")]), &SWITCH);
    assert!(!b.ok && b.log.contains("Server"), "{}", b.log);
    // no evidence at all, a digest that is not the one named, a request of another key, a floor above the row
    let bare = r#""kind":"law","producer":"MOV","consumer":"IADD","role":"r1","L":5"#;
    let b = build(A_SUM_BEHIND_A_MOVE, &with("law", &[bare]), &SWITCH);
    assert!(!b.ok && b.log.contains("names no evidence"), "{}", b.log);
    let b = build(A_SUM_BEHIND_A_MOVE, &with("law", &[&law(&[(SERVER.0, FAST.1), FAST, CAPPED], "pc_mov_iadd_r1")]), &SWITCH);
    assert!(!b.ok && b.log.contains("sha256"), "{}", b.log);
    let b = build(A_SUM_BEHIND_A_MOVE, &with("law", &[&law(&[SERVER, FAST, CAPPED], "pc_iadd_iadd_r1")]), &SWITCH);
    assert!(!b.ok && b.log.contains("IADD -> IADD r1"), "{}", b.log);
    let low = law(&[SERVER, FAST, CAPPED], "pc_mov_iadd_r1").replace(r#""L":5"#, r#""L":4"#);
    let b = build(A_SUM_BEHIND_A_MOVE, &with("law", &[&low]), &SWITCH);
    assert!(!b.ok && b.log.contains("floor 5"), "{}", b.log);
}

#[test]
fn a_row_that_raises_or_undercuts_what_is_measured_is_refused_by_name() {
    let refused = |row: &str, why: &str| {
        let b = build(A_SUM_BEHIND_A_MOVE, &with("no", &[row]), &SWITCH);
        assert!(!b.ok, "`{row}` is taken: {}", b.log);
        assert!(b.log.contains("cell rows `no` refused") && b.log.contains(why), "`{row}`: {}", b.log);
    };
    // at today's number, and above it
    refused(r#""kind":"trial","producer":"MOV","consumer":"IADD","role":"r1","L":6"#, "not below today's 6");
    refused(r#""kind":"trial","producer":"MOV","consumer":"IADD","role":"r1","L":7"#, "not below today's 6");
    // a cell of the table that carries a silicon note
    refused(r#""kind":"trial","producer":"MOV","consumer":"IADD3","role":"r1","L":4"#, "silicon note");
    refused(r#""kind":"trial","producer":"ISETP","consumer":"LDGSTS","role":"p","L":12"#, "silicon note");
    refused(r#""kind":"trial","producer":"LOP3","consumer":"LDGSTS","role":"p","L":12"#, "silicon note");
    refused(r#""kind":"trial","producer":"PRMT","consumer":"LOP3","role":"r1","L":3"#, "silicon note");
    // a producer form's own number
    refused(r#""kind":"trial","producer":"CS2UR","consumer":"IMAD","role":"r1","L":5"#, "producer form");
    // the row's own floor: a law the table does not hold
    refused(
        r#""kind":"trial","producer":"UISETP","consumer":"BRA","role":"gc","L":8,"floor":9,"floor_by":"the vendor's own distance""#,
        "below the row's own floor 9",
    );
    // a kind and a role that are none, a field that is none
    refused(r#""kind":"guess","producer":"MOV","consumer":"IADD","role":"r1","L":5"#, "neither `law` nor `trial`");
    refused(r#""kind":"trial","producer":"MOV","consumer":"IADD","role":"x1","L":5"#, "no role of the table");
    let b = build(A_SUM_BEHIND_A_MOVE, &with("no", &[&format!(r#"{MOV_R1},"margin":1"#)]), &SWITCH);
    assert!(!b.ok && b.log.contains("unknown field"), "{}", b.log);
    // a key twice
    let b = build(A_SUM_BEHIND_A_MOVE, &with("no", &[MOV_R1, MOV_R1]), &SWITCH);
    assert!(!b.ok && b.log.contains("stands twice"), "{}", b.log);
    // and the floor is kept where the row stands on it
    let b = build(
        A_SUM_BEHIND_A_MOVE,
        &with("yes", &[r#""kind":"trial","producer":"UISETP","consumer":"BRA","role":"gc","L":9,"floor":9,"floor_by":"the vendor's own distance""#]),
        &SWITCH,
    );
    assert!(b.ok, "{}", b.log);
}

#[test]
fn the_switch_is_refused_without_the_table_path() {
    let b = build(A_SUM_BEHIND_A_MOVE, &with("one", &[MOV_R1]), &[SWITCH[0], ("CUBIT_SCHED2_LAT", "")]);
    assert!(!b.ok && b.log.contains("CUBIT_CELL_ROWS needs"), "{}", b.log);
    let b = build(A_SUM_BEHIND_A_MOVE, &[], &[("CUBIT_CELL_ROWS", "@/none.json")]);
    assert!(!b.ok && b.log.contains("CUBIT_CELL_ROWS"), "{}", b.log);
}

#[test]
fn the_build_prints_every_requirement_a_row_changed_with_the_stall_before_and_behind() {
    let b = build(A_SUM_BEHIND_A_MOVE, &with("one", &[MOV_R1]), &SWITCH);
    assert!(b.ok, "{}", b.log);
    let line = |needle: &str| b.log.lines().find(|l| l.contains(needle)).unwrap_or_else(|| panic!("no line with `{needle}`: {}", b.log)).to_string();
    // the file: its name, the kinds, and that a trial row makes no law
    let head = line("cell rows `one`");
    assert!(head.contains("0 law | 1 trial") && head.contains("no law"), "{head}");
    // the row: today's number and its own, what it prices by the consumer's form
    let row = line("row trial MOV -> IADD r1");
    assert!(row.contains("6 -> 5") && row.contains("IADD.64 R,R"), "{row}");
    // the requirement: the two words, the class, the need, the word that pays and its stall before | behind
    let req = line("need 6 -> 5");
    assert!(req.contains("[5] MOV R4, R3") && req.contains("[6] IADD.64 R6, R4, R8") && req.contains("MOV -> IADD r1"), "{req}");
    assert!(req.contains("[5] S06 -> S05"), "{req}");
    // the totals against the same recipe without the file
    assert!(line("without the file").contains("1 word(s), -1 +0 cycle(s)"), "{}", b.log);
}
