//! `CUBIT_SB_NEAR=1` (opt-in, default off; honoured where `CUBIT_SB_APART` is: with `CUBIT_WAIT_POLICY=1` and
//! the flow graph of `CUBIT_SYNC_CLASSES`): in a loop that holds a copy word, no word waits for a use it does
//! not need when that use was armed a few words in front of it.
//!
//! The first clause is the NEAR RESULT: the result of a constant load or of a register read (`LDC`,
//! `LDCU`, `S2R`, `S2UR`) whose scoreboard the next waiting word waits for ANOTHER use -- the rewriter of a
//! load's address register, the reader of another load of its batch -- at most eight words behind it. The
//! word blocks until the near result has landed although it reads nothing of it. Under the switch the result
//! takes the lowest scoreboard that is empty over its flight by the fields of the schedule (nothing pending
//! there on any path, nothing armed there, no word that waits it but the result's own readers), a load leaves
//! its batch as a use of its own, the wait of the new number goes on its first reader on every path, and no
//! wait bit of the schedule without the switch comes off.
//!
//! The second clause is the READ BARRIER OF A COPY WORD (`LDGSTS`) where the first word that waits its
//! scoreboard behind it, at most eight words on, is the word of an ordered event that rewrites none of the
//! copy word's registers -- it waits there for another use. Under the switch the read barrier takes the
//! lowest scoreboard that is empty over its flight, the first rewriter of the copy word's registers on every
//! path waits the new number -- the uniform register of its descriptor counts among them --, the event word
//! keeps the wait it has, and where no scoreboard is empty the use stays.
//!
//! Every text is a kernel WITHOUT control codes; `cubit asm` schedules it and `cubit disassemble --frozen`
//! gives the words back with the fields the allocator wrote.

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");
const SYNC: (&str, &str) = ("CUBIT_SYNC_CLASSES", "1");
const POLICY: (&str, &str) = ("CUBIT_WAIT_POLICY", "1");
const WIDE: (&str, &str) = ("CUBIT_SB_KIND", "wide");
const DRAINED: (&str, &str) = ("CUBIT_WAIT_DRAINED", "paths");
const NEAR: (&str, &str) = ("CUBIT_SB_NEAR", "1");

/// One instruction of the schedule cubit wrote: (wait bits, read barrier, write barrier, the word).
#[derive(Debug, Clone, PartialEq)]
struct Word {
    wait: Vec<u8>,
    rb: Option<u8>,
    wb: Option<u8>,
    text: String,
}

/// A build: the words with the control fields the allocator gave them, and the cubin's bytes.
struct Build {
    words: Vec<Word>,
    cubin: Vec<u8>,
}

/// `cubit asm` of an unscheduled kernel under `env`, then `cubit disassemble --frozen`.
fn build(body: &str, env: &[(&str, &str)]) -> Build {
    let dir = std::env::temp_dir().join(format!("sbnear_{}_{}", std::process::id(), SCRATCH.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, format!(".entry sb_near_probe\n    .reg R0-R63\n    .param ptr out\n{body}.endentry\n")).unwrap();
    let run = |args: &[&str], env: &[(&str, &str)]| {
        let o = Command::new(env!("CARGO_BIN_EXE_cubit")).args(args).env_clear().envs(env.iter().copied()).output().expect("run cubit");
        let log = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert!(o.status.success(), "{args:?} under {env:?}: {log}");
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    run(&["asm", "-t", TABLE, src.to_str().unwrap(), "-o", out.to_str().unwrap()], env);
    let listing = run(&["disassemble", "--frozen", out.to_str().unwrap(), "-t", TABLE], &[]);
    let cubin = std::fs::read(&out).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let mut words = Vec::new();
    for line in listing.lines() {
        // `[B01----:R2:W3:Y:S04] <word> ;` behind an optional label
        let Some(at) = line.find("[B") else { continue };
        let tag = &line[at + 2..];
        let Some(end) = tag.find(']') else { continue };
        let fields: Vec<&str> = tag[..end].split(':').collect();
        if fields.len() != 5 {
            continue;
        }
        let digit = |f: &str| f[1..].parse::<u8>().ok();
        words.push(Word {
            wait: fields[0].bytes().filter(u8::is_ascii_digit).map(|b| b - b'0').collect(),
            rb: digit(fields[1]),
            wb: digit(fields[2]),
            text: tag[end + 1..].trim().trim_end_matches(';').trim().to_string(),
        });
    }
    Build { words, cubin }
}

impl Build {
    fn word(&self, starts: &str) -> &Word {
        self.words.iter().find(|w| w.text.starts_with(starts)).unwrap_or_else(|| panic!("no word `{starts}` in {:#?}", self.words))
    }
    /// The write barrier of the first word that starts so.
    fn wb(&self, starts: &str) -> u8 {
        self.word(starts).wb.unwrap_or_else(|| panic!("`{starts}` carries no write barrier: {:#?}", self.words))
    }
    /// The read barrier of the first word that starts so.
    fn rb(&self, starts: &str) -> u8 {
        self.word(starts).rb.unwrap_or_else(|| panic!("`{starts}` carries no read barrier: {:#?}", self.words))
    }
}

/// The recipe without the switch | the same and the switch.
fn both(body: &str) -> (Build, Build) {
    (build(body, &[SYNC, POLICY, WIDE, DRAINED]), build(body, &[SYNC, POLICY, WIDE, DRAINED, NEAR]))
}

/// The words whose fields differ between two builds of one text, by their text.
fn moved<'a>(a: &'a Build, b: &Build) -> Vec<&'a str> {
    assert_eq!(a.words.len(), b.words.len());
    a.words.iter().zip(&b.words).filter(|(x, y)| x != y).map(|(x, _)| x.text.as_str()).collect()
}

/// A loop that holds a copy word. In it a shared load whose base the word behind the next rewrites -- the load
/// carries a read barrier and the rewriter waits it -- and, between the two, a register read: its result is
/// armed one word in front of the rewriter, on the scoreboard the rewriter waits, and its own reader stands
/// behind the rewriter.
const A_RESULT_IN_FRONT_OF_A_REWRITER: &str = "    S2R R2, SR_TID.X ;
    MOV R6, R2 ;
    MOV R7, RZ ;
    MOV R12, RZ ;
    MOV R16, R2 ;
    MOV R20, RZ ;
L_top:
    ISETP.GE.AND P0, PT, R20, 0x8, PT ;
    @P0 BRA L_out ;
    ISETP.NE.AND P3, PT, R2, RZ, PT ;
    LDGSTS.E [R12+0x2000], desc[UR8][R6.64], P3 ;
    LDS R5, [R16+0x100] ;
    S2R R8, SR_CTAID.X ;
    IADD3 R16, PT, PT, R16, 0x4, RZ ;
    IADD3 R9, PT, PT, R8, 0x1, RZ ;
    IADD3 R10, PT, PT, R5, R9, RZ ;
    IADD3 R6, PT, PT, R6, 0x4, RZ ;
    IADD3 R20, PT, PT, R20, 0x1, RZ ;
    BRA L_top ;
L_out:
    STG.E desc[UR8][R6.64], R10 ;
    EXIT ;
";

#[test]
fn a_near_result_leaves_the_scoreboard_on_which_the_next_word_waits_another_use() {
    let (base, near) = both(A_RESULT_IN_FRONT_OF_A_REWRITER);
    // without the switch: the register read stands on the scoreboard of the load's read barrier, the rewriter
    // of the load's base waits that scoreboard one word behind it, and the result's own reader carries no bit
    // (the rewriter's wait stands in front of it on every path)
    let r = base.rb("LDS R5");
    assert_eq!(base.wb("S2R R8"), r, "{:#?}", base.words);
    assert_eq!(base.word("IADD3 R16,").wait, vec![r], "{:#?}", base.words);
    assert!(base.word("IADD3 R9,").wait.is_empty(), "{:#?}", base.words);
    // under the switch the result takes a scoreboard on which nothing else stands over its flight ...
    let s = near.wb("S2R R8");
    assert!(s != r && s != near.wb("LDS R5") && s != near.rb("LDGSTS.E"), "the result stands alone: {:#?}", near.words);
    // ... its reader waits it, and the rewriter keeps the wait of the load's read barrier
    assert_eq!(near.word("IADD3 R9,").wait, vec![s], "{:#?}", near.words);
    assert_eq!(near.word("IADD3 R16,").wait, vec![r], "{:#?}", near.words);
    // nothing else moves: the load's two barriers, the copy word's read barrier, every other wait
    assert_eq!(moved(&base, &near), vec!["S2R R8, SR_CTAID.X", "IADD3 R9, PT, PT, R8, 0x1, RZ"], "{:#?}", near.words);
}

/// A loop that holds a copy word. In it two constant loads of one form -- ONE batch on one write barrier --,
/// the reader of the first three words behind the second, the reader of the second three words further on.
const A_BATCH_WITH_TWO_READERS: &str = "    S2R R2, SR_TID.X ;
    MOV R6, R2 ;
    MOV R7, RZ ;
    MOV R12, RZ ;
    MOV R20, RZ ;
    MOV R30, R2 ;
    MOV R31, RZ ;
    MOV R32, R2 ;
    MOV R33, RZ ;
L_top:
    ISETP.GE.AND P0, PT, R20, 0x8, PT ;
    @P0 BRA L_out ;
    ISETP.NE.AND P3, PT, R2, RZ, PT ;
    LDGSTS.E [R12+0x2000], desc[UR8][R6.64], P3 ;
    LDCU.64 UR4, c[0x0][0x380] ;
    MOV R40, R2 ;
    LDCU.64 UR6, c[0x0][0x388] ;
    MOV R41, R2 ;
    IADD.64 R30, R30, UR4 ;
    MOV R42, R2 ;
    MOV R43, R2 ;
    IADD.64 R32, R32, UR6 ;
    IADD3 R6, PT, PT, R6, 0x4, RZ ;
    IADD3 R20, PT, PT, R20, 0x1, RZ ;
    BRA L_top ;
L_out:
    STG.E desc[UR8][R6.64], R30 ;
    STG.E desc[UR8][R6.64+0x8], R32 ;
    EXIT ;
";

#[test]
fn a_constant_load_leaves_its_batch_where_the_first_reader_of_the_batch_reads_nothing_of_it() {
    let (base, near) = both(A_BATCH_WITH_TWO_READERS);
    // without the switch: both loads on one write barrier, the reader of the first waits it -- and with it the
    // second load, armed two words in front of it --, the reader of the second carries no bit
    let b = base.wb("LDCU.64 UR4");
    assert_eq!(base.wb("LDCU.64 UR6"), b, "{:#?}", base.words);
    assert_eq!(base.word("IADD.64 R30,").wait, vec![b], "{:#?}", base.words);
    assert!(base.word("IADD.64 R32,").wait.is_empty(), "{:#?}", base.words);
    // under the switch the second load is a use of its own on another scoreboard and ITS reader waits it; the
    // first load and its reader stay as they are
    let c = near.wb("LDCU.64 UR6");
    assert!(c != b && c != near.rb("LDGSTS.E"), "the second load stands alone: {:#?}", near.words);
    assert_eq!(near.wb("LDCU.64 UR4"), b, "{:#?}", near.words);
    assert_eq!(near.word("IADD.64 R30,").wait, vec![b], "{:#?}", near.words);
    assert_eq!(near.word("IADD.64 R32,").wait, vec![c], "{:#?}", near.words);
    assert_eq!(moved(&base, &near), vec!["LDCU.64 UR6, c[0x0][0x388]", "IADD.64 R32, R32, UR6"], "{:#?}", near.words);
}

#[test]
fn the_reader_waits_the_new_number_and_no_wait_bit_comes_off() {
    for body in [A_RESULT_IN_FRONT_OF_A_REWRITER, A_BATCH_WITH_TWO_READERS] {
        let (base, near) = both(body);
        let mut on = 0;
        for (x, y) in base.words.iter().zip(&near.words) {
            assert!(x.wait.iter().all(|b| y.wait.contains(b)), "a wait bit came off `{}`: {:?} -> {:?}", x.text, x.wait, y.wait);
            on += y.wait.len() - x.wait.len();
        }
        assert_eq!(on, 1, "one wait bit is put on -- the reader's: {:#?}", near.words);
        assert_ne!(base.cubin, near.cubin);
    }
}

/// The first text without its copy word: the loop holds none.
#[test]
fn outside_a_loop_that_holds_a_copy_word_nothing_moves() {
    let body = A_RESULT_IN_FRONT_OF_A_REWRITER.replace("    LDGSTS.E [R12+0x2000], desc[UR8][R6.64], P3 ;\n", "");
    let (base, near) = both(&body);
    assert_eq!(base.wb("S2R R8"), base.rb("LDS R5"), "the same pair stands in the text: {:#?}", base.words);
    assert_eq!(base.cubin, near.cubin, "{:#?}", near.words);
}

#[test]
fn the_switch_alone_changes_nothing() {
    // without `CUBIT_WAIT_POLICY=1` and the flow graph the switch is not honoured
    for body in [A_RESULT_IN_FRONT_OF_A_REWRITER, A_BATCH_WITH_TWO_READERS] {
        assert_eq!(build(body, &[]).cubin, build(body, &[NEAR]).cubin);
        assert_eq!(build(body, &[SYNC]).cubin, build(body, &[SYNC, NEAR]).cubin);
    }
}

/// A loop that holds a copy word. In front of it a store whose base the word behind the copy word rewrites:
/// that word is the word of an ordered event (`P2R`, the predicate set as a whole) and waits the store's read
/// barrier one word behind the copy word, whose own read barrier stands on the same scoreboard. The first
/// rewriter of the copy word's registers stands two words further on.
const A_COPY_WORD_IN_FRONT_OF_AN_EVENT_WORD: &str = "    S2R R2, SR_TID.X ;
    MOV R6, R2 ;
    MOV R7, RZ ;
    MOV R12, RZ ;
    MOV R16, R2 ;
    MOV R20, RZ ;
L_top:
    ISETP.GE.AND P0, PT, R20, 0x8, PT ;
    @P0 BRA L_out ;
    ISETP.NE.AND P3, PT, R2, RZ, PT ;
    STS [R16+0x100], R2 ;
    LDGSTS.E [R12+0x2000], desc[UR8][R6.64], P3 ;
    P2R R16, PR, RZ, 0x1 ;
    IADD3 R10, PT, PT, R2, R16, RZ ;
    IADD3 R6, PT, PT, R6, 0x4, RZ ;
    IADD3 R20, PT, PT, R20, 0x1, RZ ;
    BRA L_top ;
L_out:
    STG.E desc[UR8][R6.64], R10 ;
    EXIT ;
";
const THE_COPY_WORD: &str = "LDGSTS.E [R12+0x2000], desc[UR8][R6.64], P3";

#[test]
fn the_read_barrier_of_a_copy_word_stands_alone_where_an_event_word_waits_behind_it() {
    let (base, near) = both(A_COPY_WORD_IN_FRONT_OF_AN_EVENT_WORD);
    // without the switch: the store's read barrier and the copy word's stand on one scoreboard, and the event
    // word -- the rewriter of the store's base, which rewrites nothing of the copy word -- waits it one word
    // behind the copy word
    let r = base.rb("LDGSTS.E");
    assert_eq!(base.rb("STS"), r, "{:#?}", base.words);
    assert_eq!(base.word("P2R R16,").wait, vec![r], "{:#?}", base.words);
    // under the switch the copy word's read barrier takes a scoreboard on which nothing else stands over its
    // flight; the store's stays, and the event word keeps the wait it has
    let s = near.rb("LDGSTS.E");
    assert_ne!(s, r, "the read barrier stands alone: {:#?}", near.words);
    assert_eq!(near.rb("STS"), r, "{:#?}", near.words);
    assert_eq!(near.word("P2R R16,").wait, vec![r], "{:#?}", near.words);
    // nothing else moves but the first rewriter of the copy word's base, which waits the new number
    assert_eq!(near.word("IADD3 R6,").wait, vec![s], "{:#?}", near.words);
    assert_eq!(moved(&base, &near), vec![THE_COPY_WORD, "IADD3 R6, PT, PT, R6, 0x4, RZ"], "{:#?}", near.words);
}

/// The same loop with two paths behind the event word: the one that falls through rewrites the uniform
/// register of the copy word's descriptor first (`LDCU.64 UR8`), the other goes round it to the word that
/// advances the copy word's base.
const TWO_PATHS_BEHIND_A_COPY_WORD: &str = "    S2R R2, SR_TID.X ;
    MOV R6, R2 ;
    MOV R7, RZ ;
    MOV R12, RZ ;
    MOV R16, R2 ;
    MOV R20, RZ ;
L_top:
    ISETP.GE.AND P0, PT, R20, 0x8, PT ;
    @P0 BRA L_out ;
    ISETP.NE.AND P3, PT, R2, RZ, PT ;
    STS [R16+0x100], R2 ;
    LDGSTS.E [R12+0x2000], desc[UR8][R6.64], P3 ;
    P2R R16, PR, RZ, 0x1 ;
    @P3 BRA L_skip ;
    LDCU.64 UR8, c[0x0][0x380] ;
    MOV R40, R2 ;
L_skip:
    IADD3 R10, PT, PT, R2, R16, RZ ;
    IADD3 R6, PT, PT, R6, 0x4, RZ ;
    IADD3 R20, PT, PT, R20, 0x1, RZ ;
    BRA L_top ;
L_out:
    STG.E desc[UR8][R6.64], R10 ;
    EXIT ;
";

#[test]
fn the_first_rewriter_of_its_registers_waits_the_new_number_on_every_path() {
    let (base, near) = both(TWO_PATHS_BEHIND_A_COPY_WORD);
    let (r, s) = (base.rb("LDGSTS.E"), near.rb("LDGSTS.E"));
    assert_eq!(base.word("P2R R16,").wait, vec![r], "{:#?}", base.words);
    assert_ne!(s, r, "the read barrier moved: {:#?}", near.words);
    // the registers of the moved copy word count the uniform register of its descriptor: on the path that
    // falls through the constant load that rewrites it is the first rewriter, on the path round it the word
    // that advances the base -- each waits the new number
    assert!(near.word("LDCU.64 UR8,").wait.contains(&s), "{:#?}", near.words);
    assert!(near.word("IADD3 R6,").wait.contains(&s), "{:#?}", near.words);
    // no wait bit comes off, these two are put on, and nothing else moves
    let mut on = 0;
    for (x, y) in base.words.iter().zip(&near.words) {
        assert!(x.wait.iter().all(|b| y.wait.contains(b)), "a wait bit came off `{}`: {:?} -> {:?}", x.text, x.wait, y.wait);
        on += y.wait.len() - x.wait.len();
    }
    assert_eq!(on, 2, "{:#?}", near.words);
    assert_eq!(moved(&base, &near), vec![THE_COPY_WORD, "LDCU.64 UR8, c[0x0][0x380]", "IADD3 R6, PT, PT, R6, 0x4, RZ"], "{:#?}", near.words);
}

/// The first loop with register reads the author numbered in front of the store -- one on each scoreboard of
/// `on` --, each read behind the first rewriter of the copy word's base: over the flight of the copy word's
/// read barrier a result is pending on every scoreboard of `on`.
fn with_results_pending_on(on: &[u8]) -> String {
    let numbered: String = on.iter().map(|b| format!("    [B------:R-:W{b}:-:S01] S2R R{}, SR_CTAID.X ;\n", 29 + b)).collect();
    let readers: String = on.iter().map(|b| format!("    IADD3 R{}, PT, PT, R{}, R2, RZ ;\n", 39 + b, 29 + b)).collect();
    let body = A_COPY_WORD_IN_FRONT_OF_AN_EVENT_WORD.replace("    STS [R16+0x100], R2 ;\n", &format!("{numbered}    STS [R16+0x100], R2 ;\n"));
    let advance = "    IADD3 R6, PT, PT, R6, 0x4, RZ ;\n";
    assert!(body.contains(advance));
    body.replace(advance, &format!("{advance}{readers}"))
}

#[test]
fn a_use_stays_where_no_scoreboard_is_empty_by_the_fields() {
    // a result pending on each of the five other scoreboards over the flight: the pair stands in the text and
    // the use stays -- the build is the build without the switch, byte for byte
    let (base, near) = both(&with_results_pending_on(&[1, 2, 3, 4, 5]));
    let r = base.rb("LDGSTS.E");
    assert_eq!(r, 0, "{:#?}", base.words);
    assert_eq!(base.word("P2R R16,").wait, vec![r], "{:#?}", base.words);
    assert_eq!(base.cubin, near.cubin, "{:#?}", near.words);
    // with scoreboard 4 left alone the read barrier takes it: the lowest that is EMPTY, not the lowest
    let (base, near) = both(&with_results_pending_on(&[1, 2, 3, 5]));
    assert_eq!(base.rb("LDGSTS.E"), 0, "{:#?}", base.words);
    assert_eq!(near.rb("LDGSTS.E"), 4, "{:#?}", near.words);
    assert!(near.word("IADD3 R6,").wait.contains(&4), "{:#?}", near.words);
    assert_eq!(moved(&base, &near), vec![THE_COPY_WORD, "IADD3 R6, PT, PT, R6, 0x4, RZ"], "{:#?}", near.words);
}

/// A loop that holds a copy word. In it two constant loads of one form -- ONE batch on one write barrier --
/// and, between the two, the rewriter of a shared load's base: it waits the scoreboard of the batch for that
/// load's read barrier one word behind the FIRST load of the batch. The readers of both loads stand behind
/// the second.
const A_REWRITER_BEHIND_THE_FIRST_LOAD_OF_A_BATCH: &str = "    S2R R2, SR_TID.X ;
    MOV R6, R2 ;
    MOV R7, RZ ;
    MOV R12, RZ ;
    MOV R16, R2 ;
    MOV R20, RZ ;
    MOV R30, R2 ;
    MOV R31, RZ ;
    MOV R32, R2 ;
    MOV R33, RZ ;
L_top:
    ISETP.GE.AND P0, PT, R20, 0x8, PT ;
    @P0 BRA L_out ;
    ISETP.NE.AND P3, PT, R2, RZ, PT ;
    LDGSTS.E [R12+0x2000], desc[UR8][R6.64], P3 ;
    LDS R5, [R16+0x100] ;
    LDCU.64 UR4, c[0x0][0x380] ;
    IADD3 R16, PT, PT, R16, 0x4, RZ ;
    LDCU.64 UR6, c[0x0][0x388] ;
    MOV R41, R2 ;
    MOV R42, R5 ;
    IADD.64 R30, R30, UR4 ;
    IADD.64 R32, R32, UR6 ;
    IADD3 R6, PT, PT, R6, 0x4, RZ ;
    IADD3 R20, PT, PT, R20, 0x1, RZ ;
    BRA L_top ;
L_out:
    STG.E desc[UR8][R6.64], R30 ;
    STG.E desc[UR8][R6.64+0x8], R32 ;
    EXIT ;
";

#[test]
fn a_load_that_leaves_its_batch_is_waited_by_its_own_reader_and_not_by_the_other_load() {
    let (base, near) = both(A_REWRITER_BEHIND_THE_FIRST_LOAD_OF_A_BATCH);
    // without the switch: both loads on one write barrier beside the shared load's read barrier, whose
    // rewriter waits that scoreboard one word behind the first load; the reader of the first load waits it,
    // the reader of the second carries no bit
    let b = base.wb("LDCU.64 UR4");
    assert_eq!(base.wb("LDCU.64 UR6"), b, "{:#?}", base.words);
    assert_eq!(base.rb("LDS R5"), b, "{:#?}", base.words);
    assert_eq!(base.word("IADD3 R16,").wait, vec![b], "{:#?}", base.words);
    assert_eq!(base.word("IADD.64 R30,").wait, vec![b], "{:#?}", base.words);
    assert!(base.word("IADD.64 R32,").wait.is_empty(), "{:#?}", base.words);
    // under the switch the first load takes a scoreboard of its own, and the word that waits the new number
    // is ITS reader -- beside the bit it has; the other load of the batch reads nothing of it: the flight goes
    // through it and it carries no wait
    let c = near.wb("LDCU.64 UR4");
    assert_ne!(c, b, "the first load stands alone: {:#?}", near.words);
    assert!(near.word("LDCU.64 UR6").wait.is_empty(), "the other load of the batch waits nothing: {:#?}", near.words);
    let reader = &near.word("IADD.64 R30,").wait;
    assert!(reader.len() == 2 && reader.contains(&b) && reader.contains(&c), "{:#?}", near.words);
    // the second load then stands on a scoreboard the reader of the first still waits without reading it: it
    // leaves too, and its own reader waits it; the rewriter keeps its wait
    let d = near.wb("LDCU.64 UR6");
    assert!(d != b && d != c, "the second load stands alone: {:#?}", near.words);
    assert_eq!(near.word("IADD.64 R32,").wait, vec![d], "{:#?}", near.words);
    assert_eq!(near.word("IADD3 R16,").wait, vec![b], "{:#?}", near.words);
}

/// A loop that holds a copy word. In front of it a shared load (`LDS R16`) whose write barrier shares
/// the copy word's scoreboard; directly behind the copy word stands a warp-ordering word (`SYNCS.PHASECHK`)
/// that reads `R16` (so it waits that scoreboard) and rewrites nothing of the copy word.
const A_COPY_WORD_IN_FRONT_OF_A_WARP_ORDERING_WORD: &str = "    S2R R2, SR_TID.X ;
    MOV R6, R2 ;
    MOV R7, RZ ;
    MOV R12, RZ ;
    MOV R18, R2 ;
    MOV R20, RZ ;
L_top:
    ISETP.GE.AND P0, PT, R20, 0x8, PT ;
    @P0 BRA L_out ;
    ISETP.NE.AND P3, PT, R2, RZ, PT ;
    LDS R16, [R18+0x100] ;
    LDGSTS.E [R12+0x2000], desc[UR8][R6.64], P3 ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [R18+URZ], R16 ;
    IADD3 R6, PT, PT, R6, 0x4, RZ ;
    IADD3 R20, PT, PT, R20, 0x1, RZ ;
    BRA L_top ;
L_out:
    STG.E desc[UR8][R6.64], R2 ;
    EXIT ;
";

#[test]
fn a_warp_ordering_word_behind_a_copy_word_keeps_the_recipes_wait() {
    let (base, near) = both(A_COPY_WORD_IN_FRONT_OF_A_WARP_ORDERING_WORD);
    let r = base.rb("LDGSTS.E");
    assert_eq!(base.wb("LDS R16"), r, "{:#?}", base.words);
    assert!(base.word("SYNCS.PHASECHK").wait.contains(&r), "{:#?}", base.words);
    // Clause (i) only matches BRA | P2R; a warp-ordering word (SYNCS) keeps the recipe's wait.
    assert_eq!(near.rb("LDGSTS.E"), r, "LDGSTS must keep scoreboard {r} behind SYNCS: {:#?}", near.words);
    assert_eq!(base.cubin, near.cubin, "nothing may move for a warp-ordering event word: {:#?}", near.words);
}

#[test]
fn clause_one_asks_cycles_one_to_eight_not_words() {
    // Two words behind LDGSTS (inside the 8-word reach), at 9 issue cycles (LDGSTS S04 + MOV S05):
    // clause (i) requires 1..=8 issue cycles, so LDGSTS must keep its scoreboard.
    let far = A_COPY_WORD_IN_FRONT_OF_AN_EVENT_WORD.replace(
        "    P2R R16, PR, RZ, 0x1 ;\n",
        "    [B------:R-:W-:-:S05] MOV R40, R2 ;\n    P2R R16, PR, RZ, 0x1 ;\n",
    );
    let (base_far, near_far) = both(&far);
    let r = base_far.rb("LDGSTS.E");
    assert_eq!(base_far.word("P2R R16,").wait, vec![r], "{:#?}", base_far.words);
    assert_eq!(near_far.rb("LDGSTS.E"), r, "distance > 8 cycles must NOT move LDGSTS: {:#?}", near_far.words);
    assert_eq!(base_far.cubin, near_far.cubin, "nothing moves past 8 cycles");

    // At exactly 8 issue cycles (LDGSTS S04 + MOV S04): P2R is inside 1..=8 cycles and moves LDGSTS.
    let inside = A_COPY_WORD_IN_FRONT_OF_AN_EVENT_WORD.replace(
        "    P2R R16, PR, RZ, 0x1 ;\n",
        "    [B------:R-:W-:-:S04] MOV R40, R2 ;\n    P2R R16, PR, RZ, 0x1 ;\n",
    );
    let (base_in, near_in) = both(&inside);
    let r_in = base_in.rb("LDGSTS.E");
    assert_ne!(near_in.rb("LDGSTS.E"), r_in, "within 1..=8 cycles P2R must move LDGSTS: {:#?}", near_in.words);
}

const NEAR_ALL: (&str, &str) = ("CUBIT_SB_NEAR", "all");

#[test]
fn sb_near_all_moves_near_result_in_lds_loop_without_copy_word() {
    // Same loop as A_RESULT_IN_FRONT_OF_A_REWRITER without LDGSTS: holds LDS, no copy word.
    let body = A_RESULT_IN_FRONT_OF_A_REWRITER.replace("    LDGSTS.E [R12+0x2000], desc[UR8][R6.64], P3 ;\n", "");
    let base = build(&body, &[SYNC, POLICY, WIDE, DRAINED]);
    let near1 = build(&body, &[SYNC, POLICY, WIDE, DRAINED, NEAR]);
    let near_all = build(&body, &[SYNC, POLICY, WIDE, DRAINED, NEAR_ALL]);
    // CUBIT_SB_NEAR=1 stays byte-identical on non-LDGSTS loops.
    assert_eq!(base.cubin, near1.cubin, "CUBIT_SB_NEAR=1 must leave non-LDGSTS loops untouched");
    let r = base.rb("LDS R5");
    assert_eq!(base.wb("S2R R8"), r, "{:#?}", base.words);
    assert_eq!(base.word("IADD3 R16,").wait, vec![r], "{:#?}", base.words);
    // CUBIT_SB_NEAR=all moves S2R R8 off LDS's read-barrier scoreboard onto an empty scoreboard,
    // puts the new wait bit on S2R's reader (IADD3 R9), and drops zero existing wait bits.
    let s = near_all.wb("S2R R8");
    assert!(s != r && s != near_all.wb("LDS R5"), "S2R must move to an empty scoreboard under CUBIT_SB_NEAR=all: {:#?}", near_all.words);
    assert_eq!(near_all.word("IADD3 R9,").wait, vec![s], "{:#?}", near_all.words);
    assert_eq!(near_all.word("IADD3 R16,").wait, vec![r], "{:#?}", near_all.words);
    assert_eq!(moved(&base, &near_all), vec!["S2R R8, SR_CTAID.X", "IADD3 R9, PT, PT, R8, 0x1, RZ"], "{:#?}", near_all.words);
}

#[test]
fn sb_near_all_covers_ldg_and_shfl_loops_and_ignores_straight_line_code() {
    // A decode-style loop holding SHFL.BFLY + LDS (no LDGSTS) with a near S2R collision.
    let shfl_loop = "    S2R R2, SR_TID.X ;
    MOV R6, R2 ;
    MOV R7, RZ ;
    MOV R16, R2 ;
    MOV R20, RZ ;
L_top:
    ISETP.GE.AND P0, PT, R20, 0x8, PT ;
    @P0 BRA L_out ;
    SHFL.BFLY PT, R5, R16, 0x1, 0x1f ;
    S2R R8, SR_CTAID.X ;
    IADD3 R16, PT, PT, R16, 0x4, RZ ;
    IADD3 R9, PT, PT, R8, 0x1, RZ ;
    IADD3 R10, PT, PT, R5, R9, RZ ;
    IADD3 R20, PT, PT, R20, 0x1, RZ ;
    BRA L_top ;
L_out:
    STG.E desc[UR8][R6.64], R10 ;
    EXIT ;
";
    let base = build(shfl_loop, &[SYNC, POLICY, WIDE, DRAINED]);
    let near1 = build(shfl_loop, &[SYNC, POLICY, WIDE, DRAINED, NEAR]);
    let near_all = build(shfl_loop, &[SYNC, POLICY, WIDE, DRAINED, NEAR_ALL]);
    assert_eq!(base.cubin, near1.cubin, "CUBIT_SB_NEAR=1 must leave SHFL loop untouched");
    let r = base.rb("SHFL.BFLY");
    assert_eq!(base.wb("S2R R8"), r, "{:#?}", base.words);
    let s = near_all.wb("S2R R8");
    assert_ne!(s, r, "CUBIT_SB_NEAR=all must separate S2R from SHFL read barrier: {:#?}", near_all.words);
    assert!(near_all.word("IADD3 R9,").wait.contains(&s), "{:#?}", near_all.words);

    // Straight-line code outside any loop stays untouched even under CUBIT_SB_NEAR=all.
    let straight = "    S2R R2, SR_TID.X ;
    MOV R6, R2 ;
    MOV R7, RZ ;
    MOV R16, R2 ;
    LDS R5, [R16+0x100] ;
    S2R R8, SR_CTAID.X ;
    IADD3 R16, PT, PT, R16, 0x4, RZ ;
    IADD3 R9, PT, PT, R8, 0x1, RZ ;
    IADD3 R10, PT, PT, R5, R9, RZ ;
    STG.E desc[UR8][R6.64], R10 ;
    EXIT ;
";
    let sb = build(straight, &[SYNC, POLICY, WIDE, DRAINED]);
    let sa = build(straight, &[SYNC, POLICY, WIDE, DRAINED, NEAR_ALL]);
    assert_eq!(sb.cubin, sa.cubin, "CUBIT_SB_NEAR=all must not touch non-loop code");
}
