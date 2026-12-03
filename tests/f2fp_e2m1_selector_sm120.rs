//! The E2M1 source-byte selector beside `.reuse` (`encoder.rs::op_f2fp_ra_sel`) ON THE SM120 ROW
//! `F2FP_R_R_R` `BF16,E2M1,UNPACK_B` — the row the attention sources `sparse_mla_prefill_v42` / `v43` write
//! (`F2FP.BF16.E2M1.UNPACK_B Rd, Ra[.B1|.B2|.B3], Rb.B0`).
//!
//! Every word below was named once more by the vendor's disassembler (nvdisasm, `-b SM120`, CPU only) with the
//! text that stands beside it. Encoding evidence only: no GPU execution, no numerical semantics, no timing.
//!
//! What the selector function does on this row:
//! * the shapes production writes — no suffix, `.B1`, `.B2`, `.B3` on the source, `.B0` on the scale operand —
//!   assemble to the words pinned here (the first four such words of the committed v42 cubin, with their own
//!   control codes);
//! * `.reuse` on the source operand is read alone (`R74.reuse`, selector 0) and behind the selector
//!   (`R74.B1.reuse`); the vendor prints the flag in front of the selector (`R74.reuse.B1`), and so does cubit;
//! * a repeated selector (`R74.B1.B2` — the last one used to win), a repeated `.reuse` and an unknown suffix
//!   are refused.
//!
//! NOT covered: a control code without the yield flag — there the vendor prints no `.reuse` (one flag) or
//! refuses the word (both flags), a law of the control field and not of this row.
use cubit::{decoder::DecodeIndex, IsaTable};

const KEY: &str = "F2FP_R_R_R";
const GROUP: &str = "BF16,E2M1,UNPACK_B";
const M: &str = "F2FP.BF16.E2M1.UNPACK_B";

fn table() -> IsaTable {
    IsaTable::load(std::path::Path::new("tables/sm120.json")).unwrap()
}

fn assemble(table: &IsaTable, control: &str, text: &str) -> anyhow::Result<u128> {
    let parsed = cubit::parse_cuasm_line(&format!("[{control}] {text} ;"), 0)?;
    cubit::encoder::encode_instruction(&parsed, table)
}

fn print(table: &IsaTable, index: &DecodeIndex, word: u128) -> String {
    let decoded = index
        .decode(word, 0, table)
        .unwrap_or_else(|error| panic!("{word:032x}: {error}"));
    assert_eq!(
        (decoded.key.as_str(), decoded.mod_group.as_str()),
        (KEY, GROUP),
        "{word:032x}"
    );
    cubit::printer::to_sass(&decoded)
        .trim_end_matches(';')
        .trim()
        .to_string()
}

#[test]
fn production_shapes_assemble_to_the_pinned_words() {
    let table = table();
    let index = DecodeIndex::build(&table);
    for (control, operands, word) in [
        ("B-1----:R-:W-:Y:S01", "R4, R74, R72.B0", 0x002fe200020412480000004a0204763eu128),
        ("B------:R-:W-:Y:S01", "R5, R74.B1, R72.B0", 0x000fe200020413480000004a0205763eu128),
        ("B-1----:R-:W-:Y:S01", "R6, R74.B2, R72.B0", 0x002fe200030412480000004a0206763eu128),
        ("B------:R-:W-:Y:S01", "R7, R74.B3, R72.B0", 0x000fe200030413480000004a0207763eu128),
    ] {
        let text = format!("{M} {operands}");
        assert_eq!(
            assemble(&table, control, &text).unwrap_or_else(|error| panic!("{text}: {error}")),
            word,
            "{text}"
        );
        assert_eq!(print(&table, &index, word), text, "{word:032x}");
    }
}

#[test]
fn reuse_beside_the_selector_is_read_and_printed_in_the_vendor_order() {
    let table = table();
    let index = DecodeIndex::build(&table);
    // (what is written, the word, the vendor's text of that word)
    for (operands, word, vendor) in [
        ("R5, R74.reuse, R72.B0", 0x080fe200020412480000004a0205763eu128, "R5, R74.reuse, R72.B0"),
        ("R5, R74.B1.reuse, R72.B0", 0x080fe200020413480000004a0205763eu128, "R5, R74.reuse.B1, R72.B0"),
        ("R5, R74.reuse.B1, R72.B0", 0x080fe200020413480000004a0205763eu128, "R5, R74.reuse.B1, R72.B0"),
        (
            "R5, R74.B3.reuse, R72.reuse.B0",
            0x180fe200030413480000004a0205763eu128,
            "R5, R74.reuse.B3, R72.reuse.B0",
        ),
    ] {
        let text = format!("{M} {operands}");
        assert_eq!(
            assemble(&table, "B------:R-:W-:Y:S01", &text)
                .unwrap_or_else(|error| panic!("{text}: {error}")),
            word,
            "{text}"
        );
        assert_ne!(word & (1u128 << 123), 0, "{text}: the source operand's reuse flag");
        assert_eq!(print(&table, &index, word), format!("{M} {vendor}"), "{word:032x}");
    }
}

#[test]
fn repeated_and_unknown_suffixes_are_refused() {
    let table = table();
    for operands in [
        "R5, R74.B1.B2, R72.B0",
        "R5, R74.reuse.reuse, R72.B0",
        "R5, R74.reuse.B1.reuse, R72.B0",
        "R5, R74.B4, R72.B0",
        "R5, R74.H1.B2, R72.B0",
        "R5, R74.B1.NP, R72.B0",
    ] {
        let text = format!("{M} {operands}");
        assert!(
            assemble(&table, "B------:R-:W-:Y:S01", &text).is_err(),
            "{text}"
        );
    }
}
