//! SM121a tensor-core long tail (session T-23, 2026-11-08; KNOWN_ISSUES T1, the GB10 line): the remaining harvest rows of QMMA / HMMA / OMMA / DMMA / IMMA on sm121a.json verified row by row with nvdisasm 13.1 (-b SM121) over the whole 128-bit word by `tools/probes/re_sm120_rows.py --family tensor --arch SM121`, the GB10 census words as witnesses (the GB10 corpus is cuBLASLt code: the HMMA / IMMA forms carry its words); the shadowed dotted keys retired as aliases; the rows left are named.
//! Fixture `tests/fixtures/sm121a_rows_tensor_nvdisasm.jsonl` (`tools/probes/re_sm120_rows.py probe --family tensor --arch SM121`,
//! nvdisasm 13.1, the table's own corpus words as witnesses); the test body is `tests/sm120_rows_common.inc` (session T-23, 2026-11-08).

const TABLE: &str = "tables/sm121a.json";
const FAMILY: &str = "tensor";
const SOURCE: &str = "rows-tensor-2026-11-07";
const MNEMONICS: &[&str] = &["QMMA", "HMMA", "OMMA", "DMMA", "IMMA"];
const FIXTURE: &str = include_str!("fixtures/sm121a_rows_tensor_nvdisasm.jsonl");
const MEASURED_ROWS: usize = 151;
const ALIAS_ROWS: usize = 135;
const DEAD_ROWS: usize = 1;
const FORM_WORDS: usize = 6764;
const WITNESS_WORDS: usize = 21;
/// Rows of the family's mnemonics another batch measures on its own branch: none on this table.
const LEFT_TO_OTHER_BATCHES: usize = 0;
const ALIAS_KEYS: &[(&str, &str)] = &[
    ("DMMA.8x8x4.RM_P_R_R_R_R", "DMMA.8x8x4.RM_R_R_R_R"),
    ("DMMA.8x8x4.RP_P_R_R_R_R", "DMMA.8x8x4.RP_R_R_R_R"),
    ("DMMA.8x8x4_P_R_R_R_R", "DMMA.8x8x4_R_R_R_R"),
    ("DMMA.8x8x4_R_R_R_R_?", "DMMA.8x8x4_R_R_R_R"),
    ("DMMA.INVALID1_P_R_R_R_R", "DMMA.INVALID1_R_R_R_R"),
    ("DMMA.INVALID2_P_R_R_R_R", "DMMA.INVALID2_R_R_R_R"),
    ("HMMA.16816.F32.BF16_P_R_R_R_R", "HMMA.16816.F32.BF16_R_R_R_R"),
    ("HMMA.16816.F32.TF32_P_R_R_R_R", "HMMA.16816.F32.TF32_R_R_R_R"),
    ("HMMA.16816.F32_P_R_R_R_R", "HMMA.16816.F32_R_R_R_R"),
    ("HMMA.1684.F16.BF16_P_R_R_R_R", "HMMA.1684.F16.BF16_R_R_R_R"),
    ("HMMA.1684.F32.BF16_P_R_R_R_R", "HMMA.1684.F32.BF16_R_R_R_R"),
    ("HMMA.1684.F32.TF32_P_R_R_R_R", "HMMA_R_R_R_R"),
    ("HMMA.1684.F32.TF32_R_R_R_R", "HMMA_R_R_R_R"),
    ("HMMA.1684.F32_P_R_R_R_R", "HMMA.1684.F32_R_R_R_R"),
    ("HMMA.SP.16816.F16.BF16_P_R_R_R_R_R_II", "HMMA.SP.16816.F16.BF16_R_R_R_R_R_II"),
    ("HMMA.SP.16816.F16.TF32_P_R_R_R_R_R_II", "HMMA.SP.16816.F16.TF32_R_R_R_R_R_II"),
    ("HMMA.SP.16816.F32.BF16_P_R_R_R_R_R_II", "HMMA.SP.16816.F32.BF16_R_R_R_R_R_II"),
    ("HMMA.SP.16816.F32.TF32_P_R_R_R_R_R_II", "HMMA.SP.16816.F32.TF32_R_R_R_R_R_II"),
    ("HMMA.SP.16816.F32_P_R_R_R_R_R_II", "HMMA.SP.16816.F32_R_R_R_R_R_II"),
    ("HMMA.SP.1688.F32.BF16_P_R_R_R_R_R_II", "HMMA.SP.1688.F32.BF16_R_R_R_R_R_II"),
    ("HMMA.SP.1688.F32.TF32_P_R_R_R_R_R_II", "HMMA.SP.1688.F32.TF32_R_R_R_R_R_II"),
    ("HMMA.SP.INVALID2.F16.BF16_P_R_R_R_R_R_II", "HMMA.SP.INVALID2.F16.BF16_R_R_R_R_R_II"),
    ("HMMA.SP.INVALID2.F16.TF32_P_R_R_R_R_R_II", "HMMA.SP.INVALID2.F16.TF32_R_R_R_R_R_II"),
    ("HMMA.SP.INVALID2.F32.BF16_P_R_R_R_R_R_II", "HMMA.SP.INVALID2.F32.BF16_R_R_R_R_R_II"),
    ("HMMA.SP.INVALID2.F32.TF32_P_R_R_R_R_R_II", "HMMA.SP.INVALID2.F32.TF32_R_R_R_R_R_II"),
    ("HMMA.SP.INVALID2.F32_P_R_R_R_R_R_II", "HMMA.SP.INVALID2.F32_R_R_R_R_R_II"),
    ("IMMA.16816.U8.U8.SAT_P_R_R_R_R", "IMMA.16816.U8.U8.SAT_R_R_R_R"),
    ("QMMA.16816.F16.E2M3.E2M3_P_R_R_R_R", "QMMA.16816.F16.E2M3.E2M3_R_R_R_R"),
    ("QMMA.16816.F16.E2M3.E4M3_P_R_R_R_R", "QMMA.16816.F16.E2M3.E4M3_R_R_R_R"),
    ("QMMA.16816.F16.E2M3.E5M2_P_R_R_R_R", "QMMA.16816.F16.E2M3.E5M2_R_R_R_R"),
    ("QMMA.16816.F16.E4M3.E2M3_P_R_R_R_R", "QMMA.16816.F16.E4M3.E2M3_R_R_R_R"),
    ("QMMA.16816.F16.E4M3.E5M2_P_R_R_R_R", "QMMA.16816.F16.E4M3.E5M2_R_R_R_R"),
    ("QMMA.16816.F16.E5M2.E2M3_P_R_R_R_R", "QMMA.16816.F16.E5M2.E2M3_R_R_R_R"),
    ("QMMA.16816.F16.E5M2.E4M3_P_R_R_R_R", "QMMA.16816.F16.E5M2.E4M3_R_R_R_R"),
    ("QMMA.16816.F16.E5M2.E5M2_P_R_R_R_R", "QMMA.16816.F16.E5M2.E5M2_R_R_R_R"),
    ("QMMA.16816.F32.E2M3.E2M3_P_R_R_R_R", "QMMA.16816.F32.E2M3.E2M3_R_R_R_R"),
    ("QMMA.16816.F32.E2M3.E4M3_P_R_R_R_R", "QMMA.16816.F32.E2M3.E4M3_R_R_R_R"),
    ("QMMA.16816.F32.E2M3.E5M2_P_R_R_R_R", "QMMA.16816.F32.E2M3.E5M2_R_R_R_R"),
    ("QMMA.16816.F32.E4M3.E2M3_P_R_R_R_R", "QMMA.16816.F32.E4M3.E2M3_R_R_R_R"),
    ("QMMA.16816.F32.E4M3.E4M3_P_R_R_R_R", "QMMA.16816.F32.E4M3.E4M3_R_R_R_R"),
    ("QMMA.16816.F32.E4M3.E5M2_P_R_R_R_R", "QMMA.16816.F32.E4M3.E5M2_R_R_R_R"),
    ("QMMA.16816.F32.E5M2.E2M3_P_R_R_R_R", "QMMA.16816.F32.E5M2.E2M3_R_R_R_R"),
    ("QMMA.16816.F32.E5M2.E4M3_P_R_R_R_R", "QMMA.16816.F32.E5M2.E4M3_R_R_R_R"),
    ("QMMA.16816.F32.E5M2.E5M2_P_R_R_R_R", "QMMA.16816.F32.E5M2.E5M2_R_R_R_R"),
    ("QMMA.16832.F16.E2M3.E2M3_P_R_R_R_R", "QMMA.16832.F16.E2M3.E2M3_R_R_R_R"),
    ("QMMA.16832.F16.E2M3.E4M3_P_R_R_R_R", "QMMA.16832.F16.E2M3.E4M3_R_R_R_R"),
    ("QMMA.16832.F16.E2M3.E5M2_P_R_R_R_R", "QMMA.16832.F16.E2M3.E5M2_R_R_R_R"),
    ("QMMA.16832.F16.E4M3.E2M3_P_R_R_R_R", "QMMA.16832.F16.E4M3.E2M3_R_R_R_R"),
    ("QMMA.16832.F16.E4M3.E4M3_P_R_R_R_R", "QMMA.16832.F16.E4M3.E4M3_R_R_R_R"),
    ("QMMA.16832.F16.E4M3.E5M2_P_R_R_R_R", "QMMA.16832.F16.E4M3.E5M2_R_R_R_R"),
    ("QMMA.16832.F16.E5M2.E2M3_P_R_R_R_R", "QMMA.16832.F16.E5M2.E2M3_R_R_R_R"),
    ("QMMA.16832.F16.E5M2.E4M3_P_R_R_R_R", "QMMA.16832.F16.E5M2.E4M3_R_R_R_R"),
    ("QMMA.16832.F16.E5M2.E5M2_P_R_R_R_R", "QMMA.16832.F16.E5M2.E5M2_R_R_R_R"),
    ("QMMA.16832.F32.E2M1.E2M1_P_R_R_R_R", "QMMA.16832.F32.E2M1.E2M1_R_R_R_R"),
    ("QMMA.16832.F32.E2M1.E2M3_P_R_R_R_R", "QMMA.16832.F32.E2M1.E2M3_R_R_R_R"),
    ("QMMA.16832.F32.E2M1.E3M2_P_R_R_R_R", "QMMA.16832.F32.E2M1.E3M2_R_R_R_R"),
    ("QMMA.16832.F32.E2M1.E4M3_P_R_R_R_R", "QMMA.16832.F32.E2M1.E4M3_R_R_R_R"),
    ("QMMA.16832.F32.E2M1.E5M2_P_R_R_R_R", "QMMA.16832.F32.E2M1.E5M2_R_R_R_R"),
    ("QMMA.16832.F32.E2M3.E2M1_P_R_R_R_R", "QMMA.16832.F32.E2M3.E2M1_R_R_R_R"),
    ("QMMA.16832.F32.E2M3.E2M3_P_R_R_R_R", "QMMA.16832.F32.E2M3.E2M3_R_R_R_R"),
    ("QMMA.16832.F32.E2M3.E3M2_P_R_R_R_R", "QMMA.16832.F32.E2M3.E3M2_R_R_R_R"),
    ("QMMA.16832.F32.E2M3.E4M3_P_R_R_R_R", "QMMA.16832.F32.E2M3.E4M3_R_R_R_R"),
    ("QMMA.16832.F32.E2M3.E5M2_P_R_R_R_R", "QMMA.16832.F32.E2M3.E5M2_R_R_R_R"),
    ("QMMA.16832.F32.E3M2.E2M1_P_R_R_R_R", "QMMA.16832.F32.E3M2.E2M1_R_R_R_R"),
    ("QMMA.16832.F32.E3M2.E2M3_P_R_R_R_R", "QMMA.16832.F32.E3M2.E2M3_R_R_R_R"),
    ("QMMA.16832.F32.E3M2.E3M2_P_R_R_R_R", "QMMA.16832.F32.E3M2.E3M2_R_R_R_R"),
    ("QMMA.16832.F32.E3M2.E4M3_P_R_R_R_R", "QMMA.16832.F32.E3M2.E4M3_R_R_R_R"),
    ("QMMA.16832.F32.E3M2.E5M2_P_R_R_R_R", "QMMA.16832.F32.E3M2.E5M2_R_R_R_R"),
    ("QMMA.16832.F32.E4M3.E2M1_P_R_R_R_R", "QMMA.16832.F32.E4M3.E2M1_R_R_R_R"),
    ("QMMA.16832.F32.E4M3.E2M3_P_R_R_R_R", "QMMA.16832.F32.E4M3.E2M3_R_R_R_R"),
    ("QMMA.16832.F32.E4M3.E3M2_P_R_R_R_R", "QMMA.16832.F32.E4M3.E3M2_R_R_R_R"),
    ("QMMA.16832.F32.E4M3.E4M3_P_R_R_R_R", "QMMA.16832.F32.E4M3.E4M3_R_R_R_R"),
    ("QMMA.16832.F32.E4M3.E4M3_R_R_R_R_UP_II_?", "QMMA.16832.F32.E4M3.E4M3_R_R_R_R_UP"),
    ("QMMA.16832.F32.E4M3.E5M2_P_R_R_R_R", "QMMA.16832.F32.E4M3.E5M2_R_R_R_R"),
    ("QMMA.16832.F32.E4M3.E5M2_R_R_R_R_UP_II_?", "QMMA.16832.F32.E4M3.E5M2_R_R_R_R_UP"),
    ("QMMA.16832.F32.E5M2.E2M1_P_R_R_R_R", "QMMA.16832.F32.E5M2.E2M1_R_R_R_R"),
    ("QMMA.16832.F32.E5M2.E2M3_P_R_R_R_R", "QMMA.16832.F32.E5M2.E2M3_R_R_R_R"),
    ("QMMA.16832.F32.E5M2.E3M2_P_R_R_R_R", "QMMA.16832.F32.E5M2.E3M2_R_R_R_R"),
    ("QMMA.16832.F32.E5M2.E4M3_P_R_R_R_R", "QMMA.16832.F32.E5M2.E4M3_R_R_R_R"),
    ("QMMA.16832.F32.E5M2.E4M3_R_R_R_R_UP_II_?", "QMMA.16832.F32.E5M2.E4M3_R_R_R_R_UP"),
    ("QMMA.16832.F32.E5M2.E5M2_P_R_R_R_R", "QMMA.16832.F32.E5M2.E5M2_R_R_R_R"),
    ("QMMA.SP.16832.F16.E2M3.E2M3_P_R_R_R_R_R_II", "QMMA.SP.16832.F16.E2M3.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F16.E2M3.E4M3_P_R_R_R_R_R_II", "QMMA.SP.16832.F16.E2M3.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F16.E2M3.E5M2_P_R_R_R_R_R_II", "QMMA.SP.16832.F16.E2M3.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F16.E4M3.E2M3_P_R_R_R_R_R_II", "QMMA.SP.16832.F16.E4M3.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F16.E4M3.E4M3_P_R_R_R_R_R_II", "QMMA.SP.16832.F16.E4M3.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F16.E4M3.E5M2_P_R_R_R_R_R_II", "QMMA.SP.16832.F16.E4M3.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F16.E5M2.E2M3_P_R_R_R_R_R_II", "QMMA.SP.16832.F16.E5M2.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F16.E5M2.E4M3_P_R_R_R_R_R_II", "QMMA.SP.16832.F16.E5M2.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F16.E5M2.E5M2_P_R_R_R_R_R_II", "QMMA.SP.16832.F16.E5M2.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F32.E2M3.E2M3_P_R_R_R_R_R_II", "QMMA.SP.16832.F32.E2M3.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F32.E2M3.E4M3_P_R_R_R_R_R_II", "QMMA.SP.16832.F32.E2M3.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F32.E2M3.E5M2_P_R_R_R_R_R_II", "QMMA.SP.16832.F32.E2M3.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F32.E4M3.E2M3_P_R_R_R_R_R_II", "QMMA.SP.16832.F32.E4M3.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F32.E4M3.E4M3_P_R_R_R_R_R_II", "QMMA.SP.16832.F32.E4M3.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F32.E4M3.E5M2_P_R_R_R_R_R_II", "QMMA.SP.16832.F32.E4M3.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F32.E5M2.E2M3_P_R_R_R_R_R_II", "QMMA.SP.16832.F32.E5M2.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F32.E5M2.E4M3_P_R_R_R_R_R_II", "QMMA.SP.16832.F32.E5M2.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.16832.F32.E5M2.E5M2_P_R_R_R_R_R_II", "QMMA.SP.16832.F32.E5M2.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F16.E2M3.E2M3_P_R_R_R_R_R_II", "QMMA.SP.16864.F16.E2M3.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F16.E2M3.E4M3_P_R_R_R_R_R_II", "QMMA.SP.16864.F16.E2M3.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F16.E2M3.E5M2_P_R_R_R_R_R_II", "QMMA.SP.16864.F16.E2M3.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F16.E4M3.E2M3_P_R_R_R_R_R_II", "QMMA.SP.16864.F16.E4M3.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F16.E4M3.E4M3_P_R_R_R_R_R_II", "QMMA.SP.16864.F16.E4M3.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F16.E4M3.E5M2_P_R_R_R_R_R_II", "QMMA.SP.16864.F16.E4M3.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F16.E5M2.E2M3_P_R_R_R_R_R_II", "QMMA.SP.16864.F16.E5M2.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F16.E5M2.E4M3_P_R_R_R_R_R_II", "QMMA.SP.16864.F16.E5M2.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F16.E5M2.E5M2_P_R_R_R_R_R_II", "QMMA.SP.16864.F16.E5M2.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F32.E2M3.E2M3_P_R_R_R_R_R_II", "QMMA.SP.16864.F32.E2M3.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F32.E2M3.E4M3_P_R_R_R_R_R_II", "QMMA.SP.16864.F32.E2M3.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F32.E2M3.E5M2_P_R_R_R_R_R_II", "QMMA.SP.16864.F32.E2M3.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F32.E4M3.E2M3_P_R_R_R_R_R_II", "QMMA.SP.16864.F32.E4M3.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F32.E4M3.E4M3_P_R_R_R_R_R_II", "QMMA.SP.16864.F32.E4M3.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F32.E4M3.E5M2_P_R_R_R_R_R_II", "QMMA.SP.16864.F32.E4M3.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F32.E5M2.E2M3_P_R_R_R_R_R_II", "QMMA.SP.16864.F32.E5M2.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F32.E5M2.E4M3_P_R_R_R_R_R_II", "QMMA.SP.16864.F32.E5M2.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.16864.F32.E5M2.E5M2_P_R_R_R_R_R_II", "QMMA.SP.16864.F32.E5M2.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F16.E2M3.E2M3_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F16.E2M3.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F16.E2M3.E4M3_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F16.E2M3.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F16.E2M3.E5M2_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F16.E2M3.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F16.E4M3.E2M3_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F16.E4M3.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F16.E4M3.E4M3_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F16.E4M3.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F16.E4M3.E5M2_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F16.E4M3.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F16.E5M2.E2M3_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F16.E5M2.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F16.E5M2.E4M3_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F16.E5M2.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F16.E5M2.E5M2_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F16.E5M2.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F32.E2M3.E2M3_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F32.E2M3.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F32.E2M3.E4M3_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F32.E2M3.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F32.E2M3.E5M2_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F32.E2M3.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F32.E4M3.E2M3_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F32.E4M3.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F32.E4M3.E4M3_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F32.E4M3.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F32.E4M3.E5M2_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F32.E4M3.E5M2_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F32.E5M2.E2M3_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F32.E5M2.E2M3_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F32.E5M2.E4M3_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F32.E5M2.E4M3_R_R_R_R_R_II"),
    ("QMMA.SP.INVALID0.F32.E5M2.E5M2_P_R_R_R_R_R_II", "QMMA.SP.INVALID0.F32.E5M2.E5M2_R_R_R_R_R_II"),
];
/// Rows of the family's mnemonics that stay without `_src` (key, group, reason) -- the probe's verdict names each.
const EXCEPTIONS: &[(&str, &str, &str)] = &[
    ("IMMA.16816.S8.S8.SAT_R_R_R_R", "", "bit 16 outside the fields moves operand 1 of the same form: 'IMMA.16816.S8.S8.SAT R33, R64.ROW, R24.COL, R128'"),
    ("IMMA.16816.S8.S8.SAT_R_R_R_R_?", "", "the key does not spell the vendor text: 'IMMA.16816.S8.S8.SAT R4, R2.ROW, R68.COL, R4' -> IMMA.16816.S8.S8.SAT_R_R_R_R / '16816,S8,S8,SAT'"),
    ("IMMA.16816.S8.S8.SAT_R_R_R_R_II_?", "", "the key does not spell the vendor text: 'IMMA.16816.S8.S8.SAT R4, R2.ROW, R68.COL, R4' -> IMMA.16816.S8.S8.SAT_R_R_R_R / '16816,S8,S8,SAT'"),
    ("IMMA.16816.S8.U8_P_R_R_R_R", "", "the key does not spell the vendor text: 'IMMA.16816.S8.U8 R32, R64.ROW, R96.???0, RZ' -> IMMA.16816.S8.U8_R_R_R_R / '16816,S8,U8'"),
    ("IMMA.16816.S8.U8_R_R_R_R", "", "bit 64 outside the fields moves operand 4 of the same form: 'IMMA.16816.S8.U8 R32, R64.ROW, R96.???0, R254'"),
    ("IMMA.16816.U8.S8_P_R_R_R_R", "", "the key does not spell the vendor text: 'IMMA.16816.U8.S8 R32, R64.ROW, R96.???0, RZ' -> IMMA.16816.U8.S8_R_R_R_R / '16816,S8,U8'"),
    ("IMMA.16816.U8.S8_R_R_R_R", "", "bit 64 outside the fields moves operand 4 of the same form: 'IMMA.16816.U8.S8 R32, R64.ROW, R96.???0, R254'"),
    ("IMMA.16816.U8.U8.SAT_R_R_R_R", "", "bit 64 outside the fields moves operand 4 of the same form: 'IMMA.16816.U8.U8.SAT R32, R64.ROW, R80.COL, R254'"),
    ("IMMA.16832.S8.S8.SAT_R_R_R_R", "", "bit 16 outside the fields moves operand 1 of the same form: '@P0 IMMA.16832.S8.S8.SAT R33, R64.ROW, R24.COL, R128'"),
    ("IMMA.SF.16832.U8.U8_R_R_R_R_R_R_UR", "", "nvdisasm rejects every canonical word of the row"),
    ("OMMA.SF.16864.F32.E2M1.E2M1.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: bit 51 outside the fields moves operand 6 of the same form: 'OMMA.SF.16864.F32.E2M1.E2M1.E8 R32, R48, R64, R80, R96, R24.reuse, UR1'"),
    ("OMMA.SF.16864.F32.E2M1.E2M1.UE4M3.4X_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: bit 51 outside the fields moves operand 6 of the same form: 'OMMA.SF.16864.F32.E2M1.E2M1.UE4M3.4X R32, R48, R64, R80, R96, R24.reuse, UR1'"),
    ("QMMA.16832.F32.E4M3.E4M3_R_R_R_R_UP", "", "cubit mishandles the row's words (not tagged; T-23): field word bit 63: cubit 'QMMA.16832.F32.E4M3.E4M3 R16, R32, R48, R64, UPT, 0x0, URZ' re-encode error:no operand-compatible table entry; attempted keys: [(QMMA.16832.F32.E4M3.E4M3_R_R_R_R_UP_II_UR, \"16832,E4M3,E4M3,F32\") (+1 more)"),
    ("QMMA.16832.F32.E4M3.E5M2_R_R_R_R_UP", "", "cubit mishandles the row's words (not tagged; T-23): field word bit 63: cubit 'QMMA.16832.F32.E4M3.E5M2 R16, R32, R48, R64, UPT, 0x0, URZ' re-encode error:no operand-compatible table entry; attempted keys: [(QMMA.16832.F32.E4M3.E5M2_R_R_R_R_UP_II_UR, \"16832,E4M3,E5M2,F32\") (+1 more)"),
    ("QMMA.16832.F32.E5M2.E4M3_R_R_R_R_UP", "", "cubit mishandles the row's words (not tagged; T-23): field word bit 63: cubit 'QMMA.16832.F32.E5M2.E4M3 R16, R32, R48, R64, UPT, 0x0, URZ' re-encode error:no operand-compatible table entry; attempted keys: [(QMMA.16832.F32.E5M2.E4M3_R_R_R_R_UP_II_UR, \"16832,E4M3,E5M2,F32\") (+1 more)"),
    ("QMMA.SF.16832.F32.E2M1.E2M1.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: bit 51 outside the fields moves operand 6 of the same form: 'QMMA.SF.16832.F32.E2M1.E2M1.E8 R32, R48, R64, R80, R96, R24.reuse, UR1'"),
    ("QMMA.SF.16832.F32.E2M1.E2M3.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E2M3.E2M1.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E2M3.E2M1.E8_R_R_R_R_R_R_UR / '16832,E2M1,E2M3,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E2M1.E3M2.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E3M2.E2M1.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E3M2.E2M1.E8_R_R_R_R_R_R_UR / '16832,E2M1,E3M2,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E2M1.E4M3.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E4M3.E2M1.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E4M3.E2M1.E8_R_R_R_R_R_R_UR / '16832,E2M1,E4M3,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E2M1.E5M2.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E5M2.E2M1.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E5M2.E2M1.E8_R_R_R_R_R_R_UR / '16832,E2M1,E5M2,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E2M3.E2M1.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E2M1.E2M3.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E2M1.E2M3.E8_R_R_R_R_R_R_UR / '16832,E2M1,E2M3,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E2M3.E2M3.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: bit 51 outside the fields moves operand 6 of the same form: 'QMMA.SF.16832.F32.E2M3.E2M3.E8 R32, R48, R64, R80, R96, R24.reuse, UR1'"),
    ("QMMA.SF.16832.F32.E2M3.E3M2.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E3M2.E2M3.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E3M2.E2M3.E8_R_R_R_R_R_R_UR / '16832,E2M3,E3M2,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E2M3.E4M3.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E4M3.E2M3.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E4M3.E2M3.E8_R_R_R_R_R_R_UR / '16832,E2M3,E4M3,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E2M3.E5M2.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E5M2.E2M3.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E5M2.E2M3.E8_R_R_R_R_R_R_UR / '16832,E2M3,E5M2,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E3M2.E2M1.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E2M1.E3M2.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E2M1.E3M2.E8_R_R_R_R_R_R_UR / '16832,E2M1,E3M2,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E3M2.E2M3.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E2M3.E3M2.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E2M3.E3M2.E8_R_R_R_R_R_R_UR / '16832,E2M3,E3M2,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E3M2.E3M2.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: bit 51 outside the fields moves operand 6 of the same form: 'QMMA.SF.16832.F32.E3M2.E3M2.E8 R32, R48, R64, R80, R96, R24.reuse, UR1'"),
    ("QMMA.SF.16832.F32.E3M2.E4M3.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E4M3.E3M2.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E4M3.E3M2.E8_R_R_R_R_R_R_UR / '16832,E3M2,E4M3,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E3M2.E5M2.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E5M2.E3M2.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E5M2.E3M2.E8_R_R_R_R_R_R_UR / '16832,E3M2,E5M2,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E4M3.E2M1.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E2M1.E4M3.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E2M1.E4M3.E8_R_R_R_R_R_R_UR / '16832,E2M1,E4M3,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E4M3.E2M3.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E2M3.E4M3.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E2M3.E4M3.E8_R_R_R_R_R_R_UR / '16832,E2M3,E4M3,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E4M3.E3M2.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E3M2.E4M3.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E3M2.E4M3.E8_R_R_R_R_R_R_UR / '16832,E3M2,E4M3,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E4M3.E4M3.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: bit 51 outside the fields moves operand 6 of the same form: 'QMMA.SF.16832.F32.E4M3.E4M3.E8 R32, R48, R64, R80, R96, R24.reuse, UR1'"),
    ("QMMA.SF.16832.F32.E4M3.E5M2.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E5M2.E4M3.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E5M2.E4M3.E8_R_R_R_R_R_R_UR / '16832,E4M3,E5M2,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E5M2.E2M1.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E2M1.E5M2.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E2M1.E5M2.E8_R_R_R_R_R_R_UR / '16832,E2M1,E5M2,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E5M2.E2M3.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E2M3.E5M2.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E2M3.E5M2.E8_R_R_R_R_R_R_UR / '16832,E2M3,E5M2,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E5M2.E3M2.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E3M2.E5M2.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E3M2.E5M2.E8_R_R_R_R_R_R_UR / '16832,E3M2,E5M2,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E5M2.E4M3.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.16832.F32.E4M3.E5M2.E8 R32, R48, R64, R80, R96, R24, UR1' -> QMMA.SF.16832.F32.E4M3.E5M2.E8_R_R_R_R_R_R_UR / '16832,E4M3,E5M2,E8,F32,SF'"),
    ("QMMA.SF.16832.F32.E5M2.E5M2.E8_R_R_R_R_R_R_UR", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: bit 51 outside the fields moves operand 6 of the same form: 'QMMA.SF.16832.F32.E5M2.E5M2.E8 R32, R48, R64, R80, R96, R24.reuse, UR1'"),
    ("QMMA.SF.SP.16864.F32.E2M1.E2M1.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: field bit 48 (reg tok 6) moves operand 8: 'QMMA.SF.SP.16864.F32.E2M1.E2M1.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x1'"),
    ("QMMA.SF.SP.16864.F32.E2M1.E2M3.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E2M3.E2M1.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E2M3.E2M1.E8_R_R_R_R_R_R_UR_II / '16864,E2M1,E2M3,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E2M1.E3M2.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E3M2.E2M1.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E3M2.E2M1.E8_R_R_R_R_R_R_UR_II / '16864,E2M1,E3M2,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E2M1.E4M3.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E4M3.E2M1.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E4M3.E2M1.E8_R_R_R_R_R_R_UR_II / '16864,E2M1,E4M3,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E2M1.E5M2.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E5M2.E2M1.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E5M2.E2M1.E8_R_R_R_R_R_R_UR_II / '16864,E2M1,E5M2,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E2M3.E2M1.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E2M1.E2M3.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E2M1.E2M3.E8_R_R_R_R_R_R_UR_II / '16864,E2M1,E2M3,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E2M3.E2M3.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: field bit 48 (reg tok 6) moves operand 8: 'QMMA.SF.SP.16864.F32.E2M3.E2M3.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x1'"),
    ("QMMA.SF.SP.16864.F32.E2M3.E3M2.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E3M2.E2M3.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E3M2.E2M3.E8_R_R_R_R_R_R_UR_II / '16864,E2M3,E3M2,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E2M3.E4M3.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E4M3.E2M3.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E4M3.E2M3.E8_R_R_R_R_R_R_UR_II / '16864,E2M3,E4M3,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E2M3.E5M2.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E5M2.E2M3.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E5M2.E2M3.E8_R_R_R_R_R_R_UR_II / '16864,E2M3,E5M2,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E3M2.E2M1.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E2M1.E3M2.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E2M1.E3M2.E8_R_R_R_R_R_R_UR_II / '16864,E2M1,E3M2,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E3M2.E2M3.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E2M3.E3M2.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E2M3.E3M2.E8_R_R_R_R_R_R_UR_II / '16864,E2M3,E3M2,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E3M2.E3M2.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: field bit 48 (reg tok 6) moves operand 8: 'QMMA.SF.SP.16864.F32.E3M2.E3M2.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x1'"),
    ("QMMA.SF.SP.16864.F32.E3M2.E4M3.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E4M3.E3M2.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E4M3.E3M2.E8_R_R_R_R_R_R_UR_II / '16864,E3M2,E4M3,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E3M2.E5M2.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E5M2.E3M2.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E5M2.E3M2.E8_R_R_R_R_R_R_UR_II / '16864,E3M2,E5M2,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E4M3.E2M1.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E2M1.E4M3.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E2M1.E4M3.E8_R_R_R_R_R_R_UR_II / '16864,E2M1,E4M3,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E4M3.E2M3.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E2M3.E4M3.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E2M3.E4M3.E8_R_R_R_R_R_R_UR_II / '16864,E2M3,E4M3,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E4M3.E3M2.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E3M2.E4M3.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E3M2.E4M3.E8_R_R_R_R_R_R_UR_II / '16864,E3M2,E4M3,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E4M3.E4M3.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: field bit 48 (reg tok 6) moves operand 8: 'QMMA.SF.SP.16864.F32.E4M3.E4M3.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x1'"),
    ("QMMA.SF.SP.16864.F32.E4M3.E5M2.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E5M2.E4M3.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E5M2.E4M3.E8_R_R_R_R_R_R_UR_II / '16864,E4M3,E5M2,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E5M2.E2M1.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E2M1.E5M2.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E2M1.E5M2.E8_R_R_R_R_R_R_UR_II / '16864,E2M1,E5M2,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E5M2.E2M3.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E2M3.E5M2.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E2M3.E5M2.E8_R_R_R_R_R_R_UR_II / '16864,E2M3,E5M2,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E5M2.E3M2.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E3M2.E5M2.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E3M2.E5M2.E8_R_R_R_R_R_R_UR_II / '16864,E3M2,E5M2,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E5M2.E4M3.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: the key does not spell the vendor text: 'QMMA.SF.SP.16864.F32.E4M3.E5M2.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x0' -> QMMA.SF.SP.16864.F32.E4M3.E5M2.E8_R_R_R_R_R_R_UR_II / '16864,E4M3,E5M2,E8,F32"),
    ("QMMA.SF.SP.16864.F32.E5M2.E5M2.E8_R_R_R_R_R_R_UR_II", "", "re-measured since: qmma-omma-sm121a-fix-2026-12-13 (isa10); this pass had found: field bit 48 (reg tok 6) moves operand 8: 'QMMA.SF.SP.16864.F32.E5M2.E5M2.E8 R32, R48, R64, R80, R96, R1.reuse, UR6, 0x1'"),
];

include!("sm120_rows_common.inc");

/// `isa10` / `A119` (2026-12-13): all 50 documented `QMMA.SF` (`0x47a`, 25 dense + 25 sparse)
/// and 2 existing `OMMA.SF` (`0x47f`) keys on `sm121a.json` now match `sm120.json` and
/// `nvdisasm 13.3.73 -b SM121` (fixing 40/50 asymmetric A<->B swaps, baked `0x7000`, broken
/// 4-bit `ureg@60:4` clobbering bit 63, and broken 7-field sparse layout).
#[test]
fn qmma_sf_50_and_omma_sf_2_match_sm120_and_nvdisasm_13_3() {
    const INSN_MASK: u128 = (1u128 << 105) - 1;
    let (sm121a, idx121a) = table_and_index();
    let sm120 = IsaTable::load(std::path::Path::new("tables/sm120.json")).unwrap();
    let fmts = ["E2M1", "E2M3", "E3M2", "E4M3", "E5M2"];

    let check_rt = |text: &str| -> u128 {
        let parsed = cubit::parser::parse_sass(text, 0)
            .unwrap_or_else(|e| panic!("parse `{text}`: {e}"));
        let w121 = cubit::encoder::encode_instruction(&parsed, sm121a)
            .unwrap_or_else(|e| panic!("sm121a encode `{text}`: {e}"));
        let w120 = cubit::encoder::encode_instruction(&parsed, &sm120)
            .unwrap_or_else(|e| panic!("sm120 encode `{text}`: {e}"));
        assert_eq!(
            w121 & INSN_MASK,
            w120 & INSN_MASK,
            "sm121a vs sm120 bit mismatch for `{text}`"
        );
        let dec = idx121a
            .decode(w121, 0, sm121a)
            .unwrap_or_else(|e| panic!("sm121a decode `{text}` ({w121:032x}): {e}"));
        let printed = cubit::printer::to_sass_lossless(&dec);
        assert_eq!(printed, text, "sm121a roundtrip text mismatch for `{text}`");
        let reparsed = cubit::parser::parse_sass(&printed, 0).unwrap();
        let w2 = cubit::encoder::encode_instruction(&reparsed, sm121a).unwrap();
        assert_eq!(w2 & INSN_MASK, w121 & INSN_MASK, "sm121a re-encode `{text}`");
        w121
    };

    // Exact nvdisasm 13.3.73 -b SM121 witness (A=E4M3, B=E5M2, UR12: ureg@60:3=4, ureg_shr3@73:5=1, bit 63=0):
    let w_ab = check_rt("QMMA.SF.16832.F32.E4M3.E5M2.E8 R4, R8, R12, R16, R20, R24, UR12");
    assert_eq!(
        w_ab & INSN_MASK,
        0x0000_0000_0000_8210_4180_140c_0804_747a_u128,
        "exact nvdisasm 13.3.73 -b SM121 witness word mismatch"
    );
    let w_ba = check_rt("QMMA.SF.16832.F32.E5M2.E4M3.E8 R4, R8, R12, R16, R20, R24, UR12");
    assert_ne!(w_ab & INSN_MASK, w_ba & INSN_MASK, "E4M3.E5M2 and E5M2.E4M3 must stay distinct");

    // Exhaustive 50/50 documented QMMA.SF keys (25 dense + 25 sparse) with UR12, neg, reuse, guard:
    let mut dense_n = 0usize;
    let mut sparse_n = 0usize;
    for fa in fmts {
        for fb in fmts {
            check_rt(&format!(
                "@P2 QMMA.SF.16832.F32.{fa}.{fb}.E8 R4, -R8, -R12.reuse, R16, R20, R24.reuse, UR12"
            ));
            dense_n += 1;
            check_rt(&format!(
                "@!P1 QMMA.SF.SP.16864.F32.{fa}.{fb}.E8 R4, -R8, -R12.reuse, R16, R20, R24.reuse, UR12, 0x2"
            ));
            sparse_n += 1;
        }
    }
    assert_eq!((dense_n, sparse_n), (25, 25));

    // Both existing documented OMMA.SF (0x47f) keys with UR12, neg, reuse, and URZ:
    for op in [
        "OMMA.SF.16864.F32.E2M1.E2M1.E8",
        "OMMA.SF.16864.F32.E2M1.E2M1.UE4M3.4X",
    ] {
        let w = check_rt(&format!("{op} R4, R8, -R12, R16, R20, R24.reuse, UR12"));
        assert_eq!((w & 0xfff) as u32, 0x47f);
        check_rt(&format!("{op} R4, R8, R12, R16, R20, R24, URZ"));
    }
}
