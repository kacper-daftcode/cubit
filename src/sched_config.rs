//! Explicit, thread-safe configuration for the scheduler, barrier allocator,
//! yield passes, dependency legaliser, and legality verifier (`SchedConfig`).
//!
//! Historically, every scheduler / barrier / yield / verifier knob was read
//! directly from process environment variables (`CUBIT_*`). That works for the
//! single-shot CLI, but prevents concurrent evaluation of multiple configs in
//! one process (e.g. from the PyO3 in-memory API or parallel Rust callers)
//! without racing on global `std::env`.
//!
//! This module provides:
//! - [`SchedConfig`]: a typed, `serde`-serializable struct covering every
//!   scheduler / barrier / yield / verifier knob, with fail-closed JSON
//!   deserialization (`#[serde(deny_unknown_fields)]`) and [`SchedConfig::from_env`].
//! - [`with_config`]: a thread-local, panic-safe, nestable scoped override.
//! - [`env_var`]: the single lookup point used across all scheduler/verifier
//!   modules. When a [`with_config`] scope is active on the current thread,
//!   [`env_var`] reads EXCLUSIVELY from that [`SchedConfig`] (unset fields
//!   return `None` and process env vars never leak in). When no scope is
//!   active, [`env_var`] falls back to `std::env::var(name).ok()`, keeping
//!   default CLI behavior 100% byte-for-byte identical.

use serde::{Deserialize, Deserializer, Serialize};
use std::cell::RefCell;

thread_local! {
    static ACTIVE_CONFIG: RefCell<Option<SchedConfig>> = const { RefCell::new(None) };
}

fn de_opt_mode_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ModeVal {
        Str(String),
        Bool(bool),
    }

    match Option::<ModeVal>::deserialize(deserializer)? {
        None => Ok(None),
        Some(ModeVal::Str(s)) => Ok(Some(s)),
        Some(ModeVal::Bool(b)) => Ok(Some(if b { "1" } else { "0" }.to_string())),
    }
}

fn de_opt_memstall<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum MemstallVal {
        Str(String),
        Bool(bool),
    }

    match Option::<MemstallVal>::deserialize(deserializer)? {
        None => Ok(None),
        Some(MemstallVal::Str(s)) => Ok(Some(s)),
        Some(MemstallVal::Bool(true)) => Ok(Some("table".to_string())),
        Some(MemstallVal::Bool(false)) => Ok(Some(String::new())),
    }
}

fn de_opt_yield_hold<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum YieldHoldVal {
        Str(String),
        Bool(bool),
        Int(u8),
    }

    match Option::<YieldHoldVal>::deserialize(deserializer)? {
        None => Ok(None),
        Some(YieldHoldVal::Str(s)) => Ok(Some(s)),
        Some(YieldHoldVal::Bool(b)) => Ok(Some(if b { "1" } else { "0" }.to_string())),
        Some(YieldHoldVal::Int(n)) => Ok(Some(n.to_string())),
    }
}

/// Explicit configuration for cubit's scheduling, barrier allocation, yield
/// policies, dependency-latency legaliser, and legality verifier.
///
/// Field names match the `CUBIT_*` environment variables in lowercase without
/// the `CUBIT_` prefix. Unset (`None`) fields preserve cubit's default behavior
/// (including architecture presets such as `sm10x` Mode A or `sm120_preset`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedConfig {
    /// `CUBIT_SYNC_CLASSES`: control classes of synchronisation words.
    #[serde(default)]
    pub sync_classes: Option<bool>,
    /// `CUBIT_SB_SHARE`: counter-based scoreboard sharing on overflow.
    #[serde(default)]
    pub sb_share: Option<bool>,
    /// `CUBIT_SB_LONG_KEEP`: reserve top scoreboards for long-lived uses.
    #[serde(default)]
    pub sb_long_keep: Option<bool>,
    /// `CUBIT_RB_CHAIN`: chain read-barriers along dependent load/store streams.
    #[serde(default)]
    pub rb_chain: Option<bool>,
    /// `CUBIT_MMA_SRC_RB`: read-barrier protection on warp MMA source operands.
    #[serde(default)]
    pub mma_src_rb: Option<bool>,
    /// `CUBIT_GUARDED_READER_SETTLES`: first guarded reader settles a write barrier.
    #[serde(default)]
    pub guarded_reader_settles: Option<bool>,
    /// `CUBIT_WAW_WAIT`: wait producer's write barrier before WAW overwrite.
    #[serde(default)]
    pub waw_wait: Option<bool>,
    /// `CUBIT_WAIT_POLICY`: path-aware wait policy (requires `sync_classes`).
    #[serde(default)]
    pub wait_policy: Option<bool>,
    /// `CUBIT_LOAD_COVER`: `"1"`, `"all"`, or `"0"`.
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub load_cover: Option<String>,
    /// `CUBIT_CONST_ALONE`: constant loads do not share barriers with other kinds.
    #[serde(default)]
    pub const_alone: Option<bool>,
    /// `CUBIT_WAIT_DRAINED`: `"head"`, `"paths"`, or `"0"`.
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub wait_drained: Option<String>,
    /// `CUBIT_SB_KIND`: `"narrow"`, `"wide"`, or `"0"`.
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub sb_kind: Option<String>,
    /// `CUBIT_LOAD_TOP`: place loop-carried load waits at loop top.
    #[serde(default)]
    pub load_top: Option<bool>,
    /// `CUBIT_SB_APART`: keep short and long uses on separate scoreboards.
    #[serde(default)]
    pub sb_apart: Option<bool>,
    /// `CUBIT_SB_NEAR`: `"1"`, `"all"`, or `"0"`.
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub sb_near: Option<String>,
    /// `CUBIT_SB_DEALIAS`: latency-class overflow guard and 2-pass P0-4e de-aliasing.
    #[serde(default)]
    pub sb_dealias: Option<bool>,
    /// `CUBIT_DRAM_WAVE_COALESCE`: coalesce in-loop `>= 4`-load `DRAM_W` waves onto `SB5` under `CUBIT_SB_SM120=v5`.
    #[serde(default)]
    pub dram_wave_coalesce: Option<bool>,
    /// `CUBIT_LDG_SAMEBASE_RB`: straight-line same-base `LDG :R` cover (default ON under `sm120_preset`, opt-out `false`).
    #[serde(default)]
    pub ldg_samebase_rb: Option<bool>,
    /// `CUBIT_SHFL_STS_RB_ELIDE`: opt-in redundant same-BB `SHFL`/`STS :R` elision and `Wide` `LDS`/`MUFU` anti-aliasing (`CR16-R3`).
    #[serde(default)]
    pub shfl_sts_rb_elide: Option<bool>,
    /// `CUBIT_LDS_DEBATCH`: opt-in staggered-consumer `LDS`/`MUFU` de-batching gated on `regcount >= 64` (`CR17-R3`).
    #[serde(default)]
    pub lds_debatch: Option<bool>,
    /// `CUBIT_SETTLE_SHFL_MUFU`: opt-in settling of non-recycling same-pipe `SHFL`/`MUFU` recycle drains on `sm_120` (`CR17-R5`).
    #[serde(default)]
    pub settle_shfl_mufu: Option<bool>,
    /// `CUBIT_SM120_SHFL_FFMA_Y0`: opt-in `sm_120`-only 1-bit `yield=0` (`hi[45]: 1->0`) pass on vector `FFMA` loops co-resident with `SHFL` (`"1"`, `"s2"`, or `"0"`).
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub sm120_shfl_ffma_y0: Option<String>,
    /// `CUBIT_SB_SM120`: `"v5"`, `"1"`, or `"0"`.
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub sb_sm120: Option<String>,
    /// `CUBIT_SB_NO_EARLY_ALIAS`: avoid early-wait aliasing (`P0-4e`); `"1"`, `"0"`, or `"force"` (`CR16-R4`).
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub sb_no_early_alias: Option<String>,
    /// `CUBIT_RB_SKIP_IMMUTABLE`: skip phantom `rb_early` barriers on immutable regs.
    #[serde(default)]
    pub rb_skip_immutable: Option<bool>,
    /// `CUBIT_RB_EARLY`: distance threshold for early read-barrier drain.
    #[serde(default)]
    pub rb_early: Option<usize>,
    /// `CUBIT_ELIDE_MEMBAR_FENCE_RB`: elide intra-warp `MEMBAR`/`FENCE` read barriers.
    #[serde(default)]
    pub elide_membar_fence_rb: Option<bool>,
    /// `CUBIT_SCHED2`: enable SCHED2 scheduler pipeline.
    #[serde(default)]
    pub sched2: Option<bool>,
    /// `CUBIT_SCHED2_LAT`: `"sm120"`, `"sm103a"`, `"sm120-silicon"`, path, or `"0"`.
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub sched2_lat: Option<String>,
    /// `CUBIT_SCHED2_STRICT`: fail closed on dependency-model blind spots.
    #[serde(default)]
    pub sched2_strict: Option<bool>,
    /// `CUBIT_MMA_PTXAS`: drainless ptxas MMA discipline.
    #[serde(default)]
    pub mma_ptxas: Option<bool>,
    /// `CUBIT_SCHED2_MEMSTALL`: `"table"` or `""`.
    #[serde(default, deserialize_with = "de_opt_memstall")]
    pub sched2_memstall: Option<String>,
    /// `CUBIT_SCHED2_LOWER`: lower redundant legaliser stalls.
    #[serde(default)]
    pub sched2_lower: Option<bool>,
    /// `CUBIT_SCHED2_PACE`: `"tensor"` or `"0"`.
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub sched2_pace: Option<String>,
    /// `CUBIT_SCHED_TIER2`: SM120 Tier-2 intra-block load-hoisting list scheduler.
    #[serde(default)]
    pub sched_tier2: Option<bool>,
    /// `CUBIT_SM120_PRESET`: `"1"`, `"beat"`, or `"0"`.
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub sm120_preset: Option<String>,
    /// `CUBIT_YIELD_HOLD`: `"1"`, `"2"`, `"1n"`, `"2n"`, `"1n:nodiv"`, `"2n:nodiv"`, or `"0"`.
    #[serde(default, deserialize_with = "de_opt_yield_hold")]
    pub yield_hold: Option<String>,
    /// `CUBIT_YIELD_HOLD_FRAME`: extend `yield_hold` nests to framed control words.
    #[serde(default)]
    pub yield_hold_frame: Option<bool>,
    /// `CUBIT_TENSOR_YIELD`: `"holds"`, `"hmma"`, `"auto"`, or `"0"`.
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub tensor_yield: Option<String>,
    /// `CUBIT_FLAG_RULE`: `"1"`, `"auto"`, `"none"`, comma-separated `"alu,mma,nop"` (optionally `:keep_reuse`), or `"0"`.
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub flag_rule: Option<String>,
    /// `CUBIT_DEP_UNIFORM_FORMS`: enable uniform-form split in dependency table.
    #[serde(default)]
    pub dep_uniform_forms: Option<bool>,
    /// `CUBIT_BSYNC_SETTLE`: override `BSYNC` register settle distance.
    #[serde(default)]
    pub bsync_settle: Option<u8>,
    /// `CUBIT_MMA_SPACING`: override `mma` resource spacing (`1..=16`; e.g. `11` for ptxas 13.0 FP16 `HMMA.16816.F32` or `1..=2` for SM120 TC hardware interlock).
    #[serde(default)]
    pub mma_spacing: Option<u8>,
    /// `CUBIT_MMA_ACC_LATENCY`: override `mma.to_mma_accumulate` latency (`1..=32`; SM120 TC pipe interlocks MMA->MMA accumulate C-operand while `to_data=28` and `to_waw=25` stay fixed).
    #[serde(default)]
    pub mma_acc_latency: Option<u8>,
    /// `CUBIT_KEEP_BARRIERS`: preserve original frozen `[B:R:W]` scoreboards verbatim while re-solving stalls (`dep_stall` + `stall_lower`) and yield flags (`flag_rule`).
    #[serde(default)]
    pub keep_barriers: Option<bool>,
    /// `CUBIT_CELL_ROWS`: path to cell-rows JSON file, or `"0"`.
    #[serde(default, deserialize_with = "de_opt_mode_string")]
    pub cell_rows: Option<String>,
    /// `CUBIT_VERIFY_FLOW`: enable flow-graph scoreboard verification view.
    #[serde(default)]
    pub verify_flow: Option<bool>,
    /// `CUBIT_ENERGY_HINTS`: opt-in RD7 `#027` iso-clock energy tie-breaking and legality advisories.
    #[serde(default)]
    pub energy_hints: Option<bool>,
}

fn env_bool_eq1(name: &str) -> Option<bool> {
    std::env::var(name).ok().map(|v| v == "1")
}

fn env_bool_tri(name: &str) -> Option<bool> {
    match std::env::var(name).ok().as_deref() {
        Some("1") => Some(true),
        Some("0") => Some(false),
        _ => None,
    }
}

fn bool_to_01(v: Option<bool>) -> Option<String> {
    v.map(|b| if b { "1" } else { "0" }.to_string())
}

impl SchedConfig {
    /// Snapshot every supported `CUBIT_*` scheduler / barrier / yield / verifier
    /// knob from the current process environment.
    pub fn from_env() -> Self {
        Self {
            sync_classes: env_bool_eq1("CUBIT_SYNC_CLASSES"),
            sb_share: env_bool_eq1("CUBIT_SB_SHARE"),
            sb_long_keep: env_bool_eq1("CUBIT_SB_LONG_KEEP"),
            rb_chain: env_bool_eq1("CUBIT_RB_CHAIN"),
            mma_src_rb: std::env::var("CUBIT_MMA_SRC_RB").ok().map(|v| v != "0"),
            guarded_reader_settles: env_bool_eq1("CUBIT_GUARDED_READER_SETTLES"),
            waw_wait: env_bool_tri("CUBIT_WAW_WAIT"),
            wait_policy: env_bool_eq1("CUBIT_WAIT_POLICY"),
            load_cover: std::env::var("CUBIT_LOAD_COVER").ok(),
            const_alone: env_bool_eq1("CUBIT_CONST_ALONE"),
            wait_drained: std::env::var("CUBIT_WAIT_DRAINED").ok(),
            sb_kind: std::env::var("CUBIT_SB_KIND").ok(),
            load_top: env_bool_eq1("CUBIT_LOAD_TOP"),
            sb_apart: env_bool_eq1("CUBIT_SB_APART"),
            sb_near: std::env::var("CUBIT_SB_NEAR").ok(),
            sb_dealias: env_bool_eq1("CUBIT_SB_DEALIAS"),
            dram_wave_coalesce: env_bool_eq1("CUBIT_DRAM_WAVE_COALESCE"),
            ldg_samebase_rb: env_bool_tri("CUBIT_LDG_SAMEBASE_RB"),
            shfl_sts_rb_elide: env_bool_eq1("CUBIT_SHFL_STS_RB_ELIDE"),
            lds_debatch: env_bool_eq1("CUBIT_LDS_DEBATCH"),
            settle_shfl_mufu: env_bool_eq1("CUBIT_SETTLE_SHFL_MUFU"),
            sm120_shfl_ffma_y0: std::env::var("CUBIT_SM120_SHFL_FFMA_Y0").ok(),
            sb_sm120: std::env::var("CUBIT_SB_SM120").ok(),
            sb_no_early_alias: std::env::var("CUBIT_SB_NO_EARLY_ALIAS").ok(),
            rb_skip_immutable: env_bool_eq1("CUBIT_RB_SKIP_IMMUTABLE"),
            rb_early: std::env::var("CUBIT_RB_EARLY")
                .ok()
                .and_then(|s| s.parse().ok()),
            elide_membar_fence_rb: env_bool_eq1("CUBIT_ELIDE_MEMBAR_FENCE_RB"),
            sched2: std::env::var("CUBIT_SCHED2").ok().map(|_| true),
            sched2_lat: std::env::var("CUBIT_SCHED2_LAT").ok(),
            sched2_strict: std::env::var("CUBIT_SCHED2_STRICT")
                .ok()
                .map(|v| !v.is_empty() && v != "0"),
            mma_ptxas: env_bool_tri("CUBIT_MMA_PTXAS"),
            sched2_memstall: std::env::var("CUBIT_SCHED2_MEMSTALL").ok(),
            sched2_lower: env_bool_eq1("CUBIT_SCHED2_LOWER"),
            sched2_pace: std::env::var("CUBIT_SCHED2_PACE").ok(),
            sched_tier2: std::env::var("CUBIT_SCHED_TIER2")
                .ok()
                .or_else(|| std::env::var("CUBIT_SCHED2_REORDER").ok())
                .map(|v| v == "1"),
            sm120_preset: std::env::var("CUBIT_SM120_PRESET").ok(),
            yield_hold: std::env::var("CUBIT_YIELD_HOLD").ok(),
            yield_hold_frame: env_bool_eq1("CUBIT_YIELD_HOLD_FRAME"),
            tensor_yield: std::env::var("CUBIT_TENSOR_YIELD").ok(),
            flag_rule: std::env::var("CUBIT_FLAG_RULE").ok(),
            dep_uniform_forms: env_bool_eq1("CUBIT_DEP_UNIFORM_FORMS"),
            bsync_settle: std::env::var("CUBIT_BSYNC_SETTLE")
                .ok()
                .and_then(|s| s.parse().ok()),
            mma_spacing: std::env::var("CUBIT_MMA_SPACING")
                .ok()
                .and_then(|s| s.parse().ok()),
            mma_acc_latency: std::env::var("CUBIT_MMA_ACC_LATENCY")
                .ok()
                .and_then(|s| s.parse().ok()),
            keep_barriers: env_bool_eq1("CUBIT_KEEP_BARRIERS"),
            cell_rows: std::env::var("CUBIT_CELL_ROWS").ok(),
            verify_flow: env_bool_eq1("CUBIT_VERIFY_FLOW"),
            energy_hints: env_bool_eq1("CUBIT_ENERGY_HINTS"),
        }
    }

    /// Validate configuration invariants fail-closed (e.g. `CUBIT_SM120_PRESET=1`
    /// requires both `CUBIT_SYNC_CLASSES=1` and `CUBIT_WAIT_POLICY=1`).
    pub fn validate(&self) -> anyhow::Result<()> {
        with_config(self, || {
            crate::sb_dealias::preset_request().map_err(anyhow::Error::msg)?;
            Ok(())
        })
    }

    /// Snapshot the process environment into a [`SchedConfig`] and validate
    /// all fail-closed invariants (see [`SchedConfig::validate`]).
    pub fn from_env_checked() -> anyhow::Result<Self> {
        let cfg = Self::from_env();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Deserialize a [`SchedConfig`] from a JSON object, failing closed on any
    /// unknown field, invalid value type, or invalid flag combination.
    pub fn from_json_value(v: &serde_json::Value) -> anyhow::Result<Self> {
        if !v.is_object() {
            anyhow::bail!("SchedConfig must be a JSON object");
        }
        let cfg: Self = serde_json::from_value(v.clone())
            .map_err(|e| anyhow::anyhow!("invalid SchedConfig: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Map a `CUBIT_*` variable name to its string value under this config.
    /// Returns `None` for unset fields and for env vars outside [`SchedConfig`].
    pub fn env_value(&self, name: &str) -> Option<String> {
        match name {
            "CUBIT_SYNC_CLASSES" => bool_to_01(self.sync_classes),
            "CUBIT_SB_SHARE" => bool_to_01(self.sb_share),
            "CUBIT_SB_LONG_KEEP" => bool_to_01(self.sb_long_keep),
            "CUBIT_RB_CHAIN" => bool_to_01(self.rb_chain),
            "CUBIT_MMA_SRC_RB" => bool_to_01(self.mma_src_rb),
            "CUBIT_GUARDED_READER_SETTLES" => bool_to_01(self.guarded_reader_settles),
            "CUBIT_WAW_WAIT" => bool_to_01(self.waw_wait),
            "CUBIT_WAIT_POLICY" => bool_to_01(self.wait_policy),
            "CUBIT_LOAD_COVER" => self.load_cover.clone(),
            "CUBIT_CONST_ALONE" => bool_to_01(self.const_alone),
            "CUBIT_WAIT_DRAINED" => self.wait_drained.clone(),
            "CUBIT_SB_KIND" => self.sb_kind.clone(),
            "CUBIT_LOAD_TOP" => bool_to_01(self.load_top),
            "CUBIT_SB_APART" => bool_to_01(self.sb_apart),
            "CUBIT_SB_NEAR" => self.sb_near.clone(),
            "CUBIT_SB_DEALIAS" => bool_to_01(self.sb_dealias),
            "CUBIT_DRAM_WAVE_COALESCE" => bool_to_01(self.dram_wave_coalesce),
            "CUBIT_LDG_SAMEBASE_RB" => bool_to_01(self.ldg_samebase_rb),
            "CUBIT_SHFL_STS_RB_ELIDE" => bool_to_01(self.shfl_sts_rb_elide),
            "CUBIT_LDS_DEBATCH" => bool_to_01(self.lds_debatch),
            "CUBIT_SETTLE_SHFL_MUFU" => bool_to_01(self.settle_shfl_mufu),
            "CUBIT_SM120_SHFL_FFMA_Y0" => self.sm120_shfl_ffma_y0.clone(),
            "CUBIT_SB_SM120" => self.sb_sm120.clone(),
            "CUBIT_SB_NO_EARLY_ALIAS" => self.sb_no_early_alias.clone(),
            "CUBIT_RB_SKIP_IMMUTABLE" => bool_to_01(self.rb_skip_immutable),
            "CUBIT_RB_EARLY" => self.rb_early.map(|v| v.to_string()),
            "CUBIT_ELIDE_MEMBAR_FENCE_RB" => bool_to_01(self.elide_membar_fence_rb),
            // Presence-checked across the codebase (`is_ok()` / `is_some()`):
            // `Some(false)` MUST map to `None`, not `Some("0")`.
            "CUBIT_SCHED2" => match self.sched2 {
                Some(true) => Some("1".to_string()),
                _ => None,
            },
            "CUBIT_SCHED2_LAT" => self.sched2_lat.clone(),
            "CUBIT_SCHED2_STRICT" => bool_to_01(self.sched2_strict),
            "CUBIT_MMA_PTXAS" => bool_to_01(self.mma_ptxas),
            "CUBIT_SCHED2_MEMSTALL" => self.sched2_memstall.clone(),
            "CUBIT_SCHED2_LOWER" => bool_to_01(self.sched2_lower),
            "CUBIT_SCHED2_PACE" => self.sched2_pace.clone(),
            "CUBIT_SCHED_TIER2" => bool_to_01(self.sched_tier2),
            "CUBIT_SM120_PRESET" => self.sm120_preset.clone(),
            "CUBIT_YIELD_HOLD" => self.yield_hold.clone(),
            "CUBIT_YIELD_HOLD_FRAME" => bool_to_01(self.yield_hold_frame),
            "CUBIT_TENSOR_YIELD" => self.tensor_yield.clone(),
            "CUBIT_FLAG_RULE" => self.flag_rule.clone(),
            "CUBIT_DEP_UNIFORM_FORMS" => bool_to_01(self.dep_uniform_forms),
            "CUBIT_BSYNC_SETTLE" => self.bsync_settle.map(|v| v.to_string()),
            "CUBIT_MMA_SPACING" => self.mma_spacing.map(|v| v.to_string()),
            "CUBIT_MMA_ACC_LATENCY" => self.mma_acc_latency.map(|v| v.to_string()),
            "CUBIT_KEEP_BARRIERS" => bool_to_01(self.keep_barriers),
            "CUBIT_CELL_ROWS" => self.cell_rows.clone(),
            "CUBIT_VERIFY_FLOW" => bool_to_01(self.verify_flow),
            "CUBIT_ENERGY_HINTS" => bool_to_01(self.energy_hints),
            _ => None,
        }
    }
}

/// Run `f` with `cfg` installed as the thread-local active [`SchedConfig`].
///
/// While this scope is active on the current thread, [`env_var`] reads
/// exclusively from `cfg` — unset fields behave as unset/default and are never
/// polluted by process environment variables. Nested calls restore the previous
/// scope on return (including on panic).
pub fn with_config<R>(cfg: &SchedConfig, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<SchedConfig>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let prev = self.0.take();
            ACTIVE_CONFIG.with(|slot| {
                *slot.borrow_mut() = prev;
            });
        }
    }

    let prev = ACTIVE_CONFIG.with(|slot| slot.borrow_mut().replace(cfg.clone()));
    let _guard = Restore(prev);
    f()
}

/// Look up a `CUBIT_*` configuration variable.
///
/// Checks the current thread's active [`SchedConfig`] (installed via
/// [`with_config`]) first. Only when no thread-local [`SchedConfig`] is active
/// does this fall back to `std::env::var(name).ok()`.
pub fn env_var(name: &str) -> Option<String> {
    ACTIVE_CONFIG.with(|slot| {
        let borrow = slot.borrow();
        match borrow.as_ref() {
            Some(cfg) => cfg.env_value(name),
            None => std::env::var(name).ok(),
        }
    })
}

/// True when a thread-local [`SchedConfig`] override is currently active on this thread.
pub fn is_active() -> bool {
    ACTIVE_CONFIG.with(|slot| slot.borrow().is_some())
}

/// Return a clone of the currently active thread-local [`SchedConfig`], if any.
pub fn current_config() -> Option<SchedConfig> {
    ACTIVE_CONFIG.with(|slot| slot.borrow().clone())
}

/// True when opt-in RD7 `#027` energy hints (`CUBIT_ENERGY_HINTS=1` / `SchedConfig.energy_hints`)
/// are enabled for the active thread or process environment.
pub fn energy_hints_enabled() -> bool {
    env_var("CUBIT_ENERGY_HINTS").as_deref() == Some("1")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_valid_and_unknown_key_rejected() {
        let v = json!({
            "sync_classes": true,
            "wait_policy": true,
            "sched2": true,
            "sched2_lat": "sm120",
            "sb_sm120": "v5",
            "rb_early": 128,
            "bsync_settle": 13,
            "verify_flow": true
        });
        let cfg = SchedConfig::from_json_value(&v).unwrap();
        assert_eq!(cfg.sync_classes, Some(true));
        assert_eq!(cfg.wait_policy, Some(true));
        assert_eq!(cfg.sched2, Some(true));
        assert_eq!(cfg.sched2_lat.as_deref(), Some("sm120"));
        assert_eq!(cfg.sb_sm120.as_deref(), Some("v5"));
        assert_eq!(cfg.rb_early, Some(128));
        assert_eq!(cfg.bsync_settle, Some(13));
        assert_eq!(cfg.verify_flow, Some(true));
        assert_eq!(cfg.load_top, None);

        let bad = json!({"sync_classes": true, "not_a_real_knob": 1});
        let err = SchedConfig::from_json_value(&bad).unwrap_err();
        assert!(err.to_string().contains("not_a_real_knob"), "{err}");

        let non_obj = json!([1, 2, 3]);
        assert!(SchedConfig::from_json_value(&non_obj).is_err());
    }

    #[test]
    fn sched2_false_maps_to_none_while_other_bools_map_to_zero() {
        let cfg = SchedConfig {
            sched2: Some(false),
            sb_apart: Some(false),
            mma_ptxas: Some(false),
            waw_wait: Some(false),
            ..Default::default()
        };
        assert_eq!(cfg.env_value("CUBIT_SCHED2"), None);
        assert_eq!(cfg.env_value("CUBIT_SB_APART").as_deref(), Some("0"));
        assert_eq!(cfg.env_value("CUBIT_MMA_PTXAS").as_deref(), Some("0"));
        assert_eq!(cfg.env_value("CUBIT_WAW_WAIT").as_deref(), Some("0"));
    }

    #[test]
    fn with_config_nests_and_isolates_threads() {
        let c1 = SchedConfig {
            sync_classes: Some(true),
            sched2: Some(true),
            sched2_lat: Some("sm120".into()),
            ..Default::default()
        };
        let c2 = SchedConfig {
            sync_classes: Some(false),
            sched2: Some(false),
            ..Default::default()
        };
        assert!(!is_active());
        with_config(&c1, || {
            assert!(is_active());
            assert_eq!(env_var("CUBIT_SYNC_CLASSES").as_deref(), Some("1"));
            assert_eq!(env_var("CUBIT_SCHED2").as_deref(), Some("1"));
            assert_eq!(env_var("CUBIT_SCHED2_LAT").as_deref(), Some("sm120"));
            assert_eq!(env_var("CUBIT_UNRELATED_PROCESS_VAR"), None);
            with_config(&c2, || {
                assert_eq!(env_var("CUBIT_SYNC_CLASSES").as_deref(), Some("0"));
                assert_eq!(env_var("CUBIT_SCHED2"), None);
                assert_eq!(env_var("CUBIT_SCHED2_LAT"), None);
            });
            assert_eq!(env_var("CUBIT_SYNC_CLASSES").as_deref(), Some("1"));
            assert_eq!(env_var("CUBIT_SCHED2_LAT").as_deref(), Some("sm120"));
        });
        assert!(!is_active());

        // Parallel threads with different configs never interfere
        let handles: Vec<_> = (0..8)
            .map(|tid| {
                std::thread::spawn(move || {
                    let cfg = SchedConfig {
                        sync_classes: Some(tid % 2 == 0),
                        rb_early: Some(64 + tid),
                        ..Default::default()
                    };
                    with_config(&cfg, || {
                        for _ in 0..200 {
                            let expected_sc = if tid % 2 == 0 { "1" } else { "0" };
                            assert_eq!(env_var("CUBIT_SYNC_CLASSES").as_deref(), Some(expected_sc));
                            assert_eq!(
                                env_var("CUBIT_RB_EARLY").as_deref(),
                                Some((64 + tid).to_string().as_str())
                            );
                        }
                    });
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn cr15_knobs_json_and_thread_local_scoping() {
        let v = json!({
            "sync_classes": true,
            "wait_policy": true,
            "dram_wave_coalesce": true,
            "ldg_samebase_rb": false,
            "flag_rule": "auto"
        });
        let cfg = SchedConfig::from_json_value(&v).unwrap();
        assert_eq!(cfg.dram_wave_coalesce, Some(true));
        assert_eq!(cfg.ldg_samebase_rb, Some(false));
        assert_eq!(cfg.flag_rule.as_deref(), Some("auto"));

        with_config(&cfg, || {
            assert_eq!(crate::sb_dealias::dram_wave_coalesce_request(), Ok(true));
            assert_eq!(crate::sb_dealias::ldg_samebase_rb_request(), Ok(Some(false)));
            let fr = crate::flag_rule::request_opts().unwrap().unwrap();
            assert_eq!(fr.min_regcount, 64);
            assert!(fr.preserve_reuse);
        });

        let cfg_on = SchedConfig {
            sync_classes: Some(true),
            wait_policy: Some(true),
            dram_wave_coalesce: Some(false),
            ldg_samebase_rb: Some(true),
            flag_rule: Some("1:keep_reuse".into()),
            ..Default::default()
        };
        with_config(&cfg_on, || {
            assert_eq!(crate::sb_dealias::dram_wave_coalesce_request(), Ok(false));
            assert_eq!(crate::sb_dealias::ldg_samebase_rb_request(), Ok(Some(true)));
            let fr = crate::flag_rule::request_opts().unwrap().unwrap();
            assert_eq!(fr.min_regcount, 0);
            assert!(fr.preserve_reuse);
        });

        let cfg_unset = SchedConfig::default();
        with_config(&cfg_unset, || {
            assert_eq!(crate::sb_dealias::dram_wave_coalesce_request(), Ok(false));
            assert_eq!(crate::sb_dealias::ldg_samebase_rb_request(), Ok(None));
            assert_eq!(crate::flag_rule::request_opts(), Ok(None));
        });
    }

    #[test]
    fn cr17_knobs_json_and_thread_local_scoping() {
        let v = json!({
            "sync_classes": true,
            "wait_policy": true,
            "lds_debatch": true,
            "settle_shfl_mufu": true,
            "flag_rule": "auto:hold4"
        });
        let cfg = SchedConfig::from_json_value(&v).unwrap();
        assert_eq!(cfg.lds_debatch, Some(true));
        assert_eq!(cfg.settle_shfl_mufu, Some(true));
        assert_eq!(cfg.flag_rule.as_deref(), Some("auto:hold4"));

        with_config(&cfg, || {
            assert_eq!(crate::sb_dealias::lds_debatch_request(), Ok(true));
            assert_eq!(crate::scheduling_pass::settle_shfl_mufu_request(), Ok(true));
            let fr = crate::flag_rule::request_opts().unwrap().unwrap();
            assert_eq!(fr.hold_min_stall, 4);
            assert_eq!(fr.min_regcount, 64);
            assert!(fr.preserve_reuse);
        });

        let cfg_off = SchedConfig::default();
        with_config(&cfg_off, || {
            assert_eq!(crate::sb_dealias::lds_debatch_request(), Ok(false));
            assert_eq!(crate::scheduling_pass::settle_shfl_mufu_request(), Ok(false));
        });
    }

    #[test]
    fn cr18_knobs_json_and_thread_local_scoping() {
        let v1 = json!({"sm120_shfl_ffma_y0": "1"});
        let c1 = SchedConfig::from_json_value(&v1).unwrap();
        assert_eq!(c1.sm120_shfl_ffma_y0.as_deref(), Some("1"));
        with_config(&c1, || {
            assert_eq!(
                crate::scheduling_pass::sm120_shfl_ffma_y0_request(),
                Ok(Some(crate::scheduling_pass::Sm120ShflFfmaY0Mode::KeepStall))
            );
        });

        let v2 = json!({"sm120_shfl_ffma_y0": "s2"});
        let c2 = SchedConfig::from_json_value(&v2).unwrap();
        with_config(&c2, || {
            assert_eq!(
                crate::scheduling_pass::sm120_shfl_ffma_y0_request(),
                Ok(Some(crate::scheduling_pass::Sm120ShflFfmaY0Mode::MinStall2))
            );
        });

        let vbad = json!({"sm120_shfl_ffma_y0": "bogus"});
        let cbad = SchedConfig::from_json_value(&vbad).unwrap();
        with_config(&cbad, || {
            assert!(crate::scheduling_pass::sm120_shfl_ffma_y0_request().is_err());
        });

        let coff = SchedConfig::default();
        with_config(&coff, || {
            assert_eq!(crate::scheduling_pass::sm120_shfl_ffma_y0_request(), Ok(None));
        });

        let vkb = json!({"keep_barriers": true, "mma_spacing": 2, "mma_acc_latency": 2});
        let ckb = SchedConfig::from_json_value(&vkb).unwrap();
        assert_eq!(ckb.keep_barriers, Some(true));
        with_config(&ckb, || {
            assert_eq!(env_var("CUBIT_KEEP_BARRIERS").as_deref(), Some("1"));
        });
    }

    #[test]
    fn cr20_energy_hints_json_and_thread_local_scoping() {
        let von = json!({"energy_hints": true});
        let con = SchedConfig::from_json_value(&von).unwrap();
        assert_eq!(con.energy_hints, Some(true));
        with_config(&con, || {
            assert!(energy_hints_enabled());
        });

        let voff = json!({"energy_hints": false});
        let coff = SchedConfig::from_json_value(&voff).unwrap();
        with_config(&coff, || {
            assert!(!energy_hints_enabled());
        });

        let cdef = SchedConfig::default();
        with_config(&cdef, || {
            assert!(!energy_hints_enabled());
        });
    }

    #[test]
    fn cr21_sm120_preset_validate_and_json_fail_closed() {
        let req = "CUBIT_SM120_PRESET=1 requires CUBIT_SYNC_CLASSES=1 and CUBIT_WAIT_POLICY=1";
        for bad in [
            SchedConfig { sm120_preset: Some("1".into()), ..Default::default() },
            SchedConfig {
                sync_classes: Some(true),
                sm120_preset: Some("1".into()),
                ..Default::default()
            },
            SchedConfig {
                wait_policy: Some(true),
                sm120_preset: Some("1".into()),
                ..Default::default()
            },
        ] {
            let err = bad.validate().expect_err("missing prerequisites must fail closed");
            assert!(err.to_string().contains(req), "got: {err}");
        }
        for bad_j in [
            json!({"sm120_preset": "1"}),
            json!({"sm120_preset": true, "sync_classes": true}),
            json!({"sm120_preset": "1", "wait_policy": true}),
        ] {
            let err = SchedConfig::from_json_value(&bad_j).expect_err("bad json preset");
            assert!(err.to_string().contains(req), "got: {err}");
        }
        for good in [
            SchedConfig {
                sync_classes: Some(true),
                wait_policy: Some(true),
                sm120_preset: Some("1".into()),
                ..Default::default()
            },
            SchedConfig { sm120_preset: Some("0".into()), ..Default::default() },
            SchedConfig::default(),
        ] {
            assert!(good.validate().is_ok(), "expected ok for {good:?}");
        }
    }
}
