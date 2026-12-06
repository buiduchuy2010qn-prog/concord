use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;

use crate::body_pool::{BodyPermit, BodyPool};

pub(crate) const DEFAULT_SCRIPT_CONCURRENCY: i64 = 2;
pub(crate) const DESKTOP_MAX_BODY_SIZE: i64 = 10 << 20;
pub(crate) const REQUEST_REWRITE_LIMIT: usize = 32 << 20;
pub(crate) const ANDROID_MAX_BODY_SIZE: i64 = 1 << 20;

pub(crate) const DESKTOP_CERTIFICATE_CACHE: i64 = 1024;
pub(crate) const ANDROID_MAX_SESSIONS: i64 = 256;
pub(crate) const DESKTOP_CAPTURE_ENTRIES: i64 = 2000;
pub(crate) const ANDROID_CAPTURE_ENTRIES: i64 = 500;
const DESKTOP_CAPTURE_BYTES: i64 = 43_928_576;
const ANDROID_CAPTURE_BYTES: i64 = 16 << 20;

const BODY_PERMITS_PER_SCRIPT: i64 = 2;
const SCRIPT_HEAP_PER_BODY: i64 = 12;

pub(crate) const BODY_WAIT: Duration = Duration::from_secs(5);

pub use concord_config::mitm::MitmLimits as RawLimits;

/// Platform memory profile for MITM default limits (single source of truth in the Core).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitsProfile {
    Desktop,
    Android,
}

impl LimitsProfile {
    pub const fn current() -> Self {
        if cfg!(target_os = "android") {
            LimitsProfile::Android
        } else {
            LimitsProfile::Desktop
        }
    }

    pub const fn from_android(android: bool) -> Self {
        if android {
            LimitsProfile::Android
        } else {
            LimitsProfile::Desktop
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LimitError {
    #[error("mitm.limits.{field} ({value}) exceeds platform limit ({max})")]
    OutOfRange {
        field: &'static str,
        value: i64,
        max: u64,
    },
    #[error(
        "mitm.limits.script-memory ({script_memory}) is smaller than script-concurrency ({concurrency})"
    )]
    ScriptPoolTooSmall {
        script_memory: u64,
        concurrency: usize,
    },
    #[error("mitm.limits.{field} overflows 64-bit byte accounting")]
    Overflow { field: &'static str },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_body_size: i64,
    pub body_buffer: i64,
    pub certificate_cache: usize,
    pub max_sessions: usize,
    pub script_concurrency: usize,
    pub script_memory: u64,
    pub capture_entries: usize,
    pub capture_bytes: i64,
}

impl Limits {
    pub const fn defaults_for(profile: LimitsProfile) -> Self {
        let (max_body_size, max_sessions, certificate_cache, capture_entries, capture_bytes) =
            match profile {
                LimitsProfile::Desktop => (
                    DESKTOP_MAX_BODY_SIZE,
                    0,
                    DESKTOP_CERTIFICATE_CACHE,
                    DESKTOP_CAPTURE_ENTRIES,
                    DESKTOP_CAPTURE_BYTES,
                ),
                LimitsProfile::Android => (
                    ANDROID_MAX_BODY_SIZE,
                    ANDROID_MAX_SESSIONS,
                    ANDROID_MAX_SESSIONS,
                    ANDROID_CAPTURE_ENTRIES,
                    ANDROID_CAPTURE_BYTES,
                ),
            };
        let c = DEFAULT_SCRIPT_CONCURRENCY;
        Limits {
            max_body_size,
            body_buffer: BODY_PERMITS_PER_SCRIPT * c * max_body_size,
            certificate_cache: certificate_cache as usize,
            max_sessions: max_sessions as usize,
            script_concurrency: c as usize,
            script_memory: (SCRIPT_HEAP_PER_BODY * c * max_body_size) as u64,
            capture_entries: capture_entries as usize,
            capture_bytes,
        }
    }
}

fn check_usize_bound(field: &'static str, value: i64) -> Result<usize, LimitError> {
    usize::try_from(value).map_err(|_| LimitError::OutOfRange {
        field,
        value,
        max: usize::MAX as u64,
    })
}

pub fn resolve_limits(raw: RawLimits, android: bool) -> Result<Limits, LimitError> {
    raw.resolve_for(LimitsProfile::from_android(android))
}

pub fn default_limits(android: bool) -> Limits {
    Limits::defaults_for(LimitsProfile::from_android(android))
}

/// The limits in force for those written, each default standing in for one left out.
pub trait Resolve {
    #[cfg(test)]
    fn resolve(self) -> Result<Limits, LimitError>;
    fn resolve_for(self, profile: LimitsProfile) -> Result<Limits, LimitError>;
}

impl Resolve for RawLimits {
    #[cfg(test)]
    fn resolve(self) -> Result<Limits, LimitError> {
        self.resolve_for(LimitsProfile::current())
    }

    fn resolve_for(self, profile: LimitsProfile) -> Result<Limits, LimitError> {
        let base = Limits::defaults_for(profile);
        let pick = |value: i64, default: i64| if value <= 0 { default } else { value };

        let max_body_size = pick(self.max_body_size, base.max_body_size);
        check_usize_bound("max-body-size", max_body_size)?;
        let concurrency = pick(self.script_concurrency, base.script_concurrency as i64);
        let script_concurrency = check_usize_bound("script-concurrency", concurrency)?;
        let sessions = pick(self.max_sessions, base.max_sessions as i64);
        let max_sessions = check_usize_bound("max-sessions", sessions)?;
        let certificates = pick(self.certificate_cache, base.certificate_cache as i64);
        let certificate_cache = check_usize_bound("certificate-cache", certificates)?;
        let entries = pick(self.capture_entries, base.capture_entries as i64);
        let capture_entries = check_usize_bound("capture-entries", entries)?;
        let capture_bytes = pick(self.capture_bytes, base.capture_bytes);
        check_usize_bound("capture-bytes", capture_bytes)?;

        let derived = |field, per_script: i64| {
            per_script
                .checked_mul(concurrency)
                .and_then(|value| value.checked_mul(max_body_size))
                .ok_or(LimitError::Overflow { field })
        };
        let body_buffer = pick(
            self.body_buffer,
            derived("body-buffer", BODY_PERMITS_PER_SCRIPT)?,
        )
        .max(max_body_size);
        check_usize_bound("body-buffer", body_buffer)?;
        let script_memory = pick(
            self.script_memory,
            derived("script-memory", SCRIPT_HEAP_PER_BODY)?,
        );
        check_usize_bound("script-memory", script_memory)?;
        let script_memory = script_memory as u64;
        if script_memory < script_concurrency as u64 {
            return Err(LimitError::ScriptPoolTooSmall {
                script_memory,
                concurrency: script_concurrency,
            });
        }

        Ok(Limits {
            max_body_size,
            body_buffer,
            certificate_cache,
            max_sessions,
            script_concurrency,
            script_memory,
            capture_entries,
            capture_bytes,
        })
    }
}

pub const PRESSURE_NONE: u8 = 0;
pub const PRESSURE_NO_SCRIPTS: u8 = 1;
pub const PRESSURE_NO_BODIES: u8 = 2;
pub const PRESSURE_RELAY: u8 = 3;

/// Effective MITM memory pressure level (`0..=3`), computed and pushed by the engine arbiter.
#[derive(Default)]
pub struct Pressure {
    level: AtomicU8,
}

impl Pressure {
    pub fn set(&self, level: u8) -> bool {
        let after = level.min(PRESSURE_RELAY);
        let before = self.level.swap(after, Ordering::Relaxed);
        if after > before {
            tracing::warn!("[MITM] memory is short, pressure level {after}");
        } else if after == PRESSURE_NONE && before != PRESSURE_NONE {
            tracing::info!("[MITM] memory pressure eased");
        }
        after >= PRESSURE_NO_BODIES && before < PRESSURE_NO_BODIES
    }

    pub fn level(&self) -> u8 {
        self.level.load(Ordering::Relaxed)
    }
}

/// Engine-wide script admission shared by live HTTP, task and hook QuickJS runtimes across
/// config reloads: a pool of `C` slots, then a pool of heap bytes of which each run takes the
/// share in force when it got its slot. Config-time compilation is serialized outside both.
#[derive(Clone)]
pub(crate) struct ScriptPool {
    slots: Arc<BodyPool>,
    bytes: Arc<BodyPool>,
    slot_bytes: Arc<AtomicUsize>,
}

/// Permit held for the full lifetime of a QuickJS runtime (including cancellation unwind).
pub struct ScriptPermit {
    quota: BodyPermit,
    _slot: BodyPermit,
}

impl ScriptPermit {
    pub fn memory_limit(&self) -> u64 {
        self.quota.bytes() as u64
    }
}

pub(crate) fn script_slot_bytes(pool_bytes: usize, concurrency: usize) -> usize {
    (pool_bytes / concurrency.max(1)).max(1)
}

impl ScriptPool {
    pub fn new(pool_bytes: usize, concurrency: usize) -> Self {
        Self {
            slots: BodyPool::new(concurrency),
            bytes: BodyPool::new(pool_bytes),
            slot_bytes: Arc::new(AtomicUsize::new(script_slot_bytes(pool_bytes, concurrency))),
        }
    }

    /// A counting gate: one byte per slot.
    pub fn slots(limit: usize) -> Self {
        Self::new(limit, limit)
    }

    pub fn set_slots(&self, limit: usize) {
        self.configure(limit, limit);
    }

    pub fn configure(&self, pool_bytes: usize, concurrency: usize) {
        // The slots last: raising them admits runs that read the other two.
        let share = script_slot_bytes(pool_bytes, concurrency);
        self.slot_bytes.store(share, Ordering::Relaxed);
        self.bytes.set_limit(pool_bytes);
        self.slots.set_limit(concurrency);
    }

    pub async fn enter(&self, wait: Duration) -> Option<ScriptPermit> {
        let admitted = async {
            let slot = self.slots.acquire(1).await?;
            let share = self.slot_bytes.load(Ordering::Relaxed);
            let quota = self.bytes.acquire(share).await?;
            Some(ScriptPermit { quota, _slot: slot })
        };
        tokio::time::timeout(wait, admitted).await.ok()?
    }

    #[cfg(test)]
    pub fn in_flight_bytes(&self) -> usize {
        self.bytes.used()
    }

    #[cfg(test)]
    pub fn active_count(&self) -> usize {
        self.slots.used()
    }
}

#[cfg(test)]
#[path = "limits_tests.rs"]
mod tests;
