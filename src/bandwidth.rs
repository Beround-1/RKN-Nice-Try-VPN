use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::bandwidth_file_path;

/// Daily accumulated traffic totals keyed by local `YYYY-MM-DD` date strings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DailyUsage {
    pub down_bytes: u64,
    pub up_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct BandwidthStore {
    all_time_down_bytes: u64,
    all_time_up_bytes: u64,
    daily: BTreeMap<String, DailyUsage>,
}

/// Summary exposed in `StateSnapshot`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BandwidthSummary {
    pub today_down_bytes: u64,
    pub today_up_bytes: u64,
    pub week_down_bytes: u64,
    pub week_up_bytes: u64,
    pub month_down_bytes: u64,
    pub month_up_bytes: u64,
    pub all_time_down_bytes: u64,
    pub all_time_up_bytes: u64,
}

/// Persistent bandwidth ledger flushed periodically to disk.
pub struct BandwidthTracker {
    path: PathBuf,
    inner: Mutex<TrackerInner>,
}

struct TrackerInner {
    store: BandwidthStore,
    dirty: bool,
    last_flush: Instant,
}

impl BandwidthTracker {
    pub fn load() -> Self {
        let path = bandwidth_file_path();
        let store = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<BandwidthStore>(&bytes).ok())
            .unwrap_or_default();

        Self {
            path,
            inner: Mutex::new(TrackerInner {
                store,
                dirty: false,
                last_flush: Instant::now(),
            }),
        }
    }

    pub fn record_delta(&self, down_delta: u64, up_delta: u64) {
        if down_delta == 0 && up_delta == 0 {
            return;
        }
        let today = current_date_key();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.store.all_time_down_bytes =
            guard.store.all_time_down_bytes.saturating_add(down_delta);
        guard.store.all_time_up_bytes = guard.store.all_time_up_bytes.saturating_add(up_delta);

        let entry = guard.store.daily.entry(today).or_default();
        entry.down_bytes = entry.down_bytes.saturating_add(down_delta);
        entry.up_bytes = entry.up_bytes.saturating_add(up_delta);
        guard.dirty = true;

        if guard.last_flush.elapsed().as_secs() >= 15 {
            Self::prune_old_days(&mut guard.store);
            if Self::write_store(&self.path, &guard.store) {
                guard.dirty = false;
                guard.last_flush = Instant::now();
            }
        }
    }

    pub fn flush(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.dirty {
            return;
        }
        Self::prune_old_days(&mut guard.store);
        if Self::write_store(&self.path, &guard.store) {
            guard.dirty = false;
            guard.last_flush = Instant::now();
        }
    }

    pub fn reset(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.store = BandwidthStore::default();
        guard.dirty = true;
        if Self::write_store(&self.path, &guard.store) {
            guard.dirty = false;
            guard.last_flush = Instant::now();
        }
    }

    pub fn summary(&self) -> BandwidthSummary {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let today = current_day_number();
        let mut out = BandwidthSummary {
            all_time_down_bytes: guard.store.all_time_down_bytes,
            all_time_up_bytes: guard.store.all_time_up_bytes,
            ..Default::default()
        };

        for (key, usage) in &guard.store.daily {
            let Some(day_num) = parse_date_key(key) else {
                continue;
            };
            let diff = today.saturating_sub(day_num);
            if diff == 0 {
                out.today_down_bytes = out.today_down_bytes.saturating_add(usage.down_bytes);
                out.today_up_bytes = out.today_up_bytes.saturating_add(usage.up_bytes);
            }
            if diff < 7 {
                out.week_down_bytes = out.week_down_bytes.saturating_add(usage.down_bytes);
                out.week_up_bytes = out.week_up_bytes.saturating_add(usage.up_bytes);
            }
            if diff < 30 {
                out.month_down_bytes = out.month_down_bytes.saturating_add(usage.down_bytes);
                out.month_up_bytes = out.month_up_bytes.saturating_add(usage.up_bytes);
            }
        }

        out
    }

    fn prune_old_days(store: &mut BandwidthStore) {
        let today = current_day_number();
        store
            .daily
            .retain(|k, _| parse_date_key(k).is_some_and(|d| today.saturating_sub(d) <= 90));
    }

    fn write_store(path: &Path, store: &BandwidthStore) -> bool {
        if let Some(parent) = path.parent()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            warn!(error = %err, "Failed to create bandwidth dir");
            return false;
        }
        let Ok(json) = serde_json::to_string_pretty(store) else {
            return false;
        };
        let tmp = path.with_extension("json.tmp");
        if let Err(err) = std::fs::write(&tmp, json.as_bytes()) {
            warn!(error = %err, "Failed to write temp bandwidth ledger");
            return false;
        }
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        if let Err(err) = std::fs::rename(&tmp, path) {
            warn!(error = %err, "Failed to save bandwidth ledger");
            return false;
        }
        true
    }
}

fn current_day_number() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    (secs / 86_400) as i64
}

fn current_date_key() -> String {
    civil_from_days(current_day_number())
}

fn civil_from_days(z: i64) -> String {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

fn parse_date_key(s: &str) -> Option<i64> {
    let mut parts = s.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}
