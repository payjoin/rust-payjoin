use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fmt, io};

use opentelemetry::metrics::{Counter, MeterProvider, ObservableGauge, UpDownCounter};
use opentelemetry::KeyValue;
use opentelemetry_sdk::metrics::SdkMeterProvider;

pub(crate) const HTTP_REQUESTS_STARTED: &str = "http_requests_started_total";
pub(crate) const HTTP_REQUESTS_IN_FLIGHT: &str = "http_requests_in_flight";
pub(crate) const ACTIVE_TUNNELS: &str = "bootstrap_active_tunnels";
pub(crate) const TUNNEL_SHEDS: &str = "bootstrap_tunnel_shed_total";
pub(crate) const HTTP_REQUESTS_TOTAL: &str = "http_requests_total";
pub(crate) const DB_ENTRIES: &str = "db_entries_total";

pub(crate) const HTTP_REQUESTS_WEEKLY: &str = "http_requests_weekly";
pub(crate) const HTTP_REQUESTS_STARTED_WEEKLY: &str = "http_requests_started_weekly";
pub(crate) const DB_ENTRIES_WEEKLY: &str = "db_entries_weekly";
pub(crate) const TUNNEL_SHEDS_WEEKLY: &str = "bootstrap_tunnel_sheds_weekly";

/// A coarse, settled-window gauge and the weekly buckets it reports.
struct ExportGauge {
    name: &'static str,
    description: &'static str,
    buckets: fn(&ExportWindows) -> &WeeklyBuckets,
}

/// The entire export surface. Every other instrument stays in-process; only
/// these gauges leave the operator boundary.
const EXPORT_GAUGES: [ExportGauge; 4] = [
    ExportGauge {
        name: HTTP_REQUESTS_WEEKLY,
        description: "Completed HTTP requests in the last settled UTC reporting week",
        buckets: |windows| &windows.http_requests,
    },
    ExportGauge {
        name: HTTP_REQUESTS_STARTED_WEEKLY,
        description: "HTTP requests started in the last settled UTC reporting week",
        buckets: |windows| &windows.http_requests_started,
    },
    ExportGauge {
        name: DB_ENTRIES_WEEKLY,
        description: "Mailbox entries stored in the last settled UTC reporting week",
        buckets: |windows| &windows.db_entries,
    },
    ExportGauge {
        name: TUNNEL_SHEDS_WEEKLY,
        description: "OHTTP bootstrap tunnels shed in the last settled UTC reporting week",
        buckets: |windows| &windows.tunnel_sheds,
    },
];

/// Number of UTC days in each exported reporting window.
///
/// Counts that leave the operator boundary cover one completed, fixed UTC
/// week. The in-progress week is never exported, preventing live probing and
/// avoiding the daily differencing possible with a sliding window.
pub const EXPORT_WINDOW_DAYS: u64 = 7;

/// Day since the UNIX epoch for Monday 1970-01-05, the reporting-week anchor.
const REPORTING_WEEK_ANCHOR_DAY: u64 = 4;

const DAY: Duration = Duration::from_secs(86400);

/// Convenience helpers for SystemTime to get integer intervals
/// since the UNIX epoch.
trait SystemTimeExt {
    fn intervals_since_epoch(&self, interval: Duration) -> u64;

    fn days_since_epoch(&self) -> u64 { self.intervals_since_epoch(DAY) }
}

fn reporting_week(day: u64) -> u64 {
    day.saturating_sub(REPORTING_WEEK_ANCHOR_DAY) / EXPORT_WINDOW_DAYS
}

#[cfg(test)]
fn reporting_week_start(week: u64) -> u64 { week * EXPORT_WINDOW_DAYS + REPORTING_WEEK_ANCHOR_DAY }

impl SystemTimeExt for SystemTime {
    fn intervals_since_epoch(&self, interval: Duration) -> u64 {
        self.duration_since(UNIX_EPOCH).expect("system clock before UNIX epoch").as_secs()
            / interval.as_secs()
    }
}

/// Per-UTC-week counter buckets backing the settled-window export.
///
/// Weeks are anchored on Monday UTC. Each `add` retains only the active and
/// immediately preceding week, the only two windows relevant to export.
#[derive(Default)]
struct WeeklyBuckets {
    weeks: BTreeMap<u64, u64>,
}

impl WeeklyBuckets {
    fn add(&mut self, day: u64) {
        let week = reporting_week(day);
        *self.weeks.entry(week).or_insert(0) += 1;
        let cutoff = week.saturating_sub(1);
        while let Some((&k, _)) = self.weeks.first_key_value() {
            if k < cutoff {
                self.weeks.pop_first();
            } else {
                break;
            }
        }
    }

    /// Count in the most recently completed fixed UTC week.
    ///
    /// The in-progress week is excluded, so traffic sent now is invisible
    /// until the week completes. Releasing fixed weeks also prevents a viewer
    /// from differencing adjacent rolling windows to recover daily traffic.
    fn settled_window_count(&self, today: u64) -> u64 {
        self.weeks.get(&reporting_week(today).saturating_sub(1)).copied().unwrap_or(0)
    }
}

/// In-process weekly accounting for every count eligible for export.
///
/// Point-in-time gauges (requests in flight, open tunnels) are deliberately
/// absent: they are live values and never leave the process.
#[derive(Default)]
struct ExportWindows {
    http_requests: WeeklyBuckets,
    http_requests_started: WeeklyBuckets,
    db_entries: WeeklyBuckets,
    tunnel_sheds: WeeklyBuckets,
}

/// Name of the bucket file under the storage directory.
pub const WEEKLY_COUNTS_FILE: &str = "weekly_counts.txt";

/// First line of the bucket file. A file with any other first line is
/// treated as unreadable.
const WEEKLY_COUNTS_HEADER: &str = "weekly_counts v1";

impl ExportWindows {
    fn buckets(&self) -> [(&'static str, &WeeklyBuckets); 4] {
        [
            ("http_requests", &self.http_requests),
            ("http_requests_started", &self.http_requests_started),
            ("db_entries", &self.db_entries),
            ("tunnel_sheds", &self.tunnel_sheds),
        ]
    }

    fn buckets_mut(&mut self) -> [(&'static str, &mut WeeklyBuckets); 4] {
        [
            ("http_requests", &mut self.http_requests),
            ("http_requests_started", &mut self.http_requests_started),
            ("db_entries", &mut self.db_entries),
            ("tunnel_sheds", &mut self.tunnel_sheds),
        ]
    }

    /// One line per bucket: the bucket name followed by `week=count` pairs.
    fn encode(&self) -> String {
        let mut out = format!("{WEEKLY_COUNTS_HEADER}\n");
        for (name, bucket) in self.buckets() {
            out.push_str(name);
            for (week, count) in &bucket.weeks {
                out.push_str(&format!(" {week}={count}"));
            }
            out.push('\n');
        }
        out
    }

    /// Parses the output of [`ExportWindows::encode`]. Every bucket line is
    /// optional; unknown or malformed lines make the whole file unreadable
    /// rather than silently loading a partial state.
    fn decode(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some(WEEKLY_COUNTS_HEADER) {
            return Err(format!("expected header {WEEKLY_COUNTS_HEADER:?}"));
        }
        let mut windows = Self::default();
        for line in lines.filter(|line| !line.trim().is_empty()) {
            let mut fields = line.split_whitespace();
            let name = fields.next().unwrap_or_default();
            let bucket = windows
                .buckets_mut()
                .into_iter()
                .find_map(|(n, b)| (n == name).then_some(b))
                .ok_or_else(|| format!("unknown bucket {name:?}"))?;
            for pair in fields {
                let (week, count) =
                    pair.split_once('=').ok_or_else(|| format!("malformed entry {pair:?}"))?;
                let week = week.parse().map_err(|_| format!("malformed week in {pair:?}"))?;
                let count = count.parse().map_err(|_| format!("malformed count in {pair:?}"))?;
                bucket.weeks.insert(week, count);
            }
        }
        Ok(windows)
    }

    /// Loads the bucket file under `storage_dir` if it exists and parses.
    ///
    /// A missing file is a fresh install. An unreadable one is logged and
    /// then treated the same way: losing at most two weeks of counters is
    /// preferable to a mailroom that refuses to start.
    fn load(storage_dir: &Path) -> Self {
        let mut windows = Self::default();
        let file = storage_dir.join(WEEKLY_COUNTS_FILE);
        if let Some(bytes) = read_state_file(&file) {
            match std::str::from_utf8(&bytes).map_err(|err| err.to_string()).and_then(Self::decode)
            {
                Ok(loaded) => windows = loaded,
                Err(err) =>
                    tracing::warn!(path = %file.display(), err, "ignoring unreadable weekly counts"),
            }
        }
        windows
    }
}

/// Writes the weekly buckets to the bucket file, if there is one.
///
/// The storage lock serializes writers, so an older snapshot never replaces
/// a newer one. The windows lock is held only while encoding: every request
/// takes it to count itself, so it must never wait on the disk.
fn persist(windows: &Mutex<ExportWindows>, storage: &Mutex<Option<PathBuf>>) {
    let storage = storage.lock().expect("storage lock poisoned");
    let Some(dir) = storage.as_ref() else { return };
    let text = windows.lock().expect("windows lock poisoned").encode();
    let file = dir.join(WEEKLY_COUNTS_FILE);
    if let Err(err) = write_atomically(&file, text.as_bytes()) {
        tracing::warn!(path = %file.display(), %err, "failed to write weekly counts");
    }
}

/// Reads a state file whole. A missing file is `None`; any other read
/// error is logged and also `None`, so the caller starts fresh.
fn read_state_file(path: &Path) -> Option<Vec<u8>> {
    match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            tracing::warn!(path = %path.display(), %err, "ignoring unreadable state file");
            None
        }
    }
}

/// Writes `contents` to a process-specific temporary file next to `path`
/// and renames it into place, so a reader (or a second process sharing the
/// directory) only ever sees a complete file.
fn write_atomically(path: &Path, contents: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp = dir.join(format!("{name}.{}.tmp", std::process::id()));
    let written = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(contents)?;
        file.sync_data()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

#[derive(Clone)]
pub struct MetricsService {
    /// Total number of HTTP requests that ran to completion, by endpoint
    /// type, method, and status code. An encapsulated OHTTP gateway response
    /// records the status inside it, not its outer `200`. Recorded after the
    /// handler returns, so requests that did not complete are absent. The
    /// gap from `http_requests_started_total` is therefore an upper bound on
    /// dropped requests -- client cancellation before the handler returned,
    /// requests still in flight at scrape time, or a handler panic -- not a
    /// precise cancellation count.
    http_requests_total: Counter<u64>,
    /// Total number of HTTP requests started (counted before the handler runs)
    http_requests_started_total: Counter<u64>,
    /// Number of HTTP requests currently in flight
    http_requests_in_flight: UpDownCounter<i64>,
    /// Number of OHTTP bootstrap tunnels open right now
    active_tunnels: UpDownCounter<i64>,
    /// Total OHTTP bootstrap tunnels shed at the relay-wide or per-client
    /// concurrency limit
    tunnel_sheds_total: Counter<u64>,
    /// Total v1/v2 mailbox entries written, labelled by `version`
    db_entries_total: Counter<u64>,
    /// Readable copies of the in-flight and open-tunnel counts. OpenTelemetry
    /// up-down counters are write-only from the application's side, so the
    /// heartbeat log reads these instead.
    pressure: Arc<ConnectionPressure>,
    /// Weekly buckets feeding the settled-window export gauges.
    windows: Arc<Mutex<ExportWindows>>,
    /// Directory the weekly buckets are written to, when they outlive the
    /// process. Held while writing, and never by the request path.
    storage: Arc<Mutex<Option<PathBuf>>>,
    _export_gauges: Vec<Arc<ObservableGauge<u64>>>,
    /// Keeps the export pipeline alive for as long as the service exists.
    _export_provider: Option<SdkMeterProvider>,
}

/// Live connection counts kept alongside the metric instruments so they can
/// be read back in-process.
#[derive(Default)]
struct ConnectionPressure {
    active_connections: AtomicI64,
    active_tunnels: AtomicI64,
}

impl fmt::Debug for MetricsService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetricsService").finish_non_exhaustive()
    }
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum PayjoinVersion {
    /// BIP 78 Payjoin
    One = 1,
    /// BIP 77 Async Payjoin
    Two = 2,
}

impl fmt::Display for PayjoinVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { (*self as u8).fmt(f) }
}

impl MetricsService {
    pub fn new(provider: Option<SdkMeterProvider>) -> Self {
        let provider = provider.unwrap_or_default();
        let meter = provider.meter("payjoin-mailroom");

        let http_requests_total = meter
            .u64_counter(HTTP_REQUESTS_TOTAL)
            .with_description("Total number of HTTP requests completed")
            .build();

        let http_requests_started_total = meter
            .u64_counter(HTTP_REQUESTS_STARTED)
            .with_description("Total number of HTTP requests started")
            .build();

        let http_requests_in_flight = meter
            .i64_up_down_counter(HTTP_REQUESTS_IN_FLIGHT)
            .with_description("Number of HTTP requests currently in flight")
            .build();

        let active_tunnels = meter
            .i64_up_down_counter(ACTIVE_TUNNELS)
            .with_description("Number of OHTTP bootstrap tunnels open right now")
            .build();

        let tunnel_sheds_total = meter
            .u64_counter(TUNNEL_SHEDS)
            .with_description(
                "Total OHTTP bootstrap tunnels shed at the relay-wide or per-client \
                 concurrency limit",
            )
            .build();

        let db_entries_total = meter
            .u64_counter(DB_ENTRIES)
            .with_description("Total mailbox entries stored by protocol version")
            .build();

        Self {
            http_requests_total,
            http_requests_started_total,
            http_requests_in_flight,
            active_tunnels,
            tunnel_sheds_total,
            db_entries_total,
            pressure: Arc::new(ConnectionPressure::default()),
            windows: Arc::new(Mutex::new(ExportWindows::default())),
            storage: Arc::new(Mutex::new(None)),
            _export_gauges: Vec::new(),
            _export_provider: None,
        }
    }

    /// Builds a service whose precise instruments stay in-process and whose
    /// only exported instruments are the coarse settled-window gauges
    /// registered on `export_provider`.
    ///
    /// This is the constructor for anything that exports beyond the operator
    /// boundary: no live counter and no in-progress window ever reaches the
    /// export provider.
    pub fn with_export(export_provider: &SdkMeterProvider) -> Self {
        let mut service = Self::new(None);
        service.register_export_gauges(export_provider);
        service._export_provider = Some(export_provider.clone());
        service
    }

    /// Backs the weekly buckets with a file under `storage_dir`, loading
    /// whatever a previous process left there.
    ///
    /// The file is written on every export collection and on orderly shutdown
    /// via [`MetricsService::flush_windows`], so a restart costs at most
    /// what was recorded since the last hourly export.
    pub fn with_persisted_windows(self, storage_dir: &Path) -> Self {
        {
            let mut storage = self.storage.lock().expect("storage lock poisoned");
            *self.windows.lock().expect("windows lock poisoned") = ExportWindows::load(storage_dir);
            *storage = Some(storage_dir.to_path_buf());
        }
        self
    }

    /// Writes the weekly buckets to disk if they are file-backed.
    pub fn flush_windows(&self) { persist(&self.windows, &self.storage); }

    fn register_export_gauges(&mut self, provider: &SdkMeterProvider) {
        let meter = provider.meter("payjoin-mailroom");
        self._export_gauges = EXPORT_GAUGES
            .iter()
            .enumerate()
            .map(|(i, gauge)| {
                let windows = self.windows.clone();
                let storage = self.storage.clone();
                let buckets = gauge.buckets;
                let instrument = meter
                    .u64_observable_gauge(gauge.name)
                    .with_description(gauge.description)
                    .with_callback(move |observer| {
                        let today = SystemTime::now().days_since_epoch();
                        let count = buckets(&windows.lock().expect("windows lock poisoned"))
                            .settled_window_count(today);
                        observer.observe(count, &[]);
                        // Every collection runs every gauge callback, so writing
                        // from the first one persists the buckets once per export.
                        if i == 0 {
                            persist(&windows, &storage);
                        }
                    })
                    .build();
                Arc::new(instrument)
            })
            .collect();
    }

    pub fn record_http_request(&self, endpoint: &str, method: &str, status_code: u16) {
        self.http_requests_total.add(
            1,
            &[
                KeyValue::new("endpoint", endpoint.to_string()),
                KeyValue::new("method", method.to_string()),
                KeyValue::new("status_code", status_code.to_string()),
            ],
        );
        let day = SystemTime::now().days_since_epoch();
        self.windows.lock().expect("windows lock poisoned").http_requests.add(day);
    }

    /// Records the start of an HTTP request and returns a guard that marks it
    /// finished when dropped.
    ///
    /// Increments `http_requests_started_total` and `http_requests_in_flight`
    /// immediately. The returned [`InFlightGuard`] decrements
    /// `http_requests_in_flight` in its `Drop`, so the in-flight count is
    /// corrected on normal return, on client cancellation (the request future
    /// is dropped), and on a handler panic during unwind -- none of which a
    /// manual decrement after the handler could guarantee.
    pub(crate) fn track_request(&self) -> InFlightGuard {
        self.http_requests_started_total.add(1, &[]);
        self.http_requests_in_flight.add(1, &[]);
        self.pressure.active_connections.fetch_add(1, Ordering::Relaxed);
        let day = SystemTime::now().days_since_epoch();
        self.windows.lock().expect("windows lock poisoned").http_requests_started.add(day);
        InFlightGuard {
            in_flight: self.http_requests_in_flight.clone(),
            pressure: self.pressure.clone(),
        }
    }

    pub fn record_tunnel_open(&self) {
        self.active_tunnels.add(1, &[]);
        self.pressure.active_tunnels.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tunnel_close(&self) {
        self.active_tunnels.add(-1, &[]);
        self.pressure.active_tunnels.fetch_sub(1, Ordering::Relaxed);
    }

    /// HTTP requests currently in flight.
    pub fn active_connections(&self) -> i64 {
        self.pressure.active_connections.load(Ordering::Relaxed)
    }

    /// OHTTP bootstrap tunnels currently open.
    pub fn active_tunnels(&self) -> i64 { self.pressure.active_tunnels.load(Ordering::Relaxed) }

    pub fn record_tunnel_shed(&self) {
        self.tunnel_sheds_total.add(1, &[]);
        let day = SystemTime::now().days_since_epoch();
        self.windows.lock().expect("windows lock poisoned").tunnel_sheds.add(day);
    }

    pub fn record_db_entry(&self, version: PayjoinVersion) {
        self.db_entries_total.add(1, &[KeyValue::new("version", version.to_string())]);
        let day = SystemTime::now().days_since_epoch();
        self.windows.lock().expect("windows lock poisoned").db_entries.add(day);
    }

    /// Records `n` of every exportable event into the most recently settled
    /// reporting week, as if they had happened last week.
    #[cfg(test)]
    fn seed_settled_week(&self, n: u64) {
        let today = SystemTime::now().days_since_epoch();
        let day = reporting_week_start(reporting_week(today).saturating_sub(1));
        let mut windows = self.windows.lock().expect("windows lock poisoned");
        for _ in 0..n {
            windows.http_requests.add(day);
            windows.http_requests_started.add(day);
            windows.db_entries.add(day);
            windows.tunnel_sheds.add(day);
        }
    }
}

/// Guard that decrements `http_requests_in_flight` when dropped.
///
/// Returned by [`MetricsService::track_request`] and held for the duration of a
/// request. Because the decrement happens in `Drop`, the in-flight count is
/// corrected whether the request returns normally, is cancelled (the future is
/// dropped without completing), or panics. A manual decrement placed after the
/// request future would be skipped on cancellation and on unwind, leaking the
/// count upward.
pub(crate) struct InFlightGuard {
    in_flight: UpDownCounter<i64>,
    pressure: Arc<ConnectionPressure>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        // Kept trivial and non-panicking: this runs during stack unwinding.
        self.in_flight.add(-1, &[]);
        self.pressure.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};

    use super::*;

    fn sum_i64(exporter: &InMemoryMetricExporter, name: &str) -> i64 {
        let finished = exporter.get_finished_metrics().expect("metrics");
        finished
            .iter()
            .flat_map(|rm| rm.scope_metrics())
            .flat_map(|sm| sm.metrics())
            .filter(|m| m.name() == name)
            .flat_map(|m| match m.data() {
                AggregatedMetrics::I64(MetricData::Sum(sum)) =>
                    sum.data_points().map(|dp| dp.value()).collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .sum()
    }

    fn sum_u64(exporter: &InMemoryMetricExporter, name: &str) -> u64 {
        let finished = exporter.get_finished_metrics().expect("metrics");
        finished
            .iter()
            .flat_map(|rm| rm.scope_metrics())
            .flat_map(|sm| sm.metrics())
            .filter(|m| m.name() == name)
            .flat_map(|m| match m.data() {
                AggregatedMetrics::U64(MetricData::Sum(sum)) =>
                    sum.data_points().map(|dp| dp.value()).collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .sum()
    }

    #[test]
    fn track_request_guard_decrements_in_flight_on_drop() {
        let exporter = InMemoryMetricExporter::default();
        let reader = PeriodicReader::builder(exporter.clone()).build();
        let provider = SdkMeterProvider::builder().with_reader(reader).build();
        let metrics = MetricsService::new(Some(provider.clone()));

        // Two requests start; one finishes (its guard is dropped at the end of
        // the inner scope), one is still in flight across the flush.
        let _held = metrics.track_request();
        {
            let _finished = metrics.track_request();
        }

        provider.force_flush().expect("flush failed");

        assert_eq!(
            sum_u64(&exporter, HTTP_REQUESTS_STARTED),
            2,
            "track_request increments the started counter once per call"
        );
        assert_eq!(
            sum_i64(&exporter, HTTP_REQUESTS_IN_FLIGHT),
            1,
            "two started, one guard dropped => exactly one still in flight"
        );
    }

    #[test]
    fn in_flight_guard_decrements_during_panic_unwind() {
        use std::panic::{catch_unwind, AssertUnwindSafe};

        let exporter = InMemoryMetricExporter::default();
        let reader = PeriodicReader::builder(exporter.clone()).build();
        let provider = SdkMeterProvider::builder().with_reader(reader).build();
        let metrics = MetricsService::new(Some(provider.clone()));

        // A handler that panics while holding the guard must still decrement the
        // in-flight count as the stack unwinds (the crate builds panic=unwind).
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _guard = metrics.track_request();
            panic!("handler blew up mid-request");
        }));
        assert!(result.is_err(), "the closure was expected to panic");

        provider.force_flush().expect("flush failed");

        assert_eq!(
            sum_u64(&exporter, HTTP_REQUESTS_STARTED),
            1,
            "the request was counted as started before the panic"
        );
        assert_eq!(
            sum_i64(&exporter, HTTP_REQUESTS_IN_FLIGHT),
            0,
            "the guard's Drop decremented in-flight while unwinding"
        );
    }

    #[test]
    fn weekly_buckets_exclude_the_in_progress_week() {
        let mut buckets = WeeklyBuckets::default();
        let settled_day = reporting_week_start(100) + 1;
        let active_day = reporting_week_start(101) + 1;
        for _ in 0..3 {
            buckets.add(settled_day);
            buckets.add(active_day);
        }
        assert_eq!(buckets.settled_window_count(active_day), 3);
    }

    #[test]
    fn weekly_buckets_release_non_overlapping_windows_and_prune() {
        let mut buckets = WeeklyBuckets::default();
        let first = reporting_week_start(100);
        buckets.add(first);
        buckets.add(first);
        assert_eq!(buckets.settled_window_count(reporting_week_start(101)), 2);
        assert_eq!(buckets.settled_window_count(reporting_week_start(102)), 0);
        buckets.add(reporting_week_start(102));
        assert_eq!(buckets.weeks.len(), 1, "older reporting weeks are pruned on add");
    }

    /// Collects (metric name, attribute keys per data point) for everything
    /// the exporter saw. The export surface is gauges only, so any other
    /// instrument shape on the export provider is a leak and fails here
    /// rather than passing through with its attributes unexamined.
    fn exported_points(exporter: &InMemoryMetricExporter) -> Vec<(String, Vec<String>)> {
        let mut points = Vec::new();
        for rm in exporter.get_finished_metrics().expect("metrics").iter() {
            for sm in rm.scope_metrics() {
                for m in sm.metrics() {
                    let name = m.name().to_string();
                    let AggregatedMetrics::U64(MetricData::Gauge(gauge)) = m.data() else {
                        panic!("{name} on the export provider is not a u64 gauge");
                    };
                    for dp in gauge.data_points() {
                        let keys = dp.attributes().map(|kv| kv.key.as_str().to_string()).collect();
                        points.push((name.clone(), keys));
                    }
                }
            }
        }
        points
    }

    /// Value of the single data point of a u64 gauge, if it was emitted.
    fn gauge_value(exporter: &InMemoryMetricExporter, name: &str) -> Option<u64> {
        exporter
            .get_finished_metrics()
            .expect("metrics")
            .iter()
            .flat_map(|rm| rm.scope_metrics())
            .flat_map(|sm| sm.metrics())
            .filter(|m| m.name() == name)
            .find_map(|m| match m.data() {
                AggregatedMetrics::U64(MetricData::Gauge(gauge)) =>
                    gauge.data_points().next().map(|dp| dp.value()),
                _ => None,
            })
    }

    fn in_memory_provider() -> (InMemoryMetricExporter, SdkMeterProvider) {
        let exporter = InMemoryMetricExporter::default();
        let reader = PeriodicReader::builder(exporter.clone()).build();
        let provider = SdkMeterProvider::builder().with_reader(reader).build();
        (exporter, provider)
    }

    /// The export surface must contain only the coarse settled-window gauges
    /// with no metric attributes. Anything else on the export provider
    /// is a leak: precise counters, live gauges, or an attribute that could
    /// identify the operator or a client (hostname, IP, instance id, path).
    #[test]
    fn export_surface_is_windowed_gauges_with_allowed_attributes_only() {
        let (exporter, provider) = in_memory_provider();
        let metrics = MetricsService::with_export(&provider);

        // Live traffic, which must never surface, alongside a settled week so
        // every gauge emits a point whose attributes the audit can see.
        metrics.record_http_request("/health", "GET", 200);
        drop(metrics.track_request());
        metrics.record_db_entry(PayjoinVersion::Two);
        metrics.record_tunnel_open();
        metrics.record_tunnel_close();
        metrics.record_tunnel_shed();
        metrics.seed_settled_week(13);

        provider.force_flush().expect("flush failed");

        let points = exported_points(&exporter);
        let names: std::collections::HashSet<&str> =
            points.iter().map(|(name, _)| name.as_str()).collect();
        for expected in EXPORT_GAUGES.map(|gauge| gauge.name) {
            assert!(names.contains(expected), "{expected} missing from the export surface");
        }
        for (name, keys) in &points {
            assert!(
                EXPORT_GAUGES.iter().any(|gauge| gauge.name == name),
                "unexpected metric {name} on the export provider"
            );
            assert!(
                keys.is_empty(),
                "disallowed attribute keys {keys:?} on exported metric {name}"
            );
        }
        // Counts are exported exactly; the settled week is the only
        // coarsening applied to them.
        assert_eq!(gauge_value(&exporter, HTTP_REQUESTS_WEEKLY), Some(13));
        assert_eq!(gauge_value(&exporter, DB_ENTRIES_WEEKLY), Some(13));
    }

    /// payjoin.org/mailroom links to the README's `## Telemetry` heading, and the
    /// first table under it documents `EXPORT_GAUGES`.
    #[test]
    fn readme_telemetry_section_lists_the_export_surface() {
        let readme = include_str!("../README.md");
        let section: Vec<&str> = readme
            .lines()
            .skip_while(|line| *line != "## Telemetry")
            .skip(1)
            .take_while(|line| !line.starts_with("## "))
            .collect();
        assert!(!section.is_empty(), "README.md has no `## Telemetry` section");
        let documented: std::collections::BTreeSet<&str> = section
            .iter()
            .skip_while(|line| !line.starts_with('|'))
            .take_while(|line| line.starts_with('|'))
            .filter_map(|line| line.strip_prefix("| `"))
            .filter_map(|row| row.split('`').next())
            .collect();
        let exported: std::collections::BTreeSet<&str> =
            EXPORT_GAUGES.iter().map(|gauge| gauge.name).collect();

        assert_eq!(documented, exported, "README Telemetry table differs from the export surface");
    }

    /// Traffic recorded today must be invisible in the export: the in-progress
    /// window is never emitted, so there is no live counter for an active
    /// prober to watch move.
    #[test]
    fn export_omits_in_progress_window() {
        let (exporter, provider) = in_memory_provider();
        let metrics = MetricsService::with_export(&provider);

        for _ in 0..100 {
            metrics.record_http_request("/health", "GET", 200);
        }
        metrics.record_db_entry(PayjoinVersion::Two);

        provider.force_flush().expect("flush failed");

        // Today's traffic sits in the in-progress bucket, so every settled
        // window is 0. Zero is a real sample: the gauges still emit, but
        // nothing recorded today can show through.
        for name in [HTTP_REQUESTS_WEEKLY, DB_ENTRIES_WEEKLY] {
            assert_eq!(
                gauge_value(&exporter, name),
                Some(0),
                "{name} exposed traffic whose window was still in progress"
            );
        }
    }

    /// Precise instruments registered via `new` are unaffected by the export
    /// pipeline: an operator's own reader still sees exact counts.
    #[test]
    fn precise_local_metrics_remain_exact() {
        let exporter = InMemoryMetricExporter::default();
        let reader = PeriodicReader::builder(exporter.clone()).build();
        let provider = SdkMeterProvider::builder().with_reader(reader).build();
        let metrics = MetricsService::new(Some(provider.clone()));

        for _ in 0..3 {
            metrics.record_http_request("/health", "GET", 200);
        }
        provider.force_flush().expect("flush failed");
        assert_eq!(sum_u64(&exporter, HTTP_REQUESTS_TOTAL), 3);
    }

    #[test]
    fn connection_shadows_track_open_and_close() {
        let metrics = MetricsService::new(None);
        assert_eq!((metrics.active_connections(), metrics.active_tunnels()), (0, 0));

        let first = metrics.track_request();
        let _second = metrics.track_request();
        metrics.record_tunnel_open();
        assert_eq!((metrics.active_connections(), metrics.active_tunnels()), (2, 1));

        drop(first);
        metrics.record_tunnel_close();
        assert_eq!((metrics.active_connections(), metrics.active_tunnels()), (1, 0));
    }

    #[test]
    fn weekly_counts_round_trip_through_the_file_format() {
        let mut windows = ExportWindows::default();
        let settled = reporting_week_start(100);
        let active = reporting_week_start(101);
        windows.http_requests.add(settled);
        windows.http_requests.add(active);
        windows.db_entries.add(settled);
        windows.db_entries.add(settled);

        let text = windows.encode();
        assert!(text.starts_with(WEEKLY_COUNTS_HEADER), "{text}");
        let reloaded = ExportWindows::decode(&text).expect("valid encoding");
        assert_eq!(reloaded.http_requests.weeks, windows.http_requests.weeks);
        assert_eq!(reloaded.db_entries.weeks, windows.db_entries.weeks);
        assert!(reloaded.http_requests_started.weeks.is_empty());
        assert!(reloaded.tunnel_sheds.weeks.is_empty());
        assert_eq!(reloaded.db_entries.settled_window_count(active), 2);
    }

    #[test]
    fn weekly_counts_reject_unreadable_files() {
        assert!(ExportWindows::decode("").is_err(), "empty file has no header");
        assert!(ExportWindows::decode("weekly_counts v2\n").is_err(), "unknown version");
        let unknown = format!("{WEEKLY_COUNTS_HEADER}\nsomething_else 1=2\n");
        assert!(ExportWindows::decode(&unknown).is_err(), "unknown bucket");
        let malformed = format!("{WEEKLY_COUNTS_HEADER}\ndb_entries 1:2\n");
        assert!(ExportWindows::decode(&malformed).is_err(), "malformed pair");
        let negative = format!("{WEEKLY_COUNTS_HEADER}\ndb_entries 1=-2\n");
        assert!(ExportWindows::decode(&negative).is_err(), "counts are unsigned");
    }

    /// The reason the buckets are on disk: a settled week recorded by one
    /// process is exported by the next one over the same storage directory.
    #[test]
    fn settled_week_survives_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let counts = 15;

        {
            let (exporter, provider) = in_memory_provider();
            let metrics = MetricsService::with_export(&provider).with_persisted_windows(dir.path());
            metrics.seed_settled_week(counts);
            // An export collection is what writes the buckets.
            provider.force_flush().expect("flush failed");
            assert_eq!(gauge_value(&exporter, DB_ENTRIES_WEEKLY), Some(counts));
        }
        assert!(dir.path().join(WEEKLY_COUNTS_FILE).exists(), "buckets were written on export");

        let (exporter, provider) = in_memory_provider();
        let metrics = MetricsService::with_export(&provider).with_persisted_windows(dir.path());
        provider.force_flush().expect("flush failed");
        assert_eq!(gauge_value(&exporter, DB_ENTRIES_WEEKLY), Some(counts));
        assert_eq!(gauge_value(&exporter, HTTP_REQUESTS_WEEKLY), Some(counts));
        drop(metrics);
    }

    /// Orderly shutdown writes the in-progress week too, so a restart within
    /// a week loses nothing recorded before the signal.
    #[test]
    fn flush_windows_writes_the_in_progress_week() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_, provider) = in_memory_provider();
        let metrics = MetricsService::with_export(&provider).with_persisted_windows(dir.path());
        metrics.record_db_entry(PayjoinVersion::Two);
        metrics.flush_windows();

        let reloaded = ExportWindows::load(dir.path());
        let this_week = reporting_week(SystemTime::now().days_since_epoch());
        assert_eq!(reloaded.db_entries.weeks.get(&this_week), Some(&1));
        assert!(!dir.path().read_dir().expect("dir").any(|entry| {
            entry.expect("entry").file_name().to_string_lossy().ends_with(".tmp")
        }));
    }

    /// Requests count themselves under the windows lock, so a write stuck on
    /// a slow disk must not hold it.
    #[test]
    fn pending_write_does_not_block_recording() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_, provider) = in_memory_provider();
        let metrics = MetricsService::with_export(&provider).with_persisted_windows(dir.path());

        // Holding the storage lock parks the writer where a slow write would.
        let storage = metrics.storage.lock().expect("storage lock poisoned");
        let writer = {
            let metrics = metrics.clone();
            std::thread::spawn(move || metrics.flush_windows())
        };
        let (done, recorded) = std::sync::mpsc::channel();
        let recorder = {
            let metrics = metrics.clone();
            std::thread::spawn(move || {
                metrics.record_http_request("/health", "GET", 200);
                done.send(()).expect("send");
            })
        };
        recorded.recv_timeout(Duration::from_secs(5)).expect("recording blocked on the writer");
        drop(storage);
        writer.join().expect("writer");
        recorder.join().expect("recorder");
    }

    #[test]
    fn unreadable_bucket_file_starts_fresh_and_is_replaced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join(WEEKLY_COUNTS_FILE);
        std::fs::write(&file, "not a bucket file").expect("write");

        let (exporter, provider) = in_memory_provider();
        let metrics = MetricsService::with_export(&provider).with_persisted_windows(dir.path());
        provider.force_flush().expect("flush failed");
        assert_eq!(gauge_value(&exporter, HTTP_REQUESTS_WEEKLY), Some(0), "fresh state");

        metrics.record_http_request("/health", "GET", 200);
        metrics.flush_windows();
        let text = std::fs::read_to_string(&file).expect("read");
        assert!(ExportWindows::decode(&text).is_ok(), "the next write replaces the bad file");
    }

    /// Small counts are neither rounded nor withheld: hiding them would keep
    /// only a handful of units from a passive viewer, and a sender who adds
    /// known traffic and subtracts it back out learns the true value anyway.
    #[test]
    fn export_reports_small_settled_week_exactly() {
        let (exporter, provider) = in_memory_provider();
        let metrics = MetricsService::with_export(&provider);
        metrics.seed_settled_week(1);

        provider.force_flush().expect("flush failed");

        assert_eq!(gauge_value(&exporter, HTTP_REQUESTS_WEEKLY), Some(1));
        assert_eq!(gauge_value(&exporter, DB_ENTRIES_WEEKLY), Some(1));
    }
}
