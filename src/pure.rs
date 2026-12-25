//! Pure logic for the Qinglong plugin: address normalization, OpenAPI response
//! parsing, task model, filtering, and sorting.
//! This module does not communicate with Wox, so it can be unit-tested directly
//! on the host machine.

use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

/// Normalized Qinglong panel address derived from the user's setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QinglongAddress {
    /// Panel root URL without a trailing slash, e.g. `http://192.168.1.10:5700`.
    pub base_url: String,
    /// Host (including the port when explicitly specified), used for network
    /// permission approval, e.g. `192.168.1.10:5700`.
    pub host_grant: String,
}

/// Normalize the address entered by the user in settings.
///
/// Accepts a host and port without a scheme (`192.168.1.10:5700`; defaults to
/// http), root URLs with or without a trailing slash, URLs with a reverse-proxy
/// path prefix (`https://example.com/qinglong`), and URLs that mistakenly
/// include a `/open` suffix (removed automatically).
pub fn normalize_address(input: &str) -> Result<QinglongAddress, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("address is empty".to_string());
    }
    if raw.contains('?') || raw.contains('#') {
        return Err("address must not contain a query or fragment".to_string());
    }

    let (scheme, rest) = match raw.split_once("://") {
        Some((scheme, rest)) => {
            let scheme = scheme.to_ascii_lowercase();
            if scheme != "http" && scheme != "https" {
                return Err(format!("unsupported scheme: {scheme}"));
            }
            (scheme, rest)
        }
        None => ("http".to_string(), raw),
    };

    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("address has no host".to_string());
    }
    if authority.contains('@') {
        return Err("address must not contain credentials".to_string());
    }
    if authority.chars().any(char::is_whitespace) {
        return Err("address contains whitespace".to_string());
    }

    // Validate an explicitly specified port (IPv6 literals are bracketed).
    let host_grant = authority.to_ascii_lowercase();
    if let Some(port) = explicit_port(authority) {
        match port.parse::<u32>() {
            Ok(value) if (1..=65535).contains(&value) => {}
            _ => return Err(format!("invalid port: {port}")),
        }
    }

    let mut path = path.trim_end_matches('/').to_string();
    if let Some(stripped) = path.strip_suffix("/open") {
        path = stripped.trim_end_matches('/').to_string();
    }

    Ok(QinglongAddress {
        base_url: format!("{scheme}://{authority}{path}"),
        host_grant,
    })
}

fn explicit_port(authority: &str) -> Option<&str> {
    if let Some(rest) = authority.strip_prefix('[') {
        // [::1] or [::1]:5700
        let end = rest.find(']')?;
        return rest[end + 1..].strip_prefix(':');
    }
    authority.rsplit_once(':').map(|(_, port)| port)
}

/// Percent-encode a query parameter, used to put client_id and client_secret
/// into the token endpoint query string.
pub fn percent_encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Reason an API call failed; categories map one-to-one to explanations shown
/// in the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QlError {
    /// Address, client_id, or client_secret setting is empty.
    NotConfigured,
    /// Invalid Qinglong address setting.
    BadAddress(String),
    /// Authentication failed: wrong client_id/client_secret, or the token was
    /// rejected or lacks the required scope.
    Auth(String),
    /// Wox has not approved access to this host; the request was blocked by the
    /// sandbox.
    PermissionBlocked { host: String, detail: String },
    /// Transport failure (unreachable, timeout, DNS failure, connection refused,
    /// etc.).
    Network(String),
    /// Non-success HTTP status code that is not an authentication failure.
    Http { status: i32, detail: String },
    /// API returned a code other than 200.
    Api { code: i64, message: String },
    /// The application lacks the logs scope required to read historical logs.
    LogsScope(String),
    /// The application lacks permission to read task scripts.
    ScriptsScope(String),
    /// No script content could be read for the task (missing endpoint or no
    /// script file could be resolved).
    ScriptsUnavailable,
    /// Response is not the expected JSON structure.
    Protocol(String),
}

/// Parse Qinglong's standard response envelope `{code, data, message}` and
/// return the `data` part.
fn parse_envelope(body: &str) -> Result<Value, QlError> {
    let root: Value = serde_json::from_str(body)
        .map_err(|err| QlError::Protocol(format!("invalid JSON response: {err}")))?;
    let code = root.get("code").and_then(Value::as_i64).unwrap_or(200);
    if code != 200 {
        let message = root
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if code == 401 || code == 403 {
            return Err(QlError::Auth(message));
        }
        return Err(QlError::Api { code, message });
    }
    Ok(root.get("data").cloned().unwrap_or(Value::Null))
}

/// Parse the token endpoint response and return the token and expiration time
/// (Unix timestamp in seconds).
pub fn parse_token(body: &str) -> Result<(String, i64), QlError> {
    let data = parse_envelope(body)?;
    let token = data
        .get("token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| QlError::Protocol("token response has no token".to_string()))?;
    let expiration = data.get("expiration").and_then(Value::as_i64).unwrap_or(0);
    Ok((token.to_string(), expiration))
}

/// Determine whether the cached token needs a refresh: unknown expiration,
/// already expired, or expiring within five minutes.
pub fn token_needs_refresh(expiration: i64, now_seconds: i64) -> bool {
    expiration <= 0 || expiration - now_seconds < 300
}

/// Additional cron rule stored in Qinglong's `extra_schedules` array.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ExtraSchedule {
    pub schedule: String,
}

/// Qinglong cron task. Field names match the panel API response.
/// `status` values come from the `CrontabStatus` enum in Qinglong's source:
/// 0 running, 1 idle, 2 disabled, 3 queued.
/// `isDisabled` of 1 means the task is disabled (independent of status; a
/// running task is still displayed as running even if disabled, matching the
/// panel frontend logic).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CronTask {
    pub id: i64,
    pub name: String,
    pub command: String,
    pub schedule: String,
    /// Extra schedule rules introduced by newer Qinglong versions. The API
    /// returns `null`, `[]`, or an array of `{schedule}` objects.
    #[serde(deserialize_with = "null_as_empty_vec")]
    pub extra_schedules: Vec<ExtraSchedule>,
    pub status: i64,
    #[serde(rename = "isDisabled")]
    pub is_disabled: i64,
    /// 0 single instance, 1 multiple instances; `null` or missing on older
    /// panels. The panel default is single instance.
    pub allow_multiple_instances: Option<i64>,
    /// Working directory when the script runs; empty or null means auto-detect.
    pub work_dir: Option<String>,
    /// Command run before the task; empty or null when unset.
    pub task_before: Option<String>,
    /// Command run after the task; empty or null when unset.
    pub task_after: Option<String>,
    #[serde(deserialize_with = "null_as_empty_vec")]
    pub labels: Vec<String>,
    /// Time the task last started (Unix timestamp in seconds).
    /// The Qinglong API field is `last_execution_time`; 0 or null when never
    /// run or unknown.
    #[serde(rename = "last_execution_time")]
    pub last_run_at: Option<i64>,
    /// Duration of the last execution (seconds).
    /// The Qinglong API field is `last_running_time`; may be 0 or null while
    /// running or unknown.
    #[serde(rename = "last_running_time")]
    pub last_duration_seconds: Option<i64>,
    /// Next scheduled run time (Unix timestamp in seconds), normalized from
    /// the Qinglong API field `nextRunTime` (milliseconds). `None` when the
    /// task is disabled, never scheduled, or the panel does not provide it.
    #[serde(rename = "nextRunTime", deserialize_with = "deserialize_next_run")]
    pub next_run_at: Option<i64>,
    pub log_path: String,
}

fn null_as_empty_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let value = Option::<Vec<T>>::deserialize(deserializer)?;
    Ok(value.unwrap_or_default())
}

/// Parse Qinglong's `nextRunTime` field. Newer panels return a Unix timestamp
/// in milliseconds for enabled tasks and `null` for disabled tasks; older
/// panels may omit the field entirely. Values that look like seconds are also
/// accepted, and non-positive or non-numeric values become `None`.
fn deserialize_next_run<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    Ok(value
        .as_ref()
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite() && *value > 0.0)
        .map(|value| {
            // Current timestamps are ~1.7e9 seconds or ~1.7e12 milliseconds.
            let seconds = if value >= 100_000_000_000.0 {
                value / 1000.0
            } else {
                value
            };
            seconds as i64
        })
        .filter(|seconds| *seconds > 0))
}

impl CronTask {
    /// Whether the task is currently running.
    pub fn is_running(&self) -> bool {
        self.status == 0
    }

    /// Whether the task is waiting in the queue.
    pub fn is_queued(&self) -> bool {
        self.status == 3
    }

    /// Whether the task is disabled.
    pub fn is_disabled(&self) -> bool {
        self.is_disabled == 1 || self.status == 2
    }

    /// Whether the task is enabled (not disabled).
    pub fn is_enabled(&self) -> bool {
        !self.is_disabled()
    }

    /// Whether the task is neither running nor queued (used by finish
    /// notifications to determine that the task has finished).
    pub fn is_finished(&self) -> bool {
        !self.is_running() && !self.is_queued()
    }

    /// i18n key for the status label. Running takes precedence over disabled,
    /// matching the panel frontend.
    pub fn status_key(&self) -> &'static str {
        if self.is_running() {
            "status_running"
        } else if self.is_queued() {
            "status_queued"
        } else if self.is_disabled() {
            "status_disabled"
        } else {
            "status_idle"
        }
    }

    /// Display name; falls back to the command when the name is empty.
    pub fn display_name(&self) -> &str {
        if self.name.trim().is_empty() {
            self.command.trim()
        } else {
            self.name.trim()
        }
    }

    /// All non-empty schedule rules: the primary `schedule` followed by any
    /// entries in `extra_schedules`.
    pub fn schedules(&self) -> Vec<&str> {
        let mut schedules = Vec::new();
        let primary = self.schedule.trim();
        if !primary.is_empty() {
            schedules.push(primary);
        }
        for extra in &self.extra_schedules {
            let schedule = extra.schedule.trim();
            if !schedule.is_empty() {
                schedules.push(schedule);
            }
        }
        schedules
    }

    /// i18n key for the instance mode label. Only shown for tasks that
    /// explicitly allow multiple instances; the default single-instance mode
    /// is hidden to keep task previews uncluttered.
    pub fn instance_mode_key(&self) -> Option<&'static str> {
        (self.allow_multiple_instances == Some(1)).then_some("preview_instance_mode_multiple")
    }

    /// Next run time to show in the preview. Disabled tasks have no next run
    /// even if a stale value is present; unknown values are hidden.
    pub fn visible_next_run_at(&self) -> Option<i64> {
        if self.is_disabled() {
            return None;
        }
        self.next_run_at.filter(|time| *time > 0)
    }
}

/// Parse the cron list response. `data` may be a task array or nested one level
/// deeper (`data.data`, `data.list`, etc.); both shapes are supported.
pub fn parse_cron_list(body: &str) -> Result<Vec<CronTask>, QlError> {
    let data = parse_envelope(body)?;
    let array = find_task_array(&data)
        .ok_or_else(|| QlError::Protocol("cron list response has no task array".to_string()))?;
    let mut tasks = Vec::with_capacity(array.len());
    for item in array {
        let task: CronTask = serde_json::from_value(item.clone())
            .map_err(|err| QlError::Protocol(format!("unexpected cron shape: {err}")))?;
        tasks.push(task);
    }
    Ok(tasks)
}

fn find_task_array(data: &Value) -> Option<&Vec<Value>> {
    if let Some(array) = data.as_array() {
        return Some(array);
    }
    for key in ["data", "list", "crons", "items", "rows"] {
        if let Some(array) = data.get(key).and_then(Value::as_array) {
            return Some(array);
        }
    }
    None
}

/// Parse the log response. In newer versions `data` is an object and the log
/// text is in `data.data`; in older versions `data` is the log string itself.
/// Both shapes are supported.
pub fn parse_log(body: &str) -> Result<String, QlError> {
    let data = parse_envelope(body)?;
    if let Some(text) = data.as_str() {
        return Ok(text.to_string());
    }
    for key in ["data", "log", "content"] {
        if let Some(text) = data.get(key).and_then(Value::as_str) {
            return Ok(text.to_string());
        }
    }
    Err(QlError::Protocol(
        "log response has no log text".to_string(),
    ))
}

/// A retained log file returned by `GET /open/crons/{id}/logs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFile {
    pub filename: String,
    pub directory: String,
    /// File creation time in milliseconds since the Unix epoch; 0 when unknown.
    pub time_ms: i64,
}

impl LogFile {
    /// Path relative to the panel's log root, used as a stable identifier in
    /// queries and to match entries from the log list.
    pub fn relative_path(&self) -> String {
        let directory = self.directory.trim().trim_matches('/');
        if directory.is_empty() {
            self.filename.clone()
        } else {
            format!("{directory}/{}", self.filename)
        }
    }
}

/// Parse the retained log file list. Entries are sorted newest first; entries
/// missing a filename are rejected as a protocol error.
pub fn parse_log_files(body: &str) -> Result<Vec<LogFile>, QlError> {
    let data = parse_envelope(body)?;
    let array = data
        .as_array()
        .ok_or_else(|| QlError::Protocol("log list response is not an array".to_string()))?;
    let mut files = Vec::with_capacity(array.len());
    for item in array {
        let filename = item
            .get("filename")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|filename| !filename.is_empty())
            .ok_or_else(|| QlError::Protocol("log file entry has no filename".to_string()))?;
        let directory = item
            .get("directory")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_string();
        let time_ms = item
            .get("time")
            .and_then(Value::as_f64)
            .map(|time| time as i64)
            .unwrap_or(0);
        files.push(LogFile {
            filename: filename.to_string(),
            directory,
            time_ms,
        });
    }
    files.sort_by_key(|file| std::cmp::Reverse(file.time_ms));
    let mut seen = std::collections::HashSet::new();
    files.retain(|file| seen.insert(file.relative_path()));
    Ok(files)
}

/// Find a log file in the list by its relative path. A bare filename is also
/// accepted when it uniquely identifies an entry.
pub fn find_log_file<'a>(files: &'a [LogFile], selector: &str) -> Option<&'a LogFile> {
    let selector = selector.trim().trim_matches('/');
    if selector.is_empty() {
        return None;
    }
    if let Some(file) = files.iter().find(|file| file.relative_path() == selector) {
        return Some(file);
    }
    if !selector.contains('/') {
        return files.iter().find(|file| file.filename == selector);
    }
    None
}

/// Human-readable time label derived from a Qinglong log filename such as
/// `2026-12-19-21-32-47-015.log`. Falls back to the filename itself when the
/// timestamp prefix cannot be parsed, avoiding timezone conversion issues.
pub fn log_time_label(filename: &str) -> String {
    let bytes = filename.as_bytes();
    let looks_like_timestamp = bytes.len() >= 19
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'-'
        && bytes[13] == b'-'
        && bytes[16] == b'-'
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&index| bytes[index].is_ascii_digit());
    if !looks_like_timestamp || !filename.is_char_boundary(19) {
        return filename.to_string();
    }
    format!(
        "{} {}:{}:{}",
        &filename[0..10],
        &filename[11..13],
        &filename[14..16],
        &filename[17..19],
    )
}

/// Keyword filter: case-insensitive substring match against name, command,
/// labels, and all schedule rules.
pub fn matches_keyword(task: &CronTask, keyword: &str) -> bool {
    let keyword = keyword.trim().to_ascii_lowercase();
    if keyword.is_empty() {
        return true;
    }
    let haystacks = [
        task.name.to_ascii_lowercase(),
        task.command.to_ascii_lowercase(),
    ];
    if haystacks.iter().any(|text| text.contains(&keyword)) {
        return true;
    }
    if task
        .schedules()
        .iter()
        .any(|schedule| schedule.to_ascii_lowercase().contains(&keyword))
    {
        return true;
    }
    task.labels
        .iter()
        .any(|label| label.to_ascii_lowercase().contains(&keyword))
}

/// Sort order: running tasks first, then queued tasks; within each group sort
/// by last-run time descending; never-run tasks come last, and ties keep the
/// panel's original order (stable sort).
pub fn sort_tasks(tasks: &mut [CronTask]) {
    fn rank(task: &CronTask) -> u8 {
        if task.is_running() {
            0
        } else if task.is_queued() {
            1
        } else {
            2
        }
    }
    fn last_run(task: &CronTask) -> i64 {
        task.last_run_at.unwrap_or(0).max(0)
    }
    tasks.sort_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then_with(|| last_run(b).cmp(&last_run(a)))
    });
}

/// Take the tail of the log: keep at most the last `max_lines` lines and at
/// most `max_bytes` bytes, prefixing an ellipsis line when truncated.
pub fn tail_lines(text: &str, max_lines: usize, max_bytes: usize) -> String {
    let mut lines: Vec<&str> = text.lines().collect();
    let mut truncated = false;
    if lines.len() > max_lines {
        lines = lines.split_off(lines.len() - max_lines);
        truncated = true;
    }
    let mut joined = lines.join("\n");
    if joined.len() > max_bytes {
        let mut start = joined.len() - max_bytes;
        while start < joined.len() && !joined.is_char_boundary(start) {
            start += 1;
        }
        joined = joined[start..].to_string();
        // A byte-level cut may land in the middle of a line; drop the partial
        // first line.
        if let Some(index) = joined.find('\n') {
            joined = joined[index + 1..].to_string();
        }
        truncated = true;
    }
    if truncated && !joined.is_empty() {
        format!("…\n{joined}")
    } else {
        joined
    }
}

/// Relative description of the last run time, returning the i18n key and the
/// number to substitute. Relative time avoids timezone issues: the API only
/// provides Unix timestamps and the sandbox cannot access the user's timezone,
/// so direct formatting would be off by several hours.
pub fn last_run_parts(now_seconds: i64, last_run_at: i64) -> (&'static str, i64) {
    if last_run_at <= 0 {
        return ("last_run_never", 0);
    }
    // A slight clock skew can put the timestamp in the future; treat it as
    // just run.
    let elapsed = (now_seconds - last_run_at).max(0);
    if elapsed < 60 {
        ("last_run_just_now", 0)
    } else if elapsed < 3600 {
        ("last_run_minutes", elapsed / 60)
    } else if elapsed < 86_400 {
        ("last_run_hours", elapsed / 3600)
    } else {
        ("last_run_days", elapsed / 86_400)
    }
}

/// Relative description of the next scheduled run, returning the i18n key and
/// the number to substitute. Relative time avoids timezone issues, matching
/// `last_run_parts`.
pub fn next_run_parts(now_seconds: i64, next_run_at: i64) -> (&'static str, i64) {
    let remaining = next_run_at - now_seconds;
    if remaining < 60 {
        return ("next_run_soon", 0);
    }
    if remaining < 3600 {
        // Round up so the label never shows "0 minutes".
        return ("next_run_minutes", (remaining + 59) / 60);
    }
    if remaining < 86_400 {
        return ("next_run_hours", remaining / 3600);
    }
    ("next_run_days", remaining / 86_400)
}

/// Parse the timezone offset setting (hours from UTC) into minutes.
///
/// Accepts integers and decimals with an optional sign and optional `UTC`/`GMT`
/// prefix, e.g. `8`, `+8`, `-5`, `5.5`, `UTC+8`. Empty or invalid values fall
/// back to 0 (UTC); values outside UTC-12..UTC+14 are clamped.
pub fn parse_timezone_offset(value: &str) -> i32 {
    let trimmed = value.trim();
    let trimmed = trimmed
        .strip_prefix("UTC")
        .or_else(|| trimmed.strip_prefix("utc"))
        .or_else(|| trimmed.strip_prefix("GMT"))
        .or_else(|| trimmed.strip_prefix("gmt"))
        .map(str::trim)
        .unwrap_or(trimmed);
    let Ok(hours) = trimmed.parse::<f64>() else {
        return 0;
    };
    if !hours.is_finite() {
        return 0;
    }
    let minutes = (hours * 60.0).round();
    if minutes < -12.0 * 60.0 {
        return -12 * 60;
    }
    if minutes > 14.0 * 60.0 {
        return 14 * 60;
    }
    minutes as i32
}

/// Format a Unix timestamp (seconds) in a fixed timezone offset as
/// `YYYY-MM-DD HH:MM:SS`. The offset is in minutes east of UTC.
pub fn format_absolute_time(timestamp_seconds: i64, offset_minutes: i32) -> String {
    let local_seconds = timestamp_seconds + offset_minutes as i64 * 60;
    let days = local_seconds.div_euclid(86_400);
    let seconds_of_day = local_seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

/// Convert days since 1970-01-01 to a proleptic Gregorian calendar date,
/// using Howard Hinnant's civil_from_days algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

/// Whether a watched task has exceeded the watch timeout (two hours); after
/// that, give up notification and clean it up.
pub fn watch_expired(started_at: i64, now_seconds: i64) -> bool {
    now_seconds - started_at > 2 * 3600
}

/// Parse a boolean setting value, falling back to the default when empty.
pub fn parse_bool_setting(value: &str, default: bool) -> bool {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => true,
        "false" | "0" | "no" | "off" => false,
        _ => default,
    }
}

/// Action triggered by pressing Enter on a task row when the task is idle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultTaskAction {
    ViewLog,
    Run,
    ViewScript,
    OpenPanel,
}

/// Parse the `default_action` setting. Empty or unrecognized values fall back
/// to `ViewLog`.
pub fn parse_default_task_action(value: &str) -> DefaultTaskAction {
    match value.trim().to_ascii_lowercase().as_str() {
        "view_log" => DefaultTaskAction::ViewLog,
        "run" => DefaultTaskAction::Run,
        "view_script" => DefaultTaskAction::ViewScript,
        "open_panel" => DefaultTaskAction::OpenPanel,
        _ => DefaultTaskAction::ViewLog,
    }
}

/// What a query asks the plugin to do. Built from Wox's declared command and
/// arguments, with a plain-text fallback for older hosts and internal links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryIntent {
    Help,
    ListAll,
    Running,
    Enabled,
    Disabled,
    LogList(i64),
    LogDetail(i64, String),
    InvalidLog,
    Search(String),
}

/// Resolve `query.command` and `query.search` into a query intent.
///
/// Wox splits declared commands out of the query. When the command is absent
/// (older hosts, attention links, or plain `ChangeQuery` text), the same
/// keywords are recognized from the search text so existing usage keeps working.
pub fn resolve_query(command: &str, search: &str) -> QueryIntent {
    let command = command.trim();
    let search = search.trim();

    if command.is_empty() {
        if search.is_empty() {
            return QueryIntent::ListAll;
        }
        let lower = search.to_ascii_lowercase();
        match lower.as_str() {
            "running" => return QueryIntent::Running,
            "enabled" => return QueryIntent::Enabled,
            "disabled" => return QueryIntent::Disabled,
            "help" => return QueryIntent::Help,
            _ => {}
        }
        if let Some(argument) = legacy_log_argument(search) {
            return parse_log_argument(argument);
        }
        return QueryIntent::Search(search.to_string());
    }

    match command.to_ascii_lowercase().as_str() {
        "running" => QueryIntent::Running,
        "enabled" => QueryIntent::Enabled,
        "disabled" => QueryIntent::Disabled,
        "help" => QueryIntent::Help,
        "log" => parse_log_argument(search),
        _ => {
            if search.is_empty() {
                QueryIntent::Search(command.to_string())
            } else {
                QueryIntent::Search(format!("{command} {search}"))
            }
        }
    }
}

fn parse_log_argument(argument: &str) -> QueryIntent {
    let mut parts = argument.trim().splitn(2, char::is_whitespace);
    let Some(id_part) = parts.next() else {
        return QueryIntent::InvalidLog;
    };
    match id_part.parse::<i64>() {
        Ok(task_id) => {
            let selector = parts.next().unwrap_or_default().trim();
            if selector.is_empty() {
                QueryIntent::LogList(task_id)
            } else {
                QueryIntent::LogDetail(task_id, selector.to_string())
            }
        }
        Err(_) => QueryIntent::InvalidLog,
    }
}

fn legacy_log_argument(text: &str) -> Option<&str> {
    let mut parts = text.splitn(2, char::is_whitespace);
    let head = parts.next()?;
    if head.eq_ignore_ascii_case("log") {
        Some(parts.next().unwrap_or("").trim())
    } else {
        None
    }
}

// ---- Task script content ----

/// Maximum bytes and lines rendered in a content viewer window. The full
/// fetched content is kept separately so the copy action is not truncated.
pub const VIEWER_DISPLAY_MAX_BYTES: usize = 256 * 1024;
pub const VIEWER_DISPLAY_MAX_LINES: usize = 5000;

/// Script location in the format expected by Qinglong's script detail API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskScriptFile {
    /// Directory relative to the Qinglong scripts root, e.g. `.` or
    /// `./tasks/demo`.
    pub path: String,
    pub file: String,
}

/// Split a task command into shell-like words, honoring simple single/double
/// quotes and backslash escapes. This is only used to identify the `task`
/// wrapper and the script path; it does not execute anything.
fn split_command_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        match quote {
            Some(active) => {
                if ch == active {
                    quote = None;
                } else if active == '"' && ch == '\\' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                } else {
                    current.push(ch);
                }
            }
            None => match ch {
                '\'' | '"' => quote = Some(ch),
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                ch if ch.is_whitespace() => {
                    if !current.is_empty() {
                        words.push(std::mem::take(&mut current));
                    }
                }
                _ => current.push(ch),
            },
        }
    }
    if !current.is_empty() || quote.is_some() {
        words.push(current);
    }
    words
}

const SCRIPTS_ROOT: &str = "/ql/scripts";

/// Normalize a path relative to the scripts root. Parent traversal above the
/// scripts root is rejected.
fn normalize_relative_path(raw: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    let normalized = raw.replace('\\', "/");
    for segment in normalized.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(segment),
        }
    }
    Some(parts.join("/"))
}

fn scripts_relative_dir(raw: &str) -> Option<String> {
    let raw = raw.trim().replace('\\', "/");
    if raw.is_empty() || raw == "." || raw == SCRIPTS_ROOT || raw == "/ql/scripts/" {
        return Some(String::new());
    }
    if raw.starts_with('/') {
        return normalize_relative_path(raw.strip_prefix("/ql/scripts/")?);
    }
    normalize_relative_path(raw.trim_start_matches("./"))
}

fn combine_directory(base_rel: &str, target: &str) -> Option<String> {
    let target = target.trim().replace('\\', "/");
    if target.is_empty() || target == "." {
        return Some(base_rel.to_string());
    }
    if target.starts_with('/') {
        let rest = target.strip_prefix(SCRIPTS_ROOT)?;
        if !(rest.is_empty() || rest.starts_with('/')) {
            return None;
        }
        return normalize_relative_path(rest);
    }
    if let Some(raw_only) = normalize_relative_path(&target) {
        if base_rel.is_empty()
            || raw_only == base_rel
            || raw_only.starts_with(&format!("{base_rel}/"))
        {
            return Some(raw_only);
        }
    }
    normalize_relative_path(&format!("{base_rel}/{target}"))
}

fn combine_script_path(base_rel: &str, raw_path: &str) -> Option<String> {
    let raw_path = raw_path.trim();
    if raw_path.is_empty() || raw_path.starts_with('-') {
        return None;
    }
    let normalized = raw_path.replace('\\', "/");
    if normalized.starts_with('/') {
        let rest = normalized.strip_prefix("/ql/scripts/")?;
        let rel = normalize_relative_path(rest)?;
        return (!rel.is_empty()).then_some(rel);
    }
    if let Some(raw_only) = normalize_relative_path(&normalized) {
        if !raw_only.is_empty()
            && (base_rel.is_empty()
                || raw_only == base_rel
                || raw_only.starts_with(&format!("{base_rel}/")))
        {
            return Some(raw_only);
        }
    }
    let combined = if base_rel.is_empty() {
        normalized
    } else {
        format!("{base_rel}/{normalized}")
    };
    let rel = normalize_relative_path(&combined)?;
    (!rel.is_empty()).then_some(rel)
}

const SCRIPT_EXTENSIONS: &[&str] = &[
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".bash", ".zsh", ".ps1", ".bat",
    ".cmd", ".rb", ".php", ".pl", ".lua", ".go",
];

fn is_control_operator(token: &str) -> bool {
    matches!(token, "&&" | "||" | ";" | "|")
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn looks_like_script_path(token: &str) -> bool {
    if token.is_empty() || token.starts_with('-') {
        return false;
    }
    let path = token.trim_matches(|ch| ch == '\'' || ch == '"');
    if path.is_empty() || path.ends_with('/') {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if SCRIPT_EXTENSIONS
        .iter()
        .any(|extension| lower.ends_with(extension))
    {
        return true;
    }
    path.contains('/') && path != "/"
}

fn interpreter_kind(command: &str) -> Option<&'static str> {
    let lower = command.to_ascii_lowercase();
    match lower.as_str() {
        "node" | "nodejs" | "ts-node" | "tsx" => Some("node"),
        "python" | "python3" | "py" => Some("python"),
        "bash" | "sh" | "zsh" | "dash" => Some("shell"),
        "ruby" | "perl" | "php" | "lua" => Some("script"),
        _ => None,
    }
}

fn is_inline_code_flag(kind: &str, token: &str) -> bool {
    match kind {
        "node" => matches!(token, "-e" | "--eval" | "-p" | "--print"),
        "python" => matches!(token, "-c" | "-m"),
        "shell" => token == "-c",
        "script" => matches!(token, "-e" | "-r"),
        _ => false,
    }
}

/// Extract the script path argument from one shell command segment.
fn extract_script_argument(words: &[String]) -> Option<&str> {
    let mut index = 0;
    while index < words.len() {
        let token = &words[index];
        if token == "env" || is_env_assignment(token) {
            index += 1;
        } else {
            break;
        }
    }
    let command = &words[index..];
    let name = command.first()?;
    let lower = name.to_ascii_lowercase();
    if lower == "task" {
        return command.get(1).map(String::as_str);
    }
    if lower == "ql"
        && command
            .get(1)
            .is_some_and(|word| word.eq_ignore_ascii_case("script"))
    {
        return command.get(2).map(String::as_str);
    }
    if lower == "source" || name == "." {
        return command.get(1).map(String::as_str);
    }
    if let Some(kind) = interpreter_kind(&lower) {
        for token in &command[1..] {
            if token.starts_with('-') {
                if is_inline_code_flag(kind, token) {
                    return None;
                }
                continue;
            }
            return Some(token.as_str());
        }
        return None;
    }
    if looks_like_script_path(name) {
        return Some(name.as_str());
    }
    None
}

/// Resolve a Qinglong task command and working directory to the relative path
/// and file name expected by Qinglong's `/api/scripts/detail` endpoint.
pub fn resolve_task_script_file(task: &CronTask) -> Option<TaskScriptFile> {
    let words = split_command_words(task.command.trim());
    if words.is_empty() {
        return None;
    }
    let mut base_rel = scripts_relative_dir(task.work_dir.as_deref().unwrap_or(""))?;
    let mut resolved = None;

    let mut start = 0;
    while start < words.len() {
        while start < words.len() && is_control_operator(&words[start]) {
            start += 1;
        }
        if start >= words.len() {
            break;
        }
        let end = words[start..]
            .iter()
            .position(|word| is_control_operator(word))
            .map(|offset| start + offset)
            .unwrap_or(words.len());
        let segment = &words[start..end];

        let mut index = 0;
        while index < segment.len() {
            let token = &segment[index];
            if token == "env" || is_env_assignment(token) {
                index += 1;
            } else {
                break;
            }
        }
        if segment
            .get(index)
            .is_some_and(|word| word.eq_ignore_ascii_case("cd"))
        {
            if let Some(target) = segment.get(index + 1) {
                base_rel = combine_directory(&base_rel, target)?;
            }
        } else if let Some(raw_path) = extract_script_argument(segment) {
            if let Some(rel) = combine_script_path(&base_rel, raw_path) {
                resolved = Some(rel);
            }
        }
        start = end + 1;
    }

    let rel = resolved?;
    let (parent, file) = rel.rsplit_once('/').unwrap_or(("", rel.as_str()));
    if file.is_empty() || file == "." || file == ".." {
        return None;
    }
    Some(TaskScriptFile {
        path: if parent.is_empty() {
            ".".to_string()
        } else {
            format!("./{parent}")
        },
        file: file.to_string(),
    })
}

fn extract_script_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Object(map) => {
            for key in ["content", "script", "data", "text", "code"] {
                if let Some(text) = map.get(key).and_then(extract_script_text) {
                    return Some(text);
                }
            }
            None
        }
        _ => None,
    }
}

/// Build the Qinglong panel request path for a script detail lookup.
pub fn script_detail_request_path(file: &TaskScriptFile, timestamp_ms: i64) -> String {
    format!(
        "/open/scripts/detail?t={}&file={}&path={}",
        timestamp_ms,
        percent_encode_query(&file.file),
        percent_encode_query(&file.path),
    )
}

/// Parse a script-content response. Supports plain string data and common
/// object shapes such as `data.content`, `data.script`, `data.data`, or
/// `data.code`.
pub fn parse_task_script(body: &str) -> Result<String, QlError> {
    let data = parse_envelope(body)?;
    extract_script_text(&data)
        .ok_or_else(|| QlError::Protocol("script response has no script text".to_string()))
}

/// Result of clamping viewer content for display in the popup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClampedText {
    pub text: String,
    pub truncated: bool,
}

/// Keep the beginning of content within the popup's byte and line budgets.
/// The cut always lands on a UTF-8 character boundary.
pub fn clamp_text_for_display(content: &str) -> ClampedText {
    let mut byte_end = content.len().min(VIEWER_DISPLAY_MAX_BYTES);
    while byte_end > 0 && !content.is_char_boundary(byte_end) {
        byte_end -= 1;
    }
    let prefix = &content[..byte_end];
    let mut cut = byte_end;
    let mut newline_count = 0;
    for (index, ch) in prefix.char_indices() {
        if ch == '\n' {
            newline_count += 1;
            if newline_count == VIEWER_DISPLAY_MAX_LINES {
                cut = index + 1;
                break;
            }
        }
    }
    ClampedText {
        text: content[..cut].to_string(),
        truncated: cut < content.len(),
    }
}

/// Localized labels used by a content viewer window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextViewerLabels {
    pub loading: String,
    pub empty: String,
    pub truncated: String,
    pub copy: String,
    pub refresh: Option<String>,
    pub open_panel: String,
    pub retry: String,
}

/// State rendered in the body of a content viewer window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextViewerState {
    Loading,
    Loaded {
        display_text: String,
        truncated: bool,
    },
    Error(String),
}

/// Everything needed to build the WoxView document for a content viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextViewerModel {
    pub title: String,
    pub subtitle: String,
    pub status: String,
    pub details: Vec<(String, String)>,
    pub labels: TextViewerLabels,
    pub state: TextViewerState,
}

fn markdown_code_block(content: &str) -> String {
    let mut longest_run = 0;
    let mut current_run = 0;
    for ch in content.chars() {
        if ch == '`' {
            current_run += 1;
            longest_run = longest_run.max(current_run);
        } else {
            current_run = 0;
        }
    }
    let fence = "`".repeat((longest_run + 1).max(3));
    let body = content.trim_end_matches(['\r', '\n']);
    format!("{fence}\n{body}\n{fence}")
}

fn viewer_button(key: &str, label: &str, handler: &str, variant: Option<&str>) -> Value {
    let mut props = serde_json::Map::new();
    props.insert("label".into(), Value::String(label.to_string()));
    props.insert("onPress".into(), serde_json::json!({"$handler": handler}));
    if let Some(variant) = variant {
        props.insert("variant".into(), Value::String(variant.to_string()));
    }
    serde_json::json!({
        "type": "button",
        "key": key,
        "props": Value::Object(props)
    })
}

/// Build a WoxView version-1 document for a read-only content viewer window.
pub fn build_text_viewer_document(model: &TextViewerModel) -> String {
    let labels = &model.labels;
    let mut children = vec![serde_json::json!({
        "type": "row",
        "key": "header",
        "props": {"style": {"gap": 12, "alignItems": "center"}},
        "children": [
            {
                "type": "column",
                "key": "title_column",
                "props": {"style": {"flex": 1, "gap": 2}},
                "children": [
                    {
                        "type": "text",
                        "key": "task_title",
                        "props": {
                            "text": model.title,
                            "selectable": true,
                            "style": {"fontSize": "$fontTitle", "fontWeight": "bold"}
                        }
                    },
                    {
                        "type": "text",
                        "key": "task_subtitle",
                        "props": {
                            "text": model.subtitle,
                            "selectable": true,
                            "style": {"color": "$textSecondary"}
                        }
                    }
                ]
            },
            {
                "type": "tag",
                "key": "task_status",
                "props": {"text": model.status}
            }
        ]
    })];

    if !model.details.is_empty() {
        let detail_nodes = model
            .details
            .iter()
            .map(|(label, value)| {
                serde_json::json!({
                    "type": "text",
                    "props": {
                        "text": format!("{label}: {value}"),
                        "selectable": true,
                        "style": {"color": "$textSecondary"}
                    }
                })
            })
            .collect::<Vec<_>>();
        children.push(serde_json::json!({
            "type": "column",
            "key": "task_details",
            "props": {"style": {"gap": 4}},
            "children": detail_nodes
        }));
    }

    let mut toolbar = Vec::new();
    match &model.state {
        TextViewerState::Loaded { display_text, .. } if !display_text.trim().is_empty() => {
            toolbar.push(viewer_button(
                "copy_content",
                &labels.copy,
                "copy_content",
                Some("primary"),
            ));
            if let Some(refresh) = labels.refresh.as_deref().filter(|label| !label.is_empty()) {
                toolbar.push(viewer_button(
                    "refresh_content",
                    refresh,
                    "refresh_content",
                    Some("outline"),
                ));
            }
        }
        TextViewerState::Error(_) => {
            toolbar.push(viewer_button(
                "retry_load",
                &labels.retry,
                "retry_load",
                Some("primary"),
            ));
        }
        _ => {}
    }
    toolbar.push(viewer_button(
        "open_panel",
        &labels.open_panel,
        "open_panel",
        Some("outline"),
    ));
    children.push(serde_json::json!({
        "type": "row",
        "key": "toolbar",
        "props": {"wrap": true, "style": {"gap": 8, "alignItems": "center"}},
        "children": toolbar
    }));
    children.push(serde_json::json!({"type": "divider", "key": "toolbar_divider"}));

    match &model.state {
        TextViewerState::Loading => {
            children.push(serde_json::json!({
                "type": "text",
                "key": "viewer_loading",
                "props": {
                    "text": labels.loading,
                    "selectable": false,
                    "style": {"color": "$textSecondary"}
                }
            }));
        }
        TextViewerState::Loaded {
            display_text,
            truncated,
        } => {
            if display_text.trim().is_empty() {
                children.push(serde_json::json!({
                    "type": "text",
                    "key": "viewer_empty",
                    "props": {
                        "text": labels.empty,
                        "selectable": false,
                        "style": {"color": "$textSecondary"}
                    }
                }));
            } else {
                children.push(serde_json::json!({
                    "type": "scroll",
                    "key": "viewer_scroll",
                    "props": {"style": {"flex": 1, "gap": 12}},
                    "children": [
                        {
                            "type": "markdown",
                            "key": "viewer_markdown",
                            "props": {"content": markdown_code_block(display_text)}
                        }
                    ]
                }));
                if *truncated {
                    children.push(serde_json::json!({
                        "type": "text",
                        "key": "viewer_truncated",
                        "props": {
                            "text": labels.truncated,
                            "selectable": true,
                            "style": {"color": "$warning"}
                        }
                    }));
                }
            }
        }
        TextViewerState::Error(message) => {
            children.push(serde_json::json!({
                "type": "text",
                "key": "viewer_error",
                "props": {
                    "text": message,
                    "selectable": true,
                    "style": {"color": "$warning"}
                }
            }));
        }
    }

    serde_json::json!({
        "version": 1,
        "root": {
            "type": "column",
            "key": "viewer_root",
            "props": {
                "style": {
                    "flex": 1,
                    "padding": 16,
                    "gap": 12,
                    "alignItems": "stretch"
                }
            },
            "children": children
        }
    })
    .to_string()
}

// ---- Homepage widget: task-list ----

/// Widget declaration id for the running/upcoming task list card.
pub const WIDGET_TASK_LIST: &str = "task-list";
/// Widget declaration id for the task status summary card.
pub const WIDGET_TASK_SUMMARY: &str = "task-summary";
/// Upper bound of items Wox renders for one snapshot.
pub const WIDGET_MAX_ITEMS: usize = 12;
/// Default number of tasks shown by the list card.
pub const WIDGET_DEFAULT_LIMIT: usize = 3;

const WIDGET_SETTING_LIMIT: &str = "limit";

/// Parse the list card limit, defaulting to 3 and clamping to 1..=12.
pub fn parse_widget_limit(value: &str) -> usize {
    value
        .trim()
        .parse::<usize>()
        .unwrap_or(WIDGET_DEFAULT_LIMIT)
        .clamp(1, WIDGET_MAX_ITEMS)
}

/// Parse the list card instance settings supplied by Wox into the item limit.
pub fn parse_widget_list_settings(settings: &HashMap<String, String>) -> usize {
    settings
        .get(WIDGET_SETTING_LIMIT)
        .map(|value| parse_widget_limit(value))
        .unwrap_or(WIDGET_DEFAULT_LIMIT)
}

/// Encode a task widget action id such as `run/42` or `log/42`.
pub fn encode_task_widget_action(kind: &str, task_id: i64) -> String {
    format!("{kind}/{task_id}")
}

/// Make `primary_id` the first widget item action, removing any duplicate.
/// Wox uses the first `ActionIds` entry as the item's default action.
pub fn prioritize_widget_action(action_ids: &mut Vec<String>, primary_id: &str) {
    action_ids.retain(|id| id.as_str() != primary_id);
    action_ids.insert(0, primary_id.to_string());
}

/// A widget action decoded from its stable snapshot action id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WidgetActionId {
    Run(i64),
    Stop(i64),
    Log(i64),
    Script(i64),
    OpenPanel,
    OpenQuery,
    ApproveNetwork,
}

/// Parse a widget action id. Unknown or malformed ids return `None`.
pub fn parse_widget_action_id(raw: &str) -> Option<WidgetActionId> {
    let raw = raw.trim();
    match raw {
        "open-panel" => return Some(WidgetActionId::OpenPanel),
        "open-query" => return Some(WidgetActionId::OpenQuery),
        "approve-network" => return Some(WidgetActionId::ApproveNetwork),
        _ => {}
    }
    let (kind, rest) = raw.split_once('/')?;
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    let task_id = rest.parse::<i64>().ok().filter(|id| *id > 0)?;
    match kind {
        "run" => Some(WidgetActionId::Run(task_id)),
        "stop" => Some(WidgetActionId::Stop(task_id)),
        "log" => Some(WidgetActionId::Log(task_id)),
        "script" => Some(WidgetActionId::Script(task_id)),
        _ => None,
    }
}

fn homepage_rank(task: &CronTask) -> u8 {
    if task.is_running() {
        0
    } else if task.is_queued() {
        1
    } else {
        2
    }
}

fn last_run_at(task: &CronTask) -> i64 {
    task.last_run_at.unwrap_or(0).max(0)
}

/// Mutually exclusive task counts shown by the stats card. The buckets follow
/// the same status precedence as `CronTask::status_key()` (running, then
/// queued, then disabled), so the four counts add up to the total task count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TaskCounts {
    pub running: usize,
    pub queued: usize,
    pub idle: usize,
    pub disabled: usize,
}

/// Count tasks per homepage summary bucket.
pub fn summarize_tasks(tasks: &[CronTask]) -> TaskCounts {
    let mut counts = TaskCounts::default();
    for task in tasks {
        if task.is_running() {
            counts.running += 1;
        } else if task.is_queued() {
            counts.queued += 1;
        } else if task.is_disabled() {
            counts.disabled += 1;
        } else {
            counts.idle += 1;
        }
    }
    counts
}

/// Select the tasks shown on the homepage list: running tasks first, then
/// queued tasks (both by last-run time descending), then enabled tasks ordered
/// by their next run time ascending. Disabled tasks and tasks without a next
/// run time never appear. At most `limit` (clamped to 1..=12) tasks are returned.
pub fn select_homepage_tasks(tasks: &[CronTask], limit: usize) -> Vec<CronTask> {
    let mut selected: Vec<CronTask> = tasks
        .iter()
        .filter(|task| {
            task.is_running()
                || task.is_queued()
                || (task.is_enabled() && task.visible_next_run_at().is_some())
        })
        .cloned()
        .collect();
    selected.sort_by(|a, b| {
        let rank_order = homepage_rank(a).cmp(&homepage_rank(b));
        if rank_order != std::cmp::Ordering::Equal {
            return rank_order;
        }
        if homepage_rank(a) == 2 {
            let next_a = a.visible_next_run_at().unwrap_or(i64::MAX);
            let next_b = b.visible_next_run_at().unwrap_or(i64::MAX);
            next_a.cmp(&next_b).then_with(|| a.id.cmp(&b.id))
        } else {
            last_run_at(b)
                .cmp(&last_run_at(a))
                .then_with(|| a.id.cmp(&b.id))
        }
    });
    selected.truncate(limit.clamp(1, WIDGET_MAX_ITEMS));
    selected
}

#[cfg(test)]
mod tests {
    use super::*;

    fn widget_task(
        id: i64,
        name: &str,
        status: i64,
        is_disabled: i64,
        last_run_at: Option<i64>,
        next_run_at: Option<i64>,
    ) -> CronTask {
        CronTask {
            id,
            name: name.to_string(),
            command: format!("task-{id}.py"),
            schedule: "0 * * * *".to_string(),
            status,
            is_disabled,
            last_run_at,
            next_run_at,
            ..Default::default()
        }
    }

    #[test]
    fn widget_primary_action_moves_to_front_without_duplicates() {
        let mut ids = vec!["run/42".to_string(), "log/42".to_string()];
        prioritize_widget_action(&mut ids, "log/42");
        assert_eq!(ids, vec!["log/42", "run/42"]);

        prioritize_widget_action(&mut ids, "log/42");
        assert_eq!(ids, vec!["log/42", "run/42"]);

        let mut ids = vec!["run/42".to_string(), "log/42".to_string()];
        prioritize_widget_action(&mut ids, "script/42");
        assert_eq!(ids, vec!["script/42", "run/42", "log/42"]);

        let mut busy_ids = vec!["log/7".to_string(), "stop/7".to_string()];
        prioritize_widget_action(&mut busy_ids, "log/7");
        assert_eq!(busy_ids, vec!["log/7", "stop/7"]);
    }

    #[test]
    fn widget_limit_defaults_to_three_and_clamps() {
        assert_eq!(parse_widget_limit(""), WIDGET_DEFAULT_LIMIT);
        assert_eq!(parse_widget_limit("abc"), WIDGET_DEFAULT_LIMIT);
        assert_eq!(parse_widget_limit("-2"), WIDGET_DEFAULT_LIMIT);
        assert_eq!(WIDGET_DEFAULT_LIMIT, 3);
        assert_eq!(parse_widget_limit("0"), 1);
        assert_eq!(parse_widget_limit("5"), 5);
        assert_eq!(parse_widget_limit("12"), 12);
        assert_eq!(parse_widget_limit("99"), WIDGET_MAX_ITEMS);
    }

    #[test]
    fn widget_list_settings_limit_uses_default_when_missing() {
        let mut settings = HashMap::new();
        assert_eq!(parse_widget_list_settings(&settings), 3);
        settings.insert("limit".to_string(), "7".to_string());
        assert_eq!(parse_widget_list_settings(&settings), 7);
        settings.insert("limit".to_string(), "nope".to_string());
        assert_eq!(parse_widget_list_settings(&settings), 3);
        let empty: HashMap<String, String> = HashMap::new();
        assert_eq!(parse_widget_list_settings(&empty), 3);
    }

    #[test]
    fn widget_action_ids_round_trip() {
        assert_eq!(
            parse_widget_action_id(&encode_task_widget_action("run", 42)),
            Some(WidgetActionId::Run(42))
        );
        assert_eq!(
            parse_widget_action_id(&encode_task_widget_action("stop", 7)),
            Some(WidgetActionId::Stop(7))
        );
        assert_eq!(
            parse_widget_action_id(&encode_task_widget_action("log", 3)),
            Some(WidgetActionId::Log(3))
        );
        assert_eq!(
            parse_widget_action_id(&encode_task_widget_action("script", 9)),
            Some(WidgetActionId::Script(9))
        );
        assert_eq!(
            parse_widget_action_id("open-panel"),
            Some(WidgetActionId::OpenPanel)
        );
        assert_eq!(
            parse_widget_action_id("open-query"),
            Some(WidgetActionId::OpenQuery)
        );
        assert_eq!(
            parse_widget_action_id("approve-network"),
            Some(WidgetActionId::ApproveNetwork)
        );
    }

    #[test]
    fn widget_action_ids_reject_malformed_values() {
        for raw in [
            "",
            "run",
            "run/",
            "run/abc",
            "run/0",
            "run/-1",
            "run/1/2",
            "enable/1",
            "open/1",
            "open-panel/1",
        ] {
            assert_eq!(parse_widget_action_id(raw), None, "{raw}");
        }
    }

    #[test]
    fn homepage_selection_orders_running_queued_then_upcoming() {
        let tasks = vec![
            widget_task(1, "idle-soon", 1, 0, Some(100), Some(1000)),
            widget_task(2, "disabled", 2, 1, Some(500), None),
            widget_task(3, "running-older", 0, 0, Some(200), None),
            widget_task(4, "queued", 3, 0, Some(300), None),
            widget_task(5, "idle-later", 1, 0, Some(100), Some(5000)),
            widget_task(6, "no-next", 1, 0, Some(100), None),
            widget_task(7, "running-newer", 0, 0, Some(900), None),
        ];
        let selected: Vec<i64> = select_homepage_tasks(&tasks, 12)
            .iter()
            .map(|task| task.id)
            .collect();
        assert_eq!(selected, vec![7, 3, 4, 1, 5]);

        let limited: Vec<i64> = select_homepage_tasks(&tasks, 3)
            .iter()
            .map(|task| task.id)
            .collect();
        assert_eq!(limited, vec![7, 3, 4]);
    }

    #[test]
    fn homepage_selection_tie_breaks_by_id_and_clamps_limit() {
        let tasks = vec![
            widget_task(20, "same-next-b", 1, 0, None, Some(1000)),
            widget_task(10, "same-next-a", 1, 0, None, Some(1000)),
            widget_task(30, "earlier", 1, 0, None, Some(500)),
        ];
        let selected: Vec<i64> = select_homepage_tasks(&tasks, 0)
            .iter()
            .map(|task| task.id)
            .collect();
        assert_eq!(selected, vec![30]);
        let all: Vec<i64> = select_homepage_tasks(&tasks, 99)
            .iter()
            .map(|task| task.id)
            .collect();
        assert_eq!(all, vec![30, 10, 20]);
        let empty: Vec<CronTask> = select_homepage_tasks(&[], 3);
        assert!(empty.is_empty());
    }

    #[test]
    fn summarize_tasks_counts_mutually_exclusive_status_buckets() {
        let empty = summarize_tasks(&[]);
        assert_eq!(empty, TaskCounts::default());

        let tasks = vec![
            widget_task(1, "running", 0, 0, Some(10), None),
            // Running takes precedence over the disabled flag.
            widget_task(2, "running-disabled", 0, 1, Some(10), None),
            widget_task(3, "queued", 3, 0, None, None),
            // Queued takes precedence over the disabled flag.
            widget_task(4, "queued-disabled", 3, 1, None, None),
            widget_task(5, "idle", 1, 0, Some(10), Some(1000)),
            widget_task(6, "disabled", 2, 1, Some(10), None),
            widget_task(7, "disabled-status-flag", 1, 1, Some(10), None),
        ];
        let counts = summarize_tasks(&tasks);
        assert_eq!(
            counts,
            TaskCounts {
                running: 2,
                queued: 2,
                idle: 1,
                disabled: 2,
            }
        );
        assert_eq!(
            counts.running + counts.queued + counts.idle + counts.disabled,
            tasks.len()
        );
    }

    #[test]
    fn manifest_task_summary_widget_declaration_is_valid() {
        let manifest: Value = serde_json::from_str(include_str!("../plugin.json")).unwrap();
        let widgets = manifest["Widgets"].as_array().unwrap();
        let summary = widgets
            .iter()
            .find(|widget| widget["Id"] == WIDGET_TASK_SUMMARY)
            .expect("missing task-summary widget");
        assert_eq!(summary["Template"], "stats");
        assert_eq!(summary["RefreshIntervalSeconds"], 60);
        assert!(summary.get("SettingDefinitions").is_none());
        let metrics = summary["PreviewMetrics"].as_array().unwrap();
        assert_eq!(metrics.len(), 4);
        for locale in ["en_US", "zh_CN"] {
            let translations = &manifest["I18n"][locale];
            for item in [&summary["Name"], &summary["Description"], &summary["Title"]] {
                let key = item
                    .as_str()
                    .and_then(|value| value.strip_prefix("i18n:"))
                    .unwrap_or_else(|| panic!("widget field is not an i18n key: {item}"));
                assert!(
                    translations[key]
                        .as_str()
                        .is_some_and(|text| !text.is_empty()),
                    "missing {locale} translation for {key}"
                );
            }
            for metric in metrics {
                let key = metric["Label"]
                    .as_str()
                    .and_then(|value| value.strip_prefix("i18n:"))
                    .unwrap_or_else(|| panic!("preview metric label is not an i18n key: {metric}"));
                assert!(
                    translations[key]
                        .as_str()
                        .is_some_and(|text| !text.is_empty()),
                    "missing {locale} translation for {key}"
                );
                assert!(metric["Value"]
                    .as_str()
                    .is_some_and(|value| !value.is_empty()));
            }
        }
    }

    #[test]
    fn normalize_bare_host_defaults_to_http() {
        let address = normalize_address("192.168.1.10:5700").unwrap();
        assert_eq!(address.base_url, "http://192.168.1.10:5700");
        assert_eq!(address.host_grant, "192.168.1.10:5700");
    }

    #[test]
    fn normalize_strips_trailing_slash_and_open_suffix() {
        for input in [
            "https://ql.example.com/",
            "https://ql.example.com/open",
            "https://ql.example.com/open/",
            "  https://ql.example.com  ",
        ] {
            let address = normalize_address(input).unwrap();
            assert_eq!(address.base_url, "https://ql.example.com", "{input}");
            assert_eq!(address.host_grant, "ql.example.com", "{input}");
        }
    }

    #[test]
    fn normalize_keeps_path_prefix() {
        let address = normalize_address("https://example.com/qinglong/").unwrap();
        assert_eq!(address.base_url, "https://example.com/qinglong");
        assert_eq!(address.host_grant, "example.com");
        let address = normalize_address("https://example.com/qinglong/open").unwrap();
        assert_eq!(address.base_url, "https://example.com/qinglong");
    }

    #[test]
    fn normalize_rejects_bad_addresses() {
        assert!(normalize_address("").is_err());
        assert!(normalize_address("ftp://example.com").is_err());
        assert!(normalize_address("https://user:pass@example.com").is_err());
        assert!(normalize_address("https://example.com/?x=1").is_err());
        assert!(normalize_address("example.com:99999").is_err());
        assert!(normalize_address("example.com:notaport").is_err());
    }

    #[test]
    fn percent_encode_query_escapes_special_chars() {
        assert_eq!(percent_encode_query("abc-DEF_123.~"), "abc-DEF_123.~");
        assert_eq!(percent_encode_query("a+b/c=d&e"), "a%2Bb%2Fc%3Dd%26e");
    }

    #[test]
    fn parse_token_reads_envelope() {
        let body =
            r#"{"code":200,"data":{"token":"abc","token_type":"Bearer","expiration":1893456000}}"#;
        let (token, expiration) = parse_token(body).unwrap();
        assert_eq!(token, "abc");
        assert_eq!(expiration, 1893456000);
    }

    #[test]
    fn parse_token_reports_auth_and_api_errors() {
        let body = r#"{"code":401,"message":"invalid client"}"#;
        assert!(matches!(parse_token(body), Err(QlError::Auth(_))));
        let body = r#"{"code":500,"message":"boom"}"#;
        assert_eq!(
            parse_token(body).unwrap_err(),
            QlError::Api {
                code: 500,
                message: "boom".to_string()
            }
        );
        assert!(matches!(parse_token("not json"), Err(QlError::Protocol(_))));
    }

    #[test]
    fn token_refresh_window() {
        assert!(token_needs_refresh(0, 1000));
        assert!(token_needs_refresh(900, 1000));
        assert!(token_needs_refresh(1200, 1000));
        assert!(!token_needs_refresh(2000, 1000));
    }

    #[test]
    fn parse_cron_list_accepts_array_data() {
        let body = r#"{"code":200,"data":[
            {"id":1,"name":"Daily check-in","command":"task sign.js","schedule":"0 8 * * *",
             "status":1,"isDisabled":0,"labels":["JD"],
             "last_execution_time":1700000100,"last_running_time":12},
            {"id":2,"name":"","command":"task b.py","schedule":"0 9 * * *",
             "status":0,"isDisabled":1,"labels":null,
             "last_execution_time":null,"last_running_time":null}
        ]}"#;
        let tasks = parse_cron_list(body).unwrap();
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].display_name(), "Daily check-in");
        assert_eq!(tasks[0].labels, vec!["JD".to_string()]);
        assert_eq!(tasks[0].last_run_at, Some(1700000100));
        assert_eq!(tasks[0].last_duration_seconds, Some(12));
        assert!(tasks[1].is_running());
        assert_eq!(tasks[1].display_name(), "task b.py");
        assert!(tasks[1].labels.is_empty());
        assert_eq!(tasks[1].last_run_at, None);
        assert_eq!(tasks[1].last_duration_seconds, None);
        assert_eq!(tasks[1].next_run_at, None);
        assert_eq!(tasks[1].visible_next_run_at(), None);
    }

    #[test]
    fn parse_cron_list_reads_next_run_time() {
        let body = r#"{"code":200,"data":[
            {"id":1,"name":"Enabled","status":1,"isDisabled":0,"nextRunTime":1797773567000},
            {"id":2,"name":"Disabled","status":1,"isDisabled":1,"nextRunTime":1797773567000},
            {"id":3,"name":"Null","status":1,"isDisabled":0,"nextRunTime":null},
            {"id":4,"name":"Missing","status":1,"isDisabled":0},
            {"id":5,"name":"Zero","status":1,"isDisabled":0,"nextRunTime":0},
            {"id":6,"name":"Seconds","status":1,"isDisabled":0,"nextRunTime":1797773567}
        ]}"#;
        let tasks = parse_cron_list(body).unwrap();
        assert_eq!(tasks[0].next_run_at, Some(1797773567));
        assert_eq!(tasks[0].visible_next_run_at(), Some(1797773567));
        // Disabled tasks hide the field even when the API returns a value.
        assert_eq!(tasks[1].next_run_at, Some(1797773567));
        assert_eq!(tasks[1].visible_next_run_at(), None);
        assert_eq!(tasks[2].next_run_at, None);
        assert_eq!(tasks[3].next_run_at, None);
        assert_eq!(tasks[4].next_run_at, None);
        assert_eq!(tasks[5].next_run_at, Some(1797773567));
    }

    #[test]
    fn parse_cron_list_accepts_nested_data() {
        for body in [
            r#"{"code":200,"data":{"data":[{"id":3,"name":"x","status":1,"isDisabled":0}]}}"#,
            r#"{"code":200,"data":{"list":[{"id":3,"name":"x","status":1,"isDisabled":0}]}}"#,
        ] {
            let tasks = parse_cron_list(body).unwrap();
            assert_eq!(tasks.len(), 1, "{body}");
            assert_eq!(tasks[0].id, 3);
        }
        assert!(matches!(
            parse_cron_list(r#"{"code":200,"data":{}}"#),
            Err(QlError::Protocol(_))
        ));
    }

    #[test]
    fn parse_cron_list_reads_extra_schedules_and_detail_fields() {
        let body = r#"{"code":200,"data":[
            {"id":5,"name":"Multi","command":"task x.js","schedule":"0 8 * * *",
             "extra_schedules":[{"schedule":"0 20 * * *"},{"schedule":" 30 12 * * 1-5 "}],
             "allow_multiple_instances":1,"work_dir":"/ql/scripts",
             "task_before":"echo before","task_after":"echo after\nrm -f tmp",
             "status":1,"isDisabled":0},
            {"id":6,"name":"Single","command":"task y.js","schedule":"0 9 * * *",
             "extra_schedules":null,"allow_multiple_instances":0,
             "work_dir":null,"task_before":null,"task_after":null,
             "status":1,"isDisabled":0}
        ]}"#;
        let tasks = parse_cron_list(body).unwrap();
        assert_eq!(
            tasks[0].schedules(),
            vec!["0 8 * * *", "0 20 * * *", "30 12 * * 1-5"]
        );
        assert_eq!(
            tasks[0].instance_mode_key(),
            Some("preview_instance_mode_multiple")
        );
        assert_eq!(tasks[0].work_dir.as_deref(), Some("/ql/scripts"));
        assert_eq!(tasks[0].task_before.as_deref(), Some("echo before"));
        assert_eq!(
            tasks[0].task_after.as_deref(),
            Some("echo after\nrm -f tmp")
        );

        assert_eq!(tasks[1].schedules(), vec!["0 9 * * *"]);
        assert!(tasks[1].extra_schedules.is_empty());
        assert_eq!(tasks[1].instance_mode_key(), None);
        assert_eq!(tasks[1].work_dir, None);
        assert_eq!(tasks[1].task_before, None);
        assert_eq!(tasks[1].task_after, None);
    }

    #[test]
    fn parse_cron_list_defaults_missing_detail_fields() {
        let body = r#"{"code":200,"data":[
            {"id":7,"name":"Old","command":"task z.js","schedule":"0 7 * * *",
             "status":1,"isDisabled":0}
        ]}"#;
        let tasks = parse_cron_list(body).unwrap();
        assert_eq!(tasks[0].schedules(), vec!["0 7 * * *"]);
        assert!(tasks[0].extra_schedules.is_empty());
        assert_eq!(tasks[0].instance_mode_key(), None);
        assert_eq!(tasks[0].work_dir, None);
        assert_eq!(tasks[0].task_before, None);
        assert_eq!(tasks[0].task_after, None);
    }

    #[test]
    fn schedules_skip_empty_rules() {
        let task = CronTask {
            schedule: "  ".to_string(),
            extra_schedules: vec![
                ExtraSchedule {
                    schedule: String::new(),
                },
                ExtraSchedule {
                    schedule: " 0 1 * * * ".to_string(),
                },
            ],
            ..Default::default()
        };
        assert_eq!(task.schedules(), vec!["0 1 * * *"]);
    }

    #[test]
    fn enabled_is_the_complement_of_disabled() {
        let enabled = CronTask {
            status: 1,
            is_disabled: 0,
            ..Default::default()
        };
        assert!(enabled.is_enabled());
        assert!(!enabled.is_disabled());

        let disabled = CronTask {
            status: 1,
            is_disabled: 1,
            ..Default::default()
        };
        assert!(!disabled.is_enabled());
        assert!(disabled.is_disabled());

        let running = CronTask {
            status: 0,
            is_disabled: 0,
            ..Default::default()
        };
        assert!(running.is_enabled());
        assert!(running.is_running());
    }

    #[test]
    fn status_keys_follow_panel_rules() {
        let mut task = CronTask {
            status: 0,
            is_disabled: 1,
            ..Default::default()
        };
        // Running takes precedence over disabled, matching the panel frontend.
        assert_eq!(task.status_key(), "status_running");
        assert!(!task.is_finished());

        task.status = 3;
        task.is_disabled = 0;
        assert_eq!(task.status_key(), "status_queued");
        assert!(!task.is_finished());

        task.status = 1;
        task.is_disabled = 1;
        assert_eq!(task.status_key(), "status_disabled");
        assert!(task.is_disabled());
        assert!(task.is_finished());

        task.is_disabled = 0;
        assert_eq!(task.status_key(), "status_idle");

        task.status = 2;
        assert_eq!(task.status_key(), "status_disabled");
    }

    #[test]
    fn parse_log_accepts_both_shapes() {
        let old = r#"{"code":200,"data":"line1\nline2"}"#;
        assert_eq!(parse_log(old).unwrap(), "line1\nline2");
        let new = r#"{"code":200,"data":{"data":"line1\nline2","logStatus":1,"offset":0,"nextOffset":11,"total":11,"truncated":false}}"#;
        assert_eq!(parse_log(new).unwrap(), "line1\nline2");
        let missing = r#"{"code":404,"message":"not found"}"#;
        assert!(matches!(parse_log(missing), Err(QlError::Api { .. })));
    }

    #[test]
    fn parse_log_files_sorts_newest_first_and_normalizes_paths() {
        let body = r#"{"code":200,"data":[
            {"filename":"2026-12-17-21-32-47-014.log","directory":"task_7","time":1797514374171.5},
            {"filename":"2026-12-19-21-32-47-015.log","directory":"/task_7/","time":1797687174829.0},
            {"filename":"2026-12-19-21-32-47-015.log","directory":"task_7","time":1797687174829.0}
        ]}"#;
        let files = parse_log_files(body).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].filename, "2026-12-19-21-32-47-015.log");
        assert_eq!(
            files[0].relative_path(),
            "task_7/2026-12-19-21-32-47-015.log"
        );
        assert_eq!(files[0].time_ms, 1797687174829);
        assert_eq!(files[1].filename, "2026-12-17-21-32-47-014.log");

        assert!(matches!(
            parse_log_files(r#"{"code":200,"data":{}}"#),
            Err(QlError::Protocol(_))
        ));
        assert!(matches!(
            parse_log_files(r#"{"code":200,"data":[{"time":1}]}"#),
            Err(QlError::Protocol(_))
        ));
        assert!(matches!(
            parse_log_files(r#"{"code":404,"message":"not found"}"#),
            Err(QlError::Api { .. })
        ));
    }

    #[test]
    fn find_log_file_matches_relative_path_or_unique_filename() {
        let files = vec![
            LogFile {
                filename: "b.log".to_string(),
                directory: "task_1".to_string(),
                time_ms: 2,
            },
            LogFile {
                filename: "a.log".to_string(),
                directory: "task_2".to_string(),
                time_ms: 1,
            },
        ];
        assert_eq!(
            find_log_file(&files, "task_1/b.log").unwrap().filename,
            "b.log"
        );
        assert_eq!(find_log_file(&files, "a.log").unwrap().filename, "a.log");
        assert!(find_log_file(&files, "missing.log").is_none());
        assert!(find_log_file(&files, "").is_none());
    }

    #[test]
    fn log_time_label_reads_timestamp_prefix() {
        assert_eq!(
            log_time_label("2026-12-19-21-32-47-015.log"),
            "2026-12-19 21:32:47"
        );
        assert_eq!(
            log_time_label("2026-12-20-12-03-16-947-17b25c7b.log"),
            "2026-12-20 12:03:16"
        );
        assert_eq!(log_time_label("custom.log"), "custom.log");
        assert_eq!(log_time_label("short"), "short");
    }

    #[test]
    fn keyword_filter_matches_name_command_and_labels() {
        let task = CronTask {
            name: "JD check-in".to_string(),
            command: "task jd_sign.js".to_string(),
            schedule: "0 8 * * *".to_string(),
            labels: vec!["Daily".to_string()],
            ..Default::default()
        };
        assert!(matches_keyword(&task, ""));
        assert!(matches_keyword(&task, "check-in"));
        assert!(matches_keyword(&task, "JD_SIGN"));
        assert!(matches_keyword(&task, "daily"));
        assert!(!matches_keyword(&task, "taobao"));
    }

    #[test]
    fn keyword_filter_matches_extra_schedules() {
        let task = CronTask {
            name: "Task".to_string(),
            command: "task run.js".to_string(),
            schedule: "0 8 * * *".to_string(),
            extra_schedules: vec![ExtraSchedule {
                schedule: "30 20 * * *".to_string(),
            }],
            ..Default::default()
        };
        assert!(matches_keyword(&task, "30 20"));
        assert!(matches_keyword(&task, "0 8"));
        assert!(!matches_keyword(&task, "30 21"));
    }

    #[test]
    fn sort_puts_running_first_and_sorts_by_last_run() {
        let mut tasks = vec![
            CronTask {
                id: 1,
                status: 1,
                last_run_at: Some(100),
                ..Default::default()
            },
            CronTask {
                id: 2,
                status: 0,
                last_run_at: Some(50),
                ..Default::default()
            },
            CronTask {
                id: 3,
                status: 1,
                last_run_at: None,
                ..Default::default()
            },
            CronTask {
                id: 4,
                status: 3,
                last_run_at: Some(200),
                ..Default::default()
            },
            CronTask {
                id: 5,
                status: 1,
                last_run_at: Some(300),
                ..Default::default()
            },
            CronTask {
                id: 6,
                status: 1,
                last_run_at: Some(0),
                ..Default::default()
            },
        ];
        sort_tasks(&mut tasks);
        let ids: Vec<i64> = tasks.iter().map(|task| task.id).collect();
        // Running and queued tasks go first; the rest are sorted by last-run
        // time descending, with never-run tasks last in their original order.
        assert_eq!(ids, vec![2, 4, 5, 1, 3, 6]);
    }

    #[test]
    fn sort_keeps_panel_order_for_equal_last_run() {
        let mut tasks = vec![
            CronTask {
                id: 1,
                status: 1,
                last_run_at: Some(100),
                ..Default::default()
            },
            CronTask {
                id: 2,
                status: 1,
                last_run_at: Some(100),
                ..Default::default()
            },
            CronTask {
                id: 3,
                status: 1,
                last_run_at: Some(100),
                ..Default::default()
            },
        ];
        sort_tasks(&mut tasks);
        let ids: Vec<i64> = tasks.iter().map(|task| task.id).collect();
        assert_eq!(ids, vec![1, 2, 3]);
    }

    #[test]
    fn tail_lines_truncates_by_lines_and_bytes() {
        let text = (1..=10)
            .map(|n| format!("line{n}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(tail_lines(&text, 3, 1024), "…\nline8\nline9\nline10");
        assert_eq!(tail_lines("a\nb", 10, 1024), "a\nb");
        assert_eq!(tail_lines("", 10, 1024), "");
        let long = format!("{}\nshort", "x".repeat(100));
        assert_eq!(tail_lines(&long, 10, 20), "…\nshort");
    }

    #[test]
    fn last_run_relative_parts() {
        assert_eq!(last_run_parts(10_000, 0), ("last_run_never", 0));
        assert_eq!(last_run_parts(10_000, 9_990), ("last_run_just_now", 0));
        assert_eq!(last_run_parts(10_000, 10_001), ("last_run_just_now", 0));
        assert_eq!(last_run_parts(10_000, 9_400), ("last_run_minutes", 10));
        assert_eq!(last_run_parts(100_000, 90_000), ("last_run_hours", 2));
        assert_eq!(last_run_parts(1_000_000, 100_000), ("last_run_days", 10));
    }

    #[test]
    fn next_run_relative_parts() {
        assert_eq!(next_run_parts(10_000, 9_000), ("next_run_soon", 0));
        assert_eq!(next_run_parts(10_000, 10_000), ("next_run_soon", 0));
        assert_eq!(next_run_parts(10_000, 10_059), ("next_run_soon", 0));
        assert_eq!(next_run_parts(10_000, 10_060), ("next_run_minutes", 1));
        assert_eq!(next_run_parts(10_000, 10_090), ("next_run_minutes", 2));
        assert_eq!(next_run_parts(10_000, 13_600), ("next_run_hours", 1));
        assert_eq!(next_run_parts(100_000, 107_200), ("next_run_hours", 2));
        assert_eq!(next_run_parts(100_000, 1_000_000), ("next_run_days", 10));
    }

    #[test]
    fn watch_timeout_and_bool_setting() {
        assert!(!watch_expired(0, 3600));
        assert!(watch_expired(0, 3 * 3600));
        assert!(parse_bool_setting("", true));
        assert!(!parse_bool_setting("false", true));
        assert!(parse_bool_setting("true", false));
    }

    #[test]
    fn parse_default_task_action_accepts_values_and_falls_back_to_view_log() {
        assert_eq!(
            parse_default_task_action("view_log"),
            DefaultTaskAction::ViewLog
        );
        assert_eq!(parse_default_task_action("run"), DefaultTaskAction::Run);
        assert_eq!(
            parse_default_task_action(" VIEW_SCRIPT "),
            DefaultTaskAction::ViewScript
        );
        assert_eq!(
            parse_default_task_action("open_panel"),
            DefaultTaskAction::OpenPanel
        );
        assert_eq!(parse_default_task_action(""), DefaultTaskAction::ViewLog);
        assert_eq!(
            parse_default_task_action("unknown"),
            DefaultTaskAction::ViewLog
        );
    }

    #[test]
    fn parse_timezone_offset_handles_hours_and_prefixes() {
        assert_eq!(parse_timezone_offset(""), 0);
        assert_eq!(parse_timezone_offset("0"), 0);
        assert_eq!(parse_timezone_offset("8"), 8 * 60);
        assert_eq!(parse_timezone_offset("+8"), 8 * 60);
        assert_eq!(parse_timezone_offset("-5"), -5 * 60);
        assert_eq!(parse_timezone_offset("5.5"), 5 * 60 + 30);
        assert_eq!(parse_timezone_offset(" UTC+8 "), 8 * 60);
        assert_eq!(parse_timezone_offset("gmt-3"), -3 * 60);
        assert_eq!(parse_timezone_offset("abc"), 0);
        assert_eq!(parse_timezone_offset("NaN"), 0);
        assert_eq!(parse_timezone_offset("100"), 14 * 60);
        assert_eq!(parse_timezone_offset("-100"), -12 * 60);
    }

    #[test]
    fn format_absolute_time_converts_offset_and_calendar_dates() {
        assert_eq!(format_absolute_time(0, 0), "1970-01-01 00:00:00");
        assert_eq!(format_absolute_time(0, 8 * 60), "1970-01-01 08:00:00");
        assert_eq!(
            format_absolute_time(1_700_000_000, 0),
            "2023-11-14 22:13:20"
        );
        assert_eq!(
            format_absolute_time(1_700_000_000, 8 * 60),
            "2023-11-15 06:13:20"
        );
        assert_eq!(
            format_absolute_time(1_700_000_000, -(5 * 60)),
            "2023-11-14 17:13:20"
        );
        // Leap day and a half-hour offset.
        assert_eq!(
            format_absolute_time(1_709_164_800, 5 * 60 + 30),
            "2024-02-29 05:30:00"
        );
        // Timestamp before the Unix epoch exercises floor division.
        assert_eq!(format_absolute_time(-1, 0), "1969-12-31 23:59:59");
    }

    #[test]
    fn resolve_query_prefers_structured_commands() {
        assert_eq!(resolve_query("", ""), QueryIntent::ListAll);
        assert_eq!(resolve_query("", "  "), QueryIntent::ListAll);
        assert_eq!(resolve_query("running", ""), QueryIntent::Running);
        assert_eq!(resolve_query("RUNNING", ""), QueryIntent::Running);
        assert_eq!(resolve_query("enabled", ""), QueryIntent::Enabled);
        assert_eq!(resolve_query("disabled", ""), QueryIntent::Disabled);
        assert_eq!(resolve_query("help", ""), QueryIntent::Help);
        assert_eq!(resolve_query("log", "42"), QueryIntent::LogList(42));
        assert_eq!(resolve_query("log", " 42 "), QueryIntent::LogList(42));
        assert_eq!(
            resolve_query("log", "42 task_1/2026-12-19-21-32-47-015.log"),
            QueryIntent::LogDetail(42, "task_1/2026-12-19-21-32-47-015.log".into())
        );
        assert_eq!(
            resolve_query("log", "42   task_1/log file.log  "),
            QueryIntent::LogDetail(42, "task_1/log file.log".into())
        );
        assert_eq!(resolve_query("log", ""), QueryIntent::InvalidLog);
        assert_eq!(resolve_query("log", "abc"), QueryIntent::InvalidLog);
        assert_eq!(
            resolve_query("log", "abc file.log"),
            QueryIntent::InvalidLog
        );
        assert_eq!(resolve_query("", "abc"), QueryIntent::Search("abc".into()));
        assert_eq!(
            resolve_query("", "  daily check  "),
            QueryIntent::Search("daily check".into())
        );
    }

    #[test]
    fn resolve_query_falls_back_to_plain_text_commands() {
        assert_eq!(resolve_query("", "running"), QueryIntent::Running);
        assert_eq!(resolve_query("", "Enabled"), QueryIntent::Enabled);
        assert_eq!(resolve_query("", "disabled"), QueryIntent::Disabled);
        assert_eq!(resolve_query("", "help"), QueryIntent::Help);
        assert_eq!(resolve_query("", "log 42"), QueryIntent::LogList(42));
        assert_eq!(resolve_query("", "LOG   42"), QueryIntent::LogList(42));
        assert_eq!(
            resolve_query("", "log 42 task_1/2026-12-19-21-32-47-015.log"),
            QueryIntent::LogDetail(42, "task_1/2026-12-19-21-32-47-015.log".into())
        );
        assert_eq!(resolve_query("", "log"), QueryIntent::InvalidLog);
        assert_eq!(resolve_query("", "log abc"), QueryIntent::InvalidLog);
        assert_eq!(
            resolve_query("", "logbook"),
            QueryIntent::Search("logbook".into())
        );
        assert_eq!(
            resolve_query("unknown", "keyword"),
            QueryIntent::Search("unknown keyword".into())
        );
        assert_eq!(
            resolve_query("unknown", ""),
            QueryIntent::Search("unknown".into())
        );
    }

    #[test]
    fn parse_task_script_accepts_common_response_shapes() {
        assert_eq!(
            parse_task_script(r#"{"code":200,"data":"print('hi')\n"}"#).unwrap(),
            "print('hi')\n"
        );
        assert_eq!(
            parse_task_script(r#"{"code":200,"data":{"content":"echo hi"}}"#).unwrap(),
            "echo hi"
        );
        assert_eq!(
            parse_task_script(r#"{"code":200,"data":{"script":"console.log(1)"}}"#).unwrap(),
            "console.log(1)"
        );
        assert_eq!(
            parse_task_script(r#"{"code":200,"data":{"data":"let x = 1;"}}"#).unwrap(),
            "let x = 1;"
        );
        assert_eq!(
            parse_task_script(r#"{"code":200,"data":{"code":"print(2)"}}"#).unwrap(),
            "print(2)"
        );
        assert_eq!(
            parse_task_script(r#"{"code":200,"data":{}}"#),
            Err(QlError::Protocol(
                "script response has no script text".to_string()
            ))
        );
        assert_eq!(
            parse_task_script(r#"{"code":403,"message":"forbidden"}"#),
            Err(QlError::Auth("forbidden".to_string()))
        );
    }

    #[test]
    fn resolve_task_script_file_returns_panel_relative_path_and_file() {
        let task = |command: &str, work_dir: Option<&str>| CronTask {
            command: command.to_string(),
            work_dir: work_dir.map(str::to_string),
            ..Default::default()
        };
        let location = |path: &str, file: &str| TaskScriptFile {
            path: path.to_string(),
            file: file.to_string(),
        };
        assert_eq!(
            resolve_task_script_file(&task("task jd_sign.js", None)).unwrap(),
            location(".", "jd_sign.js")
        );
        assert_eq!(
            resolve_task_script_file(&task(
                "TASK 'sub/check.py' --flag value",
                Some("/ql/scripts/data")
            ))
            .unwrap(),
            location("./data/sub", "check.py")
        );
        assert_eq!(
            resolve_task_script_file(&task("task /ql/scripts/daily/run.sh", None)).unwrap(),
            location("./daily", "run.sh")
        );
        assert_eq!(
            resolve_task_script_file(&task("task ../shared/run.js", Some("/ql/scripts/sub")))
                .unwrap(),
            location("./shared", "run.js")
        );
        assert_eq!(
            resolve_task_script_file(&task("task sample.ts", Some("./tasks/demo"))).unwrap(),
            location("./tasks/demo", "sample.ts")
        );
        assert_eq!(
            resolve_task_script_file(&task("./tasks/demo/sample.ts", None)).unwrap(),
            location("./tasks/demo", "sample.ts")
        );
        assert_eq!(
            resolve_task_script_file(&task("tsx ./tasks/demo/sample.ts", Some("./tasks/demo")))
                .unwrap(),
            location("./tasks/demo", "sample.ts")
        );
        assert_eq!(
            resolve_task_script_file(&task("node sample.ts", Some("/ql/scripts/tasks/demo")))
                .unwrap(),
            location("./tasks/demo", "sample.ts")
        );
        assert_eq!(
            resolve_task_script_file(&task("jd_sign.js", Some("."))).unwrap(),
            location(".", "jd_sign.js")
        );
        assert_eq!(
            resolve_task_script_file(&task("python3 -u /ql/scripts/data/task.py arg", None))
                .unwrap(),
            location("./data", "task.py")
        );
        assert_eq!(
            resolve_task_script_file(&task("node sub/run.js --flag", Some("/ql/scripts/data")))
                .unwrap(),
            location("./data/sub", "run.js")
        );
        assert_eq!(
            resolve_task_script_file(&task("ql script /ql/scripts/foo.js", None)).unwrap(),
            location(".", "foo.js")
        );
        assert_eq!(
            resolve_task_script_file(&task("cd /ql/scripts && node foo.js", None)).unwrap(),
            location(".", "foo.js")
        );
        assert_eq!(
            resolve_task_script_file(&task(
                "cd sub && python3 -u task.py",
                Some("/ql/scripts/data")
            ))
            .unwrap(),
            location("./data/sub", "task.py")
        );
        assert_eq!(
            resolve_task_script_file(&task("ENV=1 TASK 'quoted.js' --flag", None)).unwrap(),
            location(".", "quoted.js")
        );
        assert!(resolve_task_script_file(&task("task /data/run.sh", None)).is_none());
        assert!(resolve_task_script_file(&task("task foo.js", Some("/data"))).is_none());
        assert!(resolve_task_script_file(&task("task ../outside.js", None)).is_none());
        assert!(resolve_task_script_file(&task("echo task foo.js", None)).is_none());
        assert!(resolve_task_script_file(&task("python3 -c \"print(1)\"", None)).is_none());
        assert!(resolve_task_script_file(&task("node -e \"console.log(1)\"", None)).is_none());
        assert!(resolve_task_script_file(&task("npm run test", None)).is_none());
        assert!(resolve_task_script_file(&task("task", None)).is_none());
        assert!(resolve_task_script_file(&task("task ./", None)).is_none());
    }

    #[test]
    fn script_detail_request_path_matches_panel_query_format() {
        let file = TaskScriptFile {
            path: "./tasks/demo".to_string(),
            file: "sample.ts".to_string(),
        };
        assert_eq!(
            script_detail_request_path(&file, 1_234_567_890),
            "/open/scripts/detail?t=1234567890&file=sample.ts&path=.%2Ftasks%2Fdemo"
        );
        let root_file = TaskScriptFile {
            path: ".".to_string(),
            file: "daily check.js".to_string(),
        };
        assert_eq!(
            script_detail_request_path(&root_file, 42),
            "/open/scripts/detail?t=42&file=daily%20check.js&path=."
        );
    }

    #[test]
    fn clamp_text_for_display_respects_byte_and_line_limits() {
        let short = clamp_text_for_display("echo hi\n");
        assert_eq!(short.text, "echo hi\n");
        assert!(!short.truncated);

        let long_line = "é".repeat(VIEWER_DISPLAY_MAX_BYTES);
        let clamped = clamp_text_for_display(&long_line);
        assert!(clamped.truncated);
        assert!(clamped.text.len() <= VIEWER_DISPLAY_MAX_BYTES);
        assert!(clamped.text.chars().all(|ch| ch == 'é'));

        let many_lines = (0..=VIEWER_DISPLAY_MAX_LINES)
            .map(|index| index.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let clamped = clamp_text_for_display(&many_lines);
        assert!(clamped.truncated);
        assert_eq!(clamped.text.lines().count(), VIEWER_DISPLAY_MAX_LINES);

        let exact_lines = (1..=VIEWER_DISPLAY_MAX_LINES)
            .map(|index| index.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let clamped = clamp_text_for_display(&exact_lines);
        assert!(!clamped.truncated);
        assert_eq!(clamped.text, exact_lines);
    }

    #[test]
    fn text_viewer_document_contains_details_and_safe_code_block() {
        let labels = TextViewerLabels {
            loading: "Loading".to_string(),
            empty: "Empty".to_string(),
            truncated: "Truncated".to_string(),
            copy: "Copy".to_string(),
            refresh: None,
            open_panel: "Open panel".to_string(),
            retry: "Retry".to_string(),
        };
        let mut model = TextViewerModel {
            title: "Daily check-in".to_string(),
            subtitle: "Task #42".to_string(),
            status: "Idle".to_string(),
            details: vec![("Schedule".to_string(), "0 8 * * *".to_string())],
            labels: labels.clone(),
            state: TextViewerState::Loaded {
                display_text: "const fence = \"```\";\nconsole.log(fence);".to_string(),
                truncated: false,
            },
        };
        let document = build_text_viewer_document(&model);
        let parsed: Value = serde_json::from_str(&document).unwrap();
        assert_eq!(parsed["version"], 1);
        assert!(document.contains("Daily check-in"));
        assert!(document.contains("Schedule: 0 8 * * *"));
        assert!(document.contains("Copy"));
        assert!(document.contains("Open panel"));
        assert!(!document.contains("refresh_content"));
        let markdown = document
            .match_indices("````\\nconst fence")
            .next()
            .is_some();
        assert!(
            markdown,
            "dynamic fence did not protect backticks: {document}"
        );

        model.state = TextViewerState::Loading;
        let loading = build_text_viewer_document(&model);
        assert!(loading.contains("Loading"));
        assert!(!loading.contains("copy_content"));

        model.state = TextViewerState::Error("Boom".to_string());
        let error = build_text_viewer_document(&model);
        assert!(error.contains("Boom"));
        assert!(error.contains("retry_load"));

        model.labels.refresh = Some("Refresh".to_string());
        model.state = TextViewerState::Loaded {
            display_text: " \n".to_string(),
            truncated: false,
        };
        let empty = build_text_viewer_document(&model);
        assert!(empty.contains("Empty"));
        assert!(!empty.contains("copy_content"));
        assert!(!empty.contains("refresh_content"));

        model.state = TextViewerState::Loaded {
            display_text: "line 1\nline 2".to_string(),
            truncated: true,
        };
        let log_document = build_text_viewer_document(&model);
        assert!(log_document.contains("copy_content"));
        assert!(log_document.contains("refresh_content"));
        assert!(log_document.contains("Refresh"));
        assert!(log_document.contains("Truncated"));

        model.state = TextViewerState::Loaded {
            display_text: "x".repeat(VIEWER_DISPLAY_MAX_BYTES + 1),
            truncated: true,
        };
        let truncated = build_text_viewer_document(&model);
        assert!(truncated.contains("Truncated"));
    }

    #[test]
    fn manifest_commands_and_translations_stay_in_sync() {
        let manifest: Value = serde_json::from_str(include_str!("../plugin.json")).unwrap();
        let commands = manifest["Commands"].as_array().unwrap();
        let names: Vec<&str> = commands
            .iter()
            .map(|command| command["Command"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["running", "enabled", "disabled", "log", "help"]);

        let settings = manifest["SettingDefinitions"].as_array().unwrap();
        let setting = |key: &str| {
            settings
                .iter()
                .find(|item| item["Value"]["Key"].as_str() == Some(key))
                .unwrap_or_else(|| panic!("missing setting {key}"))
        };
        assert_eq!(
            setting("use_absolute_time")["Value"]["DefaultValue"],
            "false"
        );
        assert_eq!(setting("timezone_offset")["Value"]["DefaultValue"], "0");

        let keys = [
            "setting_use_absolute_time",
            "setting_use_absolute_time_tooltip",
            "setting_timezone_offset",
            "setting_timezone_offset_tooltip",
            "command_running_desc",
            "command_enabled_desc",
            "command_disabled_desc",
            "command_log_desc",
            "command_help_desc",
            "command_running_usage",
            "command_enabled_usage",
            "command_disabled_usage",
            "command_log_usage",
            "command_help_usage",
            "help_desc_list_all",
            "help_desc_search",
            "help_usage_list_all",
            "help_usage_search",
            "help_group_title",
            "action_use_command",
            "action_view_this_log",
            "action_back_to_log_list",
            "action_view_script",
            "action_view_log_window",
            "action_copy_script",
            "action_retry",
            "action_open_panel",
            "error_log_invalid_id_title",
            "error_log_invalid_id_desc",
            "error_logs_scope",
            "error_scripts_scope",
            "error_scripts_unavailable",
            "script_window_title",
            "script_task_id",
            "script_loading",
            "script_empty",
            "script_truncated",
            "toast_window_failed",
            "log_window_title",
            "log_window_loading",
            "log_window_truncated",
            "log_source",
            "log_entry_title",
            "log_latest_label",
            "log_preview_hint",
            "log_not_found",
            "preview_instance_mode",
            "preview_instance_mode_multiple",
            "preview_work_dir",
            "preview_task_before",
            "preview_task_after",
            "preview_next_run",
            "last_run_at",
            "next_run_at",
            "next_run_soon",
            "next_run_minutes",
            "next_run_hours",
            "next_run_days",
        ];
        for locale in ["en_US", "zh_CN"] {
            let translations = &manifest["I18n"][locale];
            for command in commands {
                let description = command["Description"].as_str().unwrap();
                let key = description.strip_prefix("i18n:").unwrap();
                assert!(
                    translations[key]
                        .as_str()
                        .is_some_and(|text| !text.is_empty()),
                    "missing {locale} translation for {key}"
                );
            }
            for key in keys {
                assert!(
                    translations[key]
                        .as_str()
                        .is_some_and(|text| !text.is_empty()),
                    "missing {locale} translation for {key}"
                );
            }
        }

        let requirements = &manifest["QueryRequirements"];
        assert!(requirements.get("AnyQuery").is_none());
        let without_command = requirements["QueryWithoutCommand"].as_array().unwrap();
        assert_eq!(without_command.len(), 3);
        for command in ["running", "enabled", "disabled", "log"] {
            let with_command = requirements["QueryWithCommand"][command]
                .as_array()
                .unwrap();
            assert_eq!(with_command.len(), 3, "{command}");
        }
        assert!(requirements["QueryWithCommand"].get("help").is_none());

        for command in names {
            let intent = resolve_query(command, "123");
            match command {
                "running" => assert_eq!(intent, QueryIntent::Running),
                "enabled" => assert_eq!(intent, QueryIntent::Enabled),
                "disabled" => assert_eq!(intent, QueryIntent::Disabled),
                "log" => assert_eq!(intent, QueryIntent::LogList(123)),
                "help" => assert_eq!(intent, QueryIntent::Help),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn manifest_widget_declaration_and_translations_stay_in_sync() {
        let manifest: Value = serde_json::from_str(include_str!("../plugin.json")).unwrap();
        let widgets = manifest["Widgets"].as_array().unwrap();
        assert_eq!(widgets.len(), 2);
        let widget = widgets
            .iter()
            .find(|widget| widget["Id"] == WIDGET_TASK_LIST)
            .expect("missing task-list widget");
        assert_eq!(widget["Template"], "list");
        assert_eq!(widget["RefreshIntervalSeconds"], 60);

        let settings = widget["SettingDefinitions"].as_array().unwrap();
        assert_eq!(settings.len(), 1);
        assert_eq!(settings[0]["Value"]["Key"], WIDGET_SETTING_LIMIT);
        assert_eq!(settings[0]["Value"]["DefaultValue"], "3");

        let action_title_keys = [
            "action_run",
            "action_stop",
            "action_enable",
            "action_disable",
            "action_view_log",
            "action_view_script",
            "action_open_panel",
            "action_approve_network",
            "widget_action_show_tasks",
            "widget_empty_title",
            "widget_empty_subtitle",
            "widget_permission_title",
            "error_title",
            "error_not_configured",
            "error_task_not_found",
            "toast_action_failed",
            "toast_run_started",
            "toast_stopped",
            "toast_open_failed",
            "status_running",
            "status_queued",
        ];
        for locale in ["en_US", "zh_CN"] {
            let translations = &manifest["I18n"][locale];
            for key in action_title_keys {
                assert!(
                    translations[key]
                        .as_str()
                        .is_some_and(|text| !text.is_empty()),
                    "missing {locale} translation for {key}"
                );
            }
            for item in [&widget["Name"], &widget["Description"], &widget["Title"]] {
                let key = item
                    .as_str()
                    .and_then(|value| value.strip_prefix("i18n:"))
                    .unwrap_or_else(|| panic!("widget field is not an i18n key: {item}"));
                assert!(
                    translations[key]
                        .as_str()
                        .is_some_and(|text| !text.is_empty()),
                    "missing {locale} translation for {key}"
                );
            }
            for item in settings {
                for field in [&item["Value"]["Label"], &item["Value"]["Tooltip"]] {
                    let key = field
                        .as_str()
                        .and_then(|value| value.strip_prefix("i18n:"))
                        .unwrap_or_else(|| {
                            panic!("widget setting field is not an i18n key: {field}")
                        });
                    assert!(
                        translations[key]
                            .as_str()
                            .is_some_and(|text| !text.is_empty()),
                        "missing {locale} translation for {key}"
                    );
                }
            }
            let title_icon = widget["TitleIcon"].as_str().unwrap();
            assert_eq!(title_icon, "relative:images/app.png");
        }
    }
}
