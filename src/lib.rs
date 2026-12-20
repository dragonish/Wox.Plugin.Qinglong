//! Qinglong panel integration plugin (pure WASM / Rust SDK).
//!
//! Uses the Qinglong OpenAPI to view, search, run, stop, enable, and disable
//! scheduled tasks, and to view the tail of task logs.
//! Tasks started from Wox are added to a watch list, and a persistent alarm
//! polls their status; when a task finishes, the plugin shows a toast and
//! pushes an attention item.

mod pure;

use pure::{
    build_text_viewer_document, clamp_text_for_display, encode_task_widget_action, find_log_file,
    format_absolute_time, last_run_parts, log_time_label, matches_keyword, next_run_parts,
    normalize_address, parse_bool_setting, parse_cron_list, parse_default_task_action, parse_log,
    parse_log_files, parse_task_script, parse_timezone_offset, parse_token, parse_widget_action_id,
    parse_widget_list_settings, percent_encode_query, resolve_query, resolve_task_script_file,
    script_detail_request_path, select_homepage_tasks, sort_tasks, summarize_tasks, tail_lines,
    token_needs_refresh, watch_expired, CronTask, DefaultTaskAction, LogFile, QinglongAddress,
    QlError, QueryIntent, TaskScriptFile, TextViewerLabels, TextViewerModel, TextViewerState,
    WidgetActionId, WIDGET_TASK_LIST, WIDGET_TASK_SUMMARY,
};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use wox_plugin::{
    export_wox_plugin, AttentionAction, ClearAlarmOption, Context, CopyParams, CreateAlarmOption,
    CreateWindowOption, DbExecOption, DbQueryOption, DbScope, DbStatement,
    GetWidgetSnapshotsOption, GetWidgetSnapshotsResult, HttpFetchOption, InitParams,
    ListNetworkPermissionsOption, LogLevel, NetworkPermissionRequestOption, OpenUrlOption,
    PlainQuery, PluginAlarm, PluginResult, PushAttentionRequest, Query, QueryResponse, QueryResult,
    QueryResultAction, QueryResultTail, RefreshQueryParam, RunWidgetActionOption,
    RunWidgetActionResult, SetSettingOption, ShowToastMsgOption, WidgetAction, WidgetEmptyState,
    WidgetItem, WidgetMetric, WidgetReason, WidgetRequest, WidgetSnapshot, WindowCloseOption,
    WindowContent, WindowContentSetOption, WindowContentUpdateOption, WindowEvent, WindowEventType,
    WindowOptions, WindowPresentation, WindowShowOption, WoxApi, WoxImage, WoxPlugin, WoxPreview,
};

const ALARM_NAME: &str = "qinglong-watch";
const DB_NAME: &str = "qinglong";
const ICON_PATH: &str = "images/app.png";

const ACTION_ICON_OPEN: &str = "images/open.svg";
const ACTION_ICON_RUN: &str = "images/execute.svg";
const ACTION_ICON_STOP: &str = "images/stop.svg";
const ACTION_ICON_ENABLE: &str = "images/enable.svg";
const ACTION_ICON_DISABLE: &str = "images/disable.svg";
const ACTION_ICON_LOG: &str = "images/log.svg";
const ACTION_ICON_REFRESH: &str = "images/refresh.svg";
const ACTION_ICON_BACK: &str = "images/back.svg";
const ACTION_ICON_COPY: &str = "images/copy.svg";
const ACTION_ICON_TERMINAL: &str = "images/terminal.svg";
const ACTION_ICON_SCRIPT: &str = "images/script.svg";
const ACTION_ICON_APPROVE_NETWORK: &str = "images/approve-network.svg";
/// Polling interval for finish notifications. Wox's persistent alarm has a
/// minimum period of 30 seconds.
const POLL_PERIOD_MS: i64 = 30_000;
/// Maximum number of lines and bytes shown in a log preview.
const LOG_TAIL_LINES: usize = 100;
const LOG_TAIL_BYTES: usize = 32 * 1024;
/// Maximum response size accepted from the script-content endpoint.
const SCRIPT_MAX_RESPONSE_BYTES: i64 = 2 * 1024 * 1024;
const DEFAULT_RESPONSE_BYTES: i64 = 1024 * 1024;

const KEY_BASE_URL: &str = "base_url";
const KEY_CLIENT_ID: &str = "client_id";
const KEY_CLIENT_SECRET: &str = "client_secret";
const KEY_NOTIFY_ON_FINISH: &str = "notify_on_finish";
const KEY_USE_ABSOLUTE_TIME: &str = "use_absolute_time";
const KEY_TIMEZONE_OFFSET: &str = "timezone_offset";
const KEY_DEFAULT_ACTION: &str = "default_action";
const META_TRIGGER_KEYWORD: &str = "trigger_keyword";
/// Trigger keyword used in help text when the host did not provide one.
const DEFAULT_TRIGGER_KEYWORD: &str = "ql";

#[derive(Debug, Clone)]
struct Config {
    address: QinglongAddress,
    client_id: String,
    client_secret: String,
    notify_on_finish: bool,
    use_absolute_time: bool,
    timezone_offset_minutes: i32,
    default_action: DefaultTaskAction,
}

fn tr(ctx: &Context, api: &WoxApi, key: &str) -> String {
    let text = api.get_translation(ctx, key);
    if text.is_empty() {
        key.to_string()
    } else {
        text
    }
}

fn trf(ctx: &Context, api: &WoxApi, key: &str, replacements: &[(&str, String)]) -> String {
    let mut text = tr(ctx, api, key);
    for (placeholder, value) in replacements {
        text = text.replace(placeholder, value);
    }
    text
}

fn icon() -> WoxImage {
    WoxImage::relative_path(ICON_PATH)
}

fn action_icon(path: &str) -> WoxImage {
    WoxImage::relative_path(path)
}

fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// Read plugin settings. Returns a not-configured error when the address,
/// client_id, or client_secret is missing, and a bad-address error including
/// the reason when the address is invalid.
fn load_config(ctx: &Context, api: &WoxApi) -> Result<Config, QlError> {
    let base_url = api.get_setting(ctx, KEY_BASE_URL);
    let client_id = api.get_setting(ctx, KEY_CLIENT_ID).trim().to_string();
    let client_secret = api.get_setting(ctx, KEY_CLIENT_SECRET).trim().to_string();
    if base_url.trim().is_empty() || client_id.is_empty() || client_secret.is_empty() {
        return Err(QlError::NotConfigured);
    }
    let address = normalize_address(&base_url).map_err(QlError::BadAddress)?;
    Ok(Config {
        address,
        client_id,
        client_secret,
        notify_on_finish: parse_bool_setting(&api.get_setting(ctx, KEY_NOTIFY_ON_FINISH), true),
        use_absolute_time: parse_bool_setting(&api.get_setting(ctx, KEY_USE_ABSOLUTE_TIME), false),
        timezone_offset_minutes: parse_timezone_offset(&api.get_setting(ctx, KEY_TIMEZONE_OFFSET)),
        default_action: parse_default_task_action(&api.get_setting(ctx, KEY_DEFAULT_ACTION)),
    })
}

/// Re-save client_secret as a local-only setting so it is not included in Wox
/// cloud sync. SettingDefinitions cannot declare isLocal, so settings saved
/// through the settings UI are stored as syncable records. Every time the
/// plugin sees the secret, it converts the stored record to a local one.
/// Re-saving the same value does not trigger the setting-changed callback again.
fn localize_secret(ctx: &Context, api: &WoxApi) {
    let secret = api.get_setting(ctx, KEY_CLIENT_SECRET);
    if !secret.trim().is_empty() {
        api.set_setting(
            ctx,
            SetSettingOption::new(KEY_CLIENT_SECRET, secret).is_local(true),
        );
    }
}

// ---- Sandbox database: token cache and watched tasks ----

fn db_exec(ctx: &Context, api: &WoxApi, sql: &str, args: Vec<Value>) -> bool {
    let result = api.db_exec(
        ctx,
        DbExecOption::new(DB_NAME, sql)
            .args(args)
            .scope(DbScope::Data),
    );
    if !result.success {
        api.log(
            ctx,
            LogLevel::Error,
            format!("qinglong: db exec failed: {}", result.err_msg),
        );
    }
    result.success
}

fn db_init(ctx: &Context, api: &WoxApi) {
    let result = api.db_exec(
        ctx,
        DbExecOption::batch(
            DB_NAME,
            vec![
                DbStatement::new(
                    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
                    vec![],
                ),
                DbStatement::new(
                    "CREATE TABLE IF NOT EXISTS watched_tasks \
                     (id INTEGER PRIMARY KEY, name TEXT NOT NULL, started_at INTEGER NOT NULL)",
                    vec![],
                ),
            ],
        )
        .scope(DbScope::Data),
    );
    if !result.success {
        api.log(
            ctx,
            LogLevel::Error,
            format!("qinglong: db init failed: {}", result.err_msg),
        );
    }
}

fn meta_get(ctx: &Context, api: &WoxApi, key: &str) -> Option<String> {
    let result = api.db_query(
        ctx,
        DbQueryOption::new(DB_NAME, "SELECT value FROM meta WHERE key = ?")
            .args(vec![json!(key)])
            .scope(DbScope::Data),
    );
    result
        .rows
        .first()
        .and_then(|row| row.first())
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn meta_set(ctx: &Context, api: &WoxApi, key: &str, value: &str) {
    db_exec(
        ctx,
        api,
        "INSERT INTO meta (key, value) VALUES (?, ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        vec![json!(key), json!(value)],
    );
}

/// Remember the trigger keyword currently used by the user, so alarm callbacks
/// (which have no Query context) can build a navigation query.
fn remember_trigger_keyword(ctx: &Context, api: &WoxApi, trigger_keyword: &str) {
    let keyword = trigger_keyword.trim();
    if keyword.is_empty() || meta_get(ctx, api, META_TRIGGER_KEYWORD).as_deref() == Some(keyword) {
        return;
    }
    db_init(ctx, api);
    meta_set(ctx, api, META_TRIGGER_KEYWORD, keyword);
}

/// Build a plugin query from the trigger keyword, falling back to the arguments
/// alone when the keyword is empty.
fn trigger_query(trigger_keyword: &str, rest: &str) -> String {
    let keyword = trigger_keyword.trim();
    match (keyword.is_empty(), rest.is_empty()) {
        (true, _) => rest.to_string(),
        (false, true) => keyword.to_string(),
        (false, false) => format!("{keyword} {rest}"),
    }
}

/// Add a newly triggered task to the watch list so the alarm can poll until it
/// finishes.
fn watch_task(ctx: &Context, api: &WoxApi, task: &CronTask) {
    db_init(ctx, api);
    db_exec(
        ctx,
        api,
        "INSERT INTO watched_tasks (id, name, started_at) VALUES (?, ?, ?) \
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, started_at = excluded.started_at",
        vec![
            json!(task.id),
            json!(task.display_name()),
            json!(now_seconds()),
        ],
    );
}

fn unwatch_task(ctx: &Context, api: &WoxApi, task_id: i64) {
    db_init(ctx, api);
    db_exec(
        ctx,
        api,
        "DELETE FROM watched_tasks WHERE id = ?",
        vec![json!(task_id)],
    );
}

/// Watched task list: (task ID, task name, triggered-at timestamp).
fn watched_tasks(ctx: &Context, api: &WoxApi) -> Vec<(i64, String, i64)> {
    db_init(ctx, api);
    let result = api.db_query(
        ctx,
        DbQueryOption::new(DB_NAME, "SELECT id, name, started_at FROM watched_tasks")
            .max_rows(500)
            .scope(DbScope::Data),
    );
    result
        .rows
        .iter()
        .filter_map(|row| {
            let id = row.first().and_then(Value::as_i64)?;
            let name = row
                .get(1)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let started_at = row.get(2).and_then(Value::as_i64).unwrap_or(0);
            Some((id, name, started_at))
        })
        .collect()
}

// ---- Qinglong OpenAPI client (via http_fetch) ----

struct QlClient<'a> {
    ctx: &'a Context,
    api: &'a WoxApi,
    config: &'a Config,
}

impl<'a> QlClient<'a> {
    fn new(ctx: &'a Context, api: &'a WoxApi, config: &'a Config) -> Self {
        db_init(ctx, api);
        Self { ctx, api, config }
    }

    /// Send a raw HTTP request, handling permission blocks, transport failures,
    /// and status-code classification in one place.
    fn http(
        &self,
        method: &str,
        url: &str,
        body: Option<&str>,
        token: Option<&str>,
    ) -> Result<String, QlError> {
        self.http_with_limit(method, url, body, token, DEFAULT_RESPONSE_BYTES)
    }

    fn http_with_limit(
        &self,
        method: &str,
        url: &str,
        body: Option<&str>,
        token: Option<&str>,
        max_response_bytes: i64,
    ) -> Result<String, QlError> {
        let mut option = HttpFetchOption::new(url.to_string())
            .method(method)
            .header("Accept", "application/json")
            .timeout_ms(15_000)
            .max_response_bytes(max_response_bytes);
        if let Some(token) = token {
            option = option.header("Authorization", format!("Bearer {token}"));
        }
        if let Some(body) = body {
            option = option
                .header("Content-Type", "application/json")
                .body(body.to_string());
        }
        let result = self.api.http_fetch(self.ctx, option);

        if !result.blocked_host.is_empty()
            || matches!(
                result.err_code,
                wox_plugin::HttpFetchErrorCode::PermissionDenied
            )
        {
            let host = if result.blocked_host.is_empty() {
                self.config.address.host_grant.clone()
            } else {
                result.blocked_host.clone()
            };
            return Err(QlError::PermissionBlocked {
                host,
                detail: result.err_msg,
            });
        }
        if !result.success {
            return Err(QlError::Network(if result.err_msg.is_empty() {
                "request failed".to_string()
            } else {
                result.err_msg
            }));
        }
        match result.status_code {
            200..=299 => Ok(result.body),
            401 | 403 => Err(QlError::Auth(truncate(&result.body, 200))),
            status => Err(QlError::Http {
                status,
                detail: truncate(&result.body, 200),
            }),
        }
    }

    /// Obtain a usable token, preferring the one cached in the sandbox and
    /// requesting a new one when it is expired or a refresh is forced.
    /// The cache is keyed by "address + client_id", so switching panels or apps
    /// automatically requests a new token.
    fn token(&self, force_refresh: bool) -> Result<String, QlError> {
        let instance = format!("{}|{}", self.config.address.base_url, self.config.client_id);
        if !force_refresh
            && meta_get(self.ctx, self.api, "token_instance").as_deref() == Some(instance.as_str())
        {
            if let (Some(token), Some(expiration)) = (
                meta_get(self.ctx, self.api, "token"),
                meta_get(self.ctx, self.api, "token_expiration")
                    .and_then(|value| value.parse::<i64>().ok()),
            ) {
                if !token.is_empty() && !token_needs_refresh(expiration, now_seconds()) {
                    return Ok(token);
                }
            }
        }

        let url = format!(
            "{}/open/auth/token?client_id={}&client_secret={}",
            self.config.address.base_url,
            percent_encode_query(&self.config.client_id),
            percent_encode_query(&self.config.client_secret),
        );
        let body = self.http("GET", &url, None, None)?;
        let (token, expiration) = parse_token(&body)?;
        meta_set(self.ctx, self.api, "token", &token);
        meta_set(
            self.ctx,
            self.api,
            "token_expiration",
            &expiration.to_string(),
        );
        meta_set(self.ctx, self.api, "token_instance", &instance);
        Ok(token)
    }

    /// Send an API request with a token; on 401, force-refresh the token and
    /// retry once.
    fn request(&self, method: &str, path: &str, body: Option<&str>) -> Result<String, QlError> {
        self.request_with_limit(method, path, body, DEFAULT_RESPONSE_BYTES)
    }

    fn request_with_limit(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        max_response_bytes: i64,
    ) -> Result<String, QlError> {
        let url = format!("{}{}", self.config.address.base_url, path);
        let token = self.token(false)?;
        match self.http_with_limit(method, &url, body, Some(&token), max_response_bytes) {
            Err(QlError::Auth(_)) => {
                let token = self.token(true)?;
                self.http_with_limit(method, &url, body, Some(&token), max_response_bytes)
            }
            other => other,
        }
    }

    fn list_tasks(&self) -> Result<Vec<CronTask>, QlError> {
        let body = self.request("GET", "/open/crons", None)?;
        parse_cron_list(&body)
    }

    /// Run, stop, enable, and disable share the same shape: the PUT request body
    /// is an array of task IDs.
    fn task_action(&self, action: &str, task_id: i64) -> Result<(), QlError> {
        let body = json!([task_id]).to_string();
        let response = self.request("PUT", &format!("/open/crons/{action}"), Some(&body))?;
        // The response is also a {code, data, message} envelope. parse_log's
        // envelope validation throws when code is not 200; here we only care
        // about success and not about the shape of data.
        match parse_log(&response) {
            Ok(_) => Ok(()),
            Err(QlError::Protocol(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn fetch_log(&self, task_id: i64) -> Result<String, QlError> {
        // Newer versions support tail/limit to fetch only the tail; older
        // versions ignore unknown query parameters and return the full log
        // string. The display layer truncates it again before showing.
        let path = format!("/open/crons/{task_id}/log?tail=true&limit=65536");
        let body = self.request("GET", &path, None)?;
        parse_log(&body)
    }

    fn list_log_files(&self, task_id: i64) -> Result<Vec<LogFile>, QlError> {
        let path = format!("/open/crons/{task_id}/logs");
        let body = self.request("GET", &path, None)?;
        parse_log_files(&body)
    }

    fn fetch_log_file(&self, directory: &str, filename: &str) -> Result<String, QlError> {
        let path = format!(
            "/open/logs/detail?path={}&file={}&tail=true&limit=65536",
            percent_encode_query(directory),
            percent_encode_query(filename),
        );
        let body = self.request("GET", &path, None)?;
        parse_log(&body)
    }

    /// Read script content through Qinglong's OpenAPI script detail endpoint.
    /// It uses the same query as the panel's `/api/scripts/detail` endpoint,
    /// but accepts the OpenAPI application token. `path` is relative to the
    /// scripts root and `file` is the script file name.
    fn fetch_task_script(&self, script_file: Option<&TaskScriptFile>) -> Result<String, QlError> {
        let Some(script_file) = script_file else {
            return Err(QlError::ScriptsUnavailable);
        };
        let detail_path = script_detail_request_path(script_file, now_millis());
        let body = self
            .request_with_limit("GET", &detail_path, None, SCRIPT_MAX_RESPONSE_BYTES)
            .map_err(normalize_script_error)?;
        parse_task_script(&body).map_err(normalize_script_error)
    }
}

fn normalize_script_error(error: QlError) -> QlError {
    match error {
        QlError::Auth(detail) => QlError::ScriptsScope(detail),
        other => other,
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        format!("{}…", trimmed.chars().take(max_chars).collect::<String>())
    }
}

/// Translate an API error into a localized description.
fn describe_error(ctx: &Context, api: &WoxApi, error: &QlError) -> String {
    match error {
        QlError::NotConfigured => tr(ctx, api, "error_not_configured"),
        QlError::BadAddress(detail) => trf(
            ctx,
            api,
            "error_bad_address",
            &[("{detail}", detail.clone())],
        ),
        QlError::Auth(detail) => trf(
            ctx,
            api,
            "error_auth",
            &[("{detail}", truncate(detail, 200))],
        ),
        QlError::PermissionBlocked { host, .. } => trf(
            ctx,
            api,
            "error_permission_blocked",
            &[("{host}", host.clone())],
        ),
        QlError::Network(detail) => trf(ctx, api, "error_network", &[("{detail}", detail.clone())]),
        QlError::Http { status, detail } => trf(
            ctx,
            api,
            "error_http",
            &[
                ("{status}", status.to_string()),
                ("{detail}", detail.clone()),
            ],
        ),
        QlError::Api { code, message } => trf(
            ctx,
            api,
            "error_api",
            &[("{code}", code.to_string()), ("{message}", message.clone())],
        ),
        QlError::LogsScope(detail) => trf(
            ctx,
            api,
            "error_logs_scope",
            &[("{detail}", truncate(detail, 200))],
        ),
        QlError::ScriptsScope(detail) => trf(
            ctx,
            api,
            "error_scripts_scope",
            &[("{detail}", truncate(detail, 200))],
        ),
        QlError::ScriptsUnavailable => tr(ctx, api, "error_scripts_unavailable"),
        QlError::Protocol(detail) => {
            trf(ctx, api, "error_protocol", &[("{detail}", detail.clone())])
        }
    }
}

// ---- Network permissions ----

/// Ask Wox to approve access to the Qinglong host when it has not been approved
/// yet. Call this only at user-visible moments (queries, setting changes), not
/// from alarm callbacks.
fn ensure_network_permission(ctx: &Context, api: &WoxApi, config: &Config) {
    let host = &config.address.host_grant;
    let listed = api.list_network_permissions(ctx, ListNetworkPermissionsOption::default());
    let approved = listed
        .manifest_hosts
        .iter()
        .chain(listed.granted_hosts.iter())
        .any(|granted| granted.eq_ignore_ascii_case(host));
    if !approved {
        api.request_network_permission(
            ctx,
            NetworkPermissionRequestOption::new(vec![host.clone()]).with_reason(tr(
                ctx,
                api,
                "network_permission_reason",
            )),
        );
    }
}

// ---- Finish notification alarm ----

/// Ensure the finish-notification polling alarm exists. Clear the alarm when
/// the plugin is not configured or finish notifications are disabled.
/// Do not recreate an existing alarm with the same period, otherwise each
/// initialization would push the next poll further back.
fn ensure_alarm(ctx: &Context, api: &WoxApi) {
    match load_config(ctx, api) {
        Ok(config) if config.notify_on_finish => {
            let existing = api.get_alarm(ctx, wox_plugin::GetAlarmOption::new(ALARM_NAME));
            if existing.found {
                if let Some(alarm) = existing.alarm {
                    if alarm.period_ms == POLL_PERIOD_MS {
                        return;
                    }
                }
            }
            let result = api.create_alarm(
                ctx,
                CreateAlarmOption::repeating(ALARM_NAME, POLL_PERIOD_MS),
            );
            if !result.success {
                api.log(
                    ctx,
                    LogLevel::Error,
                    format!("qinglong: create alarm failed: {}", result.err_msg),
                );
            }
        }
        _ => {
            api.clear_alarm(ctx, ClearAlarmOption::new(ALARM_NAME));
        }
    }
}

/// Alarm callback: only make network requests when there are watched tasks and
/// finish notifications are enabled. This callback does not request network
/// permission or show a permission prompt; failures are logged and retried on
/// the next round or until the watch expires.
fn poll_watched(ctx: &Context, api: &WoxApi) {
    let config = match load_config(ctx, api) {
        Ok(config) if config.notify_on_finish => config,
        _ => return,
    };
    let watched = watched_tasks(ctx, api);
    if watched.is_empty() {
        return;
    }
    let now = now_seconds();
    let mut pending = Vec::new();
    for (id, name, started_at) in watched {
        if watch_expired(started_at, now) {
            unwatch_task(ctx, api, id);
        } else {
            pending.push((id, name));
        }
    }
    if pending.is_empty() {
        return;
    }

    let client = QlClient::new(ctx, api, &config);
    let tasks = match client.list_tasks() {
        Ok(tasks) => tasks,
        Err(error) => {
            api.log(
                ctx,
                LogLevel::Error,
                format!(
                    "qinglong: watch poll failed: {}",
                    describe_error(ctx, api, &error)
                ),
            );
            return;
        }
    };

    let trigger_keyword = meta_get(ctx, api, META_TRIGGER_KEYWORD)
        .map(|value| value.trim().to_string())
        .unwrap_or_default();

    for (id, name) in pending {
        match tasks.iter().find(|task| task.id == id) {
            // The task has been deleted; stop watching it.
            None => unwatch_task(ctx, api, id),
            Some(task) if task.is_finished() => {
                unwatch_task(ctx, api, id);
                let display_name = if name.is_empty() {
                    task.display_name().to_string()
                } else {
                    name
                };
                api.show_toast_msg(
                    ctx,
                    ShowToastMsgOption::new(tr(ctx, api, "toast_finished_body")).title(trf(
                        ctx,
                        api,
                        "toast_finished_title",
                        &[("{name}", display_name.clone())],
                    )),
                );
                let attention = PushAttentionRequest::new(
                    format!("qinglong-task-{id}"),
                    trf(
                        ctx,
                        api,
                        "toast_finished_title",
                        &[("{name}", display_name)],
                    ),
                )
                .with_description(tr(ctx, api, "attention_finished_desc"))
                .with_icon(icon());
                let attention = if trigger_keyword.is_empty() {
                    attention
                } else {
                    attention.with_action(AttentionAction::change_query(trigger_query(
                        &trigger_keyword,
                        &format!("log {id}"),
                    )))
                };
                api.push_attention(ctx, attention);
            }
            // Still running or queued; keep watching.
            Some(_) => {}
        }
    }
}

// ---- Result rows and actions ----

fn last_run_text(ctx: &Context, api: &WoxApi, config: &Config, task: &CronTask) -> String {
    let last_run_at = task.last_run_at.unwrap_or(0);
    if config.use_absolute_time && last_run_at > 0 {
        let time = format_absolute_time(last_run_at, config.timezone_offset_minutes);
        return trf(ctx, api, "last_run_at", &[("{time}", time)]);
    }
    let (key, count) = last_run_parts(now_seconds(), last_run_at);
    trf(ctx, api, key, &[("{count}", count.to_string())])
}

/// Value for the preview row whose label already says "Last run", so the
/// absolute time is shown without repeating that prefix.
fn last_run_preview_text(ctx: &Context, api: &WoxApi, config: &Config, task: &CronTask) -> String {
    if !config.use_absolute_time {
        return last_run_text(ctx, api, config, task);
    }
    match task.last_run_at.filter(|time| *time > 0) {
        Some(last_run_at) => format_absolute_time(last_run_at, config.timezone_offset_minutes),
        None => tr(ctx, api, "last_run_never"),
    }
}

fn next_run_text(ctx: &Context, api: &WoxApi, config: &Config, task: &CronTask) -> Option<String> {
    let next_run_at = task.visible_next_run_at()?;
    if config.use_absolute_time {
        let time = format_absolute_time(next_run_at, config.timezone_offset_minutes);
        return Some(trf(ctx, api, "next_run_at", &[("{time}", time)]));
    }
    let (key, count) = next_run_parts(now_seconds(), next_run_at);
    Some(trf(ctx, api, key, &[("{count}", count.to_string())]))
}

fn open_panel_action(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    is_default: bool,
) -> QueryResultAction {
    let url = config.address.base_url.clone();
    let name = tr(ctx, api, "action_open_panel");
    api.action(ctx, name, move |ctx, api, _| {
        let result = api.open_url(ctx, OpenUrlOption::new(url.clone()));
        if !result.success {
            api.show_toast_msg(
                ctx,
                ShowToastMsgOption::new(result.err_msg).title(tr(ctx, api, "toast_open_failed")),
            );
        }
    })
    .with_icon(action_icon(ACTION_ICON_OPEN))
    .with_default(is_default)
}

/// Shared action builder for run, stop, enable, and disable.
/// The Rust SDK has no confirmation dialog, so stop and disable skip the
/// second confirmation and rely on the action name to explain the consequence.
/// The default action is "Run now" only when the task is not running.
#[allow(clippy::too_many_arguments)]
fn task_action(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    task: &CronTask,
    name_key: &str,
    endpoint: &'static str,
    toast_key: &'static str,
    is_default: bool,
) -> QueryResultAction {
    let config = config.clone();
    let task = task.clone();
    let name = tr(ctx, api, name_key);
    let icon_path = match endpoint {
        "run" => ACTION_ICON_RUN,
        "stop" => ACTION_ICON_STOP,
        "enable" => ACTION_ICON_ENABLE,
        _ => ACTION_ICON_DISABLE,
    };
    api.action(ctx, name, move |ctx, api, _| {
        let client = QlClient::new(ctx, api, &config);
        match client.task_action(endpoint, task.id) {
            Ok(()) => {
                if endpoint == "run" {
                    if config.notify_on_finish {
                        watch_task(ctx, api, &task);
                        ensure_alarm(ctx, api);
                    }
                } else if endpoint == "stop" || endpoint == "disable" {
                    // Stop watching after a manual stop or disable so no finish
                    // notification is pushed.
                    unwatch_task(ctx, api, task.id);
                }
                api.show_toast_msg(
                    ctx,
                    ShowToastMsgOption::new(trf(
                        ctx,
                        api,
                        toast_key,
                        &[("{name}", task.display_name().to_string())],
                    )),
                );
                api.refresh_query(ctx, RefreshQueryParam::default());
            }
            Err(error) => {
                api.show_toast_msg(
                    ctx,
                    ShowToastMsgOption::new(describe_error(ctx, api, &error)).title(tr(
                        ctx,
                        api,
                        "toast_action_failed",
                    )),
                );
            }
        }
    })
    .with_icon(action_icon(icon_path))
    .with_default(is_default)
    .with_prevent_hide(true)
}

fn view_log_action(
    ctx: &Context,
    api: &WoxApi,
    trigger_keyword: &str,
    task: &CronTask,
    is_default: bool,
) -> QueryResultAction {
    let query = trigger_query(trigger_keyword, &format!("log {}", task.id));
    let name = tr(ctx, api, "action_view_log");
    api.action(ctx, name, move |ctx, api, _| {
        api.change_query(ctx, PlainQuery::input(query.clone()));
    })
    .with_icon(action_icon(ACTION_ICON_LOG))
    .with_default(is_default)
    .with_prevent_hide(true)
}

fn view_script_action(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    task: &CronTask,
    is_default: bool,
) -> QueryResultAction {
    let config = config.clone();
    let task = task.clone();
    let name = tr(ctx, api, "action_view_script");
    api.action(ctx, name, move |ctx, api, _| {
        open_script_window(ctx, api, &config, &task);
    })
    .with_icon(action_icon(ACTION_ICON_SCRIPT))
    .with_default(is_default)
    .with_prevent_hide(true)
}

fn copy_command_action(ctx: &Context, api: &WoxApi, task: &CronTask) -> QueryResultAction {
    let command = task.command.clone();
    let name = tr(ctx, api, "action_copy_command");
    api.action(ctx, name, move |ctx, api, _| {
        api.copy(ctx, CopyParams::text(command.clone()));
    })
    .with_icon(action_icon(ACTION_ICON_COPY))
}

/// Append a detail field to the task preview. Multi-line values (such as
/// before/after commands) use an indented fenced code block; single-line values
/// use inline code.
fn append_detail_value(preview: &mut String, label: &str, value: &str) {
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    if value.contains('\n') {
        preview.push_str(&format!("\n- {label}:\n\n  ```\n"));
        for line in value.lines() {
            preview.push_str("  ");
            preview.push_str(line);
            preview.push('\n');
        }
        preview.push_str("  ```");
    } else {
        preview.push_str(&format!("\n- {label}: `{value}`"));
    }
}

fn task_result(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    trigger_keyword: &str,
    task: &CronTask,
    score: i64,
) -> QueryResult {
    let status = tr(ctx, api, task.status_key());
    let schedules = task.schedules();
    let mut subtitle_parts = vec![status.clone()];
    if !schedules.is_empty() {
        subtitle_parts.push(schedules.join(", "));
    }
    subtitle_parts.push(last_run_text(ctx, api, config, task));

    let mut tails = Vec::new();
    if task.is_running() {
        tails.push(QueryResultTail::text("●"));
    } else if task.is_queued() {
        tails.push(QueryResultTail::text("◷"));
    }

    let schedule_text = schedules
        .iter()
        .map(|schedule| format!("`{schedule}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut preview = format!(
        "**{}**\n\n- {}: {}\n- {}: {}\n- {}: `{}`\n- {}: {}",
        task.display_name(),
        tr(ctx, api, "preview_status"),
        status,
        tr(ctx, api, "preview_schedule"),
        schedule_text,
        tr(ctx, api, "preview_command"),
        task.command.trim(),
        tr(ctx, api, "preview_last_run"),
        last_run_preview_text(ctx, api, config, task),
    );
    if let Some(seconds) = task.last_duration_seconds.filter(|seconds| *seconds > 0) {
        preview.push_str(&format!(
            "\n- {}",
            trf(
                ctx,
                api,
                "preview_last_duration",
                &[("{seconds}", seconds.to_string())],
            )
        ));
    }
    if let Some(next_run) = next_run_text(ctx, api, config, task) {
        preview.push_str(&format!(
            "\n- {}: {}",
            tr(ctx, api, "preview_next_run"),
            next_run
        ));
    }
    if !task.labels.is_empty() {
        preview.push_str(&format!(
            "\n- {}: {}",
            tr(ctx, api, "preview_labels"),
            task.labels.join(", ")
        ));
    }
    if let Some(key) = task.instance_mode_key() {
        preview.push_str(&format!(
            "\n- {}: {}",
            tr(ctx, api, "preview_instance_mode"),
            tr(ctx, api, key)
        ));
    }
    for (label_key, value) in [
        ("preview_work_dir", task.work_dir.as_deref()),
        ("preview_task_before", task.task_before.as_deref()),
        ("preview_task_after", task.task_after.as_deref()),
    ] {
        if let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) {
            append_detail_value(&mut preview, &tr(ctx, api, label_key), value);
        }
    }

    // While running or queued, the default action is always to view the log to
    // avoid an accidental repeated run on Enter. For idle tasks the configured
    // default action applies.
    let busy = task.is_running() || task.is_queued();
    let default_action = if busy {
        DefaultTaskAction::ViewLog
    } else {
        config.default_action
    };
    let log_default = default_action == DefaultTaskAction::ViewLog;
    let script_default = default_action == DefaultTaskAction::ViewScript;
    let panel_default = default_action == DefaultTaskAction::OpenPanel;
    let mut actions = Vec::new();
    if busy {
        actions.push(view_log_action(ctx, api, trigger_keyword, task, true));
        actions.push(view_script_action(ctx, api, config, task, false));
        actions.push(task_action(
            ctx,
            api,
            config,
            task,
            "action_stop",
            "stop",
            "toast_stopped",
            false,
        ));
    } else {
        actions.push(task_action(
            ctx,
            api,
            config,
            task,
            "action_run",
            "run",
            "toast_run_started",
            default_action == DefaultTaskAction::Run,
        ));
        actions.push(view_log_action(
            ctx,
            api,
            trigger_keyword,
            task,
            log_default,
        ));
        actions.push(view_script_action(ctx, api, config, task, script_default));
    }
    if task.is_disabled() {
        if !busy {
            actions.push(task_action(
                ctx,
                api,
                config,
                task,
                "action_enable",
                "enable",
                "toast_enabled",
                false,
            ));
        }
    } else {
        actions.push(task_action(
            ctx,
            api,
            config,
            task,
            "action_disable",
            "disable",
            "toast_disabled",
            false,
        ));
    }
    actions.push(open_panel_action(ctx, api, config, panel_default));
    actions.push(copy_command_action(ctx, api, task));

    QueryResult::new(task.display_name().to_string())
        .with_subtitle(subtitle_parts.join(" · "))
        .with_icon(icon())
        .with_score(score)
        .with_identity_key(format!("qinglong-task-{}", task.id))
        .with_preview(WoxPreview::markdown(preview))
        .with_tails(tails)
        .with_actions(actions)
}

// ---- Content viewer windows (task scripts and logs) ----

#[derive(Debug, Clone)]
enum LogWindowSource {
    Latest,
    File {
        directory: String,
        filename: String,
        relative_path: String,
    },
}

impl LogWindowSource {
    fn from_file(file: &LogFile) -> Self {
        Self::File {
            directory: file.directory.clone(),
            filename: file.filename.clone(),
            relative_path: file.relative_path(),
        }
    }
}

#[derive(Debug, Clone)]
enum ViewerSource {
    Script { script_file: Option<TaskScriptFile> },
    Log { source: LogWindowSource },
}

#[derive(Debug, Clone)]
enum ViewerPhase {
    Loading,
    Loaded {
        display_text: String,
        truncated: bool,
    },
    Error(String),
}

struct ViewerWindowState {
    config: Config,
    task: CronTask,
    source: ViewerSource,
    labels: TextViewerLabels,
    subtitle: String,
    status: String,
    details: Vec<(String, String)>,
    phase: ViewerPhase,
    full_content: Option<String>,
    sequence: u64,
    fetch_started: bool,
    closed: bool,
}

impl ViewerWindowState {
    fn document(&self) -> String {
        let state = match &self.phase {
            ViewerPhase::Loading => TextViewerState::Loading,
            ViewerPhase::Loaded {
                display_text,
                truncated,
            } => TextViewerState::Loaded {
                display_text: display_text.clone(),
                truncated: *truncated,
            },
            ViewerPhase::Error(message) => TextViewerState::Error(message.clone()),
        };
        let model = TextViewerModel {
            title: self.task.display_name().to_string(),
            subtitle: self.subtitle.clone(),
            status: self.status.clone(),
            details: self.details.clone(),
            labels: self.labels.clone(),
            state,
        };
        build_text_viewer_document(&model)
    }
}

fn script_window_labels(ctx: &Context, api: &WoxApi) -> TextViewerLabels {
    TextViewerLabels {
        loading: tr(ctx, api, "script_loading"),
        empty: tr(ctx, api, "script_empty"),
        truncated: tr(ctx, api, "script_truncated"),
        copy: tr(ctx, api, "action_copy_script"),
        refresh: None,
        open_panel: tr(ctx, api, "action_open_panel"),
        retry: tr(ctx, api, "action_retry"),
    }
}

fn log_window_labels(ctx: &Context, api: &WoxApi) -> TextViewerLabels {
    TextViewerLabels {
        loading: tr(ctx, api, "log_window_loading"),
        empty: tr(ctx, api, "log_empty"),
        truncated: tr(ctx, api, "log_window_truncated"),
        copy: tr(ctx, api, "action_copy_log"),
        refresh: Some(tr(ctx, api, "action_refresh_log")),
        open_panel: tr(ctx, api, "action_open_panel"),
        retry: tr(ctx, api, "action_retry"),
    }
}

fn single_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn script_task_details(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    task: &CronTask,
) -> Vec<(String, String)> {
    let mut details = Vec::new();
    let schedules = task.schedules();
    if !schedules.is_empty() {
        details.push((
            tr(ctx, api, "preview_schedule"),
            single_line(&schedules.join(", ")),
        ));
    }
    let last_run = single_line(&last_run_preview_text(ctx, api, config, task));
    if !last_run.is_empty() {
        details.push((tr(ctx, api, "preview_last_run"), last_run));
    }
    if let Some(next_run) = next_run_text(ctx, api, config, task) {
        let next_run = single_line(&next_run);
        if !next_run.is_empty() {
            details.push((tr(ctx, api, "preview_next_run"), next_run));
        }
    }
    let command = single_line(task.command.trim());
    if !command.is_empty() {
        details.push((tr(ctx, api, "preview_command"), command));
    }
    if let Some(work_dir) = task
        .work_dir
        .as_deref()
        .map(single_line)
        .filter(|value| !value.is_empty())
    {
        details.push((tr(ctx, api, "preview_work_dir"), work_dir));
    }
    if !task.labels.is_empty() {
        let labels = single_line(&task.labels.join(", "));
        if !labels.is_empty() {
            details.push((tr(ctx, api, "preview_labels"), labels));
        }
    }
    if let Some(key) = task.instance_mode_key() {
        details.push((tr(ctx, api, "preview_instance_mode"), tr(ctx, api, key)));
    }
    details
}

fn log_task_details(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    task: &CronTask,
    source: &LogWindowSource,
) -> Vec<(String, String)> {
    let mut details = Vec::new();
    let source_text = match source {
        LogWindowSource::Latest => tr(ctx, api, "log_latest_label"),
        LogWindowSource::File {
            filename,
            relative_path,
            ..
        } => single_line(&format!("{} · {}", log_time_label(filename), relative_path)),
    };
    details.push((tr(ctx, api, "log_source"), source_text));
    let schedules = task.schedules();
    if !schedules.is_empty() {
        details.push((
            tr(ctx, api, "preview_schedule"),
            single_line(&schedules.join(", ")),
        ));
    }
    let command = single_line(task.command.trim());
    if !command.is_empty() {
        details.push((tr(ctx, api, "preview_command"), command));
    }
    let last_run = single_line(&last_run_preview_text(ctx, api, config, task));
    if !last_run.is_empty() {
        details.push((tr(ctx, api, "preview_last_run"), last_run));
    }
    details
}

fn open_script_window(ctx: &Context, api: &WoxApi, config: &Config, task: &CronTask) -> bool {
    let title = trf(
        ctx,
        api,
        "script_window_title",
        &[("{name}", task.display_name().to_string())],
    );
    open_viewer_window(
        ctx,
        api,
        config,
        task,
        ViewerWindowContent {
            source: ViewerSource::Script {
                script_file: resolve_task_script_file(task),
            },
            labels: script_window_labels(ctx, api),
            title,
            details: script_task_details(ctx, api, config, task),
        },
    )
}

fn open_log_window(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    task: &CronTask,
    source: LogWindowSource,
) -> bool {
    let title = trf(
        ctx,
        api,
        "log_window_title",
        &[("{name}", task.display_name().to_string())],
    );
    let details = log_task_details(ctx, api, config, task, &source);
    open_viewer_window(
        ctx,
        api,
        config,
        task,
        ViewerWindowContent {
            source: ViewerSource::Log { source },
            labels: log_window_labels(ctx, api),
            title,
            details,
        },
    )
}

struct ViewerWindowContent {
    source: ViewerSource,
    labels: TextViewerLabels,
    title: String,
    details: Vec<(String, String)>,
}

fn open_viewer_window(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    task: &CronTask,
    content: ViewerWindowContent,
) -> bool {
    let state = Arc::new(Mutex::new(ViewerWindowState {
        config: config.clone(),
        task: task.clone(),
        source: content.source,
        labels: content.labels,
        subtitle: trf(ctx, api, "script_task_id", &[("{id}", task.id.to_string())]),
        status: tr(ctx, api, task.status_key()),
        details: content.details,
        phase: ViewerPhase::Loading,
        full_content: None,
        sequence: 0,
        fetch_started: false,
        closed: false,
    }));
    let document = state
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .document();
    let window = WindowOptions {
        title: content.title,
        width: Some(900.0),
        height: Some(680.0),
        min_width: Some(560.0),
        min_height: Some(380.0),
        presentation: Some(WindowPresentation::Window),
        focusable: Some(true),
        resizable: Some(true),
        movable: Some(true),
        closable: Some(true),
        ..Default::default()
    };
    let state_for_event = Arc::clone(&state);
    let created = api.create_window(
        ctx,
        CreateWindowOption {
            content: WindowContent::wox_view(document),
            window,
        },
        move |event_ctx, event_api, event| {
            handle_viewer_window_event(event_ctx, event_api, &state_for_event, event);
        },
    );
    if !created.success {
        api.log(
            ctx,
            LogLevel::Error,
            format!("qinglong: create viewer window failed: {}", created.err_msg),
        );
        api.show_toast_msg(
            ctx,
            ShowToastMsgOption::new(created.err_msg).title(tr(ctx, api, "toast_window_failed")),
        );
        return false;
    }
    let shown = api.window_show(ctx, &created.window_id, WindowShowOption { activate: true });
    if !shown.success {
        api.log(
            ctx,
            LogLevel::Error,
            format!("qinglong: show viewer window failed: {}", shown.err_msg),
        );
        api.show_toast_msg(
            ctx,
            ShowToastMsgOption::new(shown.err_msg).title(tr(ctx, api, "toast_window_failed")),
        );
        let _ = api.window_close(ctx, &created.window_id, WindowCloseOption::default());
        return false;
    }
    true
}

fn update_viewer_window(
    ctx: &Context,
    api: &WoxApi,
    window_id: &str,
    document_id: &str,
    data: String,
    sequence: u64,
) {
    let result = api.window_content_update(
        ctx,
        window_id,
        WindowContentUpdateOption {
            data: data.clone(),
            document_id: document_id.to_string(),
            sequence,
        },
    );
    if result.success {
        return;
    }
    let fallback = api.window_content_set(
        ctx,
        window_id,
        WindowContentSetOption {
            content: WindowContent::wox_view(data),
        },
    );
    if !fallback.success {
        api.log(
            ctx,
            LogLevel::Error,
            format!(
                "qinglong: update viewer window failed: {} / {}",
                result.err_msg, fallback.err_msg
            ),
        );
    }
}

fn load_viewer_content(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    task: &CronTask,
    source: &ViewerSource,
) -> Result<String, QlError> {
    let client = QlClient::new(ctx, api, config);
    match source {
        ViewerSource::Script { script_file } => client.fetch_task_script(script_file.as_ref()),
        ViewerSource::Log { source } => match source {
            LogWindowSource::Latest => client.fetch_log(task.id),
            LogWindowSource::File {
                directory,
                filename,
                ..
            } => client
                .fetch_log_file(directory, filename)
                .map_err(|error| match error {
                    QlError::Auth(detail) => QlError::LogsScope(detail),
                    other => other,
                }),
        },
    }
}

fn fetch_and_update_viewer_window(
    ctx: &Context,
    api: &WoxApi,
    state: &Arc<Mutex<ViewerWindowState>>,
    window_id: &str,
    document_id: &str,
) {
    let (config, task, source) = {
        let guard = state.lock().unwrap_or_else(|error| error.into_inner());
        if guard.closed {
            return;
        }
        (
            guard.config.clone(),
            guard.task.clone(),
            guard.source.clone(),
        )
    };
    let outcome = load_viewer_content(ctx, api, &config, &task, &source);

    let (document, sequence) = {
        let mut guard = state.lock().unwrap_or_else(|error| error.into_inner());
        if guard.closed {
            return;
        }
        match outcome {
            Ok(content) => {
                let clamped = clamp_text_for_display(&content);
                guard.phase = ViewerPhase::Loaded {
                    display_text: clamped.text,
                    truncated: clamped.truncated,
                };
                guard.full_content = Some(content);
            }
            Err(error) => {
                guard.phase = ViewerPhase::Error(describe_error(ctx, api, &error));
                guard.full_content = None;
            }
        }
        guard.sequence += 1;
        (guard.document(), guard.sequence)
    };
    update_viewer_window(ctx, api, window_id, document_id, document, sequence);
}

fn handle_viewer_window_event(
    ctx: &Context,
    api: &WoxApi,
    state: &Arc<Mutex<ViewerWindowState>>,
    event: WindowEvent,
) {
    match event.event_type {
        WindowEventType::Error => {
            api.log(
                ctx,
                LogLevel::Error,
                format!(
                    "qinglong: viewer window error: {} {}",
                    event.err_msg, event.data
                ),
            );
        }
        WindowEventType::Closed => {
            let mut guard = state.lock().unwrap_or_else(|error| error.into_inner());
            guard.closed = true;
        }
        WindowEventType::Ready => {
            let should_fetch = {
                let mut guard = state.lock().unwrap_or_else(|error| error.into_inner());
                if guard.closed
                    || guard.fetch_started
                    || !matches!(guard.phase, ViewerPhase::Loading)
                {
                    false
                } else {
                    guard.fetch_started = true;
                    true
                }
            };
            if should_fetch {
                fetch_and_update_viewer_window(
                    ctx,
                    api,
                    state,
                    &event.window_id,
                    &event.document_id,
                );
            }
        }
        WindowEventType::WoxViewEvent => {
            let data = match &event.data {
                Value::String(raw) => serde_json::from_str::<Value>(raw).unwrap_or(Value::Null),
                other => other.clone(),
            };
            let handler = data
                .get("Handler")
                .and_then(Value::as_str)
                .unwrap_or_default();
            match handler {
                "retry_load" | "refresh_content" => {
                    let (document, sequence) = {
                        let mut guard = state.lock().unwrap_or_else(|error| error.into_inner());
                        if guard.closed {
                            return;
                        }
                        guard.phase = ViewerPhase::Loading;
                        guard.fetch_started = true;
                        guard.sequence += 1;
                        (guard.document(), guard.sequence)
                    };
                    update_viewer_window(
                        ctx,
                        api,
                        &event.window_id,
                        &event.document_id,
                        document,
                        sequence,
                    );
                    fetch_and_update_viewer_window(
                        ctx,
                        api,
                        state,
                        &event.window_id,
                        &event.document_id,
                    );
                }
                "copy_content" => {
                    let content = {
                        let guard = state.lock().unwrap_or_else(|error| error.into_inner());
                        guard.full_content.clone()
                    };
                    if let Some(content) = content.filter(|content| !content.is_empty()) {
                        api.copy(ctx, CopyParams::text(content));
                    }
                }
                "open_panel" => {
                    let url = {
                        let guard = state.lock().unwrap_or_else(|error| error.into_inner());
                        guard.config.address.base_url.clone()
                    };
                    let result = api.open_url(ctx, OpenUrlOption::new(url));
                    if !result.success {
                        api.show_toast_msg(
                            ctx,
                            ShowToastMsgOption::new(result.err_msg).title(tr(
                                ctx,
                                api,
                                "toast_open_failed",
                            )),
                        );
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn error_result(
    ctx: &Context,
    api: &WoxApi,
    config: Option<&Config>,
    error: &QlError,
) -> QueryResult {
    let mut actions = Vec::new();
    if let (QlError::PermissionBlocked { .. }, Some(config)) = (error, config) {
        let config = config.clone();
        let name = tr(ctx, api, "action_approve_network");
        actions.push(
            api.action(ctx, name, move |ctx, api, _| {
                ensure_network_permission(ctx, api, &config);
                api.refresh_query(ctx, RefreshQueryParam::default());
            })
            .with_icon(action_icon(ACTION_ICON_APPROVE_NETWORK))
            .with_default(true)
            .with_prevent_hide(true),
        );
    }
    QueryResult::new(tr(ctx, api, "error_title"))
        .with_subtitle(describe_error(ctx, api, error))
        .with_icon(icon())
        .with_actions(actions)
}

// ---- Help and command guidance ----

struct HelpSpec {
    usage_key: &'static str,
    desc_key: &'static str,
    /// Text appended directly after the trigger keyword when filling the query.
    /// A leading space separates the command; a trailing space keeps the query
    /// open for an argument.
    rest: &'static str,
}

const HELP_SPECS: &[HelpSpec] = &[
    HelpSpec {
        usage_key: "help_usage_list_all",
        desc_key: "help_desc_list_all",
        rest: " ",
    },
    HelpSpec {
        usage_key: "help_usage_search",
        desc_key: "help_desc_search",
        rest: " ",
    },
    HelpSpec {
        usage_key: "command_running_usage",
        desc_key: "command_running_desc",
        rest: " running",
    },
    HelpSpec {
        usage_key: "command_enabled_usage",
        desc_key: "command_enabled_desc",
        rest: " enabled",
    },
    HelpSpec {
        usage_key: "command_disabled_usage",
        desc_key: "command_disabled_desc",
        rest: " disabled",
    },
    HelpSpec {
        usage_key: "command_log_usage",
        desc_key: "command_log_desc",
        rest: " log ",
    },
    HelpSpec {
        usage_key: "command_help_usage",
        desc_key: "command_help_desc",
        rest: " help",
    },
];

const LOG_COMMAND_REST: &str = " log ";

fn display_trigger_keyword(trigger_keyword: &str) -> &str {
    let trigger = trigger_keyword.trim();
    if trigger.is_empty() {
        DEFAULT_TRIGGER_KEYWORD
    } else {
        trigger
    }
}

fn usage_text(ctx: &Context, api: &WoxApi, template_key: &str, trigger_keyword: &str) -> String {
    let trigger = display_trigger_keyword(trigger_keyword).to_string();
    trf(ctx, api, template_key, &[("{trigger}", trigger)])
}

fn command_query_text(trigger_keyword: &str, rest: &str) -> String {
    let trigger = trigger_keyword.trim();
    if rest.is_empty() {
        trigger.to_string()
    } else {
        format!("{trigger}{rest}")
    }
}

/// Default action that puts the command prefix into Wox's query. Omitted when
/// the host did not provide a trigger keyword, since there is nothing to fill.
fn use_command_action(
    ctx: &Context,
    api: &WoxApi,
    trigger_keyword: &str,
    rest: &str,
) -> Option<QueryResultAction> {
    let trigger = trigger_keyword.trim();
    if trigger.is_empty() {
        return None;
    }
    let query_text = command_query_text(trigger, rest);
    let name = tr(ctx, api, "action_use_command");
    Some(
        api.action(ctx, name, move |ctx, api, _| {
            api.change_query(ctx, PlainQuery::input(query_text.clone()));
        })
        .with_icon(action_icon(ACTION_ICON_TERMINAL))
        .with_default(true)
        .with_prevent_hide(true),
    )
}

/// `ql help`: one row per usage, without loading settings or network access.
fn query_help(ctx: &Context, api: &WoxApi, trigger_keyword: &str) -> QueryResponse {
    let group = tr(ctx, api, "help_group_title");
    let results = HELP_SPECS
        .iter()
        .enumerate()
        .map(|(index, spec)| {
            let mut result =
                QueryResult::new(usage_text(ctx, api, spec.usage_key, trigger_keyword))
                    .with_subtitle(tr(ctx, api, spec.desc_key))
                    .with_icon(icon())
                    .with_score(1000 - index as i64)
                    .with_group(group.clone(), 1000);
            if let Some(action) = use_command_action(ctx, api, trigger_keyword, spec.rest) {
                result = result.with_actions(vec![action]);
            }
            result
        })
        .collect();
    QueryResponse::from_results(results)
}

/// Guidance row for `log` without a numeric task ID.
fn log_invalid_result(ctx: &Context, api: &WoxApi, trigger_keyword: &str) -> QueryResult {
    let usage = usage_text(ctx, api, "command_log_usage", trigger_keyword);
    let mut result = QueryResult::new(tr(ctx, api, "error_log_invalid_id_title"))
        .with_subtitle(trf(
            ctx,
            api,
            "error_log_invalid_id_desc",
            &[("{usage}", usage)],
        ))
        .with_icon(icon());
    if let Some(action) = use_command_action(ctx, api, trigger_keyword, LOG_COMMAND_REST) {
        result = result.with_actions(vec![action]);
    }
    result
}

// ---- Queries ----

enum ListFilter<'a> {
    All,
    Running,
    Enabled,
    Disabled,
    Keyword(&'a str),
}

fn query_list(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    trigger_keyword: &str,
    filter: ListFilter,
) -> QueryResponse {
    ensure_network_permission(ctx, api, config);
    let client = QlClient::new(ctx, api, config);
    let mut tasks = match client.list_tasks() {
        Ok(tasks) => tasks,
        Err(error) => {
            return QueryResponse::from_results(vec![error_result(ctx, api, Some(config), &error)]);
        }
    };
    sort_tasks(&mut tasks);

    let keyword = match &filter {
        ListFilter::Keyword(keyword) => Some(*keyword),
        _ => None,
    };
    let filtered: Vec<&CronTask> = tasks
        .iter()
        .filter(|task| match &filter {
            ListFilter::All => true,
            ListFilter::Running => task.is_running() || task.is_queued(),
            ListFilter::Enabled => task.is_enabled(),
            ListFilter::Disabled => task.is_disabled() && !task.is_running(),
            ListFilter::Keyword(keyword) => matches_keyword(task, keyword),
        })
        .collect();

    if filtered.is_empty() {
        let title = match keyword {
            Some(keyword) => trf(
                ctx,
                api,
                "search_no_results",
                &[("{keyword}", keyword.to_string())],
            ),
            None => tr(ctx, api, "no_tasks"),
        };
        return QueryResponse::from_results(vec![QueryResult::new(title)
            .with_icon(icon())
            .with_actions(vec![open_panel_action(ctx, api, config, true)])]);
    }

    QueryResponse::from_results(
        filtered
            .iter()
            .enumerate()
            .map(|(index, task)| {
                task_result(ctx, api, config, trigger_keyword, task, 1000 - index as i64)
            })
            .collect(),
    )
}

fn log_preview(ctx: &Context, api: &WoxApi, log: &str) -> String {
    let tail = tail_lines(log, LOG_TAIL_LINES, LOG_TAIL_BYTES);
    if tail.trim().is_empty() {
        tr(ctx, api, "log_empty")
    } else {
        format!("```\n{tail}\n```")
    }
}

fn refresh_log_action(ctx: &Context, api: &WoxApi) -> QueryResultAction {
    let name = tr(ctx, api, "action_refresh_log");
    api.action(ctx, name, move |ctx, api, _| {
        api.refresh_query(ctx, RefreshQueryParam::default());
    })
    .with_icon(action_icon(ACTION_ICON_REFRESH))
    .with_default(true)
    .with_prevent_hide(true)
}

fn copy_log_action(ctx: &Context, api: &WoxApi, log: &str) -> QueryResultAction {
    let log = log.to_string();
    let name = tr(ctx, api, "action_copy_log");
    api.action(ctx, name, move |ctx, api, _| {
        api.copy(ctx, CopyParams::text(log.clone()));
    })
    .with_icon(action_icon(ACTION_ICON_COPY))
}

fn back_to_task_list_action(
    ctx: &Context,
    api: &WoxApi,
    trigger_keyword: &str,
) -> QueryResultAction {
    let name = tr(ctx, api, "action_back_to_list");
    let list_query = trigger_query(trigger_keyword, "");
    api.action(ctx, name, move |ctx, api, _| {
        api.change_query(ctx, PlainQuery::input(list_query.clone()));
    })
    .with_icon(action_icon(ACTION_ICON_BACK))
    .with_prevent_hide(true)
}

fn back_to_log_list_action(
    ctx: &Context,
    api: &WoxApi,
    trigger_keyword: &str,
    task_id: i64,
    is_default: bool,
) -> QueryResultAction {
    let name = tr(ctx, api, "action_back_to_log_list");
    let list_query = trigger_query(trigger_keyword, &format!("log {task_id}"));
    api.action(ctx, name, move |ctx, api, _| {
        api.change_query(ctx, PlainQuery::input(list_query.clone()));
    })
    .with_icon(action_icon(ACTION_ICON_BACK))
    .with_default(is_default)
    .with_prevent_hide(true)
}

fn view_log_detail_action(
    ctx: &Context,
    api: &WoxApi,
    trigger_keyword: &str,
    task_id: i64,
    relative_path: &str,
    is_default: bool,
) -> QueryResultAction {
    let query = trigger_query(trigger_keyword, &format!("log {task_id} {relative_path}"));
    let name = tr(ctx, api, "action_view_this_log");
    api.action(ctx, name, move |ctx, api, _| {
        api.change_query(ctx, PlainQuery::input(query.clone()));
    })
    .with_icon(action_icon(ACTION_ICON_LOG))
    .with_default(is_default)
    .with_prevent_hide(true)
}

fn view_log_window_action(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    task: &CronTask,
    source: LogWindowSource,
) -> QueryResultAction {
    let config = config.clone();
    let task = task.clone();
    let name = tr(ctx, api, "action_view_log_window");
    api.action(ctx, name, move |ctx, api, _| {
        open_log_window(ctx, api, &config, &task, source.clone());
    })
    .with_icon(action_icon(ACTION_ICON_LOG))
    .with_prevent_hide(true)
}

/// Whether an error means the panel does not implement the multi-log API
/// (older Qinglong versions), in which case we fall back to the single latest
/// log behavior.
fn log_list_unsupported(error: &QlError) -> bool {
    matches!(error, QlError::Api { code: 404, .. } | QlError::Protocol(_))
        || matches!(
            error,
            QlError::Http {
                status: 404 | 405,
                ..
            }
        )
}

fn fetch_task_for_log(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    client: &QlClient<'_>,
    task_id: i64,
) -> Result<CronTask, Box<QueryResponse>> {
    let tasks = match client.list_tasks() {
        Ok(tasks) => tasks,
        Err(error) => {
            return Err(Box::new(QueryResponse::from_results(vec![error_result(
                ctx,
                api,
                Some(config),
                &error,
            )])));
        }
    };
    match tasks.into_iter().find(|task| task.id == task_id) {
        Some(task) => Ok(task),
        None => Err(Box::new(QueryResponse::from_results(vec![
            QueryResult::new(trf(
                ctx,
                api,
                "search_no_results",
                &[("{keyword}", task_id.to_string())],
            ))
            .with_icon(icon())
            .with_actions(vec![open_panel_action(ctx, api, config, true)]),
        ]))),
    }
}

fn log_not_found_result(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    trigger_keyword: &str,
    task_id: i64,
    selector: &str,
) -> QueryResult {
    QueryResult::new(tr(ctx, api, "log_not_found"))
        .with_subtitle(selector.to_string())
        .with_icon(icon())
        .with_actions(vec![
            back_to_log_list_action(ctx, api, trigger_keyword, task_id, true),
            open_panel_action(ctx, api, config, false),
        ])
}

fn query_log(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    trigger_keyword: &str,
    task_id: i64,
) -> QueryResponse {
    ensure_network_permission(ctx, api, config);
    let client = QlClient::new(ctx, api, config);

    // Fetch the task itself first: this gives us its name and status and also
    // confirms that the task still exists.
    let task = match fetch_task_for_log(ctx, api, config, &client, task_id) {
        Ok(task) => task,
        Err(response) => return *response,
    };

    match client.list_log_files(task_id) {
        Ok(files) if !files.is_empty() => {
            query_log_entries(ctx, api, config, trigger_keyword, &client, &task, &files)
        }
        Ok(_) => query_log_latest(ctx, api, config, trigger_keyword, &client, &task),
        Err(error) if log_list_unsupported(&error) => {
            query_log_latest(ctx, api, config, trigger_keyword, &client, &task)
        }
        Err(error) => {
            QueryResponse::from_results(vec![error_result(ctx, api, Some(config), &error)])
        }
    }
}

fn query_log_entries(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    trigger_keyword: &str,
    client: &QlClient<'_>,
    task: &CronTask,
    files: &[LogFile],
) -> QueryResponse {
    let latest_log = match client.fetch_log(task.id) {
        Ok(log) => log,
        Err(error) => {
            return QueryResponse::from_results(vec![error_result(ctx, api, Some(config), &error)]);
        }
    };

    let results = files
        .iter()
        .enumerate()
        .map(|(index, file)| {
            let is_latest = index == 0;
            let title = trf(
                ctx,
                api,
                "log_entry_title",
                &[
                    ("{name}", task.display_name().to_string()),
                    ("{time}", log_time_label(&file.filename)),
                ],
            );
            let relative_path = file.relative_path();
            let preview = if is_latest {
                WoxPreview::markdown(log_preview(ctx, api, &latest_log))
            } else {
                WoxPreview::text(format!(
                    "{title}\n\n{relative_path}\n\n{}",
                    tr(ctx, api, "log_preview_hint")
                ))
            };
            let mut tails = Vec::new();
            if is_latest {
                tails.push(QueryResultTail::text(tr(ctx, api, "log_latest_label")));
            }
            QueryResult::new(title)
                .with_subtitle(relative_path.clone())
                .with_icon(icon())
                .with_score(1000 - index as i64)
                .with_identity_key(format!("qinglong-log-{}-{}", task.id, relative_path))
                .with_preview(preview)
                .with_tails(tails)
                .with_actions(vec![
                    view_log_detail_action(
                        ctx,
                        api,
                        trigger_keyword,
                        task.id,
                        &relative_path,
                        true,
                    ),
                    view_log_window_action(
                        ctx,
                        api,
                        config,
                        task,
                        LogWindowSource::from_file(file),
                    ),
                    open_panel_action(ctx, api, config, false),
                    back_to_task_list_action(ctx, api, trigger_keyword),
                ])
        })
        .collect();
    QueryResponse::from_results(results)
}

fn query_log_latest(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    trigger_keyword: &str,
    client: &QlClient<'_>,
    task: &CronTask,
) -> QueryResponse {
    let log = match client.fetch_log(task.id) {
        Ok(log) => log,
        Err(error) => {
            return QueryResponse::from_results(vec![error_result(ctx, api, Some(config), &error)]);
        }
    };

    let subtitle = format!(
        "{} · {}",
        tr(ctx, api, task.status_key()),
        last_run_text(ctx, api, config, task)
    );

    QueryResponse::from_results(vec![QueryResult::new(trf(
        ctx,
        api,
        "log_title",
        &[("{name}", task.display_name().to_string())],
    ))
    .with_subtitle(subtitle)
    .with_icon(icon())
    .with_identity_key(format!("qinglong-log-{}", task.id))
    .with_preview(WoxPreview::markdown(log_preview(ctx, api, &log)))
    .with_actions(vec![
        refresh_log_action(ctx, api),
        view_log_window_action(ctx, api, config, task, LogWindowSource::Latest),
        copy_log_action(ctx, api, &log),
        open_panel_action(ctx, api, config, false),
        back_to_task_list_action(ctx, api, trigger_keyword),
    ])])
}

fn query_log_detail(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    trigger_keyword: &str,
    task_id: i64,
    selector: &str,
) -> QueryResponse {
    ensure_network_permission(ctx, api, config);
    let client = QlClient::new(ctx, api, config);

    let task = match fetch_task_for_log(ctx, api, config, &client, task_id) {
        Ok(task) => task,
        Err(response) => return *response,
    };

    let files = match client.list_log_files(task_id) {
        Ok(files) => files,
        Err(error) if log_list_unsupported(&error) => {
            return QueryResponse::from_results(vec![log_not_found_result(
                ctx,
                api,
                config,
                trigger_keyword,
                task_id,
                selector,
            )]);
        }
        Err(error) => {
            return QueryResponse::from_results(vec![error_result(ctx, api, Some(config), &error)]);
        }
    };
    let Some(file) = find_log_file(&files, selector).cloned() else {
        return QueryResponse::from_results(vec![log_not_found_result(
            ctx,
            api,
            config,
            trigger_keyword,
            task_id,
            selector,
        )]);
    };

    let log = match client.fetch_log_file(&file.directory, &file.filename) {
        Ok(log) => log,
        Err(QlError::Auth(detail)) => {
            return QueryResponse::from_results(vec![error_result(
                ctx,
                api,
                Some(config),
                &QlError::LogsScope(detail),
            )]);
        }
        Err(error) => {
            return QueryResponse::from_results(vec![error_result(ctx, api, Some(config), &error)]);
        }
    };

    let title = trf(
        ctx,
        api,
        "log_entry_title",
        &[
            ("{name}", task.display_name().to_string()),
            ("{time}", log_time_label(&file.filename)),
        ],
    );
    let relative_path = file.relative_path();
    let subtitle = format!("{} · {}", tr(ctx, api, task.status_key()), relative_path);

    QueryResponse::from_results(vec![QueryResult::new(title)
        .with_subtitle(subtitle)
        .with_icon(icon())
        .with_identity_key(format!("qinglong-log-{}-{}", task.id, relative_path))
        .with_preview(WoxPreview::markdown(log_preview(ctx, api, &log)))
        .with_actions(vec![
            refresh_log_action(ctx, api),
            view_log_window_action(ctx, api, config, &task, LogWindowSource::from_file(&file)),
            copy_log_action(ctx, api, &log),
            open_panel_action(ctx, api, config, false),
            back_to_log_list_action(ctx, api, trigger_keyword, task.id, false),
        ])])
}

// ---- Homepage widget: task-list ----

const WIDGET_ACTION_OPEN_PANEL: &str = "open-panel";
const WIDGET_ACTION_OPEN_QUERY: &str = "open-query";
const WIDGET_ACTION_APPROVE_NETWORK: &str = "approve-network";

fn widget_action(id: impl Into<String>, title_key: &str) -> WidgetAction {
    WidgetAction {
        id: id.into(),
        title: format!("i18n:{title_key}"),
        ..Default::default()
    }
}

fn ensure_widget_action(
    actions: &mut Vec<WidgetAction>,
    seen: &mut HashSet<String>,
    id: &str,
    title_key: &str,
) -> String {
    if seen.insert(id.to_string()) {
        actions.push(widget_action(id, title_key));
    }
    id.to_string()
}

fn widget_cache_key(request: &WidgetRequest) -> String {
    let mut entries: Vec<(&String, &String)> = request.settings.iter().collect();
    entries.sort();
    let settings = entries
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&");
    format!("{}|{}|{settings}", request.widget_id, request.instance_id)
}

fn widget_guidance_snapshot(
    instance_id: &str,
    title: &str,
    subtitle: Option<&str>,
    approve_network: bool,
) -> WidgetSnapshot {
    let mut actions = Vec::new();
    let mut card_action_ids = Vec::new();
    if approve_network {
        actions.push(widget_action(
            WIDGET_ACTION_APPROVE_NETWORK,
            "action_approve_network",
        ));
        card_action_ids.push(WIDGET_ACTION_APPROVE_NETWORK.to_string());
    }
    WidgetSnapshot {
        instance_id: instance_id.to_string(),
        empty_state: Some(WidgetEmptyState {
            title: title.to_string(),
            subtitle: subtitle.map(str::to_string),
            ..Default::default()
        }),
        actions: Some(actions),
        card_action_ids: Some(card_action_ids),
        ..Default::default()
    }
}

fn widget_error_snapshot(instance_id: &str, detail: &str) -> WidgetSnapshot {
    WidgetSnapshot {
        instance_id: instance_id.to_string(),
        error: Some(detail.to_string()),
        ..Default::default()
    }
}

fn widget_snapshot_for_error(
    ctx: &Context,
    api: &WoxApi,
    instance_id: &str,
    error: &QlError,
) -> WidgetSnapshot {
    let detail = describe_error(ctx, api, error);
    match error {
        QlError::PermissionBlocked { .. } => widget_guidance_snapshot(
            instance_id,
            &tr(ctx, api, "widget_permission_title"),
            Some(&detail),
            true,
        ),
        QlError::NotConfigured => widget_guidance_snapshot(
            instance_id,
            &tr(ctx, api, "error_title"),
            Some(&detail),
            false,
        ),
        _ => widget_error_snapshot(instance_id, &detail),
    }
}

/// Build a `list` template snapshot: running/queued tasks first, then enabled
/// tasks ordered by their next run time.
fn build_task_list_snapshot(
    ctx: &Context,
    api: &WoxApi,
    config: &Config,
    instance_id: &str,
    tasks: &[CronTask],
    limit: usize,
) -> WidgetSnapshot {
    let selected = select_homepage_tasks(tasks, limit);

    let mut actions = Vec::new();
    let mut seen_actions = HashSet::new();
    let card_action_ids = vec![
        ensure_widget_action(
            &mut actions,
            &mut seen_actions,
            WIDGET_ACTION_OPEN_QUERY,
            "widget_action_show_tasks",
        ),
        ensure_widget_action(
            &mut actions,
            &mut seen_actions,
            WIDGET_ACTION_OPEN_PANEL,
            "action_open_panel",
        ),
    ];

    let mut items = Vec::with_capacity(selected.len());
    for task in &selected {
        let busy = task.is_running() || task.is_queued();
        let (primary_id, mut action_ids) = if busy {
            let log_id = ensure_widget_action(
                &mut actions,
                &mut seen_actions,
                &encode_task_widget_action("log", task.id),
                "action_view_log",
            );
            let stop_id = ensure_widget_action(
                &mut actions,
                &mut seen_actions,
                &encode_task_widget_action("stop", task.id),
                "action_stop",
            );
            (log_id.clone(), vec![log_id, stop_id])
        } else {
            let run_id = ensure_widget_action(
                &mut actions,
                &mut seen_actions,
                &encode_task_widget_action("run", task.id),
                "action_run",
            );
            let log_id = ensure_widget_action(
                &mut actions,
                &mut seen_actions,
                &encode_task_widget_action("log", task.id),
                "action_view_log",
            );
            let primary_id = match config.default_action {
                DefaultTaskAction::Run => run_id.clone(),
                DefaultTaskAction::ViewLog => log_id.clone(),
                DefaultTaskAction::ViewScript => ensure_widget_action(
                    &mut actions,
                    &mut seen_actions,
                    &encode_task_widget_action("script", task.id),
                    "action_view_script",
                ),
                DefaultTaskAction::OpenPanel => ensure_widget_action(
                    &mut actions,
                    &mut seen_actions,
                    WIDGET_ACTION_OPEN_PANEL,
                    "action_open_panel",
                ),
            };
            (primary_id, vec![run_id, log_id])
        };
        if !action_ids.contains(&primary_id) {
            action_ids.insert(0, primary_id.clone());
        }

        let schedules = task.schedules();
        let subtitle = if schedules.is_empty() {
            task.command.trim().to_string()
        } else {
            schedules.join(", ")
        };
        let accessory = if task.is_running() {
            Some(tr(ctx, api, "status_running"))
        } else if task.is_queued() {
            Some(tr(ctx, api, "status_queued"))
        } else {
            next_run_text(ctx, api, config, task)
        };

        items.push(WidgetItem {
            id: task.id.to_string(),
            title: task.display_name().to_string(),
            subtitle: (!subtitle.is_empty()).then_some(subtitle),
            accessory,
            action_id: Some(primary_id),
            action_ids: Some(action_ids),
            ..Default::default()
        });
    }

    let empty_state = items.is_empty().then(|| WidgetEmptyState {
        title: tr(ctx, api, "widget_empty_title"),
        subtitle: Some(tr(ctx, api, "widget_empty_subtitle")),
        ..Default::default()
    });

    WidgetSnapshot {
        instance_id: instance_id.to_string(),
        updated_at_ms: Some(now_millis()),
        items: Some(items),
        actions: Some(actions),
        card_action_ids: Some(card_action_ids),
        empty_state,
        ..Default::default()
    }
}

/// Build a `stats` template snapshot with the four mutually exclusive task
/// status counts. Zero is a valid value here, so the card never shows an
/// empty state.
fn build_task_summary_snapshot(
    ctx: &Context,
    api: &WoxApi,
    instance_id: &str,
    tasks: &[CronTask],
) -> WidgetSnapshot {
    let counts = summarize_tasks(tasks);
    let mut actions = Vec::new();
    let mut seen_actions = HashSet::new();
    let card_action_ids = vec![
        ensure_widget_action(
            &mut actions,
            &mut seen_actions,
            WIDGET_ACTION_OPEN_QUERY,
            "widget_action_show_tasks",
        ),
        ensure_widget_action(
            &mut actions,
            &mut seen_actions,
            WIDGET_ACTION_OPEN_PANEL,
            "action_open_panel",
        ),
    ];
    let stats = vec![
        WidgetMetric {
            id: Some("running".to_string()),
            label: Some(tr(ctx, api, "status_running")),
            value: Some(counts.running.to_string()),
            ..Default::default()
        },
        WidgetMetric {
            id: Some("queued".to_string()),
            label: Some(tr(ctx, api, "status_queued")),
            value: Some(counts.queued.to_string()),
            ..Default::default()
        },
        WidgetMetric {
            id: Some("idle".to_string()),
            label: Some(tr(ctx, api, "status_idle")),
            value: Some(counts.idle.to_string()),
            ..Default::default()
        },
        WidgetMetric {
            id: Some("disabled".to_string()),
            label: Some(tr(ctx, api, "status_disabled")),
            value: Some(counts.disabled.to_string()),
            ..Default::default()
        },
    ];
    WidgetSnapshot {
        instance_id: instance_id.to_string(),
        updated_at_ms: Some(now_millis()),
        stats: Some(stats),
        actions: Some(actions),
        card_action_ids: Some(card_action_ids),
        ..Default::default()
    }
}

fn handle_get_widget_snapshots(
    cache: &mut HashMap<String, WidgetSnapshot>,
    ctx: &Context,
    api: &WoxApi,
    option: GetWidgetSnapshotsOption,
) -> GetWidgetSnapshotsResult {
    if option.instances.is_empty() {
        return GetWidgetSnapshotsResult::default();
    }

    let reason = option.refresh_reason();

    // The cards are width-independent. On resize, serve the last successful
    // snapshot from this process when available instead of hitting the network.
    if reason == Some(WidgetReason::Resize)
        && option
            .instances
            .iter()
            .all(|request| cache.contains_key(&widget_cache_key(request)))
    {
        let snapshots = option
            .instances
            .iter()
            .filter_map(|request| cache.get(&widget_cache_key(request)).cloned())
            .collect();
        return GetWidgetSnapshotsResult { snapshots };
    }

    let config = match load_config(ctx, api) {
        Ok(config) => config,
        Err(error) => {
            let snapshots = option
                .instances
                .iter()
                .map(|request| widget_snapshot_for_error(ctx, api, &request.instance_id, &error))
                .collect();
            return GetWidgetSnapshotsResult { snapshots };
        }
    };

    // Only ask for network permission from visible refreshes; background
    // refreshes must stay silent.
    if reason != Some(WidgetReason::Background) && reason != Some(WidgetReason::Resize) {
        ensure_network_permission(ctx, api, &config);
    }

    let client = QlClient::new(ctx, api, &config);
    let tasks = match client.list_tasks() {
        Ok(tasks) => tasks,
        Err(error) => {
            let snapshots = option
                .instances
                .iter()
                .map(|request| widget_snapshot_for_error(ctx, api, &request.instance_id, &error))
                .collect();
            return GetWidgetSnapshotsResult { snapshots };
        }
    };

    let mut snapshots = Vec::with_capacity(option.instances.len());
    for request in &option.instances {
        let snapshot = match request.widget_id.as_str() {
            WIDGET_TASK_LIST => {
                let limit = parse_widget_list_settings(&request.settings);
                build_task_list_snapshot(ctx, api, &config, &request.instance_id, &tasks, limit)
            }
            WIDGET_TASK_SUMMARY => {
                build_task_summary_snapshot(ctx, api, &request.instance_id, &tasks)
            }
            _ => widget_error_snapshot(
                &request.instance_id,
                &format!("unknown widget: {}", request.widget_id),
            ),
        };
        if snapshot.error.is_none() {
            cache.insert(widget_cache_key(request), snapshot.clone());
        }
        snapshots.push(snapshot);
    }

    GetWidgetSnapshotsResult { snapshots }
}

fn show_widget_toast(ctx: &Context, api: &WoxApi, title_key: &str, body: String) {
    api.show_toast_msg(
        ctx,
        ShowToastMsgOption::new(body).title(tr(ctx, api, title_key)),
    );
}

fn show_widget_action_error(ctx: &Context, api: &WoxApi, error: &QlError) {
    show_widget_toast(
        ctx,
        api,
        "toast_action_failed",
        describe_error(ctx, api, error),
    );
}

fn run_task_widget_action(ctx: &Context, api: &WoxApi, action: WidgetActionId) -> bool {
    let config = match load_config(ctx, api) {
        Ok(config) => config,
        Err(error) => {
            show_widget_action_error(ctx, api, &error);
            return false;
        }
    };
    let task_id = match &action {
        WidgetActionId::Run(id)
        | WidgetActionId::Stop(id)
        | WidgetActionId::Log(id)
        | WidgetActionId::Script(id) => *id,
        _ => return false,
    };
    let client = QlClient::new(ctx, api, &config);
    let tasks = match client.list_tasks() {
        Ok(tasks) => tasks,
        Err(error) => {
            show_widget_action_error(ctx, api, &error);
            return false;
        }
    };
    let Some(task) = tasks.iter().find(|task| task.id == task_id) else {
        show_widget_toast(
            ctx,
            api,
            "toast_action_failed",
            tr(ctx, api, "error_task_not_found"),
        );
        return false;
    };

    match action {
        WidgetActionId::Run(_) => match client.task_action("run", task.id) {
            Ok(()) => {
                if config.notify_on_finish {
                    watch_task(ctx, api, task);
                    ensure_alarm(ctx, api);
                }
                api.show_toast_msg(
                    ctx,
                    ShowToastMsgOption::new(trf(
                        ctx,
                        api,
                        "toast_run_started",
                        &[("{name}", task.display_name().to_string())],
                    )),
                );
                true
            }
            Err(error) => {
                show_widget_action_error(ctx, api, &error);
                false
            }
        },
        WidgetActionId::Stop(_) => match client.task_action("stop", task.id) {
            Ok(()) => {
                unwatch_task(ctx, api, task.id);
                api.show_toast_msg(
                    ctx,
                    ShowToastMsgOption::new(trf(
                        ctx,
                        api,
                        "toast_stopped",
                        &[("{name}", task.display_name().to_string())],
                    )),
                );
                true
            }
            Err(error) => {
                show_widget_action_error(ctx, api, &error);
                false
            }
        },
        WidgetActionId::Log(_) => open_log_window(ctx, api, &config, task, LogWindowSource::Latest),
        WidgetActionId::Script(_) => open_script_window(ctx, api, &config, task),
        _ => false,
    }
}

fn handle_run_widget_action(
    ctx: &Context,
    api: &WoxApi,
    option: RunWidgetActionOption,
) -> RunWidgetActionResult {
    let Some(action) = parse_widget_action_id(&option.action_id) else {
        return RunWidgetActionResult { success: false };
    };
    let success = match action {
        WidgetActionId::OpenQuery => {
            let stored = meta_get(ctx, api, META_TRIGGER_KEYWORD).unwrap_or_default();
            let keyword = if stored.trim().is_empty() {
                DEFAULT_TRIGGER_KEYWORD.to_string()
            } else {
                stored.trim().to_string()
            };
            api.change_query(ctx, PlainQuery::input(command_query_text(&keyword, " ")));
            true
        }
        WidgetActionId::OpenPanel => match load_config(ctx, api) {
            Ok(config) => {
                let result = api.open_url(ctx, OpenUrlOption::new(config.address.base_url.clone()));
                if !result.success {
                    api.show_toast_msg(
                        ctx,
                        ShowToastMsgOption::new(result.err_msg).title(tr(
                            ctx,
                            api,
                            "toast_open_failed",
                        )),
                    );
                }
                result.success
            }
            Err(error) => {
                show_widget_action_error(ctx, api, &error);
                false
            }
        },
        WidgetActionId::ApproveNetwork => match load_config(ctx, api) {
            Ok(config) => {
                ensure_network_permission(ctx, api, &config);
                true
            }
            Err(error) => {
                show_widget_action_error(ctx, api, &error);
                false
            }
        },
        other => run_task_widget_action(ctx, api, other),
    };
    RunWidgetActionResult { success }
}

// ---- Plugin entry point ----

#[derive(Default)]
struct QinglongPlugin {
    widget_cache: HashMap<String, WidgetSnapshot>,
}

impl WoxPlugin for QinglongPlugin {
    fn init(&mut self, ctx: &Context, api: &WoxApi, _params: InitParams) -> PluginResult<()> {
        localize_secret(ctx, api);
        db_init(ctx, api);
        api.on_setting_changed(ctx, |ctx, api, key, _value| {
            if key == KEY_CLIENT_SECRET {
                localize_secret(ctx, api);
            }
            if key == KEY_BASE_URL {
                if let Ok(config) = load_config(ctx, api) {
                    ensure_network_permission(ctx, api, &config);
                }
            }
            ensure_alarm(ctx, api);
        });
        ensure_alarm(ctx, api);
        Ok(())
    }

    fn query(&mut self, ctx: &Context, api: &WoxApi, query: Query) -> PluginResult<QueryResponse> {
        // Restore the alarm when settings were filled in while the plugin was
        // not running.
        ensure_alarm(ctx, api);

        let trigger_keyword = query.trigger_keyword.trim().to_string();
        remember_trigger_keyword(ctx, api, &trigger_keyword);

        // Help is static guidance and must stay available before the panel
        // settings are configured.
        let intent = resolve_query(&query.command, &query.search);
        if intent == QueryIntent::Help {
            return Ok(query_help(ctx, api, &trigger_keyword));
        }

        let config = match load_config(ctx, api) {
            Ok(config) => config,
            Err(error) => {
                return Ok(QueryResponse::from_results(vec![error_result(
                    ctx, api, None, &error,
                )]));
            }
        };

        match intent {
            QueryIntent::Help => unreachable!("help was handled before loading settings"),
            QueryIntent::ListAll => Ok(query_list(
                ctx,
                api,
                &config,
                &trigger_keyword,
                ListFilter::All,
            )),
            QueryIntent::Running => Ok(query_list(
                ctx,
                api,
                &config,
                &trigger_keyword,
                ListFilter::Running,
            )),
            QueryIntent::Enabled => Ok(query_list(
                ctx,
                api,
                &config,
                &trigger_keyword,
                ListFilter::Enabled,
            )),
            QueryIntent::Disabled => Ok(query_list(
                ctx,
                api,
                &config,
                &trigger_keyword,
                ListFilter::Disabled,
            )),
            QueryIntent::LogList(task_id) => {
                Ok(query_log(ctx, api, &config, &trigger_keyword, task_id))
            }
            QueryIntent::LogDetail(task_id, selector) => Ok(query_log_detail(
                ctx,
                api,
                &config,
                &trigger_keyword,
                task_id,
                &selector,
            )),
            QueryIntent::InvalidLog => Ok(QueryResponse::from_results(vec![log_invalid_result(
                ctx,
                api,
                &trigger_keyword,
            )])),
            QueryIntent::Search(keyword) => Ok(query_list(
                ctx,
                api,
                &config,
                &trigger_keyword,
                ListFilter::Keyword(&keyword),
            )),
        }
    }

    fn on_alarm(&mut self, ctx: &Context, api: &WoxApi, alarm: PluginAlarm) -> PluginResult<()> {
        if alarm.name == ALARM_NAME {
            poll_watched(ctx, api);
        }
        Ok(())
    }

    fn get_widget_snapshots(
        &mut self,
        ctx: &Context,
        api: &WoxApi,
        option: GetWidgetSnapshotsOption,
    ) -> PluginResult<GetWidgetSnapshotsResult> {
        Ok(handle_get_widget_snapshots(
            &mut self.widget_cache,
            ctx,
            api,
            option,
        ))
    }

    fn run_widget_action(
        &mut self,
        ctx: &Context,
        api: &WoxApi,
        option: RunWidgetActionOption,
    ) -> PluginResult<RunWidgetActionResult> {
        Ok(handle_run_widget_action(ctx, api, option))
    }
}

export_wox_plugin!(QinglongPlugin);
