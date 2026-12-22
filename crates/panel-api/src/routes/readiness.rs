//! 首启就绪检查清单（P1-10）：把部署硬约束产品化为可勾选、可持久的清单。
//!
//! 存储：复用 `settings` 表的 kv（键 `readiness.checks`，值为
//! `{"checks":{"<id>":true,...}}` JSON）。与 dashboard layout 同款：
//! GET 只需登录（概览展示）、PUT 需 `settings.manage`（面板级部署状态）。
//!
//! 容错：GET 对缺失 / 损坏 / 不合法存量值一律回落全未勾选——绝不因脏数据
//! 让概览报错。未知 id 忽略（前向兼容），缺失 id 视为未勾选。
//!
//! 检测项是**只读提示**（`detected`），不覆盖人工勾选：能自动判定的只有一部分，
//! 「已勾选」的语义是运维确认过，不是机器猜的。

use crate::auth::perm;
use crate::error::{ok, ApiError, ApiResult};
use crate::routes::{audit, Auth, Shared};
use axum::{extract::State, Json};
use panel_core::PanelError;
use rusqlite::OptionalExtension;
use serde_json::{json, Map, Value};
use crate::extract::PanelJson;

/// kv 键名。
const K_READINESS: &str = "readiness.checks";

/// 固定清单（顺序即展示顺序）。与前端 readinessItems / openapi 一一对应；
/// 任一端新增项时须三端同步，并更新守卫。
pub const CHECK_IDS: [&str; 6] = [
    "owner_created",
    "reverse_proxy",
    "tls",
    "mfa",
    "restore_drill",
    "alert_watch",
];

fn empty_checks() -> Map<String, Value> {
    CHECK_IDS.iter().map(|id| ((*id).to_string(), Value::Bool(false))).collect()
}

/// 归一化存量值：只保留白名单 id，值必须是 bool；缺失/脏数据 => false。
fn normalize_checks(v: &Value) -> Map<String, Value> {
    let obj = v.get("checks").and_then(Value::as_object);
    let mut out = empty_checks();
    if let Some(m) = obj {
        for id in CHECK_IDS {
            if let Some(b) = m.get(id).and_then(Value::as_bool) {
                out.insert(id.to_string(), Value::Bool(b));
            }
        }
    }
    out
}

/// 校验 PUT body：只接受白名单 id 的 bool，不接受未知 id / 非 bool / 非对象。
fn parse_checks(body: &Value) -> Result<Map<String, Value>, String> {
    let obj = body
        .get("checks")
        .and_then(Value::as_object)
        .ok_or_else(|| "缺少 checks 对象".to_string())?;
    for k in obj.keys() {
        if !CHECK_IDS.contains(&k.as_str()) {
            return Err(format!("未知检查项 `{k}`"));
        }
    }
    let mut out = empty_checks();
    for id in CHECK_IDS {
        match obj.get(id) {
            Some(Value::Bool(b)) => { out.insert(id.to_string(), Value::Bool(*b)); }
            Some(_) => return Err(format!("检查项 `{id}` 必须是布尔值")),
            None => {} // 缺失视为 false，便于前端只提交部分字段时也有确定语义
        }
    }
    Ok(out)
}

fn ready_of(checks: &Map<String, Value>) -> bool {
    CHECK_IDS.iter().all(|id| checks.get(*id).and_then(Value::as_bool).unwrap_or(false))
}

fn detected_of(state: &Shared, mfa_enabled: bool) -> Value {
    // 只报告能诚实判定的事实；无法可靠判定的项不给 detected，避免假绿。
    // owner_created / reverse_proxy / restore_drill 无法仅凭面板状态可靠判定，不下发。
    json!({
        "tls": state.tls_active(),
        "mfa": mfa_enabled,
        "alert_watch": state.alert.is_some(),
        "localhost_only": state.localhost_only,
    })
}

async fn current_user_mfa(state: &Shared, user_id: i64) -> bool {
    state.pool.with(move |conn| {
        conn.query_row(
            "SELECT mfa_enabled_at FROM users WHERE id = ?1",
            rusqlite::params![user_id],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()
        .map(|opt| opt.flatten().is_some())
        .map_err(|e| PanelError::Database(e.to_string()))
    }).await.unwrap_or(false)
}

pub async fn get(State(state): State<Shared>, Auth(s): Auth) -> ApiResult<Json<Value>> {
    let raw: Option<String> = state
        .pool
        .with(|conn| {
            conn.query_row(
                "SELECT value_json FROM settings WHERE key = ?1",
                [K_READINESS],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await?;

    let checks = raw
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .map(|v| normalize_checks(&v))
        .unwrap_or_else(empty_checks);

    let mfa = current_user_mfa(&state, s.user_id).await;
    let ready = ready_of(&checks);
    let checked = checks.values().filter(|v| v.as_bool() == Some(true)).count();
    Ok(ok(json!({
        "ready": ready,
        "checked": checked,
        "total": CHECK_IDS.len(),
        "checks": checks,
        "detected": detected_of(&state, mfa),
    })))
}

pub async fn put(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(body): PanelJson<Value>,
) -> ApiResult<Json<Value>> {
    crate::auth::require(&s, perm::SETTINGS_MANAGE)?;

    let checks = parse_checks(&body).map_err(|e| ApiError::bad_request("checks", e))?;
    let value = serde_json::to_string(&json!({ "checks": &checks }))
        .map_err(|e| ApiError::new(10999, axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let key = K_READINESS.to_string();
    state
        .db
        .exec(move |conn| {
            conn.execute(
                "INSERT INTO settings(key, value_json) VALUES(?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                rusqlite::params![key, value],
            )
            .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: 1 })
        })
        .await?;

    let ready = ready_of(&checks);
    let checked = checks.values().filter(|v| v.as_bool() == Some(true)).count();
    audit(&state, &s, "settings.readiness_put", K_READINESS, if ready { "ready" } else { "not_ready" }).await;

    let mfa = current_user_mfa(&state, s.user_id).await;
    Ok(ok(json!({
        "ready": ready,
        "checked": checked,
        "total": CHECK_IDS.len(),
        "checks": checks,
        "detected": detected_of(&state, mfa),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn check_ids_are_stable_and_unique() {
        let mut seen = std::collections::HashSet::<&str>::new();
        for id in CHECK_IDS {
            assert!(seen.insert(id), "重复 id: {id}");
            assert!(!id.is_empty());
        }
        assert_eq!(CHECK_IDS.len(), 6);
        assert_eq!(CHECK_IDS, ["owner_created", "reverse_proxy", "tls", "mfa", "restore_drill", "alert_watch"]);
    }

    #[test]
    fn normalize_missing_or_dirty_returns_all_false() {
        let out = normalize_checks(&json!({}));
        assert_eq!(out.len(), 6);
        assert!(out.values().all(|v| v == &Value::Bool(false)));

        let dirty = normalize_checks(&json!({"checks": {"owner_created": true, "tls": "yes", "unknown": true}}));
        assert_eq!(dirty.get("owner_created"), Some(&Value::Bool(true)));
        assert_eq!(dirty.get("tls"), Some(&Value::Bool(false))); // 非 bool => 回落
        assert!(!dirty.contains_key("unknown"));
    }

    #[test]
    fn parse_accepts_known_bool_and_rejects_bad_shape() {
        let ok = parse_checks(&json!({"checks": {"owner_created": true, "mfa": false}})).expect("合法");
        assert_eq!(ok.get("owner_created"), Some(&Value::Bool(true)));
        assert_eq!(ok.get("mfa"), Some(&Value::Bool(false)));
        assert_eq!(ok.get("tls"), Some(&Value::Bool(false))); // 缺失视为 false

        assert!(parse_checks(&json!({})).is_err());
        assert!(parse_checks(&json!({"checks": {"owner_created": "true"}})).is_err());
        assert!(parse_checks(&json!({"checks": {"nope": true}})).is_err());
    }

    #[test]
    fn ready_only_when_all_checked() {
        let mut c = empty_checks();
        assert!(!ready_of(&c));
        for id in CHECK_IDS { c.insert((*id).to_string(), Value::Bool(true)); }
        assert!(ready_of(&c));
        c.insert("tls".into(), Value::Bool(false));
        assert!(!ready_of(&c));
    }
}
