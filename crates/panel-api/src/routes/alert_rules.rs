//! 外部告警规则的查询与更新端点。
//!
//! 规则与 webhook 地址一样存文件（见 `alert_rules` 模块说明）：数据库挂掉时
//! 告警必须仍然工作。未配置告警通道时 GET 仍返回默认规则但标记 `configured=false`，
//! PUT 明确拒绝——避免用户改了一堆规则却以为已经生效。

use crate::{
    alert::AlertSink,
    alert_rules::{self, Rule},
    auth::perm,
    error::{ok, ApiError, ApiResult},
    routes::{audit, Auth, Shared},
};
use axum::{extract::State, Json};
use serde::Deserialize;
use crate::extract::PanelJson;

#[derive(Debug, Deserialize)]
pub struct RulesReq {
    pub rules: Vec<Rule>,
}

/// 告警通道是否已配置（有地址才谈得上规则生效）。
fn sink_of(state: &Shared) -> Option<&AlertSink> {
    state.alert.as_deref()
}

pub async fn get_rules(
    State(state): State<Shared>, Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_VIEW)?;
    let configured = sink_of(&state).is_some();
    let rules = match sink_of(&state) {
        Some(sink) => alert_rules::load(sink.config_dir()),
        None => alert_rules::defaults(),
    };
    Ok(ok(serde_json::json!({ "configured": configured, "rules": rules })))
}

pub async fn put_rules(
    State(state): State<Shared>, Auth(s): Auth, PanelJson(req): PanelJson<RulesReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_MANAGE)?;
    let sink = sink_of(&state).ok_or_else(|| ApiError::bad_request(
        "alert", "未配置外部告警通道，规则暂不生效",
    ))?;
    alert_rules::validate(&req.rules)?;
    // 必须覆盖全部事件：少一条就等于用默认值补，用户关掉的开关可能悄悄回来。
    let events: Vec<&str> = req.rules.iter().map(|r| r.event.as_str()).collect();
    for e in alert_rules::EVENTS {
        if !events.contains(&e) {
            return Err(ApiError::bad_request("rules", format!("缺少事件规则：{e}")));
        }
    }
    let rules = alert_rules::normalize(req.rules);
    alert_rules::save(sink.config_dir(), &rules)?;
    audit(&state, &s, "alert_rules.update", "self", "ok").await;
    Ok(ok(serde_json::json!({ "ok": true, "rules": rules })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert;
    use axum::Json;

    fn session() -> crate::auth::Session {
        crate::auth::Session {
            user_id: 1,
            username: "owner".into(),
            role: "owner".into(),
            permissions: vec![perm::SYSTEM_VIEW.into(), perm::SYSTEM_MANAGE.into()],
            allowed_roots: vec![],
            ip: "127.0.0.1".into(),
            created_at: 0,
            last_seen: 0,
            expires_at: i64::MAX,
        
            elevated_until: 0,
        }
    }

    /// 端点必须真的写文件（不是只回一个 ok），且规则模块是唯一事实源。
    #[test]
    fn put_rules_writes_through_shared_rule_module() {
        let prod = panel_testutil::production_source(include_str!("alert_rules.rs"));
        assert_eq!(prod.matches("alert_rules::save(").count(), 1,
            "规则更新必须恰好写一次文件");
        assert_eq!(prod.matches("alert_rules::validate(").count(), 1,
            "规则更新前必须校验事件白名单与窗口范围");
        assert!(prod.contains("未配置外部告警通道"),
            "未配置通道时必须明确拒绝，不能假装规则已生效");
    }

    #[tokio::test]
    async fn get_reports_unconfigured_with_defaults_when_no_sink() {
        let state = std::sync::Arc::new(crate::test_support::mock_app_state());
        let Json(v) = get_rules(State(state), Auth(session())).await.unwrap();
        assert_eq!(v["data"]["configured"], false);
        assert_eq!(v["data"]["rules"].as_array().unwrap().len(), alert_rules::EVENTS.len());
        assert!(v["data"]["rules"].as_array().unwrap().iter().all(|r| r["enabled"] == true));
    }

    #[tokio::test]
    async fn put_rejects_when_no_sink_instead_of_pretending_saved() {
        let state = std::sync::Arc::new(crate::test_support::mock_app_state());
        let err = put_rules(
            State(state), Auth(session()), PanelJson(RulesReq { rules: alert_rules::defaults() }),
        ).await.unwrap_err();
        assert_eq!(err.code, 10001);
        assert!(err.detail.unwrap()["reason"].as_str().unwrap().contains("未配置外部告警通道"));
    }

    #[tokio::test]
    async fn put_writes_rules_to_the_same_dir_as_the_webhook_file() {
        let dir = std::env::temp_dir().join(format!("fp-alert-rules-route-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join(alert::WEBHOOK_FILE), "https://example.com/hook\n").unwrap();
        let sink = alert::AlertSink::load(&dir).expect("合法 webhook 应加载成功");
        let mut st = crate::test_support::mock_app_state();
        st.alert = Some(std::sync::Arc::new(sink));
        let state = std::sync::Arc::new(st);

        let mut rules = alert_rules::defaults();
        rules[0].enabled = false;
        rules[0].min_interval_secs = 42;
        let Json(v) = put_rules(
            State(state), Auth(session()), PanelJson(RulesReq { rules: rules.clone() }),
        ).await.unwrap();
        assert_eq!(v["data"]["ok"], true);

        let saved = alert_rules::load(&dir);
        assert!(!alert_rules::rule_for(&saved, &rules[0].event).enabled);
        assert_eq!(alert_rules::rule_for(&saved, &rules[0].event).min_interval_secs, 42);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
