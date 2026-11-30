//! 外部告警的事件规则（可配置启停与节流窗口）。
//!
//! # 为什么存文件而不是数据库
//! 告警通道刻意不依赖它要监控的组件：数据库挂掉（损坏 / 磁盘满 / 迁移卡死）
//! 恰恰是最该告警的时刻，规则若也在库里，那一刻就读不出来。这里与
//! `alert-webhook` 同目录存一份 JSON，库不可用时仍能按既定规则外发。
//!
//! # 失败时保守回退
//! 文件不存在 / 损坏 / 字段越界 → 用默认规则（全部启用 + 默认窗口），
//! 而不是「没有规则就不发」——漏告警比多一条告警严重得多。
//! 解析失败会在 stderr 留痕，否则运维会以为规则生效了。

use crate::{alert, error::{ApiError, ApiResult}};
use panel_core::PanelError;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// 规则文件名。与 `alert-webhook` 同目录，安装器无需额外建目录。
pub const RULES_FILE: &str = "alert-rules.json";
/// 节流窗口上限：24h。太长等于「配了但永远不会再报」。
pub const MAX_INTERVAL_SECS: u64 = 86400;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub event: String,
    pub enabled: bool,
    pub min_interval_secs: u64,
}

/// 固定事件集合的规则（顺序稳定，便于前端逐行渲染与差异比对）。
pub const EVENTS: [&str; 4] = [
    alert::events::BACKUP_FAILED,
    alert::events::CERT_FAILED,
    alert::events::JOB_FAILED,
    alert::events::LOGIN_LOCKOUT,
];

pub fn defaults() -> Vec<Rule> {
    EVENTS.iter().map(|e| Rule {
        event: (*e).to_string(),
        enabled: true,
        min_interval_secs: alert::DEFAULT_MIN_INTERVAL_SECS,
    }).collect()
}

/// 校验：事件必须在白名单、无重复、窗口在 1..=86400。
/// 未知事件名会让「以为配了告警其实永远不触发」，必须拒绝而不是忽略。
pub fn validate(rules: &[Rule]) -> std::result::Result<(), ApiError> {
    let mut seen = std::collections::HashSet::new();
    for r in rules {
        if !EVENTS.contains(&r.event.as_str()) {
            return Err(ApiError::bad_request("event", format!("未知告警事件：{}", r.event)));
        }
        if !seen.insert(r.event.as_str()) {
            return Err(ApiError::bad_request("event", format!("重复告警事件：{}", r.event)));
        }
        if r.min_interval_secs == 0 || r.min_interval_secs > MAX_INTERVAL_SECS {
            return Err(ApiError::bad_request(
                "min_interval_secs",
                format!("节流窗口需在 1 ~ {MAX_INTERVAL_SECS} 秒之间"),
            ));
        }
    }
    Ok(())
}

/// 规范化：补齐缺失事件、丢弃重复项，保证返回集合恰好覆盖 EVENTS。
/// 这样旧版本写的规则文件新增事件后依然能工作。
pub fn normalize(mut rules: Vec<Rule>) -> Vec<Rule> {
    rules.sort_by(|a, b| a.event.cmp(&b.event));
    rules.dedup_by(|a, b| a.event == b.event);
    for e in EVENTS {
        if !rules.iter().any(|r| r.event == e) {
            rules.push(Rule {
                event: e.to_string(), enabled: true,
                min_interval_secs: alert::DEFAULT_MIN_INTERVAL_SECS,
            });
        }
    }
    rules.sort_by(|a, b| {
        EVENTS.iter().position(|e| *e == a.event).unwrap_or(usize::MAX)
            .cmp(&EVENTS.iter().position(|e| *e == b.event).unwrap_or(usize::MAX))
    });
    rules
}

pub fn load(config_dir: &Path) -> Vec<Rule> {
    let path = config_dir.join(RULES_FILE);
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return defaults(),
        Err(e) => {
            eprintln!("[panel] 告警规则读取失败 {}：{e}（按默认规则执行）", path.display());
            return defaults();
        }
    };
    match serde_json::from_str::<Vec<Rule>>(&raw) {
        Ok(v) if validate(&v).is_ok() => normalize(v),
        Ok(v) => {
            eprintln!("[panel] 告警规则被忽略 {}：字段非法（按默认规则执行），收到 {v:?}", path.display());
            defaults()
        }
        Err(e) => {
            eprintln!("[panel] 告警规则解析失败 {}：{e}（按默认规则执行）", path.display());
            defaults()
        }
    }
}

/// 原子写：先写同目录临时文件再 rename，避免中途断电留下半截 JSON
/// 让下次启动整份规则回退默认（那会在最需要告警的时候悄悄丢掉用户的配置）。
pub fn save(config_dir: &Path, rules: &[Rule]) -> ApiResult<()> {
    validate(rules)?;
    let tmp = config_dir.join(format!(".{RULES_FILE}.tmp-{}", std::process::id()));
    let body = serde_json::to_vec_pretty(rules)
        .map_err(|e| PanelError::Internal(format!("序列化告警规则失败：{e}")))?;
    std::fs::write(&tmp, body)
        .map_err(|e| PanelError::Io(format!("写告警规则失败：{e}")))?;
    if let Err(e) = std::fs::rename(&tmp, config_dir.join(RULES_FILE)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(PanelError::Io(format!("替换告警规则失败：{e}")).into());
    }
    Ok(())
}

/// 查某事件的规则；规则文件里没写时按默认（启用 + 默认窗口）。
pub fn rule_for(rules: &[Rule], event: &str) -> Rule {
    rules.iter().find(|r| r.event == event).cloned().unwrap_or_else(|| Rule {
        event: event.to_string(), enabled: true,
        min_interval_secs: alert::DEFAULT_MIN_INTERVAL_SECS,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("fp-alert-rules-{tag}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&p);
        p
    }

    #[test]
    fn missing_file_uses_all_enabled_defaults() {
        let d = dir("missing");
        let _ = std::fs::remove_file(d.join(RULES_FILE));
        let rules = load(&d);
        assert_eq!(rules.len(), EVENTS.len());
        assert!(rules.iter().all(|r| r.enabled), "缺规则时不能静默关掉告警");
        assert!(rules.iter().all(|r| r.min_interval_secs == alert::DEFAULT_MIN_INTERVAL_SECS));
    }

    #[test]
    fn save_then_load_roundtrip_and_disable_one_event() {
        let d = dir("roundtrip");
        let mut rules = defaults();
        rules[0].enabled = false;
        rules[0].min_interval_secs = 42;
        save(&d, &rules).expect("写规则失败");
        let got = load(&d);
        assert_eq!(got, normalize(rules));
        assert!(!rule_for(&got, alert::events::BACKUP_FAILED).enabled);
        assert_eq!(rule_for(&got, alert::events::BACKUP_FAILED).min_interval_secs, 42);
        assert!(rule_for(&got, alert::events::CERT_FAILED).enabled);
    }

    #[test]
    fn unknown_event_and_bad_window_are_rejected() {
        let mut bad = defaults();
        bad[0].event = "whatever.failed".into();
        assert!(validate(&bad).is_err(), "未知事件不能写进规则（否则永远不会触发）");
        let mut bad = defaults();
        bad[0].min_interval_secs = 0;
        assert!(validate(&bad).is_err());
        let mut bad = defaults();
        bad[0].min_interval_secs = MAX_INTERVAL_SECS + 1;
        assert!(validate(&bad).is_err());
        let mut dup = defaults();
        dup[1].event = dup[0].event.clone();
        assert!(validate(&dup).is_err());
    }

    #[test]
    fn corrupted_file_falls_back_to_defaults_instead_of_silencing() {
        let d = dir("corrupt");
        std::fs::write(d.join(RULES_FILE), "{ not json").unwrap();
        let rules = load(&d);
        assert_eq!(rules, defaults(), "坏文件必须回退默认，不能让全部告警静默");
    }

    #[test]
    fn new_event_is_added_when_older_file_lacks_it() {
        let d = dir("older");
        let mut older = defaults();
        older.pop();
        std::fs::write(d.join(RULES_FILE), serde_json::to_vec(&older).unwrap()).unwrap();
        let rules = load(&d);
        assert_eq!(rules.len(), EVENTS.len(), "旧规则文件缺的事件要按默认补齐");
    }
}
