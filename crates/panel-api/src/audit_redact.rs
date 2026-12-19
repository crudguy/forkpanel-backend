//! 审计 `detail_json` 落库前的敏感键脱敏（2026-12-19 复盘 S1）。
//!
//! 背景：`routes::audit_actor` 把调用方传入的 `detail_json` 原样落 append-only
//! 审计表，只能靠调用方纪律保证不塞口令/token。将来任一 handler 若把请求体片段
//! 记入审计，就会静默落库，且哈希链 + append-only 难以撤回。这里在唯一写入口
//! 统一做一次递归脱敏，把"靠纪律"变成"靠机制"。
//!
//! 放在 panel-api 而非 panel-core：panel-core 定位是「零 IO 依赖」，serde_json 目前
//! 仅作 dev-dependency；审计 detail 是 API 层concern，panel-api 已把 serde_json
//! 作为生产依赖，无需为核心层新增依赖。

/// 敏感键匹配用小写子串，覆盖 `password`/`Password`/`api_token`/`new_secret` 等变体。
/// 命中即整值替换，不解析值内容——保留字段名与结构，排障仍知道"这里有个口令字段"，
/// 只是看不到值。非敏感字段原样保留，诊断价值不丢。
pub const AUDIT_SENSITIVE_KEYS: &[&str] = &[
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "authorization", "credential", "private_key", "mnemonic", "recovery_code",
];

/// 对已解析的 JSON 值递归脱敏；返回新值，不修改入参。
pub fn redact_json_value(v: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, val) in map {
                let lower = k.to_ascii_lowercase();
                let sensitive = AUDIT_SENSITIVE_KEYS.iter().any(|s| lower.contains(s));
                if sensitive {
                    out.insert(k, Value::String("<redacted>".into()));
                } else {
                    out.insert(k, redact_json_value(val));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(redact_json_value).collect()),
        other => other,
    }
}

/// 对 JSON 字符串脱敏；非法 JSON 原样返回（不阻断审计，调用方保证合法 JSON）。
pub fn redact_audit_detail(raw: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(v) => serde_json::to_string(&redact_json_value(v)).unwrap_or_else(|_| raw.to_string()),
        Err(_) => raw.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_sensitive_keys_recursively() {
        let raw = r#"{"username":"alice","password":"hunter2","nested":{"api_token":"abc","ok":1},"arr":[{"secret":"x"},{"safe":"y"}]}"#;
        let got = redact_audit_detail(raw);
        assert!(got.contains("alice"), "非敏感字段原样保留：{got}");
        assert!(got.contains("\"ok\":1"), "嵌套非敏感字段保留：{got}");
        assert!(got.contains("\"safe\":\"y\""), "数组内非敏感字段保留：{got}");
        assert!(!got.contains("hunter2") && !got.contains("abc") && !got.contains("\"x\""),
            "所有敏感值必须脱敏：{got}");
        assert_eq!(got.matches("<redacted>").count(), 3, "三处敏感键各脱敏一次：{got}");
    }

    #[test]
    fn matches_sensitive_key_case_insensitively() {
        let got = redact_audit_detail(r#"{"Password":"p","NEW_SECRET":"s","authorization":"Bearer x"}"#);
        assert_eq!(got.matches("<redacted>").count(), 3, "大小写/前缀变体都要命中：{got}");
    }

    #[test]
    fn keeps_non_sensitive_reasons() {
        // 登录失败审计的 reason/attempts/ua 不含敏感键，必须原样保留诊断价值
        let raw = r#"{"reason":"bad_password_attempt","attempts":11,"ua":"curl/8"}"#;
        let got = redact_audit_detail(raw);
        let v: serde_json::Value = serde_json::from_str(&got).unwrap();
        assert_eq!(v["reason"], "bad_password_attempt", "reason 值不该被脱敏：{got}");
        assert_eq!(v["attempts"], 11);
        assert_eq!(v["ua"], "curl/8");
        assert!(!got.contains("<redacted>"), "无非敏感键被误脱敏：{got}");
    }

    #[test]
    fn invalid_json_passes_through() {
        let raw = "not json {";
        assert_eq!(redact_audit_detail(raw), raw, "非法 JSON 原样返回，不阻断审计");
    }
}
