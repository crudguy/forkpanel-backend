//! 错误码与 HTTP 映射（设计方案 §3.4 错误码分段）。

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use panel_core::PanelError;
use serde_json::json;

/// handler 统一返回类型。注意：**不是** `panel_core::Result`（它只有 1 个泛型参数，
/// 固定第二参数为 PanelError）。handler 必须把领域错误经 `From<PanelError>` 转成 ApiError。
pub type ApiResult<T> = Result<T, ApiError>;

/// 统一错误：携带错误码、人类可读消息与可选明细
#[derive(Debug)]
pub struct ApiError {
    pub code: u32,
    pub status: StatusCode,
    pub message: String,
    pub detail: Option<serde_json::Value>,
}

impl ApiError {
    pub fn new(code: u32, status: StatusCode, message: impl Into<String>) -> Self {
        Self { code, status, message: message.into(), detail: None }
    }
    pub fn with_detail(mut self, d: serde_json::Value) -> Self { self.detail = Some(d); self }

    pub fn bad_request(field: &'static str, reason: impl Into<String>) -> Self {
        Self::new(10001, StatusCode::BAD_REQUEST, "invalid input")
            .with_detail(json!({ "field": field, "reason": reason.into() }))
    }
    pub fn unauthorized() -> Self { Self::new(10002, StatusCode::UNAUTHORIZED, "not authenticated") }
    pub fn forbidden(perm: &'static str) -> Self {
        Self::new(10003, StatusCode::FORBIDDEN, "permission denied")
            .with_detail(json!({ "required": perm }))
    }
    pub fn not_found(what: impl Into<String>) -> Self {
        Self::new(10004, StatusCode::NOT_FOUND, what.into())
    }
    pub fn conflict(what: impl Into<String>) -> Self {
        Self::new(10005, StatusCode::CONFLICT, what.into())
    }
    pub fn too_many_requests(retry_after: u64) -> Self {
        Self::new(10006, StatusCode::TOO_MANY_REQUESTS, "rate limited")
            .with_detail(json!({ "retry_after_secs": retry_after }))
    }
    pub fn read_only() -> Self { Self::new(10007, StatusCode::FORBIDDEN, "read-only mode") }
    pub fn csrf() -> Self { Self::new(10008, StatusCode::FORBIDDEN, "csrf token missing or invalid") }
    pub fn unsupported(what: impl Into<String>) -> Self {
        Self::new(10009, StatusCode::NOT_IMPLEMENTED, what.into())
    }
    /// 首启引导令牌无效/已过期/已使用（10010 专用于 MFA 动态口令，见 `mfa_required`）
    pub fn bootstrap_invalid() -> Self {
        Self::new(10011, StatusCode::UNAUTHORIZED, "bootstrap token invalid or expired")
    }
    /// 账户已启用 MFA，但登录请求没带动态口令（10010）。
    ///
    /// ⚠ 必须是**独立错误码**，不能退回 10001：前端要靠 code 决定是否显示
    /// 「动态口令」输入框，不可能去猜 `detail.reason` 的中文文案。这个码
    /// 从设计阶段就为 MFA 预留，此前登录分支错用了 10001，导致用户看到
    /// 「请提供动态口令」却永远等不到输入框（2026-12-08 真机反馈）。
    pub fn mfa_required() -> Self {
        Self::new(10010, StatusCode::BAD_REQUEST, "mfa code required")
            .with_detail(json!({ "field": "totp" }))
    }
    /// MFA 恢复码消费**未能落库**（10012）。
    /// 此时**绝不能放行**：消费记录没写进去 = 这个恢复码仍在库里、可无限次复用，
    /// 等于把一次性恢复码变成永久口令，MFA 第二因子被架空。
    pub fn mfa_recovery_persist_failed() -> Self {
        Self::new(
            10012,
            StatusCode::INTERNAL_SERVER_ERROR,
            "mfa recovery code consumed in memory but not persisted; login refused",
        )
    }
}

/// `PanelError::Io` → 面向用户的中文原因。
///
/// `Io` 的 detail 是 `format!("{ctx}: {e}")` 的**英文**串（如
/// `write tmp: Permission denied (os error 13)`），而前端 `errorText` 的纪律是
/// 「message 含中文才透出，英文一律回落成『文件操作失败』」——于是权限、磁盘、
/// 路径三类完全不同的故障在界面上长成同一句话，用户只能反复重试。
/// 在唯一的错误映射点把最常见的内核 errno 翻成可操作的中文；
/// 认不出的原因也照录原文，宁可带英文也不能把**唯一线索**丢掉。
fn io_failure_message(detail: &str) -> String {
    // 顺序有讲究：`Permission denied` 与 `Operation not permitted` 是两类
    // （EACCES/EPERM），文案都指向权限，不必细分。
    const KNOWN: [(&str, &str); 13] = [
        ("Permission denied", "权限不足（目标不可写或需要 root）"),
        ("Operation not permitted", "操作被系统拒绝（权限或挂载限制）"),
        ("Read-only file system", "文件系统只读，无法写入"),
        ("No space left on device", "磁盘空间不足"),
        ("No such file or directory", "文件或目录不存在"),
        ("Is a directory", "目标是目录，不能按文件写入"),
        ("Not a directory", "路径中有一段不是目录"),
        ("Directory not empty", "目录非空"),
        ("File exists", "目标已存在"),
        ("Text file busy", "文件正被其他进程占用"),
        ("Too many open files", "打开的文件过多（超过进程上限）"),
        ("Input/output error", "磁盘 I/O 错误"),
        ("Filename too long", "文件名过长"),
    ];
    // 判「是否已有中文语境」必须看**原文**：errno 被翻成中文后 out 必然含中文，
    // 拿它判断会把纯英文 errno 误认成中文语境，丢掉「文件操作失败：」主语。
    let had_chinese = detail.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c));
    let mut out = detail.to_string();
    let mut translated = false;
    for (en, zh) in KNOWN {
        if out.contains(en) {
            out = out.replace(en, zh);
            translated = true;
        }
    }
    // 常见形态是「中文语境 + 英文 errno」：如 SSH 改端口的
    // 「写入失败，原配置未改动（备份 …）：Read-only file system (os error 30)」。
    // 只替换 errno 词还不够，`(os error 30)` 尾巴仍在；中文化后统一剥掉。
    if translated {
        out = strip_os_error_suffix(&out);
    }
    // 构造侧自己写了中文语境就原样透出（前端只要求含中文），不再套
    // 第二层「文件操作失败：」；纯英文 errno 则补一层，让兜底句子有主语。
    if had_chinese {
        out
    } else {
        format!("文件操作失败：{out}")
    }
}

/// 去掉已被中文化的 errno 尾缀 `(os error N)`；找不到的 errno 保留原文。
fn strip_os_error_suffix(s: &str) -> String {
    let mut out = s.to_string();
    while let Some(i) = out.find("(os error ") {
        let Some(j) = out[i..].find(')') else { break };
        // 前一个空格属于尾缀（"… denied (os error 13)"）
        let start = if i > 0 && out.as_bytes()[i - 1] == b' ' { i - 1 } else { i };
        out.replace_range(start..i + j + 1, "");
    }
    out
}

/// 领域错误 → HTTP 错误的**唯一**映射点，保证错误码在前后端一致
impl From<PanelError> for ApiError {
    fn from(e: PanelError) -> Self {
        let code = e.code();
        let status = match code {
            10001 => StatusCode::BAD_REQUEST,
            10003 => StatusCode::FORBIDDEN,
            10004 => StatusCode::NOT_FOUND,
            10005 => StatusCode::CONFLICT,
            10009 => StatusCode::NOT_IMPLEMENTED,
            30000 => StatusCode::BAD_GATEWAY,      // 外部命令失败
            40002 => StatusCode::UNPROCESSABLE_ENTITY, // 配置校验失败（nginx -t）
            50001 => StatusCode::BAD_REQUEST,      // 路径越界
            50002 => StatusCode::INTERNAL_SERVER_ERROR, // 文件 / IO 失败
            60000 => StatusCode::INTERNAL_SERVER_ERROR,
            80003 => StatusCode::GATEWAY_TIMEOUT,
            10999 => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let detail = match &e {
            PanelError::Validation { field, reason } => Some(json!({"field": field, "reason": reason})),
            PanelError::Command { bin, detail } => Some(json!({"bin": bin, "stderr": detail})),
            PanelError::ConfigInvalid { detail } => Some(json!({"output": detail})),
            PanelError::PermissionDenied(p) => Some(json!({"required": p})),
            _ => None,
        };
        let message = match &e {
            PanelError::Io(detail) => io_failure_message(detail),
            _ => e.to_string(),
        };
        Self { code, status, message, detail }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // 安全：不回显内部堆栈；外部命令输出已在构造侧过 panel_core::sanitize
        // （临时目录/ACME 账户/邮箱脱敏 + 限长，见 ci/check-error-sanitize.py）
        let body = json!({
            "code": self.code,
            "message": self.message,
            "data": null,
            "detail": self.detail,
        });
        (self.status, Json(body)).into_response()
    }
}

/// 成功响应包装。注意：不实现 From<T>，避免业务值被静默包装而绕过审计。
pub fn ok<T: serde::Serialize>(data: T) -> axum::response::Json<serde_json::Value> {
    Json(json!({ "code": 0, "message": "ok", "data": data }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_error_maps_to_segment() {
        let e: ApiError = PanelError::PathEscape("../../etc/passwd".into()).into();
        assert_eq!(e.code, 50001);
        assert_eq!(e.status, StatusCode::BAD_REQUEST);

        let e: ApiError = PanelError::PermissionDenied("site.manage").into();
        assert_eq!(e.code, 10003);
        assert_eq!(e.status, StatusCode::FORBIDDEN);

        let e: ApiError = PanelError::Unsupported("firewall.apply").into();
        assert_eq!(e.code, 10009);
        assert_eq!(e.status, StatusCode::NOT_IMPLEMENTED);
    }

    #[test]
    fn config_invalid_is_422() {
        let e: ApiError = PanelError::ConfigInvalid { detail: "nginx: [emerg] unknown directive".into() }.into();
        assert_eq!(e.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[test]
    fn csrf_and_readonly_codes() {
        assert_eq!(ApiError::csrf().code, 10008);
        assert_eq!(ApiError::read_only().code, 10007);
    }

    /// 10010 是前端显示「动态口令输入框」的唯一判据，必须与 10001 严格区分。
    #[test]
    fn mfa_required_uses_reserved_10010() {
        let e = ApiError::mfa_required();
        assert_eq!(e.code, 10010);
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
        assert_eq!(e.detail.as_ref().and_then(|d| d.get("field")).and_then(|v| v.as_str()), Some("totp"));
        assert_ne!(e.code, ApiError::bad_request("totp", "x").code,
            "缺动态口令不能和普通参数错误同码，否则前端无从判断该展开哪个输入框");
        assert_ne!(e.code, ApiError::bootstrap_invalid().code,
            "10011 已给首启令牌，10010 不能被它占用");
    }

    /// 文件/IO 错误必须带得出「为什么」：前端只透出含中文的 message，
    /// 直接给 `io: write tmp: Permission denied` 会被压成「文件操作失败」。
    #[test]
    fn io_error_tells_permission_reason() {
        let e: ApiError = PanelError::Io("write tmp: Permission denied (os error 13)".into()).into();
        assert_eq!(e.code, 50002);
        assert!(e.message.starts_with("文件操作失败："), "{}", e.message);
        assert!(e.message.contains("权限不足（目标不可写或需要 root）"), "{}", e.message);
        assert!(e.message.contains("write tmp"), "失败位置（哪个文件）要留着：{}", e.message);
        assert!(!e.message.contains("io:"), "内部前缀不该出现在用户文案里：{}", e.message);
        assert!(!e.message.contains("os error"), "{}", e.message);
    }

    #[test]
    fn io_error_covers_disk_and_path_failures() {
        let enospc: ApiError = PanelError::Io("write tmp: No space left on device (os error 28)".into()).into();
        assert!(enospc.message.contains("磁盘空间不足"), "{}", enospc.message);

        let enoent: ApiError = PanelError::Io("open /etc/nginx/nginx.conf: No such file or directory (os error 2)".into()).into();
        assert!(enoent.message.contains("文件或目录不存在"), "{}", enoent.message);

        let eisdir: ApiError = PanelError::Io("write: Is a directory (os error 21)".into()).into();
        assert!(eisdir.message.contains("目标是目录"), "{}", eisdir.message);
    }

    /// 构造侧已经写成中文句子时原样保留（别再套一层「文件操作失败：」）。
    #[test]
    fn io_error_keeps_chinese_context() {
        let e: ApiError = PanelError::Io("读备份目录失败：目录不可访问".into()).into();
        assert_eq!(e.message, "读备份目录失败：目录不可访问");
    }

    /// 真实生产形态：中文语境 + 英文 errno（SSH 改端口的 drop-in 写入）。
    /// 只把 errno 翻成中文还不够，`(os error 30)` 尾巴留着照样看不懂。
    #[test]
    fn io_error_translates_errno_inside_chinese_context() {
        let e: ApiError = PanelError::Io(
            "写入失败，原配置未改动（备份 /tmp/sshd.bak）：Read-only file system (os error 30)".into()
        ).into();
        assert_eq!(e.message, "写入失败，原配置未改动（备份 /tmp/sshd.bak）：文件系统只读，无法写入");
        assert!(!e.message.contains("os error"), "{}", e.message);
        assert!(!e.message.contains("Read-only"), "{}", e.message);
    }

    /// 认不出的 errno 也要把原文带出来——宁可夹英文，也不能只剩一句「文件操作失败」。
    #[test]
    fn io_error_unknown_reason_is_carried_through() {
        let e: ApiError = PanelError::Io("weird failure xyz".into()).into();
        assert_eq!(e.message, "文件操作失败：weird failure xyz");
    }
}
