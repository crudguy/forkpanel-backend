//! 公网暴露向导的 API（域名反代 + 防火墙白名单 + TLS）。
//!
//! ## 为什么需要这组端点
//!
//! 面板默认只监听 `127.0.0.1`（零暴露默认）。要让小白用户"免命令行地开公网"，
//! 只能把 `deploy/expose-public.sh` 的能力搬到网页上——但**绝不重写**它的
//! fail-closed 逻辑（拒 `0.0.0.0/0`、拒已裸奔时再装反代、端口探测不可信即拒）。
//! 本模块是**薄壳**：校验入参 → 拼 argv → 经 `crate::blocking::run_sync_in_blocking(Bin::Bash)` 调脚本。
//!
//! ## 状态从哪来
//!
//! 脚本不写状态文件，状态就体现在它落的两个文件上：
//! - `/etc/nginx/conf.d/forkpanel-public-access.conf` 存在 = 正在对外暴露；
//! - `panel.service.d/panel-tls.conf` 存在 = 启用了 HTTPS 终结。
//!
//! 故 `status` 直接探测两者（经 `panel_os::paths` 抽象，业务层不硬编码路径），
//! 刻意**不改脚本去额外写状态文件**——那会让 `ci/e2e-expose-public.sh` 的
//! 逐条断言面跟着变，收益不抵风险。
//!
//! ## 安全要点
//!
//! ① 能力门：`EXPOSE_MANAGE` 不支持即 501（前端据此置灰，三处口径一致）；
//! ② 权限：`system.manage`（开启公网暴露等同于系统级运维动作）；
//! ③ 写操作自动经 `guard_write` 的 CSRF 校验（挂在 `authed` 路由链上）；
//! ④ **只读模式拒绝**：`read_only_guard` 已覆盖 POST，无需重复判断；
//! ⑤ 审计：apply / remove 都留痕（who / 什么域名 / 成功与否）。

use crate::{
    auth::perm,
    error::{ok, ApiError, ApiResult},
    routes::{audit, Auth, Shared},
};
use axum::{extract::State, Json};
use panel_core::{cap_keys, PanelError};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// 脚本落盘的 nginx 配置路径（经 paths 抽象，见 `panel_os::paths`）。
fn nginx_conf_path() -> std::path::PathBuf {
    panel_os::paths::expose_nginx_conf_path()
}

/// 启用 TLS 时脚本落的 systemd drop-in（存在即有 HTTPS 终结）。
fn tls_dropin_path() -> std::path::PathBuf {
    panel_os::paths::expose_tls_dropin_path()
}

/// 能力门：不支持时 501，并把「为什么不支持」透给前端（前端置灰时展示同一句）。
fn ensure_supported(state: &Shared) -> ApiResult<()> {
    match state.capabilities.get(cap_keys::EXPOSE_MANAGE) {
        Some(c) if c.supported => Ok(()),
        _ => {
            let reason = state
                .capabilities
                .get(cap_keys::EXPOSE_MANAGE)
                .and_then(|c| c.reason.clone())
                .unwrap_or_else(|| "unsupported".into());
            Err(ApiError::unsupported(format!("expose: {reason}")))
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ExposeStatus {
    /// 是否正在对外暴露（nginx 反代配置存在）
    pub exposed: bool,
    /// 是否启用了 HTTPS 终结
    pub tls: bool,
    /// 暴露脚本是否已安装（缺失时 apply 必然失败，前端据此提示重装）
    pub script_installed: bool,
    /// 能力位是否支持（false 时 apply/remove 均 501）
    pub supported: bool,
    /// 不支持的原因（supported=false 时有值）
    pub unsupported_reason: Option<String>,
}

/// GET /api/v1/system/expose/status
///
/// 只读：探测文件存在性，不触达脚本、不改任何东西。权限用 `system.view`
/// ——状态本身不是秘密，能看见系统概览的人就能看见"是否已对外暴露"。
pub async fn status(State(state): State<Shared>, Auth(s): Auth) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_VIEW)?;
    let cap = state.capabilities.get(cap_keys::EXPOSE_MANAGE);
    let supported = cap.map(|c| c.supported).unwrap_or(false);
    Ok(ok(ExposeStatus {
        exposed: nginx_conf_path().exists(),
        tls: tls_dropin_path().exists(),
        script_installed: panel_os::paths::panel_expose_script_path().exists(),
        supported,
        unsupported_reason: if supported {
            None
        } else {
            cap.and_then(|c| c.reason.clone())
        },
    }))
}

#[derive(Debug, Deserialize)]
pub struct ApplyReq {
    /// 对外域名（至少两级，顶级域不能是数字）
    pub domain: String,
    /// 允许访问的来源网段，至少一个；掩码 0 被拒
    pub allow: Vec<String>,
    /// true = 现场生成自签证书（浏览器会告警，仅临时/内网自用）
    #[serde(default)]
    pub self_signed: bool,
    /// 已有证书链（与 key 成对，给则走该证书）
    pub fullchain: Option<String>,
    /// 证书私钥
    pub key: Option<String>,
    /// 不自动放行防火墙端口
    #[serde(default)]
    pub no_firewall: bool,
    /// true = **真正的**明文 HTTP 反代（脚本 --no-tls：不生成证书、不监听 443）。
    ///
    /// 旧版前端的 `none` 只写 http:// 摘要，脚本却仍强制自签 HTTPS —— 那是
    /// 「配置项假控制」；现在 none 必须显式传这一位，后端也据此拒绝再给证书。
    #[serde(default)]
    pub no_tls: bool,
    /// true = 一次开启全自动：装反代 → HTTP-01 申请 CA 证书 → 切换 → 登记续期。
    /// 走任务中心异步执行（certbot 可能跑几十秒，绝不能卡在 HTTP 请求里）。
    #[serde(default)]
    pub acme: bool,
    /// acme=true 时的 ACME 账户邮箱（CA 用它发到期/找回通知）
    pub email: Option<String>,
    /// 从「证书」列表选一张已有证书。路径由后端从 ssl_certs 换算，
    /// 前端不再要求用户手填 /etc 下的绝对路径。
    pub cert_id: Option<i64>,
}

/// 本次开启公网访问选中的 TLS 档位。**唯一判定点**：后端拼 argv、前端摘要、
/// 源码守卫都认这份枚举，避免「前端说 http、后端发自签」那类假控制。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsChoice {
    NoTls,
    SelfSigned,
    Custom,
    ExistingCert,
    Acme,
}

/// 抽成纯函数是为了能测：五档互斥与「必须显式选一档」是本功能最容易 regress 的地方。
///
/// ⚠ 刻意拒绝「一档都不给」：脚本对空参数会静默回退成自签 HTTPS，
/// 而旧前端的摘要会写 http:// —— 用户以为开了明文，实际拿到自签证书。
/// 宁可 400 说清楚，也不许再让默认值替用户做决定。
pub(crate) fn tls_choice(req: &ApplyReq) -> std::result::Result<TlsChoice, String> {
    let pair = req.fullchain.is_some() || req.key.is_some();
    let picked = [req.acme, req.no_tls, req.self_signed, req.cert_id.is_some(), pair]
        .iter()
        .filter(|x| **x)
        .count();
    if picked == 0 {
        return Err("必须明确选择一种 HTTPS 方式（自动申请证书 / 自签证书 / 已有证书 / 不启用 HTTPS），不能留空由脚本猜".into());
    }
    if picked > 1 {
        return Err("HTTPS 方式只能选一种：自动申请证书、自签证书、已有证书、不启用 HTTPS 不可同时给出（证书链与私钥算同一项）".into());
    }
    if req.acme {
        return Ok(TlsChoice::Acme);
    }
    if req.no_tls {
        return Ok(TlsChoice::NoTls);
    }
    if req.cert_id.is_some() {
        return Ok(TlsChoice::ExistingCert);
    }
    if pair {
        return match (&req.fullchain, &req.key) {
            (Some(_), Some(_)) => Ok(TlsChoice::Custom),
            // 文案刻意保留：守卫 cert_pairing_is_validated 钉着它，
            // 也是用户唯一能看懂的「为什么只填一半不行」。
            _ => Err("证书链与私钥必须成对提供（或都不给以使用自签）".into()),
        };
    }
    Ok(TlsChoice::SelfSigned)
}

/// 邮箱只做「像个邮箱」的粗判，真正的校验在 CA 侧。
/// 过度严格（要求合法 TLD 列表之类）会把真实用户挡在门外，且规则必然漂移。
pub(crate) fn validate_acme_email(email: &str) -> std::result::Result<(), &'static str> {
    let e = email.trim();
    if e.is_empty() {
        return Err("自动申请证书需要填写邮箱（CA 用它发送证书到期通知）");
    }
    if e.len() > 254 || e.chars().any(char::is_whitespace) {
        return Err("邮箱格式不合法");
    }
    let mut it = e.split('@');
    let local = it.next().unwrap_or("");
    let host = it.next().unwrap_or("");
    if it.next().is_some() || local.is_empty() || host.is_empty()
        || !host.contains('.') || host.starts_with('.') || host.ends_with('.')
    {
        return Err("邮箱格式不合法");
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct ApplyResp {
    pub domain: String,
    /// 脚本的 stdout（含它自己打印的逐步结果），原样给前端展示
    pub output: String,
    /// `sync` = 本次请求已跑完；acme 档另走任务中心并返回 `mode=task` + `task_id`。
    /// 显式下发是为了让契约里的 mode 字段在两条分支上都有真实语义。
    pub mode: &'static str,
}

/// POST /api/v1/system/expose/apply
///
/// 校验 → 调脚本 → 审计。**校验一律走 `panel_core::expose`**（与 CLI 同一份），
/// 脚本侧另有同名校验做纵深防御；两边都不通过时，用户看到的是同一条中文原因。
pub async fn apply(
    State(state): State<Shared>,
    Auth(s): Auth,
    Json(req): Json<ApplyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_MANAGE)?;
    crate::auth::require_elevated(&s, crate::now_unix())?;
    ensure_supported(&state)?;

    // ── 入参校验（共享规则，见 panel_core::expose）──
    panel_core::expose::validate_domain(&req.domain)
        .map_err(|e| ApiError::bad_request("domain", e))?;
    if req.allow.is_empty() {
        return Err(ApiError::bad_request(
            "allow",
            "至少要给一个来源网段（否则等于把 root 面板开放给全网）",
        ));
    }
    for c in &req.allow {
        panel_core::expose::validate_cidr(c).map_err(|e| ApiError::bad_request("allow", e))?;
    }
    // 五档互斥 + 证书成对：判据抽到 tls_choice()，与守卫/单测同源。
    let choice = tls_choice(&req).map_err(|e| ApiError::bad_request("tls", e))?;

    // 已有证书（从列表选）：把 cert_id 换算成磁盘路径。绝不把绝对路径下发给前端，
    // 也不允许前端自己拼 —— 路径规则唯一事实源是 sites::ssl::cert_paths_for。
    let mut chosen_cert: Option<(String, String)> = None;
    if let Some(cid) = req.cert_id {
        chosen_cert = Some(resolve_cert_paths(&state, cid).await?);
    }

    // ── 拼 argv（脚本参数的唯一构造点）──
    let mut args: Vec<String> = vec!["-d".into(), req.domain.clone()];
    for c in &req.allow {
        args.push("-a".into());
        args.push(c.clone());
    }

    if choice == TlsChoice::Acme {
        // 能力位不撒谎：certbot 不在就 501，别让任务跑起来再报「找不到命令」。
        if !state
            .capabilities
            .get(cap_keys::SSL_ACME)
            .map(|c| c.supported)
            .unwrap_or(false)
        {
            return Err(ApiError::unsupported("expose.acme"));
        }
        let email = req.email.as_deref().unwrap_or("").trim().to_string();
        validate_acme_email(&email).map_err(|e| ApiError::bad_request("email", e))?;

        let job = ExposeAcmeTask {
            domain: req.domain.clone(),
            allow: req.allow.clone(),
            email,
            no_firewall: req.no_firewall,
        };
        // 幂等键不带时间戳：活跃任务防双击；终态后再次点「开启」能重新提交
        // （用户修好 DNS 后要能重试，不能被一小时内那条失败任务锁死）。
        let (tid, _) = state
            .tasks
            .submit(
                panel_task::TaskRequest {
                    idempotency_key: format!("expose-acme:{}", req.domain),
                    kind: panel_task::TaskKind::CertIssue,
                    label: format!("公网访问自动申请证书（{}）", req.domain),
                    timeout: std::time::Duration::from_secs(900),
                },
                job,
            )
            .await
            .map_err(ApiError::from)?;
        audit(&state, &s, "expose.apply", &req.domain, "queued").await;
        // mode=task 明确告诉前端「这不是同步完成」，随后去 /tasks/{id} 与 SSE 追进度。
        return Ok(ok(serde_json::json!({
            "domain": req.domain,
            "output": "",
            "mode": "task",
            "task_id": tid,
        })));
    }

    match choice {
        TlsChoice::NoTls => args.push("--no-tls".into()),
        TlsChoice::SelfSigned => args.push("--self-signed".into()),
        TlsChoice::Custom => {
            if let (Some(fc), Some(k)) = (&req.fullchain, &req.key) {
                args.push("--fullchain".into());
                args.push(fc.clone());
                args.push("--key".into());
                args.push(k.clone());
            }
        }
        TlsChoice::ExistingCert => {
            if let Some((fc, k)) = &chosen_cert {
                args.push("--fullchain".into());
                args.push(fc.clone());
                args.push("--key".into());
                args.push(k.clone());
            }
        }
        TlsChoice::Acme => unreachable!("acme 分支已在上方返回"),
    }
    if req.no_firewall {
        args.push("--no-firewall".into());
    }

    let domain = req.domain.clone();
    // run_sync 是同步阻塞的（等脚本跑完 nginx/防火墙），必须挪出 async worker，
    // 否则一个慢操作会卡住整个 runtime 的其他请求（见 panel-api/lib.rs 顶部的纪律）。
    let out = tokio::task::spawn_blocking(move || invoke_script(&args))
        .await
        .map_err(|e| ApiError::new(10999, axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                   format!("expose 任务失败：{e}")))?;

    match out {
        Ok(output) => {
            audit(&state, &s, "expose.apply", &domain, "ok").await;
            Ok(ok(ApplyResp { domain, output, mode: "sync" }))
        }
        Err(msg) => {
            // 失败也要留痕：失败原因（如脚本的 fail-closed 拒绝）是事后排查的唯一线索
            audit(&state, &s, "expose.apply", &domain, "fail").await;
            Err(ApiError::new(
                10013,
                axum::http::StatusCode::BAD_REQUEST,
                msg,
            ))
        }
    }
}

/// POST /api/v1/system/expose/remove
///
/// 撤销暴露（等于脚本的 `--uninstall`）。面板仍绑回环，ssh 隧道照常可用。
pub async fn remove(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_MANAGE)?;
    crate::auth::require_elevated(&s, crate::now_unix())?;
    ensure_supported(&state)?;

    let out = tokio::task::spawn_blocking(|| invoke_script(&["--uninstall".to_string()]))
        .await
        .map_err(|e| ApiError::new(10999, axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                   format!("expose 任务失败：{e}")))?;

    match out {
        Ok(output) => {
            audit(&state, &s, "expose.remove", "-", "ok").await;
            Ok(ok(serde_json::json!({ "output": output })))
        }
        Err(msg) => {
            audit(&state, &s, "expose.remove", "-", "fail").await;
            Err(ApiError::new(10013, axum::http::StatusCode::BAD_REQUEST, msg))
        }
    }
}

// ═══════════════════ 一次开启全自动：CA 证书编排 ═══════════════════
//
// 编排次序不是随便排的，每一步都在为下一步创造前置条件：
//   ① 先用**自签**模式跑 expose-public.sh —— 这一步同时给出「443/ssl 反代」和
//      「80 端口的 /.well-known/acme-challenge/ 静态路径」，后者是 HTTP-01 的硬前提。
//      80 的 challenge server 不带来源白名单（白名单在 443 server），CA 才验证得到。
//   ② 写固定路径的 certbot --deploy-hook —— 证书是 90 天的，nginx 读的是
//      /var/lib/forkpanel/ssl/public-access/ 下的**复制件**；光更新
//      /etc/letsencrypt/live/ 不会生效。hook 被 certbot 写进 renewal/*.conf，
//      无论系统 timer 还是手工 certbot renew 都会回调它同步并 reload。
//   ③ certbot http-01 签发。
//   ④ 把签到的 PEM 原子覆盖到 nginx 引用的固定路径、删掉自签 MARKER、reload nginx。
//
// 失败语义：① 成功但 ③ 失败 ⇒ 反代已装好，仍是自签证书（浏览器会告警），
// 面板**可用但降级**。错误信息必须点明这一点，不许让用户以为「什么都没发生」。

/// 把路径安全地嵌进 shell 脚本文本（单引号 + 转义内部单引号）。
/// 路径来自 `panel_os::paths`，不含用户可控内容，但拼接规则仍要正确。
fn shell_quote(p: &Path) -> String {
    format!("'{}'", p.to_string_lossy().replace('\'', "'\\''"))
}

/// certbot deploy-hook 脚本文本。**抽成纯函数供守卫与单测断言**：
/// 少了 `RENEWED_LINEAGE` 就是「续期后啥也没同步」，少了 reload 就是「同步了但
/// nginx 还在用旧证书」——两者都不会在首次签发时暴露，是典型延迟爆炸型故障。
pub(crate) fn deploy_hook_source(cert_dir: &Path) -> String {
    // 模板是 deploy/ 下的真实 .sh 文件（可独立 sh -n 校验），编译期内嵌进二进制：
    // ① 生产机只部署面板二进制，不必额外分发模板；
    // ② 不在 Rust 源码里写 `#!/bin/sh`——那会被 ci/check-layering.sh 的
    //    「禁止 shell 解释」判据当成 sh 调用（脚本文本 ≠ shell 解释器调用）。
    const TEMPLATE: &str = include_str!("../../../../deploy/expose-cert-deploy-hook.sh");
    let dir = cert_dir.to_string_lossy();
    TEMPLATE
        .replace("__CERT_DIR__", &dir)
        .replace("__TARGET__", &shell_quote(cert_dir))
}

/// 从「证书」列表的 id 反查落盘路径。查不到 / 文件已不在都明确报错，
/// 绝不静默回退到自签（那会让用户以为选中的可信证书生效了）。
async fn resolve_cert_paths(state: &Shared, cert_id: i64) -> ApiResult<(String, String)> {
    use rusqlite::OptionalExtension;
    let domains_json: Option<String> = state
        .pool
        .with(move |conn| {
            conn.query_row(
                "SELECT domains FROM ssl_certs WHERE id=?1",
                rusqlite::params![cert_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await?;
    let Some(dj) = domains_json else {
        return Err(ApiError::not_found(format!("cert {cert_id}")));
    };
    let domains: Vec<String> = serde_json::from_str(&dj).unwrap_or_default();
    if domains.is_empty() {
        return Err(ApiError::bad_request("cert_id", "选中的证书没有域名信息，无法定位证书文件"));
    }
    let (crt, key) = crate::routes::sites::ssl::cert_paths_for(state, &domains);
    if !crt.exists() || !key.exists() {
        return Err(ApiError::bad_request(
            "cert_id",
            "选中的证书文件不在磁盘上（可能已被清理），请改用手填路径或重新申请证书",
        ));
    }
    Ok((crt.to_string_lossy().into_owned(), key.to_string_lossy().into_owned()))
}

/// 写 deploy-hook。全部同步 IO 收进同一个 spawn_blocking：
/// `ci/check_sync_io.py` 会扫 async fn 里的 std::fs，MICRO 总数也是钉死的。
async fn write_deploy_hook(hook: &Path, cert_dir: &Path) -> panel_core::Result<()> {
    let hook = hook.to_path_buf();
    let text = deploy_hook_source(cert_dir);
    tokio::task::spawn_blocking(move || -> panel_core::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = hook.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| PanelError::Internal(format!("创建续期钩子目录失败：{e}")))?;
        }
        std::fs::write(&hook, text)
            .map_err(|e| PanelError::Internal(format!("写续期钩子失败：{e}")))?;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| PanelError::Internal(format!("设置续期钩子权限失败：{e}")))?;
        Ok(())
    })
    .await
    .map_err(|e| PanelError::Internal(format!("写续期钩子任务失败：{e}")))??;
    Ok(())
}

/// 把 CA 签发的 PEM 原子覆盖到 nginx 引用的固定路径，删自签 MARKER，再 reload nginx。
/// 先写 `.tmp` 再 rename：nginx reload 期间绝不能读到写了一半的 PEM。
async fn switch_to_ca_cert(cert_dir: &Path, cert_pem: &str, key_pem: &str) -> panel_core::Result<()> {
    let dir = cert_dir.to_path_buf();
    let cert = cert_pem.to_string();
    let key = key_pem.to_string();
    tokio::task::spawn_blocking(move || -> panel_core::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&dir)
            .map_err(|e| PanelError::Internal(format!("创建证书目录失败：{e}")))?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| PanelError::Internal(format!("设置证书目录权限失败：{e}")))?;

        let fc = dir.join("fullchain.pem");
        let pk = dir.join("privkey.pem");
        let fc_tmp = dir.join(".fullchain.pem.tmp");
        let pk_tmp = dir.join(".privkey.pem.tmp");
        std::fs::write(&fc_tmp, &cert)
            .map_err(|e| PanelError::Internal(format!("写证书链失败：{e}")))?;
        std::fs::set_permissions(&fc_tmp, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| PanelError::Internal(format!("设置证书链权限失败：{e}")))?;
        std::fs::write(&pk_tmp, &key)
            .map_err(|e| PanelError::Internal(format!("写私钥失败：{e}")))?;
        std::fs::set_permissions(&pk_tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| PanelError::Internal(format!("设置私钥权限失败：{e}")))?;
        std::fs::rename(&fc_tmp, &fc)
            .map_err(|e| PanelError::Internal(format!("替换证书链失败：{e}")))?;
        std::fs::rename(&pk_tmp, &pk)
            .map_err(|e| PanelError::Internal(format!("替换私钥失败：{e}")))?;
        let _ = std::fs::remove_file(dir.join(".self-signed-by-forkpanel"));

        // 配置没被改，但证书换了：仍先 -t 再 reload，失败时给出真实原因。
        let t = crate::blocking::run_sync_in_blocking(panel_os::Bin::Nginx, &["-t"])
            .map_err(|e| PanelError::Internal(format!("nginx -t 调用失败：{e}")))?;
        if t.code != Some(0) {
            return Err(PanelError::Command {
                bin: "nginx".into(),
                detail: format!("nginx -t 失败：{}", panel_core::sanitize::stderr(&t.stderr)),
            });
        }
        let r = crate::blocking::run_sync_in_blocking(panel_os::Bin::Systemctl, &["reload", "nginx"]);
        if !matches!(r.as_ref().map(|o| o.code), Ok(Some(0))) {
            let r2 = crate::blocking::run_sync_in_blocking(panel_os::Bin::Nginx, &["-s", "reload"])
                .map_err(|e| PanelError::Internal(format!("nginx reload 调用失败：{e}")))?;
            if r2.code != Some(0) {
                return Err(PanelError::Command {
                    bin: "nginx".into(),
                    detail: format!("重载 nginx 失败：{}", panel_core::sanitize::stderr(&r2.stderr)),
                });
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| PanelError::Internal(format!("切换证书任务失败：{e}")))??;
    Ok(())
}

/// 「一次开启全自动」的任务体。字段只放**提交时就能确定**的入参，
/// 路径一律在 run() 里现取 panel_os::paths（不在提交时复制一份可能漂移的快照）。
struct ExposeAcmeTask {
    domain: String,
    allow: Vec<String>,
    email: String,
    no_firewall: bool,
}

#[async_trait::async_trait]
impl panel_task::TaskBody for ExposeAcmeTask {
    async fn run(&self, progress: panel_task::Progress) -> panel_core::Result<panel_task::TaskOutcome> {
        let cert_dir = panel_os::paths::expose_cert_dir();
        let webroot = panel_os::paths::expose_acme_webroot();
        let hook = panel_os::paths::expose_cert_deploy_hook_path();

        // ① 反代 + 临时自签证书。脚本自己会 mkdir -p WEBROOT（HTTP-01 的落点）。
        progress.set(5, "安装反向代理（临时自签证书）").await;
        let mut args: Vec<String> = vec!["-d".into(), self.domain.clone()];
        for c in &self.allow {
            args.push("-a".into());
            args.push(c.clone());
        }
        args.push("--self-signed".into());
        if self.no_firewall {
            args.push("--no-firewall".into());
        }
        let out = tokio::task::spawn_blocking(move || invoke_script(&args))
            .await
            .map_err(|e| PanelError::Internal(format!("expose 任务失败：{e}")))?
            .map_err(PanelError::Internal)?;
        for line in out.lines().take(80) {
            progress.log(line).await;
        }

        // ② 续期钩子必须在 certbot 之前写好：argv 里传的就是这个绝对路径。
        progress.set(30, "登记证书自动续期钩子").await;
        write_deploy_hook(&hook, &cert_dir).await?;

        // ③ 签发。失败时反代仍在（自签），必须把这个中间态说清楚。
        progress.set(45, "申请可信证书（HTTP-01 验证域名）").await;
        let domains = vec![self.domain.clone()];
        let (cert_pem, key_pem) = panel_os::tls::issue_acme_with_hook(
            &domains, &self.email, &webroot, &hook,
        )
        .await
        .map_err(|e| {
            PanelError::Internal(format!(
                "CA 证书签发失败：{e}。反向代理已经装好，当前仍是临时自签证书（浏览器会告警）；\
                 请确认域名已解析到本机、公网可访问 80 端口后重试，或改用自签 / 已有证书。"
            ))
        })?;

        // ④ 覆盖 nginx 引用的固定路径 + 删 MARKER + reload。
        progress.set(80, "切换到可信证书并重载 Web 服务器").await;
        switch_to_ca_cert(&cert_dir, &cert_pem, &key_pem).await?;

        progress.set(100, "完成").await;
        Ok(panel_task::TaskOutcome {
            state: panel_task::TaskState::Ok,
            exit_code: Some(0),
            output_path: Some(cert_dir.join("fullchain.pem")),
        })
    }
}

/// 调 `expose-public.sh`。**与 CLI 的 `invoke_expose` 同款语义**：
/// 脚本不存在给明确提示（而非让 bash exec 不存在的路径得到 127）；非零退出
/// 视为失败并把脚本输出原样带回（那是用户唯一能看到的失败原因）。
fn invoke_script(script_args: &[String]) -> std::result::Result<String, String> {
    let script = panel_os::paths::panel_expose_script_path();
    let script_s = script
        .to_str()
        .ok_or_else(|| format!("expose 脚本路径非 UTF-8：{}", script.display()))?;
    if !script.exists() {
        return Err(format!(
            "找不到 expose 脚本 {}（是否漏装？重新跑 install.sh 或手动部署 deploy/expose-public.sh）",
            script.display()
        ));
    }
    let mut argv: Vec<&str> = Vec::with_capacity(script_args.len() + 1);
    argv.push(script_s);
    for a in script_args {
        argv.push(a.as_str());
    }
    let out = crate::blocking::run_sync_in_blocking(panel_os::Bin::Bash, &argv)
        .map_err(|e| format!("调用 expose 脚本失败：{e}"))?;
    if out.code != Some(0) {
        return Err(format!(
            "expose-public.sh 失败（退出码 {:?}）：\n{}{}",
            out.code, out.stdout, out.stderr
        ));
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prod() -> String {
        panel_testutil::production_source(include_str!("expose.rs"))
    }

    /// 造一份「什么都没选」的请求，各用例只改自己关心的那一档。
    fn req() -> ApplyReq {
        ApplyReq {
            domain: "panel.example.com".into(),
            allow: vec!["203.0.113.10".into()],
            self_signed: false,
            fullchain: None,
            key: None,
            no_firewall: false,
            no_tls: false,
            acme: false,
            email: None,
            cert_id: None,
        }
    }

    /// ⭐ **接线守卫**：apply / remove 必须真的经 `Bin::Bash` 调脚本。
    ///
    /// 只测"参数校验会对坏输入报错"是不够的——把 `invoke_script` 的调用删掉、
    /// 让 handler 直接返回成功，所有校验测试依然全绿，而用户点"开启"毫无效果。
    /// 这类"收下参数却不做事"只能源码级断言（同 CLI 的 `expose_arm_invokes_script_via_bash`）。
    #[test]
    fn handlers_actually_invoke_the_script() {
        let prod = prod();
        assert!(
            prod.contains("run_sync_in_blocking(panel_os::Bin::Bash"),
            "必须经 Bin::Bash argv 直传调脚本（不得 shell 拼字符串、不得直接 spawn）"
        );
        assert!(
            prod.contains("panel_os::paths::panel_expose_script_path()"),
            "脚本路径必须走 panel_os::paths（业务层不硬编码 /usr/local/share/...）"
        );
        // ⚠ 两处：apply 同步臂 + 「自动申请证书」任务体的第一步（先用自签装反代）。
        // 两个 needle 不能互为前缀：`invoke_script(&` 会同时命中二者 ⇒ 恒为 3、假绿。
        assert_eq!(
            prod.matches("invoke_script(&args)").count(),
            2,
            "apply 同步臂与 acme 任务体各需一次 invoke_script(&args)"
        );
        assert_eq!(
            prod.matches("invoke_script(&[\"--uninstall\".to_string()])").count(),
            1,
            "remove 必须调 invoke_script 且传 --uninstall"
        );
        assert!(
            prod.contains("--uninstall"),
            "remove 必须走脚本的 --uninstall 分支，而不是自己 rm 配置"
        );
    }

    /// 能力门必须存在且返回 501：删掉 `ensure_supported` 会让"不支持也照做"。
    #[test]
    fn capability_gate_is_wired_in_both_write_handlers() {
        let prod = prod();
        assert_eq!(
            prod.matches("ensure_supported(&state)?").count(),
            2,
            "apply / remove 各需一道能力门"
        );
        assert!(
            prod.contains("ApiError::unsupported"),
            "能力不满足必须返回 501（10009），不能静默照做"
        );
    }

    /// 自动申请证书有**自己的**能力位（certbot 在不在）。
    /// 只看 EXPOSE_MANAGE 就放行，会在没装 certbot 的机器上排一个必然失败的任务。
    #[test]
    fn acme_branch_has_its_own_capability_gate() {
        let prod = prod();
        assert!(prod.contains("cap_keys::SSL_ACME"), "acme 分支必须查 ssl.acme 能力位");
        assert!(
            prod.contains("ApiError::unsupported(\"expose.acme\")"),
            "certbot 不可用必须 501，不能让任务跑起来再报找不到命令"
        );
    }

    /// 阻塞调用必须挪出 async worker：直接调 run_sync 会卡住整个 runtime。
    /// 5 处 = apply / remove / 任务体装反代 / 写钩子 / 切证书，
    /// 少一处就是某个耗时动作钉在 tokio worker 上（任务超时也会变成假象）。
    #[test]
    fn blocking_script_calls_are_offloaded() {
        let prod = prod();
        assert_eq!(
            prod.matches("tokio::task::spawn_blocking").count(),
            5,
            "apply / remove / acme 反代 / 写钩子 / 切证书 都要 spawn_blocking"
        );
    }

    /// 证书参数成对校验：只给 fullchain 不给 key（或反之）必须拒绝，
    /// 否则脚本会静默回退成自签——用户以为装了真证书，实际浏览器告警。
    #[test]
    fn cert_pairing_is_validated() {
        let prod = prod();
        assert!(
            prod.contains("证书链与私钥必须成对提供"),
            "缺少成对校验会让半套证书静默回退自签"
        );
    }

    // ── 五档互斥：抽了纯函数就要真跑，不能只断言源码里有这个函数名 ──

    #[test]
    fn tls_choice_rejects_empty_choice() {
        // 旧版「什么都不给」由脚本静默回退自签 HTTPS，前端摘要却写 http://。
        let e = tls_choice(&req()).unwrap_err();
        assert!(e.contains("必须明确选择"), "空档必须报清楚，不能让默认值替用户做决定：{e}");
    }

    #[test]
    fn tls_choice_maps_each_mode() {
        let mut r = req(); r.acme = true;
        assert_eq!(tls_choice(&r).unwrap(), TlsChoice::Acme);
        let mut r = req(); r.no_tls = true;
        assert_eq!(tls_choice(&r).unwrap(), TlsChoice::NoTls);
        let mut r = req(); r.self_signed = true;
        assert_eq!(tls_choice(&r).unwrap(), TlsChoice::SelfSigned);
        let mut r = req(); r.cert_id = Some(7);
        assert_eq!(tls_choice(&r).unwrap(), TlsChoice::ExistingCert);
        let mut r = req();
        r.fullchain = Some("/a.crt".into()); r.key = Some("/a.key".into());
        assert_eq!(tls_choice(&r).unwrap(), TlsChoice::Custom);
    }

    #[test]
    fn tls_choice_rejects_half_a_cert_pair() {
        let mut r = req(); r.fullchain = Some("/a.crt".into());
        let e = tls_choice(&r).unwrap_err();
        assert!(e.contains("必须成对提供"), "只给证书链要被拒：{e}");
    }

    #[test]
    fn tls_choice_rejects_overlapping_modes() {
        let mut r = req(); r.acme = true; r.no_tls = true;
        assert!(tls_choice(&r).is_err(), "自动申请证书 + 不启用 HTTPS 自相矛盾");
        let mut r = req(); r.no_tls = true; r.self_signed = true;
        assert!(tls_choice(&r).is_err(), "无 TLS 不能再给自签");
        let mut r = req(); r.cert_id = Some(1); r.self_signed = true;
        assert!(tls_choice(&r).is_err(), "从列表选证书不能再叠自签");
        let mut r = req(); r.cert_id = Some(1); r.fullchain = Some("/a.crt".into());
        assert!(tls_choice(&r).is_err(), "从列表选证书不能再叠手填路径");
    }

    #[test]
    fn acme_email_validation() {
        assert!(validate_acme_email("").is_err(), "缺邮箱必须拒");
        assert!(validate_acme_email("ops@example.com").is_ok());
        for bad in ["abc", "a b@c.com", "a@@b.com", "a@b", "a@.com", "a@b."] {
            assert!(validate_acme_email(bad).is_err(), "{bad} 不该被当成合法邮箱");
        }
    }

    // ── 续期钩子：少一行就是 90 天后静默过期 ──

    #[test]
    fn deploy_hook_really_syncs_and_reloads() {
        let s = deploy_hook_source(Path::new("/var/lib/forkpanel/ssl/public-access"));
        assert!(s.contains("RENEWED_LINEAGE"), "钩子必须读 certbot 续期产物目录");
        assert!(s.contains("'/var/lib/forkpanel/ssl/public-access'"), "目标路径必须真的注入");
        assert!(s.contains("cp \"$RENEWED_LINEAGE/fullchain.pem\""), "证书链要同步到 nginx 引用的复制件");
        assert!(s.contains("cp \"$RENEWED_LINEAGE/privkey.pem\""), "私钥同样要同步");
        assert!(s.contains("chmod 0600"), "私钥权限不能放宽");
        assert!(s.contains(".self-signed-by-forkpanel"), "必须删自签记号，否则重跑脚本可能把 CA 证书换回自签");
        assert!(s.contains("nginx -t"), "重载前必须校验配置");
        assert!(s.contains("systemctl reload nginx") && s.contains("nginx -s reload"),
            "两种 reload 通道都要有（systemd 与非 systemd 主机）");
        assert!(!s.contains("__TARGET__") && !s.contains("__CERT_DIR__"), "模板占位符不许残留");
    }

    #[test]
    fn shell_quote_escapes_single_quotes() {
        assert_eq!(shell_quote(Path::new("/a/b'c")), "'/a/b'\\''c'");
    }

    // ── 「一次开启全自动」四步编排：登记了没人读＝假控制 ──

    #[test]
    fn acme_orchestration_is_fully_wired() {
        let prod = prod();
        assert!(prod.contains("panel_task::TaskKind::CertIssue"), "acme 必须走任务中心（certbot 慢，不能卡 HTTP 请求）");
        assert!(prod.contains("\"mode\": \"task\""), "响应要显式告诉前端这是异步任务");
        // ① 反代（临时自签）② 钩子 ③ 签发 ④ 切换
        for (pct, what) in [
            ("progress.set(5,", "装反代"),
            ("progress.set(30,", "写续期钩子"),
            ("progress.set(45,", "申请 CA 证书"),
            ("progress.set(80,", "切换证书"),
        ] {
            assert_eq!(prod.matches(pct).count(), 1, "{what} 进度点必须恰好一处");
        }
        assert!(prod.contains("args.push(\"--self-signed\".into())"), "第一步必须先用自签把 443/80 challenge 路径装出来");
        assert!(prod.contains("write_deploy_hook(&hook, &cert_dir)"), "钩子必须在 certbot 之前写好");
        assert!(prod.contains("issue_acme_with_hook("), "签发必须带 deploy-hook 版本，不能用不带 hook 的 issue_acme");
        assert!(prod.contains("switch_to_ca_cert(&cert_dir, &cert_pem, &key_pem)"), "签发后必须真的切换证书");
        assert!(prod.contains("panel_os::paths::expose_cert_dir()") && prod.contains("panel_os::paths::expose_cert_deploy_hook_path()"),
            "证书目录与 hook 路径必须走 paths 抽象");
        // 「不启用 HTTPS」不再只是文案：必须真的把 --no-tls 接进 argv。
        assert!(prod.contains("args.push(\"--no-tls\".into())"), "none 档必须传 --no-tls，否则又是强制自签的假控制");
        // 「用已有证书」从列表选：路径由后端从 ssl_certs 反查，不让前端拼绝对路径。
        assert!(prod.contains("sites::ssl::cert_paths_for(state, &domains)"), "cert_id 必须走唯一路径规则反查");
        assert!(prod.contains("\"--fullchain\".into()") && prod.contains("\"--key\".into()"), "反查结果要成对传进脚本 argv");
        // 失败中间态必须说清楚，不能让用户以为「什么都没发生」。
        assert!(prod.contains("反向代理已经装好"), "CA 签发失败时要点明反代仍在、当前是自签");
    }
}
