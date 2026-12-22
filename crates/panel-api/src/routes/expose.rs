//! 公网暴露向导的 API（域名反代 + 防火墙白名单 + TLS）。
//!
//! ## 为什么需要这组端点
//!
//! 面板默认只监听 `127.0.0.1`（零暴露默认）。要让小白用户"免命令行地开公网"，
//! 只能把 `deploy/expose-public.sh` 的能力搬到网页上——但**绝不重写**它的
//! fail-closed 逻辑（拒 `0.0.0.0/0`、拒已裸奔时再装反代、端口探测不可信即拒）。
//! 本模块是**薄壳**：校验入参 → 拼 argv → 经 `crate::expose_acme::invoke_script`
//! 调脚本；「一次开启全自动」的四步编排也整段委派给 `crate::expose_acme::run()`，
//! 与 `panel expose --acme` 共用同一份实现（见该模块文档）。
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
    expose_acme::TlsChoice,
    routes::{audit, Auth, Shared},
};
use axum::{extract::State, Json};
use panel_core::{cap_keys, PanelError};
use serde::{Deserialize, Serialize};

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

/// 把 HTTP 请求翻译成共享层的五档判据。**判定规则只有一份**，在
/// `crate::expose_acme::choose_tls`；这里只负责字段映射（cert_id / 证书路径
/// 是 Web 专有概念）。抽成函数是为了下面的行为测试能真跑。
pub(crate) fn tls_choice(req: &ApplyReq) -> std::result::Result<TlsChoice, String> {
    let pair = req.fullchain.is_some() || req.key.is_some();
    crate::expose_acme::choose_tls(crate::expose_acme::TlsFlags {
        no_tls: req.no_tls,
        self_signed: req.self_signed,
        custom: pair,
        custom_pair_valid: req.fullchain.is_some() && req.key.is_some(),
        existing_cert: req.cert_id.is_some(),
        acme: req.acme,
    })
}

/// 薄包装：邮箱规则同样只有一份，CLI 走 `panel_api::expose_acme::validate_email`。
pub(crate) fn validate_acme_email(email: &str) -> std::result::Result<(), &'static str> {
    crate::expose_acme::validate_email(email)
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
    // 五档互斥 + 证书成对：判据抽到共享层 choose_tls()，与 CLI / 守卫同源。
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
        TlsChoice::Acme => {
            // 第 204 行 `if choice == TlsChoice::Acme { ... return }` 已在此前返回，
            // 本分支在正常控制流下不可达。用空块代替 `unreachable!`：万一控制流
            // 漂移（上游早返回被改）也只会生成缺 TLS 参数的命令，由 `certbot`
            // 自身报错兜底，不致 panic=abort。
        }
    }
    if req.no_firewall {
        args.push("--no-firewall".into());
    }

    let domain = req.domain.clone();
    // run_sync 是同步阻塞的（等脚本跑完 nginx/防火墙），必须挪出 async worker，
    // 否则一个慢操作会卡住整个 runtime 的其他请求（见 panel-api/lib.rs 顶部的纪律）。
    let out = tokio::task::spawn_blocking(move || {
        crate::expose_acme::invoke_script(&args)
    })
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
                10999,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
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
    ensure_supported(&state)?;

    let out = tokio::task::spawn_blocking(|| {
        crate::expose_acme::invoke_script(&["--uninstall".to_string()])
    })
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
            Err(ApiError::new(10999, axum::http::StatusCode::INTERNAL_SERVER_ERROR, msg))
        }
    }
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

// ═══════════════════ 一次开启全自动：Web 侧任务体 ═══════════════════
//
// 这里**只有适配**：把 HTTP 提交时确定的入参装成共享层 Plan，把任务中心的
// Progress 适配成共享层 Reporter。四步编排本体在 `crate::expose_acme::run()`，
// CLI 的 `panel expose --acme` 调的是同一个函数——两边不许各写一份。

/// 「一次开启全自动」的任务体。字段只放**提交时就能确定**的入参，
/// 路径一律在共享层 `run()` 里现取 `panel_os::paths`。
struct ExposeAcmeTask {
    domain: String,
    allow: Vec<String>,
    email: String,
    no_firewall: bool,
}

/// 把任务中心的进度/日志转发成共享层的 Reporter（SSE 广播由 Progress 负责）。
struct TaskReporter(panel_task::Progress);

#[async_trait::async_trait]
impl crate::expose_acme::Reporter for TaskReporter {
    async fn set(&self, pct: u8, msg: &str) {
        self.0.set(pct, msg).await;
    }
    async fn log(&self, line: &str) {
        self.0.log(line).await;
    }
}

#[async_trait::async_trait]
impl panel_task::TaskBody for ExposeAcmeTask {
    async fn run(&self, progress: panel_task::Progress) -> panel_core::Result<panel_task::TaskOutcome> {
        let plan = crate::expose_acme::Plan {
            domain: self.domain.clone(),
            allow: self.allow.clone(),
            email: self.email.clone(),
            no_firewall: self.no_firewall,
        };
        let cert_path = crate::expose_acme::run(&plan, &TaskReporter(progress)).await?;
        Ok(panel_task::TaskOutcome {
            state: panel_task::TaskState::Ok,
            exit_code: Some(0),
            output_path: Some(cert_path),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prod() -> String {
        panel_testutil::production_source(include_str!("expose.rs"))
    }

    fn shared_prod() -> String {
        panel_testutil::production_source(include_str!("../expose_acme.rs"))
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
    /// 判据跟着被检查的那份文件走：handler 在本文件，脚本出口在共享层。
    #[test]
    fn handlers_actually_invoke_the_script() {
        let api = prod();
        let shared = shared_prod();
        assert!(
            shared.contains("run_sync_in_blocking(panel_os::Bin::Bash"),
            "脚本必须经唯一出口（Bin::Bash argv 直传）调用，不得 shell 拼字符串"
        );
        assert!(
            shared.contains("panel_os::paths::panel_expose_script_path()"),
            "脚本路径必须走 panel_os::paths（业务层不硬编码安装路径）"
        );
        assert_eq!(
            api.matches("invoke_script(&args)").count(),
            1,
            "apply 同步臂恰好一次 invoke_script(&args)"
        );
        assert_eq!(
            shared.matches("invoke_script(&args)").count(),
            1,
            "共享编排第 ① 步恰好一次 invoke_script(&args)"
        );
        assert_eq!(
            api.matches("invoke_script(&[\"--uninstall\".to_string()])").count(),
            1,
            "remove 必须调 invoke_script 且传 --uninstall"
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
    /// 本文件 2 处 = apply / remove；共享层另有 3 处（见该模块的同名测试）。
    #[test]
    fn blocking_script_calls_are_offloaded() {
        assert_eq!(
            prod().matches("tokio::task::spawn_blocking").count(),
            2,
            "apply / remove 都要 spawn_blocking"
        );
    }

    /// 证书参数成对校验：只给 fullchain 不给 key（或反之）必须拒绝，
    /// 否则脚本会静默回退成自签——用户以为装了真证书，实际浏览器告警。
    #[test]
    fn cert_pairing_is_validated() {
        assert!(
            shared_prod().contains("证书链与私钥必须成对提供"),
            "共享判据缺少成对校验会让半套证书静默回退自签"
        );
    }

    // ── 五档互斥：薄包装要真的把字段喂给共享判据，不能自己另写一套 ──

    #[test]
    fn tls_choice_delegates_to_shared_rule() {
        assert!(prod().contains("crate::expose_acme::choose_tls("),
            "Web 侧不得另写一份五档规则");
    }

    #[test]
    fn tls_choice_rejects_empty_choice() {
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

    // ── Web 侧编排接线：四步本体在共享层，这里只许适配 ──

    #[test]
    fn api_task_delegates_to_shared_orchestrator() {
        let prod = prod();
        assert!(prod.contains("crate::expose_acme::run(&plan, &TaskReporter(progress))"),
            "Web 任务体必须调共享编排，不许自己再写一遍四步");
        assert!(!prod.contains("issue_acme_with_hook(") && !prod.contains("switch_to_ca_cert("),
            "四步本体不许在 routes/expose.rs 里重复实现（否则 CLI 与 Web 会分叉）");
        assert!(prod.contains("impl crate::expose_acme::Reporter for TaskReporter"),
            "进度必须适配成共享层 Reporter，否则前端看不到逐步进度");
        assert!(prod.contains("panel_task::TaskKind::CertIssue"), "acme 必须走任务中心（certbot 慢，不能卡 HTTP 请求）");
        assert!(prod.contains("\"mode\": \"task\""), "响应要显式告诉前端这是异步任务");
        assert!(prod.contains("args.push(\"--no-tls\".into())"), "none 档必须传 --no-tls，否则又是强制自签的假控制");
        assert!(prod.contains("sites::ssl::cert_paths_for(state, &domains)"), "cert_id 必须走唯一路径规则反查");
        assert!(prod.contains("\"--fullchain\".into()") && prod.contains("\"--key\".into()"), "反查结果要成对传进脚本 argv");
    }
}
