//! 路由装配与 handler（设计方案 §3.4 路由表 / docs/api/openapi.yaml 契约）。
//!
//! handler 纪律：参数校验 → 权限断言 → 调 service → 包装响应 →（写操作）审计。
//! 本骨架阶段直接调用 `OsAdapter`；M1+ 引入 panel-service 后只替换调用目标，路由不变。
//!
//! **契约单一来源**：`docs/api/openapi.yaml`。本文件每条路由必须能在 OpenAPI 中找到对应
//! path；新增路由前先更新契约。尚未实现的端点返回 501 Unsupported（统一 `ApiError::unsupported`），
//! 不伪造数据、不留"半成品假成功"——能力缺失 = 明确告知，而非伪装成功。

pub mod apps;
pub mod alert_rules;
pub mod auth;
pub mod cron;
pub mod cron_templates;
pub mod assistant;
pub mod backups;
pub mod containers;
pub mod databases;
pub mod expose;
pub mod files;
pub mod firewall;
pub mod logs;
pub mod notifications;
pub mod pkg_help;
pub mod preferences;
pub mod services;
pub mod sites;
pub mod system;
pub mod tasks;
pub mod processes;
pub mod security;
pub mod dashboard;
pub mod readiness;
pub mod settings;
pub mod users;
pub mod audit;
pub mod multipart;
pub mod notes;
pub mod quick_commands;
pub mod waf_templates;
pub mod waf_events;
pub mod waf_alert;
pub mod roles;
pub mod terminal;

use crate::webhook;

use crate::{auth::Session, error::{ApiError, ApiResult}, AppState, Envelope};
use panel_core::cap_keys;
use axum::{
    extract::{FromRequestParts, Request},
    http::{request::Parts, StatusCode},
    middleware,
    routing::{delete, get, patch, post, put},
    Router,
};
use std::sync::Arc;

pub type Shared = Arc<AppState>;

/// 必须登录的提取器；未登录返回 401
pub struct Auth(pub Session);

impl FromRequestParts<Shared> for Auth {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &Shared) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Session>().cloned()
            .map(Auth)
            .ok_or_else(ApiError::unauthorized)
    }
}

/// 当前请求的会话 id（require_auth 中间件注入）。会话管理需区分「自己」。
#[derive(Clone, Debug)]
pub struct CurrentSid(pub String);

impl FromRequestParts<Shared> for CurrentSid {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &Shared) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<CurrentSid>().cloned()
            .ok_or_else(ApiError::unauthorized)
    }
}

/// 可空会话（用于登录页等公开接口）
pub struct MaybeAuth(pub Option<Session>);

impl FromRequestParts<Shared> for MaybeAuth {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _: &Shared) -> Result<Self, Self::Rejection> {
        Ok(MaybeAuth(parts.extensions.get::<Session>().cloned()))
    }
}

/// 生产模式开关（P1-9）：`PANEL_STRICT_MODULES=1` 时，未启用能力域的路由**整组不注册**，
/// 该域所有端点走统一 404 fallback；默认关闭，维持既有「端点仍在、handler 诚实 501」的
/// 可诊断语义。
///
/// 为什么是显式 opt-in：能力位来自启动期 OS 探测，容器 daemon 临时不可达等瞬时波动
/// 会让整域端点消失——默认开启等于把「暂时探测失败」升级成「功能下线」。只有明确
/// 选择缩小攻击面的部署才承担这个代价。
pub fn strict_modules_enabled() -> bool {
    std::env::var("PANEL_STRICT_MODULES").map(|v| v == "1").unwrap_or(false)
}

/// 某能力位在本机是否可用（缺失即视为不可用，fail-closed）。
fn module_cap_enabled(state: &Shared, cap: &str) -> bool {
    state.capabilities.get(cap).map(|c| c.supported).unwrap_or(false)
}

/// 域 Router → 主能力位。仅在严格模式下用于决定是否 merge；守卫
/// `module_gates_match_wired_routers` 会把它与生产代码里的实际 `if … merge` 对照，
/// 防止表与挂载链各写一份、其中一份悄悄漂移。
///
/// 一个域可能还含**子能力位**（如 svc_r 里的 package.install / upgrade，site_r 里的
/// ssl.acme / selfsigned，fw_r 里的 fail2ban，proc_r 里的 process.signal）：这些子位
/// 继续由各自 handler 的 `.get(cap_keys::*)` 门负责（见 `capability_gates_census`），
/// 不在本表重复表达。本表回答的是「整域有没有存在的前提」。
///
/// 只在测试里作为**期望值**与生产代码的实际 if-merge 对照；生产构建不需要它，
/// 也不该让它成为第二个可漂移的事实源。
#[cfg(test)]
pub(crate) const MODULE_CAP_GATES: &[(&str, &str, &str)] = &[
    // (merge 的 Router 变量名, cap_keys 常量名, 能力位字面值)
    ("svc_r", "SERVICE_MANAGE", cap_keys::SERVICE_MANAGE),
    ("proc_r", "PROCESS_LIST", cap_keys::PROCESS_LIST),
    ("site_r", "WEBSERVER_MANAGE", cap_keys::WEBSERVER_MANAGE),
    ("fw_r", "FIREWALL_MANAGE", cap_keys::FIREWALL_MANAGE),
    ("cron_r", "SCHEDULER_MANAGE", cap_keys::SCHEDULER_MANAGE),
    ("log_r", "LOGS_READ", cap_keys::LOGS_READ),
    ("db_r", "DBMS_MANAGE", cap_keys::DBMS_MANAGE),
    ("container_r", "CONTAINER_MANAGE", cap_keys::CONTAINER_MANAGE),
    ("terminal_r", "TERMINAL_MANAGE", cap_keys::TERMINAL_MANAGE),
];

/// 构造完整路由。
///
/// 中间件顺序（**顺序即语义，不要改**）：
/// `require_auth` → `guard_write`(仅写) → `read_only_guard`(仅写) → handler
/// 安全响应头 `security_headers` 不挂在本函数内，见下方说明与 `cmd/serve.rs` 的生产链。
pub fn build_router(state: Shared) -> Router {
    build_router_with(state, strict_modules_enabled())
}

/// `strict` 显式传入而非在此读 env：测试可直接构造两种模式，不受进程级环境变量
/// 与并行测试顺序影响（env 竞态是这类开关最常见的假绿来源）。
fn build_router_with(state: Shared, strict: bool) -> Router {
    // ── 公开路由（无需登录） ──
    let public = Router::new()
        .route("/api/v1/version", get(system::version))
        .route("/api/v1/auth/status", get(auth::bootstrap_status))
        .route("/api/v1/auth/bootstrap", post(auth::bootstrap))
        .route("/api/v1/auth/login", post(auth::login));

    // ── 系统与监控 ──
    let system_r = Router::new()
        .route("/api/v1/system/capabilities", get(system::capabilities))
        .route("/api/v1/system/overview", get(system::overview))
        .route("/api/v1/system/public-ip", get(system::public_ip).post(system::public_ip_refresh))
        .route("/api/v1/metrics/realtime", get(system::realtime))
        .route("/api/v1/metrics/history", get(system::history))
        .route("/api/v1/system/users", get(system::users))
        .route("/api/v1/system/directories", get(system::directories))
        // 外部告警事件规则（启停 / 节流窗口）。规则与 webhook 地址同目录存文件，
        // 库挂掉时仍能按既定规则外发；GET 需 system.view，PUT 需 system.manage。
        .route("/api/v1/system/alert-rules", get(alert_rules::get_rules).put(alert_rules::put_rules))
        .route("/api/v1/system/restart", post(system::restart))
        .route("/api/v1/system/reboot", post(system::reboot))
        .route("/api/v1/system/upgrade/check", get(system::upgrade_check))
        .route("/api/v1/system/upgrade", post(system::upgrade))
        .route("/api/v1/metrics/snapshot", get(system::snapshot))
        // ── 公网暴露向导（域名反代 + 白名单 + TLS）──
        // 只读状态用 SYSTEM_VIEW；apply/remove 用 SYSTEM_MANAGE（等同于系统级运维）。
        // 三者都不绕过能力门：EXPOSE_MANAGE 不支持时 apply/remove 返回 501。
        .route("/api/v1/system/expose/status", get(expose::status))
        .route("/api/v1/system/expose/apply", post(expose::apply))
        .route("/api/v1/system/expose/remove", post(expose::remove));

    // ── 进程（M2） ──
    let proc_r = Router::new()
        .route("/api/v1/processes", get(processes::list))
        .route("/api/v1/processes/{pid}/kill", post(processes::kill));

    // ── 软件与服务 ──
    let svc_r = Router::new()
        .route("/api/v1/services", get(services::list))
        .route("/api/v1/services/{unit}", get(services::show))
        .route("/api/v1/services/{unit}/status", get(services::status))
        .route("/api/v1/services/{unit}/start", post(services::start))
        .route("/api/v1/services/{unit}/stop", post(services::stop))
        .route("/api/v1/services/{unit}/restart", post(services::restart))
        .route("/api/v1/services/{unit}/enabled", put(services::set_enabled))
        .route("/api/v1/services/{unit}/journal", get(services::journal))
        // 日志跟随（SSE）：底层 journalctl -f，先补历史再增量
        .route("/api/v1/services/{unit}/journal/stream", get(crate::sse::service_journal_stream))
        .route("/api/v1/services/{unit}/config", get(services::config_get).put(services::config_put))
        .route("/api/v1/packages", get(services::packages_list))
        .route("/api/v1/packages/install", post(services::install))
        // 版本列表按需查询（安装弹窗打开时），刻意不放进 packages_list 全量拉取
        .route("/api/v1/packages/{name}/versions", get(services::package_versions))
        // hold/unhold 切换（apt-mark）。路径含子段 `/{name}/hold`，与 `{name}` 单段
        // 路由不冲突；⚠️ 若日后加 `/packages/{name}` 的 PATCH 等同级方法，仍须保持
        // `upgradable`/`upgrade` 排在 `{name}` 前的顺序纪律。
        .route("/api/v1/packages/{name}/hold", post(services::package_hold))
        // ⚠️ 顺序纪律：`/packages/upgradable` 必须排在 `/packages/{name}` **之前**，
        // 否则 axum 的 `{name}` 通配会把它当成 name="upgradable" 吞掉（GET/DELETE 方法还不匹配，
        // 表现为 405/404 而不是可用端点）。同理 upgrade 放在 {name} 系列之后独立成条。
        .route("/api/v1/packages/upgradable", get(services::packages_upgradable))
        .route("/api/v1/packages/upgrade", post(services::package_upgrade))
        .route("/api/v1/packages/{name}", delete(services::package_remove));

    // ── 站点与 SSL ──
    let site_r = Router::new()
        .route("/api/v1/sites", get(sites::list).post(sites::create))
        .route("/api/v1/sites/apply", post(sites::apply))
        // dry-run 是只读语义（不落盘/不写库），与 apply 共用请求体
        .route("/api/v1/sites/apply/dry-run", post(sites::dry_run))
        .route("/api/v1/sites/root", get(sites::root_info))
        .route("/api/v1/sites/{id}", get(sites::get).patch(sites::patch).delete(sites::delete))
        // 站点说明（对象备注，022）：内联编辑保存
        .route("/api/v1/sites/{id}/remark", patch(sites::update_remark))
        .route("/api/v1/apps", get(apps::list).post(apps::create))
        .route("/api/v1/apps/catalog", get(apps::catalog))
        .route("/api/v1/apps/script-hints", get(apps::script_hints))
        .route(
            "/api/v1/apps/{id}",
            get(apps::get).patch(apps::patch).delete(apps::delete),
        )
        .route("/api/v1/apps/{id}/act", post(apps::act))
        .route("/api/v1/sites/{id}/reload", post(sites::reload))
        // 站点配置原始读写：GET 查看（site.manage）、PUT 编辑（仅 owner）、restore 恢复托管
        .route("/api/v1/sites/{id}/conf", get(sites::conf_get).put(sites::conf_put))
        .route("/api/v1/sites/{id}/conf/restore", post(sites::conf_restore))
        // 版本历史（018）：列表 / 单版正文 / 回滚（仅 owner——与 conf PUT 同写入面）
        .route("/api/v1/sites/{id}/conf/versions", get(sites::conf_versions))
        .route("/api/v1/sites/{id}/conf/versions/{vid}", get(sites::conf_version_get))
        .route("/api/v1/sites/{id}/conf/rollback", post(sites::conf_rollback))
        .route("/api/v1/sites/{id}/logs", get(sites::logs))
        // 站点独立日志（021）：下载 / 清空（查看走下载——浏览器直接渲染文本）
        .route("/api/v1/sites/{id}/log/download", get(sites::log_download))
        .route("/api/v1/sites/{id}/log/clear", post(sites::log_clear))
        .route("/api/v1/sites/{id}/ssl/apply", post(sites::ssl_apply))
        .route("/api/v1/ssl/ca", get(sites::ssl_ca_download))
        // DNS 凭据（P2-10 dns-01 的前提）：凭据密文入库、列表只回显掩码；
        // save 按 provider upsert（前端不该关心记录 id）；check 用已存凭据复验
        .route("/api/v1/dns/credentials", get(sites::list_dns_creds).put(sites::save_dns_cred))
        .route("/api/v1/dns/credentials/{provider}", delete(sites::delete_dns_cred))
        .route("/api/v1/dns/credentials/{provider}/check", post(sites::check_dns_cred))
        .route("/api/v1/certs", get(sites::certs))
        .route("/api/v1/certs/{id}/renew", post(sites::cert_renew))
        .route("/api/v1/certs/{id}/auto-renew", patch(sites::cert_auto_renew))
        .route("/api/v1/certs/renew-sweep", get(sites::cert_renew_sweep_state))
        .route("/api/v1/certs/{id}", delete(sites::cert_delete));

    // ── 文件 ──
    // upload 单独放宽 body 上限（axum 默认 2MB 会拦住一切上传）；
    // handler 内仍有 transfer_limit 二次校验（min(平台上限, BODY_LIMIT_UPLOAD)）。
    let file_upload_r = Router::new()
        .route("/api/v1/files/upload", put(files::upload))
        // **分片上传必须收在这个 router 里**：axum 默认 body 上限是 2MB，
        // 4MB 的分片会被整片拒掉。实测踩到过——分片静默失败，只有 2MB 的末片能过，
        // 表现为"完整上传时永远缺前几片"。
        .route("/api/v1/files/multipart/chunk", put(multipart::chunk))
        .layer(axum::extract::DefaultBodyLimit::max(crate::middleware::BODY_LIMIT_UPLOAD));
    let file_r = Router::new()
        .route("/api/v1/files/list", get(files::list))
        .route("/api/v1/files/stat", get(files::stat))
        .route("/api/v1/files/download", get(files::download))
        .route("/api/v1/files/read", get(files::read))
        .route("/api/v1/files/write", put(files::write))
        .route("/api/v1/files/mkdir", post(files::mkdir))
        .route("/api/v1/files/delete", post(files::remove))
        .route("/api/v1/files/trash", get(files::trash_list).post(files::trash))
        .route("/api/v1/files/trash/restore", post(files::trash_restore))
        .route("/api/v1/files/trash/purge", post(files::trash_purge))
        .route("/api/v1/files/rename", post(files::rename))
        .route("/api/v1/files/chmod", post(files::chmod))
        .route("/api/v1/files/action", post(files::action))
        // 分片上传（断点续传）。静态段 `multipart/init` 优先于 `multipart/{id}`，
        // axum 的路由优先级保证两者不冲突。
        .route("/api/v1/files/multipart/init", post(multipart::init))
        // chunk 不在这里：它带大 body，收在 file_upload_r（见上方注释）
        .route("/api/v1/files/multipart/{id}", get(multipart::status).delete(multipart::abort))
        .route("/api/v1/files/multipart/{id}/complete", post(multipart::complete));

    // ── 数据库 ──
    let db_r = Router::new()
        // 引擎元数据：前端下拉/默认端口/账号/能力位的唯一事实源（静态只读，不需 DBMS 能力位）
        .route("/api/v1/db/engines", get(databases::engines))
        .route("/api/v1/db/connections", get(databases::list).post(databases::create))
        .route("/api/v1/db/connections/{id}", patch(databases::update).delete(databases::delete))
        // 连通性自检（静态段，先于 `{conn}/…` 匹配）。带 id = 测已存连接（口令从库里
        // 解密）；不带 = 测表单里尚未保存的参数。失败也是 200 + `{ok:false}`——
        // 「连不上」是检测结果，不是接口故障。
        .route("/api/v1/db/test-connection", post(databases::test_connection))
        .route("/api/v1/db/{conn}/databases", get(databases::databases_of))
        // 「库」的下一级（PG → schema；MySQL/SQLite → 空）。**必须先于** `{db}/tables` 之外
        // 单独存在：它与「库下有哪些表」是两个不同的问题，混成一个端点就会重演
        // 「点任何一层都掉到同一句无表」。
        .route("/api/v1/db/{conn}/{db}/schemas", get(databases::schemas))
        .route("/api/v1/db/{conn}/{db}/tables", get(databases::tables))
        .route("/api/v1/db/{conn}/{db}/{table}/rows", get(databases::rows))
        // 全量表导出 CSV。与 rows 分开成路径而不是加 `?format=csv`：
        // 响应体一个 JSON 一个 text/csv，混在一个端点上契约说不清，
        // 且前端下载走 window.open（GET），与 POST 的 query 也不同。
        .route("/api/v1/db/{conn}/{db}/{table}/export", get(databases::export_csv))
        .route("/api/v1/db/{conn}/backup", post(databases::backup))
        .route("/api/v1/db/{conn}/query", post(databases::query))
        .route("/api/v1/db/{conn}/restore", post(databases::restore))
        // 控制台元数据（能力位 + 引擎相关的默认语句/示例）。**必须在 `{conn}/query` 之外
        // 单独成路径**：它回答"这个连接能不能自己写 SQL、该从哪句开始"，
        // 与"执行一条 SQL"是两个不同的问题。
        .route("/api/v1/db/{conn}/sql-meta", get(databases::sql_meta))
        // 数据库连接说明（对象备注，022）
        .route("/api/v1/db/{conn}/remark", patch(databases::update_remark));

    // ── 防火墙 ──
    let fw_r = Router::new()
        .route("/api/v1/firewall/status", get(firewall::status))
        .route("/api/v1/firewall/enabled", put(firewall::set_enabled))
        .route("/api/v1/firewall/rules", get(firewall::list).post(firewall::apply))
        .route("/api/v1/firewall/rules/{id}", delete(firewall::delete_rule))
        .route("/api/v1/firewall/fail2ban", get(firewall::fail2ban_status))
        .route("/api/v1/firewall/fail2ban/jail", post(firewall::fail2ban_set_jail))
        .route("/api/v1/firewall/fail2ban/unban", post(firewall::fail2ban_unban))
        .route("/api/v1/firewall/fail2ban/ban", post(firewall::fail2ban_ban))
        .route("/api/v1/firewall/fail2ban/params", get(firewall::fail2ban_get_params))
        .route("/api/v1/firewall/fail2ban/params", post(firewall::fail2ban_set_params));

    // ── 安全中心 ──
    let sec_r = Router::new()
        .route("/api/v1/security/baseline", get(security::baseline))
        .route("/api/v1/security/baseline/apply", post(security::baseline_apply))
        .route("/api/v1/security/sessions", get(security::sessions))
        .route("/api/v1/security/sessions/{id}", delete(security::revoke_session))
        // SSH 端口（P1-7）：GET 只读现状；PUT 是**高危写**（需确认词，provider 侧
        // 先做端口占用预检再备份写入，`sshd -t` 失败即回滚）
        .route("/api/v1/security/ssh-port", get(security::ssh_port).put(security::ssh_port_set))
        // SSH 登录 / 爆破记录：只读，数据源走统一日志源（journald）。
        .route("/api/v1/security/ssh-logins", get(security::ssh_logins));

    // ── 计划任务 ──
    let cron_r = Router::new()
        .route("/api/v1/cron/jobs", get(cron::list).post(cron::create))
        .route("/api/v1/cron/jobs/{id}", get(cron::get_job).patch(cron::patch_job).delete(cron::remove))
        .route("/api/v1/cron/jobs/{id}/run", post(cron::run))
        .route("/api/v1/cron/jobs/{id}/webhook", post(cron::webhook_test_job))
        .route("/api/v1/cron/jobs/{id}/runs", get(cron::runs))
        .route("/api/v1/cron/preview", post(cron::preview))
        .route("/api/v1/cron/webhook/test", post(webhook::test))
        // 任务模板：模板只是新建任务的脚手架，与 cron_jobs 无外键关系。
        // 读要 cron.view（选择模板属于"看得见"层级），写要 cron.manage + scheduler.manage。
        .route(
            "/api/v1/cron/templates",
            get(cron_templates::list).post(cron_templates::create),
        )
        .route(
            "/api/v1/cron/templates/{id}",
            put(cron_templates::update).delete(cron_templates::delete),
        );

    // ── 日志 ──
    let log_r = Router::new()
        .route("/api/v1/logs/sources", get(logs::sources))
        .route("/api/v1/logs/stream", get(crate::sse::log_stream))
        .route("/api/v1/logs/{id}/download", get(logs::download))
        .route("/api/v1/logs/{id}/stats", get(logs::stats))
        .route("/api/v1/logs/{id}", get(logs::read));

    // ── 站内通知 ──
    // 查看/标记已读属"看得见"层级（system.view）；删除属管理动作（system.manage）
    let notify_r = Router::new()
        .route("/api/v1/notifications", get(notifications::list))
        .route("/api/v1/notifications/unread-count", get(notifications::unread_count))
        .route("/api/v1/notifications/read-all", post(notifications::read_all))
        .route("/api/v1/notifications/{id}/read", post(notifications::mark_read))
        .route("/api/v1/notifications/{id}", delete(notifications::remove));

    // ── 备份计划（本地） ──
    let backup_r = Router::new()
        .route("/api/v1/backups", get(backups::list).post(backups::create))
        // 连接自检。axum(matchit) 里静态段优先级高于参数段，故与 `/backups/{id}` 不冲突；
        // 放在这里只是让"这是一个固定路径"读起来更直白。
        .route("/api/v1/backups/test-remote", post(backups::test_remote))
        // 系统自动备份（面板库每日快照）。静态段优先于 `{id}`，与 test-remote 同理。
        .route("/api/v1/backups/system", get(backups::system_artifacts))
        .route("/api/v1/backups/system/{name}", get(backups::system_download).delete(backups::system_delete))
        .route("/api/v1/backups/{id}", patch(backups::patch).delete(backups::delete))
        .route("/api/v1/backups/{id}/run", post(backups::run))
        .route("/api/v1/backups/{id}/artifacts", get(backups::artifacts))
        .route("/api/v1/backups/{id}/artifacts/{name}", get(backups::artifact_download))
        .route("/api/v1/backups/{id}/remote/artifacts", get(backups::remote_artifacts))
        .route("/api/v1/backups/{id}/restore", post(backups::restore));

    // ── 容器（Docker）──
    // 只读列举 + 生命周期；能力位不满足时端点内诚实 501（见 routes/containers.rs）
    let container_r = Router::new()
        .route("/api/v1/containers", get(containers::list))
        .route("/api/v1/containers", post(containers::create))
        .route("/api/v1/containers/images", get(containers::images).delete(containers::remove_image))
        .route("/api/v1/containers/images/pull", post(containers::pull))
        .route("/api/v1/containers/{id}/start", post(containers::start))
        .route("/api/v1/containers/{id}/stop", post(containers::stop))
        .route("/api/v1/containers/{id}/restart", post(containers::restart))
        .route("/api/v1/containers/{id}", delete(containers::remove).patch(containers::update_limits))
        // 资源限制的只读快照（docker inspect 的 HostConfig 子集），供编辑弹窗预填
        .route("/api/v1/containers/{id}/limits", get(containers::limits))
        // 一键安装 Docker（仅 binary_missing 时可用，高危二次确认）。
        // 复用 services 的 PackageTask 任务队列，按包管理器选对包名。
        .route("/api/v1/containers/install", post(containers::install))
        // 修复 daemon_unreachable：把面板运行用户加入 docker 组（高危，需二次确认）。
        .route("/api/v1/containers/join-docker-group", post(containers::join_docker_group))
        // 容器备注（022）：容器不入库，存 container_remarks 引用表；读写不强制 Docker 可达
        .route("/api/v1/containers/{id}/remark", get(containers::get_remark).patch(containers::update_remark))
        .route("/api/v1/containers/{id}/logs", get(containers::logs))
        // 交互式进入容器（WS）：协议与卫士同内置终端，见 containers::exec_ws 文档；
        // 权限按 SYSTEM_MANAGE（不是 container.manage）——docker socket 等价宿主 root。
        .route("/api/v1/containers/{id}/exec", get(containers::exec_ws))
        .route("/api/v1/containers/stats", get(containers::stats))
        // 网络列举（只读）：docker network ls --no-trunc，需 container.view
        .route("/api/v1/containers/networks", get(containers::networks))
        // 卷列举（只读）：docker volume ls（无 --no-trunc，卷名默认不截断），需 container.view
        .route("/api/v1/containers/volumes", get(containers::volumes))
        // Compose 项目列举（只读）：docker compose ls --all --format json，需 container.view
        .route("/api/v1/containers/compose", get(containers::compose_projects))
        // Compose 生命周期动作（写）：up/stop/restart/down，需 container.manage。
        // down 需手输项目名确认；down 永不带 -v（不删卷）。
        .route("/api/v1/containers/compose/{project}/act", post(containers::compose_act))
        // 面板编排（stack 定义）：读写 `<data_dir>/compose-stacks/` 里的文件。
        // ⚠ 不检查 docker 可用性：改编排定义与 daemon 无关（见 routes/containers.rs 注释）。
        .route("/api/v1/containers/stacks", get(containers::stack_list))
        .route("/api/v1/containers/stacks/import-preview", post(containers::stack_import_preview))
        .route("/api/v1/containers/stacks/{project}", get(containers::stack_get).put(containers::stack_save));

    // ── 本机便签（025：多条，由 022 单例说明升级） ──
    let notes_r = Router::new()
        .route("/api/v1/server/notes", get(notes::list).post(notes::create))
        .route(
            "/api/v1/server/notes/{id}",
            patch(notes::update).delete(notes::delete),
        );

    // ── 用户级终端快捷命令（039）：按登录用户隔离，跨设备同步 ──
    let quick_cmd_r = Router::new()
        .route(
            "/api/v1/user/quick-commands",
            get(quick_commands::list).post(quick_commands::create),
        )
        .route(
            "/api/v1/user/quick-commands/{id}",
            patch(quick_commands::update).delete(quick_commands::delete),
        );

    // ── 用户级界面偏好（042）：按登录用户隔离，跨浏览器/设备同步显示时区 ──
    // 读无所谓权限（读的是自己的）；写也只需登录——改的是「自己怎么看」，
    // 不是服务器状态，与 settings（面板级、跟角色走）严格分开。
    let prefs_r = Router::new().route(
        "/api/v1/user/preferences",
        get(preferences::get_prefs).patch(preferences::patch_prefs),
    );

    // ── WAF 策略模板（026） ──
    let waf_tpl_r = Router::new()
        .route("/api/v1/waf/templates", get(waf_templates::list).post(waf_templates::create))
        .route(
            "/api/v1/waf/templates/{id}",
            get(waf_templates::get).patch(waf_templates::update).delete(waf_templates::delete),
        );

    // ── 拦截事件 / 威胁日志（027） ──
    let waf_evt_r = Router::new()
        .route("/api/v1/waf/events", get(waf_events::list_events));

    // ── WAF 拦截告警配置（028） ──
    let waf_alert_r = Router::new()
        .route("/api/v1/waf/alert", get(waf_alert::get_alert).put(waf_alert::put_alert));

    // ── 任务中心 ──
    let task_r = Router::new()
        .route("/api/v1/tasks", get(tasks::list))
        .route("/api/v1/tasks/{id}", get(tasks::get))
        .route("/api/v1/tasks/{id}/cancel", post(tasks::cancel))
        .route("/api/v1/tasks/{id}/output", get(tasks::output));

    // ── 设置 / 用户 / 审计 ──
    let cfg_r = Router::new()
        .route("/api/v1/settings", get(settings::get).patch(settings::patch))
        .route("/api/v1/settings/dashboard", get(dashboard::get).put(dashboard::put))
        .route("/api/v1/settings/readiness", get(readiness::get).put(readiness::put))
        // C10 设置页「测试连接」：真实探测 OpenAI 兼容 /v1/models（仅耗时探测，不改配置）
        .route("/api/v1/settings/llm/test", post(settings::test_llm))
        .route("/api/v1/users", get(users::list).post(users::create))
        .route("/api/v1/users/{id}", patch(users::patch).delete(users::delete))
        .route("/api/v1/roles", get(roles::list).post(roles::create))
        .route("/api/v1/roles/{name}", patch(roles::patch).delete(roles::remove))
        .route("/api/v1/audit", get(audit::list))
        // 导出：与列表共用筛选条件，返回 CSV 附件（取证/合规用途）
        .route("/api/v1/audit/export", get(audit::export))
        // 哈希链校验：一键确认审计记录未被改动（P2-11）
        .route("/api/v1/audit/verify", get(audit::verify));

    // ── SSE：多频道 ──
    let sse_r = Router::new()
        .route("/api/v1/events/metrics", get(crate::sse::metrics_stream))
        .route("/api/v1/events/tasks", get(crate::sse::task_stream))
        .route("/api/v1/events/logs", get(crate::sse::log_stream));

    // ── Web 终端（WebSocket）──
    // 独立守卫：仅 require_auth。WS 升级无法携带 X-CSRF-Token 头，故同源校验
    // 改在 handler 内用 Origin == scheme://Host 完成（见 routes/terminal.rs）。
    let terminal_r = Router::new()
        .route("/api/v1/terminal", get(terminal::ws_handler))
        .layer(middleware::from_fn_with_state(state.clone(), crate::middleware::require_auth));

    // ── AI 助手（只读诊断）──
    // 独立子路由：诊断是**只读**语义，只读模式下同样可用（刻意不经 read_only_guard）。
    //
    // ⚠ 但它仍是 POST，且一次调用会做全量采集、可选地外发 LLM——**必须过
    // guard_write（Origin + 双提交 token）**。此前只挂 require_auth，等于给
    // 跨站页面留了一个「诱导已登录用户触发昂贵诊断」的入口；POST 用错语义
    // 不代表可以豁免 CSRF。
    let asst_r = Router::new()
        .route("/api/v1/assistant/diagnose", post(assistant::diagnose))
        .layer(middleware::from_fn(crate::middleware::guard_write))
        .layer(middleware::from_fn_with_state(state.clone(), crate::middleware::require_auth));

    // ── 需登录的根路由 ──
    // 严格模式：能力位不支持的整域**不注册**（端点走统一 404 fallback，而不是
    // handler 的 501 诊断）。条件 merge 集中在这一段，便于
    // `module_gates_match_wired_routers` 与 MODULE_CAP_GATES 逐条对照。
    let mut authed = Router::new()
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/auth/password", post(auth::change_password))
        // MFA（TOTP）：三条都需登录—— enroll 属"给自己绑定"，不能是公开端点
        .route("/api/v1/auth/mfa/enroll", post(auth::mfa_enroll))
        .route("/api/v1/auth/mfa/verify", post(auth::mfa_verify))
        .route("/api/v1/auth/mfa/disable", post(auth::mfa_disable))
        .merge(system_r);
    if !strict || module_cap_enabled(&state, cap_keys::PROCESS_LIST) { authed = authed.merge(proc_r); }
    if !strict || module_cap_enabled(&state, cap_keys::SERVICE_MANAGE) { authed = authed.merge(svc_r); }
    if !strict || module_cap_enabled(&state, cap_keys::WEBSERVER_MANAGE) { authed = authed.merge(site_r); }
    authed = authed.merge(file_r).merge(file_upload_r);
    if !strict || module_cap_enabled(&state, cap_keys::DBMS_MANAGE) { authed = authed.merge(db_r); }
    if !strict || module_cap_enabled(&state, cap_keys::FIREWALL_MANAGE) { authed = authed.merge(fw_r); }
    authed = authed.merge(sec_r);
    if !strict || module_cap_enabled(&state, cap_keys::SCHEDULER_MANAGE) { authed = authed.merge(cron_r); }
    if !strict || module_cap_enabled(&state, cap_keys::LOGS_READ) { authed = authed.merge(log_r); }
    authed = authed.merge(notify_r).merge(backup_r);
    if !strict || module_cap_enabled(&state, cap_keys::CONTAINER_MANAGE) { authed = authed.merge(container_r); }
    authed = authed
        .merge(notes_r)
        .merge(quick_cmd_r)
        .merge(prefs_r)
        .merge(waf_tpl_r)
        .merge(waf_evt_r)
        .merge(waf_alert_r)
        .merge(task_r)
        .merge(cfg_r)
        .merge(sse_r)
        .layer(middleware::from_fn_with_state(state.clone(), crate::middleware::read_only_guard))
        .layer(middleware::from_fn(crate::middleware::guard_write))
        // 认证守卫只罩在 authed 上：public（登录/版本/健康检查/SPA）无需登录即可进入。
        // 若误放到全局，登录接口会被自己的 401 挡在门外（历史 bug）。
        .layer(middleware::from_fn_with_state(state.clone(), crate::middleware::require_auth));

    let mut root = Router::new().merge(public).merge(authed);
    // 终端是独立子路由（WS 的 CSRF 在 handler 内用 Origin 校验），同样纳入严格模式：
    // 它是本机最高危的入口，能力不支持时连端点都不该存在。
    if !strict || module_cap_enabled(&state, cap_keys::TERMINAL_MANAGE) { root = root.merge(terminal_r); }
    root
        .merge(asst_r)
        // ⚠ security_headers **刻意不挂在这里**：生产链在 build_router 之后还会
        //   `.route("/healthz")` 与 `.fallback(embed::static_handler)`，而 axum 的
        //   layer 只包裹调用时已存在的路由 / fallback —— 之后新增的 /healthz 与
        //   替换后的 SPA fallback 会整条绕过本层，导致登录页 / JS / 404 / healthz
        //   一个安全头都没有（接口有防护、页面没防护）。
        //   故统一挂到 cmd/serve.rs 的 `.fallback()` 之后，与 request_log 同层链，
        //   一次覆盖 API / SPA / 静态资源 / healthz / CatchPanic 转出的 500。
        //   全链只许一个挂点，双挂会重复执行；由 ci/check_security_headers.py 钉住。
        // 兜底：未匹配路由返回结构化 404（不暴露路由表）
        .fallback(handler_404)
        // panic 兜底：**最后加 = 最外层**，才能盖住内层中间件与所有 handler（含 fallback）。
        // 不加这层时 handler panic 会让连接任务崩溃，客户端看到的是空响应/连接重置。
        .layer(tower_http::catch_panic::CatchPanicLayer::custom(crate::panic_guard::handle_panic))
        // ⚠ 请求级结构化日志（request_log）**不挂在本函数里**：生产 serve 链在
        // main.rs 中还会 `.fallback(embed::static_handler)` 做 SPA 兜底，按 axum
        // 语义那次 `.fallback()` 会**整体替换**本函数设的 fallback 路由，且新
        // fallback 不被此前任何 `.layer()` 包裹——日志层若挂在这里，未匹配请求
        // （404 / SPA miss）会整条绕过它、不留日志行（冒烟实测：每个 404 都无行）。
        // 故 request_log 由 main.rs 挂成生产链**最外层**（兜底与 /healthz 之后），
        // 且全链只许一个挂点（双挂 = 每请求两行）；次序与唯一性由 main.rs 的
        // `wiring_guard_tests` 两个守卫钉住。
        .with_state(state)
}

async fn handler_404(req: Request) -> (StatusCode, axum::Json<Envelope<()>>) {
    let rid = req.headers().get("x-request-id")
        .and_then(|v| v.to_str().ok()).unwrap_or("-").to_string();
    let e: Envelope<()> = Envelope { code: 10004, message: "not found", data: None, request_id: rid };
    (StatusCode::NOT_FOUND, axum::Json(e))
}

/// 写操作审计入口。**每个写 handler 结束时调用。**
///
/// 实现要点：审计写入走 WriterActor（单写队列），**绝不**在业务事务内同步插入
/// —— 实测长事务耗时 1:1 传导给其他写者。
pub async fn audit(state: &AppState, s: &Session, action: &'static str,
                   target: &str, result: &'static str) {
    // 来源 IP 取自登录那一刻（Session::ip）。此前硬编码空串，导致审计列表
    // 的「来源 IP」列永远是"—"，面板被爆破时无法追溯操作来源。
    audit_actor(state, &s.username, session_ip(s), action, target, result, "{}").await;
}

/// 与 [`audit`] 相同，但**审计写失败即返回错误**，由调用方拒绝继续。
///
/// 只用于「拖走整机数据」这类**必须留痕**的动作（备份产物下载）：普通写操作的
/// 审计失败只打 stderr（操作已生效，硬失败反而让用户白丢一次操作），而下载
/// 在审计未落库时直接放行，等于把「谁把整库拖走了」这条唯一线索丢掉。宁可在
/// 库不可写时拒绝下载（此时备份下载本来也无从追溯）。
pub async fn audit_strict(
    state: &AppState,
    s: &Session,
    action: &'static str,
    target: &str,
    result: &'static str,
    detail_json: &str,
) -> ApiResult<()> {
    match write_audit(state, &s.username, session_ip(s), action, target, result, detail_json).await {
        Ok(()) => Ok(()),
        Err(e) => {
            // 原始错误只进 stderr：给客户端的文案固定，避免把库内部细节带回响应。
            eprintln!("[WARN] 审计写入失败，已拒绝动作 action={action} error={e}");
            Err(ApiError::new(
                50002,
                StatusCode::INTERNAL_SERVER_ERROR,
                "审计日志写入失败，已拒绝该操作（该动作必须留痕）",
            ))
        }
    }
}

/// `Session::ip` 为空时统一记 `unknown`（审计列的「来源 IP」不允许空白）。
fn session_ip(s: &Session) -> &str {
    if s.ip.is_empty() { "unknown" } else { &s.ip }
}

/// 带显式 actor / IP / detail 的审计写入——**用于登录失败这类"没有 Session"的路径**。
///
/// 登录成功走 `audit()`（有 Session）；失败时会话尚未建立，若复用 `audit()` 就得
/// 伪造一个 Session，反而把"谁在爆破"的信息丢掉。本函数让失败记录带上真实来源 IP
/// 与失败原因，审计列表才能回答"哪个 IP 在什么时间连续猜错了口令"。
///
/// `detail_json` 必须是**合法 JSON 字符串**（调用方用 `serde_json::json!` 构造）；
/// 写入前按 schema 约束截到 ≤2KB，且只截在 UTF-8 字符边界上。
pub async fn audit_actor(state: &AppState, actor: &str, ip: &str, action: &'static str,
                         target: &str, result: &'static str, detail_json: &str) {
    if let Err(e) = write_audit(state, actor, ip, action, target, result, detail_json).await {
        // 审计写失败必须留痕：静默丢弃会让"操作已生效但无记录"，事后无法发现。
        // 用 eprintln! 而非 tracing：panel-api 未引入日志设施（依赖预算纪律：零新依赖）。
        // stderr 在 systemd 部署下进 journald（journalctl -u panel），非 systemd 部署
        // 打到启动终端；**不会**重定向进 /var/log/forkpanel 下的文件。
        eprintln!("[WARN] 审计日志写入失败（操作已生效但无留痕） action={action} error={e}");
    }
}

/// 审计写入的唯一实现。`audit_actor` 吞错并打 stderr；[`audit_strict`] 把错误交给调用方。
async fn write_audit(state: &AppState, actor: &str, ip: &str, action: &'static str,
                     target: &str, result: &'static str, detail_json: &str)
                     -> Result<(), panel_core::PanelError> {
    let actor = actor.to_string();
    let ip = ip.to_string();
    let target = target.to_string();
    // 统一敏感键脱敏（S1）：不能只靠调用方纪律不塞口令/token。append-only + 哈希链
    // 让误落的敏感值几乎无法撤回，故在唯一写入口强制过一遍；脱敏后再截断。
    let detail = crate::audit_redact::redact_audit_detail(detail_json);
    let detail = if detail.len() > 2048 {
        let mut end = 2048;
        while end > 0 && !detail.is_char_boundary(end) { end -= 1; }
        detail[..end].to_string()
    } else { detail };
    // 主密钥决定能否落哈希链：`None`（master.key 未加载）时仍照常写审计——
    // 宁可"可写但暂不可校验"，也不要因为缺密钥把审计整条丢掉。
    // 代价是那段时间的记录 `hash` 为 NULL，校验端点会如实把它们算作未上链。
    let key = state.master_key;
    let ts = crate::now_unix();
    state.db.exec(move |conn| {
        match key {
            Some(k) => {
                // 链式写入：读链尾、插入、推进锚点必须在同一事务里（见 audit_chain::append）。
                let mut row = crate::audit_chain::AuditRow {
                    id: 0,
                    ts,
                    actor,
                    actor_ip: Some(ip),
                    action: action.to_string(),
                    target: Some(target),
                    result: result.to_string(),
                    detail_json: Some(detail),
                };
                crate::audit_chain::append(conn, &k, &mut row)
                    .map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
            }
            None => {
                conn.execute(
                    "INSERT INTO audit_log(ts, actor, actor_ip, action, target, result, detail_json)
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![ts, actor, ip, action, target, result, detail],
                ).map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
            }
        }
        Ok(panel_db::WriteAck { rows_changed: 1 })
    }).await.map(|_| ())
}

/// 系统发起的操作（调度器 / 内部周期任务）留痕。
///
/// 与 `audit` 的区别：无用户 Session，actor 固定为 `"system"`、无来源 IP。
/// 用于把"系统自动做了什么"也写进操作日志——否则自动续期、自动备份等
/// 非人工动作在 UI 审计轨迹里完全不可见，出事时只能去翻服务端日志。
pub async fn audit_system(state: &AppState, action: &'static str,
                          target: &str, result: &'static str) {
    audit_actor(state, "system", "", action, target, result, "{}").await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_ok_shape() {
        let e: Envelope<u32> = Envelope::ok(42, "rid-1".into());
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["code"], 0);
        assert_eq!(v["data"], 42);
        assert_eq!(v["request_id"], "rid-1");
    }

    /// **真·装配路由**。
    ///
    /// 此前这条测试创建了 mock OS 适配器却**从没用它**，`_assert_router` 也**从未被
    /// 调用**——整条测试**零断言**，是"看着有测试、其实什么都没测"的典型。
    /// 现在真的 `build_router`，并打一个**公开端点**证明它能服务请求：
    /// 路由装配被改坏（漏 merge 某组路由）时这条会红，而旧写法永远绿。
    #[tokio::test]
    async fn router_builds_and_serves_a_public_endpoint() {
        use tower::ServiceExt;

        let os: std::sync::Arc<dyn panel_os::OsAdapter> =
            std::sync::Arc::new(panel_os::mock::MockOsAdapter::new());
        // 带 pid：并行跑测试时各用各的目录，避免共用一个 t.db 互相干扰
        let dir = std::env::temp_dir().join(format!("panel-router-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let tier = panel_core::Tier::Nano;
        {
            let mut c = panel_db::open(&db_path, tier, "NORMAL").unwrap();
            panel_db::migrate::apply(&mut c).unwrap();
        }
        let writer = std::sync::Arc::new(
            panel_db::WriterActor::spawn(db_path.clone(), tier, "NORMAL").unwrap());
        let pool = std::sync::Arc::new(panel_db::ReadPool::new(&db_path, tier).unwrap());
        let tasks = std::sync::Arc::new(panel_task::TaskRunner::new(
            writer.clone(), tier, db_path.clone(), "NORMAL".to_string()));
        let metrics = std::sync::Arc::new(std::sync::Mutex::new(
            panel_db::aggregator::Aggregator::new(tier)));
        let state = std::sync::Arc::new(crate::AppState::new(
            os, writer, pool, tasks, metrics, tier, None, false, 5,
            std::time::Duration::from_secs(1800), std::time::Duration::from_secs(43_200),
            90, 50_000, true, 2083, true, "NORMAL".to_string(), 7, false, None, std::sync::Arc::new(|_: &str| Ok::<(), panel_core::PanelError>(())), None));

        let app = crate::routes::build_router(state);
        let res = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/version")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .expect("Router 应能处理请求");
        assert_eq!(res.status(), 200, "/api/v1/version 是公开端点，不该被鉴权或漏装配拦下");
    }

    /// P1-9：**能力位 ↔ 路由集合一致性**。
    ///
    /// 严格模式的挂载条件是运行时 `if`，删掉一条不会让任何既有测试变红——功能照常，
    /// 只是少一层攻击面收敛（与 `capability_gates_census` 同一类只能源码级断言的接线）。
    /// 这里把生产代码里真实的 `if … merge` 逐条抽出来，与 MODULE_CAP_GATES 对照：
    /// 少挂一个域、把能力位写错、表名写错、开关被删，全都红。
    #[test]
    fn module_gates_match_wired_routers() {
        let prod = crate::test_support::production_source(include_str!("routes.rs"));
        // 生产段里只应有这一处开关（注释/test 段已被剥离），否则改了开关名守卫会恒绿。
        assert_eq!(prod.matches("PANEL_STRICT_MODULES").count(), 1,
            "严格模式开关必须恰好读一次环境变量");

        fn wired(prod: &str) -> Vec<(String, String)> {
            const NEEDLE: &str = "module_cap_enabled(&state, cap_keys::";
            let mut out = Vec::new();
            let mut rest = prod;
            while let Some(i) = rest.find(NEEDLE) {
                rest = &rest[i + NEEDLE.len()..];
                let cap_end = rest.find(')').expect("能力位调用必须闭合");
                let cap = &rest[..cap_end];
                let after = &rest[cap_end..];
                let m = after.find(".merge(").expect("能力位判断后必须紧跟 merge");
                let mrest = &after[m + ".merge(".len()..];
                let end = mrest.find(')').expect("merge 调用必须闭合");
                out.push((mrest[..end].to_string(), cap.to_string()));
                rest = mrest;
            }
            out
        }
        let mut actual = wired(&prod);
        let mut expected: Vec<(String, String)> = MODULE_CAP_GATES
            .iter()
            .map(|(router, cap, _)| (router.to_string(), cap.to_string()))
            .collect();
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected,
            "严格模式的 if-merge 与 MODULE_CAP_GATES 必须逐条一致：\n实际 {actual:?}\n期望 {expected:?}");

        let caps_src = include_str!("../../panel-core/src/lib.rs");
        for (router, _, cap_value) in MODULE_CAP_GATES {
            assert!(prod.contains(&format!("let {router} = Router::new()")),
                "门控表里的 `{router}` 没有对应的 Router 定义");
            assert!(caps_src.contains(&format!("\"{cap_value}\"")),
                "门控表里的能力位 `{cap_value}` 不在 panel_core::cap_keys 中");
        }
    }

    /// P1-9 行为：**关闭某域后该域所有端点 404**，其余域与默认模式不动。
    ///
    /// 未认证请求即可区分：路由存在 → require_auth 401；路由没挂 → fallback 404。
    /// 这样不必构造合法会话，也不依赖任何 handler 的业务返回。
    #[tokio::test]
    async fn strict_mode_unmounts_disabled_module() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        async fn status(app: &axum::Router, uri: &str) -> axum::http::StatusCode {
            app.clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .expect("Router 应能处理请求")
                .status()
        }
        fn state_with_cap_off(cap: &str) -> Shared {
            let mut st = crate::test_support::mock_app_state();
            st.capabilities.insert(cap.to_string(), panel_core::Capability::no("forced_off"));
            std::sync::Arc::new(st)
        }

        let off = state_with_cap_off(cap_keys::SCHEDULER_MANAGE);
        let strict = build_router_with(off.clone(), true);
        let normal = build_router_with(off, false);

        assert_eq!(status(&strict, "/api/v1/cron/jobs").await, StatusCode::NOT_FOUND,
            "严格模式下 scheduler.manage 不支持 → 整个 cron 域不该注册");
        assert_eq!(status(&normal, "/api/v1/cron/jobs").await, StatusCode::UNAUTHORIZED,
            "同一状态、非严格模式下路由仍在（401 证明它挂在 require_auth 之后）");
        assert_eq!(status(&strict, "/api/v1/settings").await, StatusCode::UNAUTHORIZED,
            "严格模式不得误伤未关闭的域");

        let term_off = state_with_cap_off(cap_keys::TERMINAL_MANAGE);
        let strict_term = build_router_with(term_off.clone(), true);
        let normal_term = build_router_with(term_off, false);
        assert_eq!(status(&strict_term, "/api/v1/terminal").await, StatusCode::NOT_FOUND,
            "终端是独立子路由，严格模式同样要摘掉");
        assert_ne!(status(&normal_term, "/api/v1/terminal").await, StatusCode::NOT_FOUND,
            "非严格模式终端仍挂载");
    }

    /// 默认模式是既有部署的兼容底线：所有域都必须在，一个都不能被严格模式误裁。
    #[tokio::test]
    async fn default_mode_keeps_all_module_routers_mounted() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        let app = build_router_with(std::sync::Arc::new(crate::test_support::mock_app_state()), false);
        for uri in [
            "/api/v1/processes", "/api/v1/services", "/api/v1/sites",
            "/api/v1/firewall/status", "/api/v1/cron/jobs", "/api/v1/logs/sources",
            "/api/v1/db/engines", "/api/v1/containers", "/api/v1/terminal",
        ] {
            let res = app.clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .expect("Router 应能处理请求");
            assert_ne!(res.status(), StatusCode::NOT_FOUND,
                "{uri} 在默认模式下不该被摘掉（严格模式必须显式 opt-in）");
        }
    }

    /// ⭐⭐ **能力门接线普查**（二轮审计 P1-22）。
    ///
    /// **不变量**：前端 `auth.supported(CAP.X)` 置灰的每一个**条件能力位**，
    /// 后端都必须有对应门——置灰是前端单方面的承诺，后端没有同口径 501 时，
    /// 「置灰」与「实际可用」双向脱节：适配器一旦改判（如 caddy render 实装、
    /// 新平台缺 procfs），前端静默置灰而后端照常服务，用户白白用不上功能。
    ///
    /// 为什么用计数而非 `contains`：删掉任一门都不会让任何行为测试变红
    /// （功能照常，只是少一层保护）——与 `heavy_handlers_are_actually_wired`
    /// 同一类「只能源码级断言」的接线。**精确计数**同时钉住两个方向：
    /// 少一个（门被删）与多一个（新端点接了门）都必须显式改这里，
    /// 逼一次「口径是否还一致」的主动复核，而不是静默漂移。
    ///
    /// needle 统一带 `.get(` 前缀：`cap_keys::X` 还会出现在错误载荷里
    /// （如 `unsupported(cap_keys::TERMINAL_MANAGE)`、containers 的 detail），
    /// 那些不是门。**恒 yes 的位**（METRICS_READ / FILE_READ / FILE_WRITE /
    /// CONTAINER_VIEW / USER_MANAGE，适配器写死 yes）
    /// 不在表内——它们的前端置灰分支是死代码，后端加门也是死代码；
    /// 若哪天把它们改成条件位，**必须**同时加门并登记进本表。
/// （P2-5 正是把 PROCESS_SIGNAL 从这一档改成条件位的实例：发信号要 euid 0，
///  而列表只读 /proc——两者从此分流，各自在表内登记，不再共用一位。）
    #[test]
    fn capability_gates_census() {
        // (文件, needle, 期望出现次数, 说明)
        let cases: [(&str, &str, usize, &str); 26] = [
            (include_str!("routes/services/mod.rs"), ".get(cap_keys::SERVICE_MANAGE)", 9, "services::*"),
            (include_str!("routes/services/packages.rs"), ".get(cap_keys::PACKAGE_INSTALL)", 5, "packages::*"),
            // 3 = upgradable / upgrade 两个门 + 启动预热的能力位判定（预热不是门：
            // 不支持就直接跳过，避免在无 apt 的机器上白跑一次探测并留下错误日志）。
            (include_str!("routes/services/packages.rs"), ".get(cap_keys::PACKAGE_UPGRADE)", 3, "packages::*"),
            (include_str!("routes/firewall.rs"), ".get(cap_keys::FIREWALL_MANAGE)", 5, "firewall::*"),
            (include_str!("routes/firewall.rs"), ".get(cap_keys::FAIL2BAN)", 6, "firewall::*（原有 3 + params 读写各 1 + 日志页手动封禁 1）"),
            (include_str!("routes/cron.rs"), ".get(cap_keys::SCHEDULER_MANAGE)", 8, "cron::* 每个 handler 一道（含 remove）"),
            // list 只读、故意不设门（只读账号也要能选模板），故是 2 而不是 4。
            (include_str!("routes/cron_templates.rs"), ".get(cap_keys::SCHEDULER_MANAGE)", 3, "cron_templates::create / update / delete"),
            (include_str!("routes/containers.rs"), ".get(cap_keys::CONTAINER_MANAGE)", 1, "ensure_supported helper 内一道"),
            (include_str!("routes/containers.rs"), "ensure_supported(&state)?", 14, "14 个 handler 的接线（含 docker update 与 limits）"),
            (include_str!("routes/processes.rs"), ".get(cap_keys::PROCESS_LIST)", 1, "processes::list（P1-22 修复）"),
            (include_str!("routes/processes.rs"), ".get(cap_keys::PROCESS_SIGNAL)", 1, "processes::kill（P2-5 修复）"),
            (include_str!("routes/databases.rs"), ".get(cap_keys::DBMS_MANAGE)", 1, "ensure_dbms helper 内一道"),
            (include_str!("routes/databases.rs"), "ensure_dbms(&state)?", 15, "15 个 handler 的接线（含连通性自检）"),
            (include_str!("routes/sites/crud.rs"), ".get(cap_keys::WEBSERVER_MANAGE)", 3, "create / update 翻转 / delete"),
            (include_str!("routes/sites/apply.rs"), ".get(cap_keys::WEBSERVER_MANAGE)", 2, "apply / reload"),
            (include_str!("routes/sites/conf.rs"), ".get(cap_keys::WEBSERVER_MANAGE)", 3, "conf::*"),
            (include_str!("routes/sites/conf.rs"), ".get(cap_keys::LOGS_READ)", 1, "sites::logs"),
            (include_str!("routes/logs.rs"), ".get(cap_keys::LOGS_READ)", 4, "logs::*（sources + read + download + stats 各一道）"),
            // 3 = ssl_apply / ssl_upload 两个端点门 + 证书删除后重下发站点前的能力确认
            // （重下发是内部辅助，能力不支持时直接跳过而不是抛 501）。
            (include_str!("routes/sites/ssl.rs"), ".get(cap_keys::WEBSERVER_MANAGE)", 3, "ssl::*"),
            (include_str!("routes/sites/ssl.rs"), ".get(cap_keys::SSL_ACME)", 5, "ssl_apply 的 http-01 与 dns-01 各一道（P2-10 起两条 ACME 路径独立校验）/ renew / sweep / 设置"),
            (include_str!("routes/sites/ssl.rs"), ".get(cap_keys::SSL_SELFSIGNED)", 2, "ssl_apply / cert_renew"),
            // 3 = plans.rs 的 run / sweep_due + restore.rs 的 restore（拆分后按文件分别钉住）
            (include_str!("routes/backups/plans.rs"), ".get(cap_keys::BACKUP_MANAGE)", 2, "backups::run / sweep_due"),
            (include_str!("routes/backups/restore.rs"), ".get(cap_keys::BACKUP_MANAGE)", 1, "backups::restore"),
            (include_str!("routes/terminal.rs"), ".get(cap_keys::TERMINAL_MANAGE)", 1, "terminal::ws_handler"),
            (include_str!("routes/expose.rs"), ".get(cap_keys::EXPOSE_MANAGE)", 3, "expose：ensure_supported 两道（supported 判定 + 取 reason）+ status 一道（只报告能力状态，不是门）"),
            (include_str!("routes/expose.rs"), "ensure_supported(&state)?", 2, "apply / remove 各接一道能力门"),
        ];
        for (src, needle, want, who) in cases {
            // ⚠ 生产段：注释里逐字写着这些 needle，不剔会恒真；测试块里的
            // 同形调用同样会假绿——两者都由 production_source 一并处理。
            let code = crate::test_support::production_source(src);
            let got = code.matches(needle).count();
            assert_eq!(
                got, want,
                "{who}：`{needle}` 应恰好出现 {want} 次，实际 {got} 次。\
                 少了＝能力门被删（前端置灰失去后端口径，静默失同步）；\
                 多了＝新端点接了门或写法变了——先确认口径，再改这里。"
            );
        }
    }

    /// **接线守卫**：审计导出端点必须存在，且只以 GET 暴露。
    ///
    /// 存在理由：导出端点如果被误删，不会影响 `list`，前端按钮点了才发现 404；
    /// 若被改成 POST，浏览器无法直接下载、前端也得跟着改。两种都不会被任何
    /// 行为测试察觉（现有测试只覆盖 `list`），所以钉在源码上。
    #[test]
    fn audit_export_route_is_wired_as_get() {
        let prod = crate::test_support::production_source(include_str!("routes.rs"));
        assert_eq!(
            prod.matches(r#".route("/api/v1/audit/export", get(audit::export))"#).count(),
            1,
            "审计导出路由必须恰好挂载一次"
        );
    }

    /// 告警规则端点必须真的挂进路由：漏挂时前端拿到 404，而规则模块单测全绿。
    #[test]
    fn alert_rules_route_is_wired_as_get_and_put() {
        let prod = crate::test_support::production_source(include_str!("routes.rs"));
        assert_eq!(
            prod.matches(r#".route("/api/v1/system/alert-rules", get(alert_rules::get_rules).put(alert_rules::put_rules))"#).count(),
            1,
            "告警规则路由必须恰好挂载一次（GET 读 + PUT 写）"
        );
    }

    /// 导出与列表必须共用同一套筛选与同一权限：两者一旦分叉，
    /// 「看到的」与「导出的」就会不一致，而审计场景下这是取证事故。
    #[test]
    fn audit_export_reuses_list_filters_and_permission() {
        let src = crate::test_support::production_source(include_str!("routes/audit.rs"));
        // 导出 handler 内必须调 Filters::parse（不是另写一份参数解析）
        let exp = src
            .find("pub async fn export(")
            .expect("export handler 必须存在");
        let body = &src[exp..];
        let end = body.find("\n}\n").map(|i| i + 2).unwrap_or(body.len());
        let body = &body[..end];
        assert!(
            body.contains("Filters::parse(&q)"),
            "导出必须复用 Filters::parse，不能另写一份筛选口径"
        );
        assert!(
            body.contains("perm::AUDIT_VIEW"),
            "导出必须要求 AUDIT_VIEW，否则等于把审计材料对无权限角色敞开"
        );
    
}

    /// 全局 fail-closed：二次提权机制已于 2026-12-07 全量拆除（含 reboot）。
    ///
    /// 原守卫只钉住 6 处提权门调用，但终端 WS 早在 2026-12-03 就移除了提权门，
    /// 拿到登录会话即可 root shell——「有门但可绕过」比没门更误导。现在扫整个 API crate
    /// 的生产源码（剔测试段与注释），任何一处重新引入提权标识符都判红。
    #[test]
    fn elevation_mechanism_is_absent_from_all_production_code() {
        // 禁词运行时拼接：本测试自身必须列出全部标识符，而 production_source
        // 按行计花括号，测试里的字符串（如断言文案的 `{}`）可能打断配对，把测试段
        // 误当生产段留下——守卫就会扫到自己、恒红。拼起来后测试源码里没有完整字面量。
        const PARTS: [(&str, &str); 11] = [
            ("require", "_elevated"), ("elevated", "_until"), ("is", "_elevated"),
            ("set_elevated", "_until"), ("elevation", "_required"),
            ("elevation", "_failed"), ("elevation", "_window"),
            ("elevate", "_limits"), ("ELEVATE", "_LIMIT"),
            ("ELEVATE", "_WINDOW"), ("auth", "/elevate"),
        ];
        let banned: Vec<String> = PARTS.iter().map(|(a, b)| format!("{a}{b}")).collect();

        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("src 目录必须可读") {
                let p = entry.expect("目录项必须可读").path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                    out.push(p);
                }
            }
        }

        let mut files = Vec::new();
        walk(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
        assert!(files.len() >= 30, "扫描前提不成立：只找到 {} 个 .rs 文件", files.len());
        for f in files {
            let src = crate::test_support::production_source(
                &std::fs::read_to_string(&f).expect("源码必须可读"),
            );
            let lower = src.to_ascii_lowercase();
            for token in &banned {
                assert!(
                    !lower.contains(&token.to_ascii_lowercase()),
                    "{} 仍有二次提权残留 `{}`", f.display(), token
                );
            }
        }
    }
}
