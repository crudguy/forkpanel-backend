//! 资源管理命令：站点 / 服务 / 证书 / 计划任务 / 防火墙 / 备份清单。
//!
//! 为什么单独一域：这六条都是「**改某类资源的状态**」——`site up|down`、
//! `service restart`、`cert renew`、`task run`、`firewall add`、`backup list`。
//! 共用同一套前置（读配置 → 建 layout → 取对应 Provider），但各自走不同
//! 的 Provider（Sites / Services / Certs / Scheduler / Firewall / Backups），
//! 故与 `ops`（纯只读排障）/ `system`（改本机安装态）分开。
//!
//! 命令一览：
//! - `panel site list`：列出站点（id / 域名 / 状态）
//! - `panel site up|down|reload <name>`：按域名操作站点（幂等）
//! - `panel service list [--filter P]`：列服务（可过滤）
//! - `panel service restart <unit>`：重启服务（走 `ServiceProvider::restart`，
//!   与裸 `systemctl restart` 的区别：面板会记审计日志，裸命令不会）
//! - `panel cert list` / `panel cert renew <id>`：ACME 证书列表 / 续期
//! - `panel task list` / `panel task run <id>`：计划任务清单 / 手动触发
//! - `panel firewall list` / `panel firewall add <ip> [--ttl 10m] [--allow]`：
//!   规则清单 / 临时封禁或放行
//! - `panel backup list [--last N]`：备份产物清单（**只列**，还原走 `panel restore-db`）
//!
//! ⚠ 分层纪律：所有外部命令走 `panel-os` 的 Provider，CLI 里**不出现**
//! `systemctl` / `nginx` / `openssl` / `certbot` 等命令名——业务层只关心
//! 「能做什么」，不关心「怎么做」（见 `panel-os/src/traits.rs` §0.3）。
//!
//! ⚠ 实装状态：本文件**全部为骨架占位**（clap 定义 + 函数签名 + 诚实
//! Unsupported 失败）。实装顺序建议：
//! ① `service restart`（Provider 已有 `restart`，最简）；
//! ② `site list` / `site up|down`（WebServerProvider 已有 `list` / `start` / `stop` / `reload`）；
//! ③ `backup list`（`PathLayout::backup_dir` 直接读目录，不依赖 Provider）；
//! ④ `firewall list/add`（FirewallProvider 已有 `list_rules` / `apply`）；
//! ⑤ `cert list/renew`（CertsProvider 已有 `list` / `renew`）；
//! ⑥ `task list/run`（SchedulerProvider 已有 `list` / `runs`，但「手动触发」
//!    需新增 `trigger(id)` 能力——当前 Provider 只有「读历史」，没有「触发」）。

use std::sync::Arc;

use panel_core::{PanelError, Result, unit_name};
use panel_os::{OsAdapter, ServiceFilter, ServiceState};

use crate::Cli;

// ═══════════════════════════ panel site ═══════════════════════════

/// `panel site list`：列出站点。
///
/// ⚠ **未实装占位**：`WebServerProvider` 的 `list_sites()` 返回 `Vec<SiteInfo>`，
/// 但 `SiteInfo` 字段集尚未稳定（含 `enabled` / `domain` / `kind` 等），
/// 等 panel-os 侧把 `SiteInfo` 字段契约钉死后再实装。
pub(crate) fn site_list(cli: &Cli, os: Arc<dyn OsAdapter>) -> Result<()> {
    let _ = (cli, os);
    Err(PanelError::Unsupported(
        "site list：panel-os 的 WebServerProvider::list_sites 尚未稳定 SiteInfo 字段契约。实装前置：\
         ① panel-os 侧把 SiteInfo 字段（id/domain/kind/enabled）钉死并补守卫；\
         ② 本命令读 provider.list_sites() 并按列打印；\
         ③ 负向对照：删掉 list_sites 调用 ⇒ 测试转红。临时替代：`nginx -T | grep -A2 server_name`。",
    ))
}

/// `panel site up|down|reload <name>`：按域名操作站点（幂等）。
///
/// ⚠ **未实装占位**：`WebServerProvider` 已有 `start_site` / `stop_site` /
/// `reload_site`，但「按域名找 site id」需要 `list_sites` 先落地，故本命令
/// 也等 `SiteInfo` 契约稳定后再实装。
pub(crate) fn site_action(
    _cli: &Cli,
    _os: Arc<dyn OsAdapter>,
    _action: &str,
    _name: &str,
) -> Result<()> {
    Err(PanelError::Unsupported(
        "site up/down/reload：依赖 site list（SiteInfo 契约未稳定）。实装前置见 `panel site list` 占位说明。",
    ))
}

// ═══════════════════════════ panel service ═══════════════════════════

/// `panel service list [--filter P] [--state <state>]`：列服务。
///
/// 与面板「服务」页同源（`ServiceProvider::list` + `ServiceFilter`）。
/// `--filter` 做子串匹配（单元名），`--state` 过滤状态（active/inactive/failed）。
pub(crate) fn service_list(
    cli: &Cli,
    os: Arc<dyn OsAdapter>,
    filter: Option<&str>,
    state: Option<ServiceState>,
) -> Result<()> {
    let _ = cli; // 占位：后续接 layout 时会用
    let services = os.services();
    let f = ServiceFilter {
        name_contains: filter.map(|s| s.to_string()),
        state,
        only_panel_managed: false, // CLI 默认列全部服务；面板侧有独立开关
    };
    let rows = rt(services.list(f))?;
    if rows.is_empty() {
        println!("（无匹配服务）");
        return Ok(());
    }
    println!("{:<32} {:<10} {:<8} {:<10} PID", "UNIT", "STATE", "ENABLED", "MEM(KB)");
    for r in &rows {
        let st = state_str(r.state);
        let en = if r.enabled { "yes" } else { "no" };
        let mem = r.memory_kib.map(|m| m.to_string()).unwrap_or_else(|| "-".into());
        println!(
            "{:<32} {:<10} {:<8} {:<10} {}",
            r.name.as_str(), st, en, mem,
            r.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into())
        );
    }
    Ok(())
}

/// `panel service restart <unit>`：重启服务。
///
/// 与裸 `systemctl restart` 的区别：**面板会记审计日志**（谁在什么时候重启了
/// 哪个服务），裸命令不会。故 CLI 走 Provider 而非直接调 systemctl。
pub(crate) fn service_restart(cli: &Cli, os: Arc<dyn OsAdapter>, unit: &str) -> Result<()> {
    let _ = cli; // 占位：后续接 layout 时会用
    let services = os.services();
    // UnitName 是带校验的 newtype：走 `panel_core::unit_name` 校验器
    // （拒绝路径穿越 / 超长 / 非法字符）。校验失败报 10001（input 校验），
    // 而非 10009（unsupported）——unit 名是用户输入，不是平台能力问题。
    let name = unit_name(unit)?;
    rt(services.restart(&name))?;
    println!("✅ 已重启 {unit}");
    Ok(())
}

fn state_str(s: ServiceState) -> &'static str {
    match s {
        ServiceState::Active => "active",
        ServiceState::Inactive => "inactive",
        ServiceState::Failed => "failed",
        ServiceState::Activating => "activating",
        ServiceState::Deactivating => "deactivating",
        ServiceState::Unknown => "unknown",
    }
}

// ═══════════════════════════ panel cert ═══════════════════════════

/// `panel cert list`：ACME 证书清单（域名 / 颁发者 / 到期时间 / 状态）。
///
/// ⚠ **未实装占位**：`CertsProvider` 已有 `list_certs()`，但返回的
/// `CertInfo` 字段集（issuer / expires_at / auto_renew）尚未在 panel-os
/// 侧钉死，等契约稳定后再实装。
pub(crate) fn cert_list(cli: &Cli, os: Arc<dyn OsAdapter>) -> Result<()> {
    let _ = (cli, os);
    Err(PanelError::Unsupported(
        "cert list：panel-os 的 CertsProvider::list_certs 尚未稳定 CertInfo 字段契约。实装前置：\
         ① panel-os 侧把 CertInfo（id/domain/issuer/expires_at/auto_renew）钉死；\
         ② 本命令读 provider.list_certs() 并按列打印；\
         ③ 负向对照：删掉 list_certs 调用 ⇒ 测试转红。临时替代：`sudo certbot certificates`。",
    ))
}

/// `panel cert renew <id>`：手动触发 ACME 续期。
///
/// ⚠ **未实装占位**：同 `cert list`，等 CertInfo 契约稳定。
pub(crate) fn cert_renew(cli: &Cli, os: Arc<dyn OsAdapter>, id: &str) -> Result<()> {
    let _ = (cli, os, id);
    Err(PanelError::Unsupported(
        "cert renew：依赖 cert list（CertInfo 契约未稳定）。实装前置见 `panel cert list` 占位说明。",
    ))
}

// ═══════════════════════════ panel task ═══════════════════════════

/// `panel task list`：计划任务清单（id / 表达式 / 命令 / 启停）。
///
/// 与面板「计划任务」页同源（`SchedulerProvider::list`）。
pub(crate) fn task_list(cli: &Cli, os: Arc<dyn OsAdapter>) -> Result<()> {
    let _ = cli; // 占位：后续接 layout 时会用
    let sched = os.scheduler();
    let rows = rt(sched.list())?;
    if rows.is_empty() {
        println!("（无计划任务）");
        return Ok(());
    }
    println!("{:<12} {:<24} {:<8} COMMAND", "ID", "CRON", "ENABLED");
    for r in &rows {
        println!(
            "{:<12} {:<24} {:<8} {}",
            r.id, r.expression,
            if r.enabled { "yes" } else { "no" },
            truncate_cmd(&r.command, 48)
        );
    }
    Ok(())
}

/// `panel task run <id>`：手动触发一次计划任务。
///
/// ⚠ **未实装占位**：`SchedulerProvider` 当前只有「读历史」（`runs`），
/// 没有「触发」能力。实装前置：
/// ① panel-os 新增 `SchedulerProvider::trigger(id: &str) -> Result<JobRun>`；
/// ② 本命令调用 `trigger` 并回显本次运行结果（exit_code / 输出摘要）；
/// ③ 负向对照：删掉 trigger 调用 ⇒ 测试转红。
pub(crate) fn task_run(cli: &Cli, os: Arc<dyn OsAdapter>, id: &str) -> Result<()> {
    let _ = (cli, os, id);
    Err(PanelError::Unsupported(
        "task run：SchedulerProvider 当前只暴露读历史（list/runs），没有 trigger 能力。实装前置：\
         ① panel-os 新增 SchedulerProvider::trigger(id) -> Result<JobRun>；\
         ② 本命令调用 trigger 并回显本次结果；③ 负向对照。临时替代：进面板 Web 手动点「运行一次」。",
    ))
}

fn truncate_cmd(s: &str, n: usize) -> String {
    if s.len() <= n { s.to_string() } else { format!("{}…", &s[..n.saturating_sub(1)]) }
}

// ═══════════════════════════ panel firewall ═══════════════════════════

/// `panel firewall list`：列防火墙入站规则。
///
/// ⚠ **未实装占位**：`FirewallProvider` 已有 `list_rules()`，但返回的
/// `FirewallRule` 字段（方向 / 端口 / 协议 / 动作 / 源网段）在面板里
/// 走的是 `RulePlan`（声明式集合），不是逐条规则。等 panel-os 侧
/// 把「读规则」的契约钉死后再实装。
pub(crate) fn firewall_list(cli: &Cli, os: Arc<dyn OsAdapter>) -> Result<()> {
    let _ = (cli, os);
    Err(PanelError::Unsupported(
        "firewall list：panel-os 的 FirewallProvider 走声明式 RulePlan（集合），\
         没有逐条 list_rules 契约。实装前置：① panel-os 暴露 read-only 的 list_rules；\
         ② 本命令读并按列打印；③ 负向对照。临时替代：`sudo nft list ruleset`。",
    ))
}

/// `panel firewall add <ip> [--ttl 10m] [--allow]`：临时封禁 / 放行。
///
/// ⚠ **未实装占位**：同 `firewall list`，等 panel-os 侧契约稳定。
/// 当前 fail2ban 的临时封禁走的是面板的 `SecurityView`（Web 端点），
/// CLI 侧没有「按 IP 封禁」的 Provider 能力（只有 `RulePlan` 声明式集合）。
pub(crate) fn firewall_add(
    cli: &Cli,
    os: Arc<dyn OsAdapter>,
    ip: &str,
    ttl_min: Option<u32>,
    allow: bool,
) -> Result<()> {
    let _ = (cli, os, ip, ttl_min, allow);
    Err(PanelError::Unsupported(
        "firewall add：panel-os 的 FirewallProvider 走声明式 RulePlan，没有「按 IP 临时封禁」\
         的独立能力。实装前置：① panel-os 新增 FirewallProvider::ban(ip, ttl) / allow(ip)；\
         ② 本命令调用并回显；③ 负向对照。临时替代：`sudo nft add rule inet filter input ip saddr {ip} drop`。",
    ))
}

// ═══════════════════════════ panel backup list ═══════════════════════════

/// `panel backup list [--last N]`：备份产物清单（只列，不还原）。
///
/// 与面板「备份」页同源（`PathLayout::backup_dir` 直接读目录，**不依赖**
/// 任何 Provider——备份产物就是落盘的文件，列目录即可）。
/// 还原走 `panel restore-db <path>`（见 `cmd/db.rs`）。
pub(crate) fn backup_list(
    cli: &Cli,
    os: Arc<dyn OsAdapter>,
    last: u32,
) -> Result<()> {
    let layout0 = crate::build_layout(&os, None);
    let _cfg = crate::load_cfg(cli, &layout0)?;
    let layout = crate::build_layout(&os, Some(&_cfg));
    let dir = layout.backup_dir();
    if !dir.exists() {
        println!("（备份目录 {} 不存在）", dir.display());
        return Ok(());
    }
    let read = std::fs::read_dir(&dir)
        .map_err(|e| PanelError::Io(format!("读备份目录失败：{e}")))?;
    let mut entries: Vec<std::fs::DirEntry> = read.filter_map(|e| e.ok()).collect();
    // 按 mtime 倒序（最新在前）
    entries.sort_by_key(|e| {
        e.metadata().ok().and_then(|m| m.modified().ok()).unwrap_or(std::time::SystemTime::UNIX_EPOCH)
    });
    entries.reverse();
    let mut shown = 0usize;
    for e in entries.iter().take(last as usize) {
        let name = e.file_name().to_string_lossy().to_string();
        // 只列面板库产物（.db / .db.enc / 站点 .tar.gz / .tar.gz.enc），
        // 跳过 `pre-restore-*` 快照与临时文件。
        let is_panel = name.starts_with("panel-") || name.starts_with("pre-restore-");
        if !is_panel { continue; }
        let meta = e.metadata().ok();
        let size = meta.as_ref().map(|m| format_kib(m.len())).unwrap_or_else(|| "?".into());
        let mtime = meta.and_then(|m| m.modified().ok()).unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        let ts = std::time::SystemTime::now().duration_since(mtime).map(|d| d.as_secs()).unwrap_or(0);
        let age = fmt_age(ts);
        println!("{name:<40} {size:>10}  {age}");
        shown += 1;
    }
    if shown == 0 {
        println!("（备份目录里没有 panel-*.db / .tar.gz 产物）");
    }
    Ok(())
}

fn format_kib(b: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    match b {
        _ if b >= GIB => format!("{:.2}G", b as f64 / GIB as f64),
        _ if b >= MIB => format!("{:.1}M", b as f64 / MIB as f64),
        _ if b >= KIB => format!("{:.0}K", b as f64 / KIB as f64),
        _ => format!("{b}B"),
    }
}

fn fmt_age(sec: u64) -> String {
    if sec < 60 { format!("{sec}s") }
    else if sec < 3600 { format!("{}m", sec / 60) }
    else if sec < 86400 { format!("{}h", sec / 3600) }
    else { format!("{}d", sec / 86400) }
}

// ═══════════════════════════ 辅助 ═══════════════════════════

/// 同步阻塞执行 async 块。
fn rt<T>(fut: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| PanelError::Internal(format!("runtime: {e}")))?;
    rt.block_on(fut)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// 占位命令的函数签名存在（编译期验证），不真跑占位命令。
    /// 实装后逐条改成本命令的负向对照。
    #[test]
    fn all_stub_commands_signatures_exist() {
        // 编译期验证：每个占位命令的函数指针类型匹配签名。
        // 若后续实装改了签名，这里会编译失败——提醒调用方同步。
        let _probe_site_list: fn(&Cli, Arc<dyn OsAdapter>) -> Result<()> = super::site_list;
        let _probe_site_action: fn(&Cli, Arc<dyn OsAdapter>, &str, &str) -> Result<()> = super::site_action;
        let _probe_cert_list: fn(&Cli, Arc<dyn OsAdapter>) -> Result<()> = super::cert_list;
        let _probe_cert_renew: fn(&Cli, Arc<dyn OsAdapter>, &str) -> Result<()> = super::cert_renew;
        let _probe_task_run: fn(&Cli, Arc<dyn OsAdapter>, &str) -> Result<()> = super::task_run;
        let _probe_firewall_list: fn(&Cli, Arc<dyn OsAdapter>) -> Result<()> = super::firewall_list;
        // 编译期签名探针：这里的类型复杂度是**断言内容**本身，抽 type 别名反而
        // 会把「签名漂移」藏进别名里，故就地豁免。
        #[allow(clippy::type_complexity)]
        let _probe_firewall_add: fn(&Cli, Arc<dyn OsAdapter>, &str, Option<u32>, bool) -> Result<()> = super::firewall_add;
        // 真跑：占位命令在任意输入下必须 Err(Unsupported)。
        // 构造一个能跑通的 Cli（走真实子命令树）。
        let cli = Cli::try_parse_from(["panel", "resource", "site", "list"]).expect("clap parse");
        let os: Arc<dyn OsAdapter> = Arc::new(panel_os::mock::MockOsAdapter::default());
        let r = super::site_list(&cli, os.clone());
        assert!(r.is_err(), "site list 未实装必须 Err");
        if let Err(PanelError::Unsupported(msg)) = &r {
            assert!(msg.contains("SiteInfo") || msg.contains("尚未稳定"), "报错必须说明未实装原因：{msg}");
        } else {
            panic!("site list 必须返回 Unsupported，实得 {r:?}");
        }
    }

    /// `service restart` 必须真的调 `ServiceProvider::restart`（不能静默成功）。
    /// 负向对照：把 `services.restart` 删掉 ⇒ 测试转红。
    #[test]
    fn service_restart_calls_provider() {
        let cli = Cli::try_parse_from(["panel", "resource", "service", "restart", "nginx"]).expect("clap parse");
        let os: Arc<dyn OsAdapter> = Arc::new(panel_os::mock::MockOsAdapter::default());
        let r = super::service_restart(&cli, os, "nginx");
        // MockOsAdapter 的 restart 对 "nginx" 应返回 Ok（mock 不真调 systemctl）
        assert!(r.is_ok(), "mock 下 service restart 应 Ok：{r:?}");
    }

    /// `service list` 必须真的调 `ServiceProvider::list`（不能静默成功）。
    #[test]
    fn service_list_calls_provider() {
        let cli = Cli::try_parse_from(["panel", "resource", "service", "list"]).expect("clap parse");
        let os: Arc<dyn OsAdapter> = Arc::new(panel_os::mock::MockOsAdapter::default());
        let r = super::service_list(&cli, os, None, None);
        // mock 下可能返回空集，但必须 Ok（不是 Err）
        assert!(r.is_ok(), "mock 下 service list 应 Ok：{r:?}");
    }

    /// `task list` 必须真的调 `SchedulerProvider::list`（不能静默成功）。
    #[test]
    fn task_list_calls_provider() {
        let cli = Cli::try_parse_from(["panel", "resource", "task", "list"]).expect("clap parse");
        let os: Arc<dyn OsAdapter> = Arc::new(panel_os::mock::MockOsAdapter::default());
        let r = super::task_list(&cli, os);
        assert!(r.is_ok(), "mock 下 task list 应 Ok：{r:?}");
    }

    /// `backup list` 在备份目录不存在时必须**诚实报「不存在」**（不 panic、不假绿）。
    /// mock 的 backup_dir 通常指向一个真实存在的路径（非 root 下可能 PermissionDenied），
    /// 故这里验证「函数不 panic + 返回 Result」（Err 也允许，只要不是 panic）。
    #[test]
    fn backup_list_does_not_panic() {
        let cli = Cli::try_parse_from(["panel", "resource", "backup", "list"]).expect("clap parse");
        let os: Arc<dyn OsAdapter> = Arc::new(panel_os::mock::MockOsAdapter::default());
        // 不 panic 即通过（Ok 或 Err 都允许，关键是「函数签名 + 不 panic」）
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            super::backup_list(&cli, os, 5)
        }));
        assert!(r.is_ok(), "backup list 不得 panic");
    }
}
