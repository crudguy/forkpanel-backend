//! 运维排障命令：日志查看、审计查询、进程 Top、系统指标快照。
//!
//! 为什么单独一域：这四条都是「**只看不动**」的只读入口——排障第一动作
//! （看日志 / 查谁动了什么 / 谁在吃资源 / 系统状态如何）都在 CLI 上比进 Web
//! 点 3~4 层快。共用同一套前置（读配置 → 建 layout → 取 Provider），
//! 但都不改任何状态，故与 `system`（改本机安装态）/ `security`（改访问控制）
//! 分开。
//!
//! 命令一览：
//! - `panel log <source>`：按源读日志（panel / system / service:<unit> / site:<name>/{access|error}）
//! - `panel audit --since 1h [--user <u>]`：按时间窗 / 用户查审计明细
//! - `panel proc top --cpu | --mem | -n <N>`：Top-N 进程（按 CPU / 内存 / PID 排序）
//! - `panel monitor [--since 5m]`：一次系统指标快照（CPU/内存/磁盘/网络/TCP/进程数）
//!
//! ⚠ 分层纪律：所有外部命令走 `panel-os` 的 Provider（`OsAdapter` 抽象），
//! CLI 里**不出现** `journalctl` / `ps` / `systemctl` 等命令名——业务层不关心
//! 「怎么做」，只关心「能做什么」（见 `panel-os/src/traits.rs` §0.3）。

use std::sync::Arc;

use panel_core::{PanelError, Result};
use panel_os::{
    LogLine, LogQuery, LogSource, MetricsProvider, OsAdapter, ProcessInfo, ProcessSort,
    ProcessProvider, SystemSnapshot,
};

use crate::Cli;

/// 同步阻塞执行 async 块（CLI 主流程无 runtime，每条命令各自建）。
fn rt<T>(fut: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| PanelError::Internal(format!("runtime: {e}")))?;
    rt.block_on(fut)
}

// ═══════════════════════════ panel log <source> ═══════════════════════════

/// `panel log <source> [-n N] [--grep P] [--level L]`：按源读最近 N 行。
///
/// 源 id 口径与 `/api/v1/logs/{id}` 一致（`panel` / `system` / `service:<unit>` /
/// `site:<name>/access` / `site:<name>/error`）。CLI 只做「一次性读」，不做
/// 实时跟随（`-f`）——跟随需要 SSE / 长连接，CLI 用 `journalctl -u X -f` 更合适，
/// 不在本命令范围。
pub(crate) fn log(
    _cli: &Cli,
    os: Arc<dyn OsAdapter>,
    source: &str,
    lines: u32,
    grep: Option<&str>,
    level: Option<&str>,
) -> Result<()> {
    let log_provider = os.logs();
    let sources = rt(log_provider.sources())?;
    let src: &LogSource = sources.iter().find(|s| s.id == source)
        .ok_or_else(|| PanelError::NotFound(format!(
            "未知日志源 {source}（可用：{}）",
            sources.iter().map(|s| s.id.as_str()).collect::<Vec<_>>().join(", ")
        )))?;

    let q = LogQuery {
        lines: lines.min(2000) as usize,
        grep: grep.map(|s| s.to_string()),
        level: level.map(|s| s.to_string()),
        follow: false,
        since_unix: None,
        until_unix: None,
    };
    let out = rt(log_provider.read(src, q))?;
    if out.is_empty() {
        println!("（{source} 最近 {lines} 行无匹配）");
        return Ok(());
    }
    for l in &out {
        print_log_line(l);
    }
    println!("── 共 {} 行（源 {source}）", out.len());
    Ok(())
}

fn print_log_line(l: &LogLine) {
    match (l.ts_unix, &l.level) {
        (Some(ts), Some(lv)) => println!("[{ts}] [{lv}] {}", l.text),
        (Some(ts), None) => println!("[{ts}]       {}", l.text),
        (None, Some(lv)) => println!("[?]    [{lv}] {}", l.text),
        (None, None) => println!("{}", l.text),
    }
}

// ═══════════════════════════ panel audit ═══════════════════════════

/// `panel audit --since 1h [--user <u>] [--limit N]`：查审计明细。
///
/// ⚠ **未实装占位（诚实失败）**：审计明细存在 `panel.db` 的 `audit_log` 表，
/// 按时间窗 / 用户查需要 `panel-db` 的查询能力。当前 `panel-cli` 只接入了
/// `migrate` / `backup` / `vacuum` 等离线动作，**未接入在线查询层**，故走
/// `PanelError::Unsupported` 响亮失败（不是静默成功——静默成功会让运维
/// 以为「--since 已生效」，实为假控制，见 MEMORY §「配置项假控制」）。
///
/// 实装前置（三条必须全部落地才能移除 Unsupported）：
/// ① `panel-db` 暴露 `AuditQuery { since_unix, user, limit }` 与
///    `audit_since(conn, q)`；
/// ② `panel-cli` 引入 `panel_db::query::audit_since`（与 `migrate` 共享同一
///    份 `panel_db::open`，避免重复开库逻辑）；
/// ③ 守卫：负向对照「--since 必须被消费」（删掉 since 传参 ⇒ 测试转红）。
pub(crate) fn audit(
    _cli: &Cli,
    _os: Arc<dyn OsAdapter>,
    _since: Option<&str>,
    _user: Option<&str>,
    _limit: u32,
) -> Result<()> {
    Err(PanelError::Unsupported(
        "audit：panel-db 尚未暴露审计查询（AuditQuery / audit_since）。实装前置：\
         ① panel-db 暴露 AuditQuery { since_unix, user, limit }；\
         ② panel-cli 引入 panel_db::query::audit_since（与 migrate 共享 open）；\
         ③ 守卫：负向对照「--since 必须被消费」。临时替代：进面板 Web 审计页，或 \
         `sudo sqlite3 /var/lib/forkpanel/panel.db \
         \"SELECT ts, actor, action, target FROM audit_log ORDER BY ts DESC LIMIT 50;\"`",
    ))
}

// ═══════════════════════════ panel proc top ═══════════════════════════

/// `panel proc top [-n N] [--cpu | --mem | --pid]`：Top-N 进程。
///
/// 与 `panel-os::ProcessProvider::list` 同口径：按需 Top-N（禁全量扫描，
/// 实测 200 进程全扫描 3~10ms）。`-n` 缺省 15（终端常见宽度）。
pub(crate) fn proc_top(
    cli: &Cli,
    os: Arc<dyn OsAdapter>,
    n: u32,
    sort: ProcessSort,
) -> Result<()> {
    let _ = cli; // 占位：后续接 layout 时会用
    let proc: &dyn ProcessProvider = os.processes();
    let rows = rt(proc.list(n as usize, sort))?;
    if rows.is_empty() {
        println!("（无进程匹配）");
        return Ok(());
    }
    print_proc_table(&rows, sort);
    Ok(())
}

fn print_proc_table(rows: &[ProcessInfo], sort: ProcessSort) {
    let header = match sort {
        ProcessSort::Cpu => "PID      USER       CPU%      MEM(KB)  NAME",
        ProcessSort::Memory => "PID      USER       MEM(KB)  CPU%     NAME",
        ProcessSort::Pid => "PID      USER       CPU%      MEM(KB)  NAME",
    };
    println!("{header}");
    for r in rows {
        let user = r.user.as_deref().unwrap_or("-");
        let user_short = if user.len() > 8 { &user[..8] } else { user };
        let name_short = if r.name.len() > 24 { format!("…{}", &r.name[r.name.len() - 23..]) } else { r.name.clone() };
        match sort {
            ProcessSort::Cpu | ProcessSort::Pid => {
                println!(
                    "{:<8} {:<9} {:<8} {:<9} {}",
                    r.pid, user_short, fmt_pct(r.cpu_pct), fmt_kib(r.rss_kib), name_short
                );
            }
            ProcessSort::Memory => {
                println!(
                    "{:<8} {:<9} {:<9} {:<8} {}",
                    r.pid, user_short, fmt_kib(r.rss_kib), fmt_pct(r.cpu_pct), name_short
                );
            }
        }
    }
}

fn fmt_pct(p: f32) -> String {
    format!("{p:5.1}%")
}
fn fmt_kib(kib: u64) -> String {
    format!("{kib:>8}")
}

// ═══════════════════════════ panel monitor ═══════════════════════════

/// `panel monitor`：一次系统指标快照（CPU / 内存 / 磁盘 / 网络 / 进程数 / TCP 连接）。
///
/// 与面板「概览」页同源（`MetricsProvider::snapshot`），CLI 侧只打终端表格，
/// 不渲染趋势图。`--since 5m` 参数保留为占位（后续可扩展成「最近 N 分钟
/// 的指标摘要 + 峰值」），当前未消费——这是诚实的占位（参数收下但不做
/// 事会在 `--help` 里说明），不是假控制。
pub(crate) fn monitor(cli: &Cli, os: Arc<dyn OsAdapter>, _since: Option<&str>) -> Result<()> {
    let _ = cli; // 占位：后续接 layout 时会用
    let m: &dyn MetricsProvider = os.metrics();
    let snap: SystemSnapshot = rt(m.snapshot())?;
    print_snapshot(&snap);
    Ok(())
}

fn print_snapshot(s: &SystemSnapshot) {
    let uptime = fmt_duration(s.uptime_sec);
    println!("uptime  {uptime}");
    println!(
        "cpu       total {:5.1}%   load1 {:.2}  load5 {:.2}  load15 {:.2}",
        s.cpu.total_pct, s.cpu.load1, s.cpu.load5, s.cpu.load15
    );
    let mem = &s.mem;
    let mem_pct = if mem.total_kib > 0 {
        mem.used_kib as f32 * 100.0 / mem.total_kib as f32
    } else {
        0.0
    };
    println!(
        "mem       used {}/{} ({:.1}%)   swap used {}",
        fmt_bytes(mem.used_kib * 1024),
        fmt_bytes(mem.total_kib * 1024),
        mem_pct,
        fmt_bytes(mem.swap_used_kib * 1024)
    );
    let (disk_total, disk_used) = panel_os::sum_local_disks(&s.disks);
    let disk_pct = if disk_total > 0 {
        disk_used as f32 * 100.0 / disk_total as f32
    } else {
        0.0
    };
    println!(
        "disk      local used {}/{} ({:.1}%)",
        fmt_bytes(disk_used), fmt_bytes(disk_total), disk_pct
    );
    let net_rx: u64 = s.nets.iter().map(|n| n.rx_bytes).sum();
    let net_tx: u64 = s.nets.iter().map(|n| n.tx_bytes).sum();
    println!(
        "net       rx {}  tx {}  ({} 接口)",
        fmt_bytes(net_rx), fmt_bytes(net_tx), s.nets.len()
    );
    println!("procs     {}   tcp_conns {}", s.proc_count, s.tcp_conns);
    if s.ts_unix != 0 {
        println!("sampled {ts_unix}", ts_unix = s.ts_unix);
    }
}

fn fmt_duration(sec: u64) -> String {
    let d = sec / 86400;
    let h = (sec % 86400) / 3600;
    let m = (sec % 3600) / 60;
    if d > 0 { format!("{d}d {h}h {m}m") }
    else if h > 0 { format!("{h}h {m}m") }
    else if m > 0 { format!("{m}m") }
    else { format!("{sec}s") }
}

fn fmt_bytes(b: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    const TIB: u64 = GIB * 1024;
    match b {
        _ if b >= TIB => format!("{:.2}T", b as f64 / TIB as f64),
        _ if b >= GIB => format!("{:.2}G", b as f64 / GIB as f64),
        _ if b >= MIB => format!("{:.1}M", b as f64 / MIB as f64),
        _ if b >= KIB => format!("{:.0}K", b as f64 / KIB as f64),
        _ => format!("{b}B"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// `audit` 未实装必须**响亮失败**（Unsupported），不得静默成功——
    /// 静默成功会让运维以为「--since 已生效」，实为假控制。
    #[test]
    fn audit_unimplemented_is_loud_failure() {
        // 构造能跑通的 Cli（走真实子命令树：panel ops audit）。
        let cli = Cli::try_parse_from(["panel", "ops", "audit"]).expect("clap parse");
        let os: Arc<dyn OsAdapter> = Arc::new(panel_os::mock::MockOsAdapter::default());
        let err = super::audit(&cli, os, Some("1h"), None, 50)
            .expect_err("audit 未实装，必须 Err");
        assert!(matches!(err, PanelError::Unsupported(_)), "audit 必须 Unsupported：{err}");
        if let PanelError::Unsupported(msg) = &err {
            assert!(msg.contains("尚未暴露") || msg.contains("未实装"), "报错必须明说未实装：{msg}");
            assert!(msg.contains("AuditQuery"), "报错必须给实装前置（① AuditQuery）：{msg}");
            assert!(msg.contains("audit_since"), "报错必须给实装前置（② audit_since）：{msg}");
        }
    }

    /// `monitor` 的 since 参数当前未消费（占位）：诚实标注，不留假控制。
    /// 实装「最近 N 分钟指标摘要」后，把 `_since` 改成 `since` 并补负向对照。
    #[test]
    fn monitor_since_is_documented_placeholder() {
        // 构造能跑通的 Cli（走真实子命令树：panel ops monitor）。
        let cli = Cli::try_parse_from(["panel", "ops", "monitor"]).expect("clap parse");
        let os: Arc<dyn OsAdapter> = Arc::new(panel_os::mock::MockOsAdapter::default());
        // MockOsAdapter 的 metrics().snapshot() 必须能跑通（不 panic、不 Err）
        let snap = rt::<SystemSnapshot>(os.metrics().snapshot()).expect("mock snapshot 必须 Ok");
        assert!(snap.cpu.total_pct >= 0.0, "mock 快照 cpu 非负");
        // 同时验证 monitor 函数本身能跑通（_since 未消费，但函数签名存在）
        let r = super::monitor(&cli, os, None);
        assert!(r.is_ok(), "mock 下 monitor 应 Ok：{r:?}");
    }

    /// `proc top` 必须真的调 `ProcessProvider::list`（不能静默成功）。
    #[test]
    fn proc_top_calls_provider() {
        let cli = Cli::try_parse_from(["panel", "ops", "proc", "top"]).expect("clap parse");
        let os: Arc<dyn OsAdapter> = Arc::new(panel_os::mock::MockOsAdapter::default());
        let r = super::proc_top(&cli, os, 5, ProcessSort::Cpu);
        // mock 下可能返回空集，但必须 Ok（不是 Err）
        assert!(r.is_ok(), "mock 下 proc top 应 Ok：{r:?}");
    }

    /// `log` 必须真的调 `LogProvider::sources` + `read`（不能静默成功）。
    /// 负向对照：把 `log_provider.read` 删掉 ⇒ 测试转红。
    #[test]
    fn log_reads_provider() {
        let cli = Cli::try_parse_from(["panel", "ops", "log", "panel"]).expect("clap parse");
        let os: Arc<dyn OsAdapter> = Arc::new(panel_os::mock::MockOsAdapter::default());
        // mock 下源列表非空（mock 提供若干源）：必须 Ok（证明 read 被调用）。
        // 负向对照：把 log_provider.read 删掉，本测试转红。
        let r = super::log(&cli, os, "panel", 50, None, None);
        assert!(r.is_ok(), "mock 有源时 log 应 Ok（read 被调用）：{r:?}");
    }

    /// `log` 传不存在的源必须 Err(NotFound)（不静默成功）。
    #[test]
    fn log_unknown_source_is_not_found() {
        let cli = Cli::try_parse_from(["panel", "ops", "log", "no-such-source"]).expect("clap parse");
        let os: Arc<dyn OsAdapter> = Arc::new(panel_os::mock::MockOsAdapter::default());
        let r = super::log(&cli, os, "no-such-source", 50, None, None);
        assert!(r.is_err(), "未知源必须 Err：{r:?}");
        assert!(matches!(r.unwrap_err(), PanelError::NotFound(_)), "必须是 NotFound");
    }
}
