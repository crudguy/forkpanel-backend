//! 系统与监控 handler。

use crate::{
    auth::perm,
    error::{ok, ApiError, ApiResult},
    routes::{Auth, Shared},
};
use axum::{extract::{Query, State}, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Serialize)]
pub struct VersionResp {
    pub api: &'static str,
    pub app: String,
    pub build: String,
    /// 前端构建时锁定 API 版本，不匹配则提示升级面板（防前后端错配产生诡异 bug）
    pub min_web: &'static str,
}

pub async fn version() -> Json<serde_json::Value> {
    ok(VersionResp {
        api: "1.0",
        app: env!("CARGO_PKG_VERSION").to_string(),
        build: option_env!("PANEL_BUILD").unwrap_or("dev").to_string(),
        min_web: "1.0",
    })
}

/// 能力矩阵。**前端菜单/按钮的唯一开关来源**（设计方案 §0.3.4）。
pub async fn capabilities(State(state): State<Shared>, _: Auth) -> Json<serde_json::Value> {
    // `limits`：高危操作的并发上限（P2-5）。前端读它而不是自己硬编码一份——
    // 两端各写一个 4，改一端忘另一端就是「面板说能开、实际 503」。
    //
    // `platform.tz`：本机时区名 + 当前 UTC 偏移，只给前端顶栏在 UTC 模式下提示
    // 「服务器时区」（省得心算 +8）。序列化后再插字段，不为一条展示信息去改 core
    // 的 PlatformInfo——那会牵动 mock 与所有构造点。偏移复用 cron 求值用的同一个
    // libc 实现（`local_utc_offset_secs_at`），避免两套时区来源给出不同答案。
    let mut platform = serde_json::to_value(state.os.platform()).unwrap_or(serde_json::Value::Null);
    if let Some(obj) = platform.as_object_mut() {
        obj.insert(
            "tz".to_string(),
            serde_json::json!({
                "name": panel_os::local_tz_name(),
                "offset_sec": panel_os::local_utc_offset_secs_at(crate::now_unix()),
            }),
        );
    }
    ok(serde_json::json!({
        "platform": platform,
        "features": state.capabilities,
        "limits": {
            "terminal_max_sessions": crate::routes::terminal::TERMINAL_MAX_SESSIONS,
        },
    }))
}

#[derive(Debug, Serialize)]
pub struct OverviewResp {
    pub ts: i64,
    pub uptime_sec: u64,
    pub cpu_pct: f32,
    pub mem_used_kib: u64,
    pub mem_total_kib: u64,
    pub load1: f32,
    pub disks: usize,
    /// 本地磁盘（排除网络文件系统）已用字节
    pub disk_used_bytes: u64,
    /// 本地磁盘（排除网络文件系统）总字节
    pub disk_total_bytes: u64,
    /// 入站速率（排除回环接口），字节/秒
    pub net_in_bps: u64,
    /// 出站速率（排除回环接口），字节/秒
    pub net_out_bps: u64,
    pub tier: &'static str,
    /// 逻辑 CPU 数：`load1` 是绝对数，前端要把它画成占比就需要这个分母
    pub cpu_cores: u32,
    /// 采样是否已被降频（低配保护，UI 需提示）
    pub degraded: bool,
    /// 公网出口 IP（`panel init` 探测一次写入独立状态文件；未探测到为 null）。仅展示。
    pub public_ip: Option<String>,
}

/// 一次性快照（仪表盘卡片数据）。
pub async fn overview(State(state): State<Shared>, Auth(s): Auth) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_VIEW)?;
    // 只读采集循环缓存的快照，不自己触发采样：CPU 是区间值，谁调 snapshot() 谁重置
    // panel-os 的共享采样基准，既拿到被截断的抖动值、又截短采集循环的下一次窗口
    // （详见 AppState::cached_snapshot 的注释）。缓存尚未产出（首启 1 秒内）才兜底。
    // 用全限定 Arc 以免为此在 WIP 文件里多加一处 use。
    let snap = match state.cached_snapshot().await {
        Some(s) => s,
        None => std::sync::Arc::new(state.os.metrics().snapshot().await?),
    };
    // 与采样环形缓冲共用同一口径：按 device 去重，排除 bind mount 重复计数
    // （实测同一块 196 GiB 盘被 9 条 bind mount 累加成 1.75 TiB）。
    let (disk_total, disk_used) = panel_os::sum_local_disks(&snap.disks);
    // 网络只累加物理上行口：容器网桥/veth、bond、tun/wg 与 lo 会和物理网卡
    // 重复计同一份流量（见 panel_os::sum_net_rates）。
    let (net_in, net_out) = panel_os::sum_net_rates(&snap.nets);
    Ok(ok(OverviewResp {
        ts: snap.ts_unix,
        uptime_sec: snap.uptime_sec,
        cpu_pct: snap.cpu.total_pct,
        mem_used_kib: snap.mem.used_kib,
        mem_total_kib: snap.mem.total_kib,
        load1: snap.cpu.load1,
        // 数量必须与上面的容量求和同口径：此前直接用 snap.disks.len()，把 tmpfs、
        // devpts、snap 的 loop squashfs 和同一块盘的 bind mount 全算成「磁盘」。
        disks: panel_os::local_disk_count(&snap.disks),
        disk_used_bytes: disk_used,
        disk_total_bytes: disk_total,
        net_in_bps: net_in,
        net_out_bps: net_out,
        tier: match state.tier {
            panel_core::Tier::Nano => "nano",
            panel_core::Tier::Small => "small",
            panel_core::Tier::Standard => "standard",
        },
        cpu_cores: state.cpu_cores,
        degraded: matches!(state.tier, panel_core::Tier::Nano),
        public_ip: state.public_ip.read().await.clone(),
    }))
}

/// 实时指标：直接读内存环形缓冲，不查库（低配机器上这是关键路径）。
#[derive(Debug, serde::Deserialize)]
pub struct RealtimeQ { pub since: Option<usize> }

/// `since` 的 API 契约是「秒数」（openapi.yaml 亦如此描述），不是样本数。
/// 按当前档位采样间隔换算，保证 1s / 2s / 5s 档下「60 秒」都真是 60 秒。
fn samples_for_seconds(since: Option<usize>, interval_ms: u64) -> usize {
    let iv = interval_ms.max(1);
    let ms = (since.unwrap_or(60) as u64).saturating_mul(1000);
    let n = (ms / iv) + u64::from(!ms.is_multiple_of(iv));
    n.clamp(1, 3600) as usize
}

pub async fn realtime(
    State(state): State<Shared>,
    Auth(s): Auth,
    Query(q): Query<RealtimeQ>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_VIEW)?;
    let n = samples_for_seconds(q.since, state.tier.sampling_interval_ms());
    let samples: Vec<_> = {
        let g = state.metrics.lock().unwrap_or_else(|e| e.into_inner());
        g.ring().last_n(n).iter().map(|s| serde_json::json!({
            "ts": s.ts, "cpu": s.cpu_pct, "mem_used_kib": s.mem_used_kib,
            "mem_total_kib": s.mem_total_kib, "load1": s.load1,
            // 与 SSE 推送口径一致：补充磁盘/网络实时字段，供前端画实时趋势
            "disk_used_bytes": s.disk_used_bytes,
            "disk_total_bytes": s.disk_total_bytes,
            "net_in_bps": s.net_in_bps,
            "net_out_bps": s.net_out_bps,
        })).collect()
    };
    Ok(ok(serde_json::json!({
        "interval_ms": state.tier.sampling_interval_ms(),
        // 顶层给一次，而不是每个样本重复同一个常量：60 个样本里塞 60 份核数
        // 既是无谓体积，也让「样本=时序点」的形状变脏。
        "cpu_cores": state.cpu_cores,
        "samples": samples,
    })))
}

/// 历史指标：查聚合表。**nano 档位不落盘**，需明确告知前端。
#[derive(Debug, serde::Deserialize)]
pub struct HistoryQ {
    pub range: Option<String>,   // "1h" | "24h" | "7d" | "30d" | "90d"，缺省 24h
    pub gran: Option<String>,    // "1m" | "1h"
}

/// `range` 参数允许的取值及对应回看秒数（缺省 24h，与 openapi 对齐）。
fn history_range_secs(range: Option<&str>) -> Result<i64, &'static str> {
    match range.unwrap_or("24h") {
        "1h" => Ok(3_600),
        "24h" => Ok(86_400),
        "7d" => Ok(7 * 86_400),
        "30d" => Ok(30 * 86_400),
        "90d" => Ok(90 * 86_400),
        _ => Err("must be one of 1h,24h,7d,30d,90d"),
    }
}

/// 单一聚合表在保留期内的最大点数（用于 SQL LIMIT，防将来保留期调整后单次响应失控）。
/// 取值与 `panel_db::aggregator::Retention::default()`（1m×7d / 1h×90d）对齐，+2 吸收边界。
fn history_row_cap(gran: &str) -> i64 {
    match gran {
        "1m" => 7 * 1_440 + 2,
        _ => 90 * 24 + 2,
    }
}

/// 实际生效的回看秒数：受聚合表保留期约束（1m 最多 7 天、1h 最多 90 天），
/// 再大的 range 也只能查到最后保留期内的数据。
fn history_effective_secs(gran: &str, range_secs: i64) -> i64 {
    let keep = match gran {
        "1m" => 7 * 86_400,
        _ => 90 * 86_400,
    };
    range_secs.min(keep)
}

pub async fn history(
    State(state): State<Shared>,
    Auth(s): Auth,
    Query(q): Query<HistoryQ>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_VIEW)?;
    let gran = q.gran.unwrap_or_else(|| "1m".into());
    if !matches!(gran.as_str(), "1m" | "1h") {
        return Err(ApiError::bad_request("gran", "must be 1m or 1h"));
    }
    let range_key = q.range.as_deref().unwrap_or("24h");
    let range_secs = history_range_secs(Some(range_key))
        .map_err(|m| ApiError::bad_request("range", m))?;
    if !state.tier.persist_history() {
        return Ok(ok(serde_json::json!({
            "granularity": gran,
            "range": range_key,
            "samples": [],
            "unavailable": "nano tier does not persist history to disk",
        })));
    }
    let table = match gran.as_str() { "1m" => "metrics_1m", _ => "metrics_1h" };
    let cutoff = crate::now_unix() - history_effective_secs(&gran, range_secs);
    let cap = history_row_cap(&gran);
    let rows = state.pool.with(move |conn| {
        // 表名是编译期常量映射的结果，此处用 match 生成两条常量 SQL，避免 format!。
        // ORDER BY ts ASC：返回时间正序（前端首元素=最早、末元素=最新；曾 DESC 导致时间轴左右颠倒）。
        let sql = match table {
            "metrics_1m" => "SELECT ts, cpu_pct, mem_used_kib, load1 FROM metrics_1m
                             WHERE ts >= ?1 ORDER BY ts ASC LIMIT ?2",
            _ => "SELECT ts, cpu_pct, mem_used_kib, load1 FROM metrics_1h
                  WHERE ts >= ?1 ORDER BY ts ASC LIMIT ?2",
        };
        let mut st = conn.prepare(sql)
            .map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
        let it = st.query_map(rusqlite::params![cutoff, cap], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, f64>(1)?,
                r.get::<_, i64>(2)?, r.get::<_, f64>(3)?))
        }).map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
        let mut v = Vec::new();
        for x in it { v.push(x.map_err(|e| panel_core::PanelError::Database(e.to_string()))?); }
        Ok(v)
    }).await?;
    Ok(ok(serde_json::json!({
        "granularity": gran,
        "range": range_key,
        "samples": rows,
    })))
}

/// 完整系统快照（专业监控页）：暴露 SystemSnapshot 的全部细节字段
/// （CPU 总体 + per-core、load1/5/15、内存 + swap 明细、每挂载点磁盘、每网卡吞吐、进程数）。
pub async fn snapshot(State(state): State<Shared>, Auth(s): Auth) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_VIEW)?;
    // 与 overview 同一条规矩：只读采集循环缓存的快照，**绝不自己调 snapshot()**——
    // CPU/网速都是区间值，谁调谁重置 panel-os 的共享采样基准：调用方拿到被截断的
    // 抖动值，同时把采集循环下一次的窗口也截短（专业页每 2s 轮询一次，等于每秒
    // 多插一个采样点）。缓存尚未产出（首启 1 秒内）才兜底。
    let snap = match state.cached_snapshot().await {
        Some(s) => s,
        None => std::sync::Arc::new(state.os.metrics().snapshot().await?),
    };
    Ok(ok(&*snap))
}

/// 枚举本机系统账户（只读 `/etc/passwd`），供「运行用户」下拉等选择入口使用。
///
/// 权限用 `SERVICE_VIEW`：与应用（apps）列表同级——运行用户选择本就是应用创建/编辑
/// 表单的辅助信息，应用页可见即可见本列表；它只读不写，不会扩大攻击面。
pub async fn users(State(state): State<Shared>, Auth(s): Auth) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SERVICE_VIEW)?;
    let list = state.os.users().list().await?;
    Ok(ok(list))
}

/// 目录与文件位置：面板自身、数据、日志、Web 服务器与网站、前端（内嵌）。
///
/// 用途：让终端用户在管理页面一眼看清"装到了哪、数据在哪、日志在哪、软件哪来的"，
/// 不必去翻服务器或文档。所有路径来自 PathLayout（配置感知），与运行时实际落点一致。
///
/// **抽成纯函数的理由**：这一页的全部价值是"如实告诉用户落点"，而它最容易悄悄
/// 退化成"文档和现实各说一套"——例如站点日志曾被写成 `<log_dir>/web`，建站时
/// 实际写入的却是 `<data_dir>/log`；编译与构建都发现不了。抽纯函数后单测能用一份
/// 假布局直接断言"页面写的路径就是 PathLayout 给的那一个"。
fn directory_groups(p: &dyn panel_os::PathLayout, ws_name: &str, bin: &str) -> serde_json::Value {
    let data = p.data_dir();
    let item = |label: &str, path: String, desc: Option<&str>| {
        json!({ "label": label, "path": path, "desc": desc })
    };
    // caddy 的站点片段落在 sites/ 而非 nginx 的 conf.d，扩展名也不同：按探测到的
    // Web 服务器选目录，否则会把本机根本不用的 nginx 目录当成事实显示。
    let is_caddy = ws_name == "caddy";
    let conf_dir = if is_caddy { p.caddy_sites_dir() } else { p.web_conf_dir() };
    let conf_file = if is_caddy { "panel-<域名>.caddy" } else { "panel-<域名>.conf" };
    let conf_path = conf_dir.join(conf_file);
    let ws_desc = if ws_name == "none" {
        "未检测到 Web 服务器，需先由系统包管理器安装"
    } else {
        "由发行版包管理器安装，面板只写配置"
    };
    json!([
        {
            "key": "panel",
            "title": "面板自身（二进制与目录）",
            "items": [
                item("二进制文件", bin.to_string(), Some("单文件静态二进制，前端已内嵌其中")),
                item("配置目录", p.config_dir().display().to_string(), None),
                item("数据根目录", data.display().to_string(), None),
                item("日志目录", p.log_dir().display().to_string(), Some("面板运行日志由 journald 管理，此目录保留给任务输出等文件")),
                item("服务单元目录", p.service_dir().display().to_string(), Some("systemd 单元所在")),
            ]
        },
        {
            "key": "data",
            "title": "数据存放",
            "items": [
                item("主数据库", p.sqlite_path().display().to_string(), Some("SQLite（WAL 模式）")),
                item("数据库建议存放位置", "<本地数据盘挂载点>/forkpanel".to_string(),
                    Some("示例，非当前值。主库随数据根目录，须在本地文件系统（网络文件系统上 WAL 不可靠，启动会被拒绝）；建议用独立数据盘并与备份产物分盘。站点配套数据库由系统安装，其数据目录归各自服务管理。改 config.toml 的 [paths].data 后须重跑 systemd-unit --install")),
                item("主密钥", data.join("master.key").display().to_string(), Some("加密 SSL 私钥/凭据；不进任何备份")),
                item("证书与 CA", data.join("ssl").display().to_string(), None),
                item("备份产物", p.backup_dir().display().to_string(), None),
                item("配置自动备份", data.join("conf-backups").display().to_string(), None),
                item("计划任务脚本", p.script_dir().display().to_string(), Some("受限目录")),
                item("缓存 / 临时", format!("{} / {}", p.cache_dir().display(), p.tmp_dir().display()), None),
            ]
        },
        {
            "key": "log",
            "title": "日志存放",
            "items": [
                item("面板运行日志", "journalctl -u panel".to_string(), Some("服务日志由 journald 管理，不落文件日志")),
                item("站点日志", p.site_log_dir().display().to_string(),
                    Some("面板建站写入：<域名>.access.log / <域名>.error.log；未开启独立日志的站点沿用 Web 服务器全局日志")),
            ]
        },
        {
            "key": "web",
            "title": "Web 服务器与网站（系统自带，非面板安装）",
            "items": [
                item("Web 服务器", ws_name.to_string(), Some(ws_desc)),
                item("网站根目录", p.site_root().display().to_string(), Some("站点文件在系统目录里，不在面板数据目录内")),
                item("网站文件", p.site_root().join("<站点名>").display().to_string(), Some("每个站点一个子目录，由「网站」页创建")),
                item("站点配置", conf_path.display().to_string(), Some("每站一份 drop-in，不动系统主配置")),
            ]
        },
        {
            "key": "frontend",
            "title": "前端文件",
            "items": [
                item("说明", format!("已内嵌于二进制 {}，无独立目录", bin), None),
            ]
        }
    ])
}

/// Linux 在二进制被替换后会给 `current_exe()` 追加 " (deleted)"：那是内核标记，
/// 不是路径的一部分，原样显示会让人以为安装文件丢了（dev 下几乎必然出现）。
fn display_binary_path(raw: &str) -> String {
    raw.strip_suffix(" (deleted)").unwrap_or(raw).to_string()
}

pub async fn directories(State(state): State<Shared>, Auth(s): Auth) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_VIEW)?;
    let p = state.os.paths();
    let raw_bin = std::env::current_exe()
        .map(|x| x.display().to_string())
        .unwrap_or_default();
    let bin = display_binary_path(&raw_bin);
    let groups = directory_groups(p, state.os.webserver().name(), &bin);
    Ok(ok(json!({
        "binary": bin,
        "frontend_embedded": true,
        "groups": groups,
    })))
}


/// 重启面板（owner-only）。
///
/// 为什么用 `--no-block`：本 handler 就跑在**即将被 systemd 停掉的那个进程**里。
/// `systemctl restart` 默认等待 job 完成 ⇒ handler 会在等待中被一起杀掉，浏览器
/// 连响应都收不到；`--no-block` 把 job 交给 PID 1 后立即返回，响应才发得出去。
/// 前端仍把「请求失败」视作已发起（重启瞬间断连是预期），靠轮询 `/version` 判定恢复。
///
/// 权限：`system.manage` + owner。admin 可以改设置，但重启服务是可用性操作，
/// 影响所有在线用户，故比普通设置更严一档。
pub async fn restart(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    crate::auth::require(&s, perm::SYSTEM_MANAGE)?;
    if s.role != "owner" {
        return Err(ApiError::new(
            10003,
            StatusCode::FORBIDDEN,
            "仅 owner 可重启面板（admin 可改设置，但不能重启服务）",
        ));
    }
    // 先留痕再执行：`--no-block` 之后本进程可能立刻被 systemd 杀掉，晚写的审计会丢。
    crate::routes::audit(&state, &s, "system.restart", "panel", "ok").await;
    run_systemctl_blocking(&["--no-block", "restart", "panel"]).await?;
    Ok((StatusCode::ACCEPTED, ok(json!({ "accepted": true }))))
}

/// 在阻塞线程池里跑 systemctl。
///
/// `run_sync` 内部是 `std::process` + `wait()`，直接在 async handler 里调用会占死
/// tokio worker（systemd/D-Bus 卡顿时整个 API 无响应）。全仓 `run_sync` 的 async
/// 调用点都必须包这一层；`expose.rs` 的源码守卫只钉住了它自己，这里补上。
async fn run_systemctl_blocking(args: &'static [&'static str]) -> ApiResult<()> {
    match tokio::task::spawn_blocking(move || {
        crate::blocking::run_sync_in_blocking(panel_os::Bin::Systemctl, args)
    })
    .await
    {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(ApiError::from(e)),
        Err(e) => Err(ApiError::new(
            30001,
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("systemctl 执行被中断：{e}"),
        )),
    }
}


// ───────────────────────── 检查更新（只读） ─────────────────────────

/// GitHub Releases API（**编译期常量**，不接受任何用户输入 ⇒ 无 SSRF 面）。
const RELEASE_URL: &str =
    "https://api.github.com/repos/crudguy/forkpanel-backend/releases/latest";


#[derive(Debug, Serialize)]
pub struct UpgradeCheckResp {
    pub current: &'static str,
    pub latest: Option<String>,
    pub latest_tag: Option<String>,
    pub available: bool,
    pub prerelease: bool,
    pub published_at: Option<String>,
    pub source: &'static str,
    pub supported: bool,
    pub checked_at: i64,
    pub error: Option<String>,
}

/// 检查是否有新版本。**只读**：不下载、不写盘、不重启。
///
/// 为什么走 `Bin::Curl`：项目硬纪律是「子进程唯一出口在 panel-os::cmd」，且直接
/// 依赖有预算上限；curl 已在白名单内（webhook 同款），零新增依赖。URL 固定，
/// 用户无法指定目标。
///
/// 网络失败返回 **200 + `error`**，不是 5xx：对页面而言「检查失败」是正常状态，
/// 应该显示原因（DNS/超时/被墙），而不是把整张卡片渲染成服务器错误。
pub async fn upgrade_check(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_MANAGE)?;
    crate::ratelimit::check_read(&state, &s.username, "system.upgrade_check")?;

    let mut resp = UpgradeCheckResp {
        current: env!("CARGO_PKG_VERSION"),
        latest: None,
        latest_tag: None,
        available: false,
        prerelease: false,
        published_at: None,
        source: "github",
        supported: panel_os::Bin::Curl.available(),
        checked_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
        error: None,
    };
    if !resp.supported {
        resp.error = Some("curl 不可用，无法检查更新（可从发行页手动下载）".into());
        return Ok(ok(resp));
    }

    let out = panel_os::cmd::run(
        panel_os::Bin::Curl,
        &[
            "--silent", "--show-error", "--fail", "--max-time", "5",
            "-H", "Accept: application/vnd.github+json",
            "-H", "User-Agent: forkpanel-upgrade-check/0.1",
            RELEASE_URL,
        ],
        panel_os::cmd::CmdOpt {
            timeout: std::time::Duration::from_secs(7),
            ..Default::default()
        },
    )
    .await;

    match out {
        // `run()` 对**非 0 退出码仍返回 Ok**（它只把 spawn/超时当 Err）。若不看 code，
        // curl `--fail` 在 4xx/5xx 时恰好是「非 0 + 空 stdout」，会被误报成
        // 「JSON 为空」——把真正的 403/断网原因吞掉。判据必须是 code 先行。
        Ok(o) if o.code != Some(0) => {
            let detail = if o.stderr.trim().is_empty() {
                format!("curl 退出码 {:?}", o.code)
            } else {
                o.stderr.trim().chars().take(200).collect::<String>()
            };
            resp.error = Some(format!("检查失败：{detail}"));
        }
        Ok(o) if o.stdout.trim().is_empty() => {
            resp.error = Some("检查失败：发行接口返回空响应（网络被代理/防火墙拦截？）".into());
        }
        Ok(o) => match serde_json::from_str::<serde_json::Value>(&o.stdout) {
            Ok(v) => {
                let tag = v.get("tag_name").and_then(|x| x.as_str()).unwrap_or("");
                if tag.is_empty() {
                    resp.error = Some("发行信息缺少 tag_name（API 形态可能已变）".into());
                } else {
                    resp.latest = Some(tag.trim_start_matches('v').to_string());
                    resp.latest_tag = Some(tag.to_string());
                    resp.prerelease = v.get("prerelease").and_then(|x| x.as_bool()).unwrap_or(false);
                    resp.published_at = v.get("published_at").and_then(|x| x.as_str()).map(str::to_string);
                    resp.available = panel_os::release::is_newer(tag, resp.current);
                }
            }
            Err(e) => resp.error = Some(format!("发行信息不是合法 JSON：{e}")),
        },
        Err(e) => {
            // 截断：curl 的报错可能带很长的链路信息，页面只需要原因。
            let msg: String = e.to_string().chars().take(200).collect();
            resp.error = Some(format!("检查失败：{msg}"));
        }
    }
    Ok(ok(resp))
}


#[derive(Debug, Deserialize)]
pub struct UpgradeReq {
    /// 目标版本（带不带 v 均可）；省略 = 最新
    #[serde(default)]
    pub version: Option<String>,
}

/// 触发 Web 升级（**默认开启**，可显式关闭）。
///
/// 三道门：`[danger] disable_web_upgrade`（默认未关） + owner + `systemd-run` 可用。
///
/// 为什么必须 `systemd-run`：升级会重启面板。直接 spawn 的子进程留在当前 service
/// 的 cgroup 里，systemd 重启时会把它一起杀掉，升级半途而废（二进制已替换、
/// install.sh 没跑完）。瞬时单元在独立 cgroup 执行，面板重启不影响它；页面靠
/// 轮询 `/version` 判断恢复，失败由 CLI 自动回滚。
///
/// 版本号只做**字符白名单**校验并作为单个 argv 传入（不经 shell）；`--unit` 固定，
/// 不允许调用方指定，避免覆盖别的 systemd 单元。
pub async fn upgrade(
    State(state): State<Shared>,
    Auth(s): Auth,
    Json(req): Json<UpgradeReq>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    crate::auth::require(&s, perm::SYSTEM_MANAGE)?;
    if s.role != "owner" {
        return Err(ApiError::new(10003, StatusCode::FORBIDDEN, "仅 owner 可执行升级"));
    }
    if state.disable_web_upgrade {
        return Err(ApiError::unsupported(
            "Web 升级已被管理员关闭：config.toml 中 [danger] disable_web_upgrade = true（命令行 sudo panel upgrade 不受限）",
        ));
    }
    if !panel_os::Bin::SystemdRun.available() {
        return Err(ApiError::unsupported("缺少 systemd-run，无法脱离当前进程执行升级"));
    }
    let version = match req.version.as_deref() {
        None => None,
        Some(v) => {
            let v = v.trim();
            if v.is_empty()
                || v.len() > 32
                || v.starts_with('-')
                || !v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                return Err(ApiError::bad_request(
                    "version",
                    "版本号只允许字母/数字/./_/-，长度 1-32 且不能以 - 开头",
                ));
            }
            Some(v.to_string())
        }
    };
    crate::ratelimit::check_heavy(&state, &s.username, "system.upgrade")?;

    let bin = panel_os::paths::panel_bin_install_path();
    if !bin.is_file() {
        return Err(ApiError::unsupported(format!(
            "找不到已安装的二进制 {}（Web 升级只支持标准安装；开发实例请用 CLI）",
            bin.display()
        )));
    }
    let mut args: Vec<String> = vec![
        "--unit=panel-upgrade".into(),
        "--collect".into(),
        "--description=ForkPanel upgrade".into(),
        bin.display().to_string(),
        "upgrade".into(),
    ];
    if let Some(v) = &version {
        args.push("--version".into());
        args.push(v.clone());
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = panel_os::cmd::run(
        panel_os::Bin::SystemdRun,
        &refs,
        panel_os::cmd::CmdOpt {
            timeout: std::time::Duration::from_secs(15),
            ..Default::default()
        },
    )
    .await?;
    if out.code != Some(0) {
        let detail: String = out.stderr.trim().chars().take(300).collect();
        return Err(ApiError::new(
            30000,
            StatusCode::BAD_GATEWAY,
            format!("systemd-run 启动失败：{detail}"),
        ));
    }

    let target = version.as_deref().unwrap_or("latest").to_string();
    crate::routes::audit(&state, &s, "system.upgrade", &target, "ok").await;
    Ok((
        StatusCode::ACCEPTED,
        ok(json!({ "accepted": true, "unit": "panel-upgrade", "version": version })),
    ))
}


/// 重启**整台服务器**（**仅 owner**）。
///
/// 极度危险：会中断所有正在运行的服务、连接与未保存数据，且无法撤销。
///
/// ⚠ 这打破了本项目「高危操作不暴露 Web UI」的默认纪律（卸载面板即刻意不在 Web
/// 暴露，只走 root CLI）。重启系统比卸载面板更危险——它连机器一起重启。仅应在
/// 可信内网 / 单人管理场景使用，且前端强制「输入确认词」二次确认，绝不只靠一次点击。
///
/// 与 `restart` 同理：机器重启时面板进程被 init 终止，HTTP 连接随之断开——
/// 前端把请求失败也视作已发起，靠轮询 `/version` 判定恢复，超时则提示手动重连。
/// `systemctl reboot` 仅向 PID1 发重启信号并很快返回；本进程随后被 init 杀掉，
/// 故不依赖其返回码，仅用于记录审计。
pub async fn reboot(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    crate::auth::require(&s, perm::SYSTEM_MANAGE)?;
    if s.role != "owner" {
        return Err(ApiError::new(
            10003,
            StatusCode::FORBIDDEN,
            "仅 owner 可重启服务器",
        ));
    }
    if !panel_os::Bin::Systemctl.available() {
        return Err(ApiError::unsupported("缺少 systemctl，无法重启服务器"));
    }
    let out = match tokio::task::spawn_blocking(|| {
        crate::blocking::run_sync_in_blocking(panel_os::Bin::Systemctl, &["reboot"])
    })
    .await
    {
        Ok(r) => r?,
        Err(e) => {
            return Err(ApiError::new(
                30001,
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("reboot 执行被中断：{e}"),
            ))
        }
    };
    if out.code != Some(0) {
        let detail: String = out.stderr.trim().chars().take(300).collect();
        return Err(ApiError::new(
            30001,
            StatusCode::BAD_GATEWAY,
            format!("reboot 命令失败：{detail}"),
        ));
    }
    crate::routes::audit(&state, &s, "system.reboot", "server", "ok").await;
    Ok((StatusCode::ACCEPTED, ok(json!({ "accepted": true }))))
}

// ═══════════════════════ 公网出口 IP（核准） ═══════════════════════

/// 当前核准的公网出口 IP（`panel init` 探测一次写入独立状态文件，
/// 设置页「核准 IP」可刷新）。只读展示。
pub async fn public_ip(State(state): State<Shared>, Auth(s): Auth) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_VIEW)?;
    Ok(ok(json!({ "public_ip": state.public_ip.read().await.clone() })))
}

/// 重新探测公网出口 IP 并写回 data_dir 独立状态文件（设置页「核准 IP」）。
///
/// 权限：`system.manage` + owner——写的是面板自身的运行数据，
/// 与 restart 同档（admin 可改设置表，但不能动部署级事实）。
/// 探测在 spawn_blocking 里跑（同步 curl 最长 10s，不得钉死 tokio worker）。
pub async fn public_ip_refresh(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_MANAGE)?;
    if s.role != "owner" {
        return Err(ApiError::new(
            10003,
            StatusCode::FORBIDDEN,
            "仅 owner 可核准公网 IP（admin 可查看，但不能改部署级事实）",
        ));
    }
    let probed = tokio::task::spawn_blocking(panel_os::publicip::probe_sync)
        .await
        .map_err(|e| ApiError::new(
            30001, StatusCode::INTERNAL_SERVER_ERROR, format!("探测任务被中断：{e}")))?
        .ok_or_else(|| ApiError::new(
            30000,
            StatusCode::BAD_GATEWAY,
            "公网 IP 探测失败：无外网、缺 curl 或回显服务不可达（状态文件未改动；可稍后重试）",
        ))?;
    // 写回（回调由 serve 注入：整份重解析校验在 panel-cli，依赖方向不能反）。
    (state.write_public_ip)(&probed).map_err(ApiError::from)?;
    // 内存态同步更新：GET 与 overview 立即反映新值，无需重启。
    *state.public_ip.write().await = Some(probed.clone());
    crate::routes::audit(&state, &s, "system.public_ip.refresh", "public-ip.state", "ok").await;
    Ok(ok(json!({ "public_ip": probed })))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn since_is_seconds_not_samples() {
        assert_eq!(samples_for_seconds(None, 1000), 60);
        assert_eq!(samples_for_seconds(Some(60), 2000), 30);
        assert_eq!(samples_for_seconds(Some(60), 5000), 12);
        assert_eq!(samples_for_seconds(Some(3600), 1000), 3600);
        assert_eq!(samples_for_seconds(Some(99999), 1000), 3600); // 上限保护
        assert_eq!(samples_for_seconds(Some(0), 1000), 1);
    }

    /// 接线守卫：概览与实时采样必须共用 `sum_local_disks`（按 device 去重）。
    /// 任一处退回逐条 `.filter(...).sum()` 都会让 bind mount 把一块盘算成九块。
    #[test]
    fn disk_totals_use_deduplicating_helper_in_both_producers() {
        for (name, src) in [
            ("overview", include_str!("system.rs")),
            ("sample", include_str!("../../../panel-cli/src/cmd/serve.rs")),
        ] {
            let code = crate::test_support::production_source(src);
            assert_eq!(code.matches("let (disk_total, disk_used) = panel_os::sum_local_disks(&snap.disks)").count(), 1,
                "{name} 必须且只能有一处按 (total, used) 顺序解构（顺序反了会让容量与已用对调）");
            assert!(!code.contains("!d.is_network_fs).map(|d| d."),
                "{name} 不得退回逐条累加（bind mount 会重复计数）");
        }
    }

    /// 概览与专业快照都必须读采集循环写好的缓存快照。
    /// CPU/网速是区间值：谁调 `snapshot()` 谁重置 panel-os 的共享采样基准，
    /// 于是调用方拿到被截断的抖动值、采集循环下一次的窗口也被截短
    /// （专业页每 2s 轮询一次，等于每秒多插一个采样点）。
    #[test]
    fn both_metric_endpoints_read_cached_snapshot() {
        let code = crate::test_support::production_source(include_str!("system.rs"));
        assert_eq!(code.matches("state.cached_snapshot().await").count(), 2,
            "overview 与 snapshot 都必须读缓存快照（只有首启兜底才允许现采）");
        assert!(!code.contains("let snap = state.os.metrics().snapshot().await?;"),
            "不得退回每次请求现采（会截断采集循环的采样窗口）");
    }

    /// 网络汇总必须共用 `sum_net_rates`：只排除 lo 的旧写法会把 veth/网桥/tun
    /// 上的同一份流量重复累加（实测带隧道的主机会显示 2~3 倍带宽）。
    #[test]
    fn net_rates_use_shared_virtual_iface_filter() {
        for (name, src) in [
            ("overview", include_str!("system.rs")),
            ("sample", include_str!("../../../panel-cli/src/cmd/serve.rs")),
        ] {
            let code = crate::test_support::production_source(src);
            assert_eq!(code.matches("panel_os::sum_net_rates(&snap.nets)").count(), 1,
                "{name} 必须且只能有一处整机吞吐求和");
            assert!(!code.contains("n.iface != \"lo\""),
                "{name} 不得退回只排除 lo 的逐口求和（虚拟口会重复计数）");
        }
    }

    /// 目录页的"事实"必须由 PathLayout 驱动：读构造出的 JSON，而不是断言源码里
    /// 出现过某个字符串（那种守卫改坏源码也照样绿）。
    #[test]
    fn directory_groups_report_real_layout_and_website_paths() {
        use panel_os::{mock::MockPathLayout, PathLayout};
        let p = MockPathLayout;
        let groups = directory_groups(&p, "nginx", "/usr/local/bin/panel");
        let groups = groups.as_array().expect("groups 必须是数组");
        let find = |key: &str| {
            groups.iter().find(|g| g["key"].as_str() == Some(key))
                .unwrap_or_else(|| panic!("缺少分组 {key}"))
        };
        let rows = |key: &str| find(key)["items"].as_array().unwrap().clone();
        let path_of = |key: &str, label: &str| -> String {
            rows(key).iter().find(|i| i["label"].as_str() == Some(label))
                .unwrap_or_else(|| panic!("{key} 缺少条目 {label}"))["path"]
                .as_str().unwrap().to_string()
        };

        assert_eq!(groups.len(), 5, "分组数变了须同步检查页面布局");
        // Web 服务器组必须真的有「网站」两项，且路径来自布局而不是写死默认值。
        assert_eq!(path_of("web", "网站根目录"), p.site_root().display().to_string());
        assert_eq!(path_of("web", "网站文件"),
            p.site_root().join("<站点名>").display().to_string());
        // 数据库建议存放位置：必须点出"本地文件系统"这条硬约束，而不只是给个路径。
        let advice = rows("data").into_iter()
            .find(|i| i["label"].as_str() == Some("数据库建议存放位置"))
            .expect("数据存放组缺少数据库建议存放位置");
        assert!(advice["desc"].as_str().unwrap().contains("本地文件系统"),
            "建议必须说明本地文件系统约束");
        // 站点日志：建站实际写 <data>/log，绝不能退回旧的 <log>/web。
        assert_eq!(path_of("log", "站点日志"), p.site_log_dir().display().to_string());
        let legacy_web_log = p.log_dir().join("web").display().to_string();
        assert!(!rows("log").iter().any(|i| i["path"].as_str() == Some(legacy_web_log.as_str())),
            "日志组不得再显示旧的 <log>/web 路径");
        // 站点根目录只归 Web 组，别在「面板自身」里重复一份。
        assert!(!rows("panel").iter().any(|i| i["label"].as_str() == Some("站点根目录")));
        // nginx / caddy 两条分支都要真跑：配置目录与扩展名都不同。
        assert_eq!(path_of("web", "站点配置"),
            p.web_conf_dir().join("panel-<域名>.conf").display().to_string());
        let caddy = directory_groups(&p, "caddy", "/usr/local/bin/panel");
        let caddy_web = caddy.as_array().unwrap().iter()
            .find(|g| g["key"].as_str() == Some("web")).unwrap();
        let caddy_conf = caddy_web["items"].as_array().unwrap().iter()
            .find(|i| i["label"].as_str() == Some("站点配置")).unwrap()["path"]
            .as_str().unwrap();
        assert_eq!(caddy_conf,
            p.caddy_sites_dir().join("panel-<域名>.caddy").display().to_string());
        assert!(!caddy_conf.contains("conf.d"), "caddy 不该显示 nginx 的 conf.d");
    }

    #[test]
    fn binary_path_drops_kernel_deleted_marker() {
        assert_eq!(display_binary_path("/usr/local/bin/panel"), "/usr/local/bin/panel");
        assert_eq!(display_binary_path("/tmp/panel (deleted)"), "/tmp/panel");
        assert_eq!(display_binary_path(""), "");
    }

    /// `range` 必须是真参数：映射到秒数、拒绝非法值、并按保留期收敛。
    #[test]
    fn history_range_maps_to_seconds_and_clamps_to_retention() {
        assert_eq!(history_range_secs(None), Ok(86_400), "缺省 24h（与 openapi default 一致）");
        assert_eq!(history_range_secs(Some("1h")), Ok(3_600));
        assert_eq!(history_range_secs(Some("24h")), Ok(86_400));
        assert_eq!(history_range_secs(Some("7d")), Ok(7 * 86_400));
        assert_eq!(history_range_secs(Some("30d")), Ok(30 * 86_400));
        assert_eq!(history_range_secs(Some("90d")), Ok(90 * 86_400));
        assert!(history_range_secs(Some("bogus")).is_err(), "非法 range 必须拒绝");
        assert!(history_range_secs(Some("")).is_err(), "空串必须拒绝，不能静默当缺省");

        // 保留期约束：1m 表 7 天、1h 表 90 天（与 Retention::default() 对齐）。
        assert_eq!(history_effective_secs("1m", 90 * 86_400), 7 * 86_400);
        assert_eq!(history_effective_secs("1h", 7 * 86_400), 7 * 86_400);
        assert_eq!(history_effective_secs("1h", 90 * 86_400), 90 * 86_400);
        assert_eq!(history_row_cap("1m"), 7 * 1_440 + 2);
        assert_eq!(history_row_cap("1h"), 90 * 24 + 2);
    }

    /// 行为级：range 真的过滤数据、按时间正序返回、非法值被拒绝。
    #[tokio::test]
    async fn history_honors_range_and_returns_ascending_points() {
        use crate::auth::Session;
        let st = std::sync::Arc::new(
            crate::test_support::mock_app_state_with_tier(panel_core::Tier::Standard));
        let now = crate::now_unix();
        let (t2h, t30m, t20m, t2d, t10d) =
            (now - 7_200, now - 1_800, now - 1_200, now - 2 * 86_400, now - 10 * 86_400);
        let (h36, h10, h5d, h100d) =
            (now - 36 * 3_600, now - 10 * 3_600, now - 5 * 86_400, now - 100 * 86_400);
        st.db.exec(move |conn| {
            for (ts, cpu) in [(t2h, 11.0), (t30m, 22.0), (t20m, 33.0), (t2d, 44.0), (t10d, 55.0)] {
                conn.execute(
                    "INSERT INTO metrics_1m (ts, cpu_pct, mem_used_kib, mem_total_kib, load1) \
                     VALUES (?1, ?2, 1024, 2048, 0.5)",
                    rusqlite::params![ts, cpu],
                ).map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
            }
            for (ts, cpu) in [(h36, 1.0), (h10, 2.0), (h5d, 3.0), (h100d, 4.0)] {
                conn.execute(
                    "INSERT INTO metrics_1h (ts, cpu_pct, mem_used_kib, mem_total_kib, load1) \
                     VALUES (?1, ?2, 1024, 2048, 0.5)",
                    rusqlite::params![ts, cpu],
                ).map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
            }
            Ok(panel_db::WriteAck { rows_changed: 9 })
        }).await.expect("insert metrics");

        let session = Session {
            user_id: 1, username: "t".into(), role: "admin".into(),
            permissions: vec![perm::SYSTEM_VIEW.to_string()],
            allowed_roots: vec!["/".into()], ip: "127.0.0.1".into(),
            created_at: 0, last_seen: 0, expires_at: i64::MAX,
        };
        let call = |range: Option<&str>, gran: &str| {
            let st = st.clone();
            let session = session.clone();
            let range = range.map(|s| s.to_string());
            let gran = gran.to_string();
            async move { history(State(st), Auth(session), Query(HistoryQ { range, gran: Some(gran) })).await }
        };
        let cpu_of = |v: &serde_json::Value| -> Vec<f64> {
            v["data"]["samples"].as_array().unwrap().iter()
                .map(|p| p[1].as_f64().unwrap()).collect()
        };

        let r1 = call(Some("1h"), "1m").await.expect("1h").0;
        assert_eq!(cpu_of(&r1), vec![22.0, 33.0], "1h 只应含最近两条，且按时间正序");
        assert_eq!(r1["data"]["range"], "1h");

        let r24 = call(None, "1m").await.expect("default").0;
        assert_eq!(cpu_of(&r24), vec![11.0, 22.0, 33.0], "缺省 range=24h");
        assert_eq!(r24["data"]["range"], "24h");

        let r7 = call(Some("7d"), "1m").await.expect("7d").0;
        assert_eq!(cpu_of(&r7), vec![44.0, 11.0, 22.0, 33.0], "7d 应含 2 天前的点、排除 10 天前");

        let h24 = call(Some("24h"), "1h").await.expect("1h-gran 24h").0;
        assert_eq!(cpu_of(&h24), vec![2.0]);
        let h90 = call(Some("90d"), "1h").await.expect("90d").0;
        assert_eq!(cpu_of(&h90), vec![3.0, 1.0, 2.0], "90d 应排除 100 天前的点，按时间正序");

        let bad = call(Some("bogus"), "1m").await;
        assert!(bad.is_err(), "非法 range 必须拒绝（此前登记了却从不读取）");
    }
}
