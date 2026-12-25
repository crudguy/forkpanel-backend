//! HTTP（设计方案 §3.4）。
//!
//! 分层纪律：
//! - handler 只做三件事：参数校验 → 权限断言 → 调 service（本骨架直接调 OsAdapter）→ 包装响应。
//! - handler **禁止**出现 SQL（走 panel-db）、**禁止**出现进程调用（走 panel-os）、
//!   **禁止**出现路径字面量（走 PathLayout）。
//! - 所有写操作必须可审计，且**没有中间件代劳**：必须由 handler 自己显式调用
//!   `crate::routes::audit(&state, &s, "<action>", "<target>", "ok")`（全仓 100+ 处）。
//!   ⚠ 这里曾写着「由 `Audit` 中间件在响应阶段落库」，但该中间件**从未存在**
//!   （`middleware.rs` 只有 require_auth / guard_write / security_headers /
//!   read_only_guard / request_log）。这条假注释的直接后果是
//!   `system::restart` 十年没人补审计——照着注释以为中间件已经记了。
//!   新增写 handler 时把 audit 调用当作必填项，而不是可选装饰。
//!
//! ## 同步 IO 约定（P1-1 / P2-3；#10 已上机器判据）
//!
//! **判据是「耗时随数据量增长」，不是「调了 std::fs」**（报告 §3.7 / §8-10）。
//! 2026-11-10 起由 `ci/check_sync_io.py` 强制执行，接在 `make guards` 里：
//!
//! | 类别 | 方法 | 要求 |
//! |---|---|---|
//! | 重 IO | `read` / `read_to_string` / `write` / `copy` / `OpenOptions` / `remove_dir_all` / `rename` / `canonicalize` | async fn 里**必须**包进 `panel_os::fs::blocking(...)` 或 `tokio::task::spawn_blocking(...)` |
//! | 微 IO | `create_dir_all` / `remove_file` / `metadata` / `read_dir` / `set_permissions` / `Permissions` | 元数据级快操作，允许直调；**必须按 (文件, 函数, 方法) 登记进守卫的 `MICRO_ALLOWLIST`**，未登记即失败 |
//!
//! `remove_file` 删几个 GB 的文件也很快（unlink 只摘目录项、不擦内容），别被
//! 文件大小吓到；反过来 `copy` 一个整库、递归遍历/删解压目录，必须进阻塞池：
//! 否则 tokio worker 被钉住，`tokio::time::timeout` 对不 yield 的 future 也不会
//! 触发，`panel-task` 的任务超时就成了假象（见 `panel-task` 的超时行为测试）。
//!
//! 小文件也统一进阻塞池，是刻意用「一次线程切换」换「判据只看方法名、
//! 机器可判、不会误绿」——比靠人判断「这个配置文件会不会变大」可靠。
//!
//! 豁免面写死在守卫里：`crates/panel-cli/**`（CLI 与 `panel upgrade` 自带
//! runtime；Web 升级经 `systemd-run` 拉独立进程）、`*/tests.rs` 与
//! `#[cfg(test)]` 模块。反例与正确写法见 `routes/backups/artifacts.rs` 的
//! `verify_artifact`（#10 修复现场）与 `panel-db` 的 `backup_file`（P1-1）。

// 阻塞子进程调用的唯一出口（Q-01）：`panel_os::run_sync` 只许出现在这里，
// 由 ci/check-blocking-calls.sh 钉住。见该文件的模块文档。
mod blocking;
pub mod auth;
/// 公网访问「一次开启全自动」共享编排（Web 任务中心与 CLI 共用同一份四步流程）。
/// 必须 `pub`：`panel-cli` 直接复用 `run()`，不是 panel-api 内部实现细节。
pub mod expose_acme;
pub mod compress;
pub mod ratelimit;
pub mod extract;
pub mod error;
pub mod middleware;
pub mod panic_guard;
// Prometheus 抓取端点（/metrics，配置项开启 + Bearer token；挂载在 serve.rs）
pub mod prom;
pub mod remote_store;
pub mod routes;
pub mod sse;
pub mod totp;
pub mod webhook;
pub mod alert;
pub mod alert_rules;
pub mod audit_chain;
pub mod audit_redact;
pub mod ssh_login;

use error::{ApiError, ApiResult};
use panel_core::{crypto::MasterKey, CapabilityMap, Tier};
use panel_db::ReadPool;
use std::sync::Arc;

/// 全应用共享状态
/// 「核准 IP」写回回调：入参为已校验的 IP 字符串，写回 data_dir 独立状态文件。
/// 实现由 serve 注入（panel-cli 的 `public_ip_state::write`，含 IP 校验与原子写）。
/// 绝不写 git 跟踪的 config.toml——真实出口 IP 不得进仓库历史。
pub type WritePublicIpFn = std::sync::Arc<dyn Fn(&str) -> panel_core::Result<()> + Send + Sync>;

pub struct AppState {
    pub os: Arc<dyn panel_os::OsAdapter>,
    pub db: Arc<panel_db::WriterActor>,
    pub pool: Arc<ReadPool>,
    pub tasks: Arc<panel_task::TaskRunner>,
    /// 逻辑 CPU 数（启动期探测一次）。负载 `load1` 是**绝对数**、没有分母，
    /// 前端要把它画成占比就必须知道核数；放这里而不是每次请求读 procfs，
    /// 与 `capabilities` 同一纪律（启动期算一次）。
    pub cpu_cores: u32,
    /// 指标环形缓冲（内存）。SSE 与实时接口都读它，避免"每客户端一份采集"。
    pub metrics: Arc<std::sync::Mutex<panel_db::aggregator::Aggregator>>,
    pub tier: Tier,
    /// 启动期计算一次，避免每请求重建（能力探测涉及文件系统查询）
    pub capabilities: CapabilityMap,
    pub sessions: Arc<crate::auth::SessionCache>,
    pub logins: Arc<crate::auth::LoginGuard>,
    /// 非登录类的重活限流（安装/拉取/备份/跑任务）；见 ratelimit.rs
    pub limits: Arc<crate::ratelimit::ActionLimiter>,
    /// 只读但**成本不低**的动作限流（执行 SQL / 导出整表 / journald / apt / docker 等），
    /// 档位比 `limits` 宽松——只读端点被前端轮询正常访问，限额必须高于轮询频率；
    /// 见 ratelimit.rs 的 `READ_LIMIT`。与 `limits` 分开是为了互不挤占额度。
    pub read_limits: Arc<crate::ratelimit::ActionLimiter>,
    /// 全局 per-IP 限流（所有请求，含未认证与静态资源）；见 ratelimit.rs 的 `IpLimiter`。
    /// 与 `limits` / `read_limits` 分开，避免一个用户的批量操作挤掉同 IP 其他请求。
    pub ip_limits: Arc<crate::ratelimit::IpLimiter>,
    /// 只读模式（启动期算一次）。**单一真值**：guard、设置页展示、终端入口都读它，
    /// 不要再各自去读环境变量——那正是此前 config.toml 的 `read_only` 配了不生效的原因。
    pub read_only: bool,
    /// 会话空闲/绝对超时（来自 config.toml `[security]`）。设置页 deployment 段展示用，
    /// 也证明这两项已接线（曾硬编码 30m/12h、配置形同虚设，与 `read_only` 同类"假控制"）。
    pub session_idle: std::time::Duration,
    pub session_absolute: std::time::Duration,
    /// 审计保留天数（来自 config.toml `[audit]`）。设置页 deployment 段只读展示用，
    /// 也证明该项已接线——`cmd/serve.rs` 的 `db.cleanup` 任务据此调用 `prune_audit` 强制落盘。
    pub audit_retention_days: u32,
    /// 审计单表行数上限（来自 config.toml `[audit]`）。同上，deployment 段只读展示。
    pub audit_max_rows: u64,
    /// 是否仅监听回环（来自 config.toml `[server] localhost_only`）。deployment 段展示用。
    /// **真实生效**：`Config::addr()` 用它强制覆盖 bind（为 true 时永远只听 127.0.0.1，
    /// 哪怕 bind 写了 0.0.0.0）——直接关系到面板暴露面。
    pub localhost_only: bool,
    /// 面板自身监听端口（来自 config.toml `[server] port`）。默认拒绝防火墙启用时，
    /// 非回环监听必须显式放行该端口，否则一启用就把 Web 断掉。
    pub panel_port: u16,
    /// 每日自动备份开关（来自 config.toml `[db] daily_backup`）。deployment 段展示用。
    /// **真实生效**：`cmd/serve.rs` 的 `register_internal_jobs` 据此注册每日备份任务（nano 档位除外）。
    pub daily_backup: bool,
    /// 每日自动备份的保留份数（来自 config.toml `[db] backup_keep`，默认 7）。
    /// **真实生效**：`cmd/serve.rs` 的 `db.backup` 任务写完立刻按它裁剪 `panel-<ts>.db`
    /// （此前只增不减，一年堆 365 份）。备份页系统卡片只读展示——页面写死
    /// 「保留 7 份」会在用户改成 3 份时变成谎言。
    pub backup_keep: i64,
    /// 是否**关闭** Web 端 `panel upgrade`（config.toml `[danger] disable_web_upgrade`）。
    /// 默认 false（即允许）：owner 专属 + 确认词 + 独立单元 + 验签回滚已兜住风险。
    /// 老字段 `allow_web_upgrade` 已废弃，不再参与判定。命令行升级不受影响。
    pub disable_web_upgrade: bool,
    /// 公网出口 IP（来自 data_dir 独立状态文件，`panel init` 探测一次写入；
    /// Web 端「核准 IP」运行期可刷新）。**纯展示**：不参与任何运行时决策。
    /// RwLock：核准后 GET / overview 立即读新值，无需重启。
    pub public_ip: tokio::sync::RwLock<Option<String>>,
    /// 写回独立状态文件的回调（serve 注入 panel-cli 的 `public_ip_state::write`）：
    /// IP 校验与原子写在 panel-cli，panel-api 不依赖它——依赖方向不能反。
    pub write_public_ip: WritePublicIpFn,
    /// SQLite 落盘同步档（来自 config.toml `[db] synchronous`，归一化后的大写值）。
    /// **真实生效**：`panel_db::open` 据此设置 `PRAGMA synchronous`（非法值启动即报错）。
    pub db_synchronous: String,
    /// 首启引导令牌（一次性、只存内存）。serve 首启无 owner 时生成。
    pub bootstrap: Arc<crate::auth::BootstrapGuard>,
    /// 面板自身是否以 TLS 监听（来自 `[server].tls`，serve 注入）。
    ///
    /// 为什么不读环境变量：`std::env::set_var` 在多线程 runtime 起来之后调用
    /// 本身就有数据竞争风险（Rust 2024 已把它标成 unsafe）。Cookie 的 `Secure`
    /// 判据 = **本字段 || `PANEL_TLS` 环境变量**——后者保留给 nginx 反代场景
    /// （drop-in 里设 `PANEL_TLS=1`），两者任一为真即加 Secure。
    pub tls: std::sync::atomic::AtomicBool,
    /// 主密钥（32 字节，内存常驻，不落库）。为 None 时所有"写入真实秘密"的操作被拒绝。
    pub master_key: Option<MasterKey>,
    pub started_at: i64,
    /// 采集循环最近一次采样结果的缓存。**HTTP 接口一律读它，不要自己调
    /// `os.metrics().snapshot()`**——原因见 `cached_snapshot()` 的注释。
    pub last_snapshot: tokio::sync::RwLock<Option<Arc<panel_os::traits::SystemSnapshot>>>,
    /// 外部告警通道（G8）。`None` = 运维没配 `/etc/forkpanel/alert-webhook`，
    /// 所有告警静默跳过（不报错、不假装发出）。
    ///
    /// **为什么不放进 settings 表**：告警要能报「库挂了」，配置就不能存在库里。
    /// 与崩溃告警（systemd `OnFailure=` → `notify-failure.sh`）共用同一份文件配置。
    pub alert: Option<Arc<crate::alert::AlertSink>>,
    /// 登录锁定后自动把来源 IP 交给 fail2ban 封禁的 jail 名。`None` = 功能关闭。
    ///
    /// 由 `config.toml [security] auto_ban_on_lockout/auto_ban_jail` 经 serve 注入；
    /// 默认关闭，因为封 IP 是破坏性动作且 `X-Real-IP` 仅在受信任反代后可信。
    pub auto_ban_jail: Option<String>,
    /// 手动封禁（日志页「封禁此 IP」）使用的 jail 名。**与自动封禁开关无关**：
    /// 由 `config.toml [security] auto_ban_jail` 经 serve 注入，默认 `forkpanel`。
    pub manual_ban_jail: String,
}

/// 只读模式是否生效：**config 基线或环境变量**，任一为真即开。
///
/// 为什么是 OR 而不是「环境变量覆盖 config」：两条路径意图不同——config 是部署基线
/// （写进 /etc/forkpanel/config.toml，跟着机器走），环境变量是临时 / 容器场景的快速
/// 切换。覆盖语义会让「config 开了、env 设成 0」这种组合产生歧义，而 OR 下两个意图
/// 都成立，也不需要规定优先级。
pub fn read_only_from(config_read_only: bool) -> bool {
    config_read_only || std::env::var("PANEL_READ_ONLY").map(|v| v == "1").unwrap_or(false)
}

impl AppState {
    /// 标记「本次进程以 TLS 监听」。serve 在 `[server].tls` 存在时调用一次；
    /// 之后 Cookie 自动带 `Secure`（与 `PANEL_TLS` 环境变量取 OR，兼容 nginx 反代）。
    pub fn set_tls(&self) {
        self.tls.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// 面板自身是否以 TLS 监听（不含 nginx 反代场景的 `PANEL_TLS`）。
    pub fn tls_active(&self) -> bool {
        self.tls.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// `session_idle` / `session_absolute` / `max_login_attempts` 均来自 `config.toml`
    /// 的 `[security]`。**曾经三者都硬编码于此**——配置项形同虚设，用户改了毫无效果
    /// 却以为生效（与 `read_only` 同一类"假控制"）。`session_*` 与 `max_login_attempts`
    /// 现由调用方解析后传入 `SessionCache` / `LoginGuard`。
    // 构造参数多是有意的：AppState 承载部署期一次性注入的全部配置，
    // 拆成 builder 反而容易漏传（漏传＝用默认值悄悄兜底）。显式豁免。
    #[allow(clippy::too_many_arguments)]
    pub fn new(os: Arc<dyn panel_os::OsAdapter>, db: Arc<panel_db::WriterActor>,
               pool: Arc<ReadPool>, tasks: Arc<panel_task::TaskRunner>,
               metrics: Arc<std::sync::Mutex<panel_db::aggregator::Aggregator>>,
               tier: Tier, master_key: Option<MasterKey>, read_only: bool,
               max_login_attempts: usize,
               session_idle: std::time::Duration, session_absolute: std::time::Duration,
               audit_retention_days: u32, audit_max_rows: u64,
               localhost_only: bool, panel_port: u16, daily_backup: bool, db_synchronous: String,
               backup_keep: i64, disable_web_upgrade: bool, public_ip: Option<String>,
               write_public_ip: WritePublicIpFn,
               alert: Option<Arc<crate::alert::AlertSink>>) -> Self {
        let capabilities = os.capabilities();
        // 同上：探测一次即可。绝不能复用 host_profile().1：那是尊重 CPUQuota 的
        // 调度口径（dev 单元 CPUQuota=20% 会把 2 核报成 1），而 load1 是宿主口径，
        // 用它当分母会把负载放大一倍。启动期取一次宿主在线核数。
        let cpu_cores = os.online_cpu_count();
        // 会话持久化：把写者交给 SessionCache（`sessions` 表 001 已定义、此前无人使用）。
        // 先 clone——下方 struct 字面量会把 db move 进字段。
        let sessions_db = db.clone();
        Self {
            os, db, pool, tasks, metrics, tier, capabilities, cpu_cores,
            session_idle, session_absolute,
            audit_retention_days, audit_max_rows, localhost_only, panel_port, daily_backup, db_synchronous,
            backup_keep, disable_web_upgrade,
            public_ip: tokio::sync::RwLock::new(public_ip), write_public_ip,
            sessions: Arc::new(crate::auth::SessionCache::new_with_db(
                session_idle,
                session_absolute,
                sessions_db,
            )),
            logins: Arc::new(crate::auth::LoginGuard::new(max_login_attempts)),
            limits: Arc::new(crate::ratelimit::ActionLimiter::heavy()),
            read_limits: Arc::new(crate::ratelimit::ActionLimiter::read()),
            ip_limits: Arc::new(crate::ratelimit::IpLimiter::new()),
            read_only,
            bootstrap: Arc::new(crate::auth::BootstrapGuard::new()),
            tls: std::sync::atomic::AtomicBool::new(false),
            master_key,
            started_at: now_unix(),
            last_snapshot: tokio::sync::RwLock::new(None),
            alert,
            auto_ban_jail: None,
            manual_ban_jail: "forkpanel".to_string(),
        }
    }

    /// 部署期注入自动封禁 jail。默认 `None`（关闭）；只有 serve 在配置显式开启时
    /// 才调用。用 builder 而非给 `new` 再加参数：后者要改 7 处调用点，且测试里
    /// 很容易漏传导致"默认兜底"的假控制。
    pub fn with_auto_ban_jail(mut self, jail: Option<String>) -> Self {
        self.auto_ban_jail = jail;
        self
    }

    /// 部署期注入手动封禁 jail。与 `with_auto_ban_jail` 分开：自动封禁默认关闭
    /// （None），但手动封禁总是可用，两者不能共用同一个 Option 字段。
    pub fn with_manual_ban_jail(mut self, jail: String) -> Self {
        self.manual_ban_jail = jail;
        self
    }

    /// 最近一次采集循环产出的快照（只读缓存）。
    ///
    /// 为什么必须有它：CPU 是「区间使用率」而不是瞬时值——`panel-os` 用一份
    /// **共享的 `prev`** 记录 (busy, sum)，`delta_pct` 算的是「距上一次采样以来」
    /// 的占比，而 `prev` 是**谁调用谁重置**。于是 HTTP 接口直接调 `snapshot()`
    /// 会同时造成两个后果：① 自己拿到一个窗口被截断的抖动值；② 把采集循环的
    /// 下一次采样窗口也截短。实测同一 ts：`/system/overview` 51.14% 而环形缓冲
    /// 54.41%，负载抖动时更夸张（23.19% vs 72.80%）。
    ///
    /// 规则：**采集循环独占采样**，其它调用方只读它写好的结果。
    pub async fn cached_snapshot(&self) -> Option<Arc<panel_os::traits::SystemSnapshot>> {
        self.last_snapshot.read().await.clone()
    }

    /// 采集循环完成一次采样后调用：写缓存，供 HTTP 接口读取。
    pub async fn record_snapshot(&self, snap: Arc<panel_os::traits::SystemSnapshot>) {
        *self.last_snapshot.write().await = Some(snap);
    }

    /// 需要写入/读取真实秘密（SSL 私钥、数据库口令）时调用；无主密钥则拒绝。
    pub fn require_secret_key(&self) -> ApiResult<MasterKey> {
        self.master_key.ok_or_else(|| {
            ApiError::unsupported("secret storage unavailable: master key not loaded (检查 /var/lib/forkpanel/master.key 权限 0600)")
        })
    }
}

pub(crate) use panel_core::now_unix;

pub type State = Arc<AppState>;

/// 统一响应信封（设计方案 §3.4）。前端按 `code` 分段映射文案。
#[derive(Debug, serde::Serialize)]
pub struct Envelope<T> {
    pub code: u32,
    pub message: &'static str,
    pub data: Option<T>,
    pub request_id: String,
}

impl<T: serde::Serialize> Envelope<T> {
    pub fn ok(data: T, rid: String) -> Self {
        Self { code: 0, message: "ok", data: Some(data), request_id: rid }
    }
}

/// 把 `ApiResult<T>` 转成 HTTP 响应（IntoResponse 在 error.rs 中实现）
pub type HandlerResult<T> = ApiResult<T>;


#[allow(dead_code)]
fn _assert_send_sync() {
    fn is<T: Send + Sync>() {}
    is::<AppState>();
    is::<ApiError>();
}

#[cfg(test)]
mod read_only_tests {
    use super::read_only_from;

    /// config 开了就必须生效——这是修复的核心：此前 guard 只读环境变量，
    /// config.toml 里写 `read_only = true` 用户以为开了、实际写接口全通。
    #[test]
    fn config_true_wins_regardless_of_env() {
        assert!(read_only_from(true), "config.read_only=true 必须让只读模式生效");
    }

    /// 两条都没开时是 false。前提是本进程没设 PANEL_READ_ONLY（开发/CI 默认不设）；
    /// 若哪天真设了，这条会红——那说明环境被改过，应先查清再跑测试。
    #[test]
    fn both_off_is_off() {
        if std::env::var("PANEL_READ_ONLY").is_ok() {
            eprintln!("[skip] PANEL_READ_ONLY 已设置，跳过 both_off_is_off");
            return;
        }
        assert!(!read_only_from(false));
    }
}

/// 测试专用的 AppState 构造（mock 适配器 + 每调用一份的临时库）。
///
/// **为什么放在 lib.rs**：能力门行为守卫（二轮审计 P1-22）要在多个路由模块里
/// 复用同一套构造；各模块各抄一份必然漂移。返回的是**未包 Arc 的所有权值**——
/// `capabilities` 字段全 pub，调用方先按用例强制改判（如 `Capability::no`），
/// 再 `Arc::new` 包起来递给 handler，无需包装适配器即可做「强制能力位」测试。
///
/// 目录名带**进程内原子序号**（不只是 pid）：同一进程的多个测试并发跑时，
/// 纯 pid 后缀会互相 `remove_dir_all` 踩塌对方的库。
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub fn mock_app_state() -> crate::AppState {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("panel-captest-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        build_state(std::sync::Arc::new(panel_os::mock::MockOsAdapter::new()), dir, panel_core::Tier::Nano)
    }

    /// 指定档位的 mock 状态（如 `Standard`：`persist_history()` 为真，可测 history 端点）。
    pub fn mock_app_state_with_tier(tier: panel_core::Tier) -> crate::AppState {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("panel-captest-tier-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        build_state(std::sync::Arc::new(panel_os::mock::MockOsAdapter::new()), dir, tier)
    }

    /// 供行为测试预置防火墙规则（复现「已有 deny 挡住新 allow」等真实交互）。
    pub fn mock_app_state_with_firewall_rules(rules: Vec<panel_os::FirewallRule>) -> crate::AppState {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("panel-captest-fw-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let mock_os = panel_os::mock::MockOsAdapter::new();
        for r in rules { mock_os.mock_firewall().seed_rule(r); }
        build_state(std::sync::Arc::new(mock_os), dir, panel_core::Tier::Nano)
    }

    fn build_state(
        os: std::sync::Arc<dyn panel_os::OsAdapter>,
        dir: std::path::PathBuf,
        tier: panel_core::Tier,
    ) -> crate::AppState {
        let db_path = dir.join("t.db");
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
        crate::AppState::new(
            os, writer, pool, tasks, metrics, tier, None, false, 5,
            std::time::Duration::from_secs(1800), std::time::Duration::from_secs(43_200),
            90, 50_000, true, 2083, true, "NORMAL".to_string(), 7, false, None, std::sync::Arc::new(|_: &str| Ok::<(), panel_core::PanelError>(())), None)
    }

    /// 接线守卫：负载分母只能取宿主在线核数。`host_profile()` 尊重 CPUQuota
    /// （dev 单元 20% 配额 → 2 核机器报 1 核），拿它当分母会把负载放大一倍。
    /// production_source 剔注释，上面说明里的字面串不会误伤判据。
    #[test]
    fn load_denominator_uses_host_wide_core_count() {
        let code = production_source(include_str!("lib.rs"));
        assert_eq!(code.matches("os.online_cpu_count()").count(), 1,
            "AppState 应恰好一处从 os.online_cpu_count() 取负载分母");
        assert!(!code.contains("host_profile().1"),
            "负载分母不得复用 host_profile().1（会被 CPUQuota 压成 1 核）");
    }

    #[test]
    fn mock_app_state_exposes_two_cores() {
        let st = mock_app_state();
        assert_eq!(st.cpu_cores, 2, "mock 的 2 核语义不能被改掉，否则负载测试失真");
    }

    /// 源码守卫取「**生产段**」：剔注释行 + 剔 `#[cfg(test)]` 包裹的块。
    ///
    /// 实现搬到 `panel-testutil`（dev-dependency）：`panel-cli`（binary crate）
    /// 也有同款接线守卫，够不到本 crate 的 `pub(crate)` 模块——两边各留一份
    /// 解析器必然漂移成两份语义不同的判据。语义与踩过的坑见 `panel_testutil::
    /// production_source` 的文档，此处只做转出。
    pub use panel_testutil::production_source;
}
