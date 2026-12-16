//! `panel serve`：前台常驻服务（面板本体）。
//!
//! 为什么单独成文件：它原本是 `run()` 里 `match cmd` 的一条 arm，占掉那个函数
//! 818 行中的 187 行。`run()` 是一张子命令分派表，arm 里塞进完整启动流程后，
//! 分派表本身再也看不清——想知道"有哪些命令"要翻过一整段启动代码。
//!
//! ⚠️ 本文件与 `main.rs` 之间有一层**不易察觉的耦合**：`main.rs` 的
//! `wiring_guard_tests` 里有几条守卫靠 `include_str!` 扫"serve 的启动链"，
//! 分别钉住 `validate_implemented()`、`warn_if_exposed(&addr)`、以及
//! `request_log` 必须是 `.fallback()` 之后的最外层且全链唯一。
//! 那些守卫读的是**本文件**（`include_str!("cmd/serve.rs")`），不是在 `main.rs` 里
//! 全文 grep——因为"全仓都能搜到"证明不了它挂在 serve 链上。
//! 所以：把这里的装配代码往别处搬时，必须同步改那几条守卫的 `include_str!` 目标，
//! 否则它们会指向一个不再含有被检查代码的文件，从而**恒绿**。
//!
//! 另一条不动的东西：`.fallback()` 之后再加 `.layer()` 的次序不是风格问题。
//! axum 的 `.fallback()` 会整体替换既有 fallback 路由，且新 fallback 不被此前任何
//! `.layer()` 包裹；日志层若加在它之前（或退回 `build_router` 内），未匹配请求
//! （404 / SPA miss）会整条绕过日志层——冒烟实测过：每个 404 都无日志行、其余全有。
use std::sync::Arc;

use panel_core::{now_unix, PanelError, Result, Tier};
use panel_os::PathLayout;

use crate::config::Config;
use crate::{
    build_layout, detect_tier, embed, load_cfg, load_master_key, warn_if_exposed,
    write_bootstrap_token_file, Cli,
};

/// 启动并阻塞在 HTTP 服务上，直到进程被信号终止或 serve 出错。
///
/// 参数 `os` 按值传入：本函数随后用 `adapter_with_overrides` 以配置里的
/// `[paths]` 覆盖重建适配器（否则 `site_root()` 等覆盖不生效），原先那个只用于
/// 在读到配置前定位配置文件。
pub(crate) fn run(cli: &Cli, os: Arc<dyn panel_os::OsAdapter>) -> Result<()> {
    let layout0 = build_layout(&os, None);
    let cfg = load_cfg(cli, &layout0)?;
    // 配置项假控制闸门：`[server] tls` 无实现，配了必须拒绝启动而不是静默明文。
    // 放在任何副作用（建库 / 起调度器 / bind）之前——失败时机器状态零改动。
    cfg.validate_implemented()?;
    // 旧开关被忽略时必须出声：用户配置里明明写着 false，升级入口却还能用，
    // 不说清会让人以为面板没读配置。仅对存量 false 打印，新模板不再写该字段。
    if !cfg.danger.allow_web_upgrade {
        eprintln!(
            "[panel] config.toml [danger] allow_web_upgrade 已废弃并被忽略（Web 升级现默认开启）；\
             如需关闭请写 disable_web_upgrade = true"
        );
    }
    let layout = build_layout(&os, Some(&cfg));
    // 单实例锁必须在**任何副作用之前**（含 migrate / 起调度器）：第二个进程
    // 会在这一步被硬拒，而不是等到两个进程各自跑 DDL 才报 table already exists。
    let _instance_lock = panel_os::instance_lock::acquire(&layout.data_dir())?;
    // 关键修复：把配置感知的路径布局注入适配器。否则运行期
    // `site_root()` 等 [paths] 覆盖不生效（adapter 仍用默认 /var/www），
    // 导致建站等依赖 site_root 的能力在非 root 环境下必然失败。
    //
    // 必须走 `panel_os::adapter_with_overrides`（跨平台入口）而非直接
    // 构造 `linux::LinuxOsAdapter`：后者会让本 crate 绑死 Linux
    // （CI 门禁 [4c]），并让 `force-mock` 构建在 `serve` 路径上失效。
    let os = panel_os::adapter_with_overrides(
        cfg.paths.config.clone(),
        cfg.paths.site_root.clone(),
        cfg.paths.data.clone(),
        cfg.paths.log.clone(),
    );
    let tier = detect_tier(&*os, &cfg);

    // 启动前硬校验：WAL 在网络文件系统上不可靠，直接拒绝启动
    let (fs, is_network) = panel_os::fs::check_data_dir(&layout.data_dir())?;
    if is_network {
        return Err(PanelError::Internal(format!(
            "数据目录位于网络文件系统（{fs}），SQLite WAL 不可靠，拒绝启动")));
    }

    let db_path = layout.sqlite_path();
    let mut conn = panel_db::open(&db_path, tier, &cfg.db.synchronous)?;
    // 真实升级前留一致快照：025/029 是破坏性变更，旧二进制读不了新库，
    // 没有锚点就只能靠运气恢复。全新库 / 版本已最新时零额外 IO。
    crate::migrate_snapshot::snapshot_before_migrate(&conn, &db_path, &layout.backup_dir())?;
    panel_db::migrate::apply(&mut conn)?;
    drop(conn);

    let writer = Arc::new(panel_db::WriterActor::spawn(db_path.clone(), tier, &cfg.db.synchronous)?);
    let pool = Arc::new(panel_db::ReadPool::new(&db_path, tier)?);

    // 外部告警通道（G8）：读 `<config_dir>/alert-webhook`——与崩溃告警
    // （systemd `OnFailure=` → `notify-failure.sh`）**同一个文件、同一份配置**，
    // 运维只需维护一个 webhook 地址。未配置则为 None：所有告警静默跳过。
    //
    // 必须在 `TaskRunner` 之前构造：任务失败告警要挂在 runner 上，而 runner
    // 又要 move 进下面的 async block。
    let alert = panel_api::alert::AlertSink::load(&layout.config_dir()).map(Arc::new);
    match &alert {
        Some(_) => tracing::info!(
            "外部告警通道已启用（{}）",
            layout.config_dir().join(panel_api::alert::WEBHOOK_FILE).display()
        ),
        None => tracing::info!("未配置外部告警通道：备份/证书/任务失败只记 journald"),
    }

    // 任务中心：输出落文件而非入库（实测：stdout 塞进 DB 会让体积失控）
    let task_out = layout.log_dir().join("tasks");
    std::fs::create_dir_all(&task_out).ok();
    let tasks = Arc::new(panel_task::TaskRunner::new(writer.clone(), tier, task_out, db_path.clone(), cfg.db.synchronous.clone()));
    // 任务失败 → 外部告警（G8）。接在 runner 的**终态处置点**，一次覆盖所有任务
    // 类型：备份（`Ok(Failed)`）、ACME 证书（`Err`）、站点下发、容器等。若改成在
    // 各 TaskBody 里逐处调用，三条失败出口（Err / 超时 / Ok(Failed)）必漏其一。
    if let Some(sink) = alert.clone() {
        tasks.set_failure_hook(Arc::new(move |_id, kind, detail| {
            // 事件名按任务种类映射：运维在告警里看到 `backup.failed` 与
            // `cert.failed` 才能一眼分辨是哪条链路坏了，全部塞进 `job.failed`
            // 等于只告诉他"有东西失败了"。
            let event = match kind {
                "backup" => panel_api::alert::events::BACKUP_FAILED,
                "cert_issue" => panel_api::alert::events::CERT_FAILED,
                _ => panel_api::alert::events::JOB_FAILED,
            };
            let sink = sink.clone();
            // 钩子是同步的：spawn 出去投递，别让 curl 的 10s 超时拖住任务终态。
            tokio::spawn(async move {
                sink.notify_failure(event, detail).await;
            });
        }));
    }

    // run() 是同步函数，所有 .await 都必须发生在 runtime 的 block_on 之内，
    // 因此 runtime 要在异步初始化之前就构建好。
    let rt = tokio::runtime::Builder::new_multi_thread()
        // 低配机器上异步线程数也要收窄：每线程默认栈 2MB
        .worker_threads(match tier { Tier::Nano => 2, Tier::Small => 3, _ => 4 })
        .max_blocking_threads(match tier { Tier::Nano => 8, _ => 32 })
        .enable_all()
        .build()
        .map_err(|e| PanelError::Internal(format!("runtime: {e}")))?;

    let sched = Arc::new(panel_task::InternalScheduler::new());
    let sched_in = Arc::clone(&sched);

    let r = rt.block_on(async move {
        // 上次进程遗留的 running/queued 一律标记 interrupted，**不自动恢复**
        let orphans = tasks.reap_orphans().await?;
        if orphans > 0 {
            tracing::warn!("发现 {orphans} 个中断任务，需在界面上人工确认后重试");
        }

        // 防火墙规则是 nft 的内存态，进程/机器重启即丢；上次退出前落在 data_dir，
        // 这里装回。**失败不阻断启动**（附属能力），但必须留痕，不许静默。
        if let Err(e) = os.firewall().restore_persisted().await {
            tracing::warn!("恢复上次落盘的防火墙规则失败（可手工重建）: {e}");
        }

        let metrics = Arc::new(std::sync::Mutex::new(panel_db::aggregator::Aggregator::new(tier)));

        // ── 主密钥：SSL 私钥 / 数据库口令的 AES-256-GCM 加密密钥（M0 阻塞项已关闭）──
        // 内存常驻、不落库；缺失则密钥加密存储不可用（对应操作被拒绝，而非明文入库）。
        let master_key = load_master_key(&layout.data_dir());

        // 只读模式：config 基线 **或** 环境变量（`read_only_from` 把两条路径合成
        // 一个 bool，之后 guard / 设置页 / 终端入口都只认 AppState.read_only）。
        let read_only = panel_api::read_only_from(cfg.security.read_only);
        // 会话超时：config.toml 的 `[security]` session_idle / session_absolute。
        // 解析失败（配了 "30分钟" 这种）**不让服务起不来**——回落到默认值并
        // 打一条醒目的警告，而不是静默用默认值（静默 = 用户以为配生效了）。
        let dur_or = |v: &str, dflt: u64| match crate::config::parse_duration(v) {
            Ok(d) => d.as_secs(),
            Err(e) => {
                eprintln!("[panel] ⚠ [security] {v:?} 解析失败（{e}），回落到 {dflt}s");
                dflt
            }
        };
        let session_idle = std::time::Duration::from_secs(
            dur_or(&cfg.security.session_idle, 30 * 60));
        let session_absolute = std::time::Duration::from_secs(
            dur_or(&cfg.security.session_absolute, 12 * 3600));
        // 登录最大尝试次数：config.toml 的 `[security] max_login_attempts`。
        // 曾硬编码 5 于 LoginGuard::new()——配置项形同虚设（与 session_* 同类）。
        let max_login_attempts = cfg.security.max_login_attempts;
        // 登录锁定自动封禁：默认关闭。只在显式开启时把 jail 名注入 AppState，
        // 关闭状态用 None 表示——不存在"开了但 jail 名为空"的歧义态。
        let auto_ban_jail = if cfg.security.auto_ban_on_lockout {
            Some(cfg.security.auto_ban_jail.clone())
        } else { None };
        // 审计保留：config.toml `[audit]`（部署级，强制清理见下方周期任务）。
        // 这里读一次注入 AppState，设置页 deployment 段据此只读展示真实生效值，
        // 避免页面只显示 reserved 段的死占位而让用户误以为保留策略「未实现」。
        let audit_retention_days = cfg.audit.retention_days;
        let audit_max_rows = cfg.audit.max_rows;
        // 暴露面 / 备份：`[server] localhost_only`（`Config::addr()` 强制覆盖
        // bind）与 `[db] daily_backup`（调度器据此注册每日备份）均已真实生效，
        // 注入 AppState 供设置页 deployment 段只读展示。
        let localhost_only = cfg.server.localhost_only;
        let daily_backup = cfg.db.daily_backup;
        let db_synchronous = cfg.db.synchronous.clone();
        // 保留份数：`[db] backup_keep`。与 daily_backup 同一条链——调度器
        // 注册 `db.backup` 时就取它做裁剪阈值（见下方 register_internal_jobs），
        // 这里同时注入 AppState 供备份页显示"实际保留几份"。
        let backup_keep = cfg.db.backup_keep;
        // 「核准 IP」的写回回调：写 data_dir 下的独立状态文件，**不碰 config.toml**
        // （后者被 git 跟踪，写回真实出口 IP 会污染仓库历史）。IP 校验在 panel-cli
        // 的状态模块完成（panel-api 不依赖它），serve 在这里注入目录与写入能力。
        let ip_state_dir = layout.data_dir();
        let write_public_ip = {
            let dir = ip_state_dir.clone();
            Arc::new(move |ip: &str| crate::public_ip_state::write(&dir, ip))
        };
        // 启动读取：状态文件优先，config.toml [info] 仅作老部署回退源（升级不丢值）。
        let initial_public_ip = crate::public_ip_state::effective(
            &ip_state_dir, cfg.info.public_ip.clone());
        let state = Arc::new(panel_api::AppState::new(
            os.clone(), writer.clone(), pool, tasks.clone(), metrics.clone(), tier,
            master_key, read_only, max_login_attempts, session_idle, session_absolute,
            audit_retention_days, audit_max_rows, localhost_only, cfg.server.port, daily_backup,
            db_synchronous, backup_keep, cfg.danger.disable_web_upgrade, initial_public_ip, write_public_ip, alert.clone())
            .with_auto_ban_jail(auto_ban_jail)
            // 手动封禁不依赖自动封禁开关：开关关着也能从日志页封 IP，
            // 但用同一个 jail 名配置，避免两处各写一份产生歧义。
            .with_manual_ban_jail(cfg.security.auto_ban_jail.clone()));

        // ── 内部周期任务 ──
        register_internal_jobs(&sched_in, &os, writer.clone(), metrics.clone(), &layout, &cfg, tier, state.clone()).await;
        // 内部任务失败 → 外部告警（G8）。`cert.renew_check` / `db.backup` /
        // `backup.sweep` 等**所有**周期任务的失败都从调度器的统一处置点流出，
        // 这里接一次即可，无需在每个 job 里各写一遍（那必然会漏）。
        if let Some(sink) = alert.clone() {
            sched_in.set_failure_hook(Arc::new(move |name, err| {
                let sink = sink.clone();
                // 钩子是同步的：spawn 出去投递，绝不让 curl 的 10 秒超时
                // 拖住每分钟一次的调度循环。
                tokio::spawn(async move {
                    sink.notify_failure(
                        panel_api::alert::events::JOB_FAILED,
                        format!("内部任务 {name} 失败: {err}"),
                    ).await;
                });
            }));
        }
        let schedules = panel_task::builtin_schedules(tier);
        let n_sched = schedules.len();
        sched_in.start(schedules).await;
        tracing::info!("内部调度器已启动（{} 个周期任务）", n_sched);

        // /healthz 是依赖型就绪探针（DB 可读 + 数据目录余量），只注入只读依赖。
        let health_data_dir = layout.data_dir().to_path_buf();
        let app = panel_api::routes::build_router(state.clone())
            .route("/healthz", axum::routing::get({
                let hs = embed::HealthState {
                    pool: state.pool.clone(),
                    data_dir: health_data_dir.clone(),
                };
                move || async move { embed::healthz(hs.clone()).await }
            }));
        // /metrics（Prometheus 抓取）：token 留白 ⇒ 完全不注册（不是注册了回 404）。
        // 与 /healthz 同属运维面：挂 build_router 之外，避开 authed 会话分层，
        // 鉴权由 handler 自带的 Bearer token 完成（Prometheus 不走 cookie+CSRF）。
        // ⚠ token 来自独立状态源（环境变量 / data_dir 文件），config.toml 的
        // scrape_token 只作老部署只读回退——被 git 跟踪的配置绝不回写密钥。
        let scrape_token = crate::metrics_token_state::effective(
            &layout.data_dir(), cfg.metrics.scrape_token.as_deref());
        // 安全头中间件拿不到 AppState，但 HSTS 必须区分「面板自身 TLS」与「明文 http」：
        // 这里把结论作为请求扩展注入，避免 runtime set_var（多线程数据竞争）。
        let self_tls = cfg.server.tls.is_some();
        let app = match scrape_token.as_deref().map(str::trim) {
            Some(t) if !t.is_empty() => app.route(
                "/metrics",
                axum::routing::get({
                    let ps = panel_api::prom::PromState {
                        pool: state.pool.clone(),
                        data_dir: health_data_dir,
                        token: t.to_string(),
                    };
                    move |h: axum::http::HeaderMap| panel_api::prom::metrics(ps.clone(), h)
                }),
            ),
            _ => app,
        };
        let app = app
            .fallback(embed::static_handler)
            // 安全响应头：必须挂在 build_router **之外**且 `.fallback()` 之后 ——
            // build_router 内的 layer 不包裹之后新增的 /healthz 与替换后的 SPA fallback，
            // 曾导致登录页、静态资源、404、healthz 全部无 X-Frame-Options / CSP。
            // 放在 request_log 之内层：request_log 仍是最外层（其唯一挂点守卫不变），
            // 而本层覆盖所有响应分支（含 CatchPanic 转出的 500）。
            // ⚠ 必须比 compress::layer() **先加**（axum 后加的在外层）：security_headers
            // 要读 HTML 明体注入 data-csp-nonce。顺序颠倒时它拿到的是 gzip 字节，
            // UTF-8 解析失败⇒静默不下发 nonce⇒浏览器里 xterm 动态样式全被 CSP 拦，
            // 现象是「终端没光标、命令没颜色」；curl 不带 Accept-Encoding 恰好假绿。
            .layer(axum::middleware::from_fn(
                panel_api::middleware::security_headers,
            ))
            // 注入面板自身 TLS 结论：**后加 = request 阶段更外层**，必须包在
            // security_headers 之外，否则中间件读不到 SelfTls，自身 TLS 部署会被当成明文，
            // HSTS 永远不下发。反代场景仍由 PANEL_TLS / X-Forwarded-Proto 判定。
            .layer(axum::Extension(panel_api::middleware::SelfTls(self_tls)))
            // 响应压缩：内嵌前端产物约 1.7MB 且此前完全未压缩，远程首屏要原样传完。
            // 必须挂在 `.fallback()` 之后（否则 SPA 入口 / 静态资源绕过它），
            // 且排除 SSE（长连接事件流压缩会缓冲推送），判据见 panel_api::compress。
            // 比 security_headers 后加 = 响应阶段 outermost：它压缩的是**已注入 nonce**
            // 的 HTML，CSP 头原样透传，浏览器解压后属性与头里的 nonce 对得上。
            .layer(panel_api::compress::layer())
            // 全局 per-IP 限流：挂在 request_log 内层（被 429 的请求也要留
            // 日志行），且在 `.fallback()` 之后（404 / SPA miss 同样受限）。
            // IP 取 TCP 对端 ConnectInfo，不读可伪造的 X-Forwarded-For；
            // 反代场景对端统一是 nginx，应由 nginx 自己限速。
            .layer(axum::middleware::from_fn_with_state(
                state.ip_limits.clone(),
                panel_api::middleware::ip_rate_limit,
            ))
            // 请求级结构化日志：**最后加 = 最外层**。必须加在 `.fallback()`
            // 之后——axum 的 `.fallback()` 会整体替换既有 fallback 路由，且
            // 新 fallback 不被此前任何 `.layer()` 包裹；本层若加在它之前
            // （或退回 build_router 内），未匹配请求（404 / SPA miss）会整条
            // 绕过日志层（冒烟实测：每个 404 都无行、其余全有行）。/healthz
            // 也由此一并覆盖；panic 被内层 CatchPanic 转成 500 后回流经过
            // 本层，`status=500` 同样有行。全链只此一个挂点，双挂会每请求
            // 两行——次序与唯一性由 `main.rs` 的 `wiring_guard_tests` 钉住，
            // 那几条守卫读的就是本文件。
            .layer(axum::middleware::from_fn_with_state(
                state.sessions.clone(),
                panel_api::middleware::request_log,
            ));

        let addr = cfg.addr()?;

        // 面板自身 TLS（`[server].tls`，由 expose --public --self-signed 写入）。
        // 证书/私钥在读不到时**启动即失败**（load_server_config 返回 ConfigInvalid），
        // 绝不静默回退明文——那会让用户在不知情的情况下把口令发到公网上。
        let tls = cfg.server.tls.clone();
        if tls.is_some() {
            // Cookie 的 Secure 标记由 state 字段决定（与 nginx 反代的 PANEL_TLS
            // 环境变量取 OR）。**不用 set_var**：runtime 已多线程，进程内改环境
            // 有数据竞争风险；state 字段是进程生命周期内的常量，读侧无锁原子。
            state.set_tls();
        }
        let scheme = if tls.is_some() { "https" } else { "http" };

        // ── 首启引导：数据库尚无 owner 时生成一次性令牌，打印到终端 ──
        // 查询失败按"有 owner"处理（不打印横幅，避免误导；登录时会自然报错）
        let has_owner = state.pool.with(|conn| {
            conn.query_row("SELECT COUNT(*) FROM users WHERE role = 'owner'", [], |r| r.get::<_, i64>(0))
                .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        }).await.unwrap_or(1);
        if has_owner == 0 {
            let tok = panel_api::auth::generate_bootstrap_token();
            // 有效期唯一事实源在 panel-api：安装脚本文案与文档都以它为准。
            state.bootstrap.set(&tok, panel_api::auth::BOOTSTRAP_TTL);
            // 落盘：仅供服务器本地管理员错过终端输出时取回；Web 没有任何读取通道。
            // 文件 0600、属 root；bootstrap 成功后删除。落盘失败不阻断 serve（终端打印仍可用）。
            let tok_path = layout.data_dir().join("bootstrap.token");
            if let Err(e) = write_bootstrap_token_file(&tok_path, &tok) {
                eprintln!("[panel] ⚠ 引导令牌落盘失败（终端打印仍可用）：{e}");
            }
            eprintln!();
            eprintln!("════════════════════════════════════════════════════════");
            eprintln!(" 首次启动：尚无 owner 账号");
            eprintln!(" 打开面板完成初始设置，引导令牌（一次性，30 分钟内有效）：");
            eprintln!();
            eprintln!("     {tok}");
            eprintln!();
            let shown = if addr.ip().is_unspecified() {
                // 0.0.0.0 / :: 不是可访问地址：给出真实可点的建议而不是让用户愣一下。
                crate::public_ip_state::read(&layout.data_dir())
                    .map(|ip| format!("{ip}:{}", addr.port()))
                    .unwrap_or_else(|| format!("<本机公网IP>:{}", addr.port()))
            } else {
                addr.to_string()
            };
            eprintln!(" 面板地址：{scheme}://{shown}");
            eprintln!(" 远程访问：ssh -L {}:127.0.0.1:{} <user>@<server>", addr.port(), addr.port());
            eprintln!(" 令牌过期/丢失：sudo systemctl restart panel（仅当尚无 owner 时重新生成，旧码作废）");
            eprintln!(" Web 无取码通道；也可 sudo cat {}/bootstrap.token 查看当前码", layout.data_dir().display());
            eprintln!("════════════════════════════════════════════════════════");
        } else {
            // 防御：owner 已存在却残留令牌文件（上一轮 bootstrap 后崩溃未删干净）。
            let _ = std::fs::remove_file(layout.data_dir().join("bootstrap.token"));
        }

        // 非回环监听必须当场说清楚：面板 root 运行 + 明文 HTTP，
        // 暴露面是安全边界而不是配置细节（见 warn_if_exposed 的注释）。
        warn_if_exposed(&addr, tls.is_some());
        if localhost_only {
            // 一行足够：安装提示与文档已把三条访问方式说过一遍，这里每次重启
            // 再抄一遍只会把真正要看的东西（令牌 / 启动错误）挤出 journal。
            // 安全默认仍然明确说出来，不靠用户自己猜。
            eprintln!(
                "[panel] 仅本机访问（安全默认）：远程用 ssh -L {}:127.0.0.1:{}，长期对外用 sudo panel expose",
                addr.port(), addr.port()
            );
        }
        println!("监听 {addr}（档位 {tier:?}）");

        let listener = tokio::net::TcpListener::bind(addr).await
            .map_err(|e| PanelError::Internal(format!("bind {addr}: {e}")))?;
        // 接线 ConnectInfo：引导令牌端点据此判定请求是否来自回环地址，
        // 拒绝非 localhost 取令牌（远程攻击者即使能访问端口也拿不到）。
        // 「可升级」缓存预热：`apt-cache policy` 首次要 3.6s（加载全量软件源索引），
        // 放到启动后台跑，避免第一个打开软件页的人干等徽标。失败无副作用
        // （探测本身约定「失败降级为空列表」），且无 apt 的机器会自行跳过。
        //
        // 延迟 5s 再跑：apt-cache 要啃 CPU 几秒，不该和「刚重启后第一次登录」
        // （argon2 本身也要 1~2s）抢资源。晚 5s 不影响目的——用户重启面板后
        // 通常也是先落地首页，再点到软件页。
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            panel_api::routes::services::prewarm_upgradable(state.clone()).await;
        });

        let serve_result = match &tls {
            Some(t) => crate::tls_serve::serve_tls(listener, app, &t.cert, &t.key).await,
            None => axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                .with_graceful_shutdown(shutdown_signal())
                .await
                .map_err(|e| PanelError::Internal(format!("serve: {e}"))),
        };
        // HTTP 连接已排空 ⇒ 停调度器，并给在跑的周期任务一个有限收尾窗口。
        // 这两行以前**永远不会执行**（axum::serve 正常运行时不返回），
        // 现在由 SIGTERM/SIGINT 触发 graceful shutdown 后才会走到。
        sched_in.shutdown();
        sched_in.drain(std::time::Duration::from_secs(5)).await;
        serve_result
    });
    // 兜底：async 块若在 serve 之前就 `?` 返回，仍要取消调度器，别留孤儿循环。
    sched.shutdown();
    r
}

/// 等待 SIGTERM（systemd / 编排）或 SIGINT（前台 Ctrl-C），交给 axum 排空在途连接。
///
/// 没有这层时，SIGTERM 会直接终止进程：正在落盘的备份、站点配置下发、SSE / Web
/// 终端连接全部硬断，且 `sched.shutdown()` 永远执行不到。项目只支持 Linux，
/// 故直接用 unix signal，不做 cfg 分支。
pub(crate) async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[panel] ⚠ 安装 SIGTERM handler 失败（{e}），仅保留 Ctrl-C");
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = term.recv() => tracing::info!("收到 SIGTERM，开始优雅关闭（排空在途连接）"),
        _ = tokio::signal::ctrl_c() => tracing::info!("收到 SIGINT，开始优雅关闭（排空在途连接）"),
    }
}

/// 注册内部周期任务的实现。
///
/// **为什么住在 serve.rs**：全站只有 `run()` 一处调用它，它注册的每个任务都是
/// 服务启动后才有意义的后台循环。放在 `main.rs` 时，子命令分派表下面直接
/// 挂着 270 行装配代码，想知道"面板有哪几个命令"要翻过整段任务注册。
///
/// ⚠️ 本函数被 `main.rs::wiring_guard_tests` 的两条守卫盯着——`backup_sweep` 与
/// `session_sweep` 必须在 `builtin_schedules` 声明之后**真的被注册**。漏注册时
/// 调度器每轮 `jobs.get(name)` 取到 None 就静默跳过：定时备份永远不跑、会话 map
/// 单调增长，而且没有任何报错。那些守卫的 `include_str!` 指向本文件，搬动本函数
/// 必须同步改目标，别改成"全仓 grep 到就算过"。
#[allow(clippy::too_many_arguments)]
async fn register_internal_jobs(
    sched: &panel_task::InternalScheduler,
    os: &Arc<dyn panel_os::OsAdapter>,
    writer: Arc<panel_db::WriterActor>,
    metrics: Arc<std::sync::Mutex<panel_db::aggregator::Aggregator>>,
    layout: &Arc<dyn panel_os::PathLayout>,
    cfg: &Config,
    tier: Tier,
    // 供证书自动续期使用（需要任务队列、读连接池与主密钥）
    state: std::sync::Arc<panel_api::AppState>,
) {
    // ── 指标采样：只写内存环形缓冲，不落库 ──
    {
        let os = os.clone();
        let metrics = metrics.clone();
        // 闭包是 move 且会被周期反复调用，故在这里 clone 一份，进 async 块前再 clone，
        // 否则外层 state 会被移走（E0382）/ 闭包第二次调用时无值可用。
        let state_for_sample = state.clone();
        sched.register("metrics.sample", move || {
            let os = os.clone();
            let metrics = metrics.clone();
            let state_for_sample = state_for_sample.clone();
            async move {
                let snap = os.metrics().snapshot().await?;
                // 采集循环是**唯一**的采样者：把结果缓存起来供 HTTP 接口读。
                // 否则每个调 snapshot() 的请求都会重置 panel-os 的共享采样基准，
                // 既拿到抖动值、又截短下一次采样窗口（见 AppState::cached_snapshot）。
                let snap = Arc::new(snap);
                let (disk_total, disk_used) = panel_os::sum_local_disks(&snap.disks);
                state_for_sample.record_snapshot(snap.clone()).await;
                let mut g = metrics.lock().unwrap_or_else(|e| e.into_inner());
                g.record(panel_db::ring::Sample {
                    ts: snap.ts_unix,
                    cpu_pct: snap.cpu.total_pct,
                    mem_used_kib: snap.mem.used_kib,
                    mem_total_kib: snap.mem.total_kib,
                    swap_used_kib: snap.mem.swap_used_kib,
                    // 与 /system/overview 共用 panel_os::sum_local_disks：按 device 去重，
                    // 排除 bind mount 重复计数与内存/网络盘。两处各写一遍求和必漂移。
                    // 网络速率排除回环接口 lo。
                    disk_used_bytes: disk_used,
                    disk_total_bytes: disk_total,
                    // SystemSnapshot 字段是 nets（复数）；NetSample 速率字段是 rx/tx_rate_bps
                    net_in_bps: snap.nets.iter().filter(|n| n.iface != "lo").map(|n| n.rx_rate_bps).sum(),
                    net_out_bps: snap.nets.iter().filter(|n| n.iface != "lo").map(|n| n.tx_rate_bps).sum(),
                    load1: snap.cpu.load1,
                });
                Ok(())
            }
        }).await;
    }

    // ── 分片上传残包清理（P2-1）：1h 一次，让闲置面板也能回收 ──
    {
        let state = state.clone();
        sched.register("uploads.sweep", move || {
            let state = state.clone();
            async move {
                panel_api::routes::multipart::sweep_expired(&state).await;
                Ok(())
            }
        }).await;
    }

    // ── 会话过期回收（P1-9）：sessions 内存 map 与 sessions 表此前单调增长——
    // `SessionCache::sweep()` 已实现却从未被调用。挂上唯一消费者：每 5 分钟清理
    // 一次过期会话（按 expires_at 判，与登录/访问续期口径一致）。
    {
        let state = state.clone();
        sched.register("session.sweep", move || {
            let state = state.clone();
            async move {
                // sweep 同步、内部自行向 DB 派发清理；返回清理条数仅用于日志
                let n = state.sessions.sweep();
                if n > 0 {
                    tracing::info!("会话过期回收：清理 {n} 个过期会话");
                }
                Ok(())
            }
        }).await;
    }

    // ── 1m 聚合：nano 档位是 no-op（不落盘）──
    {
        let writer = writer.clone();
        let metrics = metrics.clone();
        sched.register("metrics.aggregate_1m", move || {
            let writer = writer.clone();
            let metrics = metrics.clone();
            async move {
                let n = match tier { Tier::Nano => 12, _ => 60 };
                let agg = {
                    let g = metrics.lock().unwrap_or_else(|e| e.into_inner());
                    g.ring().aggregate(n)
                };
                let Some(a) = agg else { return Ok(()) };
                writer.exec(move |conn| {
                    conn.execute(
                        "INSERT OR REPLACE INTO metrics_1m
                         (ts, cpu_pct, mem_used_kib, mem_total_kib, swap_used_kib,
                          disk_used_bytes, disk_total_bytes, net_in_bps, net_out_bps, load1)
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                        rusqlite::params![
                            a.ts - (a.ts % 60), a.cpu_pct, a.mem_used_kib, a.mem_total_kib,
                            a.swap_used_kib, a.disk_used_bytes, a.disk_total_bytes,
                            a.net_in_bps, a.net_out_bps, a.load1,
                        ],
                    ).map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
                    Ok(panel_db::WriteAck { rows_changed: 1 })
                }).await?;
                Ok(())
            }
        }).await;
    }

    // ── 1h rollup：聚合后再清理过期指标 ──
    {
        let writer = writer.clone();
        sched.register("metrics.rollup_1h", move || {
            let writer = writer.clone();
            async move {
                writer.exec(|conn| {
                    let mut st = conn.prepare(
                        "INSERT OR REPLACE INTO metrics_1h
                         (ts, cpu_pct, mem_used_kib, mem_total_kib, swap_used_kib,
                          disk_used_bytes, disk_total_bytes, net_in_bps, net_out_bps, load1)
                         SELECT ts - (ts % 3600), AVG(cpu_pct), MAX(mem_used_kib), MAX(mem_total_kib),
                                MAX(swap_used_kib), MAX(disk_used_bytes), MAX(disk_total_bytes),
                                MAX(net_in_bps), MAX(net_out_bps), AVG(load1)
                         FROM metrics_1m WHERE ts < ?1 GROUP BY ts - (ts % 3600)",
                    ).map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
                    let cutoff = now_unix() - 86_400;
                    let n = st.execute(rusqlite::params![cutoff])
                        .map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
                    Ok(panel_db::WriteAck { rows_changed: n })
                }).await?;
                Ok(())
            }
        }).await;
    }

    // ── 清理：指标 + 审计 + 任务记录 + 通知 ──
    {
        let writer = writer.clone();
        let retention = cfg.audit.retention_days;
        let max_rows = cfg.audit.max_rows;
        sched.register("db.cleanup", move || {
            let writer = writer.clone();
            async move {
                writer.exec(move |conn| {
                    // 指标：7 天 1m + 90 天 1h（均 ≤5 万行，一次性删除最快）
                    panel_db::cleanup::prune_metrics(conn, panel_db::aggregator::Retention::default())?;
                    // 审计：默认 90 天 + 5 万行上限（实测 180 天 = 4.12MB）
                    panel_db::cleanup::prune_audit(conn, retention, max_rows)?;
                    // 修剪后收敛哈希链锚点（035）：若修剪把链尾那条也扫掉，锚点会
                    // 悬空、verify 会把正常清理误报成"尾部被截断"。紧跟在 prune
                    // 之后、同一事务内，避免中间态被并发的校验读到。
                    panel_db::cleanup::rebase_audit_anchor(conn)?;
                    panel_db::cleanup::prune_task_runs(conn, retention)?;
                    // 通知此前是唯一没有 prune 的业务表（只增不减：WAF 告警 /
                    // 任务完成 / 备份结果都会写一行）。保留期与审计同口径。
                    panel_db::cleanup::prune_notifications(conn, retention, max_rows)?;
                    Ok(panel_db::WriteAck { rows_changed: 0 })
                }).await?;
                // 清理后回收 WAL（实测：无界时 5 万行即 7.71MB）
                writer.exec(|conn| {
                    panel_db::cleanup::checkpoint_truncate(conn)?;
                    Ok(panel_db::WriteAck { rows_changed: 0 })
                }).await?;
                Ok(())
            }
        }).await;
    }

    // ── 每日备份（nano 档位未注册该任务）──
    if cfg.db.daily_backup && !matches!(tier, Tier::Nano) {
        let backup_dir = layout.backup_dir();
        let db_path = layout.sqlite_path();
        // 保留份数必须在**注册时**取出：闭包里再读 cfg 会活不过 'static。
        // 这个值是真消费者——写完后立刻按它裁剪，否则 `panel-*.db` 只增不减，
        // 一年堆 365 份把磁盘慢慢吃满（且此前页面完全看不到这些文件）。
        let keep = cfg.db.backup_keep;
        sched.register("db.backup", move || {
            let backup_dir = backup_dir.clone();
            let db_path = db_path.clone();
            async move {
                std::fs::create_dir_all(&backup_dir).ok();
                let ts = now_unix();
                let dest = backup_dir.join(format!("panel-{ts}.db"));
                // 独立连接备份：写者把 op 包在事务里，事务内不能 VACUUM INTO。
                // VACUUM INTO 是同步阻塞调用（实测占死 2~3 个 worker 线程数秒），
                // 用 spawn_blocking 丢到阻塞线程池，避免卡住 tokio 的异步 worker
                // 导致同进程内其它周期任务一起停摆（P1-11）。
                let db_path_bk = db_path.clone();
                let dest_bk = dest.clone();
                let bak = tokio::task::spawn_blocking(move || panel_db::backup_file(&db_path_bk, &dest_bk))
                    .await
                    .map_err(|e| panel_core::PanelError::Internal(format!("每日备份线程崩溃（join 失败）: {e}")))?;
                bak.map_err(|e| panel_core::PanelError::Internal(format!("每日备份失败: {e}")))?;
                let pruned = panel_api::routes::backups::prune_daily_db(&backup_dir, keep);
                if !pruned.is_empty() {
                    tracing::info!("每日备份已裁剪 {} 份旧文件（保留 {keep}）", pruned.len());
                }
                Ok(())
            }
        }).await;
    }

    // ── 证书自动续期扫描 ──
    // 扫描 ssl_certs 中「30 天内到期 + auto_renew=1 + source=acme」的证书，
    // 逐个提交 AcmeTask{Renew}。能力位缺失（certbot 不在）时内部自行跳过返回 0。
    {
        let state = state.clone();
        sched.register("cert.renew_check", move || {
            let state = state.clone();
            async move {
                match panel_api::routes::sites::auto_renew_sweep(state).await {
                    Ok(n) => {
                        if n > 0 {
                            tracing::info!("证书自动续期扫描：已入队 {n} 张到期证书");
                        }
                        Ok(())
                    }
                    Err(e) => {
                        tracing::warn!("证书自动续期扫描失败: {e}");
                        Err(e)
                    }
                }
            }
        }).await;
    }

    // ── 备份计划的 cron 扫描（每分钟）──
    //
    // `backup_jobs.cron_expr` / `enabled` 此前**只存不读**：页面上配了"每天 3 点"，
    // 实际永远只有手动执行（典型「配置项假控制」）。这里挂上唯一消费者——
    // 定时表在 `panel-task::builtin_schedules`，注册在这里，两处名字必须一致。
    {
        let state = state.clone();
        sched.register("backup.sweep", move || {
            let state = state.clone();
            async move {
                match panel_api::routes::backups::sweep_due(&state).await {
                    Ok(0) => Ok(()),
                    Ok(n) => {
                        tracing::info!("定时备份：本轮提交 {n} 个计划");
                        Ok(())
                    }
                    Err(e) => {
                        tracing::warn!("定时备份扫描失败: {e}");
                        // **不再吞掉**：返回 Err 才能进调度器的统一告警（G8）。
                        // 此前这里 `Ok(())` 让「每分钟扫描一直失败」完全静默——
                        // 页面上的定时备份永远不触发，却没有任何信号，只有翻
                        // journald 才看得到一行 warn。
                        Err(e)
                    }
                }
            }
        }).await;
    }

    // ── 拦截事件采集（027）：读开日志站点的 access log 增量，落 403/405/429 事件 ──
    {
        let state = state.clone();
        sched.register("waf.collect", move || {
            let state = state.clone();
            async move {
                match panel_api::routes::waf_events::collect_block_events(&state).await {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        tracing::warn!("拦截事件采集失败: {e}");
                        Err(e)
                    }
                }
            }
        }).await;
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{header, Request, Response, StatusCode},
        response::IntoResponse,
        routing::get,
        Router,
    };
    use tower::ServiceExt;

    async fn html() -> Response<Body> {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<!DOCTYPE html>\n<html lang=\"zh-CN\"><body>hi</body></html>",
        )
            .into_response()
    }

    /// 真跑一次带 `Accept-Encoding: gzip` 的 HTML 请求，回 (是否真压缩, CSP 是否带 nonce)。
    /// 必须确认「真压缩」——否则请求没触发压缩，CSP 带 nonce 也只是假绿。
    async fn probe(app: Router) -> (bool, bool) {
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let gz = res.headers().get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()).unwrap_or("") == "gzip";
        let csp = res.headers().get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        (gz, csp.contains("'nonce-"))
    }

    /// 生产链顺序：security_headers 先加 = 响应阶段更内层，先注入明文 HTML 再压缩。
    /// 真浏览器一律带 Accept-Encoding: gzip；顺序反了 security_headers 读到 gzip
    /// 字节，UTF-8 解析失败⇒静默不下发 nonce⇒xterm 动态样式被 CSP 全拦
    /// （终端没光标、命令没颜色）。curl 默认不压缩，恰好掩盖这个 bug。
    #[tokio::test]
    async fn nonce_survives_gzip_when_security_headers_runs_inside_compression() {
        let app = Router::new()
            .route("/", get(html))
            .layer(axum::middleware::from_fn(panel_api::middleware::security_headers))
            .layer(panel_api::compress::layer());
        let (gz, has_nonce) = probe(app).await;
        assert!(gz, "请求必须真被 gzip 压缩，否则本测试衡量的不是目标场景");
        assert!(has_nonce, "gzip 响应下 CSP 必须带 nonce，否则浏览器里终端样式全丢");
    }

    /// 负向对照：把两层顺序反过来，上面那条断言必须转红——否则守卫本身是恒绿的。
    #[tokio::test]
    async fn reversed_order_loses_nonce_under_gzip() {
        let app = Router::new()
            .route("/", get(html))
            .layer(panel_api::compress::layer())
            .layer(axum::middleware::from_fn(panel_api::middleware::security_headers));
        let (gz, has_nonce) = probe(app).await;
        assert!(gz, "负向对照也必须真的压缩");
        assert!(!has_nonce, "反序时 CSP 应无 nonce；若仍有，说明负向对照失真");
    }
}

