//! 可执行入口：`panel {init|doctor|migrate|serve|backup|passwd|systemd-unit|vacuum}`

mod bootstrap;
mod cmd;
mod config;
mod doctor;
mod embed;
/// 升级前一致快照：老库回滚的唯一锚点（项目无 down migration）。
mod migrate_snapshot;
/// 公网 IP 的独立状态文件：与 git 跟踪的 config.toml 解耦，避免真实出口 IP 入库。
mod public_ip_state;
mod metrics_token_state;
/// 面板自身 TLS（[server].tls）：只包装传输层，HTTP 仍走同一份 Router。
mod tls_serve;
mod upgrade;
mod cli;

use clap::{CommandFactory, Parser};
use config::Config;
use panel_core::{crypto::MasterKey, PanelError, Result, Tier};
use cli::{
    AlertAction, BackupAction, CertAction, Cmd, ConfigAction, ConfigSet, FirewallAction,
    KeyAction, MfaAction, OpsAction, ProcAction, ResourceAction, ServiceAction, SiteAction,
    TaskAction,
};
pub use cli::Cli;
// PathLayout 是 trait：只有引入作用域后，LinuxPathLayout 才能调用 data_dir()/log_dir()/
// sqlite_path()/backup_dir() 等方法（否则会被误认为访问私有字段而报 E0599）。
use panel_os::PathLayout;
use std::{
    io::{IsTerminal, Write},
    path::PathBuf,
    sync::Arc,
};

/// 加载主密钥：优先读已有 `master.key`（0600）；不存在则生成。
/// 任意一步失败都返回 `None`（密钥加密存储降级关闭，绝不明文存秘密）。
/// 只接受面板库产物：`.db` / `.db.enc`。
///
/// `.tar.gz` 也能通过 `verify_artifact`（它是合法的站点归档），但把它盖到
/// `panel.db` 上只会得到一个打不开的库——所以必须在扩展名这一层先挡掉。
fn is_db_artifact_name(name: &str) -> bool {
    name.trim_end_matches(".enc").ends_with(".db")
}

/// 原子替换数据库：先写同目录临时文件再 `rename`，并清掉属于**旧库**的 -wal/-shm。
///
/// 为什么必须删 WAL/SHM：它们记录的是被替换掉那个库的事务帧。留着会让 SQLite
/// 把旧帧回放到新库上——库能打开但数据错乱，比打不开更难查。
fn atomic_replace_db(plain: &std::path::Path, db: &std::path::Path) -> Result<()> {
    let tmp = db.with_extension("db.restore-tmp");
    std::fs::copy(plain, &tmp)
        .map_err(|e| PanelError::Io(format!("写入临时库失败: {e}")))?;
    std::fs::rename(&tmp, db)
        .map_err(|e| PanelError::Io(format!("替换数据库失败: {e}")))?;
    for suffix in ["-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{suffix}", db.display()));
        if p.exists() {
            let _ = std::fs::remove_file(&p);
        }
    }
    Ok(())
}

/// 把一次性引导令牌明文落盘（权限 0600、进程用户即属主）。
///
/// 目的：让管理员错过终端输出时仍能在**服务器本地**取回码（root-only 文件）。
/// Web 侧刻意没有读取通道：首启页只接受手工输入，不能从浏览器读这个文件。
/// 与内存守卫不同，这是磁盘上的明文，故权限必须 0600；面板以 root 运行、进程用户即
/// 文件属主，同机非 root 进程读不到。文件在 bootstrap 成功后由注册端点删除。
fn write_bootstrap_token_file(path: &std::path::Path, tok: &str) -> std::io::Result<()> {
    std::fs::write(path, tok)?;
    // 权限收紧走 `panel_os::fs::set_mode`，平台条件编译只允许出现在 OS 抽象层内
    // （CI 门禁 [4]），CLI 层出现即绑死平台。
    // set_mode 内部已按 unix / 非 unix 分流（后者为 no-op），失败不致命——
    // 文件内容已写入，权限收紧失败最多是"比预期宽松"，不应让 serve 起不来。
    if let Err(e) = panel_os::fs::set_mode(path, 0o600) {
        eprintln!("[panel] ⚠ 引导令牌文件权限收紧失败（内容已写入）：{e}");
    }
    Ok(())
}

fn load_master_key(data_dir: &std::path::Path) -> Option<MasterKey> {
    let p = bootstrap::master_key_path(data_dir);
    let bytes = if p.exists() {
        match std::fs::read(&p) {
            Ok(b) => b,
            Err(e) => { tracing::warn!("读取主密钥失败: {e}"); return None; }
        }
    } else {
        match bootstrap::ensure_master_key(data_dir) {
            Ok(b) => b,
            Err(e) => { tracing::warn!("生成主密钥失败: {e}"); return None; }
        }
    };
    match MasterKey::from_bytes(&bytes) {
        Ok(k) => Some(k),
        Err(e) => { tracing::warn!("主密钥长度非法: {e}"); None }
    }
}

/// 只在主密钥**已存在**时读取；不存在返回 `None`，**绝不生成**。
///
/// 恢复 / 校验 / 取远端产物这类"读既有数据"的路径必须用这个，不能用
/// [`load_master_key`]：后者在文件缺失时会顺手生成一把新钥匙，于是「密钥丢了」
/// 被伪装成「密钥不对」（报的是 `aes-gcm decrypt` 失败，看起来像产物损坏）。
/// 更糟的是**明文产物**会恢复成功，而库里所有密文从此永久打不开——现场一切正常，
/// 直到某天要读 SSL 私钥。丢密钥必须是一次显式失败，不是一次静默自愈。
fn load_existing_master_key(data_dir: &std::path::Path) -> Option<MasterKey> {
    let p = bootstrap::master_key_path(data_dir);
    if !p.is_file() {
        return None;
    }
    match std::fs::read(&p) {
        Ok(b) => match MasterKey::from_bytes(&b) {
            Ok(k) => Some(k),
            Err(e) => { tracing::warn!("主密钥长度非法: {e}"); None }
        },
        Err(e) => { tracing::warn!("读取主密钥失败: {e}"); None }
    }
}
fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("panel: {e}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    init_tracing();
    let os: Arc<dyn panel_os::OsAdapter> = panel_os::default_adapter();

    // 裸跑（无子命令）：
    //  - TTY：进入交互式配置菜单（panel / forkpanel / fp 三入口等价）
    //  - 非 TTY（脚本 / 管道）：打印帮助并以非零退出，等价于 clap 缺子命令
    if cli.cmd.is_none() {
        if std::io::stdin().is_terminal() {
            return run_menu(&cli, &os);
        }
        let _ = Cli::command().print_help();
        println!();
        return Err(PanelError::Validation {
            field: "command",
            reason: "缺少子命令：脚本环境请显式指定子命令（如 `panel config status`），交互终端直接运行 `panel` 即进入配置菜单".into(),
        });
    }
    let cmd = cli.cmd.clone().unwrap();
    match cmd {
        // init / doctor 是一对：`init` 建出来的目录、主密钥、配置、库、owner，
        // 正是 `doctor` 逐项体检的对象。两者路径推导必须同源，放同一文件才守得住。
        Cmd::Init { force, ref owner, ref owner_pass } =>
            cmd::init::init(&cli, os, force, owner, owner_pass),

        Cmd::Doctor => cmd::init::doctor(&cli, os),

        Cmd::Migrate => cmd::db::migrate(&cli, os.clone()),

        // 启动流程整体搬进 `cmd/serve.rs`：它原本占掉本函数 187 行，
        // 让子命令分派表彻底看不清。`os` 按值移交——serve 会用配置里的
        // `[paths]` 覆盖重建适配器，原先那个只在读到配置前用于定位配置文件。
        Cmd::Serve => cmd::serve::run(&cli, os),

        Cmd::Backup { ref out, no_encrypt } =>
            cmd::db::backup(&cli, os.clone(), out.as_deref(), !no_encrypt),

        Cmd::Vacuum => cmd::db::vacuum(&cli, os.clone()),

        Cmd::Passwd { ref user, ref pass } => cmd::security::passwd(&cli, os.clone(), user, pass),

        // 紧急停用 MFA：手机丢失 + 恢复码未留存的逃生通道。
        // 三道闸门（存在性 / --yes / 服务停止）在 cmd::security::mfa_disable 内。
        Cmd::Mfa { action } => match action {
            MfaAction::Disable { ref user, yes, force } =>
                cmd::security::mfa_disable(&cli, os.clone(), user, yes, force),
        },

        Cmd::SystemdUnit { install } => cmd::system::systemd_unit(&cli, os.clone(), install),

        Cmd::VerifyBackup { ref path } => cmd::db::verify(&cli, os.clone(), path),

        // 面板自身库的五条运维命令搬进 `cmd/db.rs`（同域：都动同一份 panel.db）。
        Cmd::RestoreDb { ref path, remote, ref artifact, force } => cmd::db::restore(
            &cli, os.clone(), path.as_deref(), remote, artifact.as_deref(), force),

        // 主密钥这一组与 `db` 分开：动的是"唯一能解开全库密文"的钥匙，
        // 出错的后果不是"某个功能坏了"，而是"全部密文永久打不开"。
        Cmd::Key { action } => match action {
            KeyAction::Show => cmd::key::show(&cli, os),
            KeyAction::Export { ref out } => cmd::key::export(&cli, os, out),
            KeyAction::Check { ref path } => cmd::key::check(&cli, os, path),
            KeyAction::Rotate { force, yes } => cmd::key::rotate(&cli, os, force, yes),
        },

        // 告警通道是「配了但从不验证」的重灾区：status 回答"会不会发"，
        // test 把"配了"变成"通了"。
        Cmd::Alert { action } => match action {
            AlertAction::Status => cmd::alert::status(&cli, os),
            AlertAction::Test => cmd::alert::test(&cli, os),
        },

        // 运维排障（只看不动）：日志 / 审计 / 进程 Top / 系统指标。
        // audit 当前未实装（panel-db 未暴露审计查询），调用会明确报错退出。
        Cmd::Ops { action } => match action {
            OpsAction::Log { ref source, n, ref grep, ref level } =>
                cmd::ops::log(&cli, os.clone(), source, n, grep.as_deref(), level.as_deref()),
            OpsAction::Audit { ref since, ref user, limit } =>
                cmd::ops::audit(&cli, os.clone(), Some(since), user.as_deref(), limit),
            OpsAction::Proc { action } => match action {
                ProcAction::Top { n, mem, pid } => {
                    let sort = if pid { panel_os::ProcessSort::Pid }
                        else if mem { panel_os::ProcessSort::Memory }
                        else { panel_os::ProcessSort::Cpu };
                    cmd::ops::proc_top(&cli, os.clone(), n, sort)
                }
            },
            OpsAction::Monitor => cmd::ops::monitor(&cli, os.clone()),
        },

        // 资源管理（改某类资源的状态）：站点 / 服务 / 证书 / 计划任务 / 防火墙 / 备份。
        // service list/restart、task list、backup list 已实装；
        // site / cert / firewall / task run 当前未实装，调用会明确报错退出。
        Cmd::Resource { action } => match action {
            ResourceAction::Site { action } => match action {
                SiteAction::List => cmd::resource::site_list(&cli, os.clone()),
                SiteAction::Up { ref name } => cmd::resource::site_action(&cli, os.clone(), "up", name),
                SiteAction::Down { ref name } => cmd::resource::site_action(&cli, os.clone(), "down", name),
                SiteAction::Reload { ref name } => cmd::resource::site_action(&cli, os.clone(), "reload", name),
            },
            ResourceAction::Service { action } => match action {
                ServiceAction::List { ref filter, ref state } => {
                    let st = match state.as_deref() {
                        Some("active") => Some(panel_os::ServiceState::Active),
                        Some("inactive") => Some(panel_os::ServiceState::Inactive),
                        Some("failed") => Some(panel_os::ServiceState::Failed),
                        Some("activating") => Some(panel_os::ServiceState::Activating),
                        Some("deactivating") => Some(panel_os::ServiceState::Deactivating),
                        _ => None,
                    };
                    cmd::resource::service_list(&cli, os.clone(), filter.as_deref(), st)
                }
                ServiceAction::Restart { ref unit } =>
                    cmd::resource::service_restart(&cli, os.clone(), unit),
            },
            ResourceAction::Cert { action } => match action {
                CertAction::List => cmd::resource::cert_list(&cli, os.clone()),
                CertAction::Renew { ref id } => cmd::resource::cert_renew(&cli, os.clone(), id),
            },
            ResourceAction::Task { action } => match action {
                TaskAction::List => cmd::resource::task_list(&cli, os.clone()),
                TaskAction::Run { ref id } => cmd::resource::task_run(&cli, os.clone(), id),
            },
            ResourceAction::Firewall { action } => match action {
                FirewallAction::List => cmd::resource::firewall_list(&cli, os.clone()),
                FirewallAction::Add { ref ip, ref ttl, allow } =>
                    cmd::resource::firewall_add(&cli, os.clone(), ip, *ttl, allow),
            },
            ResourceAction::Backup { action } => match action {
                BackupAction::List { last } =>
                    cmd::resource::backup_list(&cli, os.clone(), last),
            },
        },

        Cmd::Healthcheck { install, uninstall } =>
            cmd::system::healthcheck(&cli, os.clone(), install, uninstall),

        Cmd::Capabilities { json } => cmd::system::capabilities(os.clone(), json),

        Cmd::Uninstall => cmd::system::uninstall(os.clone()),

        Cmd::Upgrade { check, dry_run, ref version, ref base_url, ref pubkey_file } =>
            cmd::system::upgrade(&cli, os.clone(), check, dry_run, version, base_url, pubkey_file),

        Cmd::Expose { public, port, yes, domain, allow, self_signed, fullchain, key,
                      no_firewall, uninstall, acme, email, no_tls } =>
            cmd::security::expose(&cli, &os, cmd::security::ExposeOpts {
                public, port, yes, domain, allow, self_signed, fullchain, key,
                no_firewall, uninstall, acme, email, no_tls,
            }),

        Cmd::Config { action } => run_config(&cli, &os, action),
        Cmd::Menu => run_menu(&cli, &os),
    }
}


use panel_core::now_unix;
/// 交互式（或经 `--owner`/`--owner-pass` 非交互）创建首个 owner 账号。
///
/// 设计取舍：原方案是 `init` 打印一次性引导令牌、登录页用令牌建 owner，
/// 但后端消费令牌的接口与前端令牌 UI 均未实现（M0/M5 未完工），导致首个账号
/// 无从创建、面板无法登录。此处改为 `init` 阶段直接落库 owner，本地可立即登录，
/// 且同样要求有终端/CLI 权限（同机任意本地进程拿不到你的口令），安全等效。
fn create_owner(
    conn: &mut rusqlite::Connection,
    tier: Tier,
    owner: Option<String>,
    owner_pass: Option<String>,
) -> Result<()> {
    let interactive = std::io::stdin().is_terminal();

    // 用户名：命令行 > 交互提示（默认 admin）> 非交互报错
    let username = match owner {
        Some(u) => u.trim().to_string(),
        None => {
            if !interactive {
                return Err(PanelError::Validation {
                    field: "owner",
                    reason: "非交互环境请提供 --owner".into(),
                });
            }
            print!("请输入 owner 用户名（默认 admin）：");
            let _ = std::io::stdout().flush();
            let mut s = String::new();
            std::io::stdin().read_line(&mut s).map_err(|e| PanelError::Internal(format!("读用户名: {e}")))?;
            let s = s.trim().to_string();
            if s.is_empty() { "admin".to_string() } else { s }
        }
    };
    if username.is_empty() || username.len() > 64 {
        return Err(PanelError::Validation {
            field: "username",
            reason: "用户名长度需在 1..=64".into(),
        });
    }

    // 口令：命令行 > 交互关回显
    let password = match owner_pass {
        Some(p) => p,
        None => {
            if !interactive {
                return Err(PanelError::Validation {
                    field: "owner-pass",
                    reason: "非交互环境请提供 --owner-pass".into(),
                });
            }
            bootstrap::read_password("请输入 owner 口令（≥10 位，含两类字符，不能包含常见弱口令片段）：")?
        }
    };
    panel_api::auth::check_password_policy(&password)?;

    let hash = panel_api::auth::hash_password(&password, &panel_api::auth::HashParams::for_tier(tier))?;
    let now = now_unix();
    conn.execute(
        "INSERT INTO users(username, pwd_hash, role, allowed_roots, created_at)
         VALUES (?1, ?2, 'owner', '[]', ?3)",
        rusqlite::params![username, hash, now],
    ).map_err(|e| PanelError::Database(e.to_string()))?;

    println!("owner 账号已创建：{username}");
    Ok(())
}

fn load_cfg(cli: &Cli, layout: &dyn panel_os::PathLayout) -> Result<Config> {
    let p = cli.config.clone().unwrap_or_else(|| layout.config_dir().join("config.toml"));
    let mut c = Config::load(&p)?;
    // CLI --tier 覆盖配置文件（不穿透所有函数，集中在入口处理一次）
    if let Some(t) = &cli.tier { c.tier = t.clone(); }
    Ok(c)
}

/// 升级专用：默认配置文件**缺失时回退到平台默认布局**，而不是拒绝执行。
///
/// `panel upgrade` 只需要 `<data_dir>/tmp` 放临时包，配置不是它的硬前置；
/// 本机 `/etc/forkpanel` 是 0750 root-only，普通用户执行时 `Config::load` 会
/// 报权限错误，用默认布局即可继续（真升级随后由 root 门给出 sudo 引导）。
/// 其余错误（权限 / TOML 写坏 / 显式 `--config` 指向的文件不存在）一律如实抛出，
/// 绝不静默降级——否则「配置配错了」会被伪装成「升级成功」。
fn load_cfg_for_upgrade(cli: &Cli, layout: &dyn panel_os::PathLayout) -> Result<Config> {
    let p = cli.config.clone().unwrap_or_else(|| layout.config_dir().join("config.toml"));
    let mut c = Config::load_for_upgrade(&p, cli.config.is_some())?;
    // CLI --tier 覆盖配置文件（与 load_cfg 同口径）
    if let Some(t) = &cli.tier { c.tier = t.clone(); }
    Ok(c)
}

/// 用配置文件中的覆盖值构造路径布局。
/// 关键：覆盖之后仍然只通过 `PathLayout` 访问，业务层不出现路径字面量。
///
/// 返回 `Arc<dyn PathLayout>` 而**不是** `LinuxPathLayout`：后者会让 CLI 绑死具体
/// 实现（业务层其余部分早已只认 trait）。持有具体类型时，布局的构造点就多了一处，
/// 与适配器内部的布局静默分叉，且编译期毫无提示。
///
/// 构造必须经 `panel_os::layout_with_overrides()`：`adapter_with()` 内部用的是
/// **同一个工厂**，从而保证"适配器持有的布局"与"CLI 建目录/打印的布局"永远同源。
/// 此前两处各建一份 `LinuxPathLayout`、靠参数巧合保持一致，任一处改动都会静默分叉。
///
/// `_os` 参数保留但不用：布局不依赖运行时探测（纯配置 + 平台默认值）。
/// 若将来需要探测（如挂载点），在工厂内部实现，**不要**在这里加分支
/// ——否则平台知识又漏回 CLI 层（CI 门禁 [4] 会拦）。
fn build_layout(_os: &Arc<dyn panel_os::OsAdapter>, cfg: Option<&Config>) -> Arc<dyn panel_os::PathLayout> {
    let ov = match cfg {
        None => panel_os::PathOverrides::none(),
        Some(c) => panel_os::PathOverrides {
            config_dir: c.paths.config.clone(),
            site_root: c.paths.site_root.clone(),
            data_dir: c.paths.data.clone(),
            log_dir: c.paths.log.clone(),
        },
    };
    panel_os::layout_with_overrides(&ov)
}

/// 档位探测：宿主规模**必须**来自 OsAdapter，CLI 不得自行读 procfs。
///
/// 内存取 `host_profile().0`；CPU **必须**取 `online_cpu_count()`（宿主在线核数），
/// 不能取 `host_profile().1`——后者尊重 cgroup CPUQuota，panel.service 的
/// `CPUQuota=20%` 会把 2 核机器报成 1 核，`Tier::detect` 的 `cpus<=1` 随即把整台
/// 16G/2 核机器判成 nano，连带关掉历史落盘、把采样降到 5s。档位描述的是宿主规模，
/// 不是"面板进程分到多少 CPU"，两个口径不能混用（负载分母同理，见 AppState）。
fn detect_tier(os: &dyn panel_os::OsAdapter, cfg: &Config) -> Tier {
    let (mem_mb, _) = os.host_profile();
    cfg.tier(mem_mb, os.online_cpu_count())
}

/// 该监听地址是否**非回环**（即暴露到本机之外）。
///
/// 抽成纯函数是为了让"该不该警告"可断言——直接写在启动流程里就成了不可测的副作用，
/// 而这类"看起来有防护其实没触发"的检查正是最容易静默失效的地方。
fn is_non_loopback_bind(addr: &std::net::SocketAddr) -> bool {
    !addr.ip().is_loopback()
}

/// 非回环监听的启动横幅。
///
/// 为什么必须说：面板**以 root 运行**。默认绑回环；`panel expose --public` 会显式
/// 改绑 0.0.0.0（公网 IP+端口），此时必须让运维一眼看到暴露面与传输是否加密。
/// 判定只用传入的 `tls`（serve 从 `[server].tls` 推导）——与 Cookie Secure 共用
/// 同一事实，避免"界面说有 HTTPS、cookie 却没 Secure"。**刻意不读环境变量**：
/// nginx 反代场景的 PANEL_TLS 由 systemd 注入，这里只关心面板自身是否 TLS。
fn warn_if_exposed(addr: &std::net::SocketAddr, tls: bool) {
    if !is_non_loopback_bind(addr) {
        return;
    }
    eprintln!("════════════════════════════════════════════════════════");
    eprintln!("[panel] ⚠ [security] 监听非回环地址 {addr}");
    if tls {
        eprintln!("  面板以 root 运行，当前已启用 TLS（若为自签证书，浏览器会提示不受信任）。");
        eprintln!("  公网可达不等于可信：仍建议限制来源 IP，并使用强口令 + 双步验证。");
    } else {
        eprintln!("  面板以 root 运行，且本次未启用 TLS：此处监听是明文 HTTP。");
        eprintln!("  若这台机器能被局域网/公网访问，口令与 Cookie 会明文过网。");
        eprintln!("  · 只想本机访问：把 [server] localhost_only 设为 true（它会强制覆盖 bind）；");
        eprintln!("  · 需要加密：sudo panel expose --public --self-signed（自签 IP 证书）；");
        eprintln!("  · 有域名：sudo panel expose -d <域名> -a <出口IP>/32 --acme --email <邮箱>（自动申请可信证书，推荐）；");
        eprintln!("  · 域名但暂不加 --acme：sudo panel expose -d <域名> -a <出口IP>/32（默认自签证书）；");
    }
    eprintln!("  · 应急后门始终可用：ssh -L {}:127.0.0.1:{} <user>@<server>", addr.port(), addr.port());
    eprintln!("════════════════════════════════════════════════════════");
}

/// 域名校验：**规则在 `panel_core::expose`（唯一事实源）**，此处只做转发。
///
/// 为什么不就地实现：面板内的 Web 向导（`POST /api/v1/system/expose/apply`）要用
/// 同一套规则，两处各写一份迟早漂移出一个放行、另一个拒绝。保留本函数名是为了
/// 不动既有 `expose_tests` 的断言面（它们按名调这里，等于顺带钉住"仍走共享层"）。
fn validate_expose_domain(d: &str) -> std::result::Result<(), String> {
    panel_core::expose::validate_domain(d)
}

/// CIDR 校验：同理由 `panel_core::expose::validate_cidr` 提供（掩码 0 被拒等 fail-closed
/// 语义都在那边，脚本侧另有同名校验做纵深防御）。
fn validate_expose_cidr(c: &str) -> std::result::Result<(), String> {
    panel_core::expose::validate_cidr(c)
}

/// 交互读取一行（去掉行尾换行）。仅在确认 `is_terminal()` 后调用。
fn prompt_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut s = String::new();
    std::io::stdin()
        .read_line(&mut s)
        .map_err(|e| PanelError::Internal(format!("读取输入失败：{e}")))?;
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

/// 菜单输入的三态：有效值 / 返回上级 / 退出整个命令行。
/// 空行一律退出（什么都不输、直接敲回车 = 退出）；EOF 也走同一态，
/// 否则 `read_line` 返回 Ok(0) + 空串会让菜单无限重显。
#[derive(Debug, PartialEq, Eq)]
enum MenuChoice {
    Value(String),
    Back,
    Exit,
}

/// 纯函数：把一行输入归类为三态。子菜单里 r/b/返回上级才是「返回上级」；
/// 主菜单没有上级，这些键同样按退出处理。判定抽出来才能做真行为测试。
fn classify_menu_choice(raw: &str, submenu: bool) -> MenuChoice {
    match raw.trim() {
        "" | "0" | "q" | "Q" => MenuChoice::Exit,
        "r" | "R" | "b" | "B" | "返回上级" if submenu => MenuChoice::Back,
        "r" | "R" | "b" | "B" | "返回上级" => MenuChoice::Exit,
        v => MenuChoice::Value(v.to_string()),
    }
}

fn read_menu_choice(prompt: &str, submenu: bool) -> Result<MenuChoice> {
    Ok(classify_menu_choice(&prompt_line(prompt)?, submenu))
}

/// 一次操作执行完的收尾：信息由各分支自己打印，这里统一给「返回上级 / 退出」
/// 两个选项。返回 false 表示回上层菜单，true 表示整个命令行退出。
fn after_action() -> Result<bool> {
    println!("\n· 操作已执行完毕。");
    println!("  r) 返回上级菜单");
    println!("  回车 / 0 / q) 退出命令行");
    match read_menu_choice("选择 [r/回车]：", true)? {
        MenuChoice::Back => Ok(false),
        _ => Ok(true),
    }
}

/// 卸载确认词：与 API confirm_token 同口径（trim 后精确相等）。
/// 卸载会移除二进制与 systemd 单元，必须显式确认，不能靠敲回车顺手触发。
fn is_uninstall_confirm(token: &str) -> bool {
    token.trim() == "确认卸载面板"
}

/// 菜单第 9 项：复用改网络配置时的同一套重启逻辑，不另起一份实现。
/// Deferred（无 systemd / 未 enable）如实说明，不谎报「已重启」。
fn do_restart_from_menu(cli: &Cli, os: &Arc<dyn panel_os::OsAdapter>) -> Result<()> {
    match restart_panel_service()? {
        RestartOutcome::Deferred => {
            println!("· 面板未在本次真正重启（原因见上），下一次启动生效。");
            Ok(())
        }
        RestartOutcome::Restarted => {
            let layout = build_layout(os, None);
            let cfg = load_cfg(cli, &layout)?;
            verify_panel_reachable(&cfg).map_err(|e| PanelError::Internal(format!(
                "面板已重启但无法连接：{e}"
            )))?;
            println!("· 已验证面板重启后可达。");
            Ok(())
        }
    }
}

/// 调用 `deploy/expose-public.sh`（路径经 `panel_os::paths` 抽象，业务层不硬编码）。
///
/// 薄壳：Rust 只负责收输入 + 同款校验 + 透传，绝不重写脚本的 fail-closed 逻辑
/// （绝不绑 0.0.0.0、防火墙白名单掩码 0 即 0.0.0.0/0 被拒）。脚本不存在时给明确提示，
/// 而不是让 `bash` 去 exec 一个不存在的路径（那会落到 127 + 难懂报错）。
fn invoke_expose(script_args: &[String]) -> Result<()> {
    let script = panel_os::paths::panel_expose_script_path();
    let script_s = script.to_str().ok_or_else(|| {
        PanelError::Internal(format!("expose 脚本路径非 UTF-8：{}", script.display()))
    })?;
    if !script.exists() {
        return Err(PanelError::Internal(format!(
            "找不到 expose 脚本 {}（是否漏装？重新跑 install.sh 或手动部署 deploy/expose-public.sh）",
            script.display(),
        )));
    }
    let mut argv: Vec<&str> = Vec::with_capacity(script_args.len() + 1);
    argv.push(script_s);
    for a in script_args {
        argv.push(a.as_str());
    }
    let out = panel_os::run_sync(panel_os::Bin::Bash, &argv)?;
    // 脚本约定：非零退出 = 失败（fail-closed）。把它的输出原样透传给用户。
    if out.code != Some(0) {
        return Err(PanelError::Internal(format!(
            "expose-public.sh 失败（退出码 {:?}）：\n{}{}",
            out.code, out.stdout, out.stderr,
        )));
    }
    // ⚠ 成功分支**同样**要回显脚本输出：脚本把「nginx -t 已通过但重载失败」
    //   「云厂商安全组脚本碰不到」「无 systemd，请自行重启面板」等警告写在 stderr
    //   上且**仍以 0 退出**。此前成功时一律丢弃，用户只看到"完成"而实际并未生效。
    //   与 Web 向导同口径：后者把脚本 stdout 原样回给前端展示（见 panel-api
    //   routes/expose.rs 的 apply/remove）。
    if !out.stdout.trim().is_empty() {
        println!("{}", out.stdout.trim_end());
    }
    if !out.stderr.trim().is_empty() {
        eprintln!("{}", out.stderr.trim_end());
    }
    Ok(())
}

/// 配置子命令：`panel config [status | set port N | set bind ADDR [--yes]]`。
fn run_config(
    cli: &Cli,
    os: &Arc<dyn panel_os::OsAdapter>,
    action: Option<ConfigAction>,
) -> Result<()> {
    match action {
        Some(ConfigAction::Set { target: ConfigSet::Port { port, yes } }) => do_set_port(cli, os, port, yes),
        Some(ConfigAction::Set { target: ConfigSet::Bind { addr, yes } }) => do_set_bind(cli, os, &addr, yes),
        Some(ConfigAction::Set { target: ConfigSet::MetricsToken }) => do_set_metrics_token(cli, os),
        None | Some(ConfigAction::Status) => show_panel_status(cli, os),
    }
}

/// 打印面板配置与运行状态（读取安装配置需要相应权限，普通用户读不到 0750 的配置目录）。
fn show_panel_status(cli: &Cli, os: &Arc<dyn panel_os::OsAdapter>) -> Result<()> {
    let layout0 = build_layout(os, None);
    let cfgp = cli.config.clone().unwrap_or_else(|| layout0.config_dir().join("config.toml"));
    println!("ForkPanel 状态");
    println!("  配置文件   {}", cfgp.display());
    if !cfgp.exists() {
        println!("  （配置文件不存在：面板可能尚未安装）");
    } else {
        let cfg = Config::load(&cfgp).map_err(|e| {
            PanelError::Validation { field: "config", reason: format!("读取配置失败：{e}") }
        })?;
        println!("  监听       {}:{}", cfg.server.bind, cfg.server.port);
        println!("  仅本机     {}  （true 时覆盖 bind）", cfg.server.localhost_only);
        println!(
            "  数据目录   {}",
            cfg.paths.data.clone().unwrap_or_else(|| layout0.data_dir()).display()
        );
    }
    // 服务状态（不依赖 root）。进程调用一律走 panel-os 的唯一出口
    // （ci/check-layering.sh 规则[1]：cmd.rs 之外不得直接 spawn）。
    let active = panel_os::run_sync(panel_os::Bin::Systemctl, &["is-active", "--quiet", "panel"])
        .map(|o| o.code == Some(0))
        .unwrap_or(false);
    println!("  服务       {}", if active { "active" } else { "inactive / 未安装" });
    // 版本：直接让 clap 渲染，不必再 spawn 自身二进制去问一次 `--version`
    let v = Cli::command().render_version();
    let v = v.trim();
    if !v.is_empty() {
        println!("  版本       {v}");
    }
    Ok(())
}

/// 配置快照前缀与保留份数：改端口/bind 前的唯一回滚锚点。
const CONFIG_SNAPSHOT_PREFIX: &str = "config.toml.panel.bak-";
const CONFIG_SNAPSHOT_KEEP: usize = 10;

/// 快照整份 config.toml 到同目录。快照内容含敏感配置，权限收紧到 0600；
/// 保留最近 10 份，避免反复改端口把目录塞满。
fn snapshot_config(path: &std::path::Path) -> Result<std::path::PathBuf> {
    let bytes = std::fs::read(path)
        .map_err(|e| PanelError::Internal(format!("快照配置读取失败: {e}")))?;
    let backup = path.with_file_name(format!("{CONFIG_SNAPSHOT_PREFIX}{}", panel_core::now_unix()));
    // 写原语必须拒绝 src == dst：临时名撞目标会边读边写，产物无限增长。
    if backup == path {
        return Err(PanelError::Internal("快照目标与源文件相同，拒绝".into()));
    }
    panel_os::fs::write_private(&backup, &bytes, 0o600)?;
    if let Some(dir) = backup.parent() {
        panel_os::fs::prune_keep_newest(dir, CONFIG_SNAPSHOT_PREFIX, CONFIG_SNAPSHOT_KEEP);
    }
    Ok(backup)
}

/// 从快照回滚配置：先写同目录临时文件、校验可解析、沿用原权限再 rename。
fn restore_config_from_snapshot(path: &std::path::Path, backup: &std::path::Path) -> Result<()> {
    if path == backup {
        return Err(PanelError::Internal("回滚源与目标相同，拒绝".into()));
    }
    let bytes = std::fs::read(backup)
        .map_err(|e| PanelError::Internal(format!("回滚快照读取失败: {e}")))?;
    let tmp = path.with_extension("toml.rollback-tmp");
    std::fs::write(&tmp, &bytes)
        .map_err(|e| PanelError::Internal(format!("回滚临时文件写入失败: {e}")))?;
    if let Ok(meta) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&tmp, meta.permissions());
    }
    Config::load(&tmp)?;
    std::fs::rename(&tmp, path)
        .map_err(|e| PanelError::Internal(format!("回滚替换配置失败: {e}")))?;
    Ok(())
}

/// 探测目标：localhost_only 时只认回环；通配 bind 也走回环；具体地址直连。
fn reachable_host(bind: &str, localhost_only: bool) -> String {
    if localhost_only {
        return "127.0.0.1".into();
    }
    match bind {
        "" | "0.0.0.0" | "::" | "*" => "127.0.0.1".into(),
        "::1" => "[::1]".into(),
        other => other.to_string(),
    }
}

/// 改后可达性验证：6 秒内连不上就算失败（触发回滚），避免"配置写了、服务没起来、
/// 自己被锁在外面"却以为成功。
fn verify_panel_reachable(cfg: &Config) -> Result<()> {
    use std::net::ToSocketAddrs;
    let addr = format!("{}:{}", reachable_host(&cfg.server.bind, cfg.server.localhost_only), cfg.server.port);
    let mut last = String::from("无可用地址");
    for _ in 0..20 {
        match addr.to_socket_addrs() {
            Ok(mut addrs) => {
                if let Some(sa) = addrs.next() {
                    match std::net::TcpStream::connect_timeout(&sa, std::time::Duration::from_millis(300)) {
                        Ok(_) => return Ok(()),
                        Err(e) => last = e.to_string(),
                    }
                }
            }
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Err(PanelError::Internal(format!("改后 6 秒内无法连接 {addr}（{last}）")))
}

/// 改配置后的统一收尾：重启 → 可达性验证 → 任一失败即回滚配置并重新加载。
/// 未检测到 systemd 单元时无法立即验证，如实说明"下次启动生效"而不是假成功。
fn apply_network_change(cfgp: &std::path::Path, backup: &std::path::Path) -> Result<()> {
    match restart_panel_service() {
        Ok(RestartOutcome::Deferred) => {
            println!("· 配置已写入；未检测到 systemd 单元，下次启动生效（本次无法验证可达性）");
            Ok(())
        }
        Ok(RestartOutcome::Restarted) => {
            let cfg = Config::load(cfgp)?;
            if let Err(e) = verify_panel_reachable(&cfg) {
                eprintln!("· ⚠ 改后无法连接面板（{e}），正在回滚配置…");
                return rollback_and_restart(cfgp, backup, &e.to_string());
            }
            println!("· 已验证面板在新地址可达");
            Ok(())
        }
        Err(e) => {
            eprintln!("· ⚠ 重启面板失败（{e}），正在回滚配置…");
            rollback_and_restart(cfgp, backup, &e.to_string())
        }
    }
}

/// 回滚配置 + 再重启；两条都成功才算兜住，否则给出可复制的人工救援命令。
fn rollback_and_restart(cfgp: &std::path::Path, backup: &std::path::Path, why: &str) -> Result<()> {
    let cfg_rolled_back = restore_config_from_snapshot(cfgp, backup);
    let svc_restarted = restart_panel_service();
    match (cfg_rolled_back, svc_restarted) {
        (Ok(()), Ok(_)) => Err(PanelError::Internal(format!(
            "{why}；配置已回滚并重新加载，原地址应已恢复"
        ))),
        _ => Err(PanelError::Internal(format!(
            "{why}；⚠ 自动回滚失败！请立即在服务器上执行：sudo cp {} {} && sudo systemctl restart panel",
            backup.display(), cfgp.display()
        ))),
    }
}

/// 修改监听端口（root 权限；快照 → 写 config.toml → 重启 → 验证可达 → 失败回滚）。
fn do_set_port(cli: &Cli, os: &Arc<dyn panel_os::OsAdapter>, port: u16, yes: bool) -> Result<()> {
    crate::cmd::require_root(
        "set-port: 需要 root（写配置并重启服务），请用 sudo panel config set port N --yes",
    )?;
    if port == 0 {
        return Err(PanelError::Validation { field: "port", reason: "端口必须是 1-65535".into() });
    }
    if !yes {
        return Err(PanelError::Validation {
            field: "port",
            reason: format!(
                "拒绝直接改面板端口：{port}\n  改错端口可能把自己锁在面板外。改动前会自动快照 config.toml，改后验证可达性，失败自动回滚。\n  确认请加 --yes：sudo panel config set port {port} --yes",
            ),
        });
    }
    let layout0 = build_layout(os, None);
    let cfgp = cli.config.clone().unwrap_or_else(|| layout0.config_dir().join("config.toml"));
    if !cfgp.exists() {
        return Err(PanelError::Validation {
            field: "config",
            reason: format!("找不到配置文件 {}", cfgp.display()),
        });
    }
    let backup = snapshot_config(&cfgp)?;
    println!("· 已快照配置到 {}", backup.display());
    if let Err(e) = config::write_server_key(&cfgp, "port", &port.to_string()) {
        let _ = restore_config_from_snapshot(&cfgp, &backup);
        return Err(e);
    }
    println!("· 端口已改为 {port}");
    apply_network_change(&cfgp, &backup)
}

/// 修改监听地址（root 权限）。回环地址设 `localhost_only=true`；非回环默认拒绝，需 `--yes`
/// 并显式设 `localhost_only=false`（否则 bind 不生效，且会暴露 root 面板到网络）。
fn do_set_bind(cli: &Cli, os: &Arc<dyn panel_os::OsAdapter>, addr: &str, yes: bool) -> Result<()> {
    crate::cmd::require_root(
        "set-bind: 需要 root（写配置并重启服务），请用 sudo panel config set bind ADDR --yes",
    )?;
    let layout0 = build_layout(os, None);
    let cfgp = cli.config.clone().unwrap_or_else(|| layout0.config_dir().join("config.toml"));
    if !cfgp.exists() {
        return Err(PanelError::Validation {
            field: "config",
            reason: format!("找不到配置文件 {}", cfgp.display()),
        });
    }
    let loopback = matches!(addr, "127.0.0.1" | "::1");
    if !loopback && !yes {
        return Err(PanelError::Validation {
            field: "bind",
            reason: format!(
                "拒绝直接改到非回环地址：{addr}\n  面板以 root 运行，直接绑出去等于把 root 面板暴露到网络。\n  确需公网访问，优先用：sudo panel expose -d <域名> -a <出口IP>/32 --acme --email <邮箱>\n  （或 sudo panel expose --public --self-signed，使用 IP 自签证书）\n  仍要直接改，请显式加 --yes（会同时设置 localhost_only=false，否则 bind 不生效）。",
            ),
        });
    }
    let backup = snapshot_config(&cfgp)?;
    println!("· 已快照配置到 {}", backup.display());
    let written = config::write_server_key(&cfgp, "bind", &format!("\"{addr}\""))
        .and_then(|_| config::write_server_key(&cfgp, "localhost_only", &loopback.to_string()));
    if let Err(e) = written {
        let _ = restore_config_from_snapshot(&cfgp, &backup);
        return Err(e);
    }
    if loopback {
        println!("· 监听地址已改为 {addr}（localhost_only=true）");
    } else {
        println!("· 监听地址已改为 {addr}，并设置 localhost_only=false");
        println!("  ⚠ 已把 root 面板暴露到网络；强烈建议改用 panel expose 接 TLS。");
    }
    apply_network_change(&cfgp, &backup)
}

/// 重启结果：只有 Restarted 才做可达性验证；Deferred 表示下次启动才生效。
enum RestartOutcome {
    Restarted,
    Deferred,
}

/// 写 Prometheus scrape token：只落 `<data_dir>/metrics.token`（0600），**不碰 config.toml**。
/// token 只从 stdin 读一行——位置参数会进 shell history 和 `ps aux`，等于换个地方泄密。
/// 首选仍是 `PANEL_METRICS_TOKEN`（systemd drop-in）；本命令给不便改单元文件的部署用。
fn do_set_metrics_token(cli: &Cli, os: &Arc<dyn panel_os::OsAdapter>) -> Result<()> {
    use std::io::BufRead;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)
        .map_err(|e| PanelError::Internal(format!("读取 token 失败: {e}")))?;
    let layout0 = build_layout(os, None);
    let cfg = load_cfg(cli, &layout0)?;
    let layout = build_layout(os, Some(&cfg));
    let target = crate::metrics_token_state::state_path(&layout.data_dir());
    crate::metrics_token_state::write(&layout.data_dir(), &line)?;
    println!("· metrics token 已写入 {}（0600；不写 config.toml）", target.display());
    println!("· 生效优先级：PANEL_METRICS_TOKEN 环境变量 > 该文件 > config.toml 旧值");
    Ok(())
}

/// 写配置后按需重启 panel 服务。**失败必须返回 Err**（旧版只 eprintln 并返回 Ok，
/// 导致上层无法回滚，是"改完把自己锁在外面"的根因）。
fn restart_panel_service() -> Result<RestartOutcome> {
    // 三处进程调用都走 panel-os 唯一出口（ci/check-layering.sh 规则[1]）。
    let has_systemctl = panel_os::run_sync(panel_os::Bin::Systemctl, &["--version"])
        .map(|o| o.code == Some(0))
        .unwrap_or(false);
    if !has_systemctl {
        println!("· 未检测到 systemd，改动将在下次手动启动生效");
        return Ok(RestartOutcome::Deferred);
    }
    let enabled = panel_os::run_sync(panel_os::Bin::Systemctl, &["is-enabled", "--quiet", "panel"])
        .map(|o| o.code == Some(0))
        .unwrap_or(false);
    if !enabled {
        println!("· 未检测到 panel 的 systemd 单元，改动将在下次启动生效");
        return Ok(RestartOutcome::Deferred);
    }
    match panel_os::run_sync(panel_os::Bin::Systemctl, &["restart", "panel"]) {
        Ok(o) if o.code == Some(0) => {
            println!("· 已重启 panel");
            Ok(RestartOutcome::Restarted)
        }
        Ok(o) => Err(PanelError::Command {
            bin: "systemctl".into(),
            detail: format!("重启 panel 失败（退出码 {:?}）：journalctl -u panel -n 50 --no-pager", o.code),
        }),
        Err(e) => Err(PanelError::Command {
            bin: "systemctl".into(),
            detail: format!("重启命令执行失败：{e}"),
        }),
    }
}

/// 交互式面板配置菜单（panel / forkpanel / fp 三入口均进入这里）。仅在 TTY 下可用。
/// 统一交互契约：执行完先展示信息，再给「返回上级 / 退出」，空行一律退出命令行。
fn run_menu(cli: &Cli, os: &Arc<dyn panel_os::OsAdapter>) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        return Err(PanelError::Validation {
            field: "menu",
            reason: "非交互环境请用 `panel config status` / `panel config set port N --yes` / `panel config set bind ADDR`".into(),
        });
    }
    loop {
        println!();
        println!("==== ForkPanel 配置 ====");
        if !panel_os::fs::is_root() {
            println!("  ⚠ 当前非 root：2/3/4/5/6/7/9 项及运维工具多数操作需 sudo 权限（建议 sudo panel 重新进入）");
        }
        // 初始化码没有 Web 取码通道，也没有独立的 reset 命令；唯一重生成入口是
        // 「尚无 owner 时重启服务」。刚装完就进菜单的用户最容易在这里找不到，故常驻提示。
        println!("  初始化码：没有单独的取码/重置命令；Web 无取码通道。");
        println!("            若尚未创建 owner，过期/丢失可执行 sudo systemctl restart panel 重新生成");
        println!("            （旧码作废、30 分钟有效；已有 owner 后本条不再适用）");
        println!("  1) 查看状态");
        println!("  2) 修改监听端口（需二次确认）");
        println!("  3) 修改监听地址（非回环地址需二次确认）");
        println!("  4) 修改用户口令（panel passwd）");
        println!("  5) 公网暴露（域名反代：交互填域名与出口 IP）");
        println!("  6) 升级面板（下载、验签并替换）");
        println!("  7) 卸载面板");
        println!("  8) 查看全部命令");
        println!("  9) 重启面板");
        println!("  A) 运维工具（自检/备份/校验/排障/服务，部分需 sudo）");
        println!("  0) 退出（直接回车同样是退出）");
        let choice = match read_menu_choice("选择 [1-9，A 运维工具，回车退出]：", false)? {
            MenuChoice::Value(v) => v,
            MenuChoice::Back | MenuChoice::Exit => break,
        };
        // 卸载等「执行完必须彻底离场」的分支置位，跳过统一收尾。
        let mut exit_now = false;
        match choice.as_str() {
            "1" => {
                let _ = show_panel_status(cli, os);
            }
            "2" => {
                let p = prompt_line("新端口 [1-65535]：")?;
                match p.parse::<u16>() {
                    Ok(port) => {
                        let confirm = prompt_line("输入「确认改端口」以写入并重启面板：")?;
                        if confirm.trim() != "确认改端口" {
                            eprintln!("panel: 已取消（确认词不匹配）");
                        } else if let Err(e) = do_set_port(cli, os, port, true) {
                            eprintln!("panel: {e}");
                        }
                    }
                    Err(_) => eprintln!("端口必须是数字：{p}"),
                }
            }
            "3" => {
                let cfgp = cli.config.clone().unwrap_or_else(|| {
                    build_layout(os, None).config_dir().join("config.toml")
                });
                println!("当前配置：{}", cfgp.display());
                println!("  1) 127.0.0.1（推荐：仅本机）");
                println!("  2) 自定义地址");
                let c = match read_menu_choice("选择 [1-2，r 返回上级，回车退出]：", true)? {
                    MenuChoice::Value(v) => v,
                    MenuChoice::Back => continue, // 返回上层菜单，不再追问收尾
                    MenuChoice::Exit => break,    // 空行 / 0 / q 直接退出命令行
                };
                match c.as_str() {
                    "1" => {
                        if let Err(e) = do_set_bind(cli, os, "127.0.0.1", false) {
                            eprintln!("panel: {e}");
                        }
                    }
                    "2" => {
                        let b = prompt_line("地址（非 127.0.0.1 / ::1 会暴露到网络）：")?;
                        let addr = b.trim();
                        let needs_confirm = !matches!(addr, "127.0.0.1" | "::1");
                        if needs_confirm {
                            let token = prompt_line(
                                "非回环地址会把 root 面板暴露到网络。输入「确认监听地址」继续：",
                            )?;
                            if token.trim() != "确认监听地址" {
                                eprintln!("panel: 已取消（确认词不匹配）");
                                continue;
                            }
                        }
                        if let Err(e) = do_set_bind(cli, os, addr, needs_confirm) {
                            eprintln!("panel: {e}");
                        }
                    }
                    _ => eprintln!("无效选择"),
                }
            }
            "4" => {
                let u = prompt_line("用户名：")?;
                if let Err(e) = run_subcommand(cli, Cmd::Passwd { user: u, pass: None }) {
                    eprintln!("panel: {e}");
                }
            }
            "5" => {
                if let Err(e) = do_expose_from_menu(cli) {
                    eprintln!("panel: {e}");
                }
            }
            "6" => {
                match do_upgrade_from_menu(cli) {
                    Ok(SubmenuFlow::Done) => {}
                    Ok(SubmenuFlow::Back) => continue,
                    Ok(SubmenuFlow::Exit) => exit_now = true,
                    Err(e) => eprintln!("panel: {e}"),
                }
            }
            "7" => {
                // 二次确认必须精确匹配；取消是「一次执行」，走统一收尾展示信息。
                let token = prompt_line("输入「确认卸载面板」以卸载（数据/配置会保留）：")?;
                if !is_uninstall_confirm(&token) {
                    println!("已取消（确认词不匹配），未卸载。");
                } else {
                    // 卸载不再回显菜单：成功时进程还在内存里（删文件不影响在跑的进程），
                    // 失败时错误已如实打印，再弹「返回上级/退出」只会让人误以为没卸干净。
                    if let Err(e) = run_subcommand(cli, Cmd::Uninstall) {
                        eprintln!("panel: {e}");
                    } else {
                        println!("面板已卸载，正在退出菜单。");
                    }
                    exit_now = true;
                }
            }
            "8" => {
                let _ = Cli::command().print_help();
                println!();
            }
            "9" => {
                if let Err(e) = do_restart_from_menu(cli, os) {
                    eprintln!("panel: {e}");
                }
            }
            "A" | "a" => {
                match do_ops_tools_from_menu(cli) {
                    Ok(SubmenuFlow::Done) => {}
                    Ok(SubmenuFlow::Back) => continue,
                    Ok(SubmenuFlow::Exit) => exit_now = true,
                    Err(e) => eprintln!("panel: {e}"),
                }
            }
            // "0" / q / Q / 空行已由 read_menu_choice 归类为 Exit，不会走到这里。
            _ => eprintln!("无效选择：{choice}"),
        }
        if exit_now || after_action()? {
            break;
        }
    }
    Ok(())
}

/// 菜单里那些本就由其它子命令实现的项（口令 / 卸载）：**进程内**委派给 `run()`。
///
/// 为什么不再 spawn 自身二进制（原 `reexec_panel` 的做法）：
/// ① 架构上子进程只允许从 `panel-os/src/cmd.rs` 这一个出口出去，
///    `ci/check-layering.sh` 规则[1] 会拦住 cmd.rs 之外的进程调用
/// ② 进程内委派还省掉一次「重新解析配置 / 重建 adapter」，且天然继承菜单
///    已拿到的 `--config` / `--tier`，不存在漏传参数的可能。
fn run_subcommand(cli: &Cli, cmd: Cmd) -> Result<()> {
    run(Cli {
        config: cli.config.clone(),
        tier: cli.tier.clone(),
        cmd: Some(cmd),
    })
}

/// 出口 IP → 单一来源 CIDR。脚本的白名单只支持 IPv4，IPv6 或带掩码的输入
/// 必须在这里挡住并说清原因，不能等脚本给一句难懂的校验失败。
fn expose_allow_from_public_ip(raw: &str) -> std::result::Result<String, String> {
    match panel_core::public_ip::parse_public_ip(raw) {
        Some(std::net::IpAddr::V4(v4)) => Ok(format!("{v4}/32")),
        Some(std::net::IpAddr::V6(_)) => {
            Err("出口 IP 必须是 IPv4（公网白名单目前只支持 IPv4 CIDR）".into())
        }
        None => Err("出口 IP 必须是纯 IP 字面量（不要带掩码或多余字符）".into()),
    }
}

/// 菜单第 5 项：问域名 + 出口 IP，校验后**真执行** `panel expose`。
/// 不再只打印引导命令——老板输完信息就该自动完成暴露。
fn do_expose_from_menu(cli: &Cli) -> Result<()> {
    println!("公网暴露：面板仍只绑回环，由 nginx 反代 + 来源 IP 白名单对外开放。");
    let domain = prompt_line("域名（如 panel.example.com）：")?;
    if let Err(e) = validate_expose_domain(&domain) {
        return Err(PanelError::Validation { field: "domain", reason: e });
    }
    let raw_ip = prompt_line("出口 IP（如 203.0.113.7）：")?;
    let allow = expose_allow_from_public_ip(&raw_ip)
        .map_err(|e| PanelError::Validation { field: "allow", reason: e })?;
    println!("· 域名 {domain}，来源白名单 {allow}（脚本再做 fail-closed 复核）");
    run_subcommand(cli, Cmd::Expose {
        public: false,
        port: None,
        yes: false,
        domain: Some(domain),
        allow: vec![allow],
        self_signed: false,
        fullchain: None,
        key: None,
        no_firewall: false,
        uninstall: false,
        acme: false,
        email: None,
        no_tls: false,
    })
}

/// 升级子菜单的导航结果：Done=已执行走统一收尾，Back=回主菜单，Exit=退出命令行。
#[derive(Debug, PartialEq, Eq)]
enum SubmenuFlow {
    Done,
    Back,
    Exit,
}

/// 版本输入纯函数：空 = 最新版本；否则要求 semver 形态并补 v 前缀，与
/// `upgrade::normalize_tag` 的目标形态一致（升级侧仍以 --version 原样请求）。
fn upgrade_version_input(raw: &str) -> std::result::Result<Option<String>, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let core = s.strip_prefix('v').or_else(|| s.strip_prefix('V')).unwrap_or(s);
    if panel_os::release::parse_core(core).is_some() {
        Ok(Some(format!("v{core}")))
    } else {
        Err("版本号格式应为 v0.1.0 或 0.1.0（rc 版可写 v0.1.0-rc1）".into())
    }
}

/// 升级确认词：与 API 侧 confirm_token 同口径（trim 后精确相等，不接受 yes/是 等模糊词）。
fn is_upgrade_confirm(token: &str) -> bool {
    token.trim() == "确认升级"
}

/// 菜单第 6 项：选版本 → 二次确认 → 真执行 `panel upgrade`。
fn do_upgrade_from_menu(cli: &Cli) -> Result<SubmenuFlow> {
    println!("升级：下载签名发行包 → 验签 → 替换并重启；配置与数据保留。");
    // 钉死 tag 的手工安装样板保留在菜单里：发版门禁要求本文件仍展示它。
    println!("手工钉版示例（把 $TAG 换为目标版本，如 v0.1.0）：wget -O get-panel.sh https://raw.githubusercontent.com/crudguy/forkpanel-backend/$TAG/deploy/get-panel.sh");
    let pick = read_menu_choice(
        "  1) 最新版本\n  2) 指定版本\n选择 [1-2，r 返回上级，回车退出]：", true)?;
    let choice = match pick {
        MenuChoice::Value(v) => v,
        MenuChoice::Back => return Ok(SubmenuFlow::Back),
        MenuChoice::Exit => return Ok(SubmenuFlow::Exit),
    };
    let version = match choice.as_str() {
        "1" => None,
        "2" => {
            let raw = prompt_line("版本号（如 v0.1.0）：")?;
            upgrade_version_input(&raw)
                .map_err(|e| PanelError::Validation { field: "version", reason: e })?
        }
        _ => return Err(PanelError::Validation {
            field: "version", reason: "无效选择".into(),
        }),
    };
    let target = version.clone().unwrap_or_else(|| "最新版本".into());
    println!("· 目标版本：{target}");
    let token = prompt_line("输入「确认升级」以执行：")?;
    if !is_upgrade_confirm(&token) {
        println!("已取消（确认词不匹配），未升级。");
        return Ok(SubmenuFlow::Done);
    }
    run_subcommand(cli, Cmd::Upgrade {
        check: false,
        dry_run: false,
        version,
        base_url: None,
        pubkey_file: None,
    })?;
    Ok(SubmenuFlow::Done)
}

fn init_tracing() {
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

/// 菜单 A：运维工具箱，承载 doctor / backup / verify-backup / ops(log,monitor,proc top)
/// / resource service(list,restart) 五组命令的 8 个叶子动作。
///
/// 每一项都走 `run_subcommand` 进程内委派给真实 `Cmd`，不退化成只打印引导命令。
/// 只问「必填且无安全默认」的参数：备份产物路径、日志源（默认 panel）、服务单元名；
/// 其余沿用 CLI 既有默认值（备份默认加密、日志 200 行、进程 Top 15）。
fn do_ops_tools_from_menu(cli: &Cli) -> Result<SubmenuFlow> {
    println!("运维工具：自检 / 备份 / 校验 / 排障 / 服务管理。");
    println!("  1) 启动自检（doctor）");
    println!("  2) 在线备份（backup，默认加密）");
    println!("  3) 校验备份产物（verify-backup）");
    println!("  4) 查看日志（ops log）");
    println!("  5) 系统指标快照（ops monitor）");
    println!("  6) 进程 Top（ops proc top）");
    println!("  7) 列出服务（resource service list）");
    println!("  8) 重启服务（resource service restart）");
    let pick = read_menu_choice("选择 [1-8，r 返回上级，回车退出]：", true)?;
    let choice = match pick {
        MenuChoice::Value(v) => v,
        MenuChoice::Back => return Ok(SubmenuFlow::Back),
        MenuChoice::Exit => return Ok(SubmenuFlow::Exit),
    };
    match choice.as_str() {
        "1" => run_subcommand(cli, Cmd::Doctor)?,
        "2" => run_subcommand(cli, Cmd::Backup { out: None, no_encrypt: false })?,
        "3" => {
            let raw = prompt_line("备份产物路径（.db / .db.enc / .tar.gz）：")?;
            let path = PathBuf::from(raw.trim());
            if path.as_os_str().is_empty() {
                return Err(PanelError::Validation {
                    field: "path", reason: "备份产物路径不能为空".into(),
                });
            }
            run_subcommand(cli, Cmd::VerifyBackup { path })?;
        }
        "4" => {
            let raw = prompt_line("日志源（回车=panel；可填 system / service:<unit> / site:<name>/access / site:<name>/error）：")?;
            let source = if raw.trim().is_empty() {
                "panel".to_string()
            } else {
                raw.trim().to_string()
            };
            run_subcommand(cli, Cmd::Ops { action: OpsAction::Log {
                source, n: 200, grep: None, level: None,
            } })?;
        }
        "5" => run_subcommand(cli, Cmd::Ops {
            action: OpsAction::Monitor,
        })?,
        "6" => run_subcommand(cli, Cmd::Ops { action: OpsAction::Proc {
            action: ProcAction::Top { n: 15, mem: false, pid: false },
        } })?,
        "7" => run_subcommand(cli, Cmd::Resource { action: ResourceAction::Service {
            action: ServiceAction::List { filter: None, state: None },
        } })?,
        "8" => {
            let raw = prompt_line("服务单元名（如 nginx.service）：")?;
            let unit = raw.trim().to_string();
            if unit.is_empty() {
                return Err(PanelError::Validation {
                    field: "unit", reason: "服务单元名不能为空".into(),
                });
            }
            run_subcommand(cli, Cmd::Resource { action: ResourceAction::Service {
                action: ServiceAction::Restart { unit },
            } })?;
        }
        _ => return Err(PanelError::Validation {
            field: "choice", reason: "无效选择".into(),
        }),
    }
    Ok(SubmenuFlow::Done)
}

#[cfg(test)]
mod menu_tests {
    use super::{
        classify_menu_choice, expose_allow_from_public_ip, is_uninstall_confirm,
        is_upgrade_confirm, upgrade_version_input, MenuChoice,
    };

    #[test]
    fn blank_or_quit_always_exits_the_command_line() {
        for raw in ["", "   ", "\t", "0", "q", "Q"] {
            assert_eq!(classify_menu_choice(raw, false), MenuChoice::Exit, "主菜单 {raw:?} 应退出");
            assert_eq!(classify_menu_choice(raw, true), MenuChoice::Exit, "子菜单 {raw:?} 也应退出");
        }
    }

    #[test]
    fn back_only_exists_in_submenus() {
        for raw in ["r", "R", "b", "B", " 返回上级 "] {
            assert_eq!(classify_menu_choice(raw, true), MenuChoice::Back, "子菜单 {raw:?} 应返回上级");
            assert_eq!(classify_menu_choice(raw, false), MenuChoice::Exit, "主菜单无上级，{raw:?} 应退出");
        }
    }

    #[test]
    fn real_choices_pass_through_trimmed() {
        assert_eq!(classify_menu_choice("1", false), MenuChoice::Value("1".into()));
        assert_eq!(classify_menu_choice(" 2 ", true), MenuChoice::Value("2".into()));
    }

    /// 纯函数若没人调用就是「测试自持实现」的假绿：判据剔注释后指向 run_menu 生产段。
    #[test]
    fn menu_navigation_is_wired_into_run_menu() {
        let src = panel_testutil::production_source(include_str!("main.rs"));
        let body = src.split("fn run_menu(").nth(1).expect("run_menu 定义存在")
            .split("fn run_subcommand(").next().expect("结束锚点存在");
        assert_eq!(body.matches("read_menu_choice(").count(), 2,
            "run_menu 内主菜单与监听地址子菜单各读一次；升级子菜单由自己的守卫钉住");
        assert_eq!(body.matches("after_action()").count(), 1,
            "所有执行分支共用一处收尾，不能漏");
        assert!(!body.contains("prompt_line(\"选择"), "不得退回空行重显菜单的旧读法");
    }

    #[test]
    fn public_ip_becomes_single_host_cidr() {
        assert_eq!(expose_allow_from_public_ip("203.0.113.7"), Ok("203.0.113.7/32".into()));
        assert_eq!(expose_allow_from_public_ip(" 203.0.113.7 "), Ok("203.0.113.7/32".into()));
    }

    #[test]
    fn non_ipv4_or_masked_input_is_rejected_before_script() {
        for raw in ["203.0.113.7/24", "2001:db8::1", "not-an-ip", "", "1.2.3.4 x"] {
            assert!(expose_allow_from_public_ip(raw).is_err(), "{raw:?} 应在脚本前被拒");
        }
    }

    /// 菜单不能退化成只打印引导命令：判据剔注释后分别指向菜单分支与执行函数。
    #[test]
    fn expose_menu_item_really_invokes_expose() {
        let src = panel_testutil::production_source(include_str!("main.rs"));
        let body = src.split("fn run_menu(").nth(1).expect("run_menu 存在")
            .split("fn run_subcommand(").next().expect("结束锚点存在");
        assert!(body.contains("do_expose_from_menu(cli)"), "菜单第 5 项必须真执行");
        assert!(!body.contains("print_expose_help"), "不得退回只打印引导命令");
        let arm = src.split("fn do_expose_from_menu(").nth(1).expect("执行函数存在")
            .split("fn do_upgrade_from_menu(").next().expect("结束锚点存在");
        assert!(arm.contains("validate_expose_domain("), "域名须过共享校验");
        assert!(arm.contains("expose_allow_from_public_ip("), "出口 IP 须过共享校验");
        assert!(arm.contains("Cmd::Expose"), "必须委派给真子命令");
    }

    #[test]
    fn upgrade_version_accepts_latest_and_semver_only() {
        assert_eq!(upgrade_version_input(""), Ok(None), "空 = 最新版本");
        assert_eq!(upgrade_version_input("  "), Ok(None));
        assert_eq!(upgrade_version_input("0.1.0"), Ok(Some("v0.1.0".into())));
        assert_eq!(upgrade_version_input("v0.1.0-rc1"), Ok(Some("v0.1.0-rc1".into())));
        for bad in ["latest", "1.2", "v", "abc.def.ghi"] {
            assert!(upgrade_version_input(bad).is_err(), "{bad:?} 不能当版本号");
        }
    }

    /// 菜单第 3 项自定义监听地址：非回环必须输入确认词，确认后才带 yes 写配置。
    /// 判据剔注释后指向 run_menu 生产段（旧实现把 yes 写死为 false，非回环必被拒）。
    #[test]
    fn bind_menu_item_confirms_non_loopback_before_writing() {
        let src = panel_testutil::production_source(include_str!("main.rs"));
        let body = src.split("fn run_menu(").nth(1).expect("run_menu 存在")
            .split("fn run_subcommand(").next().expect("结束锚点存在");
        assert!(body.contains("确认监听地址"), "非回环地址必须要求输入确认词");
        assert!(body.contains("do_set_bind(cli, os, addr, needs_confirm)"),
            "确认后才带 yes 写配置，未确认必须取消");
    }

    #[test]
    fn upgrade_confirm_requires_exact_word() {
        assert!(is_upgrade_confirm("确认升级"));
        assert!(is_upgrade_confirm("  确认升级  "));
        for bad in ["确认", "yes", "是", ""] {
            assert!(!is_upgrade_confirm(bad), "{bad:?} 不得当作升级确认");
        }
    }

    /// 判据剔注释后指向菜单分支与升级执行函数，防止纯函数写了没人用。
    #[test]
    fn upgrade_menu_item_asks_version_and_confirmation() {
        let src = panel_testutil::production_source(include_str!("main.rs"));
        let body = src.split("fn run_menu(").nth(1).expect("run_menu 存在")
            .split("fn run_subcommand(").next().expect("结束锚点存在");
        assert!(body.contains("do_upgrade_from_menu(cli)"), "菜单第 6 项必须真执行");
        assert!(!body.contains("print_upgrade_help"), "不得退回只打印引导命令");
        let arm = src.split("fn do_upgrade_from_menu(").nth(1).expect("执行函数存在")
            .split("fn init_tracing(").next().expect("结束锚点存在");
        assert_eq!(arm.matches("read_menu_choice(").count(), 1, "版本选择是子菜单");
        assert!(arm.contains("is_upgrade_confirm("), "必须二次确认");
        assert!(arm.contains("upgrade_version_input("), "版本须过校验");
        assert!(arm.contains("Cmd::Upgrade"), "必须委派给真子命令");
        assert!(src.contains("$TAG/deploy/get-panel.sh"), "发版守卫要求的钉版样板必须保留");
    }

    #[test]
    fn uninstall_confirm_requires_exact_word() {
        assert!(is_uninstall_confirm("确认卸载面板"));
        assert!(is_uninstall_confirm("  确认卸载面板  "));
        for bad in ["确认卸载", "卸载", "y", ""] {
            assert!(!is_uninstall_confirm(bad), "{bad:?} 不得当作卸载确认");
        }
    }

    /// 判据剔注释后指向 run_menu 生产段与重启函数，防止「写了函数没挂菜单」。
    #[test]
    fn uninstall_confirm_and_restart_are_wired_into_menu() {
        let src = panel_testutil::production_source(include_str!("main.rs"));
        let body = src.split("fn run_menu(").nth(1).expect("run_menu 存在")
            .split("fn run_subcommand(").next().expect("结束锚点存在");
        assert!(body.contains("is_uninstall_confirm(&token)"), "卸载必须二次确认");
        assert!(body.contains("do_restart_from_menu(cli, os)"), "菜单第 9 项必须真重启");
        assert!(body.contains("9) 重启面板"), "主菜单须展示重启入口");
        let restart = src.split("fn do_restart_from_menu(").nth(1).expect("重启函数存在")
            .split("/// 调用 `deploy/expose-public.sh`").next().expect("结束锚点存在");
        assert!(restart.contains("RestartOutcome::Deferred"), "未真正重启须如实说明");
        assert!(restart.contains("verify_panel_reachable("), "重启后须验证可达，不能谎报成功");
    }

    /// 初始化码没有 Web 取码通道，也没有 reset 假命令；菜单与启动横幅必须给出同一
    /// 口径的可执行指引（重启重新生成 + 旧码作废 + root-only 查看路径），否则用户
    /// 装完找不到恢复入口。判据剔注释后分别指向菜单生产段与 serve 首启分支。
    #[test]
    fn bootstrap_reset_guidance_is_wired_into_menu_and_serve_banner() {
        let src = panel_testutil::production_source(include_str!("main.rs"));
        let body = src.split("fn run_menu(").nth(1).expect("run_menu 存在")
            .split("fn run_subcommand(").next().expect("结束锚点存在");
        assert!(body.contains("没有单独的取码/重置命令"), "菜单须明确没有 reset 命令");
        assert!(body.contains("Web 无取码通道"), "菜单须说明 Web 不能取码");
        assert!(body.contains("sudo systemctl restart panel 重新生成"), "菜单须给出重生成命令");
        assert!(body.contains("旧码作废"), "菜单须说明旧码作废");

        let serve = panel_testutil::production_source(include_str!("cmd/serve.rs"));
        let banner = serve.split("if has_owner == 0 {").nth(1).expect("首启分支存在")
            .split("\n        } else {").next().expect("结束锚点存在");
        assert!(banner.contains("sudo systemctl restart panel"), "启动横幅须给出重生成命令");
        assert!(banner.contains("旧码作废"), "启动横幅须说明旧码作废");
        assert!(banner.contains("Web 无取码通道"), "启动横幅须说明 Web 无取码通道");
        assert!(banner.contains("bootstrap.token"), "启动横幅须给出 root-only 查看路径");
    }

    /// 菜单 A 的 8 个叶子动作必须真委派给 Cmd，不能退化成只打印引导命令。
    /// 判据剔注释后分别指向 run_menu 主菜单段与 do_ops_tools_from_menu 生产段。
    #[test]
    fn ops_tools_menu_really_delegates_all_eight_actions() {
        let src = panel_testutil::production_source(include_str!("main.rs"));
        let body = src.split("fn run_menu(").nth(1).expect("run_menu 存在")
            .split("fn run_subcommand(").next().expect("结束锚点存在");
        assert!(body.contains("A) 运维工具"), "主菜单须展示 A 入口");
        assert!(body.contains("选择 [1-9，A 运维工具"), "选择提示须包含 A 入口");
        assert!(body.contains("do_ops_tools_from_menu(cli)"), "A 项必须真进入子菜单");

        let arm = src.split("fn do_ops_tools_from_menu(").nth(1).expect("执行函数存在");
        for needle in [
            "Cmd::Doctor",
            "Cmd::Backup { out: None, no_encrypt: false }",
            "Cmd::VerifyBackup { path }",
            "OpsAction::Log {",
            "OpsAction::Monitor,",
            "ProcAction::Top {",
            "ServiceAction::List {",
            "ServiceAction::Restart { unit }",
        ] {
            assert!(arm.contains(needle), "运维工具子菜单缺少真实委派：{needle}");
        }
        assert_eq!(arm.matches("run_subcommand(cli,").count(), 8,
            "8 个叶子动作都必须走 run_subcommand，不能只打印命令");
        assert_eq!(arm.matches("read_menu_choice(").count(), 1, "子菜单只读一次选择");
    }
}

#[cfg(test)]
mod wiring_guard_tests {
    /// ⭐⭐ 配置项不再假控制：`[server].tls` 配了必须真的走 TLS 分支。
    ///
    /// 历史教训：这个字段曾是纯占位（代码零引用），配置它只会被拒绝启动。
    /// 现在接线后，如果有人把分支删掉而只留下 `validate_implemented` 放行，
    /// 用户会以为开了 HTTPS、实际同端口明文——比不提供更危险。
    /// 判据必须指向 serve.rs 与 tls_serve.rs 的生产段（剔注释/测试）。
    #[test]
    fn tls_config_really_switches_serve_to_tls() {
        let prod = panel_testutil::production_source(include_str!("cmd/serve.rs"));
        assert!(prod.contains("cfg.server.tls"), "serve 必须读取 [server].tls");
        assert!(
            prod.contains("crate::tls_serve::serve_tls(listener, app, &t.cert, &t.key)"),
            "配了 tls 必须真的交给 TLS 监听，而不是仍走明文 axum::serve"
        );
        assert!(
            prod.contains("state.set_tls()"),
            "TLS 模式必须标记 state.set_tls()，否则 cookie 不带 Secure（HTTPS 白装）"
        );
        assert!(
            !prod.contains("std::env::set_var(\"PANEL_TLS\""),
            "不得在 runtime 起来后用 set_var 改环境（多线程数据竞争）"
        );

        // TLS 路径也必须注入真实 peer：login 防暴力 / 取码端点的回环判定都靠它。
        // axum-server 不支持 ConnectInfo，这正是我们不用它的原因（见 tls_serve 头注释）。
        let tls = panel_testutil::production_source(include_str!("tls_serve.rs"));
        assert!(tls.contains("insert(ConnectInfo(peer))"), "TLS 路径必须注入 ConnectInfo(peer)");
        assert!(tls.contains("shutdown_signal()"), "TLS 路径必须接优雅关闭（SIGTERM 不能硬断在途请求）");
    }

    /// **判据必须指向生产代码那一份**：调度表在 `panel-task`、注册在 `panel-cli`，
    /// 只靠名字约定对齐。漏注册时调度器每轮 `jobs.get(name)` 取到 None 就静默跳过
    /// ——页面上配了定时备份却永远不跑，且没有任何报错。
    ///
    /// 取生产段必须走 `panel_testutil::production_source`：本模块自身的断言字符串
    /// 里就含有 `sched.register("backup.sweep"`（判据自引用）—— 不剔测试段，把注册
    /// 删了照样绿。它**还剔注释行**：实测过把注册整块注释掉、注释里留同名 needle，
    /// 只 `split("#[cfg(test)]")` 的版本依然全绿（定时备份静默不跑，门禁一声不吭）。
    #[test]
    fn backup_sweep_is_registered_in_serve() {
        // 判据跟着被检查的那份文件走：任务注册已搬进 cmd/serve.rs
        let src = include_str!("cmd/serve.rs");
        let prod = panel_testutil::production_source(src);
        assert!(
            prod.contains("sched.register(\"backup.sweep\", move ||"),
            "builtin_schedules 声明了 backup.sweep，serve 必须注册同名实现，否则定时备份静默不跑"
        );
        assert!(
            prod.contains("backups::sweep_due(&state)"),
            "注册的实现必须真的调用 sweep_due"
        );
        // 反向：注册不许以任何形式留在 main.rs。只断言 serve.rs "有"是不够的——
        // 有人把注册复制回 main.rs 并从这里删掉时，serve.rs 仍是绿的。
        let main = panel_testutil::production_source(include_str!("main.rs"));
        assert!(
            !main.contains("sched.register("),
            "main.rs 不得再注册内部任务：注册入口已收敛到 cmd/serve.rs 的 register_internal_jobs 一处"
        );
    }

    /// **判据必须指向生产代码那一份**：会话回收在 `panel-task` 声明、在 `panel-cli`
    /// 注册，只靠名字约定对齐。漏注册时调度器每轮 `jobs.get(name)` 取到 None 就静默
    /// 跳过——`SessionCache::sweep()` 已实现却永不被调用，会话内存 map 与 sessions
    /// 表单调增长（P1-9）。同样走 `production_source`（剔测试段 + 剔注释）。
    #[test]
    fn session_sweep_is_registered_in_serve() {
        // 判据跟着被检查的那份文件走：任务注册已搬进 cmd/serve.rs
        let src = include_str!("cmd/serve.rs");
        let prod = panel_testutil::production_source(src);
        assert!(
            prod.contains("sched.register(\"session.sweep\", move ||"),
            "builtin_schedules 声明了 session.sweep，serve 必须注册同名实现，否则会话回收静默不跑"
        );
        assert!(
            prod.contains("state.sessions.sweep()"),
            "注册的实现必须真的调用 SessionCache::sweep()"
        );
        let main = panel_testutil::production_source(include_str!("main.rs"));
        assert!(
            !main.contains("sched.register("),
            "main.rs 不得再注册内部任务：注册入口已收敛到 cmd/serve.rs 的 register_internal_jobs 一处"
        );
    }

    /// `[server].tls` 的拒绝必须**接在 serve 启动路径上**，而不只是"有个函数"。
    /// 只测 `validate_implemented()` 的纯逻辑不够——把 serve 里那行调用删掉，单测
    /// 照样全绿，运行时又回到"配了 TLS 却静默明文"（配置项假控制）。
    #[test]
    fn tls_fake_control_is_wired_into_serve() {
        // 判据跟着被检查的那份文件走：serve 的启动链已搬进 cmd/serve.rs。
        // ⚠ 这里必须用**计数**而不是 contains。`panel doctor` 也调同一个函数，
        //   而当初 serve 那条与 doctor 那条同在 main.rs：把 serve 里那行删掉，
        //   contains 版本会被 doctor 的副本满足，照样绿。实测印证——本轮拆
        //   serve 时同批三条守卫都红了，唯独这条没红（它的判据指向不唯一）。
        let src = include_str!("cmd/serve.rs");
        let prod = panel_testutil::production_source(src);
        assert_eq!(
            prod.matches("cfg.validate_implemented()?;").count(),
            1,
            "serve 启动路径必须调用且只调用一次 validate_implemented()，否则 [server].tls 会被静默忽略"
        );
    }

    /// `panel doctor` 必须与 `serve` 跑**同一套**启动前校验。
    ///
    /// 失败长什么样：`[server].tls` 配了却没有实现（或会话时长 0 秒），`serve` 拒绝
    /// 启动，而 `panel doctor` 一路全绿——配置模板恰恰是叫用户"改完配置跑
    /// `panel doctor`"来确认的。于是自检工具反过来把人往坑里带，且不会有任何报错
    /// 提示"这两处判据不同源"。
    ///
    /// 与上一条 `tls_fake_control_is_wired_into_serve` 是一对：那条钉 serve 那一份，
    /// 这条钉 doctor 这一份（两者已分居 `cmd/serve.rs` 与 `cmd/init.rs`）。
    /// **别把它合并成"全仓计数 ≥ 2"**——那样删掉任意一处仍 `>= 1`，两条守卫一起恒绿。
    #[test]
    fn doctor_runs_the_same_startup_checks_as_serve() {
        let src = include_str!("cmd/init.rs");
        let prod = panel_testutil::production_source(src);
        assert_eq!(
            prod.matches("cfg.validate_implemented()?;").count(),
            1,
            "`panel doctor` 必须跑与 serve 相同的启动前校验：否则 serve 拒绝启动的配置，\
             doctor 会报全绿，而模板正是让用户用 doctor 确认配置"
        );
    }

    /// **生产 serve 链的最外层必须是 request_log**。axum 语义：`.fallback()` 会
    /// 整体替换既有 fallback 路由，且新 fallback 不被此前任何 `.layer()` 包裹——
    /// 生产链在 build_router 之后还要 `.fallback(embed::static_handler)` 兜 SPA，
    /// 日志层若加在它之前（或退回 build_router 内），未匹配请求（404 / SPA miss）
    /// 会整条绕过日志层。冒烟实测过这个形态：每个 404 都无日志行、其余全有行。
    /// 判据用 `find` 下标比较——源码出现顺序即 builder 调用顺序，层序即包裹关系。
    /// 判据真机回归：回环不告警、非回环必须告警。
    /// `0.0.0.0` 是最容易踩的一种——很多人以为它"只是本机"，实际是全网可达。
    #[test]
    fn non_loopback_bind_is_detected() {
        let a = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
        assert!(!super::is_non_loopback_bind(&a("127.0.0.1:2083")), "回环不得告警");
        assert!(!super::is_non_loopback_bind(&a("[::1]:2083")), "IPv6 回环不得告警");
        assert!(super::is_non_loopback_bind(&a("0.0.0.0:2083")), "0.0.0.0 是全网可达，必须告警");
        assert!(super::is_non_loopback_bind(&a("192.168.1.5:2083")), "局域网地址必须告警");
        assert!(super::is_non_loopback_bind(&a("[::]:2083")), "IPv6 未指定地址必须告警");
    }

    /// ⭐⭐ 接线守卫：`warn_if_exposed` 掉调用后，启动流程照常工作、所有行为测试
    /// 全绿，只是"暴露到网上的提醒"从此消失——只能源码级钉住。
    #[test]
    fn serve_warns_when_listening_outside_loopback() {
        // 判据跟着被检查的那份文件走：serve 的启动链已搬进 cmd/serve.rs
        let src = include_str!("cmd/serve.rs");
        let code = panel_testutil::production_source(src);
        assert!(
            code.contains("warn_if_exposed(&addr, tls.is_some())"),
            "serve 启动必须调用 warn_if_exposed(&addr, tls.is_some())：面板 root 运行，\
             非回环监听必须在启动日志里说清楚，并如实区分明文/TLS"
        );
    }

    #[test]
    fn request_log_is_the_outermost_layer_of_the_serve_chain() {
        // 判据跟着被检查的那份文件走：builder 调用顺序即层序，而这条链在 cmd/serve.rs
        let src = include_str!("cmd/serve.rs");
        let prod = panel_testutil::production_source(src);
        // ⚠ 锚点必须精确指向 request_log 本身：P1-4 新增的 IP 限流层同样用
        // from_fn_with_state 且挂在其内层，若继续用泛化锚点，守卫会退化为
        // 钉住 IP 层——届时删掉 request_log 仍恒绿（判据指向错）。
        let mount = "panel_api::middleware::request_log";
        let at = prod
            .find(mount)
            .unwrap_or_else(|| panic!("serve 链必须挂 request_log 层（请求级结构化日志）: {mount}"));
        let fb_at = prod
            .find(".fallback(embed::static_handler)")
            .expect("serve 链必须设 static_handler 兜底（SPA 回退）");
        let hz_at = prod
            .find(".route(\"/healthz\"")
            .expect("serve 链必须挂 /healthz");
        assert!(
            fb_at < at,
            "request_log 必须加在 `.fallback(embed::static_handler)` 之后：否则未匹配请求（404 / SPA miss）绕过日志层，不留日志行"
        );
        assert!(
            hz_at < at,
            "request_log 必须加在 `/healthz` 之后：否则健康检查请求不留日志行"
        );
    }

    /// 预热必须真的接在 serve 启动链上：只写 `prewarm_upgradable` 不调用，
    /// 首次打开软件页仍旧干等 3.6s，而任何行为测试都不会因此变红。
    /// 判据同时钉「唯一挂点」——双挂会让启动时跑两遍 `apt-cache policy`。
    #[test]
    fn upgradable_prewarm_is_wired_into_serve() {
        let src = panel_testutil::production_source(include_str!("cmd/serve.rs"));
        assert_eq!(
            src.matches("prewarm_upgradable").count(),
            1,
            "预热必须恰好一个挂点"
        );
        let at = src.find("prewarm_upgradable").expect("serve 必须预热可升级缓存");
        let serve_at = src.find("axum::serve(").expect("serve 链必须进入 axum::serve");
        assert!(
            at < serve_at,
            "预热必须在 axum::serve 之前 spawn：放在之后永远不会执行"
        );
    }

    /// ⭐ 全局 IP 限流的挂点守卫：唯一、在 fallback 之后、在 request_log 内层。
    /// 行为测试（真 Router + ConnectInfo）证明逻辑正确，但挂在 build_router 内
    /// 会漏掉 404 / SPA miss，挂到日志层之外会让 429 不留痕——两者都不会让
    /// 任何行为测试变红，只能源码级钉死。
    #[test]
    fn ip_rate_limit_is_mounted_once_inside_request_log() {
        let src = panel_testutil::production_source(include_str!("cmd/serve.rs"));
        let needle = "panel_api::middleware::ip_rate_limit";
        assert_eq!(
            src.matches(needle).count(),
            1,
            "IP 限流必须恰好一个挂点：双挂会重复计数，漏挂则整站无 per-IP 限流"
        );
        let ip_at = src.find(needle).unwrap();
        let log_at = src.find("panel_api::middleware::request_log").unwrap();
        let fb_at = src.find(".fallback(embed::static_handler)").unwrap();
        assert!(
            fb_at < ip_at,
            "IP 限流必须加在 `.fallback()` 之后：否则 404 / SPA miss 绕过限流"
        );
        assert!(
            ip_at < log_at,
            "IP 限流必须挂在 request_log 内层：被 429 的请求也要留日志行"
        );
    }

    /// **全链只许一个挂点**。build_router 内若也挂 request_log，同一请求会落两行
    /// 日志（外层一次 + 内层一次）——行数翻倍，对账与排障反而更难。挂点唯一化后
    /// 由 main.rs 一处装配；routes.rs 的生产段（剔注释行后）不允许再出现。
    /// 剔注释是必须的：routes.rs 接线段有大段注释解释"为什么不挂这里"，
    /// 不剔就会把解释性文字当成挂点（判据指向错 ⇒ 恒绿）。
    #[test]
    fn request_log_is_mounted_exactly_once() {
        // 全链 = main.rs（分派）+ cmd/serve.rs（装配）+ routes.rs（build_router），
        // 三处都要扫：只扫 serve.rs 会漏掉"有人又在 main.rs 里挂一层"，
        // 只扫 main.rs 则会漏掉本函数真正要守的那一处（装配已搬走）。
        let serve = panel_testutil::production_source(include_str!("cmd/serve.rs"));
        assert_eq!(
            serve.matches("panel_api::middleware::request_log").count(),
            1,
            "serve 链里 request_log 必须恰好一个挂点（双挂 = 每请求两行日志）"
        );
        let main = panel_testutil::production_source(include_str!("main.rs"));
        assert!(
            !main.contains("panel_api::middleware::request_log"),
            "main.rs 不得再挂 request_log：装配已收敛到 cmd/serve.rs 一处"
        );
        let routes = include_str!("../../panel-api/src/routes.rs");
        let code = panel_testutil::production_source(routes);
        assert!(
            !code.contains("request_log"),
            "build_router 不得再挂 request_log：生产链已在 main.rs 最外层挂载，双挂 = 每请求两行日志"
        );
    }

    /// ⭐⭐⭐ 公网 IP 绝不许写回被 git 跟踪的 config.toml。
    /// 真出口 IP 写在那里 → init/E2E 一跑工作区就脏 → 「全部提交」把真实服务器 IP
    /// 提交进仓库历史（2026-11-16 实际踩过，靠人工 reset 才拦下）。判据指向两份
    /// 生产文件（init 探测、serve 核准回调），用 production_source 剔注释与 test 块，
    /// 避免「注释里留个旧调用」骗绿。同时钉死新写入函数确实被接线，防止只改了守卫
    /// 却没接线（那样功能静默失效、守卫却绿）。
    #[test]
    fn public_ip_never_written_to_config_toml() {
        let init = panel_testutil::production_source(include_str!("cmd/init.rs"));
        let serve = panel_testutil::production_source(include_str!("cmd/serve.rs"));
        for (name, src) in [("init.rs", &init), ("serve.rs", &serve)] {
            assert!(
                !src.contains("write_config_key"),
                "{name} 不得再用 write_config_key 写公网 IP：config.toml 被 git 跟踪，真实出口 IP 入库即泄露"
            );
            assert!(
                !src.contains("\"info\", \"public_ip\""),
                "{name} 不得再出现 [info] public_ip 写入目标"
            );
            assert!(
                src.contains("public_ip_state::write"),
                "{name} 必须调用 public_ip_state::write 写独立状态文件（只禁不接线 = IP 功能静默失效）"
            );
        }
        // 写入实现本身也必须落在 data_dir 状态文件，不得中途改回 config 路径。
        let state = panel_testutil::production_source(include_str!("public_ip_state.rs"));
        assert!(
            state.contains("data_dir.join(STATE_FILE)"),
            "状态文件须落在 data_dir，否则仍可能写进仓库内的 config 目录"
        );
    }
}

#[cfg(test)]
mod cli_flags_tests {
    use super::*;

    /// ⭐⭐ `--json` 曾是 `#[arg(long, global = true)]`：任何子命令都收下它，但只有
    /// `capabilities` 真的输出 JSON ⇒ `panel doctor --json` 静默打印人类可读文本，
    /// 脚本拿到一堆散文还以为解析成功了（命令行版「配置项假控制」）。
    /// 现在它只在实现了的子命令上声明，未实现处 clap 直接报错——宁可响亮失败，
    /// 不要"收下参数却不生效"。
    #[test]
    fn json_flag_is_only_accepted_where_it_is_implemented() {
        let ok = Cli::try_parse_from(["panel", "capabilities", "--json"]);
        assert!(ok.is_ok(), "capabilities 必须接受 --json（唯一实现了的子命令）");
        let ok_plain = Cli::try_parse_from(["panel", "capabilities"]);
        assert!(ok_plain.is_ok(), "不带 --json 也要能跑");

        for cmd in ["doctor", "migrate", "vacuum", "serve"] {
            let r = Cli::try_parse_from(["panel", cmd, "--json"]);
            assert!(
                r.is_err(),
                "`panel {cmd} --json` 必须被 clap 拒绝：该子命令没实现 JSON 输出，\
                 收下参数却不生效比直接报错更危险"
            );
        }
    }

    /// 互斥 / 枚举参数必须由 clap 直接拒绝，不能「收下参数却不生效」。
    /// 同时钉住不生效的占位参数不再被接受（monitor 曾收下 --since 却什么都不做）。
    #[test]
    fn conflicting_and_enum_flags_are_rejected() {
        assert!(Cli::try_parse_from(["panel", "healthcheck", "--install", "--uninstall"]).is_err(),
            "healthcheck --install 与 --uninstall 互斥");
        assert!(Cli::try_parse_from(["panel", "ops", "proc", "top", "--mem", "--pid"]).is_err(),
            "proc top 的 --mem 与 --pid 互斥");
        assert!(Cli::try_parse_from(["panel", "ops", "monitor", "--since", "5m"]).is_err(),
            "ops monitor 不得接受不生效的占位参数");
        assert!(Cli::try_parse_from(["panel", "resource", "service", "list", "--state", "bogus"]).is_err(),
            "service list --state 必须拒绝非法枚举值");
        assert!(Cli::try_parse_from(["panel", "resource", "service", "list", "--state", "active"]).is_ok());
    }

    /// `panel expose` 子命令必须能被 clap 正常解析（域名 + 至少一个来源网段）。
    #[test]
    fn expose_subcommand_parses() {
        let ok = Cli::try_parse_from([
            "panel", "expose", "-d", "panel.example.com", "-a", "203.0.113.0/24",
        ]);
        assert!(ok.is_ok(), "expose 必须接受 -d 与 -a");
        let un = Cli::try_parse_from(["panel", "expose", "--uninstall"]);
        assert!(un.is_ok(), "expose 必须接受 --uninstall");
        // 来源网段可重复给定
        let multi = Cli::try_parse_from([
            "panel", "expose", "-d", "panel.example.com",
            "-a", "203.0.113.0/24", "-a", "198.51.100.0/24",
        ]);
        assert!(multi.is_ok(), "expose 必须允许重复 -a");

        // A+B：三个新参数必须真的被 clap 收下并落到 Cmd::Expose 的字段上
        //（只断言「解析成功」挡不住字段接错/没接的假控制）。
        let parsed = Cli::try_parse_from([
            "panel", "expose", "-d", "panel.example.com", "-a", "203.0.113.0/24",
            "--acme", "--email", "ops@example.com",
        ]).expect("--acme / --email 必须能解析");
        match parsed.cmd {
            Some(Cmd::Expose { acme, email, no_tls, .. }) => {
                assert!(acme, "--acme 必须落到 Cmd::Expose.acme");
                assert_eq!(email.as_deref(), Some("ops@example.com"), "--email 值必须原样带到编排层");
                assert!(!no_tls);
            }
            _ => panic!("解析出了别的子命令"),
        }
        let plain = Cli::try_parse_from([
            "panel", "expose", "-d", "panel.example.com", "-a", "203.0.113.0/24", "--no-tls",
        ]).expect("--no-tls 必须能解析");
        assert!(matches!(plain.cmd, Some(Cmd::Expose { no_tls: true, .. })),
            "--no-tls 必须落到 Cmd::Expose.no_tls，否则又是只改文案的假控制");
        assert!(Cli::try_parse_from(["panel", "expose", "--email", "ops@example.com"]).is_err(),
            "--email 离开 --acme 必须被 clap 拒绝（requires 绑死两者）");
    }
}

#[cfg(test)]
mod restore_cli_tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("panel-rstdb-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn only_db_artifacts_pass_the_gate() {
        assert!(is_db_artifact_name("plan1-1700000000.db"));
        assert!(is_db_artifact_name("plan1-1700000000.db.enc"));
        assert!(!is_db_artifact_name("plan1-1700000000.tar.gz"), "站点归档不能盖到 panel.db");
        assert!(!is_db_artifact_name("plan1-1700000000.tar.gz.enc"));
        assert!(!is_db_artifact_name("panel.db.bak"));
    }

    #[test]
    fn atomic_replace_swaps_content_and_clears_wal_and_shm() {
        let d = tmp("swap");
        let db = d.join("panel.db");
        let src = d.join("art.db");
        std::fs::write(&db, b"OLD-DB").unwrap();
        std::fs::write(d.join("panel.db-wal"), b"STALE-WAL").unwrap();
        std::fs::write(d.join("panel.db-shm"), b"STALE-SHM").unwrap();
        std::fs::write(&src, b"NEW-DB").unwrap();

        atomic_replace_db(&src, &db).unwrap();

        assert_eq!(std::fs::read(&db).unwrap(), b"NEW-DB", "主库必须被替换");
        assert!(!d.join("panel.db-wal").exists(), "旧 WAL 必须删掉，否则会回放到新库");
        assert!(!d.join("panel.db-shm").exists(), "旧 SHM 必须删掉");
        assert!(!d.join("panel.db.restore-tmp").exists(), "临时文件不能留下");
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod expose_tests {
    /// 域名校验与脚本 `validate_domain` 同款规则，必须拒绝非法输入。
    #[test]
    fn domain_validation_rejects_bad_input() {
        assert!(super::validate_expose_domain("panel.example.com").is_ok());
        assert!(super::validate_expose_domain("example.com").is_ok());
        assert!(super::validate_expose_domain("a.b").is_ok());
        assert!(super::validate_expose_domain("example").is_err(), "单级域名必须拒");
        assert!(super::validate_expose_domain("1.2.3.4").is_err(), "纯 IP 当域名必须拒（顶级域含数字）");
        assert!(super::validate_expose_domain("-x.example.com").is_err(), "段首连字符必须拒");
        assert!(super::validate_expose_domain("x-.example.com").is_err(), "段尾连字符必须拒");
        assert!(super::validate_expose_domain("a..b").is_err(), "空段必须拒");
    }

    /// CIDR 校验：IPv4 正常放行；掩码 0（0.0.0.0/0）与 IPv6 必须拒。
    #[test]
    fn cidr_validation_rejects_open_and_ipv6() {
        assert!(super::validate_expose_cidr("203.0.113.0/24").is_ok());
        assert!(super::validate_expose_cidr("1.2.3.4/32").is_ok());
        assert!(super::validate_expose_cidr("192.168.1.5").is_ok(), "缺省掩码当 /32");
        assert!(super::validate_expose_cidr("0.0.0.0/0").is_err(), "掩码 0 = 不设限制，必须拒");
        assert!(super::validate_expose_cidr("2001:db8::/32").is_err(), "IPv6 必须拒");
        assert!(super::validate_expose_cidr("1.2.3.256/32").is_err(), "段超 255 必须拒");
        assert!(super::validate_expose_cidr("1.2.3/24").is_err(), "IPv4 必须四段");
        assert!(super::validate_expose_cidr("abc").is_err(), "非数字 IP 必须拒");
    }

    /// 接线守卫：`panel expose` 必须真的调到 expose 脚本（路径经 paths 抽象）、
    /// 且经 `Bin::Bash` argv 直传——删掉这条调用，子命令就成了"收下参数却不做事"
    /// 的命令行版假控制。判据指向生产段（剔测试与注释）。
    #[test]
    fn expose_arm_invokes_script_via_bash() {
        let src = include_str!("main.rs");
        let prod = panel_testutil::production_source(src);
        assert!(prod.contains("Cmd::Expose"), "Cmd 枚举必须声明 Expose 变体");
        assert!(
            prod.contains("panel_os::paths::panel_expose_script_path()"),
            "expose 必须经由 paths 抽象定位脚本（业务层不得硬编码安装路径，门禁 [3]）"
        );
        assert!(
            prod.contains("panel_os::run_sync(panel_os::Bin::Bash"),
            "expose 必须经 Bin::Bash argv 直传调脚本（不得 shell 拼字符串）"
        );

        // ⚠ 上面三条断的都是**辅助函数** `invoke_expose` 里的事，而 arm 已经搬进
        //   `cmd/security.rs`。只守上面三条就等于只证明"工具还在"，"arm 还调它"
        //   没人钉——把 arm 里两支 `invoke_expose(..)` 删掉，上面三条照样全绿。
        //   故补一支计数断言：--uninstall 透传 + 正常签发，恰好两支。
        let arm = panel_testutil::production_source(include_str!("cmd/security.rs"));
        assert_eq!(
            arm.matches("invoke_expose(").count(),
            2,
            "expose 两条路径（--uninstall 透传 / 正常签发）都必须经 invoke_expose 调脚本"
        );
    }

    /// 接线守卫：serve 在 `localhost_only` 时必须打印"仅本机访问"横幅并提示
    /// `sudo panel expose`——这是小白困惑的根因修复（装完以为能 IP:端口 访问）。
    /// 判据指向生产段，避免重复实现时把横幅删了还全绿。
    #[test]
    fn serve_prints_localhost_only_banner() {
        // 判据跟着被检查的那份文件走：横幅在 cmd/serve.rs。
        // ⚠ 必须计数而不是 contains：`sudo panel expose` 在 main.rs 另有 4 处
        //   （Expose arm 的 println、改 bind 的拒绝文案、帮助文本两行），
        //   所以旧版在 main.rs 上做 contains **从来没检查过 serve**——把 serve 里
        //   的横幅整段删掉它照样绿。这是拆分时「没红的守卫」暴露出来的存量假绿。
        let src = include_str!("cmd/serve.rs");
        let prod = panel_testutil::production_source(src);
        assert_eq!(
            prod.matches("sudo panel expose").count(),
            1,
            "serve 在 localhost_only 时必须且只提示一次 `sudo panel expose`，否则小白仍以为能 IP:端口 访问"
        );
    }

    /// 自身可达性保护：改端口必须快照 + 回滚 + 验证 + 显式确认，四者缺一就会
    /// 重演"改完把自己踢下线"。判据指向生产段（剔注释与 test 块）。
    #[test]
    fn set_port_has_reachability_guard() {
        let prod = panel_testutil::production_source(include_str!("main.rs"));
        let start = prod.find("fn do_set_port").expect("do_set_port 必须存在");
        let end = prod.find("fn do_set_bind").expect("do_set_bind 必须存在");
        let body = &prod[start..end];
        assert!(body.contains("snapshot_config("), "改端口前必须快照 config.toml");
        assert!(body.contains("restore_config_from_snapshot("), "写配置失败必须回滚");
        assert!(body.contains("apply_network_change("), "改后必须重启+验证可达+失败回滚");
        assert!(body.contains("yes"), "改端口必须显式 --yes 二次确认");
    }

    #[test]
    fn set_bind_has_reachability_guard() {
        let prod = panel_testutil::production_source(include_str!("main.rs"));
        let start = prod.find("fn do_set_bind").expect("do_set_bind 必须存在");
        let end = prod.find("enum RestartOutcome").expect("RestartOutcome 必须存在");
        let body = &prod[start..end];
        assert!(body.contains("snapshot_config("), "改 bind 前必须快照 config.toml");
        assert!(body.contains("restore_config_from_snapshot("), "写配置失败必须回滚");
        assert!(body.contains("apply_network_change("), "改后必须重启+验证可达+失败回滚");
    }

    /// 旧版 restart 只 eprintln 后返回 Ok，回滚逻辑永远收不到失败信号。
    #[test]
    fn restart_reports_failure_instead_of_swallowing() {
        let prod = panel_testutil::production_source(include_str!("main.rs"));
        let start = prod.find("fn restart_panel_service").expect("restart_panel_service 必须存在");
        let end = prod.find("fn run_menu").expect("run_menu 必须存在");
        let body = &prod[start..end];
        assert!(body.contains("RestartOutcome::Restarted"), "真重启必须返回 Restarted 供上层验证");
        assert!(body.contains("Err(PanelError::Command"), "重启失败必须返回 Err，否则回滚永不触发");
    }

    #[test]
    fn reachable_host_selects_loopback_when_local_only() {
        assert_eq!(super::reachable_host("0.0.0.0", true), "127.0.0.1");
        assert_eq!(super::reachable_host("0.0.0.0", false), "127.0.0.1");
        assert_eq!(super::reachable_host("::1", true), "127.0.0.1");
        assert_eq!(super::reachable_host("::1", false), "[::1]");
        assert_eq!(super::reachable_host("10.0.0.5", false), "10.0.0.5");
    }

    /// `write` 只声明不接线会被 clippy dead_code 拦；但接到错误的目录 / 写回 config
    /// 仍是真泄密。钉死：CLI 生产分支真调用 + stdin 输入 + 按配置 [paths].data 定位。
    #[test]
    fn metrics_token_writer_is_wired_to_cli() {
        let prod = panel_testutil::production_source(include_str!("main.rs"));
        assert!(prod.contains("ConfigSet::MetricsToken"), "CLI 必须暴露 metrics-token 子命令");
        assert!(prod.contains("metrics_token_state::write("), "CLI 必须真调用 write");
        assert!(prod.contains("metrics_token_state::state_path("), "提示路径须指向真实写入目标");
        let start = prod.find("fn do_set_metrics_token").expect("do_set_metrics_token 必须存在");
        let end = prod.find("fn restart_panel_service").expect("restart_panel_service 必须存在");
        let body = &prod[start..end];
        assert!(body.contains("stdin()"), "token 必须从 stdin 读，位置参数会进 shell history");
        assert!(body.contains("load_cfg("), "必须按 [paths].data 定位，不能用默认目录");
        assert!(!body.contains("write_config_key"), "绝不写回被 git 跟踪的 config.toml");
    }

    /// 档位探测必须按宿主在线核数判档：panel.service 的 CPUQuota=20% 会把 2 核
    /// 机器报成 1 核，`Tier::detect` 的 cpus<=1 随即把 16G/2 核判成 nano，连带
    /// 关掉历史落盘。判据指向生产段（剔注释），并钉死两种口径确实落不同档位。
    #[test]
    fn tier_detection_uses_host_wide_cpu_count() {
        let prod = panel_testutil::production_source(include_str!("main.rs"));
        let start = prod.find("fn detect_tier").expect("detect_tier 必须存在");
        let end = prod[start..].find("\nfn ").map(|i| start + i).unwrap_or(prod.len());
        let body = &prod[start..end];
        assert!(body.contains("os.online_cpu_count()"),
            "档位探测必须取宿主在线核数，不能用配额核数");
        assert!(!body.contains("host_profile().1"),
            "档位探测不得取 host_profile().1（CPUQuota 会把 2 核压成 1 核）");

        // 行为对照：同一台 16G 机器，配额口径（1 核）落 nano，在线口径（2 核）落 small
        let cfg = super::Config::default();
        assert_eq!(cfg.tier(16384, 1), super::Tier::Nano, "1 核口径确实会误判 nano");
        assert_eq!(cfg.tier(16384, 2), super::Tier::Small, "2 核口径应判 small");
    }
}
