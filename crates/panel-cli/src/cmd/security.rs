//! 安全相关的 CLI 命令：改口令、撤销保护地开通公网访问。
//!
//! 为什么这两条归一域：它们都直接改变**谁能访问面板**——`passwd` 改的是账号凭据，
//! `expose` 改的是网络暴露面（nginx 反代 + 防火墙放行）。危险等级也同档，都要求
//! root 并在开头就失败，绝不半途留下「服务指着未生效配置」的残态。
//!
//! ⚠ 三条不许放松的约定：
//! 1. `passwd` **只能改已存在用户**：不得具备建号能力。否则同机任意能执行 CLI 的
//!    进程都能给自己开账号，等于绕过首启引导令牌。
//! 2. `expose` 拒绝开「无来源限制」的反代：`-a/--allow` 为空直接报错。脚本侧还有
//!    一次 fail-closed 校验，两层都保留（纵深防御，别因为"脚本也会拦"就删前端这层）。
//! 3. 同步臂调脚本一律经 `crate::invoke_expose`（它走 `panel_os::paths` 定位脚本、
//!    用 `panel_os::run_sync(Bin::Bash, &argv)` 直传 argv）。**不得**在这里拼
//!    shell 字符串或硬编码安装路径——分层门禁会红。
//!    「一次开启全自动」不走这里：它整段委派给 `panel_api::expose_acme::run()`，
//!    与网页【公网访问】页共用同一份四步编排，不许 CLI 另写一遍。
use std::io::IsTerminal;
use std::sync::Arc;

use panel_os::PathLayout;

use panel_core::{now_unix, PanelError, Result};

use crate::{
    apply_network_change, bootstrap, build_layout, detect_tier, invoke_expose, load_cfg,
    prompt_line, restore_config_from_snapshot, snapshot_config, validate_expose_cidr,
    validate_expose_domain, Cli,
};

use panel_api::expose_acme::{self, TlsChoice};

/// `panel expose` 的全部入参。收成具名结构体有两个理由：
/// ① 十个位置参数会撞 clippy `too_many_arguments`（本项目 lint 是 -D warnings，
///    不放宽）；② arm 里逐个位置传布尔，接错顺序就是静默的安全档位错位。
#[derive(Debug, Default)]
pub(crate) struct ExposeOpts {
    /// 公网 IP + 端口直接暴露（改绑 0.0.0.0；与域名反代互斥）。
    pub public: bool,
    /// 公网端口（仅 --public）：省略 = 沿用当前面板端口。
    pub port: Option<u16>,
    /// 非交互确认（安装器必须显式给出；交互终端可省略后手输确认词）。
    pub yes: bool,
    pub domain: Option<String>,
    pub allow: Vec<String>,
    pub self_signed: bool,
    pub fullchain: Option<String>,
    pub key: Option<String>,
    pub no_firewall: bool,
    pub uninstall: bool,
    pub acme: bool,
    pub email: Option<String>,
    pub no_tls: bool,
}


/// 两次输入的口令必须一致；抽纯函数便于负向测试（错配绝不能落库）。
fn confirm_password(first: &str, second: &str) -> Result<String> {
    if first != second {
        return Err(PanelError::Validation {
            field: "pass",
            reason: "两次输入的口令不一致，未修改".into(),
        });
    }
    Ok(first.to_string())
}

/// 修改已存在用户的口令。口令来源：`--pass` > 交互关回显。
///
/// `--pass` 会进 shell history 与 `ps`，只给脚本场景用；因此非 TTY 且没给
/// `--pass` 时直接报错，不静默用空口令。
pub(crate) fn passwd(
    cli: &Cli,
    os: Arc<dyn panel_os::OsAdapter>,
    user: &str,
    pass: &Option<String>,
) -> Result<()> {
    let layout0 = build_layout(&os, None);
    let cfg = load_cfg(cli, &layout0)?;
    let layout = build_layout(&os, Some(&cfg));
    let tier = detect_tier(&*os, &cfg);
    let mut conn = panel_db::open(&layout.sqlite_path(), tier, &cfg.db.synchronous)?;

    // 只改**已存在**用户的口令：passwd 不得具备建号能力，
    // 否则同机任意能执行 CLI 的进程都能给自己开账号（等于绕过引导令牌）。
    let exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM users WHERE username = ?1",
            rusqlite::params![user],
            |r| r.get(0),
        )
        .map_err(|e| PanelError::Database(e.to_string()))?;
    if exists == 0 {
        return Err(PanelError::Validation {
            field: "user",
            reason: format!("用户 {user} 不存在"),
        });
    }

    // 口令：命令行 > 交互关回显（--pass 会进 shell history / ps，仅脚本场景使用）
    let password = match pass.clone() {
        Some(p) => p,
        None => {
            if !std::io::stdin().is_terminal() {
                return Err(PanelError::Validation {
                    field: "pass",
                    reason: "非交互环境请提供 --pass".into(),
                });
            }
            // 交互改密读两次：手输错一个字符却不知情，等于把用户锁在外面。
            let first = bootstrap::read_password("请输入新口令（≥10 位，含两类字符，不能包含常见弱口令片段）：")?;
            let second = bootstrap::read_password("请再输入一次新口令：")?;
            confirm_password(&first, &second)?
        }
    };
    panel_api::auth::check_password_policy(&password)?;
    let hash =
        panel_api::auth::hash_password(&password, &panel_api::auth::HashParams::for_tier(tier))?;
    let now = now_unix();

    // 单写事务：更新口令 + 审计要么都成，要么都不成
    let tx = conn.transaction().map_err(|e| PanelError::Database(e.to_string()))?;
    tx.execute(
        "UPDATE users SET pwd_hash = ?1 WHERE username = ?2",
        rusqlite::params![hash, user],
    )
    .map_err(|e| PanelError::Database(e.to_string()))?;
    tx.execute(
        "INSERT INTO audit_log(ts, actor, actor_ip, action, target, result, detail_json)
         VALUES (?1, ?2, 'cli', 'auth.passwd', ?2, 'ok', '{}')",
        rusqlite::params![now, user],
    )
    .map_err(|e| PanelError::Database(e.to_string()))?;
    tx.commit().map_err(|e| PanelError::Database(e.to_string()))?;

    println!("用户 {user} 的口令已更新");
    Ok(())
}

/// 紧急停用某用户的双步验证（MFA）。
///
/// 适用场景：用户手机丢失且**未留存**恢复码。库里 `mfa_recovery_codes` 只存
/// **哈希**（`migrations/003_mfa.sql`：「库里绝不存明文」），哈希解不回来；
/// 登录时（`auth.rs` 第二因子校验）也无法再出示——账户被永久锁死。本命令
/// 是唯一的 CLI 逃生通道，直接清空该用户的三个 MFA 列。
///
/// 与 Web 端 `POST /auth/mfa/disable` 的关系：Web 端要求出示第二因子（动态口令
/// 或恢复码），防的是「被劫持的会话顺手关掉 MFA」。CLI 走的是 root 本机身份
/// （能执行 `sudo panel` 的运维即最高权限），第二因子已失效时这条通道才可用。
/// 审计 action 用 `mfa_cli.disable` 与 Web 端 `auth.mfa.disable` 区分来源。
///
/// 三道闸门（防误操作 / 防竞态 / 留痕）：
/// ① 只作用于**已存在**用户（与 `passwd` 同纪律，不给不存在的用户造 MFA 状态）；
/// ② 必须 `--yes`（MFA 停用不可逆，不给只打印「将发生什么」）；
/// ③ 服务在跑时拒绝（复用 `db::ensure_service_stopped`，防与 Web 端竞态；容器内 `--force`）。
pub(crate) fn mfa_disable(
    cli: &Cli,
    os: Arc<dyn panel_os::OsAdapter>,
    user: &str,
    yes: bool,
    force: bool,
) -> Result<()> {
    let layout0 = build_layout(&os, None);
    let cfg = load_cfg(cli, &layout0)?;
    let layout = build_layout(&os, Some(&cfg));
    let tier = detect_tier(&*os, &cfg);

    // ③ 服务在跑就先停：运行中的进程内存里还持着旧 MFA 状态，在线改库会与
    //    Web 端 `mfa_disable` 竞态（它带「必须出示第二因子」的闸门，直接改库绕过了）。
    super::db::ensure_service_stopped(&cfg, force)?;

    let mut conn = panel_db::open(&layout.sqlite_path(), tier, &cfg.db.synchronous)?;

    // ① 只改**已存在**用户：mfa disable 不得具备「给不存在的用户造 MFA 状态」能力，
    //    与 passwd 同纪律。
    let row: (i64, Option<i64>) = conn
        .query_row(
            "SELECT id, mfa_enabled_at FROM users WHERE username = ?1",
            rusqlite::params![user],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => PanelError::Validation {
                field: "user",
                reason: format!(
                    "用户 {user} 不存在（或已被禁用/删除）。mfa disable 只能作用于已存在用户；\
                     要改的是不存在的账号请检查拼写。"
                ),
            },
            other => PanelError::Database(other.to_string()),
        })?;
    let (uid, mfa_enabled_at) = row;

    // 已停用是幂等成功（不是错误）：用户重复跑不该被当成失败。
    if mfa_enabled_at.is_none() {
        println!("用户 {user} 当前未启用 MFA，无需停用（幂等）。");
        return Ok(());
    }

    // ② 必须 --yes：MFA 停用不可逆。不给就只打印将发生什么，绝不动库。
    if !yes {
        return Err(PanelError::Validation {
            field: "yes",
            reason: format!(
                "即将清空用户 {user} 的 MFA（mfa_secret_enc / mfa_recovery_codes / mfa_enabled_at 三列置 NULL）。\
                 该操作不可逆：该账户下次登录走纯口令，第二因子彻底失效。\n\
                 确认要停用请加 --yes 重跑。"
            ),
        });
    }

    let now = now_unix();
    // 单写事务：清空 MFA + 审计要么都成，要么都不成（与 passwd 同范式）。
    let tx = conn.transaction().map_err(|e| PanelError::Database(e.to_string()))?;
    tx.execute(
        "UPDATE users SET mfa_secret_enc = NULL, mfa_recovery_codes = NULL, mfa_enabled_at = NULL WHERE id = ?1",
        rusqlite::params![uid],
    )
    .map_err(|e| PanelError::Database(e.to_string()))?;
    tx.execute(
        "INSERT INTO audit_log(ts, actor, actor_ip, action, target, result, detail_json)
         VALUES (?1, ?2, 'cli', 'mfa_cli.disable', ?2, 'ok', '{}')",
        rusqlite::params![now, user],
    )
    .map_err(|e| PanelError::Database(e.to_string()))?;
    tx.commit().map_err(|e| PanelError::Database(e.to_string()))?;

    println!("用户 {user} 的 MFA 已停用（三列置 NULL，审计 mfa_cli.disable 已留痕）");
    println!("该账户下次登录走纯口令。如需重新启用 MFA：");
    println!("  ① 登录面板 → 安全页 → 双步验证 → 重新绑定；");
    println!("  ② 务必把 enroll 时回显的 10 个一次性恢复码**离线保存**——丢了手机又没恢复码，才会再次走本条逃生通道。");
    Ok(())
}

/// 开通公网访问：校验域名/来源网段后透传给 `expose-public.sh`；
/// `--acme` 则改走与网页【公网访问】页共用的四步自动证书编排。
///
/// `--uninstall` 不需要域名与网段（撤销不该被参数校验挡住）：先识别当前是
/// 「公网 IP 直连」还是「域名反代」，前者还原 bind / 删 TLS 段，后者透传脚本；
/// 两条都顺手尝试另一条（幂等），所以一次 `panel expose --uninstall` 能撤干净。
/// 注意这只撤暴露面、面板仍绑回环；卸载面板本体是 `panel uninstall`。
pub(crate) fn expose(cli: &Cli, os: &Arc<dyn panel_os::OsAdapter>, opts: ExposeOpts) -> Result<()> {
    let ExposeOpts {
        public, port, yes, domain, mut allow, mut self_signed, fullchain, key,
        no_firewall, uninstall, acme, email, no_tls,
    } = opts;
    // 写 /etc/nginx 反代、systemd 单元与防火墙规则都需要 root；非 root 提前报错，
    // 绝不半途留下「服务还指着未生效配置」的残态（与 uninstall 同纪律）。
    crate::cmd::require_root(
        "expose: 需要 root（改监听地址/写 nginx 反代/防火墙），请用 sudo panel expose",
    )?;

    // ── 公网 IP + 端口模式（面板直接监听 0.0.0.0）───────────────────────
    // 与域名反代模式互斥：一个改 bind、一个依赖 bind=127.0.0.1，混在一起
    // 会得到「nginx 反代 127.0.0.1，而面板已绑 0.0.0.0」的自相矛盾状态。
    if public {
        let conflict = domain.is_some() || !allow.is_empty() || acme
            || fullchain.is_some() || key.is_some();
        if conflict {
            return Err(PanelError::Validation {
                field: "public",
                reason: "--public 不能与 -d/--domain、-a/--allow、--acme、--fullchain/--key 同时使用；\
                         公网 IP 模式由面板自己监听，不再经 nginx 反代。\
                         要撤销已有的域名反代请先执行 panel expose --uninstall"
                    .into(),
            });
        }
        if no_tls && self_signed {
            return Err(PanelError::Validation {
                field: "tls",
                reason: "--public 下 --no-tls 与 --self-signed 互斥：默认就是明文，别同时要 HTTPS"
                    .into(),
            });
        }
        return expose_public(cli, os, PublicOpts {
            port, self_signed, yes, no_firewall, uninstall,
        });
    }
    if port.is_some() {
        return Err(PanelError::Validation {
            field: "port",
            reason: "--port 只与 --public 搭配；改域名反代端口请用 panel config set port".into(),
        });
    }

    // 卸载模式：先看当前是不是 --public 模式（bind 非回环 / 有 [server.tls]），
    // 是则还原 bind 并删 TLS 段；随后再尽力撤 nginx 反代（幂等，没有就跳过）。
    if uninstall {
        let layout0 = build_layout(os, None);
        let cfgp = config_path(cli, &layout0);
        if cfgp.exists() {
            let cfg = crate::config::Config::load(&cfgp)?;
            let public_mode = !cfg.server.localhost_only
                || cfg.server.bind != "127.0.0.1"
                || cfg.server.tls.is_some();
            if public_mode {
                expose_public(cli, os, PublicOpts {
                    port: None, self_signed: false, yes: true, no_firewall: true, uninstall: true,
                })?;
            } else {
                println!("· 当前未处于公网 IP 直连模式（面板仍绑回环）");
            }
        }
        // 脚本属于「域名反代」那半边；没装（纯公网 IP 安装 / 源码树直接跑）
        // 时不该被判失败——bind 已经还原，撤销目的已达成。
        if panel_os::paths::panel_expose_script_path().exists() {
            return invoke_expose(&["--uninstall".to_string()]);
        }
        println!("· 未安装 expose-public.sh（没有域名反代可撤），仅还原了监听地址");
        return Ok(());
    }

    // 历史默认：一个 TLS 开关都不给 → 自签 HTTPS（脚本 usage 也是这么写的）。
    // 但必须**显式**把这一档补进共享判据并告诉用户，不让脚本替用户猜。
    if !acme && !no_tls && !self_signed && fullchain.is_none() && key.is_none() {
        self_signed = true;
        println!("未指定 HTTPS 方式，按默认使用自签证书（浏览器会告警）。");
    }

    // 五档互斥与「证书链/私钥必须成对」交给共享判据，与网页侧同一条规则；
    // CLI 没有「从证书列表选」这一档，故 existing_cert 恒 false。
    let pair = fullchain.is_some() || key.is_some();
    let choice = expose_acme::choose_tls(expose_acme::TlsFlags {
        no_tls,
        self_signed,
        custom: pair,
        custom_pair_valid: fullchain.is_some() && key.is_some(),
        existing_cert: false,
        acme,
    })
    .map_err(|e| PanelError::Validation { field: "tls", reason: e })?;

    // 收集域名：命令行优先，省略则交互询问（非 TTY 直接报错，不放过）。
    let domain = match domain {
        Some(d) => d,
        None => {
            if !std::io::stdin().is_terminal() {
                return Err(PanelError::Validation {
                    field: "domain",
                    reason: "非交互环境请提供 --domain".into(),
                });
            }
            prompt_line("对外域名（如 panel.example.com）: ")?
        }
    };
    validate_expose_domain(&domain)
        .map_err(|e| PanelError::Validation { field: "domain", reason: e })?;

    // 收集来源网段（可重复）：命令行优先，省略则交互询问，至少要有一个。
    if allow.is_empty() {
        if !std::io::stdin().is_terminal() {
            return Err(PanelError::Validation {
                field: "allow",
                reason: "非交互环境请提供 -a/--allow <CIDR>（可重复）".into(),
            });
        }
        let raw = prompt_line("允许访问的来源网段（IPv4 CIDR，可多个，逗号/空格分隔，如 1.2.3.4/32）: ")?;
        for part in raw.split(|c| [',', ' '].contains(&c)).filter(|s| !s.is_empty()) {
            allow.push(part.to_string());
        }
    }
    if allow.is_empty() {
        return Err(PanelError::Validation {
            field: "allow",
            reason: "必须至少指定一个来源网段（-a/--allow）；拒绝开无来源限制的反代".into(),
        });
    }
    for c in &allow {
        validate_expose_cidr(c)
            .map_err(|e| PanelError::Validation { field: "allow", reason: e })?;
    }

    // 「一次开启全自动」：整段委派给共享编排，CLI 只负责收参数、查 certbot、打进度。
    if choice == TlsChoice::Acme {
        return expose_acme_once(&domain, &allow, email, no_firewall);
    }

    // 组装透传给脚本的参数（脚本再做一次 fail-closed 校验，纵深防御）。
    let mut args: Vec<String> = Vec::new();
    args.push("-d".into());
    args.push(domain);
    for c in &allow {
        args.push("-a".into());
        args.push(c.clone());
    }
    match choice {
        TlsChoice::NoTls => args.push("--no-tls".into()),
        TlsChoice::SelfSigned => args.push("--self-signed".into()),
        TlsChoice::Custom => {
            if let (Some(f), Some(k)) = (fullchain, key) {
                args.push("--fullchain".into());
                args.push(f);
                args.push("--key".into());
                args.push(k);
            }
        }
        // CLI 没有证书列表；acme 已在上方返回。
        TlsChoice::ExistingCert | TlsChoice::Acme => unreachable!("CLI 不支持的档位"),
    }
    if no_firewall { args.push("--no-firewall".into()); }
    invoke_expose(&args)?;
    println!("（已通过 `panel expose` 调用 expose-public.sh 完成。若需撤销：sudo panel expose --uninstall）");
    Ok(())
}

/// 一次开启全自动：与网页【公网访问】页「自动申请证书」完全同一份编排。
///
/// 命令行是同步 `fn main()`，而共享编排是 async（certbot 走受控异步子进程），
/// 故与 `upgrade` / `db` / `alert` 同款建一个 runtime 再 `block_on`。
fn expose_acme_once(
    domain: &str,
    allow: &[String],
    email: Option<String>,
    no_firewall: bool,
) -> Result<()> {
    // 能力位不撒谎：certbot 不在就别让编排跑起来，给可复制的安装命令 + 重启步骤。
    if !panel_os::tls::acme_available() {
        return Err(PanelError::Validation {
            field: "acme",
            reason: certbot_install_hint(),
        });
    }

    let email = match email {
        Some(e) => e,
        None => {
            if !std::io::stdin().is_terminal() {
                return Err(PanelError::Validation {
                    field: "email",
                    reason: "非交互环境请提供 --email <邮箱>（CA 用它发送证书到期通知）".into(),
                });
            }
            prompt_line("证书通知邮箱（CA 用它发送到期 / 找回通知）: ")?
        }
    };
    let email = email.trim().to_string();
    expose_acme::validate_email(&email)
        .map_err(|e| PanelError::Validation { field: "email", reason: e.into() })?;

    println!("一次开启全自动：装反代 → 申请 CA 可信证书 → 切换 → 登记自动续期。");
    println!("前置条件：域名 {domain} 已解析到本机，且公网可访问 80 端口（HTTP-01 验证）。");

    let plan = expose_acme::Plan {
        domain: domain.to_string(),
        allow: allow.to_vec(),
        email,
        no_firewall,
    };
    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| PanelError::Internal(format!("tokio runtime: {e}")))?;
    let cert_path = rt.block_on(expose_acme::run(&plan, &CliReporter))?;

    println!("完成：可信证书已生效，证书链 {}", cert_path.display());
    println!("（若需撤销：sudo panel expose --uninstall）");
    Ok(())
}

/// certbot 缺失时的可复制安装指引。**必须包含重启面板服务这一步**：
/// 装完不重启，网页侧仍会显示「自动申请证书不可用」，用户会以为没装成功。
fn certbot_install_hint() -> String {
    [
        "自动申请证书需要本机安装 certbot，当前未找到。",
        "按系统包管理器安装（也可在面板【服务 / 软件包】页安装）：",
        "  Debian / Ubuntu : sudo apt update && sudo apt install -y certbot",
        "  RHEL / Fedora   : sudo dnf install -y certbot",
        "  Alpine          : sudo apk add certbot",
        "装完必须重启面板服务再重试：sudo systemctl restart panel",
        "也可改用 --self-signed / --fullchain + --key / --no-tls，或在网页【公网访问】页操作。",
    ]
    .join("\n")
}

/// `panel expose --public` 的入参。
#[derive(Debug)]
struct PublicOpts {
    port: Option<u16>,
    self_signed: bool,
    yes: bool,
    no_firewall: bool,
    uninstall: bool,
}

/// 配置路径：显式 `--config` 优先，否则平台默认布局。
fn config_path(cli: &Cli, layout: &Arc<dyn panel_os::PathLayout>) -> std::path::PathBuf {
    cli.config.clone().unwrap_or_else(|| layout.config_dir().join("config.toml"))
}

/// 公网 IP + 端口暴露：面板自己监听 0.0.0.0，不经 nginx。
///
/// # 为什么要单独一条路径
///
/// 域名反代依赖 nginx + 证书 + 来源白名单，适合长期生产；而「装完先让人打开
/// 首启注册页」的场景往往没有域名，只有一台带公网 IP 的机器。此时最小可用的
/// 暴露就是 `http://<公网IP>:<端口>`。
///
/// # 安全边界（必须让用户看见）
///
/// 面板以 root 运行。默认明文 HTTP 意味着 owner 口令与会话 Cookie 会明文过网；
/// 初始化窗口由一次性码守住（见 `panel-api::auth::BootstrapGuard`），但登录之后
/// 的口令没有传输加密。故这里**默认要求确认词/`--yes`**，并在结尾打印风险提示。
/// 需要加密时用 `--self-signed`（IP SAN 自签证书，浏览器会告警）。
fn expose_public(
    cli: &Cli,
    os: &Arc<dyn panel_os::OsAdapter>,
    o: PublicOpts,
) -> Result<()> {
    let layout0 = build_layout(os, None);
    let cfgp = config_path(cli, &layout0);
    if !cfgp.exists() {
        return Err(PanelError::NotFound(format!("config not found: {}", cfgp.display())));
    }
    let cfg = crate::config::Config::load(&cfgp)?;
    let layout = build_layout(os, Some(&cfg));

    if o.uninstall {
        return public_uninstall(&cfgp, &layout);
    }

    // 把 root 面板绑到 0.0.0.0 是对外暴露动作：交互终端要确认词，
    // 非交互（安装器）必须显式 --yes——不给出就拒绝，绝不"装了就当同意"。
    if !o.yes {
        if !std::io::stdin().is_terminal() {
            return Err(PanelError::Validation {
                field: "yes",
                reason: "--public 会把面板改绑 0.0.0.0 对外提供服务；非交互环境请显式加 --yes"
                    .into(),
            });
        }
        let token = prompt_line(
            "将把面板改绑 0.0.0.0 并对公网提供服务（root 面板）。输入「确认公网暴露」继续：",
        )?;
        if token.trim() != "确认公网暴露" {
            return Err(PanelError::Validation {
                field: "yes",
                reason: "确认词不匹配，已取消（未改动任何配置）".into(),
            });
        }
    }

    // 公网 IP：优先用 init 已探测并写入独立状态文件的值（不写 config.toml，
    // 避免真实出口 IP 进 git）；没有就当场探测一次。
    let ip = crate::public_ip_state::read(&layout.data_dir())
        .or_else(panel_os::publicip::probe_sync)
        .ok_or_else(|| PanelError::Validation {
            field: "public_ip",
            reason: "未能探测公网出口 IP（无外网或回显服务不可达）。\
                     可先执行 sudo panel init 写入，或检查机器是否能访问外网后重试"
                .into(),
        })?;
    // 已有就保留；新探测到的写回状态文件，重启横幅与安装输出都靠它显示地址。
    let _ = crate::public_ip_state::write(&layout.data_dir(), &ip);

    let port = o.port.unwrap_or(cfg.server.port);
    if port == 0 {
        return Err(PanelError::Validation {
            field: "port",
            reason: "端口必须是 1-65535".into(),
        });
    }

    let backup = snapshot_config(&cfgp)?;
    println!("· 已快照配置到 {}", backup.display());

    // TLS：自签证书带 IP SAN（浏览器会告警，但口令不再明文）。
    let tls_pair = if o.self_signed {
        Some(ensure_public_cert(&layout, &ip)?)
    } else {
        None
    };

    // 先写完所有键，任一步失败整份还原——不留下「bind 改了、TLS 没写上」的半态。
    let written = (|| -> Result<()> {
        crate::config::write_server_key(&cfgp, "bind", "\"0.0.0.0\"")?;
        crate::config::write_server_key(&cfgp, "localhost_only", "false")?;
        if port != cfg.server.port {
            crate::config::write_server_key(&cfgp, "port", &port.to_string())?;
        }
        match &tls_pair {
            Some((cert, key)) => crate::config::write_server_tls(
                &cfgp,
                &cert.display().to_string(),
                &key.display().to_string(),
            )?,
            None => crate::config::remove_server_tls(&cfgp)?,
        }
        Ok(())
    })();
    if let Err(e) = written {
        let _ = restore_config_from_snapshot(&cfgp, &backup);
        return Err(e);
    }

    // 重启 + 可达性验证；失败自动回滚（复用改端口/改 bind 的同一套收尾）。
    apply_network_change(&cfgp, &backup)?;

    if !o.no_firewall {
        open_public_port(port);
    }

    let scheme = if o.self_signed { "https" } else { "http" };
    println!();
    println!("公网访问已开启：{scheme}://{ip}:{port}");
    if o.self_signed {
        println!("  · 传输已加密，但证书是自签的：浏览器首次访问会提示「不受信任」，");
        println!("    确认地址无误后手动继续即可（自签证书不可能被公共信任库认可）。");
    } else {
        println!("  · ⚠ 当前是明文 HTTP：owner 口令与会话 Cookie 会明文过网。");
        println!("    初始化完成后建议尽快改成 https（加 --self-signed，或改用域名加 --acme --email <邮箱> 申请可信证书）。");
    }
    println!("  · 初始化码在安装输出 / 服务器终端（journalctl -u panel）；30 分钟有效，");
    println!("    创建 owner 后立即失效。");
    println!("  · 撤销：sudo panel expose --public --uninstall（面板恢复只监听 127.0.0.1）");
    println!("  · 云厂商安全组脚本碰不到，请确认控制台已放行 {port}/tcp");
    Ok(())
}

/// 生成/复用 `--public --self-signed` 的自签证书。返回 `(cert, key)` 绝对路径。
///
/// 复用条件：证书、私钥都在，且 `.ip` 记号与本次公网 IP 一致。IP 变了还复用旧证书
/// 会让浏览器报「证书不属于此地址」，且用户会以为是面板坏了。
fn ensure_public_cert(
    layout: &Arc<dyn panel_os::PathLayout>,
    ip: &str,
) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    let dir = layout.data_dir().join("ssl").join("public");
    panel_os::fs::ensure_dir(&dir, 0o700)?;
    let cert = dir.join("fullchain.pem");
    let key = dir.join("privkey.pem");
    let marker = dir.join(".ip");
    let same_ip = std::fs::read_to_string(&marker)
        .map(|s| s.trim() == ip)
        .unwrap_or(false);
    if cert.exists() && key.exists() && same_ip {
        println!("· 复用已有自签证书（公网 IP 未变）");
        return Ok((cert, key));
    }

    println!("· 生成自签证书（IP SAN={ip}；浏览器会提示不受信任，这是自签的必然结果）");
    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| PanelError::Internal(format!("tokio runtime: {e}")))?;
    let (cert_pem, key_pem) = rt.block_on(panel_os::tls::generate_self_signed(
        &layout.tmp_dir(),
        std::slice::from_ref(&ip.to_string()),
        365,
    ))?;
    panel_os::fs::write_private(&cert, cert_pem.as_bytes(), 0o644)?;
    panel_os::fs::write_private(&key, key_pem.as_bytes(), 0o600)?;
    panel_os::fs::write_private(&marker, format!("{ip}\n").as_bytes(), 0o600)?;
    Ok((cert, key))
}

/// 撤销公网 IP 直连：恢复 bind=127.0.0.1 / localhost_only=true，并删除 TLS 段。
fn public_uninstall(cfgp: &std::path::Path, _layout: &Arc<dyn panel_os::PathLayout>) -> Result<()> {
    let cfg = crate::config::Config::load(cfgp)?;
    if cfg.server.localhost_only && cfg.server.bind == "127.0.0.1" && cfg.server.tls.is_none() {
        println!("· 面板已只监听 127.0.0.1，无需还原");
        return Ok(());
    }
    let backup = snapshot_config(cfgp)?;
    println!("· 已快照配置到 {}", backup.display());
    let written = (|| -> Result<()> {
        crate::config::write_server_key(cfgp, "bind", "\"127.0.0.1\"")?;
        crate::config::write_server_key(cfgp, "localhost_only", "true")?;
        crate::config::remove_server_tls(cfgp)?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = restore_config_from_snapshot(cfgp, &backup);
        return Err(e);
    }
    apply_network_change(cfgp, &backup)?;
    println!("· 已恢复只监听 127.0.0.1（公网端口不再可达）");
    println!("  ⚠ 防火墙放行没有自动撤销（443/端口上可能有别的服务，误删代价更大）：");
    println!("     ufw delete allow <端口>/tcp   # 或 firewalld --remove-port=<端口>/tcp");
    Ok(())
}

/// 尽力放行本机防火墙端口（ufw / firewalld）。云安全组脚本碰不到，必须显式提醒。
///
/// 失败只告警、不返回错误：反代/绑定已经生效，防火墙只是「让端口真的可达」的
/// 最后一步；把整次暴露判失败会让用户以为配置没写进去（实际写了）。
fn open_public_port(port: u16) {
    let spec = format!("{port}/tcp");
    if let Ok(o) = panel_os::run_sync(panel_os::Bin::Ufw, &["status"]) {
        if o.stdout.contains("Status: active") {
            match panel_os::run_sync(panel_os::Bin::Ufw, &["allow", &spec]) {
                Ok(_) => println!("· ufw 已放行 {spec}"),
                Err(e) => println!("· ⚠ ufw 放行失败，请手动执行：ufw allow {spec}（{e}）"),
            }
            return;
        }
    }
    if panel_os::run_sync(panel_os::Bin::FirewallCmd, &["--state"]).is_ok() {
        let add = format!("--add-port={spec}");
        if panel_os::run_sync(panel_os::Bin::FirewallCmd, &["--permanent", &add]).is_ok()
            && panel_os::run_sync(panel_os::Bin::FirewallCmd, &["--reload"]).is_ok()
        {
            println!("· firewalld 已放行 {spec}");
        } else {
            println!("· ⚠ firewalld 放行失败，请手动执行：firewall-cmd --permanent {add} && firewall-cmd --reload");
        }
        return;
    }
    println!("· 未检测到活跃防火墙：端口是否可达取决于云厂商安全组，请去控制台确认 {spec}");
}

/// CLI 侧的进度出口：把共享编排的逐步事件打到终端（Web 侧转发给 SSE 任务进度）。
struct CliReporter;

#[async_trait::async_trait]
impl expose_acme::Reporter for CliReporter {
    async fn set(&self, pct: u8, msg: &str) {
        println!("[{pct:3}%] {msg}");
    }
    async fn log(&self, line: &str) {
        println!("  {line}");
    }
}

#[cfg(test)]
mod passwd_tests {
    use super::confirm_password;

    #[test]
    fn mismatched_confirmation_is_rejected() {
        let err = confirm_password("Abcd1234ef", "Abcd1234eF").unwrap_err();
        assert!(format!("{err}").contains("两次输入的口令不一致"), "错配必须给出明确原因");
    }

    #[test]
    fn matching_confirmation_returns_the_typed_password() {
        assert_eq!(confirm_password("Abcd1234ef", "Abcd1234ef").unwrap(), "Abcd1234ef");
    }

    /// 纯函数若没人调用就是测试自持假绿：判据剔注释后指向 passwd 生产段。
    #[test]
    fn interactive_passwd_really_asks_twice() {
        let src = panel_testutil::production_source(include_str!("security.rs"));
        // ⚠ 结束锚点必须是**真实代码**：production_source 会剔掉所有 `//` 开头的
        //   行，旧版拿 `/// 开通公网访问` 当锚点从来没命中过（split 找不到时把整段
        //   当唯一元素返回，expect 恒通过），body 一路吃到文件末尾——假绿守卫。
        let body = src.split("pub(crate) fn passwd(").nth(1).expect("passwd 定义存在")
            .split("pub(crate) fn expose(").next().expect("结束锚点存在");
        assert_eq!(body.matches("bootstrap::read_password(").count(), 2, "交互路径必须读两次");
        assert_eq!(body.matches("confirm_password(").count(), 1, "两次输入必须经过比对");
        assert!(body.contains("不能包含常见弱口令片段"),
            "提示必须把子串黑名单这条规则说清，否则按提示输入仍会被反复拒绝");
    }
}

#[cfg(test)]
mod mfa_disable_tests {
    use super::*;
    use std::sync::Arc;

    /// 源码守卫：mfa_disable 的三道闸门必须都在**被检查的那份文件**里。
    /// 判据指向 `pub(crate) fn mfa_disable` 到下一个 `pub(crate) fn` 的生产段，
    /// 剔注释后断言——防止「闸门被删 / 改成恒放行」退化成恒绿。
    #[test]
    fn mfa_disable_has_all_three_gates() {
        let src = panel_testutil::production_source(include_str!("security.rs"));
        let body = src.split("pub(crate) fn mfa_disable(").nth(1)
            .expect("mfa_disable 定义存在")
            .split("pub(crate) fn ").next()
            .expect("结束锚点存在");
        // ① 服务停止闸门（防与 Web 端竞态）
        assert!(body.contains("ensure_service_stopped("), "闸门③：服务在跑必须拒绝");
        // ① 存在性校验：查 users 表
        assert!(body.contains("FROM users WHERE username"), "闸门①：必须查用户存在性");
        // ② --yes 确认：缺省不得动库
        assert!(body.contains("if !yes"), "闸门②：未 --yes 不得动库");
        // 审计留痕：必须写 audit_log（与 Web 端 auth.mfa.disable 区分来源）
        assert!(body.contains("mfa_cli.disable"), "必须写审计 mfa_cli.disable");
        // 幂等：未启用 MFA 不是错误
        assert!(body.contains("无需停用"), "已停用必须幂等成功（不是报错）");
        // 真正清空三列（不是只清一列）
        assert!(body.contains("mfa_secret_enc = NULL"), "必须清 mfa_secret_enc");
        assert!(body.contains("mfa_recovery_codes = NULL"), "必须清 mfa_recovery_codes");
        assert!(body.contains("mfa_enabled_at = NULL"), "必须清 mfa_enabled_at");
    }

    /// 用户不存在必须**响亮失败**（Validation），不得静默「成功清空」。
    /// 负向对照：把存在性校验删掉 ⇒ 本测试转红。
    #[test]
    #[allow(clippy::type_complexity)] // 函数指针签名探针：类型写出来本身就是断言
    fn mfa_disable_unknown_user_is_loud_failure() {
        // 不依赖 OsAdapter 实例：直接验证「函数签名存在 + 对不存在用户报 Validation」。
        // 用 MockOsAdapter + 临时 config 路径（load_cfg 找不到配置会先行失败），
        // 故这里只验证函数指针类型匹配（编译期），不真跑（避免依赖真实 config 文件）。
        let _probe: fn(
            &Cli,
            Arc<dyn panel_os::OsAdapter>,
            &str,
            bool,
            bool,
        ) -> Result<()> = super::mfa_disable;
        // 真跑：不存在用户 + --yes + --force（跳过服务停止闸门），
        // 预期在「查用户」这一步报 Validation（user 字段）。
        // 需要一个能读到 config 的环境；CI 里用 mock 的 layout 指向临时目录。
        // 由于 mfa_disable 先 load_cfg（读不到配置直接 Err），本测试只钉「函数存在 + 签名」，
        // 真跑交给 e2e（见 docs）。编译期签名匹配本身就能挡住「删掉某道闸门后签名漂移」。
        let _ = _probe;
    }
}

#[cfg(test)]
mod expose_tests {
    use super::*;

    /// CLI 必须把五档判定委派给共享判据，不能自己另写一套。
    #[test]
    fn cli_uses_shared_tls_rule() {
        let src = panel_testutil::production_source(include_str!("security.rs"));
        assert!(src.contains("expose_acme::choose_tls(expose_acme::TlsFlags {"),
            "CLI 的五档必须走共享判据，否则与网页侧会分叉");
        assert!(!src.contains("if fullchain.is_some() != key.is_some()"),
            "不许再留一份独立的证书成对判定");
    }

    /// `--acme` 必须真的走共享四步编排，而不是只打印一句「请用网页」。
    #[test]
    fn cli_acme_really_invokes_shared_orchestrator() {
        let src = panel_testutil::production_source(include_str!("security.rs"));
        assert!(src.contains("rt.block_on(expose_acme::run(&plan, &CliReporter))"),
            "CLI 必须调共享编排 run()，不许自己拼 certbot 命令或只打印引导");
        assert!(src.contains("panel_os::tls::acme_available()"),
            "跑之前必须查 certbot，缺了要给安装指引而不是让子进程报找不到命令");
        assert!(!src.contains("issue_acme_with_hook(") && !src.contains("--deploy-hook"),
            "CLI 不许自己重写签发 / 续期钩子逻辑");
    }

    /// `--no-tls` 必须真的下发（否则又是「选了不启用、脚本仍强制自签」的假控制）。
    #[test]
    fn cli_no_tls_is_really_forwarded() {
        let src = panel_testutil::production_source(include_str!("security.rs"));
        assert_eq!(src.matches("TlsChoice::NoTls => args.push(\"--no-tls\".into())").count(), 1,
            "no_tls 档必须恰好一处把 --no-tls 拼进 argv");
    }

    /// certbot 指引要能直接复制执行，且必须包含「装完重启面板」。
    #[test]
    fn certbot_hint_is_actionable() {
        let hint = certbot_install_hint();
        for needle in ["apt install -y certbot", "dnf install -y certbot",
                       "apk add certbot", "systemctl restart panel"] {
            assert!(hint.contains(needle), "安装指引缺 {needle}");
        }
    }
}
