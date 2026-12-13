//! `panel init` / `panel doctor`：首次初始化与自检，一对"装完立刻用"的命令。
//!
//! 为什么这两条归一域：`init` 建出来的东西（目录、主密钥、配置、库、owner）
//! 恰好就是 `doctor` 逐项体检的对象。两者共用同一套前置（定位配置 → 建 layout →
//! 按档位开库），改其中一边的路径推导而忘了另一边，就会重现"`doctor` 报全绿、
//! `serve` 却起不来"这类自相矛盾。
//!
//! ⚠ 两处别顺手"优化"掉：
//! 1. `init` 在配置文件**已存在**时默认复用而不覆盖（只打印一行提示）。覆盖会
//!    抹掉用户手写的 `[paths]`，把数据目录悄悄指回默认位置——库还在旧路径、
//!    面板却去新路径找，症状是"初始化完是空面板"。`--force` 才是破坏性重建。
//! 2. `doctor` 必须先跑 `validate_implemented()`，与 `serve` 同一套启动前校验。
//!    少了这行，`doctor` 会对 `[server].tls`（或 0 秒会话时长）报全绿，而模板
//!    恰恰是叫用户"改完配置跑 `panel doctor`"——等于把人往坑里带。
//!
//! ⚠ `main.rs::wiring_guard_tests::tls_fake_control_is_wired_into_serve` 断言的
//! 是 `cmd/serve.rs` 里 `validate_implemented()` **恰好一次**。本文件也有一次，
//! 但那条守卫的 `include_str!` 只指向 serve.rs，所以两者互不干扰——别把它改成
//! "全仓计数"，否则真值是 2，守卫会以"太严"为由被改成 `>= 1`（然后恒绿）。
use std::sync::Arc;

use panel_core::{PanelError, Result};

use crate::{bootstrap, build_layout, config, create_owner, detect_tier, doctor, load_cfg, Cli};

/// 初始化面板：目录 / 主密钥 / 配置 / 库结构 / 首个 owner 账号。
///
/// 幂等：配置已存在则复用（除非 `--force`），owner 已存在则跳过创建。
pub(crate) fn init(
    cli: &Cli,
    os: Arc<dyn panel_os::OsAdapter>,
    force: bool,
    owner: &Option<String>,
    owner_pass: &Option<String>,
) -> Result<()> {
    let layout0 = build_layout(&os, None);
    let cfg_path = cli.config.clone().unwrap_or_else(|| layout0.config_dir().join("config.toml"));
    // 配置不存在 → 全新初始化（写模板）；存在 → 复用既有配置（不覆盖，避免改掉 [paths] 等设置）
    let cfg = if !cfg_path.exists() {
        bootstrap::ensure_dirs(&layout0)?;
        let _key = bootstrap::ensure_master_key(&layout0.data_dir())?;
        if let Some(p) = cfg_path.parent() { std::fs::create_dir_all(p).ok(); }
        std::fs::write(&cfg_path, config::template(
            &layout0.config_dir(), &layout0.data_dir(), &layout0.site_root())).ok();
        load_cfg(cli, &layout0)?
    } else {
        if force {
            // --force 按平台默认路径重建配置（会清掉既有 [paths] 覆盖，属破坏性操作）
            bootstrap::ensure_dirs(&layout0)?;
            let _key = bootstrap::ensure_master_key(&layout0.data_dir())?;
            std::fs::write(&cfg_path, config::template(
                &layout0.config_dir(), &layout0.data_dir(), &layout0.site_root())).ok();
        } else {
            println!("（配置已存在，复用 {}，不覆盖）", cfg_path.display());
        }
        load_cfg(cli, &layout0)?
    };
    // 目录与主密钥以最终 layout（含配置中的 [paths] 覆盖）为准
    let layout = build_layout(&os, Some(&cfg));
    bootstrap::ensure_dirs(&layout)?;
    // 与 serve / panel migrate 共用实例锁，避免 init 与正在跑的实例并发改库。
    // 装完默认已自动拉起 serve，所以这里的冲突最常见；错误里必须直接给替代路径，
    // 否则用户会以为锁文件坏了去删它（那正是双实例并发写 SQLite 的入口）。
    let _instance_lock = panel_os::instance_lock::acquire_with_hint(
        &layout.data_dir(),
        "如果你是想执行 panel init：面板服务已在运行；请改用 Web 首启页，或先 `sudo systemctl stop panel`，init 完成后再 `sudo systemctl start panel`。",
    )?;
    let _key = bootstrap::ensure_master_key(&layout.data_dir())?;
    let tier = detect_tier(&*os, &cfg);
    let db_path = layout.sqlite_path();
    let mut conn = panel_db::open(&db_path, tier, &cfg.db.synchronous)?;
    crate::migrate_snapshot::snapshot_before_migrate(&conn, &db_path, &layout.backup_dir())?;
    panel_db::migrate::apply(&mut conn)?;
    // 幂等：已有 owner 则跳过
    let owner_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM users WHERE role = 'owner'",
        [],
        |r| r.get(0),
    ).map_err(|e| PanelError::Database(e.to_string()))?;
    if owner_count == 0 {
        create_owner(&mut conn, tier, owner.clone(), owner_pass.clone())?;
    } else {
        println!("（已有 owner 账号，跳过创建）");
    }
    drop(conn);
    // 公网出口 IP：init 期间探测一次写入**独立状态文件**（data_dir/public-ip.state），
    // serve 只读下发。绝不写 config.toml——它是被 git 跟踪的部署模板，写回会把
    // 真实出口 IP 带进仓库历史。已有值不重探（状态文件优先，config.toml [info]
    // 仅作老部署回退），幂等；探测/写盘失败都只提示、不阻塞初始化——锦上添花的信息。
    let ip_state_dir = layout.data_dir();
    let existing_ip = crate::public_ip_state::read(&ip_state_dir)
        .or_else(|| cfg.info.public_ip.clone());
    if let Some(cur) = existing_ip {
        println!("（公网 IP 已配置 {cur}，不重探）");
    } else if let Some(ip) = panel_os::publicip::probe_sync() {
        match crate::public_ip_state::write(&ip_state_dir, &ip) {
            Ok(()) => println!("公网 IP（出口）探测成功：{ip}（已写入 {}）",
                crate::public_ip_state::state_path(&ip_state_dir).display()),
            Err(e) => println!("公网 IP 写入状态文件失败（不影响初始化）：{e}"),
        }
    } else {
        println!("公网 IP 探测跳过（无外网或回显服务不可达）；需要时可在设置页点「核准 IP」重试");
    }
    println!("初始化完成");
    println!("  配置文件：{}", cfg_path.display());
    println!("  数据目录：{}", layout.data_dir().display());
    println!();
    println!("可用 owner 账号登录面板（生产 http://127.0.0.1:{}；开发模式前端 http://127.0.0.1:5173）。", cfg.server.port);
    Ok(())
}

/// 逐项体检：配置合法性 / 目录权限 / 主密钥 / 库结构 / 能力位，任一 FAIL 退出码 1。
pub(crate) fn doctor(cli: &Cli, os: Arc<dyn panel_os::OsAdapter>) -> Result<()> {
    let layout0 = build_layout(&os, None);
    let cfg = load_cfg(cli, &layout0)?;
    // 与 serve 同一套启动前校验（TLS 假控制 / 0 秒会话时长）：否则
    // `panel doctor` 报全绿、serve 却起不来，而模板恰恰叫用户"改完跑 doctor"。
    cfg.validate_implemented()?;
    let layout = build_layout(&os, Some(&cfg));
    let tier = detect_tier(&*os, &cfg);
    let checks = doctor::run(&*os, &layout, &layout.sqlite_path(), tier, &cfg.db.synchronous);
    print!("{}", doctor::render(&checks));
    if doctor::has_fail(&checks) { std::process::exit(1); }
    Ok(())
}

#[cfg(test)]
mod lock_hint_tests {
    /// 装完服务已在跑，`init` 撞锁是最常见路径；只报「已有实例」而不给替代路径
    /// 等于把用户推向删锁文件（那会造成双实例并发写 SQLite）。判据读生产源码，
    /// 剔注释与测试块，避免把测试里的断言字符串当接线。
    #[test]
    fn init_lock_conflict_points_to_web_or_stop_service() {
        let src = panel_testutil::production_source(include_str!("init.rs"));
        assert_eq!(
            src.matches("instance_lock::acquire_with_hint(").count(),
            1,
            "`init` 必须恰好一次走带场景提示的锁入口"
        );
        assert!(
            !src.contains("instance_lock::acquire("),
            "不能退回无提示的 acquire——那正是用户看不懂报错的根因"
        );
        for needle in [
            "Web 首启页",
            "sudo systemctl stop panel",
            "sudo systemctl start panel",
        ] {
            assert!(src.contains(needle), "锁冲突提示缺少行动路径：{needle}");
        }
    }
}

