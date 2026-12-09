//! 子命令实现，按能力域分文件。
//!
//! 为什么这样分：`run()` 是一张子命令分派表。arm 里直接写实现时，分派表
//! 被几百行启动/装配代码埋住——想知道"面板到底有哪几个命令"要翻过整段 serve 流程，
//! 想改 serve 要在一张 switch 里找边界。拆开后，`main.rs::run()` 只剩下
//! `Cmd::X => …` 一行一条，看分派关系不用跳转。
//!
//! 分文件的口径是**能力域**而非行数：同一域的命令共用同一套前置（读配置 → 建库 →
//! 建 layout），放在一起改一处就够。已迁：`serve`（187 行、独占一套启动装配）、
//! `db`（migrate/backup/vacuum/verify-backup/restore-db，五个都动同一份 panel.db）。
//! `system`（systemd-unit/healthcheck/capabilities/uninstall/upgrade，
//! 都改这台机器的面板安装）、`security`（passwd/expose，都改变"谁能访问面板"）、
//! `init`（init/doctor，装完立刻用的一对：建出来的东西正是自检的对象）、
//! `key`（show/export/check/rotate，四条都动同一份 `master.key`——唯一能解开
//! 全库密文的钥匙，故与 `db` 分开：这里出错的后果是"全部密文永久打不开"）、
//! `alert`（status/test，两条都只回答"外部告警通不通"，不改任何状态）。
//!
//! ⚠️ 迁移时有一条固定动作：`main.rs` 的 `wiring_guard_tests` 里有几条守卫靠
//! `include_str!` 扫被搬走的代码（"这条调用必须挂在 serve 启动链上"这类）。
//! 搬迁后必须把这些守卫的 `include_str!` 目标一并改到新文件——不能改成"全仓
//! grep 得到就算过"，那会把"恰好一次""在 fallback 之后"这类次序/唯一性判据
//! 退化成恒绿。详见各守卫自身的注释。

use panel_core::{PanelError, Result};

/// CLI 里所有需要 root 的操作共用的前置检查。
///
/// 统一抛 PermissionDenied（不是 Internal），报错不会顶着误导性的 `internal:` 前缀；
/// 消息里给出可执行的 sudo 命令，用户不必猜「该用哪个身份重跑」。5 处 root 检查
/// （改端口/改地址/卸载/公网暴露/升级）都走这里，靠守卫钉住不许回退。
pub(crate) fn require_root(hint: &'static str) -> Result<()> {
    if !panel_os::fs::is_root() {
        return Err(PanelError::PermissionDenied(hint));
    }
    Ok(())
}

pub(crate) mod alert;
pub(crate) mod db;
pub(crate) mod init;
pub(crate) mod key;
pub(crate) mod ops;
pub(crate) mod resource;
pub(crate) mod security;
pub(crate) mod serve;
pub(crate) mod system;

#[cfg(test)]
mod root_guard_tests {
    /// 5 处需要 root 的操作必须全部走 require_root，且每处都给出 sudo 引导。
    /// 判据剔注释后指向各生产文件的调用段，防止「把某个调用改回 Internal」退化成恒绿。
    #[test]
    fn all_root_gates_use_permission_denied_with_sudo_hint() {
        let helper = panel_testutil::production_source(include_str!("mod.rs"));
        let hb = helper.split("pub(crate) fn require_root(").nth(1)
            .expect("require_root 定义存在")
            .split("pub(crate) mod alert;").next()
            .expect("结束锚点存在");
        assert!(hb.contains("PermissionDenied"), "必须抛 PermissionDenied 而非 Internal");
        assert!(!hb.contains("Internal("), "不得用 Internal 表达需要 root");

        // 逐文件核对调用点：system 2 处（uninstall + upgrade 的 CLI 前置 root 门）、
        // security / upgrade 各 1 处，main 有 2 处。
        // ⚠ upgrade 的 CLI 前置门必须存在：它排在读配置之前，否则非 root 用户
        //   只会看到 "config not found"，拿不到 sudo 引导。
        let files: &[(&str, &str, usize)] = &[
            ("system.rs", include_str!("system.rs"), 2),
            ("security.rs", include_str!("security.rs"), 1),
            ("upgrade.rs", include_str!("../upgrade.rs"), 1),
            ("main.rs", include_str!("../main.rs"), 2),
        ];
        for (name, raw, want) in files {
            let src = panel_testutil::production_source(raw);
            let n = src.matches("require_root(").count();
            assert_eq!(n, *want, "{name} 应有 {want} 处 require_root，实得 {n}");
            // 每处调用都带 sudo 引导：从调用点往后截到分号，检查含 sudo
            let body = src.split("require_root(").skip(1)
                .map(|part| part.split(';').next().unwrap_or(""))
                .collect::<Vec<_>>().join(" ");
            assert!(body.contains("sudo"), "{name} 的 root 报错须含 sudo 引导");
            assert!(!body.contains("PanelError::Internal"), "{name} 不得回退到 Internal");
        }
    }

    /// 真升级的 root 检查必须在任何下载之前，否则非 root 白下载几 MB
    /// 才被拒；--check/--dry-run 不写系统，可不带 root。判据用位置比较，
    /// 剔注释后比较 require_root 与首个 download( 的先后。
    #[test]
    fn upgrade_root_gate_precedes_download() {
        let src = panel_testutil::production_source(include_str!("../upgrade.rs"));
        let body = src.split("async fn run_async(").nth(1)
            .expect("run_async 存在")
            .split("async fn download(").next()
            .expect("结束锚点存在");
        let gate = body.find("require_root(").expect("root 检查存在");
        let first_download = body.find("download(").expect("下载调用存在");
        assert!(gate < first_download,
            "root 检查必须在下载之前（gate@{gate} download@{first_download}）");
        assert!(body.contains("!opts.dry_run"), "dry-run 不写系统，不得要求 root");
        assert!(body.contains("!opts.check"), "check 只查版本，不得要求 root");
    }

    /// upgrade 的 CLI 前置 root 门必须排在读配置**之前**：
    /// /etc/forkpanel 是 0750 root-only，非 root 先读配置只会拿到
    /// "config not found"，真正的 sudo 引导根本到不了用户眼前。
    /// 这是本次 bug 的核心回归点，用位置比较钉死，别只数调用次数。
    #[test]
    fn upgrade_cli_root_gate_precedes_config_load() {
        let src = panel_testutil::production_source(include_str!("system.rs"));
        let body = src.split("pub(crate) fn upgrade(").nth(1)
            .expect("upgrade 定义存在")
            .split("upgrade::run(").next()
            .expect("结束锚点存在");
        let gate = body.find("require_root(").expect("CLI 前置 root 门存在");
        let cfg = body.find("load_cfg_for_upgrade(").expect("配置加载存在");
        assert!(gate < cfg, "root 门({gate}) 必须排在读配置({cfg})之前");

        // --check 分支只答远端版本，分支内不得出现任何读配置调用
        let check_branch = body.split("if check").nth(1).expect("check 分支存在")
            .split("} else {").next().expect("check 分支结束锚点存在");
        assert!(!check_branch.contains("load_cfg"), "--check 分支不得读配置：{check_branch}");
    }

    /// 菜单在非 root 下须提示哪些项要 sudo，否则用户又走到最后一步才被拒。
    #[test]
    fn menu_warns_non_root_before_privileged_items() {
        let src = panel_testutil::production_source(include_str!("../main.rs"));
        let body = src.split("fn run_menu(").nth(1).expect("run_menu 存在")
            .split("fn run_subcommand(").next().expect("结束锚点存在");
        assert!(body.contains("is_root()"), "菜单须判 root 决定提示");
        assert!(body.contains("sudo panel 重新进入"), "非 root 须提示用 sudo 重进菜单");
    }
}
