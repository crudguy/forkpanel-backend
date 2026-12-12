//! `panel upgrade`：下载签名发行包 → 验签 → 解包 → 调用发行包内 `install.sh` →
//! 失败回滚旧二进制。
//!
//! 安全边界（与 `deploy/get-panel.sh` 同口径）：
//! 1. **先验签再解包**：用内嵌 ed25519 公钥（`deploy/release-pubkey.pub`，与安装器
//!    内嵌的那把由 `ci/check-docs-consistency.sh` 钉住一致）校验 tarball 的 `.sig`；
//!    验不过立即中止，绝不执行包内任何文件。
//! 2. **不信任下载源**：`--base-url` 只影响「从哪拿」，不影响「信谁」——镜像被投毒
//!    也过不了签名。`--pubkey-file` 仅供自建分发 / E2E，官方安装不要用。
//! 3. **失败回滚**：安装前把旧二进制复制为 `panel.bak`；`install.sh` 非 0，或装完
//!    `systemctl is-active panel` 不为 active，都把旧二进制换回去并重启。
//!    `install.sh` 的退出码**不能**单独作为判据：单元是 Type=simple，起来又立刻
//!    退出时它仍可能返回 0（安装脚本自己的注释也写了这一点）。
//! 4. 只支持 systemd 安装形态；非 systemd 环境由 `install.sh` 明确报错，本命令回滚。

use panel_core::{PanelError, Result};
use panel_os::cmd::{run as cmd_run, run_inherit, CmdOpt, CmdOutput};
use panel_os::Bin;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// 升级后未初始化时的取码/重生成指引模板。
///
/// `%s` 只是 data_dir 的显示占位，不是 shell 引号；路径由安装配置决定，
/// 在 server 上执行时必须带 sudo（文件是 0600 root-only）。
pub(crate) const UPGRADE_BOOTSTRAP_GUIDE: &str = "\
初始化码取用/恢复入口（仅当尚未创建 owner 时需要）：Web 没有读取通道，码在服务器 root-only 文件。
  查看初始化码：sudo cat %s/bootstrap.token
  查看启动日志：sudo journalctl -u panel -n 50 --no-pager
  过期或丢失（仅当尚无 owner）：sudo systemctl restart panel   # 重启会重新生成，旧码作废
⚠ 初始化码 30 分钟有效，创建 owner 后立即失效；不要把输出存进公开日志/共享终端。";

const DEFAULT_BASE: &str = "https://github.com/crudguy/forkpanel-backend/releases/download";
const API_LATEST: &str = "https://api.github.com/repos/crudguy/forkpanel-backend/releases/latest";
/// 与 `deploy/get-panel.sh` 内嵌的 RELEASE_PUBKEY 是同一把；由文档一致性门禁比对。
const EMBEDDED_PUBKEY: &str = include_str!("../../../deploy/release-pubkey.pub");

pub struct Opts {
    pub check: bool,
    pub dry_run: bool,
    pub version: Option<String>,
    pub base_url: Option<String>,
    pub pubkey: Option<PathBuf>,
    pub data_dir: PathBuf,
}

pub fn run(opts: Opts) -> Result<()> {
    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| PanelError::Internal(format!("tokio runtime: {e}")))?;
    rt.block_on(run_async(opts))
}

/// 临时目录守卫：无论成功失败都清掉（含半截 tarball / 解包产物）。
struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cmd_err(label: &str, out: &CmdOutput) -> PanelError {
    let detail = if out.stderr.trim().is_empty() {
        format!("exit={:?}", out.code)
    } else {
        panel_core::sanitize::stderr(&out.stderr)
    };
    PanelError::Command { bin: label.to_string(), detail }
}

/// 升级成功后，若 `<data_dir>/bootstrap.token` 仍在，说明 owner 还没初始化完。
///
/// 这里不猜状态：token 文件是 serve 启动时的唯一落盘物，成功注册后会被 handler
/// 删除；文件在 = 仍可能可用（或过期但还没重新生成）。两种情况下用户都需要知道
/// 去哪取码 / 怎么重生成，否则升级完就找不到入口。
///
/// 只打印 token 文件的**当前值**，不宣称它一定有效——30 分钟 TTL 在 serve 侧，
/// 升级命令没有读取内存态的通道；过期提示用重启命令给出。
fn print_bootstrap_hint_if_needed(data_dir: &Path) {
    let token_path = data_dir.join("bootstrap.token");
    // install.sh 刚重启过服务：serve 要等 migration + owner 查询完成才落盘。
    // 不等待就可能把"文件还没写出来"误报成"已初始化"，用户依然找不到码。
    // 最多等 10 秒，超时后给出重生成命令，不把升级判成失败。
    let mut token = String::new();
    for _ in 0..20 {
        token = std::fs::read_to_string(&token_path)
            .unwrap_or_default()
            .trim()
            .to_string();
        if !token.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    println!();
    if token.is_empty() {
        println!("· 未检测到未完成的一次性初始化码文件（可能已初始化，或重启后尚未落盘）");
        println!("  若确实尚未初始化，请在服务器执行：sudo systemctl restart panel（会重新生成码）");
    } else {
        println!("· 一次性初始化码（30 分钟有效，创建 owner 后立即失效）：{token}");
    }
    println!("{}", UPGRADE_BOOTSTRAP_GUIDE.replace("%s", &data_dir.display().to_string()));
}

async fn fetch_latest() -> Result<(String, bool, Option<String>)> {
    let out = cmd_run(
        Bin::Curl,
        &[
            "--silent", "--show-error", "--fail", "--max-time", "10",
            "-H", "Accept: application/vnd.github+json",
            "-H", "User-Agent: forkpanel-upgrade/0.1",
            API_LATEST,
        ],
        CmdOpt { timeout: Duration::from_secs(12), ..Default::default() },
    )
    .await?;
    // run() 对非 0 退出码仍返回 Ok（curl --fail 在 4xx 时是「非 0 + 空 stdout」），
    // 必须先看 code，否则会把 403 误报成 JSON 解析失败。
    if out.code != Some(0) {
        return Err(cmd_err("curl(latest)", &out));
    }
    let v: Value = serde_json::from_str(&out.stdout)
        .map_err(|e| PanelError::Internal(format!("发行信息不是合法 JSON：{e}")))?;
    let tag = v.get("tag_name").and_then(|x| x.as_str()).unwrap_or("").to_string();
    if tag.is_empty() {
        return Err(PanelError::Internal("发行信息缺少 tag_name（API 形态可能已变）".into()));
    }
    let pre = v.get("prerelease").and_then(|x| x.as_bool()).unwrap_or(false);
    let at = v.get("published_at").and_then(|x| x.as_str()).map(str::to_string);
    Ok((tag, pre, at))
}

async fn download(url: &str, dest: &Path) -> Result<()> {
    let dest_s = dest.to_string_lossy().to_string();
    let out = cmd_run(
        Bin::Curl,
        &[
            "--silent", "--show-error", "--fail", "--location",
            "--max-time", "120", "-o", &dest_s, url,
        ],
        CmdOpt { timeout: Duration::from_secs(130), ..Default::default() },
    )
    .await?;
    if out.code != Some(0) {
        return Err(cmd_err("curl(download)", &out));
    }
    let size = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
    if size == 0 {
        return Err(PanelError::Internal(format!("下载得到空文件：{url}")));
    }
    Ok(())
}

fn normalize_tag(v: &str) -> String {
    let t = v.trim();
    if t.starts_with('v') { t.to_string() } else { format!("v{t}") }
}

/// 尽力把旧二进制换回去，并**如实返回是否换回成功**。
///
/// ⚠ 二轮审计 P0-9 同型：`security.rs` 曾因 `let _ = copy(...)` + 无条件宣称
/// 「已自动回滚」被判 P0。这里原本返回 `()`：无备份 / copy 失败 / rename 失败
/// 三种失败都只打日志，而两个调用方一律回「升级失败并已回滚」——运维据此以为
/// 旧版本还在、不再手工检查，实际磁盘上可能已是装坏的新二进制。
/// 结果必须由本函数回传，调用方只准用 [`upgrade_failure_detail`] 生成文案。
async fn rollback(bin: &Path, bak: &Path) -> bool {
    if !bak.exists() {
        eprintln!("  ⚠ 没有可回滚的备份（{}），请手动检查", bak.display());
        restart_panel().await;
        return false;
    }
    let tmp = bin.with_file_name("panel.rollback");
    if std::fs::copy(bak, &tmp).is_err() {
        eprintln!(
            "  ✗ 回滚失败：无法从备份 {} 复制出 {}（备份仍在）",
            bak.display(), tmp.display()
        );
        restart_panel().await;
        return false;
    }
    let _ = panel_os::fs::set_mode(&tmp, 0o755);
    let ok = match std::fs::rename(&tmp, bin) {
        Ok(()) => {
            eprintln!("  ✓ 已回滚到旧二进制 {}", bin.display());
            true
        }
        Err(e) => {
            eprintln!("  ✗ 回滚失败：{e}（备份仍在 {}）", bak.display());
            false
        }
    };
    // 尽力把服务拉回旧版本；失败也不掩盖上面的错误。
    restart_panel().await;
    ok
}

/// 回滚后尽力重启服务。单独抽出，保证每条失败分支都不会漏掉这一步。
async fn restart_panel() {
    let _ = cmd_run(
        Bin::Systemctl,
        &["--no-block", "restart", "panel"],
        CmdOpt { timeout: Duration::from_secs(15), ..Default::default() },
    )
    .await;
}

/// 判断一段 `/proc/self/cgroup` 是否表明本进程跑在 `panel.service` 的 cgroup 里。
///
/// 面板内嵌终端的 PTY 是面板进程 fork 出来的（`panel-os::cmd::spawn_pty`），继承面板
/// unit 的 cgroup 与 `ProtectSystem=strict` / `ReadWritePaths`：既写不了 `/usr/local/bin/panel`，
/// `systemctl restart panel` 又会连同这个 cgroup 里的 shell 一起杀掉。两条路都走不通，
/// 必须先委托给独立单元。
///
/// 纯函数（吃字符串而非自己读文件）才能钉住判据：cgroup v1 形如
/// `1:name=systemd:/system.slice/panel.service`，v2 形如 `0::/system.slice/panel.service`。
/// 委托出去的瞬时单元叫 `panel-upgrade-cli`，段名不等于 `panel.service`，不会递归委托。
pub(crate) fn inside_panel_unit(cgroup: &str) -> bool {
    cgroup.lines().any(|line| {
        let path = line.splitn(3, ':').nth(2).unwrap_or("");
        path.split('/').any(|seg| seg == "panel.service")
    })
}

/// 从面板终端内发起的升级：委托给独立 cgroup 的瞬时单元真正执行。
///
/// 与 Web 升级（`system.rs::upgrade`）同一逃生机制，但用独立单元名，避免两端同时
/// 触发时撞同一个 `--unit`。`PANEL_UPGRADE_NO_DETACH` 是防递归的第二道闸——即便
/// 将来 systemd 单元命名变了，子单元也不会再次委托。
async fn detach_via_systemd(opts: &Opts) -> Result<()> {
    if !panel_os::Bin::SystemdRun.available() {
        return Err(PanelError::Unsupported(
            "面板终端内的升级需要 systemd-run 脱离面板沙箱；当前环境不可用，请在 SSH 里执行 sudo panel upgrade",
        ));
    }
    let bin = panel_os::paths::panel_bin_install_path();
    let mut args: Vec<String> = vec![
        "--unit=panel-upgrade-cli".into(),
        "--collect".into(),
        // --pipe 把瞬态单元的 stdout/stderr 接到当前进程（这里就是面板终端的
        // PTY），配合 run_inherit 继承标准输出，升级过程逐行直接显示；
        // --quiet 抑制 systemd-run 自己的 "Running as unit..." 噪声。
        // 两者都不改变 cgroup 隔离：真正写二进制 / 重启服务的仍是独立单元。
        "--pipe".into(),
        "--quiet".into(),
        "--description=ForkPanel upgrade (from panel terminal)".into(),
        "--setenv=PANEL_UPGRADE_NO_DETACH=1".into(),
        bin.display().to_string(),
        "upgrade".into(),
    ];
    if let Some(v) = &opts.version {
        args.push("--version".into());
        args.push(v.clone());
    }
    if let Some(b) = &opts.base_url {
        args.push("--base-url".into());
        args.push(b.clone());
    }
    if let Some(p) = &opts.pubkey {
        args.push("--pubkey-file".into());
        args.push(p.display().to_string());
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    // 用继承 stdio 的出口：单元的下载/验签/安装日志会实时写进当前 PTY。
    // 超时上限覆盖「下载 120s ×2 + 安装 180s」的最坏路径；超时只代表我们不再
    // 等待回显，独立单元仍会继续跑完（见 run_inherit 文档），文案不得说成已中止。
    let out = run_inherit(
        panel_os::Bin::SystemdRun,
        &refs,
        CmdOpt { timeout: Duration::from_secs(420), ..Default::default() },
    )
    .await?;
    if out.timed_out {
        println!("\n==> 终端等待输出已超时；升级仍在独立单元 panel-upgrade-cli 中继续");
        println!("    页面会在面板重启后自动刷新，无需重新登录");
        return Ok(());
    }
    if out.code != Some(0) {
        return Err(PanelError::Command {
            bin: "systemd-run(upgrade)".into(),
            detail: format!("升级单元退出码 {:?}（上方输出即失败原因）", out.code),
        });
    }
    println!("\n==> 升级完成；页面会自动刷新，无需重新登录");
    Ok(())
}

/// 升级失败的**结果**文案：必须如实区分回滚是否成功。
///
/// 抽成纯函数才能被单测钉住（与 `security.rs::sshd_validate_failure_detail`
/// 同一范式）。调用方**不得**再写死「已回滚」。
pub(crate) fn upgrade_failure_detail(
    rolled_back: bool, bin: &Path, bak: &Path, why: &str,
) -> String {
    if rolled_back {
        format!("升级失败，已回滚旧二进制（备份 {bak}）：{why}", bak = bak.display())
    } else {
        format!(
            "升级失败且**自动回滚失败**：{bin} 可能仍是新版本、panel 服务可能未启动（备份 {bak}）。请先手工检查二进制版本与服务状态，必要时用备份恢复，再查日志：{why}",
            bin = bin.display(), bak = bak.display()
        )
    }
}

async fn run_async(opts: Opts) -> Result<()> {
    // ── 面板内嵌终端：先脱 cgroup 再干活 ──
    // --check / --dry-run 只走网络与 data_dir（可写），不需要脱离；真升级才必须委托。
    // 这一步排在 root 门之后由 cmd/system.rs 保证（那里已先 require_root）。
    let no_detach = std::env::var_os("PANEL_UPGRADE_NO_DETACH").is_some();
    let cgroup = panel_os::cmd::current_cgroup();
    if !opts.check && !opts.dry_run && !no_detach && inside_panel_unit(&cgroup) {
        return detach_via_systemd(&opts).await;
    }

    let current = env!("CARGO_PKG_VERSION");
    let arch = panel_os::release::arch_slug()
        .ok_or(PanelError::Unsupported("upgrade: 当前架构没有官方发行包"))?;

    // ── 只检查 ──
    if opts.check {
        let (tag, pre, at) = fetch_latest().await?;
        println!("当前版本：{current}");
        println!("最新版本：{tag}{}（{}）",
                 if pre { " · 预发布" } else { "" },
                 at.as_deref().unwrap_or("发布时间未知"));
        println!("可升级：{}", if panel_os::release::is_newer(&tag, current) { "是" } else { "否" });
        return Ok(());
    }

    // ── 权限前置 ──
    // 真升级要写 /usr/local/bin、调 install.sh、重启服务，必须 root。
    // 必须在下载/验签/解包**之前**挡住：否则非 root 白下载几 MB 才失败，
    // 还会撞上沙箱 tar utimensat 限制等更早的解包错误，掩盖真正的权限问题。
    // --check（只查版本）与 --dry-run（只验证下载/验签/解包）都不写系统，不要求 root。
    if !opts.check && !opts.dry_run {
        crate::cmd::require_root("upgrade: 安装需要 root，请用 sudo panel upgrade")?;
    }

    // ── 目标版本 ──
    let tag = match opts.version.as_deref() {
        Some(v) => normalize_tag(v),
        None => fetch_latest().await?.0,
    };
    let base = opts.base_url.as_deref().unwrap_or(DEFAULT_BASE).trim_end_matches('/');
    let tarball = panel_os::release::tarball_name(arch);
    let url = format!("{base}/{tag}/{tarball}");
    println!("==> 当前 {current} → 目标 {tag}（{arch}）");
    println!("==> 下载 {url}");

    // ── 临时目录（0700，Drop 清理） ──
    let root = opts.data_dir.join("tmp");
    std::fs::create_dir_all(&root)
        .map_err(|e| PanelError::Internal(format!("create {}: {e}", root.display())))?;
    let work = root.join(format!("upgrade-{}", std::process::id()));
    std::fs::create_dir_all(&work)
        .map_err(|e| PanelError::Internal(format!("create {}: {e}", work.display())))?;
    let _ = panel_os::fs::set_mode(&work, 0o700);
    let _guard = TempDir(work.clone());

    let tar_path = work.join(&tarball);
    download(&url, &tar_path).await?;
    let sig_path = work.join(format!("{tarball}.sig"));
    download(&format!("{url}.sig"), &sig_path).await?;
    println!("    ✓ 下载完成（{} 字节）", std::fs::metadata(&tar_path).map(|m| m.len()).unwrap_or(0));

    // ── 验签 ──
    let pubkey = match opts.pubkey.as_deref() {
        Some(p) => {
            if !p.is_file() {
                return Err(PanelError::Validation {
                    field: "pubkey",
                    reason: format!("公钥文件不存在：{}", p.display()),
                });
            }
            p.to_path_buf()
        }
        None => {
            let p = work.join("pubkey.pem");
            std::fs::write(&p, EMBEDDED_PUBKEY)
                .map_err(|e| PanelError::Internal(format!("write pubkey: {e}")))?;
            p
        }
    };
    println!("==> 验签（ed25519）");
    let pk_s = pubkey.to_string_lossy().to_string();
    let sig_s = sig_path.to_string_lossy().to_string();
    let tar_s = tar_path.to_string_lossy().to_string();
    let out = cmd_run(
        Bin::OpenSsl,
        &["dgst", "-verify", &pk_s, "-signature", &sig_s, &tar_s],
        CmdOpt { timeout: Duration::from_secs(30), ..Default::default() },
    )
    .await?;
    if out.code != Some(0) {
        return Err(PanelError::Validation {
            field: "signature",
            reason: format!("发行包验签失败，已中止（{}）", out.stderr.trim()),
        });
    }
    println!("    ✓ 签名有效");

    // ── 解包 ──
    println!("==> 解包");
    let work_s = work.to_string_lossy().to_string();
    let out = cmd_run(
        Bin::Tar,
        &["-xzf", &tar_s, "-C", &work_s],
        CmdOpt { timeout: Duration::from_secs(60), ..Default::default() },
    )
    .await?;
    if out.code != Some(0) {
        return Err(cmd_err("tar", &out));
    }
    let new_bin = work.join("panel");
    let install_sh = work.join("install.sh");
    for f in [&new_bin, &install_sh] {
        if !f.is_file() {
            return Err(PanelError::Internal(format!(
                "发行包缺少 {}（包结构异常）", f.display()
            )));
        }
    }
    println!("    ✓ 已解出 panel / install.sh");

    if opts.dry_run {
        println!("--dry-run：下载、验签、解包均通过，未安装。");
        return Ok(());
    }
    // ── 备份 → 安装 → 判活（失败回滚） ──
    let bin = panel_os::paths::panel_bin_install_path();
    let bak = bin.with_extension("bak");
    if bin.exists() {
        std::fs::copy(&bin, &bak)
            .map_err(|e| PanelError::Internal(format!("备份 {}: {e}", bin.display())))?;
        println!("==> 已备份旧二进制 → {}", bak.display());
    }

    println!("==> 安装（调用发行包内 install.sh；配置与数据保留）");
    let ish_s = install_sh.to_string_lossy().to_string();
    let nb_s = new_bin.to_string_lossy().to_string();
    let out = cmd_run(
        Bin::Bash,
        &[&ish_s, &nb_s],
        CmdOpt {
            timeout: Duration::from_secs(180),
            working_dir: Some(work.clone()),
            ..Default::default()
        },
    )
    .await;
    let install_ok = matches!(&out, Ok(o) if o.code == Some(0));
    if !install_ok {
        let why = match &out {
            Ok(o) => panel_core::sanitize::stderr(&o.stderr),
            Err(e) => e.to_string(),
        };
        eprintln!("  ✗ install.sh 失败：{why}");
        let rolled_back = rollback(&bin, &bak).await;
        return Err(PanelError::Command {
            bin: "install.sh".into(),
            detail: upgrade_failure_detail(rolled_back, &bin, &bak, &why),
        });
    }

    // install.sh 的 0 退出码不代表服务活着（Type=simple）⇒ 必须再判 active。
    let active = cmd_run(
        Bin::Systemctl,
        &["is-active", "panel"],
        CmdOpt { timeout: Duration::from_secs(15), ..Default::default() },
    )
    .await?;
    if active.code != Some(0) {
        eprintln!("  ✗ 升级后 panel 未处于 active（systemctl is-active != 0）");
        let rolled_back = rollback(&bin, &bak).await;
        return Err(PanelError::Internal(upgrade_failure_detail(
            rolled_back,
            &bin,
            &bak,
            "升级后服务未启动（systemctl is-active != 0）；请查 journalctl -u panel -n 50",
        )));
    }

    println!("    ✓ 服务已启动（systemd active）");
    println!("升级完成：{current} → {tag}（备份保留在 {}）", bak.display());
    // 首次安装/升级后还没建 owner 时，用户最容易在这里断线：Web 里没有取码入口，
    // 终端输出若没跟上就再也找不到码。按 token 文件是否存在给出取码/重生成指引。
    print_bootstrap_hint_if_needed(&opts.data_dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 升级后取码指引必须同时回答三个问题：去哪看、丢了怎么办、为什么不能从 Web 拿。
    #[test]
    fn upgrade_bootstrap_guide_has_recovery_paths() {
        let guide = UPGRADE_BOOTSTRAP_GUIDE;
        for needle in [
            "Web 没有读取通道",
            "sudo cat %s/bootstrap.token",
            "sudo journalctl -u panel -n 50 --no-pager",
            "sudo systemctl restart panel",
            "30 分钟有效",
            "创建 owner 后立即失效",
        ] {
            assert!(guide.contains(needle), "升级取码指引缺少：{needle}");
        }
        let rendered = guide.replace("%s", "/var/lib/forkpanel");
        assert!(rendered.contains("sudo cat /var/lib/forkpanel/bootstrap.token"));
        assert!(!rendered.contains("%s"), "占位符必须被真实 data_dir 替换");
    }

    /// 纯指引写对了却没接到成功路径 = 假控制。判据读生产源码（剔注释/测试块）。
    #[test]
    fn bootstrap_hint_is_wired_after_upgrade_success() {
        let code = panel_testutil::production_source(include_str!("upgrade.rs"));
        assert_eq!(
            code.matches("print_bootstrap_hint_if_needed(&opts.data_dir)").count(),
            1,
            "升级成功路径必须恰好调用一次初始化码提示"
        );
        let done = code.find("println!(\"升级完成").expect("升级完成文案存在");
        let hint = code.find("print_bootstrap_hint_if_needed(&opts.data_dir)").unwrap();
        assert!(done < hint, "提示必须排在升级完成文案之后，不能只在失败分支出现");
        assert!(
            code.contains("std::fs::read_to_string(&token_path)"),
            "提示函数必须真的读 token 文件，不能只打印一句泛泛的说明"
        );
        assert!(
            code.contains("UPGRADE_BOOTSTRAP_GUIDE.replace("),
            "提示函数必须输出带 sudo 命令的完整指引"
        );
    }

    /// P0-9 同型：回滚失败时**不得**宣称「已回滚」。
    #[test]
    fn upgrade_failure_detail_is_truthful_about_rollback() {
        let bin = Path::new("/usr/local/bin/panel");
        let bak = Path::new("/usr/local/bin/panel.bak");
        let ok = upgrade_failure_detail(true, bin, bak, "install.sh 退出 1");
        assert!(ok.contains("已回滚"), "回滚成功应如实说明：{ok}");
        assert!(!ok.contains("回滚失败"), "回滚成功不该出现失败字样：{ok}");
        assert!(ok.contains("panel.bak"), "要告诉用户备份在哪：{ok}");

        let bad = upgrade_failure_detail(false, bin, bak, "install.sh 退出 1");
        assert!(bad.contains("回滚失败"), "回滚失败必须说出来：{bad}");
        assert!(
            !bad.contains("已回滚"),
            "回滚失败却宣称「已回滚」= 谎报，运维会以为旧版本还在：{bad}"
        );
        assert!(bad.contains("手工检查"), "必须给出行动指引：{bad}");
        assert!(bad.contains("panel.bak"), "要告诉用户备份在哪：{bad}");
        assert!(bad.contains("/usr/local/bin/panel"), "要指出当前二进制路径：{bad}");
    }

    /// 只测纯函数挡不住「调用点没接线」——本项目的恒绿变种之一。
    /// 两条失败路径都必须把 rollback 的 bool 交给纯函数，且不得再写死旧文案。
    #[test]
    fn both_failure_paths_wire_rollback_result() {
        let src = include_str!("upgrade.rs");
        // 剥注释 + 剥测试模块（本文件自身含这些字面量，不剥会自证）
        let body = src.split("#[cfg(test)]").next().unwrap_or(src);
        let code: String = body
            .lines()
            .map(|l| l.split("//").next().unwrap_or(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            code.matches("rollback(&bin, &bak).await").count(),
            2,
            "install.sh 失败与判活失败两条路径都必须取回 rollback 的结果"
        );
        assert_eq!(
            code.matches("upgrade_failure_detail(").count(),
            3,
            "定义 1 处 + 两个调用点，缺一即为漏接线"
        );
        assert!(
            !code.contains("已回滚：") && !code.contains("已回滚旧版本"),
            "结果文案不得再写死「已回滚」"
        );
    }

    /// cgroup 判据必须认 v1/v2 两种挂载格式，且不能把委托单元自身认成面板单元
    /// （否则 systemd-run 跑起来的子升级会再次委托，无限套娃）。
    #[test]
    fn inside_panel_unit_recognizes_both_cgroup_layouts() {
        assert!(inside_panel_unit("0::/system.slice/panel.service\n"));
        assert!(inside_panel_unit(
            "1:name=systemd:/system.slice/panel.service\n0::/\n"));
        assert!(!inside_panel_unit("0::/system.slice/panel-upgrade-cli.service\n"));
        assert!(!inside_panel_unit("0::/user.slice/user-0.slice/session-3.scope\n"));
        assert!(!inside_panel_unit(""));
    }

    /// 判据写对了却没接进真升级路径 = 假控制。本守卫读的是生产源码，剔除测试与注释。
    #[test]
    fn detach_is_wired_before_real_upgrade() {
        let src = include_str!("upgrade.rs");
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        let code: String = code
            .lines()
            .map(|l| l.split("//").next().unwrap_or(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            code.matches("inside_panel_unit(&cgroup)").count(),
            1,
            "生产路径必须恰好调用一次 cgroup 判据"
        );
        assert!(
            code.contains("return detach_via_systemd(&opts).await"),
            "判据命中后必须真的委托，不能只打个日志继续原地升级"
        );
        assert!(
            code.contains("--unit=panel-upgrade-cli")
                && code.contains("PANEL_UPGRADE_NO_DETACH"),
            "委托必须用独立单元并带防递归标记"
        );
        assert!(
            code.contains("--pipe") && code.contains("run_inherit("),
            "委托必须把单元输出接回当前终端：--pipe + 继承 stdio 的出口缺一不可"
        );
        assert!(
            !code.contains("journalctl -u panel-upgrade-cli"),
            "进度已直接回显到终端，不得再把 journalctl 手动跟随当作用户步骤"
        );
        let at_detach = code.find("return detach_via_systemd(&opts).await").unwrap();
        let at_check = code.find("if opts.check {").unwrap();
        assert!(
            at_detach < at_check,
            "委托判定必须排在 --check 分支之前，否则 check 会误委托（或漏委托真升级）"
        );
    }
}
