//! 公网访问「一次开启全自动」的**共享编排层**。
//!
//! 网页【公网访问】页与 `panel expose --acme` 走的是同一份四步编排，而不是各写一遍：
//! ① 用临时自签证书装反代（同时开好 80 端口的 HTTP-01 挑战路径）；
//! ② 写 certbot 续期钩子到固定路径；
//! ③ HTTP-01 签发 CA 证书（argv 里带上钩子）；
//! ④ 把签到的 PEM 原子覆盖到 nginx 引用的固定路径、删自签 MARKER、reload nginx。
//!
//! 次序不是随便排的，每一步都在为下一步创造前置条件：80 的 challenge server 不带
//! 来源白名单（白名单在 443 server），CA 才验证得到；钩子必须在 certbot 之前写好，
//! 否则续期配置里记不到它；nginx 读的是**复制件**，光更新 CA 的 live 目录不会生效。
//!
//! 失败语义：① 成功但 ③ 失败 ⇒ 反代已装好，仍是自签证书（浏览器会告警），
//! 面板**可用但降级**。错误信息必须点明这一点，不许让用户以为「什么都没发生」。
//!
//! ## 为什么放在 panel-api 而不是 panel-os
//!
//! 编排要复用 `crate::blocking::run_sync_in_blocking`（Q-01 唯一出口）与
//! `invoke_script`（脚本参数的唯一构造点）。`panel-cli` 本就依赖 `panel-api`
//! （见 `cmd/db.rs` 复用 `routes::backups::*_cli`），同步 `fn main()` 只需建一个
//! runtime 即可 `block_on` 本模块的 `run()`——与 `upgrade` / `db` / `alert` 同款。
//! 进度用 [`Reporter`] 抽象：Web 侧转发到任务中心 SSE，CLI 侧打到终端，
//! 编排本身不认识任何一种前端。

use panel_core::{PanelError, Result};
use std::path::{Path, PathBuf};

/// 本次开启公网访问选中的 TLS 档位。**唯一判定点**：后端拼 argv、CLI 拼 argv、
/// 前端摘要、源码守卫都认这份枚举，避免「前端说 http、后端发自签」那类假控制。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsChoice {
    NoTls,
    SelfSigned,
    Custom,
    ExistingCert,
    Acme,
}

/// 五档判定的输入。刻意只收布尔，不收证书路径或数据库 id —— 那些是 Web 才有的
/// 概念，CLI 没有 `cert_id`；把结构化入参塞进共享层反而会逼 CLI 造假数据。
#[derive(Debug, Clone, Copy, Default)]
pub struct TlsFlags {
    /// 真·明文 HTTP（脚本 `--no-tls`）
    pub no_tls: bool,
    /// 现场生成自签证书（脚本 `--self-signed`）
    pub self_signed: bool,
    /// 手填证书链 / 私钥（任一给了即为真；两半是否齐看 `custom_pair_valid`）
    pub custom: bool,
    /// `custom=true` 时，证书链与私钥是否成对
    pub custom_pair_valid: bool,
    /// 从「证书」列表选已有证书（Web 专有，CLI 恒 false）
    pub existing_cert: bool,
    /// 一次开启全自动：申请 CA 可信证书并登记续期
    pub acme: bool,
}

/// 五档互斥 +「必须显式选一档」。抽成纯函数是为了能真跑测试，而不是只断言
/// 源码里有这个函数名；Web 与 CLI 都调它，任一处另写一份规则就会分叉。
///
/// ⚠ 刻意拒绝「一档都不给」：脚本对空参数会静默回退成自签 HTTPS，
/// 而前端摘要可能写 http:// —— 用户以为开了明文，实际拿到自签证书。
/// 宁可 400 说清楚，也不许让默认值替用户做决定。**CLI 的历史默认行为**
/// 由其调用方显式把 `self_signed` 置真后再传进来（见 `cmd/security.rs`），
/// 不是在共享层偷偷放宽。
pub fn choose_tls(f: TlsFlags) -> std::result::Result<TlsChoice, String> {
    let picked = [f.acme, f.no_tls, f.self_signed, f.existing_cert, f.custom]
        .iter()
        .filter(|x| **x)
        .count();
    if picked == 0 {
        return Err("必须明确选择一种 HTTPS 方式（自动申请证书 / 自签证书 / 已有证书 / 不启用 HTTPS），不能留空由脚本猜".into());
    }
    if picked > 1 {
        return Err("HTTPS 方式只能选一种：自动申请证书、自签证书、已有证书、不启用 HTTPS 不可同时给出（证书链与私钥算同一项）".into());
    }
    if f.acme {
        return Ok(TlsChoice::Acme);
    }
    if f.no_tls {
        return Ok(TlsChoice::NoTls);
    }
    if f.existing_cert {
        return Ok(TlsChoice::ExistingCert);
    }
    if f.custom {
        if !f.custom_pair_valid {
            // 文案刻意保留：守卫 cert_pairing_is_validated 钉着它，
            // 也是用户唯一能看懂的「为什么只填一半不行」。
            return Err("证书链与私钥必须成对提供（或都不给以使用自签）".into());
        }
        return Ok(TlsChoice::Custom);
    }
    Ok(TlsChoice::SelfSigned)
}

/// 邮箱只做「像个邮箱」的粗判，真正的校验在 CA 侧。
/// 过度严格（要求合法 TLD 列表之类）会把真实用户挡在门外，且规则必然漂移。
pub fn validate_email(email: &str) -> std::result::Result<(), &'static str> {
    let e = email.trim();
    if e.is_empty() {
        return Err("自动申请证书需要填写邮箱（CA 用它发送证书到期通知）");
    }
    if e.len() > 254 || e.chars().any(char::is_whitespace) {
        return Err("邮箱格式不合法");
    }
    let mut it = e.split('@');
    let local = it.next().unwrap_or("");
    let host = it.next().unwrap_or("");
    if it.next().is_some() || local.is_empty() || host.is_empty()
        || !host.contains('.') || host.starts_with('.') || host.ends_with('.')
    {
        return Err("邮箱格式不合法");
    }
    Ok(())
}

/// 进度出口。Web 侧把事件转发到 `panel_task::Progress`（SSE 广播），CLI 侧直接
/// 打印到终端。编排只认这两个方法，不依赖任务中心、不依赖 TTY。
#[async_trait::async_trait]
pub trait Reporter: Send + Sync {
    async fn set(&self, pct: u8, msg: &str);
    async fn log(&self, line: &str);
}

/// 一次开启全自动的入参。路径一律在 `run()` 里现取 `panel_os::paths`，
/// 不在提交时复制一份可能漂移的快照。
#[derive(Debug, Clone)]
pub struct Plan {
    pub domain: String,
    pub allow: Vec<String>,
    pub email: String,
    pub no_firewall: bool,
}

/// 四步编排。**Web 任务体与 CLI 唯一共用的执行入口**。
///
/// 返回 nginx 实际引用的证书链路径，供调用方写进任务产物 / 打印验收清单。
pub async fn run(plan: &Plan, r: &dyn Reporter) -> Result<PathBuf> {
    let cert_dir = panel_os::paths::expose_cert_dir();
    let webroot = panel_os::paths::expose_acme_webroot();
    let hook = panel_os::paths::expose_cert_deploy_hook_path();

    // ① 反代 + 临时自签证书。脚本自己会建 WEBROOT（HTTP-01 的落点）。
    r.set(5, "安装反向代理（临时自签证书）").await;
    let mut args: Vec<String> = vec!["-d".into(), plan.domain.clone()];
    for c in &plan.allow {
        args.push("-a".into());
        args.push(c.clone());
    }
    args.push("--self-signed".into());
    if plan.no_firewall {
        args.push("--no-firewall".into());
    }
    let out = tokio::task::spawn_blocking(move || invoke_script(&args))
        .await
        .map_err(|e| PanelError::Internal(format!("expose 任务失败：{e}")))?
        .map_err(PanelError::Internal)?;
    for line in out.lines().take(80) {
        r.log(line).await;
    }

    // ② 续期钩子必须在 certbot 之前写好：argv 里传的就是这个绝对路径。
    r.set(30, "登记证书自动续期钩子").await;
    write_deploy_hook(&hook, &cert_dir).await?;

    // ③ 签发。失败时反代仍在（自签），必须把这个中间态说清楚。
    r.set(45, "申请可信证书（HTTP-01 验证域名）").await;
    let domains = vec![plan.domain.clone()];
    let (cert_pem, key_pem) = panel_os::tls::issue_acme_with_hook(
        &domains, &plan.email, &webroot, &hook,
    )
    .await
    .map_err(|e| {
        PanelError::Internal(format!(
            "CA 证书签发失败：{e}。反向代理已经装好，当前仍是临时自签证书（浏览器会告警）；\
             请确认域名已解析到本机、公网可访问 80 端口后重试，或改用自签 / 已有证书。"
        ))
    })?;

    // ④ 覆盖 nginx 引用的固定路径 + 删 MARKER + reload。
    r.set(80, "切换到可信证书并重载 Web 服务器").await;
    switch_to_ca_cert(&cert_dir, &cert_pem, &key_pem).await?;

    r.set(100, "完成").await;
    Ok(cert_dir.join("fullchain.pem"))
}

/// 把路径安全地嵌进 shell 脚本文本（单引号 + 转义内部单引号）。
/// 路径来自 `panel_os::paths`，不含用户可控内容，但拼接规则仍要正确。
fn shell_quote(p: &Path) -> String {
    format!("'{}'", p.to_string_lossy().replace('\'', "'\\''"))
}

/// certbot deploy-hook 脚本文本。**抽成纯函数供守卫与单测断言**：
/// 少了 `RENEWED_LINEAGE` 就是「续期后啥也没同步」，少了 reload 就是「同步了但
/// nginx 还在用旧证书」——两者都不会在首次签发时暴露，是典型延迟爆炸型故障。
pub fn deploy_hook_source(cert_dir: &Path) -> String {
    // 模板是 deploy/ 下的真实 .sh 文件（可独立校验语法），编译期内嵌进二进制。
    // 不在 Rust 源码里写脚本文本，是分层门禁的硬要求：脚本文本会带上 shell
    // 解释器声明，容易被「禁止 shell 解释」判据当成业务层调 shell。
    const TEMPLATE: &str = include_str!("../../../deploy/expose-cert-deploy-hook.sh");
    let dir = cert_dir.to_string_lossy();
    TEMPLATE
        .replace("__CERT_DIR__", &dir)
        .replace("__TARGET__", &shell_quote(cert_dir))
}

/// 写 deploy-hook。全部同步 IO 收进同一个 spawn_blocking：
/// `ci/check_sync_io.py` 会扫 async fn 里的 std::fs。
async fn write_deploy_hook(hook: &Path, cert_dir: &Path) -> Result<()> {
    let hook = hook.to_path_buf();
    let text = deploy_hook_source(cert_dir);
    tokio::task::spawn_blocking(move || -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = hook.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| PanelError::Internal(format!("创建续期钩子目录失败：{e}")))?;
        }
        std::fs::write(&hook, text)
            .map_err(|e| PanelError::Internal(format!("写续期钩子失败：{e}")))?;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| PanelError::Internal(format!("设置续期钩子权限失败：{e}")))?;
        Ok(())
    })
    .await
    .map_err(|e| PanelError::Internal(format!("写续期钩子任务失败：{e}")))??;
    Ok(())
}

/// 把 CA 签发的 PEM 原子覆盖到 nginx 引用的固定路径，删自签 MARKER，再 reload nginx。
/// 先写 `.tmp` 再 rename：nginx reload 期间绝不能读到写了一半的 PEM。
async fn switch_to_ca_cert(cert_dir: &Path, cert_pem: &str, key_pem: &str) -> Result<()> {
    let dir = cert_dir.to_path_buf();
    let cert = cert_pem.to_string();
    let key = key_pem.to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&dir)
            .map_err(|e| PanelError::Internal(format!("创建证书目录失败：{e}")))?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| PanelError::Internal(format!("设置证书目录权限失败：{e}")))?;

        let fc = dir.join("fullchain.pem");
        let pk = dir.join("privkey.pem");
        let fc_tmp = dir.join(".fullchain.pem.tmp");
        let pk_tmp = dir.join(".privkey.pem.tmp");
        std::fs::write(&fc_tmp, &cert)
            .map_err(|e| PanelError::Internal(format!("写证书链失败：{e}")))?;
        std::fs::set_permissions(&fc_tmp, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| PanelError::Internal(format!("设置证书链权限失败：{e}")))?;
        std::fs::write(&pk_tmp, &key)
            .map_err(|e| PanelError::Internal(format!("写私钥失败：{e}")))?;
        std::fs::set_permissions(&pk_tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| PanelError::Internal(format!("设置私钥权限失败：{e}")))?;
        std::fs::rename(&fc_tmp, &fc)
            .map_err(|e| PanelError::Internal(format!("替换证书链失败：{e}")))?;
        std::fs::rename(&pk_tmp, &pk)
            .map_err(|e| PanelError::Internal(format!("替换私钥失败：{e}")))?;
        let _ = std::fs::remove_file(dir.join(".self-signed-by-forkpanel"));

        // 配置没被改，但证书换了：仍先 -t 再 reload，失败时给出真实原因。
        let t = crate::blocking::run_sync_in_blocking(panel_os::Bin::Nginx, &["-t"])
            .map_err(|e| PanelError::Internal(format!("nginx -t 调用失败：{e}")))?;
        if t.code != Some(0) {
            return Err(PanelError::Command {
                bin: "nginx".into(),
                detail: format!("nginx -t 失败：{}", panel_core::sanitize::stderr(&t.stderr)),
            });
        }
        let r = crate::blocking::run_sync_in_blocking(panel_os::Bin::Systemctl, &["reload", "nginx"]);
        if !matches!(r.as_ref().map(|o| o.code), Ok(Some(0))) {
            let r2 = crate::blocking::run_sync_in_blocking(panel_os::Bin::Nginx, &["-s", "reload"])
                .map_err(|e| PanelError::Internal(format!("nginx reload 调用失败：{e}")))?;
            if r2.code != Some(0) {
                return Err(PanelError::Command {
                    bin: "nginx".into(),
                    detail: format!("重载 nginx 失败：{}", panel_core::sanitize::stderr(&r2.stderr)),
                });
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| PanelError::Internal(format!("切换证书任务失败：{e}")))??;
    Ok(())
}

/// 调 `expose-public.sh`。**脚本参数的唯一构造点**：Web 的 apply / remove 与
/// 本模块四步编排的第 ① 步都经这里；与 CLI 同步臂的 `invoke_expose` 同款语义
/// （脚本不存在给明确提示、非零退出把脚本输出原样带回）。
pub(crate) fn invoke_script(script_args: &[String]) -> std::result::Result<String, String> {
    let script = panel_os::paths::panel_expose_script_path();
    let script_s = script
        .to_str()
        .ok_or_else(|| format!("expose 脚本路径非 UTF-8：{}", script.display()))?;
    if !script.exists() {
        return Err(format!(
            "找不到 expose 脚本 {}（是否漏装？重新跑 install.sh 或手动部署 deploy/expose-public.sh）",
            script.display()
        ));
    }
    let mut argv: Vec<&str> = Vec::with_capacity(script_args.len() + 1);
    argv.push(script_s);
    for a in script_args {
        argv.push(a.as_str());
    }
    let out = crate::blocking::run_sync_in_blocking(panel_os::Bin::Bash, &argv)
        .map_err(|e| format!("调用 expose 脚本失败：{e}"))?;
    if out.code != Some(0) {
        return Err(format!(
            "expose-public.sh 失败（退出码 {:?}）：\n{}{}",
            out.code, out.stdout, out.stderr
        ));
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prod() -> String {
        panel_testutil::production_source(include_str!("expose_acme.rs"))
    }

    // ── 五档互斥：共享判据必须真跑，不能只断言源码里有这个函数名 ──

    #[test]
    fn choose_tls_rejects_empty_choice() {
        let e = choose_tls(TlsFlags::default()).unwrap_err();
        assert!(e.contains("必须明确选择"), "空档必须报清楚，不能让默认值替用户做决定：{e}");
    }

    #[test]
    fn choose_tls_maps_each_mode() {
        assert_eq!(choose_tls(TlsFlags { acme: true, ..Default::default() }).unwrap(), TlsChoice::Acme);
        assert_eq!(choose_tls(TlsFlags { no_tls: true, ..Default::default() }).unwrap(), TlsChoice::NoTls);
        assert_eq!(choose_tls(TlsFlags { self_signed: true, ..Default::default() }).unwrap(), TlsChoice::SelfSigned);
        assert_eq!(choose_tls(TlsFlags { existing_cert: true, ..Default::default() }).unwrap(), TlsChoice::ExistingCert);
        assert_eq!(choose_tls(TlsFlags { custom: true, custom_pair_valid: true, ..Default::default() }).unwrap(), TlsChoice::Custom);
    }

    #[test]
    fn choose_tls_rejects_half_a_cert_pair() {
        let e = choose_tls(TlsFlags { custom: true, ..Default::default() }).unwrap_err();
        assert!(e.contains("必须成对提供"), "只给证书链要被拒：{e}");
    }

    #[test]
    fn choose_tls_rejects_overlapping_modes() {
        assert!(choose_tls(TlsFlags { acme: true, no_tls: true, ..Default::default() }).is_err());
        assert!(choose_tls(TlsFlags { no_tls: true, self_signed: true, ..Default::default() }).is_err());
        assert!(choose_tls(TlsFlags { existing_cert: true, self_signed: true, ..Default::default() }).is_err());
        assert!(choose_tls(TlsFlags { existing_cert: true, custom: true, custom_pair_valid: true, ..Default::default() }).is_err());
    }

    #[test]
    fn acme_email_validation() {
        assert!(validate_email("").is_err(), "缺邮箱必须拒");
        assert!(validate_email("ops@example.com").is_ok());
        for bad in ["abc", "a b@c.com", "a@@b.com", "a@b", "a@.com", "a@b."] {
            assert!(validate_email(bad).is_err(), "{bad} 不该被当成合法邮箱");
        }
    }

    // ── 续期钩子：少一行就是 90 天后静默过期 ──

    #[test]
    fn deploy_hook_really_syncs_and_reloads() {
        let s = deploy_hook_source(Path::new("/var/lib/forkpanel/ssl/public-access"));
        assert!(s.contains("RENEWED_LINEAGE"), "钩子必须读 certbot 续期产物目录");
        assert!(s.contains("'/var/lib/forkpanel/ssl/public-access'"), "目标路径必须真的注入");
        assert!(s.contains("cp \"$RENEWED_LINEAGE/fullchain.pem\""), "证书链要同步到 nginx 引用的复制件");
        assert!(s.contains("cp \"$RENEWED_LINEAGE/privkey.pem\""), "私钥同样要同步");
        assert!(s.contains("chmod 0600"), "私钥权限不能放宽");
        assert!(s.contains(".self-signed-by-forkpanel"), "必须删自签记号，否则重跑脚本可能把 CA 证书换回自签");
        assert!(s.contains("nginx -t"), "重载前必须校验配置");
        assert!(s.contains("systemctl reload nginx") && s.contains("nginx -s reload"),
            "两种 reload 通道都要有（systemd 与非 systemd 主机）");
        assert!(!s.contains("__TARGET__") && !s.contains("__CERT_DIR__"), "模板占位符不许残留");
    }

    #[test]
    fn shell_quote_escapes_single_quotes() {
        assert_eq!(shell_quote(Path::new("/a/b'c")), "'/a/b'\\''c'");
    }

    // ── 四步编排：登记了没人读＝假控制 ──

    #[test]
    fn acme_orchestration_is_fully_wired() {
        let prod = prod();
        for (pct, what) in [
            ("r.set(5,", "装反代"),
            ("r.set(30,", "写续期钩子"),
            ("r.set(45,", "申请 CA 证书"),
            ("r.set(80,", "切换证书"),
        ] {
            assert_eq!(prod.matches(pct).count(), 1, "{what} 进度点必须恰好一处");
        }
        assert!(prod.contains("args.push(\"--self-signed\".into())"), "第一步必须先用自签把 443/80 challenge 路径装出来");
        assert!(prod.contains("write_deploy_hook(&hook, &cert_dir)"), "钩子必须在 certbot 之前写好");
        assert!(prod.contains("issue_acme_with_hook("), "签发必须带 deploy-hook 版本");
        assert!(prod.contains("switch_to_ca_cert(&cert_dir, &cert_pem, &key_pem)"), "签发后必须真的切换证书");
        assert!(prod.contains("panel_os::paths::expose_cert_dir()") && prod.contains("panel_os::paths::expose_cert_deploy_hook_path()"),
            "证书目录与 hook 路径必须走 paths 抽象");
        assert!(prod.contains("反向代理已经装好"), "CA 签发失败时要点明反代仍在、当前是自签");
    }

    /// 阻塞调用必须挪出 async worker：直接调 run_sync 会卡住整个 runtime。
    /// 3 处 = 装反代 / 写钩子 / 切证书；少了就是把耗时动作钉在 tokio worker 上。
    #[test]
    fn blocking_script_calls_are_offloaded() {
        assert_eq!(
            prod().matches("tokio::task::spawn_blocking").count(),
            3,
            "装反代 / 写钩子 / 切证书 都要 spawn_blocking"
        );
    }

    /// `invoke_script` 必须真的经唯一出口调脚本。删掉这条调用，四步第 ① 步就
    /// 成了「收下参数却不做事」的假编排，而所有纯函数测试依然全绿。
    #[test]
    fn invoke_script_uses_the_blocking_outlet() {
        let prod = prod();
        assert!(prod.contains("run_sync_in_blocking(panel_os::Bin::Bash"),
            "必须经唯一出口（Bin::Bash argv 直传）调脚本");
        assert!(prod.contains("panel_os::paths::panel_expose_script_path()"),
            "脚本路径必须走 paths 抽象");
    }
}
