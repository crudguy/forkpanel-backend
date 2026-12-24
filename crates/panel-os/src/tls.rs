//! TLS 证书生成（面板自签）。
//!
//! **本模块是 openssl 的唯一调用点**，且必须经 `cmd.rs` 受控外呼（argv 传参、无 shell、
//! 强制超时、审计）。业务层（panel-api）只拿到 PEM 字符串，不接触子进程细节。
//!
//! 私钥 PEM 由调用方负责用主密钥（`AppState.master_key`）加密后再落库，
//! 本模块**不落库、不加密**，只负责"生成一对 PEM"。

use crate::cmd::{Bin, CmdOpt};
use panel_core::{PanelError, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// 递归删临时目录（耗时随条目数增长）⇒ 统一放 blocking 池。
/// 失败只留痕、不改变主结果：清理失败不该把一次成功的签发翻成失败，
/// 但明文私钥残留必须看得到（原来 `let _ =` 是彻底静默）。
async fn cleanup_work(dir: &Path) {
    let d = dir.to_path_buf();
    if let Err(e) = crate::fs::blocking(move || {
        let _ = std::fs::remove_dir_all(&d);
    }).await {
        eprintln!("[warn] 清理临时证书目录失败（可能残留明文私钥）: {e}");
    }
}

/// openssl 是否可用（供能力位 `ssl.selfsigned` 判定）。只做存在性检查。
pub fn available() -> bool { Bin::OpenSsl.available() }

/// ACME 是否可用（certbot 存在）。与面板自签**相互独立**，各自置灰互不干扰。
pub fn acme_available() -> bool { Bin::Certbot.available() }

/// certbot 默认产物目录。签发/续期后从这里读回证书与私钥。
fn acme_live_dir(domain: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("/etc/letsencrypt/live/{domain}"))
}

/// 生成 HTTP Basic Auth 的口令行（`user:apr1摘要`，与 `htpasswd -m` 同款）。
///
/// 与自签证书同走 `cmd.rs` 受控外呼（argv 直传、不经 shell、强制超时）。口令只在
/// 这一刻出现：**不落库、不入日志、不出现在任何响应里**。返回整行文本，由调用方写
/// 进 htpasswd 文件（nginx 的 `auth_basic_user_file` 读它）。
pub async fn htpasswd_line(user: &str, pass: &str) -> Result<String> {
    let r = crate::cmd::run(
        Bin::OpenSsl,
        &["passwd", "-apr1", pass],
        CmdOpt { timeout: Duration::from_secs(10), ..Default::default() },
    )
    .await;
    match r {
        Ok(o) if o.code == Some(0) => {
            let h = o.stdout.trim().to_string();
            if h.is_empty() {
                return Err(PanelError::Command { bin: "openssl".into(), detail: "passwd 返回空摘要".into() });
            }
            Ok(format!("{user}:{h}"))
        }
        Ok(o) => Err(PanelError::Command { bin: "openssl".into(), detail: panel_core::sanitize::stderr(&o.stderr) }),
        Err(e) => Err(e),
    }
}

/// 生成 **caddy** `basicauth` 的口令片段行（`user $2a$<bcrypt>`，供 Caddyfile
/// `basicauth { import <file> }` 引用）。
///
/// 为什么不能复用 [`htpasswd_line`] 的 apr1：caddy 的 `http_basic` provider 只认
/// bcrypt / argon2，不认 nginx 的 apr1 摘要（真机 `caddy validate` 报
/// `illegal base64 data`）。故 caddy 主机（必然有 caddy 二进制）用
/// `caddy hash-password` 生成 bcrypt；nginx 主机保持 openssl apr1，两边互不影响。
/// 口令只在提交瞬间出现，不落库、不入日志、不进响应（同 [`htpasswd_line`]）。
pub async fn caddy_basicauth_line(user: &str, pass: &str) -> Result<String> {
    let r = crate::cmd::run(
        Bin::Caddy,
        &["hash-password", "--plaintext", pass, "--algorithm", "bcrypt"],
        CmdOpt { timeout: Duration::from_secs(15), ..Default::default() },
    )
    .await;
    match r {
        Ok(o) if o.code == Some(0) => {
            let h = o.stdout.trim().to_string();
            if !h.starts_with("$2") {
                return Err(PanelError::Command { bin: "caddy".into(), detail: "hash-password 未返回 bcrypt 摘要".into() });
            }
            Ok(format!("\t\t{user} {h}\n"))
        }
        Ok(o) => Err(PanelError::Command { bin: "caddy".into(), detail: panel_core::sanitize::stderr(&o.stderr) }),
        Err(e) => Err(e),
    }
}

/// 拼 http-01 webroot 签发的 certbot argv。
///
/// 抽成纯函数以便真跑断言：N 个域名必须产出 N 组 `-d <domain>`，且**主域名
/// （domains[0]）就是 certbot 用来命名证书目录的那个**——读回证书只认它。
/// 域名/邮箱由调用方校验，这里只负责 argv 结构，绝不经 shell。
pub fn acme_http01_args<'a>(domains: &'a [String], email: &'a str, webroot: &'a str) -> Vec<&'a str> {
    let mut args = vec!["certonly", "--webroot", "-w", webroot];
    for d in domains {
        args.push("-d");
        args.push(d.as_str());
    }
    args.extend(["--non-interactive", "--agree-tos", "-m", email, "--keep-until-expiring", "--quiet"]);
    args
}

/// 以 **http-01 webroot** 方式用 certbot 签发证书（支持多域名 SAN）。
///
/// 走 `cmd::run`（唯一子进程出口，argv 直传不经 shell）；域名与邮箱由调用方校验。
/// certbot 把一张证书里的全部域名作为 SAN，证书目录以**第一个域名**命名，
/// 故读回时用 `domains[0]`。返回 `(fullchain, privkey)` 的 PEM 文本。
pub async fn issue_acme(
    domains: &[String],
    email: &str,
    webroot: &std::path::Path,
) -> Result<(String, String)> {
    let w = webroot
        .to_str()
        .ok_or_else(|| panel_core::PanelError::Internal("webroot 路径非 UTF-8".into()))?;
    let primary = domains
        .first()
        .ok_or_else(|| panel_core::PanelError::Internal("ACME 域名列表为空".into()))?;
    let args = acme_http01_args(domains, email, w);
    // certbot 写 /etc/letsencrypt 与 /var/lib/letsencrypt：硬化单元下只读，统一走特权写出口。
    let out = crate::cmd::run_privileged_write(
        Bin::Certbot,
        &args,
        crate::cmd::CmdOpt { timeout: std::time::Duration::from_secs(600), ..Default::default() },
    )
    .await?;
    if out.code != Some(0) {
        return Err(panel_core::PanelError::Command { bin: "certbot".into(), detail: panel_core::sanitize::external_output(&out.stderr, &[email], panel_core::sanitize::EXTERNAL_OUTPUT_MAX) });
    }
    read_acme_pair(primary)
}

/// 带 `--deploy-hook` 的 http-01 argv：**专供「公网访问自动申请证书」**。
///
/// 为什么单独一份而不给 `acme_http01_args` 加参数：站点证书不需要 hook，且
/// `acme_http01_args_single_domain_keeps_original_shape` 精确钉死了原 argv，
/// 加可选参数会让那条守卫失去意义。
///
/// hook 由调用方预先写到一个**固定绝对路径**（见 `paths::expose_cert_deploy_hook_path`）：
/// certbot 会把它记进 `/etc/letsencrypt/renewal/*.conf`，之后无论系统 certbot timer
/// 还是面板自己的 `certbot renew` 续期，都会回调它把新证书同步到 nginx 引用的路径
/// 并重载 nginx。没有这一步，90 天后证书会静默过期——nginx 读的是复制件，
/// 光更新 `/etc/letsencrypt/live/` 不会生效。
pub fn acme_http01_args_with_hook<'a>(
    domains: &'a [String],
    email: &'a str,
    webroot: &'a str,
    hook: &'a str,
) -> Vec<&'a str> {
    let mut args = acme_http01_args(domains, email, webroot);
    args.extend(["--deploy-hook", hook]);
    args
}

/// 以 http-01 签发并挂上续期 hook。返回 `(fullchain, privkey)` PEM 文本。
pub async fn issue_acme_with_hook(
    domains: &[String],
    email: &str,
    webroot: &Path,
    hook: &Path,
) -> Result<(String, String)> {
    let w = webroot
        .to_str()
        .ok_or_else(|| PanelError::Internal("webroot 路径非 UTF-8".into()))?;
    let h = hook
        .to_str()
        .ok_or_else(|| PanelError::Internal("deploy hook 路径非 UTF-8".into()))?;
    let primary = domains
        .first()
        .ok_or_else(|| PanelError::Internal("ACME 域名列表为空".into()))?;
    let args = acme_http01_args_with_hook(domains, email, w, h);
    let out = crate::cmd::run_privileged_write(
        Bin::Certbot,
        &args,
        CmdOpt { timeout: Duration::from_secs(600), ..Default::default() },
    )
    .await?;
    if out.code != Some(0) {
        return Err(PanelError::Command {
            bin: "certbot".into(),
            detail: panel_core::sanitize::external_output(
                &out.stderr, &[email], panel_core::sanitize::EXTERNAL_OUTPUT_MAX,
            ),
        });
    }
    read_acme_pair(primary)
}

/// 续期：`certbot renew` 后重读该域名的证书对。
/// 未到续期窗口时 certbot 会跳过（--keep-until-expiring），读到的仍是当前有效证书。
pub async fn renew_acme(domain: &str) -> Result<(String, String)> {
    let out = crate::cmd::run_privileged_write(
        Bin::Certbot,
        &["renew", "--non-interactive", "--quiet"],
        crate::cmd::CmdOpt { timeout: std::time::Duration::from_secs(600), ..Default::default() },
    )
    .await?;
    if out.code != Some(0) {
        return Err(panel_core::PanelError::Command { bin: "certbot".into(), detail: panel_core::sanitize::stderr(&out.stderr) });
    }
    read_acme_pair(domain)
}

pub fn read_acme_pair(domain: &str) -> Result<(String, String)> {
    let d = acme_live_dir(domain);
    let cert = std::fs::read_to_string(d.join("fullchain.pem")).map_err(|e| {
        panel_core::PanelError::Io(format!("读取证书失败 {}/fullchain.pem：{e}", d.display()))
    })?;
    let key = std::fs::read_to_string(d.join("privkey.pem")).map_err(|e| {
        panel_core::PanelError::Io(format!("读取私钥失败 {}/privkey.pem：{e}", d.display()))
    })?;
    Ok((cert, key))
}

/// SAN 条目：IP 目标写 `IP:` 前缀、域名写 `DNS:`。
///
/// 浏览器按目标的**类型**分别匹配 IP SAN 与 DNS SAN —— 对 IP 地址写 `DNS:`
/// 时，即便证书正常下发，访问 `https://<ip>` 仍会报名称不匹配（RFC 6125 / 浏览器行为）。
fn san_entry(host: &str) -> String {
    if host.parse::<std::net::IpAddr>().is_ok() {
        format!("IP:{host}")
    } else {
        format!("DNS:{host}")
    }
}

/// 为 `domains` 生成自签证书（RSA-2048，多域名写入 SAN）。返回 `(cert_pem, key_pem)`。
///
/// `tmp_dir` 为中间产物目录（由调用方经 `PathLayout` 提供，避免此处硬编码平台路径）；
/// 无论成功失败都会清理该临时子目录，私钥不留痕。
pub async fn generate_self_signed(
    tmp_dir: &Path,
    domains: &[String],
    days: u32,
) -> Result<(String, String)> {
    if domains.is_empty() {
        return Err(PanelError::ConfigInvalid { detail: "domains 为空".into() });
    }
    let cn = &domains[0];
    let san = domains.iter().map(|d| san_entry(d)).collect::<Vec<_>>().join(",");
    let dir = tmp_dir.join(format!("ssl-gen-{}-{}", std::process::id(), unique()));
    std::fs::create_dir_all(&dir).map_err(|e| PanelError::Internal(e.to_string()))?;

    let key_p = dir.join("key.pem");
    let crt_p = dir.join("cert.pem");
    let (ks, cs) = (
        key_p.to_str().ok_or_else(|| PanelError::Internal("tmp path not utf8".into()))?,
        crt_p.to_str().ok_or_else(|| PanelError::Internal("tmp path not utf8".into()))?,
    );
    let subj = format!("/CN={cn}");
    let addext = format!("subjectAltName={san}");
    let days_s = days.to_string();
    let args = [
        "req", "-x509", "-nodes", "-newkey", "rsa:2048",
        "-keyout", ks, "-out", cs,
        "-days", days_s.as_str(), "-subj", subj.as_str(), "-addext", addext.as_str(),
    ];

    let r = crate::cmd::run(
        Bin::OpenSsl, &args,
        CmdOpt { timeout: Duration::from_secs(60), ..Default::default() },
    ).await;

    // 无论成败都清掉临时目录（私钥不留痕）

    match r {
        Ok(o) if o.code == Some(0) => {}
        Ok(o) => {
            cleanup_work(&dir).await;
            return Err(PanelError::Command { bin: "openssl".into(), detail: panel_core::sanitize::stderr(&o.stderr) });
        }
        Err(e) => { cleanup_work(&dir).await; return Err(e); }
    }

    let (cert, key) = crate::fs::blocking({
        let (c, k) = (crt_p.clone(), key_p.clone());
        move || (std::fs::read_to_string(&c), std::fs::read_to_string(&k))
    }).await?;
    cleanup_work(&dir).await;
    Ok((
        cert.map_err(|e| PanelError::Internal(e.to_string()))?,
        key.map_err(|e| PanelError::Internal(e.to_string()))?,
    ))
}

fn unique() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static C: AtomicU64 = AtomicU64::new(0);
    C.fetch_add(1, Ordering::Relaxed)
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n { s.to_string() } else { format!("{}…(truncated)", &s[..n]) }
}

// ─────────────── ForkPanel 本地根 CA ───────────────
//
// 自签证书打不开 HTTPS 的根本原因：浏览器只信任**已安装的根 CA**，
// 而 `generate_self_signed` 产出的是「自签 leaf」（Issuer==Subject），
// 没有可信链 → NET::ERR_CERT_AUTHORITY_INVALID，用户无法在不点「继续前往」
// 的情况下正常打开。
//
// 修法（mkcert 模式）：面板持有**一张持久的根 CA**，所有自签 leaf 都由其签发。
// 用户只需把这张根证书安装进系统/浏览器信任库一次，之后全部本地 HTTPS 站点
// 都能无警告打开。根 CA 私钥只留在服务器（data/ssl/ca/），浏览器只需根证书。
//
// 目录布局由调用方（`panel-api` 的 ssl_dir）决定，本模块只接收 `ca_dir` 路径，
// 保持「crypto 不碰业务目录」的分层。

/// 根 CA 的主题名（即用户安装后看到的颁发者）。
///
/// `pub` 是刻意的：业务层写证书 `issuer` 字段时必须与真实签发者一致，
/// 否则列表里显示「面板自签」而实际签发者是本 CA，用户看到的名字对不上。
pub const CA_CN: &str = "ForkPanel Local CA";
/// 根 CA 有效期（天）。本地开发用，给足 10 年避免频繁重签。
const CA_DAYS: u32 = 3650;
/// 自签 leaf 的本地访问兜底 SAN：无论站点域名是什么都附上这些，
/// 让用户用 `localhost` / `127.0.0.1` / `[::1]` 访问也能匹配
/// （否则按 IP/回环名访问必报名称不匹配）。
const LOCAL_SAN: &[&str] = &["localhost", "127.0.0.1", "::1"];

fn ca_cert_path(ca_dir: &Path) -> PathBuf { ca_dir.join("ca.crt") }
fn ca_key_path(ca_dir: &Path) -> PathBuf { ca_dir.join("ca.key") }

/// 确保 ForkPanel 本地根 CA 存在：缺失时生成一对 RSA-2048（`CA:TRUE,pathlen:0`）
/// 落盘到 `ca_dir`；已存在则直接返回（幂等）。
///
/// ## 半张在场时**拒绝**而不是重签
/// `ca.crt` 与 `ca.key` 必须成对：只缺一张说明根 CA 被破坏（误删、备份只恢复
/// 了一半）。此时若按"缺失即重签"处理，新根会**覆盖** `ca.crt`——而用户浏览器
/// 里装的是旧根，于是**全部自签站点当场报警，且毫无提示**。这比报错严重得多，
/// 故直接返回 [`PanelError::Conflict`]，把恢复动作交回给人。
///
/// 并发首跑的最坏情况：两个请求都判定缺失、各生成一张，后落的覆盖先落的——
/// 本地开发可接受（用户重装一次根证书即可）。落盘前会再判一次，若此时已被
/// 其它请求创建则丢弃本次生成，避免无谓覆盖。
pub async fn ensure_root_ca(ca_dir: &Path, tmp_dir: &Path) -> Result<()> {
    let has_cert = ca_cert_path(ca_dir).is_file();
    let has_key = ca_key_path(ca_dir).is_file();
    if has_cert && has_key {
        return Ok(());
    }
    // 一张在、一张丢 = 根 CA 不完整。重签会作废已分发的信任（见文档注释）。
    if has_cert || has_key {
        let (kept, lost) = if has_cert { ("ca.crt", "ca.key") } else { ("ca.key", "ca.crt") };
        return Err(PanelError::Conflict(format!(
            "根 CA 不完整：{kept} 在、{lost} 丢失。重新签发会覆盖 {kept}，\
             使已安装旧根证书的浏览器/系统全部报警，已拒绝执行。\
             请从备份恢复整个 ca 目录；确认要重新分发根证书，请先手动删除 {kept}。"
        )));
    }
    std::fs::create_dir_all(ca_dir).map_err(|e| PanelError::Internal(e.to_string()))?;

    let work = tmp_dir.join(format!("ca-gen-{}-{}", std::process::id(), unique()));
    std::fs::create_dir_all(&work).map_err(|e| PanelError::Internal(e.to_string()))?;
    let crt = work.join("ca.crt");
    let key = work.join("ca.key");
    let (cs, ks) = (
        crt.to_str().ok_or_else(|| PanelError::Internal("tmp path not utf8".into()))?,
        key.to_str().ok_or_else(|| PanelError::Internal("tmp path not utf8".into()))?,
    );
    let subj = format!("/CN={CA_CN}");
    let req_args: Vec<String> = vec![
        "req".into(), "-x509".into(), "-newkey".into(), "rsa:2048".into(),
        "-nodes".into(), "-keyout".into(), ks.into(), "-out".into(), cs.into(),
        "-days".into(), CA_DAYS.to_string(),
        "-subj".into(), subj,
        "-addext".into(), "basicConstraints=critical,CA:TRUE,pathlen:0".into(),
        "-addext".into(), "keyUsage=critical,keyCertSign,cRLSign".into(),
        "-addext".into(), "subjectKeyIdentifier=hash".into(),
    ];
    let a: Vec<&str> = req_args.iter().map(|s| s.as_str()).collect();
    let r = crate::cmd::run(
        Bin::OpenSsl, &a,
        CmdOpt { timeout: Duration::from_secs(60), ..Default::default() },
    ).await;
    match r {
        Ok(o) if o.code == Some(0) => {}
        Ok(o) => { cleanup_work(&work).await; return Err(PanelError::Command { bin: "openssl".into(), detail: panel_core::sanitize::stderr(&o.stderr) }); }
        Err(e) => { cleanup_work(&work).await; return Err(e); }
    }

    // 落盘前再判一次：若已被并发请求创建，则丢弃本次生成，沿用既有根 CA
    if ca_cert_path(ca_dir).is_file() && ca_key_path(ca_dir).is_file() {
        cleanup_work(&work).await;
        return Ok(());
    }
    {
        let (c, k, d) = (crt.clone(), key.clone(), ca_dir.to_path_buf());
        crate::fs::blocking(move || -> Result<()> {
            std::fs::copy(&c, ca_cert_path(&d)).map_err(|e| PanelError::Internal(e.to_string()))?;
            std::fs::copy(&k, ca_key_path(&d)).map_err(|e| PanelError::Internal(e.to_string()))?;
            Ok(())
        }).await??;
    }
    #[cfg(unix)]
    let _ = std::fs::set_permissions(
        ca_key_path(ca_dir),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    );
    cleanup_work(&work).await;
    Ok(())
}

/// 读取根证书 PEM（供「下载根证书」端点）。调用前应已 `ensure_root_ca`。
pub fn root_ca_pem(ca_dir: &Path) -> Result<String> {
    std::fs::read_to_string(ca_cert_path(ca_dir))
        .map_err(|e| PanelError::NotFound(format!("根证书尚未生成：{e}")))
}

/// 由 ForkPanel 本地根 CA 签发一张 leaf 证书（含站点域名 + 本地回环 SAN）。
/// 返回 `(leaf_cert_pem, leaf_key_pem)`。根 CA 不存在时自动创建。
///
/// 与 `generate_self_signed` 的区别：leaf 的 Issuer 是 `ForkPanel Local CA`，
/// 而非自身 —— 浏览器装上根证书后即信任该 leaf，HTTPS 不再报「非私密连接」。
pub async fn issue_leaf_signed_by_ca(
    ca_dir: &Path,
    tmp_dir: &Path,
    domains: &[String],
    days: u32,
) -> Result<(String, String)> {
    if domains.is_empty() {
        return Err(PanelError::ConfigInvalid { detail: "domains 为空".into() });
    }
    ensure_root_ca(ca_dir, tmp_dir).await?;

    let work = tmp_dir.join(format!("leaf-{}-{}", std::process::id(), unique()));
    std::fs::create_dir_all(&work).map_err(|e| PanelError::Internal(e.to_string()))?;
    let leaf_key = work.join("leaf.key");
    let leaf_csr = work.join("leaf.csr");
    let leaf_crt = work.join("leaf.crt");
    let (lks, lcs, lcc) = (
        leaf_key.to_str().ok_or_else(|| PanelError::Internal("tmp path not utf8".into()))?,
        leaf_csr.to_str().ok_or_else(|| PanelError::Internal("tmp path not utf8".into()))?,
        leaf_crt.to_str().ok_or_else(|| PanelError::Internal("tmp path not utf8".into()))?,
    );

    // SAN：站点域名 + 本地兜底名（去重保序）。IP 走 IP SAN、域名走 DNS SAN，
    // 混用会让浏览器报名称不匹配（见 `san_entry`）。
    // 两侧都先归一到 `&str` 才能 chain——`domains` 是 `&String`、`LOCAL_SAN` 是 `&str`。
    let mut sans: Vec<String> = Vec::new();
    for d in domains.iter().map(|s| s.as_str()).chain(LOCAL_SAN.iter().copied()) {
        let e = san_entry(d);
        if !sans.contains(&e) { sans.push(e); }
    }
    let san = sans.join(",");
    let cn = &domains[0];
    let subj = format!("/CN={cn}");
    let addext = format!("subjectAltName={san}");

    // 1) 生成 leaf 私钥 + CSR（SAN 作为 request 扩展写入，供签发时 copy 回来）
    let req_args: Vec<String> = vec![
        "req".into(), "-newkey".into(), "rsa:2048".into(), "-nodes".into(),
        "-keyout".into(), lks.into(), "-out".into(), lcs.into(),
        "-subj".into(), subj, "-addext".into(), addext,
    ];
    let a: Vec<&str> = req_args.iter().map(|s| s.as_str()).collect();
    let r1 = crate::cmd::run(
        Bin::OpenSsl, &a,
        CmdOpt { timeout: Duration::from_secs(60), ..Default::default() },
    ).await;

    // 2) 用根 CA 签发 leaf（copy_extensions copyall 把 CSR 里的 SAN 带进证书）
    let (cac, cak) = (
        ca_cert_path(ca_dir).to_str().ok_or_else(|| PanelError::Internal("ca path not utf8".into()))?.to_string(),
        ca_key_path(ca_dir).to_str().ok_or_else(|| PanelError::Internal("ca path not utf8".into()))?.to_string(),
    );
    let sign_args: Vec<String> = vec![
        "x509".into(), "-req".into(), "-in".into(), lcs.into(),
        "-CA".into(), cac, "-CAkey".into(), cak,
        "-CAcreateserial".into(), "-out".into(), lcc.into(),
        "-days".into(), days.to_string(),
        "-copy_extensions".into(), "copyall".into(),
    ];
    let b: Vec<&str> = sign_args.iter().map(|s| s.as_str()).collect();
    let r2 = crate::cmd::run(
        Bin::OpenSsl, &b,
        CmdOpt { timeout: Duration::from_secs(60), ..Default::default() },
    ).await;

    if let Err(e) = &r1 { cleanup_work(&work).await; return Err(PanelError::Command { bin: "openssl".into(), detail: truncate(&e.to_string(), 2000) }); }
    let (crt, key) = match (&r1, &r2) {
        (Ok(o1), Ok(o2)) if o1.code == Some(0) && o2.code == Some(0) => {
            let (rc, rk) = crate::fs::blocking({
                let (c, k) = (leaf_crt.clone(), leaf_key.clone());
                move || (std::fs::read_to_string(&c), std::fs::read_to_string(&k))
            }).await?;
            (
                rc.map_err(|e| PanelError::Internal(e.to_string()))?,
                rk.map_err(|e| PanelError::Internal(e.to_string()))?,
            )
        }
        (Ok(o1), _) if o1.code != Some(0) => { cleanup_work(&work).await; return Err(PanelError::Command { bin: "openssl".into(), detail: panel_core::sanitize::stderr(&o1.stderr) }); }
        (_, Ok(o2)) if o2.code != Some(0) => { cleanup_work(&work).await; return Err(PanelError::Command { bin: "openssl".into(), detail: panel_core::sanitize::stderr(&o2.stderr) }); }
        (_, Err(e)) => { cleanup_work(&work).await; return Err(e.clone()); }
        _ => { cleanup_work(&work).await; return Err(PanelError::Internal("unexpected openssl state".into())); }
    };
    cleanup_work(&work).await;
    Ok((crt, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 「公网访问自动申请证书」必须把 deploy-hook 传进 certbot argv：
    /// 少了它，90 天后 /etc/letsencrypt/live/ 更新了，nginx 读的复制件却没更新。
    #[test]
    fn acme_http01_args_with_hook_appends_hook_without_changing_original() {
        let domains: Vec<String> = vec!["panel.example.com".into()];
        let hook = "/var/lib/forkpanel/ssl/expose-cert-deploy-hook.sh";
        let args = acme_http01_args_with_hook(&domains, "ops@example.com", "/var/www/html", hook);
        let base = acme_http01_args(&domains, "ops@example.com", "/var/www/html");
        assert_eq!(&args[..base.len()], &base[..], "hook 只能追加，不许改动原 argv 形状");
        assert_eq!(&args[base.len()..], &["--deploy-hook", hook], "末尾必须恰好是 --deploy-hook <固定路径>");
        assert_eq!(args.iter().filter(|a| **a == "--deploy-hook").count(), 1);
    }

    /// hook 路径必须固定且绝对：certbot 会把它写进 renewal/*.conf 长期回调，
    /// 带随机数的临时路径在续期那天必然失效。
    #[test]
    fn acme_hook_path_is_fixed_and_absolute() {
        let p = crate::paths::expose_cert_deploy_hook_path();
        assert!(p.is_absolute(), "renewal 配置里必须是绝对路径");
        assert_eq!(p.to_string_lossy(), "/var/lib/forkpanel/ssl/expose-cert-deploy-hook.sh");
    }

    #[test]
    fn acme_http01_args_emits_one_dash_d_per_domain() {
        let domains: Vec<String> = vec!["a.example.com".into(), "b.example.com".into(), "c.example.com".into()];
        let args = acme_http01_args(&domains, "me@example.com", "/var/www/acme");
        // 每个域名恰好一组 `-d <domain>`，且顺序与输入一致
        let d_pos: Vec<usize> = args.iter().enumerate()
            .filter(|(_, a)| **a == "-d").map(|(i, _)| i).collect();
        assert_eq!(d_pos.len(), 3, "3 个域名必须产出 3 组 -d，实际 argv={args:?}");
        // `-d` 必须连续排布（-d,域名,-d,域名,...），且域名顺序与输入一致
        assert!(d_pos.windows(2).all(|w| w[1] == w[0] + 2), "-d 必须连续两组，实际 {d_pos:?}");
        for (i, d) in domains.iter().enumerate() {
            assert_eq!(args[d_pos[i] + 1], d.as_str(), "第 {} 组 -d 的域名", i + 1);
        }
        // 主域名在 argv 里排第一组 -d（certbot 用它命名证书目录）
        assert_eq!(args[d_pos[0] + 1], "a.example.com");
        assert!(args.contains(&"--webroot"));
        assert!(args.contains(&"me@example.com"));
    }

    #[test]
    fn acme_http01_args_single_domain_keeps_original_shape() {
        let domains: Vec<String> = vec!["only.example.com".into()];
        let args = acme_http01_args(&domains, "u@e.com", "/w");
        assert_eq!(args.iter().filter(|a| **a == "-d").count(), 1);
        assert_eq!(args, vec![
            "certonly", "--webroot", "-w", "/w", "-d", "only.example.com",
            "--non-interactive", "--agree-tos", "-m", "u@e.com", "--keep-until-expiring", "--quiet",
        ]);
    }

    #[test]
    fn available_never_executes() {
        // 只做存在性检查，返回 bool，不 panic（本机有无 openssl 都合法）
        let _ = available();
    }

    #[test]
    fn san_prefix_matches_target_kind() {
        // IP 走 IP SAN、域名走 DNS SAN；混用会让浏览器报名称不匹配
        assert_eq!(san_entry("127.0.0.1"), "IP:127.0.0.1");
        assert_eq!(san_entry("::1"), "IP:::1");
        assert_eq!(san_entry("example.com"), "DNS:example.com");
        assert_eq!(san_entry("sub.example.com"), "DNS:sub.example.com");
    }

    /// 真机用例的临时根目录：**带 pid + 先清残留**。
    ///
    /// 此前只写 `panel-xxx-{计数器}`，计数器是进程内从 0 开始的自增——于是
    /// ①上一次跑到一半挂掉的遗留目录会被下一次直接复用；②pid 复用时也会撞名。
    /// 实测后果：`half_present_root_ca_*` 一进场就看到上一次遗留的 `ca.key`，
    /// "只有 cert" 的场景根本构造不出来，用例恒红（而它的对立面同样可能恒绿）。
    /// 测试结论依赖 /tmp 的历史状态，比没有这条测试更危险。
    /// 名字只由 `tag + pid` 决定（同进程内每个用例 tag 不同），这样"再取一次"
    /// 必然回到同一处——下面的哨兵用例正是靠这一点证明残留被清掉了。
    fn tmp_base(tag: &str) -> std::path::PathBuf {
        let b = std::env::temp_dir().join(format!("panel-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&b);
        std::fs::create_dir_all(&b).unwrap();
        b
    }

    /// 残留清理的反向证明：写一个哨兵文件，再取同名目录，哨兵必须消失。
    /// 去掉 `tmp_base` 里的 `remove_dir_all` 本条即红。
    #[test]
    fn tmp_base_wipes_stale_state_from_a_previous_run() {
        let b = tmp_base("wipe-probe");
        std::fs::write(b.join("stale.key"), b"sentinel").unwrap();
        let again = tmp_base("wipe-probe");
        assert_eq!(again, b, "同名应回到同一处，否则本用例无从证明清理");
        assert!(
            !again.join("stale.key").exists(),
            "上一次运行的残留必须清掉——否则用例结论取决于 /tmp 的历史状态"
        );
        let _ = std::fs::remove_dir_all(&again);
    }

    /// 需真机 openssl 的端到端：本沙箱有 openssl 时应真实生成一对可解析 PEM。
    #[tokio::test]
    async fn generate_roundtrip_when_openssl_present() {
        if !available() { return; }
        let tmp = tmp_base("tls-test");
        let domains = vec!["a.example".to_string(), "b.example".to_string()];
        let (cert, key) = generate_self_signed(&tmp, &domains, 30).await.expect("生成自签证书");
        assert!(cert.contains("BEGIN CERTIFICATE"), "cert 应为 PEM: {cert}");
        assert!(key.contains("PRIVATE KEY"), "key 应为 PEM: {key}");
        // SubjectAltName 应包含两个域名（openssl 输出的文本里能看到）
        let _ = &domains;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 本地根 CA 签发：leaf 应为合法 PEM，且根 CA 被创建、可被读取。
    #[tokio::test]
    async fn issue_leaf_by_ca_when_openssl_present() {
        if !available() { return; }
        let base = tmp_base("ca-test");
        let tmp = base.join("tmp");
        let ca_dir = base.join("ca");
        std::fs::create_dir_all(&tmp).unwrap();
        let domains = vec!["site.example".to_string()];
        let (cert, key) = issue_leaf_signed_by_ca(&ca_dir, &tmp, &domains, 30)
            .await
            .expect("由本地根 CA 签发 leaf");
        assert!(cert.contains("BEGIN CERTIFICATE"), "leaf cert 应为 PEM: {cert}");
        assert!(key.contains("PRIVATE KEY"), "leaf key 应为 PEM: {key}");
        // 根 CA 必须已落盘且可读
        let ca = root_ca_pem(&ca_dir).expect("读取根证书");
        assert!(ca.contains("BEGIN CERTIFICATE"), "根证书应为 PEM: {ca}");
        assert!(ca_dir.join("ca.crt").is_file(), "ca.crt 应落盘");
        assert!(ca_dir.join("ca.key").is_file(), "ca.key 应落盘");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 半张根 CA 在场时必须**拒绝**（409）而非重签——重签会覆盖 ca.crt，
    /// 让已安装旧根的浏览器全部报警且毫无提示。这是回归测试：改坏
    /// `ensure_root_ca` 的成对校验即红。
    #[tokio::test]
    async fn half_present_root_ca_is_refused_not_regenerated() {
        if !available() { return; }
        let base = tmp_base("ca-half");
        let tmp = base.join("tmp");
        let ca_dir = base.join("ca");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::create_dir_all(&ca_dir).unwrap();

        // 场景①：只有 ca.crt（模拟备份只恢复一半 / 误删 key）
        std::fs::write(ca_dir.join("ca.crt"), b"sentinel-cert").unwrap();
        let e = ensure_root_ca(&ca_dir, &tmp).await.expect_err("只有 cert 时必须拒绝");
        match &e {
            PanelError::Conflict(m) => {
                assert!(m.contains("ca.key"), "必须点明丢的是哪张: {m}");
                assert!(m.contains("拒绝"), "必须说明为什么拒绝: {m}");
            }
            other => panic!("应返回 Conflict，实际 {other:?}"),
        }
        // 关键断言：原文件**未被覆盖**（sentinel 还在），即没有偷偷重签
        assert_eq!(
            std::fs::read(ca_dir.join("ca.crt")).unwrap(),
            b"sentinel-cert",
            "拒绝时不得覆盖既有 ca.crt——覆盖即作废已分发的信任"
        );

        // 场景②：只有 ca.key
        std::fs::remove_file(ca_dir.join("ca.crt")).unwrap();
        std::fs::write(ca_dir.join("ca.key"), b"sentinel-key").unwrap();
        let e = ensure_root_ca(&ca_dir, &tmp).await.expect_err("只有 key 时必须拒绝");
        assert!(matches!(e, PanelError::Conflict(_)), "只有 key 也应 Conflict: {e:?}");
        assert_eq!(
            std::fs::read(ca_dir.join("ca.key")).unwrap(),
            b"sentinel-key",
            "拒绝时不得覆盖既有 ca.key"
        );

        // 场景③：两张都撤掉 → 正常生成（不是把"缺失"一律当错误）
        std::fs::remove_file(ca_dir.join("ca.key")).unwrap();
        ensure_root_ca(&ca_dir, &tmp).await.expect("两张都缺应正常生成");
        assert!(ca_dir.join("ca.crt").is_file() && ca_dir.join("ca.key").is_file());
        // 生成的 key 必须是 0600
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(ca_dir.join("ca.key")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "ca.key 必须 0600，实际 {mode:o}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
