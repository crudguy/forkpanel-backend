//! 面板自身 TLS 监听（`[server.tls]` / `panel expose --public --self-signed`）。
//!
//! # 为什么不用 axum-server
//!
//! `axum::serve` 的 `into_make_service_with_connect_info::<SocketAddr>()` 会为每个
//! 请求注入真实 TCP 对端；`login` 的防暴力与审计里的 `actor_ip` 全都靠它。
//! axum-server 的 TLS accept 不提供 ConnectInfo，换过去会让这些判据**静默失效**
//! （来源判定拿不到 peer ⇒ 防暴力按错误 IP 分桶、审计丢失真实来源）。
//!
//! 所以这里只把「TLS 包装」交给 tokio-rustls，HTTP 仍走 hyper-util，并且由本
//! 模块在进入 Router 之前显式 `insert(ConnectInfo(peer))` —— 与明文路径同语义。
//!
//! # 与明文路径的差异（刻意保留）
//!
//! - 明文路径用 `axum::serve(...).with_graceful_shutdown(...)`（成熟、有上游维护）；
//! - TLS 路径自己维护 accept 循环：收到 SIGTERM/SIGINT 后停止 accept，等在途连接
//!   最多 10 秒再 abort。这个窗口与明文路径的 `sched.drain(5s)` 是同一量级，
//!   不会让正在落盘的备份被硬断。
//!
//! 证书/私钥只读一次；文件内容非法时**启动即失败**，绝不回退到明文（静默降级
//! 会让用户以为自己在 HTTPS 上输口令）。

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::Router;
use panel_core::{PanelError, Result};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

/// 读取 PEM 证书链 + 私钥，构造 rustls 配置。
///
/// 失败一律 `ConfigInvalid`（配置层错误，不是 internal）——部署者看到的是
/// 「哪个文件不对」，而不是一句无法行动的 internal。
pub(crate) fn load_server_config(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>> {
    // 显式选择 aws-lc provider，避免依赖进程里其他库是否安装了默认 provider。
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());

    let cert_pem = std::fs::read(cert).map_err(|e| PanelError::ConfigInvalid {
        detail: format!("读取 TLS 证书 {} 失败：{e}", cert.display()),
    })?;
    let key_pem = std::fs::read(key).map_err(|e| PanelError::ConfigInvalid {
        detail: format!("读取 TLS 私钥 {} 失败：{e}", key.display()),
    })?;

    let certs = rustls_pemfile::certs(&mut cert_pem.as_slice())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| PanelError::ConfigInvalid {
            detail: format!("解析 TLS 证书 {} 失败：{e}", cert.display()),
        })?;
    if certs.is_empty() {
        return Err(PanelError::ConfigInvalid {
            detail: format!("TLS 证书 {} 里没有 CERTIFICATE 块", cert.display()),
        });
    }
    let private_key = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .map_err(|e| PanelError::ConfigInvalid {
            detail: format!("解析 TLS 私钥 {} 失败：{e}", key.display()),
        })?
        .ok_or_else(|| PanelError::ConfigInvalid {
            detail: format!("TLS 私钥 {} 里没有 PKCS#8 / RSA / EC 私钥块", key.display()),
        })?;

    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| PanelError::ConfigInvalid {
            detail: format!("初始化 TLS 协议版本失败：{e}"),
        })?
        .with_no_client_auth()
        .with_single_cert(certs, private_key)
        .map_err(|e| PanelError::ConfigInvalid {
            detail: format!("TLS 证书与私钥不匹配（{} / {}）：{e}", cert.display(), key.display()),
        })?;
    Ok(Arc::new(cfg))
}

/// 在已绑定的 listener 上以 TLS 提供服务，直到收到 SIGTERM / SIGINT。
///
/// `app` 与明文路径是同一份 Router：路由、中间件、回环判定完全一致。
pub(crate) async fn serve_tls(
    listener: tokio::net::TcpListener,
    app: Router,
    cert: &Path,
    key: &Path,
) -> Result<()> {
    let acceptor = TlsAcceptor::from(load_server_config(cert, key)?);
    let mut conns = tokio::task::JoinSet::new();

    let shutdown = crate::cmd::serve::shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        // accept 的瞬时错误（EMFILE / ECONNABORTED）不该终止整个服务：
                        // 与 axum::serve 的行为对齐，记录后继续。
                        eprintln!("[panel] TLS accept 失败（继续监听）：{e}");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                conns.spawn(async move {
                    let tls = match acceptor.accept(stream).await {
                        Ok(s) => s,
                        Err(e) => {
                            // 握手失败是常态（扫描器、错误客户端），不记 error 级。
                            eprintln!("[panel] TLS 握手失败 {peer}：{e}");
                            return;
                        }
                    };
                    let io = hyper_util::rt::TokioIo::new(tls);
                    let service = hyper::service::service_fn(
                        move |mut req: hyper::Request<hyper::body::Incoming>| {
                            // 与 into_make_service_with_connect_info 同语义：真实 TCP peer。
                            // 反代场景下 peer 恒为回环，那是既有约定（见 routes/auth.rs
                            // client_ip：只有回环 peer 才信 X-Real-IP）。
                            req.extensions_mut().insert(ConnectInfo(peer));
                            let mut app = app.clone();
                            async move { tower::Service::call(&mut app, req).await }
                        },
                    );
                    if let Err(e) = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, service)
                    .await
                    {
                        // 客户端提前断开（EPIPE）很常见，不值得刷屏。
                        let msg = e.to_string();
                        if !msg.contains("connection reset") && !msg.contains("broken pipe") {
                            eprintln!("[panel] TLS 连接异常结束 {peer}：{e}");
                        }
                    }
                });
            }
        }
    }

    // 停止 accept 后给在途连接一个有限排空窗口；超时即主动中止，
    // 避免 systemd 的 StopTimeout 到了再被 SIGKILL。
    let drained = tokio::time::timeout(Duration::from_secs(10), async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        conns.abort_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "panel-tls-{}-{}-{tag}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// 文件不存在必须报 ConfigInvalid（带路径），不能 panic、也不能静默回退明文。
    #[test]
    fn missing_files_are_config_errors() {
        let d = tmp("missing");
        let e = load_server_config(&d.join("cert.pem"), &d.join("key.pem")).unwrap_err();
        let msg = format!("{e}");
        assert!(msg.contains("证书"), "错误必须点名是证书/私钥问题：{msg}");
        std::fs::remove_dir_all(&d).ok();
    }

    /// 空/非 PEM 文件必须被拒：这是「文件在但内容坏」的真实部署形态
    /// （例如把 nginx 的自签路径指错成了空文件）。
    #[test]
    fn empty_pem_is_rejected() {
        let d = tmp("empty");
        let cert = d.join("cert.pem");
        let key = d.join("key.pem");
        std::fs::write(&cert, b"not a pem\n").unwrap();
        std::fs::write(&key, b"not a pem\n").unwrap();
        let e = load_server_config(&cert, &key).unwrap_err();
        assert!(format!("{e}").contains("CERTIFICATE"), "必须明确指出缺 CERTIFICATE 块：{e}");
        std::fs::remove_dir_all(&d).ok();
    }
}
