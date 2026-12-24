//! 中间件（设计方案 §1.3）：会话注入、写操作 CSRF + 权限、安全响应头、请求体限流、请求级结构化日志。
//!
//! 分层纪律：中间件不写业务逻辑，只做"能不能进"与"要不要记"。

use crate::{
    auth::{self, Session, SessionCache},
    error::{ApiError, ApiResult},
    AppState,
};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderValue, Method},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::sync::Arc;

/// 从请求中解析会话。失败返回 401/403 而非继续。
pub async fn require_auth(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let sid = extract_cookie(req.headers(), "panel_sid");
    // 惰性恢复：内存未命中时按 sid_hash 查库重建 —— 面板重启后会话仍有效
    // （库里只有哈希，故只能验证重建，符合「凭据不落库」纪律）
    let session = match sid.as_ref() {
        Some(s) => state.sessions.get_or_restore(s, &state.pool).await,
        None => None,
    };
    match session {
        Some(s) => {
            // sid 一并透出：会话管理需区分「自己」（CurrentSid 提取器）
            if let Some(id) = &sid {
                req.extensions_mut().insert(crate::routes::CurrentSid(id.clone()));
            }
            req.extensions_mut().insert(s);
            next.run(req).await
        }
        None => ApiError::unauthorized().into_response(),
    }
}

/// 写操作守卫：CSRF + Origin/浏览器 Fetch 元数据校验。**必须在 require_auth 之后。**
pub async fn guard_write(req: Request, next: Next) -> Response {
    if !matches!(*req.method(), Method::POST | Method::PUT | Method::PATCH | Method::DELETE) {
        return next.run(req).await;
    }

    // 1) Origin 必须在白名单（防跨站）
    if let Some(origin) = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
        // 严格同源：https://host 或 http://host（仅本地监听时允许 http）
        let ok = origin == format!("https://{host}") || origin == format!("http://{host}");
        if !ok { return ApiError::csrf().into_response(); }
    } else if req.headers().get(header::REFERER).is_some() {
        // 有 Referer 但无 Origin（老式表单）→ 拒绝
        return ApiError::csrf().into_response();
    } else if cross_site_fetch(req.headers()) {
        // Origin / Referer 都被隐私策略或代理剥掉时，浏览器仍会带 Sec-Fetch-Site。
        // 它不能由页面 JS 伪造；非 same-origin / none 一律拒绝，不能只靠 token 放行。
        return ApiError::csrf().into_response();
    }

    // 2) 双提交 token
    let cookie_token = extract_cookie(req.headers(), "panel_csrf");
    let header_token = req.headers().get("x-csrf-token").and_then(|v| v.to_str().ok());
    if !auth::csrf_ok(cookie_token.as_deref(), header_token) {
        return ApiError::csrf().into_response();
    }

    next.run(req).await
}

/// 浏览器请求是否来自跨站 / 同站异源。三者都缺（curl / 脚本客户端）时返回 false：
/// 这类客户端走双提交 token，强制 Origin 会打断所有自动化；只有**明确带浏览器
/// Fetch 元数据**的请求才用 Sec-Fetch-Site 补上被剥掉的 Origin/Referer 信号。
fn cross_site_fetch(h: &HeaderMap) -> bool {
    h.get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            let s = s.trim();
            s != "same-origin" && s != "none"
        })
        .unwrap_or(false)
}

/// 每个 HTML 响应生成的一次性 style nonce（hex，128 bit，取自 CSPRNG）。
///
/// 为什么需要：xterm 5.x 的 DOM renderer 靠 `document.createElement('style')` 动态注入
/// 光标 / ANSI 颜色 / 字体样式。`style-src-elem 'self'`（无 nonce、无 unsafe-inline）
/// 会拒绝这类动态样式（实测 style 元素 `sheet === null`），表现为终端「没光标、没颜色」。
/// 给 `style-src-elem` 下发一次性 nonce，并把同一个 nonce 注入到 HTML 的 `<html>` 属性上，
/// 前端读它挂到 xterm 创建的 style 元素，即可让终端正常渲染。
///
/// nonce 逐响应随机：重放旧 nonce 无效；且只出现在本次 HTML + 本次 CSP 头中。
pub(crate) fn new_style_nonce() -> String {
    let mut b = [0u8; 16];
    panel_core::crypto::fill_os_random(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 构造带一次性 style nonce 的 CSP 头值。抽成纯函数供守卫直接断言，
/// 避免「常量写了没人用」的假绿。
///
/// 口径（按浏览器真实语义拆分，互不打架）：
/// - `script-src 'self'`：**严格**，无 nonce、无 unsafe-inline——不给内联脚本开口子，
///   是 CSP 真正的 XSS 防线；
/// - `style-src-elem 'self' 'nonce-{nonce}'`：管 `<style>` / `<link rel=stylesheet>`，
///   只放行带本次 nonce 的动态 `<style>`（xterm 经 `terminalTheme.xtermDocument` 挂 nonce）；
/// - `style-src-attr 'unsafe-inline'`：管属性式内联样式（Vue 模板 `style="..."`、
///   `setAttribute('style', ...)`）。nonce 对 style 属性无效，属性通道只能由单独的
///   attr 指令放行；CSS 注入面远小于脚本注入（只能改外观、改不了行为）；
/// - `style-src 'self' 'unsafe-inline'`：给不认 `style-src-elem/attr` 的老浏览器兜底
///   （这里没有 nonce，所以 `unsafe-inline` 不会被忽略）。
///
/// ⚠ 绝不能把 nonce 与 `'unsafe-inline'` 写进**同一条** style-src 指令：按 CSP 规范，
/// 同一指令内只要出现 nonce/hash，浏览器就忽略 `'unsafe-inline'`——旧版
/// `style-src 'self' 'unsafe-inline' 'nonce-...'` 正是因此在发行版里把属性样式全拦掉。
pub(crate) fn csp_header_value(nonce: &str) -> String {
    format!(
        "default-src 'self'; script-src 'self'; \
         style-src 'self' 'unsafe-inline'; \
         style-src-elem 'self' 'nonce-{nonce}'; \
         style-src-attr 'unsafe-inline'; \
         img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; \
         base-uri 'none'; form-action 'self'",
    )
}

/// 无 nonce 版本（非 HTML 响应 / 未能注入 nonce 的 HTML）：`style-src-elem` 退回 `'self'`，
/// 属性样式仍由 `style-src-attr` 放行；绝不下发一个页面里不存在的 nonce。
pub(crate) fn csp_header_value_without_nonce() -> String {
    "default-src 'self'; script-src 'self'; \
     style-src 'self' 'unsafe-inline'; \
     style-src-elem 'self'; \
     style-src-attr 'unsafe-inline'; \
     img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; \
     base-uri 'none'; form-action 'self'"
        .to_string()
}

/// 把 nonce 注入 HTML 的 `<html>` 开标签：`<html` → `<html data-csp-nonce="...">`。
/// 只替换第一处且要求存在 `<html`，找不到则原样返回（不让 CSP 与页面值不匹配：
/// 调用方仅在注入成功时才把 nonce 写进 CSP 头）。
pub(crate) fn inject_nonce_into_html(html: &str, nonce: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let pos = lower.find("<html")?;
    let mut out = String::with_capacity(html.len() + nonce.len() + 24);
    out.push_str(&html[..pos + 5]);
    out.push_str(" data-csp-nonce=\"");
    out.push_str(nonce);
    out.push('"');
    out.push_str(&html[pos + 5..]);
    Some(out)
}

/// 对 HTML 响应把 nonce 注入 `<html>` 属性，返回（新响应, 是否成功注入）。
/// 非 HTML 响应原样返回。抽成独立 async fn，避免 `into_parts` 移动在调用方引发的借用检查问题。
async fn inject_html_nonce(res: Response) -> (Response, Option<String>) {
    let is_html = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().starts_with("text/html"))
        .unwrap_or(false);
    if !is_html {
        return (res, None);
    }

    let nonce = new_style_nonce();
    let (parts, body) = res.into_parts();
    // 内嵌 index.html 约 1KB；8MB 上限足够且防止异常大 body 被整体读进内存。
    let bytes = match axum::body::to_bytes(body, 8 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return (Response::from_parts(parts, axum::body::Body::empty()), None),
    };
    let html = match std::str::from_utf8(&bytes) {
        Ok(h) => h,
        Err(_) => return (Response::from_parts(parts, axum::body::Body::from(bytes)), None),
    };
    let injected = match inject_nonce_into_html(html, &nonce) {
        Some(s) => s,
        None => return (Response::from_parts(parts, axum::body::Body::from(bytes)), None),
    };

    let new_len = injected.len().to_string();
    let mut out = Response::from_parts(parts, axum::body::Body::from(injected));
    // 重算长度：body 变长了，陈旧的 Content-Length 会让浏览器截断 HTML。
    out.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&new_len).unwrap_or_else(|_| HeaderValue::from_static("0")),
    );
    (out, Some(nonce))
}

/// 面板自身是否以 TLS 监听（由 serve 链注入，避免中间件再读 config / 改环境变量）。
/// 反代终结 TLS 的另一条路径由 `effective_https` 通过 `PANEL_TLS` / 转发头判断。
#[derive(Clone, Copy)]
pub struct SelfTls(pub bool);

/// 安全响应头（设计方案 §1.3）。script-src 静态 `self`（不使用 nonce，不给内联脚本开口子）；
/// style-src-elem 逐响应下发一次性 nonce（仅供 xterm 动态 `<style>`），
/// style-src-attr 放行属性式内联样式（模板 `style="..."` / `setAttribute('style')`）。
pub async fn security_headers(req: Request, next: Next) -> Response {
    // req 马上 move 给 next.run，所有判据必须**先**从它身上取完。
    let peer = req.extensions().get::<ConnectInfo<std::net::SocketAddr>>().map(|p| p.0);
    let self_tls = req.extensions().get::<SelfTls>().map(|v| v.0).unwrap_or(false);
    let https = effective_https(req.headers(), peer, self_tls);
    let res = next.run(req).await;
    // nonce_applied 只在「HTML 响应 + 成功把 nonce 写进 <html>」时为 Some。
    // CSP 头必须与之一致：绝不下发一个页面里不存在的 nonce（那样 xterm 挂了也对不上）。
    let (mut res, nonce_applied) = inject_html_nonce(res).await;

    let h = res.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert("Permissions-Policy", HeaderValue::from_static("geolocation=(), microphone=(), camera=()"));
    // 只对成功注入 nonce 的 HTML 下发带 nonce 的 CSP；其余响应（API / 静态资源 / 异常 HTML）
    // 用不含 nonce 的同款策略，绝不下发一个页面里不存在的 nonce。
    let csp = match nonce_applied.as_deref() {
        Some(n) => csp_header_value(n),
        None => csp_header_value_without_nonce(),
    };
    // ⚠ 热路径不 panic：Cargo.toml 设了 panic=abort，此处一旦 unwrap 失败是进程级
    // 终止而非单请求 500。nonce 来自安全字符集，正常不会失败；但构造失败时仍要
    // 下发一条有效 CSP——回落到无 nonce 的同款静态策略（此时页面里可能有 nonce，
    // 但 CSP 不含它只是让那些动态 <style> 不生效，绝不比"进程崩掉"更糟）。
    match HeaderValue::from_str(&csp) {
        Ok(v) => { h.insert(header::CONTENT_SECURITY_POLICY, v); }
        Err(_) => {
            h.insert(header::CONTENT_SECURITY_POLICY,
                     HeaderValue::from_static("default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"));
        }
    }
    // PANEL_HSTS 是用户显式开关（HSTS 在 max-age 内无法撤回），https 是**生效前提**：
    // 只在开关打开且本请求确实走 HTTPS 时才下发。明文 http 即使误设开关也不能缓存强制跳转。
    if env_flag("PANEL_HSTS") && https {
        h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000; includeSubDomains"));
    }
    res
}

/// 本次请求是否真的跑在 HTTPS 上：面板自身 TLS、反代 drop-in、或**回环 peer** 转发的
/// `X-Forwarded-Proto: https`，三者取 OR。
///
/// ⚠ 只有 TCP peer 是回环才信转发头：官方反代与 `ssh -L` 都从回环连入，而公网直连时
/// 该头完全由客户端自填——采信它等于让任何人用一行 header 伪造 HTTPS，给自己套上
/// Secure Cookie / 缓存 HSTS，造成「HTTP 部署整站打不开」。与 `client_ip` 同一纪律。
/// peer 缺失（库用法 / oneshot 直调）一律不采信转发头，fail closed。
pub fn effective_https(
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
    self_tls: bool,
) -> bool {
    if self_tls || env_flag("PANEL_TLS") {
        return true;
    }
    let from_loopback = peer.map(|p| p.ip().is_loopback()).unwrap_or(false);
    if !from_loopback {
        return false;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).map(|v| v == "1").unwrap_or(false)
}

/// 从扩展中取出会话，缺失即 401（供需要登录但不需特定权限的读接口使用）
pub fn session_of(req: &Request) -> ApiResult<Session> {
    req.extensions().get::<Session>().cloned().ok_or_else(ApiError::unauthorized)
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        if kv.next()?.trim() == name {
            return kv.next().map(|v| v.trim().to_string());
        }
    }
    None
}

/// 请求体大小限制（设计方案 §1.2）：普通 JSON 1MB，文件上传单独走 100MB 的路由配置。
pub const BODY_LIMIT_JSON: usize = 1024 * 1024;
pub const BODY_LIMIT_UPLOAD: usize = 100 * 1024 * 1024;

/// 只读模式：所有写请求返回 403 READ_ONLY。
///
/// 判据取 `state.read_only`（启动期算一次），**不要在这里读环境变量**：
/// 此前正是"guard 只认环境变量、设置页也只展示环境变量"，导致 `config.toml` 的
/// `read_only = true` 是一条**配了不生效的假控制**——用户以为开了只读，实际写接口全通。
pub async fn read_only_guard(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let dry_run = req.uri().path() == "/api/v1/sites/apply/dry-run";
    if state.read_only
        && matches!(*req.method(), Method::POST | Method::PUT | Method::PATCH | Method::DELETE)
        && !dry_run
    {
        // 变更预演是只读语义：不落盘、不写库、不跑 nginx -t。
        // 只读实例上恰恰最需要它——否则用户看不到「真执行会改什么」。
        return ApiError::read_only().into_response();
    }
    next.run(req).await
}

/// 全局 per-IP 限流（L7 高频刷取）。生产链挂点：`.fallback()` 之后、
/// `request_log` 之前——被 429 的请求也要留日志行。具体次序与唯一性由
/// cmd/serve.rs 装配、main.rs 接线守卫钉死。
///
/// # IP 来源：与登录侧**同一判据**（`auth::client_ip`）
/// 判据收敛在 `client_ip` 一处：**只有 TCP peer 是回环时才信 `X-Real-IP` /
/// `X-Forwarded-For`**，公网直连一律用 TCP 对端。
///
/// 此前这里直接拿 `ConnectInfo` 的 peer IP 分桶，而官方反代（`panel expose`）
/// 固定 `proxy_pass 127.0.0.1` ⇒ 所有客户端共用 `127.0.0.1` 一个桶：既互相
/// 挤额度（600/min 被十几个人刷新就打 429），又给了任意客户端「狂打即全站 429」
/// 的免认证 DoS 开关。反代场景下登录侧已按真实 IP 分桶，限流不能退化成单桶。
///
/// 防伪造纪律不变：不要把这里改成「无条件读转发头」——公网 peer 自填的
/// `X-Real-IP` 一旦被采信，换一个头就换一个桶，限流等于不存在。
pub async fn ip_rate_limit(
    State(limiter): State<Arc<crate::ratelimit::IpLimiter>>,
    req: Request,
    next: Next,
) -> Response {
    let Some(peer) = req.extensions().get::<ConnectInfo<std::net::SocketAddr>>() else {
        // 无 ConnectInfo 只可能是库用法 / 单测 oneshot 直调（生产 axum::serve
        // 一定注入）。此处放行：这是装配问题而非攻击面；fail-closed 会让
        // 任何内嵌调用都 429，反而制造「配了就用不了」的假控制。
        return next.run(req).await;
    };
    let ip = crate::routes::auth::client_ip(req.headers(), Some(peer.0));
    match limiter.check_key(&ip) {
        Ok(()) => next.run(req).await,
        Err(wait) => ApiError::too_many_requests(wait).into_response(),
    }
}

pub type SharedSessions = Arc<SessionCache>;

// ═══════════════════════ 请求级结构化日志 ═══════════════════════

/// 请求级结构化日志（复盘 🟡 项）。每条请求一行，落 stderr；systemd 部署下
/// 由 journald 收集（`journalctl -u panel`），非 systemd 部署则打到启动终端。
/// **不写 /var/log/forkpanel 下的文件**——安装器已给 journald 配保留上限，
/// 详见 `deploy/install.sh` 与 `docs/deployment.md`「日志去向与保留」。
///
/// ```text
/// [panel] [http] method=GET path=/api/v1/version status=200 dur_ms=3 user=admin rid=-
/// ```
///
/// # 字段取舍（都是有意为之，不是漏写）
///
/// - **不记 query string / body / Header**：token 与 PII 最常挂在这些地方
///   （下载链接、Bearer 头），请求日志要能默认开启而不泄密；
/// - **不记客户端 IP**：serve 未接线 `ConnectInfo`，`X-Forwarded-For` 在无
///   反向代理时等于客户端自填——记了是污染不是证据。登录 IP 已由审计日志
///   （`audit()` 的 `actor_ip`）留底，爆破追溯走那条线；
/// - **`user` 只读内存会话缓存**（`SessionCache::get`，不查库、不 restore）：
///   本层是**最外层**，看不到 `require_auth` 插进请求扩展的 Session
///   （Request 已 move 给内层），故独立解析一次 cookie。缓存未命中
///   （刚重启、会话待重建）时记 `-`——绝不为一行日志放大读流量；
/// - **panic 也有行**：本层套在 `CatchPanicLayer` 之外，panic 被转成结构化
///   500 后回流经过本层记 `status=500`；panic 详情另有一行 `[PANIC]`
///   （见 `panic_guard`）；
/// - **SSE / WebSocket 只有一条**：在流建立时落行（`dur_ms` 是建立耗时），
///   后续帧由 hyper 在本层之下驱动，不会按事件刷屏。
///
/// # 为什么不引入 tracing
///
/// panel-api 现有日志设施就是 `eprintln!`（依赖预算纪律：零新依赖）。且
/// tracing 事件在未装 subscriber 的上下文（库用法、测试）里被**静默丢弃**——
/// "看着配了、其实什么都没记"正是本项目反复踩过的假控制形态。
pub async fn request_log(
    State(state): State<Arc<SessionCache>>,
    req: Request,
    next: Next,
) -> Response {
    let started = std::time::Instant::now();
    let method = req.method().as_str().to_string();
    // 只取 path：HTTP 请求行不允许空格/控制字符，path 天然没有日志注入面
    // （与 rid / username 不同，那两个必须过 sanitize_log_field）。
    let path = req.uri().path().to_string();
    let rid = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(|v| sanitize_log_field(v, RID_MAX_LEN))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "-".to_string());
    let user = session_cookie_user(&state, req.headers());
    let res = next.run(req).await;
    let line = format_request_line(
        &method,
        &path,
        res.status().as_u16(),
        started.elapsed().as_millis(),
        user.as_deref(),
        &rid,
    );
    eprintln!("{line}");
    res
}

/// `x-request-id` 上限：只是关联用，UUID 36 字符封顶。
const RID_MAX_LEN: usize = 64;
/// username 上限：与 `validate_username` 的 64 对齐。
const USER_MAX_LEN: usize = 64;

/// 从 cookie 解析会话并取 username。**只读内存缓存**：不查库、不 restore。
///
/// 与 `require_auth` 的分工：那个负责"能不能进"（失败即 401，必要时查库重建
/// 会话）；这个只负责"这条请求是谁"——取不到就记 `-`，日志永不放大读流量。
/// 收 `&SessionCache` 而非 `&AppState`：中间件只依赖它，窄依赖让测试面
/// （无需整个 AppState 夹具）与运行时成本都变小。
fn session_cookie_user(cache: &SessionCache, headers: &HeaderMap) -> Option<String> {
    let sid = extract_cookie(headers, "panel_sid")?;
    let session = cache.get(&sid)?;
    Some(sanitize_log_field(&session.username, USER_MAX_LEN))
}

/// 日志字段消毒：空白与控制字符 → `_`，并按**字符**截断（不会切坏 UTF-8）。
///
/// 为什么必须做：`x-request-id` 是客户端每请求可随意填的 Header；
/// `validate_username` 又只限长度不限字符集——直接拼进日志行，等于允许
/// 客户端**注入伪造字段甚至伪造整行**（如 `rid=" status=200"` 会多出一个
/// 假 token，`\n` 会多出一行假日志）。堵住空白 + 控制字符即同时堵死
/// "伪造 token"与"伪造换行"两条路径；中文等非空白字符原样保留
/// （用户名可能是中文，替换成 `_` 只会丢信息）。
fn sanitize_log_field(s: &str, max_len: usize) -> String {
    s.chars()
        .map(|c| if c.is_whitespace() || c.is_control() { '_' } else { c })
        .take(max_len)
        .collect()
}

/// 纯格式化：与中间件分离，字段顺序 / 缺省值 / 消毒都能做**精确字符串断言**
/// （项目纪律：断言要精确到结构，`contains` 那种过宽断言证明不了格式）。
fn format_request_line(
    method: &str,
    path: &str,
    status: u16,
    dur_ms: u128,
    user: Option<&str>,
    rid: &str,
) -> String {
    let user = user.filter(|u| !u.is_empty()).unwrap_or("-");
    let rid = if rid.is_empty() { "-" } else { rid };
    format!(
        "[panel] [http] method={method} path={path} status={status} dur_ms={dur_ms} user={user} rid={rid}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "panel_sid=abc123; panel_csrf=def456".parse().unwrap());
        assert_eq!(extract_cookie(&h, "panel_sid").unwrap(), "abc123");
        assert_eq!(extract_cookie(&h, "panel_csrf").unwrap(), "def456");
        assert!(extract_cookie(&h, "nope").is_none());
    }

    #[test]
    fn csrf_rejects_mismatch_and_missing() {
        assert!(auth::csrf_ok(Some("abc"), Some("abc")));
        assert!(!auth::csrf_ok(Some("abc"), Some("abd")));
        assert!(!auth::csrf_ok(Some("abc"), None));
    }

    /// 行为级：双缺失不能一刀切。curl / 脚本客户端靠双提交 token 通行；
    /// 但浏览器在 Origin/Referer 被剥掉后仍带 Sec-Fetch-Site，跨站必须拒绝。
    #[tokio::test]
    async fn guard_write_tightens_browsers_without_breaking_token_clients() {
        use axum::{body::Body, routing::post, Router};
        use tower::ServiceExt;

        async fn probe(fetch_site: Option<&str>, origin: Option<&str>) -> axum::http::StatusCode {
            let app = Router::new()
                .route("/__write_probe__", post(|| async { "ok" }))
                .layer(axum::middleware::from_fn(guard_write));
            let mut b = Request::builder()
                .method("POST")
                .uri("/__write_probe__")
                .header(header::HOST, "panel.test")
                .header(header::COOKIE, "panel_csrf=tok")
                .header("x-csrf-token", "tok");
            if let Some(v) = fetch_site {
                b = b.header("sec-fetch-site", v);
            }
            if let Some(v) = origin {
                b = b.header(header::ORIGIN, v);
            }
            app.oneshot(b.body(Body::empty()).unwrap()).await.unwrap().status()
        }

        let ok = axum::http::StatusCode::OK;
        let deny = axum::http::StatusCode::FORBIDDEN;
        assert_eq!(probe(None, None).await, ok, "三者全缺的脚本客户端仍靠 token 通行");
        assert_eq!(probe(Some("same-origin"), None).await, ok, "浏览器同源写请求必须放行");
        assert_eq!(probe(Some("none"), None).await, ok, "无发起站点的浏览器请求不算跨站");
        assert_eq!(probe(Some("cross-site"), None).await, deny, "Origin/Referer 被剥掉后跨站依赖 Sec-Fetch-Site 兜底");
        assert_eq!(probe(Some("same-site"), None).await, deny, "同站异源子域也不算严格同源");
        assert_eq!(probe(None, Some("https://evil.test")).await, deny, "原有 Origin 校验不能被放宽");
        assert_eq!(probe(None, Some("https://panel.test")).await, ok, "合法 Origin 仍走原路径");
    }

    // ═══════════════ style nonce（终端 CSP） ═══════════════

    /// nonce 必须是 128bit hex（32 个 [0-9a-f]），且逐次不同。
    /// 抽成辅助函数是为了让「长度/字符集/随机性」可直接断言（不依赖中间件框架）。
    #[test]
    fn style_nonce_is_random_128bit_hex() {
        let a = new_style_nonce();
        let b = new_style_nonce();
        assert_eq!(a.len(), 32, "16 字节 → 32 位 hex");
        assert!(a.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
            "nonce 只能含 hex 字符，否则不满足 CSP nonce-source 语法");
        assert_ne!(a, b, "两次 nonce 必须不同（逐响应随机）");
    }

    /// CSP 头规格锁（浏览器语义版）：`style-src-elem` 只认 nonce（xterm 动态 `<style>`），
    /// `style-src-attr` 放行属性式内联样式；二者必须拆开——同一条指令里 nonce 与
    /// `'unsafe-inline'` 并存时浏览器会忽略后者（旧版正是这样把属性样式全拦掉的）。
    /// `script-src` 保持最严的 `'self'`（无 nonce、无 unsafe-inline）。
    #[test]
    fn csp_splits_style_elem_nonce_and_style_attr_unsafe_inline() {
        let csp = csp_header_value("aabbcc");
        assert_eq!(
            csp,
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
             style-src-elem 'self' 'nonce-aabbcc'; style-src-attr 'unsafe-inline'; \
             img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; \
             base-uri 'none'; form-action 'self'"
        );
        let directives: Vec<&str> = csp.split(';').map(str::trim).collect();
        let dir = |name: &str| -> &str {
            directives
                .iter()
                .copied()
                .find(|d| d.split_whitespace().next() == Some(name))
                .unwrap_or_else(|| panic!("CSP 缺 {name} 指令: {csp}"))
        };
        // nonce 与 unsafe-inline 绝不能同处一条 style 指令（浏览器会忽略 unsafe-inline）
        let legacy = dir("style-src");
        assert!(
            legacy.contains("'self'") && legacy.contains("'unsafe-inline'"),
            "老浏览器回退的 style-src 必须放行属性样式：{legacy}"
        );
        assert!(!legacy.contains("nonce-"), "回退 style-src 不得带 nonce，否则 unsafe-inline 失效：{legacy}");
        let elem = dir("style-src-elem");
        assert!(elem.contains("'nonce-aabbcc'"), "style-src-elem 必须携带本次 nonce：{elem}");
        assert!(!elem.contains("'unsafe-inline'"), "style-src-elem 绝不能同时写 unsafe-inline：{elem}");
        let attr = dir("style-src-attr");
        assert!(attr.contains("'unsafe-inline'"), "style-src-attr 必须放行属性式内联样式：{attr}");
        // script-src 严格：无 nonce、无 unsafe-inline
        let script = dir("script-src");
        assert_eq!(script, "script-src 'self'", "script-src 必须保持静态 self");
        assert!(csp.contains("default-src 'self'"), "默认策略不能被放宽");

        // 无 nonce 版本：不得出现 nonce-，其余 shape 一致（非 HTML / 注入失败的 HTML 用）
        let plain = csp_header_value_without_nonce();
        assert!(!plain.contains("nonce-"), "无 nonce 响应绝不能带 nonce-：{plain}");
        assert!(plain.contains("style-src 'self' 'unsafe-inline';"));
        assert!(plain.contains("style-src-elem 'self';"));
        assert!(plain.contains("style-src-attr 'unsafe-inline'"));
        assert!(plain.contains("script-src 'self'"));
    }

    /// HTML 注入规格锁：只改第一个 <html>，属性格式精确，缺 <html> 时返回 None。
    #[test]
    fn inject_nonce_into_html_replaces_first_html_tag_only() {
        let html = "<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head></head><body><p>hi</p></body></html>";
        let out = inject_nonce_into_html(html, "deadbeef").unwrap();
        assert!(out.starts_with("<!DOCTYPE html>\n<html data-csp-nonce=\"deadbeef\" lang=\"zh-CN\">"),
            "nonce 属性必须插在第一个 <html> 开标签上");
        assert_eq!(out.matches("data-csp-nonce").count(), 1, "只能注入一次");
        assert!(out.contains("<p>hi</p>"), "注入不能破坏 body 内容");
        // 没有 <html>（如 API 误标 text/html）→ 返回 None，调用方据此不下发 nonce
        assert!(inject_nonce_into_html("plain text", "x").is_none());
    }

    // ⚠ 这是**常量规格锁**（改常量即红），不是恒真断言：clippy 的
    // `assertions_on_constants` 对"两个 const 比较"一律报警，但它看不出我们
    // 恰恰要锁住这些常量不被悄悄改掉。
    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn body_limits_are_bounded() {
        assert_eq!(BODY_LIMIT_JSON, 1_048_576);
        assert!(BODY_LIMIT_UPLOAD > BODY_LIMIT_JSON);
    }

    // ═══════════════ 请求级结构化日志 ═══════════════

    /// 格式规格锁：字段顺序、缺省值（无会话 → `user=-`、空 rid → `rid=-`）。
    /// 精确到整行 eq——字段被删/换序/改名必须红。
    #[test]
    fn request_log_line_format_and_defaults() {
        assert_eq!(
            format_request_line("GET", "/api/v1/version", 200, 3, Some("admin"), "-"),
            "[panel] [http] method=GET path=/api/v1/version status=200 dur_ms=3 user=admin rid=-"
        );
        assert_eq!(
            format_request_line("POST", "/api/v1/auth/login", 401, 0, None, ""),
            "[panel] [http] method=POST path=/api/v1/auth/login status=401 dur_ms=0 user=- rid=-"
        );
        // 匿名公开端点同样有行（user=-），不是只记登录用户
        assert_eq!(
            format_request_line("GET", "/api/v1/version", 200, 12, None, "req-42"),
            "[panel] [http] method=GET path=/api/v1/version status=200 dur_ms=12 user=- rid=req-42"
        );
    }

    /// 消毒钉死两条注入路径：伪造 token（空格）与伪造整行（换行/转义序列）。
    #[test]
    fn sanitize_log_field_blocks_token_and_line_injection() {
        assert_eq!(sanitize_log_field("abc status=200", 64), "abc_status=200");
        assert_eq!(sanitize_log_field("a\nb", 64), "a_b");
        assert_eq!(sanitize_log_field("a\rb", 64), "a_b");
        assert_eq!(sanitize_log_field("a\tb", 64), "a_b");
        assert_eq!(sanitize_log_field("a\x1b[31mb", 64), "a_[31mb");
        // 值里带 `=` 不构成注入（解析方 splitn(2)，仍是同一个 token 的值）
        assert_eq!(sanitize_log_field("a=b", 64), "a=b");
        // 截断按字符：不会切坏 UTF-8，也不会让超长值撑爆日志行
        assert_eq!(sanitize_log_field("abcdef", 3), "abc");
        assert_eq!(sanitize_log_field("用户名", 2), "用户");
        // 非空白字符原样保留：中文用户名不丢信息
        assert_eq!(sanitize_log_field("管理员", 64), "管理员");
    }

    /// user 解析：真 SessionCache + 真 cookie。证明三件事——
    /// 命中 → username（且过消毒）、未命中 → None（记 `-`，不查库）、无 cookie → None。
    #[test]
    fn session_cookie_user_reads_memory_cache_only() {
        let cache = SessionCache::new(
            std::time::Duration::from_secs(1800),
            std::time::Duration::from_secs(43_200),
        );
        cache.insert(
            "sid-1".to_string(),
            Session {
                user_id: 7,
                username: "ad min".to_string(), // 带空格：证明消毒真的发生
                role: "owner".to_string(),
                permissions: vec![],
                allowed_roots: vec![],
                ip: "127.0.0.1".to_string(),
                created_at: 0,
                last_seen: 0,
                expires_at: 0,
            },
        );
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "other=x; panel_sid=sid-1".parse().unwrap());
        assert_eq!(session_cookie_user(&cache, &h).as_deref(), Some("ad_min"));

        h.insert(header::COOKIE, "panel_sid=no-such-sid".parse().unwrap());
        assert!(
            session_cookie_user(&cache, &h).is_none(),
            "缓存未命中必须记 `-`：不能为一行日志去查库/重建会话"
        );

        assert!(session_cookie_user(&cache, &HeaderMap::new()).is_none());
    }

    /// 中间件行为：真 axum Router + 真 Next 链，响应必须**原样透传**
    /// （状态码与 body 都不许被日志层碰坏）。
    ///
    /// 自带负向对照：把返回改成硬编码响应（或忘了 `res`）即红。
    #[tokio::test]
    async fn request_log_passes_response_through_unchanged() {
        use axum::body::Body;
        use axum::http::StatusCode;
        use axum::{routing::get, Router};
        use tower::ServiceExt;

        async fn ping() -> (StatusCode, &'static str) {
            (StatusCode::OK, "pong")
        }

        let cache = std::sync::Arc::new(SessionCache::new(
            std::time::Duration::from_secs(1800),
            std::time::Duration::from_secs(43_200),
        ));
        let app = Router::new()
            .route("/ping", get(ping))
            .layer(axum::middleware::from_fn_with_state(cache, request_log));

        let res = app
            .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
            .await
            .expect("中间件不应阻断请求");
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 4096).await.unwrap();
        assert_eq!(&body[..], b"pong", "响应体必须原样透传");
    }

    /// 真 Router + 真 ConnectInfo：按 TCP 对端 IP 分桶，超限回 429，
    /// 别的 IP 不受影响；无 ConnectInfo（库用法）放行。
    /// 负向对照：去掉 `.layer(ip_rate_limit)` 后本测试立刻变红。
    #[tokio::test]
    async fn ip_rate_limit_blocks_flood_and_isolates_peers() {
        use axum::body::Body;
        use axum::extract::ConnectInfo;
        use axum::http::{Request, StatusCode};
        use axum::response::Response;
        use axum::{routing::get, Router};
        use std::net::{IpAddr, SocketAddr};
        use tower::ServiceExt;

        async fn ping() -> &'static str { "pong" }
        async fn hit(app: Router, ip: IpAddr) -> Response {
            let req = Request::builder()
                .uri("/ping")
                .extension(ConnectInfo(SocketAddr::new(ip, 12345)))
                .body(Body::empty())
                .unwrap();
            app.oneshot(req).await.unwrap()
        }

        let limiter = std::sync::Arc::new(crate::ratelimit::IpLimiter::new());
        let app = Router::new()
            .route("/ping", get(ping))
            .layer(axum::middleware::from_fn_with_state(limiter, ip_rate_limit));

        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let b: IpAddr = "198.51.100.2".parse().unwrap();
        for _ in 0..crate::ratelimit::IP_LIMIT {
            assert_eq!(hit(app.clone(), a).await.status(), StatusCode::OK);
        }
        assert_eq!(
            hit(app.clone(), a).await.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "超过 IP_LIMIT 必须回 429"
        );
        assert_eq!(hit(app.clone(), b).await.status(), StatusCode::OK, "别的 IP 不受牵连");

        // 没有 ConnectInfo 时放行：这是框架装配问题，不是攻击面
        let req = Request::builder().uri("/ping").body(Body::empty()).unwrap();
        assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::OK);
    }

    // 注：request_log 的接线 / 次序守卫已移至 panel-cli 的 main.rs
    // `wiring_guard_tests`——生产 serve 链在 main.rs 里又设了一次 SPA fallback
    // （`.fallback(embed::static_handler)`），日志层挂在本库 build_router 上罩不住
    // 它；完整论述见 routes.rs 接线段注释。

    /// 反代场景（复盘 A2）：`panel expose` 从回环 `proxy_pass 127.0.0.1`，
    /// 必须按 `X-Real-IP`（真实客户端）分桶，不能全站共用 `127.0.0.1` 单桶；
    /// 而公网 peer 伪造同一个头**不得换桶**（否则改个头就绕过限流）。
    /// 负向对照：把判据改回裸 `peer.0.ip()` ⇒ 第二段（不同头独立桶）立刻变红。
    #[tokio::test]
    async fn ip_rate_limit_buckets_by_real_ip_only_from_loopback() {
        use axum::body::Body;
        use axum::extract::ConnectInfo;
        use axum::http::{Request, StatusCode};
        use axum::{routing::get, Router};
        use std::net::SocketAddr;
        use tower::ServiceExt;

        async fn ping() -> &'static str { "pong" }
        async fn hit_as(app: Router, peer: SocketAddr, real_ip: Option<&str>) -> StatusCode {
            let mut b = Request::builder().uri("/ping");
            if let Some(ip) = real_ip {
                b = b.header("x-real-ip", ip);
            }
            let req = b.extension(ConnectInfo(peer)).body(Body::empty()).unwrap();
            app.oneshot(req).await.unwrap().status()
        }

        let limiter = std::sync::Arc::new(crate::ratelimit::IpLimiter::new());
        let app = Router::new()
            .route("/ping", get(ping))
            .layer(axum::middleware::from_fn_with_state(limiter, ip_rate_limit));

        let loopback: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let a = "203.0.113.10";
        let b = "203.0.113.11";
        for _ in 0..crate::ratelimit::IP_LIMIT {
            assert_eq!(hit_as(app.clone(), loopback, Some(a)).await, StatusCode::OK);
        }
        assert_eq!(
            hit_as(app.clone(), loopback, Some(a)).await,
            StatusCode::TOO_MANY_REQUESTS,
            "反代下必须按 X-Real-IP 分桶：同一真实客户端超限就该 429"
        );
        assert_eq!(
            hit_as(app.clone(), loopback, Some(b)).await,
            StatusCode::OK,
            "不同真实客户端必须各自成桶——否则十几个人的刷新会互相挤额度（全站单桶）"
        );

        // 公网 peer 直连：头由客户端自填，必须完全忽略（用 TCP 对端的桶）
        let public: SocketAddr = "198.51.100.7:5000".parse().unwrap();
        for _ in 0..crate::ratelimit::IP_LIMIT {
            assert_eq!(hit_as(app.clone(), public, None).await, StatusCode::OK);
        }
        assert_eq!(
            hit_as(app.clone(), public, Some("203.0.113.12")).await,
            StatusCode::TOO_MANY_REQUESTS,
            "公网 peer 伪造 X-Real-IP 不得换桶：否则改个头就绕过全局限流"
        );
    }

    /// 中间件端到端（真 Router + 真 Next）：HTML 响应被注入 nonce，且 CSP 头的
    /// nonce 与 HTML `<html data-csp-nonce>` 上的**完全一致**——这是整条方案的关键：
    /// 二者不一致时 xterm 挂了 nonce 也对不上，等于没修。
    /// 负向对照：把 CSP 头改成静态常量、或注入用另一个 nonce，本测试立刻红。
    #[tokio::test]
    async fn security_headers_injects_matching_nonce_into_html() {
        use axum::body::Body;
        use axum::{routing::get, Router};
        use tower::ServiceExt;

        async fn html() -> ([(header::HeaderName, &'static str); 1], &'static str) {
            ([(header::CONTENT_TYPE, "text/html; charset=utf-8")],
             "<!DOCTYPE html><html lang=\"zh-CN\"><body>app</body></html>")
        }

        let app = Router::new()
            .route("/", get(html))
            .layer(axum::middleware::from_fn(security_headers));
        let res = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        let csp = res.headers().get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()).unwrap().to_string();
        assert!(csp.contains("style-src-elem 'self' 'nonce-"),
            "HTML 响应的 CSP 必须在 style-src-elem 携带本次 nonce：{csp}");
        assert!(!csp.contains("'unsafe-inline' 'nonce-"),
            "同指令内 nonce + unsafe-inline 会让浏览器忽略 unsafe-inline：{csp}");
        assert!(csp.contains("style-src-attr 'unsafe-inline'"),
            "属性式内联样式必须由 style-src-attr 放行：{csp}");
        // 从 CSP 头抠出 nonce
        let nonce = csp.split("nonce-").nth(1).and_then(|s| s.split('\'').next()).unwrap();
        assert_eq!(nonce.len(), 32);

        let len_hint: usize = res.headers().get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()).unwrap().parse().unwrap();
        let body = axum::body::to_bytes(res.into_body(), 4096).await.unwrap();
        assert_eq!(body.len(), len_hint, "Content-Length 必须与注入后的 body 一致，否则浏览器截断 HTML");
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains(&format!("<html data-csp-nonce=\"{nonce}\"")),
            "HTML 里的 nonce 必须与 CSP 头一致：{body}");
        assert!(body.contains("<body>app</body>"), "inject 不能破坏 HTML 内容");
        // 其他安全头仍在（注入逻辑没把 headers 弄丢）
    }

    /// 非 HTML 响应：CSP 不得带 nonce（没有注入点，带了也没用），但仍要有安全头。
    /// 负向对照：把 nonce 无条件写进 CSP，本测试红。
    #[tokio::test]
    async fn security_headers_no_nonce_on_non_html() {
        use axum::body::Body;
        use axum::{routing::get, Router};
        use tower::ServiceExt;

        async fn api() -> ([(header::HeaderName, &'static str); 1], &'static str) {
            ([(header::CONTENT_TYPE, "application/json")], "{\"data\":1}")
        }
        let app = Router::new()
            // 假 URI 刻意不带 /api/v1 前缀：ci/check-api-contract.sh 的 [J] 会把源码里
            // 的 "/api/v1/..." 字面量当成真实路由反查契约，测试探针用真前缀会误报。
            .route("/__nonce_probe__", get(api))
            .layer(axum::middleware::from_fn(security_headers));
        let res = app
            .oneshot(Request::builder().uri("/__nonce_probe__").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let csp = res.headers().get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()).unwrap();
        assert!(!csp.contains("nonce-"), "非 HTML 响应不该下发无用 nonce：{csp}");
        assert!(csp.contains("style-src 'self' 'unsafe-inline';"));
        assert!(csp.contains("style-src-elem 'self';"));
        assert!(csp.contains("style-src-attr 'unsafe-inline'"));
        assert!(csp.contains("script-src 'self'"));
        assert_eq!(res.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        let body = axum::body::to_bytes(res.into_body(), 4096).await.unwrap();
        assert_eq!(&body[..], b"{\"data\":1}", "JSON body 不能被改写");
    }

    #[test]
    fn forwarded_proto_is_trusted_only_from_loopback_peer() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        let loopback: std::net::SocketAddr = "127.0.0.1:4321".parse().unwrap();
        let public: std::net::SocketAddr = "203.0.113.7:4321".parse().unwrap();
        assert!(effective_https(&h, Some(loopback), false),
            "本机反代显式转发 https 必须被识别为安全连接");
        assert!(!effective_https(&h, Some(public), false),
            "公网 peer 自填转发头不能伪造 HTTPS（会给自己套 Secure Cookie / HSTS）");
        assert!(!effective_https(&h, None, false),
            "peer 缺失时不能拿可伪造的头补位");
    }

    #[test]
    fn forwarded_proto_requires_https_value() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-proto", "http".parse().unwrap());
        let peer: std::net::SocketAddr = "[::1]:4321".parse().unwrap();
        assert!(!effective_https(&h, Some(peer), false), "http 不能被当成 HTTPS");

        h.insert("x-forwarded-proto", "HTTPS, http".parse().unwrap());
        assert!(effective_https(&h, Some(peer), false), "首值与大小写都要正确解析");
    }

    #[test]
    fn self_tls_is_https_without_any_forwarded_header() {
        let h = HeaderMap::new();
        let peer: std::net::SocketAddr = "127.0.0.1:4321".parse().unwrap();
        assert!(effective_https(&h, Some(peer), true), "面板自身 TLS 必须直接算 HTTPS");
    }
}
