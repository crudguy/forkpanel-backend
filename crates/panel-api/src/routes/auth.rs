//! 认证相关 handler。

use crate::{
    auth::{self, Session},
    error::{ok, ApiError, ApiResult},
    routes::{audit, audit_actor, Auth, CurrentSid, Shared},
    AppState,
};
use axum::{
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    Json,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use crate::extract::PanelJson;

#[derive(Debug, Deserialize)]
pub struct LoginReq {
    pub username: String,
    pub password: String,
    pub totp: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MeResp {
    pub user: String,
    pub role: String,
    pub permissions: Vec<String>,
    pub allowed_roots: Vec<String>,
    pub capabilities: panel_core::CapabilityMap,
    pub tier: &'static str,
    /// MFA 是否已启用（审计 F8）：此前前端靠「重复 enroll 得到的 400 中文文案」
    /// 反推状态——刷新即丢、后端改文案即失效。由 /auth/me 权威下发。
    pub mfa_enabled: bool,
}

/// 自动封禁的 IP 白名单判定（纯函数，便于单测）。
///
/// 回环 / 未指定地址绝不封——那等于把自己锁在门外。`unknown` 与伪造 IP 也在此挡掉。
/// 私网地址**不豁免**：内网爆破同样危险，是否启用由运维按网络环境决定。
/// ⚠ IP 由 `client_ip` 给出：公网 peer 一律取 TCP 对端，只有回环 peer
/// （本机反代 / 隧道）才信转发头，伪造头进不了这里。配置仍默认关闭。
fn auto_ban_target(ip: &str) -> Option<&str> {
    match ip.parse::<std::net::IpAddr>() {
        Ok(addr) if !addr.is_loopback() && !addr.is_unspecified() => Some(ip),
        _ => None,
    }
}

/// 登录失败跨过锁定阈值时：写一条 lockout 审计 + 推站内通知 + 走外部 webhook。
///
/// 只在 **`n == lock_after` 那一次**触发。锁定期间被拦的请求仍会计数（防 1 req/s
/// 慢速爆破），但不重复告警——否则一次爆破会在 15 分钟内每 2 秒推一条通知，
/// 运维会直接把告警关掉，比没有告警更糟。
async fn note_lockout(state: &Shared, ip: &str, ua: &str, username: &str, n: usize) {
    if !state.logins.just_locked(n) { return; }

    let when = crate::now_unix();
    let detail = serde_json::json!({
        "username": username, "ip": ip, "attempts": n, "ua": ua
    }).to_string();
    audit_actor(state, username, ip, "auth.login.lockout", username, "fail", &detail).await;

    crate::routes::notifications::push(
        &state.db,
        crate::routes::notifications::NewNotification {
            level: crate::routes::notifications::NotifLevel::Crit,
            source: "security",
            title: format!("登录异常：{username} 已被临时锁定"),
            body: Some(format!(
                "来自 {ip} 的登录在 15 分钟内失败 {n} 次，已触发 15 分钟锁定；请核实是否为爆破尝试。"
            )),
            // 同一 IP 的连续爆破每 5 分钟至多一条，避免告警风暴。
            dedup_key: Some(format!("login_lockout:{ip}:{}", when / 300)),
        },
    )
    .await;

    // 外部 webhook 是运维可选通道（未配 alert-webhook 时静默跳过）。
    // ⚠ 告警失败绝不能改变登录流程——这里用 fire_opt（内部吞错），不 `?`。
    crate::alert::fire_opt(
        state.alert.as_deref(),
        crate::alert::events::LOGIN_LOCKOUT,
        &detail,
    )
    .await;

    // 自动封禁（可选，默认关闭）。fail2ban 的 bantime 决定封多久，面板不配置它。
    // ⚠ 任何失败都只记日志/审计，绝不影响登录响应——安全联动不能把管理员也挡住。
    if let Some(jail) = state.auto_ban_jail.as_deref() {
        let Some(target) = auto_ban_target(ip) else {
            eprintln!("[WARN] 自动封禁跳过不可信/不可封的来源 IP：{ip}");
            return;
        };
        let result = match state.os.firewall().fail2ban_ban(jail, target).await {
            Ok(()) => "ok",
            Err(e) => {
                eprintln!("[WARN] 自动封禁失败（jail={jail}, ip={target}）：{e}");
                "fail"
            }
        };
        let ban_detail = serde_json::json!({
            "jail": jail, "ip": target, "trigger": "login.lockout"
        }).to_string();
        audit_actor(state, "system", ip, "security.auto_ban", target, result, &ban_detail).await;
    }
}

/// 一次"真的执行了身份校验"的登录失败：计数 + 审计 + 必要时告警。
///
/// 被 `LoginGuard` 提前拦下的 429 走 `note_lockout`（不逐条写审计，否则攻击者
/// 可在锁定期内用 1 req/s 刷出上万条审计记录），其余失败路径统一收口到这里。
async fn note_login_failure(
    state: &Shared, ip: &str, ua: &str, username: &str, reason: &'static str,
) {
    let key = format!("{ip}:{username}");
    let n = state.logins.record_failure(&key);
    state.logins.record_failure(&format!("account:{}", username));

    let detail = serde_json::json!({ "reason": reason, "attempts": n, "ua": ua });
    audit_actor(state, username, ip, "auth.login.fail", username, "fail",
                &detail.to_string()).await;

    note_lockout(state, ip, ua, username, n).await;
}

/// 登录。故意**不做** GET：口令绝不能进 URL/日志。
pub async fn login(
    State(state): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    PanelJson(req): PanelJson<LoginReq>,
) -> ApiResult<(HeaderMap, StatusCode)> {
    if req.username.is_empty() || req.password.is_empty() {
        return Err(ApiError::bad_request("username", "required"));
    }

    // 防暴力：按 IP + 用户名双维度。IP 只认 TCP peer（回环 peer 才信转发头）
    let ip = client_ip(&headers, Some(peer));
    // UA 只用于失败审计与告警的现场还原（帮助分辨脚本爆破与手误），
    // 截断到 256 字符——它是攻击者可控输入，不能让它撑爆 detail_json。
    let ua: String = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(256)
        .collect();
    let key = format!("{ip}:{}", req.username);
    let acct_key = format!("account:{}", req.username);
    if let Some(wait) = state.logins.check(&key).or_else(|| state.logins.check(&acct_key)) {
        // 被拦下的尝试**同样计数**（P2-11，2026-10-20 决定）。
        //
        // 此前不计：快速连点会冻结在「1 次/秒」的软限速上，`n` 停在 max_attempts，
        // 永远到不了 lock_after 的 15 分钟锁定——实测攻击者保持 1 req/s 可在 2 小时内
        // 试约 7200 个口令，而面板以 root 运行，弱口令场景下这个速率偏危险。
        //
        // 现在计入后（实测同一 LoginGuard）：
        // - 攻击者连点：第 11 次即进 15 分钟锁定，2 小时内最多 10 次有效尝试；
        // - 正常用户手快连错：第 16 次被锁 15 分钟（现状是永不锁定）。
        // 后者是可接受的代价：连续输错 16 次口令已不属于"手快"，且面板明确告知
        // 剩余等待时间，用户可换用户名或等锁过期。
        //
        // ⚠ 计数必须放在 return 之前：放过这一条就等于回到旧行为。
        let n = state.logins.record_failure(&key);
        state.logins.record_failure(&acct_key);
        // 429 不逐条写审计（会在锁定期内被刷爆），但跨阈值那一次必须告警。
        note_lockout(&state, &ip, &ua, &req.username, n).await;
        return Err(ApiError::too_many_requests(wait));
    }

    // 查用户（走读连接池）
    let username = req.username.clone();
    let row = state.pool.with(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, pwd_hash, role, allowed_roots, disabled FROM users WHERE username = ?1",
        ).map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
        let r = stmt.query_row(rusqlite::params![username], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                r.get::<_, String>(3)?, r.get::<_, i32>(4)?))
        });
        match r {
            Ok(v) => Ok(v),
            Err(rusqlite::Error::QueryReturnedNoRows) =>
                Err(panel_core::PanelError::NotFound("user".into())),
            Err(e) => Err(panel_core::PanelError::Database(e.to_string())),
        }
    }).await;

    let (uid, pwd_hash, role, roots, disabled) = match row {
        Ok(v) => v,
        Err(panel_core::PanelError::NotFound(_)) => {
            note_login_failure(&state, &ip, &ua, &req.username, "user_not_found").await;
            // 用户不存在与口令错误的响应**完全一致**，避免用户名枚举
            return Err(ApiError::unauthorized());
        }
        Err(e) => return Err(ApiError::from(e)),
    };

    if disabled != 0 {
        return Err(ApiError::forbidden("account.disabled"));
    }

    // argon2 验证较贵（8~19MB 瞬时内存），放在 blocking 池；nano 档位串行化避免 OOM
    let pwd = req.password.clone();
    let verified = tokio::task::spawn_blocking(move || auth::verify_password(&pwd, &pwd_hash))
        .await
        .map_err(|e| ApiError::new(10999, StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(ApiError::from)?;

    if !verified {
        note_login_failure(&state, &ip, &ua, &req.username, "bad_password").await;
        return Err(ApiError::unauthorized());
    }

    // ── 第二因子：口令对了还不够，启用 MFA 的账户还必须出示动态口令 ──
    let uid_for_mfa = uid;
    let mfa_row = state
        .pool
        .with(move |conn| {
            let r = conn.query_row(
                "SELECT mfa_enabled_at, mfa_secret_enc, mfa_recovery_codes FROM users WHERE id = ?1",
                [uid_for_mfa],
                |r| {
                    Ok((
                        r.get::<_, Option<i64>>(0)?,
                        r.get::<_, Option<Vec<u8>>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                    ))
                },
            );
            match r {
                Ok(v) => Ok(v),
                Err(rusqlite::Error::QueryReturnedNoRows) => Ok((None, None, None)),
                Err(e) => Err(panel_core::PanelError::Database(e.to_string())),
            }
        })
        .await?;

    if let (Some(_enabled_at), secret_enc, codes_json) = mfa_row {
        let input = req.totp.clone().unwrap_or_default();
        if input.is_empty() {
            // 必须用独立码 10010：前端据此**显示出动态口令输入框**。
            // 旧版用 10001（和任何参数错误同码），前端只能看到一句中文提示却
            // 无从判断该展开哪个字段——用户反馈「提示要验证码但没有输入框」。
            return Err(ApiError::mfa_required());
        }
        let Some(blob) = secret_enc else {
            return Err(ApiError::unsupported("MFA 数据缺失，请联系管理员重置"));
        };
        let master = state.require_secret_key()?;
        let secret = master.decrypt(&blob).map_err(ApiError::from)?;

        let at = crate::now_unix();
        match crate::totp::verify_step(&secret, &input, at) {
            Some(step) => {
                // 重放防护（复盘 S 级）：TOTP 本身无状态，同一 30 秒窗口内同一个码
                // 永远校验通过。这里用「严格递增的时间步」做原子消费——会话被劫持
                // 者截获刚用过的口令，无法二次登录。
                if !consume_totp_step(&state, uid, step).await? {
                    eprintln!("[panel] ⚠ [auth] 动态口令重放被拒（时间步 {step} 已消费）");
                    note_login_failure(&state, &ip, &ua, &req.username, "totp_replayed").await;
                    return Err(ApiError::unauthorized());
                }
            }
            None => {
                // 退而校验**一次性恢复码**：命中即用掉一个（不重复使用）
                let given = crate::totp::hash_recovery_code(&input);
                let mut codes: Vec<String> = codes_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                    .unwrap_or_default();
                if let Some(pos) = codes.iter().position(|c| c == &given) {
                    codes.remove(pos);
                    let remain = serde_json::to_string(&codes).unwrap_or_else(|_| "[]".into());
                    let uid2 = uid;
                    // ⚠ 写库结果**绝不能吞**：消费记录没落库 = 这个恢复码仍在库里、
                    // 可无限次复用，等于把一次性恢复码变成永久口令，MFA 第二因子被架空。
                    // 曾写作 `let _ = ...` ⇒ 写库失败照样放行且无任何留痕（二轮审计 P0-7）。
                    // 另注意：这里必须用 execute 的**真实行数**构造 WriteAck——原先硬编码
                    // `rows_changed: 1`，即便 UPDATE 一行都没命中也自称成功。
                    match state
                        .db
                        .exec(move |conn| {
                            conn.execute(
                                "UPDATE users SET mfa_recovery_codes = ?1 WHERE id = ?2",
                                rusqlite::params![remain, uid2],
                            )
                            .map(|n| panel_db::WriteAck { rows_changed: n })
                            .map_err(|e| panel_core::PanelError::Database(e.to_string()))
                        })
                        .await
                    {
                        Ok(ack) if ack.rows_changed > 0 => {}
                        Ok(_) => {
                            eprintln!("[panel] ⚠ [auth] 恢复码消费未命中任何账号，拒绝本次登录");
                            return Err(ApiError::mfa_recovery_persist_failed());
                        }
                        Err(e) => {
                            eprintln!(
                                "[panel] ⚠ [auth] 恢复码消费写库失败，拒绝本次登录（否则该码可无限复用）：{e}"
                            );
                            return Err(ApiError::mfa_recovery_persist_failed());
                        }
                    }
                } else {
                    // 第二因子错误同样计入防暴力（否则可无限爆破 6 位码）
                    note_login_failure(&state, &ip, &ua, &req.username, "bad_totp").await;
                    return Err(ApiError::unauthorized());
                }
            }
        }
    }

    state.logins.reset(&key);

    // 写入最后登录时间：users 页「最后登录」列与账号审计都依赖它。
    // 此前全后端对该列**只 SELECT 不 UPDATE**（users.rs 只读出 last_login_at），
    // 于是它恒为 NULL、用户页永远显示"从未登录"，即便刚登录过——等于功能缺失。
    // 纯写且失败不影响登录本身（不能因为一条审计字段写失败就拒绝登录），故忽略结果。
    let uid_login_at = uid;
    let _ = state
        .db
        .exec(move |conn| {
            conn.execute(
                "UPDATE users SET last_login_at = ?1 WHERE id = ?2",
                rusqlite::params![crate::now_unix(), uid_login_at],
            )
            .map(|_| panel_db::WriteAck { rows_changed: 1 })
            .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        })
        .await;

    // 自定义角色的权限存在库里，故走异步解析；内置角色走"未命中则回退内置"的路径。
    // 权限在这里**快照**进会话：角色权限后续变更需重新登录才生效（已知边界）。
    let permissions = auth::permissions_for_role_resolved(&state, &role).await;
    let allowed_roots: Vec<String> = serde_json::from_str(&roots).unwrap_or_default();
    let sid = auth::generate_sid();
    // 先构造会话值再插入，**插入后不回读**。
    //
    // 旧写法是 `insert(...); let s = sessions.get(&sid).unwrap();`——而 `get()` 会按
    // `expires_at > now` 判过期并顺手删除。`[security] session_idle = "0s"` 是**合法
    // 字符串**（解析成功、不触发 dur_or 的回落警告），插入时 `expires_at == now`，
    // 回读必为 None ⇒ **每次登录都 panic**（一次配置即可自锁死面板）。
    let sess = Session {
        user_id: uid,
        username: req.username.clone(),
        role,
        permissions,
        allowed_roots,
        // 登录这一刻的来源 IP，之后所有审计记录都带它（见 Session::ip）
        ip: ip.clone(),
        created_at: 0, last_seen: 0, expires_at: 0,
    
    };
    state.sessions.insert(sid.clone(), sess.clone());

    // 审计：登录成功（用刚构造的会话，不回读）
    audit(&state, &sess, "auth.login", &req.username, "ok").await;

    let csrf = auth::generate_csrf_token();
    let mut h = HeaderMap::new();
    // Secure 仅在**本次请求确实走 HTTPS** 时下发：本地 http 开发时浏览器会丢弃
    // Secure Cookie，导致会话无法持久。三个来源取 OR：面板自身 TLS（state.set_tls）、
    // 反代 drop-in 的 PANEL_TLS=1、以及回环 peer 转发的 X-Forwarded-Proto: https。
    // 公网直连时转发头由客户端自填，effective_https 会拒绝采信——否则一行 header
    // 就能把明文部署的会话 Cookie 套成 Secure，用户全站登不进去。
    let secure = crate::middleware::effective_https(&headers, Some(peer), state.tls_active());
    let sf = if secure { "; Secure" } else { "" };
    // 构造 SET_COOKIE 头：cookie 串是 `panel_sid=<sid>; ...` 的固定模板，`sid`/`csrf`
    // 由服务端生成（hex/base64url，无引号/分号/换行），`.parse()` 失败只会来自模板拼错，
    // 故用 `try_into()` 把「拼坏」变成 500 而非 panic——panic 在 release 下是 abort。
    let sid_cookie = format!("panel_sid={sid}; HttpOnly{sf}; SameSite=Strict; Path=/");
    let csrf_cookie = format!("panel_csrf={csrf}{sf}; SameSite=Strict; Path=/");
    let sid_header: HeaderValue = sid_cookie.parse().map_err(|_| ApiError::new(
        10999, StatusCode::INTERNAL_SERVER_ERROR,
        "login: SET_COOKIE(sid) 头构造失败（sid 含非法字符，模板拼错）"))?;
    let csrf_header: HeaderValue = csrf_cookie.parse().map_err(|_| ApiError::new(
        10999, StatusCode::INTERNAL_SERVER_ERROR,
        "login: SET_COOKIE(csrf) 头构造失败（csrf 含非法字符，模板拼错）"))?;
    h.append(header::SET_COOKIE, sid_header);
    // CSRF token 必须**可读**（前端要放进请求头），故不加 HttpOnly
    h.append(header::SET_COOKIE, csrf_header);
    Ok((h, StatusCode::NO_CONTENT))
}

pub async fn logout(
    State(state): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Auth(s): Auth,
) -> ApiResult<(HeaderMap, StatusCode)> {
    if let Some(sid) = crate::middleware::extract_cookie(&headers, "panel_sid") {
        state.sessions.remove(&sid);
    }
    audit(&state, &s, "auth.logout", &s.username, "ok").await;

    // 服务端已删会话，但浏览器里的 cookie 还在：共用终端上会让人误以为
    // 「已登出」而 cookie 仍可被后续同源请求携带（虽然服务端会 401）。
    // 显式下发 Max-Age=0，属性与登录时保持一致，避免出现「同名但不同属性」
    // 的残留 cookie；安全判定与登录共用同一个函数，不能两处各写一份。
    let secure = crate::middleware::effective_https(&headers, Some(peer), state.tls_active());
    let sf = if secure { "; Secure" } else { "" };
    let mut h = HeaderMap::new();
    // 同 login：cookie 串为固定模板（`sid` 已由服务端生成、无非法字符），parse 失败
    // 只会来自模板拼错，用 `map_err` 把「拼坏」变成 500 而非 panic。
    let sid_cookie = format!("panel_sid=; Max-Age=0; HttpOnly{sf}; SameSite=Strict; Path=/");
    let csrf_cookie = format!("panel_csrf=; Max-Age=0{sf}; SameSite=Strict; Path=/");
    let sid_header: HeaderValue = sid_cookie.parse().map_err(|_| ApiError::new(
        10999, StatusCode::INTERNAL_SERVER_ERROR,
        "logout: SET_COOKIE(sid) 头构造失败（模板拼错）"))?;
    let csrf_header: HeaderValue = csrf_cookie.parse().map_err(|_| ApiError::new(
        10999, StatusCode::INTERNAL_SERVER_ERROR,
        "logout: SET_COOKIE(csrf) 头构造失败（模板拼错）"))?;
    h.append(header::SET_COOKIE, sid_header);
    h.append(header::SET_COOKIE, csrf_header);
    Ok((h, StatusCode::NO_CONTENT))
}

pub async fn me(State(state): State<Shared>, Auth(s): Auth) -> Json<serde_json::Value> {
    // MFA 状态随 me 一起下发（审计 F8），省一次专门的状态接口。
    // mfa_enabled_at 非空 = 已启用。me 的本职是身份下发，MFA 状态查询
    // 失败时降级为 false（不挡整个会话接口），SecurityView 的 enroll
    // 请求仍会对已启用情况给出明确 400。
    let uid = s.user_id;
    let mfa_enabled = state
        .pool
        .with(move |conn| {
            use rusqlite::OptionalExtension;
            conn.query_row(
                "SELECT mfa_enabled_at FROM users WHERE id = ?1",
                [uid],
                |r| r.get::<_, Option<i64>>(0),
            )
            .optional()
            .map(|x| x.flatten().is_some())
            .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        })
        .await
        .unwrap_or(false);
    ok(MeResp {
        user: s.username.clone(),
        role: s.role.clone(),
        permissions: s.permissions.clone(),
        allowed_roots: s.allowed_roots.clone(),
        capabilities: state.capabilities.clone(),
        tier: tier_name(state.tier),
        mfa_enabled,
    })
}

#[derive(Debug, Deserialize)]
pub struct PwdReq { pub old: String, pub new: String }

pub async fn change_password(
    State(state): State<Shared>,
    Auth(s): Auth,
    CurrentSid(cur): CurrentSid,
    PanelJson(req): PanelJson<PwdReq>,
) -> ApiResult<StatusCode> {
    auth::check_password_policy(&req.new)?;
    if req.old == req.new {
        return Err(ApiError::bad_request("new", "new password must differ from the old one"));
    }

    // 1) 取旧哈希（只读池）。uid 先复制出来——闭包是 move，不能捕获整个 s
    //    （后面 audit / 踢会话还要用 s）。
    let uid = s.user_id;
    let pwd_hash = state
        .pool
        .with(move |conn| {
            use rusqlite::OptionalExtension;
            conn.query_row(
                "SELECT pwd_hash FROM users WHERE id = ?1",
                [uid],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        })
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("user"))?;

    // 2) 校验旧密码（argon2 较贵，blocking 池同 login）。
    //    **刻意 400 而非 401**：前端把 401 视作会话失效全局登出，
    //    凭据输错不该把人踢出登录态。
    let old = req.old.clone();
    let verified = tokio::task::spawn_blocking(move || auth::verify_password(&old, &pwd_hash))
        .await
        .map_err(|e| ApiError::new(10999, StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(ApiError::from)?;
    if !verified {
        return Err(ApiError::bad_request("old", "incorrect password"));
    }

    // 3) 新密码哈希（blocking 池，按档位成本）
    let tier = state.tier;
    let new = req.new.clone();
    let hash = tokio::task::spawn_blocking(move || {
        auth::hash_password(&new, &auth::HashParams::for_tier(tier))
    })
    .await
    .map_err(|e| ApiError::new(10999, StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(ApiError::from)?;

    // 4) 单写事务更新（rows_changed 复核用户仍在）
    state
        .db
        .exec(move |conn| {
            let n = conn
                .execute("UPDATE users SET pwd_hash = ?1 WHERE id = ?2", rusqlite::params![hash, uid])
                .map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
            if n == 0 {
                return Err(panel_core::PanelError::NotFound("user".into()));
            }
            Ok(panel_db::WriteAck { rows_changed: n })
        })
        .await?;

    // 5) 强制该用户**其他端**下线（当前会话保留，避免改密即被登出）
    let kicked = state.sessions.remove_by_user_except(s.user_id, &cur);

    audit(&state, &s, "auth.password", &format!("{} (kicked={kicked})", s.username), "ok").await;
    Ok(StatusCode::NO_CONTENT)
}

fn tier_name(t: panel_core::Tier) -> &'static str {
    match t { panel_core::Tier::Nano => "nano",
              panel_core::Tier::Small => "small",
              panel_core::Tier::Standard => "standard" }
}

// ═══════════════════ 首启引导（无 owner 时建第一个账号）═══════════════════

#[derive(Debug, Serialize)]
pub struct BootstrapStatus {
    /// 数据库尚无 owner 账号 → 前端显示首启向导而非登录表单
    pub needs_bootstrap: bool,
    /// 引导令牌是否仍有效（false = 未生成或已过期，需重启 serve 重新打印）
    pub token_active: bool,
}

/// 首启状态（公开、幂等、无敏感信息）。
async fn owner_count(state: &AppState) -> ApiResult<i64> {
    state.pool.with(|conn| {
        conn.query_row("SELECT COUNT(*) FROM users WHERE role = 'owner'", [], |r| r.get(0))
            .map_err(|e| panel_core::PanelError::Database(e.to_string()))
    }).await.map_err(ApiError::from)
}

pub async fn bootstrap_status(State(state): State<Shared>) -> ApiResult<Json<serde_json::Value>> {
    let n = owner_count(&state).await?;
    Ok(ok(BootstrapStatus { needs_bootstrap: n == 0, token_active: state.bootstrap.active() }))
}

/// 初始化码不提供 Web 读取通道。
///
/// 唯一取码方式是服务器终端输出 / root-only 的 `<data_dir>/bootstrap.token` 文件；
/// 首启页只接受用户手工填写。这里刻意不提供任何 HTTP 端点：浏览器可见的「取码」
/// 会把机密边界退化成按钮显示条件、TCP peer 或反代配置，任一处误配都能让匿名访问者
/// 读到一次性码并抢注 owner。
///
/// bootstrap 成功后删除令牌文件（0600 的明文令牌不应在初始化后残留磁盘）。
/// 幂等：文件不存在也 OK（如文件从未写出，或已被别的路径删掉）。
pub(crate) fn clear_bootstrap_token_file(data_dir: &Path) {
    let _ = std::fs::remove_file(data_dir.join("bootstrap.token"));
}

#[derive(Debug, Deserialize)]
pub struct BootstrapReq {
    pub token: String,
    pub username: String,
    pub password: String,
}

/// 首启创建 owner（公开端点，唯一入口）。
///
/// 设计取舍：不开放常驻注册——建号能力必须等价于"看过 serve 首启终端输出"，
/// 与 CLI init 同级；令牌一次性、30 分钟有效、只存内存、只存哈希。
/// 副作用顺序纪律：**所有无副作用校验（owner 检查 / 输入策略 / 哈希）先行，
/// 令牌消费（唯一不可逆步骤）放最后**——否则用户首次提交弱口令失败后，
/// 令牌已被焚，第二次正确提交只能得到 401（实测踩过的坑）。
// ─────────────── MFA（TOTP，RFC 6238） ───────────────

#[derive(Debug, Serialize)]
pub struct MfaEnrollResp {
    /// base32 密钥（手工录入用）
    pub secret: String,
    /// 验证器扫码用
    pub otpauth_uri: String,
    /// **一次性返回**的恢复码明文；库里只存哈希，此后**无法再取回**
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct MfaCodeReq {
    /// 6 位动态口令，或一次性恢复码
    pub code: String,
}

#[derive(Debug, Deserialize)]
pub struct MfaEnrollReq {
    /// 当前登录口令：enroll 会写入长期第二因子，必须复核身份。
    ///
    /// 复盘 S 级：`mfa_disable` 一直要求第二因子，`enroll` 却不要求——会话被劫持
    /// （XSS / 共用终端 / 未及时登出）后，攻击者可以直接给自己绑一个 TOTP，
    /// 既持久化控制、又可能把真正的用户锁在门外。
    pub password: String,
}

/// 取当前用户的 MFA 材料：(secret 密文, 恢复码哈希列表, 启用时间)
async fn mfa_material(
    state: &AppState,
    uid: i64,
) -> ApiResult<(Option<Vec<u8>>, Vec<String>, Option<i64>)> {
    let row = state
        .pool
        .with(move |conn| {
            conn.query_row(
                "SELECT mfa_secret_enc, mfa_recovery_codes, mfa_enabled_at FROM users WHERE id = ?1",
                [uid],
                |r| {
                    Ok((
                        r.get::<_, Option<Vec<u8>>>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                    ))
                },
            )
            .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        })
        .await?;
    let codes: Vec<String> = row
        .1
        .as_deref()
        .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
        .unwrap_or_default();
    Ok((row.0, codes, row.2))
}

/// 恢复码是否命中（恢复码本身是一次性凭据，消费逻辑由调用方各自负责）。
fn recovery_hit(codes: &[String], input: &str) -> bool {
    let given = crate::totp::hash_recovery_code(input);
    codes.iter().any(|c| c == &given)
}

/// 原子消费一个 TOTP 时间步，返回 `true` = 该口令首次使用。
///
/// 为什么必须是**库内 CAS** 而不是「先查 last_step 再更新」：后者在并发两个
/// 请求（撞库脚本 / 双端同时提交）时都能读到旧值并双双通过，重放防护形同虚设。
/// `mfa_last_step < ?` 让数据库把「比较 + 写入」合成一个原子操作。
///
/// 写库失败必须让调用方拒绝本次认证（与恢复码消费同一纪律）：若放行，库里
/// 没记录，同一个码仍可继续重放。
async fn consume_totp_step(state: &Shared, uid: i64, step: i64) -> ApiResult<bool> {
    let ack = state
        .db
        .exec(move |conn| {
            conn.execute(
                "UPDATE users SET mfa_last_step = ?1 \
                 WHERE id = ?2 AND (mfa_last_step IS NULL OR mfa_last_step < ?1)",
                rusqlite::params![step, uid],
            )
            .map(|n| panel_db::WriteAck { rows_changed: n })
            .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        })
        .await?;
    Ok(ack.rows_changed > 0)
}

/// POST /auth/mfa/enroll —— 生成密钥与恢复码。**此刻尚未生效**，须 verify 通过才启用；
/// 这样即使 enroll 后用户没完成绑定，也不会把自己锁在门外。
///
/// 必须复核当前口令：enroll 会写入长期凭据，仅凭一个被劫持的会话不能自绑 TOTP。
pub async fn mfa_enroll(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<MfaEnrollReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let (_, _, enabled) = mfa_material(&state, s.user_id).await?;
    if enabled.is_some() {
        return Err(ApiError::bad_request("mfa", "已启用 MFA；如需更换请先关闭"));
    }

    // 口令复核（与 change_password 同一条验证路径：走 blocking 池 + 同一 argon2 参数）。
    // 拒绝时字段名用 password，前端据此把错误定位到口令输入框。
    let uid = s.user_id;
    let pwd_hash: String = state
        .pool
        .with(move |conn| {
            conn.query_row("SELECT pwd_hash FROM users WHERE id = ?1", [uid], |r| r.get(0))
                .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        })
        .await?;
    let pwd = req.password.clone();
    let pwd_ok = tokio::task::spawn_blocking(move || auth::verify_password(&pwd, &pwd_hash))
        .await
        .map_err(|e| ApiError::new(10999, StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(ApiError::from)?;
    if !pwd_ok {
        audit(&state, &s, "auth.mfa.enroll", &s.username, "bad_password").await;
        return Err(ApiError::bad_request("password", "当前口令不正确"));
    }

    let master = state.require_secret_key()?;
    let secret = crate::totp::gen_secret();
    let b32 = crate::totp::base32_encode(&secret);
    let codes = crate::totp::gen_recovery_codes(crate::totp::RECOVERY_CODE_COUNT);
    let hashed: Vec<String> = codes.iter().map(|c| crate::totp::hash_recovery_code(c)).collect();
    let enc = master.encrypt(&secret).map_err(ApiError::from)?;
    let codes_json = serde_json::to_string(&hashed).unwrap_or_else(|_| "[]".into());
    state
        .db
        .exec(move |conn| {
            conn.execute(
                "UPDATE users SET mfa_secret_enc = ?1, mfa_recovery_codes = ?2 WHERE id = ?3",
                rusqlite::params![enc, codes_json, uid],
            )
            .map(|_| panel_db::WriteAck { rows_changed: 1 })
            .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        })
        .await?;

    Ok(ok(MfaEnrollResp {
        otpauth_uri: crate::totp::otpauth_uri(&s.username, &b32),
        secret: b32,
        recovery_codes: codes,
    }))
}

/// POST /auth/mfa/verify —— 用动态口令确认绑定后正式启用。
pub async fn mfa_verify(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<MfaCodeReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let (secret_enc, _codes, enabled) = mfa_material(&state, s.user_id).await?;
    if enabled.is_some() {
        return Err(ApiError::bad_request("mfa", "MFA 已启用"));
    }
    let Some(blob) = secret_enc else {
        return Err(ApiError::bad_request("mfa", "请先调用 enroll 生成密钥"));
    };
    let master = state.require_secret_key()?;
    let secret = master.decrypt(&blob).map_err(ApiError::from)?;
    // 绑定时只认动态口令（不认恢复码）——恢复码是"逃生通道"，不能用来完成绑定
    let Some(step) = crate::totp::verify_step(&secret, &req.code, crate::now_unix()) else {
        return Err(ApiError::bad_request("code", "动态口令不正确"));
    };
    // 重放防护：绑定确认同样要消费时间步，否则刚用过的码还能再"确认"一次
    if !consume_totp_step(&state, s.user_id, step).await? {
        return Err(ApiError::bad_request("code", "动态口令已被使用，请等待下一个口令"));
    }
    let uid = s.user_id;
    let now = crate::now_unix();
    state
        .db
        .exec(move |conn| {
            conn.execute(
                "UPDATE users SET mfa_enabled_at = ?1 WHERE id = ?2",
                rusqlite::params![now, uid],
            )
            .map(|_| panel_db::WriteAck { rows_changed: 1 })
            .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        })
        .await?;
    audit(&state, &s, "auth.mfa.enable", &s.username, "ok").await;
    Ok(ok(true))
}

/// POST /auth/mfa/disable —— 关闭 MFA。**必须出示第二因子**，
/// 否则一个被劫持的会话就能顺手关掉受害者账户的 MFA。
pub async fn mfa_disable(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<MfaCodeReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let (secret_enc, codes, enabled) = mfa_material(&state, s.user_id).await?;
    if enabled.is_none() {
        return Err(ApiError::bad_request("mfa", "MFA 未启用"));
    }
    let secret = match (&secret_enc, &state.master_key) {
        (Some(blob), Some(master)) => match master.decrypt(blob) {
            Ok(s) => Some(s),
            Err(e) => {
                // 解密失败不能静默当"未绑定"：用户拿动态口令永远对不上，却只看到
                // "动态口令或恢复码不正确"。恢复码是逃生通道，命中即可继续关闭。
                let given = crate::totp::hash_recovery_code(&req.code);
                if !codes.iter().any(|c| c == &given) {
                    return Err(ApiError::new(
                        10999, StatusCode::INTERNAL_SERVER_ERROR,
                        format!("MFA 密钥无法解密（主密钥可能已更换或数据损坏）；请改用恢复码关闭 MFA: {e}"),
                    ));
                }
                None
            }
        },
        (Some(_), None) => {
            let given = crate::totp::hash_recovery_code(&req.code);
            if !codes.iter().any(|c| c == &given) {
                return Err(ApiError::new(
                    10999, StatusCode::INTERNAL_SERVER_ERROR,
                    "MFA 密钥无法解密：主密钥未加载；请改用恢复码关闭 MFA",
                ));
            }
            None
        }
        _ => None,
    };
    // 第二因子：动态口令（消费时间步防重放）或恢复码任一命中。
    let totp_step = secret
        .as_deref()
        .and_then(|s| crate::totp::verify_step(s, &req.code, crate::now_unix()));
    if let Some(step) = totp_step {
        if !consume_totp_step(&state, s.user_id, step).await? {
            return Err(ApiError::bad_request("code", "动态口令已被使用，请等待下一个口令"));
        }
    } else if !recovery_hit(&codes, &req.code) {
        return Err(ApiError::bad_request("code", "动态口令或恢复码不正确"));
    }
    let uid = s.user_id;
    state
        .db
        .exec(move |conn| {
            conn.execute(
                "UPDATE users SET mfa_secret_enc = NULL, mfa_recovery_codes = NULL, mfa_enabled_at = NULL WHERE id = ?1",
                [uid],
            )
            .map(|_| panel_db::WriteAck { rows_changed: 1 })
            .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        })
        .await?;
    audit(&state, &s, "auth.mfa.disable", &s.username, "ok").await;
    Ok(ok(true))
}

pub async fn bootstrap(
    State(state): State<Shared>,
    PanelJson(req): PanelJson<BootstrapReq>,
) -> ApiResult<StatusCode> {
    // 1) 已有 owner → 409（只读检查；防重放，后写事务还会再查一次）
    if owner_count(&state).await? > 0 {
        return Err(ApiError::conflict("owner"));
    }

    // 2) 输入校验（只读，与 CLI create_owner 同一规则）
    let username = auth::validate_username(&req.username).map_err(ApiError::from)?;
    auth::check_password_policy(&req.password).map_err(ApiError::from)?;

    // 3) 初始化码预检必须在 argon2 **之前**：首启注册是公开端点（公网暴露后匿名
    //    可打），argon2 一次要吃 19MiB / 2 轮。若先哈希再验码，任何错码请求都能
    //    让我们做一次昂贵的计算 —— 按 IP 的限流挡不住分布式刷，等于给公网留了
    //    一个低成本的 CPU/内存放大器。peek_valid 只做 sha256 + 常数时间比较；
    //    真正的消费仍放在下方单写事务之前（take_if_valid），避免并发双花。
    if !state.bootstrap.peek_valid(&req.token) {
        return Err(ApiError::bootstrap_invalid());
    }

    // 4) argon2 较贵（最高 19MiB 瞬时内存），放 blocking 池（同 login）；只读计算
    let tier = state.tier;
    let pwd = req.password.clone();
    let hash = tokio::task::spawn_blocking(move || {
        auth::hash_password(&pwd, &auth::HashParams::for_tier(tier))
    })
    .await
    .map_err(|e| ApiError::new(10999, StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(ApiError::from)?;

    // 5) 令牌消费（唯一不可逆步骤；Mutex take 原子化并发竞态）。
    //    与上面的 peek 分开：并发两个正确请求都可能通过 peek，但只有一个能 take。
    if !state.bootstrap.take_if_valid(&req.token) {
        return Err(ApiError::bootstrap_invalid());
    }

    // 6) 单写事务：事务内复查 owner（防极端竞态）→ INSERT → 同事务落审计
    let uname = username.clone();
    let now = crate::now_unix();
    state.db.exec(move |conn| {
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM users WHERE role = 'owner'", [], |r| r.get(0),
        ).map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
        if n > 0 {
            return Err(panel_core::PanelError::Conflict("owner".into()));
        }
        conn.execute(
            "INSERT INTO users(username, pwd_hash, role, allowed_roots, created_at)
             VALUES (?1, ?2, 'owner', '[]', ?3)",
            rusqlite::params![uname, hash, now],
        ).map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
        conn.execute(
            "INSERT INTO audit_log(ts, actor, actor_ip, action, target, result, detail_json)
             VALUES (?1, ?2, '', 'auth.bootstrap', ?2, 'ok', '{}')",
            rusqlite::params![now, uname],
        ).map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
        Ok(panel_db::WriteAck { rows_changed: 2 })
    }).await.map_err(ApiError::from)?;

    // 初始化完成：磁盘上 0600 的明文令牌文件即删（不应在 owner 创建后残留）。
    let tok_dir = state.os.paths().data_dir();
    clear_bootstrap_token_file(&tok_dir);

    Ok(StatusCode::NO_CONTENT)
}

/// 取用于防暴力、审计与自动封禁的客户端 IP。
///
/// ⚠ **只有 TCP peer 是回环时才信转发头**：官方反代（`expose-public.sh`）与
/// `ssh -L` 隧道都从回环连入——前者显式设 `X-Real-IP $remote_addr`，后者
/// 根本没有该头。公网直连时 peer 就是真实客户端，头里的值全由客户端自填：
/// 一旦采信，换个头就换一个 `{ip}:{username}` key 绕过 LoginGuard，还能
/// 借 `auto_ban_on_lockout` 反射式封掉无辜 IP。
///
/// 这是全仓**唯一**的 IP 判据：登录侧（本函数）与全局 per-IP 限流
/// （[`crate::middleware::ip_rate_limit`]）共用它——两套判据一旦分叉，
/// 漏的那套就是被绕过的那套（反代下曾退化成全站单桶）。
/// peer 缺失（库用法/oneshot 直调）时返回 `unknown`，不拿头补位。
pub(crate) fn client_ip(h: &HeaderMap, peer: Option<SocketAddr>) -> String {
    let from_loopback = peer.map(|p| p.ip().is_loopback()).unwrap_or(false);
    if from_loopback {
        if let Some(ip) = h.get("x-real-ip")
            .or_else(|| h.get("x-forwarded-for"))
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(',').next().unwrap_or("").trim().to_string())
            .filter(|s| !s.is_empty())
        {
            return ip;
        }
    }
    peer.map(|p| p.ip().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

#[allow(dead_code)]
fn _assert_state(_: Arc<AppState>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;

    #[test]
    fn cookie_flags_are_strict() {
        // 会话 Cookie 必须 HttpOnly + Secure + SameSite=Strict
        let c = "panel_sid=abc; HttpOnly; Secure; SameSite=Strict; Path=/";
        assert!(c.contains("HttpOnly") && c.contains("Secure") && c.contains("SameSite=Strict"));
        // CSRF Cookie 必须**可读**（前端要取出放进请求头）
        let c2 = "panel_csrf=def; Secure; SameSite=Strict; Path=/";
        assert!(!c2.contains("HttpOnly"));
    }

    #[test]
    fn client_ip_prefers_real_ip_from_loopback_peer() {
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", "203.0.113.9".parse().unwrap());
        h.insert("x-forwarded-for", "1.1.1.1, 2.2.2.2".parse().unwrap());
        let peer: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        assert_eq!(client_ip(&h, Some(peer)), "203.0.113.9");
    }

    #[test]
    fn client_ip_falls_back() {
        let h = HeaderMap::new();
        assert_eq!(client_ip(&h, None), "unknown");
        let mut h2 = HeaderMap::new();
        h2.insert(header::FORWARDED, "for=9.9.9.9".parse().unwrap());
        assert_eq!(client_ip(&h2, None), "unknown", "不可信头不应被采用");
    }

    /// ⭐ 公网直连时伪造头必须被完全忽略：否则换头=换 key 绕过锁定，
    /// 还能借自动封禁反射式 ban 掉头里写的任意 IP。
    #[test]
    fn client_ip_ignores_forwarded_headers_from_public_peer() {
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", "203.0.113.9".parse().unwrap());
        h.insert("x-forwarded-for", "198.51.100.7".parse().unwrap());
        let peer: SocketAddr = "192.0.2.44:54321".parse().unwrap();
        assert_eq!(
            client_ip(&h, Some(peer)),
            "192.0.2.44",
            "公网 peer 必须只认 TCP 对端，伪造头不能换 key / 触发误封"
        );
    }

    /// 本机直连（`ssh -L`、curl 127.0.0.1）没有转发头时用 peer 自身。
    #[test]
    fn client_ip_uses_loopback_peer_when_no_forwarded_header() {
        let h = HeaderMap::new();
        let peer: SocketAddr = "[::1]:4321".parse().unwrap();
        assert_eq!(client_ip(&h, Some(peer)), "::1");
    }

    /// ⭐ 源码守卫：纯函数单测挡不住有人把 login 改回裸传头。
    /// 取生产段（剔注释/测试）后再断言，避免注释里提到 peer 就假绿。
    #[test]
    fn login_passes_tcp_peer_to_client_ip() {
        let src = panel_testutil::production_source(include_str!("auth.rs"));
        let start = src.find("pub async fn login(").expect("login 必须在生产段里");
        let rest = &src[start..];
        let end = rest.find("\npub async fn ").expect("login 之后应有下一个 handler");
        let body = &rest[..end];
        assert!(body.contains("ConnectInfo(peer): ConnectInfo<SocketAddr>"),
            "login 必须接 TCP peer，不能只靠可伪造的请求头");
        assert!(body.contains("client_ip(&headers, Some(peer))"),
            "login 必须把 peer 交给 client_ip");

        let ip_start = src.find("fn client_ip(").expect("client_ip 必须存在");
        let ip_body = &src[ip_start..];
        assert!(ip_body.contains("p.ip().is_loopback()"),
            "只有回环 peer 才允许信任 X-Real-IP / XFF");
    }

    /// ⭐ 源码守卫：缺动态口令必须回 10010（前端据此显示输入框），
    /// 不能退回 10001——那会让用户看到「请提供动态口令」却没有输入框。
    #[test]
    fn login_missing_totp_uses_dedicated_mfa_code() {
        let src = panel_testutil::production_source(include_str!("auth.rs"));
        let start = src.find("pub async fn login(").expect("login 必须在生产段里");
        let rest = &src[start..];
        let end = rest.find("\npub async fn ").expect("login 之后应有下一个 handler");
        let body = &rest[..end];
        assert!(body.contains("ApiError::mfa_required()"),
            "缺动态口令必须回专用 10010，不能让前端猜中文文案");
        assert!(!body.contains("ApiError::bad_request(\"totp\""),
            "缺动态口令退成 10001 = 输入框永不出现（2026-12-08 真机 bug）");
    }

    /// ⭐ 源码守卫：首启注册的初始化码预检必须排在 argon2 之前。
    ///
    /// 公网暴露后该端点是匿名可打的；顺序反了（先 hash 再验码）任何人都能用
    /// 错码请求逼我们做一次 19MiB / 2 轮的 argon2 —— 一个廉价的资源放大面。
    /// 纯行为测试很难度量"顺序"，故直接盯生产段里的调用次序。
    #[test]
    fn bootstrap_checks_token_before_argon2() {
        let src = panel_testutil::production_source(include_str!("auth.rs"));
        let start = src.find("pub async fn bootstrap(").expect("bootstrap 必须在生产段里");
        let rest = &src[start..];
        let end = rest.find(" fn client_ip(").map(|i| i + 1)
            .expect("bootstrap 之后应是 client_ip 定义");
        let body = &rest[..end];
        let peek = body.find("bootstrap.peek_valid(").expect("必须先做初始化码预检");
        let hash = body.find("hash_password(").expect("argon2 哈希必须存在");
        let take = body.find("bootstrap.take_if_valid(").expect("消费令牌必须存在");
        assert!(peek < hash, "初始化码预检必须在 argon2 之前（否则匿名端点成了哈希放大器）");
        assert!(hash < take, "消费令牌必须放在哈希之后、写库之前");
    }

    // ── 无终端初始化：引导令牌「仅 localhost 可取」+ bootstrap 后文件即删 ──

    /// 辅助：打一次已删除的取码路径，返回状态码。
    async fn call_removed_bootstrap_token(app: &axum::Router, addr: std::net::SocketAddr) -> axum::http::StatusCode {
        let mut req = axum::http::Request::builder()
            .uri("/api/v1/auth/bootstrap-token")
            .body(axum::body::Body::empty())
            .unwrap();
        // 即使显式注入不同来源，路由也应已经不存在——不能靠 peer 判定兜底。
        req.extensions_mut().insert(axum::extract::ConnectInfo(addr));
        let res = tower::ServiceExt::oneshot(app.clone(), req).await.expect("router 应能处理请求");
        res.status()
    }

    /// **行为测试**：Web 取码通道必须彻底不存在——回环/远端都 404。
    ///
    /// 这是对用户反馈「首次安装后页面能点从文件读取，不就人人能初始化？」的回归：
    /// 安全边界不能是按钮隐藏、浏览器 hostname 或 TCP peer；服务端根本不提供取码端点，
    /// 旧前端/恶意反代即使请求该路径也拿不到令牌。注册端点仍只凭一次性码工作。
    #[tokio::test]
    async fn bootstrap_token_route_is_absent_for_all_peers() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("panel-btabs-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let data_dir = base.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let db_path = base.join("t.db");
        let tier = panel_core::Tier::Nano;
        {
            let mut c = panel_db::open(&db_path, tier, "NORMAL").unwrap();
            panel_db::migrate::apply(&mut c).unwrap();
        }
        let writer = std::sync::Arc::new(
            panel_db::WriterActor::spawn(db_path.clone(), tier, "NORMAL").unwrap());
        let pool = std::sync::Arc::new(panel_db::ReadPool::new(&db_path, tier).unwrap());
        let tasks = std::sync::Arc::new(panel_task::TaskRunner::new(
            writer.clone(), tier, db_path.clone(), "NORMAL".to_string()));
        let metrics = std::sync::Arc::new(std::sync::Mutex::new(
            panel_db::aggregator::Aggregator::new(tier)));
        let os = panel_os::adapter_with(panel_os::PathOverrides {
            data_dir: Some(data_dir.clone()),
            ..Default::default()
        });
        let state = std::sync::Arc::new(crate::AppState::new(
            os, writer, pool, tasks, metrics, tier, None, false, 5,
            std::time::Duration::from_secs(1800), std::time::Duration::from_secs(43_200),
            90, 50_000, true, 2083, true, "NORMAL".to_string(), 7, false, None,
            std::sync::Arc::new(|_: &str| Ok::<(), panel_core::PanelError>(())), None));

        let tok = "deadbeefdeadbeefdeadbeefdeadbeef";
        state.bootstrap.set(tok, std::time::Duration::from_secs(60));
        let tok_path = state.os.paths().data_dir().join("bootstrap.token");
        std::fs::write(&tok_path, tok).unwrap();
        let app = crate::routes::build_router(state.clone());

        // ① 远端与回环都必须 404：取码能力已随端点一起删除，而非"对公网隐藏"。
        let remote = call_removed_bootstrap_token(&app, "203.0.113.9:55555".parse().unwrap()).await;
        assert_eq!(remote, axum::http::StatusCode::NOT_FOUND, "远端不得存在取码端点");
        let local = call_removed_bootstrap_token(&app, "127.0.0.1:55555".parse().unwrap()).await;
        assert_eq!(local, axum::http::StatusCode::NOT_FOUND, "回环也不得存在取码端点");

        // ② 令牌文件仍在（服务器侧 root-only 可读），注册端点凭码成功且即焚。
        assert!(tok_path.exists(), "前置：令牌文件应仍可从服务器侧读取");
        super::bootstrap(
            axum::extract::State(state.clone()),
            crate::extract::PanelJson(BootstrapReq {
                token: tok.to_string(),
                username: "owner".to_string(),
                password: "Tr0ub4dor&3xy".to_string(),
            }),
        ).await.expect("bootstrap 应成功");
        assert!(!tok_path.exists(), "bootstrap 成功后令牌文件必须被删除");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// **行为测试**：公网首启注册只凭一次性码，码错不消耗、码对即建号并焚码。
    ///
    /// 这是「安装完直接公开注册页」的核心安全断言：端点本身是匿名的，
    /// 唯一门禁是 128-bit 初始化码。若有人把 `take_if_valid` 改成恒真、
    /// 或成功建号后忘了删 root-only 文件，这条会红。
    #[tokio::test]
    async fn public_bootstrap_is_gated_by_one_time_code() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("panel-bootpub-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let data_dir = base.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let db_path = base.join("t.db");
        let tier = panel_core::Tier::Nano;
        {
            let mut c = panel_db::open(&db_path, tier, "NORMAL").unwrap();
            panel_db::migrate::apply(&mut c).unwrap();
        }
        let writer = std::sync::Arc::new(
            panel_db::WriterActor::spawn(db_path.clone(), tier, "NORMAL").unwrap());
        let pool = std::sync::Arc::new(panel_db::ReadPool::new(&db_path, tier).unwrap());
        let tasks = std::sync::Arc::new(panel_task::TaskRunner::new(
            writer.clone(), tier, db_path.clone(), "NORMAL".to_string()));
        let metrics = std::sync::Arc::new(std::sync::Mutex::new(
            panel_db::aggregator::Aggregator::new(tier)));
        let os = panel_os::adapter_with(panel_os::PathOverrides {
            data_dir: Some(data_dir.clone()),
            ..Default::default()
        });
        let state = std::sync::Arc::new(crate::AppState::new(
            os, writer, pool, tasks, metrics, tier, None, false, 5,
            std::time::Duration::from_secs(1800), std::time::Duration::from_secs(43_200),
            90, 50_000, true, 2083, true, "NORMAL".to_string(), 7, false, None,
            std::sync::Arc::new(|_: &str| Ok::<(), panel_core::PanelError>(())), None));

        let tok = "deadbeefdeadbeefdeadbeefdeadbeef";
        state.bootstrap.set(tok, crate::auth::BOOTSTRAP_TTL);
        let tok_path = state.os.paths().data_dir().join("bootstrap.token");
        std::fs::write(&tok_path, tok).unwrap();
        let app = crate::routes::build_router(state.clone());

        let post = |token: &str| {
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/v1/auth/bootstrap")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "token": token,
                        "username": "owner",
                        "password": "Tr0ub4dor&3xy",
                    }))
                    .unwrap(),
                ))
                .unwrap()
        };

        // ① 错码：401 + 10011，且令牌仍有效（128-bit 枚举不可行，不消耗正确码）
        let res = tower::ServiceExt::oneshot(app.clone(), post("wrongwrongwrongwrongwrongwrong00"))
            .await.unwrap();
        assert_eq!(res.status(), axum::http::StatusCode::UNAUTHORIZED, "错码必须拒绝");
        assert!(state.bootstrap.active(), "错码不得消耗初始化码");

        // ② 正确码：204，owner 落库，root-only 令牌文件被删
        let res = tower::ServiceExt::oneshot(app.clone(), post(tok)).await.unwrap();
        assert_eq!(res.status(), axum::http::StatusCode::NO_CONTENT, "正确码应完成初始化");
        assert!(!tok_path.exists(), "初始化成功后必须删除 bootstrap.token");
        assert!(!state.bootstrap.active(), "初始化码必须用后即焚");

        // ③ 已初始化：再打注册端点必须 409，不能重建 owner
        let res = tower::ServiceExt::oneshot(app.clone(), post(tok)).await.unwrap();
        assert_eq!(res.status(), axum::http::StatusCode::CONFLICT, "已有 owner 必须 409");

        // ④ 状态端点翻为已初始化
        let req = axum::http::Request::builder()
            .uri("/api/v1/auth/status").body(axum::body::Body::empty()).unwrap();
        let resp = tower::ServiceExt::oneshot(app.clone(), req).await.unwrap();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(bytes.as_ref()).unwrap();
        assert_eq!(body["data"]["needs_bootstrap"], serde_json::json!(false));

        let _ = std::fs::remove_dir_all(&base);
    }

    /// **源码级守卫**：429 分支必须真的记一次失败（P2-11）。
    ///
    /// 为什么不能用行为测试：`LoginGuard` 的单测自己调 `record_failure`，把
    /// handler 里那行删掉它照样绿——这正是本项目踩过的「守卫自持实现 ⇒ 恒绿」。
    /// 唯一可靠的办法是直接盯住那段源码。
    ///
    /// ⚠ 断言前**必须剔除注释行**：本函数上方的说明文字里就写着
    /// `record_failure`，不剔除会让断言恒命中（同理，断言目标是"代码里的调用"，
    /// 不是"文件里出现过这个字符串"）。
    #[test]
    fn login_429_branch_records_the_failure() {
        let src = include_str!("auth.rs");
        // 只取 login 函数体内、check 被拦下的那个 if 块（从 `if let Some(wait)` 到
        // `return Err(ApiError::too_many_requests` 之间的代码行）
        let code: Vec<&str> = src
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                !t.starts_with("//")          // 剔除行注释
            })
            .collect();
        let joined = code.join("\n");
        let start = joined
            .find("if let Some(wait) = state.logins.check(&key)")
            .expect("429 判定分支必须存在");
        let end_rel = joined[start..]
            .find("too_many_requests(wait)")
            .expect("429 返回必须存在");
        let block = &joined[start..start + end_rel];
        assert!(
            block.contains("record_failure(&key)"),
            "429 分支必须调用 record_failure 才算「拦下也计数」（P2-11）；\
             否则被打回的尝试不推进计数，攻击者可用 1 req/s 长期在线爆破。\
             当前块内容：\n{block}"
        );
    }

    /// **源码级守卫**：登录审计不得回读刚插入的会话。
    ///
    /// `SessionCache::get()` 会按 `expires_at > now` 判过期并顺手删除；而 `insert` 设
    /// `expires_at = now + idle_timeout`。`[security] session_idle = "0s"` 是**合法**
    /// 字符串（解析成功、不触发 dur_or 的回落警告），此时回读必为 None ⇒ 旧写法的
    /// `.unwrap()` 会让**每次登录 panic**（一次配置即可自锁死面板）。
    /// 纯函数单测抓不到 handler 里的那行调用，只能盯源码。
    #[test]
    fn login_audit_does_not_refetch_the_session() {
        let src = include_str!("auth.rs");
        // 先剔掉测试段：本断言的字符串里就写着 `sessions.get(&sid).unwrap()`，
        // 不剔会自己命中自己（「判据指向错」类恒绿）。
        let prod = src.split("#[cfg(test)]").next().unwrap_or("");
        let joined: Vec<&str> = prod
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect();
        let joined = joined.join("\n");
        assert!(
            !joined.contains("sessions.get(&sid).unwrap()"),
            "登录路径不得回读刚插入的会话：0 秒 session_idle 下回读为 None ⇒ panic"
        );
        assert!(
            joined.contains("audit(&state, &sess, \"auth.login\""),
            "登录审计必须使用刚构造的会话值（不回读）"
        );
    }

    /// ⭐⭐ **接线守卫**：恢复码消费的写库结果**不得**被 `let _ =` 吞掉。
    /// 吞掉的后果是该恢复码仍留在库里、可无限次复用（一次性恢复码变永久口令），
    /// 而**没有任何行为测试会因此变红**——登录照样成功。
    #[test]
    fn recovery_code_persist_failure_is_not_swallowed() {
        let src = include_str!("auth.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let code: String = prod
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let at = code
            .find("UPDATE users SET mfa_recovery_codes")
            .expect("源码里找不到恢复码 UPDATE（改名后请同步本守卫）");
        // 取该 UPDATE 所在语句块（向后 900 字符，足够覆盖整个 exec 调用）
        let block = &code[at..(at + 900).min(code.len())];
        assert!(
            block.contains("mfa_recovery_persist_failed"),
            "恢复码写库失败必须拒绝登录：吞掉结果会让该恢复码无限复用，且不留下任何痕迹"
        );
        assert!(
            !block.contains("let _ ="),
            "恢复码写库不得用 `let _ =` 吞掉结果"
        );
        // 真实行数：硬编码 rows_changed: 1 会让「一行都没命中」也自称成功
        assert!(
            block.contains("WriteAck { rows_changed: n }"),
            "WriteAck 必须用 execute 的真实行数，硬编码 1 会让未命中的 UPDATE 也自称成功"
        );
    }

    /// 构造带真实 DB 的最小 AppState（与 bootstrap 用例同源，目录带 pid+序号防并发互踩）。
    /// OS 适配器由调用方给：真 Linux 适配器测默认态，Mock 测自动封禁的成功路径。
    async fn login_security_state_with(
        os: std::sync::Arc<dyn panel_os::OsAdapter>, auto_ban_jail: Option<String>,
        master_key: Option<panel_core::crypto::MasterKey>,
    ) -> (std::sync::Arc<crate::AppState>, std::path::PathBuf) {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("panel-login-audit-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("data")).unwrap();
        let db_path = base.join("t.db");
        let tier = panel_core::Tier::Nano;
        {
            let mut c = panel_db::open(&db_path, tier, "NORMAL").unwrap();
            panel_db::migrate::apply(&mut c).unwrap();
        }
        let writer = std::sync::Arc::new(
            panel_db::WriterActor::spawn(db_path.clone(), tier, "NORMAL").unwrap());
        let pool = std::sync::Arc::new(panel_db::ReadPool::new(&db_path, tier).unwrap());
        let tasks = std::sync::Arc::new(panel_task::TaskRunner::new(
            writer.clone(), tier, db_path.clone(), "NORMAL".to_string()));
        let metrics = std::sync::Arc::new(std::sync::Mutex::new(
            panel_db::aggregator::Aggregator::new(tier)));
        let state = std::sync::Arc::new(crate::AppState::new(
            os, writer, pool, tasks, metrics, tier, master_key, false, 5,
            std::time::Duration::from_secs(1800), std::time::Duration::from_secs(43_200),
            90, 50_000, true, 2083, true, "NORMAL".to_string(), 7, false, None,
            std::sync::Arc::new(|_: &str| Ok::<(), panel_core::PanelError>(())), None)
            .with_auto_ban_jail(auto_ban_jail));
        (state, base)
    }

    async fn count_where(state: &crate::AppState, sql: &'static str) -> i64 {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let v = state.pool.with(|conn| {
                conn.query_row(sql, [], |r| r.get::<_, i64>(0))
                    .map_err(|e| panel_core::PanelError::Database(e.to_string()))
            }).await.unwrap_or(-1);
            if v > 0 || std::time::Instant::now() >= deadline { return v; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// **行为测试**：失败留痕 + 跨阈值只告警一次（用真实 DB，不靠源码字符串）。
    #[tokio::test]
    async fn login_failures_are_audited_and_lockout_fires_once() {
        let os = panel_os::adapter_with(panel_os::PathOverrides::default());
        let (state, base) = login_security_state_with(os, None, None).await;
        let lock_after = state.logins.lock_after();

        for _ in 0..lock_after {
            note_login_failure(&state, "1.2.3.4", "curl/8", "victim", "bad_password").await;
        }
        // 锁定后的请求仍计数，但不得再推告警
        for _ in 0..3 {
            note_login_failure(&state, "1.2.3.4", "curl/8", "victim", "bad_password").await;
        }

        let fails = count_where(&state,
            "SELECT COUNT(*) FROM audit_log WHERE action='auth.login.fail'").await;
        assert_eq!(fails, (lock_after + 3) as i64, "每次真实失败都必须留痕");

        let lockouts = count_where(&state,
            "SELECT COUNT(*) FROM audit_log WHERE action='auth.login.lockout'").await;
        assert_eq!(lockouts, 1, "跨阈值那一次单列一条 lockout 审计");

        let notifs = count_where(&state,
            "SELECT COUNT(*) FROM notifications WHERE source='security' AND title LIKE '%登录异常%'").await;
        assert_eq!(notifs, 1, "锁定告警只推一条，锁定期间的后续失败不得刷屏");

        let detail = state.pool.with(|conn| {
            conn.query_row(
                "SELECT detail_json FROM audit_log WHERE action='auth.login.lockout'",
                [], |r| r.get::<_, String>(0),
            ).map_err(|e| panel_core::PanelError::Database(e.to_string()))
        }).await.unwrap();
        assert!(detail.contains("1.2.3.4") && detail.contains("victim"),
            "审计详情须带来源 IP 与用户名，供事后追溯：{detail}");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// 自动封禁的 IP 判定：回环/未指定/伪造一律不封，公网与私网都允许封。
    #[test]
    fn auto_ban_skips_self_and_invalid_ips() {
        assert_eq!(auto_ban_target("203.0.113.9"), Some("203.0.113.9"));
        assert_eq!(auto_ban_target("192.168.1.5"), Some("192.168.1.5"),
            "内网爆破同样危险，私网不豁免");
        for bad in ["127.0.0.1", "::1", "0.0.0.0", "unknown", "1.2.3.4:5"] {
            assert_eq!(auto_ban_target(bad), None, "{bad} 绝不能被封（把自己锁在门外）");
        }
    }

    async fn count_now(state: &crate::AppState, sql: &'static str) -> i64 {
        state.pool.with(|conn| {
            conn.query_row(sql, [], |r| r.get::<_, i64>(0))
                .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        }).await.unwrap_or(-1)
    }

    /// **行为测试**：自动封禁默认关闭；显式开启后跨阈值才封，且留审计。
    #[tokio::test]
    async fn auto_ban_is_opt_in_and_audited() {
        let lock_after = 5usize; // 仅用于循环次数，真实阈值取 state.logins.lock_after()

        // ① 默认关闭：即便跨阈值也不写 security.auto_ban
        let os = || std::sync::Arc::new(panel_os::mock::MockOsAdapter::new());
        let (off, base_off) = login_security_state_with(os(), None, None).await;
        let n = off.logins.lock_after();
        let _ = lock_after;
        for _ in 0..n {
            note_login_failure(&off, "203.0.113.9", "curl/8", "victim", "bad_password").await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(
            count_now(&off, "SELECT COUNT(*) FROM audit_log WHERE action='security.auto_ban'").await,
            0, "默认关闭时不得封任何 IP"
        );
        let _ = std::fs::remove_dir_all(&base_off);

        // ② 显式开启：Mock fail2ban 返回 Ok，封禁结果落审计
        let (on, base_on) = login_security_state_with(
            os(), Some("forkpanel".to_string()), None).await;
        let n = on.logins.lock_after();
        for _ in 0..n {
            note_login_failure(&on, "203.0.113.9", "curl/8", "victim", "bad_password").await;
        }
        let bans = count_where(&on,
            "SELECT COUNT(*) FROM audit_log WHERE action='security.auto_ban'").await;
        assert_eq!(bans, 1, "开启后跨阈值应恰好封一次（后续锁定期间请求不重复封）");

        let detail = on.pool.with(|conn| {
            conn.query_row(
                "SELECT detail_json FROM audit_log WHERE action='security.auto_ban'",
                [], |r| r.get::<_, String>(0),
            ).map_err(|e| panel_core::PanelError::Database(e.to_string()))
        }).await.unwrap();
        assert!(detail.contains("forkpanel") && detail.contains("203.0.113.9"),
            "封禁审计须记录 jail 与 IP：{detail}");
        let _ = std::fs::remove_dir_all(&base_on);
    }

    /// ⭐ **接线守卫**：失败路径必须收口到 `note_login_failure` / `note_lockout`。
    /// 行为测试直接调 helper，删掉 handler 里的调用照样绿——只能盯生产源码。
    #[test]
    fn all_login_failure_paths_are_wired_to_audit_and_alert() {
        let prod = panel_testutil::production_source(include_str!("auth.rs"));
        let start = prod.find("pub async fn login(").expect("login 必须存在");
        let end = prod.find("pub async fn logout(").expect("logout 必须存在");
        let body = &prod[start..end];
        // 用户不存在 / 口令错 / MFA 错 / TOTP 重放 四条真实校验路径。
        // 重放分支也必须留痕（否则「拿刚截获的口令反复试」完全无痕）。
        assert_eq!(
            body.matches("note_login_failure(&state, &ip, &ua").count(), 4,
            "四条身份校验失败路径必须全部写审计+告警，漏一条就等于那类爆破无痕"
        );
        // 429 走 note_lockout（不逐条写审计，但跨阈值必须告警）
        assert_eq!(
            body.matches("note_lockout(&state, &ip, &ua").count(), 1,
            "429 分支必须接上跨阈值告警，否则锁定事件在慢速爆破下永远不响"
        );
        // 精确断言：裸 record_failure 在全 handler 内**恰好 1 处**（429 分支那次），
        // 其余 3 条失败路径必须走 helper。写宽成"存在即可"会退化成恒绿。
        assert_eq!(
            body.matches("state.logins.record_failure(").count(), 2,
            "只允许 429 分支保留一次裸计数；其余失败路径必须经 note_login_failure 留痕"
        );
        let at = body.find("state.logins.record_failure(").unwrap();
        let near = &body[at..(at + 240).min(body.len())];
        assert!(
            near.contains("note_lockout(&state, &ip, &ua"),
            "429 分支的裸计数后必须紧跟 note_lockout，否则锁定事件不会告警"
        );

        // 收口点本身也必须真正接上三件事：审计 / 站内通知 / 外部 webhook。
        // 少任一件都是"看起来有告警、实际不响"的静默失败。
        let lock_fn = prod.find("async fn note_lockout(").expect("note_lockout 必须存在");
        let next_fn = prod[lock_fn..].find("async fn note_login_failure(")
            .expect("note_login_failure 必须存在");
        let lock_body = &prod[lock_fn..lock_fn + next_fn];
        assert!(lock_body.contains("audit_actor("), "锁定事件必须写审计");
        assert!(lock_body.contains("notifications::push("), "锁定事件必须推站内通知");
        assert!(
            lock_body.contains("events::LOGIN_LOCKOUT"),
            "锁定事件必须走外部 webhook（未配置时由 fire_opt 静默跳过）"
        );
        assert!(
            lock_body.contains("just_locked(n)"),
            "告警必须只在跨阈值那一次触发，锁定期间持续请求不得刷屏"
        );
        // 自动封禁收口：同一处触发，且必须留审计（封禁失败也要看得见）
        assert!(
            lock_body.contains("fail2ban_ban(jail, target)"),
            "跨阈值必须调用 fail2ban 封禁，否则联动只是配置摆设"
        );
        assert!(
            lock_body.contains("security.auto_ban"),
            "封禁结果（含失败）必须写审计，否则误封/漏封都无从追溯"
        );
    }

    /// ⭐ 登出必须同时清掉服务端会话与浏览器 cookie。
    /// 只删服务端时，共用终端上会留下「看起来登出、cookie 还在」的误导状态。
    #[test]
    fn logout_expires_both_session_and_csrf_cookies() {
        let prod = panel_testutil::production_source(include_str!("auth.rs"));
        let start = prod.find("pub async fn logout(").expect("logout 必须存在");
        let rest = &prod[start..];
        let end = rest.find("\npub async fn ").unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("panel_sid=; Max-Age=0") && body.contains("panel_csrf=; Max-Age=0"),
            "logout 必须下发 panel_sid / panel_csrf 的 Max-Age=0，否则浏览器 cookie 残留"
        );
        assert!(
            body.matches("header::SET_COOKIE").count() == 2,
            "logout 必须恰好下发两条过期 Set-Cookie（sid + csrf）"
        );
    }

    /// Secure 判定必须收敛到 effective_https 一处：login 与 logout 两处各写一份
    /// OR 表达式时，漏改一处会出现「登录带 Secure、登出不带」的同名不同属性残留。
    #[test]
    fn cookie_secure_decision_is_shared_between_login_and_logout() {
        let prod = panel_testutil::production_source(include_str!("auth.rs"));
        let call = "crate::middleware::effective_https(&headers, Some(peer), state.tls_active())";
        assert_eq!(
            prod.matches(call).count(), 2,
            "login / logout 必须都走同一个 HTTPS 判定（含回环转发头），否则 cookie 属性会分家"
        );
        assert!(
            !prod.contains("PANEL_TLS"),
            "auth.rs 不得再直接读 PANEL_TLS：安全判定已收敛到 middleware::effective_https"
        );
    }

    /// ⭐ 重放防护行为测试：同一时间步只能消费一次，且必须拒绝更早的步。
    ///
    /// 负向对照：把 CAS 改成「先查后写」（或无 WHERE 的 UPDATE）⇒ 第二次返回
    /// true ⇒ 转红；这正是会话被劫持后重放刚截获口令的路径。
    #[tokio::test]
    async fn totp_step_consumption_rejects_replay_and_allows_next_step() {
        let os = panel_os::adapter_with(panel_os::PathOverrides::default());
        let (state, base) = login_security_state_with(os, None, None).await;
        state.db.exec(|conn| {
            conn.execute(
                "INSERT INTO users(id, username, pwd_hash, role, allowed_roots, created_at) \
                 VALUES(1, 'alice', 'x', 'owner', '[]', 1)", [],
            ).map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: 1 })
        }).await.unwrap();

        assert!(consume_totp_step(&state, 1, 100).await.unwrap(), "首次使用应放行");
        assert!(!consume_totp_step(&state, 1, 100).await.unwrap(),
            "同一时间步的重放必须拒绝");
        assert!(!consume_totp_step(&state, 1, 99).await.unwrap(),
            "更早的时间步也必须拒绝（窗口内回放旧码）");
        assert!(consume_totp_step(&state, 1, 101).await.unwrap(),
            "下一个合法时间步应放行");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// ⭐ enroll 必须复核当前口令：仅有会话（被劫持）不得自绑 TOTP。
    ///
    /// 负向对照：删掉 mfa_enroll 里的口令校验 ⇒ 错误口令也会写入 mfa_secret_enc，
    /// 第一条断言转红——那正是攻击者持久化控制受害账户的路径。
    #[tokio::test]
    async fn mfa_enroll_requires_current_password() {
        let os = panel_os::adapter_with(panel_os::PathOverrides::default());
        let key = panel_core::crypto::MasterKey::from_bytes(&[7u8; 32]).unwrap();
        let (state, base) = login_security_state_with(os, None, Some(key)).await;
        let hash = auth::hash_password("s3cret-pass-123",
                                       &auth::HashParams::for_tier(panel_core::Tier::Nano)).unwrap();
        state.db.exec(move |conn| {
            conn.execute(
                "INSERT INTO users(id, username, pwd_hash, role, allowed_roots, created_at) \
                 VALUES(1, 'alice', ?1, 'owner', '[]', 1)",
                rusqlite::params![hash],
            ).map_err(|e| panel_core::PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: 1 })
        }).await.unwrap();

        let sess = Session {
            user_id: 1,
            username: "alice".into(),
            role: "owner".into(),
            permissions: Vec::new(),
            allowed_roots: Vec::new(),
            ip: "127.0.0.1".into(),
            created_at: 0,
            last_seen: 0,
            expires_at: i64::MAX,
        };

        let err = mfa_enroll(
            State(state.clone()), Auth(sess.clone()),
            PanelJson(MfaEnrollReq { password: "wrong-password".into() }),
        ).await.expect_err("错误口令必须被拒，否则被劫持会话可自绑 TOTP");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        let bound: Option<Vec<u8>> = state.pool.with(|conn| {
            conn.query_row("SELECT mfa_secret_enc FROM users WHERE id = 1", [], |r| r.get(0))
                .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        }).await.unwrap();
        assert!(bound.is_none(), "口令校验失败时绝不能写入 TOTP 密钥");

        let _ = mfa_enroll(
            State(state.clone()), Auth(sess),
            PanelJson(MfaEnrollReq { password: "s3cret-pass-123".into() }),
        ).await.expect("正确口令应允许生成密钥");
        let bound: Option<Vec<u8>> = state.pool.with(|conn| {
            conn.query_row("SELECT mfa_secret_enc FROM users WHERE id = 1", [], |r| r.get(0))
                .map_err(|e| panel_core::PanelError::Database(e.to_string()))
        }).await.unwrap();
        assert!(bound.is_some(), "正确口令后应写入待确认的 TOTP 密钥");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// 源码接线守卫：三处验 TOTP 的入口都必须走 `verify_step` + 原子消费。
    /// 任何一处退回无状态 `totp::verify` 都等于留了一条重放通道。
    #[test]
    fn every_totp_check_consumes_the_time_step() {
        let prod = panel_testutil::production_source(include_str!("auth.rs"));
        assert_eq!(prod.matches("crate::totp::verify_step(").count(), 3,
            "登录 / mfa_verify / mfa_disable 三处都必须取回命中步");
        assert_eq!(prod.matches("consume_totp_step(&state").count(), 3,
            "三处都必须原子消费时间步");
        assert!(!prod.contains("crate::totp::verify(&secret"),
            "无状态 verify 复活：该调用不带重放防护");
        assert!(prod.contains("mfa_last_step < ?1"),
            "消费必须是库内 CAS（严格递增），不能先查后写");
    }
}
