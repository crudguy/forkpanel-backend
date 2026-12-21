//! 用户管理（设计方案 §2.12）。管理员 CRUD、角色/权限分配、禁用/删除。
//!
//! 安全纪律：
//! - owner 角色不可经 API 创建/修改/删除（仅首启引导建唯一 owner，见 auth.rs::bootstrap）。
//! - 禁止自锁：不能禁用自己、不能把自己权限降到失去 `user.manage`（无法再恢复）。
//! - 禁用/删除立即踢掉目标现有会话（state.sessions.remove_by_user）。
//! - 每个写操作都审计操作人（actor = 当前会话用户名）。

use crate::{
    auth::{self, perm},
    error::{ApiError, ApiResult, ok},
    routes::{audit, Auth, Shared},
};
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::Json;
use panel_core::PanelError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use crate::extract::PanelJson;

/// API 可创建/分配的角色（owner 除外——它是引导态专属，不可经 API 操作）
const ASSIGNABLE_ROLES: &[&str] = &["admin", "operator", "viewer"];

#[derive(Debug, Deserialize)]
pub struct CreateReq {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub allowed_roots: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct PatchReq {
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub allowed_roots: Option<Vec<String>>,
    #[serde(default)]
    pub disabled: Option<bool>,
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct UserOut {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub allowed_roots: Vec<String>,
    pub mfa_enabled: bool,
    pub disabled: bool,
    pub created_at: i64,
    pub last_login_at: Option<i64>,
}

fn parse_roots(s: &str) -> Vec<String> {
    serde_json::from_str(s).unwrap_or_default()
}

/// 规范化并校验 `allowed_roots`（文件授权边界）。
///
/// 规则：必须绝对路径、不含 NUL 与 `..`、不得为 `/`（等于全盘）；
/// 非全盘账号只能授出自己根内的路径——否则持有 `user.manage` 的受限账号
/// 可以给别人开任意宿主目录，绕过自己的沙箱边界。
fn normalize_allowed_roots(
    granted: &[String],
    caller_full_disk: bool,
    caller_roots: &[String],
) -> std::result::Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw in granted {
        let s = raw.trim();
        if s.is_empty() {
            return Err("允许根不能为空字符串".into());
        }
        if s.contains('\0') {
            return Err("允许根不能包含 NUL 字符".into());
        }
        if s.len() > 4096 {
            return Err("允许根过长".into());
        }
        if !s.starts_with('/') {
            return Err(format!("允许根必须是绝对路径：{s}"));
        }
        let mut norm = std::path::PathBuf::new();
        for c in std::path::Path::new(s).components() {
            use std::path::Component;
            match c {
                Component::RootDir => norm.push("/"),
                Component::CurDir => {}
                Component::Normal(x) => norm.push(x),
                Component::ParentDir => return Err(format!("允许根不能包含 ..：{s}")),
                _ => return Err(format!("允许根非法：{s}")),
            }
        }
        let norm_s = norm.to_string_lossy().to_string();
        if norm_s == "/" || norm_s.is_empty() {
            return Err("不允许把 / 设为允许根（等于全盘访问）".into());
        }
        if !caller_full_disk {
            let inside = caller_roots.iter().any(|r| {
                let rr = r.trim_end_matches('/');
                !rr.is_empty() && (norm_s == rr || norm_s.starts_with(&format!("{rr}/")))
            });
            if !inside {
                return Err(format!("不能授出自己可访问范围之外的路径：{norm_s}"));
            }
        }
        if !out.contains(&norm_s) {
            out.push(norm_s);
        }
    }
    Ok(out)
}

/// 调用方是否全盘权限（与 files.rs::resolve_impl 同口径：owner + 空 roots）。
fn caller_has_full_disk(s: &auth::Session) -> bool {
    s.role == "owner" && s.allowed_roots.is_empty()
}

/// 该角色是否具备 `user.manage`。**异步**：自定义角色的权限在库里，
/// 只查内置定义会把"自定义角色含 user.manage"误判成不含，从而阻止一次
/// 合法的自我调整（是保守方向的误伤，但仍然是误伤）。
async fn role_has_user_manage(state: &Shared, role: &str) -> bool {
    auth::permissions_for_role_resolved(state, role)
        .await
        .iter()
        .any(|p| p == perm::USER_MANAGE)
}

/// 角色是否可经 API 分配：内置可分配名单 ∪ 数据库中的自定义角色。
///
/// `owner` 刻意排除在外——owner 只能由 CLI/引导流程产生，不能经 API 再造一个：
/// 多个 owner 会让"唯一不可剥夺的管理员"这个前提悄然消失。
async fn ensure_role_assignable(state: &Shared, role: &str) -> ApiResult<()> {
    if ASSIGNABLE_ROLES.contains(&role) {
        return Ok(());
    }
    if auth::BUILTIN_ROLES.contains(&role) {
        return Err(ApiError::bad_request(
            "role",
            format!("角色 `{role}` 不可经 API 分配（owner 只能由引导流程创建）"),
        ));
    }
    let r = role.to_string();
    let exists = state
        .pool
        .with(move |conn| {
            conn.query_row("SELECT 1 FROM roles WHERE name = ?1", [r], |x| x.get::<_, i64>(0))
                .map(Some)
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })
                .map_err(|e: rusqlite::Error| PanelError::Database(e.to_string()))
        })
        .await?;
    if exists.is_none() {
        return Err(ApiError::bad_request("role", format!("角色 `{role}` 不存在")));
    }
    Ok(())
}

/// **防提权**：不能创建/调整为权限超出自己的账号。
///
/// 没有这一条，任何一个拥有 `user.manage` 的人都可以凭空造一个权限更大的角色
/// 再据为己有——整条 RBAC 就成了摆设。
async fn ensure_no_escalation(state: &Shared, role: &str, granted: &[String]) -> ApiResult<()> {
    for p in auth::permissions_for_role_resolved(state, role).await {
        if !granted.iter().any(|g| g == &p) {
            return Err(ApiError::bad_request(
                "role",
                format!("不能分配权限超出自己的账号（该角色需要 `{p}`）"),
            ));
        }
    }
    Ok(())
}

pub async fn list(State(state): State<Shared>, Auth(s): Auth) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::USER_MANAGE)?;
    let rows = state.pool.with(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, username, role, allowed_roots, disabled, created_at, last_login_at, mfa_enabled_at \
             FROM users ORDER BY id ASC")
            .map_err(|e| PanelError::Database(e.to_string()))?;
        let rows = stmt.query_map([], |r| Ok((
            r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, String>(3)?, r.get::<_, i32>(4)?, r.get::<_, i64>(5)?,
            r.get::<_, Option<i64>>(6)?, r.get::<_, Option<i64>>(7)?,
        ))).map_err(|e| PanelError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows { out.push(row.map_err(|e| PanelError::Database(e.to_string()))?); }
        Ok(out)
    }).await.map_err(ApiError::from)?;

    let users: Vec<UserOut> = rows.into_iter().map(|(id, u, role, roots, dis, c, l, mfa_at)| UserOut {
        id, username: u, role, allowed_roots: parse_roots(&roots),
        // 与 /auth/me 同口径：mfa_enabled_at 非空即已启用。此前硬编码 false，
        // 导致用户列表永远显示「未启用」、契约里的 mfa_enabled 字段形同虚设。
        mfa_enabled: mfa_at.is_some(), disabled: dis != 0, created_at: c, last_login_at: l,
    }).collect();
    Ok(ok(users))
}

pub async fn create(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<CreateReq>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    crate::auth::require(&s, perm::USER_MANAGE)?;

    // 1) 校验输入（只读）
    let username = auth::validate_username(&req.username).map_err(ApiError::from)?;
    auth::check_password_policy(&req.password).map_err(ApiError::from)?;
    // 角色必须真实存在（内置可分配名单 ∪ 自定义角色），且不得超出自己的权限
    ensure_role_assignable(&state, &req.role).await?;
    ensure_no_escalation(&state, &req.role, &s.permissions).await?;
    let role = req.role.clone();
    let roots = normalize_allowed_roots(&req.allowed_roots, caller_has_full_disk(&s), &s.allowed_roots)
        .map_err(|m| ApiError::bad_request("allowed_roots", m))?;
    let roots_json = serde_json::to_string(&roots).unwrap_or_else(|_| "[]".into());

    // 2) argon2 哈希（贵，放 blocking 池）
    let tier = state.tier;
    let pwd = req.password.clone();
    let hash = tokio::task::spawn_blocking(move || auth::hash_password(&pwd, &auth::HashParams::for_tier(tier)))
        .await
        .map_err(|e| ApiError::new(10999, StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(ApiError::from)?;

    // 3) 单写事务：INSERT（用户名唯一约束冲突 → 409）
    let now = crate::now_unix();
    let uname = username.clone();
    state.db.exec(move |conn| {
        conn.execute(
            "INSERT INTO users(username, pwd_hash, role, allowed_roots, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![uname, hash, role, roots_json, now],
        ).map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                PanelError::Conflict("username".into())
            } else {
                PanelError::Database(e.to_string())
            }
        })?;
        Ok(panel_db::WriteAck { rows_changed: 1 })
    }).await.map_err(ApiError::from)?;

    audit(&state, &s, "user.create", &username, "ok").await;
    Ok((StatusCode::CREATED, ok(json!({ "username": username }))))
}

pub async fn patch(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
    PanelJson(req): PanelJson<PatchReq>,
) -> ApiResult<StatusCode> {
    crate::auth::require(&s, perm::USER_MANAGE)?;

    // 1) 取目标用户（含 role/disabled，用于自锁与 owner 守卫）
    let target = state.pool.with(move |conn| {
        let r = conn.query_row(
            "SELECT id, role, disabled FROM users WHERE id = ?1",
            rusqlite::params![id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i32>(2)?)),
        );
        match r {
            Ok(v) => Ok(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => Err(PanelError::NotFound("user".into())),
            Err(e) => Err(PanelError::Database(e.to_string())),
        }
    }).await.map_err(ApiError::from)?;
    let (target_id, target_role, target_disabled) = target;

    // 2) owner 不可经 API 改（role/disabled）；改密也走独立端点以保持单一入口
    if target_role == "owner" {
        return Err(ApiError::forbidden("owner 账号不可经 API 修改，请在服务器终端操作"));
    }

    // 3) 自锁防护：不能禁用自己、不能把自己降到失去 user.manage
    if target_id == s.user_id {
        if req.disabled == Some(true) {
            return Err(ApiError::forbidden("不能禁用当前登录账号"));
        }
        if let Some(ref new_role) = req.role {
            if !role_has_user_manage(&state, new_role).await {
                return Err(ApiError::forbidden(
                    "不能将自身权限降至失去 user.manage（会锁死自己）",
                ));
            }
        }
    }

    // 4) 角色合法性：必须存在，且不得超出自己的权限
    if let Some(ref new_role) = req.role {
        ensure_role_assignable(&state, new_role).await?;
        ensure_no_escalation(&state, new_role, &s.permissions).await?;
    }

    // 5) 组装变更（只读计算）
    let new_role = req.role.clone().unwrap_or(target_role.clone());
    let new_roots = match req.allowed_roots.as_ref() {
        Some(v) => {
            let roots = normalize_allowed_roots(v, caller_has_full_disk(&s), &s.allowed_roots)
                .map_err(|m| ApiError::bad_request("allowed_roots", m))?;
            Some(serde_json::to_string(&roots).unwrap_or_else(|_| "[]".into()))
        }
        None => None,
    };
    let new_disabled = req.disabled.unwrap_or(target_disabled != 0);
    let new_pwd_hash = match req.password {
        Some(ref p) => {
            auth::check_password_policy(p).map_err(ApiError::from)?;
            let tier = state.tier;
            let p2 = p.clone();
            Some(tokio::task::spawn_blocking(move || auth::hash_password(&p2, &auth::HashParams::for_tier(tier)))
                .await
                .map_err(|e| ApiError::new(10999, StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                .map_err(ApiError::from)?)
        }
        None => None,
    };

    // 6) 单写事务应用
    state.db.exec(move |conn| {
        if let Some(h) = new_pwd_hash {
            conn.execute("UPDATE users SET pwd_hash = ?1 WHERE id = ?2",
                rusqlite::params![h, target_id]).map_err(|e| PanelError::Database(e.to_string()))?;
        }
        if let Some(roots) = new_roots {
            conn.execute("UPDATE users SET allowed_roots = ?1 WHERE id = ?2",
                rusqlite::params![roots, target_id]).map_err(|e| PanelError::Database(e.to_string()))?;
        }
        conn.execute("UPDATE users SET role = ?1, disabled = ?2 WHERE id = ?3",
            rusqlite::params![new_role, new_disabled as i32, target_id])
            .map_err(|e| PanelError::Database(e.to_string()))?;
        Ok(panel_db::WriteAck { rows_changed: 1 })
    }).await.map_err(ApiError::from)?;

    // 7) 变更影响「会话里快照的字段」时立即踢下线。
    //
    // ⚠ 为什么 `allowed_roots` 也必须踢：`auth.rs::get_or_restore` 只在**缓存未命中**
    // 时才从 `users` 表重建 Session，内存命中直接 `Some(s.clone())` 返回旧值。于是
    // 「改 roots」对活跃会话**完全不生效**——实测：`allowed_roots=['/home']` 时请求
    // `/` 报 50001，改成 `['/']` 后同一会话请求 `/` 仍报 50001（直到重登才好）。
    // 反向同理：用户旧会话是「全放行」态，改成 `/home` 后旧会话继续放行所有目录，
    // 观感是「授权没起作用」。
    //
    // 角色（permissions）同理——它同样是登录时快照进 Session 的（见 auth.rs:321
    // 「权限在这里快照进会话」的注释）。改角色不踢 ⇒ 新权限/旧权限都不准。
    //
    // 保守方向：宁可让用户多登一次，不可让旧权限继续放行。禁用/改密/改角色/改
    // 目录白名单，任一变更都踢。
    if new_disabled
        || req.password.is_some()
        || req.role.is_some()
        || req.allowed_roots.is_some()
    {
        state.sessions.remove_by_user(target_id);
    }

    audit(&state, &s, "user.patch", &target_id.to_string(), "ok").await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
) -> ApiResult<StatusCode> {
    crate::auth::require(&s, perm::USER_MANAGE)?;

    // 1) 取目标（含 role），用于守卫
    let target = state.pool.with(move |conn| {
        let r = conn.query_row(
            "SELECT id, role FROM users WHERE id = ?1",
            rusqlite::params![id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        );
        match r {
            Ok(v) => Ok(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => Err(PanelError::NotFound("user".into())),
            Err(e) => Err(PanelError::Database(e.to_string())),
        }
    }).await.map_err(ApiError::from)?;
    let (target_id, target_role) = target;

    // 2) 不能删自己
    if target_id == s.user_id {
        return Err(ApiError::forbidden("不能删除当前登录账号"));
    }
    // 3) owner 不可经 API 删除
    if target_role == "owner" {
        return Err(ApiError::forbidden("owner 账号不可经 API 删除"));
    }

    // 4) 删除（影响 0 行 → 已不存在）
    let ack = state.db.exec(move |conn| {
        let n = conn.execute("DELETE FROM users WHERE id = ?1", rusqlite::params![target_id])
            .map_err(|e| PanelError::Database(e.to_string()))?;
        Ok(panel_db::WriteAck { rows_changed: n })
    }).await.map_err(ApiError::from)?;
    if ack.rows_changed == 0 {
        return Err(ApiError::not_found("user"));
    }

    // 5) 立即踢下线
    state.sessions.remove_by_user(target_id);

    audit(&state, &s, "user.delete", &target_id.to_string(), "ok").await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    /// 会话快照字段变更必须踢下线。
    ///
    /// 背景：`auth.rs::get_or_restore` 只在**缓存未命中**时才从 `users` 表重建
    /// Session，内存命中直接 `Some(s.clone())` 返回旧值。于是「改 `allowed_roots`」
    /// 对活跃会话完全不生效——实测：`allowed_roots=['/home']` 时请求 `/` 报 50001，
    /// 改成 `['/']` 后**同一会话**请求 `/` 仍报 50001（直到重登才好）。
    /// 反向同理：用户旧会话是「全放行」态（roots 空或含 `/`），改成 `/home` 后旧会话
    /// 继续放行所有目录，观感是「授权没起作用」。
    ///
    /// 角色（permissions）同理——它同样是登录时快照进 Session 的（auth.rs:321 注释）。
    ///
    /// 判据指向被检查的那一份：读 `patch` handler 源码，断言 `remove_by_user`
    /// 的触发条件覆盖 `req.role` / `req.allowed_roots` / `req.password` / `new_disabled`
    /// 四个分支。改坏任一分支都会转红。
    #[test]
    fn patch_kicks_session_on_any_snapshot_field_change() {
        let src = include_str!("users.rs");
        // 定位 patch handler 里「踢下线」那段（注释以「7)」开头）
        let start = src
            .find("// 7) 变更影响「会话里快照的字段」时立即踢下线")
            .expect("找不到 patch 的踢会话段——改名/删段后请同步本守卫");
        let end = src[start..]
            .find("state.sessions.remove_by_user(target_id);")
            .expect("踢会话段里找不到 remove_by_user 调用");
        let seg = &src[start..start + end + "state.sessions.remove_by_user(target_id);".len()];

        // 四个快照字段都必须在踢会话条件里
        for field in ["new_disabled", "req.password.is_some()", "req.role.is_some()", "req.allowed_roots.is_some()"] {
            assert!(seg.contains(field), "踢会话条件必须覆盖 {field}，实际段落：\n{seg}");
        }
        // 且必须是「或」关系（任一变更即踢），不能退化成只踢其中一个
        let cond_start = seg.find("if new_disabled").expect("找不到 if 条件");
        let cond_end = seg[cond_start..].find('{').expect("if 条件没有 {");
        let cond = &seg[cond_start..cond_start + cond_end];
        for field in ["new_disabled", "req.password.is_some()", "req.role.is_some()", "req.allowed_roots.is_some()"] {
            assert!(cond.contains(field), "if 条件必须包含 {field}，实际条件：{cond}");
        }
        assert!(cond.contains("||"), "if 条件必须是 ||（任一变更即踢），实际：{cond}");

        // 负向对照：把 allowed_roots 从条件里拿掉，上面必须转红
        let bad = seg.replace("|| req.allowed_roots.is_some()", "");
        assert!(bad != seg, "负向对照未生效");
        assert!(!bad.contains("req.allowed_roots.is_some()"), "负向对照应不含 allowed_roots");
    }

    /// 授权边界：规范化（去尾斜杠/`.`）且拒绝相对路径、`..`、`/`；受限账号不能授出自己根外路径。
    #[test]
    fn allowed_roots_are_normalized_and_bounded() {
        use super::normalize_allowed_roots as norm;
        let v = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let owner_ok = norm(&v(&["/var/www/", "/srv//data", "/a/./b"]), true, &[]).unwrap();
        assert_eq!(owner_ok, vec!["/var/www", "/srv/data", "/a/b"]);
        // 重复项去重
        assert_eq!(norm(&v(&["/srv/data", "/srv/data/"]), true, &[]).unwrap(), vec!["/srv/data"]);

        for bad in ["/", "", "relative/path", "/var/../etc", "/a/\0b"] {
            let r = norm(&v(&[bad]), true, &[]);
            assert!(r.is_err(), "{bad:?} 必须被拒绝");
        }

        // 受限账号（root=/var/www）：能授出 /var/www/site，不能授出 /etc 或 /var/www 本身以外的
        let caller = v(&["/var/www"]);
        assert_eq!(norm(&v(&["/var/www/site"]), false, &caller).unwrap(), vec!["/var/www/site"]);
        assert!(norm(&v(&["/etc"]), false, &caller).is_err(), "不得授出自己根之外的目录");
        assert!(norm(&v(&["/var/www2"]), false, &caller).is_err(), "前缀相似但不同目录不得放行");
        // 非 owner 且自身 roots 为空（等于无文件权限）→ 不能授出任何根
        assert!(norm(&v(&["/var/www"]), false, &[]).is_err());
    }
}
