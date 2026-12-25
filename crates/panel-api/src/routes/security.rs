//! 安全中心（设计方案 §2.10）：基线检查、在线会话管理。
//!
//! `baseline` 为**只读**扫描，输出契约 `SecurityBaselineItem[]`（分级发现项）。
//! 一键修复（`baseline_apply`）已实装但**仅限 sshd 三项白名单**：
//! 先备份 → 写 drop-in（`00-panel-baseline.conf`）→ `sshd -t` 语法校验 →
//! `sshd -T` 复核生效值 → 不通过回滚；校验器不可用则拒绝修改（绝不把人锁在门外）。
//! 会话管理：SessionCache 以内存为快路径，同时落 `sessions` 表 **（只存 sid 哈希）**；
//! 面板重启后按哈希惰性重建，会话**不再**全员登出。

use crate::{auth::perm, error::{ok, ApiError, ApiResult}, routes::{audit, Auth, CurrentSid, Shared}};
use axum::extract::{Path as AxPath, Query, State};
use axum::{Json, http::StatusCode};
use panel_core::cap_keys;
use serde::Deserialize;
use serde_json::json;
use crate::extract::PanelJson;

/// 只读安全基线扫描。
pub async fn baseline(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SECURITY_MANAGE)?;
    let items = state.os.security().baseline().await?;
    let out: Vec<serde_json::Value> = items
        .into_iter()
        .map(|c| serde_json::json!({
            "key": c.key,
            "title": c.title,
            "ok": c.ok,
            "current": c.current,
            "expected": c.expected,
            "advice": c.advice,
            "applicable": c.applicable,
        }))
        .collect();
    Ok(ok(out))
}

/// 一键修复：**高危**（写回系统安全配置，需 root + 二次确认 + 先备份）。
/// **已实装**（仅 sshd 白名单三项，见模块文档与 provider 层 `apply_ssh_item`）：安全网
/// 全在 provider——先备份 → 写 drop-in → `sshd -t` 校验 → `sshd -T` 复核生效值
/// → 不通过回滚；校验器不可用则拒绝修改。写主配置会被 drop-in 遮蔽（假绿）。
/// 白名单外 key / sshd 缺失由 provider 以 `Validation` 拒绝（是 400 而非 501，但同样
/// 绝不半吊子写入把系统/SSH 锁死）。旧注释「未实装前诚实 501」已过时：端点早已接通。
/// 一键修复的二次确认词（写回系统配置属高危，必须手输确认）
pub const APPLY_CONFIRM_WORD: &str = "确认修复";

#[derive(Debug, Deserialize)]
pub struct BaselineApplyReq {
    /// 基线项 key；**白名单**由 provider 层判定（ssh.permit_root_login / ssh.password_auth / ssh.pubkey_auth）
    pub key: String,
    /// 二次确认词，须等于 [`APPLY_CONFIRM_WORD`]
    pub confirm_token: String,
}

/// 一键修复指定基线项（**高危写**）。
///
/// 安全网全部在 provider 层（`panel-os/linux/security.rs`）：
/// 先备份 → 写 drop-in → `sshd -t` 语法校验 → `sshd -T` 生效值复核 → 不通过立刻回滚；
/// **校验器不可用时拒绝修改**。这里只做权限、确认词与审计。
pub async fn baseline_apply(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<BaselineApplyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SECURITY_MANAGE)?;
    if !is_apply_confirm(&req.confirm_token) {
        return Err(ApiError::bad_request(
            "confirm_token",
            format!("请输入确认词「{APPLY_CONFIRM_WORD}」以继续"),
        ));
    }

    let r = state.os.security().apply(&req.key).await.map_err(ApiError::from)?;
    audit(
        &state,
        &s,
        "security.baseline.apply",
        &req.key,
        if r.changed { "changed" } else { "unchanged" },
    )
    .await;
    Ok(ok(r))
}

/// 在线会话列表（管理员视图，数据源=内存 SessionCache）。
/// **ip 刻意不采集**（会话层没有对端地址管道）——不伪造数据，前端不展示该列。
pub async fn sessions(
    State(state): State<Shared>,
    Auth(s): Auth,
    CurrentSid(cur): CurrentSid,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SECURITY_MANAGE)?;
    let now = crate::now_unix();
    let rows: Vec<serde_json::Value> = state
        .sessions
        .list()
        .into_iter()
        .map(|(sid, sess)| {
            // sid 本身就是可重放凭据，列表只下发其哈希前缀（不泄密、仍可定位）
            let id = crate::auth::sid_hash(&sid)[..16].to_string();
            json!({
                "id": id,
                "user": sess.username,
                "role": sess.role,
                "ip": Option::<String>::None,
                "created_at": sess.created_at,
                "last_seen": sess.last_seen,
                "expires_at": sess.expires_at,
                "idle_secs": (now - sess.last_seen).max(0),
                "current": id == crate::auth::sid_hash(&cur)[..16],
            })
        })
        .collect();
    let total = rows.len();
    Ok(ok(json!({ "sessions": rows, "total": total })))
}

/// 吊销指定会话。允许吊销自己的当前会话（= 自我登出，前端下个请求 401 跳登录）。
pub async fn revoke_session(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<String>,
) -> ApiResult<StatusCode> {
    crate::auth::require(&s, perm::SECURITY_MANAGE)?;
    // 列表下发的是 sid 哈希前缀，这里反查完整 sid
    let target = state.sessions.list().into_iter()
        .find(|(sid, _)| crate::auth::sid_hash(sid)[..16] == id)
        .map(|(sid, _)| sid);
    let Some(target) = target else {
        return Err(ApiError::not_found("session"));
    };
    let gone = state.sessions.remove(&target);
    if !gone {
        return Err(ApiError::not_found("session"));
    }
    audit(&state, &s, "session.revoke", &format!("{}…", &id), "ok").await;
    Ok(StatusCode::NO_CONTENT)
}

/// 一键修复的二次确认词校验（纯函数，便于单测）：须逐字等于「确认修复」
/// （trim 容忍首尾空白）。近似词/空词一律拒绝，防止误触高危 SSH 配置写回。
fn is_apply_confirm(token: &str) -> bool {
    token.trim() == APPLY_CONFIRM_WORD
}

// ─────────────── SSH 端口（P1-7） ───────────────

/// 改 SSH 端口的二次确认词。与「确认修复」分开一个词是刻意的：
/// 改端口比改加固项的后果更直接（立刻可能连不上），不该复用同一句话。
pub const SSH_PORT_CONFIRM_WORD: &str = "确认改端口";

#[derive(Debug, Deserialize)]
pub struct SshPortReq {
    /// 新端口（1-65535）
    pub port: u16,
    /// 是否同时保留旧端口。**默认 false**：白名单模型下改端口就是「删旧端口放行、
    /// 放行新端口」，旧端口默认不再监听也不再放行。需要临时回退通道时显式传 true。
    #[serde(default)]
    pub keep_old: Option<bool>,
    /// 二次确认词，须等于 [`SSH_PORT_CONFIRM_WORD`]
    pub confirm_token: String,
}

/// `keep_old` 缺省时的取值：**不保留旧端口**。
///
/// 白名单模型要求端口状态唯一：改端口就是旧端口不再监听、不再放行，新端口放行。
/// 默认保留旧端口会让「改端口」名不副实，还会在防火墙里留下旧放行。
/// 需要回退通道的用户可显式传 `keep_old=true`（前端为 opt-in 复选框）。
fn keep_old_default(v: Option<bool>) -> bool {
    v.unwrap_or(false)
}

fn is_port_confirm(token: &str) -> bool {
    token.trim() == SSH_PORT_CONFIRM_WORD
}

/// 读取 SSH 端口现状（只读，`security.manage`）。
pub async fn ssh_port(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SECURITY_MANAGE)?;
    let st = state.os.security().ssh_port().await.map_err(ApiError::from)?;
    Ok(ok(st))
}

/// 自动放行新端口的前提：防火墙能力与 systemd 服务管理都可用。
///
/// 为什么两个都要：放行规则靠 `firewall.apply`（要 `firewall.manage`），
/// 让新端口真正监听靠 `reload sshd`（要 `service.manage`）。只放行不 reload
/// = 规则写了但新端口没在听；只 reload 不放行 = 监听了但被防火墙挡住——
/// 两种半吊子都会让用户以为"改成功却连不上"。能力位缺失时退回手工
/// `next_steps`，诚实说明，绝不假装成功。
///
/// 纯函数（只吃能力映射），便于单测钉住四种组合。
pub(crate) fn auto_allow_supported(caps: &panel_core::CapabilityMap) -> bool {
    let fw = caps.get(cap_keys::FIREWALL_MANAGE).map(|c| c.supported).unwrap_or(false);
    let svc = caps.get(cap_keys::SERVICE_MANAGE).map(|c| c.supported).unwrap_or(false);
    fw && svc
}

/// 修改 SSH 端口（**高危写**：改错即失联，需 root + 二次确认）。
///
/// 安全网分两层：
/// - provider（`linux/ssh_port.rs`）：端口占用预检 → 备份 → 写 drop-in →
///   `sshd -t` 校验 → 失败回滚；
/// - 本 handler：白名单模型下改端口 = **放行新端口 + 删除旧端口放行**。
///   顺序：改前快照 → 写配置 → 放行新端口 → 删除旧放行（仅 keep_old=false）→ reload。
///   放行/删除/reload 任一步失败恢复防火墙快照；SSH 配置的写失败由 provider 自身回滚。
///   `keep_old=true` 时旧端口继续监听并保留旧放行，作为用户显式选择的临时回退通道。
///   能力位不足则退回 `next_steps` 手工指引，不制造假成功。
pub async fn ssh_port_set(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<SshPortReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SECURITY_MANAGE)?;
    if !is_port_confirm(&req.confirm_token) {
        return Err(ApiError::bad_request(
            "confirm_token",
            format!("请输入确认词「{SSH_PORT_CONFIRM_WORD}」以继续"),
        ));
    }
    let keep_old = keep_old_default(req.keep_old);

    // 快照必须在**任何变更之前**取：放在 set_ssh_port 之后，一旦快照自身失败，
    // SSH 配置已改却没有回滚点（firewall.rs 迁移流程踩过同一个坑）。
    // 防火墙未启用时不要"顺手"写 allow：nft 后端 apply 会建表，等于把防火墙
    // 意外启用并立刻默认拒绝；这种情况下只改 SSH 配置，放行留给启用时统一补。
    let auto = auto_allow_supported(&state.capabilities)
        && state.os.firewall().is_active().await.unwrap_or(false);
    let snapshot = if auto {
        Some(state.os.firewall().snapshot().await.map_err(ApiError::from)?)
    } else {
        None
    };

    // 白名单模型：改 SSH 端口 = 放行新端口 + 删除旧端口放行。
    // 检查必须在写 SSH 配置之前：拒绝时不留任何半应用状态。
    let mut old_allow_ids: Vec<String> = Vec::new();
    let old_port = state.os.security().ssh_port().await
        .map(|st| st.effective)
        .unwrap_or(22); // 读不到时保守按默认端口，宁可多删一次旧放行也不漏
    let port_will_change = old_port != req.port;
    if auto && port_will_change {
        // 改端口前先补齐面板自身 / 当前 SSH 的放行；否则迁移到默认拒绝后，
        // 面板端口不在 allow 里会当场断 Web。失败恢复快照，不留半应用状态。
        // 不保留旧端口时把旧端口从一次性 sweep 中排除，避免迁移又把它放行。
        let excluded = if keep_old { Vec::new() } else {
            vec![panel_os::PortSpec::Single(old_port)]
        };
        if let Err(e) = crate::routes::firewall::ensure_essential_allows(&state, &excluded).await {
            if let Some(snap) = snapshot.as_deref() {
                if let Err(rb) = state.os.firewall().restore_snapshot(snap).await {
                    eprintln!("[warn] 补齐要点放行失败后恢复快照也失败：{rb}");
                }
            }
            return Err(e);
        }
        // 先读现状并校验用户手写封禁，再迁移：迁移会删面板旧 deny、把链改成默认拒绝，
        // 若先迁移再校验，用户手写规则导致的 400 会让防火墙已经变了才报错。
        let existing = state.os.firewall().list_rules().await.map_err(ApiError::from)?;
        let blocking = crate::routes::firewall::blocking_denies_for_port(
            &existing, req.port, Some(&crate::routes::firewall::auto_allow_rule_id(req.port)));
        let user_owned: Vec<&panel_os::FirewallRule> = existing.iter()
            .filter(|e| blocking.contains(&e.id) && !e.panel_managed)
            .collect();
        if !user_owned.is_empty() {
            return Err(ApiError::bad_request("port", format!(
                "新端口 {} 被你手动添加的封禁规则挡住（{}），面板不会删除用户手写规则；请先处理，或换一个端口",
                req.port,
                user_owned.iter().map(|r| r.id.as_str()).collect::<Vec<_>>().join(", "),
            )));
        }
        // 只有明确不保留旧端口时才摘旧放行；保留旧端口作为回退通道时，
        // 旧 allow 必须一起保留，否则「保留」只剩 sshd 在听、外部仍连不上。
        if !keep_old {
            old_allow_ids = crate::routes::firewall::single_port_allow_ids(&existing, old_port);
            let old_id = crate::routes::firewall::auto_allow_rule_id(old_port);
            if existing.iter().any(|r| r.id == old_id) { old_allow_ids.push(old_id); }
            old_allow_ids.sort_unstable();
            old_allow_ids.dedup();
        }
        // 面板自己写的旧 deny 由 migrate_to_allowlist 统一清理，这里不再二次 delete：
        // 迁移后它们已不存在，再删会 NotFound 并把一次成功操作误报成失败。
        if let Err(e) = state.os.firewall().migrate_to_allowlist().await {
            if let Some(snap) = snapshot.as_deref() {
                let _ = state.os.firewall().restore_snapshot(snap).await;
            }
            return Err(ApiError::from(e));
        }
    }

    let mut r = state
        .os
        .security()
        .set_ssh_port(req.port, keep_old)
        .await
        .map_err(ApiError::from)?;

    let mut allowed = false;
    let mut reloaded = false;
    if auto && r.changed {
        // 放行规则与封禁迁移用同一套字段语义（panel_managed，可被用户后续删除）。
        // 所有失败路径都恢复快照，避免"SSH 改了但防火墙没放行"的半应用态。
        let rule = panel_os::FirewallRule {
            id: crate::routes::firewall::auto_allow_rule_id(req.port),
            ports: panel_os::PortSpec::Single(req.port),
            protocol: panel_os::Protocol::Tcp,
            action: panel_os::Action::Allow,
            direction: panel_os::Direction::Inbound,
            source_cidr: None,
            comment: Some(format!("panel ssh port auto-allow {}", req.port)),
            panel_managed: true,
        };
        let applied = state.os.firewall()
            .apply(panel_os::RulePlan { rules: vec![rule] })
            .await;
        if let Err(e) = applied {
            if let Some(snap) = snapshot.as_deref() {
                if let Err(rb) = state.os.firewall().restore_snapshot(snap).await {
                    eprintln!("[warn] 自动放行失败后恢复防火墙快照也失败：{rb}");
                }
            }
            return Err(ApiError::from(e));
        }
        // 新端口已放行，现在摘掉旧 SSH 端口的放行：白名单模型下这就是「禁用旧端口」。
        for id in &old_allow_ids {
            if let Err(e) = state.os.firewall().delete_rule(id).await {
                if let Some(snap) = snapshot.as_deref() {
                    if let Err(rb) = state.os.firewall().restore_snapshot(snap).await {
                        eprintln!("[warn] 删除旧 SSH 放行失败后恢复快照也失败：{rb}");
                    }
                }
                return Err(ApiError::from(e));
            }
        }
        allowed = true;

        // reload 让新端口真正监听。失败时配置已写但 sshd 仍用旧配置——
        // keep_old=true 时旧端口仍在听，用户没失联；恢复快照并如实报错。
        let unit = panel_core::unit_name("sshd")
            .map_err(|_| ApiError::bad_request("sshd", "invalid unit name"))?;
        if let Err(e) = state.os.services().reload(&unit).await {
            if let Some(snap) = snapshot.as_deref() {
                if let Err(rb) = state.os.firewall().restore_snapshot(snap).await {
                    eprintln!("[warn] reload 失败后恢复防火墙快照也失败：{rb}");
                }
            }
            return Err(ApiError::from(e));
        }
        reloaded = true;

        // 已自动放行 + 已 reload：从 next_steps 里去掉这两条手工动作。
        // "面板做了什么"是既成事实而不是待办——写进显式字段，别塞进 next_steps
        // 让前端显示成「还需：面板已…」（旧版就是这么被用户吐槽的）。
        r.next_steps.retain(|s| !s.starts_with("防火墙/安全组放行 TCP")
            && !s.starts_with("重启 SSH 服务"));
        r.auto_allowed = true;
        r.reloaded = true;
        // 无论是否保留旧端口，都要给用户一条"用新端口验一下"的动作。
        // provider 在 keep_old=true 时已经写了 ssh -p <port>，别重复堆文案。
        let probe = format!("ssh -p {}", req.port);
        let probe_cn = format!("用新端口 {} 登录", req.port);
        if !r.next_steps.iter().any(|s| s.contains(&probe) || s.contains(&probe_cn)) {
            r.next_steps.push(format!("用新端口 {} 登录确认能连上", req.port));
        }
    }

    audit(
        &state,
        &s,
        "security.ssh_port.set",
        &format!("port={} keep_old={keep_old} auto_allow={allowed} reloaded={reloaded}", req.port),
        if r.changed { "changed" } else { "unchanged" },
    )
    .await;
    Ok(ok(r))
}

// ─────────────── SSH 登录 / 爆破记录 ───────────────

/// SSH 登录与爆破记录（只读）。数据源是统一日志源的 system/journald 源，
/// 从 sshd 消息解析来源 IP / 用户 / 结果 / 风险类型，筛选在服务端完成。
///
/// 不直接读 `/var/log/auth.log`：Debian 13 默认只有 journald，文件是否存在
/// 取决于 rsyslog 装没装；统一日志源已做过探测，这里只认 trait。无 journald
/// 时如实回 `source="unavailable"` + 空列表，不伪造数据。
pub async fn ssh_logins(
    State(state): State<Shared>,
    Auth(s): Auth,
    Query(q): Query<crate::ssh_login::SshLoginFilter>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SECURITY_MANAGE)?;
    if !state.capabilities.get(cap_keys::LOGS_READ).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("logs.read"));
    }
    crate::ratelimit::check_read(&state, &s.username, "security.ssh_logins")?;

    let mut events = Vec::new();
    let mut source = "unavailable";
    if let Some(src) = state.os.logs().sources().await?
        .into_iter()
        .find(|x| x.kind == panel_os::LogSourceKind::System)
    {
        let lines = state.os.logs().read(&src, panel_os::LogQuery {
            lines: crate::ssh_login::FETCH_LINES,
            grep: Some("sshd".into()),
            level: None,
            follow: false,
            since_unix: None, until_unix: None,
        }).await?;
        source = "journald";
        for l in lines {
            if let Some(e) = crate::ssh_login::parse_line(&l.text, l.ts_unix.unwrap_or(0)) {
                events.push(e);
            }
        }
    }
    let total = events.len();
    crate::ssh_login::mark_brute_force(&mut events);
    let rows = crate::ssh_login::filter_events(events, &q);
    Ok(ok(json!({
        "rows": rows,
        "total": total,
        "source": source,
        "truncated": total >= crate::ssh_login::FETCH_LINES,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_confirm_requires_exact_word() {
        assert!(is_apply_confirm("确认修复"));
        assert!(is_apply_confirm("  确认修复  ")); // trim 容忍首尾空白
        assert!(!is_apply_confirm("确认修复X"));
        assert!(!is_apply_confirm("确认"));
        assert!(!is_apply_confirm(""));
        assert!(!is_apply_confirm("  "));
    }

    fn sess(permissions: &[&str]) -> crate::auth::Session {
        crate::auth::Session {
            user_id: 1,
            username: "tester".into(),
            role: "admin".into(),
            permissions: permissions.iter().map(|s| s.to_string()).collect(),
            allowed_roots: vec![],
            ip: "unknown".into(),
            created_at: 0,
            last_seen: 0,
            expires_at: 0,
        }
    }

    /// RBAC：基线扫描/修复/会话管理端点都要求 SECURITY_MANAGE。
    #[test]
    fn baseline_requires_security_manage() {
        assert!(crate::auth::require(&sess(&[perm::SECURITY_MANAGE]), perm::SECURITY_MANAGE).is_ok());
        assert!(crate::auth::require(&sess(&[]), perm::SECURITY_MANAGE).is_err());
        // 有别的 manage 权限但缺本权限 → 仍拒（防越权）
        assert!(crate::auth::require(&sess(&[perm::CONTAINER_MANAGE]), perm::SECURITY_MANAGE).is_err());
    }

    #[test]
    fn sessions_requires_security_manage() {
        assert!(crate::auth::require(&sess(&[perm::SECURITY_MANAGE]), perm::SECURITY_MANAGE).is_ok());
        assert!(crate::auth::require(&sess(&[]), perm::SECURITY_MANAGE).is_err());
    }

    /// 改端口的确认词必须与一键修复**不同**：两件事后果不同，
    /// 复用同一个词会让"手熟"变成风险。
    #[test]
    fn ssh_port_confirm_word_is_distinct_and_exact() {
        assert_ne!(SSH_PORT_CONFIRM_WORD, APPLY_CONFIRM_WORD);
        assert!(is_port_confirm("确认改端口"));
        assert!(is_port_confirm("  确认改端口  "));
        // 近似词一律拒绝
        assert!(!is_port_confirm("确认改端口X"));
        assert!(!is_port_confirm("确认端口"));
        assert!(!is_port_confirm(""));
        // **交叉**：拿一键修复的词去改端口必须被拒（否则两个词的区分形同虚设）
        assert!(!is_port_confirm(APPLY_CONFIRM_WORD));
        assert!(!is_apply_confirm(SSH_PORT_CONFIRM_WORD));
    }

    /// `keep_old` 缺省必须不保留旧端口：白名单模型下改端口 = 只留新端口。
    /// 需要回退通道必须由用户显式勾选，不能默认多开一个监听。
    #[test]
    fn keep_old_defaults_to_false() {
        assert!(!keep_old_default(None), "缺省不得保留旧端口");
        assert!(keep_old_default(Some(true)));
        assert!(!keep_old_default(Some(false)));
    }

    /// 接线守卫：`/api/v1/security/ssh-port` 必须 GET+PUT 同时挂，
    /// 且必须走 `security.manage` 权限。路由被改写（比如只留 GET、
    /// 或错挂到只读权限）时这里变红——源码断言指向 routes.rs 真实文本。
    #[test]
    fn ssh_port_route_is_wired_as_get_plus_put() {
        let src = panel_testutil::production_source(include_str!("../routes.rs"));
        let line: Vec<&str> = src
            .lines()
            .filter(|l| l.contains("/api/v1/security/ssh-port"))
            .collect();
        assert_eq!(line.len(), 1, "ssh-port 路由必须恰好挂一次，实际 {} 次", line.len());
        let l = line[0];
        assert!(l.contains("get(security::ssh_port)"), "必须挂 GET：{l}");
        assert!(l.contains("put(security::ssh_port_set)"), "必须挂 PUT：{l}");
    }

    /// 自动放行的能力位判据：firewall.manage 与 service.manage 缺一不可。
    /// 只放行不 reload（或反过来）都是"改成功却连不上"的半吊子，宁可退回手工指引。
    #[test]
    fn auto_allow_needs_both_firewall_and_service_capabilities() {
        use panel_core::{Capability, CapabilityMap, cap_keys};
        let mut caps = CapabilityMap::new();
        assert!(!auto_allow_supported(&caps), "能力位为空不得自动放行");

        caps.insert(cap_keys::FIREWALL_MANAGE.into(), Capability::yes("nft"));
        assert!(!auto_allow_supported(&caps), "缺 service.manage：新端口不会监听");

        caps.insert(cap_keys::SERVICE_MANAGE.into(), Capability::no("binary_missing"));
        assert!(!auto_allow_supported(&caps), "service.manage 明确不支持时不得自动放行");

        caps.insert(cap_keys::SERVICE_MANAGE.into(), Capability::yes("systemd"));
        assert!(auto_allow_supported(&caps), "两者都支持时才能自动放行 + reload");

        // firewall 不支持、service 支持同样不行
        caps.insert(cap_keys::FIREWALL_MANAGE.into(), Capability::no("unsupported_os"));
        assert!(!auto_allow_supported(&caps), "缺 firewall.manage：新端口被挡住");
    }

    /// 自动放行规则的 id 必须按端口确定性生成：重复改同一端口时 provider 幂等
    /// 认出"已存在"，不会每次插一条新规则（F-20 追加语义的硬约束）。
    #[test]
    fn auto_allow_rule_id_is_port_deterministic() {
        let a = crate::routes::firewall::auto_allow_rule_id(22222);
        let b = crate::routes::firewall::auto_allow_rule_id(22222);
        assert_eq!(a, b, "同一端口必须得到同一 id，否则重复改端口会堆积规则");
        assert_ne!(a, crate::routes::firewall::auto_allow_rule_id(2222), "不同端口 id 不得撞车");
    }

    /// 接线守卫：改端口写成功后必须真的"放行 + reload + 失败恢复快照"。
    /// 下面的行为测试走 mock 成功路径，但放行/reload **失败分支** mock 造不出来；
    /// 只有源码断言挡得住"为了省事把放行删掉"这种退化——否则用户又得手工放行新端口。
    #[test]
    fn ssh_port_set_auto_allows_and_rolls_back() {
        let src = panel_testutil::production_source(include_str!("security.rs"));
        let start = src.find("pub async fn ssh_port_set").expect("ssh_port_set 必须定义");
        let rest = &src[start..];
        let end = rest[1..].find("pub async fn ").map(|i| i + 1).unwrap_or(rest.len());
        let body = &rest[..end];

        for (needle, why) in [
            ("auto_allow_supported(&state.capabilities)", "必须按能力位决定是否自动放行"),
            (".firewall().snapshot()", "任何变更之前必须取防火墙快照"),
            ("blocking_denies_for_port(", "自动放行前必须查用户手写封禁是否挡住新端口"),
            ("!e.panel_managed", "用户手写的封禁不能擅自删，必须拒绝并提示"),
            ("single_port_allow_ids(&existing, old_port)",
             "白名单模型必须摘掉旧 SSH 端口的放行，否则旧端口仍可达"),
            (".firewall().delete_rule(id)", "旧端口放行/迁移残留 deny 必须清掉"),
            (".firewall()\n            .apply(", "必须真的下发放行规则"),
            (".services().reload(&unit)", "必须 reload 让新端口真正监听"),
            (".restore_snapshot(snap)", "放行/reload 失败必须恢复快照"),
            ("r.next_steps.retain(", "自动完成后必须移除手工放行/重启提示"),
            ("r.auto_allowed = true", "自动放行成功必须回显式字段，不能塞进 next_steps 骗成待办"),
            ("r.reloaded = true", "重载成功必须回显式字段"),
        ] {
            assert!(body.contains(needle), "ssh_port_set 缺 {needle}：{why}");
        }
        assert!(
            !body.contains("面板已自动放行"),
            "既成事实不能写进 next_steps——前端会显示成「还需：面板已…」"
        );
        // 快照必须在 set_ssh_port（写配置）之前，否则写失败时快照为空、无从回滚
        let at_snap = body.find(".firewall().snapshot()").expect("快照必须存在");
        let at_write = body.find(".set_ssh_port(req.port, keep_old)").expect("写配置必须存在");
        assert!(at_snap < at_write, "快照必须在改 SSH 配置之前");
    }

    /// 能力位齐备时走自动放行 + reload：显式字段必须为 true，
    /// 且 next_steps 里不能再混进「手工放行防火墙」的待办。
    #[tokio::test]
    async fn ssh_port_set_reports_auto_allow_and_reload_with_capabilities() {
        use panel_core::{Capability, cap_keys};
        let mut st = crate::test_support::mock_app_state();
        st.capabilities.insert(cap_keys::FIREWALL_MANAGE.into(), Capability::yes("mock"));
        st.capabilities.insert(cap_keys::SERVICE_MANAGE.into(), Capability::yes("mock"));
        let state = std::sync::Arc::new(st);
        let resp = ssh_port_set(
            State(state),
            Auth(sess(&[perm::SECURITY_MANAGE])),
            PanelJson(SshPortReq {
                port: 22222,
                keep_old: Some(true),
                confirm_token: SSH_PORT_CONFIRM_WORD.into(),
            }),
        ).await.expect("mock 下改端口必须成功");
        let data = &resp.0["data"];
        assert_eq!(data["auto_allowed"], true, "能力齐备必须回报已自动放行");
        assert_eq!(data["reloaded"], true, "能力齐备必须回报已 reload");
        let steps = data["next_steps"].as_array().expect("next_steps 必须是数组");
        assert!(
            steps.iter().all(|s| !s.as_str().unwrap_or("").starts_with("防火墙/安全组放行 TCP")),
            "自动放行成功后不能再让用户手工放行：{steps:?}"
        );
        assert!(
            steps.iter().any(|s| s.as_str().unwrap_or("").contains("22222")),
            "仍须给出用新端口验证的动作：{steps:?}"
        );
    }

    /// 白名单模型行为测试：改 SSH 端口 = 放行新端口 + 删除旧端口放行，
    /// 不写任何新的 deny/reject 规则。
    #[tokio::test]
    async fn ssh_switch_removes_old_allow_and_adds_new_one() {
        use panel_core::{Capability, cap_keys};
        use panel_os::{Action, FirewallRule, PortSpec, Direction};
        let old_allow = FirewallRule {
            id: crate::routes::firewall::auto_allow_rule_id(22),
            ports: PortSpec::Single(22), protocol: panel_os::Protocol::Tcp,
            action: Action::Allow, direction: Direction::Inbound, source_cidr: None,
            comment: Some("panel ssh port auto-allow 22".into()), panel_managed: true,
        };
        let mut st = crate::test_support::mock_app_state_with_firewall_rules(vec![old_allow]);
        st.capabilities.insert(cap_keys::FIREWALL_MANAGE.into(), Capability::yes("mock"));
        st.capabilities.insert(cap_keys::SERVICE_MANAGE.into(), Capability::yes("mock"));
        let state = std::sync::Arc::new(st);
        let resp = ssh_port_set(
            State(state.clone()),
            Auth(sess(&[perm::SECURITY_MANAGE])),
            PanelJson(SshPortReq {
                port: 22222, keep_old: Some(false),
                confirm_token: SSH_PORT_CONFIRM_WORD.into(),
            }),
        ).await.expect("mock 下改端口必须成功");

        assert_eq!(resp.0["data"]["auto_allowed"], true, "能力齐备应自动放行");
        let rules = state.os.firewall().list_rules().await.expect("list rules");
        assert!(!rules.iter().any(|r| r.id == crate::routes::firewall::auto_allow_rule_id(22)),
                "旧 SSH 端口的放行必须摘掉，白名单模型下未放行即禁用");
        assert!(rules.iter().any(|r| r.id == crate::routes::firewall::auto_allow_rule_id(22222)
                && r.action == Action::Allow),
                "新端口的 allow 规则必须存在");
        assert!(!rules.iter().any(|r| matches!(r.action, Action::Deny | Action::Reject)),
                "白名单模型不得写任何 deny/reject 规则");
    }

    /// 显式勾选保留旧端口时，旧端口的放行必须一起保留：否则 sshd 还在听、
    /// 防火墙却已把旧端口挡掉，「回退通道」名存实亡。
    #[tokio::test]
    async fn ssh_switch_keeps_old_allow_only_when_explicitly_requested() {
        use panel_core::{Capability, cap_keys};
        use panel_os::{Action, FirewallRule, PortSpec, Direction};
        let old_allow = FirewallRule {
            id: crate::routes::firewall::auto_allow_rule_id(22),
            ports: PortSpec::Single(22), protocol: panel_os::Protocol::Tcp,
            action: Action::Allow, direction: Direction::Inbound, source_cidr: None,
            comment: Some("panel ssh port auto-allow 22".into()), panel_managed: true,
        };
        let mut st = crate::test_support::mock_app_state_with_firewall_rules(vec![old_allow]);
        st.capabilities.insert(cap_keys::FIREWALL_MANAGE.into(), Capability::yes("mock"));
        st.capabilities.insert(cap_keys::SERVICE_MANAGE.into(), Capability::yes("mock"));
        let state = std::sync::Arc::new(st);
        let _ = ssh_port_set(
            State(state.clone()),
            Auth(sess(&[perm::SECURITY_MANAGE])),
            PanelJson(SshPortReq {
                port: 22222, keep_old: Some(true),
                confirm_token: SSH_PORT_CONFIRM_WORD.into(),
            }),
        ).await.expect("mock 下改端口必须成功");

        let rules = state.os.firewall().list_rules().await.expect("list rules");
        assert!(rules.iter().any(|r| r.id == crate::routes::firewall::auto_allow_rule_id(22)
                && r.action == Action::Allow),
                "显式保留旧端口时，旧端口放行不能删");
        assert!(rules.iter().any(|r| r.id == crate::routes::firewall::auto_allow_rule_id(22222)),
                "新端口仍必须放行");
    }

    /// 用户手写的封禁不能擅自删：迁到被用户规则挡住的端口必须明确拒绝。
    #[tokio::test]
    async fn ssh_switch_refuses_when_user_manual_deny_blocks_new_port() {
        use panel_core::{Capability, cap_keys};
        use panel_os::{Action, FirewallRule, PortSpec, Direction};
        let user_deny = FirewallRule {
            id: "userdeny".into(), ports: PortSpec::Single(22222), protocol: panel_os::Protocol::Tcp,
            action: Action::Deny, direction: Direction::Inbound, source_cidr: None,
            comment: Some("my own rule".into()), panel_managed: false,
        };
        let mut st = crate::test_support::mock_app_state_with_firewall_rules(vec![user_deny]);
        st.capabilities.insert(cap_keys::FIREWALL_MANAGE.into(), Capability::yes("mock"));
        st.capabilities.insert(cap_keys::SERVICE_MANAGE.into(), Capability::yes("mock"));
        let state = std::sync::Arc::new(st);
        let resp = ssh_port_set(
            State(state.clone()),
            Auth(sess(&[perm::SECURITY_MANAGE])),
            PanelJson(SshPortReq {
                port: 22222, keep_old: Some(true),
                confirm_token: SSH_PORT_CONFIRM_WORD.into(),
            }),
        ).await.expect_err("用户手写封禁挡住新端口必须拒绝，不能擅自删");
        let msg = format!("{resp:?}");
        assert!(msg.contains("手动添加") || msg.contains("userdeny"),
                "拒绝信息必须点明是用户手写的封禁：{msg}");
    }

    /// 能力不足时必须诚实回 false，并把手工放行/重启留在待办里——
    /// 绝不能"字段说自动做了、实际没做"。
    #[tokio::test]
    async fn ssh_port_set_keeps_manual_steps_without_capabilities() {
        use panel_core::{Capability, cap_keys};
        let mut st = crate::test_support::mock_app_state();
        st.capabilities.insert(cap_keys::FIREWALL_MANAGE.into(), Capability::no("test_forced"));
        st.capabilities.insert(cap_keys::SERVICE_MANAGE.into(), Capability::no("test_forced"));
        let state = std::sync::Arc::new(st);
        let resp = ssh_port_set(
            State(state),
            Auth(sess(&[perm::SECURITY_MANAGE])),
            PanelJson(SshPortReq {
                port: 22222,
                keep_old: Some(true),
                confirm_token: SSH_PORT_CONFIRM_WORD.into(),
            }),
        ).await.expect("mock 下改端口必须成功");
        let data = &resp.0["data"];
        assert_eq!(data["auto_allowed"], false, "能力不足不得假报自动放行");
        assert_eq!(data["reloaded"], false, "能力不足不得假报已 reload");
        let steps = data["next_steps"].as_array().expect("next_steps 必须是数组");
        let all = format!("{steps:?}");
        assert!(all.contains("22222"), "必须明确告诉用户放行哪个端口：{all}");
        assert!(all.contains("重启") || all.contains("生效"), "没 reload 就必须说明需要重启：{all}");
    }

    /// 写端点必须要求 SECURITY_MANAGE（越权改 SSH 端口 = 直接把机主锁在门外）。
    #[test]
    fn ssh_port_set_requires_security_manage() {
        let src = panel_testutil::production_source(include_str!("security.rs"));
        let start = src.find("pub async fn ssh_port_set").expect("ssh_port_set 必须定义");
        // 只取该函数体到下一个函数定义的区间，避免扫到别的函数的 require
        let rest = &src[start..];
        let end = rest[1..].find("pub async fn ").map(|i| i + 1).unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("perm::SECURITY_MANAGE"),
            "ssh_port_set 必须校验 SECURITY_MANAGE 权限"
        );
        // 确认词校验也必须在（只靠前端拦 = 可绕过 API）
        assert!(body.contains("is_port_confirm"), "ssh_port_set 必须校验确认词");
    }

    /// 接线守卫：端点必须真挂 GET；实现必须做权限 + 只读限流 + 统一日志源，
    /// 且不得在业务层直接拼 journalctl 命令（分层门禁的同类坑）。
    #[test]
    fn ssh_logins_route_is_wired_with_guards() {
        let routes = panel_testutil::production_source(include_str!("../routes.rs"));
        let line: Vec<&str> = routes.lines()
            .filter(|l| l.contains("/api/v1/security/ssh-logins"))
            .collect();
        assert_eq!(line.len(), 1, "ssh-logins 路由必须恰好挂一次");
        assert!(line[0].contains("get(security::ssh_logins)"), "必须挂 GET");

        let src = panel_testutil::production_source(include_str!("security.rs"));
        let start = src.find("pub async fn ssh_logins").expect("ssh_logins 必须定义");
        let body = &src[start..];
        assert!(body.contains("perm::SECURITY_MANAGE"), "必须校验 security.manage");
        assert!(body.contains("check_read("), "journald 是重活，必须走只读限流");
        assert!(body.contains("LogSourceKind::System"), "必须走统一日志源的 system 源");
        assert!(!body.contains("Journalctl"), "业务层不得直接拼 journalctl 命令");
    }
}
