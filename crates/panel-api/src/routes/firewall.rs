//! 防火墙（设计方案 §2.7）。
//!
//! # 最高风险模块，三条硬约束
//!
//! 1. **改规则前必须先快照**：`apply` 之前无条件 `snapshot()`。
//!    误封 SSH 端口是自建面板最经典的"把自己锁在门外"事故。
//! 2. **只管理自己写的规则**：幂等比对只认带 `panel-managed` 标记的规则，
//!    `delete_rule` 拒绝删用户自建规则；provider 的 `apply` 一律追加（F-20）。
//!    同端口旧 allow 的清理由 API 编排层在 `apply` 前显式完成，面板绝不碰用户手动加的规则。
//! 3. **SSH 端口保护**：只拦会阻断**当前生效端口**的规则。过渡期旧端口（如迁到
//!    22222 后的 22）已不再承载 SSH，封它属于正常收尾，不该再要求"再开一个新端口"；
//!    封当前生效端口则**必须**提供 `new_ssh_port`，走"先迁移后封禁"原子流程：
//!    先把 SSH 迁到新端口并 reload，再放行新端口、应用封禁；任一步失败全程回滚。
//!    不存在"确认风险就能盲封"的逃生阀——那等于允许把自己永久锁在门外。
//! 4. **白名单模型**：端口只有「显式放行」与「未放行（即禁用）」两种状态。
//!    provider 只写 allow（nft 链 policy drop、ufw default deny incoming），
//!    禁用某端口 = 删除覆盖它的面板 allow；删除 allow 也等同禁用，不补写任何 deny。
//!    旧版的 deny/reject 规则由 `migrate_to_allowlist()` 一次性清理。

use crate::{
    auth::perm,
    error::{ok, ApiError, ApiResult},
    routes::{audit, Auth, Shared},
};
use axum::{extract::{Path as AxPath, Query, State}, Json};
use panel_core::{cap_keys, unit_name};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use crate::extract::PanelJson;

/// 读不到 SSH 配置时的兜底保护端口（SSH 传统默认端口）。
///
/// ⚠ 它**不是**“SSH 端口”本身：P1-7 支持改端口，真实受保护端口必须由
/// [`protected_ports`] 现读 `security().ssh_port()`。写死 22 会让用户把 SSH
/// 改到 2222 后封 2222 畅通无阻——正是“保护看着有、实际盯错对象”的锁死风险。
const FALLBACK_SSH_PORT: u16 = 22;

/// 一次性现读 SSH 端口，返回 `(展示用受保护端口集, 当前生效端口)`。
///
/// 两个值的用途**不能混**：
/// - `protected` 含 22 兜底 + 生效端口 + 过渡期配置端口，只用于 GET 列表展示；
/// - `effective` 才是失联判据：只有封住当前生效端口才要求迁移。过渡期旧端口
///   （如已迁到 22222 后的 22）仍在 `protected` 里展示，但不再是"必须迁移"的理由。
///
/// 读取失败时两者都保守退回 22 并打 warn——绝不因为读不到就取消保护。
async fn ssh_port_view(state: &Shared) -> (Vec<u16>, u16) {
    let mut protected = vec![FALLBACK_SSH_PORT];
    let mut effective = FALLBACK_SSH_PORT;
    match state.os.security().ssh_port().await {
        Ok(st) => {
            effective = st.effective;
            protected.push(effective);
            protected.extend(st.configured);
        }
        Err(e) => eprintln!("[warn] firewall: 读取 SSH 端口失败，按 {FALLBACK_SSH_PORT} 兜底保护：{e}"),
    }
    protected.sort_unstable();
    protected.dedup();
    (protected, effective)
}

#[derive(Debug, Serialize)]
pub struct RuleDto {
    pub id: String,
    pub ports: String,
    pub protocol: &'static str,
    pub action: &'static str,
    pub direction: &'static str,
    pub source: Option<String>,
    pub comment: Option<String>,
    /// 是否由面板创建（面板只删除自己创建的）
    pub panel_managed: bool,
}

pub async fn list(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::FIREWALL_VIEW)?;
    if !state.capabilities.get(cap_keys::FIREWALL_MANAGE).map(|c| c.supported).unwrap_or(false) {
        // 明确 501 而非空列表：让用户知道"没装防火墙"而不是"没规则"
        return Err(ApiError::unsupported("firewall.manage"));
    }
    let rules = state.os.firewall().list_rules().await?;
    let active = state.os.firewall().is_active().await?;
    // 只读观察值：默认策略 + 本机监听端口。读不到整个规则列表仍要可用，
    // 但必须留痕——静默吞成"未启用"会让用户误判端口状态。
    let inbound = match state.os.firewall().inbound_state().await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[warn] firewall list: 读取入站状态失败: {e}");
            Default::default()
        }
    };

    let dtos: Vec<RuleDto> = rules.into_iter().map(|r| RuleDto {
        // 用规则自身的标记位，而不是回看 comment 前缀：`to_rule` 已把标记剥成纯用户备注
        // （不剥的话回滚重放会层层嵌套），再拿 comment 判断会让所有面板规则变成 false，
        // 前端因此不再给它们显示删除入口。
        panel_managed: r.panel_managed,
        id: r.id,
        ports: render_ports(&r.ports),
        protocol: match r.protocol { panel_os::Protocol::Tcp => "tcp",
                                     panel_os::Protocol::Udp => "udp",
                                     panel_os::Protocol::Icmp => "icmp",
                                     panel_os::Protocol::Any => "any" },
        action: match r.action { panel_os::Action::Allow => "allow",
                                 panel_os::Action::Deny => "deny",
                                 panel_os::Action::Reject => "reject" },
        direction: match r.direction { panel_os::Direction::Inbound => "in",
                                       _ => "out" },
        source: r.source_cidr,
        // 面板规则的 comment 里存着内部标记与 id，展示前洗成用户备注（F-20）。
        comment: panel_os::user_comment(r.comment.as_deref()),
    }).collect();

    let (protected, effective_ssh_port) = ssh_port_view(&state).await;
    Ok(ok(serde_json::json!({
        "backend": backend_name(state.os.firewall().backend()),
        "active": active,
        "rules": dtos,
        // 只读展示用：生效端口 + 过渡期旧端口。前端不再拿它判"必须迁移"，
        // 封旧端口属于正常收尾；安全边界由后端 apply 按 effective 判定。
        "protected_ports": protected,
        // 前端据此在提交前拦"封禁当前生效 SSH 端口"；安全边界仍在后端 apply。
        "effective_ssh_port": effective_ssh_port,
        // 只读观察值（不是可编辑规则）：accept = 下方未列出的端口默认可访问。
        "default_policy": inbound.default_policy,
        "listening_ports": inbound.listening_ports,
    })))
}

/// 面板写入规则的标记。**识别"哪些是我写的"全靠它**。
pub const PANEL_MARK: &str = "panel-managed";

fn backend_name(b: panel_core::FirewallBackend) -> &'static str {
    match b {
        panel_core::FirewallBackend::Nftables => "nftables",
        panel_core::FirewallBackend::Iptables => "iptables",
        panel_core::FirewallBackend::Ufw => "ufw",
        panel_core::FirewallBackend::Firewalld => "firewalld",
        panel_core::FirewallBackend::None => "none",
    }
}

fn render_ports(p: &panel_os::PortSpec) -> String {
    match p {
        panel_os::PortSpec::Single(x) => x.to_string(),
        panel_os::PortSpec::Range(a, b) => format!("{a}-{b}"),
        panel_os::PortSpec::List(v) => v.iter().map(render_ports).collect::<Vec<_>>().join(","),
        panel_os::PortSpec::All => "all".into(),
    }
}

/// 解析 "80,443,8000-8100"。**只接受结构化输出**，不把原始串传给命令。
pub fn parse_ports(s: &str) -> Option<panel_os::PortSpec> {
    let s = s.trim();
    if s == "all" || s == "*" { return Some(panel_os::PortSpec::All); }
    // 收集所有规格（单端口 + 区间），不再遇到区间就提前 return，避免同组单端口被静默丢弃。
    let mut parts: Vec<panel_os::PortSpec> = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() { continue; }
        if let Some((a, b)) = part.split_once('-') {
            let a: u16 = a.trim().parse().ok()?;
            let b: u16 = b.trim().parse().ok()?;
            if a > b { return None; }
            // 单端口区间归一化为 Single；否则保留 Range
            if a == b { parts.push(panel_os::PortSpec::Single(a)); } else { parts.push(panel_os::PortSpec::Range(a, b)); }
        } else {
            parts.push(panel_os::PortSpec::Single(part.parse::<u16>().ok()?));
        }
    }
    if parts.is_empty() { None }
    else if parts.len() == 1 {
        // `len() == 1` 保证取单值必有；`into_iter().next()` 比 `pop().unwrap()` 更直白
        parts.into_iter().next()
    }
    else { Some(panel_os::PortSpec::List(parts)) }
}

// ─────────────── 应用规则 ───────────────

#[derive(Debug, Deserialize)]
pub struct ApplyReq {
    pub rules: Vec<RuleInput>,
    /// 显式承担失联风险。兼容旧客户端保留字段，但**不再作为封禁 SSH 的逃生阀**：
    /// 现在封禁 SSH 端口必须给出 `new_ssh_port` 走"先迁移后封禁"（见 apply）。
    pub allow_lockout_risk: Option<bool>,
    /// 新 SSH 端口：封禁规则命中当前 SSH 端口时**必填**。面板会先把 SSH 迁到
    /// 这个端口、reload 生效并自动放行，然后才应用封禁规则。
    pub new_ssh_port: Option<u16>,
}

#[derive(Debug, Deserialize)]
pub struct RuleInput {
    pub ports: String,
    pub protocol: Option<String>,
    pub action: Option<String>,
    pub source: Option<String>,
    pub comment: Option<String>,
}

/// 一次防火墙写入失败后的统一回滚：先还原规则快照，再把 SSH 配置收回旧端口。
///
/// 抽成一个函数是为了让「删旧 allow 失败」与「apply 失败」两条路径**都**走同一套
/// 回滚；以前只有后者有回滚，新增编排时很容易漏掉前者，留下半删状态还对用户说失败。
async fn rollback_firewall_change(
    state: &Shared, snapshot: &[u8], ssh_migration: Option<(u16, u16)>,
) {
    if let Err(e) = state.os.firewall().restore_snapshot(snapshot).await {
        eprintln!("[warn] firewall 回滚快照失败（规则可能处于半应用状态）: {e}");
    }
    if let Some((_, old_port)) = ssh_migration {
        let _ = state.os.security().set_ssh_port(old_port, false).await;
        if let Ok(unit) = unit_name("sshd") { let _ = state.os.services().reload(&unit).await; }
    }
}

pub async fn apply(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<ApplyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::FIREWALL_MANAGE)?;
    crate::ratelimit::check_heavy(&state, &s.username, "firewall.apply")?;
    if !state.capabilities.get(cap_keys::FIREWALL_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("firewall.manage"));
    }
    // 生效端口必须现读。写死 22 会在用户把 SSH 改到 2222 后失效，任由 deny 锁死（P0）。
    // 注意只取 effective：过渡期旧端口虽仍在监听展示列表里，但已不是 SSH 当前入口，
    // 封它不该再逼用户"再开一个新端口"。
    let (_, effective_ssh_port) = ssh_port_view(&state).await;

    // 快照必须在任何变更之前取：若放在 SSH 迁移之后，snapshot() 自身失败会直接
    // 返回错误，而 SSH 配置与监听已经改过 —— 用户看到失败提示，机器却处于半迁移态。
    let snapshot = state.os.firewall().snapshot().await?;

    // 白名单模型：deny/reject/block 是「禁用端口」语义，只删除对应 allow，
    // 绝不写新的封禁规则。真正下发给 provider 的只有 allow。
    let mut allow_rules: Vec<panel_os::FirewallRule> = Vec::new();
    let mut block_specs: Vec<panel_os::FirewallRule> = Vec::new();
    let mut blocks_ssh = false;
    for r in &req.rules {
        let ports = parse_ports(&r.ports)
            .ok_or_else(|| ApiError::bad_request("ports", format!("invalid port spec: {}", r.ports)))?;
        if let Some(src) = &r.source {
            parse_cidr(src).ok_or_else(|| ApiError::bad_request("source", "invalid CIDR"))?;
        }
        let action = match r.action.as_deref().unwrap_or("allow") {
            "allow" => panel_os::Action::Allow,
            "deny" | "reject" | "block" => panel_os::Action::Deny,
            other => return Err(ApiError::bad_request("action", format!("unknown: {other}"))),
        };
        let rule = panel_os::FirewallRule {
            id: gen_rule_id(),
            ports,
            protocol: match r.protocol.as_deref().unwrap_or("tcp") {
                "udp" => panel_os::Protocol::Udp,
                "icmp" => panel_os::Protocol::Icmp,
                "any" => panel_os::Protocol::Any,
                _ => panel_os::Protocol::Tcp,
            },
            action,
            direction: panel_os::Direction::Inbound,
            source_cidr: r.source.clone(),
            comment: r.comment.clone(),
            panel_managed: true,
        };
        if action == panel_os::Action::Allow {
            allow_rules.push(rule);
        } else {
            if locks_out_ssh(&rule.ports, &[effective_ssh_port]) { blocks_ssh = true; }
            block_specs.push(rule);
        }
    }

    // 纯参数校验必须全部早于「防火墙未启用」与任何状态变更：
    // 否则 E2E/客户端会先收到 firewall 错误，看不到真正该改的字段（如 new_ssh_port）。
    let new_ssh_port = if blocks_ssh {
        let p = req.new_ssh_port.ok_or_else(|| ApiError::bad_request(
            "new_ssh_port",
            "该规则会禁用当前 SSH 端口，必须同时提供一个新的 SSH 端口用于迁移，避免失联",
        ))?;
        new_port_is_safe(p, &block_specs)
            .map_err(|reason| ApiError::bad_request("new_ssh_port", reason))?;
        Some(p)
    } else {
        None
    };

    // 未启用时不允许写规则：nft 后端 apply 会建表，等于把防火墙**悄悄启用**，
    // 下一次刷新就可能因为默认拒绝而断 Web。启用是独立动作（走 set_active）。
    if !state.os.firewall().is_active().await.map_err(ApiError::from)? {
        return Err(ApiError::bad_request(
            "firewall",
            "防火墙未启用：请先启用防火墙，再添加放行规则",
        ));
    }

    // 先补齐「面板自身 / SSH / 旧 nft accept 的监听端口」放行。
    // 迁移会把链改成默认拒绝；若面板端口不在 allow 里，用户下一次刷新就再也进不来。
    // 本批要禁用的端口必须排除，不能借迁移的 sweep 重新放行。
    let blocked_specs: Vec<panel_os::PortSpec> = block_specs.iter().map(|r| r.ports.clone()).collect();
    if let Err(e) = ensure_essential_allows(&state, &blocked_specs).await {
        let _ = state.os.firewall().restore_snapshot(&snapshot).await;
        return Err(e);
    }

    // 先读现状并完成校验，再迁移：migrate 会删面板旧 deny、把链改成默认拒绝，
    // 若先迁移再校验，用户手写封禁导致的 409 会让防火墙已经变了才报错。
    let existing_before = state.os.firewall().list_rules().await?;

    // 新增 allow 若被用户手写封禁完全覆盖，仍是假控制；面板自己写的旧 deny
    // 直接纳入删除列表，不再拿它当"不能放行"的理由。
    let mut allow_ids_to_remove: Vec<String> = Vec::new();
    for wanted in &allow_rules {
        for blocker in existing_before.iter().filter(|e| allow_fully_blocked(e, wanted)) {
            if blocker.panel_managed {
                allow_ids_to_remove.push(blocker.id.clone());
            } else {
                return Err(ApiError::conflict(format!(
                    "端口 {} 被你手动添加的封禁规则挡住，面板不会删除用户手写规则；请先自行处理后再放行",
                    render_ports(&wanted.ports),
                )));
            }
        }
    }

    // 同一批里 deny 覆盖 allow 时以禁用为准：先把这些 allow 从下发列表摘掉，
    // 否则下面删完旧 allow、apply 又把同端口放行写回去，等于禁用没生效。
    allow_rules.retain(|a| !block_specs.iter().any(|b| allow_fully_blocked(b, a)));

    // 禁用 = 删除被该规格完全覆盖的面板 allow；未放行即默认拒绝，不写任何新规则。
    for blocked in &block_specs {
        for e in &existing_before {
            if e.panel_managed
                && e.action == panel_os::Action::Allow
                && allow_fully_blocked(blocked, e)
            {
                allow_ids_to_remove.push(e.id.clone());
            }
        }
    }
    allow_ids_to_remove.sort_unstable();
    allow_ids_to_remove.dedup();

    // 存量迁移：去掉面板旧 deny，链策略改为默认拒绝。必须在上面所有校验之后。
    if let Err(e) = state.os.firewall().migrate_to_allowlist().await {
        let _ = state.os.firewall().restore_snapshot(&snapshot).await;
        return Err(ApiError::from(e));
    }
    let existing_rules = state.os.firewall().list_rules().await?;

    // 迁移已经删掉面板旧 deny，之前按「阻塞者」记下的 id 可能已不存在；
    // 不过滤会让后续 delete_rule 报 NotFound，把一次成功操作误判成失败并回滚。
    let alive: std::collections::HashSet<&str> =
        existing_rules.iter().map(|r| r.id.as_str()).collect();
    allow_ids_to_remove.retain(|id| alive.contains(id.as_str()));

    // ── SSH 迁移编排 ──
    // 禁用当前 SSH 端口 = 先把 SSH 迁到新端口并放行新端口，再删除旧端口放行。
    // 全程任一步失败都回滚到操作前状态。
    let mut ssh_migration: Option<(u16, u16)> = None; // (新端口, 迁移前的生效端口)
    if blocks_ssh {
        let new_port = new_ssh_port.ok_or_else(|| ApiError::bad_request(
            "new_ssh_port",
            "该规则会禁用当前 SSH 端口，必须同时提供一个新的 SSH 端口用于迁移，避免失联",
        ))?;
        let old_port = effective_ssh_port;
        // 用户手写的封禁不碰：挡住新端口就明确拒绝。面板自己写的（迁移残留）并入删除。
        let blocking = blocking_denies_for_port(&existing_rules, new_port, None);
        let user_owned: Vec<&panel_os::FirewallRule> = existing_rules.iter()
            .filter(|e| blocking.contains(&e.id) && !e.panel_managed)
            .collect();
        if !user_owned.is_empty() {
            return Err(ApiError::bad_request("new_ssh_port", format!(
                "新 SSH 端口 {new_port} 被你手动添加的封禁规则挡住（{}），面板不会删除你手动写的规则；请先删除该封禁，或换一个未被封禁的端口",
                user_owned.iter().map(|r| r.id.as_str()).collect::<Vec<_>>().join(", "),
            )));
        }
        allow_ids_to_remove.extend(blocking);

        let sec = state.os.security();
        let sshd = unit_name("sshd").map_err(|_| ApiError::bad_request("sshd", "invalid unit name"))?;

        if new_port != old_port {
            // keep_old=false：白名单模型下「改端口」就是只留新端口。旧端口不再监听，
            // 随后的旧 allow 删除才是真的无法访问；保留双监听会让用户以为旧端口已关。
            sec.set_ssh_port(new_port, false).await.map_err(ApiError::from)?;
            // reload 先做：新端口必须真的在听，再摘掉旧端口的放行。
            if let Err(e) = state.os.services().reload(&sshd).await {
                let _ = sec.set_ssh_port(old_port, false).await;
                let _ = state.os.services().reload(&sshd).await;
                return Err(ApiError::from(e));
            }
            ssh_migration = Some((new_port, old_port));
        } else {
            eprintln!("[info] firewall.apply: SSH 生效端口已是 {new_port}，跳过重复迁移");
        }

        // 放行新端口（确定性 id，与 security.rs 自动放行共用幂等身份）。
        let new_id = auto_allow_rule_id(new_port);
        if !allow_rules.iter().any(|r| r.id == new_id)
            && !allow_ids_to_remove.contains(&new_id)
        {
            allow_rules.push(panel_os::FirewallRule {
                id: new_id,
                ports: panel_os::PortSpec::Single(new_port),
                protocol: panel_os::Protocol::Tcp,
                action: panel_os::Action::Allow,
                direction: panel_os::Direction::Inbound,
                source_cidr: None,
                comment: Some("panel ssh migration".into()),
                panel_managed: true,
            });
        }

        // 删除旧 SSH 端口的放行：白名单模型下这就是「禁用旧端口」。
        // 只删面板托管的单端口 allow，不动用户规则，也不动覆盖多端口的宽范围放行。
        if new_port != old_port {
            allow_ids_to_remove.extend(single_port_allow_ids(&existing_rules, old_port));
            let old_id = auto_allow_rule_id(old_port);
            if existing_rules.iter().any(|r| r.id == old_id) {
                allow_ids_to_remove.push(old_id);
            }
        }
        allow_ids_to_remove.sort_unstable();
        allow_ids_to_remove.dedup();
    }

    // 先删旧放行，再追加新放行。删除失败也必须整单回滚（含 SSH 迁移）。
    for id in &allow_ids_to_remove {
        if let Err(e) = state.os.firewall().delete_rule(id).await {
            rollback_firewall_change(&state, &snapshot, ssh_migration).await;
            return Err(ApiError::from(e));
        }
    }

    let plan = panel_os::RulePlan { rules: allow_rules };
    let report = match state.os.firewall().apply(plan).await {
        Ok(r) => r,
        Err(e) => {
            rollback_firewall_change(&state, &snapshot, ssh_migration).await;
            return Err(ApiError::from(e));
        }
    };

    if let Some((new_port, _)) = ssh_migration {
        audit(&state, &s, "firewall.ssh_migrate",
              &format!("ssh -> {new_port}, then block old port"), "ok").await;
    }
    audit(&state, &s, "firewall.apply",
          &format!("+{}/-{}", report.added, report.removed), "ok").await;

    Ok(ok(serde_json::json!({
        "added": report.added,
        "removed": report.removed,
        "unchanged": report.unchanged,
        "warnings": report.warnings,
        // 快照只用于本次 apply 失败时的自动回滚；前端目前没有撤销入口，别写成已有。
        "snapshot_bytes": snapshot.len(),
        "ssh_migrated_to": ssh_migration.map(|(n, _)| n),
        // 编排层删掉的旧 allow 条数（provider 的 report.removed 恒为 0，别拿它糊弄用户）
        "allow_rules_removed": allow_ids_to_remove.len(),
    })))
}

/// 校验用户提供的"新 SSH 端口"是否安全可用。
///
/// 两条判据缺一不可（都是实测会踩的坑）：
/// 1. 端口在 1..=65535；
/// 2. **不在**本次任何封禁规则的端口集里——否则 SSH 迁过去又被封掉，
///    等于白迁还让用户以为有退路（最危险的假保护）。
///
/// ⚠ 不再比较"受保护端口集"：过渡期旧端口与新端口同时监听，拿整个集合做排除会把
/// 「封旧 22、填当前生效 22222」这种**无需迁移**的合法路径堵死。真正是否迁移由
/// apply 按 `new_port != 当前生效端口` 决定，这里只保证迁过去不会被本批规则再封。
fn new_port_is_safe(new_port: u16, rules: &[panel_os::FirewallRule]) -> Result<(), String> {
    if new_port == 0 { return Err("新 SSH 端口必须在 1-65535 之间".into()) }
    for r in rules {
        // 只有 deny / reject 才会封住端口；allow 规则里的同端口无妨
        if r.action == panel_os::Action::Allow { continue }
        if locks_out_ssh(&r.ports, &[new_port]) {
            return Err(format!("新 SSH 端口 {new_port} 也在本次封禁的端口范围内，迁过去仍会被封禁"))
        }
    }
    Ok(())
}

/// 现有规则里会把「放行 `port`」完全挡住的 deny/reject 规则（返回其 id）。
///
/// 这是老板场景的根因判据：把 SSH 迁到 22222 时，面板自动加一条 allow 22222，
/// 但如果之前已有 `deny 22222`（封禁插链首恒优先），这条 allow 永不生效 → 失联。
/// 判据复用 `rule_fully_blocks`：把目标端口构造成 allow 规则，现有 deny 完全覆盖它
/// 才算冲突；部分 CIDR 重叠 / 协议不同不算（那些 allow 仍对其余流量有效）。
///
/// `exclude_id` 用于排除本次将要删除的同端口旧规则（如 auto-allow 的幂等 id），
/// 避免把自己算成阻塞者。目标规则用 panel_managed=true 占位，判据本身不看该字段。
pub(crate) fn blocking_denies_for_port(
    existing: &[panel_os::FirewallRule], port: u16, exclude_id: Option<&str>,
) -> Vec<String> {
    let wanted = panel_os::FirewallRule {
        id: String::new(),
        ports: panel_os::PortSpec::Single(port),
        protocol: panel_os::Protocol::Tcp,
        action: panel_os::Action::Allow,
        direction: panel_os::Direction::Inbound,
        source_cidr: None,
        comment: None,
        panel_managed: true,
    };
    existing.iter()
        .filter(|e| exclude_id.map(|x| e.id != x).unwrap_or(true))
        .filter(|e| allow_fully_blocked(e, &wanted))
        .map(|e| e.id.clone())
        .collect()
}

/// 面板托管的「恰好放行单个 TCP 端口」规则 id。SSH 迁移时用它摘掉旧端口放行，
/// 不碰用户手写规则，也不碰覆盖多端口的宽范围放行。
pub(crate) fn single_port_allow_ids(
    existing: &[panel_os::FirewallRule], port: u16,
) -> Vec<String> {
    existing.iter()
        .filter(|e| e.panel_managed && e.action == panel_os::Action::Allow)
        .filter(|e| matches!(e.protocol, panel_os::Protocol::Tcp | panel_os::Protocol::Any))
        .filter(|e| e.source_cidr.is_none())
        .filter(|e| matches!(&e.ports, panel_os::PortSpec::Single(p) if *p == port))
        .map(|e| e.id.clone())
        .collect()
}

/// 生成规则 id（写入 comment，用于精确定位待删规则）。
fn gen_rule_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos()).unwrap_or(0);
    format!("p{nanos:x}")
}

/// SSH 端口自动放行规则的 id。**按端口确定性生成**：重复把 SSH 改到同一端口时，
/// provider 的幂等比对能认出"已存在"而不重复插规则（F-20 追加语义）。
/// 前缀 `sshallow` 与手工规则 `p<nanos>` 区分，便于用户按标记精确删除。
pub(crate) fn auto_allow_rule_id(port: u16) -> String {
    format!("sshallow{port}")
}

/// 现有 `deny/reject` 是否把新 allow 完全挡住。
///
/// 判据本体抽在 panel-os::traits::rule_fully_blocks，与 nft 后端的存量自愈共用同一份：
/// 两处各写一份会在 List/Range 组合上漂移，出现「写入时拦、自愈时漏」的假控制。
/// 这里保留薄封装名，既不破坏现有守卫的字面量，也让调用点语义清晰。
fn allow_fully_blocked(blocker: &panel_os::FirewallRule, wanted: &panel_os::FirewallRule) -> bool {
    panel_os::rule_fully_blocks(blocker, wanted)
}

/// 一条规则是否会封住当前 SSH 入口。只对入站 TCP/Any 有意义；
/// 过渡期旧端口不传进来，故不会误拦正常的旧端口收尾。
fn rule_locks_out_ssh(rule: &panel_os::FirewallRule, effective: u16) -> bool {
    if rule.direction != panel_os::Direction::Inbound { return false }
    if !matches!(rule.protocol, panel_os::Protocol::Tcp | panel_os::Protocol::Any) { return false }
    locks_out_ssh(&rule.ports, &[effective])
}

/// 判断端口规格是否封住给定端口集合。调用方传**当前生效端口**（`[effective]`），
/// 不能传含过渡期旧端口的展示集，也不能传常量——那会把"封已迁移走的 22"误判成失联。
fn locks_out_ssh(ports: &panel_os::PortSpec, protected: &[u16]) -> bool {
    match ports {
        panel_os::PortSpec::All => true,   // 封全部端口必然封掉 SSH
        panel_os::PortSpec::Single(p) => protected.contains(p),
        panel_os::PortSpec::Range(a, b) => protected.iter().any(|p| p >= a && p <= b),
        panel_os::PortSpec::List(v) => v.iter().any(|x| locks_out_ssh(x, protected)),
    }
}

/// CIDR 解析：只接受 "a.b.c.d" 或 "a.b.c.d/len"
pub fn parse_cidr(s: &str) -> Option<(IpAddr, Option<u8>)> {
    match s.split_once('/') {
        Some((ip, len)) => {
            let ip: IpAddr = ip.parse().ok()?;
            let len: u8 = len.parse().ok()?;
            if len > 32 && ip.is_ipv4() { return None; }
            if len > 128 { return None; }
            Some((ip, Some(len)))
        }
        None => Some((s.parse::<IpAddr>().ok()?, None)),
    }
}

// ─────────────── 开关 ───────────────

#[derive(Debug, Deserialize)]
pub struct ActiveReq { pub active: bool }

/// 启用默认拒绝前必须补的放行：当前 SSH 端口、对外监听时的面板端口，以及
/// 升级迁移时按当前监听端口生成的一次性白名单（标记 `wl-sweep`，只做一次）。
/// provider 的 apply 是幂等追加，重复调用不会堆规则。
pub(crate) async fn ensure_essential_allows(
    state: &Shared, excluded: &[panel_os::PortSpec],
) -> ApiResult<()> {
    let (_, ssh_port) = ssh_port_view(state).await;
    let existing = state.os.firewall().list_rules().await.map_err(ApiError::from)?;
    let inbound = state.os.firewall().inbound_state().await.unwrap_or_default();
    let mut wanted: Vec<panel_os::FirewallRule> = Vec::new();

    let ssh_id = auto_allow_rule_id(ssh_port);
    if !existing.iter().any(|r| r.id == ssh_id
        || (r.panel_managed && r.action == panel_os::Action::Allow
            && panel_os::port_spec_covers(&r.ports, &panel_os::PortSpec::Single(ssh_port))))
    {
        wanted.push(panel_os::FirewallRule {
            id: ssh_id, ports: panel_os::PortSpec::Single(ssh_port),
            protocol: panel_os::Protocol::Tcp, action: panel_os::Action::Allow,
            direction: panel_os::Direction::Inbound, source_cidr: None,
            comment: Some("panel ssh essential".into()), panel_managed: true,
        });
    }

    // 回环监听不需要额外放行（后端基线规则已 accept lo）；对外监听才必须显式放行面板端口。
    if !state.localhost_only {
        let id = format!("panelallow{}", state.panel_port);
        let target = panel_os::PortSpec::Single(state.panel_port);
        if !existing.iter().any(|r| r.id == id
            || (r.panel_managed && r.action == panel_os::Action::Allow
                && panel_os::port_spec_covers(&r.ports, &target)))
        {
            wanted.push(panel_os::FirewallRule {
                id, ports: target, protocol: panel_os::Protocol::Tcp,
                action: panel_os::Action::Allow, direction: panel_os::Direction::Inbound,
                source_cidr: None, comment: Some("panel self".into()), panel_managed: true,
            });
        }
    }

    // 白名单迁移：**只**对旧 nft 模型（链默认 accept）做一次性收口。旧模型下所有
    // 监听端口本来就可达，直接切 drop 会让现有站点全断；把当前监听端口显式放行，
    // 等于原样保留既有暴露面，之后用户可逐条删除。
    //
    // 首个启用/ufw 默认拒绝时不做 sweep：那会把本来就被挡住的端口全部打开，与
    // 「不显式允许即禁用」直接冲突。被现有 deny 覆盖的端口同样排除，不能借迁移复活。
    let legacy_open = matches!(state.os.firewall().backend(), panel_core::FirewallBackend::Nftables)
        && inbound.default_policy.as_deref() == Some("accept");
    if legacy_open && !existing.iter().any(|r| r.id == "wl-sweep") {
        let allow_for = |port: u16| panel_os::FirewallRule {
            id: String::new(), ports: panel_os::PortSpec::Single(port),
            protocol: panel_os::Protocol::Tcp, action: panel_os::Action::Allow,
            direction: panel_os::Direction::Inbound, source_cidr: None,
            comment: None, panel_managed: true,
        };
        let ports: Vec<panel_os::PortSpec> = inbound.listening_ports.into_iter()
            .filter(|p| *p != 0)
            // SSH / 面板端口已单独生成 allow，不能再进 sweep 列表，否则同一端口
            // 会写两条 allow（幂等比对只看 existing，不看同批 plan 内部）。
            .filter(|p| *p != ssh_port && (state.localhost_only || *p != state.panel_port))
            // 本次要禁用的端口绝不能进 sweep：否则「删 allow / 禁用」会被一次性
            // 迁移重新放行，等于操作没生效。
            .filter(|p| !excluded.iter().any(|s|
                panel_os::port_spec_covers(s, &panel_os::PortSpec::Single(*p))))
            .filter(|p| !existing.iter().any(|r| matches!(r.action, panel_os::Action::Deny | panel_os::Action::Reject)
                && panel_os::rule_fully_blocks(r, &allow_for(*p))))
            .map(panel_os::PortSpec::Single)
            .filter(|p| !existing.iter().any(|r| r.action == panel_os::Action::Allow
                && panel_os::port_spec_covers(&r.ports, p)))
            .collect();
        if !ports.is_empty() {
            let spec = if ports.len() == 1 { ports[0].clone() } else { panel_os::PortSpec::List(ports) };
            wanted.push(panel_os::FirewallRule {
                id: "wl-sweep".into(), ports: spec, protocol: panel_os::Protocol::Tcp,
                action: panel_os::Action::Allow, direction: panel_os::Direction::Inbound,
                source_cidr: None, comment: Some("whitelist migration".into()), panel_managed: true,
            });
        }
    }

    if !wanted.is_empty() {
        state.os.firewall().apply(panel_os::RulePlan { rules: wanted }).await.map_err(ApiError::from)?;
    }
    Ok(())
}

pub async fn set_active(
    State(state): State<Shared>, Auth(s): Auth, PanelJson(req): PanelJson<ActiveReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::FIREWALL_MANAGE)?;
    if !state.capabilities.get(cap_keys::FIREWALL_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("firewall.manage"));
    }
    crate::ratelimit::check_heavy(&state, &s.username, "firewall.set_active")?;
    if req.active {
        let snapshot = state.os.firewall().snapshot().await.map_err(ApiError::from)?;
        if let Err(e) = ensure_essential_allows(&state, &[]).await {
            let _ = state.os.firewall().restore_snapshot(&snapshot).await;
            return Err(e);
        }
        // set_active 内部会 migrate_to_allowlist（删表重建）；失败时恢复快照，
        // 否则内核只剩默认拒绝空表，SSH/面板端口全丢、远程锁死。
        if let Err(e) = state.os.firewall().set_active(req.active).await {
            let _ = state.os.firewall().restore_snapshot(&snapshot).await;
            return Err(ApiError::from(e));
        }
    } else {
        state.os.firewall().set_active(req.active).await.map_err(ApiError::from)?;
    }
    audit(&state, &s, "firewall.set_active",
          if req.active { "on" } else { "off" }, "ok").await;
    Ok(ok(serde_json::json!({ "active": req.active })))
}

// ─────────────── 文档式防火墙端点 ───────────────

pub async fn status(
    State(state): State<Shared>, Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::FIREWALL_VIEW)?;
    if !state.capabilities.get(cap_keys::FIREWALL_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("firewall.manage"));
    }
    let active = state.os.firewall().is_active().await?;
    Ok(ok(serde_json::json!({
        "active": active,
        "backend": backend_name(state.os.firewall().backend()),
    })))
}

#[derive(Debug, Deserialize)]
pub struct EnabledReq { pub enabled: bool }

pub async fn set_enabled(
    State(state): State<Shared>, Auth(s): Auth, PanelJson(req): PanelJson<EnabledReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::FIREWALL_MANAGE)?;
    set_active(State(state), Auth(s), PanelJson(ActiveReq { active: req.enabled })).await
}

pub async fn delete_rule(
    State(state): State<Shared>, Auth(s): Auth, AxPath(id): AxPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::FIREWALL_MANAGE)?;
    crate::ratelimit::check_heavy(&state, &s.username, "firewall.rule_delete")?;
    if !state.capabilities.get(cap_keys::FIREWALL_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("firewall.manage"));
    }
    // 改规则前先快照（防误操作把自己锁门外）
    let snapshot = state.os.firewall().snapshot().await?;
    let existing = state.os.firewall().list_rules().await?;
    let target = existing.iter().find(|r| r.id == id).cloned();

    // 白名单模型：删除 allow 即禁用（默认拒绝），不再补任何 deny 规则。
    // 删除当前 SSH 生效端口的放行仍须走「提供新 SSH 端口后迁移」的封禁表单，
    // 防止一键把自己锁在门外。
    let deleted_allow = matches!(
        target.as_ref().map(|r| &r.action),
        Some(panel_os::Action::Allow)
    );
    let mut panel_managed_allow = false;
    if let (true, Some(target_rule)) = (deleted_allow, target.as_ref()) {
        // `deleted_allow == true` 已保证 target 是 Some 且 action 为 Allow，此处
        // 用元组解构把「checked above」变成编译器可见的不变量。
        let (_, effective) = ssh_port_view(&state).await;
        if rule_locks_out_ssh(target_rule, effective) {
            return Err(ApiError::bad_request(
                "id",
                "该放行规则命中当前生效 SSH 端口，删除后该端口将不再放行并导致失联；请先到【安全】页修改 SSH 端口（面板会自动放行新端口并删除旧放行），再删除旧规则",
            ));
        }
        panel_managed_allow = target_rule.panel_managed;
    }

    // 删 allow 之前先把存量模型迁到默认拒绝，并补齐面板/SSH 的要点放行；
    // 目标端口从 sweep 中排除，否则迁移会把它重新放行，删除变成假控制。
    if panel_managed_allow {
        let target_ports = target.as_ref().map(|r| r.ports.clone()).into_iter().collect::<Vec<_>>();
        if let Err(e) = ensure_essential_allows(&state, &target_ports).await {
            let _ = state.os.firewall().restore_snapshot(&snapshot).await;
            return Err(e);
        }
        if let Err(e) = state.os.firewall().migrate_to_allowlist().await {
            let _ = state.os.firewall().restore_snapshot(&snapshot).await;
            return Err(ApiError::from(e));
        }
    }

    if let Err(e) = state.os.firewall().delete_rule(&id).await {
        if let Err(rollback_err) = state.os.firewall().restore_snapshot(&snapshot).await {
            eprintln!("[warn] firewall.rule.delete 失败，回滚快照也失败: {rollback_err}");
        }
        return Err(ApiError::from(e));
    }
    audit(&state, &s, "firewall.rule.delete",
          if deleted_allow { "allow -> default-deny" } else { id.as_str() }, "ok").await;
    Ok(ok(serde_json::json!({
        "deleted": id,
        // 兼容旧字段名：现在恒等于「删掉的是 allow」，语义是「未放行即禁用」。
        "disabled_instead": deleted_allow,
    })))
}

// ─────────────── fail2ban（入侵防御 jail 管理） ───────────────

pub async fn fail2ban_status(
    State(state): State<Shared>, Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::FIREWALL_MANAGE)?;
    if !state.capabilities.get(cap_keys::FAIL2BAN).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("fail2ban.manage"));
    }
    let st = state.os.firewall().fail2ban_status().await?;
    Ok(ok(serde_json::json!({
        "available": st.available,
        "active": st.active,
        "jails": st.jails.into_iter().map(|j| serde_json::json!({
            "name": j.name, "enabled": j.enabled,
            "currently_failed": j.currently_failed, "total_failed": j.total_failed,
            "banned": j.banned, "banned_ips": j.banned_ips,
        })).collect::<Vec<_>>(),
    })))
}

#[derive(Debug, Deserialize)]
pub struct JailReq { pub name: String, pub enabled: bool }

pub async fn fail2ban_set_jail(
    State(state): State<Shared>, Auth(s): Auth, PanelJson(req): PanelJson<JailReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::FIREWALL_MANAGE)?;
    crate::ratelimit::check_heavy(&state, &s.username, "fail2ban.set_jail")?;
    if !state.capabilities.get(cap_keys::FAIL2BAN).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("fail2ban.manage"));
    }
    state.os.firewall().fail2ban_set_jail(&req.name, req.enabled).await?;
    audit(&state, &s, "firewall.fail2ban.set_jail", &req.name, "ok").await;
    Ok(ok(serde_json::json!({ "name": req.name, "enabled": req.enabled })))
}

#[derive(Debug, Deserialize)]
pub struct UnbanReq { pub jail: String, pub ip: String }

pub async fn fail2ban_unban(
    State(state): State<Shared>, Auth(s): Auth, PanelJson(req): PanelJson<UnbanReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::FIREWALL_MANAGE)?;
    crate::ratelimit::check_heavy(&state, &s.username, "fail2ban.unban")?;
    if !state.capabilities.get(cap_keys::FAIL2BAN).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("fail2ban.manage"));
    }
    state.os.firewall().fail2ban_unban(&req.jail, &req.ip).await?;
    audit(&state, &s, "firewall.fail2ban.unban", &format!("{} {}", req.jail, req.ip), "ok").await;
    Ok(ok(serde_json::json!({ "jail": req.jail, "ip": req.ip })))
}

/// 日志页「封禁此 IP」的严格校验：解析失败 / 回环 / 未指定地址一律拒绝。
///
/// `ssh_login::looks_like_ip` 只是粗提取（`999.999.999.999` 也能过），封禁是
/// 破坏性动作，必须在这里用 `IpAddr` 真解析；回环地址封了等于把自己关在门外。
fn valid_ban_target(ip: &str) -> Result<(), ApiError> {
    match ip.trim().parse::<IpAddr>() {
        Ok(addr) if !addr.is_loopback() && !addr.is_unspecified() => Ok(()),
        _ => Err(ApiError::bad_request("ip", "IP 格式非法或不可封禁（回环/未指定地址）")),
    }
}

#[derive(Debug, Deserialize)]
pub struct BanReq {
    /// 缺省用 `AppState::manual_ban_jail`（来自 config.toml `[security] auto_ban_jail`）。
    /// 与 `auto_ban_on_lockout` 开关无关：开关关着也能从日志页手动封。
    pub jail: Option<String>,
    pub ip: String,
}

/// 从日志 IP 手动封禁。重复封禁不重复下发：`fail2ban-client banip` 对已封 IP
/// 会重置 bantime，一次误点就能把别人的封禁期悄悄延长。
pub async fn fail2ban_ban(
    State(state): State<Shared>, Auth(s): Auth, PanelJson(req): PanelJson<BanReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::FIREWALL_MANAGE)?;
    crate::ratelimit::check_heavy(&state, &s.username, "fail2ban.ban")?;
    valid_ban_target(&req.ip)?;
    let jail = req.jail.as_deref().map(str::trim).filter(|v| !v.is_empty())
        .unwrap_or(&state.manual_ban_jail);
    validate_jail_name(jail)?;
    if !state.capabilities.get(cap_keys::FAIL2BAN).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("fail2ban.manage"));
    }
    let ip = req.ip.trim();

    // 已封则直接返回。状态查询失败不阻断封禁：那只是少了去重，
    // fail2ban 本身仍会执行；不能因为读状态失败就封不了。
    if let Ok(st) = state.os.firewall().fail2ban_status().await {
        let already = st.jails.iter().any(|j| j.name == jail
            && j.banned_ips.iter().any(|v| v == ip));
        if already {
            audit(&state, &s, "firewall.fail2ban.ban",
                  &format!("{} {} (already)", jail, ip), "skip").await;
            return Ok(ok(serde_json::json!({
                "jail": jail, "ip": ip, "already_banned": true,
            })));
        }
    }

    state.os.firewall().fail2ban_ban(jail, ip).await?;
    audit(&state, &s, "firewall.fail2ban.ban", &format!("{} {}", jail, ip), "ok").await;
    Ok(ok(serde_json::json!({
        "jail": jail, "ip": ip, "already_banned": false,
    })))
}

// ── fail2ban jail 封禁参数（运行期） ──

/// 参数范围：maxretry 1..=10000；bantime/findtime 1..=30 天（秒）。
/// 只接受 i64，负数/0/超大值一律 400——把非法值传给 fail2ban-client 轻则无效重则
/// 让 jail 永久封禁所有 IP（bantime=0 在部分版本表示永久），故必须在入口挡死。
fn valid_jail_params(maxretry: i64, bantime: i64, findtime: i64) -> bool {
    (1..=10_000).contains(&maxretry)
        && (1..=2_592_000).contains(&bantime)
        && (1..=2_592_000).contains(&findtime)
}

#[derive(Debug, Deserialize)]
pub struct JailParamsQuery { pub jail: String }

#[derive(Debug, Deserialize)]
pub struct JailParamsReq {
    pub jail: String,
    pub maxretry: i64,
    pub bantime: i64,
    pub findtime: i64,
}

fn validate_jail_name(jail: &str) -> Result<(), ApiError> {
    if !panel_os::is_safe_jail_name(jail) {
        return Err(ApiError::bad_request("jail", "jail 名只允许字母数字与 _ -"));
    }
    Ok(())
}

/// 读取 jail 当前**运行期**参数（非 jail.local 文件值）。
pub async fn fail2ban_get_params(
    State(state): State<Shared>, Auth(s): Auth, Query(q): Query<JailParamsQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::FIREWALL_MANAGE)?;
    validate_jail_name(&q.jail)?;
    if !state.capabilities.get(cap_keys::FAIL2BAN).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("fail2ban.manage"));
    }
    let (maxretry, bantime, findtime) =
        state.os.firewall().fail2ban_get_params(&q.jail).await?;
    Ok(ok(serde_json::json!({
        "jail": q.jail, "maxretry": maxretry,
        "bantime": bantime, "findtime": findtime, "persistent": false
    })))
}

/// 下发 jail 封禁参数（**仅运行期生效**，重启 fail2ban 后回落 jail.local）。
/// 面板不写 jail.local（敏感路径），因此 UI 必须把 `persistent=false` 明确展示。
pub async fn fail2ban_set_params(
    State(state): State<Shared>, Auth(s): Auth, PanelJson(req): PanelJson<JailParamsReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::FIREWALL_MANAGE)?;
    crate::ratelimit::check_heavy(&state, &s.username, "fail2ban.set_params")?;
    validate_jail_name(&req.jail)?;
    if !valid_jail_params(req.maxretry, req.bantime, req.findtime) {
        return Err(ApiError::bad_request(
            "params", "maxretry 需在 1..10000，bantime/findtime 需在 1..2592000 秒",
        ));
    }
    if !state.capabilities.get(cap_keys::FAIL2BAN).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("fail2ban.manage"));
    }
    state.os.firewall().fail2ban_set_params(
        &req.jail, req.maxretry, req.bantime, req.findtime,
    ).await?;
    audit(&state, &s, "firewall.fail2ban.set_params", &req.jail, "ok").await;
    Ok(ok(serde_json::json!({
        "jail": req.jail, "maxretry": req.maxretry,
        "bantime": req.bantime, "findtime": req.findtime, "persistent": false
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deny_rule(spec: &str) -> panel_os::FirewallRule {
        panel_os::FirewallRule {
            id: "t".into(),
            ports: parse_ports(spec).unwrap(),
            protocol: panel_os::Protocol::Tcp,
            action: panel_os::Action::Deny,
            direction: panel_os::Direction::Inbound,
            source_cidr: None,
            comment: None,
            panel_managed: true,
        }
    }

    #[test]
    fn new_ssh_port_rejects_unsafe_choices() {
        // 合法：新端口不在封禁集里。是否等于生效端口由 apply 判定，这里不再比较保护集。
        assert!(new_port_is_safe(2222, &[deny_rule("22")]).is_ok());
        assert!(new_port_is_safe(22222, &[deny_rule("22")]).is_ok());
        // ① 端口 0
        assert!(new_port_is_safe(0, &[]).is_err());
        // ② 迁过去又被同一批规则封掉 = 假保护（最危险）
        assert!(new_port_is_safe(22, &[deny_rule("22")]).is_err());
        assert!(new_port_is_safe(2222, &[deny_rule("2222")]).is_err());
        assert!(new_port_is_safe(2222, &[deny_rule("2200-2300")]).is_err());
        assert!(new_port_is_safe(2222, &[deny_rule("22,2222")]).is_err());
        assert!(new_port_is_safe(2222, &[deny_rule("all")]).is_err());
        // allow 规则里的同端口无妨（放行不是封禁）
        let mut allow = deny_rule("2222"); allow.action = panel_os::Action::Allow;
        assert!(new_port_is_safe(2222, &[allow]).is_ok());
    }

    fn rule(spec: &str, action: panel_os::Action, source: Option<&str>) -> panel_os::FirewallRule {
        panel_os::FirewallRule {
            id: "t".into(), ports: parse_ports(spec).unwrap(), protocol: panel_os::Protocol::Tcp,
            action, direction: panel_os::Direction::Inbound,
            source_cidr: source.map(str::to_string), comment: None, panel_managed: true,
        }
    }

    #[test]
    fn allow_blocked_by_existing_deny_is_detected_without_overblocking() {
        use panel_os::Action;
        // 同一端口：封禁完全覆盖放行，必须拦
        assert!(allow_fully_blocked(&rule("8080", Action::Deny, None),
            &rule("8080", Action::Allow, None)));
        // 范围完全覆盖单端口同样拦
        assert!(allow_fully_blocked(&rule("8000-8100", Action::Reject, None),
            &rule("8080", Action::Allow, None)));
        // 部分重叠：新放行仍有可用端口，不拦
        assert!(!allow_fully_blocked(&rule("8080", Action::Deny, None),
            &rule("8080,8081", Action::Allow, None)));
        // 来源不同：封 10.0.0.0/8 不挡住任意来源的放行
        assert!(!allow_fully_blocked(&rule("8080", Action::Deny, Some("10.0.0.0/8")),
            &rule("8080", Action::Allow, None)));
        assert!(allow_fully_blocked(&rule("8080", Action::Deny, None),
            &rule("8080", Action::Allow, Some("10.0.0.0/8"))));
    }

    #[test]
    fn disable_spec_covers_allow_and_delete_disables() {
        use panel_os::Action;
        let allow = rule("8080", Action::Allow, None);
        let block = rule("8080", Action::Deny, None);
        // 白名单模型下「禁用」就是摘掉被覆盖的 allow，不写新规则
        assert!(allow_fully_blocked(&block, &allow));

        // 只有命中当前生效端口的 TCP/Any 入站才拒绝删除，过渡期旧端口不误拦
        let ssh_allow = rule("22", Action::Allow, None);
        assert!(rule_locks_out_ssh(&ssh_allow, 22));
        assert!(!rule_locks_out_ssh(&ssh_allow, 22222));
        let mut udp = ssh_allow; udp.protocol = panel_os::Protocol::Udp;
        assert!(!rule_locks_out_ssh(&udp, 22), "UDP 22 封不掉 SSH，不该拦删除");
    }

    /// 判据写对了却没接进 handler = 假控制。两个 handler 都必须真删 allow /
    /// 只下发 allow，且失败走同一套回滚，不能只留一个纯函数自我证明。
    #[test]
    fn allow_cleanup_and_delete_disable_are_wired_in_handlers() {
        let src = panel_testutil::production_source(include_str!("firewall.rs"));
        let apply_start = src.find("pub async fn apply").expect("apply 必须存在");
        let apply_end = src.find("fn gen_rule_id").expect("gen_rule_id 锚点存在");
        let apply_body = &src[apply_start..apply_end];
        for needle in [
            "allow_ids_to_remove", "allow_fully_blocked(blocked, e)",
            "allow_rules.retain(|a| !block_specs.iter().any(|b| allow_fully_blocked(b, a)))",
            "ensure_essential_allows(&state, &blocked_specs)",
            "allow_ids_to_remove.retain(|id| alive.contains(id.as_str()))",
            "single_port_allow_ids(&existing_rules, old_port)",
            "delete_rule(id)", "rollback_firewall_change",
            "allow_rules_removed",
        ] {
            assert!(apply_body.contains(needle), "apply 缺少白名单接线：{needle}");
        }
        assert!(apply_body.contains("rules: allow_rules"),
            "apply 下发给 provider 的只能是 allow 规则");

        let del_start = src.find("pub async fn delete_rule").expect("delete_rule 必须存在");
        let del_end = src.find("pub async fn fail2ban_status").expect("结束锚点存在");
        let del_body = &src[del_start..del_end];
        for needle in ["rule_locks_out_ssh", "disabled_instead", "restore_snapshot",
            "ensure_essential_allows(&state, &target_ports)", "migrate_to_allowlist()"] {
            assert!(del_body.contains(needle), "delete_rule 缺少接线：{needle}");
        }
        assert!(!del_body.contains("firewall().apply(plan)"),
            "删 allow 即禁用，delete_rule 不得再补写任何规则");
    }

    /// 一次性 sweep 只能在旧 nft(accept) 升级路径做，且必须排除被 deny 覆盖的端口：
    /// 否则「启用默认拒绝」反而会把原本被挡的端口全开，和老板要的模型相反。
    #[test]
    fn allowlist_sweep_is_limited_to_legacy_open_backend_and_skips_denied_ports() {
        let src = panel_testutil::production_source(include_str!("firewall.rs"));
        let start = src.find("async fn ensure_essential_allows").expect("函数必须存在");
        let end = src.find("pub async fn set_active").expect("结束锚点");
        let body = &src[start..end];
        assert!(body.contains("inbound.default_policy.as_deref() == Some(\"accept\")"),
            "只允许旧 nft accept 模型做一次性 sweep");
        assert!(body.contains("rule_fully_blocks(r, &allow_for(*p))"),
            "被 deny 覆盖的端口不得借迁移重新放行");
        assert!(body.contains("excluded.iter().any"),
            "本次要禁用的端口不得进入 sweep，否则删除/禁用会被迁移重新放行");
    }

    /// 接线守卫：纯函数单测全绿也挡不住 apply 退回"带 allow_lockout_risk 就盲封"。
    /// 必须扫 apply 函数体，确认迁移链路真的接了：要求 new_ssh_port、写配置、
    /// reload、放行新端口、失败回滚 SSH 配置。
    #[test]
    fn apply_requires_ssh_migration_not_blind_allow() {
        let src = panel_testutil::production_source(include_str!("firewall.rs"));
        let start = src.find("pub async fn apply").expect("apply 必须存在");
        let rest = &src[start..];
        let end = rest.find("fn new_port_is_safe").expect("apply 之后应有 new_port_is_safe");
        let body = &rest[..end];
        assert!(body.contains("allow_fully_blocked"),
            "apply 必须拒绝被现有封禁完全覆盖的 allow（假控制）");
        assert!(body.contains("blocking_denies_for_port(&existing_rules, new_port"),
            "SSH 迁移必须查已有 deny 是否挡住新端口，否则 allow 是假控制（老板场景）");
        assert!(body.contains("!e.panel_managed"),
            "用户手写的封禁规则不能擅自删，必须拒绝并提示");
        assert!(body.contains("blocks_ssh"), "apply 必须检测封禁是否命中 SSH");
        assert!(body.contains("new_ssh_port"), "apply 必须要求新 SSH 端口");
        // 顺序守卫：纯参数校验必须早于「防火墙未启用」——否则未启用实例上
        // 封 SSH 会先报 firewall，E2E/客户端看不到真正该填的 new_ssh_port。
        let at_pure_port = body.find("new_port_is_safe(p, &block_specs)")
            .expect("apply 必须校验新 SSH 端口是否落在本批封禁范围");
        let at_inactive = body.find("防火墙未启用").expect("apply 必须有未启用门");
        assert!(at_pure_port < at_inactive,
            "new_ssh_port 校验必须先于防火墙未启用检查，否则错误字段会答错");
        assert!(body.contains("if new_port != old_port"),
            "apply 必须在目标端口已是生效端口时跳过重复迁移，否则过渡旧端口封禁会死锁");
        assert!(body.contains("set_ssh_port(new_port, false)"),
            "改 SSH 端口必须只留新端口，不能继续双监听旧端口");
        assert!(body.contains("services().reload"), "apply 必须 reload sshd 让新端口生效");
        assert!(body.contains("panel ssh migration"), "apply 必须在防火墙放行新端口");
        assert!(body.contains("set_ssh_port(old_port, false)"), "apply 失败必须回滚 SSH 配置");
        // 顺序守卫：快照 / 单元名解析必须早于任何写入。曾把两者放在 SSH 迁移之后，
        // 它们一旦失败 SSH 已在半迁移态却无人回滚，用户只看到「操作失败」。
        let at_snapshot = body.find("firewall().snapshot()").expect("apply 必须取快照");
        let at_unit = body.find("unit_name(\"sshd\")").expect("apply 必须解析 sshd 单元名");
        let at_write = body.find("set_ssh_port(new_port, false)").expect("apply 必须写新端口");
        assert!(at_snapshot < at_write, "快照必须在改 SSH 配置之前");
        assert!(at_unit < at_write, "sshd 单元名解析必须在改 SSH 配置之前");
        assert!(!body.contains("allow_lockout_risk != Some(true)"),
            "不得保留'带风险确认就盲封'的逃生阀");
    }

    #[test]
    fn jail_params_reject_zero_negative_and_oversized_values() {
        assert!(valid_jail_params(5, 600, 600));
        assert!(valid_jail_params(1, 1, 1));
        assert!(valid_jail_params(10_000, 2_592_000, 2_592_000));
        // bantime=0 在部分 fail2ban 版本表示"永久封禁"，必须堵死
        for bad in [
            (0, 600, 600), (5, 0, 600), (5, 600, 0),
            (-1, 600, 600), (5, -1, 600), (5, 600, -1),
            (10_001, 600, 600), (5, 2_592_001, 600), (5, 600, 2_592_001),
        ] {
            assert!(!valid_jail_params(bad.0, bad.1, bad.2), "{bad:?} 不得下发");
        }
    }

    #[test]
    fn port_spec_parsing() {
        assert_eq!(render_ports(&parse_ports("80").unwrap()), "80");
        assert_eq!(render_ports(&parse_ports("8000-8100").unwrap()), "8000-8100");
        assert_eq!(render_ports(&parse_ports("80,443").unwrap()), "80,443");
        assert_eq!(render_ports(&parse_ports("all").unwrap()), "all");
    }

    #[test]
    fn malformed_ports_rejected() {
        // 这些绝不能进入命令
        assert!(parse_ports("80; rm -rf /").is_none());
        assert!(parse_ports("$(id)").is_none());
        assert!(parse_ports("99999999").is_none());
        assert!(parse_ports("-1").is_none());
        assert!(parse_ports("").is_none());
        assert!(parse_ports("100-50").is_none(), "反向区间应拒绝");
    }

    /// 老板场景复现：之前封了 22222，再把 SSH 迁到 22222，自动加的 allow 22222
    /// 会被链首 deny 22222 完全挡住（假控制→失联）。判据必须能揪出这条旧 deny。
    #[test]
    fn ssh_switch_to_previously_blocked_port_detects_the_blocker() {
        use panel_os::Action;
        // existing: deny 22222 + 一条无害的 allow 80
        let deny_22222 = rule("22222", Action::Deny, None);
        let allow_80 = rule("80", Action::Allow, None);
        let existing = vec![deny_22222.clone(), allow_80];

        let blockers = blocking_denies_for_port(&existing, 22222, None);
        assert_eq!(blockers, vec![deny_22222.id.clone()],
                   "迁到 22222 必须查出已有 deny 22222，否则 allow 是假控制");
        assert!(blocking_denies_for_port(&existing, 22223, None).is_empty(),
                "换成未被封的端口不应有误报");

        // 范围封禁同样要命中（deny 22200-22300 覆盖 22222）
        let range_deny = rule("22200-22300", Action::Deny, None);
        assert_eq!(blocking_denies_for_port(&[range_deny], 22222, None).len(), 1,
                   "范围封禁覆盖目标端口也要拦");

        // 来源不同的封禁不完全覆盖任意来源的放行，不算阻塞
        let scoped = rule("22222", Action::Deny, Some("10.0.0.0/8"));
        assert!(blocking_denies_for_port(&[scoped], 22222, None).is_empty(),
                "只封特定来源时，任意来源的放行仍有效，不该误判阻塞");

        // exclude_id：排除本次将删除的旧规则，避免自算阻塞
        assert!(blocking_denies_for_port(&existing, 22222, Some(&deny_22222.id)).is_empty());
    }

    /// 回归：`new_port_is_safe` 只看本次请求里的 rules，看不到 existing 里已有的
    /// deny——这正是「封了 22222 再迁过去」能通过校验的原因。此测试钉住这个已知盲区，
    /// 真正的修复在调用方用 blocking_denies_for_port 补查 existing。
    #[test]
    fn new_port_is_safe_only_sees_current_batch_not_existing_rules() {
        // 本次没有封禁规则 → new_port_is_safe 放行 22222（它看不到已有的 deny）
        assert!(new_port_is_safe(22222, &[]).is_ok(),
                "本函数只看本次 batch；已有 deny 的排查是调用方职责");
        // 本次 batch 里若也封了新端口，仍要拦
        let deny = rule("22222", panel_os::Action::Deny, None);
        assert!(new_port_is_safe(22222, &[deny]).is_err());
    }

    #[test]
    fn ssh_lockout_detection() {
        let p = [22u16];
        assert!(locks_out_ssh(&panel_os::PortSpec::All, &p));
        assert!(locks_out_ssh(&panel_os::PortSpec::Single(22), &p));
        assert!(locks_out_ssh(&panel_os::PortSpec::Range(20, 30), &p));
        assert!(locks_out_ssh(&panel_os::PortSpec::List(vec![panel_os::PortSpec::Single(80), panel_os::PortSpec::Single(22)]), &p));
        // 正常规则不该被拦截
        assert!(!locks_out_ssh(&panel_os::PortSpec::Single(80), &p));
        assert!(!locks_out_ssh(&panel_os::PortSpec::Range(8000, 8100), &p));
        assert!(!locks_out_ssh(&panel_os::PortSpec::List(vec![panel_os::PortSpec::Single(80), panel_os::PortSpec::Single(443)]), &p));
    }

    /// P0 回归：失联判据只看**当前生效端口**。SSH 已迁到 22222 后封旧 22 是正常收尾，
    /// 不该再逼用户"再开一个新端口"；封 22222 仍必须迁移。
    /// 写死 22 或把过渡期 [22,22222] 整包传进来的实现都会让这条测试变红。
    #[test]
    fn ssh_lockout_uses_only_effective_port_not_transitional_set() {
        assert!(locks_out_ssh(&panel_os::PortSpec::Single(22222), &[22222]));
        assert!(!locks_out_ssh(&panel_os::PortSpec::Single(22), &[22222]));
        assert!(locks_out_ssh(&panel_os::PortSpec::Range(22200, 22300), &[22222]));
        assert!(!locks_out_ssh(&panel_os::PortSpec::Single(8080), &[22222]));
        // 范围/列表里夹着生效端口仍要命中
        assert!(locks_out_ssh(
            &panel_os::PortSpec::List(vec![
                panel_os::PortSpec::Single(80), panel_os::PortSpec::Single(22222),
            ]),
            &[22222],
        ));
        // 只封 untracked 旧端口不命中
        assert!(!locks_out_ssh(&panel_os::PortSpec::Single(22), &[22222]));
    }

    /// 接线守卫：纯函数单测全绿也挡不住 apply 退回写死 22 或退回整个过渡期保护集。
    #[test]
    fn firewall_apply_uses_effective_ssh_port_not_transitional_set() {
        let src = panel_testutil::production_source(include_str!("firewall.rs"));
        assert!(!src.contains("PROTECTED_PORTS"), "不得再有写死的受保护端口常量");
        assert_eq!(src.matches("async fn ssh_port_view").count(), 1);
        let start = src.find("pub async fn apply").expect("apply 必须存在");
        let rest = &src[start..];
        let end = rest.find("fn gen_rule_id").expect("apply 之后应有 gen_rule_id");
        let body = &rest[..end];
        assert!(body.contains("ssh_port_view(&state).await"),
            "apply 必须现读 SSH 端口");
        assert!(body.contains("locks_out_ssh(&rule.ports, &[effective_ssh_port])"),
            "失联校验只能用当前生效端口，不能用含过渡期旧端口的保护集");
        assert!(!body.contains("locks_out_ssh(&ports, &protected)"),
            "把过渡期旧端口也当失联会让封旧 22 被误拦");
        assert!(!body.contains("locks_out_ssh(&ports, PROTECTED_PORTS)"));
    }

    #[test]
    fn cidr_parsing() {
        assert!(parse_cidr("192.168.1.0/24").is_some());
        assert!(parse_cidr("10.0.0.1").is_some());
        assert!(parse_cidr("::1/128").is_some());
        // 注入串必须被拒
        assert!(parse_cidr("1.2.3.4; drop").is_none());
        assert!(parse_cidr("1.2.3.4/999").is_none());
        assert!(parse_cidr("not-an-ip").is_none());
    }

    #[test]
    fn panel_mark_identifies_own_rules() {
        // "只删自己写的"全靠这个标记
        let c = Some(format!("{} my rule", PANEL_MARK));
        assert!(c.as_deref().map(|x| x.contains(PANEL_MARK)).unwrap_or(false));
        let user = Some("my own rule".to_string());
        assert!(!user.as_deref().map(|x| x.contains(PANEL_MARK)).unwrap_or(false));
    }

    #[test]
    fn manual_ban_target_is_strictly_validated() {
        // 日志解析器只做粗提取，封禁入口必须真解析；空白可 trim，非法一律拒。
        for ip in ["1.2.3.4", "2001:db8::1", " 5.6.7.8 "] {
            assert!(valid_ban_target(ip).is_ok(), "应可封禁：{ip}");
        }
        for ip in ["127.0.0.1", "::1", "0.0.0.0", "::", "unknown",
                   "999.999.999.999", "1.2.3.4; drop", "192.168.1", ""] {
            assert!(valid_ban_target(ip).is_err(), "必须拒绝：{ip}");
        }
    }

    #[test]
    fn manual_ban_wiring_is_not_a_fake_control() {
        let src = panel_testutil::production_source(include_str!("firewall.rs"));
        // 只钉手动封禁函数体：全文件 contains 会被另外两处同名
        // `fail2ban_status().await` 误命中——实测注入变异后守卫仍恒绿。
        let start = src.find("pub async fn fail2ban_ban(")
            .expect("手动封禁 handler 必须存在");
        let end = src.find("fn valid_jail_params")
            .expect("封禁参数校验函数必须存在");
        assert!(start < end, "函数顺序错：封禁 handler 应在参数校验之前");
        let body = &src[start..end];
        assert!(body.contains("check_heavy(&state, &s.username, \"fail2ban.ban\")"),
            "手动封禁必须接写操作限流");
        assert!(body.contains("valid_ban_target(&req.ip)?"), "必须严格校验 IP");
        assert!(body.contains("fail2ban_status().await"), "必须有重复封禁检查");
        assert!(body.contains("already_banned"), "重复封禁要有明确返回");
        assert!(body.contains("fail2ban_ban(jail, ip)"), "必须真的下发封禁");
        assert!(body.contains("unsupported(\"fail2ban.manage\")"), "能力位门不能缺");
    }
}
