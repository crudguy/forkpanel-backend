//! 防火墙的 **真实 Linux 实现（仅 ufw 后端）**（设计方案 §2.7，M5 落地）。
//!
//! ⚠️ 这是全项目最高风险模块。三条硬约束在此严格落实：
//! 1. 改规则前无条件 `snapshot()`（路由 `apply` 已调用）；
//! 2. **只管理面板自己写的规则**：规则 comment 带 `panel-managed <id>` 标记，
//!    `delete_rule` / `apply` 的幂等比对都只认这些规则，绝不删用户既有规则；
//! 3. SSH(22) 端口保护在路由层（`locks_out_ssh` + `allow_lockout_risk`）拦截。
//!
//! 本实现**只负责 ufw 后端**，要求 `ufw` 命令存在且为激活后端。其他后端由
//! `linux/mod.rs::make_firewall()` 分派：nftables 走 `firewall_nft.rs` 的 `NftFirewall`，
//! 其余未验证后端返回 `Unsupported`，不在未验证的后端上伪装成功。

use crate::cmd::{Bin, CmdOpt};
use crate::traits::*;
use async_trait::async_trait;
use panel_core::{Capability, FirewallBackend, PanelError, Result};
use std::time::Duration;

pub struct LinuxFirewall { backend: FirewallBackend }

impl LinuxFirewall {
    pub fn detect() -> Self {
        // ⚠️ ufw **优先**：本实现只支持 ufw。若按"命令是否存在"排序，
        // 在同时装有 nft/iptables 的机器上会选中一个用不了的后端，
        // 明明装了 ufw 却报不可用。
        let backend = if which("ufw") { FirewallBackend::Ufw }
            else if which("nft") { FirewallBackend::Nftables }
            else if which("iptables") { FirewallBackend::Iptables }
            else if which("firewall-cmd") { FirewallBackend::Firewalld }
            else { FirewallBackend::None };
        Self { backend }
    }

    async fn ufw(&self, args: &[&str], timeout: Duration) -> Result<crate::cmd::CmdOutput> {
        // ufw 把规则持久化到 /etc/ufw/*.rules 与 /etc/default/ufw：硬化单元下这些目录
        // 只读，直接调会 EROFS，统一走特权写出口（非只读环境直调，行为不变）。
        crate::cmd::run_privileged_write(Bin::Ufw, args, CmdOpt { timeout, ..Default::default() }).await
    }

    fn ensure_ufw(&self) -> Result<()> {
        if self.backend != FirewallBackend::Ufw {
            return Err(PanelError::Unsupported("firewall: 仅 ufw 后端支持，当前后端不可用"));
        }
        Ok(())
    }
}

/// 安全 PATH 内查找二进制是否**可执行**。
///
/// 与 `providers::which` 走同一判据（`cmd::is_executable_file`）：普通文件 + 有执行位。
/// 原先这里自己拼了一份 `is_file()` 检查，与 `providers::which` 那份逐字重复——两处一旦
/// 漂移，就会出现「防火墙认 nft 可用、容器不认」这类怪现象。
fn which(name: &str) -> bool {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/local/sbin", "/usr/local/bin"]
        .iter()
        .any(|d| crate::cmd::is_executable_file(&std::path::Path::new(d).join(name)))
}

/// 单条原始规则（来自 `ufw status numbered` 解析）
struct RawRule {
    /// `ufw status numbered` 给出的**真实编号**。
    /// ⚠️ 删除必须用它：过滤后的数组下标 ≠ ufw 编号（表头/表尾/v6 行都会被跳过），
    ///    用下标调 `ufw delete N` 会删掉**别的**规则。
    num: Option<u32>,
    to: String,
    action: String,     // ALLOW / DENY / REJECT
    dir: String,        // IN / OUT
    from: String,       // Anywhere 或 CIDR
    comment: Option<String>,
}

/// 解析 `ufw status [numbered]` 的规则行。
///
/// 兼容两种格式：`[ 1] 22/tcp ALLOW IN Anywhere # comment` 与无编号的 `22/tcp ALLOW IN Anywhere`。
/// 无法识别的行（表头、分割线、v6 行）一律跳过——正因为会跳过，**索引绝不能当编号用**。
fn parse_status(text: &str) -> Vec<RawRule> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        // 剥离 `[ N]` 编号前缀
        let (num, rest) = match line.strip_prefix('[').and_then(|l| l.split_once(']')) {
            Some((n, r)) => (n.trim().parse::<u32>().ok(), r.trim()),
            None => (None, line),
        };
        // 拆 comment：'#' 之后是注释
        let (rule_part, comment) = match rest.split_once('#') {
            Some((r, c)) => (r.trim(), Some(c.trim().to_string())),
            None => (rest.trim(), None),
        };
        let t: Vec<&str> = rule_part.split_whitespace().collect();
        // 形如 `22/tcp  ALLOW IN  Anywhere` 至少 4 段
        if t.len() < 4 { continue; }
        let action = t[1];
        let dir = t[2];
        if !matches!(action, "ALLOW" | "DENY" | "REJECT") { continue; }
        if !matches!(dir, "IN" | "OUT") { continue; }
        out.push(RawRule {
            num,
            to: t[0].to_string(),
            action: action.to_string(),
            dir: dir.to_string(),
            from: t[3].to_string(),
            comment,
        });
    }
    out
}

/// 面板自有规则的编号，**逆序**返回（从大到小删除，避免删一条后编号整体前移）。
async fn panel_rule_numbers(fw: &LinuxFirewall) -> Result<Vec<u32>> {
    let out = fw.ufw(&["status", "numbered"], Duration::from_secs(10)).await?;
    let mut nums: Vec<u32> = parse_status(&out.stdout).into_iter()
        .filter(|r| r.comment.as_deref().map(|c| c.contains("panel-managed")).unwrap_or(false))
        .filter_map(|r| r.num)
        .collect();
    nums.sort_unstable_by(|a, b| b.cmp(a));
    Ok(nums)
}

/// 删除单条编号规则。`--force` 避免 ufw 在非交互下等待确认而挂住。
async fn delete_number(fw: &LinuxFirewall, n: u32) -> Result<()> {
    let num = n.to_string();
    let out = fw.ufw(&["--force", "delete", &num], Duration::from_secs(15)).await?;
    if out.code != Some(0) {
        return Err(PanelError::Command { bin: "ufw".into(), detail: panel_core::sanitize::stderr(&out.stderr) });
    }
    Ok(())
}

/// 从 comment 提取面板规则 id（`panel-managed <id> ...`）
fn panel_id(comment: &Option<String>) -> Option<String> {
    let c = comment.as_ref()?;
    let rest = c.strip_prefix("panel-managed")?.trim();
    let id = rest.split_whitespace().next()?;
    if id.is_empty() { None } else { Some(id.to_string()) }
}

/// 解析 `ufw status` 的 `To` 列（`<port>/<proto>`、`Anywhere`、`<a>:<b>/<proto>`）
/// → (端口规格, 协议)。协议是 `FirewallRule.protocol` 字段（PortSpec 本身不携带协议）。
fn parse_to(to: &str) -> (PortSpec, Protocol) {
    if to == "Anywhere" { return (PortSpec::All, Protocol::Any); }
    let (ports, proto) = match to.split_once('/') {
        Some((p, pr)) => (p, proto_from(pr)),
        None => (to, Protocol::Tcp),
    };
    if let Some((a, b)) = ports.split_once(':') {
        if let (Ok(a), Ok(b)) = (a.parse::<u16>(), b.parse::<u16>()) {
            return (PortSpec::Range(a, b), proto);
        }
    }
    if let Ok(p) = ports.parse::<u16>() {
        (PortSpec::Single(p), proto)
    } else {
        (PortSpec::All, proto)
    }
}

fn proto_from(s: &str) -> Protocol {
    match s.to_ascii_lowercase().as_str() {
        "udp" => Protocol::Udp,
        "icmp" => Protocol::Icmp,
        "any" => Protocol::Any,
        _ => Protocol::Tcp,
    }
}

/// 把端口规格渲染成 ufw 可接受的参数片段（不含协议）。
/// ufw 接受逗号分隔的「端口 / 区间」混合，如 `80,443,8000:8100`，
/// 因此 List 直接递归拼接即可在单条规则内表达混合规格（此前被 silently 丢弃）。
fn port_to_arg(spec: &PortSpec) -> String {
    match spec {
        PortSpec::Single(x) => format!("{x}"),
        PortSpec::Range(a, b) => format!("{a}:{b}"),
        PortSpec::List(v) => v.iter().map(port_to_arg).collect::<Vec<_>>().join(","),
        PortSpec::All => "all".into(),
    }
}

fn action_from(s: &str) -> Action {
    match s {
        "DENY" => Action::Deny,
        "REJECT" => Action::Reject,
        _ => Action::Allow,
    }
}

fn gen_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("p{:x}", nanos)
}

#[async_trait]
impl FirewallProvider for LinuxFirewall {
    fn backend(&self) -> FirewallBackend { self.backend }

    fn capability(&self) -> Capability {
        match self.backend {
            // 只有 ufw 真能跑。其余后端报 no —— 否则前端显示"支持"，
            // 用户一点删除才收到 501，是典型的"能力位撒谎"。
            FirewallBackend::Ufw => Capability::yes("ufw"),
            FirewallBackend::None => Capability::no("binary_missing"),
            // reason 是**机器码**（契约里是闭合 enum），中文说明由 UI 侧映射；
            // 把整句中文塞进 reason 会让按枚举分支的前端落到未知值。
            FirewallBackend::Nftables => Capability::no("nftables_detected"),
            FirewallBackend::Iptables => Capability::no("iptables_detected"),
            FirewallBackend::Firewalld => Capability::no("firewalld_detected"),
        }
    }

    async fn is_active(&self) -> Result<bool> {
        self.ensure_ufw()?;
        let out = self.ufw(&["status"], Duration::from_secs(10)).await?;
        Ok(out.stdout.lines().next().map(|l| l.to_ascii_lowercase().contains("active")).unwrap_or(false))
    }

    async fn set_active(&self, active: bool) -> Result<()> {
        self.ensure_ufw()?;
        if active {
            // 白名单模型：migrate 内部先钉死默认拒绝、再删旧 deny（顺序不能反，
            // 否则删 deny 到切默认策略之间会出现端口临时放开的窗口）。
            self.migrate_to_allowlist().await?;
        }
        let args: &[&str] = if active { &["--force", "enable"] } else { &["disable"] };
        let out = self.ufw(args, Duration::from_secs(20)).await?;
        if out.code != Some(0) {
            return Err(PanelError::Command { bin: "ufw".into(), detail: panel_core::sanitize::stderr(&out.stderr) });
        }
        Ok(())
    }

    async fn migrate_to_allowlist(&self) -> Result<usize> {
        self.ensure_ufw()?;
        // ① 先把默认入站策略钉死为拒绝，再删面板旧 deny。
        // 反向顺序（先删 deny 再切默认策略）会在两步之间把原本被封的端口临时放开：
        // ufw 被用户设成 default allow 时尤其危险，这段窗口足以被扫描到。
        let out = self.ufw(&["default", "deny", "incoming"], Duration::from_secs(15)).await?;
        if out.code != Some(0) {
            return Err(PanelError::Command {
                bin: "ufw".into(),
                detail: panel_core::sanitize::stderr(&out.stderr),
            });
        }
        // ② 删除面板自己写的旧 deny/reject：白名单模型下「不在 allow 列表」就是禁用，
        // 不再需要封禁规则。用户手写规则没有 panel-managed 标记，绝不碰。
        let out = self.ufw(&["status", "numbered"], Duration::from_secs(10)).await?;
        if out.code != Some(0) { return Ok(0) }
        let mut nums: Vec<u32> = parse_status(&out.stdout).into_iter()
            .filter(|r| r.comment.as_deref().map(|c| c.contains("panel-managed")).unwrap_or(false))
            .filter(|r| matches!(r.action.as_str(), "DENY" | "REJECT"))
            .filter_map(|r| r.num)
            .collect();
        nums.sort_unstable_by(|a, b| b.cmp(a));
        for n in &nums { delete_number(self, *n).await?; }
        Ok(nums.len())
    }

    async fn list_rules(&self) -> Result<Vec<FirewallRule>> {
        self.ensure_ufw()?;
        // 必须用 numbered：删除要靠这里的编号，否则会删错规则
        let out = self.ufw(&["status", "numbered"], Duration::from_secs(10)).await?;
        let raw = parse_status(&out.stdout);
        Ok(raw.into_iter().enumerate().map(|(i, r)| {
            let id = panel_id(&r.comment)
                .unwrap_or_else(|| format!("rule-{}", r.num.unwrap_or(i as u32 + 1)));
            let panel_managed = r.comment.as_deref().map(|c| c.contains("panel-managed")).unwrap_or(false);
            let (ports, proto) = parse_to(&r.to);
            FirewallRule {
                id,
                ports,
                protocol: proto,
                action: action_from(&r.action),
                direction: if r.dir == "OUT" { Direction::Outbound } else { Direction::Inbound },
                source_cidr: if r.from == "Anywhere" { None } else { Some(r.from) },
                comment: r.comment,
                panel_managed,
            }
        }).collect())
    }

    async fn inbound_state(&self) -> Result<InboundState> {
        self.ensure_ufw()?;
        // 默认策略来自 `ufw status verbose`，不读 /etc/default/ufw（那是敏感文件，只读
        // 白名单明确禁止）。命令失败 / 未激活（无 Default 行）时返回 None，如实说读不到，
        // 绝不猜「放行」——ufw 的真实默认是 deny(incoming)，猜错会让用户把端口暴露出去。
        let out = self.ufw(&["status", "verbose"], Duration::from_secs(10)).await?;
        let default_policy = if out.code == Some(0) {
            parse_ufw_incoming_policy(&out.stdout)
        } else {
            None
        };
        let listening_ports = match crate::linux::ssh_port::probe_public_listening().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[warn] firewall inbound_state(ufw): 读取本机监听端口失败: {e}");
                Vec::new()
            }
        };
        Ok(InboundState { default_policy, listening_ports })
    }

    async fn apply(&self, plan: RulePlan) -> Result<ApplyReport> {
        self.ensure_ufw()?;
        // 现状：只取面板自有规则，**仅用于幂等判定**。
        // ⚠ F-20：apply 是追加语义，绝不删既有规则；删除只走 delete_rule(id)。
        //   只认带 `panel-managed` 标记的规则，绝不碰用户既有规则。
        let existing = panel_rules_with_nums(self).await?;
        let existing_rules: Vec<FirewallRule> =
            existing.iter().map(|(_, r)| r.clone()).collect();

        // 白名单模型：provider 只写 allow，绝不写 deny/reject。
        let rules: Vec<FirewallRule> = plan.rules.into_iter()
            .filter(|r| r.action == Action::Allow)
            .collect();

        // 唯一事实源：plan_additions 只回答「要加哪几条」，永不产出「要删什么」。
        let additions = plan_additions(&existing_rules, &rules);
        let unchanged = rules.len() - additions.len();
        let mut added = 0;
        // apply 不再删除任何规则：removed 恒 0（保留字段以维持 ApplyReport 结构稳定）。
        // 失败也不吞成 warning（权限不足必须让上层回滚），见下方 return Err。
        let removed = 0;
        let warnings = Vec::new();

        for i in additions {
            let rule = &rules[i];
            // 用路由层下发的确定性 id（auto-allow / wl-sweep 需要跨次幂等）；
            // 只有空 id 才临时生成。此前无条件 gen_id 会让同一个逻辑规则每次换 id，
            // 上层按 id 判「已存在」永远为假，重复启用会不断堆规则。
            let id = if rule.id.trim().is_empty() { gen_id() } else { rule.id.clone() };
            let comment = format!("panel-managed {} {}",
                id, rule.comment.clone().unwrap_or_default().trim());
            let mut args: Vec<String> = Vec::new();
            // 封禁插到 ufw 规则表最前，否则被既有 allow 截胡，形成「报已封禁但实际没封」。
            for p in ufw_write_prefix(rule.action) { args.push((*p).into()); }
            args.push(match rule.action { Action::Deny => "deny", Action::Reject => "reject", _ => "allow" }.into());
            let port = port_to_arg(&rule.ports);
            match &rule.ports {
                PortSpec::All => args.push("in".into()),
                _ => args.push(format!("{port}/{}", proto_str(rule.protocol))),
            }
            if let Some(src) = &rule.source_cidr {
                args.push("from".into());
                args.push(src.clone());
            }
            args.push("comment".into());
            args.push(comment);
            let sargs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            let out = self.ufw(&sargs, Duration::from_secs(20)).await?;
            if out.code == Some(0) {
                added += 1;
            } else {
                // ufw 真实失败（最常见：非 root / 无 CAP_NET_ADMIN 报 Operation not permitted）。
                // 必须返回 Err 而非 "Ok + warning"——否则是假成功：上层以为规则已生效，
                // 也让一致性测试的"权限不足则 skip"分支永远到不了（此前 CI 恒红的根因）。
                // API 路由已对 Err 做回滚 + 返回错误（见 panel-api firewall.rs）。
                return Err(PanelError::Command {
                    bin: "ufw".into(),
                    detail: format!("add {} 失败: {}", rule.id, panel_core::sanitize::stderr(&out.stderr)),
                });
            }
        }

        Ok(ApplyReport { added, removed, unchanged, warnings })
    }

    async fn delete_rule(&self, id: &str) -> Result<()> {
        self.ensure_ufw()?;
        let out = self.ufw(&["status", "numbered"], Duration::from_secs(10)).await?;
        let target = parse_status(&out.stdout).into_iter()
            .find(|r| {
                // 两种 id 都要能匹配：面板标记里的真实 id，或按编号回退的 rule-N
                panel_id(&r.comment).as_deref() == Some(id)
                    || r.num.map(|n| format!("rule-{n}")).as_deref() == Some(id)
            })
            .ok_or_else(|| PanelError::NotFound(format!("firewall rule `{id}`")))?;

        // 三条硬约束之二：绝不删用户自己加的规则
        if !target.comment.as_deref().map(|c| c.contains("panel-managed")).unwrap_or(false) {
            return Err(PanelError::PermissionDenied("只允许删除面板自己创建的规则"));
        }

        let n = target.num
            .ok_or_else(|| PanelError::Internal("ufw 未返回规则编号，拒绝按猜测删除".into()))?;
        delete_number(self, n).await
    }

    async fn snapshot(&self) -> Result<Vec<u8>> {
        self.ensure_ufw()?;
        let out = self.ufw(&["status"], Duration::from_secs(10)).await?;
        Ok(out.stdout.into_bytes())
    }

    async fn restore_snapshot(&self, data: &[u8]) -> Result<()> {
        self.ensure_ufw()?;
        let text = String::from_utf8_lossy(data);
        let snap_rules: Vec<FirewallRule> = parse_status(&text).into_iter().filter_map(|r| {
            if !r.comment.as_deref().map(|c| c.contains("panel-managed")).unwrap_or(false) { return None; }
            let (ports, proto) = parse_to(&r.to);
            Some(FirewallRule {
                id: panel_id(&r.comment).unwrap_or_default(),
                ports,
                protocol: proto,
                action: action_from(&r.action),
                direction: if r.dir == "OUT" { Direction::Outbound } else { Direction::Inbound },
                source_cidr: if r.from == "Anywhere" { None } else { Some(r.from) },
                comment: r.comment,
                panel_managed: true,
            })
        }).collect();
        // 白名单模型：旧快照里的 deny/reject 不再重放。
        let snap_rules: Vec<FirewallRule> = snap_rules.into_iter()
            .filter(|r| r.action == Action::Allow)
            .collect();
        // 清掉当前面板自有规则，再按快照重建（同样按真实编号逆序删）。
        // ⚠ 回滚的每一步都必须冒泡：此前 `let _ =` 吞掉失败，路由层会报「已回滚」，
        //   实际防火墙停在半应用态（假回滚）。
        let nums = panel_rule_numbers(self).await.map_err(|e| PanelError::Command {
            bin: "ufw".into(),
            detail: format!("回滚读取面板规则编号失败: {e}"),
        })?;
        for n in nums {
            delete_number(self, n).await.map_err(|e| PanelError::Command {
                bin: "ufw".into(),
                detail: format!("回滚删除规则 #{n} 失败: {e}"),
            })?;
        }
        for rule in &snap_rules {
            // 快照里的 id 必须原样还原：否则回滚后上层按旧 id 找不到规则，
            // 后续删除/幂等判定全部失效。
            let id = if rule.id.trim().is_empty() { gen_id() } else { rule.id.clone() };
            let comment = format!("panel-managed {} {}", id,
                rule.comment.clone().unwrap_or_default().trim());
            let mut args: Vec<String> = vec![match rule.action { Action::Deny => "deny", Action::Reject => "reject", _ => "allow" }.into()];
            let port = port_to_arg(&rule.ports);
            match &rule.ports {
                PortSpec::All => args.push("in".into()),
                _ => args.push(format!("{port}/{}", proto_str(rule.protocol))),
            }
            if let Some(src) = &rule.source_cidr { args.push("from".into()); args.push(src.clone()); }
            args.push("comment".into());
            args.push(comment);
            let sargs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            let out = self.ufw(&sargs, Duration::from_secs(20)).await.map_err(|e| PanelError::Command {
                bin: "ufw".into(),
                detail: format!("回滚重放规则 {id} 失败: {e}"),
            })?;
            if out.code != Some(0) {
                return Err(PanelError::Command {
                    bin: "ufw".into(),
                    detail: format!("回滚重放规则 {id} 失败: {}", panel_core::sanitize::stderr(&out.stderr)),
                });
            }
        }
        Ok(())
    }

    fn fail2ban_capability(&self) -> Capability {
        // fail2ban 与防火墙后端正交，统一委托共享实现（见 fail2ban.rs）。
        super::fail2ban::Fail2ban::capability()
    }

    async fn fail2ban_status(&self) -> Result<Fail2banStatus> {
        super::fail2ban::Fail2ban::status().await
    }

    async fn fail2ban_set_jail(&self, name: &str, enabled: bool) -> Result<()> {
        super::fail2ban::Fail2ban::set_jail(name, enabled).await
    }

    async fn fail2ban_unban(&self, jail: &str, ip: &str) -> Result<()> {
        super::fail2ban::Fail2ban::unban(jail, ip).await
    }

    async fn fail2ban_ban(&self, jail: &str, ip: &str) -> Result<()> {
        super::fail2ban::Fail2ban::ban(jail, ip).await
    }
    async fn fail2ban_get_params(&self, jail: &str) -> Result<(i64, i64, i64)> {
        super::fail2ban::Fail2ban::get_params(jail).await
    }
    async fn fail2ban_set_params(
        &self, jail: &str, maxretry: i64, bantime: i64, findtime: i64,
    ) -> Result<()> {
        super::fail2ban::Fail2ban::set_params(jail, maxretry, bantime, findtime).await
    }
}

/// 列出当前**面板自有**规则及其 ufw 真实编号（幂等判定用）。
/// 只认带 `panel-managed` 标记的规则，绝不碰用户既有规则。
/// 作为自由函数（同模块可访问 LinuxFirewall 的私有 `ufw`）以避免塞进 trait impl。
async fn panel_rules_with_nums(fw: &LinuxFirewall) -> Result<Vec<(u32, FirewallRule)>> {
    let out = fw.ufw(&["status", "numbered"], Duration::from_secs(10)).await?;
    let raw = parse_status(&out.stdout);
    let mut v = Vec::new();
    for r in raw {
        if !r.comment.as_deref().map(|c| c.contains("panel-managed")).unwrap_or(false) { continue; }
        let num = match r.num { Some(n) => n, None => continue };
        let id = panel_id(&r.comment).unwrap_or_else(|| format!("rule-{}", num));
        let (ports, proto) = parse_to(&r.to);
        v.push((num, FirewallRule {
            id,
            ports,
            protocol: proto,
            action: action_from(&r.action),
            direction: if r.dir == "OUT" { Direction::Outbound } else { Direction::Inbound },
            source_cidr: if r.from == "Anywhere" { None } else { Some(r.from) },
            comment: r.comment,
            panel_managed: true,
        }));
    }
    Ok(v)
}

fn proto_str(p: Protocol) -> &'static str {
    match p { Protocol::Udp => "udp", Protocol::Icmp => "icmp", Protocol::Any => "any", _ => "tcp" }
}

/// 从 `ufw status verbose` 解析入站默认策略。
///
/// ufw 的行业默认是 `deny (incoming)`——即「不显式 allow 即禁用」，与面板 nft
/// 后端的 `policy drop` 语义一致。面板此前没上报这个值，前端只能显示「读不到」，
/// 删除放行规则时文案还写死「默认放行」，在 ufw 机器上完全说反。
///
/// 真实输出（status active）：
///   `Default: deny (incoming), allow (outgoing), disabled (routed)`
/// status inactive 时没有 Default 行 → 返回 None（未启用就没有生效的默认策略，如实说不知道）。
/// 只认 `incoming` 那一段，不能把 outgoing 的 allow 误当入站放行。
fn parse_ufw_incoming_policy(text: &str) -> Option<String> {
    let line = text.lines()
        .find(|l| l.trim_start().starts_with("Default:"))?;
    // 必须先剥掉 `Default:` 标签再按逗号分段：否则第一段是 `Default: deny (incoming)`，
    // 取首个 token 会得到 `Default:` 而不是策略值（曾因此解析恒 None）。
    let rest = line.trim_start().strip_prefix("Default:")?.trim();
    let incoming = rest.split(',')
        .map(|seg| seg.trim())
        .find(|seg| seg.contains("(incoming)"))?;
    let policy = incoming.split_whitespace().next()?;
    match policy.to_ascii_lowercase().as_str() {
        "deny" | "reject" | "allow" => Some(policy.to_ascii_lowercase()),
        _ => None,
    }
}

/// ufw 与 nft 同样是顺序匹配：封禁必须插到第 1 条，追加到末尾会被既有 allow 遮蔽。
/// 放行保持追加语义（F-20：apply 不删既有规则）。
///
/// 方案 C（封禁不碰本机回环）由 ufw 自身的规则分层保证，无需面板加前缀：
/// `ufw insert 1` 只插到 `ufw-user-input` 链首，而发行版默认的
/// `/etc/ufw/before.rules` 在该链之前已有 `-A ufw-before-input -i lo -j ACCEPT`。
/// 本机访问 127.0.0.1 / ::1 / 本机公网 IP 的包先命中这条 ACCEPT，
/// 后面的面板 deny/reject 看不到——与 nft 的 `iifname != "lo"` 等价。
/// 面板不修改 before.rules（只读敏感文件），用户若自行移除该行则不在面板保证范围内。
fn ufw_write_prefix(action: Action) -> &'static [&'static str] {
    if matches!(action, Action::Deny | Action::Reject) { &["insert", "1"] } else { &[] }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ufw_deny_inserts_at_head() {
        assert_eq!(ufw_write_prefix(Action::Deny), &["insert", "1"]);
        assert_eq!(ufw_write_prefix(Action::Reject), &["insert", "1"]);
        assert!(ufw_write_prefix(Action::Allow).is_empty(), "放行保持追加");
    }

    #[test]
    fn ufw_apply_routes_deny_to_insert() {
        let src = panel_testutil::production_source(include_str!("firewall.rs"));
        let start = src.find("async fn apply").expect("apply 必须存在");
        let end = src.find("async fn delete_rule").expect("apply 之后应有 delete_rule");
        let body = &src[start..end];
        assert!(body.contains("ufw_write_prefix(rule.action"), "ufw apply 必须按动作分流");
    }

    /// 幂等身份必须用路由层下发的 id：无条件 gen_id 会让 auto-allow / wl-sweep
    /// 每次换 id，上层按 id 判「已存在」永远为假，重复启用会不断堆规则。
    #[test]
    fn ufw_apply_uses_the_provided_rule_id() {
        let src = panel_testutil::production_source(include_str!("firewall.rs"));
        let start = src.find("async fn apply").expect("apply 必须存在");
        let end = src.find("async fn delete_rule").expect("apply 之后应有 delete_rule");
        let body = &src[start..end];
        assert!(body.contains("if rule.id.trim().is_empty() { gen_id() } else { rule.id.clone() }"),
            "ufw apply 必须沿用下发 id，否则幂等判定失效");
    }

    /// 白名单迁移必须先钉默认拒绝、再删旧 deny。反序会在两步之间把原本被封的
    /// 端口临时放开（ufw default allow 的机器尤其危险）。
    #[test]
    fn ufw_migration_sets_default_deny_before_deleting_deny_rules() {
        let src = panel_testutil::production_source(include_str!("firewall.rs"));
        let start = src.find("async fn migrate_to_allowlist").expect("migrate 必须存在");
        let rest = &src[start..];
        let end = rest.find("async fn list_rules").expect("migrate 之后应有 list_rules");
        let body = &rest[..end];
        let at_default = body.find("\"default\", \"deny\", \"incoming\"")
            .expect("迁移必须先设置默认拒绝");
        let at_delete = body.find("delete_number")
            .expect("迁移必须删除面板旧 deny");
        assert!(at_default < at_delete, "必须先默认拒绝再删旧 deny，不能留开放窗口");
    }

    /// `ufw status numbered` 的真实输出片段（含表头、分割线、v6 行、comment）
    const SAMPLE: &str = "\
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 22/tcp (v6)                ALLOW IN    Anywhere (v6)
[ 3] 8080/tcp                   ALLOW IN    Anywhere                   # panel-managed p1 web
[ 4] 9000:9100/tcp              ALLOW IN    10.0.0.0/8                 # panel-managed p2
";

    /// 回归测试：删除曾误用**过滤后的数组下标**当 ufw 编号。
    /// 表头/v6 行被跳过，下标与编号就此错位 —— `ufw delete N` 会删掉别的规则。
    #[test]
    fn numbers_come_from_ufw_not_from_row_index() {
        let raw = parse_status(SAMPLE);
        assert_eq!(raw.len(), 3, "表头、分割线、v6 行都应被跳过");
        assert_eq!(raw[0].num, Some(1));
        assert_eq!(raw[1].num, Some(3), "必须是 ufw 自己的编号 3，不是下标 1");
        assert_eq!(raw[2].num, Some(4), "必须是 ufw 自己的编号 4，不是下标 2");
    }

    #[test]
    fn unnumbered_status_still_parses() {
        let raw = parse_status("80/tcp ALLOW IN Anywhere\n443/udp ALLOW IN Anywhere\n");
        assert_eq!(raw.len(), 2);
        assert!(raw.iter().all(|r| r.num.is_none()), "无编号格式不应凭空造编号");
    }

    #[test]
    fn panel_id_extracts_rule_id() {
        assert_eq!(panel_id(&Some("panel-managed p1 web".into())).as_deref(), Some("p1"));
        assert_eq!(panel_id(&Some("panel-managed p2".into())).as_deref(), Some("p2"));
        // 用户自建规则没有面板 id
        assert_eq!(panel_id(&Some("my own rule".into())), None);
        assert_eq!(panel_id(&None), None);
    }

    #[test]
    fn panel_rules_are_identified_by_mark() {
        let raw = parse_status(SAMPLE);
        let managed: Vec<u32> = raw.iter()
            .filter(|r| r.comment.as_deref().map(|c| c.contains("panel-managed")).unwrap_or(false))
            .filter_map(|r| r.num).collect();
        // 只认带标记的两条，绝不碰第 1 条（用户自己的 SSH 放行规则）
        assert_eq!(managed, vec![3, 4]);
    }

    #[test]
    fn port_and_proto_parsing() {
        assert!(matches!(parse_to("22/tcp").0, PortSpec::Single(22)));
        assert!(matches!(parse_to("22/tcp").1, Protocol::Tcp));
        assert!(matches!(parse_to("9000:9100/tcp").0, PortSpec::Range(9000, 9100)));
        assert!(matches!(parse_to("53/udp").1, Protocol::Udp));
        assert!(matches!(parse_to("Anywhere").0, PortSpec::All));
    }

    /// 能力位不能撒谎：只支持 ufw，其余后端必须报不支持，
    /// 否则前端显示"可用"、用户一点就收到 501。
    #[test]
    fn capability_is_honest_about_unsupported_backends() {
        assert!(LinuxFirewall { backend: FirewallBackend::Ufw }.capability().supported);
        for b in [FirewallBackend::Nftables, FirewallBackend::Iptables,
                  FirewallBackend::Firewalld, FirewallBackend::None] {
            assert!(!LinuxFirewall { backend: b }.capability().supported,
                    "{b:?} 不应报为支持");
        }
    }

    #[test]
    fn ufw_incoming_policy_parsed_from_status_verbose() {
        // ufw 真实默认是 deny(incoming)；必须取 incoming 段，不能被 outgoing 的 allow 截胡。
        assert_eq!(
            parse_ufw_incoming_policy(
                "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"),
            Some("deny".into()));
        assert_eq!(
            parse_ufw_incoming_policy("Default: allow (incoming), deny (outgoing)\n"),
            Some("allow".into()));
        assert_eq!(
            parse_ufw_incoming_policy("Default: reject (incoming)\n"),
            Some("reject".into()));
        // 未激活 / 没有 Default 行 / 未知值 → 读不到，不猜放行。
        assert_eq!(parse_ufw_incoming_policy("Status: inactive\n"), None);
        assert_eq!(parse_ufw_incoming_policy(""), None);
        assert_eq!(parse_ufw_incoming_policy("Default: allow (outgoing)\n"), None);
        assert_eq!(parse_ufw_incoming_policy("Default: weird (incoming)\n"), None);
    }

    /// 接线守卫：纯函数写了没人用就是假绿。判据剔注释后必须命中 ufw 后端
    /// 真实实现的 inbound_state，且确实调 `ufw status verbose` 而非读敏感文件。
    #[test]
    fn ufw_inbound_state_is_wired_and_never_reads_sensitive_file() {
        let src = panel_testutil::production_source(include_str!("firewall.rs"));
        let body = src.split("async fn inbound_state").nth(1)
            .expect("ufw 后端必须实现 inbound_state")
            .split("async fn apply(").next().expect("结束锚点存在");
        assert!(body.contains("parse_ufw_incoming_policy("), "必须解析真实默认策略");
        assert!(body.contains("\"status\", \"verbose\""), "必须从 ufw 命令读，不猜");
        assert!(!body.contains("/etc/default/ufw"), "敏感文件禁止读取");
        assert!(body.contains("probe_public_listening()"), "监听端口须共享同一探测实现");
    }
}
