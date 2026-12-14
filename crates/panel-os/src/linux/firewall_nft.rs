//! 防火墙的 **nftables 后端（真实 Linux 实现）**（设计方案 §2.7，M5 落地）。
//!
//! 与 ufw 后端同样严格落实三条硬约束：
//! 1. 改规则前无条件 `snapshot()`（路由 `apply` 已调用）；
//! 2. **只管理面板自己写的规则**：规则 comment 带 `panel-managed <id>` 标记，
//!    `delete_rule` / `apply` 的幂等比对都只认这些规则，绝不删用户既有规则；
//! 3. SSH(22) 端口保护在路由层（`locks_out_ssh` + `allow_lockout_risk`）拦截。
//!
//! 设计要点：
//! - 专用表 `table inet panelfw` + 链 `chain input`（`policy drop`）：入站默认拒绝，
//!   端口只有「显式 allow」与「未放行即禁用」两种状态。链里预置回环与已建立连接
//!   两条基础放行，防止默认拒绝把自己锁在外面；面板不再写任何 deny/reject 规则。
//! - 命令全部经 `cmd::run`（argv 直传，不经 shell），杜绝注入；需判成败的用 `run_checked`。
//! - 能力位诚实：`nft` 二进制缺失时 `capability()` 报不支持，前端据此置灰，绝不伪造成功。
//!
//! 已知边界（如实）：
//! - `Protocol::Icmp` 渲染为 `icmp`（仅匹配 IPv4 ICMP）；IPv6 的 `icmpv6` 暂未单独建模。
//! - `Protocol::Any` 且指定端口时，兜底渲染为 `tcp dport`（nft 的 `dport` 必须依附传输层协议）。
//! - fail2ban 由独立服务管理，经共享实现 `fail2ban.rs` 接管：能力位只按
//!   `fail2ban-client` 二进制存在性判定，与本 nft 后端无因果关系（fail2ban 配
//!   nftables banaction 封禁时，fail2ban-client 照样能管理 jail 与解封）。

use crate::cmd::{Bin, CmdOpt};
use crate::traits::*;
use async_trait::async_trait;
use panel_core::{Capability, FirewallBackend, PanelError, Result};
use std::path::PathBuf;
use std::time::Duration;

const TABLE: &str = "panelfw";
const CHAIN: &str = "input";

pub struct NftFirewall {
    /// 规则持久化文件：内容是 `nft list table` 的原样输出，可被 `nft -f` 直接重放。
    /// `None` = 不持久化（单测 / 无数据目录场景）。
    persist_path: Option<PathBuf>,
}

impl NftFirewall {
    pub fn new(persist_path: Option<PathBuf>) -> Self {
        Self { persist_path }
    }

    /// 探测是否可用（仅 `nft` 二进制存在时启用）。
    pub fn available() -> bool {
        Bin::Nft.available()
    }

    /// 实际命令执行（不校验退出码，供「删一条/查表」这类允许失败的步骤用）。
    async fn nft(&self, args: &[&str], timeout: Duration) -> Result<crate::cmd::CmdOutput> {
        crate::cmd::run(Bin::Nft, args, CmdOpt { timeout, ..Default::default() }).await
    }

    /// 需判成败的命令（建表、加规则），失败即报错。
    async fn nft_checked(&self, args: &[&str], timeout: Duration) -> Result<crate::cmd::CmdOutput> {
        crate::cmd::run_checked(Bin::Nft, args, CmdOpt { timeout, ..Default::default() }).await
    }

    fn ensure_nft(&self) -> Result<()> {
        if !Bin::Nft.available() {
            return Err(PanelError::Unsupported("firewall: 需要 nft 命令（当前后端不可用）"));
        }
        Ok(())
    }

    /// 确保面板专用表与链存在（幂等）。`add table` 幂等；链用 `run` 忽略已存在错误。
    async fn ensure_table(&self) -> Result<()> {
        self.nft_checked(
            &["add", "table", "inet", TABLE],
            Duration::from_secs(10),
        ).await?;
        // 链定义含 `{}` 与 `;`，作为多个 argv token 传入（argv 直传，不经 shell）。
        let _ = self.nft(
            &[
                "add", "chain", "inet", TABLE, CHAIN,
                "{", "type", "filter", "hook", "input", "priority", "0", ";", "policy", "drop", ";", "}",
            ],
            Duration::from_secs(10),
        ).await;
        self.ensure_baseline_rules().await
    }

    /// 默认拒绝下的两条基础放行：本机回环 + 已建立/相关连接。
    /// 幂等：按 comment 标记检查，已存在则不重复写；标记不带 `panel-managed`，
    /// 因此不会被 `parse_panel_rules` 当成面板规则展示或删除。
    async fn ensure_baseline_rules(&self) -> Result<()> {
        let out = self.nft(&["-a", "list", "table", "inet", TABLE], Duration::from_secs(10)).await?;
        let text = if out.code == Some(0) { out.stdout.as_str() } else { "" };
        for (marker, expr) in [
            ("panel-baseline lo", "iifname \"lo\" accept"),
            ("panel-baseline est", "ct state established,related accept"),
        ] {
            if text.contains(marker) { continue }
            let rule = format!("{expr} comment \"{marker}\"");
            self.nft_checked(
                &["add", "rule", "inet", TABLE, CHAIN, rule.as_str()],
                Duration::from_secs(15),
            ).await?;
        }
        Ok(())
    }

    /// 解析当前面板链里的规则（含 handle 与 comment），只返回带 `panel-managed` 标记者。
    async fn list_panel_handles(&self) -> Result<Vec<(u32, String, String)>> {
        let out = self.nft(&["-a", "list", "table", "inet", TABLE], Duration::from_secs(10)).await?;
        if out.code != Some(0) {
            return Ok(vec![]); // 表不存在 → 空（不是错误）
        }
        Ok(parse_panel_rules(&out.stdout))
    }

    /// 把当前内核态规则落到 `persist_path`（`nft list table` 的输出本身就能被 `nft -f` 重放）。
    /// 表不存在（已停用）时删除文件——否则下次启动会把"已停用"恢复成启用。
    async fn persist(&self) -> Result<()> {
        let Some(path) = &self.persist_path else { return Ok(()) };
        let out = self.nft(&["list", "table", "inet", TABLE], Duration::from_secs(10)).await?;

        if out.code != Some(0) {
            match tokio::fs::remove_file(path).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(PanelError::Internal(
                    format!("删除持久化文件 {} 失败: {e}", path.display()))),
            }
            return Ok(());
        }

        let Some(dir) = path.parent() else {
            return Err(PanelError::Internal(format!("持久化路径无父目录: {}", path.display())));
        };
        tokio::fs::create_dir_all(dir).await.map_err(|e| PanelError::Internal(
            format!("创建目录 {} 失败: {e}", dir.display())))?;

        // 先写临时文件再 rename：写到一半掉电不会留下半截脚本（半截 = 下次启动校验失败）
        let tmp = path.with_extension("nft.tmp");
        tokio::fs::write(&tmp, &out.stdout).await.map_err(|e| PanelError::Internal(
            format!("写入 {} 失败: {e}", tmp.display())))?;
        tokio::fs::rename(&tmp, path).await.map_err(|e| PanelError::Internal(
            format!("rename {} → {} 失败: {e}", tmp.display(), path.display())))?;
        Ok(())
    }

    /// 落盘失败不让主操作失败（规则已在内核生效），但必须留痕——绝不静默。
    async fn persist_warn(&self, op: &str) {
        if let Err(e) = self.persist().await {
            eprintln!("[warn] firewall {op}: 操作已生效，但规则持久化失败（重启后会丢失）: {e}");
        }
    }

    /// 存量规则迁移到白名单模型：删表重建为 `policy drop`，只重放 panel-managed 的
    /// allow 规则。旧 deny/reject 直接丢弃；被它们完全覆盖的 allow 也不再重放
    /// （那些端口本来就是禁用状态）。
    ///
    /// 安全边界：如果 `panelfw/input` 链里出现既非 panel-managed、也非基础放行标记
    /// 的规则，说明有用户手写规则，拒绝迁移并明确报错——绝不借"重建链"删用户规则。
    /// 幂等：策略已是 drop 且没有面板 deny/reject 时零写入。
    async fn migrate_to_allowlist(&self) -> Result<usize> {
        let out = self.nft(&["-a", "list", "table", "inet", TABLE], Duration::from_secs(10)).await?;
        if out.code != Some(0) { return Ok(0) }
        let text = out.stdout.as_str();
        let policy = parse_chain_policy(text).unwrap_or_default();
        let panel: Vec<(u32, String, FirewallRule)> = parse_panel_rules(text)
            .into_iter()
            .filter_map(|(h, c, e)| to_rule((h, c.clone(), e)).map(|r| (h, c, r)))
            .collect();
        let legacy = panel.iter().filter(|(_, _, r)| matches!(r.action, Action::Deny | Action::Reject)).count();
        if policy == "drop" && legacy == 0 { return Ok(0) }

        // 检查链内是否有不属于面板的基础/托管规则；有则拒绝迁移。
        for line in text.lines() {
            let t = line.trim();
            if !t.contains("# handle ") { continue }
            let is_panel = t.contains("panel-managed");
            let is_baseline = t.contains("panel-baseline");
            if !is_panel && !is_baseline {
                return Err(PanelError::Validation {
                    field: "firewall",
                    reason: "面板链内有手写规则，无法安全迁移到白名单模型；请先手动删除这些规则".into(),
                });
            }
        }

        let blockers: Vec<&FirewallRule> = panel.iter()
            .map(|(_, _, r)| r)
            .filter(|r| matches!(r.action, Action::Deny | Action::Reject))
            .collect();
        let keep: Vec<&FirewallRule> = panel.iter()
            .map(|(_, _, r)| r)
            .filter(|r| r.action == Action::Allow)
            .filter(|r| !blockers.iter().any(|b| rule_fully_blocks(b, r)))
            .collect();

        let _ = self.nft(&["delete", "table", "inet", TABLE], Duration::from_secs(10)).await;
        self.ensure_table().await?;
        for rule in keep {
            let id = rule.id.clone();
            let expr = render_rule(rule, &id);
            self.nft_checked(
                &["add", "rule", "inet", TABLE, CHAIN, expr.as_str()],
                Duration::from_secs(20),
            ).await?;
        }
        self.persist_warn("migrate_to_allowlist").await;
        Ok(legacy)
    }
}

#[async_trait]
impl FirewallProvider for NftFirewall {
    fn backend(&self) -> FirewallBackend {
        FirewallBackend::Nftables
    }

    fn capability(&self) -> Capability {
        if Bin::Nft.available() {
            Capability::yes("nft")
        } else {
            Capability::no("binary_missing")
        }
    }

    async fn is_active(&self) -> Result<bool> {
        self.ensure_nft()?;
        let out = self.nft(&["list", "table", "inet", TABLE], Duration::from_secs(10)).await?;
        Ok(out.code == Some(0))
    }

    async fn migrate_to_allowlist(&self) -> Result<usize> {
        NftFirewall::migrate_to_allowlist(self).await
    }

    async fn set_active(&self, active: bool) -> Result<()> {
        self.ensure_nft()?;
        if active {
            self.migrate_to_allowlist().await?;
            self.ensure_table().await?;
        } else {
            // 停用 = 删掉整张面板表（只含面板规则，不碰用户其它规则）
            let _ = self.nft(&["delete", "table", "inet", TABLE], Duration::from_secs(10)).await;
        }
        // 启用后落盘（哪怕只是空表）、停用后删文件：否则下次启动会把"已停用"恢复成启用
        self.persist_warn("set_active").await;
        Ok(())
    }

    async fn list_rules(&self) -> Result<Vec<FirewallRule>> {
        self.ensure_nft()?;
        let out = self.nft(&["-a", "list", "table", "inet", TABLE], Duration::from_secs(10)).await?;
        if out.code != Some(0) {
            return Ok(vec![]);
        }
        Ok(parse_panel_rules(&out.stdout)
            .into_iter()
            .filter_map(to_rule)
            .collect())
    }

    async fn inbound_state(&self) -> Result<InboundState> {
        self.ensure_nft()?;
        // 表不存在 = 面板防火墙未启用，此时没有"默认策略"可展示，如实返回 None。
        let out = self.nft(&["list", "table", "inet", TABLE], Duration::from_secs(10)).await?;
        let default_policy = if out.code == Some(0) { parse_chain_policy(&out.stdout) } else { None };
        // 只列对外监听端口：loopback 服务不受防火墙约束，标成「默认放行」是误报。
        // ss 不可用时是只读观察缺失，不能让整个规则列表跟着失败；但必须留痕。
        let listening_ports = match crate::linux::ssh_port::probe_public_listening().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[warn] firewall inbound_state: 读取本机监听端口失败: {e}");
                Vec::new()
            }
        };
        Ok(InboundState { default_policy, listening_ports })
    }

    async fn apply(&self, plan: RulePlan) -> Result<ApplyReport> {
        self.ensure_nft()?;
        self.ensure_table().await?;

        // 白名单模型迁移必须在读 existing 之前：旧 deny 会被丢弃，链策略改为 drop。
        self.migrate_to_allowlist().await?;

        // 只允许写 allow 规则。即使上层误传 deny/reject，也在 provider 这一层挡住，
        // 绝不把「默认拒绝 + 白名单」模型重新污染回双规则模型。
        let rules: Vec<FirewallRule> = plan.rules.into_iter()
            .filter(|r| r.action == Action::Allow)
            .collect();

        // 现状：只取面板自有规则，**仅用于幂等判定**。
        // ⚠ apply 只追加 allow；删除旧放行只走 delete_rule(id)。
        let existing: Vec<FirewallRule> = self.list_panel_handles().await?
            .into_iter().filter_map(to_rule).collect();

        // 与 ufw 后端共用同一份判据：只回答「要加哪几条」，不产出「要删什么」。
        let additions = plan_additions(&existing, &rules);
        let unchanged = rules.len() - additions.len();
        let mut added = 0;
        // apply 不再删除任何规则：removed 恒 0；失败也不吞成 warning（假成功）。
        let removed = 0;
        let mut warnings = Vec::new();

        for i in additions {
            let rule = &rules[i];
            // 用路由层下发的确定性 id（auto-allow / wl-sweep 需要跨次幂等）；
            // 只有空 id 才临时生成。此前无条件 gen_id 会让同一个逻辑规则每次换 id，
            // 上层按 id 判「已存在」永远为假，重复启用会不断堆规则。
            let id = if rule.id.trim().is_empty() { gen_id() } else { rule.id.clone() };
            let expr = render_rule(rule, &id);
            let argv = ["add", "rule", "inet", TABLE, CHAIN, expr.as_str()];
            if let Err(err) = self.nft_checked(&argv, Duration::from_secs(20)).await {
                return Err(PanelError::Command {
                    bin: "nft".into(),
                    detail: format!("{} {} 失败: {}", argv[0], rule.id, err),
                });
            }
            added += 1;
        }
        // 落盘失败不升级为 apply 失败（规则已在内核生效），但必须让前端看见
        if let Err(e) = self.persist().await {
            warnings.push(format!("规则已写入内核但持久化失败（重启后会丢失）: {e}"));
        }
        Ok(ApplyReport { added, removed, unchanged, warnings })
    }

    async fn delete_rule(&self, id: &str) -> Result<()> {
        self.ensure_nft()?;
        let handles = self.list_panel_handles().await?;
        let target = handles
            .into_iter()
            .find(|(_, c, _)| panel_id(c).as_deref() == Some(id))
            .ok_or_else(|| PanelError::NotFound(format!("firewall rule `{id}`")))?;

        // 只可能命中面板自有规则（list_panel_handles 已按标记过滤），不会删用户规则
        let h = target.0.to_string();
        self.nft_checked(
            &["delete", "rule", "inet", TABLE, CHAIN, "handle", &h],
            Duration::from_secs(15),
        ).await?;
        self.persist_warn("delete_rule").await;
        Ok(())
    }

    async fn snapshot(&self) -> Result<Vec<u8>> {
        self.ensure_nft()?;
        let out = self.nft(&["-a", "list", "table", "inet", TABLE], Duration::from_secs(10)).await?;
        Ok(out.stdout.into_bytes())
    }

    async fn restore_snapshot(&self, data: &[u8]) -> Result<()> {
        self.ensure_nft()?;
        let text = String::from_utf8_lossy(data);

        // 空快照 = 当时表还不存在（首次 enable 之前的 apply 就会走到这里）。
        // 此时"恢复"的正确语义是让表回到不存在，而不是建一张空表：
        // 空表会让 is_active() 变成 true，等于失败回滚反而偷偷把防火墙启用了。
        if text.trim().is_empty() {
            let _ = self.nft(&["delete", "table", "inet", TABLE], Duration::from_secs(10)).await;
            self.persist_warn("restore_snapshot").await;
            return Ok(());
        }

        // 绕开 nft 的 stdin 限制：删表重建，再按快照里的规则重加（保留原 panel-managed id）
        let _ = self.nft(&["delete", "table", "inet", TABLE], Duration::from_secs(10)).await;
        self.ensure_table().await?;
        for r in parse_panel_rules(&text) {
            // 先取 id（借用 r.1），再整体把 r 交给 to_rule（按值消费），否则 move 后无法再用
            let id = panel_id(&r.1).unwrap_or_else(|| "restored".into());
            if let Some(rule) = to_rule(r) {
                // 白名单模型：旧快照里的 deny/reject 不再重放，只还原 allow。
                if rule.action != Action::Allow { continue }
                let expr = render_rule(&rule, &id);
                // 回滚失败必须冒泡：吞掉会把停在半应用状态误报成回滚成功。
                self.nft_checked(
                    &["add", "rule", "inet", TABLE, CHAIN, expr.as_str()],
                    Duration::from_secs(20),
                ).await.map_err(|e| PanelError::Command {
                    bin: "nft".into(),
                    detail: format!("回滚重放 {} 失败: {}", rule.id, e),
                })?;
            }
        }
        self.persist_warn("restore_snapshot").await;
        Ok(())
    }

    async fn restore_persisted(&self) -> Result<()> {
        let Some(path) = &self.persist_path else { return Ok(()) };
        self.ensure_nft()?;

        // 表已存在 = 本次开机后已经生效过（用户刚操作，或上一次恢复已装回）。
        // 此时用文件覆盖会抹掉现行状态，必须跳过。
        let out = self.nft(&["list", "table", "inet", TABLE], Duration::from_secs(10)).await?;
        if out.code == Some(0) {
            // 表已在内核中（进程重启但机器没重启）。
            //
            // ⚠ 这里**不能**自动迁移到 policy drop：旧 accept 模型下所有监听端口
            // 本来就通，启动时直接切 drop 会切断未显式放行的站点/面板端口。
            // 迁移必须由路由层先 ensure_essential_allows() 补齐放行后再做。
            return Ok(());
        }

        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            // 从未启用过 → 没有文件，正常
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(PanelError::Internal(
                format!("读取持久化文件 {} 失败: {e}", path.display()))),
        };
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(());
        }
        let p = path.to_string_lossy().to_string();

        // 先 `-c` 干跑校验：坏文件（例如掉电截断）不能把内核表建成半残状态
        let check = self.nft(&["-c", "-f", &p], Duration::from_secs(20)).await?; // ci-allow-layering[2]: nft 的 -c 是 dry-run check 开关，不是 sh -c；argv 直传不经 shell
        if check.code != Some(0) {
            return Err(PanelError::Command {
                bin: "nft".into(),
                detail: format!("持久化文件 {} 校验失败: {}", path.display(), panel_core::sanitize::stderr(&check.stderr)),
            });
        }
        self.nft_checked(&["-f", &p], Duration::from_secs(20)).await.map_err(|e| {
            PanelError::Command {
                bin: "nft".into(),
                detail: format!("从 {} 恢复规则失败: {e}", path.display()),
            }
        })?;
        // 从文件恢复的历史规则可能仍是旧双规则模型；同样不在启动路径迁移——
        // 先让路由层补齐面板/SSH/监听端口放行，再切默认拒绝，避免升级后断网。
        Ok(())
    }

    fn fail2ban_capability(&self) -> Capability {
        // fail2ban 与防火墙后端正交（fail2ban 配 nftables banaction 封禁时亦然），
        // 统一委托共享实现，按 fail2ban-client 二进制存在性诚实判定——不再武断判死。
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

// ═══════════════════════════ 纯函数：解析 / 渲染 ═══════════════════════════

/// 方案 C：封禁只作用于**外部入站**，不封服务器本机回环。
///
/// 用规则自身的匹配条件表达语义，而不是靠"链首先放一条 lo accept"——后者
/// 会被 `deny insert position 0` 顶掉，且规则离开上下文就失去语义。
/// `iifname` 是 nft 的入接口匹配：本机访问 127.0.0.1 / ::1 / 本机公网 IP 时
/// 包从 `lo` 进，不匹配此规则；外部客户端从网卡进，正常被封。
/// allow 不需要此前缀（放行本来就全放行，加了只会误导用户以为有防护）。
fn external_only_prefix(action: Action) -> &'static str {
    if matches!(action, Action::Deny | Action::Reject) {
        "iifname != \"lo\""
    } else {
        ""
    }
}

/// 从 `nft list table inet panelfw` 输出里读面板链的入站默认策略。
/// 只认 `chain input { ... }` 块内的 policy——绝不把 Docker 等其它链的
/// `policy drop` 误当成入站策略，那会把「全放行」错报成「全拒绝」。
fn parse_chain_policy(text: &str) -> Option<String> {
    let mut in_chain = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("chain input ") { in_chain = true; continue }
        if in_chain && t.starts_with('}') { in_chain = false; continue }
        if in_chain {
            // 真实输出是 `type filter hook input priority filter; policy accept;`——
            // policy 跟在分号后，不在行首，必须按 ';' 切片再找。
            for seg in t.split(';') {
                if let Some(v) = seg.trim().strip_prefix("policy ") {
                    let v = v.trim();
                    if !v.is_empty() { return Some(v.to_string()) }
                }
            }
        }
    }
    None
}

/// 从 `nft -a list` 输出抽取面板自有规则：`(handle, comment, expr)`。
/// 只认带 `panel-managed` 标记者。行格式示例：
/// `tcp dport 22 accept comment "panel-managed p1 ssh" # handle 3`
fn parse_panel_rules(text: &str) -> Vec<(u32, String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        // 真实编号在行尾 `# handle N`；用 rsplit_once 取最后一个（handle 必在末尾）
        let Some((rest, hstr)) = line.rsplit_once("# handle ") else { continue };
        let handle: u32 = match hstr.split_whitespace().next().and_then(|s| s.parse().ok()) {
            Some(h) => h,
            None => continue,
        };
        let rest = rest.trim();
        // 抽 comment（首个 `"..."` 闭包内），剩余为规则表达式
        let (expr, comment) = match rest.split_once("comment \"") {
            Some((e, c)) => {
                let c = c.split('"').next().unwrap_or("").to_string();
                (e.trim().to_string(), c)
            }
            None => (rest.to_string(), String::new()),
        };
        if !comment.contains("panel-managed") {
            continue; // 绝不碰用户自建规则
        }
        out.push((handle, comment, expr));
    }
    out
}

/// 把 `(handle, comment, expr)` 转成 `FirewallRule`（过滤掉无法识别动作的规则）。
fn to_rule((handle, comment, expr): (u32, String, String)) -> Option<FirewallRule> {
    let id = panel_id(&comment).unwrap_or_else(|| format!("rule-{handle}"));
    let action = if expr.contains("reject") {
        Action::Reject
    } else if expr.contains("drop") {
        Action::Deny
    } else if expr.contains("accept") {
        Action::Allow
    } else {
        return None; // 无动作 → 不是面板管理的规则
    };
    let protocol = if expr.contains("udp") {
        Protocol::Udp
    } else if expr.contains("icmp") {
        Protocol::Icmp
    } else if expr.contains("tcp") {
        Protocol::Tcp
    } else {
        Protocol::Any
    };
    // 面板只管理 input 链
    let direction = Direction::Inbound;
    let ports = extract_ports(&expr).unwrap_or(PortSpec::All);
    let source_cidr = extract_source(&expr);
    Some(FirewallRule {
        id,
        ports,
        protocol,
        action,
        direction,
        source_cidr,
        // 存成"用户备注"而不是原始 comment：原始值里含 `panel-managed <id>` 前缀，
        // 下次 render_rule 会再拼一层标记（现场已出现
        // `panel-managed pA panel-managed pB` 的双层数据，每回滚/重放一次多一层）。
        // 读取侧的兼容由 `user_comment` 的循环剥前缀兜住，这里只保证新写入不再嵌套。
        comment: user_comment(Some(&comment)),
        panel_managed: true,
    })
}

/// 从表达式抽取 `dport` 规格（支持单端口、范围 `a-b`、集合 `{a, b}`）。
fn extract_ports(expr: &str) -> Option<PortSpec> {
    let idx = expr.find("dport")?;
    let rest = expr[idx + 5..].trim_start();
    let spec: &str = if let Some(after) = rest.strip_prefix('{') {
        // 保留花括号，交给 `parse_spec` 统一解析集合（如 `{ 80, 443 }`）。
        // 若在此处剥掉花括号，parse_spec 收到 "80, 443" 会误判为单端口而回退 All。
        let close = after.find('}')?;
        rest[..close + 2].trim()
    } else {
        rest.split_whitespace().next()?
    };
    Some(parse_spec(spec))
}

/// 把单个 dport 规格串解析为 `PortSpec`。
fn parse_spec(spec: &str) -> PortSpec {
    if let Some(inner) = spec.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let mut v = Vec::new();
        for part in inner.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((a, b)) = p.split_once('-') {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                    v.push(PortSpec::Range(a, b));
                }
            } else if let Ok(pn) = p.parse::<u16>() {
                v.push(PortSpec::Single(pn));
            }
        }
        if v.is_empty() {
            PortSpec::All
        } else {
            PortSpec::List(v)
        }
    } else if let Some((a, b)) = spec.split_once('-') {
        if let (Ok(a), Ok(b)) = (a.parse::<u16>(), b.parse::<u16>()) {
            PortSpec::Range(a, b)
        } else {
            PortSpec::All
        }
    } else if let Ok(p) = spec.parse::<u16>() {
        PortSpec::Single(p)
    } else {
        PortSpec::All
    }
}

/// 从表达式抽取源 CIDR（或集合），原样保留（重渲染时回灌）。
fn extract_source(expr: &str) -> Option<String> {
    let idx = expr.find("saddr")?;
    let tok = expr[idx + 5..].split_whitespace().next()?;
    Some(tok.to_string())
}

/// 把 `FirewallRule` 渲染成 nft 规则串（含 `panel-managed <id>` comment）。
fn render_rule(rule: &FirewallRule, id: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    // 方案 C：封禁规则前置 lo 排除，本机回环访问不受面板防火墙影响。
    // 放在最前（匹配条件顺序无关，但读起来最先看到"只封外部"）。
    let prefix = external_only_prefix(rule.action);
    if !prefix.is_empty() {
        parts.push(prefix.to_string());
    }
    if let Some(cidr) = &rule.source_cidr {
        // 含 ':' 视为 IPv6，否则 IPv4
        if cidr.contains(':') {
            parts.push(format!("ip6 saddr {cidr}"));
        } else {
            parts.push(format!("ip saddr {cidr}"));
        }
    }
    let proto = match rule.protocol {
        Protocol::Udp => "udp",
        Protocol::Icmp => "icmp",
        Protocol::Tcp => "tcp",
        _ => "",
    };
    match &rule.ports {
        PortSpec::All => {
            if !proto.is_empty() {
                parts.push(proto.to_string());
            }
        }
        spec => {
            let p = render_spec(spec);
            if proto.is_empty() {
                // Any 协议 + 指定端口：nft 的 dport 必须依附传输层协议，兜底为 tcp
                parts.push(format!("tcp dport {p}"));
            } else {
                parts.push(format!("{proto} dport {p}"));
            }
        }
    }
    let action = match rule.action {
        Action::Deny => "drop",
        Action::Reject => "reject",
        _ => "accept",
    };
    parts.push(action.to_string());
    let user = sanitize_comment(rule.comment.as_deref().unwrap_or(""));
    parts.push(format!("comment \"panel-managed {id} {user}\""));
    parts.join(" ")
}

/// 把 `PortSpec` 渲染成 nft 的 dport 值。
fn render_spec(spec: &PortSpec) -> String {
    match spec {
        PortSpec::Single(x) => format!("{x}"),
        PortSpec::Range(a, b) => format!("{a}-{b}"),
        PortSpec::List(v) => {
            let inner: Vec<String> = v
                .iter()
                .map(|s| match s {
                    PortSpec::Single(x) => format!("{x}"),
                    PortSpec::Range(a, b) => format!("{a}-{b}"),
                    _ => String::new(),
                })
                .filter(|s| !s.is_empty())
                .collect();
            format!("{{ {} }}", inner.join(", "))
        }
        PortSpec::All => "all".to_string(),
    }
}

/// 清洗 comment：去掉会破坏 nft 引号的字符，限长。
fn sanitize_comment(s: &str) -> String {
    s.replace('"', "'")
        .replace(['\n', '\r'], " ")
        .chars()
        .take(200)
        .collect()
}

/// 从 comment 提取面板规则 id（`panel-managed <id> ...`）。
fn panel_id(comment: &str) -> Option<String> {
    let c = comment.strip_prefix("panel-managed")?.trim();
    let id = c.split_whitespace().next()?;
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

fn gen_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("p{:x}", nanos)
}

#[cfg(test)]
mod tests {
    #[test]
    fn deny_rules_exclude_loopback() {
        // 方案 C：封禁只封外部入站，本机 127.0.0.1/::1 访问不受影响。
        // 前缀必须在渲染层落实，不能只靠 UI 文案承诺。
        let base = FirewallRule {
            id: "p1".into(), ports: PortSpec::Single(80), protocol: Protocol::Tcp,
            action: Action::Deny, direction: Direction::Inbound, source_cidr: None,
            comment: Some("web".into()), panel_managed: true,
        };
        let deny = render_rule(&base, &base.id);
        assert!(deny.starts_with("iifname != \"lo\" "), "封禁必须排除本机回环: {deny}");
        assert!(deny.contains("tcp dport 80 drop"), "排除 lo 后其余条件必须保留: {deny}");
        let reject = render_rule(
            &FirewallRule { action: Action::Reject, ..base.clone() }, "p1");
        assert!(reject.starts_with("iifname != \"lo\" "), "reject 同样排除 lo: {reject}");
        let allow = render_rule(&FirewallRule { action: Action::Allow, ..base }, "p1");
        assert!(!allow.contains("iifname"), "放行规则不应带 lo 排除（无意义且误导）: {allow}");
    }

    #[test]
    fn rule_with_loopback_exclusion_roundtrips() {
        // 带 lo 前缀的规则必须能被 list_rules / 幂等判定正确读回。
        const EXPR: &str =
            "iifname != \"lo\" tcp dport 8080 drop comment \"panel-managed p2 web\"";
        let r = to_rule((5, "panel-managed p2 web".into(), EXPR.into()))
            .expect("带 lo 排除的规则必须仍能解析");
        assert_eq!(r.action, Action::Deny);
        assert_eq!(r.ports, PortSpec::Single(8080));
        assert_eq!(r.source_cidr, None, "iifname 不得被误当成源 CIDR");
        assert_eq!(r.comment.as_deref(), Some("web"));
    }

    #[test]
    fn legacy_deny_rendered_with_loopback_exclusion() {
        // 存量自愈的纯逻辑：旧规则 → 解析 → 重渲染，必须带 lo 排除且保留身份。
        const OLD: &str = "tcp dport 80 drop comment \"panel-managed p1 web\"";
        let rule = to_rule((3, "panel-managed p1 web".into(), OLD.into()))
            .expect("旧规则必须可解析");
        let expr = render_rule(&rule, "p1");
        assert!(expr.starts_with("iifname != \"lo\" "), "自愈后必须带 lo 排除: {expr}");
        assert!(expr.contains("tcp dport 80 drop"), "端口/动作必须保留: {expr}");
        assert!(expr.contains("comment \"panel-managed p1 web\""), "id/备注必须保留: {expr}");
    }

    #[test]
    fn apply_migrates_to_allowlist_before_idempotency_check() {
        // 接线守卫：迁移必须在幂等判定之前，否则旧 deny 被当成"已存在"继续污染。
        let src = panel_testutil::production_source(include_str!("firewall_nft.rs"));
        let start = src.find("async fn apply").expect("apply 必须存在");
        let end = src.find("async fn delete_rule").expect("apply 之后应有 delete_rule");
        let body = &src[start..end];
        let at_migrate = body.find("migrate_to_allowlist()").expect("apply 必须迁移存量");
        let at_existing = body.find("list_panel_handles()").expect("apply 必须读现状做幂等判定");
        assert!(at_migrate < at_existing, "白名单迁移必须在幂等判定之前");
        assert!(body.contains("r.action == Action::Allow"),
            "apply 必须过滤掉 deny/reject，只下发 allow");
    }

    #[test]
    fn snapshot_replay_restores_allow_only() {
        // 白名单模型：旧快照里的 deny/reject 不再重放，只还原 allow。
        let src = panel_testutil::production_source(include_str!("firewall_nft.rs"));
        let start = src.find("async fn restore_snapshot").expect("restore_snapshot 必须存在");
        let end = src.find("async fn restore_persisted").expect("restore_snapshot 之后应有 restore_persisted");
        let body = &src[start..end];
        assert!(body.contains("if rule.action != Action::Allow { continue }"),
                "回滚重放必须丢弃旧 deny/reject");
        assert!(body.contains("\"add\", \"rule\""), "allow 重放应追加");
    }

    /// 启动恢复**不能**自动迁移到 drop：旧 accept 模型下所有监听端口本来就通，
    /// 启动时直接切换会切断未显式放行的站点/面板端口。迁移必须由路由层先补齐
    /// 放行（ensure_essential_allows）后再做。
    #[test]
    fn persisted_restore_does_not_switch_to_drop_without_essentials() {
        let src = panel_testutil::production_source(include_str!("firewall_nft.rs"));
        let start = src.find("async fn restore_persisted").expect("restore_persisted 必须存在");
        let end = src.find("fn fail2ban_capability").expect("restore_persisted 之后应有 fail2ban_capability");
        let body = &src[start..end];
        assert_eq!(body.matches("migrate_to_allowlist()").count(), 0,
                   "启动恢复不得自动迁移：先由路由层补齐要点放行");
    }

    /// 自愈判据必须与 routes 层同源：被封禁完全覆盖的 allow 才算假控制。
    /// 部分重叠 / 来源不同都要保留，否则会误删用户仍可用的放行。
    #[test]
    fn shadowed_allow_judgement_uses_shared_rule_fully_blocks() {
        let allow = |ports: PortSpec, src: Option<&str>| FirewallRule {
            id: "a".into(), ports, protocol: Protocol::Tcp, action: Action::Allow,
            direction: Direction::Inbound, source_cidr: src.map(str::to_string),
            comment: None, panel_managed: true,
        };
        let deny = |ports: PortSpec, src: Option<&str>| FirewallRule {
            id: "d".into(), action: Action::Deny, ..allow(ports, src)
        };
        // 同端口：封禁完全覆盖 → 该 allow 永不生效，应自愈删除。
        assert!(rule_fully_blocks(
            &deny(PortSpec::Single(8080), None), &allow(PortSpec::Single(8080), None)));
        // 部分重叠：allow 仍有可用端口 → 保留。
        assert!(!rule_fully_blocks(
            &deny(PortSpec::Single(8080), None),
            &allow(PortSpec::List(vec![PortSpec::Single(8080), PortSpec::Single(8081)]), None)));
        // 来源不同 → 保留（对其余来源仍有效）。
        assert!(!rule_fully_blocks(
            &deny(PortSpec::Single(8080), Some("10.0.0.0/8")),
            &allow(PortSpec::Single(8080), None)));
    }

    /// 接线守卫：迁移函数写了却没在 apply 调用就是假绿；启动恢复则必须不迁移。
    #[test]
    fn whitelist_migration_is_wired_into_apply_not_startup() {
        let src = panel_testutil::production_source(include_str!("firewall_nft.rs"));
        let apply = src.split("async fn apply").nth(1).expect("apply 存在")
            .split("async fn delete_rule").next().expect("结束锚点");
        assert_eq!(apply.matches("migrate_to_allowlist()").count(), 1,
                   "apply 必须且只迁移一次存量");
        let at_migrate = apply.find("migrate_to_allowlist()").expect("迁移调用存在");
        let at_existing = apply.find("list_panel_handles()").expect("幂等判定存在");
        assert!(at_migrate < at_existing, "迁移必须在幂等判定前");

        let persisted = src.split("async fn restore_persisted").nth(1).expect("restore_persisted 存在")
            .split("fn fail2ban_capability").next().expect("结束锚点");
        assert_eq!(persisted.matches("migrate_to_allowlist()").count(), 0,
                   "启动恢复不得自行迁移（会切断未放行的站点/面板端口）");

        // 迁移本体必须只重放 allow、拒绝非托管规则、失败冒泡。
        let migration = src.split("async fn migrate_to_allowlist").nth(1).expect("迁移函数存在")
            .split("// ═══════════════════════════ 纯函数").next().expect("结束锚点");
        assert!(migration.contains("rule_fully_blocks("), "被旧 deny 覆盖的 allow 不该重放");
        assert!(migration.contains("!is_panel && !is_baseline"),
            "链内用户手写规则必须拒绝迁移，不能借重建链删掉");
        assert!(migration.contains("nft_checked("), "重放失败必须冒泡");
    }

    #[test]
    fn apply_routes_allow_to_add_only() {
        // 接线守卫：apply 只允许下发 allow，且必须以 append 语义写链。
        let src = panel_testutil::production_source(include_str!("firewall_nft.rs"));
        let start = src.find("async fn apply").expect("apply 必须存在");
        let end = src.find("async fn delete_rule").expect("apply 之后应有 delete_rule");
        let body = &src[start..end];
        assert!(body.contains("r.action == Action::Allow"),
            "apply 必须过滤 deny/reject，只下发 allow");
        assert!(!body.contains("rule_write_argv(rule.action"),
            "apply 不应再按动作分流写 deny");
    }

    /// 幂等身份必须用路由层下发的 id：无条件 gen_id 会让 auto-allow / wl-sweep
    /// 每次换 id，上层按 id 判「已存在」永远为假，重复启用会不断堆规则。
    #[test]
    fn nft_apply_uses_the_provided_rule_id() {
        let src = panel_testutil::production_source(include_str!("firewall_nft.rs"));
        let start = src.find("async fn apply").expect("apply 必须存在");
        let end = src.find("async fn delete_rule").expect("apply 之后应有 delete_rule");
        let body = &src[start..end];
        assert!(body.contains("if rule.id.trim().is_empty() { gen_id() } else { rule.id.clone() }"),
            "nft apply 必须沿用下发 id，否则幂等判定失效");
    }

    #[test]
    fn chain_is_created_with_default_drop_and_baseline_allows() {
        let src = panel_testutil::production_source(include_str!("firewall_nft.rs"));
        let start = src.find("async fn ensure_table").expect("ensure_table 必须存在");
        let end = src.find("async fn list_panel_handles").expect("结束锚点");
        let body = &src[start..end];
        assert!(body.contains("\"policy\", \"drop\""), "面板链必须默认拒绝");
        assert!(body.contains("ensure_baseline_rules()"), "必须补基础放行");

        let base = src.split("async fn ensure_baseline_rules").nth(1).expect("基础放行存在")
            .split("async fn list_panel_handles").next().expect("结束锚点");
        assert!(base.contains("panel-baseline lo"), "必须放行本机回环");
        assert!(base.contains("panel-baseline est"), "必须放行已建立连接");
    }

    #[test]
    fn chain_policy_reads_only_panel_input_chain() {
        // Docker 的 FORWARD 链是 policy drop；若扫描时不限定链名，就会把
        // 「入站全放行」错报成「入站全拒绝」，用户会据此做出错误的封禁决策。
        let out = r#"
table ip filter {
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
	}
}
table inet panelfw {
	chain input {
		type filter hook input priority filter; policy accept;
		tcp dport 22 accept comment "panel-managed p1 ssh"
	}
}
"#;
        assert_eq!(parse_chain_policy(out).as_deref(), Some("accept"));
        assert_eq!(parse_chain_policy("table ip filter { chain FORWARD { policy drop; } }"), None);
        assert_eq!(parse_chain_policy(""), None);
    }

    use super::*;

    /// 渲染 → 解析 必须往返一致（幂等性的基础，纯函数、无需 nft 二进制）。
    #[test]
    fn render_parse_roundtrip() {
        let cases = vec![
            FirewallRule {
                id: "p1".into(), ports: PortSpec::Single(22), protocol: Protocol::Tcp,
                action: Action::Allow, direction: Direction::Inbound, source_cidr: None,
                comment: Some("ssh".into()), panel_managed: true,
            },
            FirewallRule {
                id: "p2".into(), ports: PortSpec::Single(8080), protocol: Protocol::Tcp,
                action: Action::Deny, direction: Direction::Inbound,
                source_cidr: Some("10.0.0.0/8".into()), comment: Some("web".into()), panel_managed: true,
            },
            FirewallRule {
                id: "p3".into(), ports: PortSpec::List(vec![PortSpec::Single(80), PortSpec::Single(443)]),
                protocol: Protocol::Tcp, action: Action::Allow, direction: Direction::Inbound,
                source_cidr: None, comment: None, panel_managed: true,
            },
            FirewallRule {
                id: "p4".into(), ports: PortSpec::Range(8000, 8100), protocol: Protocol::Udp,
                action: Action::Reject, direction: Direction::Inbound,
                source_cidr: Some("192.168.1.5".into()), comment: Some("dns".into()), panel_managed: true,
            },
        ];
        for r in &cases {
            let expr = render_rule(r, &r.id);
            // 把渲染结果当成一个 nft 规则行，反解回 FirewallRule
            let parsed = to_rule((0u32, format!("panel-managed {} {}", r.id, r.comment.clone().unwrap_or_default()), expr.clone()));
            let p = parsed.expect("应能解析渲染结果");
            assert_eq!(p.ports, r.ports, "端口往返不一致: {expr}");
            assert_eq!(p.protocol, r.protocol, "协议往返不一致: {expr}");
            assert_eq!(p.action, r.action, "动作往返不一致: {expr}");
            assert_eq!(p.source_cidr, r.source_cidr, "源 CIDR 往返不一致: {expr}");
        }
    }

    /// 解析真实 `nft -a list` 片段，只认面板规则、忽略用户规则与链定义行。
    #[test]
    fn parse_real_nft_output() {
        const OUT: &str = "\
table inet panelfw {
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport 22 accept comment \"panel-managed p1 ssh\" # handle 3
        ip saddr 10.0.0.0/8 tcp dport 8080 drop comment \"panel-managed p2 web\" # handle 5
        tcp dport { 80, 443 } accept comment \"panel-managed p3\" # handle 7
    }
}
";
        let rules = parse_panel_rules(OUT);
        assert_eq!(rules.len(), 3, "链定义行与表头不得计入");
        assert_eq!(panel_id(&rules[0].1).as_deref(), Some("p1"));
        assert_eq!(rules[0].0, 3, "必须用 nft 自己的 handle 编号");
        let r2 = to_rule(rules[1].clone()).unwrap();
        assert_eq!(r2.action, Action::Deny);
        assert_eq!(r2.source_cidr.as_deref(), Some("10.0.0.0/8"));
        assert!(matches!(r2.ports, PortSpec::Single(8080)));
    }

    /// 只删面板自有规则：用户规则（无 panel-managed 标记）必须被忽略。
    #[test]
    fn only_panel_managed_rules_are_kept() {
        const OUT: &str = "\
table inet panelfw {
    chain input {
        tcp dport 22 accept comment \"my own ssh rule\" # handle 2
        tcp dport 8080 drop comment \"panel-managed p9\" # handle 4
    }
}
";
        let rules: Vec<_> = parse_panel_rules(OUT).into_iter().filter_map(to_rule).collect();
        assert_eq!(rules.len(), 1, "用户自建规则不得被当成面板规则");
        assert_eq!(rules[0].id, "p9");
    }

    #[test]
    fn panel_id_extraction() {
        assert_eq!(panel_id("panel-managed p1 ssh").as_deref(), Some("p1"));
        assert_eq!(panel_id("my own rule").as_deref(), None);
        assert_eq!(panel_id("").as_deref(), None);
    }

    /// 能力位不能撒谎：nft 缺失时后端必须报不支持。
    #[test]
    fn capability_is_honest() {
        // 本测试环境若无 nft 二进制，capability 必须 no；有则 yes。
        // 不假设二进制存在，只验证与 Bin::Nft.available() 一致。
        let fw = NftFirewall::new(None);
        assert_eq!(fw.capability().supported, Bin::Nft.available(),
                   "能力位必须与二进制实际可用性一致，否则前端会伪造成功");
    }

    /// nft 后端的 fail2ban 能力位必须与共享实现一致（按 fail2ban-client 存在性，
    /// 不得因后端是 nft 就被判死）。防未来有人回退成硬编码 `no`。
    #[test]
    fn fail2ban_capability_delegates_to_shared_impl() {
        let fw = NftFirewall::new(None);
        assert_eq!(
            fw.fail2ban_capability().supported,
            crate::linux::fail2ban::Fail2ban::capability().supported,
            "nft 后端的 fail2ban 能力位必须与共享实现一致，不得硬编码 no"
        );
    }

    /// 回滚重放不得让 comment 层层嵌套。
    /// 现场数据已出现 `panel-managed pA panel-managed pB ssh`：旧实现把整条 comment
    /// （含前缀）当用户备注回灌，重放一次多一层，最终撞上 sanitize_comment 的 200 字符截断。
    #[test]
    fn restore_replay_does_not_nest_panel_mark() {
        const OUT: &str = "\
table inet panelfw {
    chain input {
        tcp dport 22 accept comment \"panel-managed pNew panel-managed pOld ssh\" # handle 9
    }
}
";
        let r = parse_panel_rules(OUT).into_iter().next().expect("应解析出 1 条");
        let rule = to_rule(r).expect("应能转成 FirewallRule");
        assert_eq!(rule.comment.as_deref(), Some("ssh"), "读取侧必须剥掉全部面板标记");

        // 模拟 restore_snapshot：用新 id 重写同一条规则
        let expr = render_rule(&rule, "pNext");
        assert_eq!(expr.matches("panel-managed").count(), 1,
                   "重写后只允许一层标记，实际: {expr}");
        assert!(expr.contains("comment \"panel-managed pNext ssh\""),
                "用户备注必须原样保留: {expr}");
    }
}
