//! 通用动作限流（登录之外的重活）。
//!
//! ## 为什么需要它
//! 登录防暴力已有 `auth::LoginGuard`（失败计数 + 递增退避 + 15 分钟锁定），但
//! **其他端点一个都没有**。安装软件包、拉镜像、跑备份、跑定时任务这类操作：
//! - 成本高（下载 / 编译 / 全量复制 / 长时间持锁）；
//! - 单机面板尤其怕并发写 SQLite；
//! - 一个泄露的会话或脚本化误操作就能把宿主压满。
//!
//! 这不是"没做安全"，而是"假设操作者永远理性"——对 root 权限的面板不合适。
//!
//! ## 与 LoginGuard 的刻意差异
//! | | LoginGuard | ActionLimiter |
//! |---|---|---|
//! | 计数对象 | **失败**次数 | **每次**调用（成功也计） |
//! | 被自身拦下的请求 | 也计数（防"卡在下界"的软限速，见 P2-11） | **不计数** |
//! | 超限后果 | 阶梯退避 → 锁定 15 分钟 | 只回 429 + retry_after |
//!
//! 被拒的请求不计数是有意的：这里的调用方是**已认证用户**，不是猜口令的攻击者。
//! 若拒绝也计数，用户连点两下就会把自己越锁越久（LoginGuard 那套是为对抗
//! 无限次口令尝试才必须的）。
//!
//! ## 为什么 key 是 (user, action)
//! 面板可能多用户。按用户分桶才不会让 A 的批量安装把 B 的操作挤掉；按动作分桶
//! 才不会"拉了一个镜像就把备份额度用掉"。

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 每个 (user, action) 在窗口内允许的次数。
///
/// 定这个值的依据：正常人一分钟内连点安装/拉取/备份不会超过 10 次（连点两下、
/// 批量选 3~5 个包都远低于此）；而脚本化空转/误连打会被立刻按住。
const LIMIT: usize = 10;
const WINDOW: Duration = Duration::from_secs(60);

/// 只读但**成本不低**的动作：每个 (user, action) 在窗口内允许的次数。
///
/// 为什么比重活档宽松（30 而非 10）：只读端点会被前端**轮询**正常访问（列表页常见
/// 5~10s 一次 ⇒ 6~12 次/分），限额必须明显高于它，否则正常浏览就被误拦；
/// 而脚本化刷取、失控的自动刷新、被泄露会话的批量拉取会远超 30 次/分，正好被按住。
///
/// 为什么只读也要限：这些端点不是"查一下内存"——执行用户 SQL、导出整表、拉
/// journald、跑 apt/docker 子进程，单次成本与一次小写入相当，且都能被无限重放。
const READ_LIMIT: usize = 30;


/// key 数硬上限（同 LoginGuard 的 `MAX_KEYS` 思路）：防止被构造出无限多 key。
/// 真实场景 = 用户数 × 动作数，10k 足够。
const MAX_KEYS: usize = 10_000;

/// 全局 per-IP 限流：每 IP 在窗口内允许的请求数（含未认证与静态资源）。
///
/// 阈值取 600 次/60 秒（10 req/s）的依据：正常用户加载一页约 20~40 个静态资源
/// 加数个 API，前端轮询 6~12 次/分，均远低于此；而脚本化刷取、失控刷新会
/// 立刻超过 10 req/s 被按住。这里**只护 L7 高频请求**，不具备网络层 DDoS
/// 防护能力——面板前置 nginx / 防火墙仍是必要的。
pub const IP_LIMIT: usize = 600;
pub const IP_WINDOW: Duration = Duration::from_secs(60);

/// 全局 per-IP 限流桶。与 `ActionLimiter` 刻意分开：后者按 `(user, action)`
/// 分桶、只护已认证的重活；这里按**客户端 IP** 分桶，护整站所有请求。
/// 两者互不挤占额度——一个用户狂点安装不该让同 IP 的其他请求被连带限流。
///
/// ⚠ 「客户端 IP」由 [`crate::routes::auth::client_ip`] 给出（全仓唯一判据，
/// 反代场景只在回环 peer 时才采信转发头）；本类型只负责按 key 计数，
/// **不做任何来源判定**——判据分叉就是限流被绕过。
pub struct IpLimiter {
    inner: ActionLimiter,
}

impl IpLimiter {
    pub fn new() -> Self {
        Self { inner: ActionLimiter::new(IP_LIMIT, IP_WINDOW) }
    }

    /// 放行 `Ok(())` 并记账；超限返回 `Err(retry_after_secs)`（不记账）。
    /// `now` 仅为可测注入，生产传 `Instant::now()`。
    pub fn check_ip(&self, ip: std::net::IpAddr, now: Instant) -> Result<(), u64> {
        self.check_key_at(&ip.to_string(), now)
    }

    pub fn check(&self, ip: std::net::IpAddr) -> Result<(), u64> {
        self.check_ip(ip, Instant::now())
    }

    /// 按**已解析的客户端 key** 记账。key 的防伪造由调用方负责
    /// （见 `client_ip`），这里只把它当不透明字符串。
    pub fn check_key(&self, key: &str) -> Result<(), u64> {
        self.check_key_at(key, Instant::now())
    }

    fn check_key_at(&self, key: &str, now: Instant) -> Result<(), u64> {
        self.inner.check_at(key, "all", now)
    }
}

impl Default for IpLimiter {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ActionLimiter {
    /// key = `"{user}\u{1f}{action}"`
    hits: Mutex<HashMap<String, VecDeque<Instant>>>,
    limit: usize,
    window: Duration,
}

impl ActionLimiter {
    pub fn new(limit: usize, window: Duration) -> Self {
        Self { hits: Mutex::new(HashMap::new()), limit, window }
    }

    /// 默认档位（10 次 / 60 秒）
    pub fn heavy() -> Self {
        Self::new(LIMIT, WINDOW)
    }

    /// 只读高成本档位（30 次 / 60 秒）
    pub fn read() -> Self {
        Self::new(READ_LIMIT, WINDOW)
    }


    /// 放行返回 `Ok(())` 并记账；超限返回 `Err(retry_after_secs)`（**不记账**）。
    ///
    /// `now` 参数只为可测：单测注入受控时间，生产调用传 `Instant::now()`。
    pub fn check_at(&self, user: &str, action: &str, now: Instant) -> Result<(), u64> {
        let key = format!("{user}\u{1f}{action}");
        let mut map = panel_core::sync::lock_recover(&self.hits);

        // 顺手清掉本 key 里过期的记录（滑窗）
        if let Some(q) = map.get_mut(&key) {
            while let Some(front) = q.front() {
                if now.duration_since(*front) >= self.window {
                    q.pop_front();
                } else {
                    break;
                }
            }
        }

        let len = map.get(&key).map(|q| q.len()).unwrap_or(0);
        if len >= self.limit {
            // 最早一条滑出窗口还要多久
            let oldest = map.get(&key).and_then(|q| q.front().copied());
            let wait = oldest
                .map(|t| self.window.saturating_sub(now.duration_since(t)).as_secs().max(1))
                .unwrap_or(1);
            return Err(wait);
        }

        // 容量保护：只有在插入新 key 时才需要检查（避免无限增长）
        if len == 0 && map.len() >= MAX_KEYS {
            // 满了：先做一次粗清理（丢空队列），仍满则不再接受新 key（宁可误拒）
            map.retain(|_, q| !q.is_empty());
            if map.len() >= MAX_KEYS {
                return Err(1);
            }
        }
        map.entry(key).or_default().push_back(now);
        Ok(())
    }

    pub fn check(&self, user: &str, action: &str) -> Result<(), u64> {
        self.check_at(user, action, Instant::now())
    }
}

impl Default for ActionLimiter {
    fn default() -> Self {
        Self::heavy()
    }
}


/// handler 里的一行式入口：超限转成 429（`retry_after` 秒），并带上动作名便于排障。
///
/// 用法（放在权限校验之后、真正干活之前）：
/// ```ignore
/// crate::ratelimit::check_heavy(&state, &s.username, "pkg.install")?;
/// ```
pub fn check_heavy(state: &crate::routes::Shared, user: &str, action: &str) -> crate::error::ApiResult<()> {
    state.limits.check(user, action).map_err(|wait| {
        crate::error::ApiError::too_many_requests(wait)
    })
}

/// 只读高成本端点的入口（档位更宽松，见 [`READ_LIMIT`]）。
///
/// 用法同 [`check_heavy`]，放在权限校验之后、真正干活之前：
/// ```ignore
/// crate::ratelimit::check_read(&state, &s.username, "db.rows")?;
/// ```
pub fn check_read(state: &crate::routes::Shared, user: &str, action: &str) -> crate::error::ApiResult<()> {
    state.read_limits.check(user, action).map_err(|wait| {
        crate::error::ApiError::too_many_requests(wait)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    #[test]
    fn allows_up_to_limit_then_rejects() {
        let l = ActionLimiter::new(3, Duration::from_secs(60));
        let t0 = Instant::now();
        for i in 0..3 {
            assert!(l.check_at("alice", "pkg.install", at(t0, i)).is_ok(), "第 {i} 次应放行");
        }
        let err = l.check_at("alice", "pkg.install", at(t0, 3)).unwrap_err();
        assert!((1..=60).contains(&err), "retry_after 应落在窗口内，实际 {err}");
    }

    #[test]
    fn window_slides() {
        let l = ActionLimiter::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(l.check_at("a", "pull", at(t0, 0)).is_ok());
        assert!(l.check_at("a", "pull", at(t0, 1)).is_ok());
        assert!(l.check_at("a", "pull", at(t0, 2)).is_err());
        // 窗口滑过第一条后，可以再进一条
        assert!(l.check_at("a", "pull", at(t0, 61)).is_ok());
    }

    #[test]
    fn rejected_calls_do_not_count() {
        // 这是与 LoginGuard 的关键差异：被拒不该把用户越锁越久
        let l = ActionLimiter::new(1, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(l.check_at("a", "x", at(t0, 0)).is_ok());
        for i in 1..=20 {
            assert!(l.check_at("a", "x", at(t0, i)).is_err());
        }
        // 满窗口后应恢复（若被拒也计数，这里会继续被拒）
        assert!(l.check_at("a", "x", at(t0, 61)).is_ok(), "被拒的调用不得累加计数");
    }

    /// ⭐⭐ **接线守卫**：handler 里那一行删掉，**没有任何行为测试会变红**
    /// （限流只是少了一层保护，功能照常工作）——这正是项目里「守卫自持实现」
    /// 教训的同类：只能源码级断言。写法参照 auth.rs 的 LoginGuard 接线守卫。
    #[test]
    fn heavy_handlers_are_actually_wired() {
        let cases: [(&str, &str, &str); 29] = [
            (include_str!("routes/services/packages.rs"), "pkg.install", "services::install"),
            (include_str!("routes/services/packages.rs"), "pkg.upgrade", "services::package_upgrade"),
            (include_str!("routes/services/packages.rs"), "pkg.remove", "services::package_remove"),
            (include_str!("routes/containers.rs"), "image.pull", "containers::pull"),
            (include_str!("routes/containers.rs"), "image.remove", "containers::remove_image"),
            (include_str!("routes/backups/plans.rs"), "backup.run", "backups::run"),
            (include_str!("routes/cron.rs"), "cron.run", "cron::run"),
            // —— 以下 8 个是审计发现的"漏接限流"端点（C 组 P1-19）——
            (include_str!("routes/backups/restore.rs"), "backup.restore", "backups::restore"),
            (include_str!("routes/databases.rs"), "db.backup", "databases::backup"),
            (include_str!("routes/databases.rs"), "db.restore", "databases::restore"),
            (include_str!("routes/containers.rs"), "container.install", "containers::install"),
            (include_str!("routes/apps.rs"), "app.act", "apps::act"),
            (include_str!("routes/sites/apply.rs"), "site.apply", "sites::apply"),
            (include_str!("routes/sites/ssl.rs"), "ssl.apply", "sites::ssl::ssl_apply"),
            (include_str!("routes/sites/ssl.rs"), "ssl.renew", "sites::ssl::cert_renew"),
            // —— 2026-11-05 复盘：补接「改系统状态/重活」但此前完全未限流的组 ——
            (include_str!("routes/assistant.rs"), "assistant.diagnose", "assistant::diagnose"),
            (include_str!("routes/firewall.rs"), "firewall.apply", "firewall::apply"),
            (include_str!("routes/firewall.rs"), "firewall.set_active", "firewall::set_active"),
            (include_str!("routes/firewall.rs"), "firewall.rule_delete", "firewall::delete_rule"),
            (include_str!("routes/firewall.rs"), "fail2ban.set_jail", "firewall::fail2ban_set_jail"),
            (include_str!("routes/firewall.rs"), "fail2ban.unban", "firewall::fail2ban_unban"),
            (include_str!("routes/firewall.rs"), "fail2ban.ban", "firewall::fail2ban_ban"),
            (include_str!("routes/firewall.rs"), "fail2ban.set_params", "firewall::fail2ban_set_params"),
            (include_str!("routes/sites/conf.rs"), "site.conf_put", "sites::conf_put"),
            (include_str!("routes/sites/conf.rs"), "site.conf_restore", "sites::conf_restore"),
            (include_str!("routes/sites/conf.rs"), "site.conf_rollback", "sites::conf_rollback"),
            // 2026-11-06 F-02②：LLM 测试连接单次最长 8s 外发，曾实测 8 秒 40 次无 429。
            (include_str!("routes/settings.rs"), "settings.llm_test", "settings::test_llm"),
            // 2026-12-18 容器审查：编排保存写盘、导入预览解析 256KB YAML+递归锚点，都是重活。
            (include_str!("routes/containers.rs"), "container.stack_save", "containers::stack_save"),
            (include_str!("routes/containers.rs"), "container.stack_import_preview", "containers::stack_import_preview"),
        ];
        // 清单只能证明「被点名的 action 还在」，证明不了「新加的写 handler 有没有接线」。
        // 对高风险文件额外按文件钉住数量：删一行 / 新增一个没接线的 handler 都会红。
        for (src, want, who) in [
            (include_str!("routes/firewall.rs"), 7usize, "firewall"),
            (include_str!("routes/sites/conf.rs"), 3usize, "sites::conf"),
            (include_str!("routes/settings.rs"), 1usize, "settings"),
        ] {
            let code = crate::test_support::production_source(src);
            let got = code.matches("check_heavy(").count();
            assert_eq!(got, want, "{who} 的 check_heavy 接线数量 = {got}，期望 {want}；\
                新增写 handler 必须同步接线并更新本断言");
        }
        // ⭐ 活性自检：cases 是定长数组，删一条会直接编译失败；但「清单里少登记一个
        // 已接线的 action」不会让任何 needle 断言变红。再按文件钉一次全仓生产代码里
        // check_heavy 的总数，并要求每个文件至少扫到 1 处（防路径失效静默归零）：
        // 删掉任一行接线、或多出一行没登记的接线，都会在这里红。
        // ⚠ 边界：抓不到「新增一个完全没接线的重活 handler」——总数不变。
        //   那要靠新增端点时的评审纪律（定长清单 + 按文件计数）兜，别写成全覆盖。
        let all_route_sources: [(&str, &str); 14] = [
            ("containers", include_str!("routes/containers.rs")),
            ("firewall", include_str!("routes/firewall.rs")),
            ("backups::run", include_str!("routes/backups/plans.rs")),
            ("backups::restore", include_str!("routes/backups/restore.rs")),
            ("packages", include_str!("routes/services/packages.rs")),
            ("apps", include_str!("routes/apps.rs")),
            ("sites::apply", include_str!("routes/sites/apply.rs")),
            ("sites::conf", include_str!("routes/sites/conf.rs")),
            ("sites::ssl", include_str!("routes/sites/ssl.rs")),
            ("assistant", include_str!("routes/assistant.rs")),
            ("system", include_str!("routes/system.rs")),
            ("databases", include_str!("routes/databases.rs")),
            ("cron", include_str!("routes/cron.rs")),
            ("settings", include_str!("routes/settings.rs")),
        ];
        let total: usize = all_route_sources.iter().map(|(who, src)| {
            let code = crate::test_support::production_source(src);
            let n = code.matches("check_heavy(").count();
            assert!(n > 0, "{who} 未扫到任何限流接线（扫描失效，绝不能算通过）");
            n
        }).sum();
        assert_eq!(total, 30, "全仓 check_heavy 接线总数 = {total}，期望 30；\
            删掉任一接线或新增未接线的重活 handler 都必须显式更新本断言");
        for (src, action, who) in cases {
            // 生产段：剔注释行 + 剥离测试块（测试里出现同形 needle 会假绿，
            // 见 test_support::production_source 的说明）
            let code = crate::test_support::production_source(src);
            let needle = format!("check_heavy(&state, &s.username, \"{action}\")");
            assert!(
                code.contains(&needle),
                "{who} 缺少限流接线（应当有 `{needle}?;`）。删掉它不会让任何行为测试变红，\
                 所以这条断言是唯一防线。"
            );
        }
    }

    /// 只读档位必须真的比写档位宽松：若两者相同，轮询式只读端点会被误拦，
    /// 用户会看到"点了没反应"的 429（而写操作几乎不会连点到 10 次/分）。
    #[test]
    fn read_tier_is_more_permissive_than_heavy() {
        assert!(
            ActionLimiter::read().limit > ActionLimiter::heavy().limit,
            "只读档位必须比写档位宽松，否则前端轮询会被自己的正常访问打爆"
        );
        assert_eq!(ActionLimiter::read().window, ActionLimiter::heavy().window);
        // 也必须**真的有限**：等于 usize::MAX 等于没限
        assert!(ActionLimiter::read().limit < 1_000, "只读档位必须有实际上界");
    }

    /// ⭐⭐ 与 `heavy_handlers_are_actually_wired` 同源：删掉 handler 里那一行，
    /// **没有任何行为测试会变红**（少一层保护，功能照常），只能源码级断言。
    #[test]
    fn read_handlers_are_actually_wired() {
        let cases: [(&str, &str, &str); 15] = [
            (include_str!("routes/databases.rs"), "db.rows", "databases::rows"),
            (include_str!("routes/databases.rs"), "db.export", "databases::export_csv"),
            (include_str!("routes/services/mod.rs"), "service.journal", "services::journal"),
            (include_str!("routes/services/packages.rs"), "pkg.upgradable", "services::packages_upgradable"),
            (include_str!("routes/containers.rs"), "container.list", "containers::list"),
            (include_str!("routes/sites/conf.rs"), "site.logs", "sites::logs"),
            (include_str!("routes/databases.rs"), "db.query", "databases::query"),
            (include_str!("routes/containers.rs"), "container.images", "containers::images"),
            (include_str!("routes/containers.rs"), "container.logs", "containers::logs"),
            (include_str!("routes/containers.rs"), "container.stats", "containers::stats"),
            (include_str!("routes/containers.rs"), "container.networks", "containers::networks"),
            (include_str!("routes/containers.rs"), "container.volumes", "containers::volumes"),
            (include_str!("routes/containers.rs"), "container.compose_projects", "containers::compose_projects"),
            // 2026-12-18 容器审查：编排 list/get 读盘点，走只读档（比 heavy 宽松）。
            (include_str!("routes/containers.rs"), "container.stack_list", "containers::stack_list"),
            (include_str!("routes/containers.rs"), "container.stack_get", "containers::stack_get"),
        ];
        for (src, action, who) in cases {
            // 生产段：剔注释行 + 剥离测试块（测试里出现同形 needle 会假绿，
            // 见 test_support::production_source 的说明）
            let code = crate::test_support::production_source(src);
            let needle = format!("check_read(&state, &s.username, \"{action}\")");
            assert!(
                code.contains(&needle),
                "{who} 缺少只读限流接线（应当有 `{needle}?;`）。删掉它不会让任何行为测试变红，\
                 所以这条断言是唯一防线。"
            );
        }
    }

    #[test]
    fn users_and_actions_are_isolated() {
        let l = ActionLimiter::new(1, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(l.check_at("alice", "pull", at(t0, 0)).is_ok());
        assert!(l.check_at("alice", "pull", at(t0, 1)).is_err());
        // 换个用户同一动作：不受影响
        assert!(l.check_at("bob", "pull", at(t0, 1)).is_ok());
        // 同一用户换个动作：不受影响
        assert!(l.check_at("alice", "backup", at(t0, 1)).is_ok());
    }

    /// 全局 IP 限流：滑窗、被拒不计数、按 IP 隔离。钉死 IP_LIMIT 常量
    /// 被悄悄改小（正常浏览被误拦）或改大（失去限流意义）。
    #[test]
    fn ip_limiter_slides_isolates_and_does_not_count_rejections() {
        assert_eq!(IP_LIMIT, 600, "改阈值前先核对正常浏览余量，别静默放行/误拦");
        let l = IpLimiter::new();
        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let b: std::net::IpAddr = "192.0.2.2".parse().unwrap();
        let t0 = Instant::now();
        for _ in 0..IP_LIMIT {
            assert!(l.check_ip(a, t0).is_ok());
        }
        let wait = l.check_ip(a, t0).unwrap_err();
        assert!((1..=IP_WINDOW.as_secs()).contains(&wait));
        // 被拒的请求不计数：连刷两次 wait 不变（不会把自己越锁越久）
        assert_eq!(l.check_ip(a, t0).unwrap_err(), wait);
        // 别的 IP 不受影响
        assert!(l.check_ip(b, t0).is_ok());
        // 窗口滑过即恢复
        assert!(l.check_ip(a, at(t0, IP_WINDOW.as_secs() + 1)).is_ok());
    }

}