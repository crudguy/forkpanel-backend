//! 过期数据清理（设计方案 §1.4-8，已按实测修正）。
//!
//! # ⚠️ 实测修正：不要一律 `LIMIT 1000`
//! 20 万行表删除 10 万行：
//!
//! | 策略 | 总耗时 | **单次最长写锁** |
//! |---|---|---|
//! | 一次性 DELETE | **16.4 ms** | 16.43 ms |
//! | LIMIT 1000 | 60.6 ms | 5.83 ms |
//! | **LIMIT 5000** | 60.9 ms | **3.09 ms** ← 最优 |
//! | LIMIT 20000 | 62.5 ms | 12.63 ms |
//! | LIMIT 50000 | 63.2 ms | 31.76 ms |
//!
//! 100 万行表删除 50 万行：
//! | 一次性 | 91.1 ms | **91.11 ms** ❌ 超出 50ms 事务预算 |
//! | LIMIT 10000 | 340.1 ms | 12.70 ms ✅ |
//!
//! 结论：分批的价值在于**削平单次锁时长**，但批次过小会让总耗时涨 3.7 倍。
//! 所以按删除规模分档，见 [`batch_for`]。

use crate::{Result, WriteAck};
use panel_core::{PanelError, Tier};
use rusqlite::{Connection, OptionalExtension};

/// 按预估删除行数选择批次大小。**这是实测结论，不要凭直觉改。**
pub fn batch_for(estimated_rows: u64) -> Option<usize> {
    match estimated_rows {
        0..=50_000 => None,              // 一次性删除：锁 ~16ms，且最快
        50_001..=500_000 => Some(5_000), // 最坏锁 3.09ms
        _ => Some(10_000),               // 百万行级：一次性锁 91ms 超标
    }
}

/// 清理指标表。行数已知（由保留策略推算），无需 COUNT 全表。
pub fn prune_metrics(conn: &Connection, r: crate::aggregator::Retention) -> Result<WriteAck> {
    let now = now_unix();
    let mut changed = 0usize;

    // 刻意写成两条常量 SQL 而非 format!("DELETE FROM {}")：
    // 表名虽来自代码常量，但任何 `format!` 进 SQL 都会弱化"禁止拼接"这条可 grep 的纪律。
    // 1m 表 7 天 = 10,080 行；1h 表 90 天 = 2,160 行 —— 均 ≤5 万，一次性删除即可。
    const DEL_1M: &str = "DELETE FROM metrics_1m WHERE ts < ?1";
    const DEL_1H: &str = "DELETE FROM metrics_1h WHERE ts < ?1";

    changed += conn.execute(DEL_1M, rusqlite::params![now - (r.keep_1m_days as i64) * 86_400])
        .map_err(|e| PanelError::Database(format!("prune metrics_1m: {e}")))?;
    changed += conn.execute(DEL_1H, rusqlite::params![now - (r.keep_1h_days as i64) * 86_400])
        .map_err(|e| PanelError::Database(format!("prune metrics_1h: {e}")))?;
    Ok(WriteAck { rows_changed: changed })
}

/// 审计修剪令牌（030 迁移的 append-only 触发器的唯一合法 DELETE 通道）。
///
/// 触发器只放行「单行令牌表 `_audit_permit` 里有行」的 DELETE。生产路径上
/// 本函数跑在 writer.exec 的事务里：令牌的 INSERT 与回收 DELETE 同事务提交，
/// 任何已提交状态都不存在游离令牌，其他连接（读池）在 WAL 快照里也永远
/// 看不到它。RAII 保证任何退出路径（含中途失败）都回收——令牌残留等于
/// 审计删除被静默放行。
struct PrunePermit<'c>(&'c Connection);

impl<'c> PrunePermit<'c> {
    fn acquire(conn: &'c Connection) -> Result<Self> {
        // 不靠 IF NOT EXISTS 式兜底：令牌已有行说明重入/嵌套修剪（或上次
        // 回收失败），那是 bug，必须当场报错而不是静默共用令牌
        conn.execute("INSERT INTO _audit_permit(permit) VALUES (1)", [])
            .map_err(|e| PanelError::Database(format!("acquire audit prune permit: {e}")))?;
        Ok(Self(conn))
    }
}

impl Drop for PrunePermit<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.0.execute("DELETE FROM _audit_permit WHERE permit = 1", []) {
            // Drop 不能传播错误；令牌残留 = 审计删除放行窗口，必须留痕
            eprintln!("[error] audit prune permit 回收失败：{e}（审计删除令牌残留）");
        }
    }
}

/// 清理审计日志。
///
/// # 为什么默认是 90 天而不是 180 天（实测修正）
/// 180 天 × 200 条/天 = 36,000 行 = **4.12 MB**（含 ts 索引），是分层后指标体积（668KB）的 **6 倍**。
/// 90 天 × 50 条/天 = 360 KB。故默认收紧为 90 天 + 5 万行上限。
///
/// # append-only（030）
/// 本函数是 audit_log 的**唯一**合法 DELETE 通道（持 [`PrunePermit`]）。
/// 其余任何 UPDATE/DELETE 都被触发器拦下（`audit_log is append-only`）。
pub fn prune_audit(conn: &Connection, retention_days: u32, max_rows: u64) -> Result<WriteAck> {
    let _permit = PrunePermit::acquire(conn)?;
    let mut changed = 0usize;
    let cutoff = now_unix() - (retention_days as i64) * 86_400;
    changed += conn.execute("DELETE FROM audit_log WHERE ts < ?1", rusqlite::params![cutoff])
        .map_err(|e| PanelError::Database(format!("prune audit by time: {e}")))?;

    // 行数上限：超出部分按时间顺序删除（防"事件风暴"撑爆磁盘）
    let total: u64 = conn.query_row("SELECT count(*) FROM audit_log", [], |r| r.get(0))
        .unwrap_or(0);
    if total > max_rows {
        let excess = total - max_rows;
        // ⚠ 批大小必须夹到 excess：`batch_for` 在 ≤5 万行时返回 None（意为"一次性删完最快"），
        // 直接兜底成 10000 会让 `LIMIT 10000` 把**整表**删掉——即"超限"实际变成"清空"。
        // 这是本模块原有的潜伏 bug（测试只断言 `>= 40` 没查最终条数，故长期为绿）。
        let batch = batch_for(excess).unwrap_or(10_000).min(excess as usize);
        loop {
            let n = conn.execute(
                "DELETE FROM audit_log WHERE id IN
                 (SELECT id FROM audit_log ORDER BY ts ASC LIMIT ?1)",
                rusqlite::params![batch],
            ).map_err(|e| PanelError::Database(format!("prune audit by count: {e}")))?;
            changed += n;
            if n == 0 { break; }
            let left: u64 = conn.query_row("SELECT count(*) FROM audit_log", [], |r| r.get(0)).unwrap_or(0);
            if left <= max_rows { break; }
        }
    }
    Ok(WriteAck { rows_changed: changed })
}

/// 修剪后核对哈希链锚点（035），绝不无条件重写锚点。
///
/// # 为什么必须收紧（2026-12-21 复盘 P1）
/// 旧实现只要发现链尾与锚点不一致，就把锚点无条件 upsert 成当前 head。攻击者
/// 删掉尾部若干条后，下一次定时清理会把锚点"合法化"成截断后的新尾部，`verify()`
/// 的锚点检查随之通过——锚点存在的唯一目的（即使尾部被整段删除也能发现）被
/// 定期自动抹除。
///
/// 正常修剪只删最旧的行，而 `append` 每次都会把锚点推进到最新一条，因此修剪后
/// 链尾与锚点本应一致；不一致只可能是尾部被截断/篡改，或锚点被改动。这种情况
/// 下拒绝重写锚点并告警（保留证据），让 `verify()` 如实报 Broken。
///
/// 唯一允许写入的是锚点行缺失（老库升级或锚点表被清空后首次补写）：此时以当前
/// 链尾建立锚点。
pub fn rebase_audit_anchor(conn: &Connection) -> Result<()> {
    let head: Option<(i64, String)> = conn
        .query_row(
            "SELECT id, hash FROM audit_log WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| PanelError::Database(format!("rebase anchor: read head: {e}")))?;

    // 空链（新库/从未上链/全量清理）什么都不做
    let Some((id, hash)) = head else { return Ok(()) };

    let cur: Option<(i64, String)> = conn
        .query_row(
            "SELECT last_id, last_hash FROM audit_hash_anchor WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| PanelError::Database(format!("rebase anchor: read anchor: {e}")))?;

    match cur {
        // 一致（正常修剪后的常态）：不写
        Some((cid, ch)) if cid == id && ch == hash => return Ok(()),
        // 不一致：拒绝改写锚点，保留证据。尾部截断/锚点被改都会落到这里。
        Some((cid, ch)) => {
            eprintln!(
                "[error] 审计链尾与锚点不一致：锚点 id={cid} hash={ch}，链尾 id={id} hash={hash}；\
                 拒绝重写锚点（尾部可能被截断，请运行审计校验）"
            );
            return Ok(());
        }
        None => {}
    }

    // 锚点行缺失时才建立锚点（首次上链/迁移补写）
    conn.execute(
        "INSERT INTO audit_hash_anchor(id, last_id, last_hash, updated_ts) VALUES(1, ?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET last_id = ?1, last_hash = ?2, updated_ts = ?3",
        rusqlite::params![id, hash, now_unix()],
    )
    .map_err(|e| PanelError::Database(format!("rebase anchor: write: {e}")))?;
    Ok(())
}

/// 清理通知。
///
/// # 为什么需要它（此前是唯一漏网的业务表）
/// 通知只增不减：WAF 告警、任务完成、备份结果、证书到期都会写一行，而全仓
/// 唯一的 `DELETE FROM notifications` 是用户按 id 手动删除。列表查询有 `LIMIT`
/// （默认 50 / 上限 200），但**表本身无界**——对比 metrics / audit / task_runs /
/// block_events 都有 prune，这张表当时漏了。
///
/// 保留期与审计同口径（复用 `cfg.audit` 的两个旋钮）：两者都是"操作历史"，
/// 分开配只会多一个没人改的字段（见 MEMORY「配置项假控制」）。真需要分开再拆。
pub fn prune_notifications(conn: &Connection, retention_days: u32, max_rows: u64) -> Result<WriteAck> {
    let mut changed = 0usize;
    let cutoff = now_unix() - (retention_days as i64) * 86_400;
    changed += conn.execute("DELETE FROM notifications WHERE ts < ?1", rusqlite::params![cutoff])
        .map_err(|e| PanelError::Database(format!("prune notifications by time: {e}")))?;

    // 行数上限：防事件风暴（WAF 连续告警）把库撑大。删除顺序按 ts 升序，
    // 即**保留最新**的那 max_rows 条。
    let total: u64 = conn.query_row("SELECT count(*) FROM notifications", [], |r| r.get(0))
        .unwrap_or(0);
    if total > max_rows {
        let excess = total - max_rows;
        // 同 prune_audit：批大小夹到 excess，否则一次删光整表
        let batch = batch_for(excess).unwrap_or(10_000).min(excess as usize);
        loop {
            let n = conn.execute(
                "DELETE FROM notifications WHERE id IN
                 (SELECT id FROM notifications ORDER BY ts ASC LIMIT ?1)",
                rusqlite::params![batch],
            ).map_err(|e| PanelError::Database(format!("prune notifications by count: {e}")))?;
            changed += n;
            if n == 0 { break; }
            let left: u64 = conn.query_row("SELECT count(*) FROM notifications", [], |r| r.get(0))
                .unwrap_or(0);
            if left <= max_rows { break; }
        }
    }
    Ok(WriteAck { rows_changed: changed })
}

/// 清理任务执行记录（同审计策略）
pub fn prune_task_runs(conn: &Connection, retention_days: u32) -> Result<WriteAck> {
    let cutoff = now_unix() - (retention_days as i64) * 86_400;
    let n = conn.execute("DELETE FROM task_runs WHERE started_at < ?1", rusqlite::params![cutoff])
        .map_err(|e| PanelError::Database(format!("prune task_runs: {e}")))?;
    Ok(WriteAck { rows_changed: n })
}

/// 清理后执行一次 TRUNCATE checkpoint，把 WAL 收回主库。
///
/// 必要性：实测关闭 `wal_autocheckpoint` 后写入 5 万行，WAL 即膨胀到 **7.71MB 且持续增长**。
pub fn checkpoint_truncate(conn: &Connection) -> Result<()> {
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .map_err(|e| PanelError::Database(format!("checkpoint: {e}")))?;
    Ok(())
}

/// 清理任务的推荐执行时段（避开业务高峰），以及档位差异
pub fn schedule_hint(tier: Tier) -> &'static str {
    match tier {
        // nano 上清理本身也是 IO 负担，放到最空闲时段且只做时间维度清理
        Tier::Nano => "03:10（仅时间维度，跳过分批）",
        _ => "03:10",
    }
}

use panel_core::now_unix;
#[cfg(test)]
mod tests {
    use super::*;

    /// 夹具时间：`days` 天前，再向「更近」方向挪 12 小时，刻意**避开保留期边界**。
    ///
    /// ⚠ 不能直接写 `now - days * 86_400`：`prune_audit` / `prune_notifications`
    /// 内部各自再取一次 `now_unix()`，只要测试与生产这两次取时钟跨过整秒，边界上
    /// 那条（`ts` 恰好等于 `now - 保留天数*86400`）就会从「保留」翻成「删除」，
    /// 于是「应删 10 条」偶发变成 11 条。症状是**单独跑必过、`--workspace` 并行
    /// 跑才翻车**（并行调度让两次取时钟跨秒的概率从 ~0 升到不可忽略）。
    /// 挪 12 小时让边界两侧都有巨大余量，「91 天前才过期」的语义不变。
    const BOUNDARY_MARGIN: i64 = 43_200;

    fn ts_days_ago(now: i64, days: i64) -> i64 {
        now - days * 86_400 + BOUNDARY_MARGIN
    }

    #[test]
    fn batch_thresholds_match_measurements() {
        assert_eq!(batch_for(10_000), None, "1万行应一次性删除");
        assert_eq!(batch_for(50_000), None, "5万行仍一次性");
        assert_eq!(batch_for(50_001), Some(5_000));
        assert_eq!(batch_for(200_000), Some(5_000), "20万行用 5000（实测最坏锁 3.09ms）");
        assert_eq!(batch_for(1_000_000), Some(10_000), "百万行用 10000（一次性锁 91ms 超标）");
    }

    #[test]
    fn small_batches_are_not_always_better() {
        // 反直觉点：更"安全"的 1000 批次在 10 万行量级总耗时涨 3.7 倍，
        // 且最坏锁（5.83ms）反而差于 5000 批次（3.09ms）
        assert_ne!(batch_for(100_000), Some(1_000));
    }

    #[test]
    fn prune_runs_on_real_db() {
        let c = Connection::open_in_memory().unwrap();
        // 030 起 prune_audit 必须先持 `_audit_permit` 令牌（append-only 触发器的
        // 唯一合法 DELETE 通道）——夹具少了这张表，acquire 会以 no such table 失败。
        // 本测试量的是修剪数学（批次/收敛），故只建最小表结构、不建触发器；
        // 触发器行为由下方 migrated_db() 系列测试覆盖。
        c.execute_batch(
            "CREATE TABLE audit_log(id INTEGER PRIMARY KEY, ts INTEGER);
             CREATE TABLE _audit_permit(permit INTEGER PRIMARY KEY)",
        ).unwrap();
        let now = now_unix();
        // 插入 1~100 天前的 100 条（刻意不含"今天"，这样保留 90 天时被删的正好是
        // 91~100 天前那 10 条；若从 0 开始则只有 9 条，与保留语义对不上）
        for i in 1..=100u32 {
            c.execute("INSERT INTO audit_log(ts) VALUES(?1)",
                      rusqlite::params![ts_days_ago(now, i as i64)]).unwrap();
        }
        // 保留 90 天 → 删除 91 天之前的记录
        let ack = prune_audit(&c, 90, 50_000).unwrap();
        assert_eq!(ack.rows_changed, 10, "100 条中 91~100 天前的 10 条应被删除");
        // 再触发行数上限：必须**精确**收敛到 50，而不是被一次性删光
        let ack = prune_audit(&c, 90, 50).unwrap();
        assert_eq!(ack.rows_changed, 40, "90 行保留 50 ⇒ 只需删 40 行");
        let left: u64 = c.query_row("SELECT count(*) FROM audit_log", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 50, "上限必须精确收敛到 max_rows（原实现会删光整表）");
    }

    #[test]
    fn prune_notifications_by_time_then_by_count() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE notifications(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, read INTEGER NOT NULL DEFAULT 0)",
        ).unwrap();
        let now = now_unix();
        // 1~100 天前各一条：保留 90 天时，91~100 天前那 10 条应被删
        for i in 1..=100u32 {
            c.execute("INSERT INTO notifications(ts) VALUES(?1)",
                      rusqlite::params![ts_days_ago(now, i as i64)]).unwrap();
        }
        // 夹具自检：不能有任何一条落在保留期边界 ±1 小时内。这条断言是
        // ts_days_ago 存在的理由——谁把它改回 `now - days*86400`，本测试就会
        // 立刻红，而不是变回「并行跑偶发多删一条」的幽灵。
        let near: u64 = c.query_row(
            "SELECT count(*) FROM notifications WHERE abs(ts - ?1) < 3600",
            rusqlite::params![now - 90 * 86_400], |r| r.get(0)).unwrap();
        assert_eq!(near, 0, "夹具不得把记录放在保留期边界上（会与生产侧取时钟跨秒抢跑）");

        let ack = prune_notifications(&c, 90, 50_000).unwrap();
        assert_eq!(ack.rows_changed, 10, "91~100 天前的 10 条应被删除");

        // 再触发行数上限：保留最新 50 条
        let ack = prune_notifications(&c, 90, 50).unwrap();
        assert_eq!(ack.rows_changed, 40, "90 行保留 50 ⇒ 只需删 40 行");
        let left: u64 = c.query_row("SELECT count(*) FROM notifications", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 50, "上限必须精确收敛到 max_rows");

        // 保留的是**最新**那些（ts 最大），最老的一条必须已消失
        let oldest: u64 = c.query_row("SELECT count(*) FROM notifications WHERE ts = ?1",
            rusqlite::params![ts_days_ago(now, 89)], |r| r.get(0)).unwrap();
        assert_eq!(oldest, 0, "删除顺序必须按 ts 升序（保留最新）");
    }

    #[test]
    fn prune_notifications_is_noop_when_under_limits() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE notifications(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, read INTEGER NOT NULL DEFAULT 0)",
        ).unwrap();
        let now = now_unix();
        for i in 0..5 {
            c.execute("INSERT INTO notifications(ts) VALUES(?1)",
                      rusqlite::params![now - i * 60]).unwrap();
        }
        let ack = prune_notifications(&c, 90, 50_000).unwrap();
        assert_eq!(ack.rows_changed, 0, "未超期未超限时不得删除任何行");
        let left: u64 = c.query_row("SELECT count(*) FROM notifications", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 5);
    }

    // ── 030：审计 append-only 触发器（夹具必须跑真迁移，否则触发器根本不存在、
    //    「被拦」断言恒绿——夹具不真实则负向不转红）──

    fn migrated_db() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        crate::migrate::apply(&mut c).unwrap();
        c
    }

    fn insert_audit(c: &Connection, ts: i64) {
        c.execute(
            "INSERT INTO audit_log(ts, actor, action, result) VALUES(?1, 't', 't.op', 'ok')",
            rusqlite::params![ts],
        ).unwrap();
    }

    #[test]
    fn migrated_db_has_append_only_triggers() {
        // 夹具自检：触发器不在位，后续所有「被拦」断言都是假绿
        let c = migrated_db();
        let n: u64 = c.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='trigger'
             AND name IN ('audit_append_only_no_update','audit_append_only_no_delete')",
            [], |r| r.get(0),
        ).unwrap();
        assert_eq!(n, 2, "030 迁移必须创建两个 append-only 触发器");
    }

    #[test]
    fn audit_update_is_blocked() {
        let c = migrated_db();
        insert_audit(&c, now_unix());
        let msg = c.execute("UPDATE audit_log SET result='error'", []).unwrap_err().to_string();
        assert!(msg.contains("append-only"), "UPDATE 必须被拦下：{msg}");
    }

    #[test]
    fn audit_delete_without_permit_is_blocked() {
        let c = migrated_db();
        insert_audit(&c, now_unix());
        let msg = c.execute("DELETE FROM audit_log", []).unwrap_err().to_string();
        assert!(msg.contains("append-only"), "无令牌 DELETE 必须被拦下：{msg}");
        let n: u64 = c.query_row("SELECT count(*) FROM audit_log", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "被拦的 DELETE 不得删掉任何行");
    }

    #[test]
    fn prune_audit_holds_permit_and_releases_it() {
        let c = migrated_db();
        let now = now_unix();
        for i in 1..=100u32 {
            insert_audit(&c, ts_days_ago(now, i as i64));
        }
        let ack = prune_audit(&c, 90, 50_000).unwrap();
        assert_eq!(ack.rows_changed, 10, "持令牌的保留期修剪必须照常工作");
        // 令牌已回收：修剪结束后裸 DELETE 仍要被拦
        let msg = c.execute("DELETE FROM audit_log", []).unwrap_err().to_string();
        assert!(msg.contains("append-only"), "修剪结束令牌必须已回收：{msg}");
    }

    #[test]
    fn prune_permit_rejects_reentry_and_recovers_after_drop() {
        let c = migrated_db();
        let p1 = PrunePermit::acquire(&c).unwrap();
        assert!(PrunePermit::acquire(&c).is_err(), "同连接重入必须报错（嵌套修剪是 bug）");
        drop(p1);
        PrunePermit::acquire(&c).unwrap(); // 回收后可再获取
    }

    #[test]
    fn prune_permit_released_on_early_exit() {
        let c = migrated_db();
        insert_audit(&c, now_unix());
        {
            let _p = PrunePermit::acquire(&c).unwrap();
            // 模拟修剪中途失败：提前离开作用域
        }
        let msg = c.execute("DELETE FROM audit_log", []).unwrap_err().to_string();
        assert!(msg.contains("append-only"), "错误路径也必须回收令牌：{msg}");
    }

    // ───────── 035：哈希链锚点收敛 ─────────

    /// 夹具：带 035 两列 + 锚点表的最小库。审计链的哈希计算在 panel-api，
    /// panel-db 不该反向依赖它，所以这里直接写死若干 `hash` 值——
    /// 本模块只关心「锚点是否跟着链尾走」，不关心链值怎么算出来的。
    fn audit_db_with_chain() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE audit_log(
                id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL,
                actor_ip TEXT, action TEXT NOT NULL, target TEXT, result TEXT NOT NULL,
                detail_json TEXT, prev_hash TEXT, hash TEXT);
             CREATE TABLE audit_hash_anchor(
                id INTEGER PRIMARY KEY CHECK (id = 1), last_id INTEGER NOT NULL,
                last_hash TEXT NOT NULL, updated_ts INTEGER NOT NULL);
             CREATE TABLE _audit_permit(permit INTEGER PRIMARY KEY);",
        ).unwrap();
        c
    }

    fn push_chained(c: &Connection, id: i64, ts: i64) {
        c.execute(
            "INSERT INTO audit_log(id, ts, actor, action, result, prev_hash, hash)
             VALUES(?1, ?2, 'admin', 'act', 'ok', ?3, ?4)",
            rusqlite::params![id, ts, format!("prev{id}"), format!("hash{id}")],
        ).unwrap();
        let now = now_unix();
        c.execute(
            "INSERT INTO audit_hash_anchor(id, last_id, last_hash, updated_ts) VALUES(1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET last_id=?1, last_hash=?2, updated_ts=?3",
            rusqlite::params![id, format!("hash{id}"), now],
        ).unwrap();
    }

    /// 正常修剪（只删最老的行）不该改动锚点——锚点本来就指向最新的那条。
    #[test]
    fn rebase_is_noop_when_anchor_already_at_head() {
        let c = audit_db_with_chain();
        let now = now_unix();
        push_chained(&c, 1, now - 100 * 86_400);
        push_chained(&c, 2, now - 90 * 86_400);
        push_chained(&c, 3, now - 86_400);

        prune_audit(&c, 90, 50_000).unwrap(); // 删掉 id=1
        rebase_audit_anchor(&c).unwrap();

        let (lid, lhash): (i64, String) = c
            .query_row("SELECT last_id, last_hash FROM audit_hash_anchor WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((lid, lhash.as_str()), (3, "hash3"), "锚点仍应指向链尾 id=3");
    }

    /// 全部过期被清空时链尾为空：锚点保留原值（无从收敛），函数不能 panic、不能写坏。
    #[test]
    fn rebase_keeps_anchor_when_all_rows_pruned() {
        let c = audit_db_with_chain();
        let now = now_unix();
        push_chained(&c, 1, now - 200 * 86_400);
        push_chained(&c, 2, now - 190 * 86_400);
        push_chained(&c, 3, now - 180 * 86_400);

        // 全部过期：链尾也被清掉，锚点悬空
        prune_audit(&c, 90, 50_000).unwrap();
        assert_eq!(c.query_row("SELECT count(*) FROM audit_log", [], |r| r.get::<_, i64>(0)).unwrap(), 0);

        rebase_audit_anchor(&c).unwrap();

        // 空链：锚点保留原值（无从收敛），但函数不能 panic、不能写坏
        let n: i64 = c.query_row("SELECT count(*) FROM audit_hash_anchor", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "锚点行必须仍在（只是无法收敛到新值）");
    }

    /// 部分修剪：链尾存活时锚点保持指向链尾，绝不退到被删的行上。
    #[test]
    fn rebase_never_points_anchor_at_deleted_row() {
        let c = audit_db_with_chain();
        let now = now_unix();
        push_chained(&c, 1, now - 200 * 86_400);
        push_chained(&c, 2, now - 86_400);

        prune_audit(&c, 90, 50_000).unwrap();
        rebase_audit_anchor(&c).unwrap();

        let lid: i64 = c
            .query_row("SELECT last_id FROM audit_hash_anchor WHERE id=1", [], |r| r.get(0))
            .unwrap();
        let exists: i64 = c
            .query_row("SELECT count(*) FROM audit_log WHERE id=?1", rusqlite::params![lid], |r| r.get(0))
            .unwrap();
        assert_eq!(exists, 1, "锚点必须指向仍然存在的行，实际指向 id={lid}");
    }

    /// 未上链的库（hash 全 NULL）：rebase 必须静默跳过，不能把 NULL 写成锚点。
    #[test]
    fn rebase_ignores_unchained_database() {
        let c = audit_db_with_chain();
        c.execute(
            "INSERT INTO audit_log(id, ts, actor, action, result) VALUES(1, 1, 'old', 'legacy', 'ok')",
            [],
        ).unwrap();
        rebase_audit_anchor(&c).unwrap();
        let n: i64 = c.query_row("SELECT count(*) FROM audit_hash_anchor", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "无链值时不该写锚点");
    }

    /// 尾部截断后跑清理：锚点绝不能被「合法化」到截断后的链尾。
    /// 旧实现在这里无条件 upsert，verify 的尾部截断检测被静默架空。
    #[test]
    fn rebase_refuses_to_wash_anchor_after_tail_truncation() {
        let c = audit_db_with_chain();
        let now = now_unix();
        push_chained(&c, 1, now - 300);
        push_chained(&c, 2, now - 200);
        push_chained(&c, 3, now - 100);
        // 模拟攻击者删掉尾部 id=3（绕过 append-only 触发器）
        c.execute("DELETE FROM audit_log WHERE id = 3", []).unwrap();

        rebase_audit_anchor(&c).unwrap();

        let (lid, lhash): (i64, String) = c
            .query_row("SELECT last_id, last_hash FROM audit_hash_anchor WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(
            (lid, lhash.as_str()),
            (3, "hash3"),
            "锚点必须保留原链尾，不得被截断后的 head 洗白"
        );
    }

    /// 锚点行缺失时允许以当前链尾补写（首次上链/迁移补写）。
    #[test]
    fn rebase_initializes_missing_anchor_from_head() {
        let c = audit_db_with_chain();
        push_chained(&c, 1, now_unix() - 100);
        c.execute("DELETE FROM audit_hash_anchor", []).unwrap();

        rebase_audit_anchor(&c).unwrap();

        let lid: i64 = c
            .query_row("SELECT last_id FROM audit_hash_anchor WHERE id=1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(lid, 1, "锚点缺失时应以当前链尾补写");
    }
}
