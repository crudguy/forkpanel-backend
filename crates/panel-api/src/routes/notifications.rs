//! 站内通知（in-app notifications）。
//!
//! **为什么先做站内、不做邮件/Webhook**：外部通道需要 `reqwest`（HTTP）与
//! `lettre`（SMTP），各占一个直接依赖位；依赖预算门禁 [8] 上限 38、当前 36，
//! 须留给更高价值模块。站内通知零新增依赖，且对单机面板已覆盖主要诉求——
//! **用户打开面板就能看见**，而不是依赖外部可达性。
//!
//! **去重**：`dedup_key` 唯一约束 + `INSERT OR IGNORE`。是否去重由调用方决定：
//! 把时间粒度编进键（如按天 `backup:3:fail:20260929`）即可实现"同类问题每天最多一条"，
//! 避免每次失败都刷屏。键为 `NULL` 表示不去重。
//!
//! **落点纪律**：只报**需要人处置**的事。成功不通知（避免噪音），
//! 失败/风险才通知——通知一旦变成噪音，用户会整体忽略它。

use crate::{
    auth::perm,
    error::{ok, ApiError, ApiResult},
    routes::{audit, Auth, Shared},
};
use axum::{
    extract::{Path as AxPath, Query, State},
    Json,
};
use panel_core::PanelError;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

// SQL 全部写成编译期常量（分层门禁 [5] 禁止 format! 拼 SQL，与 sites.rs 同一纪律）
//
// ⚠ **已读状态来自关联表，不来自 notifications.read**（044 起按用户隔离）：
// `read` 由 `EXISTS(SELECT 1 FROM notification_reads WHERE user_id = ? AND
// notification_id = n.id)` 计算——同一条通知对 A 已读、对 B 未读。
// 旧的 `notifications.read` 列仅作存量回填来源（见 044 迁移），此后不再被消费。
const SQL_LIST_ALL: &str = "SELECT n.id, n.ts, n.level, n.source, n.title, n.body, \
     EXISTS(SELECT 1 FROM notification_reads r WHERE r.user_id = ?3 AND r.notification_id = n.id) \
     FROM notifications n ORDER BY n.ts DESC LIMIT ?1 OFFSET ?2";
const SQL_LIST_UNREAD: &str = "SELECT n.id, n.ts, n.level, n.source, n.title, n.body, \
     EXISTS(SELECT 1 FROM notification_reads r WHERE r.user_id = ?3 AND r.notification_id = n.id) \
     FROM notifications n \
     WHERE NOT EXISTS(SELECT 1 FROM notification_reads r WHERE r.user_id = ?3 AND r.notification_id = n.id) \
     ORDER BY n.ts DESC LIMIT ?1 OFFSET ?2";
/// 未读计数：同样按当前用户算（044 起不再是全局未读数）。
const SQL_UNREAD_COUNT: &str = "SELECT COUNT(*) FROM notifications n \
     WHERE NOT EXISTS(SELECT 1 FROM notification_reads r WHERE r.user_id = ?1 AND r.notification_id = n.id)";
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;

#[derive(Debug, Serialize)]
pub struct NotificationDto {
    pub id: i64,
    pub ts: i64,
    pub level: String,
    pub source: String,
    pub title: String,
    pub body: Option<String>,
    /// **当前登录用户**是否已读过（044 起按用户隔离，不再是全局标记）。
    pub read: bool,
}

fn row_dto(r: &rusqlite::Row<'_>) -> rusqlite::Result<NotificationDto> {
    Ok(NotificationDto {
        id: r.get(0)?,
        ts: r.get(1)?,
        level: r.get(2)?,
        source: r.get(3)?,
        title: r.get(4)?,
        body: r.get(5)?,
        // EXISTS 表达式返回 0/1 整数
        read: r.get::<_, i64>(6)? != 0,
    })
}

/// 通知级别（**编译期枚举**）。
///
/// 取值必须与 `docs/api/openapi.yaml` 的 `Notification.level` 枚举一致
/// （info / warn / crit）。此前这里是 `&'static str` + 运行期白名单：
/// 写错一个值只会被静默降级成 warn，调用方与测试都看不见——备份产物
/// 校验失败因此长期以"警告"而非"错误"呈现。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifLevel {
    Info,
    Warn,
    Crit,
}

impl NotifLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Crit => "crit",
        }
    }
}

/// 新通知。`source` 为空时落库为 `system`（通知失败不该让业务操作失败）。
pub struct NewNotification {
    /// 级别由调用方在编译期确定，不再接受任意字符串
    pub level: NotifLevel,
    pub source: &'static str,
    pub title: String,
    pub body: Option<String>,
    /// 去重键；`None` = 不去重
    pub dedup_key: Option<String>,
}

/// 落一条通知。**永不因通知失败而中断调用方**：结果仅记日志。
///
/// 当前生产者只有两处：备份/恢复计划（`routes::backups`）与 WAF 拦截告警
/// （`routes::waf_alert`）。证书续期、站点下发、内部周期任务失败走外部告警
/// （`alert.rs`，需配置 webhook）与 journald，**不会**自动落到站内通知——
/// 新增来源必须显式调用本函数，别指望"失败钩子会兜住"。
pub async fn push(db: &Arc<panel_db::WriterActor>, n: NewNotification) {
    let level = n.level.as_str();
    let source = if n.source.is_empty() { "system" } else { n.source };
    let ts = crate::now_unix();
    let res = db
        .exec(move |conn| {
            conn.execute(
                "INSERT OR IGNORE INTO notifications(ts, level, source, title, body, dedup_key) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![ts, level, source, n.title, n.body, n.dedup_key],
            )
            .map(|_| panel_db::WriteAck { rows_changed: 1 })
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await;
    if let Err(e) = res {
        eprintln!("[panel] 写入通知失败：{e}");
    }
}

// ─────────────── 端点 ───────────────

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub limit: Option<u32>,
    /// 分页游标；默认 0（最新一页）
    pub offset: Option<u32>,
    /// true = 只要未读
    pub unread_only: Option<bool>,
}

/// GET /api/v1/notifications
pub async fn list(
    State(state): State<Shared>,
    Auth(s): Auth,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_VIEW)?;
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let offset = q.offset.unwrap_or(0);
    let unread_only = q.unread_only.unwrap_or(false);

    let items = state
        .pool
        .with(move |conn| {
            // WHERE 分支在 Rust 侧选定后各自 prepare（参数化，值不进 SQL 文本）
            let sql = if unread_only { SQL_LIST_UNREAD } else { SQL_LIST_ALL };
            let mut st = conn
                .prepare(sql)
                .map_err(|e| PanelError::Database(e.to_string()))?;
            // ?1=limit ?2=offset ?3=user_id（uid 放在最后，两条 SQL 形状一致）
            let it = st
                .query_map(rusqlite::params![limit, offset, s.user_id], row_dto)
                .map_err(|e| PanelError::Database(e.to_string()))?;
            it.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await?;
    Ok(ok(items))
}

/// GET /api/v1/notifications/unread-count —— 前端徽章用（轻量，单行聚合）
pub async fn unread_count(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_VIEW)?;
    let uid = s.user_id;
    let count: i64 = state
        .pool
        .with(move |conn| {
            // 按**当前用户**算未读：044 起不是全局未读数（否则 A 已读会清掉 B 的角标）
            conn.query_row(SQL_UNREAD_COUNT, [uid], |r| r.get(0))
                .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await?;
    Ok(ok(serde_json::json!({ "count": count })))
}

/// POST /api/v1/notifications/{id}/read
pub async fn mark_read(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::NOTIFICATION_MANAGE)?;
    // 先确认通知存在：写侧改为「插关联行」后，通知不存在会让 INSERT 撞 FK 约束
    // （500），而非旧实现的 UPDATE 影响 0 行（404）。404 是这里的正确语义。
    if !notification_exists(&state, id).await? {
        return Err(ApiError::not_found("notification"));
    }
    // 幂等：重复标记同一条**不是错误**（用户连点两次、或别人已标过），
    // 故不能用「影响行数 == 0」判 404——那会把「已读过」误报成「不存在」。
    set_read(&state, s.user_id, Some(id)).await?;
    Ok(ok(true))
}

/// 通知是否存在（只读查询，走连接池）。
async fn notification_exists(state: &Shared, id: i64) -> ApiResult<bool> {
    let exists = state
        .pool
        .with(move |conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM notifications WHERE id = ?1)",
                [id],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await?;
    Ok(exists)
}

/// POST /api/v1/notifications/read-all
pub async fn read_all(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::NOTIFICATION_MANAGE)?;
    let changed = set_read(&state, s.user_id, None).await?;
    Ok(ok(serde_json::json!({ "updated": changed })))
}

/// 标记已读。**只作用于当前用户**（044 起按用户隔离）。
///
/// `id=None` 表示把**该用户**尚未读过的全部通知标记已读。
/// 返回受影响行数（= 本次新标记为已读的条数）。
///
/// 实现要点：
/// - 写的是关联表 `notification_reads`，**不改** `notifications.read`
///   （那是全局列，改它会串味到其他用户）。
/// - 单条用 `INSERT OR IGNORE`：重复标记同一条不报错、也不重复计行。
/// - 全部用 `INSERT … SELECT` 把当前用户还没读过的通知批量插入；
///   用 `NOT EXISTS` 排除已读，故只有「本次新标记」的行才会被计数。
/// - 通知不存在时（外键约束失败）视为 not found，与旧行为一致。
async fn set_read(state: &Shared, uid: i64, id: Option<i64>) -> ApiResult<i64> {
    let n = state
        .db
        .exec(move |conn| {
            let rows = match id {
                Some(i) => conn.execute(
                    "INSERT OR IGNORE INTO notification_reads(user_id, notification_id, read_at) \
                     VALUES(?1, ?2, ?3)",
                    rusqlite::params![uid, i, crate::now_unix()],
                ),
                None => conn.execute(
                    "INSERT OR IGNORE INTO notification_reads(user_id, notification_id, read_at) \
                     SELECT ?1, n.id, ?2 FROM notifications n \
                     WHERE NOT EXISTS(SELECT 1 FROM notification_reads r \
                                      WHERE r.user_id = ?1 AND r.notification_id = n.id)",
                    rusqlite::params![uid, crate::now_unix()],
                ),
            }
            .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: rows })
        })
        .await?;
    Ok(n.rows_changed as i64)
}

/// DELETE /api/v1/notifications/{id}
pub async fn remove(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SYSTEM_MANAGE)?;
    let n = state
        .db
        .exec(move |conn| {
            let rows = conn
                .execute("DELETE FROM notifications WHERE id = ?1", [id])
                .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: rows })
        })
        .await?;
    if n.rows_changed == 0 {
        return Err(ApiError::not_found("notification"));
    }
    audit(&state, &s, "notification.delete", &id.to_string(), "ok").await;
    Ok(ok(true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    fn mem_db() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        panel_db::migrate::apply(&mut c).unwrap();
        c
    }

    fn mk_user(c: &Connection, uid: i64) {
        c.execute(
            "INSERT INTO users(id, username, pwd_hash, role, allowed_roots, created_at) \
             VALUES(?1, ?2, 'x', 'operator', '[]', 100)",
            rusqlite::params![uid, format!("u{uid}")],
        )
        .unwrap();
    }

    fn mk_notif(c: &Connection, id: i64, read: i64) {
        c.execute(
            "INSERT INTO notifications(id, ts, level, source, title, body, dedup_key, read) \
             VALUES(?1, 1000, 'warn', 'backup', '备份失败', 'body', NULL, ?2)",
            rusqlite::params![id, read],
        )
        .unwrap();
    }

    /// 某用户对某条通知的已读态（读侧的真实判定表达式，与 list 用的 SQL 同形）。
    fn is_read(c: &Connection, uid: i64, nid: i64) -> bool {
        let v: i64 = c
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM notification_reads WHERE user_id = ?1 AND notification_id = ?2)",
                rusqlite::params![uid, nid],
                |r| r.get(0),
            )
            .unwrap();
        v != 0
    }

    fn unread_count(c: &Connection, uid: i64) -> i64 {
        c.query_row(SQL_UNREAD_COUNT, [uid], |r| r.get(0)).unwrap()
    }

    /// 模拟 `set_read` 的单条分支（与 handler 同一条 SQL）。
    fn mark_one(c: &Connection, uid: i64, nid: i64) -> usize {
        c.execute(
            "INSERT OR IGNORE INTO notification_reads(user_id, notification_id, read_at) \
             VALUES(?1, ?2, ?3)",
            rusqlite::params![uid, nid, 100],
        )
        .unwrap()
    }

    /// 模拟 `set_read` 的全部分支（与 handler 同一条 SQL）。
    fn mark_all(c: &Connection, uid: i64) -> usize {
        c.execute(
            "INSERT OR IGNORE INTO notification_reads(user_id, notification_id, read_at) \
             SELECT ?1, n.id, ?2 FROM notifications n \
             WHERE NOT EXISTS(SELECT 1 FROM notification_reads r \
                              WHERE r.user_id = ?1 AND r.notification_id = n.id)",
            rusqlite::params![uid, 100],
        )
        .unwrap()
    }

    // ───────── 隔离性：本次改动的核心判据 ─────────

    /// **负向对照**：A 标记已读后，B 的未读数必须不变。
    ///
    /// 这条测试专门钉死 044 修的那个 bug：旧实现是全局
    /// `UPDATE notifications SET read = 1 WHERE id = ?1`（不带 user_id），
    /// A 一点已读，B 的角标就跟着消失。若哪天实现退回全局写法，
    /// 这里会红——B 的未读数会变成 0。
    #[test]
    fn marking_read_for_one_user_does_not_affect_another() {
        let c = mem_db();
        mk_user(&c, 1);
        mk_user(&c, 2);
        mk_notif(&c, 10, 0);

        assert_eq!(unread_count(&c, 1), 1, "A 初始应有一条未读");
        assert_eq!(unread_count(&c, 2), 1, "B 初始应有一条未读");

        // A 标记已读
        mark_one(&c, 1, 10);

        assert!(is_read(&c, 1, 10), "A 应看到已读");
        assert!(!is_read(&c, 2, 10), "B 不应被 A 的操作影响 —— 这就是本次修复的 bug");
        assert_eq!(unread_count(&c, 1), 0, "A 的未读应清零");
        assert_eq!(unread_count(&c, 2), 1, "B 的未读数必须保持 1（旧实现会变成 0）");
    }

    /// 「全部已读」也必须只影响当前用户——旧实现 `UPDATE ... WHERE read = 0`
    /// 是全局的，B 的未读会被一起清掉。
    #[test]
    fn read_all_only_affects_current_user() {
        let c = mem_db();
        mk_user(&c, 1);
        mk_user(&c, 2);
        mk_notif(&c, 10, 0);
        mk_notif(&c, 11, 0);

        mark_all(&c, 1);

        assert_eq!(unread_count(&c, 1), 0, "A 的未读应全清");
        assert_eq!(unread_count(&c, 2), 2, "B 的未读必须不受影响（旧实现会变成 0）");
        assert!(!is_read(&c, 2, 10), "B 的已读态不应被 A 的 read-all 改写");
    }

    /// 正向：同一用户自己标记 / 全部标记，行为符合预期（不能只测隔离不测正常路径）。
    #[test]
    fn single_user_flow_works() {
        let c = mem_db();
        mk_user(&c, 1);
        mk_notif(&c, 10, 0);
        mk_notif(&c, 11, 0);

        mark_one(&c, 1, 10);
        assert!(is_read(&c, 1, 10));
        assert_eq!(unread_count(&c, 1), 1, "还有一条未读");

        mark_all(&c, 1);
        assert_eq!(unread_count(&c, 1), 0, "全部已读后未读清零");
        assert!(is_read(&c, 1, 11));
    }

    /// 幂等：重复标记同一条不得报错、不得重复计行。
    /// 旧实现是 UPDATE（重复执行影响行数仍为 1，因为 SQLite 的 changes() 统计
    /// 被匹配的行而非真正变化的列——这点容易被误记），新实现是 INSERT OR IGNORE，
    /// 第二次必然是 0 行。若将来改成「0 行即报错」，会误伤「连点两次」的真实场景。
    #[test]
    fn marking_twice_is_idempotent() {
        let c = mem_db();
        mk_user(&c, 1);
        mk_notif(&c, 10, 0);

        assert_eq!(mark_one(&c, 1, 10), 1, "首次插入应影响 1 行");
        assert_eq!(mark_one(&c, 1, 10), 0, "重复插入应为 0 行（OR IGNORE）");
        assert!(is_read(&c, 1, 10), "已读态不受重复插入影响");

        // read-all 重复执行同样幂等
        assert_eq!(mark_all(&c, 1), 0, "已全部已读后再次 read-all 应为 0 行");
    }

    /// FK 行为实测：通知不存在时插关联行必须**失败**（不能被 OR IGNORE 吞掉）。
    ///
    /// 这条是 `mark_read` 里「先查存在性」那段代码的依据：
    /// 若 FK 违反被静默忽略，则写侧无法区分「插成功」与「通知不存在」，
    /// 已读标记会悄无声息地丢失。
    #[test]
    fn foreign_key_violation_is_not_silently_ignored() {
        let c = mem_db();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        mk_user(&c, 1);

        let r = c.execute(
            "INSERT OR IGNORE INTO notification_reads(user_id, notification_id, read_at) \
             VALUES(?1, ?2, ?3)",
            rusqlite::params![1i64, 999i64, 100i64],
        );
        assert!(r.is_err(), "通知不存在时插关联行必须报错，不能被 OR IGNORE 静默吞掉");

        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM notification_reads", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "失败后不得留下半截行");
    }

    /// 级联删除：通知被删（用户手动删 / prune 清理）后，关联行必须自动消失。
    /// 否则 `notification_reads` 会无界增长——与通知表同命。
    #[test]
    fn deleting_notification_cascades_to_reads() {
        let c = mem_db();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        mk_user(&c, 1);
        mk_notif(&c, 10, 0);
        mark_one(&c, 1, 10);
        assert_eq!(mark_one(&c, 1, 10), 0);

        c.execute("DELETE FROM notifications WHERE id = 10", []).unwrap();

        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM notification_reads", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "通知删除后关联行必须级联清除（否则表会无界增长）");
    }

    /// 存量回填：升级前全局已读（read=1）的通知，升级后对**所有现有用户**都是已读。
    ///
    /// 口径若错（回填成「未读」），升级瞬间所有人会看到一大片未读角标 —— 升级即噪音。
    /// 这条测试用「先造 043 状态的库（无 044 表），再跑 044」复现真实升级路径。
    #[test]
    fn migration_backfills_global_reads_to_all_existing_users() {
        let mut c = Connection::open_in_memory().unwrap();
        // 只跑到 043（不含 044），造出升级前的状态
        panel_db::migrate::apply_to(&mut c, 43).unwrap();
        mk_user(&c, 1);
        mk_user(&c, 2);
        mk_notif(&c, 10, 1); // 升级前已读
        mk_notif(&c, 11, 0); // 升级前未读

        // 跑 044
        panel_db::migrate::apply(&mut c).unwrap();

        assert!(is_read(&c, 1, 10), "存量已读通知对用户1应保持已读");
        assert!(is_read(&c, 2, 10), "存量已读通知对用户2也应保持已读");
        assert!(!is_read(&c, 1, 11), "存量未读通知仍应是未读");
        assert!(!is_read(&c, 2, 11), "存量未读通知仍应是未读");

        // 升级后未读数：每人都只剩那条原本未读的
        assert_eq!(unread_count(&c, 1), 1);
        assert_eq!(unread_count(&c, 2), 1);
    }

    /// 幂等回填：迁移重跑不得插出第二份（否则关联表膨胀）。
    #[test]
    fn backfill_is_idempotent() {
        let mut c = Connection::open_in_memory().unwrap();
        panel_db::migrate::apply_to(&mut c, 43).unwrap();
        mk_user(&c, 1);
        mk_notif(&c, 10, 1);
        panel_db::migrate::apply(&mut c).unwrap();

        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM notification_reads", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1, "回填应只产生 1 行");
    }

    // ───────── 既有契约 ─────────

    #[test]
    fn limit_is_clamped() {
        // 上溢与下溢都必须落在 [1, MAX_LIMIT]
        assert_eq!(0u32.clamp(1, MAX_LIMIT), 1);
        assert_eq!(9999u32.clamp(1, MAX_LIMIT), MAX_LIMIT);
        assert_eq!(DEFAULT_LIMIT, 50);
    }

    /// 两条 WHERE 分支必须都带 OFFSET：曾各写一份 SQL，漏一条就会出现
    /// 「全部列表能翻页、未读筛选的翻页永远是第一页」这种半残功能。
    #[test]
    fn both_list_branches_support_offset() {
        for sql in [SQL_LIST_ALL, SQL_LIST_UNREAD] {
            assert!(sql.contains("LIMIT ?1"), "缺 LIMIT：{sql}");
            assert!(sql.contains("OFFSET ?2"), "缺 OFFSET：{sql}");
        }
    }

    /// 落库字符串是 openapi 的契约，不能随手改。三个值各不相同，
    /// 且与前端 `NOTIF_LEVEL_LABEL` 的键一一对应（前端另有单测钉住）。
    #[test]
    fn level_wire_values_match_contract() {
        assert_eq!(NotifLevel::Info.as_str(), "info");
        assert_eq!(NotifLevel::Warn.as_str(), "warn");
        assert_eq!(NotifLevel::Crit.as_str(), "crit");
    }

    /// **守卫**：读侧 SQL 不得再消费全局的 `notifications.read` 列。
    ///
    /// 044 之后已读态一律来自 `notification_reads`；若有人把 `n.read` 写回查询，
    /// 就会退回「A 已读 → B 也已读」的串味行为。此断言直接钉住 SQL 文本。
    #[test]
    fn read_state_never_reads_the_global_column() {
        for sql in [SQL_LIST_ALL, SQL_LIST_UNREAD, SQL_UNREAD_COUNT] {
            assert!(
                !sql.contains("n.read") && !sql.contains("read = 0") && !sql.contains("read=0"),
                "读侧 SQL 不得消费全局 read 列：{sql}"
            );
            assert!(
                sql.contains("notification_reads"),
                "读侧 SQL 必须从 notification_reads 取已读态：{sql}"
            );
        }
    }

    /// **守卫**：未读过滤分支不得引用全局列做判断。
    #[test]
    fn unread_branch_filters_by_user() {
        assert!(SQL_LIST_UNREAD.contains("NOT EXISTS"), "未读筛选须按用户判存在性");
        assert!(SQL_LIST_UNREAD.contains("r.user_id = ?3"), "未读筛选须按当前用户");
        assert!(SQL_UNREAD_COUNT.contains("r.user_id = ?1"), "未读计数须按当前用户");
    }
}
