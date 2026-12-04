-- 044：通知「已读」状态按用户隔离（P0）。
--
-- 起因（多用户下的状态串味）：`notifications.read` 原是**全局列**，
-- `UPDATE notifications SET read = 1 WHERE id = ?1` 不带 user_id ⇒
-- A 点了已读，B 的未读角标一起消失。通知本身是服务器级事实（备份失败、
-- 证书到期、WAF 告警），但「我看过没有」是**个人事实**——同一条告警，
-- 运维已经处理并标已读，另一位同事还没看到，它对后者仍是未读。
--
-- 设计取舍：
-- - **关联表而非加列**：加 user_id 列会让一条通知只属于一个人，于是
--   「产生这条通知」与「谁该看到」两件事被绑死，新用户就看不到历史通知。
--   关联表 (user_id, notification_id) 让同一条通知对不同用户有不同已读态，
--   与 `user_preferences` / `user_quick_commands` 的按用户隔离口径一致。
-- - **notifications.read 列保留但不再消费**（读侧一律走关联表）：
--   SQLite 不能直接删列（3.35+ 才行，且旧列参与 `idx_notifications_unread`
--   索引），而删列属于破坏性变更。保留它是为了让**存量数据不丢**：
--   见下方回填。此列此后不再被任何查询读取（守卫钉死）。
-- - **回填口径 = 存量 read=1 视为「所有现有用户都已读」**：升级前全局已读的
--   通知，对升级后的每个用户都保持已读，否则所有人会突然看到一大片未读
--   角标（升级即噪音）。存量 read=0 的通知对所有人都是未读——正确。
-- - **ON DELETE CASCADE**：通知被删（用户手动删或 `prune_notifications` 清理）
--   时，关联行自动消失，不留孤儿。`prune_notifications` 按 ts/行数删通知，
--   若关联表无级联，那张表会无界增长——与通知表本身同命。
--
-- ⚠ `PRAGMA foreign_keys` 在事务内是空操作，而 migrate::apply 把整个文件包在
-- 一个事务里跑。故这里**不依赖** PRAGMA 生效：关联表只是「新增」，不重建
-- notifications（重建才需要先关 PRAGMA），级联由建表时的 FK 子句声明，
-- 实际执行发生在连接（连接池每条连接都开了 foreign_keys=ON）。
--
-- 索引：
-- - 主键 (user_id, notification_id) ⇒ 查「我已读过哪些」走索引前缀；
-- - 额外建 (notification_id) ⇒ 级联删除时按通知 id 反查关联行，避免全表扫。

CREATE TABLE IF NOT EXISTS notification_reads (
    user_id         INTEGER NOT NULL REFERENCES users(id)         ON DELETE CASCADE,
    notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
    read_at         INTEGER NOT NULL,
    PRIMARY KEY (user_id, notification_id)
);

CREATE INDEX IF NOT EXISTS idx_notification_reads_notification
    ON notification_reads(notification_id);

-- 存量回填：全局已读（read=1）⇒ 所有现有用户都已读。
-- 用 INSERT OR IGNORE 防重复（同一通知对同一用户只插一行），
-- 幂等：迁移重跑不会插出第二份。
INSERT OR IGNORE INTO notification_reads(user_id, notification_id, read_at)
SELECT u.id, n.id, n.ts
  FROM users u CROSS JOIN notifications n
 WHERE n.read = 1;
