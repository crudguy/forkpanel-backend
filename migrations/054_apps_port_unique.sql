-- 复盘 #7：apps.port 从未有唯一约束，check-then-act 竞态下两个应用可抢同一端口。
-- 先按 port 去重（保留最新一行，即 MAX(id)），再补唯一索引。
DELETE FROM apps
WHERE id NOT IN (SELECT MAX(id) FROM apps GROUP BY port);

CREATE UNIQUE INDEX IF NOT EXISTS idx_apps_port_unique ON apps(port);
