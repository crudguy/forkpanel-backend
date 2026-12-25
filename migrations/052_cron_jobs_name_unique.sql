-- 复盘 S 级：cron_jobs.name 一直被当成主键用（INSERT OR REPLACE / DELETE/UPDATE WHERE name），
-- 但表上从来没有唯一约束。同名 create 会追加两行，之后删一行会删掉两行（面板与实际
-- crontab 不一致）。这里先按 name 去重（保留最新一行，即 MAX(id)），再补唯一索引。
DELETE FROM cron_jobs
WHERE id NOT IN (SELECT MAX(id) FROM cron_jobs GROUP BY name);

CREATE UNIQUE INDEX IF NOT EXISTS idx_cron_jobs_name_unique ON cron_jobs(name);
