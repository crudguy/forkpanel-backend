//! schema 迁移：前向迁移、校验和核对、启动期快速路径。
//!
//! 冷启动预算 ≤150ms（nano），因此**版本未变更时不得执行任何 SQL**。
//!
//! 校验和核对的语义边界（别夸大成防篡改）：它检测**迁移源漂移**——同一版本
//! 的 SQL 文本在应用到本库之后又被改过（热补丁迁移文件、二进制与库不是同一
//! 构建、迁移文件被回滚）。它**不**检测对库结构的手工修改（那没有可信的比对
//! 基准），后者由 doctor 的 db_integrity 与备份恢复覆盖。发现漂移向 stderr
//! 告警但不阻断启动：面板按库内现状继续运行，静默继续才会让 operator 永远
//! 不知道文件与库已经分家。

use crate::Result;
use panel_core::PanelError;
use rusqlite::Connection;

/// 编译期内嵌的迁移脚本（每个版本一个事务）
const MIGRATIONS: &[(u32, &str)] = &[
    (1, include_str!("../../../migrations/001_init.sql")),
    (2, include_str!("../../../migrations/002_notifications.sql")),
    (3, include_str!("../../../migrations/003_mfa.sql")),
    (4, include_str!("../../../migrations/004_cron_overlap_webhook.sql")),
    (5, include_str!("../../../migrations/005_backup_encrypt.sql")),
    (6, include_str!("../../../migrations/006_roles.sql")),
    (7, include_str!("../../../migrations/007_backup_remote.sql")),
    (8, include_str!("../../../migrations/008_site_waf.sql")),
    (9, include_str!("../../../migrations/009_site_upstreams_fpm.sql")),
    (10, include_str!("../../../migrations/010_cert_auto_renew.sql")),
    (11, include_str!("../../../migrations/011_cert_sweep_state.sql")),
    (12, include_str!("../../../migrations/012_task_idempotency.sql")),
    (13, include_str!("../../../migrations/013_site_spa_redirect.sql")),
    (14, include_str!("../../../migrations/014_apps.sql")),
    (15, include_str!("../../../migrations/015_site_routes.sql")),
    (16, include_str!("../../../migrations/016_site_manual_conf.sql")),
    (17, include_str!("../../../migrations/017_site_conf_snapshot.sql")),
    (18, include_str!("../../../migrations/018_site_conf_versions.sql")),
    (19, include_str!("../../../migrations/019_site_custom_conf.sql")),
    (20, include_str!("../../../migrations/020_site_advanced.sql")),
    (21, include_str!("../../../migrations/021_site_access_proxy_log.sql")),
    (22, include_str!("../../../migrations/022_remark.sql")),
    (23, include_str!("../../../migrations/023_site_last_applied.sql")),
    // 024（apt-mark hold）无 schema 变更，版本号空置
    (25, include_str!("../../../migrations/025_server_notes.sql")),
    (26, include_str!("../../../migrations/026_waf_templates.sql")),
    (27, include_str!("../../../migrations/027_waf_block_events.sql")),
    (28, include_str!("../../../migrations/028_waf_alert_cfg.sql")),
    // 029：删除零引用的 api_tokens（P2-2）——留着等于宣称支持 API 令牌
    (29, include_str!("../../../migrations/029_drop_api_tokens.sql")),
    // 030：审计表 append-only 触发器（§3.5 P1）——UPDATE 全禁，DELETE 须持
    // cleanup::prune_audit 的 temp 表令牌（保留期修剪是唯一合法删除通道）
    (30, include_str!("../../../migrations/030_audit_append_only.sql")),
    // 031：站点并发连接数上限（P1-5）——随 WAF 一起渲染 limit_conn
    (31, include_str!("../../../migrations/031_site_conn_limit.sql")),
    // 032：模板也存并发连接数上限——否则套用模板会静默重置站点的 limit_conn
    (32, include_str!("../../../migrations/032_waf_template_conn_limit.sql")),
    // 033：拦截事件补命中规则归因（P1-6b）——渲染侧 `set $fw_hit` + 日志带该变量
    (33, include_str!("../../../migrations/033_block_events_rule.sql")),
    // 034：站点 WAF 观察模式（P1-6a）——命中也放行，只记日志
    (34, include_str!("../../../migrations/034_site_waf_observe.sql")),
    // 035：审计哈希链（P2-11）——prev_hash/hash 两列 + 链尾锚点表；
    // 使「有 root 权限改库」从静默成功变成可检测篡改
    (35, include_str!("../../../migrations/035_audit_hash_chain.sql")),
    // 036：DNS 提供商 API 凭据（P2-10）——ACME dns-01 的前提；凭据密文入库
    (36, include_str!("../../../migrations/036_dns_credentials.sql")),
    // 037：计划任务模板——新建任务时预填表单；与 cron_jobs 无外键（模板是脚手架）
    (37, include_str!("../../../migrations/037_cron_templates.sql")),
    (38, include_str!("../../../migrations/038_default_cron_templates.sql")),
    // 039：用户级终端快捷命令——跨设备按登录用户存储
    (39, include_str!("../../../migrations/039_user_quick_commands.sql")),
    // 040：快捷命令唯一性从 label 改到 cmd——列表展示的是命令本身，名称无用
    (40, include_str!("../../../migrations/040_quick_commands_drop_label.sql")),
    // 041：证书记录首签挑战方式——dns-01 续期必须重新写 TXT，不能裸跑 certbot renew
    (41, include_str!("../../../migrations/041_cert_dns_challenge.sql")),
    // 042：用户级界面偏好——跨浏览器/设备同步显示时区；NOT NULL 的 updated_at
    // 让「这条偏好什么时候改的」可查（不写审计：它是高频、非安全相关的显示设置）
    (42, include_str!("../../../migrations/042_user_preferences.sql")),
    // 043：概览「需要关注」的忽略记录——只影响提示显隐，带到期时间与内容指纹
    (43, include_str!("../../../migrations/043_todo_ignores.sql")),
    // 044：通知「已读」按用户隔离——通知本身是服务器级事实，但「我看过没有」
    // 是个人事实；关联表 (user_id, notification_id) 让同一条通知对不同用户
    // 有不同已读态。存量全局 read=1 回填为「所有现有用户都已读」，避免升级即噪音
    (44, include_str!("../../../migrations/044_notification_reads.sql")),
    // 045：5 项纯显示偏好从 localStorage 收进 user_preferences——theme/density/
    // hidden_cols/page_sizes/nav_collapsed。NULL = 该用户从未表态，前端据此回填
    // 本机一次；非 NULL 服务端优先。map 型字段存 JSON，后端白名单校验。
    (45, include_str!("../../../migrations/045_display_preferences.sql")),
    // 046：删除 db_connections.tls_mode 残留列——契约与 crates 早已零消费，
    // 留着死列会诱使后人照列名把字段加回 DTO、重演「require 被静默丢弃」旧事故。
    (46, include_str!("../../../migrations/046_db_connections_drop_tls_mode.sql")),
    // 047：审计列表组合过滤补 (action, ts)/(actor, ts) 复合索引——实测消除
    // actor+action+ts 与 actor+ts 查询的临时 B-TREE 排序。LIKE '%kw%' 前置通配
    // 无法用 B-TREE 索引，仍需全索引扫描，另案 FTS5 处理。
    (47, include_str!("../../../migrations/047_audit_composite_index.sql")),
    // 048：站点 WAF 按 URI 路径的细粒度限速规则（第一波④）——JSON 数组列，
    // 渲染成 nginx location 级 limit_req（每条规则一个独立 zone）
    (48, include_str!("../../../migrations/048_site_waf_uri_rate_rules.sql")),
    // 049：站点 WAF 空闲连接超时（第一波⑤）——渲染成 nginx server 级
    // keepalive_timeout，防慢速/长连接占满 worker（与 rate/conn_max 正交）
    (49, include_str!("../../../migrations/049_site_waf_conn_idle_timeout.sql")),
    // 050：方法白名单下放基础档（第一波⑦）——JSON 数组存允许方法，
    // NULL = 按档位默认（严格档 7 方法 / 基础档不限制）
    (50, include_str!("../../../migrations/050_site_waf_method_allow.sql")),
    // 051：WAF 策略模板承载完整粒度——路径限速 / 空闲超时 / 方法白名单，
    // 与 sites 对应列同语义，套用模板不再漏掉这些细项
    (51, include_str!("../../../migrations/051_waf_template_full_detail.sql")),
    // 052：cron_jobs.name 补唯一索引（先按 name 去重保留最新行）——它一直被当
    // 主键用（INSERT OR REPLACE / WHERE name），却没有约束，同名会留下两行
    (52, include_str!("../../../migrations/052_cron_jobs_name_unique.sql")),
    // 053：TOTP 重放防护——记录最近一次成功消费的时间步，同窗口口令拒绝复用
    (53, include_str!("../../../migrations/053_users_mfa_last_step.sql")),
];

/// 当前 schema 版本
pub const LATEST: u32 = 53;

pub fn apply(conn: &mut Connection) -> Result<u32> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations(
             version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL, checksum TEXT NOT NULL);",
    ).map_err(|e| PanelError::Database(e.to_string()))?;

    // 快速路径：无待执行迁移时只做一次单行查询（微秒级），不触碰其他表。
    //
    // 查询失败**绝不能**当成 v0：空表（正常新库）返回的是 `MAX=NULL → COALESCE 0`，
    // 那才是 v0；而报错意味着库不可读或 schema_migrations 结构损坏。若在此兜成 0，
    // 后面的循环会从头重跑 001（历史迁移用的是裸 CREATE TABLE，无 IF NOT EXISTS），
    // 于是抛出 "table xxx already exists" —— 把真正的损坏原因彻底掩盖，
    // 排障时会被这条误导性报错带偏。库损坏必须带着原始错误失败。
    let current: u32 = match conn
        .query_row("SELECT COALESCE(MAX(version), 0) FROM schema_migrations", [], |r| r.get(0))
    {
        Ok(v) => v,
        Err(e) => return Err(PanelError::Database(
            format!("读取 schema 版本失败（数据库可能已损坏）: {e}"))),
    };
    if current >= LATEST {
        // 版本已最新也要核对：漂移只可能是「旧版本的文件被改过」，与有没有
        // 新迁移要跑无关。快速路径因此多一次 28 行以内的查询（微秒级，冷启动
        // 预算 ≤150ms 不受影响）——省这一下换来的是一辈子静默的漂移。
        warn_on_checksum_drift(conn);
        return Ok(current);
    }

    for (version, sql) in MIGRATIONS {
        if *version <= current { continue; }
        let txn = conn.transaction().map_err(|e| PanelError::Database(e.to_string()))?;
        txn.execute_batch(sql)
            .map_err(|e| PanelError::Database(format!("migrate v{version}: {e}")))?;
        txn.execute(
            "INSERT OR REPLACE INTO schema_migrations(version, applied_at, checksum) VALUES(?1,?2,?3)",
            rusqlite::params![version, now_unix(), checksum(sql)],
        ).map_err(|e| PanelError::Database(e.to_string()))?;
        txn.commit().map_err(|e| PanelError::Database(format!("commit v{version}: {e}")))?;
    }
    // 新迁移刚写入当期校验和；此处核对的是**旧版本**是否被改过
    warn_on_checksum_drift(conn);
    Ok(LATEST)
}

/// 迁移到**指定版本**（≤ [`LATEST`]），供测试构造「升级前」状态。
///
/// 用途：数据回填类迁移的正确性只能靠「先造旧库、再跑新迁移、验回填」来证明。
/// 只提供 `apply()`（一步到最新）时，测试无法复现真实的升级路径——回填写错了
/// 也测不出来（全新库没有存量数据可回填，回填语句根本不会执行）。
///
/// 语义：
/// - `target < LATEST`：只跑到该版本为止，**不**执行更高版本的迁移；
/// - `target >= LATEST`：等价于 [`apply`]。
/// - 版本号非法（0 或 > LATEST）→ 报错，不静默夹取——夹取会让「我想测 v43」
///   变成「我测了 v44」，测试意图被悄悄改写。
pub fn apply_to(conn: &mut Connection, target: u32) -> Result<u32> {
    if target == 0 || target > LATEST {
        return Err(PanelError::Validation {
            field: "migrate.target",
            reason: format!("目标版本 {target} 非法（须在 1..={LATEST}）"),
        });
    }
    if target >= LATEST {
        return apply(conn);
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations(
             version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL, checksum TEXT NOT NULL);",
    ).map_err(|e| PanelError::Database(e.to_string()))?;

    let current: u32 = match conn
        .query_row("SELECT COALESCE(MAX(version), 0) FROM schema_migrations", [], |r| r.get(0))
    {
        Ok(v) => v,
        Err(e) => return Err(PanelError::Database(
            format!("读取 schema 版本失败（数据库可能已损坏）: {e}"))),
    };
    for (version, sql) in MIGRATIONS {
        if *version <= current { continue; }
        if *version > target { break; }
        let txn = conn.transaction().map_err(|e| PanelError::Database(e.to_string()))?;
        txn.execute_batch(sql)
            .map_err(|e| PanelError::Database(format!("migrate v{version}: {e}")))?;
        txn.execute(
            "INSERT OR REPLACE INTO schema_migrations(version, applied_at, checksum) VALUES(?1,?2,?3)",
            rusqlite::params![version, now_unix(), checksum(sql)],
        ).map_err(|e| PanelError::Database(e.to_string()))?;
        txn.commit().map_err(|e| PanelError::Database(format!("commit v{version}: {e}")))?;
    }
    Ok(target)
}

/// 核对库存校验和；有漂移即向 stderr 打醒目告警。**不返回错误、不阻断启动**
/// ——漂移是「部署被改过」的信号，不是「库不能用」。
///
/// 收敛在 apply() 一处调用：serve / init / migrate / 测试夹具全都经过这里，
/// 不需要每个调用方各自记得查——「配了却忘接线」的假控制由此规避。
fn warn_on_checksum_drift(conn: &Connection) {
    match checksum_drift(conn) {
        Ok(drift) if !drift.is_empty() => {
            let items: Vec<String> = drift
                .iter()
                .map(|d| match &d.embedded {
                    Some(cur) => format!(
                        "v{}（库内 {} → 当前 {}", d.version, short_hash(&d.stored), short_hash(cur)
                    ),
                    None => format!(
                        "v{}（库内 {}，当前二进制无此迁移文件）", d.version, short_hash(&d.stored)
                    ),
                })
                .collect();
            eprintln!("[panel] ⚠ [db] schema 迁移校验和漂移：{}", items.join("；"));
            eprintln!(
                "[panel]    含义：这些迁移文件在应用到本库之后又被修改过（热补丁 / 二进制与库不是同一构建）。"
            );
            eprintln!(
                "[panel]    面板按库内现状继续运行，不会自动改写库存校验和（那会抹掉漂移证据）；"
            );
            eprintln!(
                "[panel]    请核对改动是否有意——有意的 schema 变更应新增迁移版本，详见 panel doctor。"
            );
        }
        Ok(_) => {}
        // 核对本身失败（库可读却查不出校验和）同样值得一声：未知状态不是健康状态
        Err(e) => eprintln!("[panel] ⚠ [db] 迁移校验和核对失败：{e}"),
    }
}

/// 取哈希前 8 位用于告警展示（按字节切，越界/非字符边界整体返回，不 panic）。
fn short_hash(s: &str) -> &str {
    s.get(..8).unwrap_or(s)
}

/// 一条迁移校验和漂移。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecksumDrift {
    /// 库内 `schema_migrations.version`
    pub version: u32,
    /// 应用时写入库内的校验和
    pub stored: String,
    /// 当前二进制内嵌 SQL 的当期校验和；该版本已无对应迁移文件
    /// （二进制比库旧 / 迁移文件被删）时为 `None`
    pub embedded: Option<String>,
}

/// 核对库存校验和与当前内嵌迁移 SQL 是否一致（迁移源漂移检测）。
///
/// 纯函数、只读：不改库、不迁移，可供 `panel doctor` 与测试直接调用。
/// 无 `schema_migrations` 表（还没迁移过的新库）⇒ 空 Vec——新库不是漂移。
pub fn checksum_drift(conn: &Connection) -> Result<Vec<ChecksumDrift>> {
    let has_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| PanelError::Database(e.to_string()))?;
    if !has_table {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare("SELECT version, checksum FROM schema_migrations")
        .map_err(|e| PanelError::Database(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| PanelError::Database(e.to_string()))?;
    let mut out = Vec::new();
    for row in rows {
        let (version, stored) = row.map_err(|e| PanelError::Database(e.to_string()))?;
        let embedded = MIGRATIONS
            .iter()
            .find(|(v, _)| *v == version)
            .map(|(_, sql)| checksum(sql));
        let drifted = match &embedded {
            Some(cur) => *cur != stored,
            // 二进制里已无此版本的文件：库比二进制新（降级部署 / 文件被删）
            None => true,
        };
        if drifted {
            out.push(ChecksumDrift { version, stored, embedded });
        }
    }
    out.sort_by_key(|d| d.version);
    Ok(out)
}

/// 迁移 SQL 文本的指纹（FNV-1a，零新增依赖）。用于检测**迁移源漂移**：
/// 同一版本的 SQL 在应用到本库之后又被改过。发现漂移应告警而非静默继续
/// （见 `checksum_drift` / `warn_on_checksum_drift`）。
fn checksum(sql: &str) -> String {
    // FNV-1a：无需引入 sha2 crate（依赖预算）
    let mut h: u64 = 0xcbf29ce484222325;
    for b in sql.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

use panel_core::now_unix;
#[cfg(test)]
mod tests {
    use super::*;

    /// 044：通知已读按用户隔离 —— **文件级**升级路径的判据。
    ///
    /// 为什么要在磁盘文件上验而不是只用内存库：内存库与磁盘库的 WAL、
    /// 事务、连接复用行为有差异，而「升级存量库」恰恰是本迁移最容易翻车
    /// 的场景（回填 SQL 在两种环境下行为可能不同）。这里造一个真实的
    /// 043 状态库文件（含存量用户与已读/未读通知），跑 apply 升级，
    /// 再断言回填结果——完整复现生产升级路径。
    #[test]
    fn v044_upgrades_existing_db_and_backfills_reads() {
        let dir = std::env::temp_dir().join(format!("panel-mig044-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("panel.db");

        // ① 造 043 状态的库（不含 044 的关联表）
        {
            let mut c = Connection::open(&path).unwrap();
            c.pragma_update(None, "foreign_keys", "ON").unwrap();
            apply_to(&mut c, 43).unwrap();
            // 存量：两个用户、一条已读、一条未读
            c.execute(
                "INSERT INTO users(id, username, pwd_hash, role, allowed_roots, created_at) \
                 VALUES(1, 'alice', 'x', 'owner', '[]', 100)",
                [],
            )
            .unwrap();
            c.execute(
                "INSERT INTO users(id, username, pwd_hash, role, allowed_roots, created_at) \
                 VALUES(2, 'bob', 'x', 'operator', '[]', 100)",
                [],
            )
            .unwrap();
            c.execute(
                "INSERT INTO notifications(id, ts, level, source, title, body, dedup_key, read) \
                 VALUES(10, 1000, 'warn', 'backup', '已读的那条', NULL, NULL, 1)",
                [],
            )
            .unwrap();
            c.execute(
                "INSERT INTO notifications(id, ts, level, source, title, body, dedup_key, read) \
                 VALUES(11, 1001, 'warn', 'backup', '未读的那条', NULL, NULL, 0)",
                [],
            )
            .unwrap();
        }

        // ② 升级到最新
        {
            let mut c = Connection::open(&path).unwrap();
            c.pragma_update(None, "foreign_keys", "ON").unwrap();
            let v = apply(&mut c).unwrap();
            assert_eq!(v, LATEST, "升级后应到最新版本");
        }

        // ③ 断言回填结果
        {
            let c = Connection::open(&path).unwrap();
            c.pragma_update(None, "foreign_keys", "ON").unwrap();

            let read_of = |uid: i64, nid: i64| -> bool {
                let v: i64 = c
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM notification_reads \
                         WHERE user_id = ?1 AND notification_id = ?2)",
                        rusqlite::params![uid, nid],
                        |r| r.get(0),
                    )
                    .unwrap();
                v != 0
            };

            assert!(read_of(1, 10), "存量已读通知对 alice 应保持已读");
            assert!(read_of(2, 10), "存量已读通知对 bob 也应保持已读");
            assert!(!read_of(1, 11), "存量未读通知对 alice 仍是未读");
            assert!(!read_of(2, 11), "存量未读通知对 bob 仍是未读");

            // 每个用户各自的未读数：各剩 1 条
            for uid in [1i64, 2i64] {
                let n: i64 = c
                    .query_row(
                        "SELECT COUNT(*) FROM notifications n \
                         WHERE NOT EXISTS(SELECT 1 FROM notification_reads r \
                                          WHERE r.user_id = ?1 AND r.notification_id = n.id)",
                        [uid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(n, 1, "用户 {uid} 的未读数应为 1（升级即噪音=回填口径错）");
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 复盘 S 级：cron_jobs.name 一直被当主键用（INSERT OR REPLACE / WHERE name），
    /// 但旧表没有唯一约束。升级必须①把历史同名行收敛成一行（保留最新 MAX(id)，
    /// 否则保留旧行会丢掉用户最后一次编辑），②之后同名写入被库拒绝（API 才能
    /// 稳定返回 409，而不是静默追加第二行）。
    ///
    /// 负向对照：迁移里去掉 CREATE UNIQUE INDEX ⇒ 第 ③ 步的重复 INSERT 成功 ⇒ 红。
    #[test]
    fn v052_dedupes_cron_jobs_name_and_creates_unique_index() {
        let dir = std::env::temp_dir().join(format!("panel-mig052-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("panel.db");

        // ① 造 051 状态：同名两行（复现旧 create 的 INSERT OR REPLACE 其实没冲突）
        {
            let mut c = Connection::open(&path).unwrap();
            apply_to(&mut c, 51).unwrap();
            for (id, expr) in [(10i64, "0 1 * * *"), (11i64, "0 2 * * *")] {
                c.execute(
                    "INSERT INTO cron_jobs(id, name, expr, kind) VALUES(?1, 'nightly', ?2, 'script')",
                    rusqlite::params![id, expr],
                ).unwrap();
            }
        }

        // ② 升级
        {
            let mut c = Connection::open(&path).unwrap();
            assert_eq!(apply(&mut c).unwrap(), LATEST);
        }

        // ③ 断言：只剩最新一行，且唯一索引真的生效
        {
            let c = Connection::open(&path).unwrap();
            let rows: Vec<(i64, String)> = {
                let mut st = c.prepare("SELECT id, expr FROM cron_jobs WHERE name='nightly'").unwrap();
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
                    .collect::<std::result::Result<Vec<_>, _>>().unwrap()
            };
            assert_eq!(rows, vec![(11, "0 2 * * *".to_string())],
                "同名 cron 行应去重且保留最新一行（MAX(id)）");

            let dup = c.execute(
                "INSERT INTO cron_jobs(id, name, expr, kind) VALUES(12, 'nightly', '0 3 * * *', 'script')",
                [],
            );
            assert!(dup.is_err(), "唯一索引缺失：同名 cron 仍能插入第二行（DELETE/UPDATE WHERE name 会误删）");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `apply_to` 的非法目标版本必须报错，不得静默夹取。
    ///
    /// 夹取会把「我想测 v43」变成「我测了 v44」——测试意图被悄悄改写，
    /// 制造出一个永远绿的假通过。
    #[test]
    fn apply_to_rejects_invalid_target() {
        let mut c = Connection::open_in_memory().unwrap();
        assert!(apply_to(&mut c, 0).is_err(), "版本 0 非法");
        assert!(apply_to(&mut c, LATEST + 1).is_err(), "超过 LATEST 非法");
        assert!(apply_to(&mut c, 1).is_ok(), "合法目标应放行");
    }

    #[test]
    fn fast_path_when_up_to_date() {
        let mut c = Connection::open_in_memory().unwrap();
        apply(&mut c).unwrap();
        let v1 = c.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get::<_, u32>(0)).unwrap();
        // 二次调用应命中快速路径且不报错
        let v2 = apply(&mut c).unwrap();
        assert_eq!(v1, LATEST);
        assert_eq!(v1, v2);
    }

    #[test]
    fn checksum_is_stable_and_sensitive() {
        let a = checksum("CREATE TABLE t(a);");
        let b = checksum("CREATE TABLE t(b);");
        assert_eq!(a, checksum("CREATE TABLE t(a);"));
        assert_ne!(a, b);
    }

    #[test]
    fn checksum_drift_empty_on_fresh_and_consistent_db() {
        let mut c = Connection::open_in_memory().unwrap();
        // 还没建表：新库不是漂移
        assert!(checksum_drift(&c).unwrap().is_empty());
        apply(&mut c).unwrap();
        assert!(
            checksum_drift(&c).unwrap().is_empty(),
            "刚应用的库必须零漂移（否则每次启动都误告）"
        );
    }

    #[test]
    fn checksum_drift_detects_post_apply_edit() {
        let mut c = Connection::open_in_memory().unwrap();
        apply(&mut c).unwrap();
        c.execute(
            "UPDATE schema_migrations SET checksum = 'deadbeefdeadbeef' WHERE version = 3",
            [],
        )
        .unwrap();
        let d = checksum_drift(&c).unwrap();
        assert_eq!(d.len(), 1, "只有 v3 被改过");
        assert_eq!(d[0].version, 3);
        assert_eq!(d[0].stored, "deadbeefdeadbeef");
        let v3_sql = MIGRATIONS.iter().find(|(v, _)| *v == 3).unwrap().1;
        assert_eq!(d[0].embedded, Some(checksum(v3_sql)));
    }

    #[test]
    fn checksum_drift_flags_version_without_embedded_file() {
        let mut c = Connection::open_in_memory().unwrap();
        apply(&mut c).unwrap();
        // 模拟「二进制比库旧」：库里有一个当前构建里没有的迁移版本
        c.execute(
            "INSERT INTO schema_migrations(version, applied_at, checksum) VALUES(999, 0, 'cafecafecafecafe')",
            [],
        )
        .unwrap();
        let d = checksum_drift(&c).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].version, 999);
        assert_eq!(d[0].embedded, None, "当前二进制无此迁移文件");
    }

    #[test]
    fn apply_does_not_fail_on_drift() {
        // 语义钉死：漂移是告警而非阻断——apply 必须照常返回当前版本
        let mut c = Connection::open_in_memory().unwrap();
        apply(&mut c).unwrap();
        c.execute(
            "UPDATE schema_migrations SET checksum = 'tampered00' WHERE version = 1",
            [],
        )
        .unwrap();
        assert_eq!(apply(&mut c).unwrap(), LATEST, "漂移不得让 apply 失败");
    }

    /// 二轮审计 P2-2：api_tokens 曾"schema 里有、代码里没人读"（假控制）。
    ///
    /// 两侧都钉住，缺一侧就是空判据：
    /// - 先单独跑 001 确认历史迁移**确实建出了**这张表（否则"不存在"可能是
    ///   "从来就没有"，判据自己就是空的——改历史迁移正是这种骗法）；
    /// - 再跑完整迁移确认它**真的被删掉**，并顺带确认别的表还在（删错表的
    ///   话这一条会先红）。
    #[test]
    fn api_tokens_is_created_by_001_and_dropped_by_latest() {
        fn has_table(c: &Connection, name: &str) -> bool {
            c.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                [name],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0) > 0
        }

        // execute_batch 取 &self，这里不需要 mut（-D unused-mut 下会红）
        let before = Connection::open_in_memory().unwrap();
        let v1 = MIGRATIONS.iter().find(|(v, _)| *v == 1).unwrap().1;
        before.execute_batch(v1).unwrap();
        assert!(has_table(&before, "api_tokens"),
            "001 必须仍建出 api_tokens（历史迁移不得改写，否则下面那条「不存在」是空的）");

        let mut c = Connection::open_in_memory().unwrap();
        apply(&mut c).unwrap();
        assert!(!has_table(&c, "api_tokens"), "029 必须删掉 api_tokens");
        assert!(has_table(&c, "sessions"), "别的表不受影响（顺带证明上面不是空判据）");
    }

    /// 复盘 P1③：tls_mode 曾"schema 里有、代码里没人读"（假控制残留列）。
    /// 与 api_tokens 同款双向判据：先确认 001 确实建出了该列（否则"不存在"是空判据），
    /// 再确认完整迁移后列被删掉，并顺带确认引擎列还在（没删错表）。
    #[test]
    fn tls_mode_is_created_by_001_and_dropped_by_latest() {
        fn has_column(c: &Connection, table: &str, col: &str) -> bool {
            // 用 pragma_table_info 表值函数 + 绑定参数：不拼 SQL 字符串（架构门禁
            // 禁止 format! 拼 prepare），同时表名仍可参数化。
            let names: Vec<String> = {
                let mut stmt = c.prepare("SELECT name FROM pragma_table_info(?1)").unwrap();
                let rows = stmt.query_map([table], |r| r.get::<_, String>(0)).unwrap();
                rows.flatten().collect()
            };
            names.iter().any(|name| name == col)
        }

        let before = Connection::open_in_memory().unwrap();
        let v1 = MIGRATIONS.iter().find(|(v, _)| *v == 1).unwrap().1;
        before.execute_batch(v1).unwrap();
        assert!(has_column(&before, "db_connections", "tls_mode"),
            "001 必须仍建出 tls_mode（历史迁移不得改写）");

        let mut c = Connection::open_in_memory().unwrap();
        apply(&mut c).unwrap();
        assert!(!has_column(&c, "db_connections", "tls_mode"), "046 必须删掉 tls_mode 死列");
        assert!(has_column(&c, "db_connections", "engine"), "别的列不受影响（证明不是空判据）");
    }

    #[test]
    fn audit_composite_indexes_exist_after_latest() {
        fn has_index(c: &Connection, name: &str) -> bool {
            let n: i64 = c.query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='index' AND name=?1",
                [name], |r| r.get(0)).unwrap();
            n > 0
        }
        let mut c = Connection::open_in_memory().unwrap();
        apply(&mut c).unwrap();
        assert!(has_index(&c, "idx_audit_action_ts"), "047 必须建 (action, ts) 复合索引");
        assert!(has_index(&c, "idx_audit_actor_ts"), "047 必须建 (actor, ts) 复合索引");
        assert!(has_index(&c, "idx_audit_ts"), "旧的单列索引不受影响（证明不是空判据）");
    }

    #[test]
    fn latest_matches_embedded_max() {
        // 允许版本号空置（如 024 apt-hold 无 schema 变更、未建迁移文件），
        // 故断言「LATEST == 最大已注册版本」而非数量相等——同样能抓住
        // 「新增迁移文件后忘记递增 LATEST」。
        let max = MIGRATIONS.iter().map(|(v, _)| *v).max().unwrap_or(0);
        assert_eq!(LATEST, max, "新增迁移文件后必须递增 LATEST");
    }
}

#[cfg(test)]
mod migrate_forward_chain_tests {
    use super::{apply, LATEST};

    fn tmp_db(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("fp-migrate-fwd-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("panel.db")
    }

    #[test]
    fn forward_chain_to_latest_keeps_nondestructive_data() {
        let db = tmp_db("drop-chain");
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        super::apply_to(&mut conn, 28).unwrap();
        conn.execute("CREATE TABLE IF NOT EXISTS keep_me(id INTEGER NOT NULL)", [])
            .unwrap();
        conn.execute("INSERT INTO keep_me VALUES(42)", []).unwrap();
        let v = apply(&mut conn).unwrap();
        assert_eq!(v, LATEST, "应升到最新版本");
        let n: i64 = conn.query_row("SELECT id FROM keep_me LIMIT 1", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 42, "跨破坏性迁移（029 DROP api_tokens），非相关数据须完整留存");
    }

    #[test]
    fn fresh_db_apply_lands_on_latest() {
        let db = tmp_db("fresh");
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        let v = apply(&mut conn).unwrap();
        assert_eq!(v, LATEST, "全新库应直接落到最新版本");
    }
}
