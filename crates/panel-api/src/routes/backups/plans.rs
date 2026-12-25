//! 备份计划：CRUD、执行（任务化）与 cron 调度。

use super::artifacts::{db_artifact_ext, prune_old_artifacts, verify_artifact, verify_db_artifact};
use super::remote::{merge_remote, remote_target_from, require_encryption_for_remote, RemoteReq};
use super::{
    db_err, fetch_plan_full, resolve_dest, row_dto, site_root_by_name, write_failure_log, Shared,
    COLS,
};
use crate::{
    auth::perm,
    error::{ok, ApiError, ApiResult},
    extract::PanelJson,
    remote_store::RemoteTarget,
    routes::{audit, audit_system, Auth},
};
use axum::{
    extract::{Path as AxPath, State},
    Json,
};
use panel_core::{cap_keys, PanelError, Result};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// `panel` = 面板自身库；`site` = 站点文件；`db` = 数据库连接（按连接名）。
///
/// `db` 与 `/api/v1/db/{conn}/backup`（手动导出）共用同一个 provider 实现，
/// 但产物归计划管：有 cron、keep_count 裁剪、远端副本与统一恢复入口。
const KINDS: &[&str] = &["panel", "site", "db"];

// ─────────────── CRUD ───────────────

pub async fn list(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::BACKUP_VIEW)?;
    let rows = state
        .pool
        .with(|conn| {
            let sql = format!("SELECT {COLS} FROM backup_jobs ORDER BY id");
            let mut st = conn.prepare(&sql).map_err(db_err)?;
            let it = st.query_map([], row_dto).map_err(db_err)?;
            let mut v = Vec::new();
            for x in it { v.push(x.map_err(db_err)?); }
            Ok(v)
        })
        .await?;
    Ok(ok(rows))
}

#[derive(Debug, Deserialize)]
pub struct CreateReq {
    pub kind: String,
    pub target: String,
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub keep_count: Option<i64>,
    pub dest_dir: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    /// 产物是否静态加密；默认 false——加密会抬高恢复门槛，取舍必须由用户显式决定
    #[serde(default)]
    pub encrypt: Option<bool>,
    /// 远端副本（可选）。缺省 = 仅本地。语义见 [`RemoteReq`]。
    #[serde(default)]
    pub remote: RemoteReq,
}

/// 校验备份计划的 cron 表达式：空/空白 = 仅手动（合法）；非空必须是平台可解析的
/// 5 段表达式。
///
/// 为什么必须在落库前校验：`sweep_due` 用 `next_fire_times(...).ok()` 取下次触发，
/// 非法表达式解析失败返回空 Vec，计划被从调度状态里静默摘除——页面显示「已启用」
/// 但永不执行（配置假控制）。这里 400 当场拒绝，不留「看起来启用了」的坏数据。
fn validate_cron_expr(state: &Shared, expr: Option<&str>) -> ApiResult<()> {
    let Some(e) = expr.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    state
        .os
        .scheduler()
        .validate_expression(e)
        .map_err(|err| ApiError::bad_request("cron_expr", err.to_string()))?;
    Ok(())
}

pub async fn create(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<CreateReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::BACKUP_MANAGE)?;
    let (kind, target, dest) = validate_target(&state, &req.kind, &req.target, &req.dest_dir).await?;
    let keep = req.keep_count.unwrap_or(7).clamp(1, 365);
    let enabled = req.enabled.unwrap_or(true) as i32;
    let cron = req.cron_expr.clone();
    validate_cron_expr(&state, cron.as_deref())?;
    // **默认加密**（G12）：省略 `encrypt` 时按 true 处理。产物一旦离机
    // （U 盘 / 对象存储 / 同事的机器），未加密就等于交出整站配置与审计明细；
    // 代价是「主密钥丢失 = 备份全废」，由 `docs/deployment.md` §4.1 的异地离线
    // 副本 + `panel key check` 兜住。不想加密必须**显式**传 false。
    //
    // ⚠ 与 PATCH 的语义不同（那里省略 = 保持原值，不是改回 true）：
    //   创建是定初值，更新是「没说就别动」——两者混用会让一次改名悄悄重新加密。
    let encrypt = req.encrypt.unwrap_or(true) as i32;
    // 开启加密前先确认主密钥可用：否则计划创建成功、**执行时**才失败，
    // 用户会以为"已经在备份了"，实际每天在报错——这是最坏的失败方式。
    if encrypt != 0 {
        let _ = state.require_secret_key()?;
    }
    // 远端配置同样在**创建时**就完整校验：地址、协议、bucket、凭据配对，
    // 任何一处不对都当场 400，而不是等第一次执行时才在后台报错。
    let remote = merge_remote(&state, &req.remote, None, None)?;
    // 远端副本必须加密：放在 merge_remote 之后，才能用**合并后**的 kind 判断
    // （req.remote_kind 可能是 None，表示沿用现值）。
    require_encryption_for_remote(remote.kind.as_deref(), encrypt != 0)?;
    state
        .db
        .exec(move |conn| {
            conn.execute(
                "INSERT INTO backup_jobs(kind, target, cron_expr, keep_count, dest_dir, enabled, encrypt,
                                         remote_kind, remote_url, remote_bucket, remote_prefix,
                                         remote_region, remote_user, remote_secret_enc)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                rusqlite::params![kind, target, cron, keep, dest, enabled, encrypt,
                                  remote.kind, remote.url, remote.bucket, remote.prefix,
                                  remote.region, remote.user, remote.secret_enc],
            )
            .map(|_| panel_db::WriteAck { rows_changed: 1 })
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await?;
    audit(&state, &s, "backup.create", &req.target, "ok").await;
    Ok(ok(serde_json::json!({ "created": true })))
}

#[derive(Debug, Deserialize)]
pub struct PatchReq {
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub keep_count: Option<i64>,
    #[serde(default)]
    pub dest_dir: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub encrypt: Option<bool>,
    /// 远端副本。字段级语义见 [`RemoteReq`]：`remote_kind` 缺省 = 不改动，
    /// `"none"` = 关闭；`remote_secret` 留空 = 保留已存凭据。
    #[serde(default)]
    pub remote: RemoteReq,
}

pub async fn patch(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
    PanelJson(req): PanelJson<PatchReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::BACKUP_MANAGE)?;
    let full = fetch_plan_full(&state, id).await?
        .ok_or_else(|| ApiError::not_found("backup plan"))?;
    let cur = full.dto.clone();

    // 校验 dest_dir（若变更）：仍必须落在 backup_dir 之内
    let dest = match &req.dest_dir {
        Some(d) => { let _ = resolve_dest(&state, d)?; d.trim().to_string() }
        None => cur.dest_dir.clone(),
    };
    let keep = req.keep_count.unwrap_or(cur.keep_count).clamp(1, 365);
    let enabled = req.enabled.unwrap_or(cur.enabled) as i32;
    let cron = req.cron_expr.clone().or(cur.cron_expr.clone());
    validate_cron_expr(&state, cron.as_deref())?;
    let encrypt = req.encrypt.unwrap_or(cur.encrypt) as i32;
    // 与 create 同理：主密钥不可用时**立刻**拒绝，而不是等到下次执行才失败
    if encrypt != 0 {
        let _ = state.require_secret_key()?;
    }

    // 远端：与现值合并后再落库（凭据三态语义见 `merge_remote`），同样**保存前**校验
    let remote = merge_remote(&state, &req.remote, Some(&cur), full.secret_enc.as_ref())?;
    // 与 create 同理：用合并后的 kind 判断。覆盖"给本地计划补上远端"这条路径——
    // 只盯 create 会漏掉它（用户先建本地计划，再改成带远端）。
    require_encryption_for_remote(remote.kind.as_deref(), encrypt != 0)?;

    state
        .db
        .exec(move |conn| {
            conn.execute(
                "UPDATE backup_jobs SET cron_expr = ?1, keep_count = ?2, dest_dir = ?3, enabled = ?4, encrypt = ?5,
                     remote_kind = ?7, remote_url = ?8, remote_bucket = ?9, remote_prefix = ?10,
                     remote_region = ?11, remote_user = ?12, remote_secret_enc = ?13
                 WHERE id = ?6",
                rusqlite::params![cron, keep, dest, enabled, encrypt, id,
                                  remote.kind, remote.url, remote.bucket, remote.prefix,
                                  remote.region, remote.user, remote.secret_enc],
            )
            .map(|n| panel_db::WriteAck { rows_changed: n })
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await?;
    audit(&state, &s, "backup.patch", &id.to_string(), "ok").await;
    Ok(ok(serde_json::json!({ "updated": true })))
}

pub async fn delete(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
) -> ApiResult<axum::http::StatusCode> {
    crate::auth::require(&s, perm::BACKUP_MANAGE)?;
    let n = state
        .db
        .exec(move |conn| {
            let n = conn
                .execute("DELETE FROM backup_jobs WHERE id = ?1", [id])
                .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: n })
        })
        .await?;
    if n.rows_changed == 0 {
        return Err(ApiError::not_found("backup plan"));
    }
    audit(&state, &s, "backup.delete", &id.to_string(), "ok").await;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// 校验 kind/target/dest_dir，返回规范化后的 (kind, target, dest_dir_str)。
async fn validate_target(
    state: &Shared,
    kind: &str,
    target: &str,
    dest: &str,
) -> Result<(String, String, String)> {
    if !KINDS.contains(&kind) {
        return Err(PanelError::Validation { field: "kind", reason: format!("仅支持 {KINDS:?}") });
    }
    let target = target.trim().to_string();
    if target.is_empty() {
        return Err(PanelError::Validation { field: "target", reason: "target required".into() });
    }
    // panel 的 target 固定；site 的 target 必须是真实存在的站点（避免备份空目录）
    if kind == "panel" {
        if target != "panel" {
            return Err(PanelError::Validation { field: "target", reason: "panel 计划的 target 必须为 panel".into() });
        }
    } else if kind == "db" {
        // 按连接名落库：页面展示友好；改名后计划会明确报"连接不存在"，
        // 而不是悄悄备份到别的库上（比按 id 更不容易出静默错误）。
        if crate::routes::databases::conn_id_by_name(state, &target).await?.is_none() {
            return Err(PanelError::NotFound(format!("db connection {target}")));
        }
    } else if site_root_by_name(state, &target).await?.is_none() {
        return Err(PanelError::NotFound(format!("site {target}")));
    }
    // 只**校验** dest 落在 backup_dir 之内；落库存**相对输入**（后续按相对解析才一致）
    let _ = resolve_dest(state, dest)?;
    Ok((kind.to_string(), target, dest.trim().to_string()))
}

// ─────────────── 执行（任务化） ───────────────

struct BackupJob {
    id: i64,
    kind: String,
    root: Option<PathBuf>,
    /// 数据库连接目标（`kind=db` 时必填；凭据已解密）
    db_target: Option<panel_os::DbTarget>,
    /// OS 适配器：db 备份要走 `os.databases()`（与手动导出同一实现）
    os: std::sync::Arc<dyn panel_os::OsAdapter>,
    dest: PathBuf,
    /// 保留份数：成功后按此裁剪最旧产物（防止低配盘被备份撑爆）
    keep_count: i64,
    /// 面板 SQLite 路径（panel 备份用；独立连接，绕开写者事务）
    db_path: PathBuf,
    writer: std::sync::Arc<panel_db::WriterActor>,
    /// 是否对产物做静态加密
    encrypt: bool,
    /// 远端副本目标（`None` = 仅本地）。凭据已解密——本结构是执行期形态。
    remote: Option<RemoteTarget>,
    /// 主密钥。`encrypt=false` 时为 `None` —— **不为不加密的计划持有密钥**，
    /// 减少密钥在内存里的驻留面。
    master: Option<panel_core::crypto::MasterKey>,
    /// 临时目录（产物校验时解压/解密用），来自 `PathLayout::tmp_dir()`
    tmp_dir: PathBuf,
}

/// 备份前必须留出的余量（64 MiB）。
///
/// 备份期间面板自己的库还在写、校验时还要解压/解密到临时目录，只按产物体积卡线
/// 会贴着 0 走——盘写满的代价是面板连自己的库都写不进去，不只是这次备份丢掉。
const BACKUP_FREE_HEADROOM: u64 = 64 * 1024 * 1024;

/// 递归统计目录的 `(字节数, 文件数)`。
///
/// 两个口径共用**同一个**遍历：写成两份迟早会漂移（一个数文件、一个不算目录，
/// 日后改一处忘另一处就说不清了）。读不到的条目（权限不足 / 已被并发删除）
/// **跳过**而不是整体失败——这只是估算，为单个条目废掉整次备份不划算。
fn dir_stats(path: &std::path::Path) -> (u64, usize) {
    let (mut bytes, mut files) = (0u64, 0usize);
    let mut stack = vec![path.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&p) else { continue };
        for e in rd.flatten() {
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() { stack.push(e.path()); } else { bytes += m.len(); files += 1; }
        }
    }
    (bytes, files)
}

fn dir_bytes(path: &std::path::Path) -> u64 { dir_stats(path).0 }
pub(super) fn count_files(path: &std::path::Path) -> usize { dir_stats(path).1 }

/// 本次备份预计占多少字节。`None` = **估不出来**。
///
/// mysql/pg 的 dump 体积事先无从得知（`mysqldump`/`pg_dump` 不预告），诚实返回
/// `None` ⇒ 跳过检查。⚠ 不能用"上一次产物多大"代替：库可能刚涨了十倍，
/// 拿旧产物当判据就是把错觉当护栏。
fn estimate_backup_bytes(job: &BackupJob) -> Option<u64> {
    match job.kind.as_str() {
        "panel" => std::fs::metadata(&job.db_path).ok().map(|m| m.len()),
        "site" => job.root.as_ref().map(|r| dir_bytes(r)),
        "db" => match job.db_target.as_ref()?.engine {
            // SQLite 就是个文件，体积等于它本身
            panel_os::DbEngine::Sqlite => {
                let p = job.db_target.as_ref()?.database.as_deref()?;
                std::fs::metadata(p).ok().map(|m| m.len())
            }
            // 非文件型引擎的体积只能由服务端工具决定，跳过上限预估（不伪造数字）
            panel_os::DbEngine::MySql
            | panel_os::DbEngine::MariaDb
            | panel_os::DbEngine::Postgres
            | panel_os::DbEngine::MongoDb
            | panel_os::DbEngine::Redis
            | panel_os::DbEngine::MsSql
            | panel_os::DbEngine::Oracle
            | panel_os::DbEngine::ClickHouse => None,
        },
        _ => None,
    }
}

/// 判定：这次备份放得下吗。
///
/// `avail = None`（查不到可用空间）一律**放行**：宁可少拦一次，也不能把备份全挡在
/// 门外——备份静默消失远比备份失败严重。同理，绝不能把 `None` 当成 0。
fn free_space_verdict(avail: Option<u64>, needed: u64) -> std::result::Result<(), String> {
    let Some(a) = avail else { return Ok(()) };
    if a >= needed {
        return Ok(());
    }
    let h = crate::routes::assistant::human_bytes;
    Err(format!(
        "备份目录可用空间不足：预计需要 {}，当前可用 {}。\
         请先清理备份目录下的旧产物（或调小保留份数 / 扩容）再执行——\
         写一半才发现盘满，会连面板自己的库一起写不进去",
        h(needed),
        h(a),
    ))
}

/// 备份**开始前**的空间水位检查：宁可现在失败，也不写到一半才炸。
fn ensure_free_space(job: &BackupJob) -> Result<()> {
    let Some(est) = estimate_backup_bytes(job) else { return Ok(()) };
    // 加密时明文与密文会短暂共存（先写 .enc，成功后才删明文），峰值按两倍算
    let needed = if job.encrypt { est.saturating_mul(2) } else { est }
        .saturating_add(BACKUP_FREE_HEADROOM);
    let avail = panel_os::paths::available_bytes(&job.dest);
    free_space_verdict(avail, needed).map_err(PanelError::Io)
}

#[async_trait::async_trait]
impl panel_task::TaskBody for BackupJob {
    async fn run(&self, progress: panel_task::Progress) -> Result<panel_task::TaskOutcome> {
        match self.execute(progress).await {
            Ok(o) => Ok(o),
            Err(e) => {
                eprintln!("[panel] 备份计划 #{} 失败: {e}", self.id);
                // 失败必须落库。否则 `last_result` 会**停在上一轮成功的 'ok'**——
                // 界面显示"最近一次成功"、实际已连续失败多天，又是一个静默失败。
                let id = self.id;
                let _ = self
                    .writer
                    .exec(move |conn| {
                        conn.execute(
                            "UPDATE backup_jobs SET last_run_at = ?1, last_result = 'fail' WHERE id = ?2",
                            rusqlite::params![crate::now_unix(), id],
                        )
                        .map(|_| panel_db::WriteAck { rows_changed: 1 })
                        .map_err(|e| PanelError::Database(e.to_string()))
                    })
                    .await;
                // 备份**静默失败等于没有备份** —— 必须让人知道，否则出事才发现无退路。
                // 按天去重：同一计划当天只报一条，避免每次调度都刷屏。
                let msg = e.to_string();
                let log = write_failure_log(self.id, "备份计划", &msg);
                crate::routes::notifications::push(
                    &self.writer,
                    crate::routes::notifications::NewNotification {
                        level: crate::routes::notifications::NotifLevel::Crit,
                        source: "backup",
                        title: format!("备份计划 #{} 执行失败", self.id),
                        body: Some(msg),
                        dedup_key: Some(format!(
                            "backup:{}:fail:{}",
                            self.id,
                            crate::now_unix() / 86_400
                        )),
                    },
                )
                .await;
                // 用 Ok(Failed) 而非 Err：这样 output_path 能带上错误日志，
                // 「任务」页点开就能看到原因（Err 路径会被 runner 落成 output_path=null）。
                Ok(panel_task::TaskOutcome {
                    state: panel_task::TaskState::Failed,
                    exit_code: Some(1),
                    output_path: Some(log),
                })
            }
        }
    }
}

impl BackupJob {
    async fn execute(&self, progress: panel_task::Progress) -> Result<panel_task::TaskOutcome> {
        progress.set(5, "准备备份").await;
        std::fs::create_dir_all(&self.dest).map_err(|e| PanelError::Internal(e.to_string()))?;
        // 先确认放得下：盘写到一半才失败，留下的半截产物既不能恢复又占地方，
        // 更糟的是盘满会让面板自己的库也写不进去（比"这次备份没成"严重得多）
        ensure_free_space(self)?;
        let ts = crate::now_unix();

        let out_path = match self.kind.as_str() {
            "panel" => {
                let dest = self.dest.join(format!("plan{}-{}.db", self.id, ts));
                // 独立连接备份：写者把 op 包在事务里，事务内不能 VACUUM INTO。
                //
                // ⚠ backup_file 是**同步**阻塞调用（开连接 + VACUUM INTO 整个库），
                // 必须放 blocking 池：若在 async fn 里直接调用，大库备份会占住一个
                // tokio worker，期间该 worker 无法服务其他请求。同函数的 tar_gz
                // （异步子进程）与 encrypt_file（spawn_blocking）都已正确处理，
                // 此处是漏改。
                let db = self.db_path.clone();
                let out = dest.clone();
                tokio::task::spawn_blocking(move || panel_db::backup_file(&db, &out))
                    .await
                    .map_err(|e| PanelError::Internal(format!("备份线程异常: {e}")))??;
                dest
            }
            "site" => {
                let root = self.root.clone().ok_or_else(|| PanelError::Internal("site root 缺失".into()))?;
                let dest = self.dest.join(format!("plan{}-{}.tar.gz", self.id, ts));
                panel_os::backup::tar_gz(&root, &dest).await?;
                dest
            }
            "db" => {
                let t = self
                    .db_target
                    .as_ref()
                    .ok_or_else(|| PanelError::Internal("db target 缺失".into()))?;
                let name = format!("plan{}-{}.{}", self.id, ts, db_artifact_ext(&t.engine));
                // 出口必须走 SafePath：provider 直接拿它写文件，绕不过沙箱
                let safe = panel_os::paths::resolve_within_for_create(&self.dest, &name)?;
                self.os
                    .databases()
                    .backup(t, &safe, Box::new(|_line| {}))
                    .await?;
                self.dest.join(name)
            }
            other => {
                return Err(PanelError::Validation {
                    field: "kind",
                    reason: format!("unsupported backup kind: {other}"),
                })
            }
        };

        // 静态加密：加密成功后才删除明文产物——**不留双份**，
        // 否则「我加密了」只是错觉，明文仍躺在盘上。
        let out_path = if self.encrypt {
            let key = self.master.as_ref().ok_or_else(|| {
                PanelError::Internal("encrypt=true 但主密钥缺失（该任务本不该被提交）".into())
            })?;
            // plan1-123.db → plan1-123.db.enc；plan1-123.tar.gz → plan1-123.tar.gz.enc
            let ext = out_path
                .extension()
                .map(|e| format!("{}.enc", e.to_string_lossy()))
                .unwrap_or_else(|| "enc".to_string());
            let enc = out_path.with_extension(ext);
            progress.set(80, "加密产物").await;
            panel_os::backup::encrypt_file(&out_path, &enc, key).await?;
            std::fs::remove_file(&out_path).map_err(|e| {
                PanelError::Io(format!(
                    "加密已完成，但删除明文失败（明文仍在 {}）：{e}",
                    out_path.display()
                ))
            })?;
            enc
        } else {
            out_path
        };

        // ── 产物可恢复性校验：生成成功 ≠ 能恢复 ──
        // 放在上传远端**之前**：本地这份就坏的话，传上去只是把垃圾复制到异地，
        // 还多付一份流量。校验不过就让整个任务失败并通知，不等事故当天才发现。
        progress.set(88, "校验产物").await;
        // `kind=db` 有自己的判据：SQLite 产物是**用户的库**（不能要求含 users 表），
        // mysql/pg 是 SQL 文本（没有服务端可校验，只能证明非空）。
        let verified = match self.kind.as_str() {
            "db" => {
                verify_db_artifact(
                    &out_path,
                    self.master.as_ref(),
                    &self.tmp_dir,
                    self.db_target.as_ref().map(|t| t.engine),
                )
                .await
            }
            _ => verify_artifact(&out_path, self.master.as_ref(), &self.tmp_dir).await,
        };
        let verify_note = match verified {
            Ok(note) => {
                eprintln!("[panel] 备份计划 #{} 产物校验通过：{note}", self.id);
                note
            }
            Err(e) => {
                // 坏产物不能留在盘上冒充备份：删掉它，否则 keep_count 会把这个
                // 永远恢复不出来的文件当成有效备份一直保留着。
                let _ = std::fs::remove_file(&out_path);
                crate::routes::notifications::push(
                    &self.writer,
                    crate::routes::notifications::NewNotification {
                        level: crate::routes::notifications::NotifLevel::Crit,
                        source: "backup",
                        title: format!("备份计划 #{} 的产物校验失败，已删除该产物", self.id),
                        body: Some(format!(
                            "备份文件已生成但读不回来，已删除以免它冒充有效备份。\n\n产物：{}\n原因：{e}",
                            out_path.display()
                        )),
                        // 按天去重：同一个坏盘不该每次调度都刷一条
                        dedup_key: Some(format!("backup:{}:verify:{}", self.id, crate::now_unix() / 86_400)),
                    },
                )
                .await;
                return Err(PanelError::Internal(format!("产物校验失败（已删除）: {e}")));
            }
        };

        // 远端副本。**本地已成功，远端失败不把任务翻转为失败**——本地那份是真的；
        // 但也**不谎报 ok**：`partial` + warn 通知，否则"异地没有备份"会一直没人发现。
        let mut remote_err: Option<String> = None;
        if let Some(rt) = &self.remote {
            progress.set(92, "上传远端").await;
            let name = out_path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if let Err(e) = rt.upload(&out_path, &name).await {
                remote_err = Some(e.to_string());
            }
        }

        progress.set(95, "记录结果").await;
        let result: &'static str = if remote_err.is_some() { "partial" } else { "ok" };
        let id = self.id;
        self.writer
            .exec(move |conn| {
                conn.execute(
                    "UPDATE backup_jobs SET last_run_at = ?1, last_result = ?2 WHERE id = ?3",
                    rusqlite::params![crate::now_unix(), result, id],
                )
                .map(|_| panel_db::WriteAck { rows_changed: 1 })
                .map_err(|e| PanelError::Database(e.to_string()))
            })
            .await?;

        if let Some(detail) = &remote_err {
            crate::routes::notifications::push(
                &self.writer,
                crate::routes::notifications::NewNotification {
                    level: crate::routes::notifications::NotifLevel::Warn,
                    source: "backup",
                    title: format!("备份计划 #{} 本地成功，但远端上传失败", self.id),
                    body: Some(format!(
                        "本地产物已生成，异地副本缺失，请检查远端配置。\n\n{detail}"
                    )),
                    // 按天去重：同一个坏配置不该每次调度都刷一条
                    dedup_key: Some(format!(
                        "backup:{}:remote:{}",
                        self.id,
                        crate::now_unix() / 86_400
                    )),
                },
            )
            .await;
        }

        // 成功后按 keep_count 裁剪最旧产物（保留含本次在内的最新 keep 份）。
        // 不清理会让备份产物无限累加，最终撑爆低配盘——备份反而成了故障源。
        let pruned = prune_old_artifacts(&self.dest, self.id, self.keep_count);
        if !pruned.is_empty() {
            eprintln!("[panel] 备份计划 #{} 按 keep_count={} 清理了 {} 份旧产物",
                self.id, self.keep_count, pruned.len());
        }
        // 本地裁掉哪份，远端就同步删同名对象 —— 于是"远端清单 == 本地清单"，
        // 既不需要 LIST 能力，也不会出现"远端悄悄堆了几百个旧备份"。
        if let Some(rt) = &self.remote {
            let mut fails = 0usize;
            for n in &pruned {
                if let Err(e) = rt.delete(n).await {
                    eprintln!("[panel] 远端旧产物清理失败 {n}: {e}");
                    fails += 1;
                }
            }
            if fails > 0 {
                crate::routes::notifications::push(
                    &self.writer,
                    crate::routes::notifications::NewNotification {
                        level: crate::routes::notifications::NotifLevel::Warn,
                        source: "backup",
                        title: format!("备份计划 #{} 远端旧产物清理失败", self.id),
                        body: Some(format!(
                            "{fails} 个已被本地裁剪的旧备份没能从远端删除，远端会比本地多留这些对象。"
                        )),
                        dedup_key: Some(format!(
                            "backup:{}:remote-prune:{}",
                            self.id,
                            crate::now_unix() / 86_400
                        )),
                    },
                )
                .await;
            }
        }

        // 校验摘要写进进度流：任务中心能看到"这份备份确实被读回来过"，
        // 而不是只有一个孤零零的产物路径。
        progress.log(&format!("产物校验：{verify_note}")).await;
        progress.set(100, "完成").await;
        Ok(panel_task::TaskOutcome {
            state: panel_task::TaskState::Ok,
            exit_code: Some(0),
            output_path: Some(out_path),
        })
    }
}

pub async fn run(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::BACKUP_MANAGE)?;
    // 重活限流：10 次 / 60 秒 / 用户（见 ratelimit.rs 的设计说明）
    crate::ratelimit::check_heavy(&state, &s.username, "backup.run")?;
    if !state.capabilities.get(cap_keys::BACKUP_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("backup.manage"));
    }
    let tid = submit_run(&state, id).await?;
    audit(&state, &s, "backup.run", &id.to_string(), "queued").await;
    Ok(ok(serde_json::json!({ "task_id": tid })))
}

/// 提交一次备份任务。HTTP 手动执行与 cron 定时**共用这一段**——两套提交逻辑
/// 迟早会漂移（手动取了密钥、定时忘了取；手动校验了远端、定时没校验）。
///
/// **不写审计**：调用方各自写。手动走 `audit`（有 Session，记用户与来源 IP），
/// 定时走 `audit_system`（actor=system）。合进来反而要传 `Option<&Session>`。
pub async fn submit_run(state: &Shared, id: i64) -> ApiResult<i64> {
    let full = fetch_plan_full(state, id)
        .await?
        .ok_or_else(|| ApiError::not_found("backup plan"))?;
    let plan = full.dto.clone();
    let dest = resolve_dest(state, &plan.dest_dir)?.as_path().to_path_buf();
    let mut db_target = None;
    let root = match plan.kind.as_str() {
        "site" => Some(PathBuf::from(
            site_root_by_name(state, &plan.target)
                .await?
                .ok_or_else(|| ApiError::bad_request("target", "site not found"))?,
        )),
        "db" => {
            let cid = crate::routes::databases::conn_id_by_name(state, &plan.target)
                .await?
                .ok_or_else(|| ApiError::bad_request("target", "db connection not found"))?;
            db_target = Some(crate::routes::databases::load_target(state, cid, None).await?);
            None
        }
        _ => None,
    };

    // 加密计划的密钥在**提交任务前**取：取不到就当场失败，
    // 不让任务进队列后在后台反复失败（用户会以为备份在跑）
    let master = if plan.encrypt { Some(state.require_secret_key()?) } else { None };
    // 远端目标也在**提交任务前**组装：凭据解不开就当场报错
    let remote = remote_target_from(state, &plan, full.secret_enc.as_ref())?;
    let job = BackupJob {
        id,
        kind: plan.kind.clone(),
        root,
        os: state.os.clone(),
        db_target,
        dest,
        keep_count: plan.keep_count,
        db_path: state.os.paths().sqlite_path(),
        writer: state.db.clone(),
        encrypt: plan.encrypt,
        master,
        remote,
        tmp_dir: state.os.paths().tmp_dir(),
    };
    let (tid, _) = state
        .tasks
        .submit(
            panel_task::TaskRequest {
                idempotency_key: format!("backup:{id}"),
                kind: panel_task::TaskKind::Backup,
                label: format!("备份计划 #{id}（{}）", plan.target),
                timeout: Duration::from_secs(3600),
            },
            job,
        )
        .await
        .map_err(ApiError::from)?;
    Ok(tid)
}

// ─────────────────────────── cron 调度 ───────────────────────────

/// cron 调度的进程内状态：plan_id → （表达式, 下一次触发时刻）。
///
/// **只存内存、不落库**：重启后重新登记"下一个触发点"，**不补跑**历史错过的
/// 那几次。补跑会在面板停机一天后一次涌出十几份备份，把磁盘打满——比漏跑更糟。
static SWEEP_STATE: OnceLock<Mutex<HashMap<i64, (String, i64)>>> = OnceLock::new();

fn sweep_state() -> &'static Mutex<HashMap<i64, (String, i64)>> {
    SWEEP_STATE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 解析表达式的下一个触发点（本地时区语义，与 Cron 页同一个 provider）。
fn next_fire_at(state: &Shared, expr: &str) -> Option<i64> {
    state.os.scheduler().next_fire_times(expr, 1).ok()?.into_iter().next()
}

/// 纯逻辑：算出本轮哪些计划到期、哪些表达式解析失败，并就地维护状态。
///
/// 抽成纯函数是为了**能测**——`sweep_due` 里全是 DB 与任务队列，单测跑不动。
/// 语义四条（都有单测钉住）：
/// 1. 首次见到 / 表达式刚改过 ⇒ 只登记下一个触发点，**不立即执行**；
/// 2. 已登记且 `now >= next` ⇒ 到期（推进触发点由调用方负责，失败也要推进）；
/// 3. 不再启用/已被删的计划 ⇒ 从状态里摘掉，避免无限增长；
/// 4. 表达式解析不出来 ⇒ 从状态摘掉并**单独报告**（返回值第二项），
///    调用方必须落成可见失败，不能静默吞掉。
fn plan_sweep(
    known: &mut HashMap<i64, (String, i64)>,
    plans: &[(i64, String)],
    now: i64,
    next_of: &dyn Fn(&str) -> Option<i64>,
) -> (Vec<i64>, Vec<i64>) {
    let mut due = Vec::new();
    let mut invalid = Vec::new();
    let mut seen = HashSet::new();
    for (id, expr) in plans {
        seen.insert(*id);
        match known.get(id) {
            Some((cur, next)) if cur == expr => {
                if now >= *next { due.push(*id); }
            }
            _ => match next_of(expr) {
                Some(n) => { known.insert(*id, (expr.clone(), n)); }
                None => {
                    known.remove(id);
                    invalid.push(*id);
                }
            },
        }
    }
    known.retain(|k, _| seen.contains(k));
    (due, invalid)
}

/// 每分钟由内部调度器调用：把到期的**启用**计划提交为备份任务。
///
/// **为什么需要它**：`cron_expr` / `enabled` 此前只存不读——用户在页面上配了
/// "每天 3 点"，实际永远不会执行（典型「配置项假控制」，伪装成已做）。
/// 本函数是这两个字段**唯一**的消费者；删掉它，定时备份立刻退回装饰品。
pub async fn sweep_due(state: &Shared) -> Result<usize> {
    if !state.capabilities.get(cap_keys::BACKUP_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Ok(0);
    }
    // 只取调度需要的两列；空表达式在 SQL 里就滤掉（留空 = 仅手动，契约语义）
    let plans: Vec<(i64, String)> = state
        .pool
        .with(|conn| {
            let mut st = conn
                .prepare(
                    "SELECT id, cron_expr FROM backup_jobs
                     WHERE enabled = 1 AND cron_expr IS NOT NULL AND TRIM(cron_expr) <> ''",
                )
                .map_err(db_err)?;
            let it = st
                .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                .map_err(db_err)?;
            let mut v = Vec::new();
            for x in it { v.push(x.map_err(db_err)?); }
            Ok(v)
        })
        .await?;

    let now = crate::now_unix();
    let (due, invalid) = {
        let mut st = panel_core::sync::lock_recover(sweep_state());
        plan_sweep(&mut st, &plans, now, &|e| next_fire_at(state, e))
    };

    // 表达式解析失败的启用计划：必须落成可见失败（last_result='fail'）并告警。
    // 此前静默摘除 ⇒ 页面显示「已启用」却永不执行，直到要恢复时才发现没备份。
    for id in invalid {
        let res = state
            .db
            .exec(move |conn| {
                let n = conn
                    .execute(
                        "UPDATE backup_jobs SET last_result = 'fail'
                         WHERE id = ?1 AND COALESCE(last_result, '') <> 'fail'",
                        rusqlite::params![id],
                    )
                    .map_err(|e| PanelError::Database(e.to_string()))?;
                Ok(panel_db::WriteAck { rows_changed: n })
            })
            .await;
        match res {
            Ok(ack) if ack.rows_changed > 0 => {
                eprintln!(
                    "[WARN] 定时备份计划 #{id} 的 cron 表达式无法解析，已停用调度（页面显示启用但不会触发）"
                );
                audit_system(state, "backup.run", &id.to_string(), "invalid_cron").await;
            }
            Ok(_) => {}
            Err(e) => eprintln!("[WARN] 定时备份计划 #{id} 非法表达式状态回写失败: {e}"),
        }
    }

    let mut submitted = 0usize;
    for id in due {
        let expr = {
            let st = panel_core::sync::lock_recover(sweep_state());
            st.get(&id).map(|(e, _)| e.clone())
        };
        match submit_run(state, id)
            .await
            .map_err(|e| PanelError::Internal(format!("{}（{}）", e.message, e.code)))
        {
            Ok(_) => {
                submitted += 1;
                audit_system(state, "backup.run", &id.to_string(), "scheduled").await;
            }
            Err(e) => {
                // 失败必须留痕：否则"定时在跑但一直失败"在外观上是完全静默的
                eprintln!("[WARN] 定时备份计划 #{id} 提交失败: {e}");
                audit_system(state, "backup.run", &id.to_string(), "failed").await;
            }
        }
        // 无论成败都推进到下一个触发点：失败后每分钟重试只会刷屏，不会更可能成功
        if let Some(expr) = expr {
            let next = next_fire_at(state, &expr);
            let mut st = panel_core::sync::lock_recover(sweep_state());
            match next {
                Some(n) => { st.insert(id, (expr, n)); }
                None => { st.remove(&id); }
            }
        }
    }
    Ok(submitted)
}

#[cfg(test)]
mod exec_tests {
    use super::*;
    use panel_task::{Progress, ProgressBus, TaskBody};

    /// `panel` 备份必须真的产出一个能被独立打开、schema 齐全的库文件。
    ///
    /// 这条钉住 `BackupJob` 的整条执行路径——包括 `panel_db::backup_file` 由
    /// 「直接占住 async worker」改为 `spawn_blocking` 后的卸载是否正确：
    /// 「不阻塞」测不出「跑不出文件」，必须落到产物本身。
    #[tokio::test]
    async fn panel_backup_produces_a_readable_db() {
        let base = std::env::temp_dir().join(format!("panel-bkexec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src_db = base.join("src/panel.db");
        let dest = base.join("out");
        std::fs::create_dir_all(src_db.parent().unwrap()).unwrap();

        // 源库先跑迁移：备份的意义就在于"把 schema 和数据一起带走"
        {
            let mut c = rusqlite::Connection::open(&src_db).unwrap();
            panel_db::migrate::apply(&mut c).unwrap();
        }
        let writer = std::sync::Arc::new(
            panel_db::WriterActor::spawn(src_db.clone(), panel_core::Tier::Nano, "NORMAL").unwrap(),
        );

        let job = BackupJob {
            id: 1,
            kind: "panel".into(),
            root: None,
            // panel 分支不碰 os / db_target，给 mock 即可
            os: std::sync::Arc::new(panel_os::mock::MockOsAdapter::new()),
            db_target: None,
            dest: dest.clone(),
            keep_count: 3,
            db_path: src_db.clone(),
            writer,
            encrypt: false,
            remote: None,
            master: None,
            tmp_dir: std::env::temp_dir(),
        };
        let bus = std::sync::Arc::new(ProgressBus::new());
        job.run(Progress::new(1, bus)).await.expect("备份任务应成功");

        // 产物：目录里那个 .db，且能被独立连接打开、schema 齐全
        let produced = std::fs::read_dir(&dest)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().map(|x| x == "db").unwrap_or(false))
            .expect("应产出 .db 备份产物");
        let c = rusqlite::Connection::open(&produced).unwrap();
        let objs: i64 = c
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
            .unwrap();
        assert!(objs > 0, "备份库应含 schema 对象（迁移后的表/索引）");
        let users: i64 = c.query_row("SELECT count(*) FROM users", [], |r| r.get(0)).unwrap();
        assert_eq!(users, 0, "备份库内容应与源库一致（刚迁移完 users 为空）");

        std::fs::remove_dir_all(&base).unwrap();
    }
}

#[cfg(test)]
mod sweep_tests {
    use super::*;

    /// 表达式 → 下一个触发点的假实现（不碰 OS / 时区，纯确定）。
    fn next_map(pairs: &[(&'static str, i64)]) -> impl Fn(&str) -> Option<i64> {
        let pairs: Vec<(&'static str, i64)> = pairs.to_vec();
        move |e| pairs.iter().find(|(k, _)| *k == e).map(|(_, v)| *v)
    }

    #[test]
    fn new_plan_is_registered_but_not_run_immediately() {
        let mut known = HashMap::new();
        let next = next_map(&[("0 3 * * *", 1000)]);
        let (due, invalid) = plan_sweep(&mut known, &[(1, "0 3 * * *".into())], 500, &next);
        assert!(due.is_empty(), "第一次见到只登记下一个触发点，不能立刻跑");
        assert!(invalid.is_empty());
        assert_eq!(known.get(&1), Some(&("0 3 * * *".to_string(), 1000)));
    }

    #[test]
    fn due_plan_fires_at_the_registered_instant() {
        let mut known = HashMap::new();
        known.insert(1, ("0 3 * * *".to_string(), 1000));
        let next = next_map(&[("0 3 * * *", 1000)]);
        assert!(plan_sweep(&mut known, &[(1, "0 3 * * *".into())], 999, &next).0.is_empty());
        assert_eq!(
            plan_sweep(&mut known, &[(1, "0 3 * * *".into())], 1000, &next).0,
            vec![1],
            "到点必须触发（此前 cron_expr 无人消费，永远不触发）"
        );
    }

    #[test]
    fn changed_expression_does_not_fire_immediately() {
        let mut known = HashMap::new();
        known.insert(1, ("0 3 * * *".to_string(), 1000));
        let next = next_map(&[("*/5 * * * *", 2000)]);
        let (due, _) = plan_sweep(&mut known, &[(1, "*/5 * * * *".into())], 1500, &next);
        assert!(due.is_empty(), "改了表达式应重新登记，不能按旧触发点立刻跑");
        assert_eq!(known.get(&1), Some(&("*/5 * * * *".to_string(), 2000)));
    }

    #[test]
    fn disabled_or_deleted_plans_drop_out_of_state() {
        let mut known = HashMap::new();
        known.insert(1, ("0 3 * * *".to_string(), 1000));
        known.insert(2, ("0 4 * * *".to_string(), 1000));
        let next = next_map(&[("0 3 * * *", 3000)]);
        // 本轮只有 #1 启用（#2 被禁用或删除）
        let _ = plan_sweep(&mut known, &[(1, "0 3 * * *".into())], 500, &next);
        assert!(known.contains_key(&1));
        assert!(!known.contains_key(&2), "禁用/删除的计划不能留在状态里白占内存");
    }

    /// 解析失败的表达式不得静默吞掉：必须从状态摘掉，并被单独报告（invalid）。
    #[test]
    fn unparsable_expression_is_reported_not_silently_dropped() {
        let mut known = HashMap::new();
        let next = next_map(&[]);
        let (due, invalid) = plan_sweep(&mut known, &[(1, "not a cron".into())], 9_999_999, &next);
        assert!(due.is_empty());
        assert_eq!(invalid, vec![1], "解析失败必须单独报告给调用方落成可见失败");
        assert!(!known.contains_key(&1), "解析不了的表达式不该反复重试");
    }
}

#[cfg(test)]
mod space_tests {
    use super::*;

    /// 真实目录（含子目录）：`dir_bytes` 必须递归到底。
    #[test]
    fn dir_bytes_counts_nested_files() {
        let d = std::env::temp_dir().join(format!("panel-dirbytes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub/deeper")).unwrap();
        std::fs::write(d.join("a.txt"), vec![0u8; 100]).unwrap();
        std::fs::write(d.join("sub/b.txt"), vec![0u8; 250]).unwrap();
        std::fs::write(d.join("sub/deeper/c.txt"), vec![0u8; 7]).unwrap();
        assert_eq!(dir_bytes(&d), 357);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 读不到的目录（不存在）按 0 处理，不整体失败——这只是估算。
    #[test]
    fn dir_bytes_of_missing_dir_is_zero() {
        let d = std::env::temp_dir().join(format!("panel-dirbytes-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(dir_bytes(&d), 0);
    }

    /// ⭐ 查不到可用空间必须**放行**：把 `None` 当成 0 会让所有备份一律被挡下，
    /// 那是把"不知道"伪装成"没空间"——备份静默消失比备份失败严重得多。
    #[test]
    fn unknown_free_space_never_blocks_the_backup() {
        assert!(free_space_verdict(None, 1024).is_ok());
    }

    #[test]
    fn enough_space_passes_and_shortage_fails_with_numbers() {
        assert!(free_space_verdict(Some(200), 100).is_ok());
        // 恰好相等算放得下（>=，不是 >）
        assert!(free_space_verdict(Some(100), 100).is_ok());
        let e = free_space_verdict(Some(99), 100).unwrap_err();
        assert!(e.contains("100 B"), "报错必须带上需要的量：{e}");
        assert!(e.contains("99 B"), "报错必须带上可用的量：{e}");
    }

    /// 余量必须真的被算进去（只比产物大一点不算够）。
    #[test]
    fn headroom_is_included() {
        let est = 10 * 1024 * 1024;
        let needed = est + BACKUP_FREE_HEADROOM;
        assert!(free_space_verdict(Some(needed - 1), needed).is_err());
        assert!(free_space_verdict(Some(needed), needed).is_ok());
    }

    /// `available_bytes` 在真实目录上必须给得出正数（不是 None 也不是 0）。
    #[test]
    fn available_bytes_is_positive_on_a_real_dir() {
        let d = std::env::temp_dir();
        match panel_os::paths::available_bytes(&d) {
            Some(v) => assert!(v > 0, "可用空间不可能是 0：{v}"),
            // 非 Linux 平台上取不到属预期；本测试不做断言，避免恒红
            None => eprintln!("[skip] 本平台取不到可用空间，跳过"),
        }
    }

    /// 接线守卫：空间检查必须挂在最先执行的位置。
    ///
    /// 用源码断言：真跑需要把盘填满，CI 里做不到；而"函数写了却没人调用"
    /// 正是最难靠 review 发现的一类。
    #[test]
    fn backup_execute_checks_free_space_first() {
        let src = include_str!("plans.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or("");
        let code: Vec<&str> = prod.lines().filter(|l| !l.trim_start().starts_with("//")).collect();
        let joined = code.join("\n");
        let start = joined
            .find("async fn execute(&self, progress: panel_task::Progress) -> Result<panel_task::TaskOutcome>")
            .expect("BackupJob::execute 必须存在");
        let after = &joined[start..];
        let call = after.find("ensure_free_space(self)").expect("execute 必须调用 ensure_free_space");
        let work = after
            .find("let out_path = match self.kind.as_str()")
            .expect("execute 必须进入备份执行分支");
        assert!(call < work, "空间检查必须在真正开写之前，否则等于没检查");
    }
}
