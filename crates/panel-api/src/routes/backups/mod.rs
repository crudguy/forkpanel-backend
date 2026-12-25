//! 备份计划与产物（本地 + 可选远端副本）。
//!
//! 数据模型：`backup_jobs`（schema 早已定义，此前无人使用）。
//! - `kind=panel`：用 SQLite 在线备份（`panel_db::backup_to`）导出面板自身数据；
//! - `kind=site`：用 `tar -czf` 打包站点根目录（经 `panel_os::backup::tar_gz`）。
//!
//! **产物命名**：`plan<id>-<unix>.<ext>`，因此「某计划的产物」= 目录内前缀匹配。
//! **沙箱**：产物目录必须落在面板 `backup_dir()` 之内（`resolve_within` 校验）。
//! **恢复**（`kind=site`）已实装：确认词 + 产物名白名单 + **自动先备份当前态** + 归档逃逸校验，
//! 全程走任务中心（`TaskKind::Restore`，破坏性操作不自动重试）。
//! `kind=panel` 保持诚实 501：面板库是自身运行中的库，在线覆盖会损坏 SQLite WAL。
//!
//! **产物可恢复性校验**（[`artifacts::verify_artifact`]）：备份"生成成功"≠"能恢复"——
//! VACUUM INTO 中途磁盘满、tar 管道被信号打断、加密写了一半，都会留下一个看起来
//! 正常、恢复时才发现坏掉的文件。而备份的意义全在"恢复"那一刻，此前无人验证的话，
//! 第一次发现坏通常正是最需要它的那次事故。故每次备份完成后**立刻读一遍**，
//! 读不出来就让任务失败并通知，而不是等事故当天才发现。
//!
//! **远端副本**（`remote_*` 列，schema v7，见 `crate::remote_store`）：本地备份挡不住
//! "整机没了"——磁盘故障、误删、机房事故会把备份一起带走。三条纪律：
//! 1. 凭据加密存储（主密钥 AES-256-GCM），且**绝不下发**——列表只回 `remote_has_secret`；
//! 2. 远端失败**不把本地备份翻转为失败**（本地那份是真的），但也**不谎报 ok**：
//!    `last_result=partial` + 一条 warn 通知，让"异地那份没成"一眼可见；
//! 3. 远端不做独立裁剪：本地按 `keep_count` 裁掉哪份，就同步 DELETE 远端同名对象
//!    （远端清单 == 本地清单，因此不需要 LIST 能力，也不会悄悄堆垃圾）。
//!
//! ## 文件划分（2026-12-25 按关注点拆分，行为与路由路径不变）
//! - [`plans`]：计划 CRUD、执行任务体与 cron 调度；
//! - [`artifacts`]：产物列表 / 下载 / 可恢复性校验 / 保留份数裁剪 / 系统每日快照；
//! - [`restore`]：恢复闸门与恢复任务体；
//! - [`remote`]：远端配置合并、凭据加解密、连接自检与 CLI 取回。
//!
//! 本文件只放**跨子模块共享**的查询与落点装配（`PlanDto` / `fetch_plan*` / `resolve_dest` …），
//! 并把各子模块的公开入口原样再导出——`routes.rs` 的挂载点因此完全不动。

pub mod artifacts;
pub mod plans;
pub mod remote;
pub mod restore;

pub use artifacts::{
    artifact_download, artifacts, list_daily_db, prune_daily_db, remote_artifacts,
    system_artifacts, system_delete, system_download, verify_artifact_cli,
};
pub use plans::{create, delete, list, patch, run, submit_run, sweep_due};
pub use remote::{fetch_remote_artifact_cli, test_remote};
pub use restore::{restore, RESTORE_CONFIRM_WORD};

use crate::routes::Shared;
use panel_core::{PanelError, Result, SafePath};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
pub struct PlanDto {
    pub id: i64,
    pub kind: String,
    pub target: String,
    pub cron_expr: Option<String>,
    pub keep_count: i64,
    pub dest_dir: String,
    pub enabled: bool,
    pub last_run_at: Option<i64>,
    pub last_result: Option<String>,
    /// 产物是否静态加密（AES-256-GCM，主密钥来自 /var/lib/forkpanel/master.key）
    pub encrypt: bool,
    /// 远端类型：`None` = 仅本地；`webdav` / `s3`
    pub remote_kind: Option<String>,
    pub remote_url: Option<String>,
    pub remote_bucket: Option<String>,
    pub remote_prefix: Option<String>,
    pub remote_region: Option<String>,
    pub remote_user: Option<String>,
    /// 是否已存凭据。**只回这一个布尔**——凭据是打开备份仓库的钥匙，
    /// 没有任何正当理由把它下发到浏览器（哪怕只是"回显"）。
    pub remote_has_secret: bool,
}

const COLS: &str = "id, kind, target, cron_expr, keep_count, dest_dir, enabled, last_run_at, \
                    last_result, encrypt, remote_kind, remote_url, remote_bucket, remote_prefix, \
                    remote_region, remote_user, remote_secret_enc";

fn db_err(e: rusqlite::Error) -> PanelError { PanelError::Database(e.to_string()) }

fn row_dto(r: &rusqlite::Row<'_>) -> rusqlite::Result<PlanDto> {
    Ok(PlanDto {
        id: r.get(0)?,
        kind: r.get(1)?,
        target: r.get(2)?,
        cron_expr: r.get(3)?,
        keep_count: r.get(4)?,
        dest_dir: r.get(5)?,
        enabled: r.get::<_, i64>(6)? != 0,
        last_run_at: r.get(7)?,
        last_result: r.get(8)?,
        encrypt: r.get::<_, i64>(9)? != 0,
        remote_kind: r.get(10)?,
        remote_url: r.get(11)?,
        remote_bucket: r.get(12)?,
        remote_prefix: r.get(13)?,
        remote_region: r.get(14)?,
        remote_user: r.get(15)?,
        remote_has_secret: r.get::<_, Option<Vec<u8>>>(16)?.is_some(),
    })
}

/// 含**加密凭据**的完整行。只有执行路径与连接自检需要它——
/// `PlanDto` 是下发给浏览器的形状，绝不携带密文。
struct PlanFull {
    dto: PlanDto,
    secret_enc: Option<Vec<u8>>,
}

/// 产物目录必须在 `backup_dir()` 之内（`input` 为相对该目录的子路径）。
/// 用 `resolve_within_for_create`：目标目录**允许尚不存在**（首次备份时会创建）；
/// 不掩盖底层错误（NotFound/Validation/PathEscape 各自如实上抛）。
fn resolve_dest(state: &Shared, input: &str) -> Result<SafePath> {
    let base = state.os.paths().backup_dir();
    let _ = std::fs::create_dir_all(&base);   // 自愈：备份根缺失时先建
    panel_os::paths::resolve_within_for_create(&base, input.trim())
}

async fn fetch_plan(state: &Shared, id: i64) -> Result<Option<PlanDto>> {
    Ok(fetch_plan_full(state, id).await?.map(|p| p.dto))
}

async fn fetch_plan_full(state: &Shared, id: i64) -> Result<Option<PlanFull>> {
    state
        .pool
        .with(move |conn| {
            let sql = format!("SELECT {COLS} FROM backup_jobs WHERE id = ?1");
            let mut st = conn.prepare(&sql).map_err(db_err)?;
            let mut it = st
                .query_map([id], |r| Ok(PlanFull { dto: row_dto(r)?, secret_enc: r.get(16)? }))
                .map_err(db_err)?;
            it.next().transpose().map_err(db_err)
        })
        .await
}

async fn site_root_by_name(state: &Shared, name: &str) -> Result<Option<String>> {
    let name = name.to_string();
    state
        .pool
        .with(move |conn| {
            let mut st = conn
                .prepare("SELECT root FROM sites WHERE name = ?1")
                .map_err(db_err)?;
            let mut it = st.query_map([name], |r| r.get::<_, String>(0)).map_err(db_err)?;
            it.next().transpose().map_err(db_err)
        })
        .await
}

// ─────────────── 子模块共享：失败日志 / 临时文件清理 ───────────────

/// 失败原因必须能从「任务」页看到。
///
/// `output_path` 的契约：**成功时**指向业务产物（备份 .db/.tar.gz），失败时没有产物——
/// 此时指向**错误日志**是诚实的，且让 `/tasks/{id}/output` 直接可读。
/// 此前失败只 `eprintln!` + 通知，任务页点开是空白输出（实测 task 30：
/// state=failed、output_path=null、lines=[]，用户只能去翻服务端日志）。
fn write_failure_log(task_id: i64, what: &str, msg: &str) -> std::path::PathBuf {
    // 失败日志同样写进专属子目录 + 裁剪（与成功路径、cron 任务体一致，P1-13）：
    // 此前直接散落到 /tmp 根、且永不清理，机器重启间隔一长就堆积。
    let dir = std::env::temp_dir().join(panel_task::TASK_LOG_DIRNAME);
    let _ = std::fs::create_dir_all(&dir);
    let p = dir.join(format!("{}{task_id}.log", panel_task::TASK_LOG_PREFIX));
    let _ = std::fs::write(&p, format!("{what} #{task_id} 失败\n{msg}\n"));
    panel_os::prune_keep_newest(&dir, panel_task::TASK_LOG_PREFIX, panel_task::TASK_LOG_KEEP);
    p
}

struct TempGuard(Option<PathBuf>);

impl Drop for TempGuard {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}
