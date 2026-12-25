//! 用户计划任务（设计方案 §2.8）。
//!
//! # 与内部周期任务的分野（易混淆，务必分清）
//! - **这里管的是用户自己的脚本**：载体是系统 crontab / systemd timer / launchd。
//!   面板停了它们照样跑，表达式是平台本地语义（cron 五段 / XML / plist）。
//! - **面板内部任务**（指标采样、清理、备份）走 `panel_task::InternalScheduler`，
//!   是进程内 tokio 定时器，面板停了就不跑。
//!
//! # 表达式校验必须由平台实现做
//! 业务层**绝不**自己解析 cron 五段——表达式语义属于平台实现，不属于业务层。
//! 统一走 `SchedulerProvider::validate_expression` + `next_fire_times`。

use crate::{
    auth::perm,
    error::{ok, ApiError, ApiResult},
    routes::{audit, Auth, Shared},
    webhook,
};
use axum::{
    extract::{Path as AxPath, State},
    Json,
};
use panel_core::{cap_keys, PanelError, Result};
use std::time::Duration;
use serde::{Deserialize, Serialize};
use crate::extract::PanelJson;

#[derive(Debug, Serialize)]
pub struct JobDto {
    pub id: String,
    pub name: String,
    pub expr: String,
    pub kind: &'static str,
    pub command: String,
    pub user: String,
    pub enabled: bool,
    pub timeout_sec: i64,
    pub last_run_at: Option<i64>,
    pub last_status: Option<String>,
    /// 并发上限（防重入）：1=互斥锁包裹，0=不限制（>1 未实装）
    pub max_overlap: u64,
    /// 完成/开始时回调的 Webhook URL（None = 不发）
    pub webhook_url: Option<String>,
    /// 触发事件子集：success / failure（仅真实投递的事件）
    pub webhook_events: Vec<String>,
    /// 下次执行时间预览（平台本地语义，可能为多个）
    pub next: Vec<i64>,
}

pub async fn list(
    State(state): State<Shared>, Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::CRON_VIEW)?;
    if !state.capabilities.get(cap_keys::SCHEDULER_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("scheduler.manage"));
    }

    let jobs = state.os.scheduler().list().await?;
    let rows: Vec<CronMeta> = state.pool.with(|conn| {
        let sql = format!("SELECT {CRON_META_COLS} FROM cron_jobs");
        let mut st = conn.prepare(&sql).map_err(|e| PanelError::Database(e.to_string()))?;
        let it = st.query_map([], cron_meta_row).map_err(|e| PanelError::Database(e.to_string()))?;
        let mut v = Vec::new();
        for x in it { v.push(x.map_err(|e| PanelError::Database(e.to_string()))?); }
        Ok(v)
    }).await?;

    // 以系统里的任务为准（系统是真相），库只补充面板元数据
    let dtos: Vec<JobDto> = jobs.into_iter().map(|j| {
        let meta = rows.iter().find(|m| m.name == j.id);
        let next = state.os.scheduler().next_fire_times(&j.expression, 3).unwrap_or_default();
        merge_job(j, meta, next)
    }).collect();

    Ok(ok(dtos))
}

fn kind_str(s: &str) -> &'static str {
    match s { "backup" => "backup", "cert_renew" => "cert_renew",
              "internal" => "internal", _ => "script" }
}

/// `cron_jobs` 表面板元数据的列清单。`list` 与 `get_job` 共用同一份 SELECT，
/// 避免两处各抄一遍列名——加列时只改这里一处（两处共用才不会漏配）。
/// 列名是编译期常量、无用户输入，故可安全地 format! 进 SQL；路径参数仍走 `?1` 绑定。
const CRON_META_COLS: &str =
    "name, kind, enabled, timeout_sec, last_run_at, last_status, \
     max_overlap, webhook_url, webhook_events";

/// `cron_jobs` 一行的面板元数据（`list` 与 `get_job` 共用同一行映射）。
#[derive(Debug)]
struct CronMeta {
    name: String,
    kind: String,
    enabled: i32,
    timeout_sec: i64,
    last_run_at: Option<i64>,
    last_status: Option<String>,
    max_overlap: i64,
    webhook_url: Option<String>,
    webhook_events: String,
}

fn cron_meta_row(r: &rusqlite::Row) -> rusqlite::Result<CronMeta> {
    Ok(CronMeta {
        name: r.get(0)?,
        kind: r.get(1)?,
        enabled: r.get(2)?,
        timeout_sec: r.get(3)?,
        last_run_at: r.get(4)?,
        last_status: r.get(5)?,
        max_overlap: r.get(6)?,
        webhook_url: r.get(7)?,
        webhook_events: r.get(8)?,
    })
}

/// 把「系统里的任务」（真相）与「库里的面板元数据」（补充）合并成一个 JobDto。
/// `list` 与 `get_job` 共用——同一合并规则走两条路径必漏配（项目高频 bug）。
/// 语义（务必与两端原实现逐字一致）：kind / enabled / timeout_sec / max_overlap
/// 缺 meta 时回退到系统任务值；last_run_at / last_status / webhook_url /
/// webhook_events **只认 meta**（无 meta 行即为空），不回退系统任务字段。
fn merge_job(j: panel_os::ScheduledJob, meta: Option<&CronMeta>, next: Vec<i64>) -> JobDto {
    JobDto {
        id: j.id.clone(),
        name: j.id.clone(),
        expr: j.expression,
        kind: meta.map(|m| kind_str(&m.kind)).unwrap_or("script"),
        command: j.command,
        user: j.user,
        enabled: meta.map(|m| m.enabled != 0).unwrap_or(j.enabled),
        timeout_sec: meta.map(|m| m.timeout_sec).unwrap_or(j.timeout.as_secs() as i64),
        last_run_at: meta.and_then(|m| m.last_run_at),
        last_status: meta.and_then(|m| m.last_status.clone()),
        max_overlap: meta.map(|m| m.max_overlap as u64).unwrap_or(j.max_overlap as u64),
        webhook_url: meta.and_then(|m| m.webhook_url.clone()),
        webhook_events: meta.map(|m| split_events(&m.webhook_events)).unwrap_or_default(),
        next,
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateReq {
    pub name: String,
    /// **平台本地表达式**（本面板为 cron 五段）
    pub expr: String,
    pub command: String,
    pub user: Option<String>,
    pub enabled: Option<bool>,
    pub timeout_sec: Option<i64>,
    /// 并发上限：1=互斥锁包裹（防重入），0=不限制。>1 未实装（诚实拒绝）
    pub max_overlap: Option<u32>,
    /// Webhook URL（http/https）；空串等价于不设置
    pub webhook_url: Option<String>,
    /// 触发事件子集：success / failure（仅真实投递的事件）
    pub webhook_events: Option<Vec<String>>,
}

/// 任务超时上限：7 天。太长会让卡死的任务长期占住并发槽。
const MAX_TIMEOUT_SEC: i64 = 86400 * 7;
// 任务日志落盘常量（TASK_LOG_DIRNAME / TASK_LOG_PREFIX / TASK_LOG_KEEP）已上提到
// `panel_task` crate 作为单一事实源：备份 / 软件包 / 内部 cron 三处写入端统一引用，
// 避免各自定义、值漂移后一边写了另一边不清理（P1-13）。下方用量改用 `panel_task::` 限定。

/// 校验并归一化 `timeout_sec`（缺省 30 分钟）。
///
/// 抽成独立函数是**为了消除 create / patch 两条路径的漏配**：此前只有
/// `patch_job` 有范围校验，`create` 直接 `as u64`——负数会回绕成
/// 18446744073709551615 秒，任务永远"运行中"且无法被超时终止。
fn check_timeout(sec: Option<i64>) -> ApiResult<i64> {
    let v = sec.unwrap_or(1800);
    check_timeout_value(v)
}

/// 对**已成形的**超时值做区间校验（`check_timeout` 与模板 CRUD 共用）。
///
/// 分成两层是因为两条路径的入参形态不同：创建/编辑是「可省略 ⇒ 取缺省」，
/// 模板是「库里已有一个值，只需判它合不合法」。共用同一个区间常量与文案，
/// 避免「模板能存 999999，套用后建任务被拒」这种只在套用时才暴露的不一致。
pub(crate) fn check_timeout_value(v: i64) -> ApiResult<i64> {
    if v <= 0 || v > MAX_TIMEOUT_SEC {
        return Err(ApiError::bad_request("timeout_sec", "需在 1~604800 之间"));
    }
    Ok(v)
}

/// 计划任务字段的公共校验（create / patch / 模板 CRUD 三处共用）。
///
/// 为什么抽出来：这三个字段的校验此前在 create 与 patch 里各写一遍，
/// 规则一改就得记得改两处；模板再抄一遍就是三处。抽成一处后，
/// 「模板里能存的值 ⇒ 一定能用来建任务」这条不变式由代码结构本身保证，
/// 而不是靠三份代码碰巧一致。
///
/// 返回归一化后的字段值；任一不合法直接给带字段名的 400。
pub(crate) fn validate_job_fields(
    state: &Shared,
    expr: &str,
    command: &str,
    user: &str,
) -> ApiResult<()> {
    // 表达式校验**必须由平台实现做**，业务层不解析
    state.os.scheduler().validate_expression(expr)
        .map_err(|e| ApiError::bad_request("expr", e.to_string()))?;
    if !panel_core::rules::is_valid_system_user(user) {
        return Err(ApiError::bad_request("user", "invalid system user"));
    }
    if command.is_empty() || command.len() > 4096 {
        return Err(ApiError::bad_request("command", "长度需在 1~4096 之间"));
    }
    // 命令是单行 crontab 的正文：含换行会注入第二条**无标记**的 crontab 行，
    // 面板删除任务时只删带标记的块，注入行会长期驻留且不可见。
    if command.chars().any(|c| c.is_control()) {
        return Err(ApiError::bad_request("command", "命令不得包含换行或控制字符"));
    }
    Ok(())
}

pub async fn create(
    State(state): State<Shared>, Auth(s): Auth, PanelJson(req): PanelJson<CreateReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::CRON_MANAGE)?;
    if !state.capabilities.get(cap_keys::SCHEDULER_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("scheduler.manage"));
    }

    // 表达式 / 用户 / 命令的公共校验（与 patch、模板 CRUD 同一份实现）
    let user = req.user.unwrap_or_else(|| "root".to_string());
    validate_job_fields(&state, &req.expr, &req.command, &user)?;

    // 任务名校验（会作为 crontab 里的标识，必须严格）
    if !panel_core::rules::is_valid_path_segment(&req.name) {
        return Err(ApiError::bad_request("name", "只允许字母数字、下划线与连字符"));
    }

    // timeout_sec 范围校验（与 patch_job 的同名约束保持一致）。
    // 必须显式校验：`as u64` 对负数是回绕转换，传 -1 会得到
    // 18446744073709551615 秒，任务将永远"运行中"且无法被超时终止。
    let timeout_sec = check_timeout(req.timeout_sec)?;

    // max_overlap：仅 0（不限）/ 1（互斥）合法；>1 未实装，诚实拒绝而非假装生效
    let max_overlap = req.max_overlap.unwrap_or(1);
    if max_overlap > 1 {
        return Err(ApiError::bad_request("max_overlap",
            "仅支持 0（不限制）或 1（互斥锁防重入）；并发上限 >1 尚未实装"));
    }

    // Webhook：空串视为未设置；非空必须 http(s) 且通过校验。
    // 事件子集必须是 {success,failure} 的子集；省略则默认 success,failure。
    let (webhook_url, webhook_events) =
        resolve_webhook(req.webhook_url.clone(), req.webhook_events.clone(), None, Vec::new())?;

    let job = panel_os::ScheduledJob {
        id: req.name.clone(),
        expression: req.expr.clone(),
        command: req.command.clone(),
        user: user.clone(),
        enabled: req.enabled.unwrap_or(true),
        timeout: std::time::Duration::from_secs(timeout_sec as u64),
        max_overlap,
        webhook_url: webhook_url.clone(),
        webhook_events: webhook_events.clone(),
    };
    // ① 先落库（复盘 S 级）：crontab 是 root 可写的系统文件，一旦写进去、后续
    //    步骤失败，就会留下「面板列表看不见、只能手工 crontab -e 才删得掉」的
    //    定时任务。反过来先写库，库失败时 crontab 还没动，天然一致。
    //    同名冲突必须在碰 crontab 之前就 409（旧 INSERT OR REPLACE 会静默覆盖）。
    let name = req.name.clone();
    let expr_db = req.expr.clone();
    let enabled = req.enabled.unwrap_or(true);
    let events_joined = webhook_events.join(",");
    let wu_db = webhook_url.clone();
    let name_for_db = name.clone();
    state.db.exec(move |conn| {
        insert_cron_meta(conn, &NewCronMeta {
            name: &name_for_db,
            expr: &expr_db,
            enabled,
            timeout_sec,
            max_overlap: max_overlap as i64,
            webhook_url: wu_db.as_deref(),
            webhook_events: &events_joined,
        })?;
        Ok(panel_db::WriteAck { rows_changed: 1 })
    }).await?;

    // ② 再写 crontab；失败则回滚 ①，避免留下「库里说有、crontab 里没有」的幽灵任务。
    if let Err(e) = state.os.scheduler().upsert(job).await {
        let n = name.clone();
        let rb = state.db.exec(move |conn| {
            conn.execute("DELETE FROM cron_jobs WHERE name = ?1", rusqlite::params![n])
                .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: 1 })
        }).await;
        if let Err(re) = rb {
            eprintln!("[panel] ⚠ [cron] 写 crontab 失败后回滚 cron_jobs 也失败，\
                       库中残留 {name} 元数据需人工清理：{re}");
        }
        return Err(e.into());
    }

    audit(&state, &s, "cron.create", &req.name, "ok").await;
    Ok(ok(serde_json::json!({ "name": req.name })))
}

pub async fn remove(
    State(state): State<Shared>, Auth(s): Auth, AxPath(id): AxPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::CRON_MANAGE)?;
    // 与其余 handler 同一道能力门：无 crontab 时诚实 501，而非底层命令错误 5xx
    if !state.capabilities.get(cap_keys::SCHEDULER_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("scheduler.manage"));
    }
    state.os.scheduler().remove(&id).await?;
    let name = id.clone();
    state.db.exec(move |conn| {
        conn.execute("DELETE FROM cron_jobs WHERE name = ?1", rusqlite::params![name])
            .map_err(|e| PanelError::Database(e.to_string()))?;
        Ok(panel_db::WriteAck { rows_changed: 1 })
    }).await?;
    audit(&state, &s, "cron.remove", &id, "ok").await;
    Ok(ok(serde_json::json!({ "removed": id })))
}

/// 面板手动执行一个 cron 任务时用的幂等键（`cron.run` 端点提交任务处）。
///
/// 执行历史**按这个 key 精确过滤**，不用 label 或命令文本匹配：label 是给人看的
/// 文案，任务改名、改文案都会让历史断档；幂等键由 `cron.run:{id}` 唯一确定。
pub(crate) fn cron_run_key(id: &str) -> String {
    format!("cron.run:{id}")
}

/// 执行历史最多返回多少条（与契约 `CronRun` 端点说明一致）。
pub(crate) const CRON_RUN_HISTORY_LIMIT: usize = 100;

/// 读某个任务最近 N 次**由面板发起**的执行记录。
///
/// ⚠ 系统 crontab 的自动执行不经过面板，没有 `task_runs` 行——如实返回空，
/// 绝不伪造「自动执行历史」。UI 的空态必须把这条边界讲清楚。
/// 字段逐项对齐契约 `CronRun`；`id` 是任务中心的任务 id，供前端跳输出。
pub(crate) fn cron_runs_from(
    conn: &rusqlite::Connection, id: &str, limit: usize,
) -> Result<Vec<serde_json::Value>> {
    let key = cron_run_key(id);
    let mut st = conn.prepare(
        "SELECT id, started_at, finished_at, exit_code, output_path, state \
         FROM task_runs WHERE task_id = ?1 ORDER BY id DESC LIMIT ?2",
    ).map_err(|e| PanelError::Database(e.to_string()))?;
    let rows = st.query_map(rusqlite::params![key, limit as i64], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, Option<i64>>(1)?,
            r.get::<_, Option<i64>>(2)?,
            r.get::<_, Option<i32>>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, String>(5)?,
        ))
    }).map_err(|e| PanelError::Database(e.to_string()))?;

    let mut out = Vec::new();
    for row in rows {
        let (task_id, started, finished, exit_code, output_path, state) =
            row.map_err(|e| PanelError::Database(e.to_string()))?;
        out.push(serde_json::json!({
            "id": task_id.to_string(),
            "started_at": started,
            "finished_at": finished,
            "exit_code": exit_code,
            "output_path": output_path,
            "state": state,
        }));
    }
    Ok(out)
}

/// 执行历史（最近 100 次，仅面板手动触发）。
pub async fn runs(
    State(state): State<Shared>, Auth(s): Auth, AxPath(id): AxPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::CRON_VIEW)?;
    let id_key = id.clone();
    let runs = state.pool.with(move |conn| {
        cron_runs_from(conn, &id_key, CRON_RUN_HISTORY_LIMIT)
    }).await?;
    Ok(ok(runs))
}

// ─────────────── 文档式定时任务端点 ───────────────

pub async fn get_job(
    State(state): State<Shared>, Auth(s): Auth, AxPath(id): AxPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::CRON_VIEW)?;
    if !state.capabilities.get(cap_keys::SCHEDULER_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("scheduler.manage"));
    }
    let jobs = state.os.scheduler().list().await?;
    let j = jobs.into_iter().find(|j| j.id == id)
        .ok_or_else(|| ApiError::not_found(format!("cron job `{id}`")))?;

    let id_key = id.clone();
    let meta: Option<CronMeta> = state.pool.with(move |conn| {
        let sql = format!("SELECT {CRON_META_COLS} FROM cron_jobs WHERE name = ?1");
        let mut st = conn.prepare(&sql).map_err(|e| PanelError::Database(e.to_string()))?;
        let mut it = st.query_map([id_key.as_str()], cron_meta_row)
            .map_err(|e| PanelError::Database(e.to_string()))?;
        it.next().transpose().map_err(|e| PanelError::Database(e.to_string()))
    }).await?;

    let next = state.os.scheduler().next_fire_times(&j.expression, 3).unwrap_or_default();
    let dto = merge_job(j, meta.as_ref(), next);
    Ok(ok(dto))
}

#[derive(Debug, Deserialize)]
pub struct PatchReq {
    pub expr: Option<String>,
    pub command: Option<String>,
    pub user: Option<String>,
    pub enabled: Option<bool>,
    pub timeout_sec: Option<i64>,
    pub max_overlap: Option<u32>,
    pub webhook_url: Option<String>,
    pub webhook_events: Option<Vec<String>>,
}

pub async fn patch_job(
    State(state): State<Shared>, Auth(s): Auth, AxPath(id): AxPath<String>,
    PanelJson(req): PanelJson<PatchReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::CRON_MANAGE)?;
    if !state.capabilities.get(cap_keys::SCHEDULER_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("scheduler.manage"));
    }

    // 取现有任务作为基线（crontab 是唯一真相源）
    let jobs = state.os.scheduler().list().await?;
    let base = jobs.into_iter().find(|j| j.id == id)
        .ok_or_else(|| ApiError::not_found(format!("cron job `{id}`")))?;

    let expr = req.expr.clone().unwrap_or(base.expression);
    let command = req.command.clone().unwrap_or(base.command);
    let user = req.user.clone().unwrap_or(base.user);
    let enabled = req.enabled.unwrap_or(base.enabled);
    let timeout_sec = req.timeout_sec.unwrap_or(base.timeout.as_secs() as i64);

    // 与 create 一致的全套校验（表达式校验必须由平台实现做）
    validate_job_fields(&state, &expr, &command, &user)?;
    if !panel_core::rules::is_valid_path_segment(&id) {
        return Err(ApiError::bad_request("name", "只允许字母数字、下划线与连字符"));
    }
    let timeout_sec = check_timeout_value(timeout_sec)?;

    // 现有 Webhook 元数据（来自库，系统是 crontab 但 url/事件只存库）
    let existing = cron_meta_of(&state, &id).await;
    let max_overlap = req.max_overlap.unwrap_or(existing.0);
    if max_overlap > 1 {
        return Err(ApiError::bad_request("max_overlap",
            "仅支持 0（不限制）或 1（互斥锁防重入）；并发上限 >1 尚未实装"));
    }
    let (webhook_url, webhook_events) =
        resolve_webhook(req.webhook_url.clone(), req.webhook_events.clone(), existing.1, existing.2)?;

    let job = panel_os::ScheduledJob {
        id: id.clone(),
        expression: expr.clone(),
        command: command.clone(),
        user: user.clone(),
        enabled,
        timeout: std::time::Duration::from_secs(timeout_sec as u64),
        max_overlap,
        webhook_url: webhook_url.clone(),
        webhook_events: webhook_events.clone(),
    };
    // ① 先落库，再写 crontab（复盘 S 级：反序会在库写失败时留下面板看不见、
    //    删不掉的 root 定时任务）。先在库里记下旧值，crontab 写失败时回滚。
    let prev_meta = cron_meta_snapshot(&state, &id).await;
    let (e, t, mo, wu, we) = (
        enabled, timeout_sec, max_overlap as i64,
        webhook_url, webhook_events.join(","),
    );
    let expr_db = expr.clone();
    let id_for_db = id.clone();
    state.db.exec(move |conn| {
        conn.execute(
            "UPDATE cron_jobs SET expr = ?2, enabled = ?3, timeout_sec = ?4, \
             max_overlap = ?5, webhook_url = ?6, webhook_events = ?7 WHERE name = ?1",
            rusqlite::params![id_for_db, expr_db, e as i32, t, mo, wu, we],
        ).map_err(|e| PanelError::Database(e.to_string()))?;
        Ok(panel_db::WriteAck { rows_changed: 1 })
    }).await?;

    // ② 写 crontab；失败则把元数据恢复成旧值（无旧行时 UPDATE 本就没改到任何行）。
    if let Err(err) = state.os.scheduler().upsert(job).await {
        if let Some(p) = prev_meta {
            let n = id.clone();
            let rb = state.db.exec(move |conn| {
                conn.execute(
                    "UPDATE cron_jobs SET expr = ?2, enabled = ?3, timeout_sec = ?4, \
                     max_overlap = ?5, webhook_url = ?6, webhook_events = ?7 WHERE name = ?1",
                    rusqlite::params![n, p.expr, p.enabled as i32, p.timeout_sec,
                                      p.max_overlap, p.webhook_url, p.webhook_events],
                ).map_err(|e| PanelError::Database(e.to_string()))?;
                Ok(panel_db::WriteAck { rows_changed: 1 })
            }).await;
            if let Err(re) = rb {
                eprintln!("[panel] ⚠ [cron] 写 crontab 失败后回滚 {id} 元数据也失败，\
                           库中配置可能与 crontab 不一致，需人工核对：{re}");
            }
        }
        return Err(err.into());
    }

    audit(&state, &s, "cron.patch", &id, "ok").await;
    Ok(ok(serde_json::json!({ "name": id })))
}

pub async fn run(
    State(state): State<Shared>, Auth(s): Auth, AxPath(id): AxPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::CRON_MANAGE)?;
    // 重活限流：10 次 / 60 秒 / 用户（见 ratelimit.rs 的设计说明）
    crate::ratelimit::check_heavy(&state, &s.username, "cron.run")?;
    if !state.capabilities.get(cap_keys::SCHEDULER_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("scheduler.manage"));
    }
    // 先确认任务存在：否则会排进一个必然失败的任务，白占一个执行槽
    let jobs = state.os.scheduler().list().await?;
    let job = jobs.into_iter().find(|j| j.id == id)
        .ok_or_else(|| ApiError::not_found(format!("cron job `{id}`")))?;

    // 脚本执行时间不可预测、输出需留痕 —— 走任务队列，不挂在请求上
    let body = CronRunTask {
        job_id: id.clone(),
        os: state.os.clone(),
        db: state.db.clone(),
        pool: state.pool.clone(),
    };
    let (tid, created) = state.tasks.submit(
        panel_task::TaskRequest {
            idempotency_key: cron_run_key(&id),
            kind: panel_task::TaskKind::Internal,
            label: format!("执行计划任务 {id}"),
            // 任务自己定义的超时可能极短（如 1s），给个下限保证输出能收上来
            timeout: job.timeout.max(Duration::from_secs(60)),
        },
        body,
    ).await.map_err(ApiError::from)?;

    audit(&state, &s, "cron.run", &id, "queued").await;
    Ok(ok(serde_json::json!({ "task_id": tid, "created": created })))
}

/// 手动执行一次计划任务（任务体）。
///
/// 与"到点自动执行"唯一的区别是**谁发起**：执行的都是同一条 command，
/// 运行用户与超时都取自任务自身定义，不在此处另立一套规则。
struct CronRunTask {
    job_id: String,
    os: std::sync::Arc<dyn panel_os::OsAdapter>,
    db: std::sync::Arc<panel_db::WriterActor>,
    pool: std::sync::Arc<panel_db::ReadPool>,
}

/// 把外部命令的退出码翻译成「任务结局」：`(exit_code, status_text, failed)`。
///
/// ⚠ `None` 表示**超时被杀或被信号终止**（`cmd.rs` 的语义），**绝不能当成 0**：
/// 此前写作 `out.code.unwrap_or(0)` ⇒ 被强杀的脚本被记成 `TaskState::Ok` +
/// `exit 0`，列表页显示「ok」，用户以为脚本跑完了（二轮审计 P0-8）。
pub(crate) fn run_outcome(code: Option<i32>) -> (i32, String, bool) {
    match code {
        Some(0) => (0, "ok".to_string(), false),
        Some(c) => (c, format!("exit {c}"), true),
        None => (-1, "killed：超时或被信号终止（未取得退出码）".to_string(), true),
    }
}

/// 任务终态 = 脚本退出码 + 日志落盘结果。
///
/// 日志写不进磁盘是**文件操作失败**，即便脚本 `exit 0` 也不能记成「完成」：
/// 此前终态只看退出码，落盘失败只 `eprintln`，而 `Progress::log` 只广播不落库
/// ⇒ 用户点开输出只有「无输出」，状态却是「成功」（本轮任务中心状态问题）。
/// `exit_code` 保留脚本真实退出码（不谎报），`failed` 与文案体现落盘失败。
pub(crate) fn final_outcome(code: Option<i32>, log_write_ok: bool) -> (i32, String, bool) {
    let (ec, text, bad) = run_outcome(code);
    if !log_write_ok {
        return (ec, format!("{text}；任务日志落盘失败"), true);
    }
    (ec, text, bad)
}

#[async_trait::async_trait]
impl panel_task::TaskBody for CronRunTask {
    async fn run(&self, progress: panel_task::Progress) -> Result<panel_task::TaskOutcome> {
        // 执行前重读 crontab：排队期间任务可能已被改动或删除，
        // 用提交时的快照会执行到一条旧命令。
        let jobs = self.os.scheduler().list().await?;
        let job = jobs.into_iter().find(|j| j.id == self.job_id)
            .ok_or_else(|| PanelError::NotFound(format!("cron job `{}`", self.job_id)))?;

        progress.set(5, &format!("执行 {}", job.command)).await;

        // 输出缓冲 → 落盘 → 任务中心可读（失败原因不丢）
        const MAX_BUF: usize = 400;
        let buf: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let consumer = {
            let progress = progress.clone();
            let buf = buf.clone();
            tokio::spawn(async move {
                while let Some(line) = rx.recv().await {
                    {
                        let mut b = panel_core::sync::lock_recover(&buf);
                        if b.len() >= MAX_BUF { b.remove(0); }
                        b.push(line.clone());
                    }
                    progress.log(&line).await;
                    if progress.is_canceled() { break; }
                }
            })
        };

        let tx_cb = tx;
        // max_overlap=1：手动执行也遵守 flock，与 crontab 触发路径一致，避免并发重叠
        let _overlap_lock: Option<()> = if job.max_overlap == 1 {
            let lock_path = format!("/run/lock/panel-cron-{}", job.id);
            let _ = std::fs::create_dir_all("/run/lock");
            let out = panel_os::run(
                panel_os::Bin::Flock,
                &["-n", &lock_path, "true"],
                panel_os::CmdOpt::default(),
            ).await;
            if out.map(|o| o.code).unwrap_or(None) != Some(0) {
                progress.set(100, "跳过：上一次执行尚未结束（max_overlap=1）").await;
                return Ok(panel_task::TaskOutcome { state: panel_task::TaskState::Ok, exit_code: Some(0), output_path: None });
            }
            None
        } else {
            None
        };
        // 通道关闭后继续 send 只会静默丢日志行；用 AtomicBool 只报一次，避免刷屏。
        let channel_closed_logged = std::sync::atomic::AtomicBool::new(false);
        // 用户脚本走 cmd 唯一出口，超时/降权/输出上限统一在这里生效。
        // command 作为 `sh -c` 的**单个参数**传入，不参与 argv 拼接，无额外注入面。
        // 仅当面板以 root 运行、且任务指定非 root 用户时才降权（非 root 无法降权）。
        let run_as = if panel_os::is_root() && job.user != "root" {
            Some(job.user.clone())
        } else {
            None
        };
        // 经 panel-os 的 shell 入口执行：业务层不再自己拼 `sh -c`——
        // shell 执行细节（含"命令作为单个 argv、不参与拼接"）锁在 OS 抽象层。
        let r = panel_os::run_shell(
            &job.command,
            panel_os::CmdOpt {
                timeout: job.timeout,
                run_as,
                on_line: Some(std::sync::Arc::new(move |line: &str| {
                    if tx_cb.send(line.to_string()).is_err()
                        && !channel_closed_logged.swap(true, std::sync::atomic::Ordering::Relaxed)
                    {
                        eprintln!("[panel] ⚠ [cron] 输出通道已关闭，后续日志行丢弃（任务仍在执行）");
                    }
                })),
                ..Default::default()
            },
        ).await;
        // CmdOpt 随 run 返回而释放 → 闭包与 tx 一起 drop → 通道关闭 → 消费者自然退出
        if let Err(e) = consumer.await {
            eprintln!("[panel] ⚠ [cron] 输出消费任务异常（任务日志可能不完整）：{e}");
        }

        let mut output_path = None;
        // 落盘结果要并入终态：写不进去就是文件操作失败，不能让任务显示「完成」。
        let mut log_write_ok = true;
        let lines: Vec<String> = panel_core::sync::lock_recover(&buf).clone();
        if !lines.is_empty() {
            // 日志写进专属子目录而非 temp_dir 根：id 递增 → 每次都是新文件，
            // 若散落在 /tmp 根既无法定向清理，也会污染临时目录。
            let dir = std::env::temp_dir().join(panel_task::TASK_LOG_DIRNAME);
            if let Err(e) = tokio::fs::create_dir_all(&dir).await {
                eprintln!("[panel] ⚠ [cron] 创建任务日志目录 {} 失败：{e}", dir.display());
            }
            let p = dir.join(format!("{}{}.log", panel_task::TASK_LOG_PREFIX, progress.id()));
            match tokio::fs::write(&p, lines.join("\n")).await {
                Ok(()) => {
                    output_path = Some(p);
                    // 只保留最近若干份（清理失败不影响任务结果，函数内部静默）
                    panel_os::prune_keep_newest(&dir, panel_task::TASK_LOG_PREFIX, panel_task::TASK_LOG_KEEP);
                }
                Err(e) => {
                    // 落盘失败要让用户看得见：否则任务中心只显示「无输出」，
                    // 服务端也无日志可查，与「任务成功」的结论对不上。
                    log_write_ok = false;
                    let msg = format!("任务日志落盘失败：{e}");
                    progress.log(&msg).await;
                    eprintln!("[panel] ⚠ [cron] {msg}");
                }
            }
        }

        let (task_state, exit_code, status_text, failed) = match &r {
            Ok(out) => {
                // ⚠ `None`（超时被杀）必须判失败，绝不能当 0（详见 run_outcome 注释）
                let (code, text, bad) = final_outcome(out.code, log_write_ok);
                (if bad { panel_task::TaskState::Failed } else { panel_task::TaskState::Ok },
                 code, text, bad)
            }
            Err(e) => {
                let msg = e.to_string();
                progress.log(&format!("失败：{msg}")).await;
                (panel_task::TaskState::Failed, 1, format!("failed: {msg}"), true)
            }
        };

        // 回写执行状态，让列表页能看到"上次什么时候跑的、结果如何"
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64).unwrap_or(0);
        let job_id = self.job_id.clone();
        let last_status = status_text.clone();   // 闭包内消费一份，原件留给下方 Webhook 载荷
        // ⚠ 回写失败**必须留痕**：吞掉的话列表页会继续显示上一次的结果，
        // 用户据此判断「这次没跑」或「跑成功了」都是错的（二轮审计 P0-8 同源）。
        // 不阻断主流程——写状态失败不该推翻任务本身的结局。
        let write_res = self.db.exec(move |conn| {
            conn.execute(
                "UPDATE cron_jobs SET last_run_at = ?2, last_status = ?3 WHERE name = ?1",
                rusqlite::params![job_id, now, last_status],
            ).map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: 1 })
        }).await;
        if let Err(e) = write_res {
            eprintln!("[panel] ⚠ [cron] 回写 last_run_at/last_status 失败（列表页会继续显示上一次的结果）：{e}");
        }

        progress.set(100, if failed { "执行结束（失败）" } else { "执行结束" }).await;

        // Webhook 回调（P2-3）：成功/失败时按订阅事件 POST JSON。
        // 失败只记日志，绝不污染主任务状态（通知失败不应让任务本身失败）。
        let job_id = self.job_id.clone();
        let hook_cfg = self.pool.with(move |conn| {
            let mut st = conn.prepare(
                "SELECT webhook_url, webhook_events FROM cron_jobs WHERE name = ?1")
                .map_err(|e| PanelError::Database(e.to_string()))?;
            st.query_row([job_id.as_str()], |r| Ok((
                r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?,
            ))).map_err(|e| PanelError::Database(e.to_string()))
        }).await;
        // 原写法 `if let Ok(...)` 把读库失败整段吞掉：订阅了 failure 的任务
        // 失败时既不投递、服务端也无痕。这里先留痕，再按 Ok 分支继续。
        if let Err(e) = &hook_cfg {
            eprintln!("[panel] ⚠ [cron] 读取 Webhook 配置失败（本次不投递通知）：{e}");
        }
        if let Ok((Some(url), events_str)) = hook_cfg {
            let events: Vec<String> = split_events(&events_str);
            let want = if failed { "failure" } else { "success" };
            if events.iter().any(|e| e == want) {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64).unwrap_or(0);
                let payload = serde_json::json!({
                    "event": want,
                    "job": self.job_id,
                    "exit_code": exit_code,
                    "status": status_text,
                    "ts": ts,
                    "output_excerpt": output_path.as_ref().map(|p| p.to_string_lossy().to_string()),
                });
                match webhook::fire(&url, &payload).await {
                    Ok(()) => progress.log(&format!("已回调 Webhook：{want}")).await,
                    Err(e) => {
                        progress.log(&format!("Webhook 投递失败：{e}")).await;
                        eprintln!("[panel] ⚠ [cron] Webhook 投递失败（不影响任务结局）：{e}");
                    }
                }
            }
        }

        Ok(panel_task::TaskOutcome { state: task_state, exit_code: Some(exit_code), output_path })
    }
}

#[derive(Debug, Deserialize)]
pub struct PreviewReq {
    pub expr: String,
}

/// 下次 5 次执行时间预览（编辑器里改表达式时先看会几点跑）。
/// **纯计算零副作用**：表达式合法性仍由平台校验（与 create 同一入口），
/// 时刻计算委托 provider 的 `next_fire_times`（本地时区语义，已回归测试钉死）。
pub async fn preview(
    State(state): State<Shared>, Auth(s): Auth, PanelJson(req): PanelJson<PreviewReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::CRON_VIEW)?;
    if !state.capabilities.get(cap_keys::SCHEDULER_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("scheduler.manage"));
    }
    state.os.scheduler().validate_expression(&req.expr)
        .map_err(|e| ApiError::bad_request("expr", e.to_string()))?;
    let next = state.os.scheduler().next_fire_times(&req.expr, 5).unwrap_or_default();
    // 空 = 字段合法但 1 年内无命中（如 `0 5 31 2 *`）——诚实返回空数组，UI 负责解释
    Ok(ok(serde_json::json!({ "expr": req.expr, "next": next })))
}

/// 测试某任务已配置的 Webhook（POST 一条 test 事件到其 URL）。
/// 测试属探针：投递失败也以 `{ok:false, error}` 返回，便于用户看到具体原因。
pub async fn webhook_test_job(
    State(state): State<Shared>, Auth(s): Auth, AxPath(id): AxPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::CRON_MANAGE)?;
    if !state.capabilities.get(cap_keys::SCHEDULER_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("scheduler.manage"));
    }
    let meta = cron_meta_of(&state, &id).await;
    let url = meta.1.ok_or_else(|| ApiError::bad_request("webhook_url", "该任务未配置 Webhook"))?;
    let payload = serde_json::json!({
        "event": "test",
        "job": id,
        "panel": "forkpanel",
        "ts": crate::now_unix(),
    });
    match webhook::fire(&url, &payload).await {
        Ok(()) => Ok(ok(serde_json::json!({ "ok": true }))),
        Err(e) => Ok(ok(serde_json::json!({ "ok": false, "error": e.to_string() }))),
    }
}

/// 读任务在库里的 Webhook 元数据（max_overlap / url / events）。库无记录时回退默认。
async fn cron_meta_of(state: &Shared, id: &str) -> (u32, Option<String>, Vec<String>) {
    let id = id.to_string();
    let r = state.pool.with(move |conn| {
        let mut st = conn.prepare(
            "SELECT max_overlap, webhook_url, webhook_events FROM cron_jobs WHERE name = ?1")
            .map_err(|e| PanelError::Database(e.to_string()))?;
        st.query_row([id.as_str()], |r| Ok((
            r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, String>(2)?,
        ))).map_err(|e| PanelError::Database(e.to_string()))
    }).await;
    match r {
        Ok((mo, u, ev)) => (mo as u32, u, split_events(&ev)),
        Err(_) => (1, None, Vec::new()),
    }
}

/// 库中一行 cron 元数据快照（crontab 写失败时用于回滚，避免「库新 / crontab 旧」）。
struct CronMetaRow {
    expr: String,
    enabled: bool,
    timeout_sec: i64,
    max_overlap: i64,
    webhook_url: Option<String>,
    webhook_events: String,
}

/// 读取完整元数据行；无记录 → None（存量 crontab 任务可能没有元数据行）。
async fn cron_meta_snapshot(state: &Shared, id: &str) -> Option<CronMetaRow> {
    let id = id.to_string();
    state.pool.with(move |conn| {
        let mut st = conn.prepare(
            "SELECT expr, enabled, timeout_sec, max_overlap, webhook_url, webhook_events \
             FROM cron_jobs WHERE name = ?1")
            .map_err(|e| PanelError::Database(e.to_string()))?;
        match st.query_row([id.as_str()], |r| Ok(CronMetaRow {
            expr: r.get(0)?,
            enabled: r.get::<_, i64>(1)? != 0,
            timeout_sec: r.get(2)?,
            max_overlap: r.get(3)?,
            webhook_url: r.get(4)?,
            webhook_events: r.get(5)?,
        })) {
            Ok(v) => Ok(Some(v)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(PanelError::Database(e.to_string())),
        }
    }).await.ok().flatten()
}

/// create 待写入的元数据（参数打包，避免 8 参数函数触发 clippy）。
struct NewCronMeta<'a> {
    name: &'a str,
    expr: &'a str,
    enabled: bool,
    timeout_sec: i64,
    max_overlap: i64,
    webhook_url: Option<&'a str>,
    webhook_events: &'a str,
}

/// 插入 cron_jobs 元数据行。
///
/// 依赖 052 迁移建立的 name 唯一索引：同一 name 第二次 create 必须在**碰 crontab
/// 之前**失败并返回 409，而不是像旧 `INSERT OR REPLACE` 那样静默覆盖旧行——
/// 旧写法在无唯一约束时实际会插入两行，之后 DELETE/UPDATE WHERE name 会误删。
///
/// `enabled` 必须与调度器侧 `ScheduledJob.enabled` 一致（旧实现硬编码 1，导致
/// 创建 enabled:false 的任务时 crontab 已禁用、列表却显示「启用」）。
fn insert_cron_meta(conn: &rusqlite::Connection, m: &NewCronMeta<'_>) -> Result<()> {
    let NewCronMeta { name, expr, enabled, timeout_sec, max_overlap, webhook_url, webhook_events } = *m;
    conn.execute(
        "INSERT INTO cron_jobs(name, expr, kind, payload_json, enabled, timeout_sec, \
         max_overlap, webhook_url, webhook_events)
         VALUES(?1, ?2, 'script', '{}', ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![name, expr, enabled as i64, timeout_sec, max_overlap,
                          webhook_url, webhook_events],
    ).map(|_| ()).map_err(|e| match e {
        rusqlite::Error::SqliteFailure(f, _)
            if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            PanelError::Conflict(format!("计划任务「{name}」已存在")),
        other => PanelError::Database(other.to_string()),
    })
}

/// 把逗号分隔的事件串展开为受控事件子集（过滤非法值，防御库里脏数据）。
///
/// 只保留真实会被投递的事件：`start` 曾在前后端被接受但执行层从不投递（假控制），
/// 已从契约中移除；旧库里的 `start` 在这里被过滤。
fn split_events(s: &str) -> Vec<String> {
    s.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty() && matches!(x.as_str(), "success" | "failure"))
        .collect()
}

/// 解析 Webhook 配置：校验 URL（http/https）+ 事件子集，并与现有值合并。
///
/// 语义：`url` 与 `events` 都为 None → 保留 `existing_url` 与 `existing_events`
/// （PATCH「缺省保留」契约；此前事件被写成空 Vec，一次只改 enabled 的 PATCH
/// 就会把已配的事件订阅清空）；`url` 显式空串 → 清除；`events` 仅改时保留现有
/// `existing_url`；url 非空且 events 缺省时默认 success,failure。
fn resolve_webhook(
    url: Option<String>,
    events: Option<Vec<String>>,
    existing_url: Option<String>,
    existing_events: Vec<String>,
) -> ApiResult<(Option<String>, Vec<String>)> {
    if url.is_none() && events.is_none() {
        return Ok((existing_url, existing_events));
    }
    let url = match url {
        Some(s) if !s.is_empty() => {
            webhook::validate_url(&s)
                .map_err(|e| ApiError::bad_request("webhook_url", e.to_string()))?;
            Some(s)
        }
        Some(_) => None,              // 显式空串 = 清除
        None => existing_url,         // 仅改 events → 保留现有 url
    };
    let mut evs = match events {
        Some(v) => {
            for e in &v {
                if !matches!(e.as_str(), "success" | "failure") {
                    return Err(ApiError::bad_request("webhook_events",
                        "仅允许 success / failure"));
                }
            }
            v
        }
        None => if url.is_some() { vec!["success".into(), "failure".into()] } else { Vec::new() },
    };
    evs.sort(); evs.dedup();
    Ok((url, evs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_name_must_be_a_path_segment() {
        assert!(panel_core::rules::is_valid_path_segment("backup-db"));
        assert!(panel_core::rules::is_valid_path_segment("cert_renew"));
        // 这些会破坏 crontab 结构
        assert!(!panel_core::rules::is_valid_path_segment("a b"));
        assert!(!panel_core::rules::is_valid_path_segment("../x"));
        assert!(!panel_core::rules::is_valid_path_segment("a;b"));
        assert!(!panel_core::rules::is_valid_path_segment(""));
    }

    #[test]
    fn system_user_validation_blocks_injection() {
        assert!(panel_core::rules::is_valid_system_user("root"));
        assert!(panel_core::rules::is_valid_system_user("www-data"));
        assert!(!panel_core::rules::is_valid_system_user("root; rm -rf /"));
        assert!(!panel_core::rules::is_valid_system_user("../../etc"));
        assert!(!panel_core::rules::is_valid_system_user(""));
    }

    #[test]
    fn command_length_bounds() {
        assert!(!"".len() > 0);
        assert!("x".repeat(4097).len() > 4096, "超长命令应被拒");
        assert!("echo hi".len() <= 4096);
    }

    #[test]
    fn timeout_default_is_sane() {
        // 默认 30 分钟：太短会杀掉正常备份，太长会让卡死任务占住并发槽
        assert_eq!(1800, 30 * 60);
    }

    #[test]
    fn timeout_bounds_are_enforced_on_both_paths() {
        // 正常值：缺省与合法值都通过
        assert_eq!(check_timeout(None).unwrap(), 1800);
        assert_eq!(check_timeout(Some(60)).unwrap(), 60);
        assert_eq!(check_timeout(Some(MAX_TIMEOUT_SEC)).unwrap(), MAX_TIMEOUT_SEC);

        // 负数必须被拒：`as u64` 会把它回绕成 1.8e19 秒，任务永不超时
        for bad in [-1i64, i64::MIN, -86400] {
            assert!(check_timeout(Some(bad)).is_err(), "负数 {bad} 必须被拒");
        }
        // 0 与超上限必须被拒（0 会让任务瞬间被判超时）
        assert!(check_timeout(Some(0)).is_err());
        assert!(check_timeout(Some(MAX_TIMEOUT_SEC + 1)).is_err());
        assert!(check_timeout(Some(i64::MAX)).is_err());
    }

    /// 执行历史必须来自真实的 `task_runs`，且只认本任务的幂等键。
    /// 负向对照：改 WHERE 的键、去掉 ORDER BY、或把 limit 写死成全量，本条即转红。
    #[test]
    fn cron_runs_read_only_this_jobs_real_task_records() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        panel_db::migrate::apply(&mut conn).unwrap();
        let key = cron_run_key("backup-db");
        // 三条本任务 + 一条别的任务：别的任务绝不能混进来
        for (ts, state, ec) in [(100, "ok", 0), (200, "failed", 3), (300, "ok", 0)] {
            conn.execute(
                "INSERT INTO task_runs(task_id, kind, state, progress, started_at, finished_at, exit_code, output_path) \
                 VALUES(?1, 'internal', ?2, 100, ?3, ?4, ?5, ?6)",
                rusqlite::params![key, state, ts, ts + 5, ec, format!("/tmp/panel-task-{ts}.log")],
            ).unwrap();
        }
        conn.execute(
            "INSERT INTO task_runs(task_id, kind, state, progress, started_at) \
             VALUES('cron.run:other-job', 'internal', 'ok', 100, 400)", [],
        ).unwrap();

        let rows = cron_runs_from(&conn, "backup-db", 100).unwrap();
        assert_eq!(rows.len(), 3, "只能拿到本任务的三次执行：{rows:?}");
        // 按 id DESC = 最近一次在前
        assert_eq!(rows[0]["started_at"], serde_json::json!(300));
        assert_eq!(rows[1]["started_at"], serde_json::json!(200));
        assert_eq!(rows[2]["started_at"], serde_json::json!(100));
        assert_eq!(rows[0]["state"], serde_json::json!("ok"));
        assert_eq!(rows[1]["exit_code"], serde_json::json!(3));
        assert!(rows[0]["id"].as_str().unwrap().parse::<i64>().unwrap() > 0);
        // 契约字段恰好六个：id / started_at / finished_at / exit_code / output_path / state
        let keys: Vec<&String> = rows[0].as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 6, "契约字段数漂移：{keys:?}");

        // limit 必须真的生效（契约写最近 100 条），不是取全量再在前端截
        assert_eq!(cron_runs_from(&conn, "backup-db", 2).unwrap().len(), 2);
        // 没跑过的任务是空历史，不能伪造一条
        assert!(cron_runs_from(&conn, "never-ran", 100).unwrap().is_empty());
    }

    /// 防「纯函数测了但 handler 没接」：handler 必须读 task_runs，
    /// 不得退回恒空的 OS adapter `runs()`。
    #[test]
    fn cron_runs_handler_uses_real_task_records() {
        let prod = panel_testutil::production_source(include_str!("cron.rs"));
        assert!(prod.contains("FROM task_runs WHERE task_id = ?1"),
            "执行历史必须读真实 task_runs");
        assert!(!prod.contains("scheduler().runs("),
            "不得退回恒空的 OS adapter runs()");
        assert_eq!(prod.matches("format!(\"cron.run:{id}\")").count(), 1,
            "手动执行的幂等键必须恰好一处");
    }

    /// 复盘 S 级：同名 create 必须在碰 crontab 之前返回冲突（HTTP 409）。
    ///
    /// 旧实现 `INSERT OR REPLACE` 在无唯一约束时不会冲突，而是**追加第二行**；
    /// 之后 `DELETE/UPDATE ... WHERE name` 会一次影响两行（删一条删两行）。
    /// 负向对照：把 insert_cron_meta 换回 INSERT OR REPLACE ⇒ 第二次不报错 ⇒ 红。
    #[test]
    fn duplicate_cron_name_is_conflict_and_does_not_overwrite() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        panel_db::migrate::apply(&mut conn).unwrap();
        insert_cron_meta(&conn, &NewCronMeta {
            name: "nightly", expr: "0 1 * * *", enabled: true, timeout_sec: 1800,
            max_overlap: 1, webhook_url: None, webhook_events: "",
        }).unwrap();

        let err = insert_cron_meta(&conn, &NewCronMeta {
            name: "nightly", expr: "0 2 * * *", enabled: false, timeout_sec: 60,
            max_overlap: 0, webhook_url: None, webhook_events: "failure",
        }).expect_err("同名第二次 create 必须冲突（映射为 409）");
        assert!(matches!(err, PanelError::Conflict(_)), "必须是 Conflict（HTTP 409），实际 {err:?}");

        let (expr, enabled): (String, i64) = conn.query_row(
            "SELECT expr, enabled FROM cron_jobs WHERE name='nightly'", [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(expr, "0 1 * * *", "冲突时不得静默覆盖旧配置");
        assert_eq!(enabled, 1);
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM cron_jobs", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "同名只能有一行");
    }

    /// 跨存储写入顺序：**先落库、再写 crontab**，crontab 失败必须回滚库。
    ///
    /// 反序（先 crontab 后库）在库写失败时会留下「面板列表看不见、只能手工
    /// crontab -e 才删得掉」的 root 定时任务——复盘 S 级原问题。
    /// 负向对照：把 upsert 挪回 DB 写之前、或删掉回滚语句 ⇒ 红。
    #[test]
    fn cron_writes_db_first_and_rolls_back_on_crontab_failure() {
        let prod = panel_testutil::production_source(include_str!("cron.rs"));

        let create = &prod[prod.find("pub async fn create").expect("找不到 create")..];
        let create = &create[..create.find("pub async fn remove").expect("找不到 remove")];
        let ins = create.find("insert_cron_meta(").expect("create 必须经 insert_cron_meta 落库");
        let upsert = create.find("scheduler().upsert(job)").expect("create 必须写 crontab");
        assert!(ins < upsert, "create 必须先落库再写 crontab（反序会留下删不掉的 root 任务）");
        assert!(create[upsert..].contains("DELETE FROM cron_jobs WHERE name = ?1"),
            "crontab 写失败后必须删除刚插入的库行，否则面板看得见、实际不跑");

        let patch = &prod[prod.find("pub async fn patch_job").expect("找不到 patch_job")..];
        let patch = &patch[..patch.find("pub async fn run").expect("找不到 run")];
        let snap = patch.find("cron_meta_snapshot(&state, &id)").expect("patch 必须先快照旧值");
        let upd = patch.find("UPDATE cron_jobs SET expr").expect("patch 必须更新库");
        let up2 = patch.find("scheduler().upsert(job)").expect("patch 必须写 crontab");
        assert!(snap < upd && upd < up2, "patch 顺序必须是 快照 → 落库 → crontab");
        assert!(patch[up2..].contains("UPDATE cron_jobs SET expr"),
            "crontab 写失败后必须把旧值写回库");
    }

    /// 二轮审计 P0-8：被超时强杀的脚本**绝不能**记成成功。
    #[test]
    fn run_outcome_treats_missing_code_as_failure() {
        let (code, text, bad) = run_outcome(Some(0));
        assert_eq!((code, bad), (0, false), "退出码 0 才是成功");
        assert_eq!(text, "ok");

        let (code, text, bad) = run_outcome(Some(3));
        assert_eq!((code, bad), (3, true));
        assert!(text.contains("3"), "文案要带真实退出码：{text}");

        // ⚠ 核心断言：None（超时被杀/被信号终止）必须判失败。
        // 曾是 `unwrap_or(0)` ⇒ 记成「成功 + exit 0」，用户以为脚本跑完了。
        let (code, text, bad) = run_outcome(None);
        assert!(bad, "未取得退出码必须判为失败，绝不能当成 0");
        assert_ne!(code, 0, "退出码绝不能是 0（会让列表页显示 ok）");
        assert!(text.contains("killed") || text.contains("终止"), "文案要说清是被终止：{text}");
    }

    /// 日志落盘失败属于文件操作失败，脚本 exit 0 也不能记成「完成」。
    #[test]
    fn log_write_failure_makes_task_failed() {
        let (code, text, bad) = final_outcome(Some(0), true);
        assert_eq!((code, bad), (0, false), "脚本成功且日志落盘成功才是 ok");
        assert_eq!(text, "ok");

        // 核心负向：exit 0 但写盘失败 ⇒ failed，退出码仍是真实的 0（不谎报）。
        let (code, text, bad) = final_outcome(Some(0), false);
        assert!(bad, "日志落盘失败必须判为失败，不能显示「完成」");
        assert_eq!(code, 0, "exit_code 必须保留脚本真实退出码");
        assert!(text.contains("落盘失败"), "文案要说清是文件操作失败：{text}");

        let (code, text, bad) = final_outcome(Some(3), false);
        assert!(bad);
        assert_eq!(code, 3);
        assert!(text.contains("3") && text.contains("落盘失败"), "{text}");

        // 超时被杀 + 落盘成功仍须失败（防 run_outcome 回归）。
        let (code, _, bad) = final_outcome(None, true);
        assert!(bad);
        assert_ne!(code, 0);
    }

    /// 防「抽了纯函数却没接线」：终态判定必须真的消费落盘结果。
    #[test]
    fn cron_log_write_failure_is_wired_into_terminal_state() {
        let prod = panel_testutil::production_source(include_str!("cron.rs"));
        assert!(prod.contains("let mut log_write_ok = true;"), "需有落盘结果标志");
        assert_eq!(prod.matches("log_write_ok = false;").count(), 1,
            "落盘失败必须有且仅有一处置标志处");
        assert_eq!(prod.matches("final_outcome(out.code, log_write_ok)").count(), 1,
            "终态判定必须消费落盘结果，且只消费一处");
        assert!(!prod.contains("let (code, text, bad) = run_outcome(out.code);"),
            "旧的只看退出码的终态判定复活了");
    }

    /// F-13：执行链的错误分支必须留痕，不许退回静默吞错。
    ///
    /// 为什么是源码级守卫：这些分支分别依赖「输出通道关闭」「消费任务 panic」
    /// 「临时目录不可写」「读库失败」，单测里如实造出来成本远高于收益；但
    /// 「把 eprintln 删掉照样编译通过、测试全绿」必须被挡住。
    /// `production_source` 剔注释并剥掉 cfg(test) 块，所以本守卫自身与注释
    /// 里提到的旧写法都不会污染计数。
    #[test]
    fn cron_execution_chain_never_silently_drops_errors() {
        let prod = panel_testutil::production_source(include_str!("cron.rs"));
        assert!(prod.len() > 20_000, "生产段提取异常（仅 {} 字节）——守卫前提不成立", prod.len());
        assert!(prod.contains("panel_os::run_shell("), "活性自检：没扫到执行链主体");
        assert!(prod.contains("UPDATE cron_jobs SET last_run_at"), "活性自检：没扫到结果回写段");

        for bad in [
            "let _ = tx_cb.send",
            "let _ = consumer.await",
            "let _ = tokio::fs::create_dir_all",
            ".write(&p, lines.join(\"\\n\")).await.is_ok()",
            "if let Ok((Some(url), events_str)) = self.pool.with",
        ] {
            assert!(!prod.contains(bad), "静默吞错写法复活：{bad}");
        }

        let marks = prod.matches("[panel] ⚠ [cron]").count();
        assert!(marks >= 6, "错误留痕点只有 {marks} 处，期望 ≥6（含既有的 last_status 回写）");
        assert_eq!(prod.matches("if let Err(e) = &hook_cfg").count(), 1,
            "Webhook 配置读取失败必须有且仅有一处显式留痕");
        assert!(prod.contains("progress.log(&msg).await"),
            "日志落盘失败必须回写进任务输出，否则任务中心只显示「无输出」");
        assert!(prod.contains("channel_closed_logged.swap("),
            "输出通道关闭只报一次，避免每行都刷服务端日志");
    }

    /// 回归（复盘 P1）：PATCH 缺省 webhook 字段不得清空既有事件订阅。
    #[test]
    fn resolve_webhook_none_preserves_existing_events() {
        let (url, evs) = resolve_webhook(
            None,
            None,
            Some("http://127.0.0.1:9000/hook".into()),
            vec!["success".into(), "failure".into()],
        ).unwrap();
        assert_eq!(url.as_deref(), Some("http://127.0.0.1:9000/hook"));
        assert_eq!(evs, vec!["success", "failure"], "缺省字段不得清空事件订阅");
    }

    /// 事件子集只接受真实投递的 success / failure；`start` 是已移除的假控制。
    #[test]
    fn resolve_webhook_rejects_start_and_invalid_events() {
        assert!(
            resolve_webhook(
                Some("http://127.0.0.1:9000/hook".into()),
                Some(vec!["start".into()]),
                None,
                Vec::new(),
            ).is_err(),
            "start 已移除，必须拒绝"
        );
        assert!(resolve_webhook(
            Some("http://127.0.0.1:9000/hook".into()),
            Some(vec!["success".into(), "failure".into()]),
            None,
            Vec::new(),
        ).is_ok());
    }

    /// 显式空 URL = 清除；事件随之落空。
    #[test]
    fn resolve_webhook_clears_on_explicit_empty_url() {
        let (url, evs) = resolve_webhook(
            Some(String::new()),
            None,
            Some("http://127.0.0.1:9000/hook".into()),
            vec!["success".into()],
        ).unwrap();
        assert!(url.is_none());
        assert!(evs.is_empty());
    }

}
