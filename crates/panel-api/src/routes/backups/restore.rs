//! 恢复：闸门（确认词 / 产物名 / 先备份当前态）与恢复任务体。

use super::artifacts::{prune_safety_snapshots, SAFETY_SNAPSHOT_KEEP};
use super::plans::count_files;
use super::remote::remote_target_from;
use super::{
    fetch_plan_full, resolve_dest, site_root_by_name, write_failure_log, Shared, TempGuard,
};
use crate::{
    auth::perm,
    error::{ok, ApiError, ApiResult},
    extract::PanelJson,
    routes::{audit, Auth},
};
use axum::{
    extract::{Path as AxPath, State},
    Json,
};
use panel_core::{cap_keys, PanelError, Result};
use serde::Deserialize;
use std::path::PathBuf;
use std::time::Duration;

/// 恢复的二次确认词。前端 ConfirmDialog 必须让用户手输该词才能提交。
pub const RESTORE_CONFIRM_WORD: &str = "覆盖恢复";

#[derive(Debug, Deserialize)]
pub struct RestoreReq {
    /// 产物文件名（取自 `artifacts` 列表），**不接受路径**
    pub artifact: String,
    /// 二次确认词，必须等于 [`RESTORE_CONFIRM_WORD`]
    pub confirm_token: String,
    /// 从远端副本恢复：先按名字下载到本地临时文件，再走同一条恢复流程。
    /// 缺省 false = 从本地产物恢复（原行为）。
    #[serde(default)]
    pub from_remote: bool,
}

/// 从产物恢复：**高危**（覆盖当前数据）。
///
/// 三道闸门（缺一不可）：
/// 1. **二次确认词** `confirm_token` —— 防误点；
/// 2. **产物名白名单** —— 必须属本计划前缀且真实存在，不接受 `/` 与 `..`；
/// 3. **自动先备份当前态** —— 任务内第一步（见 `RestoreJob`），失败即中止、绝不裸覆盖。
///
/// `kind=panel` 例外：面板库是面板自身运行的库，在线覆盖会让 SQLite WAL 损坏，
/// 诚实 501 并指向停服后的恢复命令（`panel restore-db`）——不提供"看起来能点"的危险按钮。
pub async fn restore(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
    PanelJson(req): PanelJson<RestoreReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::BACKUP_MANAGE)?;
    crate::ratelimit::check_heavy(&state, &s.username, "backup.restore")?;
    if !state.capabilities.get(cap_keys::BACKUP_MANAGE).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("backup.manage"));
    }

    // 闸门 1：确认词
    if req.confirm_token.trim() != RESTORE_CONFIRM_WORD {
        return Err(ApiError::bad_request(
            "confirm_token",
            format!("请输入确认词「{RESTORE_CONFIRM_WORD}」以继续"),
        ));
    }

    let full = fetch_plan_full(&state, id)
        .await?
        .ok_or_else(|| ApiError::not_found("backup plan"))?;
    let plan = full.dto.clone();
    if plan.kind == "panel" {
        return Err(ApiError::unsupported(
            "面板数据库为面板自身运行中的库：在线覆盖会损坏 SQLite WAL。请先停止 panel 服务，\
             再执行 `panel restore-db <产物路径>`（会先校验产物、给当前库留快照、原子替换并清理 WAL/SHM）。",
        ));
    }

    // 闸门 2：产物名白名单（目录内前缀匹配 + 禁止路径成分）
    let prefix = format!("plan{id}-");
    let name = req.artifact.trim();
    if !name.starts_with(&prefix) || name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(ApiError::bad_request("artifact", "产物名不属于本计划或含非法路径成分"));
    }
    let dest = resolve_dest(&state, &plan.dest_dir)?;

    // 产物来源：本地目录，或先按名字从远端拉回临时文件。
    //
    // 远端恢复是"本地盘已经出事"时才用的路径——此时本地那份很可能已经没了，
    // 因此**不能**要求本地存在同名文件。拉到 tmp 而不是产物目录：它是临时副本，
    // 归 TempGuard 在任务结束时删除，不该混进产物列表被裁剪逻辑当成一份备份。
    let (archive, cleanup) = if req.from_remote {
        let remote = remote_target_from(&state, &plan, full.secret_enc.as_ref())?
            .ok_or_else(|| ApiError::bad_request("remote", "该计划未配置远端副本"))?;
        let tmp = state.os.paths().tmp_dir();
        tokio::fs::create_dir_all(&tmp)
            .await
            .map_err(|e| ApiError::from(PanelError::Internal(format!("create tmp: {e}"))))?;
        let local = tmp.join(format!("remote-restore-{id}-{}-{name}", crate::now_unix()));
        remote.download(name, &local).await.map_err(ApiError::from)?;
        (local.clone(), Some(local))
    } else {
        let p = dest.as_path().join(name);
        if !p.is_file() {
            return Err(ApiError::not_found("artifact"));
        }
        (p, None)
    };

    // 数据库恢复：走 provider 的还原实现（它会先给当前库留快照，再覆盖）
    if plan.kind == "db" {
        let cid = crate::routes::databases::conn_id_by_name(&state, &plan.target)
            .await?
            .ok_or_else(|| ApiError::bad_request("target", "db connection not found"))?;
        let target = crate::routes::databases::load_target(&state, cid, None).await?;

        // 加密产物**必须先解密**：provider 的 sqlite 分支是 `fs::copy` 直拷——
        // 把 .enc 容器盖到用户库上等于静默损坏（mysql/pg 至少会因垃圾 SQL 响亮失败，
        // sqlite 是悄悄坏掉，更糟）。绝不原地解密：失败会毁掉唯一那份产物。
        let mut cleanup: Vec<PathBuf> = match cleanup {
            Some(p) => vec![p],
            None => Vec::new(),
        };
        let effective = if panel_os::backup::is_encrypted_file(archive.as_path()) {
            let master = state.require_secret_key()?;
            let tmp = state.os.paths().tmp_dir();
            tokio::fs::create_dir_all(&tmp)
                .await
                .map_err(|e| ApiError::from(PanelError::Internal(format!("create tmp: {e}"))))?;
            let plain = tmp.join(format!(
                "db-restore-plain-{id}-{}-{}",
                crate::now_unix(),
                name.trim_end_matches(".enc")
            ));
            panel_os::backup::decrypt_file(archive.as_path(), &plain, &master)
                .await
                .map_err(ApiError::from)?;
            cleanup.push(plain.clone());
            plain
        } else {
            archive.clone()
        };

        // SafePath 的根要与产物实际所在目录一致：本地产物在 dest、临时文件在 tmp
        let (base, rel) = if req.from_remote || !effective.starts_with(dest.as_path()) {
            let f = effective
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            (state.os.paths().tmp_dir(), f)
        } else {
            (dest.as_path().to_path_buf(), name.to_string())
        };
        let src = panel_os::paths::resolve_within_for_create(&base, &rel)?;
        let job = PlanDbRestoreJob {
            inner: crate::routes::databases::DbRestoreTask {
                target,
                src,
                os: state.os.clone(),
                // 快照一律落计划产物目录（远端恢复时源码在 tmp，但快照仍归计划管）
                safety_dir: Some(dest.as_path().to_path_buf()),
            },
            cleanup,
        };
        let (tid, _) = state
            .tasks
            .submit(
                panel_task::TaskRequest {
                    // 幂等键带 db 后缀：同名的站点恢复与库恢复是两件事
                    idempotency_key: format!("restore:{id}:{name}:db"),
                    kind: panel_task::TaskKind::Restore,
                    label: format!("恢复计划 #{id}（{name}，数据库）"),
                    timeout: Duration::from_secs(1800),
                },
                job,
            )
            .await
            .map_err(ApiError::from)?;
        audit(&state, &s, "backup.restore", &format!("{id}:{name}:db"), "queued").await;
        return Ok(ok(serde_json::json!({ "task_id": tid })));
    }

    let root = PathBuf::from(
        site_root_by_name(&state, &plan.target)
            .await?
            .ok_or_else(|| ApiError::bad_request("target", "site not found"))?,
    );

    // 加密产物恢复前需要主密钥。**在这里就取**——取不到则当场 501，
    // 不让一个注定失败的任务进队列（用户会以为恢复正在跑）。
    let master = if panel_os::backup::is_encrypted_file(archive.as_path()) {
        Some(state.require_secret_key()?)
    } else {
        None
    };
    let job = RestoreJob {
        id,
        root,
        archive: archive.as_path().to_path_buf(),
        safety_dir: dest.as_path().to_path_buf(),
        writer: state.db.clone(),
        master,
        cleanup,
    };
    // 幂等键含产物名：同一产物重复提交返回同一任务，天然防误触两次
    let (tid, _) = state
        .tasks
        .submit(
            panel_task::TaskRequest {
                idempotency_key: format!("restore:{id}:{name}"),
                kind: panel_task::TaskKind::Restore,
                label: format!("恢复计划 #{id}（{name}）"),
                timeout: Duration::from_secs(3600),
            },
            job,
        )
        .await
        .map_err(ApiError::from)?;
    // 注：audit 的 result 形参是 &'static str，故产物名走 target（动态），result 用字面量
    audit(&state, &s, "backup.restore", &format!("{id}:{name}"), "queued").await;
    Ok(ok(serde_json::json!({ "task_id": tid })))
}

// ─────────────── 恢复任务体 ───────────────

/// 归档**必须自成一个与站点同名的顶层目录**（`my-site/...`）。
///
/// 两个真实风险，都不是 `is_safe_entry` 能挡的：
/// 1. 空归档：当前流程会"恢复成功"但一个文件都没写——假成功比失败更糟；
/// 2. 异名顶层目录：`untar_gz(archive, parent)` 会把 `other-site/...` 解到
///    `/var/www/other-site/`，**覆盖另一个站点**（`is_safe_entry` 只挡 `..`
///    与绝对路径，这种"合法但越界"的条目它管不了）。
fn check_archive_scope(entries: &[String], site_name: &str) -> std::result::Result<(), String> {
    if entries.is_empty() {
        return Err("归档是空的（解出来没有任何条目），已中止".into());
    }
    let dir_prefix = format!("{site_name}/");
    if let Some(bad) = entries.iter().find(|e| {
        let e = e.trim_start_matches("./").trim_end_matches('/');
        e != site_name && !e.starts_with(&dir_prefix)
    }) {
        return Err(format!(
            "归档条目不在站点目录 {site_name}/ 之下，已中止：{bad}"
        ));
    }
    Ok(())
}

/// 恢复**之后**的校验：`untar_gz` 退出 0 ≠ **文件真的回到了站点目录**。
///
/// 判据是"归档列出的文件，落盘后是否真在站点目录下"，而不是目录里的文件总数——
/// 站点里本来就有归档之外的新文件（日志、缓存），总数对不上是噪声不是信号。
///
/// 两种失败都不静默（都会让任务红、并发通知）：
/// - 一个都没落盘 → 解包极可能写到了别处，这是**静默空恢复**，比报错危险得多；
/// - 只找回一部分 → 恢复不完整，宁可红着等人来查，也不能在"恢复成功"的
///   标题下留半个站点（当前态快照还在，不会没退路）。
///
/// 用 `symlink_metadata` 而非 `exists()`：**归档里的符号链接指向不存在的目标是
/// 合法的**，`exists()` 会穿越链接返回 false，把正常站点误判成"没恢复"。
fn verify_restored_tree(
    root: &std::path::Path,
    entries: &[String],
    site_name: &str,
) -> Result<String> {
    let prefix = format!("{site_name}/");
    let expected: Vec<String> = entries
        .iter()
        .map(|e| e.trim_start_matches("./"))
        .filter(|e| !e.is_empty() && !e.ends_with('/') && *e != site_name)
        .map(|e| e.strip_prefix(&prefix).unwrap_or(e).to_string())
        .filter(|e| !e.is_empty())
        .collect();

    let on_disk = count_files(root);
    // 归档里一个文件都没有（只有目录条目）时无从校验，如实说明而不是编个数字
    if expected.is_empty() {
        return Ok(format!("归档内无文件条目（仅目录），站点目录现有 {on_disk} 个文件"));
    }

    let mut missing: Vec<String> = Vec::new();
    for rel in &expected {
        if root.join(rel).symlink_metadata().is_err() {
            missing.push(rel.clone());
        }
    }
    let present = expected.len() - missing.len();
    let note = format!(
        "归档 {} 个条目（文件 {} 个）：找回 {present}/{}，站点目录现有 {on_disk} 个文件",
        entries.len(),
        expected.len(),
        expected.len(),
    );
    if present == 0 {
        return Err(PanelError::Internal(format!(
            "{note}——一个归档文件都没落盘，解包极可能写到了别处；\
             当前态快照仍在，请先别重复恢复"
        )));
    }
    if !missing.is_empty() {
        let sample: Vec<String> = missing.iter().take(3).cloned().collect();
        return Err(PanelError::Internal(format!(
            "{note}——缺 {} 个（例如 {}），恢复不完整",
            missing.len(),
            sample.join("、")
        )));
    }
    Ok(note)
}

struct RestoreJob {
    id: i64,
    /// 站点根目录（恢复目标）
    root: PathBuf,
    /// 归档产物绝对路径（可能是一个加密容器）
    archive: PathBuf,
    /// 安全快照落点（= 产物目录）
    safety_dir: PathBuf,
    /// 写者：失败时落站内通知
    writer: std::sync::Arc<panel_db::WriterActor>,
    /// 产物为加密容器时的主密钥；明文产物为 `None`
    master: Option<panel_core::crypto::MasterKey>,
    /// 从远端恢复时，本地临时下载文件的清理钩子（Drop 时删除）
    cleanup: Option<PathBuf>,
}

/// 临时解密文件的清理守卫。
///
/// 用 `Drop` 而不是在函数尾部手动删：`execute` 里有多个 `?` 提前返回，
/// 靠人工逐个补清理迟早会漏一条路径，把**解密后的明文**留在 /tmp。
/// `kind=db` 的恢复任务：内核完全复用 `databases::DbRestoreTask`
/// （provider 自己会"覆盖前先快照"，且 sqlite / mysql / pg 的差异都在 provider 里），
/// 这里只多挂一个清理钩子——从远端拉下来的临时文件必须删。
struct PlanDbRestoreJob {
    inner: crate::routes::databases::DbRestoreTask,
    /// 任务结束要删的临时文件（远端下载副本、解密明文，最多两个）
    cleanup: Vec<PathBuf>,
}

#[async_trait::async_trait]
impl panel_task::TaskBody for PlanDbRestoreJob {
    async fn run(&self, progress: panel_task::Progress) -> Result<panel_task::TaskOutcome> {
        let _guard = TempGuardN(self.cleanup.clone());
        self.inner.run(progress).await
    }
}

/// 多文件版清理守卫：db 恢复可能同时产生「远端下载副本」和「解密明文」两个临时文件。
struct TempGuardN(Vec<PathBuf>);
impl Drop for TempGuardN {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[async_trait::async_trait]
impl panel_task::TaskBody for RestoreJob {
    async fn run(&self, progress: panel_task::Progress) -> Result<panel_task::TaskOutcome> {
        match self.execute(progress).await {
            Ok(o) => Ok(o),
            Err(e) => {
                eprintln!("[panel] 恢复计划 #{} 失败: {e}", self.id);
                // 恢复失败意味着现场可能处于"已备份未覆盖"或"部分覆盖"的中间态，
                // 必须立即告知人工确认——不去重（每次失败都是独立事件）。
                let msg = e.to_string();
                let log = write_failure_log(self.id, "恢复计划", &msg);
                crate::routes::notifications::push(
                    &self.writer,
                    crate::routes::notifications::NewNotification {
                        level: crate::routes::notifications::NotifLevel::Crit,
                        source: "restore",
                        title: format!("恢复计划 #{} 失败，请人工确认现场状态", self.id),
                        body: Some(msg),
                        dedup_key: None,
                    },
                )
                .await;
                Ok(panel_task::TaskOutcome {
                    state: panel_task::TaskState::Failed,
                    exit_code: Some(1),
                    output_path: Some(log),
                })
            }
        }
    }
}

impl RestoreJob {
    async fn execute(&self, progress: panel_task::Progress) -> Result<panel_task::TaskOutcome> {
        // 从远端拉下来的临时文件：无论成功失败都要删（Drop 时统一处理）
        let _cleanup = TempGuard(self.cleanup.clone());
        // ⓪ 加密产物：先解密到临时文件。**绝不原地解密**——
        //    中途失败会把唯一的那份备份毁掉；解密失败也不该动原产物分毫。
        let decrypted: Option<PathBuf> = if let Some(key) = &self.master {
            progress.set(5, "解密产物").await;
            let tmp = std::env::temp_dir()
                .join(format!("panel-restore-{}-{}.tar.gz", self.id, crate::now_unix()));
            panel_os::backup::decrypt_file(&self.archive, &tmp, key).await?;
            Some(tmp)
        } else {
            None
        };
        // 守卫负责在任意返回路径上删除临时明文
        let _guard = TempGuard(decrypted.clone());
        let archive: &std::path::Path = decrypted.as_deref().unwrap_or(self.archive.as_path());

        // ① 解压前校验归档条目：拒绝 `../` 逃逸与绝对路径
        progress.set(10, "校验归档").await;
        let entries = panel_os::backup::list_tar_entries(archive).await?;
        if let Some(bad) = entries.iter().find(|e| !panel_os::backup::is_safe_entry(e)) {
            return Err(PanelError::Validation {
                field: "archive",
                reason: format!("归档含不安全条目，已中止：{bad}"),
            });
        }
        // 顶层目录必须自成一棵、且与站点同名：否则会写到 parent 下的别处
        // （极端情况是覆盖另一个站点）。放在安全快照**之前**——不合规的产物
        // 不该先花几分钟打一份当前态再失败。
        let site_name = self
            .root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if let Err(reason) = check_archive_scope(&entries, &site_name) {
            return Err(PanelError::Validation { field: "archive", reason });
        }

        // ② 自动先备份当前态：这是"恢复"唯一的安全网，失败即中止、绝不裸覆盖
        progress.set(30, "先备份当前态").await;
        std::fs::create_dir_all(&self.safety_dir)
            .map_err(|e| PanelError::Internal(e.to_string()))?;
        let ts = crate::now_unix();
        let safety = self.safety_dir.join(format!("safety-plan{}-{}.tar.gz", self.id, ts));
        panel_os::backup::tar_gz(&self.root, &safety).await?;
        // 快照只保留最近 N 份：此前只增不减，反复恢复会堆积整站副本挤占磁盘。
        prune_safety_snapshots(&self.safety_dir, self.id, SAFETY_SNAPSHOT_KEEP);

        // ③ 解包覆盖（归档内含顶层目录名，故解压到父目录）
        progress.set(70, "解压覆盖").await;
        let parent = self
            .root
            .parent()
            .ok_or_else(|| PanelError::Internal("站点目录无父目录".into()))?
            .to_path_buf();
        panel_os::backup::untar_gz(archive, &parent).await?;

        // ④ 恢复后校验：只信"文件真的在盘上"，不信 untar 的退出码。
        //    解包报 0 但一个文件都没落盘的情况是存在的（写到了别处、被权限挡住）；
        //    不校验的话任务就是 ok，用户以为恢复了。
        progress.set(90, "校验恢复结果").await;
        let note = verify_restored_tree(&self.root, &entries, &site_name)?;
        eprintln!("[panel] 恢复计划 #{} 校验通过：{note}", self.id);
        progress.log(&format!("恢复结果：{note}")).await;

        progress.set(100, "完成").await;
        // output_path 指向**恢复前的快照**：出问题可据此回滚
        Ok(panel_task::TaskOutcome {
            state: panel_task::TaskState::Ok,
            exit_code: Some(0),
            output_path: Some(safety),
        })
    }
}

/// 源码级守卫：`kind=db` 的恢复分支**必须先解密加密产物**。
///
/// 这个缺口真出现过：db 分支最初直接把（可能是 .enc 的）产物交给 provider，
/// 而 provider 的 sqlite 分支是 `fs::copy` 直拷——加密容器会静默盖掉用户的库。
/// 行为测试难以覆盖（要整套 AppState），按项目纪律退到源码断言：
/// 截取 db 分支块，要求其中出现 `decrypt_file` 调用。
/// 先 split 掉测试段：本断言自身就含 "decrypt_file"，不剔会恒绿。
#[cfg(test)]
mod db_restore_guard {
    #[test]
    fn db_restore_branch_decrypts_encrypted_artifacts() {
        let src = include_str!("restore.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or("");
        let start = prod.find("if plan.kind == \"db\" {")
            .expect("db 恢复分支必须存在");
        let end = prod[start..].find("let root = PathBuf::from(")
            .map(|i| start + i)
            .expect("db 分支之后应回到站点恢复路径");
        let block = &prod[start..end];
        assert!(
            block.contains("panel_os::backup::decrypt_file("),
            "db 恢复必须先解密加密产物，否则 .enc 容器会被 fs::copy 静默盖掉用户的库"
        );
    }
}

#[cfg(test)]
mod restore_verify_tests {
    use crate::routes::backups::artifacts::tar_env_blocks_utime;
    use super::*;

    /// 真夹具：真目录 → 真 `tar` 打包 → 真条目列表（不用手搓的条目数组，
    /// 手搓数组会绕过"真实 tar 输出的条目长什么样"，守卫就形同虚设）。
    async fn fixture(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf, Vec<String>) {
        let base = std::env::temp_dir().join(format!("panel-rvfy-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let site = base.join("site/my-site");
        std::fs::create_dir_all(site.join("css")).unwrap();
        std::fs::write(site.join("index.html"), b"<h1>hi</h1>").unwrap();
        std::fs::write(site.join("css/a.css"), b"body{}").unwrap();
        let archive = base.join("plan1-1.tar.gz");
        panel_os::backup::tar_gz(&site, &archive).await.unwrap();
        let entries = panel_os::backup::list_tar_entries(&archive).await.unwrap();
        (base, site, archive, entries)
    }

    #[tokio::test]
    async fn fully_restored_tree_passes() {
        let (base, site, archive, entries) = fixture("ok").await;
        let parent = site.parent().unwrap().to_path_buf();
        std::fs::remove_dir_all(&site).unwrap();
        if let Err(e) = panel_os::backup::untar_gz(&archive, &parent).await {
            if tar_env_blocks_utime(&e) {
                eprintln!("[skip] 本机禁止改 mtime，tar 无法恢复时间戳（{e}）");
                let _ = std::fs::remove_dir_all(&base);
                return;
            }
            panic!("untar_gz 失败: {e}");
        }
        let note = verify_restored_tree(&site, &entries, "my-site").expect("全部找回应通过");
        assert!(note.contains("找回 2/2"), "{note}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// ⭐ 静默空恢复：解包没报错，但站点目录里一个归档文件都没有。
    #[tokio::test]
    async fn nothing_landed_on_disk_is_a_failure() {
        let (base, site, _archive, entries) = fixture("empty").await;
        std::fs::remove_dir_all(&site).unwrap();
        std::fs::create_dir_all(&site).unwrap(); // 目录在，内容是空的
        let e = verify_restored_tree(&site, &entries, "my-site").unwrap_err();
        let m = e.to_string();
        assert!(m.contains("一个归档文件都没落盘"), "{m}");
        assert!(m.contains("找回 0/2"), "{m}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn partial_restore_is_a_failure_not_a_success() {
        let (base, site, _archive, entries) = fixture("partial").await;
        std::fs::remove_dir_all(&site).unwrap();
        std::fs::create_dir_all(&site).unwrap();
        std::fs::write(site.join("index.html"), b"x").unwrap(); // 只回来一个
        let m = verify_restored_tree(&site, &entries, "my-site").unwrap_err().to_string();
        assert!(m.contains("恢复不完整"), "{m}");
        assert!(m.contains("找回 1/2"), "{m}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 归档里只有目录条目（空站点）时无从校验：如实说明，不编造一个数字。
    #[tokio::test]
    async fn dir_only_archive_is_reported_not_failed() {
        let base = std::env::temp_dir().join(format!("panel-rvfy-dirs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let site = base.join("site/empty-site");
        std::fs::create_dir_all(&site).unwrap();
        let archive = base.join("plan1-3.tar.gz");
        panel_os::backup::tar_gz(&site, &archive).await.unwrap();
        let entries = panel_os::backup::list_tar_entries(&archive).await.unwrap();
        let note = verify_restored_tree(&site, &entries, "empty-site").expect("仅目录条目不算恢复失败");
        assert!(note.contains("无文件条目"), "{note}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// ⭐ 悬空符号链接必须算"已恢复"。
    ///
    /// 归档里的链接指向不存在的目标是合法的（站点里很常见）。`exists()` 会**穿越**
    /// 链接返回 false，把恢复成功的站点误判成"一个文件都没落盘"——这是选择
    /// `symlink_metadata` 的唯一理由，必须钉住。
    #[tokio::test]
    async fn dangling_symlink_counts_as_restored() {
        let (base, site, archive, _old) = fixture("link").await;
        std::os::unix::fs::symlink("nowhere.txt", site.join("broken.lnk")).unwrap();
        std::fs::remove_file(&archive).unwrap();
        panel_os::backup::tar_gz(&site, &archive).await.unwrap();
        let entries = panel_os::backup::list_tar_entries(&archive).await.unwrap();
        let note = verify_restored_tree(&site, &entries, "my-site").expect("悬空链接必须算已恢复");
        assert!(note.contains("找回 3/3"), "{note}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 接线守卫：校验必须挂在 `untar_gz` **之后**。
    #[test]
    fn verification_runs_after_untar() {
        let src = include_str!("restore.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or("");
        let code: Vec<&str> = prod.lines().filter(|l| !l.trim_start().starts_with("//")).collect();
        let joined = code.join("\n");
        let start = joined
            .find("panel_os::backup::untar_gz(archive, &parent)")
            .expect("站点恢复必须解包");
        let v = joined[start..]
            .find("verify_restored_tree(")
            .expect("解包之后必须校验落盘结果");
        let done = joined[start..].find("progress.set(100").expect("应有收尾");
        assert!(v < done, "校验必须在任务标记完成之前");
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    #[test]
    fn empty_archive_is_rejected() {
        // 空归档若放过去，任务会"成功"但一个文件都没写——假成功比失败更糟
        assert!(check_archive_scope(&[], "my-site").is_err());
    }

    #[test]
    fn entries_under_the_site_dir_are_accepted() {
        let e = vec![
            "my-site/".to_string(),
            "my-site/index.html".to_string(),
            "my-site/css/a.css".to_string(),
        ];
        assert!(check_archive_scope(&e, "my-site").is_ok());
    }

    #[test]
    fn leading_dot_slash_and_trailing_slash_are_tolerated() {
        let e = vec!["./my-site/".to_string(), "./my-site/a.txt".to_string()];
        assert!(check_archive_scope(&e, "my-site").is_ok(), "不同 tar 版本的 ./ 前缀不应误判");
    }

    #[test]
    fn foreign_top_dir_is_rejected() {
        let e = vec![
            "my-site/a.txt".to_string(),
            "other-site/index.html".to_string(),
        ];
        let err = check_archive_scope(&e, "my-site").unwrap_err();
        assert!(err.contains("other-site"), "报错要点名越界条目：{err}");
    }

    #[test]
    fn sibling_prefix_is_not_confused_with_the_site() {
        // `my-site-old/` 不是 `my-site/` 的子路径：必须按**带斜杠**的前缀比，
        // 否则 starts_with("my-site") 会把它放过去，解到 /var/www/my-site-old/
        let e = vec!["my-site-old/a.txt".to_string()];
        assert!(check_archive_scope(&e, "my-site").is_err());
    }

}
