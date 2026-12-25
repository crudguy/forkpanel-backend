//! 远端副本：配置合并（三态语义）、凭据加解密、连接自检与 CLI 取回。

use super::{fetch_plan_full, PlanDto, Shared};
use crate::{
    auth::perm,
    error::{ok, ApiError, ApiResult},
    extract::PanelJson,
    remote_store::{RemoteKind, RemoteTarget},
    routes::{audit, Auth},
};
use axum::{extract::State, Json};
use panel_core::{PanelError, Result};
use serde::Deserialize;
use std::path::PathBuf;

// ─────────────── 远端配置：请求片段 → 落库形态 ───────────────

/// 远端配置的请求片段（create / patch / 连接自检共用）。
///
/// **字段级三态语义**——这是本模块最容易搞错的地方（前端不回显密文）：
/// - `remote_kind`：`None` = 保持现状；`""`/`"none"`/`"off"` = 关闭远端；`webdav`/`s3` = 启用；
/// - 非密字段（url/bucket/prefix/region/user）：`None` = 保持现状；空串 = 清空该项；
/// - `remote_secret`：`None` 或空串 = **保留已存凭据**（不能解释成"清空"，否则每次
///   改 cron 都会顺手把凭据抹掉，而用户根本无从发现）；非空 = 加密后替换。
#[derive(Debug, Default, Deserialize)]
pub struct RemoteReq {
    #[serde(default)] pub remote_kind: Option<String>,
    #[serde(default)] pub remote_url: Option<String>,
    #[serde(default)] pub remote_bucket: Option<String>,
    #[serde(default)] pub remote_prefix: Option<String>,
    #[serde(default)] pub remote_region: Option<String>,
    #[serde(default)] pub remote_user: Option<String>,
    #[serde(default)] pub remote_secret: Option<String>,
}

/// 远端配置的落库形态：6 个非密列 + 1 个密文列。
#[derive(Debug, Clone)]
pub(super) struct RemoteColumns {
    pub(super) kind: Option<String>,
    pub(super) url: Option<String>,
    pub(super) bucket: Option<String>,
    pub(super) prefix: Option<String>,
    pub(super) region: Option<String>,
    pub(super) user: Option<String>,
    pub(super) secret_enc: Option<Vec<u8>>,
}

impl RemoteColumns {
    /// 关闭远端：连同凭据一起清空。留着密文没有任何用处，只扩大密钥的暴露面。
    fn cleared() -> Self {
        Self { kind: None, url: None, bucket: None, prefix: None, region: None,
               user: None, secret_enc: None }
    }
}

/// 远端副本**必须**静态加密（`encrypt=true`）。
///
/// 为什么不给用户留这个开关：本地未加密备份的暴露面是"本机文件系统"，而远端副本
/// 会把**整个面板库**（users 表、站点配置、远端凭据密文）放到第三方存储上——bucket
/// 误公开或凭据泄露即整库外泄。这不是"多一层保险"，是同一份数据换了持有者。
///
/// 为什么是拒绝而不是"顺手替你加密"：静默改写用户提交的值，会让"我明明没勾加密"
/// 变成谎言（与配置项假控制同源）。宁可当场 400，让他自己确认这一步。
pub(super) fn require_encryption_for_remote(remote_kind: Option<&str>, encrypt: bool) -> ApiResult<()> {
    if !encrypt && remote_kind.is_some() {
        return Err(ApiError::bad_request(
            "encrypt",
            "开启远端副本时必须同时开启静态加密：明文备份会落到第三方存储（S3/WebDAV），\
             bucket 泄露即整库外泄。请勾选加密，或把 remote_kind 设为 none 只做本地备份",
        ));
    }
    Ok(())
}

/// 合并请求片段与现值，并在**落库前**做完整校验。
pub(super) fn merge_remote(
    state: &Shared,
    req: &RemoteReq,
    cur: Option<&PlanDto>,
    cur_secret: Option<&Vec<u8>>,
) -> ApiResult<RemoteColumns> {
    // ① kind
    let kind: Option<String> = match req.remote_kind.as_deref().map(str::trim) {
        None => cur.and_then(|p| p.remote_kind.clone()),
        Some("") | Some("none") | Some("off") => None,
        Some(k) => {
            if RemoteKind::parse(k).is_none() {
                return Err(ApiError::bad_request(
                    "remote_kind", "remote_kind 必须是 webdav / s3 / none"));
            }
            Some(k.to_string())
        }
    };
    let Some(kind) = kind else { return Ok(RemoteColumns::cleared()) };

    // ② 非密字段：给了就替换（空串 = 清空该项），没给就沿用现值
    fn pick(new: &Option<String>, old: Option<&String>) -> Option<String> {
        match new {
            Some(s) => {
                let t = s.trim();
                if t.is_empty() { None } else { Some(t.to_string()) }
            }
            None => old.cloned(),
        }
    }
    let url = pick(&req.remote_url, cur.and_then(|p| p.remote_url.as_ref()));
    let bucket = pick(&req.remote_bucket, cur.and_then(|p| p.remote_bucket.as_ref()));
    let prefix = pick(&req.remote_prefix, cur.and_then(|p| p.remote_prefix.as_ref()));
    let region = pick(&req.remote_region, cur.and_then(|p| p.remote_region.as_ref()));
    let user = pick(&req.remote_user, cur.and_then(|p| p.remote_user.as_ref()));

    // ③ 凭据
    let typed = req.remote_secret.as_deref().map(str::trim).unwrap_or("");
    let secret_enc = if typed.is_empty() {
        cur_secret.cloned()
    } else {
        let key = state.require_secret_key()?;
        Some(key.encrypt(typed.as_bytes()).map_err(ApiError::from)?)
    };

    // ④ 配对与完整性。用户名与凭据必须同进同退：`--user "ak:"` 这类半截配置在远端
    //    一定认证失败，与其等第一次执行才炸，不如保存时就说清楚。
    if user.is_some() && secret_enc.is_none() {
        return Err(ApiError::bad_request(
            "remote_secret",
            "填了远端用户名就必须提供凭据（改为匿名访问请清空用户名）",
        ));
    }
    if user.is_none() && secret_enc.is_some() {
        return Err(ApiError::bad_request("remote_user", "提供了凭据但缺少用户名"));
    }
    let Some(url_v) = url.clone().filter(|u| !u.is_empty()) else {
        return Err(ApiError::bad_request("remote_url", "启用远端存储必须填写地址"));
    };

        // ⑤ 自检**拼好的对象 URL**（与执行路径同一份逻辑）：
        //    避免"保存得进去、跑起来才失败"这种最难排查的不一致。
        //    kind 在上方已校验合法，此处再 parse 一次失败只可能是「校验后又被改」，
        //    用 `ok_or` 把它变成 400 而非 panic。
        let kind_enum = RemoteKind::parse(&kind).ok_or_else(|| {
            ApiError::bad_request("kind", format!("unknown remote kind: {kind}"))
        })?;
        RemoteTarget {
            kind: kind_enum,
            url: url_v,
            bucket: bucket.clone(),
            prefix: prefix.clone(),
        region: region.clone(),
        user: user.clone(),
        // 这里只为过 URL / bucket 校验，凭据内容不参与
        secret: user.as_ref().map(|_| String::new()),
    }
    .validate()
    .map_err(ApiError::from)?;

    Ok(RemoteColumns { kind: Some(kind), url, bucket, prefix, region, user, secret_enc })
}

/// 解密已存凭据。仅执行路径与连接自检使用。
fn decrypt_secret(state: &Shared, blob: Option<&Vec<u8>>) -> ApiResult<Option<String>> {
    let Some(blob) = blob else { return Ok(None) };
    let key = state.require_secret_key()?;
    let bytes = key.decrypt(blob).map_err(ApiError::from)?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| ApiError::from(PanelError::Internal("远端凭据不是合法 UTF-8".into())))
}

/// 由计划行组装可直接使用的 [`RemoteTarget`]（含解密后的凭据）。
///
/// 未配置远端 → `None`；配置了但主密钥不可用 → **当场报错**：
/// 让"配置看着好好的、每次执行都静默不上传"成为不可能。
pub(super) fn remote_target_from(
    state: &Shared,
    plan: &PlanDto,
    secret_enc: Option<&Vec<u8>>,
) -> ApiResult<Option<RemoteTarget>> {
    let Some(kind_s) = plan.remote_kind.as_deref().map(str::trim).filter(|k| !k.is_empty()) else {
        return Ok(None);
    };
    let kind = RemoteKind::parse(kind_s)
        .ok_or_else(|| ApiError::bad_request("remote_kind", format!("未知的远端类型：{kind_s}")))?;
    let target = RemoteTarget {
        kind,
        url: plan.remote_url.clone().unwrap_or_default(),
        bucket: plan.remote_bucket.clone(),
        prefix: plan.remote_prefix.clone(),
        region: plan.remote_region.clone(),
        user: plan.remote_user.clone(),
        secret: decrypt_secret(state, secret_enc)?,
    };
    target.validate().map_err(ApiError::from)?;
    Ok(Some(target))
}

/// 远端对象名里属于**面板库产物**的那些（`.db` / `.db.enc`），按新到旧排序。
///
/// 排序依据：对象名形如 `plan1-1700000000.db`，时间戳定长 unix 秒 ⇒ 字典序即时间序。
/// 只要名字里的时间戳是定长的，这就成立；不读 mtime 是因为远端列表**不给 mtime**
/// （S3 `list-type=2` 只返回 key 与 size）。
fn panel_db_names(objects: &[String]) -> Vec<&str> {
    let mut v: Vec<&str> = objects
        .iter()
        .map(|s| s.as_str())
        // 远端列出来的可能是带前缀的完整 key（S3 尤其如此），只看最后一段
        .map(|s| s.rsplit('/').next().unwrap_or(s))
        .filter(|n| n.ends_with(".db") || n.ends_with(".db.enc"))
        .collect();
    v.sort_unstable();
    v.reverse();
    v
}

/// CLI 入口（`panel restore-db --remote <plan_id>`）：**本地盘没了**的时候，
/// 从远端副本把面板库产物拉回来。
///
/// 为什么不复用 HTTP 那条路径：HTTP 侧一切都挂在 `&Shared`（连接池、任务队列、
/// 能力矩阵）上，而 `restore-db` 的前提恰恰是**服务已停**——为了读一行配置去构造
/// 一个 Shared 既重又别扭。这里直接只读打开面板库取计划行：同样的表、同样的解密，
/// 只是不经过 axum。
///
/// ⚠ 只接受 `kind=panel` 的计划：把别的计划（哪怕产物也是 `.db`）盖到 panel.db
/// 上，得到的是一个"能打开但不是面板库"的库，比打不开更难查。
pub async fn fetch_remote_artifact_cli(
    db_path: &std::path::Path,
    plan_id: i64,
    wanted: Option<&str>,
    dest_dir: &std::path::Path,
    key: Option<&panel_core::crypto::MasterKey>,
) -> Result<PathBuf> {
    use rusqlite::OpenFlags;
    // 优先只读打开：没有任何理由在"取回产物"这一步改动面板库。
    // 兜底读写打开：非正常停机留下的 -wal 需要创建 -shm 才能读，只读会直接失败。
    let conn = rusqlite::Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .or_else(|_| rusqlite::Connection::open(db_path))
        .map_err(|e| PanelError::Database(format!("打开面板库失败: {e}")))?;

    // 远端配置 8 元组：拆成结构体要动多处调用点，收益不抵改动面，显式豁免。
    #[allow(clippy::type_complexity)]
    let (kind, r_kind, r_url, r_bucket, r_prefix, r_region, r_user, secret_enc): (
        String, Option<String>, Option<String>, Option<String>,
        Option<String>, Option<String>, Option<String>, Option<Vec<u8>>,
    ) = conn
        .query_row(
            "SELECT kind, remote_kind, remote_url, remote_bucket, remote_prefix, \
                    remote_region, remote_user, remote_secret_enc \
             FROM backup_jobs WHERE id = ?1",
            rusqlite::params![plan_id],
            |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?,
                    r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?,
                ))
            },
        )
        .map_err(|_| PanelError::NotFound(format!("备份计划 #{plan_id}")))?;

    if kind != "panel" {
        return Err(PanelError::Validation {
            field: "plan",
            reason: format!("计划 #{plan_id} 是 kind={kind}，不是面板库备份计划（--remote 只用于恢复面板库）"),
        });
    }
    let Some(kind_s) = r_kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(PanelError::Validation {
            field: "remote_kind",
            reason: format!("计划 #{plan_id} 没配远端副本，无处可取"),
        });
    };
    let rk = RemoteKind::parse(kind_s)
        .ok_or_else(|| PanelError::Validation { field: "remote_kind", reason: format!("未知的远端类型：{kind_s}") })?;
    let secret = match (&secret_enc, key) {
        (Some(blob), Some(k)) => Some(String::from_utf8(k.decrypt(blob)?).map_err(|_| {
            PanelError::Internal("远端凭据不是合法 UTF-8".into())
        })?),
        (Some(_), None) => {
            return Err(PanelError::Internal("计划存了远端凭据但读不到主密钥，无法连接远端".into()))
        }
        (None, _) => None,
    };
    let target = RemoteTarget {
        kind: rk,
        url: r_url.unwrap_or_default(),
        bucket: r_bucket,
        prefix: r_prefix.clone(),
        region: r_region,
        user: r_user,
        secret,
    };
    target.validate()?;

    let objects = target.list(r_prefix.as_deref().unwrap_or("")).await?;
    let cands = panel_db_names(&objects);
    if cands.is_empty() {
        return Err(PanelError::NotFound(format!(
            "远端没有面板库产物（共 {} 个对象）",
            objects.len()
        )));
    }
    let name = match wanted {
        Some(w) => {
            if !cands.contains(&w) {
                return Err(PanelError::NotFound(format!(
                    "远端没有名为 {w} 的面板库产物；可选：{}",
                    cands.iter().take(5).copied().collect::<Vec<_>>().join("、")
                )));
            }
            w.to_string()
        }
        None => cands[0].to_string(),
    };

    std::fs::create_dir_all(dest_dir).map_err(|e| PanelError::Io(format!("create dest: {e}")))?;
    let dest = dest_dir.join(&name);
    target.download(&name, &dest).await?;
    Ok(dest)
}

/// 远端连接自检请求。
#[derive(Debug, Deserialize)]
pub struct TestRemoteReq {
    /// 复用某个已存计划的凭据（前端不回显密文，否则只能逼用户重输一遍）。
    #[serde(default)]
    pub plan_id: Option<i64>,
    #[serde(default)]
    pub remote: RemoteReq,
}

/// 远端连接自检：**用备份真正要用的操作**（PUT 探针对象 → DELETE）验证配置与凭据。
///
/// 为什么值得单独一个端点：远端配置写错是最典型的静默失败——本地备份照常成功、
/// 远端一直 401，用户要等到真出事才发现异地根本没有副本。让配置**当场可验证**。
pub async fn test_remote(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<TestRemoteReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::BACKUP_MANAGE)?;
    let (cur, cur_secret) = match req.plan_id {
        Some(id) => {
            let full = fetch_plan_full(&state, id)
                .await?
                .ok_or_else(|| ApiError::not_found("backup plan"))?;
            (Some(full.dto), full.secret_enc)
        }
        None => (None, None),
    };
    // 复用与落库**同一份**装配/校验：测试通过但保存失败（或反之）是最恼人的不一致
    let cols = merge_remote(&state, &req.remote, cur.as_ref(), cur_secret.as_ref())?;
    let Some(kind_s) = cols.kind.clone() else {
        return Err(ApiError::bad_request("remote_kind", "请先选择远端类型（webdav / s3）"));
    };
    let provided = req
        .remote
        .remote_secret
        .as_deref()
        .map(str::trim)
        .filter(|x| !x.is_empty());
    let secret = match provided {
        Some(p) => Some(p.to_string()),
        None => decrypt_secret(&state, cols.secret_enc.as_ref())?,
    };
    let target = RemoteTarget {
        // kind 在上方已校验合法（`RemoteKind::parse(kind_s).is_none()` 会先 reject）；
        // 再 parse 一次失败只可能是「校验后又被改」，用 ok_or 变成 400 而非 panic。
        kind: RemoteKind::parse(&kind_s)
            .ok_or_else(|| ApiError::bad_request("kind", format!("unknown remote kind: {kind_s}")))?,
        url: cols.url.clone().unwrap_or_default(),
        bucket: cols.bucket.clone(),
        prefix: cols.prefix.clone(),
        region: cols.region.clone(),
        user: cols.user.clone(),
        secret,
    };
    let probe_url = target.probe().await.map_err(ApiError::from)?;
    audit(&state, &s, "backup.test_remote", &probe_url, "ok").await;
    Ok(ok(serde_json::json!({ "ok": true, "probe_url": probe_url })))
}

#[cfg(test)]
mod remote_encryption_tests {
    use super::*;

    #[test]
    fn remote_backup_without_encryption_is_rejected() {
        assert!(
            require_encryption_for_remote(Some("s3"), false).is_err(),
            "远端副本未加密必须拒绝：明文整库会落到第三方存储"
        );
        assert!(
            require_encryption_for_remote(Some("webdav"), false).is_err(),
            "WebDAV 副本同理，不能只盯 S3"
        );
        assert!(
            require_encryption_for_remote(Some("s3"), true).is_ok(),
            "远端 + 已加密应放行"
        );
        assert!(
            require_encryption_for_remote(None, false).is_ok(),
            "纯本地备份允许不加密：加密会抬高恢复门槛，本地场景的取舍仍交给用户"
        );
    }

    /// ⭐⭐ 接线守卫：handler 里那两行删掉，**没有任何行为测试会变红**——
    /// 少一层保护，计划照样能建、照样能跑，只是产物变成了明文躺在远端。
    /// 故只能源码级断言；剔注释行是必须的（接线段有解释性注释）。
    /// 定义在 `remote.rs`，两处接线在 `plans.rs` 的 create / patch。
    #[test]
    fn create_and_patch_enforce_remote_encryption() {
        let def = crate::test_support::production_source(include_str!("remote.rs"));
        let wiring = crate::test_support::production_source(include_str!("plans.rs"));
        assert_eq!(
            def.matches("fn require_encryption_for_remote(").count(),
            1,
            "生产段应有 1 处定义；删掉它两处接线会直接编译失败，但定义被改头换面同样要红"
        );
        assert_eq!(
            wiring.matches("require_encryption_for_remote(").count(),
            2,
            "create 与 patch 必须各接一处；少一处就等于放行明文远端备份"
        );
    }
}

#[cfg(test)]
mod remote_cli_tests {
    use super::*;

    /// 远端对象名里挑出面板库产物：要能过滤掉别的产物，也要按新到旧排。
    #[test]
    fn only_panel_db_names_sorted_newest_first() {
        let objs = vec![
            "backups/plan1-1700000001.db".to_string(),
            "backups/plan1-1700000003.tar.gz".to_string(), // 站点产物，不能选
            "backups/plan1-1700000005.db.enc".to_string(), // 加密产物也要认
            "backups/plan2-1700000009.sql".to_string(),    // 别的计划且是 dump
            "backups/plan1-1700000002.db".to_string(),
        ];
        let got = panel_db_names(&objs);
        assert_eq!(got, vec!["plan1-1700000005.db.enc", "plan1-1700000002.db", "plan1-1700000001.db"]);
    }

    #[test]
    fn no_panel_db_objects_means_empty() {
        let objs = vec!["a.tar.gz".to_string(), "b.sql".to_string()];
        assert!(panel_db_names(&objs).is_empty());
    }

    /// 真库 + 真迁移：把计划行读出来做前置校验（不碰网络）。
    // ⚠ tag 必须每条用例不同：同进程内用例并发跑，只靠 pid 会撞同一目录
    // （实测：UNIQUE constraint failed: backup_jobs.id）
    fn db_with_plan(tag: &str, kind: &str, remote_kind: Option<&str>) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("panel-rcli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("panel.db");
        {
            let mut c = rusqlite::Connection::open(&db).unwrap();
            panel_db::migrate::apply(&mut c).unwrap();
            c.execute(
                "INSERT INTO backup_jobs(id, kind, target, keep_count, dest_dir, enabled, remote_kind, remote_url) \
                 VALUES(1, ?1, 'panel', 5, 'plans', 1, ?2, 'http://127.0.0.1:9/x')",
                rusqlite::params![kind, remote_kind],
            )
            .unwrap();
        }
        db
    }

    /// ⚠ 非 panel 计划必须被拒：把别的计划的 `.db` 盖到 panel.db 上，得到的是
    /// 一个"能打开但不是面板库"的库——比打不开更难查。
    #[tokio::test]
    async fn non_panel_plan_is_rejected() {
        let db = db_with_plan("site", "site", None);
        let e = fetch_remote_artifact_cli(&db, 1, None, std::env::temp_dir().as_path(), None)
            .await
            .unwrap_err();
        let m = e.to_string();
        assert!(m.contains("不是面板库备份计划"), "{m}");
    }

    /// 没配远端的计划：诚实报"无处可取"，而不是去连一个空 URL。
    #[tokio::test]
    async fn plan_without_remote_is_rejected() {
        let db = db_with_plan("nor", "panel", None);
        let e = fetch_remote_artifact_cli(&db, 1, None, std::env::temp_dir().as_path(), None)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("没配远端副本"), "{e}");
    }

    #[tokio::test]
    async fn missing_plan_is_not_found() {
        let db = db_with_plan("miss", "panel", Some("webdav"));
        let e = fetch_remote_artifact_cli(&db, 99, None, std::env::temp_dir().as_path(), None)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("备份计划 #99"), "{e}");
    }
}
