//! WAF 策略模板（026）。
//!
//! 站点 WAF + 访问控制本是 `sites` 表列（waf_enabled / waf_profile / waf_rate /
//! waf_burst / ip_allow / ip_deny）。模板把「一套 WAF + 访问控制预设」存成可复用
//! 单元：套用到某站即把该站的这些列设成模板值。
//!
//! **套用动作不在本模块**：由前端读取模板（GET 返回档位 / 限速 / 连接数 / 路径限速 /
//! 空闲超时 / 方法白名单 / ip_allow / ip_deny）后，经既有 `POST /api/v1/sites/apply`
//! 逐站下发——刻意不在后端重复站点的部署管线（渲染→validate→deploy→指纹同步），
//! 那套逻辑单一事实源在 sites 模块，此处再写一遍必漂移，且 N 站 render/reload 的
//! 失败语义更复杂。
//!
//! 模板覆盖 WAF 页每行的全部配置项（051）：档位、CC 限速、并发连接数、按路径限速、
//! 空闲连接超时、方法白名单、IP 名单。唯一**不**进模板的是观察模式——它是站点当下的
//! 调试意图（先看日志再决定拦不拦），跟着模板传播会把一次调试状态复制到所有站点。
//!
//! 校验**完全复用** `sites::{build_waf, parse_ip_list}`：档位白名单 / rate≤1000 /
//! burst≤10000 / burst 仅在限速时有效 / 连接数与空闲超时上限 / 路径规则注入白名单 /
//! 方法名白名单 / IP 仅 IPv4·CIDR——与站点 apply 同源，避免两处约束漂移
//! （这也是把这些函数放宽到 `pub(crate)` 的原因）。
//!
//! 权限：读需 `site.view`，写需 `site.manage`（与站点 WAF 配置同权，不新增权限点）。

use crate::{
    auth::perm,
    error::{ok, ApiError, ApiResult},
    routes::{audit, Auth, Shared},
    routes::sites::{build_waf, parse_ip_list, UriRateRuleReq, WafReq},
};
use axum::{
    extract::{Path as AxPath, State},
    Json,
};
use panel_core::PanelError;
use panel_os::WafProfile;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use crate::extract::PanelJson;

/// 模板名长度上限（与便签 500 不同：模板名是下拉/列表里的短标识）
const NAME_MAX: usize = 64;
/// 模板数量上限：防误操作把下拉塞满
const MAX_TEMPLATES: usize = 50;

/// 列表 / 详情 SQL（列固定，禁 format! 拼 SQL——分层门禁）
const SQL_LIST: &str = "SELECT id, name, waf_profile, rate_per_sec, burst, conn_max, ip_allow, ip_deny, \
     waf_uri_rate_rules, waf_conn_idle_timeout, waf_method_allow, created_at, updated_at \
     FROM waf_templates ORDER BY id ASC";
const SQL_ONE: &str = "SELECT id, name, waf_profile, rate_per_sec, burst, conn_max, ip_allow, ip_deny, \
     waf_uri_rate_rules, waf_conn_idle_timeout, waf_method_allow, created_at, updated_at \
     FROM waf_templates WHERE id = ?1";

/// 模板 DTO。ip_allow / ip_deny 以数组返回（落库是逗号拼接，与 Site 类型一致）；
/// 路径限速与方法白名单同样从 JSON 列还原成数组，与站点 apply 的入参形状一致。
#[derive(Debug, Serialize)]
pub struct TplDto {
    pub id: i64,
    pub name: String,
    pub waf_profile: String,
    pub rate_per_sec: i64,
    pub burst: i64,
    pub conn_max: i64,
    pub ip_allow: Vec<String>,
    pub ip_deny: Vec<String>,
    /// 按 URI 路径的细粒度限速规则；空数组 = 未配置
    pub uri_rate_rules: Vec<panel_os::UriRateRule>,
    /// 空闲连接超时秒数；0 = 不覆盖（沿用 nginx 默认 75s）
    pub conn_idle_timeout: i64,
    /// 方法白名单；空数组 = 按档位默认（严格档 7 方法 / 基础档不限制）
    pub method_allow: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

fn split_ips(s: &str) -> Vec<String> {
    s.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

fn row_dto(r: &rusqlite::Row<'_>) -> rusqlite::Result<TplDto> {
    let allow: String = r.get(6)?;
    let deny: String = r.get(7)?;
    let uri_rules: Option<String> = r.get(8)?;
    let method_allow: Option<String> = r.get(10)?;
    Ok(TplDto {
        id: r.get(0)?,
        name: r.get(1)?,
        waf_profile: r.get(2)?,
        rate_per_sec: r.get(3)?,
        burst: r.get(4)?,
        conn_max: r.get(5)?,
        ip_allow: split_ips(&allow),
        ip_deny: split_ips(&deny),
        // 解析失败按未配置处理：与站点模型同口径（坏 JSON 不该让整张列表 500）
        uri_rate_rules: uri_rules
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default(),
        conn_idle_timeout: r.get(9)?,
        method_allow: method_allow
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default(),
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
    })
}

/// 写请求体（新建 / 更新共用）。字段多为可选：缺省走站点 apply 同款默认
/// （profile=basic、rate/burst=0=不限速、ip 空=不设）。
#[derive(Debug, Deserialize)]
pub struct TplReq {
    pub name: String,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub rate_per_sec: Option<u32>,
    #[serde(default)]
    pub burst: Option<u32>,
    #[serde(default)]
    pub conn_max: Option<u32>,
    /// 按 URI 路径的细粒度限速规则：与站点 apply 同形状、同校验
    #[serde(default)]
    pub uri_rate_rules: Option<Vec<UriRateRuleReq>>,
    /// 空闲连接超时秒数：0 / 缺省 = 不覆盖
    #[serde(default)]
    pub conn_idle_timeout: Option<u32>,
    /// 方法白名单：缺省 / 空数组 = 按档位默认
    #[serde(default)]
    pub method_allow: Option<Vec<String>>,
    #[serde(default)]
    pub ip_allow: Option<String>,
    #[serde(default)]
    pub ip_deny: Option<String>,
}

/// 归一化后的落库值。
struct Norm {
    name: String,
    profile: String,
    rate: i64,
    burst: i64,
    conn_max: i64,
    uri_rate_rules: String,
    conn_idle_timeout: i64,
    method_allow: String,
    ip_allow: String,
    ip_deny: String,
}

/// 校验 + 归一。WAF 段复用 `build_waf`（enabled 恒 true：模板即"一套生效的 WAF 预设"），
/// IP 段复用 `parse_ip_list`。任一不符即 400，与站点 apply 的拒绝口径一致。
fn normalize(req: &TplReq) -> Result<Norm, ApiError> {
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("name", "模板名不能为空"));
    }
    if name.chars().count() > NAME_MAX {
        return Err(ApiError::bad_request("name", format!("模板名最多 {NAME_MAX} 字")));
    }
    let spec = build_waf(
        Some(&WafReq {
            enabled: true,
            profile: req.profile.clone(),
            rate_per_sec: req.rate_per_sec,
            burst: req.burst,
            conn_max: req.conn_max,
            // 观察模式是**站点当下**的运行意图（先看日志再决定拦不拦），跟着模板
            // 走会把某次的调试状态复制到之后所有套用该模板的站点，故此处恒 false。
            observe: Some(false),
            // 路径限速 / 空闲超时 / 方法白名单随模板传播（051）：它们和档位、
            // 限速一样是"这套预设长什么样"的一部分，套用时必须整份落下去。
            uri_rate_rules: req.uri_rate_rules.clone(),
            conn_idle_timeout: req.conn_idle_timeout,
            method_allow: req.method_allow.clone(),
        }),
        None,
    )?
    .ok_or_else(|| ApiError::bad_request("waf", "WAF 配置无效"))?;
    let profile = match spec.profile {
        WafProfile::Basic => "basic",
        WafProfile::Strict => "strict",
    }
    .to_string();
    let allow = parse_ip_list(req.ip_allow.as_deref().unwrap_or(""))?.join(",");
    let deny = parse_ip_list(req.ip_deny.as_deref().unwrap_or(""))?.join(",");
    Ok(Norm {
        name,
        profile,
        rate: spec.rate_per_sec.unwrap_or(0) as i64,
        burst: spec.burst as i64,
        conn_max: spec.conn_max.unwrap_or(0) as i64,
        // Vec<UriRateRule> / Vec<String> 的序列化不会失败；兜底空数组保证列可读。
        uri_rate_rules: serde_json::to_string(&spec.uri_rate_rules).unwrap_or_else(|_| "[]".into()),
        conn_idle_timeout: spec.conn_idle_timeout.unwrap_or(0) as i64,
        method_allow: serde_json::to_string(&spec.method_allow).unwrap_or_else(|_| "[]".into()),
        ip_allow: allow,
        ip_deny: deny,
    })
}

/// 模板列表（读需 `site.view`）。
pub async fn list(State(state): State<Shared>, Auth(s): Auth) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SITE_VIEW)?;
    let items: Vec<TplDto> = state
        .pool
        .with(|conn| {
            let mut stmt = conn.prepare(SQL_LIST).map_err(|e| PanelError::Database(e.to_string()))?;
            let rows = stmt
                .query_map([], row_dto)
                .map_err(|e| PanelError::Database(e.to_string()))?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(rows)
        })
        .await?;
    Ok(ok(items))
}

/// 模板详情（读需 `site.view`；id 不存在 → 404）。
pub async fn get(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SITE_VIEW)?;
    let dto = fetch_one(&state, id)
        .await?
        .ok_or_else(|| ApiError::not_found("模板不存在"))?;
    Ok(ok(dto))
}

/// 新建模板（写需 `site.manage`；重名 → 409；超量 → 400）。
/// 不返回 id（db.exec 只回 WriteAck）：前端保存后 reload 列表取全量，与便签一致。
pub async fn create(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<TplReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SITE_MANAGE)?;
    let n = normalize(&req)?;
    if name_taken(&state, &n.name, None).await? {
        return Err(ApiError::conflict("模板名已存在"));
    }
    let count: i64 = state
        .pool
        .with(|conn| {
            conn.query_row("SELECT COUNT(*) FROM waf_templates", [], |r| r.get(0))
                .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await?;
    if count as usize >= MAX_TEMPLATES {
        return Err(ApiError::bad_request(
            "name",
            format!("模板最多 {MAX_TEMPLATES} 个，请先删除再添加"),
        ));
    }
    let now = now_unix();
    let Norm {
        name, profile, rate, burst, conn_max, uri_rate_rules, conn_idle_timeout, method_allow, ip_allow, ip_deny,
    } = n;
    let audit_name = name.clone();
    state
        .db
        .exec(move |conn| {
            conn.execute(
                "INSERT INTO waf_templates(name, waf_profile, rate_per_sec, burst, conn_max, ip_allow, ip_deny, \
                 waf_uri_rate_rules, waf_conn_idle_timeout, waf_method_allow, created_at, updated_at) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
                rusqlite::params![
                    name, profile, rate, burst, conn_max, ip_allow, ip_deny,
                    uri_rate_rules, conn_idle_timeout, method_allow, now
                ],
            )
            .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: 1 })
        })
        .await?;
    audit(&state, &s, "waf_template.create", &audit_name, "ok").await;
    Ok(ok(serde_json::json!({ "ok": true })))
}

/// 更新模板（写需 `site.manage`；可改名；id 不存在 → 404；重名 → 409）。
pub async fn update(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
    PanelJson(req): PanelJson<TplReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SITE_MANAGE)?;
    let n = normalize(&req)?;
    ensure_exists(&state, id).await?;
    if name_taken(&state, &n.name, Some(id)).await? {
        return Err(ApiError::conflict("模板名已存在"));
    }
    let now = now_unix();
    state
        .db
        .exec(move |conn| {
            conn.execute(
                "UPDATE waf_templates SET name = ?1, waf_profile = ?2, rate_per_sec = ?3, burst = ?4, \
                 conn_max = ?5, ip_allow = ?6, ip_deny = ?7, waf_uri_rate_rules = ?8, \
                 waf_conn_idle_timeout = ?9, waf_method_allow = ?10, updated_at = ?11 WHERE id = ?12",
                rusqlite::params![
                    n.name, n.profile, n.rate, n.burst, n.conn_max, n.ip_allow, n.ip_deny,
                    n.uri_rate_rules, n.conn_idle_timeout, n.method_allow, now, id
                ],
            )
            .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: 1 })
        })
        .await?;
    audit(&state, &s, "waf_template.update", &id.to_string(), "ok").await;
    Ok(ok(serde_json::json!({ "ok": true })))
}

/// 删除模板（写需 `site.manage`；id 不存在 → 404）。
pub async fn delete(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SITE_MANAGE)?;
    ensure_exists(&state, id).await?;
    state
        .db
        .exec(move |conn| {
            conn.execute("DELETE FROM waf_templates WHERE id = ?1", rusqlite::params![id])
                .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: 1 })
        })
        .await?;
    audit(&state, &s, "waf_template.delete", &id.to_string(), "ok").await;
    Ok(ok(serde_json::json!({ "ok": true })))
}

/// 先读后判：name 是否已被占用（exclude 用于更新时排除自身）。
/// 唯一冲突**不能**依赖 UNIQUE 兜底——db.exec 会把闭包错误一律包成 500，
/// 故这里先读后判，命中即 409（与 sites/crud.rs 同纪律）。
async fn name_taken(state: &Shared, name: &str, exclude_id: Option<i64>) -> Result<bool, ApiError> {
    let name = name.to_string();
    state
        .pool
        .with(move |conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM waf_templates WHERE name = ?1 AND (?2 IS NULL OR id != ?2))",
                rusqlite::params![name, exclude_id],
                |r| r.get(0),
            )
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await
        .map_err(Into::into)
}

async fn fetch_one(state: &Shared, id: i64) -> Result<Option<TplDto>, ApiError> {
    state
        .pool
        .with(move |conn| {
            conn.query_row(SQL_ONE, rusqlite::params![id], row_dto)
                .optional()
                .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await
        .map_err(Into::into)
}

/// 先读后写：id 不存在 → 404（「缺失即 404、非法即 400」）。
async fn ensure_exists(state: &Shared, id: i64) -> Result<(), ApiError> {
    let found: bool = state
        .pool
        .with(move |conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM waf_templates WHERE id = ?1)",
                rusqlite::params![id],
                |r| r.get(0),
            )
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await?;
    if !found {
        return Err(ApiError::not_found("模板不存在"));
    }
    Ok(())
}

use panel_core::now_unix;

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    fn mem_db() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        panel_db::migrate::apply(&mut c).unwrap();
        c
    }

    /// 026 迁移后的表形状：列齐全、可读写
    #[test]
    fn schema_after_migration_026() {
        let c = mem_db();
        // 空库无行（QueryReturnedNoRows）而非结构错
        let e = c
            .query_row(SQL_ONE, [1], |_| Ok(()))
            .unwrap_err();
        assert!(matches!(e, rusqlite::Error::QueryReturnedNoRows), "空库应无行而非结构错: {e:?}");
    }

    /// CRUD 往返 + updated_at 刷新 + 只动目标行
    #[test]
    fn create_update_delete_roundtrip() {
        let c = mem_db();
        c.execute(
            "INSERT INTO waf_templates(name, waf_profile, rate_per_sec, burst, conn_max, ip_allow, ip_deny, created_at, updated_at) \
             VALUES('基线', 'basic', 0, 0, 0, '', '', 100, 100)",
            [],
        )
        .unwrap();
        let id1 = c.last_insert_rowid();
        c.execute(
            "INSERT INTO waf_templates(name, waf_profile, rate_per_sec, burst, conn_max, ip_allow, ip_deny, created_at, updated_at) \
             VALUES('严格', 'strict', 50, 100, 20, '10.0.0.0/24', '', 100, 100)",
            [],
        )
        .unwrap();
        let id2 = c.last_insert_rowid();

        // 读回 id2：档位/限速/IP 正确落库
        let dto = c.query_row(SQL_ONE, [id2], row_dto).unwrap();
        assert_eq!(dto.name, "严格");
        assert_eq!(dto.waf_profile, "strict");
        assert_eq!((dto.rate_per_sec, dto.burst), (50, 100));
        assert_eq!(dto.conn_max, 20, "并发连接数上限必须随模板一起落库（否则套用会静默清零）");
        assert_eq!(dto.ip_allow, vec!["10.0.0.0/24".to_string()]);

        // update 只动目标行且刷新 updated_at
        c.execute(
            "UPDATE waf_templates SET name='严格改', updated_at=200 WHERE id=?1",
            [id1],
        )
        .unwrap();
        let u2: i64 = c.query_row("SELECT updated_at FROM waf_templates WHERE id=?1", [id2], |r| r.get(0)).unwrap();
        assert_eq!(u2, 100, "update 不得波及邻行");
        let n1: String = c.query_row("SELECT name FROM waf_templates WHERE id=?1", [id1], |r| r.get(0)).unwrap();
        assert_eq!(n1, "严格改");

        // delete 只删目标行
        c.execute("DELETE FROM waf_templates WHERE id=?1", [id1]).unwrap();
        let left: i64 = c.query_row("SELECT COUNT(*) FROM waf_templates", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 1);
    }

    fn req(name: &str) -> TplReq {
        TplReq {
            name: name.to_string(),
            profile: None,
            rate_per_sec: None,
            burst: None,
            conn_max: None,
            uri_rate_rules: None,
            conn_idle_timeout: None,
            method_allow: None,
            ip_allow: None,
            ip_deny: None,
        }
    }

    /// 归一：默认 basic、rate 0=不限速；复用 build_waf 的约束
    #[test]
    fn normalize_defaults_and_constraints() {
        // 全缺省 → basic / 0 / 0
        let n = normalize(&req("默认")).unwrap();
        assert_eq!((n.profile.as_str(), n.rate, n.burst), ("basic", 0, 0));

        // 限速时 burst 缺省 → rate×2（build_waf 语义）
        let n = normalize(&TplReq { rate_per_sec: Some(50), ..req("限速") }).unwrap();
        assert_eq!((n.rate, n.burst), (50, 100));

        // 边界值本身必须放过
        let n = normalize(&TplReq { profile: Some("strict".into()), rate_per_sec: Some(1000), burst: Some(10000), ..req("边界") }).unwrap();
        assert_eq!((n.profile.as_str(), n.rate, n.burst), ("strict", 1000, 10000));
    }

    /// 051：路径限速 / 空闲超时 / 方法白名单随模板落库（与站点 apply 同归一）
    #[test]
    fn normalize_carries_full_detail() {
        let n = normalize(&TplReq {
            rate_per_sec: Some(50),
            uri_rate_rules: Some(vec![
                UriRateRuleReq { prefix: "/api/".into(), rate_per_sec: 5, burst: 10 },
                UriRateRuleReq { prefix: "/download".into(), rate_per_sec: 3, burst: 0 },
            ]),
            conn_idle_timeout: Some(30),
            // 小写 + 重复：方法名按 050 口径归一（大写、去重、固定顺序）
            method_allow: Some(vec!["post".into(), "GET".into(), "GET".into()]),
            ..req("细则")
        })
        .unwrap();
        assert_eq!(
            n.uri_rate_rules,
            r#"[{"prefix":"/api","rate_per_sec":5,"burst":10},{"prefix":"/download","rate_per_sec":3,"burst":0}]"#,
            "路径规则复用 validate_uri_rate_rules：尾斜杠归一 + 按 prefix 排序"
        );
        assert_eq!(n.conn_idle_timeout, 30);
        assert_eq!(n.method_allow, r#"["GET","POST"]"#);
    }

    /// 051 负向：非法路径 / 重复前缀 / 越界空闲超时 / 非法方法名一律拒绝
    #[test]
    fn normalize_rejects_invalid_detail() {
        let bad_uri = |r: Vec<UriRateRuleReq>| TplReq { uri_rate_rules: Some(r), ..req("u") };
        assert!(normalize(&bad_uri(vec![UriRateRuleReq { prefix: "api".into(), rate_per_sec: 1, burst: 0 }])).is_err(), "路径须以 / 开头");
        assert!(normalize(&bad_uri(vec![
            UriRateRuleReq { prefix: "/api".into(), rate_per_sec: 1, burst: 0 },
            UriRateRuleReq { prefix: "/api/".into(), rate_per_sec: 2, burst: 0 },
        ])).is_err(), "同前缀重复应拒");
        assert!(normalize(&TplReq { conn_idle_timeout: Some(301), ..req("t") }).is_err(), "空闲超时越界应拒");
        assert!(normalize(&TplReq { method_allow: Some(vec!["TRACE".into()]), ..req("m") }).is_err(), "未知方法应拒");
    }

    /// 051：新列落库后能读回（套用模板会把这些值整份下发，读不回＝静默丢配置）
    #[test]
    fn full_detail_roundtrip() {
        let c = mem_db();
        c.execute(
            "INSERT INTO waf_templates(name, waf_profile, rate_per_sec, burst, conn_max, ip_allow, ip_deny, \
             waf_uri_rate_rules, waf_conn_idle_timeout, waf_method_allow, created_at, updated_at) \
             VALUES('细则', 'strict', 50, 100, 20, '', '', \
             '[{\"prefix\":\"/api\",\"rate_per_sec\":5,\"burst\":10}]', 30, '[\"GET\",\"POST\"]', 100, 100)",
            [],
        )
        .unwrap();
        let id = c.last_insert_rowid();
        let dto = c.query_row(SQL_ONE, [id], row_dto).unwrap();
        assert_eq!(dto.uri_rate_rules, vec![panel_os::UriRateRule {
            prefix: "/api".into(), rate_per_sec: 5, burst: 10,
        }]);
        assert_eq!(dto.conn_idle_timeout, 30);
        assert_eq!(dto.method_allow, vec!["GET".to_string(), "POST".to_string()]);

        // 旧行（051 前插入）三列都是默认：JSON 列为 NULL → 空数组，超时为 0
        c.execute(
            "INSERT INTO waf_templates(name, waf_profile, rate_per_sec, burst, conn_max, ip_allow, ip_deny, created_at, updated_at) \
             VALUES('旧行', 'basic', 0, 0, 0, '', '', 100, 100)",
            [],
        )
        .unwrap();
        let old = c.query_row(SQL_ONE, [c.last_insert_rowid()], row_dto).unwrap();
        assert!(old.uri_rate_rules.is_empty());
        assert!(old.method_allow.is_empty());
        assert_eq!(old.conn_idle_timeout, 0);
    }

    /// 归一负向：空名/超长名/坏档位/越界/burst 无 rate/坏 IP 全部拒绝
    #[test]
    fn normalize_rejects_invalid() {
        assert!(normalize(&req("   ")).is_err(), "空名应拒");
        assert!(normalize(&req(&"x".repeat(NAME_MAX + 1))).is_err(), "超长名应拒");
        assert!(normalize(&TplReq { profile: Some("paranoid".into()), ..req("p") }).is_err(), "未知档位应拒");
        assert!(normalize(&TplReq { rate_per_sec: Some(1001), ..req("r") }).is_err(), "rate 越界应拒");
        assert!(normalize(&TplReq { burst: Some(10001), ..req("b") }).is_err(), "burst 越界应拒");
        assert!(normalize(&TplReq { burst: Some(5), ..req("bnr") }).is_err(), "不限速却带 burst 应拒");
        assert!(normalize(&TplReq { ip_allow: Some("10.0.0.300".into()), ..req("ip") }).is_err(), "坏 IP 应拒");
        assert!(normalize(&TplReq { ip_allow: Some("2001:db8::1".into()), ..req("ip6") }).is_err(), "IPv6 应拒");
        // 合法 CIDR + 多值放行
        let n = normalize(&TplReq { ip_allow: Some("192.168.1.10, 10.0.0.0/24".into()), ..req("ok") }).unwrap();
        assert_eq!(n.ip_allow, "192.168.1.10,10.0.0.0/24");
    }
}
