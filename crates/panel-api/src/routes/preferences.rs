//! 用户级界面偏好（042）。
//!
//! 与 039 的 `user_quick_commands` 同一口径：按 `user_id` 隔离，**所有**读写只作用
//! 于当前登录用户；不需要 `system.manage`——改的是「自己怎么看」，不是服务器状态，
//! 与身份无关的全局配置才走 `settings`（那是面板级、跟角色走的）。
//!
//! 为什么要有这张表：显示时区原先只存在浏览器 localStorage，换浏览器 / 换设备就
//! 回到默认，同一台机器上换个人登录也会继承上一个人的偏好。
//!
//! `time_mode` 的 NULL ≠ 'local'：NULL 表示「该用户从未表态」，前端据此把本机已有
//! 值回填一次（老用户升级后偏好不被重置）；'local' 表示明确选了跟随浏览器。把两者
//! 混为一谈，升级那一刻所有人的 UTC 偏好都会静默变回本地。
//!
//! 不写审计：这是高频、非安全相关的显示设置，进审计表只会稀释取证信号；
//! 「什么时候改的」由 `updated_at` 回答。

use crate::{
    error::{ok, ApiError, ApiResult},
    extract::PanelJson,
    routes::{Auth, Shared},
};
use axum::{extract::State, Json};
use panel_core::{now_unix, PanelError};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// 绝对时间的显示时区。与前端 `TimeMode` 一一对应——**新增档位必须同时改**
/// `frontend/src/api/types.ts` 的 `TimeMode`、`MainLayout` 的选择器与本文件，
/// 三处漏一处就会出现「能选但存不进去」或「存了但选不到」。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeMode {
    Local,
    Utc,
}

impl TimeMode {
    fn as_str(self) -> &'static str {
        match self {
            TimeMode::Local => "local",
            TimeMode::Utc => "utc",
        }
    }
}

/// PATCH 请求体：字段缺省 = 不改（部分更新）。
/// `deny_unknown_fields` 让拼错的键当场 400，而不是存进库里一个永远没人读的偏好
/// ——「配置项假控制」正是这么来的。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefsPatch {
    #[serde(default)]
    pub time_mode: Option<TimeMode>,
}

/// 读当前用户的偏好。无记录返回 `None`（不是报错）：新用户本来就没表态过。
async fn read_time_mode(state: &Shared, uid: i64) -> Result<Option<String>, ApiError> {
    Ok(state
        .pool
        .with(move |conn| {
            conn.query_row(
                "SELECT time_mode FROM user_preferences WHERE user_id = ?1",
                [uid],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map(|o| o.flatten())
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await?)
}

/// GET /api/v1/user/preferences —— 只返回当前用户的偏好，`time_mode` 可为 null。
pub async fn get_prefs(State(state): State<Shared>, Auth(s): Auth) -> ApiResult<Json<Value>> {
    let time_mode = read_time_mode(&state, s.user_id).await?;
    Ok(ok(json!({ "time_mode": time_mode })))
}

/// PATCH /api/v1/user/preferences —— 部分更新，回写更新后的值（前端可直接采用，
/// 不必再 GET 一次）。
pub async fn patch_prefs(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<PrefsPatch>,
) -> ApiResult<Json<Value>> {
    let uid = s.user_id;
    // 空体（`{}`）＝什么也没改：不写库，否则每次打开菜单都刷一次 updated_at，
    // 「什么时候真的改过」就再也读不出来了。
    let Some(mode) = req.time_mode else {
        let time_mode = read_time_mode(&state, uid).await?;
        return Ok(ok(json!({ "time_mode": time_mode })));
    };
    let val = mode.as_str();
    let now = now_unix();
    state
        .db
        .exec(move |conn| {
            conn.execute(
                "INSERT INTO user_preferences(user_id, time_mode, updated_at) VALUES(?1, ?2, ?3) \
                 ON CONFLICT(user_id) DO UPDATE SET time_mode = excluded.time_mode, \
                 updated_at = excluded.updated_at",
                rusqlite::params![uid, val, now],
            )
            .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: 1 })
        })
        .await?;
    Ok(ok(json!({ "time_mode": val })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    fn mem_db() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        panel_db::migrate::apply(&mut c).unwrap();
        c
    }

    fn mk_user(c: &Connection, uid: i64) {
        c.execute(
            "INSERT INTO users(id, username, pwd_hash, role, allowed_roots, created_at) \
             VALUES(?1, ?2, 'x', 'operator', '[]', 100)",
            rusqlite::params![uid, format!("u{uid}")],
        )
        .unwrap();
    }

    /// 取值的读写原语（handler 内的同一条 SQL），单独可测。
    fn read(c: &Connection, uid: i64) -> Option<String> {
        c.query_row(
            "SELECT time_mode FROM user_preferences WHERE user_id = ?1",
            [uid],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()
        .unwrap()
        .flatten()
    }

    fn write(c: &Connection, uid: i64, mode: &str) {
        c.execute(
            "INSERT INTO user_preferences(user_id, time_mode, updated_at) VALUES(?1, ?2, 100) \
             ON CONFLICT(user_id) DO UPDATE SET time_mode = excluded.time_mode, \
             updated_at = excluded.updated_at",
            rusqlite::params![uid, mode],
        )
        .unwrap();
    }

    /// 新用户没有记录 → None（而不是默认 'local'）：前端据此判断能否回填本机值。
    #[test]
    fn new_user_has_no_row() {
        let c = mem_db();
        mk_user(&c, 1);
        assert_eq!(read(&c, 1), None);
    }

    /// 同一用户重复写走 UPSERT：只留一行，且值被覆盖（不是插入第二条）。
    #[test]
    fn write_is_upsert() {
        let c = mem_db();
        mk_user(&c, 1);
        write(&c, 1, "utc");
        write(&c, 1, "local");
        assert_eq!(read(&c, 1).as_deref(), Some("local"));
        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM user_preferences WHERE user_id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
    }

    /// 用户之间互不影响（隔离靠 user_id，不是靠"只有一行"）。
    #[test]
    fn rows_are_isolated_by_user() {
        let c = mem_db();
        mk_user(&c, 1);
        mk_user(&c, 2);
        write(&c, 1, "utc");
        assert_eq!(read(&c, 1).as_deref(), Some("utc"));
        assert_eq!(read(&c, 2), None);
    }

    /// 库层 CHECK 兜住非法值：应用层枚举已限死，但绕过应用层写库（脚本/后续重构）
    /// 不能塞进一个前端认不出的字符串——那会让 GET 返回一个 UI 无法解释的值。
    #[test]
    fn db_rejects_unknown_mode() {
        let c = mem_db();
        mk_user(&c, 1);
        let err = c.execute(
            "INSERT INTO user_preferences(user_id, time_mode, updated_at) VALUES(1, 'beijing', 100)",
            [],
        );
        assert!(err.is_err(), "CHECK 约束应拦下非法 time_mode");
    }

    /// 请求体的解析口径：缺省 = None（不改）；显式 null = None（不改）；
    /// 未知字段 → 反序列化失败（400），不静默丢弃。
    #[test]
    fn patch_body_semantics() {
        let empty: PrefsPatch = serde_json::from_str("{}").unwrap();
        assert_eq!(empty.time_mode, None);
        let null: PrefsPatch = serde_json::from_str(r#"{ "time_mode": null }"#).unwrap();
        assert_eq!(null.time_mode, None);
        let utc: PrefsPatch = serde_json::from_str(r#"{ "time_mode": "utc" }"#).unwrap();
        assert_eq!(utc.time_mode, Some(TimeMode::Utc));
        // 非法取值与拼错键都必须失败，而不是落成默认值
        assert!(serde_json::from_str::<PrefsPatch>(r#"{ "time_mode": "beijing" }"#).is_err());
        assert!(serde_json::from_str::<PrefsPatch>(r#"{ "time_zone": "utc" }"#).is_err());
    }

    /// 序列化口径与前端类型对齐：前端只认 'local' / 'utc' 两个字符串。
    #[test]
    fn serializes_to_frontend_contract() {
        assert_eq!(serde_json::to_string(&TimeMode::Local).unwrap(), "\"local\"");
        assert_eq!(serde_json::to_string(&TimeMode::Utc).unwrap(), "\"utc\"");
    }
}
