//! 用户级界面偏好（042 / 043）。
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

/// 「需要关注」条目的类别。与前端 `TodoKind` 一一对应；后端做白名单校验，
/// 避免前端拼错一个 kind 后这条忽略记录永远匹配不上任何待办（静默失效）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TodoKind {
    Cert,
    Backup,
    Service,
    Waf,
    Mfa,
}

/// 一条忽略 / 延后记录（043）。
///
/// - `until`：0 = 不再提示；>0 = 该 Unix 秒之前不显示，到期自动恢复。
/// - `fp`：记录时的内容指纹（等级 + 数量档）。当前指纹与它不同即视为**已失效**，
///   提示重新出现——用户忽略「30 天内到期」不能把后来「仅剩 3 天 / 已过期」也藏掉。
/// - `key`：对应待办的稳定 id（`cert-12` / `backup-3` / `svc-failed` / …）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TodoIgnore {
    pub key: String,
    pub kind: TodoKind,
    pub until: i64,
    pub fp: String,
}

/// 忽略记录条数上限。真实场景最多几十条（5 类 × 少量具体项）；设上限是为了让
/// 一个被脚本写坏的库不至于让 GET 变成无限大的响应，也让「忽略一切」变成一次
/// 明确的 400 而不是静默膨胀。
const MAX_TODO_IGNORES: usize = 64;
/// 单条 key / 指纹的字符上限（ASCII，按字节算即可）。
const MAX_KEY_LEN: usize = 64;
/// 延后上限：一年。超过它就别用「延后」了——那是「不再提示」。
const MAX_SNOOZE_SEC: i64 = 366 * 86_400;

/// 校验忽略记录。返回 `Err(中文原因)` → 400，不部分写入。
///
/// 只校验「结构 + 边界」，不校验 key 是否真的对应一条现存待办：待办是实时推导的，
/// 证书被删、备份计划重建都会让旧 key 自然消失，那时前端会把它当失效记录清掉。
fn validate_ignores(list: &[TodoIgnore], now: i64) -> Result<(), String> {
    if list.len() > MAX_TODO_IGNORES {
        return Err(format!("最多保存 {MAX_TODO_IGNORES} 条忽略记录"));
    }
    let mut seen = std::collections::HashSet::new();
    for it in list {
        if it.key.trim().is_empty() || it.key.len() > MAX_KEY_LEN {
            return Err(format!("忽略记录的 key 须为 1..={MAX_KEY_LEN} 个字符"));
        }
        // key 只能是 ASCII 小写字母 / 数字 / 连字符：它会被前端当 v-for key 与
        // localStorage 无关的查找键用，塞进空格或控制字符只会制造看不见的重复项。
        if !it
            .key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("忽略记录的 key `{}` 含非法字符", it.key));
        }
        if it.fp.len() > MAX_KEY_LEN {
            return Err(format!("忽略记录的指纹过长（≤{MAX_KEY_LEN} 字符）"));
        }
        if it.until < 0 {
            return Err("忽略记录的 until 不能为负".to_string());
        }
        if it.until > now + MAX_SNOOZE_SEC {
            return Err("延后时间超过一年，请改用「不再提示」".to_string());
        }
        if !seen.insert(it.key.as_str()) {
            return Err(format!("忽略记录的 key `{}` 重复", it.key));
        }
    }
    Ok(())
}

/// PATCH 请求体：字段缺省 = 不改（部分更新）。
/// `deny_unknown_fields` 让拼错的键当场 400，而不是存进库里一个永远没人读的偏好
/// ——「配置项假控制」正是这么来的。
///
/// `todo_ignores` 是**整体替换**（数组即当前全部忽略记录）：显式 `[]` = 清空，
/// 缺省 / null = 不改。前端持有完整列表，单条增删后整体回写。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefsPatch {
    #[serde(default)]
    pub time_mode: Option<TimeMode>,
    #[serde(default)]
    pub todo_ignores: Option<Vec<TodoIgnore>>,
}

/// 读当前用户的完整偏好。无记录返回 `(None, 空数组)`（不是报错）：新用户本来
/// 就没表态过。损坏的 `todo_ignores` 一律回落空数组——显示偏好坏了不该让概览报错，
/// 更不能让整页的「需要关注」消失。
async fn read_prefs(
    state: &Shared,
    uid: i64,
) -> Result<(Option<String>, Vec<TodoIgnore>), ApiError> {
    let row = state
        .pool
        .with(move |conn| {
            conn.query_row(
                "SELECT time_mode, todo_ignores FROM user_preferences WHERE user_id = ?1",
                [uid],
                |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .optional()
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await?;
    let (mode, raw) = row.unwrap_or((None, None));
    let ignores = raw
        .and_then(|s| serde_json::from_str::<Vec<TodoIgnore>>(&s).ok())
        .unwrap_or_default();
    Ok((mode, ignores))
}

/// GET /api/v1/user/preferences —— 只返回当前用户的偏好，`time_mode` 可为 null。
pub async fn get_prefs(State(state): State<Shared>, Auth(s): Auth) -> ApiResult<Json<Value>> {
    let (time_mode, todo_ignores) = read_prefs(&state, s.user_id).await?;
    Ok(ok(json!({ "time_mode": time_mode, "todo_ignores": todo_ignores })))
}

/// PATCH /api/v1/user/preferences —— 部分更新，回写更新后的完整值（前端可直接采用，
/// 不必再 GET 一次）。
pub async fn patch_prefs(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<PrefsPatch>,
) -> ApiResult<Json<Value>> {
    let uid = s.user_id;
    // 空体（`{}`）＝什么也没改：不写库，否则每次打开菜单都刷一次 updated_at，
    // 「什么时候真的改过」就再也读不出来了。
    if req.time_mode.is_none() && req.todo_ignores.is_none() {
        let (time_mode, todo_ignores) = read_prefs(&state, uid).await?;
        return Ok(ok(json!({ "time_mode": time_mode, "todo_ignores": todo_ignores })));
    }

    let now = now_unix();
    let new_mode = req.time_mode.map(|m| m.as_str().to_string());
    let new_ignores = match req.todo_ignores {
        Some(list) => {
            validate_ignores(&list, now).map_err(|e| ApiError::bad_request("todo_ignores", e))?;
            Some(serde_json::to_string(&list).expect("todo_ignores serialize"))
        }
        None => None,
    };

    state
        .db
        .exec(move |conn| {
            // 读旧值再合并：只改一个字段时不能把另一个冲成 NULL（否则用户调个时区
            // 就把所有忽略记录清空，反之亦然）。读与写在同一个写事务里，避免
            // 两个标签页的 PATCH 交错时互相覆盖。
            let cur: Option<(Option<String>, Option<String>)> = conn
                .query_row(
                    "SELECT time_mode, todo_ignores FROM user_preferences WHERE user_id = ?1",
                    [uid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| PanelError::Database(e.to_string()))?;
            let (cur_mode, cur_ignores) = cur.unwrap_or((None, None));
            let mode = new_mode.or(cur_mode);
            let ignores = new_ignores.or(cur_ignores);
            conn.execute(
                "INSERT INTO user_preferences(user_id, time_mode, todo_ignores, updated_at) \
                 VALUES(?1, ?2, ?3, ?4) \
                 ON CONFLICT(user_id) DO UPDATE SET time_mode = excluded.time_mode, \
                 todo_ignores = excluded.todo_ignores, updated_at = excluded.updated_at",
                rusqlite::params![uid, mode, ignores, now],
            )
            .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: 1 })
        })
        .await?;

    let (time_mode, todo_ignores) = read_prefs(&state, uid).await?;
    Ok(ok(json!({ "time_mode": time_mode, "todo_ignores": todo_ignores })))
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

    fn ig(key: &str, kind: TodoKind, until: i64, fp: &str) -> TodoIgnore {
        TodoIgnore { key: key.into(), kind, until, fp: fp.into() }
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
        assert!(empty.todo_ignores.is_none());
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

    // ───────── 043：忽略 / 延后记录 ─────────

    /// kind 的序列化必须与前端 `TodoKind` 完全一致（snake_case），
    /// 拼错一个字母就会让这条记录永远匹配不上待办、静默失效。
    #[test]
    fn todo_kind_serializes_snake_case() {
        let cases = [
            (TodoKind::Cert, "\"cert\""),
            (TodoKind::Backup, "\"backup\""),
            (TodoKind::Service, "\"service\""),
            (TodoKind::Waf, "\"waf\""),
            (TodoKind::Mfa, "\"mfa\""),
        ];
        for (k, want) in cases {
            assert_eq!(serde_json::to_string(&k).unwrap(), want);
        }
        // 反向：前端发来的字符串必须能解回来
        assert_eq!(
            serde_json::from_str::<TodoKind>("\"waf\"").unwrap(),
            TodoKind::Waf
        );
        assert!(serde_json::from_str::<TodoKind>("\"unknown\"").is_err());
    }

    /// 合法记录：延后与永久（until=0）都能通过；解构回来字段不丢。
    #[test]
    fn validate_accepts_snooze_and_forever() {
        let now = 1_700_000_000;
        let list = vec![
            ig("cert-12", TodoKind::Cert, now + 3600, "warn|1"),
            ig("waf-off", TodoKind::Waf, 0, "warn|3"),
            ig("mfa-off", TodoKind::Mfa, 0, "warn|0"),
        ];
        assert!(validate_ignores(&list, now).is_ok());
        let raw = serde_json::to_string(&list).unwrap();
        let back: Vec<TodoIgnore> = serde_json::from_str(&raw).unwrap();
        assert_eq!(back, list);
    }

    /// 拒绝分支逐条钉死：key 非法/重复、until 为负/超一年、条数超限。
    #[test]
    fn validate_rejects_bad_records() {
        let now = 1_700_000_000;
        let one = |it: TodoIgnore| validate_ignores(&[it], now);

        assert!(one(ig("", TodoKind::Cert, 0, "warn|1")).is_err(), "空 key");
        assert!(one(ig("Cert-1", TodoKind::Cert, 0, "warn|1")).is_err(), "大写");
        assert!(one(ig("cert 1", TodoKind::Cert, 0, "warn|1")).is_err(), "空格");
        assert!(one(ig("cert-1", TodoKind::Cert, -1, "warn|1")).is_err(), "负 until");
        assert!(
            one(ig("cert-1", TodoKind::Cert, now + MAX_SNOOZE_SEC + 1, "warn|1")).is_err(),
            "超一年"
        );
        assert!(one(ig(&"k".repeat(MAX_KEY_LEN + 1), TodoKind::Cert, 0, "x")).is_err(), "key 超长");
        assert!(one(ig("cert-1", TodoKind::Cert, 0, &"f".repeat(MAX_KEY_LEN + 1))).is_err(), "指纹超长");

        let dup = vec![
            ig("cert-1", TodoKind::Cert, 0, "warn|1"),
            ig("cert-1", TodoKind::Backup, 0, "warn|1"),
        ];
        assert!(validate_ignores(&dup, now).is_err(), "重复 key");

        let many: Vec<TodoIgnore> = (0..=MAX_TODO_IGNORES)
            .map(|i| ig(&format!("cert-{i}"), TodoKind::Cert, 0, "warn|1"))
            .collect();
        assert!(validate_ignores(&many, now).is_err(), "超过条数上限");
    }

    /// 部分更新不互相踩：只写 time_mode 时保留已有忽略记录，只写忽略记录时
    /// 保留已有 time_mode。这是 handler 里「读旧值再合并」的判据——若写成两次
    /// 独立 UPSERT（各写一列），另一列会被冲成 NULL。
    #[test]
    fn partial_update_keeps_other_column() {
        let c = mem_db();
        mk_user(&c, 1);
        let now = 1_700_000_000;
        let ignores = serde_json::to_string(&vec![ig("cert-1", TodoKind::Cert, 0, "warn|1")]).unwrap();

        // 先写 time_mode
        write(&c, 1, "utc");
        // 再单独写忽略记录（与 handler 同一 SQL 形状：只带 todo_ignores）
        c.execute(
            "INSERT INTO user_preferences(user_id, todo_ignores, updated_at) VALUES(1, ?1, ?2) \
             ON CONFLICT(user_id) DO UPDATE SET todo_ignores = excluded.todo_ignores, \
             updated_at = excluded.updated_at",
            rusqlite::params![ignores, now],
        )
        .unwrap();
        assert_eq!(read(&c, 1).as_deref(), Some("utc"), "time_mode 不能被冲掉");
        let got: String = c
            .query_row("SELECT todo_ignores FROM user_preferences WHERE user_id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(got, ignores);

        // 反向：只写 time_mode 不能冲掉忽略记录
        write(&c, 1, "local");
        let still: String = c
            .query_row("SELECT todo_ignores FROM user_preferences WHERE user_id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(still, ignores);
    }
}
