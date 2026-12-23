//! 删站清理 Web 配置的行为测试（2026-12-23）。
//!
//! 回归形状：`webserver.manage` 能力位为 `no`（如 nginx 已卸载且面板重启过）时，
//! 旧实现跳过 `webserver().remove()` 却照删 DB 行 ⇒ `/etc/nginx/conf.d/panel-*.conf`
//! 成孤儿；日后重装 nginx，主配置 `include /etc/nginx/conf.d/*.conf;` 会把已删站点
//! 重新加载、对外服务，而面板里查无此站、也没有入口再删它。

use super::*;

fn sess(permissions: &[&str]) -> crate::auth::Session {
    crate::auth::Session {
        user_id: 1, username: "tester".into(), role: "admin".into(),
        permissions: permissions.iter().map(|s| s.to_string()).collect(),
        allowed_roots: vec![], ip: "unknown".into(),
        created_at: 0, last_seen: 0, expires_at: 0,
    }
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("panel-site-crud-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn seed_site(state: &std::sync::Arc<crate::AppState>, conf_path: &str) -> i64 {
    let cp = conf_path.to_string();
    state
        .db
        .exec(move |conn| {
            conn.execute(
                "INSERT INTO sites(name, domains, root, kind, created_at, conf_path) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    "orphan-site",
                    r#"["orphan.example.com"]"#,
                    "/var/www/orphan",
                    "static",
                    1_700_000_000i64,
                    cp
                ],
            )
            .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: 1 })
        })
        .await
        .expect("预置站点行");
    state
        .pool
        .with(|conn| {
            conn.query_row(
                "SELECT id FROM sites WHERE name = 'orphan-site'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await
        .expect("读回站点 id")
}

async fn site_count(state: &std::sync::Arc<crate::AppState>) -> i64 {
    state
        .pool
        .with(|conn| {
            conn.query_row("SELECT COUNT(*) FROM sites", [], |r| r.get(0))
                .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await
        .expect("统计站点行")
}

/// 核心回归：Web 服务器缺席（能力位 no）时删站，`panel-*.conf` 仍必须被删掉。
#[tokio::test]
async fn delete_removes_conf_when_webserver_capability_missing() {
    let dir = temp_dir("cap-off");
    let conf = dir.join("panel-orphan.example.com.conf");
    std::fs::write(&conf, "server { listen 80; server_name orphan.example.com; }\n").unwrap();

    let mut st = crate::test_support::mock_app_state();
    st.capabilities
        .insert(cap_keys::WEBSERVER_MANAGE.into(), panel_core::Capability::no("nginx_missing"));
    let state = std::sync::Arc::new(st);
    let id = seed_site(&state, conf.to_str().unwrap()).await;

    delete(State(state.clone()), Auth(sess(&[perm::SITE_MANAGE])), AxPath(id))
        .await
        .expect("Web 服务器缺席时删站也应成功（纯 DB + 直接删配置）");

    assert!(
        !conf.exists(),
        "必须删掉配置：否则重装 nginx 后已删站点会被 include 重新加载、对外复活"
    );
    assert_eq!(site_count(&state).await, 0, "站点行也应删掉");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 配置文件本就不存在（站点从未 apply / 已停用）时同样应删成功，不因 NotFound 失败。
#[tokio::test]
async fn delete_succeeds_when_conf_already_absent_and_webserver_missing() {
    let dir = temp_dir("cap-off-absent");
    let conf = dir.join("panel-never-applied.example.com.conf");

    let mut st = crate::test_support::mock_app_state();
    st.capabilities
        .insert(cap_keys::WEBSERVER_MANAGE.into(), panel_core::Capability::no("nginx_missing"));
    let state = std::sync::Arc::new(st);
    let id = seed_site(&state, conf.to_str().unwrap()).await;

    delete(State(state.clone()), Auth(sess(&[perm::SITE_MANAGE])), AxPath(id))
        .await
        .expect("配置已不存在时删站应视为已摘除");
    assert_eq!(site_count(&state).await, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 反向约束：配置删失败（文件仍在）必须中止删库行，不得造出反向孤儿（库里没了、配置还在）。
#[tokio::test]
async fn delete_keeps_row_when_conf_cannot_be_removed() {
    let dir = temp_dir("remove-fail");
    // 用**同名目录**占住配置路径：mock 的 WebServerProvider 走 trait 默认 `remove`
    // （对路径调 std::fs::remove_file），删目录必失败（EISDIR）——用来模拟
    // 「配置真的删不掉」，同时能力位是 yes，走 provider 分支。
    let conf = dir.join("panel-orphan.example.com.conf");
    std::fs::create_dir_all(&conf).unwrap();

    let state = std::sync::Arc::new(crate::test_support::mock_app_state());
    let id = seed_site(&state, conf.to_str().unwrap()).await;

    let err = delete(State(state.clone()), Auth(sess(&[perm::SITE_MANAGE])), AxPath(id))
        .await
        .expect_err("配置没删掉时 delete 不得报成功");
    assert!(conf.exists(), "配置路径未删除，应原样保留");
    assert_eq!(
        site_count(&state).await,
        1,
        "配置未删成时不得先删 DB 行（否则库里没了、配置还在）：{}",
        err.message
    );
    let _ = std::fs::remove_dir_all(&dir);
}
