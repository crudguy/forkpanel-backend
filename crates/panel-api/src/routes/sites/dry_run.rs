//! 站点变更「预演」：与 apply 共用请求体，但**只算影响面，不落盘、不写库、不跑 nginx -t**。
//!
//! 为什么不做成「先渲染再 diff」：真实 `apply()` 在 render 之前就会 create_dir_all、
//! 写 htpasswd、备份手改配置；而且 `validate()` 自己会写临时 wrapper 并 fork nginx -t。
//! 若复用那条链，dry-run 本身就已经改了系统，和「预演」的语义相悖。
//! 因此这里刻意只回答五个问题：改哪个文件、域名/类型/WAF 怎么变、会触发哪些动作、
//! 哪些内容无法预知、以及明确声明「未做语法校验」。

use super::*;
use crate::extract::PanelJson;

fn waf_json(w: Option<&panel_os::WafSpec>) -> serde_json::Value {
    match w {
        None => serde_json::Value::Null,
        Some(w) => serde_json::json!({
            "profile": w.profile.as_str(),
            "rate_per_sec": w.rate_per_sec,
            "burst": w.burst,
            "conn_max": w.conn_max,
            "conn_idle_timeout": w.conn_idle_timeout,
            "observe": w.observe,
            "uri_rate_rules": w.uri_rate_rules,
            "method_allow": w.method_allow,
        }),
    }
}

/// 与 apply 同构的前置校验，但只覆盖**纯校验**部分。
/// 高级字段的完整校验仍在真实 apply 里；预演返回 `validated=false` 并显式提示，
/// 不谎称「预演通过 = 真实下发一定成功」。
fn validate_shape(state: &Shared, req: &ApplyReq) -> ApiResult<Vec<String>> {
    let mut domains = Vec::new();
    for d in &req.domains {
        let dom = domain(d)
            .map_err(|_| ApiError::bad_request("domains", format!("invalid domain: {d}")))?;
        domains.push(dom.as_str().to_string());
    }
    if domains.is_empty() {
        return Err(ApiError::bad_request("domains", "at least one domain required"));
    }
    match req.kind.as_deref().unwrap_or("static") {
        "static" | "redirect" | "routed" => {}
        "proxy" => {
            let up = req.upstreams.clone().unwrap_or_default();
            if up.is_empty() || up.len() > 16 {
                return Err(ApiError::bad_request("upstreams", "反代需要 1~16 个后端"));
            }
            for u in &up { let _ = validate_upstream(u)?; }
        }
        "php" => {
            let fpm = req.fpm.as_deref().ok_or_else(|| {
                ApiError::bad_request("fpm", "PHP 站点必须指定 php-fpm 目标")
            })?;
            let _ = validate_fpm(fpm)?;
        }
        other => return Err(ApiError::bad_request("kind",
            format!("未知站点类型：{other}（可选 static / proxy / php / redirect / routed）"))),
    }
    let _ = state; // 校验器目前全部是纯函数；保留参数以便将来接入平台侧校验器
    Ok(domains)
}

/// 预演 handler。语义与 apply 一致：`waf`/`custom_conf` 等字段缺省 = 保留库中现值。
pub async fn dry_run(
    State(state): State<Shared>,
    Auth(s): Auth,
    PanelJson(req): PanelJson<ApplyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SITE_MANAGE)?;
    if !state.capabilities.get(cap_keys::WEBSERVER_MANAGE)
        .map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("webserver.manage"));
    }

    let domains = validate_shape(&state, &req)?;
    // 只读路径计算：绝不能调用 resolve_site_root（它会 create_dir_all + chmod）。
    let root = plan_site_root(&state, &req.root, &req.name)?;
    let cur = fetch_one_by_name(&state, &req.name).await?;
    let waf_after = build_waf(req.waf.as_ref(),
        cur.as_ref().and_then(|r| r.waf()).as_ref())?;

    let deploy = cur.as_ref().map(|r| r.enabled != 0).unwrap_or(true);
    let regen = req.regen_conf.unwrap_or(false);
    let was_manual = cur.as_ref().map(|r| r.manual_conf != 0).unwrap_or(false);
    let manual_skip = cur.as_ref()
        .map(|r| r.enabled != 0 && r.manual_conf != 0)
        .unwrap_or(false) && !regen;
    let write_conf = deploy && !manual_skip;

    // conf_path 的计算与 render 完全同源（同一个 WebServerProvider 方法），
    // 因此预演报的目标路径就是真实下发会写的文件。
    let target = state.os.webserver().conf_path(&domains);
    let stale: Vec<String> = cur.as_ref()
        .and_then(|r| r.conf_path.as_deref())
        .map(str::trim)
        .filter(|p| !p.is_empty() && std::path::Path::new(p) != target)
        .map(|p| p.to_string())
        .into_iter().collect();

    let mut warnings: Vec<String> = vec![
        "预演不跑 nginx -t / caddy validate：配置语法错误只能在真实下发时发现".into(),
        "预演不写库、不落盘；下方动作只是将要发生的事，不是已执行的结果".into(),
    ];
    if req.auth_pass.as_deref().map(|p| !p.is_empty()).unwrap_or(false) {
        warnings.push("真实下发会覆盖 Basic Auth 摘要文件（nginx apr1 / caddy bcrypt），预演不生成摘要".into());
    }
    if write_conf {
        warnings.push("真实下发会原子替换配置并 reload；任一失败会按快照/.bak 回滚".into());
    }
    if req.hsts_preload.unwrap_or(false) {
        warnings.push("HSTS preload 几乎不可逆：提交后浏览器会长期强制 HTTPS".into());
    }
    if state.os.webserver().name() == "caddy" {
        if waf_after.as_ref().map(|w| w.rate_per_sec.is_some()).unwrap_or(false) {
            warnings.push("标准 Caddy 无 rate_limit 模块：限速在真实下发时同样被忽略".into());
        }
        if waf_after.as_ref().map(|w| w.conn_max.is_some()).unwrap_or(false) {
            warnings.push("Caddy 不支持并发连接数限制：真实下发时该项会被拒绝（请去掉 conn_max）".into());
        }
        if waf_after.as_ref().map(|w| w.observe).unwrap_or(false) {
            warnings.push("Caddy 不支持观察模式（会变成直接拦截）：真实下发时该项会被拒绝（请关闭 observe）".into());
        }
        if waf_after.as_ref().map(|w| !w.uri_rate_rules.is_empty()).unwrap_or(false) {
            warnings.push("Caddy 不支持按路径限速：真实下发时该项会被拒绝（请清空 uri_rate_rules）".into());
        }
        if waf_after.as_ref().map(|w| w.conn_idle_timeout.is_some()).unwrap_or(false) {
            warnings.push("Caddy 不支持空闲连接超时：真实下发时该项会被拒绝（请清空 conn_idle_timeout）".into());
        }
    }
    if cur.is_none() {
        warnings.push("新建站点：真实下发后才会生成 id / 版本号，预演不预测".into());
    }
    if stale.is_empty() && cur.as_ref().and_then(|r| r.conf_path.as_deref()).map(str::trim)
        .map(|p| p.is_empty()).unwrap_or(true) {
        warnings.push("该站点从未成功下发：真实下发会新增配置文件".into());
    }

    Ok(ok(serde_json::json!({
        "name": req.name,
        "target": target.display().to_string(),
        "domains_before": cur.as_ref()
            .and_then(|r| serde_json::from_str::<Vec<String>>(&r.domains).ok())
            .unwrap_or_default(),
        "domains_after": domains,
        "root_before": cur.as_ref().map(|r| r.root.clone()).unwrap_or_default(),
        "root_after": root.as_path().display().to_string(),
        "kind_before": cur.as_ref().map(|r| r.kind.clone()).unwrap_or_default(),
        "kind_after": req.kind.clone().unwrap_or_else(|| "static".into()),
        "waf_before": waf_json(cur.as_ref().and_then(|r| r.waf()).as_ref()),
        "waf_after": waf_json(waf_after.as_ref()),
        "actions": {
            "write_conf": write_conf,
            "delete_stale": stale,
            "backup_manual": write_conf && was_manual,
            "reload_planned": deploy && !manual_skip,
            "htpasswd_write": req.auth_pass.as_deref().map(|p| !p.is_empty()).unwrap_or(false),
            "dir_create": [root.as_path().display().to_string()],
            "db_upsert": true,
            "version_archive": write_conf,
        },
        "warnings": warnings,
        "validated": false,
        "config_diff": false,
        "manual_skip": manual_skip,
    })))
}

#[cfg(test)]
mod tests {
    /// 源码守卫：dry-run 必须保持零副作用。
    /// 判据指向本文件真实生产代码（剔注释与 #[cfg(test)] 后），
    /// 一处写盘/写库/外部命令被加进来就转红。
    #[test]
    fn dry_run_never_calls_side_effecting_helpers() {
        let prod = panel_testutil::production_source(include_str!("dry_run.rs"));
        assert!(prod.contains("plan_site_root"), "必须走纯路径计算");
        assert!(!prod.contains("resolve_site_root"), "resolve_site_root 会 create_dir_all + chmod");
        for needle in [
            "create_dir_all", "fs::write", "db.exec", ".deploy(", ".reload()",
            ".validate(", "backup_manual_conf", "caddy_basicauth_line", "htpasswd_line",
        ] {
            assert!(!prod.contains(needle), "dry-run 不得调用有副作用的 {needle}");
        }
        // 活性自检：只读查库必须真的在，否则上面几条可能因为整个 handler 被删而恒绿。
        assert!(prod.contains("fetch_one_by_name("), "必须读取当前库行做缺省合并");
        assert!(prod.contains("webserver().conf_path("), "必须与真实下发共用路径计算");
    }
}
