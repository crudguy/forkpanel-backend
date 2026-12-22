use super::*;

/// 站点默认加固片段的**单一事实源**：编译期内嵌，不产生运行时文件依赖。
///
/// 详见 `deploy/site-defaults.inc` 文件头。渲染时把指令行内联进
/// `conf.d/panel-<host>.conf` 的主 server 块，而不是生成一条 `include` 指令——
/// 后者需要随安装包分发到固定绝对路径，而 `build-static.sh` 只打包三件脚本，
/// 漏一处即 `nginx -t` 失败、站点全部下发不了。
const SITE_DEFAULTS_INC: &str = include_str!("../../../../../deploy/site-defaults.inc");

/// 取出片段里的**生效指令行**（剔注释与空行），补上 server 级缩进。
///
/// 注释只在 `.inc` 里给维护者看，不进用户可见的 nginx 配置原文；这样片段文件
/// 可以写足取舍理由，而不必担心把内部说明一起发到站点配置里。
pub(super) fn site_defaults_directives() -> String {
    let mut out = String::new();
    for line in SITE_DEFAULTS_INC.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        out.push_str("    ");
        out.push_str(t);
        out.push('\n');
    }
    out
}


/// nginx 站点配置的渲染与下发。
///
/// 落盘约定：`LinuxPathLayout::web_conf_dir()` 即 nginx 的 `conf.d` 目录
/// （Debian 默认在 `nginx.conf` 里 `include /etc/nginx/conf.d/*.conf;`），
/// 每个站点写一个 `panel-<host>.conf`，**文件名由首个 server_name 派生**。
///
/// 闭环语义（与 `sites.rs` 一致）：
/// `render`（纯字符串）→ `validate`（写临时 wrapper 跑 `nginx -t`，**任何写入前**）
/// → `deploy`（同目录临时文件 + rename 原子替换）→ `reload`（`nginx -s reload`）。
///
/// **诚实边界**：若本机无 nginx（`name()=="none"`）或后端为 caddy（尚未实装），
/// 四个方法一律 `Unsupported`，能力位随之置 `no`，UI 自动置灰。
pub struct LinuxWebServer {
    pub(super) name: Option<&'static str>,
    pub(super) paths: Arc<LinuxPathLayout>,
}

impl LinuxWebServer {
    pub fn detect(paths: Arc<LinuxPathLayout>) -> Self {
        let name = if which("nginx") { Some("nginx") } else if which("caddy") { Some("caddy") } else { None };
        Self { name, paths }
    }

    /// 站点配置文件路径：`<web_conf_dir>/panel-<slug>.conf`
    /// （`pub` 是为了让 `WebServerProvider::conf_path` 对外暴露同一份计算——
    ///  trait 里同名方法委托到它，调用方经 `dyn` 也能拿到与 render 同源的路径）
    pub fn conf_path(&self, server_names: &[String]) -> PathBuf {
        let stem = server_names.first().map(|s| slug(s)).unwrap_or_else(|| "site".into());
        match self.name {
            // caddy 站点片段进 sites/、扩展名 .caddy（靠主 Caddyfile import 加载）
            Some("caddy") => self.paths.caddy_sites_dir().join(format!("panel-{stem}.caddy")),
            // nginx 走 conf.d、扩展名 .conf
            _ => self.paths.web_conf_dir().join(format!("panel-{stem}.conf")),
        }
    }
}

/// 进程内单调计数，拼接 tmp 文件名（避免并发 apply 撞名）
pub(super) fn uniq_counter() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static C: AtomicU64 = AtomicU64::new(0);
    C.fetch_add(1, Ordering::Relaxed)
}

/// 校验用的 wrapper 主配置：把站点片段包成一份合法主配置。
///
/// 抽成独立函数是为了让测试用**同一份** wrapper 去跑真实 nginx——测试里另抄一份
/// 必然漂移，而漂移的那份会把"真实校验"变成在验一个不存在的东西。
///
/// 三个细节各有原因：
/// - `error_log stderr`：不落日志文件，不污染宿主；
/// - **所有路径（pid、五个 temp 目录）都落到临时 prefix 内**：`nginx -t` 期间会
///   打开 pid 文件、还会 mkdir 这些 temp 目录。用编译期默认值（Debian 是
///   `/run/nginx.pid` 与 `/var/lib/nginx/*`）会让校验**依赖宿主状态**——目录缺失
///   或权限不足就直接失败，而这跟"配置本身对不对"毫无关系。语法校验就只该校验语法。
///   实测：只改 pid 不改 temp 路径，会挂在 `mkdir() "/var/lib/nginx/body" failed`。
/// - `include <frag>` 落在 `http` 块内：片段里的 `upstream` / `map` /
///   `limit_req_zone` 都只在 http 上下文合法，否则会得到一堆假阳性。
pub(super) fn validate_wrapper(base: &std::path::Path, frag: &std::path::Path) -> String {
    // 直接挂在 base 下而不是 base/tmp：nginx 建临时目录用的是单层 `mkdir()`，
    // 父目录必须已存在——多套一层就得自己先建，不如少一层。
    let tmp = base;
    let mut s = String::new();
    s.push_str("error_log stderr;\n");
    s.push_str(&format!("pid {};\n", base.join("nginx.pid").display()));
    s.push_str("events {}\nhttp {\n");
    // `access_log off` 必须显式写，且只能写在 http / server / location 级
    // （main 上下文会报 "directive is not allowed here"）。不写就会落到编译期的
    // 默认 access_log（Debian 是 /var/log/nginx/access.log），于是校验变成在测
    // "宿主能不能写那个日志文件"，而不是在测配置语法。
    s.push_str("    access_log off;\n");
    for (directive, name) in [
        ("client_body_temp_path", "body"),
        ("proxy_temp_path", "proxy"),
        ("fastcgi_temp_path", "fastcgi"),
        ("uwsgi_temp_path", "uwsgi"),
        ("scgi_temp_path", "scgi"),
    ] {
        s.push_str(&format!("    {directive} {}/{name};\n", tmp.display()));
    }
    s.push_str(&format!("    include {};\n}}\n", frag.display()));
    s
}

/// 抽出片段里需要**搬运**的相对 `include` 名（去重、保序）。
///
/// 只认整行的 `include <名>;`，跳过注释行、绝对路径与通配（前者 nginx 自己能读，
/// 后者需要真实目录，搬不了）。名字限制在 `[A-Za-z0-9_./-]` 且不含 `..`——
/// 这里读的是宿主文件，任何"聪明"的解析都只是扩大攻击面。
pub(super) fn relative_includes(rendered: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in rendered.lines() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        let Some(rest) = t.strip_prefix("include") else { continue };
        if !rest.starts_with(|c: char| c.is_whitespace()) {
            continue; // 形如 `include_foo` 的无关指令
        }
        let Some(name) = rest.trim().strip_suffix(';') else { continue };
        let name = name.trim();
        if name.is_empty() || name.starts_with('/') || name.contains("*") || name.contains("..") {
            continue;
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '/'))
        {
            continue;
        }
        if !out.iter().any(|x| x == name) {
            out.push(name.to_string());
        }
    }
    out
}

/// 校验时相对 `include` 的**源目录**：nginx 主配置所在目录（`conf.d` 的上一级）。
///
/// 这是个假设——假定部署目录的父目录就是主配置目录（Debian / Arch / RHEL 均如此）。
/// 假设不成立时 [`stage_relative_includes`] 会如实报"读取失败"，而不是静默放行。
pub(super) fn nginx_conf_source_dir(web_conf_dir: &std::path::Path) -> std::path::PathBuf {
    web_conf_dir
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("/etc/nginx"))
}

/// 把片段里**相对** `include` 的文件，从 nginx 主配置目录搬进校验用的临时 `conf/`。
///
/// 为什么必须搬：`include foo;` 的相对名在 nginx 中相对 **conf_prefix** 解析。
/// 生产时 conf_prefix 是主配置目录（Debian 是 `/etc/nginx`），而校验时因为用了
/// `-c <base>/conf/nginx.conf`，conf_prefix 变成临时目录——相对 include 一律找不到。
/// 不搬的话 PHP 站点的校验会报 `open() .../conf/fastcgi_params failed`：一个与真实
/// 配置毫无关系的**假失败**。（P2-8 起 validate 一直是坏的，所以这个坑没人踩到。）
///
/// 源文件缺失时**如实报错**：那份配置在真实 nginx 上会因为同样的原因加载失败，
/// 不是可以宽容的情况。
pub(super) async fn stage_relative_includes(
    rendered: &str,
    src_conf_dir: &std::path::Path,
    dest_conf_dir: &std::path::Path,
) -> Result<()> {
    for name in relative_includes(rendered) {
        let src = src_conf_dir.join(&name);
        let dst = dest_conf_dir.join(&name);
        let bytes = tokio::fs::read(&src).await.map_err(|e| PanelError::ConfigInvalid {
            detail: format!(
                "片段 include 了 `{name}`，但读取 {} 失败（{e}）——真实 nginx 会因同样的原因加载失败",
                src.display()
            ),
        })?;
        if let Some(parent) = dst.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| PanelError::Internal(e.to_string()))?;
        }
        tokio::fs::write(&dst, bytes)
            .await
            .map_err(|e| PanelError::Internal(e.to_string()))?;
    }
    Ok(())
}

/// `nginx -t` 的 argv（不含二进制）。抽出来同样是为了让测试与生产走同一份参数。
///
/// **必须同时给 `-p` 与 `-c`**：`-p` 只改 prefix，只有当二进制编译期的
/// `--conf-path` 是**相对路径**时，nginx 才会去读 `<prefix>/conf/nginx.conf`。
/// Debian / Ubuntu 的包把 conf-path 编成了绝对路径（`/etc/nginx/nginx.conf`），
/// 此时 `-p` 完全不生效——校验会变成替"系统的 nginx 配置"背书，而生成的片段
/// 一个字都没验过。本函数此前只给 `-p`，在 Debian 上就是这样**静默失灵**的：
/// 系统里没有 /etc/nginx/nginx.conf 时它报"文件不存在"，装了 nginx 之后它又
/// 恒为通过，两种表现都不指向真正的问题。
pub(super) fn nginx_test_argv(base: &std::path::Path) -> Vec<String> {
    vec![
        "-t".into(),
        "-p".into(),
        base.display().to_string(),
        "-c".into(), // ci-allow-layering[2]: nginx 的"配置文件"参数，与 shell 无关（非 shell 解释）
        base.join("conf/nginx.conf").display().to_string(),
    ]
}

/// 渲染 nginx `server{}` 块（纯函数，可黄金单测）。
/// www ↔ 非 www 的跳转对 `(来源域名, 目标域名)`；无需跳转（off / 条件不满足）为 None。
///
/// 只对**主域名**生效：`api.example.com` 被 to_www 改写成 `www.api.example.com`
/// 几乎不会是用户想要的，宁可少做。
pub(super) fn www_pair(names: &[String], mode: Option<&str>) -> Option<(String, String)> {
    let primary = names.first()?.trim();
    if primary.is_empty() { return None }
    let base = primary.strip_prefix("www.").unwrap_or(primary).to_string();
    match mode.unwrap_or("off") {
        // www → 裸域：域名表里得真有 `www.<base>` 才成立（否则无从可跳）
        "to_bare" => {
            let from = format!("www.{base}");
            if from == base || !names.iter().any(|n| n == &from) { return None }
            Some((from, base))
        }
        // 裸域 → www：主域名本身已带 www 前缀则无事可做
        "to_www" => {
            if primary.starts_with("www.") { return None }
            Some((base.clone(), format!("www.{base}")))
        }
        _ => None,
    }
}

/// TLS 版本下限 → nginx `ssl_protocols`（下限及以上）。未知/缺失按 `TLSv1.2`，
/// 与 020 迁移的默认值同口径。
pub(super) fn tls_protocols(min: Option<&str>) -> &'static str {
    match min.unwrap_or("TLSv1.2") {
        "TLSv1" => "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3",
        "TLSv1.1" => "TLSv1.1 TLSv1.2 TLSv1.3",
        "TLSv1.3" => "TLSv1.3",
        _ => "TLSv1.2 TLSv1.3",
    }
}

/// 加密套件档位 → nginx `ssl_ciphers`。三档预设——**不开放自由输入**：抄错
/// 要么让老客户端直接连不上、要么安全性不升反降，代价远大于收益。未知值按 modern。
pub(super) fn tls_ciphers(profile: Option<&str>) -> &'static str {
    match profile.unwrap_or("modern") {
        "compat" => "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-SHA:AES128-SHA:AES256-SHA:HIGH:!aNULL:!MD5",
        // 严格：只留 ECDHE + AES-GCM / CHACHA20（前向保密、无弱套件）。
        // ⚠ **不能**把 TLSv1.3 的套件名（TLS_AES_128_GCM_SHA256 等）填进 ssl_ciphers：
        // 那条指令只认 TLSv1.2 及以下的 OpenSSL 套件名，填了会让 nginx 以
        // `no cipher match` 直接 emerg 拒绝**整份**配置（实机验证踩到——单测只能
        // 比对字符串，看不出 nginx 是否接受）。「仅 TLSv1.3」由 `ssl_protocols
        // TLSv1.3` 表达，TLSv1.3 的套件由 nginx 自行协商，不需要（也不能）列举。
        "strict" => "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
        _ => "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:HIGH:!aNULL:!MD5",
    }
}

/// 伪静态预置模板 → `location /` 内的 try_files 行（编译期常量）。
///
/// 这些框架的「正确 rewrite」长得几乎一样却极易写错（`$args` 与 `$query_string`
/// 之别、是否带 PATH_INFO），手写是新手最大的坑，故做成预置。`custom` 由调用方
/// 原样输出用户文本；返回 None = 不做伪静态（默认 `=404` 兜底）。
pub(super) fn php_try_files(preset: Option<&str>) -> Option<&'static str> {
    match preset.unwrap_or("none") {
        // ⚠ 常量**不带**结尾分号：由调用方统一拼（`;` 重复会让 nginx 直接 emerg
        // `unexpected ";"` ——实机验证踩到，单测的 `contains("...;")` 看不出来）。
        "wordpress" | "typecho" | "discuz" => Some("try_files $uri $uri/ /index.php?$args"),
        // ThinkPHP / Laravel 的差别不在这一行，而在 php location 里是否拆 PATH_INFO
        "laravel" | "thinkphp" => Some("try_files $uri $uri/ /index.php?$query_string"),
        _ => None,
    }
}

pub(super) fn render_nginx(spec: &SiteSpec) -> String {
    let names = spec.server_names.join(" ");
    // www ↔ 非 www 跳转（020）：命中时把「跳转来源域名」从主块 / 强制 HTTPS 块的
    // server_name 里**剔除**——两块同名会让 nginx 报 `conflicting server name`
    // 并按先声明者命中，跳转直接失效；再把「目标域名」补进主块。
    let www = www_pair(&spec.server_names, spec.www_redirect.as_deref());
    let main_names: String = match &www {
        Some((from, to)) => {
            let mut v: Vec<String> = spec.server_names.iter().filter(|n| *n != from).cloned().collect();
            if !v.iter().any(|n| n == to) { v.push(to.clone()); }
            v.join(" ")
        }
        None => names.clone(),
    };
    let has_tls = spec.tls_cert.is_some() && spec.tls_key.is_some();
    // 是否产出了独立 access log：决定要不要写 WAF/ACL 命中的归因标记变量
    // （没有日志可采时写 `set` 只是无害的死变量，但会让配置多噪声，故按需下发）。
    let log_access = spec.access_log.is_some();
    let http_ports: Vec<u16> = spec.listen.iter().copied().filter(|p| *p != 443).collect();
    let https_ports: Vec<u16> = spec.listen.iter().copied().filter(|p| *p == 443).collect();
    let mut out = String::new();

    // WebSocket 升级映射变量名（每站唯一，见下方 ReverseProxy 分支的 map 块）
    let ws_var = format!("${}_ws", upstream_name(&spec.server_names));

    // 文件头两句：旧文案「请勿手工修改」与「手动维护」功能矛盾（用户其实可以自改，
    // 只是要走面板入口）——第一句说清托管态会覆盖，第二句给出正确的自改路径。
    out.push_str("# 由 ForkPanel 自动生成（面板托管中：保存并应用会覆盖）。\n");
    out.push_str("# 如需自改：在面板「站点配置」区编辑并保存，将转为手动维护、不再被覆盖。\n");
    out.push_str(&format!("# site: {names}\n\n"));

    // ── force_https 且具备证书：80 端口整域 301 → https（独立 server 块）──
    if spec.force_https && has_tls {
        out.push_str("server {\n");
        if http_ports.is_empty() {
            out.push_str("    listen 80;\n");
        } else {
            for p in &http_ports { out.push_str(&format!("    listen {p};\n")); }
        }
        out.push_str(&format!("    server_name {main_names};\n"));
        out.push_str("    return 301 https://$host$request_uri;\n}\n\n");
    }

    // ── 负载均衡 upstream 块 + WebSocket 连接升级映射 ──
    // `upstream` / `map` 都是 **http 级**指令，必须排在 server 之前；塞进 server{}
    // 会直接语法错误（而且 nginx -t 会拒绝整份配置，不只是这个站点）。
    if let SiteKind::Routed { routes } = &spec.kind {
        // 多路由：**每条反代路由都要自己的 map 变量名**。若沿用站点级的名字，
        // 两条 `/api` 与 `/admin` 路由会共用一个 `$panel_x_ws`——map 变量
        // 本身可复用，但 upstream **块名**会撞车（nginx 直接 `duplicate upstream`
        // 拒绝加载整份配置）。故按 prefix 派生，见 route_upstream_name。
        for r in &routes.routes {
            if let RouteKind::Proxy { upstreams } = &r.kind {
                if !upstreams.is_empty() {
                    out.push_str(&render_ws_map(&route_ws_var(&spec.server_names, &r.prefix)));
                }
                if upstreams.len() > 1 {
                    out.push_str(&render_upstream_block(
                        &route_upstream_name(&spec.server_names, &r.prefix),
                        upstreams,
                        spec.lb_policy.as_deref(),
                    ));
                }
            }
        }
        out.push('\n');
    } else if let SiteKind::ReverseProxy { upstreams } = &spec.kind {
        // WebSocket 升级映射：用每站唯一的变量名（`upstream_name` 派生），避免多站点
        // conf 拼进同一 http 上下文时 map 重名导致 nginx 整份拒绝加载。
        // 用 map 按请求动态决定 Connection（带 Upgrade 头→upgrade，否则→close），
        // 这样普通请求仍走 keep-alive、WebSocket 握手才能成功——只写死
        // `Connection "upgrade"` 会让所有请求都带升级头、破坏后端连接复用。
        out.push_str(&render_ws_map(&ws_var));
        if upstreams.len() > 1 {
            out.push_str(&render_upstream_block(
                &upstream_name(&spec.server_names),
                upstreams,
                spec.lb_policy.as_deref(),
            ));
        }
    }

    // ── 归因 map（P1-6b/6a），必须排在 server 之前（`map` 只接受 http 上下文）──
    //
    // 三个来源合并进同一个变量 `${t}_fw_hit`：
    //   WAF 规则链 → `${t}_wafhit`；IP ACL → `ip_allow`/`ip_deny`；ACL 优先。
    // 只在开了独立 access log 时才生成：没有日志就没有读者，纯噪声。
    // ⚠ 顺序要求：render_waf_http 先跑（它需要知道 ACL 在不在，以决定谁定型
    //   `${t}_fw_hit`），再跑 render_ip_acl_maps（由它合并两边的标签）。
    if log_access {
        // log_format 只允许在 http 上下文（写进 server 块会让 nginx -t 拒绝整份配置）
        out.push_str(&render_log_format(&spec.server_names));
        let acl = AclSpec::from_spec(spec);
        if let Some(w) = &spec.waf {
            out.push_str(&render_waf_http(&spec.server_names, w, acl.as_ref(), true));
        }
        if let Some(acl) = acl.as_ref() {
            // 没开 WAF 时 WAF 标签恒为空串，ACL 合并的「透传」分支自然为空
            let prev = if spec.waf.is_some() {
                // ⚠ `${name}_wafhit` 整体要在花括号内：写成 `${name}_wafhit` 之外的
                // 形式（如 `"${{{n}}}_wafhit"`）会让 nginx 把 `_wafhit` 当普通文本，
                // 于是引用了一个不存在的变量 `$panel_example_com` ⇒ `nginx -t`
                // 报 unknown variable、整份配置加载失败。
                format!("${{{}_wafhit}}", upstream_name(&spec.server_names))
            } else {
                String::new()
            };
            out.push_str(&render_ip_acl_maps(&spec.server_names, &prev, acl));
        } else if spec.waf.is_none() {
            // 既没 WAF 也没 ACL，但开了独立日志：日志格式里仍引用 `${t}_fw_hit`，
            // 不定义会让 nginx 打日志时报 "unknown variable"→ 站点 500 且整份
            // access log 写不出来。这里给它一个恒为空的锚，语义就是「无命中」。
            out.push_str(&format!(
                "map $host ${}_fw_hit {{ default \"\"; }}\n",
                upstream_name(&spec.server_names)
            ));
        }
    } else if let Some(w) = &spec.waf {
        // 未开日志：仍要生成规则 map（server 级 if 要读 `${t}_ua` 等 0/1 变量），
        // 但不生成归因链。
        out.push_str(&render_waf_http(&spec.server_names, w, None, false));
    }

    // ── www ↔ 非 www 跳转（020）：独立 server 块 + return 301 ──
    // 刻意**不用** `if ($host = ...)`：if 在 server 级虽可用，但与 location 内
    // rewrite 交互有已知陷阱；独立块语义直白，nginx 对精确 server_name 也更快。
    if let Some((from, to)) = &www {
        out.push_str("server {\n");
        if http_ports.is_empty() {
            out.push_str("    listen 80;\n");
        } else {
            for p in &http_ports { out.push_str(&format!("    listen {p};\n")); }
        }
        if has_tls {
            for p in &https_ports { out.push_str(&format!("    listen {p} ssl;\n")); }
            if let (Some(cert), Some(key)) = (&spec.tls_cert, &spec.tls_key) {
                out.push_str(&format!("    ssl_certificate     {};\n", cert.display()));
                out.push_str(&format!("    ssl_certificate_key {};\n", key.display()));
                out.push_str(&format!("    ssl_protocols {};\n", tls_protocols(spec.tls_min.as_deref())));
            }
        }
        // 有证书时直接跳 https（省掉「先跳 http 再被 force_https 跳 https」的二次
        // 跳转）；无证书则保持 $scheme，不把明文访问硬拗成 https。
        let scheme = if has_tls { "https" } else { "$scheme" };
        out.push_str(&format!("    server_name {from};\n"));
        out.push_str(&format!("    return 301 {scheme}://{to}$request_uri;\n}}\n\n"));
    }

    // ── 主 server 块 ──
    out.push_str("server {\n");
    // force_https+tls 时主块只留 443（80 已交给重定向块）
    let main_http: Vec<u16> = if spec.force_https && has_tls { Vec::new() } else { http_ports.clone() };
    // 无证书时**不**监听 443。443 是 HTTPS 专用端口，明文监听没有意义；更要命的是
    // 同机只要有**任一**站点用了 `listen 443 ssl`，这个裸 `listen 443` 会让 nginx 以
    // emerg 拒绝**整份**配置（"no ssl_certificate is defined for the listen ... ssl
    // directive"）——一个没证书的站点不该有能力打死全机 nginx。
    let mut wrote_listen = false;
    for p in &main_http {
        out.push_str(&format!("    listen {p};\n"));
        wrote_listen = true;
    }
    for p in &https_ports {
        if has_tls {
            out.push_str(&format!("    listen {p} ssl;\n"));
            wrote_listen = true;
        }
    }
    if !wrote_listen {
        out.push_str("    listen 80;\n");   // 兜底：一个 listen 都没写时不生成无监听的 server
    }
    out.push_str(&format!("    server_name {main_names};\n\n"));

    // ── 站点默认加固（server 级；内联自 deploy/site-defaults.inc）──
    // 必须留在**主 server 块内**：nginx 的 add_header 在「本级有定义时」不再继承上级，
    // 站点开启 HSTS 时本块内已有一条 add_header，若把默认头放 http 级 drop-in 会被
    // 全部静默遮蔽。放 server 级则与 HSTS 同级累加，两类头都会发出。
    // 位置刻意在 custom_conf 之前：用户片段排在其后，需要调整时一眼能看见顺序。
    out.push_str("    # ── 站点默认加固（内联片段）──\n");
    out.push_str(&site_defaults_directives());
    out.push('\n');

    if let (Some(cert), Some(key)) = (&spec.tls_cert, &spec.tls_key) {
        out.push_str(&format!("    ssl_certificate     {};\n", cert.display()));
        out.push_str(&format!("    ssl_certificate_key {};\n", key.display()));
        out.push_str(&format!("    ssl_protocols {};\n", tls_protocols(spec.tls_min.as_deref())));
        out.push_str(&format!("    ssl_ciphers {};\n", tls_ciphers(spec.tls_profile.as_deref())));
        out.push_str("    ssl_prefer_server_ciphers on;\n");
        // 会话复用：减少重复握手。zone 名按站点派生，避免多站共用一个共享内存区
        out.push_str(&format!(
            "    ssl_session_cache shared:SSL_{}:10m;\n",
            upstream_name(&spec.server_names)));
        out.push_str("    ssl_session_timeout 1d;\n");
        if spec.hsts {
            let mut v = format!("max-age={}", spec.hsts_max_age.max(0));
            if spec.hsts_include_sub { v.push_str("; includeSubDomains"); }
            if spec.hsts_preload { v.push_str("; preload"); }
            out.push_str(&format!("    add_header Strict-Transport-Security \"{}\" always;\n", v));
        }
        out.push('\n');
    }

    // 整站重定向不输出 root / index（它只发 return，没有文件服务）
    if !matches!(spec.kind, SiteKind::Redirect { .. }) {
        out.push_str(&format!("    root {};\n", spec.root.display()));
        out.push_str("    index index.html index.htm;\n\n");
    }

    // access log 用**本站点专属命名格式**（nginx 内置 `combined` 之上追加 `$fw_hit`），
    // 而不是默认 combined：威胁日志需要知道"哪条规则拦的"。
    // ⚠ 格式名必须**每站唯一**：每个站点落一个独立的 conf.d 文件，但 `log_format`
    // 定义在 http 作用域、全机共享——两个站点都叫 `wafhit` 会让 nginx 报
    // `duplicate log_format` 并拒绝加载**整份**配置（一个站点出错，全机站点一起挂）。
    // 故复用站点净化名（与 upstream/zone 名同源，天然唯一）。
    // ⚠⚠ **`log_format` 必须留在 http 级**，这里只能写 `access_log`。
    //   nginx 只允许 `log_format` 出现在 http 上下文；写进 server 块会让
    //   `nginx -t` 直接 emerg 拒绝**整份**配置（"log_format directive is not
    //   allowed here"）——一个站点开日志，全机所有站点一起加载失败。该定义在
    //   render_http_log_format 里，与 WAF 的 map 一同前置于 server 块。
    if let Some(al) = &spec.access_log {
        let fmt = format!("{}_hit", upstream_name(&spec.server_names));
        out.push_str(&format!("    access_log {} {fmt};\n", al.display()));
    }
    if let Some(el) = &spec.error_log {
        // 级别（021）：错误日志不写级别也能跑，但默认的 error 之外常常要看 warn
        let lvl = spec.error_log_level.as_deref().unwrap_or("error");
        out.push_str(&format!("    error_log {} {lvl};\n", el.display()));
    }
    if spec.access_log.is_some() || spec.error_log.is_some() { out.push('\n'); }

    // ── 访问控制（021）：IP 白/黑名单 + HTTP Basic Auth ──
    // 白名单优先：ip_allow 非空即「只放行名单内、其余 deny all」，此时 ip_deny 忽略
    // ——`allow/deny` 是按顺序匹配的，两者混用极易写出与预期相反的规则。
    if let Some(list) = &spec.ip_allow {
        if !list.is_empty() {
            out.push_str("    # ── 访问控制：白名单（名单外一律拒绝）──\n");
            // 归因（P1-6b）：标签只能落在**被拒**的请求上。这里刻意不用
            // `set $fw_hit "ip_allow";`——`set` 在 server 级是无条件执行的，名单内
            // 的正常请求也会被打上 ip_allow 标签并写进日志（实测确认），采集器
            // 随即把它们当成「拦截事件」，威胁日志里全是假告警。
            // 由 http 级 map 依据「地址是否在名单内」精确判定（见 render_ip_acl_maps）。
            for ip in list { out.push_str(&format!("    allow {ip};\n")); }
            out.push_str("    deny all;\n\n");
        }
    } else if let Some(list) = &spec.ip_deny {
        if !list.is_empty() {
            out.push_str("    # ── 访问控制：黑名单 ──\n");
            // 同上：`deny <ip>` 只对名单内地址生效，标签也必须只落在这部分请求上。
            for ip in list { out.push_str(&format!("    deny {ip};\n")); }
            out.push('\n');
        }
    }
    if spec.auth_basic {
        if let (Some(u), Some(f)) = (&spec.auth_user, &spec.auth_file) {
            out.push_str(&format!(
                "    auth_basic \"{u} 的受限区域\";\n    auth_basic_user_file {};\n\n",
                f.display()
            ));
        }
    }

    // ACME 挑战路径 + 敏感文件拒绝：**所有站点类型都发**，与 WAF 无关。
    //
    // 整站重定向例外：它只发 return、连 root 都不输出，挑战路径对它无意义
    //（重定向站点的证书由**目标站**的站点负责）。
    if !matches!(spec.kind, SiteKind::Redirect { .. }) {
        out.push_str(&render_acme_challenge_location(&spec.root));
        // 敏感文件拒绝**不受观察模式影响**（见 render_deny_locations 的说明）
        out.push_str(&render_deny_locations(
            spec.waf.as_ref().is_some_and(|w| w.profile == WafProfile::Strict),
        ));
    }

    if let Some(w) = &spec.waf {
        out.push_str(&render_waf_server(&spec.server_names, w));
    }

    match &spec.kind {
        SiteKind::Static => {
            // SPA 回退：history 路由的单页应用需要把所有未命中文件的路径交给
            // /index.html 处理；非 SPA 则 404（避免把未知路径当成 index 引发漏洞）。
            if spec.spa_fallback {
                out.push_str(&spa_hardening_locations(true, true));
                out.push_str("    location / {\n        try_files $uri $uri/ /index.html;\n    }\n");
            } else {
                out.push_str("    location / {\n        try_files $uri $uri/ =404;\n    }\n");
            }
        }
        SiteKind::ReverseProxy { upstreams } => {
            let target = match upstreams.len() {
                // 单后端：直接 proxy_pass，不建 upstream 块（少一层间接，语义更直白）
                1 => upstreams[0].clone(),
                // 多后端：指向 upstream 名（块已在上方 http 级输出）
                _ => format!("http://{}", upstream_name(&spec.server_names)),
            };
            out.push_str("    location / {\n");
            out.push_str(&format!("        proxy_pass {target};\n"));
            // 超时三项（021）：默认各 60s；慢接口（导出/大模型）常常要调大读取超时
            out.push_str(&format!("        proxy_connect_timeout {}s;\n", spec.proxy_connect_timeout.max(1)));
            out.push_str(&format!("        proxy_send_timeout {}s;\n", spec.proxy_send_timeout.max(1)));
            out.push_str(&format!("        proxy_read_timeout {}s;\n", spec.proxy_read_timeout.max(1)));
            out.push_str("        proxy_set_header Host $host;\n");
            out.push_str("        proxy_set_header X-Real-IP $remote_addr;\n");
            out.push_str("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n");
            out.push_str("        proxy_set_header X-Forwarded-Proto $scheme;\n");
            // WebSocket：升级连接头 + HTTP/1.1 长连接（详见上方 map 块的说明）
            out.push_str("        proxy_http_version 1.1;\n");
            out.push_str("        proxy_set_header Upgrade $http_upgrade;\n");
            out.push_str(&format!("        proxy_set_header Connection {ws_var};\n"));
            out.push_str("    }\n");
        }
        SiteKind::Redirect { target, code } => {
            // 整站重定向：自动追加 $request_uri 保留原始路径与查询串。
            out.push_str(&format!("    return {code} {target}$request_uri;\n"));
        }
        SiteKind::Routed { routes } => {
            out.push_str(&render_routed_server(routes, spec));
        }
        SiteKind::Php { fpm } => {
            // `fastcgi_params` 由发行版提供（Debian: /etc/nginx/fastcgi_params）
            out.push_str("    location ~ \\.php$ {\n");
            out.push_str("        include fastcgi_params;\n");
            out.push_str(&format!("        fastcgi_pass {fpm};\n"));
            // ThinkPHP 走 PATH_INFO：把 `/index.php/a/b` 拆成脚本名 + PATH_INFO 交给框架
            if spec.rewrite_preset.as_deref() == Some("thinkphp") {
                out.push_str("        fastcgi_split_path_info ^(.+\\.php)(.*)$;\n");
                out.push_str("        fastcgi_param PATH_INFO $fastcgi_path_info;\n");
            }
            out.push_str("        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n");
            out.push_str("    }\n");
            // 伪静态（020）：预置模板替换默认 `=404` 兜底；custom 时原样输出用户文本
            out.push_str("    location / {\n");
            match (spec.rewrite_preset.as_deref().unwrap_or("none"), spec.rewrite_custom.as_deref()) {
                ("custom", Some(c)) if !c.trim().is_empty() => {
                    for line in c.trim_end().lines() {
                        out.push_str("        ");
                        out.push_str(line.trim());
                        out.push('\n');
                    }
                }
                (p, _) => out.push_str(&format!(
                    "        {};\n",
                    php_try_files(Some(p)).unwrap_or("try_files $uri $uri/ =404"))),
            }
            out.push_str("    }\n");
        }
    }

    // ── 自定义配置片段（owner 维护；可选）──
    // 插在主 server 块**尾部**（各类 location / WAF 段之后、闭合 `}` 之前），
    // 可补 add_header / location / 其它 server 级指令——与整文件手动维护互补：
    // 那种是「接管、不重渲」，这段始终随表单「保存并应用」重新渲染。
    // 内容原样透传（不重排缩进）：写坏由下发前的 `nginx -t` 拦截，不会带病上线。
    if let Some(cc) = spec
        .custom_conf
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        out.push_str("\n    # ── 自定义配置片段（owner 维护；随表单保存重新渲染）──\n");
        for line in cc.lines() {
            out.push_str(line);
            out.push('\n');
        }
    }

    out.push_str("}\n");
    out
}

/// WebSocket 升级映射块（http 级，必须排在 server 之前）。
///
/// 用 map 按请求动态决定 Connection（带 Upgrade 头→upgrade，否则→close），
/// 这样普通请求仍走 keep-alive、WebSocket 握手才能成功——只写死
/// `Connection "upgrade"` 会让所有请求都带升级头、破坏后端连接复用。
pub(super) fn render_ws_map(ws_var: &str) -> String {
    let mut o = String::new();
    o.push_str(&format!("map $http_upgrade {ws_var} {{\n"));
    o.push_str("    default upgrade;\n");
    o.push_str("    ''      close;\n");
    o.push_str("}\n\n");
    o
}

/// `upstream` 块（http 级）。`upstreams` 已是 `host:port` 或带 scheme 的完整 URL。
pub(super) fn render_upstream_block(name: &str, upstreams: &[String], policy: Option<&str>) -> String {
    let mut o = String::new();
    o.push_str(&format!("upstream {name} {{\n"));
    // 负载均衡策略（021）：只给三种互不冲突的取值——轮询不写指令（nginx 默认），
    // least_conn 对长连接/慢请求更均衡（默认），ip_hash 保证同一客户端落到同一后端。
    // 未知值回落 least_conn，不把坏值带进配置。
    match policy.unwrap_or("least_conn") {
        "round_robin" => {}
        "ip_hash" => o.push_str("    ip_hash;\n"),
        _ => o.push_str("    least_conn;\n"),
    }
    for u in upstreams {
        // upstream 的 server 指令只接受 host:port，不接受 scheme
        let hp = u.split_once("://").map(|(_, r)| r).unwrap_or(u.as_str());
        o.push_str(&format!("    server {hp};\n"));
    }
    o.push_str("}\n\n");
    o
}

/// 多路由的反代目标解析：单后端直连、多后端指向 upstream 块名。
pub(super) fn route_proxy_target(server_names: &[String], prefix: &str, upstreams: &[String]) -> String {
    match upstreams.len() {
        1 => upstreams[0].clone(),
        _ => format!("http://{}", route_upstream_name(server_names, prefix)),
    }
}

/// SPA 回退的"硬化"配置（资产 404 化 + 空目录 404 化）。**server 级，只发一次。**
///
/// 只发 `try_files $uri $uri/ /index.html` 有两个**实测**的坑（2026-10-22）：
///
/// ① **资产缺失被吞成 200 HTML**：`/missing.js` 返回 `200 + text/html`
///    （index.html 的正文）。浏览器随即报
///    `Refused to execute script ... MIME type ('text/html')`——看着像服务器
///    配置坏了，实际只是文件不存在。构建产物改名（哈希变化）、路径拼错都会撞上。
///
/// ② **空目录 500**：`/index.html` 本身不存在时，try_files 回退到它、该内部
///    请求又进 `location /`、再回退……nginx 判
///    `rewrite or internal redirection cycle`，跑满 10 次返回 500。
///    「建好站点还没上传文件」是完全正常的状态，不该得到 500。
///
/// 优先级依据：nginx 是 `=` 精确 > `^~` 前缀 > 正则 > 普通前缀。故本块不影响
/// ACME 挑战（`^~`）；deny/WAF 用的是 server 级 `if`（rewrite 阶段，先于任何
/// location）也依旧生效。
///
/// ⚠ 多路由站点会 bypass 本块的正则：每条路由都是 `location ^~ <前缀>`，而 `^~`
/// 一旦命中永不再走正则。资产保护对它们不生效——刻意取舍：**优先级确定性 >
/// 资产 404 化**（这正是 deny 改用 server 级 `if` 的同一理由，见
/// [`render_deny_locations`]）。
///
/// `at_site_root`：是否发 `location = /`。多路由站点**不能发**——精确匹配优先级
/// 最高，它会抢走反代/其它路由的根路径。
///
/// `asset_guard`：是否发资产正则 location。多路由站点**不能发**——那里每条路由都是
/// `location ^~ <前缀>`，任何路径都会先被某条 `^~` 命中，正则永远没机会执行
/// （死配置），还会违反「路由表段一条正则都不用」的不变量
/// （`routed_sites_use_no_regex_locations` 守着它）。
fn spa_hardening_locations(at_site_root: bool, asset_guard: bool) -> String {
    let mut o = String::new();
    o.push_str(
        "\n    # ── SPA 回退硬化：资产缺失 404 / 空目录 404（打断 try_files 内循环）──\n",
    );
    // ① 资产类扩展名：缺失必须 404，绝不回退成 HTML（避开 MIME 陷阱）
    if asset_guard {
        o.push_str(
            "    location ~* \\.(js|css|mjs|map|json|woff2?|ttf|eot|png|jpe?g|gif|svg|ico|webp|txt|pdf)$ {\n",
        );
        o.push_str("        try_files $uri =404;\n    }\n");
    }
    // ② /index.html 缺失时 404：=404 不再触发内部重定向，循环被打断
    o.push_str("    location = /index.html {\n");
    o.push_str("        try_files /index.html =404;\n    }\n");
    // ③ 站点根：目录存在但无 index 时给 404（nginx 默认是 403）
    if at_site_root {
        o.push_str("    location = / {\n");
        o.push_str("        try_files /index.html =404;\n    }\n");
    }
    o
}

/// 多路由渲染：按 prefix 长度降序输出 `location ^~ <prefix>`。
///
/// 全部用 `^~`（**不用正则**）：带 `^~` 的前缀一旦命中就**不再走正则**，
/// 于是「用户写的 prefix」与「deny/WAF 里的正则 location」的优先级变得确定，
/// 不再取决于配置里的书写顺序——这正是引入多路由时必须一并锁掉的东西。
///
/// **路径级限速（048）必须注入到每条路由的 location 内**（`spec.waf.uri_rate_rules`
/// 非空时）：nginx 的 `limit_req` 是 server/location 级指令，写在 server 块里
/// 的 `location` 之外的「独立 `location ^~`」在**多路由站点**会与路由表段产生
/// 前缀重复（两条 `^~ /api` 撞车），且无法与路由各自的 proxy/static 行为
/// 组合。故对每条已命中的路由 location **追加** `limit_req zone=…` 行——
/// 前缀完全相等才注入（`r.prefix == rule.prefix`），避免 `/api` 规则误伤
/// `/api/v2`（那是另一条路由自己的事）。
pub(super) fn render_routed_server(routes: &SiteRoutes, spec: &SiteSpec) -> String {
    let mut o = String::new();
    // SPA 硬化只发一次，且必须放在「多路由」段标**之前**：它是 server 级配置、
    // 不是路由表的一部分。放进段内会违反「路由表只允许 ^~」的不变量
    // （`routed_sites_use_no_regex_locations` 逐行守着那段）。
    // 这里只发 `= /index.html` 守卫：不发 `location = /`（会抢走反代路由的根路径），
    // 也不发资产正则（每条路径都会被某条 ^~ 命中，正则永远执行不到）。
    if routes
        .sorted()
        .iter()
        .any(|r| matches!(r.kind, RouteKind::Static { spa: true, .. }))
    {
        o.push_str(&spa_hardening_locations(false, false));
    }
    o.push_str("\n    # ── 多路由（按前缀长度降序；`^~` 保证不被正则抢走）──\n");
    // 路径级限速规则（048）：前缀 → (zone 名, burst 参数)。zone 名派生与
    // render_waf_http / render_waf_server 共用 `uri_rate_zone_name`，保证三处一致。
    let empty_rules: Vec<crate::traits::UriRateRule> = Vec::new();
    let waf_rules: &[crate::traits::UriRateRule] =
        spec.waf.as_ref().map(|w| w.uri_rate_rules.as_slice()).unwrap_or(&empty_rules);
    let ur_map: Vec<(String, String, String)> = waf_rules
        .iter()
        .map(|r| {
            let zone = uri_rate_zone_name(&waf_token(&spec.server_names), r.prefix.as_str());
            let burst = if r.burst > 0 {
                format!(" burst={}", r.burst)
            } else {
                String::new()
            };
            (r.prefix.clone(), zone, burst)
        })
        .collect();
    let ur_inject = |o: &mut String, prefix: &str| {
        for (rp, zone, burst) in &ur_map {
            if rp.as_str() == prefix {
                o.push_str(&format!("        limit_req zone={zone}{burst} nodelay;\n"));
            }
        }
    };
    for r in routes.sorted() {
        o.push_str(&format!("\n    # {} → {:?}\n", r.prefix, r.kind));
        match &r.kind {
            RouteKind::Static { spa, root } => {
                o.push_str(&format!("    location ^~ {} {{\n", r.prefix));
                // 路由级 root：覆盖 server 级站点 root（须为空或经 apply 约束到 site_root 内）。
                // 不填则继承 server root——最常见：整站一个根目录，各静态子路径共用。
                if let Some(rv) = root {
                    o.push_str(&format!("        root {};\n", rv));
                }
                if *spa {
                    o.push_str("        try_files $uri $uri/ /index.html;\n");
                } else {
                    o.push_str("        try_files $uri $uri/ =404;\n");
                }
                // 路径级限速（048）：前缀恰好匹配某条规则时追加 limit_req
                ur_inject(&mut o, r.prefix.as_str());
                o.push_str("    }\n");
            }
            RouteKind::Proxy { upstreams } => {
                let target = route_proxy_target(&spec.server_names, &r.prefix, upstreams);
                o.push_str(&format!("    location ^~ {} {{\n", r.prefix));
                o.push_str(&format!("        proxy_pass {target};\n"));
                o.push_str(&format!("        proxy_connect_timeout {}s;\n", spec.proxy_connect_timeout.max(1)));
                o.push_str(&format!("        proxy_send_timeout {}s;\n", spec.proxy_send_timeout.max(1)));
                o.push_str(&format!("        proxy_read_timeout {}s;\n", spec.proxy_read_timeout.max(1)));
                o.push_str("        proxy_set_header Host $host;\n");
                o.push_str("        proxy_set_header X-Real-IP $remote_addr;\n");
                o.push_str("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n");
                o.push_str("        proxy_set_header X-Forwarded-Proto $scheme;\n");
                o.push_str("        proxy_http_version 1.1;\n");
                o.push_str("        proxy_set_header Upgrade $http_upgrade;\n");
                o.push_str(&format!(
                    "        proxy_set_header Connection {};\n",
                    route_ws_var(&spec.server_names, &r.prefix)
                ));
                // 路径级限速（048）：前缀恰好匹配某条规则时追加 limit_req
                ur_inject(&mut o, r.prefix.as_str());
                o.push_str("    }\n");
            }
            RouteKind::Php { fpm, front_controller } => {
                // ⚠ 多路由下**不能**用 `location ~ \\.[Pp]hp$`：`^~` 前缀会屏蔽
                // 同级正则，那条正则永不执行 → PHP 请求落到静态处理（源码当文本下载，
                // 或404）。故改成现代框架的 front controller 形式：整个前缀交给
                // 入口脚本，由框架自己路由。这也是 Laravel/ThinkPHP 的标准部署法。
                o.push_str(&format!("    location ^~ {} {{\n", r.prefix));
                o.push_str("        include fastcgi_params;\n");
                o.push_str(&format!("        fastcgi_pass {fpm};\n"));
                o.push_str(&format!(
                    "        fastcgi_param SCRIPT_FILENAME $document_root{front_controller};\n"
                ));
                o.push_str(&format!(
                    "        fastcgi_param SCRIPT_NAME {front_controller};\n"
                ));
                // 路径级限速（048）：前缀恰好匹配某条规则时追加 limit_req
                ur_inject(&mut o, r.prefix.as_str());
                o.push_str("    }\n");
            }
        }
    }
    o
}

/// upstream 块名：由首个 server_name 派生并净化（非字母数字 → `_`）。
///
/// 必须稳定且唯一——同一台机器上多站点的 upstream 名一旦撞车，
/// nginx 会拒绝加载整份配置（`duplicate upstream`）。
/// 多路由追加 `prefix` 成分，否则同一站点的两条反代路由会撞车。
/// 必须稳定且唯一——同一台机器上多站点的 upstream 名一旦撞车，
/// nginx 会拒绝加载整份配置（`duplicate upstream`）。
pub(super) fn upstream_name(server_names: &[String]) -> String {
    let base = server_names.first().map(|s| s.as_str()).unwrap_or("site");
    let mut out = String::from("panel_");
    for c in base.chars() {
        if c.is_ascii_alphanumeric() { out.push(c); } else { out.push('_'); }
    }
    out
}

// ───────────────── WAF 规则集（编译期常量） ─────────────────
//
// 写进 nginx 配置的字符串有两条硬约束，规则集必须自我遵守（有专门的回归测试钉住）：
// ① **不含空白 / `;` / `{` / `}`**：nginx 词法器用它们切分 token 与块，出现在正则
//    里会直接破坏配置结构——所以 `{8,}` 这类量词不能用；
// ② **不含反斜杠**：nginx 把 `\x` 当转义处理，`\s` / `\.` 是否被原样传给 PCRE
//    取决于引号内外的上下文，属于**不该去赌**的实现细节。一律改用字符类表达：
//    `\.` → `[.]`、`\s` → `[[:space:]]`（POSIX 类，无转义）。
// 于是规则集加不加引号行为完全一致。

/// 恶意 / 扫描器 UA（基础档）。只挑**特征明确的工具名**——刻意不含 curl / wget /
/// python：它们是大量正常脚本与健康检查的 UA，一刀切会误杀真实流量。
pub(super) const WAF_UA_BASIC: &str = "sqlmap|nikto|acunetix|nessus|dirbuster|gobuster|wfuzz|hydra|zgrab|nuclei|masscan|w3af|whatweb";
/// 严格档追加的 UA 备选
pub(super) const WAF_UA_STRICT_EXTRA: &str = "nmap|zaproxy|owasp-zap|burpsuite|skipfish|arachni|commix|wpscan|joomscan";

/// SQL 注入关键词（基础档）：只放**低误报**模式
pub(super) const WAF_SQLI_BASIC: &str = "union[[:space:](/*]+select|information_schema|sleep[(]|benchmark[(]|load_file[(]|into[[:space:]/]+outfile|waitfor[[:space:]]+delay|updatexml[(]|extractvalue[(]";
/// 严格档追加：误报更高，故不进默认档
pub(super) const WAF_SQLI_STRICT_EXTRA: &str = "or[[:space:]]+1[[:space:]]*=1|and[[:space:]]+1[[:space:]]*=1|[[:space:]]having[[:space:]]|concat_ws[(]|[[:space:]]xp_cmdshell";

/// XSS 关键词（基础档）
pub(super) const WAF_XSS_BASIC: &str = "[<]script|javascript:|onerror[[:space:]]*=|onload[[:space:]]*=|onmouseover[[:space:]]*=|document[.]cookie|srcdoc=|%3cscript";
/// 严格档追加
pub(super) const WAF_XSS_STRICT_EXTRA: &str = "[<]iframe|[<]object|[<]embed|[<]svg|onfocus[[:space:]]*=|onclick[[:space:]]*=|alert[(]|eval[(]";

/// 路径穿越 / 本地文件读取（基础档）
pub(super) const WAF_TRAV_BASIC: &str = "[.][.]/|%2e%2e|%252e|/etc/passwd|/proc/self/|/windows/win[.]ini";
/// 严格档追加
pub(super) const WAF_TRAV_STRICT_EXTRA: &str = "[.][.]%2f|%2f%2e%2e|/etc/shadow|/root/[.]ssh";

/// 档位合成：严格档 = 基础档 + 附加备选（**只增不减**）。
///
/// 结构化拼接而不是各写一份清单：两份清单必然漂移，而漂移的方向可能是"严格档
/// 反而少了某条基础规则"——用户以为开了更严的档，实际放松了防护。
pub(super) fn waf_rules(basic: &str, extra: &str, p: WafProfile) -> String {
    match p {
        WafProfile::Basic => basic.to_string(),
        WafProfile::Strict => format!("{basic}|{extra}"),
    }
}

pub(super) fn waf_ua(p: WafProfile) -> String { waf_rules(WAF_UA_BASIC, WAF_UA_STRICT_EXTRA, p) }
pub(super) fn waf_sqli(p: WafProfile) -> String { waf_rules(WAF_SQLI_BASIC, WAF_SQLI_STRICT_EXTRA, p) }
pub(super) fn waf_xss(p: WafProfile) -> String { waf_rules(WAF_XSS_BASIC, WAF_XSS_STRICT_EXTRA, p) }
pub(super) fn waf_trav(p: WafProfile) -> String { waf_rules(WAF_TRAV_BASIC, WAF_TRAV_STRICT_EXTRA, p) }

/// 站点生效的方法白名单（第一波⑦，050 迁移）。
///
/// - 显式配置了 `method_allow`（非空）→ 用它（基础档 / 严格档都生效）；
/// - 未配置：严格档沿用默认 7 方法（保持历史行为，不改变既有站点语义），
///   基础档不限制（返回空 Vec）。
///
/// 调用方据此决定是否生成 `map $request_method` / server 级 405 / 归因链节点；
/// 空 Vec 与「不限制」一一对应，不存在"配了空列表把整站锁死"的中间态
///（API 层已拒绝空列表以外的非法值，空列表本身在校验层前规范化成未配置）。
pub(super) fn effective_method_allow(w: &WafSpec) -> Vec<&str> {
    if !w.method_allow.is_empty() {
        return w.method_allow.iter().map(String::as_str).collect();
    }
    if w.profile == WafProfile::Strict {
        return crate::traits::WAF_METHODS.to_vec();
    }
    Vec::new()
}

/// WAF 变量 / zone 名：复用 upstream 的净化规则（同一站点稳定且唯一）。
/// 多站点 zone 名撞车会让 nginx 拒绝加载**整份**配置，不只是这个站点。
pub(super) fn waf_token(server_names: &[String]) -> String { upstream_name(server_names) }

/// 多路由的 upstream 块名 / map 变量名：站点名 + prefix 派生。
///
/// prefix 的 `/` 与非字母数字统一替成 `_`，保证与 `upstream_name` 的净化规则一致；
/// 带上 prefix 是**必须的**——同一站点的 `/api` 与 `/admin` 各有多后端时，
/// 块名撞车会让 nginx 以 `duplicate upstream` 拒绝整份配置。
pub(super) fn route_upstream_name(server_names: &[String], prefix: &str) -> String {
    let base = upstream_name(server_names);
    let mut out = String::from(&base);
    for c in prefix.chars() {
        if c.is_ascii_alphanumeric() { out.push(c); } else { out.push('_'); }
    }
    out
}

/// 多路由的 WebSocket map 变量名（`$panel_x_api_ws` 形式）。
pub(super) fn route_ws_var(server_names: &[String], prefix: &str) -> String {
    format!("${}_ws", route_upstream_name(server_names, prefix))
}

/// WAF 的 **http 级**片段（`map` / `limit_req_zone` / `limit_req_status`）。
///
/// 为什么必须排在 server 之前：nginx 只在 http 上下文接受这些指令。放错位置
/// 不是"这个站点不生效"，而是 `nginx -t` 拒绝整份配置——**一个站点写错会让
/// 全机所有站点一起加载失败**。
pub(super) fn render_waf_http(
    server_names: &[String],
    w: &WafSpec,
    acl: Option<&AclSpec<'_>>,
    emit_hit: bool,
) -> String {
    let t = waf_token(server_names);
    let strict = w.profile == WafProfile::Strict;
    let mut o = String::new();

    o.push_str(&format!("# ── WAF（{}）──\n", w.profile.as_str()));
    // 每条规则一个 map：只算一次、可读，再在 server 内用
    // `if ($var) { return 403; }` 拒绝。`if` 配 `return` 是官方认可的安全用法
    // （危险的是 `if` 里配 proxy_pass / 重写）。
    o.push_str(&format!("map $http_user_agent ${t}_ua {{\n    default 0;\n    \"~*{}\" 1;\n}}\n", waf_ua(w.profile)));
    o.push_str(&format!("map $request_uri ${t}_sqli {{\n    default 0;\n    \"~*{}\" 1;\n}}\n", waf_sqli(w.profile)));
    o.push_str(&format!("map $request_uri ${t}_xss {{\n    default 0;\n    \"~*{}\" 1;\n}}\n", waf_xss(w.profile)));
    o.push_str(&format!("map $request_uri ${t}_trav {{\n    default 0;\n    \"~*{}\" 1;\n}}\n", waf_trav(w.profile)));

    // 方法白名单（第一波⑦）：显式配置（基础档也可配）或严格档默认都生成；
    // 基础档未配置时不生成，保持历史行为（不限制方法）。
    let method_allow = effective_method_allow(w);
    if !method_allow.is_empty() {
        // 非白名单方法一律 405。`default 1` + 逐个放行，比列黑名单安全：
        // 将来 nginx 支持新方法时默认仍是拒绝。
        //
        // ⚠ 只按 `WAF_METHODS` 全集过滤渲染，不直接拼接站点配置里的字符串：
        //   DB 被手工改过 / 存量脏数据里若混进带空白或 `;` 的"方法名"，直接
        //   拼进配置就是注入面。渲染层按编译期全集过一遍是最后一道防线。
        let mut m = format!("map $request_method ${t}_method {{\n    default 1;\n");
        for name in crate::traits::WAF_METHODS {
            if method_allow.contains(&name) {
                m.push_str(&format!("    {name} 0;\n"));
            }
        }
        m.push_str("}\n");
        o.push_str(&m);
    }
    if strict {
        // 空 UA：不少扫描器连 UA 都不发。同时列 "" 与 "-"——nginx 在请求头缺失时
        // 把变量取值为 "-"（不是空串），两个都写上就不必依赖具体版本的细节。
        o.push_str(&format!(
            "map $http_user_agent ${t}_noua {{\n    default 0;\n    \"\" 1;\n    \"-\" 1;\n}}\n"
        ));
    }

    // ── 归因链（P1-6b/6a）：把「命中哪条规则」收敛成单个变量 ──
    //
    // 只在开了独立 access log 时生成（`emit_hit`）：没有日志就没有读者，
    // 整条链纯属噪声。
    //
    // 每条规则一跳：输入是上一步产出的标签，输出「已有标签就保持，否则本规则命中则
    // 打本规则的标签」。第一条命中的规则胜出，与原来一排 `if ... return` 的先后顺序
    // 语义一致（原来靠 if 的书写顺序决定谁先返回）。
    //
    // ⚠ 链上的值域**只有**「空串（未命中）」和「标签」两种，绝不允许出现 0/1：
    //   规则 map 输出的是 0/1，所以第一跳负责把 0/1 规整成 ""/标签，往后各跳只看
    //   「非空/空」。若让中间跳保留 0/1，那么「前几条都没命中」时默认分支会把 "1"
    //   一路传下去，第四跳就会把任何请求都误判成命中路径穿越。
    //
    // ⚠ 为什么把判定搬进 map、而不像 P1-6b 那样在每条 `return` 前 `set`：
    //   观察模式要求「命中也放行，但日志里仍看得出命中了什么」。`set` 只能写在
    //   `if {}` 里，而 `if` 一旦不带 `return` 就退化成 rewrite 阶段的条件赋值，
    //   还会引入 nginx 经典的 if/location 陷阱。让 `$fw_hit` 成为**惰性变量**之后，
    //   serve 阶段只剩一件可替换的事：拦，还是只记。nginx 的 map 在被引用时才展开，
    //   所以未命中的请求不会为这条链付出解析开销。
    //
    // 每跳一句：`map <上一步> <本步> { default "<上一步>"; "1" "<标签>"; }`
    // 第一跳的输入是 0/1 规则变量，故 default 为 ""（未命中）；其余各跳的输入已是
    // 「标签或空串」，default 透传即可——传下来的空串继续交给下一跳判本规则。
    let mut step = |line: String| {
        if emit_hit { o.push_str(&line); }
    };
    step(format!("map ${t}_ua ${t}_hit1 {{ default \"\"; \"1\" \"waf_ua\"; }}\n"));
    step(format!("map ${t}_hit1 ${t}_hit2 {{ default \"${{{t}_hit1}}\"; \"1\" \"waf_sqli\"; }}\n"));
    step(format!("map ${t}_hit2 ${t}_hit3 {{ default \"${{{t}_hit2}}\"; \"1\" \"waf_xss\"; }}\n"));
    step(format!("map ${t}_hit3 ${t}_hit4 {{ default \"${{{t}_hit3}}\"; \"1\" \"waf_trav\"; }}\n"));
    // 敏感文件四条：**直接内联正则**，与 render_deny_locations 共用同一份常量。
    //
    // ⚠ 源变量必须是 `$uri`（与拦截侧一致），不能用 `$request_uri`：后者含查询串
    //   且不解码，`/[.]` 与扩展名锚定都会失准——实测表现为「页面返回 403，
    //   日志里归因却是空」。
    //
    // 每条的形态：`map $uri <var> { default ""; "~<re>" "<标签>"; }`，只回答
    // 「这条规则命中了吗」；再由下面一跳把它并进主链。不用「map 里直接引用另一个
    // 变量」的写法——map 的右值默认是**字面量**，要引用变量必须整串写成 `$var`，
    // 混进 "" 或其它字符就会被当成普通文本（静默输出变量名而非值）。
    let _ = &mut step;
    // 生成「这条规则命中了吗」的 map + 并入主链的两个 map（返回文本，由 step 落盘）
    let rule = |from: &str, to: &str, tag: &str, re: &str, ci: bool| -> (String, String) {
        let m = if ci { "~*" } else { "~" };
        (
            format!("map $uri ${t}_deny_{to} {{ default \"\"; \"{m}{re}\" \"{tag}\"; }}\n"),
            // 并进主链：已有标签就保持，否则用本条规则的结果
            format!("map ${t}_{from} ${t}_{to} {{ default \"${{{t}_{from}}}\"; \"\" \"${{{t}_deny_{to}}}\"; }}\n"),
        )
    };
    // 主链此时在 hit4。「default 上一步 + 空串时取 deny 结果」正是「WAF 优先」的
    // 语义：WAF 命中的请求 hit4 已非空，敏感文件结果被忽略；反之才取敏感文件标签。
    for (from, to, tag, re, ci) in [
        ("hit4", "hit5", "waf_hidden", DENY_HIDDEN, false),
        ("hit5", "hit6", "waf_repo", DENY_REPO, true),
        ("hit6", "hit7", "waf_backup", DENY_BACKUP, true),
    ] {
        let (a, b) = rule(from, to, tag, re, ci);
        step(a);
        step(b);
    }
    if strict {
        let (a, b) = rule("hit7", "hit8", "waf_path", DENY_DIRS, true);
        step(a);
        step(b);
    } else {
        // 基础档没有目录类规则：把主链原样带到 hit8，保持后续编号一致
        step(format!("map ${t}_hit7 ${t}_hit8 {{ default \"${{{t}_hit7}}\"; }}\n"));
    }
    // 严格档的空 UA 规则。⚠ 输入是 0/1 规则变量（不是标签），故必须像敏感文件
    // 那样先单独出一个「命中了吗」的 map 再并入——直接写 `"1" "waf_noua"` 永远
    // 不命中，因为进入这一跳的已经是「标签或空串」，不会再有 "1"。
    let extra = |from: &str, to: &str, tag: &str, src: &str| -> (String, String) {
        (
            format!("map {src} ${t}_x_{to} {{ default \"\"; \"1\" \"{tag}\"; }}\n"),
            format!("map ${t}_{from} ${t}_{to} {{ default \"${{{t}_{from}}}\"; \"\" \"${{{t}_x_{to}}}\"; }}\n"),
        )
    };
    if strict {
        let (a, b) = extra("hit8", "hit9", "waf_noua", &format!("${t}_noua"));
        step(a);
        step(b);
    } else {
        step(format!("map ${t}_hit8 ${t}_hit9 {{ default \"${{{t}_hit8}}\"; }}\n"));
    }
    // 方法白名单（第一波⑦）：基础档显式配置时也会生成 `${t}_method`，故这里
    // 不能再看 strict，而看本次是否真的生成了该 map——否则基础档自定义白名单
    // 拦了 405，日志归因却是空的。
    if !method_allow.is_empty() {
        let (a, b) = extra("hit9", "hit10", "waf_method", &format!("${t}_method"));
        step(a);
        step(b);
    } else {
        step(format!("map ${t}_hit9 ${t}_hit10 {{ default \"${{{t}_hit9}}\"; }}\n"));
    }
    step(format!("map ${t}_hit10 ${t}_wafhit {{ default \"${{{t}_hit10}}\"; }}\n"));
    // ⚠ 最终变量名按站点派生，**不能**用全局的 `$fw_hit`：`map` 定义在 http 作用域，
    // 同机多站点各写一份同名 map，后加载的会静默覆盖前面的（`nginx -t` 不报错），
    // 于是 A 站请求被 B 站的规则链求值、两边日志归因全错。`${t}_fw_hit` 里的 t 由
    // 站点净化名派生，天然唯一。
    //
    // 若站点配了 IP ACL，`${t}_fw_hit` 由 render_ip_acl_maps 生成（它把 WAF 结果
    // `${t}_wafhit` 与 ACL 判定合并）；没配 ACL 时才在这里定型。
    //
    // ⚠ 定型与 `acl` 无关、只由 `emit_hit` 决定：没开 access log 时整条归因链都
    //   不该生成（没有读者），若仍定型 `${t}_fw_hit`，配置里就多出一条永远没人读
    //   的 map——`nginx -t` 不报错，但它会让人误以为归因在工作。
    if emit_hit && acl.is_none() {
        o.push_str(&format!("map ${t}_wafhit ${t}_fw_hit {{ default \"${{{t}_wafhit}}\"; }}\n"));
    }

    if let Some(r) = w.rate_per_sec {
        // 10m 共享内存约记住 16 万个 IP。rate 必须 ≥1——nginx 会拒绝 rate=0r/s。
        o.push_str(&format!("limit_req_zone $binary_remote_addr zone={t}_rl:10m rate={r}r/s;\n"));
        // 默认超限返回 503，语义上应是 429（Too Many Requests）：503 会让监控
        // 误判成"服务挂了"，而实际只是这个客户端被限流。
        o.push_str("limit_req_status 429;\n");
    }
    if w.conn_max.is_some() {
        // 并发连接数与 rate 各自独立：zone 名分开，互不挤占额度。
        // 10m 与 limit_req_zone 同量级；429 而非默认 503（后者会被监控误判为宕机）。
        o.push_str(&format!("limit_conn_zone $binary_remote_addr zone={t}_conn:10m;\n"));
        o.push_str("limit_conn_status 429;\n");
    }
    // ── 429 Retry-After（第一波①）──
    // 只在**真正**可能产生 429 时生成（限速 / 并发上限 / 路径级限速至少开了一项）：
    //   - 只有拦截规则（ua/sqli/xss/trav/method/noua）的站点从不返回 429，
    //     生成这条 map + add_header 就是给每个响应都多挂一个空值头的开销；
    //   - `always` 标志是**必须**的：nginx 的 add_header 默认只对 2xx/3xx/200/204/206/3xx
    //     发送，不带 always 时 429 响应恰恰**不携带**这个头——功能直接失效。
    //   - `default ""`（空串）：非 429 响应时该头为**空值**，nginx 对空值的 add_header
    //     一律不发送，行为与"没写这条"完全一致，零副作用。
    let has_429_source = w.rate_per_sec.is_some() || w.conn_max.is_some() || !w.uri_rate_rules.is_empty();
    if has_429_source {
        o.push_str(&format!("map $status ${t}_retry {{ default \"\"; 429 \"1\"; }}\n"));
    }
    // ── 按 URI 路径的细粒度限速（第一波④）──
    // 每条规则一个独立 zone（与整站 `{t}_rl` 互不挤占额度）：zone 名带上 prefix
    // 派生（`route_upstream_name` 同一条净化规则——站点净化名 + 前缀非字母数字
    // → `_`），跨站点唯一——同机两个站点都配 `/api` 也不撞车。server 级对应的
    // `location ^~` 在 render_waf_server 里生成（同一套 zone 名派生）。
    for r in &w.uri_rate_rules {
        let zone = uri_rate_zone_name(&t, &r.prefix);
        o.push_str(&format!(
            "limit_req_zone $binary_remote_addr zone={zone}:10m rate={}r/s;\n",
            r.rate_per_sec
        ));
    }
    o.push('\n');
    o
}

/// 站点的 access log 格式定义（http 级）。
///
/// ⚠ **`log_format` 只能出现在 http 上下文**。写进 server 块会让 `nginx -t`
/// 以 `"log_format" directive is not allowed here` 直接 emerg，拒绝加载**整份**
/// 配置——一个站点开了独立日志，全机所有站点一起挂。这是实际踩过的坑：单测只
/// 断言「输出里有这段字符串」，不看它在 server 块内还是外，于是测试全绿而
/// 真机配置加载失败。
///
/// 格式名 / 归因变量名都按站点净化名派生：`log_format` 是全机共享的定义，
/// 两个站点重名会让 nginx 报 duplicate（同样整份配置挂掉）。
pub(super) fn render_log_format(server_names: &[String]) -> String {
    let base = upstream_name(server_names);
    format!(
        "log_format {base}_hit '$remote_addr - $remote_user [$time_local] \"$request\" '\n                   '$status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" \"${base}_fw_hit\"';\n"
    )
}

/// 站点的 IP ACL 视图（仅渲染归因 map 时用到）。
/// 借用原字段，避免为了传参而复制两份名单。
pub(super) struct AclSpec<'a> {
    pub allow: Option<&'a [String]>,
    pub deny: Option<&'a [String]>,
}

impl<'a> AclSpec<'a> {
    /// 从站点配置里取非空的 ACL；两种模式都没配时返回 `None`。
    /// 白名单优先：`ip_allow` 非空时 `ip_deny` 被忽略（与渲染处同一条互斥规则）。
    pub fn from_spec(spec: &'a SiteSpec) -> Option<Self> {
        let allow = spec.ip_allow.as_deref().filter(|l| !l.is_empty());
        if allow.is_some() {
            return Some(Self { allow, deny: None });
        }
        let deny = spec.ip_deny.as_deref().filter(|l| !l.is_empty());
        deny.map(|d| Self { allow: None, deny: Some(d) })
    }
}

/// IP ACL 的**归因 map**（P1-6b）。
///
/// 为什么不能像最初那样写 `set $fw_hit "ip_allow";`：`set` 在 server 级是无条件
/// 执行的——白名单里**被放行**的正常请求也会被标记成 `ip_allow` 并写进 access log，
/// 采集器随即把它当拦截事件，威胁日志变成一堆假告警（实测确认：允许的请求返回
/// 404，日志里照样是 `hit="ip_allow"`）。归因必须**只落在被拒的请求**上。
///
/// 语义与 nginx 的 `allow/deny` 严格对齐：
/// - 白名单模式：默认标签 `ip_allow`（名单外＝被拒），名单内清零
/// - 黑名单模式：默认空，名单内打 `ip_deny`
///
/// `prev` 是 WAF 链算出的标签：ACL 优先，WAF 标签只在 ACL 未命中时透传。
pub(super) fn render_ip_acl_maps(server_names: &[String], prev: &str, acl: &AclSpec<'_>) -> String {
    let t = waf_token(server_names);
    let mut o = String::new();
    o.push_str(&format!(
        "# ── IP 访问控制归因（{}）──\n",
        if acl.allow.is_some() { "白名单" } else { "黑名单" }
    ));
    let var = format!("${t}_aclhit");
    if let Some(list) = acl.allow {
        o.push_str(&format!("map $remote_addr {var} {{\n    default \"ip_allow\";\n"));
        for ip in list { o.push_str(&format!("    \"{}\" \"\";\n", ip.trim())); }
        o.push_str("}\n");
    } else if let Some(list) = acl.deny {
        o.push_str(&format!("map $remote_addr {var} {{\n    default \"\";\n"));
        for ip in list { o.push_str(&format!("    \"{}\" \"ip_deny\";\n", ip.trim())); }
        o.push_str("}\n");
    }
    // 合并：ACL 判定出标签时用它，否则透传 WAF 的结果
    o.push_str(&format!(
        "map {var} ${t}_fw_hit {{ default \"{prev}\"; \"ip_allow\" \"ip_allow\"; \"ip_deny\" \"ip_deny\"; }}\n"
    ));
    o
}

/// WAF 的 **server 级**片段（拦截判定 + 限速 + 隐藏文件拒绝）。
///
/// 归因（`$fw_hit`）不再写在这里：它是 http 级 `map` 链惰性算出来的（见
/// `render_waf_http`），因此**不依赖 access log 是否开启**——没开独立日志时
/// 变量只是没人读，不会产生任何配置副作用。
///
/// ⚠ `observe == true` 时本函数**一条 `return` 都不生成**：命中只体现在日志里，
/// 请求照常放行。但限速 / 并发连接上限仍然生效——那两条是资源边界，不是"拦截
/// 规则"，放开它们等于给自己开 DoS 口子。
pub(super) fn render_waf_server(server_names: &[String], w: &WafSpec) -> String {
    let t = waf_token(server_names);
    let strict = w.profile == WafProfile::Strict;
    let mut o = String::new();

    if w.observe {
        o.push_str("\n    # ── WAF 观察模式：命中只记日志，不拦截 ──\n");
        // 即使不拦，也要让 `$fw_hit` 被求值——nginx 的 map 是惰性的，只定义不引用
        // 就永远不会计算，日志里读到的却是这个变量（变量被 log_format 引用时会
        // 求值，但显式 `set` 一份更容易在读配置时确认"这条链真的接上了"）。
        // 代价：每条请求多一次 set，可忽略。
        o.push_str("    set $fw_observe \"1\";\n");
    } else {
        o.push_str("\n    # ── WAF 拦截（命中即拒）──\n");
        o.push_str(&format!("    if (${t}_ua)     {{ return 403; }}\n"));
        o.push_str(&format!("    if (${t}_sqli)   {{ return 403; }}\n"));
        o.push_str(&format!("    if (${t}_xss)    {{ return 403; }}\n"));
        o.push_str(&format!("    if (${t}_trav)   {{ return 403; }}\n"));
        if strict {
            o.push_str(&format!("    if (${t}_noua)   {{ return 403; }}\n"));
        }
        // 方法白名单（第一波⑦）：基础档显式配置时同样生成 405 拦截；
        // 判定与 http 级 map 同源（`effective_method_allow` 非空）。
        if !effective_method_allow(w).is_empty() {
            o.push_str(&format!("    if (${t}_method) {{ return 405; }}\n"));
        }
    }
    if let Some(_r) = w.rate_per_sec {
        o.push_str(&format!("    limit_req zone={t}_rl burst={} nodelay;\n", w.burst));
    }
    if let Some(n) = w.conn_max {
        o.push_str(&format!("    limit_conn {t}_conn {n};\n"));
    }
    // 空闲连接超时（第一波⑤，049）：server 级 keepalive_timeout 覆盖 nginx 默认 75s。
    //
    // ⚠ 为什么放 server 级而不是 http 级：`keepalive_timeout` 在 http / server /
    // location 三个上下文都合法，但 http 级是全机共享的一份——多站点合并在同一
    // nginx 配置里时，A 站设 10s、B 站设 300s 会互相覆盖（后写生效或重复指令
    // 被拒）。server 级天然跟着站点走，互不干扰，与 `limit_conn` / `limit_req`
    // 的 server 级落点一致。
    //
    // ⚠ 语义边界：keepalive_timeout 只回收「已完成响应、处于 keep-alive 空闲」
    // 的连接，**不**限制正在慢慢发请求头的 Slowloris（那是 client_header_timeout
    // 的职责，由 nginx 默认配置兜底）。它防的是「建立后长期不用的长连接占着
    // worker 配额」，与 limit_conn（同时多少连接）、limit_req（多快发请求）三者正交。
    if let Some(n) = w.conn_idle_timeout {
        o.push_str(&format!("    keepalive_timeout {n}s;\n"));
    }
    // 429 响应附带 Retry-After: 1（与 http 级 `${t}_retry` map 配对；只要存在
    // 任何 429 来源就生成，见 render_waf_http）。`always` 必须——没有它 nginx
    // 对 429 状态码根本不发 add_header，功能形同虚设。
    let has_429_source = w.rate_per_sec.is_some() || w.conn_max.is_some() || !w.uri_rate_rules.is_empty();
    if has_429_source {
        o.push_str(&format!("    add_header Retry-After ${t}_retry always;\n"));
    }
    // ── 按 URI 路径的细粒度限速（第一波④，048）──
    // 每条规则一个独立 zone（`limit_req_zone` 在 http 级，见 render_waf_http），
    // 渲染成 location 级 `limit_req`——与整站 `limit_req` 互不挤占额度：
    // 全局 50r/s + `/download` 10r/s 时，下载路径走自己的 10r/s，其余路径走全局。
    //
    // ⚠⚠ **必须用 `location ^~`（前缀匹配），不能用 `location ~`（正则）**：
    // nginx 的 location 优先级是「`=` > 前缀 `^~` > 正则 > 普通前缀」，正则
    // location 会**抢走** `^~` 本该命中的请求（正则一旦匹配就跳过前缀继续），
    // 且正则里 `.` `/` 需要转义，多写一处少写一处都是静默漂移。前缀 `^~` 一旦
    // 命中就永不再走正则——这是让「路径规则」与「正则 WAF/deny 规则」各走各的
    // 唯一干净写法。
    //
    // zone 名按 prefix 净化派生（与 `route_upstream_name` 同一条净化规则）：
    // 同一站点两条规则、或多站点同名 prefix，一旦 zone 名撞车 nginx 会拒绝加载
    // 整份配置（duplicate zone）——带上站点名（`waf_token`）天然唯一。
    if !w.uri_rate_rules.is_empty() {
        o.push_str("    # ── 按路径限速（048：每条规则一个 zone，与整站限速互不挤占）──\n");
    }
    for r in &w.uri_rate_rules {
        let zone = uri_rate_zone_name(&t, &r.prefix);
        let burst_arg = if r.burst > 0 {
            format!(" burst={}", r.burst)
        } else {
            String::new()
        };
        // prefix = "/"（兜底）时 `location ^~ /` 等价于 `location /`（兜底），
        // 与站点已有的 `location / { … }` 不冲突：nginx 允许同一 server 内
        // 多个 `location /`（最后一条生效）——但**必须**让面板渲染的那条
        // 排在最后，否则用户自定义 location 会把它盖掉。render_nginx 的调用
        // 顺序保证 WAF 片段在 location 之前（http 级）/ server 级在 location
        // 之前插入，故兜底规则的 `location ^~ /` 放在 server 块尾部即可。
        o.push_str(&format!(
            "    location ^~ {} {{\n        limit_req zone={}{} nodelay;\n    }}\n",
            r.prefix, zone, burst_arg
        ));
    }

    o
}

/// 路径级限速 zone 名：`{waf_token}_ur_<净化后 prefix>`。
///
/// 净化规则与 `route_upstream_name` 一致（非字母数字 → `_`），带上站点净化名
/// 保证跨站点唯一（同机两个站点都配 `/api` 也不撞车）。
fn uri_rate_zone_name(t: &str, prefix: &str) -> String {
    let mut out = String::from(t);
    out.push_str("_ur");
    for c in prefix.chars() {
        if c.is_ascii_alphanumeric() { out.push(c); } else { out.push('_'); }
    }
    out
}

/// 敏感文件拒绝的**四条正则**（唯一事实源）。
///
/// 既用于 server 级 `if`（真正拦截），也用于 http 级 `map`（归因链）——
/// 两边共用同一份字符串，避免「改了拦截规则忘了改归因」：那种漂移是静默的，
/// 日志里明明被拒却显示"未归因"，排查时极难定位到是哪个环节漏了。
///
/// ⚠ 一律作用于 **`$uri`**（已解码、不含查询串），不是 `$request_uri`：
/// 扩展名锚定 `$` 才对得上，否则 `/a.sql?x=1` 会漏。归因 map 必须用同一个变量，
/// 否则会出现「拦了却归因为空」或「拦了却归因成别的规则」。
pub(super) const DENY_HIDDEN: &str = "/[.](?!well-known/)";
pub(super) const DENY_REPO: &str = "/[.](git|svn|hg)(/|$)";
pub(super) const DENY_BACKUP: &str = "[.](sql|bak|old|orig|swp|save|tar|gz|tgz|zip|7z|rar)$";
pub(super) const DENY_DIRS: &str = "^/(config|conf|configs|logs?|backup|backups|dumps?|db|database)(/|$)";

/// 敏感文件拒绝规则。**默认站点就有，不依赖 WAF**。
///
/// 为什么单独抽出来、不做成 WAF 的一部分：WAF 是「可选的额外防护」，而
/// `.git` / `.env` / `*.sql` 这类文件一旦能被下载走，老 CMS 源码与数据库
/// 凭据就直接公开——这是**默认就该堵**的口子，不该等用户想起来开 WAF。
///
/// ⚠ **`/.well-known` 必须放行**：ACME http-01 的挑战文件就落在这里，
/// 一刀切会把证书签发/续期打死——"顺手加的一条规则让线上证书过期"是最难
/// 排查的那类事故（且表现为"证书莫名过期"，与本规则毫无字面关联）。
///
/// `strict` 仅在 WAF 严格档追加「目录类」规则：默认档只挡文件（误杀面极小），
/// 目录名匹配面大（`logs` / `backup` 这类名字在真实项目里很常见），故归严格档。
pub(super) fn render_deny_locations(strict: bool) -> String {
    let mut o = String::new();
    o.push_str("\n    # ── 敏感文件拒绝（默认生效，无需开启任何防护）──\n");
    // ⚠ 本段**不受 WAF 观察模式影响**：`.env` / `*.sql` / `.git` 一旦能被下载走就是
    // 确定的信息泄露，不存在"先观察几天"的余地——放行等于把凭据敞开。观察模式只
    // 作用于 WAF 关键词规则（可能有误杀的那部分）。归因标签（waf_hidden 等）由
    // http 级 map 链给出，这里不必 set。
    // ⚠⚠ **必须用 server 级 `if`，不能用 `location ~` 正则**——这是本项目踩过的
    // 一个真坑（多路由上线后 `/.env` 直接 200 下载走源码）：
    //   nginx 的 location 优先级是「`=` > 前缀 `^~` > 正则 > 普通前缀」，
    //   而多路由的每条路由都是 `location ^~ /xxx`。前缀一旦 ^~ 就**永不再走正则**，
    //   于是 `location ^~ /` 命中 `/.env` 后，deny 的正则 location 被彻底跳过。
    // `if ($uri ~ …) { return 403; }` 在 rewrite 阶段执行、**早于 location 匹配**，
    // `^~` 拦不住它 —— 这是唯一能同时覆盖「静态/反代/PHP/多路由」四种站点的位置。
    // nginx 官方明确：`if` 里只用 `return` 是安全的（不要在 if 里放 proxy_pass 等）。
    //
    // 用 `$uri`（已解码、不含查询串）而非 `$request_uri`（含 ?query）：扩展名锚定 `$`
    // 才对得上，否则 `/a.sql?x=1` 会漏。
    //
    // ⚠ **`(?!)` 前面刻意不加 `^` 锚点**——要拦的是**任意层级**的隐藏文件。
    //   写成 `^/[.]` 时只拦顶层：`/admin/.env`、`/api/.env` 全部漏过（多路由让站点
    //   有了子路径，这个漏洞才暴露；实测 `/admin/.env` 直接返回了文件内容）。
    //   不加锚点后 `/[.]` 匹配任意位置的 `/.`，而 `/a.b.c` 这类正常名不受影响
    //   （`.` 前面是字母而非 `/`）。
    //   `(?!)` 是 PCRE 否定前瞻：放行 `/.well-known/`（ACME http-01 挑战文件落在这里，
    //   一刀切会把证书签发/续期打死，且症状是「证书莫名过期」，与本规则毫无字面关联）。
    o.push_str(&format!("    if ($uri ~ \"{DENY_HIDDEN}\") {{ return 403; }}\n"));
    // 版本库目录：同样**不加 `^` 锚点**，覆盖任意层级（`/x/.git/config` 也拦）。
    // 上一条 `"/[.]"` 已能拦 `/.git/…`，但拦不住 `/x/.git/…`，故这条针对目录名。
    o.push_str(&format!("    if ($uri ~* \"{DENY_REPO}\") {{ return 403; }}\n"));
    // 备份与编辑器残留：正常站点不需要对外提供这些
    o.push_str(&format!("    if ($uri ~* \"{DENY_BACKUP}\") {{ return 403; }}\n"));
    if strict {
        o.push_str(&format!("    if ($uri ~* \"{DENY_DIRS}\") {{ return 403; }}\n"));
    }
    o
}

/// ACME http-01 挑战路径：**在反代/PHP 站点也必须存在**。
///
/// 面板签发 ACME 证书时用 `certbot --webroot -w <站点根目录>`，挑战文件落在
/// `<站点根>/.well-known/acme-challenge/`。但反代站点只有一个
/// `location / { proxy_pass … }`——它会把挑战请求**也转给后端**，于是 certbot
/// 拉不到 token、签发静默失败（面板侧只看到"任务失败"，用户看不到原因）。
///
/// 用 `^~` 前缀匹配是关键：nginx 的 location 优先级是
/// 「精确 `=` > 前缀（`^~`）> 正则 > 普通前缀」，`^~` 一旦命中就**不再走正则**，
/// 因此 WAF/deny 里的正则规则不会把挑战路径抢走。
///
/// 只发这一条、覆盖所有站点类型（含静态）：静态站点本来就能从磁盘读到，
/// 显式写出来是为了让"挑战路径不被任何 deny 规则拦"成为**配置自带的保证**，
/// 而不是依赖别处的正则恰好放行。
pub(super) fn render_acme_challenge_location(root: &std::path::Path) -> String {
    format!(
        "\n    # ── ACME http-01 挑战路径（certbot 写入 <root>/.well-known/acme-challenge/）──\n{}    location ^~ /.well-known/acme-challenge/ {{\n        root {};\n        default_type \"text/plain\";\n        try_files $uri =404;\n    }}\n",
        "",
        root.display()
    )
}

// ═════════════════════ Caddy 渲染（基础样板，方案 A） ═════════════════════
//
// **诚实边界（务必读）**：
// - 本渲染器是 caddy **核心链路样板**：覆盖最常见站点形态（Static / ReverseProxy /
//   Php / Routed）与 force_https、手动 TLS 证书，让面板在 caddy 主机上从"恒不可用"
//   变为"基础可用"。
// - **已覆盖（与 nginx 逐项对齐，全部过真机 caddy 2.11.7 validate）**：静态/反代/
//   PHP/多路由、force_https、手动 TLS + `tls_min` 版本下限 + HSTS + `tls_profile`
//   加密套件档（Go 套件名）、IP 白/黑名单、WAF 规则集（RE2/CEL 翻译）、www 跳转、
//   多域名、Basic Auth、伪静态 preset、Routed-Php `front_controller`、反代
//   `lb_policy` + 超时、站点独立访问/错误日志、caddy 原生 `custom_conf` 透传。
// - **未覆盖**（唯一一项）：WAF **限速**。标准 caddy 官方构建**不注册** `rate_limit`
//   指令，输出它会让 `caddy validate` 拒绝**整份**配置、连带全机站点加载失败。第三方
//   `caddy-ratelimit` 模块提供该指令，但那要求用户换自定义构建——故渲染器**不输出**
//   rate_limit，仅在有该字段配置时留注释说明（见 [`render_caddy_waf`]）。
//   ⚠ 上面这份清单与 [`render_caddy`] 写进 Caddyfile 的两行注释**必须一致**——后者
//   是用户真能看见的版本，前端 `isCaddy` 置灰也照它逐项对齐。改任何一侧都要同步
//   另一侧与前端，否则就是「前端置灰了但后端其实已实装」这类静默失真。
// - **真机验证**：`render` 是纯函数（有黄金单测）；`validate`(`caddy validate`) /
//   `reload`(`caddy reload`) 经 `ci/fetch-caddy.sh` 下载的 caddy 2.11.7 真机验证过
//   （`CADDY_BIN` 指向二进制）。能力位按 `caddy` 二进制存在性诚实判定。
//
// Caddyfile 用 **tab 缩进**（caddy 官方风格）。`{host}`/`{uri}`/`{path}` 等是 caddy
// 占位符（快捷指令），在 format! 字符串里必须写成 `{{...}}` 转义。

/// caddy 主配置文件路径（reload 用）。caddy reload 必须指向**主配置**（含 import），
/// 与 nginx `-s reload` 自动找主配置不同。
pub(super) fn caddy_main_conf() -> std::path::PathBuf {
    std::path::PathBuf::from("/etc/caddy/Caddyfile")
}

/// nginx 风格 fpm 地址 → caddy `php_fastcgi` 接受的 upstream。
/// nginx: `unix:/run/php/fpm.sock` 或 `127.0.0.1:9000`；
/// caddy: `unix//run/php/fpm.sock`（**双斜杠**，caddy 网络地址语法）或 `127.0.0.1:9000`。
/// 只改 unix socket 前缀，host:port 原样透传。
pub(super) fn caddy_fpm_upstream(fpm: &str) -> String {
    match fpm.strip_prefix("unix:") {
        Some(path) => format!("unix/{path}"),
        None => fpm.to_string(),
    }
}

/// caddy 站点地址列表（多域名逗号分隔）。
/// `exclude` 剔除 www 跳转的来源域（两块争同一主机会让 caddy 报警）；`force_http`
/// 强制 http scheme（force_https 重定向块用）。有手动证书 → `https://`（监听 443，
/// 配 `tls cert key`）；无证书 → `http://[:port]`（**绝不**产出 https 监听——同 nginx
/// 纪律：无证书的 https 毫无意义，且 caddy 会因缺证书/ACME 失败而起不来）。
pub(super) fn caddy_site_addrs(spec: &SiteSpec, exclude: &[String], force_http: bool) -> String {
    let names: Vec<String> = spec.server_names.iter()
        .filter(|n| !exclude.iter().any(|e| e == *n))
        .cloned()
        .collect();
    // 全被 exclude（极端：单域名且正是跳转来源域）时兜底用首个域名，别产出空地址。
    let names = if names.is_empty() {
        vec![spec.server_names.first().cloned().unwrap_or_else(|| "site".into())]
    } else {
        names
    };
    let has_tls = !force_http && spec.tls_cert.is_some() && spec.tls_key.is_some();
    let port = spec.listen.iter().copied().find(|p| *p != 443).unwrap_or(80);
    names.iter()
        .map(|n| {
            if has_tls {
                format!("https://{n}")
            } else if port == 80 {
                format!("http://{n}")
            } else {
                format!("http://{n}:{port}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// TLS 版本下限 → caddy `protocols` 列表（caddy 用小写 `tls1.2` 形式）。
/// ⚠ caddy v2 **最低只支持 tls1.2**，故 `TLSv1`/`TLSv1.1` 下限如实回落 tls1.2
/// （配了更低也不会生效——明确回落比静默撒谎好）。**caddy 不开放加密套件配置**
/// （自行策划安全套件），故 `tls_profile` 在 caddy 上无对应项、被有意忽略
/// （nginx 才分 compat/modern/strict 三档）。
pub(super) fn caddy_tls_protocols(min: Option<&str>) -> &'static str {
    match min.unwrap_or("TLSv1.2") {
        "TLSv1.3" => "tls1.3",
        _ => "tls1.2 tls1.3",
    }
}

/// 加密套件档位（020）→ caddy `ciphers` 的 **Go 套件名**列表。
///
/// ⚠ 必须用 Go 的 `TLS_*` 名（不是 nginx/OpenSSL 的 `ECDHE-RSA-...`）：caddy 的
/// tls app 底层是 Go crypto/tls，写 OpenSSL 名会被 `caddy validate` 直接拒绝
/// （`wrong cipher suite name`）。全部套件名已过真机 caddy 2.11.7 validate。
///
/// 三档语义与 nginx 侧 `tls_ciphers` 对齐：
/// - `compat`：含 ECDHE-CBC，照顾老客户端（不含 TLS_RSA_* 静态 RSA——Go 默认禁用）；
/// - `strict`：只留 ECDHE + AEAD（GCM / CHACHA20），前向保密；
/// - `modern`（默认）：ECDHE + AES-GCM + CHACHA20，覆盖面与安全性折中。
///
/// TLSv1.3 套件由 Go 自行协商、不受此列控制（同 nginx 的表达方式）。
pub(super) fn caddy_tls_ciphers(profile: Option<&str>) -> &'static str {
    match profile.unwrap_or("modern") {
        "compat" => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA \
                     TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 \
                     TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 \
                     TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "strict" => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 \
                     TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        _ => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 \
              TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 \
              TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    }
}

/// 伪静态预置模板（020）→ caddy `try_files` 的末项。
///
/// nginx 侧用 `$args` / `$query_string` 传查询串；caddy 用 `{query}` 占位符。
/// 两套框架（wordpress/typecho/discuz vs laravel/thinkphp）在 caddy 上最终都是
/// `try_files {path} {path}/ /index.php?{query}`——因为 caddy 的 query 占位符
/// 已经含完整查询串，无需区分两种拼写（nginx 的分野只是历史习惯）。
/// `custom` / `none` / 未知 → `None`（调用方不发 try_files，保持默认文件服务）。
pub(super) fn caddy_php_try_files(preset: Option<&str>) -> Option<&'static str> {
    match preset.unwrap_or("none") {
        "wordpress" | "typecho" | "discuz" | "laravel" | "thinkphp" => {
            Some("try_files {path} {path}/ /index.php?{query}")
        }
        _ => None,
    }
}

/// 负载均衡策略（021）→ caddy `lb_policy` 值。
/// nginx 三档 `round_robin` / `least_conn` / `ip_hash` 在 caddy 中都有对应
/// （`ip_hash` 官方名即 `ip_hash`，真机 validate 通过）；未知值回落 `least_conn`。
pub(super) fn caddy_lb_policy(policy: Option<&str>) -> &'static str {
    match policy.unwrap_or("least_conn") {
        "round_robin" => "round_robin",
        "ip_hash" => "ip_hash",
        _ => "least_conn",
    }
}

/// 反代超时三项（021，秒）→ caddy `transport http` 子指令。
/// nginx `proxy_connect_timeout` → `dial_timeout`（建连）；
/// nginx `proxy_read_timeout` → `response_header_timeout`（等首字节）；
/// nginx `proxy_send_timeout` → `write_timeout`（写请求）。
/// 负值按 1s 兜底（同 nginx 的 `.max(1)`）——绝不把 `0s`/负数带进配置。
/// `indent` = `transport` 行前的 tab 数（站点级 2、handle 内 3）。
pub(super) fn caddy_proxy_timeouts(connect: i64, send: i64, read: i64, indent: usize) -> String {
    let t = "\t".repeat(indent);
    let t2 = "\t".repeat(indent + 1);
    format!(
        "{t}transport http {{\n{t2}dial_timeout {}s\n{t2}write_timeout {}s\n{t2}response_header_timeout {}s\n{t}}}\n",
        connect.max(1), send.max(1), read.max(1)
    )
}

/// 渲染 caddy 站点块（纯函数，黄金单测）。
/// caddy 的 SPA 回退块：**语法修正 + 资产 404 化**（已用 caddy 2.10.0 真机验证）。
///
/// ⚠⚠ 原写法 `file_server { try_files ... }` **caddy 直接拒绝解析**：
/// `parsing caddyfile tokens for 'file_server': unknown subdirective 'try_files'`。
/// `try_files` 是**独立的 site 级指令**，与 `file_server` 平级，不是它的子指令。
/// 也就是说改前生成的 caddy 配置**根本加载不了**——caddy 路径从未真跑过，
/// 这条语法错误在"静态审查 + 黄金单测"下活了下来。
///
/// 资产 404 化：缺失的 `/missing.js` 会拿到 `200 + text/html`（caddy 实测，与
/// nginx 同坑，见 [`spa_hardening_locations`]）。用 `@assets` 命名匹配器分流——
/// 资产只走 `file_server`（缺失即 404），其余才走 `try_files` 回退。
///
/// 空目录无需像 nginx 那样加守卫：caddy 的 try_files 末项不存在时直接 404，
/// 不会内循环（实测 `/` 与深链均为 404）。
///
/// `depth`：tab 缩进深度（站点级传 1）。
fn caddy_spa_block(depth: usize) -> String {
    let t = "\t".repeat(depth);
    let t1 = "\t".repeat(depth + 1);
    let mut o = String::new();
    o.push_str(&format!(
        "{t}@assets path_regexp \\.(js|css|mjs|map|json|woff2?|ttf|eot|png|jpe?g|gif|svg|ico|webp|txt|pdf)$\n"
    ));
    o.push_str(&format!("{t}handle @assets {{\n{t1}file_server\n{t}}}\n"));
    o.push_str(&format!(
        "{t}handle {{\n{t1}try_files {{path}} {{path}}/ /index.html\n{t1}file_server\n{t}}}\n"
    ));
    o
}

pub(super) fn render_caddy(spec: &SiteSpec) -> String {
    let has_tls = spec.tls_cert.is_some() && spec.tls_key.is_some();
    let mut out = String::new();
    out.push_str("# 由 ForkPanel 自动生成（caddy 托管中：保存并应用会覆盖）。\n");
    out.push_str("# 已覆盖：静态/反代/PHP/多路由 + force_https + 手动TLS(protocols) + HSTS + tls_profile 套件档 + IP名单 + WAF(规则集同nginx) + www跳转 + 多域名 + Basic Auth + 伪静态 preset + Routed-PHP front_controller + lb_policy/反代超时 + 站点独立日志 + custom_conf(caddy 原生)。\n");
    out.push_str("# 未覆盖（**前端据此置灰**）：WAF 限速——标准 caddy 官方构建无 rate_limit 指令，输出会让整份配置加载失败；需第三方 caddy-ratelimit 自定义构建。\n\n");

    // www ↔ 非 www 跳转（复用 nginx 的同一判定 www_pair）；命中时来源域从主块剔除
    let www = www_pair(&spec.server_names, spec.www_redirect.as_deref());
    let exclude: Vec<String> = www.iter().map(|(from, _)| from.clone()).collect();

    // ── www ↔ 非 www 跳转：独立站点块 + redir permanent（来源域已剔除，不争主机）──
    if let Some((from, to)) = &www {
        // 有证书跳 https（省一次跳转）；无证书保持 {scheme}（不把明文硬拗成 https）
        let scheme = if has_tls { "https" } else { "{scheme}" };
        out.push_str(&format!("http://{from} {{\n"));
        out.push_str(&format!("\tredir {scheme}://{to}{{uri}} permanent\n"));
        out.push_str("}\n\n");
    }

    // ── force_https + 有证书：http 整域 301 → https（{host} 占位符覆盖多域名）──
    // caddy 的自动 HTTP→HTTPS 重定向只在走 ACME 时生效；手动 `tls cert key`
    // **不会**自动重定向，需显式块。
    if spec.force_https && has_tls {
        out.push_str(&format!("{} {{\n", caddy_site_addrs(spec, &exclude, true)));
        out.push_str("\tredir https://{host}{uri} permanent\n");
        out.push_str("}\n\n");
    }

    out.push_str(&format!("{} {{\n", caddy_site_addrs(spec, &exclude, false)));

    // ── 站点独立日志（021）：caddy `log { output file <path> }`。
    // 访问日志与错误日志分两个 logger：错误日志加 `level ERROR`（只收错误级），
    // 访问日志不设 level（收默认 INFO 请求日志）。两者路径由 panel-api 约束到
    // 允许目录内。caddy 的 log 指令是站点级、对多路由全程生效（同 nginx）。
    if spec.access_log.is_some() || spec.error_log.is_some() {
        out.push_str("\n\t# ── 站点独立日志 ──\n");
        if let Some(al) = &spec.access_log {
            out.push_str(&format!("\tlog {{\n\t\toutput file {}\n\t}}\n", al.display()));
        }
        if let Some(el) = &spec.error_log {
            let lvl = match spec.error_log_level.as_deref().unwrap_or("error") {
                "debug" => "DEBUG", "info" => "INFO", "notice" => "INFO",
                "warn" => "WARN", "error" => "ERROR", "crit" | "alert" | "emerg" => "ERROR",
                _ => "ERROR",
            };
            out.push_str(&format!("\tlog {{\n\t\toutput file {}\n\t\tlevel {lvl}\n\t}}\n", el.display()));
        }
    }

    // 手动 TLS 证书 + 版本下限（caddy `tls <cert> <key> { protocols ...; ciphers ... }`）+ HSTS
    if let (Some(cert), Some(key)) = (&spec.tls_cert, &spec.tls_key) {
        out.push_str(&format!("\ttls {} {} {{\n", cert.display(), key.display()));
        out.push_str(&format!("\t\tprotocols {}\n", caddy_tls_protocols(spec.tls_min.as_deref())));
        out.push_str(&format!("\t\tciphers {}\n", caddy_tls_ciphers(spec.tls_profile.as_deref())));
        out.push_str("\t}\n");
        // HSTS：浏览器在 max-age 期间强制 HTTPS、服务端无法撤回——默认关闭（同 nginx）
        if spec.hsts {
            let mut v = format!("max-age={}", spec.hsts_max_age.max(0));
            if spec.hsts_include_sub { v.push_str("; includeSubDomains"); }
            if spec.hsts_preload { v.push_str("; preload"); }
            out.push_str(&format!("\theader Strict-Transport-Security \"{v}\"\n"));
        }
    }

    // ── 访问控制：IP 白/黑名单（caddy matcher + respond 403）──
    // 白名单优先（同 nginx：ip_allow 非空即只放行名单内，ip_deny 忽略——caddy 无
    // allow/deny 顺序匹配，用 matcher 表达等价语义）。matcher 名取站点净化名，
    // 避免多站点片段拼进同一主配置时撞名。respond 站点级、先于 handle 求值，
    // 故对多路由站点同样全程生效。
    let tok = upstream_name(&spec.server_names);
    if let Some(list) = &spec.ip_allow {
        if !list.is_empty() {
            out.push_str(&format!("\t@{tok}_blocked not remote_ip {}\n", list.join(" ")));
            out.push_str(&format!("\trespond @{tok}_blocked 403\n"));
        }
    } else if let Some(list) = &spec.ip_deny {
        if !list.is_empty() {
            out.push_str(&format!("\t@{tok}_denied remote_ip {}\n", list.join(" ")));
            out.push_str(&format!("\trespond @{tok}_denied 403\n"));
        }
    }

    // ── Basic Auth（021）：caddy basicauth 只认 bcrypt，由 panel-api 按后端生成
    // 对应格式的文件（caddy: `user hash`；nginx: `user:apr1hash`）。用 `import` 引用
    // 该文件，避免把摘要内联进 Caddyfile（摘要仍落在受控目录、不进响应）。
    if spec.auth_basic {
        if let Some(f) = &spec.auth_file {
            out.push_str("\n\t# ── HTTP Basic Auth（bcrypt 摘要，panel-api 落盘）──\n");
            out.push_str(&format!("\tbasicauth {{\n\t\timport {}\n\t}}\n", f.display()));
        }
    }

    // ── WAF（命中即拒；规则集与 nginx 同源；限速对 caddy 不实装、如实注释）──
    if let Some(w) = &spec.waf {
        out.push_str(&render_caddy_waf(&spec.server_names, w));
    }

    match &spec.kind {

        SiteKind::Static => {
            out.push_str(&format!("\troot * {}\n", spec.root.display()));
            if spec.spa_fallback {
                // SPA：未命中文件回退 /index.html（history 路由）
                out.push_str(&caddy_spa_block(1));
            } else {
                out.push_str("\tfile_server\n");
            }
        }
        SiteKind::ReverseProxy { upstreams } => {
            out.push_str(&caddy_proxy_block(upstreams, spec, 1));
        }
        SiteKind::Php { fpm } => {
            out.push_str(&format!("\troot * {}\n", spec.root.display()));
            // caddy php_fastcgi 自动设 SCRIPT_FILENAME = root + uri（免 nginx 的
            // fastcgi_param 手工拼装）。fpm 地址经 caddy_fpm_upstream 归一化。
            out.push_str(&format!("\tphp_fastcgi {}\n", caddy_fpm_upstream(fpm)));
            // 伪静态（020）：preset → caddy `try_files {path} ... /index.php?{query}`。
            // custom 是原始 nginx rewrite 文本（$uri/$args 语法），caddy 不认，
            // 有意不输出——与 nginx 侧"custom 原样透传"不同，前端据此置灰。
            if let Some(tf) = caddy_php_try_files(spec.rewrite_preset.as_deref()) {
                out.push_str(&format!("\t{tf}\n"));
            }
        }
        SiteKind::Redirect { target, code } => {
            out.push_str(&format!("\tredir {target}{{uri}} {code}\n"));
        }
        SiteKind::Routed { routes } => {
            // caddy handle 互斥、按最长前缀自动排序（无需 nginx 手动降序）；仍按
            // sorted() 输出纯为可读性。兜底路由（prefix=="/"）用无参 `handle {`。
            for r in routes.sorted() {
                let matcher = if r.prefix == "/" {
                    String::new()
                } else {
                    format!("{}*", r.prefix.trim_end_matches('/'))
                };
                // 兜底（无 matcher）用标准 `handle {`；带前缀用 `handle <prefix>* {`。
                // （兜底走空串分支，避免 `handle  {` 的双空格。）
                let handle_open = if matcher.is_empty() {
                    "\thandle {\n".to_string()
                } else {
                    format!("\thandle {matcher} {{\n")
                };
                match &r.kind {
                    RouteKind::Proxy { upstreams } => {
                        out.push_str(&handle_open);
                        out.push_str(&caddy_proxy_block(upstreams, spec, 2));
                        out.push_str("\t}\n");
                    }
                    RouteKind::Static { spa, root } => {
                        out.push_str(&handle_open);
                        if let Some(rv) = root {
                            out.push_str(&format!("\t\troot * {rv}\n"));
                        } else {
                            out.push_str(&format!("\t\troot * {}\n", spec.root.display()));
                        }
                        if *spa {
                            // ⚠ 只修语法（try_files 与 file_server 平级）。
                            // **不发资产 handle**：它若排在反代 handle 之前，会把
                            // `/api/foo.js` 这类反代路径也抢去 file_server（404）。
                            out.push_str("\t\ttry_files {path} {path}/ /index.html\n\t\tfile_server\n");
                        } else {
                            out.push_str("\t\tfile_server\n");
                        }
                        out.push_str("\t}\n");
                    }
                    RouteKind::Php { fpm, front_controller } => {
                        // front_controller（精确语义）：把**整个前缀**的请求 rewrite 到
                        // 入口脚本——现代 PHP 框架（Laravel/ThinkPHP/Slim）的标准模式。
                        // 先把前缀从 uri 剥掉，再 rewrite 到 front_controller（相对 root），
                        // php_fastcgi 便把 SCRIPT_FILENAME 设为 root + 入口脚本。
                        // ⚠ 顺序：rewrite 必须在 php_fastcgi 之前；file_server 供静态
                        // 资源直出（php_fastcgi 未匹配的请求回落）。
                        out.push_str(&handle_open);
                        out.push_str(&format!("\t\troot * {}\n", spec.root.display()));
                        if r.prefix != "/" {
                            out.push_str(&format!("\t\turi strip_prefix {}\n", r.prefix));
                        }
                        out.push_str(&format!("\t\trewrite * {front_controller}\n"));
                        out.push_str(&format!("\t\tphp_fastcgi {}\n", caddy_fpm_upstream(fpm)));
                        out.push_str("\t}\n");
                    }
                }
            }
        }
    }

    // ── 自定义配置片段（owner 维护）：caddy 原生指令原样透传 ──
    // ⚠ 与 nginx 版**语义不同**：nginx 填的是 nginx 语法（location/add_header），
    // caddy 必须填 caddy 语法（header/@matcher/handle…）。用户若照搬 nginx 片段会
    // 被下发前的 `caddy validate` 拒绝、不会带病上线。前端文案按后端分别提示。
    if let Some(cc) = spec
        .custom_conf
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        out.push_str("\n\t# ── 自定义配置片段（caddy 原生语法，owner 维护）──\n");
        for line in cc.lines() {
            out.push('\t');
            out.push_str(line.trim());
            out.push('\n');
        }
    }

    out.push_str("}\n");
    out
}

/// caddy `reverse_proxy` 块（含传递客户端信息的 header_up + 负载均衡策略 + 超时）。
/// `indent` = tab 数。caddy reverse_proxy 自动处理 WebSocket 升级——无需 nginx 的
/// map/upstream 那套。多 upstream 直接空格并列，策略由 `lb_policy` 子指令表达。
/// 超时经 `transport http` 块下发（见 [`caddy_proxy_timeouts`]）。
fn caddy_proxy_block(upstreams: &[String], spec: &SiteSpec, indent: usize) -> String {
    let t = "\t".repeat(indent);
    let t2 = "\t".repeat(indent + 1);
    let mut o = String::new();
    o.push_str(&format!("{t}reverse_proxy {} {{\n", upstreams.join(" ")));
    if upstreams.len() > 1 {
        o.push_str(&format!("{t2}lb_policy {}\n", caddy_lb_policy(spec.lb_policy.as_deref())));
    }
    o.push_str(&format!("{t2}header_up Host {{host}}\n"));
    o.push_str(&format!("{t2}header_up X-Real-IP {{remote_host}}\n"));
    o.push_str(&format!("{t2}header_up X-Forwarded-For {{remote_host}}\n"));
    o.push_str(&format!("{t2}header_up X-Forwarded-Proto {{scheme}}\n"));
    // transport 块缩进比 reverse_proxy 深一层（站点级 indent=1 → transport 在 2 tab）
    o.push_str(&caddy_proxy_timeouts(
        spec.proxy_connect_timeout, spec.proxy_send_timeout, spec.proxy_read_timeout,
        indent + 1,
    ));
    o.push_str(&format!("{t}}}\n"));
    o
}

/// nginx 规则集的正则 → caddy expression matcher（CEL `.matches()`）可用的正则串。
/// 两步翻译：① POSIX 类**主体** `[:space:]` → `\s`（RE2 不认 POSIX 类；替换主体而非
/// 整个 `[[:space:]]`，是为了同时覆盖两种形态——独立类 `[[:space:]]`→`[\s]`，
/// 嵌在更大类里的 `[[:space:](/*]`→`[\s(/*]`，二者 RE2 均合法。真机 caddy validate
/// 抓过"只替换完整 `[[:space:]]` 会漏掉嵌入形态"的 bug，见 tests.rs 真机测试）；
/// ② 反斜杠双写——CEL 字符串字面量里 `\\` 才解析出一个反斜杠，正则才收得到 `\s`。
/// （nginx 规则集为 token 安全本就只用 `[.]`/`[(]`/`[[:space:]]` 这类字符类，
/// 前两者 RE2 原生支持、原样不动。）
pub(super) fn caddy_cel_regex(pat: &str) -> String {
    pat.replace("[:space:]", "\\s").replace('\\', "\\\\")
}

/// caddy WAF 片段（站点级 named matcher + `respond`）。
///
/// 规则内容**复用 nginx 的同一套常量**（`waf_ua/sqli/xss/trav`）——单一事实源、
/// 两边不漂移；只做 RE2/CEL 翻译（[`caddy_cel_regex`]）。语义对齐 nginx 版：
/// UA/SQLi/XSS/Trav 命中即 403；严格档追加空 UA 403；方法白名单（基础档显式配置
/// 或严格档默认）追加非白名单方法 405。
///
/// ⚠ **限速对 caddy 不实装**：标准 caddy 无 `rate_limit` 指令（属第三方
/// caddy-ratelimit 模块），故 `WafSpec.rate_per_sec/burst` 在 caddy 上**有意忽略**，
/// 输出里留一行注释明说——绝不做成"配了却不生效"的静默丢弃。
/// 另两项 `conn_max` / `observe` 无 caddy 等价语义（observe 还会让"只记不拦"反转成
/// 直接 403），由 API 入口 `check_caddy_waf_compat` 硬拒绝，不进到本渲染器——
/// 这里见到它们时只能是取值无效的存量数据，输出注释同样点明。
///
/// `respond` 站点级、先于 handle 求值，故对多路由站点同样全程生效（同 IP 名单）。
/// matcher 名取 `upstream_name` 净化名（caddy matcher 名不含点）。
///
/// ⚠ expression matcher 的 CEL 语法**必须真机 `caddy validate` 验证**（见 tests.rs
/// 的 `caddy_waf_rendered_config_passes_real_caddy_validate`；二进制缺失时跳过）。
pub(super) fn render_caddy_waf(server_names: &[String], w: &WafSpec) -> String {
    let t = upstream_name(server_names);
    let strict = w.profile == WafProfile::Strict;
    let mut o = String::new();
    o.push_str("\n\t# ── WAF（caddy matcher + respond；规则集与 nginx 同源，RE2/CEL 翻译）──\n");
    // UA：header_regexp 直接吃纯交替规则（无 [[:space:]]，无需翻译）
    o.push_str(&format!("\t@{t}_waf_ua header_regexp User-Agent `{}`\n", waf_ua(w.profile)));
    // SQLi / XSS / 路径穿越：对完整 URI（含查询串）正则。expression matcher（CEL）
    // 的 `.matches()` 走 RE2。⚠ 占位符**不能包引号**——caddy 会把 `{...}` 重写成
    // `ph(req, "...")` 函数调用（caddy 2.7+ 的 CEL 占位符机制），包了引号会成嵌套
    // 引号破坏 CEL 语法（真机 caddy validate 抓过，见 tests.rs 真机测试）。
    o.push_str(&format!("\t@{t}_waf_sqli expression `{{http.request.uri}}.matches(\"{}\")`\n", caddy_cel_regex(&waf_sqli(w.profile))));
    o.push_str(&format!("\t@{t}_waf_xss expression `{{http.request.uri}}.matches(\"{}\")`\n", caddy_cel_regex(&waf_xss(w.profile))));
    o.push_str(&format!("\t@{t}_waf_trav expression `{{http.request.uri}}.matches(\"{}\")`\n", caddy_cel_regex(&waf_trav(w.profile))));
    o.push_str(&format!("\trespond @{t}_waf_ua 403\n"));
    o.push_str(&format!("\trespond @{t}_waf_sqli 403\n"));
    o.push_str(&format!("\trespond @{t}_waf_xss 403\n"));
    o.push_str(&format!("\trespond @{t}_waf_trav 403\n"));
    // 方法白名单（第一波⑦）：显式配置（基础档也可配）或严格档默认都生成；
    // 只渲染编译期全集里的方法名（与 nginx 侧同一条防注入底线）。
    let method_allow = effective_method_allow(w);
    let ordered: Vec<&str> = crate::traits::WAF_METHODS
        .iter()
        .copied()
        .filter(|m| method_allow.contains(m))
        .collect();
    if !ordered.is_empty() {
        // 非白名单方法 → 405（`not method` 列白名单，默认拒绝——将来 caddy 支持新方法时默认仍拒）
        o.push_str(&format!("\t@{t}_waf_method not method {}\n", ordered.join(" ")));
        o.push_str(&format!("\trespond @{t}_waf_method 405\n"));
    }
    if strict {
        // 空 UA → 403（缺失头按空值匹配）
        o.push_str(&format!("\t@{t}_waf_noua header User-Agent \"\"\n"));
        o.push_str(&format!("\trespond @{t}_waf_noua 403\n"));
    }
    if w.rate_per_sec.is_some() {
        o.push_str("\t# ⚠ 限速未实装：caddy 标准版无 rate_limit 指令（需第三方 caddy-ratelimit 模块），rate_per_sec/burst 已忽略\n");
    }
    // conn_max/observe 应在 API 入口就被拒；若存量数据漏进来，输出注释如实点明，
    // 绝不让人误以为这两项在 caddy 上生效（observe 尤其会反向拦截）。
    if w.conn_max.is_some() || w.observe {
        o.push_str("\t# ⚠ conn_max/observe 在 caddy 不受支持（入口应已拒绝）；此处仍按拦截输出，观察模式语义不成立\n");
    }
    o
}

#[async_trait]
impl WebServerProvider for LinuxWebServer {
    fn name(&self) -> &'static str { self.name.unwrap_or("none") }

    /// 委托给同名**固有方法**（`LinuxWebServer::conf_path`，类型限定调用消歧义）——
    /// 路径计算只有一份，render 与 PUT conf 拿到的目标必然一致。
    fn conf_path(&self, server_names: &[String]) -> PathBuf {
        LinuxWebServer::conf_path(self, server_names)
    }

    fn render(&self, spec: &SiteSpec) -> Result<(PathBuf, String)> {
        if spec.server_names.is_empty() {
            return Err(PanelError::ConfigInvalid { detail: "server_names 为空".into() });
        }
        let target = self.conf_path(&spec.server_names);
        let content = match self.name {
            Some("nginx") => render_nginx(spec),
            Some("caddy") => render_caddy(spec),
            _ => return unsupported!("webserver.render: 未检测到 nginx/caddy"),
        };
        Ok((target, content))
    }

    /// 语法校验（**在 deploy 之前**，失败则旧配置纹丝不动）。
    /// nginx：片段包进临时 wrapper 主配置跑 `nginx -t`；caddy：临时 Caddyfile 跑
    /// `caddy validate --adapter caddyfile`。wrapper / argv 与生产同源，测试才不会
    /// "在验一个不存在的东西"。（caddy 分支**未经真机验证**——沙箱无 caddy。）
    async fn validate(&self, rendered: &str) -> Result<()> {
        if !matches!(self.name, Some("nginx") | Some("caddy")) {
            return unsupported!("webserver.validate: 未检测到 nginx/caddy");
        }
        let base = self.paths.tmp_dir()
            .join(format!("panel-validate-{}-{}", std::process::id(), uniq_counter()));
        tokio::fs::create_dir_all(&base).await.map_err(|e| PanelError::Internal(e.to_string()))?;

        let (bin, argv): (Bin, Vec<String>) = match self.name {
            Some("caddy") => {
                // caddy Caddyfile 单文件自包含（面板片段无 import），直接验片段本身。
                let frag = base.join("Caddyfile");
                tokio::fs::write(&frag, rendered).await.map_err(|e| PanelError::Internal(e.to_string()))?;
                (Bin::Caddy, vec![
                    "validate".into(), "--adapter".into(), "caddyfile".into(),
                    "--config".into(), frag.display().to_string(),
                ])
            }
            _ => {
                let conf_dir = base.join("conf");
                tokio::fs::create_dir_all(&conf_dir).await.map_err(|e| PanelError::Internal(e.to_string()))?;
                let frag = base.join("site.conf");
                tokio::fs::write(&frag, rendered).await.map_err(|e| PanelError::Internal(e.to_string()))?;
                stage_relative_includes(
                    rendered,
                    &nginx_conf_source_dir(&self.paths.web_conf_dir()),
                    &conf_dir,
                ).await?;
                tokio::fs::write(conf_dir.join("nginx.conf"), validate_wrapper(&base, &frag))
                    .await.map_err(|e| PanelError::Internal(e.to_string()))?;
                (Bin::Nginx, nginx_test_argv(&base))
            }
        };

        let argv_ref: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
        let r = crate::cmd::run(
            bin,
            &argv_ref,
            CmdOpt { timeout: Duration::from_secs(20), ..Default::default() },
        ).await;

        let _ = tokio::fs::remove_dir_all(&base).await;

        match r {
            Ok(o) if o.code == Some(0) => Ok(()),
            Ok(o) => Err(PanelError::ConfigInvalid {
                detail: panel_core::sanitize::stderr(
                    if o.stderr.trim().is_empty() { &o.stdout } else { &o.stderr }),
            }),
            Err(e) => Err(e),
        }
    }

    /// 原子替换：同目录写临时文件 → `rename`（同文件系统下 POSIX 保证原子）。
    /// **后端无关**（只是写文件）：nginx / caddy 走同一套。
    async fn deploy(&self, target: &std::path::Path, content: &str) -> Result<()> {
        if !matches!(self.name, Some("nginx") | Some("caddy")) {
            return unsupported!("webserver.deploy: 未检测到 nginx/caddy");
        }
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| PanelError::Internal(e.to_string()))?;
        }
        let tmp = target.with_extension(format!("tmp{}", std::process::id()));
        tokio::fs::write(&tmp, content).await.map_err(|e| PanelError::Internal(e.to_string()))?;
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).await;
        }
        tokio::fs::rename(&tmp, target).await.map_err(|e| PanelError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn reload(&self) -> Result<()> {
        match self.name {
            Some("nginx") => {
                // 优先对运行中的 master 发信号
                if let Ok(o) = crate::cmd::run(
                    Bin::Nginx, &["-s", "reload"],
                    CmdOpt { timeout: Duration::from_secs(10), ..Default::default() },
                ).await {
                    if o.code == Some(0) { return Ok(()); }
                }
                // 回退 systemd（nginx 由 unit 托管时）
                let o = crate::cmd::run(
                    Bin::Systemctl, &["reload", "nginx"],
                    CmdOpt { timeout: Duration::from_secs(15), ..Default::default() },
                ).await?;
                if o.code == Some(0) { Ok(()) }
                else { Err(PanelError::Command { bin: "nginx".into(), detail: panel_core::sanitize::stderr(&o.stderr) }) }
            }
            Some("caddy") => {
                // caddy reload 必须指向**主配置**（含 `import sites/*`），与 nginx 的
                // `-s reload` 自动找主配置不同。admin API 不可达（caddy 未运行）时回退 systemd。
                // （未经真机验证——沙箱无 caddy。）
                let main = caddy_main_conf().display().to_string();
                if let Ok(o) = crate::cmd::run(
                    Bin::Caddy, &["reload", "--adapter", "caddyfile", "--config", &main],
                    CmdOpt { timeout: Duration::from_secs(15), ..Default::default() },
                ).await {
                    if o.code == Some(0) { return Ok(()); }
                }
                let o = crate::cmd::run(
                    Bin::Systemctl, &["reload", "caddy"],
                    CmdOpt { timeout: Duration::from_secs(15), ..Default::default() },
                ).await?;
                if o.code == Some(0) { Ok(()) }
                else { Err(PanelError::Command { bin: "caddy".into(), detail: panel_core::sanitize::stderr(&o.stderr) }) }
            }
            _ => unsupported!("webserver.reload: 未检测到 nginx/caddy"),
        }
    }

    async fn remove(&self, conf_path: &std::path::Path) -> Result<()> {
        if !matches!(self.name, Some("nginx") | Some("caddy")) {
            return unsupported!("webserver.remove: 未检测到 nginx/caddy");
        }
        if conf_path.exists() {
            std::fs::remove_file(conf_path)
                .map_err(|e| PanelError::Io(format!("remove {}: {e}", conf_path.display())))?;
        }
        // 删完必须 reload：否则仍按内存旧配置继续服务该站点（"已删除"却仍在线）
        self.reload().await
    }
}

