use super::*;

    use crate::traits::DatabaseProvider;

    // ── PG 只读控制台：包裹与输出解析（纯函数，不连数据库） ──
    //
    // 这三条判据全部来自本机实测（psql 18.6）——不是"按理说应该"：
    // 每条注释里的报错文案都是当时真实看到的。

    /// 包裹的三个坑各有一条断言盯着。少处理任何一个，PG 侧就是语法错误，
    /// 而错误信息指向的是包裹层（`) AS __panel_readonly`），用户根本看不出
    /// 是自己的 SQL 有问题还是面板有问题。
    #[test]
    fn pg_wrap_readonly_handles_the_three_measured_pitfalls() {
        // 坑 1：结尾分号。`SELECT * FROM (SELECT 1;) AS x` 实测报
        // 「语法错误 在 ";" 或 ")" 附近」——必须先剥掉。
        assert_eq!(
            pg_wrap_readonly("SELECT 1;", 5),
            "SELECT * FROM (SELECT 1\n) AS __panel_readonly LIMIT 5"
        );
        // 多个尾分号与前后空白一并吃掉
        assert_eq!(
            pg_wrap_readonly("  SELECT 1 ;  ", 5),
            "SELECT * FROM (SELECT 1\n) AS __panel_readonly LIMIT 5"
        );
        // 坑 3：尾注释。不补换行时 `--` 会把 `) AS … LIMIT …` 一起吃到行尾，
        // 实测报「语法错误 在输入的末尾」。补 `\n` 后注释在括号内闭合。
        assert_eq!(
            pg_wrap_readonly("SELECT 1 -- 只看一行", 5),
            "SELECT * FROM (SELECT 1 -- 只看一行\n) AS __panel_readonly LIMIT 5"
        );
        // 坑 2：EXPLAIN 不能包。实测 `SELECT * FROM (EXPLAIN SELECT 1) AS x` 报
        // 「语法错误 在 "SELECT" 或 "(" 附近」。它不返回数据行，原样放行。
        assert_eq!(pg_wrap_readonly("EXPLAIN SELECT 1", 5), "EXPLAIN SELECT 1");
        assert_eq!(pg_wrap_readonly("explain analyze select 1;", 5), "explain analyze select 1");
        // 普通查询照常包裹，limit 原样落入（调用方传的是 limit+1）
        assert_eq!(
            pg_wrap_readonly("SELECT * FROM t", 201),
            "SELECT * FROM (SELECT * FROM t\n) AS __panel_readonly LIMIT 201"
        );
    }

    /// 尾分号剥离不能伸进引号里：`SELECT ';'` 的引号内分号是**数据**，
    /// 剥掉了语句语义就变了（虽然这里仍是合法 SQL，但性质上属于静默改写用户输入）。
    #[test]
    fn pg_wrap_readonly_never_strips_a_semicolon_inside_quotes() {
        let got = pg_wrap_readonly("SELECT ';'", 5);
        assert!(got.contains("';'"), "引号内的分号必须原样保留：{got}");
        // 分号在引号内 + 真尾分号在引号外 → 只剥外面那个
        let got2 = pg_wrap_readonly("SELECT ';';", 5);
        assert!(got2.contains("';'"), "引号内分号必须保留：{got2}");
        assert!(!got2.trim_end().ends_with(';'), "引号外的尾分号必须剥掉：{got2}");
    }

    /// 状态行识别：认得出的才剥，认不出的**当数据留着**。
    ///
    /// 反向判据是这条测试的重点：一行内容恰好长得像 `(3 rows)` 的真实数据，
    /// 不能被当状态行吃掉——静默丢数据比多留一行严重得多。
    #[test]
    fn pg_status_tag_recognition_is_conservative() {
        // 该认的（`cmd::run` 固定 LC_ALL=C，故是英文形态）
        assert!(is_pg_status_tag("(1 row)"));
        assert!(is_pg_status_tag("(0 rows)"));
        assert!(is_pg_status_tag("(2001 rows)"));
        assert!(is_pg_status_tag("  (3 rows)  "), "首尾空白不影响");
        // 不该认的
        assert!(!is_pg_status_tag("(3 行)"), "locale 漂了也不该认——宁可多留一行");
        assert!(!is_pg_status_tag("(3)"), "缺单位");
        assert!(!is_pg_status_tag("(rows 3)"), "顺序反了");
        assert!(!is_pg_status_tag("(3 rows extra)"), "多段");
        assert!(!is_pg_status_tag("(abc rows)"), "行数不是数字");
        assert!(!is_pg_status_tag("(3 rows"), "缺右括号");
        assert!(!is_pg_status_tag(""), "空行");
        assert!(!is_pg_status_tag("3 rows"), "缺括号");
        // 一行**长得像**状态行的真实数据：宁可留错，不能吃掉
        assert!(!is_pg_status_tag("(2 rows) -- 备注"), "带尾巴的不是状态行");
    }

    /// 只读控制台开放判定必须与「服务端只读护栏」对齐，且**与客户端在位性挂钩**。
    ///
    /// 本机装了 psql，故 `Postgres => true` 这一路只能在 traits 的纯函数矩阵里验
    /// （见 `db_console_open_matrix_is_explicit_for_every_engine`）。这里补的是
    /// **真实 provider 的接线**：矩阵喂进去的环境输入对不对。
    ///
    /// ⚠️ 实测过的盲区（负向对照 NC9）：把下面的 `self.supports(e)` 改成写死 `true`，
    /// 本机这条**不会红**——因为本机 `supports(Postgres)` 本来就是 true。
    /// 这不是测试偷懒，是"本机状态让两种写法等价"。真正钉住那一格的是
    /// `db_console_open_matrix_is_explicit_for_every_engine` 里的
    /// `assert!(!db_console_open(DbEngine::Postgres, false))`：
    /// 它把 client_present 当参数喂进去，不依赖本机装没装 psql。
    #[test]
    fn linux_readonly_sql_wires_the_matrix_to_client_presence() {
        let p = LinuxDatabases;
        // SQLite：只读连接兜底，与本机装没装 psql 无关
        assert!(p.readonly_sql(DbEngine::Sqlite), "SQLite 必须开放");
        // MySQL：没有服务端只读护栏，恒关（这是最危险的一格）
        assert!(!p.readonly_sql(DbEngine::MySql), "MySQL 必须关闭");
        // PG：矩阵要求 client_present；本机若装了 psql 就该开，没装就该关——
        // 两种情况都由 supports() 如实反映，不允许写死。
        assert_eq!(
            p.readonly_sql(DbEngine::Postgres),
            p.supports(DbEngine::Postgres),
            "PG 控制台出口是 psql：能力位必须随客户端在位性变化，\
             写死 true 会在没装 psql 的机器上给出假按钮"
        );
    }

    /// 能力位关闭的引擎，`query()` 必须**诚实 Unsupported**，而不是硬跑。
    ///
    /// 这条守的是"能力位与实现不能漂移"：按钮灰着（readonly_sql=false）但
    /// 后端却能执行，用户从 API 直调就绕过了 UI 门控——那是能力位在撒谎。
    #[tokio::test]
    async fn mysql_query_is_unsupported_not_silently_executed() {
        let t = DbTarget {
            engine: DbEngine::MySql,
            host: Some("127.0.0.1".into()), port: Some(3306),
            user: Some("u".into()), password: None, database: Some("db".into()),
        };
        let prov: &dyn DatabaseProvider = &LinuxDatabases;
        let r = prov.query(&t, "SELECT 1", 10).await;
        assert!(
            matches!(r, Err(panel_core::PanelError::Unsupported(_))),
            "MySQL 无服务端只读护栏，query() 必须 Unsupported：{r:?}"
        );
    }

    #[test]
    fn service_unit_from_dpkg_list_picks_primary_unit() {
        // nginx 同时 shipping nginx.service 与 nginx-debug.service：必须选主单元 nginx.service，
        // 而非排在前面（dpkg -L 顺序）或名字更长的 nginx-debug.service。
        let nginx = "/usr/lib/systemd/system/nginx-debug.service\n/usr/lib/systemd/system/nginx.service\n/usr/share/doc/nginx/copyright\n";
        assert_eq!(service_unit_from_dpkg_list(nginx, "nginx").as_deref(), Some("nginx.service"));
        // redis 真实包名是 redis-server，单元名与之同 stem
        let redis = "/lib/systemd/system/redis-server.service\n";
        assert_eq!(service_unit_from_dpkg_list(redis, "redis-server").as_deref(), Some("redis-server.service"));
    }

    #[test]
    fn service_unit_from_dpkg_list_skips_template_and_absent() {
        // 仅模板单元 → 不关联（避免把 postgresql@.service 当具体单元）
        let pg = "/usr/lib/systemd/system/postgresql@.service\n";
        assert_eq!(service_unit_from_dpkg_list(pg, "postgresql"), None);
        // 包装里没有 .service（certbot/ufw 之类）→ 不关联
        assert_eq!(service_unit_from_dpkg_list("no service file here\n", "certbot"), None);
    }

    /// dpkg 状态判据：第二位（当前状态）== 'i' 即算已安装。
    ///
    /// `hi `（apt-mark hold 钉住）是本测试的核心——hold 功能上线时的实机回归：
    /// 旧判据只认 `ii`，hold nginx 后该包从「已安装软件」整条消失。
    #[test]
    fn dpkg_status_installed_accepts_hold_variant() {
        assert!(dpkg_status_installed("ii "), "普通已安装");
        assert!(dpkg_status_installed("hi "), "hold 钉住的已安装（期望动作 h，文件在盘上）");
        assert!(dpkg_status_installed("ii"), "无尾随空格的紧凑输出");
        assert!(!dpkg_status_installed("rc "), "删剩配置：文件已不在");
        assert!(!dpkg_status_installed("un "), "未安装（dpkg-query 对没装过的包也输出一行）");
        assert!(!dpkg_status_installed("iF"), "半配置：坏了，不算可用");
        assert!(!dpkg_status_installed("iU"), "半解包：坏了，不算可用");
        assert!(!dpkg_status_installed(""), "空串保守排除");
        assert!(!dpkg_status_installed("i"), "只有一位：无当前状态位，保守排除");
    }

    fn nginx_server() -> LinuxWebServer {
        LinuxWebServer { name: Some("nginx"), paths: Arc::new(LinuxPathLayout::default()) }
    }

    fn spec_static() -> SiteSpec {
        SiteSpec {
            server_names: vec!["example.com".into(), "www.example.com".into()],
            root: PathBuf::from("/var/www/example"),
            listen: vec![80, 443],
            kind: SiteKind::Static,
            access_log: None,
            error_log: None,
            tls_cert: None,
            tls_key: None,
            force_https: false,
            spa_fallback: false,
            waf: None,
            routes: None,
            custom_conf: None,
            www_redirect: None,
            tls_profile: None,
            tls_min: None,
            hsts: false,
            hsts_max_age: 0,
            hsts_include_sub: false,
            hsts_preload: false,
            rewrite_preset: None,
            rewrite_custom: None,
            ip_allow: None,
            ip_deny: None,
            auth_basic: false,
            auth_user: None,
            auth_file: None,
            lb_policy: None,
            proxy_connect_timeout: 60,
            proxy_send_timeout: 60,
            proxy_read_timeout: 60,
            error_log_level: None,
        }
    }

    /// 多路由测试用的 spec：`/` 静态兜底 + `/api` 反代。
    fn spec_routed() -> SiteSpec {
        let mut s = spec_static();
        s.kind = SiteKind::Routed {
            routes: SiteRoutes {
                routes: vec![
                    SiteRoute { prefix: "/".into(), kind: RouteKind::Static { spa: true, root: None } },
                    SiteRoute {
                        prefix: "/api".into(),
                        kind: RouteKind::Proxy {
                            upstreams: vec!["http://127.0.0.1:3000".into()],
                        },
                    },
                ],
            },
        };
        s.routes = match &s.kind { SiteKind::Routed { routes } => Some(routes.clone()), _ => None };
        s
    }

    fn spec_waf(profile: WafProfile, rate: Option<u32>, burst: u32) -> SiteSpec {
        let mut s = spec_static();
        s.waf = Some(WafSpec { profile, rate_per_sec: rate, burst, conn_max: None, conn_idle_timeout: None, observe: false, uri_rate_rules: Vec::new(), method_allow: Vec::new() });
        s
    }

    /// 规则集必须遵守的硬约束：不含空白 / `;` / `{` / `}` / 反斜杠 / 引号。
    /// 前四者会破坏 nginx 的词法结构（正则里的 `{8,}` 量词因此不可用）；
    /// 反斜杠的转义语义在引号内外不一致——**不依赖它**才不用赌具体实现。
    #[test]
    fn pkg_install_target_formats_version_per_manager() {
        // apt 用等号语法；dnf/yum/apk/zypper 用连字符；无版本原样返回包名。
        assert_eq!(pkg_install_target("apt", "nginx", Some("1.22.1-9")), "nginx=1.22.1-9");
        assert_eq!(pkg_install_target("dnf", "nginx", Some("1.22.1")), "nginx-1.22.1");
        assert_eq!(pkg_install_target("yum", "redis", Some("5.0.2")), "redis-5.0.2");
        assert_eq!(pkg_install_target("apt", "nginx", None), "nginx");
        assert_eq!(pkg_install_target("dnf", "nginx", None), "nginx");
    }

    #[test]
    fn parse_apt_policy_versions_picks_only_version_rows() {
        // 样本取自本机 LC_ALL=C apt-cache policy nginx 的真实形态
        let out = "nginx:\n  Installed: (none)\n  Candidate: 1.26.3-3+deb13u9\n  Version table:\n\
                   1.26.3-3+deb13u9 500\n    500 http://security.debian.org/debian-security amd64 Packages\n\
                   1.26.3-3+deb13u7 500\n    500 http://deb.debian.org/debian amd64 Packages\n";
        let v = parse_apt_policy_versions(out);
        assert_eq!(v, vec!["1.26.3-3+deb13u9".to_string(), "1.26.3-3+deb13u7".to_string()]);

        // 来源行（"500 http://..."）绝不能被当成版本——它以数字开头，极易误提
        for got in &v {
            assert!(!got.starts_with("500"), "来源行的优先级被误当版本：{got}");
            assert!(!got.starts_with("http"), "来源 URL 被误当版本：{got}");
        }

        // 已安装的包：当前版本行带 "***" 前缀（本机 redis-server 真实形态）。
        // 不剥掉该标记就会漏掉正在使用的版本——这是实测才暴露的 bug，钉住它。
        let installed = "redis-server:\n  Installed: 5:8.0.2-3+deb13u3\n  Version table:\n\
                         *** 5:8.0.2-3+deb13u3 500\n     500 http://security.debian.org amd64 Packages\n\
                         5:8.0.2-3+deb13u2 500\n     500 http://deb.debian.org amd64 Packages\n";
        assert_eq!(
            parse_apt_policy_versions(installed),
            vec!["5:8.0.2-3+deb13u3".to_string(), "5:8.0.2-3+deb13u2".to_string()],
            "*** 标记的已安装版本必须被抽出"
        );
        assert_eq!(parse_apt_policy_installed(installed), Some("5:8.0.2-3+deb13u3".to_string()));

        // 未安装：apt 写 "Installed: (none)"，必须返回 None 而不是把 "(none)" 当版本号
        let not_installed = "nginx:\n  Installed: (none)\n  Candidate: 1.26.3-3+deb13u9\n  Version table:\n\
                             1.26.3-3+deb13u9 500\n";
        assert_eq!(parse_apt_policy_installed(not_installed), None);

        // 没有 Version table（如包不存在）→ 空列表，调用方退回"装最新版"
        assert!(parse_apt_policy_versions("N: Unable to locate package foo\n").is_empty());
        // 中文 locale 下标题不同，解析器只看英文标题，故必须靠调用方传 LC_ALL=C
        assert!(parse_apt_policy_versions("版本列表：\n     1.0 500\n").is_empty());
    }

    #[test]
    fn waf_rule_sets_stay_token_safe() {
        for pat in [
            WAF_UA_BASIC, WAF_UA_STRICT_EXTRA,
            WAF_SQLI_BASIC, WAF_SQLI_STRICT_EXTRA,
            WAF_XSS_BASIC, WAF_XSS_STRICT_EXTRA,
            WAF_TRAV_BASIC, WAF_TRAV_STRICT_EXTRA,
        ] {
            assert!(!pat.is_empty(), "规则集不该为空");
            for bad in [' ', '\t', '\n', ';', '{', '}', '\\', '"', '\''] {
                assert!(
                    !pat.contains(bad),
                    "规则集含非法字符 {bad:?}，会破坏 nginx 词法：{pat}"
                );
            }
        }
    }

    /// 分层只能是"加规则"，不能是"换一套规则"——否则打开严格档反而可能放松某项防护。
    #[test]
    fn strict_profile_only_adds_rules() {
        for (b, s) in [
            (waf_ua(WafProfile::Basic), waf_ua(WafProfile::Strict)),
            (waf_sqli(WafProfile::Basic), waf_sqli(WafProfile::Strict)),
            (waf_xss(WafProfile::Basic), waf_xss(WafProfile::Strict)),
            (waf_trav(WafProfile::Basic), waf_trav(WafProfile::Strict)),
        ] {
            assert!(s.starts_with(&b), "严格档必须包含基础档的全部备选：\n基础: {b}\n严格: {s}");
        }
        // 高误报备选不得出现在默认档
        assert!(!waf_sqli(WafProfile::Basic).contains("1[[:space:]]*=1"));
        assert!(!waf_xss(WafProfile::Basic).contains("eval[(]"));
    }

    #[test]
    fn waf_http_directives_precede_the_server_block() {
        let out = render_nginx(&spec_waf(WafProfile::Basic, Some(10), 20));
        let zone = out.find("limit_req_zone").expect("限速开启时应有 limit_req_zone");
        let map = out.find("map $http_user_agent").expect("应有 UA map");
        let srv = out.find("server {").expect("应有 server 块");
        assert!(zone < srv, "limit_req_zone 是 http 级指令，必须排在 server 之前：\n{out}");
        assert!(map < srv, "map 是 http 级指令，必须排在 server 之前：\n{out}");
        assert!(out.contains("rate=10r/s"), "{out}");
        assert!(out.contains("burst=20 nodelay"), "{out}");
        assert!(out.contains("limit_req_status 429"), "超限应 429（503 会被监控误判成服务挂了）：\n{out}");
    }

    /// 并发连接数：http 级声明 zone、server 级限流，未配置则整段不出现。
    /// 负向对照：删掉任一渲染分支本测试即红。
    #[test]
    fn limit_conn_is_rendered_when_configured() {
        let mut s = spec_waf(WafProfile::Basic, None, 0);
        s.waf.as_mut().unwrap().conn_max = Some(32);
        let out = render_nginx(&s);
        let zone = out.find("limit_conn_zone $binary_remote_addr zone=panel_example_com_conn:10m;")
            .expect("应声明并发连接 zone");
        let srv = out.find("server {").unwrap();
        assert!(zone < srv, "limit_conn_zone 是 http 级指令，必须在 server 之前：\n{out}");
        assert!(out.contains("limit_conn_status 429"), "超限应 429 而非 503：\n{out}");
        assert!(out.contains("limit_conn panel_example_com_conn 32;"), "server 级应限 32：\n{out}");

        let off = render_nginx(&spec_waf(WafProfile::Basic, None, 0));
        assert!(!off.contains("limit_conn"), "未配置连接数上限就不该出现 limit_conn：\n{off}");
    }

    /// 空闲连接超时（第一波⑤，049）：server 级 `keepalive_timeout <n>s` 覆盖 nginx
    /// 默认 75s，与 limit_conn / limit_req 正交；未配置则整份配置不出现该指令。
    /// 负向对照：删掉 `render_waf_server` 里的 keepalive_timeout 分支本测试即红。
    #[test]
    fn conn_idle_timeout_is_rendered_as_server_level_keepalive_timeout() {
        let mut s = spec_waf(WafProfile::Basic, None, 0);
        {
            let w = s.waf.as_mut().unwrap();
            w.conn_max = Some(32);
            w.conn_idle_timeout = Some(20);
        }
        let out = render_nginx(&s);
        let srv = out.find("server {").expect("应有 server 块");
        let ka = out.find("keepalive_timeout 20s;").expect("应渲染 server 级 keepalive_timeout");
        assert!(ka > srv, "keepalive_timeout 必须在 server 块内（http 级会跨站点互相覆盖）：\n{out}");
        assert!(out.contains("limit_conn panel_example_com_conn 32;"), "与并发上限正交共存：\n{out}");
        assert!(out.contains("limit_conn_zone $binary_remote_addr zone=panel_example_com_conn:10m;"),
            "并发上限 zone 仍在：\n{out}");

        // 未配置空闲超时 → 整份配置不出现 keepalive_timeout（不擅自覆盖 nginx 默认）
        let off = render_nginx(&spec_waf(WafProfile::Basic, None, 0));
        assert!(!off.contains("keepalive_timeout"), "未配置时不得出现 keepalive_timeout：\n{off}");

        // Caddy 标准版不支持站点级空闲连接超时 → 不渲染
        let caddy = render_caddy(&s);
        assert!(!caddy.contains("keepalive_timeout"), "Caddy 不得渲染 keepalive_timeout：\n{caddy}");
    }

    /// 429 的 Retry-After 响应头（第一波①）：只在**真正**可能产生 429 的站点
    /// （限速或并发上限至少开了一项）才生成；纯拦截规则（ua/sqli/xss/trav）从不
    /// 产生 429，不该附带这条 map + add_header（非 429 响应会白挂一个空值头）。
    ///
    /// `always` 是硬约束：nginx 的 add_header 默认对 4xx 状态码**不发**（只有
    /// 200/204/206/3xx），缺了 always 就形同虚设。负向对照：删掉 map 或 add_header
    /// 任一断言即红。
    #[test]
    fn retry_after_is_rendered_only_when_a_429_source_is_configured() {
        // 开限速 → http 级 map + server 级 add_header 必须都在，且 map 先于 server
        let s = spec_waf(WafProfile::Basic, Some(10), 20);
        let out = render_nginx(&s);
        let map = out.find("map $status $panel_example_com_retry").expect("应有 429 → Retry-After 的 map");
        let srv = out.find("server {").expect("应有 server 块");
        assert!(map < srv, "map 是 http 级指令，必须排在 server 之前：\n{out}");
        assert!(out.contains("map $status $panel_example_com_retry { default \"\"; 429 \"1\"; }"),
            "map 的取值表必须钉死（429 才发 1）：\n{out}");
        assert!(out.contains("add_header Retry-After $panel_example_com_retry always;"),
            "缺 always 时 429 响应不携带该头，功能形同虚设：\n{out}");

        // 只开并发上限、不开限速 → 同样生成（429 来源是 limit_conn）
        let mut s2 = spec_waf(WafProfile::Basic, None, 0);
        s2.waf.as_mut().unwrap().conn_max = Some(32);
        let out2 = render_nginx(&s2);
        assert!(out2.contains("add_header Retry-After $panel_example_com_retry always;"),
            "并发上限产生的 429 也须携带 Retry-After：\n{out2}");

        // 负向：纯拦截规则（无限速、无并发上限）→ 整条链不出现
        let off = render_nginx(&spec_waf(WafProfile::Basic, None, 0));
        assert!(!off.contains("Retry-After"), "无限速/并发上限时不该出现 Retry-After：\n{off}");
        assert!(!off.contains("_retry"), "同上，map 变量也不该出现：\n{off}");

        // 再反一遍：无 WAF 站点（连 map 都没有）同样不得泄漏
        let bare = render_nginx(&spec_static());
        assert!(!bare.contains("Retry-After"), "未开 WAF 时不得出现 Retry-After：\n{bare}");
    }

    /// P1-6b：开了 access log 时，每条 `return` 前必须 `set $fw_hit`，且日志格式
    /// 必须带上该变量——否则威胁日志只能看到同色 403，无法归因。
    ///
    /// 负向对照：删掉任一 `set $fw_hit`，对应断言即红。
    #[test]
    fn waf_hit_tags_are_emitted_only_with_access_log() {
        let mut s = spec_waf(WafProfile::Strict, None, 0);
        s.access_log = Some(std::path::PathBuf::from("/var/log/forkpanel/a.access.log"));
        let out = render_nginx(&s);

        // 十条规则的归因标签都必须在 map 链里出现（严格档）
        for tag in [
            "waf_ua", "waf_sqli", "waf_xss", "waf_trav", "waf_noua", "waf_method",
            "waf_hidden", "waf_repo", "waf_backup", "waf_path",
        ] {
            assert!(out.contains(&format!("\"{tag}\"")), "缺少归因标签 {tag}：\n{out}");
        }
        // 日志格式引用按站点派生的归因变量，且格式名按站点唯一
        //（conf.d 下多站同文件作用域，log_format 重名会让 nginx 拒绝整份配置）
        assert!(
            out.contains("\"$http_user_agent\" \"$panel_example_com_fw_hit\"'"),
            "日志格式须引用本站点的归因变量：\n{out}"
        );
        assert!(out.contains("log_format panel_example_com_hit"), "{out}");
        assert!(
            out.contains("access_log /var/log/forkpanel/a.access.log panel_example_com_hit;"),
            "access_log 须引用本站点专属格式：\n{out}"
        );

        // 没开 access log：不写归因变量 / log_format（死变量会污染配置且无意义）
        let off = render_nginx(&spec_waf(WafProfile::Strict, None, 0));
        assert!(!off.contains("_fw_hit"), "未开日志就不该有归因变量：\n{off}");
        assert!(!off.contains("log_format"), "未开日志就不该定义 log_format：\n{off}");
        // 但规则 map 必须还在——server 级的 if 要读这些 0/1 变量
        assert!(off.contains("map $http_user_agent $panel_example_com_ua"), "{off}");
    }

    /// ⚠ 归因链必须是「标签 → 标签」的链，不能把 0/1 混进去。
    ///
    /// 这是整条链最容易写错的地方：规则 map 输出 0/1，中间跳如果 default 直接透传
    /// `$上一步`，那么「前几条都没命中」时传下来的就是 "1"，后面的跳会把**任何**
    /// 请求都判成命中（比如全站都被标成路径穿越）。判据：除第一跳外，每一跳的
    /// default 都必须引用上一跳的变量，且取值表中不得出现 0/1 作为输出。
    #[test]
    fn waf_hit_chain_only_propagates_tags() {
        let mut s = spec_waf(WafProfile::Strict, None, 0);
        s.access_log = Some(std::path::PathBuf::from("/var/log/forkpanel/a.access.log"));
        let out = render_nginx(&s);

        // 第一跳：输入 0/1，输出 ""/标签 —— default 必须是空串
        assert!(
            out.contains("map $panel_example_com_ua $panel_example_com_hit1 { default \"\"; \"1\" \"waf_ua\"; }"),
            "首跳必须把 0/1 规整成空串/标签：\n{out}"
        );
        // 后续每一跳：default 必须透传上一跳（`$` 引用），输出只能是标签
        let hops = [
            ("hit1", "hit2", "waf_sqli"),
            ("hit2", "hit3", "waf_xss"),
            ("hit3", "hit4", "waf_trav"),
        ];
        for (from, to, tag) in hops {
            let expect = format!(
                "map $panel_example_com_{from} $panel_example_com_{to} {{ default \"${{panel_example_com_{from}}}\"; \"1\" \"{tag}\"; }}"
            );
            assert!(out.contains(&expect), "第 {from}→{to} 跳不符合「透传标签」语义，期望：{expect}\n实际：\n{out}");
        }
        // 敏感文件四条不是 0/1 规则变量，而是「$uri 正则单独成 map + 空串时取它」：
        // 兜住「前序命中就保持、都为空才取本规则」的语义，且输入里不会再出现 "1"。
        for (from, to, tag) in [
            ("hit4", "hit5", "waf_hidden"),
            ("hit5", "hit6", "waf_repo"),
            ("hit6", "hit7", "waf_backup"),
            ("hit7", "hit8", "waf_path"),
        ] {
            let rule_map = format!("map $uri $panel_example_com_deny_{to}");
            assert!(out.contains(&rule_map), "缺少 {tag} 的规则 map：{rule_map}\n{out}");
            let merge = format!(
                "map $panel_example_com_{from} $panel_example_com_{to} {{ default \"${{panel_example_com_{from}}}\"; \"\" \"${{panel_example_com_deny_{to}}}\"; }}"
            );
            assert!(out.contains(&merge), "{from}→{to} 的合并跳不符合「有标签就保持」语义，期望：{merge}\n{out}");
        }
    }

    /// 观察模式（P1-6a）：命中只记账，不生成任何拦截 return。
    ///
    /// 判据不是「有 set $fw_observe」，而是**真的没有 return**——把 if…return 留着
    /// 只加个标记变量，观察模式就成了摆设（用户以为在观察，实际还在拦）。
    /// 同时确认反方向：关掉 observe 后 return 必须回来，否则就是"永久观察"
    /// （防护静默失效，比误杀更难发现）。
    #[test]
    fn observe_mode_emits_no_blocking_return() {
        let mut s = spec_waf(WafProfile::Strict, None, 0);
        s.access_log = Some(std::path::PathBuf::from("/var/log/forkpanel/a.access.log"));
        s.waf.as_mut().expect("waf").observe = true;
        let out = render_nginx(&s);

        // WAF 关键词规则一条都不能拦（敏感文件拒绝不算在内，它不受观察模式影响）
        for tag in ["waf_ua", "waf_sqli", "waf_xss", "waf_trav", "waf_noua", "waf_method"] {
            assert!(
                !out.contains(&format!("\"1\" \"{tag}\"; }}\n    if (")),
                "观察模式下 {tag} 仍然直接跟着 return：\n{out}"
            );
        }
        for v in ["ua", "sqli", "xss", "trav", "noua", "method"] {
            assert!(
                !out.lines().any(|l| {
                    let t = l.trim();
                    t.starts_with(&format!("if (${v})")) || t.starts_with(&format!("if ($panel_example_com_{v})"))
                }),
                "观察模式下不该生成 {v} 的拦截 if：\n{out}"
            );
        }
        // 归因链仍在（观察模式的意义就是"记下来"），日志变量仍被引用
        assert!(out.contains("map $panel_example_com_hit9 $panel_example_com_hit10"), "观察模式仍须保留归因链：\n{out}");
        assert!(out.contains("\"$panel_example_com_fw_hit\"'"), "观察模式仍须把归因写进日志：\n{out}");

        // 反方向：关掉 observe，拦截必须回来
        let mut off = spec_waf(WafProfile::Strict, None, 0);
        off.access_log = Some(std::path::PathBuf::from("/var/log/forkpanel/a.access.log"));
        let blocking = render_nginx(&off);
        assert!(
            blocking.lines().any(|l| {
                let t = l.trim();
                t.starts_with("if ($panel_example_com_ua") && t.contains("return 403")
            }),
            "关掉观察模式后必须恢复拦截：\n{blocking}"
        );
    }

    /// 敏感文件拒绝**不受**观察模式影响：`.env` / `*.sql` / `.git` 一旦能被下载走
    /// 就是确定的信息泄露，不存在"先观察几天"的余地。
    #[test]
    fn observe_mode_does_not_exempt_sensitive_files() {
        let mut s = spec_waf(WafProfile::Strict, None, 0);
        s.waf.as_mut().expect("waf").observe = true;
        let out = render_nginx(&s);
        for needle in [
            r#"if ($uri ~ "/[.](?!well-known/)") { return 403; }"#,
            r#"if ($uri ~* "/[.](git|svn|hg)(/|$)") { return 403; }"#,
        ] {
            assert!(out.contains(needle), "观察模式不该放过敏感文件拒绝：{needle}\n{out}");
        }
    }

    /// ⚠⚠ `log_format` 必须在 **http 上下文**，不能写进 server 块。
    ///
    /// nginx 只允许 `log_format` 出现在 http 上下文；写进 server 块会让 `nginx -t`
    /// 直接 emerg（`"log_format" directive is not allowed here`），拒绝加载**整份**
    /// 配置——一个站点开日志，全机所有站点一起挂。这条曾真实漏网：只断言「输出里
    /// 有这段字符串」时测试全绿，而真机配置加载失败（判据必须看它在块内还是块外）。
    #[test]
    fn log_format_lives_outside_any_server_block() {
        let mut s = spec_waf(WafProfile::Strict, None, 0);
        s.access_log = Some(std::path::PathBuf::from("/var/log/forkpanel/a.access.log"));
        let out = render_nginx(&s);

        // 逐行跟踪花括号深度：深度 0 才是 http 级
        let mut depth = 0i32;
        let mut found: Option<i32> = None;
        for line in out.lines() {
            let t = line.trim();
            if t.starts_with("log_format ") {
                found = Some(depth);
            }
            depth += t.matches('{').count() as i32;
            depth -= t.matches('}').count() as i32;
        }
        assert_eq!(found, Some(0), "log_format 必须定义在 http 上下文（深度 0），实际深度 {found:?}：\n{out}");
    }

    /// ⚠ 敏感文件归因链必须作用于 `$uri`，与拦截侧同源。
    ///
    /// 拦截规则用 `$uri`（已解码、不含查询串），若 map 用 `$request_uri`，两者对
    /// `/a.sql?x=1` 这类路径判定不同 → 页面返回 403 但日志归因为空。实测踩过。
    #[test]
    fn deny_attribution_uses_the_same_uri_variable_as_the_block() {
        let mut s = spec_waf(WafProfile::Strict, None, 0);
        s.access_log = Some(std::path::PathBuf::from("/var/log/forkpanel/a.access.log"));
        let out = render_nginx(&s);
        for (tag, re) in [
            ("waf_hidden", DENY_HIDDEN),
            ("waf_repo", DENY_REPO),
            ("waf_backup", DENY_BACKUP),
        ] {
            // 归因 map 的键是同一份正则，源变量必须是 $uri
            let want = "map $uri $panel_example_com_deny_";
            assert!(out.contains(want), "敏感文件归因 map 必须以 $uri 为源：\n{out}");
            assert!(
                out.lines().any(|l| l.contains(re) && l.starts_with("map $uri")),
                "归因 map 里的 {tag} 正则必须与拦截侧一致（{re}）：\n{out}"
            );
        }
        assert!(
            !out.contains("map $request_uri $panel_example_com_deny_"),
            "敏感文件归因不得用 $request_uri（与拦截侧不同源，归因会失准）：\n{out}"
        );
    }

    /// ⚠ IP ACL 的归因**绝不能用无条件 `set`**。
    ///
    /// `set` 在 server 级对每个请求都执行——白名单里被放行的正常请求也会被打上
    /// `ip_allow` 并写进日志，采集器随即当成拦截事件，威胁日志全是假告警。
    /// 实测确认过（放行的请求 200，日志里照样 hit="ip_allow"）。
    #[test]
    fn ip_acl_attribution_is_conditional_not_a_bare_set() {
        let mut s = spec_static();
        s.ip_allow = Some(vec!["10.0.0.5".into()]);
        s.access_log = Some(std::path::PathBuf::from("/var/log/forkpanel/a.access.log"));
        let out = render_nginx(&s);
        assert!(
            !out.contains("set $panel_example_com_fw_hit \"ip_allow\""),
            "ACL 归因不得用无条件 set（会把放行的请求也标成被拒）：\n{out}"
        );
        // 必须由 map 依据「地址是否在名单内」判定：名单外默认 ip_allow，名单内为空
        assert!(
            out.contains("map $remote_addr $panel_example_com_aclhit"),
            "ACL 归因须由 map 按地址判定：\n{out}"
        );
        assert!(out.contains("default \"ip_allow\";"), "白名单模式的默认标签应是 ip_allow：\n{out}");
        assert!(out.contains("\"10.0.0.5\" \"\";"), "名单内地址必须被清成空标签：\n{out}");
    }

    /// 两个站点各自开日志时，log_format 名必须不同——重名会让 nginx 拒绝加载
    /// **整份**配置（一站点出错、全机站点一起挂）。
    #[test]
    fn waf_log_format_names_are_per_site() {
        let mut a = spec_waf(WafProfile::Basic, None, 0);
        a.access_log = Some(std::path::PathBuf::from("/var/log/forkpanel/a.access.log"));
        let mut b = spec_static();
        b.server_names = vec!["b.example.com".into()];
        b.waf = Some(WafSpec {
            profile: WafProfile::Basic,
            rate_per_sec: None,
            burst: 0,
            conn_max: None,
            conn_idle_timeout: None,
            observe: false,
            uri_rate_rules: Vec::new(),
            method_allow: Vec::new(),
        });
        b.access_log = Some(std::path::PathBuf::from("/var/log/forkpanel/b.access.log"));
        let (oa, ob) = (render_nginx(&a), render_nginx(&b));
        assert!(oa.contains("log_format panel_example_com_hit"), "{oa}");
        assert!(ob.contains("log_format panel_b_example_com_hit"), "{ob}");
    }

    #[test]
    fn waf_basic_vs_strict_differences() {
        let basic = render_nginx(&spec_waf(WafProfile::Basic, None, 0));
        // 对齐方式随 `$变量名` 长度自适应（变量名按站点派生，长度会变），
        // 故只钉「条件 + 动作」，不钉中间的空格数。
        let has_ret = |out: &str, var: &str, code: &str| -> bool {
            out.lines().any(|l| {
                let t = l.trim();
                t.starts_with(&format!("if (${var})")) && t.ends_with(&format!("{{ return {code}; }}"))
            })
        };
        for v in ["ua", "sqli", "xss", "trav"] {
            assert!(has_ret(&basic, &format!("panel_example_com_{v}"), "403"), "基础档缺 {v} 拦截：\n{basic}");
        }
        assert!(!basic.contains("_method"), "基础档不该限制请求方法：\n{basic}");
        assert!(!basic.contains("_noua"), "基础档不该拦空 UA：\n{basic}");
        assert!(!basic.contains("limit_req zone="), "未配置限速就不该出现 limit_req：\n{basic}");

        let strict = render_nginx(&spec_waf(WafProfile::Strict, None, 0));
        assert!(has_ret(&strict, "panel_example_com_noua", "403"), "严格档缺空 UA 拦截：\n{strict}");
        assert!(
            has_ret(&strict, "panel_example_com_method", "405"),
            "非白名单方法应 405 而非 403：\n{strict}"
        );
        // 敏感文件拒绝已**默认生效**（不再随 WAF 档位变化）：两档都该有
        // 隐藏文件 + 版本库 + 备份/残留三类 deny。
        for (name, out) in [("basic", &basic), ("strict", &strict)] {
            assert!(out.contains(r#"if ($uri ~* "/[.](git|svn|hg)(/|$)") { return 403; }"#), "{name} 缺版本库目录拒绝：\n{out}");
            assert!(out.contains("swp|save|tar"), "{name} 缺备份 / 残留文件拒绝：\n{out}");
        }
        // 严格档专有：目录类规则（匹配面大、误杀风险更高，故不默认开）
        assert!(!basic.contains("logs?|backup"), "基础档不该有目录类拒绝（误杀风险高）：\n{basic}");
        assert!(strict.contains("logs?|backup"), "严格档应额外拦配置 / 日志 / 备份目录：\n{strict}");
    }

    /// 方法白名单下放基础档（第一波⑦，050）：
    /// - 基础档未配置 → 不限制（保持历史行为，不破坏既有站点）；
    /// - 基础档显式配置 → 渲染 map + server 级 405，且归因链带 waf_method；
    /// - 严格档显式配置 → 覆盖默认 7 方法（可收紧到 GET/HEAD）；
    /// - 脏数据里的非法方法名不会进配置（按编译期全集过滤）。
    #[test]
    fn method_allow_is_configurable_on_basic_and_overrides_strict_default() {
        let has_ret = |out: &str, code: &str| -> bool {
            out.lines().any(|l| {
                let t = l.trim();
                t.starts_with("if ($panel_example_com_method)") && t.ends_with(&format!("{{ return {code}; }}"))
            })
        };
        // 基础档未配置：无方法限制（回归：不能因为本次改动默认打开）
        let plain = render_nginx(&spec_waf(WafProfile::Basic, None, 0));
        assert!(!plain.contains("panel_example_com_method"), "基础档未配置时不得出现方法白名单：\n{plain}");

        // 基础档显式配置 GET/HEAD：map 只放行这两项，其余 405
        let mut s = spec_waf(WafProfile::Basic, None, 0);
        s.access_log = Some(std::path::PathBuf::from("/var/log/forkpanel/a.access.log"));
        s.waf.as_mut().unwrap().method_allow = vec!["GET".into(), "HEAD".into()];
        let out = render_nginx(&s);
        let expect_map = "map $request_method $panel_example_com_method {\n    default 1;\n    GET 0;\n    HEAD 0;\n}\n";
        let map = out.find("map $request_method $panel_example_com_method")
            .expect("基础档配置方法白名单后应有方法 map");
        assert!(out[map..].starts_with(expect_map), "map 必须 default 1 + 仅放行白名单方法：\n{out}");
        assert!(has_ret(&out, "405"), "基础档方法白名单应拦非白名单方法 405：\n{out}");
        assert!(out.contains("\"1\" \"waf_method\"; }"), "基础档方法拦截也要进归因链：\n{out}");

        // 严格档显式配置覆盖默认：只剩 GET/HEAD，不再放行 POST
        let mut st = spec_waf(WafProfile::Strict, None, 0);
        st.waf.as_mut().unwrap().method_allow = vec!["GET".into(), "HEAD".into()];
        let st_out = render_nginx(&st);
        assert!(has_ret(&st_out, "405"), "严格档自定义白名单仍应 405：\n{st_out}");
        let stmap = st_out.find("map $request_method $panel_example_com_method").expect("严格档方法 map");
        assert!(st_out[stmap..].starts_with(expect_map),
            "严格档自定义白名单必须覆盖默认 7 方法：\n{st_out}");
        assert!(!st_out.contains("POST 0;"), "自定义白名单不应残留默认放行的 POST：\n{st_out}");

        // 脏数据防线：不在编译期全集里的"方法名"绝不进配置
        let mut dirty = spec_waf(WafProfile::Basic, None, 0);
        dirty.waf.as_mut().unwrap().method_allow =
            vec!["GET".into(), "GET; return 200".into()];
        let d_out = render_nginx(&dirty);
        assert!(!d_out.contains("return 200"), "非法方法名不得进配置（注入面）：\n{d_out}");
    }

    #[test]
    fn well_known_is_exempt_from_the_dotfile_deny() {
        let out = render_nginx(&spec_waf(WafProfile::Basic, None, 0));
        assert!(
            out.contains(r#"if ($uri ~ "/[.](?!well-known/)") { return 403; }"#),
            "隐藏文件规则必须放行 /.well-known —— ACME http-01 挑战文件就落在那里，\
             一刀切会把证书续期打死：\n{out}"
        );
    }

    #[test]
    fn no_waf_means_no_waf_directives() {
        let out = render_nginx(&spec_static());
        // ⚠ 清单里**刻意不含 "well-known"**：ACME 挑战 location 与敏感文件拒绝
        // 已改为默认生效（不再依附 WAF），它们出现是正确行为而非 WAF 泄漏。
        for bad in ["map $", "limit_req", "WAF", "limit_req_zone"] {
            assert!(!out.contains(bad), "未启用 WAF 时不该出现 {bad:?}：\n{out}");
        }
        // 反过来确认：默认生效的两项**确实在**（否则本测试就成了「什么都没查」的恒绿）
        assert!(out.contains("location ^~ /.well-known/acme-challenge/"), "默认应含 ACME 挑战路径：\n{out}");
        assert!(out.contains("return 403; }"), "默认应含敏感文件拒绝：\n{out}");
    }

    // ── 站点默认加固（内联片段）──────────────────────────────────────────
    #[test]
    fn site_defaults_are_inlined_at_server_level_not_included() {
        let out = render_nginx(&spec_static());
        let d = site_defaults_directives();
        // 同时钉住「渲染器真的调用了 site_defaults_directives」：把片段抄一份进
        // render_nginx 会让 out 不含这份精确文本（测试自持实现 / 两份实现漂移）。
        assert!(out.contains(&d), "渲染输出必须原样内联片段指令：\n{out}");
        // 恰好一次：出现两次说明有人在别处又塞了一份（http 级那份会被静默遮蔽）
        assert_eq!(out.matches("server_tokens off;").count(), 1, "默认片段只能内联一次：\n{out}");
        // server 级：位于主 server 块内、任何 location 之外
        let srv = out.find("server {").expect("应有 server 块");
        let pos = out.find(&d).expect("应有默认片段");
        let first_loc = out.find("    location").unwrap_or(out.len());
        assert!(
            srv < pos && pos < first_loc,
            "默认片段必须在主 server 块内、location 之外（否则 add_header 继承规则会吃掉它）：\n{out}"
        );
        // 绝不生成运行时 include：外部文件会引入分发依赖与版本链盲区
        assert!(!out.contains("site-defaults.inc"), "不得生成运行时 include：\n{out}");
    }

    #[test]
    fn site_defaults_contain_only_the_three_safe_directives() {
        let d = site_defaults_directives();
        let lines: Vec<&str> = d.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        // 硬编码清单是**故意**的：新增任何一条默认头都必须先评估对用户应用的兼容性
        // （iframe 嵌入 / 定位 / 摄像头 / 跨域 / 缓存），不能「顺手加一条」。
        assert_eq!(
            lines,
            vec![
                "server_tokens off;",
                r#"add_header X-Content-Type-Options "nosniff" always;"#,
                r#"add_header Referrer-Policy "strict-origin-when-cross-origin" always;"#,
            ],
            "默认集合必须恰好这三条：\n{d}"
        );
        // `.inc` 里给维护者看的说明不得进用户可见的配置原文
        for leak in ["为什么是", "边界（", "可选加固", "build-static.sh", "ci/check_site_defaults"] {
            assert!(!d.contains(leak), "维护者说明泄漏进产物：{leak:?}\n{d}");
        }
    }

    #[test]
    fn site_defaults_survive_hsts_in_the_same_server_block() {
        let mut s = spec_static();
        s.tls_cert = Some(PathBuf::from("/etc/forkpanel/ssl/example.com.crt"));
        s.tls_key = Some(PathBuf::from("/etc/forkpanel/ssl/example.com.key"));
        s.hsts = true;
        s.hsts_max_age = 300;
        let out = render_nginx(&s);
        let d = site_defaults_directives();
        assert!(out.contains(&d), "开启 HSTS 后默认头仍须在主 server 块内：\n{out}");
        let hsts = out.find("Strict-Transport-Security").expect("应有 HSTS");
        let defaults = out.find(&d).expect("应有默认片段");
        let first_srv = out.find("server {").expect("应有 server 块");
        // nginx 的 add_header 只在「本级一条都没有」时继承上级。HSTS 已在 server 级
        // 写了一条，默认头若被挪到 http 级就会全部静默失效——两者必须同在 server 级。
        assert!(defaults > first_srv && hsts > first_srv,
            "默认头与 HSTS 必须都在 server 级（同级累加）：\n{out}");
    }

    #[test]
    fn site_defaults_are_not_emitted_for_caddy() {
        let out = render_caddy(&spec_static());
        assert!(!out.contains("server_tokens off"), "caddy 不得收到 nginx 指令：\n{out}");
        assert!(!out.contains("add_header X-Content-Type-Options"), "caddy 不得收到 nginx 指令：\n{out}");
    }

    /// 真机语法校验：把渲染结果交给**真实的** `nginx -t`。
    ///
    /// 上面那些断言只能证明"生成的东西符合我以为的 nginx 语法"——那正是最容易错的
    /// 地方（`map` 的上下文、`if` 在 server 级是否合法、PCRE 前瞻、`limit_req` 参数、
    /// 引号内反斜杠的转义）。只有真解析器说了算。
    ///
    /// 本机没有 nginx 时**跳过并打印原因**，绝不假装通过。可用 `PANEL_NGINX_BIN`
    /// 指定任意二进制（例如从 .deb 里 `dpkg-deb -x` 解出来的，无需安装）。
    #[tokio::test]
    async fn rendered_config_passes_real_nginx_syntax_check() {
        let bin = std::path::PathBuf::from(
            std::env::var("PANEL_NGINX_BIN").unwrap_or_else(|_| "/usr/sbin/nginx".into()),
        );
        if !bin.is_file() {
            eprintln!(
                "跳过：未找到 nginx 二进制（{} 不存在；可用 PANEL_NGINX_BIN 指定）",
                bin.display()
            );
            return;
        }
        // 相对 include 的源目录。本机没装 nginx 时，可以指向从 .deb 里解出来的
        // `etc/nginx`（那里有 fastcgi_params 等发行版文件）。
        let conf_src = std::path::PathBuf::from(
            std::env::var("PANEL_NGINX_CONF_DIR").unwrap_or_else(|_| "/etc/nginx".into()),
        );
        if !conf_src.is_dir() {
            eprintln!(
                "跳过：未找到 nginx 配置目录（{} 不存在；可用 PANEL_NGINX_CONF_DIR 指定）",
                conf_src.display()
            );
            return;
        }

        // 组合覆盖全部渲染分支：3 种站点类型 × 2 个 WAF 档位 × 限速开关，外加无 WAF 基线
        let mut specs: Vec<SiteSpec> = Vec::new();
        for kind in [
            SiteKind::Static,
            SiteKind::ReverseProxy {
                upstreams: vec!["http://127.0.0.1:3000".into(), "http://127.0.0.1:3001".into()],
            },
            SiteKind::Php { fpm: "unix:/run/php/php8.2-fpm.sock".into() },
        ] {
            for profile in [WafProfile::Basic, WafProfile::Strict] {
                for rate in [None, Some(10u32)] {
                    let mut s = spec_static();
                    s.kind = kind.clone();
                    // 非特权环境下 :80/:443 会被内核拒绝 bind —— **`nginx -t` 会真的去
                    // bind**（它靠端口冲突来检测配置里的重复 `listen`），于是校验会因
                    // 权限失败，而这与配置内容无关。测试改用高位端口：WAF 片段与端口
                    // 无关，结论不受影响。
                    s.listen = vec![18080, 18443];
                    s.waf = Some(WafSpec { profile, rate_per_sec: rate, burst: 20, conn_max: None, conn_idle_timeout: None, observe: false, uri_rate_rules: Vec::new(), method_allow: Vec::new() });
                    specs.push(s);
                }
            }
        }
        let mut baseline = spec_static();
        baseline.listen = vec![18080, 18443];
        specs.push(baseline);

        let base = std::env::temp_dir()
            .join(format!("panel-nginx-t-{}-{}", std::process::id(), uniq_counter()));
        std::fs::create_dir_all(base.join("conf")).unwrap();
        std::fs::create_dir_all(base.join("logs")).unwrap();

        for (i, s) in specs.iter().enumerate() {
            let frag = base.join("site.conf");
            let rendered = render_nginx(s);
            std::fs::write(&frag, &rendered).unwrap();
            // **复用生产那三份实现**（wrapper / argv / include 搬运），不另抄一份：
            // 抄一份必然漂移，而漂移的方向恰恰是"测试通过了、生产那套没通过"。
            stage_relative_includes(&rendered, &conf_src, &base.join("conf"))
                .await
                .unwrap();
            std::fs::write(base.join("conf/nginx.conf"), validate_wrapper(&base, &frag)).unwrap();

            let out = std::process::Command::new(&bin)
                .args(nginx_test_argv(&base))
                .output()
                .expect("启动 nginx 失败");
            assert!(
                out.status.success(),
                "第 {i} 份配置未通过真实 nginx 语法校验（kind={:?}）：\n{}\n--- 渲染结果 ---\n{}",
                s.kind,
                String::from_utf8_lossy(&out.stderr),
                render_nginx(s)
            );
        }

        // ── 阴性对照：喂一份**故意非法**的片段，必须被判失败 ──
        // 这一条才是真正钉住本次修复的断言。旧实现只给 `-p`，而 Debian 的 nginx
        // 把 `--conf-path` 编成了绝对路径 → `-p` 不生效 → 无论片段多离谱，测的
        // 都是系统的 /etc/nginx/nginx.conf：系统里没装 nginx 时它报"文件不存在"，
        // 装了 nginx 之后它又**恒为通过**。两种表现都不指向真正的问题，
        // 而生成片段里的语法错误会一路部署到线上（reload 失败留下坏配置，
        // 下次 nginx 重启直接起不来）。
        let bad = base.join("bad.conf");
        std::fs::write(&bad, "this_is_not_an_nginx_directive 1;\n").unwrap();
        std::fs::write(base.join("conf/nginx.conf"), validate_wrapper(&base, &bad)).unwrap();
        let out = std::process::Command::new(&bin)
            .args(nginx_test_argv(&base))
            .output()
            .expect("启动 nginx 失败");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "非法片段必须被判失败，否则说明校验根本没读到它");
        assert!(
            err.contains("bad.conf"),
            "报错应当指向我们自己生成的片段文件（证明真的读到了它），实际是：{err}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn render_static_contains_core_directives() {
        let out = render_nginx(&spec_static());
        assert!(out.contains("listen 80;"), "{out}");
        // 无证书时**不得**监听 443（详见 render_nginx 里的说明：裸 `listen 443` 会让
        // 同机任一 `listen 443 ssl` 站点把**整份** nginx 配置拖成 emerg）。
        assert!(!out.contains("listen 443"), "无证书时不应监听 443: {out}");
        assert!(!out.contains("ssl;"), "无证书时不应出现 ssl: {out}");
        assert!(out.contains("server_name example.com www.example.com;"), "{out}");
        assert!(out.contains("root /var/www/example;"), "{out}");
        assert!(out.contains("try_files $uri $uri/ =404;"), "{out}");
    }

    /// 回归防护：无证书站点与「有证书 + 443 ssl」的站点同机共存时，前者不得裸监听
    /// 443 —— 那会让 nginx 直接 emerg，**整份**配置（含其它正常站点）全部加载失败。
    /// 修好前此断言为 1（存在裸 `listen 443;`），修好后为 0。
    #[test]
    fn render_no_tls_site_never_bare_listens_443_beside_ssl_site() {
        let no_tls = spec_static(); // listen=[80,443]，tls_cert/tls_key 均为 None
        let mut with_tls = spec_static();
        with_tls.server_names = vec!["secure.example".into()];
        with_tls.tls_cert = Some(PathBuf::from("/tmp/secure.example.crt"));
        with_tls.tls_key = Some(PathBuf::from("/tmp/secure.example.key"));

        let combined = format!("{}{}", render_nginx(&no_tls), render_nginx(&with_tls));
        assert!(combined.contains("listen 443 ssl;"), "有证书站点应 ssl 监听 443: {combined}");
        assert_eq!(
            combined.matches("listen 443;").count(),
            0,
            "无证书站点不得裸监听 443（会让整份 nginx 配置 emerg）: {combined}"
        );
        // 无证书站点仍须保留明文 80，别把站点一起修没了
        assert!(combined.contains("listen 80;"), "{combined}");
    }

    #[test]
    fn render_force_https_with_tls_adds_redirect_and_ssl() {
        let mut s = spec_static();
        s.force_https = true;
        s.tls_cert = Some(PathBuf::from("/etc/forkpanel/ssl/example.com.crt"));
        s.tls_key = Some(PathBuf::from("/etc/forkpanel/ssl/example.com.key"));
        let out = render_nginx(&s);
        assert!(out.contains("return 301 https://$host$request_uri;"), "{out}");
        assert!(out.contains("listen 443 ssl;"), "{out}");
        assert!(out.contains("ssl_certificate     /etc/forkpanel/ssl/example.com.crt;"), "{out}");
        assert!(out.contains("ssl_certificate_key /etc/forkpanel/ssl/example.com.key;"), "{out}");
        // 80 只应出现在重定向块一次，主块不再监听 80
        assert_eq!(out.matches("listen 80;").count(), 1, "{out}");
    }

    #[test]
    fn render_reverse_proxy_sets_headers() {
        let mut s = spec_static();
        s.kind = SiteKind::ReverseProxy { upstreams: vec!["http://127.0.0.1:3000".into()] };
        let out = render_nginx(&s);
        assert!(out.contains("proxy_pass http://127.0.0.1:3000;"), "{out}");
        assert!(out.contains("proxy_set_header Host $host;"), "{out}");
        assert!(out.contains("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;"), "{out}");
        // ⚠ 断言必须**只看主 location 块**：反代站点另有 ACME 挑战 location
        // （合法地含 try_files），全文查 try_files 会误伤那条。
        let main = out
            .split("location / {")
            .nth(1)
            .and_then(|t| t.split('}').next())
            .expect("应有主 location 块");
        assert!(!main.contains("try_files"), "反代的主 location 不该用 try_files: {main}");
        assert!(!main.contains("root "), "反代的主 location 不该自带 root（用 server 级 root）: {main}");
        // 单后端不该建 upstream 块：多一层间接没有收益
        assert!(!out.contains("upstream "), "单后端不应生成 upstream 块: {out}");
    }

    #[test]
    fn render_multi_upstream_puts_block_at_http_level() {
        let mut s = spec_static();
        s.kind = SiteKind::ReverseProxy {
            upstreams: vec!["http://127.0.0.1:3000".into(), "http://127.0.0.1:3001".into()],
        };
        let out = render_nginx(&s);
        // upstream 是 http 级指令：必须排在 server 之前，否则 nginx -t 会整份拒绝
        let up = out.find("upstream ").expect("应生成 upstream 块");
        let srv = out.find("server {").expect("应有 server 块");
        assert!(up < srv, "upstream 块必须在 server 之前: {out}");
        // server 指令只接受 host:port
        assert!(out.contains("server 127.0.0.1:3000;"), "{out}");
        assert!(!out.contains("server http://"), "upstream 内不得出现 scheme: {out}");
        assert!(out.contains("proxy_pass http://panel_"), "proxy_pass 应指向 upstream 名: {out}");
    }

    #[test]
    fn render_php_passes_to_fpm() {
        let mut s = spec_static();
        s.kind = SiteKind::Php { fpm: "unix:/run/php/php8.2-fpm.sock".into() };
        let out = render_nginx(&s);
        assert!(out.contains("fastcgi_pass unix:/run/php/php8.2-fpm.sock;"), "{out}");
        assert!(out.contains("SCRIPT_FILENAME $document_root$fastcgi_script_name;"), "{out}");
        assert!(out.contains("location ~ \\.php$"), "{out}");
    }

    #[test]
    fn render_reverse_proxy_supports_websocket() {
        let mut s = spec_static();
        s.kind = SiteKind::ReverseProxy { upstreams: vec!["http://127.0.0.1:3000".into()] };
        let out = render_nginx(&s);
        // 升级头 + HTTP/1.1 长连接：WebSocket 握手才能成功
        assert!(out.contains("proxy_http_version 1.1;"), "{out}");
        assert!(out.contains("proxy_set_header Upgrade $http_upgrade;"), "{out}");
        // map 动态决定 Connection（普通请求 keep-alive、WS 升级），变量名每站唯一
        let ws_var = format!("${}_ws", upstream_name(&s.server_names));
        assert!(out.contains(&format!("map $http_upgrade {ws_var} {{")), "{out}");
        assert!(out.contains(&format!("proxy_set_header Connection {ws_var};")), "{out}");
        // 单后端仍不该建 upstream 块
        assert!(!out.contains("upstream "), "单后端不应生成 upstream 块: {out}");
    }

    #[test]
    fn render_spa_fallback_uses_index_html() {
        let mut s = spec_static();
        s.spa_fallback = true;
        let out = render_nginx(&s);
        assert!(out.contains("try_files $uri $uri/ /index.html;"), "{out}");
        // 同上：ACME 挑战 location 合法地含 =404，只能查主 location 块
        let main = out
            .split("location / {")
            .nth(1)
            .and_then(|t| t.split('}').next())
            .expect("应有主 location 块");
        assert!(!main.contains("=404"), "SPA 的主 location 不该回 404: {main}");
        // 非 SPA 仍是 =404（避免把未知路径当成 index 引发漏洞）
        let mut plain = spec_static();
        plain.spa_fallback = false;
        assert!(render_nginx(&plain).contains("try_files $uri $uri/ =404;"), "{plain:?}");
    }

    /// SPA 硬化的三块：资产 404 化 + `/index.html` 守卫 + 站点根 404 化。
    ///
    /// 判据来自 2026-10-22 的真机实测：只发 `try_files … /index.html` 时，
    /// ① 缺失的 `/missing.js` 会拿到 `200 + text/html`（MIME 陷阱）；
    /// ② `/index.html` 不存在时深链返回 **500**（internal redirection cycle）。
    #[test]
    fn spa_fallback_hardens_asset_and_empty_dir() {
        let mut s = spec_static();
        s.spa_fallback = true;
        let out = render_nginx(&s);
        // ① 资产缺失必须 404（绝不回退成 HTML）
        assert!(
            out.contains("location ~* \\.(js|css|mjs|map|json|woff2?|ttf|eot|png|jpe?g|gif|svg|ico|webp|txt|pdf)$ {"),
            "缺资产 404 化 location：\n{out}"
        );
        assert!(out.contains("try_files $uri =404;"), "{out}");
        // ② /index.html 守卫：=404 不再触发内部重定向，打断 500 循环
        assert!(out.contains("location = /index.html {"), "缺 index 守卫：\n{out}");
        // ③ 站点根从 403 变 404
        assert!(out.contains("location = / {"), "缺站点根 404 化：\n{out}");
        // 主回退仍在，且没被改成 404
        assert!(out.contains("try_files $uri $uri/ /index.html;"), "{out}");
    }

    /// 非 SPA 静态站：一块硬化都不该发（未知路径就该 404）。
    #[test]
    fn non_spa_static_has_no_hardening() {
        let mut s = spec_static();
        s.spa_fallback = false;
        let out = render_nginx(&s);
        assert!(!out.contains("location = /index.html"), "非 SPA 不该发 index 守卫：\n{out}");
        assert!(!out.contains("location ~* \\.(js|"), "非 SPA 不该发资产 location：\n{out}");
        assert!(out.contains("try_files $uri $uri/ =404;"), "{out}");
    }

    /// 多路由 + SPA：只发 `= /index.html` 守卫（放在段标之前），
    /// **不发**资产正则与 `location = /`。
    ///
    /// 不发资产正则的理由：每条路由都是 `^~`，任何路径都先被某条路由命中，
    /// 正则永远执行不到（死配置）；发 `location = /` 会抢走反代路由的根路径。
    #[test]
    fn routed_spa_hardens_only_index_guard() {
        let out = render_nginx(&spec_routed());
        assert!(out.contains("location = /index.html {"), "多路由 SPA 也需 index 守卫：\n{out}");
        // 资产正则与站点根守卫都不得出现
        assert!(
            !out.contains("location ~* \\.(js|css|"),
            "多路由不该发资产正则（^~ 会 bypass 它，属死配置）：\n{out}"
        );
        // `location = / {` 会被精确匹配抢走反代根路径，故不得出现
        assert!(
            !out.contains("location = / {"),
            "多路由不该发 location = /（会抢走反代路由的根路径）：\n{out}"
        );
    }

    /// 多路由但**没有任何 SPA 静态路由**时，一块硬化都不发。
    #[test]
    fn routed_without_spa_has_no_hardening() {
        let mut s = spec_routed();
        // 把唯一的静态路由也改成反代
        if let SiteKind::Routed { routes } = &mut s.kind {
            for route in routes.routes.iter_mut() {
                if matches!(route.kind, RouteKind::Static { .. }) {
                    route.kind =
                        RouteKind::Proxy { upstreams: vec!["http://127.0.0.1:3000".into()] };
                }
            }
        }
        let out = render_nginx(&s);
        assert!(!out.contains("location = /index.html"), "无 SPA 路由不该发守卫：\n{out}");
    }

    /// 多路由核心：`/` 静态 + `/api` 反代，各生成一条 `location ^~`。    /// 多路由核心：`/` 静态 + `/api` 反代，各生成一条 `location ^~`。
    ///
    /// 这正是「Vue dist + Go/Node API」这一最高频形态——此前必须拆成两个站点。
    #[test]
    fn routed_site_renders_one_caret_prefix_location_per_route() {
        let out = render_nginx(&spec_routed());
        assert!(out.contains("location ^~ / {"), "缺兜底路由：\n{out}");
        assert!(out.contains("location ^~ /api {"), "缺 /api 路由：\n{out}");
        assert!(out.contains("proxy_pass http://127.0.0.1:3000;"), "反代目标错：\n{out}");
        // / 是 SPA 静态 → 回退 index.html
        assert!(out.contains("try_files $uri $uri/ /index.html;"), "/ 应为 SPA 静态：\n{out}");
    }

    /// #2 的核心约束：**多路由下必须全部用 `^~` 前缀，一条正则都不用**。
    ///
    /// 理由：nginx 里`^~` 前缀命中后**永不再走正则**，这让「用户写的 prefix」
    /// 与「deny/WAF 的正则 location」的优先级变得确定。反之若用普通前缀，
    /// 谁先命中就取决于配置里的书写顺序——多站点 conf 拼进同一 http 上下文时
    /// 这种顺序依赖极难排查。
    #[test]
    fn routed_sites_use_no_regex_locations() {
        let out = render_nginx(&spec_routed());
        // ⚠ 断言只针对**路由表段**（`# ── 多路由` 到下一个段标/结尾）。
        // deny 与 ACME 那几条**必须仍是正则**——它们要拦的是「任意路径下的
        // 敏感文件」（`/api/.env`、`/admin/.git/config`），换成前缀就漏了。
        // 「路由表不用正则」与「防护规则用正则」是两件事，别混为一谈。
        let routed_section = out
            .split("── 多路由")
            .nth(1)
            .expect("应有多路由段");
        for line in routed_section.lines().filter(|l| l.contains("location ")) {
            assert!(
                line.contains("location ^~ "),
                "路由表只允许 ^~ 前缀（禁正则），发现：{line}\n{routed_section}"
            );
        }
        // 反向确认：防护规则确实还在（且是正则形态）
        assert!(out.contains(r#"if ($uri ~ "/[.](?!well-known/)") { return 403; }"#), "{out}");
        // 反代请求头一行不能少（Host/真实 IP 是反代的 basics）
        assert!(out.contains("proxy_set_header Host $host;"), "{out}");
        assert!(out.contains("proxy_set_header X-Real-IP $remote_addr;"), "{out}");
    }

    /// 排序必须按前缀长度降序——`/api/admin` 要先于 `/api` 先于 `/`。
    /// 即便 nginx 前缀匹配本身挑最长，显式降序也让「配置文本顺序 = 生效顺序」。
    #[test]
    fn routed_routes_render_in_longest_prefix_first_order() {
        let mut s = spec_static();
        let routes = SiteRoutes {
            routes: vec![
                SiteRoute { prefix: "/".into(), kind: RouteKind::Static { spa: false, root: None } },
                SiteRoute { prefix: "/api".into(), kind: RouteKind::Static { spa: false, root: None } },
                SiteRoute {
                    prefix: "/api/admin".into(),
                    kind: RouteKind::Proxy { upstreams: vec!["http://127.0.0.1:9000".into()] },
                },
            ],
        };
        s.kind = SiteKind::Routed { routes: routes.clone() };
        let out = render_nginx(&s);
        let admin = out.find("location ^~ /api/admin {").expect("应有 /api/admin");
        let api = out.find("location ^~ /api {").expect("应有 /api");
        let root = out.find("location ^~ / {").expect("应有 /");
        assert!(admin < api && api < root, "顺序应按前缀长度降序：\n{out}");
        // 顺带验证 sorted() 与 fallback()
        assert_eq!(routes.fallback().map(|r| r.prefix.as_str()), Some("/"));
    }

    /// 多路由下两条反代路由各有多个后端 → upstream 块名**必须不同**。
    /// 撞名会让 nginx 以 `duplicate upstream` 拒绝加载**整份配置**
    /// （不止这个站点，全机 nginx 起不来）。
    #[test]
    fn routed_multi_upstream_blocks_have_unique_names() {
        let mut s = spec_static();
        s.kind = SiteKind::Routed {
            routes: SiteRoutes {
                routes: vec![
                    SiteRoute { prefix: "/".into(), kind: RouteKind::Static { spa: false, root: None } },
                    SiteRoute {
                        prefix: "/api".into(),
                        kind: RouteKind::Proxy {
                            upstreams: vec!["http://127.0.0.1:3000".into(), "http://127.0.0.1:3001".into()],
                        },
                    },
                    SiteRoute {
                        prefix: "/ws".into(),
                        kind: RouteKind::Proxy {
                            upstreams: vec!["http://127.0.0.1:4000".into(), "http://127.0.0.1:4001".into()],
                        },
                    },
                ],
            },
        };
        let out = render_nginx(&s);
        assert!(out.contains("upstream panel_example_com_api {"), "{out}");
        assert!(out.contains("upstream panel_example_com_ws {"), "{out}");
        // 两个 map 变量也不能重名
        assert!(out.contains("map $http_upgrade $panel_example_com_api_ws {"), "{out}");
        assert!(out.contains("map $http_upgrade $panel_example_com_ws_ws {"), "{out}");
        // 单后端路由不该建 upstream 块（少一层间接）
        let single = render_nginx(&spec_routed());
        assert!(!single.contains("upstream "), "单后端不该建 upstream 块：\n{single}");
    }

    /// 自定义配置片段：原样插入主 server 块**尾部**（闭合 `}` 之前）。
    /// 三个必须保住的语义：① 内容逐行原样（不重排缩进——写坏由 nginx -t 拦）；
    /// ② 空/仅空白片段不产生任何输出；③ 片段在 server 块内（`}` 之前）。
    #[test]
    fn custom_conf_inserted_before_server_close_brace() {
        let mut s = spec_static();
        s.custom_conf = Some("add_header X-Custom \"1\";\nlocation = /health { return 200; }".into());
        let out = render_nginx(&s);
        // ① 内容逐行原样
        assert!(out.contains("add_header X-Custom \"1\";"), "{out}");
        assert!(out.contains("location = /health { return 200; }"), "{out}");
        // ③ 片段位于 server 块的闭合 `}` 之前（不能掉到块外——那会改变指令作用域）
        let seg = out.find("add_header X-Custom").expect("片段应在输出中");
        let tail = &out[seg..];
        assert!(
            tail.contains("\n}\n"),
            "片段之后必须有 server 块的闭合花括号：\n{tail}"
        );
        // ② 空片段（None / 空白）不产生片段段标
        s.custom_conf = Some("   \n\t\n".into());
        assert!(
            !render_nginx(&s).contains("自定义配置片段"),
            "空白片段不应渲染任何内容"
        );
        s.custom_conf = None;
        assert!(!render_nginx(&s).contains("自定义配置片段"), "{out}");
    }

    /// www ↔ 非 www 跳转（020）：独立 server 块 + return 301，且**主块必须剔除来源
    /// 域名**——两块同名会让 nginx 报 conflicting server name 并按先声明者命中，
    /// 跳转直接失效（这是独立块方案唯一容易写错的地方，故用断言钉住）。
    #[test]
    fn www_redirect_emits_standalone_server_and_drops_source_name() {
        // server_names = [example.com, www.example.com]
        let mut s = spec_static();
        s.www_redirect = Some("to_bare".into());
        let out = render_nginx(&s);
        assert!(out.contains("return 301 $scheme://example.com$request_uri;"), "{out}");
        assert!(out.contains("    server_name www.example.com;\n"), "跳转块只命中来源域名：{out}");
        assert!(out.contains("    server_name example.com;\n"), "主块保留目标域名：{out}");
        assert_eq!(out.matches("    server_name ").count(), 2, "跳转块与主块各一条：{out}");
        // 反向：裸域 → www
        s.www_redirect = Some("to_www".into());
        assert!(render_nginx(&s).contains("return 301 $scheme://www.example.com$request_uri;"), "{s:?}");
        // off（默认）不生成任何跳转块
        s.www_redirect = Some("off".into());
        assert!(!render_nginx(&s).contains("$scheme://"), "off 不应生成跳转：{s:?}");
    }

    /// TLS 强化（020）：协议下限按档位**展开**、套件取预设、HSTS 仅在开启时输出。
    #[test]
    fn tls_hardening_emits_protocols_ciphers_and_hsts_only_when_enabled() {
        let mut s = spec_static();
        s.tls_cert = Some(PathBuf::from("/etc/forkpanel/ssl/example.com.crt"));
        s.tls_key = Some(PathBuf::from("/etc/forkpanel/ssl/example.com.key"));
        s.tls_min = Some("TLSv1.3".into());
        s.tls_profile = Some("strict".into());
        let out = render_nginx(&s);
        assert!(out.contains("ssl_protocols TLSv1.3;"), "{out}");
        // strict 档仍必须是 OpenSSL 套件名（TLSv1.3 套件名会让 nginx emerg，见 tls_ciphers）
        assert!(out.contains("ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384"), "{out}");
        assert!(out.contains("ssl_session_cache shared:"), "{out}");
        assert!(!out.contains("Strict-Transport-Security"), "HSTS 默认不开：{out}");
        // 开启后按 max-age / includeSubDomains / preload 逐项拼装
        s.hsts = true;
        s.hsts_max_age = 300;
        s.hsts_include_sub = true;
        let out2 = render_nginx(&s);
        assert!(out2.contains("Strict-Transport-Security \"max-age=300; includeSubDomains\" always;"), "{out2}");
        s.hsts_preload = true;
        assert!(render_nginx(&s).contains("max-age=300; includeSubDomains; preload"), "{s:?}");
        // 下限展开：TLSv1.2 → `TLSv1.2 TLSv1.3`
        s.tls_min = Some("TLSv1.2".into());
        assert!(render_nginx(&s).contains("ssl_protocols TLSv1.2 TLSv1.3;"), "{s:?}");
    }

    /// 伪静态（020）：预置模板替换默认 `=404` 兜底；custom 时原样输出用户文本。
    #[test]
    fn php_rewrite_preset_replaces_try_files() {
        let mut s = spec_static();
        s.kind = SiteKind::Php { fpm: "unix:/run/php/php8.2-fpm.sock".into() };
        assert!(render_nginx(&s).contains("try_files $uri $uri/ =404;"), "默认无伪静态：{s:?}");
        s.rewrite_preset = Some("wordpress".into());
        assert!(render_nginx(&s).contains("try_files $uri $uri/ /index.php?$args;"), "{s:?}");
        s.rewrite_preset = Some("laravel".into());
        assert!(render_nginx(&s).contains("try_files $uri $uri/ /index.php?$query_string;"), "{s:?}");
        // ThinkPHP 的差别在 php location 里拆 PATH_INFO
        s.rewrite_preset = Some("thinkphp".into());
        assert!(render_nginx(&s).contains("fastcgi_split_path_info"), "ThinkPHP 需拆 PATH_INFO：{s:?}");
        s.rewrite_preset = Some("custom".into());
        s.rewrite_custom = Some("try_files $uri $uri/ /custom.php?$args;".into());
        assert!(render_nginx(&s).contains("try_files $uri $uri/ /custom.php?$args;"), "{s:?}");
    }

    /// 多路由的 PHP 必须用 front controller 形式，**不能**用 `location ~ \.php$`。
    ///
    /// 这是 #2+#4 必须一起做的原因：`^~` 会屏蔽同级正则，若沿用单路由那套正则写法，
    /// PHP 请求会落到静态处理（源码被当文本下载，或直接 404）——一个更隐蔽的坏法。
    #[test]
    fn routed_php_uses_front_controller_not_regex() {
        let mut s = spec_static();
        s.kind = SiteKind::Routed {
            routes: SiteRoutes {
                routes: vec![
                    SiteRoute { prefix: "/".into(), kind: RouteKind::Static { spa: false, root: None } },
                    SiteRoute {
                        prefix: "/app".into(),
                        kind: RouteKind::Php {
                            fpm: "unix:/run/php/php8.2-fpm.sock".into(),
                            front_controller: "/app/public/index.php".into(),
                        },
                    },
                ],
            },
        };
        let out = render_nginx(&s);
        assert!(out.contains("location ^~ /app {"), "{out}");
        assert!(out.contains("fastcgi_pass unix:/run/php/php8.2-fpm.sock;"), "{out}");
        assert!(
            out.contains("fastcgi_param SCRIPT_FILENAME $document_root/app/public/index.php;"),
            "应把 SCRIPT_FILENAME 固定到 front controller：\n{out}"
        );
        // 关键：**路由表段内**不得出现正则 location（deny/ACME 的正则不在此段）
        let routed_section = out.split("── 多路由").nth(1).expect("应有多路由段");
        assert!(!routed_section.contains("location ~"), "路由表不得用正则 location：\n{routed_section}");
    }

    /// 多路由站点的 ACME 挑战路径与敏感文件 deny **仍然生效**——
    /// 它们是 server 级的，与路由表共存（这也是把两件事分开实现的原因）。
    #[test]
    fn routed_site_keeps_acme_and_deny_guards() {
        let out = render_nginx(&spec_routed());
        assert!(out.contains("location ^~ /.well-known/acme-challenge/"), "{out}");
        assert!(out.contains(r#"if ($uri ~ "/[.](?!well-known/)") { return 403; }"#), "{out}");
    }

    /// 修复 #1：反代站点的 ACME http-01 挑战路径。
    ///
    /// 此前反代站点只有 `location / { proxy_pass … }`，certbot 的挑战请求会被
    /// **转发给后端** → 拉不到 token → 签发静默失败。判据是「配置里必须有一条
    /// 从磁盘 root 取挑战文件的 location，且优先级高于任何正则」。
    #[test]
    fn acme_challenge_path_survives_reverse_proxy() {
        let mut s = spec_static();
        s.kind = SiteKind::ReverseProxy { upstreams: vec!["http://127.0.0.1:3000".into()] };
        let out = render_nginx(&s);
        assert!(
            out.contains("location ^~ /.well-known/acme-challenge/ {"),
            "反代站点必须有 ACME 挑战 location，否则挑战请求会被转发给后端：\n{out}"
        );
        assert!(out.contains("root /var/www/example;"), "挑战 location 应复用站点 root：\n{out}");
        // `^~` 是关键：命中后不再走正则，deny 规则抢不走挑战路径
        let acme = out
            .split("location ^~ /.well-known/acme-challenge/ {")
            .nth(1)
            .and_then(|t| t.split('}').next())
            .expect("应能切出 ACME location 块");
        assert!(acme.contains("try_files $uri =404;"), "挑战文件不存在应 404（不能当索引）：\n{acme}");
        // 挑战 location 必须排在 proxy 的主 location **之前**（可读性/可维护性，
        // 且让「挑战优先」在配置文本上就是显然的）
        let acme_at = out.find("location ^~ /.well-known/acme-challenge/").unwrap();
        let proxy_at = out.find("proxy_pass ").unwrap();
        assert!(acme_at < proxy_at, "ACME location 应排在 proxy_pass 之前：\n{out}");
    }

    /// 修复 #1 的覆盖广度：三种「有 root」的类型都要有挑战路径，
    /// 只有整站重定向（不输出 root）例外。
    #[test]
    fn acme_challenge_path_covers_all_root_bearing_kinds() {
        let mut proxy = spec_static();
        proxy.kind = SiteKind::ReverseProxy { upstreams: vec!["http://127.0.0.1:3000".into()] };
        let mut php = spec_static();
        php.kind = SiteKind::Php { fpm: "unix:/run/php/php8.2-fpm.sock".into() };

        for (name, spec) in [
            ("static", spec_static()),
            ("proxy", proxy),
            ("php", php),
        ] {
            let out = render_nginx(&spec);
            assert!(
                out.contains("location ^~ /.well-known/acme-challenge/ {"),
                "{name} 站点缺 ACME 挑战 location：\n{out}"
            );
        }

        // 重定向站不输出 root，挑战路径对它无意义（证书由目标站负责）
        let mut rd = spec_static();
        rd.kind = SiteKind::Redirect { target: "https://x.example.com".into(), code: 301 };
        let out = render_nginx(&rd);
        assert!(!out.contains("acme-challenge"), "重定向站不该输出挑战 location：\n{out}");
    }

    /// 修复 #3：敏感文件拒绝**默认生效**（不依赖 WAF）。
    ///
    /// 此前 deny 只在 `waf: Some(..)` 时才生成 —— 不开 WAF 的站点连 `.git` 都能下载。
    #[test]
    fn sensitive_files_are_denied_without_waf() {
        let out = render_nginx(&spec_static());
        assert!(out.contains("return 403; }"), "默认站点就该有 deny 规则：\n{out}");
        // 隐藏文件（放行 .well-known）
        assert!(out.contains(r#"if ($uri ~ "/[.](?!well-known/)") { return 403; }"#), "缺隐藏文件拒绝：\n{out}");
        // 版本库目录
        assert!(out.contains(r#"if ($uri ~* "/[.](git|svn|hg)(/|$)") { return 403; }"#), "缺版本库目录拒绝：\n{out}");
        // 备份与编辑器残留
        assert!(out.contains("swp|save|tar"), "缺备份 / 残留文件拒绝：\n{out}");
        // 目录类规则误杀面大，**只**在严格档
        assert!(!out.contains("logs?|backup"), "默认档不该有目录类 deny：\n{out}");
    }

    /// 回归：多路由上线后实测 `/.env` 返回 **200 + 文件内容**（源码直接被下载走）。
    ///
    /// 根因是 `location ^~` 会**屏蔽同级正则 location** —— deny 原先是
    /// `location ~ …`，被 `location ^~ /` 抢先命中后整条规则不执行。
    /// 因此 deny 必须落在 **server 级 `if`**（rewrite 阶段，早于 location 匹配）。
    ///
    /// 这条断言锁住「deny 是 `if` 而非 `location`」——形态改回去就会红。
    #[test]
    fn deny_rules_must_be_server_level_if_not_location() {
        let out = render_nginx(&spec_routed());
        assert!(
            out.contains(r#"if ($uri ~ "/[.](?!well-known/)") { return 403; }"#),
            "敏感文件拒绝必须是 server 级 if（rewrite 阶段），否则被 ^~ 屏蔽：\n{out}"
        );
        // 反向断言：deny **不得**再以正则 location 形态出现
        assert!(
            !out.contains("location ~ /[.]") && !out.contains("location ~* /[.]"),
            "deny 不许用正则 location（^~ 会屏蔽它）：\n{out}"
        );
        // 所有 return 403 都必须在 server 块内（缩进 4 空格），不依赖任何 location
        for line in out.lines().filter(|l| l.trim_start().starts_with("if ($uri")) {
            assert!(
                line.starts_with("    if ($uri"),
                "deny 的 if 必须在 server 块内：{line}\n{out}"
            );
        }
    }

    /// deny 必须覆盖**任意层级**的隐藏文件，不只是顶层。
    ///
    /// 实测：`^/[.]`（带锚点）时 `/admin/.env` 与 `/api/.env` 全部漏过——
    /// 多路由让站点有了子路径，这个漏洞才暴露。去掉 `^` 后 `/[.]` 匹配任意位置，
    /// 而 `/a.b.c` 这类正常名不受影响（`.` 前面是字母而非 `/`）。
    ///
    /// 同时锁住 `.well-known` 的放行不能被这个"放宽"误伤。
    #[test]
    fn deny_covers_nested_paths_but_still_exempts_well_known() {
        let out = render_nginx(&spec_routed());
        // 不能有 `^` 锚点
        assert!(
            !out.contains(r#"if ($uri ~ "^/[.]"#),
            "隐藏文件规则不能锚定 ^（否则 /admin/.env 漏过）：\n{out}"
        );
        assert!(!out.contains(r#"~* "^/[.](git|svn|hg)"#), "版本库规则同样不能锚定 ^：\n{out}");
        // 但放行 .well-known 的前瞻必须仍在
        assert!(out.contains(r#"/[.](?!well-known/)"#), "必须保留 .well-known 放行：\n{out}");
        assert!(
            out.contains(r#"location ^~ /.well-known/acme-challenge/"#),
            "挑战路径必须仍在：\n{out}"
        );
    }

    /// deny 放行 `/.well-known` 是硬要求——一刀切会把证书签发/续期打死，
    /// 且症状是「证书莫名过期」，与这条规则毫无字面关联，最难排查。
    #[test]
    fn deny_rules_exempt_well_known() {
        for (name, spec) in [
            ("no-waf", spec_static()),
            ("basic", spec_waf(WafProfile::Basic, None, 0)),
            ("strict", spec_waf(WafProfile::Strict, None, 0)),
        ] {
            let out = render_nginx(&spec);
            assert!(
                out.contains(r#"if ($uri ~ "/[.](?!well-known/)") { return 403; }"#),
                "{name}: 隐藏文件规则必须放行 /.well-known：\n{out}"
            );
            assert!(
                out.contains("location ^~ /.well-known/acme-challenge/"),
                "{name}: 必须有显式的挑战 location：\n{out}"
            );
        }
    }

    #[test]
    fn render_redirect_returns_code_and_target() {
        let mut s = spec_static();
        s.kind = SiteKind::Redirect { target: "https://new.example.com".into(), code: 301 };
        let out = render_nginx(&s);
        // 整站重定向：只发 return，不输出 root / index / location
        assert!(out.contains("return 301 https://new.example.com$request_uri;"), "{out}");
        assert!(!out.contains("root "), "重定向不应输出 root: {out}");
        assert!(!out.contains("location "), "重定向不应输出 location: {out}");
        assert!(!out.contains("try_files"), "重定向不应输出 try_files: {out}");
    }

    // ── 应用托管（systemd 单元渲染） ──

    fn app_spec() -> AppUnitSpec {
        AppUnitSpec {
            unit: app_unit_name("blog"),
            description: "ForkPanel 应用 blog".into(),
            workdir: PathBuf::from("/srv/apps/blog"),
            exec_start: "node server.js".into(),
            run_user: Some("www-data".into()),
            env: vec![("NODE_ENV".into(), "production".into())],
            port: 3000,
            auto_restart: true,
        }
    }

    #[test]
    fn render_app_unit_emits_core_directives() {
        let out = render_app_unit(&app_spec());
        for want in [
            "[Unit]", "[Service]", "[Install]",
            "WorkingDirectory=/srv/apps/blog",
            "ExecStart=node server.js",
            "User=www-data",
            "Environment=\"NODE_ENV=production\"",
            "Restart=always",
            "WantedBy=multi-user.target",
        ] {
            assert!(out.contains(want), "缺 {want}: {out}");
        }
    }

    #[test]
    fn render_app_unit_restart_toggle() {
        let mut s = app_spec();
        s.auto_restart = false;
        let out = render_app_unit(&s);
        assert!(out.contains("Restart=no"), "{out}");
        assert!(!out.contains("Restart=always"), "{out}");
    }

    #[test]
    fn render_app_unit_escapes_specifier_and_injection() {
        let mut s = app_spec();
        // `%` 必须双写成 `%%`：否则 systemd 当 specifier 展开（路径里的 % 被静默替换掉）
        s.workdir = PathBuf::from("/srv/100%/app");
        s.exec_start = "node /srv/100%/s.js".into();
        // 换行是**注入点**：不剔除会让值里的内容变成新的 systemd 指令
        s.env = vec![("A".into(), "x\nRestart=no".into())];
        let out = render_app_unit(&s);
        assert!(out.contains("WorkingDirectory=/srv/100%%/app"), "{out}");
        assert!(out.contains("ExecStart=node /srv/100%%/s.js"), "{out}");
        assert!(!out.contains("x\nRestart=no"), "换行必须被剔除（注入点）: {out}");
        assert!(out.contains("Environment=\"A=x Restart=no\""), "{out}");
        // 整个单元里只能有一条 **以 Restart= 开头的指令行** —— 值里那条必须已被折平。
        // 注意按「行首」判定：折叠后的 env 值里合法地含有 "Restart=no" 这个文本片段
        // （它在 Environment= 行内部，不是独立指令），直接 `matches("Restart=")` 会误计。
        let directive_lines = out.lines().filter(|l| l.starts_with("Restart=")).count();
        assert_eq!(directive_lines, 1, "{out}");
    }

    #[test]
    fn app_unit_name_is_valid_systemd_name() {
        // 站点名白名单**允许** `..`（如 `a..b`），而 systemd 单元名禁止 → 派生时必须折叠，
        // 否则会出现"校验通过却装不进 systemd"的死角。
        for app in ["blog", "my-app", "a.b", "a..b", "api_v2"] {
            let u = app_unit_name(app);
            assert!(!u.contains(".."), "单元名残留 `..`: {u}");
            assert!(panel_core::rules::is_valid_unit_name(&u), "派生单元名不合法: {u}");
            assert!(u.starts_with("panel-app-") && u.ends_with(".service"), "{u}");
        }
    }

    #[test]
    fn slug_sanitizes_and_defaults() {
        assert_eq!(slug("example.com"), "example.com");
        assert_eq!(slug("a/b c"), "a_b_c");
        assert_eq!(slug(""), "site");
    }

    #[test]
    fn conf_path_is_namespaced_and_derived_from_first_host() {
        let p = nginx_server().conf_path(&["foo.example".into(), "bar.example".into()]);
        assert!(p.to_string_lossy().ends_with("panel-foo.example.conf"), "{p:?}");
    }

    #[test]
    fn render_rejects_empty_server_names() {
        let mut s = spec_static();
        s.server_names.clear();
        assert!(nginx_server().render(&s).is_err());
    }

    #[test]
    fn render_rejects_when_no_webserver() {
        let ws = LinuxWebServer { name: None, paths: Arc::new(LinuxPathLayout::default()) };
        assert!(matches!(ws.render(&spec_static()), Err(PanelError::Unsupported(_))));
    }

    fn caddy_server() -> LinuxWebServer {
        LinuxWebServer { name: Some("caddy"), paths: Arc::new(LinuxPathLayout::default()) }
    }

    // ── caddy 基础样板渲染（纯函数黄金单测；validate/reload 的 CLI 沙箱无 caddy 未真机验证）──

    #[test]
    fn caddy_static_renders_http_site_with_root_and_file_server() {
        let out = render_caddy(&spec_static());
        // 无证书 → 仅 http，绝不产出 https/443（同 nginx 纪律）
        assert!(out.contains("http://example.com, http://www.example.com {"), "应 http 站点块（多域名列表）：{out}");
        assert!(!out.contains("https://"), "无证书不得出现 https：{out}");
        assert!(out.contains("root * /var/www/example"), "应声明 root：{out}");
        assert!(out.contains("file_server"), "静态站应 file_server：{out}");
    }

    /// ⚠⚠ 原断言只查 `contains("try_files {path} {path}/ /index.html")`——而
    /// **非法嵌套** `file_server { try_files ... }` 的文本里也含这个子串，所以
    /// 那条语法错误（caddy 拒绝加载）在黄金单测下活了下来。现补"不得嵌套"断言。
    #[test]
    fn caddy_spa_fallback_emits_try_files_index_html() {
        let mut s = spec_static();
        s.spa_fallback = true;
        let out = render_caddy(&s);
        assert!(out.contains("try_files {path} {path}/ /index.html"), "SPA 回退：{out}");
        // `try_files` 是 site 级指令，必须与 `file_server` 平级——
        // 嵌套进 file_server 会被 caddy 拒析（caddy 2.10.0 实测）
        assert!(
            !out.contains("file_server {\n\t\ttry_files"),
            "try_files 不得嵌进 file_server（caddy 拒绝解析）：\n{out}"
        );
        // 资产 404 化：命名匹配器 + handle 分流（caddy 2.10.0 实测有效）
        assert!(out.contains("@assets path_regexp"), "缺资产匹配器：\n{out}");
        assert!(out.contains("handle @assets {"), "缺资产 handle：\n{out}");
        assert!(out.contains("handle {"), "缺回退 handle：\n{out}");
    }

    /// caddy 多路由 + SPA：只修语法，**不发资产 handle**。
    ///
    /// 理由：资产 handle 若排在反代 handle 之前，会把 `/api/foo.js` 这类反代
    /// 路径也抢去 file_server（404）——与 nginx 侧"多路由不发资产正则"同源。
    #[test]
    fn caddy_routed_spa_fixes_syntax_only() {
        let mut s = spec_routed();
        s.kind = SiteKind::Routed {
            routes: crate::SiteRoutes {
                routes: vec![crate::SiteRoute {
                    prefix: "/".into(),
                    kind: crate::RouteKind::Static { spa: true, root: None },
                }],
            },
        };
        let out = render_caddy(&s);
        assert!(out.contains("try_files {path} {path}/ /index.html"), "多路由 SPA 回退：\n{out}");
        assert!(
            !out.contains("file_server {\n\t\t\ttry_files"),
            "try_files 不得嵌进 file_server：\n{out}"
        );
        // 多路由不发资产 handle（会抢反代路径）
        assert!(!out.contains("@assets"), "多路由不该发资产匹配器：\n{out}");
    }

    #[test]
    fn caddy_reverse_proxy_sets_upstream_and_client_headers() {
        let mut s = spec_static();
        s.kind = SiteKind::ReverseProxy { upstreams: vec!["http://127.0.0.1:3000".into()] };
        let out = render_caddy(&s);
        assert!(out.contains("reverse_proxy http://127.0.0.1:3000"), "应反代到后端：{out}");
        assert!(out.contains("header_up Host {host}"), "应透传 Host：{out}");
        assert!(out.contains("header_up X-Forwarded-Proto {scheme}"), "应透传 Proto：{out}");
    }

    #[test]
    fn caddy_php_normalizes_unix_socket_and_host_port() {
        // 纯函数：nginx `unix:/x` → caddy `unix//x`（双斜杠）；host:port 原样
        assert_eq!(caddy_fpm_upstream("unix:/run/php/php8.2-fpm.sock"), "unix//run/php/php8.2-fpm.sock");
        assert_eq!(caddy_fpm_upstream("127.0.0.1:9000"), "127.0.0.1:9000");
        let mut s = spec_static();
        s.kind = SiteKind::Php { fpm: "unix:/run/php/php8.2-fpm.sock".into() };
        let out = render_caddy(&s);
        assert!(out.contains("php_fastcgi unix//run/php/php8.2-fpm.sock"), "fpm 应归一化：{out}");
    }

    #[test]
    fn caddy_tls_site_uses_https_and_tls_directive() {
        let mut s = spec_static();
        s.tls_cert = Some(PathBuf::from("/etc/forkpanel/tls/example.crt"));
        s.tls_key = Some(PathBuf::from("/etc/forkpanel/tls/example.key"));
        let out = render_caddy(&s);
        assert!(out.contains("https://example.com, https://www.example.com {"), "有证书应 https（多域名）：{out}");
        assert!(out.contains("tls /etc/forkpanel/tls/example.crt /etc/forkpanel/tls/example.key"), "应 tls 指令：{out}");
    }

    #[test]
    fn caddy_force_https_with_tls_adds_http_redirect_block() {
        let mut s = spec_static();
        s.tls_cert = Some(PathBuf::from("/etc/forkpanel/tls/example.crt"));
        s.tls_key = Some(PathBuf::from("/etc/forkpanel/tls/example.key"));
        s.force_https = true;
        let out = render_caddy(&s);
        // 手动 tls 不会自动重定向，须显式 http 块 301 → https；{host} 占位符覆盖多域名
        assert!(out.contains("http://example.com, http://www.example.com {"), "应有独立 http 重定向块（覆盖全部域名）：{out}");
        assert!(out.contains("redir https://{host}{uri} permanent"), "应 301 跳 https：{out}");
    }

    #[test]
    fn caddy_www_redirect_to_www_emits_block_and_excludes_source() {
        let mut s = spec_static();
        s.www_redirect = Some("to_www".into());
        let out = render_caddy(&s);
        // 来源域 example.com 进跳转块、不进主块（两块争主机会让 caddy 报警）
        assert!(out.contains("http://example.com {\n\tredir {scheme}://www.example.com{uri} permanent"), "裸域→www 跳转块：{out}");
        assert!(out.contains("http://www.example.com {"), "主块只含 www 域：{out}");
    }

    #[test]
    fn caddy_www_redirect_to_bare_emits_block_and_excludes_source() {
        // spec_static 的 names 含 www.example.com；to_bare：www → 裸域
        let mut s = spec_static();
        s.www_redirect = Some("to_bare".into());
        let out = render_caddy(&s);
        assert!(out.contains("http://www.example.com {\n\tredir {scheme}://example.com{uri} permanent"), "www→裸域跳转块：{out}");
        assert!(out.contains("http://example.com {"), "主块只含裸域：{out}");
    }

    #[test]
    fn caddy_tls_protocols_and_hsts_on_tls_site() {
        let mut s = spec_static();
        s.tls_cert = Some(PathBuf::from("/etc/forkpanel/tls/example.crt"));
        s.tls_key = Some(PathBuf::from("/etc/forkpanel/tls/example.key"));
        s.tls_min = Some("TLSv1.2".into());
        s.hsts = true;
        s.hsts_max_age = 31536000;
        s.hsts_include_sub = true;
        let out = render_caddy(&s);
        assert!(out.contains("tls /etc/forkpanel/tls/example.crt /etc/forkpanel/tls/example.key {"), "tls 块：{out}");
        assert!(out.contains("protocols tls1.2 tls1.3"), "TLS 下限→protocols：{out}");
        assert!(out.contains("header Strict-Transport-Security \"max-age=31536000; includeSubDomains\""), "HSTS：{out}");
    }

    #[test]
    fn caddy_tls_min_v13_maps_to_tls13_only() {
        assert_eq!(caddy_tls_protocols(Some("TLSv1.3")), "tls1.3");
        // caddy v2 最低 tls1.2：更低下限如实回落
        assert_eq!(caddy_tls_protocols(Some("TLSv1.1")), "tls1.2 tls1.3");
        assert_eq!(caddy_tls_protocols(None), "tls1.2 tls1.3");
    }

    #[test]
    fn caddy_ip_whitelist_and_blacklist_use_matchers() {
        let mut s = spec_static();
        s.ip_allow = Some(vec!["10.0.0.0/8".into(), "192.168.1.5".into()]);
        let out = render_caddy(&s);
        assert!(out.contains("@panel_example_com_blocked not remote_ip 10.0.0.0/8 192.168.1.5"), "白名单 matcher：{out}");
        assert!(out.contains("respond @panel_example_com_blocked 403"), "名单外 403：{out}");
        // 白名单模式忽略 ip_deny（同 nginx：二者互斥、白名单优先）
        s.ip_deny = Some(vec!["1.2.3.4".into()]);
        assert!(!render_caddy(&s).contains("_denied"), "白名单优先时黑名单应被忽略");

        let mut d = spec_static();
        d.ip_deny = Some(vec!["1.2.3.4".into()]);
        let out2 = render_caddy(&d);
        assert!(out2.contains("@panel_example_com_denied remote_ip 1.2.3.4"), "黑名单 matcher：{out2}");
        assert!(out2.contains("respond @panel_example_com_denied 403"), "黑名单 403：{out2}");
    }

    #[test]
    fn caddy_multi_domain_lists_all_names_in_site_address() {
        // 无 www 跳转时两个域名都进主块地址列表（逗号分隔）
        let out = render_caddy(&spec_static());
        assert!(out.contains("http://example.com, http://www.example.com {"), "多域名逗号列表：{out}");
    }

    // ── caddy WAF（规则集与 nginx 同源；expression 语法另经真机 caddy validate 验证）──

    #[test]
    fn caddy_waf_basic_emits_matchers_and_403() {
        let out = render_caddy(&spec_waf(WafProfile::Basic, None, 0));
        assert!(out.contains("header_regexp User-Agent `sqlmap|nikto|"), "UA 规则与 nginx 同源：{out}");
        assert!(out.contains("_waf_sqli expression"), "SQLi matcher：{out}");
        assert!(out.contains("_waf_xss expression"), "XSS matcher：{out}");
        assert!(out.contains("_waf_trav expression"), "路径穿越 matcher：{out}");
        assert!(out.contains("respond @panel_example_com_waf_ua 403"), "命中即 403：{out}");
        // 基础档不出方法白名单 / 空 UA 规则
        assert!(!out.contains("_waf_method"), "基础档不应有方法白名单：{out}");
        assert!(!out.contains("_waf_noua"), "基础档不应有空 UA 规则：{out}");
    }

    #[test]
    fn caddy_waf_strict_adds_method_whitelist_and_empty_ua() {
        let out = render_caddy(&spec_waf(WafProfile::Strict, None, 0));
        assert!(out.contains("not method GET HEAD POST PUT DELETE PATCH OPTIONS"), "严格档方法白名单：{out}");
        assert!(out.contains("respond @panel_example_com_waf_method 405"), "非白名单方法 405：{out}");
        assert!(out.contains("header User-Agent \"\""), "空 UA matcher：{out}");
        assert!(out.contains("nmap|zaproxy"), "严格档 UA 应含附加备选：{out}");
    }

    /// 方法白名单下放基础档（第一波⑦）：Caddy 的 `not method` 原生支持自定义列表，
    /// 基础档未配置不渲染（保持历史行为）；严格档显式配置覆盖默认 7 方法。
    #[test]
    fn caddy_method_allow_works_on_basic_and_overrides_strict_default() {
        let plain = render_caddy(&spec_waf(WafProfile::Basic, None, 0));
        assert!(!plain.contains("_waf_method"), "基础档未配置时不应有方法白名单：{plain}");

        let mut s = spec_waf(WafProfile::Basic, None, 0);
        s.waf.as_mut().unwrap().method_allow = vec!["GET".into(), "POST".into()];
        let out = render_caddy(&s);
        assert!(out.contains("@panel_example_com_waf_method not method GET POST\n"),
            "按配置渲染 not method：{out}");
        assert!(out.contains("respond @panel_example_com_waf_method 405"),
            "非白名单方法 405：{out}");

        let mut st = spec_waf(WafProfile::Strict, None, 0);
        st.waf.as_mut().unwrap().method_allow = vec!["GET".into()];
        let st_out = render_caddy(&st);
        assert!(st_out.contains("not method GET\n"), "严格档自定义覆盖默认：{st_out}");
        assert!(!st_out.contains("HEAD POST PUT"), "默认列表不得残留：{st_out}");
    }

    #[test]
    fn caddy_waf_rate_limit_is_honestly_noted_not_silently_dropped() {
        let out = render_caddy(&spec_waf(WafProfile::Basic, Some(10), 20));
        assert!(out.contains("限速未实装"), "限速不支持必须显式说明：{out}");
        // 注释里会出现 rate_limit 这个词（说明缺的是什么），但不得出现**指令调用**。
        assert!(!out.contains("rate_limit {") && !out.contains("rate_limit{"), "标准 caddy 无 rate_limit 指令，不得输出指令调用：{out}");
    }

    /// **前端置灰 ↔ 后端实装 的一致性守卫**（8 类高级能力，7 类已实装）。
    ///
    /// 前端 `useSiteCaps.isCaddy` 曾把一批字段整体置灰，理由是「caddy 下未实装、填了
    /// 也不会写进配置」。现 8 类中 7 类已逐项实装并过真机 caddy validate，前端只保留
    /// **限速**一类置灰。这条断言把两侧口径钉死：
    /// - 已实装的 7 类：填满字段后 caddy 渲染**必须**产出对应指令（否则前端放开置灰
    ///   就是撒谎——用户能填了却静默失效）；
    /// - 未实装的限速：填入哨兵后**不得**产出指令调用（标准 caddy 无该模块，输出会让
    ///   整份配置加载失败）。
    ///
    /// 为什么值得一条测试：置灰是**前端单方面的承诺**，后端没有任何东西阻止某人明天
    /// 改掉渲染——那时前端口径不变，要么用户白白用不上已实装功能、要么配了就整站挂。
    /// 两侧各改一处都会在这里变红。
    ///
    /// ⚠ 剔除头部 `#` 注释行再比对：那行「已覆盖/未覆盖」清单本身就含这些字样，
    /// 拿整串 contains 会恒命中、断言变恒绿。
    #[test]
    fn caddy_render_matches_frontend_greyed_out_fields() {
        let mut s = spec_static();
        // 7 类已实装字段全部填满
        s.auth_basic = true;
        s.auth_user = Some("alice".into());
        s.auth_file = Some(PathBuf::from("/etc/forkpanel/htpasswd/x"));
        s.lb_policy = Some("ip_hash".into());
        s.proxy_connect_timeout = 5;
        s.proxy_send_timeout = 5;
        s.proxy_read_timeout = 5;
        s.access_log = Some(PathBuf::from("/var/log/forkpanel/x.access.log"));
        s.error_log = Some(PathBuf::from("/var/log/forkpanel/x.error.log"));
        s.error_log_level = Some("warn".into());
        s.tls_profile = Some("compat".into());
        s.custom_conf = Some("header X-Foo bar".into());
        // 限速哨兵（未实装，标准 caddy 无 rate_limit 模块）
        s.waf = Some(WafSpec {
            profile: WafProfile::Basic,
            rate_per_sec: Some(10),
            burst: 20,
            conn_max: None,
            conn_idle_timeout: None,
            observe: false,
            uri_rate_rules: Vec::new(),
            method_allow: Vec::new(),
        });
        // 静态形态不触发 lb_policy（要反代）——另造一份反代 spec 单独验 7 类里的反代项
        let mut rp = s.clone();
        rp.kind = SiteKind::ReverseProxy { upstreams: vec!["127.0.0.1:9000".into(), "127.0.0.1:9001".into()] };
        let rp_out = render_caddy(&rp);
        let rp_body: String = rp_out.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
        // 反代 2 类：lb_policy + 超时 transport
        assert!(rp_body.contains("lb_policy ip_hash"), "lb_policy 应实装（前端已放开）：\n{rp_body}");
        assert!(rp_body.contains("dial_timeout 5s"), "connect 超时应实装：\n{rp_body}");
        assert!(rp_body.contains("write_timeout 5s"), "send 超时应实装：\n{rp_body}");
        assert!(rp_body.contains("response_header_timeout 5s"), "read 超时应实装：\n{rp_body}");

        let out = render_caddy(&s);
        let body: String = out.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
        // 已实装：Basic Auth / 站点日志 / tls 套件档 / custom_conf(caddy 原生)
        assert!(body.contains("basicauth {"), "Basic Auth 应实装（前端已放开）：\n{body}");
        assert!(body.contains("import /etc/forkpanel/htpasswd/x"), "bcrypt 片段应被 import：\n{body}");
        assert!(body.contains("output file /var/log/forkpanel/x.access.log"), "访问日志应实装：\n{body}");
        assert!(body.contains("level WARN"), "错误日志级别应实装：\n{body}");
        assert!(body.contains("header X-Foo bar"), "custom_conf caddy 原生片段应透传：\n{body}");
        // tls 套件档只在有证书时输出（caddy 的 ciphers 只在 tls 块内合法）
        let mut tls = s.clone();
        tls.tls_cert = Some(PathBuf::from("/etc/tls/x.crt"));
        tls.tls_key = Some(PathBuf::from("/etc/tls/x.key"));
        let tls_body: String = render_caddy(&tls).lines()
            .filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
        assert!(tls_body.contains("ciphers TLS_"), "tls_profile 套件档应实装（Go 套件名）：\n{tls_body}");
        // 唯一未实装：限速——哨兵只应出现在注释里，不得产出指令调用
        assert!(!body.contains("rate_limit {"), "标准 caddy 无 rate_limit 模块，不得产出指令：\n{body}");
        // 「限速未实装」是 WAF 片段里的 `#` 注释行（body 已剔除注释），故用原文断言
        assert!(out.contains("限速未实装"), "限速不支持必须显式说明：\n{out}");
    }

    // ── caddy 8 类高级能力（7 类已实装，逐项黄金单测 + 真机 validate）──

    #[test]
    fn caddy_tls_profile_emits_go_cipher_suites() {
        // 三个档位必须产出 Go 套件名（TLS_*，不是 nginx 的 OpenSSL 名），
        // 且档位间有区分（否则「档位」是假控制）。真机 validate 另测。
        let compat = caddy_tls_ciphers(Some("compat"));
        let modern = caddy_tls_ciphers(None);
        let strict = caddy_tls_ciphers(Some("strict"));
        assert!(compat.starts_with("TLS_ECDHE_"), "套件须 Go 名：{compat}");
        assert!(compat.contains("CBC"), "compat 含 CBC 照顾老客户端：{compat}");
        assert!(!modern.contains("CBC"), "modern 不含 CBC：{modern}");
        assert!(modern.contains("CHACHA20"), "modern 含 CHACHA20：{modern}");
        assert!(!strict.contains("AES_128"), "strict 只有 256 位：{strict}");
        assert_ne!(compat, modern);
        assert_ne!(modern, strict);
        // 无证书时不得输出 ciphers（caddy 的 ciphers 只在 tls 块内合法）
        let out = render_caddy(&spec_static());
        assert!(!out.contains("ciphers TLS_"), "无证书不该有 ciphers 指令：{out}");
    }

    #[test]
    fn caddy_tls_profile_cipher_block_passes_real_validate_when_caddy_present() {
        let bin = std::env::var("CADDY_BIN").ok().filter(|s| !s.is_empty())
            .or_else(|| which("caddy").then(|| "caddy".to_string()));
        let Some(bin) = bin else {
            eprintln!("[skip] caddy_tls_profile_cipher_block_passes_real_validate：无 caddy 二进制");
            return;
        };
        // 用自签证书让 `tls <cert> <key> { ciphers ... }` 形态真正过 validate
        // （Go 套件名写错会被 caddy 当场拒绝，字符串单测看不出）。
        let dir = std::env::temp_dir().join(format!("panel-caddy-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("c.pem");
        let key = dir.join("k.pem");
        let gen = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout"])
            .arg(&key).arg("-out").arg(&cert)
            .args(["-days", "1", "-nodes", "-subj", "/CN=x.com"])
            .output().expect("spawn openssl");
        assert!(gen.status.success(), "生成自签证书失败：{}", String::from_utf8_lossy(&gen.stderr));
        for profile in ["compat", "modern", "strict"] {
            let mut s = spec_static();
            s.server_names = vec!["x.com".into()];
            s.tls_cert = Some(cert.clone());
            s.tls_key = Some(key.clone());
            s.tls_profile = Some(profile.into());
            let rendered = render_caddy(&s);
            let file = dir.join(format!("Caddyfile.{profile}"));
            std::fs::write(&file, &rendered).unwrap();
            let out = std::process::Command::new(&bin)
                .args(["validate", "--adapter", "caddyfile", "--config"])
                .arg(&file).output().expect("spawn caddy validate");
            assert!(out.status.success(), "tls_profile={profile} 过不了 caddy validate：\n{}\n---\n{rendered}",
                String::from_utf8_lossy(&out.stderr));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 8 类高级能力里 7 类**组合**渲染必须整体过真机 `caddy validate`——
    /// 逐项单测只能证明单条语法合法，组合后（basicauth import + log + tls ciphers
    /// + lb_policy/transport + 伪静态 + front_controller + custom_conf）仍可能有
    /// 指令顺序/上下文冲突，只有整份配置过 validate 才算真兑现。
    #[tokio::test]
    async fn caddy_all_seven_features_combined_pass_real_validate() {
        let bin = std::env::var("CADDY_BIN").ok().filter(|s| !s.is_empty())
            .or_else(|| which("caddy").then(|| "caddy".to_string()));
        let Some(bin) = bin else {
            eprintln!("[skip] caddy_all_seven_features_combined_pass_real_validate：无 caddy 二进制");
            return;
        };
        let dir = std::env::temp_dir().join(format!("panel-caddy-all7-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // 真实证书（tls ciphers 块需要）
        let cert = dir.join("c.pem");
        let key = dir.join("k.pem");
        let gen = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout"])
            .arg(&key).arg("-out").arg(&cert)
            .args(["-days", "1", "-nodes", "-subj", "/CN=x.com"])
            .output().expect("spawn openssl");
        assert!(gen.status.success(), "生成证书失败：{}", String::from_utf8_lossy(&gen.stderr));
        // 真实 bcrypt 片段（basicauth import 需要）
        let bh = std::process::Command::new(&bin)
            .args(["hash-password", "--plaintext", "testpass", "--algorithm", "bcrypt"])
            .output().expect("spawn caddy hash-password");
        assert!(bh.status.success(), "生成 bcrypt 失败：{}", String::from_utf8_lossy(&bh.stderr));
        let hash = String::from_utf8_lossy(&bh.stdout).trim().to_string();
        let htpasswd = dir.join("users");
        std::fs::write(&htpasswd, format!("\t\talice {hash}\n")).unwrap();

        // 反代 + 多路由：覆盖 lb_policy/超时（反代路由）、伪静态（PHP 路由）、
        // front_controller（Routed-PHP 路由）；站点级覆盖 tls/log/basicauth/custom_conf/WAF
        let mut s = spec_static();
        s.server_names = vec!["x.com".into()];
        s.tls_cert = Some(cert);
        s.tls_key = Some(key);
        s.tls_profile = Some("strict".into());
        s.auth_basic = true;
        s.auth_user = Some("alice".into());
        s.auth_file = Some(htpasswd);
        s.access_log = Some(dir.join("access.log"));
        s.error_log = Some(dir.join("error.log"));
        s.error_log_level = Some("warn".into());
        s.custom_conf = Some("header X-All-Seven yes".into());
        s.waf = Some(WafSpec { profile: WafProfile::Basic, rate_per_sec: None, burst: 0, conn_max: None, conn_idle_timeout: None, observe: false, uri_rate_rules: Vec::new(), method_allow: Vec::new() });
        s.kind = SiteKind::Routed {
            routes: crate::SiteRoutes {
                routes: vec![
                    crate::SiteRoute {
                        prefix: "/".into(),
                        kind: crate::RouteKind::Static { spa: false, root: None },
                    },
                    crate::SiteRoute {
                        prefix: "/api".into(),
                        kind: crate::RouteKind::Proxy {
                            upstreams: vec!["127.0.0.1:9000".into(), "127.0.0.1:9001".into()],
                        },
                    },
                    crate::SiteRoute {
                        prefix: "/php".into(),
                        kind: crate::RouteKind::Php {
                            fpm: "unix:/run/php.sock".into(),
                            front_controller: "/public/index.php".into(),
                        },
                    },
                ],
            },
        };
        // lb_policy + 超时填在 spec 上（由反代路由消费）
        s.lb_policy = Some("ip_hash".into());
        s.proxy_connect_timeout = 5;
        s.proxy_send_timeout = 7;
        s.proxy_read_timeout = 30;

        let rendered = render_caddy(&s);
        let file = dir.join("Caddyfile");
        std::fs::write(&file, &rendered).unwrap();
        let out = std::process::Command::new(&bin)
            .args(["validate", "--adapter", "caddyfile", "--config"])
            .arg(&file).output().expect("spawn caddy validate");
        assert!(out.status.success(),
            "7 类组合配置过不了 caddy validate：\n{}\n--- rendered ---\n{rendered}",
            String::from_utf8_lossy(&out.stderr));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn caddy_basic_auth_renders_bcrypt_import() {
        let mut s = spec_static();
        s.auth_basic = true;
        s.auth_user = Some("alice".into());
        s.auth_file = Some(PathBuf::from("/etc/forkpanel/htpasswd/x"));
        let out = render_caddy(&s);
        assert!(out.contains("basicauth {"), "应输出 basicauth 块：{out}");
        assert!(out.contains("import /etc/forkpanel/htpasswd/x"), "应 import bcrypt 片段：{out}");
        // auth_basic 是 nginx 指令，不得泄漏进 Caddyfile
        assert!(!out.contains("auth_basic"), "不得输出 nginx 的 auth_basic：{out}");
        // auth_basic=true 但缺文件时静默跳过（同 nginx 的诚实边界）
        s.auth_file = None;
        assert!(!render_caddy(&s).contains("basicauth {"), "缺摘要文件不该输出 basicauth：{out}");
    }

    #[test]
    fn caddy_rewrite_preset_emits_try_files_for_php() {
        for preset in ["wordpress", "laravel", "thinkphp", "typecho", "discuz"] {
            let mut s = spec_static();
            s.kind = SiteKind::Php { fpm: "unix:/run/php.sock".into() };
            s.rewrite_preset = Some(preset.into());
            let out = render_caddy(&s);
            assert!(out.contains("try_files {path} {path}/ /index.php?{query}"),
                "preset={preset} 应产出 caddy try_files（{{query}} 占位符）：{out}");
        }
        // custom 是 nginx 语法，caddy 不认，有意不输出
        let mut s = spec_static();
        s.kind = SiteKind::Php { fpm: "unix:/run/php.sock".into() };
        s.rewrite_preset = Some("custom".into());
        s.rewrite_custom = Some("try_files $uri /index.php?$args".into());
        let out = render_caddy(&s);
        assert!(!out.contains("$uri"), "nginx 语法哨兵不得泄漏进 Caddyfile：{out}");
    }

    #[test]
    fn caddy_routed_php_front_controller_rewrites_whole_prefix() {
        let mut s = spec_static();
        s.kind = SiteKind::Routed {
            routes: crate::SiteRoutes {
                routes: vec![crate::SiteRoute {
                    prefix: "/api".into(),
                    kind: crate::RouteKind::Php {
                        fpm: "unix:/run/php.sock".into(),
                        front_controller: "/public/index.php".into(),
                    },
                }],
            },
        };
        let out = render_caddy(&s);
        assert!(out.contains("uri strip_prefix /api"), "应剥掉前缀：{out}");
        assert!(out.contains("rewrite * /public/index.php"), "整前缀 rewrite 到入口脚本：{out}");
        // rewrite 必须在 php_fastcgi 之前
        let rw = out.find("rewrite * /public/index.php").unwrap();
        let fcgi = out.find("php_fastcgi").unwrap();
        assert!(rw < fcgi, "rewrite 须先于 php_fastcgi：{out}");
    }

    #[test]
    fn caddy_lb_policy_maps_three_tiers_and_timeouts() {
        assert_eq!(caddy_lb_policy(None), "least_conn");
        assert_eq!(caddy_lb_policy(Some("round_robin")), "round_robin");
        assert_eq!(caddy_lb_policy(Some("ip_hash")), "ip_hash");
        assert_eq!(caddy_lb_policy(Some("bogus")), "least_conn", "未知值回落 least_conn");
        // 超时负值按 1s 兜底
        let t = caddy_proxy_timeouts(-5, 0, 30, 2);
        assert!(t.contains("dial_timeout 1s"), "connect 负值兜底 1s：{t}");
        assert!(t.contains("write_timeout 1s"), "send=0 兜底 1s：{t}");
        assert!(t.contains("response_header_timeout 30s"), "read 原样：{t}");
        // 单后端不输出 lb_policy（无意义），但超时仍输出
        let mut s = spec_static();
        s.kind = SiteKind::ReverseProxy { upstreams: vec!["127.0.0.1:9000".into()] };
        let out = render_caddy(&s);
        // 剔除头部注释行再判（注释「已覆盖」清单里就含 lb_policy 字样）
        let body: String = out.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
        assert!(!body.contains("lb_policy"), "单后端不该有 lb_policy：{body}");
        assert!(body.contains("dial_timeout"), "单后端仍应有超时：{body}");
    }

    #[test]
    fn caddy_site_logs_emit_access_and_error_separately() {
        let mut s = spec_static();
        s.access_log = Some(PathBuf::from("/var/log/x.access.log"));
        s.error_log = Some(PathBuf::from("/var/log/x.error.log"));
        s.error_log_level = Some("warn".into());
        let out = render_caddy(&s);
        assert!(out.contains("output file /var/log/x.access.log"), "访问日志：{out}");
        assert!(out.contains("output file /var/log/x.error.log"), "错误日志：{out}");
        assert_eq!(out.matches("log {").count(), 2, "应有两个独立 log 块：{out}");
        // 错误日志带 level，访问日志不带（count 出 level 恰好 1 次）
        assert_eq!(out.matches("level ").count(), 1, "只有错误日志设 level：{out}");
    }

    #[test]
    fn caddy_cel_regex_translates_posix_class_and_escapes_for_cel() {
        let got = caddy_cel_regex("union[[:space:]]+select");
        assert!(!got.contains("[[:space:]]"), "POSIX 类应被翻译掉：{got:?}");
        // \s 经 CEL 双写后是两个反斜杠 + s（CEL 字符串里 \\ 才解析出一个反斜杠）。
        // 注意 [[:space:]] 自带方括号，替换后不再有 []——输出 union\\s+select。
        assert_eq!(got.matches('\\').count(), 2, "反斜杠应双写：{got:?}");
        assert!(got.starts_with("union"), "前缀不动：{got:?}");
        assert!(got.ends_with("+select"), "后缀不动：{got:?}");
        // RE2 原生字符类原样保留
        assert_eq!(caddy_cel_regex("a[.]b[(]c"), "a[.]b[(]c");
        assert_eq!(caddy_cel_regex("plain"), "plain");
        // 嵌入形态：POSIX 类主体替换后仍是合法 RE2 字符类（真机 caddy validate 抓过的 bug）
        let embedded = caddy_cel_regex("union[[:space:](/*]+select");
        assert!(!embedded.contains("[:space:]"), "嵌入 POSIX 类也应被翻译：{embedded:?}");
        assert!(embedded.contains("(/*"), "类内其余字符不动：{embedded:?}");
    }

    /// 真机验证：渲染的 WAF Caddyfile 必须过 `caddy validate`。
    /// **expression matcher 的 CEL 语法只能靠真机证伪**——字符串单测看不出 caddy 认不认。
    /// 二进制缺失（CI）时跳过而非失败，与 nginx 的 `validate_roundtrip_when_nginx_present`
    /// 同模式；本地验证设 `CADDY_BIN=/path/to/caddy`。
    #[tokio::test]
    async fn caddy_waf_rendered_config_passes_real_caddy_validate() {
        let bin = std::env::var("CADDY_BIN").ok().filter(|s| !s.is_empty())
            .or_else(|| which("caddy").then(|| "caddy".to_string()));
        let Some(bin) = bin else {
            // ⚠ 静默跳过 = 假绿：这条守卫在没装 caddy 的机器上其实什么都没验。
            // 必须把"没验"喊出来，否则 CI 一片全绿里藏着一条从未跑过的断言。
            eprintln!("[skip] caddy_waf_rendered_config_passes_real_caddy_validate：无 caddy 二进制（设 CADDY_BIN= 或跑 ci/fetch-caddy.sh）");
            return;
        };
        for profile in [WafProfile::Basic, WafProfile::Strict] {
            let rendered = render_caddy(&spec_waf(profile, None, 0));
            let dir = std::env::temp_dir().join(format!("panel-caddy-waf-{}-{:?}", std::process::id(), profile));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("Caddyfile");
            std::fs::write(&file, &rendered).unwrap();
            let out = std::process::Command::new(&bin)
                .args(["validate", "--adapter", "caddyfile", "--config"])
                .arg(&file)
                .output()
                .expect("spawn caddy validate");
            let _ = std::fs::remove_dir_all(&dir);
            assert!(
                out.status.success(),
                "caddy validate 拒绝 WAF 配置（{profile:?}）：\n{}\n--- rendered ---\n{rendered}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn caddy_routed_renders_handle_blocks_and_fallback() {
        let out = render_caddy(&spec_routed());
        assert!(out.contains("handle /api* {"), "反代路由应 handle：{out}");
        assert!(out.contains("reverse_proxy http://127.0.0.1:3000"), "handle 内反代：{out}");
        assert!(out.contains("handle {"), "兜底路由应无参 handle：{out}");
    }

    #[test]
    fn caddy_redirect_emits_redir_with_uri() {
        let mut s = spec_static();
        s.kind = SiteKind::Redirect { target: "https://target.com".into(), code: 301 };
        let out = render_caddy(&s);
        assert!(out.contains("redir https://target.com{uri} 301"), "整站重定向：{out}");
    }

    #[test]
    fn caddy_sites_dir_and_main_conf_are_caddy_paths() {
        // 站点片段目录收敛到 PathLayout（与 systemd 单元 ReadWritePaths 同源）：
        // webserver 写一份、单元放行另一份的漂移，曾让官方部署下建站必然 EROFS。
        assert_eq!(LinuxPathLayout::default().caddy_sites_dir(), PathBuf::from("/etc/caddy/sites"));
        assert_eq!(caddy_main_conf(), PathBuf::from("/etc/caddy/Caddyfile"));
    }

    #[test]
    fn caddy_provider_render_and_conf_path_use_caddy_layout() {
        // provider 层：caddy 的 render 走 render_caddy，conf_path 落 sites/*.caddy
        let (path, content) = caddy_server().render(&spec_static()).unwrap();
        assert!(path.to_string_lossy().ends_with("panel-example.com.caddy"), "conf_path 应落 caddy 片段：{path:?}");
        assert!(content.contains("http://example.com, http://www.example.com {"), "render 应产出 Caddyfile（多域名）：{content}");
    }

    #[test]
    fn caddy_provider_render_rejects_when_no_webserver() {
        let ws = LinuxWebServer { name: None, paths: Arc::new(LinuxPathLayout::default()) };
        assert!(matches!(ws.render(&spec_static()), Err(PanelError::Unsupported(_))));
    }

    #[tokio::test]
    async fn deploy_writes_target_without_leaving_tmp() {
        let dir = std::env::temp_dir().join(format!("panel-deploy-test-{}", uniq_counter()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("panel-x.conf");
        nginx_server().deploy(&target, "server {}\n").await.unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "server {}\n");
        let leftovers: Vec<String> = std::fs::read_dir(&dir).unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "残留临时文件: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// provider 真机校验用的 provider 实例。**关键：data_dir 必须指向可写目录。**
    ///
    /// `validate()` 会在 `paths.tmp_dir()` 下建临时目录跑 `nginx -t` / `caddy validate`，
    /// 而 `LinuxPathLayout::default()` 的 data_dir 是 `/var/lib/forkpanel`——**root 755**，
    /// 非 root 跑测试会在 `create_dir_all` 这一步就 `Permission denied (os error 13)`。
    /// 此前这两个真机测试在本沙箱/CI 恒红，一直被误读成"`nginx -t` 需要 root"；
    /// 实测根因是 tmp 目录不可写（wrapper 本身已把 pid / error_log / 五个 temp 路径
    /// 全部收进临时 prefix，语法校验并不需要 root）。故覆写 data_dir 到系统临时目录，
    /// 让校验只依赖"二进制在不在"。
    fn server_with_tmp_data(name: &'static str) -> LinuxWebServer {
        let dir = std::env::temp_dir().join(format!("panel-wsval-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = LinuxPathLayout::default().with_overrides(None, None, Some(dir), None);
        LinuxWebServer { name: Some(name), paths: Arc::new(paths) }
    }

    /// 需真机 nginx 的端到端校验：二进制缺失（CI）时跳过而非失败。
    #[tokio::test]
    async fn validate_roundtrip_when_nginx_present() {
        if !which("nginx") { return; }
        let srv = server_with_tmp_data("nginx");
        let ok = srv.validate(&render_nginx(&spec_static())).await;
        if let Err(e) = &ok {
            let msg = format!("{e:?}");
            // ⚠ `nginx -t` **会真的 bind 监听端口**（不是只解析语法），且早期就要打开
            // 编译期默认的 `/var/log/nginx/error.log`。非 root 必得 `Permission denied`
            // ——那是环境限制不是代码缺陷；跳过而非恒红（恒红的守卫比没守卫更危险）。
            // 实测输出：先 "syntax is ok"，随后 "bind() to 0.0.0.0:80 failed (13: Permission denied)"。
            if msg.contains("Permission denied") && (msg.contains("bind()") || msg.contains("error log file")) {
                eprintln!("[skip] validate_roundtrip_when_nginx_present：nginx -t 需 root（{msg}）");
                return;
            }
            panic!("合法 server 块应通过 nginx -t: {e:?}");
        }
        let bad = srv.validate("server { listen ; }").await;
        assert!(bad.is_err(), "非法配置应被 validate 拒绝");
    }

    /// caddy 分支的 **provider 层**真机校验——此前只验了 `render_caddy` 纯函数，
    /// `validate()` 真正 fork `caddy validate --adapter caddyfile` 这条链路没跑过。
    /// 二进制缺失（CI）时跳过，与 nginx 同模式。
    #[tokio::test]
    async fn caddy_validate_roundtrip_when_caddy_present() {
        if !crate::cmd::Bin::Caddy.available() {
            eprintln!("[skip] caddy_validate_roundtrip_when_caddy_present：无 caddy 二进制（设 CADDY_BIN= 或跑 ci/fetch-caddy.sh）");
            return;
        }
        let srv = server_with_tmp_data("caddy");
        let ok = srv.validate(&render_caddy(&spec_static())).await;
        assert!(ok.is_ok(), "合法 caddy 站点块应通过 caddy validate: {ok:?}");
        let bad = srv.validate("http://example.com {{\n").await;
        assert!(bad.is_err(), "未闭合的站点块应被 caddy validate 拒绝");
    }

    /// deploy → reload → remove 的 provider 真机闭环。**需 root 且环境已备**：
    /// ① `/etc/caddy/Caddyfile` 存在（含 `import /etc/caddy/sites/*`）
    /// ② 已有 caddy 在跑（admin 端点可达，`reload` 才会成功）
    /// ③ 显式 `PANEL_CADDY_E2E=1`
    /// 三者缺一即跳过——"环境不具备"绝不能伪装成代码缺陷（恒红的守卫比没守卫更危险）。
    #[tokio::test]
    async fn caddy_deploy_reload_remove_roundtrip_when_env_prepared() {
        if std::env::var("PANEL_CADDY_E2E").as_deref() != Ok("1") { return; }
        if !crate::cmd::Bin::Caddy.available() { return; }
        if !std::path::Path::new("/etc/caddy/Caddyfile").exists() { return; }
        let srv = server_with_tmp_data("caddy");
        // ⚠ 端口必须避开 80/443：真机上 nginx 常已占着（本机实测就是），此处只验
        // 「面板下发的片段能被主配置 import 且 reload 生效」，不抢生产端口。
        let mut spec = spec_static();
        spec.server_names = vec!["127.0.0.1:8080".into()];
        let (path, content) = srv.render(&spec).expect("render 应产出路径与内容");
        srv.validate(&content).await.expect("渲染出的配置应通过 caddy validate");
        srv.deploy(&path, &content).await.expect("deploy 应写入 /etc/caddy/sites");
        assert!(path.exists(), "deploy 后片段应在磁盘上：{path:?}");
        srv.reload().await.expect("reload 应对主 Caddyfile 生效");
        srv.remove(&path).await.expect("remove 应删除片段");
        assert!(!path.exists(), "remove 后片段不应残留：{path:?}");
    }

    // ── 数据库备份/恢复：sqlite roundtrip + mysql/pg 客户端缺失诚实 501 ──
    #[tokio::test]
    async fn sqlite_backup_and_restore_roundtrip() {
        use panel_core::SafePath;
        let dir = std::env::temp_dir().join(format!("fp_dbtest_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("app.db");
        {
            let c = rusqlite::Connection::open(&src).unwrap();
            c.execute("CREATE TABLE t(x INTEGER)", []).unwrap();
            c.execute("INSERT INTO t VALUES (42)", []).unwrap();
        }
        let bak = dir.join("app.backup.db");
        let target = DbTarget {
            engine: DbEngine::Sqlite,
            host: None, port: None, user: None, password: None,
            database: Some(src.to_string_lossy().into()),
        };
        let prov: &dyn DatabaseProvider = &LinuxDatabases;
        prov
            .backup(&target, unsafe { &SafePath::from_raw(bak.clone()) }, Box::new(|_| {}))
            .await
            .unwrap();
        assert!(bak.is_file(), "备份文件应生成");
        // 篡改源库，再从备份恢复
        {
            let c = rusqlite::Connection::open(&src).unwrap();
            c.execute("UPDATE t SET x = 999", []).unwrap();
        }
        prov
            .restore(&target, unsafe { &SafePath::from_raw(bak.clone()) })
            .await
            .unwrap();
        let v: i64 = rusqlite::Connection::open(&src).unwrap()
            .query_row("SELECT x FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 42, "恢复后应回到备份时的 42");
        // 还原应留覆盖前快照（自愈网）
        let snap = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().starts_with("app.db.bak-"));
        assert!(snap, "还原应生成 .bak 快照");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mysql_backup_unsupported_when_client_missing() {
        // 沙箱无 mysqldump：诚实 Unsupported（前端据此置灰），而非假装成功
        if crate::cmd::Bin::MySqlDump.available() { return; }
        let target = DbTarget {
            engine: DbEngine::MySql,
            host: Some("127.0.0.1".into()), port: Some(3306),
            user: Some("u".into()), password: Some("p".into()), database: Some("db".into()),
        };
        let prov: &dyn DatabaseProvider = &LinuxDatabases;
        let r = prov.backup(&target, unsafe { &SafePath::from_raw(std::env::temp_dir().join("x.sql")) }, Box::new(|_| {}))
            .await;
        assert!(matches!(r, Err(panel_core::PanelError::Unsupported(_))), "缺失客户端应 Unsupported: {r:?}");
    }
    #[test]
    fn version_major_jump_detects_cross_major_and_ignores_minor() {
        // 跨主版本：PostgreSQL 17→18、Node.js 20→24
        assert!(version_major_jump("17+278", "18+293.pgdg13+1"), "PG 17→18 应判跨主版本");
        assert!(version_major_jump("20.19.0", "24.21.0"), "Node 20→24 应判跨主版本");
        // 仅次/修订版本：Redis 8.0.2→8.10.2、Nginx 1.26→1.30、Node 18.19→18.20
        assert!(!version_major_jump("5:8.0.2", "5:8.10.2"), "Redis 8.0.2→8.10.2 仅次版本");
        assert!(!version_major_jump("1.26.3-3+deb13u9", "1.30.5-1"), "Nginx 1.26→1.30 仅次版本");
        assert!(!version_major_jump("18.19.0", "18.20.0"), "Node 18→18 仅修订");
        // 带 epoch 仍正确剥除：redis 5:8.x 同主版本
        assert!(!version_major_jump("5:8.0.2", "5:8.1.0"));
    }

    #[test]
    fn version_major_jump_handles_unparseable_gracefully() {
        // 解析不出主版本号时保守返回 false（不当作跨主版本，避免误阻断常规升级）
        assert!(!version_major_jump("nightly", "1.0.0"));
        assert!(!version_major_jump("1.0.0", ""));
        assert!(!version_major_jump("", ""));
    }

    #[test]
    fn split_apt_policy_blocks_reads_real_multi_package_output() {
        // 本机实测：`LC_ALL=C apt-cache policy nginx redis-server` 的真实形态
        let out = r"nginx:
  Installed: (none)
  Candidate: 1.30.5-1~trixie
  Version table:
     1.30.5-1~trixie 500
        500 https://nginx.org/packages/debian trixie/nginx amd64 Packages
     1.26.3-3+deb13u9 500
        500 http://deb.debian.org/debian trixie/main amd64 Packages
redis-server:
  Installed: 6:8.10.2-1rl1~trixie1
  Candidate: 6:8.10.2-1rl1~trixie1
  Version table:
 *** 6:8.10.2-1rl1~trixie1 500
        500 https://packages.redis.io/deb trixie/main amd64 Packages
";
        let blocks = split_apt_policy_blocks(out);
        assert_eq!(blocks.len(), 2, "应切出两个包块：{blocks:?}");
        assert_eq!(blocks[0].0, "nginx");
        assert_eq!(blocks[1].0, "redis-server");
        // 每块正文喂给既有解析器，结果必须与单包查询一致（含 "*** " 已安装标记）
        assert_eq!(parse_apt_policy_installed(&blocks[0].1), None);
        assert_eq!(
            parse_apt_policy_versions(&blocks[0].1),
            vec!["1.30.5-1~trixie".to_string(), "1.26.3-3+deb13u9".to_string()]
        );
        assert_eq!(
            parse_apt_policy_installed(&blocks[1].1),
            Some("6:8.10.2-1rl1~trixie1".to_string())
        );
        assert_eq!(
            parse_apt_policy_versions(&blocks[1].1),
            vec!["6:8.10.2-1rl1~trixie1".to_string()]
        );
    }

    #[test]
    fn split_apt_policy_blocks_ignores_apt_error_lines() {
        // apt 把"找不到的包"写在 col 0，且以包名（而非 ':'）结尾 → 绝不能被当成块头
        let out = "N: Unable to locate package nosuchpkg\nnginx:\n  Installed: (none)\n";
        let blocks = split_apt_policy_blocks(out);
        assert_eq!(blocks.len(), 1, "错误行不该产生块：{blocks:?}");
        assert_eq!(blocks[0].0, "nginx");
    }

    /// 真实复现（2026-10-08 受控 apt 沙箱实测，逐字取自 `LC_ALL=C apt-cache policy demo-pkg`）：
    /// apt preferences 把包钉在**已安装版本**后，`Candidate` 被压低到 1.0，`apt list --upgradable`
    /// 对该包**沉默**；但版本表里仍有更高版 2.0。旧口径（Candidate）会永远漏报这种更新，
    /// 新口径必须据版本表报出「1.0 → 2.0」——这正是用户报告的「官方源有新版却总说已是最新」。
    #[test]
    fn pinned_candidate_below_installed_still_reports_update() {
        let out = r"demo-pkg:
  Installed: 1.0
  Candidate: 1.0
  Version table:
     2.0 500
        500 file:/tmp/apt-e2e/repo ./ Packages
 *** 1.0 1001
        500 file:/tmp/apt-e2e/repo ./ Packages
        100 /tmp/apt-e2e/var/lib/dpkg/status
";
        let blocks = split_apt_policy_blocks(out);
        assert_eq!(blocks.len(), 1);
        let body = &blocks[0].1;
        // 前置事实：真实输出确如所料——Installed = Candidate = 1.0（apt 自认无可升级），
        // 但版本表最高仍是 2.0。
        assert_eq!(parse_apt_policy_installed(body), Some("1.0".to_string()));
        let versions = parse_apt_policy_versions(body);
        assert_eq!(versions, vec!["2.0".to_string(), "1.0".to_string()]);
        // 新口径：取版本表最高版与已装版本比较 → 必须报出更新。
        assert_eq!(
            crate::traits::upgradable_pair(Some("1.0"), &versions),
            Some(("1.0".to_string(), "2.0".to_string())),
            "Candidate 被 pin 压低时仍应据版本表报出更新（旧口径漏报的场景）"
        );
    }

    // ── 表清单：种类与行数（纯函数，不连数据库） ──
    //
    // 这些判定原本埋在 `tables()` 里，而 `tables()` 要真机 psql/mysql 才跑得动，
    // 等于换个机器就只剩恒绿。抽成纯函数后，kind 映射与 SQL 拼装能被逐格钉住。

    /// PG 的 relkind → TableKind。**改前三处恒为 Table**：视图被当成表，
    /// 于是前端那句"有 N 个视图、没有表"永远走不到（契约承诺了却没兑现）。
    #[test]
    fn pg_tables_maps_every_relkind_to_its_kind() {
        let out = pg_tables_from_rows(vec![
            vec!["users".into(), "r".into()],
            vec!["parts".into(), "p".into()],
            vec!["v_active".into(), "v".into()],
            vec!["mv_summary".into(), "m".into()],
        ]);
        let kinds: Vec<&str> = out.iter().map(|t| t.kind.as_str()).collect();
        assert_eq!(kinds, vec!["table", "table", "view", "view"]);
        // 此刻行数还没取回，一律是 -1（未知）——**不是 0**（0 会被读成空表）。
        assert!(out.iter().all(|t| t.rows == -1), "未取回时必须是 -1 而非 0");
    }

    /// 行数 SQL 必须是**一条**语句，且表名里的引号要转义——
    /// 表名来自数据库，也是潜在注入口；不转义的话一个带引号的表名就能改语句结构。
    #[test]
    fn pg_row_counts_sql_is_one_statement_and_escapes_identifiers() {
        let names = vec![
            "a".to_string(),
            "b".to_string(),
            "we'ird".to_string(),
            "qu\"ote".to_string(),
        ];
        let sql = pg_row_counts_sql(&names);
        // 一条语句：靠 UNION ALL 拼接，绝不能出现分号（否则是多条语句）
        assert!(!sql.contains(';'), "必须是一条语句");
        assert_eq!(sql.matches("UNION ALL").count(), 3);
        assert!(sql.contains("'we''ird'"), "字符串字面量里的单引号未加倍");
        assert!(sql.contains("public.\"qu\"\"ote\""), "标识符里的双引号未加倍");
        // 空清单不生成空 SQL（调用方据此跳过这次查询）
        assert_eq!(pg_row_counts_sql(&[]), "");
    }

    /// MySQL 版本：库名与表名都要转义，且表名必须带库名限定。
    #[test]
    fn mysql_row_counts_sql_quotes_db_and_tables() {
        let sql = mysql_row_counts_sql("my'db", &["t1".to_string(), "ba`ck".to_string()]);
        assert!(!sql.contains(';'), "必须是一条语句");
        assert!(sql.contains("`my''db`.`t1`"), "库名单引号未转义或没带库名限定");
        assert!(sql.contains("`ba``ck`"), "表名反引号未加倍");
        assert_eq!(mysql_row_counts_sql("d", &[]), "");
    }

    /// 缺列的行直接跳过，不拿"半个行"当表。
    #[test]
    fn tables_from_rows_skips_short_rows() {
        assert!(pg_tables_from_rows(vec![vec!["x".into()]]).is_empty());
        assert!(mysql_tables_from_rows(vec![vec!["x".into()]]).is_empty());
    }

    /// MySQL 的 TABLE_TYPE → TableKind（VIEW 与 SYSTEM VIEW 都算视图）。
    #[test]
    fn mysql_tables_maps_table_type_to_kind() {
        let out = mysql_tables_from_rows(vec![
            vec!["users".into(), "BASE TABLE".into()],
            vec!["v_top".into(), "VIEW".into()],
            vec!["sys_v".into(), "SYSTEM VIEW".into()],
        ]);
        let kinds: Vec<&str> = out.iter().map(|t| t.kind.as_str()).collect();
        assert_eq!(kinds, vec!["table", "view", "view"]);
    }

    // ── Q-02：批量服务单元查询（`dpkg -S '*.service'`）与单包路径的等价性 ──
    //
    // 背景：软件列表页原先是循环里逐包调 `service_unit()`（每包一次 `dpkg -L`），
    // 白名单二十余个包就是二十余次 fork/exec。批量化的**唯一风险**是两条路径各自
    // 演化——单包改了选择规则而批量没改，于是同一个软件在「刚装好」和「刷新一次」
    // 之间服务入口会跳变，且没有任何报错。下面四条死死钉住这一点。

    /// 一次 `dpkg -S '*.service'` 的真实片段（本机 Debian 13 实测输出的节选）：
    /// `nginx` 同时 shipping `nginx.service` 与 `nginx-debug.service`；
    /// `redis-server` 另有一个模板单元；`certbot` 只有可执行文件、没有任何单元。
    const DPKG_SEARCH_FIXTURE: &str = "\
nginx: /usr/lib/systemd/system/nginx-debug.service
nginx: /usr/lib/systemd/system/nginx.service
redis-server: /usr/lib/systemd/system/redis-server@.service
redis-server: /usr/lib/systemd/system/redis-server.service
certbot: /usr/bin/certbot
";

    /// 分组正确 + 模板单元被过滤 + 无单元包不建键。
    #[test]
    fn dpkg_search_groups_units_by_package_and_skips_templates() {
        let table = service_units_from_dpkg_search(DPKG_SEARCH_FIXTURE);
        // 活性自检：夹具若没被解析出东西，下面所有「不包含」类断言都会对空表恒真
        assert!(
            table.contains_key("nginx"),
            "夹具未生效：nginx 没有被分组出来，后续断言全都无从判断"
        );
        assert_eq!(table["nginx"].len(), 2, "nginx 的非模板单元（nginx.service / nginx-debug.service）都该被收下");
        assert!(
            !table["redis-server"].iter().any(|u| u.contains('@')),
            "模板单元 redis-server@.service 必须被过滤——它不是能单独启停的实例"
        );
        assert_eq!(
            table["redis-server"],
            vec!["redis-server.service".to_string()],
            "redis-server 只该留下非模板的主单元"
        );
        assert!(
            !table.contains_key("certbot"),
            "只装可执行文件、没有 .service 的包不该在表里建键"
        );
    }

    /// **核心等价性**：同一批路径，单包路径与批量路径必须给出逐字相同的单元。
    #[test]
    fn batch_and_single_paths_agree_on_every_package() {
        // 四类样本各自钉住一条选择规则，缺一类就可能「两条路径一致地错」：
        // 多候选精确命中 / 多候选回落到最短 / 更短但不相干的候选不得胜出 / 无单元
        let cases: &[(&str, &[&str], Option<&str>)] = &[
            ("nginx", &["nginx-debug.service", "nginx.service"], Some("nginx.service")),
            ("redis-server", &["redis-server@.service", "redis-server.service"], Some("redis-server.service")),
            // php-fpm.service 更短，但包名是 php8.4-fpm ⇒ 规则 1（精确）必须胜出
            ("php8.4-fpm", &["php-fpm.service", "php8.4-fpm.service"], Some("php8.4-fpm.service")),
            ("certbot", &[], None),
        ];
        for (pkg, paths, want) in cases {
            // 单包路径：`dpkg -L <pkg>` 的输出就是路径各一行
            let single_out: String = paths
                .iter()
                .map(|p| format!("/usr/lib/systemd/system/{p}\n"))
                .collect();
            let single = service_unit_from_dpkg_list(&single_out, pkg);
            // 批量路径：`dpkg -S '*.service'` 的输出是 `包名: 路径`，再本地分组
            let search_out: String = paths
                .iter()
                .map(|p| format!("{pkg}: /usr/lib/systemd/system/{p}\n"))
                .collect();
            let table = service_units_from_dpkg_search(&search_out);
            let batch = table.get(*pkg).and_then(|c| {
                let refs: Vec<&str> = c.iter().map(|s| s.as_str()).collect();
                pick_primary_unit(&refs, pkg)
            });
            assert_eq!(
                batch, single,
                "包 {pkg} 的批量结果与单包结果不一致（批量={batch:?}，单包={single:?}）——两条路径已经各自演化"
            );
            assert_eq!(
                single.as_deref(), *want,
                "包 {pkg} 的主单元选错了：期望 {want:?}，实得 {single:?}"
            );
        }
    }

    /// 选择规则不得依赖候选的**输入顺序**：单包候选来自 `dpkg -L` 的输出序，
    /// 批量候选来自 `dpkg -S` 的输出序，两者不同——等长候选若「先到先得」，
    /// 同一个包在两条路径下会挑出不同单元，且无任何报错。
    #[test]
    fn pick_primary_unit_is_independent_of_candidate_order() {
        let forward = ["b-worker.service", "a-worker.service"];
        let backward = ["a-worker.service", "b-worker.service"];
        assert_eq!(
            pick_primary_unit(&forward, "some-pkg"),
            pick_primary_unit(&backward, "some-pkg"),
            "等长候选的选择结果随输入顺序变化——批量与单包会挑出不同单元"
        );
        assert_eq!(
            pick_primary_unit(&forward, "some-pkg").as_deref(),
            Some("a-worker.service"),
            "等长时应取字典序最小者，才能给出唯一确定的答案"
        );
        // 空候选 → None（调用方据此不渲染服务入口）
        assert_eq!(pick_primary_unit(&[], "nginx"), None, "没有候选时必须返回 None");
    }

    /// `dpkg -S` 的两类非「包-路径」行：
    /// - 合并行 `pkgA, pkgB: /path`（同一路径属于多个包）→ 两个包都要建键；
    /// - diversion 行 `diversion by pkg from: /path` → 整行忽略。
    ///
    /// ⚠ 合并行格式取自 dpkg 文档（searchoutput 用 `, ` 连接包名）——本机 467 行
    /// 输出里没有样本可验，这里测的是**格式兼容**而非实机行为。diversion 行同理。
    /// 真正的风险在 diversion：若只按 `.service` 后缀筛而不看冒号左侧，
    /// `diversion by foo from: …nginx.service` 会让 **foo** 凭空多出一个服务入口。
    #[test]
    fn dpkg_search_handles_merged_and_diversion_lines() {
        let out = "\
pkg-a, pkg-b: /usr/lib/systemd/system/shared.service
diversion by nginx from: /usr/lib/systemd/system/nginx.service
diversion by nginx to: /usr/lib/systemd/system/nginx.service.distrib
";
        let table = service_units_from_dpkg_search(out);
        assert_eq!(
            table.get("pkg-a").map(|v| v.as_slice()),
            Some(&["shared.service".to_string()][..]),
            "合并行里的第一个包没被建键"
        );
        assert_eq!(
            table.get("pkg-b").map(|v| v.as_slice()),
            Some(&["shared.service".to_string()][..]),
            "合并行里的第二个包没被建键"
        );
        assert!(
            !table.contains_key("nginx"),
            "diversion 行把 nginx 关联到了单元——卡片上会凭空出现一个服务入口"
        );
        assert!(
            table.is_empty() || !table.keys().any(|k| k.contains(' ')),
            "表里混进了含空格的「包名」：{table:?}"
        );
    }

    /// 空入参必须早返回空表：调用方在「没有任何已装包」时不该跑命令。
    #[tokio::test]
    async fn service_units_returns_empty_for_empty_input() {
        let prov = LinuxPackages::detect();
        let r = prov.service_units(&[]).await.expect("空入参不该失败");
        assert!(r.is_empty(), "空入参必须返回空表，实得 {r:?}");
    }

    /// **真机 oracle 对照**：批量路径必须与逐包 `dpkg -L` 在真实 dpkg 数据库上
    /// 给出完全相同的主单元。
    ///
    /// 上面几条用的是手写夹具——本项目踩过「夹具不真实 ⇒ 负向不转红 ⇒ 误判守卫
    /// 太宽」的坑。这条不造数据：直接跑真实 `dpkg -S '*.service'`，从结果里挑
    /// 若干**真实存在**的包当样本，再逐包跑老的 `service_unit()` 对照。
    ///
    /// 机器上没有任何 shipping `.service` 的包（精简容器 / 非 Debian）时跳过并打印
    /// `[skip]`——跳过不等于通过，所以必须留痕。
    #[tokio::test]
    async fn batch_matches_single_on_real_dpkg_database() {
        let prov = LinuxPackages::detect();
        if prov.manager() != Some("apt") {
            eprintln!(
                "[skip] 本机包管理器是 {:?} 而不是 apt，没有 dpkg oracle 可对照",
                prov.manager()
            );
            return;
        }
        let out = match crate::cmd::run(
            crate::cmd::Bin::Dpkg, &["-S", "*.service"], crate::cmd::CmdOpt::default(),
        ).await {
            Ok(o) => o,
            Err(e) => {
                eprintln!("[skip] dpkg -S '*.service' 跑不起来（{e}），无法做 oracle 对照");
                return;
            }
        };
        let table = service_units_from_dpkg_search(&out.stdout);
        if table.is_empty() {
            eprintln!("[skip] 本机 dpkg 数据库里没有任何 shipping .service 的包");
            return;
        }
        // 取样：按包名排序取前 8 个——顺序稳定，且不写死「本机一定装了 nginx」
        let mut names: Vec<&str> = table.keys().map(|s| s.as_str()).collect();
        names.sort_unstable();
        let sample: Vec<&str> = names.into_iter().take(8).collect();

        let batch = prov.service_units(&sample).await.expect("批量查询不该失败");
        for name in &sample {
            let single = prov.service_unit(name).await.ok().flatten();
            let got = batch.get(*name).cloned().flatten();
            assert_eq!(
                got, single,
                "包 {name}：批量给出 {got:?}，逐包 dpkg -L 给出 {single:?}——真实数据上两条路径已经不一致（用户会在刷新前后看到不同的服务入口）"
            );
        }
        // 活性自检：样本里至少要有一个真的关联到单元的包，否则这条对照等于什么都没比
        let with_unit = sample
            .iter()
            .filter(|n| batch.get(**n).cloned().flatten().is_some())
            .count();
        assert!(
            with_unit > 0,
            "样本 {sample:?} 里没有任何包关联到单元，oracle 对照没有实际比对内容"
        );
        eprintln!(
            "[oracle] 真实 dpkg 对照通过：{with_unit}/{} 个样本包关联到单元",
            sample.len()
        );
    }


    // ── 软件页首屏优化：直读 apt/dpkg 数据文件（替代 fork/exec） ──
    //
    // 背景：软件页一次刷新原本要串行跑 apt-mark showhold 与 dpkg -S '*.service'，
    // 两条都是秒级（前者要建整个 pkgCache，后者扫全库）。改为读它们的**数据源**
    // （/var/lib/apt/extended_states、/var/lib/dpkg/info/<pkg>.list）后必须保证
    // 语义逐字不变——解析器认不出真实格式 = hold 徽标 / 服务入口静默消失。

    /// 真实格式（apt 3.x / Debian 13）：`apt-mark hold` 在被钉包段里写
    /// `Pin: version <已装版本>` + `Pin-Priority: 1001`；普通自动安装段只有
    /// `Auto-Installed: 1`——两者的区别正是 hold 判据。
    const EXTENDED_STATES_FIXTURE: &str = "\
Package: cron
Architecture: amd64
Auto-Installed: 1

Package: nginx
Architecture: amd64
Pin: version 1.26.3-3
Pin-Priority: 1001

Package: redis-server
Architecture: amd64
Pin: version 6:8.0.2-1
Pin-Priority: 1001

Package: vim
Architecture: amd64
Auto-Installed: 1
";

    #[test]
    fn holds_are_parsed_from_real_extended_states_shape() {
        let holds = holds_from_extended_states(EXTENDED_STATES_FIXTURE);
        // 活性自检：夹具若没被解析出东西，「不含 cron」之类断言会对空集恒真
        assert!(!holds.is_empty(), "夹具未生效：一个 hold 都没解析出来");
        assert_eq!(holds, vec!["nginx".to_string(), "redis-server".to_string()]);
        assert!(!holds.contains(&"cron".to_string()), "自动安装段被误判成 hold");
        assert!(!holds.contains(&"vim".to_string()), "无 pin 段被误判成 hold");
    }

    /// 普通 apt pin（优先级非 1001）不是 hold——否则「配过 preferences」的机器上
    /// 满屏都会出现钉住徽标，用户一解除就发现本来就没钉。
    #[test]
    fn non_hold_pin_priority_is_not_a_hold() {
        let text = "\
Package: nginx
Architecture: amd64
Pin: version 1.26.3-3
Pin-Priority: 990

Architecture: amd64
Pin-Priority: 1001

Package: vim
Architecture: amd64
Auto-Installed: 1
";
        let holds = holds_from_extended_states(text);
        // 第二段是「1001 但缺 Package 的畸形段」：不得让上一段的包名被带进来
        assert!(
            holds.is_empty(),
            "非 1001 的 pin / 缺 Package 的段被认成 hold，实得 {holds:?}"
        );
    }

    /// 同一包多架构会有多个段：输出必须去重，且保持首次出现顺序。
    #[test]
    fn multi_arch_holds_are_deduplicated() {
        let text = "\
Package: libfoo
Architecture: amd64
Pin: version 1.0
Pin-Priority: 1001

Package: libfoo
Architecture: i386
Pin: version 1.0
Pin-Priority: 1001
";
        assert_eq!(holds_from_extended_states(text), vec!["libfoo".to_string()]);
    }

    /// 畸形输入（缺空行 / 空文件 / 只有键没值）不得 panic，且不得凭空造出 hold。
    #[test]
    fn malformed_extended_states_never_invents_holds() {
        assert!(holds_from_extended_states("").is_empty());
        assert!(holds_from_extended_states("Pin-Priority: 1001\n").is_empty(),
                "没有 Package 的孤立优先级不能变成一个 hold 条目");
        // 缺段间空行：两段连着写时仍按 Package 行切段，后者无 pin ⇒ 只有前者是 hold
        let text = "Package: a\nPin-Priority: 1001\nPackage: b\nAuto-Installed: 1\n";
        assert_eq!(holds_from_extended_states(text), vec!["a".to_string()]);
    }

    /// 拼 `dpkg/info` 路径前必须挡住路径穿越：面板以 root 跑，这条宽松一寸
    /// 就等于「任意文件读取」。
    #[test]
    fn pkg_name_guard_blocks_path_traversal() {
        for bad in ["", ".", "..", "../etc/passwd", "a/b", "foo:amd64", "foo bar"] {
            assert!(!safe_pkg_name(bad), "{bad:?} 不该通过包名校验");
        }
        for ok in ["nginx", "redis-server", "libc6", "g++", "php8.4-fpm"] {
            assert!(safe_pkg_name(ok), "{ok:?} 是合法包名，被误拒");
        }
    }

    /// `.list` 直读的行为契约：普通名命中、多架构前缀命中、未装返回 None、
    /// 非法名返回 None（且不发生任何文件访问）。
    #[test]
    fn dpkg_lists_are_read_by_package_name() {
        let dir = std::env::temp_dir().join(format!("panel-pkg-lists-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("建临时目录");
        std::fs::write(dir.join("nginx.list"),
            "/usr/lib/systemd/system/nginx-debug.service\n/usr/lib/systemd/system/nginx.service\n/usr/sbin/nginx\n")
            .expect("写 nginx.list");
        // 多架构：普通名不存在，只有 `pkg:arch.list`
        std::fs::write(dir.join("libfoo:amd64.list"),
            "/usr/lib/systemd/system/libfoo.service\n").expect("写 libfoo:amd64.list");

        let nginx = read_dpkg_lists(&dir, "nginx").expect("普通名必须命中");
        assert_eq!(service_unit_from_dpkg_list(&nginx, "nginx").as_deref(), Some("nginx.service"),
                   "debug 变体不该被选成主单元");

        let libfoo = read_dpkg_lists(&dir, "libfoo").expect("多架构名必须按前缀命中");
        assert_eq!(service_unit_from_dpkg_list(&libfoo, "libfoo").as_deref(), Some("libfoo.service"));

        assert!(read_dpkg_lists(&dir, "not-installed-at-all").is_none(), "未装包必须返回 None");
        assert!(read_dpkg_lists(&dir, "../etc/passwd").is_none(), "路径穿越必须被挡住");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **真机 oracle**：本机若真有被 hold 的包，直读解析结果必须与
    /// `apt-mark showhold` 完全一致。没有 hold 的机器跳过并留痕（跳过≠通过）。
    #[tokio::test]
    async fn holds_match_apt_mark_on_real_database() {
        let prov = LinuxPackages::detect();
        if prov.manager() != Some("apt") {
            eprintln!("[skip] 本机包管理器不是 apt，无 apt-mark oracle 可对照");
            return;
        }
        let Ok(text) = std::fs::read_to_string(APT_EXTENDED_STATES) else {
            eprintln!("[skip] {APT_EXTENDED_STATES} 不可读，无法对照");
            return;
        };
        let parsed = holds_from_extended_states(&text);
        if parsed.is_empty() {
            eprintln!("[skip] 本机没有任何被 hold 的包，对照没有比对内容（解析器仍由夹具覆盖）");
            return;
        }
        let out = crate::cmd::run(crate::cmd::Bin::AptMark, &["showhold"],
            crate::cmd::CmdOpt::default()).await.expect("apt-mark showhold 应可执行");
        let mut want: Vec<String> = out.stdout.lines().map(str::trim)
            .filter(|s| !s.is_empty()).map(str::to_string).collect();
        want.sort();
        let mut got = parsed.clone();
        got.sort();
        assert_eq!(got, want, "直读解析与 apt-mark showhold 不一致：hold 徽标会与真实状态脱节");
        eprintln!("[oracle] 真实 hold 对照通过：{} 个包", got.len());
    }
