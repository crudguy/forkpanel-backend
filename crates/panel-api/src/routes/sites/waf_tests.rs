    use super::*;

    fn req(enabled: bool, profile: Option<&str>, rate: Option<u32>, burst: Option<u32>) -> WafReq {
        WafReq { enabled, profile: profile.map(str::to_string), rate_per_sec: rate, burst, conn_max: None, observe: None, uri_rate_rules: None, method_allow: None, conn_idle_timeout: None }
    }

    fn spec(profile: panel_os::WafProfile, rate: Option<u32>, burst: u32) -> panel_os::WafSpec {
        panel_os::WafSpec { profile, rate_per_sec: rate, burst, conn_max: None, conn_idle_timeout: None, observe: false, uri_rate_rules: Vec::new(), method_allow: Vec::new() }
    }

    /// 缺省必须**保留**而不是关闭：否则任何不知道 `waf` 字段的调用方
    /// 一次 apply 就会把防护静默关掉，而且没有任何提示。
    #[test]
    fn omitted_waf_keeps_the_stored_config() {
        let cur = spec(panel_os::WafProfile::Strict, Some(5), 10);
        assert_eq!(build_waf(None, Some(&cur)).unwrap(), Some(cur));
        assert_eq!(build_waf(None, None).unwrap(), None);
    }

    #[test]
    fn explicit_disable_turns_it_off_even_if_currently_on() {
        let cur = spec(panel_os::WafProfile::Basic, Some(5), 10);
        assert_eq!(build_waf(Some(&req(false, None, None, None)), Some(&cur)).unwrap(), None);
    }

    #[test]
    fn burst_defaults_to_twice_the_rate_and_profile_defaults_to_basic() {
        let g = build_waf(Some(&req(true, Some("basic"), Some(10), None)), None).unwrap().unwrap();
        assert_eq!(g.burst, 20);
        assert_eq!(g.profile, panel_os::WafProfile::Basic);
        // 不给档位 → 基础档（默认值应当"够用且不误伤"）
        let g2 = build_waf(Some(&req(true, None, None, None)), None).unwrap().unwrap();
        assert_eq!(g2.profile, panel_os::WafProfile::Basic);
        assert_eq!(g2.rate_per_sec, None);
    }

    /// 并发连接数与 rate 正交：不限速也能限连接数；0 = 不限、超上限必须挡住。
    #[test]
    fn conn_max_is_independent_of_rate_and_bounded() {
        let with_conn = build_waf(
            Some(&WafReq {
                enabled: true, profile: None, rate_per_sec: None, burst: None, conn_max: Some(20), observe: None, uri_rate_rules: None, method_allow: None, conn_idle_timeout: None,
            }),
            None,
        ).unwrap().unwrap();
        assert_eq!(with_conn.conn_max, Some(20), "不限速时连接数上限仍应生效");
        assert_eq!(with_conn.rate_per_sec, None);

        let zero = build_waf(
            Some(&WafReq {
                enabled: true, profile: None, rate_per_sec: None, burst: None, conn_max: Some(0), observe: None, uri_rate_rules: None, method_allow: None, conn_idle_timeout: None,
            }),
            None,
        ).unwrap().unwrap();
        assert_eq!(zero.conn_max, None, "0 必须解释为不限，避免下发 limit_conn 0");

        let bad = build_waf(
            Some(&WafReq {
                enabled: true, profile: None, rate_per_sec: None, burst: None,
                conn_max: Some(WAF_CONN_MAX + 1), observe: None, uri_rate_rules: None, method_allow: None, conn_idle_timeout: None,
            }),
            None,
        );
        assert!(bad.is_err(), "超上限必须 400，不能原样下发");
    }

    /// `rate=0` 若原样下发，nginx 会拒绝加载整份配置——必须解释成"不限速"。
    #[test]
    fn rate_zero_means_unlimited_rather_than_going_into_the_config() {
        let g = build_waf(Some(&req(true, None, Some(0), None)), None).unwrap().unwrap();
        assert_eq!(g.rate_per_sec, None);
        assert_eq!(g.burst, 0);
        // 不限速却给了 burst = 用户以为限速生效了，直接拒绝
        assert!(build_waf(Some(&req(true, None, None, Some(50))), None).is_err());
    }

    #[test]
    fn unknown_profile_and_out_of_range_numbers_are_rejected() {
        assert!(build_waf(Some(&req(true, Some("yolo"), None, None)), None).is_err());
        assert!(build_waf(Some(&req(true, None, Some(WAF_RATE_MAX + 1), None)), None).is_err());
        assert!(build_waf(Some(&req(true, None, Some(1), Some(WAF_BURST_MAX + 1))), None).is_err());
        // 边界值本身必须放过：不然"上限"就成了一句空话
        let ok = build_waf(Some(&req(true, None, Some(WAF_RATE_MAX), None)), None).unwrap().unwrap();
        assert_eq!(ok.rate_per_sec, Some(WAF_RATE_MAX));
        assert_eq!(ok.burst, WAF_RATE_MAX * 2);
    }

    /// Caddy 下 conn_max/observe 零消费者（observe 甚至语义反转），入口必须硬拒绝，
    /// 不能靠前端置灰——API 直调与「nginx 配过后切 caddy」的存量数据都会绕过。
    #[test]
    fn caddy_rejects_conn_max_and_observe_but_nginx_allows_them() {
        let base = || panel_os::WafSpec {
            profile: panel_os::WafProfile::Basic,
            rate_per_sec: None, burst: 0, conn_max: None, conn_idle_timeout: None, observe: false, uri_rate_rules: Vec::new(), method_allow: Vec::new(),
        };
        // nginx 下两项都合法
        let mut both = base();
        both.conn_max = Some(20);
        both.observe = true;
        assert!(check_caddy_waf_compat("nginx", Some(&both)).is_ok());
        // 无 waf / caddy 下两项缺省都放过
        assert!(check_caddy_waf_compat("caddy", None).is_ok());
        assert!(check_caddy_waf_compat("caddy", Some(&base())).is_ok());
        // caddy 下 conn_max 必须拒绝
        let mut with_conn = base();
        with_conn.conn_max = Some(20);
        let e = check_caddy_waf_compat("caddy", Some(&with_conn)).unwrap_err();
        assert!(format!("{e:?}").contains("conn_max"), "拒绝原因须点名字段");
        // caddy 下 observe 必须拒绝（语义反转）
        let mut with_observe = base();
        with_observe.observe = true;
        let e = check_caddy_waf_compat("caddy", Some(&with_observe)).unwrap_err();
        assert!(format!("{e:?}").contains("observe"), "拒绝原因须点名字段");
    }

    /// 空闲连接超时（第一波⑤，049）：与 rate/conn_max 正交，0 = 不覆盖，
    /// 缺省保留现值，超上限 400——不能把任意大数渲染进 keepalive_timeout。
    #[test]
    fn conn_idle_timeout_zero_clears_none_keeps_and_max_bounded() {
        let cur = || spec(panel_os::WafProfile::Basic, None, 0);
        let mut cur_idle = cur();
        cur_idle.conn_idle_timeout = Some(30);

        // 缺省保留现值
        let kept = build_waf(Some(&WafReq {
            enabled: true, profile: None, rate_per_sec: None, burst: None,
            conn_max: None, observe: None, uri_rate_rules: None, method_allow: None, conn_idle_timeout: None,
        }), Some(&cur_idle)).unwrap().unwrap();
        assert_eq!(kept.conn_idle_timeout, Some(30));

        // 0 = 不覆盖（清空站点级 keepalive_timeout，回落 nginx 默认 75s）
        let cleared = build_waf(Some(&WafReq {
            enabled: true, profile: None, rate_per_sec: None, burst: None,
            conn_max: None, observe: None, uri_rate_rules: None, method_allow: None, conn_idle_timeout: Some(0),
        }), Some(&cur_idle)).unwrap().unwrap();
        assert_eq!(cleared.conn_idle_timeout, None);

        // 正常值与边界值
        let set = build_waf(Some(&WafReq {
            enabled: true, profile: None, rate_per_sec: None, burst: None,
            conn_max: None, observe: None, uri_rate_rules: None, method_allow: None, conn_idle_timeout: Some(15),
        }), None).unwrap().unwrap();
        assert_eq!(set.conn_idle_timeout, Some(15));
        assert_eq!(set.rate_per_sec, None, "空闲超时与速率正交");
        let edge = build_waf(Some(&WafReq {
            enabled: true, profile: None, rate_per_sec: None, burst: None,
            conn_max: None, observe: None, uri_rate_rules: None, method_allow: None,
            conn_idle_timeout: Some(WAF_CONN_IDLE_MAX),
        }), None).unwrap().unwrap();
        assert_eq!(edge.conn_idle_timeout, Some(WAF_CONN_IDLE_MAX));

        // 超上限必须 400
        let bad = build_waf(Some(&WafReq {
            enabled: true, profile: None, rate_per_sec: None, burst: None,
            conn_max: None, observe: None, uri_rate_rules: None, method_allow: None,
            conn_idle_timeout: Some(WAF_CONN_IDLE_MAX + 1),
        }), None);
        assert!(bad.is_err(), "超上限必须拒绝，不能下发");
    }

    /// Caddy 标准版无站点级 keepalive_timeout 语义：必须返回 501/10009 硬拒绝，
    /// 不能靠前端置灰（API 直调与存量 nginx→caddy 切换都会绕过）。
    #[test]
    fn caddy_rejects_conn_idle_timeout_with_10009() {
        let base = || panel_os::WafSpec {
            profile: panel_os::WafProfile::Basic,
            rate_per_sec: None, burst: 0, conn_max: None,
            conn_idle_timeout: None, observe: false, uri_rate_rules: Vec::new(), method_allow: Vec::new(),
        };
        let mut with_idle = base();
        with_idle.conn_idle_timeout = Some(20);
        assert!(check_caddy_waf_compat("nginx", Some(&with_idle)).is_ok());
        let e = check_caddy_waf_compat("caddy", Some(&with_idle)).unwrap_err();
        let s = format!("{e:?}");
        assert!(s.contains("conn_idle_timeout"), "拒绝原因须点名字段：{s}");
        assert!(s.contains("10009"), "须返回 501/10009：{s}");
    }

    /// 方法白名单规范化（第一波⑦，050）：大小写宽松（统一大写）、去重、按固定
    /// 顺序排序（否则只换输入顺序就会产生假脏/指纹漂移）；非法方法必须 400——
    /// 方法名会被直接拼进 nginx / caddy 配置，是注入面。
    #[test]
    fn method_allow_is_normalized_deduped_and_order_stable() {
        let got = normalize_method_allow(&[
            "post".into(), "GET".into(), " get ".into(), "OPTIONS".into(),
        ]).unwrap();
        assert_eq!(got, vec!["GET", "POST", "OPTIONS"], "去重 + 按 WAF_METHODS 固定顺序");
        // 空数组 = 清空（回到档位默认），合法不是错误
        assert!(normalize_method_allow(&[]).unwrap().is_empty());
        // 非法方法名（尤其含注入字符）必须拒绝
        for bad in ["TRACE", "PURGE", "GET; return 200", "", "G ET"] {
            assert!(
                normalize_method_allow(&[bad.into()]).is_err(),
                "非法方法名「{bad}」必须 400"
            );
        }
    }

    /// build_waf 上的方法白名单 PATCH 语义：省略保留、显式空数组清空、
    /// 非空覆盖；与档位正交（基础档也能配）。
    #[test]
    fn method_allow_patch_semantics_in_build_waf() {
        let mut cur = spec(panel_os::WafProfile::Basic, None, 0);
        cur.method_allow = vec!["GET".into(), "HEAD".into()];
        let base = |method_allow: Option<Vec<String>>| WafReq {
            enabled: true, profile: None, rate_per_sec: None, burst: None,
            conn_max: None, observe: None, uri_rate_rules: None,
            conn_idle_timeout: None, method_allow,
        };
        // 省略 = 保留现值
        let kept = build_waf(Some(&base(None)), Some(&cur)).unwrap().unwrap();
        assert_eq!(kept.method_allow, vec!["GET", "HEAD"]);
        // 显式空数组 = 清空（回到档位默认：基础档不限制）
        let cleared = build_waf(Some(&base(Some(vec![]))), Some(&cur)).unwrap().unwrap();
        assert!(cleared.method_allow.is_empty());
        // 非空覆盖 + 基础档可配
        let set = build_waf(
            Some(&base(Some(vec!["post".into(), "get".into()]))),
            None,
        ).unwrap().unwrap();
        assert_eq!(set.method_allow, vec!["GET", "POST"]);
        assert_eq!(set.profile, panel_os::WafProfile::Basic, "基础档同样可配方法白名单");
        // 非法方法拒绝
        assert!(build_waf(Some(&base(Some(vec!["TRACE".into()]))), None).is_err());
    }

    /// 方法白名单在 Caddy 上同样可用（`not method` 原生语义）——不属于
    /// `check_caddy_waf_compat` 的拒绝项。
    #[test]
    fn caddy_accepts_method_allow() {
        let mut w = spec(panel_os::WafProfile::Basic, None, 0);
        w.method_allow = vec!["GET".into(), "POST".into()];
        assert!(check_caddy_waf_compat("caddy", Some(&w)).is_ok());
        assert!(check_caddy_waf_compat("nginx", Some(&w)).is_ok());
    }
