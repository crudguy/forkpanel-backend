#!/usr/bin/env python3
"""SPA / 静态资源安全响应头的接线守卫（生产就绪度 P1-2 / G5）。

背景：axum 的 `.layer()` 只包裹调用时已存在的路由与 fallback。安全头原先挂在
build_router 内，而生产链在 build_router 之后又加 `/healthz` 并用
`.fallback(embed::static_handler)` **替换**了 fallback ⇒ 登录页、JS/CSS、SPA 回退、
404、healthz 全部绕过安全头，形成「接口有防护、页面没防护」的错配；CatchPanic
转出的 500 同样漏掉。修法是把 security_headers 挪到 cmd/serve.rs 生产链的
`.fallback()` 之后、request_log 之内层（request_log 仍是最外层，唯一挂点守卫不变）。

恒绿纪律：判据剔注释（三份文件都有大段解释性注释，不剔会把说明文字当成挂点）、
提取前提先断言、顺序用源码出现下标比较（builder 调用顺序即层序）。

用法：python3 ci/check_security_headers.py [仓库根目录]
"""
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
fail = 0


def ok(msg):
    print(f"  ✓ {msg}")


def bad(msg):
    global fail
    print(f"  ✗ {msg}")
    fail = 1


def read(rel):
    p = ROOT / rel
    if not p.is_file() or p.stat().st_size == 0:
        bad(f"{rel} 不存在或为空——提取前提不成立，绝不能当作通过")
        return ""
    return p.read_text()


def strip_comments(text):
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith(("//", "///")))


serve = read("crates/panel-cli/src/cmd/serve.rs")
routes = read("crates/panel-api/src/routes.rs")
mid = read("crates/panel-api/src/middleware.rs")
auth = read("crates/panel-api/src/routes/auth.rs")
hdr_e2e = read("ci/verify-security-headers.sh")
if fail:
    print("✗ check_security_headers：前提不成立")
    sys.exit(1)

serve_code = strip_comments(serve)
routes_code = strip_comments(routes)
mid_code = strip_comments(mid)
# 行为测试会刻意按「反序」再装配一遍中间件来证明负向会转红；那是测试夹具，
# 不是生产挂点，统计「全链唯一」时必须排除，否则测试代码本身把守卫搞成恒红。
# 只截 `#[cfg(test)]` 之后的段：生产链必须出现在它之前，截错会同时打红本守卫。
test_at = serve_code.find("#[cfg(test)]")
if test_at < 0:
    bad("cmd/serve.rs 找不到 #[cfg(test)] 锚点——无法区分生产链与测试夹具")
else:
    serve_code = serve_code[:test_at]

print("== [1] 生产链恰好一个安全头挂点（防双挂 / 防漏挂） ==")
n = len(re.findall(r"from_fn\(\s*panel_api::middleware::security_headers", serve_code))
if n == 1:
    ok("cmd/serve.rs 内 security_headers 恰好 1 处（from_fn 包裹）")
else:
    bad(f"cmd/serve.rs 的安全头挂点应恰好 1 处，实得 {n}")
if "security_headers" in routes_code:
    bad("build_router 仍挂 security_headers ⇒ 双挂（且 SPA/healthz 依旧绕过）")
else:
    ok("build_router 生产段不再挂 security_headers（单一挂点）")

print("== [2] 挂点顺序：fallback 之后、request_log 之前 ==")
p_fb = serve_code.find(".fallback(embed::static_handler)")
p_sec = serve_code.find("panel_api::middleware::security_headers")
p_log = serve_code.find("panel_api::middleware::request_log")
if min(p_fb, p_sec, p_log) < 0:
    bad("三个锚点有缺失，顺序判据无法得出结论")
elif p_fb < p_sec < p_log:
    ok("fallback < security_headers < request_log（覆盖全部响应且日志仍最外层）")
else:
    bad(f"层序错误：fallback={p_fb} security_headers={p_sec} request_log={p_log}")

# axum 的 .layer() 后加者在外层：响应流经顺序与源码顺序相反。
# compress 若比 security_headers 先加（即在响应阶段更外层），security_headers
# 读到的是 gzip 字节，UTF-8 解析失败⇒静默不下发 nonce⇒真实浏览器（一律带
# Accept-Encoding: gzip）里 xterm 动态样式被 CSP 全拦，终端没光标/没颜色。
print("== [2b] security_headers 必须在 compress 之前加（响应阶段更内层） ==")
p_cmp = serve_code.find("panel_api::compress::layer()")
if p_sec < 0 or p_cmp < 0:
    bad("security_headers / compress 锚点缺失，无法判断注入与压缩的先后")
elif p_sec < p_cmp:
    ok("security_headers < compress：注入的是明文 HTML，压缩后 nonce 仍在页面与 CSP 头里")
else:
    bad(f"层序错误：compress={p_cmp} 早于 security_headers={p_sec}，浏览器拿 gzip HTML 时 nonce 注入必然失败")

print("== [3] 安全头内容完整，且注释与实现一致 ==")
for needle, desc in [
    ('X_FRAME_OPTIONS', "X-Frame-Options"),
    ('REFERRER_POLICY', "Referrer-Policy"),
    ('Permissions-Policy', "Permissions-Policy"),
    ("frame-ancestors 'none'", "CSP 禁止被 iframe 嵌套"),
    ("script-src 'self'", "CSP 限同源脚本"),
    ('X_CONTENT_TYPE_OPTIONS', "nosniff"),
]:
    if needle in mid_code:
        ok(f"含 {desc}")
    else:
        bad(f"安全头实现缺 {desc}（{needle}）")
mid_prod = mid_code.split("#[cfg(test)]", 1)[0]
for needle, desc in [
    ("style-src 'self' 'unsafe-inline';", "回退 style-src（不带 nonce，老浏览器兜底）"),
    ("style-src-elem 'self' 'nonce-{nonce}'", "style-src-elem 只认本次 nonce（xterm 动态 <style>）"),
    ("style-src-attr 'unsafe-inline'", "style-src-attr 放行属性式内联样式"),
    ("csp_header_value_without_nonce", "非 HTML 响应的无 nonce 同款策略"),
]:
    if needle in mid_prod:
        ok(f"含 {desc}")
    else:
        bad(f"CSP 缺 {desc}（{needle}）")
# 负向：同指令内 nonce 与 unsafe-inline 并存会让浏览器忽略 unsafe-inline（旧版 bug）
if re.search(r"style-src-elem[^;]*'unsafe-inline'", mid_prod) or re.search(r"style-src-attr[^;]*nonce-", mid_prod):
    bad("style-src-elem 混入 unsafe-inline 或 style-src-attr 混入 nonce（职责混写）")
else:
    ok("style-src-elem 与 style-src-attr 职责不混（nonce / unsafe-inline 分属不同指令）")
if re.search(r"(?:^|[;\s])style-src(?!-)(?:\s+'[^']*')*'nonce-", mid_prod):
    bad("回退 style-src 带了 nonce（同指令内 unsafe-inline 会被忽略，属性样式重新被拦）")
else:
    ok("回退 style-src 不带 nonce（老浏览器回退的 unsafe-inline 真实生效）")
if "CSP 使用 nonce" in mid or "nonce 在渲染" in mid:
    bad("middleware.rs 仍有「nonce」不实注释（实现是静态 script-src 'self' + style-src-elem nonce / style-src-attr unsafe-inline）")
else:
    ok("CSP 注释与实现一致（script-src 严格 'self'；style-src-elem 走 nonce，style-src-attr 走 unsafe-inline）")

print("== [4] Secure/HSTS 共用 HTTPS 判定，转发头只信回环 peer ==")
for needle, desc in [
    ("pub fn effective_https(", "共享 HTTPS 判定函数"),
    ("p.ip().is_loopback()", "转发头仅限回环 peer"),
    ('"x-forwarded-proto"', "识别 X-Forwarded-Proto"),
    ('env_flag("PANEL_HSTS") && https', "HSTS 以真实 HTTPS 为前提"),
]:
    if needle in mid_code:
        ok(f"middleware.rs 含 {desc}")
    else:
        bad(f"middleware.rs 缺 {desc}（{needle}）")
auth_code = strip_comments(auth)
auth_prod = auth_code.split("#[cfg(test)]", 1)[0]
call = "crate::middleware::effective_https(&headers, Some(peer), state.tls_active())"
n = auth_prod.count(call)
if n == 2:
    ok("login / logout 两处都调用共享 HTTPS 判定（恰好 2 次）")
else:
    bad(f"login / logout 必须共用 HTTPS 判定，实得 {n} 处调用")
if "PANEL_TLS" in auth_prod:
    bad("auth.rs 仍直接读 PANEL_TLS——安全判定没有收敛，两处表达式迟早分家")
else:
    ok("auth.rs 不再直接读 PANEL_TLS（判定收敛到 middleware）")
for needle, desc in [
    ("PANEL_HSTS=1 BIN=", "真机实例打开 HSTS 显式开关"),
    ("X-Forwarded-Proto: https", "真机验证回环转发头"),
    ("strict-transport-security:", "真机断言 HSTS 两态"),
    ("Secure[;,]", "真机断言 Secure Cookie 两态"),
]:
    if needle in hdr_e2e:
        ok(f"verify-security-headers.sh 含 {desc}")
    else:
        bad(f"verify-security-headers.sh 缺 {desc}（{needle}）")

print("== [5] CSRF 双缺失由 Sec-Fetch-Site 兜底，脚本 token 客户端不被打断 ==")
mid_prod = mid_code.split("#[cfg(test)]", 1)[0]
for needle, desc in [
    ("pub async fn guard_write(", "写守卫存在"),
    ('} else if cross_site_fetch(req.headers()) {', "Origin/Referer 双缺失时接上 Fetch 元数据判定"),
    ('"sec-fetch-site"', "读取浏览器 Sec-Fetch-Site"),
    ('s != "same-origin" && s != "none"', "仅放行 same-origin / none"),
]:
    if needle in mid_prod:
        ok(f"middleware.rs 含 {desc}")
    else:
        bad(f"middleware.rs 缺 {desc}（{needle}）")
if "guard_write_tightens_browsers_without_breaking_token_clients" in mid:
    ok("有行为测试覆盖 token-only 放行与 cross-site 拒绝两态")
else:
    bad("缺少 guard_write 双缺失行为测试——静态接线绿也挡不住实现被掏空")

print("== [6] CSP 头在热路径上 fallible 构造，不 unwrap（panic=abort 下 unwrap=进程终止） ==")
# Cargo.toml 设 panic=abort：中间件里 HeaderValue::from_str(...).unwrap() 一旦失败
# 就是进程级终止，而非单请求 500。判据直接盯安全头中间件生产段。
if re.search(r"HeaderValue::from_str\(&csp\)\s*\.unwrap\(\)", mid_prod):
    bad("CSP 头构造又用回 unwrap——热路径 panic 会进程级终止")
elif "match HeaderValue::from_str(&csp)" in mid_prod and "HeaderValue::from_static" in mid_prod:
    ok("CSP 头 fallible 构造且有 from_static 静态回落")
else:
    bad("找不到 CSP 头 fallible 构造 + 静态回落（判据塌成空）")

if fail:
    print("✗ check_security_headers：安全响应头接线未通过")
    sys.exit(1)
print("PASS：安全响应头挂在 fallback 之后且全链唯一，SPA/静态/healthz/404 均覆盖")
sys.exit(0)
