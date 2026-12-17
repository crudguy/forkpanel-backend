#!/usr/bin/env bash
# 真机安全响应头验收（生产就绪度 P1-2 / G5 的行为判据）。
#
# 为什么必须真机：只断言「源码挂了 layer」抓不到 axum 的 `.fallback()` 语义坑——
# build_router 内的 layer 不包裹之后新增的 /healthz 与替换后的 SPA fallback，
# 编译、类型、单测、静态守卫可以全绿而登录页一个安全头都没有。
# 本脚本在临时目录拉起独立实例，对 7 类响应逐条用 curl 检查响应头。
#
# 用法：bash ci/verify-security-headers.sh [panel 二进制路径]
#   默认 ./target/debug/panel（先 cargo build --bin panel）
#   PANEL_HDR_PORT 可改端口（默认 20841，避开 dev 2083 / e2e 20840）
# 环境不具备（无二进制 / curl / 端口被占）⇒ 非零退出，不冒充通过。
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-$ROOT/target/debug/panel}"
PORT="${PANEL_HDR_PORT:-20841}"
BASE="http://127.0.0.1:${PORT}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/forkpanel-hdr-XXXXXX")"
CFG="$TMP/cfg/config.toml"
PASS=0; FAIL=0
say()  { printf '%s\n' "$*"; }
ok()   { PASS=$((PASS+1)); say "  ✓ $1"; }
bad()  { FAIL=$((FAIL+1)); say "  ✗ $1"; }
die()  { say "!! $*"; exit 1; }

kill_instance() {
  local p
  for p in $(pgrep -f -- "$CFG" 2>/dev/null); do kill "$p" 2>/dev/null || true; done
  sleep 0.3
  for p in $(pgrep -f -- "$CFG" 2>/dev/null); do kill -9 "$p" 2>/dev/null || true; done
}
cleanup() { kill_instance; rm -rf "$TMP" 2>/dev/null || true; }
trap cleanup EXIT

[ -x "$BIN" ] || die "找不到可执行文件：$BIN（先 cargo build --bin panel）"
command -v curl >/dev/null 2>&1 || die "缺少 curl"
if curl -s -o /dev/null -m 1 "$BASE/api/v1/version" 2>/dev/null; then
  die "端口 $PORT 已有服务在应答——换 PANEL_HDR_PORT，避免误测到别人的实例"
fi

mkdir -p "$TMP/cfg" "$TMP/data" "$TMP/sites" "$TMP/log"
cat > "$CFG" <<EOF
[server]
bind = "127.0.0.1"
port = ${PORT}

[paths]
config = "$TMP/cfg"
data = "$TMP/data"
site_root = "$TMP/sites"
log = "$TMP/log"

[security]
session_idle = "30m"
session_absolute = "12h"
EOF

"$BIN" init --config "$CFG" --owner hdrcheck --owner-pass 'HdrAccept2026x' >/dev/null 2>&1 \
  || die "init 失败（配置见 $CFG）"

# PANEL_HSTS=1 只打开显式开关；HSTS 是否真下发仍由 effective_https 决定，
# 下面的明文 / 回环转发头两态对照就是判据。
PANEL_HSTS=1 BIN="$BIN" CFG="$CFG" TMP="$TMP" setsid bash -c '"$BIN" serve --config "$CFG" > "$TMP/panel.log" 2>&1' \
  < /dev/null > /dev/null 2>&1 &
disown 2>/dev/null || true
for _ in $(seq 1 25); do
  code="$(curl -s -o /dev/null -w '%{http_code}' -m 2 "$BASE/api/v1/version" 2>/dev/null || echo 000)"
  [ "$code" = "200" ] && break
  sleep 1
done
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 2 "$BASE/api/v1/version" 2>/dev/null || echo 000)" = "200" ] \
  || { tail -30 "$TMP/panel.log" >&2 2>/dev/null || true; die "实例未就绪（端口 $PORT）"; }

ASSET="$(grep -oE '/assets/index\.[A-Za-z0-9_-]+\.js' "$ROOT/web/dist/index.html" 2>/dev/null | head -1)"
[ -n "$ASSET" ] || die "从 web/dist/index.html 提取不到入口 JS（先同步前端产物）"

PATHS=( "/" "$ASSET" "/healthz" "/api/v1/version" "/some/spa/route" "/api/v1/does-not-exist" "/assets/no-such-file.js" )
HEADERS=( x-frame-options content-security-policy referrer-policy permissions-policy x-content-type-options )

say "=== 安全响应头真机验收（$BASE）==="
for p in "${PATHS[@]}"; do
  hdr="$(curl -sS -D - -o /dev/null "$BASE$p" 2>/dev/null)"
  [ -n "$hdr" ] || { bad "$p 无响应"; continue; }
  missing=0
  for h in "${HEADERS[@]}"; do
    cnt="$(printf '%s\n' "$hdr" | grep -ci "^${h}:")"
    if [ "$cnt" -ne 1 ]; then
      bad "$p 的 $h 出现 $cnt 次（应为 1：0=漏挂，>1=双挂）"
      missing=1
    fi
  done
  csp="$(printf '%s\n' "$hdr" | grep -i '^content-security-policy:' | head -1)"
  case "$csp" in
    *"frame-ancestors 'none'"*) ;;
    *) bad "$p 的 CSP 缺 frame-ancestors 'none'"; missing=1 ;;
  esac
  [ "$missing" -eq 0 ] && ok "$p 五类安全头齐全且各一次"
done

# ── CSP 样式指令拆分真机断言 ──
# 浏览器语义：同一条 style 指令里 nonce 与 unsafe-inline 并存时后者被忽略。
# 故拆成 style-src-elem（只认 nonce，供 xterm 动态 <style>）+ style-src-attr
# （unsafe-inline，放行模板 style="..." / setAttribute('style')），另留不带
# nonce 的 style-src 给老浏览器回退。要求单次响应内「头 ↔ HTML nonce」一致。
csp_directive() { # $1=完整 CSP 头行, $2=指令名；输出该指令的源列表
  printf '%s\n' "$1" | tr ';' '\n' | sed -n "s/^[[:space:]]*${2}[[:space:]]*\(.*\)$/\1/p" | head -1
}
html_resp="$(curl -sS -D - "$BASE/" 2>/dev/null | tr -d '\r')"
html_csp="$(printf '%s\n' "$html_resp" | grep -i -m1 '^content-security-policy:')"
html_body="$(printf '%s\n' "$html_resp" | sed '1,/^$/d')"
html_script="$(csp_directive "$html_csp" script-src)"
case "$html_script" in
  "'self'") ok "HTML 响应 script-src 保持严格 'self'（无 nonce / unsafe-inline）" ;;
  *) bad "HTML 响应 script-src 被放宽或缺失：$html_script" ;;
esac
html_legacy_style="$(csp_directive "$html_csp" style-src)"
case "$html_legacy_style" in
  "'self' 'unsafe-inline'") ok "回退 style-src 为 'self' 'unsafe-inline'（不带 nonce）" ;;
  *"nonce-"*) bad "回退 style-src 带了 nonce（unsafe-inline 会被浏览器忽略）：$html_legacy_style" ;;
  *) bad "回退 style-src 缺失或写法漂移：$html_legacy_style" ;;
esac
html_elem="$(csp_directive "$html_csp" style-src-elem)"
html_nonce="$(printf '%s\n' "$html_elem" | sed -n "s/^'self' 'nonce-\([0-9a-f]\{32\}\)'$/\1/p")"
if [ -n "$html_nonce" ]; then
  ok "style-src-elem 为 'self' 'nonce-<32hex>'（只认 nonce）"
  case "$html_body" in
    *"data-csp-nonce=\"$html_nonce\""*) ok "HTML <html data-csp-nonce> 与 CSP 头 nonce 一致" ;;
    *) bad "HTML 的 data-csp-nonce 与 CSP 头不一致（nonce=$html_nonce）" ;;
  esac
else
  bad "style-src-elem 缺 'self' 'nonce-<32hex>'：$html_elem"
fi
html_attr="$(csp_directive "$html_csp" style-src-attr)"
case "$html_attr" in
  "'unsafe-inline'") ok "style-src-attr 为 'unsafe-inline'（放行属性式内联样式）" ;;
  *) bad "style-src-attr 缺失或写法漂移：$html_attr" ;;
esac
api_csp="$(curl -sS -D - -o /dev/null "$BASE/api/v1/version" 2>/dev/null | tr -d '\r' | grep -i -m1 '^content-security-policy:')"
case "$api_csp" in
  *"nonce-"*) bad "非 HTML/API 响应下发了无用 nonce：$api_csp" ;;
  *) ok "非 HTML/API 响应不含 nonce" ;;
esac

# HSTS / Secure Cookie 必须感知真实连接：PANEL_HSTS=1 已打开显式开关，
# 但明文回环请求不能下发 HSTS；只有回环 peer 转发 X-Forwarded-Proto: https
# 才算是 HTTPS。公网 peer 自填该头由单测守住（本机无法从公网 peer 打回环监听）。
plain="$(curl -sS -D - -o /dev/null "$BASE/api/v1/version" 2>/dev/null)"
n="$(printf '%s\n' "$plain" | grep -ci '^strict-transport-security:' || true)"
if [ "$n" -eq 0 ]; then
  ok "PANEL_HSTS=1 但明文回环请求不下发 HSTS（不会被缓存成强制 HTTPS）"
else
  bad "明文请求也下发了 HSTS（$n 次），回环自测会被浏览器永久缓存"
fi
fwd="$(curl -sS -D - -o /dev/null -H 'X-Forwarded-Proto: https' "$BASE/api/v1/version" 2>/dev/null)"
n="$(printf '%s\n' "$fwd" | grep -ci '^strict-transport-security:' || true)"
if [ "$n" -eq 1 ]; then
  ok "回环转发 https 时下发且仅下发一次 HSTS"
else
  bad "回环转发 https 未正确下发 HSTS（$n 次）"
fi

login_body='{"username":"hdrcheck","password":"HdrAccept2026x"}'
plain_login="$(curl -sS -D - -o /dev/null -X POST "$BASE/api/v1/auth/login" \
  -H 'Content-Type: application/json' -d "$login_body" 2>/dev/null)"
n="$(printf '%s\n' "$plain_login" | grep -ic '^set-cookie:.*;[[:space:]]*Secure[;,]' || true)"
if [ "$n" -eq 0 ]; then
  ok "明文登录的两条 Cookie 都不带 Secure（http 部署不会登不进去）"
else
  bad "明文登录却下发了 $n 条 Secure Cookie"
fi
fwd_login="$(curl -sS -D - -o /dev/null -X POST "$BASE/api/v1/auth/login" \
  -H 'Content-Type: application/json' -H 'X-Forwarded-Proto: https' \
  -d "$login_body" 2>/dev/null)"
n="$(printf '%s\n' "$fwd_login" | grep -ic '^set-cookie:.*;[[:space:]]*Secure[;,]' || true)"
if [ "$n" -eq 2 ]; then
  ok "回环转发 https 时 panel_sid / panel_csrf 均带 Secure"
else
  bad "回环转发 https 只给 $n/2 条 Cookie 加了 Secure"
fi

say ""
say "──────── 结果：PASS=$PASS FAIL=$FAIL ────────"
[ "$FAIL" -eq 0 ] || exit 1
say "PASS：SPA/静态资源/healthz/API/SPA 回退/404 均带安全响应头且无重复"
exit 0
