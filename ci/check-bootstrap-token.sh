#!/usr/bin/env bash
# 初始化码「无 Web 取码通道」+ bootstrap 后文件即删 的**源码级守卫**。
#
# 用户反馈的根因：早期首启页有「从文件读取」按钮，经 HTTP 端点读 0600 文件。
# UI 隐藏 / TCP peer 回环 / nginx deny 都不是可靠机密边界——任一处误配就能读码。
# 现在服务端彻底不注册该路由；本门禁必须同时挡住「路由回来」和「处理函数回来」。
#
# 恒绿纪律：断言前剔除注释行；并用「路由文件必须存在且非空」等前提断言，
# 防止 grep 在空文件上塌成 0 后恒绿。
#
# 用法：./ci/check-bootstrap-token.sh [仓库根目录]
set -uo pipefail
ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT"

FAIL=0
fail() { echo "  ✗ $1"; FAIL=1; }
pass() { echo "  ✓ $1"; }

AUTH="crates/panel-api/src/routes/auth.rs"
ROUTES="crates/panel-api/src/routes.rs"
OPENAPI="docs/api/openapi.yaml"
MAIN="crates/panel-cli/src/main.rs"
CLI_SRC="crates/panel-cli/src"

for f in "$AUTH" "$ROUTES" "$OPENAPI" "$MAIN"; do
  [ -s "$f" ] || fail "$f 不存在或为空——提取前提不成立，绝不能当作通过"
done

# nz PATTERN FILE：剔注释行后是否有命中（单文件 grep -n 输出前缀是 行号:）
nz() { grep -nE "$1" "$2" | grep -vE '^[0-9]+:[[:space:]]*//' | grep -q .; }

echo "== [1] Web 取码通道彻底不存在（不只隐藏按钮/拒绝远端）=="
if nz '/api/v1/auth/bootstrap-token' "$ROUTES"; then
  fail "routes.rs 又注册了取码路由——浏览器/反代可拿到一次性码"
else
  pass "routes.rs 未注册任何 Web 取码路径"
fi
if nz 'pub async fn bootstrap_token\(' "$AUTH"; then
  fail "auth.rs 又出现了取码 handler——即使未接线也可能是下次误接的入口"
else
  pass "auth.rs 未定义取码 handler"
fi
if nz '/api/v1/auth/bootstrap-token' "$OPENAPI"; then
  fail "openapi.yaml 仍声明取码端点——前后端契约会把已删除的能力说成存在"
else
  pass "openapi.yaml 未声明取码端点"
fi

echo "== [2] bootstrap 成功后删除磁盘明文令牌文件 =="
if awk '/^pub async fn bootstrap\(/{f=1} f&&/clear_bootstrap_token_file\(/{c=1} f&&/^}/{print (c)?"1":"0"; exit}' "$AUTH" | grep -q 1; then
  pass "bootstrap 处理函数体内调用了令牌文件清理"
else
  fail "bootstrap 成功后未删除 bootstrap.token（初始化后明文令牌残留磁盘）"
fi

echo "== [3] serve 仍把真实 ConnectInfo 接进连接（login 防暴力 / 审计来源需要）=="
CC_N=$(grep -rnE 'into_make_service_with_connect_info' "$CLI_SRC" --include='*.rs' \
        | grep -vE ':[0-9]+:[[:space:]]*//' | grep -c . || true)
if [ "$CC_N" = "1" ]; then
  pass "serve 已接线 into_make_service_with_connect_info（panel-cli/src 下恰好 1 处）"
elif [ "$CC_N" = "0" ]; then
  fail "serve 未接线 ConnectInfo：login 的防暴力分桶与审计来源会静默失效"
else
  fail "into_make_service_with_connect_info 出现 $CC_N 处（期望恰好 1 处）——新增连接入口须同步复核该判据"
fi

echo "== [4] 令牌文件权限收紧到 0600（非属主 / 非 root 读不到）=="
if grep -nE '0o600|from_mode\(0o600\)' "$MAIN" | grep -vE '^[0-9]+:[[:space:]]*//' | grep -q .; then
  pass "令牌文件以 0600 写入"
else
  fail "令牌文件未设 0600 权限（同机非 root 进程可读到明文令牌）"
fi

if [ "$FAIL" -eq 0 ]; then echo "PASS：初始化码无 Web 取码通道，安全接线齐全"; exit 0; else echo "FAIL：初始化码安全接线缺失"; exit 1; fi
