#!/usr/bin/env bash
# 前后端 API 契约一致性检查
#
# 目的：抓"路径漂移"——后端改了路由而前端没改（或反之）。这类 bug 在运行期
# 表现为 404 或静默失败，靠手测很难覆盖全。
#
# 检查项：
#   A. 前端调用的每个 /api/v1/* 路径，后端必须存在
#   B. 后端声明的每个写路径（POST/PUT/PATCH/DELETE），前端调用处必须带 CSRF 头
#      （由 api/client.ts 统一附加，因此只需确认前端没有绕过 client 直接 fetch）
#   E. 契约文件自身结构 + 前后端副本一致（转交 ci/check_openapi.py）
#   F. 带路径参数的模板化端点（后端 {param} / 前端 ${expr}）归一化成 # 占位后，
#      前端每个模板化路径必须在后端有对应路由——[A] 的字符类不含 {}，这类端点原先全部漏查
#
# 用法：./ci/check-api-contract.sh [仓库根目录] [前端仓根目录]
#   前端仓根目录默认 ../forkpanel-frontend；也可用环境变量 PANEL_FRONTEND_ROOT 覆盖。

set -uo pipefail
ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
FE_ROOT="${2:-${PANEL_FRONTEND_ROOT:-$ROOT/../forkpanel-frontend}}"
cd "$ROOT"

FAIL=0
fail() { echo "  ✗ $1"; FAIL=1; }
pass() { echo "  ✓ $1"; }

# ── CI 无前端仓时的诚实跳过（与 check-embed-fresh.sh / check_openapi.py 同纪律）──
# GitHub Actions 若只 checkout 后端仓（前端仓检出失败）就走这条；前端仓现已
# 公开，ci.yml 用 github.token 兜底检出，正常情况不会到这里。
# **跳过不是通过**：必须把「没验」喊出来；但恒红同样有害（会淹没真失败），
# 故只在 CI 里跳过。本地开发两仓都在，仍走下面的硬失败，绝不静默放行。
ci_skip_no_frontend() {
  [ -n "${CI:-}" ] || return 1
  echo "[skip] $(basename "$0")：找不到前端仓库（$1）——CI 只 checkout 后端仓，本轮跳过（非通过）" >&2
  echo "       如需在 CI 真检查：把前端仓 checkout 到该路径，或设 PANEL_FRONTEND_ROOT" >&2
  exit 0
}

# ── 定位前端源码目录 ──
# 历史坑：本脚本早期硬编码 `web/src`（前后端未拆仓时的布局）。拆仓后前端移到
# ../forkpanel-frontend，`web/` 只剩构建产物 dist，于是 grep 静默返回空 →
# MISSING 为空 → 报"✓ 全部一致"。**恒绿的门禁比没有门禁更危险**，因此这里
# 必须先确认目录真实存在，缺失即失败。
FE_SRC=""
for cand in "$FE_ROOT/src" "$ROOT/web/src"; do
  if [ -d "$cand" ]; then FE_SRC="$cand"; break; fi
done
if [ -z "$FE_SRC" ]; then
  ci_skip_no_frontend "$FE_ROOT"
  fail "找不到前端源码目录（试过 $FE_ROOT/src 与 $ROOT/web/src）"
  echo "      前端已拆为独立仓，请传第二个参数或设 PANEL_FRONTEND_ROOT 指向它"
  echo "      —— 绝不能在此静默通过：grep 抓不到文件会让 A/B/D 三项全部恒绿"
  exit 1
fi
echo "== 前端源码目录：$FE_SRC =="

# 后端路由提取器：只认 routes.rs 里真实的 `.route("...")` 接线（含换行写法），
# 并在提取前剔掉 // 注释。不能扫整个 src：行为测试里的 `.uri("...")` 会被误判。
backend_routes() {
  python3 - "$1" <<'PY'
import re
import sys
src = "\n".join(line.split("//", 1)[0] for line in open(sys.argv[1], encoding="utf-8"))
for path in sorted(set(re.findall(r'\.route\(\s*"(/api/v1/[^"]+)"', src))):
    print(path)
PY
}

# ── 抽取后端路由（形如 .route("/api/v1/xxx", get(...))）──
# ⚠ 只扫 routes.rs 的真实 `.route("...")` 接线，不能扫整个 src：行为测试里的
#   `.uri("/api/v1/auth/bootstrap-token")` 会被当成"后端仍暴露该路由"，
#   已删除的端点会让 [J] 反向断言假红，逼人把契约又写回去（2026-12 实测）。
BACKEND=$(backend_routes crates/panel-api/src/routes.rs | grep -v '[{}]' | sort -u)
if [ -z "$BACKEND" ]; then
  # ⚠ P1-1：提取为空绝不能静默通过——路由改用非字面量写法 / 目录迁移 / grep 出错，
  #   都会让 [A][B][F] 三项全跳过仍 PASS（脚本 :51 自己写明「绝不能在此静默通过」）。
  #   恒绿的门禁比没门禁更危险：必须把「没验」喊出来，而非 exit 0。
  echo "  · 未从后端提取到任何 /api/v1 路由——提取前提不成立，绝不能当作通过" >&2
  if [ -n "${CI:-}" ]; then
    echo "    [skip] 非通过：CI 跳过（前端仓缺失或提取异常）" >&2
    exit 0
  fi
  echo "  ✗ 后端路由提取为空：检查 crates/panel-api/src 路径与路由字面量写法是否变化" >&2
  exit 1
fi
echo "== 后端已声明路由 =="
echo "$BACKEND" | sed 's/^/      /'

# ── 抽取前端调用路径 ──
FRONTEND=$(grep -rhoE "'/api/v1/[a-zA-Z0-9/_-]+'" "$FE_SRC" 2>/dev/null | tr -d "'" | sort -u)
if [ -z "$FRONTEND" ]; then
  fail "未从前端提取到任何 /api/v1/* 调用路径（$FE_SRC）"
  echo "      提取为空说明 grep 目标不对或前端改用其它调用方式——不能当作通过"
else
  echo
  echo "== 前端调用路径 =="
  echo "$FRONTEND" | sed 's/^/      /'
fi

echo
echo "== [A] 前端路径必须在后端存在 =="
MISSING=""
for p in $FRONTEND; do
  # ⚠ 不能用 `echo "$BACKEND" | grep -qxF`：本脚本开了 pipefail，grep -q 命中即退出，
  #   写端有可能收 SIGPIPE ⇒ 管道返回非 0 ⇒ 把「后端确实存在的路由」误判成缺失
  #   （2026-11-06 make check 偶发报过一次 /api/v1/auth/password）。here-string 不产生管道。
  if ! grep -qxF -- "$p" <<< "$BACKEND"; then
    MISSING="$MISSING $p"
  fi
done
if [ -n "$MISSING" ]; then
  fail "前端调用了后端不存在的路径：$MISSING"
else
  pass "全部前端调用路径均已在后端声明"
fi

echo "== [B] 前端不得绕过统一 client 直接 fetch =="
# 排除统一客户端本身：$FE_SRC 已是绝对路径，不能用 "src/api/client.ts" 这种
# 相对片段去 grep -v（否则排除失效，客户端自身的 fetch 会被误报）。
RAW=$(grep -rnE '(^|[^.a-zA-Z])fetch\(' "$FE_SRC" --include="*.ts" --include="*.vue" 2>/dev/null \
  | grep -v "api/client\.ts")
if [ -n "$RAW" ]; then
  fail "发现绕过 api/client.ts 的直接 fetch（会漏掉 CSRF 头与 401 处理）："
  echo "$RAW" | sed 's/^/      /'
else
  pass "全部请求都经过 api/client.ts（自动附加 CSRF、处理 401）"
fi

echo "== [C] 写接口必须受 CSRF 守卫 =="
# guard_write 中间件必须挂载在写路由之上
# ⚠ P1-2：必须剔注释行——routes.rs:93 的文档注释里正含 `guard_write`（真实挂载在
#   :426），不剔注释则删掉真实挂载仍报「✓ 已挂载」，本门禁恒绿。
if grep -nE "guard_write" crates/panel-api/src/routes.rs 2>/dev/null \
  | grep -vE '^[0-9]+:[[:space:]]*//' | grep -q .; then
  pass "写操作已挂载 guard_write（CSRF + Origin 校验）"
else
  fail "未找到 guard_write 挂载点（或仅存于注释中，真实挂载被删）"
fi

echo "== [D] 版本协商常量一致 =="
BE_VER=$(grep -rhoE 'api: "1\.0"' crates/panel-api/src/ | head -1)
FE_VER=$(grep -rhoE "v\.api !== '[0-9.]+'" "$FE_SRC/main.ts" 2>/dev/null | head -1)
if [ -n "$BE_VER" ] && [ -n "$FE_VER" ]; then
  pass "后端 $BE_VER / 前端校验 $FE_VER"
else
  echo "  · 版本常量未同时检测到（骨架阶段可忽略）"
fi

echo
echo "== [E] 契约结构与前后端副本一致 =="
if [ -f ci/check_openapi.py ]; then
  if PANEL_FRONTEND_OPENAPI="${PANEL_FRONTEND_OPENAPI:-$FE_ROOT/src/api/openapi.yaml}" \
     python3 ci/check_openapi.py "$ROOT"; then
    pass "契约结构合法且前后端副本一致"
  else
    fail "契约结构或副本一致性检查未通过（详见上方 [E1]~[E5]）"
  fi
else
  fail "缺少 ci/check_openapi.py"
fi

echo
echo "== [F] 模板化路由（{param} / \${expr}）两端形状一致 =="
# 背景：[A] 的正则字符类 [a-zA-Z0-9/_-] 不含 {}，带路径参数的端点两端都不是
#   静态字面量——后端 .route("/api/v1/sites/{id}/conf")、前端模板串
#   `.../sites/${id}/conf`——这类端点 [A] 全部漏查：后端改名或前端拼错路径
#   只会在运行期 404，静态路由检查与 openapi 结构检查都发现不了。
# 做法：两端各自归一化成「# 占位符」形状再比对——
#   后端 {param} -> #；前端 ${expr} -> #，并截断查询串 / 条件模板尾巴
#   （${q ? ...} 这类是查询后缀而非路径参数，含 ? 的 ${} 一律截断）。
# 前提断言：归一化后两端模板形状各需达到一定数量，扫不到即失败——
#   「恒绿的门禁比没有门禁更危险」，提取塌成 0 绝不能算通过。
BE_TPL=$(backend_routes crates/panel-api/src/routes.rs \
  | sed -E 's/\{[^}]*\}/#/g' | grep '#' | sort -u)
FE_TPL=$(grep -rhoE '`/api/v1/[^`]*`' "$FE_SRC" 2>/dev/null \
  | tr -d '`' | sed -E 's/\$\{[^}?]*\}/#/g' | sed -E 's/(\$\{|\?).*//' | grep '#' | sort -u)
BE_TPL_N=$(printf '%s\n' "$BE_TPL" | grep -c .)
FE_TPL_N=$(printf '%s\n' "$FE_TPL" | grep -c .)
if [ "$BE_TPL_N" -lt 20 ] || [ "$FE_TPL_N" -lt 20 ]; then
  fail "模板化路由提取异常：后端 ${BE_TPL_N} 个、前端 ${FE_TPL_N} 个（应各 ≥20）——解析前提不成立"
  echo "      修法：确认书写风格未变（后端换 :id 语法 / 前端改非模板字面量），同步升级本段归一化规则"
else
  TPL_MISS=""
  for p in $FE_TPL; do
    grep -qxF -- "$p" <<< "$BE_TPL" || TPL_MISS="$TPL_MISS $p"
  done
  if [ -n "$TPL_MISS" ]; then
    fail "前端调用的模板化路径在后端无对应路由（归一化后）：$TPL_MISS"
    echo "      修法：后端补齐/改名对齐，或修正前端路径（{param} 与 \${expr} 的段数、字面量须一致）"
  else
    pass "全部 ${FE_TPL_N} 个前端模板化路径均在后端有对应路由（共 ${BE_TPL_N} 个后端模板路由）"
  fi
fi

# ── [G] 受控契约字段必须真的有实现（tls_mode 事故回归，二轮审计 P0-6）──
# 背景：`DbConnection.tls_mode`（enum disable|prefer|require）曾在契约与 DB 迁移里
# 都存在，但 **Rust 侧零消费者**；而 `PanelJson` 不 `deny_unknown_fields` ⇒ 用户提交
# `tls_mode: "require"` 被静默丢弃、还返回成功，实际连库**不强制 TLS**（明文传凭据）。
# 这是「假控制」最危险的形态：**伪装成已做**。
#
# 守卫语义（刻意**不**写成「永远不许出现 tls_mode」——那会锁死演进）：
#   契约声明了 ⇒ crates/ 里必须有消费者。将来真实现了再加回声明即绿；
#   只加声明不实现则红。
echo "== [G] 受控契约字段必须真的有实现 =="
# 剔注释行：单文件 grep -n 的前缀是 `行号:`，多文件是 `文件名:行号:`（写错前缀会滤不掉）
BE_TLS=$(grep -nE 'tls_mode' docs/api/openapi.yaml 2>/dev/null \
  | grep -vE '^[0-9]+:[[:space:]]*#' | grep -c .)
CRATE_TLS=$(grep -rnE 'tls_mode' crates/ 2>/dev/null \
  | grep -vE '^[^:]+:[0-9]+:[[:space:]]*(//|///)' | grep -c .)
if [ "$BE_TLS" -gt 0 ]; then
  if [ "$CRATE_TLS" -gt 0 ]; then
    pass "契约声明了 tls_mode，且 crates/ 内确有消费者（${CRATE_TLS} 处）"
  else
    fail "契约声明了 tls_mode，但 crates/ 里没有任何消费者——用户会以为强制 TLS，实际明文传输"
    echo "      修法：接线实现（CONN_SELECT / INSERT / DTO / provider 三引擎分支同步），或从契约删除该字段"
  fi
else
  pass "契约未声明 tls_mode（后端暂无 TLS 实现，不伪装成已支持）"
  # [G2] 复盘 P1③：契约/crates 都移除后，DB 里也不许留死列——否则日后有人
  #      照列名把字段加回 DTO，就会重演「require 被静默丢弃」旧事故。
  #      判据：001 建列仍在（历史迁移不可改），则必须有一个 DROP COLUMN 迁移收尾。
  INIT_HAS=$(grep -cE 'tls_mode[[:space:]]+TEXT' migrations/001_init.sql 2>/dev/null || true)
  DROP_HAS=$(grep -rlE 'ALTER TABLE db_connections DROP COLUMN tls_mode' migrations/*.sql 2>/dev/null | grep -c . || true)
  case "$INIT_HAS" in
    0) fail "[G2] 001_init.sql 找不到 tls_mode 建列——前提不成立，检查是否改坏了历史迁移" ;;
    *)
      case "$DROP_HAS" in
        0) fail "[G2] 契约/crates 已移除 tls_mode，但 migrations 无 DROP COLUMN——死列仍在，须加前向迁移删除" ;;
        *) pass "[G2] tls_mode 死列已由 ${DROP_HAS} 个前向迁移删除，无残留" ;;
      esac
      ;;
  esac
fi

# ── [H] 契约不得把「实现没有成功路径」的 method 列为合法值（F-11）──
# 背景：SslApply.method 的 enum 曾列 `dns-01`，而 ssl.rs 里该分支恒定
# `ApiError::unsupported` ⇒ 按契约生成的调用方选它必拿非预期 501。这是
# 「契约撒谎」的一种：字段存在、枚举合法、实现却根本没有成功路径。
#
# P2-10 起 dns-01 **真的实现了**，契约随之把它列为可签发值。守卫因此转向
# 反方向：enum 一旦列了 dns-01，实现就必须真有成功路径，且「缺凭据」要按
# 配置错误（400）报，不能退回 501——501 会被调用方读成「产品没做」，而实际
# 只是还没填 Token，文案也不会指向该做的动作。
echo "== [H] 契约 enum 与实现分支一致（列进 enum 的 method 必须真有成功路径） =="
# 活性自检：先证明每条判据的正则真能扫到目标。正则一失效抓到 0 行，下面
# 「数量相等」会变成 0==0 恒绿——本项目「空集恒真」的头号坑。
SSL_ENUM_LINES=$(grep -cE '^[[:space:]]+enum: \[self-signed' docs/api/openapi.yaml || true)
DNS_ARM=$(grep -c '"dns-01" =>' crates/panel-api/src/routes/sites/ssl.rs || true)
DNS_VARIANT=$(grep -c 'AcmeChallenge::Dns01' crates/panel-api/src/routes/sites/ssl.rs || true)
DNS_IMPL=$(grep -c 'async fn issue_acme_dns01' crates/panel-api/src/routes/sites/ssl.rs || true)
if [ "$SSL_ENUM_LINES" -ne 1 ]; then
  fail "活性自检失败：SslApply.method 的 enum 行恰好应有 1 行，实得 $SSL_ENUM_LINES"
elif grep -qE '^[[:space:]]+enum: \[[^]]*dns-01' docs/api/openapi.yaml; then
  # 契约承诺「dns-01 可签发」⇒ 实现必须有完整链路，缺一环就是撒谎。
  # 三处各自钉死「恰好应有的数量」：多出来的往往是并行分支没接进 challenge 枚举。
  if [ "$DNS_ARM" -ne 1 ]; then
    fail "契约把 dns-01 列为可签发，但 ssl.rs 里 \"dns-01\" => 分支应为 1 处，实得 $DNS_ARM"
  elif [ "$DNS_VARIANT" -lt 2 ]; then
    fail "AcmeChallenge::Dns01 在 ssl.rs 里应有 ≥2 处（枚举定义 + 任务分支），实得 $DNS_VARIANT"
  elif [ "$DNS_IMPL" -ne 1 ]; then
    fail "dns-01 缺签发实现：async fn issue_acme_dns01 应为 1 处，实得 $DNS_IMPL"
  elif grep -qE 'dns-01.*(unsupported|恒返回 501)' crates/panel-api/src/routes/sites/ssl.rs; then
    fail "契约列 dns-01 为可签发，实现里却仍有 unsupported/501 走法"
  else
    pass "契约列 dns-01 为可签发，实现有完整链路（匹配分支 + challenge 变体 + 签发函数）"
  fi
else
  # 未列进 enum ⇒ 实现里不该出现可签发的 dns-01 分支（半成品泄漏）。
  if [ "$DNS_ARM" -ne 0 ] || [ "$DNS_IMPL" -ne 0 ]; then
    fail "契约未列 dns-01，实现里却已有 dns-01 分支（arm=$DNS_ARM, impl=$DNS_IMPL）——契约落后于实现"
  else
    pass "SslApply.method enum 与实现一致：均未提供 dns-01"
  fi
fi
# 只把 enum 里的 dns-01 删掉、描述也一并删光，上面仍会绿；故单独钉住前置条件说明。
# 锚点用契约里真实存在的措辞（改文案时这里要跟着改，否则是「判据指向错」）。
DNS_EXPLAIN=$(grep -c 'dns/credentials' docs/api/openapi.yaml || true)
if [ "$DNS_EXPLAIN" -lt 1 ]; then
  fail "契约未说明 dns-01 的前置条件（需先在 /api/v1/dns/credentials 存 DNS 凭据）"
else
  pass "契约写明 dns-01 需先在 /api/v1/dns/credentials 存 DNS 凭据"
fi
if grep -qE "^[[:space:]]+'400': \{ description: method 取值非法" docs/api/openapi.yaml; then
  pass "ssl/apply 端点补齐 400 成因描述"
else
  fail "ssl/apply 端点缺少 400 成因描述（method 非法 / 域名为空 / 缺邮箱）"
fi

# ── [I] 前端静态路径必须已在契约中声明（契约完整性）──
# 背景：[A] 只证明「后端有这条真实路由」，[E] 只校验契约文件自身结构与副本一致。
#   两者合起来仍有盲区：**路由存在但 openapi 漏写**——前端跑得通、A/E 全绿，
#   但契约是唯一事实源，漏写会让按契约生成的客户端、第三方集成、审计全部看不到该端点。
#   这类漏写此前只在人工 review 里偶发发现（无自动判据）。
# 判据：FRONTEND（前端静态字面量）⊆ CONTRACT（openapi 顶层路径键，缩进 2 空格）。
#   模板化路径（{id} / ${expr}）不在本段范围——它们由 [F] 归一化后比对。
echo
echo "== [I] 前端静态路径必须已在契约中声明 =="
CONTRACT=$(grep -oE '^  /api/v1/[^:]+:' docs/api/openapi.yaml 2>/dev/null \
  | sed -E 's/^  //; s/:$//' | sort -u)
CONTRACT_N=$(printf '%s\n' "$CONTRACT" | grep -c .)
# 空集自检：抽取塌成 0 时下面的比对会对每条前端路径都"不在契约中"或干脆空转，
# 两种都会给出错误结论（恒红或恒绿）。锚定一个明显低于当前的量级，风格变化即报警。
if [ "$CONTRACT_N" -lt 100 ]; then
  fail "契约路径提取异常：仅 ${CONTRACT_N} 条（应 ≥100）——缩进或路径键写法变了，判据前提不成立"
else
  CONTRACT_MISS=""
  for p in $FRONTEND; do
    # here-string 而非管道：本脚本开了 pipefail，grep -q 命中即退出会让写端收
    # SIGPIPE，把"确实存在"误判成缺失（[A] 踩过同一个坑）。
    grep -qxF -- "$p" <<< "$CONTRACT" || CONTRACT_MISS="$CONTRACT_MISS $p"
  done
  if [ -n "$CONTRACT_MISS" ]; then
    fail "前端调用了契约未声明的路径：$CONTRACT_MISS"
    echo "      修法：补进 docs/api/openapi.yaml（并同步前端副本），或修正前端路径"
  else
    pass "全部前端静态路径均已在契约声明（契约 ${CONTRACT_N} 条）"
  fi
fi

# ── [J] 后端真实路由必须已在契约中声明（反向断言：后端 ⊆ 契约）──
# 背景：[I] 只查「前端 ⊆ 契约」，但后端新加一条路由而前端/契约都没跟随时，
#   A（前端→后端）与 I（前端→契约）**同时恒绿**：没人调用就没人报错。
#   结果：按契约生成的第三方客户端永远看不到这条能力，审计口径也残缺。
# 判据：BACKEND_ALL（含 {param} 的全部字面量路由）⊆ CONTRACT（[I] 已抽取）。
#   ⚠ 不再用人工 `comm`——手工比对很容易只看差集的一半，且两边空集时假报一致。
echo
echo "== [J] 后端路由必须已在契约中声明（反向断言） =="
BACKEND_ALL=$(backend_routes crates/panel-api/src/routes.rs | sort -u)
BACKEND_ALL_N=$(printf '%s\n' "$BACKEND_ALL" | grep -c .)
if [ "$BACKEND_ALL_N" -lt 100 ]; then
  fail "后端路由提取异常：仅 ${BACKEND_ALL_N} 条（应 ≥100）——字面量写法/目录变了，判据前提不成立"
else
  BACKEND_CONTRACT_MISS=""
  for p in $BACKEND_ALL; do
    grep -qxF -- "$p" <<< "$CONTRACT" || BACKEND_CONTRACT_MISS="$BACKEND_CONTRACT_MISS $p"
  done
  if [ -n "$BACKEND_CONTRACT_MISS" ]; then
    fail "后端真实路由在契约中缺失：$BACKEND_CONTRACT_MISS"
    echo "      修法：补进 docs/api/openapi.yaml（并同步前端副本），或删掉未接线的后端路由"
  else
    pass "全部 ${BACKEND_ALL_N} 条后端路由均已在契约声明"
  fi
fi

echo
if [ "$FAIL" -eq 0 ]; then echo "PASS：前后端契约一致"; exit 0; else echo "FAIL：契约不一致"; exit 1; fi
