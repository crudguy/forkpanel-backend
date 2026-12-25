#!/usr/bin/env bash
# Q-01：阻塞子进程调用必须走唯一出口。
#
# 背景：`panel_os::run_sync` 是**同步**的（`std::process::Command` + `wait()`）。
# 在 async handler 里直接调它会把 tokio worker 钉住到子进程结束——systemd /
# D-Bus 卡顿时一次 `systemctl is-active` 就能让整个 API 短时无响应，而这类查询
# 还会被前端轮询放大。
#
# 为什么用「出口唯一性」而不是「逐点检查有没有包 spawn_blocking」：
# 后者要么写半个 Rust 解析器，要么退化成靠字符距离的启发式——误判方向还是
# **放行**（本项目已被这类恒绿守卫坑过多次）。把出口收成 `crate::blocking`
# 之后，判据变成「其它文件里 0 次出现」，简单且不可能误绿。
#
# 具名 allowlist（2026-12-25 M 级第一批）：
#   原先第 ② 条活性自检是「业务侧调用点数 ≥4」——总量记账：与调用点具体在哪
#   无关，出口被架空时它才变化，而且永远说不清是哪个文件/函数。现在按
#   (文件, 函数) 逐条登记调用点数量：
#     · 出现未登记的调用点 ⇒ 判红（新增调用必须显式登记并复核参数来源）；
#     · 登记数与实际数不符 ⇒ 判红（删除/搬移也要回来改清单，防陈旧条目）。
#   判据仍是「违例 0 + 扫描面非空」，不再维护 ≥N 的总量。
#   `--self-test` 用合成清单做负向对照：多一条 / 少一条必须报问题，全一致必须静默。
#
# 脚本其余部分仍是三条活性自检，防止判据本身失效后静默放行：
#   ① 出口文件存在且真的转发 run_sync；
#   ③ 主判据的 grep 确实扫到了文件（不是空集恒真）。
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

FAIL=0
fail() { echo "  ✗ $1"; FAIL=1; }
pass() { echo "  ✓ $1"; }

SRC="crates/panel-api/src"
OUTLET="$SRC/blocking.rs"

# 具名 allowlist：`文件::函数=调用点数`。只登记**生产段**真正经唯一出口的调用点。
# 这些点已在各自上下文里复核过：参数来源固定、调用频率受轮询/限流约束。
ALLOW_ENTRIES=(
  "crates/panel-api/src/routes/system.rs::run_systemctl_blocking=1"
  "crates/panel-api/src/routes/system.rs::reboot=1"
  "crates/panel-api/src/expose_acme.rs::switch_to_ca_cert=3"
  "crates/panel-api/src/expose_acme.rs::invoke_script=1"
)

# 调用点所在的最内层函数名：取该行之前最后一个 `fn NAME`（trait 声明/闭包不会命中，
# 因为匹配要求 `fn ` 且取最后一次出现）。
fn_at() {
  sed -n "1,$2p" "$1" 2>/dev/null \
    | grep -oE 'fn [A-Za-z0-9_]+' \
    | tail -n 1 \
    | awk '{print $2}'
}

# 比较「实际调用点（可重复 key，每行一个）」与「allowlist（key=count）」。
# 输出问题行；无问题则输出为空。
compare_calls() {
  local actual_lines="$1" allow_lines="$2"
  local -A act=() alw=()
  local k out=()
  while IFS= read -r k; do
    [ -n "$k" ] || continue
    act["$k"]=$(( ${act["$k"]:-0} + 1 ))
  done <<< "$actual_lines"
  while IFS= read -r k; do
    [ -n "$k" ] || continue
    alw["${k%=*}"]="${k##*=}"
  done <<< "$allow_lines"
  for k in "${!act[@]}"; do
    if [ -z "${alw[$k]+x}" ]; then
      out+=("未登记的阻塞调用点：$k ×${act[$k]}（新增调用必须在 ALLOW_ENTRIES 登记）")
    fi
  done
  for k in "${!alw[@]}"; do
    if [ "${act[$k]:-0}" -ne "${alw[$k]}" ]; then
      out+=("调用点数与登记不符：$k 登记 ${alw[$k]} 处、实际 ${act[$k]:-0} 处（删除/搬移请同步清单）")
    fi
  done
  printf '%s\n' "${out[@]+"${out[@]}"}"
}

# ── 负向对照 ────────────────────────────────────────────────────────────────
selftest() {
  local fails=0 p
  p="$(compare_calls $'a.rs::f\nb.rs::g' $'a.rs::f=1\nb.rs::g=1')"
  [ -z "$p" ] || { echo "  ✗ 完全一致时不应报问题，实际：$p"; fails=1; }

  p="$(compare_calls $'a.rs::f\nb.rs::g\nc.rs::h' $'a.rs::f=1\nb.rs::g=1')"
  [ -n "$p" ] || { echo "  ✗ 未登记的调用点没有判红"; fails=1; }

  p="$(compare_calls $'a.rs::f' $'a.rs::f=1\nb.rs::g=1')"
  [ -n "$p" ] || { echo "  ✗ 登记了但已消失的调用点没有判红"; fails=1; }

  p="$(compare_calls $'a.rs::f\na.rs::f' $'a.rs::f=1')"
  [ -n "$p" ] || { echo "  ✗ 同一函数内调用数变化没有判红"; fails=1; }

  echo "== 负向对照（判据必须能红） =="
  if [ "$fails" -ne 0 ]; then
    echo "FAIL：自检失败——allowlist 判据对上述变异不敏感，等于恒绿"
    return 1
  fi
  echo "  ✓ 多一条 / 少一条 / 数量变化均判红，全一致静默"
  echo "PASS：allowlist 判据有效"
  return 0
}

if [ "${1:-}" = "--self-test" ]; then
  selftest
  exit $?
fi

echo "== [Q-01] 阻塞子进程调用出口唯一性 =="

# ① 出口本体：存在 + 真的转发（改成空实现后「其它文件 0 处」会变成恒绿）
#
# ⚠ 必须只看**生产段**：出口文件的 cfg(test) 里有
# `prod.contains("panel_os::run_sync(bin, args)")` 这条断言字符串，用整文件 grep
# 会让活性自检被测试自身喂饱——出口改成空实现也照样绿。负向对照实测过，
# 属「判据指向错」类（与「空集恒真」同源）。
OUTLET_PROD=$(awk '/#\[cfg\(test\)\]/{exit} {print}' "$OUTLET" 2>/dev/null || true)
if [ ! -f "$OUTLET" ]; then
  fail "唯一出口 $OUTLET 不存在——判据前提不成立"
elif ! printf '%s\n' "$OUTLET_PROD" | grep -q 'panel_os::run_sync(bin, args)'; then
  fail "唯一出口里没有真实转发 `panel_os::run_sync(bin, args)`——改成空实现会让本判据恒绿"
else
  pass "唯一出口存在且确实转发 run_sync"
fi

# ③ 扫描面自检：确认整棵源码树确实被扫到（文件数与出口定义都不会是 0）
N_RS=$(find "$SRC" -name '*.rs' -type f | wc -l | tr -d ' ')
N_OUTLET_CALLS=$(printf '%s\n' "$OUTLET_PROD" | grep -c 'run_sync_in_blocking(' || true)
if [ "$N_RS" -lt 50 ]; then
  fail "只扫到 $N_RS 个 .rs 文件（预期 ≥50）——扫描路径变了？"
elif [ "${N_OUTLET_CALLS:-0}" -lt 1 ]; then
  fail "出口文件里没找到 run_sync_in_blocking 定义/调用——判据可能失效"
else
  pass "扫描面正常（$N_RS 个 .rs，出口含 $N_OUTLET_CALLS 处 run_sync_in_blocking）"
fi

# ② 具名 allowlist：业务侧每个调用点都必须登记，且数量一致
#
# 只认带 `crate::blocking::` 前缀的完整调用：测试里的断言字符串写的是
# `"run_sync_in_blocking(...)"`（用作 contains 的 needle），不该被当成调用点。
CALLS=$(grep -rn 'crate::blocking::run_sync_in_blocking(' "$SRC" --include='*.rs' \
  | grep -v "^$OUTLET:" \
  | grep -vE ':[0-9]+:[[:space:]]*(//|/\*|\*)' || true)
ACTUAL_LINES=""
while IFS= read -r hit; do
  [ -n "$hit" ] || continue
  f="${hit%%:*}"
  rest="${hit#*:}"
  ln="${rest%%:*}"
  fn="$(fn_at "$f" "$ln")"
  [ -n "$fn" ] || fn="(unknown)"
  ACTUAL_LINES+="$f::$fn"$'\n'
done <<< "$CALLS"
ALLOW_LINES=$(printf '%s\n' "${ALLOW_ENTRIES[@]}")

PROBLEMS="$(compare_calls "$ACTUAL_LINES" "$ALLOW_LINES")"
if [ -n "$PROBLEMS" ]; then
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    fail "$p"
  done <<< "$PROBLEMS"
else
  N_ALLOW=$(printf '%s\n' "${ALLOW_ENTRIES[@]}" | grep -c . || true)
  pass "业务侧阻塞调用点全部已具名登记（${N_ALLOW} 条 allowlist 条目）"
fi

# 主判据：除出口文件外，任何地方直接调 run_sync 都是裸调
LEAK=$(grep -rn 'panel_os::run_sync' "$SRC" --include='*.rs' \
  | grep -v "^$OUTLET:" \
  | grep -vE ':[0-9]+:[[:space:]]*(//|/\*|\*)' || true)
if [ -n "$LEAK" ]; then
  fail "以下位置绕过唯一出口直接调 panel_os::run_sync（同步调用会钉住 tokio worker）："
  printf '%s\n' "$LEAK" | sed 's/^/      /'
  echo "      改法：用 crate::blocking::run_sync_in_blocking()；async handler 里还要确保它在 spawn_blocking 闭包内。"
else
  pass "除唯一出口外无直接 run_sync 调用"
fi

# ④ 出口自己必须带超时（Q-01 的第二半）
#    只保证「走唯一出口」不够：出口若先 read_to_string 等 EOF 再 wait()，
#    孙进程继承 stdout 就会永久钉住 spawn_blocking 线程。判据指向 cmd.rs
#    生产段（剔 cfg(test) 之后的测试字符串），不靠别处转述。
echo
echo "== [Q-01b] 同步出口必须自带超时与进程组回收 =="
CMD_SRC="crates/panel-os/src/cmd.rs"
if [ ! -s "$CMD_SRC" ]; then
  fail "$CMD_SRC 不存在——超时判据前提不成立"
else
  CMD_PROD=$(awk '/#\[cfg\(test\)\]/{exit} {print}' "$CMD_SRC" 2>/dev/null || true)
  MISS=0
  for needle in 'RUN_SYNC_TIMEOUT' 'run_sync_with_timeout' 'try_wait()' 'libc::SIGKILL' 'recv_timeout'; do
    # ⚠ 用 `case` 而不是 `printf | grep -q`：`grep -q` 命中即退出，printf 随即收到
    # SIGPIPE，在 `set -o pipefail` 下整条管道返回 141 ⇒ **偶发假失败**
    # （实测连跑 5 次红 2 次，而手动 `grep -c` 每次都过）。假失败的守卫比没有守卫
    # 更糟：它会训练所有人"红了就重跑"，真失败迟早被一起忽略。
    case "$CMD_PROD" in
      *"$needle"*) ;;
      *)
        fail "cmd.rs 生产段缺 $needle（同步出口没有超时 / 进程组 kill / 读线程上限）"
        MISS=1
        ;;
    esac
  done
  [ "$MISS" -eq 0 ] && pass "同步出口含超时、进程组 kill 与读线程上限"
fi

echo
if [ "$FAIL" -eq 0 ]; then
  echo "PASS：阻塞调用出口唯一、调用点已具名登记且出口自带超时"
  exit 0
else
  echo "FAIL：存在裸调或未登记的调用点"
  exit 1
fi
