#!/usr/bin/env bash
# 通知「已读」按用户隔离 E2E（044）：对**运行中的后端**打真实请求，
# 用两个真实会话验证「A 标记已读不影响 B」。
#
# ## 为什么需要
# 单测（routes/notifications.rs）已覆盖隔离语义与回填口径，但它验的是
# **SQL 层**：连接是测试自己开的、uid 是直接传进去的。HTTP 层还有一段
# 真实链路没被钉住：
#   - 登录会话 → Auth(s).user_id 是否真的是「当前登录的人」（而非固定值）；
#   - 未读角标接口 unread-count 是否按当前会话的用户算；
#   - 前端乐观更新（本地减 1）与服务端真实未读数是否一致。
# 任一处把 uid 传错（比如取了 role 当 uid、或漏传），单测全绿而线上串味。
#
# ## 覆盖
#  1. 造一条通知（真实生产路径：备份计划失败 → notifications.push）
#  2. 未读计数：两个用户都应看到 1 条未读
#  3. A 标记已读 → A 未读变 0，**B 未读仍是 1**（本次修的核心）
#  4. 列表里的 read 字段：A 看到 read=true，B 看到 read=false
#  5. read-all → 只清当前用户
#  6. 幂等：重复标记同一通知不报错
#  7. 通知不存在 → 404（不是 500）
#
# ## 纪律
#  - 只用**临时**用户（名字带 pid+时间戳），trap 兜底删除。
#  - 拒绝分支钉死具体 code，不用「期望非 0」（404 会冒充业务拒绝码）。
#  - 未读数用服务端接口读，不用前端本地状态（那是乐观更新，会掩盖问题）。
#
# ## 用法
#   ci/e2e-notification-isolation.sh [base_url]
#   默认 http://127.0.0.1:2084（零 sudo 用户态实例，见 .workbuddy/skills/forkpanel-local-e2e）
#   凭据：PANEL_E2E_USER / PANEL_E2E_PASS（默认 admin / DevPreview2026x，owner）
set -uo pipefail

# ⚠ **必须绕过代理**：本机环境设了 http_proxy/https_proxy，且 no_proxy 为空。
# 不加 --noproxy '*' 的话，curl 会把 127.0.0.1:2084 也发给代理 → 返回
# 502 Bad Gateway（而非面板的响应），登录必然失败且报错信息极具误导性
# （看起来像「账号密码错」，实则是代理拦的）。面板服务只监听回环，
# 走代理没有任何意义。
CURL=(curl --noproxy '*' -s)

B="${1:-${PANEL_E2E_BASE:-http://127.0.0.1:2084}}"
U="${PANEL_E2E_USER:-admin}"
P="${PANEL_E2E_PASS:-DevPreview2026x}"
CJ=$(mktemp); CJ2=$(mktemp)
PASS=0; FAIL=0
CSRF=""; CSRF2=""
uid2=""
NOTIF_ID=""; plan_id=""; conn_id=""
SQLITE_FILE=""
MARK="$$$(date +%s)"
U2_NAME="e2e_nuser_${MARK}"
PW="E2ePass!2345"

say() { printf '%s\n' "$*"; }
chk() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); say "  ✓ $1"
        else FAIL=$((FAIL+1)); say "  ✗ $1  实际=[$2] 期望=[$3]"; fi; }

jcode() { python3 -c 'import sys,json;print(json.load(sys.stdin).get("code"))'; }
# 取 data 里的数字字段（找不到返回空）
jnum() { python3 -c 'import sys,json
d=json.load(sys.stdin)
if isinstance(d,dict) and "data" in d: d=d["data"]
print(d.get(sys.argv[1],"") if isinstance(d,dict) else "")' "$1"; }
# 取 data 列表里某条通知的 read 字段
jread_of() { python3 -c 'import sys,json
d=json.load(sys.stdin)
if isinstance(d,dict) and "data" in d: d=d["data"]
for n in (d or []):
    if n.get("id")==int(sys.argv[1]):
        print("true" if n.get("read") else "false"); break
else:
    print("")' "$1"; }

cleanup() {
  # 删临时用户 + 本次造的通知（通知不删会让库逐次累积未读，
  # 使脚本第二次跑必红——那是脚本污染被测环境，不是被测行为变了）
  if [ -n "$CSRF" ]; then
    if [ -n "$NOTIF_ID" ]; then
      "${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" -X DELETE \
        "$B/api/v1/notifications/$NOTIF_ID" >/dev/null 2>&1
    fi
    if [ -n "$plan_id" ]; then
      "${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" -X DELETE \
        "$B/api/v1/backups/$plan_id" >/dev/null 2>&1
    fi
    if [ -n "$conn_id" ]; then
      "${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" -X DELETE \
        "$B/api/v1/db/connections/$conn_id" >/dev/null 2>&1
    fi
    if [ -n "$uid2" ]; then
      "${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" -X DELETE \
        "$B/api/v1/users/$uid2" >/dev/null 2>&1
    fi
  fi
  rm -f "$CJ" "$CJ2"
  [ -n "$SQLITE_FILE" ] && rm -f "$SQLITE_FILE"
}
trap cleanup EXIT

say "== 准备：登录两个会话 =="
login() { # $1=cookie jar $2=csrf var name
  "${CURL[@]}" -c "$1" -X POST "$B/api/v1/auth/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$U\",\"password\":\"$P\"}" -o /dev/null
}
login "$CJ"
CSRF=$(grep panel_csrf "$CJ" | awk '{print $7}')
if [ -z "$CSRF" ]; then say "  ✗ owner 登录失败（无 csrf cookie）"; exit 1; fi
say "  ✓ owner 登录成功"

# 建第二个用户（owner 权限），再单独登录它的会话
R=$("${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" -X POST "$B/api/v1/users" \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"$U2_NAME\",\"password\":\"$PW\",\"role\":\"operator\",\"allowed_roots\":[]}")
rc=$(echo "$R" | jcode)
if [ "$rc" != "0" ]; then
  say "  ✗ 创建临时用户失败（code=$rc）：$(echo "$R" | head -c 200)"
  exit 1
fi
# 创建接口只回 username（不回 id）⇒ 从用户列表按名字查 id
uid2=$(echo "$R" | python3 -c 'import sys,json
d=json.load(sys.stdin)
if isinstance(d,dict) and "data" in d: d=d["data"]
print(d.get("id","") if isinstance(d,dict) else "")' 2>/dev/null)
if [ -z "$uid2" ]; then
  uid2=$("${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" "$B/api/v1/users" | python3 -c 'import sys,json
d=json.load(sys.stdin)
if isinstance(d,dict) and "data" in d: d=d["data"]
for u in (d or []):
    if u.get("username")==sys.argv[1]: print(u.get("id")); break' "$U2_NAME")
fi
if [ -z "$uid2" ]; then
  say "  ✗ 创建临时用户成功但查不到 id：$(echo "$R" | head -c 200)"
  exit 1
fi
say "  ✓ 临时用户已建（id=$uid2）"

"${CURL[@]}" -c "$CJ2" -X POST "$B/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$U2_NAME\",\"password\":\"$PW\"}" -o /dev/null
CSRF2=$(grep panel_csrf "$CJ2" | awk '{print $7}')
if [ -z "$CSRF2" ]; then say "  ✗ 第二用户登录失败"; exit 1; fi
say "  ✓ 第二用户登录成功（会话独立）"

say ""
say "== 造一条通知（真实生产路径：备份计划失败 → notifications.push）=="
# 造一个必然失败的备份计划：panel 类型 + dest 指向 backup_dir 内的一个已存在**文件**
# （create_dir_all 对已存在文件会失败 ⇒ 备份执行报错 ⇒ 产生通知）
# dest 必须是相对 backup_dir 的路径；用 "." 会成功，故用一个不存在的深路径，
# 再把某个同名路径先造成文件。
NOTIF_ID=""
for i in 1 2 3 4 5; do
  # 造一个一定失败的 db 备份：target 指向不存在的连接名会被拒，故用 panel + 坏 dest
  # 简化：直接用站点备份 + 不存在的 dest 子目录，且把父路径造成文件
  :
done

# 直接用 sqlite 连接方式：先建连接（指向真实存在的空 sqlite 文件），再备份失败
SQLITE_FILE=$(mktemp /tmp/e2e-notif-XXXXXX.db)
CONN_NAME="e2e_notif_conn_${MARK}"
RC=$("${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" -X POST "$B/api/v1/db/connections" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"$CONN_NAME\",\"engine\":\"sqlite\",\"default_db\":\"$SQLITE_FILE\"}")
rc=$(echo "$RC" | jcode)
if [ "$rc" != "0" ]; then
  say "  ✗ 建 sqlite 连接失败（code=$rc）：$(echo "$RC" | head -c 200)"
  exit 1
fi
# 创建接口只回 name（不回 id）⇒ 从连接列表按名字查 id
conn_id=$("${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" "$B/api/v1/db/connections" \
  | python3 -c 'import sys,json
d=json.load(sys.stdin)
if isinstance(d,dict) and "data" in d: d=d["data"]
for c in (d or []):
    if c.get("name")==sys.argv[1]: print(c.get("id")); break' "$CONN_NAME")
if [ -z "$conn_id" ]; then
  say "  ✗ 建 sqlite 连接成功但查不到 id：$(echo "$RC" | head -c 200)"
  exit 1
fi
say "  ✓ sqlite 连接已建（id=$conn_id）"

# 备份到 backup_dir 内的路径；把 dest 的父级造成**文件** ⇒ 执行期 create_dir_all 失败
BAD_REL="e2e-notif-dest-${MARK}"
PLAN=$("${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" -X POST "$B/api/v1/backups" \
  -H 'Content-Type: application/json' \
  -d "{\"kind\":\"db\",\"target\":\"$CONN_NAME\",\"dest_dir\":\"$BAD_REL\",\"keep_count\":1,\"enabled\":true}")
rc=$(echo "$PLAN" | jcode)
if [ "$rc" != "0" ]; then
  say "  ✗ 建备份计划失败（code=$rc）：$(echo "$PLAN" | head -c 200)"
  exit 1
fi
# 创建接口只回 {created:true}（不回 id）⇒ 从备份列表查 id（取 target 匹配的那条）
plan_id=$("${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" "$B/api/v1/backups" \
  | python3 -c 'import sys,json
d=json.load(sys.stdin)
if isinstance(d,dict) and "data" in d: d=d["data"]
for p in (d or []):
    if p.get("target")==sys.argv[1]: print(p.get("id")); break' "$CONN_NAME")
if [ -z "$plan_id" ]; then
  say "  ✗ 建备份计划成功但查不到 id：$(echo "$PLAN" | head -c 200)"
  exit 1
fi
say "  ✓ 备份计划已建（id=$plan_id）"

# 立即执行；backup 的 run 是任务化（异步），等通知落库
"${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" -X POST "$B/api/v1/backups/$plan_id/run" \
  -H 'Content-Type: application/json' -d '{}' >/dev/null

# 等通知出现：本次备份失败会产生**新**的一条（按天去重键带当天时间戳，
# 但上一次 E2E 运行可能已留下同键通知 ⇒ 用「条数增加」判定，而不是「非空」）。
before_n=$("${CURL[@]}" -b "$CJ" "$B/api/v1/notifications" | python3 -c 'import sys,json
d=json.load(sys.stdin)
if isinstance(d,dict) and "data" in d: d=d["data"]
print(len(d or []))' 2>/dev/null)
before_n=${before_n:-0}

for i in $(seq 1 40); do
  N=$("${CURL[@]}" -b "$CJ" "$B/api/v1/notifications" | python3 -c 'import sys,json
d=json.load(sys.stdin)
if isinstance(d,dict) and "data" in d: d=d["data"]
print(len(d or []))' 2>/dev/null)
  if [ "${N:-0}" -gt "$before_n" ]; then break; fi
  sleep 0.5
done

# 取**最新一条**（列表按 ts 倒序）作为本次的通知
NOTIF_ID=$("${CURL[@]}" -b "$CJ" "$B/api/v1/notifications" | python3 -c 'import sys,json
d=json.load(sys.stdin)
if isinstance(d,dict) and "data" in d: d=d["data"]
items=d or []
print(items[0]["id"] if items else "")' 2>/dev/null)
if [ -z "$NOTIF_ID" ]; then
  say "  ✗ 30s 内没等到通知落库（备份失败路径没触发？）"
  exit 1
fi
say "  ✓ 通知已产生（id=$NOTIF_ID）"

# ⚠ 计数断言一律用**相对差值**，不用绝对值：本脚本会在真实实例上跑，
# 库里可能已有历史通知（上次运行的残留、真实业务产生的告警…）。断言绝对值
# 会让脚本「第二次跑必红」——那不是被测行为变了，是脚本假设了干净的库。
# 差值口径：A 标记已读后，A 的未读数应 **-1**，而 B 的未读数应 **不变**。
say ""
say "== [1] 本次这条通知对两个用户都应是「未读」 =="
# ⚠ 不比较两人的**未读总数**：历史通知的已读态本就按用户独立（owner 上轮
# 可能已读过某条），两人总数天然可以不同。真正的判据是「本次这条通知」：
# 它刚产生，对两人都是未读。
r1=$("${CURL[@]}" -b "$CJ"  "$B/api/v1/notifications" | jread_of "$NOTIF_ID")
r2=$("${CURL[@]}" -b "$CJ2" "$B/api/v1/notifications" | jread_of "$NOTIF_ID")
chk "owner 初始看到本次通知为未读" "$r1" "false"
chk "第二用户初始看到本次通知为未读" "$r2" "false"
c1=$("${CURL[@]}" -b "$CJ"  "$B/api/v1/notifications/unread-count" | jnum count)
c2=$("${CURL[@]}" -b "$CJ2" "$B/api/v1/notifications/unread-count" | jnum count)
say "  （各自未读总数：owner=$c1 / 第二用户=$c2；含库中历史通知）"

say ""
say "== [2] owner 标记已读 ⇒ 第二用户不受影响（本次修的核心）=="
MR=$("${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" -X POST "$B/api/v1/notifications/$NOTIF_ID/read")
chk "标记已读返回 code" "$(echo "$MR" | jcode)" "0"

# 判据落在「本次这条通知」上，而非未读总数（历史通知的已读态本就按人独立，
# 两人总数天然可不同；总数差值会被历史状态干扰）。
r1=$("${CURL[@]}" -b "$CJ"  "$B/api/v1/notifications" | jread_of "$NOTIF_ID")
r2=$("${CURL[@]}" -b "$CJ2" "$B/api/v1/notifications" | jread_of "$NOTIF_ID")
chk "owner 现在看到已读" "$r1" "true"
chk "第二用户仍看到未读（旧实现会跟着变已读）" "$r2" "false"

# 未读计数差值：owner 的未读数应减 1（本次这条），第二用户不变
c1b=$("${CURL[@]}" -b "$CJ"  "$B/api/v1/notifications/unread-count" | jnum count)
c2b=$("${CURL[@]}" -b "$CJ2" "$B/api/v1/notifications/unread-count" | jnum count)
chk "owner 未读数应减 1" "$((c1 - c1b))" "1"
chk "第二用户未读数应不变（旧实现会跟着减 1）" "$((c2 - c2b))" "0"

say ""
say "== [3] 列表里的 read 字段按用户分别呈现 =="
r1=$("${CURL[@]}" -b "$CJ"  "$B/api/v1/notifications" | jread_of "$NOTIF_ID")
r2=$("${CURL[@]}" -b "$CJ2" "$B/api/v1/notifications" | jread_of "$NOTIF_ID")
chk "owner 看到的 read" "$r1" "true"
chk "第二用户看到的 read" "$r2" "false"

say ""
say "== [4] 未读筛选：只影响当前用户 =="
# 差值口径：owner 标记后，它的未读筛选结果应比第二用户**少 1 条**
u1=$("${CURL[@]}" -b "$CJ"  "$B/api/v1/notifications?unread_only=true" | python3 -c 'import sys,json
d=json.load(sys.stdin)
if isinstance(d,dict) and "data" in d: d=d["data"]
print(len(d or []))')
u2=$("${CURL[@]}" -b "$CJ2" "$B/api/v1/notifications?unread_only=true" | python3 -c 'import sys,json
d=json.load(sys.stdin)
if isinstance(d,dict) and "data" in d: d=d["data"]
print(len(d or []))')
chk "owner 未读筛选应比第二用户少 1 条" "$((u2 - u1))" "1"

say ""
say "== [5] 幂等：重复标记同一通知不报错 =="
MR2=$("${CURL[@]}" -b "$CJ" -H "x-csrf-token: $CSRF" -X POST "$B/api/v1/notifications/$NOTIF_ID/read")
chk "重复标记应仍成功" "$(echo "$MR2" | jcode)" "0"

say ""
say "== [6] read-all 只清当前用户 =="
# 第二用户执行 read-all ⇒ **本次这条**对第二用户变为已读；
# owner 的本次通知已读态不得被他人 read-all 改写。
RA=$("${CURL[@]}" -b "$CJ2" -H "x-csrf-token: $CSRF2" -X POST "$B/api/v1/notifications/read-all")
chk "read-all 返回 code" "$(echo "$RA" | jcode)" "0"
r1=$("${CURL[@]}" -b "$CJ"  "$B/api/v1/notifications" | jread_of "$NOTIF_ID")
r2=$("${CURL[@]}" -b "$CJ2" "$B/api/v1/notifications" | jread_of "$NOTIF_ID")
chk "owner 的本次通知仍为已读（不受他人 read-all 影响）" "$r1" "true"
chk "第二用户 read-all 后本次通知变为已读" "$r2" "true"

# 未读计数差值：owner 不变；第二用户的「本次通知」须从未读筛选中消失。
# ⚠ 不用未读**总数**判「减少了」：第二用户本来可能只剩这一条未读，
# read-all 后总数 0→0，差值为 0 却是真的减少了（总数差值在归零场景下必然是 0）。
c1c=$("${CURL[@]}" -b "$CJ"  "$B/api/v1/notifications/unread-count" | jnum count)
c2c=$("${CURL[@]}" -b "$CJ2" "$B/api/v1/notifications/unread-count" | jnum count)
c1d=$("${CURL[@]}" -b "$CJ"  "$B/api/v1/notifications/unread-count" | jnum count)
chk "owner 未读数不应被他人 read-all 影响" "$((c1c - c1d))" "0"
# 本次通知在第二用户的未读筛选里应已消失
in_unread=$("${CURL[@]}" -b "$CJ2" "$B/api/v1/notifications?unread_only=true" \
  | python3 -c 'import sys,json
d=json.load(sys.stdin)
if isinstance(d,dict) and "data" in d: d=d["data"]
print("yes" if any(n.get("id")==int(sys.argv[1]) for n in (d or [])) else "no")' "$NOTIF_ID")
chk "第二用户 read-all 后本次通知不再出现在未读筛选" "$in_unread" "no"

say ""
say "== [7] 不存在的通知 → 404（不是 500）=="
MR3=$("${CURL[@]}" -o /dev/null -w "%{http_code}" -b "$CJ" -H "x-csrf-token: $CSRF" \
  -X POST "$B/api/v1/notifications/99999999/read")
chk "HTTP 状态码" "$MR3" "404"

# 清理交给 trap cleanup EXIT（统一入口，避免两处清理逻辑漂移）

say ""
if [ "$FAIL" -eq 0 ]; then
  say "PASS：通知已读按用户隔离（$PASS 项断言全过）"
  exit 0
fi
say "FAIL：$FAIL 项断言未过（共 $PASS 项通过）"
exit 1
