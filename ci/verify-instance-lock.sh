#!/usr/bin/env bash
# 单实例锁 + 升级前快照的真机验收（生产就绪度 §3.6 / G9）。
#
# 源码守卫只能证明「接线还在」，这里真起两个进程验证：
#   ① 第二个 serve 被硬拒且诊断带持有者 pid；
#   ② 运行中 panel migrate 也被拒，日志无 table already exists / database is locked；
#   ③ 用真实 001..vN 迁移脚本重建「升级前」库后启动，必须生成可 integrity_check
#      的升级前快照，且快照内 schema 版本仍是升级前版本；
#   ④ 主实例退出后锁自动释放，migrate 可正常执行。
#
# ⚠ 旧版夹具「删掉 schema_migrations 的高版本行」是**假旧库**：表结构仍是最新，
#   二进制重放 030 的 CREATE TABLE 会撞已存在对象而恒红（脚本缺陷，非产品 bug）。
#   现在改为逐条执行仓库内 001..TARGET 的真实迁移 SQL，只携带 owner 行，
#   让 serve 真正走 vTARGET → vLATEST 的前向升级路径。
#
# 用法：bash ci/verify-instance-lock.sh [panel 二进制路径]
#   默认 ./target/debug/panel；PANEL_LOCK_PORT 默认 20844
#   PANEL_LOCK_SCHEMA_VERSION 可覆盖升级前目标版本（默认 28）
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-$ROOT/target/debug/panel}"
PORT="${PANEL_LOCK_PORT:-20844}"
BASE="http://127.0.0.1:${PORT}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/forkpanel-lock-XXXXXX")"
CFG="$TMP/cfg/config.toml"
DB="$TMP/data/panel.db"
TARGET="${PANEL_LOCK_SCHEMA_VERSION:-28}"
PASS=0; FAIL=0
say()  { printf '%s\n' "$*"; }
ok()   { PASS=$((PASS+1)); say "  ✓ $1"; }
bad()  { FAIL=$((FAIL+1)); say "  ✗ $1"; }
die()  { say "!! $*"; exit 1; }

kill_instance() {
  local p
  for p in $(pgrep -f -- "$CFG" 2>/dev/null); do kill "$p" 2>/dev/null || true; done
  sleep 0.4
  for p in $(pgrep -f -- "$CFG" 2>/dev/null); do kill -9 "$p" 2>/dev/null || true; done
}
cleanup() { kill_instance; rm -rf "$TMP" 2>/dev/null || true; }
trap cleanup EXIT

[ -x "$BIN" ] || die "找不到可执行文件：$BIN（先 cargo build --bin panel）"
command -v curl >/dev/null 2>&1 || die "缺少 curl"
command -v python3 >/dev/null 2>&1 || die "缺少 python3（用于构造真实旧 schema 与校验快照）"
case "$TARGET" in ''|*[!0-9]*) die "PANEL_LOCK_SCHEMA_VERSION 必须是正整数，实得 [$TARGET]";; esac

# LATEST 从源定义抽取，不在脚本里另抄一份——否则新增迁移后快照名判据会悄悄过时。
MIGRATE_RS="$ROOT/crates/panel-db/src/migrate.rs"
[ -f "$MIGRATE_RS" ] || die "找不到迁移源定义：$MIGRATE_RS"
LATEST="$(grep -m1 -oE 'pub const LATEST: u32 = [0-9]+' "$MIGRATE_RS" | grep -oE '[0-9]+$' || true)"
case "$LATEST" in ''|*[!0-9]*) die "无法从 $MIGRATE_RS 解析 LATEST";; esac
[ "$TARGET" -lt "$LATEST" ] || die "升级前版本 $TARGET 必须小于当前 LATEST=$LATEST"

if curl -s -o /dev/null -m 1 "$BASE/api/v1/version" 2>/dev/null; then
  die "端口 $PORT 已有服务在应答——换 PANEL_LOCK_PORT"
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

"$BIN" init --config "$CFG" --owner lockcheck --owner-pass 'LockOk2026x' >/dev/null 2>&1 \
  || die "init 失败（配置见 $CFG）"

# ── fixture: 用真实迁移脚本构造 vTARGET 库（不是删版本行的假旧库）──
python3 - "$DB" "$ROOT/migrations" "$MIGRATE_RS" "$TARGET" "$LATEST" <<'PY' || die "构造真实旧 schema 失败"
import os
import re
import sqlite3
import sys

db_path, migrations_dir, migrate_rs, target_s, latest_s = sys.argv[1:]
target, latest = int(target_s), int(latest_s)
if not (0 < target < latest):
    raise SystemExit(f"非法升级区间 {target} -> {latest}")

# 从生产迁移表里提取版本→文件名；活性自检防止正则塌成空集后「啥也没建」却报成功。
entry_re = re.compile(r'\((\d+),\s*include_str!\("[^"]*/([^"/]+)"\)\)')
with open(migrate_rs, encoding="utf-8") as f:
    code = f.read()
entries = [(int(m.group(1)), m.group(2)) for m in entry_re.finditer(code)
           if int(m.group(1)) <= target]
if not entries or max(v for v, _ in entries) != target:
    raise SystemExit(f"迁移提取失败：最大版本应恰好是 {target}，实得 {entries}")
if len({v for v, _ in entries}) != len(entries):
    raise SystemExit("迁移版本重复，夹具拒绝继续")

def fnv1a(sql: str) -> str:
    h = 0xCBF29CE484222325
    for b in sql.encode("utf-8"):
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"

def quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'

# init 结束后先把 WAL 落盘，再从这份最新库里取 owner 行。
probe = sqlite3.connect(db_path)
probe.execute("PRAGMA wal_checkpoint(TRUNCATE)")
owner_rows = probe.execute(
    "SELECT id, username, pwd_hash, role, allowed_roots, mfa_secret_enc, disabled, "
    "created_at, last_login_at FROM users"
).fetchall()
probe.close()
if not owner_rows:
    raise SystemExit("初始化库里没有 owner 行，夹具拒绝继续")

old_path = db_path + ".oldschema"
if os.path.exists(old_path):
    os.remove(old_path)
conn = sqlite3.connect(old_path)
conn.execute("CREATE TABLE schema_migrations("
             "version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL, checksum TEXT NOT NULL)")
for version, filename in entries:
    path = os.path.join(migrations_dir, filename)
    if not os.path.isfile(path):
        raise SystemExit(f"缺少迁移文件 {path}")
    with open(path, encoding="utf-8") as f:
        sql = f.read()
    # 001 自带 PRAGMA foreign_keys=ON；每条迁移后都关掉，避免夹具按表顺序插数据时误撞外键。
    conn.execute("PRAGMA foreign_keys=OFF")
    conn.executescript(sql)
    conn.execute("PRAGMA foreign_keys=OFF")
    conn.execute("INSERT INTO schema_migrations VALUES(?,?,?)",
                 (version, 0, fnv1a(sql)))
conn.commit()

# 只带 owner 行：其余数据由各自版本的迁移负责生成，避免把未来版本的
# 默认配置塞进旧库（那也是另一种「假旧库」）。
conn.executemany(
    "INSERT INTO users(id, username, pwd_hash, role, allowed_roots, mfa_secret_enc, "
    "disabled, created_at, last_login_at) VALUES(?,?,?,?,?,?,?,?,?)",
    owner_rows,
)
conn.commit()
schema_max = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
if schema_max != target or users != len(owner_rows):
    raise SystemExit(f"夹具自检失败：schema={schema_max} users={users}")
conn.close()

# 原子替换：旧库文件 + 其残留 WAL/SHM 一起换掉，避免 serve 读到上一份库的状态。
os.replace(old_path, db_path)
for suffix in ("-wal", "-shm"):
    side = db_path + suffix
    if os.path.exists(side):
        os.remove(side)
PY

say "=== 单实例锁 / 升级快照真机验收（$BASE）==="
BIN="$BIN" CFG="$CFG" TMP="$TMP" setsid bash -c '"$BIN" serve --config "$CFG" > "$TMP/a.log" 2>&1' \
  < /dev/null > /dev/null 2>&1 &
disown 2>/dev/null || true
for _ in $(seq 1 25); do
  code="$(curl -s -o /dev/null -w '%{http_code}' -m 2 "$BASE/api/v1/version" 2>/dev/null || echo 000)"
  [ "$code" = "200" ] && break
  sleep 1
done
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 2 "$BASE/api/v1/version" 2>/dev/null || echo 000)" = "200" ] \
  || { tail -30 "$TMP/a.log" >&2 2>/dev/null || true; die "主实例未就绪（端口 $PORT）"; }
ok "主实例启动并应答 /api/v1/version"

# ① 第二个 serve 必须被硬拒
out="$("$BIN" serve --config "$CFG" 2>&1)"; rc=$?
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -q '已有 panel 实例'; then
  ok "第二个 serve 被硬拒，诊断含持有者 pid"
else
  bad "第二个 serve 未被正确拒绝（rc=$rc, out=$out）"
fi

# ② 运行中的 migrate 也必须被拒
out="$("$BIN" migrate --config "$CFG" 2>&1)"; rc=$?
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -q '已有 panel 实例'; then
  ok "运行中的 panel migrate 被硬拒（不会并发跑 DDL）"
else
  bad "并发 migrate 未被拒绝（rc=$rc, out=$out）"
fi

if grep -qE 'table already exists|database is locked' "$TMP/a.log" 2>/dev/null; then
  bad "主实例日志出现并发 DDL 冲突"
else
  ok "日志无 table already exists / database is locked"
fi

# ③ 升级前快照：名字、完整性、版本、owner 数据四项都验，缺一不可。
snap="$(find "$TMP/data/backups" -name "pre-migrate-v${TARGET}-to-v${LATEST}-*.db" -type f 2>/dev/null | head -1)"
if [ -n "$snap" ] && [ -s "$snap" ]; then
  ok "生成升级前快照：$(basename "$snap")"
  chk="$(python3 - "$snap" "$TARGET" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
try:
    print(c.execute('PRAGMA integrity_check').fetchone()[0])
    print(c.execute('SELECT MAX(version) FROM schema_migrations').fetchone()[0])
    print(c.execute("SELECT COUNT(*) FROM users WHERE username='lockcheck'").fetchone()[0])
finally:
    c.close()
PY
)"
  got_integrity="$(printf '%s\n' "$chk" | sed -n '1p')"
  got_version="$(printf '%s\n' "$chk" | sed -n '2p')"
  got_owner="$(printf '%s\n' "$chk" | sed -n '3p')"
  if [ "$got_integrity" = "ok" ] && [ "$got_version" = "$TARGET" ] && [ "$got_owner" -ge 1 ]; then
    ok "快照 integrity_check=ok、schema 仍是 v$TARGET 且含升级前 owner 数据"
  else
    bad "快照内容异常：$chk"
  fi
else
  bad "未生成 pre-migrate-v${TARGET}-to-v${LATEST}-* 升级前快照（回滚锚点缺失）"
fi

main_ver="$(python3 - "$DB" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
try:
    print(c.execute('SELECT MAX(version) FROM schema_migrations').fetchone()[0])
finally:
    c.close()
PY
)"
if [ "$main_ver" = "$LATEST" ]; then
  ok "主库已由 v$TARGET 前向升级到 v$LATEST"
else
  bad "主库版本异常：期望 $LATEST，实得 $main_ver"
fi

# ④ 锁释放后可正常 migrate
kill_instance
out="$("$BIN" migrate --config "$CFG" 2>&1)"; rc=$?
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q "schema 版本 $LATEST"; then
  ok "主实例退出后锁自动释放，migrate 正常执行且版本为 $LATEST"
else
  bad "锁释放后 migrate 仍失败或版本不对（rc=$rc, out=$out）"
fi

say ""
say "──────── 结果：PASS=$PASS FAIL=$FAIL ────────"
[ "$FAIL" -eq 0 ] || exit 1
say "PASS：单实例锁与升级前快照真机生效"
exit 0
