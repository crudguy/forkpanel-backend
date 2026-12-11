#!/usr/bin/env bash
# `panel expose --public`（公网 IP + 端口）的零 root E2E：在 user namespace 里
# 用一次性 tmpfs 覆盖 /etc、/var/lib、/run/systemd/system，验证配置改写与撤销。
#
# 覆盖的行为：
#   · 改 bind=0.0.0.0 / localhost_only=false 并保留其它配置段；
#   · --self-signed 生成 IP SAN 自签证书，key=0600，并把 [server.tls] 写进配置；
#   · --port 同时改公网与监听端口；
#   · --uninstall 恢复 127.0.0.1 / localhost_only=true 并删 TLS 段；
#   · 非交互且没有 --yes 必须拒绝且不动配置；
#   · 与域名反代参数混用必须拒绝。
#
# 边界（诚实说明）：本环境没有 systemd，`apply_network_change` 走 Deferred 分支
# （不重启、不验证可达）——重启/可达性由 `wiring_guard_tests` 与真机清单覆盖。
#
# 用法：ci/e2e-expose-public-ip.sh [panel 二进制]
# 环境不具备（无 unshare / userns）⇒ [skip] 并退出 2，不冒充通过。
set -uo pipefail

BIN_SRC="${1:-${PANEL_E2E_BIN:-./target/release/panel}}"
PASS=0; FAIL=0
say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS+1)); say "  ✓ $1"; }
bad() { FAIL=$((FAIL+1)); say "  ✗ $1"; }
chk() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1  实际=[$2] 期望=[$3]"; fi; }
chk_has() { case "$2" in *"$3"*) ok "$1";; *) bad "$1  输出缺少 [$3]；实际=[$2]";; esac; }
chk_not() { case "$2" in *"$3"*) bad "$1  不该出现 [$3]；实际=[$2]";; *) ok "$1";; esac; }

[ -f "$BIN_SRC" ] || { say "[skip] 找不到二进制：$BIN_SRC"; exit 2; }
BIN_SRC="$(cd "$(dirname "$BIN_SRC")" && pwd)/$(basename "$BIN_SRC")"
command -v unshare >/dev/null 2>&1 || { say "[skip] 缺少 unshare"; exit 2; }
unshare -rmn --propagation private true >/dev/null 2>&1 || { say "[skip] user namespace 不可用"; exit 2; }

unshare -rmn --propagation private bash -s -- "$BIN_SRC" <<'INNER'
set -uo pipefail
BIN="$1"
PASS=0; FAIL=0
say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS+1)); say "  ✓ $1"; }
bad() { FAIL=$((FAIL+1)); say "  ✗ $1"; }
chk() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1  实际=[$2] 期望=[$3]"; fi; }
chk_has() { case "$2" in *"$3"*) ok "$1";; *) bad "$1  输出缺少 [$3]；实际=[$2]";; esac; }
chk_not() { case "$2" in *"$3"*) bad "$1  不该出现 [$3]；实际=[$2]";; *) ok "$1";; esac; }

PORT=17655
PORT2=17666
CFG=/etc/forkpanel/config.toml
DATA=/var/lib/forkpanel

# /run/systemd/system 也要盖住：否则 `systemctl restart panel` 可能连到宿主
# systemd 把真实面板服务重启掉（E2E 绝不能碰宿主的运行态）。
for d in /etc /var/lib /var/log /usr/local /run/systemd/system; do
  mkdir -p "$d" || { say "  ✗ 无法准备 $d"; exit 1; }
  mount -t tmpfs none "$d" || { say "  ✗ 无法挂载 tmpfs 到 $d"; exit 1; }
done
mkdir -p /etc/forkpanel "$DATA"

cat > "$CFG" <<EOF
[server]
bind = "127.0.0.1"
port = $PORT
localhost_only = true

[paths]
config = "/etc/forkpanel"
data = "$DATA"
log = "/var/log/forkpanel"
site_root = "/var/www"

[db]
synchronous = "NORMAL"
EOF
cp "$CFG" /tmp/config.initial
printf '203.0.113.7\n' > "$DATA/public-ip.state"

# openssl 需要配置文件；/etc 已被 tmpfs 盖空
mkdir -p /etc/ssl
printf '[req]\ndistinguished_name = dn\n[dn]\n' > /etc/ssl/openssl.cnf
export OPENSSL_CONF=/etc/ssl/openssl.cnf

run() { "$BIN" --config "$CFG" expose "$@" 2>&1; }

say "== 1. 非交互且没有 --yes：必须拒绝且不动配置 =="
out=$(run --public); rc=$?
chk "缺 --yes 被拒" "$rc" "1"
chk_has "说明为什么需要 --yes" "$out" "--yes"
chk "配置未被改动" "$(cat "$CFG")" "$(cat /tmp/config.initial)"

say "== 2. 与域名反代参数混用：必须拒绝 =="
out=$(run --public --yes -d panel.example.com -a 203.0.113.0/24); rc=$?
chk "混用 -d/-a 被拒" "$rc" "1"
chk_has "说明互斥原因" "$out" "不能与"

say "== 3. 正常路径：改绑 0.0.0.0 + 明文 HTTP =="
out=$(run --public --yes --no-firewall); rc=$?
chk "退出码 0" "$rc" "0"
if [ "$rc" -ne 0 ]; then say "--------- 输出 ---------"; say "$out"; say "------------------------"; fi
chk_has "配置 bind 改为 0.0.0.0" "$(cat "$CFG")" 'bind = "0.0.0.0"'
chk_has "配置 localhost_only=false" "$(cat "$CFG")" 'localhost_only = false'
chk_not "明文模式不得写 [server.tls]" "$(cat "$CFG")" "[server.tls]"
chk_has "输出给出公网地址" "$out" "http://203.0.113.7:$PORT"
chk_has "输出提示明文风险" "$out" "明文 HTTP"
chk_has "无 systemd 时如实说明下次启动生效" "$out" "下次启动生效"

say "== 4. --self-signed：生成 IP SAN 自签证书并接线 =="
out=$(run --public --yes --self-signed --no-firewall); rc=$?
chk "退出码 0" "$rc" "0"
CERT="$DATA/ssl/public/fullchain.pem"
KEY="$DATA/ssl/public/privkey.pem"
[ -f "$CERT" ] && ok "证书已生成" || bad "证书未生成"
[ -f "$KEY" ] && ok "私钥已生成" || bad "私钥未生成"
chk "私钥权限 600" "$(stat -c '%a' "$KEY" 2>/dev/null)" "600"
chk_has "配置写入 [server.tls]" "$(cat "$CFG")" "[server.tls]"
chk_has "证书路径写进配置" "$(cat "$CFG")" 'cert = '
chk_has "输出改成 https" "$out" "https://203.0.113.7:$PORT"
subj=$(openssl x509 -in "$CERT" -noout -text 2>/dev/null | grep -A1 "Subject Alternative Name" | tail -1)
chk_has "证书 SAN 是 IP" "$subj" "IP Address:203.0.113.7"
# 复用：同 IP 重跑不应换证书
s1=$(openssl x509 -in "$CERT" -noout -serial 2>/dev/null)
out=$(run --public --yes --self-signed --no-firewall); rc=$?
chk "同 IP 重跑退出码 0" "$rc" "0"
chk "同 IP 重跑复用证书（序列号不变）" "$(openssl x509 -in "$CERT" -noout -serial 2>/dev/null)" "$s1"
chk_has "如实说明复用了证书" "$out" "复用已有自签证书"

say "== 5. --port：同时改公网与监听端口 =="
out=$(run --public --yes --port "$PORT2" --no-firewall); rc=$?
chk "退出码 0" "$rc" "0"
chk_has "配置端口已改" "$(cat "$CFG")" "port = $PORT2"
chk_has "输出用新端口" "$out" "203.0.113.7:$PORT2"

say "== 6. --uninstall：恢复回环并删 TLS 段 =="
out=$(run --public --uninstall); rc=$?
chk "退出码 0" "$rc" "0"
chk_has "bind 恢复 127.0.0.1" "$(cat "$CFG")" 'bind = "127.0.0.1"'
chk_has "localhost_only 恢复 true" "$(cat "$CFG")" 'localhost_only = true'
chk_not "TLS 段已删除" "$(cat "$CFG")" "[server.tls]"
chk_has "输出说明已恢复回环" "$out" "127.0.0.1"

say ""
say "──────── E2E 结果：PASS=$PASS  FAIL=$FAIL ────────"
[ "$FAIL" -eq 0 ] || exit 1
exit 0
INNER
rc=$?
if [ "$rc" -eq 0 ]; then
  say "PASS：公网 IP 暴露的绑定/证书/端口/撤销与拒绝分支均已钉住"
fi
exit "$rc"
