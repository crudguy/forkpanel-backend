#!/usr/bin/env bash
# ForkPanel 安装脚本：二进制 → 目录 → 默认配置 → systemd 单元 → 自动拉起服务
#
# 用法（需 root）：
#   ./deploy/install.sh [二进制路径]        # 缺省 ./target/release/panel
#
# 该脚本只做"安装"，不建账号。首个 owner 由 Web 首启向导创建：服务起身后，
# 收尾输出按 /api/v1/auth/status 给出初始化引导（首次）或登录提示（升级）。
#
# 公网暴露：装完默认尝试探测公网 IP 并执行 `panel expose --public --yes`，
# 让「首启注册页」可以直接从 http://<公网IP>:<端口> 打开（PANEL_PUBLIC=0 可关闭）。
# 初始化码由 serve 写入 root-only 文件（0600），安装收尾在尚未初始化时读取并显示；
# 一次性、30 分钟有效，创建 owner 后立即失效并删文件。
# ⚠ 默认是明文 HTTP（IP 无法申请可信证书）：口令与会话 Cookie 会明文过网。
#    需要加密请装完后执行 sudo panel expose --public --self-signed（自签 IP 证书），
#    或改用域名 + 可信证书。请勿把带初始化码的安装输出存进公开日志/共享终端。
#
# 用法一律用 bash：sudo bash deploy/install.sh（勿用 sh，见下方解释器自检）。
#
# ★ 改动本脚本前请看 `ci/e2e-install.sh`：它在 user namespace 里把 /usr/local、
#   /etc、/var/lib、/var/log、/var/www 换成一次性 tmpfs 后**真跑一遍本脚本**，
#   逐条核对 `docs/install-footprint.md` 声称的路径与权限（`make e2e-install`）。
#   加了新落盘位置或改了权限，记得同步文档与那条 E2E，否则门禁会红。
set -euo pipefail

BIN_SRC="${1:-./target/release/panel}"
PREFIX="${PREFIX:-/usr/local}"
BIN_DST="$PREFIX/bin/panel"
# sudo 的 secure_path 未必包含 $PREFIX/bin（管理员改过 sudoers / 精简镜像常见），
# 否则安装输出里的 `sudo panel` 会报 command not found。再放三个软链到 sudo
# 一定搜得到的目录；E2E 用这个变量指到隔离目录，避免碰宿主 /usr/bin。
SUDO_BIN_DIR="${SUDO_BIN_DIR:-/usr/bin}"

CONF_DIR=/etc/forkpanel
CONF_FILE="$CONF_DIR/config.toml"
DATA_DIR=/var/lib/forkpanel
LOG_DIR=/var/log/forkpanel
SITE_ROOT=/var/www

die() { echo "install: $1" >&2; exit 1; }

# ⚠ 必须由 bash 执行：pick_random_port 依赖 bash 内建 RANDOM。若被
#   用 sh 调用（Debian/Ubuntu 的 /bin/sh = dash）时 shebang 被绕过，
#   set -u 下 dash 会报 "RANDOM: parameter not set" 让安装在选端口时中断；
#   老版本 dash 则把未定义变量当 0，端口静默变成恒 10000（"随机"是假的）。
#   与其装出一个不可信的面板，不如当场说清原因。
[ -n "${BASH_VERSION:-}" ] || die "请用 bash 执行（sudo bash deploy/install.sh），不要用 sh"

# ── 输出着色：只给"要人敲的命令"上色，且只在交互终端 ──────────────────
# 非交互（CI / 管道 / sudo 捕获输出）必须完全无色：ESC 序列会污染日志，
# 还会把按字符串匹配的 E2E 判据（"ssh -L" / "下一步｜"）从中间截断。
# auto（默认）看 stdout/stderr 是否 TTY；PANEL_COLOR=always/never 可显式覆盖，
# always 主要给 E2E 与"想把带色输出存档"的场景用。
PANEL_COLOR="${PANEL_COLOR:-auto}"
case "$PANEL_COLOR" in
  always) use_color=1 ;;
  never)  use_color=0 ;;
  *)      use_color=0
          if [ -t 1 ] || [ -t 2 ]; then use_color=1; fi ;;
esac
if [ "$use_color" -eq 1 ]; then
  C_CMD=$'\033[1;38;5;208m'   # 加粗橙（品牌操作色）：仅命令行
  C_OFF=$'\033[0m'
else
  C_CMD=''; C_OFF=''
fi

# 发行版端口随机分配 ≥10000，避免固定 2083 被扫描
# ⚠ 探测工具必须显式检查：`ss | awk` 里 awk 若不可用（精简镜像、路径被覆盖、
#   alternatives 链断裂），管道**照样 exit 0**（退出码来自 awk，而 awk 根本没跑起来
#   时 bash 报 "awk: command not found" 却仍以 0 结束管道）⇒ 于是"没有任何端口被占"，
#   随手挑一个。装完服务起不来，原因还离现场很远。宁可不随机，也不要随机到错的。
pick_random_port() {
  local p
  if ! command -v ss >/dev/null 2>&1 || ! command -v awk >/dev/null 2>&1; then
    echo "install: 缺少 ss/awk，无法检测端口占用，退回默认端口 2083" >&2
    echo 2083; return 0
  fi
  # 一次性取到所有监听端口，避免循环里反复 fork。
  # ⚠ 判据不能是"used 为空"——一台全新机器可能真的一个监听都没有，那是合法状态。
  #   要判的是**探测本身有没有跑起来**：ss 头部固定有 "State Recv-Q ..." 这行，
  #   连头部都没有才说明 ss 输出异常（无权限、命令坏了）。
  local raw; raw=$(ss -ltn 2>/dev/null)
  local used; used=$(printf '%s\n' "$raw" | awk 'NR>1{print $4}')
  if ! printf '%s\n' "$raw" | grep -q '^State'; then
    echo "install: ss 输出异常（缺少表头），无法检测端口占用，退回默认端口 2083" >&2
    echo 2083; return 0
  fi
  for _ in $(seq 1 30); do
    p=$(( 10000 + (RANDOM * 32768 + RANDOM) % 55536 ))
    if ! printf '%s\n' "$used" | grep -qE "[:.]${p}\$"; then
      echo "$p"; return 0
    fi
  done
  echo "install: 30 次随机都没找到空闲端口，退回默认端口 2083" >&2
  echo 2083; return 0
}

# 等某个端口真的进入 LISTEN（最多 15 秒）。
# ⚠ 这个函数不能省：单元是 **Type=simple**（crates/panel-cli/src/bootstrap.rs），
#   systemd 在进程 fork 之后就判定"启动成功"——端口被占 / 配置有误导致"起来又立刻
#   退出"时，`systemctl start` 常常早就返回 0 了。也就是说，**systemctl 的退出码
#   不足以证明服务活着**。判据必须是"内核里真的有东西在 listen"。
wait_port_up() {
  local port="$1" i
  command -v ss >/dev/null 2>&1 || return 1
  command -v awk >/dev/null 2>&1 || return 1
  for i in $(seq 1 15); do
    if ss -ltn 2>/dev/null | awk 'NR>1{print $4}' | grep -qE "[:.]${port}\$"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

[ "$(id -u)" -eq 0 ] || die "需要 root 权限（面板要管理系统服务/防火墙）"
[ -f "$BIN_SRC" ]   || die "找不到二进制：$BIN_SRC（先 cargo build --release，或显式传入路径）"
command -v systemctl >/dev/null 2>&1 || die "未检测到 systemd（请用 --config 直接运行 serve，或自行接入进程管理器）"

# ── 安装前影响摘要（只告知、不阻塞）─────────────────────────────────────
# 刻意**不**做逐步 y/N 确认：一键安装器要能在 curl | sh、CI、Ansible 等
# 无人值守场景跑完，任何等输入的环节都会把它变成"卡住的自动化"。交互用户
# 需要的其实是"知道它要动我机器哪里"，所以把清单一次摊开，取消靠 Ctrl-C。
cat <<EOF
install: 将以 root 改动本机（现在按 Ctrl-C 可取消）：
  · 命令入口   $BIN_DST、$PREFIX/bin/forkpanel、$PREFIX/bin/fp（另在 $SUDO_BIN_DIR 放 sudo 软链）
  · 配置/单元   $CONF_FILE（已存在则保留）、/etc/systemd/system/panel*.service|timer
  · 日志策略   /etc/systemd/journald.conf.d/forkpanel.conf，并重启 systemd-journald
  · 目录       $CONF_DIR(0750) $DATA_DIR(0700) $LOG_DIR(0750) $SITE_ROOT(0755)
  · 服务       enable 并立即 start/restart panel + 探活 timer（开机自启）
  · 不创建 owner 账号；不改动 $SITE_ROOT 下已有站点内容
EOF

install -m 0755 "$BIN_SRC" "$BIN_DST"
echo "· 二进制 → $BIN_DST"

# panel / forkpanel / fp 三者等价：交互配置已并入 panel 本体，另两个只是薄壳，
# 只转发 argv，不自带任何配置逻辑（避免两处实现漂移）。用 dirname "$0" 定位
# 同目录的 panel，不硬编码 PREFIX——E2E 会在 userns 里覆盖安装前缀。
cat > "$PREFIX/bin/forkpanel" <<'EOF'
#!/bin/sh
# ForkPanel 兼容命令入口：语义与 panel 完全一致，仅转发参数。
exec "$(dirname "$0")/panel" "$@"
EOF
chmod 0755 "$PREFIX/bin/forkpanel"
ln -sf forkpanel "$PREFIX/bin/fp"
echo "· 命令入口 → $PREFIX/bin/panel / forkpanel / fp（三者等价）"

# `sudo panel` 走 sudo 自己的 secure_path，可能不含 /usr/local/bin；这里补三个
# 软链让安装输出里的 sudo 命令真的可用。只认 symlink，不覆盖别人放的同一个名字。
if [ -d "$SUDO_BIN_DIR" ] && [ -w "$SUDO_BIN_DIR" ]; then
  for n in panel forkpanel fp; do
    link="$SUDO_BIN_DIR/$n"
    if [ -L "$link" ]; then
      current=$(readlink "$link" 2>/dev/null || true)
      [ "$current" = "$PREFIX/bin/$n" ] && continue
      echo "· ⚠ $link 已指向 $current，跳过（请改用 sudo $PREFIX/bin/$n）" >&2
      continue
    elif [ -e "$link" ]; then
      echo "· ⚠ $link 已存在且不是软链，跳过（请改用 sudo $PREFIX/bin/$n）" >&2
      continue
    fi
    if ln -s "$PREFIX/bin/$n" "$link" 2>/dev/null; then
      echo "· sudo 入口 → $link → $PREFIX/bin/$n"
    else
      echo "· ⚠ 无法创建 $link：sudo 下请写全路径 sudo $PREFIX/bin/$n" >&2
    fi
  done
else
  # 这里在 for 循环之外，$n 早已不存在；set -u 下引用它会把「软链没建成」
  # 从一句告警升级成整条安装失败（userns / 只读 /usr/bin 必踩）。
  echo "· ⚠ $SUDO_BIN_DIR 不可写：sudo 下请写全路径 sudo $PREFIX/bin/panel（forkpanel/fp 同理）" >&2
fi

# 公网暴露脚本（面板仍绑回环，由它做 nginx 反代 + 防火墙白名单，绝不裸奔到公网）
SHARE_DIR="${PREFIX}/share/forkpanel"
EXPOSE_SRC="$(dirname "$0")/expose-public.sh"
EXPOSE_DST="$SHARE_DIR/expose-public.sh"
if [ -f "$EXPOSE_SRC" ]; then
  install -d -m 0755 "$SHARE_DIR"
  install -m 0755 "$EXPOSE_SRC" "$EXPOSE_DST"
  echo "· 公网暴露脚本 → $EXPOSE_DST"
else
  echo "· ⚠ 未找到 $EXPOSE_SRC，跳过安装 expose 脚本（panel expose 将不可用）" >&2
fi

install -d -m 0750 "$CONF_DIR"
install -d -m 0700 "$DATA_DIR"
install -d -m 0750 "$LOG_DIR"
install -d -m 0755 "$SITE_ROOT"
echo "· 目录已就绪（数据 0700 / 配置·日志 0750）"

# ── 日志去向与保留（systemd 部署：stderr → journald，不落 /var/log 文件）──
# 此前 install-footprint.md 与 Rust 注释声称「stderr 已重定向进日志文件」，实际
# 从未实现：/var/log/forkpanel 一直是空目录。这里如实保留 journald 作为唯一
# 日志去向，并给它加保留上限，避免无人值守机器上 journal 无限膨胀撑爆磁盘。
JOURNALD_DROPIN=/etc/systemd/journald.conf.d/forkpanel.conf
install -d -m 0755 "$(dirname "$JOURNALD_DROPIN")"
cat > "$JOURNALD_DROPIN" <<'EOF'
# 由 ForkPanel 安装器生成。面板日志走 journald（journalctl -u panel），
# 不写 /var/log/forkpanel 下的文件；这里只限制 journal 的磁盘占用与保留期。
[Journal]
SystemMaxUse=200M
MaxRetentionSec=14day
EOF
chmod 0644 "$JOURNALD_DROPIN"
echo "· journald 保留策略 → $JOURNALD_DROPIN（SystemMaxUse=200M / 14 天）"

# 崩溃告警：Restart=on-failure 会先把进程拉起，但没人知道它挂过。
# OnFailure 指向一个 oneshot 单元：默认写一条高优先级 journal；若运维在
# /etc/forkpanel/alert-webhook 配了 URL，则同时 POST 一条 JSON 到外部渠道。
NOTIFY_SCRIPT="$SHARE_DIR/notify-failure.sh"
install -d -m 0755 "$SHARE_DIR"
cat > "$NOTIFY_SCRIPT" <<'EOF'
#!/bin/sh
# ForkPanel 崩溃通知：由 panel-failure-notify.service (OnFailure=) 调用。
# 没配 webhook 时只写 journal；投递失败也绝不影响服务恢复。
set -u
TS=$(date -Is)
TS_EPOCH=$(date +%s)
HOST=$(hostname 2>/dev/null || echo unknown)
MSG="forkpanel panel.service entered failed state on $HOST at $TS"
echo "$MSG" >&2
logger -t forkpanel -p daemon.err "$MSG" 2>/dev/null || true
WH=/etc/forkpanel/alert-webhook
if [ -f "$WH" ] && [ -s "$WH" ]; then
  URL=$(head -1 "$WH" | tr -d '\r\n')
  [ -n "$URL" ] || exit 0
  # 包形状必须与 Rust 侧 `panel_api::alert::payload()` 一致（panel/event/host/ts/
  # unit/detail）：同一个接收方要能处理崩溃与业务失败，两种格式就得是同一套字段。
  # `ts` 用纪元秒（与 Rust 侧同口径），人类可读时间放 detail。
  curl -fsS --max-time 5 -H 'Content-Type: application/json' \
    -d "{\"panel\":\"forkpanel\",\"event\":\"crash\",\"host\":\"$HOST\",\"ts\":$TS_EPOCH,\"unit\":\"panel.service\",\"detail\":\"panel.service 进入 failed 状态（$TS）\"}" \
    "$URL" >/dev/null 2>&1 || echo "forkpanel: alert webhook 投递失败（不影响服务恢复）" >&2
fi
exit 0
EOF
chmod 0755 "$NOTIFY_SCRIPT"
UNIT_DIR=/etc/systemd/system
# /etc 被 tmpfs 覆盖的极简环境（容器 / userns E2E）里这个目录可能不存在；
# 直接 cat > 会「没有那个文件或目录」而中断整个安装（真机同样可能踩）。
install -d -m 0755 "$UNIT_DIR"
cat > "$UNIT_DIR/panel-failure-notify.service" <<EOF
[Unit]
Description=ForkPanel crash notifier (journal + optional webhook)
After=network-online.target

[Service]
Type=oneshot
ExecStart=$NOTIFY_SCRIPT
EOF
chmod 0644 "$UNIT_DIR/panel-failure-notify.service"
echo "· 崩溃告警单元 → panel-failure-notify.service（可选 webhook：/etc/forkpanel/alert-webhook）"
# journald.conf.d 改动需重启 journald 才生效；失败不阻断安装（配置已落盘）。
systemctl restart systemd-journald >/dev/null 2>&1 || true

if [ -f "$CONF_FILE" ]; then
  echo "· 配置已存在，保留 $CONF_FILE（升级不覆盖）"
  PORT=$(grep -oE '^port = [0-9]+' "$CONF_FILE" | grep -oE '[0-9]+' || echo 2083)
else
  PORT=$(pick_random_port)
  install -m 0640 "$(dirname "$0")/config.toml" "$CONF_FILE"
  sed -i -E "s/^port = [0-9]+/port = $PORT/" "$CONF_FILE"
  echo "· 默认配置 → $CONF_FILE（监听端口随机分配为 $PORT）"
fi

"$BIN_DST" --config "$CONF_FILE" systemd-unit --install >/dev/null
systemctl daemon-reload
systemctl enable panel >/dev/null
echo "· systemd 单元已安装并设为开机自启"

# ── 装完直接把服务拉起来 ────────────────────────────────────────────────
# 用户不该还得自己敲 `systemctl start panel`。但这里的诚实性要求有两条，别为省事省掉：
#
# 1) **不能只看 systemctl 的退出码**就宣布"已启动"：单元是 Type=simple（见
#    wait_port_up 的注释），端口冲突等情形下进程会 fork 之后立刻退出，
#    而那时 systemctl 早已返回 0。⇒ 必须真探端口，否则我们输出的"已启动"是句谎话。
#
# 2) **启动失败也不许带崩整条 set -e**：走到这里时二进制 / 目录 / 配置 / 单元都已落盘，
#    把它判成"安装失败"是错的——真实状态是"已安装、这一次没起来"。用户的退出码语义是
#    "安装是否成功"，所以本脚本仍以 0 退出，同时给一条能直接看到真实报错的诊断。
# 重装/升级的关键：服务若已 active（绝大多数「重新安装」都在此状态），`systemctl start`
# 是 no-op——只替换了磁盘上的二进制，正在跑的仍是旧进程，于是「装完还是旧面板」。
# 故先判 is-active：已激活则 restart（真正重新加载新二进制），未激活才 start。
RUN_STATE="up"
START_OK=false
if systemctl is-active --quiet panel; then
  systemctl restart panel 2>/dev/null && START_OK=true
else
  systemctl start panel 2>/dev/null && START_OK=true
fi
if [ "$START_OK" != "true" ]; then
  RUN_STATE="failed"
  echo "· ⚠ 服务已安装（二进制 / 配置 / 单元均已落盘），但本次自动启动失败。" >&2
  echo "  常见原因与排查：" >&2
  echo "      ${C_CMD}ss -ltnp | grep ':$PORT'${C_OFF}   # 看端口 $PORT 是否被其它进程占用（占用即先释放或改端口）" >&2
  echo "      ${C_CMD}sudo journalctl -u panel -n 50 --no-pager${C_OFF}" >&2
  echo "      ${C_CMD}sudo systemctl status panel --no-pager${C_OFF}" >&2
elif wait_port_up "$PORT"; then
  echo "· 服务已自动启动（端口 $PORT 已在监听）"
else
  # start/restart 说自己成功了，端口却没 listen —— 正是 Type=simple 的假阴性，必须照实说
  RUN_STATE="unknown"
  echo "· 服务已安装、启动命令已下发，但端口 $PORT 尚未进入监听。" >&2
  echo "  （Type=simple 单元 fork 即算成功，起来又立刻退出的情况未必反映到退出码里。）" >&2
  echo "  请按下面第 1 步确认实际状态：" >&2
  echo "      ${C_CMD}sudo systemctl status panel --no-pager${C_OFF}" >&2
  echo "      ${C_CMD}sudo journalctl -u panel -n 50 --no-pager${C_OFF}" >&2
fi

# 外部探活：Restart=on-failure 只覆盖「进程死了」，不覆盖「活着但不服务」
# （事件循环卡死、监听 socket 丢失但主线程没退）。每分钟探一次 /api/v1/version，
# 连续两次失败才重启——给瞬时抖动留机会，避免误把好服务重启掉。
# 不需要可删掉这两行 + 执行 panel healthcheck --uninstall。
# ⚠ 与上面"启动失败不带崩 set -e"同一条诚实性原则：走到这里时二进制 / 目录 /
#   配置 / 主单元 / 服务都已落盘，探活只是额外的"活着但不服务"看护，属于可选件。
#   若因权限、精简镜像或受限容器写不出脚本就让整条安装以 1 退出，用户看到的是
#   "安装失败"而面板其实已装好，连收尾的初始化引导都打印不出来。故失败照实告警，
#   但退出码仍只表示"安装是否成功"。
HC_OK=false
if "$BIN_DST" --config "$CONF_FILE" healthcheck --install >/dev/null; then
  HC_OK=true
fi
systemctl daemon-reload
TIMER_OK=false
systemctl enable --now panel-healthcheck.timer >/dev/null 2>&1 && TIMER_OK=true
if [ "$HC_OK" = "true" ] && [ "$TIMER_OK" = "true" ]; then
  echo "· 外部探活已安装（每分钟一次，连续两次失败才重启）"
else
  echo "· ⚠ 外部探活未完整启用（面板本身不受影响）：检查 $DATA_DIR 写权限后重跑安装" >&2
fi

case "$RUN_STATE" in
  up)      echo "· 服务已启动并在端口 $PORT 监听" ;;
  unknown) echo "· ⚠ 启动命令已下发，但端口 $PORT 尚未监听：${C_CMD}sudo systemctl status panel --no-pager${C_OFF}" >&2 ;;
  *)       echo "· ⚠ 已安装但本次未启动：${C_CMD}sudo journalctl -u panel -n 50 --no-pager${C_OFF}" >&2 ;;
esac

# ── 收尾：把"下一步做什么"按真实运行态说清 ────────────────────────────
# 官方安装刻意不自动建 owner（无口令 setup 窗口会让同机进程抢注 root 面板）。
# 但"不建账号"不等于"把用户丢在半路"：Web 首访本来就会自动进初始化向导，
# 这里再按 /api/v1/auth/status 把入口、隧道、令牌获取方式直接摊在安装输出里。
# 判据取运行时真实状态，不猜"是不是首次"（升级 / 重装 / 服务没起结论都不同）。
# 首次（needed）会从 0600 文件读出一次性码并打印；已初始化时绝不打印。
# Web 侧没有任何取码通道，首启页只接受手工输入，故码必须在这里给出。
BOOTSTRAP_STATE="unknown"
if [ "$RUN_STATE" = "up" ] && command -v curl >/dev/null 2>&1; then
  # --noproxy '*'：本机设了 http_proxy 时 curl 会把回环请求也发去代理 ⇒ 假阴性
  STATUS_JSON="$(curl -fsS --noproxy '*' --max-time 2 \
    "http://127.0.0.1:$PORT/api/v1/auth/status" 2>/dev/null || true)"
  if grep -q '"needs_bootstrap"[[:space:]]*:[[:space:]]*true' <<< "$STATUS_JSON"; then
    BOOTSTRAP_STATE="needed"
  elif grep -q '"needs_bootstrap"[[:space:]]*:[[:space:]]*false' <<< "$STATUS_JSON"; then
    BOOTSTRAP_STATE="done"
  fi
fi
# ── 公网暴露（默认开启：装完即可打开首启注册页）─────────────────────────
# 为什么默认开：本项目的目标场景是"一台带公网 IP 的机器，装完就能在浏览器里
# 初始化"，而不是先教用户建 SSH 隧道。
# 只在「首次安装且尚无 owner」时执行：升级/重装不应悄悄改变既有网络暴露面。
# 暴露本身不带登录态：注册必须出示 serve 生成的一次性初始化码
# （root-only 文件 / 安装输出），30 分钟、用后即焚。
# 关掉：PANEL_PUBLIC=0（仍可事后 sudo panel expose --public）。
# 探测不到公网 IP（离线 / 回显服务不可达）不算安装失败：保持只监听回环，
# 收尾会退回到「ssh -L」引导。
PUBLIC_URL=""
if [ "${PANEL_PUBLIC:-1}" != "0" ] && [ "$BOOTSTRAP_STATE" = "needed" ] && [ "$RUN_STATE" = "up" ]; then
  if EXPOSE_OUT=$("$BIN_DST" --config "$CONF_FILE" expose --public --yes 2>&1); then
    wait_port_up "$PORT" >/dev/null 2>&1 || true
    PUBLIC_IP=""
    if [ -r "$DATA_DIR/public-ip.state" ]; then
      PUBLIC_IP="$(<"$DATA_DIR/public-ip.state")"
      PUBLIC_IP="${PUBLIC_IP//$'\r'/}"; PUBLIC_IP="${PUBLIC_IP//$'\n'/}"
    fi
    if [ -n "$PUBLIC_IP" ]; then
      PUBLIC_URL="http://$PUBLIC_IP:$PORT"
      echo "· 公网访问已开启：$PUBLIC_URL（明文 HTTP；加密见收尾提示）"
    else
      echo "· 公网访问配置已写入，但未读到公网 IP；请用面板内【公网访问】页确认地址" >&2
    fi
  else
    echo "· ⚠ 未能自动开启公网访问（面板保持仅本机可用，不影响安装）" >&2
    printf '%s\n' "$EXPOSE_OUT" | tail -n 8 | sed 's/^/    /' >&2
  fi
fi

case "$BOOTSTRAP_STATE:$RUN_STATE" in
  needed:up)
    BOOTSTRAP_TOKEN=""
    # serve 刚被 expose 重启过，令牌文件可能还没落盘：最多等 10 秒。
    for _ in $(seq 1 20); do
      [ -r "$DATA_DIR/bootstrap.token" ] && break
      sleep 0.5
    done
    if [ -r "$DATA_DIR/bootstrap.token" ]; then
      BOOTSTRAP_TOKEN="$(<"$DATA_DIR/bootstrap.token")"
      BOOTSTRAP_TOKEN="${BOOTSTRAP_TOKEN//$'\r'/}"; BOOTSTRAP_TOKEN="${BOOTSTRAP_TOKEN//$'\n'/}"
    fi
    if [ -n "$BOOTSTRAP_TOKEN" ]; then
      INIT_TOKEN_GUIDE="    一次性初始化码（仅本次显示，30 分钟有效，创建 owner 后立即失效）：
    ${C_CMD}${BOOTSTRAP_TOKEN}${C_OFF}
    后续查看：${C_CMD}sudo cat $DATA_DIR/bootstrap.token${C_OFF}（root-only 文件）
    启动日志：${C_CMD}sudo journalctl -u panel -n 50 --no-pager${C_OFF}
    过期/丢失且仍未初始化：${C_CMD}sudo systemctl restart panel${C_OFF}（重新生成，旧码作废）
    ⚠ 请勿把安装输出存进公开 CI 日志/共享终端"
    else
      INIT_TOKEN_GUIDE="    初始化码未能从 $DATA_DIR/bootstrap.token 读取：
    请在服务器执行 ${C_CMD}sudo journalctl -u panel -n 50 --no-pager${C_OFF}
    仍未初始化时可 ${C_CMD}sudo systemctl restart panel${C_OFF} 重新生成（旧码作废）"
    fi
    if [ -n "$PUBLIC_URL" ]; then
      INIT_OPEN_GUIDE="    ① 浏览器打开 ${C_CMD}$PUBLIC_URL${C_OFF} → 自动进入「初始化面板」
        （若打不开：云安全组需放行 $PORT/tcp；也可用 ssh -L $PORT:127.0.0.1:$PORT <user>@<server> 从本机访问）"
    else
      INIT_OPEN_GUIDE="    ① 本机浏览器打开  http://127.0.0.1:$PORT  → 自动进入「初始化面板」
       远程先建隧道  ${C_CMD}ssh -L $PORT:127.0.0.1:$PORT <user>@<server>${C_OFF}"
    fi
    INIT_GUIDE="  下一步｜首次初始化（必须完成才能登录）
$INIT_OPEN_GUIDE
    ② 输入下面的一次性初始化码，并设置 owner 用户名和密码
$INIT_TOKEN_GUIDE
    Web 首启向导是推荐路径；若要无人值守 CLI 初始化，须先停掉正在运行的服务：
      ${C_CMD}sudo systemctl stop panel && sudo $BIN_DST --config $CONF_FILE init --owner <用户名> --owner-pass '<强口令>' && sudo systemctl start panel${C_OFF}
    （init 与 serve 共用 panel.lock，不能同时跑；不要手动删锁文件）" ;;
  done:up)
    if [ -n "$PUBLIC_URL" ]; then
      INIT_GUIDE="  下一步｜已初始化：用现有 owner 账号登录 $PUBLIC_URL"
    else
      INIT_GUIDE="  下一步｜已初始化：打开 http://127.0.0.1:$PORT 用现有 owner 账号登录"
    fi ;;
  *)
    INIT_GUIDE="  下一步｜⚠ 未能确认服务在监听：先按上面的诊断确认服务，再完成初始化
    ① 本机浏览器打开  http://127.0.0.1:$PORT  → 无 owner 时自动进入「初始化面板」
       远程先建隧道  ${C_CMD}ssh -L $PORT:127.0.0.1:$PORT <user>@<server>${C_OFF}
    ② 初始化码：在服务器本地读取 ${C_CMD}sudo cat $DATA_DIR/bootstrap.token${C_OFF} 或执行 ${C_CMD}sudo journalctl -u panel -n 50 --no-pager${C_OFF}
       过期/丢失且仍未初始化：${C_CMD}sudo systemctl restart panel${C_OFF}（重新生成，旧码作废）" ;;
esac

if [ -n "$PUBLIC_URL" ]; then
  ACCESS_TITLE="ForkPanel 已安装（端口 $PORT，公网 $PUBLIC_URL）"
  ACCESS_ADDR="  面板地址   $PUBLIC_URL   # 明文 HTTP"
  ACCESS_RISK="⚠ 明文 HTTP：owner 口令与会话 Cookie 会明文过网。创建 owner 后建议尽快加密：
   sudo panel expose --public --self-signed   # 自签 IP 证书（浏览器会告警，但链路已加密）"
else
  ACCESS_TITLE="ForkPanel 已安装（端口 $PORT，当前仅本机可访问）"
  ACCESS_ADDR="  面板地址   http://127.0.0.1:$PORT"
  ACCESS_RISK="当前仅监听回环（安全默认）。需要公网：sudo panel expose --public
   有域名时优先用可信证书：sudo panel expose -d <域名> -a <出口IP>/32 --acme --email <邮箱>"
fi

cat <<EOF

$ACCESS_TITLE
$ACCESS_ADDR
$INIT_GUIDE
  配置面板   ${C_CMD}sudo panel${C_OFF}            # TTY 下直接进交互菜单；看状态用 panel config status
  改端口/地址 ${C_CMD}sudo panel config set port <N> --yes${C_OFF}   # 改监听地址用 set bind，非回环需 --yes；改前自动快照、失败回滚
  公网访问   ${C_CMD}sudo panel expose --public${C_OFF}              # 公网 IP + 端口（加 --self-signed 走 HTTPS）
  撤销公网   ${C_CMD}sudo panel expose --public --uninstall${C_OFF}  # 面板恢复只监听 127.0.0.1
  忘记口令   ${C_CMD}sudo panel passwd <user>${C_OFF}
  卸载       ${C_CMD}sudo panel uninstall${C_OFF}   # 保留数据与配置

$ACCESS_RISK
临时远程：${C_CMD}ssh -L $PORT:127.0.0.1:$PORT <user>@<server>${C_OFF}
EOF
