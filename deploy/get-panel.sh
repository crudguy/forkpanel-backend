#!/usr/bin/env bash
# ForkPanel 一键安装（分发版）：下载签名 tarball → 验签 → 解包 → 安装
# （终端内显示下载进度条；支持断点续传，中断后重跑即可从断点继续）
#
# 用法（推荐先下载到本地、确认完整，再本地执行；避免 `curl | sh` 中途断流导致脚本半执行）：
#   0) 先把本脚本下载到本地，再执行（wget 重试+续传，curl 备选）：
#        TAG=v0.1.0
#        wget -O get-panel.sh https://raw.githubusercontent.com/crudguy/forkpanel-backend/$TAG/deploy/get-panel.sh
#        sudo bash get-panel.sh
#   1) 官方一键脚本域名（规划中，尚未部署，请勿使用）：
#        curl -fsSL https://get.forkpanel.dev | sh
#   2) 已 clone 仓库 / 已有本脚本：
#        sudo bash deploy/get-panel.sh
#   3) 中国大陆网络（GitHub Release 资产 CDN 直连不稳）：
#        https_proxy=http://<代理>:port sudo -E bash deploy/get-panel.sh
#
# 下载源（按序回退，见下方"多源回退"）：
#   - PANEL_RELEASE_BASE：钉死单源（自建源 / 指定镜像），设置后不再回退到其它源。
#   - PANEL_MIRRORS：逗号分隔的备用源（通常是国内可达镜像），逐个尝试，死源快速跳过。
#   - 兜底：官方 GitHub Releases（latest 自动 302 到最新非预发布）。
#   镜像源同样走验签，不会被"投毒"放行（见下方"安全设计"）。
#
# 覆盖项：
#   PANEL_VERSION=...      指定版本（默认 latest）
#   PANEL_RELEASE_BASE=... 钉死单一下载源（国内镜像 / 自建源），不再回退
#   PANEL_MIRRORS=...      逗号分隔的备用源基址，按顺序回退
#   PANEL_PUBKEY_FILE=...  用外部公钥文件覆盖内嵌公钥（密钥轮换 / E2E 自签测试）
#   PANEL_CACHE_DIR=...           断点续传的半成品缓存目录（默认 $HOME/.cache/forkpanel-install）；E2E 用它隔离
#                               缓存清理为事件驱动：下载完成 / 验签失败 / 全部源失败才清，不按时间保留。
#   --no-install           仅下载验签不解装
#
# 安全设计：
#   - 仅支持 Linux（面板 OS 抽象层当前只有 Linux 实现；其他系统适配中）
#   - 按 uname -m 选 amd64 / arm64
#   - 用「内嵌（或外部）ed25519 公钥 + openssl」验证 tarball 签名；签不过立即中止，绝不运行未验文件。
#     不论 tarball 来自 GitHub 还是任何镜像，都必须通过同一把公钥验签，镜像被污染也不会被放行。
#   - 解包后执行 tarball 内的 install.sh（建目录 / 配置随机端口 / 系统单元 / 探活）
#
# 多源回退：
#   默认顺序为 PANEL_RELEASE_BASE（若设置）→ PANEL_MIRRORS（若设置）→ 官方 GitHub。
#   每个"源"是一个目录基址，脚本在其后拼接 /panel-linux-<arch>.tar.gz 与 .sig。
#   镜像链（PANEL_MIRRORS 各项）用更紧的下载预算（连接 8s / 上限 120s / 重试 2）快速跳过死源；
#   钉死源与 GitHub 兜底用原韧性参数（连接 15s / 上限 600s / 重试 5）。
#   mirror-sync.sh 会把可用的源基址直接打印出来，粘进 PANEL_MIRRORS 即可。
#
# 进度条与断点续传：
#   - 终端里（交互）显示下载进度（curl 自带进度仪表：百分比 + 剩余时间 ETA；wget 去 -q 同样带 ETA）；
#     CI / 管道 / sudo 捕获输出时自动静默，不刷屏。
#   - 断点续传：半成品落在 PANEL_CACHE_DIR，按「来源 URL 分别缓存」（URL 哈希为键），
#     curl -C - / wget -c 按磁盘已有字节续传；换源自动避让，不会跨源字节错位；
#     version=latest 因"最新版"内容可能漂移，强制每次全新下载，pinned 版本才允许续传。
#     中途被打断（Ctrl-C / 断网 / 断电）只需重跑本脚本即可从断点继续，无需从头来过。
#
# 网络问题（中国大陆用户最常见）：
#   脚本默认从 GitHub Releases 下载，资产实际落在 release-assets.githubusercontent.com
#   （Azure CDN），该域名在国内常直连超时或被重置，表现就是"一直下载不了安装文件"。
#   解决：① 走代理（https_proxy，注意用 sudo -E 透传环境变量）；
#        ② 把 PANEL_MIRRORS / PANEL_RELEASE_BASE 指到国内可达镜像；
#        ③ 手动下载后本地装（见下方失败提示）。
#
# 注意：下方 RELEASE_PUBKEY 是随安装器分发的 ed25519 公钥，必须与 GitHub repo
#       secret PANEL_RELEASE_KEY（发布私钥）对应；release.yml 在上传 Release 前
#       用本段 PEM 回验签名，不匹配即中止发版（见 ci/verify-release-assets.sh）。
#       更换签名密钥时须四处同步：本段 PEM、deploy/release-pubkey.pub、
#       deploy/mirror-sync.sh 内嵌 PEM、PANEL_RELEASE_KEY secret，并重签全部资产。
# ⚠ 必须由 bash 执行：脚本用了数组 / here-string / local，且内部要用 bash 跑
#   install.sh（端口随机化依赖 bash 的 RANDOM）。用 sh 调本脚本在
#   Debian/Ubuntu（/bin/sh=dash）下会语法报错，或静默装出恒 10000 的端口。
#   自检刻意放在所有 bash 语法之前，dash 才能走到这里给出人话提示。
[ -n "${BASH_VERSION:-}" ] || { echo "get-panel: 请用 bash 执行（sudo bash get-panel.sh），不要用 sh" >&2; exit 1; }
set -euo pipefail

# 输出着色：与 tarball 内 install.sh 同一套（关键命令行加粗橙、非交互无色）。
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

# 目标版本
PANEL_VERSION="${PANEL_VERSION:-latest}"

# 参数解析（--no-install 仅下载验签不解装）
NO_INSTALL=0
for a in "$@"; do case "$a" in --no-install) NO_INSTALL=1;; esac; done

# 官方 GitHub 兜底源（latest = 最新非预发布；指定版本走 releases/download/v<版本>）。
if [ "$PANEL_VERSION" = "latest" ]; then
  GITHUB_BASE="https://github.com/crudguy/forkpanel-backend/releases/latest/download"
else
  GITHUB_BASE="https://github.com/crudguy/forkpanel-backend/releases/download/v$PANEL_VERSION"
fi

# 候选下载源（按序回退）。
#   - 显式 PANEL_RELEASE_BASE：用户钉死单源，不再回退（避免"自以为切了源其实被兜底覆盖"）。
#   - 否则 PANEL_MIRRORS（逗号分隔）+ 官方 GitHub 兜底。
sources=()
pinned=0
if [ -n "${PANEL_RELEASE_BASE:-}" ]; then
  sources=("$PANEL_RELEASE_BASE")
  pinned=1
else
  IFS=',' read -ra mirrors <<< "${PANEL_MIRRORS:-}"
  for m in "${mirrors[@]}"; do
    m="${m// /}"              # 去掉镜像基址里的空格（URL 不应含空格）
    [ -n "$m" ] && sources+=("$m")
  done
  sources+=("$GITHUB_BASE")   # 兜底
fi

# 仅支持 Linux
case "$(uname -s)" in Linux) ;; *) echo "仅支持 Linux（其他系统适配中）" >&2; exit 1;; esac

# 架构识别
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "不支持的架构：$(uname -m)" >&2; exit 1 ;;
esac

# 需要 root（仅真正安装时；--no-install 只下载/验签/解包，无系统写入）
[ "${NO_INSTALL:-0}" -eq 1 ] || [ "$(id -u)" -eq 0 ] || { echo "需要 root 权限（面板要管理系统服务/防火墙）。请 sudo 或 root 执行。" >&2; exit 1; }

# openssl 必需（验签）；缺失则尝试装
if ! command -v openssl >/dev/null 2>&1; then
  echo "缺少 openssl（验签必需），尝试安装…" >&2
  if command -v apt-get >/dev/null 2>&1; then apt-get update -y && apt-get install -y openssl;
  elif command -v dnf >/dev/null 2>&1; then dnf install -y openssl;
  elif command -v apk >/dev/null 2>&1; then apk add openssl;
  elif command -v yum >/dev/null 2>&1; then yum install -y openssl;
  else echo "请先安装 openssl 再运行。" >&2; exit 1; fi
fi

TARBALL="panel-linux-$ARCH.tar.gz"

# 交互检测：进度条只在"终端"里显示；CI / 管道 / sudo 捕获输出时保持静默，
# 避免把一堆 # 号或 wget 进度刷进日志。两处都判一下，任一为 tty 即视为交互。
have_tty=0
if [ -t 1 ] || [ -t 2 ]; then have_tty=1; fi

# 稳健下载：重试 + 断点续传 + 长超时，扛住 GitHub CDN 的瞬时抖动。
#   budget=tight：连接 8s / 上限 120s / 重试 2（镜像链快速跳过死源）
#   budget=normal：连接 15s / 上限 600s / 重试 5（钉死源 / GitHub 兜底的原韧性参数）
#   断点续传：curl -C - / wget -c 都按「磁盘上已存在的半成品」继续 Range 下载；
#            半成品按来源 URL 分别缓存（见下方下载循环），换源不会字节错位。
#   进度条：交互终端里 curl 用 -#（# 号进度条）、wget 去掉 -q（自带带 ETA 的进度条）；
#            非交互一律静默（仅报错），绝不刷屏。
dl() {  # dl <url> <out> <budget: tight|normal>
  local url="$1" out="$2" budget="${3:-normal}" rc=0
  local cto=15 max=600 retries=5
  if [ "$budget" = "tight" ]; then cto=8; max=120; retries=2; fi
  if command -v curl >/dev/null 2>&1; then
    # 交互： -# 显示 # 号进度条；非交互： -fsSL 静默仅报错。-fL 失败即报错 + 跟随重定向。
    local cflags=( --retry "$retries" --retry-delay 2 \
          --connect-timeout "$cto" --max-time "$max" -C - )
    if [ "$have_tty" -eq 1 ]; then
      # 交互：不用 -s，让 curl 显示自带进度仪表（百分比 + 剩余时间 ETA）
      cflags=( -fSL "${cflags[@]}" )
    else
      cflags=( -fsSL "${cflags[@]}" )
    fi
    curl "${cflags[@]}" "$url" -o "$out" || rc=$?
  elif command -v wget >/dev/null 2>&1; then
    # wget 默认进度条带百分比与 ETA；非交互加 -q 静默。-c 续传。
    local wflags=( --tries="$retries" --timeout="$cto" -c )
    [ "$have_tty" -eq 0 ] && wflags=( -q "${wflags[@]}" )
    wget "${wflags[@]}" "$url" -O "$out" || rc=$?
  else
    echo "缺少 curl / wget，无法下载。" >&2; exit 1
  fi
  return $rc
}

# 临时解包区（每次新建，存公钥 / 解包产物，用完即删）
WORK="$(mktemp -d)"
# 持久缓存区（跨运行保留半成品 tarball，断点续传靠它）：
#   默认缓存放用户家目录下的 .cache（root 即 /root/.cache），绝不写 /var/cache 系统目录；
#   可用 PANEL_CACHE_DIR 强制指定（E2E 用它把缓存关进自己的临时目录，互不污染）。
#   跨重启仍落盘，断点续传不受影响。
CACHE_DIR="${PANEL_CACHE_DIR:-${HOME:-/tmp}/.cache/forkpanel-install}"
mkdir -p "$CACHE_DIR"
# 缓存清理走"事件驱动"而非按时间：下载完成（装完 / --no-install 正常结束）、验签失败、
# 或所有源均失败时才清；在途续传的半成品一直保留以支持断点续传。
[ "$have_tty" -eq 1 ] && echo "==> 断点续传缓存目录：$CACHE_DIR"
# 退出时：临时解包区永远清；缓存 tarball 仅在「成功装完 / --no-install 正常结束」后清
# （CLEAN_CACHE=1），中途被打断 / 失败则保留半成品，下次运行才能续传。
CHOSEN_TAR=""; CHOSEN_SIG=""
CLEAN_CACHE=0
# 退出时：临时解包区永远清；缓存 tarball 仅在「事件」触发清理——下载完成（CLEAN_CACHE=1）
# 时清掉整个缓存目录（装完即清，无需再续传）；中断 / 验签失败 / 全源失败由各自分支清理或保留。
trap 'rm -rf "$WORK"; [ "$CLEAN_CACHE" -eq 1 ] && rm -f "$CACHE_DIR"/* 2>/dev/null' EXIT

# 验签公钥：优先 PANEL_PUBKEY_FILE（密钥轮换 / E2E 自签测试），否则内嵌。
if [ -n "${PANEL_PUBKEY_FILE:-}" ]; then
  [ -f "$PANEL_PUBKEY_FILE" ] || { echo "PANEL_PUBKEY_FILE 指向的文件不存在：$PANEL_PUBKEY_FILE" >&2; exit 1; }
  PUBKEY_FILE="$PANEL_PUBKEY_FILE"
  echo "==> 使用外部公钥：$PUBKEY_FILE"
else
  RELEASE_PUBKEY='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAsnDPJRk5dR/6S9gpeN3hXAlir96fOJfpcI38Rf33s9c=
-----END PUBLIC KEY-----'
  printf '%s\n' "$RELEASE_PUBKEY" > "$WORK/pubkey.pem"
  PUBKEY_FILE="$WORK/pubkey.pem"
fi

# 下载失败的统一诊断：列出所有候选源 + 区分网络/404 对策
diagnose_fetch_fail() {
  echo "所有候选下载源均失败。按尝试顺序：" >&2
  for s in "${sources[@]}"; do echo "  - ${s%/}/$TARBALL" >&2; done
  echo "  常见原因与对策：" >&2
  echo "  1) 网络（中国大陆最常见）：GitHub Release 资产走 release-assets.githubusercontent.com，" >&2
  echo "     CDN 直连常超时/被重置。请走代理并以 sudo -E 透传环境变量：" >&2
  echo "       ${C_CMD}https_proxy=http://<代理>:port sudo -E bash get-panel.sh${C_OFF}" >&2
  echo "  2) 若已设 PANEL_MIRRORS / PANEL_RELEASE_BASE 仍失败，确认镜像基址可达且含 $TARBALL 与 .sig；" >&2
  echo "  3) 手动下载后本地安装（绕过脚本下载）：" >&2
  echo "       在能访问 GitHub 的机器下载 panel-linux-$ARCH.tar.gz 与 .sig，" >&2
  echo "       scp 到本机后：${C_CMD}tar xzf panel-linux-$ARCH.tar.gz && sudo bash ./install.sh ./panel${C_OFF}" >&2
  echo "  4) 若脚本打印具体源的 404：检查 PANEL_VERSION（默认 latest）或源基址是否拼写错误。" >&2
  # 全部失败：所有源的半成品都已无用（无源可续传），清掉缓存避免堆积
  rm -f "$CACHE_DIR"/* 2>/dev/null
  exit 1
}

# 按序尝试每个源；tarball 与签名都下载成功才算该源可用。
# 断点续传：半成品按「来源 URL 哈希」分别缓存（同一 URL 才续传，换源自动避让，不会跨源字节错位）；
#   version=latest 时"最新版"内容可能漂移，故 latest 强制清掉旧半成品、每次全新下载；
#   pinned 版本 URL 稳定，才允许续传。源失败不删半成品（留在缓存里，重跑本脚本即可续传）。
TARBALL_OK=0
for i in "${!sources[@]}"; do
  base="${sources[$i]}"
  base="${base%/}"                       # 去掉尾部斜杠，避免 //
  url="$base/$TARBALL"
  sigurl="$base/$TARBALL.sig"
  # 预算：钉死源 / GitHub 兜底用 normal；镜像链用 tight 快速跳过死源。
  if [ "$pinned" -eq 1 ] || [ "$i" -eq $(( ${#sources[@]} - 1 )) ]; then
    budget=normal
  else
    budget=tight
  fi
  # 同一来源 URL 的稳定缓存键
  safe="$(printf '%s' "$url" | sha256sum | cut -c1-16)"
  ct="$CACHE_DIR/$safe.tar.gz"
  cs="$CACHE_DIR/$safe.sig"
  # latest 内容可能漂移：不续传，强制全新下载
  if [ "$PANEL_VERSION" = latest ]; then
    rm -f "$ct" "$cs"
  fi
  echo "==> [源 $((i+1))/${#sources[@]}] $base （预算：$budget）"
  if dl "$url" "$ct" "$budget" && dl "$sigurl" "$cs" "$budget"; then
    TARBALL_OK=1
    CHOSEN_TAR="$ct"
    CHOSEN_SIG="$cs"
    echo "    已选用该源"
    break
  fi
  echo "    该源不可用，尝试下一个…" >&2
  # 不在此处删除半成品：保留在缓存，重跑脚本可续传；换源由上面的 safe 键自动避让。
done

[ "$TARBALL_OK" -eq 1 ] || diagnose_fetch_fail

echo "==> 校验签名（openssl ed25519，公钥：$PUBKEY_FILE）"
if ! openssl dgst -verify "$PUBKEY_FILE" -signature "$CHOSEN_SIG" "$CHOSEN_TAR" >/dev/null 2>&1; then
  echo "签名校验失败！tarball 可能被篡改或来源不可信，已中止（未执行任何文件）。" >&2
  # 验签失败的半成品不能续传（内容已不可信 / 可能残缺），清掉以便下次全新下载
  rm -f "$CHOSEN_TAR" "$CHOSEN_SIG"
  exit 1
fi
echo "    签名 OK"

echo "==> 解包"
# -m（--touch）：不恢复归档里的 mtime。解包只为取二进制与配置，mtime 不参与
# 任何判据；而某些 seccomp / 容器环境禁 utimensat 时，GNU tar 会因"无法 utime"
# 以 2 退出（文件其实已落盘），在 set -e 下把一次成功的安装判成失败。
tar -C "$WORK" -mxzf "$CHOSEN_TAR"

if [ "${NO_INSTALL:-0}" -eq 1 ]; then
  echo "（--no-install）已下载并验签；产物："
  echo "    $WORK/panel"
  echo "    $WORK/install.sh"
  echo "    $WORK/config.toml"
  # --no-install 也算正常结束：清掉缓存（已是完整可信文件，无需续传）
  CLEAN_CACHE=1
  exit 0
fi

echo "==> 安装（执行 tarball 内的 install.sh）"
# ⚠ 必须显式 bash：`sh ./install.sh` 会绕过 shebang，而 Debian/Ubuntu 的
#   /bin/sh=dash —— 端口随机化的 RANDOM 在 dash 下未定义，set -u 会中断安装，
#   老版本 dash 则静默把端口钉成 10000（"随机端口降低扫描"沦为假象）。
( cd "$WORK" && bash ./install.sh ./panel )

# 安装成功：清除缓存的 tarball / 签名（续传只针对"未完成的下载"）
CLEAN_CACHE=1
echo "完成。面板已安装（实际服务状态见上面 install.sh 的输出）；首次安装请按其收尾的『下一步』完成初始化（页面会自动进入初始化向导）。"
