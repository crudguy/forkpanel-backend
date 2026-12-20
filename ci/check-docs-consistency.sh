#!/usr/bin/env bash
# 文档 ↔ 代码一致性守卫：把**文档里对代码事实的断言**双向钉住。
#
# # 为什么需要
# 本项目反复踩过"文档/注释与代码漂移"：注释说实现了、代码没实现；或代码删了、
# 文档仍把它当可用项。典型的一次是 `--features tls`：占位特性**从未接线**，却让
# 配置模板宣传"启用它就能开 HTTPS"——用户照做，得到的却是同端口明文。
#
# 纯靠人记着更新文档不可靠 ⇒ 这里把**具体事实**双向钉住：
#   · 文档说"已删除 / 已收敛"的 → 代码里必须真的没有；
#   · 文档说"由 X 下发 / 单一真值"的 → X 必须还在；
#   · 文档侧的"待办/待拍板"条目里不得再出现**已删除的选项**（否则活清单会误导）。
#
# ⚠ 断言一律**剔注释行**再比对：`.rs`/`.toml` 里的说明文字（"历史上有过 axum-server"
#   这类）不是声明，比对时必须排除，否则门禁被自己的注释绊倒。
#
# # 用法
#   bash ci/check-docs-consistency.sh（在 forkpanel-backend 下执行）
#   前端仓不在时，前端侧断言显式 [skip]（不判失败——恒红比没门禁更糟）。
set -uo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
FE="${FE_DIR:-${PANEL_FRONTEND_ROOT:-$HERE/../forkpanel-frontend}}"
CRATES="$HERE/crates"
ALL_RS="$(find "$CRATES" -name '*.rs' -type f)"
ALL_TOML="$(find "$CRATES" -name 'Cargo.toml' -type f)"
fail=0
ok()  { printf '  ✓ %s\n' "$1"; }
bad() { printf '  ✗ %s\n' "$1" >&2; fail=1; }

# 在若干文件里找**非注释行**的匹配（`.rs`/`.toml` 都用 `#` 起注释）。
# ⚠ 多文件时 grep 的输出前缀是 `文件名:行号:`，故过滤式要带上文件名段
#   （写成 `^[0-9]+:` 会在多文件时完全失效——注释行滤不掉，门禁被自己的注释绊倒）。
active_match() { # $1=ERE 模式, 其余=文件
  local pat="$1"; shift
  # shellcheck disable=SC2086
  # ⚠ P1-3：注释过滤式必须区分 Rust 属性 `#[...]` 与真实注释。原 `^...:#` 会把
  #   `#[cfg(feature = "tls")]` 这类属性行当注释剔掉，导致该检查恒绿（永远找不到
  #   ⇒ 误报"无 tls 代码"）。改为：剔 `//` 注释（含 ///）和 `#` 注释，但保留 `#[`（属性）。
  grep -nE "$pat" "$@" 2>/dev/null | grep -vE '^[^:]*:[0-9]+:[[:space:]]*(//|#[^\[])' | grep -q .
}

echo "== 文档 ↔ 代码一致性 =="

# 1) `--features tls` 已删除（docs/audit-*.md 写了"已删除"，`[server].tls` 已拒绝启动）
if active_match '^tls = \[' $ALL_TOML; then
  bad "仍有 crate 声明 tls 特性——文档已写明它被删除（99437e5）"
else ok "无 crate 声明 tls 特性（与文档一致）"; fi
if active_match 'cfg\(feature = "tls"\)' $ALL_RS; then
  bad '仍有 #[cfg(feature = "tls")] 代码——文档说该特性从未接线'
else ok '无 #[cfg(feature = "tls")] 代码（与文档一致）'; fi

# 2) 面板本体不终结 TLS ⇒ 不该再依赖 axum-server（serve 只有 http）
if active_match 'axum-server' $ALL_TOML; then
  bad "Cargo.toml 又出现 axum-server 依赖——文档说面板自身 HTTPS 未实现"
else ok "无 axum-server 依赖（与文档一致）"; fi

# 3) 终端并发上限已是单一真值（env.md 的说法）：后端 capabilities 必须仍在下发
if active_match 'terminal_max_sessions' "$CRATES/panel-api/src/routes/system.rs"; then
  ok "capabilities 仍下发 terminal_max_sessions"
else bad "capabilities 不再下发 terminal_max_sessions——env.md 的说法已过期"; fi
if [ -d "$FE/src" ]; then
  FE_FILES="$(find "$FE/src" -type f \( -name '*.ts' -o -name '*.vue' \))"
  if active_match 'MAX_TABS' $FE_FILES; then
    bad "前端又出现 MAX_TABS——env.md 说它已删除、改读 auth.terminalMax"
  else ok "前端无 MAX_TABS（与文档一致）"; fi
else
  printf '  [skip] 前端仓不在 %s，跳过前端侧断言\n' "$FE"
fi

# 4) 主密钥只来自文件，不读环境变量（env.md 的说法）
if active_match 'env::var\([^)]*PANEL_MASTER_KEY' $ALL_RS; then
  bad "代码开始读 PANEL_MASTER_KEY 环境变量了——env.md 说它不存在"
else ok "未读取 PANEL_MASTER_KEY（与文档一致）"; fi

# 5) 文档侧：**活清单**里不得再挂着已删除的选项
for d in "$HERE/docs/audit-2026-10-17.md" "$HERE/docs/audit-2026-10-17-summary.md"; do
  [ -f "$d" ] || continue
  if grep -n '待拍板' "$d" | grep -q 'features tls'; then
    bad "$(basename "$d")：仍有'待拍板 + --features tls'——该选项已删除（99437e5）"
  else ok "$(basename "$d")：活清单里没有已删除的 tls 选项"; fi
done
if grep -q '属审计 P2-5 待办' "$HERE/docs/env.md" 2>/dev/null; then
  bad "env.md 仍写 P2-5 是待办——它已完成（23050e9/16b67d9）"
else ok "env.md：P2-5 不再是待办"; fi

# 6) 发布公钥单一事实源：get-panel.sh 内嵌 PEM 必须与 deploy/release-pubkey.pub 一致
#    两处不一致 = 「安装器信的钥匙」与「panel upgrade 信的钥匙」不同；最坏情况是
#    升级验签永远失败，或其中一处被换成攻击者公钥而没人发现。
KEYFILE="$HERE/deploy/release-pubkey.pub"
GPGUARD="$HERE/deploy/get-panel.sh"
if [ ! -f "$KEYFILE" ]; then
  bad "缺少 deploy/release-pubkey.pub（panel upgrade 的验签公钥）"
elif [ ! -f "$GPGUARD" ]; then
  bad "缺少 deploy/get-panel.sh（安装器的内嵌公钥来源）"
else
  EMB_B64="$(grep -A1 'BEGIN PUBLIC KEY' "$GPGUARD" | tail -1 | tr -d " \t'")"
  FILE_B64="$(grep -v -e 'BEGIN PUBLIC KEY' -e 'END PUBLIC KEY' "$KEYFILE" | tr -d ' \n\r')"
  if [ -z "$EMB_B64" ] || [ -z "$FILE_B64" ]; then
    bad "公钥提取为空（正则失效，守卫不可信）"
  elif [ "$EMB_B64" = "$FILE_B64" ]; then
    ok "发布公钥一致（get-panel.sh == release-pubkey.pub）"
  else
    bad "发布公钥不一致：get-panel.sh 与 deploy/release-pubkey.pub 必须逐字节相同"
  fi
fi

# 6b) 第三处公钥：mirror-sync.sh 内嵌 PEM 必须与安装器一致（镜像链验签信任根）。
#     只比前两处时，第三处被换成别的公钥没人发现 —— 镜像源把自己的公钥塞进
#     mirror-sync.sh，用户从镜像装到的包照样"验过"，但已不是发布者签的。
#     提取口径与第 6 项一致；判空是硬要求，空产出绝不当作通过（恒绿守卫）。
MIRROR="$HERE/deploy/mirror-sync.sh"
if [ ! -f "$MIRROR" ]; then
  bad "缺少 deploy/mirror-sync.sh（镜像链验签公钥）"
else
  MIR_B64="$(grep -A1 'BEGIN PUBLIC KEY' "$MIRROR" | tail -1 | tr -d " \t'")"
  EMB_B64="$(grep -A1 'BEGIN PUBLIC KEY' "$GPGUARD" | tail -1 | tr -d " \t'")"
  if [ -z "$MIR_B64" ] || [ -z "$EMB_B64" ]; then
    bad "mirror-sync.sh / get-panel.sh 公钥提取为空（正则失效，守卫不可信）"
  elif [ "$MIR_B64" = "$EMB_B64" ]; then
    ok "镜像链公钥一致（mirror-sync.sh == get-panel.sh）"
  else
    bad "镜像链公钥不一致：mirror-sync.sh 内嵌 PEM 必须与安装器逐字节相同"
  fi
fi

# 7) 命名纪律：受控文档 / README / 源码注释里**不得点名同类商业产品**
#    纪律来源：对外文档与代码注释一律用「主流集中式面板」这类泛称，保留对比结论但不点名。
#    ⚠ 这份名单是**唯一**允许出现这些名字的地方（机器可读的黑名单）；文档正文里
#      出现即失败——否则"上次清干净了、下次又抄回来"会反复发生（D-02）。
COMPETITOR_RE='宝塔|bt\.cn|aaPanel|aapanel|1Panel|1panel|cPanel|Plesk|DirectAdmin|Webmin|HestiaCP|CloudPanel'
# 正则活性自检：名字写错一个字母，下面就变成"永远扫不到"的恒绿检查。
if ! printf '%s' 'probe-宝塔-探针' | grep -qEi "$COMPETITOR_RE"; then
  bad "竞品关键词正则自身失效（连探针都匹配不到）——这条会恒绿，必须修"
else
  DOC_MD="$(find "$HERE/docs" -name '*.md' -type f | head -1)"
  if [ -z "$DOC_MD" ]; then
    bad "docs/ 下没扫到任何 .md——路径变了，命名纪律检查会恒绿"
  else
    # ⚠ 文件清单必须走 NUL 分隔的临时文件：`$(find -print0)` 会把 NUL 丢掉，
    #   多个文件名连成一串 ⇒ grep 一个也打不开 ⇒ 扫描静默失效（恒绿）。
    LIST="$(mktemp)"; trap 'rm -f "$LIST"' EXIT
    {
      printf '%s\0' "$HERE/README.md" "$FE/README.md"
      find "$HERE/docs" -name '*.md' -type f -print0
      find "$CRATES" -name '*.rs' -type f -print0
      [ -d "$FE/src" ] && find "$FE/src" -type f \( -name '*.ts' -o -name '*.vue' \) -print0
    } >"$LIST" 2>/dev/null
    N_FILES="$(tr '\0' '\n' <"$LIST" | grep -c . || true)"
    # 扫描面自检：清单塌成个位数说明 find 路径坏了，下面必然"零命中"
    if [ "${N_FILES:-0}" -lt 40 ]; then
      bad "命名纪律只扫到 ${N_FILES:-0} 个文件（期望 ≥40）——扫描面失效，这条会恒绿"
    else
      # ⚠ 这里**不能**复用上面的「剔注释」过滤式：命名纪律要抓的恰恰是注释
      #   （"与 X 的同类实现对照"这类说明）。别处的断言剔注释是为了只认代码事实，
      #   此处的断言对象包含说明文字本身。
      HITS="$(xargs -0 -r grep -nEi "$COMPETITOR_RE" <"$LIST" 2>/dev/null)"
      if [ -n "$HITS" ]; then
        bad "文档/注释点名了同类商业产品（统一改用「主流集中式面板」等泛称）："
        printf '%s\n' "$HITS" | sed 's/^/      /' >&2
      else
        ok "扫过 $N_FILES 个文档/源码文件，未点名同类产品（正则自校验通过）"
      fi
    fi
  fi
fi

# 8) 定位声明：两份 README 必须写清「未实施范围」，避免评审把设计稿当成可用功能
#    （12-19 复盘 §6 明确要求）。只钉「声明存在且列出各项」，不钉措辞与理由——
#    点名式文档断言会随需求演化失效，真实能力由代码/契约守卫负责。
SCOPE_HEAD='## 产品定位与未实施范围'
SCOPE_ITEMS=(多节点纳管 插件 多租户 无状态 i18n GPU SMART FTS5)
scope_doc_check() { # $1=README 路径, $2=标签
  local r="$1" tag="$2" section it missing=''
  if [ ! -f "$r" ]; then
    bad "$tag：缺少 README——定位声明无法核对"
    return
  fi
  section="$(awk -v h="$SCOPE_HEAD" 'index($0,h)==1{f=1;next} /^## /{f=0} f' "$r")"
  if [ -z "$section" ]; then
    bad "$tag：找不到「$SCOPE_HEAD」小节（或小节为空）——标题/正则已失效，这条会恒绿"
    return
  fi
  for it in "${SCOPE_ITEMS[@]}"; do
    case "$section" in
      *"$it"*) ;;
      *) missing="$missing $it" ;;
    esac
  done
  if [ -n "$missing" ]; then
    bad "$tag：未实施范围漏项：$missing"
  else
    ok "$tag：未实施范围声明齐全（${#SCOPE_ITEMS[@]} 项）"
  fi
}
scope_doc_check "$HERE/README.md" '后端 README'
if [ -d "$FE" ]; then
  scope_doc_check "$FE/README.md" '前端 README'
else
  printf '  [skip] 前端仓不在 %s，跳过定位声明核对\n' "$FE"
fi

[ $fail -eq 0 ] || exit 1
echo "PASS：文档 ↔ 代码一致性通过"
