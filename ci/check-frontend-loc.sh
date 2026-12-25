#!/usr/bin/env bash
# 前端单文件行数门禁
#
# 目的：挡住「一个 .vue 涨到两三千行」这类膨胀。大视图的代价不是"不好看"，而是
# 项目里已经踩过的三类具体故障：
#   ① **纯逻辑住在 .vue 里没法单测**——vitest 只收 `src/**/*.test.ts` 且无 vue 插件，
#      必须先抽成 .ts 才能测（不抽就只能靠手点，回归全看人）；
#   ② **分支互相吞内容**——卡片/浮层插进 v-if 链中间会静默不渲染，文件越大越容易插错；
#   ③ 改一处要读完整个文件，回归面不可控。
#
# 阈值是**当前最大值 + 余量**，不是理想值：一接就红的门禁等于恒红，比没有门禁更糟
# （恒红会淹没真失败）。收紧的正确姿势是拆完组件后**把这两个常数调小**——
# 只涨不降的上限等于没上限。
#
# 用法：./ci/check-frontend-loc.sh [后端仓根] [前端仓根]
#   前端仓根默认 ../forkpanel-frontend；也可用 PANEL_FRONTEND_ROOT 覆盖。

set -uo pipefail
ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
FE_ROOT="${2:-${PANEL_FRONTEND_ROOT:-$ROOT/../forkpanel-frontend}}"
cd "$ROOT"

# ── 定位前端源码目录（与 check-api-contract.sh 同款探测）──
# 历史坑：拆仓前前端在 web/src，拆仓后移到 ../forkpanel-frontend/src。硬编码旧路径
# 会让 find 静默返回空 ⇒ "0 个文件、全部通过"——恒绿的门禁比没有门禁更危险。
FE_SRC=""
for cand in "$FE_ROOT/src" "$ROOT/web/src"; do
  if [ -d "$cand" ]; then FE_SRC="$cand"; break; fi
done
if [ -z "$FE_SRC" ]; then
  # ⚠ 报告 §3.9 P1 的另一半：此前 CI 下这里 `exit 0`「跳过（非通过）」。
  #   但 CI 里 `PANEL_FRONTEND_ROOT` 未被检出时**必然**命中本分支，于是整条
  #   门禁在 CI 上从未执行过——只改下面「扫到 0 个文件」那处（报告点的 :89）
  #   是修不到的，因为根本走不到那里。注释写着「非通过」而退出码是 0＝自欺。
  #   ci.yml 的 check job 会检出前端仓（且 check-ui-guards.sh 缺失即判红），
  #   故这里同口径判红：缺前端＝这一层没验，不能算通过。
  echo "✗ $(basename "$0")：找不到前端源码（试过 $FE_ROOT/src 与 $ROOT/web/src）" >&2
  echo "  本地两仓应并列存放；也可设 PANEL_FRONTEND_ROOT 指定。" >&2
  echo "  CI：check job 应已 checkout 前端仓，缺失说明该步骤被删除或失败。" >&2
  exit 1
fi

# 当前实际最大值：.vue 1112（views/FilesView.vue）、.ts 493（composables/siteWaf.test.ts 与
# api/endpoints.ts；types.ts 已豁免）
# 已完成：ExposeWizardView.behavior.test.ts 按 describe 拆成 behavior(281) + guards(167)，
#         共享夹具 exposeWizardFixture.ts(104)；此前 495 行贴 TS_MAX=500 红线。
#         ⚠ endpoints.ts 被后端 ci/check-api-method.py 硬编码单文件解析（MIN_ENDPOINTS=50），
#           把端点条目搬到别的 .ts 会让那道契约门禁静默失明——不要拆它；
#           但**查询串拼装**属于纯逻辑，可以抽到 api/query.ts（2026-12-24 已这样做）。
# 已完成：AppsView 拆出 AppFormDialog（1072 → 350）、ServicesView 拆出 usePackageOps（1067 → 952）、
#        SiteFormDialog 拆出 useSiteSave / useSiteLogs（1351 → 1125）、
#        BackupsView 拆出 backupModel / useBackupPlans / useBackupSystem / useBackupArtifacts /
#        useDisasterReadiness（1056 → 670）；
#        DatabasesView 1026 → 804（useDbTest / useDbBrowse）、
#        SettingsView 960 → 628（useLlmSettings / useMaintenance / useRoles / useAlertRules）、
#        SecurityView 851 → 676（useSshPort / useSshLogins / useMfa）、
#        ServiceDetailView 703 → 547（useServiceLogs / useServiceConfig）。
# 2026-12-23 再收紧：WafView 抽 useDraftLeaveGuard / useWafUriRules（1155 → 1118）、
# SiteFormDialog 抽 useSiteSectionNav（1142 → 1118）。
# 2026-12-24 WafView 抽 useWafIdleTimeout（1129 → 1112，空闲超时校验同时抽成
# siteWaf.validateIdleTimeout 并有单测）。
# 2026-12-24 endpoints.ts 501 → 493：5 处 URLSearchParams 查询拼装抽到 api/query.ts
# （含单测），端点条目与路径字面量仍留在 endpoints.ts，契约门禁解析不受影响。
# 2026-12-24 站点表单两块贴线文件：
#   useSiteForm.ts 499 → 147（纯模型抽到 siteFormModel.ts 366，含单测；composable 只留
#   响应式壳与模板预填）。
#   SiteFormDialog.vue 1122 → 994（错误呈现抽 useSiteFormErrors、路由表抽
#   SiteRoutesEditor、预演结果抽 SiteDryRunPanel；均含/沿用守卫与行为测试）。
# 2026-12-25 M 级结构改造第一批：WafView 的威胁事件表抽成共享组件
# components/WafEventTable.vue（WafView 1089 / WafLogsView 106 → 110），
# SSE 生命周期统一到 composables/useEventStream.ts（六处复制合成一份）。
# 当前最大值 1112（FilesView），VUE_MAX 由 1123 收紧到 1117（1112 + 5）。
VUE_MAX=1117
TS_MAX=500

# 豁免：契约生成物，行数随 openapi.yaml 增长，不代表手写复杂度。
# ⚠ 路径是**相对 $FE_SRC（即 src/）**的，不是相对仓根——写错会静默不生效，
#    表现为"明明豁免了还在报错"（或更糟：看起来通过其实根本没匹配到）。
# ⚠ 新增豁免必须写明原因——「豁免清单越来越长」本身就是这条门禁正在失效的信号。
EXEMPT=("api/types.ts" "api/gen/types.ts")

list_files() {
  find "$FE_SRC" -type f \( -name '*.vue' -o -name '*.ts' \) -not -path '*/node_modules/*'
}

# ⚠ 用 here-string 而不是 `done < <(list_files)`：进程替换需要 /dev/fd，本机（沙箱
#   里）没有 /dev/fd 时循环**一次都不迭代**，而下面的 cnt 走的是另一条命令替换，
#   于是照打「PASS：309 个文件均在限额内」——行数其实一个都没看（实测 xtrace 里
#   `wc -l` 调用 0 次）。这里改成 here-string，并在结尾断言「实际检查数 == 总数」。
over=()
scanned=0
while IFS= read -r f; do
  [ -z "$f" ] && continue
  scanned=$((scanned+1))
  rel="${f#"$FE_SRC"/}"
  skip=0
  for e in "${EXEMPT[@]}"; do [ "$rel" = "$e" ] && skip=1 && break; done
  [ "$skip" -eq 1 ] && continue
  n=$(wc -l < "$f" | tr -d ' ')
  case "$f" in
    *.vue) max=$VUE_MAX ;;
    *)     max=$TS_MAX ;;
  esac
  if [ "$n" -gt "$max" ]; then
    over+=("$rel|$n|$max")
  fi
done <<< "$(list_files)"

if [ "${#over[@]}" -gt 0 ]; then
  echo "✗ 前端单文件行数超限（.vue ≤ $VUE_MAX，.ts ≤ $TS_MAX）："
  for it in "${over[@]}"; do
    IFS='|' read -r rel n max <<< "$it"
    echo "    $rel：$n 行（上限 $max，超 $((n - max)) 行）"
  done
  echo
  echo "  拆法：先把纯逻辑抽到 src/composables/*.ts（这样它才可单测），再把视图拆成子组件。"
  echo "  拆完之后请回来**调小 VUE_MAX / TS_MAX**——上限只涨不降，这条门禁就白写了。"
  exit 1
fi

cnt=$(list_files | grep -c .)
# 活性自检：逐个 wc 过的文件数必须等于总数（理由见上面 here-string 处的注释）。
# 缺了这个断言，循环空转时仍会打出带真实计数的 PASS——比没有门禁更危险。
if [ "$scanned" -ne "$cnt" ]; then
  echo "✗ $(basename "$0")：只检查了 $scanned / $cnt 个文件（循环未完整执行），门禁不能当作通过" >&2
  exit 1
fi
if [ "$cnt" -eq 0 ]; then
  # ⚠ 报告 §3.9 P1 点名的就是这里（原 :89）：注释写着「门禁无法得出结论时绝不能
  #   算通过」，CI 分支却 `exit 0` —— 注释改了、退出码没改，等于恒绿。
  #   目录结构一变 / list_files 异常就会走到这里，必须判红。
  echo "✗ $(basename "$0")：扫描到 0 个前端文件——路径探测或 list_files 异常，门禁不能当作通过" >&2
  echo "   FE_SRC=$FE_SRC；检查前端仓是否并列存放或设 PANEL_FRONTEND_ROOT" >&2
  exit 1
fi
echo "PASS：${cnt} 个前端文件均在限额内（.vue ≤ $VUE_MAX，.ts ≤ $TS_MAX；豁免：${EXEMPT[*]}）"
