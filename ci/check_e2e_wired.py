#!/usr/bin/env python3
"""E2E 接线守卫：确保零 root 聚合脚本真的被 CI 调用，且「跳过 ≠ 通过」。

背景：18 个 ci/e2e-*.sh 与自称「任何 CI 可直接调用、零 root」的 run-e2e-ci.sh
长期不进 make check / workflow —— 唯一覆盖「路由注册 + 能力位 + OS provider 真实落盘」
的一层在每次 PR 与发版前从不被自动执行。接线之后还要防两类退化：
  ① workflow 里那行被删 / 改成注释 / 加 continue-on-error ⇒ 又变成「有脚本没在跑」；
  ② 任一域 [skip] 时退出 0，或聚合器把 skip 当通过 ⇒ 恒绿门禁。

恒绿纪律：判据剔注释、提取先断言非空（SCRIPTS 提取塌成 0 一律判红）、
直接盯被检查的那份文件。

用法：python3 ci/check_e2e_wired.py [仓库根目录]
"""
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
fail = 0


def ok(msg):
    print(f"  ✓ {msg}")


def bad(msg):
    global fail
    print(f"  ✗ {msg}")
    fail = 1


def read(rel):
    p = ROOT / rel
    if not p.is_file() or p.stat().st_size == 0:
        bad(f"{rel} 不存在或为空——提取前提不成立，绝不能当作通过")
        return ""
    return p.read_text()


def strip_comments(text):
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))


wf = read(".github/workflows/ci.yml")
runner = read("ci/run-e2e-ci.sh")
agg = read("ci/e2e-all.sh")
if fail:
    print("✗ check_e2e_wired：前提不成立")
    sys.exit(1)

print("== [1] workflow 里真的调用 run-e2e-ci.sh（剔注释后恰好 1 处） ==")
wf_code = strip_comments(wf)
n = len(re.findall(r"^\s*run:\s*bash ci/run-e2e-ci\.sh\s*$", wf_code, re.M))
if n == 1:
    ok("ci.yml 有且仅有 1 条 run: bash ci/run-e2e-ci.sh 步骤")
else:
    bad(f"ci.yml 的 E2E 调用应恰好 1 处，实得 {n}（删了/写进注释/重复都算异常）")
# 其它 job 也可能合法使用 continue-on-error（私有前端仓 checkout），故只在
# 「run: bash ci/run-e2e-ci.sh 所在的那个 step 整块」内判断。⚠ 不能从 run: 行
# 向后取窗口：YAML 里 continue-on-error 按惯例写在 run: 之前（name → 该字段 →
# run → env），向后窗口抓不到前置字段 ⇒ 守卫声称能挡、实则挡不住（恒绿洞）。
def step_block_containing_run(text: str, run_pattern: str) -> str:
    """提取包含指定 run: 行的 step 整块（从上一个 `- name:`/`- uses:` 到下一个同级 step）。"""
    lines = text.splitlines()
    run_idx = next(
        (i for i, l in enumerate(lines) if re.search(run_pattern, l)),
        None,
    )
    if run_idx is None:
        return ""
    step_start = next(
        (i for i in range(run_idx, -1, -1)
         if re.match(r"^\s{4,8}-\s+(name|uses):", lines[i])),
        run_idx,
    )
    step_end = next(
        (j for j in range(run_idx + 1, len(lines))
         if re.match(r"^\s{4,8}-\s+(name|uses):", lines[j])),
        len(lines),
    )
    return "\n".join(lines[step_start:step_end])


e2e_step = step_block_containing_run(wf_code, r"^\s*run:\s*bash ci/run-e2e-ci\.sh\s*$")
if not e2e_step:
    bad("提取不到 E2E 调用所在的 step 整块（判据塌成空，绝不能当作通过）")
elif re.search(r"^\s*continue-on-error\s*:", e2e_step, re.M):
    bad("E2E 步骤内出现 continue-on-error（无论写在 run 前还是后，失败都会被吞掉）")
else:
    ok("E2E 步骤整块内无 continue-on-error（前后向都已覆盖）")

print("== [2] runner 确实调用聚合器（没改成别的不完整入口） ==")
if re.search(r"bash ci/e2e-all\.sh", strip_comments(runner)):
    ok("run-e2e-ci.sh 调用 ci/e2e-all.sh 汇总十域")
else:
    bad("run-e2e-ci.sh 不再调用 e2e-all.sh，聚合结论可能缺失")

print("== [3] 聚合器把 [skip] 判为失败（跳过 ≠ 通过） ==")
m = re.search(r'if \[ "\$SKIPPED" -eq 1 \]; then([\s\S]*?)\nfi', agg)
if not m:
    bad("提取不到 SKIPPED 汇总分支（判据塌成空）")
elif re.search(r"^\s*exit 1\s*$", m.group(1), re.M):
    ok("SKIPPED 分支非零退出")
else:
    bad("SKIPPED 分支没有 exit 1（曾写成 exit 0，实例挂掉后 CI 照样绿）")

print("== [4] 各域「整域 skip」不得 exit 0（单独挂进 CI 也不能恒绿） ==")
m = re.search(r"SCRIPTS=\(([^)]*)\)", agg, re.S)
if not m:
    bad("提取不到 SCRIPTS 数组")
    names = []
else:
    names = [x for x in re.split(r"\s+", m.group(1).strip()) if x]
if len(names) < 8:
    bad(f"从 SCRIPTS 只提取到 {len(names)} 个域（扫描塌成空，绝不能当作通过）")
else:
    ok(f"从 SCRIPTS 提取到 {len(names)} 个域")

checked = 0
for name in names:
    t = read(f"ci/{name}.sh")
    if not t:
        continue
    for sm in re.finditer(r'say "\[skip\][^\n]*\n((?:.*\n){0,3})', t):
        # ⚠ 必须先剔注释：说明性注释里常写「exit 0 会恒绿」这类反例文字，
        #   不剔就会把它当成真实指令误判（本仓同款教训：判据指向注释 = 假红/假绿）。
        block = "\n".join(
            l for l in sm.group(0).splitlines() if not l.lstrip().startswith("#")
        )
        em = re.search(r"\bexit\s+(\d+)", block)
        if not em:
            bad(f"{name}: [skip] 后 3 行内没有 exit（可能落回默认 0）")
        elif em.group(1) == "0":
            bad(f"{name}: 整域 [skip] 仍 exit 0 ⇒ 恒绿")
        else:
            checked += 1
if checked:
    ok(f"{checked} 处整域 [skip] 均为非零退出")
else:
    bad("没有提取到任何整域 [skip] 判据（扫描塌成空）")

print("== [5] 四类真机验收脚本确实被 runner 默认调用（剔注释） ==")
# 这四个脚本各自拉独立实例验安全头/探活/优雅关闭/单实例锁与升级快照。
# 此前只存在于仓库、无入口调用 ⇒ 回归不被 CI 发现。这里钉住接线，防止
# 「写了但没跑」退化；单实例锁曾被可选开关挂起，故额外禁止该开关回归。
VERIFY = [
    "verify-security-headers.sh",
    "verify-healthz.sh",
    "verify-graceful-shutdown.sh",
    "verify-instance-lock.sh",
]
runner_code = strip_comments(runner)
# runner 用循环 `for v in $VERIFY_LIST; do bash "ci/$v"` 调用，故判据须分两层：
# ① VERIFY_LIST 字面量含该脚本名（剔注释后）；② 循环体确有 `bash "ci/$v"` 调用。
# 只查其中一层都可能假绿：名单在但没循环调用 = 没在跑；循环在但名单删了 = 也是没在跑。
m = re.search(r'VERIFY_LIST="([^"]*)"', runner_code)
listed = m.group(1) if m else ""
if not re.search(r'bash\s+"ci/\$v"', runner_code):
    bad("run-e2e-ci.sh 没有 `bash \"ci/$v\"` 循环调用——真机验收脚本不会被运行")
else:
    ok("runner 有 `bash \"ci/$v\"` 循环调用")
if "PANEL_E2E_VERIFY_LOCK" in runner_code:
    bad("run-e2e-ci.sh 又出现 PANEL_E2E_VERIFY_LOCK 开关——单实例锁验收不能退回可选")
else:
    ok("单实例锁验收没有可选开关，始终在默认 verify 清单里")
for name in VERIFY:
    if not (ROOT / "ci" / name).is_file():
        bad(f"ci/{name} 不存在——runner 名单里列了不存在的脚本")
    elif name not in listed:
        bad(f"VERIFY_LIST 未列出 ci/{name}（剔注释后），真机验收会失去覆盖")
    else:
        ok(f"VERIFY_LIST 含 ci/{name} 且脚本存在")

print("== [6] 离线分发链 E2E（安装器验签 / 镜像投毒）确实被 runner 调用 ==")
# get-panel / mirror 是分发信任链的行为验证：静态守卫只能证明公钥一致/接线，
# 证明不了验签真的拒绝篡改包。此前只在 Makefile 手动入口，回归不被 CI 发现。
# 判据分两层：名单在 + 循环调用在，缺一即「写了但没跑」（恒绿）。
DIST = ["e2e-get-panel.sh", "e2e-mirror.sh"]
md = re.search(r'DIST_LIST="([^"]*)"', runner_code)
dlisted = md.group(1) if md else ""
if not re.search(r'bash\s+"ci/\$d"', runner_code):
    bad("run-e2e-ci.sh 没有 `bash \"ci/$d\"` 循环调用——离线分发链 E2E 不会被运行")
else:
    ok("runner 有 `bash \"ci/$d\"` 循环调用")
for name in DIST:
    if not (ROOT / "ci" / name).is_file():
        bad(f"ci/{name} 不存在——runner 名单里列了不存在的脚本")
    elif name not in dlisted:
        bad(f"DIST_LIST 未列出 ci/{name}（剔注释后），分发链行为验证失去覆盖")
    else:
        ok(f"DIST_LIST 含 ci/{name} 且脚本存在")

if fail:
    print("✗ check_e2e_wired：E2E 接线或 skip 语义未通过")
    sys.exit(1)
print("PASS：零 root E2E 已接入 CI，且跳过不会被当作通过")
sys.exit(0)
