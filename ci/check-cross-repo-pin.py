#!/usr/bin/env python3
"""跨仓配套版本 pin 守卫：后端 CI / release 必须按 ci/frontend-pin.txt 检出前端仓。

为什么需要：两端 CI 此前各取对方 main 的移动靶，先推的一边必然读到旧树。
2026-12-10 前端 CI 因后端晚推 21 秒，把「版本落后」误报成 CSP 源码缺陷。
pin 把「本提交配套的前端提交」写成仓库内事实源，CI 从此可复现；口头约定
「先推 X 再推 Y」挡不住时序抖动。

纪律：改了前端源码且后端门禁（openapi 逐字节一致 / 文档 / UI 守卫 / embed）
依赖它时，必须在同一条后端提交里更新 ci/frontend-pin.txt：
    git -C ../forkpanel-frontend rev-parse HEAD > ci/frontend-pin.txt

本脚本只验「CI 真的按 pin 检出」这一层；pin 指向的源码是否配套由
check-api-contract.sh / check-ui-guards.sh / check-embed-fresh.sh 自己判。
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN_REL = "ci/frontend-pin.txt"
WORKFLOWS = [".github/workflows/ci.yml", ".github/workflows/release.yml"]

fail = 0


def ok(msg):
    print(f"  ✓ {msg}")


def bad(msg):
    global fail
    print(f"  ✗ {msg}", file=sys.stderr)
    fail = 1


def read(rel):
    p = ROOT / rel
    if not p.is_file() or p.stat().st_size == 0:
        bad(f"{rel} 不存在或为空——提取前提不成立")
        return ""
    return p.read_text(encoding="utf-8")


def steps(text):
    """按 '- name:' 切出每个 step 的文本块（不解析 YAML，避免额外依赖）。"""
    return re.split(r"(?=^\s*- name:)", text, flags=re.M)


print("== 跨仓 pin：后端 CI / release 按配套前端提交检出 ==")
pin = read(PIN_REL)
if pin:
    lines = [ln.strip() for ln in pin.splitlines() if ln.strip()]
    if len(lines) != 1:
        bad(f"{PIN_REL} 必须恰好一行 SHA，实得 {len(lines)} 行")
    elif not re.fullmatch(r"[0-9a-f]{40}", lines[0]):
        bad(f"{PIN_REL} 必须是 40 位小写 hex 完整 SHA：{lines[0]!r}")
    elif set(lines[0]) == {"0"}:
        bad(f"{PIN_REL} 是全 0 占位符")
    else:
        ok("pin 文件存在且是单个完整提交 SHA")

for wf in WORKFLOWS:
    text = read(wf)
    if not text:
        continue
    chunks = steps(text)
    checkout = next((c for c in chunks
                     if re.search(r"repository:\s*crudguy/forkpanel-frontend", c)
                     and re.search(r"uses:\s*actions/checkout", c)), None)
    if checkout is None:
        bad(f"{wf} 找不到检出前端仓的 step（embed / 契约门禁会失去输入）")
        continue
    m = re.search(r"ref:\s*\$\{\{\s*steps\.([a-z0-9_]+)\.outputs\.sha\s*\}\}", checkout)
    if not m:
        bad(f"{wf} 的前端 checkout 未用 `ref: {{{{ steps.<id>.outputs.sha }}}}`——仍在取 main")
        continue
    sid = m.group(1)
    ok(f"{wf} 前端 checkout 按 pin 步骤 {sid} 检出")
    reader = next((c for c in chunks if re.search(rf"id:\s*{sid}\s*$", c, re.M)), None)
    if not reader or PIN_REL not in reader or "GITHUB_OUTPUT" not in reader:
        bad(f"{wf} 步骤 {sid} 未从 {PIN_REL} 读值并写入 GITHUB_OUTPUT")
    else:
        ok(f"{wf} 步骤 {sid} 的 sha 确实来自 {PIN_REL}")
    if re.search(r"ref:\s*(main|master)\s*$", checkout, re.M):
        bad(f"{wf} 前端 checkout 仍硬编码 main / master")

if fail:
    print("FAIL：跨仓 pin 守卫未通过", file=sys.stderr)
    sys.exit(1)
print("PASS：后端 CI / release 按配套前端提交检出，版本落后不会再伪装成源码缺陷")
