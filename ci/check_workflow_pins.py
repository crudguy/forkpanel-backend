#!/usr/bin/env python3
"""CI 供应链钉死守卫（复盘 A3 / A4）。

背景：release job 同时握着**签名私钥**与 `contents: write`。任一第三方 action 的
tag 被重指、或仓库被接管，等价于拿到发版权限与私钥使用权的任意代码执行。仓库已为
zig 做了「钉版本 + 钉 sha256 + 跑一次验版本」，CI 自身却停在浮动 major
（`actions/checkout@v5`）甚至分支引用（`dtolnay/rust-toolchain@stable`）——同一威胁
模型下的短板。

本守卫钉住：
  [1] `.github/workflows/*.yml` 里所有 `uses:` 必须是
      `owner/repo@<40 位小写 hex>`，且行尾带版本注释（`# v5.1.0` / `# stable`）；
      浮动 major / 分支 / `main` / `master` 一律判红；
  [2] 覆盖自检：release.yml 必须仍挂着 6 类 action（提取为空 ⇒ 判据塌空）；
  [3] `deploy/build-static.sh` 的 `cargo zigbuild` 必须带 `--locked`
      （否则发出去的二进制与 CI 审过的锁文件可以不是同一组版本）；
  [4] `--locked` 的前提：release.yml 的版本对齐步骤必须同步 Cargo.lock 里的
      workspace 成员 version（`cargo update --workspace`），否则改过 version 后
      `--locked` 会当场拒绝构建；
  [5] 本守卫自身必须接进 `make guards`（守卫存在 ≠ 守卫在跑）。

恒绿纪律：判据剔 YAML 注释行后再取 `uses:`（注释里写着示例 action 不能让守卫误红）；
提取为空、文件读不到一律判红，绝不当通过。

用法：python3 ci/check_workflow_pins.py [仓库根目录]
"""
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
fail = 0

PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)(.*)$")


def ok(msg):
    print(f"  ✓ {msg}")


def bad(msg):
    global fail
    print(f"  ✗ {msg}")
    fail = 1


def read(p: Path, label: str) -> str:
    if not p.is_file() or p.stat().st_size == 0:
        bad(f"{label} 不存在或为空（{p}）——提取前提不成立，绝不能当作通过")
        return ""
    return p.read_text(encoding="utf-8")


def strip_comments(text: str) -> str:
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))


workflows = sorted((ROOT / ".github/workflows").glob("*.yml"))
if not workflows:
    bad(".github/workflows 下没有任何 .yml——判据不能塌空")

print("== [1] 所有 uses: 必须钉到 40 位 commit SHA 且带版本注释 ==")
total = 0
for wf in workflows:
    text = strip_comments(read(wf, wf.name))
    if not text:
        continue
    found = 0
    for line_no, line in enumerate(text.splitlines(), 1):
        m = USES_RE.match(line)
        if not m:
            continue
        found += 1
        total += 1
        ref, rest = m.group(1), m.group(2)
        if ref.startswith("./") or ref.startswith("docker://"):
            bad(f"{wf.name}:{line_no} 出现非远程 action 引用 `{ref}`——本门禁未覆盖，需人工复审")
            continue
        if not PIN_RE.match(ref):
            bad(f"{wf.name}:{line_no} `{ref}` 未钉 commit SHA（浮动 tag/分支 = 供应链可被重指）")
            continue
        if "#" not in rest or not rest.split("#", 1)[1].strip():
            bad(f"{wf.name}:{line_no} `{ref}` 缺版本注释（升级时无从判断钉的是哪个版本）")
            continue
    if found == 0:
        bad(f"{wf.name} 里提取不到任何 uses:（判据塌空）")
    else:
        ok(f"{wf.name}: {found} 个 uses 全部钉 SHA")

if total == 0:
    bad("全仓提取不到 uses: 行——判据塌空，绝不能当作通过")

print("== [2] release.yml 的 action 覆盖自检 ==")
rel = strip_comments(read(ROOT / ".github/workflows/release.yml", "release.yml"))
required = [
    ("actions/checkout@", "检出后端 / 前端"),
    ("dtolnay/rust-toolchain@", "Rust 工具链"),
    ("taiki-e/install-action@", "sccache / cargo-zigbuild"),
    ("actions/cache@", "sccache 缓存"),
    ("actions/setup-node@", "Node"),
    ("pnpm/action-setup@", "pnpm"),
    ("softprops/action-gh-release@", "发布 Release"),
]
for needle, desc in required:
    if needle in rel:
        ok(f"release.yml 仍挂着 {desc}（{needle}）")
    else:
        bad(f"release.yml 找不到 {needle}——覆盖自检失效，需更新本守卫或补回 action")

print("== [3] build-static.sh 的 cargo zigbuild 必须 --locked ==")
bs = read(ROOT / "deploy/build-static.sh", "deploy/build-static.sh")
cmd = [l for l in strip_comments(bs).splitlines() if "cargo zigbuild" in l]
if not cmd:
    bad("build-static.sh 里找不到 `cargo zigbuild`（判据塌空）")
else:
    for line in cmd:
        if "--locked" in line:
            ok(f"`{line.strip()}` 带 --locked")
        else:
            bad(f"`{line.strip()}` 缺 --locked：manifest 与锁文件不一致时 cargo 会静默重解析依赖")

print("== [4] --locked 的前提：版本对齐同步 Cargo.lock ==")
if re.search(r"cargo update --workspace", rel):
    ok("release.yml 版本对齐步骤用 `cargo update --workspace` 同步成员版本")
else:
    bad("release.yml 改了 Cargo.toml 的 version 却没同步 Cargo.lock："
        "`--locked` 会拒绝构建（或有人删了 --locked）")

print("== [5] 守卫自身必须在跑 ==")
mk = read(ROOT / "Makefile", "Makefile")
if "ci/check_workflow_pins.py" in mk:
    ok("Makefile guards 已接线")
else:
    bad("Makefile guards 未调用本守卫（守卫存在≠在跑）")

if fail:
    print("✗ check_workflow_pins：CI 供应链钉死未通过")
    sys.exit(1)
print("PASS：workflow action 全部钉 SHA、构建带 --locked、版本对齐已同步锁文件")
sys.exit(0)
