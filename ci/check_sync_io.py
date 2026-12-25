#!/usr/bin/env python3
"""同步重 IO 不得留在 async 上下文（生产就绪度 P1 §8-10）。

背景：`std::fs::copy` 整个 SQLite 库、递归删/遍历解压目录这类操作耗时随数据量
增长，写在 `async fn` 里会钉住 tokio worker；更隐蔽的是 `tokio::time::timeout`
对一个不 yield 的 future **根本不会触发**，`panel-task` 的任务超时会变成假象。

#10 把这类 IO 收进 `panel_os::fs::blocking` / `tokio::task::spawn_blocking`。
本守卫钉住三件事：
  ① 服务进程的生产段里，async fn 内的内容类/递归类 `std::fs` 必须位于
     阻塞闭包内（按**括号配对**取调用区间，覆盖 `move || {}` 与 `move || expr`）；
  ② 微 IO（元数据级快操作）只允许出现在**具名 allowlist** 的
     (文件, 函数, 方法) 调用点上；allowlist 用非零计数表达同一位置的多次调用，
     新增一处必须显式登记（未登记即失败），登记了却已消失 ⇒ 判红（防陈旧条目）；
  ③ 出口本体、真行为超时测试、文档约定、本守卫接线都必须在位。

## 两条硬判据（不再维护 MICRO_PIN 总量）
1. **违例数 == 0**：重 IO / 未知方法裸调 + 未登记的微 IO + 陈旧的 allowlist 条目。
2. **扫描面非空**：文件数 / async fn 数 / `std::fs` 总数低于下限即判红。

原来的 `MICRO_PIN=33` 是总量记账：每次无关改动都要改常量、写流水账，且一旦被
顺手改成实得值，判据就退化成统计。现在换成按调用点具名登记——无关改动不碰清单，
新增调用点会直接点名到「文件 + 函数 + 方法」。

恒绿纪律：
  · 生产段用**括号配对剥 `#[cfg(test)]` 模块**（fs.rs 有 3 个中段测试模块，
    `split("#[cfg(test)]")` 会把后面半份生产代码一起砍掉 ⇒ 判据塌空恒绿）；
  · 注释与字符串内容先按位置抹成空格（保留偏移），哨兵字样不会误命中；
  · 未知方法 fail-closed（不在 HEAVY 也不在 MICRO ⇒ 违规）；
  · `--self-test` 用合成源码做负向对照（重 IO 裸调必红 / 未登记微 IO 必红 /
    陈旧条目必红 / 空扫描面必红）。

豁免面（写死在代码里，不靠人记）：
  · `crates/panel-cli/**`：CLI 与 `panel upgrade` 自带 runtime；Web 升级经
    systemd-run 拉**独立进程**，都不占用服务进程的 tokio worker；
  · 测试专用文件 `*/tests.rs` 与 `#[cfg(test)]` 模块。

用法：python3 ci/check_sync_io.py [仓库根目录] [--self-test]
"""
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 and not sys.argv[1].startswith("--") \
    else Path(__file__).resolve().parent.parent

# 内容类 / 递归类：耗时随数据量增长 ⇒ 必须进 blocking 池
HEAVY = {
    "read", "write", "copy", "read_to_string", "remove_dir_all",
    "OpenOptions", "read_link", "canonicalize", "rename",
}
# 元数据级快操作：不读内容、不递归，包一层 blocking 只是多一次线程切换
MICRO = {
    "create_dir_all", "remove_file", "metadata", "read_dir", "set_permissions",
    "Permissions", "symlink_metadata",
}

# 具名 allowlist：(文件, 所在函数, std::fs 方法) → 该位置的调用次数。
# 口径：只接受元数据级快操作（create_dir_all / remove_file / metadata / read_dir /
# set_permissions / Permissions / symlink_metadata）；不读内容、不递归。
# 判据是「违例 0 + 扫描面非空」，本表不承担总量记账——无关改动不需要动它。
MICRO_ALLOWLIST = {
    ("crates/panel-api/src/remote_store.rs", "probe", "remove_file"): 1,
    ("crates/panel-api/src/routes/backups/artifacts.rs", "artifacts", "read_dir"): 1,
    ("crates/panel-api/src/routes/backups/plans.rs", "execute", "create_dir_all"): 1,
    ("crates/panel-api/src/routes/backups/plans.rs", "execute", "remove_file"): 2,
    ("crates/panel-api/src/routes/backups/restore.rs", "execute", "create_dir_all"): 1,
    ("crates/panel-api/src/routes/backups/remote.rs", "fetch_remote_artifact_cli", "create_dir_all"): 1,
    ("crates/panel-api/src/routes/backups/artifacts.rs", "verify_artifact", "create_dir_all"): 1,
    ("crates/panel-api/src/routes/backups/artifacts.rs", "verify_db_artifact", "create_dir_all"): 1,
    ("crates/panel-api/src/routes/backups/artifacts.rs", "verify_db_artifact", "metadata"): 1,
    ("crates/panel-api/src/routes/databases.rs", "snapshot_before_restore", "create_dir_all"): 1,
    ("crates/panel-api/src/routes/sites/crud.rs", "remove_conf_before_delete", "remove_file"): 1,
    ("crates/panel-api/src/routes/sites/crud.rs", "render_spec_for_row", "create_dir_all"): 1,
    ("crates/panel-api/src/routes/sites/crud.rs", "root_info", "create_dir_all"): 1,
    ("crates/panel-api/src/routes/sites/ssl.rs", "cert_delete", "remove_file"): 2,
    ("crates/panel-api/src/routes/sites/ssl.rs", "issue_acme_dns01", "Permissions"): 2,
    ("crates/panel-api/src/routes/sites/ssl.rs", "issue_acme_dns01", "create_dir_all"): 1,
    ("crates/panel-api/src/routes/sites/ssl.rs", "issue_acme_dns01", "remove_file"): 1,
    ("crates/panel-api/src/routes/sites/ssl.rs", "issue_acme_dns01", "set_permissions"): 2,
    ("crates/panel-os/src/backup.rs", "untar_gz", "remove_file"): 1,
    ("crates/panel-os/src/linux/providers/logs.rs", "sources", "read_dir"): 1,
    ("crates/panel-os/src/linux/providers/storage.rs", "set_permissions", "Permissions"): 1,
    ("crates/panel-os/src/linux/providers/webserver.rs", "deploy", "Permissions"): 1,
    ("crates/panel-os/src/linux/providers/webserver.rs", "remove", "remove_file"): 1,
    ("crates/panel-os/src/tls.rs", "ensure_root_ca", "create_dir_all"): 2,
    ("crates/panel-os/src/tls.rs", "ensure_root_ca", "set_permissions"): 1,
    ("crates/panel-os/src/tls.rs", "generate_self_signed", "create_dir_all"): 1,
    ("crates/panel-os/src/tls.rs", "issue_leaf_signed_by_ca", "create_dir_all"): 1,
    ("crates/panel-os/src/traits.rs", "validate", "remove_file"): 1,
    ("crates/panel-os/src/linux/scheduler.rs", "cron_overlap_lock", "create_dir_all"): 1,
}

SCAN_DIRS = ["crates/panel-api/src", "crates/panel-os/src",
             "crates/panel-task/src", "crates/panel-db/src",
             "crates/panel-core/src"]
BLOCKING_RE = re.compile(r"(?:spawn_blocking|(?:crate|panel_os)::fs::blocking)\s*\(")
ASYNC_FN_RE = re.compile(r"\basync\s+fn\s+(\w+)")
FS_RE = re.compile(r"std::fs::(\w+)")

# 扫描面下限（当前：119 文件 / 339 async fn / 228 处 std::fs）。只作判据失效兜底。
MIN_FILES = 50
MIN_ASYNC_FNS = 50
MIN_FS_CALLS = 100


def blank_non_code(s: str) -> str:
    """注释与字符串内容按位置抹成空格（保留换行与偏移）。"""
    out = list(s)
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "/" and i + 1 < n and s[i + 1] == "/":
            j = s.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif c == "/" and i + 1 < n and s[i + 1] == "*":
            j = s.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        elif c == '"':
            j = i + 1
            while j < n:
                if s[j] == "\\":
                    j += 2
                    continue
                if s[j] == '"':
                    j += 1
                    break
                j += 1
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        else:
            i += 1
    return "".join(out)


def match_brace(code: str, brace_at: int) -> int:
    depth = 0
    for i in range(brace_at, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(code) - 1


def production_segment(raw: str) -> str:
    """剥注释/字符串 + 按括号配对剥所有 `#[cfg(test)]` 模块。"""
    code = blank_non_code(raw)
    # 从后往前删，避免删掉前面的块后偏移失效
    starts = [m.start() for m in re.finditer(r"#\[cfg\(test\)\]", code)]
    for st in reversed(starts):
        brace = code.find("{", st)
        if brace < 0:
            continue
        end = match_brace(code, brace) + 1
        code = code[:st] + (" " * (end - st)) + code[end:]
    return code


def paren_spans(code: str) -> list:
    """阻塞调用的整段区间（覆盖 move || {} 与 move || expr 两种闭包）。"""
    spans = []
    for m in BLOCKING_RE.finditer(code):
        start = m.end() - 1
        depth = 0
        for i in range(start, len(code)):
            if code[i] == "(":
                depth += 1
            elif code[i] == ")":
                depth -= 1
                if depth == 0:
                    spans.append((start, i + 1))
                    break
    return spans


def async_fn_spans(code: str) -> list:
    spans = []
    for m in ASYNC_FN_RE.finditer(code):
        brace = code.find("{", m.end())
        if brace < 0:
            continue
        spans.append((brace, match_brace(code, brace) + 1, m.group(1)))
    return spans


def inside(pos: int, spans) -> bool:
    return any(a <= pos < b for a, b, *_ in spans)


def analyse(sources: dict) -> dict:
    """对 {相对路径: 源码} 做判据。返回违例 / 微 IO 计数 / 扫描统计。"""
    violations = []
    micro = Counter()
    n_async_fn = 0
    n_fs_total = 0
    n_blocking = 0

    for rel, raw in sorted(sources.items()):
        code = production_segment(raw)
        if "std::fs::" not in code:
            continue
        fns = async_fn_spans(code)
        blocks = paren_spans(code)
        n_async_fn += len(fns)
        n_blocking += len(blocks)
        for m in FS_RE.finditer(code):
            n_fs_total += 1
            pos = m.start()
            if not inside(pos, fns):
                continue  # 同步函数 / 已在阻塞池的辅助函数：不在本判据范围
            if inside(pos, blocks):
                continue  # 已在 spawn_blocking / fs::blocking 闭包内：合规
            meth = m.group(1)
            line = code.count("\n", 0, pos) + 1
            owner = next((name for a, b, name in fns if a <= pos < b), "?")
            if meth in HEAVY:
                violations.append(f"{rel}:{line} [{owner}] std::fs::{meth} —— 重 IO 必须进 blocking 池")
            elif meth in MICRO:
                micro[(rel, owner, meth)] += 1
            else:
                violations.append(f"{rel}:{line} [{owner}] std::fs::{meth} —— 未登记方法（fail-closed）")

    found = Counter(micro)
    allow = Counter(MICRO_ALLOWLIST)
    for (rel, owner, meth), n in sorted((found - allow).items()):
        if (rel, owner, meth) not in MICRO_ALLOWLIST:
            violations.append(
                f"{rel} [{owner}] std::fs::{meth} ×{n} —— 未登记的微 IO 调用点："
                "元数据级快操作才能登记进 MICRO_ALLOWLIST，读内容/递归请进 blocking 池"
            )
        else:
            violations.append(
                f"{rel} [{owner}] std::fs::{meth} 超出登记数（登记 "
                f"{MICRO_ALLOWLIST[(rel, owner, meth)]} 处，实际 {found[(rel, owner, meth)]} 处）"
                "——新增调用请同步 allowlist"
            )
    stale = sorted((allow - found).items())

    return {
        "violations": violations,
        "stale": stale,
        "micro": found,
        "files": len(sources),
        "async_fns": n_async_fn,
        "fs_calls": n_fs_total,
        "blocking": n_blocking,
    }


def surface_problems(stats: dict) -> list:
    problems = []
    if stats["files"] < MIN_FILES:
        problems.append(f"只扫到 {stats['files']} 个 .rs（预期 ≥{MIN_FILES}）——扫描路径变了？")
    if stats["async_fns"] < MIN_ASYNC_FNS:
        problems.append(
            f"只提取到 {stats['async_fns']} 个 async fn（预期 ≥{MIN_ASYNC_FNS}）——提取塌空"
        )
    if stats["fs_calls"] < MIN_FS_CALLS:
        problems.append(
            f"生产段只扫到 {stats['fs_calls']} 处 std::fs（预期 ≥{MIN_FS_CALLS}）——判据可能失效"
        )
    return problems


def wiring_problems(root: Path) -> list:
    """[4] 出口 / 行为判据 / 文档 / 接线：守卫存在 ≠ 守卫有效。"""
    problems = []
    outlet = root / "crates/panel-os/src/fs.rs"
    if not outlet.is_file():
        problems.append("出口文件 crates/panel-os/src/fs.rs 不存在")
    else:
        prod = production_segment(outlet.read_text(encoding="utf-8"))
        if "pub async fn blocking" not in prod or "tokio::task::spawn_blocking(f)" not in prod:
            problems.append("出口缺 `pub async fn blocking` 或没转发 spawn_blocking——改成空实现会恒绿")

    task_lib = root / "crates/panel-task/src/lib.rs"
    if not task_lib.is_file() or "timeout_fires_when_heavy_io_is_offloaded" not in task_lib.read_text(
        encoding="utf-8"
    ):
        problems.append("缺 timeout_fires_when_heavy_io_is_offloaded（超时假象没有行为判据）")

    lib_doc = root / "crates/panel-api/src/lib.rs"
    if not lib_doc.is_file() or "ci/check_sync_io.py" not in lib_doc.read_text(encoding="utf-8"):
        problems.append("crate 根同步 IO 约定没写清判据来源（散文约定没有门禁兜底）")

    mk = root / "Makefile"
    if not mk.is_file() or "ci/check_sync_io.py" not in mk.read_text(encoding="utf-8"):
        problems.append("make guards 未调用本守卫（守卫存在≠在跑）")
    return problems


def main() -> int:
    sources = {}
    for d in SCAN_DIRS:
        for f in sorted((ROOT / d).rglob("*.rs")):
            if f.is_file() and not f.name.endswith("tests.rs"):
                sources[str(f.relative_to(ROOT))] = f.read_text(encoding="utf-8")

    stats = analyse(sources)

    print("== [1] 扫描面自检（空集恒真防护） ==")
    surface = surface_problems(stats)
    for p in surface:
        print(f"  ✗ {p}")
    if not surface:
        print(
            f"  ✓ 扫描 {stats['files']} 个生产 .rs、{stats['async_fns']} 个 async fn、"
            f"{stats['blocking']} 个阻塞闭包、{stats['fs_calls']} 处 std::fs"
        )

    print("== [2] async 上下文不得直调重 IO（违例数 == 0） ==")
    for v in stats["violations"]:
        print(f"  ✗ {v}")
    if not stats["violations"]:
        print("  ✓ 重 IO 全部位于 blocking 池，微 IO 全部已具名登记")

    print(f"== [3] 微 IO 具名 allowlist（{len(MICRO_ALLOWLIST)} 条调用点） ==")
    for (rel, owner, meth), n in stats["stale"]:
        print(f"  ✗ {rel} [{owner}] std::fs::{meth} ×{n} —— 已不存在，删除该陈旧条目")
    if not stats["stale"]:
        print("  ✓ 无陈旧条目（每条登记都对应现存调用点）")

    print("== [4] 出口 / 行为判据 / 文档 / 接线 ==")
    wiring = wiring_problems(ROOT)
    for p in wiring:
        print(f"  ✗ {p}")
    if not wiring:
        print("  ✓ 出口转发 spawn_blocking、超时行为测试与文档/接线齐全")

    if surface or stats["violations"] or stats["stale"] or wiring:
        print("✗ check_sync_io：同步重 IO 门禁未通过")
        return 1
    print("PASS：async 上下文重 IO 全部卸载、微 IO 已具名登记、出口与超时行为判据齐全")
    return 0


# ── 负向对照（--self-test） ──────────────────────────────────────────────────
HEAVY_BAD = """
async fn copy_db() {
    std::fs::copy(a, b).unwrap();
}
"""
HEAVY_OK = """
async fn copy_db() {
    panel_os::fs::blocking(move || std::fs::copy(a, b)).await;
}
"""
MICRO_REGISTERED = """
async fn ensure_dir() {
    std::fs::create_dir_all(p).unwrap();
}
"""
MICRO_UNKNOWN = """
async fn peek() {
    std::fs::read_dir(p).unwrap();
}
"""


def selftest() -> int:
    failures = []
    saved = dict(MICRO_ALLOWLIST)
    try:
        # ① 重 IO 裸调必红；同位置包进 blocking 闭包不红
        bad = analyse({"x.rs": HEAVY_BAD})
        if not any("重 IO 必须进 blocking 池" in v for v in bad["violations"]):
            failures.append("async 里裸调 std::fs::copy 没有判红")
        ok = analyse({"x.rs": HEAVY_OK})
        if ok["violations"]:
            failures.append("已在 blocking 闭包内的重 IO 被误判")

        # ② 未登记微 IO 必红；登记后不红
        unreg = analyse({"x.rs": MICRO_UNKNOWN})
        if not any("未登记的微 IO 调用点" in v for v in unreg["violations"]):
            failures.append("未登记的微 IO 调用点没有判红")
        MICRO_ALLOWLIST.clear()
        MICRO_ALLOWLIST[("x.rs", "ensure_dir", "create_dir_all")] = 1
        reg = analyse({"x.rs": MICRO_REGISTERED})
        if reg["violations"]:
            failures.append("已登记的微 IO 仍被判红")

        # ③ 陈旧条目必红（登记了但代码里没有）
        stale = analyse({"x.rs": HEAVY_OK})
        if not stale["stale"]:
            failures.append("陈旧的微 IO allowlist 条目没有被判出")

        # ④ 空扫描面必红（三条下限都要触发）
        empty = surface_problems(analyse({}))
        if len(empty) < 3:
            failures.append("空扫描面没有触发扫描面下限（判据会退化成恒绿）")
    finally:
        MICRO_ALLOWLIST.clear()
        MICRO_ALLOWLIST.update(saved)

    print("== 负向对照（判据必须能红） ==")
    if failures:
        for f in failures:
            print(f"  ✗ {f}")
        print("FAIL：自检失败——主判据对上述变异不敏感，等于恒绿")
        return 1
    print("  ✓ 重 IO 裸调必红 / blocking 内不误报 / 未登记微 IO 必红 / 陈旧条目必红 / 空扫描面必红")
    print("PASS：五条负向对照均符合预期，主判据有效")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv[1:]:
        sys.exit(selftest())
    sys.exit(main())
