#!/usr/bin/env python3
"""禁止 `routes/` 生产段出现 `.expect(` / `panic!(` / `unreachable!(` / `.unwrap()`。

## 为什么
release profile 已钉 `panic = "abort"`（见 `check-release-panic.sh`）：
任何生产路径上的 `panic!` / `unreachable!` / `.unwrap()` 都会让**整个面板进程
立即退出**，等价于把一次可恢复的 500 升级成服务不可用。测试段（`#[cfg(test)]`
后的 `mod tests`）里这些是合法的，必须剔除——否则「测试自持实现」会让守卫
恒绿（见本仓 §验证门禁 §恒绿守卫四类）。

## 判据（三类恒绿防护）
1. 扫到的 routes/*.rs 文件数低于阈值 ⇒ 判失败（不是"没问题"）。
2. 全仓一次都没见到 `ApiError::new(10999`（内部错误构造点）⇒ 检查对象已不存在，
   判失败，避免"规则还在、代码已不按它写"的假覆盖。
3. **测试模块与注释不算**：`strip_test_module` 砍掉第一个顶格
   `#[cfg(test)] mod tests` 起的整段（与 `check_lock_unwrap.py` 同款口径）；
   注释（整行或行尾）跳过——说明文字里提到 `expect` 是正常的。行尾注释用
   **引号感知**的剥离（与 `check_lock_unwrap.py` 的 `code_part` 共用实现思路），
   避免把字符串里的 `//` 当注释造成漏检。

## 例外
- `crates/panel-api/src/routes/` 之外的目录不在扫描范围（生产入口 handler 全在此）。
- 字符串字面量内的 `.expect(` 字面文本不算（引号感知剥离会保留字符串体，
  但 `expect(` 不会出现在合法字符串里；若出现说明代码已漂移，判红让人回查）。
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROUTES = ROOT / "crates" / "panel-api" / "src" / "routes"
MIN_FILES = 8  # routes/ 目录至少 8 个 .rs（当前 12），低于视为扫错目录

# 四类运行期 panic 模式：
#   `.expect(`   — 对 Result/Option 的强制取值
#   `panic!(`    — 显式 panic
#   `unreachable!(` — 不可达分支（控制流漂移即 abort）
#   `.unwrap()`   — 对 Result/Option 的裸 unwrap
BAD = re.compile(r"\.expect\(|panic!\(|unreachable!\(|\.unwrap\(\)")
SENTINEL = "ApiError::new(10999"


def code_part(line: str) -> str:
    """去掉行尾注释，保留引号内的内容（与 check_lock_unwrap.py 同款状态机）。

    朴素 `line.split("//")` 会把 `"a//b"` 这类字符串截断，漏检它后面的代码；
    这里用极小状态机（只认 `"` `'` 与反斜杠转义）跟踪是否在字符串里。
    """
    quote = ""
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "/" and i + 1 < len(line) and line[i + 1] == "/":
            return line[:i]
        i += 1
    return line


def strip_test_module(text: str) -> str:
    """砍掉第一个顶格 `#[cfg(test)]` + `mod tests` 起的整段。

    约定：测试模块放文件末尾且顶格书写（全仓现状如此）。这样既不用做括号配对，
    也不会误伤写在某个函数上的 `#[cfg(test)]`。与 `check_lock_unwrap.py` 同款。
    """
    m = re.search(r"^#\[cfg\(test\)\]\s*\n\s*mod\s+\w+\s*\{", text, re.M)
    return text[: m.start()] if m else text


def is_whole_test_file(name: str) -> bool:
    """整个文件都是测试（文件名以 _tests / _test / tests.rs 结尾）⇒ 全跳过。

    routes/ 下既有 `mod tests` 内嵌在 handler 文件末尾的（auth.rs / backups/*.rs …），
    也有**独立测试文件**（`tests.rs` / `kind_tests.rs` / `last_applied_tests.rs`）。
    后者的每一行都在测试语境里，guard 必须整体豁免，否则把测试里的合法
    `unwrap` 当生产段误判红。
    """
    base = name[:-3] if name.endswith(".rs") else name
    return base == "tests" or base.endswith("_tests") or base.endswith("_test")


def main() -> int:
    if not ROUTES.is_dir():
        print(f"FAIL：找不到 {ROUTES}（不能静默跳过）")
        return 1

    files = sorted(ROUTES.rglob("*.rs"))
    if len(files) < MIN_FILES:
        print(f"FAIL：只扫到 {len(files)} 个 .rs（阈值 {MIN_FILES}）——疑似扫错目录")
        return 1

    hits = []
    saw_sentinel = False
    scanned_prod = 0
    for f in files:
        text = f.read_text(encoding="utf-8", errors="replace")
        if SENTINEL in text:
            saw_sentinel = True
        if is_whole_test_file(f.name):
            continue  # 整个文件都是测试语境，全跳过
        body = strip_test_module(text)
        scanned_prod += 1
        for i, line in enumerate(body.splitlines(), 1):
            code = code_part(line)
            if not code.strip():
                continue
            if BAD.search(code):
                hits.append((f.name, i, line.strip()))

    if scanned_prod < MIN_FILES:
        print(f"FAIL：生产段只扫到 {scanned_prod} 个文件（阈值 {MIN_FILES}）——疑似扫错目录")
        return 1

    print(f"== routes 生产段 panic 守卫 ==（扫过 {scanned_prod} 个生产段 .rs）")

    if not saw_sentinel:
        print(f"FAIL：全 routes 没有一处 `{SENTINEL}` —— 检查对象已不存在，本守卫失去意义")
        return 1

    if hits:
        print(f"  ✗ 发现 {len(hits)} 处生产段 .expect(/panic!/unreachable!/.unwrap()：")
        for name, ln, src in hits[:20]:
            print(f"    routes/{name}:{ln}: {src}")
        if len(hits) > 20:
            print(f"    …… 其余 {len(hits) - 20} 处省略")
        return 1

    print("  ✓ routes/ 生产段无运行期 panic（.expect/panic!/unreachable!/.unwrap）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
