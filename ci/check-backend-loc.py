#!/usr/bin/env python3
"""后端单文件行数门禁（**生产段**口径，测试段不计）。

## 为什么需要它
前端早有 `.vue ≤ 1117 / .ts ≤ 500`（ci/check-frontend-loc.sh），后端此前没有任何
等价物，于是 `routes/backups.rs` 涨到 3440 行（生产段 2232）、`crates/panel-os/src/traits.rs`
3139 行（生产段 2626）、`crates/panel-os/src/linux/containers.rs` 2379 行（生产段 2372）。大文件的具体代价与前端同源：

  · 改一处要读完整个文件，回归面不可控；
  · 一个关注点（计划 CRUD / 产物 / 恢复 / 远端）散在同一文件里，职责边界靠记忆；
  · 测试段越堆越长，正常改动也容易被"顺手"塞进已经过大的文件。

## 口径（为什么只算生产段）
只数**生产段**行数：测试代码不计。理由与前端「不逼人删测试」一致——把测试算进
上限会奖励"删断言"而不是"拆文件"。常见布局下等价于「首个 `#[cfg(test)]` 之前的
行数」；但**不能真的用 `split("#[cfg(test)]")` 一刀切**：`crates/panel-os/src/linux/containers.rs`
的 `#[cfg(test)]` 在 1505 行、其后仍有近 900 行生产代码，`panel-api/src/routes/settings.rs`
/ `routes.rs` 的 `#[cfg(test)]` 也写在文件**中段**（测试专用常量）。一刀切会把后面的
生产代码一起切掉 ⇒ 一个巨大文件只要在开头放一行 `#[cfg(test)]` 就能骗过门禁。
故这里用**括号配对**整段剥离每个 `#[cfg(test)]` 项（结构体/函数/`use …;` 三种形态），
与 ci/check_key_hygiene.py 的 `strip_cfg_test_blocks` 同款语义。

测试专用文件（`tests.rs` / `*_tests.rs` 与 `tests/` 目录）整体豁免：它们每一行都在
测试语境里，计进去只会逼人拆测试。

## 当前阈值与收紧路径
`PROD_MAX = 2650`：

  · 当前生产段最大值是 `crates/panel-os/src/traits.rs` 2626 行。阈值必须 ≥ 它，
    否则接入当天恒红——恒红会淹没真失败，比没有门禁更糟（前端
    check-frontend-loc.sh 的注释里已写明这条教训）。
  · 2650 仍**低于**本轮触发本门禁的 `routes/backups.rs`（3440 行；生产段 2232 已按
    关注点拆成 plans / artifacts / restore / remote 四个子模块），即"低于拆分前的最大值"。

收紧路径（每步只压到「当时生产段最大 + 少量余量」，拆完再压，不做一次性理想值）：
  1. 拆 `crates/panel-os/src/traits.rs`（2626）→ 候选 `PROD_MAX = 2400`
     （届时最大是 `crates/panel-os/src/linux/containers.rs` 2372）；
  2. 拆 `linux/containers.rs`（2372）→ 候选 `PROD_MAX = 2120`
     （届时最大是 `linux/providers/webserver.rs` 2095）；
  3. 拆 `providers/webserver.rs`（2095）与 `providers/databases.rs`（1696）
     → 候选 `PROD_MAX = 1720`；
  4. 拆 `routes/databases.rs`（1557）与 `routes/apps.rs`（1342）
     → 候选 `PROD_MAX = 1380`，之后按同一节奏逼近 1000。
**只涨不降的上限等于没上限**：任何一次拆分后都必须回来把 `PROD_MAX` 调小。

## 判据与恒绿防护
1. 超限文件逐个点名（文件、生产段行数、上限、超出量）；
2. 扫描面下限 `MIN_FILES`：扫到的文件太少 ⇒ 路径/遍历写坏，判红而不是"全部通过"；
3. 活性自检：必须**真的剥过**至少一个测试块（`stripped_any`），否则括号配对写坏时
   会静默把测试段算进生产段——那只会让门禁更严，但也说明口径已漂移；
4. `--self-test` 负向对照（与 check-route-auth.py / check_sync_io.py 同款）：用合成源码
   验证 ①超限必红 ②测试段不计 ③中段 `#[cfg(test)]` 不得把后面的生产代码藏掉
   ④`use …;` 形态只丢自己那行；任一变异没按预期判红即失败。

用法：python3 ci/check-backend-loc.py [仓库根目录] [--self-test]
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if len(sys.argv) > 1 and not sys.argv[1].startswith("--"):
    ROOT = Path(sys.argv[1])
SELF_TEST = "--self-test" in sys.argv

# 见模块文档「当前阈值与收紧路径」：2626（traits.rs 生产段）+ 24 余量。
PROD_MAX = 2650
MIN_FILES = 60

CFG_TEST_RE = re.compile(r"^\s*#\[cfg\(test\)\]")
NO_BLOCK_ITEM_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:use|mod|static|const)\b")
STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"')
CHAR_RE = re.compile(r"'(?:\\.|[^'\\])'")


def strip_literals(line: str) -> str:
    """把字符串/字符字面量抹成空串，避免里面的花括号干扰括号配对。"""
    return CHAR_RE.sub("''", STRING_RE.sub('""', line))


def production_line_count(text: str) -> tuple:
    """返回 (生产段行数, 是否剥过测试块)。口径见模块文档。"""
    lines = text.splitlines()
    n = len(lines)
    kept = 0
    stripped = False
    i = 0
    while i < n:
        if CFG_TEST_RE.match(lines[i]):
            stripped = True
            j = i + 1
            # 跳过紧随其后的其它属性行与注释/空行（`#[cfg(test)]` 常与 `#[allow]` 同注一项）
            while j < n and (lines[j].strip() == "" or lines[j].lstrip().startswith("#[")
                             or lines[j].lstrip().startswith("//")):
                j += 1
            if j >= n:
                break
            first = strip_literals(lines[j])
            if "{" not in first and (";" in first or NO_BLOCK_ITEM_RE.match(lines[j])):
                # 无块项（`#[cfg(test)] use super::*;` / `mod tests;` / 单行 const）：
                # 只丢被注解的这一行，后面的生产代码必须保留。
                i = j + 1
                continue
            depth = 0
            k = j
            while k < n:
                code = strip_literals(lines[k])
                depth += code.count("{") - code.count("}")
                k += 1
                if depth <= 0:
                    break
            i = k
            continue
        kept += 1
        i += 1
    return kept, stripped


def is_test_file(p: Path) -> bool:
    name = p.name
    return name == "tests.rs" or name.endswith("_tests.rs")


def scan_files(root: Path) -> list:
    out = []
    for f in sorted((root / "crates").rglob("*.rs")):
        if not f.is_file():
            continue
        rel = f.relative_to(root)
        if "target" in rel.parts:
            continue
        # 集成测试目录（crates/*/tests/**）与测试专用文件整体豁免。
        if "tests" in rel.parts or is_test_file(f):
            continue
        out.append(f)
    return out


def over_limit(counts: dict, limit: int) -> list:
    return sorted(((rel, n) for rel, n in counts.items() if n > limit),
                  key=lambda t: (-t[1], t[0]))


def run_self_test() -> int:
    """负向对照：任何一条不按预期都必须失败。"""
    big = "\n".join(f"fn prod_{i}() {{}}" for i in range(1))

    def synth(prod_lines: int, test_lines: int, mid_cfg: str = "", after: int = 0) -> str:
        parts = [f"fn production_{i}() {{}}" for i in range(prod_lines)]
        if test_lines:
            parts.append("#[cfg(test)]")
            parts.append("mod tests {")
            parts.extend(f"    #[test] fn t{i}() {{}}" for i in range(test_lines))
            parts.append("}")
        if mid_cfg:
            parts.append(mid_cfg)
        parts.extend(f"fn later_{i}() {{}}" for i in range(after))
        return "\n".join(parts)

    failures = []

    def expect(name, text, want_count, want_stripped):
        got, stripped = production_line_count(text)
        if got != want_count or stripped != want_stripped:
            failures.append(f"{name}: 期望 ({want_count}, {want_stripped})，实得 ({got}, {stripped})")

    # ① 测试段不计：30 行生产 + 500 行测试 ⇒ 生产段仍是 30
    expect("测试段不计", synth(30, 500), 30, True)
    # ② 超限判红：2700 行生产（无测试段）必须被点名
    counts = {"synthetic/big.rs": production_line_count(synth(2700, 0))[0]}
    if not over_limit(counts, PROD_MAX):
        failures.append("超限判红: 2700 行必须被判红")
    # ③ 中段 `#[cfg(test)]` 不得把后面的生产代码藏掉：
    #    100 + 1 行测试项 + 800 行生产 ⇒ 生产段 ≈ 900，而不是 100
    text = synth(100, 0, mid_cfg="#[cfg(test)]\nuse super::*;", after=800)
    got, _ = production_line_count(text)
    if got != 900:
        failures.append(f"中段 cfg(test): 期望生产段 900，实得 {got}（一刀切会让大文件恒绿）")
    # ④ `mod tests;` 形态只丢自己那行
    text = "fn a() {}\n#[cfg(test)]\nmod tests;\nfn b() {}"
    got, stripped = production_line_count(text)
    if (got, stripped) != (2, True):
        failures.append(f"mod tests; 形态: 期望 (2, True)，实得 ({got}, {stripped})")
    # ⑤ 无测试段时 stripped 必须为 False（否则活性自检形同虚设）
    if production_line_count(big * 1)[1]:
        failures.append("无测试段文件不应报告 stripped=True")

    if failures:
        print("✗ check-backend-loc.py --self-test：负向对照未按预期判红")
        for f in failures:
            print(f"    {f}")
        return 1
    print("PASS：check-backend-loc.py 自检通过（超限必红 / 测试段不计 / 中段 cfg(test) 不藏代码）")
    return 0


def main() -> int:
    if SELF_TEST:
        return run_self_test()

    files = scan_files(ROOT)
    if len(files) < MIN_FILES:
        print(f"✗ 只扫到 {len(files)} 个后端 .rs（阈值 {MIN_FILES}）——路径或遍历写坏，"
              "门禁不能当作通过")
        return 1

    counts = {}
    stripped_any = False
    for f in files:
        text = f.read_text(encoding="utf-8", errors="replace")
        n, stripped = production_line_count(text)
        stripped_any = stripped_any or stripped
        counts[str(f.relative_to(ROOT))] = n

    if not stripped_any:
        print("✗ 一个测试块都没剥到——括号配对/属性识别写坏，口径已不可信")
        return 1

    bad = over_limit(counts, PROD_MAX)
    if bad:
        print(f"✗ 后端单文件行数超限（生产段 ≤ {PROD_MAX} 行，测试段不计）：")
        for rel, n in bad:
            print(f"    {rel}：生产段 {n} 行（上限 {PROD_MAX}，超 {n - PROD_MAX} 行）")
        print()
        print("  拆法：按关注点拆子模块（参照 routes/backups/ 的 plans / artifacts / restore / remote），")
        print("  测试跟着搬；拆分后**回落调小 PROD_MAX**——上限只涨不降，这条门禁就白写了。")
        return 1

    top = max(counts.items(), key=lambda kv: kv[1])
    print(f"PASS：{len(files)} 个后端生产段文件均在限额内"
          f"（生产段 ≤ {PROD_MAX} 行；最大 {top[0]} {top[1]} 行）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
