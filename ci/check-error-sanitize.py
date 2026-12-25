#!/usr/bin/env python3
"""外部命令输出回显前必须过 panel_core::sanitize（production-readiness §3.3 P1）。

## 为什么
`PanelError::Command` / `ConfigInvalid` 的 detail 同时经两条路回到 API 客户端：
`Display` 拼进 message、error.rs 拼进 detail.stderr/detail.output。nginx -t /
certbot / tar / psql 的 stderr 会携带面板校验临时目录、ACME 账户邮箱与账户 ID。
脱敏只能发生在**构造侧**（到 API 边界时 message 已拼好），所以钉构造点。

## 判据（两条硬判据，不再维护总量账本）
1. **违例数 == 0**：构造块内引用 `stderr`/`stdout` 的，必须同块调用
   `sanitize::stderr` / `sanitize::external_output`；未接线且不在具名豁免里 ⇒ 判红。
2. **扫描面非空**：文件数 / 构造点数 / 引用外部输出的构造点数 / sanitize 调用数
   低于下限即判红（正则或目录失效时不会退化成「零条构造点 ⇒ 全绿」）。

## 具名豁免（取代原来的 TOTAL_PIN / SANITIZE_PIN）
确需把外部输出原样回显的构造点，必须按 **(文件, 所在函数)** 登记并写明理由；
不登记就是违例，登记了但代码里已不存在 ⇒ 判红（防陈旧条目掩盖漂移）。
原先的 `TOTAL_PIN` / `SANITIZE_PIN` 是**总量记账**：每次无关改动都要回来改常量，
且一旦被顺手改成实得值，判据就退化成统计。现在只保留「违例 0 + 扫描面非空」。

## 构造块识别
从关键字后的第一个 `{` 做括号配对提取块文本。match 模式（`{ bin, detail }`）
不含 `detail:` 字段赋值，天然不计为构造点。测试段与注释先抹空（保留偏移）。

## 负向对照
`--self-test` 用合成源码逐条验证：已脱敏不报、未脱敏必报、豁免条目生效且不陈旧、
空扫描面必红。CI 里与主判据一起跑。

用法：python3 ci/check-error-sanitize.py [--self-test]
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CRATES = ROOT / "crates"

# 扫描面下限（当前：144 文件 / 103 构造点 / 43 处引用外部输出 / 52 处 sanitize）。
# 只作「判据失效」兜底，不随无关改动变化——构造点增加不需要动这里。
MIN_FILES = 100
MIN_POINTS = 60
MIN_EXTERNAL = 20
MIN_SANITIZE = 20

HEAD = re.compile(r"(?:PanelError::)?(Command|ConfigInvalid)\s*\{")
FIELD = re.compile(r"\bdetail\s*:")
EXTERNAL = re.compile(r"\b(stderr|stdout)\b")
SANITIZED = re.compile(r"\bsanitize::(stderr|external_output)\b")
FN = re.compile(r"(?<![A-Za-z0-9_])fn\s+([A-Za-z0-9_]+)\s*[(<]")

# 具名豁免：(仓库相对路径, 所在函数) → 理由。
# 当前为空——103 个构造点里引用外部输出的 43 处全部已接线 sanitize。
EXEMPT = {}


def strip_comments(line: str) -> str:
    """剥离行尾 // 注释（引号感知，避免误截字符串里的 //）。"""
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


def prod_text_str(raw: str) -> str:
    """生产段：剥注释 + 砍 #[cfg(test)] 起的整段（与 ci/strip_tests.py 同约定）。"""
    lines = raw.splitlines()
    cut = len(lines)
    for i, l in enumerate(lines):
        if l.strip().startswith("#[cfg(test)]"):
            cut = i
            break
    return "\n".join(strip_comments(l) for l in lines[:cut])


def extract_block(text: str, brace_at: int) -> str:
    """从 `{` 位置做括号配对，返回整块文本（含首尾括号）。"""
    depth = 0
    for i in range(brace_at, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[brace_at : i + 1]
    return text[brace_at:]  # 不配平（语法错误会被 cargo 先拦住）


def fn_at(code: str, pos: int) -> str:
    """pos 所在的最内层函数名（用于白名单的「文件 + 函数」定位）。"""
    best = ("<file-scope>", len(code) + 1)
    for m in FN.finditer(code):
        brace = code.find("{", m.end())
        if brace < 0 or brace > pos:
            continue
        semi = code.find(";", m.end())
        if 0 <= semi < brace:
            continue  # trait 声明
        end = extract_block_end(code, brace)
        if brace <= pos < end and end < best[1]:
            best = (m.group(1), end)
    return best[0]


def extract_block_end(code: str, brace_at: int) -> int:
    depth = 0
    for i in range(brace_at, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(code)


def analyse(sources: dict) -> dict:
    """对 {相对路径: 源码} 做判据。返回违例 / 未用豁免 / 统计。"""
    violations = []
    used_exempt = set()
    total = external = sanitize_calls = 0

    for rel, raw in sorted(sources.items()):
        text = prod_text_str(raw)
        sanitize_calls += len(SANITIZED.findall(text))
        for m in HEAD.finditer(text):
            brace = text.index("{", m.start())
            block = extract_block(text, brace)
            if not FIELD.search(block):
                continue  # match 模式 / 非构造
            total += 1
            if not EXTERNAL.search(block):
                continue
            external += 1
            if SANITIZED.search(block):
                continue
            owner = fn_at(text, m.start())
            if (rel, owner) in EXEMPT:
                used_exempt.add((rel, owner))
                continue
            line = text[: m.start()].count("\n") + 1
            violations.append(f"{rel}:{line} [{owner}] 引用 stderr/stdout 但未过 sanitize")

    stale = [k for k in EXEMPT if k not in used_exempt]
    return {
        "violations": violations,
        "stale": stale,
        "files": len(sources),
        "points": total,
        "external": external,
        "sanitize": sanitize_calls,
    }


def surface_problems(stats: dict) -> list:
    problems = []
    if stats["files"] < MIN_FILES:
        problems.append(f"只扫到 {stats['files']} 个 .rs（下限 {MIN_FILES}）——疑似扫错目录")
    if stats["points"] < MIN_POINTS:
        problems.append(f"构造点只有 {stats['points']} 个（下限 {MIN_POINTS}）——正则/目录失效？")
    if stats["external"] < MIN_EXTERNAL:
        problems.append(
            f"引用外部输出的构造点只有 {stats['external']} 个（下限 {MIN_EXTERNAL}）——判据可能失效"
        )
    if stats["sanitize"] < MIN_SANITIZE:
        problems.append(
            f"sanitize 调用只有 {stats['sanitize']} 处（下限 {MIN_SANITIZE}）——sanitize 被改名/移走？"
        )
    return problems


def audit_redaction_problems() -> list:
    """审计 detail 脱敏（2026-12-19 复盘 S1）：append-only 的唯一写入口必须先脱敏。"""
    problems = []
    routes = CRATES / "panel-api" / "src" / "routes.rs"
    if not routes.is_file():
        return [f"{routes} 不存在——审计脱敏判据前提不成立"]
    text = routes.read_text(encoding="utf-8")
    if "pub async fn audit_actor(" not in text:
        return ["routes.rs 找不到 audit_actor 定义（判据塌成空）"]
    astart = text.index("pub async fn audit_actor(")
    if "redact_audit_detail(detail_json)" not in text[astart : astart + 1600]:
        problems.append("audit_actor 未调用 redact_audit_detail——审计 detail 可能明文落库")
    redact_mod = CRATES / "panel-api" / "src" / "audit_redact.rs"
    if not redact_mod.is_file() or "pub fn redact_audit_detail(" not in redact_mod.read_text(
        encoding="utf-8"
    ):
        problems.append("panel-api::audit_redact 缺少审计 detail 脱敏函数")
    lib = CRATES / "panel-api" / "src" / "lib.rs"
    if not lib.is_file() or "pub mod audit_redact;" not in lib.read_text(encoding="utf-8"):
        problems.append("panel-api/lib.rs 未声明 audit_redact 模块（脱敏不会被编译）")
    return problems


def main() -> int:
    if not CRATES.is_dir():
        print(f"FAIL：找不到 {CRATES}（不能静默跳过）")
        return 1

    files = sorted(
        p
        for p in CRATES.rglob("*.rs")
        if "target" not in p.parts and p.stem != "tests" and not p.stem.endswith("_tests")
    )
    sources = {str(p.relative_to(ROOT)): p.read_text(encoding="utf-8") for p in files}
    stats = analyse(sources)

    print("== [1] 扫描面自检（空集恒真防护） ==")
    surface = surface_problems(stats)
    for p in surface:
        print(f"  ✗ {p}")
    if not surface:
        print(
            f"  ✓ {stats['files']} 个文件 / {stats['points']} 个构造点 / "
            f"{stats['external']} 处引用外部输出 / {stats['sanitize']} 处 sanitize"
        )

    print("== [2] 违例数 == 0 ==")
    for v in stats["violations"]:
        print(f"  ✗ {v}")
    if not stats["violations"]:
        print("  ✓ 携带外部 stderr/stdout 的构造点全部已接线 sanitize")

    print(f"== [3] 具名豁免清单（{len(EXEMPT)} 条） ==")
    for (rel, fn), reason in EXEMPT.items():
        if not reason.strip():
            print(f"  ✗ {rel}::{fn} 豁免缺理由")
    for rel, fn in stats["stale"]:
        print(f"  ✗ {rel}::{fn} 已不存在——删除该陈旧豁免条目")
    if not stats["stale"] and all(r.strip() for r in EXEMPT.values()):
        print("  ✓ 无陈旧豁免条目" if EXEMPT else "  ✓ 无豁免条目（全部构造点均已接线）")

    redaction = audit_redaction_problems()
    for p in redaction:
        print(f"  ✗ {p}")
    if not redaction:
        print("== [4] 审计 detail 脱敏 ==")
        print("  ✓ audit_actor → redact_audit_detail（panel-api::audit_redact）")

    bad = surface or stats["violations"] or stats["stale"] or redaction
    bad = bad or any(not r.strip() for r in EXEMPT.values())
    if bad:
        print("FAIL：error-sanitize 门禁未通过")
        return 1
    print("PASS：违例 0、扫描面正常、豁免清单无陈旧条目")
    return 0


# ── 负向对照（--self-test） ──────────────────────────────────────────────────
OK_CASE = """
fn clean() -> Result<()> {
    Err(PanelError::Command { bin, detail: sanitize::stderr(&e) })
}
"""
BAD_CASE = """
fn dirty() -> Result<()> {
    Err(PanelError::Command { bin, detail: e.stderr })
}
"""
EXEMPT_CASE = """
fn exempted() -> Result<()> {
    Err(PanelError::ConfigInvalid { detail: e.stdout })
}
"""


def selftest() -> int:
    failures = []

    def run(sources, exempt):
        global EXEMPT
        saved, EXEMPT = EXEMPT, exempt
        try:
            return analyse(sources)
        finally:
            EXEMPT = saved

    ok = run({"x.rs": OK_CASE}, {})
    if ok["violations"] or ok["stale"]:
        failures.append("已接线 sanitize 的构造点被误报")
    if ok["points"] != 1 or ok["external"] != 1 or ok["sanitize"] != 1:
        failures.append("统计口径不符（points/external/sanitize 应各为 1）")

    bad = run({"x.rs": BAD_CASE}, {})
    if not any("dirty" in v for v in bad["violations"]):
        failures.append("未脱敏的 stderr 构造点没有判红")

    exempt = run({"x.rs": EXEMPT_CASE}, {("x.rs", "exempted"): "自检：豁免生效"})
    if exempt["violations"]:
        failures.append("已登记的具名豁免仍被判红")

    stale = run({"x.rs": OK_CASE}, {("x.rs", "no_such_fn"): "自检：陈旧条目"})
    if not stale["stale"]:
        failures.append("陈旧豁免条目没有被判出")

    empty = surface_problems(run({}, {}))
    if len(empty) < 4:
        failures.append("空扫描面没有触发扫描面下限（判据会退化成恒绿）")

    print("== 负向对照（判据必须能红） ==")
    if failures:
        for f in failures:
            print(f"  ✗ {f}")
        print("FAIL：自检失败——主判据对上述变异不敏感，等于恒绿")
        return 1
    print("  ✓ 已脱敏不报 / 未脱敏必报 / 豁免生效 / 陈旧条目判红 / 空扫描面判红")
    print("PASS：五条负向对照均符合预期，主判据有效")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv[1:]:
        sys.exit(selftest())
    sys.exit(main())
