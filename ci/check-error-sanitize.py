#!/usr/bin/env python3
"""外部命令输出回显前必须过 panel_core::sanitize（production-readiness §3.3 P1）。

## 为什么
`PanelError::Command` / `ConfigInvalid` 的 detail 同时经两条路回到 API 客户端：
`Display` 拼进 message、error.rs 拼进 detail.stderr/detail.output。nginx -t /
certbot / tar / psql 的 stderr 会携带面板校验临时目录、ACME 账户邮箱与账户 ID。
脱敏只能发生在**构造侧**（到 API 边界时 message 已拼好），所以钉构造点。

## 判据（三类恒绿防护）
1. 生产代码里 `PanelError::Command {` / `ConfigInvalid {` 构造块总数 == TOTAL_PIN
   ——正则写错/目录挪走会静默空转，靠计数兜底；新增构造点会撞红，提醒接线。
2. 构造块内引用 `stderr`/`stdout` 的，必须同块调用 `sanitize` ——违例数 == 0。
3. `panel_core::sanitize` 调用数 == SANITIZE_PIN ——函数被改名/移走会判红而非假绿。

## 构造块识别
从关键字后的第一个 `{` 做括号配对提取块文本。match 模式（`{ bin, detail }`）
不含 `detail:` 字段赋值，天然不计为构造点。测试模块按 strip_tests 约定剥离；
注释按行剥离（说明文字提到 stderr 是正常的）。
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CRATES = ROOT / "crates"

# 钉死值（2026-11-18 更新：P1-7 SSH 端口改完 sshd -t 校验/回滚失败新增 1 个构造点
# 与 1 处 sanitize::stderr 调用；P2-10 ACME dns-01 新增 6 个构造点
# —— cloudflare.rs 5 处（token 查询/zone 查询/TXT 建删/残留清理，detail 走
# transport_err 只格式化 reqwest 错误、不含响应体）+ ssl.rs 1 处 certbot 失败
# 回显（已过 sanitize::external_output，白名单含 email 与 token），
# 另新增 2 处 sanitize 调用；
# 2026-11-18 自身可达性保护：main.rs 的 restart_panel_service 重启失败新增 2 个
# Command 构造点（退出码固定文案 / run_sync 的错误对象），detail 不含外部命令
# stderr/stdout，无需接线 sanitize）；
# 2026-11-19 数据库引擎扩展到 9 种：mongosh / redis-cli / clickhouse-client
# 三处命令失败构造点，detail 均已过 sanitize::stderr）；
# 2026-11-21 基线修复改写 drop-in + sshd -T 生效值复核：复核失败新增 1 个
# Command 构造点，detail 里的 sshd -T stderr 已过 sanitize::stderr（+1 调用）；
# 2026-12-02 校正：扫描实得 84，逐项核对 0 违例（新增的 2 个构造点均已接线
# sanitize）。此前钉值停在 82，门禁恒红——恒红与恒绿同样有害：红了以后没人再看）。
# 2026-12-03 校正：e70fcc2（容器 docker exec 接入终端）在 containers.rs 新增
# 1 个 Command 构造点，detail 是固定失败文案、不带外部 stderr/stdout，无需接线
# sanitize；扫描实得 85、sanitize 调用仍 46、0 违例。只更新账本，不放宽违例检查。
# 2026-12-07 公网访问「一次开启全自动」：+3 个构造点
#   · panel-os/tls.rs 的 issue_acme_with_hook（certbot 失败，detail 已过 external_output）
#   · panel-api/expose_acme.rs 的 switch_to_ca_cert 两处 nginx -t / reload 失败（detail 已过 stderr）
#   （2026-12-07 A+B：这两处随四步编排从 routes/expose.rs 搬到共享层，构造点数量不变）
# 扫描实得 88、sanitize 调用 49、0 违例；只更新账本，不放宽违例检查。
# 2026-12-11 终端升级进度直显：+2 个构造点
#   · panel-os/cmd.rs run_inherit 的 spawn 失败（detail 是 spawn 错误，不含外部命令输出）
#   · panel-cli/upgrade.rs 委托单元非 0 退出（detail 只有退出码 + 固定文案，输出已直接回显到终端）
# 扫描实得 90、sanitize 调用仍 49、0 违例；只更新账本，不放宽违例检查。
# 2026-12-11 面板自身 TLS（panel-cli/tls_serve.rs）：+7 个 ConfigInvalid 构造点
#   （读证书/读私钥/解析证书/空 CERTIFICATE/解析私钥/缺私钥块/证书私钥不匹配）。
#   detail 只含文件路径与 rustls/IO 错误，**不含外部命令 stderr/stdout**，无需
#   sanitize；且这些错误直接给部署者看（点名哪个文件不对），刻意不走脱敏。
# 2026-12-16 依赖升级（rustls provider 显式选择）：tls_serve.rs 的
#   builder_with_provider().with_safe_default_protocol_versions() 失败新增 1 个
#   ConfigInvalid 构造点，detail 只含 rustls 内部错误（协议版本初始化），
#   **不含外部命令 stderr/stdout**，无需接线 sanitize。扫描实得 99、sanitize
#   调用仍 50、0 违例；只更新账本，不放宽违例检查。
# 2026-12-19 模块复盘 P2：ufw restore_snapshot 回滚失败不再吞掉（firewall.rs +4 个
#   Command 构造点：panel_rule_numbers/delete_number 已分别带错误上下文、重放 ufw
#   非 0 退出走 sanitize::stderr（+1 调用）。前 3 处 detail 只嵌入底层 PanelError
#   的 Display，底层 Command 构造已脱敏、无裸外部输出）。扫描实得 103、sanitize
#   调用 51、0 违例；只更新账本，不放宽违例检查。
TOTAL_PIN = 103
# 2026-12-02 校正：实测 45 处（与上面新增构造点同一批接线），此前钉在 44 会让
# 门禁恒红。
# 2026-12-02 连通性自检：`test_connection` 把 ping 失败原因回显给前端前过
# `sanitize::external_output`（+1 → 46）。这条**必须**接线：psql/mysql 的 stderr
# 原样回显会带出主机名与连接串细节。
# 2026-12-07：公网访问自动证书新增 3 处接线（external_output 1 + stderr 2）→ 49。
# 2026-12-14：ufw 白名单迁移新增「default deny incoming」错误回显 → 50。
# 2026-12-19：ufw restore_snapshot 回滚重放规则非 0 退出回显接线 sanitize::stderr → 51。
# 2026-12-24：`/etc` 只读时 useradd 借 systemd-run 执行（bd04606），useradd 失败
#   回显接线 sanitize::stderr → 52（users.rs）。扫描构造点 103、违例 0；
#   只更新账本，不放宽违例检查——第 52 处是**新增的真实接线**，不是漏网。
SANITIZE_PIN = 52

HEAD = re.compile(r"(?:PanelError::)?(Command|ConfigInvalid)\s*\{")
FIELD = re.compile(r"\bdetail\s*:")
EXTERNAL = re.compile(r"\b(stderr|stdout)\b")
SANITIZED = re.compile(r"\bsanitize::(stderr|external_output)\b")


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


def prod_text(path: Path) -> str:
    """生产段：剥注释 + 砍 #[cfg(test)] 起的整段（与 ci/strip_tests.py 同约定）。"""
    lines = path.read_text(encoding="utf-8").splitlines()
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
                return text[brace_at:i + 1]
    return text[brace_at:]  # 不配平（语法错误会被 cargo 先拦住）


def main() -> int:
    if not CRATES.is_dir():
        print(f"FAIL：找不到 {CRATES}（不能静默跳过）")
        return 1

    files = sorted(
        p for p in CRATES.rglob("*.rs")
        if "target" not in p.parts and p.stem != "tests" and not p.stem.endswith("_tests")
    )
    if len(files) < 20:
        print(f"FAIL：只扫到 {len(files)} 个 .rs——疑似扫错目录")
        return 1

    total = 0
    sanitize_calls = 0
    violations = []
    for p in files:
        text = prod_text(p)
        sanitize_calls += len(SANITIZED.findall(text))
        for m in HEAD.finditer(text):
            brace = text.index("{", m.start())
            block = extract_block(text, brace)
            if not FIELD.search(block):
                continue  # match 模式 / 非构造
            total += 1
            if EXTERNAL.search(block) and not SANITIZED.search(block):
                line = text[: m.start()].count("\n") + 1
                violations.append(f"{p.relative_to(ROOT)}:{line}")

    if total != TOTAL_PIN:
        print(f"FAIL：构造点总数 {total} != 钉死值 {TOTAL_PIN}。"
              "新增了构造点（请接线 sanitize 并更新钉值）或扫描失效（正则/目录变了）")
        return 1
    if sanitize_calls != SANITIZE_PIN:
        print(f"FAIL：sanitize 调用数 {sanitize_calls} != 钉死值 {SANITIZE_PIN}。"
              "sanitize 被改名/移走/漏接线")
        return 1
    if violations:
        print("FAIL：以下构造点携带外部 stderr/stdout 但未过 panel_core::sanitize：")
        for v in violations:
            print(f"  {v}")
        return 1

    # 审计 detail_json 脱敏（2026-12-19 复盘 S1）：audit_actor 是 append-only 审计
    # 的唯一写入口，必须先过 redact_audit_detail 再落库，否则调用方一旦把请求体
    # 片段记入审计，口令/token 会静默落库且哈希链难以撤回。判据盯被检查的那份文件。
    routes = (CRATES / "panel-api" / "src" / "routes.rs").read_text()
    if "pub async fn audit_actor(" not in routes:
        print("FAIL：routes.rs 找不到 audit_actor 定义（判据塌成空）")
        return 1
    astart = routes.index("pub async fn audit_actor(")
    abody = routes[astart:astart + 1600]
    if "redact_audit_detail(detail_json)" not in abody:
        print("FAIL：audit_actor 未调用 redact_audit_detail——审计 detail 可能明文落库")
        return 1
    redact_mod = (CRATES / "panel-api" / "src" / "audit_redact.rs").read_text()
    if "pub fn redact_audit_detail(" not in redact_mod or "AUDIT_SENSITIVE_KEYS" not in redact_mod:
        print("FAIL：panel-api::audit_redact 缺少审计 detail 脱敏函数/敏感键表")
        return 1
    lib = (CRATES / "panel-api" / "src" / "lib.rs").read_text()
    if "pub mod audit_redact;" not in lib:
        print("FAIL：panel-api/lib.rs 未声明 audit_redact 模块（脱敏不会被编译）")
        return 1
    print("PASS：audit_actor 已接审计 detail 脱敏（panel-api::audit_redact + 敏感键表）")

    print(f"PASS：{total} 个构造点、{sanitize_calls} 处 sanitize 调用、0 违例")
    return 0


if __name__ == "__main__":
    sys.exit(main())
