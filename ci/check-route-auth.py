#!/usr/bin/env python3
"""每条注册路由（按方法）必须有权限判据，或是有理由的具名白名单。

## 为什么
`routes.rs` 里 200+ 条路由、240+ 处手写 `crate::auth::require(...)`。整套门禁里
**没有任何一条**检查「新写了一个 handler 却忘了调 require」：`check-permissions.sh`
只比前端权限字符串与后端权限常量，编译、单测、E2E 都不会因为少一句 require 变红。
结果是「登录即可越权」这类洞只能靠人工评审发现——而评审正是最容易漏的地方。

本守卫把结构性事实钉住：**枚举注册表里的每个 (方法, 路径)，逐条要求**

  1. handler 生产段函数体里有 `require(...)` 调用点；或
  2. 在下面的具名白名单里，且写明理由（公开 / 登录即可 / 外部凭据鉴权 / 委派 helper）。

## 判据（恒绿防护）
1. 扫描面非空：路由方法数 ≥ MIN_ROUTES、解析成功的 handler ≥ MIN_RESOLVED、
   handler 体内的 require 调用点 ≥ MIN_REQUIRE —— 解析器或注册表被挪走时判红，
   不会退化成「零条路由 ⇒ 全部通过」。
2. 未登记即失败：既没有 require、也不在白名单 ⇒ 逐条列出失败。
3. 白名单必须精确（防陈旧条目）：登记了但路由已不存在、或已自带 require、
   或委派的 helper 已不存在/已无 require ⇒ 判红，逼人回来删/改条目。
4. 委派条目不是免检：`DELEGATED` 要求 handler 体确实调用了该 helper，
   且 helper 体内确实有 require —— 删掉 helper 里的判据同样判红。

判据是**结构性存在性**：只回答「这条路由的 handler 里有没有 require 调用点」，
不判断条件分支是否覆盖所有路径（那是行为测试的职责）。漏写 require 这类最
常见的洞在这里必红；把 require 放进条件分支里属于评审范畴。

## 白名单口径
· PUBLIC：**无需登录**（登录页 / 首启 / 探针 / 静态资源）。
· LOGIN_ONLY：过 require_auth，但只读写**自己的**数据，没有服务器级权限点。
· EXTERNAL_AUTH：不走会话权限，鉴权在 handler 内用独立凭据完成（Prometheus token）。
· DELEGATED：薄封装 handler 无条件委派给同一文件的 helper，判据在 helper 内。

## 负向对照
`--self-test` 在内存里做三次变异，任何一次没判红即失败（CI 里与主判据一起跑）：
  A. 删掉 `services::list` 的 require → 该路由必须被点名；
  B. 注册一条未登记的新路由 → 必须被点名；
  C. 删掉 `/api/v1/version` 注册 → 陈旧白名单条目必须被点名。

用法：python3 ci/check-route-auth.py [--self-test]
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
API_SRC = ROOT / "crates" / "panel-api" / "src"
ROUTES_RS = API_SRC / "routes.rs"
SERVE_RS = ROOT / "crates" / "panel-cli" / "src" / "cmd" / "serve.rs"
ROUTES_DIR = API_SRC / "routes"

MIN_ROUTES = 230        # 当前 250（routes.rs 248 + serve.rs /healthz /metrics）
MIN_RESOLVED = 230      # 当前 248；handler 必须真的被解析出函数体，不能靠「解析不到就跳过」
MIN_REQUIRE = 210       # 当前 224 处；低于下限说明扫描面塌了（不是「少了判据也对」）

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
METHOD_CALL = re.compile(r"\b(" + "|".join(HTTP_METHODS) + r")\s*\(")
REQUIRE_CALL = re.compile(r"(?<![A-Za-z0-9_])require\s*\(")

# ── 具名白名单 ───────────────────────────────────────────────────────────────
# key = (方法, 路径)。每条必须有非空理由；理由写清「为什么不需要 require」。
PUBLIC = {
    ("GET", "/api/v1/version"): "登录页展示版本号，登录前必须可读",
    ("GET", "/api/v1/auth/status"): "首启状态（是否已初始化），登录前必须可读",
    ("POST", "/api/v1/auth/bootstrap"): "首启注册，凭一次性码 + 仅回环可取码",
    ("POST", "/api/v1/auth/login"): "登录入口本身",
    ("GET", "/healthz"): "就绪探针（DB 可读 / 磁盘余量），运维面且无业务数据",
    ("GET", "/metrics"): "Prometheus 抓取：handler 内 Bearer token 鉴权；token 留白时端点不注册",
    ("FALLBACK", "/*"): "SPA 静态资源兜底（embed::static_handler），非 API",
}

LOGIN_ONLY = {
    ("GET", "/api/v1/system/capabilities"): "能力矩阵是前端菜单/按钮唯一开关来源，所有登录用户都要读",
    ("POST", "/api/v1/auth/logout"): "注销自己的会话",
    ("GET", "/api/v1/auth/me"): "读自己的会话与权限集合",
    ("POST", "/api/v1/auth/password"): "改自己的口令（需旧口令复核）",
    ("POST", "/api/v1/auth/mfa/enroll"): "给自己绑定 TOTP（需口令复核）",
    ("POST", "/api/v1/auth/mfa/verify"): "校验自己的 TOTP",
    ("POST", "/api/v1/auth/mfa/disable"): "关闭自己的 MFA（需口令复核）",
    ("GET", "/api/v1/user/preferences"): "读自己的界面偏好（按登录用户隔离）",
    ("PATCH", "/api/v1/user/preferences"): "改自己的界面偏好，不改服务器状态",
    ("GET", "/api/v1/user/quick-commands"): "读自己的终端快捷命令（按登录用户隔离）",
    ("POST", "/api/v1/user/quick-commands"): "建自己的终端快捷命令",
    ("PATCH", "/api/v1/user/quick-commands/{id}"): "改自己的终端快捷命令（归属校验在 handler 内）",
    ("DELETE", "/api/v1/user/quick-commands/{id}"): "删自己的终端快捷命令（归属校验在 handler 内）",
    ("GET", "/api/v1/server/notes"): "本机便签读对全部登录用户开放；写需 system.manage",
    ("GET", "/api/v1/settings/dashboard"): "概览卡片布局是展示层偏好，登录即可读",
    ("GET", "/api/v1/settings/readiness"): "首启就绪清单是展示层状态，登录即可读",
}

EXTERNAL_AUTH = {}  # /metrics 的 Bearer 鉴权已登记在 PUBLIC，本类当前为空

DELEGATED = {
    ("POST", "/api/v1/containers/{id}/start"): ("run_action", "生命周期动作在 run_action 内 require(CONTAINER_MANAGE)"),
    ("POST", "/api/v1/containers/{id}/stop"): ("run_action", "生命周期动作在 run_action 内 require(CONTAINER_MANAGE)"),
    ("POST", "/api/v1/containers/{id}/restart"): ("run_action", "生命周期动作在 run_action 内 require(CONTAINER_MANAGE)"),
    ("DELETE", "/api/v1/containers/{id}"): ("run_action", "删除容器同样经 run_action require(CONTAINER_MANAGE)"),
}


# ── 源码解析（注释与字符串内容抹空，保留偏移） ───────────────────────────────
def blank_non_code(src: str):
    """返回 (code, literals)。

    comments / 字符串内容按位置抹成空格（保留换行与偏移），`literals` 记录
    字符串字面量起始下标 → 原文（路由路径要从原文取）。
    """
    out = []
    literals = {}
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            depth, j = 1, i + 2
            while j < n and depth:
                if src[j : j + 2] == "/*":
                    depth += 1
                    j += 2
                elif src[j : j + 2] == "*/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            out.append("".join("\n" if ch == "\n" else " " for ch in src[i:j]))
            i = j
        elif c == "r" and i + 1 < n and (src[i + 1] == '"' or src[i + 1] == "#"):
            m = re.match(r'r(#*)"', src[i:])
            if not m:
                out.append(c)
                i += 1
                continue
            body_start = i + len(m.group(0))
            closer = '"' + m.group(1)
            j = src.find(closer, body_start)
            j = n if j < 0 else j + len(closer)
            literals[i] = src[i:j]
            out.append("".join("\n" if ch == "\n" else " " for ch in src[i:j]))
            i = j
        elif c == '"':
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == '"':
                    j += 1
                    break
                j += 1
            literals[i] = src[i:j]
            out.append("".join("\n" if ch == "\n" else " " for ch in src[i:j]))
            i = j
        elif c == "'":
            m = re.match(r"'(\\.[^']*|[^'\\])'", src[i:])
            if m:
                j = i + len(m.group(0))
                out.append(" " * (j - i))
                i = j
            else:
                out.append(c)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out), literals


def match_brace(code: str, open_at: int) -> int:
    depth = 0
    for i in range(open_at, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(code) - 1


def strip_test_modules(code: str) -> str:
    """把内嵌 `#[cfg(test)] mod ...` 块整段抹空（保留偏移）。

    注册表 routes.rs 里 `MODULE_CAP_GATES` 也带 `#[cfg(test)]`（没有 `mod`），
    只按「属性后紧跟 mod」匹配，避免把生产代码一起砍掉。
    """
    out = list(code)
    for m in re.finditer(r"#\[cfg\(test\)\]\s*mod\s+\w+\s*[;{]", code):
        if code[m.end() - 1] == ";":
            start, end = m.start(), m.end()
        else:
            brace = m.end() - 1
            start, end = m.start(), match_brace(code, brace) + 1
        for k in range(start, end):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out)


class Sources:
    """源码读取（支持 self-test 的覆盖字典）+ handler 解析。"""

    def __init__(self, overrides=None):
        self.overrides = overrides or {}
        self._cache = {}

    def read(self, path: Path) -> str:
        key = str(path)
        if key in self.overrides:
            return self.overrides[key]
        if key not in self._cache:
            self._cache[key] = path.read_text(encoding="utf-8")
        return self._cache[key]

    def code(self, path: Path) -> str:
        raw = self.read(path)
        code, _ = blank_non_code(raw)
        return strip_test_modules(code)

    def fn_span(self, path: Path, name: str):
        """返回 (start, end) 生产段函数体大括号区间；找不到返回 None。

        同名候选优先取 `pub` 定义（生产 handler 必是 pub，测试/impl 里的常常不是）。
        """
        code = self.code(path)
        cands = []
        for m in re.finditer(r"(?<![A-Za-z0-9_])fn\s+" + re.escape(name) + r"\s*[(<]", code):
            brace = code.find("{", m.end())
            semi = code.find(";", m.end())
            if brace < 0 or (0 <= semi < brace):
                continue  # trait 声明（`fn x();`）没有函数体
            cands.append((code[max(0, m.start() - 12) : m.start()].count("pub") > 0, m.start(), brace))
        if not cands:
            return None
        cands.sort(key=lambda t: (not t[0], t[1]))
        brace = cands[0][2]
        return brace, match_brace(code, brace)

    def resolve(self, handler: str):
        """`mod::fn` / `crate::mod::fn` → (文件, 函数体)；解析不到返回 (None, None)。"""
        if "::" not in handler:
            return None, None
        parts = handler.split("::")
        name = parts[-1]
        mods = parts[:-1]
        if mods and mods[0] == "crate":
            mods = mods[1:]
            bases = [API_SRC]
        else:
            bases = [ROUTES_DIR, API_SRC]  # `webhook::test` 落在 crate 根模块
        for base in bases:
            if not mods:
                continue
            starts = [base / (mods[0] + ".rs"), base / mods[0] / "mod.rs"]
            found = self._search(starts, mods[1:], name, set())
            if found:
                return found
        return None, None

    def _search(self, files, rest_mods, name, seen):
        for f in files:
            if str(f) in seen or not f.is_file():
                continue
            seen.add(str(f))
            span = self.fn_span(f, name)
            if span:
                code = self.code(f)
                return f, code[span[0] : span[1] + 1]
            code = self.code(f)
            # Rust 约定：`x.rs` 的子模块在 `x/`，`x/mod.rs` 的子模块在 `x/`
            mod_dir = f.parent if f.name == "mod.rs" else f.parent / f.stem
            sub = []
            for m in re.finditer(r"\bmod\s+([A-Za-z0-9_]+)\s*;", code):
                sub.append(mod_dir / (m.group(1) + ".rs"))
                sub.append(mod_dir / m.group(1) / "mod.rs")
            found = self._search(sub, rest_mods, name, seen)
            if found:
                return found
        return None


# ── 路由枚举 ────────────────────────────────────────────────────────────────
def enumerate_routes(src: Sources):
    """返回 [(方法, 路径, handler)]；handler 为 `mod::fn`、`<closure>` 或 `FALLBACK`。"""
    routes = []
    for path, fn in ((ROUTES_RS, None), (SERVE_RS, None)):
        if not path.is_file():
            raise SystemExit(f"FAIL：找不到 {path}（不能静默跳过）")
        raw = src.read(path)
        code, literals = blank_non_code(raw)
        code = strip_test_modules(code)
        for m in re.finditer(r"\.route\s*\(", code):
            i = m.end()
            # 路径字面量在 code 里已被抹空，定位必须回到原文（偏移一致）
            while i < len(raw) and raw[i].isspace():
                i += 1
            if i not in literals:
                continue
            route_path = literals[i][1:-1]
            i += len(literals[i])
            while i < len(code) and code[i].isspace():
                i += 1
            if i >= len(code) or code[i] != ",":
                continue
            start, depth, j = i + 1, 1, i + 1
            while j < len(code) and depth:
                if code[j] == "(":
                    depth += 1
                elif code[j] == ")":
                    depth -= 1
                j += 1
            expr = code[start : j - 1]
            for mm in METHOD_CALL.finditer(expr):
                k = mm.end()
                while k < len(expr) and expr[k].isspace():
                    k += 1
                hm = re.match(r"([A-Za-z0-9_]+(?:::[A-Za-z0-9_]+)*)\s*\)", expr[k:])
                handler = hm.group(1) if hm else "<closure>"
                routes.append((mm.group(1).upper(), route_path, handler))
        if path == SERVE_RS and re.search(r"\.fallback\s*\(", code):
            routes.append(("FALLBACK", "/*", "FALLBACK"))
    return routes


# ── 主判据 ──────────────────────────────────────────────────────────────────
def scan(src: Sources):
    """返回 (problems, stats)。problems 为空串列表。"""
    problems = []
    routes = enumerate_routes(src)

    seen_keys = set()
    resolved = 0
    require_sites = 0
    allowlisted = {}  # key -> 说明串

    for kind, table in (
        ("PUBLIC", PUBLIC),
        ("LOGIN_ONLY", LOGIN_ONLY),
        ("EXTERNAL_AUTH", EXTERNAL_AUTH),
        ("DELEGATED", DELEGATED),
    ):
        for key, val in table.items():
            if not val:
                problems.append(f"[{kind}] {key[0]} {key[1]} 白名单条目缺理由")
            allowlisted.setdefault(key, kind)

    for method, path, handler in routes:
        key = (method, path)
        seen_keys.add(key)
        fn_file, body = src.resolve(handler) if handler not in ("<closure>", "FALLBACK") else (None, None)
        if body is not None:
            resolved += 1
            if REQUIRE_CALL.search(body):
                require_sites += 1
                if key in allowlisted:
                    problems.append(
                        f"{method} {path} 已自带 require(...)，但仍在 {allowlisted[key]} 白名单里"
                        "——删掉该条目（白名单必须精确，陈旧条目会掩盖后续漂移）"
                    )
                continue

        if key in PUBLIC or key in LOGIN_ONLY or key in EXTERNAL_AUTH:
            continue

        if key in DELEGATED:
            helper, reason = DELEGATED[key]
            if body is None:
                problems.append(f"{method} {path} 登记为委派，但 handler `{handler}` 解析不到函数体")
                continue
            if helper not in body:
                problems.append(
                    f"{method} {path} 登记为委派给 `{helper}`，但 handler 体内没有调用它"
                    f"（理由：{reason}）——判据已漂移，请回查 handler"
                )
                continue
            h_file, h_body = src.resolve(handler.rsplit("::", 1)[0] + "::" + helper)
            if h_body is None or not REQUIRE_CALL.search(h_body):
                problems.append(
                    f"{method} {path} 委派的 `{helper}` 里没有 require(...)"
                    f"（{h_file or '未找到'}）——权限判据被删，必须补回或改为 handler 内直调"
                )
            continue

        if body is None:
            problems.append(
                f"{method} {path} 无法解析 handler `{handler}` 的函数体，且未登记白名单"
                "——解析器不认识这种写法时请显式登记（不能默认放行）"
            )
        else:
            problems.append(
                f"{method} {path} handler `{handler}` 内没有 require(...)，也未登记白名单"
                "——补权限判据，或在 PUBLIC/LOGIN_ONLY/EXTERNAL_AUTH/DELEGATED 里写明理由"
            )

    for key, kind in allowlisted.items():
        if key not in seen_keys:
            problems.append(
                f"[{kind}] {key[0]} {key[1]} 已不在注册表里——删除该陈旧白名单条目"
            )

    stats = {
        "routes": len(routes),
        "resolved": resolved,
        "require_sites": require_sites,
        "allowlisted": len(allowlisted),
    }
    return problems, stats


def check_surface(stats):
    problems = []
    if stats["routes"] < MIN_ROUTES:
        problems.append(f"路由方法数只有 {stats['routes']}（下限 {MIN_ROUTES}）——注册表解析失效？")
    if stats["resolved"] < MIN_RESOLVED:
        problems.append(f"只解析出 {stats['resolved']} 个 handler 函数体（下限 {MIN_RESOLVED}）——解析器失效？")
    if stats["require_sites"] < MIN_REQUIRE:
        problems.append(
            f"handler 体内只找到 {stats['require_sites']} 处 require(...)（下限 {MIN_REQUIRE}）——判据可能失效"
        )
    return problems


def run_main() -> int:
    src = Sources()
    problems, stats = scan(src)
    surface = check_surface(stats)
    print("== [1] 扫描面自检 ==")
    for p in surface:
        print(f"  ✗ {p}")
    if not surface:
        print(
            f"  ✓ {stats['routes']} 条路由方法、{stats['resolved']} 个 handler 函数体、"
            f"{stats['require_sites']} 处 require(...)、{stats['allowlisted']} 条白名单"
        )

    print("== [2] 每条路由有权限判据或具名白名单 ==")
    for p in problems:
        print(f"  ✗ {p}")
    if not problems:
        print("  ✓ 未发现无判据路由，白名单无陈旧条目")

    if problems or surface:
        print("FAIL：授权覆盖门禁未通过")
        return 1
    print("PASS：每条注册路由都有 require(...) 或具名白名单条目")
    return 0


# ── 负向对照（--self-test） ──────────────────────────────────────────────────
def selftest() -> int:
    base = Sources()
    base_problems, base_stats = scan(base)
    if base_problems or check_surface(base_stats):
        print("FAIL：自检前提不成立——基线本身不干净（先修主判据）")
        for p in base_problems[:5]:
            print(f"    {p}")
        return 1

    failures = []

    # A. 删掉 services::list 的 require → GET /api/v1/services 必须被点名
    services = ROUTES_DIR / "services" / "mod.rs"
    services_src = base.read(services)
    span = base.fn_span(services, "list")
    if not span:
        print("FAIL：自检找不到 services::list（判据对象漂移）")
        return 1
    code = base.code(services)
    body = code[span[0] : span[1] + 1]
    req_at = body.find("crate::auth::require")
    if req_at < 0:
        print("FAIL：自检前提不成立——services::list 里找不到 require")
        return 1
    # 用原文偏移删掉该调用所在行
    raw_start = span[0] + req_at
    line_start = services_src.rfind("\n", 0, raw_start) + 1
    line_end = services_src.find(";", raw_start) + 1
    mutated_services = services_src[:line_start] + services_src[line_end:]
    src_a = Sources({str(services): mutated_services})
    problems_a, _ = scan(src_a)
    if not any("GET /api/v1/services " in p and "没有 require" in p for p in problems_a):
        failures.append("A：删掉 services::list 的 require 后没有点名 GET /api/v1/services")

    # B. 注册一条未登记的新路由 → 必须被点名
    routes_src = base.read(ROUTES_RS)
    anchor = ".fallback(handler_404)"
    if anchor not in routes_src:
        print("FAIL：自检找不到 routes.rs 的 .fallback(handler_404) 锚点")
        return 1
    mutated_routes = routes_src.replace(
        anchor,
        '.route("/api/v1/_selftest", post(auth::me))\n        ' + anchor,
        1,
    )
    src_b = Sources({str(ROUTES_RS): mutated_routes})
    problems_b, _ = scan(src_b)
    if not any("/api/v1/_selftest" in p and "没有 require" in p for p in problems_b):
        failures.append("B：注册未登记的新路由后没有点名 /api/v1/_selftest")

    # C. 删掉 /api/v1/version 注册 → 陈旧白名单条目必须被点名
    version_line = '        .route("/api/v1/version", get(system::version))\n'
    if version_line not in routes_src:
        print("FAIL：自检找不到 /api/v1/version 注册行")
        return 1
    src_c = Sources({str(ROUTES_RS): routes_src.replace(version_line, "", 1)})
    problems_c, _ = scan(src_c)
    if not any("GET /api/v1/version" in p and "已不在注册表" in p for p in problems_c):
        failures.append("C：删掉 /api/v1/version 后没有判出陈旧白名单条目")

    print("== 负向对照（判据必须能红） ==")
    if failures:
        for f in failures:
            print(f"  ✗ {f}")
        print("FAIL：自检失败——主判据对上述变异不敏感，等于恒绿")
        return 1
    print("  ✓ A 删 require → 点名该路由")
    print("  ✓ B 新增未登记路由 → 点名该路由")
    print("  ✓ C 删注册行 → 点名陈旧白名单")
    print("PASS：三条负向对照均判红，主判据有效")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv[1:]:
        sys.exit(selftest())
    sys.exit(run_main())
