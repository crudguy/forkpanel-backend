#!/usr/bin/env python3
"""首启注册窗口（公网暴露 + 一次性初始化码）的源码级守卫。

## 这套模型是什么

安装完默认把首启注册页放到公网（`panel expose --public`：面板直绑 0.0.0.0 +
面板端口）。注册端点本身是匿名的，唯一门禁是 serve 生成的一次性初始化码：

  · 码 = 128-bit hex，写在 `<data_dir>/bootstrap.token`（0600、root-only）；
  · 只在服务器终端 / 安装输出里出现，30 分钟有效；
  · 创建 owner 成功即消费并删文件；错码不消耗（128-bit 枚举不可行）。

## 为什么需要源码守卫

这条链路的失效方式都是「静默」的：
  ① 有人把 Web 取码路由重新注册 —— 浏览器/反代又能读到码并抢注 root 面板；
  ② nginx 模板从「精确封 bootstrap-token」退回「前缀封 bootstrap」——
     未初始化时公网首启页永远建不了号（而且是 403，不是报错）；
  ③ 有人把「先验码、后哈希」的顺序调回来 —— 匿名端点成了 argon2 放大器；
  ④ 有效期在两处各写一遍（30 分钟）后漂移 —— 运维按文档等 30 分钟，窗口早关了。

行为测试（Rust）覆盖 ②③④ 的语义；本守卫钉住**接线**与跨文件一致性，
以及脚本/nginx 这类不进 Rust 测试的部分。

用法：python3 ci/check_expose_bootstrap.py [仓库根目录]
"""
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent

EXPOSE = "deploy/expose-public.sh"
INSTALL = "deploy/install.sh"
E2E = "ci/e2e-expose-public.sh"
AUTH = "crates/panel-api/src/auth.rs"
ROUTES = "crates/panel-api/src/routes/auth.rs"
ROUTE_DECL = "crates/panel-api/src/routes.rs"
OPENAPI = "docs/api/openapi.yaml"
SERVE = "crates/panel-cli/src/cmd/serve.rs"
UPGRADE = "crates/panel-cli/src/upgrade.rs"
DOC = "docs/deployment.md"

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


def production_source(text):
    """剔注释 + 按花括号配对剥掉 `#[cfg(test)]` 块（与 Rust 侧 panel_testutil 同语义）。

    ⚠ 不能只 strip_comments：测试模块里为了钉接线写的断言字符串本身就含
    `print_bootstrap_hint_if_needed(&opts.data_dir)`，生产调用被注释掉时守卫仍绿
    ——「判据指向测试」的恒绿变种。也不能简单 split("#[cfg(test)]")：生产函数
    可能写在测试块之后。这里按花括号计数精确剥离。
    """
    lines = [
        l for l in text.splitlines()
        if not l.lstrip().startswith(("//", "/*", "*"))
    ]
    out = []
    i = 0
    while i < len(lines):
        if lines[i].lstrip().startswith("#[cfg(test)]"):
            i += 1
            while i < len(lines) and lines[i].lstrip().startswith("#["):
                i += 1
            if i < len(lines) and (
                lines[i].lstrip().startswith("mod ")
                or lines[i].lstrip().startswith("fn ")
                or "{" in lines[i]
            ):
                if "{" not in lines[i]:
                    i += 1
                    if i >= len(lines) or not lines[i].lstrip().startswith("{"):
                        continue
                depth = 0
                while i < len(lines):
                    depth += lines[i].count("{") - lines[i].count("}")
                    i += 1
                    if depth == 0:
                        break
                continue
        out.append(lines[i])
        i += 1
    result = "\n".join(out)
    if not result and text.strip():
        raise RuntimeError("production_source 产出为空——测试块剥离写坏了，守卫整体失效")
    return result


def between(text, start, end):
    i = text.find(start)
    if i < 0:
        return ""
    j = text.find(end, i + len(start))
    return text[i:j] if j >= 0 else ""


def fn_body(src, signature, next_marker):
    i = src.find(signature)
    if i < 0:
        return ""
    j = src.find(next_marker, i + len(signature))
    return src[i:j] if j >= 0 else src[i:]


MAKE = "Makefile"
E2E_IP = "ci/e2e-expose-public-ip.sh"
files = {rel: read(rel) for rel in (EXPOSE, INSTALL, E2E, AUTH, ROUTES, ROUTE_DECL, OPENAPI, SERVE, UPGRADE, DOC, MAKE, E2E_IP)}
if fail:
    print("✗ check_expose_bootstrap：前提不成立")
    sys.exit(1)

exp = files[EXPOSE]
exp_code = strip_comments(exp)
inst = files[INSTALL]
e2e = files[E2E]
auth = strip_comments(files[AUTH])
routes = strip_comments(files[ROUTES])
route_decl = strip_comments(files[ROUTE_DECL])
openapi = files[OPENAPI]
serve = strip_comments(files[SERVE])
upg = production_source(files[UPGRADE])
doc = files[DOC]

print("== [1] 反代脚本：不再用「必须先初始化」当硬门，且说清新模型 ==")
if 'needs_bootstrap":false' not in exp_code and "拒绝开放公网反代" not in exp_code:
    ok("旧的「探测 needs_bootstrap=false 否则 die」已移除（未初始化也能开放注册页）")
else:
    bad("反代脚本仍保留「必须先初始化」硬门——新模型下首启页会永远打不开")
if "未初始化时注册需要" in exp and "/api/v1/auth/bootstrap-token" in exp:
    ok("脚本文案写明：未初始化也能开放，注册靠服务器终端里的一次性码")
else:
    bad("脚本没有把「未初始化也能开放 + 码在终端」说清楚，运维会以为必须先建号")

print("== [2] nginx 模板：纵深防御 deny 历史取码路径，不得连带封注册端点 ==")
i = exp.find("    location = /api/v1/auth/bootstrap-token {")
j = exp.find("    }", i) if i >= 0 else -1
blk = exp[i:j] if i >= 0 and j >= 0 else ""
if blk.strip():
    ok("能提取「取码端点」的精确 location 块（不是整份文件搜关键词）")
else:
    bad("提取不到 `location = /api/v1/auth/bootstrap-token` 块（被改名/退回前缀匹配都会塌成空）")
if "deny all;" in strip_comments(blk):
    ok("取码端点块内确有 deny all（旧二进制/误配端点也读不到码）")
else:
    bad("取码端点块内没有 deny all（历史端点若被误接回，白名单内仍能读码）")
if exp_code.count("location = /api/v1/auth/bootstrap-token") == 1:
    ok("精确 location 恰好 1 处")
else:
    bad("精确 location 不是恰好 1 处（重复/缺失都会让判据失真）")
if "location ^~ /api/v1/auth/bootstrap" not in exp_code:
    ok("没有退回前缀 `^~ /api/v1/auth/bootstrap`（那会把注册端点一起封死）")
else:
    bad("出现了前缀 `^~ /api/v1/auth/bootstrap`：注册端点被连带封死，公网首启页建不了号")

print("== [3] 后端接线：Web 无取码端点；注册必须消费一次性码并删文件 ==")
if "/api/v1/auth/bootstrap-token" not in route_decl:
    ok("路由表未注册取码端点（公网/回环都拿不到码）")
else:
    bad("路由表又注册了取码端点——UI 隐藏与 peer 判定都不是机密边界")
if "pub async fn bootstrap_token(" not in routes:
    ok("handler 文件未定义取码处理函数")
else:
    bad("handler 文件又定义取码处理函数，随时可能被误接线")
if "/api/v1/auth/bootstrap-token" not in openapi:
    ok("API 契约未声明取码端点")
else:
    bad("openapi.yaml 仍声明取码端点，前后端契约说谎")

boot = fn_body(routes, "pub async fn bootstrap(", "\nfn client_ip(")
if not boot:
    bad("提取不到 bootstrap 注册处理函数")
else:
    for needle, desc in [
        ("bootstrap.peek_valid(", "先做码预检（不消费）"),
        ("take_if_valid(", "真正消费一次性码"),
        ("clear_bootstrap_token_file(", "成功后删除 root-only 明文文件"),
    ]:
        if needle in boot:
            ok(f"注册处理函数包含：{desc}")
        else:
            bad(f"注册处理函数缺少：{desc}")
    peek = boot.find("bootstrap.peek_valid(")
    hash_i = boot.find("hash_password(")
    if peek >= 0 and hash_i >= 0 and peek < hash_i:
        ok("码预检在 argon2 之前（匿名端点不会变成哈希放大器）")
    else:
        bad("码预检没有排在 argon2 之前（错码请求可逼出一次 19MiB argon2）")

print("== [4] 有效期唯一事实源：30 分钟（代码/服务/安装文案不得各写一份） ==")
if "pub const BOOTSTRAP_TTL: Duration = Duration::from_secs(30 * 60)" in auth:
    ok("panel-api 定义了唯一常量 BOOTSTRAP_TTL = 30 分钟")
else:
    bad("找不到 BOOTSTRAP_TTL=30*60 的定义（有效期没有唯一事实源）")
if "panel_api::auth::BOOTSTRAP_TTL" in serve and "from_secs(30 * 60)" not in serve:
    ok("serve 引用常量，未在本地另写 30*60")
else:
    bad("serve 没引用 BOOTSTRAP_TTL（或又写死了一份 30*60，迟早漂移）")
if "30 分钟" in inst:
    ok("安装收尾文案写明 30 分钟有效")
else:
    bad("安装输出没有写有效期，用户不知道码什么时候失效")

print("== [5] 安装：默认公网暴露 + 从 root-only 文件读码 ==")
for needle, desc in [
    ("expose --public --yes", "安装时默认执行公网 IP 暴露"),
    ("PANEL_PUBLIC", "提供关闭开关（PANEL_PUBLIC=0）"),
    ("bootstrap.token", "从 root-only 文件读取一次性码"),
    ("创建 owner 后立即失效", "明说码用后即焚"),
    ("后续查看：", "安装后告诉用户去哪看码"),
    ("sudo systemctl restart panel", "过期/丢失且未初始化时如何重生成"),
    ("sudo systemctl stop panel && sudo", "CLI init 必须先停掉持有锁的服务"),
    ("不要手动删锁文件", "CLI init 与 serve 的排他锁纪律"),
]:
    if needle in inst:
        ok(f"install.sh 包含：{desc}")
    else:
        bad(f"install.sh 缺少：{desc}（{needle}）")
if "http://$PUBLIC_IP:$PORT" in inst or "PUBLIC_URL" in inst:
    ok("安装输出给出可直接打开的公网地址")
else:
    bad("安装输出没有公网地址，用户还得自己拼 IP:端口")

print("== [6] 脚本 E2E 必须能区分新旧两种实现 ==")
for needle, desc in [
    ('"needs_bootstrap":true', "未初始化场景"),
    ("未初始化也放行", "未初始化必须放行（旧实现是拒绝）"),
    ("location = /api/v1/auth/bootstrap-token", "历史取码路径的纵深防御块"),
    ("注册端点不得被封", "注册端点不得被 nginx 连带拒绝"),
]:
    if needle in e2e:
        ok(f"E2E 含场景：{desc}")
    else:
        bad(f"E2E 缺少场景：{desc}（{needle}）")

print("== [7] 公网 IP 暴露的零 root E2E 存在且真的接线 ==")
e2e_ip = files[E2E_IP]
make = files[MAKE]
for needle, desc in [
    ("e2e-expose-public-ip.sh", "Makefile 里有执行入口"),
    ("--public --yes", "正常路径真的执行 --public"),
    ("缺 --yes 被拒", "无 --yes 必须拒绝"),
    ("与域名反代参数混用", "与域名模式互斥"),
    ("[server.tls]", "自签 HTTPS 必须写 TLS 表"),
    ("--uninstall", "撤销分支"),
]:
    where = make if needle == "e2e-expose-public-ip.sh" else e2e_ip
    if needle in where:
        ok(f"公网 IP E2E 包含：{desc}")
    else:
        bad(f"公网 IP E2E 缺少：{desc}（{needle}）")

print("== [8] 部署文档同步 ==")
for needle, desc in [
    ("--public", "公网 IP + 端口入口"),
    ("bootstrap-token", "历史取码路径的 nginx 纵深防御"),
    ("无 Web 读取通道", "初始化码不从浏览器读取"),
    ("一次性初始化码", "首启注册的凭据模型"),
    ("后若仍未初始化", "升级后未初始化也要展示码"),
    ("CLI init 注意", "CLI init 与运行中的 serve 共用锁，需先停服"),
]:
    if needle in doc:
        ok(f"deployment.md 写明：{desc}")
    else:
        bad(f"deployment.md 缺少：{desc}（{needle}）")

print("== [9] 升级后未初始化也要给取码入口 ==")
for needle, desc in [
    ("print_bootstrap_hint_if_needed(&opts.data_dir)", "升级成功路径接线了初始化码提示"),
    ("UPGRADE_BOOTSTRAP_GUIDE", "提示文案是唯一常量，不是散落的 print"),
    ("std::fs::read_to_string(&token_path)", "真的读 root-only token 文件"),
    ("sudo cat %s/bootstrap.token", "给出后续查看命令"),
    ("sudo journalctl -u panel -n 50 --no-pager", "给出日志入口"),
    ("sudo systemctl restart panel", "给出过期/丢失后的重生成命令"),
    ("30 分钟有效", "说明有效期"),
    ("创建 owner 后立即失效", "说明用后即焚"),
]:
    if needle in upg:
        ok(f"升级链路包含：{desc}")
    else:
        bad(f"升级链路缺少：{desc}（{needle}）")
if "Web 没有读取通道" not in upg:
    bad("升级提示没说清 Web 无取码通道，用户可能继续去浏览器里找按钮")
else:
    ok("升级提示明说 Web 无取码通道")

if fail:
    print("✗ check_expose_bootstrap：首启注册窗口接线未通过")
    sys.exit(1)
print("PASS：公网首启注册 = 一次性码 + 无 Web 取码通道 + nginx 纵深防御")
sys.exit(0)
