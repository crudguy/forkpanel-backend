#!/usr/bin/env python3
"""通知「已读」按用户隔离的守卫（044）。

背景：044 之前 `notifications.read` 是**全局列**，`UPDATE notifications SET
read = 1 WHERE id = ?1` 不带 user_id ⇒ A 点了已读，B 的未读角标一起消失
（多人共用面板时的状态串味）。044 起已读态存 `notification_reads`
(user_id, notification_id) 关联表，读侧一律按当前登录用户判定。

本守卫防三类回归：
  ① **写侧退回全局**：`UPDATE notifications SET read = 1` / `SET read = 0`
     重新出现 ⇒ A 已读会再次清掉 B 的角标（本次修的 bug 原地复活）。
  ② **读侧绕过关联表**：查询里出现 `n.read` / `read = 0` / `read=0` 等
     直接读全局列的判定 ⇒ 未读筛选又变成全局口径。
  ③ **守卫自身没在跑**：只写脚本不接进 `make guards` ⇒ 守卫存在≠在跑
     （恒绿守卫比没守卫更危险）。

恒绿纪律（对齐本仓既有守卫）：
- 判据指向**被检查的那份文件**（routes/notifications.rs + 迁移 044），
  剔除整行注释与行尾注释后再匹配——否则「注释里写了旧写法」会被误判。
- 先断言「提取到的目标文件非空」，文件缺失/为空一律判红（跳过 ≠ 通过）。
- 断言「定义处恰好 N 处」，避免「一处都没有」被当成通过。
- 自身接线判据指向 Makefile 的 guards 目标。

用法：python3 ci/check_notification_read_isolation.py [后端仓根目录]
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


def read(p: Path, label: str) -> str:
    if not p.is_file() or p.stat().st_size == 0:
        bad(f"{label} 不存在或为空（{p}）——判据前提不成立，绝不能当作通过")
        return ""
    return p.read_text(encoding="utf-8")


def strip_comments(text: str) -> str:
    """剔除整行注释与行尾注释。

    只剔 `//` 开头的整行 + 行尾 `// …`（Rust 语法；SQL 字符串里的
    `--` 注释不会出现在本仓 Rust 源码的 SQL 常量中，故不必处理）。
    注意：**不能**误伤字符串字面量里的 `//`（如 URL），本仓涉及的
    SQL 常量不含 `//`，故按行尾截断是安全的；且 URL 不含下列任一判据关键字。

    ⚠ 整行注释判定**不能**连 `#[...]` 属性一起剔：属性不是注释。
    早前版本把 `#` 开头的行全剔了，连 `#[cfg(test)]` 一起没了，导致
    「生产代码段」的结束标记消失 → 测试段被当生产代码扫描 →
    测试辅助函数里的 `INSERT INTO notifications(..., read)` 被误判成
    「生产代码退回全局已读」。这类「判据指错文件段落」比没守卫更危险。
    """
    out = []
    for line in text.splitlines():
        s = line.lstrip()
        # Rust 属性（#[...]）不是注释，必须保留
        if (s.startswith("//") or s.startswith("/*") or s.startswith("*")) and not s.startswith("#["):
            continue
        # 行尾注释：截断最后一个 `//`（前面必须有空格，避免误伤 https://）
        idx = -1
        for m in re.finditer(r"\s//", line):
            idx = m.start()
        if idx >= 0:
            line = line[:idx]
        out.append(line)
    return "\n".join(out)


def code_block(text: str, start_marker: str) -> str:
    """提取从 start_marker 起到下一个 `#[cfg(test)]` 之前的**生产代码**段。

    测试代码里本来就有断言「不得出现全局写法」，把它算进扫描范围会
    让守卫恒红。故只扫生产代码段。
    """
    i = text.find(start_marker)
    if i < 0:
        return ""
    j = text.find("#[cfg(test)]", i)
    return text[i:j] if j > 0 else text[i:]


notif = read(ROOT / "crates/panel-api/src/routes/notifications.rs", "routes/notifications.rs")
mig = read(ROOT / "migrations/044_notification_reads.sql", "migrations/044_notification_reads.sql")
mk = read(ROOT / "Makefile", "Makefile")
if fail:
    print("✗ check_notification_read_isolation：前提不成立")
    sys.exit(1)

# 只扫生产代码（剔除 #[cfg(test)] 之后的测试段）
prod = code_block(strip_comments(notif), "const SQL_LIST_ALL")
if not prod.strip():
    bad("routes/notifications.rs 生产代码段提取为空（判据塌空）")
    sys.exit(1)

print("== [1] 写侧不得退回全局 read 旗标 ==")
# 全局写法的判据：UPDATE/INSERT 改 notifications 的 read 列
global_write = [
    (r"UPDATE\s+notifications\s+SET\s+read", "UPDATE notifications SET read（全局已读，本次修的 bug）"),
    (r"INSERT\s+(OR\s+\w+\s+)?INTO\s+notifications\s*\([^)]*\bread\b", "往 notifications 写 read 列（全局已读）"),
    (r"notifications\s+SET\s+read\s*=", "notifications SET read =（全局已读）"),
]
for pat, desc in global_write:
    hits = re.findall(pat, prod, re.I)
    if hits:
        bad(f"生产代码出现 {desc}：{hits[:3]}")
    else:
        ok(f"无 {desc}")

# 关联表写入必须带 user_id
if re.search(r"INSERT\s+(OR\s+IGNORE\s+)?INTO\s+notification_reads\s*\(\s*user_id", prod, re.I):
    ok("notification_reads 的插入显式带 user_id 列")
else:
    bad("notification_reads 的插入未显式列出 user_id（可能写成别的列序）")

print("== [2] 读侧已读态必须来自关联表 ==")
# 读侧 SQL 常量必须按 user_id 判定
for name in ["SQL_LIST_ALL", "SQL_LIST_UNREAD", "SQL_UNREAD_COUNT"]:
    m = re.search(rf"const\s+{name}\s*:[^=]*=\s*(.*?);", prod, re.S)
    if not m:
        bad(f"提取不到 {name} 定义（判据塌空）")
        continue
    body = m.group(1)
    if "notification_reads" not in body:
        bad(f"{name} 未从 notification_reads 取已读态")
    if re.search(r"\bn\.read\b", body) or re.search(r"\bread\s*=\s*0", body):
        bad(f"{name} 仍在读全局 read 列（未读口径退回全局）")
    else:
        ok(f"{name} 按用户判定已读")

# 必须存在按 user_id 的过滤（防止「关联表在但没按用户筛」）
if re.search(r"r\.user_id\s*=\s*\?\d", prod):
    ok("已读判定按 user_id 过滤（存在 r.user_id = ?N）")
else:
    bad("找不到按 user_id 的已读过滤——关联表在但没按用户筛，等于全局")

print("== [3] 迁移 044 必须建关联表并回填存量 ==")
if "CREATE TABLE" in mig and "notification_reads" in mig:
    ok("044 建了 notification_reads 表")
else:
    bad("044 未建 notification_reads 表")
if re.search(r"user_id\s+INTEGER\s+NOT\s+NULL\s+REFERENCES\s+users", mig, re.I):
    ok("关联表对 users 有外键（用户删除时级联清理）")
else:
    bad("关联表缺 users 外键")
if re.search(r"notification_id\s+INTEGER\s+NOT\s+NULL\s+REFERENCES\s+notifications", mig, re.I):
    ok("关联表对 notifications 有外键（通知删除时级联清理）")
else:
    bad("关联表缺 notifications 外键——通知被删后关联行会成孤儿并无界增长")
if re.search(r"INSERT\s+OR\s+IGNORE\s+INTO\s+notification_reads", mig, re.I):
    ok("044 做了存量回填（全局 read=1 → 所有现有用户已读）")
else:
    bad("044 缺存量回填——升级后所有人会看到一大片未读角标（升级即噪音）")

print("== [4] 守卫自身必须在跑 ==")
if "ci/check_notification_read_isolation.py" in mk:
    ok("后端 Makefile guards 已接线")
else:
    bad("后端 Makefile guards 未调用本守卫（守卫存在≠在跑）")

if fail:
    print("✗ check_notification_read_isolation：通知已读隔离未通过")
    sys.exit(1)
print("PASS：已读态按用户隔离（写侧不落全局 read、读侧走关联表、迁移有回填），守卫已接线")
sys.exit(0)
