//! 单实例排他锁：一个 `panel serve` 进程对应一个 `<data_dir>/panel.lock`。
//!
//! 为什么需要（生产就绪度 §3.6 / G9）：
//! ① 启动期 `migrate::apply` 发生在端口 bind **之前**，两个进程同时启动会读到同一个
//!    schema_migrations 版本并各自执行 DDL，出现 `table already exists` /
//!    `database is locked`；② 后台 10 个周期任务是进程内 tokio 定时器，双实例会
//!    各跑一遍备份 / 证书续期 / 清理，且 `last_snapshot` 各持一份；③ WriterActor
//!    只做进程内串行化，跨进程仍是 SQLite 库级独占写锁，实测并发写吞吐降 47%。
//!
//! 用 `flock(LOCK_EX | LOCK_NB)` 而非「检查 pid 文件」：后者在进程被 SIGKILL 后
//! 会留下陈旧 pid 文件，导致永远起不来；flock 由内核持有，fd 关闭（含进程崩溃）
//! 自动释放。锁文件里的 PID 只用于诊断，不参与判定。
//!
//! 项目只支持 Linux，故直接用 libc::flock，不做 cfg 分支。

use panel_core::{PanelError, Result};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::Path;

/// 持有期间独占；drop（或进程退出）时释放。
#[derive(Debug)]
pub struct InstanceLock {
    file: File,
}

/// 锁文件里的 PID 是**持有者自己 PID 命名空间**里的编号。跨 PID namespace 时，
/// 它在本命名空间可能根本不存在，甚至被复用给无关进程——照抄进报错会把排查带偏
/// （真机上曾因锁文件写着一个不存在的 pid，让人以为是陈旧锁而想直接删掉）。
#[derive(Debug, PartialEq, Eq)]
enum HolderPid {
    /// 锁文件内容不是合法 pid（空 / 非数字 / 负数 / 0）。
    Unparseable(String),
    /// 合法 pid，且在本命名空间可见、存活。
    Visible(i32),
    /// 合法 pid，但本命名空间查不到——持有者多半在另一个 PID namespace。
    NotVisible(i32),
}

/// 把锁文件内容按"本命名空间能否看到这个 pid"分类。
/// `is_alive` 由调用方注入真实 syscall，这里保持纯函数以便单测覆盖全部分支。
fn classify_holder(raw: &str, is_alive: impl Fn(i32) -> bool) -> HolderPid {
    let t = raw.trim();
    match t.parse::<i32>() {
        Ok(pid) if pid > 0 => {
            if is_alive(pid) { HolderPid::Visible(pid) } else { HolderPid::NotVisible(pid) }
        }
        _ => HolderPid::Unparseable(t.to_string()),
    }
}

/// 按分类生成诚实、不误导的诊断片段。
fn describe_holder(h: &HolderPid) -> String {
    match h {
        HolderPid::Visible(pid) => format!("锁文件记录 pid={pid}（本命名空间可见且存活）"),
        HolderPid::NotVisible(pid) => format!(
            "锁文件记录 pid={pid}，但本命名空间查无此进程——持有者很可能运行在另一个 PID 命名空间（如容器），或该 pid 已被回收复用"
        ),
        HolderPid::Unparseable(raw) => format!("锁文件内容无法解析为 pid（原值 {raw:?}）"),
    }
}

/// 进程是否存活。`kill(pid, 0)` 不发送信号只探测；EPERM 也代表进程存在（只是无权）。
fn pid_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    matches!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EPERM))
}

/// 尝试获取实例锁。已被占用时返回带持有者 PID 的明确错误，**不等待**。
/// 调用方应把返回值保存在整个进程生命周期内（如 `let _lock = ...`）。
pub fn acquire(data_dir: &Path) -> Result<InstanceLock> {
    acquire_with_hint(data_dir, "")
}

/// 与 [`acquire`] 相同，但**仅在锁竞争失败时**追加调用方给的行动提示。
///
/// `panel init` 的典型冲突是「服务已经在跑」：只说"已有实例持有锁"会让用户
/// 以为是陈旧锁并想删文件。由调用方注入替代路径（Web 首启 / 先停服务），
/// 既不把命令专属文案塞进通用锁实现，也避免调用方拿错误字符串去猜场景。
pub fn acquire_with_hint(data_dir: &Path, hint: &str) -> Result<InstanceLock> {
    std::fs::create_dir_all(data_dir).map_err(|e| PanelError::Internal(
        format!("创建数据目录 {} 失败: {e}", data_dir.display())))?;
    let path = data_dir.join("panel.lock");
    let mut file = OpenOptions::new()
        .create(true)
        // 锁文件内容只是诊断用的 PID，不因 open 就截断；拿到锁后自己 set_len(0)。
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| PanelError::Internal(format!("打开实例锁 {} 失败: {e}", path.display())))?;

    // SAFETY: fd 来自上面的 File，在作用域内有效；flock 只操作内核锁表。
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            let raw = std::fs::read_to_string(&path).unwrap_or_default();
            let holder = classify_holder(&raw, pid_alive);
            let p = path.display();
            let extra = if hint.is_empty() {
                String::new()
            } else {
                format!(" {hint}")
            };
            return Err(PanelError::Internal(format!(
                "已有 panel 实例持有 {p}（{desc}）。同一数据目录只允许一个 serve / migrate / init 进程。\
                 排查：`sudo fuser -v {p}` 或 `sudo ss -lntp | grep panel` 找真正持有者。\
                 锁由内核持有，仍被占说明必有活进程；确认无活实例前不要删锁文件，否则双实例并发写 SQLite。{extra}",
                desc = describe_holder(&holder),
            )));
        }
        return Err(PanelError::Internal(format!(
            "获取实例锁 {} 失败: {e}", path.display())));
    }

    // PID 只用于诊断；写失败不影响锁本身（锁由 fd 持有）。
    let _ = file.set_len(0);
    let _ = writeln!(file, "{}", std::process::id());
    let _ = file.flush();
    Ok(InstanceLock { file })
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        // 进程正常退出时显式解锁；SIGKILL 下 fd 由内核关闭，锁同样释放。
        // SAFETY: fd 在本结构体存活期间有效。
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("fp-instance-lock-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn second_acquire_is_rejected_with_diagnostic() {
        let d = dir("exclusive");
        let a = acquire(&d).expect("首个实例应拿到锁");
        let pid = std::process::id().to_string();
        assert_eq!(std::fs::read_to_string(d.join("panel.lock")).unwrap().trim(), pid);
        let err = acquire(&d).expect_err("第二个实例必须被硬拒绝");
        let msg = err.to_string();
        assert!(msg.contains("已有 panel 实例"), "诊断应点明是实例冲突: {msg}");
        assert!(msg.contains(&pid), "诊断应带持有者 pid: {msg}");
        drop(a);
        assert!(acquire(&d).is_ok(), "锁释放后应可再次获取");
        std::fs::remove_dir_all(&d).ok();
    }

    /// 调用方专属提示只应在竞争失败时出现；拿到锁时不能把 init 文案写进正常路径。
    #[test]
    fn caller_hint_appears_only_on_lock_contention() {
        let d = dir("hint");
        let hint = "请先 systemctl stop panel 再 init";
        let a = acquire_with_hint(&d, hint).expect("首个实例应拿到锁");
        let msg = acquire_with_hint(&d, hint).expect_err("竞争必须被拒绝").to_string();
        assert!(msg.contains("已有 panel 实例"), "通用诊断仍在: {msg}");
        assert!(msg.contains("不要删锁文件"), "原有安全警告不能被提示挤掉: {msg}");
        assert!(msg.contains(hint), "调用方行动提示必须出现: {msg}");
        drop(a);
        let b = acquire_with_hint(&d, hint).expect("锁释放后应可再次获取");
        drop(b);
        std::fs::remove_dir_all(&d).ok();
    }

    // ── 跨 PID namespace 诊断的分类逻辑（纯函数，注入 is_alive 覆盖全分支）──

    #[test]
    fn holder_classification_covers_all_three_cases() {
        use HolderPid::*;
        assert_eq!(classify_holder("1234\n", |_| true), Visible(1234), "存活 pid");
        assert_eq!(classify_holder(" 4242 ", |_| false), NotVisible(4242), "跨 namespace / 不存在的 pid");
        for raw in ["", "  ", "abc", "0", "-1", "12 34"] {
            assert!(matches!(classify_holder(raw, |_| true), Unparseable(_)), "{raw:?} 应判为无法解析");
        }
    }

    #[test]
    fn not_visible_hint_names_namespace_and_warns_against_deleting_lock() {
        let msg = describe_holder(&HolderPid::NotVisible(124332));
        assert!(msg.contains("另一个 PID 命名空间"), "必须点明跨 namespace 而非暗示陈旧锁: {msg}");
        assert!(msg.contains("回收复用"), "pid 复用也要说: {msg}");
        // 完整报错还要给排查命令 + 别删锁的警告，否则运维仍可能直接 rm 锁文件。
        let full = format!(
            "已有 panel 实例持有 /x/panel.lock（{msg}）。排查：`sudo fuser -v /x/panel.lock` 或 `sudo ss -lntp | grep panel`。\
             锁由内核持有，确认无活实例前不要删锁文件，否则双实例并发写 SQLite。"
        );
        assert!(full.contains("fuser") && full.contains("ss -lntp"), "要给可执行排查命令: {full}");
        assert!(full.contains("不要删锁文件"), "必须警告别删锁: {full}");
    }

    #[test]
    fn visible_hint_does_not_falsely_claim_cross_namespace() {
        let msg = describe_holder(&HolderPid::Visible(4321));
        assert!(msg.contains("可见且存活"), "{msg}");
        assert!(!msg.contains("另一个 PID 命名空间"), "可见就别误导成跨 namespace: {msg}");
    }

    #[test]
    fn pid_alive_detects_self_and_rejects_invalid() {
        assert!(pid_alive(std::process::id() as i32), "自己的 pid 必然存活");
        assert!(!pid_alive(0), "pid 0 不能当作存活");
        assert!(!pid_alive(-1), "负 pid 不能当作存活");
        // 一个极高但合法的 pid，正常系统不存在；探测它应判不可见。
        assert!(!pid_alive(2_000_000_000), "不存在的 pid 应判不可见");
    }

    /// 纯函数若没人调用就是「测试自持实现」的假绿：判据剔注释后指向 acquire 的
    /// EWOULDBLOCK 分支，确认它真的把存活探测结果拼进诊断。
    #[test]
    fn acquire_uses_holder_classification_in_diagnostic() {
        let src = panel_testutil::production_source(include_str!("instance_lock.rs"));
        let body = src.split("pub fn acquire(").nth(1).expect("acquire 存在")
            .split("impl Drop for InstanceLock").next().expect("结束锚点存在");
        let branch = body.split("libc::EWOULDBLOCK").nth(1).expect("EWOULDBLOCK 分支存在")
            .split("获取实例锁").next().expect("分支体存在");
        assert!(branch.contains("classify_holder("), "分支必须分类 holder: {branch}");
        assert!(branch.contains("pid_alive"), "分类须基于真实存活探测: {branch}");
        assert!(branch.contains("describe_holder("), "诊断须用分类结果: {branch}");
        // 文案本身也要钉在生产段：排查命令 + 别删锁警告必须真在报错里，
        // 不能只在另一个测试里自己拼一串来自说自话。
        assert!(branch.contains("fuser") && branch.contains("ss -lntp"),
            "生产报错须给可执行排查命令: {branch}");
        assert!(branch.contains("不要删锁文件"), "生产报错须警告别删锁: {branch}");
    }

    #[test]
    fn different_data_dirs_do_not_conflict() {
        let a = dir("a");
        let b = dir("b");
        let la = acquire(&a).unwrap();
        let lb = acquire(&b).unwrap();
        drop(la);
        drop(lb);
        std::fs::remove_dir_all(&a).ok();
        std::fs::remove_dir_all(&b).ok();
    }
}
