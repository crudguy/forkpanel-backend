//! 交互式终端（Web 终端）的能力探测。
//!
//! 只回答"有没有可用的交互 shell"。**不在这里创建 PTY** —— PTY 创建属
//! 子进程出口，统一收敛在 `crate::cmd::spawn_pty`（CI 门禁 [1] 的不变量）。

use crate::cmd::Bin;
use crate::traits::TerminalProvider;

/// Linux：交互 shell 优先带语法高亮的 `zsh`，其次 `bash`，最后 `sh`。
///
/// `Bin::available()` 是**纯文件存在性检查**，不执行任何命令——能力位在进程
/// 启动时求值，绝不能有副作用或阻塞。
///
/// ⚠ zsh 的准入条件是「zsh 可执行文件 + 高亮插件脚本**都在**」：只装了 zsh 而
/// 没装 `zsh-syntax-highlighting` 时仍用 bash。否则用户会以为高亮已生效，实际
/// 只是换了个没有高亮的 shell——「能力位不撒谎」在这里就是按插件存在性降级。
#[derive(Debug, Default)]
pub struct LinuxTerminal;

impl LinuxTerminal {
    pub fn detect() -> Self { Self }
}

/// 纯优先级选择：把「探测结果」与「排序规则」分开，测试才能构造
/// 「装了 zsh 但没插件」这种本机不一定存在的负向场景。
fn pick_shell(zsh_ready: bool, bash: bool, sh: bool) -> Option<Bin> {
    // 顺序即优先级：zsh + 高亮插件最接近「现代终端」的输入体验；
    // bash 的补全/历史/job control 同样完整，作为没装插件时的默认；
    // 回退 sh 只为兼容极简容器镜像。
    if zsh_ready { Some(Bin::Zsh) }
    else if bash { Some(Bin::Bash) }
    else if sh { Some(Bin::Sh) }
    else { None }
}

impl TerminalProvider for LinuxTerminal {
    fn available(&self) -> bool { self.shell().is_some() }

    fn shell(&self) -> Option<Bin> {
        let zsh_ready = Bin::Zsh.available()
            && crate::paths::zsh_highlighting_script().is_file();
        pick_shell(zsh_ready, Bin::Bash.available(), Bin::Sh.available())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_detection_is_consistent_with_availability() {
        let t = LinuxTerminal::detect();
        assert_eq!(t.available(), t.shell().is_some(),
            "available() 必须与 shell() 同源，否则 UI 会出现「能用但没 shell」");
    }

    #[test]
    fn shell_priority_matches_local_probe() {
        let t = LinuxTerminal::detect();
        let zsh_ready = Bin::Zsh.available()
            && crate::paths::zsh_highlighting_script().is_file();
        assert_eq!(t.shell(), pick_shell(zsh_ready, Bin::Bash.available(), Bin::Sh.available()),
            "provider 必须走同一套优先级，不能自己另写一份探测");
        assert_eq!(t.available(), t.shell().is_some(),
            "available() 必须与 shell() 同源，否则 UI 会出现「能用但没 shell」");
    }

    /// 负向对照用纯函数构造「装了 zsh 但没插件」：本机装了插件也能验，
    /// 不会退化成依赖本机状态的恒绿断言。
    #[test]
    fn zsh_without_plugin_falls_back_to_bash_or_sh() {
        assert_eq!(pick_shell(false, true, true), Some(Bin::Bash));
        assert_eq!(pick_shell(false, false, true), Some(Bin::Sh));
        assert_eq!(pick_shell(false, false, false), None);
        assert_eq!(pick_shell(true, true, true), Some(Bin::Zsh),
            "插件在位时必须真的选 zsh，否则高亮永远不会生效");
    }
}
