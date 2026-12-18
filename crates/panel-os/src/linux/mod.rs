//! Linux 平台实现：当前唯一完整实现（设计方案 §0.3.3）。
//!
//! 两个层次，别按目录名猜完成度：
//! - 本目录下的**独立文件**按子系统切分：`metrics` / `process` / `storage` /
//!   `services` / `containers` / `firewall` / `terminal` / `compose_stack` …
//! - `providers/` 是「一个 trait 一个文件」的能力域实现：`packages` / `logs` /
//!   `webserver` / `databases` / `users` / `network` / `storage`。这些文件体量大、
//!   函数多，按契约分组便于与 `traits.rs` 逐条对照。
//!
//! ⚠ `providers/` **曾经叫 `stub/`**：那是骨架期只有个位数 `Unsupported` 占位时的
//! 名字。后来它们大量落地成真实实现（调 dpkg / systemctl / journalctl / docker），
//! 目录名就成了误导——评审时容易被当成占位整目录跳过。判断某能力是否真做了，
//! 看能力矩阵与该函数体，不要看目录名。
//!
//! 纪律：**未实现**的能力必须返回 `PanelError::Unsupported`，禁止返回空 Vec 或
//! `Ok(())` 假装成功——能力矩阵靠它把 UI 正确置灰。

pub mod containers;
/// 面板编排（Compose stack）的存储与渲染：JSON 单一事实源 + 生成 compose.yaml。
pub mod compose_stack;
pub mod files;
/// 第三方官方 apt 源注入（方案1：加官方源；含 GPG 指纹校验）。
pub mod repo;
pub mod fail2ban;
pub mod firewall;
pub mod firewall_nft;
pub mod metrics;
pub mod scheduler;
pub mod security;
/// SSH 端口可配置（P1-7）：drop-in 写入 + 端口占用预检 + `sshd -t` 校验失败回滚。
pub mod ssh_port;
pub mod services;
pub mod providers;
pub mod terminal;

use crate::{
    cmd::Bin,
    paths::{LinuxPathLayout, PathLayout},
    traits::*,
};
use panel_core::{PlatformInfo, Result};
use std::sync::Arc;

/// 平台能力聚合（进程内单例，注入给业务层）
pub struct LinuxOsAdapter {
    pub paths: Arc<LinuxPathLayout>,
    pub metrics: Arc<metrics::LinuxMetrics>,
    pub services: Arc<services::LinuxServices>,
    pub firewall: Arc<dyn FirewallProvider>,
    pub packages: Arc<providers::LinuxPackages>,
    pub logs: Arc<providers::LinuxLogs>,
    pub scheduler: Arc<scheduler::LinuxScheduler>,
    pub security: Arc<security::LinuxSecurity>,
    pub webserver: Arc<providers::LinuxWebServer>,
    pub databases: Arc<providers::LinuxDatabases>,
    pub containers: Arc<containers::LinuxContainers>,
    pub terminal: Arc<terminal::LinuxTerminal>,
    pub users: Arc<providers::LinuxUsers>,
    pub network: Arc<providers::LinuxNetwork>,
    pub storage: Arc<providers::LinuxStorage>,
    pub files: Arc<files::LinuxFileProvider>,
    pub platform: PlatformInfo,
}

impl LinuxOsAdapter {
    pub fn new() -> Self {
        let paths = Arc::new(LinuxPathLayout::default());
        let firewall = make_firewall(&paths);
        Self {
            metrics: Arc::new(metrics::LinuxMetrics::new()),
            services: Arc::new(services::LinuxServices::detect()),
            firewall,
            packages: Arc::new(providers::LinuxPackages::detect()),
            logs: Arc::new(providers::LinuxLogs::detect(paths.clone())),
            scheduler: Arc::new(scheduler::LinuxScheduler),
            security: Arc::new(security::LinuxSecurity),
            // webserver 需要路径布局（站点 conf 落盘到 web_conf_dir），故显式注入
            webserver: Arc::new(providers::LinuxWebServer::detect(paths.clone())),
            databases: Arc::new(providers::LinuxDatabases),
            // 容器探测依赖 socket 路径（走 PathLayout，不硬编码），故注入 paths
            containers: Arc::new(containers::LinuxContainers::detect(paths.clone())),
            // 终端只需探测 shell 是否存在（纯文件检查），无需 paths
            terminal: Arc::new(terminal::LinuxTerminal::detect()),
            users: Arc::new(providers::LinuxUsers),
            network: Arc::new(providers::LinuxNetwork),
            storage: Arc::new(providers::LinuxStorage),
            files: Arc::new(files::LinuxFileProvider),
            platform: detect_platform(),
            paths,
        }
    }

    /// 用配置感知的路径布局构造适配器（覆盖 `site_root`/`data`/`log` 等）。
    /// **paths 会被注入 webserver / logs / containers**（均依赖路径布局），
    /// 必须与 `paths` 字段同源。
    /// `serve` 在加载配置后必须用它重建适配器，否则运行期 `site_root()` 等
    /// `[paths]` 覆盖不生效（落入 `LinuxPathLayout::default()` = /var/www）。
    pub fn with_paths(paths: Arc<LinuxPathLayout>) -> Self {
        let mut s = Self::new();
        // 防火墙的持久化文件落在 data_dir，必须跟着覆盖后的 paths 重建（否则写到默认路径）
        s.firewall = make_firewall(&paths);
        s.webserver = Arc::new(providers::LinuxWebServer::detect(paths.clone()));
        s.logs = Arc::new(providers::LinuxLogs::detect(paths.clone()));
        s.containers = Arc::new(containers::LinuxContainers::detect(paths.clone()));
        s.paths = paths;
        s
    }
}

impl LinuxOsAdapter {
    pub fn files(&self) -> &Arc<files::LinuxFileProvider> { &self.files }
}

impl Default for LinuxOsAdapter { fn default() -> Self { Self::new() } }

/// 选择防火墙后端：ufw 优先（仅它经过完整实现与测试），其次 nftables；
/// 都没有则退回一个「诚实报不支持」的占位（LinuxFirewall 的 None 后端）。
///
/// 注意：`Arc<dyn FirewallProvider>` 是 trait object——能力位由具体实现决定，
/// 路由层据此置灰 UI，绝不伪造成功。
fn make_firewall(paths: &Arc<LinuxPathLayout>) -> Arc<dyn FirewallProvider> {
    if Bin::Ufw.available() {
        // ufw 自带 /etc/ufw 持久化，不需要面板落盘
        Arc::new(firewall::LinuxFirewall::detect())
    } else if firewall_nft::NftFirewall::available() {
        // nft 规则是纯内存态：落盘到 data_dir，由 serve 启动时 restore_persisted() 装回
        Arc::new(firewall_nft::NftFirewall::new(Some(paths.data_dir().join("panelfw.nft"))))
    } else {
        Arc::new(firewall::LinuxFirewall::detect())
    }
}

/// 从 `/etc/os-release` 内容解析发行版标识（纯函数，便于把各种字段组合钉死）。
///
/// 稳定版保持历史格式 `ID:VERSION_ID`（`debian:12`，即 openapi 示例）；
/// 滚动发行版没有 `VERSION_ID`（Debian forky/sid 实测如此），若因此把整个
/// `distro` 置 `null`，前端会拿 `os=linux` 顶包，把「发行版」显示成 Linux——
/// 系统族不是发行版，故先试 `ID:VERSION_CODENAME`，再退 `ID`，最后退 `PRETTY_NAME`。
pub fn parse_distro(os_release: &str) -> Option<String> {
    let mut id = None;
    let mut ver = None;
    let mut codename = None;
    let mut pretty = None;
    for line in os_release.lines() {
        let value = |key: &str| {
            line.strip_prefix(key)
                .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_string())
                .filter(|v| !v.is_empty())
        };
        if let Some(v) = value("ID=") { id = Some(v); }
        if let Some(v) = value("VERSION_ID=") { ver = Some(v); }
        if let Some(v) = value("VERSION_CODENAME=") { codename = Some(v); }
        if let Some(v) = value("PRETTY_NAME=") { pretty = Some(v); }
    }
    if let (Some(i), Some(v)) = (&id, &ver) { return Some(format!("{i}:{v}")); }
    if let (Some(i), Some(c)) = (&id, &codename) { return Some(format!("{i}:{c}")); }
    id.or(codename).or(pretty)
}

/// 读取 /etc/os-release，避免硬编码发行版分支
pub fn detect_platform() -> PlatformInfo {
    let distro = std::fs::read_to_string("/etc/os-release").ok().and_then(|s| parse_distro(&s));
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok().map(|s| s.trim().to_string());
    PlatformInfo {
        os: panel_core::Os::Linux,
        arch: match std::env::consts::ARCH {
            "x86_64" => panel_core::Arch::X86_64,
            "aarch64" => panel_core::Arch::Aarch64,
            "arm" => panel_core::Arch::Armv7,
            _ => panel_core::Arch::X86,
        },
        init: services::LinuxServices::detect().init_system(),
        distro,
        kernel,
    }
}

/// 宿主规模探测（内存 MB / CPU 数）。只读 procfs，零子进程。
pub fn host_profile() -> (u64, u32) {
    let mem_mb = std::fs::read_to_string("/proc/meminfo").ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("MemTotal:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok()))
        .map(|kb| kb / 1024)
        .unwrap_or(1024);
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32).unwrap_or(1);
    (mem_mb, cpus)
}

/// 宿主在线逻辑 CPU 数（**不被 cgroup CPUQuota / 进程亲和性压缩**）。
///
/// `host_profile()` 用 `available_parallelism()`，它尊重 CPUQuota：单元的
/// `CPUQuota=20%` 会把 2 核机器报成 1 核。而 `/proc/loadavg` 的 load1 和档位探测
/// 都是宿主口径：拿压缩后的核数当负载分母会把负载放大数倍（实测 3.40 / 1 = 340%，
/// 而宿主实际是 3.40 / 2 = 170%），拿它判档会把 16G/2 核机器判成 nano。两条口径
/// 必须各自独立。
pub fn online_cpu_count() -> u32 {
    if let Ok(s) = std::fs::read_to_string("/sys/devices/system/cpu/online") {
        let n = parse_cpu_list(&s);
        if n > 0 { return n; }
    }
    if let Ok(s) = std::fs::read_to_string("/proc/cpuinfo") {
        let n = s.lines().filter(|l| l.starts_with("processor")).count() as u32;
        if n > 0 { return n; }
    }
    std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1)
}

/// 解析 sysfs 在线 CPU 列表：`"0-3,6,8-9"` → 7。任一段非法则返回 0（触发下一级回退）。
fn parse_cpu_list(s: &str) -> u32 {
    let mut total = 0u32;
    for part in s.trim().split(',') {
        let part = part.trim();
        if part.is_empty() { continue; }
        match part.split_once('-') {
            Some((a, b)) => {
                let (Ok(a), Ok(b)) = (a.parse::<u32>(), b.parse::<u32>()) else { return 0 };
                if b < a { return 0; }
                total = total.saturating_add(b - a + 1);
            }
            None => {
                if part.parse::<u32>().is_err() { return 0; }
                total = total.saturating_add(1);
            }
        }
    }
    total
}

/// 数据目录文件系统检查：网络文件系统上 WAL 不可靠，必须拒绝启动（设计方案 §1.4-7）
pub fn check_data_dir_fs(path: &std::path::Path) -> Result<(String, bool)> {
    use std::ffi::CString;
    let Ok(c) = CString::new(path.to_string_lossy().as_bytes()) else {
        return Err(panel_core::PanelError::Internal("bad path".into()));
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return Err(panel_core::PanelError::Internal("statfs failed".into()));
    }
    // 魔数：NFS_SUPER_MAGIC 0x6969 / CIFS 0xFF534D42 / 9P 0x01021997 / OVERLAYFS 0x794c7630
    let is_network = matches!(st.f_type as u64,
        0x6969 | 0xFF534D42 | 0x01021997 | 0x517B | 0xFE534D42);
    let name = match st.f_type as u64 {
        0xEF53 => "ext4/ext3/ext2",
        0x9123683E => "btrfs",
        0x58465342 => "xfs",
        0x794c7630 => "overlayfs",
        0x6969 => "nfs",
        0xFF534D42 => "cifs",
        _ => "unknown",
    };
    Ok((name.to_string(), is_network))
}
pub use files::{LinuxFileProvider, is_sensitive_path};

/// 本机时区名（IANA，如 `Asia/Shanghai`）；读不到返回 `None`。
///
/// 只用于**展示**（前端顶栏的「服务器时区」提示），不参与任何时间换算——
/// 换算一律用 [`scheduler::local_utc_offset_secs_at`] 的 libc 结果。两处各算一套
/// 就会在最要命的地方打架：偏移显示 +08:00 而 cron 预览按别的时区算。
///
/// 两条来源按可靠性排序：`/etc/localtime` 通常是指向 zoneinfo 的符号链接
/// （容器只挂这一个文件时仍可解析）；`/etc/timezone` 是 Debian/Ubuntu 的纯文本
/// 记录，部分发行版没有。都读不到就给 None，前端退化为只显示偏移。
pub fn local_tz_name() -> Option<String> {
    if let Ok(p) = std::fs::read_link("/etc/localtime") {
        let s = p.to_string_lossy();
        if let Some(i) = s.find("/zoneinfo/") {
            let name = s[i + "/zoneinfo/".len()..].trim();
            if !name.is_empty() && !name.contains('\n') {
                return Some(name.to_string());
            }
        }
    }
    let raw = std::fs::read_to_string("/etc/timezone").ok()?;
    let name = raw.lines().next().unwrap_or("").trim();
    if name.is_empty() { None } else { Some(name.to_string()) }
}

#[cfg(test)]
mod distro_tests {
    use super::parse_distro;

    #[test]
    fn stable_keeps_id_colon_version_id() {
        let src = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n";
        assert_eq!(parse_distro(src).as_deref(), Some("debian:12"));
    }

    #[test]
    fn rolling_without_version_id_falls_back_to_codename() {
        // 本机 Debian forky/sid 的真实字段组合（无 VERSION_ID）。
        let src = "PRETTY_NAME=\"Debian GNU/Linux forky/sid\"\nID=debian\nVERSION_CODENAME=forky\n";
        assert_eq!(parse_distro(src).as_deref(), Some("debian:forky"));
    }

    #[test]
    fn id_only_then_pretty_name() {
        assert_eq!(parse_distro("ID=alpine\n").as_deref(), Some("alpine"));
        assert_eq!(parse_distro("PRETTY_NAME=\"Custom GNU/Linux 9 (x)\"\n").as_deref(),
            Some("Custom GNU/Linux 9 (x)"));
    }

    #[test]
    fn empty_values_do_not_become_a_distro() {
        assert_eq!(parse_distro(""), None);
        assert_eq!(parse_distro("ID=\nVERSION_ID=\"\"\n").as_deref(), None);
    }

    #[test]
    fn detect_platform_really_calls_the_parser() {
        // 只测纯函数挡不住「函数写了但探测仍用旧逻辑」：判据必须指向生产段。
        let prod = panel_testutil::production_source(include_str!("mod.rs"));
        assert_eq!(prod.matches("parse_distro(&s)").count(), 1,
            "detect_platform 必须且只能调用一次 parse_distro");
    }

    /// 时区名只用于展示，但「读回来一个垃圾串」会让顶栏显示成乱码。
    /// 判据：要么 None，要么是 IANA 形状（`Area/City`，`UTC` 例外），且不含换行。
    #[test]
    fn tz_name_is_none_or_iana_shaped() {
        if let Some(n) = super::local_tz_name() {
            assert!(!n.contains('\n'), "时区名不该含换行：{n:?}");
            assert!(!n.trim().is_empty(), "时区名不该是空白");
            assert!(n == "UTC" || n.contains('/'), "不像 IANA 时区名：{n:?}");
        }
    }

    /// 本机（Debian 系）必有 localtime 或 timezone 之一：两者都在却读不出名字，
    /// 说明解析逻辑坏了，而不是「这台机器没时区」。
    #[test]
    fn tz_name_resolves_when_source_files_exist() {
        let has_src = std::path::Path::new("/etc/localtime").exists()
            || std::path::Path::new("/etc/timezone").exists();
        if !has_src { eprintln!("[skip] 本机无 /etc/localtime 与 /etc/timezone"); return; }
        assert!(super::local_tz_name().is_some(), "时区来源文件存在却解析不出名字");
    }

    #[test]
    fn parse_cpu_list_counts_ranges_and_singletons() {
        for (s, want) in [("0", 1), ("0-1", 2), ("0-3,6,8-9", 7), ("  2-4 , 7 \n", 4)] {
            assert_eq!(super::parse_cpu_list(s), want, "解析 {s:?} 错了");
        }
        for bad in ["", "x", "3-1", "0-x", "-1"] {
            assert_eq!(super::parse_cpu_list(bad), 0, "非法片段 {bad:?} 必须触发回退");
        }
    }

    /// 旧实现返回 available_parallelism()：在 CPUQuota=20% 的 systemd 单元里是 1，
    /// 而 /proc/cpuinfo 是 2 —— 这条断言在旧实现下必红。
    #[test]
    fn online_cpu_count_uses_host_wide_count_not_cgroup_quota() {
        let expected = std::fs::read_to_string("/proc/cpuinfo").ok()
            .map(|s| s.lines().filter(|l| l.starts_with("processor")).count() as u32)
            .filter(|n| *n > 0);
        let Some(expected) = expected else {
            eprintln!("[skip] 无 /proc/cpuinfo，无法做宿主口径比对");
            return;
        };
        assert_eq!(super::online_cpu_count(), expected,
            "负载分母必须是宿主在线核数，不能被 CPUQuota 压成 1");
    }
}
