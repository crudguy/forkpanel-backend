//! 全平台路径布局 —— 消灭硬编码的第一道防线（设计方案 §0.3.4）。
//!
//! 规则：业务层**禁止**出现 "/etc/nginx"、"/var/www"、'/' 拼接等字面量，
//! 一律通过 `PathLayout` 获取。CI 门禁 grep 这些字面量（见 ci/check-layering.sh）。

use std::path::{Path, PathBuf};

pub trait PathLayout: Send + Sync {
    fn config_dir(&self) -> PathBuf;
    fn data_dir(&self) -> PathBuf;
    fn log_dir(&self) -> PathBuf;
    fn cache_dir(&self) -> PathBuf;
    fn tmp_dir(&self) -> PathBuf;
    fn site_root(&self) -> PathBuf;
    fn web_conf_dir(&self) -> PathBuf;      // nginx conf.d / caddy sites / IIS 配置目录
    /// caddy 站点片段目录（`/etc/caddy/sites`，靠主 Caddyfile import 加载）。
    /// 与 `web_conf_dir`（nginx）并列：都是面板部署站点时**直写**的 /etc 落点，
    /// systemd 单元的 ReadWritePaths 必须放行，否则建站在官方单元下必然 EROFS。
    fn caddy_sites_dir(&self) -> PathBuf;
    /// 站点独立日志目录（`<data_dir>/log`）：建站时由 `sites` 写入，日志页也从
    /// 这里发现与读取。**唯一事实源**，写入方与读取方都必须经此，不得各拼一份。
    fn site_log_dir(&self) -> PathBuf;
    fn service_dir(&self) -> PathBuf;       // systemd unit / launchd plist / 无意义时返回空
    /// SSH drop-in 目录：改端口（`ssh_port.rs`）与基线加固（`security.rs`）都写这里。
    /// 与 `service_dir` 同属「面板功能必写、但 `ProtectSystem=strict` 默认只读」的
    /// `/etc` 落点——systemd 单元的 `ReadWritePaths` 必须放行，否则改端口必 EROFS。
    /// 提供默认实现，让仅有 Linux 语义的布局不必各自重复定义。
    fn ssh_dropin_dir(&self) -> PathBuf { PathBuf::from("/etc/ssh/sshd_config.d") }
    fn cron_dir(&self) -> PathBuf;
    fn script_dir(&self) -> PathBuf;        // 计划任务脚本（受限目录，防任意命令）
    fn backup_dir(&self) -> PathBuf;
    /// 容器守护进程的本地套接字（Linux: docker/podman 的 unix socket）。
    /// 返回**空路径**表示本平台无此概念（Linux 上恒为真实 socket 路径）。
    /// 这是"守护进程是否可达"探测的入口——二进制存在不代表可用。
    fn container_socket(&self) -> PathBuf;
    /// 默认站点运行身份（Linux: www-data）
    fn default_web_user(&self) -> &'static str;
    fn sqlite_path(&self) -> PathBuf { self.data_dir().join("panel.db") }
}

/// 让 `Arc<dyn PathLayout>` **本身**也是 `PathLayout`，逐项转发。
///
/// 存在理由：跨平台重构后 `build_layout()` 返回 `Arc<dyn PathLayout>`，而
/// `ensure_dirs(&dyn PathLayout)` / `doctor::run(.., &dyn PathLayout, ..)` 这类
/// 签名收的是 trait 对象引用。`&Arc<dyn PathLayout>` **不会**自动变成
/// `&dyn PathLayout`（deref 强制转换在"引用套引用"的场景不自动触发），
/// 于是 15 个调用点全部 E0277。
///
/// 两种修法对比：
/// - 逐个调用点写 `&*layout0`：可行，但 15 处手改易漏，且新增调用点还会再踩；
/// - 本 blanket impl：一次修复，`&Arc<dyn PathLayout>` 直接满足约束，
///   对 `Arc` 包装的任何持有方式都成立。
///
/// 选后者：它让"持有布局"的形式对调用方透明，正是跨平台本来要的效果。
impl PathLayout for std::sync::Arc<dyn PathLayout> {
    fn config_dir(&self) -> PathBuf { (**self).config_dir() }
    fn data_dir(&self) -> PathBuf { (**self).data_dir() }
    fn log_dir(&self) -> PathBuf { (**self).log_dir() }
    fn cache_dir(&self) -> PathBuf { (**self).cache_dir() }
    fn tmp_dir(&self) -> PathBuf { (**self).tmp_dir() }
    fn site_root(&self) -> PathBuf { (**self).site_root() }
    fn web_conf_dir(&self) -> PathBuf { (**self).web_conf_dir() }
    fn caddy_sites_dir(&self) -> PathBuf { (**self).caddy_sites_dir() }
    fn site_log_dir(&self) -> PathBuf { (**self).site_log_dir() }
    fn service_dir(&self) -> PathBuf { (**self).service_dir() }
    fn ssh_dropin_dir(&self) -> PathBuf { (**self).ssh_dropin_dir() }
    fn cron_dir(&self) -> PathBuf { (**self).cron_dir() }
    fn script_dir(&self) -> PathBuf { (**self).script_dir() }
    fn backup_dir(&self) -> PathBuf { (**self).backup_dir() }
    fn container_socket(&self) -> PathBuf { (**self).container_socket() }
    fn default_web_user(&self) -> &'static str { (**self).default_web_user() }
    fn sqlite_path(&self) -> PathBuf { (**self).sqlite_path() }
}

/// zsh 语法高亮插件主脚本（Debian 包 `zsh-syntax-highlighting` 的落点）。
///
/// 只有它存在时终端才把 zsh 放在 shell 优先级首位——否则「装了 zsh 但没装插件」
/// 会让用户以为高亮生效了，实际仍是普通 zsh。启用方式见 `docs/deployment.md`：
/// 需 `/etc/zsh/zshrc` 里 `source` 本文件（系统级 zshrc 是 Debian 的交互 shell 入口）。
pub fn zsh_highlighting_script() -> PathBuf {
    PathBuf::from("/usr/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh")
}

/// 面板二进制安装路径（与 `deploy/install.sh` 的 `BIN_DST` 对齐：`$PREFIX/bin/panel`，
/// `PREFIX` 默认 `/usr/local`）。卸载时只删这个固定路径，**绝不删 `current_exe()`**——
/// 否则在 E2E namespace 里会误删宿主构建产物。
///
/// 定义在本文件（panel-os 内）即被 `check-layering.sh` 规则 [3] 豁免：平台默认目录
/// 本就是平台知识，业务层应经此函数获取，而不是自己拼 `/usr/local/bin`。
pub fn panel_bin_install_path() -> PathBuf {
    PathBuf::from("/usr/local/bin/panel")
}

/// install.sh 为绕过 sudo `secure_path` 补的软链目录（默认 `/usr/bin`）。
/// 管理员改过 sudoers 时 `/usr/local/bin` 可能不在 secure_path 里，安装输出里的
/// `sudo panel` 就会报 command not found；软链让这条命令一定可用。
/// `SUDO_BIN_DIR` 只给隔离 E2E 用，避免测试写到宿主 /usr/bin。
pub fn sudo_bin_dir() -> PathBuf {
    std::env::var_os("SUDO_BIN_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/bin"))
}

/// 公网暴露脚本安装路径（与 `deploy/install.sh` 的 `EXPOSE_DST` 对齐：
/// `$SHARE_PREFIX/expose-public.sh`，`SHARE_PREFIX` 默认 `/usr/local/share/forkpanel`）。
///
/// 定义在本文件（panel-os 内）即被 `check-layering.sh` 规则 [3] 豁免：平台默认目录
/// 本就是平台知识，业务层应经此函数获取，而不是自己拼 `/usr/local/share/forkpanel`。
/// `panel expose` 子命令通过本函数定位脚本，再经 `panel-os::Bin::Bash` argv 直传调用，
/// 不重写其 fail-closed 逻辑（绝不绑 0.0.0.0、防火墙白名单掩码 0 即 0.0.0.0/0 被拒）。
pub fn panel_expose_script_path() -> PathBuf {
    PathBuf::from("/usr/local/share/forkpanel/expose-public.sh")
}

/// 公网暴露脚本落下的 nginx 反代配置（存在 = 正在对外暴露）。
///
/// 与 `deploy/expose-public.sh` 的 `NGINX_CONF` 严格对齐——这是"是否已暴露"的
/// **唯一判据**，改脚本里的路径必须同步改这里，否则 UI 会显示"未暴露"实则已开。
pub fn expose_nginx_conf_path() -> PathBuf {
    PathBuf::from("/etc/nginx/conf.d/forkpanel-public-access.conf")
}

/// 启用 HTTPS 终结时脚本落的 systemd drop-in（存在 = 有 TLS）。
///
/// 与脚本的 `TLS_DROPIN` 对齐。注意它只是"启用了 TLS"的标记，不保证证书有效。
pub fn expose_tls_dropin_path() -> PathBuf {
    PathBuf::from("/etc/systemd/system/panel.service.d/panel-tls.conf")
}

/// 公网暴露脚本使用的证书目录（与脚本 `CERT_DIR` 严格对齐）。
///
/// nginx 配置固定引用这里的 `fullchain.pem` / `privkey.pem`，因此 CA 证书签发后
/// **覆盖这两个文件即可完成切换**，无需重跑脚本或改 nginx 配置。
pub fn expose_cert_dir() -> PathBuf {
    PathBuf::from("/var/lib/forkpanel/ssl/public-access")
}

/// 公网暴露脚本的 HTTP-01 挑战根目录（与脚本 `WEBROOT` 严格对齐）。
pub fn expose_acme_webroot() -> PathBuf {
    PathBuf::from("/var/www/html")
}

/// Debian 系第三方 apt 源的隔离 keyring 目录。
///
/// `LinuxRepo::ensure_repo`（写 keyring）与安装器下发的 systemd `ReadWritePaths`
/// （`panel-cli::bootstrap::writable_dirs`）都直写它，必须同源：任一处单独改目录，
/// 硬化单元（`ProtectSystem=strict`）下加源第一步就会 EROFS。
///
/// 定义在本文件（panel-os 内）即被 `check-layering.sh` 规则 [3] 豁免：发行版包管理
/// 目录属平台知识，业务层应经此函数获取，而不是自己拼 `/etc/apt/...`。
pub fn apt_keyrings_dir() -> PathBuf {
    PathBuf::from("/etc/apt/keyrings")
}

/// Debian 系第三方 apt 源的清单目录（`*.list` / `*.sources`）。理由同 [`apt_keyrings_dir`]。
pub fn apt_sources_list_dir() -> PathBuf {
    PathBuf::from("/etc/apt/sources.list.d")
}

/// certbot deploy-hook 脚本路径。必须是**固定路径**：certbot 会把它写进
/// `/etc/letsencrypt/renewal/*.conf`，续期时按这个绝对路径回调；带随机数会失效。
pub fn expose_cert_deploy_hook_path() -> PathBuf {
    PathBuf::from("/var/lib/forkpanel/ssl/expose-cert-deploy-hook.sh")
}

/// 站点标识的文件名安全化：仅保留 `[A-Za-z0-9._-]`，其余替换为 `_`，空串回退 `site`。
///
/// 站点配置文件（`panel-<slug>.conf`）与站点日志文件（`<slug>.access.log`）都由此派生，
/// 保证 **provider 与业务层命名一致**，避免两处各写一份而漂移。
pub fn slug(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' })
        .collect();
    if out.is_empty() { out.push_str("site"); }
    out
}

// ───────────────────────── 覆盖值（跨平台） ─────────────────────────

/// 配置里 `[paths]` 的覆盖值，**平台无关**。
///
/// 为什么用结构体而不是 4 个 `Option<PathBuf>` 位置参数：后者在调用点有
/// `(config, site_root, data, log)` 四连 `None`，顺序写错编译器不会报错，
/// 只会让"站点根目录"静默落到"日志目录"上。具名字段从根上消掉这个错误面。
#[derive(Debug, Clone, Default)]
pub struct PathOverrides {
    pub config_dir: Option<PathBuf>,
    pub site_root: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub log_dir: Option<PathBuf>,
}

impl PathOverrides {
    /// 全部为 `None` 的覆盖（即"用平台默认"）。语义比 `Default::default()` 更明确。
    pub fn none() -> Self { Self::default() }

    /// 有任意一项被配置覆盖？用于判断是否需要重建布局。
    pub fn is_empty(&self) -> bool {
        self.config_dir.is_none() && self.site_root.is_none()
            && self.data_dir.is_none() && self.log_dir.is_none()
    }
}

/// 构造**当前平台**的路径布局并套用配置覆盖 —— 跨平台唯一入口。
///
/// 存在理由：此前 `panel-os::adapter_with_overrides()` 与 `panel-cli::build_layout()`
/// **各建一份** `LinuxPathLayout`，靠"传入的参数恰好一致"保持同步。那是脆弱的一致性：
/// 任一处改了覆盖顺序或漏传一项，运行时布局与 CLI 打印/建目录用的布局就分叉，
/// 而编译与测试全绿。收敛到本函数后，两者必然同源。
///
/// 返回值是 `Arc<dyn PathLayout>`（而非具体类型）——CLI 若持有 `LinuxPathLayout`
/// 具体类型，就绑死 Linux，非 Linux 目标编译不过（CI 门禁 [4c] 的同源问题）。
pub fn layout_with_overrides(ov: &PathOverrides) -> std::sync::Arc<dyn PathLayout> {
    #[cfg(feature = "force-mock")]
    {
        let _ = ov;
        std::sync::Arc::new(crate::mock::MockPathLayout)
    }
    #[cfg(all(target_os = "linux", not(feature = "force-mock")))]
    {
        std::sync::Arc::new(LinuxPathLayout::default().with_overrides(
            ov.config_dir.clone(),
            ov.site_root.clone(),
            ov.data_dir.clone(),
            ov.log_dir.clone(),
        ))
    }
    #[cfg(not(any(target_os = "linux", feature = "force-mock")))]
    {
        // 非 Linux 目标（本面板不支持，见 panel-core 的平台枚举注释）：用 mock 内存视图。
        let _ = ov;
        std::sync::Arc::new(crate::mock::MockPathLayout)
    }
}

// ───────────────────────── Linux 实现 ─────────────────────────

#[derive(Clone)]
pub struct LinuxPathLayout {
    /// 允许被配置覆盖（config.toml [paths]），但**不允许业务层绕过 trait 直接拼接**
    prefix: PathBuf,
    site_root: PathBuf,
    data_dir: PathBuf,
    log_dir: PathBuf,
}

impl Default for LinuxPathLayout {
    fn default() -> Self {
        Self {
            prefix: PathBuf::from("/etc/forkpanel"),
            site_root: PathBuf::from("/var/www"),
            data_dir: PathBuf::from("/var/lib/forkpanel"),
            log_dir: PathBuf::from("/var/log/forkpanel"),
        }
    }
}

impl LinuxPathLayout {
    pub fn with_overrides(mut self, config: Option<PathBuf>, site_root: Option<PathBuf>,
                          data_dir: Option<PathBuf>, log_dir: Option<PathBuf>) -> Self {
        if let Some(v) = config { self.prefix = v; }
        if let Some(v) = site_root { self.site_root = v; }
        if let Some(v) = data_dir { self.data_dir = v; }
        if let Some(v) = log_dir { self.log_dir = v; }
        self
    }
}

impl PathLayout for LinuxPathLayout {
    fn config_dir(&self) -> PathBuf { self.prefix.clone() }
    fn data_dir(&self) -> PathBuf { self.data_dir.clone() }
    fn log_dir(&self) -> PathBuf { self.log_dir.clone() }
    fn cache_dir(&self) -> PathBuf { self.data_dir.join("cache") }
    fn tmp_dir(&self) -> PathBuf { self.data_dir.join("tmp") }
    fn site_root(&self) -> PathBuf { self.site_root.clone() }
    fn web_conf_dir(&self) -> PathBuf {
        // 仅作为默认值：实际应由 WebServerProvider 探测（不同发行版差异大）
        if self.prefix.join("nginx").exists() { self.prefix.join("nginx/conf.d") }
        else { PathBuf::from("/etc/nginx/conf.d") }
    }
    fn caddy_sites_dir(&self) -> PathBuf { PathBuf::from("/etc/caddy/sites") }
    fn site_log_dir(&self) -> PathBuf { self.data_dir.join("log") }
    fn service_dir(&self) -> PathBuf { PathBuf::from("/etc/systemd/system") }
    fn cron_dir(&self) -> PathBuf { PathBuf::from("/etc/cron.d") }
    fn script_dir(&self) -> PathBuf { self.data_dir.join("scripts") }
    fn backup_dir(&self) -> PathBuf { self.data_dir.join("backups") }
    /// Docker/Podman 的默认 unix socket。rootless 场景（`$XDG_RUNTIME_DIR/docker.sock`）
    /// 不在探测范围内——面板通常以服务身份运行，探测的是系统级 daemon。
    fn container_socket(&self) -> PathBuf { PathBuf::from("/var/run/docker.sock") }
    fn default_web_user(&self) -> &'static str { "www-data" }
}

// ───────────────────────── 路径沙箱 ─────────────────────────
//
// 所有用户输入路径必须过此函数。流程：
//   拼接 → canonicalize（解析 .. 与符号链接）→ 前缀断言 → 可选 lstat 校验
// 任一失败返回 PanelError::PathEscape（HTTP 50001）。

use panel_core::{PanelError, Result, SafePath};

/// 判断 `child` 是否位于 `root` 之内（逐组件比较，避免字符串前缀误判
/// 如 /var/www-evil 被 /var/www 前缀命中）
pub fn is_within(root: &Path, child: &Path) -> bool {
    let r = match root.canonicalize() { Ok(p) => p, Err(_) => return false };
    let c = match child.canonicalize() { Ok(p) => p, Err(_) => return false };
    // Path::starts_with 是**组件级**比较，天然排除 /var/www-evil 被 /var/www 命中的误判
    c.starts_with(&r)
}

/// 安全路径解析：root 为用户可见的允许根，input 为用户提供的相对或绝对输入
pub fn resolve_within(root: &Path, input: &str) -> Result<SafePath> {
    if input.is_empty() {
        return Err(PanelError::Validation { field: "path", reason: "empty path".into() });
    }
    if input.contains('\0') {
        return Err(PanelError::Validation { field: "path", reason: "NUL byte in path".into() });
    }
    // 拒绝绝对路径混入（防止 /etc/passwd 直接传入）
    if Path::new(input).is_absolute() {
        return Err(PanelError::PathEscape(input.into()));
    }
    let joined = root.join(input);
    // 语义层拦截：任何 ".." 组件
    if Path::new(input).components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err(PanelError::PathEscape(input.into()));
    }
    let canonical = joined.canonicalize()
        .map_err(|_| PanelError::NotFound(input.into()))?;
    let root_canon = root.canonicalize()
        .map_err(|_| PanelError::Internal("allowed root missing".into()))?;
    if !canonical.starts_with(&root_canon) {
        return Err(PanelError::PathEscape(input.into()));
    }
    // SAFETY: 已完成 canonicalize + 前缀断言
    Ok(unsafe { SafePath::from_raw(canonical) })
}

/// 与 `resolve_within` 同款沙箱约束，但**允许目标路径尚不存在**。
///
/// 适用场景：创建站点 / 数据库等「先登记、目录随后落地」的动作。
/// `resolve_within` 会 canonicalize 目标本身，要求它已存在；本函数**逐段**
/// canonicalize 每一级**已存在**的组件并断言其真实落点仍在 root 内——这挡住了
/// 「允许根内存在指向外部的符号链接时，写入跟随链接逃出沙箱」（复盘 P2-1）。
/// 尚不存在的组件不 canonicalize（创建场景本就没有），但仍保留绝对路径与 `..` 拦截。
pub fn resolve_within_for_create(root: &Path, input: &str) -> Result<SafePath> {
    if input.is_empty() {
        return Err(PanelError::Validation { field: "path", reason: "empty path".into() });
    }
    if input.contains('\0') {
        return Err(PanelError::Validation { field: "path", reason: "NUL byte in path".into() });
    }
    // 拒绝绝对路径混入（防止 /etc/passwd 直接传入）
    if Path::new(input).is_absolute() {
        return Err(PanelError::PathEscape(input.into()));
    }
    // 语义层拦截：任何 ".." 组件
    if Path::new(input).components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err(PanelError::PathEscape(input.into()));
    }
    // 仅 canonicalize 允许根（要求根存在）。根缺失属部署/配置错误 → Internal
    let root_canon = root
        .canonicalize()
        .map_err(|_| PanelError::Internal(format!("allowed root missing: {}", root.display())))?;

    // 逐段解析：每一级**已存在**的组件都 canonicalize 并断言真实落点在 root 内。
    // 符号链接会在此暴露——`/var/www/link -> /etc` 时 link 段落到 /etc，前缀断言失败。
    // 不存在的段落（创建场景的常态）原样累进；其后续级不可能存在（父不存在），
    // 故不会有漏检的符号链接。用真实落点继续拼接，保证返回路径与实际写入目标一致。
    let mut cur = root_canon.clone();
    for comp in Path::new(input).components() {
        let std::path::Component::Normal(seg) = comp else { continue };
        cur.push(seg);
        if cur.symlink_metadata().is_ok() {
            // 该段已存在（普通目录或符号链接）→ 解析真实落点并校验沙箱边界
            let real = cur.canonicalize()
                .map_err(|_| PanelError::PathEscape(input.into()))?;
            if !real.starts_with(&root_canon) {
                return Err(PanelError::PathEscape(input.into()));
            }
            cur = real;
        }
    }
    // SAFETY: 每一段已存在组件都 canonicalize + 前缀断言；不存在段无链接可逃
    Ok(unsafe { SafePath::from_raw(cur) })
}

/// `path` 所在文件系统的**可用**字节数（`f_bavail`：非 root 用户真正能用的那部分，
/// 已扣除给 root 预留的额度）。
///
/// 返回 `None` 表示**取不到**（非 Linux / statvfs 失败 / 路径含 NUL）。调用方必须
/// 把 `None` 当成"不知道"来处理——**绝不能当成 0**：当成 0 会把所有备份一律挡下，
/// 那是把"查不到"伪装成"没空间"，比不检查更糟。
#[cfg(target_os = "linux")]
pub fn available_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 {
            return None;
        }
        Some(st.f_bavail as u64 * st.f_frsize as u64)
    }
}

#[cfg(not(target_os = "linux"))]
pub fn available_bytes(_path: &Path) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmp_root() -> PathBuf {
        let d = std::env::temp_dir().join(format!("panel-paths-{}", std::process::id()));
        let _ = fs::create_dir_all(d.join("site"));
        d
    }

    #[test]
    fn rejects_absolute_and_traversal() {
        let root = tmp_root();
        for bad in ["../etc/passwd", "/etc/passwd", "..", "../..", "a/../../b"] {
            assert!(resolve_within(&root, bad).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn accepts_inside_root() {
        let root = tmp_root();
        fs::write(root.join("site/index.html"), b"ok").unwrap();
        assert!(resolve_within(&root, "site/index.html").is_ok());
        assert!(resolve_within(&root, "site").is_ok());
    }

    #[test]
    fn prefix_is_component_wise() {
        // /var/www-evil 不应被 /var/www 视为内部
        assert!(!is_within(Path::new("/var/www"), Path::new("/var/www-evil/x")));
    }

    #[test]
    fn for_create_accepts_not_yet_existing_child() {
        // 根存在、但目标子目录尚不存在时（首建站点的典型场景）仍应解析成功
        let root = tmp_root();
        assert!(resolve_within_for_create(&root, "brand/new-site").is_ok());
        assert!(resolve_within_for_create(&root, "site").is_ok());
    }

    #[test]
    fn for_create_still_rejects_traversal() {
        let root = tmp_root();
        for bad in ["../escape", "/abs/path", "a/../../b", ".."] {
            assert!(resolve_within_for_create(&root, bad).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn for_create_rejects_missing_root() {
        let missing = std::env::temp_dir().join(format!("panel-paths-missing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&missing);
        // 允许根缺失 → Internal，而非静默越界
        assert!(resolve_within_for_create(&missing, "x").is_err());
    }

    /// 复盘 P2-1：允许根内若有指向外部的符号链接，旧实现只做字符串前缀断言，
    /// 写入会跟随链接落到 root 外，而敏感文件黑名单只看未解析的路径字符串。
    #[test]
    fn for_create_rejects_symlink_escape_in_existing_component() {
        use std::os::unix::fs::symlink;
        let root = tmp_root();
        let outside = std::env::temp_dir().join(format!("panel-paths-outside-{}", std::process::id()));
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(&outside).unwrap();
        // root/link -> 根外目录
        let link = root.join("link");
        let _ = fs::remove_file(&link);
        symlink(&outside, &link).unwrap();

        // 中间符号链接逃逸必须拒绝（旧实现这里会返回 Ok —— 恒绿陷阱的判据点）
        assert!(resolve_within_for_create(&root, "link/escape.txt").is_err(),
            "符号链接指向根外时写入会逃逸，必须拒绝");
        // 干净的子路径仍可用（证明不是把整个创建功能一刀切禁掉）
        assert!(resolve_within_for_create(&root, "brand/new-site").is_ok());
        let _ = fs::remove_file(&link);
        let _ = fs::remove_dir_all(&outside);
    }

    /// 符号链接指向 root **内部**时应放行，且返回真实落点（与 OS 写入语义一致）。
    #[test]
    fn for_create_allows_symlink_pointing_inside_root() {
        use std::os::unix::fs::symlink;
        let root = tmp_root();
        let inner = root.join("real-dir");
        fs::create_dir_all(&inner).unwrap();
        let link = root.join("inner-link");
        let _ = fs::remove_file(&link);
        symlink(&inner, &link).unwrap();

        let safe = resolve_within_for_create(&root, "inner-link/new.txt").unwrap();
        let p: &Path = safe.as_ref();
        assert!(p.starts_with(root.canonicalize().unwrap()),
            "root 内符号链接应放行且真实落点仍在 root 内");
        let _ = fs::remove_file(&link);
    }
}
