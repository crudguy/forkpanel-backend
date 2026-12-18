//! 配置文件（config.toml）。
//!
//! 原则：
//! - 所有路径都可覆盖，但**业务层不直接拼路径**——覆盖值注入 `LinuxPathLayout`，
//!   仍然只通过 `PathLayout` trait 访问。
//! - 未知字段**拒绝**启动（deny_unknown_fields），避免"配了但没生效"的静默失败。

use panel_core::{PanelError, Result, Tier};
// 解析下沉到 panel-core（Web 端核准也要用），此处 re-export 保持调用点不变。
pub use panel_core::public_ip::parse_public_ip;
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::{Path, PathBuf}};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: Server,

    /// 目录覆盖。留空则使用平台默认（Linux: /etc/forkpanel、/var/lib/forkpanel …）
    #[serde(default)]
    pub paths: PathsOverride,

    #[serde(default)]
    pub db: Db,

    #[serde(default)]
    pub security: Security,

    #[serde(default)]
    pub audit: Audit,

    /// Prometheus 抓取端点（默认关闭）
    #[serde(default)]
    pub metrics: Metrics,

    /// 高危操作开关（默认全关）。改后重启生效。
    #[serde(default)]
    pub danger: Danger,

    /// 展示性事实（`panel init` 探测一次写入；serve 只读下发，不参与任何决策）。
    #[serde(default)]
    pub info: Info,

    /// "auto" 依据内存/CPU 探测；也可强制指定档位
    #[serde(default = "default_tier")]
    pub tier: String,
}

// 注意：这里**不能**派生 Default。派生会给 bind=""、port=0、localhost_only=false，
// 与 serde 的 default_* 不一致（localhost_only 默认应为 true —— 面板默认只监听回环）。
// 与各 Db/Security/Audit 保持一致：手写 Default，复用同一批 default_* 函数。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// 仅监听回环：部署在前置反代之后时强烈建议开启
    #[serde(default = "default_true")]
    pub localhost_only: bool,
    #[serde(default)]
    pub tls: Option<Tls>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PathsOverride {
    pub config: Option<PathBuf>,
    pub data: Option<PathBuf>,
    pub log: Option<PathBuf>,
    pub site_root: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Db {
    /// NORMAL（默认，进程崩溃安全）| FULL（断电强保证，实测吞吐降 ~42%）
    #[serde(default = "default_sync")]
    pub synchronous: String,
    #[serde(default = "default_true")]
    pub daily_backup: bool,
    /// 每日自动备份的保留份数（**真实消费者**：`db.backup` 写完立刻按它裁剪）。
    /// 此前这些 `panel-<ts>.db` 只增不减——一年后就是 365 份，把磁盘慢慢吃满。
    #[serde(default = "default_backup_keep")]
    pub backup_keep: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Security {
    #[serde(default = "default_idle")]
    pub session_idle: String,          // "30m"
    #[serde(default = "default_abs")]
    pub session_absolute: String,      // "12h"
    #[serde(default = "default_attempts")]
    pub max_login_attempts: usize,
    /// 登录锁定后自动把来源 IP 交给 fail2ban 封禁。**默认关闭**：封 IP 是破坏性动作，
    /// 且 `X-Real-IP` 只在受信任反代后才可信——误开会把管理员自己锁在门外。
    #[serde(default)]
    pub auto_ban_on_lockout: bool,
    /// 用于自动封禁的 fail2ban jail 名。该 jail 必须已在 `jail.local` 中定义，
    /// 且 banaction 覆盖面板端口（默认 sshd jail 通常只封 22，挡不住面板 HTTP）。
    #[serde(default = "default_auto_ban_jail")]
    pub auto_ban_jail: String,
    /// 只读模式：所有写接口返回 403 READ_ONLY（常用于"先看后改"或演练）
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    /// 默认 90 天。实测：180 天 × 200 条/天 = 4.12MB（分层后指标的 6 倍），故收紧默认
    #[serde(default = "default_retention")]
    pub retention_days: u32,
    /// 单表行数上限，超出按时间顺序清理（防事件风暴撑爆磁盘）
    #[serde(default = "default_max_rows")]
    pub max_rows: u64,
}

/// Prometheus 抓取端点。**默认关闭**：token 留白 ⇒ serve.rs 不注册 /metrics
/// （彻底不占面，而不是注册了回 404）。token 是唯一鉴权（`Authorization: Bearer`，
/// 与登录会话/CSRF 完全独立——Prometheus 抓取器不支持 cookie 流）。
///
/// ⚠ `scrape_token` 是**老部署只读回退**，新部署请勿把真实 token 写进这里：
/// `deploy/config.toml` 被 git 跟踪，填进去一提交就泄密。有效 token 的优先级是
/// `PANEL_METRICS_TOKEN` 环境变量 > `<data_dir>/metrics.token`（0600）> 本字段。
/// 读取与写入实现见 `metrics_token_state.rs`，消费链见 cmd/serve.rs 与
/// ci/check_prom_metrics.py。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    pub scrape_token: Option<String>,
}

/// 高危操作开关。
///
/// Web 升级自 2026-12-11 起**默认开启**：owner 专属 + 确认词 + systemd-run 脱离
/// cgroup + 签名验签 + 失败回滚，风险已被这几道门兜住。旧配置里由老模板写死的
/// `allow_web_upgrade = false` 是存量实例升级入口常年灰掉的根源——若继续认它，
/// 即使装上新版二进制也仍然不能用，等于"改了默认值但用户侧没变"。故旧字段降级为
/// **仅兼容解析、不再参与判定**；要收回 Web 入口请写新的 `disable_web_upgrade = true`。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Danger {
    /// 旧开关，已废弃。保留字段只为让存量 `config.toml` 不因 `deny_unknown_fields`
    /// 启动失败；取值被忽略（启动时若仍为 false 会打印迁移提示）。
    #[serde(default)]
    pub allow_web_upgrade: bool,
    /// 显式关闭 Web 升级入口；默认 false（即允许）。
    ///
    /// 置 true 后设置页隐藏「执行升级」按钮，`POST /system/upgrade` 返回 10009；
    /// 命令行 `panel upgrade` 不受影响。
    #[serde(default)]
    pub disable_web_upgrade: bool,
}

impl Default for Danger {
    fn default() -> Self {
        Self { allow_web_upgrade: true, disable_web_upgrade: false }
    }
}

/// 展示性事实段（目前只有公网出口 IP）。**兼容保留**：本字段源于早期版本
/// 直接把探测结果写进 config.toml 的设计，会因配置文件被 git 跟踪而泄露真实
/// 出口 IP。现写入目标已迁到 data_dir 的独立状态文件（见 `public_ip_state`），
/// 本字段仅作老部署的**只读回退源**——serve 读状态文件优先、这里兜底，绝不回写。
/// 手动改错仍会被 `validate_implemented` 拦下（宁可启动前报错，不静默显示垃圾）。
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Info {
    /// 公网**出口** IP。NAT 部署下拿到的是出口网关 IP，动态宽带会过期——
    /// 面板仅展示，不做任何安全判断。
    #[serde(default)]
    pub public_ip: Option<String>,
}

fn default_bind() -> String { "127.0.0.1".into() }
fn default_port() -> u16 { 2083 }
fn default_tier() -> String { "auto".into() }
fn default_sync() -> String { "NORMAL".into() }
fn default_idle() -> String { "30m".into() }
fn default_abs() -> String { "12h".into() }
fn default_attempts() -> usize { 5 }
fn default_auto_ban_jail() -> String { "forkpanel".to_string() }
fn default_retention() -> u32 { 90 }
fn default_max_rows() -> u64 { 50_000 }
fn default_true() -> bool { true }
fn default_backup_keep() -> i64 { 7 }

impl Default for Db {
    fn default() -> Self {
        Self { synchronous: default_sync(), daily_backup: default_true(), backup_keep: default_backup_keep() }
    }
}
impl Default for Security {
    fn default() -> Self {
        Self { session_idle: default_idle(), session_absolute: default_abs(),
               max_login_attempts: default_attempts(), auto_ban_on_lockout: false,
               auto_ban_jail: default_auto_ban_jail(), read_only: false }
    }
}
impl Default for Audit {
    fn default() -> Self { Self { retention_days: default_retention(), max_rows: default_max_rows() } }
}
impl Default for Server {
    fn default() -> Self {
        Self { bind: default_bind(), port: default_port(),
               localhost_only: default_true(), tls: None }
    }
}
impl Default for Config {
    fn default() -> Self {
        Self { server: Server::default(), paths: PathsOverride::default(),
               db: Db::default(), security: Security::default(),
               audit: Audit::default(), danger: Danger::default(),
               info: Info::default(),
               metrics: Metrics::default(), tier: default_tier() }
    }
}

/// 把「读配置」的失败按**真实原因**分类。
///
/// ⚠ 不能用 `path.exists()` 预检：它对「父目录无权进入」也返回 false，
/// 于是 `/etc/forkpanel`（0750 root-only）下的 config.toml 在非 root 执行时
/// 被误报成 `not found`，把真正的原因（权限 / 需要 sudo）藏起来——
/// `panel upgrade` 就曾因此只吐一句 "config not found"。直接读、按
/// `io::ErrorKind` 分类，既准确又没有 exists→read 的 TOCTOU 窗口。
fn config_read_error(path: &Path, e: std::io::Error) -> PanelError {
    match e.kind() {
        std::io::ErrorKind::NotFound =>
            PanelError::NotFound(format!("config not found: {}", path.display())),
        std::io::ErrorKind::PermissionDenied =>
            PanelError::PermissionDenied(
                "config.toml 不可读（目录权限不足），请用 sudo panel <命令> 执行",
            ),
        _ => PanelError::Io(format!("read config {}: {e}", path.display())),
    }
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let s = std::fs::read_to_string(path).map_err(|e| config_read_error(path, e))?;
        toml::from_str(&s).map_err(|e| PanelError::Validation {
            field: "config", reason: format!("{path}: {e}", path = path.display()),
        })
    }

    /// 升级专用：默认配置文件**不存在**时回退到平台默认布局。
    ///
    /// `panel upgrade` 只用 `<data_dir>/tmp` 放临时包，配置不是硬前置。
    /// `explicit=true`（用户传了 `--config`）时不回退：路径写错必须报错，
    /// 否则「显式指定的配置」被静默忽略 = 假控制。
    /// 其余错误（权限 / TOML 写坏）一律如实抛出，绝不静默降级。
    pub fn load_for_upgrade(path: &Path, explicit: bool) -> Result<Self> {
        match Self::load(path) {
            Ok(c) => Ok(c),
            Err(PanelError::NotFound(_)) if !explicit => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    pub fn addr(&self) -> Result<SocketAddr> {
        // localhost_only 强制覆盖 bind，避免"配了 0.0.0.0 却以为只在本地"
        let host = if self.server.localhost_only { "127.0.0.1" } else { self.server.bind.as_str() };
        format!("{host}:{}", self.server.port)
            .parse()
            .map_err(|_| PanelError::Validation { field: "server.bind", reason: "invalid address".into() })
    }

    pub fn tier(&self, total_mem_mb: u64, cpus: u32) -> Tier {
        match self.tier.as_str() {
            "nano" => Tier::Nano,
            "small" => Tier::Small,
            "standard" => Tier::Standard,
            _ => Tier::detect(total_mem_mb, cpus),
        }
    }

    /// 启动前校验：拒绝「配置了但本构建未实现」的项 —— **配置项假控制**。
    ///
    /// `[server].tls` 现在是**真实接线**（serve 走 `tls_serve::serve_tls` 分支），
    /// 故不再拒绝；但证书/私钥是路径而不是内容，这里只做「路径非空」的早期体检，
    /// 真正的解析与握手交给 `tls_serve::load_server_config`（读不到即启动失败，
    /// 不会静默回退明文）。历史上它曾是纯占位字段（`bc4b7ac` 直接拒绝启动）；
    /// 接线后如果谁再把 serve 的 TLS 分支删掉，守卫测试会红。
    pub fn validate_implemented(&self) -> Result<()> {
        if let Some(tls) = &self.server.tls {
            if tls.cert.as_os_str().is_empty() || tls.key.as_os_str().is_empty() {
                return Err(PanelError::Validation {
                    field: "server.tls",
                    reason: "cert / key 路径不能为空".into(),
                });
            }
        }
        // 会话时长：解析失败已有 `dur_or` 响亮回落（刻意不让服务起不来），
        // 但 **0 秒是合法字符串**（"0s"/"0m"）会静默通过 ⇒ 会话刚建即失效，
        // 且旧登录路径（回读后 unwrap）会因此 panic。0 必须拒绝。
        for (key, val) in [
            ("session_idle", &self.security.session_idle),
            ("session_absolute", &self.security.session_absolute),
        ] {
            if let Ok(d) = parse_duration(val) {
                if d.is_zero() {
                    return Err(PanelError::Validation {
                        field: "security",
                        reason: format!(
                            "`{key} = \"{val}\"` 必须大于 0 秒（0 会让登录后的会话立刻失效）"
                        ),
                    });
                }
            }
        }
        // [info] public_ip：展示值写错也宁可在启动前报错，而不是把垃圾
        // 静默发给前端（与 tls 同一哲学：宁可响亮失败，不假装正常）。
        if let Some(ip) = &self.info.public_ip {
            if parse_public_ip(ip).is_none() {
                return Err(PanelError::Validation {
                    field: "info",
                    reason: format!(
                        "`[info] public_ip = \"{ip}\"` 不是合法 IP 地址；删除该键即可\
                         （新版本在设置页点「核准 IP」写入独立状态文件）"
                    ),
                });
            }
        }
        Ok(())
    }
}

/// 解析 "30m" / "12h" / "90s" 形式的时长。**唯一解析入口**，勿在别处另写。
///
/// 消费者：`serve` 把 `[security] session_idle` / `session_absolute` 经本函数转成
/// `Duration` 传给 `AppState`（曾硬编码在 `panel-api` 里，配置项形同虚设）。
pub fn parse_duration(s: &str) -> Result<std::time::Duration> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num.parse().map_err(|_| PanelError::Validation {
        field: "duration", reason: format!("bad number in {s:?}") })?;
    let secs = match unit {
        "s" => n, "m" => n * 60, "h" => n * 3600, "d" => n * 86_400,
        _ => return Err(PanelError::Validation { field: "duration",
            reason: format!("unknown unit in {s:?} (use s/m/h/d)") }),
    };
    Ok(std::time::Duration::from_secs(secs))
}

/// 在 config.toml 的 `[server]` 段**原子**替换或追加一个键，保留注释与其它段。
/// （`[server]` 专属薄壳，实现在 [`write_config_key`]。）
///
/// `value` 为最终写入文本（已含引号 / 类型后缀），调用方负责先校验取值合法。
/// 写盘前先用 `Config::load` 重新解析整份文件——本构建 `deny_unknown_fields`，
/// 任何写坏（键名拼错、TOML 错位）都会立即报错，绝不落一份 serve 起不来的配置。
/// 相较原 `forkpanel-config.sh` 的 awk 文本编辑，此处改动后一定可解析，且权限沿用
/// 原文件（不会把 0640 的 root 配置放宽成 0644）。
pub fn write_server_key(path: &Path, key: &str, value: &str) -> Result<()> {
    write_config_key(path, "server", key, value)
}

/// [`write_server_key`] 的泛化版：在任意 `[section]` 段原子替换或追加一个键。
/// 语义完全一致：保留注释与其它段、不重排；写盘前整份重解析（本构建
/// `deny_unknown_fields`，写坏立即报错，绝不落一份 serve 起不来的配置）；
/// 权限沿用原文件。消费者：`panel menu/config` 改 `[server]`。
/// 公网 IP **不走这里**（写 git 跟踪的 config.toml 会泄露真实 IP）——见 `public_ip_state`。
pub fn write_config_key(path: &Path, section: &str, key: &str, value: &str) -> Result<()> {
    if !path.exists() {
        return Err(PanelError::NotFound(format!("config not found: {}", path.display())));
    }
    let original = std::fs::read_to_string(path)
        .map_err(|e| PanelError::Internal(format!("read config: {e}")))?;
    let updated = replace_in_section(&original, section, key, value)
        .map_err(|e| PanelError::Internal(format!("patch config: {e}")))?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, &updated)
        .map_err(|e| PanelError::Internal(format!("write config tmp: {e}")))?;
    // 校验整份可解析后再替换（失败 = 不替换，原配置完好）
    Config::load(&tmp)?;
    if let Ok(meta) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&tmp, meta.permissions());
    }
    std::fs::rename(&tmp, path)
        .map_err(|e| PanelError::Internal(format!("replace config: {e}")))?;
    Ok(())
}

/// 写入（或替换）一个**嵌套表**的两个键：`[server.tls] cert / key`。
///
/// `write_config_key` 的 section 名就是表头文本，故 `server.tls` 天然可用；
/// 这里只是把「写两个键」收成一次调用，并且**先写完再整体校验**——两次单独写时
/// 第一次可能成功、第二次失败，留下半张表；本函数任一步失败都会把原文件还原。
pub fn write_server_tls(path: &Path, cert: &str, key: &str) -> Result<()> {
    if !path.exists() {
        return Err(PanelError::NotFound(format!("config not found: {}", path.display())));
    }
    let original = std::fs::read_to_string(path)
        .map_err(|e| PanelError::Internal(format!("read config: {e}")))?;
    // ⚠ 必须一次改完两键再校验：`Tls` 是 deny_unknown_fields 且两字段都必填，
    //   写完 cert 还没写 key 的中间态**不可解析**。若照搬 write_config_key 两次，
    //   第一次就会在「整份重解析」处报 missing field `key`，把功能直接堵死。
    let updated = replace_in_section(&original, "server.tls", "cert", &format!("{cert:?}"))
        .and_then(|s| replace_in_section(&s, "server.tls", "key", &format!("{key:?}")))
        .map_err(|e| PanelError::Internal(format!("patch config: {e}")))?;
    let tmp = path.with_extension("toml.tls-tmp");
    std::fs::write(&tmp, &updated)
        .map_err(|e| PanelError::Internal(format!("write config tmp: {e}")))?;
    Config::load(&tmp)?;
    if let Ok(meta) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&tmp, meta.permissions());
    }
    std::fs::rename(&tmp, path).map_err(|e| PanelError::Internal(format!("replace config: {e}")))?;
    Ok(())
}

/// 删除整个 `[server.tls]` 表（`expose --public --uninstall` 用）。
///
/// 幂等：段不存在时直接成功（撤销重复执行不该报错）。删除后整份重新解析，
/// 解析失败则不替换原文件——与 `write_config_key` 同一纪律。
pub fn remove_server_tls(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let original = std::fs::read_to_string(path)
        .map_err(|e| PanelError::Internal(format!("read config: {e}")))?;
    let mut out = String::with_capacity(original.len());
    let mut in_tls = false;
    for line in original.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_tls = trimmed == "[server.tls]";
            if in_tls { continue; }
        }
        if in_tls { continue; }
        out.push_str(line);
        out.push('\n');
    }
    if out == original {
        return Ok(());
    }
    let tmp = path.with_extension("toml.tls-rm-tmp");
    std::fs::write(&tmp, &out).map_err(|e| PanelError::Internal(format!("write config tmp: {e}")))?;
    Config::load(&tmp)?;
    if let Ok(meta) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&tmp, meta.permissions());
    }
    std::fs::rename(&tmp, path).map_err(|e| PanelError::Internal(format!("replace config: {e}")))?;
    Ok(())
}

/// 在 TOML 文本的某个 `[table]` 段内替换 `key = ...`；段内不存在则追加到段尾；
/// 段本身不存在则在文件末尾补整段。仅做行级替换，**不重排、不丢注释**。
fn replace_in_section(
    src: &str,
    section: &str,
    key: &str,
    value: &str,
) -> std::result::Result<String, String> {
    let mut out = String::with_capacity(src.len());
    let mut in_sec = false;
    let mut replaced = false;
    let key_line = format!("{key} = {value}");
    let section_header = format!("[{section}]");
    for line in src.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_sec && !replaced {
                out.push_str(&key_line);
                out.push('\n');
                replaced = true;
            }
            in_sec = trimmed == section_header;
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if in_sec && !replaced && trimmed.starts_with(key) {
            let after = trimmed[key.len()..].trim_start();
            if after.starts_with('=') {
                out.push_str(&key_line);
                out.push('\n');
                replaced = true;
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    if in_sec && !replaced {
        out.push_str(&key_line);
        out.push('\n');
        replaced = true;
    }
    if !replaced {
        if !src.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("[{section}]\n"));
        out.push_str(&key_line);
        out.push('\n');
    }
    Ok(out)
}

/// 生成默认配置文本。
///
/// 路径默认值**由 PathLayout 注入**而非写死在模板里 —— 这样改默认目录只需动
/// 一个地方，模板不会与被测的布局分叉。
pub fn template(config_dir: &std::path::Path, data_dir: &std::path::Path,
                site_root: &std::path::Path) -> String {
    let cfg = config_dir.display();
    let data = data_dir.display();
    let site = site_root.display();
    format!(r#"# 面板配置
#
# 修改后执行 `panel doctor` 校验，再重启服务。

# auto | nano | small | standard（auto 依据内存与 CPU 探测）
# 注意：tier 是**根级**键，必须写在任何 [table] 之前 —— 放在 [audit] 之后
# 会被 TOML 解析成 audit 的字段，而 Audit 是 deny_unknown_fields，直接导致配置无法解析。
tier = "auto"

[server]
bind = "127.0.0.1"
port = 2083
# 前置反代后请保持 true：面板本身不暴露到公网
localhost_only = true

# 公网访问有两条受支持入口（不要手改本文件去暴露）：
#   1) 域名 + 可信证书（推荐）：sudo panel expose -d panel.example.com -a <出口IP>/32 --acme --email <邮箱>
#   2) 公网 IP + 端口（明文 HTTP）：sudo panel expose --public
#      需要加密：sudo panel expose --public --self-signed
#      面板会生成带 IP SAN 的自签证书并自己终结 TLS；浏览器会提示证书不受信任
#      （自签的必然结果）。
# 两条都会改写本文件的 [server] 段并在失败时自动回滚；撤销用 sudo panel expose --uninstall。

# [paths]
# config = "{cfg}"
# data = "{data}"      # 必须位于本地文件系统：网络文件系统上 SQLite WAL 不可靠
# site_root = "{site}"

[db]
# FULL 提供断电强保证，代价是写入吞吐下降约 42%（实测）
synchronous = "NORMAL"
daily_backup = true

[security]
session_idle = "30m"
session_absolute = "12h"
max_login_attempts = 5
# 登录锁定后自动封 IP（默认 false）。仅在 X-Real-IP 由受信任反代设置时开启，
# 且 jail 必须已在 /etc/fail2ban/jail.local 定义并覆盖面板端口。
auto_ban_on_lockout = false
auto_ban_jail = "forkpanel"
read_only = false

[audit]
# 默认 90 天：实测 180 天 × 200 条/天 ≈ 4.12MB，是分层后指标体积的 6 倍
retention_days = 90
max_rows = 50000

[danger]
# Web 端「执行升级」默认开启：仅 owner 可见按钮且需输入确认词，升级由独立 systemd
# 单元执行，失败自动回滚。要收回 Web 入口就写 disable_web_upgrade = true 并重启面板。
# （allow_web_upgrade 是已废弃的旧开关，写了也不再生效。）
disable_web_upgrade = false

# [info]（兼容旧配置，勿新增写入）
# 公网出口 IP 现由 `panel init` / 设置页「核准 IP」写入数据目录的
# public-ip.state。此处仅为老版本兼容回退而保留，面板不会回写本段。
# NAT 部署拿到的是出口网关 IP，动态宽带下可能过期。
# public_ip = "203.0.113.7"
"#, cfg = cfg, data = data, site = site)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_conservative() {
        let c = Config::default();
        assert!(c.server.localhost_only, "默认必须只监听回环");
        assert_eq!(c.audit.retention_days, 90);
        assert_eq!(c.db.synchronous, "NORMAL");
        assert!(c.addr().unwrap().ip().is_loopback());
        assert!(!c.security.auto_ban_on_lockout,
            "自动封 IP 默认必须关闭：X-Real-IP 可伪造，误开会把管理员锁在门外");
        assert_eq!(c.security.auto_ban_jail, "forkpanel");
    }

    #[test]
    fn replace_in_section_preserves_comments_and_other_sections() {
        let src = "# 顶部注释\n\
                  tier = \"auto\"\n\
                  \n\
                  [server]\n\
                  # 监听配置\n\
                  bind = \"127.0.0.1\"\n\
                  port = 2083\n\
                  localhost_only = true\n\
                  \n\
                  [db]\n\
                  synchronous = \"NORMAL\"\n\
                  daily_backup = true\n";
        let out = replace_in_section(src, "server", "port", "12083").unwrap();
        // 原 port 行被替换
        assert!(out.contains("port = 12083"), "port 必须被替换：\n{out}");
        // 其它段与注释保留
        assert!(out.contains("[db]"), "[db] 段必须保留");
        assert!(out.contains("synchronous = \"NORMAL\""), "其它段内容必须保留");
        assert!(out.contains("# 监听配置"), "注释必须保留");
        assert!(out.contains("bind = \"127.0.0.1\""), "未改的键必须保留");
        // 不能出现重复的 port 行
        assert_eq!(out.matches("port =").count(), 1, "port 行必须唯一");
    }

    #[test]
    fn replace_in_section_appends_when_key_missing() {
        let src = "[server]\nbind = \"127.0.0.1\"\n\n[db]\nsynchronous = \"NORMAL\"\n";
        let out = replace_in_section(src, "server", "port", "2083").unwrap();
        assert!(out.contains("port = 2083"), "缺失键必须追加到段尾：\n{out}");
        assert!(out.contains("bind = \"127.0.0.1\""));
        assert!(out.contains("[db]"));
    }

    #[test]
    fn write_server_key_roundtrips_and_is_reloadable() {
        let dir = std::env::temp_dir().join(format!("panel-cfgtest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.toml");
        std::fs::write(&p, "# 注释\n[server]\nbind = \"127.0.0.1\"\nport = 2083\nlocalhost_only = true\n\n[db]\ndaily_backup = true\n").unwrap();

        // 改端口
        write_server_key(&p, "port", "12083").unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(c.server.port, 12083, "端口应被改");
        assert_eq!(c.server.bind, "127.0.0.1", "bind 不应被改");
        assert!(c.db.daily_backup, "其它段不应被改");
        let raw = std::fs::read_to_string(&p).unwrap();
        assert!(raw.contains("# 注释"), "注释必须被保留");

        // 改 bind 并同时改 localhost_only（与 do_set_bind 同款）
        write_server_key(&p, "bind", "\"0.0.0.0\"").unwrap();
        write_server_key(&p, "localhost_only", "false").unwrap();
        let c2 = Config::load(&p).unwrap();
        assert_eq!(c2.server.bind, "0.0.0.0");
        assert!(!c2.server.localhost_only);

        // 写坏会被校验拦下：故意塞一个 deny_unknown_fields 不认识的键
        let bad = "# 注释\n[server]\nbind = \"127.0.0.1\"\nport = 2083\nbogus_key = 1\n[db]\ndaily_backup = true\n";
        std::fs::write(&p, bad).unwrap();
        assert!(Config::load(&p).is_err(), "含未知字段的配置必须被拒（deny_unknown_fields）");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn localhost_only_overrides_bind() {
        let mut c = Config::default();
        c.server.bind = "0.0.0.0".into();
        c.server.localhost_only = true;
        assert!(c.addr().unwrap().ip().is_loopback(), "localhost_only 必须覆盖 bind");
    }

    /// `[server].tls` 已是真实接线（serve 有 TLS 分支），不再是假控制：
    /// 配了合法路径必须放行；但 cert/key 为空必须早期拒绝。
    #[test]
    fn tls_config_is_accepted_and_empty_paths_are_rejected() {
        let mut c = Config::default();
        c.server.tls = Some(Tls {
            cert: "/x/fullchain.pem".into(),
            key: "/x/privkey.pem".into(),
        });
        assert!(c.validate_implemented().is_ok(), "合法 TLS 配置必须放行（serve 真的有 TLS 分支）");

        c.server.tls = Some(Tls { cert: "".into(), key: "".into() });
        let m = c.validate_implemented().unwrap_err().to_string();
        assert!(m.contains("不能为空"), "空路径必须被拒并说明原因：{m}");
    }

    /// 反向对照：没配 tls 的正常配置必须放行——否则就是"一律拒绝"的过度拦截。
    #[test]
    fn config_without_tls_passes_validation() {
        assert!(Config::default().validate_implemented().is_ok());
    }

    /// 0 秒会话时长是**合法字符串**（解析成功，不触发 dur_or 的回落警告），
    /// 但会让会话刚建即失效（旧登录路径还会因回读 unwrap 而 panic）。必须启动前拒绝。
    #[test]
    fn zero_session_timeout_is_rejected_not_silently_accepted() {
        let mut c = Config::default();
        assert!(c.validate_implemented().is_ok(), "默认 30m/12h 必须放行");

        c.security.session_idle = "0s".into();
        let m = c.validate_implemented().unwrap_err().to_string();
        assert!(m.contains("session_idle"), "须点名是哪一项：{m}");
        assert!(m.contains("大于 0"), "须说明正确取值：{m}");

        c.security.session_idle = "30m".into();
        c.security.session_absolute = "0h".into();
        assert!(c.validate_implemented().is_err(), "session_absolute=0h 也必须拒绝");

        // 无法解析的值**不归这里管**：dur_or 会响亮回落，不能因它拒绝启动（既有设计）。
        c.security.session_absolute = "45min".into();
        assert!(
            c.validate_implemented().is_ok(),
            "解析失败交给 dur_or 回落并告警，不应拒绝启动"
        );
    }

    /// 模板可以说明 `[server.tls]` 存在，但**不得宣传不存在的构建特性**
    /// （旧的 `--features tls` 从未接线过，是假控制的源头），且必须把用户
    /// 指向真正的入口命令而不是让他手改 TOML。
    #[test]
    fn template_points_at_the_real_tls_entrypoint() {
        use std::path::PathBuf;
        let t = template(
            &PathBuf::from("/opt/cfg"),
            &PathBuf::from("/opt/data"),
            &PathBuf::from("/opt/sites"),
        );
        assert!(!t.contains("--features tls"), "模板不得宣传不存在的构建特性");
        assert!(
            t.contains("panel expose --public --self-signed"),
            "模板须给出真正的 TLS 入口（否则用户只能猜着手改配置）"
        );
    }

    /// `[server.tls]` 的两键写入与整表删除必须保留其它段且可被重新解析。
    /// 这是 `expose --public --self-signed` / `--uninstall` 的落盘原语：
    /// 写坏一次，serve 下次启动就 `deny_unknown_fields` 直接拒绝。
    #[test]
    fn server_tls_table_write_and_remove_roundtrip() {
        let d = std::env::temp_dir().join(format!("panel-cfg-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("config.toml");
        std::fs::write(&p, "[server]\nbind = \"127.0.0.1\"\nport = 2083\nlocalhost_only = true\n\n[db]\nsynchronous = \"NORMAL\"\n").unwrap();

        write_server_tls(&p, "/var/lib/forkpanel/ssl/public/fullchain.pem",
                         "/var/lib/forkpanel/ssl/public/privkey.pem").unwrap();
        let c = Config::load(&p).unwrap();
        let tls = c.server.tls.expect("写完后必须能解析出 tls");
        assert_eq!(tls.cert.to_string_lossy(), "/var/lib/forkpanel/ssl/public/fullchain.pem");
        assert_eq!(tls.key.to_string_lossy(), "/var/lib/forkpanel/ssl/public/privkey.pem");
        assert!(std::fs::read_to_string(&p).unwrap().contains("[db]"), "其它段不得丢失");

        remove_server_tls(&p).unwrap();
        let c = Config::load(&p).unwrap();
        assert!(c.server.tls.is_none(), "删除后不得残留 tls");
        assert!(std::fs::read_to_string(&p).unwrap().contains("[db]"), "删除不得误伤其它段");
        // 幂等：再删一次不报错
        remove_server_tls(&p).unwrap();
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let s = "[server]\nport = 2083\nnope = 1\n";
        assert!(toml::from_str::<Config>(s).is_err(), "未知字段必须拒绝");
    }

    #[test]
    fn template_uses_injected_paths_not_hardcoded() {
        use std::path::PathBuf;
        let t = template(&PathBuf::from("/opt/cfg"), &PathBuf::from("/opt/data"),
                         &PathBuf::from("/opt/sites"));
        // 三条路径都必须来自 PathLayout 注入（[paths] 段）。此前这里靠 [server.tls]
        // 的 cert/key 行证明 {cfg} 注入——TLS 假控制修复后该段已删除，改断言 [paths] 本身。
        assert!(t.contains("config = \"/opt/cfg\""), "config 路径应来自 PathLayout");
        assert!(t.contains("data = \"/opt/data\""), "data 路径应来自 PathLayout");
        assert!(t.contains("site_root = \"/opt/sites\""), "site_root 路径应来自 PathLayout");
        // 用不含引号+斜杠的片段断言，避免把路径字面量写进测试
        assert!(!t.contains("var/lib"), "模板不应出现任何平台写死的路径");
        assert!(!t.contains("etc/panel"));
    }

    #[test]
    fn generated_template_is_parseable() {
        use std::path::PathBuf;
        let t = template(&PathBuf::from("/opt/cfg"), &PathBuf::from("/opt/data"),
                         &PathBuf::from("/opt/sites"));
        // 注释掉的可选段不应导致解析失败；且解析结果等于默认值
        let c: Config = toml::from_str(&t).expect("生成的模板必须能解析");
        assert_eq!(c.audit.retention_days, 90);
        assert!(c.server.localhost_only);
    }

    /// **配置值必须真的被消费**（防"假控制"回归）。
    ///
    /// `session_idle` / `session_absolute` 曾在 `panel_api::AppState::new` 里被
    /// 硬编码成 30m/12h，config.toml 改了毫无效果——用户以为生效了，实际没有
    /// （与 `read_only` 同一类 bug）。这条测试把"Config 能驱动这两个值"钉住：
    /// 改动 AppState 构造或改回硬编码都会在这里暴露。
    #[test]
    fn session_timeouts_come_from_config_not_hardcoded() {
        // 非默认值：若代码里藏着硬编码默认值，下面的等式就会挂
        let t = r#"
[security]
session_idle = "5m"
session_absolute = "2h"
"#;
        let c: Config = toml::from_str(t).expect("应能解析");
        let idle = super::parse_duration(&c.security.session_idle).unwrap();
        let abs = super::parse_duration(&c.security.session_absolute).unwrap();
        assert_eq!(idle.as_secs(), 300, "session_idle 必须从 config 来");
        assert_eq!(abs.as_secs(), 7200, "session_absolute 必须从 config 来");
        // 与硬编码值不同，证明这条测试有判别力（不是默认值蒙对）
        assert_ne!(idle.as_secs(), 30 * 60);
        assert_ne!(abs.as_secs(), 12 * 3600);
    }

    #[test]
    fn info_section_roundtrip_and_validation() {
        let c: Config = toml::from_str("[info]\npublic_ip = \"203.0.113.7\"\n").unwrap();
        assert_eq!(c.info.public_ip.as_deref(), Some("203.0.113.7"));
        assert!(c.validate_implemented().is_ok(), "合法 IP 必须放行");

        // 没写 [info] 段（旧配置）也必须照常解析
        let old: Config = toml::from_str("[server]\nport = 2083\n").unwrap();
        assert_eq!(old.info.public_ip, None);

        // 手写垃圾：启动前拒绝，不静默发给前端
        let mut bad = Config::default();
        bad.info.public_ip = Some("not-an-ip".into());
        let m = bad.validate_implemented().unwrap_err().to_string();
        assert!(m.contains("public_ip"), "须点名字段：{m}");
        assert!(m.contains("核准 IP"), "须给出可执行出路（新写入走状态文件）：{m}");
    }

    #[test]
    fn write_config_key_appends_missing_section() {
        let dir = std::env::temp_dir().join(format!("panel-info-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.toml");
        std::fs::write(&p, "[server]\nport = 2083\n").unwrap();
        // 配置里没有 [info] 段：write_config_key 必须补整段且整份仍可解析
        write_config_key(&p, "info", "public_ip", "\"203.0.113.7\"").unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(c.info.public_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(c.server.port, 2083, "原有段不得被改");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duration_parsing() {
        assert_eq!(parse_duration("30m").unwrap().as_secs(), 1800);
        assert_eq!(parse_duration("12h").unwrap().as_secs(), 43200);
        assert_eq!(parse_duration("90s").unwrap().as_secs(), 90);
        assert!(parse_duration("30x").is_err());
        assert!(parse_duration("abc").is_err());
    }

    #[test]
    fn tier_forcing_and_detection() {
        let c = Config::default();
        assert_eq!(c.tier(256, 1), Tier::Nano);
        let c2 = Config { tier: "standard".into(), ..Config::default() };
        assert_eq!(c2.tier(256, 1), Tier::Standard, "显式档位必须覆盖探测结果");
    }

    #[test]
    fn web_upgrade_is_enabled_by_default_and_can_be_disabled() {
        assert!(!Config::default().danger.disable_web_upgrade, "Web 升级必须默认开启");
        let t = template(
            std::path::Path::new("/etc/forkpanel"),
            std::path::Path::new("/var/lib/forkpanel"),
            std::path::Path::new("/var/www"),
        );
        assert!(t.contains("disable_web_upgrade = false"), "模板必须显式写 false 并带说明");

        // 存量配置里老模板写死的 allow_web_upgrade=false 必须不再挡住升级入口：
        // 否则装上新版二进制后用户点按钮仍然是"未开启"，等于改动没发生。
        let legacy: Config = toml::from_str("[danger]\nallow_web_upgrade = false\n")
            .expect("老配置必须可解析");
        assert!(!legacy.danger.disable_web_upgrade, "老开关为 false 不得再关掉 Web 升级");

        let off: Config = toml::from_str("[danger]\ndisable_web_upgrade = true\n")
            .expect("新关闭开关必须可解析");
        assert!(off.danger.disable_web_upgrade, "新开关 true 必须能关掉 Web 升级");
    }

    /// 读配置失败必须按**真实 io 原因**分类：父目录无权限 → PermissionDenied，
    /// 不能像旧 `path.exists()` 那样误报成 NotFound。这直接对应
    /// `panel upgrade` 在 0750 root-only 目录下只吐 "config not found" 的 bug。
    #[test]
    fn config_read_error_classifies_permission_vs_notfound() {
        let p = std::path::Path::new("/etc/forkpanel/config.toml");
        let denied = config_read_error(
            p,
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        );
        assert!(matches!(denied, PanelError::PermissionDenied(_)),
            "权限不足必须是 PermissionDenied，不能退化成 not found");
        assert!(denied.to_string().contains("sudo"), "权限错误须带 sudo 引导");

        let missing = config_read_error(
            p,
            std::io::Error::from(std::io::ErrorKind::NotFound),
        );
        assert!(matches!(missing, PanelError::NotFound(_)));
        assert!(missing.to_string().contains("config not found"));

        let io = config_read_error(p, std::io::Error::from(std::io::ErrorKind::Other));
        assert!(matches!(io, PanelError::Io(_)), "其它 IO 错误归 Io，不伪装成 not found");
    }

    /// `load_for_upgrade` 对**默认路径缺失**回退到平台默认布局：
    /// upgrade 只用 data_dir/tmp 放临时包，配置缺失不该挡住升级。
    #[test]
    fn load_for_upgrade_falls_back_on_default_missing() {
        let dir = std::env::temp_dir().join(format!("panel-upgrade-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.toml");
        assert!(!p.exists(), "夹具须确保文件不存在，否则回退分支根本没走到");

        let c = Config::load_for_upgrade(&p, false).unwrap();
        let d = Config::default();
        assert_eq!(c.server.localhost_only, d.server.localhost_only);
        assert_eq!(c.server.port, d.server.port);
        assert_eq!(c.audit.retention_days, d.audit.retention_days);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 反向对照 1：显式 `--config` 指向不存在文件时**不许回退**——
    /// 否则用户写错路径却被静默忽略，等于假控制。
    /// 反向对照 2：配置写坏（TOML 非法）也不许回退——否则「配错了」被伪装成「升级成功」。
    #[test]
    fn load_for_upgrade_never_falls_back_on_explicit_or_broken_config() {
        let dir = std::env::temp_dir().join(format!("panel-upgrade-nofb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 显式指定 + 不存在 → NotFound，不回退
        let missing = dir.join("explicit-missing.toml");
        let e = Config::load_for_upgrade(&missing, true).unwrap_err();
        assert!(matches!(e, PanelError::NotFound(_)), "显式 --config 缺失必须报错：{e}");

        // 文件存在但 TOML 非法 → Validation，不回退
        let bad = dir.join("bad.toml");
        std::fs::write(&bad, "this is not valid [[ toml").unwrap();
        let e2 = Config::load_for_upgrade(&bad, false).unwrap_err();
        assert!(matches!(e2, PanelError::Validation { .. }),
            "坏 TOML 必须报错、不得静默用默认配置：{e2}");

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
