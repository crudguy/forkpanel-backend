//! **全项目唯一允许 spawn 子进程的地方**（设计方案 §1.1 / §1.2）。
//!
//! 硬性约束：
//! 1. 绝不使用 `sh -c` / `bash -c`；argv 直接传参，从根上切断 shell 注入。
//! 2. `Bin` 是**编译期枚举**，不接受任意字符串——不存在"用户自定义命令"入口。
//! 3. 清除危险环境变量（LD_PRELOAD 等），PATH 固定为安全值。
//! 4. 强制超时 + kill 进程组，防止子进程泄漏成为僵尸或孤儿。
//! 5. stdout/stderr 截断（默认 1MB），防止 OOM（实测无界输出是低配机器杀手）。
//! 6. 每次调用写审计（谁、什么命令、退出码、耗时）。
//!
//! CI 门禁：仓库中除本文件外出现 `Command::new` 即构建失败（ci/check-layering.sh）。

use panel_core::{PanelError, Result};
use std::{collections::HashMap, ffi::OsString, path::{Path, PathBuf}, process::Stdio, time::Duration};
// pre_exec（setsid 独立进程组，防孙进程泄漏）仅 unix 提供，需显式引入 trait。
// 本面板仅支持 Linux（CI 门禁 [9]），非 unix 不在支持范围。
#[cfg(unix)]
use std::os::unix::process::CommandExt;

/// 该路径是否「一个可执行的普通文件」——能力位判定的**唯一判据**。
///
/// 只查存在性是不够的：把 0 字节普通文件放到 `/usr/bin/journalctl` 上，
/// `is_file()` 仍为 true，能力位会报 supported，真 spawn 时 EACCES。
///
/// 判据用 mode 的**任一执行位**（`0o111`）而非按 euid 逐位比对：
/// 面板以 root 运行，root 有 `CAP_DAC_OVERRIDE` ⇒ 只要有一位可执行就能执行；
/// 三位全空时 root 同样 EACCES（execve 不受该能力放行）。用 mode 位判断也
/// 满足「能力探测不执行任何命令」的既有约束。
#[cfg(unix)]
pub(crate) fn is_executable_file(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(p) {
        // metadata（而非 symlink_metadata）会跟随符号链接：/usr/bin/x → /opt/x 是常见布局
        Ok(m) => m.is_file() && (m.permissions().mode() & 0o111) != 0,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
pub(crate) fn is_executable_file(p: &Path) -> bool {
    p.is_file()
}

/// 当前进程所在 cgroup 的原始内容（跨平台入口）。
///
/// 只有 Linux 才有 `/proc/self/cgroup`；其他环境返回空串，调用方据此判定
/// "不在面板单元内"，不会误触发委托逻辑。放在 OS 抽象层是因为 procfs 路径
/// 属于平台知识，业务层（CLI upgrade）直接写会被分层守卫判红。
pub fn current_cgroup() -> String {
    std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default()
}

use tokio::{
    io::{AsyncBufReadExt, AsyncRead, BufReader},
    process::Command,
    sync::mpsc::Receiver,
    time::timeout,
};

/// 允许执行的二进制白名单。**新增一项必须走 code review + 安全评估。**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bin {
    /// 交互式终端首选 shell：`zsh` + `zsh-syntax-highlighting` 提供命令行逐字高亮。
    /// 只用于 `spawn_pty`；面板自身的固定命令仍一律走 `Bin::Sh`，不经 zsh 配置。
    Zsh,
    Systemctl, Service, RcService,      // 服务
    /// 瞬时 systemd 单元（`systemd-run`）：**升级/重启必须脱离当前进程的 cgroup**。
    /// 安全评估：① 只用于执行面板自己的固定命令（`/usr/local/bin/panel upgrade`），
    /// 不存在用户可控的命令字符串；② 版本号作为单个 argv 传入且已做字符白名单校验；
    /// ③ `--unit` 固定为 `panel-upgrade`，不允许调用方指定（避免覆盖别的单元）。
    SystemdRun,
    Nft, Iptables, Ufw, FirewallCmd,    // 防火墙
    Apt, Dnf, Yum, Apk, Zypper, Dpkg,   // 包管理
    /// 只读列举可升级包（`apt list --upgradable`）。**只能用 `apt` 包装器**，因为
    /// `apt-get` 不认 `list` 子命令（会报 "Command line option --upgradable is not
    /// understood" → 退出码 100 → 误判为无更新）。`update`/`install`/`remove` 仍走
    /// `Bin::Apt`(apt-get) 以遵循 Debian「脚本里用 apt-get」的约定、避开 apt 的交互态告警。
    AptList,
    /// 只读查询软件源元数据（apt-cache policy 列可用版本）。与 Apt(apt-get) 分开：
    /// 能力不同（只读 vs 写入），便于在审计与白名单层面区别对待。
    AptCache,
    /// apt-mark hold/unhold/showhold：包级升级钉住（防「顺手升级把生产依赖升炸」）。
    /// 安全评估：① 子命令由 provider 侧**编译期写死**（showhold/hold/unhold），
    /// 不存在用户可控子命令；② 包名经调用方白名单校验后作为**单个 argv** 传入，
    /// 不经 shell；③ hold 只影响自动升级，不是安全边界——边界仍在端点权限。
    AptMark,
    Journalctl,                         // 日志
    Crontab,                            // 计划任务（用户 crontab）
    /// 计划任务重叠保护（P2-3）：包裹 cron 命令实现互斥锁。
    /// 只用 `-n <lockfile>`（非阻塞）+ `--` 分隔命令，命令本身由调用方经 argv 传入，
    /// 绝不把用户命令拼进 shell 字符串——flock 直接 exec 目标命令，无 shell 解释。
    Flock,
    /// Webhook 投递（P2-3 cron 回调 / P2-10 通知通道）的唯一 HTTP 出口。
    /// 安全评估：① 只接受 http/https 且经 `PanelError::Validation` 校验的 URL，
    /// 不接 `file://` 等危险协议；② 整个 URL 与 JSON body 各自作为**单个 argv 参数**
    /// 传给 curl，不经过 shell；③ 固定 `--max-time` 上限 + `--fail`，避免无限挂起
    /// 与把 HTTP 错误当成功。零新增依赖，复用 cmd 唯一出口纪律。
    Curl,
    Nginx, Caddy,                       // Web 服务器
    /// 容器管理（**只读列举 + 生命周期**）。安全评估：
    /// - argv 直传不经 shell；子命令由 provider 侧**编译期写死**（ps/images/start/stop/restart/rm），
    ///   不存在用户可控的子命令或选项；
    /// - 容器名/ID 经 `rules::is_valid_container_ref` 白名单校验（含禁止首字符 `-`，防参数注入）；
    /// - **不提供** `docker run`（等价宿主机任意代码执行，需独立风险设计与审批，见 #47 说明）。
    ///
    /// 注意：docker CLI 连 `/var/run/docker.sock`，即**面板进程身份**决定可达性；
    /// 因此该能力默认大概率不可用（不在 docker 组），能力位据此诚实置灰。
    Docker,
    OpenSsl,                            // TLS 自签证书生成（仅签发，不参与其它任何用途）
    /// 第三方 apt 源 GPG 密钥指纹校验（方案1：加官方源）。
    /// 安全评估：① 只接受 `-n` + 文件名 argv，只读解析密钥指纹，绝不 `--import`/网络；
    /// ② 指纹比对走硬编码白名单（THIRD_PARTY_REPOS 内置），MITM 替换密钥会因指纹不符被拒；
    /// ③ 整个命令 argv 直传，不经 shell。仅用于校验，不参与任何密钥落地动作。
    Gpg,
    MySql, MySqlDump, Psql, PgDump,     // 数据库（可选能力）
    /// 以下为其余受支持引擎的客户端。安全评估同 MySql/Psql：
    /// ① 只经 argv 直传，不经 shell；② 口令一律走环境变量，绝不进 argv
    /// （`ps` 可见）；③ 子命令由 provider 侧编译期写死，不接用户可控子命令；
    /// ④ 只做只读查询/导出/恢复三类固定用途，暴露面与已有 DB 客户端同级。
    MariaDb, MariaDbDump,               // MariaDB（与 mysql 线协议兼容）
    MongoSh, MongoDump, MongoRestore,   // MongoDB（mongosh / mongodump / mongorestore）
    RedisCli,                           // Redis
    SqlCmd,                             // SQL Server
    SqlPlus, ExpDp, ImpDp,              // Oracle
    ClickHouseClient,                   // ClickHouse
    Tar, Gzip,                          // 备份打包
    Sshd,                               // sshd -t 配置校验：改 SSH 配置前的强制安全网
    /// 监听端口探测（`ss -H -ltn`）。改 SSH 端口前必须确认新端口没被占用，
    /// 否则改完重启 sshd 直接 bind 失败 → 把自己锁在服务器门外。
    /// 安全评估：① 只读查询，argv 由 provider 编译期写死，无用户可控参数；
    /// ② 输出按文本解析、只取 `Local Address:Port` 列，不交给 shell。
    Ss,
    Certbot,                            // ACME 证书签发/续期（http-01 webroot）
    Fail2banClient,                     // fail2ban-client 入侵防御 jail 管理
    UserAdd, GroupAdd, Chown, Chmod, Usermod, // 用户与权限（Usermod：把用户加入附加组，仅内部白名单调用）
    Df, Stat,                           // 探测类（回退路径）
    /// 交互式登录 shell（Web 终端用）。**不经任何 shell 解释**——由 `spawn_pty`
    /// 以 argv 直接 exec；用户输入只写进 PTY 的 master，不参与本进程的 argv。
    ///
    /// 它本身就是"任意命令执行"的合法入口，这是终端的**功能**而非缺陷；因此防线
    /// 放在**会话建立那一刻**（能力位 + SYSTEM_MANAGE 权限 + 只读模式拒绝 + 并发上限 +
    /// 空闲超时 + 审计），而不是去解析每条命令。绝不接受把用户输入拼进 argv。
    Bash,
    /// 用户脚本的唯一出口：cron/手动触发的 command 是任意 shell 串，
    /// 不能也不该塞进上面的白名单——统一经 `sh -c` 走这里，保留超时与降权。
    Sh,
    /// 内核版本查询（`uname -r`）。只读、argv 写死，仅允许 `-r`/`-s`/`-m` 这类查询开关。
    Uname,
}

impl Bin {
    pub fn as_str(self) -> &'static str {
        use Bin::*;
        match self {
            Bash => "bash",
            Zsh => "zsh",
            Systemctl => "systemctl", Service => "service", RcService => "rc-service",
            SystemdRun => "systemd-run",
            Nft => "nft", Iptables => "iptables", Ufw => "ufw", FirewallCmd => "firewall-cmd",
            Apt => "apt-get", Dnf => "dnf", Yum => "yum", Apk => "apk", Zypper => "zypper", Dpkg => "dpkg-query",
            AptList => "apt",
            AptCache => "apt-cache",
            AptMark => "apt-mark",
            Journalctl => "journalctl", Crontab => "crontab", Flock => "flock", Curl => "curl",
            Nginx => "nginx", Caddy => "caddy",
            Docker => "docker",
            OpenSsl => "openssl", Gpg => "gpg",
            MySql => "mysql", MySqlDump => "mysqldump", Psql => "psql", PgDump => "pg_dump",
            MariaDb => "mariadb", MariaDbDump => "mariadb-dump",
            MongoSh => "mongosh", MongoDump => "mongodump", MongoRestore => "mongorestore",
            RedisCli => "redis-cli",
            SqlCmd => "sqlcmd",
            SqlPlus => "sqlplus", ExpDp => "expdp", ImpDp => "impdp",
            ClickHouseClient => "clickhouse-client",
            Tar => "tar", Gzip => "gzip", Sshd => "sshd", Certbot => "certbot",
            Ss => "ss",
            Fail2banClient => "fail2ban-client",
            UserAdd => "useradd", GroupAdd => "groupadd", Chown => "chown", Chmod => "chmod",
            Usermod => "usermod",
            Df => "df", Stat => "stat",
            Sh => "sh",
            Uname => "uname",
        }
    }

    /// 解析后的绝对路径在构造期确定；找不到就禁用该能力（能力矩阵置 false）
    ///
    /// ⚠️ 判定必须**同时满足两条**，只查 `is_file()` 是错的：
    /// ① 是普通文件（不是目录、不是符号链接指向的目录）；
    /// ② 当前有效用户对该文件**有执行权限**。
    ///
    /// 为什么 ② 不能省：曾把一个 0 字节的普通文件覆盖到 `/usr/bin/journalctl`，
    /// `is_file()` 照样返回 true ⇒ 能力位报 `supported=true`，
    /// 而真去 `spawn` 时内核直接 `EACCES`（`spawn failed: Permission denied (os error 13)`），
    /// 端点 500。这类「能力位说能用、一用就炸」比直接置 false 更坑用户：
    /// UI 不会置灰，用户以为能用。
    ///
    /// 判据用 `mode & 0o111`（任一执行位存在）而不是拿 euid 去逐位比对：
    /// 本面板以 root 跑，root 有 `CAP_DAC_OVERRIDE`，只要**任一**执行位存在就能执行；
    /// 而一旦三个执行位全空，root 也会拿到 EACCES（execve 对此不做 DAC 放行）。
    /// 这正是要拦的那一类。用 mode 位判断也与「不执行任何命令」的既有约束一致。
    /// ⚠ `pub(crate)`：OS 适配层（如容器的 `exec_cmd`）需要拿到**已解析的绝对路径**
    /// 交给 `spawn_pty_cmd`；仍不对 crate 外暴露，路径白名单搜索逻辑保持单一来源。
    pub(crate) fn resolved(self) -> Result<PathBuf> {
        let name = self.as_str();
        // 只在这些目录中查找，避免 PATH 劫持。**只列 Linux 布局**——本面板
        // 不支持其他平台（见 panel-core 平台枚举注释），留别家的路径只会
        // 让人以为那边也能跑。
        const SEARCH: &[&str] = &["/usr/sbin", "/usr/bin", "/sbin", "/bin",
                                  "/usr/local/sbin", "/usr/local/bin"];
        for dir in SEARCH {
            let p = PathBuf::from(dir).join(name);
            if is_executable_file(&p) { return Ok(p); }
        }
        Err(PanelError::Unsupported(name))
    }

    /// 该二进制是否存在于安全 PATH（能力位判定用）。**只做文件存在性检查，不执行任何命令。**
    pub fn available(self) -> bool { self.resolved().is_ok() }
}

// on_line 为 `dyn Fn`，不实现 Debug，故手写 Debug（保留 Clone 派生）。
#[derive(Clone)]
pub struct CmdOpt {
    pub timeout: Duration,
    /// stdout/stderr 各自的最大字节数，超出即截断
    pub max_output: usize,
    pub working_dir: Option<PathBuf>,
    /// 追加的环境变量（不允许覆盖 PATH）
    pub env: HashMap<String, OsString>,
    /// 以该用户身份执行（降权子进程，设计方案 §1.1-1）
    pub run_as: Option<String>,
    /// 逐行回调，用于任务实时输出
    // 回调类型天然复杂；抽 type 别名反而更难读，故显式豁免该 lint。
    #[allow(clippy::type_complexity)]
    pub on_line: Option<std::sync::Arc<dyn Fn(&str) + Send + Sync>>,
    /// 写入子进程 stdin 的内容。存在理由：`sqlplus` 的连接凭据既不能进 argv
    /// （`ps` 可见），也没有标准环境变量可走，只能从 stdin 喂 `/nolog` 脚本。
    /// 默认 `None` 时 stdin 仍是 `/dev/null`，与从前逐字节一致。
    /// ⚠️ Debug 输出必须打码——这里经常装的是数据库口令。
    pub stdin: Option<String>,
}

impl std::fmt::Debug for CmdOpt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CmdOpt")
            .field("timeout", &self.timeout)
            .field("max_output", &self.max_output)
            .field("working_dir", &self.working_dir)
            .field("env", &self.env)
            .field("run_as", &self.run_as)
            .field("on_line", &self.on_line.as_ref().map(|_| "<callback>"))
            .field("stdin", &self.stdin.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Default for CmdOpt {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            max_output: 1024 * 1024,
            working_dir: None,
            env: HashMap::new(),
            run_as: None,
            on_line: None,
            stdin: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CmdOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// 输出**字节数**触到 `max_output` 上限被砍断。
    pub truncated: bool,
    /// 进程**超时被我们 kill**（`stdout` 里是部分输出，可能为空）。
    ///
    /// 与 `truncated` 是两回事，也不能用 `code.is_none()` 代替：`code` 为 None
    /// 既可能是超时，也可能是 `wait()` 本身失败。调用方要分辨「真的没有输出」
    /// 与「还没读完就被砍断」时只能看这个位。
    pub timed_out: bool,
    pub elapsed: Duration,
}

/// run_as 降权的解析结果。数值在 spawn 前算好：pre_exec 运行在 fork 与 exec
/// 之间，分配内存/读 /etc/passwd 都不是 async-signal-safe 的。
#[derive(Debug)]
struct ResolvedUser {
    uid: libc::uid_t,
    gid: libc::gid_t,
    groups: Vec<libc::gid_t>,
}

/// 子进程组回收守卫（kill-on-drop）。
///
/// `tokio::time::timeout` 只是 drop 外层 future，**不会**替我们执行 `child.kill()`。
/// 任务中心正是这种形态：超时/取消时 body future 被丢弃，任务判 failed、并发槽已归还，
/// 而 `apt-get install` 仍在后台跑，下一个包任务必然撞 dpkg 全局锁（实测）。
///
/// 这里把「离开作用域 = 杀掉进程组」钉在类型上：正常结束显式 [`Self::disarm`]，
/// 其余任何路径（超时、取消、future 被 abort）都在 Drop 里向 `-pid` 发 SIGKILL，
/// 连带 `setsid` 出来的孙进程。只 kill 直接子进程会把它们留成孤儿。
struct ProcessGroupGuard {
    pid: Option<i32>,
}

impl ProcessGroupGuard {
    fn new(pid: u32) -> Self {
        Self { pid: (pid > 0).then_some(pid as i32) }
    }

    /// 正常结束后调用：此后 Drop 不再发信号（进程组里可能有命令主动拉起的常驻进程）。
    fn disarm(&mut self) { self.pid = None; }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        let Some(pid) = self.pid else { return };
        // SAFETY: 仅发信号；负 pid 表示整个进程组（`pre_exec` 里 setsid 后子进程即组长）。
        // 残留的 exit status 由 tokio 的 orphan reaper 回收，不会变僵尸。
        unsafe { libc::kill(-pid, libc::SIGKILL); }
    }
}

/// 杀掉子进程所在的整个进程组（`setsid` 后子进程即组长）。
fn kill_process_group(child: &mut tokio::process::Child) {
    let pid = child.id().unwrap_or(0) as i32;
    if pid > 0 {
        // SAFETY: 仅发信号，负 pid 表示进程组
        unsafe { libc::kill(-pid, libc::SIGKILL); }
    }
    // 直接子进程若已退出/未收到组信号，再兜底一次（不等待，由下方 wait 回收）
    let _ = child.start_kill();
}

/// 解析系统用户的 uid/gid/附加组。用户不存在/为 root/为空都**响亮报错**——
/// 降权是安全语义，任何「查不到就按原样跑」都是假控制（以 root 顶替目标用户）。
fn resolve_run_as(user: &str) -> Result<ResolvedUser> {
    if user.is_empty() || user == "root" {
        return Err(PanelError::Validation {
            field: "run_as",
            reason: format!("run_as 必须是非 root 的系统用户，收到 {user:?}"),
        });
    }
    let cname = std::ffi::CString::new(user).map_err(|_| PanelError::Validation {
        field: "run_as",
        reason: "用户名含 NUL 字符".into(),
    })?;
    // SAFETY: getpwnam 返回静态缓冲区；这里单次调用、立即拷出数值，
    // 不持有指针跨调用（后续 getpwnam 会覆写该缓冲区）。
    let pw = unsafe { libc::getpwnam(cname.as_ptr()) };
    if pw.is_null() {
        return Err(PanelError::Validation {
            field: "run_as",
            reason: format!("系统用户不存在：{user}"),
        });
    }
    let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
    // 附加组：先按 64 个试，不够时 getgrouplist 返回 -1 并把实际数量写回 n
    let mut groups = vec![0 as libc::gid_t; 64];
    let mut n: libc::c_int = 64;
    // SAFETY: groups 缓冲与 n 描述的长度一致；失败路径按 n 扩容后重试一次。
    let rc = unsafe { libc::getgrouplist(cname.as_ptr(), gid, groups.as_mut_ptr(), &mut n) };
    if rc < 0 {
        groups.resize(n as usize, 0);
        let rc2 = unsafe { libc::getgrouplist(cname.as_ptr(), gid, groups.as_mut_ptr(), &mut n) };
        if rc2 < 0 {
            return Err(PanelError::Internal(format!("读取 {user} 的附加组失败")));
        }
    }
    groups.truncate(n as usize);
    Ok(ResolvedUser { uid, gid, groups })
}

/// 执行命令。**唯一出口。**
pub async fn run(bin: Bin, args: &[&str], opt: CmdOpt) -> Result<CmdOutput> {
    let program = bin.resolved()?;
    let start = std::time::Instant::now();

    let mut cmd = Command::new(program);
    cmd.args(args);
    // 关键：不使用 shell。默认关闭 stdin 避免子进程挂起等待输入；
    // 仅当调用方显式提供脚本时才开管道（sqlplus 等客户端的凭据走这里，不进 argv）。
    if opt.stdin.is_some() { cmd.stdin(Stdio::piped()); } else { cmd.stdin(Stdio::null()); }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    // 固定 PATH + 清除可被劫持的动态链接器变量
    cmd.env_clear();
    cmd.env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    cmd.env("LC_ALL", "C");
    for (k, v) in &opt.env {
        if k == "PATH" || k.starts_with("LD_") { continue; }   // 禁止覆盖
        cmd.env(k, v);
    }
    if let Some(dir) = &opt.working_dir { cmd.current_dir(dir); }
    // run_as 降权（设计方案 §1.1-1）：解析在 spawn 前完成（pre_exec 里分配内存
    // 不是 async-signal-safe），执行在 pre_exec（fork 后 exec 前）。
    // 任何一步失败都必须让 spawn 整体失败——「降不了权就以 root 跑」是比
    // 拒绝执行更坏的安全语义（假控制：调用方以为降权了）。
    let resolved = match &opt.run_as {
        Some(user) => {
            if !crate::is_root() {
                return Err(PanelError::Validation {
                    field: "run_as",
                    reason: "非 root 无法降权，拒绝执行（不得以当前身份静默顶替）".into(),
                });
            }
            Some(resolve_run_as(user)?)
        }
        None => None,
    };
    // 独立进程组，便于超时时整组 kill（防止孙进程泄漏）
    unsafe {
        cmd.pre_exec(move || {
            libc::setsid();
            if let Some(ru) = &resolved {
                // 顺序不可换：先附加组、再 gid、最后 uid——反过来会在中途
                // 丢掉完成后续步骤所需的 root 身份
                if libc::setgroups(ru.groups.len(), ru.groups.as_ptr()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setgid(ru.gid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setuid(ru.uid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|e| PanelError::Command {
        bin: bin.as_str().into(), detail: format!("spawn failed: {e}")
    })?;
    // 从这里开始，任何离开作用域的路径（含外层 timeout/取消丢弃本 future）都会
    // 杀掉整个进程组；正常结束由 wait_fut 显式 disarm。
    let mut pg_guard = ProcessGroupGuard::new(child.id().unwrap_or(0));

    // 写入 stdin 后立即关闭：客户端读到 EOF 才会开始执行脚本。
    // 用 drop 释放句柄，否则 `child.wait()` 会永远等 stdin 持有端关闭。
    if let Some(input) = &opt.stdin {
        use tokio::io::AsyncWriteExt;
        if let Some(mut sin) = child.stdin.take() {
            // ⚠ 不再静默吞写入失败：stdin 承载 SQL 脚本/恢复 dump，写入失败（且
            // 可能只写了一半）若子进程恰好以 0 退出，上层 run_checked 只看到成功
            // 退出码，会表现为「恢复成功但数据不全」。至少留下明确告警，让事实
            // 不再永久丢失；shutdown/drop 仍照常执行以保证子进程拿到 EOF、不会挂。
            if let Err(e) = sin.write_all(input.as_bytes()).await {
                tracing::warn!(bin = %bin.as_str(), bytes = input.len(), error = %e,
                    "写入子进程 stdin 失败：输入可能不完整（脚本/恢复可能只执行了一部分）");
            }
            let _ = sin.shutdown().await;
            drop(sin);
        }
    }

    let out = child.stdout.take();
    let err = child.stderr.take();

    let wait_fut = async {
        match timeout(opt.timeout, child.wait()).await {
            Ok(Ok(st)) => { pg_guard.disarm(); (exit_code(&st), false) }
            Ok(Err(e)) => { tracing::warn!("wait failed: {e}"); (None, false) }
            Err(_) => {
                // 超时：kill 整个进程组（setsid 已确保孙进程同组），随后 wait 回收。
                // 与 Drop 守卫走同一条判据（负 pid + SIGKILL），不出现「超时杀子进程、
                // 取消只杀父进程」两套语义。
                tracing::warn!("command {:?} timed out after {:?}", bin, opt.timeout);
                kill_process_group(&mut child);
                let _ = child.wait().await;
                pg_guard.disarm();
                (None, true)
            }
        }
    };

    let ((code, timed_out), (stdout, t_out), (stderr, t_err)) = tokio::join!(
        wait_fut,
        collect(out, opt.max_output, &opt.on_line),
        collect(err, opt.max_output, &opt.on_line),
    );

    Ok(CmdOutput {
        code,
        stdout,
        stderr,
        truncated: t_out || t_err,
        timed_out,
        elapsed: start.elapsed(),
    })
}

/// 执行命令并把 stdout/stderr **直接继承给调用进程**（不捕获、不缓冲）。
///
/// 唯一用途：面板终端里的 `panel upgrade` 委托给独立 cgroup 的瞬态单元时，
/// 用 `systemd-run --pipe` 把单元输出接回当前 PTY，用户就能在终端里直接看到
/// 下载 / 验签 / 安装的实时进度，而不是另开窗口敲 `journalctl -f`。
///
/// 与普通 `run` 的三点差异（故单独入口，避免误用）：
/// 1. 不收集输出，`CmdOutput.stdout/stderr` 恒为空；
/// 2. stdin 恒为 `/dev/null`（升级无需交互输入，也不占住终端）；
/// 3. 超时只 kill systemd-run **客户端**，单元自身在独立 cgroup 继续跑——
///    调用方不得把超时解释成「升级已中止」。
///
/// 安全约束不变：`Bin` 白名单 + argv 直传（无 shell）+ 清环境 + 独立进程组。
/// `run_as` 在此入口显式拒绝，防止「以为降权了实际没有」（假控制）。
pub async fn run_inherit(bin: Bin, args: &[&str], opt: CmdOpt) -> Result<CmdOutput> {
    if opt.run_as.is_some() {
        return Err(PanelError::Validation {
            field: "run_as",
            reason: "run_inherit 不支持降权（仅用于 systemd-run --pipe 委托）".into(),
        });
    }
    let program = bin.resolved()?;
    let start = std::time::Instant::now();

    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::inherit());
    cmd.stderr(Stdio::inherit());
    cmd.env_clear();
    cmd.env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    cmd.env("LC_ALL", "C");
    for (k, v) in &opt.env {
        if k == "PATH" || k.starts_with("LD_") { continue; }
        cmd.env(k, v);
    }
    if let Some(dir) = &opt.working_dir { cmd.current_dir(dir); }
    unsafe {
        cmd.pre_exec(move || {
            libc::setsid();
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|e| PanelError::Command {
        bin: bin.as_str().into(), detail: format!("spawn failed: {e}")
    })?;

    let (code, timed_out) = match timeout(opt.timeout, child.wait()).await {
        Ok(Ok(st)) => (exit_code(&st), false),
        Ok(Err(e)) => { tracing::warn!("wait failed: {e}"); (None, false) }
        Err(_) => {
            tracing::warn!("command {:?} timed out after {:?}", bin, opt.timeout);
            let _ = child.kill().await;
            (None, true)
        }
    };
    Ok(CmdOutput {
        code,
        stdout: String::new(),
        stderr: String::new(),
        truncated: false,
        timed_out,
        elapsed: start.elapsed(),
    })
}

/// 退出码归一化：被信号终止时返回 128+signum（POSIX 惯例）
fn exit_code(st: &std::process::ExitStatus) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        st.code().or_else(|| st.signal().map(|s| 128 + s))
    }
    #[cfg(not(unix))]
    {
        st.code()
    }
}

// 回调类型天然复杂（同上，显式豁免）。
#[allow(clippy::type_complexity)]
async fn collect(
    r: Option<impl AsyncRead + Unpin>,
    cap: usize,
    on_line: &Option<std::sync::Arc<dyn Fn(&str) + Send + Sync>>,
) -> (String, bool) {
    let Some(r) = r else { return (String::new(), false) };
    let mut reader = BufReader::new(r);
    let mut buf = String::new();
    let mut line = String::new();
    let mut truncated = false;
    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) => break,
            Ok(_) => {
                if let Some(cb) = on_line { cb(line.trim_end()); }
                if buf.len() + line.len() > cap {
                    truncated = true;
                    break;
                }
                buf.push_str(&line);
            }
            Err(_) => break,
        }
    }
    (buf, truncated)
}

/// 流式长驻进程（日志 follow / 安装输出）：**同样是唯一出口**，
/// 业务层不得直接 `tokio::process::Command::new`。
/// 背压：channel 满时阻塞读取，调用方断开即自动 kill 子进程。
pub fn spawn_stream(bin: Bin, args: &[&str], cap: usize) -> Result<Receiver<String>> {
    let program = bin.resolved()?;
    let (tx, rx) = tokio::sync::mpsc::channel(cap);

    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::null());
    cmd.env_clear();
    cmd.env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    unsafe { cmd.pre_exec(|| { libc::setsid(); Ok(()) }); }

    let mut child = cmd.spawn().map_err(|e| PanelError::Command {
        bin: bin.as_str().into(), detail: format!("spawn stream failed: {e}")
    })?;

    if let Some(stdout) = child.stdout.take() {
        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                if tx.send(line).await.is_err() { break; }   // 慢消费者/断开 → 结束
            }
            let _ = child.kill().await;
        });
    }
    Ok(rx)
}

/// 便捷包装：期望成功，否则带上 stderr 抛出
/// 执行一条**用户定义的 shell 命令**（cron 任务等）。
///
/// 这是全项目**唯一**会解释 shell 的地方，刻意收在 `cmd.rs` 内：
/// 1. `cmd.rs` 是子进程唯一出口——把 shell 执行放这里，才不破坏"出口唯一"；
/// 2. 将来审计"哪里能执行任意命令"时，只需看这一个函数；
/// 3. 业务层调用它时不必知道 `sh -c` 的细节，也就不会到处散落 shell 调用
///    （此前 `crate/panel-api` 就自己拼了 `&["-c", cmd]`，那属于分层泄漏）。
///
/// 安全性由**调用方**保证：命令本身就是用户配置、且明确要执行的内容。
/// 这里只做工程兜底：命令作为单个 argv 传入（不参与拼接）、超时、可选降权、输出截断。
pub async fn run_shell(command: &str, opt: CmdOpt) -> Result<CmdOutput> {
    run(Bin::Sh, &["-c", command], opt).await
}

pub async fn run_checked(bin: Bin, args: &[&str], opt: CmdOpt) -> Result<CmdOutput> {
    let out = run(bin, args, opt).await?;
    checked_output(bin, out)
}

/// 任意路径是否被只读挂载（`statvfs` 的 `ST_RDONLY` 位）。零副作用、不建临时文件。
fn path_readonly(path: &str) -> bool {
    let Ok(c) = std::ffi::CString::new(path) else { return false };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
    rc == 0 && (st.f_flag & libc::ST_RDONLY) != 0
}

/// `/var/lib/dpkg`（apt/dpkg 数据库）是否被只读挂载（官方单元 `ProtectSystem=strict` 会这样）。
fn dpkg_db_readonly() -> bool { path_readonly("/var/lib/dpkg") }

/// `/etc` 是否只读：systemd 的 `ProtectSystem=strict`/`full` 都会让 `/etc` 只读，
/// 且 `/etc` 必然存在，故作为通用写命令「是否需要 transient 单元委托」的统一探针。
fn etc_readonly() -> bool { path_readonly("/etc") }

/// 把命令输出按 [`run_checked`] 语义收成 `Result`（非 0 退出码 → `PanelError::Command`）。
fn checked_output(bin: Bin, out: CmdOutput) -> Result<CmdOutput> {
    match out.code {
        Some(0) => Ok(out),
        other => Err(PanelError::Command {
            bin: bin.as_str().into(),
            detail: format!("exit={other:?} stderr={}", panel_core::sanitize::stderr(&out.stderr)),
        }),
    }
}

/// 通用特权**写**命令出口（防火墙 / 计划任务 / 证书签发 / 加入用户组等）。
///
/// 官方单元 `ProtectSystem=strict` 下 `/etc` 与 `/var` 只读，外部命令往系统目录
/// 落盘会 EROFS。此时借 `systemd-run` 起一个不继承 ProtectSystem 的一次性
/// transient 单元执行：主进程硬化不变，写权限只落在这一瞬、这一条命令上。
/// `--quiet` 抑制 systemd 状态行、`--pipe` 把输出原样接回，故 `on_line` 逐行回调、
/// 退出码与 stderr 与普通 `run` 同契约；非只读 / 非 systemd 时维持直调。
pub async fn run_privileged_write(bin: Bin, args: &[&str], opt: CmdOpt) -> Result<CmdOutput> {
    if opt.run_as.is_none() && etc_readonly() && Bin::SystemdRun.available() {
        let sargs = systemd_run_args(bin, args, &opt.env)?;
        let refs: Vec<&str> = sargs.iter().map(String::as_str).collect();
        return run(Bin::SystemdRun, &refs, opt).await;
    }
    run(bin, args, opt).await
}

/// 与 [`run_privileged_write`] 配套的 checked 版本，语义同 [`run_checked`]。
pub async fn run_privileged_write_checked(bin: Bin, args: &[&str], opt: CmdOpt) -> Result<CmdOutput> {
    let out = run_privileged_write(bin, args, opt).await?;
    checked_output(bin, out)
}

/// 包管理**写**命令的统一出口（install / remove / update / hold / unhold）。
///
/// 与 [`run_privileged_write`] 同源（`ProtectSystem=strict` 下 `/var/lib/dpkg`
/// 只读 → apt 写操作 EROFS），独立保留是因为探针更精确（`/var/lib/dpkg`）且只
/// 接受包管理器三件套。委托形式与输出/退出码契约一致；非只读 / 非 systemd 直调。
pub async fn run_package_write(bin: Bin, args: &[&str], opt: CmdOpt) -> Result<CmdOutput> {
    if matches!(bin, Bin::Apt | Bin::AptMark | Bin::Dpkg)
        && opt.run_as.is_none()
        && dpkg_db_readonly()
        && Bin::SystemdRun.available()
    {
        let sargs = systemd_run_args(bin, args, &opt.env)?;
        let refs: Vec<&str> = sargs.iter().map(String::as_str).collect();
        return run(Bin::SystemdRun, &refs, opt).await;
    }
    run(bin, args, opt).await
}

/// 构造 `systemd-run` 参数：--quiet 抑制状态行、--wait 等结果、--collect 自动收单元、
/// --pipe 把输出原样接回；环境变量经 --setenv 传给 transient 单元（跳过 PATH/LD_*
/// 以维持安全 PATH）。`bin` 用已解析绝对路径，避免 transient 单元 PATH 不同。
fn systemd_run_args(
    bin: Bin, args: &[&str], env: &HashMap<String, OsString>,
) -> Result<Vec<String>> {
    let mut sargs = vec![
        "--quiet".into(), "--wait".into(), "--collect".into(), "--pipe".into(),
    ];
    for (k, v) in env {
        if k == "PATH" || k.starts_with("LD_") { continue; }
        sargs.push(format!("--setenv={k}={}", v.to_string_lossy()));
    }
    sargs.push(bin.resolved()?.display().to_string());
    sargs.extend(args.iter().map(|s| s.to_string()));
    Ok(sargs)
}

/// 与 [`run_package_write`] 配套的 checked 版本，语义同 [`run_checked`]。
pub async fn run_package_write_checked(bin: Bin, args: &[&str], opt: CmdOpt) -> Result<CmdOutput> {
    let out = run_package_write(bin, args, opt).await?;
    checked_output(bin, out)
}

/// 同步执行命令（出口唯一性纪律内的**同步**分支）。
///
/// 存在理由：CLI 的 `run()` 是纯同步函数，卸载这种一次性、确定性的运维动作
/// 若改走异步 [`run`] 需在同步上下文里再起一个 tokio runtime 包 `block_on`，
/// 徒增复杂度。本函数用同步 `std::process::Command` 提供**同款约束**
/// （Bin 白名单 + 安全 PATH + 不解释 shell），出口仍只落在 cmd.rs 内——
/// 业务层不得直接 spawn 子进程（CI 门禁 [1]）。
///
/// 与 [`run`] 的差异：同步、不收集逐行回调；**超时靠 `try_wait` 轮询实现**
/// （见 `run_sync_with_timeout`）。不做超时是历史欠账：孙进程继承 stdout 时
/// `read_to_string` 永远等不到 EOF，会把 spawn_blocking 线程永久钉住。
/// `run_sync` 的默认超时。比异步 `run()` 的 10s 宽松（运维脚本可能跑 nginx -t /
/// 自签证书），但足以挡住「孙进程继承 stdout ⇒ 永远等不到 EOF」这类挂死。
pub const RUN_SYNC_TIMEOUT: Duration = Duration::from_secs(30);

/// 同步执行一次性运维动作（默认超时 [`RUN_SYNC_TIMEOUT`]）。
pub fn run_sync(bin: Bin, args: &[&str]) -> Result<CmdOutput> {
    run_sync_with_timeout(bin, args, RUN_SYNC_TIMEOUT)
}

/// 带超时的同步出口：标准库没有 `wait_timeout`，用 `try_wait` 轮询 + kill 进程组实现。
///
/// 主线程的职责是「按上限决定何时收」，管道读取交给独立线程；这样既不会因
/// 管道缓冲满而让子进程写阻塞，也不会被 `read_to_string` 卡死。超时后 kill
/// 负 pgid（`setsid` 已让子进程成为组长）连同孙进程一起收，再回收避免僵尸。
pub fn run_sync_with_timeout(bin: Bin, args: &[&str], limit: Duration) -> Result<CmdOutput> {
    let program = bin.resolved()?;
    let start = std::time::Instant::now();
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    // 固定 PATH + 清除可被劫持的动态链接器变量（与 run() 一致）
    cmd.env_clear();
    cmd.env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    cmd.env("LC_ALL", "C");
    // 独立进程组，超时可整组 kill（防孙进程泄漏）
    unsafe { cmd.pre_exec(|| { libc::setsid(); Ok(()) }); }

    let mut child = cmd.spawn().map_err(|e| PanelError::Command {
        bin: bin.as_str().into(), detail: format!("spawn failed: {e}")
    })?;

    // ⚠ 用 channel + recv_timeout 而不是 JoinHandle::join()：万一孙进程脱离进程组
    //   没被 kill 到，读线程仍挂着，主线程也只多等 1s，不会二次挂死。
    let (tx_out, rx_out) = std::sync::mpsc::channel::<String>();
    let (tx_err, rx_err) = std::sync::mpsc::channel::<String>();
    if let Some(mut o) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = std::io::Read::read_to_string(&mut o, &mut s);
            let _ = tx_out.send(s);
        });
    } else {
        drop(tx_out);
    }
    if let Some(mut e) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = std::io::Read::read_to_string(&mut e, &mut s);
            let _ = tx_err.send(s);
        });
    } else {
        drop(tx_err);
    }

    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if start.elapsed() >= limit {
                    timed_out = true;
                    unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL); }
                    let _ = child.wait(); // 回收，避免僵尸
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(PanelError::Command {
                bin: bin.as_str().into(), detail: format!("try_wait failed: {e}")
            }),
        }
    };

    let stdout = rx_out.recv_timeout(Duration::from_secs(1)).unwrap_or_default();
    let stderr = rx_err.recv_timeout(Duration::from_secs(1)).unwrap_or_default();

    if timed_out || status.is_none() {
        return Err(PanelError::Command {
            bin: bin.as_str().into(),
            detail: format!("run_sync timed out after {:?}（已 kill 进程组）", limit),
        });
    }
    Ok(CmdOutput {
        code: exit_code(&status.expect("status 非 None 已由上面保证")),
        stdout,
        stderr,
        truncated: false,
        // 超时在上面已作为 Err 返回，走到这里的都是正常退出
        timed_out: false,
        elapsed: start.elapsed(),
    })
}


// ═══════════════════════ 交互式 PTY（Web 终端） ═══════════════════════
//
// 为什么必须放在本文件：这里的"全项目唯一子进程出口"是一条硬不变量
// （CI 门禁 [1]）。PTY 同样要 fork/exec，因此它是**第二个**原语，也归这里。

/// PTY slave 设备名缓冲（内核保证 `/dev/pts/N` 远短于该长度）
const PTY_NAME_MAX: usize = 128;
/// 子进程环境里的安全 PATH（与 `run()` 保持一致，不复用调用方 PATH）
const PTY_SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// 把 PTY master 对应的从设备路径写进 `buf`（含结尾 NUL）；失败返回 false。
///
/// 走 `ptsname_r`：它可重入、结果直接写进调用方缓冲，并发 `open_pty` 之间
/// 不会互相覆盖。本面板只支持 Linux，故不再保留返回静态缓冲的 `ptsname` 分支。
fn pty_slave_name(master: i32, buf: &mut [libc::c_char; PTY_NAME_MAX]) -> bool {
    // SAFETY: buf 由调用方保证长度 PTY_NAME_MAX，与 len 参数一致
    unsafe { libc::ptsname_r(master, buf.as_mut_ptr(), buf.len()) == 0 }
}

/// PTY 的**读半边**：独占 master 原件，交给专门的读任务。
/// 单独成类型是为了能安全地 `split`——Rust 里无法在同一个 `select!` 中
/// 同时持有同一个 `&mut File` 的两个 future（读与写）。
pub struct PtyReader(pub tokio::fs::File);

/// PTY 的**写/控制半边**：master 的 `dup` 副本 + 子进程句柄。
///
/// 读用原件、写用副本是 POSIX 下的常规做法：两个 fd 指向同一个终端，
/// 因此可以在两个任务里分别 `&mut`，互不冲突。
pub struct PtyTx {
    master: tokio::fs::File,
    child: tokio::process::Child,
    /// 子进程是否已被 `shutdown()` 回收。
    ///
    /// 必须记录：pid 在子进程退出后会被内核回收并**分配给别的进程**，
    /// 若 Drop 时再无条件 `kill(-pid, SIGHUP)`，就可能把信号发给一个
    /// 完全无关的进程组——比泄漏更危险。
    reaped: bool,
}

/// 一个已建立的交互式伪终端会话。
pub struct PtySession {
    reader: PtyReader,
    tx: PtyTx,
}

impl PtySession {
    pub fn pid(&self) -> u32 { self.tx.child.id().unwrap_or(0) }

    /// 拆成读半边（移入读任务）与写/控制半边（留在会话循环）。
    pub fn split(self) -> (PtyReader, PtyTx) { (self.reader, self.tx) }
}

impl PtyTx {
    /// 写用户输入（原始字节：可能是任意 UTF-8 片段或单个控制字符）。
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        use tokio::io::AsyncWriteExt;
        self.master.write_all(data).await.map_err(|e| PanelError::Io(e.to_string()))?;
        self.master.flush().await.map_err(|e| PanelError::Io(e.to_string()))
    }

    /// 同步窗口尺寸。内核随后给前台进程组发 SIGWINCH，全屏程序据此重排。
    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(&self.master);
        set_winsize(fd, cols, rows)
    }

    /// 结束会话：**先给整个进程组发 SIGHUP**，再兜底强杀。
    ///
    /// `setsid` 之后 shell 即会话/进程组组长，因此 `kill(-pid, SIGHUP)` 能连带
    /// 清掉它启动的前台程序（`top`、`tail -f` 之类）。只 kill 直接子进程会把它们
    /// 留成孤儿——这正是"退出清理"要避免的。
    pub async fn shutdown(&mut self) {
        let pid = self.child.id().unwrap_or(0) as i32;
        if pid > 0 {
            // SAFETY: 仅为发信号，负 pid 表示进程组
            unsafe { libc::kill(-pid, libc::SIGHUP); }
        }
        // 给前台程序一点收尾窗口，超时则强杀兜底（避免僵尸残留）
        if tokio::time::timeout(Duration::from_millis(300), self.child.wait()).await.is_err() {
            let _ = self.child.start_kill();
            let _ = self.child.wait().await;
        }
        self.reaped = true;   // 之后 Drop 不得再对该 pid 发信号
    }
}

impl Drop for PtyTx {
    /// 兜底回收：**任何**离开作用域的路径都要清掉 shell 进程组。
    ///
    /// 正常路径会走 `shutdown()`（已 wait，此处无操作）。但会话循环存在
    /// 提前 return 的分支（例如通知前端 ready 失败即 return），以及 future
    /// 被取消的可能——这些路径下 `tokio::process::Child` 被 drop 时 tokio
    /// **不会**替你 kill，bash 会连同它启动的前台程序一起留下（孤儿），
    /// PTY master 也不再有人读。
    ///
    /// Drop 里不能 await，故只发 SIGHUP + SIGKILL；残留的 exit status 由
    /// tokio 的 orphan reaper 回收，不会变僵尸。
    fn drop(&mut self) {
        if self.reaped { return; }
        let pid = self.child.id().unwrap_or(0) as i32;
        if pid > 0 {
            // SAFETY: 仅为发信号，负 pid 表示整个进程组（shell 已 setsid 成为组长）
            unsafe { libc::kill(-pid, libc::SIGHUP); }
        }
        let _ = self.child.start_kill();
        self.reaped = true;
    }
}

/// `TIOCSWINSZ`：设置终端窗口尺寸（列/行），0 视为非法值按 1 处理。
fn set_winsize(fd: std::os::unix::io::RawFd, cols: u16, rows: u16) -> Result<()> {
    let ws = libc::winsize {
        ws_row: rows.max(1), ws_col: cols.max(1), ws_xpixel: 0, ws_ypixel: 0,
    };
    // SAFETY: fd 来自本模块持有的 master；ioctl 参数与 TIOCSWINSZ 约定一致
    let r = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) };
    if r != 0 {
        return Err(PanelError::Io(format!("TIOCSWINSZ 失败: {}", std::io::Error::last_os_error())));
    }
    Ok(())
}

/// 打开一对 PTY，返回 `(master_fd, slave_file)`；任一步失败都不泄漏已开的 fd。
fn open_pty(cols: u16, rows: u16) -> std::io::Result<(i32, std::fs::File)> {
    use std::os::unix::io::FromRawFd;
    // SAFETY: 全是标准 POSIX PTY 调用；每个失败分支都显式 close(master)
    unsafe {
        let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        if master < 0 { return Err(std::io::Error::last_os_error()); }

        if libc::grantpt(master) != 0 {
            let e = std::io::Error::last_os_error(); libc::close(master); return Err(e);
        }
        if libc::unlockpt(master) != 0 {
            let e = std::io::Error::last_os_error(); libc::close(master); return Err(e);
        }
        // 取从设备路径（`ptsname_r`，可重入，并发开会话互不干扰）。
        let mut name = [0 as libc::c_char; PTY_NAME_MAX];
        if !pty_slave_name(master, &mut name) {
            let e = std::io::Error::last_os_error(); libc::close(master); return Err(e);
        }
        // 先设初始尺寸：否则首个程序会按默认 80x24 排版，前端 fit 之后再抖动一次
        set_winsize(master, cols, rows).ok();

        let slave = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
        if slave < 0 {
            let e = std::io::Error::last_os_error(); libc::close(master); return Err(e);
        }
        Ok((master, std::fs::File::from_raw_fd(slave)))
    }
}

/// 启动交互式 PTY 会话（argv 直传，**不经 shell**）。
///
/// 两个刻意选择：
/// 1. slave 通过 `pre_exec` 里的 `dup2` 接管 0/1/2，而不是 `Stdio::from(fd)`——
///    后者的父进程关闭时机依赖 `Command` 的 drop 顺序，一旦父进程残留 slave fd，
///    子进程退出时 master 就**读不到 EOF**，会话会永远挂着。这里显式 `drop(slave)`。
/// 2. `setsid` + `TIOCSCTTY` 必须在 pre_exec 里做，否则 Ctrl-C/Ctrl-Z（作业控制）
///    与 SIGWINCH（窗口尺寸变化）都不会生效——终端会"能打字但按不了 Ctrl-C"。
pub fn spawn_pty(shell: Bin, cols: u16, rows: u16, cwd: Option<&std::path::Path>) -> Result<PtySession> {
    let program = shell.resolved()?;
    spawn_pty_program(&program, &[], shell.as_str(), cols, rows, cwd)
}

/// 以任意 program + argv 启动交互式 PTY（`argv` 直传，**不经 shell**）。
///
/// 用途：`docker exec -i -t <容器> <shell>` 这类「把别的终端程序挂到 PTY 上」的场景。
/// ⚠ program 与 argv **必须**来自本仓库常量或已校验值——容器 ID 经
/// `panel_core::rules::is_valid_container_ref`，shell 取自固定白名单（bash/sh/ash）；
/// 本函数不做任何拼接，调用方也不得把用户输入整串塞进 argv。
pub fn spawn_pty_cmd(
    program: &std::path::Path,
    args: &[&str],
    cols: u16,
    rows: u16,
    cwd: Option<&std::path::Path>,
) -> Result<PtySession> {
    let label = program.to_string_lossy().to_string();
    spawn_pty_program(program, args, &label, cols, rows, cwd)
}

/// `spawn_pty` / `spawn_pty_cmd` 的共同实现。`bin_label` 只用于错误信息与 SHELL 兜底。
fn spawn_pty_program(
    program: &std::path::Path,
    args: &[&str],
    bin_label: &str,
    cols: u16,
    rows: u16,
    cwd: Option<&std::path::Path>,
) -> Result<PtySession> {
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let (master, slave) = open_pty(cols, rows)
        .map_err(|e| PanelError::Internal(format!("openpty 失败: {e}")))?;
    let slave_fd = slave.as_raw_fd();

    // 继承面板自身的 HOME/USER/SHELL：`env_clear` 之后若没有 HOME，
    // `~` 不展开、`cd` 无默认目录，交互体验会明显不对。
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
    let user = std::env::var("USER").unwrap_or_else(|_| "root".to_string());
    let sh = std::env::var("SHELL").unwrap_or_else(|_| format!("/usr/bin/{bin_label}"));

    let mut cmd = Command::new(program);
    cmd.args(args);
    // 先全部置 null，随后在 pre_exec 里用 dup2 把 slave 抢到 0/1/2
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    cmd.env_clear();
    cmd.env("PATH", PTY_SAFE_PATH);
    cmd.env("HOME", home);
    cmd.env("USER", user);
    cmd.env("SHELL", sh);
    // 与前端 xterm 的 termName 匹配；否则颜色/光标/按键能力会退化
    cmd.env("TERM", "xterm-256color");
    cmd.env("LANG", "C.UTF-8");
    cmd.env("LC_ALL", "C.UTF-8");
    if let Some(d) = cwd { cmd.current_dir(d); }

    // SAFETY: pre_exec 内只调用 async-signal-safe 的系统调用（setsid/dup2/close/ioctl）
    unsafe {
        cmd.pre_exec(move || {
            libc::setsid();
            if libc::dup2(slave_fd, 0) < 0
                || libc::dup2(slave_fd, 1) < 0
                || libc::dup2(slave_fd, 2) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if slave_fd > 2 { libc::close(slave_fd); }
            // 接管控制终端；失败不致命（如已存在控制终端），故忽略返回值
            libc::ioctl(0, libc::TIOCSCTTY, 0);
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|e| PanelError::Command {
        bin: bin_label.to_string(),
        detail: format!("pty spawn 失败: {e}"),
    })?;
    // 父进程立刻放开 slave：子进程退出后 master 才会读到 EOF（会话收尾依赖它）
    drop(slave);

    // 写半边用 master 的 dup 副本：读/写分属不同 fd，才能在两处各自 &mut
    let write_fd = dup_fd(master)?;
    // SAFETY: 两个 fd 都来自本函数刚打开的 PTY master（原件 + dup），
    // 各自只被包进一个 File，所有权唯一，不存在重复关闭。
    Ok(unsafe {
        PtySession {
            reader: PtyReader(tokio::fs::File::from_std(std::fs::File::from_raw_fd(master))),
            tx: PtyTx {
                master: tokio::fs::File::from_std(std::fs::File::from_raw_fd(write_fd)),
                child,
                reaped: false,
            },
        }
    })
}

/// `dup` 一个 fd，失败即报错（不静默降级）。
fn dup_fd(fd: i32) -> Result<i32> {
    // SAFETY: dup 只复制 fd
    let n = unsafe { libc::dup(fd) };
    if n < 0 {
        return Err(PanelError::Io(format!("dup 失败: {}", std::io::Error::last_os_error())));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bin_whitelist_is_closed() {
        // 白名单是封闭枚举：不存在从字符串构造的入口（这是防注入的根本）
        assert_eq!(Bin::Nft.as_str(), "nft");
        assert_eq!(Bin::Systemctl.as_str(), "systemctl");
        assert_eq!(Bin::Bash.as_str(), "bash");
    }

    #[test]
    fn run_sync_returns_stdout_and_exit_code() {
        let out = run_sync(Bin::Bash, &["-c", "printf ok"]).expect("瞬时命令应成功");
        assert_eq!(out.code, Some(0));
        assert_eq!(out.stdout.trim(), "ok");
        assert!(out.elapsed < std::time::Duration::from_secs(5));
    }

    // ── run_as 降权：防「记录参数但静默忽略」的假控制（本项目高发 bug 类）──

    #[test]
    fn run_as_unknown_user_is_rejected_loudly() {
        let e = resolve_run_as("panel-no-such-user-9f8d").unwrap_err();
        assert!(e.to_string().contains("不存在"), "用户不存在必须报错：{e}");
    }

    #[test]
    fn run_as_root_or_empty_is_rejected_as_meaningless() {
        // 降权到 root 没有语义；空串是调用方 bug。都不得静默放行
        assert!(resolve_run_as("root").is_err(), "run_as=root 是调用方 bug");
        assert!(resolve_run_as("").is_err(), "run_as 空串是调用方 bug");
    }

    #[tokio::test]
    async fn run_as_requires_root_and_refuses_otherwise() {
        if crate::is_root() {
            eprintln!("[skip] root 环境测不了「非 root 拒绝降权」分支");
            return;
        }
        let r = run(
            Bin::Sh, &["-c", "id -u"],
            CmdOpt { run_as: Some("nobody".into()), ..Default::default() },
        ).await;
        assert!(r.is_err(), "非 root 携带 run_as 必须被拒绝，不得以当前身份静默顶替");
    }

    #[tokio::test]
    async fn run_as_actually_drops_privileges_when_root() {
        if !crate::is_root() {
            eprintln!("[skip] 非 root，跳过降权真机行为测试");
            return;
        }
        let out = run(
            Bin::Sh, &["-c", "id -u; id -g"],
            CmdOpt { run_as: Some("nobody".into()), ..Default::default() },
        ).await.expect("root 下降权执行 nobody 应成功");
        let mut lines = out.stdout.trim().lines();
        assert_eq!(lines.next(), Some("65534"), "必须以 nobody 的 uid 运行");
        assert_eq!(lines.next(), Some("65534"), "必须以 nobody 的 gid 运行");
    }

    #[test]
    fn run_as_wiring_is_real_in_production_source() {
        // 接线守卫：pre_exec 里必须真的调 set*id 三件套 + 有非 root 拒绝门；
        // 判据盯本文件生产段（剔注释剥测试），防「改回记录参数但不执行」的回退。
        let prod = panel_testutil::production_source(include_str!("cmd.rs"));
        assert!(!prod.contains("let _ = user;"), "run_as 又回到静默忽略（假控制）");
        for needle in ["libc::setgroups(", "libc::setgid(", "libc::setuid(", "crate::is_root()"] {
            assert!(prod.contains(needle), "cmd.rs 生产段缺 {needle}——run_as 降权接线被拆");
        }
    }

    #[tokio::test]
    async fn run_checked_sanitizes_stderr_before_echoing() {
        // 回显前必须脱敏（P1：nginx -t / certbot stderr 原样回显会泄露内部
        // 临时路径与 ACME 信息）。夹具必须是真命令真 stderr——假夹具会让
        // 「删掉 sanitize 调用」这个负向不转红。
        if !Bin::Sh.available() {
            eprintln!("[skip] 无 sh，跳过 run_checked 脱敏行为测试");
            return;
        }
        let r = run_checked(
            Bin::Sh,
            &["-c", "echo 'bad /tmp/x/panel-validate-4242-7/conf/site.conf:3 mail ops@example.com' >&2; exit 1"],
            CmdOpt::default(),
        )
        .await;
        let Err(PanelError::Command { detail, .. }) = r else {
            panic!("非 0 退出码必须返回 Command 错误");
        };
        assert!(!detail.contains("4242"), "校验临时目录未脱敏：{detail}");
        assert!(!detail.contains("ops@example.com"), "邮箱未脱敏：{detail}");
        assert!(
            detail.contains("<validate-workdir>/conf/site.conf:3"),
            "文件名+行号是排障关键，必须保留：{detail}"
        );
        assert!(detail.contains("<email>"), "{detail}");
    }

    #[test]
    fn run_sync_times_out_instead_of_hanging() {
        let start = std::time::Instant::now();
        let r = run_sync_with_timeout(
            Bin::Bash, &["-c", "sleep 30"], std::time::Duration::from_millis(300));
        assert!(r.is_err(), "超时必须返回 Err，不能把空 stdout 当成功");
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "超时后不得继续挂住");
    }

    /// 异步 `run()` 走的是另一条路径：超时不报错，而是回**部分** stdout + `timed_out=true`。
    /// 这个位是「读超时」与「本来就没有输出」的唯一区分依据——丢了它，
    /// 服务日志接口就会把超时渲染成「该服务没有日志」。
    #[tokio::test]
    async fn run_marks_timed_out_and_keeps_partial_stdout() {
        let out = run(
            Bin::Bash,
            &["-c", "echo partial; sleep 30"],
            CmdOpt { timeout: std::time::Duration::from_millis(400), ..Default::default() },
        )
        .await
        .expect("超时不返回 Err（异步路径的契约）");
        assert!(out.timed_out, "被超时 kill 必须置 timed_out");
        assert_eq!(out.code, None, "被 kill 的进程没有退出码");
        assert!(out.stdout.contains("partial"), "已产出的部分输出必须保留：{:?}", out.stdout);
    }

    /// 正常退出的命令 timed_out 必须为 false——否则「超时标记」变成恒真、等于没有。
    #[tokio::test]
    async fn run_leaves_timed_out_false_on_normal_exit() {
        let out = run(Bin::Bash, &["-c", "exit 3"], CmdOpt::default()).await.expect("可执行");
        assert!(!out.timed_out, "正常（哪怕非 0）退出不得标成超时");
        assert_eq!(out.code, Some(3));
    }

    /// 探针脚本：先落 started 标记，再在**后台子进程**里延迟落 done 标记。
    ///
    /// done 在后台孙进程里写，是关键判据：只 kill 直接子 shell 时，孙进程会被
    /// init 收养并照样在 0.5s 后 touch done——这正是「任务超时了，apt 还在跑」。
    const GROUP_PROBE_SCRIPT: &str =
        "touch \"$PANEL_PROBE_START\"; (sleep 0.5; touch \"$PANEL_PROBE_DONE\") & wait";

    fn group_probe_env(tag: &str) -> (HashMap<String, OsString>, std::path::PathBuf, std::path::PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "panel-cmd-pg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let start = base.join("started");
        let done = base.join("done");
        let mut env = HashMap::new();
        env.insert("PANEL_PROBE_START".to_string(), OsString::from(&start));
        env.insert("PANEL_PROBE_DONE".to_string(), OsString::from(&done));
        (env, start, done)
    }

    async fn wait_for_file(p: &std::path::Path) {
        for _ in 0..300 {
            if p.exists() { return }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("探针进程未在 3s 内启动：{}", p.display());
    }

    /// ⭐ 超时必须 kill **整个进程组**，而不只是直接子 shell。
    ///
    /// 旧实现走 `child.kill()`：子 shell 死了，后台孙进程仍在同一进程组里跑完
    /// 并落 done。对任务中心意味着「任务已 failed、槽位已归还，apt-get 还在后台
    /// 抢 dpkg 锁」。负向对照：把 `kill_process_group` 改回 `child.kill().await`，
    /// done 会在 0.5s 后出现，本条转红。
    #[tokio::test]
    async fn timeout_kills_the_whole_process_group() {
        if !Bin::Sh.available() {
            eprintln!("[skip] 无 sh，跳过进程组回收行为测试");
            return;
        }
        const ARGS: &[&str] = &["-c", GROUP_PROBE_SCRIPT];
        let (env, start, done) = group_probe_env("timeout");
        let out = run(Bin::Sh, ARGS, CmdOpt {
            timeout: Duration::from_millis(200),
            env,
            ..Default::default()
        }).await.expect("超时路径不返回 Err");
        assert!(out.timed_out);
        assert!(start.exists(), "前置：探针必须真的跑起来过");
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert!(!done.exists(),
            "超时只杀了直接子进程：后台孙进程仍活着并写下了 done（任务超时后 apt 仍在跑）");
        let _ = std::fs::remove_dir_all(start.parent().unwrap_or(std::path::Path::new("/tmp")));
    }

    /// ⭐ 外层 future 被 drop（任务中心的取消 / 超时）同样要杀进程组。
    ///
    /// `tokio::time::timeout` 与 `JoinHandle::abort` 都只是 **drop** future，
    /// 它们不会替调用方执行 `child.kill()`。这里用 abort 复现「取消」路径：
    /// 若没有 kill-on-drop 守卫，`run()` 里的 child 被静默丢弃，孙进程继续跑。
    #[tokio::test]
    async fn aborting_run_future_kills_child_process_group() {
        if !Bin::Sh.available() {
            eprintln!("[skip] 无 sh，跳过 kill-on-drop 行为测试");
            return;
        }
        const ARGS: &[&str] = &["-c", GROUP_PROBE_SCRIPT];
        let (env, start, done) = group_probe_env("abort");
        let handle = tokio::spawn(run(Bin::Sh, ARGS, CmdOpt {
            timeout: Duration::from_secs(30),
            env,
            ..Default::default()
        }));
        wait_for_file(&start).await;
        handle.abort();
        let _ = handle.await;
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert!(!done.exists(),
            "run future 被 drop 后孙进程仍活着：任务取消/超时会留下不可见的后台进程");
        let _ = std::fs::remove_dir_all(start.parent().unwrap_or(std::path::Path::new("/tmp")));
    }

    #[test]
    fn run_sync_kills_grandchild_holding_stdout() {
        // 孙进程继承 stdout 且长期存活：旧实现的 read_to_string 永远等不到 EOF。
        let start = std::time::Instant::now();
        let r = run_sync_with_timeout(
            Bin::Bash, &["-c", "sleep 30 & wait"], std::time::Duration::from_millis(300));
        assert!(r.is_err(), "孙进程持有管道也必须在上限内被打断");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn apt_family_binaries_are_distinct() {
        // 「包管理」三兄弟能力不同、不可互相替换——这是踩过的坑：
        // `upgradable()` 曾用 Bin::Apt(apt-get) 跑 `apt-get list --upgradable`，
        // 而 apt-get 不支持 list 子命令（报错、stdout 空）→ 解析为空 → 面板
        // 永远探测不到任何可升级包。故钉死映射：只读列举走 AptList(apt)，
        // 写入走 Apt(apt-get)，元数据查询走 AptCache(apt-cache)。
        assert_eq!(Bin::AptList.as_str(), "apt");
        assert_eq!(Bin::Apt.as_str(), "apt-get");
        assert_eq!(Bin::AptCache.as_str(), "apt-cache");
        assert_ne!(Bin::AptList.as_str(), Bin::Apt.as_str());
    }

    // ── PTY：真机集成测试（无 bash / 无 PTY 的环境自动跳过，不假绿）──

    /// 在 PTY 上跑一行命令并收集输出，直到出现 `needle` 或超时。
    async fn pty_collect(needle: &str, cmds: &[&str]) -> Option<String> {
        use tokio::io::AsyncReadExt;
        if !Bin::Bash.available() { return None; }
        let session = spawn_pty(Bin::Bash, 80, 24, None).ok()?;
        let (PtyReader(mut rx), mut tx) = session.split();
        for c in cmds { tx.write(c.as_bytes()).await.ok()?; }

        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(300), rx.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => {
                    out.extend_from_slice(&buf[..n]);
                    if String::from_utf8_lossy(&out).contains(needle) { break; }
                }
                Err(_) => {}
            }
        }
        tx.shutdown().await;
        Some(String::from_utf8_lossy(&out).to_string())
    }

    #[tokio::test]
    async fn pty_runs_interactive_shell() {
        // 关键断言：shell **求值**了算术（输出 42），而不是原样回显命令。
        // 这能同时证明：slave 接对了 0/1/2、fd 没串、shell 真的在跑。
        let Some(out) = pty_collect("PANEL_PTY_42", &["echo PANEL_PTY_$((6*7))\n"]).await
            else { return };
        assert!(out.contains("PANEL_PTY_42"),
            "shell 未求值命令（可能 stdin/stdout 未接到 pty）: {}", out.escape_debug());
    }

    #[tokio::test]
    async fn pty_shutdown_releases_reader() {
        // 退出清理：shutdown 之后读半边必须收到 EOF/错误。若这里挂住，
        // 生产上的表现就是"关掉终端页后服务端线程/子进程泄漏"。
        use tokio::io::AsyncReadExt;
        if !Bin::Bash.available() { return; }
        let Ok(session) = spawn_pty(Bin::Bash, 80, 24, None) else { return };
        let (PtyReader(mut rx), mut tx) = session.split();
        tx.shutdown().await;

        let mut buf = [0u8; 256];
        let mut closed = false;
        for _ in 0..25 {
            match tokio::time::timeout(Duration::from_millis(200), rx.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => { closed = true; break }
                _ => {}
            }
        }
        assert!(closed, "shutdown 后读半边未关闭 → 会话泄漏");
    }

    #[test]
    fn winsize_rejects_bad_fd() {
        // 非法 fd 必须报错，不能静默成功（否则"resize 生效了"是假象）
        assert!(set_winsize(-1, 80, 24).is_err());
    }

    #[tokio::test]
    async fn no_shell_interpretation() {
        // 若存在 shell 注入，此参数会执行 `id`；用 argv 传参则只会被当作字面量
        let r = run(Bin::Stat, &["--printf=%n", "; id; echo pwned"], CmdOpt::default()).await;
        // stat 不存在时返回 Unsupported；存在时返回错误退出码；两者都不应产生命令执行
        match r {
            Ok(o) => assert_ne!(o.code, Some(0)),
            Err(PanelError::Unsupported(_)) => {}
            Err(e) => panic!("unexpected: {e:?}"),
        }
    }

    #[test]
    fn opt_defaults_are_bounded() {
        let d = CmdOpt::default();
        assert_eq!(d.max_output, 1024 * 1024);
        assert_eq!(d.timeout, Duration::from_secs(10));
    }

    // ── 能力位判据：必须「普通文件 + 有执行位」，不能只查存在性 ──────────────
    //
    // 回归背景：曾把一个 0 字节普通文件覆盖到 /usr/bin/journalctl 上，
    // 裸 is_file() 判成可用 ⇒ 能力位 supported=true ⇒ 端点 500(EACCES)。
    // 「能力位说能用、一用就炸」比直接置 false 更坑：UI 不置灰，用户以为能用。
    // 所以此判据必须有测试钉住，否则下一次有人为了"省事"把 is_file 换回来，
    // 单测也不会红。

    /// 临时目录里造文件，权限显式设置；用进程 pid 保证并发安全。
    #[cfg(unix)]
    fn scratch(tag: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("panel-cmd-exec-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("建临时目录");
        let f = dir.join("probe");
        std::fs::write(&f, b"#!/bin/sh\n").expect("写探针");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).expect("设权限");
        f
    }

    #[test]
    #[cfg(unix)]
    fn executable_bit_is_required_not_merely_existence() {
        // 0755：普通文件 + 有执行位 ⇒ 可用
        let ok = scratch("x755", 0o755);
        assert!(is_executable_file(&ok), "0755 应判为可执行");
        // 0644：存在但不可执行 ⇒ 必须判 false（这就是被修掉的那类误判）
        let no = scratch("x644", 0o644);
        assert!(no.is_file(), "前置条件：文件确实存在");
        assert!(!is_executable_file(&no), "0644 存在但不可执行，必须判 false");
        // 0000：连读都不行，也必须安全返回 false 而不是 panic
        let none = scratch("x000", 0o000);
        assert!(!is_executable_file(&none), "0000 必须判 false");
        for p in [&ok, &no, &none] {
            let _ = std::fs::remove_dir_all(p.parent().unwrap());
        }
    }

    #[test]
    #[cfg(unix)]
    fn directory_and_missing_path_are_not_executable() {
        // 目录本身带执行位（进入权限），但**不是**可执行文件 ⇒ 必须 false。
        // 这条防的是「把目录 bind 到二进制路径」那种遮蔽手法被误判成可用。
        let dir = std::env::temp_dir().join(format!("panel-cmd-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("建目录");
        assert!(!is_executable_file(&dir), "目录不是可执行文件");
        let _ = std::fs::remove_dir_all(&dir);

        let ghost = std::env::temp_dir().join("panel-cmd-definitely-absent-xyzzy");
        let _ = std::fs::remove_file(&ghost);
        assert!(!is_executable_file(&ghost), "不存在的路径必须 false");
    }

    /// 活性自检：本机真实二进制应当判为可执行；否则上面的断言可能因
    /// 「函数恒返回 false」而假绿。
    #[test]
    #[cfg(unix)]
    fn real_binary_on_this_host_is_executable() {
        // 用 /bin/sh 作为夹具：任何 Linux 都有，且一定可执行。
        let sh = Path::new("/bin/sh");
        if !sh.exists() {
            eprintln!("[skip] 本机无 /bin/sh，跳过活性自检");
            return;
        }
        assert!(is_executable_file(sh), "活性自检失败：连 /bin/sh 都判成不可执行");
    }

    /// 符号链接：判据跟随链接看**目标**（`metadata` 而非 `symlink_metadata`）。
    /// Debian 的 `/usr/bin/*` 大量是 alternatives 软链，若按链接本身的
    /// 权限判（链接恒为 0777 且不是 file），会把它们全判成不可用。
    #[test]
    #[cfg(unix)]
    fn symlink_follows_target_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("panel-cmd-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("建临时目录");

        // 链接 → 可执行目标：应判 true
        let good = dir.join("good");
        std::fs::write(&good, b"#!/bin/sh\n").expect("写 good");
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o755)).expect("设 755");
        let lgood = dir.join("lgood");
        std::os::unix::fs::symlink(&good, &lgood).expect("建软链");

        // 链接 → 不可执行目标：应判 false（不能因为"链接存在"就放行）
        let bad = dir.join("bad");
        std::fs::write(&bad, b"x").expect("写 bad");
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o644)).expect("设 644");
        let lbad = dir.join("lbad");
        std::os::unix::fs::symlink(&bad, &lbad).expect("建软链");

        // 断链：目标不存在 ⇒ false
        let ldangle = dir.join("ldangle");
        std::os::unix::fs::symlink(dir.join("nope"), &ldangle).expect("建断链");

        assert!(is_executable_file(&lgood), "指向 0755 的软链应判可执行");
        assert!(!is_executable_file(&lbad), "指向 0644 的软链必须判否");
        assert!(!is_executable_file(&ldangle), "断链必须判否且不 panic");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 委托 systemd-run 时，--quiet/--wait/--collect/--pipe 必在前，
    /// 目标命令原样跟后；env 只透传非 PATH/LD_* 项（如 DEBIAN_FRONTEND）。
    /// 通用出口（useradd 等）与包管理出口共用同一构造器。
    #[test]
    fn systemd_run_args_keep_apt_command_and_env() {
        let mut env = HashMap::new();
        env.insert("DEBIAN_FRONTEND".to_string(), OsString::from("noninteractive"));
        env.insert("PATH".to_string(), OsString::from("/evil"));
        env.insert("LD_PRELOAD".to_string(), OsString::from("/evil.so"));
        let args = systemd_run_args(Bin::AptMark, &["hold", "nginx"], &env).unwrap();
        let bin = Bin::AptMark.resolved().unwrap().display().to_string();
        assert_eq!(args, vec![
            "--quiet", "--wait", "--collect", "--pipe",
            "--setenv=DEBIAN_FRONTEND=noninteractive",
            bin.as_str(), "hold", "nginx",
        ]);
    }

    /// 通用特权写出口同一构造器：useradd 参数逐字保留，无 env 时不插 --setenv。
    #[test]
    fn systemd_run_args_wraps_useradd_verbatim() {
        let args = systemd_run_args(
            Bin::UserAdd,
            &["--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "site-demo"],
            &HashMap::new(),
        ).unwrap();
        let bin = Bin::UserAdd.resolved().unwrap().display().to_string();
        assert_eq!(args, vec![
            "--quiet", "--wait", "--collect", "--pipe", bin.as_str(),
            "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "site-demo",
        ]);
    }
}
