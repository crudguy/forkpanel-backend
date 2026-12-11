//! `panel` 命令行顶层定义：`Cli`（全局参数）与 `Cmd`（全部子命令）。
//!
//! 为什么独立成文件：`main.rs` 原 2233 行，其中 clap 定义约 480 行，
//! 与 `main()`/`run()` 启动分派交织在一起，想看"面板到底有哪几个命令"
//! 必须翻过 serve/交互菜单/子命令分派几百行。拆开后：
//!   - cli.rs：只管"接受什么参数"（clap 声明），与逻辑无关；
//!   - main.rs：只管 `main`、`run` 分派、启动装配、交互菜单。
//!
//! `cmd/*` 子模块继续用 `use crate::Cli`（main.rs 做 `pub use cli::Cli`）。

use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// 面板 CLI：`panel {init|doctor|migrate|serve|backup|passwd|systemd-unit|vacuum|...}`
#[derive(Parser)]
#[command(name = "panel", version, about = "轻量 Linux 服务器管理面板")]
pub struct Cli {
    /// 配置文件路径；省略时使用平台默认（由 PathLayout 决定）
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// 覆盖档位：nano | small | standard | auto
    #[arg(long, global = true)]
    pub tier: Option<String>,

    // ⚠ `--json` **不能**声明为 global：global 意味着每个子命令都收下它，
    // 而真正输出 JSON 的只有 `capabilities`——`panel doctor --json` 会静默打印
    // 人类可读文本（用户以为拿到了机器可读结果）。宁可让 clap 直接报错，
    // 也不要"收下参数却不生效"（配置项假控制那类 bug 的命令行版本）。
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(Clone, Subcommand)]
pub enum Cmd {
    /// 首次初始化：目录、主密钥、owner、配置模板
    Init {
        #[arg(long)] force: bool,
        /// 非交互创建 owner 的用户名（缺省交互提示，默认 admin）
        #[arg(long)] owner: Option<String>,
        /// 非交互创建 owner 的口令（缺省交互关回显读取）
        #[arg(long)] owner_pass: Option<String>,
    },
    /// 启动自检（部署前必跑）
    Doctor,
    /// 执行数据库迁移（幂等）
    Migrate,
    /// 启动服务
    Serve,
    /// 在线备份数据库（**默认加密**，产物 `<名称>.db.enc`，0600）
    Backup {
        #[arg(long)] out: Option<PathBuf>,
        /// 出**明文** `.db` 产物。仅用于「本机临时看一眼」，别交给外部介质
        #[arg(long)] no_encrypt: bool,
    },
    /// 重建数据库（回收空间）
    Vacuum,
    /// 修改用户口令（仅改已存在用户；建号只能走 init / 首启引导令牌）
    Passwd {
        user: String,
        /// 非交互指定新口令（缺省交互关回显读取）
        #[arg(long)] pass: Option<String>,
    },
    /// 紧急停用某用户的双步验证（MFA）。
    ///
    /// 适用场景：用户手机丢失且**未留存**恢复码——恢复码库里只存哈希（解不回来），
    /// 登录时也无法再出示第二因子，账户被永久锁死。本命令是唯一的 CLI 逃生通道。
    ///
    /// 三道闸门（防误操作 / 防竞态 / 留痕）：
    /// ① 只作用于**已存在**用户（与 `passwd` 同纪律，不给不存在的用户造 MFA 状态）；
    /// ② 必须 `--yes` 确认（MFA 停用不可逆，不给只打印「将发生什么」）；
    /// ③ 服务在跑时拒绝（防与 Web 端 `mfa_disable` 竞态；容器内可 `--force`）。
    /// 关闭后写一条 `mfa_cli.disable` 审计（与 Web 端 `auth.mfa.disable` 区分来源）。
    Mfa {
        #[command(subcommand)]
        action: MfaAction,
    },
    /// 输出 systemd 单元文件
    SystemdUnit { #[arg(long)] install: bool },
    /// 校验备份产物**真的能恢复**（解密 + 解压 +  integrity_check）
    VerifyBackup {
        /// 产物路径（.db / .tar.gz 及其 .enc 变体）
        path: PathBuf,
    },
    /// 离线恢复面板数据库（**必须先停服务**：在线覆盖会损坏 SQLite WAL）
    RestoreDb {
        /// 产物路径（`.db` 或 `.db.enc`；站点 `.tar.gz` 会拒绝）
        ///
        /// 与 `--remote` 二选一：本地盘还在就直接用它；盘没了用 `--remote`。
        path: Option<PathBuf>,
        /// 从远端副本取产物：指定备份计划 id（**本地盘没了**时用）。
        /// 计划必须配置为 `kind=panel` 且配了远端副本。
        #[arg(long, value_name = "PLAN_ID")]
        remote: Option<i64>,
        /// `--remote` 时指定产物名；缺省取该计划**最新**的面板库产物
        #[arg(long, value_name = "NAME")]
        artifact: Option<String>,
        /// 跳过"服务仍在监听"的检查（容器里进程名不同 / 已确认停机时用）
        #[arg(long)] force: bool,
    },
    /// 主密钥运维：查看指纹 / 导出离线副本 / 校验副本 / 轮换密钥
    ///
    /// 这一组动的是**唯一能解开全库密文**的钥匙（MFA 密钥 / SSL 私钥 / 数据库口令 /
    /// 远端备份凭据 / LLM API Key）。`rotate` 会改库，故与 `restore-db` 一样
    /// 要求服务先停——运行中的进程内存里还是旧密钥。
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// 外部告警通道：查看是否已接、发一条测试告警
    ///
    /// 配置来源是 `/etc/forkpanel/alert-webhook`（单行 URL），与崩溃告警
    /// （systemd `OnFailure=` → `notify-failure.sh`）**共用同一个文件**。
    Alert {
        #[command(subcommand)]
        action: AlertAction,
    },
    /// 运维排障：日志查看 / 审计查询 / 进程 Top / 系统指标快照
    ///
    /// 这一组都是「**只看不动**」的只读入口：排障第一动作在 CLI 上比进 Web
    /// 快。`audit` 当前未实装（panel-db 未暴露审计查询），走 501 占位。
    Ops {
        #[command(subcommand)]
        action: OpsAction,
    },
    /// 资源管理：站点 / 服务 / 证书 / 计划任务 / 防火墙 / 备份清单
    ///
    /// 这一组都是「**改某类资源的状态**」。`service restart` / `service list`
    /// / `task list` / `backup list` 已实装；`site` / `cert` / `firewall` /
    /// `task run` 等 panel-os 侧对应 Provider 契约稳定后实装（当前 501 占位）。
    Resource {
        #[command(subcommand)]
        action: ResourceAction,
    },
    /// 安装/卸载外部探活（覆盖 Restart=on-failure 管不了的"活着但不服务"）
    Healthcheck {
        /// 安装探活脚本与 systemd service/timer
        #[arg(long)] install: bool,
        /// 卸载（删除脚本与两个单元文件）
        #[arg(long)] uninstall: bool,
    },
    /// 打印能力矩阵（供脚本判断环境）
    /// 输出本机能力位清单（唯一实现 `--json` 的子命令）
    Capabilities {
        /// 以 JSON 输出（供脚本消费）
        #[arg(long)] json: bool,
    },
    /// 卸载 ForkPanel：停服务 → 移除 systemd 单元 → 移除二进制（保留数据与配置）
    ///
    /// 与 `deploy/uninstall.sh` 等价，给「已经装好的面板自己卸载自己」一个 CLI 入口，
    /// 不必再单独取安装脚本。安全边界与 uninstall.sh 一致：**只删程序与单元，
    /// 绝不删数据/配置**（账号、站点、审计、备份都在里面）。彻底清除数据请手动 `rm -rf`。
    Uninstall,
    /// 交互式公网暴露（薄壳包 `deploy/expose-public.sh`）：引导用户填域名 +
    /// 来源网段，校验后透传脚本（面板仍绑回环，由 nginx 反代终结 TLS）。
    ///
    /// 这是「引导式安全暴露」的 CLI 入口：默认零暴露不变，用户想对外才显式跑。
    /// 拒绝 0.0.0.0/0（掩码 0）；域名/CIDR 先过 Rust 同款校验，脚本再 fail-closed 复核。
    /// 卸载模式 `--uninstall` 撤下反代、面板恢复只绑回环。
    Expose {
        /// 公网 IP + 端口直接暴露：把面板改绑 0.0.0.0，不依赖域名 / nginx。
        ///
        /// 与域名反代模式互斥。安装器用它实现「装完即可访问首启注册页」；
        /// 默认明文 HTTP（IP 无法申请可信证书），加 --self-signed 生成 IP 自签证书
        /// 并由面板自己终结 TLS。撤销：panel expose --public --uninstall。
        #[arg(long)] public: bool,
        /// 公网端口（仅 --public 有意义）。省略 = 沿用当前面板端口。
        #[arg(long, value_name = "PORT")] port: Option<u16>,
        /// 非交互确认：把 root 面板绑到 0.0.0.0 是对外暴露动作，脚本 / 安装器必须显式给出。
        #[arg(long)] yes: bool,
        /// 对外域名（如 panel.example.com）。省略则在终端交互询问。
        #[arg(long, short)] domain: Option<String>,
        /// 允许访问的来源 IPv4 CIDR（可重复，如 -a 1.2.3.4/32）。省略则交互询问。
        #[arg(long = "allow", short = 'a')] allow: Vec<String>,
        /// 使用自签名证书（脚本现场生成），不需自带证书。
        ///
        /// ⚠ 与 `--fullchain` / `--key` 是**互斥**的，且这里必须显式声明：
        ///   脚本侧在 `SELF_SIGNED=1` 时会把 FULLCHAIN/KEY 变量重赋为自签路径，
        ///   于是"同时给了受信任证书 + --self-signed"会被**静默降级成自签**
        ///   （全程退出码 0、不打任何说明）。不拦就等于埋一个静默 TLS 降级。
        #[arg(long, conflicts_with_all = ["fullchain", "key"])] self_signed: bool,
        /// 自带证书：证书链文件（PEM）。与 --self-signed 二选一。
        #[arg(long)] fullchain: Option<String>,
        /// 自带证书：私钥文件（PEM）。
        #[arg(long)] key: Option<String>,
        /// 不写防火墙规则（仅反代）。仅在已有独立防火墙策略时使用。
        #[arg(long)] no_firewall: bool,
        /// 撤销暴露：撤下反代，面板恢复只绑回环。
        #[arg(long)] uninstall: bool,
        /// 一次开启全自动：装反代 → HTTP-01 申请 CA 可信证书 → 切换 → 登记自动续期。
        ///
        /// 与网页【公网访问】页的「自动申请证书」走**同一份四步编排**（见
        /// `panel_api::expose_acme::run`）：本机要有 certbot，域名要已解析到本机，
        /// 且公网可访问 80 端口（HTTP-01 验证）。命令行里不必先建站再到证书页申请。
        #[arg(long)] acme: bool,
        /// --acme 时的 ACME 账户邮箱（CA 用它发送到期 / 找回通知）。
        #[arg(long, requires = "acme")] email: Option<String>,
        /// 真·明文 HTTP 反代：不生成证书、不监听 443。
        /// 账号口令与会话 Cookie 会明文传输，仅限可信网络。
        #[arg(long)] no_tls: bool,
    },
    /// 升级面板：下载签名发行包 → 验签 → 解包 → 调用包内 install.sh → 失败回滚
    ///
    /// 验签公钥与 `deploy/get-panel.sh` 内嵌的是同一把（`deploy/release-pubkey.pub`，
    /// 由 `ci/check-docs-consistency.sh` 钉住两处一致）。验不过立即中止，绝不执行
    /// 包内文件。安装前备份旧二进制为 `panel.bak`，install.sh 失败或装完服务不是
    /// active 都会回滚。配置与数据不删。
    Upgrade {
        /// 只检查是否有新版本（不下载）
        #[arg(long)] check: bool,
        /// 下载并验签后停止，不安装
        #[arg(long)] dry_run: bool,
        /// 指定版本（带不带 v 均可）；省略则取 GitHub 最新
        #[arg(long)] version: Option<String>,
        /// 覆盖下载基址（自建镜像；签名仍用内嵌公钥校验）
        #[arg(long)] base_url: Option<String>,
        /// 覆盖验签公钥（仅自建分发 / E2E；官方安装不要用）
        #[arg(long)] pubkey_file: Option<PathBuf>,
    },
    /// 查看 / 修改面板网络配置（端口、监听地址）
    ///
    /// 替代原 `forkpanel` / `fp` 壳的 `status` / `set-port` / `set-bind`：由 Rust 端
    /// 原子、带校验地改 `config.toml` 的 `[server]` 段（保留注释、沿用权限），杜绝
    /// 原 awk 文本编辑写坏后 serve 因 `deny_unknown_fields` 起不来的情况。
    Config {
        /// 查看 / 修改面板网络配置（status / set port / set bind）
        #[command(subcommand)] action: Option<ConfigAction>,
    },
    /// 进入交互式面板配置菜单（TTY 下直接运行 `panel` 即进入，替代原 `forkpanel` / `fp`）
    Menu,
}

/// `panel config` 的子命令。
#[derive(Clone, Subcommand)]
pub enum ConfigAction {
    /// 打印当前配置与服务状态（不需要 root）
    Status,
    /// 修改 `[server]` 段字段（set port / set bind）
    Set {
        #[command(subcommand)] target: ConfigSet,
    },
}

/// `panel config set` 的子命令：网络配置改 `[server]` 段，凭据只写独立状态文件。
#[derive(Clone, Subcommand)]
pub enum ConfigSet {
    /// 修改监听端口（1-65535；改端口有把自己锁在面板外的风险，需 --yes 确认）
    Port {
        /// 监听端口
        port: u16,
        /// 显式确认：改端口会写 config.toml 并重启面板，误改可能把自己锁在外面
        #[arg(long)] yes: bool,
    },
    /// 修改监听地址；非回环地址默认拒绝，需显式 --yes
    Bind {
        /// 监听地址（IPv4 / IPv6 / 主机名）
        addr: String,
        /// 非回环地址会暴露 root 面板到网络，默认拒绝，需显式确认
        #[arg(long)] yes: bool,
    },
    /// 设置 Prometheus 抓取 token（从 stdin 读，只写 <data_dir>/metrics.token）
    MetricsToken,
}

/// `panel key` 的子命令。四条都作用于 `<data_dir>/master.key`。
#[derive(Clone, Subcommand)]
pub enum KeyAction {
    /// 打印路径、权限位与指纹（**不打印密钥本体**）
    Show,
    /// 导出一份 0600 离线副本；拒绝写进数据目录（同盘等于没备份）
    Export {
        /// 目标路径（异地介质上，如 /mnt/usb/master.key）
        #[arg(long)] out: PathBuf,
    },
    /// 校验一份副本：指纹比对 + 真拿它解一条库里的密文
    Check {
        /// 副本路径
        path: PathBuf,
    },
    /// 轮换主密钥：用新密钥重加密全库密文（**必须先停服务**）
    Rotate {
        /// 跳过「服务仍在监听」的检查（容器里进程名不同 / 已确认停机时用）
        #[arg(long)] force: bool,
        /// 确认执行；不给只打印将要发生什么（换钥不可逆）
        #[arg(long)] yes: bool,
    },
}

/// `panel alert` 的子命令。两条都只读或只发一条测试包，不动任何状态。
#[derive(Clone, Subcommand)]
pub enum AlertAction {
    /// 打印告警通道是否已接、节流口径、配置文件名（**不回显 URL**，它常带 token）
    Status,
    /// 真发一条测试告警：走与业务告警完全相同的发送路径
    Test,
}

/// `panel mfa` 的子命令。
#[derive(Clone, Subcommand)]
pub enum MfaAction {
    /// 停用某用户的双步验证（手机丢失 + 恢复码未留存的逃生通道）。
    ///
    /// 三道闸门：① 用户必须已存在；② 必须 `--yes`（不可逆）；③ 服务在跑时拒绝。
    Disable {
        /// 要停用 MFA 的用户名（必须已存在）
        user: String,
        /// 确认执行；不给只打印将发生什么（MFA 停用不可逆）
        #[arg(long)] yes: bool,
        /// 跳过「服务仍在监听」的检查（容器里进程名不同 / 已确认停机时用）
        #[arg(long)] force: bool,
    },
}

/// `panel ops` 的子命令：运维排障（只看不动）。
#[derive(Clone, Subcommand)]
pub enum OpsAction {
    /// 按源读日志（panel / system / service:<unit> / site:<name>/{access|error}）
    Log {
        /// 日志源 id（与 `/api/v1/logs/{id}` 同口径）
        source: String,
        /// 最近 N 行（缺省 200，上限 2000）
        #[arg(short, long, default_value_t = 200)] n: u32,
        /// 文本 grep（不区分大小写）
        #[arg(long)] grep: Option<String>,
        /// 级别过滤（error / warn / info / debug；缺省不过滤）
        #[arg(long)] level: Option<String>,
    },
    /// 按时间窗 / 用户查审计明细（⚠ 当前未实装，走 501 占位）
    Audit {
        /// 时间窗（如 `1h` / `30m` / `7d`；缺省最近 1h）
        #[arg(long, default_value = "1h")] since: String,
        /// 按用户过滤（缺省全部）
        #[arg(long)] user: Option<String>,
        /// 最多列 N 条（缺省 50）
        #[arg(long, default_value_t = 50)] limit: u32,
    },
    /// 进程 Top-N（按 CPU / 内存 / PID 排序）
    Proc {
        #[command(subcommand)] action: ProcAction,
    },
    /// 一次系统指标快照（CPU / 内存 / 磁盘 / 网络 / 进程数 / TCP）
    Monitor {
        /// 占位参数：后续可扩展成「最近 N 分钟指标摘要 + 峰值」，当前未消费
        #[arg(long)] since: Option<String>,
    },
}

/// `panel ops proc` 的子命令。
#[derive(Clone, Subcommand)]
pub enum ProcAction {
    /// 按 CPU / 内存 / PID 取 Top-N 进程
    Top {
        /// Top-N（缺省 15）
        #[arg(short, long, default_value_t = 15)] n: u32,
        /// 按内存排序（缺省按 CPU）
        #[arg(long)] mem: bool,
        /// 按 PID 排序
        #[arg(long)] pid: bool,
    },
}

/// `panel resource` 的子命令：资源管理（改某类资源的状态）。
#[derive(Clone, Subcommand)]
pub enum ResourceAction {
    /// 站点管理（list / up / down / reload）
    Site {
        #[command(subcommand)] action: SiteAction,
    },
    /// 服务管理（list / restart）
    Service {
        #[command(subcommand)] action: ServiceAction,
    },
    /// ACME 证书管理（list / renew）
    Cert {
        #[command(subcommand)] action: CertAction,
    },
    /// 计划任务管理（list / run）
    Task {
        #[command(subcommand)] action: TaskAction,
    },
    /// 防火墙管理（list / add）
    Firewall {
        #[command(subcommand)] action: FirewallAction,
    },
    /// 备份产物清单（**只列**，还原走 `panel restore-db`）
    Backup {
        #[command(subcommand)] action: BackupAction,
    },
}

#[derive(Clone, Subcommand)]
pub enum SiteAction {
    /// 列站点（id / 域名 / 状态）
    List,
    /// 启动 / 停止 / 重载站点（按域名；⚠ 当前未实装）
    Up { name: String },
    Down { name: String },
    Reload { name: String },
}

#[derive(Clone, Subcommand)]
pub enum ServiceAction {
    /// 列服务（可过滤）
    List {
        /// 子串匹配（单元名）
        #[arg(long)] filter: Option<String>,
        /// 状态过滤（active / inactive / failed / activating / deactivating）
        #[arg(long)] state: Option<String>,
    },
    /// 重启服务（走 Provider，记审计日志；与裸 `systemctl restart` 不同）
    Restart { unit: String },
}

#[derive(Clone, Subcommand)]
pub enum CertAction {
    /// ACME 证书清单（域名 / 颁发者 / 到期 / 状态；⚠ 当前未实装）
    List,
    /// 手动触发续期（⚠ 当前未实装）
    Renew { id: String },
}

#[derive(Clone, Subcommand)]
pub enum TaskAction {
    /// 计划任务清单（id / 表达式 / 命令 / 启停）
    List,
    /// 手动触发一次（⚠ 当前未实装：SchedulerProvider 没有 trigger 能力）
    Run { id: String },
}

#[derive(Clone, Subcommand)]
pub enum FirewallAction {
    /// 入站规则清单（⚠ 当前未实装）
    List,
    /// 临时封禁 / 放行（⚠ 当前未实装）
    Add {
        /// 目标 IP / CIDR
        ip: String,
        /// 存活时长（分钟；缺省永久，需手动 remove）
        #[arg(long)] ttl: Option<u32>,
        /// 放行（缺省封禁）
        #[arg(long)] allow: bool,
    },
}

#[derive(Clone, Subcommand)]
pub enum BackupAction {
    /// 备份产物清单（按 mtime 倒序；**只列**，还原走 `panel restore-db`）
    List {
        /// 最多列 N 条（缺省 20）
        #[arg(long, default_value_t = 20)] last: u32,
    },
}
