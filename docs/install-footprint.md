# 安装文件与目录说明（Install Footprint）

> 本文回答一个问题：**装 ForkPanel 会在我的机器上动哪些文件、哪些目录？**
> 以及它**是否把全部组件塞进一个集中式的根目录（如 `/www`）**。
>
> 结论先行：**不是**。`ForkPanel` 不采用集中式面板常见的 `/www` 单根布局，而是遵循
> Linux 标准目录（FHS）分散布局——一个二进制 + 几个标准位置，且**不自带任何
> 服务端软件**（nginx / 数据库都是系统已有的，面板只写配置、不装软件）。
>
> 文中路径与 `deploy/install.sh`、`deploy/config.toml` 严格对应；凡带 `forkpanel`
> 后缀的是**安装脚本实际值**，带 `panel` 后缀的是**代码内默认值**（仅在你不带
> `--config` 手动跑 `panel` 时生效，不是真实安装路径）。
>
> **本文的每条声明都有脚本守着**（此前只是"写了但没人验过"）：`make e2e-install`
> 在 user namespace 里把 `/usr/local`、`/etc`、`/var/lib`、`/var/log`、`/var/www`
> 全盖成一次性 tmpfs（**本机一个字节不动**），然后真跑一遍 `deploy/install.sh`，
> 逐条核对下表的路径、权限、单元加固项，最后真起进程初始化并登录 204。
> 改了安装脚本却忘了同步本文，这条 E2E 会红。

---

## 一、安装时创建的文件（运行 `deploy/install.sh`）

安装脚本需要 **root**（要装系统服务、写 `/usr`、`/etc`、`/var`）。它**非交互**：开头一次性打印
「本次会改动哪些系统位置」的影响摘要（交互用户可 Ctrl-C 取消），不做逐步 y/N 确认——
一键安装器要能在 `curl | sh` / CI / 批量脚本里跑完。它会创建：

| 路径 | 类型 | 权限 | 内容 |
|---|---|---|---|
| `/usr/local/bin/panel` | 文件 | 0755 | **单文件静态二进制**，前端产物已内嵌其中，无代码目录；交互式配置菜单（`panel` 直接运行）与 `panel config` 子命令也内置其中 |
| `/usr/local/bin/forkpanel` | 文件 | 0755 | 兼容入口薄壳：仅 `exec` 同目录的 `panel`，不自带配置逻辑，与 `panel` 完全等价 |
| `/usr/local/bin/fp` | 软链 | — | 指向 `forkpanel`，与 `panel` 完全等价 |
| `/usr/bin/panel` 等 3 个 | 软链 | — | 指向上面三个入口：`sudo` 的 `secure_path` 可能不含 `/usr/local/bin`，没有它们时安装输出里的 `sudo panel` 会报 command not found；只建软链，不覆盖同名真文件 |
| `/etc/forkpanel/` | 目录 | 0750 | 配置目录 |
| `/etc/forkpanel/config.toml` | 文件 | 0640 | 唯一配置文件（已存在则**保留**，升级不覆盖） |
| `/var/lib/forkpanel/` | 目录 | **0700** | 面板私有数据根（数据库 / 密钥 / 备份） |
| `/var/log/forkpanel/` | 目录 | 0750 | 日志目录 |
| `/var/www/` | 目录 | 0755 | 站点根目录（通常 nginx 已建，脚本确保存在） |
| `/etc/systemd/system/panel.service` | 文件 | — | 主服务单元（由 `panel systemd-unit --install` 生成） |
| `/etc/systemd/system/panel-healthcheck.service` | 文件 | — | 外部探活服务单元 |
| `/etc/systemd/system/panel-healthcheck.timer` | 文件 | — | 探活定时器（每分钟一次，连续两次失败才重启） |
| `/var/lib/forkpanel/scripts/healthcheck.sh` | 文件 | — | 探活脚本（写进数据目录内的受限脚本目录） |
| `/usr/local/share/forkpanel/expose-public.sh` | 文件 | 0755 | 公网暴露脚本（`panel expose` 调用它做 nginx 反代 + 防火墙白名单，面板仍只绑回环） |
| `/etc/systemd/journald.conf.d/forkpanel.conf` | 文件 | 0644 | journald 保留上限（`SystemMaxUse=200M` / `MaxRetentionSec=14day`），面板日志唯一去向是 journald |
| `/etc/systemd/system/panel-failure-notify.service` | 文件 | 0644 | 崩溃通知单元，由 `panel.service` 的 `OnFailure=` 触发 |
| `/usr/local/share/forkpanel/notify-failure.sh` | 文件 | 0755 | 崩溃通知脚本：默认写 `daemon.err` journal；仅当 `/etc/forkpanel/alert-webhook` 存在且非空才外发 JSON |
| `/etc/forkpanel/alert-webhook` | 文件（**运维手动创建，非安装产物**） | 建议 0600 | 可选：一行 `http(s)` URL。**崩溃告警与业务失败（备份 / 证书 / 任务）共用这一个地址**；不存在则完全静默、不发任何外部请求。Rust 侧读它的代码见 `panel-api/src/alert.rs` |

> 安装完成后会执行 `systemctl daemon-reload && systemctl enable panel`、随即
> `systemctl start panel` **把服务直接拉起来**，以及
> `systemctl enable --now panel-healthcheck.timer`，把两个单元设为开机自启。
> 外部探活属**可选件**：写脚本 / 启用 timer 失败时安装仍以 0 退出（此刻主程序与服务
> 都已就位），但会打印 `⚠ 外部探活未完整启用` 告警并给出排查方向，不把"安装"误判成失败。
>
> 收尾还会按 `/api/v1/auth/status` 判断初始化状态，给出「下一步」引导：首次安装给面板地址
> （默认已通过 `panel expose --public` 开公网）、**从 root-only 文件读出的一次性初始化码**、
> SSH 隧道与无人值守 `panel init` 备选；升级改为登录提示；服务未确认在监听时先给诊断。
> 初始化码 30 分钟有效、创建 owner 后立即失效；安装输出含一次性凭据，请勿存进公开 CI 日志。
> 探测不到公网 IP 时自动退回「仅本机 + SSH 隧道」，不判安装失败。这些输出由
> `make e2e-install` 的断言守着。

⚠️ 自动拉起之后脚本还会**真探一次端口**（最多 15 秒）才报告"已启动"：单元是
> `Type=simple`，systemd 在进程 fork 之后就判定启动成功，端口冲突导致"起来又立刻
> 退出"时 `systemctl start` 的退出码仍可能是 0 —— 只凭退出码宣布成功等于撒谎。
> 启动失败**不会**让 `install.sh` 判失败（此刻二进制/目录/配置/单元都已落盘），
> 它仍以 0 退出并给出 `journalctl -u panel` 诊断，真实状态是"已安装、这次没起来"。

**`config.toml` 是唯一需要你关心的配置文件**（另一个可选项是 `/etc/forkpanel/alert-webhook`，
只影响是否外发告警，不影响面板功能），其 `[paths]` 节可覆盖上面 4 个根
（config / data / log / site_root），但业务代码禁止直接拼路径——一律走
`PathLayout`，CI 门禁会 grep `/etc`、`/var`、`/www` 字面量。

---

## 二、运行时生成的文件（面板启动后逐步产生）

### 2.1 面板私有数据 `/var/lib/forkpanel/`（0700）

```
panel.db            SQLite 主库（WAL 模式，伴生 panel.db-wal / panel.db-shm）
master.key          主密钥：加密 SSL 私钥 / 数据库口令 / 远端备份凭据 / MFA / LLM Key。
                    刻意不进任何备份（和密文放一起等于没加密）。异地副本走
                    `panel key export --out <介质路径>` + `panel key check` 验证；
                    丢了就按 deployment.md §4.1.2 处置，别新建一把顶替。
ssl/
  ca/ca.crt  ca.key 本地根 CA（自签证书的信任根）
  <域名>.crt <域名>.key  站点证书（私钥落库前用 master.key 加密）
backups/            备份产物
conf-backups/       覆盖站点配置前的自动备份
htpasswd/           Basic Auth 口令文件
scripts/            计划任务脚本（受限目录，防任意命令注入）
uploads/            分片上传的临时块
log/                站点独立日志（<域名>.access.log / .error.log），建站时开启
tmp/  cache/         临时 / 缓存
```

### 2.2 站点内容、Web 服务器与站点日志

```
/var/www/<站点名>/                         站点文件（Web 用户可读）
/etc/nginx/conf.d/panel-<slug>.conf         nginx drop-in 配置（不动系统主配置）
/var/lib/forkpanel/log/<slug>.access.log    站点独立日志（面板建站时指定）
```

> ⚠️ 三个位置别混：**站点文件在 `/var/www`**、**nginx 配置在系统 `conf.d`**、
> **站点日志在面板数据目录 `/var/lib/forkpanel/log`**，三者都不在 `/var/log/forkpanel`。
> nginx 也不是面板装的，面板只往系统 `nginx` 的 `conf.d` 里丢一个 drop-in 文件。
> 所以装面板**之前**机器上必须有可用的 nginx（由系统包管理器安装），否则 Web 管理能力不可用。
> 站点日志目录由 `PathLayout::site_log_dir()` 唯一定义，建站写入方与「日志」页读取方共用。

### 2.3 安装**不会**创建的东西

- **任何 Web 服务器**：不自带 nginx，接管系统已装的 nginx 写 drop-in
- **任何数据库服务**：用内嵌 SQLite，不装 MySQL/PostgreSQL
- **PHP / Redis / MySQL 等运行时**：那些由系统包管理器管；面板只"管理"已存在的

---

## 三、与集中式面板（`/www` 单根）对比

集中式面板（如 `/www` 单根）的典型布局：

```
/www/server/panel/        面板自身：Python 代码 + 模板 + 数据
/www/server/nginx/        面板安装的 nginx
/www/server/mysql|php|redis/...   面板安装的各服务端软件
/www/wwwroot/<域名>/      所有网站文件
/www/backup/  /www/logs/  备份 / 日志
```

| 维度 | ForkPanel（FHS 分散式） | 集中式面板（`/www` 单根） |
|---|---|---|
| 面板自身 | **一个二进制，没有代码目录** | `/www/server/panel`，大量 Python 文件 + 模板 |
| Web 服务器 | 不自带，接管系统 nginx 写 drop-in | 自带 `/www/server/nginx` |
| 站点文件 | `/var/www/<站点>` | `/www/wwwroot/<域名>` |
| 数据 / 密钥 | `/var/lib/forkpanel`（**0700**） | `/www/server/panel/data` |
| 备份 / 日志 | `/var/lib/forkpanel/backups`、`/var/log/forkpanel` | `/www/backup`、`/www/logs` |
| 软件升级 | 换一个二进制即可 | 面板统一更新所有自带软件 |
| 与系统包管理器的关系 | 不冲突（nginx 归 apt） | 面板自带版本可能覆盖 apt 升级的 |

### 文件管理

- **集中式面板**：一棵树看得见摸得着，`tar czf www.tgz /www` 一次全搬；但用户数据、
  面板自身、各种服务软件混居同树，备份难只挑站点不挑软件。
- **ForkPanel**：每类数据各在标准位置。日志走 journald（`journalctl -u panel`，
  安装器已配保留上限）、备份工具认 `/var/lib`、打成 deb 也顺理成章；代价是路径分散，
  新人需查本文。
  ⚠ `/var/log/forkpanel` 目前**不落文件日志**（该目录保留给任务输出等）；站点独立日志
  落在 `/var/lib/forkpanel/log`。历史文档
  「`logrotate` 认 `/var/log`」与代码注释「stderr 已重定向进日志文件」都是不实描述，
  已废止；若确需文件日志 + logrotate，见 `docs/deployment.md` §5.2.2 的取舍说明。

### 安全性（差距最大的一项）

集中式面板单根大树 + root 运行，历史上多起严重漏洞出在路径穿越 / 命令执行；站点文件与
面板数据同树，隔离只能靠目录权限。

ForkPanel 做了四层：

1. **systemd 层就锁死**：生成的单元带 `ProtectSystem=strict` +
   `ReadWritePaths=/var/lib/forkpanel /var/log/forkpanel /var/www /etc/forkpanel`
   （另有四个 **`-` 前缀的可选档**：`-/etc/nginx/conf.d`、`-/etc/caddy/sites`、
   `-/etc/systemd/system`、`-/etc/ssh/sshd_config.d`）——
   **进程想写这些目录之外的任何位置，内核直接拒绝**（面板有漏洞也写不出去）。
   > 可选档是面板功能**必须直写**的落点：前两个给站点部署（`LinuxWebServer::deploy`
   > 原子替换 `panel-<host>.conf`），第三个给应用单元（`install_unit` 写
   > `panel-app-*.service`），第四个给 SSH 改端口与基线加固（写 `sshd_config.d/*.conf`）。
   > 漏掉任何一个，官方单元下对应功能必然 EROFS——生产日志里
   > `PATCH /api/v1/apps/1` / `PUT /api/v1/security/ssh-port` 连续 500 就是这么来的。
   > 带 `-` 前缀是因为没装 nginx/caddy/sshd 或非 systemd 的机器上这些目录可能不存在，
   > 而 systemd 对无前缀的缺失路径直接让单元 226/NAMESPACE 起不来。
   > ⚠️ 这个 `ReadWritePaths` 由 `config.toml` 的 `[paths]` 决定。历史上曾有个 bug：
   > 生成单元时用的是**代码默认路径**而非**配置实际路径**，一旦你覆盖 `[paths]`，
   > 单元会放行错误的目录，导致 `ProtectSystem=strict` 下面板写不进真实数据目录。
   > 已修复并加了回归测试（`read_write_paths_track_configured_layout`）。
2. **数据目录 0700**，主密钥单独存放且不进任何备份。
3. **敏感文件黑名单**（`panel-os::sensitive`）：账号库、sudo/PAM、`ld.so.preload`、
   cron、systemd、防火墙持久化（nftables/iptables/ufw）、fail2ban、内核参数与
   模块加载（sysctl/modprobe）、root 登录壳脚本，全部拒绝通过文件接口读写。
4. **路径不可硬编码**：业务层出现 `/etc`、`/var`、`/www` 字面量 CI 直接红。

### 可维护性

- **集中式面板**统一更新体验好（一键升所有软件），但面板成巨大单点：任一环升级失败
  可能连带整棵树；且与发行版包管理器天然冲突。
- **ForkPanel**"能不装就不装"：升级 = 换一个文件；nginx/php/mysql 版本归系统包
  管理器。卸载脚本也只删单元和二进制，**刻意保留 `/var/lib/forkpanel`**
  （账号和数据不自动删，见下）。

---

## 四、卸载：保留数据

`sudo panel uninstall`（需 root；源码树里 `deploy/uninstall.sh` 是同一实现的薄包装）
只做：

- `systemctl disable --now panel-healthcheck.timer`、`stop/disable panel`
- `rm -f /etc/systemd/system/panel.service` + `panel-healthcheck.{service,timer}`
- `rm -f /var/lib/forkpanel/scripts/healthcheck.sh`（探活脚本属安装产物）
- `rm -f /usr/local/bin/panel /usr/local/bin/forkpanel /usr/local/bin/fp` 三个等价命令入口（`forkpanel`/`fp` 是指向本体的薄壳，必须一起清掉）
- 移除 `/usr/bin/{panel,forkpanel,fp}` 三条 sudo 软链（**只删软链**，同名真文件属于其它包，不动）
- `rm -f /usr/local/share/forkpanel/expose-public.sh`（及空目录）——`panel expose` 依赖它

**以下目录被保留**（含账号与数据，不自动删）：

```
/var/lib/forkpanel    数据库、主密钥、备份
/etc/forkpanel        配置
/var/log/forkpanel    日志
/var/www              站点根目录
```

确认不再需要后自行删除：

```bash
rm -rf /var/lib/forkpanel /etc/forkpanel /var/log/forkpanel
```

---

## 五、安装后如何自检

首次安装请先按安装输出末尾的「下一步」块完成初始化（浏览器打开面板会自动进入首启向导），
再跑下面的自检。

```bash
# 1) 二进制在位
ls -l /usr/local/bin/panel

# 2) 服务已起、开机自启
systemctl status panel --no-pager
systemctl is-enabled panel

# 3) 数据目录权限正确（应为 0700，属 root）
stat -c '%a %U %n' /var/lib/forkpanel

# 4) 单元 hardening 到位（ReadWritePaths 应与你 config.toml 的 [paths] 一致）
systemctl cat panel | grep -E 'ProtectSystem|ReadWritePaths'

# 5) 站点配置已落到系统 nginx（需先建站）
ls /etc/nginx/conf.d/panel-*.conf
```

> 若你改过 `config.toml` 的 `[paths]`，重跑一次
> `panel --config /etc/forkpanel/config.toml systemd-unit --install &&
>  systemctl daemon-reload` 让单元里的 `ReadWritePaths` 重新对齐。
