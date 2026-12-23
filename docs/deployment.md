# ForkPanel 部署与账号初始化

面向**把面板装到别人服务器上**的场景。核心问题：面板没有注册页，第一个 owner 账号怎么来。

结论：**一次性初始化码 + Web 首启向导**。安装完默认把首启注册页放到公网
（`http://<公网IP>:<端口>`）；建号必须出示 serve 生成的一次性初始化码，
码只写在 root-only 文件里、由安装输出/服务器终端显示，30 分钟有效、创建 owner 后立即失效。
不做开放注册，不做无口令 setup 窗口。

---

## 1. 为什么没有注册页

面板账号 = 服务器管理员，不是社区用户。若开放"任何人可注册/无口令创建 owner"，监听回环的服务等于给同机任意本地进程留后门。

因此建号能力必须等价于**"看过服务器终端输出"**这一信任前提，三条路径都满足它：

| 路径 | 适用场景 | 做法 | 信任前提 |
|---|---|---|---|
| **① 一次性初始化码（推荐）** | 常规部署 / 公网首启 | 安装输出或终端里的码 + 浏览器建号 | 能读安装输出 / 服务器终端 |
| **② CLI init** | 自动化 / 无人值守 / 无浏览器 | `panel init --owner admin` | 有服务器终端 |
| **③ 服务器本地读文件** | 错过安装输出 / 终端 | `sudo cat /var/lib/forkpanel/bootstrap.token` 后手工输入 | 能登录服务器且为 root |

> **CLI init 注意**：安装器会自动拉起 `serve`，它与 `panel init` 共用 `<data_dir>/panel.lock`，
> 服务运行时直接 `panel init` 会被硬拒（这是防双实例并发写 SQLite，不是锁文件损坏，别删锁）。
> 无人值守请按安装输出给的三段式执行：
> `sudo systemctl stop panel && sudo panel init --owner <用户名> --owner-pass '<强口令>' && sudo systemctl start panel`。
> 日常首选仍是 Web 首启向导。

被否决的方案：**无口令首启 setup 窗口**（首启 N 分钟内回环可直接建号）。弱点与"开放注册"同源——同机进程无需任何凭据即可创建 owner。

---

## 2. 推荐路径：一次性初始化码

### 2.1 安装

```bash
cargo build --release
sudo ./deploy/install.sh                 # 缺省取 ./target/release/panel
PANEL_PUBLIC=0 sudo ./deploy/install.sh  # 不想自动开公网时（保持只监听回环）
```

`install.sh` 会：装二进制到 `/usr/local/bin/panel`、建目录（数据 0700 / 配置·日志 0750）、写入 `/etc/forkpanel/config.toml`（已存在则不覆盖）、安装 systemd 单元、**并在装完直接把服务拉起来**（会真探端口确认在监听后才报"已启动"）。**它不建账号。**

装完默认还会：探测公网出口 IP → 执行 `panel expose --public --yes`，把面板改绑
`0.0.0.0:<端口>`，让首启注册页可直接从 `http://<公网IP>:<端口>` 打开。
探测不到公网 IP（离线 / 回显服务不可达）时不影响安装，仍保持只监听回环，
收尾退回到 `ssh -L` 引导。撤销：`sudo panel expose --public --uninstall`。

> ⚠ **默认是明文 HTTP**（IP 地址无法申请受信任证书）。owner 口令与会话 Cookie
> 会明文过网，适合「先完成初始化」的短窗口。需要加密：`sudo panel expose --public --self-signed`
> （面板生成带 IP SAN 的自签证书并自己终结 TLS；浏览器会提示证书不受信任）。
> 有域名时优先走 §2.5 的可信证书反代。

> **安装过程不做逐步确认**：安装器刻意非交互——要能在 `curl | sh`、CI、批量脚本里一次跑完，
> 任何等输入的 y/N 都会把自动化卡死。取而代之是两处可观察产物：安装前一次性打印
> 「本次会改动哪些系统位置」的影响摘要（交互用户可 Ctrl-C 取消），安装后真探端口并
> 按 `/api/v1/auth/status` 给出下一步（首次初始化 / 已初始化 / 服务未确认）。

> **不用再手动 `systemctl start panel`**：安装脚本已代为启动，收尾输出会写明服务实际状态。
> 万一没起来，脚本不会把"安装"判失败（此时文件都已落盘），而是给出 `journalctl -u panel` 诊断。

> **端口不再固定 2083**：新安装时 `install.sh` 会在 `[10000, 65535]` 随机分配一个监听端口并写进 `config.toml`，安装输出与首启横幅都会打印实际端口（降低被扫描概率）。升级（配置已存在）沿用既有端口。dev/test 默认值仍保留 2083（见 `config.rs` 的 `default_port`），不影响开发环境。

> **关键命令会着色**：交互终端里，安装输出中需要你敲的命令（`ssh -L` / `journalctl` /
> `sudo panel ...` / `panel init` 等）用加粗橙高亮；管道、CI、`sudo` 捕获输出时自动无色，
> 不会把 ESC 序列写进日志。需要强制开关时设 `PANEL_COLOR=always|never`（安装脚本专用，
> 不是面板运行期变量）。`make e2e-install` 同时守住「非交互零转义」与「always 真的着色」。

### 2.1.1 一键安装脚本 get-panel.sh（无需 Rust 工具链）

不想自己编译的用户：官方提供一个「下载签名二进制 → 验签 → 安装」的脚本，等价于 §2.1 的
「编译 + install.sh」，但**不需要在本机装 cargo / zig**：

```bash
# 脚本自身从固定版本 tag 取（不要用 main 分支实时版）；二进制默认从 GitHub Releases 下载最新稳定版
# 两步法：先下载脚本到本地（wget 重试+续传；curl 备选见 README），再 sudo 执行
TAG=v0.1.0
wget -O get-panel.sh https://raw.githubusercontent.com/crudguy/forkpanel-backend/$TAG/deploy/get-panel.sh
sudo bash get-panel.sh

# 指定版本
# ⚠ 版本号不带 v 前缀（脚本自己拼 /releases/download/v<版本>）
PANEL_VERSION=0.1.0 sudo -E bash get-panel.sh
```

脚本按架构（amd64 / arm64）选包、用**内嵌 ed25519 公钥**验签（签不过绝不运行），
解包后执行 tarball 内的 install.sh（即 §2.1 那条安装 + 自动启动链路）。

> **必须用 `bash` 执行**：安装器与 tarball 内的 `install.sh` 都用 bash 特性（数组 /
> here-string / 端口随机化的 `RANDOM`）。`/bin/sh=dash` 的发行版若用 `sh` 调用，
> 轻则语法报错，重则把端口静默钉成 10000（"随机端口"沦为假象）。两个脚本开头都有
> `BASH_VERSION` 自检，用错解释器当场给出提示而不是留下半装状态；
> `make e2e-get-panel` 的场景 9 / 10 分别守住「内部调用确实用 bash」与「用 sh 会被拒」。

> **安全不变**：无论 tarball 来自 GitHub 还是下面任何镜像，都必须通过同一把公钥验签，
> 镜像被污染也不会被放行。

### 2.1.2 国内镜像源（解决 GitHub CDN 下载不动）

中国大陆实机最常见的问题：GitHub Release 资产落在 `release-assets.githubusercontent.com`
（Azure CDN），直连常超时 / 被重置，表现就是"一直下载不了安装文件"。脚本支持**多源按序回退**：

```bash
# 方式一：钉死单源（自建源 / 指定镜像，设置后不再回退）
PANEL_RELEASE_BASE=https://<你的镜像基址>/releases/latest/download \
  sudo -E bash get-panel.sh

# 方式二：逗号分隔的备用镜像链，逐个尝试，死源快速跳过，最后兜底官方 GitHub
PANEL_MIRRORS=https://mirror-a.example.com/latest,https://mirror-b.example.com/latest \
  sudo -E bash get-panel.sh
```

- 每个"源"是一个**目录基址**：脚本在其后拼接 `/panel-linux-<arch>.tar.gz` 与 `.sig`。
- 镜像链用更紧的下载预算（连接 8s / 上限 120s / 重试 2）快速跳过死源；钉死源与
  官方兜底用原韧性参数（连接 15s / 上限 600s / 重试 5）。
- 想自建镜像？仓库自带 `deploy/mirror-sync.sh`，**只镜像验签通过的真货**（坏货绝不写入）：

  ```bash
  # 同步 latest（amd64 + arm64）并直接打印客户端该填的 PANEL_MIRRORS
  bash deploy/mirror-sync.sh --public-base https://mirror.example.com/forkpanel
  # 同步指定版本到本地目录
  bash deploy/mirror-sync.sh --version v0.1.0 --dest /srv/mirror
  # 同时推到 rclone remote（Cloudflare R2 / 对象存储等）
  bash deploy/mirror-sync.sh --rclone myremote:/forkpanel
  ```

  产出布局：`<dest>/latest/` 与 `<dest>/<tag>/`，各含 `panel-linux-{amd64,arm64}.tar.gz(.sig)`。
  把这份目录通过 Web 服务器 / rclone 对外暴露后，客户端设
  `PANEL_MIRRORS=<对外基址>/latest`（追最新）或 `<对外基址>/<tag>`（钉版本）。

> **密钥轮换**：换签名私钥后，用新私钥重签 Release，并用 `openssl pkey -in <新私钥> -pubout`
> 同步 `get-panel.sh` 的 `RELEASE_PUBKEY`；或分发时下发 `PANEL_PUBKEY_FILE` 覆盖内嵌公钥。
>
> **守卫自证**：两类分发脚本都有 E2E（`make e2e-get-panel` / `make e2e-mirror`），
> 把验签判否分支改坏再跑会明确变红，还原后转绿——改动后请照此自证。

### 2.2 取令牌

> **装完不必先翻日志**：`install.sh` 收尾按 `/api/v1/auth/status` 判断初始化状态，
> 首次会从 `<data_dir>/bootstrap.token`（0600、root-only）读出初始化码并直接显示在
> 安装输出里，同时给出公网地址（或 `ssh -L` 命令）。已初始化时不会打印码。
> **命令行 `panel upgrade` 后若仍未初始化，同样会在升级输出里显示当前码**，并给出后续入口。
> ⚠ 请勿把带码的安装/升级输出存进公开 CI 日志 / 共享终端。后续查看与恢复：
>
> ```bash
> sudo cat /var/lib/forkpanel/bootstrap.token         # 取当前码（root-only）
> sudo journalctl -u panel -n 50 --no-pager           # 服务器终端里的启动横幅
> sudo systemctl restart panel                        # 仅当仍无 owner：重新生成，旧码作废
> ```

首次启动且库中无 owner 时，服务日志会打印醒目横幅：

```bash
journalctl -u panel -n 50 --no-pager
```

```
════════════════════════════════════════════════════════
 首次启动：尚无 owner 账号
 打开面板完成初始设置，初始化码（一次性，30 分钟内有效）：

     <32 位十六进制码>

 面板地址：http://<公网IP>:<端口>   （公网暴露时）
 远程访问：ssh -L <端口>:127.0.0.1:<端口> <user>@<server>
 码过期/丢失：重启面板服务重新生成
════════════════════════════════════════════════════════
```

初始化码特性：**只存 sha256 哈希于内存**、文件 0600 root-only、**正确即焚 / 错误不焚**、
30 分钟过期、重启即换新；创建 owner 成功后同时删除磁盘明文文件。
**无 Web 读取通道**：服务端不提供任何取码端点，首启页也删掉了「从文件读取」按钮。
码只从安装输出 / 服务器终端（或 root-only 文件）取得，必须手工输入。

### 2.3 打开面板

```bash
# 默认（安装已开公网暴露）：直接打开安装输出里的 http://<公网IP>:<端口>
# 未开公网 / 只想从本机访问：建隧道，<端口> 为安装时随机分配的监听端口
ssh -L <端口>:127.0.0.1:<端口> <user>@<server>
# 本机浏览器访问 http://127.0.0.1:<端口>
```

页面自动探测 `GET /api/v1/auth/status`：无 owner 时**自动**显示**初始化面板**向导
（初始化码 + 用户名 + 口令 + 确认，含实时强度提示），提交成功后切回登录表单。
首次安装收尾的「下一步」块指向的就是这个页面。无论从回环还是公网打开，页面都**只显示
手工输入框**，并提示从安装输出 / 服务器终端抄码；服务端没有任何 Web 取码端点，
旧前端缓存或反代误配也无法把 0600 文件里的码读给浏览器。

#### 2.3.1 为什么局域网里其他设备连不上

如果你在装面板的机器上跑 `curl http://127.0.0.1:<端口>` 能通，但同网段另一台机器访问
`http://<内网IP>:<端口>` 连不上，**这是默认行为，不是故障**：

```toml
[server]
localhost_only = true     # ← 为真时 Config::addr() 强制只监听 127.0.0.1，覆盖 bind
```

原因是面板以 root 运行（要管服务与防火墙），而本构建的 `serve` 是明文 HTTP、不提供 HTTPS。
两者叠加时，监听非回环地址等于把 root 操作入口明文放到网络上，登录口令可被嗅探。

三种放开方式，按推荐顺序：

| 方式 | 适用场景 | 怎么做 |
|---|---|---|
| **SSH 端口转发**（推荐） | 临时/日常远程 | `ssh -L <端口>:127.0.0.1:<端口> <user>@<server>`，再访问 `http://127.0.0.1:<端口>`。面板零改配置，无新增暴露面。 |
| **前置反代**（长期对外） | 需要固定域名/HTTPS | 见 2.5。面板仍绑回环，由 nginx 终结 TLS。 |
| **局域网直连**（不推荐） | 可信内网、临时调试 | 把 `localhost_only` 设为 `false`、**同时**把 `bind` 设为 `"0.0.0.0"`，再 `systemctl restart panel`。 |

> ⚠️ 局域网直连的两个坑：① **只改 `bind` 不生效**——`localhost_only` 会覆盖它，这是最高频的误判；
> ② 改完是明文 root 入口，任何同网段设备都能触达登录页，仅限可信网络临时使用，用完改回。

查看当前是否处于仅本机模式：**设置 → 部署配置（只读）→ 监听地址**；终端也会在 `serve`
启动时打印一行「仅本机访问」提示（`journalctl -u panel`）。

### 2.4 接口契约

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/v1/auth/status` | `{ needs_bootstrap, token_active }`，公开，只暴露布尔值 |
| POST | `/api/v1/auth/bootstrap` | `{ token, username, password }` → 204；已有 owner → 409 |

错误码：`10011` 令牌无效/过期、`10005` 已完成初始化、`10001` 口令不合策略。

> 副作用顺序纪律：owner 检查 → 输入校验 → **初始化码预检（peek，不消费）**
> → argon2 哈希 → **最后**才消费令牌（take）→ 写库。
> 预检放在哈希之前是因为注册端点在公网暴露后匿名可打：先验码可以避免
> 错码请求逼出一次 19MiB / 2 轮的 argon2（匿名哈希放大器）；而真正消费仍在
> 哈希之后，弱口令失败不会把码烧掉。

---

### 2.5 公网远程访问：两条受支持入口

面板以 root 运行（它要管理系统服务、防火墙），监听非回环地址就是把 root 权限的
操作入口放到网上。故**默认只绑回环**，对外只有两条显式入口，且都带快照/回滚与
改后可达性验证（失败自动还原，不会把用户锁在外面）：

| 入口 | 适用 | 传输 | 命令 |
|---|---|---|---|
| **① 公网 IP + 端口** | 没有域名、要装完即开首启页 | 默认明文；`--self-signed` 走自签 IP 证书 | `sudo panel expose --public [--self-signed]` |
| **② 域名 + 反代** | 长期生产 | 可信证书（ACME）或自带证书 | `sudo panel expose -d panel.example.com -a <出口IP>/32 --acme --email <邮箱>`（自带证书用 `--fullchain` / `--key`；都不给默认自签） |

> ⚠ 方式①默认明文，口令/Cookie 会明文过网；它适合「先把 owner 建起来」的窗口，
> 长期使用建议换 ② 或加 `--self-signed`。
>
> **不要手改 `[server]` 去暴露**：命令会处理好 `bind` / `localhost_only` /
> `[server].tls` 三者的关系，并在重启失败时回滚整份配置。
> `[server].tls` 现在由 serve 真实读取（`tls_serve` 分支），不再是被拒绝的占位字段；
> 但手写容易漏掉证书路径/权限，优先用 `panel expose`。
>
> **公网暴露前建议开启自动封禁**：`deploy/config.toml` 的 `auto_ban_on_lockout`
> 默认 `false`；登录防暴力已有 15 分钟锁定，但面板以 root 运行，弱口令场景仅靠锁定
> 爆破成本仍偏低。公网暴露时把它设为 `true`（锁定即联动 fail2ban 封 IP），或在面板前
> 置一层 fail2ban；`auto_ban` 只封可信来源 IP、失败只记日志不影响登录响应，可安全开启。

#### 方式①：公网 IP + 端口（安装默认）

```bash
sudo panel expose --public              # 面板改绑 0.0.0.0:<当前端口>，明文 HTTP
sudo panel expose --public --self-signed  # 生成 IP SAN 自签证书，面板自己终结 TLS
sudo panel expose --public --port 8080  # 指定公网端口（会同时改面板监听端口）
sudo panel expose --public --uninstall  # 恢复只监听 127.0.0.1
```

`install.sh` 默认会在装完后自动执行第一种（探测不到公网 IP 则跳过）。
首启注册页打开后，注册必须输入安装输出/终端里的**一次性初始化码**；Web 侧**没有
取码端点**，也没有「从文件读取」按钮，公网/回环访问都只能手工输入。

#### 最容易踩的一处：只改 `bind` 是不生效的

```toml
[server]
bind = "0.0.0.0"          # ← 只改这个没用
localhost_only = true     # ← 它会强制覆盖 bind
```

`Config::addr()` 里是 `if localhost_only { "127.0.0.1" } else { bind }`：
`localhost_only` 为真时无论 `bind` 写什么都绑回本机，表现为"改了没生效"。
`panel expose --public` 会同时改两者（并在重启后验证可达、失败回滚）。

#### 方式②：面板继续绑回环，由 nginx 反代终结 TLS

好处是**面板自身零外网暴露面**；即便 nginx 挂了或在改错白名单时把自己锁在外面，
`ssh -L` 到面板的回环端口这条**应急后门依然存在**。

**方式一（推荐，零手写配置）：在面板里给自己建一个反代站点**

面板已有完整的站点反代 + 证书签发与自动续期 + 访问控制能力，直接用即可：

1. 站点 → 新建 → 域名填 `panel.<你的域名>`，类型选**反向代理**
2. upstream 填 `http://127.0.0.1:<面板端口>`（端口见安装输出，或 `grep ^port /etc/forkpanel/config.toml`）
3. 开启 SSL（面板负责签发，**并会跑 `010_cert_auto_renew` 的到期自动续期**）
4. 访问控制：填 **IP 白名单**（只放行你自己的出口网段），建议再叠一层 Basic Auth
5. 防火墙放行 443

**方式二：用 `deploy/expose-public.sh` 生成（脚本化，推荐给自动化 / 批量场景）**

不用面板站点模型时，仓库自带一个"一次跑完"的脚本，它上面三步全包了，而且**失败就退干净**。

> **未完成 owner 初始化也可以执行**。注册端点在初始化码保护下放行；服务端已删除
> Web 取码端点，首启页只能手工输入。生成的 nginx 配置仍对历史路径
> `GET /api/v1/auth/bootstrap-token` 做**精确** `deny all`
> （`location = /api/v1/auth/bootstrap-token`）作纵深防御，防止旧二进制或误接线
> 重新打开口子；且**不能**用 `location ^~ /api/v1/auth/bootstrap` 前缀——那会把注册
> 端点一起封死，未初始化时公网首启页永远建不了号。码只在服务器终端 / 安装输出里，
> 30 分钟有效。

```bash
sudo ./deploy/expose-public.sh -d panel.example.com -a 203.0.113.0/24 [-a 1.2.3.4/32] \
      [--fullchain <链> --key <私钥> | --self-signed] [--no-firewall]
sudo ./deploy/expose-public.sh --uninstall          # 撤下反代，面板仍绑回环
```

它会做这些事（每一条都是过去手写时最容易漏的）：

| 步骤 | 做什么 | 漏了会怎样 |
| --- | --- | --- |
| 校验 | 不给 `-a/--allow` **直接拒绝**；域名/CIDR 不合法拒绝 | 没有来源限制的反代＝把 root 面板开放到公网任人触达 |
| 首启窗口 | 未初始化也放行；Web 无取码端点；nginx 层**精确** `deny` 历史路径 `/api/v1/auth/bootstrap-token`，注册端点保持可达（凭一次性码） | 前缀封禁会连带封注册（首启页 403）；历史端点若被误接回又不 deny，则白名单内可读码抢注 root 面板 |
| 探测 | 用 `ss -ltn` 看**真实监听**（而非配置文件里的 bind）：非回环即拒绝；`ss` 输出连表头都没有也拒绝 | "没检测到＝没监听"会把裸奔判成安全 |
| 证书 | 自带 `--fullchain/--key`，或 `--self-signed` 现场生成；CN 没变就**复用**（不会每次重签） | 每次重签会换指纹、也会把用户后放的受信任证书悄悄替回自签 |
| 配置 | 80 跳 HTTPS + ACME 挑战路径放行、443 终结 TLS、IP 白名单 `deny all`、WebSocket/SSE 转发、放开上传体积 | 少 SSE 那条会表现为"日志流看着卡住" |
| 生效 | 先 `nginx -t`，**不通过就回滚上一份可用配置**（首次失败则删除）；重载失败会明说 | `conf.d` 一个语法错误会让整台 nginx 起不来，本机其它站点陪葬 |
| 防火墙 | ufw / firewalld 放行 **80 与 443**（80 是续期挑战要走的） | 只开 443：跳转正常，三个月后证书续不上才炸 |
| 收尾 | 写 systemd drop-in `PANEL_TLS=1` 并重启面板（当前会话会断开，重登即可） | 反代未转发协议头时 cookie 不带 `Secure`：HTTPS 装了也白装 |

脚本本身有 E2E（`make e2e-expose`）：在 user namespace 里用 tmpfs + systemctl/nginx/ss/ufw 的 shim 真跑一遍，把上面的拒绝与配置逐条钉住（含「未初始化也放行」「取码端点块内必须 deny」「注册端点不得被封」的负向场景）；不具备 `unshare` 时 `[skip]` 退出 2，不冒充通过。

**方式四（首次接入推荐）：一次开启全自动申请 CA 可信证书**

不必先到「网站」建站、再到「证书」申请、最后回来配置公网访问。下面两条入口走的是
**同一份四步编排**（装反代并预留 80 端口挑战路径 → 登记 certbot 续期钩子 →
HTTP-01 签发 → 覆盖 nginx 引用的证书并重载），点一次 / 跑一条命令即完成：

| 入口 | 操作 |
| --- | --- |
| 网页 | 【公网访问】页选「自动申请证书」，填域名、来源网段、通知邮箱后开启（任务进度可见） |
| 命令行 | `sudo panel expose --acme -d panel.example.com -a 203.0.113.0/24 --email admin@example.com` |

前置条件：

- 域名已解析到本机，公网可访问 **80**（HTTP-01 验证；来源白名单不作用于挑战路径）。
- 本机已装 **certbot**。面板不代装，按系统包管理器选一条，也可在面板
  【服务 / 软件包】页安装：

```bash
sudo apt update && sudo apt install -y certbot      # Debian / Ubuntu
sudo dnf install -y certbot                        # RHEL / Fedora
sudo apk add certbot                               # Alpine
```

**装完必须重启面板服务**，再回到页面或重试命令：

```bash
sudo systemctl restart panel
```

网页显示「自动申请证书不可用」、命令行打印安装指引时，按上面三步处理即可。
`--no-tls` 是另一条独立路径（真·明文 HTTP，仅限可信网络）；
`--self-signed` 与 `--fullchain + --key` 不需要 certbot。

**方式三：纯手写 nginx（供裁剪参考）**

```nginx
# ← 注意 WebSocket 的 Connection 必须**动态决定**：写死 "upgrade" 会让所有请求
#   都带升级头、破坏后端连接复用（本项目 Rust 侧站点渲染器也是同样写法）。
map $http_upgrade $forkpanel_panel_ws {
    default upgrade;
    ''      close;
}

server {
    listen 80;
    server_name panel.example.com;
    # 续期挑战必须放行，否则白名单会把 ACME 验证挡在门外
    location /.well-known/acme-challenge/ { root /var/www/html; try_files $uri =404; }
    location / { return 301 https://$host$request_uri; }
}

server {
    # 刻意不写 http2：`http2 on;` 需要 nginx ≥ 1.25.1，而旧写法 `listen 443 ssl http2`
    # 又在 1.25+ 报弃用告警，两边无法通吃。HTTPS 的安全性来自 TLS，不来自 HTTP/2。
    listen 443 ssl;
    server_name panel.example.com;
    ssl_certificate     /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options nosniff always;

    # IP 白名单：只放行自己的出口网段，其余一律拒绝（宁可收紧）
    allow 203.0.113.0/24;
    deny  all;

    # 取码端点：公网一律拒绝。同机反代会让端点误判为 loopback，
    # 白名单内任何人都能在 owner 创建前取到一次性码抢注 root 面板。
    # 必须精确匹配：前缀 ^~ /api/v1/auth/bootstrap 会把注册端点一起封死，
    # 未初始化时公网首启页就永远建不了号。
    location = /api/v1/auth/bootstrap-token { deny all; }

    location / {
        proxy_pass http://127.0.0.1:<面板随机端口>;   # ← 换成实际端口
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $forkpanel_panel_ws;
        # SSE（日志流）不能被缓冲，默认 60s 读超时也会把长连接掐断
        proxy_buffering off;
        proxy_read_timeout 3600s;
        # 文件管理器要传文件，nginx 默认 1m 会让稍大一点的上传直接 413
        client_max_body_size 0;
    }
}
```

```bash
nginx -t && systemctl reload nginx
ufw allow 80/tcp && ufw allow 443/tcp     # 80 也要开：ACME 续期挑战走 80
```

#### 别漏这一步：告诉 panel 它现在跑在 HTTPS 后面

反代终结 TLS 后，常规部署写 `PANEL_TLS=1` 让会话 cookie 带 `Secure`
（默认关闭）。面板也会识别**回环 peer** 转发的 `X-Forwarded-Proto: https`；
公网直连时自填该头一律不采信，所以脚本仍保留 drop-in 作为与协议头无关的兜底：

```bash
systemctl edit panel        # 写入下面三行后保存
# [Service]
# Environment=PANEL_TLS=1
systemctl restart panel
```

#### 开放前逐条确认

- [ ] 域名 DNS 已解析到本机
- [ ] 证书已签发，且自动续期在跑
- [ ] IP 白名单已收紧到自己的出口网段
- [ ] `/etc/forkpanel/config.toml` 里 `localhost_only` **仍为 `true`**（面板本身不对外）
- [ ] 防火墙 **80 与 443** 都已放行（80 留给 HTTP-01 续期挑战；云厂商安全组是另一层，脚本碰不到）
- [ ] `PANEL_TLS=1` 已生效（`systemctl show panel -p Environment` 可查）
- [ ] `ss -ltn | grep <端口>` 确认面板仍**只**监听 `127.0.0.1:<端口>`
- [ ] 换一台**不在白名单内**的机器访问必须是 403（不做这一步＝白名单可能压根没生效）
- [ ] 应急后门可用：`ssh -L <端口>:127.0.0.1:<端口> <user>@<server>`

---

## 3. 账号运维

```bash
# 改口令（仅改已存在用户；不是建号入口）
sudo panel --config /etc/forkpanel/config.toml passwd admin

# 自动化场景（口令会进 shell history / ps，仅脚本使用）
sudo panel --config /etc/forkpanel/config.toml passwd admin --pass '<新口令>'
```

**忘记口令**：`panel passwd <user>` 改掉即可，无需删库。

**误删 owner**：库中无 owner 时重启服务会重新打印引导令牌，走一遍向导即可。

口令策略：≥10 位且至少含两类字符（与前端强度提示同源）。

---

## 4. 三条安全红线

1. **默认守住 `localhost_only = true`**；要对外只用 `panel expose`（`--public` 或域名反代），
   不要手改 `bind`。`--public` 默认明文，仅适合完成初始化的短窗口；长期请加
   `--self-signed` 或改域名 + 可信证书。撤销用 `panel expose --public --uninstall`。
2. **`--owner-pass` / `--pass` 只用于脚本**。命令行参数会进 shell history 且 `ps` 可见；手工部署一律用交互模式（口令关回显）。
3. **不做多用户注册**。面板账号即服务器管理员。未来有团队需求应做"owner 邀请子账号"，而非注册页——主流集中式面板都是这个模型。
4. **管理员会话等同 root shell**。内置终端与安全页高危操作持有 `SYSTEM_MANAGE` 权限即可执行，面板以 root 运行，拿到管理员会话等于拿到主机 root（二次提权/管理模式已于 2026-12-08 全量拆除，不再有"管理模式"这一层额外确认）。因此：**不要复用管理员账号做日常浏览**、用完及时登出（登出会清服务端会话与 sid/csrf 双 cookie）、会话有 idle + absolute 双超时兜底。信任模型是"管理员可信"，不是"会话可被降级为只读"。

---

### 4.1 主密钥：异地副本 / 丢失 / 轮换

`<data_dir>/master.key`（0600，32 字节）加密着 **SSL 私钥、数据库口令、远端备份凭据、
MFA 密钥、LLM API Key**。它**不在任何备份里**——这是刻意的（密钥跟密文放一起，加密就白做了）。

于是有一条必须写进运维清单的结论：

> **`master.key` 丢了 = 备份全废。** 恢复出来的库能打开、账号能登录，
> 但所有证书私钥解不开、所有数据库连不上、远端备份也传不出去。
> 外观上"恢复成功了"，实际是个残废的面板。

从 G12 起，**备份产物默认加密**（`panel backup` 出 `.db.enc`，备份计划不传 `encrypt`
即按 `true` 处理），所以这条从"建议"升级成"没做就不能开工"。

#### 4.1.1 做一份异地离线副本

不需要 `tar`/`chmod` 手工拼命令，用面板自己的命令（它顺带拒绝两个错：写进数据目录、
覆盖已有副本）：

```bash
# 1) 看一眼当前密钥的指纹（16 位十六进制）。指纹是哈希，贴进工单/聊天不泄露密钥。
sudo panel key show
#   主密钥：/var/lib/forkpanel/master.key
#   权限：0600
#   大小：32 字节
#   指纹：bcd198f68ebc8e88

# 2) 导出到**异地介质**（U 盘 / 另一台机器 / 密码管理器附件）。
#    目标在数据目录内会被直接拒绝——同盘等于没备份。
sudo panel key export --out /mnt/usb/forkpanel-master.key

# 3) 立刻验证它真能开锁：指纹比对 + 拿副本真解一条库里的密文
sudo panel key check /mnt/usb/forkpanel-master.key
#   ✅ 已用副本解开一条真实密文（db_connections.password_enc id=1（数据库连接口令））
#      ——这份副本确实能开这把锁
```

三件事必须一起做，缺一条这份副本就只是"看着像备份"：

1. **存到与备份不同的介质**（同盘、同机、同机房都不算）；
2. **记下指纹**（写进密码管理器条目或运维台账，换钥后要能分辨"这是哪一代"）；
3. **定期复核**：换机器、换密钥、恢复演练之前，先跑一次 `panel key check`。
   指纹一致但解不开的唯一原因，就是这把钥匙不是那批密文的那把。

> `panel key check` 与 `panel verify-backup` 的区别：前者验"钥匙对不对"，
> 后者验"产物能不能恢复"。恢复出事故时两个都要跑，顺序是先钥匙后产物。

#### 4.1.2 丢密钥了怎么办

**先别做任何写操作。** 按顺序试三条出路，前一条不成立再走下一条：

| # | 处境 | 处置 |
|---|---|---|
| ① | 有异地副本 | 把它放回 `<data_dir>/master.key`（`chmod 600`），`panel key check` 确认能开锁，再走 §5.3 恢复库 |
| ② | 换过密钥 | 目录里会有 `master.key.bak-<时间戳>`；用它去解**那个年代**加密的产物。用错代次报的是 `aes-gcm decrypt` 失败，不是"文件损坏" |
| ③ | 真的全丢了 | **加密产物无救**（AES-256-GCM 无密钥即无解）。只能改用未加密的 `.db` 产物恢复，并接受库里所有密文失效：重新签发证书、重设数据库口令与远端凭据、重新绑定 MFA |

第 ③ 条的代价要提前讲清楚：恢复出来的库**能登录**，`has_password` 还是 `true`，
但每一次真正去读秘密都会失败。所以丢密钥时的正确动作是"找密钥"，不是"重装一遍"。

⚠ **不要用一把新生成的密钥顶替。** 新密钥解不开旧产物，只会让现场看起来像"产物损坏"，
把排查引到完全错误的方向。为此 `panel restore-db` / `verify-backup` 在密钥缺失时
**显式失败**并列出上面三条出路，而不是自动生成一把新的（这条有源码守卫
`ci/check_key_hygiene.py` [6] 钉着）。

#### 4.1.3 换密钥（`panel key rotate`）

需要换钥的典型场景：密钥曾随备份一起外泄、交接换人、合规要求定期轮换。

```bash
sudo systemctl stop panel                  # ① 必须先停：运行中的进程内存里还是旧密钥
sudo panel key rotate                      # ② 先干跑：只打印将发生什么
sudo panel key rotate --yes                # ③ 真换
```

它会做四件事，顺序是安全性的一部分：

1. **单事务**重加密 5 个作用域的密文（MFA 密钥 / SSL 私钥 / 数据库口令 / 远端备份凭据 /
   LLM API Key）。任何一行解不开就整体回滚——绝不留"半新半旧"的库；
2. 新密钥**先落盘**（`master.key.new`，0600）再改库：反过来的话，一旦写钥匙失败，
   库里已是新密文而盘上没有对应钥匙 = 数据当场全废；
3. 原子换名：旧 → `master.key.bak-<时间戳>`，新 → `master.key`；
4. 打印各作用域行数与新指纹。

两条硬前提（都会被命令本身拦下，不用记）：

- **服务在跑就拒绝**——否则运行中的进程会继续用旧密钥加密新秘密，库里新旧混装；
- **`backup_dir` 里还有 `.enc` 产物就拒绝**（`--force` 才继续）——那些产物换钥后永久不可解。
  先恢复到新库、或用旧密钥解一份明文 `--no-encrypt` 备份，再换。

换完立刻做的事：

```bash
sudo systemctl start panel && sudo panel doctor
sudo panel key export --out /mnt/usb/forkpanel-master-new.key   # 副本同步更新
sudo panel key check  /mnt/usb/forkpanel-master-new.key
# 确认服务与各功能都正常后，才删除 master.key.bak-<ts>
```

> 旧密钥不要急着删：它是换钥后**唯一**还能解开旧产物与旧副本的东西。
> 保留到下一次备份周期结束、并确认新副本可用之后再删。

#### 4.1.4 三方恢复演练（`panel.db` + `master.key` + 备份）

三个部件少一个都恢复不了，所以演练必须**同时**覆盖"删库"和"删密钥"：

```bash
ci/e2e-key-drill.sh            # 隔离实例 + 独立端口，不碰正在用的实例
```

它按顺序验 10 组、74 条断言（2026-11-09 实跑 `PASS=74 FAIL=0 SKIP=1`）：

| 组 | 验什么 |
|---|---|
| 1 | `panel backup` 默认出 `.db.enc` 且 0600；同目录不留明文；`--no-encrypt` 仍可用 |
| 2–3 | API 侧省略 `encrypt` ⇒ 落库 `true`；显式 `false` **必须被尊重**（默认开启 ≠ 无法关闭） |
| 4–5 | `key show/export/check` 正向；写到数据目录、覆盖已有副本、16 字节文件、另一把 32 字节密钥，四个负向全部被拒 |
| 6 | `key rotate` 三道闸门：服务在跑 / 有旧 `.enc` 产物 / 缺 `--yes` |
| 7–8 | 真换钥后：旧副本失效、新钥能开库、旧产物解不开且报"上一代密钥" |
| 9 | 删库 + 删钥后 `restore-db` 被拒、**不新建密钥**、**不创建空库** |
| 10 | 副本放回 → 恢复库 → 起服务 → 登录 → 数据在 → 密文仍能解开（三方闭环） |

> 「只演练过明文产物」等于没演练：G12 之前 `restore-db` 在密钥缺失时会**静默生成**
> 一把新密钥，于是"丢密钥"被伪装成"产物损坏"，而明文产物那条路会一路成功——
> 现场看起来一切正常，直到某天要读 SSL 私钥。这条是 2026-11-09 真跑时抓出来的。

前端备份页对加密产物已有同义的红字警告（「主密钥一旦丢失无法恢复」），
但那是**用户勾选加密时**才看得见——而密钥丢失影响的是全部备份，故在此再立一条。

### 4.2 根 CA 私钥同样必须单独备份

用了**面板自签证书**才需要管这一条（纯 ACME 用户可跳过）。

`<data_dir>/ssl/ca/` 下是面板本地根 CA：`ca.crt`（可分发的根证书）+
`ca.key`（**私钥，0600，不被 `master.key` 加密**——它保护的不是数据而是信任本身）。
它同样不在任何备份里：`panel` 备份只做 `VACUUM INTO`（纯库），不碰这个目录。

两条结论：

> **`ca.key` 丢了 = 已分发的信任作废。** 用户浏览器/系统里装的是旧根证书，
> 而新签发的站点证书会改用新根——**全部自签站点当场报警**，且毫无提示。
> 每个信任过这台面板的浏览器都要重新装一次根证书。

> **只丢一半比全丢更坑**：`ca.crt` 与 `ca.key` 必须成对。只有一张在位时，
> 面板会**拒绝重签**并返回冲突错误（重签会覆盖剩下的那张，等于静默销毁信任），
> 需要人从备份恢复整个目录。

```bash
# 与 master.key 一起、同样存到异地
sudo tar czf /root/forkpanel-ca-$(date +%F).tar.gz -C /var/lib/forkpanel ssl/ca
sudo chmod 600 /root/forkpanel-ca-*.tar.gz
```

恢复顺序：先 `master.key`（否则库里的证书私钥解不开），再 `ssl/ca/`（否则自签站点
在浏览器里报警）。换机器部署则两者都要重新生成/重新分发根证书。

## 5. systemd 硬化

`panel systemd-unit --install` 生成的单元已含：

- `NoNewPrivileges / ProtectSystem=strict / ProtectHome / ProtectKernelTunables / ProtectControlGroups / RestrictSUIDSGID`
- `CapabilityBoundingSet`（§8-12）：只保留有真实消费者的 10 个 cap——`CHOWN / DAC_OVERRIDE / DAC_READ_SEARCH / FOWNER / FSETID`（文件与站点目录管理）、`KILL`（进程信号）、`SETUID / SETGID`（cron「立即执行」的 run_as 降权）、`NET_BIND_SERVICE`（可配置直绑 80/443）、`NET_ADMIN`（nft/iptables 防火墙）。明确不含 `SYS_ADMIN`（god cap）等其余 31 个。**改这行前必须想清消费者**：砍掉 `SETUID` 会让 run_as 降权 spawn 失败，砍掉 `NET_ADMIN` 会让防火墙读写全灭（实测：`nft list` 直接 EPERM）
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`：UNIX（docker/systemctl socket）、INET/INET6（HTTP/ACME）、NETLINK（nftables 命根）
- `MemoryDenyWriteExecute=yes`：内存页不得同时可写可执行（Rust/SQLite/各子进程均不需 W^X 豁免）
- `SystemCallFilter=@system-service` + `SystemCallErrorNumber=EPERM`：收敛到服务常用 syscall 集（含 set*id 降权与 netlink），越权调用响亮失败
- `ReadWritePaths` 开放数据、日志、站点、配置四个**必填**目录（由 `PathLayout` 提供，非硬编码），外加四个**可选**目录（`-` 前缀：不存在时 systemd 忽略而非拒绝启动）：nginx `conf.d` / caddy `sites`（站点部署直写）、`systemd/system`（应用单元 `panel-app-*.service`）、`ssh/sshd_config.d`（改 SSH 端口 / 基线加固）。后两个漏掉时 `ProtectSystem=strict` 会让保存必 EROFS，前端只显示「文件操作失败」——生产日志里的 `PATCH /apps/1` / `PUT /security/ssh-port` 500 即此因。⚠ 自定义 [paths] 时目录**不能放 /tmp 或 /var/tmp**：`PrivateTmp=yes` 会给服务一个私有的 /tmp 与 /var/tmp，单元会以 226/NAMESPACE 起不来
- `MemoryMax` 按档位（96M / 192M / 384M）、`CPUQuota=20%`、`TasksMax=256`
- `Restart=on-failure` + `RestartSec=3`：**进程崩溃 / 非零退出会自愈**

以上收敛集经真机验收（Debian 13 / systemd 254 划痕实例，2026-11-09）：启动 active、HTTP 200、登录/cron/docker/nft/systemctl/进程/总览各链路全通、journal 零 SIGSYS、`CapBnd=0x14ff` 精确等于保留集；负向（临时砍掉 NET_ADMIN）证实限制真实生效且探针可分辨。

### 5.0 内置终端的 shell 与命令行语法高亮

内置终端的 shell 按 **`zsh`（带插件）→ `bash` → `sh`** 优先级自动选，能力位与
`/api/v1/terminal` 返回的 `shell` 字段同源。只有 `zsh` 可执行文件**且**
`/usr/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh` 都在时才会选 zsh：
只装 zsh 不装插件会回退 bash，不会给用户一个「看起来换了 shell 却没有高亮」的假象。

在 Debian / Ubuntu 上启用逐字高亮（命令、路径、参数分色）：

```bash
sudo apt-get install -y zsh zsh-syntax-highlighting
# Debian 的交互 shell 先读 /etc/zsh/zshrc，插件包不会自动添加这一行：
echo 'source /usr/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh' \
  | sudo tee -a /etc/zsh/zshrc
```

之后重开面板终端即可，`ready` 帧里的 shell 会变成 `zsh`。不需要改用户默认 shell，
也不影响面板自身的固定命令（那些仍走 `sh` argv 直传）。未安装插件的机器保持 bash，
功能不受影响。

### 5.1 崩溃自愈的边界（如实说明）

`Restart=on-failure` 覆盖的是「进程死了」。它**不覆盖**「进程活着但不服务」——
例如事件循环被某个请求卡死、或监听 socket 丢失但主线程没退。这类故障 systemd
从外部看不出来，需要下面之一：

| 方案 | 做法 | 代价 |
|---|---|---|
| **外部探活（当前最现实）** | systemd timer / cron 每分钟 `curl -fsS http://127.0.0.1:2083/api/v1/version`，连续失败则 `systemctl restart panel` | 多一个计时器单元；探活脚本要自己幂等 |
| **sd_notify watchdog** | 单元加 `WatchdogSec=60`，应用侧周期性 `sd_notify(0, "WATCHDOG=1")` | 需引 `libsystemd`（或自己实现 `sd_notify` 的 datagram 协议），依赖预算上限 38（去重后第三方直接依赖现约 22），新增仍须先决策 |
| **Type=notify** | 同上，启动完成也走 sd_notify | 同上 |

### 5.2 已提供：`panel healthcheck`（方案①的落地件）

上面三个方案里，**方案①（外部探活）已由 `panel healthcheck` 子命令落地**，
`deploy/install.sh` 默认装上：

```bash
panel healthcheck                       # 打印脚本 + 两个单元（审阅用，不安装）
panel healthcheck --install             # 安装到 script_dir 与 systemd
panel healthcheck --uninstall           # 移除
```

它每分钟打一次 `/api/v1/version`，**连续两次失败才重启**（用 marker 文件记状态）。
为什么是两次：单次失败多为瞬时抖动（重启窗口、CPU 饱和、探活自身超时），
误把好服务重启掉的代价高于漏一次报。恢复成功即清 marker，隔很久的两次失败
不会被你误判成连续失败。

两个刻意的设计选择：

- **判定打 `/api/v1/version` 而非 `/healthz`**。`GET /healthz` 现在是**依赖型就绪探针**（检查 DB 可读 + 数据目录可用余量，异常返回 503），供前置 LB / 编排摘流量；但盘满、库挂这类故障**重启解决不了**，拿它做 systemd 探活会让「连续两次失败」退化成无意义的重启循环。systemd 层只判「HTTP 是否还能回话」，依赖故障交给 `/healthz` 的 503 + 外部告警。
- **探活 service 自身 `Restart=no`**。「两次才重启」由脚本实现，systemd 若再叠
  一层 `Restart=on-failure`，会把策略变得更激进（一次失败就反复重跑）。

```bash
# 看探活是否在跑、上次结果
systemctl list-timers panel-healthcheck.timer
journalctl -u panel-healthcheck.service -n 20 --no-pager
# 手动跑一次自检（不等 timer）
/var/lib/forkpanel/scripts/healthcheck.sh
```

### 5.2.1 就绪探针 `/healthz`

| 项 | 说明 |
|---|---|
| 路径 | `GET /healthz`（免登录、只读、不写库） |
| 200 | `{"status":"ok"}` — DB 可读且数据目录可用空间 ≥ 32 MiB |
| 503 | `{"status":"degraded","reason":"db_unavailable"｜"disk_low"｜"disk_unknown"}` — 只回原因码，**不回内部路径 / 错误详情** |
| 缓存 | `Cache-Control: no-store`，避免 LB 缓存旧健康状态 |
| 用途 | 前置 LB / 编排系统的**就绪探针**：异常时摘流量并触发告警 |
| 不用于 | systemd 探活（见上：盘满重启无用，会形成重启循环） |

> 当前探针覆盖 DB 可读与磁盘余量；**调度器停摆尚未纳入**。外部告警渠道与日志轮转仍在 P1 待办（见 `production-readiness-2026-11-07.md` §3.5）。

> 脚本路径取自 `PathLayout::script_dir()`、端口取自 `Config`，均不硬编码。
> 该脚本的逻辑已真机四态验证（活着 / 挂一次 / 连续挂两次 / 恢复），
> 单测见 `bootstrap::tests::healthcheck_*`。

---

### 5.2.2 日志去向与保留

| 项 | 说明 |
|---|---|
| 唯一去向 | `journalctl -u panel`（systemd 部署）；非 systemd 部署打到启动终端 |
| 无文件日志 | `/var/log/forkpanel` **不落文件**（该目录保留给任务输出等） |
| 保留上限 | 安装器写 `/etc/systemd/journald.conf.d/forkpanel.conf`：`SystemMaxUse=200M`、`MaxRetentionSec=14day` |
| 生效 | `install.sh` 会 `systemctl restart systemd-journald`；手工改配置后同样需要重启 |

> 历史文档曾声称「serve 启动时 stderr 已重定向进日志文件」，实际从未实现，已修正代码注释与 `install-footprint.md`。若确需文件日志 + logrotate（例如采集 agent 只认文件），需把 `StandardOutput/StandardError` 改成 `append:` 并**接受 `journalctl -u panel` 不再可用**；这是另一套方案，当前未采用。

### 5.2.3 外部告警通道（崩溃 + 业务失败，共用一份配置）

告警只有一个配置点：**`/etc/forkpanel/alert-webhook`**，内容是**一行** URL（仅 `http(s)`）。
崩溃与业务失败读的是同一个文件——运维不需要在设置页再配第二个地址。

```bash
sudo sh -c 'echo "https://hooks.example.com/services/XXX" > /etc/forkpanel/alert-webhook'
sudo chmod 600 /etc/forkpanel/alert-webhook   # 该 URL 通常自带 token
sudo panel alert test                         # 立刻验证通不通，别等真出事
panel alert status                            # 是否已接 + 节流口径
```

#### 会触发什么

| 事件 | `event` 字段 | 触发点 |
|---|---|---|
| 进程崩溃 | `crash` | `panel.service` 的 `OnFailure=` → `notify-failure.sh`（不依赖面板进程还活着） |
| 备份失败 | `backup.failed` | 任务终态 `failed` 且 `kind=backup`（手动 / 计划 / 上传远端任一步） |
| 证书签发或续期失败 | `cert.failed` | 任务终态 `failed` 且 `kind=cert_issue` |
| 其它任务失败 | `job.failed` | 任务终态 `failed`（含超时） |
| 内部周期任务失败 | `job.failed` | `InternalScheduler` 任一 job 返回 Err 或超时（清理 / 采样 / 备份扫描…） |
| 通道自检 | `test` | `panel alert test` |

包体形状（shell 侧与 Rust 侧**字段一致**，接收方一套解析即可）：

```json
{"panel":"forkpanel","event":"backup.failed","host":"web-1","ts":1762000000,"unit":"panel.service","detail":"任务 #7（backup）失败：…"}
```

`ts` 是**纪元秒**（数值，不是字符串）；人类可读时间在 `detail` 里。

#### 节流（以及为什么不会把运维逼到关掉告警）

同一 `event` 在 **300 秒**内只外发一条，每小时总量上限 **30 条**。被节流的只记 journald，
外发侧静默。投递失败会**回滚**该事件的节流记录——否则「这次没送到」会占掉整个窗口，
之后 5 分钟内的真实故障全被吞掉。

#### 三条硬约束

1. **配置不存数据库**。库挂了（损坏 / 磁盘满 / 迁移卡死）恰恰是最该告警的时刻，
   把 URL 放进 `settings` 表等于「最需要它的时候读不出来」。
2. **告警失败绝不影响业务**。备份失败的原因是「磁盘满」，不该被「告警发不出去」覆盖掉；
   投递错误只记日志，业务结果不变。
3. **未配置时完全静默**：不报错、不重试、不假装发出。`panel alert status` 会明说「未配置」。

> 排查顺序（`panel alert test` 失败时）：① `curl -v -X POST -d '{}' <URL>` 看对端是否收 POST；
> ② 出站防火墙 / nft 是否放行；③ `which curl` —— 面板经 `curl` 投递，未装则必然失败。

### 5.2.4 Prometheus 抓取端点 `/metrics`

**默认关闭**：token 留白时 `/metrics` **根本不注册**（请求落到 SPA 回退返回页面 HTML，
不是注册了回 404）。配置了 token 才挂载，鉴权是独立的 Bearer token——与登录会话 /
CSRF 完全分离，因为 Prometheus 抓取器不支持 cookie 登录流。

**token 从哪来（优先级从高到低）**：

1. 环境变量 `PANEL_METRICS_TOKEN`（推荐：systemd drop-in 设置，不碰任何受控文件）；
2. `<data_dir>/metrics.token`（0600，一行明文）；
3. config.toml `[metrics] scrape_token` —— **老部署只读回退**，新部署不要写这里。

> ⚠ `deploy/config.toml` 被 git 跟踪，dev / E2E 又直接拿它当运行配置；把真实 token
> 填进去，一次「全部提交」就会把凭据写进仓库历史（与 2026-11-16 公网 IP 事故同类）。
> 面板**永不回写**该字段，守卫 `check_prom_metrics.py` 钉死这一点。

```bash
# 推荐：systemd drop-in（token 用 openssl rand -hex 24 生成）
sudo systemctl edit panel
# [Service]
# Environment=PANEL_METRICS_TOKEN=<随机长串>
sudo systemctl restart panel
```

不便改 systemd 单元时，也可写状态文件。token 从 stdin 读，不进 shell history 与进程列表：

```bash
openssl rand -hex 24 | sudo panel config set metrics-token
```

老部署仍可沿用 config.toml（升级不会丢 token，但请勿把该文件提交）：

```toml
# /etc/forkpanel/config.toml
[metrics]
scrape_token = "<随机长串>"
```

验证（三态，已真机跑通）：

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:2083/metrics                     # 401
curl -s -o /dev/null -w '%{http_code}\n' -H 'Authorization: Bearer 错的' \
  http://127.0.0.1:2083/metrics                                                             # 401
curl -s -H 'Authorization: Bearer <token>' http://127.0.0.1:2083/metrics | head            # 200 + 指标
```

| 指标 | 含义 |
|---|---|
| `forkpanel_up` | 恒 1（抓得到就是活着；进程级活性用 `up == 0` 告警） |
| `forkpanel_uptime_seconds` | 进程运行时长（首次抓取后起算，误差为抓取间隔级） |
| `forkpanel_build_info{version}` | 版本号标签 |
| `forkpanel_sse_connections` | 当前 SSE 流连接数 |
| `forkpanel_db_size_bytes` | SQLite 库文件大小（未知 = -1） |
| `forkpanel_audit_log_rows` | 审计日志行数（未知 = -1） |
| `forkpanel_disk_available_bytes` | 数据目录所在文件系统余量（未知 = -1） |
| `forkpanel_backup_last_success_age_seconds` | 距上次成功备份的秒数；**从未成功 = -1**，告警规则写 `> 86400` 即可同时覆盖「从未备份」 |
| `forkpanel_cert_days_to_expiry{domains}` | 每组证书距到期天数（无证书时无样本） |

Prometheus 侧参考（scrape 配置走反代或 SSH 隧道，不要为此把面板 bind 改成 0.0.0.0）：

```yaml
scrape_configs:
  - job_name: forkpanel
    scheme: https                # 经反代终结 TLS 时
    authorization:
      credentials: "<同 scrape_token>"
    static_configs:
      - targets: ["panel.example.internal:443"]
```

三条边界如实说明：

1. **token 猜解不做独立限流**（面板默认只绑回环；公网暴露按 §2.5 走反代，限速加在反代层）。
   token 比较是常数时间的，不泄露前缀匹配度；请用 ≥ 24 字节随机串。
2. **单项采集失败不报 500**：对应指标降级为 -1（或无样本），由 Prometheus 侧
   `absent()` / 阈值规则兜底——抓取端点自身不能因为 DB 出问题而消失。
3. **与 `/healthz` 分工**：`/healthz` 给 LB / 编排做就绪探针（无鉴权、只回原因码）；
   `/metrics` 给监控系统做持续采集（带鉴权、全量指标）。别混用。

### 5.2.5 依赖安全审计（两端各一个 CI job）

| 端 | 本地命令 | CI | 数据源 |
|---|---|---|---|
| 后端 | `make audit`（需 `cargo install cargo-audit`） | `ci.yml` 独立 `audit` job → `make audit` | RustSec advisory-db（扫 `Cargo.lock`） |
| 前端 | `make audit`（本机无 pnpm 时用 npx 临时调用 pnpm 12.29.0） | `ci.yml` 独立 `audit` job → `make audit` | npm registry audit 端点（扫 `pnpm-lock.yaml`） |

两条纪律：

1. **不进主门禁**：advisory-db 在 GitHub、npm audit 端点也要联网，网络抖动会连带
   拖红 `make check`。两端都拆成独立 job，红了只红这一条，且**不允许**
   `continue-on-error` / `needs: check` / `--ignore*` / `--audit-level` / `--prod` /
   `-D` —— 由后端 `ci/check_audit_wired.py` 钉死（接在 `make guards` 里）。
2. **工具缺失判红，不判跳过**：`ci/check-audit.sh` 找不到 `cargo-audit` 直接
   `exit 1`。仅当联网刷新 advisory-db 失败且错误属网络类时，才回退本地缓存
   `--no-fetch` 重判（本地库由首次 `cargo audit` 生成；cargo-audit 0.22 没有
   `fetch` 子命令）。**缓存要定期联网刷新**，否则新公布的 advisory 不会自动进来。

`.cargo/audit.toml` 里现有 14 条 zstd 豁免是**带理由的例外**（`rust-embed →
include-flate → zstd 0.13`，只解压编译期嵌入的自有前端资源，不接触外部数据流；
上游 `include-flate` 尚无适配 zstd 0.14 的版本）。每条都写明复审条件，按季度复查；
新增豁免必须写清「为什么可忽略 + 何时必须复审」，否则等于关掉门禁。

**2026-11-10 首次真扫结果**：`libsqlite3-sys 0.30.1` 命中
`RUSTSEC-2026-0459`（CVE-2026-119375，SQLite < 3.54.0 在打开「库文件 + 页大小
不同的 sibling `-wal`」时可能返回未初始化的页缓存内存）。该场景与 §5.3 的停机
恢复面板库（可能导入外部 `.db`）相关，故**不用 ignore 放过**，直接把
`rusqlite` 升到 0.41.1 / `libsqlite3-sys` 0.39.1（内嵌 SQLite 3.54.1）修掉。
前端同批修掉 7 条 advisory（vite 6.4.3 → 6.4.6、source-map-js 1.2.1 → 1.2.2、
minimatch 9.0.9 → 11.0.1）。当前两端扫描均 0 漏洞。

### 5.2.6 审计日志的完整性与边界（如实说明）

审计表 `audit_log` 由 SQLite append-only 触发器 + HMAC 哈希链保护，`audit_hash_anchor`
记录链尾，`/api/v1/audit/verify` 可校验是否被删改（2026-12-19 起 `detail_json` 在
唯一写入口 `audit_actor` 统一做敏感键脱敏，口令/token 不会明文落库）。这套机制能发现
"删了几条 / 改了某条 / 尾部截断"，但有一个**已承认的边界**：

> 审计表与锚点表同在一个面板库。若攻击者拿到该库文件的写权限，可同时清空
> `audit_log` 与 `audit_hash_anchor`，把痕迹一并抹掉——同库校验无法防同库抹除。

因此面板库文件与备份目录须保持 `0600` / `0700`、仅面板进程可写（安装脚本已设），
不要把库放到共享可写目录。**高安全场景**可选把审计转发到异地只追加存储（远程
syslog 或 WORM 对象存储），由外部系统保管第二份证据；这属于部署侧加固，面板本身
暂不内置转发器（避免引入新的网络出口与依赖）。

### 5.2.7 备份与审计保留策略（`[db]` / `[audit]` 配置项）

安装默认 `/etc/forkpanel/config.toml` 里以下三项决定「自动备份留几份」与「审计明细
能查多久」。改完需 `sudo systemctl restart panel` 才生效（面板启动时读取，运行期不
热加载）。

| 配置项 | 默认 | 语义 | 超出行为 |
|--------|------|------|---------|
| `[db] backup_keep` | `7` | 每日自动备份（`daily_backup = true` 时）保留份数 | 超出即删最旧一份；`0` 或负数按 `1` 处理（不会把唯一一份删光） |
| `[audit] retention_days` | `90` | 审计明细保留天数 | 超期行由定时任务裁剪；配合 HMAC 哈希链，裁剪是「删最旧」不破坏链尾校验 |
| `[audit] max_rows` | `50000` | 审计表行数硬上限 | 超过即删最旧行直至回到上限之下；与 `retention_days` 谁先到谁生效 |

**备份产物的实际落盘**：`<data_dir>/backups/` 下的 `panel-<ts>.db`（明文）或
`panel-<ts>.db.enc`（加密），以及升级/恢复前的 `pre-restore-<ts>.db` 快照。保留策略
只在**面板进程内**自动备份触发；手动 `panel backup` 产生的产物不受 `backup_keep` 约束
（自己删）。详见 `coverage.md` §备份与恢复 的 `keep_count` 说明。

**审计裁剪的边界**：裁剪由 `prune_audit` 走 `DELETE FROM audit_log` 删最旧行
（先按 `ts < cutoff` 删超期，再按行数上限批量删最旧——`cleanup.rs:89`），裁剪**不**
推进锚点。`rebase_audit_anchor` 只在链尾与锚点一致时不动、不一致时拒绝改写并告警
（`cleanup.rs:134`），故 `/api/v1/audit/verify` 在正常裁剪后仍判 `ok`；但若有人
手动删了 `audit_log` 尾部若干条，下一次定时清理**不会**把锚点合法化成新尾部，
`verify()` 会如实报 `Broken`（保留证据）。被裁掉的明细无法再查，留档需求高时把
`retention_days` 调大并配合 §5.2.6 的异地只追加转发。

### 5.3 停机恢复面板库（runbook，已真机演练）

**适用范围**：`kind=panel` 的备份（面板自身数据库）。

**为什么必须停机**：面板库是面板**运行中**的库。在线覆盖会损坏 SQLite WAL——
写进去的那一刻旧的 WAL 帧还在，两边一对不上就是「库能打开但数据错乱」，
比打不开更难查。所以站点文件与数据库连接可以在 Web 里在线恢复（`kind=site` /
`kind=db` 有完整实现），而面板库只能停机换文件。这不是缺功能，是 SQLite 的硬约束。

> 恢复前先确认：**主密钥 `<data_dir>/master.key` 还在**。它不在备份里（那是它
> 该在的地方），但 SSL 私钥、数据库口令、远端凭据全都靠它解密——丢了它，备份
> 恢复回来也是一堆解不开的密文。
>
> 从 G12 起默认产物是 `.db.enc`（加密容器），**没有主密钥连恢复都开始不了**：
> `restore-db` 会明确告诉你"没有它无法恢复"并列出三条出路，而不是给你一个
> `aes-gcm decrypt` 失败。顺序永远是 **先钥匙，后库**——详见 §4.1.2。

```bash
CFG=/etc/forkpanel/config.toml

# ⓪ 先确认钥匙这一半：副本与在用密钥指纹一致，且真能开锁
panel --config "$CFG" key show
panel --config "$CFG" key check /mnt/usb/forkpanel-master.key

# ① 停服务（systemd 环境下探活 timer 会连着报失败，属预期，恢复后自愈）
systemctl stop panel

# ② 一条命令完成：验产物 → 给当前库留快照 → 原子替换 → 清掉旧 WAL/SHM
panel --config "$CFG" restore-db /path/to/panel-1234567890.db.enc
#    ✅ 产物可恢复：… integrity_check=ok，含 users 表
#    当前库已留快照：/var/lib/forkpanel/backups/pre-restore-<ts>.db
#    ✅ 已恢复：/var/lib/forkpanel/panel.db

# ③ 起来，然后**验证数据真的回来了**——不只是 200
systemctl start panel
curl -fsS http://127.0.0.1:2083/api/v1/version
# 登录进面板，核对站点数 / 用户数 / 最近备份时间与备份时刻一致
# 密文这一半也要验：库里"有口令"不等于"口令解得开"
panel --config "$CFG" key check /mnt/usb/forkpanel-master.key
```

`restore-db` 的四道保护（缺一条都可能把"恢复"变成"二次事故"）：

1. **拒绝在线恢复**：先探测 `server.bind:port` 是否可连接，能连就中止；
   容器里进程名不同、或已确认停机，可加 `--force`。
2. **先验产物**：`integrity_check` + 必须含 `users` 表；坏产物当场失败，
   不会拿它覆盖正在用的库（退出码 1）。
3. **先留当前态快照**：`backups/pre-restore-<ts>.db`，恢复错了还能退回去。
4. **原子替换 + 清 WAL/SHM**：先写同目录临时文件再 `rename`；旧的 `-wal/-shm`
   属于被替换掉的那个库，留着会被回放到新库上——必须一起删。

只接受 `.db` / `.db.enc`：站点 `.tar.gz` 会被明确拒绝（把归档盖到 `panel.db`
上只会得到一个打不开的库）。

**本地盘没了**（机器挂了、盘换了）：只要计划配了远端副本，可以直接从远端取回——

```bash
panel --config "$CFG" restore-db --remote 3            # 取该计划最新的面板库产物
panel --config "$CFG" restore-db --remote 3 --artifact plan3-1700000000.db   # 指定某一版
```

约束与行为：计划必须是 `kind=panel` 且配了远端副本（否则明确报错，不会去连一个
空 URL）；只认 `.db` / `.db.enc`；拉下来的临时副本用完即删——留在临时目录会让
人误以为本地另有一份备份。服务仍在运行时会先被拦下（不会白下一个大文件）。

<details><summary>没有 <code>restore-db</code> 的旧版本（手工步骤）</summary>

```bash
DATA=/var/lib/forkpanel
# 备份当前态——哪怕它已经坏了
cp -a "$DATA/panel.db" "$DATA/panel.db.broken-$(date +%s)"
panel --config "$CFG" verify-backup /path/to/plan1-1234567890.db
# 主库 + WAL + SHM 三个一起换
rm -f "$DATA/panel.db" "$DATA/panel.db-wal" "$DATA/panel.db-shm"
cp /path/to/plan1-1234567890.db "$DATA/panel.db"
chmod 600 "$DATA/panel.db"
```

</details>

**验收标准**（恢复成功的定义）：能登录 + 站点与账号数量、内容与备份时刻一致。
只看 `/api/v1/version` 返回 200 是不够的——那只能证明进程起来了。

### 5.4 数据库连接（`kind=db`）的在线恢复

站点与数据库连接可以在 Web 里直接恢复，但**每个引擎的语义不一样**，运维时按这个表理解：

| 引擎 | 产物 | 恢复动作 | 恢复前快照 |
|---|---|---|---|
| SQLite | `.db` | 文件覆盖 | provider 内 `<库>.bak-<ts>` |
| MySQL | `.sql` | `mysql -e "source …"` | 计划产物目录 `pre-restore-mysql-<ts>.sql`（留最近 3 份） |
| MariaDB | `.sql` | `mariadb -e "source …"` | `pre-restore-mariadb-<ts>.sql`（留最近 3 份） |
| PostgreSQL | `.sql` | `psql -v ON_ERROR_STOP=1 --single-transaction -f …` | 计划产物目录 `pre-restore-pg-<ts>.sql`（留最近 3 份） |
| MongoDB | `.archive`（JSONL） | 面板按集合 `deleteMany` + `insertMany` | `pre-restore-mongodb-<ts>.archive` |
| Redis | `.rdb`（文本快照） | 面板按 key 类型重建 | `pre-restore-redis-<ts>.rdb` |
| SQL Server | 服务端磁盘备份 | `RESTORE DATABASE … WITH REPLACE` | `pre-restore-mssql-<ts>.sql` |
| ClickHouse | `.sql`（仅数据） | `clickhouse-client --multiquery` | `pre-restore-clickhouse-<ts>.sql` |
| Oracle | 不支持 | — | — |

非 SQLite 引擎都依赖本机客户端工具，缺工具时操作按钮置灰；`client_ready` 只表示工具在位，**不代表目标库可达**。Oracle 的 `expdp/impdp` 依赖服务端 `DIRECTORY` 对象与相应权限，面板无法跨环境通用创建，故备份/恢复如实置灰（浏览仍可用）。MongoDB/Redis 采用面板逻辑备份而非原生工具产物，只能由面板自身恢复。SQL Server 的 `BACKUP/RESTORE … TO/FROM DISK` 写在**服务端路径**，要求面板与数据库能访问同一路径。

两条容易踩的坑，都是**静默失败**，看任务状态看不出来：

1. **PSQL 必须开 `ON_ERROR_STOP`**（2026-10-22 真机实证，PG 17.11）。不开时
   `psql -f` 遇错继续往下跑并以 **0** 退出：撞上「关系已存在」后整份 dump 一条都
   没生效，任务却报 `state=ok`，用户在页面上看到的是「恢复成功」，库里一行没变。
   开了之后同一条命令退出码 3、任务正确置 `failed`，并靠 `--single-transaction`
   把改动整体回滚。
2. 配套地，`pg_dump` 必须带 `--clean --if-exists`，产物才会自带"先 DROP 再建"。
   ⚠ **升级后旧产物（无 `--clean`）恢复会明确失败**——这是对的：以前它是"假装
   成功、实际什么都没做"。遇到就重跑一次备份再恢复。

MySQL 侧无需这两个参数：`mysqldump` 默认就带 `DROP TABLE IF EXISTS`，
`mysql` 客户端非 `--force` 模式下遇错即中止（等价 `ON_ERROR_STOP`）——
所以**绝不要**给它加 `--force`。

**验收标准**：恢复完成后**回到库里数一遍行**（`kind=db` 的恢复不会替你验数据）。


**真机演练记录**（2026-10-19，独立实例端口 2091，未碰 dev）：

| 步骤 | 结果 |
|---|---|
| 灌入测试站点 `dr-site` 后备份 | 产物 237,568 B，`integrity_check=ok，含 users 表` |
| 把主库覆写成 50,000 B 随机垃圾 | 服务随后无法正常读库 |
| 按上面 ①~⑤ 换库重启 | `/api/v1/version` 200 |
| 用备份里的账号登录 + 拉站点列表 | HTTP 204 登录成功，`dr-site` 完整回来（domains/root/enabled 均一致） |

> 演练用的备份与坏库都已清理。建议每次大版本升级前照此跑一遍——
> 没演练过的恢复流程，等于没有恢复流程。

## 6. 升级与卸载

```bash
# 升级（面板自带：下载 → 验签 → 失败自动回滚；保留配置与数据）
sudo panel upgrade
# 只检查是否有新版本：sudo panel upgrade --check
# 源码 / 离线：sudo bash get-panel.sh

# 卸载（二进制自带，任何目录都能跑）
sudo panel uninstall
```

> **Web 端「执行升级」默认开启**：右上角版本号与设置页「面板维护」都能触发。升级会替换
> root 二进制并重启，仅 owner 看得到按钮，且必须输入确认词 `UPGRADE`；执行体由
> `systemd-run --unit=panel-upgrade` 在独立 cgroup 里跑，签名验签失败或判活失败会自动回滚。
> 不希望暴露 Web 入口时，在 `config.toml` 显式写 `[danger] disable_web_upgrade = true` 并重启面板。
> 老配置里的 `allow_web_upgrade = false` 是**已废弃**字段（由老模板写入），装上新版后不再生效；
> 这样存量实例无需手改配置就能用上 Web 升级。启动时若仍读到该旧值会打印一行迁移提示。
> 命令行 `panel upgrade` 不受此开关影响——包括面板内嵌终端（会自动委托给独立单元执行），
> 也是网络中断时唯一可靠的恢复路径，所以**不要**因为有了 Web 升级就关掉 SSH。
> 升级重启后若库中仍无 owner，升级输出会打印当前一次性初始化码及取码/重生成命令；
> 已初始化则不会打印。Web 侧始终没有取码端点（见 §2.2）。

卸载保留 `/var/lib/forkpanel`、`/etc/forkpanel`、`/var/log/forkpanel`（含账号与数据），确认后自行删除。
源码树里的 `deploy/uninstall.sh` 是同一实现的薄包装（有二进制时直接 `exec panel uninstall`），仅供习惯相对路径的人使用。

---

## 7. schema 升级与回滚（单实例约束）

### 7.1 只有前向迁移，**没有 down migration**

`panel-db/migrate.rs` 的 `MIGRATIONS` 是纯前向数组（当前 `LATEST = 51`；
**以该常量为准**，新增迁移后须同步本处数字），`schema_migrations` 只记录已应用
版本与校验和。下列破坏性变更使旧二进制无法在同一库上工作：

| 版本 | 动作 | 后果 |
|---|---|---|
| `025_server_notes.sql` | 建 `server_notes` 后 `DROP TABLE server_note` | 旧码仍按 `server_note` 查，表已不存在 |
| `029_drop_api_tokens.sql` | `DROP TABLE IF EXISTS api_tokens` | 零引用的表被删除，旧码若有引用即失败 |
| `040_quick_commands_drop_label.sql` | `DELETE` 去重后 `DROP COLUMN label`（唯一锚点 label→cmd） | 旧码若 SELECT/INSERT `label` 列报 `no such column` |
| `046_db_connections_drop_tls_mode.sql` | `DROP COLUMN tls_mode`（死字段下线） | 旧码若 SELECT/INSERT `tls_mode` 列报 `no such column` |

另有一个**非破坏性但后向不兼容**的变更（不丢数据，但旧码的某条路径会失败）：

| 版本 | 动作 | 后果 |
|---|---|---|
| `030_audit_append_only.sql` | 建 `_audit_permit` 令牌表 + `audit_log` append-only 触发器（UPDATE 全禁，DELETE 须持令牌） | 旧二进制的 `prune_audit` 没有令牌逻辑，清理任务每次执行报 `audit_log is append-only`；其余读写正常 |

> 非破坏性的数据清理迁移（如 `012_task_idempotency.sql` 去重 `task_runs` 并删临时表
> `_dup_task_ids`）不在此表：它不改变 schema，旧码读新库正常。判据是「旧码能否在
> 新 schema 上工作」，不是「迁移里有没有 DELETE/DROP」。

因此**回滚 = 整库还原 + 换回旧二进制**，不是「跑一条 down SQL」。项目不为已删数据
硬写反向脚本（那会造出「表结构回来了、数据没了」的假回退）。

### 7.2 升级前自动一致快照

`serve` / `panel migrate` / `panel init` 在 `migrate::apply` 之前调用
`snapshot_before_migrate`：仅当 `0 < current < LATEST` 时用 `VACUUM INTO`
写一份升级前的一致快照到 `<data_dir>/backups/pre-migrate-v<旧>-to-v<新>-<ts>.db`（版本号取自 `migrate::LATEST`，不硬编码），
保留最近 5 份。全新库与版本已最新时零额外 IO（冷启动预算不受影响）。
快照失败会**阻断升级**——没有回退锚点就不把 schema 推到不可回退的位置。

### 7.3 回滚 runbook

```bash
# 1) 停服（务必先停：否则旧二进制与新库仍在互相写）
sudo systemctl stop panel
# 2) 找到升级前快照（按时间选升级那一刻的那份）
ls -lt /var/lib/forkpanel/backups/pre-migrate-*.db
# 3) 还原（会先验产物、给当前库留 pre-restore 快照、原子替换、清 WAL/SHM）
sudo panel restore-db /var/lib/forkpanel/backups/pre-migrate-v28-to-v29-<ts>.db
# 4) 换回旧版本二进制，再起服务
sudo cp /path/to/old/panel /usr/local/bin/panel && sudo systemctl start panel
# 5) 验收：能登录 + 站点/用户数量与升级前一致 + panel doctor 的 integrity_check=ok
```

> ⚠ 回滚演练需两个真实不同版本的二进制才能完整验证「旧码 + 旧库」。当前仓库
> 只保留一个版本产物，该组合的端到端演练仍列在上线验收清单（见
> `high-risk-acceptance-runbook.md`）。已有 `panel restore-db` 的真机恢复演练可证明
> 「库能被完整换回」，但不能替代「旧二进制能读它」的验证。

### 7.4 单实例与并发迁移硬护栏

`serve` / `panel migrate` / `panel init` 启动即抢 `<data_dir>/panel.lock` 的
`flock(LOCK_EX | LOCK_NB)`，持有到进程退出；抢不到会带持有者 PID 明确报错退出。
这同时挡住三类事故：并发跑 DDL（`table already exists` / `database is locked`）、
双实例各跑一遍备份 / 证书续期 / 清理、以及内存状态各持一份。
flock 由内核持有，进程被 SIGKILL 后自动释放，不留陈旧 pid 文件。

单实例是**已知设计限制**（`docs/design-multi-node.md` 标注设计稿未实施）；
多节点方案需先引入 leader 选举与共享存储，不能靠放宽这把锁实现。

## 8. 故障排查

| 现象 | 原因与处理 |
|---|---|
| 看不到令牌横幅 | 库中已有 owner（走登录）；或横幅在更早的日志里，`journalctl -u panel --no-pager \| grep 令牌` |
| 提示令牌无效/过期 | 令牌 30 分钟有效且用过即焚：`systemctl restart panel` 重新生成 |
| 提交弱口令后进不去 | 已按次序修复（校验先行、令牌最后消费）；若仍出现请查版本 |
| 端口占用 `Address already in use` | 有残留进程：`ss -ltnp \| grep <实际端口>` 后停用旧实例 |
| 远程打不开 | 先确认隧道已建立，且访问的是本机 `127.0.0.1:2083` |
| `check_data_dir` 失败 | 数据目录不存在，先建目录再 `serve` |
