# ForkPanel 分发与安装

ForkPanel 以**单一静态二进制 + 一键安装器**的形式分发。用户无需安装 Rust 工具链或拿源码编译，一行命令即可装好。

## 安装（最新稳定版）

```bash
# 两步法（推荐）：先把脚本下载到本地，确认完整再执行，避免管道中途断流半执行
TAG=v0.1.0
wget -O get-panel.sh https://raw.githubusercontent.com/crudguy/forkpanel-backend/$TAG/deploy/get-panel.sh
# curl 备选：curl -fSL --retry 5 --retry-delay 2 -o get-panel.sh <同一 URL>
sudo bash get-panel.sh
```

> 若 `raw.githubusercontent.com` 持续掉线（中国大陆常见）：可用代理 `https_proxy=http://<代理>:port wget -O get-panel.sh <同 URL>` 下载，
> 或把仓库导入 Gitee 等国内镜像后从镜像拉脚本。脚本到手后，其内部二进制下载已支持 `PANEL_MIRRORS` / 代理（见下文"切换到自建 / 镜像源"），全链路即稳。

安装器会：检测架构（amd64/arm64）→ 从 GitHub Releases 下载对应 tarball → **用内嵌 ed25519 公钥验签** → 验过才解包 → 执行 `install.sh`（建目录、随机端口、systemd 单元、外部探活）。安装前打印一次影响摘要（不阻塞、不等确认），装完按运行态给出初始化 / 登录的下一步。

> 需要 root（面板要管理系统服务/防火墙）。请 `sudo` 或 root 执行。

> **一律用 `bash` 执行**（`sudo bash get-panel.sh`）：安装器与 tarball 内的 `install.sh`
> 都是 bash 脚本（数组 / here-string / 端口随机化的 `RANDOM`）。`/bin/sh=dash` 的发行版
> 用 `sh` 调用会语法失败，或让端口随机化失效；两个脚本开头都有 `BASH_VERSION` 自检，
> 用错解释器会当场提示，不会留下半装状态。

## 安装指定版本

```bash
# 两步法：TAG 钉死取脚本的版本（信任根），PANEL_VERSION 只影响执行时下载的二进制
TAG=v0.1.0
wget -O get-panel.sh https://raw.githubusercontent.com/crudguy/forkpanel-backend/$TAG/deploy/get-panel.sh
PANEL_VERSION=0.1.0 sudo -E bash get-panel.sh
```

## 仅下载验签、不安装（调试 / 审计）

```bash
# 两步法：先下载，再传 --no-install 仅验签不安装
TAG=v0.1.0
wget -O get-panel.sh https://raw.githubusercontent.com/crudguy/forkpanel-backend/$TAG/deploy/get-panel.sh
sudo bash get-panel.sh --no-install
```
产物留在临时目录（脚本会打印路径），不触动系统。

## 下载进度与断点续传

安装器在**交互终端**（tty）里会显示下载进度，非交互（CI / 管道 / `sudo` 捕获输出）时保持静默：

- **进度条（带 ETA）**：`curl` 走自带进度仪表（百分比 + 剩余时间），`wget` 去掉 `-q` 同样带 ETA。
- **断点续传**：下载被打断（断网 / 断电 / Ctrl-C）后，重跑 `sudo bash get-panel.sh` 会**从断点继续**，
  无需从头下载。半成品按"来源 URL"分别缓存，只有同一 URL 才续传、换源自动避让；装完 / 验签失败
  / 全部源失败即清理，**不按时间堆积**。
- **缓存目录**：默认 `~/.cache/forkpanel-install`（root 为 `/root/.cache/forkpanel-install`），可用
  `PANEL_CACHE_DIR` 覆盖。该目录跨重启仍落盘，断点续传不受影响。
- **`latest` 与指定版本**：默认 `latest` 的"最新版"内容可能漂移，故每次全新下载；指定
  `PANEL_VERSION` 时 URL 稳定，才允许续传。

```bash
# 覆盖续传缓存目录（可选）
PANEL_CACHE_DIR=/data/forkpanel-cache sudo -E bash get-panel.sh
```

## 切换到自建 / 镜像源

默认源是 GitHub Releases。若想走自建源（如 `releases.forkpanel.dev`）或镜像：

```bash
# 两步法：先下载钉死版本 tag（$TAG）的脚本，执行时切到自建/镜像源
TAG=v0.1.0
wget -O get-panel.sh https://raw.githubusercontent.com/crudguy/forkpanel-backend/$TAG/deploy/get-panel.sh
PANEL_RELEASE_BASE=https://releases.forkpanel.dev sudo -E bash get-panel.sh
```

## 更新

二选一：

- **面板自带**（装好之后，推荐）：`sudo panel upgrade` —— 下载签名 tarball、用内嵌公钥
  验签、调用包内 install.sh；失败自动回滚旧二进制。`sudo panel upgrade --check` 只检查
  有没有新版本，不下载。
- **重跑安装器**：`sudo bash get-panel.sh` —— 下载 + 验签 + 覆盖二进制。

两种方式都**不会覆盖** `/etc/forkpanel/config.toml`（端口等保留）。

## 卸载

```bash
sudo panel uninstall        # 等价于 /usr/local/bin/panel --config /etc/forkpanel/config.toml uninstall
# 源码树里另有 deploy/uninstall.sh：有二进制时直接 exec 上面的命令，不是第二套实现
```
卸载保留数据与配置；如需彻底清除 `/var/lib/forkpanel`、`/var/log/forkpanel`、`/etc/forkpanel` 请手动删除。

## 安全模型（务必读完）

- 每个 tarball 都用 **ed25519 私钥**签名（`.sig`），安装器**先验签后执行**，签名不过绝不会运行任何文件。

### 密钥策略：固定一对，长期复用，**不是**每次发版都换

- **生成一次，长期用**。私钥保密、公钥嵌进 `get-panel.sh` 随安装器分发到用户机器。
  如果每次发版都换密钥，用户机器上的安装器还是旧公钥，新签的包就验不过——所以密钥必须稳定。
- **只有两种情况才需要换（密钥轮转）**：
  1. **私钥泄露**（最严重）：必须立即换，并通知用户「旧公钥作废、请重新拉取安装器」；
  2. **主动定期轮转**（安全好习惯，如每年一次）。
- 正常发版**不要**换密钥，沿用同一对即可。

> ⚠ 轮换后，此前已发布的 Release 资产仍由**旧私钥**签名，新公钥验不过——
> 用户必须钉到轮换后重新发版的 tag（见「安装指定版本」），并重新拉取安装器。
> 这也是宣发一律钉死版本 tag、不从 `main` 实时取脚本的原因之一。
>
> **覆盖同 tag 发版时更要注意**：本次是强移 `v0.1.0` tag 到新 commit 并重跑流水线，
> 资产被同名覆盖，但**已经下载到用户机器上的旧安装器（内嵌旧公钥）和旧 tarball 缓存
> 不会自动更新**。用户必须重新按两步法拉取 `$TAG/deploy/get-panel.sh`，并清理
> `PANEL_CACHE_DIR`（默认 `~/.cache/forkpanel-install`）里的旧缓存；否则验签会失败。
> 宣发必须明确说明「同一版本号内容已替换」，不要只说升级。

### 首次发布前：生成并配置正式密钥（一次性）

> ⚠ **私钥必须由维护者本地生成并自行保管，绝不能经 AI / 脚本 / 仓库传输或落盘到非私密处。**
> 下面是维护者本机执行的命令（AI 不代生成）：

1. 生成密钥对（私钥权限锁 600，绝不入库）：
   `openssl genpkey -algorithm ed25519 -out release.key && chmod 600 release.key`
2. 提取公钥：`openssl pkey -in release.key -pubout`
3. 把公钥（上一步输出）替换进 `deploy/get-panel.sh` 的 `RELEASE_PUBKEY`（那段 PEM 块）。
   公钥是公开的，可交给协助者代替换，不含秘密。
4. 私钥 `release.key` 的**全部内容**（含 `-----BEGIN/END-----` 与换行）原样粘贴为
   GitHub repo secret **`PANEL_RELEASE_KEY`**（GitHub secret 支持多行；release.yml 会还原成文件）。

### 仓库内公钥的身份：由发版流水线证明，不靠文档断言

> 本节取代此前「演示密钥的用途」的说法。历史文档曾把仓库内现存的
> `RELEASE_PUBKEY` 描述为「演示密钥」，而安装器注释又称它「并非占位演示密钥」，
> 两处自相矛盾 —— 靠人判断密钥身份本身就是风险。

- **三处公钥是同一把**：`deploy/get-panel.sh` 内嵌 PEM、`deploy/release-pubkey.pub`
  （`panel upgrade` 用 `include_str!` 引用）、`deploy/mirror-sync.sh` 内嵌 PEM；
  更换密钥时还须同步第 4 处 `PANEL_RELEASE_KEY` 私钥（见下）。两个守卫
  `ci/check-docs-consistency.sh` 与 `ci/verify-release-assets.sh` 逐字节比对三处，
  任一处漂移即判红——轮换时不必手工核对第三处。
- **唯一信任根是 GitHub repo secret `PANEL_RELEASE_KEY`**（ed25519 私钥）。
- **每次发版自动证明匹配**：`release.yml` 在上传 Release **之前**调用
  `ci/verify-release-assets.sh`，用**安装器内嵌的那把公钥**（不是从私钥导出的公钥）
  对双架构 tarball 逐份跑与用户侧完全相同的 `openssl dgst -verify`，并校验
  `SHA256SUMS`。若 secret 私钥与内嵌公钥不匹配、产物被篡改、架构缺失或摘要不符，
  发版**当场失败**，不会把用户验不过的资产发出去。
- ⚠ 但流水线回验**不能证明私钥从未外泄**。若维护者无法确认当前 secret 对应私钥
  的保管历史（例如曾在本机明文留存、经协作环节传递），仍必须按上一节
  「首次发布前：生成并配置正式密钥」重新生成并轮换：三处同步公钥（并轮换私钥）、重新发版、
  替换历史 Release 资产、对外公布公钥指纹。这一步需要维护者本人执行，
  AI / 脚本不代生成私钥。

### 密钥分配模型（用户视角）：用户不需要、也不应该生成任何密钥

- **私钥只在你（发布者）手里**：存于 GitHub secret `PANEL_RELEASE_KEY`，仅用于给每次
  发布的 tarball 签名。**用户永远拿不到、也不需要这个私钥**。
- **公钥对所有用户公开且共享**：已内嵌进 `get-panel.sh`，随安装器分发给每一个下载者。
  用户按两步法（先把脚本下载到本地、确认完整，再本地执行）运行安装器时，
  脚本自动用内嵌公钥验证下载的 tarball 是否由你的私钥签出。
- **用户不生成任何密钥**：安装全程只跑本地那份脚本，验签对用户透明、无需任何操作。
  ⚠ 不要从 `main` 分支实时 `curl | sh`：验签公钥就内嵌在被取回的脚本里，
  脚本被替换即可连公钥一起替换，验签的信任起点会被绕过；请钉死版本 URL。
- ⚠ 这与「用户登录面板的账号」是两回事：
  - ed25519 密钥 = **发布者签名 / 用户验源**，解决「软件是不是你发的、有没有被改」；
  - 面板 owner/admin 账号 = **用户身份认证**，是面板启动后由首启向导/引导令牌创建的，
    属于运行期，与分发密钥无关。
- 类比：如同软件作者的代码签名证书——作者持私钥签软件，用户用公开公钥/证书验证，
  **用户不需要自己的证书**。这里是「一方签名、多方验证」的发布模型，不是「每用户一对」模型。

## 发布流程（维护者）

1. 本地提交、push `main`；确认 CI（门禁 + 测试）全绿。
2. 确保 `get-panel.sh` 已是正式公钥（见上）。
3. 打 tag 触发发版：`git tag v0.1.0 && git push origin v0.1.0`
   ⚠ 打 tag 的 push **不会**触发 `ci.yml`（`ci.yml` 只绑 `main` 分支）。所以发版前的质量兜底完全由 `release.yml` 内置的 `make check` 承担——它必须留在发布链最前面，不能省。
4. GitHub Actions `Release` workflow 自动跑完整条链：**`make check`（门禁 + 全量测试）**
   → 构建（前端 + 后端 musl 静态）→ 签名 → 生成 `SHA256SUMS` → **用安装器内嵌公钥回验**
   → **产物新鲜度**（mtime ≥ 本次构建开始）→ **上传为草稿 Release** → **发布后冒烟**
   → **冒烟通过才转正**。任何一步失败都不会让坏包对用户可见。
5. 在 GitHub Releases 页面复核资产（`*.tar.gz` / `*.tar.gz.sig` / `SHA256SUMS`），必要时编辑发布说明。

### 发布后冒烟与自动回滚

上传是**先落草稿**（`draft: true`）——此刻用户看不到这个 Release。之后
`ci/release-smoke.sh` 把刚上传的资产**下载回来**再验一遍：

| 判据 | 为什么「上传前那一轮」看不见 |
|---|---|
| Release 上恰好 5 个资产 | `files:` 列表漏写某项时，本地 `dist/` 仍然齐全 |
| `sha256sum -c` 通过 | 上传中断会产生 0 字节资产 |
| 两个 `.sig` 用**仓库内嵌公钥**验过 | 上传损坏，或资产被替换 |
| `panel --version` 输出 == tag 版本 | `Cargo.toml` 版本对齐失败，用户看到的版本号是旧的 |
| 双架构正确 + 静态链接 | amd64 包冒充 arm64（构建缓存跳过了某个 target） |

- **冒烟通过** → `gh release edit --draft=false` 转正。这是整条链里**唯一**让用户可见的动作。
- **冒烟失败** → Release 停在草稿（job 红），修好后重跑 workflow 即可（幂等）。

为什么回滚是「按回 draft」而不是「删除 Release」：草稿用户不可见，等价于撤销发布，但
① 不丢已上传资产（便于人工排查）② 不需要第二次网络写操作（删除失败会留可见窗口期）
③ 重跑时 `softprops/action-gh-release` 更新同一 Release，不会产生孤儿资产。

**本地 `dist/` 不是发布来源。** `build-static.sh` 的 `OUT="dist"` 让它落在仓库根下的
`dist/`（更早的 `deploy/dist/` 已废弃，那里的残留包正是评审看到的「比源码旧 5 天」）。
两个位置都进 `.gitignore`，只用于本地安装测试。`ci/check_release_artifacts.sh`
（已接 `make guards`）在目录里出现任何 `panel-linux-*.tar.gz` 时校验「双架构 + `.sig`
非空 + `SHA256SUMS` 逐行可验」——**「一个包都没有」视为未构建而跳过，「做了一半」判红**，
防止有人拿半个月前的残缺产物去装。正式产物一律由 tag 触发的 CI 产出。

### 需要的 Secrets

| Secret | 用途 |
|---|---|
| `FRONTEND_REPO_TOKEN` | 拉取前端仓 `crudguy/forkpanel-frontend`（**已公开，可不配**；若改回私有则必须配 PAT） |
| `PANEL_RELEASE_KEY` | ed25519 签名私钥 PEM（发版签名用，**绝不入库**） |

**配置入口（图形界面）**：仓库页面 → `Settings`（注意是**仓库**的 Settings，不是你 GitHub 个人账户设置）→ 左侧 `Secrets and variables` → `Actions` → `New repository secret`。`FRONTEND_REPO_TOKEN` 也已在同一页面。

**配置内容注意**：`PANEL_RELEASE_KEY` 的值是私钥文件 `release.key` 的**全部内容**（含 `-----BEGIN/END PRIVATE KEY-----` 与中间 base64 行及换行），必须原样、多行粘贴。保存后 GitHub 不再显示明文，粘贴务必准确。

**更快的方式（避免多行私钥复制出错）**：本机装了 GitHub CLI 且已 `gh auth login` 后，直接在仓库目录或显式 `--repo` 执行：
```bash
gh secret set PANEL_RELEASE_KEY < release.key
```

> ⚠ 私钥由维护者本地生成并自行保管（见上文安全模型），**不要**把私钥内容贴给 AI 或他人代配；上面的 `gh` 命令是你本机对自己仓库执行。

## 资产命名约定

`build-static.sh` 产出固定名 `panel-linux-{amd64,arm64}.tar.gz(.sig)`，`get-panel.sh` 按此名下载——**两边必须保持一致**，改名需同步改两处。

## 前端如何分发：编进后端二进制，**不分开发布**

- 分发的只有**后端**产物（`panel-linux-*.tar.gz`）。**前端不单独分发**、也没有独立 release。
- 原因：前端构建产物 `web/dist/` 被 `rust-embed`（`crates/panel-cli/src/embed.rs` 的
  `#[folder = "../../web/dist"]`）**编译期内嵌**进 `panel` 二进制，`web/dist/` 本身被
  `.gitignore` 忽略、不入库。用户装一个二进制即可得到完整 UI，无需额外下载前端。
- 发版时 `release.yml` 自动完成：`检出前端仓 → pnpm build → rm -rf web/dist/* &&
  cp -a 前端dist/. → touch embed.rs → cargo 静态编译`，所以**前后端版本天然绑定**，
  打一个 tag 同时冻结两端。
- 推论：只给后端打 tag 就够；但前端仓必须先有对应提交（`release.yml` 拉的是其默认分支
  最新代码）。想发「前端某特定提交」的版本，需先把该提交合入前端默认分支。
