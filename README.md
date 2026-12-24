# ForkPanel（叉叉面板）· 轻量 Linux 服务器管理面板 · 后端

**技术栈**：Rust（edition 2021，MSRV 1.98，工具链锁 1.100.1）+ axum + rusqlite（SQLite / WAL）+ tokio
**形态**：单文件静态二进制（musl），编译期内嵌前端产物，运行期无 Node / 无外部服务依赖，面向单机低配 Linux VPS
**配套前端**：[forkpanel-frontend](https://github.com/crudguy/forkpanel-frontend)（独立仓库）

---

## 安装（一键，无需编译）

在以 root / sudo 执行的 Linux 机器上：

```bash
# 两步法（推荐，比 curl | sh 更稳）：先把脚本下到本地，确认完整再执行
# —— 避免管道中途断流让 sh 只执行到半截脚本（留下脏状态）；wget 自带重试+续传
# 钉死版本 tag：脚本内嵌验签公钥，取脚本即取信任根，不要用 main 分支实时版
TAG=v0.1.0
wget -O get-panel.sh https://raw.githubusercontent.com/crudguy/forkpanel-backend/$TAG/deploy/get-panel.sh
# 没有 wget 时：curl -fSL --retry 5 --retry-delay 2 -o get-panel.sh <同一 URL>
sudo bash get-panel.sh
```

装完按安装输出末尾的「下一步」块完成初始化：浏览器打开 `http://127.0.0.1:<端口>` 会
**自动进入首启向导**，令牌在服务器本地从 `<data_dir>/bootstrap.token`（root-only，0600）
读取，也可 `journalctl -u panel -n 50 --no-pager` 查看。安装输出不打印令牌本身。

> 安装器与 `install.sh` 都必须用 **bash** 执行：`/bin/sh=dash` 的发行版用 `sh` 调用
> 会语法失败或让随机端口失效（dash 下 `RANDOM` 不可用，端口会静默钉成 10000），
> 脚本开头的解释器自检会当场给出提示。

> **下载进度与断点续传**：交互终端下安装器显示**下载进度（百分比 + ETA）**；中途断网 /
> 断电 / Ctrl-C 后重跑 `sudo bash get-panel.sh` 即**从断点继续**。半成品按来源 URL
> 分别缓存在 `~/.cache/forkpanel-install`（root 为 `/root/.cache/forkpanel-install`），
> 可用 `PANEL_CACHE_DIR` 覆盖；换源自动避让，不会跨源拼接；下载完成 / 验签失败 / 全部源
> 失败即清理。仅 `PANEL_VERSION` 指定版本才续传，`latest`（默认）每次全新下载，避免
> “最新版”内容漂移错位。

> 安装器按架构（amd64 / arm64）下载**静态二进制**、**校验 ed25519 签名**（验不过绝不执行）、
> 落 systemd 单元与开机自启，并随机分配一个 ≥10000 的端口避开扫描。
> 详细说明（指定版本 / 切镜像源 / 升级 / 卸载 / 安装足迹）：[docs/distribution.md](docs/distribution.md)、
> [docs/install-footprint.md](docs/install-footprint.md)。

**支持**：Linux + systemd（Debian / Ubuntu / CentOS / Rocky / Alma 等）；架构 amd64 / arm64
（发布产物是 musl 静态二进制，不依赖 glibc）。一键安装器硬校验 `systemctl`，Alpine 这类
非 systemd 发行版装不了它——可自行取二进制后用 `panel serve --config` 接入自己的进程管理器
（日志改为打到启动终端）。

面板默认只监听 `127.0.0.1`，远程请用 SSH 隧道：`ssh -L <端口>:127.0.0.1:<端口> user@server`。
确需公网访问时走受支持入口：`panel expose --public`（公网 IP + 端口）或
`panel expose -d <域名> -a <来源CIDR> [--acme --email <邮箱>]`（nginx 反代 + 白名单 + HTTPS）。

## 从源码构建

两仓都要有，且前端产物必须落到后端仓的固定相对位置（`crates/panel-cli/src/embed.rs`
里写死 `#[folder = "../../web/dist"]`，即 `<后端仓>/web/dist`，编译期由 `rust-embed` 内嵌）：

```bash
git clone https://github.com/crudguy/forkpanel-backend.git
git clone https://github.com/crudguy/forkpanel-frontend.git forkpanel-frontend

# 1) 构建前端。pnpm build 末尾的 scripts/sync-embed.mjs 会自动同步到
#    ../forkpanel-backend/web/dist（两仓需为同级目录）
cd forkpanel-frontend
pnpm install --frozen-lockfile
pnpm build

# 2) 强制重新嵌入并构建后端
cd ../forkpanel-backend
touch crates/panel-cli/src/embed.rs
cargo build --release --bin panel
```

`make release` 额外要求 `cargo-zigbuild` / `zig` / `sccache`，产出 x86_64 与 aarch64
两份 musl 静态二进制；打包与签名走 `./deploy/build-static.sh <版本> [签名私钥]`。
完整步骤与常见坑：[docs/building-from-source.md](docs/building-from-source.md)。

---

## 换仓库 / 自建分发（迁移到新 GitHub 组织或 fork）

> 两仓在 CI 里按**固定 `owner/repo`** 检出，安装器与 `panel upgrade` 又把下载源
> 硬编码成字符串；换仓库**不只是改 git remote**。Actions secrets 也不会随 fork
> 或新建仓库继承，必须在目标仓重新配置。

### 1. 先定两件事

1. **签名密钥**：沿用现密钥（把私钥从安全备份恢复到新仓 secret，公钥三处都不用动），
   或轮换（见第 4 节）。
2. **可见性**：两仓都公开时，`FRONTEND_REPO_TOKEN` 可不配（用 `github.token` 兜底）；
   任一仓改回私有，就要在**对方仓**配一个有读取权限的 PAT。

### 2. 代码中的硬编码替换清单

下文统一用 `<OWNER>/<REPO>` 占位。

**后端仓**

| 位置 | 改什么 |
|---|---|
| `.github/workflows/ci.yml` | `repository: crudguy/forkpanel-frontend` → 新前端仓（仍按 pin 检出） |
| `.github/workflows/release.yml` | 同上；文件头注释里的安装 URL 一并改 |
| `ci/frontend-pin.txt` | 新前端仓的配套提交 SHA（40 位），发版/CI 按它检出 |
| `deploy/get-panel.sh` | `GITHUB_BASE` 两处（latest / 指定版本）与文件头示例 URL |
| `deploy/mirror-sync.sh` | `PANEL_RELEASE_BASE` 默认值两处 |
| `crates/panel-cli/src/upgrade.rs` | `DEFAULT_BASE`、`API_LATEST` 两个常量 |
| `crates/panel-api/src/routes/system.rs` | 最新版本检查用的 `api.github.com/repos/...` URL |
| `crates/panel-cli/src/main.rs` | `upgrade` 帮助文案里的示例 URL |
| `ci/check_release_verify_wired.py` | `BAD_URL` 负向判据（它专门抓「从 main 实时取脚本」，旧路径不更新就永远抓不到新泄露） |
| `README.md`、`docs/deployment.md`、`docs/building-from-source.md`、`docs/distribution.md` | 所有安装 / 克隆 URL |

**前端仓**

| 位置 | 改什么 |
|---|---|
| `.github/workflows/ci.yml` | `repository: crudguy/forkpanel-backend` → 新后端仓；若后端私有，再加 `token: ${{ secrets.BACKEND_REPO_TOKEN }}` |
| `scripts/check-cross-repo-paths.mjs` | 断言 CI 检出后端仓的那条 `repository:` 正则（不改会假红） |
| `README.md` | 指向后端仓的链接 |

改完用这条命令复查残留（**两仓都要扫**；输出应为空，`check_release_verify_wired.py`
里的负向判据本身是一条 `BAD_URL`，属预期命中）：

```bash
grep -RInE 'crudguy/(forkpanel-backend|forkpanel-frontend)' \
  forkpanel-backend forkpanel-frontend \
  --exclude-dir=.git --exclude-dir=target --exclude-dir=dist --exclude-dir=node_modules
```

> 若本地根目录留有 `get-panel.sh` 副本（不在 `deploy/` 下，按约定不入库），换仓后直接删掉，
> 从新 `deploy/get-panel.sh` 重新取即可，别把它当成事实源去改。

### 3. GitHub 仓库设置与 Secrets

**Secrets 属于仓库，不属于组织，也不会被 fork 继承。**

| 仓 | Secret | 是否必需 | 用途 |
|---|---|---|---|
| 后端 | `PANEL_RELEASE_KEY` | **必需** | ed25519 私钥 PEM，给 tarball 签名；绝不入库 |
| 后端 | `FRONTEND_REPO_TOKEN` | 两仓公开时可省 | 私有前端仓的读取 PAT |
| 前端 | `BACKEND_REPO_TOKEN` | 后端私有时必需 | 私有后端仓的读取 PAT（同时要改前端 CI 的 checkout） |
| 两仓 | `GITHUB_TOKEN` | 无需配置 | GitHub 自动注入；后端 `release.yml` 已有 `contents: write` |

**命令行**（已 `gh auth login`，避免多行私钥粘贴出错）：

```bash
gh secret set PANEL_RELEASE_KEY -R <OWNER>/forkpanel-backend < /path/to/release.key
gh secret set FRONTEND_REPO_TOKEN -R <OWNER>/forkpanel-backend < /path/to/pat.txt
gh secret set BACKEND_REPO_TOKEN  -R <OWNER>/forkpanel-frontend < /path/to/pat.txt
gh secret list -R <OWNER>/forkpanel-backend
```

### 4. 签名密钥：位置与轮换

- **沿用旧密钥**：私钥恢复到新后端仓 secret 即可；三处公钥
  （`deploy/get-panel.sh` 的 `RELEASE_PUBKEY`、`deploy/release-pubkey.pub`、
  `deploy/mirror-sync.sh` 内嵌 PEM）保持原样。
- **轮换密钥**（私钥泄露或无法确认保管历史时）：生成新对后同步**上面三处公钥**
  （漏改任一处，发版前就会被守卫逐字节比对判红），再把新私钥写进 secret：

```bash
openssl genpkey -algorithm ed25519 -out release.key && chmod 600 release.key
openssl pkey -in release.key -pubout
gh secret set PANEL_RELEASE_KEY -R <OWNER>/forkpanel-backend < release.key
```

  `ci/check-docs-consistency.sh` 与 `ci/verify-release-assets.sh` 会逐字节比对三处公钥；
  `deploy/release-pubkey.pub` 由 `panel upgrade` 以 `include_str!` 内嵌，改它必须重新构建二进制。
  轮换后需重发版本并替换历史 Release 资产，否则旧包仍由旧私钥签名。

### 5. 推送顺序与发版步骤

**跨仓版本是单向 pin：后端 CI / Release 按 `ci/frontend-pin.txt` 检出前端提交**
（不是前端 `main` 的移动靶）。这保证“后端某个提交内嵌的前端产物”可复现；前端 CI
则直接读后端 `main`，只用于跨仓源码守卫。

因此常规顺序是：

```bash
# ① 前端仓
git push origin main

# ② 后端仓：把 pin 指到刚推的前端提交，再连同本次后端改动一起提交
git -C ../forkpanel-frontend rev-parse HEAD > ci/frontend-pin.txt
git add ci/frontend-pin.txt
git commit -m 'chore(ci): 同步前端 pin'
git push origin main
```

例外：若前端改动新增/修改了**读取后端新文件的跨仓守卫**（例如
`scripts/check-expose-acme.mjs`），前端 CI 需要先看到新后端树，应先推后端、再推前端，
最后在后端更新 pin（pin 指向前端配套提交）。判断方法：看前端改动是否碰了
`scripts/check-*.mjs` 中经 `backend-root.mjs` 读后端源码的守卫。

两仓 Actions 全绿后，**只在后端仓打 tag**（前端没有 Release workflow）：

```bash
git tag -a v0.1.0 -m 'ForkPanel v0.1.0'
git push origin v0.1.0
```

也可以在后端仓 `Actions → Release → Run workflow` 手动填 `version`（如 `0.1.0`），
workflow 会自动补 `v` 前缀。`release.yml` 的链路是：
按 pin 检出两仓 → 构建前端 → 同步 `web/dist` → `make check` → 版本对齐 → 构建双架构
→ 签名 → `SHA256SUMS` → **用安装器内嵌公钥回验** → 上传草稿 → 发布后冒烟（验下载回来的资产）
→ 转正；任一步失败都回滚为 draft。`tag` 的 push 不触发 `ci.yml`，因此 release 内部
会先跑一遍 `make check`。

**版本规则**：`vMAJOR.MINOR.PATCH`（如 `v0.1.0`）；tag 含 `-`（如 `v0.2.0-rc1`）自动标预发布。
`Cargo.toml` 的版本在构建时被替换成 tag 版本（不提交），`/api/v1/version` 的 `build`
字段取 commit SHA。资产名固定为 `panel-linux-{amd64,arm64}.tar.gz(.sig)` + `SHA256SUMS`，
不要改名（安装器按名下载）。

用户侧安装 URL 同步换成新仓：

```bash
TAG=v0.1.0
wget -O get-panel.sh https://raw.githubusercontent.com/<OWNER>/forkpanel-backend/$TAG/deploy/get-panel.sh
sudo bash get-panel.sh
```

> 不要从 `main` 实时 `curl | sh`：验签公钥就内嵌在被取回的脚本里，取脚本即取信任根。

详细发布 / 验签 / 回滚说明：[docs/distribution.md](docs/distribution.md)。

---

## 本仓库职责（与前端彻底分离）

| 关注点 | 归属 |
|---|---|
| 业务逻辑、数据持久化、鉴权/RBAC/CSRF、OS 抽象层、WAF 规则渲染、任务调度 | **本仓库（后端）** |
| 界面与交互、能力矩阵驱动的菜单/按钮、SSE 消费、表单前置校验 | forkpanel-frontend（前端） |

> **通信边界**：前端**只**通过 `https://<host>/api/v1/*`（REST + SSE + 终端 WebSocket）
> 与后端通信。两端唯一“接口契约”是 [`docs/api/openapi.yaml`](docs/api/openapi.yaml)
> （OpenAPI 3.1，`info.version: 1.0`）。前端不持有后端实现细节，后端不输出 UI。

## 产品定位与未实施范围

定位是**单机低配 VPS 的轻量运维面板**：单文件静态二进制 + 内嵌前端，前后端经 OpenAPI
契约分离；`panel serve` 单实例 + 本地 SQLite 是主动取舍。下表能力**当前未实施**；
`docs/design-*.md` 只记录取舍，不代表可用功能：

| 范围 | 状态 | 原因 / 说明 |
|---|---|---|
| 多节点纳管 / 集中运维 | 定位外，不做 | 单实例是主动取舍；`design-multi-node.md` 标注「设计稿（未实施）」，没有 `/api/v1/cluster/*` 路由 |
| 多租户虚拟主机 / 邮件 / FTP | 定位外，不做 | 与「单机运维面板」定位不符，不进补齐队列 |
| 插件 / 扩展生态 | 定位外，不做 | 动态加载会破坏「单文件 + 内嵌前端」优势；`design-plugin-system.md` 同为未实施设计稿 |
| 完全无状态化 / 空闲按需启动 / 原生 PAM 权限 | 张力争议，不做 | 持久化任务、会话与审计依赖本地状态；只借理念，不照搬形态 |
| i18n 多语言 | 排期，未实施 | 属产品广度，不影响生产可用性；界面文案当前仅中文，能力位不伪装支持 |
| GPU / SMART 监控、FTS5 全文检索 | 排期，未实施 | 同上；能力位与契约不会伪装成已支持 |

> 历史审计文档中的「open 项 / 设计稿」可能仍描述上述能力；**以本表与当前代码为准**。

## 分层架构（强制纪律，CI 门禁 `ci/check-layering.sh` 校验）

```
L1 传输层  axum router · rustls · 会话/CSRF/限流/请求体大小/安全响应头
L2 接口层  handler（薄）：参数校验 · 权限断言 · 响应封装
L3 业务层  service：领域规则 · 事务边界 · 审计 · 任务编排
L4 数据层  repository（rusqlite + WAL）· 迁移 · 备份 · 单写 Actor
L5 OS 抽象层 trait OsAdapter（Linux 当前唯一实现，其余返回 Unsupported）
L6 任务/调度 tokio 后台任务 · 采样 · 续期 · 备份 · cron · WAF 事件采集
```

四条不可协商纪律（违反即 CI 失败）：

1. **进程出口唯一**：`Command::new` 仅允许出现在 `panel-os/src/cmd.rs`（判据只看生产代码，
   `ci/strip_tests.py` 先剔除 `#[test]` / `#[cfg(test)]` 块）。
2. **无 shell**：禁止 `sh -c` / `bash -c`；`Bin` 为封闭枚举。
3. **路径与平台不入业务层**：业务层禁止 `/etc` / `/var` / `/proc` 与 `cfg(target_os)`；
   路径来自 `PathLayout`，能力来自 `CapabilityMap`。
4. **SQL 只走绑定参数**：禁止 `format!` 拼 SQL。

另有两条生产稳定性纪律：`release` 的 `panic` 必须是 `unwind`（`CatchPanicLayer` 依赖它把
handler panic 转成结构化 500）；`routes/` 生产段禁止 `expect(` / `panic!` / `unreachable!` /
`.unwrap()`，由 `ci/check-routes-panic.py` 钉住。

## WAF 与站点防护（当前实现）

WAF 是**自研的固定规则集**，在渲染站点配置时直接生成 nginx `map` / `if` / `limit_*`
（Caddy 走同一套规则常量的 RE2 翻译）。**没有接入 ModSecurity / OWASP CRS**，也不支持
用户自定义正则；用户能调的只有档位、数值与名单——规则集本身是编译期常量，因此不存在
正则注入面。

### 1. 防护档位（`basic` / `strict`）

| 规则组 | `basic`（默认） | `strict`（只增不减） |
|---|---|---|
| 恶意 / 扫描器 UA | sqlmap、nikto、nuclei、masscan 等特征明确的工具名 | 追加 nmap、zap、burp、wpscan、joomscan 等 |
| SQL 注入关键词 | 低误报模式：`union … select`、`information_schema`、`sleep(`、`load_file(` 等 | 追加 `or 1=1`、`having`、`concat_ws(`、`xp_cmdshell` 等 |
| XSS 关键词 | `<script`、`javascript:`、`onerror=`、`document.cookie` 等 | 追加 `iframe` / `object` / `embed` / `svg`、`onclick=`、`eval(` 等 |
| 路径穿越 / 本地文件读取 | `../`、`%2e%2e`、`/etc/passwd`、`/proc/self/` 等 | 追加 `../%2f`、`/etc/shadow`、`/root/.ssh` |
| 空 UA | 不拦 | 403 |
| 方法白名单 | 默认不限制，可显式配置 | 默认只放行 7 个方法（GET/HEAD/POST/PUT/DELETE/PATCH/OPTIONS） |
| 敏感文件拒绝 | **默认对所有 nginx 站点生效**：任意层级隐藏文件（放行 `/.well-known/`）、`.git/.svn/.hg`、备份 / 编辑器残留（`.sql`、`.bak`、`.old`、`.swp`、`.tar`、`.gz`、`.zip` 等） | 追加目录类拒绝：`/config`、`/logs`、`/backup`、`/db` 等 |

档位只决定**关键词与目录规则**；在 nginx 下，敏感文件的文件级拒绝、IP 名单、限速与并发
限制是独立的硬化/资源边界，不受档位“关闭”影响。

### 2. 站点级控制项与边界

| 控制项 | 语义 | 取值 / 默认 |
|---|---|---|
| CC 限速 `rate_per_sec` | 每 IP 每秒请求数（nginx `limit_req`，独立 zone） | 1–1000；0 / 省略 = 不限速 |
| 突发桶 `burst` | 限速的突发容量 | 0–10000；缺省 = `rate × 2`；**仅限速时有效**（单独给 burst 会 400） |
| 并发连接 `conn_max` | 每 IP 同时存活连接数（独立 zone，与限速互不挤占） | 1–10000；0 / 省略 = 不限 |
| 空闲连接超时 `conn_idle_timeout` | 站点级 `keepalive_timeout`，回收“响应完成后长期空闲”的连接 | 1–300 秒；0 / 省略 = 沿用 nginx 默认 75s |
| 按路径限速 `uri_rate_rules` | 每个 prefix 一条 `location ^~` + 独立 zone；`/` 兜底最多一条 | prefix 以 `/` 开头，rate 1–1000，burst 0–10000；同前缀去重排序 |
| 方法白名单 `method_allow` | 非白名单方法返回 405；基础档也可显式收紧 | 7 个标准方法内，大小写不敏感、去重排序 |
| 观察模式 `observe` | 关键词 / UA / 方法类规则命中只记日志不拦截 | 仅 nginx；Caddy 下传入会被拒绝（10009） |
| IP 白 / 黑名单 `ip_allow` / `ip_deny` | 站点级 ACL，白名单优先；与 WAF 开关独立 | 仅 IPv4 / CIDR |

响应语义：关键词命中 403，方法不在白名单 405，限速 / 并发 / 路径限速超限 429
（并带 `Retry-After: 1`）。观察模式**只**作用于关键词 / UA / 方法类规则——敏感文件拒绝、
IP ACL、限速与并发限制仍然生效，否则等于给信息泄露与资源边界开洞。

`waf` 是站点 `POST /api/v1/sites/apply` 的一个字段：**整个字段省略 = 保留库中现有配置**，
要关闭请显式 `{"enabled": false}`；`observe` / `uri_rate_rules` / `method_allow` 省略时
同样保留现值，显式空数组才清空。

### 3. 策略模板

`/api/v1/waf/templates` 提供模板 CRUD（读 `site.view` / 写 `site.manage`），模板承载
**站点 WAF 行的全量粒度**：档位、CC 限速、突发桶、并发连接数、按路径限速、空闲超时、
方法白名单、IP 白 / 黑名单。**观察模式刻意不进模板**——它是站点当下的调试意图，跟着
模板传播会把一次调试状态复制到所有站点。

模板校验完全复用站点的 `build_waf` / IP 解析（同一套上限与白名单），模板名 ≤64 字符，
最多 50 个，重名 409。**套用不是后端批量接口**：前端读取模板后经既有
`POST /api/v1/sites/apply` 逐站下发，避免在模板模块里重复“渲染 → validate → deploy →
指纹同步”的站点部署管线；批量套用时前端先做站点现值比对（防覆盖他人刚保存的配置），
并可先调用 `POST /api/v1/sites/apply/dry-run` 预演。

### 4. 拦截日志与告警

- 采集：内部任务 `waf.collect` **每 60 秒（±10s 抖动）** 增量读取开启了独立 access log
  （`log_access`）的站点日志，把 403 / 405 / 429 解析成结构化事件落库；偏移按已消费字节
  记录，文件轮转 / 截断则从头读，单轮单站最多读 1 MiB。
- 保留：事件保留 **30 天**，采集时顺带清理更早数据。
- 归因：面板自定义 `log_format` 会在 combined 末尾附带 `$fw_hit`（如 `waf_sqli`、
  `waf_xss`、`waf_trav`、`waf_hidden`、`waf_repo`、`waf_backup`、`waf_path`、`waf_noua`、
  `waf_method`、`ip_allow`、`ip_deny`）。老站点尚未重新应用配置时没有该字段，事件只按
  状态码记录；未知标记原样透出，便于发现“加了规则忘了登记”。
- 告警：`/api/v1/waf/alert` 是**单例配置**（阈值 1–100000，默认 50；窗口 1–1440 分钟，
  默认 5）。采集后按“近窗口内每站拦截数 > 阈值”推送 `security` 来源站内通知，
  达 3 倍阈值升为 crit；同一站点同一窗口内冷却去重。

### 5. API 与页面

| 端点 | 方法 | 权限 | 说明 |
|---|---|---|---|
| `/api/v1/waf/templates` | GET / POST | `site.view` / `site.manage` | 模板列表 / 新建 |
| `/api/v1/waf/templates/{id}` | GET / PATCH / DELETE | `site.view` / `site.manage` | 模板详情 / 更新 / 删除 |
| `/api/v1/waf/events` | GET | `site.view` | 按站点 / 状态码 / 起始时间分页查询拦截事件 |
| `/api/v1/waf/alert` | GET / PUT | `site.view` / `site.manage` | 告警开关、阈值、窗口 |
| `/api/v1/sites/apply` | POST | `site.manage` | 站点 WAF 配置随站点一起下发（含模板套用） |

前端 WAF 页是三个页签：**站点防护**（逐站编辑 + 批量应用 + 路径限速 / 空闲超时 / 方法
白名单弹窗）、**策略模板**（CRUD + 批量套用）、**日志与告警**（拦截事件筛选 + 告警配置）。
Caddy 站点可用的规则集与 nginx 同源，但限速能力有明确缺口：`rate_per_sec` / `burst` 在
Caddy 渲染时**被有意忽略**（标准 Caddy 官方构建没有 `rate_limit` 指令）；`conn_max`、
`conn_idle_timeout`、`uri_rate_rules` 与 `observe` 则在 API 入口**硬拒绝**（`10009`），
避免“填了但不生效”的静默失败。另需注意：**敏感文件默认拒绝段目前只在 nginx 渲染器输出**，
Caddy 站点仅覆盖 UA / SQLi / XSS / 路径穿越 / 空 UA / 方法白名单。前端会按后端能力置灰
并说明原因。

## 目录

### 必需目录与文件（随仓版本控制）

| 路径 | 用途 |
|---|---|
| `Cargo.toml` · `Cargo.lock` · `rust-toolchain.toml` | workspace 清单（release：`opt-level=z` / `lto=fat` / `codegen-units=1` / `panic=unwind` / `strip`）、依赖锁、工具链锁 1.100.1 |
| `Makefile` | 门禁单一事实源：`check: guards lint embed-fresh test`，另有 `audit` / `release` / 各 `e2e-*` / `mirror-sync` |
| `crates/` | 7 个 crate（下表），业务主体 |
| `migrations/` | **50 个**内嵌 SQL 迁移（编号 001–051，024 未使用；记录版本 + 校验和） |
| `docs/` | 受控文档：`api/openapi.yaml` ★ 唯一接口契约；部署 / 构建 / 环境 / 站点默认加固 / 分发 / 安装足迹 / 接口覆盖矩阵 / 多节点与插件系统设计稿（未实施） |
| `deploy/` | 安装 / 卸载 / 一键安装器、默认配置、验签公钥、镜像同步、静态打包、公网暴露与证书钩子、站点默认加固片段。⚠ 仓里没有 systemd 单元文件，单元由 `panel systemd-unit --install` 生成 |
| `ci/` | 静态门禁（39 条）与 E2E / 发版校验脚本 |
| `tests-fixtures/` | 测试夹具 |
| `.cargo/` · `.github/workflows/` · `.gitignore` | cargo 配置、CI / Release workflow、忽略规则 |

| crate | 职责 |
|---|---|
| `panel-core/` | 零 IO 领域模型：错误码、能力键、档位、强类型标识、校验器、crypto；全仓唯一 `clock::now_unix` |
| `panel-os/` | ★ OS 抽象层：trait + Linux 实现 + `cmd.rs` + validate + mock；nginx / Caddy 配置渲染器与 WAF 规则常量 |
| `panel-db/` | SQLite：单写 Actor + 读池 + 迁移 + 备份 + 环形缓冲 |
| `panel-api/` | axum：router、middleware、handler、SSE、错误码、WAF / 站点 / 证书等路由 |
| `panel-task/` | 任务队列、调度器（cron / 定时采集 / 续期）、执行器 |
| `panel-cli/` | 二进制入口：`init` / `doctor` / `migrate` / `serve` / `backup` / `passwd` / `mfa` / `key` / `alert` / `ops` / `resource` / `config` / `systemd-unit` / `verify-backup` / `restore-db` / `healthcheck` / `capabilities` / `expose` / `upgrade` / `uninstall` / `menu`（完整参数以 `panel --help` 为准） |
| `panel-testutil/` | 仅 dev-dependency：源码守卫的“生产段”提取器，不进生产构建图 |

> CLI 中 `resource site/cert/firewall`、`ops audit`、`task run` 等子命令当前未实装，
> `--help` 会明确标注；不要让 README 把“保留入口”写成“可用功能”。

### 本地产物与运行数据（`.gitignore` 忽略，可清理 / 可重建）

| 路径 | 来源 | 清理注意 |
|---|---|---|
| `target/` | cargo 构建产物（体积大头是 `debug/incremental`） | `cargo clean` 可清；会连带删掉 release 二进制与交叉编译产物 |
| `web/dist/` | 前端 `dist/` 同步而来，编译期由 `rust-embed` 内嵌 | **不能只删不补**：按「前端构建 → 同步 → 重编后端」补回；`ci/check-embed-fresh.sh` 校验两端一致 |
| `dist/` | `deploy/build-static.sh` 本地打包（含 `.sig` / `SHA256SUMS`） | 正式产物由 tag 触发的 CI 产出 |
| `deploy/panel.db` | 本地运行库（跑过 dev / 本地安装才有） | 删前确认 dev 实例未在用 |
| `.dev-backend.log` | dev 运行日志 | 可直接清 |
| `.workbuddy/` | 仓内会话临时脚本 / 验签材料（可能含签名私钥） | 被忽略；含凭据，清理前先备份或剔除敏感项 |

> 全项目「哪些能清 / 哪些不要发 Git」的完整分级见项目级索引
> `.workbuddy/docs/README.md` 的「目录用途、清理与 Git 边界」一节（不入库，本机可读）。
> 忽略规则事实源是本仓 `.gitignore`；**任何清理都先出只读清单、备份、小批执行**。

## 构建与运行

```bash
# 需要 Rust 工具链（MSRV 1.98；实际构建用 rust-toolchain.toml 锁定的 1.100.1）
cargo build --release
cargo test --workspace

# 无 Linux / 无 root 环境：用内存 mock 适配器跑全部逻辑（能力位返回 Unsupported）
cargo build -p panel-cli --release --features panel-os/force-mock

# 启动（需 root 才能管理服务 / 写 /etc；非特权下降级而非崩溃）
panel serve          # 监听地址取自 config.toml 的 [server].bind / port（默认 127.0.0.1:2083）
```

### 生产模式：按能力位裁掉未启用模块（可选）

`PANEL_STRICT_MODULES=1 panel serve` 开启严格挂载：启动期探测为不支持的 9 个能力域
（服务、进程、站点、防火墙、任务、日志、数据库、容器、终端）在路由层**整组不注册**，
该域所有端点返回统一结构化 404；前端能力矩阵同步置灰。

默认关闭：端点仍注册，handler 按能力位返回 `501 Unsupported`，便于诊断“为什么不能用”。
只有明确要缩小攻击面的部署才打开——能力位来自运行期探测，容器 daemon 临时不可达
这类瞬时波动在严格模式下会让整域端点消失。域与能力位的对应关系由
`routes::MODULE_CAP_GATES` 与源码守卫 `module_gates_match_wired_routers` 双向钉住。

## 接口契约

- 唯一事实源：`docs/api/openapi.yaml`（OpenAPI 3.1，`info.version: 1.0`，约 200 个 path）。
- 前端持有逐字节副本 `src/api/openapi.yaml`，并以 openapi-typescript 生成
  `src/api/gen/types.ts`；`src/api/types.ts` 里仍有手写的 `CapabilityMap` / `CAP` /
  错误码分段等运行时语义。
- 两端以 `GET /api/v1/version` 的 `api` 字段做版本协商（当前 `1.0`）。
- 修改契约时：**先改 openapi.yaml，再改两端实现**，并跑 `ci/check-api-contract.sh`
  （含契约结构体检 `ci/check_openapi.py`：YAML 语法 / 结构 / 路径落点 / 前后端副本逐字节一致）。
  契约正文大量使用 flow 风格单行（`{ a: 1 }`），**值里出现 `{` / `}` 必须加单引号**，
  否则整份文件无法被 YAML 解析器读取——该脚本会定位到行号。

## 质量门禁（`make check` 一条命令跑全部；CI 同路径自动跑）

`make check` = `guards` + `lint` + `embed-fresh` + `test`：

| 目标 | 内容 |
|---|---|
| `guards` | 39 条静态门禁（清单以 `Makefile` 的 `guards` 目标为准）：分层 / 契约方法 / 权限点 / 包白名单 / openapi 结构 / 锁与 panic / 错误脱敏 / 审计 append-only / 迁移安全 / 站点回滚 / 通知已读隔离 / 发版签名回验 / E2E 接线 / 前端单文件行数 / 前端 UI 守卫 / 跨仓 pin 等 |
| `lint` | `cargo clippy --workspace --all-targets -- -D warnings`（缓存不会让警告变绿） |
| `embed-fresh` | `ci/check-embed-fresh.sh`：`web/dist` 必须与前端 `dist` 一致（纯文件对账） |
| `test` | `cargo test --workspace` |

`make audit` 单独成目标（`cargo audit` 扫 `Cargo.lock` 的 RustSec 已知漏洞；需装
`cargo-audit`，**找不到即判失败**；默认只有漏洞才红，unmaintained 等 warning 不拦）。
CI 里它是独立 job，避免 advisory-db 网络抖动拖红主门禁。

E2E 目标都需要**运行中的 dev 后端**（默认 `127.0.0.1:2083`，可用 `BASE=` 覆盖），刻意
**不进 `check`**（CI 无服务时只会 `[skip]`，那是恒绿）。按域提供：
`e2e-files` / `e2e-backups` / `e2e-containers` / `e2e-cron` / `e2e-databases` / `e2e-sites` /
`e2e-firewall` / `e2e-rbac` / `e2e-notification` / `e2e-security` / `e2e-observe`，
`e2e-all` 串行汇总；另有自建隔离实例、不依赖 HTTP 的 `e2e-restore` / `e2e-key-drill` /
`e2e-install` / `e2e-upgrade` / `e2e-expose` / `e2e-expose-ip` / `e2e-get-panel` / `e2e-mirror`，
以及浏览器级 `e2e-ui`。CI 的 `e2e` job 走 `ci/run-e2e-ci.sh`。

## 前端页面（索引）

前端侧栏主菜单 **21 项**（概览、主机监控、软件与服务、应用、网站、WAF、证书、数据库、
容器、备份、文件、防火墙、公网访问、日志、计划任务、终端、AI 助手、用户、目录与位置、
设置、帮助；事实源是前端仓 `src/composables/navItems.ts`，增删项以它为准）。
登录页、通知页、8 个二级 Tab 页（专业快照、进程管理、软件、服务、服务详情、安全基线、
任务中心、审计日志）、若干兼容重定向与 404 兜底不在侧栏里。WAF 页内部还有 3 个页签
（站点防护 / 策略模板 / 日志与告警），不属于路由级 Tab。完整「路由 → 标题 → 视图组件」
映射表见前端仓 README 的「页面 / 路由」一节。

## 已知约束

- 构建需 Rust ≥ 1.98（工具链锁在 `rust-toolchain.toml`，当前 1.100.1）；首次构建要拉取
  crates.io 依赖，离线环境会失败。
- 实跑前务必 `cargo build --bin panel`：`cargo test` 不产生可执行，改完需重新构建二进制
  再起 `panel serve`。
- 改前端后只 `cargo build` **不会**重新内嵌：必须重建前端并同步 `web/dist`，再
  `touch crates/panel-cli/src/embed.rs` 后重编（`make check` 的 `embed-fresh` 会兜住漏同步）。
- `release` 的 `panic=abort` **不可取**：兜底 `CatchPanicLayer` 依赖 unwind，改成 abort 会让
  单请求 panic 直接终止以 root 运行的进程（`ci/check-release-panic.sh` 判红）。
- 业务层不依赖 IO；核心规则测试集中在 `panel-core/src/lib.rs::tests`，改 core 规则补该处
  用例即可，勿另建镜像测试。
- 面板以 root 运行：`bin` 只走封闭枚举、无 shell、敏感文件默认拒绝、WAF 规则为编译期
  常量，这些都是有意的攻击面约束；新增外部命令或用户可写配置前先看 `panel-os/src/cmd.rs`
  与 `ci/` 对应门禁。
