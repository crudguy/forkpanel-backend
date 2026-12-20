# ForkPanel（叉叉面板）· 轻量 Linux 服务器管理面板 · 后端

**技术栈**：Rust（edition 2021，MSRV 1.98，工具链锁 1.100.1）+ axum + rusqlite(SQLite) + tokio
**形态**：单文件静态二进制，内嵌前端产物，无运行时依赖，面向低配 Linux VPS 单机部署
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
**自动进入首启向导**，令牌点页面上的「从文件读取」即可填入（也可
`journalctl -u panel -n 50 --no-pager` 查看）。安装输出不打印令牌。

> 安装器与 `install.sh` 都必须用 **bash** 执行：`/bin/sh=dash` 的发行版用 `sh` 调用
> 会语法失败或让随机端口失效，脚本开头的解释器自检会当场给出提示。

> **下载进度与断点续传**：交互终端下安装器会显示**下载进度（百分比 + 剩余时间 ETA）**；
> 若中途断网 / 断电 / 按 Ctrl-C，重跑 `sudo bash get-panel.sh` 即**从断点继续**，无需从头下载。
> 续传半成品默认缓存在 `~/.cache/forkpanel-install`（root 为 `/root/.cache/forkpanel-install`），可用
> `PANEL_CACHE_DIR` 覆盖；下载完成 / 验签失败 / 全部源失败即自动清理，不按时间堆积。
> 仅 `PANEL_VERSION` 指定版本才续传，`latest`（默认）每次全新下载，避免"最新版"内容漂移错位。

> 安装器会按架构（amd64 / arm64）下载**静态二进制**、**校验 ed25519 签名**（验不过绝不执行）、
> 落 systemd 单元与开机自启，并随机分配一个 ≥10000 的端口避开扫描。
>
> 详细说明（指定版本 / 切镜像源 / 升级 / 卸载）：[docs/distribution.md](docs/distribution.md)

**支持**：Linux + systemd（Debian / Ubuntu / CentOS / Rocky / Alma 等）；架构 amd64 / arm64（发布产物是 musl 静态二进制，不依赖 glibc）。一键安装器硬校验 `systemctl`，Alpine 这类非 systemd 发行版装不了它——可自行取二进制后用 `panel serve --config` 接入自己的进程管理器（日志改为打到启动终端）。
面板默认只监听 `127.0.0.1`，远程请用 SSH 隧道：`ssh -L <端口>:127.0.0.1:<端口> user@server`。

## 从源码构建

```bash
git clone https://github.com/crudguy/forkpanel-backend.git
git clone https://github.com/crudguy/forkpanel-frontend.git forkpanel-frontend
cd forkpanel-backend
# 前端产物必须同步进本仓 web/dist（rust-embed 编译期内嵌），详见文档
```

完整步骤与常见坑：[docs/building-from-source.md](docs/building-from-source.md)

---

## 换仓库 / 自建分发（迁移到新 GitHub 组织或 fork）

> 两仓在彼此的 CI 里按**固定 `owner/repo`** 检出，安装器与 `panel upgrade` 又把下载源
> 硬编码成字符串；因此换仓库**不只是改 git remote**。Actions secrets 也不会随 fork
> 或新建仓库继承，必须在目标仓重新配置。

### 1. 先定两件事

1. **签名密钥**：沿用现密钥（把私钥文件从你自己的安全备份恢复到新仓 secret 即可，
   公钥三处都不用动），或轮换（见下文第 4 节）。
2. **可见性**：两仓都公开时，`FRONTEND_REPO_TOKEN` 可不配（用 `github.token` 兜底）；
   任一仓改回私有，就要在**对方仓**配一个有读取权限的 PAT。

### 2. 代码中的硬编码替换清单

下文统一用 `<OWNER>/<REPO>` 占位，请替换成你自己的 GitHub 路径。

**后端仓**

| 位置 | 改什么 |
|---|---|
| `.github/workflows/ci.yml` | `repository: crudguy/forkpanel-frontend` → 新前端仓 |
| `.github/workflows/release.yml` | 同上；文件头注释里的安装 URL 一并改 |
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
| `README.md` | 指向后端仓的三个链接 |

改完用这条命令复查残留（**两仓都要扫**：CI 的检出路径两边各有一份；输出应为空，上面提到的负向判据本身就是一条 `BAD_URL`，属预期命中）：

```bash
grep -RInE 'crudguy/(forkpanel-backend|forkpanel-frontend)' \
  forkpanel-backend forkpanel-frontend \
  --exclude-dir=.git --exclude-dir=target --exclude-dir=dist --exclude-dir=node_modules
```

> 仓库根的 `get-panel.sh`（不在 `deploy/` 下）是本地未跟踪副本，按约定不入库；
> 换仓后直接删掉，从新 `deploy/get-panel.sh` 重新取即可，别把它当成事实源去改。

### 3. GitHub 仓库设置与 Secrets（手动网页 或 命令行）

**Secrets 属于仓库，不属于组织，也不会被 fork 继承。**

| 仓 | Secret | 是否必需 | 用途 |
|---|---|---|---|
| 后端 | `PANEL_RELEASE_KEY` | **必需** | ed25519 私钥 PEM，给 tarball 签名；绝不入库 |
| 后端 | `FRONTEND_REPO_TOKEN` | 两仓公开时可省 | 私有前端仓的读取 PAT |
| 前端 | `BACKEND_REPO_TOKEN` | 后端私有时必需 | 私有后端仓的读取 PAT（同时要改上面那行 CI） |
| 两仓 | `GITHUB_TOKEN` | 无需配置 | GitHub 自动注入；后端 `release.yml` 已有 `contents: write` |

**网页操作**：目标仓库 → `Settings` → 左侧 `Secrets and variables` → `Actions` →
`New repository secret` → 填名字与值（注意是**仓库**的 Settings，不是个人账户设置）。

**命令行**（已 `gh auth login`，避免多行私钥粘贴出错）：

```bash
gh secret set PANEL_RELEASE_KEY -R <OWNER>/forkpanel-backend < /path/to/release.key
# 私有仓交叉检出时：
gh secret set FRONTEND_REPO_TOKEN -R <OWNER>/forkpanel-backend < /path/to/pat.txt
gh secret set BACKEND_REPO_TOKEN  -R <OWNER>/forkpanel-frontend < /path/to/pat.txt
gh secret list -R <OWNER>/forkpanel-backend     # 核对是否落在目标仓
```

### 4. 签名密钥：位置与轮换

- **沿用旧密钥**：私钥从你自己的安全备份恢复到新后端仓 secret；三处公钥
  （`deploy/get-panel.sh` 的 `RELEASE_PUBKEY`、`deploy/release-pubkey.pub`、
  `deploy/mirror-sync.sh` 内嵌 PEM）**保持原样**，不用改。
- **轮换密钥**（私钥泄露或无法确认保管历史时）：用下面命令生成新对，然后同步**上面那三处公钥**
  （漏改任一处，发版前就被守卫逐字节比对判红），再把新私钥写进 secret：

```bash
openssl genpkey -algorithm ed25519 -out release.key && chmod 600 release.key
openssl pkey -in release.key -pubout          # 输出替换三处公钥
gh secret set PANEL_RELEASE_KEY -R <OWNER>/forkpanel-backend < release.key
```

  `ci/check-docs-consistency.sh` 与 `ci/verify-release-assets.sh` 会逐字节比对三处公钥；
  `deploy/release-pubkey.pub` 由 `panel upgrade` 以 `include_str!` 内嵌，改它必须重新构建二进制。
  轮换后需重发版本并替换历史 Release 资产，否则旧包仍由旧私钥签名。

### 5. 推送顺序与发版步骤

**代码推送：常规改动先推前端 `main`，再推后端 `main`。**

原因是两侧的 CI 依赖**不对称**：只有后端 CI 做两份 `openapi.yaml` 的逐字节比对
（`ci/check_openapi.py` E3，检出前端仓后执行）；前端 CI 只检查前端自己的契约路径与源码，
不比对后端副本。所以：

- 先推后端 → 后端 CI 立刻因「前端副本还是旧的」判红；而推前端**不会**触发后端 CI 重跑，
  必须手动 re-run 后端 workflow。
- 先推前端 → 前端 CI 通常绿；再推后端 → 后端 CI 检出的是新前端副本 → **一次全绿**。

**例外**：若本次前端改动**新增或修改了读取后端新文件的跨仓守卫**（历史上
`check-expose-acme.mjs` 读后端新文件那次），则必须先推后端——否则前端 CI 检出旧后端树，
守卫 fail-closed 判红（诊断信息会明说「后端版本落后」）。判断方法：看前端改动是否碰了
`scripts/check-*.mjs` 里经 `backendRootOrExit()` 读后端的那几个守卫。不涉及就按常规顺序。

```bash
# 前端仓（常规：先推）
git remote set-url origin https://github.com/<OWNER>/forkpanel-frontend.git
git push origin main          # ① 先推前端

# 后端仓
git remote set-url origin https://github.com/<OWNER>/forkpanel-backend.git
git push origin main          # ② 再推后端（此时它的 CI 能看到新前端副本）
```

等两仓 Actions 全绿后，**只在后端仓打 tag**（前端没有 Release workflow）：

```bash
# 后端仓
git tag -a v0.1.0 -m 'ForkPanel v0.1.0'
git push origin v0.1.0        # ③ 触发后端 Release workflow
```

也可以在后端仓 `Actions → Release → Run workflow` 手动触发并填 `version`（如 `0.1.0`），
workflow 会自动补 `v` 前缀。`release.yml` 的完整链路是：
检出两仓 → 构建前端 → 同步 `web/dist` → `make check` → 版本对齐 → 签名 → `SHA256SUMS`
→ **用安装器内嵌公钥回验** → 产物新鲜度 → 上传草稿 → 发布后冒烟 → 转正。
任一步失败 Release 都停在草稿（用户不可见）。

**版本规则**：`vMAJOR.MINOR.PATCH`（如 `v0.1.0`）；tag 含 `-`（如 `v0.2.0-rc1`）自动标预发布。
`Cargo.toml` 的版本在构建时被替换成 tag 版本（不提交），`/api/v1/version` 的 `build` 字段取 commit SHA。
资产名固定为 `panel-linux-{amd64,arm64}.tar.gz(.sig)` + `SHA256SUMS`，不要改名（安装器按名下载）。

用户侧安装 URL 同步换成新仓：

```bash
TAG=v0.1.0
wget -O get-panel.sh https://raw.githubusercontent.com/<OWNER>/forkpanel-backend/$TAG/deploy/get-panel.sh
sudo bash get-panel.sh
```

> 不要从 `main` 实时 `curl | sh`：验签公钥就内嵌在被取回的脚本里，取脚本即取信任根。

详细发布/验签/回滚说明：[docs/distribution.md](docs/distribution.md)。

---

## 本仓库职责（与前端彻底分离）

| 关注点 | 归属 |
|---|---|
| 业务逻辑、数据持久化、鉴权/RBAC/CSRF、OS 抽象层、任务调度 | **本仓库（后端）** |
| 界面与交互、能力矩阵驱动的菜单/按钮、SSE 消费 | panel-frontend（前端） |

> **通信边界**：前端**只**通过 `https://<host>/api/v1/*`（REST + SSE）与后端通信。
> 两端之间唯一的"接口契约"是 [`docs/api/openapi.yaml`](docs/api/openapi.yaml)（OpenAPI 3.1）。
> 前端不持有任何后端实现细节，后端不输出任何 UI。

## 产品定位与未实施范围

定位是**单机低配 VPS 的轻量运维面板**：单文件静态二进制 + 内嵌前端，前后端经 OpenAPI 契约分离；
`panel serve` 单实例 + 本地 SQLite 是主动取舍，不是待补的缺口。下表能力**当前未实施**；
后端仓 `docs/design-*.md` 的设计稿只记录取舍，不代表可用功能：

| 范围 | 状态 | 原因 / 说明 |
|---|---|---|
| 多节点纳管 / 集中运维 | 定位外，不做 | 单实例是主动取舍；`design-multi-node.md` 明确标注「设计稿（未实施）」，没有 `/api/v1/cluster/*` 路由注册 |
| 多租户虚拟主机 / 邮件 / FTP | 定位外，不做 | 与「单机运维面板」定位不符，不进补齐队列 |
| 插件 / 扩展生态 | 定位外，不做 | 动态加载会破坏「单文件静态二进制 + 内嵌前端」优势；`design-plugin-system.md` 同为未实施设计稿 |
| 完全无状态化 / 空闲按需启动 / 原生 PAM 权限 | 张力争议，不做 | 持久化任务、会话与审计依赖本地状态；只借理念，不照搬形态 |
| i18n 多语言 | 排期，未实施 | 属产品广度，不影响生产可用性；界面文案当前仅中文，能力位不伪装支持 |
| GPU / SMART 监控、FTS5 全文检索 | 排期，未实施 | 同上；能力位与契约不会伪装成已支持 |

> 历史审计文档中的「open 项 / 设计稿」可能仍描述上述能力；**以本表与当前代码为准**。
> 已闭环的历史缺口（dns-01、caddy 能力、外部告警、`/metrics` 等）不在此列。

## 分层架构（强制纪律，CI 门禁 `ci/check-layering.sh` 校验）

```
L1 传输层  axum router · TLS(rustls) · 会话/CSRF/限流/请求体大小
L2 接口层  handler（薄）：参数校验 · 权限断言 · 响应封装
L3 业务层  service：领域规则 · 事务边界 · 审计 · 任务编排
L4 数据层  repository（rusqlite + WAL）· 迁移 · 备份
L5 OS 抽象层 trait OsAdapter（Linux 当前唯一实现，其余返回 Unsupported）
L6 任务/调度 tokio 后台任务 · 采样 · 续期 · 备份 · cron
```

四条不可协商纪律（违反即 CI 失败）：
1. 进程出口唯一：`Command::new` 仅允许出现在 `panel-os/src/cmd.rs`（判据只看生产代码——`ci/strip_tests.py` 先剔除 `#[test]` 与 `#[cfg(test)]` 块，所以 `grep` 全仓会多出 `traits.rs` 等测试用例，那不是逃逸）。
2. 无 shell：禁止 `sh -c`/`bash -c`；`Bin` 为封闭枚举。
3. 路径与平台不入业务层：业务层禁止 `/etc`/`/var`/`/proc` 与 `cfg(target_os)`；路径来自 `PathLayout`，能力来自 `CapabilityMap`。
4. SQL 只走绑定参数：禁止 `format!` 拼 SQL。

## 目录

### 必需目录与文件（随仓版本控制，不可清理）

| 路径 | 用途 |
|---|---|
| `Cargo.toml` · `Cargo.lock` · `rust-toolchain.toml` | workspace 清单（release：`opt-level=z` / `lto=fat` / `panic=abort` / `strip`）、依赖锁、工具链锁 1.100.1 |
| `Makefile` | 门禁单一事实源：`check: guards lint embed-fresh test`，另有 `guards` / `lint` / `embed-fresh` / `audit` / `e2e-*` |
| `crates/` | 7 个 crate（下表），业务主体 |
| `migrations/` | 44 个内嵌 SQL 迁移（编号 + 校验和）；`036_dns_credentials.sql` 只是 DDL，不含凭据值 |
| `docs/` | 受控文档：`api/openapi.yaml` ★ 唯一接口契约，其余按主题分：部署 / 构建 / 环境 / 站点默认加固 / 分发 / 覆盖率 / 安装体积 / 多节点与插件系统设计稿（以目录为准） |
| `deploy/` | `install.sh` / `uninstall.sh` / `get-panel.sh`（一键安装器）、`config.toml` 默认配置、`release-pubkey.pub` 验签公钥、`mirror-sync.sh` 镜像同步、`build-static.sh` 静态打包、`expose-*.sh` 公网访问与证书钩子、`site-defaults.inc` 站点默认加固片段。⚠ 仓里没有 systemd 单元文件，单元由 `panel systemd-unit --install` 生成 |
| `ci/` | 静态门禁 + E2E 用例集（含 `verify-release-assets.sh` / `release-smoke.sh`） |
| `tests-fixtures/` | 测试夹具 |
| `.cargo/` · `.github/workflows/` · `.gitignore` | cargo 配置、CI / Release workflow、忽略规则 |
| `README.md` | 本文件 |

| crate | 职责 |
|---|---|
| `panel-core/` | 零 IO 领域模型：错误码、能力矩阵、档位、强类型标识、校验器、crypto；全仓唯一 `clock::now_unix` |
| `panel-os/` | ★ OS 抽象层：trait + linux 实现 + cmd.rs + validate + mock |
| `panel-db/` | SQLite：WriterActor 单写串行化 + ReadPool + 迁移 + 备份 + 环形缓冲 |
| `panel-api/` | axum：router、middleware、handler、SSE、错误码 |
| `panel-task/` | 任务队列、调度器、cron 执行器 |
| `panel-cli/` | 二进制入口：`init` / `serve` / `upgrade` / `uninstall` / `backup` / `menu` …（完整清单以 `panel --help` 为准，别在这里抄一份会过期的） |
| `panel-testutil/` | 仅 dev-dependency：源码守卫的「生产段」提取器，不进生产构建图 |

### 本地产物与运行数据（`.gitignore` 忽略，可清理 / 可重建）

| 路径 | 来源 | 清理注意 |
|---|---|---|
| `target/` | cargo 构建产物（体积大头是 `debug/incremental`） | `cargo clean` 可清；会连带删掉 release 二进制与交叉编译产物，删前确认无服务依赖 |
| `web/dist/` | 前端 `dist/` 同步而来，编译期由 `rust-embed` 内嵌 | **不能只删不补**：需按「前端构建 → 同步 → 仅 release 重编后端」补回；`ci/check-embed-fresh.sh` 校验两端一致 |
| `dist/` | `deploy/build-static.sh` 本地打包（含 `.sig` / `SHA256SUMS`） | 正式产物由 tag 触发的 CI 产出；删前确认无需本地安装测试 |
| `deploy/panel.db` | 本地运行库（跑过 dev / 本地安装才有） | 删前确认 dev 实例未在用 |
| `.dev-backend.log` | dev 运行日志 | 可直接清 |
| `.workbuddy/` | 仓内会话临时脚本 / 验签材料（含签名私钥） | 被忽略；含凭据，清理前先备份或剔除敏感项 |

> 全项目「哪些能清 / 哪些不要发 Git」的完整分级见项目级索引 `.workbuddy/docs/README.md`
> 的「目录用途、清理与 Git 边界」一节（该目录不入库，只在本机工作区可读）。
> 忽略规则的事实源是本仓 `.gitignore`；**任何清理都先出只读清单、备份、小批执行**。

## 构建与运行

```bash
# 需要 Rust 工具链（MSRV 1.98，Cargo.toml 的 rust-version；构建实际用 rust-toolchain.toml 钉的 1.100.1；交叉编译用 cargo-zigbuild 出 musl 静态二进制）
cargo build --release
cargo test  --workspace

# 无 Linux / 无 root 环境：用内存 mock 适配器跑全部逻辑（能力位返回 Unsupported）
cargo build -p panel-cli --release --features panel-os/force-mock

# 启动（需 root 才能管理服务/写 /etc；非特权下降级而非崩溃）
panel serve                       # 监听地址取自 config.toml 的 [server].bind / port（dev 默认 2083）
```

### 生产模式：按能力位裁掉未启用模块（可选）

`PANEL_STRICT_MODULES=1 panel serve` 开启严格挂载：启动期探测为不支持的能力域
（服务、进程、站点、防火墙、任务、日志、数据库、容器、终端）在路由层**整组不注册**，
该域所有端点返回统一结构化 404；前端能力矩阵同步置灰，两侧口径一致。

默认关闭：端点仍注册，handler 按能力位返回 `501 Unsupported`，便于诊断为什么不能用。
只有明确要缩小攻击面的部署才打开——能力位来自运行期探测，容器 daemon 临时不可达
这类瞬时波动在严格模式下会让整域端点消失。域与能力位的对应关系由
`routes::MODULE_CAP_GATES` 与源码守卫 `module_gates_match_wired_routers` 双向钉住。

## 接口契约

- 唯一事实源：`docs/api/openapi.yaml`（OpenAPI 3.1）。
- 前端消费其副本，`api/types.ts` 的 TS 类型**手工同步**（尚未接 openapi-typescript 自动生成）；两端以 `GET /api/v1/version` 的 `api` 字段做版本协商。
- 修改契约时：**先改 openapi.yaml，再改两端实现**，并跑 `ci/check-api-contract.sh`
  （含契约结构体检 `ci/check_openapi.py`：YAML 语法 + 前后端副本逐字节一致）。
  契约正文大量使用 flow 风格单行（`{ a: 1 }`），**值里出现 `{`/`}` 必须加单引号**，
  否则整份文件无法被 YAML 解析器读取——该脚本会定位到行号。

## 质量门禁（`make check` 一条命令跑全部；CI 同路径自动跑）

`make check` = `guards` + `lint` + `embed-fresh` + `test`（`cargo test --workspace`，清单以 `Makefile` 的 `check` 目标为准）；`make audit` 单独成目标
（依赖安全扫描，GitHub Actions 里也是独立 job——避免本机没装 cargo-audit 就红主门禁）。
按改动类型可单独跑对应 `ci/` 门禁：

- 分层 / 权限：`ci/check-layering.sh`、`ci/check-permissions.sh`
- 前后端契约：`ci/check-api-contract.sh`（内含契约结构体检 `ci/check_openapi.py`）
- 依赖安全：`ci/check-audit.sh`——`cargo audit` 扫 `Cargo.lock` 已知漏洞（RustSec advisory-db）。
  需先 `cargo install cargo-audit`；**找不到即判失败**（恒绿纪律：静默跳过比没门禁更危险）。
  联网更新 advisory-db 失败时自动回退本地缓存 `~/.cargo/advisory-db`（首次 `cargo audit` 生成），
  建议定期联网刷新以纳入新公布 advisory。默认只有**漏洞**才红，unmaintained 等 warning 不拦
  （要连 warning 一起拒可自行加 `-D warnings`）。

## 前端页面（索引）

前端侧栏主菜单 21 项（概览、主机监控、软件与服务、应用、网站、WAF、证书、数据库、容器、备份、文件、防火墙、公网访问、日志、计划任务、终端、AI 助手、用户、目录与位置、设置、帮助；事实源是前端仓 `src/composables/navItems.ts`，增删项以它为准）。登录页、通知页、8 个二级 Tab 页（专业快照、进程管理、软件、服务、服务详情、安全基线、任务中心、审计日志）、若干兼容重定向与 404 兜底不在侧栏里。完整「路由 → 标题 → 视图组件」映射表见前端仓 README 的「页面 / 路由」一节。

## 已知约束

- 构建需 Rust ≥ 1.98（工具链锁在 `rust-toolchain.toml`，当前 1.100.1）；首次构建要拉取 crates.io 依赖，离线环境会失败。
- 实跑前务必 `cargo build --bin panel`：`cargo test` 不产生可执行，改完需重新构建二进制再起 `panel serve`（见 deploy/ 部署流程）。
- 业务层不依赖 IO、核心规则测试集中在 `panel-core/src/lib.rs::tests`：改 core 规则补该处用例即可，勿另建镜像测试。
