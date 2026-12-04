# ForkPanel（叉叉面板）· 轻量 Linux 服务器管理面板 · 后端

**技术栈**：Rust（edition 2021，MSRV 1.98）+ axum + rusqlite(SQLite) + tokio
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

**支持**：Linux（Debian / Ubuntu / CentOS / Rocky / Alma / Alpine 等，需 systemd）；架构 amd64 / arm64。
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

## 本仓库职责（与前端彻底分离）

| 关注点 | 归属 |
|---|---|
| 业务逻辑、数据持久化、鉴权/RBAC/CSRF、OS 抽象层、任务调度 | **本仓库（后端）** |
| 界面与交互、能力矩阵驱动的菜单/按钮、SSE 消费 | panel-frontend（前端） |

> **通信边界**：前端**只**通过 `https://<host>/api/v1/*`（REST + SSE）与后端通信。
> 两端之间唯一的"接口契约"是 [`docs/api/openapi.yaml`](docs/api/openapi.yaml)（OpenAPI 3.1）。
> 前端不持有任何后端实现细节，后端不输出任何 UI。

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
1. 进程出口唯一：`Command::new` 仅允许出现在 `panel-os/src/cmd.rs`。
2. 无 shell：禁止 `sh -c`/`bash -c`；`Bin` 为封闭枚举。
3. 路径与平台不入业务层：业务层禁止 `/etc`/`/var`/`/proc` 与 `cfg(target_os)`；路径来自 `PathLayout`，能力来自 `CapabilityMap`。
4. SQL 只走绑定参数：禁止 `format!` 拼 SQL。

## 目录

### 必需目录与文件（随仓版本控制，不可清理）

| 路径 | 用途 |
|---|---|
| `Cargo.toml` · `Cargo.lock` · `rust-toolchain.toml` | workspace 清单（release：`opt-level=z` / `lto=fat` / `panic=abort` / `strip`）、依赖锁、工具链锁 1.98.1 |
| `Makefile` | 门禁单一事实源：`check: guards lint embed-fresh test`，另有 `guards` / `lint` / `embed-fresh` / `audit` / `e2e-*` |
| `crates/` | 7 个 crate（下表），业务主体 |
| `migrations/` | 43 个内嵌 SQL 迁移（编号 + 校验和）；`036_dns_credentials.sql` 只是 DDL，不含凭据值 |
| `docs/` | 受控文档：`api/openapi.yaml` ★ 唯一接口契约、部署 / 构建 / 环境 / 站点默认加固 / 分发 / 审查报告 |
| `deploy/` | systemd unit、安装 / 卸载 / 一键安装器、默认配置、验签公钥、镜像同步、静态打包脚本 |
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
| `deploy/panel.db` | 本地运行库占位 | 删前确认 dev 实例未在用 |
| `.dev-backend.log` | dev 运行日志 | 可直接清 |
| `.workbuddy/` | 仓内会话临时脚本 / 验签材料（含签名私钥） | 被忽略；含凭据，清理前先备份或剔除敏感项 |

> 全项目「哪些能清 / 哪些不要发 Git」的完整分级见项目级索引 `.workbuddy/docs/README.md`
> 的「目录用途、清理与 Git 边界」一节（该目录不入库，只在本机工作区可读）。
> 忽略规则的事实源是本仓 `.gitignore`；**任何清理都先出只读清单、备份、小批执行**。

> **新人建议先读** [`docs/audit-2026-10-24-summary.md`](docs/audit-2026-10-24-summary.md)：
> 按**缺陷类型**横切的第二轮审计（假控制 / 静默失败 / 恒绿守卫 / 不可观测 /
> 安全护栏 / 契约漂移）及其处置记录。上一轮 10-17 的发现已全部闭环。

## 构建与运行

```bash
# 需要 Rust 工具链（1.98.1+，版本锁在 rust-toolchain.toml；交叉编译用 cargo-zigbuild 出 musl 静态二进制）
cargo build --release
cargo test  --workspace

# 无 Linux / 无 root 环境：用内存 mock 适配器跑全部逻辑（能力位返回 Unsupported）
cargo build -p panel-cli --release --features panel-os/force-mock

# 启动（需 root 才能管理服务/写 /etc；非特权下降级而非崩溃）
panel serve                       # 监听地址取自 config.toml 的 [server].bind / port（dev 默认 2083）
```

## 接口契约

- 唯一事实源：`docs/api/openapi.yaml`（OpenAPI 3.1）。
- 前端消费其副本并生成类型；两端以 `GET /api/v1/version` 的 `api` 字段做版本协商。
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

前端主菜单约 27 条路由（登录 / 概览 / 监控 / 服务 / 站点 / 安全 / 任务 / 日志 / 设置等），另有「公网访问」「目录与位置」「帮助」3 个独立页与若干兼容重定向；完整「路由 → 标题 → 视图」映射见前端仓 README 的「页面 / 路由」一节。

完整「路由 → 标题 → 视图组件」映射表见前端仓库 README 的「页面 / 路由」一节。

## 已知约束

- 构建需 Rust ≥ 1.98.1（版本锁在 `rust-toolchain.toml`）；首次构建要拉取 crates.io 依赖，离线环境会失败。
- 实跑前务必 `cargo build --bin panel`：`cargo test` 不产生可执行，改完需重新构建二进制再起 `panel serve`（见 deploy/ 部署流程）。
- 业务层不依赖 IO、核心规则测试集中在 `panel-core/src/lib.rs::tests`：改 core 规则补该处用例即可，勿另建镜像测试。
