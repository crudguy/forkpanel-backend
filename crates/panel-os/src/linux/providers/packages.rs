use super::*;


pub struct LinuxPackages { manager: Option<&'static str> }

impl LinuxPackages {
    pub fn detect() -> Self {
        let manager = if which("apt-get") { Some("apt") }
            else if which("dnf") { Some("dnf") }
            else if which("yum") { Some("yum") }
            else if which("apk") { Some("apk") }
            else if which("zypper") { Some("zypper") }
            else { None };
        Self { manager }
    }
}

/// 拼装交给包管理器的安装目标（包名 + 可选版本）。
/// apt 用 `name=version`（等号语法），dnf/yum/apk/zypper 用 `name-version`（连字符），
/// 无版本则原样返回包名。纯函数、可单测——避免版本拼接散落各分支又不可测。
pub(crate) fn pkg_install_target(manager: &str, name: &str, version: Option<&str>) -> String {
    match version {
        None => name.to_string(),
        Some(v) => match manager {
            "apt" => format!("{name}={v}"),
            _ => format!("{name}-{v}"),
        },
    }
}

/// 从一组文件路径里筛出「可作为服务入口」的单元 basename：
/// 位于 `.../systemd/system/` 下、以 `.service` 结尾、且**非模板**（不含 `@`）。
///
/// 这里刻意不关心路径来自哪条命令——`dpkg -L <pkg>` 的单包输出与
/// `dpkg -S '*.service'` 的全量输出是同一批路径，筛法必须只有一份
/// （见 `pick_primary_unit` 的说明：两条路径共用同一套选择规则，
/// 否则「卡片上显示哪个单元」会随查询方式漂移且无任何报错）。
pub(super) fn service_unit_candidates<'a>(paths: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = Vec::new();
    for l in paths {
        if l.ends_with(".service") && l.contains("systemd/system/") {
            let base = l.rsplit('/').next().unwrap_or(l);
            if base.contains("@") { continue; }   // 跳过模板单元（postgresql@.service 等）
            out.push(base);
        }
    }
    out
}

/// 从候选单元名里挑出该包的**主** systemd 单元。
///
/// 规则（避免 nginx 误选 `nginx-debug.service`）：
/// 1. 优先 stem 与包名完全一致者（`nginx` → `nginx.service`，而非 `nginx-debug.service`）；
/// 2. 否则取**最短**的 stem（主服务单元名通常最短，`*-debug`/`-worker` 等变体更长）；
///    等长时按字典序取最小——**不能依赖候选的输入顺序**：单包路径的候选来自
///    `dpkg -L` 的输出序，批量路径来自 `dpkg -S` 的输出序，两者不同，
///    依赖顺序会让「卡片显示哪个单元」在两种查询方式之间漂移。
pub(super) fn pick_primary_unit(candidates: &[&str], pkg: &str) -> Option<String> {
    if candidates.is_empty() { return None; }
    // 规则 1：stem 与包名完全一致优先
    let exact = format!("{pkg}.service");
    if let Some(m) = candidates.iter().find(|b| **b == exact.as_str()) {
        return Some((*m).to_string());
    }
    // 规则 2：最短 stem；等长取字典序最小（确定性，与输入顺序无关）
    candidates
        .iter()
        .min_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)))
        .map(|s| (*s).to_string())
}

/// 从 `dpkg -L <pkg>` 的输出里挑出该包 shipping 的主 systemd 单元。
///
/// 单包路径：只做「筛选 + 选择」两步的组合，规则本身住在
/// `service_unit_candidates` 与 `pick_primary_unit`，与批量路径共用。
///
/// 抽成纯函数以便单测——不依赖真实 dpkg，fixture 即 `dpkg -L` 的真实片段。
pub(super) fn service_unit_from_dpkg_list(out: &str, pkg: &str) -> Option<String> {
    let candidates = service_unit_candidates(out.lines());
    pick_primary_unit(&candidates, pkg)
}

/// 解析 `dpkg-query -S '*.service'`（`dpkg -S`）的输出，得到「包名 → 候选单元 basename」。
///
/// 输出每行 `包名: /绝对路径`；dpkg 对**同一路径属于多个包**的情形会在冒号前用
/// `, ` 连接（形如 `pkgA, pkgB: /path`，见 dpkg 的 searchoutput）。本机 Debian 13
/// 实测 467 行里没有合并行（无样本可验），这里按文档格式兼容处理——多认几个包
/// 最多让某个包多一个候选，选择规则仍会挑出正确的主单元，不会误报。
///
/// 跳过两类非包-路径行：`diversion by pkg from: /path` / `... to: /path`
/// （冒号左侧含空格，不是包名）与任何右侧不是绝对路径的行。
pub(super) fn service_units_from_dpkg_search(out: &str) -> std::collections::HashMap<String, Vec<String>> {
    let mut map: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for line in out.lines() {
        let Some((lhs, path)) = line.split_once(": ") else { continue };
        if !path.starts_with('/') { continue; }
        // 单元筛选规则与单包路径完全一致（同一函数，不另写一份）
        let cands = service_unit_candidates(std::iter::once(path));
        let Some(base) = cands.first() else { continue };
        for name in lhs.split(',') {
            let name = name.trim();
            // 包名不含空格：这条同时挡掉 `diversion by <pkg> from` 这类行
            if name.is_empty() || name.contains(' ') { continue; }
            map.entry(name.to_string()).or_default().push((*base).to_string());
        }
    }
    map
}

/// apt 的「扩展状态」文件：`apt-mark hold` 在里面给被钉住的包写
/// `Pin: version <当前版本>` + `Pin-Priority: 1001`（自 apt 0.8 起未变）。
pub(super) const APT_EXTENDED_STATES: &str = "/var/lib/apt/extended_states";

/// hold 在 extended_states 里的固定 pin 优先级。
const HOLD_PIN_PRIORITY: &str = "1001";

/// 从 extended_states 文本里解析被 `apt-mark hold` 钉住的包名。
///
/// 段落形如（段间空行分隔）：
/// ```text
/// Package: nginx
/// Architecture: amd64
/// Pin: version 1.26.3-3
/// Pin-Priority: 1001
/// ```
/// 判据必须是**同一段内**既有 `Package:` 又有 `Pin-Priority: 1001`：只看其中一个
/// 会把普通 `apt_preferences` 的 pin（优先级非 1001）或相邻段的字段串进来。
/// 同包多架构会有多个段，输出按首次出现去重。
pub(super) fn holds_from_extended_states(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur: Option<String> = None;
    let mut held = false;
    // 收尾用：把当前段按判据落盘，然后重置段状态
    let flush = |cur: &mut Option<String>, held: &mut bool, out: &mut Vec<String>| {
        if *held {
            if let Some(p) = cur.take() {
                if !out.iter().any(|x| x == &p) {
                    out.push(p);
                }
            }
        }
        *cur = None;
        *held = false;
    };
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            flush(&mut cur, &mut held, &mut out);
            continue;
        }
        if let Some(rest) = t.strip_prefix("Package:") {
            // 缺空行的畸形文件：把上一段按已收集到的状态落盘，再开新段
            flush(&mut cur, &mut held, &mut out);
            cur = Some(rest.trim().to_string());
            continue;
        }
        if let Some(rest) = t.strip_prefix("Pin-Priority:") {
            if rest.trim() == HOLD_PIN_PRIORITY {
                held = true;
            }
        }
    }
    flush(&mut cur, &mut held, &mut out);
    out
}

/// dpkg 存放「每个包安装了哪些文件」的目录。`dpkg -L <pkg>` 读的就是这里的
/// `<pkg>.list`，所以按包直读清单与跑那条命令**同源**，只是省掉 fork/exec。
const DPKG_INFO_DIR: &str = "/var/lib/dpkg/info";

/// 包名是否可安全用于拼 `dpkg/info` 下的路径。
///
/// 面板以 root 运行，而 `service_units` 是 trait 方法、入参来自探测结果而非类型约束：
/// 含 `/` 或 `..` 的名字会把「读已装文件清单」变成「读任意文件」。dpkg 的包名字符集
/// 是 `[a-z0-9][a-z0-9+.-]*`，这里按此收窄，越界一律当作「查不到」。
pub(super) fn safe_pkg_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// 读某包在 dpkg 数据库里的文件清单（内容与 `dpkg -L <pkg>` 的 stdout 逐行等价）。
///
/// 多架构包（`Multi-Arch: same`）在 info 目录里是 `<pkg>:<arch>.list`，故普通名未命中时
/// 再按 `<pkg>:` 前缀扫一次目录并把各架构清单拼起来——排序后才拼，结果才不随目录序漂移。
/// 返回 `None` = 「数据库里没有该包的可读清单」（未装 / 名字非法），调用方据此不渲染入口。
pub(super) fn read_dpkg_lists(dir: &std::path::Path, name: &str) -> Option<String> {
    if !safe_pkg_name(name) {
        return None;
    }
    let plain = dir.join(format!("{name}.list"));
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    if plain.is_file() {
        files.push(plain);
    } else {
        let prefix = format!("{name}:");
        let rd = std::fs::read_dir(dir).ok()?;
        for e in rd.flatten() {
            let fname = e.file_name();
            let s = fname.to_string_lossy();
            if s.starts_with(&prefix) && s.ends_with(".list") {
                files.push(e.path());
            }
        }
        files.sort();
    }
    if files.is_empty() {
        return None;
    }
    let mut out = String::new();
    for f in files {
        out.push_str(&std::fs::read_to_string(f).ok()?);
        out.push('\n');
    }
    Some(out)
}

/// dpkg Status-Abbrev 是否表示「文件在盘上」——**当前状态位（第二位）== 'i'**。
///
/// 三位 = `<期望动作><当前状态><错误标记>`。期望动作在 `apt-mark hold` 后会从
/// `i` 变 `h`：被钉住的包是 `hi ` 而非 `ii `，仍然实打实装着。早期实现只认
/// `ii`，导致 hold 功能上线时被钉住的包**整条从面板消失**（实机回归：
/// hold nginx →「已安装软件」少了 nginx，hold 徽标也无处显示）。
///
/// 其余形态：`rc ` 删剩配置（要）、`un ` 未安装（本就要排除）、
/// `iF`/`iU` 半装半配（坏了，不算可用）。空串/短串保守判 false。
pub(super) fn dpkg_status_installed(status: &str) -> bool {
    status.as_bytes().get(1) == Some(&b'i')
}

#[async_trait]
impl PackageProvider for LinuxPackages {
    fn manager(&self) -> Option<&'static str> { self.manager }

    async fn detect_installed(&self, names: &[&str]) -> Result<Vec<PackageInfo>> {
        if names.is_empty() { return Ok(Vec::new()); }
        let m = self.manager.ok_or(PanelError::Unsupported("package.manager"))?;
        match m {
            // dpkg-query 一次查询全部候选：已安装的行回 `name\tversion`，
            // 未安装的走 stderr（整体退出码非 0）——解析 stdout 即可，无需报错
            "apt" => {
                // 为什么要 `${db:Status-Abbrev}`：dpkg-query 对**未安装**的包名也会输出一行
                // （名字 + 空版本），此前只按"有输出行"判定 → 没装过的 apache2 被列进
                // "已安装软件"（本机实测 apache2 状态 unknown ok not-installed）。
                // Status-Abbrev 三位 = <期望动作><当前状态><错误标记>：`ii ` 已安装、
                // `rc ` 删剩配置、`un ` 未安装。判据取**第二位**（当前状态）== 'i'：
                // 第一位（期望动作）在 `apt-mark hold` 后会从 i 变 h——被钉住的包是
                // `hi ` 而非 `ii `，只认 "ii" 会让钉住的包整条从面板消失
                // （实机：hold nginx 后「已安装软件」少了 nginx，且 hold 徽标无处显示）。
                // 不能改用"版本非空"判断——那只是绕开同一个问题的表面现象。
                let fmt = "${Package}\t${Version}\t${db:Status-Abbrev}\n";
                let mut args: Vec<&str> = vec!["-W", "-f", fmt];
                args.extend_from_slice(names);
                let out = crate::cmd::run(Bin::Dpkg, &args,
                    CmdOpt { timeout: Duration::from_secs(30), ..Default::default() }).await?;
                Ok(out.stdout.lines().filter_map(|l| {
                    let mut it = l.split('\t');
                    let n = it.next()?.trim();
                    let v = it.next()?.trim();
                    let status = it.next()?.trim();
                    // 第二位 == 'i'（installed）：同时接纳 `ii `（普通已装）与
                    // `hi `（apt-mark hold 钉住的已装）；排除 `rc `/`un `/半装态。
                    if !dpkg_status_installed(status) { return None }
                    Some(PackageInfo {
                        name: n.to_string(),
                        version: Some(v.to_string()).filter(|s| !s.is_empty()),
                        manager: "apt".into(),
                        binaries: Vec::new(),
                    })
                }).collect())
            }
            // dnf/yum list installed：行形如 `nginx.x86_64  1:1.24.0-1  @appstream`
            "dnf" | "yum" => {
                let bin = if m == "dnf" { Bin::Dnf } else { Bin::Yum };
                let mut args: Vec<&str> = vec!["-q", "list", "installed"];
                args.extend_from_slice(names);
                let out = crate::cmd::run(bin, &args,
                    CmdOpt { timeout: Duration::from_secs(60), ..Default::default() }).await?;
                let wanted: std::collections::HashSet<&str> = names.iter().copied().collect();
                Ok(out.stdout.lines().filter_map(|l| {
                    let first = l.split_whitespace().next()?;
                    let (n, _arch) = first.rsplit_once('.')?;
                    if !wanted.contains(n) { return None; }
                    let version = l.split_whitespace().nth(1).map(|s| s.to_string());
                    Some(PackageInfo {
                        name: n.to_string(), version,
                        manager: m.to_string(), binaries: Vec::new(),
                    })
                }).collect())
            }
            // apk info -e <n>：已安装退出码 0，stdout 形如 `nginx-1.24.0-r6`
            "apk" => {
                let mut found = Vec::new();
                for n in names {
                    let out = crate::cmd::run(Bin::Apk, &["info", "-e", n],
                        CmdOpt { timeout: Duration::from_secs(15), ..Default::default() }).await?;
                    if out.code == Some(0) {
                        let version = out.stdout.trim()
                            .strip_prefix(&format!("{n}-")).map(|s| s.to_string());
                        found.push(PackageInfo {
                            name: (*n).to_string(), version,
                            manager: "apk".into(), binaries: Vec::new(),
                        });
                    }
                }
                Ok(found)
            }
            // zypper se -i -x <n>：精确匹配已安装，行形如 `i | nginx | 1.24.0 | ...`
            "zypper" => {
                let mut found = Vec::new();
                for n in names {
                    let out = crate::cmd::run(Bin::Zypper,
                        &["--non-interactive", "se", "-i", "-x", n],
                        CmdOpt { timeout: Duration::from_secs(30), ..Default::default() }).await?;
                    for l in out.stdout.lines() {
                        let f: Vec<&str> = l.split('|').map(str::trim).collect();
                        if f.len() >= 3 && f[0] == "i" && f[1] == *n {
                            found.push(PackageInfo {
                                name: (*n).to_string(),
                                version: Some(f[2].to_string()).filter(|s| !s.is_empty()),
                                manager: "zypper".into(), binaries: Vec::new(),
                            });
                            break;
                        }
                    }
                }
                Ok(found)
            }
            _other => Err(PanelError::Unsupported("package.detect")),
        }
    }

    async fn service_unit(&self, name: &str) -> Result<Option<String>> {
        match self.manager {
            // 直接问 dpkg 这个包装了哪些 .service 文件，绕开 systemctl list-units 对
            // enabled-but-dead 单元的遗漏（详见 PackageProvider::service_unit 的说明）。
            Some("apt") => {
                let out = crate::cmd::run(
                    Bin::Dpkg, &["-L", name],
                    CmdOpt { timeout: Duration::from_secs(10), ..Default::default() },
                ).await?;
                Ok(service_unit_from_dpkg_list(&out.stdout, name))
            }
            _ => Ok(None),
        }
    }

    /// 批量版：一次 `dpkg -S '*.service'` 拿全系统「服务文件 → 所属包」，
    /// 本地按入参包名分组后再走与单条**完全相同**的选择规则。
    ///
    /// 为什么不是「循环调 service_unit」：软件列表页要为每个已装的白名单包渲染
    /// 服务入口，逐包 `dpkg -L`（本机实测单次约 24ms）在二十余个包上就是二十余次
    /// fork/exec、近半秒的串行等待；而一次全量 `dpkg -S '*.service'` 本机实测
    /// 0.20s / 467 行，且与包数量无关。
    ///
    /// 失败语义与单条对齐：**查不到一律 `None`**（=「该包没有可管理的常驻服务」），
    /// 不报错——否则一个包查不到就让整页软件列表挂掉。唯一例外是输出被截断
    /// （`max_output` 上限），那说明分组表不全、继续用会**谎报**某些包「没有服务」，
    /// 故返回 Err 让上层显式降级并留日志。
    async fn service_units(&self, names: &[&str]) -> Result<std::collections::HashMap<String, Option<String>>> {
        if names.is_empty() { return Ok(std::collections::HashMap::new()); }
        let none_for_all = |names: &[&str]| -> std::collections::HashMap<String, Option<String>> {
            names.iter().map(|n| ((*n).to_string(), None)).collect()
        };
        match self.manager {
            Some("apt") => {
                // 首选直读 dpkg 自己的文件清单（`dpkg -L` 的同一份数据）：一次软件页
                // 刷新原本要为「服务入口」跑一次全库反查（`dpkg -S '*.service'`），
                // 而白名单只有二十来个包——按包读 `.list` 是几次小文件 IO，零子进程。
                // 目录不存在（非 dpkg 布局的精简镜像）时退回原全局反查，行为不退化。
                let dir = std::path::Path::new(DPKG_INFO_DIR);
                if dir.is_dir() {
                    // 读 `.list` 是内容级 IO（每个包一个文件、多架构还要扫目录）：
                    // 统一进 blocking 池，不在 async worker 上直接读盘。
                    let dir = dir.to_path_buf();
                    let names_owned: Vec<String> = names.iter().map(|n| (*n).to_string()).collect();
                    return crate::fs::blocking(move || {
                        names_owned
                            .into_iter()
                            .map(|n| {
                                let unit = read_dpkg_lists(&dir, &n)
                                    .as_deref()
                                    .and_then(|out| service_unit_from_dpkg_list(out, &n));
                                (n, unit)
                            })
                            .collect()
                    })
                    .await;
                }
                let out = crate::cmd::run(
                    Bin::Dpkg, &["-S", "*.service"],
                    CmdOpt { timeout: Duration::from_secs(10), ..Default::default() },
                ).await?;
                if out.truncated {
                    // 不返回「部分结果」：缺的那部分会被当成「没有服务」，是静默谎报
                    return Err(PanelError::Command {
                        bin: Bin::Dpkg.as_str().into(),
                        detail: format!(
                            "dpkg -S '*.service' 输出被截断（上限 {} 字节），无法可靠关联服务单元",
                            CmdOpt::default().max_output
                        ),
                    });
                }
                let table = service_units_from_dpkg_search(&out.stdout);
                Ok(names.iter().map(|n| {
                    let unit = table.get(*n).and_then(|c| {
                        let refs: Vec<&str> = c.iter().map(|s| s.as_str()).collect();
                        pick_primary_unit(&refs, n)
                    });
                    ((*n).to_string(), unit)
                }).collect())
            }
            // 非 apt：无 `dpkg -S` 原语，也没有别的一次性反查手段，保持「无服务入口」语义
            _ => Ok(none_for_all(names)),
        }
    }

    async fn install(&self, n: &str, version: Option<&str>, cb: Box<dyn Fn(String) + Send + Sync>) -> Result<()> {
        let m = self.manager.ok_or(PanelError::Unsupported("package.manager"))?;
        // CmdOpt 的回调是 &str 签名；这里把 trait 的 String 回调包一层适配
        let on_line: std::sync::Arc<dyn Fn(&str) + Send + Sync> =
            std::sync::Arc::new(move |line: &str| cb(line.to_string()));
        // 拼装交给包管理器的安装目标：apt 用 name=version，其余用 name-version，无版本则原样。
        let target = pkg_install_target(m, n, version);
        match m {
            "apt" => {
                // DEBIAN_FRONTEND 防止 debconf 弹窗卡死（stdin 已关，弹窗只会挂到超时）
                let env = std::iter::once((
                    "DEBIAN_FRONTEND".to_string(),
                    std::ffi::OsString::from("noninteractive"),
                )).collect::<std::collections::HashMap<_, _>>();
                let mk = |on: std::sync::Arc<dyn Fn(&str) + Send + Sync>| CmdOpt {
                    timeout: Duration::from_secs(1800),
                    on_line: Some(on),
                    env: env.clone(),
                    ..Default::default()
                };
                let args = ["install", "-y", "-o", "Dpkg::Options::=--force-confold",
                            "-o", APT_LOCK_TIMEOUT, target.as_str()];
                let mut o = crate::cmd::run_package_write(Bin::Apt, &args, mk(on_line.clone())).await?;
                let stale = o.code != Some(0) && (
                    o.stderr.contains("Unable to locate package")
                        || o.stdout.contains("Unable to locate package"));
                if stale {
                    // 软件源列表过期：刷新后重试一次（只重试一次，防止雪崩）
                    on_line("[panel] apt 软件源列表可能过期，执行 apt-get update 后重试");
                    crate::cmd::run_package_write_checked(Bin::Apt, &["-o", APT_LOCK_TIMEOUT, "update"],
                        CmdOpt { timeout: Duration::from_secs(300), on_line: Some(on_line.clone()), ..Default::default() }).await?;
                    o = crate::cmd::run_package_write(Bin::Apt, &args, mk(on_line)).await?;
                }
                if o.code != Some(0) {
                    // 指定版本但仓库里没有该版本时，apt 报 'Version x for y was not found'，
                    // 原话甩给用户看不懂；转成中文提示，避免等 30 分钟超时后才懵。
                    let detail = match version {
                        Some(v) if o.stderr.contains("was not found") || o.stderr.contains("has no candidate") =>
                            format!("指定版本 {v} 在软件源中不可用（可能未收录或需启用 backports/security 源）"),
                        _ => panel_core::sanitize::stderr(&o.stderr),
                    };
                    return Err(PanelError::Command { bin: "apt-get".into(), detail });
                }
                Ok(())
            }
            "dnf" => pkg_run_streamed(Bin::Dnf, &["install", "-y", target.as_str()], on_line).await,
            "yum" => pkg_run_streamed(Bin::Yum, &["install", "-y", target.as_str()], on_line).await,
            "apk" => pkg_run_streamed(Bin::Apk, &["add", target.as_str()], on_line).await,
            "zypper" => pkg_run_streamed(Bin::Zypper, &["--non-interactive", "install", "-y", target.as_str()], on_line).await,
            _other => Err(PanelError::Unsupported("package.install")),
        }
    }

    async fn remove(&self, n: &str) -> Result<()> {
        let m = self.manager.ok_or(PanelError::Unsupported("package.manager"))?;
        let (bin, args): (Bin, Vec<&str>) = match m {
            "apt" => (Bin::Apt, vec!["remove", "-y", "-o", APT_LOCK_TIMEOUT, n]),
            "dnf" => (Bin::Dnf, vec!["remove", "-y", n]),
            "yum" => (Bin::Yum, vec!["remove", "-y", n]),
            "apk" => (Bin::Apk, vec!["del", n]),
            "zypper" => (Bin::Zypper, vec!["--non-interactive", "remove", "-y", n]),
            _other => return Err(PanelError::Unsupported("package.remove")),
        };
        pkg_run(bin, &args).await
    }

    async fn list_versions(&self, n: &str) -> Result<PackageVersions> {
        let m = self.manager.ok_or(PanelError::Unsupported("package.manager"))?;
        match m {
            "apt" => {
                // LC_ALL=C 是必须的：apt 输出标题随 locale 变化（中文下是"版本列表："，
                // 英文才是 "Version table:"），按字面量找标题在非英语环境会直接解析为空。
                let mut env = std::collections::HashMap::new();
                env.insert("LC_ALL".to_string(), std::ffi::OsString::from("C"));
                let o = crate::cmd::run(Bin::AptCache, &["policy", n], CmdOpt {
                    timeout: Duration::from_secs(30), env, ..Default::default()
                }).await?;
                Ok(PackageVersions {
                    versions: parse_apt_policy_versions(&o.stdout),
                    installed: parse_apt_policy_installed(&o.stdout),
                })
            }
            // dnf/yum 也有版本查询，但面板当前发行版支持面以 apt 为主；
            // 返回空列表让调用方退回"装最新版"，而不是报 unsupported 挡住安装。
            _other => Ok(PackageVersions::default()),
        }
    }

    async fn ensure_repo(&self, logical: &str, on_line: Box<dyn Fn(String) + Send + Sync>) -> Result<()> {
        // 仅 apt 发行版支持加 apt 源；其它发行版（dnf/apk/...）无对应实现，直接报 unsupported
        let m = self.manager.ok_or(PanelError::Unsupported("package.manager"))?;
        if m != "apt" {
            return Err(PanelError::Unsupported("package.ensure_repo (non-apt)"));
        }
        match crate::linux::repo::third_party_repo(logical) {
            // 命中第三方源：下载校验 GPG → 写 keyring/sources → apt update
            Some(repo) => crate::linux::repo::ensure_third_party_repo(repo, on_line).await,
            // 白名单内普通包 / 无第三方源的包（含 minio）：no-op，不影响既有路径
            None => Ok(()),
        }
    }

    /// 只读探测：给定**真实包名**，报出其中「版本表最高版本高于已安装版本」的项。
    ///
    /// 为什么不用 `apt list --upgradable`（此前实现）：它按 apt 的 **Candidate** 判定，
    /// 而 Candidate 会被 pin / `NotAutomatic` / 源优先级压低。一旦 Candidate 低于已安装
    /// 版本，apt 就**永不列出**该包——哪怕版本表里另有更高版本（实测：pin 后 Candidate
    /// 降到 1.30.2，版本表最高仍是 1.30.5）。用户侧表现即「官方源明明有新版，面板却永远
    /// 不提示有更新」。改用版本表最高版与已装版本直接比较，与安装弹窗默认值（versions[0]）
    /// **同源**，两处判据不可能再打架。
    ///
    /// 只实现了 apt 的批量查询；其它包管理器返回空列表（探测是锦上添花，非错误）。
    async fn upgradable(&self, names: &[&str]) -> Result<Vec<UpgradablePkg>> {
        let Some(mgr) = self.manager else { return Ok(Vec::new()) };
        if mgr != "apt" || names.is_empty() { return Ok(Vec::new()) }
        // LC_ALL=C 必需：解析依赖 "Version table:" / "Installed:" 两个英文标题，
        // 非英语 locale 下会本地化（本机中文下是"版本列表："），解析将恒为空。
        let mut env = std::collections::HashMap::new();
        env.insert("LC_ALL".to_string(), std::ffi::OsString::from("C"));
        // 一次查全部：apt-cache policy 支持多包，逐个 spawn 实测 20 个包 ~1.5s，批量 ~0.6s。
        let mut args: Vec<&str> = vec!["policy"];
        args.extend_from_slice(names);
        let o = match crate::cmd::run(Bin::AptCache, &args, CmdOpt {
            timeout: Duration::from_secs(60), env, ..Default::default()
        }).await {
            Ok(o) => o,
            // 探测是锦上添花：任何失败都降级为空列表，绝不拖累整页。
            Err(e) => {
                tracing::warn!("apt-cache policy failed: {e}");
                return Ok(Vec::new());
            }
        };
        // 源配置损坏等致命错误下 apt 退出非 0，此时 stdout 为空，解析结果自然为空。
        if o.code != Some(0) {
            tracing::warn!("apt-cache policy exited {:?}, treating as no upgradable", o.code);
        }
        let mut res: Vec<UpgradablePkg> = Vec::new();
        for (name, body) in split_apt_policy_blocks(&o.stdout) {
            // apt 把"找不到的包"写 stderr、不产生块；这里再按请求名过滤一次，
            // 防止解析意外把非请求包当结果返回。
            if !names.contains(&name.as_str()) { continue; }
            let installed = parse_apt_policy_installed(&body);
            let versions = parse_apt_policy_versions(&body);
            let Some((current, candidate)) =
                crate::traits::upgradable_pair(installed.as_deref(), &versions)
            else { continue };
            // 跨主版本判定（PostgreSQL 17→18 / Node.js 20→24）交给共享函数，
            // 与升级接口守卫同一套逻辑，避免两处各写一份漂移。
            // 必须先算好：结构体字段按书写顺序求值，写在 current/candidate 之后
            // 就是"借用已移动的值"，编译期直接报 E0382。
            let major = crate::traits::version_major_jump(&current, &candidate);
            res.push(UpgradablePkg { name, current, candidate, major });
        }
        Ok(res)
    }

    async fn holds(&self) -> Result<Vec<String>> {
        // 非 apt 一律空集：语义是「此系统无 hold 概念」，不是错误。
        if self.manager != Some("apt") { return Ok(Vec::new()); }
        // 首选直读 apt 的扩展状态文件：`apt-mark showhold` 的数据源就是它，但那条
        // 命令要先加载整个 pkgCache（本机实测 3s 量级，是软件页最贵的一步之一）。
        // 文件不可读（极精简镜像 / 权限异常）时退回命令——保留原语义：apt-mark
        // 缺失应如实报错，不能把「查不到」伪装成「没有 hold」。
        // 内容级 IO ⇒ 进 blocking 池（该文件在装了上千个包的机器上可达数百 KB）。
        if let Ok(Ok(text)) = crate::fs::blocking(|| std::fs::read_to_string(APT_EXTENDED_STATES)).await {
            return Ok(holds_from_extended_states(&text));
        }
        let out = crate::cmd::run_checked(
            Bin::AptMark, &["showhold"],
            CmdOpt { timeout: Duration::from_secs(15), ..Default::default() },
        ).await?;
        Ok(out.stdout.lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect())
    }

    async fn set_hold(&self, name: &str, held: bool) -> Result<()> {
        let m = self.manager.ok_or(PanelError::Unsupported("package.manager"))?;
        if m != "apt" { return Err(PanelError::Unsupported("package.hold")); }
        // 子命令编译期二选一；包名由调用方白名单校验后作为单个 argv 传入。
        let sub = if held { "hold" } else { "unhold" };
        crate::cmd::run_package_write_checked(
            Bin::AptMark, &[sub, name],
            CmdOpt { timeout: Duration::from_secs(30), ..Default::default() },
        ).await?;
        Ok(())
    }
}

/// 从 `apt-cache policy <pkg>` 输出里抽版本（新→旧由 apt 自身顺序决定）。
///
/// 输出形态（LC_ALL=C）：
/// ```text
/// nginx:
///   Installed: (none)
///   Candidate: 1.26.3-3+deb13u9
///   Version table:
///      1.26.3-3+deb13u9 500
///         500 http://security.debian.org/... amd64 Packages
///      1.26.3-3+deb13u7 500
///         500 http://deb.debian.org/... amd64 Packages
/// ```
/// 版本行 = 缩进 + 版本 + 空白 + 优先级数字；其下更深的缩进是来源行，须跳过
/// （来源行也可能以数字开头，按"缩进更浅 + 尾随优先级"才能区分）。
pub(crate) fn parse_apt_policy_versions(out: &str) -> Vec<String> {
    let mut versions: Vec<String> = Vec::new();
    let mut in_table = false;
    for line in out.lines() {
        // 必须按 trim 后判定：apt 输出里该标题本身是缩进的（"  Version table:"），
        // 直接用 starts_with 会永远匹配不上 → 解析结果恒为空（弹窗只余"最新版"）。
        if line.trim_start().starts_with("Version table:") { in_table = true; continue; }
        if !in_table { continue; }
        let t = line.trim();
        if t.is_empty() { continue; }
        // apt 用 "***" 标记当前已安装的那一行（形如 "*** 5:8.0.2-3+deb13u3 500"），
        // 不剥掉它就是三列 → 会被下面的"恰好两列"判定跳过，导致**已安装的包
        // 漏掉自己正在用的版本**（nginx 未装不触发，redis 已装才暴露）。
        let t = t.trim_start_matches('*').trim_start();
        // 形如 "1.26.3-3+deb13u9 500"：两列，第二列是纯数字优先级
        let mut it = t.split_whitespace();
        match (it.next(), it.next(), it.next()) {
            (Some(v), Some(prio), None) if prio.chars().all(|c| c.is_ascii_digit())
                && !versions.contains(&v.to_string()) => { versions.push(v.to_string()); }
            // 来源行（"500 http://..."）是三列，直接跳过
            _ => {}
        }
    }
    versions
}

/// 从 `apt-cache policy` 输出里取当前**已安装**版本（`Installed:` 行）。
///
/// 未安装时 apt 输出 `Installed: (none)`，此时返回 None。
/// 交给 apt 自己回答而不是让前端反查已安装列表：逻辑名↔真实包名不一致时
/// （php-fpm ↔ php8.4-fpm）前端反查会漏，apt 不会。
pub(crate) fn parse_apt_policy_installed(out: &str) -> Option<String> {
    for line in out.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("Installed:") {
            let v = v.trim();
            // (none) 是 apt 表示"未安装"的固定写法
            if v.is_empty() || v == "(none)" { return None; }
            return Some(v.to_string());
        }
    }
    None
}

/// 把 `apt-cache policy <pkg>...` 的**多包**输出切成 `(包名, 该包正文)` 对。
///
/// 多包一次查询是刻意的：逐个 spawn 实测 20 个包 ~1.5s，单次批量 ~0.6s。
/// 块头是**行首顶格**（无缩进）的 `名字:`；其余行（`Installed:` / `Candidate:` /
/// `Version table:` / 版本行 / 来源行）都缩进，属当前块。apt 把"找不到的包"写 stderr、
/// 不产生块，故调用方仍需按请求名过滤。
///
/// 本机实测形态（LC_ALL=C）：
/// ```text
/// nginx:
///   Installed: (none)
///   Candidate: 1.30.5-1~trixie
///   Version table:
///      1.30.5-1~trixie 500
///         500 https://nginx.org/packages/debian trixie/nginx amd64 Packages
/// redis-server:
///   Installed: 6:8.10.2-1rl1~trixie1
/// ```
pub(crate) fn split_apt_policy_blocks(out: &str) -> Vec<(String, String)> {
    let mut res: Vec<(String, String)> = Vec::new();
    for line in out.lines() {
        if let Some(name) = policy_block_header(line) {
            res.push((name, String::new()));
            continue;
        }
        if let Some((_, body)) = res.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    res
}

/// 判定某行是否为 `apt-cache policy` 的包块头：**顶格**且以 `:` 结尾，`:` 前是合法包名。
///
/// 顶格是必要条件（`Installed:` / `Version table:` 都缩进）；以 `:` 结尾则顺带排掉
/// apt 写在第 0 列的错误行——它们是 `N: Unable to locate package foo` 这种"以包名
/// 结尾"的形态，`strip_suffix(':')` 直接返回 None。
pub(super) fn policy_block_header(line: &str) -> Option<String> {
    if line.starts_with(' ') || line.starts_with('\t') { return None; }
    let name = line.strip_suffix(':')?;
    if name.is_empty() { return None; }
    // 排除 apt 的单字母消息前缀（N:/W:/E:）
    if name.len() == 1 && matches!(name, "N" | "W" | "E") { return None; }
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        .then(|| name.to_string())
}

/// 安装类长命令统一出口：流式回调 + 30 分钟超时（对齐任务队列上限）。
pub(super) async fn pkg_run_streamed(bin: Bin, args: &[&str], on_line: std::sync::Arc<dyn Fn(&str) + Send + Sync>) -> Result<()> {
    let o = crate::cmd::run_package_write(bin, args, CmdOpt {
        timeout: Duration::from_secs(1800), on_line: Some(on_line), ..Default::default()
    }).await?;
    if o.code != Some(0) {
        return Err(PanelError::Command { bin: bin.as_str().into(), detail: panel_core::sanitize::stderr(&o.stderr) });
    }
    Ok(())
}

/// 卸载类命令统一出口：无流式输出需求。
pub(super) async fn pkg_run(bin: Bin, args: &[&str]) -> Result<()> {
    let o = crate::cmd::run_package_write(bin, args, CmdOpt { timeout: Duration::from_secs(1800), ..Default::default() }).await?;
    if o.code != Some(0) {
        return Err(PanelError::Command { bin: bin.as_str().into(), detail: panel_core::sanitize::stderr(&o.stderr) });
    }
    Ok(())
}


