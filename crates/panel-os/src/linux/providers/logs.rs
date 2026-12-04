use super::*;


/// 统一日志源：**journald 优先**（有 `journalctl`），站点访问/错误日志走**文件 tail**。
///
/// 约束（与 `routes/logs.rs` 一致）：
/// - 行数上限 2000（服务端强制）；
/// - 过滤是**字面量子串**——journalctl `--grep` 是正则（ReDoS 风险），故在 Rust 侧过滤；
/// - 文件 tail 有界（最多回读 4MB），follow 用 500ms 轮询并检测轮转/截断。
pub struct LinuxLogs {
    backend: Option<LogBackend>,
    paths: Arc<LinuxPathLayout>,
}

impl LinuxLogs {
    pub fn detect(paths: Arc<LinuxPathLayout>) -> Self {
        let backend = if which("journalctl") { Some(LogBackend::Journald) } else { None };
        Self { backend, paths }
    }

    fn has_journal(&self) -> bool { matches!(self.backend, Some(LogBackend::Journald)) }

    /// 是否至少有一个可用日志源（journald 或站点日志文件）。能力位据此判定。
    pub fn available(&self) -> bool {
        if self.has_journal() { return true; }
        std::fs::read_dir(self.paths.site_log_dir())
            .map(|rd| rd.flatten().any(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.ends_with(".access.log") || n.ends_with(".error.log")
            }))
            .unwrap_or(false)
    }

    /// 站点日志源 id → 文件路径：`site:<stem>/access|error`
    fn site_file(&self, id: &str) -> Option<PathBuf> {
        let rest = id.strip_prefix("site:")?;
        let (stem, which) = rest.split_once('/')?;
        let ext = match which { "access" => "access.log", "error" => "error.log", _ => return None };
        Some(self.paths.site_log_dir().join(format!("{stem}.{ext}")))
    }
}

pub(super) fn is_file_source(kind: LogSourceKind) -> bool {
    matches!(kind, LogSourceKind::SiteAccess | LogSourceKind::SiteError | LogSourceKind::CustomFile)
}

/// 有界文件 tail：最多回读 4MB，取最后 n 行，按需字面量过滤。
pub(super) fn read_file_tail(path: &Path, n: usize, grep: Option<&str>, q: &LogQuery) -> Vec<LogLine> {
    use std::io::{Read, Seek, SeekFrom};
    const CAP: u64 = 4 * 1024 * 1024;
    let Ok(mut f) = std::fs::File::open(path) else { return Vec::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > CAP { let _ = f.seek(SeekFrom::Start(len - CAP)); }
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let mut it = text.lines();
    if len > CAP { it.next(); }   // 截断处的首行可能不完整 → 丢弃
    let mut out: Vec<LogLine> = it
        .filter(|l| grep.map(|g| g.is_empty() || l.contains(g)).unwrap_or(true))
        .map(|l| LogLine { ts_unix: None, level: None, text: l.to_string() })
        // level / since 与统计（analyze::level_idx → normalize_log_level）同口径。
        // 文件源的行没有时间戳：since 命中不了任何行——这是诚实的（"只要某时刻
        // 之后的日志"，而我们从不知道这些行的时刻），前端会按数据禁用该控件。
        .filter(|l| crate::traits::level_matches(q.level.as_deref(), l.level.as_deref(), &l.text))
        .filter(|l| crate::traits::ts_in_window(l.ts_unix, q))
        .collect();
    if out.len() > n { out = out.split_off(out.len() - n); }
    out
}

/// 单次 follow 读取上限（与一次性 tail 的 4MB 回读上限同口径）。
/// 日志暴涨时不能一次 `read_to_end` 把整个文件读进内存——只读到上限，
/// 剩余部分下一轮（500ms 后）继续。
const FOLLOW_READ_CAP: u64 = 4 * 1024 * 1024;

/// 读 `pos` 之后的新增内容。返回 `(新位置, 文本)`；文件不可读/未变化返回 `None`。
///
/// 这是**阻塞**函数：调用方必须放到 `spawn_blocking` 里，不能直接在 async
/// task 中调用（`std::fs` 会钉住 tokio worker）。
fn read_follow_delta(path: &Path, pos: u64) -> Option<(u64, String)> {
    use std::io::{Read, Seek, SeekFrom};
    let meta = std::fs::metadata(path).ok()?;
    // 轮转/截断：文件比上次位置短，从头重读。
    let from = if meta.len() < pos { 0 } else { pos };
    if meta.len() == from { return Some((from, String::new())); }
    let mut f = std::fs::File::open(path).ok()?;
    f.seek(SeekFrom::Start(from)).ok()?;
    let mut buf = Vec::new();
    f.take(FOLLOW_READ_CAP).read_to_end(&mut buf).ok()?;
    let next = from + buf.len() as u64;
    Some((next, String::from_utf8_lossy(&buf).into_owned()))
}

/// 文件跟随：500ms 轮询读新增行；文件被截断/轮转（长度回退）即从头重读。
/// level 与一次性读同口径（normalize_log_level 文本兜底）。
pub(super) fn follow_file(path: PathBuf, grep: Option<String>, level: Option<String>) -> tokio::sync::mpsc::Receiver<LogLine> {
    let (tx, rx) = tokio::sync::mpsc::channel::<LogLine>(64);
    tokio::spawn(async move {
        let mut pos: u64 = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let mut iv = tokio::time::interval(Duration::from_millis(500));
        loop {
            iv.tick().await;
            let p = path.clone();
            let from = pos;
            // 文件 I/O 全部搬进 blocking 池：此前在 async task 里直接 std::fs +
            // read_to_end，每个跟随者每 500ms 钉住一个 tokio worker，日志暴涨时
            // 还会无界读入内存。
            let Ok(Some((next, text))) =
                tokio::task::spawn_blocking(move || read_follow_delta(&p, from)).await
            else { continue };
            pos = next;
            for line in text.lines() {
                if let Some(g) = &grep {
                    if !g.is_empty() && !line.contains(g.as_str()) { continue; }
                }
                if !crate::traits::level_matches(level.as_deref(), None, line) { continue; }
                if tx.send(LogLine { ts_unix: None, level: None, text: line.to_string() }).await.is_err() {
                    return;
                }
            }
        }
    });
    rx
}

pub(super) fn journal_source_args(src: &LogSource) -> Vec<String> {
    match src.kind {
        LogSourceKind::Panel => vec!["-u".into(), "panel.service".into()],
        LogSourceKind::Service => vec!["-u".into(), src.id.clone()],
        _ => Vec::new(),   // system：不加过滤
    }
}

pub(super) fn prio_name(p: &str) -> String {
    match p { "0" | "1" | "2" | "3" => "error", "4" => "warn", "5" | "6" => "info", "7" => "debug",
              _ => "info" }.to_string()
}

/// 解析 `journalctl -o json` 的单行。
pub(crate) fn parse_journal_json(line: &str) -> Option<LogLine> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let text = match v.get("MESSAGE") {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => return None,
    };
    let ts_unix = v
        .get("__REALTIME_TIMESTAMP")
        .and_then(|x| x.as_str())
        .and_then(|s| s.parse::<i64>().ok())
        .map(|us| us / 1_000_000);
    let level = v.get("PRIORITY").and_then(|x| x.as_str()).map(prio_name);
    Some(LogLine { ts_unix, level, text })
}

pub(super) async fn journal_read(src: &LogSource, n: usize, q: &LogQuery) -> Result<Vec<LogLine>> {
    // 过滤在 Rust 侧做（journalctl --grep 是正则）：多取一些再筛，保证过滤后仍够 n 行。
    // level 同理——且刻意**不**用 journalctl 的 -p：那是"此级及更严重"的阈值语义，
    // 与面板统计/筛选的"精确档位"口径不同（选 warn 应只出 warn，不该混入 error）。
    let filtered = q.grep.is_some() || q.level.is_some();
    let fetch = if filtered { (n * 8).min(2000) } else { n };
    let mut args: Vec<String> = vec![
        "-n".into(), fetch.to_string(), "--no-pager".into(), "-o".into(), "json".into(),
    ];
    args.extend(journal_source_args(src));
    // since 走 journalctl 原生参数：@<unix> 精确到秒，服务端过滤，无需拉回再丢
    if let Some(s) = q.since_unix { args.push("--since".into()); args.push(format!("@{s}")); }
    if let Some(u) = q.until_unix { args.push("--until".into()); args.push(format!("@{u}")); }
    let aref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = crate::cmd::run(
        Bin::Journalctl, &aref,
        CmdOpt { timeout: Duration::from_secs(10), ..Default::default() },
    ).await?;
    let mut lines: Vec<LogLine> = out.stdout
        .lines()
        .filter_map(parse_journal_json)
        .filter(|l| q.grep.as_deref().map(|g| g.is_empty() || l.text.contains(g)).unwrap_or(true))
        .filter(|l| crate::traits::level_matches(q.level.as_deref(), l.level.as_deref(), &l.text))
        .filter(|l| crate::traits::ts_in_window(l.ts_unix, q))
        .collect();
    if lines.len() > n { lines = lines.split_off(lines.len() - n); }
    Ok(lines)
}

pub(super) fn journal_follow(src: &LogSource) -> Result<tokio::sync::mpsc::Receiver<String>> {
    let mut args: Vec<String> = vec![
        "-f".into(), "-n".into(), "0".into(), "--no-pager".into(), "-o".into(), "json".into(),
    ];
    args.extend(journal_source_args(src));
    let aref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    crate::cmd::spawn_stream(Bin::Journalctl, &aref, 64)
}

#[async_trait]
impl LogProvider for LinuxLogs {
    fn backend(&self) -> LogBackend { self.backend.unwrap_or(LogBackend::File) }

    async fn sources(&self) -> Result<Vec<LogSource>> {
        let mut v = Vec::new();
        if self.has_journal() {
            v.push(LogSource { id: "system".into(), label: "系统日志（journald）".into(), kind: LogSourceKind::System });
            v.push(LogSource { id: "panel".into(), label: "面板日志（journald）".into(), kind: LogSourceKind::Panel });
        }
        // 站点访问/错误日志（扫描 site_log_dir，与建站写入方同源；无需 DB）
        let dir = self.paths.site_log_dir();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            let mut items: Vec<(String, String, LogSourceKind)> = Vec::new();
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if let Some(stem) = name.strip_suffix(".access.log") {
                    items.push((format!("site:{stem}/access"), format!("站点 {stem} · 访问日志"), LogSourceKind::SiteAccess));
                } else if let Some(stem) = name.strip_suffix(".error.log") {
                    items.push((format!("site:{stem}/error"), format!("站点 {stem} · 错误日志"), LogSourceKind::SiteError));
                }
            }
            items.sort_by(|a, b| a.0.cmp(&b.0));
            for (id, label, kind) in items {
                v.push(LogSource { id, label, kind });
            }
        }
        Ok(v)
    }

    async fn read(&self, src: &LogSource, q: LogQuery) -> Result<Vec<LogLine>> {
        let n = q.lines.clamp(1, 2000);
        if is_file_source(src.kind) {
            let path = self.site_file(&src.id)
                .ok_or_else(|| PanelError::NotFound(format!("log source {}", src.id)))?;
            return Ok(read_file_tail(&path, n, q.grep.as_deref(), &q));
        }
        if self.has_journal() {
            return journal_read(src, n, &q).await;
        }
        unsupported!("logs.read: 无 journald 且非文件源")
    }

    async fn follow(&self, src: &LogSource, q: LogQuery) -> Result<tokio::sync::mpsc::Receiver<LogLine>> {
        if is_file_source(src.kind) {
            let path = self.site_file(&src.id)
                .ok_or_else(|| PanelError::NotFound(format!("log source {}", src.id)))?;
            return Ok(follow_file(path, q.grep.clone(), q.level.clone()));
        }
        if self.has_journal() {
            let mut raw = journal_follow(src)?;
            let (tx, rx) = tokio::sync::mpsc::channel::<LogLine>(64);
            // level 在解析后过滤（PRIORITY 字段此时才可用）；与一次性读同口径
            let level = q.level.clone();
            tokio::spawn(async move {
                while let Some(l) = raw.recv().await {
                    let parsed = parse_journal_json(&l)
                        .unwrap_or(LogLine { ts_unix: None, level: None, text: l.clone() });
                    if !crate::traits::level_matches(level.as_deref(), parsed.level.as_deref(), &parsed.text) {
                        continue;
                    }
                    if tx.send(parsed).await.is_err() { break; }
                }
            });
            return Ok(rx);
        }
        unsupported!("logs.follow: 无 journald 且非文件源")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::PathLayout;

    /// 真行为测试：日志页只能从「建站写入的那一个目录」发现站点日志。
    ///
    /// 曾经 provider 扫 `<log>/web`、`sites` 写 `<data>/log`：两边都不报错、
    /// 编译与既有单测全绿，只是日志页永远列不出新建站点的日志。断言必须落在
    /// "真建文件 → 真跑 sources/read"，只读源码字符串挡不住这种分叉。
    #[tokio::test]
    async fn site_log_sources_come_from_the_writers_directory_only() {
        let root = std::env::temp_dir().join(format!(
            "panel-site-log-sources-{}", std::process::id()));
        let data = root.join("data");
        let logs_root = root.join("log");
        let writer_dir = data.join("log");
        let legacy_dir = logs_root.join("web");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&writer_dir).unwrap();
        std::fs::create_dir_all(&legacy_dir).unwrap();
        std::fs::write(writer_dir.join("demo.access.log"),
            b"127.0.0.1 - - [x] \"GET / HTTP/1.1\" 200\n").unwrap();
        std::fs::write(legacy_dir.join("legacy.access.log"), b"old path\n").unwrap();

        let layout = LinuxPathLayout::default().with_overrides(
            Some(root.join("etc")), Some(root.join("www")),
            Some(data.clone()), Some(logs_root.clone()));
        let provider = LinuxLogs { backend: None, paths: Arc::new(layout) };
        assert_eq!(provider.paths.site_log_dir(), writer_dir,
            "布局必须指向建站写入方使用的目录");

        assert!(provider.available(), "站点日志文件存在即应判定日志能力可用");
        let srcs = provider.sources().await.expect("sources 必须成功");
        assert!(srcs.iter().any(|s| s.id == "site:demo/access"),
            "必须发现建站写入的 demo 日志：{srcs:?}");
        assert!(!srcs.iter().any(|s| s.id == "site:legacy/access"),
            "不得再扫描旧的 <log>/web 目录：{srcs:?}");

        let resolved = provider.site_file("site:demo/access")
            .expect("应能解析站点日志路径");
        assert_eq!(resolved, writer_dir.join("demo.access.log"));
        assert!(!resolved.starts_with(&legacy_dir));

        // 读得到内容才是闭环：只看 sources 会让「路径对、但 tail 读不到」漏网。
        let src = srcs.iter().find(|s| s.id == "site:demo/access").unwrap().clone();
        let q = LogQuery {
            lines: 10, grep: None, level: None, follow: false,
            since_unix: None, until_unix: None,
        };
        let lines = provider.read(&src, q).await.expect("站点日志必须可读");
        assert!(lines.iter().any(|l| l.text.contains("GET /")),
            "应读到刚写入的访问日志行：{lines:?}");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// follow 的增量读取必须：①只读新增；②文件截断后从头重读。
    /// 这两条曾被「async task 里直接 read_to_end」掩盖——功能看起来对，
    /// 但阻塞 worker 且日志暴涨时无界读内存。
    #[test]
    fn follow_delta_reads_only_new_bytes_and_restarts_after_truncate() {
        let p = std::env::temp_dir().join(format!(
            "panel-follow-delta-{}", std::process::id()));
        std::fs::write(&p, b"a\nb\n").unwrap();

        let (next, text) = read_follow_delta(&p, 0).expect("首次读取应成功");
        assert_eq!(text, "a\nb\n");
        assert_eq!(next, 4);

        // 没新增内容：返回空文本且位置不变（调用方不会空转发送）。
        let (same, empty) = read_follow_delta(&p, next).expect("无新增也应成功");
        assert_eq!(same, next);
        assert!(empty.is_empty());

        // 追加后只读新增部分。
        std::fs::write(&p, b"a\nb\nc\n").unwrap();
        let (next2, text2) = read_follow_delta(&p, next).expect("增量读取应成功");
        assert_eq!(text2, "c\n");
        assert_eq!(next2, 6);

        // 截断/轮转：文件比上次位置短，必须从头重读。
        std::fs::write(&p, b"z\n").unwrap();
        let (next3, text3) = read_follow_delta(&p, next2).expect("截断后应成功");
        assert_eq!(text3, "z\n");
        assert_eq!(next3, 2);

        let _ = std::fs::remove_file(&p);
    }
}

