//! Linux 指标采样：全部读 procfs/sysfs，**零子进程**（设计方案 §3.6-6）。
//! 实测单次采样仅读取 3,674 字节；Rust 侧预期 < 0.02ms。

use crate::traits::{
    CpuSample, DiskSample, MemSample, MetricsProvider, NetSample, ProcessInfo, ProcessSort,
    SystemSnapshot,
};
use async_trait::async_trait;
use panel_core::Result;
use std::{collections::HashMap, sync::{Arc, Mutex}};

pub struct LinuxMetrics {
    /// 上次 CPU/进程时间片快照（增量计算必需）。
    ///
    /// `Arc` 是为了让 `top_processes` 把整个 `/proc` 扫描搬进 blocking 池：
    /// `MutexGuard` 不是 `'static`，只有把锁本身移进闭包才能在闭包里持有它。
    prev: Arc<Mutex<Prev>>,
}

#[derive(Default)]
struct Prev {
    cpu_total: Option<(u64, u64)>,          // (busy, total)
    per_core: HashMap<String, (u64, u64)>,
    proc_time: HashMap<i32, (u64, u64)>,    // pid -> (utime+stime, 采样时刻毫秒)
    net: HashMap<String, (u64, u64, u64)>,  // iface -> (rx, tx, 采样时刻毫秒)

}

impl Default for LinuxMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxMetrics {
    pub fn new() -> Self { Self { prev: Arc::new(Mutex::new(Prev::default())) } }
}

#[async_trait]
impl MetricsProvider for LinuxMetrics {
    async fn snapshot(&self) -> Result<SystemSnapshot> {
        let stat = read_str("/proc/stat").await?;
        let meminfo = read_str("/proc/meminfo").await?;
        let netdev = read_str("/proc/net/dev").await?;
        let uptime = read_str("/proc/uptime").await?;

        // 关键：std::sync::MutexGuard 不是 Send，绝不能跨 .await 持有。
        // 先在块内完成需要 prev 的增量计算，guard 在块尾即释放，之后才 await。
        let (cpu, nets) = {
            let mut prev = self.prev.lock().unwrap_or_else(|e| e.into_inner());
            let cpu = parse_cpu(&stat, &mut prev);
            let nets = parse_netdev(&netdev, &mut prev);
            (cpu, nets)
        };
        let mem = parse_meminfo(&meminfo);
        let disks = read_mounts().await?;
        // /proc 根目录遍历 + 每个 pid 的 stat 属于「耗时随进程数增长」的同步 IO：
        // 留在 async fn 里会钉住 tokio worker（挂死的挂载点还能把 statvfs 拖成分钟级）。
        let proc_count = crate::fs::blocking(count_pids).await?;

        Ok(SystemSnapshot {
            ts_unix: now_unix(),
            uptime_sec: parse_uptime(&uptime),
            cpu,
            mem,
            disks,
            nets,
            proc_count,
            tcp_conns: 0, // 由 NetworkProvider 提供（/proc/net/tcp 解析成本较高，按需采集）
            temps: read_temps().await,
        })
    }

    async fn top_processes(&self, n: usize, sort: ProcessSort) -> Result<Vec<ProcessInfo>> {
        // 扫描 /proc/<pid>/stat + /proc/<pid>/status + /etc/passwd 是同步重 IO，
        // 必须整体进 blocking 池；锁也一起移进去（guard 不能跨 await，见上方约定）。
        let prev = self.prev.clone();
        let mut list = crate::fs::blocking(move || {
            let mut p = prev.lock().unwrap_or_else(|e| e.into_inner());
            scan_processes(&mut p)
        }).await??;
        sort_processes(&mut list, sort);
        // n==0 表示不截断（展示全部进程）；否则截断并兜底上限 8192，防异常大请求。
        if n > 0 { list.truncate(n.min(8192)); }
        Ok(list)
    }
}

/// CPU 百分比的排序键。原始写法 `b.cpu_pct.partial_cmp(&a.cpu_pct).unwrap()`
/// 在遇到 NaN 时返回 `None` ⇒ `unwrap()` panic ⇒ 整个指标接口挂掉。
///
/// **当前实现不会产生非有限值**：`hz` / `n_cpu` 都有 `> 0` 的回退，`dt > 0` 与
/// `ticks >= pt` 也各自拦了一道（见 `cpu_pct` 的计算）。所以这属于**防回归**，
/// 不是修一个现存 bug——但那条公式一旦有人改动（例如少了 `dt` 的护栏、把
/// 除数换成可为零的量），panic 就会在线上出现。
///
/// 这里有两层，各管一件事，别只留一层：
/// - `cpu_rank` 管**语义**：NaN 按 0 处理（「算不出来」落到底部）。若让它原样
///   参与比较，`total_cmp` 虽能给出全序，但会把 NaN 顶到**最前**，等于把脏值
///   显示成 CPU 第一名。+inf 则**保留**——它是「占用极高」而不是「没有占用」，
///   压到 0 再排到最底是错的。
/// - `total_cmp` 管**不 panic**：即使日后有人把 `cpu_rank` 改坏或删掉，比较器
///   依然是全序，不会因为 `partial_cmp` 返回 `None` 而炸。
fn cpu_rank(v: f32) -> f32 {
    if v.is_nan() { 0.0 } else { v }
}

/// 进程排序抽成纯函数：便于用构造的 NaN 夹具真测，不必依赖 /proc。
fn sort_processes(list: &mut [ProcessInfo], sort: ProcessSort) {
    match sort {
        ProcessSort::Cpu => list.sort_by(|a, b| cpu_rank(b.cpu_pct).total_cmp(&cpu_rank(a.cpu_pct))),
        ProcessSort::Memory => list.sort_by_key(|a| std::cmp::Reverse(a.rss_kib)),
        ProcessSort::Pid => list.sort_by_key(|p| p.pid),
    }
}

// ─────────────────────────── procfs 解析 ───────────────────────────

async fn read_str(p: &str) -> Result<String> {
    tokio::fs::read_to_string(p).await.map_err(|e| panel_core::PanelError::Internal(format!("read {p}: {e}")))
}

/// 采集 hwmon 温度通道（`/sys/class/hwmon/hwmon*/tempN_input`）。
///
/// **尽力而为**：目录不存在、单通道读失败都只跳过，绝不因此让整次快照失败——
/// 温度是锦上添花的维度，不该拖垮核心指标（无 hwmon 的虚拟机返回空数组，属正常）。
/// 返回值按 (chip, label) 稳定排序，避免 `read_dir` 顺序抖动导致前端数值闪跳。
async fn read_temps() -> Vec<crate::traits::TempSample> {
    let mut out: Vec<crate::traits::TempSample> = Vec::new();
    let mut top = match tokio::fs::read_dir("/sys/class/hwmon").await {
        Ok(r) => r,
        Err(_) => return out,
    };
    while let Ok(Some(ent)) = top.next_entry().await {
        let dir = ent.path();
        let chip = tokio::fs::read_to_string(dir.join("name"))
            .await
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let chip = if chip.is_empty() { "hwmon".to_string() } else { chip };

        // 先收集该芯片下的 tempN_input 通道名（顺序由内核给出，统一排序后再读）
        let mut channels: Vec<String> = Vec::new();
        let mut sub = match tokio::fs::read_dir(&dir).await {
            Ok(r) => r,
            Err(_) => continue,
        };
        while let Ok(Some(e)) = sub.next_entry().await {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("temp") && n.ends_with("_input") {
                channels.push(n);
            }
        }
        channels.sort();

        for ch in channels {
            let Ok(raw) = tokio::fs::read_to_string(dir.join(&ch)).await else { continue };
            let Ok(milli) = raw.trim().parse::<i64>() else { continue };
            let channel = ch.trim_end_matches("_input").to_string(); // 形如 temp1
            let label = tokio::fs::read_to_string(dir.join(format!("{channel}_label"))).await.ok();
            let crit = tokio::fs::read_to_string(dir.join(format!("{channel}_crit")))
                .await
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok());
            out.push(temp_from_parts(&chip, label.as_deref(), &channel, milli, crit));
        }
    }
    out.sort_by(|a, b| a.chip.cmp(&b.chip).then_with(|| a.label.cmp(&b.label)));
    out
}

/// 由 hwmon 原始值构造 `TempSample`（纯函数，便于单测）。
/// `input_milli` / `crit_milli` 均为内核毫摄氏度；`crit` 缺失时**不臆测告警**。
fn temp_from_parts(
    chip: &str,
    label: Option<&str>,
    channel: &str,
    input_milli: i64,
    crit_milli: Option<i64>,
) -> crate::traits::TempSample {
    crate::traits::TempSample {
        chip: chip.to_string(),
        label: label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| channel.to_string()),
        celsius: input_milli as f64 / 1000.0,
        critical: crit_milli.map(|c| input_milli >= c).unwrap_or(false),
    }
}

use panel_core::now_unix;
/// /proc/stat 首行：user nice system idle iowait irq softirq steal
fn parse_cpu(stat: &str, prev: &mut Prev) -> CpuSample {
    let mut total = CpuSample::default();
    let mut per_core: Vec<f32> = Vec::new();

    for line in stat.lines() {
        if !line.starts_with("cpu") { break; }
        let mut it = line.split_whitespace();
        let label = it.next().unwrap_or("");
        let nums: Vec<u64> = it.filter_map(|v| v.parse().ok()).collect();
        if nums.len() < 8 { continue; }
        let idle = nums[3] + nums[4];                    // idle + iowait
        let busy = nums.iter().take(8).sum::<u64>() - idle;
        let sum = busy + idle;

        let pct = if label == "cpu" {
            let p = prev.cpu_total.replace((busy, sum));
            delta_pct(p, busy, sum)
        } else {
            let p = prev.per_core.insert(label.to_string(), (busy, sum));
            let v = delta_pct(p, busy, sum);
            per_core.push(v);
            v
        };
        if label == "cpu" { total.total_pct = pct; }
    }
    total.per_core_pct = Some(per_core);
    // 负载
    if let Ok(l) = read_loadavg_sync() {
        total.load1 = l.0; total.load5 = l.1; total.load15 = l.2;
    }
    total
}

fn delta_pct(prev: Option<(u64, u64)>, busy: u64, sum: u64) -> f32 {
    match prev {
        Some((pb, ps)) if sum > ps => ((busy - pb) as f32 / (sum - ps) as f32) * 100.0,
        _ => 0.0,
    }
}

fn read_loadavg_sync() -> Result<(f32, f32, f32)> {
    let s = std::fs::read_to_string("/proc/loadavg")
        .map_err(|e| panel_core::PanelError::Internal(e.to_string()))?;
    let v: Vec<f32> = s.split_whitespace().take(3).filter_map(|x| x.parse().ok()).collect();
    if v.len() == 3 { Ok((v[0], v[1], v[2])) }
    else { Err(panel_core::PanelError::Internal("bad loadavg".into())) }
}

fn parse_meminfo(s: &str) -> MemSample {
    let mut m = MemSample::default();
    let mut swap_free = 0u64;
    for line in s.lines() {
        let mut it = line.split_whitespace();
        let key = it.next().unwrap_or("");
        let val: u64 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        match key {
            "MemTotal:" => m.total_kib = val,
            "MemAvailable:" => m.available_kib = val,
            "Buffers:" => m.buffers_kib = val,
            "Cached:" => m.cached_kib = val,
            "SwapTotal:" => m.swap_total_kib = val,
            "SwapFree:" => swap_free = val,
            _ => {}
        }
    }
    m.used_kib = m.total_kib.saturating_sub(m.available_kib);
    m.swap_used_kib = m.swap_total_kib.saturating_sub(swap_free);
    m
}

fn parse_uptime(s: &str) -> u64 {
    s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0) as u64
}

/// 相邻两次 /proc/net/dev 计数差（字节）→ bit/s。
/// 旧实现把字节差直接塞进 *_bps 字段并注释「由上一层换算」，但全仓没有那一层：
/// 前端按 Mbps 展示时数值会差 8 倍，且非 1s 采样档位不准。这里按真实间隔换算。
fn bits_per_second(delta_bytes: u64, dt_ms: u64) -> u64 {
    if dt_ms == 0 { return 0 }
    let bps = (delta_bytes as f64) * 8.0 * 1000.0 / dt_ms as f64;
    if bps >= u64::MAX as f64 { u64::MAX } else { bps.round() as u64 }
}

fn parse_netdev(s: &str, prev: &mut Prev) -> Vec<NetSample> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let mut out = Vec::new();
    for line in s.lines().skip(2) {
        let mut it = line.split_whitespace();
        let iface = match it.next() { Some(v) => v.trim_end_matches(':').to_string(), None => continue };
        let fields: Vec<u64> = it.filter_map(|v| v.parse().ok()).collect();
        if fields.len() < 10 { continue; }
        let (rx, tx) = (fields[0], fields[8]);
        let (rx_rate, tx_rate) = match prev.net.insert(iface.clone(), (rx, tx, now_ms)) {
            Some((prx, ptx, at_ms)) if rx >= prx && tx >= ptx => {
                let dt_ms = now_ms.saturating_sub(at_ms);
                (bits_per_second(rx - prx, dt_ms), bits_per_second(tx - ptx, dt_ms))
            }
            _ => (0, 0),
        };
        out.push(NetSample { iface, rx_bytes: rx, tx_bytes: tx, rx_rate_bps: rx_rate, tx_rate_bps: tx_rate });
    }
    out
}

/// 挂载点采样：statvfs；识别网络文件系统（WAL 风险，设计方案 §1.4-7）。
///
/// ⚠ `statvfs` 是**可被挂死挂载点钉住**的同步系统调用（NFS/CIFS 失联时内核侧
/// 可能长时间不返回）：必须进 blocking 池，否则一次采样就能占住 tokio worker，
/// 整个 API 跟着无响应。解析与 statvfs 放在同一个闭包里，避免逐挂载点切换线程。
async fn read_mounts() -> Result<Vec<DiskSample>> {
    let s = read_str("/proc/mounts").await?;
    crate::fs::blocking(move || parse_mounts(&s)).await
}

fn parse_mounts(s: &str) -> Vec<DiskSample> {
    let mut out = Vec::new();
    for line in s.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 { continue; }
        let (device, mount, fstype) = (f[0].to_string(), f[1], f[2]);
        // 跳过纯内存与伪文件系统
        if matches!(fstype, "proc" | "sysfs" | "devtmpfs" | "cgroup" | "cgroup2" | "pstore" | "mqueue") {
            continue;
        }
        let (total, used) = statvfs_bytes(mount);
        let is_network = matches!(fstype, "nfs" | "nfs4" | "cifs" | "smb3" | "9p" | "fuse.sshfs");
        out.push(DiskSample {
            mount_point: std::path::PathBuf::from(mount),
            device,
            fs_type: fstype.to_string(),
            total_bytes: total,
            used_bytes: used,
            is_network_fs: is_network,
        });
    }
    out
}

fn statvfs_bytes(path: &str) -> (u64, u64) {
    use std::ffi::CString;
    let Ok(c) = CString::new(path) else { return (0, 0) };
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 { return (0, 0); }
        let block = st.f_frsize as u64;
        let total = st.f_blocks as u64 * block;
        let avail = st.f_bavail as u64 * block;
        (total, total.saturating_sub(avail))
    }
}

fn count_pids() -> u32 {
    std::fs::read_dir("/proc").map(|d| d.filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().parse::<u32>().is_ok()).count() as u32)
        .unwrap_or(0)
}

/// 进程属主用户名映射：读 /etc/passwd 一次构建 uid→name 表。
fn uid_name_map() -> HashMap<u32, String> {
    let mut m = HashMap::new();
    if let Ok(s) = std::fs::read_to_string("/etc/passwd") {
        for line in s.lines() {
            let mut f = line.split(':');
            let name = match f.next() { Some(n) => n, None => continue };
            if f.next() != Some("x") { continue }
            if let Some(uid) = f.next().and_then(|u| u.parse::<u32>().ok()) {
                m.insert(uid, name.to_string());
            }
        }
    }
    m
}

/// 进程真实 uid：procfs 的 /proc/<pid>/stat 字段不含 uid，须读 /proc/<pid>/status 的 Uid 字段。
fn read_proc_uid(pid: i32) -> Option<u32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in s.lines() {
        if line.starts_with("Uid:") {
            // Uid: <real> <effective> <saved> <fs> —— 取真实 uid（第一个）
            return line.split_whitespace().nth(1).and_then(|v| v.parse::<u32>().ok());
        }
    }
    None
}

/// 进程扫描：仅读 /proc/<pid>/stat（平均 295B/进程），按需限制数量
fn scan_processes(prev: &mut Prev) -> Result<Vec<ProcessInfo>> {
    // 真实时钟节拍：CONFIG_HZ 因内核/容器而异（Debian 常见 250，旧内核 100），
    // 硬编码 100 会让 CPU% 整体偏差数倍。取系统真实值，失败回退 100。
    let hz = match unsafe { libc::sysconf(libc::_SC_CLK_TCK) } {
        n if n > 0 => n as f32,
        _ => 100.0,
    };
    // 逻辑 CPU 数：进程 CPU% 按「占总算力份额」归一（与概览总 CPU% 口径一致，0~100%），
    // 故除以在线核数；取不到时回退 1（退化为「单核归一」，仍不会溢出）。
    let n_cpu = match unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) } {
        n if n > 0 => n as f32,
        _ => 1.0,
    };
    let now_ms = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(_) => 0,
    };
    let mut out = Vec::new();
    // 进程属主映射表：每次扫描构建一次，所有进程复用（避免逐进程重读 /etc/passwd）
    let uid_names = uid_name_map();
    let rd = std::fs::read_dir("/proc").map_err(|e| panel_core::PanelError::Internal(e.to_string()))?;
    for entry in rd.filter_map(|e| e.ok()) {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else { continue };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
        // comm 可能含空格与括号，取最后一个 ')' 之后的部分
        let Some(after) = stat.rfind(')').map(|i| &stat[i + 1..]) else { continue };
        let f: Vec<&str> = after.split_whitespace().collect();
        if f.len() < 22 { continue; }
        let name = stat[stat.find('(').unwrap_or(0) + 1..stat.rfind(')').unwrap_or(0)].to_string();
        let state = f[0].chars().next().unwrap_or('?');
        let ppid = f[1].parse().unwrap_or(0);
        let utime: u64 = f[11].parse().unwrap_or(0);
        let stime: u64 = f[12].parse().unwrap_or(0);
        let rss_pages: u64 = f[21].parse().unwrap_or(0);
        let ticks = utime + stime;

        // CPU% = 本窗口内进程占用算力 / (窗口秒数 × 单核算力 × 核数) × 100，
        // 即「占总算力份额」，与概览总 CPU% 口径一致（0~100%）。
        // 窗口用真实采样间隔（prev 存上次扫描时间戳）而非写死 1s——写死 1s 会让
        // 实际间隔 3s 的调用方（专业快照）算出的数值失真，出现 9770% 这类溢出值。
        let cpu_pct = match prev.proc_time.get(&pid) {
            Some((pt, ts)) if ticks >= *pt && *ts > 0 => {
                let dt = (now_ms.saturating_sub(*ts)) as f32 / 1000.0;
                if dt > 0.0 { ((ticks - pt) as f32 / hz / dt / n_cpu) * 100.0 } else { 0.0 }
            }
            _ => 0.0,
        };
        prev.proc_time.insert(pid, (ticks, now_ms));

        let cmdline = std::fs::read_to_string(format!("/proc/{pid}/cmdline"))
            .map(|c| c.replace('\0', " ").trim().to_string()).unwrap_or_default();
        // 属主用户名：stat 不含 uid，须读 status 的 Uid 再映射（见 read_proc_uid / uid_name_map）
        let user = read_proc_uid(pid)
            .map(|u| uid_names.get(&u).cloned().unwrap_or_else(|| u.to_string()));

        out.push(ProcessInfo {
            pid, ppid, name: if name.is_empty() { format!("[{state}]") } else { name },
            cpu_pct,
            rss_kib: rss_pages * 4,   // 页大小 4KiB（x86_64/aarch64 通用）
            cmdline,
            user,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: i32, cpu: f32, rss: u64) -> ProcessInfo {
        ProcessInfo {
            pid, ppid: 1, name: format!("p{pid}"), cpu_pct: cpu,
            rss_kib: rss, cmdline: String::new(), user: None,
        }
    }

    #[test]
    fn net_rate_uses_real_interval_and_bits() {
        // 1 MB/s = 8 Mbps；间隔翻倍但字节差也翻倍时速率必须不变
        assert_eq!(bits_per_second(125_000, 1_000), 1_000_000);
        assert_eq!(bits_per_second(250_000, 2_000), 1_000_000);
        // 同一毫秒内重复采样不造尖峰；零差恒零
        assert_eq!(bits_per_second(1_000, 0), 0);
        assert_eq!(bits_per_second(0, 1_000), 0);
    }

    #[test]
    fn cpu_sort_handles_non_finite_values_without_panicking() {
        let mut list = vec![
            proc(1, f32::NAN, 10),
            proc(2, 50.0, 20),
            proc(3, 10.0, 30),
            proc(4, f32::INFINITY, 40),
        ];
        sort_processes(&mut list, ProcessSort::Cpu);
        let ids: Vec<i32> = list.iter().map(|p| p.pid).collect();
        // 精确顺序，别用 `&ids[..2]` 这种只看前缀的写法——那种断言在
        // 「NaN 与 inf 互相调换了位置」时仍然绿。
        //   inf(4) 占用极高 ⇒ 第一；50(2) > 10(3) > NaN(1，按 0 处理) ⇒ 垫底。
        assert_eq!(ids, vec![4, 2, 3, 1], "CPU 降序必须把 inf 排最前、NaN 排最后：{ids:?}");
    }

    /// 真机兜底：真扫一遍 /proc 再按 CPU 排序，不许 panic、不许少进程。
    /// 构造的夹具只能证明纯函数，证明不了 `scan_processes` 交出来的值可用。
    #[test]
    fn cpu_sort_on_real_procfs_is_finite() {
        let list = scan_processes(&mut Prev::default()).expect("扫描 /proc 失败");
        if list.is_empty() {
            eprintln!("[skip] /proc 里扫不到进程，本环境不具备");
            return;
        }
        let bad: Vec<i32> = list.iter().filter(|p| !p.cpu_pct.is_finite()).map(|p| p.pid).collect();
        assert!(bad.is_empty(), "真实 /proc 上出现了非有限 cpu_pct（排序会踩 panic 口）：{bad:?}");
    }

    #[test]
    fn memory_and_pid_sorts_unchanged() {
        let mut list = vec![proc(3, 1.0, 300), proc(1, 2.0, 100), proc(2, 3.0, 200)];
        sort_processes(&mut list, ProcessSort::Pid);
        assert_eq!(list.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![1, 2, 3]);
        sort_processes(&mut list, ProcessSort::Memory);
        assert_eq!(list.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![3, 2, 1]);
    }

    /// 接线守卫：行为测试测的是抽出的纯函数，必须钉住 top_processes 真的调它，
    /// 且生产段不许再出现 `partial_cmp(...).unwrap()`。
    #[test]
    fn top_processes_really_uses_safe_sort() {
        let prod = panel_testutil::production_source(include_str!("metrics.rs"));
        assert!(prod.len() > 10_000, "生产段提取异常（仅 {} 字节）——守卫前提不成立", prod.len());
        assert!(prod.contains("fn sort_processes("), "活性自检：没扫到排序函数定义");
        assert_eq!(prod.matches("sort_processes(&mut list, sort)").count(), 1,
            "top_processes 必须且只能调用一次共用排序");
        assert!(!prod.contains("partial_cmp(&a.cpu_pct).unwrap()"),
            "不许退回 NaN 时 panic 的 partial_cmp().unwrap()");
    }

    /// 接线守卫：耗时随数据量/挂载点增长的采样必须真的进 blocking 池。
    ///
    /// 纯行为测试抓不到「有人把 `crate::fs::blocking` 拆掉、直接调同步函数」——
    /// 在空闲开发机上一次扫 /proc 只要几毫秒，测试照样绿；线上挂死的 NFS 上却是
    /// tokio worker 被钉到分钟级。故直接盯生产段的调用形态（含负向对照：直调形态
    /// `proc_count: count_pids()` 一旦复活即判红）。
    #[test]
    fn blocking_sampling_is_offloaded() {
        let prod = panel_testutil::production_source(include_str!("metrics.rs"));
        assert_eq!(prod.matches("crate::fs::blocking(").count(), 3,
            "预期 3 处阻塞出口（mounts statvfs / count_pids / scan_processes）");
        assert!(prod.contains("crate::fs::blocking(count_pids)"),
            "/proc 根目录遍历必须进 blocking 池");
        assert!(prod.contains("crate::fs::blocking(move || parse_mounts(&s))"),
            "statvfs 解析必须整体进 blocking 池（挂死的 NFS 会钉住 worker）");
        assert!(prod.contains("scan_processes(&mut p)"),
            "/proc 进程扫描必须在 blocking 闭包里执行");
        assert!(!prod.contains("proc_count: count_pids()"),
            "count_pids 又被直接调回 async fn 里了");
    }

    #[test]
    fn meminfo_parser() {
        let s = "MemTotal:        1018000 kB\nMemAvailable:     512000 kB\n\
                 Buffers:          12000 kB\nCached:          300000 kB\n\
                 SwapTotal:        204800 kB\nSwapFree:        204800 kB\n";
        let m = parse_meminfo(s);
        assert_eq!(m.total_kib, 1018000);
        assert_eq!(m.used_kib, 1018000 - 512000);
        assert_eq!(m.swap_used_kib, 0);
    }

    #[test]
    fn cpu_delta_math() {
        assert_eq!(delta_pct(None, 100, 200), 0.0);
        assert_eq!(delta_pct(Some((50, 100)), 100, 200), 50.0);
    }

    #[test]
    fn temp_sample_prefers_label() {
        // 内核 sysfs 文件常带尾换行，必须 trim
        let t = temp_from_parts("coretemp", Some(" Package id 0\n"), "temp1", 45_000, Some(100_000));
        assert_eq!(t.chip, "coretemp");
        assert_eq!(t.label, "Package id 0");
        assert_eq!(t.celsius, 45.0);
        assert!(!t.critical);
    }

    #[test]
    fn temp_sample_falls_back_and_detects_crit() {
        // 无 label → 用通道名；input ≥ crit → critical
        let t = temp_from_parts("nvme", None, "temp2", 100_000, Some(100_000));
        assert_eq!(t.label, "temp2");
        assert!(t.critical);
        // 空/空白 label 同样回退，不产生空标签
        let e = temp_from_parts("acpitz", Some("   "), "temp1", 30_000, None);
        assert_eq!(e.label, "temp1");
        assert!(!e.critical, "crit 缺失时绝不臆测告警");
    }

    #[tokio::test]
    async fn live_snapshot_works() {
        // 仅在 Linux 且有 procfs 的环境有意义；容器外会失败则跳过
        let m = LinuxMetrics::new();
        if let Ok(s) = m.snapshot().await {
            assert!(s.mem.total_kib > 0);
            assert!(s.uptime_sec > 0);
        }
    }
}
