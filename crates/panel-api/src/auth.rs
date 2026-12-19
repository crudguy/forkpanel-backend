//! 会话、口令、防暴力、RBAC、CSRF（设计方案 §1.3）。

use crate::error::{ApiError, ApiResult};
use panel_core::{PanelError, Result, Tier};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
    time::{Duration, Instant},
};

// ═══════════════════════════ 口令 ═══════════════════════════

/// argon2id 参数。OWASP 最低线 m=19456 KiB(19MiB) / t=2；旧版 Nano 8MiB、
/// Small 16MiB 低于该线，三档统一抬升：Nano 取最低线（19MiB 瞬时占用对
/// 512MB 机器完全可接受），Small / Standard 按机器能力递增。
///
/// ⚠ 兼容：已有账号的 PHC 串自带参数，`verify_password` 走串内值，改档
/// 只影响新设 / 改设口令——老口令不会因抬升参数而失效（单测钉死）。
pub const ARGON2_MIN_M_COST: u32 = 19 * 1024;

pub struct HashParams { pub m_cost: u32, pub t_cost: u32, pub p_cost: u32 }

impl HashParams {
    pub fn for_tier(t: Tier) -> Self {
        let m_cost = match t {
            Tier::Nano => ARGON2_MIN_M_COST,
            Tier::Small => 24 * 1024,
            Tier::Standard => 32 * 1024,
        };
        Self { m_cost, t_cost: 2, p_cost: 1 }
    }
}

pub fn hash_password(pwd: &str, p: &HashParams) -> Result<String> {
    use argon2::{Argon2, PasswordHasher, password_hash::SaltString};
    // rand 0.10 的 SysRng 使用 rand_core 0.10，与 password-hash 0.5 的
    // rand_core 0.6 trait 不兼容；直接取 16 字节 CSPRNG 盐并按 PHC 编码。
    let mut salt_bytes = [0u8; 16];
    panel_core::crypto::fill_os_random(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| PanelError::Internal(format!("password salt: {e}")))?;
    let argon2 = Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(p.m_cost, p.t_cost, p.p_cost, None)
            .map_err(|e| PanelError::Internal(format!("argon2 params: {e}")))?,
    );
    argon2.hash_password(pwd.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| PanelError::Internal(format!("hash: {e}")))
}

pub fn verify_password(pwd: &str, hash: &str) -> Result<bool> {
    use argon2::{Argon2, PasswordVerifier, PasswordHash};
    let parsed = PasswordHash::new(hash)
        .map_err(|e| PanelError::Internal(format!("bad hash: {e}")))?;
    // 这里刻意不做时序恒等比较：argon2 内部的验证已足够，且验证本身耗时远大于差异
    Ok(Argon2::default().verify_password(pwd.as_bytes(), &parsed).is_ok())
}

/// 弱口令策略：最小长度 10 + 常见弱口令黑名单。
/// 说明：完整字典检查会把字典带进二进制（体积成本），故只做最小集 + 长度 + 字符多样性。
pub fn check_password_policy(pwd: &str) -> Result<()> {
    if pwd.len() < 10 {
        return Err(PanelError::Validation { field: "password", reason: "min length is 10".into() });
    }
    if pwd.len() > 256 {
        return Err(PanelError::Validation { field: "password", reason: "too long".into() });
    }
    let lower = pwd.to_lowercase();
    const WEAK: &[&str] = &["password", "123456789", "qwertyuiop", "admin1234", "iloveyou", "letmein"];
    // 把命中的片段写进错误：黑名单是**子串**匹配，`Qwertyuiop@2026!` 这类
    // 自以为复杂的口令也会中招。只回一句 "too common" 时，用户按提示
    // （长度 + 字符类）反复换口令都会被同一个片段挡回去无从下手。
    for w in WEAK {
        if lower.contains(w) {
            return Err(PanelError::Validation {
                field: "password",
                reason: format!("too common：口令含常见弱口令片段 {w}，请换一个不含该片段的口令"),
            });
        }
    }
    let classes = (pwd.chars().any(|c| c.is_ascii_lowercase()) as u8)
        + (pwd.chars().any(|c| c.is_ascii_uppercase()) as u8)
        + (pwd.chars().any(|c| c.is_ascii_digit()) as u8)
        + (pwd.chars().any(|c| !c.is_ascii_alphanumeric()) as u8);
    if classes < 2 {
        return Err(PanelError::Validation { field: "password", reason: "needs 2 character classes".into() });
    }
    Ok(())
}

// ═══════════════════════════ 引导令牌 ═══════════════════════════

/// 首启初始化码的有效期：30 分钟。
///
/// **唯一事实源**：serve 生成令牌、安装脚本收尾文案、部署文档都引用这个值
/// （文案里写"30 分钟"而代码是别的数，运维按文案判断就会误判窗口）。
pub const BOOTSTRAP_TTL: Duration = Duration::from_secs(30 * 60);

/// 一次性引导令牌（128-bit 随机 → 32 位 hex）。
/// serve 首启发现数据库无 owner 时生成并打印到终端，用户在 Web 首启向导提交。
pub fn generate_bootstrap_token() -> String {
    let mut b = [0u8; 16];
    panel_core::crypto::fill_os_random(&mut b);
    hex(&b)
}

/// 内存中的一次性引导令牌守卫。
///
/// 安全模型：能创建 owner 的前提 = 看过 serve 首启的终端输出（与 CLI init 等价），
/// 不开放常驻注册接口，避免给同机任意本地进程留后门。
/// - 只存 sha256 哈希（对齐 `SessionCache` 只存 sid 哈希的纪律）
/// - 常数时间比较，防时序侧信道
/// - 正确即焚；错误候选**不**消耗令牌（128-bit 枚举不可行，无需失败计数）
/// - 只存内存：重启即重新生成，不落库
pub struct BootstrapGuard {
    inner: Mutex<Option<BootstrapSecret>>,
}

#[derive(Clone)]
struct BootstrapSecret {
    hash: String,
    expires_at: Instant,
}

impl BootstrapGuard {
    pub fn new() -> Self { Self { inner: Mutex::new(None) } }

    /// 设置（或替换）令牌。每次 serve 启动若仍无 owner 则重新生成，旧令牌作废。
    pub fn set(&self, token: &str, ttl: Duration) {
        let s = BootstrapSecret { hash: sid_hash(token), expires_at: Instant::now() + ttl };
        *self.inner.lock().unwrap_or_else(|e| e.into_inner()) = Some(s);
    }

    /// 只校验、不消费。正确且未过期 → true。
    ///
    /// 用于把「码是否正确」前移到昂贵的 argon2 口令哈希**之前**：首启注册端点
    /// 在公网暴露后是匿名的，若先哈希再验码，任何人发一个错码请求都能让我们
    /// 做一次 19MiB / 2 轮的 argon2 —— 10 次/分钟/IP 的限流挡不住分布式刷。
    /// 这里只做一次 sha256 + 常数时间比较，成本可忽略；真正的消费仍走
    /// [`Self::take_if_valid`]（单写事务里原子化的那一步）。
    pub fn peek_valid(&self, candidate: &str) -> bool {
        let m = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match m.as_ref() {
            Some(s) => {
                s.expires_at > Instant::now()
                    && constant_time_eq(s.hash.as_bytes(), sid_hash(candidate).as_bytes())
            }
            None => false,
        }
    }

    /// 校验并消费。正确且未过期 → 立即作废并返回 true。
    pub fn take_if_valid(&self, candidate: &str) -> bool {
        let mut m = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let valid = match m.as_ref() {
            Some(s) => {
                s.expires_at > Instant::now()
                    && constant_time_eq(s.hash.as_bytes(), sid_hash(candidate).as_bytes())
            }
            None => false,
        };
        if valid { *m = None; }
        valid
    }

    /// 令牌是否仍有效（status 接口用于提示"令牌已过期，重启 serve 重新生成"）。
    pub fn active(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
            .map(|s| s.expires_at > Instant::now())
            .unwrap_or(false)
    }
}

impl Default for BootstrapGuard { fn default() -> Self { Self::new() } }

/// 用户名校验（owner 与后续 M5 用户管理共用）：去首尾空白后 1..=64 字节。
/// 返回归一化后的用户名。
pub fn validate_username(name: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() || n.len() > 64 {
        return Err(PanelError::Validation {
            field: "username", reason: "length must be 1..=64".into(),
        });
    }
    Ok(n.to_string())
}

// ═══════════════════════════ 会话 ═══════════════════════════

/// 会话只存 sid 的哈希：数据库泄露也不能直接劫持会话
#[derive(Debug, Clone)]
pub struct Session {
    pub user_id: i64,
    pub username: String,
    pub role: String,
    pub permissions: Vec<String>,
    /// 目录作用域：文件与站点操作被限制在这些根内
    pub allowed_roots: Vec<String>,
    /// 登录时的客户端 IP，写入审计日志的 `actor_ip`。
    ///
    /// 只在登录那一刻采集：审计要回答"这次危险操作从哪来"，而请求中途
    /// 的 HeaderMap 拿不到（`audit()` 只收 Session）。从库里重建会话
    /// （进程重启后）无法还原，置 `unknown` 而非留空——空值会被前端
    /// 渲染成"—"，看起来像"没记录"，实际是"记不了"，两者要能区分。
    pub ip: String,
    pub created_at: i64,
    pub last_seen: i64,
    pub expires_at: i64,
}

pub fn generate_sid() -> String {
    let mut b = [0u8; 32];
    panel_core::crypto::fill_os_random(&mut b);
    hex(&b)
}

pub fn sid_hash(sid: &str) -> String { hex(&Sha256::digest(sid.as_bytes())) }

fn hex(b: &[u8]) -> String {
    const T: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b { s.push(T[(x >> 4) as usize] as char); s.push(T[(x & 0xf) as usize] as char); }
    s
}

/// 内存会话缓存（避免每请求查库）。DB 是持久化真相，重启后可从库恢复。
pub struct SessionCache {
    inner: Mutex<HashMap<String, Session>>,
    /// 已吊销但删库尚未落盘的 sid_hash 墓碑（P2-3）。remove 同步登记，
    /// get_or_restore 查库前先看它——堵住「注销返回后、异步 DELETE 完成前」
    /// 同一 sid 并发请求从库复活会话的竞态窗口。删库完成后即清除墓碑。
    revoked: std::sync::Arc<Mutex<HashSet<String>>>,
    idle_timeout: Duration,
    absolute_timeout: Duration,
    /// 会话状态落库的节流间隔（秒），由 `idle_timeout` 推导（见 [`persist_secs`]）。
    persist_secs: i64,
    /// 持久化后端：会话落 `sessions` 表（该表 001 即已定义，**此前无人使用**）。
    /// 有它 → 面板重启后会话仍在（不再全员登出）；`None` → 纯内存（测试/无 DB）。
    db: Option<std::sync::Arc<panel_db::WriterActor>>,
}

/// 会话状态落库节流间隔的上下限（秒）。
///
/// 每请求都写一次会把 `sessions` 表变成写热点（每次 API 调用一次事务），
/// 而会话列表的「空闲时长」只需要分钟级精度——节流用分钟级的误差换掉
/// 1~2 个数量级的写放大。节流条件写在 SQL 的 WHERE 里，**库本身就是节流状态**，
/// 不必在内存里再存一份"上次同步时间"（那要多一把锁 + 一套失效清理）。
const PERSIST_MAX_SECS: i64 = 60;
const PERSIST_MIN_SECS: i64 = 1;

/// 节流间隔 = idle_timeout / 4，夹到 [1s, 60s]。
///
/// **必须随 idle_timeout 缩放，不能写死 60s**：持久化滞后会反过来吃掉滑动续期——
/// idle=1m 时按 60s 节流，刚落库的 `expires_at` 立刻就到期，`sweep()` 会把此刻
/// 正在被使用的会话行删掉 ⇒ 面板一重启，活跃用户被登出。取 1/4 是留足余量：
/// 活跃会话行上的 `expires_at` 至少领先当下 3/4 个 idle 周期。
fn persist_secs(idle_timeout: Duration) -> i64 {
    (idle_timeout.as_secs() as i64 / 4).clamp(PERSIST_MIN_SECS, PERSIST_MAX_SECS)
}

impl SessionCache {
    /// 纯内存（无持久化）。测试与无 DB 场景使用。
    pub fn new(idle: Duration, absolute: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            revoked: std::sync::Arc::new(Mutex::new(HashSet::new())),
            idle_timeout: idle,
            absolute_timeout: absolute,
            persist_secs: persist_secs(idle),
            db: None,
        }
    }

    /// 带持久化：变更同步到 `sessions` 表，启动时可用 [`Self::restore_from_db`] 恢复。
    pub fn new_with_db(
        idle: Duration,
        absolute: Duration,
        db: std::sync::Arc<panel_db::WriterActor>,
    ) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            revoked: std::sync::Arc::new(Mutex::new(HashSet::new())),
            idle_timeout: idle,
            absolute_timeout: absolute,
            persist_secs: persist_secs(idle),
            db: Some(db),
        }
    }

    /// 把 DB 写入丢给 runtime：**绝不持 MutexGuard 跨 await**（本 crate 已踩过两次）。
    /// 无 runtime（如单测/启动早期）时静默降级为纯内存。
    fn sync_db<F>(&self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(fut);
        }
    }

    pub fn get(&self, sid: &str) -> Option<Session> {
        let now = now_unix();
        // ⚠ 锁的作用域刻意收紧到这个块：落库是 spawn，**绝不能持 MutexGuard
        // 走到 await 边界**（本 crate 已踩过两次）。
        let out = {
            let mut m = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            match m.get_mut(sid) {
                Some(s) if s.expires_at > now && now - s.created_at < self.absolute_timeout.as_secs() as i64 => {
                    s.last_seen = now;
                    s.expires_at = now + self.idle_timeout.as_secs() as i64;
                    Some(s.clone())
                }
                Some(_) => { m.remove(sid); None }
                None => None,
            }
        };
        // 命中即把「最后活跃 + 滑动续期」节流落库（P2-3 及其姊妹项）。
        if out.is_some() {
            self.persist_activity(sid, now);
        }
        out
    }

    /// 把「最后活跃 + 滑动续期」节流落库（P2-3 姊妹项）。
    ///
    /// 两列必须**一起**写：`expires_at` 是 `sweep()` 判定会话过期的唯一依据
    /// （`DELETE FROM sessions WHERE expires_at <= now`）。此前滑动续期只改内存，
    /// 库里的 `expires_at` 恒为 created_at + idle_timeout ⇒ 创建超过 idle_timeout
    /// 的会话哪怕此刻正在被使用，行也会被删 ⇒ 面板重启后活跃用户被登出。
    fn persist_activity(&self, sid: &str, now: i64) {
        // 先取值再进 async 块：Duration / i64 都是 Copy，但借用 &self 进
        // 'static 的 future 是借不过去的。
        let secs = self.persist_secs;
        let exp = now + self.idle_timeout.as_secs() as i64;
        if let Some(db) = self.db.clone() {
            let h = sid_hash(sid);
            self.sync_db(async move {
                if let Err(e) = db
                    .exec(move |conn| {
                        conn.execute(
                            "UPDATE sessions SET last_seen_at = ?1, expires_at = ?2 \
                             WHERE sid_hash = ?3 AND ?1 - last_seen_at >= ?4",
                            rusqlite::params![now, exp, h, secs],
                        )
                        .map(|_| panel_db::WriteAck { rows_changed: 1 })
                        .map_err(|e| PanelError::Database(e.to_string()))
                    })
                    .await
                {
                    // 旁路失败不向上传播（不该让一次活跃记录失败挡掉业务请求），
                    // 但必须出声：静默吞掉的话"续期永远不更新"没人会发现。
                    eprintln!("[panel] 会话活跃状态落库失败：{e}");
                }
            });
        }
    }

    pub fn insert(&self, sid: String, s: Session) {
        let mut s = s;
        let now = now_unix();
        s.created_at = now; s.last_seen = now;
        s.expires_at = now + self.idle_timeout.as_secs() as i64;
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).insert(sid.clone(), s.clone());

        if let Some(db) = self.db.clone() {
            let h = sid_hash(&sid);
            let uid = s.user_id;
            let exp = s.expires_at;
            self.sync_db(async move {
                let _ = db
                    .exec(move |conn| {
                        conn.execute(
                            "INSERT OR REPLACE INTO sessions\
                             (sid_hash, user_id, ip, ua, created_at, last_seen_at, expires_at) \
                             VALUES(?1, ?2, NULL, NULL, ?3, ?3, ?4)",
                            rusqlite::params![h, uid, now, exp],
                        )
                        .map(|_| panel_db::WriteAck { rows_changed: 1 })
                        .map_err(|e| PanelError::Database(e.to_string()))
                    })
                    .await;
            });
        }
    }

    /// 登录成功后轮换 sid（防会话固定）。
    /// 走 `self.remove` 而非直接摘 map —— 让旧 sid 的库记录一并删除。
    pub fn rotate(&self, old: &str) -> Option<(String, Session)> {
        let s = { self.inner.lock().unwrap_or_else(|e| e.into_inner()).get(old).cloned() }?;
        self.remove(old);
        let new = generate_sid();
        self.insert(new.clone(), s.clone());
        Some((new, s))
    }

    /// 吊销指定会话。返回是否存在（供「吊销不存在的会话」→ 404 判定）。
    pub fn remove(&self, sid: &str) -> bool {
        let existed = self.inner.lock().unwrap_or_else(|e| e.into_inner()).remove(sid).is_some();
        if existed {
            if let Some(db) = self.db.clone() {
                let h = sid_hash(sid);
                // 同步登记墓碑：注销返回后、异步 DELETE 落库前，恢复路径必须拒绝该 sid。
                self.revoked.lock().unwrap_or_else(|e| e.into_inner()).insert(h.clone());
                let revoked = self.revoked.clone();
                let h_del = h.clone();
                self.sync_db(async move {
                    let _ = db
                        .exec(move |conn| {
                            conn.execute("DELETE FROM sessions WHERE sid_hash = ?1", [h_del])
                                .map(|_| panel_db::WriteAck { rows_changed: 1 })
                                .map_err(|e| PanelError::Database(e.to_string()))
                        })
                        .await;
                    // 删库已尝试（成功或失败都不再阻塞恢复：失败是另一类告警问题）。
                    // 清除墓碑，避免其无界增长。
                    revoked.lock().unwrap_or_else(|e| e.into_inner()).remove(&h);
                });
            }
        }
        existed
    }

    /// 在线会话快照（管理员视图）：sid → Session。锁内克隆，绝不外借引用。
    pub fn list(&self) -> Vec<(String, Session)> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, s)| (k.clone(), s.clone()))
            .collect()
    }

    /// 按用户 id 清除其所有会话（禁用/删除用户时立即踢下线）
    pub fn remove_by_user(&self, uid: i64) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, s| s.user_id != uid);
        if let Some(db) = self.db.clone() {
            self.sync_db(async move {
                let _ = db
                    .exec(move |conn| {
                        conn.execute("DELETE FROM sessions WHERE user_id = ?1", [uid])
                            .map(|_| panel_db::WriteAck { rows_changed: 1 })
                            .map_err(|e| PanelError::Database(e.to_string()))
                    })
                    .await;
            });
        }
    }

    /// 按用户清除其**除 keep_sid 外**的全部会话（改密强制其他端下线，当前端不踢）。
    /// 返回清除的会话数。
    pub fn remove_by_user_except(&self, uid: i64, keep_sid: &str) -> usize {
        let mut m = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = m.len();
        m.retain(|sid, s| s.user_id != uid || sid == keep_sid);
        let n = before - m.len();
        drop(m); // 先放锁，再派发 DB 写入
        if n > 0 {
            if let Some(db) = self.db.clone() {
                let keep = sid_hash(keep_sid);
                self.sync_db(async move {
                    let _ = db
                        .exec(move |conn| {
                            conn.execute(
                                "DELETE FROM sessions WHERE user_id = ?1 AND sid_hash <> ?2",
                                rusqlite::params![uid, keep],
                            )
                            .map(|_| panel_db::WriteAck { rows_changed: 1 })
                            .map_err(|e| PanelError::Database(e.to_string()))
                        })
                        .await;
                });
            }
        }
        n
    }

    /// 定时清理过期会话（合并进统一调度器，避免独立定时器）
    pub fn sweep(&self) -> usize {
        let now = now_unix();
        let mut m = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = m.len();
        m.retain(|_, s| s.expires_at > now);
        let n = before - m.len();
        drop(m);
        if let Some(db) = self.db.clone() {
            self.sync_db(async move {
                // 删行失败同样不向上传播（清扫是周期任务，不该影响其他任务），
                // 但必须出声：静默吞掉的话"表只增不减"会伪装成"没有过期会话"。
                if let Err(e) = db
                    .exec(move |conn| {
                        conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", [now])
                            .map(|_| panel_db::WriteAck { rows_changed: 1 })
                            .map_err(|e| PanelError::Database(e.to_string()))
                    })
                    .await
                {
                    eprintln!("[panel] 过期会话清理失败：{e}");
                }
            });
        }
        n
    }

    /// 先查内存；未命中则按 `sid_hash` 查库并**惰性重建**（面板重启后会话仍有效）。
    ///
    /// 库里只有哈希，无法还原 sid 本身——只能"验证并重建"，这正好守住
    /// 「凭据不落库」纪律：库泄露也拿不到可直接使用的 sid。
    /// 用户资料以**当前 `users` 表**为准：重启期间若被禁用，恢复后即生效。
    /// 权限只按内置角色重算；自定义角色在恢复路径解析为空（fail-closed），
    /// 需重新登录才恢复其自定义权限——这是刻意的保守方向，不是「以表为准」的
    /// 完整实现（完整版要在这里异步查 `roles` 表，代价是每次恢复多一次 DB 读）。
    pub async fn get_or_restore(&self, sid: &str, pool: &crate::ReadPool) -> Option<Session> {
        if let Some(s) = self.get(sid) {
            return Some(s);
        }
        self.db.as_ref()?;
        let h = sid_hash(sid);
        // P2-3：注销已登记墓碑但删库可能尚未落盘——此时绝不能从库复活该 sid。
        if self.revoked.lock().unwrap_or_else(|e| e.into_inner()).contains(&h) {
            return None;
        }
        let now = now_unix();
        // ⚠ 绝对超时必须在**恢复路径**也复核：`expires_at` 会被 persist_activity
        // 持续滑动续期，单看它就会把一个已超过 absolute 的"长期活跃"会话在重启后
        // 第一个请求放行（此后 get() 才会删，但那一下已经越权了）。与 get() 的
        // `now - created_at < absolute_timeout` 保持同一判据。
        let abs_secs = self.absolute_timeout.as_secs() as i64;
        // 注：`.ok().flatten()?` 已解包 Option，故类型注解是**元组**本身
        // P2-3：最后一列是新取的 `last_seen_at`（此前根本不读它）
        let row: (i64, String, String, String, i64, i64, i64) = pool
            .with(move |conn| {
                let mut st = conn
                    .prepare(
                        "SELECT s.user_id, u.username, u.role, u.allowed_roots, s.created_at, s.expires_at, s.last_seen_at \
                         FROM sessions s JOIN users u ON u.id = s.user_id \
                         WHERE s.sid_hash = ?1 AND s.expires_at > ?2 AND ?2 - s.created_at < ?3 AND u.disabled = 0",
                    )
                    .map_err(|e| PanelError::Database(e.to_string()))?;
                let mut it = st
                    .query_map(rusqlite::params![h, now, abs_secs], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                        ))
                    })
                    .map_err(|e| PanelError::Database(e.to_string()))?;
                it.next().transpose().map_err(|e| PanelError::Database(e.to_string()))
            })
            .await
            .ok()
            .flatten()?;

        let (user_id, username, role, roots_json, created_at, expires_at, last_seen_at) = row;
        let allowed_roots: Vec<String> = serde_json::from_str(&roots_json).unwrap_or_default();
        let s = Session {
            user_id,
            username,
            permissions: permissions_for_role(&role),
            role,
            allowed_roots,
            // 库不存 IP：进程重启后重建的会话丢失来源，诚实标 unknown
            ip: "unknown".into(),
            created_at,
            // P2-3：用库里持久化的最后活跃，不能再用 now 顶替——
            // 那等于替用户编造"刚刚还在用"。库值可能因时钟回拨略大于 now，
            // 夹一下，别让"未来时刻"进内存（下游 `idle_secs` 已有 max(0) 兜底）。
            last_seen: last_seen_at.min(now),
            expires_at,
        };
        // 直接放回内存走后续快路径；**不用 insert**——那会重置到期时间并重复写库
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sid.to_string(), s.clone());
        Some(s)
    }
}

// ═══════════════════════════ 防暴力 ═══════════════════════════

/// 滑动窗口失败计数 + 指数退避 + 锁定（设计方案 §1.3）。
///
/// ⚠ `attempts` 必须有**键数硬上限**：key 只在登录成功时被 `reset` 移除，若不做淘汰，
/// 未授权请求刷不同用户名即可让这张表无限增长（面板以 root 运行，OOM = 整体不可用）。
/// 上限与淘汰逻辑见 [`LoginGuard::record_failure`]。
pub struct LoginGuard {
    attempts: Mutex<HashMap<String, Vec<Instant>>>,
    max_attempts: usize,
    lock_after: usize,
    lock_duration: Duration,
    /// 失败 key 数硬上限（`MAX_KEYS`）
    max_keys: usize,
}

/// 失败 key 数硬上限。单 key 在 15 分钟窗口内最多留 15 条记录，1 万个 key 足以覆盖
/// 真实多用户场景（含共享 NAT 出口造成的少量误判），内存占用在 MB 级。
const MAX_KEYS: usize = 10_000;

impl LoginGuard {
    pub fn new(max_attempts: usize) -> Self {
        Self {
            attempts: Mutex::new(HashMap::new()),
            max_attempts,
            lock_after: 15,
            lock_duration: Duration::from_secs(900),
            max_keys: MAX_KEYS,
        }
    }

    /// 返回 None 表示允许尝试；Some(secs) 表示需等待。
    ///
    /// ⚠ **只读，绝不插入**：这里曾经用 `entry(key).or_default()`，任何一次登录尝试
    /// （包括随机编造的用户名）都会在 map 里留下一个 key，而 key 只在登录成功时才被
    /// `reset` 移除 ⇒ 未授权请求就能把 map 撑到 OOM。现在没有记录就直接放行，插入
    /// 只发生在 [`Self::record_failure`]。
    ///
    /// ⚠ **被本函数拦下的尝试同样计入 `attempts`**（P2-11，2026-10-20 决定；计数由
    /// 调用方在 `routes/auth.rs` 的 429 分支里 `record_failure`）。这条改过，历史动因
    /// 值得留档——它决定了防暴力的**实际强度**：
    ///
    /// 旧行为（闸门不计数）：快速连点会冻结在 `max_attempts`，每次都拿
    /// `retry_after=1` 的 429 ⇒ 实际只有「1 次/秒」的软限速，**永远到不了
    /// `lock_after` 的 15 分钟锁定**；真机压测实测攻击者保持 1 req/s 可在 2 小时内
    /// 试约 7200 个口令。而面板以 root 运行，弱口令场景下这个速率偏危险。
    ///
    /// 现行为（闸门也计数），用真实 `LoginGuard` 实测：
    /// - 攻击者连点：第 **11** 次即进 15 分钟锁定，2 小时内最多 10 次有效尝试；
    /// - 正常用户手快连错：第 **16** 次被锁 15 分钟。
    ///
    /// 退避仍按 1→2→4→…→64s 递增，只是不再「卡死在下界」。
    ///
    /// 行为由 `blocked_attempts_still_advance_the_counter` 钉住（旧的反向断言
    /// `blocked_attempts_do_not_advance_the_counter` 已随之改写——若它还在且为绿，
    /// 说明计数没接上）。
    pub fn check(&self, key: &str) -> Option<u64> {
        // 恢复模式已论证：本临界区只有 retain/duration_since/push 等饱和运算，
        // 无 panic 路径、无 await ⇒ 不可能毒化。详见 panel_core::sync 模块头
        // 「已论证的例外」；引入可 panic 操作须同步改严格取锁。
        let mut m = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let v = m.get_mut(key)?;
        // 只保留 15 分钟窗口内的记录
        v.retain(|t| now.duration_since(*t) < Duration::from_secs(900));
        if v.is_empty() {
            // 顺手回收：窗口滑过后这条 key 已无意义，不该永久占位
            m.remove(key);
            return None;
        }
        let n = v.len();
        if n >= self.lock_after {
            // 锁定期从**进入锁定的那一刻**算起，而不是「最后一条失败」。
            //
            // ⚠ 这里踩过一个真实坑（P2-11 启用「429 也计数」后才暴露）：原实现取
            // `v.last()` 当基准，而锁定期内被拦下的请求现在也会写一条新记录 ⇒ 基准
            // 被不断推后 ⇒ `retry_after` 永远接近满额、**锁定被无限续期**。
            // 后果是攻击者持续发请求即可让某个账号**永久无法登录**（拒绝服务），
            // 比「锁 15 分钟」严重得多。真机实测：锁定后每 2 秒打一次，
            // retry_after 稳定停在 898 而不再递减。
            //
            // 正确基准是 `v[lock_after - 1]`：窗口内第 lock_after 条失败的时刻，
            // 即「跨过阈值的那一次」。之后无论再来多少次，到期时间都不再移动。
            let locked_at = v.get(self.lock_after - 1).copied().unwrap_or(now);
            let elapsed = now.duration_since(locked_at).as_secs();
            return Some(self.lock_duration.as_secs().saturating_sub(elapsed));
        } else if n >= self.max_attempts {
            // 指数退避：2^(n - max_attempts) 秒
            let backoff = 1u64 << (n - self.max_attempts).min(6);
            let last = v.last().copied().unwrap_or(now);
            let elapsed = now.duration_since(last).as_secs();
            if elapsed < backoff { return Some(backoff - elapsed); }
        }
        None
    }

    /// 记录一次失败，返回**本次失败后该 key 在窗口内的总次数**。
    ///
    /// 返回值用于「恰好跨过锁定阈值那一次」触发审计与告警（只在 `n == lock_after`
    /// 时触发，锁定期间被拦的请求继续计数但不会重复告警）。返回 `usize` 对既有
    /// 调用方（`let _ = g.record_failure(..)`）完全兼容。
    ///
    /// 到达 `max_keys` 时淘汰**最久没有活动**的 key（按该 key 最后一条记录的时间
    /// 取最早者）——宁可错杀一个陈旧 key，也不能让表无限增长。
    pub fn record_failure(&self, key: &str) -> usize {
        // 恢复模式已论证（同 check）：临界区无 panic、无 await，不可能毒化。
        let mut m = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        if !m.contains_key(key) && m.len() >= self.max_keys {
            let oldest = m
                .iter()
                .min_by_key(|(_, v)| v.last().copied().unwrap_or_else(Instant::now))
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest { m.remove(&k); }
        }
        let v = m.entry(key.to_string()).or_default();
        v.push(Instant::now());
        v.len()
    }

    /// 触发锁定的失败次数阈值（供登录审计/告警判定"恰好跨过阈值"那一次）。
    pub fn lock_after(&self) -> usize { self.lock_after }

    /// 本次失败是否恰好跨过锁定阈值。锁定期间被拦下的请求仍会 `record_failure`
    /// （计数继续推进，防止 1 req/s 慢速爆破），但 `n > lock_after` 不再触发告警，
    /// 否则一次爆破会在整个锁定期内每 2 秒推一条通知，把运维手机打爆。
    pub fn just_locked(&self, n: usize) -> bool { n == self.lock_after }

    #[cfg(test)]
    pub(crate) fn key_count(&self) -> usize {
        self.attempts.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    #[cfg(test)]
    pub(crate) fn with_max_keys_for_test(n: usize) -> Self {
        Self { max_keys: n, ..Self::new(5) }
    }

    pub fn reset(&self, key: &str) {
        self.attempts.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
    }

    /// 当前生效的最大登录尝试次数（来自 config.toml `[security] max_login_attempts`）。
    /// 曾硬编码 5，配置项形同虚设——与 `session_*` 同一类"假控制"，现已由 `AppState`
    /// 从配置注入。设置页 deployment 段展示此值，证明它是真接线而非死数据。
    pub fn max_attempts(&self) -> usize { self.max_attempts }
}

impl Default for LoginGuard { fn default() -> Self { Self::new(5) } }

// ═══════════════════════════ RBAC ═══════════════════════════

/// 权限点常量。handler 用 `require!(session, SITE_MANAGE)` 声明所需权限。
pub mod perm {
    pub const SYSTEM_VIEW: &str     = "system.view";
    pub const SYSTEM_MANAGE: &str   = "system.manage";
    pub const SERVICE_VIEW: &str    = "service.view";
    pub const SERVICE_MANAGE: &str  = "service.manage";
    pub const PACKAGE_MANAGE: &str  = "package.manage";
    pub const SITE_VIEW: &str       = "site.view";
    pub const SITE_MANAGE: &str     = "site.manage";
    pub const SSL_MANAGE: &str      = "ssl.manage";
    pub const FILE_READ: &str       = "file.read";
    pub const FILE_WRITE: &str      = "file.write";
    pub const DB_VIEW: &str         = "db.view";
    pub const DB_MANAGE: &str       = "db.manage";
    pub const FIREWALL_VIEW: &str   = "firewall.view";
    pub const FIREWALL_MANAGE: &str = "firewall.manage";
    pub const SECURITY_MANAGE: &str = "security.manage";
    pub const CRON_VIEW: &str       = "cron.view";
    pub const CRON_MANAGE: &str     = "cron.manage";
    pub const LOG_VIEW: &str        = "log.view";
    pub const TASK_VIEW: &str       = "task.view";
    pub const TASK_MANAGE: &str      = "task.manage";
    pub const BACKUP_VIEW: &str     = "backup.view";
    pub const BACKUP_MANAGE: &str   = "backup.manage";
    pub const CONTAINER_VIEW: &str  = "container.view";
    pub const CONTAINER_MANAGE: &str= "container.manage";
    pub const USER_MANAGE: &str     = "user.manage";
    pub const SETTINGS_MANAGE: &str = "settings.manage";
    pub const AUDIT_VIEW: &str      = "audit.view";
    /// 「确认通知」是写操作：只读角色不能把全局未读徽标清掉。
    pub const NOTIFICATION_MANAGE: &str = "notification.manage";
}

/// 内置角色名。**保留字**：自定义角色不得占用——同名两套权限定义是最难排查的 bug。
pub const BUILTIN_ROLES: &[&str] = &["owner", "admin", "operator", "viewer"];

/// 全部已知权限名。用于校验自定义角色的权限集合"确实有意义"。
///
/// **必须与 [`perm`] 模块保持同步**：新增权限常量时这里也要加，否则新权限
/// 无法授予任何自定义角色。有一条单测钉住两者数量一致。
pub fn all_permissions() -> Vec<&'static str> {
    use perm::*;
    vec![
        SYSTEM_VIEW, SYSTEM_MANAGE, SERVICE_VIEW, SERVICE_MANAGE, PACKAGE_MANAGE,
        SITE_VIEW, SITE_MANAGE, SSL_MANAGE, FILE_READ, FILE_WRITE,
        DB_VIEW, DB_MANAGE, FIREWALL_VIEW, FIREWALL_MANAGE, SECURITY_MANAGE,
        CRON_VIEW, CRON_MANAGE, LOG_VIEW, TASK_VIEW, TASK_MANAGE, BACKUP_VIEW, BACKUP_MANAGE,
        CONTAINER_VIEW, CONTAINER_MANAGE, USER_MANAGE, SETTINGS_MANAGE, AUDIT_VIEW,
        NOTIFICATION_MANAGE,
    ]
}

/// 解析角色的权限集合：**先查自定义角色表，未命中回退内置**。
///
/// 失败路径刻意选择"回退内置"而不是"返回空权限"：后者会让所有内置角色的用户
/// 在一次 DB 抖动中**集体被锁在门外**。内置定义是代码里的常量，永远可得。
pub async fn permissions_for_role_resolved(state: &crate::AppState, role: &str) -> Vec<String> {
    let role_owned = role.to_string();
    let from_db = state
        .pool
        .with(move |conn| {
            let mut st = conn
                .prepare("SELECT permissions FROM roles WHERE name = ?1")
                .map_err(|e| PanelError::Database(e.to_string()))?;
            let mut it = st
                .query_map([role_owned], |r| r.get::<_, String>(0))
                .map_err(|e| PanelError::Database(e.to_string()))?;
            let row: Option<String> = it
                .next()
                .transpose()
                .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(row)
        })
        .await;
    match from_db {
        // 命中自定义角色：用它的权限集合
        Ok(Some(json_str)) => match serde_json::from_str::<Vec<String>>(&json_str) {
            Ok(v) => v,
            // JSON 损坏：不静默给空（等于锁死），也不放行——回退内置并把问题暴露出来
            Err(e) => {
                eprintln!("[panel] 角色 {role} 的权限 JSON 损坏，已回退内置定义: {e}");
                permissions_for_role(role)
            }
        },
        Ok(None) => permissions_for_role(role),
        Err(e) => {
            eprintln!("[panel] 解析角色 {role} 权限失败，已回退内置定义: {e}");
            permissions_for_role(role)
        }
    }
}

/// 角色 → 权限集合。**默认拒绝**：未列出的权限一律不允许。
pub fn permissions_for_role(role: &str) -> Vec<String> {
    use perm::*;
    let view_only = vec![SYSTEM_VIEW, SERVICE_VIEW, SITE_VIEW, FILE_READ, DB_VIEW,
                         FIREWALL_VIEW, CRON_VIEW, LOG_VIEW, TASK_VIEW, BACKUP_VIEW,
                         CONTAINER_VIEW, AUDIT_VIEW];
    match role {
        "owner" | "admin" => {
            let mut v = view_only.clone();
            v.extend([SYSTEM_MANAGE, SERVICE_MANAGE, PACKAGE_MANAGE, SITE_MANAGE, SSL_MANAGE,
                      FILE_WRITE, DB_MANAGE, FIREWALL_MANAGE, SECURITY_MANAGE, CRON_MANAGE,
                      TASK_MANAGE, BACKUP_MANAGE, CONTAINER_MANAGE, SETTINGS_MANAGE, USER_MANAGE,
                      NOTIFICATION_MANAGE]);
            v
        }
        "operator" => {
            let mut v = view_only.clone();
            v.extend([SERVICE_MANAGE, SITE_MANAGE, SSL_MANAGE, CRON_MANAGE, TASK_MANAGE, BACKUP_MANAGE,
                      CONTAINER_MANAGE, FILE_WRITE, NOTIFICATION_MANAGE]);
            v
        }
        "viewer" => view_only,
        _ => vec![],   // 未知角色 = 零权限（默认拒绝，不给意外放行）
    }
    .into_iter().map(String::from).collect()
}

/// 权限断言。**每个写 handler 都必须显式调用。**
pub fn require(session: &Session, p: &str) -> ApiResult<()> {
    if session.permissions.iter().any(|x| x == p) { Ok(()) }
    else { Err(ApiError::forbidden(leak_static(p))) }
}


// 权限点都是 &'static str 常量；这里只在错误路径上做一次静态回退，避免生命周期扩散。
// ⚠ 取值必须走 `all_permissions()` 这个单一事实源：曾手写一份清单，
// 新加 `notification.manage` 时漏在里面，403 detail 变成 "unknown"，
// 用户与排障者都看不出缺的是哪个权限。
fn leak_static(p: &str) -> &'static str {
    for c in all_permissions() {
        if c == p { return c; }
    }
    "unknown"
}

// ═══════════════════════════ CSRF ═══════════════════════════

/// 双提交 token 校验：Cookie 中的可读 token 必须与请求头一致。
/// 配合 `SameSite=Strict` 与 Origin 白名单。
pub fn csrf_ok(cookie_token: Option<&str>, header_token: Option<&str>) -> bool {
    match (cookie_token, header_token) {
        (Some(a), Some(b)) if !a.is_empty() && a.len() == b.len() => constant_time_eq(a.as_bytes(), b.as_bytes()),
        _ => false,
    }
}

/// 时序恒等比较（CSRF token 属于秘密，必须防时序侧信道）
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) { acc |= x ^ y; }
    acc == 0
}

pub fn generate_csrf_token() -> String {
    let mut b = [0u8; 24];
    panel_core::crypto::fill_os_random(&mut b);
    hex(&b)
}

use panel_core::now_unix;
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_permissions_stays_in_sync_with_perm_module() {
        // all_permissions 是自定义角色的权限白名单。漏掉一个权限常量，
        // 就意味着该权限**永远无法授予任何自定义角色**——而且不会报错，
        // 只会在用户创建角色时"这个权限怎么选不到"。故钉住数量与无重复。
        let all = all_permissions();
        let mut sorted = all.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), all.len(), "all_permissions 存在重复项");
        assert_eq!(all.len(), 28, "权限常量增减时请同步 all_permissions 与其数量断言");

        // 内置角色用到的权限必须都在白名单内，否则自定义角色会出现
        // "内置能用、自定义选不到"的不一致
        for r in BUILTIN_ROLES {
            for p in permissions_for_role(r) {
                assert!(all.contains(&p.as_str()), "内置角色 {r} 使用了白名单外的权限: {p}");
            }
        }
    }

    #[test]
    fn unknown_role_is_deny_by_default() {
        // 默认拒绝：不认识的角色（含被删除的自定义角色）拿到零权限，
        // 而不是意外继承某个内置角色的权限
        assert!(permissions_for_role("no-such-role").is_empty());
        assert!(permissions_for_role("").is_empty());
    }

    #[test]
    fn weak_passwords_rejected() {
        assert!(check_password_policy("short1!A").is_err());
        assert!(check_password_policy("password12345").is_err());
        assert!(check_password_policy("aaaaaaaaaaaa").is_err(), "单一字符类应拒绝");
        assert!(check_password_policy("Tr0ub4dor&3xy").is_ok());
    }

    #[test]
    fn weak_substring_error_names_the_offending_fragment() {
        let err = check_password_policy("Qwertyuiop@2026!").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("too common"), "保留既有错误码文案，避免调用方按字符串匹配时失配");
        assert!(msg.contains("qwertyuiop"), "必须点名命中的弱片段，否则用户无从调整：{msg}");
    }

    #[test]
    fn password_roundtrip() {
        let p = HashParams::for_tier(Tier::Nano);
        let h = hash_password("Tr0ub4dor&3xy", &p).unwrap();
        assert!(verify_password("Tr0ub4dor&3xy", &h).unwrap());
        assert!(!verify_password("wrong", &h).unwrap());
    }

    /// 三档都必须达到 OWASP 最低线（旧 Nano 8MiB / Small 16MiB 不达标）。
    #[test]
    fn all_tiers_meet_owasp_argon2_minimum() {
        for tier in [Tier::Nano, Tier::Small, Tier::Standard] {
            let p = HashParams::for_tier(tier);
            assert!(p.m_cost >= ARGON2_MIN_M_COST,
                "{tier:?} m_cost={} 低于 OWASP 19MiB 下限", p.m_cost);
            assert!(p.t_cost >= 2, "{tier:?} t_cost 必须 >= 2");
        }
        let nano = HashParams::for_tier(Tier::Nano).m_cost;
        let small = HashParams::for_tier(Tier::Small).m_cost;
        let std = HashParams::for_tier(Tier::Standard).m_cost;
        assert!(nano <= small && small <= std, "档位梯度不得倒挂");
    }

    /// ⭐ 抬升参数不得让老口令失效：已有 PHC 串自带参数，验证走串内值。
    #[test]
    fn legacy_low_cost_hash_still_verifies() {
        let old = HashParams { m_cost: 8 * 1024, t_cost: 2, p_cost: 1 };
        let h = hash_password("Tr0ub4dor&3xy", &old).unwrap();
        assert!(verify_password("Tr0ub4dor&3xy", &h).unwrap(),
            "旧 8MiB 参数生成的 PHC 串必须仍能验证，否则升级会锁死老账号");
    }

    #[test]
    fn session_expiry_and_rotation() {
        let c = SessionCache::new(Duration::from_secs(1), Duration::from_secs(3600));
        let s = Session { user_id: 1, username: "a".into(), role: "admin".into(),
                          permissions: vec![], allowed_roots: vec![], ip: "unknown".into(),
                          created_at: 0, last_seen: 0, expires_at: 0,
                          };
        let sid = generate_sid();
        c.insert(sid.clone(), s);
        assert!(c.get(&sid).is_some());
        let (new, _) = c.rotate(&sid).unwrap();
        assert_ne!(new, sid);
        assert!(c.get(&sid).is_none(), "旧 sid 必须立即失效");
        c.remove(&new);
        assert!(c.get(&new).is_none());
    }

    #[test]
    fn unknown_role_gets_zero_permissions() {
        assert!(permissions_for_role("nobody").is_empty());
        assert!(permissions_for_role("").is_empty());
    }

    #[test]
    fn viewer_cannot_manage() {
        let v = permissions_for_role("viewer");
        assert!(v.iter().any(|p| p == "system.view"));
        assert!(!v.iter().any(|p| p == "site.manage"));
        assert!(!v.iter().any(|p| p == "firewall.manage"));
    }

    #[test]
    fn forbidden_detail_names_every_known_permission() {
        // 403 的 detail.required 必须能指出具体权限点，不能退化成 "unknown"。
        for p in all_permissions() {
            assert_eq!(leak_static(p), p, "权限 {p} 漏进了 leak_static 的硬编码清单");
        }
        assert_eq!(leak_static("not.a.permission"), "unknown");
    }

    #[test]
    fn only_writers_can_ack_notifications() {
        // 只读角色能看通知，但不能标记已读/全部已读（那些操作改的是全局 read 旗标）。
        let viewer = permissions_for_role("viewer");
        assert!(viewer.iter().any(|p| p == "system.view"));
        assert!(!viewer.iter().any(|p| p == "notification.manage"));
        let operator = permissions_for_role("operator");
        assert!(operator.iter().any(|p| p == "notification.manage"));
        let owner = permissions_for_role("owner");
        assert!(owner.iter().any(|p| p == "notification.manage"));
    }

    #[test]
    fn login_guard_locks_after_threshold() {
        let g = LoginGuard::new(5);
        for i in 0..15 { g.record_failure("1.2.3.4"); let _ = i; }
        assert!(g.check("1.2.3.4").is_some(), "15 次后应锁定");
        g.reset("1.2.3.4");
        assert!(g.check("1.2.3.4").is_none());
    }

    #[test]
    fn csrf_is_constant_time_and_strict() {
        let t = generate_csrf_token();
        assert!(csrf_ok(Some(&t), Some(&t)));
        assert!(!csrf_ok(Some(&t), Some("x")));
        assert!(!csrf_ok(None, Some(&t)));
        assert!(!csrf_ok(Some(""), Some("")));
    }

    #[test]
    fn bootstrap_token_is_hex_and_unique() {
        let a = generate_bootstrap_token();
        let b = generate_bootstrap_token();
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn bootstrap_token_one_shot_wrong_candidate_keeps_token() {
        let g = BootstrapGuard::new();
        assert!(!g.active(), "未设置前必须无效");
        g.set("abcd1234", Duration::from_secs(60));
        assert!(g.active());
        assert!(!g.take_if_valid("wrong-wrong-wrong"));
        assert!(g.active(), "错误候选不应消耗令牌（128-bit 枚举不可行）");
        assert!(g.take_if_valid("abcd1234"), "正确令牌应通过");
        assert!(!g.active(), "用后即焚");
        assert!(!g.take_if_valid("abcd1234"), "二次使用必须失败");
        assert!(!g.take_if_valid(""), "空候选必须失败");
    }

    #[test]
    fn bootstrap_token_expires() {
        let g = BootstrapGuard::new();
        g.set("abcd1234", Duration::ZERO);
        assert!(!g.active(), "ttl=0 即立即过期");
        assert!(!g.peek_valid("abcd1234"), "过期令牌在预检阶段也必须拒绝");
        assert!(!g.take_if_valid("abcd1234"), "过期令牌必须拒绝");
    }

    /// 预检只读：`peek_valid` 绝不能消耗令牌，否则「先验码、后哈希」的排序
    /// 会把正确码在哈希前就烧掉，用户拿着正确的码却建不了 owner。
    #[test]
    fn bootstrap_peek_does_not_consume() {
        let g = BootstrapGuard::new();
        g.set("abcd1234", Duration::from_secs(60));
        assert!(g.peek_valid("abcd1234"), "正确的码预检应通过");
        assert!(g.peek_valid("abcd1234"), "预检必须幂等");
        assert!(g.active(), "预检不得消耗令牌");
        assert!(!g.peek_valid("wrong-wrong-wrong"));
        assert!(g.active(), "错误预检也不得消耗令牌");
        assert!(g.take_if_valid("abcd1234"), "预检后真正的消费仍应成功");
        assert!(!g.peek_valid("abcd1234"), "消费后预检必须失败");
    }

    /// 有效期必须与部署文案一致：30 分钟。改这里就得同步安装脚本与文档。
    #[test]
    fn bootstrap_ttl_is_thirty_minutes() {
        assert_eq!(BOOTSTRAP_TTL, Duration::from_secs(30 * 60));
    }

    #[test]
    fn bootstrap_token_replaced_by_latest() {
        let g = BootstrapGuard::new();
        g.set("aaaa", Duration::from_secs(60));
        g.set("bbbb", Duration::from_secs(60));
        assert!(!g.take_if_valid("aaaa"), "重复 set 应作废旧令牌");
        assert!(g.take_if_valid("bbbb"));
    }

    #[test]
    fn username_validation_bounds() {
        assert_eq!(validate_username("  admin ").unwrap(), "admin");
        assert!(validate_username("").is_err());
        assert!(validate_username("   ").is_err());
        assert!(validate_username(&"x".repeat(65)).is_err());
        assert!(validate_username(&"x".repeat(64)).is_ok());
    }

    // ── LoginGuard：key 无界增长曾是 P0，下面几条把它钉死 ──

    #[test]
    fn check_must_not_insert_key() {
        let g = LoginGuard::new(5);
        // 只读的 check 绝不能留下 key：否则未授权请求刷不同用户名即可把 map 撑到 OOM
        assert!(g.check("10.0.0.1:ghost").is_none());
        assert_eq!(g.key_count(), 0, "check 不得插入 key");
    }

    #[test]
    fn failures_still_back_off_after_fix() {
        let g = LoginGuard::new(5);
        for _ in 0..5 { g.record_failure("admin"); }   // max_attempts = 5
        assert_eq!(g.key_count(), 1, "失败要记账");
        assert!(g.check("admin").is_some(), "达到 max_attempts 必须退避——修无界增长不能把限速修丢");
        g.reset("admin");
        assert!(g.check("admin").is_none(), "登录成功后 reset 应放行");
        assert_eq!(g.key_count(), 0);
    }

    /// **配置值必须真的被消费**（防"假控制"回归）。
    ///
    /// `max_attempts` 曾在 `LoginGuard::new()` 里硬编码 5，config.toml 的
    /// `[security] max_login_attempts` 配了毫无效果（与 `session_*` 同一类 bug）。
    /// 这里用非默认值 3，并断言"不等于硬编码 5 时的行为"——证明有判别力：
    /// 若有人把 `new(max_attempts)` 改回 `new(5)` 硬编码，本测试会红。
    #[test]
    fn max_attempts_comes_from_config_not_hardcoded() {
        let g = LoginGuard::new(3);
        for _ in 0..3 { g.record_failure("admin"); }
        assert!(g.check("admin").is_some(), "max_attempts=3 时第 3 次失败必须退避");
        // 判别力：若仍是硬编码 5，第 3 次失败不应触发退避（要 5 次才触发）
        assert_eq!(g.max_attempts(), 3, "getter 必须回传入值");
    }

    /// **特性测试**：把「被 `check` 拦下的尝试**也**推进计数」这一行为钉住（P2-11）。
    ///
    /// 历史：旧行为是「闸门不计数」，快速连点会冻结在 `retry_after=1` 的软限速上，
    /// **永远进不了 15 分钟锁定**——真机压测实测攻击者 1 req/s 可在 2 小时内试约
    /// 7200 个口令。2026-10-20 决定改为「429 也计数」，本测试随之从
    /// `blocked_attempts_do_not_advance_the_counter` 改写为**反向断言**。
    ///
    /// ⚠ 本测试只驱动 `LoginGuard` 本身。**真正的接线点在 `routes/auth.rs` 的 429
    /// 分支里那次 `record_failure`**——那行才是"拦下也计数"的实现。把它删掉时
    /// 这个测试仍然会绿（因为本测试自己调用 record_failure），所以另有一条
    /// `login_429_branch_records_the_failure` 用源码级断言守住接线（见 routes/tests）。
    #[test]
    fn blocked_attempts_still_advance_the_counter() {
        let g = LoginGuard::new(5);
        for _ in 0..5 { g.record_failure("admin"); }   // n = max_attempts = 5

        // 模拟「每次被拦下也计数」：连点 12 次，退避逐级抬升（不再卡在 1s）
        let mut waits = Vec::new();
        for _ in 0..12 {
            if let Some(w) = g.check("admin") { waits.push(w); }
            g.record_failure("admin");
        }
        // n 从 5 一路涨到 17 ⇒ 前几次退避 1,2,4,8,16,32,64，之后进入 lock_after(15) 的锁定
        assert!(waits.iter().any(|&w| w > 1), "退避必须能抬升，不能恒为 1s：{waits:?}");
        let last = *waits.last().expect("至少被拦下若干次");
        assert!(last >= 900, "连点 12 次后必须进入 15 分钟锁定区间，实际 retry_after={last}");

        // 明确把"旧行为"作为负向对照写下来：不计数就永远到不了锁定。
        let old = LoginGuard::new(5);
        for _ in 0..5 { old.record_failure("admin"); }
        // 不 record_failure（= 旧行为），连点 60 次都只拿 1s
        for _ in 0..60 {
            assert_eq!(old.check("admin"), Some(1), "旧行为下恒为 1s——这正是被修掉的软限速");
        }
        assert!(old.check("admin").unwrap() < 900, "旧行为永远进不了锁定（负向对照）");
    }

    /// ⭐⭐ **锁定到期时间不得被后续尝试续期**（P2-11 引入「429 也计数」后暴露的真 bug）。
    ///
    /// 复现要点：进入锁定后**继续** record_failure（这是「429 也计数」的必然结果），
    /// 然后断言 `retry_after` 只随真实时间**递减**，不会因为又来了几次请求而回涨。
    ///
    /// 旧实现取 `v.last()` 当基准 ⇒ 每来一次请求，基准后移 ⇒ retry_after 永远接近
    /// 满额，攻击者持续发请求即可让账号**永久无法登录**（真机实测：锁定后每 2 秒
    /// 打一次，retry 稳定停在 898 不降）。这是拒绝服务，比「锁 15 分钟」严重。
    #[test]
    fn lock_deadline_is_not_extended_by_further_attempts() {
        use std::thread::sleep;
        let g = LoginGuard::new(5);
        // 攒到 lock_after(15)：前 14 次纯记录，第 15 次跨过阈值
        for _ in 0..15 { g.record_failure("admin"); }
        let first = g.check("admin").expect("已过 lock_after，必须锁定");
        assert!((895..=900).contains(&first), "刚进入锁定应接近满额 900s，实际 {first}");

        // 关键：锁定期间"继续尝试"（429 也计数 ⇒ 每次都会 record_failure）
        sleep(Duration::from_millis(1100));
        for _ in 0..5 { g.record_failure("admin"); }
        let after = g.check("admin").expect("仍在锁定中");
        assert!(
            after < first,
            "锁定期间又来了 5 次请求，剩余时间必须**继续递减**而不是被续期满额：\
             首测 {first}s，之后 {after}s"
        );

        // 再等一会儿、再打几次，仍然只能递减
        sleep(Duration::from_millis(1100));
        for _ in 0..3 { g.record_failure("admin"); }
        let later = g.check("admin").expect("仍在锁定中");
        assert!(later < after, "续期判定：应 {later} < {after}");
    }

    #[test]
    fn key_count_is_capped_and_oldest_evicted() {
        let g = LoginGuard::with_max_keys_for_test(3);
        g.record_failure("a");
        std::thread::sleep(Duration::from_millis(2));
        g.record_failure("b");
        std::thread::sleep(Duration::from_millis(2));
        g.record_failure("c");
        assert_eq!(g.key_count(), 3);
        g.record_failure("d");   // 超限 → 淘汰最久没活动的 "a"
        assert_eq!(g.key_count(), 3, "key 数不得超过硬上限");
        assert!(g.check("a").is_none(), "被淘汰的 key 应视为无记录");
        assert!(g.check("d").is_none(), "新 key 正常放行");
    }

    // ── 二轮审计 P2-3：`sessions.last_seen_at` 只写不读 ⇒ 重启后谎报「空闲 0 秒」──
    // 两条缺一不可：写入侧不落库，恢复侧读到的永远是创建时的旧值；
    // 恢复侧不读库，落了库也照样拿 now 顶替（谎报照旧）。

    /// 自增序号：pid 只到"进程"一级，同进程内多个用例并发跑仍会共用目录。
    static TEMP_DB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// 临时库（目录 = pid + 序号，逐个用例独占）+ 已跑完迁移的 writer/pool。
    fn temp_db() -> (std::sync::Arc<panel_db::WriterActor>, std::sync::Arc<panel_db::ReadPool>) {
        let seq = TEMP_DB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "panel-auth-db-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let tier = Tier::Nano;
        {
            let mut c = panel_db::open(&db_path, tier, "NORMAL").unwrap();
            panel_db::migrate::apply(&mut c).unwrap();
        }
        (
            std::sync::Arc::new(
                panel_db::WriterActor::spawn(db_path.clone(), tier, "NORMAL").unwrap()),
            std::sync::Arc::new(panel_db::ReadPool::new(&db_path, tier).unwrap()),
        )
    }

    /// sessions.user_id 外键指向 users，两个用例都必须先有这个用户。
    async fn insert_tester(w: &panel_db::WriterActor) {
        let now = now_unix();
        w.exec(move |conn| {
            conn.execute(
                "INSERT INTO users(id, username, pwd_hash, role, allowed_roots, disabled, created_at) \
                 VALUES(1, 'tester', 'x', 'admin', '[]', 0, ?1)",
                rusqlite::params![now],
            )
            .map(|_| panel_db::WriteAck { rows_changed: 1 })
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await
        .unwrap();
    }

    fn db_sess() -> Session {
        let now = now_unix();
        Session {
            user_id: 1, username: "tester".into(), role: "admin".into(),
            permissions: vec![], allowed_roots: vec![], ip: "unknown".into(),
            created_at: now, last_seen: now, expires_at: now + 3600,
        }
    }

    /// 直接把库里的最后活跃改到 `secs` 秒前（模拟"很久没同步 / 很久没活跃"）。
    async fn age_last_seen(w: &panel_db::WriterActor, sid: &str, secs: i64) {
        let h = sid_hash(sid);
        let old = now_unix() - secs;
        w.exec(move |conn| {
            conn.execute(
                "UPDATE sessions SET last_seen_at = ?1 WHERE sid_hash = ?2",
                rusqlite::params![old, h],
            )
            .map(|_| panel_db::WriteAck { rows_changed: 1 })
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await
        .unwrap();
    }

    async fn stored_last_seen(pool: &panel_db::ReadPool, sid: &str) -> Option<i64> {
        let h = sid_hash(sid);
        pool.with(move |conn| {
            conn.query_row(
                "SELECT last_seen_at FROM sessions WHERE sid_hash = ?1", [h],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await
        .ok()
    }

    /// 把行改到"距上次落库 `secs` 秒"的真实状态：`expires_at` 按当时的 idle 一起
    /// 往前推（保持 `expires_at == last_seen_at + idle` 这个真实关系）。
    ///
    /// 不能图省事把两列都减同一个常数——那等于伪造出一个"最后活跃在 600s 前、
    /// 到期却在 30s 前"的行，任何节流间隔都会放行，用例就测不出间隔差异了。
    async fn age_row(w: &panel_db::WriterActor, sid: &str, secs: i64) {
        let h = sid_hash(sid);
        let last = now_unix() - secs;
        let exp = last + T_IDLE;
        w.exec(move |conn| {
            conn.execute(
                "UPDATE sessions SET last_seen_at = ?1, expires_at = ?2 WHERE sid_hash = ?3",
                rusqlite::params![last, exp, h],
            )
            .map(|_| panel_db::WriteAck { rows_changed: 1 })
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await
        .unwrap();
    }

    async fn stored_expiry(pool: &panel_db::ReadPool, sid: &str) -> Option<i64> {
        let h = sid_hash(sid);
        pool.with(move |conn| {
            conn.query_row(
                "SELECT expires_at FROM sessions WHERE sid_hash = ?1", [h],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await
        .ok()
    }

    /// 等会话行真的落库（`insert` 的写是 spawn 出去的），再"改老"才有意义。
    /// 不等的话：改老会被 insert 晚到的 `INSERT OR REPLACE` 覆盖成 now，
    /// 写入侧用例就会在读到一个"本就是 now"的值时假绿。
    async fn wait_row(pool: &panel_db::ReadPool, sid: &str) -> i64 {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Some(v) = stored_last_seen(pool, sid).await {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("会话行应在 5s 内落库（insert 的异步写）");
    }

    /// 写入侧：命中即落库（否则恢复时读到的永远是创建时的旧值）。
    #[tokio::test]
    async fn activity_persists_last_seen() {
        let (w, pool) = temp_db();
        insert_tester(&w).await;
        let cache = SessionCache::new_with_db(
            Duration::from_secs(1800), Duration::from_secs(86_400), w.clone());
        let sid = generate_sid();
        cache.insert(sid.clone(), db_sess());
        wait_row(&pool, &sid).await;
        // 先把它改老：不改的话节流会"正确地"什么都不写，这一条就测不出东西
        age_last_seen(&w, &sid, 600).await;
        // 前置条件：改老必须真的生效，否则下面那条刷新断言读到的还是 now（假绿）
        assert!(stored_last_seen(&pool, &sid).await <= Some(now_unix() - 595),
            "前置条件：库里的 last_seen_at 必须先被改老，否则刷新断言恒真");

        assert!(cache.get(&sid).is_some(), "会话应命中");

        // 落库是 spawn 出去的异步写：轮询到值刷新为止（带超时，避免偶发卡死）
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got = None;
        while Instant::now() < deadline {
            if let Some(v) = stored_last_seen(&pool, &sid).await {
                if v >= now_unix() - 5 { got = Some(v); break; }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(got.is_some(),
            "get() 命中后 last_seen_at 应刷新为当前时间（节流窗口 = idle/4，上限 60s）");
    }

    /// 恢复侧（正主）：重启后不得再把闲置会话说成"刚刚活跃"。
    #[tokio::test]
    async fn restored_session_keeps_its_persisted_last_seen() {
        let (w, pool) = temp_db();
        insert_tester(&w).await;
        let c1 = SessionCache::new_with_db(
            Duration::from_secs(1800), Duration::from_secs(86_400), w.clone());
        let sid = generate_sid();
        c1.insert(sid.clone(), db_sess());
        wait_row(&pool, &sid).await;
        age_last_seen(&w, &sid, 600).await;
        assert!(stored_last_seen(&pool, &sid).await <= Some(now_unix() - 595),
            "前置条件：库里的 last_seen_at 必须先被改老，否则这条用例恒真");

        // 换一个空缓存 = 模拟面板重启后内存里没有这个会话
        let c2 = SessionCache::new_with_db(
            Duration::from_secs(1800), Duration::from_secs(86_400), w.clone());
        let s = c2.get_or_restore(&sid, &pool).await.expect("应从库里恢复会话");
        let idle = now_unix() - s.last_seen;
        assert!(idle >= 595,
            "恢复的会话必须保留库里的最后活跃（实测空闲 {idle}s，应约 600s）。\
             若为 0，说明又拿 now 顶替了 —— 那正是「重启后一律显示空闲 0 秒」的谎报");
    }

    /// ⭐ 绝对超时在**恢复路径**也必须复核：`expires_at` 被 persist_activity 持续
    /// 滑动续期，只看它会把一个创建超过 12h 的"长期活跃"会话在重启后第一个请求放行。
    #[tokio::test]
    async fn restore_rejects_session_past_absolute_timeout() {
        let (w, pool) = temp_db();
        insert_tester(&w).await;
        let absolute = 60i64;
        let c1 = SessionCache::new_with_db(
            Duration::from_secs(1800), Duration::from_secs(absolute as u64), w.clone());
        let sid = generate_sid();
        c1.insert(sid.clone(), db_sess());
        wait_row(&pool, &sid).await;

        // 把创建时间改到 120s 前，**保留 expires_at 在未来**——这正是滑动续期后的
        // 形态；若只靠 expires_at 判定，这条会话会被错误恢复（测试前置条件）。
        let h = sid_hash(&sid);
        let old_created = now_unix() - 120;
        w.exec(move |conn| {
            conn.execute(
                "UPDATE sessions SET created_at = ?1 WHERE sid_hash = ?2",
                rusqlite::params![old_created, h],
            )
            .map(|_| panel_db::WriteAck { rows_changed: 1 })
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await
        .unwrap();

        let h2 = sid_hash(&sid);
        let row: Option<(i64, i64)> = pool.with(move |conn| {
            conn.query_row(
                "SELECT created_at, expires_at FROM sessions WHERE sid_hash = ?1", [h2],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await
        .ok();
        let (created, exp) = row.unwrap_or((i64::MAX, 0));
        assert!(created <= now_unix() - 115,
            "前置条件：created_at 必须真的被改老，否则这条用例恒真（异步写覆盖竞态）");
        assert!(exp > now_unix(),
            "前置条件：expires_at 必须在未来，否则这条用例会因 idle 过期恒真");

        // 模拟重启：空缓存 + 同一份库
        let c2 = SessionCache::new_with_db(
            Duration::from_secs(1800), Duration::from_secs(absolute as u64), w.clone());
        assert!(c2.get_or_restore(&sid, &pool).await.is_none(),
            "超过绝对超时的会话不得在重启后被恢复");
    }

    /// 复盘 P2-3：注销走 fire-and-forget 删库，窗口内同一 sid 的并发请求可能
    /// 从库里复活已注销会话。墓碑必须在删库落盘前挡住恢复。前置证明库里确实
    /// 有一行可恢复的会话（否则「拒绝恢复」可能是「库里本来就没有」的假绿）。
    #[tokio::test]
    async fn revoked_tombstone_blocks_restore_while_db_row_still_exists() {
        let (w, pool) = temp_db();
        insert_tester(&w).await;
        let c1 = SessionCache::new_with_db(
            Duration::from_secs(1800), Duration::from_secs(86_400), w.clone());
        let sid = generate_sid();
        c1.insert(sid.clone(), db_sess());
        wait_row(&pool, &sid).await;

        // 前置：库里有这行 ⇒ 空缓存本应能恢复（下面才不是恒绿）
        let c_fresh = SessionCache::new_with_db(
            Duration::from_secs(1800), Duration::from_secs(86_400), w.clone());
        assert!(c_fresh.get_or_restore(&sid, &pool).await.is_some(),
            "前置条件：无墓碑时必须能从库恢复，否则下面的拒绝是空判据");

        // 模拟 remove() 的同步动作：删内存 + 登记墓碑（删库尚未落盘的窗口）。
        // 必须先删内存——否则上面的 get_or_restore 已把会话回填进 inner，
        // 第二次调用会走 self.get() 快路径直接返回，根本到不了墓碑检查（假红）。
        let h = sid_hash(&sid);
        c_fresh.inner.lock().unwrap_or_else(|e| e.into_inner()).remove(&sid);
        c_fresh.revoked.lock().unwrap_or_else(|e| e.into_inner()).insert(h);
        assert!(c_fresh.get_or_restore(&sid, &pool).await.is_none(),
            "墓碑存在时即使库里有会话行，也不得复活已注销的 sid");
    }

    /// 用例里会话的 idle_timeout：取 4s ⇒ 节流间隔 = 4/4 = 1s。
    ///
    /// 这么小是为了让"距上次落库 30s"这种行状态既能被 1s 间隔判定为**该刷新**，
    /// 又会被写死的 60s 间隔判定为**还没到**（那条注入因此必红）。
    const T_IDLE: i64 = 4;

    /// `record_failure` 返回窗口内累计次数，且恰好在 `lock_after` 那一次为真——
    /// 这是"登录失败审计 + 告警"只在跨阈值时触发一次的前提。
    #[test]
    fn failure_count_drives_one_shot_lockout_signal() {
        let g = LoginGuard::new(5);
        let lock_after = g.lock_after();
        assert_eq!(lock_after, 15);
        for n in 1..lock_after {
            let got = g.record_failure("1.2.3.4:victim");
            assert_eq!(got, n, "返回值必须是本次失败后的累计次数");
            assert!(!g.just_locked(got), "第 {n} 次不该触发锁定告警");
        }
        let at = g.record_failure("1.2.3.4:victim");
        assert_eq!(at, lock_after);
        assert!(g.just_locked(at), "恰好跨阈值那一次必须触发");

        // 锁定期间被拦下的请求仍计数（防慢速爆破），但不再重复告警。
        for _ in 0..5 {
            let n = g.record_failure("1.2.3.4:victim");
            assert!(n > lock_after);
            assert!(!g.just_locked(n), "锁定后不得每 2 秒重复推一条告警");
        }
    }

    /// 姊妹项：活跃必须让**行**活过 `sweep()`——否则「面板重启 = 全员登出」。
    ///
    /// 反面就是这条真实链条：滑动续期只在内存里滑 ⇒ 库里的 `expires_at` 恒为
    /// created_at + idle_timeout ⇒ `sweep()` 照它删行 ⇒ 此刻正在被使用的会话行
    /// 没了 ⇒ 重启后无从恢复（P2-3 落库的 last_seen_at 还连坐一起被抹）。
    #[tokio::test]
    async fn activity_keeps_the_session_row_alive_through_sweep() {
        let (w, pool) = temp_db();
        insert_tester(&w).await;
        let cache = SessionCache::new_with_db(
            Duration::from_secs(T_IDLE as u64), Duration::from_secs(86_400), w.clone());
        let sid = generate_sid();
        cache.insert(sid.clone(), db_sess());
        wait_row(&pool, &sid).await;
        // 30s 前落过库、此后再没落过：这个间隔对 1s 节流早该刷新，对写死的
        // 60s 节流则"还没到"（那条注入会因此必红）
        age_row(&w, &sid, 30).await;
        assert!(stored_expiry(&pool, &sid).await <= Some(now_unix()),
            "前置条件：行必须先落到 sweep 的删除线以下，否则这条用例恒真");

        assert!(cache.get(&sid).is_some(), "会话应仍命中");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut refreshed = false;
        while Instant::now() < deadline {
            if stored_expiry(&pool, &sid).await > Some(now_unix()) {
                refreshed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(refreshed, "get() 命中后 expires_at 必须被推到未来（滑动续期要落库）");

        cache.sweep();
        // 清扫是异步删：留一段窗口让它真删，行一消失立刻判红（不必等满窗口）
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            if stored_expiry(&pool, &sid).await.is_none() {
                panic!("活跃会话的行被 sweep 删掉了 ⇒ 面板重启后这个用户会被登出");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

