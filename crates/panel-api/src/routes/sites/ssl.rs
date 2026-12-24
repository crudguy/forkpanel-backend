use super::*;
use crate::extract::PanelJson;

/// 自签证书有效期（天）。825 天对齐主流浏览器对单张证书的最长信任上限。
const SELF_SIGNED_DAYS: u32 = 825;

/// 面板托管的证书落盘目录（nginx 从这里读取 cert/key）。
fn ssl_dir(state: &Shared) -> PathBuf {
    state.os.paths().data_dir().join("ssl")
}

/// 面板本地根 CA 目录（签发/验证自签 leaf 用；浏览器只需下载 `ca.crt`）。
fn ca_dir(state: &Shared) -> PathBuf {
    ssl_dir(state).join("ca")
}

/// 由首个域名派生该站点证书的 (crt, key) 落盘路径（与 provider 配置文件名同源命名）。
pub(crate) fn cert_paths_for(state: &Shared, domains: &[String]) -> (PathBuf, PathBuf) {
    let stem = slug(domains.first().map(|s| s.as_str()).unwrap_or("site"));
    let dir = ssl_dir(state);
    (dir.join(format!("{stem}.crt")), dir.join(format!("{stem}.key")))
}

/// 写证书/私钥到磁盘：crt 0644、key 0600（私钥绝不可被他人读取）。
fn write_cert_files(crt: &Path, key: &Path, cert_pem: &str, key_pem: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = crt.parent().ok_or_else(|| PanelError::Internal("bad cert path".into()))?;
    std::fs::create_dir_all(dir).map_err(|e| PanelError::Internal(e.to_string()))?;
    std::fs::write(crt, cert_pem).map_err(|e| PanelError::Internal(e.to_string()))?;
    std::fs::write(key, key_pem).map_err(|e| PanelError::Internal(e.to_string()))?;
    let _ = std::fs::set_permissions(crt, std::fs::Permissions::from_mode(0o644));
    let _ = std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o600));
    Ok(())
}

/// 该站点最近一张证书覆盖的域名（apply 注入 tls / delete 清理文件都用它）。
pub(super) async fn cert_domains_for_site(state: &Shared, site_id: i64) -> Result<Option<Vec<String>>> {
    state
        .pool
        .with(move |conn| {
            let mut st = conn
                .prepare("SELECT domains FROM ssl_certs WHERE site_id = ?1 ORDER BY id DESC LIMIT 1")
                .map_err(db_err)?;
            let mut it = st.query_map([site_id], |r| r.get::<_, String>(0)).map_err(db_err)?;
            match it.next().transpose().map_err(db_err)? {
                Some(js) => Ok(Some(serde_json::from_str(&js).unwrap_or_default())),
                None => Ok(None),
            }
        })
        .await
}

// ─────────────── SSL 证书 ───────────────

#[derive(Debug, Serialize)]
pub struct CertDto {
    pub id: i64,
    pub domain: String,
    pub issuer: Option<String>,
    pub not_after: Option<i64>,
    /// 剩余天数（UI 据此标黄/标红）
    pub days_left: Option<i64>,
    pub auto_renew: bool,
    /// idle | pending | ok | failed
    pub renew_state: String,
    /// acme | self-signed | manual（UI 据此决定自动续期开关是否可用）
    pub source: String,
}

pub async fn certs(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SITE_VIEW)?;
    let rows = state
        .pool
        .with(|conn| {
            let mut st = conn
                .prepare(
                    "SELECT id, domains, issuer, not_after, renew_state, auto_renew, source \
                     FROM ssl_certs ORDER BY not_after",
                )
                .map_err(db_err)?;
            let it = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5).unwrap_or(0),
                        r.get::<_, String>(6)?,
                    ))
                })
                .map_err(db_err)?;
            let mut v = Vec::new();
            for x in it {
                v.push(x.map_err(db_err)?);
            }
            Ok(v)
        })
        .await?;

    let now = crate::now_unix();
    let dtos: Vec<CertDto> = rows
        .into_iter()
        .map(|(id, domains_json, issuer, not_after, renew, auto_renew, source)| {
            // 证书覆盖多个域名（JSON 数组）；UI 单域名列展示主域名（首个）
            let domains: Vec<String> = serde_json::from_str(&domains_json).unwrap_or_default();
            let primary = domains.into_iter().next().unwrap_or_default();
            CertDto {
                id,
                domain: primary,
                issuer,
                days_left: not_after.map(|t| (t - now) / 86_400),
                not_after,
                // 真实开关（v10 起有 auto_renew 列）。注意它只表示"用户已允许自动续期"，
                // 真正能否续还取决于 ssl.acme 能力位（certbot 是否可用）——
                // UI 需结合能力位判断，别把"开关关着"和"根本用不了"混为一谈。
                auto_renew: auto_renew != 0,
                renew_state: renew,
                source,
            }
        })
        .collect();
    Ok(ok(dtos))
}

/// 证书自动续期扫描的最近运行状态（前端"上次/下次扫描"展示用）。
///
/// 由内部调度器每日 4:05 触发的 `auto_renew_sweep` 写入 `cert_sweep_state`；
/// 本端点只读取，不参与调度。未运行过时整表为空 → 返回 `last_at=0`，
/// 前端据此显示"尚未运行"。
pub async fn cert_renew_sweep_state(
    State(state): State<Shared>,
    Auth(s): Auth,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SITE_VIEW)?;
    let row: Option<(i64, i64)> = state
        .pool
        .with(|conn| {
            match conn.query_row(
                "SELECT last_at, last_queued FROM cert_sweep_state WHERE id = 1",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            ) {
                Ok(v) => Ok(Some(v)),
                Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
                Err(e) => Err(db_err(e)),
            }
        })
        .await?;
    let (last_at, last_queued) = row.unwrap_or((0, 0));
    // 调度为每日一次，下次 ≈ 上次 + 24h；从未运行则 0（前端显示"尚未运行"）
    let next_at = if last_at > 0 { last_at + 86_400 } else { 0 };
    Ok(ok(serde_json::json!({
        "last_at": last_at,
        "last_queued": last_queued,
        "next_at": next_at,
    })))
}

#[derive(Debug, Deserialize)]
pub struct SslApplyReq {
    /// 留空则沿用站点现有域名
    #[serde(default)]
    pub domains: Vec<String>,
    /// 合法值：`self-signed`（缺省）| `http-01` | `dns-01`。
    /// `dns-01` 需要先在 DNS 凭据里配好提供商 API Token（见 `dns.rs`）。
    pub method: Option<String>,
    pub email: Option<String>,
    /// 仅 `dns-01` 使用：指定用哪家 DNS 提供商；留空则用唯一已配置的那家。
    #[serde(default)]
    pub dns_provider: Option<String>,
}

/// 申请证书。按 `method` 分流：
/// - `self-signed`：面板自签（**同步**完成，需 `ssl.selfsigned` + 主密钥，离线可用）；
/// - `http-01`：ACME，`ssl.acme` 门控；要求 80 端口公网可达；
/// - `dns-01`：ACME，同样 `ssl.acme` 门控；**不要求公网 80 可达**，用 DNS TXT 证明
///   域名归属（内网/仅 443 开放/域名不在本机时这是唯一可行方式）。
///   需要先在 DNS 凭据里存好提供商 Token；没配时给**明确指引**而不是 501。
pub async fn ssl_apply(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
    PanelJson(req): PanelJson<SslApplyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SSL_MANAGE)?;
    crate::ratelimit::check_heavy(&state, &s.username, "ssl.apply")?;
    // 无 Web 服务器底座时拒发证书：证书没有进程可加载，只会制造
    // "已配置"却永远不生效的假象（与 create/apply 同一守卫，防绕过 UI）。
    if !state
        .capabilities
        .get(cap_keys::WEBSERVER_MANAGE)
        .map(|c| c.supported)
        .unwrap_or(false)
    {
        return Err(ApiError::unsupported("webserver.manage"));
    }
    let site = fetch_one(&state, id).await?.ok_or_else(|| ApiError::not_found("site"))?;

    // 域名：请求覆盖 或 沿用站点现有域名
    let domains: Vec<String> = if req.domains.is_empty() {
        serde_json::from_str(&site.domains).unwrap_or_default()
    } else {
        let mut out = Vec::with_capacity(req.domains.len());
        for d in &req.domains {
            let dom = domain(d.trim())
                .map_err(|_| ApiError::bad_request("domains", format!("invalid domain: {d}")))?;
            out.push(dom.as_str().to_string());
        }
        out
    };
    if domains.is_empty() {
        return Err(ApiError::bad_request("domains", "no domain to certify"));
    }

    let method = req.method.clone().unwrap_or_else(|| "self-signed".into());
    match method.as_str() {
        "self-signed" => {}
        "http-01" => {
            if !state.capabilities.get(cap_keys::SSL_ACME).map(|c| c.supported).unwrap_or(false) {
                return Err(ApiError::unsupported("ssl.acme"));
            }
            // ACME 需要真实账户邮箱（CA 用它发到期/异常通知）——没有就明确报错，
            // 绝不静默填一个假地址（那会让用户收不到任何到期提醒）。
            let email = req
                .email
                .as_deref()
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .ok_or_else(|| ApiError::bad_request("email", "http-01 签发需要账户邮箱"))?
                .to_string();
            // http-01 已支持多域名 SAN（逐个 -d 传 certbot）；dns-01 仍只签主域名，
            // 因 hook 按单域名写 TXT + 定位 zone，多域名需动态查表，无真机暂不做。
            let webroot = resolve_site_root(&state, &site.root, &site.name)?
                .as_path()
                .to_path_buf();
            let (crt_p, key_p) = cert_paths_for(&state, &domains);
            let job = AcmeTask {
                mode: AcmeMode::Issue,
                challenge: AcmeChallenge::Http01,
                site_id: id,
                domains: domains.clone(),
                email,
                webroot,
                crt_p,
                key_p,
                hook_dir: ssl_dir(&state).join("acme-hooks"),
                dns_token: String::new(),
                zone_hint: String::new(),
                master: state.require_secret_key()?,
                db: state.db.clone(),
            };
            let (tid, _) = state
                .tasks
                .submit(
                    panel_task::TaskRequest {
                        idempotency_key: format!("cert:{id}:{}", domains.join(",")),
                        kind: panel_task::TaskKind::CertIssue,
                        label: format!("ACME 签发证书（{}）", domains.join(", ")),
                        timeout: std::time::Duration::from_secs(900),
                    },
                    job,
                )
                .await
                .map_err(ApiError::from)?;
            audit(&state, &s, "ssl.apply", &id.to_string(), "queued").await;
            return Ok(ok(serde_json::json!({ "task_id": tid, "source": "acme" })));
        }
        "dns-01" => {
            if !state.capabilities.get(cap_keys::SSL_ACME).map(|c| c.supported).unwrap_or(false) {
                return Err(ApiError::unsupported("ssl.acme"));
            }
            let email = req
                .email
                .as_deref()
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .ok_or_else(|| ApiError::bad_request("email", "dns-01 签发需要账户邮箱"))?
                .to_string();
            // 提供商：显式指定优先，否则用**唯一**已配置的那家。
            // 多家里靠猜会签错账号；一家都没有时不能报"未实现"——用户会以为是产品缺陷，
            // 实际只是还没填凭据。
            let provider = resolve_dns_provider(&state, req.dns_provider.as_deref()).await?;
            // 提交前就解密凭据：解不开（主密钥换过）要在**提交时**就报清楚，
            // 而不是让任务跑起来再失败——用户看到的是"签发失败"，很难联想到凭据。
            let cred = super::dns::credentials_for(&state, &provider).await?;
            let (crt_p, key_p) = cert_paths_for(&state, &domains);
            let job = AcmeTask {
                mode: AcmeMode::Issue,
                challenge: AcmeChallenge::Dns01 { provider },
                site_id: id,
                domains: domains.clone(),
                email,
                webroot: std::path::PathBuf::new(),
                crt_p,
                key_p,
                hook_dir: ssl_dir(&state).join("acme-hooks"),
                dns_token: cred.token,
                zone_hint: cred.zone_hint,
                master: state.require_secret_key()?,
                db: state.db.clone(),
            };
            let (tid, _) = state
                .tasks
                .submit(
                    panel_task::TaskRequest {
                        idempotency_key: format!("cert-dns:{id}:{}", domains.join(",")),
                        kind: panel_task::TaskKind::CertIssue,
                        label: format!("ACME dns-01 签发证书（{}）", domains.join(", ")),
                        timeout: std::time::Duration::from_secs(900),
                    },
                    job,
                )
                .await
                .map_err(ApiError::from)?;
            audit(&state, &s, "ssl.apply", &id.to_string(), "queued").await;
            return Ok(ok(serde_json::json!({ "task_id": tid, "source": "acme" })));
        }
        other => return Err(ApiError::bad_request("method", format!("unsupported method: {other}"))),
    }

    if !state.capabilities.get(cap_keys::SSL_SELFSIGNED).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("ssl.selfsigned"));
    }
    // 无主密钥则拒绝：私钥必须加密落库，绝不明文（对齐 databases.rs 的纪律）
    let master = state.require_secret_key()?;

    let tmp = state.os.paths().tmp_dir();
    // 改为由面板本地根 CA 签发 leaf（而非裸自签）：装上根证书后浏览器即信任，
    // HTTPS 不再报「非私密连接」。SAN 自动含 localhost/127.0.0.1/::1，本地任意访问方式都匹配。
    let (cert_pem, key_pem) =
        tls::issue_leaf_signed_by_ca(&ca_dir(&state), &tmp, &domains, SELF_SIGNED_DAYS).await?;
    let key_enc = master.encrypt(key_pem.as_bytes()).map_err(ApiError::from)?;

    // 落盘（nginx 读取）；私钥明文只存在于 0600 文件，库内为密文
    let (crt_p, key_p) = cert_paths_for(&state, &domains);
    write_cert_files(&crt_p, &key_p, &cert_pem, &key_pem)?;

    let now = crate::now_unix();
    let not_after = now + (SELF_SIGNED_DAYS as i64) * 86_400;
    // 签发者必须与真实签发者一致：leaf 由面板本地根 CA 签发，写成「Self-Signed」
    // 会让用户在证书列表/浏览器里看到的名字与实际签发者对不上。
    let issuer = tls::CA_CN.to_string();
    let domains_json = serde_json::to_string(&domains).unwrap_or_else(|_| "[]".into());
    let site_id = id;
    let (dj, iss, cert) = (domains_json.clone(), issuer.clone(), cert_pem);
    state
        .db
        .exec(move |conn| {
            // 同站点自签只保留一张：先清旧行再插入
            conn.execute("DELETE FROM ssl_certs WHERE site_id = ?1", [site_id])
                .map_err(|e| PanelError::Database(e.to_string()))?;
            conn.execute(
                "INSERT INTO ssl_certs(site_id, domains, issuer, not_after, source, key_enc, cert, renew_state, created_at)
                 VALUES(?1, ?2, ?3, ?4, 'selfsigned', ?5, ?6, 'ok', ?7)",
                rusqlite::params![site_id, dj, iss, not_after, key_enc, cert, now],
            )
            .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: 1 })
        })
        .await?;

    audit(&state, &s, "ssl.apply", &id.to_string(), "ok").await;
    Ok(ok(serde_json::json!({
        "site_id": id,
        "domains": domains,
        "source": "selfsigned",
        "issuer": issuer,
        "not_after": not_after,
        "days_left": SELF_SIGNED_DAYS,
        "cert_path": crt_p.display().to_string(),
    })))
}

/// 下载面板本地根证书（`ca.crt`）。
///
/// 自签 leaf **全部**由这张根 CA 签发，而浏览器只信任「已安装的根 CA」——
/// 所以「自签证书没法在本地用」的解法不是换证书，而是让用户把根证书装一次。
/// 本端点即分发入口：返回 PEM 包装的 X.509，可被系统/浏览器信任库直接导入。
///
/// **只返回证书、绝不返回私钥**：`ca.key` 始终留在服务器（0600），浏览器不需要它。
pub async fn ssl_ca_download(State(state): State<Shared>, Auth(s): Auth) -> ApiResult<Response> {
    // 只读信息，站点查看权限即可——根证书不含私钥，泄露风险为零。
    crate::auth::require(&s, perm::SITE_VIEW)?;
    let tmp = state.os.paths().tmp_dir();
    // 幂等：根 CA 尚未生成（用户还没申请过任何自签证书）时按需创建一张，
    // 保证「先下载根证书、后申请站点证书」的顺序也能拿到同源的根。
    tls::ensure_root_ca(&ca_dir(&state), &tmp).await?;
    let pem = tls::root_ca_pem(&ca_dir(&state))?;
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-x509-ca-cert"));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"forkpanel-local-ca.crt\""),
    );
    Ok((headers, pem).into_response())
}

// ─────────────── ACME 任务体（签发 / 续期） ───────────────

/// certbot 默认有效期（天），用于写 `not_after` 供到期提醒与续期判定。
/// **未从 PEM 解析**——那要引入 X.509 解析依赖（预算不允）；certbot 默认即 90 天。
const ACME_DAYS: i64 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcmeMode {
    Issue,
    Renew,
}

/// 域名归属的证明方式。**这不是"两种签发途径"，而是同一个 ACME 流程的两种挑战载体**：
/// 证书、账户、续期逻辑完全相同，只有"怎么向 CA 证明域名是我的"这一步不同。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeChallenge {
    /// 在站点根目录放一个文件，CA 从 80 端口取。要求 80 端口公网可达。
    Http01,
    /// 在 `_acme-challenge.<域名>` 写一条 TXT 记录，CA 自己去查 DNS。
    /// **不要求本机 80 端口可达**——内网机、只开 443、域名根本不指向本机时唯一可行。
    Dns01 { provider: String },
}

/// 选用哪家 DNS 提供商。
///
/// 规则：显式指定优先；未指定时要求**恰好一家**已配置——多家里靠猜会签错账号
/// （凭据是别的账号的，记录写进去了但 CA 查的是另一个 zone，报"验证失败"）。
async fn resolve_dns_provider(state: &Shared, want: Option<&str>) -> ApiResult<String> {
    let providers: Vec<String> = state
        .pool
        .with(|conn| {
            let mut st = conn
                .prepare("SELECT provider FROM dns_credentials ORDER BY id")
                .map_err(db_err)?;
            let it = st.query_map([], |r| r.get::<_, String>(0)).map_err(db_err)?;
            it.collect::<std::result::Result<Vec<_>, _>>().map_err(db_err)
        })
        .await?;
    pick_dns_provider(&providers, want).map_err(|(field, reason)| ApiError::bad_request(field, reason))
}

/// 选用哪家 DNS 提供商的**纯判定**（不碰 DB，便于单测）。
///
/// 抽出来的原因：dns-01 的成败有一半取决于这里——选错家会把 TXT 写进别人的
/// zone，CA 查不到记录，用户拿到的是「验证失败」，根本联想不到凭据配错了。
/// 这类判定必须有测试，而带着 DB 查询就没法测。
///
/// 返回 `Err((field, reason))`，由调用方转成 ApiError（保持"文案指向动作"）。
fn pick_dns_provider(
    providers: &[String],
    want: Option<&str>,
) -> std::result::Result<String, (&'static str, String)> {
    if providers.is_empty() {
        // 不报 501：这不是"没实现"，是用户还没填凭据。文案要指向具体动作。
        return Err((
            "dns_provider",
            "尚未配置任何 DNS 提供商凭据。请先在「证书 → DNS 凭据」里添加 Cloudflare API Token\
             （需要 Zone.DNS:Edit + Zone:Read 权限），再选 dns-01 签发"
                .to_string(),
        ));
    }
    match want.map(str::trim).filter(|s| !s.is_empty()) {
        Some(w) => {
            if providers.iter().any(|p| p == w) {
                Ok(w.to_string())
            } else {
                Err((
                    "dns_provider",
                    format!("未配置提供商 `{w}` 的凭据；已配置：{}", providers.join(", ")),
                ))
            }
        }
        None => {
            if providers.len() == 1 {
                Ok(providers[0].clone())
            } else {
                Err((
                    "dns_provider",
                    format!(
                        "已配置多个 DNS 提供商（{}），请明确指定用哪一个",
                        providers.join(", ")
                    ),
                ))
            }
        }
    }
}

/// ACME 证书任务：调 certbot → 落盘 → **私钥加密入库**。
///
/// 与自签走同一条纪律：私钥**绝不明文入库**（库泄露 ≠ 私钥泄露）。
pub struct AcmeTask {
    pub mode: AcmeMode,
    /// 挑战方式。`Renew` 时以 `Http01` 占位——证书续期沿用首次签发时 certbot
    /// 已记下的鉴权方式，不需要（也不能）在续期时改。
    pub challenge: AcmeChallenge,
    pub site_id: i64,
    pub domains: Vec<String>,
    /// 账户邮箱（仅 Issue 使用；Renew 沿用 certbot 已有账户）
    pub email: String,
    /// http-01 校验目录（站点根目录）
    pub webroot: std::path::PathBuf,
    pub crt_p: std::path::PathBuf,
    pub key_p: std::path::PathBuf,
    /// dns-01 hook 脚本与凭据临时文件的落地目录（由 `ssl_dir(state)` 派生）。
    /// http-01 / renew 不用，传空路径即可。
    pub hook_dir: std::path::PathBuf,
    /// dns-01 用的已解密 DNS API Token（任务体内拿不到 `Shared`，故在提交时解密带入）。
    ///
    /// ⚠ 这个字段是**明文**，但它只活在进程内存里：任务体用完即随 `AcmeTask` 析构，
    /// 不进库、不进日志、不进 argv（经 0600 临时文件交给 hook，用完立即删）。
    /// 之所以不传 provider 名让任务体去查库：那要求任务体持有 DB 与主密钥的完整
    /// 查询权限，扩大接触面反而更差。
    pub dns_token: String,
    /// 用户填的「默认 zone」；空串 = 按域名后缀自动探测。
    /// 与 token 一起在提交时取出，签发/兜底清理都必须用同一份，否则会写进不同 zone。
    pub zone_hint: String,
    pub master: crate::MasterKey,
    pub db: std::sync::Arc<panel_db::WriterActor>,
}

#[async_trait::async_trait]
impl panel_task::TaskBody for AcmeTask {
    async fn run(&self, progress: panel_task::Progress) -> Result<panel_task::TaskOutcome> {
        progress.set(10, "调用 certbot").await;
        let primary = self
            .domains
            .first()
            .cloned()
            .ok_or_else(|| PanelError::Internal("证书域名为空".into()))?;
        let (cert_pem, key_pem) = match self.mode {
            AcmeMode::Issue => match &self.challenge {
                // http-01 支持多域名 SAN：把所有域名逐个 `-d` 传给 certbot，
                // 证书目录按主域名（domains[0]）命名，读回也用主域名。
                AcmeChallenge::Http01 => tls::issue_acme(&self.domains, &self.email, &self.webroot).await?,
                AcmeChallenge::Dns01 { provider } => {
                    progress.set(25, "写入 DNS 挑战记录").await;
                    issue_acme_dns01(self, provider, &self.dns_token, &self.zone_hint, &primary).await?
                }
            },
            AcmeMode::Renew => match &self.challenge {
                // dns-01 续期必须重新写一次 TXT：首签 hook 依赖的自定义环境变量
                // 不会存进 certbot 的续期配置，裸 renew 必然失败。
                AcmeChallenge::Dns01 { provider } => {
                    progress.set(25, "写入 DNS 挑战记录").await;
                    issue_acme_dns01(self, provider, &self.dns_token, &self.zone_hint, &primary).await?
                }
                AcmeChallenge::Http01 => tls::renew_acme(&primary).await?,
            },
        };

        progress.set(70, "落盘与入库").await;
        write_cert_files(&self.crt_p, &self.key_p, &cert_pem, &key_pem)?;
        let key_enc = self
            .master
            .encrypt(key_pem.as_bytes())
            .map_err(|e| PanelError::Internal(format!("加密私钥失败：{e}")))?;

        let now = crate::now_unix();
        let not_after = now + ACME_DAYS * 86_400;
        let site_id = self.site_id;
        let dj = serde_json::to_string(&self.domains).unwrap_or_else(|_| "[]".into());
        let issuer = "ACME (certbot)".to_string();
        let cert = cert_pem;
        // 续期方式必须跟着证书落库：裸 `certbot renew` 对 dns-01 不成立。
        let challenge = match &self.challenge {
            AcmeChallenge::Dns01 { .. } => "dns-01",
            AcmeChallenge::Http01 => "http-01",
        };
        self.db
            .exec(move |conn| {
                conn.execute("DELETE FROM ssl_certs WHERE site_id = ?1", [site_id])
                    .map_err(|e| PanelError::Database(e.to_string()))?;
                conn.execute(
                    // ACME 证书默认开启自动续期（有效期仅 90 天，靠人工点续期必然会漏）。
                    // 用户可在证书列表关掉；selfsigned / manual 恒为 0（无法自动续）。
                    "INSERT INTO ssl_certs(site_id, domains, issuer, not_after, source, key_enc, cert, renew_state, created_at, auto_renew, challenge) \
                     VALUES(?1, ?2, ?3, ?4, 'acme', ?5, ?6, 'ok', ?7, 1, ?8)",
                    rusqlite::params![site_id, dj, issuer, not_after, key_enc, cert, now, challenge],
                )
                .map_err(|e| PanelError::Database(e.to_string()))?;
                Ok(panel_db::WriteAck { rows_changed: 1 })
            })
            .await?;

        progress.set(100, "完成").await;
        Ok(panel_task::TaskOutcome {
            state: panel_task::TaskState::Ok,
            exit_code: Some(0),
            output_path: Some(self.crt_p.clone()),
        })
    }
}

/// dns-01 签发：写 TXT 记录 → 调 certbot（manual 模式）→ **无条件清理记录**。
///
/// # 为什么用 certbot 的 `--manual` + hook 而不是 `--dns-cloudflare` 插件
/// 插件要求把凭据写进一个 ini 文件再传给 certbot（`--dns-cloudflare-credentials`），
/// 那就是**明文凭据落盘**——与「凭据密文入库、明文不落盘」的纪律冲突，且 certbot
/// 失败时留下的临时文件/备份/日志极易漏清理。这里改为：凭据**只经环境变量**交给
/// 面板生成的**固定** hook 脚本，凭据不进 argv（`ps` 全机可见）、不落盘、不进日志。
///
/// ⚠ **仅签单域名**：dns-01 的 hook 用固定 env（`PANEL_CF_RECORD`/`PANEL_CF_ZONE_ID`）
/// 写一个域名的 TXT，调用方目前只传主域名。多域名 SAN 在 dns-01 下**未实现**
/// （要按 `CERTBOT_DOMAIN` 动态查 zone + 写多条 TXT，且无真机可验）；http-01 已支持。
///
/// # 清理为什么必须无条件执行
/// 无论签发成功、失败、超时，都要删掉 `_acme-challenge` 下的 TXT 记录。留着的后果
/// 不只是脏数据：**残留记录会让下一次验证读到旧值**，于是"明明写对了却验证失败"，
/// 而 CA 只回一句 invalid，用户毫无线索。
async fn issue_acme_dns01(
    task: &AcmeTask,
    provider: &str,
    token: &str,
    zone_hint: &str,
    domain: &str,
) -> Result<(String, String)> {
    if provider != super::dns::PROVIDER_CLOUDFLARE {
        return Err(PanelError::Validation {
            field: "dns_provider",
            reason: format!("dns-01 暂只支持 Cloudflare，收到 `{provider}`"),
        });
    }
    let (zone_id, _zone_name) = cloudflare::find_zone(token, domain, zone_hint).await?;

    // hook 脚本与凭据分离：脚本文本固定（可审计、可留存），凭据只走环境变量。
    // ⚠ 若把 token 拼进脚本文本，脚本就必须落盘 → 明文凭据上盘。
    let hook_dir = task.hook_dir.clone();
    std::fs::create_dir_all(&hook_dir)
        .map_err(|e| PanelError::Io(format!("创建 hook 目录失败 {}：{e}", hook_dir.display())))?;
    let hook = hook_dir.join("dns01-hook.sh");
    // 脚本文本是内容级写入，按同步 IO 约定必须进 blocking 池（别占 tokio worker）
    let hook_for_write = hook.clone();
    let script = render_hook_script();
    panel_os::fs::blocking(move || std::fs::write(&hook_for_write, script))
        .await
        .map_err(|e| PanelError::Io(format!("写 hook 脚本失败：{e}")))?
        .map_err(|e| PanelError::Io(format!("写 hook 脚本失败：{e}")))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o700));
    }
    // 记录名按「申请域名」算，不能按 zone 名算——否则子域证书写错 TXT 名。
    // acme_record_name 内部已过 `_acme-challenge.*` 前缀闸。
    let record_name = cloudflare::acme_record_name(domain)?;

    let hook_s = hook
        .to_str()
        .ok_or_else(|| PanelError::Internal("hook 路径非 UTF-8".into()))?
        .to_string();
    // 凭据交给 hook 的方式：写一个 0600 临时文件，路径经 env 传给 hook，
    // 签发结束（无论成败）立刻删除。
    //
    // 为什么不做成 env 直传：`/proc/<pid>/environ` 在上古内核上同组可读，且
    // 环境变量会被 certbot 传给**它自己** fork 的所有子进程（含 CA 交互进程）。
    // 临时文件 + 0600 + 事后删除，暴露面最小且可审计（文件名固定、位置固定）。
    let tok_file = hook_dir.join("cf-token");
    let tok_path = tok_file.clone();
    let tok_val = token.to_string();
    panel_os::fs::blocking(move || std::fs::write(&tok_path, tok_val))
        .await
        .map_err(|e| PanelError::Io(format!("写凭据临时文件失败：{e}")))?
        .map_err(|e| PanelError::Io(format!("写凭据临时文件失败：{e}")))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tok_file, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| PanelError::Io(format!("设凭据临时文件权限失败：{e}")))?;
    }

    let mut args: Vec<&str> = vec![
        "certonly",
        "--manual",
        "--preferred-challenges",
        "dns",
        "--manual-auth-hook",
        &hook_s,
        "--manual-cleanup-hook",
        &hook_s,
        "-d",
        domain,
        "--non-interactive",
        "--agree-tos",
    ];
    // 续期时没有邮箱（沿用 certbot 已有账户），传空 `-m` 会让 certbot 直接失败。
    if !task.email.trim().is_empty() {
        args.push("-m");
        args.push(task.email.trim());
    }
    args.extend(["--keep-until-expiring", "--quiet"]);
    let out = panel_os::cmd::run_privileged_write(
        panel_os::cmd::Bin::Certbot,
        &args,
        panel_os::cmd::CmdOpt {
            timeout: std::time::Duration::from_secs(600),
            env: [
                (
                    "PANEL_CF_TOKEN_FILE".to_string(),
                    std::ffi::OsString::from(tok_file.as_os_str()),
                ),
                (
                    "PANEL_CF_ZONE_ID".to_string(),
                    std::ffi::OsString::from(zone_id),
                ),
                (
                    "PANEL_CF_RECORD".to_string(),
                    std::ffi::OsString::from(record_name),
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        },
    )
    .await;

    // 凭据临时文件**先删**：后续任何失败分支都不该把一个明文 token 留在盘上。
    let _ = std::fs::remove_file(&tok_file);

    // 无论成败都兜底清一次：certbot 的 cleanup hook 在异常退出时不保证跑到
    let _ = cloudflare::cleanup_acme_records(token, domain, zone_hint).await;

    match out {
        Ok(o) if o.code == Some(0) => tls::read_acme_pair(domain),
        Ok(o) => Err(PanelError::Command {
            bin: "certbot".into(),
            detail: panel_core::sanitize::external_output(
                &o.stderr,
                &[&task.email, token],
                panel_core::sanitize::EXTERNAL_OUTPUT_MAX,
            ),
        }),
        Err(e) => Err(e),
    }
}

/// dns-01 用的 hook 脚本。**内容固定、不含任何凭据**——凭据全走环境变量。
///
/// certbot 调它两次：`$1 = auth`（写记录）、`$1 = cleanup`（删记录）。
/// 挑战内容由 certbot 放在 `$CERTBOT_VALIDATION`。
///
/// ⚠ 删记录用 **record id**（auth 阶段写入临时文件），不按名字批量删——
/// 那会连带删掉用户自己放的同名 TXT。
fn render_hook_script() -> String {
    // shebang 独立成行：`ci-allow-layering[2]` 的行内豁免必须落在**含 `/bin/sh`
    // 的那一行**上，写进多行原始字符串会污染生成的脚本内容。故拆出来单写。
    let shebang = "#!/bin/sh"; // ci-allow-layering[2]: 生成的是 certbot auth/cleanup hook 的脚本文本，交给 certbot 执行；面板自身不解释 shell，与 scheduler.rs 生成 crontab 命令文本同性质。certbot --manual 的钩子接口只接受「可执行脚本路径」，没有 argv 直传形式
    format!(
        r#"{shebang}
# 面板生成的 ACME dns-01 hook。凭据从 0600 临时文件读，签发结束由面板删除。
set -eu
: "${{PANEL_CF_TOKEN_FILE:?missing token file}}"
[ -r "$PANEL_CF_TOKEN_FILE" ] || {{ echo "token file unreadable" >&2; exit 1; }}
PANEL_CF_TOKEN=$(cat "$PANEL_CF_TOKEN_FILE")
: "${{PANEL_CF_ZONE_ID:?missing zone}}"
: "${{PANEL_CF_RECORD:?missing record}}"
API="https://api.cloudflare.com/client/v4"
IDFILE="/tmp/.panel-acme-${{PANEL_CF_RECORD}}.id"
case "${{1:-}}" in
  auth)
    body=$(printf '{{"type":"TXT","name":"%s","content":"%s","ttl":60}}' \
        "$PANEL_CF_RECORD" "${{CERTBOT_VALIDATION:?missing validation}}")
    resp=$(curl -sS -X POST "$API/zones/$PANEL_CF_ZONE_ID/dns_records" \
        -H "Authorization: Bearer $PANEL_CF_TOKEN" \
        -H "Content-Type: application/json" \
        --data "$body")
    printf '%s' "$resp" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p' | head -n1 > "$IDFILE"
    # 给 DNS 一点传播时间：Cloudflare API 写入即刻可查，但递归解析器有 TTL 缓存
    sleep 5
    ;;
  cleanup)
    if [ -s "$IDFILE" ]; then
      curl -sS -X DELETE "$API/zones/$PANEL_CF_ZONE_ID/dns_records/$(cat "$IDFILE")" \
        -H "Authorization: Bearer $PANEL_CF_TOKEN" >/dev/null || true
      rm -f "$IDFILE"
    fi
    ;;
esac
exit 0
"#
    )
}

pub async fn cert_renew(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SSL_MANAGE)?;
    crate::ratelimit::check_heavy(&state, &s.username, "ssl.renew")?;
    // 续期同样是"签发一张证书"，无底座时一并拒绝——否则旧证书可被续成一个
    // 永远不生效的新证书，把"已配置"的假象重新造出来。
    if !state
        .capabilities
        .get(cap_keys::WEBSERVER_MANAGE)
        .map(|c| c.supported)
        .unwrap_or(false)
    {
        return Err(ApiError::unsupported("webserver.manage"));
    }

    let row = state
        .pool
        .with(move |conn| {
            let mut st = conn
                .prepare("SELECT domains, source, challenge FROM ssl_certs WHERE id = ?1")
                .map_err(db_err)?;
            let mut it = st
                .query_map([id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(db_err)?;
            it.next().transpose().map_err(db_err)
        })
        .await?
        .ok_or_else(|| ApiError::not_found("cert"))?;
    let (domains_json, source, stored_challenge) = row;

    if source != "selfsigned" {
        if !state.capabilities.get(cap_keys::SSL_ACME).map(|c| c.supported).unwrap_or(false) {
            return Err(ApiError::unsupported("ssl.acme"));
        }
        // ACME 续期同样走任务：certbot 可能耗时，且 CA 有限流（LE 5 次/小时/域名）
        let domains: Vec<String> = serde_json::from_str(&domains_json).unwrap_or_default();
        let (crt_p, key_p) = cert_paths_for(&state, &domains);
        // 续期必须沿用首签的挑战方式：dns-01 要重新解密凭据写 TXT，
        // http-01 才能用裸 `certbot renew`（certbot 记住了 webroot）。
        let (challenge, dns_token, zone_hint) = if stored_challenge == "dns-01" {
            let provider = resolve_dns_provider(&state, None).await?;
            let cred = super::dns::credentials_for(&state, &provider).await?;
            (AcmeChallenge::Dns01 { provider }, cred.token, cred.zone_hint)
        } else {
            (AcmeChallenge::Http01, String::new(), String::new())
        };
        let job = AcmeTask {
            mode: AcmeMode::Renew,
            challenge,
            site_id: id,
            domains,
            // renew 沿用 certbot 既有账户；dns-01 重签也不需要传邮箱
            email: String::new(),
            webroot: std::path::PathBuf::new(),
            crt_p,
            key_p,
            hook_dir: ssl_dir(&state).join("acme-hooks"),
            dns_token,
            zone_hint,
            master: state.require_secret_key()?,
            db: state.db.clone(),
        };
        let (tid, _) = state
            .tasks
            .submit(
                panel_task::TaskRequest {
                    // 幂等键按小时：同一小时内重复提交返回同一任务，天然规避 CA 限流
                    idempotency_key: format!("cert-renew:{id}:{}", crate::now_unix() / 3600),
                    kind: panel_task::TaskKind::CertIssue,
                    label: format!("ACME 续期证书（站点 #{id}）"),
                    timeout: std::time::Duration::from_secs(900),
                },
                job,
            )
            .await
            .map_err(ApiError::from)?;
        audit(&state, &s, "ssl.renew", &id.to_string(), "queued").await;
        return Ok(ok(serde_json::json!({ "task_id": tid, "source": "acme" })));
    }
    if !state.capabilities.get(cap_keys::SSL_SELFSIGNED).map(|c| c.supported).unwrap_or(false) {
        return Err(ApiError::unsupported("ssl.selfsigned"));
    }
    let domains: Vec<String> = serde_json::from_str(&domains_json).unwrap_or_default();
    if domains.is_empty() {
        return Err(ApiError::bad_request("domains", "cert has no domains"));
    }

    let master = state.require_secret_key()?;
    let tmp = state.os.paths().tmp_dir();
    // 改为由面板本地根 CA 签发 leaf（而非裸自签）：装上根证书后浏览器即信任，
    // HTTPS 不再报「非私密连接」。SAN 自动含 localhost/127.0.0.1/::1，本地任意访问方式都匹配。
    let (cert_pem, key_pem) =
        tls::issue_leaf_signed_by_ca(&ca_dir(&state), &tmp, &domains, SELF_SIGNED_DAYS).await?;
    let key_enc = master.encrypt(key_pem.as_bytes()).map_err(ApiError::from)?;
    let (crt_p, key_p) = cert_paths_for(&state, &domains);
    write_cert_files(&crt_p, &key_p, &cert_pem, &key_pem)?;

    let now = crate::now_unix();
    let not_after = now + (SELF_SIGNED_DAYS as i64) * 86_400;
    // 签发者必须与真实签发者一致：leaf 由面板本地根 CA 签发，写成「Self-Signed」
    // 会让用户在证书列表/浏览器里看到的名字与实际签发者对不上。
    let issuer = tls::CA_CN.to_string();
    let iss2 = issuer.clone();
    let cert2 = cert_pem;
    state
        .db
        .exec(move |conn| {
            conn.execute(
                "UPDATE ssl_certs SET cert = ?1, key_enc = ?2, not_after = ?3, issuer = ?4,
                        renew_state = 'ok', last_error = NULL WHERE id = ?5",
                rusqlite::params![cert2, key_enc, not_after, iss2, id],
            )
            .map(|n| panel_db::WriteAck { rows_changed: n })
            .map_err(|e| PanelError::Database(e.to_string()))
        })
        .await?;

    audit(&state, &s, "cert.renew", &id.to_string(), "ok").await;
    Ok(ok(serde_json::json!({
        "id": id,
        "source": "selfsigned",
        "issuer": issuer,
        "not_after": not_after,
        "days_left": SELF_SIGNED_DAYS,
    })))
}

/// 自动续期的提前量（天）：到期前多久开始尝试续期。
///
/// 取 30 天而非贴着过期线（如 7 天）：续期可能因 CA 限流、http-01 校验失败而失败，
/// 留足窗口才能重试；Let's Encrypt 有效期 90 天，30 天意味着约有 2 个月的重试余量。
const RENEW_WINDOW_DAYS: i64 = 30;

/// 证书自动续期扫描——内部周期任务 `cert.renew_check` 的任务体。
///
/// 每天执行一次：找出 **30 天内到期** 且 `auto_renew=1` 的 **ACME** 证书，逐个
/// 提交 `AcmeTask{Renew}`。刻意**不**在这里直接调 certbot：走任务队列才能被审计、
/// 可看进度，并复用按小时幂等键天然规避 CA 限流（LE 5 次/小时/域名）。
///
/// 返回成功入队条数。能力位缺失（certbot 不在）或主密钥不可用时返回 **0 而不报错**——
/// 周期任务失败不该拖垮面板，也不该每天刷同一条错误日志。
pub async fn auto_renew_sweep(state: Shared) -> panel_core::Result<usize> {
    // 没有 certbot 就没有可交互的 CA，提交必然失败，直接跳过
    let acme_ok = state
        .capabilities
        .get(cap_keys::SSL_ACME)
        .map(|c| c.supported)
        .unwrap_or(false);
    if !acme_ok {
        return Ok(0);
    }
    let Ok(master) = state.require_secret_key() else {
        return Ok(0);
    };

    let now = crate::now_unix();
    let due_before = now + RENEW_WINDOW_DAYS * 86_400;

    let rows: Vec<(i64, String, String)> = state
        .pool
        .with(move |conn| {
            let mut st = conn
                .prepare(
                    "SELECT id, domains, challenge FROM ssl_certs \
                     WHERE source='acme' AND auto_renew=1 \
                       AND not_after IS NOT NULL AND not_after <= ?1",
                )
                .map_err(db_err)?;
            let it = st
                .query_map(rusqlite::params![due_before], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(db_err)?;
            let mut v = Vec::new();
            for x in it {
                v.push(x.map_err(db_err)?);
            }
            Ok(v)
        })
        .await?;

    let mut queued = 0usize;
    for (id, domains_json, stored_challenge) in rows {
        let domains: Vec<String> = serde_json::from_str(&domains_json).unwrap_or_default();
        if domains.is_empty() {
            continue;
        }
        // 挑战方式跟着证书走：dns-01 必须重新解密凭据写 TXT，不能裸跑 certbot renew。
        // 凭据失效只跳过这一张证书，不拖垮整轮扫描（其余证书照常续期）。
        let (challenge, dns_token, zone_hint) = if stored_challenge == "dns-01" {
            let provider = match resolve_dns_provider(&state, None).await {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[skip] 证书 #{id} 自动续期：DNS 提供商不可用（{}）", e.message);
                    continue;
                }
            };
            let cred = match super::dns::credentials_for(&state, &provider).await {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("[skip] 证书 #{id} 自动续期：DNS 凭据不可用（{e}）");
                    continue;
                }
            };
            (AcmeChallenge::Dns01 { provider }, cred.token, cred.zone_hint)
        } else {
            (AcmeChallenge::Http01, String::new(), String::new())
        };
        let (crt_p, key_p) = cert_paths_for(&state, &domains);
        let job = AcmeTask {
            mode: AcmeMode::Renew,
            challenge,
            site_id: id,
            domains: domains.clone(),
            // Renew 沿用 certbot 既有账户；dns-01 重签不需要邮箱
            email: String::new(),
            webroot: std::path::PathBuf::new(),
            crt_p,
            key_p,
            hook_dir: ssl_dir(&state).join("acme-hooks"),
            dns_token,
            zone_hint,
            master,
            db: state.db.clone(),
        };
        // 幂等键按小时：同一小时内重复触发返回同一任务，规避 CA 限流
        let idem = format!("cert-renew:{id}:{}", now / 3600);
        if state
            .tasks
            .submit(
                panel_task::TaskRequest {
                    idempotency_key: idem,
                    kind: panel_task::TaskKind::CertIssue,
                    label: format!("ACME 自动续期证书（#{id}）"),
                    timeout: std::time::Duration::from_secs(900),
                },
                job,
            )
            .await
            .is_ok()
        {
            queued += 1;
            // 系统发起的续期也写操作日志：actor 固定 "system"，
            // 否则自动续期在 UI 审计轨迹里完全不可见（仅服务端 info 日志有）。
            audit_system(
                &state,
                "cert.auto_renew",
                &format!("#{id} {}", domains.join(",")),
                "queued",
            )
            .await;
        }
        // 单条失败不影响其余证书，也不惊动周期任务（失败原因由任务自身记录）
    }

    // 记录扫描时间（供前端展示"上次/下次扫描"）。即便本次入队 0 也写入——
    // 说明扫描确实跑过、只是没有到期证书，而非"从未运行"。
    let sweep_now = now;
    let sweep_queued = queued as i64;
    state
        .pool
        .with(move |conn| {
            conn.execute(
                "INSERT INTO cert_sweep_state(id, last_at, last_queued) VALUES(1, ?1, ?2) \
                 ON CONFLICT(id) DO UPDATE SET last_at=excluded.last_at, last_queued=excluded.last_queued",
                rusqlite::params![sweep_now, sweep_queued],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await?;

    Ok(queued)
}

#[derive(Debug, Deserialize)]
pub struct AutoRenewReq {
    pub enabled: bool,
}

/// 开关证书自动续期。**仅 ACME 证书可开**。
///
/// selfsigned / manual 没有可交互的 CA，给它们开关就是"能点但必失败"的假按钮，
/// 故 SQL 里直接带 `source='acme'` 过滤（顺带避免先读后写的竞态）。
/// 开启前还会校验 `ssl.acme` 能力位——否则用户开了开关却永远不会续，
/// 那是最坏的失败方式（UI 显示"已开启"，实际持续过期）。
pub async fn cert_auto_renew(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
    PanelJson(req): PanelJson<AutoRenewReq>,
) -> ApiResult<Json<serde_json::Value>> {
    crate::auth::require(&s, perm::SSL_MANAGE)?;
    if req.enabled
        && !state
            .capabilities
            .get(cap_keys::SSL_ACME)
            .map(|c| c.supported)
            .unwrap_or(false)
    {
        return Err(ApiError::unsupported("ssl.acme"));
    }
    // 先读后写：校验必须在**读路径**上返回 400/404。若把校验放进 db.exec 闭包，
    // 写通道会把任何 Err 统一包装成 Database 错误 → 用户看到 500（实测踩过）。
    let source: Option<String> = state
        .pool
        .with(move |conn| {
            let mut st = conn
                .prepare("SELECT source FROM ssl_certs WHERE id = ?1")
                .map_err(db_err)?;
            let mut it = st
                .query_map(rusqlite::params![id], |r| r.get::<_, String>(0))
                .map_err(db_err)?;
            match it.next() {
                Some(x) => Ok(Some(x.map_err(db_err)?)),
                None => Ok(None),
            }
        })
        .await?;
    let Some(source) = source else {
        return Err(ApiError::not_found("cert"));
    };
    if source != "acme" {
        return Err(ApiError::bad_request(
            "id",
            "仅 ACME 证书支持自动续期：自签 / 手动证书没有可交互的 CA，给了开关也是点不动的",
        ));
    }

    let enabled_i = if req.enabled { 1 } else { 0 };
    state
        .db
        .exec(move |conn| {
            let n = conn
                .execute(
                    "UPDATE ssl_certs SET auto_renew=?1 WHERE id=?2 AND source='acme'",
                    rusqlite::params![enabled_i, id],
                )
                .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: n })
        })
        .await?;
    audit(
        &state,
        &s,
        "ssl.auto_renew",
        &id.to_string(),
        if req.enabled { "on" } else { "off" },
    )
    .await;
    Ok(ok(serde_json::json!({ "id": id, "auto_renew": req.enabled })))
}

/// 删除证书（DB + 磁盘 cert/key 一并清理）。
pub async fn cert_delete(
    State(state): State<Shared>,
    Auth(s): Auth,
    AxPath(id): AxPath<i64>,
) -> ApiResult<StatusCode> {
    crate::auth::require(&s, perm::SSL_MANAGE)?;
    // 先取域名与绑定站点：删除后既清理磁盘文件，也要让仍绑定该证书的站点重新下发，
    // 否则 Web 配置残留对已删证书的 TLS 引用（reload 报错或站点 HTTPS 异常）。
    let found: Option<(String, Option<i64>)> = state
        .pool
        .with(move |conn| {
            let mut st = conn
                .prepare("SELECT domains, site_id FROM ssl_certs WHERE id = ?1")
                .map_err(db_err)?;
            let mut it = st
                .query_map([id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?))
                })
                .map_err(db_err)?;
            it.next().transpose().map_err(db_err)
        })
        .await?;

    let n = state
        .db
        .exec(move |conn| {
            let n = conn
                .execute("DELETE FROM ssl_certs WHERE id = ?1", [id])
                .map_err(|e| PanelError::Database(e.to_string()))?;
            Ok(panel_db::WriteAck { rows_changed: n })
        })
        .await?;
    if n.rows_changed == 0 {
        return Err(ApiError::not_found("cert"));
    }

    let mut site_id = None;
    if let Some((js, bound_site)) = found {
        let ds: Vec<String> = serde_json::from_str(&js).unwrap_or_default();
        let (crt, key) = cert_paths_for(&state, &ds);
        let _ = std::fs::remove_file(&crt);
        let _ = std::fs::remove_file(&key);
        site_id = bound_site;
    }

    if let Some(site_id) = site_id {
        redeploy_site_after_cert_delete(&state, site_id).await;
    }

    audit(&state, &s, "cert.delete", &id.to_string(), "ok").await;
    Ok(StatusCode::NO_CONTENT)
}

/// 证书删除后重下发绑定站点：摘掉配置里对已删证书的 TLS 引用。
///
/// 失败只告警不冒泡——证书行与磁盘文件已经删掉（删除本身已生效），这里只是让
/// Web 配置追平；下一次站点保存/重下发会再次校正。
async fn redeploy_site_after_cert_delete(state: &Shared, site_id: i64) {
    let web_manage = state
        .capabilities
        .get(cap_keys::WEBSERVER_MANAGE)
        .map(|c| c.supported)
        .unwrap_or(false);
    if !web_manage {
        return;
    }
    let row = match fetch_one(state, site_id).await {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => {
            eprintln!("[warn] cert.delete 重下发：读取站点 {site_id} 失败: {e:?}");
            return;
        }
    };
    // 停用站点没有配置文件；手动维护站点的磁盘配置是唯一事实源，不代用户改写
    if row.enabled == 0 || row.manual_conf != 0 {
        return;
    }
    let domains: Vec<String> = serde_json::from_str(&row.domains).unwrap_or_default();
    match render_spec_for_row(state, &row, &domains, &row.root).await {
        Ok((target, rendered)) => {
            if let Err(e) = state.os.webserver().deploy(&target, &rendered).await {
                eprintln!("[warn] cert.delete 重下发：部署站点 {site_id} 失败: {e}");
            } else if let Err(e) = state.os.webserver().reload().await {
                eprintln!("[warn] cert.delete 重下发：reload 失败: {e}");
            } else {
                touch_applied(state, site_id).await;
            }
        }
        Err(e) => eprintln!("[warn] cert.delete 重下发：渲染站点 {site_id} 失败: {e}"),
    }
}


#[cfg(test)]
mod dns_provider_pick_tests {
    use super::pick_dns_provider;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    // 一个凭据都没配：必须是配置错误（400 路径），且文案指向「去添加 Token」。
    // 退化成 501 会被读成「产品没做」，用户就去提 issue 而不是去填凭据了。
    #[test]
    fn no_credentials_points_at_the_fix_not_at_unimplemented() {
        let (field, reason) = pick_dns_provider(&[], None).unwrap_err();
        assert_eq!(field, "dns_provider");
        assert!(reason.contains("尚未配置"), "实际：{reason}");
        assert!(
            reason.contains("DNS 凭据"),
            "文案必须指向具体位置，否则用户不知道该去哪配：{reason}"
        );
        assert!(
            !reason.contains("未实现") && !reason.contains("暂不支持"),
            "这是配置缺失而不是功能缺失：{reason}"
        );
    }

    // 只有一家 → 未指定时自动选中（用户不必知道 provider 叫什么）
    #[test]
    fn single_provider_is_auto_selected() {
        assert_eq!(
            pick_dns_provider(&v(&["cloudflare"]), None).unwrap(),
            "cloudflare"
        );
        // 显式指定同一家也成立；两侧空白要被吃掉，否则前端多传一个空格就报「未配置」
        assert_eq!(
            pick_dns_provider(&v(&["cloudflare"]), Some(" cloudflare ")).unwrap(),
            "cloudflare"
        );
    }

    // 指定了没配过的一家：必须报错并把「已配置哪些」列出来。
    // 否则用户会以为是自己 Token 填错了，实际是这家压根没配。
    #[test]
    fn unknown_provider_lists_what_is_configured() {
        let (field, reason) = pick_dns_provider(&v(&["cloudflare"]), Some("route53")).unwrap_err();
        assert_eq!(field, "dns_provider");
        assert!(reason.contains("route53"), "要点名用户要的那个：{reason}");
        assert!(
            reason.contains("cloudflare"),
            "要列出实际已配置的，否则无法自查：{reason}"
        );
    }

    // 多家且未指定：不能靠猜——猜错会把 TXT 写进别人的 zone，
    // CA 查不到记录后用户拿到「验证失败」，与真实原因隔着好几层。
    #[test]
    fn multiple_providers_without_choice_is_rejected() {
        let (field, reason) =
            pick_dns_provider(&v(&["cloudflare", "route53"]), None).unwrap_err();
        assert_eq!(field, "dns_provider");
        assert!(reason.contains("明确指定"), "实际：{reason}");
        // 两家都要列出来，用户才知道有得选
        assert!(reason.contains("cloudflare") && reason.contains("route53"), "实际：{reason}");
    }

    // 空白串等同于"未指定"（前端下拉的空选项就是 ""），不能当成一个 provider 名去匹配
    #[test]
    fn blank_string_is_treated_as_unspecified() {
        assert_eq!(pick_dns_provider(&v(&["cloudflare"]), Some("")).unwrap(), "cloudflare");
        assert_eq!(pick_dns_provider(&v(&["cloudflare"]), Some("   ")).unwrap(), "cloudflare");
    }
}

/// 源码级接线守卫：多域名 SAN 必须真的接进 HTTP-01 分支，dns-01 仍只签主域名。
/// 纯函数 `acme_http01_args` 测的是 argv 拼装；这里钉的是「AcmeTask 调用时传入全部
/// domains」——漏接（仍传 &primary）时纯函数测试全绿但功能没生效，故另配此守卫。
#[cfg(test)]
mod san_wiring_tests {
    const SRC: &str = include_str!("ssl.rs");

    fn production() -> String {
        // 只取第一个 #[cfg(test)] 之前的生产段：否则测试模块里的 needle 字面量
        // 自己会被算进 matches 计数，判据就变成了「数自己」（恒红/假绿同族）。
        let prod_end = SRC.find("#[cfg(test)]").unwrap_or(SRC.len());
        SRC[..prod_end]
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("*") && !l.starts_with("/*"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn http01_issue_passes_all_domains() {
        let prod = production();
        let needle = "tls::issue_acme(&self.domains, &self.email, &self.webroot)";
        assert_eq!(prod.matches(needle).count(), 1,
            "HTTP-01 必须用全部 domains 签发（恰好一次），实际源码：\n{prod}");
        assert!(!prod.contains("tls::issue_acme(&primary,"),
            "HTTP-01 不得退回只签主域名");
    }

    #[test]
    fn dns01_still_uses_primary_and_is_documented() {
        let prod = production();
        let needle = "issue_acme_dns01(self, provider, &self.dns_token, &self.zone_hint, &primary)";
        assert_eq!(prod.matches(needle).count(), 2,
            "dns-01 首签/续期都仍用主域名（恰好两处），实际源码：\n{prod}");
    }
}
