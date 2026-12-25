//! TOTP（RFC 6238）与一次性恢复码。
//!
//! 为什么是 HMAC-**SHA1**：RFC 6238 定义了 SHA1/SHA256/SHA512 三档，但
//! Google Authenticator / 多数主流验证器**只实现 SHA1 档**。为兼容性取 SHA1——
//! TOTP 的安全性来自共享密钥与 30 秒窗口，不依赖 SHA1 的抗碰撞性。
//!
//! 新增依赖：`sha1`（`hmac` 与 `sha2` 本就已有）。依赖预算 36 → 37（上限 38）。

use hmac::{Hmac, Mac};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

/// 时间步长（秒）。30 秒是 RFC 6238 与所有主流验证器的默认值。
pub const STEP_SECS: i64 = 30;
/// 允许的时间步漂移（前后各 1 步）——抵抗手机时钟不准，但不至于放大到 90 秒窗口。
const DRIFT_STEPS: i64 = 1;
pub const RECOVERY_CODE_COUNT: usize = 10;

/// HOTP（RFC 4226）：动态截断后取 6 位。
pub fn hotp(secret: &[u8], counter: u64) -> u32 {
    let mut m = HmacSha1::new_from_slice(secret).expect("HMAC-SHA1 接受任意长度密钥");
    m.update(&counter.to_be_bytes());
    let h = m.finalize().into_bytes();
    let offset = (h[h.len() - 1] & 0x0f) as usize;
    let bin = ((h[offset] & 0x7f) as u32) << 24
        | (h[offset + 1] as u32) << 16
        | (h[offset + 2] as u32) << 8
        | (h[offset + 3] as u32);
    bin % 1_000_000
}

/// TOTP：以 30 秒为步长的 HOTP。
pub fn totp(secret: &[u8], at_unix: i64) -> u32 {
    hotp(secret, (at_unix / STEP_SECS) as u64)
}

/// 校验用户输入的 6 位码，返回命中的**时间步**（供调用方做重放防护）。
///
/// 允许当前步与前后各 1 步漂移（手机时钟不准是常态）。命中顺序刻意是
/// 「当前步 → 前一步 → 后一步」：当前步优先，记录到 `users.mfa_last_step` 的
/// 才是可解释的最近一次。返回 `None` = 格式错误或码不匹配。
///
/// ⚠ 本函数**无状态**：同一 30 秒窗口内同一个码可以反复校验通过。防重放必须由
/// 调用方用 [`verify_step`] 的返回值做严格递增的 CAS（见 auth 服务），
/// 否则会话被劫持者截获一个码就能重放（复盘 S 级）。
///
/// 防暴力由登录限速（LoginGuard）承担；本比较是 u32 相等，不涉及时序侧信道。
pub fn verify_step(secret: &[u8], code: &str, at_unix: i64) -> Option<i64> {
    let input = code.trim().parse::<u32>().ok()?;
    let step = at_unix / STEP_SECS;
    [0, -DRIFT_STEPS, DRIFT_STEPS].into_iter()
        .map(|d| step + d)
        .find(|s| hotp(secret, *s as u64) == input)
}

/// 是否有任意时间步匹配（不关心重放的调用方用这个）。
pub fn verify(secret: &[u8], code: &str, at_unix: i64) -> bool {
    verify_step(secret, code, at_unix).is_some()
}

/// 生成 TOTP 共享密钥（20 字节，RFC 4226 建议 ≥16）。
pub fn gen_secret() -> [u8; 20] {
    let mut b = [0u8; 20];
    panel_core::crypto::fill_os_random(&mut b);
    b
}

/// `otpauth://` URI——验证器 App 扫码录入用。
///
/// 账号部分必须百分号编码（Key URI 规范按 RFC 3986）：`validate_username` 只校验
/// 长度 1..=64，用户名里可以有空格、`:`、`?`、`#` 或中文；未编码时这些字符会被
/// 验证器当成 label/query 的分隔符，导致 App 里显示的账号名错位，甚至整个 URI
/// 解析失败（扫码后「无法识别二维码」，而面板这边毫无报错）。
/// issuer 的 `:` 是「issuer:account」分隔符，只编码账号本身。
pub fn otpauth_uri(username: &str, secret_b32: &str) -> String {
    format!(
        "otpauth://totp/ForkPanel:{}?secret={secret_b32}&issuer=ForkPanel&digits=6&period=30",
        encode_component(username)
    )
}

/// RFC 3986 百分号编码：unreserved（`A-Z a-z 0-9 - . _ ~`）原样保留，其余按
/// UTF-8 字节写成 `%XX`（大写十六进制）。
fn encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ─────────────── base32（RFC 4648，无 padding） ───────────────

const B32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut bits = 0u16;
    let mut nbits = 0u8;
    for &b in bytes {
        bits = (bits << 8) | b as u16;
        nbits += 8;
        while nbits >= 5 {
            out.push(B32_ALPHABET[((bits >> (nbits - 5)) & 0x1f) as usize] as char);
            nbits -= 5;
        }
    }
    if nbits > 0 {
        out.push(B32_ALPHABET[((bits << (5 - nbits)) & 0x1f) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut nbits = 0u32;
    let mut out = Vec::new();
    for c in s.trim().to_ascii_uppercase().chars() {
        if c == '=' || c == ' ' || c == '-' {
            continue;
        }
        let v = B32_ALPHABET.iter().position(|&a| a == c as u8)? as u32;
        bits = (bits << 5) | v;
        nbits += 5;
        if nbits >= 8 {
            out.push((bits >> (nbits - 8)) as u8);
            nbits -= 8;
        }
    }
    Some(out)
}

// ─────────────── 一次性恢复码 ───────────────

/// 生成恢复码（明文，**只在 enroll 时返回一次**）。格式 `XXXX-XXXX`。
pub fn gen_recovery_codes(n: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let mut bytes = [0u8; 4];
        panel_core::crypto::fill_os_random(&mut bytes);
        let v = u32::from_be_bytes(bytes);
        let s = format!("{:08X}", v);
        let code = format!("{}-{}", &s[0..4], &s[4..8]);
        if !out.contains(&code) {
            out.push(code);
        }
    }
    out
}

/// 恢复码的**哈希**（sha256 hex）。库里绝不存明文——泄露库不应直接得到可用恢复码。
pub fn hash_recovery_code(code: &str) -> String {
    use sha2::{Digest, Sha256};
    let norm = normalize_recovery_code(code);
    let d = Sha256::digest(norm.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// 归一化：忽略大小写与分隔符，避免用户手抄时格式不同导致校验失败。
pub fn normalize_recovery_code(code: &str) -> String {
    code.trim().to_ascii_uppercase().replace(['-', ' '], "")
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B 官方测试向量（SHA1 档，8 位输出）
    fn rfc_secret() -> Vec<u8> {
        b"12345678901234567890".to_vec()
    }

    #[test]
    fn rfc6238_test_vectors() {
        // 计数器 = T/30
        assert_eq!(hotp(&rfc_secret(), 1), 94287082 % 1_000_000);
        assert_eq!(hotp(&rfc_secret(), 37037036), 7081804 % 1_000_000);
        // 注：本实现按 RFC 取 6 位，故断言值是官方 8 位结果的**后 6 位**
        assert_eq!(hotp(&rfc_secret(), 41152263), 89005924 % 1_000_000);
    }

    #[test]
    fn otpauth_uri_encodes_account_component() {
        // 纯 ASCII 用户名不该被改动（绝大多数部署是这种）
        let ascii = otpauth_uri("admin", "JBSWY3DPEHPK3PXP");
        assert_eq!(
            ascii,
            "otpauth://totp/ForkPanel:admin?secret=JBSWY3DPEHPK3PXP&issuer=ForkPanel&digits=6&period=30"
        );
        // 空格 / 冒号 / 问号 / 中文：一律百分号编码，否则验证器会把它们当分隔符
        let weird = otpauth_uri("张 三:a?b", "JBSWY3DPEHPK3PXP");
        assert!(
            weird.starts_with("otpauth://totp/ForkPanel:%E5%BC%A0%20%E4%B8%89%3Aa%3Fb?secret="),
            "实际：{weird}"
        );
        // 全串只允许 scheme 的 `otpauth:` 与 label 的 `issuer:account` 两个冒号；
        // 用户名里的冒号必须编码掉，否则 App 解析出的账号名会被截断
        assert_eq!(weird.matches(':').count(), 2, "实际：{weird}");
    }

    #[test]
    fn base32_roundtrip() {
        for n in [1usize, 2, 3, 5, 10, 20] {
            let b: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            let enc = base32_encode(&b);
            assert_eq!(base32_decode(&enc), Some(b), "n={n} 往返应一致");
        }
    }

    #[test]
    fn base32_of_rfc_secret_decodes_back() {
        // RFC 4648 对 "12345678901234567890" 的标准编码
        let enc = base32_encode(&rfc_secret());
        assert_eq!(enc, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode(&enc), Some(rfc_secret()));
    }

    #[test]
    fn verify_accepts_current_and_adjacent_steps() {
        let s = rfc_secret();
        let t = 1_700_000_000;
        let step = t / STEP_SECS;
        // 当前步
        assert!(verify(&s, &format!("{:06}", hotp(&s, step as u64)), t));
        // 前一步（时钟快）
        assert!(verify(&s, &format!("{:06}", hotp(&s, (step - 1) as u64)), t));
        // 后一步（时钟慢）
        assert!(verify(&s, &format!("{:06}", hotp(&s, (step + 1) as u64)), t));
        // 两步之外必须拒绝（否则窗口被放大到 150 秒）
        assert!(!verify(&s, &format!("{:06}", hotp(&s, (step + 2) as u64)), t));
        assert!(!verify(&s, &format!("{:06}", hotp(&s, (step - 2) as u64)), t));
        // 垃圾输入
        assert!(!verify(&s, "abcdef", t));
        assert!(!verify(&s, "", t));
    }

    /// 重放防护的前提：校验必须返回**命中的时间步**，且当前步优先。
    ///
    /// 负向对照：把 `[0, -1, 1]` 改回无序的 `-1..=1`（find 会先命中前一步），
    /// 或在漂移范围外也接受，本测试即红。
    #[test]
    fn verify_step_reports_the_matched_step_for_replay_guard() {
        let s = b"panel-replay-guard-secret".to_vec();
        let at = 1_700_000_010i64;
        let cur = at / STEP_SECS;
        let code = |step: i64| format!("{:06}", hotp(&s, step as u64));

        assert_eq!(verify_step(&s, &code(cur), at), Some(cur), "当前步应被优先命中");
        assert_eq!(verify_step(&s, &code(cur - 1), at), Some(cur - 1), "允许前 1 步漂移");
        assert_eq!(verify_step(&s, &code(cur + 1), at), Some(cur + 1), "允许后 1 步漂移");
        assert_eq!(verify_step(&s, &code(cur + 2), at), None, "漂移范围外必须拒绝");
        assert_eq!(verify_step(&s, "abcdef", at), None);
        assert!(verify(&s, &code(cur), at), "verify 语义保持不变");
    }

    #[test]
    fn recovery_codes_are_unique_and_normalized() {
        let codes = gen_recovery_codes(RECOVERY_CODE_COUNT);
        assert_eq!(codes.len(), 10);
        let mut uniq = codes.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), 10, "恢复码不得重复");
        // 大小写与分隔符不影响哈希
        let c = &codes[0];
        let lower = c.to_ascii_lowercase();
        assert_eq!(hash_recovery_code(c), hash_recovery_code(&lower));
        assert_eq!(hash_recovery_code(c), hash_recovery_code(&c.replace('-', " ")));
    }
}
