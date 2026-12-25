-- 复盘 S 级：TOTP 重放防护。记录该用户最近一次成功消费的时间步（30s 窗口序号），
-- 校验时只接受严格大于它的步，同一口令不能在窗口内重复使用（会话被劫持时无法
-- 用刚截获的口令再登录/关闭 MFA）。NULL = 从未使用过。
ALTER TABLE users ADD COLUMN mfa_last_step INTEGER;
