-- 用户级界面偏好（042）：按登录用户存储，跨浏览器 / 换设备同步。
--
-- 只放「怎么显示」类偏好（当前仅绝对时间的显示时区），不放功能开关、不放任何
-- 安全相关配置——那些必须留在服务端全局配置里，跟随角色而不是跟随人。
--
-- ⚠ time_mode 的 NULL 与 'local' 语义不同：NULL = 该用户从未表态，前端据此把
--   本机 localStorage 里已有的值回填一次（老用户升级后偏好不被重置）；'local' =
--   用户明确选了跟随浏览器，不再回填。
CREATE TABLE IF NOT EXISTS user_preferences (
    user_id    INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    time_mode  TEXT CHECK (time_mode IN ('local', 'utc')),
    updated_at INTEGER NOT NULL
);
