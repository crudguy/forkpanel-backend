-- 用户级显示偏好扩展（045）：把 5 项纯「怎么显示」的偏好从浏览器 localStorage
-- 收进按用户隔离的 user_preferences，实现跨设备 / 换浏览器跟随账号。
--
-- 与 042/043 同一口径：只放显示偏好，不放功能开关、不放安全配置；不写审计
-- （高频、非安全相关）。NULL 一律表示「该用户从未表态」——前端据此把本机
-- localStorage 里已有的值回填一次，老用户升级后偏好不被重置；非 NULL 则以
-- 服务端为准（服务端 > 本机）。
--
-- 字段：
--   theme          —— 'dark' / 'light' / 'system'（三态，system 跟随系统）
--   density        —— 'compact' / 'default' / 'comfy'
--   hidden_cols    —— JSON 对象：{ "<表key>": ["隐藏的列 id", ...] }。只存隐藏集，
--                     新增列天然可见；按表 key 分桶，例如 sites.main。
--   page_sizes     —— JSON 对象：{ "<表key>": <每页条数> }。值为 10/20/50/100 或
--                     一个特殊标记表示「全部」（前端的 Number.MAX_SAFE_INTEGER 哨兵
--                     跨 JSON 不稳妥，用字符串 "all" 表示）。
--   nav_collapsed  —— 0 = 展开，1 = 折叠。
--
-- 不在 CHECK 里枚举 theme/density 的取值：后端白名单校验（preferences.rs）负责
-- 拒绝非法值并给出明确 400 原因；SQL CHECK 的报错难以翻译成用户可读提示。
ALTER TABLE user_preferences ADD COLUMN theme TEXT;
ALTER TABLE user_preferences ADD COLUMN density TEXT;
ALTER TABLE user_preferences ADD COLUMN hidden_cols TEXT;
ALTER TABLE user_preferences ADD COLUMN page_sizes TEXT;
ALTER TABLE user_preferences ADD COLUMN nav_collapsed INTEGER;
