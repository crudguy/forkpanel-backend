-- 051：WAF 策略模板承载完整粒度（路径限速 / 空闲超时 / 方法白名单）。
--
-- 背景：模板此前只有档位 / CC 限速 / 并发连接数 / IP 名单（026 + 032），而 WAF 页
-- 每行已扩到「档位、方法、路径、超时、CC 限速、连接数」。模板只覆盖其中一部分时，
-- 套用会把站点的其余细项留在原值——用户以为模板保存了完整预设，实际漏项。
--
-- 语义与 sites 对应列（048 / 049 / 050）逐项一致：
--   waf_uri_rate_rules   TEXT    JSON 数组；NULL / [] = 未配置
--   waf_conn_idle_timeout INTEGER NOT NULL DEFAULT 0；0 = 不覆盖（沿用默认 75s）
--   waf_method_allow     TEXT    JSON 数组；NULL / [] = 按档位默认
--
-- 新增前向迁移而非改既有文件：历史迁移有校验和核对，改动已应用迁移会触发
-- 漂移告警且对存量库不生效。存量/全新库执行 051 后 schema 一致。
ALTER TABLE waf_templates ADD COLUMN waf_uri_rate_rules TEXT;
ALTER TABLE waf_templates ADD COLUMN waf_conn_idle_timeout INTEGER NOT NULL DEFAULT 0;
ALTER TABLE waf_templates ADD COLUMN waf_method_allow TEXT;
