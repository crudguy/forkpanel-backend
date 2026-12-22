-- 第一波⑦：方法白名单下放基础档。
-- 存 JSON 数组（如 ["GET","HEAD"]）；NULL = 未配置（按档位默认：严格档沿用 7 方法，
-- 基础档不限制）。非空 = 仅放行列表内方法，其余 405。
ALTER TABLE sites ADD COLUMN waf_method_allow TEXT;
