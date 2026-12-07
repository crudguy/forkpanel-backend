#!/bin/sh
# certbot --deploy-hook 模板：由公网访问向导在申请证书前写到固定绝对路径，
# certbot 把该路径记进 renewal/*.conf，此后每次续期都会回调本脚本。
#
# 为什么需要：nginx 引用的是 __CERT_DIR__ 下的**复制件**，不是
# /etc/letsencrypt/live/。只更新后者而不同步，90 天后证书会静默过期。
#
# 本文件经 expose.rs 的 include_str! 编译期内嵌进二进制：生产机只部署面板
# 二进制，不需要额外分发这个模板。__CERT_DIR__ / __TARGET__ 两个占位符由
# 后端按 panel_os::paths 的实际路径替换后再落盘。
set -eu
# 首次签发时部分 certbot 版本不设置该变量；此时由面板任务体自行同步一次。
[ -n "${RENEWED_LINEAGE:-}" ] || exit 0
TARGET=__TARGET__
mkdir -p "$TARGET"
cp "$RENEWED_LINEAGE/fullchain.pem" "$TARGET/fullchain.pem"
cp "$RENEWED_LINEAGE/privkey.pem" "$TARGET/privkey.pem"
chmod 0644 "$TARGET/fullchain.pem"
chmod 0600 "$TARGET/privkey.pem"
# 删掉自签记号：否则下次重跑 expose-public.sh 会把它当成自己签的证书并可能重建。
rm -f "$TARGET/.self-signed-by-forkpanel"
if command -v nginx >/dev/null 2>&1; then
    nginx -t >/dev/null 2>&1 || exit 1
fi
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nginx; then
    systemctl reload nginx
elif command -v nginx >/dev/null 2>&1; then
    nginx -s reload
fi
