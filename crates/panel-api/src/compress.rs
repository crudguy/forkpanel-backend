//! 响应压缩（gzip）。
//!
//! 面板的前端产物是**构建期内嵌**进二进制的（`web/dist` ≈ 1.7MB），此前静态资源
//! 响应没有任何 `Content-Encoding`：本机回环看不出差别，但从局域网 / 公网打开面板时
//! 首屏要把整个包原样传完才渲染。gzip 在本场景通常能压到 1/4 左右。
//!
//! 只开 gzip 不开 br：br 需要额外引入 brotli 依赖且编码更慢，而本项目的静态资源
//! 都带内容哈希、走一年期 `immutable` 缓存——只有首次访问要付传输成本。

use axum::http::{header, Response};
use tower_http::compression::{
    predicate::{DefaultPredicate, Predicate},
    CompressionLayer,
};

/// 压缩判据：默认规则之外**排除 SSE**。
///
/// `text/event-stream` 是长连接事件流（任务进度 / 日志跟随）。压缩会缓冲事件，
/// 本该秒级到达的进度会变成"攒一批再刷"；而默认判据只看 content-type 是否
/// 属于可压缩类型，`text/*` 全部命中，因此必须显式排除，不能只靠默认值。
#[derive(Clone, Copy, Default)]
pub struct CompressExceptEventStream;

impl Predicate for CompressExceptEventStream {
    fn should_compress<B>(&self, response: &Response<B>) -> bool
    where
        B: http_body::Body,
    {
        if !DefaultPredicate::new().should_compress(response) {
            return false;
        }
        let is_sse = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                ct.trim_start()
                    .to_ascii_lowercase()
                    .starts_with("text/event-stream")
            });
        !is_sse
    }
}

/// 供 `serve` 启动链挂载的压缩层。
pub fn layer() -> CompressionLayer<CompressExceptEventStream> {
    CompressionLayer::new().compress_when(CompressExceptEventStream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    fn resp(ctype: &str, len: usize) -> Response<Body> {
        Response::builder()
            .header(header::CONTENT_TYPE, ctype)
            .body(Body::from(vec![b'a'; len]))
            .expect("构造响应")
    }

    /// 判据要能区分两类真实流量：脚本 / 样式 / JSON 必须压，SSE 必须不压。
    /// body 取 1KB —— 默认判据对小响应（< 32B）本来就跳过，用小 body 测不出类型判定。
    #[test]
    fn compresses_assets_and_json_but_never_event_stream() {
        let p = CompressExceptEventStream;
        assert!(p.should_compress(&resp("text/javascript", 1024)), "JS 必须压缩");
        assert!(p.should_compress(&resp("text/css", 1024)), "CSS 必须压缩");
        assert!(p.should_compress(&resp("application/json", 1024)), "接口 JSON 必须压缩");
        assert!(
            !p.should_compress(&resp("text/event-stream", 1024)),
            "SSE 绝不能被压缩：缓冲会让任务进度/日志变成批量到达"
        );
        // 带 charset 的写法同样要认（axum 的 SSE 响应可能带 `; charset=utf-8`）
        assert!(
            !p.should_compress(&resp("text/event-stream; charset=utf-8", 1024)),
            "带 charset 的 SSE 不能被漏判成可压缩"
        );
    }

    /// 已压缩的图片不该再压一遍：白白消耗 CPU 且体积可能变大。
    ///
    /// 只钉 `image/*`：这是 `DefaultPredicate` 明确排除的一类。不钉 `font/woff2`
    /// 之类的边界——那属于上游判据的实现细节（随 tower-http 版本可能变），
    /// 把它写进断言等于把别人的版本升级变成我们的红灯。
    #[test]
    fn skips_already_compressed_types() {
        let p = CompressExceptEventStream;
        assert!(!p.should_compress(&resp("image/png", 4096)));
    }
}
