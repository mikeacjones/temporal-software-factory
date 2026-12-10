//! Static pure-Rust embedded HTML/CSS/vanilla-JS assets for `:7334` **`tsf ui`**
//! (`#43`, zero Node.js or TypeScript build dependencies).

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

/// Strict Content-Security-Policy enforcing same-origin scripts/styles with zero `'unsafe-inline'`.
pub const UI_STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

pub const INDEX_HTML: &str = include_str!("assets/index.html");
pub const APP_CSS: &str = include_str!("assets/app.css");
pub const APP_JS: &str = include_str!("assets/app.js");

pub async fn handle_index_html() -> Response {
    asset_response("text/html; charset=utf-8", INDEX_HTML)
}

pub async fn handle_app_css() -> Response {
    asset_response("text/css; charset=utf-8", APP_CSS)
}

pub async fn handle_app_js() -> Response {
    asset_response("application/javascript; charset=utf-8", APP_JS)
}

fn asset_response(content_type: &'static str, body: &'static str) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(UI_STRICT_CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    (StatusCode::OK, headers, body).into_response()
}
