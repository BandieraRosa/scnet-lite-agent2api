//! 通用 HTTP、Cookie、编解码、数值解析与脱敏辅助函数。

use crate::{CLIENT_VERSION, WEB};
use agent2api_wasm_sdk::{http, json, Error, Result, Value};
use std::io::Read;

pub(crate) fn text(value: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| value[*key].as_str().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("")
        .to_string()
}

pub(crate) fn tail(value: &str) -> String {
    value.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect()
}

pub(crate) fn form_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub(crate) fn join_url(base: &str, path: &str) -> String {
    let base = base.trim_end_matches('/');
    let path = path.trim_start_matches('/');
    if path.is_empty() { base.to_string() } else { format!("{base}/{path}") }
}

/// 宿主响应头原样透传、大小写不定（SDK 不做归一），统一按不区分大小写取值。
pub(crate) fn header<'a>(headers: &'a Value, name: &str) -> &'a str {
    headers.as_object()
        .and_then(|m| m.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)))
        .and_then(|(_, v)| v.as_str())
        .unwrap_or("")
}

/// 宿主网络栈不解压 gzip/deflate（实测原样透传），这里自行解码。
pub(crate) fn decode_bytes(headers: &Value, bytes: Vec<u8>) -> Result<Vec<u8>> {
    let enc = header(headers, "content-encoding").to_ascii_lowercase();
    // 头缺失/大小写异常时按魔数兜底，避免把压缩二进制当 JSON 解析
    let br = enc.contains("br")
        || (enc.is_empty() && !bytes.is_empty() && bytes[0] == 0x1b);
    let gzip = enc.contains("gzip")
        || (enc.is_empty() && bytes.len() > 2 && bytes[0] == 0x1f && bytes[1] == 0x8b);
    let deflate = enc.contains("deflate")
        || (enc.is_empty() && !bytes.is_empty() && bytes[0] == 0x78);
    if br {
        let mut out = Vec::new();
        brotli::Decompressor::new(bytes.as_slice(), 4096).read_to_end(&mut out)
            .map_err(|_| Error::http(502, "SCNet 响应 brotli 解码失败"))?;
        Ok(out)
    } else if gzip {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(bytes.as_slice()).read_to_end(&mut out)
            .map_err(|_| Error::http(502, "SCNet 响应 gzip 解码失败"))?;
        Ok(out)
    } else if deflate {
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(bytes.as_slice()).read_to_end(&mut out)
            .map_err(|_| Error::http(502, "SCNet 响应 deflate 解码失败"))?;
        Ok(out)
    } else {
        Ok(bytes)
    }
}

pub(crate) fn llm_headers(key: &str, accept: &str) -> Value {
    json!({
        "authorization": format!("Bearer {key}"),
        "accept": accept,
        "content-type": "application/json",
        "accept-encoding": "gzip, deflate, br",
        "connection": "keep-alive"
    })
}

pub(crate) fn cookie_header(secret: &Value) -> String {
    secret["cookies"].as_object()
        .map(|m| m.values().filter_map(|v| v.as_str()).collect::<Vec<_>>().join("; "))
        .unwrap_or_default()
}

pub(crate) fn cookie_attr_expired(attr: &str) -> bool {
    let Some((name, value)) = attr.trim().split_once('=') else { return false; };
    let name = name.trim();
    let value = value.trim();
    if name.eq_ignore_ascii_case("max-age") {
        return value.trim_matches('"').parse::<i64>().map(|v| v <= 0).unwrap_or(false);
    }
    if name.eq_ignore_ascii_case("expires") {
        return value.contains("1970") || value.contains("1969");
    }
    false
}

pub(crate) fn feed_cookies(secret: &mut Value, raw: &[(String, String)]) {
    if !secret["cookies"].is_object() {
        secret["cookies"] = json!({});
    }
    for (name, value) in raw {
        if !name.eq_ignore_ascii_case("set-cookie") { continue; }
        let mut attrs = value.split(';');
        let pair = attrs.next().unwrap_or("").trim();
        let Some((key, _)) = pair.split_once('=') else { continue };
        let key = key.trim();
        if key.is_empty() || key.eq_ignore_ascii_case("SKIP_SESSION_UPDATE") { continue; }
        if attrs.any(cookie_attr_expired) {
            if let Some(map) = secret["cookies"].as_object_mut() { map.remove(key); }
            continue;
        }
        secret["cookies"][key] = json!(pair);
    }
}

pub(crate) fn base_headers() -> Value {
    // 与桌面端 axios 实例默认头对齐：source/version 必带，Accept-Encoding 含 br（Electron 网络栈同口径）
    json!({ "accept": "application/json", "accept-encoding": "gzip, deflate, br",
        "connection": "keep-alive", "source": "Electron", "version": CLIENT_VERSION })
}

pub(crate) fn response_code(v: &Value) -> String {
    v["code"].as_str().map(str::to_string)
        .or_else(|| v["code"].as_i64().map(|c| c.to_string()))
        .unwrap_or_default()
}

/// 管理面请求：Token 头 + 会话 Cookie（与桌面端 authenticated-request 一致）。
pub(crate) fn mgmt(secret: &mut Value, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
    let mut headers = base_headers();
    headers["token"] = json!(secret["access_token"].as_str().unwrap_or(""));
    let cookie = cookie_header(secret);
    if !cookie.is_empty() { headers["cookie"] = json!(cookie); }
    let bytes = body.map(|v| v.to_string().into_bytes());
    if bytes.is_some() { headers["content-type"] = json!("application/json"); }
    let resp = http::open_raw_timeout(method, &join_url(WEB, path), headers, bytes.as_deref(), 30_000)?;
    let status = resp.status;
    let headers = resp.headers.clone();
    let raw_headers = resp.headers_raw.clone();
    let raw = decode_bytes(&headers, resp.bytes(4 * 1024 * 1024)?)?;
    let v: Value = serde_json::from_slice(&raw)
        .map_err(|_| Error::http(502, format!("SCNet 管理面响应不是 JSON（HTTP {status}）")))?;
    let code = response_code(&v);
    // 官方只在 HTTP 401 / 业务码 401 / 1015 时判会话过期；失败响应里的 Set-Cookie 不落到会话
    // （401 常带清 Cookie，误写入后再走 tokenLogin 会带坏 Cookie 导致恢复失败）。
    if status == 401 || matches!(code.as_str(), "401" | "1015") {
        return Err(Error::http(401, "SCNet 会话已失效，请重新登录").with_code("login_required"));
    }
    if !matches!(code.as_str(), "0" | "200") {
        let msg = text(&v, &["msg", "message", "error_description"]);
        return Err(Error::http(502, format!("SCNet 管理面错误 {code}：{msg}"))
            .with_code("scnet_mgmt_error"));
    }
    feed_cookies(secret, &raw_headers);
    Ok(v["data"].clone())
}

/// 登录接口为表单编码（桌面端 axios 默认 transformRequest）。
pub(crate) fn auth_form(path: &str, form: &str, cookie: &str) -> Result<(Value, Vec<(String, String)>)> {
    auth_form_with(path, form, cookie, false)
}

pub(crate) fn auth_form_with(path: &str, form: &str, cookie: &str, minimal: bool) -> Result<(Value, Vec<(String, String)>)> {
    let mut headers = if minimal {
        // 登录链路（短信/密码表单）口径：仅 form + scnet-client UA。
        // 服务端会校验 UA 里的客户端版本（实测 4.1.2 → 1016，4.2.3 → code 0），故与 CLIENT_VERSION 同源。
        let ua = format!("scnet-client/{}", CLIENT_VERSION);
        json!({ "content-type": "application/x-www-form-urlencoded", "user-agent": ua })
    } else {
        let mut h = base_headers();
        h["content-type"] = json!("application/x-www-form-urlencoded; charset=UTF-8");
        h
    };
    if !cookie.is_empty() { headers["cookie"] = json!(cookie); }
    let resp = http::open_raw_timeout("POST", &join_url(WEB, path), headers, Some(form.as_bytes()), 30_000)?;
    let status = resp.status;
    let headers = resp.headers.clone();
    let raw_headers = resp.headers_raw.clone();
    let raw = decode_bytes(&headers, resp.bytes(1024 * 1024)?)?;
    let v: Value = serde_json::from_slice(&raw)
        .map_err(|_| Error::http(502, format!("SCNet 登录响应不是 JSON（HTTP {status}")))?;
    Ok((v, raw_headers))
}

pub(crate) fn login_code_ok(v: &Value) -> Result<()> {
    let code = response_code(v);
    if matches!(code.as_str(), "0" | "200") { return Ok(()); }
    let msg = text(v, &["msg", "message"]);
    Err(Error::http(401, format!("SCNet 登录失败 {code}：{msg}")).with_code("login_failed"))
}

/// 上游数值字段可能是字符串（"101405464"），统一解析。
pub(crate) fn num_opt(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
        .filter(|n| n.is_finite())
}

pub(crate) fn num(v: &Value) -> f64 {
    num_opt(v).unwrap_or(0.0)
}

pub(crate) fn error_event(error: &Error) -> Value {
    let status = error.status.unwrap_or(502);
    json!({ "error": { "message": error.message, "status": status,
        "type": error.code, "code": error.code, "upstreamCode": error.upstream_code, "resetAt": error.reset_at } })
}

pub(crate) fn redact_text(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if !secret.is_empty() { out = out.replace(secret.as_str(), "[redacted]"); }
    }
    let mut result = String::new();
    let mut rest = out.as_str();
    while let Some(start) = rest.find("eyJ") {
        result.push_str(&rest[..start]);
        let after = &rest[start..];
        let len = after.bytes().take_while(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b)).count();
        if len >= 20 { result.push_str("[redacted]"); } else { result.push_str(&after[..len]); }
        rest = &after[len..];
    }
    result.push_str(rest);
    result.chars().take(4096).collect()
}

pub(crate) fn redact(mut error: Error, secrets: &[String]) -> Error {
    error.message = redact_text(&error.message, secrets);
    error
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn feed_cookies_skips_marker_and_removes_expired_cookies() {
        assert!(cookie_attr_expired("Max-Age=0"));
        assert!(cookie_attr_expired("max-age=\"-5\""));
        assert!(cookie_attr_expired("Expires=Thu, 01 Jan 1970 00:00:00 GMT"));
        assert!(!cookie_attr_expired("Max-Age=3600"));
        assert!(!cookie_attr_expired("Path=/"));

        let mut secret = json!({
            "cookies": {
                "KEEP": "KEEP=old",
                "DROP_MAXAGE": "DROP_MAXAGE=1",
                "DROP_EXP": "DROP_EXP=1"
            }
        });
        let raw = vec![
            ("Set-Cookie".into(), "SKIP_SESSION_UPDATE=1; Path=/".into()),
            ("set-cookie".into(), "DROP_MAXAGE=; Max-Age=0; Path=/".into()),
            ("set-cookie".into(), "DROP_EXP=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT".into()),
            ("set-cookie".into(), "NEW_SID=abc123; Max-Age=3600; HttpOnly".into()),
        ];
        feed_cookies(&mut secret, &raw);
        let cookies = secret["cookies"].as_object().unwrap();
        assert!(!cookies.contains_key("SKIP_SESSION_UPDATE"));
        assert!(!cookies.contains_key("DROP_MAXAGE"));
        assert!(!cookies.contains_key("DROP_EXP"));
        assert_eq!(cookies.get("KEEP"), Some(&json!("KEEP=old")));
        assert_eq!(cookies.get("NEW_SID"), Some(&json!("NEW_SID=abc123")));
    }

    #[test]
    fn redact_text_masks_secrets_and_jwts() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature_part";
        let secrets = vec!["sk-secret-value".to_string(), "".to_string()];
        let input = format!("key=sk-secret-value auth={jwt} short=eyJ123 ok");
        let redacted = redact_text(&input, &secrets);
        assert_eq!(redacted, "key=[redacted] auth=[redacted] short=eyJ123 ok");

        let long_input = "a".repeat(5000);
        assert_eq!(redact_text(&long_input, &[]).len(), 4096);
    }

    #[test]
    fn decode_bytes_handles_plain_and_gzip() {
        let plain = b"{\"ok\":true}".to_vec();
        assert_eq!(decode_bytes(&json!({}), plain.clone()).unwrap(), plain);

        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&plain).unwrap();
        let gz = encoder.finish().unwrap();

        assert_eq!(
            decode_bytes(&json!({ "Content-Encoding": "gzip" }), gz.clone()).unwrap(),
            plain
        );
        assert_eq!(decode_bytes(&json!({}), gz).unwrap(), plain);
        assert_eq!(
            decode_bytes(&json!({ "content-encoding": "gzip" }), b"not-gzip".to_vec())
                .unwrap_err()
                .status,
            Some(502)
        );
    }
}
