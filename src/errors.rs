//! 上游错误分类：严格对齐宿主封闭四档 `ErrorClass` 契约。

use agent2api_wasm_sdk::{json, Error, Value};

const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;

pub(crate) fn detail(body: &Value) -> String {
    for candidate in [
        body,
        &body["error"]["message"],
        &body["msg"],
        &body["message"],
        &body["error_description"],
        &body["error"],
        &body["errorMsg"],
    ] {
        if let Some(s) = candidate.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return s.to_string();
        }
    }
    String::new()
}

fn error_message(status: u16, body: &Value) -> String {
    let msg = detail(body);
    if msg.is_empty() {
        format!("SCNet 接口 HTTP {status}")
    } else {
        msg.chars().take(300).collect()
    }
}

fn upstream_code(body: &Value) -> Option<i64> {
    for candidate in [
        &body["upstreamCode"],
        &body["upstream_code"],
        &body["error"]["code"],
        &body["code"],
    ] {
        if let Some(n) = candidate.as_i64() {
            return Some(n);
        }
        if let Some(s) = candidate.as_str().map(str::trim) {
            if let Ok(n) = s.parse::<i64>() {
                return Some(n);
            }
        }
    }
    None
}

fn reset_at(body: &Value) -> Option<i64> {
    for candidate in [&body["resetAt"], &body["reset_at"]] {
        let parsed = candidate
            .as_i64()
            .or_else(|| candidate.as_str().and_then(|s| s.trim().parse::<i64>().ok()));
        if let Some(v) = parsed.filter(|&v| v > 0 && v <= MAX_SAFE_INT) {
            return Some(v);
        }
    }
    None
}

fn raw_code(body: &Value) -> String {
    for candidate in [&body["error"]["code"], &body["code"]] {
        if let Some(s) = candidate.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return s.to_string();
        }
        if let Some(n) = candidate.as_i64() {
            return n.to_string();
        }
    }
    String::new()
}

fn error_code(body: &Value) -> String {
    for candidate in [&body["error"]["type"], &body["error"]["code"], &body["code"]] {
        if let Some(s) = candidate.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return s.to_string();
        }
    }
    String::new()
}

fn is_quota(haystack: &str) -> bool {
    [
        "insufficient balance",
        "quota",
        "balance",
        "credit",
        "insufficient_funds",
        "insufficient funds",
    ]
    .iter()
    .any(|word| haystack.contains(word))
}

fn is_rate_limit(haystack: &str) -> bool {
    ["rate limit", "rate_limit", "ratelimit", "too many requests"]
        .iter()
        .any(|word| haystack.contains(word))
}

fn is_auth(haystack: &str) -> bool {
    [
        "api key",
        "api_key",
        "unauthor",
        "forbidden",
        "auth",
        "token expired",
        "token失效",
    ]
    .iter()
    .any(|word| haystack.contains(word))
}

fn is_content_blocked(haystack: &str) -> bool {
    [
        "content_blocked",
        "blocked by security policy",
        "sensitive",
        "safety",
        "内容违规",
        "敏感词",
        "违禁",
    ]
    .iter()
    .any(|word| haystack.contains(word))
}

/// 宿主 classify RPC：严格返回 `agent2api_provider_protocol::ErrorClass` 封闭四档契约
/// （`quota_limited` / `token_expired` / `content_blocked` / `fatal`）。
pub(crate) fn classify(status: u16, body: &Value) -> Value {
    let raw = detail(body);
    let message = error_message(status, body);
    let upstream_code = upstream_code(body);
    let code_raw = raw_code(body);
    let haystack = format!("{raw} {}", error_code(body)).to_ascii_lowercase();
    let quota = is_quota(&haystack) || code_raw == "402";
    let code_is_401_or_1015 = code_raw == "401" || code_raw == "1015";

    if status == 402 {
        return json!({
            "kind": "quota_limited",
            "reset_at": reset_at(body),
            "message": message,
            "upstream_code": upstream_code,
            "status": 402,
        });
    }
    if status == 403 && quota {
        return json!({
            "kind": "quota_limited",
            "reset_at": reset_at(body),
            "message": message,
            "upstream_code": upstream_code,
            "status": 403,
        });
    }
    if status == 401 || status == 403 || code_is_401_or_1015 || (status == 200 && is_auth(&haystack)) {
        return json!({
            "kind": "token_expired",
            "message": message,
        });
    }
    if status == 429 || quota || (status == 200 && is_rate_limit(&haystack)) {
        let mapped_status = if status == 200 {
            if quota { 402 } else { 429 }
        } else {
            status
        };
        return json!({
            "kind": "quota_limited",
            "reset_at": reset_at(body),
            "message": message,
            "upstream_code": upstream_code,
            "status": mapped_status,
        });
    }
    if status >= 400 && is_content_blocked(&haystack) {
        return json!({
            "kind": "content_blocked",
            "status": status,
            "message": message,
            "upstream_code": upstream_code,
        });
    }
    let mapped = match status {
        400 | 404 | 413 | 422 | 503 => status,
        _ => 502,
    };
    json!({
        "kind": "fatal",
        "status": mapped,
        "message": message,
        "upstream_code": upstream_code,
    })
}

pub(crate) fn http_error(status: u16, body: &Value) -> Error {
    let class = classify(status, body);
    let kind = class["kind"].as_str();
    let mapped = match kind {
        Some("token_expired") => 401,
        _ => class["status"].as_u64().unwrap_or(502) as u16,
    };
    let code = match kind {
        Some("token_expired") => "login_required",
        Some("quota_limited") => if mapped == 402 { "quota_exhausted" } else { "rate_limited" },
        Some("content_blocked") => "content_blocked",
        _ => "upstream_error",
    };
    let mut error = Error::http(
        mapped,
        class["message"].as_str().unwrap_or("SCNet 上游错误"),
    )
    .with_code(code);
    error.upstream_code = class["upstream_code"].as_i64().or_else(|| upstream_code(body));
    error.reset_at = class["reset_at"].as_i64().or_else(|| reset_at(body));
    error
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_and_error_message_support_plain_string_json_and_truncation() {
        assert_eq!(detail(&json!("  plain error text  ")), "plain error text");
        assert_eq!(detail(&json!({ "error": { "message": "nested" }, "msg": "outer" })), "nested");
        assert_eq!(detail(&json!({ "msg": "from msg" })), "from msg");
        assert_eq!(detail(&json!({ "message": "from message" })), "from message");
        assert_eq!(detail(&json!({ "error_description": "from desc" })), "from desc");
        assert_eq!(detail(&json!({ "error": "from error" })), "from error");
        assert_eq!(detail(&json!({ "errorMsg": "from errorMsg" })), "from errorMsg");
        assert_eq!(error_message(500, &json!({})), "SCNet 接口 HTTP 500");

        let long = "x".repeat(350);
        assert_eq!(error_message(400, &json!(long)).chars().count(), 300);
    }

    #[test]
    fn classify_plain_string_and_four_kind_contract() {
        assert_eq!(
            classify(402, &json!("Insufficient Balance")),
            json!({
                "kind": "quota_limited",
                "reset_at": null,
                "message": "Insufficient Balance",
                "upstream_code": null,
                "status": 402,
            })
        );
        assert_eq!(
            classify(400, &json!("包含敏感词")),
            json!({
                "kind": "content_blocked",
                "status": 400,
                "message": "包含敏感词",
                "upstream_code": null,
            })
        );
        assert_eq!(
            classify(503, &json!("upstream overloaded")),
            json!({
                "kind": "fatal",
                "status": 503,
                "message": "upstream overloaded",
                "upstream_code": null,
            })
        );
        assert_eq!(
            classify(500, &json!({})),
            json!({
                "kind": "fatal",
                "status": 502,
                "message": "SCNet 接口 HTTP 500",
                "upstream_code": null,
            })
        );
        // 200 with sensitive text is not content_blocked
        assert_eq!(classify(200, &json!("sensitive content"))["kind"], "fatal");
    }

    #[test]
    fn classify_splits_403_quota_vs_auth_and_exact_token_expired_shape() {
        assert_eq!(
            classify(403, &json!({ "error": { "message": "Insufficient quota" } })),
            json!({
                "kind": "quota_limited",
                "reset_at": null,
                "message": "Insufficient quota",
                "upstream_code": null,
                "status": 403,
            })
        );
        assert_eq!(
            classify(403, &json!({ "code": "402", "msg": "pay required" }))["kind"],
            "quota_limited"
        );

        let expired = classify(403, &json!({ "error": { "message": "Forbidden", "code": 403 } }));
        assert_eq!(expired, json!({ "kind": "token_expired", "message": "Forbidden" }));
        let obj = expired.as_object().unwrap();
        assert_eq!(obj.len(), 2);
        assert!(obj.contains_key("kind") && obj.contains_key("message"));

        assert_eq!(
            classify(200, &json!({ "code": "1015", "msg": "Token失效" })),
            json!({ "kind": "token_expired", "message": "Token失效" })
        );
        assert_eq!(
            classify(200, &json!({ "code": 1015, "msg": "expired" })),
            json!({ "kind": "token_expired", "message": "expired" })
        );
        assert_eq!(
            classify(200, &json!({ "error": { "code": "401", "message": "bad key" } })),
            json!({ "kind": "token_expired", "message": "bad key" })
        );
        assert_eq!(
            classify(200, &json!({ "msg": "invalid api key" })),
            json!({ "kind": "token_expired", "message": "invalid api key" })
        );
    }

    #[test]
    fn classify_rate_limit_code_402_and_http_error_mapping() {
        let rate = classify(
            429,
            &json!({
                "error": { "message": "Too many requests", "code": "4290" },
                "resetAt": 1797833999000_i64
            }),
        );
        assert_eq!(
            rate,
            json!({
                "kind": "quota_limited",
                "reset_at": 1797833999000_i64,
                "message": "Too many requests",
                "upstream_code": 4290,
                "status": 429,
            })
        );
        assert_eq!(
            classify(200, &json!({ "error": { "code": "rate_limit_exceeded", "message": "slow down" } }))["status"],
            429
        );
        assert_eq!(
            classify(200, &json!({ "code": "402", "msg": "no balance" }))["status"],
            402
        );
        assert_eq!(
            classify(200, &json!({ "code": 402, "msg": "empty" }))["status"],
            402
        );
        assert_eq!(
            classify(429, &json!({ "msg": "limit", "reset_at": MAX_SAFE_INT + 1 }))["reset_at"],
            Value::Null
        );

        let err_auth = http_error(403, &json!({ "code": 401, "msg": "denied" }));
        assert_eq!(err_auth.status, Some(401));
        assert_eq!(err_auth.code.as_deref(), Some("login_required"));
        assert_eq!(err_auth.upstream_code, Some(401));

        let err_quota = http_error(
            402,
            &json!({ "msg": "Insufficient Balance", "upstreamCode": 1005, "resetAt": 1797833999000_i64 }),
        );
        assert_eq!(err_quota.status, Some(402));
        assert_eq!(err_quota.code.as_deref(), Some("quota_exhausted"));
        assert_eq!(err_quota.upstream_code, Some(1005));
        assert_eq!(err_quota.reset_at, Some(1797833999000_i64));

        let err_rate = http_error(429, &json!({ "msg": "too many requests" }));
        assert_eq!(err_rate.status, Some(429));
        assert_eq!(err_rate.code.as_deref(), Some("rate_limited"));

        let err_blocked = http_error(400, &json!({ "msg": "blocked by security policy" }));
        assert_eq!(err_blocked.status, Some(400));
        assert_eq!(err_blocked.code.as_deref(), Some("content_blocked"));

        let err_fatal = http_error(500, &json!({ "msg": "boom" }));
        assert_eq!(err_fatal.status, Some(502));
        assert_eq!(err_fatal.code.as_deref(), Some("upstream_error"));
    }
}
