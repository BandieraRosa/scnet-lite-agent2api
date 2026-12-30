//! SCNet（国家超算互联网）免费模型 Agent2API 提供商插件。
//!
//! 三种登录：Web Cookie、手机短信验证码（桌面客户端接口）、粘贴 LLM API KEY。
//! 登录成功后按同一流程签发/复用 Activity API Key，
//! 对话走 https://api.scnet.cn/api/llm/v1（OpenAI 兼容，Bearer KEY），
//! 管理面走 https://www.scnet.cn/acx（Token 头 + 会话 Cookie）。
//! SSE 原样转发并补 stream_options.include_usage，宿主可算 tokens/s。

mod account;
mod chat;
mod checkin;
mod crypto;
mod errors;
mod login;
mod models;
mod usage;
mod util;

use agent2api_wasm_sdk::{self as sdk, json, login::sms, Error, Result, Value};

sdk::export_provider!(handle);

// 纯 wasm 无系统熵源：把 getrandom 接宿主 random.bytes（rsa/rand_core 内部也会走这里）
#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(crypto::host_getrandom);

pub(crate) const PROVIDER: &str = "scnet";
pub(crate) const WEB: &str = "https://www.scnet.cn";
pub(crate) const LLM_BASE: &str = "https://api.scnet.cn/api/llm/v1";
pub(crate) const MAX_STREAM_BYTES: usize = 64 * 1024 * 1024;
/// 与官方桌面端会话刷新周期一致（3 小时）。
pub(crate) const SESSION_REFRESH_MS: i64 = 10_800_000;
/// 提前 30 分钟提示宿主续期，避免等到真正过期才刷。
pub(crate) const SESSION_REFRESH_LEAD_MS: i64 = 30 * 60 * 1000;

pub(crate) const LOGIN_PASSWORD: &str = "/ac/api/auth/loginDesktopClient.action";
pub(crate) const SEND_SMS: &str = "/ac/api/auth/sendDesktopClientPhoneCode.action";
pub(crate) const LOGIN_SMS: &str = "/ac/api/auth/loginDesktopClientByPhoneCode.action";
pub(crate) const LOGIN_TOKEN: &str = "/ac/api/auth/loginDesktopClientByToken.action";
pub(crate) const USER_INFO: &str = "/acx/user/users/current-user-info";
pub(crate) const GROUPS: &str = "/acx/user/customer/group/curuser-group-list";
pub(crate) const GROUPS_LEGACY: &str = "/acx/user/customer/group/curuser-group-names";
pub(crate) const ACCOUNT_INIT: &str = "/acx/user/accounts/account-init";
pub(crate) const CLUSTER: &str = "/acx/user/users/cluster-user-detail";
pub(crate) const KEY_ACTIVITY: &str = "/acx/llm/api-key/createActivityApiKey";
pub(crate) const KEY_QUERY: &str = "/acx/llm/api-key/query";
pub(crate) const KEY_DETAIL: &str = "/acx/llm/api-key/detail";
pub(crate) const KEY_CREATE: &str = "/acx/llm/api-key/create";
pub(crate) const CONFIG_STATUS: &str = "/acx/llm/account/config/status";
pub(crate) const CONFIG_AUTHORIZE: &str = "/acx/llm/account/config/authorize";
pub(crate) const STATISTICS: &str = "/acx/charge/account/llmapi/resource/list/statistics";
pub(crate) const ACTIVITY_LIST: &str = "/acx/operation/market/activity/published/list";
pub(crate) const ACTIVITY_CLAIM: &str = "/acx/market/coupon/claim-and-redeem";
pub(crate) const COUPON_REDEEM: &str = "/acx/market/coupon/activity/redeem";
pub(crate) const COUPON_STATUS: &str = "/acx/market/coupon/redeem-status";
/// 桌面端设备活动券的 AES-128-ECB 固定密钥（crypto-js Utf8.parse）。
pub(crate) const COUPON_AES_KEY: &[u8; 16] = b"1234567890abcdef";
/// 桌面端 package.json / scnetBuild.version（请求头 version 字段同源）。
pub(crate) const CLIENT_VERSION: &str = "4.5.0";

/// 桌面端内置的登录密码 RSA 公钥（SPKI DER，512-bit，PKCS#1 v1.5 填充）。
pub(crate) const RSA_SPKI: &str = "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALaXEnbjI6fjy+t9W9AiO/KS0q+b/OZFS+7ykinLbiriUx9P8BcuuHnVbXNiZp5jW70eVGBtX4DhGUPzJa1YT/8CAwEAAQ==";

pub(crate) const LOGIN_KEY: &str = "scnet.login";
pub(crate) const SMS_KEY: &str = "scnet.sms";
pub(crate) const LOGIN_TTL_MS: i64 = 10 * 60 * 1000;
pub(crate) const SMS_TTL_MS: i64 = 5 * 60 * 1000;

// ---------------------------------------------------------------- metadata

fn fallback_models() -> Vec<Value> {
    [
        ("GLM-5.3-Flash", "GLM 5.3 Flash（免费额度）"),
        ("SCNet-Max", "SCNet Max（免费额度）"),
        ("GLM-5.3", "GLM 5.3"),
        ("DeepSeek-V4.1-Flash", "DeepSeek V4.1 Flash"),
    ]
    .iter()
    .map(|(id, name)| {
        json!({ "id": id, "name": name, "context_length": 128000,
            "supportsToolCall": true, "supportsReasoning": true, "supportsImages": false })
    })
    .collect()
}

fn metadata() -> Value {
    json!({
        "id": PROVIDER,
        "label": "SCNet Lite",
        "order": 50,
        "capabilities": {
            "chat": true, "stateful": false, "refresh": true, "model_refresh": true,
            "refresh_uses_account": true,
            "usage": true, "checkin": true, "claims": false, "web_login": true
        },
        "checkin": { "daily": true, "modes": ["checkin"],
            "description": "自动领取客户端活动券（每日签到，幂等）" },
        "login_methods": [
            { "kind": "token", "label": "Web Cookie 登录", "placeholder": "粘贴 SCNet Cookie 或 Token", "extra_fields": [] },
            { "kind": "sms", "hint": "手机号验证码登录" },
            { "kind": "token", "label": "API Key 登录", "placeholder": "控制台 LLM API Key（sk-…）", "extra_fields": [] }
        ],
        "account_features": { "identifier": ["id"], "long_lived": true, "usage": true },
        "default_models": fallback_models()
    })
}

fn auth_methods(_locale: &str) -> Value {
    json!({ "methods": [
        { "methodIndex": 0, "type": "api", "label": "Web Cookie 登录",
            "prompts": [
                { "key": "cookie", "type": "text", "label": "Cookie 或 Token", "secret": true }
            ],
            "instructions": "在浏览器登录 www.scnet.cn 后，按 F12 → Network 复制任意请求的完整 Cookie（或其中的 Token 值）粘贴到这里。登录后会换取模型 Key，并启用额度与每日签到。" },
        sms::method(1, "验证码登录", sms::Config {
            phone_label: "手机号".into(),
            phone_placeholder: "中国大陆 11 位手机号".into(),
            country_codes: vec![sms::CountryCode { value: "86".into(), label: "+86".into() }],
            phone_min_length: 11, phone_max_length: 11,
            code_min_length: 4, code_max_length: 8,
            resend_after_seconds: 60, expires_after_seconds: 300,
        }),
        { "methodIndex": 2, "type": "api", "label": "API Key 登录",
            "prompts": [
                { "key": "api_key", "type": "text", "label": "LLM API Key", "secret": true }
            ],
            "instructions": "粘贴控制台「LLM API Key」页的 sk-… 密钥即可对话；免费额度模型为 GLM-5.3-Flash / SCNet-Max。API Key 登录无管理面会话，不显示额度卡。" }
    ] })
}

// ---------------------------------------------------------------- dispatch

fn handle(method: &str, mut params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata()])),
        "ping" => Ok(json!(true)),
        "provider.info" => Ok(metadata()),
        "admin.action" if params["action"] == "auth.methods" => Ok(auth_methods(
            params["payload"]["locale"].as_str().unwrap_or("zh-CN"))),
        "admin.action" if params["action"] == "quota.sources" => Ok(json!([])),
        // 宿主短信走 admin.action 受控任务入口（payload 内才是 sms::Request）
        "admin.action" if params["action"] == sms::SEND => login::sms_send(&params["payload"]),
        "admin.action" if params["action"] == sms::VERIFY => login::sms_verify(&params["payload"]),
        "account.normalize" => login::normalize(&params),
        "account.view" => Ok(account::view(&params["secret"])),
        "account.identity" => Ok(json!({ "id": account::identity(&params["secret"])? })),
        "login.start" => login::login_start(&params),
        "login.submit" => login::login_submit(&params),
        "login.poll" => login::login_poll(&params),
        "login.cancel" => login::login_cancel(&params),
        sms::SEND => login::sms_send(&params),
        sms::VERIFY => login::sms_verify(&params),
        "token.ensure" => Ok(json!(account::ensure(false)?)),
        "token.refresh" => Ok(json!(account::ensure(true)?)),
        "token.expiring" => Ok(json!(account::expiring(&params))),
        "models.list" => models::models_list(),
        "models.refresh" => models::models_refresh(),
        "usage.query" => usage::usage_query(),
        "checkin.claim" | "checkin" => {
            let mut secret = sdk::account()?["secret"].clone();
            if secret["login_kind"].as_str() == Some("key")
                && secret["device_serial"].as_str().unwrap_or("").is_empty()
            {
                return Ok(checkin::checkin_report(&json!({ "claimed": [], "skipped": [], "failed": [],
                    "note": "KEY 登录无管理面会话；填写设备序列号后可领设备活动券" })));
            }
            if secret["login_kind"].as_str() != Some("key")
                && !secret["access_token"].as_str().unwrap_or("").is_empty()
            {
                let _ = account::ensure(false)?;
                secret = sdk::account()?["secret"].clone();
            }
            let result = checkin::checkin(&mut secret)?;
            secret["lastCheckinDay"] = json!(checkin::beijing_day());
            let original = sdk::account()?["secret"].clone();
            let _ = sdk::host("account.update",
                json!({ "expect": original, "secret": secret, "public": account::view(&secret) }));
            Ok(checkin::checkin_report(&result))
        }
        "claim.status" => checkin::claim_status(),
        "conversation" => { chat::conversation(&mut params)?; Ok(Value::Null) }
        "classify" => Ok(errors::classify(
            params["status"].as_u64().and_then(|n| u16::try_from(n).ok()).unwrap_or(502),
            &params["body"],
        )),
        "is_error_response" => Ok(json!(
            params["status"].as_u64().unwrap_or(502) >= 400
                || params["body"].get("error").is_some_and(|e| !e.is_null())
        )),
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "reasoning_patch" => Ok(json!({ "action": "skip", "reason": "保留 SCNet 上游的思考参数与历史思考块" })),
        "images.capabilities" => Ok(json!({ "generation": false, "editing": false })),
        _ => Err(Error::unsupported()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_declares_refresh_uses_account() {
        let meta = metadata();
        assert_eq!(meta["capabilities"]["refresh_uses_account"], json!(true));
    }
}
