//! 登录流程：账号密码、手机短信验证码、Web Cookie、API Key 与凭据导入。

use crate::account::{account_json, enrich_session, new_secret};
use crate::crypto::rsa_encrypt_password;
use crate::util::{
    auth_form, auth_form_with, feed_cookies, form_encode, join_url, llm_headers, login_code_ok,
    redact, text,
};
use crate::{
    LLM_BASE, LOGIN_KEY, LOGIN_PASSWORD, LOGIN_SMS, LOGIN_TOKEN, LOGIN_TTL_MS, SEND_SMS, SMS_KEY,
    SMS_TTL_MS,
};
use agent2api_wasm_sdk::{
    self as sdk, http, json,
    login::{self, sms, Field, Interaction},
    state::{self, Scope, Snapshot},
    Error, Result, Value,
};
use base64::Engine;

#[allow(dead_code)]
fn file_label(locale: &str) -> &'static str {
    match locale {
        "en" => "Import credential file",
        "ja" => "認証ファイルを取り込む",
        "ko" => "인증 파일 가져오기",
        "pt-BR" => "Importar arquivo de credenciais",
        "zh-Hant" => "匯入憑據檔案",
        _ => "导入凭据文件",
    }
}

// ---------------------------------------------------------------- 登录：密码

fn login_flow(params: &Value) -> Result<String> {
    params["flow"].as_str()
        .filter(|f| !f.is_empty() && f.len() <= 256
            && f.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)))
        .map(str::to_string)
        .ok_or_else(|| Error::http(503, "主程序未提供有效登录流程"))
}

fn random_hex(len: usize) -> Result<String> {
    let raw = sdk::host("random.bytes", json!({ "length": len }))?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(raw.as_str().unwrap_or(""))
        .map_err(|_| Error::http(503, "主程序随机数据无效"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn cas_replace(snapshot: &Snapshot, key: &str, value: Value, ttl_ms: i64) -> Result<()> {
    if !state::compare_exchange(Scope::Login, key, 1, snapshot.revision, value, ttl_ms)? {
        return Err(Error::http(409, "登录状态已变化，请重新发起").with_code("account_changed"));
    }
    Ok(())
}

fn password_interaction(step: &str, message: &str) -> Interaction {
    Interaction {
        id: step.to_string(),
        title: "SCNet 账号密码登录".into(),
        message: message.to_string(),
        fields: vec![
            Field { key: "username".into(), label: "账号（用户名/手机号）".into(), kind: "text".into(),
                secret: false, optional: false, options: Vec::new() },
            Field { key: "password".into(), label: "密码".into(), kind: "text".into(),
                secret: true, optional: false, options: Vec::new() },
        ],
        captcha: None,
    }
}

pub(crate) fn login_start(params: &Value) -> Result<Value> {
    let flow = login_flow(params)?;
    let index = params["payload"]["methodIndex"].as_u64().unwrap_or(0);
    if index != 0 {
        return Err(Error::http(400, "验证码请用短信入口，KEY 请用表单提交"));
    }
    let snapshot = state::get(Scope::Login, LOGIN_KEY, 1)?;
    let phase = snapshot.value["phase"].as_str().unwrap_or("");
    let created = snapshot.value["created_at"].as_i64().unwrap_or(0);
    // 只有"正在进行中"的密码步骤才阻止新登录；done/failed 墓碑允许直接重新发起
    if phase == "password" && created > 0 && sdk::now() - created <= LOGIN_TTL_MS {
        return Err(Error::http(409, "已有进行中的登录，请先完成或取消"));
    }
    let step = random_hex(12)?;
    cas_replace(&snapshot, LOGIN_KEY, json!({
        "phase": "password", "step": step, "flow": flow, "created_at": sdk::now()
    }), LOGIN_TTL_MS)?;
    let mut started = login::start(&flow, password_interaction(&step, "填写超算互联网账号与密码；密码经 RSA 加密提交，不保存。"));
    started["login_ui"] = json!({ "browserMode": "none", "manualCallback": false,
        "callbackInput": "url", "cookieCapture": null, "captureCallback": false });
    Ok(started)
}

fn password_login(username: &str, password: &str) -> Result<Value> {
    if username.is_empty() || username.len() > 128 || password.is_empty() {
        return Err(Error::http(400, "请填写账号与密码"));
    }
    let encrypted = rsa_encrypt_password(password)?;
    let form = format!(
        "username={}&password={}&captcha=&encrypted=true&isSevenDaysValidity=true&sensors_anon_id=&captchaKey=",
        form_encode(username), form_encode(&encrypted)
    );
    let (v, resp) = auth_form(LOGIN_PASSWORD, &form, "")?;
    login_code_ok(&v).map_err(|e| redact(e, &[password.to_string()]))?;
    let mut secret = new_secret("password");
    feed_cookies(&mut secret, &resp);
    let token = text(&v["data"], &["token", "accessToken"]);
    if token.is_empty() { return Err(Error::http(502, "SCNet 登录未返回 token")); }
    secret["access_token"] = json!(token);
    enrich_session(&mut secret).map_err(|e| redact(e, &[password.to_string(), token.clone()]))?;
    account_json(&secret)
}

pub(crate) fn login_submit(params: &Value) -> Result<Value> {
    let flow = login_flow(params)?;
    let snapshot = state::get(Scope::Login, LOGIN_KEY, 1)?;
    let created = snapshot.value["created_at"].as_i64().unwrap_or(0);
    if snapshot.value["phase"].as_str() != Some("password")
        || snapshot.value["flow"].as_str() != Some(flow.as_str())
        || created <= 0 || sdk::now() - created > LOGIN_TTL_MS
        || params["interaction"].as_str() != snapshot.value["step"].as_str()
    {
        return Err(Error::http(409, "登录步骤已变化或过期，请重新发起"));
    }
    let username = text(&params["inputs"], &["username"]);
    let password = params["inputs"]["password"].as_str().unwrap_or("").to_string();
    if username.is_empty() || username.len() > 128 || password.is_empty() {
        return Err(Error::http(400, "请填写账号与密码"));
    }
    let result = password_login(&username, &password);
    let current = state::get(Scope::Login, LOGIN_KEY, 1)?;
    // 墓碑 + 幂等：宿主可能在 submit 之后仍补一轮 poll，不能把结果清成 null，
    // 否则迟到的 poll 只能报"过期或取消"，真实失败原因也会被吞掉。
    match result {
        Ok(account) => {
            let _ = cas_replace(&current, LOGIN_KEY, json!({
                "phase": "done", "flow": flow, "created_at": sdk::now(), "account": account
            }), 120_000);
            Ok(login::done(account))
        }
        Err(e) => {
            let _ = cas_replace(&current, LOGIN_KEY, json!({
                "phase": "failed", "flow": flow, "created_at": sdk::now(), "message": e.message
            }), 120_000);
            Ok(json!({ "state": "failed", "message": e.message }))
        }
    }
}

pub(crate) fn login_poll(params: &Value) -> Result<Value> {
    let flow = login_flow(params)?;
    let snapshot = state::get(Scope::Login, LOGIN_KEY, 1)?;
    let phase = snapshot.value["phase"].as_str().unwrap_or("");
    let same_flow = snapshot.value["flow"].as_str() == Some(flow.as_str());
    if same_flow && phase == "done" {
        return Ok(login::done(snapshot.value["account"].clone()));
    }
    if same_flow && phase == "failed" {
        return Ok(json!({ "state": "failed",
            "message": snapshot.value["message"].as_str().unwrap_or("SCNet 登录失败") }));
    }
    let created = snapshot.value["created_at"].as_i64().unwrap_or(0);
    if phase != "password" || !same_flow
        || created <= 0 || sdk::now() - created > LOGIN_TTL_MS
    {
        return Ok(json!({ "state": "failed", "message": "登录已过期或取消，请重新发起" }));
    }
    Ok(login::pending(Some(password_interaction(
        snapshot.value["step"].as_str().unwrap_or(""), "填写超算互联网账号与密码"))))
}

pub(crate) fn login_cancel(params: &Value) -> Result<Value> {
    let _ = login_flow(params)?;
    let snapshot = state::get(Scope::Login, LOGIN_KEY, 1)?;
    let _ = cas_replace(&snapshot, LOGIN_KEY, Value::Null, 1000);
    let sms_snapshot = state::get(Scope::Login, SMS_KEY, 1)?;
    let _ = cas_replace(&sms_snapshot, SMS_KEY, Value::Null, 1000);
    Ok(Value::Null)
}

// ---------------------------------------------------------------- 登录：短信

pub(crate) fn sms_send(params: &Value) -> Result<Value> {
    let params = if params["payload"].is_object() { &params["payload"] } else { params };
    let req: sms::Request = serde_json::from_value(params.clone())
        .map_err(|_| Error::http(400, "短信登录参数无效"))?;
    let phone = req.phone.trim().to_string();
    if phone.len() != 11 || !phone.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::http(400, "请填写 11 位中国大陆手机号"));
    }
    let form = format!("phoneNum={}", form_encode(&phone));
    let (v, resp) = auth_form_with(SEND_SMS, &form, "", true)?;
    login_code_ok(&v).map_err(|e| {
        if e.message.contains("1022") {
            Error::http(401, "该手机号未注册或未绑定 SCNet 账号（1022），请改用账号密码或 API KEY 登录")
                .with_code("login_failed")
        } else if e.message.contains("1021") {
            Error::http(429, "验证码请求过于频繁（1021），请 5 分钟后再试").with_code("login_failed")
        } else if e.message.contains("1016") {
            Error::http(401, format!("{}（SCNet 拒绝发送验证码：请确认该手机号是账号绑定的安全手机，或 5 分钟后再试；也可改用账号密码 / API KEY 登录）", e.message))
                .with_code("login_failed")
        } else { e }
    })?;
    let mut cookie_secret = new_secret("sms");
    feed_cookies(&mut cookie_secret, &resp);
    let ticket = random_hex(16)?;
    let snapshot = state::get(Scope::Login, SMS_KEY, 1)?;
    cas_replace(&snapshot, SMS_KEY, json!({
        "phone": phone, "ticket": ticket, "cookies": cookie_secret["cookies"],
        "created_at": sdk::now()
    }), SMS_TTL_MS)?;
    Ok(sms::sent(json!({ "ticket": ticket }), 60, 300))
}

pub(crate) fn sms_verify(params: &Value) -> Result<Value> {
    let params = if params["payload"].is_object() { &params["payload"] } else { params };
    let req: sms::Request = serde_json::from_value(params.clone())
        .map_err(|_| Error::http(400, "短信登录参数无效"))?;
    let snapshot = state::get(Scope::Login, SMS_KEY, 1)?;
    if snapshot.value["phase"].as_str() == Some("done") {
        // 宿主合同：login.sms.verify 成功必须直接返回账号对象（identity/public/secret 在顶层），
        // 不能包成 {state:"done", account:{…}}，否则宿主报「插件必须返回稳定、非空的账号身份」。
        let account = snapshot.value["account"].clone();
        if account["identity"].as_str().map(|v| !v.trim().is_empty()).unwrap_or(false) {
            return Ok(account);
        }
    }
    if snapshot.value["phase"].as_str() == Some("failed") {
        return Err(Error::http(401, snapshot.value["message"].as_str().unwrap_or("SCNet 短信登录失败"))
            .with_code("login_failed"));
    }
    let created = snapshot.value["created_at"].as_i64().unwrap_or(0);
    let ticket = req.ticket["ticket"].as_str().unwrap_or("");
    if created <= 0 || sdk::now() - created > SMS_TTL_MS
        || ticket.is_empty() || ticket != snapshot.value["ticket"].as_str().unwrap_or("")
        || req.phone.trim() != snapshot.value["phone"].as_str().unwrap_or("")
    {
        return Err(Error::http(409, "验证码会话已过期或不匹配，请重新发送"));
    }
    if req.code.trim().is_empty() { return Err(Error::http(400, "请填写短信验证码")); }
    let cookie = snapshot.value["cookies"].as_object()
        .map(|m| m.values().filter_map(|v| v.as_str()).collect::<Vec<_>>().join("; "))
        .unwrap_or_default();
    let result = (|| -> Result<Value> {
        let anon = random_hex(16)?;
        let form = format!(
            "messageCode={}&sensors_anon_id={}&isSevenDaysValidity=true",
            form_encode(req.code.trim()),
            anon
        );
        let (v, resp) = auth_form_with(LOGIN_SMS, &form, &cookie, true)?;
        login_code_ok(&v).map_err(|e| {
            if e.message.contains("1006") {
                Error::http(401, "验证码无效或已过期（1006），请重新发送").with_code("login_failed")
            } else { e }
        })?;
        let mut secret = new_secret("sms");
        secret["cookies"] = snapshot.value["cookies"].clone();
        feed_cookies(&mut secret, &resp);
        let token = text(&v["data"], &["token", "accessToken"]);
        if token.is_empty() { return Err(Error::http(502, "SCNet 短信登录未返回 token")); }
        secret["access_token"] = json!(token);
        enrich_session(&mut secret)?;
        account_json(&secret)
    })();
    let current = state::get(Scope::Login, SMS_KEY, 1)?;
    // 墓碑 + 幂等：成功后重放同一个账号对象（顶层 identity），失败按宿主合同返回错误
    match result {
        Ok(account) => {
            let _ = cas_replace(&current, SMS_KEY, json!({
                "phase": "done", "created_at": sdk::now(), "account": account
            }), 120_000);
            Ok(account)
        }
        Err(e) => {
            let message = e.message.clone();
            let _ = cas_replace(&current, SMS_KEY, json!({
                "phase": "failed", "created_at": sdk::now(), "message": message
            }), 120_000);
            Err(e)
        }
    }
}

// ---------------------------------------------------------------- 账号表单（KEY / 桌面令牌）

pub(crate) fn normalize(params: &Value) -> Result<Value> {
    let secret_in = if params["secret"].is_object() { &params["secret"] }
        else if params["payload"]["secret"].is_object() { &params["payload"]["secret"] }
        else if params["pluginSecret"].is_object() { &params["pluginSecret"] }
        else { &params["secret"] };
    // 常驻表单（type api + prompts）：宿主把 inputs 经 normalize 送入，信封兼容 source/payload/顶层
    let inputs = if params["source"]["payload"]["inputs"].is_object() { &params["source"]["payload"]["inputs"] }
        else if params["payload"]["inputs"].is_object() { &params["payload"]["inputs"] }
        else if params["inputs"].is_object() { &params["inputs"] }
        else { secret_in };

    let cookie = text(inputs, &["cookie", "cookieHeader", "cookie_header", "Cookie"]);
    if !cookie.is_empty() {
        return login_with_cookie(&cookie);
    }
    let api_key = text(inputs, &["api_key", "apiKey", "key"]);
    if !api_key.is_empty() {
        return login_with_key(&api_key, "");
    }
    // 兼容旧调用方：凭据直接放在 secret / pluginSecret 中
    let api_key = text(secret_in, &["api_key", "apiKey", "key"]);
    if !api_key.is_empty() {
        return login_with_key(&api_key, "");
    }
    let cookie = text(secret_in, &["cookie", "cookieHeader", "cookie_header", "Cookie"]);
    if !cookie.is_empty() {
        return login_with_cookie(&cookie);
    }
    let token = text(inputs, &["token"]);
    if !token.is_empty() {
        return if token.starts_with("sk-") {
            login_with_key(&token, "")
        } else {
            login_with_cookie(&token)
        };
    }
    Err(Error::http(400, "请提供 Web Cookie 或 API Key"))
}

/// API Key 登录：先用 /models 探活，再落 secret（KEY 无管理面会话）。
fn login_with_key(api_key: &str, serial: &str) -> Result<Value> {
    if !api_key.starts_with("sk-") || api_key.len() > 512 {
        return Err(Error::http(400, "API Key 形态无效（应为 sk-… ）"));
    }
    let resp = http::open_raw_timeout("GET", &join_url(LLM_BASE, "/models"),
        llm_headers(api_key, "application/json"), None, 30_000)?;
    if resp.status == 401 || resp.status == 403 {
        return Err(Error::http(401, "API Key 无效或已禁用").with_code("login_required"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(Error::http(502, format!("SCNet 模型接口 HTTP {}", resp.status)));
    }
    let mut secret = new_secret("key");
    secret["api_key"] = json!(api_key);
    secret["device_serial"] = json!(serial);
    account_json(&secret)
}

/// 解析用户粘贴的 Cookie 文本，返回 (jsessionid, Token)。
fn parse_cookie_input(raw: &str) -> Option<(String, String)> {
    let cleaned = raw.trim()
        .trim_start_matches("Cookie:")
        .trim_start_matches("cookie:")
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    if cleaned.is_empty() { return None; }
    if !cleaned.contains('=') {
        return Some((String::new(), cleaned.to_string()));
    }
    let mut jsessionid = String::new();
    let mut token = String::new();
    for part in cleaned.split(';') {
        let Some((name, value)) = part.split_once('=') else { continue; };
        let name = name.trim();
        let value = value.trim();
        if value.is_empty() { continue; }
        if name.eq_ignore_ascii_case("jsessionid") { jsessionid = value.to_string(); }
        else if name.eq_ignore_ascii_case("token") { token = value.to_string(); }
    }
    if token.is_empty() && jsessionid.is_empty() { None } else { Some((jsessionid, token)) }
}

/// Web Cookie 登录：复用平台会话，换 Activity Key，并补齐账号信息。
fn login_with_cookie(raw: &str) -> Result<Value> {
    let Some((jsessionid, token)) = parse_cookie_input(raw) else {
        return Err(Error::http(400, "请粘贴包含 Token 的 SCNet Cookie"));
    };
    if token.is_empty() {
        return Err(Error::http(400, "Cookie 中缺少 Token；请复制完整 Cookie 或只粘贴 Token 值"));
    }
    let mut secret = new_secret("cookie");
    if !jsessionid.is_empty() {
        secret["cookies"]["jsessionid"] = json!(format!("jsessionid={jsessionid}"));
    }
    secret["cookies"]["Token"] = json!(format!("Token={token}"));
    secret["access_token"] = json!(token);
    enrich_session(&mut secret)?;
    account_json(&secret)
}

/// 桌面端登录态（accessToken）登录：重建 Cookie 会话后补齐 accountId / 组 / Activity Key。
#[allow(dead_code)]
fn login_with_desktop(desktop_token: &str) -> Result<Value> {
    let form = format!("desktopToken={}&sensors_anon_id=", form_encode(desktop_token));
    let (v, resp) = auth_form(LOGIN_TOKEN, &form, "")?;
    login_code_ok(&v)?;
    let mut secret = new_secret("desktop");
    feed_cookies(&mut secret, &resp);
    let token = text(&v["data"], &["token", "accessToken"]);
    secret["access_token"] = json!(if token.is_empty() { desktop_token.to_string() } else { token });
    enrich_session(&mut secret)?;
    account_json(&secret)
}

// ---------------------------------------------------------------- 凭据文件导入

/// 取凭据文本：宿主「导入凭据文件」单文件走 `authFileContent`，多文件按份逐次提交；
/// 粘贴或非 file 声明方法则落在 `inputs.credentialJson`。
#[allow(dead_code)]
fn credential_text(params: &Value, inputs: &Value) -> String {
    for candidate in [
        &params["authFileContent"],
        &params["payload"]["authFileContent"],
        &params["source"]["content"],
        &params["source"]["payload"]["credentialJson"],
        &params["source"]["payload"]["credentialText"],
        &params["source"]["payload"]["credential"],
        &params["source"]["payload"]["credentials"],
        &inputs["credentialJson"],
        &inputs["credentialText"],
        &inputs["credential"],
        &inputs["credentials"],
    ] {
        if let Some(value) = candidate.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return value.to_string();
        }
    }
    String::new()
}

/// 递归找第一个非空的字符串字段（同层优先，再逐层深入）。
#[allow(dead_code)]
fn pick_str(value: &Value, keys: &[&str], depth: usize) -> String {
    if depth > 6 {
        return String::new();
    }
    if let Some(obj) = value.as_object() {
        for key in keys {
            if let Some(found) = obj.get(*key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                return found.to_string();
            }
        }
        for (_, child) in obj {
            if child.is_object() || child.is_array() {
                let found = pick_str(child, keys, depth + 1);
                if !found.is_empty() {
                    return found;
                }
            }
        }
    } else if let Some(items) = value.as_array() {
        for child in items {
            let found = pick_str(child, keys, depth + 1);
            if !found.is_empty() {
                return found;
            }
        }
    }
    String::new()
}

/// 凭据文件解析：JSON（含 Agent2API 账号导出、会话文件）或纯文本令牌。
#[allow(dead_code)]
fn credential_import(raw: &str) -> Result<Value> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(Error::http(400, "凭据内容为空"));
    }
    if trimmed.contains("desktopActiveSession") {
        return Err(Error::http(400,
            "这是 4.3.0 桌面端加密后的 config.json（AES-256-GCM，密钥绑定本机路径），插件无法解密；请改用账号密码 / 验证码 / API Key"));
    }
    let parsed = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        Some(serde_json::from_str::<Value>(trimmed)
            .map_err(|_| Error::http(400, "凭据 JSON 格式无效"))?)
    } else {
        None
    };
    let (token, key, serial) = match &parsed {
        Some(v) => (
            pick_str(v, &["accessToken", "access_token", "desktop_token", "desktopToken", "token"], 0),
            pick_str(v, &["api_key", "apiKey", "llm_api_key", "llmApiKey"], 0),
            pick_str(v, &["device_serial", "deviceSerial", "serial"], 0),
        ),
        None => (String::new(), String::new(), String::new()),
    };
    if !key.is_empty() {
        return login_with_key(&key, &serial);
    }
    if !token.is_empty() {
        return login_with_desktop(&token);
    }
    if parsed.is_none() {
        // 纯文本：sk- 当 API Key，其余按桌面登录态处理
        return if trimmed.starts_with("sk-") {
            login_with_key(trimmed, "")
        } else {
            login_with_desktop(trimmed)
        };
    }
    Err(Error::http(400, "凭据 JSON 里找不到 accessToken / access_token / api_key，请确认是 SCNet 登录凭据"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cookie_input_handles_tokens_prefixes_and_missing_fields() {
        assert_eq!(parse_cookie_input("   "), None);
        assert_eq!(
            parse_cookie_input("plain-token-123"),
            Some((String::new(), "plain-token-123".into()))
        );
        assert_eq!(
            parse_cookie_input("Cookie: \"JSESSIONID=sid1; foo=bar; token=tok2\""),
            Some(("sid1".into(), "tok2".into()))
        );
        assert_eq!(
            parse_cookie_input("cookie: 'jsessionid=sid-only; other=1'"),
            Some(("sid-only".into(), String::new()))
        );
        assert_eq!(parse_cookie_input("foo=bar; empty="), None);
    }
}
