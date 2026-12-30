//! 账号会话装配、团队选择、公开视图与 3 小时会话续期。

use crate::checkin::auto_checkin;
use crate::usage::parse_iso_ms;
use crate::util::{auth_form, feed_cookies, form_encode, mgmt, response_code, tail, text};
use crate::{
    ACCOUNT_INIT, CLUSTER, CONFIG_AUTHORIZE, CONFIG_STATUS, GROUPS, GROUPS_LEGACY, KEY_ACTIVITY,
    KEY_CREATE, KEY_DETAIL, KEY_QUERY, LOGIN_TOKEN, SESSION_REFRESH_LEAD_MS, SESSION_REFRESH_MS,
    USER_INFO,
};
use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

pub(crate) fn new_secret(kind: &str) -> Value {
    json!({ "schema_version": 1, "login_kind": kind, "access_token": "", "cookies": {},
        "api_key": "", "account_id": "", "group_id": "", "user_id": "", "user_name": "",
        "device_serial": "", "redeemed": {}, "lastCheckinDay": "",
        "refreshedAt": sdk::now() })
}

fn group_is_leader(g: &Value) -> bool {
    g["isGroupLeader"].as_str() == Some("Leader") || g["groupRole"].as_str() == Some("Leader")
}

fn group_is_member(g: &Value) -> bool {
    g["isGroupLeader"].as_str() == Some("Member")
        || (g["isGroupLeader"].is_null() && g["groupRole"].as_str() == Some("Member"))
}

fn group_join_ms(g: &Value) -> Option<f64> {
    let raw = ["joinTime", "joinGroupTime", "joinedAt"].iter()
        .find_map(|k| g.get(*k).filter(|v| !v.is_null()))?;
    let s = match raw {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    if (s.len() == 10 || s.len() == 13) && s.bytes().all(|c| c.is_ascii_digit()) {
        let value: f64 = s.parse().ok()?;
        return Some(if s.len() == 10 { value * 1000.0 } else { value });
    }
    parse_iso_ms(&s).map(|ms| ms as f64)
}

fn pick_group(list: &[Value]) -> Option<&Value> {
    if let Some(leader) = list.iter().find(|g| group_is_leader(g)) {
        return Some(leader);
    }
    let members: Vec<&Value> = list.iter().filter(|g| group_is_member(g)).collect();
    if members.len() < 2 {
        return members.first().copied().or_else(|| list.first());
    }
    let times: Vec<Option<f64>> = members.iter().map(|g| group_join_ms(g)).collect();
    if times.iter().all(Option::is_some) {
        let mut best_idx = 0usize;
        let mut best_time = times[0].unwrap_or(f64::MAX);
        for (i, t) in times.iter().enumerate().skip(1) {
            if let Some(ts) = t {
                if *ts < best_time {
                    best_idx = i;
                    best_time = *ts;
                }
            }
        }
        return Some(members[best_idx]);
    }
    members.first().copied()
}

/// 登录后按桌面端流程补齐：用户信息 → 团队账户 → 模型服务开通 → Activity KEY。
pub(crate) fn enrich_session(secret: &mut Value) -> Result<()> {
    let info = mgmt(secret, "GET", &format!("{USER_INFO}?includeToken=true&refresh=true"), None)?;
    if let Some(t) = info["token"].as_str().filter(|t| !t.is_empty())
        .or_else(|| info["accessToken"].as_str().filter(|t| !t.is_empty()))
    {
        secret["access_token"] = json!(t);
    }
    secret["user_id"] = json!(info["id"].as_str().map(str::to_string)
        .or_else(|| info["id"].as_i64().map(|v| v.to_string())).unwrap_or_default());
    secret["user_name"] = json!(text(&info, &["userName", "username", "name"]));

    // 4.4.1 起团队账户列表改走 curuser-group-list（分页参数 start/limit）；
    // 空列表时按官方流程先 account-init 再重拉，旧端点仅作兜底。
    let mut groups = mgmt(secret, "GET", &format!("{GROUPS}?start=0&limit=9999"), None)
        .unwrap_or(Value::Null);
    let mut group_list = groups.as_array().cloned().unwrap_or_default();
    if group_list.is_empty() {
        let _ = mgmt(secret, "POST", ACCOUNT_INIT, None);
        groups = mgmt(secret, "GET", &format!("{GROUPS}?start=0&limit=9999"), None)
            .unwrap_or(Value::Null);
        group_list = groups.as_array().cloned().unwrap_or_default();
    }
    if group_list.is_empty() {
        let legacy = mgmt(secret, "GET", GROUPS_LEGACY, None).unwrap_or(Value::Null);
        group_list = legacy.as_array().cloned().unwrap_or_default();
    }
    let chosen = pick_group(&group_list);
    // accountStatus=Disable 只代表现金/预付费账户未开通，不代表账号被封禁，不在此拦截。
    let mut account_id = chosen.and_then(|g| g["accountId"].as_str()).unwrap_or("").to_string();
    let mut group_id = chosen.and_then(|g| g["groupId"].as_str()).unwrap_or("").to_string();
    if account_id.is_empty() {
        let cluster = mgmt(secret, "GET", CLUSTER, None).unwrap_or(Value::Null);
        if let Some(first) = cluster.as_array().and_then(|l| l.first()) {
            account_id = first["accountId"].as_str().unwrap_or("").to_string();
            group_id = first["groupId"].as_str().unwrap_or("").to_string();
        }
    }
    secret["account_id"] = json!(account_id);
    secret["group_id"] = json!(group_id);

    if !account_id.is_empty() {
        let status = mgmt(secret, "GET", &format!("{CONFIG_STATUS}?accountId={account_id}"), None).unwrap_or(Value::Null);
        let enabled = status["modelServiceEnabled"].as_i64().unwrap_or(0);
        if enabled != 1 {
            let _ = mgmt(secret, "POST", &format!("{CONFIG_AUTHORIZE}?accountId={account_id}"), None);
        }
    }

    // 免费额度 KEY：优先 Activity Key（4.4.1 起请求体按客户端传 accountId）；
    // API010010 时走团队 key 查询/创建（与桌面端一致）。
    let mut key = String::new();
    let key_body = if account_id.is_empty() { json!({}) } else { json!({ "accountId": account_id }) };
    match mgmt(secret, "POST", KEY_ACTIVITY, Some(&key_body)) {
        Ok(data) => key = pick_key(&data),
        Err(e) if e.message.contains("API010010") => {}
        Err(e) => return Err(e),
    }
    if key.is_empty() && !account_id.is_empty() {
        let user_id = secret["user_id"].as_str().unwrap_or("").to_string();
        let query = json!({ "createUser": user_id, "accountId": account_id, "groupId": group_id,
            "serviceType": "model", "page": 1, "size": 100 });
        let records = mgmt(secret, "POST", KEY_QUERY, Some(&query)).unwrap_or(Value::Null);
        let list = records.as_array().cloned()
            .or_else(|| records["records"].as_array().cloned()).unwrap_or_default();
        let wanted = format!("scnet-client-member-{user_id}");
        let cand = list.iter().find(|r| r["apiKeyName"].as_str() == Some(wanted.as_str())
            && r["keyStatus"].as_str() == Some("100"))
            .or_else(|| list.iter().find(|r| r["keyStatus"].as_str() == Some("100")));
        if let Some(record) = cand {
            let id = record["id"].as_str().unwrap_or("");
            let detail = mgmt(secret, "GET", &format!("{KEY_DETAIL}?id={id}"), None).unwrap_or(Value::Null);
            key = pick_key(&detail);
        }
        if key.is_empty() {
            let create = json!({ "createUser": user_id, "apiKeyName": wanted,
                "serviceTypes": ["model"], "accessibleModelScope": "ALL",
                "groupId": group_id, "accountId": account_id });
            let created = mgmt(secret, "POST", KEY_CREATE, Some(&create))?;
            key = pick_key(&created);
            if key.is_empty() {
                let id = created["id"].as_str().unwrap_or("");
                let detail = mgmt(secret, "GET", &format!("{KEY_DETAIL}?id={id}"), None).unwrap_or(Value::Null);
                key = pick_key(&detail);
            }
        }
    }
    if key.is_empty() {
        return Err(Error::http(502, "SCNet 未返回可用 API Key（免费额度未开通或账号受限）"));
    }
    secret["api_key"] = json!(key);
    secret["refreshedAt"] = json!(sdk::now());
    Ok(())
}

fn pick_key(data: &Value) -> String {
    if let Some(s) = data.as_str() { return s.trim().to_string(); }
    text(data, &["apiKey", "apikey", "key", "secretKey"])
}

pub(crate) fn view(secret: &Value) -> Value {
    let kind = secret["login_kind"].as_str().unwrap_or("password");
    let name = secret["user_name"].as_str().unwrap_or("");
    let api_key = secret["api_key"].as_str().unwrap_or("");
    let token = secret["access_token"].as_str().unwrap_or("");
    let cookies = secret["cookies"].as_str().unwrap_or("");
    let uid = if kind == "key" {
        format!("key-{}", tail(api_key))
    } else {
        secret["user_id"].as_str().unwrap_or("").to_string()
    };
    let account_id = match &secret["account_id"] {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    let safe = |s: String| -> String {
        if [api_key, token, cookies].iter().any(|p| !p.is_empty() && s.contains(p)) {
            String::new()
        } else { s }
    };
    let name = safe(if name.is_empty() { format!("SCNet …{}", tail(&uid)) } else { name.to_string() });
    // 宿主公开字段白名单（对照官方 quwork/astudio）：只允许下列键，自定义键会被判"字段类型无效"。
    json!({
        "name": if name.is_empty() { "SCNet".to_string() } else { name },
        "uid": safe(uid),
        "nickname": safe(secret["user_name"].as_str().unwrap_or("").to_string()),
        "accountId": safe(account_id),
        "tokenTail": tail(api_key),
        "hasToken": !api_key.is_empty(),
        "available": !api_key.is_empty(),
        "hasCredentials": !api_key.is_empty(),
        "hasAccessToken": !token.is_empty(),
        "hasSession": !token.is_empty(),
        "hasRefreshToken": false,
        "canRefresh": !token.is_empty(),
        "desktopAuth": false
    })
}

pub(crate) fn identity(secret: &Value) -> Result<String> {
    let kind = secret["login_kind"].as_str().unwrap_or("password");
    if kind == "key" {
        let key = secret["api_key"].as_str().unwrap_or("");
        if key.is_empty() { return Err(Error::http(400, "缺少 API Key")); }
        return Ok(format!("scnet-key-{}", tail(key)));
    }
    let id = secret["user_id"].as_str().unwrap_or("");
    if id.is_empty() { return Err(Error::http(400, "缺少 SCNet 用户 ID")); }
    Ok(format!("scnet-{id}"))
}

pub(crate) fn account_json(secret: &Value) -> Result<Value> {
    Ok(json!({ "identity": identity(secret)?, "public": view(secret), "secret": secret, "desktop": false }))
}

// ---------------------------------------------------------------- token 续期

fn session_cached_at(secret: &Value, now_ms: i64) -> Option<String> {
    let key = secret["api_key"].as_str().unwrap_or("");
    if key.is_empty() { return None; }
    let refreshed = secret["refreshedAt"].as_i64().unwrap_or(0);
    if refreshed <= 0 { return None; }
    if now_ms.saturating_sub(refreshed) < SESSION_REFRESH_MS {
        return Some(key.to_string());
    }
    None
}

fn session_cached(secret: &Value) -> Option<String> {
    session_cached_at(secret, sdk::now())
}

fn is_expiring_at(secret: &Value, lead_ms: i64, now_ms: i64) -> bool {
    if secret["login_kind"].as_str() == Some("key")
        || secret["api_key"].as_str().unwrap_or("").is_empty()
        || secret["access_token"].as_str().unwrap_or("").is_empty()
    {
        return false;
    }
    let refreshed = secret["refreshedAt"].as_i64().unwrap_or(0);
    if refreshed <= 0 { return true; }
    now_ms.saturating_sub(refreshed) >= SESSION_REFRESH_MS.saturating_sub(lead_ms)
}

/// 取可用 API Key；仅按官方桌面端的 3 小时节奏维护管理面会话，加账号锁并在锁后复查避免并发 409。
/// 只有确认会话过期（HTTP/业务码 401、业务码 1015）才走 tokenLogin 恢复并上报 login_required；
/// 408/429/5xx/网络等暂时性错误原样抛给宿主做路由重试，不能把账号误标成需重新登录。
pub(crate) fn ensure(force: bool) -> Result<String> {
    let first = sdk::account()?["secret"].clone();
    let kind = first["login_kind"].as_str().unwrap_or("password").to_string();
    if kind == "key" {
        let key = first["api_key"].as_str().unwrap_or("").to_string();
        if key.is_empty() { return Err(Error::http(401, "缺少 API Key").with_code("login_required")); }
        return Ok(key);
    }
    if !force {
        if let Some(key) = session_cached(&first) { return Ok(key); }
    }
    let _lock = sdk::AccountLock::acquire()?;
    let original = sdk::account()?["secret"].clone();
    let kind = original["login_kind"].as_str().unwrap_or("password").to_string();
    if kind == "key" {
        let key = original["api_key"].as_str().unwrap_or("").to_string();
        if key.is_empty() { return Err(Error::http(401, "缺少 API Key").with_code("login_required")); }
        return Ok(key);
    }
    if !force {
        if let Some(key) = session_cached(&original) { return Ok(key); }
    }
    let token = original["access_token"].as_str().unwrap_or("").to_string();
    if token.is_empty() { return Err(Error::http(401, "缺少 SCNet 会话").with_code("login_required")); }
    let mut secret = original.clone();
    // 会话续期：refresh=true 校验/续期；仅 401/1015 时用 desktopToken 重建 Cookie。
    let info = match mgmt(&mut secret, "GET", &format!("{USER_INFO}?includeToken=true&refresh=true"), None) {
        Ok(info) => info,
        Err(err) if err.code.as_deref() == Some("login_required") => {
            let form = format!("desktopToken={}&sensors_anon_id=", form_encode(&token));
            // 与官方 tokenLogin 一致：不携带失败响应的陈旧 Cookie；重建成功后以新响应 Cookie 为准。
            let (v, resp) = auth_form(LOGIN_TOKEN, &form, "")?;
            let code = response_code(&v);
            if !matches!(code.as_str(), "0" | "200") {
                let msg = text(&v, &["msg", "message"]);
                if matches!(code.as_str(), "401" | "1015") {
                    return Err(Error::http(401, format!("SCNet 会话已失效，请重新登录（{code}）：{msg}"))
                        .with_code("login_required"));
                }
                return Err(Error::http(502, format!("SCNet 令牌重建失败 {code}：{msg}"))
                    .with_code("scnet_login_error"));
            }
            secret["cookies"] = json!({});
            feed_cookies(&mut secret, &resp);
            let new_token = text(&v["data"], &["token", "accessToken"]);
            if !new_token.is_empty() { secret["access_token"] = json!(new_token); }
            mgmt(&mut secret, "GET", &format!("{USER_INFO}?includeToken=true&refresh=true"), None)?
        }
        Err(err) => return Err(err),
    };
    // 官方客户端取 data.token，旧代码只读 data.accessToken 会丢掉服务端轮换的新令牌。
    if let Some(t) = info["token"].as_str().filter(|t| !t.is_empty())
        .or_else(|| info["accessToken"].as_str().filter(|t| !t.is_empty()))
    {
        secret["access_token"] = json!(t);
    }
    if secret["api_key"].as_str().unwrap_or("").is_empty() {
        enrich_session(&mut secret)?;
    }
    auto_checkin(&mut secret);
    secret["refreshedAt"] = json!(sdk::now());
    let result = sdk::host("account.update",
        json!({ "expect": original, "secret": secret, "public": view(&secret) }))?;
    if result["updated"] != true {
        return Err(Error::http(409, "SCNet 账号在续期期间已变化，请重试").with_code("account_changed"));
    }
    Ok(secret["api_key"].as_str().unwrap_or("").to_string())
}

pub(crate) fn expiring(params: &Value) -> bool {
    let Ok(record) = sdk::account() else { return false };
    let lead = sdk::expiring_lead(params, SESSION_REFRESH_LEAD_MS);
    is_expiring_at(&record["secret"], lead, sdk::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pick_group_prefers_leader_earliest_member_and_allows_disabled_account() {
        let with_leader = vec![
            json!({ "groupId": "m1", "accountId": "am1", "isGroupLeader": "Member", "joinTime": "2026-01-01T00:00:00" }),
            json!({ "groupId": "l1", "accountId": "al1", "isGroupLeader": "Leader", "accountStatus": "Disable" }),
        ];
        let picked = pick_group(&with_leader).unwrap();
        assert_eq!(picked["groupId"], json!("l1"));
        assert_eq!(picked["accountId"], json!("al1"));

        let members_only = vec![
            json!({ "groupId": "m-late", "accountId": "a2", "isGroupLeader": "Member", "joinTime": "2026-05-01T00:00:00" }),
            json!({ "groupId": "m-early", "accountId": "a1", "isGroupLeader": "Member", "joinTime": "2026-02-01T00:00:00", "accountStatus": "Disable" }),
        ];
        let picked_member = pick_group(&members_only).unwrap();
        assert_eq!(picked_member["groupId"], json!("m-early"));
        assert_eq!(picked_member["accountId"], json!("a1"));
    }

    #[test]
    fn session_cache_expiring_and_response_code_behave_as_expected() {
        let now_ms = 1_800_000_000_000i64;
        let fresh = json!({
            "login_kind": "cookie",
            "api_key": "sk-test",
            "access_token": "tok-1",
            "refreshedAt": now_ms - (SESSION_REFRESH_MS - SESSION_REFRESH_LEAD_MS - 1_000)
        });
        assert_eq!(session_cached_at(&fresh, now_ms), Some("sk-test".into()));
        assert!(!is_expiring_at(&fresh, SESSION_REFRESH_LEAD_MS, now_ms));
        assert!(is_expiring_at(&fresh, SESSION_REFRESH_LEAD_MS + 2_000, now_ms));

        let due = json!({
            "login_kind": "cookie",
            "api_key": "sk-test",
            "access_token": "tok-1",
            "refreshedAt": now_ms - (SESSION_REFRESH_MS - SESSION_REFRESH_LEAD_MS)
        });
        assert_eq!(session_cached_at(&due, now_ms), Some("sk-test".into()));
        assert!(is_expiring_at(&due, SESSION_REFRESH_LEAD_MS, now_ms));

        let stale = json!({
            "login_kind": "cookie",
            "api_key": "sk-test",
            "access_token": "tok-1",
            "refreshedAt": now_ms - SESSION_REFRESH_MS
        });
        assert_eq!(session_cached_at(&stale, now_ms), None);

        let no_ts = json!({ "login_kind": "cookie", "api_key": "sk-test", "access_token": "tok-1" });
        assert!(is_expiring_at(&no_ts, SESSION_REFRESH_LEAD_MS, now_ms));

        let key_mode = json!({ "login_kind": "key", "api_key": "sk-test", "access_token": "tok-1", "refreshedAt": 0 });
        assert!(!is_expiring_at(&key_mode, SESSION_REFRESH_LEAD_MS, now_ms));

        assert_eq!(response_code(&json!({ "code": "1015" })), "1015");
        assert_eq!(response_code(&json!({ "code": 200 })), "200");
        assert_eq!(response_code(&json!({})), "");
    }
}
