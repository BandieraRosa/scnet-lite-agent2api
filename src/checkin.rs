//! 活动自动领取（每日签到）与活动券状态只读预览。

use crate::account::ensure;
use crate::crypto::coupon_code;
use crate::util::mgmt;
use crate::{ACTIVITY_CLAIM, ACTIVITY_LIST, COUPON_REDEEM, COUPON_STATUS, PROVIDER};
use agent2api_wasm_sdk::{self as sdk, json, Result, Value};

pub(crate) fn beijing_day() -> String {
    ((sdk::now() / 1000 + 8 * 3600) / 86400).to_string()
}

fn device_serial(secret: &Value) -> Option<String> {
    let manual = secret["device_serial"].as_str().unwrap_or("").trim().to_string();
    if !manual.is_empty() { return Some(manual); }
    sdk::client_device::machine_id(PROVIDER).ok().flatten()
}

/// 与桌面端登录后自动执行的活动领取同一流程：
/// 1) 拉取启用中的 clientActivity 并逐个 claim-and-redeem；
/// 2) 设备序列号活动券（2kFHnfgb 加密券码 / 4BORvkfC 空券码），每设备每账号只领一次。
pub(crate) fn checkin(secret: &mut Value) -> Result<Value> {
    let mut claimed: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let list = mgmt(secret, "POST", ACTIVITY_LIST, Some(&json!({
        "activityName": "", "activityType": "clientActivity", "createBy": "",
        "endTime": "", "page": 1, "size": 20, "startTime": "",
        "status": "enable", "timeType": "activityTime"
    }))).unwrap_or(Value::Null);
    if let Some(records) = list["records"].as_array() {
        for record in records {
            // 券接口用的 activityCode 实际是列表里的 marketActivityId（桌面端同口径）
            let code = record["marketActivityId"].as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| record["activityCode"].as_str())
                .unwrap_or("");
            if code.is_empty() { continue; }
            match mgmt(secret, "POST", ACTIVITY_CLAIM, Some(&json!({ "activityCode": code }))) {
                Ok(_) => claimed.push(code.to_string()),
                Err(e) if e.message.contains("已") || e.message.contains("重复") || e.message.contains("试用")
                    || e.message.contains("MARKET030037")
                    || e.message.contains("already") || e.message.contains("redeemed") => skipped.push(code.to_string()),
                Err(e) => failed.push(format!("{code}: {}", e.message)),
            }
        }
    }
    let mut serial_used = false;
    if let Some(serial) = device_serial(secret) {
        serial_used = true;
        let encrypted = coupon_code(&serial).unwrap_or_default();
        for (code, coupon) in [("2kFHnfgb", encrypted.as_str()), ("4BORvkfC", "")] {
            if secret["redeemed"][code].as_bool() == Some(true) { skipped.push(code.to_string()); continue; }
            match mgmt(secret, "POST", COUPON_REDEEM,
                Some(&json!({ "activityCode": code, "couponCode": coupon })))
            {
                Ok(_) => { secret["redeemed"][code] = json!(true); claimed.push(code.to_string()); }
                Err(e) if e.message.contains("已") || e.message.contains("重复")
                    || e.message.contains("already") || e.message.contains("redeemed") =>
                {
                    secret["redeemed"][code] = json!(true);
                    skipped.push(code.to_string());
                }
                // 1001 = 服务端活动不可用（当前设备券即如此）：不标记已领，留待日后重试
                Err(e) if e.message.contains("1001") => skipped.push(format!("{code}(服务端1001)")),
                Err(e) => failed.push(format!("{code}: {}", e.message)),
            }
        }
    }
    Ok(json!({ "claimed": claimed, "skipped": skipped, "failed": failed, "serialUsed": serial_used }))
}

/// 每天（北京时区）首次续期时自动领一次，失败不阻断对话。
pub(crate) fn auto_checkin(secret: &mut Value) {
    if secret["login_kind"].as_str() == Some("key") { return; }
    if secret["lastCheckinDay"].as_str() == Some(beijing_day().as_str()) { return; }
    let _ = checkin(secret);
    secret["lastCheckinDay"] = json!(beijing_day());
}

/// 宿主签到报告形状（与官方插件一致）：outcome/message/credit/streak/retryAt。
pub(crate) fn checkin_report(r: &Value) -> Value {
    let joined = |k: &str| r[k].as_array().map(|a| a.iter()
        .filter_map(|v| v.as_str()).collect::<Vec<_>>().join("、")).unwrap_or_default();
    let claimed = joined("claimed");
    let failed = joined("failed");
    let skipped = joined("skipped");
    let (outcome, message) = if !claimed.is_empty() {
        ("claimed", format!("已领取活动券：{claimed}"))
    } else if !failed.is_empty() {
        ("failed", format!("活动券领取失败：{failed}"))
    } else {
        ("done", format!("今日活动券已领取或无待领取项（{skipped}）"))
    };
    json!({
        "outcome": outcome, "message": message, "credit": Value::Null,
        "streak": Value::Null, "retryAt": Value::Null,
        "claimed": r["claimed"], "skipped": r["skipped"], "failed": r["failed"],
        "serialUsed": r["serialUsed"]
    })
}

/// 只读预览：活动列表 + 批量 redeem-status，绝不附带领取副作用。
pub(crate) fn claim_status() -> Result<Value> {
    let initial = sdk::account()?["secret"].clone();
    if initial["login_kind"].as_str() == Some("key")
        || initial["access_token"].as_str().unwrap_or("").is_empty()
    {
        return Ok(json!({ "status": "unknown", "claimable": false, "retryAt": Value::Null,
            "resultUnconfirmed": false, "note": "KEY 登录无管理面会话，无法查询活动券状态" }));
    }
    let _ = ensure(false)?;
    let mut secret = sdk::account()?["secret"].clone();
    let list = mgmt(&mut secret, "POST", ACTIVITY_LIST, Some(&json!({
        "activityName": "", "activityType": "clientActivity", "createBy": "",
        "endTime": "", "page": 1, "size": 20, "startTime": "",
        "status": "enable", "timeType": "activityTime"
    }))).unwrap_or(Value::Null);
    let mut activities: Vec<Value> = Vec::new();
    let mut codes: Vec<String> = Vec::new();
    if let Some(records) = list["records"].as_array() {
        for r in records {
            let code = r["marketActivityId"].as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| r["activityCode"].as_str())
                .unwrap_or("").to_string();
            if code.is_empty() { continue; }
            codes.push(code.clone());
            activities.push(json!({ "code": code, "name": r["activityName"], "claimed": Value::Null }));
        }
    }
    let mut all = codes.clone();
    all.push("2kFHnfgb".into());
    all.push("4BORvkfC".into());
    let st = mgmt(&mut secret, "POST", COUPON_STATUS, Some(&json!({
        "activityCodeList": all, "activityCode": all.first().cloned().unwrap_or_default()
    }))).unwrap_or(Value::Null);
    let entries: Vec<Value> = st["activityStatusList"].as_array().cloned()
        .unwrap_or_else(|| if st.is_object() && !st.is_null() { vec![st.clone()] } else { Vec::new() });
    let claimed_flag = |v: &Value| -> bool {
        if let Some(b) = v.as_bool() { return b; }
        let s = &v["status"];
        !s.is_null() && s.as_i64() != Some(0) && (s.as_i64() == Some(20) || s.is_null())
    };
    let mut claimable = false;
    for a in activities.iter_mut() {
        let code = a["code"].as_str().unwrap_or("").to_string();
        if let Some(e) = entries.iter().find(|e| e["activityCode"].as_str() == Some(code.as_str())) {
            let c = claimed_flag(e);
            a["claimed"] = json!(c);
            if !c { claimable = true; }
        } else {
            claimable = true;
        }
    }
    Ok(json!({
        "status": if claimable { "inactive" } else { "active" },
        "claimable": claimable, "retryAt": Value::Null, "resultUnconfirmed": false,
        "activities": activities, "lastCheckinDay": secret["lastCheckinDay"]
    }))
}
