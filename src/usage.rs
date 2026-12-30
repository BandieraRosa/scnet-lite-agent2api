//! 分模型免费额度统计、缓存、预检与 402 归因。

use crate::account::ensure;
use crate::util::{mgmt, num, num_opt, text};
use crate::{PROVIDER, STATISTICS};
use agent2api_wasm_sdk::{
    self as sdk, json,
    state::{self, Scope},
    Error, Result, Value,
};

/// 账号「免费额度」明细：同一模型的多套餐自动叠加（剩余/总量都求和），只认未过期且未停用的套餐。
#[derive(Clone)]
struct QuotaPlan {
    model: String,
    balance: f64,
    limit: f64,
    plans: usize,
    /// 该模型所有套餐里最晚的到期时间（ms）；0 表示无到期时间。
    expires_at: i64,
}

const QUOTA_CACHE_KEY: &str = "scnet-quota-plans-v4";
const QUOTA_CACHE_SCHEMA: u32 = 4;
const QUOTA_CACHE_TTL_MS: i64 = 60_000;

fn parse_statistics_page(data: &Value) -> (Vec<Value>, Option<f64>, bool, u64) {
    let has_records = data["records"].is_array();
    let records = data["records"].as_array().cloned()
        .or_else(|| data["list"].as_array().cloned())
        .unwrap_or_default();
    let official_total = data.get("totalBalance").and_then(num_opt).filter(|v| *v >= 0.0);
    let pages = if has_records {
        data["pages"].as_u64()
            .or_else(|| data["pages"].as_str().and_then(|s| s.trim().parse::<u64>().ok()))
            .unwrap_or(1)
            .clamp(1, 50)
    } else {
        1
    };
    (records, official_total, has_records, pages)
}

/// 拉取全部额度记录：4.4.1 起统计接口返回 `records` + 分页（`pages`/`total`），
/// 旧响应 `list` 仍兼容；同时返回官方合计 `totalBalance`（字符串/数字均解析）。
fn statistics_records(secret: &mut Value, account_id: &str) -> Result<(Vec<Value>, Option<f64>)> {
    let size = 100u64;
    let first = mgmt(
        secret,
        "POST",
        STATISTICS,
        Some(&json!({ "accountId": account_id, "page": 1, "size": size })),
    )?;
    let (mut records, official_total, has_records, pages) = parse_statistics_page(&first);
    if has_records {
        for page in 2..=pages {
            let data = mgmt(
                secret,
                "POST",
                STATISTICS,
                Some(&json!({ "accountId": account_id, "page": page, "size": size })),
            )?;
            let more = data["records"].as_array().cloned().unwrap_or_default();
            if more.is_empty() {
                break;
            }
            records.extend(more);
        }
    }
    Ok((records, official_total))
}

fn build_usage_response(records: &[Value], official_total: Option<f64>, now_ms: i64) -> Value {
    // 同一模型的多个套餐自动叠加：剩余与总量都求和。
    // 有效套餐（未停用、未过期）一律建窗口，剩余为 0 也保留 —— 面板才能显示「该模型 0 额度」，
    // 限制器也才有分模型数据可判；过期的套餐由 plan_enabled 剔除。不输出总额窗口。
    let plans = merge_plans_at(records, now_ms);
    let mut windows: Vec<Value> = Vec::new();
    let mut sources: Vec<Value> = Vec::new();
    let mut total_left = 0.0f64;
    for p in &plans {
        let used = (p.limit - p.balance).max(0.0);
        total_left += p.balance;
        let label = if p.plans > 1 {
            format!("{}（{} 个套餐叠加）", p.model, p.plans)
        } else {
            p.model.clone()
        };
        let percent = if p.limit > 0.0 { p.balance / p.limit * 100.0 } else { 0.0 };
        // 不写 window 字段：宿主把未知窗口码原样当标题（会显示成 "model"），
        // 省略后标题回落到 label（模型名），分组仍由 group 承担。
        windows.push(json!({
            "label": label, "key": p.model.clone(), "group": "模型额度",
            "unit": "tokens",
            "amount": used, "remaining": p.balance, "limit": p.limit,
            "remainingPercent": percent,
            "models": json!([p.model.clone()])
        }));
        // quotaSources 是宿主「限制器」认的分窗口数据源：id=模型 id，条件里可按模型精确选。
        sources.push(json!({
            "id": p.model.clone(), "label": label, "provider": PROVIDER, "channel": "免费额度",
            "models": json!([p.model.clone()]), "unit": "tokens",
            "remaining": p.balance, "total": p.limit, "used": used,
            "remainingPercent": percent,
            "expiresAt": p.expires_at
        }));
    }
    let mut usage = json!({
        "provider": PROVIDER, "unit": "tokens", "plan": "免费额度",
        "windows": windows, "quotaSources": sources
    });
    // 宿主「账号主额度·全部模型」只认顶层标量 totalLeft/available：
    // 各窗口都带 window/group/remainingPercent，锚不到唯一标量，必须显式给合计，
    // 否则「剩余额度 < 阈值」的条件永远判不出真假，账号不会被限制器跳过。
    // 4.3.0 起上游直接给官方合计 totalBalance（4.4.1 实测为字符串数值），优先采用；缺失时退回各模型剩余求和。
    usage["totalLeft"] = json!(official_total.unwrap_or(total_left));
    usage
}

pub(crate) fn usage_query() -> Result<Value> {
    let initial = sdk::account()?["secret"].clone();
    if initial["login_kind"].as_str() == Some("key") || initial["access_token"].as_str().unwrap_or("").is_empty() {
        return Ok(json!({ "provider": PROVIDER, "plan": "免费额度", "windows": [],
            "note": "KEY 登录无管理面会话；额度请在超算互联网控制台查看" }));
    }
    // 查额度前先按需续期，避免长时间空闲后直接拿过期会话打管理面把账号误标成需重登。
    let _ = ensure(false)?;
    let mut secret = sdk::account()?["secret"].clone();
    let account_id = secret["account_id"].as_str().unwrap_or("").to_string();
    if account_id.is_empty() {
        return Ok(json!({ "provider": PROVIDER, "windows": [] }));
    }
    let (records, official_total) = match statistics_records(&mut secret, &account_id) {
        Ok(value) => value,
        Err(e) if e.code.as_deref() == Some("login_required") => {
            // 宿主侧缓存的会话可能刚被服务端回收：强制刷新一次再重试，确实失效才上报重登。
            let _ = ensure(true)?;
            let mut retry_secret = sdk::account()?["secret"].clone();
            let retry_account_id = retry_secret["account_id"].as_str().unwrap_or("").to_string();
            statistics_records(&mut retry_secret, &retry_account_id)?
        }
        Err(e) => return Err(e),
    };
    Ok(build_usage_response(&records, official_total, sdk::now()))
}

/// 单个套餐条目 → (剩余, 总量)。总量优先取 purchaseCount（套餐购买额度），缺失时退回剩余量。
fn plan_amounts(r: &Value) -> (f64, f64) {
    let balance = num(&r["balance"]);
    let purchased = num(&r["purchaseCount"]);
    let limit = if purchased > 0.0 { purchased } else { balance };
    (balance, limit.max(balance))
}

/// 套餐是否有效：`status=disable` 一律剔除；其余（enable / 空）再看到期时间，过期的剔除。
/// 注意：有效但剩余为 0 的套餐要保留 —— 面板与限制器都要能看到「这个模型没额度了」。
fn plan_enabled_at(r: &Value, now_ms: i64) -> bool {
    let status = match &r["status"] {
        Value::String(s) => s.to_ascii_lowercase(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    if status == "disable" {
        return false;
    }
    match plan_expiry(r) {
        0 => true,
        at => at > now_ms,
    }
}

#[allow(dead_code)]
fn plan_enabled(r: &Value) -> bool {
    plan_enabled_at(r, sdk::now())
}

/// 套餐到期时间（ms）：兼容 `expireTime` / `endTime` / `validEndTime`。
/// 4.3.0 起上游改给 ISO 字符串（如 `2026-12-20T23:59:59`，无时区按北京时间）；旧数值秒/毫秒仍兼容。
fn plan_expiry(r: &Value) -> i64 {
    for key in ["expireTime", "endTime", "validEndTime"] {
        let raw = &r[key];
        if let Some(value) = raw.as_i64() {
            if value > 0 {
                // 秒级时间戳 ~1e9，毫秒级 ~1e12
                return if value < 100_000_000_000 { value.saturating_mul(1000) } else { value };
            }
            continue;
        }
        let Some(s) = raw.as_str().map(str::trim).filter(|s| !s.is_empty()) else { continue };
        if let Ok(value) = s.parse::<i64>() {
            if value > 0 {
                return if value < 100_000_000_000 { value.saturating_mul(1000) } else { value };
            }
            continue;
        }
        if let Some(ms) = parse_iso_ms(s) {
            return ms;
        }
    }
    0
}

/// 解析 `YYYY-MM-DD[T ]HH:MM:SS[.fff][Z|±HH:MM]` → epoch ms；无时区后缀按 UTC+8（上游为北京时间）。
pub(crate) fn parse_iso_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if b[10] != b'T' && b[10] != b' ' {
        return None;
    }
    let digits = |from: usize, to: usize| -> Option<i64> {
        let part = s.get(from..to)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse::<i64>().ok()
    };
    let year = digits(0, 4)?;
    let month = digits(5, 7)?;
    let day = digits(8, 10)?;
    let hour = digits(11, 13)?;
    let minute = digits(14, 16)?;
    let second = digits(17, 19)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // 时区后缀：Z=UTC；±HH:MM / ±HHMM 按偏移；缺省 UTC+8
    let mut offset_sec = 8 * 3600i64;
    let tail = &s[19..];
    let tz = tail.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    if tz == "Z" || tz == "z" {
        offset_sec = 0;
    } else if let Some(sign) = tz.chars().next().filter(|c| *c == '+' || *c == '-') {
        let t = &tz[1..];
        let (oh, om) = if t.len() == 5 && t.as_bytes()[2] == b':' {
            (t.get(0..2)?.parse::<i64>().ok()?, t.get(3..5)?.parse::<i64>().ok()?)
        } else if t.len() == 4 {
            (t.get(0..2)?.parse::<i64>().ok()?, t.get(2..4)?.parse::<i64>().ok()?)
        } else if t.len() == 2 {
            (t.parse::<i64>().ok()?, 0)
        } else {
            return None;
        };
        offset_sec = (oh * 3600 + om * 60) * if sign == '-' { -1 } else { 1 };
    } else if !tz.is_empty() {
        return None;
    }
    // days_from_civil（Howard Hinnant 算法）：公历 → 距 1970-01-01 的天数
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let utc_sec = days * 86400 + hour * 3600 + minute * 60 + second - offset_sec;
    Some(utc_sec.saturating_mul(1000))
}

/// 把上游「套餐×模型」条目叠加成「模型」条目：同模型多套餐剩余/总量各自求和。
fn merge_plans_at(list: &[Value], now_ms: i64) -> Vec<QuotaPlan> {
    let mut acc: Vec<QuotaPlan> = Vec::new();
    for r in list {
        let model = r["resourceId"].as_str().unwrap_or("").trim();
        if model.is_empty() || !plan_enabled_at(r, now_ms) {
            continue;
        }
        let (balance, limit) = plan_amounts(r);
        if limit <= 0.0 {
            continue; // 没有购买量的空套餐
        }
        let expiry = plan_expiry(r);
        match acc.iter_mut().find(|p| p.model == model) {
            Some(p) => {
                p.balance += balance;
                p.limit += limit;
                p.plans += 1;
                p.expires_at = p.expires_at.max(expiry);
            }
            None => acc.push(QuotaPlan { model: model.to_string(), balance, limit, plans: 1, expires_at: expiry }),
        }
    }
    acc
}

fn merge_plans(list: &[Value]) -> Vec<QuotaPlan> {
    merge_plans_at(list, sdk::now())
}

/// 读额度清单：优先账号作用域缓存（宿主 TTL 60s），未命中再打管理面统计接口。
/// None 表示无管理面会话（KEY 登录 / 令牌缺失），无法判定。
fn quota_plans() -> Option<Vec<QuotaPlan>> {
    if let Ok(snapshot) = state::get(Scope::Account, QUOTA_CACHE_KEY, QUOTA_CACHE_SCHEMA) {
        if let Some(list) = snapshot.value["plans"].as_array() {
            let parsed: Vec<QuotaPlan> = list
                .iter()
                .filter_map(|p| {
                    let model = p["model"].as_str()?.to_string();
                    Some(QuotaPlan {
                        model,
                        balance: num(&p["balance"]),
                        limit: num(&p["limit"]),
                        plans: p["plans"].as_u64().unwrap_or(1) as usize,
                        expires_at: p["expiresAt"].as_i64().unwrap_or(0),
                    })
                })
                .collect();
            if !parsed.is_empty() {
                return Some(parsed);
            }
        }
    }
    let mut secret = sdk::account().ok()?["secret"].clone();
    if secret["login_kind"].as_str() == Some("key") {
        return None;
    }
    if secret["access_token"].as_str().unwrap_or("").is_empty() {
        return None;
    }
    let account_id = secret["account_id"].as_str().unwrap_or("").to_string();
    if account_id.is_empty() {
        return None;
    }
    let (records, _) = statistics_records(&mut secret, &account_id).ok()?;
    let acc = merge_plans(&records);
    let value = json!({
        "plans": acc.iter()
            .map(|p| json!({ "model": p.model, "balance": p.balance, "limit": p.limit, "plans": p.plans, "expiresAt": p.expires_at }))
            .collect::<Vec<_>>(),
        "at": sdk::now()
    });
    let revision = state::get(Scope::Account, QUOTA_CACHE_KEY, QUOTA_CACHE_SCHEMA)
        .map(|s| s.revision)
        .unwrap_or(0);
    let _ = state::compare_exchange(
        Scope::Account,
        QUOTA_CACHE_KEY,
        QUOTA_CACHE_SCHEMA,
        revision,
        value,
        QUOTA_CACHE_TTL_MS,
    );
    Some(acc)
}

/// 模型命中判定：允许请求名带后缀（如 `SCNet-Max-128k` → `SCNet-Max`），大小写不敏感。
fn quota_plan_hit<'a>(plans: &'a [QuotaPlan], model: &str) -> Option<&'a QuotaPlan> {
    let lower = model.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    plans.iter().find(|p| {
        let pm = p.model.to_ascii_lowercase();
        pm == lower || lower.starts_with(&pm)
    })
}

fn plan_available_text(plans: &[QuotaPlan]) -> String {
    if plans.is_empty() {
        return "暂无".to_string();
    }
    plans
        .iter()
        .map(|p| format!("{}(剩 {:.0})", p.model, p.balance))
        .collect::<Vec<_>>()
        .join(" / ")
}

/// 请求前预检（限制器核心）：模型不在免费额度清单 → 直接 402，不下发上游；
/// 在清单但余额为 0 → 直接 402「额度已用尽」。读不到明细（KEY 登录）时放行，交给 402 兜底。
pub(crate) fn preflight_quota(model: &str) -> Option<Error> {
    if model.trim().is_empty() {
        return None;
    }
    let plans = quota_plans()?;
    if plans.is_empty() {
        return None;
    }
    match quota_plan_hit(&plans, model) {
        None => Some(
            Error::http(
                402,
                format!(
                    "模型「{model}」不在本账号的免费额度范围｜当前有额度的模型：{}。请换用免费模型，或到超算互联网控制台为该模型开通额度。",
                    plan_available_text(&plans)
                ),
            )
            .with_code("quota_exhausted"),
        ),
        Some(p) if p.balance <= 0.0 => Some(
            Error::http(
                402,
                format!(
                    "模型「{model}」的免费额度已用尽（合计 {:.0} tokens 已用完，包含 {} 个套餐）｜额度重置或领取活动券后即可继续。",
                    p.limit,
                    p.plans
                ),
            )
            .with_code("quota_exhausted"),
        ),
        Some(_) => None,
    }
}

/// 402 精准归因：区分「该模型本来就没有免费额度」与「额度已用尽」。
pub(crate) fn quota_hint_error(model: &str, body: &Value) -> Error {
    let raw = text(body, &["msg", "message", "error_description"]);
    let raw = if raw.is_empty() {
        body["error"]["message"].as_str().unwrap_or("Insufficient Balance").to_string()
    } else { raw };
    match quota_plans() {
        Some(plans) if !model.is_empty() && quota_plan_hit(&plans, model).is_none() => {
            let avail = plan_available_text(&plans);
            Error::http(
                402,
                format!("{raw}｜模型「{model}」不在当前账号的免费额度范围内（有额度的模型：{avail}）。换用免费模型，或到控制台为该模型开通额度。"),
            )
            .with_code("quota_exhausted")
        }
        Some(_) => Error::http(
            402,
            format!("{raw}｜模型「{model}」的免费额度已用尽，等待额度重置或先领取活动券。"),
        )
        .with_code("quota_exhausted"),
        None => Error::http(
            402,
            format!("{raw}｜额度不足（KEY 登录读不到额度明细，请在超算互联网控制台核对该模型是否开通）。"),
        )
        .with_code("quota_exhausted"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_statistics_page_handles_paginated_records_and_string_total() {
        let data = json!({
            "records": [
                { "resourceId": "SCNet-Max", "balance": "100", "purchaseCount": "200" }
            ],
            "pages": "3",
            "totalBalance": "303673893"
        });
        let (records, official_total, has_records, pages) = parse_statistics_page(&data);
        assert!(has_records);
        assert_eq!(records.len(), 1);
        assert_eq!(pages, 3);
        assert_eq!(official_total, Some(303_673_893.0));

        let numeric_pages = json!({
            "records": [],
            "pages": 3,
            "totalBalance": 0
        });
        let (records, official_total, has_records, pages) = parse_statistics_page(&numeric_pages);
        assert!(has_records);
        assert!(records.is_empty());
        assert_eq!(pages, 3);
        assert_eq!(official_total, Some(0.0));
    }

    #[test]
    fn parse_statistics_page_handles_legacy_list_and_clamps_bounds() {
        let legacy = json!({
            "list": [
                { "resourceId": "GLM-5.3-Flash", "balance": 1000, "purchaseCount": 2000 }
            ],
            "totalBalance": 12345.0
        });
        let (records, official_total, has_records, pages) = parse_statistics_page(&legacy);
        assert!(!has_records);
        assert_eq!(records.len(), 1);
        assert_eq!(pages, 1);
        assert_eq!(official_total, Some(12_345.0));

        let clamped_high = json!({ "records": [], "pages": 999, "totalBalance": "-10" });
        let (_, official_total, has_records, pages) = parse_statistics_page(&clamped_high);
        assert!(has_records);
        assert_eq!(pages, 50);
        assert_eq!(official_total, None);

        let clamped_low = json!({ "records": [], "pages": 0, "totalBalance": "not-a-number" });
        let (_, official_total, has_records, pages) = parse_statistics_page(&clamped_low);
        assert!(has_records);
        assert_eq!(pages, 1);
        assert_eq!(official_total, None);
    }

    #[test]
    fn build_usage_response_stacks_filters_and_resolves_total_left() {
        let now_ms = parse_iso_ms("2026-12-29T12:00:00+08:00").unwrap();
        let records = vec![
            json!({
                "resourceId": "SCNet-Max",
                "balance": "1000",
                "purchaseCount": "2000",
                "status": "enable",
                "expireTime": "2027-01-05T23:59:59"
            }),
            json!({
                "resourceId": "SCNet-Max",
                "balance": 500,
                "purchaseCount": 1000,
                "status": "enable",
                "expireTime": "2027-01-10T23:59:59"
            }),
            json!({
                "resourceId": "DeepSeek-V4.1-Flash",
                "balance": "0",
                "purchaseCount": "5000",
                "status": "enable",
                "expireTime": "2027-01-13T23:59:59"
            }),
            json!({
                "resourceId": "Disabled-Model",
                "balance": "999",
                "purchaseCount": "999",
                "status": "disable",
                "expireTime": "2027-02-01T23:59:59"
            }),
            json!({
                "resourceId": "Expired-Model",
                "balance": "888",
                "purchaseCount": "888",
                "status": "enable",
                "expireTime": "2026-12-28T23:59:59"
            }),
        ];

        let with_official = build_usage_response(&records, num_opt(&json!("1500")), now_ms);
        assert_eq!(with_official["totalLeft"], json!(1500.0));
        let sources = with_official["quotaSources"].as_array().unwrap();
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0]["id"], json!("SCNet-Max"));
        assert_eq!(sources[0]["label"], json!("SCNet-Max（2 个套餐叠加）"));
        assert_eq!(sources[0]["remaining"], json!(1500.0));
        assert_eq!(sources[0]["total"], json!(3000.0));
        assert_eq!(sources[0]["expiresAt"], json!(parse_iso_ms("2027-01-10T23:59:59").unwrap()));
        assert_eq!(sources[1]["id"], json!("DeepSeek-V4.1-Flash"));
        assert_eq!(sources[1]["remaining"], json!(0.0));
        assert_eq!(sources[1]["total"], json!(5000.0));

        let fallback_total = build_usage_response(&records, None, now_ms);
        assert_eq!(fallback_total["totalLeft"], json!(1500.0));
        assert_eq!(fallback_total["windows"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn quota_plan_hit_matches_exact_case_insensitive_and_prefix() {
        let plans = vec![
            QuotaPlan {
                model: "SCNet-Max".into(),
                balance: 100.0,
                limit: 200.0,
                plans: 1,
                expires_at: 0,
            },
            QuotaPlan {
                model: "GLM-5.3-Flash".into(),
                balance: 0.0,
                limit: 500.0,
                plans: 1,
                expires_at: 0,
            },
        ];
        assert_eq!(quota_plan_hit(&plans, "SCNet-Max").unwrap().model, "SCNet-Max");
        assert_eq!(quota_plan_hit(&plans, " scnet-max-128k ").unwrap().model, "SCNet-Max");
        assert_eq!(quota_plan_hit(&plans, "glm-5.3-flash").unwrap().model, "GLM-5.3-Flash");
        assert!(quota_plan_hit(&plans, "").is_none());
        assert!(quota_plan_hit(&plans, "Unknown-Model").is_none());
    }
}
