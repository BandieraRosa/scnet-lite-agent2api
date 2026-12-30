//! 模型目录查询与刷新。

use crate::account::ensure;
use crate::util::{decode_bytes, join_url, llm_headers};
use crate::LLM_BASE;
use agent2api_wasm_sdk::{self as sdk, http, json, Result, Value};

pub(crate) fn models_list() -> Result<Value> {
    let cached = sdk::catalog::cached().unwrap_or(Value::Null);
    if cached.is_array() && !cached.as_array().unwrap().is_empty() {
        return Ok(cached);
    }
    models_refresh()
}

pub(crate) fn models_refresh() -> Result<Value> {
    let key = ensure(false)?;
    let resp = http::open_raw_timeout("GET", &join_url(LLM_BASE, "/models"),
        llm_headers(&key, "application/json"), None, 30_000)?;
    let status = resp.status;
    if !(200..300).contains(&status) {
        return Ok(sdk::catalog::failed(&format!("SCNet 模型目录 HTTP {status}")));
    }
    let headers = resp.headers.clone();
    let bytes = decode_bytes(&headers, resp.bytes(4 * 1024 * 1024)?)?;
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let models: Vec<Value> = v["data"].as_array().map(|list| list.iter().filter_map(|m| {
        let id = m["id"].as_str()?;
        Some(json!({ "id": id, "name": m["name"].as_str().unwrap_or(id),
            "context_length": m["context_length"].as_i64().unwrap_or(128000),
            "supportsToolCall": true, "supportsReasoning": true, "supportsImages": false }))
    }).collect()).unwrap_or_default();
    if models.is_empty() { return Ok(sdk::catalog::failed("SCNet 模型目录为空")); }
    Ok(sdk::catalog::refreshed(models))
}
