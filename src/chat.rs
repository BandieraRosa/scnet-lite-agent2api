//! 对话流式转发（支持 gzip/deflate/br 解压与 JSON 响应回退）。

use crate::account::ensure;
use crate::errors::http_error;
use crate::usage::{preflight_quota, quota_hint_error};
use crate::util::{decode_bytes, error_event, header, join_url, llm_headers, redact};
use crate::{LLM_BASE, MAX_STREAM_BYTES};
use agent2api_wasm_sdk::{self as sdk, http, json, sse::SseDecoder, Error, Result, Value};
use std::io::Read;

struct ChunkFeed { buf: Vec<u8>, pos: usize, eof: bool }

impl ChunkFeed {
    fn push(&mut self, chunk: &[u8]) {
        if self.pos >= self.buf.len() { self.buf.clear(); self.pos = 0; }
        else if self.pos >= 64 * 1024 { self.buf.drain(..self.pos); self.pos = 0; }
        self.buf.extend_from_slice(chunk);
    }
}

impl Read for ChunkFeed {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.buf.len() {
            if self.eof { return Ok(0); }
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

enum BodyStream {
    Plain(ChunkFeed),
    Gzip(flate2::read::GzDecoder<ChunkFeed>),
    Deflate(flate2::read::ZlibDecoder<ChunkFeed>),
    Br(brotli::Decompressor<ChunkFeed>),
}

impl BodyStream {
    fn new(enc: &str) -> Self {
        let feed = ChunkFeed { buf: Vec::new(), pos: 0, eof: false };
        if enc.contains("gzip") { Self::Gzip(flate2::read::GzDecoder::new(feed)) }
        else if enc.contains("deflate") { Self::Deflate(flate2::read::ZlibDecoder::new(feed)) }
        else if enc.contains("br") { Self::Br(brotli::Decompressor::new(feed, 4096)) }
        else { Self::Plain(feed) }
    }
    fn feed(&mut self) -> &mut ChunkFeed {
        match self { Self::Plain(f) => f, Self::Gzip(d) => d.get_mut(), Self::Deflate(d) => d.get_mut(), Self::Br(d) => d.get_mut() }
    }
    fn pull(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        match self { Self::Plain(f) => f.read(out), Self::Gzip(d) => d.read(out), Self::Deflate(d) => d.read(out), Self::Br(d) => d.read(out) }
    }
}

#[derive(Default)]
struct Output { pending: Vec<u8>, started: bool, finish: bool, done: bool }

impl Output {
    fn emit(&mut self, bytes: &[u8], useful: bool) -> Result<()> {
        if self.started { return sdk::stream_bytes(bytes); }
        if self.pending.len().saturating_add(bytes.len()) > 256 * 1024 {
            return Err(Error::http(502, "SCNet 持续返回空事件，没有有效回答"));
        }
        self.pending.extend_from_slice(bytes);
        if useful {
            sdk::stream_head(200)?;
            self.started = true;
            sdk::stream_bytes(&self.pending)?;
            self.pending.clear();
        }
        Ok(())
    }

    fn event(&mut self, raw: &str) -> Result<()> {
        if self.done { return Ok(()); }
        if raw.trim() == "[DONE]" {
            if !self.finish { return Err(Error::http(502, "SCNet 流提前结束，缺少 finish_reason")); }
            self.emit(b"data: [DONE]\n\n", true)?;
            self.done = true;
            return Ok(());
        }
        let value: Value = serde_json::from_str(raw)
            .map_err(|_| Error::http(502, "SCNet 流事件不是有效 JSON"))?;
        if value.get("error").is_some_and(|e| !e.is_null()) { return Err(http_error(200, &value)); }
        let mut useful = false;
        if let Some(choices) = value["choices"].as_array() {
            for choice in choices {
                if choice["finish_reason"].as_str().is_some_and(|r| !r.is_empty()) { self.finish = true; useful = true; }
                for key in ["content", "reasoning_content", "reasoning"] {
                    if choice["delta"][key].as_str().is_some_and(|t| !t.is_empty()) { useful = true; }
                }
                if choice["delta"]["tool_calls"].as_array().is_some_and(|c| !c.is_empty()) { useful = true; }
            }
        }
        if self.finish && value.get("usage").is_some_and(|u| !u.is_null()) { useful = true; }
        self.emit(format!("data: {raw}\n\n").as_bytes(), useful)
    }

    fn can_synthesize_done(&self) -> bool {
        self.finish && !self.done
    }

    fn fail(&self, error: &Error) -> Result<()> {
        if self.started { sdk::stream_event(&error_event(error))?; }
        Ok(())
    }
}

fn relay_json_chunks(v: &Value) -> Result<(Value, Value)> {
    if v.get("error").is_some_and(|e| !e.is_null()) {
        return Err(http_error(502, v));
    }
    let choice = &v["choices"][0];
    let message = &choice["message"];
    let base = json!({ "id": v["id"].as_str().unwrap_or("chatcmpl-scnet"),
        "object": "chat.completion.chunk", "created": v["created"], "model": v["model"] });
    let mut delta = json!({ "role": "assistant" });
    if let Some(content) = message["content"].as_str() {
        delta["content"] = json!(content);
    } else if !message["tool_calls"].is_array() {
        delta["content"] = json!("");
    }
    if let Some(reasoning) = message["reasoning_content"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| message["reasoning"].as_str().filter(|s| !s.is_empty()))
    {
        delta["reasoning_content"] = json!(reasoning);
    }
    if let Some(tool_calls) = message["tool_calls"].as_array().filter(|a| !a.is_empty()) {
        delta["tool_calls"] = json!(tool_calls);
    }
    let mut first = base.clone();
    first["choices"] = json!([{ "index": 0, "delta": delta, "finish_reason": null }]);
    let mut last = base;
    last["choices"] = json!([{ "index": 0, "delta": {},
        "finish_reason": choice["finish_reason"].as_str().unwrap_or("stop") }]);
    if let Some(usage) = v.get("usage").filter(|u| !u.is_null()) {
        last["usage"] = usage.clone();
    }
    Ok((first, last))
}

fn relay_json(v: Value) -> Result<()> {
    let (first, last) = relay_json_chunks(&v)?;
    sdk::stream_head(200)?;
    sdk::stream_event(&first)?;
    sdk::stream_event(&last)?;
    sdk::stream_bytes(b"data: [DONE]\n\n")?;
    Ok(())
}

fn parse_error_body(headers: &Value, raw: Vec<u8>) -> Value {
    let bytes = decode_bytes(headers, raw.clone()).unwrap_or(raw);
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
}

pub(crate) fn conversation(params: &mut Value) -> Result<()> {
    let account_before = sdk::account()?;
    let cached_key = account_before["secret"]["api_key"].as_str().unwrap_or("").to_string();
    let key = match ensure(false) {
        Ok(key) => key,
        // 会话续期暂时性失败（超时/5xx/限流）不应阻断已有 API Key 的对话，也不该把账号标成需重登。
        Err(e) if e.code.as_deref() != Some("login_required") && !cached_key.is_empty() => cached_key,
        Err(e) => return Err(e),
    };
    let secret = sdk::account()?["secret"].clone();
    let protected = vec![
        key.clone(),
        secret["access_token"].as_str().unwrap_or("").to_string(),
    ];
    let mut body = sdk::take_body(params).unwrap_or_else(|| json!({}));
    body["stream"] = json!(true);
    if body.get("stream_options").is_none_or(Value::is_null) {
        body["stream_options"] = json!({ "include_usage": true });
    } else if let Some(options) = body["stream_options"].as_object_mut() {
        options.insert("include_usage".into(), json!(true));
    }
    let url = join_url(LLM_BASE, "/chat/completions");
    // 请求前额度预检：模型没有免费额度 / 额度已用尽时直接拒绝，不消耗上游调用。
    if let Some(model) = body["model"].as_str() {
        if let Some(error) = preflight_quota(model) {
            return Err(redact(error, &protected));
        }
    }
    let mut response = http::open_timeout("POST", &url, llm_headers(&key, "text/event-stream"), Some(&body), 600_000)
        .map_err(|e| redact(e, &protected))?;
    if !(200..300).contains(&response.status) {
        let status = response.status;
        let headers = response.headers.clone();
        let raw_bytes = response.bytes(1024 * 1024).unwrap_or_default();
        let v = parse_error_body(&headers, raw_bytes);
        if status == 402 {
            let model = body["model"].as_str().unwrap_or("").to_string();
            return Err(redact(quota_hint_error(&model, &v), &protected));
        }
        return Err(redact(http_error(status, &v), &protected));
    }
    let content_type = header(&response.headers, "content-type").to_ascii_lowercase();
    if content_type.contains("text/html") {
        return Err(Error::http(502, "SCNet 返回了网页而不是模型回答").with_code("protocol_error"));
    }
    if content_type.contains("application/json") {
        let headers = response.headers.clone();
        let bytes = response.bytes(4 * 1024 * 1024).map_err(|e| redact(e, &protected))?;
        let bytes = decode_bytes(&headers, bytes).map_err(|e| redact(e, &protected))?;
        let v: Value = serde_json::from_slice(&bytes)
            .map_err(|_| Error::http(502, "SCNet 上游响应不是有效 JSON"))?;
        return relay_json(v).map_err(|e| redact(e, &protected));
    }
    let mut output = Output::default();
    let mut decoder = SseDecoder::default();
    let mut total = 0usize;
    let enc = header(&response.headers, "content-encoding").to_ascii_lowercase();
    let mut body = BodyStream::new(&enc);
    let mut chunk_out = [0u8; 64 * 1024];
    let result = (|| -> Result<()> {
        loop {
            loop {
                match body.pull(&mut chunk_out) {
                    Ok(0) => {
                        if output.done { return Ok(()); }
                        if output.can_synthesize_done() {
                            output.emit(b"data: [DONE]\n\n", true)?;
                            output.done = true;
                            return Ok(());
                        }
                        return Err(Error::http(502, "SCNet 上游流提前中断，没有完整结束标记")
                            .with_code("scnet_stream_incomplete"));
                    }
                    Ok(n) => {
                        total = total.saturating_add(n);
                        if total > MAX_STREAM_BYTES {
                            return Err(Error::http(502, "SCNet 单次回答超过 64 MiB 限制"));
                        }
                        for raw in decoder.push(&chunk_out[..n])? {
                            output.event(&raw)?;
                            if output.done { return Ok(()); }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(Error::http(502, format!("SCNet 响应解码失败：{e}"))),
                }
            }
            match response.read().map_err(|e| redact(e, &protected))? {
                Some(bytes) => body.feed().push(&bytes),
                None => body.feed().eof = true,
            }
        }
    })();
    match result {
        Ok(()) => Ok(()),
        Err(mut error) => {
            error = redact(error, &protected);
            if error.status.is_none() { error.status = Some(502); }
            if output.started && !output.done { let _ = output.fail(&error); }
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_error_body, relay_json_chunks, Output};
    use agent2api_wasm_sdk::json;
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    #[test]
    fn relay_json_chunks_preserves_reasoning_tool_calls_and_usage() {
        let resp = json!({
            "id": "chatcmpl-1",
            "created": 123,
            "model": "SCNet-Max",
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": null,
                    "reasoning": "thinking step",
                    "tool_calls": [{ "id": "tc1", "type": "function", "function": { "name": "ping", "arguments": "{}" } }]
                }
            }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
        });
        let (first, last) = relay_json_chunks(&resp).unwrap();
        assert_eq!(first["choices"][0]["delta"]["reasoning_content"], "thinking step");
        assert_eq!(first["choices"][0]["delta"]["tool_calls"][0]["id"], "tc1");
        assert!(first["choices"][0]["delta"].get("content").is_none());
        assert_eq!(last["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(last["usage"]["total_tokens"], 15);
    }

    #[test]
    fn parse_error_body_decodes_gzip_for_403_quota_classification() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(br#"{"error":{"message":"insufficient quota"}}"#).unwrap();
        let gz = enc.finish().unwrap();
        let v = parse_error_body(&json!({ "Content-Encoding": "gzip" }), gz);
        assert_eq!(crate::errors::classify(403, &v)["kind"], "quota_limited");
    }

    #[test]
    fn parse_error_body_falls_back_on_corrupt_gzip_and_plain_text() {
        let corrupt = vec![0x1f, 0x8b, 0x08, 0x00, 0xff];
        let v_corrupt = parse_error_body(&json!({ "content-encoding": "gzip" }), corrupt);
        assert!(v_corrupt.is_string());

        let v_plain = parse_error_body(&json!({}), b"quota exceeded".to_vec());
        assert_eq!(v_plain, json!("quota exceeded"));
    }

    #[test]
    fn output_can_synthesize_done_requires_finish_without_done() {
        let mut output = Output::default();
        assert!(!output.can_synthesize_done());
        output.finish = true;
        assert!(output.can_synthesize_done());
        output.done = true;
        assert!(!output.can_synthesize_done());
    }
}
