//! Server-side `zstd`-compressed **Run** archive inspection (`#57`).
//!
//! Reads `<state_dir>/runs/<ulid>/` safely for the **Operator console** with strict
//! path-traversal validation and bounded `zstd` decompression so corrupted or
//! adversarial archives cannot exhaust host memory.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Hard cap on decompressed bytes read from any single Run archive file (32 MiB).
pub const MAX_DECOMPRESSED_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;

/// Default line count for `inspect_check_log_zst`.
pub const DEFAULT_CHECK_LOG_MAX_LINES: usize = 200;

/// Maximum line count allowed for `inspect_check_log_zst`.
pub const MAX_CHECK_LOG_LINES: usize = 1000;

/// Default card count for `inspect_transcript_zst`.
pub const DEFAULT_TRANSCRIPT_LIMIT: usize = 50;

/// Maximum card count allowed for `inspect_transcript_zst`.
pub const MAX_TRANSCRIPT_LIMIT: usize = 200;

/// Maximum UTF-8 character length per normalized transcript card body.
pub const MAX_TRANSCRIPT_CARD_CHARS: usize = 4096;

/// Errors returned when inspecting Run archives under `<state_dir>/runs/<ulid>/`.
#[derive(Debug, Error)]
pub enum ArchiveInspectError {
    #[error("invalid run ULID '{0}': must be non-empty ASCII alphanumeric")]
    InvalidRunUlid(String),

    #[error("run archive file not found: {0}")]
    NotFound(PathBuf),

    #[error("archive '{path}' exceeds max decompressed size of {max_bytes} bytes")]
    ExceedsMaxSize { path: PathBuf, max_bytes: usize },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON parse error in '{path}': {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
}

/// Existence and byte-size metadata for one file inside `<state_dir>/runs/<ulid>/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveFileInfo {
    pub exists: bool,
    pub size_bytes: Option<u64>,
}

/// Summary of persisted artifacts inside `<state_dir>/runs/<ulid>/`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunArchiveSummary {
    pub run_ulid: String,
    pub run_dir_exists: bool,
    pub check_log: ArchiveFileInfo,
    pub transcript: ArchiveFileInfo,
    pub proposal: ArchiveFileInfo,
    pub manifest_file: ArchiveFileInfo,
    pub manifest: Option<Value>,
    pub artifacts: Vec<String>,
}

/// Query parameters for bounded, filtered slices of `check.log.zst`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckLogSliceQuery {
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default = "default_start_line")]
    pub start_line: usize,
    #[serde(default = "default_max_lines")]
    pub max_lines: usize,
}

const fn default_start_line() -> usize {
    1
}

const fn default_max_lines() -> usize {
    DEFAULT_CHECK_LOG_MAX_LINES
}

impl Default for CheckLogSliceQuery {
    fn default() -> Self {
        Self {
            pattern: None,
            start_line: default_start_line(),
            max_lines: default_max_lines(),
        }
    }
}

/// One numbered line from a `check.log.zst` slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckLogLine {
    pub line_number: usize,
    pub text: String,
}

/// Paginated slice of `check.log.zst`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckLogSlice {
    pub run_ulid: String,
    pub total_lines: usize,
    pub matched_total: usize,
    pub start_line: usize,
    pub lines: Vec<CheckLogLine>,
    pub has_more: bool,
}

/// Normalized card category across `claude` and `agy` transcripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptCardKind {
    System,
    Assistant,
    ToolCall,
    ToolResult,
    Proposal,
}

/// Normalized, size-bounded event card extracted from a Run transcript or proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptCard {
    pub index: usize,
    pub kind: TranscriptCardKind,
    pub title: String,
    pub body: String,
    pub truncated: bool,
}

/// Paginated slice of normalized transcript cards for a Run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptSlice {
    pub run_ulid: String,
    pub total_cards: usize,
    pub offset: usize,
    pub limit: usize,
    pub cards: Vec<TranscriptCard>,
    pub has_more: bool,
}

/// Validate that `run_ulid` is a single safe ASCII-alphanumeric path component.
pub fn validate_run_ulid(run_ulid: &str) -> Result<(), ArchiveInspectError> {
    if run_ulid.is_empty()
        || run_ulid.len() > 64
        || !run_ulid.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(ArchiveInspectError::InvalidRunUlid(run_ulid.to_string()));
    }
    Ok(())
}

/// Resolve `<state_dir>/runs/<run_ulid>` after validating `run_ulid`.
pub fn safe_run_dir(state_dir: &Path, run_ulid: &str) -> Result<PathBuf, ArchiveInspectError> {
    validate_run_ulid(run_ulid)?;
    Ok(state_dir.join("runs").join(run_ulid))
}

/// Read up to `max_bytes` from an uncompressed file, failing with `ExceedsMaxSize` if larger.
pub fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, ArchiveInspectError> {
    let file = open_or_not_found(path)?;
    read_bounded_stream(file, path, max_bytes)
}

/// Decompress a `zstd` archive up to `max_bytes` using `zstd::Decoder::take(...)` to prevent OOM.
pub fn read_zstd_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, ArchiveInspectError> {
    let file = open_or_not_found(path)?;
    let decoder = zstd::Decoder::new(BufReader::new(file))?;
    read_bounded_stream(decoder, path, max_bytes)
}

fn open_or_not_found(path: &Path) -> Result<fs::File, ArchiveInspectError> {
    match fs::File::open(path) {
        Ok(f) => Ok(f),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Err(ArchiveInspectError::NotFound(path.to_path_buf()))
        }
        Err(err) => Err(ArchiveInspectError::Io(err)),
    }
}

fn read_bounded_stream<R: Read>(
    reader: R,
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, ArchiveInspectError> {
    let mut limited = reader.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    limited.read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(ArchiveInspectError::ExceedsMaxSize {
            path: path.to_path_buf(),
            max_bytes,
        });
    }
    Ok(out)
}

fn file_info(path: &Path) -> Result<ArchiveFileInfo, ArchiveInspectError> {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() => Ok(ArchiveFileInfo {
            exists: true,
            size_bytes: Some(meta.len()),
        }),
        Ok(_) => Ok(ArchiveFileInfo {
            exists: false,
            size_bytes: None,
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(ArchiveFileInfo {
            exists: false,
            size_bytes: None,
        }),
        Err(err) => Err(ArchiveInspectError::Io(err)),
    }
}

fn is_supported_image_extension(filename: &str) -> bool {
    let Some((_, ext)) = filename.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png" | "webp" | "jpg" | "jpeg" | "svg"
    )
}

/// Inspect file presence, byte sizes, parsed `manifest.json`, and staged image filenames under `runs/<ulid>/`.
pub fn inspect_run_archive_summary(
    state_dir: &Path,
    run_ulid: &str,
) -> Result<RunArchiveSummary, ArchiveInspectError> {
    let run_dir = safe_run_dir(state_dir, run_ulid)?;
    let run_dir_exists = run_dir.is_dir();

    let check_log_path = run_dir.join("check.log.zst");
    let transcript_path = run_dir.join("transcript.ndjson.zst");
    let proposal_path = run_dir.join("proposal.json");
    let manifest_path = run_dir.join("manifest.json");

    let check_log = file_info(&check_log_path)?;
    let transcript = file_info(&transcript_path)?;
    let proposal = file_info(&proposal_path)?;
    let manifest_file = file_info(&manifest_path)?;

    let manifest = if manifest_file.exists {
        let bytes = read_file_bounded(&manifest_path, MAX_DECOMPRESSED_ARCHIVE_BYTES)?;
        let parsed = serde_json::from_slice::<Value>(&bytes).map_err(|source| {
            ArchiveInspectError::Json {
                path: manifest_path.clone(),
                source,
            }
        })?;
        Some(parsed)
    } else {
        None
    };

    let mut artifacts = Vec::new();
    let artifacts_dir = run_dir.join("artifacts");
    if artifacts_dir.is_dir() {
        for entry in fs::read_dir(&artifacts_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && !name.starts_with('.')
                && is_supported_image_extension(name)
            {
                artifacts.push(name.to_string());
            }
        }
        artifacts.sort();
    }

    Ok(RunArchiveSummary {
        run_ulid: run_ulid.to_string(),
        run_dir_exists,
        check_log,
        transcript,
        proposal,
        manifest_file,
        manifest,
        artifacts,
    })
}

/// Decompress `runs/<ulid>/check.log.zst` and return a filtered, paginated line slice.
pub fn inspect_check_log_zst(
    state_dir: &Path,
    run_ulid: &str,
    query: &CheckLogSliceQuery,
) -> Result<CheckLogSlice, ArchiveInspectError> {
    let run_dir = safe_run_dir(state_dir, run_ulid)?;
    let path = run_dir.join("check.log.zst");
    let bytes = read_zstd_bounded(&path, MAX_DECOMPRESSED_ARCHIVE_BYTES)?;
    let text = String::from_utf8_lossy(&bytes);

    let start_line = query.start_line.max(1);
    let max_lines = query.max_lines.clamp(1, MAX_CHECK_LOG_LINES);
    let filter_pat = query
        .pattern
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut total_lines = 0usize;
    let mut matched_total = 0usize;
    let mut lines = Vec::new();
    let mut has_more = false;

    for (idx, line) in text.lines().enumerate() {
        total_lines = idx + 1;
        let line_number = idx + 1;
        if let Some(pat) = filter_pat
            && !matches_case_insensitive_pattern(line, pat)
        {
            continue;
        }
        matched_total += 1;
        if line_number < start_line {
            continue;
        }
        if lines.len() < max_lines {
            lines.push(CheckLogLine {
                line_number,
                text: line.to_string(),
            });
        } else {
            has_more = true;
        }
    }

    Ok(CheckLogSlice {
        run_ulid: run_ulid.to_string(),
        total_lines,
        matched_total,
        start_line,
        lines,
        has_more,
    })
}

/// Case-insensitive substring, `|` alternation, `.*` wildcard, and `^`/`$` anchor matcher.
fn matches_case_insensitive_pattern(line: &str, pattern: &str) -> bool {
    let line_lower = line.to_ascii_lowercase();
    pattern.split('|').any(|branch| {
        let mut pat = branch.trim().to_ascii_lowercase();
        if pat.is_empty() {
            return false;
        }
        let anchored_start = pat.starts_with('^');
        if anchored_start {
            pat.remove(0);
        }
        let anchored_end = pat.ends_with('$');
        if anchored_end {
            pat.pop();
        }
        if pat.is_empty() {
            return anchored_start && anchored_end && line_lower.is_empty();
        }
        match_wildcard_segments(&line_lower, &pat, anchored_start, anchored_end)
    })
}

fn match_wildcard_segments(
    haystack: &str,
    pattern: &str,
    anchored_start: bool,
    anchored_end: bool,
) -> bool {
    let parts: Vec<&str> = pattern.split(".*").collect();
    if parts.len() == 1 {
        let needle = parts[0];
        return match (anchored_start, anchored_end) {
            (true, true) => haystack == needle,
            (true, false) => haystack.starts_with(needle),
            (false, true) => haystack.ends_with(needle),
            (false, false) => haystack.contains(needle),
        };
    }

    let mut pos = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 && anchored_start {
            if !haystack[pos..].starts_with(part) {
                return false;
            }
            pos += part.len();
            continue;
        }
        let is_last = idx + 1 == parts.len();
        if is_last && anchored_end {
            return haystack[pos..].ends_with(part);
        }
        let Some(found) = haystack[pos..].find(part) else {
            return false;
        };
        pos += found + part.len();
    }
    if anchored_end && !parts.last().is_some_and(|p| p.is_empty()) {
        return true;
    }
    true
}

/// Decompress `runs/<ulid>/transcript.ndjson.zst` (plus optional `proposal.json`), tolerant-parse
/// both `claude` and `agy` `stream-json` NDJSON envelopes, and return a bounded card slice.
pub fn inspect_transcript_zst(
    state_dir: &Path,
    run_ulid: &str,
    offset: usize,
    limit: usize,
) -> Result<TranscriptSlice, ArchiveInspectError> {
    let run_dir = safe_run_dir(state_dir, run_ulid)?;
    let transcript_path = run_dir.join("transcript.ndjson.zst");
    let bytes = read_zstd_bounded(&transcript_path, MAX_DECOMPRESSED_ARCHIVE_BYTES)?;
    let ndjson = String::from_utf8_lossy(&bytes);

    let mut cards = parse_transcript_ndjson_cards(&ndjson);

    let proposal_path = run_dir.join("proposal.json");
    if proposal_path.is_file() {
        let proposal_bytes = read_file_bounded(&proposal_path, MAX_DECOMPRESSED_ARCHIVE_BYTES)?;
        let proposal_body = match serde_json::from_slice::<Value>(&proposal_bytes) {
            Ok(val) => serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()),
            Err(_) => String::from_utf8_lossy(&proposal_bytes).into_owned(),
        };
        push_card(
            &mut cards,
            TranscriptCardKind::Proposal,
            "Proposal".to_string(),
            &proposal_body,
        );
    }

    let total_cards = cards.len();
    let clamped_limit = limit.clamp(1, MAX_TRANSCRIPT_LIMIT);
    let end = offset.saturating_add(clamped_limit).min(total_cards);
    let sliced = if offset < total_cards {
        cards[offset..end].to_vec()
    } else {
        Vec::new()
    };
    let has_more = end < total_cards;

    Ok(TranscriptSlice {
        run_ulid: run_ulid.to_string(),
        total_cards,
        offset,
        limit: clamped_limit,
        cards: sliced,
        has_more,
    })
}

fn truncate_card_body(body: &str, max_chars: usize) -> (String, bool) {
    let mut iter = body.char_indices();
    if let Some((byte_idx, _)) = iter.nth(max_chars) {
        (body[..byte_idx].to_string(), true)
    } else {
        (body.to_string(), false)
    }
}

fn push_card(
    cards: &mut Vec<TranscriptCard>,
    kind: TranscriptCardKind,
    title: String,
    raw_body: &str,
) {
    let (body, truncated) = truncate_card_body(raw_body, MAX_TRANSCRIPT_CARD_CHARS);
    let index = cards.len();
    cards.push(TranscriptCard {
        index,
        kind,
        title,
        body,
        truncated,
    });
}

fn format_json_value(val: &Value) -> String {
    match val {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string()),
    }
}

fn parse_transcript_ndjson_cards(ndjson: &str) -> Vec<TranscriptCard> {
    let mut cards = Vec::new();
    let mut claude_tool_names: HashMap<String, String> = HashMap::new();
    let mut agy_emitted_tool_calls: BTreeSet<u64> = BTreeSet::new();
    let mut agy_response_step: Option<(Option<u64>, String)> = None;

    for raw_line in ndjson.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };

        if val.get("type").and_then(Value::as_str).is_some() {
            flush_agy_response_buffer(&mut cards, &mut agy_response_step);
            parse_claude_frame(&val, &mut cards, &mut claude_tool_names);
        } else if val.get("event").and_then(Value::as_str).is_some() {
            parse_agy_frame(
                &val,
                &mut cards,
                &mut agy_emitted_tool_calls,
                &mut agy_response_step,
            );
        }
    }

    flush_agy_response_buffer(&mut cards, &mut agy_response_step);
    cards
}

fn flush_agy_response_buffer(
    cards: &mut Vec<TranscriptCard>,
    pending: &mut Option<(Option<u64>, String)>,
) {
    if let Some((_, text)) = pending.take()
        && !text.is_empty()
    {
        push_card(
            cards,
            TranscriptCardKind::Assistant,
            "Assistant".to_string(),
            &text,
        );
    }
}

fn parse_claude_frame(
    val: &Value,
    cards: &mut Vec<TranscriptCard>,
    tool_names: &mut HashMap<String, String>,
) {
    let kind = val.get("type").and_then(Value::as_str).unwrap_or("");
    let subtype = val.get("subtype").and_then(Value::as_str);

    match (kind, subtype) {
        ("system", Some("init")) => {
            let mut parts = Vec::new();
            if let Some(model) = val.get("model").and_then(Value::as_str) {
                parts.push(format!("model: {model}"));
            }
            if let Some(session_id) = val.get("session_id").and_then(Value::as_str) {
                parts.push(format!("session: {session_id}"));
            }
            if let Some(version) = val.get("claude_code_version").and_then(Value::as_str) {
                parts.push(format!("version: {version}"));
            }
            push_card(
                cards,
                TranscriptCardKind::System,
                "Init".to_string(),
                &parts.join("\n"),
            );
        }
        ("system", Some("hook_response")) => {
            let exit_code = val.get("exit_code").and_then(Value::as_i64).unwrap_or(0);
            let stderr = val.get("stderr").and_then(Value::as_str).unwrap_or("");
            if exit_code != 0 || !stderr.trim().is_empty() {
                let hook_name = val
                    .get("hook_name")
                    .and_then(Value::as_str)
                    .unwrap_or("Hook");
                let body = if !stderr.trim().is_empty() {
                    stderr.to_string()
                } else {
                    format!("exit_code: {exit_code}")
                };
                push_card(
                    cards,
                    TranscriptCardKind::System,
                    hook_name.to_string(),
                    &body,
                );
            }
        }
        ("assistant", _) => {
            let Some(blocks) = val
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(Value::as_array)
            else {
                return;
            };
            for block in blocks {
                let block_type = block.get("type").and_then(Value::as_str).unwrap_or("");
                match block_type {
                    "text" => {
                        if let Some(text) = block.get("text").and_then(Value::as_str)
                            && !text.is_empty()
                        {
                            push_card(
                                cards,
                                TranscriptCardKind::Assistant,
                                "Assistant".to_string(),
                                text,
                            );
                        }
                    }
                    "thinking" => {
                        if let Some(thinking) = block.get("thinking").and_then(Value::as_str)
                            && !thinking.is_empty()
                        {
                            push_card(
                                cards,
                                TranscriptCardKind::Assistant,
                                "Thinking".to_string(),
                                thinking,
                            );
                        }
                    }
                    "tool_use" => {
                        let name = block
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("Tool")
                            .to_string();
                        if let Some(id) = block.get("id").and_then(Value::as_str) {
                            tool_names.insert(id.to_string(), name.clone());
                        }
                        let body = block.get("input").map(format_json_value).unwrap_or_default();
                        push_card(cards, TranscriptCardKind::ToolCall, name, &body);
                    }
                    _ => {}
                }
            }
        }
        ("user", _) => {
            let content = val.get("message").and_then(|m| m.get("content"));
            let mut emitted_from_content = false;
            if let Some(Value::Array(blocks)) = content {
                for block in blocks {
                    if block.get("type").and_then(Value::as_str) == Some("tool_result") {
                        emitted_from_content = true;
                        let tool_use_id = block.get("tool_use_id").and_then(Value::as_str);
                        let title = tool_use_id
                            .and_then(|id| tool_names.get(id).cloned())
                            .unwrap_or_else(|| "ToolResult".to_string());
                        let body = block
                            .get("content")
                            .map(format_json_value)
                            .filter(|s| !s.is_empty())
                            .or_else(|| val.get("tool_use_result").map(format_json_value))
                            .unwrap_or_default();
                        push_card(cards, TranscriptCardKind::ToolResult, title, &body);
                    }
                }
            } else if let Some(Value::String(text)) = content
                && !text.is_empty()
            {
                emitted_from_content = true;
                push_card(
                    cards,
                    TranscriptCardKind::System,
                    "User".to_string(),
                    text,
                );
            }

            if !emitted_from_content && let Some(tur) = val.get("tool_use_result") {
                let body = format_json_value(tur);
                if !body.is_empty() {
                    push_card(
                        cards,
                        TranscriptCardKind::ToolResult,
                        "ToolResult".to_string(),
                        &body,
                    );
                }
            }
        }
        ("rate_limit_event", _) => {
            if let Some(info) = val.get("rate_limit_info")
                && info.get("status").and_then(Value::as_str) == Some("rejected")
            {
                push_card(
                    cards,
                    TranscriptCardKind::System,
                    "Rate Limit".to_string(),
                    &format_json_value(info),
                );
            }
        }
        ("result", _) => {
            let is_error = val.get("is_error").and_then(Value::as_bool).unwrap_or(false);
            let title = if is_error {
                "Result (error)".to_string()
            } else {
                "Result".to_string()
            };
            let body = val
                .get("result")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| val.get("terminal_reason").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_else(|| subtype.unwrap_or("completed").to_string());
            push_card(cards, TranscriptCardKind::System, title, &body);
        }
        _ => {}
    }
}

fn parse_agy_frame(
    val: &Value,
    cards: &mut Vec<TranscriptCard>,
    emitted_tool_calls: &mut BTreeSet<u64>,
    response_buf: &mut Option<(Option<u64>, String)>,
) {
    let event = val.get("event").and_then(Value::as_str).unwrap_or("");
    match event {
        "init" => {
            flush_agy_response_buffer(cards, response_buf);
            let mut parts = Vec::new();
            if let Some(model) = val
                .get("init")
                .and_then(|i| i.get("model"))
                .and_then(Value::as_str)
            {
                parts.push(format!("model: {model}"));
            }
            if let Some(conv_id) = val.get("conversation_id").and_then(Value::as_str) {
                parts.push(format!("conversation_id: {conv_id}"));
            }
            if let Some(mode) = val
                .get("init")
                .and_then(|i| i.get("permission_mode"))
                .and_then(Value::as_str)
            {
                parts.push(format!("permission_mode: {mode}"));
            }
            push_card(
                cards,
                TranscriptCardKind::System,
                "Init".to_string(),
                &parts.join("\n"),
            );
        }
        "step_update" => {
            let Some(step) = val.get("step_update") else {
                return;
            };
            let step_type = step.get("step_type").and_then(Value::as_str).unwrap_or("");
            let state = step.get("state").and_then(Value::as_str).unwrap_or("");
            let step_index = step.get("step_index").and_then(Value::as_u64);

            match step_type {
                "agent_response" => {
                    let delta = step
                        .get("text_delta")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    match response_buf {
                        Some((prev_idx, acc)) if *prev_idx == step_index => {
                            acc.push_str(delta);
                        }
                        _ => {
                            flush_agy_response_buffer(cards, response_buf);
                            *response_buf = Some((step_index, delta.to_string()));
                        }
                    }
                    if state == "DONE" {
                        flush_agy_response_buffer(cards, response_buf);
                    }
                }
                "tool" => {
                    flush_agy_response_buffer(cards, response_buf);
                    let tool_name = step
                        .get("tool_name")
                        .and_then(Value::as_str)
                        .unwrap_or("Tool")
                        .to_string();
                    let tool_info = step.get("tool_info");

                    let should_emit_call = match step_index {
                        Some(idx) => emitted_tool_calls.insert(idx),
                        None => state != "DONE",
                    };
                    if should_emit_call {
                        let params_body = tool_info
                            .and_then(|ti| ti.get("parameters"))
                            .map(format_json_value)
                            .unwrap_or_default();
                        push_card(
                            cards,
                            TranscriptCardKind::ToolCall,
                            tool_name.clone(),
                            &params_body,
                        );
                    }

                    if state == "DONE"
                        && let Some(output) = tool_info.and_then(|ti| ti.get("output"))
                    {
                        push_card(
                            cards,
                            TranscriptCardKind::ToolResult,
                            tool_name,
                            &format_json_value(output),
                        );
                    }
                }
                _ => {}
            }
        }
        "result" => {
            flush_agy_response_buffer(cards, response_buf);
            let Some(res) = val.get("result") else {
                return;
            };
            let status = res
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN");
            let body = res
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    res.get("response")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or(status);
            let title = if status.eq_ignore_ascii_case("SUCCESS") {
                "Result".to_string()
            } else {
                format!("Result ({status})")
            };
            push_card(cards, TranscriptCardKind::System, title, body);
        }
        _ => {}
    }
}
