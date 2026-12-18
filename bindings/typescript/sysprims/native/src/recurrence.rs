// SPDX-License-Identifier: MIT OR Apache-2.0

//! Node-API bindings for `sysprims-recurrence` (`contract: recurrence/v0`).

use std::num::NonZeroU32;

use napi::bindgen_prelude::Buffer;
use napi_derive::napi;
use sysprims_recurrence::{
    tzdb_version, Instant as RecurrenceInstant, QueryError, RecurrenceRule, Refusal, CONTRACT,
    CORPUS_DIGEST,
};

#[napi(object)]
pub struct SysprimsRecurrenceParseResult {
    pub ok: bool,
    pub error_reason: Option<String>,
    pub error_detail: Option<String>,
    pub dtstart: Option<String>,
    pub tzid: Option<String>,
    pub freq: Option<String>,
    pub canonical_json: Option<Buffer>,
    pub digest: Option<String>,
    pub lines: Option<Vec<String>>,
}

#[napi(object)]
pub struct SysprimsRecurrenceExpandResult {
    pub ok: bool,
    pub error_kind: Option<String>,
    pub error_message: Option<String>,
    pub occurrences: Option<Vec<String>>,
}

#[napi(object)]
pub struct SysprimsRecurrenceNextResult {
    pub ok: bool,
    pub error_kind: Option<String>,
    pub error_message: Option<String>,
    pub occurrence: Option<String>,
}

fn ok_rule(rule: RecurrenceRule) -> SysprimsRecurrenceParseResult {
    let dtstart = rule.dtstart().to_string();
    let tzid = rule.tzid().to_string();
    let freq = rule.freq().as_str().to_string();
    let canonical = rule.to_canonical_json();
    let digest = rule.digest();
    let lines = rule.to_text();
    SysprimsRecurrenceParseResult {
        ok: true,
        error_reason: None,
        error_detail: None,
        dtstart: Some(dtstart),
        tzid: Some(tzid),
        freq: Some(freq),
        canonical_json: Some(Buffer::from(canonical)),
        digest: Some(digest),
        lines: Some(lines),
    }
}

fn err_refusal(err: Refusal) -> SysprimsRecurrenceParseResult {
    SysprimsRecurrenceParseResult {
        ok: false,
        error_reason: Some(err.reason().as_str().to_string()),
        error_detail: Some(err.detail().to_string()),
        dtstart: None,
        tzid: None,
        freq: None,
        canonical_json: None,
        digest: None,
        lines: None,
    }
}

fn query_error_kind(err: &QueryError) -> &'static str {
    match err {
        QueryError::ReversedRange => "reversed_range",
        QueryError::SearchLimitExceeded => "search_limit_exceeded",
        _ => "query_error",
    }
}

fn parse_instant(value: &str, name: &str) -> Result<RecurrenceInstant, String> {
    RecurrenceInstant::parse(value).ok_or_else(|| {
        format!(
            "{name} must be a canonical UTC timestamp YYYY-MM-DDTHH:MM:SSZ in years 0001..=9999"
        )
    })
}

#[napi]
pub fn sysprims_recurrence_contract() -> String {
    CONTRACT.to_string()
}

#[napi]
pub fn sysprims_recurrence_corpus_digest() -> String {
    CORPUS_DIGEST.to_string()
}

#[napi]
pub fn sysprims_tzdb_version() -> String {
    tzdb_version().to_string()
}

#[napi]
pub fn sysprims_recurrence_from_json(data: Buffer) -> SysprimsRecurrenceParseResult {
    match RecurrenceRule::from_json(data.as_ref()) {
        Ok(rule) => ok_rule(rule),
        Err(err) => err_refusal(err),
    }
}

#[napi]
pub fn sysprims_recurrence_from_document_json(data: Buffer) -> SysprimsRecurrenceParseResult {
    match RecurrenceRule::from_document_json(data.as_ref()) {
        Ok(rule) => ok_rule(rule),
        Err(err) => err_refusal(err),
    }
}

#[napi]
pub fn sysprims_recurrence_from_text(lines: Vec<String>) -> SysprimsRecurrenceParseResult {
    match RecurrenceRule::from_text(&lines) {
        Ok(rule) => ok_rule(rule),
        Err(err) => err_refusal(err),
    }
}

#[napi]
pub fn sysprims_recurrence_expand(
    canonical_json: Buffer,
    from_utc: String,
    to_utc: String,
    limit: f64,
) -> SysprimsRecurrenceExpandResult {
    let from_inst = match parse_instant(&from_utc, "fromUtc") {
        Ok(v) => v,
        Err(msg) => {
            return SysprimsRecurrenceExpandResult {
                ok: false,
                error_kind: Some("invalid_argument".to_string()),
                error_message: Some(msg),
                occurrences: None,
            }
        }
    };
    let to_inst = match parse_instant(&to_utc, "toUtc") {
        Ok(v) => v,
        Err(msg) => {
            return SysprimsRecurrenceExpandResult {
                ok: false,
                error_kind: Some("invalid_argument".to_string()),
                error_message: Some(msg),
                occurrences: None,
            }
        }
    };
    if !limit.is_finite() || limit.fract() != 0.0 || limit < 1.0 || limit > f64::from(u32::MAX) {
        return SysprimsRecurrenceExpandResult {
            ok: false,
            error_kind: Some("invalid_argument".to_string()),
            error_message: Some(format!(
                "limit must be an integer between 1 and {}",
                u32::MAX
            )),
            occurrences: None,
        };
    }
    let Some(non_zero) = NonZeroU32::new(limit as u32) else {
        return SysprimsRecurrenceExpandResult {
            ok: false,
            error_kind: Some("invalid_argument".to_string()),
            error_message: Some("limit must be >= 1".to_string()),
            occurrences: None,
        };
    };
    let rule = match RecurrenceRule::from_json(canonical_json.as_ref()) {
        Ok(r) => r,
        Err(err) => {
            return SysprimsRecurrenceExpandResult {
                ok: false,
                error_kind: Some("invalid_argument".to_string()),
                error_message: Some(format!("invalid canonical rule: {err}")),
                occurrences: None,
            }
        }
    };
    match rule.expand(from_inst, to_inst, non_zero) {
        Ok(items) => SysprimsRecurrenceExpandResult {
            ok: true,
            error_kind: None,
            error_message: None,
            occurrences: Some(items.into_iter().map(|i| i.to_string()).collect()),
        },
        Err(err) => SysprimsRecurrenceExpandResult {
            ok: false,
            error_kind: Some(query_error_kind(&err).to_string()),
            error_message: Some(err.to_string()),
            occurrences: None,
        },
    }
}

#[napi]
pub fn sysprims_recurrence_next_after(
    canonical_json: Buffer,
    after_utc: String,
) -> SysprimsRecurrenceNextResult {
    let after_inst = match parse_instant(&after_utc, "afterUtc") {
        Ok(v) => v,
        Err(msg) => {
            return SysprimsRecurrenceNextResult {
                ok: false,
                error_kind: Some("invalid_argument".to_string()),
                error_message: Some(msg),
                occurrence: None,
            }
        }
    };
    let rule = match RecurrenceRule::from_json(canonical_json.as_ref()) {
        Ok(r) => r,
        Err(err) => {
            return SysprimsRecurrenceNextResult {
                ok: false,
                error_kind: Some("invalid_argument".to_string()),
                error_message: Some(format!("invalid canonical rule: {err}")),
                occurrence: None,
            }
        }
    };
    match rule.next_after(after_inst) {
        Ok(opt) => SysprimsRecurrenceNextResult {
            ok: true,
            error_kind: None,
            error_message: None,
            occurrence: opt.map(|i| i.to_string()),
        },
        Err(err) => SysprimsRecurrenceNextResult {
            ok: false,
            error_kind: Some(query_error_kind(&err).to_string()),
            error_message: Some(err.to_string()),
            occurrence: None,
        },
    }
}
