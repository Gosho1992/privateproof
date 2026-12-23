//! Pure logic for the PrivateProof vault: record validation, caller rules and
//! the three predicates. Nothing here touches the host, so it all runs under
//! `cargo test`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use serde::{Deserialize, Serialize};

pub const VAULT_MAP_TAIL: &str = "vault";

/// Confirmed contract + invoice fields. Amounts and dates live only inside the
/// enclave; the predicates answer with booleans and a coarse bucket, never a
/// value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultRecord {
    pub invoice: Invoice,
    pub contract_terms: ContractTerms,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invoice {
    pub reference: String,
    /// Optional: the UI treats the amount as optional. Absent = not recorded;
    /// no value is ever fabricated. The predicates never read it.
    pub amount_cents: Option<u64>,
    pub currency: Option<String>,
    pub due_on: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractTerms {
    pub late_fee_clause: bool,
    /// Optional: absent means no grace period was confirmed, treated as 0
    /// (the fee applies once the invoice is overdue).
    pub grace_days: Option<u32>,
}

/// Each predicate is a question. Only the predicates present are answered.
/// The flags accept only `true`: leave a predicate out rather than send `false`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    pub is_overdue: Option<bool>,
    pub days_late_bucket: Option<bool>,
    pub late_fee_clause_applies: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckInput {
    pub rules: Rules,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    NoCallingUser,
    DelegatedCallerNotAllowed,
    InvalidInput(String),
    InvalidRecord(String),
    InvalidRules(String),
    NoRecord,
    CorruptRecord,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCallingUser => f.write_str("no calling user: call this contract through an authenticated T3N session"),
            Self::DelegatedCallerNotAllowed => f.write_str("only the customer can do this for themselves; an agent cannot"),
            Self::InvalidInput(e) => write!(f, "invalid input: {e}"),
            Self::InvalidRecord(e) => write!(f, "invalid record: {e}"),
            Self::InvalidRules(e) => write!(f, "invalid rules: {e}"),
            Self::NoRecord => f.write_str("no record stored for this customer"),
            Self::CorruptRecord => f.write_str("stored record could not be read"),
        }
    }
}

/// `store` and `forget`: only the customer, acting for themselves. The record
/// key is their own DID, so nobody can write or delete another customer's row.
pub fn self_only_key(calling_user: Option<&[u8]>, is_delegated: bool) -> Result<Vec<u8>, VaultError> {
    let user = calling_user.ok_or(VaultError::NoCallingUser)?;
    if is_delegated {
        return Err(VaultError::DelegatedCallerNotAllowed);
    }
    Ok(record_key(user))
}

/// `check`: the customer, or an agent they granted. On a delegated call the
/// host sets `calling-user-did` to the customer (`pii_did`), so the agent can
/// only ever reach the record of whoever granted it.
pub fn subject_key(calling_user: Option<&[u8]>) -> Result<Vec<u8>, VaultError> {
    calling_user.map(record_key).ok_or(VaultError::NoCallingUser)
}

pub fn record_key(did: &[u8]) -> Vec<u8> {
    hex::encode(did).into_bytes()
}

pub fn parse_record(bytes: &[u8]) -> Result<VaultRecord, VaultError> {
    // serde's message can quote the offending value, so it is not passed on.
    let record: VaultRecord = serde_json::from_slice(bytes)
        .map_err(|e| VaultError::InvalidRecord(format!("not a vault record (line {}, column {})", e.line(), e.column())))?;
    validate_record(&record)?;
    Ok(record)
}

fn validate_record(r: &VaultRecord) -> Result<(), VaultError> {
    let bad = |field: &str, why: &str| Err(VaultError::InvalidRecord(format!("{field}: {why}")));
    if r.invoice.reference.trim().is_empty() {
        return bad("invoice.reference", "must not be empty");
    }
    if let Some(currency) = &r.invoice.currency {
        if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return bad("invoice.currency", "must be a three-letter ISO 4217 code, e.g. GBP");
        }
    }
    if parse_date(&r.invoice.due_on).is_none() {
        return bad("invoice.due_on", "must be a date in YYYY-MM-DD form");
    }
    Ok(())
}

pub fn parse_rules(bytes: &[u8]) -> Result<Rules, VaultError> {
    let input: CheckInput = serde_json::from_slice(bytes).map_err(|e| VaultError::InvalidInput(e.to_string()))?;
    let r = &input.rules;
    for (name, flag) in [
        ("is_overdue", r.is_overdue),
        ("days_late_bucket", r.days_late_bucket),
        ("late_fee_clause_applies", r.late_fee_clause_applies),
    ] {
        if flag == Some(false) {
            return Err(VaultError::InvalidRules(format!("{name} accepts only true; leave it out to skip it")));
        }
    }
    if *r == Rules::default() {
        return Err(VaultError::InvalidRules("ask at least one predicate".to_string()));
    }
    Ok(input.rules)
}

/// One answer per predicate asked, keyed by its name. Booleans and a coarse
/// bucket label only — never an amount, a date, a reference or an exact day
/// count.
pub fn evaluate(r: &VaultRecord, rules: &Rules, now_secs: u64) -> Result<BTreeMap<&'static str, serde_json::Value>, VaultError> {
    let today = civil_from_days((now_secs / 86_400) as i64);
    let due = parse_date(&r.invoice.due_on).ok_or(VaultError::CorruptRecord)?;
    let days_late = (days_from_civil(today) - days_from_civil(due)).max(0);
    let mut out = BTreeMap::new();
    if rules.is_overdue.is_some() {
        out.insert("is_overdue", serde_json::Value::Bool(days_late > 0));
    }
    if rules.days_late_bucket.is_some() {
        out.insert("days_late_bucket", serde_json::Value::String(bucket(days_late).to_string()));
    }
    if rules.late_fee_clause_applies.is_some() {
        let grace = i64::from(r.contract_terms.grace_days.unwrap_or(0));
        let applies = r.contract_terms.late_fee_clause && days_late > grace;
        out.insert("late_fee_clause_applies", serde_json::Value::Bool(applies));
    }
    Ok(out)
}

/// Coarse buckets: the answer reveals a range, never the exact days late.
fn bucket(days_late: i64) -> &'static str {
    match days_late {
        0 => "not_late",
        1..=7 => "1_7",
        8..=30 => "8_30",
        31..=90 => "31_90",
        _ => "90_plus",
    }
}

pub type Date = (i64, u32, u32);

pub fn parse_date(s: &str) -> Option<Date> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let m: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    Some((y, m, d))
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
pub fn civil_from_days(z: i64) -> Date {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Days since 1970-01-01 for a civil date (inverse of `civil_from_days`).
pub fn days_from_civil((y, m, d): Date) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from(m) + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
