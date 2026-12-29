//! schema_domain — the multi-schema guard + resolution layer of the Rust DAL.
//!
//! Faithful port of the reference (transcribed from the byte-proven python
//! port `primebrick-dal-py/src/primebrick_dal/schema_domain.py`):
//!
//! - configure validates at construction: non-empty schemas, ident shape
//!   `^[a-z_][a-z0-9_]*$` for schemas AND sharedTables — violations throw
//!   verbatim before any resolution exists;
//! - resolve: the explicit entity schema pin wins, otherwise the domain
//!   primary (schemas[0]), otherwise the legacy fallback "public" when NO
//!   domain is configured (the guard is deliberately inert for standalone
//!   tooling);
//! - a pinned/extracted schema outside the declared domain throws — UNLESS
//!   the table is shared: platform shared tables (user_profiles,
//!   translations, service_registry) are exempt by construction, plus
//!   caller-declared ones;
//! - error vocabulary is contractual: SchemaDomainViolationError, code
//!   SCHEMA_DOMAIN_VIOLATION, exact message shapes including the embedded
//!   JS-literal regex text and the JS-style allowed-list join.
//!
//! Connection session contract (measured live on PG): every pooled
//! connection carries `SET search_path TO <schemas…, public>` (public always
//! last — type resolution, never data fallback), statement_timeout (ms, only
//! when defined and non-zero), application_name (single-quote-escaped) — one
//! concatenated SET chain in a single simple-protocol execution.
//!
//! The domain is a deliberate module global, exactly like the reference —
//! configured once at service boot, reset only by test scaffolding.
//!
//! The ident-shape validation is a hand-written scanner: the regex crate is
//! deliberately NOT admitted in the Rust lane (ledgered RS-W07) — the shape
//! `^[a-z_][a-z0-9_]*$` is a two-state machine, deterministic by inspection.

use std::sync::RwLock;

use primebrick_core::Value;

use crate::executor::DalError;

/// The regex source text embedded verbatim in violation messages — the
/// contract quotes the JS literal shape `/…/`, never the python/rust one.
const IDENT_MESSAGE: &str = "/^[a-z_][a-z0-9_]*$/";

/// Platform-owned tables always exempt from the domain check — hardcoded
/// platform invariants, never configuration.
const PLATFORM_SHARED_TABLES: [&str; 3] = ["user_profiles", "translations", "service_registry"];

pub fn schema_domain_violation_error(message: String) -> DalError {
    DalError {
        detail: None,
        js_name: Some("SchemaDomainViolationError"),
        code: Some("SCHEMA_DOMAIN_VIOLATION"),
        message,
    }
}

/// `^[a-z_][a-z0-9_]*$` as a hand-written scanner — byte-exact semantics of
/// the reference regex: first char lowercase ascii or underscore, the rest
/// lowercase ascii alphanumeric or underscore, empty never matches.
fn valid_ident(name: &str) -> bool {
    let mut chars = name.bytes();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c == b'_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

#[derive(Debug, Clone)]
pub struct SchemaDomain {
    /// declaration order — primary is [0]
    pub allowed: Vec<String>,
    pub primary: String,
    pub shared_tables: Vec<String>,
}

static DOMAIN: RwLock<Option<SchemaDomain>> = RwLock::new(None);

fn domain_read<R>(f: impl FnOnce(Option<&SchemaDomain>) -> R) -> R {
    let guard = DOMAIN.read().expect("schema domain lock poisoned");
    f(guard.as_ref())
}

/// Element text for the bad-names join — strings carry their content;
/// non-strings are invalid by construction and join as empty text (the
/// reference never exercises non-string elements: untestable territory,
/// kept total for exhaustiveness).
fn element_text(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

/// Construction-time validation — verbatim violation vocabulary. `schemas`
/// is `None` when the caller passed a missing/non-array value, mirroring the
/// reference `isinstance` check: anything that is not a non-empty array of
/// valid idents is a violation thrown BEFORE any resolution exists.
pub fn configure_schema_domain(
    schemas: Option<&[Value]>,
    shared_tables: Option<&[Value]>,
) -> Result<SchemaDomain, DalError> {
    let schemas = match schemas {
        Some(list) if !list.is_empty() => list,
        _ => {
            return Err(schema_domain_violation_error(
                "DalConfig.schemas must be a non-empty array of schema names".to_string(),
            ));
        }
    };
    let bad: Vec<String> = schemas
        .iter()
        .filter(|v| v.as_str().is_none_or(|s| !valid_ident(s)))
        .map(element_text)
        .collect();
    if !bad.is_empty() {
        return Err(schema_domain_violation_error(format!(
            "DalConfig.schemas contains invalid name(s) [{}] — must match {}",
            bad.join(", "),
            IDENT_MESSAGE
        )));
    }
    let tables: &[Value] = shared_tables.unwrap_or(&[]);
    let bad_tables: Vec<String> = tables
        .iter()
        .filter(|v| v.as_str().is_none_or(|s| !valid_ident(s)))
        .map(element_text)
        .collect();
    if !bad_tables.is_empty() {
        return Err(schema_domain_violation_error(format!(
            "DalConfig.sharedTables contains invalid name(s) [{}] — must match {}",
            bad_tables.join(", "),
            IDENT_MESSAGE
        )));
    }
    let schema_names: Vec<String> = schemas.iter().map(element_text).collect();
    let mut shared: Vec<String> = PLATFORM_SHARED_TABLES
        .iter()
        .map(|s| s.to_string())
        .collect();
    for t in tables.iter().map(element_text) {
        if !shared.contains(&t) {
            shared.push(t);
        }
    }
    let domain = SchemaDomain {
        allowed: schema_names.clone(),
        primary: schema_names[0].clone(),
        shared_tables: shared,
    };
    *DOMAIN.write().expect("schema domain lock poisoned") = Some(domain.clone());
    Ok(domain)
}

/// Shared-table reader for the ref-display join segregation guard (RS-W39) —
/// the same read the internal resolution performs, exposed for the entity
/// service composition. Empty when no domain is configured: every cross-schema
/// target is segregation-refused, exactly like the reference's `undefined`.
pub fn schema_domain_shared_tables() -> Vec<String> {
    domain_read(|d| d.map(|dom| dom.shared_tables.clone()).unwrap_or_default())
}

/// Test hook — clears the configured domain.
pub fn reset_schema_domain() {
    *DOMAIN.write().expect("schema domain lock poisoned") = None;
}

/// The pin wins, then the domain primary, then the legacy fallback.
/// Outside-domain schemas throw — shared tables exempt.
pub fn resolve_entity_schema(
    table_schema: Option<&str>,
    table_name: Option<&str>,
    fallback: &str,
) -> Result<String, DalError> {
    domain_read(|domain| {
        let effective = match table_schema {
            Some(pin) => pin.to_string(),
            None => match domain {
                Some(d) => d.primary.clone(),
                None => fallback.to_string(),
            },
        };
        if let Some(d) = domain
            && !d.allowed.contains(&effective)
        {
            let exempt = match table_name {
                Some(name) => d.shared_tables.iter().any(|t| t == name),
                None => false,
            };
            if !exempt {
                return Err(schema_domain_violation_error(format!(
                    "entity targets schema \"{}\" which is outside the declared domain [{}]",
                    effective,
                    d.allowed.join(", ")
                )));
            }
        }
        Ok(effective)
    })
}

/// The on-connect session contract, applied to a tokio-postgres connection:
/// one concatenated SET chain, same as the reference pool handler —
/// search_path = unique(schemas…, public) with public always last;
/// statement_timeout only when defined and non-zero; application_name
/// single-quote-escaped. No quoting of idents: validated names are
/// lowercase-safe by construction (domain validation enforces the ident
/// shape before this runs).
pub async fn configure_connection_session(
    client: &tokio_postgres::Client,
    schemas: Option<&[String]>,
    statement_timeout_ms: Option<i64>,
    application_name: Option<&str>,
) -> Result<(), DalError> {
    let mut statements: Vec<String> = Vec::new();
    if let Some(list) = schemas
        && !list.is_empty()
    {
        let mut seen: Vec<&str> = Vec::new();
        for s in list
            .iter()
            .map(|s| s.as_str())
            .chain(std::iter::once("public"))
        {
            if !seen.contains(&s) {
                seen.push(s);
            }
        }
        statements.push(format!("SET search_path TO {}", seen.join(", ")));
    }
    if let Some(ms) = statement_timeout_ms
        && ms != 0
    {
        statements.push(format!("SET statement_timeout TO {ms}"));
    }
    if let Some(name) = application_name
        && !name.is_empty()
    {
        let escaped = name.replace('\'', "''");
        statements.push(format!("SET application_name TO '{escaped}'"));
    }
    if !statements.is_empty() {
        client
            .batch_execute(&statements.join("; "))
            .await
            .map_err(|e| DalError {
                detail: None,
                js_name: None,
                code: None,
                message: crate::migrations::engine::bare_server_message(&e),
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strs(items: &[&str]) -> Vec<Value> {
        items.iter().map(|s| Value::string(*s)).collect()
    }

    #[test]
    fn ident_scanner_matches_the_regex_shape() {
        assert!(valid_ident("spec"));
        assert!(valid_ident("_private"));
        assert!(valid_ident("a0_"));
        assert!(!valid_ident(""));
        assert!(!valid_ident("Bad-Name"));
        assert!(!valid_ident("Bad Table"));
        assert!(!valid_ident("0abc"));
        assert!(!valid_ident("UPPER"));
    }

    // The domain is a deliberate process global — tests that configure or
    // reset it must never run in parallel (cargo test is multi-threaded),
    // so the whole lifecycle contract lives in ONE sequential test.
    #[test]
    fn domain_lifecycle_contract() {
        // ── no domain: fallback, deliberately inert guard ────────────────
        reset_schema_domain();
        assert_eq!(
            resolve_entity_schema(None, Some("items"), "public").unwrap(),
            "public"
        );
        // even an outside pin passes when no domain exists — the guard is
        // deliberately inert for standalone tooling
        assert_eq!(
            resolve_entity_schema(Some("other"), Some("items"), "public").unwrap(),
            "other"
        );

        // ── configure violations are verbatim ────────────────────────────
        let err = configure_schema_domain(Some(&[]), None).unwrap_err();
        assert_eq!(
            err.message,
            "DalConfig.schemas must be a non-empty array of schema names"
        );
        let err = configure_schema_domain(Some(&strs(&["Bad-Name"])), None).unwrap_err();
        assert_eq!(
            err.message,
            "DalConfig.schemas contains invalid name(s) [Bad-Name] — must match /^[a-z_][a-z0-9_]*$/"
        );
        let err = configure_schema_domain(Some(&strs(&["spec"])), Some(&strs(&["Bad Table"])))
            .unwrap_err();
        assert_eq!(
            err.message,
            "DalConfig.sharedTables contains invalid name(s) [Bad Table] — must match /^[a-z_][a-z0-9_]*$/"
        );

        // ── configured domain: pin / primary / outside / exemptions ─────
        let schemas = strs(&["spec", "shared"]);
        configure_schema_domain(Some(&schemas), Some(&strs(&["legacy_table"]))).unwrap();
        // pin inside the domain wins
        assert_eq!(
            resolve_entity_schema(Some("shared"), Some("items"), "public").unwrap(),
            "shared"
        );
        // no pin resolves the primary
        assert_eq!(
            resolve_entity_schema(None, Some("items"), "public").unwrap(),
            "spec"
        );
        // pin outside the domain throws
        let err = resolve_entity_schema(Some("other"), Some("items"), "public").unwrap_err();
        assert_eq!(err.code, Some("SCHEMA_DOMAIN_VIOLATION"));
        assert_eq!(
            err.message,
            "entity targets schema \"other\" which is outside the declared domain [spec, shared]"
        );
        // shared tables are exempt — platform and caller-declared
        assert_eq!(
            resolve_entity_schema(Some("public"), Some("user_profiles"), "public").unwrap(),
            "public"
        );
        assert_eq!(
            resolve_entity_schema(Some("other"), Some("legacy_table"), "public").unwrap(),
            "other"
        );
        reset_schema_domain();
    }
}
