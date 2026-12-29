//! sequence_runtime.rs — the rust mirror of the reference sequence catalog
//! plus claim plus write-path resolution machinery (repository.ts lines
//! 1050-1092 and 1703-1995), ported through the byte-proven python mirror
//! of primebrick-v3-dal-py sequence_runtime.py — green 9/9 on the same golden.
//!
//! RS-W41 scope: the 9-case golden oracle. NOT in scope (ledgered): revive
//! sweep machinery (expire/switch/generations), sequenceSetGoverned re-seed
//! RPC, multi-schema catalog wiring, bulk rows resolution (lands with
//! execute_add_many when that exists in the lane).
//!
//! Physical contract mirrored byte-exactly:
//!
//!   - `sequences` / `sequence_counters` tables resolve in the ENTITY's schema
//!     (`"<schema>"."sequences"`) — coincides with the reference resolution
//!     (domain.primary) for every single-schema service, the universal case
//!     today; multi-schema catalog wiring is the documented deferral.
//!   - the counter claim is ONE atomic INSERT..ON CONFLICT DO UPDATE inside
//!     the consumer's transaction: a ROLLBACK returns the range — no holes,
//!     no doubles; `counter` is NEXT-TO-EMIT.
//!   - interpolation NEVER happens in SQL: the DB escrows integers, rendering
//!     lives in primebrick_core.sequence (the shared generator).

use primebrick_core::sequence::{
    CivilParts, ParsedPattern, SeqSelector, SequenceDirective, derive_period_key,
    parse_sequence_directive, parse_sequence_pattern, render_sequence_range, render_sequence_value,
    sequence_partition_key, validate_sequence_partitions,
};

use crate::executor::{DalError, WriteEntityMeta, validation_error};
use crate::meta_derivation::sequence_bound_uuid;
use crate::tzif::ZoneInfo;

/// The reference SEQ_SPEC_COLS projection (repository.ts:1698) — what
/// allocation needs after the row is read.
const SEQ_SPEC_COLS: &str = "\"uuid\",\"name\",\"pattern\",\"step\",\"start\",\"tz\",\"sez\",\"sez2\",\"sez3\",\"binding_key\",\"default_from\"";

fn validation(msg: impl Into<String>) -> DalError {
    validation_error(msg.into())
}

fn sequence_not_found(uuid: &str) -> DalError {
    // Mirror of SequenceNotFoundError — strict lookup, never a silent
    // fallback to a default. Carries the requested uuid in the message.
    DalError {
        detail: None,
        js_name: Some("SequenceNotFoundError"),
        code: Some("VALIDATION"),
        message: format!("sequence not found: {uuid}"),
    }
}

fn pg_err(e: tokio_postgres::Error) -> DalError {
    let primary = e
        .as_db_error()
        .map(|d| d.message().to_string())
        .unwrap_or_else(|| e.to_string());
    DalError {
        detail: None,
        js_name: None,
        code: e
            .as_db_error()
            .map(|d| Box::leak(d.code().code().to_string().into_boxed_str()) as &'static str),
        message: primary,
    }
}

/// The catalog tables live in the entity's own schema — the reference
/// resolves them in the service's domain.primary, which coincides for every
/// single-schema service (the universal case today).
fn catalog_tables(meta: &WriteEntityMeta) -> (String, String) {
    (
        format!("\"{}\".\"sequences\"", meta.schema),
        format!("\"{}\".\"sequence_counters\"", meta.schema),
    )
}

/// The sequence row as allocation needs it — parsed spec, row-owned facts.
pub struct SequenceSpec {
    pub uuid: String,
    pub name: String,
    pub pattern: ParsedPattern,
    pub step: i64,
    pub start: i64,
    pub tz: String,
    pub sez: Option<String>,
    pub sez2: Option<String>,
    pub sez3: Option<String>,
    pub binding_key: Option<String>,
    /// Resolution context merged at claim time — row-owned sez wins, the
    /// directive's `at` pins the business date.
    pub partitions: Vec<(String, String)>,
    pub at: Option<time::OffsetDateTime>,
}

fn row_to_spec(row: &tokio_postgres::Row) -> Result<SequenceSpec, DalError> {
    let uuid: uuid::Uuid = row.get(0);
    let name: String = row.get(1);
    let pattern_src: String = row.get(2);
    let step: i64 = row.get(3);
    let start: i64 = row.get(4);
    let tz: String = row.get(5);
    let pattern = parse_sequence_pattern(&pattern_src).map_err(validation)?;
    Ok(SequenceSpec {
        uuid: uuid.to_string(),
        name,
        pattern,
        step,
        start,
        tz,
        sez: row.get(6),
        sez2: row.get(7),
        sez3: row.get(8),
        binding_key: row.get(9),
        partitions: Vec::new(),
        at: None,
    })
}

/// Mirror of querySequence — strict by-uuid read of a live row.
async fn query_sequence(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    uuid: &str,
) -> Result<Option<SequenceSpec>, DalError> {
    let (table, _) = catalog_tables(meta);
    let parsed = uuid::Uuid::parse_str(uuid).map_err(|e| validation(format!("bind uuid: {e}")))?;
    let sql = format!(
        "SELECT {SEQ_SPEC_COLS} FROM {table} WHERE \"uuid\" = $1 AND \"deleted_at\" IS NULL"
    );
    let rows = conn.query(&sql, &[&parsed]).await.map_err(pg_err)?;
    match rows.first() {
        None => Ok(None),
        Some(row) => Ok(Some(row_to_spec(row)?)),
    }
}

/// Mirror of querySequenceSeries — the binding names a LINE of rows:
/// `default_from <= at` picks the generation owning the document's period;
/// NULL default_from is eligible but loses to any anchored row.
async fn query_sequence_series(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    binding_key: &str,
    at: time::OffsetDateTime,
) -> Result<Option<SequenceSpec>, DalError> {
    let (table, _) = catalog_tables(meta);
    let sql = format!(
        "SELECT {SEQ_SPEC_COLS} FROM {table} WHERE \"binding_key\" = $1 AND \"deleted_at\" IS NULL \
         AND (\"default_from\" IS NULL OR \"default_from\" <= $2) \
         ORDER BY \"default_from\" DESC NULLS LAST LIMIT 1"
    );
    let rows = conn
        .query(&sql, &[&binding_key, &at])
        .await
        .map_err(pg_err)?;
    match rows.first() {
        None => Ok(None),
        Some(row) => Ok(Some(row_to_spec(row)?)),
    }
}

/// Mirror of loadSequence — missing → typed refusal carrying the uuid.
async fn load_sequence(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    uuid: &str,
) -> Result<SequenceSpec, DalError> {
    match query_sequence(conn, meta, uuid).await? {
        Some(spec) => Ok(spec),
        None => Err(sequence_not_found(uuid)),
    }
}

/// Mirror of materializeSequenceRow — idempotent provisioning:
/// INSERT ... ON CONFLICT (uuid) DO NOTHING, then re-read the STORED row —
/// an operator-managed row under the same deterministic uuid always wins
/// over the decl. Revive anchors are out of scope (ledgered) — the columns
/// stay NULL, exactly what a decl without revive config produces.
/// default_from = now exactly like the reference.
#[allow(clippy::too_many_arguments)] // the parameter list IS the reference signature — bundling would invent structure
async fn materialize_sequence_row(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    uuid: &str,
    name: &str,
    pattern_src: &str,
    step: i64,
    start: i64,
    tz: Option<&str>,
    actor: &str,
    binding_key: Option<&str>,
) -> Result<SequenceSpec, DalError> {
    let (table, _) = catalog_tables(meta);
    let parsed = uuid::Uuid::parse_str(uuid).map_err(|e| validation(format!("bind uuid: {e}")))?;
    let tz_val = tz.unwrap_or("UTC");
    let now = time::OffsetDateTime::now_utc();
    let sql = format!(
        "INSERT INTO {table} \
         (\"uuid\",\"name\",\"pattern\",\"step\",\"start\",\"tz\",\"sez\",\"sez2\",\"sez3\",\
         \"binding_key\",\"revive_every\",\"revive_grace\",\"revive_slot\",\
         \"expire_at\",\"switch_at\",\"default_from\",\
         \"created_at\",\"created_by\",\"updated_at\",\"updated_by\",\"version\") \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,\
         clock_timestamp(),$17,clock_timestamp(),$17,1) \
         ON CONFLICT (\"uuid\") DO NOTHING"
    );
    let none_txt: Option<String> = None;
    let none_ts: Option<time::OffsetDateTime> = None;
    conn.execute(
        &sql,
        &[
            &parsed,
            &name,
            &pattern_src,
            &step,
            &start,
            &tz_val,
            &none_txt,
            &none_txt,
            &none_txt,
            &binding_key,
            &none_txt,
            &none_txt,
            &none_txt,
            &none_ts,
            &none_ts,
            &now,
            &actor,
        ],
    )
    .await
    .map_err(pg_err)?;
    match query_sequence(conn, meta, uuid).await? {
        Some(spec) => Ok(spec),
        None => Err(sequence_not_found(uuid)),
    }
}

/// Mirror of adoptSequenceRow — stamps binding_key + default_from (the row's
/// own created_at) on a pre-binding_key row. Idempotent.
async fn adopt_sequence_row(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    uuid: &str,
    binding_key: &str,
) -> Result<SequenceSpec, DalError> {
    let (table, _) = catalog_tables(meta);
    let parsed = uuid::Uuid::parse_str(uuid).map_err(|e| validation(format!("bind uuid: {e}")))?;
    let sql = format!(
        "UPDATE {table} SET \"binding_key\" = $1, \
         \"default_from\" = COALESCE(\"default_from\", \"created_at\") \
         WHERE \"uuid\" = $2 AND \"binding_key\" IS NULL"
    );
    conn.execute(&sql, &[&binding_key, &parsed])
        .await
        .map_err(pg_err)?;
    match query_sequence(conn, meta, uuid).await? {
        Some(spec) => Ok(spec),
        None => Err(sequence_not_found(uuid)),
    }
}

#[derive(Debug, Clone)]
/// The binding facts a seq-bound column carries — derived at meta time:
/// `<table>.<sqlname>` plus the deterministic uuid, known before the catalog
/// row exists. The decl facts (pattern/step/start/tz) ride for generation-0
/// materialization.
pub struct SeqBound {
    pub name: String,
    pub uuid: String,
    pub pattern: String,
    pub step: i64,
    pub start: i64,
    pub tz: Option<String>,
}

/// Mirror of loadOrMaterializeBound — the field's declared default: series
/// resolution first, legacy adopt second, generation-0 materialization last.
async fn load_or_materialize_bound(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    bound: &SeqBound,
    actor: &str,
    at: time::OffsetDateTime,
) -> Result<SequenceSpec, DalError> {
    if let Some(found) = query_sequence_series(conn, meta, &bound.name, at).await? {
        return Ok(found);
    }
    if query_sequence(conn, meta, &bound.uuid).await?.is_some() {
        return adopt_sequence_row(conn, meta, &bound.uuid, &bound.name).await;
    }
    materialize_sequence_row(
        conn,
        meta,
        &bound.uuid,
        &bound.name,
        &bound.pattern,
        bound.step,
        bound.start,
        bound.tz.as_deref(),
        actor,
        Some(&bound.name),
    )
    .await
}

fn sha256_hex(text: &str) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(text.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Mirror of materializeExprSequence — field-scoped expression rows: uuid
/// derives as `<bound.name>|expr|<hash16>` so identical exprs on DIFFERENT
/// fields never share a counter; idempotent via ON CONFLICT.
#[allow(clippy::too_many_arguments)] // the parameter list IS the reference signature — bundling would invent structure
async fn materialize_expr_sequence(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    bound: &SeqBound,
    pattern: &str,
    step: i64,
    start: i64,
    tz: Option<&str>,
    actor: &str,
    at: time::OffsetDateTime,
) -> Result<SequenceSpec, DalError> {
    let full_hash = sha256_hex(&format!("{pattern}|{step}|{start}|{}", tz.unwrap_or("")));
    let hash16 = full_hash[..16].to_string();
    let binding_key_full = format!("{}@expr_{hash16}", bound.name);
    let binding_key: String = binding_key_full.chars().take(130).collect();
    if let Some(found) = query_sequence_series(conn, meta, &binding_key, at).await? {
        return Ok(found);
    }
    let uuid = sequence_bound_uuid(&format!("{}|expr|{hash16}", bound.name));
    if query_sequence(conn, meta, &uuid).await?.is_some() {
        return adopt_sequence_row(conn, meta, &uuid, &binding_key).await;
    }
    let name: String = binding_key.chars().take(100).collect();
    materialize_sequence_row(
        conn,
        meta,
        &uuid,
        &name,
        pattern,
        step,
        start,
        tz,
        actor,
        Some(&binding_key),
    )
    .await
}

/// Mirror of mergeSequencePartitions — row-owned slots are immutable at
/// claim time: a directive pinning a DIFFERENT value for an owned slot is a
/// construction error, never a silent override.
fn merge_sequence_partitions(
    spec: &SequenceSpec,
    directive: Option<&SequenceDirective>,
) -> Result<Vec<(String, String)>, DalError> {
    let mut merged: Vec<(String, String)> = Vec::new();
    for slot in ["sez", "sez2", "sez3"] {
        let owned = match slot {
            "sez" => spec.sez.as_deref(),
            "sez2" => spec.sez2.as_deref(),
            _ => spec.sez3.as_deref(),
        };
        let given = directive.and_then(|d| match slot {
            "sez" => d.sez.as_deref(),
            "sez2" => d.sez2.as_deref(),
            _ => d.sez3.as_deref(),
        });
        if let Some(owned) = owned {
            if let Some(given) = given
                && given != owned
            {
                return Err(validation(format!(
                    "sequence.{slot}: row owns slot value \"{owned}\" — directives cannot override an owned slot"
                )));
            }
            merged.push((slot.to_string(), owned.to_string()));
        } else if let Some(given) = given {
            merged.push((slot.to_string(), given.to_string()));
        }
    }
    Ok(merged)
}

/// Mirror of sequenceAllocateOn (repository.ts:1050-1092) — THE atomic claim
/// primitive, byte-exact SQL: emitting `count` codes with `step` consumes
/// [counter, counter + (count-1)·step] and stores counter + count·step;
/// RETURNING first/last is uniform across the INSERT and UPDATE branches;
/// `start` only seeds a fresh counter row.
#[allow(clippy::too_many_arguments)] // the parameter list IS the reference signature — bundling would invent structure
pub async fn sequence_allocate_on(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    sequence_uuid: &str,
    period_key: &str,
    partition_key: &str,
    count: i64,
    step: i64,
    start: i64,
    actor: &str,
) -> Result<(i64, i64), DalError> {
    if count < 1 {
        return Err(validation(format!(
            "sequenceAllocate: count must be a positive integer, got {count}"
        )));
    }
    if step == 0 {
        return Err(validation("sequenceAllocate: step must be non-zero"));
    }
    let (_, counters_table) = catalog_tables(meta);
    let parsed =
        uuid::Uuid::parse_str(sequence_uuid).map_err(|e| validation(format!("bind uuid: {e}")))?;
    // byte-exact mirror of the reference claim text (repository.ts:1066-1086).
    let sql = format!(
        "INSERT INTO {counters_table}\n\
         \x20  (uuid, sequence_uuid, period_key, partition_key, counter,\n\
         \x20   last_alloc_at, last_alloc_by, last_alloc_count,\n\
         \x20   created_at, created_by, updated_at, updated_by, version)\n\
         \x20VALUES (uuidv7(), $1, $2, $3, $4::bigint + $5::bigint * $6::bigint,\n\
         \x20        now(), $7, $5::bigint, now(), $8, now(), $8, 1)\n\
         \x20ON CONFLICT (sequence_uuid, period_key, partition_key) DO UPDATE\n\
         \x20  SET counter = {counters_table}.counter + $5::bigint * $6::bigint,\n\
         \x20      last_alloc_at = now(),\n\
         \x20      last_alloc_by = $7,\n\
         \x20      last_alloc_count = $5::bigint,\n\
         \x20      updated_at = now(),\n\
         \x20      updated_by = $8,\n\
         \x20      version = {counters_table}.version + 1\n\
         \x20RETURNING counter - $5::bigint * $6::bigint AS first,\n\
         \x20          counter - $6::bigint AS last"
    );
    let rows = conn
        .query(
            &sql,
            &[
                &parsed,
                &period_key,
                &partition_key,
                &start,
                &count,
                &step,
                &actor,
                &actor,
            ],
        )
        .await
        .map_err(pg_err)?;
    let Some(row) = rows.first() else {
        return Err(validation(
            "sequenceAllocate: claim returned no row — identity constraint unreachable",
        ));
    };
    let first: i64 = row.get(0);
    let last: i64 = row.get(1);
    Ok((first, last))
}

/// The business-date parse of the directive `at` — ISO wire form. Naive
/// reads as UTC (never ambient wall-clock). Probed by the same construction
/// at directive-parse time (injected into the core gate).
pub fn parse_business_date(text: &str) -> Option<time::OffsetDateTime> {
    // Strict RFC3339 acceptance, hand-rolled: yyyy-mm-dd 'T' hh:mm:ss
    // (.fff)? ('Z' | ±hh:mm) — the wire form the conformance contract
    // exercises. Strictness is deliberate: the gate rejects garbage rather
    // than guessing lenient supersets the reference's Date() would accept
    // implementation-defined. Zero new dependency surface.
    let b = text.as_bytes();
    if b.len() < 20 {
        return None;
    }
    let digit = |i: usize| -> Option<i64> {
        let c = b.get(i)?;
        if c.is_ascii_digit() {
            Some((c - b'0') as i64)
        } else {
            None
        }
    };
    let num = |start: usize, len: usize| -> Option<i64> {
        let mut n = 0i64;
        for i in start..start + len {
            n = n * 10 + digit(i)?;
        }
        Some(n)
    };
    if b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(10) != Some(&b'T')
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
    {
        return None;
    }
    let year = num(0, 4)?;
    let month = num(5, 2)? as u32;
    let day = num(8, 2)? as u32;
    let hour = num(11, 2)?;
    let minute = num(14, 2)?;
    let second = num(17, 2)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut i = 19usize;
    let mut millis = 0i64;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let digits = &text[start..i];
        if digits.is_empty() || digits.len() > 3 {
            return None;
        }
        millis = format!("{:0<3}", digits).parse().ok()?;
    }
    let offset_seconds: i64 = match b.get(i) {
        Some(&b'Z') => {
            if i + 1 != b.len() {
                return None;
            }
            0
        }
        Some(&b'+') | Some(&b'-') => {
            let sign = if b[i] == b'+' { 1i64 } else { -1i64 };
            if i + 6 != b.len() || b.get(i + 3) != Some(&b':') {
                return None;
            }
            let oh = num(i + 1, 2)?;
            let om = num(i + 4, 2)?;
            if oh > 23 || om > 59 {
                return None;
            }
            sign * (oh * 3600 + om * 60)
        }
        _ => return None,
    };
    let days = crate::tzif::days_from_civil(year, month, day);
    let unix = days * 86400 + hour * 3600 + minute * 60 + second - offset_seconds;
    let base = time::OffsetDateTime::from_unix_timestamp(unix).ok()?;
    Some(base + time::Duration::milliseconds(millis))
}

/// Civil parts of an instant resolved in an IANA zone — the dal-side half of
/// the Intl decomposition: tzif.rs reads the system tzdb (the lane's zone
/// truth, byte-proven in type-mapping), `time` carries the civil arithmetic.
pub fn civil_parts_in(at: time::OffsetDateTime, tz: &str) -> Result<CivilParts, DalError> {
    let unix = at.unix_timestamp();
    let offset = if tz == "UTC" {
        0
    } else {
        ZoneInfo::load(tz).map_err(validation)?.offset_at_utc(unix)
    };
    let shifted = at + time::Duration::seconds(offset as i64);
    // shift back into the UTC frame of the shifted wall time: time's
    // OffsetDateTime arithmetic keeps UTC representation — the wall-clock
    // decomposition of (instant + offset) read as UTC IS the zoned civil.
    Ok(CivilParts {
        year: shifted.year() as i64,
        month: shifted.month() as u32,
        day: shifted.day() as u32,
        hour24: shifted.hour() as u32,
        minute: shifted.minute() as u32,
        second: shifted.second() as u32,
    })
}

/// The IANA probe injected into the core directive gate — tzif zonefile
/// loadability IS the lane's validity verdict (same database every lane
/// reads; UTC always valid even where tzdata is absent).
pub fn tz_probe(tz: &str) -> bool {
    tz == "UTC" || ZoneInfo::load(tz).is_ok()
}

/// Mirror of sequenceSpecFor — resolve the row spec for a directive (or
/// field-default on None), merging row-owned sez defaults and the
/// business-date context.
async fn sequence_spec_for(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    bound: &SeqBound,
    directive: Option<&SequenceDirective>,
    actor: &str,
) -> Result<SequenceSpec, DalError> {
    let now = time::OffsetDateTime::now_utc();
    let mut spec = match directive {
        None => load_or_materialize_bound(conn, meta, bound, actor, now).await?,
        Some(d) => {
            let at_ctx = d.at.as_deref().and_then(parse_business_date);
            match &d.selector {
                SeqSelector::Uuid(uuid) => load_sequence(conn, meta, uuid).await?,
                SeqSelector::Def {
                    pattern,
                    step,
                    start,
                    tz,
                } => {
                    materialize_expr_sequence(
                        conn,
                        meta,
                        bound,
                        pattern,
                        *step,
                        *start,
                        tz.as_deref(),
                        actor,
                        at_ctx.unwrap_or(now),
                    )
                    .await?
                }
            }
        }
    };
    spec.partitions = merge_sequence_partitions(&spec, directive)?;
    if let Some(d) = directive
        && let Some(at) = d.at.as_deref().and_then(parse_business_date)
    {
        spec.at = Some(at);
    }
    Ok(spec)
}

/// Mirror of allocateAndRender — claim `count` values on the resolved spec
/// and render them through the shared generator. Column-length overflow
/// refuses typed, byte-exact message.
async fn allocate_and_render(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    spec: &SequenceSpec,
    col_length: Option<u32>,
    count: usize,
    actor: &str,
) -> Result<Vec<String>, DalError> {
    let partition_refs: Vec<(&str, &str)> = spec
        .partitions
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    validate_sequence_partitions(&spec.pattern, &partition_refs).map_err(validation)?;
    let partition_key = sequence_partition_key(&partition_refs);
    let at = spec.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let parts = civil_parts_in(at, &spec.tz)?;
    let period_key = derive_period_key(&spec.pattern.period_kind, &parts).map_err(validation)?;
    let (first, _last) = sequence_allocate_on(
        conn,
        meta,
        &spec.uuid,
        &period_key,
        &partition_key,
        count as i64,
        spec.step,
        spec.start,
        actor,
    )
    .await?;
    let needs_parts = spec.pattern.segments.iter().any(|s| {
        matches!(
            s,
            primebrick_core::sequence::Segment::Date { .. }
                | primebrick_core::sequence::Segment::Time { .. }
        )
    });
    let parts_opt = if needs_parts { Some(&parts) } else { None };
    let rendered = if count == 1 {
        vec![
            render_sequence_value(&spec.pattern, first, parts_opt, &partition_refs)
                .map_err(validation)?,
        ]
    } else {
        render_sequence_range(
            &spec.pattern,
            first,
            spec.step,
            count,
            parts_opt,
            &partition_refs,
        )
        .map_err(validation)?
    };
    for value in &rendered {
        if let Some(limit) = col_length
            && value.len() as u32 > limit
        {
            return Err(validation(format!(
                "sequence value exceeds column length {limit}: {} chars rendered by pattern \"{}\"",
                value.len(),
                spec.pattern.source
            )));
        }
    }
    Ok(rendered)
}

/// Mirror of resolveSeqColumns — single-row resolution, mutates `rec` in
/// place: every seq-bound column exits holding a rendered literal (or absent
/// on update). STRICT: a raw literal reaching the write path is rejected
/// even when the API-layer predicate was bypassed.
pub async fn resolve_seq_columns(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    rec: &mut primebrick_core::OrderedObject,
    mode: &str,
    actor: &str,
) -> Result<(), DalError> {
    for col in &meta.columns {
        let Some(bound) = &col.seq_bound else {
            continue;
        };
        let value = rec
            .iter()
            .find(|(k, _)| *k == col.name.as_str())
            .map(|(_, v)| v.clone());
        let absent_or_null = matches!(&value, None | Some(primebrick_core::Value::Null));
        if absent_or_null {
            if mode == "update" {
                continue;
            }
            let spec = sequence_spec_for(conn, meta, bound, None, actor).await?;
            let rendered = allocate_and_render(conn, meta, &spec, col.length, 1, actor).await?;
            set_rec(rec, &col.name, primebrick_core::Value::string(&rendered[0]));
            continue;
        }
        let v = value.unwrap();
        let directive =
            parse_sequence_directive(&v, &tz_probe, &|t| parse_business_date(t).is_some());
        let Some(directive) = directive else {
            return Err(validation(format!(
                "{}.{}: seq-bound column accepts only a sequence directive — raw literals are rejected",
                meta.entity_class, col.name
            )));
        };
        let spec = sequence_spec_for(conn, meta, bound, Some(&directive), actor).await?;
        let rendered = allocate_and_render(conn, meta, &spec, col.length, 1, actor).await?;
        set_rec(rec, &col.name, primebrick_core::Value::string(&rendered[0]));
    }
    Ok(())
}

fn set_rec(rec: &mut primebrick_core::OrderedObject, key: &str, value: primebrick_core::Value) {
    // OrderedObject::insert is already an upsert — JS object mutation
    // semantics, positional order preserved on update-in-place.
    rec.insert(key, value);
}
