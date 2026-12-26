//! display_template.rs — the rust port of dal-py display_template.py (RS-W39),
//! itself the byte-faithful port of dal-v3 src/query/display-template.ts.
//!
//! `"${key}"` tokens resolve against the joined entity's column metadata and
//! are projected off the join alias; everything else is literal text. The
//! expression is NULL when EVERY referenced column is NULL, so the outer
//! `COALESCE(expr, <raw col>::text)` fallback keeps identical semantics to the
//! plain `display_name` column case. A single-token template renders the bare
//! column ref — `COALESCE` needs no CASE wrapper.
//!
//! Template keys are validated against the entity's persistence meta at RENDER
//! time (service construction / request-time join composition) — an unknown
//! `${key}` is a ValidationError message, never a runtime `42703`.

use crate::meta::EntityMeta;
use crate::query_plane::quote_ident;

fn sql_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Token keys of a display template — construction-time analysis driver:
/// which columns the template references.
pub fn display_template_keys(template: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(close) = template[i + 2..].find('}') {
                keys.push(template[i + 2..i + 2 + close].trim().to_string());
                i += 2 + close + 1;
                continue;
            }
        }
        i += 1;
    }
    keys
}

/// SQL twin — `entity` is the JOINED entity's static meta: the token keys
/// resolve against its columns exactly like the reference resolves against
/// getEntityPersistenceMeta(entity). Err carries the exact ValidationError
/// message of the reference.
pub fn render_display_template(
    template: &str,
    entity: &EntityMeta,
    alias: &str,
) -> Result<String, String> {
    let mut operands: Vec<String> = Vec::new();
    let mut guards: Vec<String> = Vec::new();
    let mut bare_ref: Option<String> = None;
    let mut last = 0usize;
    let bytes = template.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(close) = template[i + 2..].find('}') {
                let end = i + 2 + close;
                if i > last {
                    operands.push(sql_literal(&template[last..i]));
                }
                let key = template[i + 2..end].trim();
                let col = entity.columns.iter().find(|c| c.name == key);
                let Some(col) = col else {
                    return Err(format!(
                        "display template \"{template}\": ${{{key}}} is not a column of {}",
                        entity.entity_class
                    ));
                };
                let ref_sql = format!("{}.{}::text", quote_ident(alias), quote_ident(col.name));
                guards.push(ref_sql.clone());
                operands.push(format!("COALESCE({ref_sql}, '')"));
                if i == 0 && end + 1 == template.len() {
                    bare_ref = Some(ref_sql);
                }
                last = end + 1;
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    if last < template.len() {
        operands.push(sql_literal(&template[last..]));
    }

    if let Some(br) = bare_ref {
        return Ok(br); // "${key}" only — NULL propagates
    }
    if guards.is_empty() {
        return Ok(sql_literal(template)); // literal-only (degenerate)
    }

    Ok(format!(
        "CASE WHEN COALESCE({}) IS NULL THEN NULL ELSE {} END",
        guards.join(", "),
        operands.join(" || ")
    ))
}
