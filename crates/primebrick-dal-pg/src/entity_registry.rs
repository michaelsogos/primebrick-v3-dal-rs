//! entity_registry.rs — the rust port of dal-py entity_registry.py (RS-W39),
//! itself the byte-faithful port of dal-v3 src/entity/entity-registry.ts.
//!
//! `ref_entity` (the @Ref fact) stores the served entity NAME, so a ref join
//! needs that name resolved back to the target's service facts: its static
//! EntityMeta (schema/table/uid) and its materialized display template.
//!
//! Registration happens inside service construction — every entity service
//! self-registers under the derived api name. A name that never resolves
//! (cross-domain ref, headless entity, divergent naming) simply isn't here
//! and the ref degrades to its raw uuid — never a wrong join, never a boot
//! failure.

use std::collections::HashMap;
use std::sync::RwLock;

use crate::meta::EntityMeta;

pub struct RegisteredEntityService {
    pub entity: &'static EntityMeta,
    /// Materialized display template — `None` → the ref join is skipped: no
    /// template, no display projection.
    pub display: Option<String>,
}

static ENTITY_SERVICES: RwLock<Option<HashMap<String, RegisteredEntityService>>> =
    RwLock::new(None);

fn with_map<R>(f: impl FnOnce(&mut HashMap<String, RegisteredEntityService>) -> R) -> R {
    let mut guard = ENTITY_SERVICES.write().unwrap();
    if guard.is_none() {
        *guard = Some(HashMap::new());
    }
    f(guard.as_mut().unwrap())
}

/// `RefCustomerEntity` → `ref_customer`, exactly the reference derivation:
/// strip the trailing `Entity` suffix, then camel→snake on the
/// lower-or-digit → Upper boundary.
pub fn entity_api_name(entity_class: &str) -> String {
    let stripped = entity_class.strip_suffix("Entity").unwrap_or(entity_class);
    let mut out = String::new();
    let chars: Vec<char> = stripped.chars().collect();
    for (i, ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() && i > 0 {
            let prev = chars[i - 1];
            if prev.is_ascii_lowercase() || prev.is_ascii_digit() {
                out.push('_');
            }
        }
        out.push(ch.to_ascii_lowercase());
    }
    out
}

/// Register one service's facts under its api name. `key` is the served wire
/// name when the composition carries it explicitly, the derived-from-class
/// convention otherwise. The merge rule is the reference one verbatim: a
/// non-null display always lands; a null display NEVER downgrades a template
/// a previous registration already carried.
pub fn register_entity_service(
    entity: &'static EntityMeta,
    display: Option<&str>,
    key: Option<&str>,
) {
    let key = key
        .map(str::to_string)
        .unwrap_or_else(|| entity_api_name(entity.entity_class));
    with_map(|map| {
        let prev_display = map.get(&key).and_then(|r| r.display.clone());
        map.insert(
            key,
            RegisteredEntityService {
                entity,
                display: display.map(str::to_string).or(prev_display),
            },
        );
    });
}

/// Lookup the served facts of one api name — None when never registered.
pub fn lookup_entity_service(api_name: &str) -> Option<RegisteredEntityService> {
    let guard = ENTITY_SERVICES.read().unwrap();
    let map = guard.as_ref()?;
    map.get(api_name).map(|r| RegisteredEntityService {
        entity: r.entity,
        display: r.display.clone(),
    })
}
