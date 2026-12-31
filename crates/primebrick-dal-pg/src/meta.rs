//! Entity metadata types — the static projection target of the `#[entity]`
//! authoring macro. Every facet of the TS decorator vocabulary is carried
//! here as compile-time data (anti-Python invariant, plan D-RS4): runtime
//! behaviors land surface-per-surface, but a declaration written today is
//! never rewritten. All data is `&'static` — the macro emits it as consts,
//! zero runtime construction cost, zero allocation.

/// Storage/behavioral facts of one persistent column. Field order mirrors
/// the parity projection vocabulary — the conformance contract of the
/// entity-authoring-parity surface.
#[derive(Debug, Clone, Copy)]
pub struct ColumnMeta {
    /// SQL column name (snake_case — the Rust field name by default).
    pub name: &'static str,
    /// The Rust field name (`propertyKey` equivalent of the TS chain).
    pub property: &'static str,
    /// Resolved PostgreSQL type, canonical spelling with modifiers applied
    /// (`varchar(100)`, `numeric(10,2)` — never the bare base when a length
    /// or precision is declared).
    pub pg_type: &'static str,
    pub nullable: bool,
    pub key: bool,
    /// `@Key({ generated })` — `identity` surrogate keys pin int8 storage.
    pub key_generated: Option<&'static str>,
    pub unique: bool,
    /// Audit discriminant (`created_at`/`created_by`/`updated_at`/`updated_by`/`version`)
    /// — lowercase, exactly as the parity projection normalizes it.
    pub audit: Option<&'static str>,
    /// Deletable discriminant (`deleted_at`/`deleted_by`).
    pub deletable: Option<&'static str>,
    /// `@Ref(entity)` — display-join target entity name.
    pub ref_entity: Option<&'static str>,
    /// SQL default expression (`clock_timestamp()`, `'system'`, `1`, `uuidv7()`).
    pub default_sql: Option<&'static str>,
    pub length: Option<u32>,
    pub precision: Option<u32>,
    pub scale: Option<u32>,
    // ── full-vocabulary carry — parsed at authoring time, consumed by the
    //    surfaces that own each behavior. Never drop a declared facet. ──
    /// Unified write mode (`once`/`only`) — `None` is the default `full`.
    /// (`@WriteOnce` was hard-cut in the TS reference; writeMode is the
    /// surviving form.)
    pub write_mode: Option<&'static str>,
    /// `@CloneField` discriminant (`cloned_from`/`cloned_at`/`cloned_by`).
    pub clone_facet: Option<&'static str>,
    /// `@SequenceField` declaration — seq-bound plain business text columns.
    pub sequence: Option<SequenceMeta>,
    /// `@IanaOf(partner)` — the instant partner property this timezone
    /// column annotates.
    pub iana_of: Option<&'static str>,
    /// `@FieldSecured` — FLE-encrypted column markers.
    pub field_secured: bool,
    pub secured_hot: bool,
    pub personal_data: bool,
    /// `@Partition` — pg_partman slicing declaration.
    pub partition: Option<PartitionMeta>,
    /// `@Retention(duration)` — sweep retention on the same family.
    pub retention: Option<&'static str>,
    /// Property-level `@Index` — plain secondary index membership.
    pub index: Option<IndexMeta>,
    /// `@Column({ castInJoin })` — join projection cast.
    pub cast_in_join: Option<&'static str>,
    /// RS-H6 item 4 — `#[column(depends_on = "<sibling>")]` on a ref field:
    /// the cascade edge to the physical sibling pivot column. The meta
    /// merge carries it into the served column exactly like the reference
    /// fragment-authored form (column-constraints.ts:519-540) — authoring
    /// here derives the same wire truth without a hand-written fragment key.
    pub depends_on: Option<&'static str>,
    /// RS-H6 item 3 — `#[cache_key]` marks the single cache-key property,
    /// mirror of the reference `@CacheKey()` (cache-decorators.ts:62-68).
    /// The cache derivation reads the mark; the fallback chain
    /// (row.uuid then the key column) stays in the port exactly like the
    /// reference.
    pub cache_key: bool,
    /// RS-H6 item 2 — `#[foreign_key(target = "<table>", …)]`: the physical
    /// REFERENCES declaration, mirror of the reference `@ForeignKey`.
    /// Options stay unresolved here — the TS-resolution defaults
    /// (restrict / no_action / `<table>_<column>_fkey` / target key column)
    /// apply at derivation time, never at authoring time.
    pub foreign_key: Option<ForeignKeyMeta>,
}

/// The relation facet carried in `EntityMeta` — mirror of the reference
/// `RelationFacet` (primebrick-v3-core entity-meta.ts:1398-1403): a directed
/// parent→child edge entity. Rows are typed arcs between two entity
/// references, never standalone page entities: no display_field, no pinned
/// column, the two ends create-set and frozen afterwards (repointing an
/// edge is delete+create), the unordered-pair unique index derives in the
/// persistence meta — never authored.
#[derive(Debug, Clone, Copy)]
pub struct RelationMeta {
    pub parent_field: &'static str,
    pub child_field: &'static str,
    /// Points at the directional vocabulary dict carrying the forward/
    /// inverse label pair.
    pub type_field: Option<&'static str>,
    /// Opts into deep-cycle (3+ hops, same-type edges) detection on insert.
    pub hierarchical: bool,
}

/// The cache facet carried in `EntityMeta` — `ttl_ms: None` is the bare
/// `@Cached()` form (no expiry, immutable data only), never the absent facet.
#[derive(Debug, Clone, Copy)]
pub struct CacheMeta {
    pub ttl_ms: Option<u32>,
}

/// The carried form of a `#[foreign_key]` declaration — the target names
/// the referenced TABLE (the rust-lane resolution contract: the TS lazy
/// thunk reads the target class META at meta-read time; the rust decl
/// pipeline is table-centric by golden contract — schema-ddl-generation
/// create/foreign-keys-inline).
#[derive(Debug, Clone, Copy)]
pub struct ForeignKeyMeta {
    pub target: &'static str,
    /// Referenced column on the target — `None` resolves the target key
    /// column at derivation (uuid by platform construction).
    pub column: Option<&'static str>,
    pub on_delete: Option<&'static str>,
    pub on_update: Option<&'static str>,
    pub name: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
pub struct SequenceMeta {
    pub pattern: &'static str,
    pub step: u32,
    pub start: u32,
    pub tz: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
pub struct PartitionMeta {
    pub interval: Option<&'static str>,
    pub keep_table: bool,
    pub premake: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub struct IndexMeta {
    pub name: Option<&'static str>,
    pub order: u32,
    pub using: Option<&'static str>,
    pub opclass: Option<&'static str>,
}

/// A `@Calculated` member — a SQL-projected read-only expression, never a
/// physical column. Carried separately from `columns` exactly like the TS
/// chain keeps its own `calculated` map.
#[derive(Debug, Clone, Copy)]
pub struct CalculatedMeta {
    pub property: &'static str,
    pub expr: &'static str,
    pub sql_name: Option<&'static str>,
    pub pg_type: Option<&'static str>,
    pub nullable: bool,
}

/// Domain-event emission control — the rust mirror of the reference
/// `EntityEventsConfig` (primebrick-dal-v3 entity/events.ts:123):
/// `false` silences the entity entirely, `{except:[...]}` silences the
/// listed write actions, absent = emitting (the default by design —
/// entity-decorators.ts:372-375). The action strings are the reference
/// write vocabulary (create/update/delete/restore/purge/duplicate and
/// the bulk family).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventsMeta {
    /// Absent declaration — every governed write emits (the default).
    Emitting,
    /// `events = false` — the entity never emits.
    Silenced,
    /// `events_except = "…"` — the listed write actions are silenced.
    Except(&'static [&'static str]),
}

/// Runtime verdict mirror of `entityEventsEnabled` (events.ts:186-193):
/// false → false, absent → true, except → membership test.
pub fn events_enabled(cfg: &EventsMeta, action: &str) -> bool {
    match cfg {
        EventsMeta::Silenced => false,
        EventsMeta::Emitting => true,
        EventsMeta::Except(actions) => !actions.contains(&action),
    }
}

/// Entity-level metadata — the projection of `#[entity(...)]` plus the
/// merged column set, capability-injected columns first (the parent-first
/// mixin order of the TS chain: auditable block, then deletable block,
/// then declared columns in declaration order).
#[derive(Debug, Clone, Copy)]
pub struct EntityMeta {
    pub entity_class: &'static str,
    pub table: &'static str,
    pub schema: &'static str,
    pub auditable: bool,
    pub deletable: bool,
    /// `@AuditTrail` — the opt-in audit-log table, orthogonal to audit
    /// columns (D-RS14).
    pub audit_trail: bool,
    pub audit_retention: Option<&'static str>,
    /// `@PublicEntity` — schema-less public exposure marker.
    pub public_entity: bool,
    /// RS-H6 item 1 — the emission control flag, mirror of the reference
    /// `@Entity(…, {events})` option. The governed write path gates on it.
    pub events: EventsMeta,
    /// RS-H6 item 7 — the entity carries the clone-audit triple
    /// (the `Clonable` mixin mirror): the fact derives at authoring time,
    /// the duplicate router reads it instead of a manual wiring.
    pub clonable: bool,
    /// RS-H6 item 3 — the cache facet, mirror of the reference `@Cached`:
    /// `cached = <ms>` carries the positive millisecond ttl (zero rejected
    /// at compile time exactly like the reference throw); the bare `cached`
    /// flag is the reference `@Cached()` form — cached without expiry, the
    /// immutable-data contract (cache-decorators.ts:53-60). `None` here
    /// means the entity is not cached at all.
    /// The cache plane derivation builds `CacheEntityFacts` from this fact
    /// plus the single `cache_key` column mark — zero manual wiring.
    pub cache: Option<CacheMeta>,
    /// RS-H6 item 5 — `relation(...)` mirror of the reference `@Relation`
    /// class decorator: the directed-edge facet. The served meta carries it
    /// verbatim, the ends serve immutable, the pair-unique index derives —
    /// every consequence is a derivation, never a manual wiring.
    pub relation: Option<RelationMeta>,
    pub columns: &'static [ColumnMeta],
    pub calculated: &'static [CalculatedMeta],
}

/// The contract every authored entity implements — explicit, never
/// registry magic (D-RS5): services declare their entity list themselves.
pub trait PrimebrickEntity {
    const META: EntityMeta;
}
