//! primebrick-dal-macros — compile-time entity authoring macros.
//!
//! The Rust answer to the TS decorator chain (plan D-RS4): an attribute
//! macro — never a derive, derives cannot inject fields — that parses the
//! FULL authoring vocabulary from day one (anti-Python invariant), injects
//! the capability columns into the struct itself, and emits the entity
//! metadata as compile-time consts. Vocabulary validation happens at
//! compile time: an unknown argument or an unmappable field type without
//! explicit `pg_type` is a compile error — the same contract violation the
//! TS chain throws at runtime, enforced earlier and never skippable.
//!
//! Type resolution mirrors the TS static chain
//! (primebrick-dal-v3/src/meta/entity-ts-to-pg.ts): explicit `pg_type`
//! wins, then semantic pins, then inference from the declared Rust type —
//! the Rust type annotation is never erased, so the syntactic inference is
//! authoritative here, never a fallback.

use proc_macro::TokenStream;
use quote::quote;
use syn::{Expr, ItemStruct, Lit, LitStr, Meta, Token, punctuated::Punctuated, spanned::Spanned};

fn parse_meta_list(args: proc_macro2::TokenStream) -> Result<Vec<Meta>, syn::Error> {
    let parser = Punctuated::<Meta, Token![,]>::parse_terminated;
    syn::parse::Parser::parse(parser, args.into()).map(|p| p.into_iter().collect())
}

fn nv_str<'a>(meta: &'a [Meta], key: &str) -> Option<&'a LitStr> {
    meta.iter().find_map(|m| match m {
        Meta::NameValue(nv) if nv.path.is_ident(key) => match &nv.value {
            Expr::Lit(syn::ExprLit {
                lit: Lit::Str(s), ..
            }) => Some(s),
            _ => None,
        },
        _ => None,
    })
}

fn nv_u32(meta: &[Meta], key: &str) -> Option<u32> {
    meta.iter().find_map(|m| match m {
        Meta::NameValue(nv) if nv.path.is_ident(key) => match &nv.value {
            Expr::Lit(syn::ExprLit {
                lit: Lit::Int(i), ..
            }) => i.base10_parse::<u32>().ok(),
            _ => None,
        },
        _ => None,
    })
}

fn nv_bool(meta: &[Meta], key: &str) -> Option<bool> {
    meta.iter().find_map(|m| match m {
        Meta::NameValue(nv) if nv.path.is_ident(key) => match &nv.value {
            Expr::Lit(syn::ExprLit {
                lit: Lit::Bool(b), ..
            }) => Some(b.value),
            _ => None,
        },
        _ => None,
    })
}

fn has_flag(meta: &[Meta], key: &str) -> bool {
    meta.iter()
        .any(|m| matches!(m, Meta::Path(p) if p.is_ident(key)))
}

const ENTITY_ARGS: &str = "table, schema, auditable, deletable, audit_trail, audit_retention, \n    public_entity, events, events_except, clonable, cached, relation";

/// Syntactic type shape of one struct field: the unwrapped type (Option
/// stripped) and the nullability the type system itself carries.
struct FieldShape {
    /// Base pg type inferred from the Rust type, before modifiers — `None`
    /// when the type is unmappable (the compile error is the contract).
    base_pg_type: Option<&'static str>,
    nullable_by_type: bool,
}

/// The last path segment is the type identity — `OffsetDateTime`,
/// `time::OffsetDateTime` and `::primebrick_dal_pg::time::OffsetDateTime`
/// are the same column kind.
fn last_segment_ident(ty: &syn::Type) -> Option<String> {
    if let syn::Type::Path(p) = ty {
        p.path.segments.last().map(|s| s.ident.to_string())
    } else {
        None
    }
}

/// Generic argument extraction — `Vec<T>`/`Option<T>` type-param shapes.
fn single_generic_arg(ty: &syn::Type) -> Option<&syn::Type> {
    if let syn::Type::Path(p) = ty
        && let Some(seg) = p.path.segments.last()
        && let syn::PathArguments::AngleBracketed(args) = &seg.arguments
        && args.args.len() == 1
        && let Some(syn::GenericArgument::Type(inner)) = args.args.first()
    {
        return Some(inner);
    }
    None
}

fn primitive_base(name: &str) -> Option<&'static str> {
    Some(match name {
        // text family — TS `string`/`String`
        "String" | "str" => "text",
        // exact integer family — Rust integers are exact, the natural PG
        // width is the honest mapping (no float8 demotion ever)
        "i16" => "int2",
        "i32" => "int4",
        "i64" => "int8",
        // float family — TS `number` equivalence lives here
        "f32" => "float4",
        "f64" => "float8",
        "bool" => "boolean",
        // instants — the TS `Date` counterpart; naive mirrors `timestamp`
        "OffsetDateTime" => "timestamptz",
        "PrimitiveDateTime" => "timestamp",
        // arbitrary-precision decimal — the primebrick-decimal crate type
        "Decimal" => "numeric",
        // dynamic jsonb document — the closed value model itself
        "Value" => "jsonb",
        _ => return None,
    })
}

fn shape_of(ty: &syn::Type) -> FieldShape {
    let Some(ident) = last_segment_ident(ty) else {
        return FieldShape {
            base_pg_type: None,
            nullable_by_type: false,
        };
    };
    if ident == "Option"
        && let Some(inner) = single_generic_arg(ty)
    {
        let inner_shape = shape_of(inner);
        return FieldShape {
            base_pg_type: inner_shape.base_pg_type,
            nullable_by_type: true,
        };
    }
    if ident == "Vec"
        && let Some(inner) = single_generic_arg(ty)
    {
        let inner_ident = last_segment_ident(inner).unwrap_or_default();
        if inner_ident == "u8" {
            // Vec<u8> is binary storage, never an int2 array
            return FieldShape {
                base_pg_type: Some("bytea"),
                nullable_by_type: false,
            };
        }
        if let Some(base) = primitive_base(&inner_ident) {
            // array of a scalar family — the element type spells itself
            // and never carries the array modifier here
            let arr: &'static str = match base {
                "text" => "text[]",
                "int2" => "int2[]",
                "int4" => "int4[]",
                "int8" => "int8[]",
                "float4" => "float4[]",
                "float8" => "float8[]",
                "boolean" => "boolean[]",
                "numeric" => "numeric[]",
                "timestamptz" => "timestamptz[]",
                _ => {
                    return FieldShape {
                        base_pg_type: None,
                        nullable_by_type: false,
                    };
                }
            };
            return FieldShape {
                base_pg_type: Some(arr),
                nullable_by_type: false,
            };
        }
    }
    FieldShape {
        base_pg_type: primitive_base(&ident),
        nullable_by_type: false,
    }
}

/// `applyTypeModifiers` verbatim (entity-ts-to-pg.ts:94-130) — length on
/// the text/char family spells `varchar(N)`, precision/scale spell
/// `numeric(p,s)` or the generic `(p,s)` form. Types already carrying
/// parentheses pass through untouched.
fn apply_type_modifiers(
    base: &str,
    length: Option<u32>,
    precision: Option<u32>,
    scale: Option<u32>,
    field_name: &str,
    errors: &mut Vec<proc_macro2::TokenStream>,
    span: proc_macro2::Span,
) -> String {
    let t = base.trim();
    if t.contains('(') {
        return t.to_string();
    }
    if let Some(len) = length {
        if len == 0 {
            errors.push(
                syn::Error::new(span, format!("Invalid length for {field_name}: {len}"))
                    .to_compile_error(),
            );
        } else if matches!(t, "text" | "varchar" | "character varying") {
            return format!("varchar({len})");
        } else if matches!(t, "char" | "character") {
            return format!("char({len})");
        } else if t == "vector" {
            return format!("vector({len})");
        }
    }
    if precision.is_some() || scale.is_some() {
        match (precision, scale) {
            (Some(p), _) if p > 0 => {
                let t2 = if t == "decimal" { "numeric" } else { t };
                return match scale {
                    Some(s) => format!("{t2}({p},{s})"),
                    None => format!("{t2}({p})"),
                };
            }
            (p, _) => {
                errors.push(
                    syn::Error::new(
                        span,
                        format!("Invalid precision for {field_name}: {}", p.unwrap_or(0)),
                    )
                    .to_compile_error(),
                );
            }
        }
    }
    t.to_string()
}

#[allow(clippy::too_many_lines)]
#[proc_macro_attribute]
pub fn entity(args: TokenStream, input: TokenStream) -> TokenStream {
    let args2: proc_macro2::TokenStream = args.into();
    let top = match parse_meta_list(args2) {
        Ok(m) => m,
        Err(e) => return e.to_compile_error().into(),
    };
    let mut errors: Vec<proc_macro2::TokenStream> = Vec::new();

    // ── entity-level vocabulary ─────────────────────────────────────────
    let known_entity = [
        "table",
        "schema",
        "auditable",
        "deletable",
        "audit_trail",
        "audit_retention",
        "public_entity",
        "events",
        "events_except",
        "clonable",
        "cached",
        "relation",
    ];
    for m in &top {
        let path = match m {
            Meta::Path(p) => Some(p),
            Meta::NameValue(nv) => Some(&nv.path),
            Meta::List(l) => Some(&l.path),
        };
        if let Some(p) = path
            && !known_entity.iter().any(|k| p.is_ident(k))
        {
            errors.push(
                syn::Error::new_spanned(
                    p,
                    format!("unknown entity argument — the authoring vocabulary is: {ENTITY_ARGS}"),
                )
                .to_compile_error(),
            );
        }
    }
    let Some(table_lit) = nv_str(&top, "table") else {
        return syn::Error::new(
            proc_macro2::Span::call_site(),
            "entity requires table = \"…\" — the SQL table name is never defaulted",
        )
        .to_compile_error()
        .into();
    };
    let table = table_lit.value();
    let schema = nv_str(&top, "schema").map_or_else(|| "public".to_string(), |s| s.value());
    let auditable = has_flag(&top, "auditable");
    let deletable = has_flag(&top, "deletable");
    let audit_trail = has_flag(&top, "audit_trail");
    let public_entity = has_flag(&top, "public_entity");
    let audit_retention = nv_str(&top, "audit_retention").map(|s| s.value());
    // RS-H6 item 1 — emission control authoring (mirror of the reference
    // `@Entity(…, {events})`): `events = false` silences the entity,
    // `events_except = "create,delete"` silences the listed write actions.
    // Mutually exclusive — declaring both is an authoring contradiction.
    let clonable = has_flag(&top, "clonable");
    let events_false = nv_bool(&top, "events") == Some(false);
    if nv_bool(&top, "events") == Some(true) {
        errors.push(
            syn::Error::new(
                proc_macro2::Span::call_site(),
                "events = true is not in the authoring vocabulary — emitting is the default                  by design; the flag exists only to opt OUT (events = false) or to except                  actions (events_except = \"…\")",
            )
            .to_compile_error(),
        );
    }
    let events_except: Vec<String> = nv_str(&top, "events_except")
        .map(|s| {
            s.value()
                .split(',')
                .map(|a| a.trim().to_string())
                .filter(|a| !a.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if events_false && !events_except.is_empty() {
        errors.push(
            syn::Error::new(
                proc_macro2::Span::call_site(),
                "events = false and events_except contradict each other — silencing the whole                  entity already covers every action; declare one or the other",
            )
            .to_compile_error(),
        );
    }
    // RS-H6 item 5 — relation authoring mirror of the reference `@Relation`
    // (entity-decorators.ts:1299-1305): parent_field/child_field mandatory,
    // type_field and hierarchical optional. The ends-must-be-@Ref validation
    // the reference runs at meta-read time runs here at COMPILE time — the
    // macro sees every declared field and its ref_entity marker.
    let mut rel_parent: Option<String> = None;
    let mut rel_child: Option<String> = None;
    let mut rel_type: Option<String> = None;
    let mut rel_hierarchical = false;
    for m in &top {
        if let Meta::List(l) = m
            && l.path.is_ident("relation")
        {
            let nested: Vec<Meta> =
                match l.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) {
                    Ok(p) => p.into_iter().collect(),
                    Err(e) => return e.to_compile_error().into(),
                };
            rel_parent = nv_str(&nested, "parent_field").map(|s| s.value());
            rel_child = nv_str(&nested, "child_field").map(|s| s.value());
            rel_type = nv_str(&nested, "type_field").map(|s| s.value());
            rel_hierarchical = has_flag(&nested, "hierarchical");
        }
    }
    let relation_declared = rel_parent.is_some() || rel_child.is_some() || rel_type.is_some();
    if relation_declared && (rel_parent.is_none() || rel_child.is_none()) {
        errors.push(
            syn::Error::new(
                proc_macro2::Span::call_site(),
                "relation requires both parent_field = \"…\" and child_field = \"…\" — an edge needs two distinct ends (entity-decorators.ts:1282-1298)",
            )
            .to_compile_error(),
        );
    }
    if let (Some(p), Some(c)) = (&rel_parent, &rel_child)
        && p == c
    {
        errors.push(
            syn::Error::new(
                proc_macro2::Span::call_site(),
                format!(
                    "relation parent_field and child_field both name \"{p}\" — an edge needs two distinct ends"
                ),
            )
            .to_compile_error(),
        );
    }

    // RS-H6 item 3 — cache authoring mirror of the reference `@Cached(ttl)`
    // (cache-decorators.ts:53-60): the ttl is mandatory when the facet is
    // declared, must be positive — zero/negative ttls are a compile error,
    // exactly like the reference throw at class-eval time.
    let cached_flag = has_flag(&top, "cached");
    let cached_ttl: Option<u32> = nv_u32(&top, "cached");
    if cached_ttl == Some(0) {
        errors.push(
            syn::Error::new(
                proc_macro2::Span::call_site(),
                "cached = 0 is not in the authoring vocabulary — the reference @Cached throws                  on non-positive ttl; declare a positive millisecond ttl",
            )
            .to_compile_error(),
        );
    }

    let mut item_struct = match syn::parse::<ItemStruct>(input) {
        Ok(s) => s,
        Err(e) => return e.to_compile_error().into(),
    };
    let name = item_struct.ident.clone();

    // ── per-field vocabulary consumption ────────────────────────────────
    let mut declared: Vec<proc_macro2::TokenStream> = Vec::new();
    let mut calculated: Vec<proc_macro2::TokenStream> = Vec::new();
    let mut declared_column_names_cache_key: Vec<String> = Vec::new();
    let mut declared_ref_fields: Vec<String> = Vec::new();
    if let syn::Fields::Named(fields) = &mut item_struct.fields {
        for field in &mut fields.named {
            let Some(ident) = field.ident.clone() else {
                continue;
            };
            let fname = ident.to_string();
            let span = field.span();

            let mut key = false;
            let mut key_generated: Option<String> = None;
            let mut unique = false;
            let mut uniques_group: Option<String> = None;
            let mut sql_name: Option<String> = None;
            let mut explicit_pg_type: Option<String> = None;
            let mut length: Option<u32> = None;
            let mut precision: Option<u32> = None;
            let mut scale: Option<u32> = None;
            let mut nullable_opt: Option<bool> = None;
            let mut default_sql: Option<String> = None;
            let mut write_mode: Option<String> = None;
            let mut cast_in_join: Option<String> = None;
            let mut depends_on: Option<String> = None;
            let mut cache_key = false;
            let mut fk_target: Option<String> = None;
            let mut fk_column: Option<String> = None;
            let mut fk_on_delete: Option<String> = None;
            let mut fk_on_update: Option<String> = None;
            let mut fk_name: Option<String> = None;
            let mut ref_entity: Option<String> = None;
            let mut audit: Option<String> = None;
            let mut deletable: Option<String> = None;
            let mut not_column = false;
            let mut clone_facet: Option<String> = None;
            let mut sequence: Option<SequenceTuple> = None;
            let mut iana_of: Option<String> = None;
            let mut field_secured = false;
            let mut secured_hot = false;
            let mut personal_data = false;
            let mut partition: Option<PartitionTuple> = None;
            let mut retention: Option<String> = None;
            let mut index: Option<IndexTuple> = None;
            let mut calculated_expr: Option<String> = None;
            let mut calculated_pg_type: Option<String> = None;
            let mut calculated_sql_name: Option<String> = None;
            let mut calculated_nullable = false;

            const FIELD_ATTRS: [&str; 17] = [
                "key",
                "unique",
                "column",
                "foreign_key",
                "cache_key",
                "ref_entity",
                "calculated",
                "not_column",
                "clone_field",
                "sequence_field",
                "iana_of",
                "field_secured",
                "partition",
                "retention",
                "index",
                "audit_field",
                "deletable_field",
            ];
            for attr in field
                .attrs
                .iter()
                .filter(|a| FIELD_ATTRS.iter().any(|k| a.path().is_ident(k)))
            {
                if attr.path().is_ident("key") {
                    key = true;
                    if let Ok(nested) =
                        attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    {
                        let nested: Vec<Meta> = nested.into_iter().collect();
                        key_generated = nv_str(&nested, "generated").map(|s| s.value());
                    }
                } else if attr.path().is_ident("unique") {
                    unique = true;
                    if let Ok(nested) =
                        attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    {
                        let nested: Vec<Meta> = nested.into_iter().collect();
                        uniques_group = nv_str(&nested, "name").map(|s| s.value());
                    }
                } else if attr.path().is_ident("column") {
                    if let Ok(nested) =
                        attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    {
                        let nested: Vec<Meta> = nested.into_iter().collect();
                        sql_name = nv_str(&nested, "sql_name").map(|s| s.value());
                        explicit_pg_type = nv_str(&nested, "pg_type").map(|s| s.value());
                        length = nv_u32(&nested, "length");
                        precision = nv_u32(&nested, "precision");
                        scale = nv_u32(&nested, "scale");
                        nullable_opt = nv_bool(&nested, "nullable");
                        default_sql = nv_str(&nested, "default_sql").map(|s| s.value());
                        write_mode = nv_str(&nested, "write_mode").map(|s| s.value());
                        cast_in_join = nv_str(&nested, "cast_in_join").map(|s| s.value());
                        depends_on = nv_str(&nested, "depends_on").map(|s| s.value());
                    }
                } else if attr.path().is_ident("foreign_key") {
                    // RS-H6 item 2 — the physical REFERENCES declaration, mirror of
                    // the reference `@ForeignKey(() => Target, opts)`: target names
                    // the referenced TABLE (the rust lane resolution contract — the
                    // TS lazy thunk reads the target class META, the rust decl
                    // pipeline is table-centric by golden contract).
                    if let Ok(nested) =
                        attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    {
                        let nested: Vec<Meta> = nested.into_iter().collect();
                        fk_target = nv_str(&nested, "target").map(|s| s.value());
                        fk_column = nv_str(&nested, "column").map(|s| s.value());
                        fk_on_delete = nv_str(&nested, "on_delete").map(|s| s.value());
                        fk_on_update = nv_str(&nested, "on_update").map(|s| s.value());
                        fk_name = nv_str(&nested, "name").map(|s| s.value());
                        const FK_ACTIONS: [&str; 5] = [
                            "restrict",
                            "cascade",
                            "set_null",
                            "set_default",
                            "no_action",
                        ];
                        for (val, label) in
                            [(&fk_on_delete, "on_delete"), (&fk_on_update, "on_update")]
                        {
                            if let Some(v) = val
                                && !FK_ACTIONS.contains(&v.as_str())
                            {
                                errors.push(
                                    syn::Error::new(
                                        span,
                                        format!(
                                            "foreign_key {label} = \"{v}\" is not in the vocabulary — the reference ForeignKeyAction is: restrict, cascade, set_null, set_default, no_action"
                                        ),
                                    )
                                    .to_compile_error(),
                                );
                            }
                        }
                        if fk_target.is_none() {
                            errors.push(
                                syn::Error::new(
                                    span,
                                    "foreign_key requires target = \"<table>\" — the referenced table is never defaulted",
                                )
                                .to_compile_error(),
                            );
                        }
                    }
                } else if attr.path().is_ident("cache_key") {
                    cache_key = true;
                } else if attr.path().is_ident("ref_entity") {
                    if let Ok(lit) = attr.parse_args::<LitStr>() {
                        ref_entity = Some(lit.value());
                    }
                } else if attr.path().is_ident("audit_field") {
                    if let Ok(lit) = attr.parse_args::<LitStr>() {
                        audit = Some(lit.value());
                    }
                } else if attr.path().is_ident("deletable_field") {
                    if let Ok(lit) = attr.parse_args::<LitStr>() {
                        deletable = Some(lit.value());
                    }
                } else if attr.path().is_ident("not_column") {
                    not_column = true;
                } else if attr.path().is_ident("calculated") {
                    if let Ok(nested) =
                        attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    {
                        let nested: Vec<Meta> = nested.into_iter().collect();
                        calculated_expr = nv_str(&nested, "expr").map(|s| s.value());
                        calculated_pg_type = nv_str(&nested, "pg_type").map(|s| s.value());
                        calculated_sql_name = nv_str(&nested, "sql_name").map(|s| s.value());
                        calculated_nullable = nv_bool(&nested, "nullable").unwrap_or(false);
                    }
                } else if attr.path().is_ident("clone_field") {
                    clone_facet = Some("cloned_from".to_string());
                    if let Ok(nested) =
                        attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    {
                        let nested: Vec<Meta> = nested.into_iter().collect();
                        if has_flag(&nested, "cloned_at") {
                            clone_facet = Some("cloned_at".to_string());
                        } else if has_flag(&nested, "cloned_by") {
                            clone_facet = Some("cloned_by".to_string());
                        }
                    }
                } else if attr.path().is_ident("sequence_field") {
                    if let Ok(nested) =
                        attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    {
                        let nested: Vec<Meta> = nested.into_iter().collect();
                        if let Some(pattern) = nv_str(&nested, "pattern").map(|s| s.value()) {
                            sequence = Some((
                                pattern,
                                nv_u32(&nested, "step").unwrap_or(1),
                                nv_u32(&nested, "start").unwrap_or(1),
                                nv_str(&nested, "tz").map(|s| s.value()),
                            ));
                        }
                    }
                } else if attr.path().is_ident("iana_of") {
                    if let Ok(lit) = attr.parse_args::<LitStr>() {
                        iana_of = Some(lit.value());
                    }
                } else if attr.path().is_ident("field_secured") {
                    field_secured = true;
                    if let Ok(nested) =
                        attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    {
                        let nested: Vec<Meta> = nested.into_iter().collect();
                        secured_hot = has_flag(&nested, "hot");
                        personal_data = has_flag(&nested, "personal_data");
                    }
                } else if attr.path().is_ident("partition") {
                    partition = Some((None, false, None));
                    if let Ok(nested) =
                        attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    {
                        let nested: Vec<Meta> = nested.into_iter().collect();
                        partition = Some((
                            nv_str(&nested, "interval").map(|s| s.value()),
                            nv_bool(&nested, "keep_table").unwrap_or(false),
                            nv_u32(&nested, "premake"),
                        ));
                    }
                } else if attr.path().is_ident("retention") {
                    if let Ok(lit) = attr.parse_args::<LitStr>() {
                        retention = Some(lit.value());
                    }
                } else if attr.path().is_ident("index") {
                    index = Some((None, 0, None, None));
                    if let Ok(nested) =
                        attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    {
                        let nested: Vec<Meta> = nested.into_iter().collect();
                        index = Some((
                            nv_str(&nested, "name").map(|s| s.value()),
                            nv_u32(&nested, "order").unwrap_or(0),
                            nv_str(&nested, "using").map(|s| s.value()),
                            nv_str(&nested, "opclass").map(|s| s.value()),
                        ));
                    }
                }
            }
            // consumed attributes never reach the compiler — anything left
            // over (doc comments, cfg, genuinely foreign attrs) stays.
            field
                .attrs
                .retain(|a| !FIELD_ATTRS.iter().any(|k| a.path().is_ident(k)));

            if let Some(expr) = calculated_expr {
                let prop = fname.clone();
                let cpt = calculated_pg_type;
                let csn = calculated_sql_name;
                let cpt_t = opt_str_tokens(&cpt);
                let csn_t = opt_str_tokens(&csn);
                calculated.push(quote! {
                    ::primebrick_dal_pg::meta::CalculatedMeta {
                        property: #prop,
                        expr: #expr,
                        sql_name: #csn_t,
                        pg_type: #cpt_t,
                        nullable: #calculated_nullable,
                    }
                });
                continue;
            }
            if not_column {
                // plain runtime member — never persistence metadata, exactly
                // like the TS chain blocks the implicit-column convention.
                continue;
            }

            // ── type resolution: explicit > key-identity pin > inference ──
            let shape = shape_of(&field.ty);
            let nullable = match nullable_opt {
                Some(declared) => {
                    if declared != shape.nullable_by_type {
                        errors.push(
                            syn::Error::new(
                                span,
                                format!(
                                    "{fname}: nullable = {declared} contradicts the field type — \
                                     in Rust the type system carries nullability: Option<T> IS \
                                     nullable, T is not. Drop the redundant option or fix the type."
                                ),
                            )
                            .to_compile_error(),
                        );
                    }
                    declared
                }
                None => shape.nullable_by_type,
            };
            let identity_pin = key && key_generated.as_deref().unwrap_or("identity") == "identity";
            let base: Option<String> = if let Some(explicit) = explicit_pg_type.clone() {
                Some(explicit.trim().to_string())
            } else if identity_pin {
                // @Key() identity columns are surrogate int8 by construction
                // (entity-ts-to-pg.ts:214) — the decorator semantics pin the
                // storage regardless of the annotated type.
                Some("int8".to_string())
            } else {
                shape.base_pg_type.map(str::to_string)
            };
            let Some(base) = base else {
                errors.push(
                    syn::Error::new(
                        span,
                        format!(
                            "Unmappable type on {fname} — declare pg_type explicitly in \
                             #[column(pg_type = \"…\")], exactly like the TS chain requires \
                             @Column({{ pgType }}) for types the inference cannot map"
                        ),
                    )
                    .to_compile_error(),
                );
                continue;
            };
            let pg_type =
                apply_type_modifiers(&base, length, precision, scale, &fname, &mut errors, span);

            // uuid key/unique columns default to uuidv7() — the canonical
            // generated identity (entity-decorators.ts:1675-1683).
            if default_sql.is_none()
                && pg_type == "uuid"
                && (key || (unique && uniques_group.is_none()))
            {
                default_sql = Some("uuidv7()".to_string());
            }

            if cache_key {
                declared_column_names_cache_key.push(fname.clone());
            }
            if ref_entity.is_some() {
                declared_ref_fields.push(fname.clone());
            }
            declared.push(build_column_tokens(ColumnInputs {
                fname,
                sql_name,
                pg_type,
                nullable,
                key,
                key_generated,
                unique,
                audit,
                deletable,
                ref_entity,
                default_sql,
                length,
                precision,
                scale,
                write_mode,
                clone_facet,
                sequence,
                iana_of,
                field_secured,
                secured_hot,
                personal_data,
                partition,
                retention,
                index,
                cast_in_join,
                depends_on,
                cache_key,
                fk_target,
                fk_column,
                fk_on_delete,
                fk_on_update,
                fk_name,
            }));
        }
    }

    // RS-H6 item 3 — cache_key uniqueness: the reference surface carries at
    // most one @CacheKey property; two marked columns are an authoring
    // contradiction the composition cannot resolve — compile error.
    let cache_key_marks = declared_column_names_cache_key.len();
    if cache_key_marks > 1 {
        errors.push(
            syn::Error::new(
                proc_macro2::Span::call_site(),
                format!(
                    "cache_key is declared on {cache_key_marks} columns — the reference @CacheKey surface is singular; mark exactly one column"
                ),
            )
            .to_compile_error(),
        );
    }

    // RS-H6 item 5 — the relation ends must resolve to declared ref fields:
    // the reference validates this at meta-read time (entity-decorators.ts
    // :2203-2210), the macro promotes the same contract to compile time.
    if relation_declared {
        for (maybe_field, role) in [(&rel_parent, "parent_field"), (&rel_child, "child_field")] {
            if let Some(f) = maybe_field
                && !declared_ref_fields.iter().any(|d| d == f)
            {
                errors.push(
                    syn::Error::new(
                        proc_macro2::Span::call_site(),
                        format!(
                            "relation {role} \"{f}\" must name a declared field carrying #[ref_entity] — relation ends are entity references by definition"
                        ),
                    )
                    .to_compile_error(),
                );
            }
        }
        if let Some(t) = &rel_type
            && !declared_ref_fields.iter().any(|d| d == t)
        {
            errors.push(
                syn::Error::new(
                    proc_macro2::Span::call_site(),
                    format!(
                        "relation type_field \"{t}\" must name a declared field carrying #[ref_entity] — the type vocabulary is an entity reference by definition"
                    ),
                )
                .to_compile_error(),
            );
        }
    }

    // ── capability injection — auditable then deletable, the parent-first
    //    mixin order of the TS chain (entity-base.ts:39-76). The injected
    //    columns precede the declared ones in META, exactly as the runtime
    //    chain merges ancestor-first. ─────────────────────────────────────
    let instant_ty: proc_macro2::TokenStream = quote!(::primebrick_dal_pg::time::OffsetDateTime);
    let mut capability_columns: Vec<proc_macro2::TokenStream> = Vec::new();
    if let syn::Fields::Named(fields) = &mut item_struct.fields {
        if auditable {
            fields
                .named
                .push(syn::parse_quote!(pub created_at: #instant_ty));
            fields.named.push(syn::parse_quote!(pub created_by: String));
            fields
                .named
                .push(syn::parse_quote!(pub updated_at: #instant_ty));
            fields.named.push(syn::parse_quote!(pub updated_by: String));
            fields.named.push(syn::parse_quote!(pub version: i32));
            for (n, pg, audit_kind, refr, def) in [
                (
                    "created_at",
                    "timestamptz",
                    "created_at",
                    None,
                    Some("clock_timestamp()"),
                ),
                (
                    "created_by",
                    "text",
                    "created_by",
                    Some("user_profile"),
                    Some("'system'"),
                ),
                (
                    "updated_at",
                    "timestamptz",
                    "updated_at",
                    None,
                    Some("clock_timestamp()"),
                ),
                (
                    "updated_by",
                    "text",
                    "updated_by",
                    Some("user_profile"),
                    Some("'system'"),
                ),
                ("version", "int4", "version", None, Some("1")),
            ] {
                capability_columns.push(build_column_tokens(ColumnInputs {
                    fname: n.to_string(),
                    sql_name: None,
                    pg_type: pg.to_string(),
                    nullable: false,
                    key: false,
                    key_generated: None,
                    unique: false,
                    audit: Some(audit_kind.to_string()),
                    deletable: None,
                    ref_entity: refr.map(str::to_string),
                    default_sql: def.map(str::to_string),
                    length: None,
                    precision: None,
                    scale: None,
                    write_mode: None,
                    clone_facet: None,
                    sequence: None,
                    iana_of: None,
                    field_secured: false,
                    secured_hot: false,
                    personal_data: false,
                    partition: None,
                    retention: None,
                    index: None,
                    cast_in_join: None,
                    depends_on: None,
                    cache_key: false,
                    fk_target: None,
                    fk_column: None,
                    fk_on_delete: None,
                    fk_on_update: None,
                    fk_name: None,
                }));
            }
        }
        if deletable {
            fields
                .named
                .push(syn::parse_quote!(pub deleted_at: Option<#instant_ty>));
            fields
                .named
                .push(syn::parse_quote!(pub deleted_by: Option<String>));
            for (n, pg, refr) in [
                ("deleted_at", "timestamptz", None),
                ("deleted_by", "text", Some("user_profile")),
            ] {
                capability_columns.push(build_column_tokens(ColumnInputs {
                    fname: n.to_string(),
                    sql_name: None,
                    pg_type: pg.to_string(),
                    nullable: true,
                    key: false,
                    key_generated: None,
                    unique: false,
                    audit: None,
                    deletable: Some(n.to_string()),
                    ref_entity: refr.map(str::to_string),
                    default_sql: None,
                    length: None,
                    precision: None,
                    scale: None,
                    write_mode: None,
                    clone_facet: None,
                    sequence: None,
                    iana_of: None,
                    field_secured: false,
                    secured_hot: false,
                    personal_data: false,
                    partition: None,
                    retention: None,
                    index: None,
                    cast_in_join: None,
                    depends_on: None,
                    cache_key: false,
                    fk_target: None,
                    fk_column: None,
                    fk_on_delete: None,
                    fk_on_update: None,
                    fk_name: None,
                }));
            }
        }
    }

    // ── clonable capability injection (RS-H6 item 7) — the `Clonable`
    //    mixin mirror (entity-base.ts:82-96): the immutable clone-audit
    //    triple cloned_from/cloned_at/cloned_by, written once at clone
    //    time, never user-editable. Struct fields first, then the META
    //    columns in the same parent-first cascade as auditable/deletable.
    if clonable && let syn::Fields::Named(fields) = &mut item_struct.fields {
        fields
            .named
            .push(syn::parse_quote!(pub cloned_from: Option<String>));
        fields
            .named
            .push(syn::parse_quote!(pub cloned_at: Option<#instant_ty>));
        fields
            .named
            .push(syn::parse_quote!(pub cloned_by: Option<String>));
        for (n, pg, refr) in [
            ("cloned_from", "uuid", None),
            ("cloned_at", "timestamptz", None),
            ("cloned_by", "text", Some("user_profile")),
        ] {
            let facet = match n {
                "cloned_from" => "CLONED_FROM",
                "cloned_at" => "CLONED_AT",
                _ => "CLONED_BY",
            };
            capability_columns.push(build_column_tokens(ColumnInputs {
                fname: n.to_string(),
                sql_name: None,
                pg_type: pg.to_string(),
                nullable: true,
                key: false,
                key_generated: None,
                unique: false,
                audit: None,
                deletable: None,
                ref_entity: refr.map(str::to_string),
                default_sql: None,
                length: None,
                precision: None,
                scale: None,
                write_mode: None,
                clone_facet: Some(facet.to_string()),
                sequence: None,
                iana_of: None,
                field_secured: false,
                secured_hot: false,
                personal_data: false,
                partition: None,
                retention: None,
                index: None,
                cast_in_join: None,
                depends_on: None,
                cache_key: false,
                fk_target: None,
                fk_column: None,
                fk_on_delete: None,
                fk_on_update: None,
                fk_name: None,
            }));
        }
    }

    let errors_tokens: Vec<proc_macro2::TokenStream> = errors;
    let audit_retention_tokens = opt_str_tokens(&audit_retention);
    let relation_tokens: proc_macro2::TokenStream =
        if let (Some(p), Some(c)) = (&rel_parent, &rel_child) {
            let p_lit = syn::LitStr::new(p, proc_macro2::Span::call_site());
            let c_lit = syn::LitStr::new(c, proc_macro2::Span::call_site());
            let t_tokens = opt_str_tokens(&rel_type);
            quote!(
                Some(::primebrick_dal_pg::meta::RelationMeta {
                    parent_field: #p_lit,
                    child_field: #c_lit,
                    type_field: #t_tokens,
                    hierarchical: #rel_hierarchical,
                })
            )
        } else {
            quote!(None)
        };

    let cache_tokens: proc_macro2::TokenStream = match (cached_flag, cached_ttl) {
        (true, None) => {
            quote!(Some(::primebrick_dal_pg::meta::CacheMeta { ttl_ms: None }))
        }
        (_, Some(ms)) => {
            quote!(Some(::primebrick_dal_pg::meta::CacheMeta { ttl_ms: Some(#ms) }))
        }
        _ => quote!(None),
    };

    // RS-H6 item 1 — the emission-control tokens: default Emitting,
    // `events = false` Silenced, `events_except` the verbatim action list.
    let events_tokens: proc_macro2::TokenStream = if events_false {
        quote!(::primebrick_dal_pg::meta::EventsMeta::Silenced)
    } else if events_except.is_empty() {
        quote!(::primebrick_dal_pg::meta::EventsMeta::Emitting)
    } else {
        let actions = events_except.iter().map(|a| {
            let lit = syn::LitStr::new(a, proc_macro2::Span::call_site());
            quote!(#lit)
        });
        quote!(::primebrick_dal_pg::meta::EventsMeta::Except(&[#(#actions),*]))
    };

    let expanded = quote! {
        #item_struct

        #(#errors_tokens)*

        impl ::primebrick_dal_pg::meta::PrimebrickEntity for #name {
            const META: ::primebrick_dal_pg::meta::EntityMeta =
                ::primebrick_dal_pg::meta::EntityMeta {
                    entity_class: stringify!(#name),
                    table: #table,
                    schema: #schema,
                    auditable: #auditable,
                    deletable: #deletable,
                    audit_trail: #audit_trail,
                    audit_retention: #audit_retention_tokens,
                    public_entity: #public_entity,
                    events: #events_tokens,
                    clonable: #clonable,
                    cache: #cache_tokens,
                    relation: #relation_tokens,
                    columns: &[#(#capability_columns,)* #(#declared),*],
                    calculated: &[#(#calculated),*],
                };
        }
    };
    expanded.into()
}

type SequenceTuple = (String, u32, u32, Option<String>);
type PartitionTuple = (Option<String>, bool, Option<u32>);
type IndexTuple = (Option<String>, u32, Option<String>, Option<String>);

struct ColumnInputs {
    fname: String,
    sql_name: Option<String>,
    pg_type: String,
    nullable: bool,
    key: bool,
    key_generated: Option<String>,
    unique: bool,
    audit: Option<String>,
    deletable: Option<String>,
    ref_entity: Option<String>,
    default_sql: Option<String>,
    length: Option<u32>,
    precision: Option<u32>,
    scale: Option<u32>,
    write_mode: Option<String>,
    clone_facet: Option<String>,
    sequence: Option<SequenceTuple>,
    iana_of: Option<String>,
    field_secured: bool,
    secured_hot: bool,
    personal_data: bool,
    partition: Option<PartitionTuple>,
    retention: Option<String>,
    index: Option<IndexTuple>,
    cast_in_join: Option<String>,
    depends_on: Option<String>,
    cache_key: bool,
    fk_target: Option<String>,
    fk_column: Option<String>,
    fk_on_delete: Option<String>,
    fk_on_update: Option<String>,
    fk_name: Option<String>,
}

fn opt_str_tokens(v: &Option<String>) -> proc_macro2::TokenStream {
    match v {
        Some(s) => quote!(Some(#s)),
        None => quote!(None),
    }
}

fn opt_u32_tokens(v: &Option<u32>) -> proc_macro2::TokenStream {
    match v {
        Some(n) => quote!(Some(#n)),
        None => quote!(None),
    }
}

#[allow(clippy::too_many_lines)]
fn build_column_tokens(c: ColumnInputs) -> proc_macro2::TokenStream {
    let sql_name = c.sql_name.unwrap_or_else(|| c.fname.clone());
    let prop = c.fname;
    let pg_type = c.pg_type;
    let nullable = c.nullable;
    let key = c.key;
    let unique = c.unique;
    let audit = opt_str_tokens(&c.audit);
    let deletable = opt_str_tokens(&c.deletable);
    let ref_entity = opt_str_tokens(&c.ref_entity);
    let default_sql = opt_str_tokens(&c.default_sql);
    let length = opt_u32_tokens(&c.length);
    let precision = opt_u32_tokens(&c.precision);
    let scale = opt_u32_tokens(&c.scale);
    let write_mode = opt_str_tokens(&c.write_mode);
    let clone_facet = opt_str_tokens(&c.clone_facet);
    let key_generated = opt_str_tokens(&c.key_generated);
    let sequence = match &c.sequence {
        Some((pattern, step, start, tz)) => {
            let tz_t = opt_str_tokens(tz);
            quote!(Some(::primebrick_dal_pg::meta::SequenceMeta {
                pattern: #pattern,
                step: #step,
                start: #start,
                tz: #tz_t,
            }))
        }
        None => quote!(None),
    };
    let iana_of = opt_str_tokens(&c.iana_of);
    let field_secured = c.field_secured;
    let secured_hot = c.secured_hot;
    let personal_data = c.personal_data;
    let partition = match &c.partition {
        Some((interval, keep_table, premake)) => {
            let interval_t = opt_str_tokens(interval);
            let premake_t = opt_u32_tokens(premake);
            quote!(Some(::primebrick_dal_pg::meta::PartitionMeta {
                interval: #interval_t,
                keep_table: #keep_table,
                premake: #premake_t,
            }))
        }
        None => quote!(None),
    };
    let retention = opt_str_tokens(&c.retention);
    let index = match &c.index {
        Some((name, order, using, opclass)) => {
            let name_t = opt_str_tokens(name);
            let using_t = opt_str_tokens(using);
            let opclass_t = opt_str_tokens(opclass);
            quote!(Some(::primebrick_dal_pg::meta::IndexMeta {
                name: #name_t,
                order: #order,
                using: #using_t,
                opclass: #opclass_t,
            }))
        }
        None => quote!(None),
    };
    let cast_in_join = opt_str_tokens(&c.cast_in_join);
    let depends_on = opt_str_tokens(&c.depends_on);
    let cache_key = c.cache_key;
    let foreign_key_tokens: proc_macro2::TokenStream = match &c.fk_target {
        None => quote!(None),
        Some(t) => {
            let target = syn::LitStr::new(t, proc_macro2::Span::call_site());
            let column = opt_str_tokens(&c.fk_column);
            let on_delete = opt_str_tokens(&c.fk_on_delete);
            let on_update = opt_str_tokens(&c.fk_on_update);
            let name = opt_str_tokens(&c.fk_name);
            quote!(
                Some(::primebrick_dal_pg::meta::ForeignKeyMeta {
                    target: #target,
                    column: #column,
                    on_delete: #on_delete,
                    on_update: #on_update,
                    name: #name,
                })
            )
        }
    };
    quote! {
        ::primebrick_dal_pg::meta::ColumnMeta {
            name: #sql_name,
            property: #prop,
            pg_type: #pg_type,
            nullable: #nullable,
            key: #key,
            key_generated: #key_generated,
            unique: #unique,
            audit: #audit,
            deletable: #deletable,
            ref_entity: #ref_entity,
            default_sql: #default_sql,
            length: #length,
            precision: #precision,
            scale: #scale,
            write_mode: #write_mode,
            clone_facet: #clone_facet,
            sequence: #sequence,
            iana_of: #iana_of,
            field_secured: #field_secured,
            secured_hot: #secured_hot,
            personal_data: #personal_data,
            partition: #partition,
            retention: #retention,
            index: #index,
            cast_in_join: #cast_in_join,
            depends_on: #depends_on,
            cache_key: #cache_key,
            foreign_key: #foreign_key_tokens,
        }
    }
}
