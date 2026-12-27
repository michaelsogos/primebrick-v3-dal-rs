//! primebrick-db — the migration-provenance CLI of the rust lane.
//!
//! Mirror of the canonical TS `primebrick-db` command surface (dal-v3
//! src/cli/primebrick-db.ts) in sign/keygen/verify scope — the commands the
//! brick authoring loop needs:
//!
//!   primebrick-db keygen --key-id <id> [--trust dev|release] [--out <db-meta-dir>]
//!       generate an ed25519 keypair; the private key goes to the canonical
//!       custody home (~/.primebrick/keys/<id>.ed25519.pkcs8.b64) — never
//!       committed, never printed-dependent (R.46 custody-is-construction).
//!       With --out the public key lands in <db-meta-dir>/keys.json.
//!   primebrick-db sign --db-meta <dir> --key-id <id> [--key <b64|@file>]
//!       re-hash every patch on disk (EOL-normalized sha256), rebuild the
//!       manifest and seal it with the ed25519 signature.
//!   primebrick-db verify --db-meta <dir> [--trust dev,release]
//!       verify MANIFEST.json against keys.json — the same check the engine
//!       runs at boot.

use std::path::{Path, PathBuf};
use std::process::exit;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use primebrick_core::{Value, ext_json_parse, ext_json_stringify};
use primebrick_dal_pg::migrations::engine::{
    normalize_patch_eol, patch_name_from_filename, sha256_hex,
};
use primebrick_dal_pg::migrations::manifest::{
    load_keyring, load_manifest, sign_manifest, verify_manifest,
};

fn usage() -> ! {
    eprintln!(
        "usage:\n  primebrick-db keygen --key-id <id> [--trust dev|release] [--out <db-meta-dir>]\n  primebrick-db sign   --db-meta <dir> --key-id <id> [--key <b64|@file>]\n  primebrick-db verify --db-meta <dir> [--trust dev,release]"
    );
    exit(2);
}

fn parse_flags(args: &[String]) -> std::collections::HashMap<String, String> {
    let mut flags = std::collections::HashMap::new();
    let mut i = 0;
    while i < args.len() {
        if let Some(name) = args[i].strip_prefix("--") {
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                flags.insert(name.to_string(), args[i + 1].clone());
                i += 2;
            } else {
                flags.insert(name.to_string(), "true".to_string());
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    flags
}

fn need<'a>(flags: &'a std::collections::HashMap<String, String>, key: &str) -> &'a str {
    match flags.get(key) {
        Some(v) => v.as_str(),
        None => {
            eprintln!("missing --{key}");
            usage();
        }
    }
}

/// Canonical dev-key custody home — byte-mirror of the TS canonicalKeyHome:
/// outside every repo and outside the wipeable temp, so custody survives
/// git cleans, re-clones and temp wipes by construction.
fn canonical_key_home() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .expect("HOME/USERPROFILE — cannot resolve the canonical key home");
    Path::new(&home).join(".primebrick").join("keys")
}

fn canonical_key_path(key_id: &str) -> PathBuf {
    canonical_key_home().join(format!("{key_id}.ed25519.pkcs8.b64"))
}

/// ISO-8601 UTC timestamp in the exact `new Date().toISOString()` shape —
/// millis precision, Z suffix (data inside the signed manifest; the format
/// itself is not contractual but cross-implementation sameness is free here).
fn iso_now() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.millisecond()
    )
}

fn list_sql_files(patches_dir: &Path) -> Vec<String> {
    let mut files: Vec<String> = std::fs::read_dir(patches_dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n.to_lowercase().ends_with(".sql"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

fn hash_patches(patches_dir: &Path) -> Vec<(String, Value)> {
    let mut entries = Vec::new();
    for f in list_sql_files(patches_dir) {
        let body = std::fs::read_to_string(patches_dir.join(&f))
            .unwrap_or_else(|e| panic!("patch unreadable {f}: {e}"));
        entries.push((
            patch_name_from_filename(&f),
            Value::string(sha256_hex(&normalize_patch_eol(&body))),
        ));
    }
    entries
}

fn cmd_keygen(flags: &std::collections::HashMap<String, String>) {
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};

    let key_id = need(flags, "key-id");
    let trust = flags.get("trust").map(String::as_str).unwrap_or("dev");
    if trust != "dev" && trust != "release" {
        eprintln!("--trust must be dev or release");
        exit(2);
    }

    // OS entropy → seed → keypair. rand_core 0.10 reshaped the OsRng surface
    // away from the re-export ed25519-dalek carries; getrandom::fill is the
    // direct stable seam (already in the transitive tree at the same pin).
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS entropy unavailable");
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    let priv_b64 = B64.encode(signing.to_pkcs8_der().expect("pkcs8 encode").as_bytes());
    let pub_b64 = B64.encode(
        verifying
            .to_public_key_der()
            .expect("spki encode")
            .as_bytes(),
    );

    let key_path = canonical_key_path(key_id);
    std::fs::create_dir_all(canonical_key_home()).expect("canonical key home");
    std::fs::write(&key_path, format!("{priv_b64}\n")).expect("private key write");
    println!("key_id:      {key_id}");
    println!("trust:       {trust}");
    println!("public_key:  {pub_b64}");
    println!(
        "custody:     written to {} — never commit it",
        key_path.display()
    );

    if let Some(out) = flags.get("out") {
        let keys_path = Path::new(out).join("keys.json");
        let mut entries: Vec<Value> = if keys_path.exists() {
            let text = std::fs::read_to_string(&keys_path).expect("keys.json read");
            match ext_json_parse(&text) {
                Ok(Value::Array(items)) => items,
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };
        entries.retain(|e| {
            e.as_object()
                .and_then(|o| o.get("key_id"))
                .and_then(Value::as_str)
                != Some(key_id)
        });
        entries.push(Value::object([
            ("key_id".to_string(), Value::string(key_id)),
            ("algo".to_string(), Value::string("ed25519")),
            ("public_key".to_string(), Value::string(pub_b64)),
            ("trust".to_string(), Value::string(trust)),
        ]));
        std::fs::write(
            &keys_path,
            format!("{}\n", ext_json_stringify(&Value::Array(entries), Some(2))),
        )
        .expect("keys.json write");
        println!("keyring:     {} updated", keys_path.display());
    }
}

fn resolve_key(flags: &std::collections::HashMap<String, String>, key_id: &str) -> String {
    let mut key_b64 = flags.get("key").cloned().unwrap_or_default();
    if key_b64.is_empty() {
        let discovered = canonical_key_path(key_id);
        if !discovered.exists() {
            eprintln!(
                "missing --key and no canonical-home key at {} — pass --key <b64|@file> or run keygen on this machine",
                discovered.display()
            );
            exit(1);
        }
        key_b64 = std::fs::read_to_string(discovered)
            .expect("canonical key read")
            .trim()
            .to_string();
    }
    if let Some(file) = key_b64.strip_prefix("@") {
        key_b64 = std::fs::read_to_string(file)
            .expect("key file read")
            .trim()
            .to_string();
    }
    key_b64
}

fn cmd_sign(flags: &std::collections::HashMap<String, String>) {
    let db_meta_dir = Path::new(need(flags, "db-meta"));
    let key_id = need(flags, "key-id");
    let key_b64 = resolve_key(flags, key_id);

    // Re-hash everything on disk — the signature covers what is THERE, not
    // what a previous manifest claimed. EOL-normalized so the manifest
    // verifies identically on LF and CRLF checkouts.
    let patches = hash_patches(&db_meta_dir.join("patches"));
    let n = patches.len();
    let manifest = Value::object([
        ("version".to_string(), Value::bigint(1)),
        ("key_id".to_string(), Value::string(key_id)),
        ("issued_at".to_string(), Value::string(iso_now())),
        ("patches".to_string(), Value::object(patches)),
    ]);
    let signed = sign_manifest(&manifest, &key_b64).unwrap_or_else(|e| {
        eprintln!("sign failed: [{}] {}", e.code, e.message);
        exit(1);
    });
    let manifest_path = db_meta_dir.join("MANIFEST.json");
    std::fs::write(
        &manifest_path,
        format!("{}\n", ext_json_stringify(&signed, Some(2))),
    )
    .expect("MANIFEST.json write");
    println!("signed MANIFEST.json with key '{key_id}' ({n} patches)");
}

fn cmd_verify(flags: &std::collections::HashMap<String, String>) {
    let db_meta_dir = Path::new(need(flags, "db-meta"));
    let trust = flags
        .get("trust")
        .map(String::as_str)
        .unwrap_or("release,dev");
    let allowed: Vec<&str> = trust.split(',').collect();

    let manifest = match load_manifest(&db_meta_dir.join("MANIFEST.json")) {
        Some(m) => m,
        None => {
            eprintln!("MANIFEST.json missing or unreadable");
            exit(1);
        }
    };
    let keyring = load_keyring(&db_meta_dir.join("keys.json")).unwrap_or_else(|e| {
        eprintln!("keyring load: [{}] {}", e.code, e.message);
        exit(1);
    });
    match verify_manifest(&manifest, &keyring, &allowed) {
        Ok(key) => println!(
            "MANIFEST.json signature valid — key '{}' (trust {})",
            key.key_id, key.trust
        ),
        Err(e) => {
            eprintln!("verification failed: [{}] {}", e.code, e.message);
            exit(1);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let command = args[0].as_str();
    let flags = parse_flags(&args[1..]);
    match command {
        "keygen" => cmd_keygen(&flags),
        "sign" => cmd_sign(&flags),
        "verify" => cmd_verify(&flags),
        _ => usage(),
    }
}
