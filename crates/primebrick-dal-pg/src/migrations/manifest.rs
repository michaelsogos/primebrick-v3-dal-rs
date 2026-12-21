//! Patch provenance: db-meta/MANIFEST.json + db-meta/keys.json — faithful
//! port of dal-pg manifest.ts (transcribed from the byte-proven python port
//! `primebrick-dal-py/src/primebrick_dal/migrations/manifest.py`).
//!
//! MANIFEST.json:
//!   { version, key_id, issued_at, patches: { "<patch_name>": "<sha256>" }, signature }
//!   signature = ed25519 over the canonical JSON of everything except `signature`.
//!
//! Threat model (verbatim from the reference): a .sql file dropped on disk by
//! an exploit is refused — it is not in the manifest; a tampered patch fails
//! sha; a rewritten manifest fails the signature; forging a signature needs
//! the private key, which never lives on a runtime machine.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signer, Verifier};
use primebrick_core::Value;

// RFC 8410 fixed DER prefixes for ed25519 — byte-exact constants of the
// algorithm identifier, zero implementation freedom: SPKI wraps the raw
// 32-byte public key, PKCS8 v1 the raw 32-byte secret seed. The fixture
// encoding (der base64) is exactly this prefix + key bytes; encoding by
// hand keeps the surface independent of pkcs8 feature-unification quirks
// (the probe covered decode, never encode — ledgered in RS-W07).
const SPKI_DER_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const PKCS8_DER_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

pub const MANIFEST_FILENAME: &str = "MANIFEST.json";
pub const KEYS_FILENAME: &str = "keys.json";

#[derive(Debug)]
pub struct ManifestError {
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for ManifestError {}

#[derive(Debug, Clone)]
pub struct TrustedKey {
    pub key_id: String,
    pub algo: String,
    pub public_key: String, // base64 SPKI
    pub trust: String,      // "release" | "dev"
}

/// Stable JSON: object keys sorted recursively so signatures are
/// deterministic — byte-identical to the reference canonicalJson: compact
/// separators, unicode raw (never ascii-escaped).
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            // canonical inputs here are sha strings/ints/arrays/objects only;
            // numbers render integer-valued without a fraction — the manifest
            // domain never carries floats
            if n.fract() == 0.0 && n.is_finite() {
                out.push_str(&format!("{}", *n as i64));
            } else {
                out.push_str(&format!("{n}"));
            }
        }
        Value::BigInt(i) => out.push_str(&i.to_string()),
        Value::Str(s) => write_json_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(entries) => {
            let mut sorted: Vec<(&str, &Value)> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (k, v)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_string(k, out);
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
        other => {
            // semantic variants degrade to base wire forms — render the
            // degradation. BigInt is handled above precisely because it IS
            // a wire type: to_wire returns it unchanged and the naive
            // recursion never terminates (RS-W07 in-session find).
            let degraded = other.to_wire();
            write_canonical(&degraded, out);
        }
    }
}

fn write_json_string(s: &str, out: &mut String) {
    // JSON string escaping per the reference compact json.dumps: the minimal
    // escape set, unicode raw — never ascii-escaped
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn load_keyring(keys_path: &std::path::Path) -> Result<Vec<TrustedKey>, ManifestError> {
    if !keys_path.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(keys_path).map_err(|e| ManifestError {
        code: "keys_unreadable".to_string(),
        message: format!("{}: {e}", keys_path.display()),
    })?;
    let raw = primebrick_core::ext_json_parse(&text).map_err(|e| ManifestError {
        code: "keys_invalid".to_string(),
        message: format!("{}: {e}", keys_path.display()),
    })?;
    let items = match raw {
        Value::Array(items) => items,
        _ => {
            return Err(ManifestError {
                code: "keys_invalid".to_string(),
                message: format!("{}: expected a JSON array", keys_path.display()),
            });
        }
    };
    let mut out = Vec::new();
    for item in items {
        let obj = match &item {
            Value::Object(o) => o,
            _ => continue,
        };
        let get_str = |k: &str| -> Option<String> {
            obj.iter()
                .find(|(n, _)| *n == k)
                .and_then(|(_, v)| match v {
                    Value::Str(s) => Some(s.clone()),
                    _ => None,
                })
        };
        out.push(TrustedKey {
            key_id: get_str("key_id").unwrap_or_default(),
            algo: get_str("algo").unwrap_or_else(|| "ed25519".to_string()),
            public_key: get_str("public_key").unwrap_or_default(),
            trust: get_str("trust").unwrap_or_default(),
        });
    }
    Ok(out)
}

pub fn load_manifest(manifest_path: &std::path::Path) -> Option<Value> {
    if !manifest_path.exists() {
        return None;
    }
    let text = std::fs::read_to_string(manifest_path).ok()?;
    primebrick_core::ext_json_parse(&text).ok()
}

fn obj_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Object(entries) => entries.iter().find(|(n, _)| *n == key).map(|(_, x)| x),
        _ => None,
    }
}

pub fn verify_manifest(
    manifest: &Value,
    keyring: &[TrustedKey],
    allowed_trust: &[&str],
) -> Result<TrustedKey, ManifestError> {
    let key_id = obj_get(manifest, "key_id")
        .and_then(|v| match v {
            Value::Str(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();
    let key = keyring
        .iter()
        .find(|k| k.key_id == key_id && allowed_trust.contains(&k.trust.as_str()));
    let key = match key {
        Some(k) => k.clone(),
        None => {
            return Err(ManifestError {
                code: "manifest_untrusted_key".to_string(),
                message: format!(
                    "MANIFEST signed by '{key_id}' — not in trusted keyring (allowed trust: {})",
                    allowed_trust.join(",")
                ),
            });
        }
    };
    let pub_bytes = B64.decode(&key.public_key).map_err(|_| ManifestError {
        code: "manifest_bad_signature".to_string(),
        message: "MANIFEST.json signature verification failed".to_string(),
    })?;
    let verifying = ed25519_dalek::VerifyingKey::from_public_key_der(&pub_bytes).map_err(|_| {
        ManifestError {
            code: "manifest_bad_signature".to_string(),
            message: "MANIFEST.json signature verification failed".to_string(),
        }
    })?;
    let sig_b64 = obj_get(manifest, "signature")
        .and_then(|v| match v {
            Value::Str(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();
    let sig_bytes = B64.decode(&sig_b64).map_err(|_| ManifestError {
        code: "manifest_bad_signature".to_string(),
        message: "MANIFEST.json signature verification failed".to_string(),
    })?;
    let signature =
        ed25519_dalek::Signature::from_slice(&sig_bytes).map_err(|_| ManifestError {
            code: "manifest_bad_signature".to_string(),
            message: "MANIFEST.json signature verification failed".to_string(),
        })?;

    // canonical JSON of everything except `signature`
    let unsigned = match manifest {
        Value::Object(entries) => Value::object(
            entries
                .iter()
                .filter(|(n, _)| *n != "signature")
                .map(|(k, v)| (k.to_string(), v.clone())),
        ),
        other => other.clone(),
    };
    let body = canonical_json(&unsigned);
    verifying
        .verify(body.as_bytes(), &signature)
        .map_err(|_| ManifestError {
            code: "manifest_bad_signature".to_string(),
            message: "MANIFEST.json signature verification failed".to_string(),
        })?;
    Ok(key)
}

/// Sign a manifest body with a DER-PKCS8-base64 private key — the fixture
/// scaffolding mirror of the reference signManifest. Testee-side tooling,
/// never part of the runtime path.
pub fn sign_manifest(manifest: &Value, private_key_b64: &str) -> Result<Value, ManifestError> {
    let der = B64.decode(private_key_b64).map_err(|e| ManifestError {
        code: "key_invalid".to_string(),
        message: format!("private key base64 decode: {e}"),
    })?;
    let signing = ed25519_dalek::SigningKey::from_pkcs8_der(&der).map_err(|e| ManifestError {
        code: "key_invalid".to_string(),
        message: format!("private key DER parse: {e}"),
    })?;
    let body = canonical_json(manifest);
    let signature = signing.sign(body.as_bytes());
    let mut entries: Vec<(String, Value)> = match manifest {
        Value::Object(e) => e.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        _ => Vec::new(),
    };
    entries.push((
        "signature".to_string(),
        Value::string(B64.encode(signature.to_bytes())),
    ));
    Ok(Value::object(entries))
}

/// Throwaway ed25519 keypair in the fixture encoding (DER SPKI / PKCS8,
/// base64) — scaffolding, never part of outcomes. Entropy straight from the
/// OS urandom — the same source OsRng reads; zero extra admissions.
pub fn generate_keypair() -> Result<(String, String), ManifestError> {
    use std::io::Read;
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| ManifestError {
            code: "entropy".to_string(),
            message: format!("urandom read: {e}"),
        })?;
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    let mut pub_der = SPKI_DER_PREFIX.to_vec();
    pub_der.extend_from_slice(&verifying.to_bytes());
    let mut priv_der = PKCS8_DER_PREFIX.to_vec();
    priv_der.extend_from_slice(&signing.to_bytes());
    Ok((B64.encode(pub_der), B64.encode(priv_der)))
}
