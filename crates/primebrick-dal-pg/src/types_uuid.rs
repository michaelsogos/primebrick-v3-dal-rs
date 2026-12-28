//! uuid v7 generation — rust mirror of the reference types/uuid.ts through
//! the verified python mirror `types_uuid.py` (RS-W53).
//!
//! Byte-faithful bit layout: 48 bits of unix-ms timestamp, version 7, 12
//! bits of randomness (randA), variant 10, 62 bits of randomness (randB).
//! The construction is explicit, exactly like the reference: no dependency,
//! no assumption, same physics.
//!
//! Why app-side generation exists at all (FLE write path, piece 4.1): the
//! key subject must exist BEFORE sealing — an omitted uuid cannot wait for
//! the server-side uuidv7() default because the ciphertext binds the
//! subject into the envelope and the GCM AAD. Generated here, it rides the
//! base insert.

use primebrick_core::os_random::random_bytes;

pub fn new_uuid_v7() -> String {
    let rand = random_bytes(10);
    let rand_a = (((rand[0] as u16) << 8) | rand[1] as u16) & 0xFFF;
    let mut rand_b: u64 = 0;
    for b in &rand[2..10] {
        rand_b = (rand_b << 8) | (*b as u64);
    }
    rand_b &= (1u64 << 62) - 1;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_millis() as u64;
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        ts >> 16,
        ts & 0xFFFF,
        0x7000 | rand_a,
        0x8000 | ((rand_b >> 48) as u16),
        rand_b & 0xFFFFFFFFFFFF
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v7_shape_and_uniqueness() {
        let a = new_uuid_v7();
        assert_eq!(a.len(), 36);
        assert_eq!(a.chars().nth(14), Some('7'));
        assert_ne!(new_uuid_v7(), new_uuid_v7());
    }
}
