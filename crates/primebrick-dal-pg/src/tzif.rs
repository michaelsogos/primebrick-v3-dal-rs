//! TZif zonefile reader — the honest source of timezone truth.
//!
//! The typemap shell interprets naive `timestamp` wire values in the fabric
//! session zone (Europe/Rome pinned by the conformance contract) with real
//! DST semantics. The cs lane uses `TimeZoneInfo` (BCL tzdb) and the python
//! lane `zoneinfo` (system tzdb); the honest rust equivalent is reading the
//! same IANA database the OS ships — `/usr/share/zoneinfo/<zone>` — in the
//! documented TZif format (RFC 8536). No new dependency admission: the file
//! format is small, exact, and stable by specification.
//!
//! Scope: transition-table lookup for modern dates. Leap seconds are
//! ignored (POSIX time semantics — the same approximation every other lane
//! makes). Pre-table dates use the first transition type, post-table dates
//! the last — the TZif footer POSIX rule is not extrapolated; the domain
//! (fabric persistence timestamps) never leaves the tabulated range.

/// A parsed zonefile: sorted UTC transition instants plus, per period, the
/// offset in effect after the corresponding transition.
pub struct ZoneInfo {
    /// UTC unix seconds at which the offset changes, sorted ascending.
    transitions: Vec<i64>,
    /// Offset (seconds east of UTC) in effect AFTER transitions[i].
    /// Entry 0 is the pre-first-transition type.
    offsets: Vec<i32>,
}

fn be_u32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn be_i32(b: &[u8], at: usize) -> i32 {
    i32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn be_i64(b: &[u8], at: usize) -> i64 {
    i64::from_be_bytes([
        b[at],
        b[at + 1],
        b[at + 2],
        b[at + 3],
        b[at + 4],
        b[at + 5],
        b[at + 6],
        b[at + 7],
    ])
}

impl ZoneInfo {
    /// Parse a TZif file (v1/v2/v3) from bytes.
    pub fn parse(data: &[u8]) -> Result<ZoneInfo, String> {
        if data.len() < 44 || &data[0..4] != b"TZif" {
            return Err("not a TZif file".to_string());
        }
        let version = data[4];
        // v1 header counts (big-endian, fixed offsets 20..44).
        let timecnt = be_u32(data, 32) as usize;
        let typecnt = be_u32(data, 36) as usize;
        let charcnt = be_u32(data, 40) as usize;
        let leapcnt = be_u32(data, 28) as usize;
        let isstdcnt = be_u32(data, 24) as usize;
        let isutcnt = be_u32(data, 20) as usize;

        if version == b'2' || version == b'3' || version == b'4' {
            // skip the v1 body: 64-bit data follows a second header.
            let v1_body = 44
                + timecnt * 4
                + timecnt
                + typecnt * 6
                + charcnt
                + leapcnt * 8
                + isstdcnt
                + isutcnt;
            let h2 = v1_body;
            if data.len() < h2 + 44 || &data[h2..h2 + 4] != b"TZif" {
                return Err("truncated TZif v2 header".to_string());
            }
            let timecnt2 = be_u32(data, h2 + 32) as usize;
            let typecnt2 = be_u32(data, h2 + 36) as usize;
            let mut at = h2 + 44;
            let mut transitions = Vec::with_capacity(timecnt2 + 1);
            for i in 0..timecnt2 {
                transitions.push(be_i64(data, at + i * 8));
            }
            at += timecnt2 * 8;
            let indices: Vec<u8> = data[at..at + timecnt2].to_vec();
            at += timecnt2;
            let mut types = Vec::with_capacity(typecnt2);
            for i in 0..typecnt2 {
                types.push(be_i32(data, at + i * 6));
            }
            return Ok(Self::assemble(transitions, indices, types));
        }

        // v1 body directly after the header.
        let mut at = 44;
        let mut transitions = Vec::with_capacity(timecnt + 1);
        for i in 0..timecnt {
            transitions.push(i64::from(be_i32(data, at + i * 4)));
        }
        at += timecnt * 4;
        let indices: Vec<u8> = data[at..at + timecnt].to_vec();
        at += timecnt;
        let mut types = Vec::with_capacity(typecnt);
        for i in 0..typecnt {
            types.push(be_i32(data, at + i * 6));
        }
        Ok(Self::assemble(transitions, indices, types))
    }

    fn assemble(transitions: Vec<i64>, indices: Vec<u8>, types: Vec<i32>) -> ZoneInfo {
        // offsets[0] is the pre-first-transition type; offsets[i+1] is the
        // type entered AT transitions[i] (indexed by the transition's type
        // index byte).
        let mut offsets = Vec::with_capacity(transitions.len() + 1);
        let first = if indices.is_empty() {
            0usize
        } else {
            indices[0] as usize
        };
        offsets.push(types[first]);
        for &idx in &indices {
            offsets.push(types[idx as usize]);
        }
        ZoneInfo {
            transitions,
            offsets,
        }
    }

    /// Load a zone from the system tz database.
    pub fn load(zone: &str) -> Result<ZoneInfo, String> {
        // zone names are fixed vocabulary in this shell (the harness pins
        // Europe/Rome) — refuse traversal shapes anyway, cheaply.
        if zone.contains("..") || zone.starts_with('/') {
            return Err(format!("zone name not a tzdb relative path: {zone}"));
        }
        let path = format!("/usr/share/zoneinfo/{zone}");
        let data =
            std::fs::read(&path).map_err(|e| format!("tzdb zone unreadable at {path}: {e}"))?;
        ZoneInfo::parse(&data)
    }

    /// UTC offset (seconds east) in effect at a UTC instant.
    pub fn offset_at_utc(&self, utc_unix: i64) -> i32 {
        match self.transitions.binary_search(&utc_unix) {
            // exact hit: the instant IS the transition — the new offset applies.
            Ok(i) => self.offsets[i + 1],
            Err(0) => self.offsets[0],
            Err(i) => self.offsets[i],
        }
    }

    /// Resolve a naive local wall-clock time (expressed as unix seconds AS
    /// IF it were UTC) to the UTC unix instant in this zone. The lookup
    /// tests the offsets bracketing the naive time and keeps the consistent
    /// one; in the spring-forward gap the pre-transition offset wins, in
    /// the autumn overlap the first occurrence — deterministic choices for
    /// times the fabric domain never produces.
    pub fn local_to_utc(&self, naive_unix: i64) -> i64 {
        // first guess: interpret with the offset of the same numeric instant.
        let guess = self.offset_at_utc(naive_unix);
        let utc = naive_unix - i64::from(guess);
        if self.offset_at_utc(utc) == guess {
            return utc;
        }
        // transition straddle: the offset in effect at the candidate utc
        // differs — use THAT one and accept the result (the consistent fixpoint
        // for real times; ambiguous/gap times resolve deterministically).
        let actual = self.offset_at_utc(utc);
        naive_unix - i64::from(actual)
    }
}

/// Days-from-civil (Howard Hinnant's algorithm) — proleptic Gregorian date
/// to days since 1970-01-01. Exact integer arithmetic, no dependency.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = ((m + 9) % 12) as i64; // [0, 11] — March-based
    let doy = (153 * mp + 2) / 5 + (d - 1) as i64;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
