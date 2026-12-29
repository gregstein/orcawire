//! Address to country, from the table packed by tools/pack_geo.py. Nothing is copied or sent.
use std::net::IpAddr;

static TABLE: &[u8] = include_bytes!("../assets/country.bin");

/// ISO 3166-1 alpha-2, uppercase. `None` for private, unassigned and unknown ranges.
pub fn country(ip: IpAddr) -> Option<[u8; 2]> {
    Table::new(TABLE)?.find(ip)
}

/// The file has no alignment guarantee, so every number is read from bytes.
struct Table<'a> {
    v4: Starts<'a, 4>,
    v6: Starts<'a, 8>,
}

struct Starts<'a, const W: usize> {
    starts: &'a [[u8; W]],
    codes: &'a [[u8; 2]],
}

impl<'a> Table<'a> {
    fn new(b: &'a [u8]) -> Option<Self> {
        let count = |o: usize| Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize);
        let (n4, n6) = (count(0)?, count(4)?);
        let (v4, rest) = Starts::split(b.get(8..)?, n4)?;
        let (v6, _) = Starts::split(rest, n6)?;
        Some(Table { v4, v6 })
    }

    fn find(&self, ip: IpAddr) -> Option<[u8; 2]> {
        match ip.to_canonical() {
            IpAddr::V4(a) => self.v4.find(|s| u32::from_le_bytes(s) <= u32::from(a)),
            IpAddr::V6(a) => self.v6.find(|s| u64::from_le_bytes(s) <= (u128::from(a) >> 64) as u64),
        }
    }
}

impl<'a, const W: usize> Starts<'a, W> {
    fn split(b: &'a [u8], n: usize) -> Option<(Self, &'a [u8])> {
        let (starts, rest) = b.split_at_checked(n.checked_mul(W)?)?;
        let (codes, rest) = rest.split_at_checked(n.checked_mul(2)?)?;
        Some((Starts { starts: starts.as_chunks().0, codes: codes.as_chunks().0 }, rest))
    }

    fn find(&self, starts_before: impl Fn([u8; W]) -> bool) -> Option<[u8; 2]> {
        let i = self.starts.partition_point(|s| starts_before(*s)).checked_sub(1)?;
        self.codes.get(i).copied().filter(|c| c != b"ZZ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> Option<String> {
        country(s.parse().unwrap()).map(|c| String::from_utf8(c.to_vec()).unwrap())
    }

    #[test]
    fn known_addresses() {
        assert_eq!(at("1.1.1.1").as_deref(), Some("AU"));
        assert_eq!(at("196.200.43.7").as_deref(), Some("UG"));
        assert_eq!(at("::ffff:1.1.1.1").as_deref(), Some("AU"));
        assert!(at("2001:4860:4860::8888").is_some());
    }

    #[test]
    fn private_and_edge_addresses_have_no_country() {
        for ip in ["0.0.0.0", "10.1.2.3", "127.0.0.1", "192.168.1.1", "255.255.255.255", "::", "::1", "fe80::1"] {
            assert_eq!(at(ip), None, "{ip}");
        }
    }

    #[test]
    fn shipped_table_is_whole_and_sorted() {
        let t = Table::new(TABLE).unwrap();
        assert_eq!(TABLE.len(), 8 + t.v4.starts.len() * 6 + t.v6.starts.len() * 10);
        assert!(t.v4.starts.windows(2).all(|w| u32::from_le_bytes(w[0]) < u32::from_le_bytes(w[1])));
        assert!(t.v6.starts.windows(2).all(|w| u64::from_le_bytes(w[0]) < u64::from_le_bytes(w[1])));
    }

    #[test]
    fn misaligned_and_truncated_data() {
        let mut b = vec![0xEE]; // pushes every number off its natural alignment
        b.extend(2u32.to_le_bytes());
        b.extend(1u32.to_le_bytes());
        b.extend(0u32.to_le_bytes());
        b.extend(0x0A00_0000u32.to_le_bytes());
        b.extend(b"ZZNL");
        b.extend((0x2001u64 << 48).to_le_bytes());
        b.extend(b"FR");
        let t = Table::new(&b[1..]).unwrap();
        assert_eq!(t.find("9.255.255.255".parse().unwrap()), None);
        assert_eq!(t.find("10.0.0.0".parse().unwrap()), Some(*b"NL"));
        assert_eq!(t.find("2000::".parse().unwrap()), None);
        assert_eq!(t.find("2001::1".parse().unwrap()), Some(*b"FR"));
        for end in 1..b.len() {
            assert!(Table::new(&b[1..end]).is_none());
        }
    }
}
