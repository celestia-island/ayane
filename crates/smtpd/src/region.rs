//! Which RIR network region a peer address belongs to, and the segment
//! label the traffic page's globe shows instead of a raw address.
//!
//! The 流量统计 dashboard places every inbound peer on the world globe
//! "by network region": the five Regional Internet Registries whose
//! allocated address space covers the routable internet. That is a
//! lookup this crate can answer offline and honestly — the registries
//! themselves publish which prefixes they administer — where country
//! geolocation would need a data feed the service does not carry. So a
//! peer from `62.60.134.201` reads as `Ripe` (Europe/Middle East
//! office), one from `103.47.145.145` as `Apnic` (Asia/Pacific), and
//! anything the RIR system does not name (reservations, multicast,
//! legacy single-organisation blocks, documentation space) reports
//! [`NetRegion::Unknown`] rather than a guess.
//!
//! [`segment_label`] is the display unit the globe pins tags by: the
//! masked IP *segment* a peer sits in — IPv4 keeps its first three
//! octets (`62.60.134.*`, the /24 the last 256 addresses share), IPv6
//! keeps its first five groups and stars out the last three
//! (`2400:cb00:2049:1:0:*:*:*`). The full address stays in the traffic
//! tables; the segment is only what the globe's visitor tags show.

use std::net::IpAddr;

/// The RIR network region an address is administered by.
///
/// Wire names are lowercase strings (`apnic`, `ripe`, …) — the control
/// plane's page keys its localized labels and globe anchors on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NetRegion {
    /// Asia-Pacific (APNIC).
    Apnic,
    /// North America (ARIN).
    Arin,
    /// Europe / Middle East / Central Asia (RIPE NCC).
    Ripe,
    /// Latin America and the Caribbean (LACNIC).
    Lacnic,
    /// Africa (AFRINIC).
    Afrinic,
    /// Not from the routable public internet: RFC 1918 private space,
    /// loopback, link-local, ULA, carrier-grade NAT.
    Private,
    /// The RIR system does not name this space (reservations,
    /// multicast, future use, legacy direct assignments, documentation
    /// ranges) — or the peer string was not an address at all.
    Unknown,
}

// One region per IPv4 /8, indexed by the first octet. Generated from
// the IANA IPv4 address-space registry (every designation that names a
// RIR maps to that region; reservations, multicast, future space and
// legacy single-organisation /8s carry no region and land on Unknown).
static IPV4_REGIONS: [NetRegion; 256] = [
    NetRegion::Unknown,
    NetRegion::Apnic,
    NetRegion::Ripe,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Ripe,
    NetRegion::Unknown,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Arin,
    NetRegion::Apnic,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Unknown,
    NetRegion::Arin,
    NetRegion::Unknown,
    NetRegion::Arin,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Ripe,
    NetRegion::Unknown,
    NetRegion::Apnic,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Ripe,
    NetRegion::Arin,
    NetRegion::Unknown,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Apnic,
    NetRegion::Ripe,
    NetRegion::Unknown,
    NetRegion::Apnic,
    NetRegion::Arin,
    NetRegion::Afrinic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Ripe,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Apnic,
    NetRegion::Arin,
    NetRegion::Ripe,
    NetRegion::Arin,
    NetRegion::Unknown,
    NetRegion::Arin,
    NetRegion::Unknown,
    NetRegion::Arin,
    NetRegion::Ripe,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Ripe,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe, // RIPE NCC
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Apnic,
    NetRegion::Afrinic,
    NetRegion::Apnic,
    NetRegion::Arin,
    NetRegion::Afrinic,
    NetRegion::Apnic,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Ripe,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Unknown, // APNIC
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Apnic,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Ripe,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Ripe,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Apnic,
    NetRegion::Ripe,
    NetRegion::Arin,
    NetRegion::Apnic,
    NetRegion::Afrinic,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Apnic,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Apnic,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Apnic,
    NetRegion::Ripe,
    NetRegion::Lacnic,
    NetRegion::Ripe,
    NetRegion::Lacnic,
    NetRegion::Apnic,
    NetRegion::Lacnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Arin,
    NetRegion::Ripe,
    NetRegion::Lacnic,
    NetRegion::Lacnic,
    NetRegion::Ripe,
    NetRegion::Lacnic,
    NetRegion::Lacnic,
    NetRegion::Lacnic,
    NetRegion::Arin,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Afrinic,
    NetRegion::Afrinic,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Lacnic,
    NetRegion::Lacnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Arin,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Ripe,
    NetRegion::Ripe,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Arin,
    NetRegion::Ripe,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Apnic,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
    NetRegion::Unknown,
];

/// The IANA global-unicast assignments, keyed on the first 32 bits
/// (every assignment sits inside the first two hextets). Generated
/// from the IANA IPv6 unicast-address-assignments registry.
static IPV6_ALLOCATIONS: [(u32, u8, NetRegion); 51] = [
    (0x20010000, 23, NetRegion::Unknown), // 2001::/23
    (0x20010200, 23, NetRegion::Apnic),   // 2001:200::/23
    (0x20010400, 23, NetRegion::Arin),    // 2001:400::/23
    (0x20010600, 23, NetRegion::Ripe),    // 2001:600::/23
    (0x20010800, 22, NetRegion::Ripe),    // 2001:800::/22
    (0x20010c00, 23, NetRegion::Apnic),   // 2001:c00::/23
    (0x20010e00, 23, NetRegion::Apnic),   // 2001:e00::/23
    (0x20011200, 23, NetRegion::Lacnic),  // 2001:1200::/23
    (0x20011400, 22, NetRegion::Ripe),    // 2001:1400::/22
    (0x20011800, 23, NetRegion::Arin),    // 2001:1800::/23
    (0x20011a00, 23, NetRegion::Ripe),    // 2001:1a00::/23
    (0x20011c00, 22, NetRegion::Ripe),    // 2001:1c00::/22
    (0x20012000, 19, NetRegion::Ripe),    // 2001:2000::/19
    (0x20014000, 23, NetRegion::Ripe),    // 2001:4000::/23
    (0x20014200, 23, NetRegion::Afrinic), // 2001:4200::/23
    (0x20014400, 23, NetRegion::Apnic),   // 2001:4400::/23
    (0x20014600, 23, NetRegion::Ripe),    // 2001:4600::/23
    (0x20014800, 23, NetRegion::Arin),    // 2001:4800::/23
    (0x20014a00, 23, NetRegion::Ripe),    // 2001:4a00::/23
    (0x20014c00, 23, NetRegion::Ripe),    // 2001:4c00::/23
    (0x20015000, 20, NetRegion::Ripe),    // 2001:5000::/20
    (0x20018000, 19, NetRegion::Apnic),   // 2001:8000::/19
    (0x2001a000, 20, NetRegion::Apnic),   // 2001:a000::/20
    (0x2001b000, 20, NetRegion::Apnic),   // 2001:b000::/20
    (0x20020000, 16, NetRegion::Unknown), // 2002::/16
    (0x20030000, 18, NetRegion::Ripe),    // 2003::/18
    (0x24000000, 12, NetRegion::Apnic),   // 2400::/12
    (0x24100000, 12, NetRegion::Apnic),   // 2410::/12
    (0x26000000, 12, NetRegion::Arin),    // 2600::/12
    (0x26100000, 23, NetRegion::Arin),    // 2610::/23
    (0x26200000, 23, NetRegion::Arin),    // 2620::/23
    (0x26300000, 12, NetRegion::Arin),    // 2630::/12
    (0x28000000, 12, NetRegion::Lacnic),  // 2800::/12
    (0x2a000000, 12, NetRegion::Ripe),    // 2a00::/12
    (0x2a100000, 12, NetRegion::Ripe),    // 2a10::/12
    (0x2c000000, 12, NetRegion::Afrinic), // 2c00::/12
    (0x2d000000, 8, NetRegion::Unknown),  // 2d00::/8
    (0x2e000000, 7, NetRegion::Unknown),  // 2e00::/7
    (0x30000000, 5, NetRegion::Unknown),  // 3000::/5
    (0x38000000, 6, NetRegion::Unknown),  // 3800::/6
    (0x3c000000, 7, NetRegion::Unknown),  // 3c00::/7
    (0x3e000000, 8, NetRegion::Unknown),  // 3e00::/8
    (0x3f000000, 9, NetRegion::Unknown),  // 3f00::/9
    (0x3f800000, 10, NetRegion::Unknown), // 3f80::/10
    (0x3fc00000, 11, NetRegion::Unknown), // 3fc0::/11
    (0x3fe00000, 12, NetRegion::Unknown), // 3fe0::/12
    (0x3ff00000, 13, NetRegion::Unknown), // 3ff0::/13
    (0x3ff80000, 14, NetRegion::Unknown), // 3ff8::/14
    (0x3ffc0000, 15, NetRegion::Unknown), // 3ffc::/15
    (0x3ffe0000, 16, NetRegion::Unknown), // 3ffe::/16
    (0x3fff0000, 20, NetRegion::Unknown), // 3fff::/20
];

/// Which RIR region [ip] is administered by — the offline, honest
/// attribution: the registry tables above, plus the not-from-the-
/// internet ranges. Anything unparsable is [`NetRegion::Unknown`].
#[must_use]
pub fn region_for_ip(ip: &str) -> NetRegion {
    let Ok(addr) = ip.parse::<IpAddr>() else {
        return NetRegion::Unknown;
    };
    match addr {
        IpAddr::V4(v4) => region_for_v4(v4),
        IpAddr::V6(v6) => region_for_v6(v6),
    }
}

fn region_for_v4(v4: std::net::Ipv4Addr) -> NetRegion {
    let octets = v4.octets();
    // Not from the public internet: the ranges every LAN and every
    // operator's own infrastructure lives in. (The docs ranges
    // 192.0.2/24, 198.51.100/24, 203.0.113/24 are NOT private — their
    // /8s are administered and the table answers for them.)
    let private = matches!(
        octets,
        [10, _, _, _]
            | [127, _, _, _]
            | [169, 254, _, _]
            | [172, 16..=31, _, _]
            | [192, 168, _, _]
            | [100, 64..=127, _, _]
    );
    if private {
        return NetRegion::Private;
    }
    IPV4_REGIONS[octets[0] as usize]
}

fn region_for_v6(v6: std::net::Ipv6Addr) -> NetRegion {
    let segments = v6.segments();
    // v4-mapped (::ffff:0:0/96) and v4-compatible low addresses read as
    // the IPv4 they name.
    if let [0, 0, 0, 0, 0, 0xffff, hi, lo] = segments {
        let v4 = std::net::Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
        return region_for_v4(v4);
    }
    // Loopback, unspecified, link-local, unique-local, multicast.
    if v6.is_loopback() || v6.is_unspecified() {
        return NetRegion::Private;
    }
    let scope = segments[0];
    if (0xfe80..=0xfebf).contains(&scope) || (0xfc00..=0xfdff).contains(&scope) {
        return NetRegion::Private;
    }
    if scope & 0xff00 == 0xff00 {
        return NetRegion::Unknown;
    }
    // The first 32 bits name the allocation (every IANA global-unicast
    // prefix is /12 or longer and sits inside the first two hextets).
    let key = ((u32::from(segments[0])) << 16) | u32::from(segments[1]);
    for &(alloc, prefix_len, region) in &IPV6_ALLOCATIONS {
        let shift = 32 - u32::from(prefix_len);
        if prefix_len > 0 && (key >> shift << shift) == alloc {
            return region;
        }
    }
    NetRegion::Unknown
}

/// The masked segment label the globe's visitor tags show: IPv4 keeps
/// its first three octets (the /24 the last 256 addresses share); IPv6
/// keeps its first five groups and stars the last three. An unparsable
/// peer string is shown as-is rather than invented into an address.
#[must_use]
pub fn segment_label(ip: &str) -> String {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("{}.{}.{}.*", o[0], o[1], o[2])
        }
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            // Five groups shown, three starred. Groups render lowercase
            // hex without leading zeros, the same shape ::-compression
            // would print for them.
            format!(
                "{:x}:{:x}:{:x}:{:x}:{:x}:*:*:*",
                s[0], s[1], s[2], s[3], s[4]
            )
        }
        Err(_) => ip.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rir_regions_answer_for_their_own_space() {
        // Real allocations, one per region — the screenshot's peers among
        // them (62/8 RIPE NCC, 103/8 APNIC).
        assert_eq!(region_for_ip("62.60.134.201"), NetRegion::Ripe);
        assert_eq!(region_for_ip("62.60.130.180"), NetRegion::Ripe);
        assert_eq!(region_for_ip("103.47.145.145"), NetRegion::Apnic);
        assert_eq!(region_for_ip("1.2.3.4"), NetRegion::Apnic);
        assert_eq!(region_for_ip("41.203.5.1"), NetRegion::Afrinic);
        assert_eq!(region_for_ip("200.140.9.3"), NetRegion::Lacnic);
        assert_eq!(region_for_ip("24.114.56.7"), NetRegion::Arin);
    }

    #[test]
    fn ipv6_allocations_land_on_their_region() {
        // 2400::/12 APNIC, 2600::/12 ARIN, 2a00::/12 RIPE, 2800::/12
        // LACNIC, 2c00::/12 AFRINIC, and a fine-grained 2001:200::/23.
        assert_eq!(
            region_for_ip("2400:cb00:2049:1::a29f:1824"),
            NetRegion::Apnic
        );
        assert_eq!(region_for_ip("2606:4700::6810:84e5"), NetRegion::Arin);
        assert_eq!(region_for_ip("2a00:1450:4001:81b::200e"), NetRegion::Ripe);
        assert_eq!(region_for_ip("2804:14c:6551:4c65::1"), NetRegion::Lacnic);
        assert_eq!(region_for_ip("2c0f:fa68::1"), NetRegion::Afrinic);
        assert_eq!(region_for_ip("2001:250:207::1"), NetRegion::Apnic);
    }

    #[test]
    fn private_space_says_private() {
        assert_eq!(region_for_ip("10.1.2.3"), NetRegion::Private);
        assert_eq!(region_for_ip("192.168.1.1"), NetRegion::Private);
        assert_eq!(region_for_ip("172.20.0.9"), NetRegion::Private);
        assert_eq!(region_for_ip("127.0.0.1"), NetRegion::Private);
        assert_eq!(region_for_ip("169.254.3.4"), NetRegion::Private);
        assert_eq!(region_for_ip("100.72.9.1"), NetRegion::Private);
        assert_eq!(region_for_ip("::1"), NetRegion::Private);
        assert_eq!(region_for_ip("fe80::1"), NetRegion::Private);
        assert_eq!(region_for_ip("fd12:3456::1"), NetRegion::Private);
        // A mapped v4 reads as the v4 it carries.
        assert_eq!(region_for_ip("::ffff:10.0.0.9"), NetRegion::Private);
        assert_eq!(region_for_ip("::ffff:62.60.134.9"), NetRegion::Ripe);
    }

    #[test]
    fn unattributable_space_does_not_guess() {
        // Documentation ranges (their /8s are administered, so the table
        // answers — the TEST-NET itself is not carved out specially).
        assert_eq!(region_for_ip("192.0.2.9"), NetRegion::Arin);
        // Multicast / reserved / future space / legacy single-org /8s.
        assert_eq!(region_for_ip("239.255.255.250"), NetRegion::Unknown);
        assert_eq!(region_for_ip("255.255.255.255"), NetRegion::Unknown);
        assert_eq!(region_for_ip("17.5.7.9"), NetRegion::Unknown);
        assert_eq!(region_for_ip("0.0.0.0"), NetRegion::Unknown);
        // Not an address at all.
        assert_eq!(region_for_ip("-"), NetRegion::Unknown);
        assert_eq!(region_for_ip(""), NetRegion::Unknown);
        // 6to4 and the unallocated far side of 2000::/3.
        assert_eq!(region_for_ip("2002::1"), NetRegion::Unknown);
        assert_eq!(region_for_ip("3fff:aaaa::1"), NetRegion::Unknown);
    }

    #[test]
    fn segments_mask_the_display_tail_only() {
        assert_eq!(segment_label("62.60.134.201"), "62.60.134.*");
        assert_eq!(segment_label("62.60.134.9"), "62.60.134.*");
        assert_eq!(segment_label("103.47.145.145"), "103.47.145.*");
        // IPv6: the first five groups verbatim (lowercase, no leading
        // zeros), the last three starred.
        assert_eq!(
            segment_label("2400:cb00:2049:1::a29f:1824"),
            "2400:cb00:2049:1:0:*:*:*"
        );
        assert_eq!(
            segment_label("2A00:1450:4001:081B:0000:0000:0000:200E"),
            "2a00:1450:4001:81b:0:*:*:*"
        );
        assert_eq!(segment_label("::1"), "0:0:0:0:0:*:*:*");
        // Unparsable input passes through unchanged.
        assert_eq!(segment_label("mx.example"), "mx.example");
    }
}
