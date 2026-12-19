//! Antwortprüfung (Schritt nach dem Upstream, auch bei Cache-Treffern): CNAME-Kette und
//! HTTPS/SVCB-Ziele gehen durch die Filter-Kette, private Adressen für öffentliche Namen
//! (Rebinding) werden verworfen. Steht der Name der Anfrage auf Allow, wird nichts geprüft.
use crate::filter::{Filter, Verdict};
use hickory_proto::op::Message;
use hickory_proto::rr::rdata::svcb::{SvcParamValue, SVCB};
use hickory_proto::rr::{Name, RData};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone)]
pub struct Policy {
    pub rebinding: bool,
    /// Lokale Zonen (z. B. `lan`): Namen darin dürfen private Adressen haben.
    pub zones: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            rebinding: true,
            zones: default_zones(),
        }
    }
}

pub fn default_zones() -> Vec<String> {
    [
        "local",
        "lan",
        "home.arpa",
        "internal",
        "localdomain",
        "fritz.box",
    ]
    .map(String::from)
    .to_vec()
}

fn norm(n: &Name) -> String {
    n.to_ascii().trim_end_matches('.').to_ascii_lowercase()
}

fn blocked(f: &Filter, n: &Name) -> bool {
    !n.is_root() && matches!(f.check(&norm(n)), Verdict::Denied | Verdict::Listed)
}

fn is_local(name: &str, zones: &[String]) -> bool {
    !name.contains('.')
        || name == "localhost"
        || name.ends_with(".localhost")
        || zones.iter().any(|z| {
            let z = z.trim_matches('.').to_ascii_lowercase();
            !z.is_empty() && (name == z || name.ends_with(&format!(".{z}")))
        })
}

pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v4_private(v),
        IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return v4_private(m);
            }
            let s = v.segments();
            v == Ipv6Addr::UNSPECIFIED
                || v == Ipv6Addr::LOCALHOST
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10
        }
    }
}

fn v4_private(v: Ipv4Addr) -> bool {
    v.is_private()
        || v.is_loopback()
        || v.is_link_local()
        || v.is_unspecified()
        || (v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64)
}

fn svcb(s: &SVCB, owner: &str, f: &Filter, p: &Policy) -> Option<&'static str> {
    // Alias (Priorität 0) oder Dienst-Modus mit eigenem Ziel; "." heißt: der Besitzername selbst.
    if blocked(f, s.target_name()) {
        return Some("https-ziel");
    }
    if p.rebinding && !is_local(owner, &p.zones) && !f.allow.matches(owner) {
        for (_, v) in s.svc_params() {
            let bad = match v {
                SvcParamValue::Ipv4Hint(h) => h.0.iter().any(|a| is_private(IpAddr::V4(a.0))),
                SvcParamValue::Ipv6Hint(h) => h.0.iter().any(|a| is_private(IpAddr::V6(a.0))),
                _ => false,
            };
            if bad {
                return Some("rebinding");
            }
        }
    }
    None
}

/// `Some(Grund)` = Antwort verwerfen und wie geblockt behandeln.
pub fn check_answer(m: &Message, qname: &str, f: &Filter, p: &Policy) -> Option<&'static str> {
    if f.check(qname) == Verdict::Allowed {
        return None;
    }
    for r in m.answers() {
        let owner = norm(r.name());
        let ip = match r.data() {
            RData::CNAME(c) => {
                if blocked(f, &c.0) {
                    return Some("cname-tarnung");
                }
                continue;
            }
            RData::HTTPS(h) => {
                if let Some(why) = svcb(h, &owner, f, p) {
                    return Some(why);
                }
                continue;
            }
            RData::SVCB(s) => {
                if let Some(why) = svcb(s, &owner, f, p) {
                    return Some(why);
                }
                continue;
            }
            RData::A(a) => IpAddr::V4(a.0),
            RData::AAAA(a) => IpAddr::V6(a.0),
            _ => continue,
        };
        if p.rebinding && is_private(ip) && !is_local(&owner, &p.zones) && !f.allow.matches(&owner)
        {
            return Some("rebinding");
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::DomainSet;
    use hickory_proto::op::{OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::svcb::{SvcParamKey, SvcParamValue};
    use hickory_proto::rr::rdata::{svcb::IpHint, A, AAAA, CNAME, HTTPS};
    use hickory_proto::rr::{Record, RecordType};
    use std::str::FromStr;
    use std::sync::Arc;

    fn n(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    fn filter() -> Filter {
        let mut f = Filter::default();
        let mut l = DomainSet::new();
        l.insert("tracker.example");
        f.list = Arc::new(l);
        f.deny.insert("evil.example");
        f.allow.insert("nas.example.org");
        f
    }

    fn msg(qname: &str, rt: RecordType, rs: Vec<Record>) -> Message {
        let mut m = Message::error_msg(1, OpCode::Query, ResponseCode::NoError);
        m.add_query(Query::query(n(qname), rt));
        for r in rs {
            m.add_answer(r);
        }
        m
    }

    fn a(owner: &str, ip: [u8; 4]) -> Record {
        Record::from_rdata(n(owner), 60, RData::A(A::new(ip[0], ip[1], ip[2], ip[3])))
    }

    fn https(
        owner: &str,
        prio: u16,
        target: &str,
        params: Vec<(SvcParamKey, SvcParamValue)>,
    ) -> Record {
        Record::from_rdata(
            n(owner),
            60,
            RData::HTTPS(HTTPS(SVCB::new(prio, n(target), params))),
        )
    }

    #[test]
    fn table() {
        let f = filter();
        let p = Policy::default();
        let cname =
            |from: &str, to: &str| Record::from_rdata(n(from), 60, RData::CNAME(CNAME(n(to))));
        // (Anfrage, Typ, Antwort, erwarteter Grund)
        let cases: Vec<(&str, RecordType, Vec<Record>, Option<&str>)> = vec![
            (
                "www.shop.org",
                RecordType::A,
                vec![a("www.shop.org.", [1, 2, 3, 4])],
                None,
            ),
            (
                "www.shop.org",
                RecordType::A,
                vec![
                    cname("www.shop.org.", "x.tracker.example."),
                    a("x.tracker.example.", [1, 2, 3, 4]),
                ],
                Some("cname-tarnung"),
            ),
            (
                "www.shop.org",
                RecordType::A,
                vec![
                    cname("www.shop.org.", "mid.cdn.net."),
                    cname("mid.cdn.net.", "t.evil.example."),
                    a("t.evil.example.", [1, 2, 3, 4]),
                ],
                Some("cname-tarnung"),
            ),
            (
                "www.shop.org",
                RecordType::A,
                vec![
                    cname("www.shop.org.", "a.cdn.net."),
                    a("a.cdn.net.", [1, 2, 3, 4]),
                ],
                None,
            ),
            // Rebinding
            (
                "evil2.org",
                RecordType::A,
                vec![a("evil2.org.", [192, 168, 1, 5])],
                Some("rebinding"),
            ),
            (
                "evil2.org",
                RecordType::A,
                vec![a("evil2.org.", [127, 0, 0, 1])],
                Some("rebinding"),
            ),
            (
                "evil2.org",
                RecordType::A,
                vec![a("evil2.org.", [169, 254, 1, 1])],
                Some("rebinding"),
            ),
            // mit Allow: erlaubt
            (
                "nas.example.org",
                RecordType::A,
                vec![a("nas.example.org.", [192, 168, 1, 5])],
                None,
            ),
            // lokale Zone
            (
                "drucker.lan",
                RecordType::A,
                vec![a("drucker.lan.", [192, 168, 1, 9])],
                None,
            ),
            (
                "router",
                RecordType::A,
                vec![a("router.", [192, 168, 1, 1])],
                None,
            ),
        ];
        for (q, t, rs, want) in cases {
            let m = msg(q, t, rs);
            assert_eq!(check_answer(&m, q, &f, &p), want, "{q}");
        }
        // Schutz aus
        let off = Policy {
            rebinding: false,
            ..Policy::default()
        };
        let m = msg(
            "evil2.org",
            RecordType::A,
            vec![a("evil2.org.", [10, 0, 0, 1])],
        );
        assert_eq!(check_answer(&m, "evil2.org", &f, &off), None);
    }

    #[test]
    fn aaaa_rebinding() {
        let f = filter();
        let p = Policy::default();
        let r = Record::from_rdata(n("v6.org."), 60, RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)));
        assert_eq!(
            check_answer(&msg("v6.org", RecordType::AAAA, vec![r]), "v6.org", &f, &p),
            Some("rebinding")
        );
        let ula = Record::from_rdata(
            n("v6.org."),
            60,
            RData::AAAA(AAAA("fd00::1".parse().unwrap())),
        );
        assert_eq!(
            check_answer(
                &msg("v6.org", RecordType::AAAA, vec![ula]),
                "v6.org",
                &f,
                &p
            ),
            Some("rebinding")
        );
    }

    #[test]
    fn https_alias_target_and_hints() {
        let f = filter();
        let p = Policy::default();
        // Alias auf Trackername
        let alias = https("cdn.shop.org.", 0, "edge.tracker.example.", vec![]);
        assert_eq!(
            check_answer(
                &msg("cdn.shop.org", RecordType::HTTPS, vec![alias]),
                "cdn.shop.org",
                &f,
                &p
            ),
            Some("https-ziel")
        );
        // Dienst-Modus mit TargetName auf Trackername
        let svc = https("cdn.shop.org.", 1, "svc.evil.example.", vec![]);
        assert_eq!(
            check_answer(
                &msg("cdn.shop.org", RecordType::HTTPS, vec![svc]),
                "cdn.shop.org",
                &f,
                &p
            ),
            Some("https-ziel")
        );
        // TargetName "." = Besitzername, sauber
        let ok = https("cdn.shop.org.", 1, ".", vec![]);
        assert_eq!(
            check_answer(
                &msg("cdn.shop.org", RecordType::HTTPS, vec![ok]),
                "cdn.shop.org",
                &f,
                &p
            ),
            None
        );
        // ipv4hint privat
        let hint = |ip: [u8; 4]| {
            vec![(
                SvcParamKey::Ipv4Hint,
                SvcParamValue::Ipv4Hint(IpHint(vec![A::new(ip[0], ip[1], ip[2], ip[3])])),
            )]
        };
        let bad = https("cdn.shop.org.", 1, ".", hint([10, 0, 0, 7]));
        assert_eq!(
            check_answer(
                &msg("cdn.shop.org", RecordType::HTTPS, vec![bad.clone()]),
                "cdn.shop.org",
                &f,
                &p
            ),
            Some("rebinding")
        );
        let fine = https("cdn.shop.org.", 1, ".", hint([8, 8, 8, 8]));
        assert_eq!(
            check_answer(
                &msg("cdn.shop.org", RecordType::HTTPS, vec![fine]),
                "cdn.shop.org",
                &f,
                &p
            ),
            None
        );
        // Allow hebt die Prüfung auf
        let allowed = https("nas.example.org.", 1, ".", hint([10, 0, 0, 7]));
        assert_eq!(
            check_answer(
                &msg("nas.example.org", RecordType::HTTPS, vec![allowed]),
                "nas.example.org",
                &f,
                &p
            ),
            None
        );
    }
}
