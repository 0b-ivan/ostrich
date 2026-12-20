use base64::{Engine, engine::general_purpose::STANDARD};
use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use ostrich::cache::{Cache, Lookup};
use ostrich::state::{RuleKind, State, Store};
use ostrich::stats::Stats;
use serde_json::json;
use std::fs;
use std::time::Instant;

#[test]
fn alter_zustand_und_fehlgeschlagener_schreibvorgang() {
    let dir = std::env::temp_dir().join(ostrich::auth::random_hex(16));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("state.toml");
    let old = r#"rules = [{ kind = "deny", pattern = "block.test" }]"#;
    fs::write(&path, old).unwrap();
    let store = Store::open(path.clone(), State::default()).unwrap();
    let state = store.snapshot();
    assert_eq!(state.std().rules[0].kind, RuleKind::Deny);
    assert!(state.devices.is_empty() && state.schedules.is_empty());
    assert_eq!(state.std().safesearch, Default::default());

    // Ein Verzeichnis am Ziel der Zwischendatei erzwingt auch als Root einen Schreibfehler.
    let tmp = path.with_extension("toml.tmp");
    fs::create_dir(&tmp).unwrap();
    assert!(store.update(|s| s.std_mut().rules.clear()).is_err());
    assert_eq!(store.snapshot().std().rules, state.std().rules);
    assert_eq!(fs::read_to_string(&path).unwrap(), old);
    fs::remove_dir(tmp).unwrap();
    store.update(|s| s.legacy_off = true).unwrap();
    let saved = Store::open(path, State::default()).unwrap().snapshot();
    assert!(saved.legacy_off);
    assert_eq!(saved.std().rules, state.std().rules);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn statistik_ohne_stunden_und_geraetedetails() {
    let dir = std::env::temp_dir().join(ostrich::auth::random_hex(16));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("stats.json");
    let now = 1_800_000_000;
    let date = ostrich::querylog::date_string(ostrich::tz::local(now));
    fs::write(&path, json!({date: {"total": 3, "blocked": 1}}).to_string()).unwrap();
    let stats = Stats::open(Some(path.clone()));
    assert_eq!(stats.summary(now, 1).total, 3);
    stats.record(now, None, "DoT", "block.test", true, false);
    stats.save().unwrap();
    let day = Stats::open(Some(path)).summary(now, 1);
    assert_eq!((day.total, day.blocked, day.cache_hits), (4, 2, 0));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cache_format_und_restlaufzeit_nach_neustart() {
    let mut m = Message::error_msg(1, OpCode::Query, ResponseCode::NXDomain);
    m.add_query(Query::query(
        Name::from_ascii("alt.test.").unwrap(),
        RecordType::A,
    ));
    let data = json!([{
        "name": "alt.test", "qtype": 1, "qclass": 1, "dnssec": false,
        "wire": STANDARD.encode(m.to_bytes().unwrap()), "at": 1000, "ttl": 60
    }]);
    let cache = Cache::new(1);
    let now = Instant::now() + std::time::Duration::from_secs(60);
    assert_eq!(
        cache.import(serde_json::from_value(data.clone()).unwrap(), now, 1059),
        1
    );
    assert_eq!(serde_json::to_value(cache.export(now, 1059)).unwrap(), data);
    let key = ostrich::cache::Key {
        name: "alt.test".into(),
        qtype: 1,
        qclass: 1,
        dnssec: false,
    };
    let Lookup::Fresh { wire, .. } = cache.get(&key, 2, now) else {
        panic!("Treffer fehlt")
    };
    assert_eq!(Message::from_bytes(&wire).unwrap().metadata.id, 2);
    assert_eq!(
        cache.get(&key, 3, now + std::time::Duration::from_secs(1)),
        Lookup::Miss
    );
}
