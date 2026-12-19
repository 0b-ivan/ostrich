#![no_main]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use libfuzzer_sys::fuzz_target;
use ostrich::{ident::parse_doh_path, net::decode_doh_query};

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        let path = format!("/dns-query/{raw}");
        if let Some((slug, device)) = parse_doh_path(&path) {
            assert!((1..=64).contains(&slug.len()));
            assert!(device.is_none_or(|d| (1..=32).contains(&d.len())));
        }
        if let Some(wire) = decode_doh_query(&format!("dns={raw}")) {
            assert!(wire.len() <= 4096);
        }
    }

    let encoded = format!("dns={}", URL_SAFE_NO_PAD.encode(data));
    assert_eq!(
        decode_doh_query(&encoded).as_deref(),
        (data.len() <= 4096).then_some(data)
    );
});
