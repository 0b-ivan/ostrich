// Test-Fixture: Schlüssel nur für Tests erzeugt (kein Geheimnis).
pub const JWKS: &str = r#"{"keys": [{"kid": "k1", "kty": "RSA", "alg": "RS256", "n": "3I9TEYVP8W6e_V5msnv0Y4NtVZHjc36yt7MjAFBtnjDa7Is3AoRt9qmNb7x5yVQdl-JgwnyxT_AbQvd4m7ku8thXj7TEzQ7QnRIxgujh4iXaZFQOe3LPAV0Vn3owW4YuRmmafEz1c8qGXM_ypxIomyCXqoWJMY2lAZ5HCkN25E6yY5It9ONrxoya3mm8RDfowsyqNx9HVc4R770Ai31WXaha0hc_t9OW5eIohadlvUPuRg-_5SPyF6h2Qlah3icctt3iRhbLLWAGKhfNIBs6L0qwwrmektIlILSFkck16Ch7l4Qv3gt1yXD_HY-PPMNilxmWEpuyEijbGRN6PoiFAQ", "e": "AQAB"}]}"#;
pub const TOKEN_OK: &str = "eyJhbGciOiAiUlMyNTYiLCAia2lkIjogImsxIiwgInR5cCI6ICJKV1QifQ.eyJhdWQiOiBbIkFVRDEyMyJdLCAiaXNzIjogImh0dHBzOi8vdGVhbS5jbG91ZGZsYXJlYWNjZXNzLmNvbSIsICJleHAiOiA0MTAyNDQ0ODAwLCAiZW1haWwiOiAiaXZhbkBleGFtcGxlLmNvbSJ9.CHUURvfcSyEQIljmG3qZwIvRCppdsDi5mWAZRi3hkiuarPsQobXtVFjxpqaWo71dWWndUO03nRNr1ZqoyrYoPGbpMbcd9ePDHqQxxyFn_wqY7MXfZkGLIc_mZ24PZhiDRMx2op3s2JxgIrg_GhgHLNvai6Q2PRyUt5T7pSV18WHEACfdzdx0TeefXxxVroIxrRWfHP1XX1x9h8CeQWhpaDHwoOIjZ6h2tJ0kcGLG5oZJQg4NeqYKkidiQw1ne27fulEi0o8eT86LJ-6BQmtRlpgq-5LFTAQFnYxLW-pGPEfnQsmj6wDZCU1m6gCMCh8WGdUs6hEkKNxhCRYuzfxkQg";
pub const TOKEN_WRONG_AUD: &str = "eyJhbGciOiAiUlMyNTYiLCAia2lkIjogImsxIiwgInR5cCI6ICJKV1QifQ.eyJhdWQiOiBbIk9USEVSIl0sICJpc3MiOiAiaHR0cHM6Ly90ZWFtLmNsb3VkZmxhcmVhY2Nlc3MuY29tIiwgImV4cCI6IDQxMDI0NDQ4MDB9.dtBewtrhys0P8_qXyEIF_AXawA3iNVL74l3QGl9DgaTxJDv2aM3BZ9rsLQ87pJk8DUjiI3ae0tCJ8VGCTu1BLJA1k1dcqLvFXCN0E5QfHcaRsBdavBkYHyl7Os-9Zzyp8i71HA-kHVDvkbFa2fvOfHXLDCMAVyZeBV1ee-8hzdclG8Rbxt06GC0CFmM3Z5989rRymvJaZb7s6AevF5Cw-Evk3uquYpdEytiUhNorBH2TIDdrlrNPVo7AxHrJNw53uUTAslqVJ4Kqbntd8V-DiyN2r-m3xGOVcIcSWlIsenXkAoeI2EPF7XCt8Rjsb9P-76AyBALG_-urs20Fi0H9KA";

use ostrich::jwt::{token_alg, verify_signature};

#[test]
fn accepts_valid_signature() {
    assert_eq!(token_alg(TOKEN_OK).as_deref(), Some("RS256"));
    let claims = verify_signature(TOKEN_OK, JWKS).unwrap();
    assert_eq!(claims["email"], "ivan@example.com");
    assert!(
        verify_signature(TOKEN_WRONG_AUD, JWKS).is_ok(),
        "aud prüft der Aufrufer"
    );
}

#[test]
fn rejects_bad_tokens() {
    // manipuliertes Payload -> Signatur ungültig
    let mut p: Vec<&str> = TOKEN_OK.split('.').collect();
    let forged = format!("{}A", p[1]);
    p[1] = &forged;
    assert_eq!(verify_signature(&p.join("."), JWKS), Err("signatur".into()));
    assert!(verify_signature("a.b", JWKS).is_err());
    assert!(verify_signature(TOKEN_OK, r#"{"keys": []}"#).is_err());
}
