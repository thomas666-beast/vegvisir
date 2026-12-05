use vegvisir_proto::profile::Profile;

const CERT: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

fn sample() -> Profile {
    Profile {
        bridge: None,
        server: "203.0.113.10:443".into(),
        sni: "203.0.113.10".into(),
        id: [1, 2, 3, 4, 5, 6, 7, 8],
        secret: [9u8; 32],
        cert_pem: CERT.into(),
    }
}

#[test]
fn roundtrip() {
    let p = sample();
    assert_eq!(Profile::parse(&p.render()).unwrap(), p);
}

#[test]
fn accepts_crlf() {
    let text = sample().render().replace('\n', "\r\n");
    assert_eq!(Profile::parse(&text).unwrap(), sample());
}

#[test]
fn rejects_bad_header_missing_field_and_missing_cert() {
    assert!(Profile::parse("nope\n\n").is_err());
    let no_secret = sample().render().replace("secret=", "other=");
    assert!(Profile::parse(&no_secret).is_err());
    let head_only = sample().render().split("\n\n").next().unwrap().to_string() + "\n\nhello";
    assert!(Profile::parse(&head_only).is_err());
}

#[test]
fn debug_hides_secret() {
    let s = format!("{:?}", sample());
    assert!(!s.contains("0909"));
    assert!(s.contains("redacted"));
}
