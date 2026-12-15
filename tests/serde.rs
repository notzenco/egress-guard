#![cfg(feature = "serde")]

use std::net::IpAddr;

use egress_guard::{
    AllowedNetworks, DeniedAddresses, Error, Host, Policy, Scheme, TestDestinations,
};

#[test]
fn operator_lists_accept_strings_and_arrays() {
    let tests_from_string: TestDestinations =
        serde_json::from_str(r#""sink.test:8080,10.0.0.5:9000""#).expect("string list");
    let tests_from_array: TestDestinations =
        serde_json::from_str(r#"["sink.test:8080", "10.0.0.5:9000"]"#).expect("array list");
    assert_eq!(tests_from_string, tests_from_array);
    assert!(tests_from_array.contains(&Host::Name("sink.test".into()), 8080));

    let denied_from_string: DeniedAddresses =
        serde_json::from_str(r#""93.184.216.34,2606:4700::/32""#).expect("string list");
    let denied_from_array: DeniedAddresses =
        serde_json::from_str(r#"["93.184.216.34", "2606:4700::/32"]"#).expect("array list");
    assert_eq!(denied_from_string, denied_from_array);
    assert!(denied_from_array.contains("93.184.216.34".parse::<IpAddr>().unwrap()));
}

#[test]
fn list_deserialization_uses_existing_validation_without_echoing_input() {
    let private = "do-not-repeat.example.com:443";
    let error = serde_json::from_str::<TestDestinations>(&format!(r#""{private}""#))
        .expect_err("public name must be refused")
        .to_string();
    assert!(error.contains("public DNS name"), "{error}");
    assert!(!error.contains(private), "{error}");

    let error = serde_json::from_str::<DeniedAddresses>(r#"["203.0.113.9/24"]"#)
        .expect_err("host bits must be refused")
        .to_string();
    assert!(error.contains("host bits"), "{error}");
    assert!(!error.contains("203.0.113.9"), "{error}");
}

#[test]
fn policy_deserializes_through_the_public_builders() {
    let policy: Policy = serde_json::from_str(
        r#"{
            "allow_http": true,
            "ports": [80, 443, 9443],
            "test_destinations": ["sink.test:8080", "10.0.0.5:9000"],
            "denied_addresses": ["93.184.216.34", "2606:4700::/32"]
        }"#,
    )
    .expect("policy");

    assert!(policy.port_allowed(9443));
    assert!(policy
        .check_destination(Scheme::Http, &Host::Name("example.com".into()), 80,)
        .is_ok());
    assert!(policy.is_test(&Host::Name("sink.test".into()), 8080));
    assert_eq!(
        policy.check_destination(
            Scheme::Https,
            &Host::V4("93.184.216.34".parse().unwrap()),
            443,
        ),
        Err(Error::Denied)
    );
}

#[test]
fn any_port_is_supported_but_conflicts_with_ports() {
    let policy: Policy = serde_json::from_str(r#"{"any_port": true}"#).expect("any port");
    assert!(policy.port_allowed(65535));

    let error = serde_json::from_str::<Policy>(r#"{"ports": [443], "any_port": true}"#)
        .expect_err("conflict")
        .to_string();
    assert!(error.contains("mutually exclusive"), "{error}");
}

#[test]
fn policy_defaults_are_strict_and_unknown_fields_are_refused() {
    let policy: Policy = serde_json::from_str("{}").expect("default policy");
    assert!(policy.port_allowed(443));
    assert!(!policy.port_allowed(80));
    assert_eq!(
        policy.check_destination(Scheme::Http, &Host::Name("example.com".into()), 80),
        Err(Error::PlainHttp)
    );

    let error = serde_json::from_str::<Policy>(r#"{"allow_http": false, "allow_all": true}"#)
        .expect_err("unknown field")
        .to_string();
    assert!(error.contains("unknown field"), "{error}");
}

#[test]
fn config_errors_do_not_repeat_input() {
    for text in [
        r#"{"private-value":true}"#,
        r#"{"allow_http":"private-value"}"#,
        r#"{"ports":["private-value"]}"#,
        r#"{"allowed_networks":{"private-value":true}}"#,
        r#"{"denied_addresses":["private-value"]}"#,
        r#"{"test_destinations":["private-value,other"]}"#,
    ] {
        let error = serde_json::from_str::<Policy>(text).expect_err("bad config");
        assert!(!error.to_string().contains("private-value"));
    }
}

#[test]
fn duplicate_policy_keys_are_rejected() {
    assert!(
        serde_json::from_str::<Policy>(r#"{"allowed_networks":[],"allowed_networks":[]}"#).is_err()
    );
    assert!(serde_json::from_str::<Policy>(r#"{"any_port":false,"any_port":true}"#).is_err());
}

#[test]
fn allowed_networks_use_the_same_parser_in_a_policy() {
    let text: AllowedNetworks = serde_json::from_str(r#""10.0.0.0/8,fc00::/7""#).unwrap();
    let array: AllowedNetworks = serde_json::from_str(r#"["10.0.0.0/8","fc00::/7"]"#).unwrap();
    assert_eq!(text, array);
    let policy: Policy = serde_json::from_str(r#"{"allowed_networks":["10.0.0.0/8"]}"#).unwrap();
    assert!(policy.check_url("https://10.0.0.5/").is_ok());
    assert!(policy.check_url("https://192.168.0.5/").is_err());
}

#[test]
fn policy_list_errors_keep_the_reason_without_the_input() {
    let error = serde_json::from_str::<Policy>(
        r#"{"test_destinations":["sink.test:8080","private-value.example.com:443"]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("entry 2"), "{error}");
    assert!(error.contains("public DNS name"), "{error}");
    assert!(!error.contains("private-value"));
}

#[test]
fn array_elements_must_be_single_entries() {
    let list = r#"["sink.test:8080,10.0.0.5:9000"]"#;
    assert!(serde_json::from_str::<TestDestinations>(list).is_err());
    assert!(serde_json::from_str::<Policy>(&format!(r#"{{"test_destinations":{list}}}"#)).is_err());
}

#[test]
fn explicit_ports_replace_http_defaults_regardless_of_field_order() {
    let default: Policy = serde_json::from_str(r#"{"allow_http":true}"#).unwrap();
    assert!(default.port_allowed(80));
    for text in [
        r#"{"ports":[443],"allow_http":true}"#,
        r#"{"allow_http":true,"ports":[443]}"#,
    ] {
        let policy: Policy = serde_json::from_str(text).unwrap();
        assert!(!policy.port_allowed(80));
        assert!(policy.port_allowed(443));
    }
}
