use super::*;

fn empty_cli() -> Cli {
    Cli {
        listen: None,
        log: None,
        key_file: None,
        max_reservations: None,
        max_circuits: None,
        max_circuit_secs: None,
        max_circuit_bytes: None,
    }
}

fn env_with(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn env_only_config_path() {
    let env = env_with(&[
        (ENV_LISTEN, "/ip4/127.0.0.1/tcp/4900"),
        (ENV_LOG, "debug"),
        (ENV_MAX_RESERVATIONS, "64"),
        (ENV_MAX_CIRCUITS, "128"),
        (ENV_MAX_CIRCUIT_SECS, "600"),
        (ENV_MAX_CIRCUIT_BYTES, "1048576"),
    ]);

    let cfg = parse_config(&empty_cli(), &env).expect("env config should parse");
    assert_eq!(cfg.listen.to_string(), "/ip4/127.0.0.1/tcp/4900");
    assert_eq!(cfg.log_filter.as_deref(), Some("debug"));
    assert_eq!(cfg.max_reservations, Some(64));
    assert_eq!(cfg.max_circuits, Some(128));
    assert_eq!(cfg.max_circuit_duration, Duration::from_secs(600));
    assert_eq!(cfg.max_circuit_bytes, 1_048_576);
}

#[test]
fn cli_overrides_env() {
    let cli = Cli {
        listen: Some("/ip4/0.0.0.0/tcp/4910".to_string()),
        log: Some("trace".to_string()),
        key_file: None,
        max_reservations: Some(5),
        max_circuits: Some(9),
        max_circuit_secs: Some(120),
        max_circuit_bytes: Some(4096),
    };
    let env = env_with(&[
        (ENV_LISTEN, "/ip4/127.0.0.1/tcp/4900"),
        (ENV_LOG, "debug"),
        (ENV_MAX_RESERVATIONS, "64"),
        (ENV_MAX_CIRCUITS, "128"),
        (ENV_MAX_CIRCUIT_SECS, "600"),
        (ENV_MAX_CIRCUIT_BYTES, "1048576"),
    ]);

    let cfg = parse_config(&cli, &env).expect("cli should override env");
    assert_eq!(cfg.listen.to_string(), "/ip4/0.0.0.0/tcp/4910");
    assert_eq!(cfg.log_filter.as_deref(), Some("trace"));
    assert_eq!(cfg.max_reservations, Some(5));
    assert_eq!(cfg.max_circuits, Some(9));
    assert_eq!(cfg.max_circuit_duration, Duration::from_secs(120));
    assert_eq!(cfg.max_circuit_bytes, 4096);
}

#[test]
fn invalid_env_values_fail_fast() {
    let env = env_with(&[(ENV_MAX_CIRCUITS, "abc")]);

    let err = parse_config(&empty_cli(), &env).expect_err("invalid env should fail");
    let msg = err.to_string();
    assert!(msg.contains(ENV_MAX_CIRCUITS));
    assert!(msg.contains("invalid unsigned integer"));
}

// ── circuit caps ───────────────────────────────────────────────────

#[test]
fn circuit_caps_default_to_one_hour_and_one_gib() {
    let cfg = parse_config(&empty_cli(), &HashMap::new()).expect("defaults should parse");
    assert_eq!(cfg.max_circuit_duration, Duration::from_secs(3600));
    assert_eq!(cfg.max_circuit_bytes, 1024 * 1024 * 1024);
}

#[test]
fn circuit_caps_accept_their_maximums() {
    let env = env_with(&[
        (ENV_MAX_CIRCUIT_SECS, "86400"),
        (ENV_MAX_CIRCUIT_BYTES, "17179869184"),
    ]);
    let cfg = parse_config(&empty_cli(), &env).expect("maximums should parse");
    assert_eq!(cfg.max_circuit_duration, Duration::from_secs(86_400));
    assert_eq!(cfg.max_circuit_bytes, 16 * 1024 * 1024 * 1024);
}

#[test]
fn circuit_caps_reject_bad_env_values() {
    let cases = [
        (ENV_MAX_CIRCUIT_SECS, "0", "at least 1"),
        (ENV_MAX_CIRCUIT_SECS, "86401", "exceeds maximum"),
        (ENV_MAX_CIRCUIT_SECS, "1h", "invalid unsigned integer"),
        (ENV_MAX_CIRCUIT_BYTES, "0", "at least 1"),
        (ENV_MAX_CIRCUIT_BYTES, "17179869185", "exceeds maximum"),
        (ENV_MAX_CIRCUIT_BYTES, "-1", "invalid unsigned integer"),
    ];
    for (name, raw, expected) in cases {
        let env = env_with(&[(name, raw)]);
        let err = parse_config(&empty_cli(), &env).expect_err("bad env value should fail");
        let msg = err.to_string();
        assert!(msg.contains(name), "{name}={raw}: {msg}");
        assert!(msg.contains(expected), "{name}={raw}: {msg}");
    }
}

#[test]
fn circuit_caps_reject_bad_cli_values() {
    let cases = [
        (
            Cli {
                max_circuit_secs: Some(0),
                ..empty_cli()
            },
            ENV_MAX_CIRCUIT_SECS,
            "at least 1",
        ),
        (
            Cli {
                max_circuit_secs: Some(MAX_MAX_CIRCUIT_SECS + 1),
                ..empty_cli()
            },
            ENV_MAX_CIRCUIT_SECS,
            "exceeds maximum",
        ),
        (
            Cli {
                max_circuit_bytes: Some(0),
                ..empty_cli()
            },
            ENV_MAX_CIRCUIT_BYTES,
            "at least 1",
        ),
        (
            Cli {
                max_circuit_bytes: Some(MAX_MAX_CIRCUIT_BYTES + 1),
                ..empty_cli()
            },
            ENV_MAX_CIRCUIT_BYTES,
            "exceeds maximum",
        ),
    ];
    for (cli, name, expected) in cases {
        let err = parse_config(&cli, &HashMap::new()).expect_err("bad cli value should fail");
        let msg = err.to_string();
        assert!(msg.contains(name), "{msg}");
        assert!(msg.contains(expected), "{msg}");
    }
}

// ── parse_usize: MAX_CONFIG_VALUE enforcement ──────────────────────

#[test]
fn parse_usize_at_max_is_ok() {
    let result = parse_usize(Some(MAX_CONFIG_VALUE), None, "test").unwrap();
    assert_eq!(result, Some(MAX_CONFIG_VALUE));
}

#[test]
fn parse_usize_above_max_is_rejected() {
    let err = parse_usize(Some(MAX_CONFIG_VALUE + 1), None, "MY_VAR")
        .expect_err("should reject values above MAX_CONFIG_VALUE");
    let msg = err.to_string();
    assert!(msg.contains("MY_VAR"));
    assert!(msg.contains("exceeds maximum"));
}

#[test]
fn parse_usize_env_above_max_is_rejected() {
    let raw = (MAX_CONFIG_VALUE + 42).to_string();
    let err =
        parse_usize(None, Some(&raw), "ENV_VAR").expect_err("env value above max should fail");
    assert!(err.to_string().contains("exceeds maximum"));
}

#[test]
fn parse_usize_none_when_both_absent() {
    assert_eq!(parse_usize(None, None, "test").unwrap(), None);
}

#[test]
fn parse_usize_cli_overrides_env() {
    let env_val = "50".to_string();
    let result = parse_usize(Some(7), Some(&env_val), "test").unwrap();
    assert_eq!(result, Some(7));
}
