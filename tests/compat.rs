use slip39::{combine, split};

#[test]
fn trezor_vectors() {
    type Case = (String, Vec<String>, String, String);
    let cases: Vec<Case> = serde_json::from_str(include_str!("vectors.json")).unwrap();
    assert_eq!(cases.len(), 45);
    for (name, words, expected, _) in cases {
        let result = combine(&words, b"TREZOR");
        if expected.is_empty() {
            assert!(result.is_err(), "{name}");
        } else {
            assert_eq!(hex::encode(&*result.expect(&name)), expected, "{name}");
        }
    }
}

#[test]
fn grouped() {
    let secret = [42; 32];
    let groups = split(&secret, b" a ", 2, &[(2, 3), (1, 1), (3, 5)], 0).unwrap();
    let [a, b, c] = &groups[..] else { panic!() };
    let lines = [&c[4], &a[1], &c[2], &c[3], &a[0]].map(|s| s.as_str());
    assert_eq!(**combine(&lines, b" a ").unwrap(), secret);
    assert_ne!(**combine(&lines, b"a").unwrap(), secret);
    assert!(combine(&lines[..4], b" a ").is_err());
    assert!(combine(&[a[0].as_str(), a[0].as_str(), b[0].as_str()], b"").is_err());
}

#[test]
fn boundary_sizes() {
    for len in [16, 18, 20, 22, 24, 32, 64] {
        let secret = vec![255; len];
        let groups = split(&secret, b"", 1, &[(16, 16)], 0).unwrap();
        let lines: Vec<_> = groups[0].iter().map(|s| s.as_str()).collect();
        assert_eq!(*combine(&lines, b"").unwrap(), secret);
    }
}

#[test]
fn invalid_parameters() {
    for group in [(1, 2), (0, 1), (3, 2), (2, 17)] {
        assert!(split(&[1; 16], b"", 1, &[group], 0).is_err());
    }
    for len in [0, 14, 17, 66] {
        assert!(split(&vec![1; len], b"", 1, &[(1, 1)], 0).is_err());
    }
    assert!(split(&[1; 16], b"\n", 1, &[(1, 1)], 0).is_err());
}

#[test]
fn excess_and_corrupt_shares() {
    let groups = split(&[0; 16], b"", 1, &[(2, 3), (1, 1)], 0).unwrap();
    let a = &groups[0];
    let lines = [a[0].as_str(), a[1].as_str(), a[2].as_str()];
    assert!(combine(&lines, b"").is_err());
    assert!(combine(&[lines[0], lines[1], groups[1][0].as_str()], b"").is_err());
    assert!(combine(&[&format!("unknownword {}", lines[0]), lines[1]], b"").is_err());
}

#[test]
fn uppercase_and_recovery_limits() {
    let secret = [3; 32];
    let shares = split(&secret, b"", 1, &[(1, 1)], 1).unwrap();
    let line = shares[0][0].to_ascii_uppercase();
    assert_eq!(
        slip39::combine_with_limit(&[&line], b"", 0).unwrap_err(),
        "iteration exponent exceeds recovery limit"
    );
    assert_eq!(combine(&[line], b"").unwrap().as_slice(), secret);
    assert_eq!(
        combine(&["academic ".repeat(60)], b"").unwrap_err(),
        "mnemonic exceeds 59 words"
    );
}
