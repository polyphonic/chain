use chain_engine::record::{ffi, json, mnemonic};

#[test]
fn reference_vectors_and_all_lengths_match_the_upstream_validator() {
    let input: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../Tests/Fixtures/wallet/bip39-english.json"
    ))
    .unwrap();
    for phrase in input["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .chain(input["additional_zero_entropy_160_224"].as_array().unwrap())
    {
        let phrase = phrase.as_str().unwrap();
        assert_eq!(
            mnemonic::assess(phrase, "bip39-english").unwrap().status,
            "valid"
        );
        let mut words: Vec<&str> = phrase.split(' ').collect();
        let list = bip39::Language::English.word_list();
        let last = list
            .iter()
            .position(|w| w == words.last().unwrap())
            .unwrap();
        let end = words.len() - 1;
        words[end] = list[last ^ 1];
        assert_eq!(
            mnemonic::assess(&words.join(" "), "bip39-english")
                .unwrap()
                .status,
            "invalidChecksum"
        );
    }
    for size in [16, 20, 24, 28, 32] {
        let sample = bip39::Mnemonic::from_entropy(&vec![0; size])
            .unwrap()
            .to_string();
        assert_eq!(
            mnemonic::assess(&sample, "bip39-english").unwrap().status,
            "valid"
        );
    }
}

#[test]
fn strict_input_and_abi_errors_never_echo_a_phrase() {
    for phrase in [
        "",
        " Abandon",
        "abandon\tabandon",
        "abandon\n",
        "a  b",
        "e\u{301}",
    ] {
        assert_eq!(
            mnemonic::assess(phrase, "bip39-english").unwrap().status,
            "nonCanonical"
        );
        assert_eq!(
            mnemonic::assess(phrase, "opaque").unwrap().status,
            "unverified"
        );
    }
    let long = "\u{0315}".repeat(10_000);
    assert_eq!(
        mnemonic::assess(&long, "bip39-english").unwrap().status,
        "tooLarge"
    );
    let request = br#"{"phrase":"syntheticunknown syntheticunknown syntheticunknown syntheticunknown syntheticunknown syntheticunknown syntheticunknown syntheticunknown syntheticunknown syntheticunknown syntheticunknown syntheticunknown","format":"bip39-english"}"#;
    let output = ffi::run(ffi::OP_WALLET_PHRASE, request).unwrap().unwrap();
    assert!(!output.contains("syntheticunknown"));
    assert_eq!(
        json::parse(output.as_bytes())
            .unwrap()
            .get("status")
            .unwrap()
            .str()
            .unwrap(),
        "invalidWord"
    );
    assert!(ffi::run(
        ffi::OP_WALLET_PHRASE,
        br#"{"phrase":"synthetic","format":"bip39-english","secret":"synthetic"}"#
    )
    .is_err());
}
