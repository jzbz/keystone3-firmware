use app_decred::errors::DecredError;
use app_decred::ur::{DcrAccounts, DcrSignMessage, DcrSignRequest, DcrSignature, DcrSignedTx};
use app_decred::{
    account_spec_from_path, build_accounts_ur, check_message_request, check_sign_request,
    get_account_xpub_by_path, get_account_xpub_by_seed, get_address, get_dpub,
    inspect_message_request_target, inspect_sign_request_target, parse_message_request,
    parse_sign_request, sign_message_request, sign_sign_request,
};
use dcr_rs::address::{
    build_sstx_commitment_script, p2pkh_script, stake_p2pkh_script, Address, AddressKind, StakeTag,
};
use dcr_rs::airgap::{
    encode_message_sign_request, encode_sign_request, InputMeta, MessageSignRequest, OutputMeta,
    SignRequest, FORMAT_VERSION, MESSAGE_FORMAT_VERSION,
};
use dcr_rs::hashing::hash160;
use dcr_rs::hd::{ExtPrivKey, ExtPubKey, BRANCH_EXTERNAL, BRANCH_INTERNAL};
use dcr_rs::message::verify_message;
use dcr_rs::secp256k1::Secp256k1;
use dcr_rs::tx::{MsgTx, OutPoint, TxIn, TxOut, MAX_TX_IN_SEQUENCE};
use dcr_rs::Network;

const TEST_SEED: [u8; 64] = [0x42u8; 64];

fn funding_for(value: i64, script: &[u8]) -> ([u8; 32], Vec<u8>) {
    let tx = MsgTx {
        version: 1,
        tx_in: vec![TxIn {
            previous_outpoint: OutPoint {
                hash: [0u8; 32],
                index: 0xffff_ffff,
                tree: 0,
            },
            sequence: MAX_TX_IN_SEQUENCE,
            value_in: value,
            block_height: 0,
            block_index: 0xffff_ffff,
            signature_script: vec![0x00],
        }],
        tx_out: vec![TxOut {
            value,
            version: 0,
            pk_script: script.to_vec(),
        }],
        lock_time: 0,
        expiry: 0,
    };
    (tx.tx_hash(), tx.serialize_prefix())
}

#[test]
fn path_parser_accepts_mainnet_and_testnet_and_rejects_others() {
    assert_eq!(account_spec_from_path("M/44'/42'/0'").unwrap(), (Network::Mainnet, 0));
    assert_eq!(account_spec_from_path("m/44'/42'/4'").unwrap(), (Network::Mainnet, 4));
    assert_eq!(account_spec_from_path("M/44'/1'/0'").unwrap(), (Network::Testnet, 0));
    assert_eq!(account_spec_from_path("m/44h/1h/3h").unwrap(), (Network::Testnet, 3));
    assert!(account_spec_from_path("M/44'/0'/0'").is_err());
    assert!(account_spec_from_path("M/44'/42'/0").is_err());
    assert!(account_spec_from_path("M/44'/42'/0'/0").is_err());
}

#[test]
fn mainnet_and_testnet_multi_account_derivation_and_accounts_ur() {
    let main0 = get_account_xpub_by_path(&TEST_SEED, "M/44'/42'/0'").unwrap();
    let main2 = get_account_xpub_by_path(&TEST_SEED, "M/44'/42'/2'").unwrap();
    let test0 = get_account_xpub_by_path(&TEST_SEED, "M/44'/1'/0'").unwrap();
    assert!(main0.starts_with("dpub"));
    assert!(main2.starts_with("dpub"));
    assert!(test0.starts_with("tpub"));
    assert_ne!(main0, main2);

    assert!(get_address(&main0, BRANCH_EXTERNAL, 0).unwrap().starts_with("Ds"));
    assert!(get_address(&test0, BRANCH_EXTERNAL, 0).unwrap().starts_with("Ts"));
    assert_eq!(get_dpub(&main0).unwrap(), main0);

    let accounts = build_accounts_ur(
        [0x11, 0x22, 0x33, 0x44],
        &[&main0, &main2, &test0],
        Some("Keystone 3 Pro"),
    )
    .unwrap();
    let cbor = accounts.to_cbor().unwrap();
    let decoded = DcrAccounts::try_from(cbor).unwrap();
    assert_eq!(decoded, accounts);
    assert_eq!(decoded.accounts.len(), 3);
    assert_eq!(decoded.accounts[0].path, "m/44'/42'/0'");
    assert_eq!(decoded.accounts[1].path, "m/44'/42'/2'");
    assert_eq!(decoded.accounts[2].path, "m/44'/1'/0'");
}

#[test]
fn mainnet_and_testnet_tx_review_and_sign_including_op_return_and_nonfinal_seq() {
    let secp = Secp256k1::new();
    for (network, acct_idx, expected_prefix) in [
        (Network::Mainnet, 0u32, "Ds"),
        (Network::Testnet, 3u32, "Ts"),
    ] {
        let dpub = get_account_xpub_by_seed(&TEST_SEED, network, acct_idx).unwrap();
        let acct_pub = ExtPubKey::from_base58(&dpub).unwrap();
        let in_pk = acct_pub.pubkey_at(&secp, BRANCH_EXTERNAL, 2).unwrap();
        let in_script = p2pkh_script(&hash160(&in_pk)).to_vec();
        let chg_pk = acct_pub.pubkey_at(&secp, BRANCH_INTERNAL, 5).unwrap();
        let chg_script = p2pkh_script(&hash160(&chg_pk)).to_vec();
        let (prev_hash, prev_prefix) = funding_for(2_000_000, &in_script);

        let req = SignRequest {
            format_version: FORMAT_VERSION,
            tx_version: 1,
            account: acct_idx,
            lock_time: 123_456,
            expiry: 654_321,
            inputs: vec![InputMeta {
                prev_hash,
                prev_index: 0,
                tree: 0,
                sequence: MAX_TX_IN_SEQUENCE - 1,
                value_in: 2_000_000,
                branch: BRANCH_EXTERNAL,
                index: 2,
                prev_script: in_script,
                prev_tx_prefix: Some(prev_prefix),
            }],
            outputs: vec![
                OutputMeta {
                    value: 1_000_000,
                    version: 0,
                    pk_script: p2pkh_script(&[0x77; 20]).to_vec(),
                    is_change: false,
                    branch: None,
                    index: None,
                },
                OutputMeta {
                    value: 990_000,
                    version: 0,
                    pk_script: chg_script,
                    is_change: true,
                    branch: Some(BRANCH_INTERNAL),
                    index: Some(5),
                },
                OutputMeta {
                    value: 0,
                    version: 0,
                    pk_script: vec![0x6a, 0x05, b'k', b'o', b'b', b'a', b'n'],
                    is_change: false,
                    branch: None,
                    index: None,
                },
            ],
            account_fp: Some(acct_pub.fingerprint()),
            network: if network == Network::Mainnet {
                None
            } else {
                Some(network.airgap_id())
            },
        };

        let payload = encode_sign_request(&req).unwrap();
        let target = inspect_sign_request_target(&payload).unwrap();
        assert_eq!(target.network, network);
        assert_eq!(target.account, acct_idx);

        check_sign_request(&payload, &dpub).unwrap();
        let parsed = parse_sign_request(&payload, &dpub).unwrap();
        assert!(!parsed.is_ticket_purchase);
        assert!(parsed.to[0].address.starts_with(expected_prefix));
        assert!(parsed.change[0].address.starts_with(expected_prefix));
        assert_eq!(parsed.op_returns.len(), 1);
        assert_eq!(parsed.op_returns[0].text, "koban");
        assert!(parsed.op_returns[0].is_text);
        assert_eq!(parsed.lock_time.as_deref(), Some("123456"));
        assert_eq!(parsed.expiry.as_deref(), Some("654321"));
        assert!(parsed.has_nonfinal_sequence);

        let wrong_acct = get_account_xpub_by_seed(&TEST_SEED, network, acct_idx + 1).unwrap();
        assert_eq!(
            check_sign_request(&payload, &wrong_acct),
            Err(DecredError::WrongWalletOrAccount)
        );

        let signed = sign_sign_request(&payload, &TEST_SEED).unwrap();
        let tx = MsgTx::parse_full(&signed).unwrap();
        assert_eq!(tx.tx_in.len(), 1);
        assert!(!tx.tx_in[0].signature_script.is_empty());

        // UR CBOR roundtrip
        let ur_req = DcrSignRequest::new(payload);
        assert_eq!(DcrSignRequest::try_from(ur_req.to_cbor().unwrap()).unwrap(), ur_req);
        let ur_signed = DcrSignedTx::new(signed);
        assert_eq!(
            DcrSignedTx::try_from(ur_signed.to_cbor().unwrap()).unwrap(),
            ur_signed
        );
    }
}

#[test]
fn sstx_ticket_purchase_and_message_signing_end_to_end() {
    let secp = Secp256k1::new();
    let dpub = get_account_xpub_by_seed(&TEST_SEED, Network::Mainnet, 0).unwrap();
    let acct_pub = ExtPubKey::from_base58(&dpub).unwrap();
    let in_pk = acct_pub.pubkey_at(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let in_script = p2pkh_script(&hash160(&in_pk)).to_vec();
    let vote_hash = [0x12u8; 20];
    let reward_hash = hash160(&acct_pub.pubkey_at(&secp, BRANCH_EXTERNAL, 1).unwrap());
    let chg_hash = hash160(&acct_pub.pubkey_at(&secp, BRANCH_INTERNAL, 0).unwrap());

    let input_val = 8_000_000_000i64;
    let ticket_price = 5_000_000_000i64;
    let fee = 5_400i64;
    let chg_val = input_val - ticket_price - fee;
    let (prev_hash, prev_prefix) = funding_for(input_val, &in_script);

    let req = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 0,
        inputs: vec![InputMeta {
            prev_hash,
            prev_index: 0,
            tree: 0,
            sequence: MAX_TX_IN_SEQUENCE,
            value_in: input_val,
            branch: BRANCH_EXTERNAL,
            index: 0,
            prev_script: in_script,
            prev_tx_prefix: Some(prev_prefix),
        }],
        outputs: vec![
            OutputMeta {
                value: ticket_price,
                version: 0,
                pk_script: stake_p2pkh_script(StakeTag::Sstx, &vote_hash).to_vec(),
                is_change: false,
                branch: None,
                index: None,
            },
            OutputMeta {
                value: 0,
                version: 0,
                pk_script: build_sstx_commitment_script(
                    AddressKind::P2pkh,
                    &reward_hash,
                    input_val - chg_val,
                    0x5858,
                )
                .unwrap()
                .to_vec(),
                is_change: true,
                branch: Some(BRANCH_EXTERNAL),
                index: Some(1),
            },
            OutputMeta {
                value: chg_val,
                version: 0,
                pk_script: stake_p2pkh_script(StakeTag::SstxChange, &chg_hash).to_vec(),
                is_change: true,
                branch: Some(BRANCH_INTERNAL),
                index: Some(0),
            },
        ],
        account_fp: Some(acct_pub.fingerprint()),
        network: None,
    };

    let payload = encode_sign_request(&req).unwrap();
    let parsed = parse_sign_request(&payload, &dpub).unwrap();
    assert!(parsed.is_ticket_purchase);
    assert_eq!(parsed.ticket_price.as_deref(), Some("50 DCR"));
    assert_eq!(
        parsed.ticket_voting_address.as_deref(),
        Some(Address::p2pkh(vote_hash, Network::Mainnet).encode().as_str())
    );
    assert_eq!(parsed.ticket_commitments.len(), 1);
    assert_eq!(
        parsed.ticket_commitments[0].fee_limits,
        "Vote <= 0.16777216 DCR, Rev <= 0.16777216 DCR (0x5858)"
    );
    assert!(parsed.ticket_commitments[0].has_nonzero_fee_limits);
    assert!(parsed.external_change_warning.is_none());
    assert_eq!(parsed.change.len(), 1);

    // Unproven external OP_SSTXCHANGE must raise external_change_warning and
    // be included in the headline total_send_value.
    let mut ext_chg_req = req.clone();
    ext_chg_req.outputs[2].is_change = false;
    ext_chg_req.outputs[2].branch = None;
    ext_chg_req.outputs[2].index = None;
    let ext_payload = encode_sign_request(&ext_chg_req).unwrap();
    let ext_parsed = parse_sign_request(&ext_payload, &dpub).unwrap();
    assert!(ext_parsed.external_change_warning.is_some());
    assert_eq!(ext_parsed.to.len(), 1);
    assert_eq!(ext_parsed.total_send_value, "79.999946 DCR");

    // Unproven external ticket reward commitment must surface a clear warning
    // via external_change_warning, while tampering with a claimed wallet reward
    // path must be refused outright.
    let mut ext_rew_req = req.clone();
    ext_rew_req.outputs[1].is_change = false;
    ext_rew_req.outputs[1].branch = None;
    ext_rew_req.outputs[1].index = None;
    let ext_rew_parsed =
        parse_sign_request(&encode_sign_request(&ext_rew_req).unwrap(), &dpub).unwrap();
    assert_eq!(
        ext_rew_parsed.external_change_warning.as_deref(),
        Some("Unverified external ticket reward address")
    );
    let mut spoofed_rew_req = req.clone();
    spoofed_rew_req.outputs[1].pk_script = build_sstx_commitment_script(
        AddressKind::P2pkh,
        &[0x99; 20],
        input_val - chg_val,
        0x5858,
    )
    .unwrap()
    .to_vec();
    let spoofed_rew_payload = encode_sign_request(&spoofed_rew_req).unwrap();
    assert!(parse_sign_request(&spoofed_rew_payload, &dpub).is_err());
    assert!(sign_sign_request(&spoofed_rew_payload, &TEST_SEED).is_err());

    let signed = sign_sign_request(&payload, &TEST_SEED).unwrap();
    assert_eq!(MsgTx::parse_full(&signed).unwrap().tx_out.len(), 3);

    // Message signing roundtrip
    let msg_req = MessageSignRequest {
        format_version: MESSAGE_FORMAT_VERSION,
        network: Network::Mainnet.airgap_id(),
        account: 0,
        branch: BRANCH_EXTERNAL,
        index: 4,
        message: b"Decred Keystone 3 Pro".to_vec(),
        account_fp: Some(acct_pub.fingerprint()),
    };
    let msg_payload = encode_message_sign_request(&msg_req).unwrap();
    assert_eq!(
        inspect_message_request_target(&msg_payload).unwrap().account,
        0
    );
    check_message_request(&msg_payload, &dpub).unwrap();
    let parsed_msg = parse_message_request(&msg_payload, &dpub).unwrap();
    assert_eq!(parsed_msg.message, "Decred Keystone 3 Pro");
    assert!(parsed_msg.is_utf8);
    assert_eq!(parsed_msg.path, "m/44'/42'/0'/0/4");

    let sig = sign_message_request(&msg_payload, &TEST_SEED).unwrap();
    let addr = Address::decode_for(&parsed_msg.address, Network::Mainnet).unwrap();
    assert!(verify_message(&secp, &addr, b"Decred Keystone 3 Pro", &sig).unwrap());

    let ur_msg = DcrSignMessage::new(msg_payload);
    assert_eq!(DcrSignMessage::try_from(ur_msg.to_cbor().unwrap()).unwrap(), ur_msg);
    let ur_sig = DcrSignature::new(sig.to_vec());
    assert_eq!(DcrSignature::try_from(ur_sig.to_cbor().unwrap()).unwrap(), ur_sig);
}

#[test]
fn dcrd_leading_zero_seed_uses_decred_hardened_derivation() {
    // Pin agreement with dcrd/dcrwallet/dcr-purse on ZERO_LEAD_SEED_B where
    // m/44'/42' has a leading 0x00 private key byte (dcrd strips leading zeros
    // in hardened Child derivation, diverging from strict BIP32).
    let zero_lead_seed_b: [u8; 32] = [
        0x2f, 0xb7, 0x8f, 0x0f, 0x77, 0x70, 0x72, 0x0f, 0xa0, 0x59, 0x52, 0x58, 0x7c, 0x05, 0x58,
        0x66, 0x85, 0x2c, 0x1e, 0x2f, 0x2c, 0xd7, 0x81, 0x4e, 0x92, 0xe0, 0x6d, 0x91, 0xb7, 0x2a,
        0xf0, 0x83,
    ];
    let dpub = get_account_xpub_by_path(&zero_lead_seed_b, "M/44'/42'/0'").unwrap();
    assert_eq!(
        dpub,
        "dpubZEwWaBr5dtmp5BfTGwQdZC8feoyGK5JMYHkxycvk58YzPDtMQur5uHmpT2CxorMxmQezrnzrb9Ki5Dq4cfStQtPrHc1eeFqHdKtnyy4pttK"
    );
    assert_eq!(
        get_address(&dpub, BRANCH_EXTERNAL, 0).unwrap(),
        "DsSYaeDjG6LYn1KJ85bNu1ousCu74scVVUC"
    );

    let secp = Secp256k1::new();
    let master = ExtPrivKey::master_from_seed(&TEST_SEED, Network::Mainnet).unwrap();
    let expected = master.account_key(&secp, 0).unwrap().neuter(&secp).to_base58();
    let got = get_account_xpub_by_seed(&TEST_SEED, Network::Mainnet, 0).unwrap();
    assert_eq!(got, expected);
}

#[test]
fn fee_limits_and_display_sanitization_and_device_bounds() {
    use app_decred::{
        format_message_for_display, format_op_return, format_sstx_fee_limits,
        MAX_DEVICE_MESSAGE_BYTES,
    };

    assert_eq!(format_sstx_fee_limits(0x0000), ("None (0 DCR)".to_string(), false));
    assert_eq!(
        format_sstx_fee_limits(0x5858),
        (
            "Vote <= 0.16777216 DCR, Rev <= 0.16777216 DCR (0x5858)".to_string(),
            true
        )
    );
    assert_eq!(
        format_sstx_fee_limits(0x7f7f),
        (
            "Vote <= 100% (ALL), Rev <= 100% (ALL) (0x7f7f)".to_string(),
            true
        )
    );
    // Non-zero reserved bit with unset flags still flags has_nonzero_fee_limits.
    assert_eq!(
        format_sstx_fee_limits(0x8000),
        ("Vote 0 DCR, Rev 0 DCR (0x8000)".to_string(), true)
    );

    // Empty vs literal ASCII "<empty>" / "0x1234" vs bidi override / CR spoofing.
    let empty_op = format_op_return(b"");
    assert!(!empty_op.is_text);
    assert_eq!(empty_op.text, "0x");

    let lit_empty = format_op_return(b"<empty>");
    assert!(lit_empty.is_text);
    assert_eq!(lit_empty.text, "<empty>");

    let bidi = format_op_return("hello\u{202e}dlrow".as_bytes());
    assert!(!bidi.is_text);
    assert!(bidi.text.starts_with("0x"));

    let cr_msg = format_message_for_display(b"pay 1 DCR\rpay 99 DCR");
    assert!(!cr_msg.1);
    assert!(cr_msg.0.starts_with("0x"));

    // Oversized message rejected by device review bound.
    let dpub = get_account_xpub_by_seed(&TEST_SEED, Network::Mainnet, 0).unwrap();
    let acct_pub = ExtPubKey::from_base58(&dpub).unwrap();
    let big_msg = MessageSignRequest {
        format_version: MESSAGE_FORMAT_VERSION,
        network: Network::Mainnet.airgap_id(),
        account: 0,
        branch: BRANCH_EXTERNAL,
        index: 0,
        message: vec![b'A'; MAX_DEVICE_MESSAGE_BYTES + 1],
        account_fp: Some(acct_pub.fingerprint()),
    };
    let big_payload = encode_message_sign_request(&big_msg).unwrap();
    assert!(check_message_request(&big_payload, &dpub).is_err());
    assert!(parse_message_request(&big_payload, &dpub).is_err());
    assert!(sign_message_request(&big_payload, &TEST_SEED).is_err());
}

#[test]
fn dcr_accounts_canonical_cbor_layout_and_strict_validation() {
    // Pin the exact canonical CBOR layout shared with dcr-koban:
    // { 1: master_fp, 2: [ { 1: xpub, 2: path, 3: network, 4: account, 5: account_fp } ], 3: device }
    let dpub = "dpubZEwWaBr5dtmp5BfTGwQdZC8feoyGK5JMYHkxycvk58YzPDtMQur5uHmpT2CxorMxmQezrnzrb9Ki5Dq4cfStQtPrHc1eeFqHdKtnyy4pttK";
    let accounts = build_accounts_ur([0x11, 0x22, 0x33, 0x44], &[dpub], Some("Keystone 3 Pro"))
        .unwrap();
    let cbor = accounts.to_cbor().unwrap();

    // Verify wire keys explicitly using minicbor::Decoder (key 1 = xpub, 2 = path, 3 = net, 4 = acct, 5 = fp).
    let mut d = minicbor::Decoder::new(&cbor);
    assert_eq!(d.map().unwrap(), Some(3));
    assert_eq!(d.u8().unwrap(), 1);
    assert_eq!(d.bytes().unwrap(), &[0x11, 0x22, 0x33, 0x44]);
    assert_eq!(d.u8().unwrap(), 2);
    assert_eq!(d.array().unwrap(), Some(1));
    assert_eq!(d.map().unwrap(), Some(5));
    assert_eq!(d.u8().unwrap(), 1);
    assert_eq!(d.str().unwrap(), dpub);
    assert_eq!(d.u8().unwrap(), 2);
    assert_eq!(d.str().unwrap(), "m/44'/42'/0'");
    assert_eq!(d.u8().unwrap(), 3);
    assert_eq!(d.u8().unwrap(), 0);
    assert_eq!(d.u8().unwrap(), 4);
    assert_eq!(d.u32().unwrap(), 0);
    assert_eq!(d.u8().unwrap(), 5);
    assert_eq!(d.bytes().unwrap(), &accounts.accounts[0].account_fp);
    assert_eq!(d.u8().unwrap(), 3);
    assert_eq!(d.str().unwrap(), "Keystone 3 Pro");
    assert_eq!(d.position(), cbor.len());

    // Exact golden hex pinned identically in dcr-koban's keystone.rs test.
    let expected_hex = concat!(
        "a30144112233440281a501786f",
        "647075625a4577576142723564746d7035426654477751645a433866656f7947",
        "4b354a4d59486b787963766b3538597a5044744d5175723575486d7054324378",
        "6f724d786d51657a726e7a7262394b6935447134636653745174507248633165",
        "65467148644b746e7979347074744b",
        "026c6d2f3434272f3432272f3027030004000544",
    );
    let actual_hex = hex::encode(&cbor);
    assert!(
        actual_hex.starts_with(expected_hex),
        "unexpected canonical dcr-accounts CBOR hex: {actual_hex}"
    );
    let fp_hex = hex::encode(accounts.accounts[0].account_fp);
    let full_expected_hex = format!(
        "{expected_hex}{fp_hex}036e4b657973746f6e6520332050726f"
    );
    assert_eq!(actual_hex, full_expected_hex);

    // Reject indefinite outer map and unknown keys in single-bytes map.
    assert!(DcrSignRequest::try_from(vec![0xbf, 0x01, 0x41, 0x00, 0xff]).is_err());
    assert!(DcrSignRequest::try_from(vec![0xa2, 0x01, 0x41, 0x00, 0x02, 0x00]).is_err());
    assert!(DcrAccounts::try_from(cbor).is_ok());
}
