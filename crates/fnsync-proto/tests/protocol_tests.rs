use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use fast_rsync::{apply, diff, Signature};
use hmac::{Hmac, Mac};
use prost::Message;
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs8::EncodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey};
use sha2::Sha256;

use fnsync_proto::auth::KEY_ALPHABET;
use fnsync_proto::http_sync::headers;
use fnsync_proto::models::FilterRule as DomainFilterRule;
use fnsync_proto::pb::{
    self, msg_ctl_action, pb_file_event, travel_node, watch_resp, ws_message, CtlAddWatch,
    CtlCustomMsg, CtlCustomResp, CtlDelWatch, CtlFilterRuleChange, CtlRefreshToken,
    CtlRefreshTokenResp, EmptyMsg, FileEventCreate, FileEventModify, FileEventRemove,
    FileEventRename, MsgClose, MsgCtlAction, MsgHandshakePerm, MsgHandshakeResp,
    MsgNasEvent, MsgServerPubKey, PbFileEvent, ServerSettings, SyncDirection, TravelDirAttr,
    TravelFileAttr, TravelNode, WatchResp, WsMessage,
};
use fnsync_proto::*;

#[test]
fn protobuf_ws_message_all_tags_roundtrip() {
    let cases = vec![
        (1u32, WsMessage::client_pub_key(vec![1u8; 32])),
        (
            2,
            WsMessage::from_action(ws_message::Action::ServerPubKey(MsgServerPubKey {
                pubkey: vec![2u8; 32],
            })),
        ),
        (3, WsMessage::handshake_req()),
        (
            4,
            WsMessage::from_action(ws_message::Action::HandshakeResp(MsgHandshakeResp {
                nasid: "nas-001".into(),
            })),
        ),
        (
            5,
            WsMessage::from_action(ws_message::Action::HandshakePerm(MsgHandshakePerm {
                has_exists: true,
            })),
        ),
        (
            6,
            WsMessage::ctl_action(
                42,
                msg_ctl_action::Action::RefreshToken(CtlRefreshToken {
                    token: "tok-xyz".into(),
                }),
            ),
        ),
        (
            7,
            WsMessage::from_action(ws_message::Action::NasEvent(MsgNasEvent {
                ops_hash: 0xdead_beef_cafe_babe,
                events: vec![
                    PbFileEvent {
                        event: Some(pb_file_event::Event::Create(FileEventCreate {
                            is_dir: false,
                            path: "/docs/a.txt".into(),
                            fmtime: Some(1_700_000_000),
                            file_size: Some(1234),
                        })),
                    },
                    PbFileEvent {
                        event: Some(pb_file_event::Event::Modify(FileEventModify {
                            path: "/docs/a.txt".into(),
                            fmtime: Some(1_700_000_100),
                            file_size: Some(2048),
                            allow_change_action: Some(true),
                        })),
                    },
                    PbFileEvent {
                        event: Some(pb_file_event::Event::Remove(FileEventRemove {
                            path: "/docs/b.txt".into(),
                            fmtime: Some(1_700_000_200),
                        })),
                    },
                    PbFileEvent {
                        event: Some(pb_file_event::Event::Rename(FileEventRename {
                            src_path: "/docs/c.txt".into(),
                            dst_path: "/docs/d.txt".into(),
                            fmtime: Some(1_700_000_300),
                        })),
                    },
                ],
            })),
        ),
        (8, WsMessage::ping()),
        (9, WsMessage::pong()),
        (
            10,
            WsMessage::from_action(ws_message::Action::Close(MsgClose { connid: 999 })),
        ),
    ];

    for (expected_tag, msg) in cases {
        let encoded = msg.encode_to_vec();
        assert!(!encoded.is_empty());
        // Protobuf key = (field_number << 3) | wire_type(2 = length-delimited message).
        assert_eq!(encoded[0], ((expected_tag as u8) << 3) | 2);
        let decoded = WsMessage::decode(encoded.as_slice()).expect("decode WsMessage");
        assert_eq!(decoded, msg);
    }
}

#[test]
fn protobuf_ctl_actions_and_watch_resp_tags() {
    let filter = pb::FilterRule {
        only_dir: true,
        ignore_dotfiles: true,
        ignore_extensions: vec!["tmp".into(), "swp".into()],
        size_lower_bound: Some(1024),
        size_upper_bound: Some(10_485_760),
    };

    let ctl_cases = vec![
        (
            2u8,
            MsgCtlAction {
                req_id: 1,
                action: Some(msg_ctl_action::Action::RefreshToken(CtlRefreshToken {
                    token: "t1".into(),
                })),
            },
        ),
        (
            3,
            MsgCtlAction {
                req_id: 2,
                action: Some(msg_ctl_action::Action::RefreshTokenResp(
                    CtlRefreshTokenResp { success: true },
                )),
            },
        ),
        (
            4,
            MsgCtlAction {
                req_id: 3,
                action: Some(msg_ctl_action::Action::AddWatch(CtlAddWatch {
                    ops_hash: 123,
                    path: "/vol1/1000/sync".into(),
                    filter_rule: Some(filter.clone()),
                    uid: 1000,
                    sync_direction: SyncDirection::Both as i32,
                    token: "tok".into(),
                })),
            },
        ),
        (
            5,
            MsgCtlAction {
                req_id: 4,
                action: Some(msg_ctl_action::Action::WatchResp(WatchResp {
                    resp: Some(watch_resp::Resp::PathNotExists(EmptyMsg {})),
                })),
            },
        ),
        (
            6,
            MsgCtlAction {
                req_id: 5,
                action: Some(msg_ctl_action::Action::DelWatch(CtlDelWatch {
                    path: "/vol1/1000/sync".into(),
                    ops_hash: 123,
                })),
            },
        ),
        (
            7,
            MsgCtlAction {
                req_id: 6,
                action: Some(msg_ctl_action::Action::CustomMsg(CtlCustomMsg {
                    data: b"hello".to_vec(),
                })),
            },
        ),
        (
            8,
            MsgCtlAction {
                req_id: 7,
                action: Some(msg_ctl_action::Action::CustomResp(CtlCustomResp {
                    data: b"world".to_vec(),
                })),
            },
        ),
        (
            9,
            MsgCtlAction {
                req_id: 8,
                action: Some(msg_ctl_action::Action::FilterRuleChange(
                    CtlFilterRuleChange {
                        ops_hash: 123,
                        path: "/vol1/1000/sync".into(),
                        filter_rule: Some(filter),
                        uid: 1000,
                    },
                )),
            },
        ),
    ];

    for (expected_tag, msg) in ctl_cases {
        let encoded = msg.encode_to_vec();
        // Field 1 is req_id (varint: tag 0x08, val 1..8), followed by oneof tag.
        assert_eq!(encoded[0], 0x08);
        assert_eq!(encoded[2], (expected_tag << 3) | 2);
        let decoded = MsgCtlAction::decode(encoded.as_slice()).expect("decode MsgCtlAction");
        assert_eq!(decoded, msg);
    }

    let watch_variants = vec![
        watch_resp::Resp::Error("bad".into()),
        watch_resp::Resp::PemDenied(EmptyMsg {}),
        watch_resp::Resp::NoAclSupport(EmptyMsg {}),
        watch_resp::Resp::NoAcl(EmptyMsg {}),
        watch_resp::Resp::PathNotExists(EmptyMsg {}),
    ];
    for variant in watch_variants {
        let wr = WatchResp {
            resp: Some(variant),
        };
        assert!(!wr.is_ok());
        let decoded = WatchResp::decode(wr.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded, wr);
    }
    assert!(WatchResp { resp: None }.is_ok());
}

#[test]
fn protobuf_travel_tree_and_server_settings() {
    let tree = TravelDirAttr {
        dirs: vec![
            TravelNode {
                node: Some(travel_node::Node::F(TravelFileAttr {
                    ct: Some(100),
                    mt: Some(200),
                    sz: Some(4096),
                    path: "/root/file.bin".into(),
                    chksum: vec![0xaa, 0xbb, 0xcc],
                    deleted: false,
                })),
            },
            TravelNode {
                node: Some(travel_node::Node::D(TravelDirAttr {
                    dirs: vec![],
                    ct: Some(50),
                    mt: Some(60),
                    path: "/root/sub".into(),
                    deleted: true,
                })),
            },
        ],
        ct: Some(10),
        mt: Some(20),
        path: "/root".into(),
        deleted: false,
    };

    let bytes = tree.encode_to_vec();
    let decoded = TravelDirAttr::decode(bytes.as_slice()).unwrap();
    assert_eq!(decoded, tree);

    // Live server TravelNode::D(TravelDirAttr) wire payload check (`tag 1=path, 3=ct, 4=mt`)
    let live_wire = b"\x12\x22\x0a\x14/vol2/1000/sync/Test\x18\xbf\xee\xdb\xd8\x06\x20\xbf\xee\xdb\xd8\x06";
    let live_node = TravelNode::decode(live_wire.as_slice()).unwrap();
    assert_eq!(
        live_node,
        TravelNode {
            node: Some(travel_node::Node::D(TravelDirAttr {
                path: "/vol2/1000/sync/Test".into(),
                dirs: Vec::new(),
                ct: Some(1_796_667_199),
                mt: Some(1_796_667_199),
                deleted: false,
            })),
        }
    );

    let settings = ServerSettings {
        schema_version: 2,
        modify_missing_as_create_default: Some(true),
        server_token_keepalive: Some(true),
        event_pull: Some(true),
        session_detached: Some(true),
    };
    let header_b64 = settings.encode_header();
    assert_eq!(
        ServerSettings::decode_header(&header_b64).unwrap(),
        settings
    );
    assert_eq!(
        ServerSettings::default_fallback(),
        ServerSettings {
            schema_version: 1,
            modify_missing_as_create_default: None,
            server_token_keepalive: None,
            event_pull: None,
            session_detached: None,
        }
    );
}

#[test]
fn sync_direction_enum_and_filter_rule_json_compat() {
    assert_eq!(SyncDirection::Unspecified as i32, 0);
    assert_eq!(SyncDirection::UpOnly as i32, 1);
    assert_eq!(SyncDirection::DownOnly as i32, 2);
    assert_eq!(SyncDirection::Both as i32, 3);
    assert_eq!(
        SyncDirection::from_sync_mode(SyncMode::UploadOnly),
        SyncDirection::UpOnly
    );
    assert_eq!(
        SyncDirection::from_sync_mode(SyncMode::DownloadOnly),
        SyncDirection::DownOnly
    );
    assert_eq!(
        SyncDirection::from_sync_mode(SyncMode::Bisynchronous),
        SyncDirection::Both
    );
    assert_eq!(SyncDirection::to_zero_based_i32(SyncMode::UploadOnly), 0);
    assert_eq!(SyncDirection::to_zero_based_i32(SyncMode::DownloadOnly), 1);
    assert_eq!(SyncDirection::to_zero_based_i32(SyncMode::Bisynchronous), 2);

    // FilterRule JSON serialization used by /sync/travel fallback path.
    let json = r#"{"only_dir":true,"ignore_dotfiles":false,"ignore_extensions":["log"]}"#;
    let parsed: pb::FilterRule = serde_json::from_str(json).unwrap();
    assert!(parsed.only_dir);
    assert!(!parsed.ignore_dotfiles);
    assert_eq!(parsed.ignore_extensions, vec!["log"]);
    assert_eq!(parsed.size_lower_bound, None);
    assert_eq!(parsed.size_upper_bound, None);
}

#[test]
fn auth_crypto_aes_cbc_rsa_pkcs1v15_and_hmac() {
    let crypto = AuthCrypto::new();
    assert_eq!(crypto.key_str().len(), 32);
    assert!(crypto
        .key_str()
        .bytes()
        .all(|b| KEY_ALPHABET.contains(&b)));
    assert_eq!(B64_STANDARD.decode(crypto.iv_b64()).unwrap().len(), 16);
    assert_eq!(AuthCrypto::global().key_str().len(), 32);

    // AES-256-CBC PKCS#7 round-trip
    let cipher_b64 = crypto.aes_cbc_encrypt(b"super-secret-value").unwrap();
    assert_eq!(
        crypto.aes_cbc_decrypt(&cipher_b64).unwrap(),
        "super-secret-value"
    );

    // Wrong key fails cleanly
    let other = AuthCrypto::from_parts("0123456789abcdef0123456789abcdef", [7u8; 16]).unwrap();
    assert!(other.aes_cbc_decrypt(&cipher_b64).is_err());

    // RSA PKCS#1 v1.5 wrap + AES-256-CBC inner JSON using both SPKI and PKCS#1 PEMs
    let mut rng = rand::rngs::OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let spki_pem = priv_key
        .to_public_key()
        .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
        .unwrap();
    let pkcs1_pem = priv_key
        .to_public_key()
        .to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
        .unwrap();
    assert_eq!(priv_key.size() * 8, 2048);

    let login_req = UserLoginReq::new(gen_reqid(), "si-123", "alice", "pw!");
    for pem in [&spki_pem, &pkcs1_pem] {
        let wrapped = crypto.encrypt_params(pem, &login_req).unwrap();
        assert_eq!(wrapped.req, "encrypted");
        assert_eq!(wrapped.iv, crypto.iv_b64());

        let raw_rsa = B64_STANDARD.decode(&wrapped.rsa).unwrap();
        let recovered_key = priv_key.decrypt(Pkcs1v15Encrypt, &raw_rsa).unwrap();
        assert_eq!(recovered_key, crypto.key_str().as_bytes());

        let recovered_json = crypto.aes_cbc_decrypt(&wrapped.aes).unwrap();
        let decoded_req: UserLoginReq = serde_json::from_str(&recovered_json).unwrap();
        assert_eq!(decoded_req, login_req);
    }

    // HMAC-SHA256 signing & verification (44-char Base64 prefix + raw JSON, no separator)
    let secret_b64 = B64_STANDARD.encode(b"my-32-byte-signing-secret-key!!!");
    let token_login = UserTokenLoginReq::new(gen_reqid_with(0x6553_f100, 7), "si-1", "long-tok");
    let signed = hmac_sign_json(&secret_b64, &token_login).unwrap();
    assert!(signed.ends_with('}'));
    assert_eq!(&signed[44..45], "{");
    let verified_json = verify_hmac_signed(&secret_b64, &signed).unwrap();
    let decoded_tl: UserTokenLoginReq = serde_json::from_str(&verified_json).unwrap();
    assert_eq!(decoded_tl, token_login);

    let mut tampered = signed.clone();
    tampered.push(' ');
    assert!(verify_hmac_signed(&secret_b64, &tampered).is_err());

    let reqid = gen_reqid_with(0x1234_abcd, 0x0042);
    assert_eq!(reqid, "1234abcd00000000000000000042");
    assert_eq!(reqid.len(), 28);
}

#[test]
fn event_ws_pre_ecdh_gensign_headers_and_ecdh_aead() {
    assert_eq!(
        PRE_ECDH_PSK,
        [
            0x41, 0x65, 0x66, 0x37, 0x32, 0x6d, 0x39, 0x53, 0x31, 0x33, 0x5e, 0x70, 0x4f, 0x6d,
            0x7a, 0x33, 0x37, 0x50, 0x52, 0x68, 0x31, 0x30, 0x49, 0x4e, 0x74, 0x32, 0x76, 0x30,
            0x78, 0x23, 0x62, 0x6e
        ]
    );

    // Verify gensign deterministic HMAC-SHA256 output (`sha256_hex(session_id)`)
    let sign_plain = gensign_with("sess-42", EVENT_REGISTER_PATH, 123_456, 1_700_000_000_123);
    let sid_sha: String = <Sha256 as sha2::Digest>::digest(b"sess-42")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let hmac_input = format!("Fb93ZNftshbftT9143nbFtf8Md_/sync/event/register_123456_1700000000123_{sid_sha}");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(GENSIGN_HMAC_KEY).unwrap();
    mac.update(hmac_input.as_bytes());
    let expected_hex: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        sign_plain,
        format!("nonce=123456&timestamp=1700000000123&sign={expected_hex}")
    );

    for _ in 0..32 {
        let n = random_gensign_nonce();
        assert!((GENSIGN_NONCE_MIN..GENSIGN_NONCE_MAX).contains(&n));
    }

    // Upgrade headers with pre-ECDH PSK
    let client_psk = AeadCtx::pre_ecdh();
    let server_psk = AeadCtx::pre_ecdh();
    let (client_sec, client_pub) = AeadCtx::generate_ephemeral_keypair();
    let (server_sec, server_pub) = AeadCtx::generate_static_keypair();

    let hdrs_direct = WsUpgradeHeaders::build_with_sign_plain(
        &client_psk,
        "sess-42",
        "conn-7",
        &client_pub,
        "0.1.8",
        &sign_plain,
        false,
    )
    .unwrap();
    assert!(hdrs_direct.cookie.is_none());
    let pairs = hdrs_direct.to_header_pairs();
    assert_eq!(pairs.len(), 8);
    assert!(pairs
        .iter()
        .any(|(k, v)| k == "x-ws-wire-format" && v == "protobuf"));
    assert!(pairs
        .iter()
        .any(|(k, v)| k == "x-session-mode" && v == SESSION_MODE_DETACHED_V1));
    assert!(pairs
        .iter()
        .any(|(k, v)| k == "x-client-app-version" && v == CLIENT_APP_VERSION));
    assert!(!pairs.iter().any(|(k, _)| k == "x-event-mode"));
    assert!(!pairs.iter().any(|(k, _)| k == "Cookie"));

    let dec_sign = String::from_utf8(server_psk.decrypt_b64(&hdrs_direct.sign).unwrap()).unwrap();
    assert_eq!(dec_sign, sign_plain);
    let dec_pub = server_psk.decrypt_b64(&hdrs_direct.client).unwrap();
    assert_eq!(dec_pub.as_slice(), &client_pub);

    let hdrs_relay = WsUpgradeHeaders::build(
        &client_psk,
        "sess-42",
        "conn-7",
        &client_pub,
        "0.1.8",
        true,
    )
    .unwrap();
    assert_eq!(hdrs_relay.cookie.as_deref(), Some("mode=relay"));

    // ECDH key agreement -> raw 32B ChaCha20-Poly1305 AEAD
    let client_aead = AeadCtx::from_ecdh_ephemeral(client_sec, &server_pub).unwrap();
    let server_aead = AeadCtx::from_ecdh_static(&server_sec, &client_pub).unwrap();
    assert_eq!(client_aead.key_bytes(), server_aead.key_bytes());

    let msg = WsMessage::ctl_action(
        77,
        msg_ctl_action::Action::DelWatch(CtlDelWatch {
            path: "/vol1/1000/Photos".into(),
            ops_hash: compute_ops_hash("/vol1/1000/Photos"),
        }),
    );
    let frame0 = client_aead.encrypt_ws_message(&msg).unwrap();
    assert_eq!(&frame0[0..12], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(client_aead.send_counter(), 1);
    assert_eq!(client_aead.recv_counter(), 0);

    let frame1 = client_aead.encrypt_ws_message(&WsMessage::ping()).unwrap();
    assert_eq!(&frame1[0..12], &[0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(client_aead.send_counter(), 2);

    assert_eq!(server_aead.decrypt_ws_message(&frame0).unwrap(), msg);
    assert_eq!(
        server_aead.decrypt_ws_message(&frame1).unwrap(),
        WsMessage::ping()
    );
    assert_eq!(server_aead.recv_counter(), 2);

    // Short / tampered frame checks
    assert!(matches!(
        server_aead.decrypt(&[0u8; 27]),
        Err(ProtoError::AeadFrameTooShort {
            min: 28,
            actual: 27
        })
    ));
    let mut bad = frame0.clone();
    bad[15] ^= 0xff;
    assert!(matches!(
        server_aead.decrypt(&bad),
        Err(ProtoError::AeadDecrypt)
    ));
}

#[test]
fn http_sync_routes_magic_headers_checksum_and_fast_rsync() {
    let expected = [
        (SyncRoute::GenDiff, "POST", "/sync/gendiff", 37_766u32),
        (SyncRoute::GenSign, "POST", "/sync/gensign", 563_334),
        (SyncRoute::GenApply, "POST", "/sync/genapply", 30_869),
        (SyncRoute::Upload, "GET", "/sync/upload", 137_510),
        (SyncRoute::Delete, "DELETE", "/sync/delete", 362_308),
        (SyncRoute::GenDir, "GET", "/sync/gendir", 399_668),
        (SyncRoute::Rename, "POST", "/sync/rename", 3_225_959),
        (SyncRoute::Travel, "POST", "/sync/travel", 465_302),
        (SyncRoute::EventPull, "POST", "/sync/event/pull", 465_303),
    ];
    for (idx, (route, method, path, magic)) in expected.into_iter().enumerate() {
        assert_eq!(SyncRoute::ALL[idx], route);
        assert_eq!(route.method(), method);
        assert_eq!(route.path(), path);
        assert_eq!(route.magic(), magic);
        assert_eq!(u32::from_be_bytes(route.magic_be_bytes()), magic);
        assert_eq!(
            route.build_url(true, "192.168.1.10:5667"),
            format!("https://192.168.1.10:5667{path}")
        );
        assert_eq!(
            route.build_url(false, "192.168.1.10:5666"),
            format!("http://192.168.1.10:5666{path}")
        );
    }
    assert_eq!(
        build_ws_url(true, "nas.local:5667", EVENT_REGISTER_PATH),
        "wss://nas.local:5667/sync/event/register"
    );

    // Path normalization & Standard Base64
    let enc = encode_sync_path(r"folder\sub\中文.txt");
    assert_eq!(enc, B64_STANDARD.encode("folder/sub/中文.txt".as_bytes()));
    assert_eq!(decode_sync_path(&enc).unwrap(), "folder/sub/中文.txt");

    // Authorization Bearer round-trip
    let aead = AeadCtx::from_shared_secret([0x5a; 32]);
    let bearer = build_sync_auth_bearer(&aead, 987_654_321, 1_700_000_123_456, &enc).unwrap();
    assert!(bearer.starts_with("Bearer "));
    let (nonce, tm_ms, x_file) = parse_sync_auth_bearer(&aead, &bearer).unwrap();
    assert_eq!(nonce, 987_654_321);
    assert_eq!(tm_ms, 1_700_000_123_456);
    assert_eq!(x_file, enc);

    // x-checksum known MD5 vector: MD5(0x0000000000000400 || "/a/b.txt")
    let cksum = compute_x_checksum(1024, "/a/b.txt");
    assert_eq!(cksum.len(), 32);
    assert_eq!(cksum, "91f000a85a3617753c78db31bde4f294");
    assert_eq!(compute_md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");

    // Common headers builder
    let ops_hash = compute_ops_hash("/vol1/1000/Sync");
    let hdrs = build_common_sync_headers(
        &aead,
        &CommonSyncHeadersParams {
            route: SyncRoute::GenApply,
            remote_path: r"dir\file.txt",
            watch_root: "/vol1/1000/Sync",
            conn_id: "conn-1",
            trace_id: 17,
            ops_hash,
            uid: 1000,
            sync_mode: SyncMode::Bisynchronous,
            nonce: 55,
            tm_ms: 1_700_000_000_000,
            user_token: "tok-abc",
            session: Some("sess-1"),
            relay_mode: false,
        },
    )
    .unwrap();
    assert!(hdrs
        .iter()
        .any(|(k, v)| k == headers::X_MAGIC && v == "30869"));
    assert!(hdrs
        .iter()
        .any(|(k, v)| k == headers::X_SYNC_MODE && v == "3"));
    assert!(hdrs
        .iter()
        .any(|(k, v)| k == headers::X_SESSION && v == "sess-1"));
    assert!(!hdrs.iter().any(|(k, _)| k == "Cookie"));

    // fast_rsync options + actual diff/apply roundtrip
    let small = rsync_signature_options(RSYNC_SMALL_FILE_THRESHOLD);
    assert_eq!(small.block_size, 1024);
    assert_eq!(small.crypto_hash_size, 16);

    let large = rsync_signature_options(RSYNC_SMALL_FILE_THRESHOLD + 1);
    assert_eq!(large.block_size, 1_048_576);
    assert_eq!(large.crypto_hash_size, 16);

    let base_data = b"Hello FnSync fast_rsync base payload!".repeat(200);
    let mut new_data = base_data.clone();
    new_data.extend_from_slice(b"--appended-delta--");
    let sig = Signature::calculate(&base_data, rsync_signature_options(base_data.len() as u64));
    let indexed = sig.index();
    let mut delta = Vec::new();
    diff(&indexed, &new_data, &mut delta).unwrap();
    assert_eq!(u32::from_le_bytes(delta[0..4].try_into().unwrap()), RSYNC_DELTA_MAGIC);
    let mut reconstructed = Vec::new();
    apply(&base_data, &delta, &mut reconstructed).unwrap();
    assert_eq!(reconstructed, new_data);

    // FILETIME <-> Unix seconds
    let ts = 1_700_000_000u64;
    assert_eq!(filetime_to_unix_secs(unix_secs_to_filetime(ts)), Some(ts));
}

#[test]
fn domain_models_enums_filter_cfapi_and_pipe_ipc() {
    // SyncMode & TaskStatus & ActionCode
    assert!(SyncMode::Bisynchronous.supports_open_cloud());
    assert!(!SyncMode::DownloadOnly.supports_open_cloud());
    assert!(!SyncMode::UploadOnly.supports_open_cloud());
    assert_eq!(SyncMode::UploadOnly.to_x_sync_mode(), 1);
    assert_eq!(SyncMode::DownloadOnly.to_x_sync_mode(), 2);
    assert_eq!(SyncMode::Bisynchronous.to_x_sync_mode(), 3);

    for code in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 16, 17] {
        let st = TaskStatus::try_from(code).unwrap();
        let json = serde_json::to_string(&st).unwrap();
        assert_eq!(json, code.to_string());
        assert_eq!(serde_json::from_str::<TaskStatus>(&json).unwrap(), st);
    }
    assert!(TaskStatus::try_from(13).is_err());

    for code in 1..=7 {
        let ac = ActionCode::try_from(code).unwrap();
        assert_eq!(serde_json::from_str::<ActionCode>(&code.to_string()).unwrap(), ac);
    }

    // SyncTotalStatus priority table
    let mut global = GlobalTasksStatus::default();
    assert_eq!(
        SyncTotalStatus::from_global_status(&global),
        SyncTotalStatus::NoTask
    );
    global.task_count = 2;
    global.paused_count = 2;
    assert_eq!(
        SyncTotalStatus::from_global_status(&global),
        SyncTotalStatus::Paused
    );
    global.paused_count = 0;
    global.connecting_count = 1;
    global.account_exception_count = 1;
    assert_eq!(
        SyncTotalStatus::from_global_status(&global),
        SyncTotalStatus::Connecting
    );
    global.connecting_count = 0;
    assert_eq!(
        SyncTotalStatus::from_global_status(&global),
        SyncTotalStatus::AccountError
    );
    global.account_exception_count = 0;
    global.execute_count = 2;
    global.completed_count = 1;
    global.locked_waiting_count = 1;
    assert_eq!(
        SyncTotalStatus::from_global_status(&global),
        SyncTotalStatus::LockedWaiting
    );
    assert_eq!("local".parse::<SyncPrefer>().unwrap(), SyncPrefer::Local);
    assert_eq!("remote".parse::<SyncPrefer>().unwrap(), SyncPrefer::Remote);

    // FilterRule defaults, DB round-trip, ~#0 sentinel, and validation
    let mut rule = DomainFilterRule::default();
    assert!(rule.ignore_dotfiles);
    assert_eq!(rule.ignore_extensions, vec!["lnk", "pst", "swp"]);
    rule.ignore_extensions = vec![".TMP".into(), "tmp".into(), "~#0".into(), "log".into()];
    rule.validate_and_normalize().unwrap();
    assert_eq!(rule.ignore_extensions, vec!["tmp", "log"]);

    let pb_rule = rule.to_proto(false);
    assert_eq!(pb_rule.ignore_extensions, vec!["tmp", "log"]);
    assert_eq!(pb_rule.size_lower_bound, None);

    let db_empty = TaskFilterRuleDb {
        ignore_dotfiles: 1,
        enable_ignore_ext: 1,
        ignore_extensions: "~#0".into(),
        enable_size_lower: 0,
        size_lower_bound: "10240".into(),
        enable_size_upper: 0,
        size_upper_bound: "10737418240".into(),
    };
    let parsed_db = DomainFilterRule::from_db(&db_empty);
    assert!(parsed_db.ignore_extensions.is_empty());

    rule.enable_size_lower = true;
    rule.enable_size_upper = true;
    rule.size_lower_bound = 2000;
    rule.size_upper_bound = 1000;
    assert!(rule.validate_and_normalize().is_err());

    // CfPinAction -> CfPinState mapping
    assert_eq!(CfPinAction::Pinned.to_pin_state(), CfPinState::Pinned);
    assert_eq!(CfPinAction::Unpinned.to_pin_state(), CfPinState::Unpinned);
    assert_eq!(
        CfPinAction::Unspecified.to_pin_state(),
        CfPinState::Unspecified
    );
    assert!(CfPinAction::Unspecified.notifies_shell_item());
    assert!(!CfPinAction::Pinned.notifies_shell_item());

    // PlaceholderIdentity object & tuple compatibility
    let id_obj: PlaceholderIdentity =
        serde_json::from_str(r#"{"task_id":7,"node_id":"abc-123"}"#).unwrap();
    let id_seq: PlaceholderIdentity = serde_json::from_str(r#"[7,"abc-123"]"#).unwrap();
    assert_eq!(id_obj, id_seq);
    assert_eq!(
        PlaceholderIdentity::from_json_bytes(&id_obj.to_json_bytes().unwrap()).unwrap(),
        id_obj
    );

    // Named pipe IPC exact JSON framing (including cancel_stay_local vs cancel_always_stay_local)
    assert_eq!(
        serde_json::to_string(&PipeMessage::Ping).unwrap(),
        r#""Ping""#
    );
    let q = PipeMessage::QueryMenuStates {
        files: vec![r"D:\FnSync\a.txt".into()],
    };
    assert_eq!(
        serde_json::to_string(&q).unwrap(),
        r#"{"QueryMenuStates":{"files":["D:\\FnSync\\a.txt"]}}"#
    );
    let inv = PipeMessage::invoke(
        MenuCommand::CancelAlwaysStayLocal,
        vec![r"D:\FnSync\a.txt".into()],
    );
    assert_eq!(
        serde_json::to_string(&inv).unwrap(),
        r#"{"Invoke":{"command":"cancel_always_stay_local","files":["D:\\FnSync\\a.txt"]}}"#
    );

    assert_eq!(serde_json::to_string(&PipeResponse::Ok).unwrap(), r#""Ok""#);
    assert_eq!(
        serde_json::to_string(&PipeResponse::Pong).unwrap(),
        r#""Pong""#
    );
    let resp = PipeResponse::MenuStates(MenuStates {
        has_running_task: false,
        download: true,
        free_space: false,
        always_stay_local: true,
        cancel_stay_local: false,
    });
    let resp_json = serde_json::to_string(&resp).unwrap();
    assert_eq!(
        resp_json,
        r#"{"MenuStates":{"has_running_task":false,"download":true,"free_space":false,"always_stay_local":true,"cancel_stay_local":false}}"#
    );
    assert_eq!(
        PipeResponse::from_json_bytes(resp_json.as_bytes()).unwrap(),
        resp
    );

    // String enum FromStr & Display & FilterRule::to_db roundtrip
    assert_eq!("bisynchronous".parse::<SyncMode>().unwrap(), SyncMode::Bisynchronous);
    assert_eq!("ip".parse::<ConnType>().unwrap(), ConnType::Ip);
    assert_eq!(
        "cancel_always_stay_local".parse::<MenuCommand>().unwrap(),
        MenuCommand::CancelAlwaysStayLocal
    );
    assert!("invalid".parse::<MenuCommand>().is_err());

    let db_roundtrip = DomainFilterRule::default().to_db();
    assert_eq!(db_roundtrip.ignore_extensions, "lnk,pst,swp");
    assert_eq!(
        DomainFilterRule::from_db(&db_roundtrip),
        DomainFilterRule::default()
    );
    let mut empty_rule = DomainFilterRule::default();
    empty_rule.ignore_extensions.clear();
    assert_eq!(empty_rule.to_db().ignore_extensions, FILTER_EXT_EMPTY_SENTINEL);

    assert_eq!(TravelType::Normal.as_str(), "normal");
    assert_eq!(TravelType::Shallow.as_str(), "shallow");
}
