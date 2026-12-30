//! Offline end-to-end scenarios against the scripted loopback MEGA server.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use meganz_api_rs::util::{base64_decode, base64_url_encode};
use meganz_api_rs::{
    DownloadTarget, Error, FileAttribute, FileAttributeType, LogonSessionToken, NodeType,
    PublicLink, PublicLinkKind,
};
use serde_json::json;
use support::{
    aes_ecb_decrypt, aes_ecb_encrypt, decrypt_node_attributes, encrypt_node_attributes,
    fingerprint_with_mtime, fixed_key, http_json, http_response, json_responder, key_entry,
    keys_container, login_response_body, node_attributes, raw_responder, responder, send_json,
    send_raw, CapturedRequest, MockServer, TestResponder,
};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const EMAIL: &str = "username@example.com";
const PASSWORD: &str = "password";
const MASTER_KEY: [u8; 16] = [0x24; 16];
const SESSION_PAYLOAD: [u8; 43] = [0x5a; 43];
const V1_KEY: &str = "ZAM5cl5uvROiXwBSEp98sQ";
const V1_HASH: &str = "ObELy57HULI";
const V2_KEY: &str = "oq0FiNTAKOI6JjcGB9gzPQ";
const V2_HASH: &str = "XAQiuRVLWx4Ao6pCiNZUOA";
const V2_SALT: &[u8] = b"synthetic-salt";
const SESSION_ID: &str = "restored-e2e-sid";
const PLAINTEXT_LEN: usize = 500_000;
const DIR_KEY: [u8; 16] = [0x51; 16];
const UPLOAD_COMPLETION: [u8; 27] = [0x5a; 27];
const TREE_DIR_KEY: [u8; 16] = [0x41; 16];
const FILE_KEY: [u8; 16] = [0x42; 16];
const FILE_IV: [u8; 8] = [0x43; 8];
const FILE_MAC: [u8; 8] = [0x44; 8];
const SHARE_KEY: [u8; 16] = [0x72; 16];
const SHARED_DIR_KEY: [u8; 16] = [0x73; 16];
const FOLDER_ID: &str = "Qy51yRAR";
const CHILD_FILE_ID: &str = "CHILF001";
const FOLDER_KEY: [u8; 16] = [0x71; 16];
const CHILD_KEY: [u8; 16] = [0x74; 16];
const CHILD_IV: [u8; 8] = [0x75; 8];
const CHILD_MAC: [u8; 8] = [0x76; 8];
const MIGRATED_SHARE_KEY: [u8; 16] = [0x62; 16];
const LEGACY_LINK_FILE_KEY: [u8; 16] = [0x51; 16];
const LEGACY_LINK_FILE_IV: [u8; 8] = [0x52; 8];
const LEGACY_LINK_FILE_MAC: [u8; 8] = [0x53; 8];
const OWNER_HANDLE: &str = "OWNER0001";

fn build_full_key(file_key: &[u8; 16], iv: &[u8; 8], meta_mac: &[u8; 8]) -> [u8; 32] {
    let mut full = [0u8; 32];
    for index in 0..8 {
        full[index] = file_key[index] ^ iv[index];
        full[index + 16] = iv[index];
        full[index + 8] = file_key[index + 8] ^ meta_mac[index];
        full[index + 24] = meta_mac[index];
    }
    full
}

fn file_full_key() -> [u8; 32] {
    build_full_key(&FILE_KEY, &FILE_IV, &FILE_MAC)
}

fn child_full_key() -> [u8; 32] {
    build_full_key(&CHILD_KEY, &CHILD_IV, &CHILD_MAC)
}

fn system_nodes() -> Vec<serde_json::Value> {
    vec![
        json!({"h": "ROOT0001", "t": 2, "p": null, "u": null}),
        json!({"h": "INBX0001", "t": 3}),
        json!({"h": "TRSH0001", "t": 4}),
    ]
}

fn tree_dir(name: &str, fingerprint: &str) -> serde_json::Value {
    json!({
        "h": "DIR00001",
        "t": 1,
        "p": "ROOT0001",
        "u": "OWNER001",
        "a": node_attributes(name, Some(fingerprint), &TREE_DIR_KEY),
        "k": key_entry("DIR00001", &TREE_DIR_KEY, &MASTER_KEY),
        "ts": 1_700_000_500
    })
}

fn tree_file(parent: &str, fingerprint: &str) -> serde_json::Value {
    json!({
        "h": "FILE0001",
        "t": 0,
        "p": parent,
        "u": "OWNER001",
        "a": node_attributes("report.bin", Some(fingerprint), &FILE_KEY),
        "k": key_entry("FILE0001", &file_full_key(), &MASTER_KEY),
        "ts": 1_700_000_600,
        "s": 123
    })
}

fn tree_response(nodes: Vec<serde_json::Value>) -> String {
    json!([{"f": nodes}]).to_string()
}

fn owned_folder_tree() -> Vec<serde_json::Value> {
    let root_fingerprint = fingerprint_with_mtime(0x71, 1_700_000_100);
    let child_fingerprint = fingerprint_with_mtime(0x72, 1_700_000_200);
    let mut nodes = system_nodes();
    nodes.push(json!({
        "h": FOLDER_ID,
        "t": 1,
        "p": "ROOT0001",
        "u": OWNER_HANDLE,
        "a": node_attributes("Shared", Some(&root_fingerprint), &FOLDER_KEY),
        "k": key_entry(OWNER_HANDLE, &FOLDER_KEY, &MASTER_KEY),
        "ts": 1_700_000_100
    }));
    nodes.push(json!({
        "h": CHILD_FILE_ID,
        "t": 0,
        "p": FOLDER_ID,
        "u": OWNER_HANDLE,
        "a": node_attributes("nested.bin", Some(&child_fingerprint), &CHILD_KEY),
        "k": key_entry(OWNER_HANDLE, &child_full_key(), &MASTER_KEY),
        "ts": 1_700_000_200,
        "s": 55,
        "fa": "0:0*THUMB001/1:1*PREV0002"
    }));
    nodes
}

fn folder_resolve_tree(link_key: &[u8; 16]) -> Vec<serde_json::Value> {
    let root_fingerprint = fingerprint_with_mtime(0x71, 1_700_000_100);
    let child_fingerprint = fingerprint_with_mtime(0x72, 1_700_000_200);
    vec![
        json!({
            "h": FOLDER_ID,
            "t": 1,
            "p": "ROOT0001",
            "u": OWNER_HANDLE,
            "a": node_attributes("Shared", Some(&root_fingerprint), &FOLDER_KEY),
            "k": format!(
                "{}/{}",
                key_entry("OTHERN000", &FOLDER_KEY, &[0xEE; 16]),
                key_entry(FOLDER_ID, &FOLDER_KEY, link_key)
            ),
            "ts": 1_700_000_100
        }),
        json!({
            "h": CHILD_FILE_ID,
            "t": 0,
            "p": FOLDER_ID,
            "u": OWNER_HANDLE,
            "a": node_attributes("nested.bin", Some(&child_fingerprint), &CHILD_KEY),
            "k": key_entry(FOLDER_ID, &child_full_key(), link_key),
            "ts": 1_700_000_200,
            "s": 55,
            "fa": "0:0*THUMB001/1:1*PREV0002"
        }),
    ]
}

fn assert_public_folder_tree(public_nodes: &[meganz_api_rs::PublicNode], share_id: &str) {
    assert_eq!(public_nodes.len(), 2);
    assert!(public_nodes.iter().all(|node| node.share_id() == share_id));
    let root_fingerprint = fingerprint_with_mtime(0x71, 1_700_000_100);
    let root = &public_nodes[0];
    assert_eq!(root.id(), FOLDER_ID);
    assert_eq!(root.node_type(), NodeType::Root);
    assert_eq!(root.parent_id(), None);
    assert_eq!(root.node().node_type(), NodeType::Directory);
    assert_eq!(root.node().parent_id(), Some("ROOT0001"));
    assert_eq!(root.owner(), Some(OWNER_HANDLE));
    assert_eq!(root.name(), Some("Shared"));
    assert_eq!(root.fingerprint(), Some(root_fingerprint.as_str()));
    assert_eq!(root.modification_date(), Some(1_700_000_100));
    assert_eq!(root.size(), 0);
    assert_eq!(root.creation_time(), 1_700_000_100);
    assert!(root.file_attributes().is_empty());

    let child = &public_nodes[1];
    assert_eq!(child.id(), CHILD_FILE_ID);
    assert_eq!(child.node_type(), NodeType::File);
    assert_eq!(child.parent_id(), Some(FOLDER_ID));
    assert_eq!(child.node().parent_id(), Some(FOLDER_ID));
    assert_eq!(child.name(), Some("nested.bin"));
    assert_eq!(child.modification_date(), Some(1_700_000_200));
    assert_eq!(child.creation_time(), 1_700_000_200);
    assert_eq!(child.size(), 55);
    assert_eq!(
        child.file_attributes(),
        [
            FileAttribute::new(0, FileAttributeType::Thumbnail, "THUMB001"),
            FileAttribute::new(1, FileAttributeType::Preview, "PREV0002"),
        ]
    );
}

fn assert_share_data(cr: &serde_json::Value, share_key: &[u8; 16]) {
    assert_eq!(cr[0], json!([FOLDER_ID]));
    assert_eq!(cr[1], json!([FOLDER_ID, CHILD_FILE_ID]));
    let entries = cr[2].as_array().expect("cr entries");
    assert_eq!(entries.len(), 6);
    assert_eq!(entries[0], 0);
    assert_eq!(entries[1], 0);
    let encrypted_root =
        base64_decode(entries[2].as_str().expect("encrypted root key")).expect("decode root key");
    assert_eq!(
        aes_ecb_decrypt(&encrypted_root, share_key),
        FOLDER_KEY.to_vec()
    );
    assert_eq!(entries[3], 0);
    assert_eq!(entries[4], 1);
    let encrypted_child =
        base64_decode(entries[5].as_str().expect("encrypted child key")).expect("decode child key");
    assert_eq!(
        aes_ecb_decrypt(&encrypted_child, share_key),
        child_full_key().to_vec()
    );
}

fn assert_authenticated_requests(requests: &[CapturedRequest], session_id: &str) {
    assert_eq!(requests[0].path, "/cs");
    assert_eq!(requests[0].action(), "us0");
    assert_eq!(requests[0].query_param("sid"), None);
    assert_eq!(requests[1].path, "/cs");
    assert_eq!(requests[1].action(), "us");
    assert_eq!(requests[1].query_param("sid"), None);
    for request in &requests[2..] {
        assert_eq!(request.path, "/cs");
        assert_eq!(request.query_param("sid"), Some(session_id));
    }
}

#[tokio::test]
async fn e2e_v1_login_sets_recovery_key_and_logs_out() {
    let password_key = fixed_key(V1_KEY);
    let server = MockServer::start(vec![
        json_responder(r#"[{"v":1}]"#),
        json_responder(login_response_body(
            &password_key,
            &MASTER_KEY,
            &SESSION_PAYLOAD,
        )),
        json_responder(r#"[{}]"#),
    ])
    .await;
    let client = server.client();
    let cancel = CancellationToken::new();

    let token = client
        .login(EMAIL, PASSWORD, &cancel)
        .await
        .expect("v1 login");
    let session_id = base64_url_encode(&SESSION_PAYLOAD);
    assert!(client.is_logged_in());
    assert_eq!(
        client.recovery_key().expect("recovery key"),
        base64_url_encode(&MASTER_KEY)
    );
    drop(token);

    client.logout(&cancel).await.expect("logout");
    assert!(!client.is_logged_in());
    assert!(matches!(client.recovery_key(), Err(Error::NotLoggedIn)));

    let requests = server.requests().await;
    assert_eq!(requests.len(), 3);
    assert_authenticated_requests(&requests, &session_id);
    assert_eq!(requests[0].api_request()["user"], EMAIL);
    assert_eq!(requests[1].api_request()["uh"], V1_HASH);
    assert_eq!(requests[1].api_request().get("mfa"), None);
    assert_eq!(requests[2].action(), "sml");
    assert_eq!(requests[2].query_param("ak"), Some("test-app-key"));
}

#[tokio::test]
async fn e2e_v2_login_with_mfa_and_logout() {
    let password_key = fixed_key(V2_KEY);
    let prelogin = format!(r#"[{{"v":2,"s":"{}"}}]"#, base64_url_encode(V2_SALT));
    let server = MockServer::start(vec![
        json_responder(prelogin),
        json_responder(login_response_body(
            &password_key,
            &MASTER_KEY,
            &SESSION_PAYLOAD,
        )),
        json_responder(r#"[{}]"#),
    ])
    .await;
    let client = server.client();
    let cancel = CancellationToken::new();

    let token = client
        .login_with_mfa(EMAIL, PASSWORD, "123456", &cancel)
        .await
        .expect("v2 MFA login");
    let session_id = base64_url_encode(&SESSION_PAYLOAD);
    assert!(client.is_logged_in());
    assert_eq!(
        client.recovery_key().expect("recovery key"),
        base64_url_encode(&MASTER_KEY)
    );
    drop(token);

    client.logout(&cancel).await.expect("logout");

    let requests = server.requests().await;
    assert_eq!(requests.len(), 3);
    assert_authenticated_requests(&requests, &session_id);
    assert_eq!(requests[1].api_request()["uh"], V2_HASH);
    assert_eq!(requests[1].api_request()["mfa"], "123456");
    assert_eq!(requests[2].action(), "sml");
}

fn pack_responder(ciphertext: Arc<Mutex<Vec<u8>>>, final_pack: bool) -> TestResponder {
    let completion = base64_url_encode(&UPLOAD_COMPLETION);
    responder(move |request, mut stream| async move {
        ciphertext
            .lock()
            .expect("ciphertext lock")
            .extend_from_slice(&request.body);
        let body = if final_pack {
            completion
        } else {
            String::new()
        };
        send_raw(&mut stream, &http_json(body)).await;
    })
}

#[tokio::test]
async fn e2e_upload_download_roundtrip_across_chunks() {
    let plaintext: Vec<u8> = (0..PLAINTEXT_LEN)
        .map(|index| ((index * 37 + 11) % 251) as u8)
        .collect();
    let dir_attrs = encrypt_node_attributes(&json!({"n": "Root"}), &DIR_KEY);
    let dir_key_wrapped = base64_url_encode(&aes_ecb_encrypt(&DIR_KEY, &MASTER_KEY));
    let nodes_body = json!([{
        "f": [
            {"h": "ROOT0001", "t": 2, "p": null, "u": null},
            {
                "h": "DIR00001",
                "t": 1,
                "p": "ROOT0001",
                "u": "OWNER001",
                "a": dir_attrs,
                "k": format!("DIR00001:{dir_key_wrapped}"),
                "ts": 1_700_000_000
            }
        ]
    }])
    .to_string();
    let ciphertext = Arc::new(Mutex::new(Vec::<u8>::new()));

    let upload_url = responder(|request, mut stream| async move {
        let host = request.header("host").expect("host header").to_owned();
        let body = json!([{"p": format!("http://{host}/upload/session1")}]).to_string();
        send_json(&mut stream, body).await;
    });
    let create_file = responder(|request, mut stream| async move {
        let api = request.api_request();
        let entry = &api["n"][0];
        let attrs = entry["a"].as_str().expect("node attrs").to_owned();
        let key = entry["k"].as_str().expect("node key").to_owned();
        let parent = api["t"].as_str().expect("parent handle").to_owned();
        let body = json!([{
            "f": [{
                "h": "FILE0001",
                "t": 0,
                "p": parent,
                "u": "OWNER001",
                "a": attrs,
                "k": format!("FILE0001:{key}"),
                "ts": 1_700_000_000,
                "s": PLAINTEXT_LEN
            }]
        }])
        .to_string();
        send_json(&mut stream, body).await;
    });
    let download_url = responder(|request, mut stream| async move {
        let host = request.header("host").expect("host header").to_owned();
        let body = json!([{
            "g": format!("http://{host}/dl/roundtrip?part=1"),
            "s": PLAINTEXT_LEN
        }])
        .to_string();
        send_json(&mut stream, body).await;
    });
    let download_body = {
        let ciphertext = Arc::clone(&ciphertext);
        responder(move |_request, mut stream| async move {
            let bytes = ciphertext.lock().expect("ciphertext lock").clone();
            let response = http_response(
                200,
                "OK",
                &[("Content-Type", "application/octet-stream")],
                &bytes,
            );
            send_raw(&mut stream, &response).await;
        })
    };

    let server = MockServer::start(vec![
        json_responder(nodes_body),
        upload_url,
        pack_responder(Arc::clone(&ciphertext), false),
        pack_responder(Arc::clone(&ciphertext), false),
        pack_responder(Arc::clone(&ciphertext), true),
        create_file,
        download_url,
        download_body,
    ])
    .await;
    let client = server.client_with(|options| options.chunks_pack_size = 1);
    client
        .login_with_token(&LogonSessionToken::new(SESSION_ID, MASTER_KEY))
        .expect("restore session");
    let cancel = CancellationToken::new();

    let nodes = client.nodes(&cancel).await.expect("nodes");
    let parent = nodes
        .iter()
        .find(|node| node.id() == "DIR00001")
        .expect("directory parent");
    let uploaded = client
        .upload_bytes(
            "roundtrip.bin",
            &plaintext,
            parent,
            Some(1_700_000_123),
            &cancel,
        )
        .await
        .expect("upload");
    assert_eq!(uploaded.id(), "FILE0001");
    assert_eq!(uploaded.name(), Some("roundtrip.bin"));
    assert_eq!(uploaded.size(), PLAINTEXT_LEN as i64);
    assert_eq!(uploaded.parent_id(), Some("DIR00001"));

    let downloaded = client
        .download_to_bytes(DownloadTarget::Node(&uploaded), &cancel)
        .await
        .expect("download");
    assert_eq!(downloaded, plaintext);

    let requests = server.requests().await;
    assert_eq!(requests.len(), 8);
    assert_eq!(requests[0].action(), "f");
    assert_eq!(requests[1].action(), "u");
    assert_eq!(
        requests[1].api_request()["s"].as_u64(),
        Some(PLAINTEXT_LEN as u64)
    );
    let pack_paths = [
        "/upload/session1/0",
        "/upload/session1/131072",
        "/upload/session1/393216",
    ];
    for (request, path) in requests[2..5].iter().zip(pack_paths) {
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, path);
        assert_eq!(
            request.header("content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(request.query_param("sid"), None);
    }
    assert_eq!(
        requests[2..5]
            .iter()
            .map(|request| request.body.len())
            .collect::<Vec<_>>(),
        vec![131_072, 262_144, 106_784]
    );
    assert_eq!(
        ciphertext.lock().expect("ciphertext lock").len(),
        PLAINTEXT_LEN
    );
    assert_eq!(requests[5].action(), "p");
    let create = requests[5].api_request();
    assert_eq!(create["t"], "DIR00001");
    assert_eq!(create["n"][0]["t"], 0);
    assert_eq!(create["n"][0]["h"], base64_url_encode(&UPLOAD_COMPLETION));
    assert_eq!(requests[6].action(), "g");
    assert_eq!(requests[6].api_request()["n"], "FILE0001");
    assert_eq!(requests[6].api_request()["g"], 1);
    assert_eq!(requests[7].method, "GET");
    assert_eq!(requests[7].path, "/dl/roundtrip");
    assert_eq!(requests[7].query_param("part"), Some("1"));
}

#[tokio::test]
async fn e2e_hashcash_handshakes_and_retry_after_busy() {
    let token = base64_url_encode(&[0x11; 48]);
    let challenge = format!("1:575:synthetic-param:{token}");
    let solution = format!("1:{token}:AAAAAA");
    let busy_402 = http_response(
        402,
        "Payment Required",
        &[("X-Hashcash", challenge.as_str())],
        &[],
    );
    let busy_json = json!([-27, challenge]).to_string();
    let server = MockServer::start(vec![
        raw_responder(busy_402),
        json_responder(r#"[{"f":[]}]"#),
        json_responder(busy_json),
        json_responder(r#"[{"f":[]}]"#),
        json_responder("[-3]"),
        json_responder(r#"[{}]"#),
    ])
    .await;
    let client = server.client_with(|options| {
        options.max_attempts = 2;
        options.retry_delay_ms = 0;
    });
    client
        .login_with_token(&LogonSessionToken::new(SESSION_ID, MASTER_KEY))
        .expect("restore session");
    let cancel = CancellationToken::new();

    assert!(client
        .nodes(&cancel)
        .await
        .expect("nodes after 402")
        .is_empty());
    assert!(client
        .nodes(&cancel)
        .await
        .expect("nodes after -27")
        .is_empty());
    client.logout(&cancel).await.expect("logout after -3");
    assert!(!client.is_logged_in());

    let requests = server.requests().await;
    assert_eq!(requests.len(), 6);
    for pair in requests.as_chunks::<2>().0 {
        assert_eq!(pair[0].action(), pair[1].action());
        assert_eq!(pair[0].query_param("id"), pair[1].query_param("id"));
        assert_eq!(pair[0].path, pair[1].path);
        assert_eq!(pair[0].query_param("sid"), Some(SESSION_ID));
        assert_eq!(pair[0].body, pair[1].body);
        assert_eq!(pair[0].header("x-hashcash"), None);
    }
    assert_eq!(requests[0].action(), "f");
    assert_eq!(requests[1].header("x-hashcash"), Some(solution.as_str()));
    assert_eq!(requests[2].action(), "f");
    assert_eq!(requests[3].header("x-hashcash"), Some(solution.as_str()));
    assert_eq!(requests[4].action(), "sml");
    assert_eq!(requests[4].query_param("id"), Some("2"));
    assert_eq!(requests[5].query_param("id"), Some("2"));
    assert_eq!(requests[5].header("x-hashcash"), None);
}

#[tokio::test]
async fn e2e_cancellation_interrupts_in_flight_request() {
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let blocked = responder(move |_request, stream| async move {
        let _ = seen_tx.send(());
        let _ = release_rx.await;
        drop(stream);
    });
    let server = MockServer::start(vec![blocked]).await;
    let client = server.client();
    client
        .login_with_token(&LogonSessionToken::new(SESSION_ID, MASTER_KEY))
        .expect("restore session");
    let cancel = CancellationToken::new();
    let mut nodes = std::pin::pin!(client.nodes(&cancel));

    tokio::select! {
        result = nodes.as_mut() => panic!("nodes finished before cancellation: {result:?}"),
        seen = seen_rx => seen.expect("responder saw request"),
    }
    cancel.cancel();
    let error = timeout(Duration::from_secs(5), nodes.as_mut())
        .await
        .expect("cancelled request timed out")
        .expect_err("request should be cancelled");
    assert!(matches!(error, Error::Cancelled));
    release_tx.send(()).expect("release responder");

    let requests = server.requests().await;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].path, "/cs");
    assert_eq!(requests[0].action(), "f");
    assert_eq!(requests[0].query_param("sid"), Some(SESSION_ID));
}

#[tokio::test]
async fn e2e_nodes_shared_keys_and_tree_mutations() {
    let dir_fingerprint = fingerprint_with_mtime(0x61, 1_700_001_000);
    let file_fingerprint = fingerprint_with_mtime(0x62, 1_700_002_000);
    let mut initial_nodes = system_nodes();
    initial_nodes.push(tree_dir("Documents", &dir_fingerprint));
    initial_nodes.push(tree_file("DIR00001", &file_fingerprint));
    initial_nodes.push(json!({
        "h": "SDIR0002",
        "t": 1,
        "p": "ROOT0001",
        "u": "OWNER001",
        "a": node_attributes("Refreshed Folder", None, &SHARED_DIR_KEY),
        "k": key_entry("SHAR0002", &SHARED_DIR_KEY, &SHARE_KEY),
        "ts": 1_700_003_100
    }));
    let container = keys_container(&MASTER_KEY, 4, &[("SHAR0002", SHARE_KEY, 3)]);
    let ug_response = json!([{
        "^!keys": {
            "av": base64_url_encode(&container),
            "v": "keys-version-4"
        }
    }])
    .to_string();
    let create_folder_responder = responder(|request, mut stream| async move {
        let api = request.api_request();
        let entry = &api["n"][0];
        let attrs = entry["a"].as_str().expect("folder attrs").to_owned();
        let key = entry["k"].as_str().expect("folder key").to_owned();
        let parent = api["t"].as_str().expect("parent handle").to_owned();
        let body = json!([{
            "f": [{
                "h": "NEWF0001",
                "t": 1,
                "p": parent,
                "u": "OWNER001",
                "a": attrs,
                "k": format!("NEWF0001:{key}"),
                "ts": 1_700_001_000
            }]
        }])
        .to_string();
        send_json(&mut stream, body).await;
    });

    let mut rename_refresh = system_nodes();
    rename_refresh.push(tree_dir("Renamed Folder", &dir_fingerprint));
    rename_refresh.push(tree_file("DIR00001", &file_fingerprint));
    let mut move_refresh = system_nodes();
    move_refresh.push(tree_dir("Renamed Folder", &dir_fingerprint));
    move_refresh.push(tree_file("NEWF0001", &file_fingerprint));
    let mut trash_refresh = system_nodes();
    trash_refresh.push(tree_dir("Renamed Folder", &dir_fingerprint));
    trash_refresh.push(tree_file("TRSH0001", &file_fingerprint));

    let server = MockServer::start(vec![
        json_responder(tree_response(initial_nodes)),
        json_responder(ug_response),
        create_folder_responder,
        json_responder("[{}]"),
        json_responder(tree_response(rename_refresh)),
        json_responder("[{}]"),
        json_responder(tree_response(move_refresh)),
        json_responder("[{}]"),
        json_responder(tree_response(trash_refresh)),
        json_responder("[{}]"),
    ])
    .await;
    let client = server.client();
    client
        .login_with_token(&LogonSessionToken::new(SESSION_ID, MASTER_KEY))
        .expect("restore session");
    let cancel = CancellationToken::new();

    let nodes = client
        .nodes(&cancel)
        .await
        .expect("nodes with shared folder");
    let root = nodes
        .iter()
        .find(|node| node.id() == "ROOT0001")
        .expect("root node");
    let directory = nodes
        .iter()
        .find(|node| node.id() == "DIR00001")
        .expect("directory node");
    let file = nodes
        .iter()
        .find(|node| node.id() == "FILE0001")
        .expect("file node");
    let shared = nodes
        .iter()
        .find(|node| node.id() == "SDIR0002")
        .expect("shared directory decoded through ^!keys");
    assert_eq!(shared.node_type(), meganz_api_rs::NodeType::Directory);
    assert_eq!(shared.parent_id(), Some("ROOT0001"));
    assert_eq!(shared.owner(), Some("OWNER001"));
    assert_eq!(shared.name(), Some("Refreshed Folder"));
    assert_eq!(shared.creation_time(), 1_700_003_100);
    assert_eq!(directory.name(), Some("Documents"));
    assert_eq!(directory.fingerprint(), Some(dir_fingerprint.as_str()));
    assert_eq!(directory.modification_date(), Some(1_700_001_000));

    let created = client
        .create_folder("New Folder", root, &cancel)
        .await
        .expect("create folder");
    assert_eq!(created.id(), "NEWF0001");
    assert_eq!(created.node_type(), meganz_api_rs::NodeType::Directory);
    assert_eq!(created.parent_id(), Some("ROOT0001"));
    assert_eq!(created.owner(), Some("OWNER001"));
    assert_eq!(created.name(), Some("New Folder"));
    assert_eq!(created.creation_time(), 1_700_001_000);

    let renamed = client
        .rename(directory, "Renamed Folder", &cancel)
        .await
        .expect("rename");
    assert_eq!(renamed.id(), "DIR00001");
    assert_eq!(renamed.node_type(), meganz_api_rs::NodeType::Directory);
    assert_eq!(renamed.parent_id(), Some("ROOT0001"));
    assert_eq!(renamed.owner(), Some("OWNER001"));
    assert_eq!(renamed.name(), Some("Renamed Folder"));
    assert_eq!(renamed.fingerprint(), Some(dir_fingerprint.as_str()));
    assert_eq!(renamed.modification_date(), Some(1_700_001_000));

    let moved = client
        .move_node(file, &created, &cancel)
        .await
        .expect("move file");
    assert_eq!(moved.id(), "FILE0001");
    assert_eq!(moved.node_type(), meganz_api_rs::NodeType::File);
    assert_eq!(moved.parent_id(), Some("NEWF0001"));
    assert_eq!(moved.name(), Some("report.bin"));
    assert_eq!(moved.size(), 123);

    client.delete(file, true, &cancel).await.expect("trash");
    client
        .delete(file, false, &cancel)
        .await
        .expect("permanent delete");

    let requests = server.requests().await;
    assert_eq!(requests.len(), 10);
    let actions = requests
        .iter()
        .map(|request| request.action())
        .collect::<Vec<_>>();
    assert_eq!(
        actions.iter().map(String::as_str).collect::<Vec<_>>(),
        vec!["f", "ug", "p", "a", "f", "m", "f", "m", "f", "d"]
    );
    for request in &requests {
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/cs");
        assert_eq!(request.query_param("sid"), Some(SESSION_ID));
    }
    assert_eq!(requests[0].json_body(), json!([{"a": "f", "c": 1}]));
    assert_eq!(requests[1].json_body(), json!([{"a": "ug", "v": 1}]));
    let create = requests[2].api_request();
    assert_eq!(create["t"], "ROOT0001");
    assert_eq!(create["n"][0]["t"], 1);
    assert!(create["n"][0]["a"].is_string());
    assert!(create["n"][0]["k"].is_string());
    let rename = requests[3].api_request();
    assert_eq!(rename["a"], "a");
    assert_eq!(rename["n"], "DIR00001");
    let renamed_attrs = decrypt_node_attributes(
        rename["attr"].as_str().expect("rename attrs"),
        &TREE_DIR_KEY,
    );
    assert_eq!(renamed_attrs["n"], "Renamed Folder");
    assert_eq!(renamed_attrs["c"], dir_fingerprint);
    assert_eq!(
        requests[5].api_request(),
        json!({"a": "m", "n": "FILE0001", "t": "NEWF0001"})
    );
    assert_eq!(
        requests[7].api_request(),
        json!({"a": "m", "n": "FILE0001", "t": "TRSH0001"})
    );
    assert_eq!(
        requests[9].api_request(),
        json!({"a": "d", "n": "FILE0001"})
    );
}

#[tokio::test]
async fn e2e_file_link_export_and_resolution() {
    let fingerprint = fingerprint_with_mtime(0x54, 1_700_002_000);
    let full_key = build_full_key(
        &LEGACY_LINK_FILE_KEY,
        &LEGACY_LINK_FILE_IV,
        &LEGACY_LINK_FILE_MAC,
    );
    let encrypted_attrs = node_attributes("holiday.bin", Some(&fingerprint), &LEGACY_LINK_FILE_KEY);
    let mut nodes = system_nodes();
    nodes.push(json!({
        "h": "FILE0001",
        "t": 0,
        "p": "ROOT0001",
        "u": OWNER_HANDLE,
        "a": encrypted_attrs,
        "k": key_entry(OWNER_HANDLE, &full_key, &MASTER_KEY),
        "ts": 1_700_000_100,
        "s": 4096
    }));
    let file_attributes = "0:0*THUMB001/1:1*PREV0002/2:2*UNKNOWN";
    let resolved = json!([{
        "g": "https://dl.example.invalid/synthetic-download",
        "s": 4096,
        "at": encrypted_attrs,
        "fa": file_attributes
    }])
    .to_string();
    let server = MockServer::start(vec![
        json_responder(tree_response(nodes)),
        json_responder(r#"["EXPORT01"]"#),
        json_responder(resolved),
    ])
    .await;
    let client = server.client_with(|options| {
        options.web_base_url = "https://web.example.invalid/".to_owned();
    });
    client
        .login_with_token(&LogonSessionToken::new(SESSION_ID, MASTER_KEY))
        .expect("restore session");
    let cancel = CancellationToken::new();

    let nodes = client.nodes(&cancel).await.expect("owned file node");
    let file = nodes
        .iter()
        .find(|node| node.id() == "FILE0001")
        .expect("file node");
    let exported = client
        .download_link(file, &cancel)
        .await
        .expect("export file link");
    assert_eq!(
        exported,
        format!(
            "https://web.example.invalid/file/EXPORT01#{}",
            base64_url_encode(&full_key)
        )
    );
    let link = PublicLink::parse(&exported).expect("parse file link");
    assert_eq!(link.kind(), PublicLinkKind::File);
    assert_eq!(link.id(), "EXPORT01");
    assert_eq!(link.key(), full_key.as_slice());

    let public = client
        .node_from_link(&link, &cancel)
        .await
        .expect("resolve file link");
    assert_eq!(public.id(), "EXPORT01");
    assert_eq!(public.node_type(), NodeType::File);
    assert_eq!(public.parent_id(), None);
    assert_eq!(public.owner(), None);
    assert_eq!(public.name(), Some("holiday.bin"));
    assert_eq!(public.fingerprint(), Some(fingerprint.as_str()));
    assert_eq!(public.modification_date(), Some(1_700_002_000));
    assert_eq!(public.size(), 4096);
    assert_eq!(public.creation_time(), 0);
    assert_eq!(
        public.file_attributes(),
        [
            FileAttribute::new(0, FileAttributeType::Thumbnail, "THUMB001"),
            FileAttribute::new(1, FileAttributeType::Preview, "PREV0002"),
        ]
    );

    let requests = server.requests().await;
    assert_eq!(requests.len(), 3);
    for request in &requests {
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/cs");
        assert_eq!(request.query_param("sid"), Some(SESSION_ID));
        assert_eq!(request.query_param("n"), None);
    }
    assert_eq!(requests[0].action(), "f");
    assert_eq!(requests[1].action(), "l");
    assert_eq!(
        requests[1].api_request(),
        json!({"a": "l", "n": "FILE0001"})
    );
    assert_eq!(requests[2].action(), "g");
    assert_eq!(
        requests[2].api_request(),
        json!({"a": "g", "g": 1, "p": "EXPORT01"})
    );
}

#[tokio::test]
async fn e2e_folder_link_legacy_export_and_resolution() {
    let captured_share_key: Arc<Mutex<Option<[u8; 16]>>> = Arc::new(Mutex::new(None));
    let s2_slot = Arc::clone(&captured_share_key);
    let share_request = responder(move |request, mut stream| async move {
        let api = request.api_request();
        let encoded_ok = api["ok"].as_str().expect("ok field");
        let raw_ok = base64_decode(encoded_ok).expect("decode ok field");
        let decrypted = aes_ecb_decrypt(&raw_ok, &MASTER_KEY);
        let mut share_key = [0u8; 16];
        share_key.copy_from_slice(&decrypted);
        *s2_slot.lock().expect("share key slot") = Some(share_key);
        send_json(&mut stream, "[{}]").await;
    });
    let refetch_slot = Arc::clone(&captured_share_key);
    let refetch = responder(move |_request, mut stream| async move {
        let share_key =
            (*refetch_slot.lock().expect("share key slot")).expect("legacy share key captured");
        let root_fingerprint = fingerprint_with_mtime(0x71, 1_700_000_100);
        let mut nodes = system_nodes();
        nodes.push(json!({
            "h": FOLDER_ID,
            "t": 1,
            "p": "ROOT0001",
            "u": OWNER_HANDLE,
            "a": node_attributes("Shared", Some(&root_fingerprint), &FOLDER_KEY),
            "k": key_entry(FOLDER_ID, &FOLDER_KEY, &share_key),
            "ts": 1_700_000_100
        }));
        let ok = vec![json!({
            "h": FOLDER_ID,
            "k": base64_url_encode(&aes_ecb_encrypt(&share_key, &MASTER_KEY))
        })];
        let body = json!([{"f": nodes, "ok": ok}]).to_string();
        send_json(&mut stream, body).await;
    });
    let resolve_slot = Arc::clone(&captured_share_key);
    let resolve = responder(move |_request, mut stream| async move {
        let share_key =
            (*resolve_slot.lock().expect("share key slot")).expect("legacy share key captured");
        let body = json!([{"f": folder_resolve_tree(&share_key)}]).to_string();
        send_json(&mut stream, body).await;
    });

    let server = MockServer::start(vec![
        json_responder(tree_response(owned_folder_tree())),
        json_responder(r#"[{"^!keys":null}]"#),
        json_responder(tree_response(owned_folder_tree())),
        share_request,
        refetch,
        json_responder(r#"["EXPORT01"]"#),
        resolve,
    ])
    .await;
    let client = server.client_with(|options| {
        options.web_base_url = "https://web.example.invalid".to_owned();
    });
    client
        .login_with_token(&LogonSessionToken::new(SESSION_ID, MASTER_KEY))
        .expect("restore session");
    let cancel = CancellationToken::new();

    let nodes = client.nodes(&cancel).await.expect("owned folder node");
    let directory = nodes
        .iter()
        .find(|node| node.id() == FOLDER_ID)
        .expect("folder node");
    assert_eq!(directory.name(), Some("Shared"));
    let exported = client
        .download_link(directory, &cancel)
        .await
        .expect("export legacy folder link");
    let share_key =
        (*captured_share_key.lock().expect("share key slot")).expect("legacy share key captured");
    assert_eq!(
        exported,
        format!(
            "https://web.example.invalid/folder/EXPORT01#{}",
            base64_url_encode(&share_key)
        )
    );
    let link = PublicLink::parse(&exported).expect("parse folder link");
    assert_eq!(link.kind(), PublicLinkKind::Folder);
    assert_eq!(link.id(), "EXPORT01");
    assert_eq!(link.key(), share_key.as_slice());

    let public_nodes = client
        .nodes_from_link(&link, &cancel)
        .await
        .expect("resolve folder link");
    assert_public_folder_tree(&public_nodes, "EXPORT01");

    let requests = server.requests().await;
    assert_eq!(requests.len(), 7);
    let actions = requests
        .iter()
        .map(|request| request.action())
        .collect::<Vec<_>>();
    assert_eq!(
        actions.iter().map(String::as_str).collect::<Vec<_>>(),
        vec!["f", "ug", "f", "s2", "f", "l", "f"]
    );
    for request in &requests {
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/cs");
        assert_eq!(request.query_param("sid"), Some(SESSION_ID));
    }
    assert_eq!(requests[0].action(), "f");
    assert_eq!(requests[1].json_body(), json!([{"a": "ug", "v": 1}]));
    assert_eq!(requests[2].action(), "f");
    let s2 = requests[3].api_request();
    let mut keys: Vec<&str> = s2
        .as_object()
        .expect("s2 object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["a", "cr", "ha", "n", "ok", "s"]);
    assert_eq!(s2["a"], "s2");
    assert_eq!(s2["n"], FOLDER_ID);
    assert_eq!(s2["s"], json!([{"r": 0, "u": "EXP"}]));
    let raw_ok = base64_decode(s2["ok"].as_str().expect("ok field")).expect("decode ok");
    assert_eq!(aes_ecb_decrypt(&raw_ok, &MASTER_KEY), share_key.to_vec());
    let raw_ha = base64_decode(s2["ha"].as_str().expect("ha field")).expect("decode ha");
    assert_eq!(
        aes_ecb_decrypt(&raw_ha, &MASTER_KEY),
        format!("{FOLDER_ID}{FOLDER_ID}").into_bytes()
    );
    assert_share_data(&s2["cr"], &share_key);
    assert_eq!(requests[4].action(), "f");
    assert_eq!(requests[5].action(), "l");
    assert_eq!(requests[5].api_request(), json!({"a": "l", "n": FOLDER_ID}));
    assert_eq!(requests[6].action(), "f");
    assert_eq!(requests[6].json_body(), json!([{"a": "f", "c": 1, "r": 1}]));
    assert_eq!(requests[6].query_param("n"), Some("EXPORT01"));
}

#[tokio::test]
async fn e2e_folder_link_migrated_export_and_resolution() {
    let container = keys_container(&MASTER_KEY, 4, &[(FOLDER_ID, MIGRATED_SHARE_KEY, 1)]);
    let keys_response = json!([{
        "^!keys": {
            "av": base64_url_encode(&container),
            "v": "keys-v1"
        }
    }])
    .to_string();
    let resolve_response = json!([{"f": folder_resolve_tree(&MIGRATED_SHARE_KEY)}]).to_string();
    let server = MockServer::start(vec![
        json_responder(tree_response(owned_folder_tree())),
        json_responder(keys_response),
        json_responder(tree_response(owned_folder_tree())),
        json_responder("[{}]"),
        json_responder(r#"[{"^!keys":"keys-v2"}]"#),
        json_responder(r#"["EXPORT03"]"#),
        json_responder(resolve_response),
    ])
    .await;
    let client = server.client_with(|options| {
        options.web_base_url = "https://web.example.invalid".to_owned();
    });
    client
        .login_with_token(&LogonSessionToken::new(SESSION_ID, MASTER_KEY))
        .expect("restore session");
    let cancel = CancellationToken::new();

    let nodes = client.nodes(&cancel).await.expect("owned folder node");
    let directory = nodes
        .iter()
        .find(|node| node.id() == FOLDER_ID)
        .expect("folder node");
    let exported = client
        .download_link(directory, &cancel)
        .await
        .expect("export migrated folder link");
    assert_eq!(
        exported,
        format!(
            "https://web.example.invalid/folder/EXPORT03#{}",
            base64_url_encode(&MIGRATED_SHARE_KEY)
        )
    );
    let link = PublicLink::parse(&exported).expect("parse folder link");
    assert_eq!(link.kind(), PublicLinkKind::Folder);
    assert_eq!(link.id(), "EXPORT03");
    assert_eq!(link.key(), MIGRATED_SHARE_KEY.as_slice());

    let public_nodes = client
        .nodes_from_link(&link, &cancel)
        .await
        .expect("resolve migrated folder link");
    assert_public_folder_tree(&public_nodes, "EXPORT03");

    let requests = server.requests().await;
    assert_eq!(requests.len(), 7);
    let actions = requests
        .iter()
        .map(|request| request.action())
        .collect::<Vec<_>>();
    assert_eq!(
        actions.iter().map(String::as_str).collect::<Vec<_>>(),
        vec!["f", "ug", "f", "s2", "upv", "l", "f"]
    );
    for request in &requests {
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/cs");
        assert_eq!(request.query_param("sid"), Some(SESSION_ID));
    }
    assert_eq!(requests[0].action(), "f");
    assert_eq!(requests[1].json_body(), json!([{"a": "ug", "v": 1}]));
    assert_eq!(requests[2].action(), "f");
    let s2 = requests[3].api_request();
    let mut keys: Vec<&str> = s2
        .as_object()
        .expect("s2 object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["a", "cr", "ha", "n", "ok", "s"]);
    let zero_key = base64_url_encode(&[0u8; 16]);
    assert_eq!(s2["ha"], zero_key);
    assert_eq!(s2["ok"], zero_key);
    assert_eq!(s2["n"], FOLDER_ID);
    assert_eq!(s2["s"], json!([{"r": 0, "u": "EXP"}]));
    assert_share_data(&s2["cr"], &MIGRATED_SHARE_KEY);
    assert_eq!(requests[4].action(), "upv");
    let upv_keys = requests[4].api_request()["^!keys"]
        .as_array()
        .expect("upv pair")
        .clone();
    assert_eq!(upv_keys.len(), 2);
    assert!(!upv_keys[0].as_str().expect("upv container").is_empty());
    assert_eq!(upv_keys[1], "keys-v1");
    assert_eq!(requests[5].action(), "l");
    assert_eq!(requests[5].api_request(), json!({"a": "l", "n": FOLDER_ID}));
    assert_eq!(requests[6].action(), "f");
    assert_eq!(requests[6].json_body(), json!([{"a": "f", "c": 1, "r": 1}]));
    assert_eq!(requests[6].query_param("n"), Some("EXPORT03"));
}
