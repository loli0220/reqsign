use super::http::make_req;
use super::*;

#[test]
fn qsign_validates_explicit_qua_json_and_sequence() {
    use crate::backend::{Platform, tests::DummyBackend};

    let mut registry = BackendRegistry::new();
    registry
        .register(DummyBackend::new(
            "linux",
            Platform::Linux,
            "3.2.33",
            "52892",
            "linux-qua",
        ))
        .unwrap();
    let send = |target: &str, body: &[u8]| {
        let req = make_req("POST", target, &[], body);
        let (_, response) = route_request(
            &req,
            &registry,
            "",
            &AccountPolicy::default(),
            &mut access::Context::default(),
        );
        serde_json::from_slice::<Value>(&response).unwrap()
    };
    assert_eq!(
        send(
            "/sign?cmd=Test&uin=7&seq=4294967295&buffer=&qua=linux-qua",
            b""
        )["code"],
        0
    );
    assert_eq!(
        send("/sign?cmd=Test&uin=7&seq=4294967296&buffer=", b"")["msg"],
        "invalid seq"
    );
    for target in ["/sign", "/instances/linux/sign"] {
        let query = format!("{target}?cmd=Test&uin=7&seq=1&buffer=&qua=different-qua");
        assert_eq!(
            send(&query, b"")["msg"],
            "The supplied QUA does not match this QQ instance."
        );
    }
    assert_eq!(
        send("/sign?cmd=Test&uin=7&seq=1&buffer=", b" \n{bad JSON")["msg"],
        "Invalid JSON request body"
    );
    assert_eq!(
        send(
            "/sign",
            b" \n{\"cmd\":\"Test\",\"uin\":7,\"seq\":1,\"buffer\":\"\"}"
        )["code"],
        0
    );
}

#[test]
fn request_auth_checks_headers_params_and_precedence() {
    let secret = "my-secret-token";

    let plain = make_req("GET", "/instances", &[], b"");
    assert!(is_request_authorized(
        &plain,
        &plain.merged_params().unwrap(),
        ""
    ));
    assert!(!is_request_authorized(
        &plain,
        &plain.merged_params().unwrap(),
        secret
    ));

    let bearer = make_req(
        "GET",
        "/instances",
        &[("Authorization", "Bearer my-secret-token")],
        b"",
    );
    assert!(is_request_authorized(
        &bearer,
        &bearer.merged_params().unwrap(),
        secret
    ));

    let bearer_ci = make_req(
        "GET",
        "/instances",
        &[("Authorization", "bearer   my-secret-token")],
        b"",
    );
    assert!(is_request_authorized(
        &bearer_ci,
        &bearer_ci.merged_params().unwrap(),
        secret
    ));

    let api_key = make_req(
        "GET",
        "/instances",
        &[("X-API-Key", "my-secret-token")],
        b"",
    );
    assert!(is_request_authorized(
        &api_key,
        &api_key.merged_params().unwrap(),
        secret
    ));

    let query_req = make_req("GET", "/sign?key=my-secret-token", &[], b"");
    assert!(is_request_authorized(
        &query_req,
        &query_req.merged_params().unwrap(),
        secret
    ));

    let form_req = make_req(
        "POST",
        "/register",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        b"uin=10001&key=my-secret-token",
    );
    assert!(is_request_authorized(
        &form_req,
        &form_req.merged_params().unwrap(),
        secret
    ));

    let json_req = make_req(
        "POST",
        "/sign",
        &[("Content-Type", "application/json")],
        br#"{"uin":10001,"key":"my-secret-token"}"#,
    );
    assert!(is_request_authorized(
        &json_req,
        &json_req.merged_params().unwrap(),
        secret
    ));

    let bad_bearer = make_req(
        "GET",
        "/instances?key=my-secret-token",
        &[
            ("Authorization", "Bearer wrong"),
            ("X-API-Key", "my-secret-token"),
        ],
        b"",
    );
    assert!(!is_request_authorized(
        &bad_bearer,
        &bad_bearer.merged_params().unwrap(),
        secret
    ));

    let bad_scheme = make_req(
        "GET",
        "/instances?key=my-secret-token",
        &[("Authorization", "Basic bXktc2VjcmV0")],
        b"",
    );
    assert!(!is_request_authorized(
        &bad_scheme,
        &bad_scheme.merged_params().unwrap(),
        secret
    ));

    let bad_api_key = make_req(
        "GET",
        "/instances?key=my-secret-token",
        &[("X-API-Key", "wrong")],
        b"",
    );
    assert!(!is_request_authorized(
        &bad_api_key,
        &bad_api_key.merged_params().unwrap(),
        secret
    ));
}

#[test]
fn route_request_enforces_auth_on_protected_routes() {
    let secret = "top-secret";
    let reg = BackendRegistry::new();

    for (method, target) in [
        ("GET", "/instances"),
        ("GET", "/instances/foo/"),
        ("POST", "/"),
        ("POST", "/sign"),
        ("POST", "/register"),
        ("POST", "/destroy"),
    ] {
        let req = make_req(method, target, &[], b"");
        let (status, body) = route_request(
            &req,
            &reg,
            secret,
            &AccountPolicy::default(),
            &mut access::Context::default(),
        );
        assert_eq!(status, 401, "{method} {target} should require auth");
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["code"], 401);
    }

    for req in [
        make_req(
            "GET",
            "/instances",
            &[("Authorization", "Bearer top-secret")],
            b"",
        ),
        make_req("GET", "/instances", &[("X-API-Key", "top-secret")], b""),
        make_req("GET", "/instances?key=top-secret", &[], b""),
    ] {
        let (status, body) = route_request(
            &req,
            &reg,
            secret,
            &AccountPolicy::default(),
            &mut access::Context::default(),
        );
        assert_eq!(status, 200);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["code"], 0);
    }
}

#[test]
fn root_returns_only_health_and_instances_list_versions() {
    use crate::backend::{Platform, tests::DummyBackend};

    let mut registry = BackendRegistry::new();
    for (name, version, code) in [
        ("linux", "3.2.33", "52892"),
        ("linux-copy", "3.2.33", "52892"),
        ("linux-next", "3.2.34", "53000"),
    ] {
        registry
            .register(DummyBackend::new(
                name,
                Platform::Linux,
                version,
                code,
                version,
            ))
            .unwrap();
    }
    let send = |target: &str, headers: &[(&str, &str)], server_key: &str| {
        let (status, body) = route_request(
            &make_req("GET", target, headers, b""),
            &registry,
            server_key,
            &AccountPolicy::default(),
            &mut access::Context::default(),
        );
        (status, serde_json::from_slice::<Value>(&body).unwrap())
    };
    let key = "top-secret";
    let authorized = [("Authorization", "Bearer top-secret")];
    for (target, headers, server_key) in [
        ("/", &[][..], key),
        ("/", &[][..], ""),
        ("/", authorized.as_slice(), key),
        ("/?key=top-secret", &[][..], key),
        ("/?instance=linux-next", authorized.as_slice(), key),
        ("/?instance=missing", authorized.as_slice(), key),
        ("/", &[("Authorization", "Bearer wrong")][..], key),
    ] {
        let (status, data) = send(target, headers, server_key);
        assert_eq!(status, 200);
        assert_eq!(data["code"], 0);
        assert_eq!(data["msg"], "ok");
        assert_eq!(data["data"]["status"], "healthy");
        assert!(data["data"]["rss_kb"].is_u64());
        assert_eq!(data["data"].as_object().unwrap().len(), 2);
    }

    assert_eq!(send("/instances", &[], key).0, 401);
    let (status, listing) = send("/instances", &authorized, key);
    assert_eq!(status, 200);
    assert_eq!(listing["data"]["version"], env!("CARGO_PKG_VERSION"));
    let instances = listing["data"]["instances"].as_array().unwrap();
    assert_eq!(instances.len(), 3);
    assert_eq!(instances[0]["name"], "linux");
    assert_eq!(instances[1]["name"], "linux-copy");
    assert_eq!(instances[1]["version"], "3.2.33-52892");
    assert_eq!(instances[2]["version"], "3.2.34-53000");
    assert_eq!(instances[2]["protocol"]["code"], "53000");

    let (status, named) = send("/instances/linux-next/", &authorized, key);
    assert_eq!(status, 200);
    assert_eq!(
        named["data"]["versions"],
        json!({"com.tencent.test": ["3.2.34-53000"]})
    );
    assert_eq!(named["data"]["protocol"]["version"], "3.2.34");
    assert!(named["data"]["total_requests"].is_u64());
    assert_eq!(send("/instances/missing/", &authorized, key).0, 404);
    for path in ["/health", "/ping", "/ver"] {
        assert_eq!(send(path, &authorized, key).0, 404);
        let named_path = format!("/instances/linux{path}");
        assert_eq!(send(&named_path, &authorized, key).0, 404);
    }
}

#[test]
fn account_policy_applies_to_direct_named_and_selected_qsign_routes() {
    let mut registry = BackendRegistry::new();
    registry
        .register(crate::backend::tests::DummyBackend::new(
            "linux-test",
            crate::backend::Platform::Linux,
            "3.2.33",
            "52892",
            "V1_LNX_NQ_3.2.33_52892_GW_B",
        ))
        .unwrap();
    let policy = ServiceConfig {
        white_list: vec![10, 20],
        black_list: vec![20],
        ..ServiceConfig::default()
    }
    .account_policy();

    for endpoint in [
        "/register",
        "/destroy",
        "/sign",
        "/energy",
        "/custom_energy",
        "/get_byte",
        "/submit",
        "/request_token",
        "/friend_sign",
        "/group_sign",
        "/cmd_whitelist",
        "/est",
        "/lite_sign",
        "/attach",
        "/get_tlv553",
        "/profile",
    ] {
        for (uin, message) in [(20, "Blacklist uin."), (30, "Uin is not in the whitelist.")] {
            for path in [
                format!("{endpoint}?uin={uin}"),
                format!("/instances/linux-test{endpoint}?uin={uin}"),
                format!("{endpoint}?uin={uin}&instance=linux-test"),
            ] {
                let req = make_req("GET", &path, &[], b"");
                let (status, body) = route_request(
                    &req,
                    &registry,
                    "",
                    &policy,
                    &mut access::Context::default(),
                );
                let reply: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(status, 200, "{path}");
                assert_eq!(reply["code"], 1, "{path}");
                assert_eq!(reply["msg"], message, "{path}");
            }
        }
    }
    let json_headers = [("Content-Type", "application/json")];
    let allowed = make_req(
        "POST",
        "/sign?uin=20",
        &json_headers,
        br#"{"uin":10,"cmd":"test","seq":1,"buffer":"00"}"#,
    );
    let (status, body) = route_request(
        &allowed,
        &registry,
        "",
        &policy,
        &mut access::Context::default(),
    );
    assert_eq!(status, 200);
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["code"], 0);

    let denied = make_req(
        "POST",
        "/sign?uin=10",
        &json_headers,
        br#"{"uin":20,"cmd":"test","seq":1,"buffer":"00"}"#,
    );
    let (_, body) = route_request(
        &denied,
        &registry,
        "",
        &policy,
        &mut access::Context::default(),
    );
    let reply: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(reply["code"], 1);
    assert_eq!(reply["msg"], "Blacklist uin.");
    assert_eq!(
        route_request(
            &denied,
            &registry,
            "secret",
            &policy,
            &mut access::Context::default()
        )
        .0,
        401
    );

    for path in ["/", "/instances"] {
        let (status, body) = route_request(
            &make_req("GET", path, &[], b""),
            &registry,
            "",
            &policy,
            &mut access::Context::default(),
        );
        assert_eq!(status, 200);
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["code"], 0);
    }
}

#[test]
fn profile_endpoint_routes_by_platform_version_and_formats_presets() {
    use crate::backend::{
        BackendCapabilities, BackendError, BackendMeta, BackendStats, Platform, SignInput,
        SignOutput,
    };
    use crate::config::{DeviceConfig, ProtocolConfig};

    struct FakeProfileBackend {
        meta: BackendMeta,
        device: Value,
    }
    impl SignBackend for FakeProfileBackend {
        fn meta(&self) -> &BackendMeta {
            &self.meta
        }
        fn device_profile(&self) -> Value {
            self.device.clone()
        }
        fn stats(&self) -> BackendStats {
            BackendStats::default()
        }
        fn inc_requests(&self) {}
        fn sign(&self, _: &SignInput) -> std::result::Result<SignOutput, BackendError> {
            Err(BackendError::Unsupported("sign"))
        }
    }

    let mut reg = BackendRegistry::new();
    reg.register(Arc::new(FakeProfileBackend {
        meta: BackendMeta {
            name: "android-9.5.0".into(),
            platform: Platform::Android,
            engine: "reqsign-rust-native-arm64",
            source: "QQ-9.5.0.apk".into(),
            protocol: ProtocolConfig {
                qua: "V1_AND_SQ_9.5.0_17388_HDBM_T".into(),
                version: "9.5.0".into(),
                code: "17388".into(),
                package_name: "com.tencent.mobileqq".into(),
                fe_version: "6.100.248".into(),
                apk_signature_md5: "A6B745BF24A2C277527716F6F36EB68D".into(),
                cmd_whitelist: vec!["wtlogin.login".into()],
                app_id: 16,
                sub_id: 537_412_625,
                pad_sub_id: 537_412_636,
                sdk_ver: "6.0.0.2591".into(),
                build_time: 1_797_297_446,
                revision: "9.5.0.cd3fdcbd".into(),
            },
            capabilities: BackendCapabilities::android(),
        },
        device: serde_json::to_value(DeviceConfig::default()).unwrap(),
    }))
    .unwrap();
    reg.register(Arc::new(FakeProfileBackend {
        meta: BackendMeta {
            name: "mac-55173".into(),
            platform: Platform::Mac,
            engine: "reqsign-rust-pc-mac-arm64",
            source: "wrapper.node".into(),
            protocol: ProtocolConfig {
                qua: "V1_MAC_NQ_7.0.5_55173_GW_B".into(),
                version: "7.0.5".into(),
                code: "55173".into(),
                package_name: "com.tencent.qq".into(),
                fe_version: "pc-wrapper".into(),
                apk_signature_md5: String::new(),
                cmd_whitelist: Vec::new(),
                app_id: 1_600_001_602,
                sub_id: 537_382_742,
                sdk_ver: "nt.wtlogin.0.0.1".into(),
                ..ProtocolConfig::default()
            },
            capabilities: BackendCapabilities::pc_only(),
        },
        device: json!({"os": "Mac", "kernel": "Darwin", "vendor_os": "macos"}),
    }))
    .unwrap();

    // 1) Android profile with deterministic UIN device fields + all canonical protocol fields
    let req = make_req(
        "GET",
        "/profile?platform=android&version=9.5.0&uin=10001",
        &[],
        b"",
    );
    let (st, body) = route_request(
        &req,
        &reg,
        "",
        &AccountPolicy::default(),
        &mut access::Context::default(),
    );
    assert_eq!(st, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["code"], 0);
    assert_eq!(parsed["data"]["protocol"]["app_id"], 16);
    assert_eq!(parsed["data"]["protocol"]["sub_id"], 537_412_625);
    assert_eq!(parsed["data"]["protocol"]["pad_sub_id"], 537_412_636);
    assert_eq!(parsed["data"]["protocol"]["sdk_ver"], "6.0.0.2591");
    assert_eq!(parsed["data"]["protocol"]["sso_version"], 22);
    assert_eq!(parsed["data"]["protocol"]["main_sig_map"], 16_724_722);
    assert_eq!(parsed["data"]["protocol"]["sub_sig_map"], 66_560);
    assert_eq!(parsed["data"]["protocol"]["misc_bitmap"], 150_470_524);
    assert_eq!(
        parsed["data"]["protocol"]["apk_signature_md5_bytes"]
            .as_array()
            .unwrap()
            .len(),
        16
    );
    assert_eq!(parsed["data"]["device"]["os"], "Android");
    assert_eq!(parsed["data"]["device"]["guid"].as_str().unwrap().len(), 32);
    assert_eq!(
        parsed["data"]["device"]["android_id"]
            .as_str()
            .unwrap()
            .len(),
        16
    );

    // 2) Android Pad sub_type switches sub_id and os directly in the unified payload
    let req_pad = make_req(
        "GET",
        "/profile?platform=android&version=9.5.0&sub_type=pad",
        &[],
        b"",
    );
    let (st, body) = route_request(
        &req_pad,
        &reg,
        "",
        &AccountPolicy::default(),
        &mut access::Context::default(),
    );
    assert_eq!(st, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["data"]["device"]["os"], "ANDROID");
    assert_eq!(parsed["data"]["protocol"]["sub_id"], 537_412_636);

    // 3) Mac profile queried by build code (version=55173)
    let req_mac = make_req(
        "POST",
        "/profile",
        &[("Content-Type", "application/json")],
        br#"{"platform":"mac","version":"55173"}"#,
    );
    let (st, body) = route_request(
        &req_mac,
        &reg,
        "",
        &AccountPolicy::default(),
        &mut access::Context::default(),
    );
    assert_eq!(st, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["data"]["device"]["os"], "Mac");
    assert_eq!(parsed["data"]["protocol"]["app_id"], 1_600_001_602);
    assert_eq!(parsed["data"]["protocol"]["sub_id"], 537_382_742);
    assert_eq!(parsed["data"]["protocol"]["app_client_version"], 55173);
    assert_eq!(parsed["data"]["protocol"]["nt_login_type"], 5);
    assert_eq!(parsed["data"]["protocol"]["sso_version"], 23);

    // 4) Non-matching platform returns error cleanly
    let req_miss = make_req("GET", "/profile?platform=windows&version=9.9.35", &[], b"");
    let (_, body) = route_request(
        &req_miss,
        &reg,
        "",
        &AccountPolicy::default(),
        &mut access::Context::default(),
    );
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_ne!(parsed["code"], 0);
}
