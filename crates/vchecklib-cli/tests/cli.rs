//! The CLI must agree with the SDK: for every manifest case, the JSON it
//! prints carries the expected verdict and checks, and the exit code follows
//! the verdict.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors")
}

fn vchecklib() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vchecklib"))
}

#[test]
fn manifest_cases_through_the_cli() {
    let root = root();
    let manifest: Value = serde_json::from_slice(&std::fs::read(root.join("manifest.json")).unwrap()).unwrap();
    for case in manifest["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        if case["operation"] == "response" {
            // See `responses_through_the_cli`.
            continue;
        }
        let verifying = case["operation"] == "verify";
        let mut command = vchecklib();
        command.arg(if verifying { "verify" } else { "inspect" });
        command.arg(root.join(case["file"].as_str().unwrap())).arg("--json");
        command.arg("--now").arg(manifest["now"].as_str().unwrap());
        if verifying {
            // `verify` takes its trust from trust packs alone.
            verify_arguments(&mut command, &root, case);
        } else {
            for key in case["knownKeys"].as_array().into_iter().flatten() {
                command.arg("--key").arg(root.join(key.as_str().unwrap()));
            }
            for file in case["trustRoots"].as_array().into_iter().flatten() {
                command.arg("--trust-root").arg(root.join(file.as_str().unwrap()));
            }
        }
        if let Some(expected) = case.get("presentation") {
            for (flag, member) in [("--nonce", "nonce"), ("--audience", "audience")] {
                if let Some(value) = expected[member].as_str() {
                    command.arg(flag).arg(value);
                }
            }
            if let Some(max_age) = expected["maxAge"].as_u64() {
                command.arg("--max-age").arg(max_age.to_string());
            }
            if let Some(file) = expected["sessionTranscript"].as_str() {
                command.arg("--session-transcript").arg(root.join(file));
            }
        }
        let output = command.output().unwrap();
        let without_trust = case["trustPacks"].as_array().is_none_or(Vec::is_empty)
            && case["localTrust"].as_array().is_none_or(Vec::is_empty);
        if verifying && without_trust {
            // The SDK reports TRUST_STORE_REQUIRED; the CLI refuses to start.
            assert_eq!(output.status.code(), Some(4), "{id}");
            continue;
        }
        let report: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("{id}: stdout is not JSON ({e}): {}", String::from_utf8_lossy(&output.stderr)));
        let expect = &case["expect"];
        assert_eq!(report["verdict"], expect["verdict"], "{id}");
        assert_eq!(report["schemaVersion"], 1, "{id}");
        let expected_exit = match expect["verdict"].as_str().unwrap() {
            "inspected" if !verifying => 0,
            "accepted" if verifying => 0,
            "incomplete" if verifying => 2,
            "rejected" => 1,
            "unsupported" => 3,
            other => panic!("{id}: unexpected verdict {other}"),
        };
        assert_eq!(output.status.code(), Some(expected_exit), "{id}");
        for (check_id, expected) in expect["checks"].as_object().into_iter().flatten() {
            let check = report["checks"].as_array().unwrap().iter().find(|c| c["id"] == check_id.as_str()).unwrap();
            assert_eq!(check["state"], expected[0], "{id} {check_id}");
            assert_eq!(check["code"], expected[1], "{id} {check_id}");
        }
    }
}

fn verify_arguments(command: &mut Command, root: &Path, case: &Value) {
    let policy = &case["policy"];
    command.arg("--policy").arg(policy["id"].as_str().unwrap());
    if let Some(institution) = policy["institution"].as_str() {
        command.arg("--institution").arg(institution);
    }
    if policy["allowStatic"] == true {
        command.arg("--allow-static");
    }
    if let Some(seconds) = policy["statusMaxAge"].as_u64() {
        command.arg("--status-max-age").arg(seconds.to_string());
    }
    if case["humanCheckConfirmed"] == true {
        command.arg("--human-check-confirmed");
    }
    for pack in case["trustPacks"].as_array().into_iter().flatten() {
        command.arg("--trust-pack").arg(root.join(pack["file"].as_str().unwrap()));
        for key in pack["keys"].as_array().into_iter().flatten() {
            command.arg("--pack-key").arg(root.join(key.as_str().unwrap()));
        }
        if let Some(version) = pack["minVersion"].as_u64() {
            command.arg("--min-pack-version").arg(version.to_string());
        }
    }
    for file in case["localTrust"].as_array().into_iter().flatten() {
        command.arg("--local-trust").arg(root.join(file.as_str().unwrap()));
    }
    for resource in case["resources"].as_array().into_iter().flatten() {
        let file = root.join(resource["file"].as_str().unwrap());
        command.arg("--resource-age").arg(resource["age"].to_string());
        command.arg("--resource").arg(format!("{}={}", resource["url"].as_str().unwrap(), file.display()));
    }
}

/// Trust packs that do not load are usage errors, with the reason on stderr.
#[test]
fn verify_errors_and_human_output() {
    let root = root();
    let manifest: Value = serde_json::from_slice(&std::fs::read(root.join("manifest.json")).unwrap()).unwrap();
    for case in manifest["trustPackErrors"].as_array().unwrap() {
        let mut command = vchecklib();
        command.args(["verify", "--policy", "student.eligibility", "--trust-pack"]);
        command.arg(root.join(case["file"].as_str().unwrap()));
        let keys = case["keys"].as_array().unwrap();
        // The CLI wants a signer key before it reads the pack at all.
        for key in keys.iter().chain(keys.is_empty().then_some(&Value::Null)) {
            command.arg("--pack-key").arg(root.join(key.as_str().unwrap_or("keys/other-jwk.json")));
        }
        if let Some(version) = case["minVersion"].as_u64() {
            command.arg("--min-pack-version").arg(version.to_string());
        }
        let output = command.arg(root.join("verify/student.sdjwt")).output().unwrap();
        assert_eq!(output.status.code(), Some(4), "{}", case["id"]);
        assert!(output.stdout.is_empty(), "{}: a report was printed", case["id"]);
    }

    let verify = |file: &str, extra: &[&str]| {
        let mut command = vchecklib();
        command.args(["verify", "--now", "2026-12-26T00:00:00Z", "--policy", "student.eligibility"]);
        command.arg("--trust-pack").arg(root.join("trust/students.pack.jwt"));
        command.arg("--pack-key").arg(root.join("keys/pack-signer-jwk.json"));
        command.args(["--nonce", "n-0S6_WzA2Mj", "--audience", "https://verifier.example.org"]);
        let output = command.args(extra).arg(root.join(file)).output().unwrap();
        (output.status.code().unwrap(), String::from_utf8(output.stdout).unwrap())
    };
    let (code, text) = verify("verify/student.sdjwt", &[]);
    assert_eq!(code, 0, "{text}");
    assert!(text.starts_with("ACCEPTED"), "{text}");
    assert!(text.contains("policy      student.eligibility (version 1)"), "{text}");
    assert!(text.contains("\"Example University (registered)\" [trusted_registry]"), "{text}");
    assert!(text.contains("studentEligibility = true (from student_eligibility)"), "{text}");

    // The CLI never fetches: it says which status list it needs.
    let (code, text) = verify("verify/status-valid.sdjwt", &[]);
    assert_eq!(code, 2, "{text}");
    assert!(text.starts_with("INCOMPLETE"), "{text}");
    assert!(text.contains("needs       --resource https://issuer.example.edu/statuslists/1=<FILE>"), "{text}");
    let list = format!("https://issuer.example.edu/statuslists/1={}", root.join("status/list-1.jwt").display());
    assert_eq!(verify("verify/status-valid.sdjwt", &["--resource", &list]).0, 0);
    assert_eq!(verify("verify/status-revoked.sdjwt", &["--resource", &list]).0, 1);
    // The age applies to the resources that follow it.
    assert_eq!(verify("verify/status-valid.sdjwt", &["--resource", &list, "--resource-age", "90000"]).0, 0);
    assert_eq!(verify("verify/status-valid.sdjwt", &["--resource-age", "90000", "--resource", &list]).0, 2);
    assert_eq!(verify("verify/student.sdjwt", &["--min-pack-version", "8"]).0, 4);

    // Options of the other command, and incomplete policies, are usage errors.
    for extra in [
        &["--key", "x"][..],
        &["--trust-root", "x"],
        &["--require-signature"],
        &["--institution", "example-university"],
        &["--resource", "no-equals-sign"],
        &["--policy", "student.institution"],
        &["--policy", "student.unknown"],
    ] {
        assert_eq!(verify("verify/student.sdjwt", extra).0, 4, "{extra:?}");
    }
    let no_policy = vchecklib().args(["verify"]).arg(root.join("verify/student.sdjwt")).output().unwrap();
    assert_eq!(no_policy.status.code(), Some(4));
    let inspect_with_pack =
        vchecklib().args(["inspect", "--trust-pack", "x"]).arg(root.join("verify/student.sdjwt")).output().unwrap();
    assert_eq!(inspect_with_pack.status.code(), Some(4));
}

/// `--require-signature` turns "nothing failed" into success only when an
/// issuer signature was verified with a key the caller vouches for.
#[test]
fn require_signature() {
    let root = root();
    let run = |file: &str, extra: &[&str]| {
        let mut command = vchecklib();
        command.args(["inspect", "--json", "--now", "2026-12-26T00:00:00Z", "--require-signature"]);
        for pair in extra.chunks(2) {
            command.arg(pair[0]).arg(root.join(pair[1]));
        }
        let output = command.arg(root.join(file)).output().unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code().unwrap(), report["verdict"].as_str().unwrap().to_string())
    };
    let inspected = |code| (code, "inspected".to_string());
    let jwks = ["--key", "keys/issuer-jwks.json"];
    // No key at all, a self-brought certificate, a DID key: not enough.
    assert_eq!(run("fixtures/student-id.sdjwt", &[]), inspected(2));
    assert_eq!(run("fixtures/student-id-x5c.sdjwt", &[]), inspected(2));
    assert_eq!(run("fixtures/student-id-di.json", &[]), inspected(2));
    assert_eq!(
        run("fixtures/student-id-signer-chain.cbor", &["--trust-root", "keys/impostor-root-ca.der"]),
        inspected(2)
    );
    // A caller-supplied key, a chain to a trust anchor.
    assert_eq!(run("fixtures/student-id.sdjwt", &jwks), inspected(0));
    assert_eq!(run("fixtures/student-id-signer-chain.cbor", &["--trust-root", "keys/root-ca.der"]), inspected(0));
    // Presentations: every credential inside counts.
    assert_eq!(run("fixtures/student-presentation-vp11.jwt", &[]), inspected(2));
    assert_eq!(run("fixtures/student-presentation-vp11-sdjwt.jwt", &jwks), inspected(0));
    assert_eq!(run("fixtures/student-presentation-vp11-two-sdjwt.jwt", &jwks), inspected(0));
    assert_eq!(run("fixtures/student-presentation-vp11-two-sdjwt.jwt", &[]), inspected(2));
    assert_eq!(run("fixtures/student-presentation-vp11-sdjwt-di.jwt", &jwks), inspected(2));
    assert_eq!(run("fixtures/student-presentation-vp11-di-sdjwt.jwt", &jwks), inspected(2));
    assert_eq!(run("fixtures/student-presentation-vp11-empty.jwt", &jwks), inspected(2));
    // Failures and unsupported input keep their own exit codes.
    assert_eq!(run("invalid/sdjwt-expired.sdjwt", &jwks), (1, "rejected".to_string()));
    assert_eq!(run("invalid/sdjwt-legacy-typ.sdjwt", &jwks), (3, "unsupported".to_string()));
}

#[test]
fn human_output_and_errors() {
    let root = root();
    let output = vchecklib()
        .args(["inspect", "--now", "2026-12-26T00:00:00Z"])
        .arg(root.join("fixtures/student-id-x5c.sdjwt"))
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.starts_with("INSPECTED"), "{text}");
    assert!(text.contains("issuer_signature") && text.contains("SIGNATURE_VALID"), "{text}");
    assert!(text.contains("the certificate chain was not validated"), "{text}");
    assert!(text.contains("[verified] student_eligibility = true"), "{text}");

    let missing = vchecklib().args(["inspect", "/nonexistent/credential"]).output().unwrap();
    assert_eq!(missing.status.code(), Some(4));
    // An option that lacks its value must not swallow the next option.
    let swallowed = vchecklib()
        .args(["inspect", "--nonce", "--require-signature"])
        .arg(root.join("fixtures/student-id.sdjwt"))
        .output()
        .unwrap();
    assert_eq!(swallowed.status.code(), Some(4));
    let usage = vchecklib().args(["inspect"]).output().unwrap();
    assert_eq!(usage.status.code(), Some(4));
    let unknown = vchecklib().args(["frobnicate"]).output().unwrap();
    assert_eq!(unknown.status.code(), Some(4));
    let formats = vchecklib().arg("formats").output().unwrap();
    let listed = String::from_utf8(formats.stdout).unwrap();
    for format in ["sd-jwt", "jwt-vc", "w3c-di", "mdoc"] {
        assert!(listed.lines().any(|l| l == format), "{listed}");
    }
}

#[test]
fn reads_standard_input() {
    use std::io::Write;
    use std::process::Stdio;
    let credential = std::fs::read(root().join("fixtures/student-id-vc11.jwt")).unwrap();
    let mut child = vchecklib()
        .args(["inspect", "-", "--json", "--now", "1798243200"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&credential).unwrap();
    let output = child.wait_with_output().unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["format"], "jwt_vc_json");
    assert_eq!(report["signature"]["keySource"], "did_key");
}

/// Base64url without padding; enough for the JSON parts of the fixtures.
fn b64url(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut bits, mut count) = (0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => continue,
        };
        bits = (bits << 6) | u32::from(v);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

/// The payload of a compact JWS.
fn jws_payload(jws: &str) -> Value {
    serde_json::from_slice(&b64url(jws.split('.').nth(1).unwrap_or(""))).unwrap_or(Value::Null)
}

/// Every string below `value` whose key is one of `keys`.
fn strings_at(value: &Value, keys: &[&str], out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if keys.contains(&key.as_str()) {
                    match child {
                        Value::String(s) => out.push(s.clone()),
                        Value::Array(items) => out.extend(items.iter().filter_map(Value::as_str).map(str::to_string)),
                        _ => {}
                    }
                }
                strings_at(child, keys, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| strings_at(item, keys, out)),
        _ => {}
    }
}

/// Everything a `verify` report or the CLI output must not repeat, read from
/// the fixtures themselves: raw segments of the credential, the trust pack
/// and the status list, digests of undisclosed claims, the holder's and the
/// registered public keys, the pack signer's key, the bits of the status
/// list, and the session values.
fn must_not_appear(root: &Path, credential: &str) -> Vec<(&'static str, String)> {
    let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap().trim().to_string();
    let pack = read("trust/students.pack.jwt");
    let list = read("status/list-1.jwt");
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for (what, source) in [("credential", credential), ("trust pack", pack.as_str()), ("status list", list.as_str())] {
        out.extend(source.split(['.', '~']).filter(|part| part.len() > 16).map(|part| (what, part.to_string())));
    }
    let mut found = Vec::new();
    let parts: Vec<&str> = credential.trim().split('~').collect();
    let payload = jws_payload(parts[0]);
    // Digests of claims that were not disclosed, and the holder's key.
    strings_at(&payload, &["_sd"], &mut found);
    strings_at(&payload["cnf"], &["x", "y"], &mut found);
    if let Some(key_binding) = parts.last().filter(|part| part.contains('.')) {
        strings_at(&jws_payload(key_binding), &["sd_hash", "nonce"], &mut found);
    }
    assert!(found.len() >= 3, "the credential fixture has no digests or holder key to look for");
    out.extend(found.drain(..).map(|s| ("credential content", s)));
    strings_at(&jws_payload(&pack), &["x", "y", "certificates"], &mut found);
    let signer: Value = serde_json::from_str(&read("keys/pack-signer-jwk.json")).unwrap();
    strings_at(&signer, &["x", "y"], &mut found);
    assert!(found.len() >= 4, "the trust pack fixture has no key material to look for");
    out.extend(found.drain(..).map(|s| ("trust pack key material", s)));
    strings_at(&jws_payload(&list), &["lst"], &mut found);
    assert_eq!(found.len(), 1, "the status list fixture has no bit string");
    out.extend(found.drain(..).map(|s| ("status list bits", s)));
    out.push(("nonce", "n-0S6_WzA2Mj".to_string()));
    out.push(("audience", "verifier.example.org".to_string()));
    out.push(("undisclosed claim", "S-2026-00042".to_string()));
    out
}

/// Neither output stream of `verify` repeats the credential, the trust pack,
/// the status list, key material or the session values — when it accepts,
/// rejects, cannot decide, or fails to start.
#[test]
fn verify_output_is_data_minimal() {
    let root = root();
    let list = format!("https://issuer.example.edu/statuslists/1={}", root.join("status/list-1.jwt").display());
    let pack_key = root.join("keys/pack-signer-jwk.json");
    let other_key = root.join("keys/other-jwk.json");
    let name = "山田 花子";
    // file, exit code, nonce, pack key, text the human output must contain
    let cases = [
        ("verify/student.sdjwt", 0, "n-0S6_WzA2Mj", &pack_key, "ACCEPTED"),
        ("verify/status-valid.sdjwt", 0, "n-0S6_WzA2Mj", &pack_key, "STATUS_VALID"),
        ("verify/status-revoked.sdjwt", 1, "n-0S6_WzA2Mj", &pack_key, "STATUS_REVOKED"),
        ("verify/forged.sdjwt", 1, "n-0S6_WzA2Mj", &pack_key, "SIGNATURE_INVALID"),
        // The expected nonce differs from the one in the holder proof.
        ("verify/student.sdjwt", 1, "another-nonce-4711", &pack_key, "NONCE_MISMATCH"),
        ("verify/unregistered-issuer.sdjwt", 2, "n-0S6_WzA2Mj", &pack_key, "ISSUER_NOT_TRUSTED"),
        // The trust pack does not load: an error, not a report.
        ("verify/student.sdjwt", 4, "n-0S6_WzA2Mj", &other_key, ""),
    ];
    for (file, code, nonce, key, expected) in cases {
        let credential = std::fs::read_to_string(root.join(file)).unwrap();
        for json in [true, false] {
            let mut command = vchecklib();
            command.args(["verify", "--now", "2026-12-26T00:00:00Z", "--policy", "student.eligibility"]);
            command.arg("--trust-pack").arg(root.join("trust/students.pack.jwt"));
            command.arg("--pack-key").arg(key);
            command.args(["--nonce", nonce, "--audience", "https://verifier.example.org"]);
            command.args(["--resource-age", "60", "--resource", &list]);
            if json {
                command.arg("--json");
            }
            let output = command.arg(root.join(file)).output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout).to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let case = format!("{file} (exit {code}, json {json})");
            assert_eq!(output.status.code(), Some(code), "{case}");

            if code == 4 {
                assert!(stdout.is_empty(), "{case}: a failed start prints no report");
                assert!(stderr.starts_with("error: "), "{case}");
            } else {
                assert!(stderr.is_empty(), "{case}: a report goes to standard output only: {stderr}");
                if json {
                    let report: Value = serde_json::from_str(&stdout).expect("the JSON output is a report");
                    assert_eq!(report["schemaVersion"], 1, "{case}");
                    assert!(stdout.to_uppercase().contains(expected), "{case}");
                } else {
                    assert!(stdout.contains("checks\n") && stdout.contains(expected), "{case}");
                }
            }

            let mut secrets = must_not_appear(&root, &credential);
            secrets.push(("expected nonce", nonce.to_string()));
            for (stream, printed) in [("stdout", &stdout), ("stderr", &stderr)] {
                for (what, secret) in &secrets {
                    assert!(!printed.contains(secret.as_str()), "{case}: {stream} contains {what}: {secret}");
                }
            }
            // Personal data never reaches the error stream, and in the
            // human output only the attribute and claim lines carry it.
            assert!(!stderr.contains(name), "{case}: stderr contains a claim value");
            if !json {
                for line in stdout.lines().filter(|line| line.contains(name)) {
                    let line = line.trim_start();
                    assert!(
                        line.starts_with("fullName = ") || line.starts_with("[verified] full_name = "),
                        "{case}: {line}"
                    );
                }
            }
        }
    }
}

/// A private directory for the transaction files of one test.
fn scratch(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("vchecklib-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

/// OpenID4VP responses of the manifest through `vchecklib response`, each
/// with its own copy of the transaction file.
#[test]
fn responses_through_the_cli() {
    let root = root();
    let directory = scratch("responses");
    let manifest: Value = serde_json::from_slice(&std::fs::read(root.join("manifest.json")).unwrap()).unwrap();
    let mut count = 0;
    for case in manifest["cases"].as_array().unwrap().iter().filter(|case| case["operation"] == "response") {
        let id = case["id"].as_str().unwrap();
        count += 1;
        let transaction = directory.join(format!("{id}.json"));
        std::fs::copy(root.join(case["transaction"].as_str().unwrap()), &transaction).unwrap();
        let run = || {
            let mut command = vchecklib();
            command.arg("response").arg(root.join(case["file"].as_str().unwrap())).arg("--json");
            command.arg("--transaction").arg(&transaction);
            command.arg("--now").arg(manifest["now"].as_str().unwrap());
            verify_arguments(&mut command, &root, case);
            command.output().unwrap()
        };
        let output = run();
        let report: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("{id}: stdout is not JSON ({e}): {}", String::from_utf8_lossy(&output.stderr)));
        let expect = &case["expect"];
        assert_eq!(report["verdict"], expect["verdict"], "{id}");
        assert_eq!(report["code"], expect["code"], "{id}");
        assert_eq!(report["kind"], "openid4vp_response", "{id}");
        let exit = match expect["verdict"].as_str().unwrap() {
            "accepted" => 0,
            "rejected" => 1,
            "incomplete" => 2,
            _ => 3,
        };
        assert_eq!(output.status.code(), Some(exit), "{id}");
        let credentials = report["credentials"].as_array().unwrap();
        let expected = expect["credentials"].as_array().unwrap();
        assert_eq!(credentials.len(), expected.len(), "{id}");
        for (got, want) in credentials.iter().zip(expected) {
            assert_eq!((&got["queryId"], &got["index"]), (&want["queryId"], &want["index"]), "{id}");
            assert_eq!(got["report"]["verdict"], want["verdict"], "{id}");
            assert_eq!(got["query"]["code"], want["query"], "{id}");
            for (check_id, pair) in want["checks"].as_object().unwrap() {
                let checks = got["report"]["checks"].as_array().unwrap();
                let check = checks.iter().find(|c| c["id"] == check_id.as_str()).unwrap();
                assert_eq!((&check["state"], &check["code"]), (&pair[0], &pair[1]), "{id} {check_id}");
            }
        }
        // The file records that the transaction was used, and the same
        // response is then a replay.
        let stored: Value = serde_json::from_slice(&std::fs::read(&transaction).unwrap()).unwrap();
        assert_eq!(stored["used"], expect["transactionUsed"], "{id}");
        if stored["used"] == true {
            let again = run();
            let report: Value = serde_json::from_slice(&again.stdout).unwrap();
            assert_eq!(report["code"], "TRANSACTION_ALREADY_USED", "{id}");
            assert_eq!(again.status.code(), Some(1), "{id}");
        }
    }
    assert!(count >= 30);
    let _ = std::fs::remove_dir_all(&directory);
}

/// `request` writes a transaction and prints the request; `response` answers
/// it once.
#[test]
fn request_and_response() {
    let root = root();
    let directory = scratch("request");
    let transaction = directory.join("transaction.json");
    let request = |extra: &[&str]| {
        let mut command = vchecklib();
        command.args(["request", "--policy", "student.eligibility", "--now", "2026-12-25T23:59:00Z"]);
        command.arg("--trust-pack").arg(root.join("trust/students.pack.jwt"));
        command.arg("--pack-key").arg(root.join("keys/pack-signer-jwk.json"));
        command.arg("--transaction").arg(&transaction);
        command.args(["--response-uri", "https://verifier.example.org/response"]);
        command.args(extra).output().unwrap()
    };
    let client = ["--client-id", "redirect_uri:https://verifier.example.org/response"];

    // Usage errors: nothing is written.
    assert_eq!(request(&["--client-id", "redirect_uri:https://other.example/cb"]).status.code(), Some(4));
    assert_eq!(request(&["--signing-key", "key.pem"]).status.code(), Some(4), "a key without its certificate");
    assert_eq!(request(&["--request-object", "object.jwt"]).status.code(), Some(4));
    assert_eq!(request(&[client[0], client[1], "--nonce", "short"]).status.code(), Some(4));
    assert_eq!(request(&[client[0], client[1], "--audience", "x"]).status.code(), Some(4));
    assert!(!transaction.exists());

    // By default: the client identifier follows from the response URI, nonce
    // and state are random, and the response is to be encrypted to a key
    // that is in the transaction and nowhere in the output.
    let output = request(&["--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    let stored: Value = serde_json::from_slice(&std::fs::read(&transaction).unwrap()).unwrap();
    assert_eq!(printed["request"]["client_id"], "redirect_uri:https://verifier.example.org/response");
    assert_eq!(printed["request"]["response_mode"], "direct_post.jwt");
    assert_eq!(printed["responseEncrypted"], true);
    let private_key = stored["responseEncryptionKey"]["d"].as_str().unwrap();
    assert!(!String::from_utf8_lossy(&output.stdout).contains(private_key));
    assert_eq!(printed["request"]["client_metadata"]["jwks"]["keys"][0]["x"], stored["responseEncryptionKey"]["x"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&transaction).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "only the owner reads the transaction");
    }
    assert_eq!(printed["request"]["nonce"], stored["nonce"]);
    assert_eq!(stored["nonce"].as_str().unwrap().len(), 48);
    assert_eq!(stored["used"], false);
    assert_eq!(printed["expiresAt"], "2026-12-26T00:04:00Z");
    let golden: Value =
        serde_json::from_slice(&std::fs::read(root.join("openid4vp/query-eligibility.json")).unwrap()).unwrap();
    assert_eq!(printed["request"]["dcql_query"], golden);
    assert!(printed["requestUrl"].as_str().unwrap().starts_with("openid4vp://?client_id=redirect_uri%3A"));
    // An existing transaction is never overwritten.
    assert_eq!(request(&client).status.code(), Some(4));

    // An issuer registered by certificate alone is named by the key
    // identifier of its authority, unless that is switched off.
    let college = ["--policy", "student.institution", "--institution", "shared-root-college", "--json"];
    for (extra, named) in [(&[][..], true), (&["--no-trusted-authorities"][..], false)] {
        std::fs::remove_file(&transaction).unwrap();
        let output = request(&[&college[..], extra].concat());
        assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
        let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
        let authorities = &printed["request"]["dcql_query"]["credentials"][0]["trusted_authorities"];
        assert_eq!(authorities.is_array(), named, "{authorities}");
        if named {
            let golden: Value =
                serde_json::from_slice(&std::fs::read(root.join("openid4vp/query-authority.json")).unwrap()).unwrap();
            assert_eq!(printed["request"]["dcql_query"], golden);
        }
    }

    // A signed request, as HAIP wallets require: the URL points at the
    // request object, which the command signs.
    std::fs::remove_file(&transaction).unwrap();
    let short =
        ["--endpoint", "https://wallet.example/authorize", "--request-uri", "https://verifier.example.org/request/1"];
    let output = request(&short);
    assert_eq!(output.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&output.stderr).contains("request signer"));
    let output = request(&["--client-id", "x509_san_dns:verifier.example.org"]);
    assert_eq!(output.status.code(), Some(4), "a signed prefix without a signing key");
    assert!(!transaction.exists());
    let key = root.join("keys/verifier-es256.pem");
    let chain = root.join("keys/verifier-chain.pem");
    let signing = ["--signing-key", key.to_str().unwrap(), "--certificate", chain.to_str().unwrap()];
    let output = request(&signing);
    assert_eq!(output.status.code(), Some(4), "a signed request needs a request URI");
    assert!(String::from_utf8_lossy(&output.stderr).contains("request_uri"));
    let holder = root.join("keys/holder-es256.pem");
    let mismatched = request(&["--signing-key", holder.to_str().unwrap(), signing[2], signing[3], short[2], short[3]]);
    assert_eq!(mismatched.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&mismatched.stderr).contains("does not belong"));
    assert!(!transaction.exists());

    // A signing key with a request that cannot be signed is a mistake, not an unsigned request.
    let unsigned = request(&[signing[0], signing[1], signing[2], signing[3], client[0], client[1]]);
    assert_eq!(unsigned.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&unsigned.stderr).contains("cannot be signed"));
    assert!(!transaction.exists());
    let client_id = std::fs::read_to_string(root.join("keys/verifier-client-id.txt")).unwrap();
    let output = request(&[signing[0], signing[1], signing[2], signing[3], short[0], short[1], short[2], short[3]]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
    let expected_url = format!(
        "request     https://wallet.example/authorize?client_id={}&request_uri=https%3A%2F%2Fverifier.example.org%2Frequest%2F1\n",
        client_id.trim().replace(':', "%3A")
    );
    assert!(text.contains(&expected_url), "{text}");
    assert!(text.contains("keep it private"), "{text}");
    let object = text.lines().find_map(|line| line.strip_prefix("object      ")).unwrap();
    assert_eq!(object.split('.').count(), 3, "{text}");
    assert!(object.starts_with("eyJ"), "{text}");
    assert!(text.contains("application/oauth-authz-req+jwt"), "{text}");
    // Written to a file instead, ready to be served.
    std::fs::remove_file(&transaction).unwrap();
    let object_file = directory.join("request.jwt");
    let output = request(&[
        signing[0],
        signing[1],
        signing[2],
        signing[3],
        short[2],
        short[3],
        "--json",
        "--request-object",
        object_file.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    let written = std::fs::read_to_string(&object_file).unwrap();
    assert_eq!(printed["requestObject"], written, "the file is the JWS and nothing else");
    assert_eq!(printed["request"]["client_id"], client_id.trim());
    std::fs::remove_file(&object_file).unwrap();

    // The values of the fixtures, and the human output.
    std::fs::remove_file(&transaction).unwrap();
    // The fixture answered below is not encrypted.
    let fixed = ["--no-encryption", "--nonce", "n-0S6_WzA2Mj-openid4vp-1", "--state", "state-7f3a9c2e4b1d8a60"];
    assert_eq!(request(&fixed).status.code(), Some(0));

    let response = |extra: &[&str]| {
        let mut command = vchecklib();
        command.args(["response", "--policy", "student.eligibility", "--now", "2026-12-26T00:00:00Z"]);
        command.arg("--trust-pack").arg(root.join("trust/students.pack.jwt"));
        command.arg("--pack-key").arg(root.join("keys/pack-signer-jwk.json"));
        command.arg("--transaction").arg(&transaction);
        command.arg(root.join("openid4vp/response-sdjwt.txt"));
        command.args(extra).output().unwrap()
    };
    // Session values cannot be overridden from the command line.
    assert_eq!(response(&["--nonce", "n-0S6_WzA2Mj-openid4vp-1"]).status.code(), Some(4));
    let first = response(&[]);
    let text = String::from_utf8(first.stdout).unwrap();
    assert_eq!(first.status.code(), Some(0), "{text}");
    assert!(text.starts_with("ACCEPTED - the response answers the request"), "{text}");
    assert!(text.contains("response    RESPONSE_SATISFIES_REQUEST"), "{text}");
    assert!(text.contains("credential  student_0 #0"), "{text}");
    assert!(text.contains("DCQL_MATCH"), "{text}");
    assert!(!text.contains("n-0S6_WzA2Mj-openid4vp-1"), "the nonce is not printed");
    let second = response(&[]);
    assert_eq!(second.status.code(), Some(1));
    assert!(String::from_utf8(second.stdout).unwrap().contains("TRANSACTION_ALREADY_USED"));

    // Responses that arrive together: one is evaluated, the others are replays.
    // Before them, responses that do not belong to the transaction: they
    // leave the file as it is.
    std::fs::remove_file(&transaction).unwrap();
    assert_eq!(request(&fixed).status.code(), Some(0));
    let before = std::fs::read(&transaction).unwrap();
    let stray = |file: &str| {
        let mut command = vchecklib();
        command.args(["response", "--policy", "student.eligibility", "--now", "2026-12-26T00:00:00Z"]);
        command.arg("--trust-pack").arg(root.join("trust/students.pack.jwt"));
        command.arg("--pack-key").arg(root.join("keys/pack-signer-jwk.json"));
        command.arg("--transaction").arg(&transaction);
        command.arg(root.join(file)).output().unwrap()
    };
    let other_state = stray("openid4vp/response-other-state.txt");
    assert!(String::from_utf8_lossy(&other_state.stdout).contains("RESPONSE_STATE_MISMATCH"));
    let undecryptable = stray("openid4vp/response-encrypted-sdjwt.txt");
    assert!(String::from_utf8_lossy(&undecryptable.stdout).contains("RESPONSE_DECRYPTION_FAILED"));
    assert_eq!(std::fs::read(&transaction).unwrap(), before);
    let racing: Vec<_> = (0..8)
        .map(|_| {
            let mut command = vchecklib();
            command.args(["response", "--policy", "student.eligibility", "--now", "2026-12-26T00:00:00Z"]);
            command.arg("--trust-pack").arg(root.join("trust/students.pack.jwt"));
            command.arg("--pack-key").arg(root.join("keys/pack-signer-jwk.json"));
            command.arg("--transaction").arg(&transaction);
            command.arg(root.join("openid4vp/response-sdjwt.txt"));
            command.stdout(std::process::Stdio::piped()).spawn().unwrap()
        })
        .collect();
    let mut codes: Vec<i32> =
        racing.into_iter().map(|child| child.wait_with_output().unwrap().status.code().unwrap()).collect();
    codes.sort_unstable();
    assert_eq!(codes, [0, 1, 1, 1, 1, 1, 1, 1], "exactly one of the concurrent responses is accepted");
    let stored: Value = serde_json::from_slice(&std::fs::read(&transaction).unwrap()).unwrap();
    assert_eq!(stored["used"], true);
    let left: Vec<_> = std::fs::read_dir(&directory).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(left.len(), 2, "the transaction and its lock file, no temporary files: {left:?}");

    // A missing or damaged transaction is an error, not a verdict.
    std::fs::write(&transaction, "{}").unwrap();
    assert_eq!(response(&[]).status.code(), Some(4));
    std::fs::remove_file(&transaction).unwrap();
    assert_eq!(response(&[]).status.code(), Some(4));
    let _ = std::fs::remove_dir_all(&directory);
}
