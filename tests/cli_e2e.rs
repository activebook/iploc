use assert_cmd::Command;
use predicates::prelude::*;

fn iploc_cmd() -> Command {
    Command::cargo_bin("iploc").unwrap()
}

#[test]
fn list_providers_prints_all_and_exits_zero() {
    iploc_cmd()
        .arg("--list-providers")
        .assert()
        .success()
        .stdout(predicate::str::contains("ip-api"))
        .stdout(predicate::str::contains("ipguide"))
        .stdout(predicate::str::contains("iplocate"))
        .stdout(predicate::str::contains("ipgeolocation"))
        .stdout(predicate::str::contains("ipapiis"))
        .stdout(predicate::str::contains("ip9"))
        .stdout(predicate::str::contains("ipinfo"))
        .stdout(predicate::str::contains("ip2location"));
}

#[test]
fn conflicting_flags_exit_two() {
    iploc_cmd().args(["--short", "--json"]).assert().code(2);

    iploc_cmd().args(["-4", "-6"]).assert().code(2);

    iploc_cmd()
        .args(["--providers", "nonexistent_provider"])
        .assert()
        .code(2);

    iploc_cmd().args(["https://example.com"]).assert().code(2);

    iploc_cmd().args(["--deep", "--no-verify"]).assert().code(2);
}

#[test]
fn private_and_cgnat_ips_work_offline_across_formats() {
    iploc_cmd()
        .args(["192.168.1.10"])
        .env("NO_COLOR", "1")
        .assert()
        .success()
        .stdout(predicate::str::contains("PRIVATE_RFC1918"))
        .stdout(predicate::str::contains("RFC 1918"));

    iploc_cmd()
        .args(["--short", "100.64.0.1"])
        .assert()
        .success()
        .stdout(predicate::str::contains("100.64.0.1  CGNAT_RFC6598"));

    let assert = iploc_cmd()
        .args(["--json", "192.168.1.10"])
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    assert!(!stdout.contains('\x1b'));
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["results"][0]["classification"], "private_rfc1918");
    assert_eq!(parsed["results"][0]["consensus"]["status"], "non_public");
}

#[test]
fn reads_targets_from_stdin() {
    iploc_cmd()
        .args(["--short", "-"])
        .write_stdin("# comment line\n192.168.1.1\n10.0.0.1\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("192.168.1.1"))
        .stdout(predicate::str::contains("10.0.0.1"));
}

#[test]
#[ignore = "hits live external APIs; run with cargo test -- --ignored"]
fn live_smoke_test_conflicting_ip_auto_verify() {
    let assert = iploc_cmd()
        .args(["--json", "108.165.201.139"])
        .assert()
        .success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["results"][0]["ip"], "108.165.201.139");
    assert_eq!(
        parsed["results"][0]["deep"]["verdict"]["country_code"],
        "JP"
    );
}
