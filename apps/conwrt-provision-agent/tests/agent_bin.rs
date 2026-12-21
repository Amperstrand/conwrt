//! Binary integration tests for `conwrt-provision-agent`: the real
//! binary, `--once`, against a real in-process serving store — the
//! same lifecycle the crate's core tests pin, but through argv, exit
//! codes and the state file the init.d service will drive.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use conwrt_provision::agent::Ack;
use conwrt_provision::envelope::{Envelope, Payload, PayloadCheck};
use conwrt_provision::keys::{device_key, fleet_public_hex, hex};
use conwrt_provision::server::{Store, serve_background};

const MAC: &str = "aabbccddeeff";
const FLEET_SALT: &str = "bin-test-fleet-salt";
/// A TEST-ONLY fleet signing seed (never a real key).
const FLEET_SEED: [u8; 32] = [5u8; 32];

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("conwrt-provagent-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn agent_config(dir: &Path) {
    let key = device_key(MAC, FLEET_SALT).expect("device key");
    fs::write(dir.join("device.key"), hex(&key)).expect("key file");
    fs::write(dir.join("fleet.pub"), fleet_public_hex(&FLEET_SEED)).expect("pub file");
}

fn payload(epoch: u64, uci: &str, ssid: &str) -> Payload {
    Payload {
        profile_id: "profile.v1:bin".into(),
        model_id: "test-model".into(),
        epoch,
        script: format!("#!/bin/sh\nset -e\n{uci} set wireless.ap.ssid='{ssid}'\n"),
        deadman: false,
        checks: vec![PayloadCheck {
            description: "the option is set".into(),
            command: format!("test \"$({uci} -q get 'wireless.ap.ssid')\" = '{ssid}'"),
        }],
    }
}

/// The stub `uci` (same shape as the crate's lifecycle tests).
fn write_stub_uci(dir: &Path, state: &Path) -> String {
    let stub = dir.join("uci");
    fs::write(
        &stub,
        format!(
            "#!/bin/sh\nstate='{}'\n[ \"$1\" = \"-q\" ] && shift\ncmd=\"$1\"; shift\ncase \"$cmd\" in\n\
             set) key=\"${{1%%=*}}\"; val=\"${{1#*=}}\"\n\
             grep -v \"^$key=\" \"$state\" > \"$state.tmp\" 2>/dev/null || true\n\
             mv \"$state.tmp\" \"$state\"; echo \"$key=$val\" >> \"$state\" ;;\n\
             get) val=$(grep \"^$1=\" \"$state\" 2>/dev/null | tail -1 | cut -d= -f2-)\n\
             [ -n \"$val\" ] || exit 1; echo \"$val\" ;;\n\
             *) exit 1 ;;\nesac\n",
            state.display()
        ),
    )
    .expect("stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    stub.to_str().expect("utf8").to_string()
}

struct World {
    dir: PathBuf,
    store: Store,
    bound: SocketAddr,
    uci: String,
    state_file: PathBuf,
}

impl World {
    fn new(tag: &str) -> Self {
        let dir = scratch(tag);
        let store = Store::new(&dir).expect("store");
        let bound = serve_background(store.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let uci_state = dir.join("uci-state");
        fs::write(&uci_state, b"").unwrap();
        let uci = write_stub_uci(&dir, &uci_state);
        agent_config(&dir);
        let state_file = dir.join("provision.json");
        Self {
            dir,
            store,
            bound,
            uci,
            state_file,
        }
    }

    fn seal(&self, payload: &Payload) {
        let key = device_key(MAC, FLEET_SALT).unwrap();
        let envelope = Envelope::seal(payload, MAC, &key, &FLEET_SEED, 1_700_000_000);
        self.store
            .put_envelope(MAC, &serde_json::to_vec(&envelope).unwrap())
            .unwrap();
    }

    fn run_agent(&self) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_conwrt-provision-agent"))
            .arg("--server")
            .arg(self.bound.to_string())
            .args(["--device-mac", MAC])
            .arg("--device-key")
            .arg(self.dir.join("device.key"))
            .arg("--fleet-pubkey")
            .arg(self.dir.join("fleet.pub"))
            .arg("--state")
            .arg(&self.state_file)
            .arg("--deadman-dir")
            .arg(self.dir.join("deadman"))
            .arg("--once")
            .output()
            .expect("run the agent binary")
    }
}

#[test]
fn one_shot_applies_verifies_and_acknowledges_through_argv() {
    let world = World::new("oneshot");
    world.seal(&payload(1, &world.uci, "binary-1"));
    let output = world.run_agent();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("applied epoch 1"), "{stdout}");

    // the state file the init.d service owns
    let state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&world.state_file).unwrap()).unwrap();
    assert_eq!(state["applied_epoch"], 1);
    // and the ledger saw the ack
    let ack = world.store.get_ack(MAC).expect("ack");
    assert_eq!(ack.epoch, 1);
    assert!(ack.applied);

    // second run: nothing to do, still exit 0 (a healthy cron shape)
    let output = world.run_agent();
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("nothing to do"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn a_refused_envelope_exits_one_and_a_bad_config_exits_two() {
    let world = World::new("refusals");
    // an envelope from the WRONG fleet: the binary must refuse it
    let key = device_key(MAC, FLEET_SALT).unwrap();
    let wrong = Envelope::seal(&payload(1, &world.uci, "evil-1"), MAC, &key, &[9u8; 32], 1);
    world
        .store
        .put_envelope(MAC, &serde_json::to_vec(&wrong).unwrap())
        .unwrap();
    let output = world.run_agent();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("refused envelope"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!world.state_file.exists(), "nothing was applied");
    // and no ack for a refused envelope: the ledger records progress
    assert!(world.store.get_ack(MAC).is_none());

    // a missing device key file: a config error, exit 2
    let output = Command::new(env!("CARGO_BIN_EXE_conwrt-provision-agent"))
        .arg("--server")
        .arg(world.bound.to_string())
        .args(["--device-mac", MAC])
        .arg("--device-key")
        .arg(world.dir.join("missing.key"))
        .arg("--fleet-pubkey")
        .arg(world.dir.join("fleet.pub"))
        .arg("--state")
        .arg(&world.state_file)
        .arg("--deadman-dir")
        .arg(world.dir.join("deadman"))
        .arg("--once")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
}

/// The ack the ledger holds parses back as the documented shape.
#[test]
fn the_ack_ledger_round_trips() {
    let world = World::new("ledger");
    world.seal(&payload(1, &world.uci, "ledger-1"));
    world.run_agent();
    let ack = world.store.get_ack(MAC).expect("the ack");
    assert_eq!(ack.device, MAC);
    assert_eq!(ack.checks.len(), 1);
    let _reused: Ack = ack;
}
