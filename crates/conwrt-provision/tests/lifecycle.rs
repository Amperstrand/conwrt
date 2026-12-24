//! The P0 end-to-end proof, in one test: build → seal → serve → fetch →
//! verify → open → apply → checks → ack → eventual delivery of a second
//! epoch → NoChange → refusals. The "device" is a scratch directory
//! with a stub `uci` — the apply script and checks run through the real
//! `sh`, exactly as they would on OpenWrt. The stub is referenced by
//! absolute path (the real payload's bare `uci` resolves through the
//! device's own PATH).

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use conwrt_provision::agent::{
    Ack, AgentState, CycleError, HttpTransport, Outcome, Transport, TransportError, load_agent,
    load_state, run_cycle,
};
use conwrt_provision::artifact::Artifact;
use conwrt_provision::envelope::{Envelope, EnvelopeError, Payload, PayloadCheck};
use conwrt_provision::keys::{device_key, fleet_signing_key};
use conwrt_provision::server::{Store, serve_background};

const MAC: &str = "aabbccddeeff";
const FLEET_SALT: &str = "test-fleet-salt-1";
/// A TEST-ONLY fleet signing seed (never a real key).
const FLEET_SEED: [u8; 32] = [7u8; 32];

struct Fixture {
    root: PathBuf,
    store: Store,
    bound: SocketAddr,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("conwrt-provision-e2e-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = Store::new(&root).expect("store dir");
        let bound = serve_background(store.clone(), "127.0.0.1:0".parse().unwrap())
            .expect("bind an ephemeral port");
        Self { root, store, bound }
    }

    fn device_root(&self) -> PathBuf {
        let dir = self.root.join("device");
        fs::create_dir_all(&dir).expect("device dir");
        dir
    }
}

/// Write the stub `uci` the payload script and checks talk to.
fn write_stub_uci(dir: &Path, state: &Path) -> PathBuf {
    let stub = dir.join("uci");
    fs::write(
        &stub,
        format!(
            "#!/bin/sh\n\
             state='{state}'\n\
             [ \"$1\" = \"-q\" ] && shift\n\
             cmd=\"$1\"; shift\n\
             case \"$cmd\" in\n\
               commit) exit 0 ;;\n\
               set)\n\
                 key=\"${{1%%=*}}\"; val=\"${{1#*=}}\"\n\
                 grep -v \"^$key=\" \"$state\" > \"$state.tmp\" 2>/dev/null || true\n\
                 mv \"$state.tmp\" \"$state\"\n\
                 echo \"$key=$val\" >> \"$state\"\n\
                 ;;\n\
               get)\n\
                 val=$(grep \"^$1=\" \"$state\" 2>/dev/null | tail -1 | cut -d= -f2-)\n\
                 [ -n \"$val\" ] || exit 1\n\
                 echo \"$val\"\n\
                 ;;\n\
               *) exit 1 ;;\n\
             esac\n",
            state = state.display()
        ),
    )
    .expect("write the uci stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).expect("chmod +x");
    }
    stub
}

/// A payload that sets and proves one uci option.
fn payload(epoch: u64, ssid: &str, uci: &str) -> Payload {
    Payload {
        profile_id: "profile.v1:e2e".into(),
        model_id: "test-model".into(),
        epoch,
        script: format!(
            "#!/bin/sh\nset -e\n{uci} set wireless.ap.ssid='{ssid}'\n{uci} commit wireless\n"
        ),
        deadman: false,
        checks: vec![PayloadCheck {
            description: "wireless.ap.ssid is set".into(),
            command: format!("test \"$({uci} -q get 'wireless.ap.ssid')\" = '{ssid}' && echo ok"),
        }],
    }
}

/// Pin the agent's config files into the device dir.
fn pin_agent(dir: &Path) {
    let key = device_key(MAC, FLEET_SALT).expect("device key");
    fs::write(dir.join("device.key"), conwrt_provision::keys::hex(&key)).unwrap();
    let pub_bytes = ed25519_pub(&FLEET_SEED);
    fs::write(
        dir.join("fleet.pub"),
        conwrt_provision::keys::hex(&pub_bytes),
    )
    .unwrap();
}

fn ed25519_pub(seed: &[u8; 32]) -> [u8; 32] {
    use ed25519_dalek::VerifyingKey;
    VerifyingKey::from(&fleet_signing_key(seed)).to_bytes()
}

fn seal_to_store(store: &Store, payload: &Payload) -> Vec<u8> {
    let key = device_key(MAC, FLEET_SALT).unwrap();
    let envelope = Envelope::seal(payload, MAC, &key, &FLEET_SEED, 1_700_000_000);
    let bytes = serde_json::to_vec(&envelope).unwrap();
    store.put_envelope(MAC, &bytes).unwrap();
    bytes
}

#[test]
fn the_full_lifecycle_eventually_delivers_two_epochs_and_then_rests() {
    let fixture = Fixture::new("lifecycle");
    let device = fixture.device_root();
    let uci_state = device.join("uci-state");
    fs::write(&uci_state, b"").unwrap();
    let stub = write_stub_uci(&device, &uci_state);
    let uci = stub.to_str().expect("a UTF-8 temp path");
    pin_agent(&device);

    let agent = load_agent(MAC, &device.join("device.key"), &device.join("fleet.pub"))
        .expect("agent config");
    let state_path = device.join("provision.json");
    let mut transport = HttpTransport::new(fixture.bound);

    // epoch 1: seal, fetch, apply, ack
    let envelope_bytes = seal_to_store(&fixture.store, &payload(1, "provisioned-1", uci));
    let serialized = String::from_utf8_lossy(&envelope_bytes).to_string();
    assert!(
        !serialized.contains("provisioned-1"),
        "the sealed envelope must not carry the payload plaintext:\n{serialized}"
    );
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::Applied {
            epoch: 1,
            checks_passed: 1
        }
    );
    assert_eq!(
        fs::read_to_string(&uci_state).unwrap(),
        "wireless.ap.ssid=provisioned-1\n"
    );
    let state: AgentState =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(state.applied_epoch, 1);
    let ack = fixture.store.get_ack(MAC).expect("the ack landed");
    assert_eq!(ack.epoch, 1);
    assert!(ack.applied);
    assert_eq!(ack.checks.len(), 1);
    assert!(ack.checks[0].pass);
    assert!(
        !serde_json::to_string(&ack)
            .unwrap()
            .contains("provisioned-1"),
        "the ack carries check results, never values"
    );

    // epoch 2: the host changes the desired state; the device's next
    // cycle delivers it — the eventual-delivery property
    seal_to_store(&fixture.store, &payload(2, "provisioned-2", uci));
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::Applied {
            epoch: 2,
            checks_passed: 1
        }
    );
    assert_eq!(
        fs::read_to_string(&uci_state).unwrap(),
        "wireless.ap.ssid=provisioned-2\n"
    );

    // a third cycle with nothing new: healthy NoChange, no ack churn
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::NoChange {
            epoch: 2,
            applied: 2
        }
    );

    // a tampered signature is refused, nothing runs, state unchanged
    let mut tampered: Envelope = serde_json::from_slice(&envelope_bytes).unwrap();
    let first = if tampered.signature.starts_with('0') {
        '1'
    } else {
        '0'
    };
    tampered.signature.replace_range(0..1, &first.to_string());
    let bytes = serde_json::to_vec(&tampered).unwrap();
    fixture.store.put_envelope(MAC, &bytes).unwrap();
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::Refused(EnvelopeError::Signature)
    );

    // a wrong fleet entirely: same refusal
    let other_seed = [9u8; 32];
    let key = device_key(MAC, FLEET_SALT).unwrap();
    let wrong = Envelope::seal(&payload(3, "attacker-3", uci), MAC, &key, &other_seed, 1);
    fixture
        .store
        .put_envelope(MAC, &serde_json::to_vec(&wrong).unwrap())
        .unwrap();
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::Refused(EnvelopeError::Signature)
    );
    assert_eq!(
        fs::read_to_string(&uci_state).unwrap(),
        "wireless.ap.ssid=provisioned-2\n",
        "nothing ran for the forged envelopes"
    );
}

#[test]
fn an_unknown_device_gets_a_404_and_a_failing_check_fails_loudly() {
    let fixture = Fixture::new("refusals");
    let device = fixture.device_root();
    let uci_state = device.join("uci-state");
    fs::write(&uci_state, b"").unwrap();
    let stub = write_stub_uci(&device, &uci_state);
    let uci = stub.to_str().expect("a UTF-8 temp path");
    pin_agent(&device);
    let agent = load_agent(MAC, &device.join("device.key"), &device.join("fleet.pub"))
        .expect("agent config");
    let state_path = device.join("provision.json");
    let mut transport = HttpTransport::new(fixture.bound);

    // nothing served for this device yet: the transport says 404
    assert_eq!(
        transport.fetch_envelope(MAC).unwrap_err(),
        conwrt_provision::agent::TransportError::Status(404)
    );

    // a payload whose check fails: the ack says so, the state does NOT
    // advance, the next cycle would retry — and the script's value is
    // never reported as converged
    let mut failing = payload(1, "failing-1", uci);
    failing.checks[0].command = "false".into();
    seal_to_store(&fixture.store, &failing);
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::CheckFailures {
            epoch: 1,
            failed: vec!["wireless.ap.ssid is set".into()]
        }
    );
    assert_eq!(
        load_state(&state_path).unwrap().applied_epoch,
        0,
        "a failed check does not advance the applied epoch"
    );
    let ack = fixture.store.get_ack(MAC).expect("the failure ack landed");
    assert!(!ack.checks[0].pass);

    // and the state file parse of an absent file is fresh state
    assert_eq!(load_state(&state_path).unwrap().applied_epoch, 0);
}

/// The serving host never needs keys: serving works with an empty store
/// and the store API is plain files.
#[test]
fn the_store_round_trips_envelopes_and_acks_as_files() {
    let fixture = Fixture::new("store");
    assert!(fixture.store.get_envelope(MAC).is_none());
    assert!(fixture.store.get_ack(MAC).is_none());
    seal_to_store(&fixture.store, &payload(1, "store-1", "/bin/true"));
    assert!(fixture.store.get_envelope(MAC).is_some());
    // and the served bytes decrypt with the right key
    let bytes = fixture.store.get_envelope(MAC).unwrap();
    let envelope: Envelope = serde_json::from_slice(&bytes).unwrap();
    let key = device_key(MAC, FLEET_SALT).unwrap();
    let opened = envelope
        .open(MAC, &key, &ed25519_pub(&FLEET_SEED))
        .expect("the served bytes open");
    assert_eq!(opened, payload(1, "store-1", "/bin/true"));
}

/// A direct hit on the server: routes, statuses, bodies.
#[test]
fn the_server_answers_routes_the_agent_relies_on() {
    let fixture = Fixture::new("server");
    let mut transport = HttpTransport::new(fixture.bound);
    // unknown device: 404 through the agent's own transport
    assert_eq!(
        transport.fetch_envelope(MAC).unwrap_err(),
        conwrt_provision::agent::TransportError::Status(404)
    );
    seal_to_store(&fixture.store, &payload(1, "server-1", "/bin/true"));
    let bytes = transport.fetch_envelope(MAC).expect("served");
    assert!(serde_json::from_slice::<Envelope>(&bytes).is_ok());
    // a bad ack: 400, not a crash
    let mut raw = std::net::TcpStream::connect(fixture.bound).unwrap();
    use std::io::Write;
    raw.write_all(
        b"POST /device/aabbccddeeff/ack HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot json!",
    )
    .unwrap();
    let mut response = Vec::new();
    raw.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    use std::io::Read;
    let _ = raw.read_to_end(&mut response);
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 400"));
    // unknown route: 404
    let mut raw = std::net::TcpStream::connect(fixture.bound).unwrap();
    raw.write_all(b"GET /other HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = Vec::new();
    raw.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let _ = raw.read_to_end(&mut response);
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 404"));
}

fn one_ack(epoch: u64, sent_unix: u64) -> Ack {
    Ack {
        device: MAC.into(),
        epoch,
        checks: Vec::new(),
        applied: true,
        deadman_cancelled: true,
        sent_unix,
    }
}

/// #1359: the ledger says where an ack was posted from and when it
/// arrived — the two things only the server can know. The device's
/// `sent_unix` is its own claim; the source address is not in the ack at
/// all, and provision.v1 names a device by its mac12, so without this a
/// unit that came back on another lease had a ledger that kept answering
/// at an address nobody could find.
#[test]
fn an_ack_is_recorded_with_where_it_came_from_and_when_it_arrived() {
    let fixture = Fixture::new("ack-source");
    let mut transport = HttpTransport::new(fixture.bound);
    let before = conwrt_provision::agent::now_unix();
    let ack = one_ack(7, before.saturating_sub(60));
    transport.send_ack(MAC, &ack).expect("the ack is taken");
    let after = conwrt_provision::agent::now_unix();

    let record = fixture.store.get_ack_record(MAC).expect("recorded");
    assert_eq!(record.ack, ack);
    // the peer of a connection made to the loopback listener
    let loopback = fixture.bound.ip().to_string();
    assert_eq!(record.source.as_deref(), Some(loopback.as_str()));
    assert!(
        record.received_unix >= before && record.received_unix <= after,
        "received {} outside {before}..{after}",
        record.received_unix
    );
    // the arrival time is the server's, not the device's claim
    assert_eq!(record.ack.sent_unix, before - 60);

    // on disk: the ack's own fields at the top level, the two beside them
    let path = fixture.root.join("acks").join(format!("{MAC}.json"));
    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("ledger file")).unwrap();
    assert_eq!(value["device"], MAC);
    assert_eq!(value["epoch"], 7);
    assert_eq!(value["source"], loopback.as_str());
    assert!(value["received_unix"].is_u64());

    // and a reader that predates the two fields still gets the ack
    assert_eq!(fixture.store.get_ack(MAC).as_ref(), Some(&ack));
}

/// A ledger written before the server recorded the two fields still
/// reads: both take a default.
#[test]
fn a_ledger_written_before_the_source_was_recorded_still_reads() {
    let fixture = Fixture::new("ack-old-ledger");
    let ack = one_ack(1, 5);
    fixture.store.put_ack(MAC, &ack).expect("the old shape");
    let text = fs::read_to_string(fixture.root.join("acks").join(format!("{MAC}.json"))).unwrap();
    assert!(!text.contains("source") && !text.contains("received_unix"));

    let record = fixture.store.get_ack_record(MAC).expect("reads");
    assert_eq!(record.ack, ack);
    assert_eq!(record.received_unix, 0);
    assert_eq!(record.source, None);
}

#[test]
fn an_unavailable_peer_address_is_recorded_as_unknown_never_guessed() {
    let fixture = Fixture::new("ack-no-peer");
    let ack = one_ack(2, 9);
    fixture
        .store
        .record_ack(MAC, &ack, None, 42)
        .expect("recorded");
    let record = fixture.store.get_ack_record(MAC).expect("reads");
    assert_eq!(record.ack, ack);
    assert_eq!((record.received_unix, record.source.as_deref()), (42, None));
}

/// A transport whose ack POST fails once: the applied epoch is recorded
/// with a PENDING ack, and the NEXT cycle delivers it without re-running
/// the payload (the eventual-consistency of the ledger).
#[test]
fn a_failed_ack_is_retied_next_cycle_without_rerunning_the_payload() {
    struct FlakyAck<T: Transport> {
        inner: T,
        fail_ack: std::cell::Cell<bool>,
        acks: std::cell::RefCell<Vec<u64>>,
    }
    impl<T: Transport> Transport for FlakyAck<T> {
        fn base_url(&self) -> String {
            self.inner.base_url()
        }
        fn fetch_envelope(&mut self, mac12: &str) -> Result<Vec<u8>, TransportError> {
            self.inner.fetch_envelope(mac12)
        }
        fn send_ack(&mut self, mac12: &str, ack: &Ack) -> Result<(), TransportError> {
            if self.fail_ack.get() {
                self.fail_ack.set(false);
                return Err(TransportError::Io("the ack POST died".into()));
            }
            self.acks.borrow_mut().push(ack.epoch);
            self.inner.send_ack(mac12, ack)
        }
    }

    let fixture = Fixture::new("pending-ack");
    let device = fixture.device_root();
    let uci_state = device.join("uci-state");
    fs::write(&uci_state, b"").unwrap();
    let stub = write_stub_uci(&device, &uci_state);
    let uci = stub.to_str().expect("utf8");
    pin_agent(&device);
    let agent = load_agent(MAC, &device.join("device.key"), &device.join("fleet.pub"))
        .expect("agent config");
    let state_path = device.join("provision.json");

    seal_to_store(&fixture.store, &payload(1, "pending-1", uci));
    let mut transport = FlakyAck {
        inner: HttpTransport::new(fixture.bound),
        fail_ack: std::cell::Cell::new(true),
        acks: std::cell::RefCell::new(Vec::new()),
    };

    // cycle 1: applies and verifies; the ack POST dies
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::Applied {
            epoch: 1,
            checks_passed: 1
        }
    );
    let state = load_state(&state_path).unwrap();
    assert_eq!(state.applied_epoch, 1, "the epoch is recorded");
    assert!(
        state.pending_ack.is_some(),
        "the undelivered ack is retained"
    );
    assert!(fixture.store.get_ack(MAC).is_none(), "nothing landed yet");

    // cycle 2: the pending ack is delivered FIRST (the outcome says
    // so), the same epoch is not re-applied, and the payload never
    // re-runs
    let applied_before = fs::read_to_string(&uci_state).unwrap();
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::AckRecovered { epoch: 1 }
    );
    assert_eq!(
        fs::read_to_string(&uci_state).unwrap(),
        applied_before,
        "the payload did not re-run"
    );
    let state = load_state(&state_path).unwrap();
    assert!(state.pending_ack.is_none(), "the pending ack cleared");
    let ack = fixture.store.get_ack(MAC).expect("the ack finally landed");
    assert_eq!(ack.epoch, 1);
    assert_eq!(*transport.acks.borrow(), vec![1]);
}

/// A deadman-armed payload completes only through the full protocol:
/// the script arms the window, the checks pass, the MANAGEMENT PATH is
/// re-probed post-apply (a severed path leaves recovery engaged), and
/// the atomic cancel is confirmed. One test owns /tmp/conwrt-deadman.
#[test]
fn the_deadman_protocol_end_to_end_fails_closed() {
    let fixture = Fixture::new("deadman");
    let device = fixture.device_root();
    let uci_state = device.join("uci-state");
    fs::write(&uci_state, b"").unwrap();
    let stub = write_stub_uci(&device, &uci_state);
    let uci = stub.to_str().expect("utf8");
    pin_agent(&device);
    // THIS test's deadman state lives in the fixture's own root: the
    // global /tmp path is only for real devices — a parallel test's
    // cycle must never see this test's arming (found as a CI flake:
    // the lifecycle suite's other cycles consulted a /tmp armed by
    // this test mid-flight)
    let dm = device.join("deadman");
    let dm_current = dm.join("current");
    let _ = std::fs::remove_dir_all(&dm);
    std::fs::create_dir_all(&dm_current).unwrap();
    let mut agent = load_agent(MAC, &device.join("device.key"), &device.join("fleet.pub"))
        .expect("agent config");
    agent.deadman_root = dm.clone();
    let state_path = device.join("provision.json");

    /// fetch fails after N successes (N=1: the cycle's own fetch works,
    /// the post-apply probe dies — the severed-management-path case).
    struct ProbeBreak<T: Transport> {
        inner: T,
        fetches: std::cell::Cell<usize>,
        break_after: usize,
    }
    impl<T: Transport> Transport for ProbeBreak<T> {
        fn base_url(&self) -> String {
            self.inner.base_url()
        }
        fn fetch_envelope(&mut self, mac12: &str) -> Result<Vec<u8>, TransportError> {
            let n = self.fetches.get();
            if n >= self.break_after {
                return Err(TransportError::Io("the path is severed".into()));
            }
            self.fetches.set(n + 1);
            self.inner.fetch_envelope(mac12)
        }
        fn send_ack(&mut self, mac12: &str, ack: &Ack) -> Result<(), TransportError> {
            self.inner.send_ack(mac12, ack)
        }
    }

    // a payload whose script arms the window itself (the stand-in for
    // the real arm block: the protocol file the agent interacts with)
    let arming = |epoch: u64, ssid: &str| {
        let mut payload = payload(epoch, ssid, uci);
        payload.deadman = true;
        payload.script.push_str(&format!(
            "mkdir -p {}/current\n: > {}/current/armed\n",
            dm.display(),
            dm.display()
        ));
        payload
    };

    // 1. the happy path: arm → checks → probe OK → cancel CONFIRMED
    let mut transport = HttpTransport::new(fixture.bound);
    seal_to_store(&fixture.store, &arming(1, "deadman-1"));
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::Applied {
            epoch: 1,
            checks_passed: 1
        }
    );
    assert!(dm_current.join("cancel").exists());
    let ack = fixture.store.get_ack(MAC).expect("the ack");
    assert!(ack.deadman_cancelled);
    assert_eq!(load_state(&state_path).unwrap().applied_epoch, 1);

    // 2. the severed path: the script arms, checks pass, but the
    // post-apply probe FAILS — no cancel, the epoch does not advance,
    // the window stays armed (recovery will revert)
    fs::remove_file(dm_current.join("cancel")).unwrap();
    let mut severed = ProbeBreak {
        inner: HttpTransport::new(fixture.bound),
        fetches: std::cell::Cell::new(0),
        break_after: 1,
    };
    seal_to_store(&fixture.store, &arming(2, "deadman-2"));
    let outcome = run_cycle(&agent, &state_path, &mut severed).unwrap();
    let failed = match outcome {
        Outcome::CheckFailures { epoch, failed } => {
            assert_eq!(epoch, 2);
            failed
        }
        other => panic!("expected check failures, got {other:?}"),
    };
    assert!(
        failed.iter().any(|f| f.contains("management path")),
        "{failed:?}"
    );
    assert!(dm_current.join("armed").exists(), "recovery stays armed");
    assert_eq!(
        load_state(&state_path).unwrap().applied_epoch,
        1,
        "the severed-path epoch did not advance"
    );

    // 3. a still-armed window blocks the NEXT apply — deadman or NOT:
    // even a plain payload racing the revert could pass checks and be
    // persisted, then overwritten by the rollback (divergent state)
    let mut transport = HttpTransport::new(fixture.bound);
    seal_to_store(&fixture.store, &arming(3, "deadman-3"));
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::RollbackPending { epoch: 3 }
    );
    // and the same refusal for a NON-deadman payload
    seal_to_store(&fixture.store, &payload(3, "plain-3", uci));
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::RollbackPending { epoch: 3 }
    );

    // 4. a rollback IN FLIGHT is also busy: the revert removes `armed`
    // as its FIRST step and writes `fired` — busy until `done` lands
    fs::remove_file(dm_current.join("armed")).unwrap();
    fs::write(dm_current.join("fired"), b"").unwrap();
    seal_to_store(&fixture.store, &payload(3, "plain-3", uci));
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::RollbackPending { epoch: 3 }
    );

    // done: the rollback finished — the device is free again
    fs::write(dm_current.join("done"), b"").unwrap();
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::Applied {
            epoch: 3,
            checks_passed: 1
        }
    );
    assert!(
        fs::read_to_string(&uci_state)
            .unwrap()
            .contains("wireless.ap.ssid=plain-3")
    );

    // 5. old payloads (no done marker): a `fired` older than the grace
    // bound counts as finished — the agent must not wedge forever
    let _ = std::fs::remove_dir_all(&dm);
    std::fs::create_dir_all(dm.join("current")).unwrap();
    let fired = dm_current.join("fired");
    fs::write(&fired, b"").unwrap();
    std::process::Command::new("touch")
        .arg("-d")
        .arg("3 minutes ago")
        .arg(fired)
        .status()
        .expect("backdate the marker");
    seal_to_store(&fixture.store, &payload(4, "stale-fired-4", uci));
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::Applied {
            epoch: 4,
            checks_passed: 1
        }
    );

    let _ = std::fs::remove_dir_all(&dm);
}

/// Malformed state is a hard error, never fresh state (treating it as
/// epoch 0 would re-apply older desired state); an absent file is.
#[test]
fn a_malformed_state_file_refuses_instead_of_resetting() {
    let fixture = Fixture::new("malformed");
    let device = fixture.device_root();
    let state_path = device.join("provision.json");
    fs::write(&state_path, b"{ this is not json").unwrap();
    let error = load_state(&state_path).unwrap_err();
    assert!(error.contains("malformed agent state"), "{error}");
    // and run_cycle surfaces it as a State error, not a cycle outcome
    pin_agent(&device);
    let agent = load_agent(MAC, &device.join("device.key"), &device.join("fleet.pub"))
        .expect("agent config");
    let mut transport = HttpTransport::new(fixture.bound);
    match run_cycle(&agent, &state_path, &mut transport) {
        Err(CycleError::State(message)) => {
            assert!(message.contains("malformed"), "{message}");
        }
        other => panic!("expected a state error, got {other:?}"),
    }
    // absent is fresh
    let fresh = load_state(&device.join("absent.json")).unwrap();
    assert_eq!(fresh.applied_epoch, 0);
}

/// The payload the envelope builder seals for `ssid` plus one artifact:
/// the artifact's OWN steps first, the plan's marker op behind them, put
/// together by the renderer the builder calls. (Until #1382 this test
/// ran a hand copy of the steps — which passed on a host whose coreutils
/// has `install` while a stock OpenWrt has none.)
fn artifact_payload(epoch: u64, ssid: &str, uci: &str, artifact: &Artifact) -> Payload {
    let plan = conwrt_core::plan::Plan {
        profile_id: "profile.v1:e2e".into(),
        model_id: "test-model".into(),
        ops: vec![conwrt_core::plan::PlanOp::Shell {
            command: format!("{uci} set wireless.ap.ssid='{ssid}'; {uci} commit wireless"),
        }],
        verification: Vec::new(),
        warnings: Vec::new(),
    };
    let mut payload = payload(epoch, ssid, uci);
    payload.script =
        conwrt_core::plan::render_apply_script_windowed_with(&plan, 300, &artifact.steps());
    payload.checks.push(artifact.check());
    payload
}

/// An artifact name for a test that runs the device-side script on THIS
/// host. The script's fetched copy (`Artifact::temp`) is then a file on
/// the host's own `/tmp`, which every lane's test run shares: a name
/// that carries this process's id keeps two concurrent runs off one
/// file (the name charset is `[A-Za-z0-9._-]`).
fn host_name(base: &str) -> String {
    format!("{base}-p{}", std::process::id())
}

fn host_artifact(base: &str, digest: &str, dest: &Path) -> Artifact {
    Artifact::parse(&format!(
        "{digest}:{}:{}:755",
        host_name(base),
        dest.display()
    ))
    .expect("a well-formed spec")
}

/// What the device-side script leaves in the host's `/tmp` when it stops
/// before its own `rm -f`: the fetched copy, if the fetcher made one at
/// all. On a 404 GNU `wget -O` leaves an empty file behind, while curl
/// and BusyBox `wget` leave nothing (read on the build host). A test run
/// must leave nothing behind whichever fetcher the host has — asserted,
/// so a broken cleanup is a red test and not a file nobody notices.
fn remove_fetched_copy(artifact: &Artifact) {
    let temp = PathBuf::from(artifact.temp());
    let _ = fs::remove_file(&temp);
    assert!(
        !temp.exists(),
        "a test run must leave nothing in the host's /tmp: {}",
        temp.display()
    );
}

/// The artifact channel end-to-end: a content-addressed file in the
/// store, served by the same server as the envelope, fetched by the
/// PAYLOAD's own steps — the crate's, through the builder's renderer (the
/// uclient-fetch/wget/curl chain; the host's curl or wget plays the
/// device's fetcher) — digest-verified on-device, placed with the mode,
/// and proved by a check.
#[test]
fn an_artifact_rides_the_envelope_and_is_proved_by_digest() {
    let fixture = Fixture::new("artifact");
    let device = fixture.device_root();
    let uci_state = device.join("uci-state");
    fs::write(&uci_state, b"").unwrap();
    let stub = write_stub_uci(&device, &uci_state);
    let uci = stub.to_str().expect("utf8");
    pin_agent(&device);
    let agent = load_agent(MAC, &device.join("device.key"), &device.join("fleet.pub"))
        .expect("agent config");
    let state_path = device.join("provision.json");

    // the artifact: a small "binary" with a known digest
    let artifact_bytes = b"#!/bin/sh\necho i-am-the-tollgate-backend\n".to_vec();
    let digest = {
        use sha2::Digest as _;
        let d: [u8; 32] = sha2::Sha256::digest(&artifact_bytes).into();
        conwrt_provision::keys::hex(&d)
    };
    fixture
        .store
        .put_artifact(&digest, &artifact_bytes)
        .unwrap();

    // the payload: the artifact's own steps — the crate's, not a copy —
    // first, the plan's marker behind them, as the envelope builder
    // seals them
    let dest = device.join("usr-bin");
    let artifact = host_artifact("backend", &digest, &dest);
    let payload = artifact_payload(1, "artifact-1", uci, &artifact);
    seal_to_store(&fixture.store, &payload);

    let mut transport = HttpTransport::new(fixture.bound);
    assert_eq!(
        run_cycle(&agent, &state_path, &mut transport).unwrap(),
        Outcome::Applied {
            epoch: 1,
            checks_passed: 2
        }
    );
    // the artifact landed, byte-identical, with the mode
    let placed = dest.join(artifact.name());
    assert_eq!(fs::read(&placed).unwrap(), artifact_bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&placed).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
    }
    // the server served it as the artifact route (and the digest was
    // verified on the way in by the script's own sha256sum -c)
    assert_eq!(
        fixture.store.get_artifact(&digest).as_deref(),
        Some(artifact_bytes.as_slice())
    );
}

/// An envelope for an artifact the store does not have fails the cycle
/// before anything is touched (#1382): the steps run first, so the plan
/// behind them never starts, the epoch does not advance, and the ack
/// names the artifact among the failures. The builder now refuses to
/// seal such an envelope (`apps/conwrt-cli/tests/cli_provision.rs`); this
/// is what the device does if one reaches it anyway.
#[test]
fn an_artifact_the_store_lacks_fails_before_the_plan_touches_anything() {
    let fixture = Fixture::new("artifact-absent");
    let device = fixture.device_root();
    let uci_state = device.join("uci-state");
    fs::write(&uci_state, b"").unwrap();
    let stub = write_stub_uci(&device, &uci_state);
    let uci = stub.to_str().expect("utf8");
    pin_agent(&device);
    let agent = load_agent(MAC, &device.join("device.key"), &device.join("fleet.pub"))
        .expect("agent config");
    let state_path = device.join("provision.json");

    // a well-formed digest that names nothing the store was given
    let digest = "5".repeat(64);
    let dest = device.join("usr-bin");
    let artifact = host_artifact("absent", &digest, &dest);
    seal_to_store(
        &fixture.store,
        &artifact_payload(1, "absent-1", uci, &artifact),
    );

    let mut transport = HttpTransport::new(fixture.bound);
    let outcome = run_cycle(&agent, &state_path, &mut transport).unwrap();
    remove_fetched_copy(&artifact);
    assert_eq!(
        outcome,
        Outcome::CheckFailures {
            epoch: 1,
            failed: vec![
                "wireless.ap.ssid is set".to_string(),
                format!(
                    "{}/{} is the fleet-signed artifact",
                    dest.display(),
                    artifact.name()
                ),
            ],
        }
    );
    // nothing placed, nothing half-placed — not even the dest directory:
    // the fetch fails before the first write outside /tmp — and the
    // plan's step never ran
    assert!(
        !dest.exists(),
        "a failed fetch must leave no mark outside /tmp: {}",
        dest.display()
    );
    assert_eq!(fs::read_to_string(&uci_state).unwrap(), "");
    assert_eq!(load_state(&state_path).unwrap().applied_epoch, 0);
}

/// A redeploy over a running service (#1382): the old program is still
/// running when the new one lands; the new bytes arrive whole, with the
/// mode, and leave no half-placed file behind. The placement is a
/// rename — the syscall BusyBox `mv` makes within one directory. The
/// host's `mv` stands in for the applet here; the applet's own run
/// (BusyBox 1.36.1 with a BusyBox-only PATH) was a hand-run, not this
/// test. The steps' run on a real OpenWrt userspace (25.12.5, BusyBox
/// 1.37.0, `uclient-fetch`) is the VM e2e,
/// `tests/integration/test_provision_vm.py`; a physical unit is still
/// owed.
///
/// The old program MUST be a real executable. A first draft ran a shell
/// script here and passed with the rename removed: an interpreter only
/// reads its script, so a copy onto it does not fail — the bytes change
/// under the reader instead, which no liveness reading can see. A mapped
/// executable is the case the kernel protects (`ETXTBSY`).
#[cfg(unix)]
#[test]
fn an_artifact_replaces_a_running_binary_whole() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    use std::time::Duration;

    let fixture = Fixture::new("artifact-running");
    let device = fixture.device_root();
    let uci_state = device.join("uci-state");
    fs::write(&uci_state, b"").unwrap();
    let stub = write_stub_uci(&device, &uci_state);
    let uci = stub.to_str().expect("utf8");
    pin_agent(&device);
    let agent = load_agent(MAC, &device.join("device.key"), &device.join("fleet.pub"))
        .expect("agent config");
    let state_path = device.join("provision.json");

    // the NEW backend, named first: the old one takes the same target
    let artifact_bytes = b"#!/bin/sh\necho i-am-the-NEW-backend\n".to_vec();
    let digest = {
        use sha2::Digest as _;
        let d: [u8; 32] = sha2::Sha256::digest(&artifact_bytes).into();
        conwrt_provision::keys::hex(&d)
    };
    let dest = device.join("usr-bin");
    let artifact = host_artifact("running", &digest, &dest);

    // the OLD backend: a copy of the host's `sh`, a mapped executable,
    // running while it is replaced. It waits on its own stdin: the test
    // closes that pipe at the end, and so does a failed run, when the
    // handle drops.
    //
    // Not `sleep`, which this copied first: on newer distributions it is
    // a symlink into the coreutils multi-call binary, which goes by the
    // name it was started under — the copy answered `coreutils: unknown
    // program '<artifact>'` and exited, and only the control below saw
    // it (the CI runners' ubuntu-26.04 image; 24.04, where it was
    // written, still has the program of its own). `sh` is one everywhere
    // the tests run.
    fs::create_dir_all(&dest).unwrap();
    let sh = Command::new("sh")
        .args(["-c", "command -v sh"])
        .output()
        .expect("find sh");
    let sh = String::from_utf8_lossy(&sh.stdout).trim().to_string();
    assert!(!sh.is_empty(), "this test copies the host's `sh`");
    let target = dest.join(artifact.name());
    fs::copy(&sh, &target).expect("copy sh to the target");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    use std::process::Stdio;
    let mut old = Command::new(&target)
        .args(["-c", "read x"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("start the old backend");
    // the control for the liveness reading below: it IS running
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        old.try_wait().unwrap().is_none(),
        "the old backend must be running before the replace"
    );

    fixture
        .store
        .put_artifact(&digest, &artifact_bytes)
        .unwrap();
    seal_to_store(
        &fixture.store,
        &artifact_payload(1, "running-1", uci, &artifact),
    );

    let mut transport = HttpTransport::new(fixture.bound);
    let outcome = run_cycle(&agent, &state_path, &mut transport).unwrap();
    // read liveness, then end it, BEFORE any assertion can abandon it
    let old_alive = old.try_wait().unwrap().is_none();
    drop(old.stdin.take());
    let _ = old.wait();
    remove_fetched_copy(&artifact);

    assert_eq!(
        outcome,
        Outcome::Applied {
            epoch: 1,
            checks_passed: 2
        }
    );
    assert!(
        old_alive,
        "a rename must not touch the process running the old file"
    );
    assert_eq!(fs::read(&target).unwrap(), artifact_bytes);
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert!(
        !dest.join(format!("{}.new", artifact.name())).exists(),
        "nothing half-placed is left behind"
    );
}

/// The artifact route answers with content-addressed bytes or 404 —
/// and a traversal-shaped id is rejected by shape.
#[test]
fn the_artifact_route_is_content_addressed() {
    let fixture = Fixture::new("artifact-route");
    let bytes = b"artifact-bytes".to_vec();
    let digest = {
        use sha2::Digest as _;
        let d: [u8; 32] = sha2::Sha256::digest(&bytes).into();
        conwrt_provision::keys::hex(&d)
    };
    fixture.store.put_artifact(&digest, &bytes).unwrap();
    let mut raw = std::net::TcpStream::connect(fixture.bound).unwrap();
    use std::io::Write as _;
    raw.write_all(
        format!("GET /artifact/{digest} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let mut response = Vec::new();
    raw.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    use std::io::Read as _;
    let _ = raw.read_to_end(&mut response);
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.ends_with("artifact-bytes"));
    // unknown digest
    let mut raw = std::net::TcpStream::connect(fixture.bound).unwrap();
    raw.write_all(
        format!(
            "GET /artifact/{} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            "0".repeat(64)
        )
        .as_bytes(),
    )
    .unwrap();
    let mut response = Vec::new();
    raw.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let _ = raw.read_to_end(&mut response);
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 404"));
    // traversal-shaped id: rejected by the sha256 shape gate
    let mut raw = std::net::TcpStream::connect(fixture.bound).unwrap();
    raw.write_all(
        b"GET /artifact/../../etc/passwd HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    let mut response = Vec::new();
    raw.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let _ = raw.read_to_end(&mut response);
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 404"));
}
