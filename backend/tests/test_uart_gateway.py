"""UART_V1 gateway + device emulator, end to end without a board (audit item 13).

Chain under test: DeviceEmulator (signs with the demo key) <-> in-process pipe <->
Gateway.serve (forwards only) <-> HTTP (TestClient) <-> the real FastAPI app.
"""

import json
import logging
import re
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

REPO = Path(__file__).resolve().parent.parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from app.main import app  # noqa: E402
from app.config import settings  # noqa: E402
from gateway.transport import pipe_pair  # noqa: E402
from gateway.uart_gateway import Gateway, LineAssembler, MAX_LINE_BYTES, make_http_client  # noqa: E402
from gateway.device_emulator import DeviceEmulator, DEMO_DEVICE_ID  # noqa: E402
from gateway import register_zedboard  # noqa: E402

ADMIN = {"X-Admin-API-Key": settings.admin_api_key}
api = TestClient(app)


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


@contextmanager
def chain(line_timeout=2.0, gateway=None):
    dev_end, gw_end = pipe_pair()
    logger = logging.getLogger(f"test_gateway_{id(dev_end)}")
    logger.setLevel(logging.INFO)
    capture = _Capture()
    logger.addHandler(capture)
    gw = gateway or Gateway(TestClient(app), "", logger=logger)
    gw.log = logger
    stop = threading.Event()
    thread = threading.Thread(target=gw.serve, args=(gw_end, stop, LineAssembler(timeout=line_timeout)),
                              daemon=True)
    thread.start()
    emu = DeviceEmulator(dev_end, reply_timeout=10)
    try:
        yield emu, gw, dev_end, gw_end, capture
    finally:
        stop.set()
        thread.join(timeout=5)
        assert not thread.is_alive(), "gateway loop did not stop"


def _events(limit=40):
    return api.get("/api/security/events", params={"limit": limit}, headers=ADMIN).json()


# ------------------------------------------------------------------ full chain

def test_item13_full_chain_login_and_signed_readings_accepted():
    with chain() as (emu, gw, dev_end, gw_end, cap):
        emu.debug("boot (Simulated device, demo key)")
        session = emu.login()
        assert session["type"] == "SESSION" and len(session["session_id"]) == 32
        assert session["expires_in"] in (299, 300)
        acks = [emu.send_reading(t) for t in (2508, -512, 2600)]
        assert acks == [{"type": "ACK", "seq": 1}, {"type": "ACK", "seq": 2}, {"type": "ACK", "seq": 3}]
        sid = session["session_id"]

        stored = [r for r in api.get("/api/sensor/readings", params={"limit": 50}).json() if r["session_id"] == sid]
        assert sorted(r["seq"] for r in stored) == [1, 2, 3]
        assert {r["temperature_centi_c"] for r in stored} == {2508, -512, 2600}

        # The token never crossed the UART and never reached the gateway log (prefix only).
        assert b"dauth_" not in gw_end.written and b"dauth_" not in dev_end.written
        assert any(l.startswith("SESSION stored") for l in cap.lines)
        assert not any(re.search(r"dauth_[A-Za-z0-9_-]{13,}", l) for l in cap.lines)
        assert any(l.startswith("DEBUG # boot") for l in cap.lines)
        assert sum(l.startswith("RX ") for l in cap.lines) == sum(l.startswith("TX ") for l in cap.lines) == 5


def test_item13_replayed_reading_rejected_and_logged():
    with chain() as (emu, *_):
        emu.login()
        line = emu.reading_line(2508)
        assert emu.request(line) == {"type": "ACK", "seq": 1}
        again = emu.request(line)  # identical bytes resent over the UART
        assert again == {"type": "ERROR", "for": "READING", "code": "ERR_SEQUENCE_REPLAYED", "seq": 1}
    assert any(e["event_type"] == "TELEMETRY_REJECTED_REPLAY" for e in _events())


def test_item13_bad_telemetry_signature_rejected_and_logged():
    with chain() as (emu, *_):
        emu.login()
        reply = emu.send_reading(2508, corrupt_signature=True)
        assert reply == {"type": "ERROR", "for": "READING", "code": "ERR_INVALID_TELEMETRY_SIGNATURE", "seq": 1}
    assert any(e["event_type"] == "TELEMETRY_REJECTED_SIGNATURE" for e in _events())


def test_item13_reading_before_login_rejected_and_logged():
    with chain() as (emu, gw, *_):
        assert not gw.has_session
        reply = emu.send_reading(2508, seq=1, session_id="0" * 32)
        assert reply == {"type": "ERROR", "for": "READING", "code": "ERR_MISSING_SESSION_TOKEN", "seq": 1}
    assert any(e["event_type"] == "SENSOR_UNAUTHORIZED" and e["reason_code"] == "ERR_MISSING_SESSION_TOKEN"
               for e in _events())


def test_item13_bad_evidence_signature_gets_error_not_session():
    with chain() as (emu, *_):
        hello = emu.request(json.dumps({"type": "HELLO", "device_id": DEMO_DEVICE_ID, "proto": "UART_V1"}))
        assert hello["type"] == "CHALLENGE" and len(hello["nonce"]) == 64 and isinstance(hello["time"], int)
        reply = emu.request(json.dumps({
            "type": "EVIDENCE", "device_id": DEMO_DEVICE_ID, "nonce": hello["nonce"],
            "firmware_measurement": emu.measurement, "measurement_alg": "SHA-384",
            "protocol_version": "AUTH_V2", "timestamp": hello["time"], "signature": "0" * 128}))
        assert reply == {"type": "ERROR", "for": "EVIDENCE", "code": "ERR_INVALID_SIGNATURE", "seq": 0}


# ------------------------------------------------------------------ reconnect / reboot rules

def test_item13_gateway_restart_forces_relogin_and_seq_restarts_at_1():
    with chain() as (emu, gw, *_):
        emu.login()
        assert emu.send_reading(2500)["type"] == "ACK"
        old_session = emu.session_id
        gw.reset_session("simulated gateway restart")  # gateway lost its token
        results = emu.run([2511])  # firmware loop: error -> re-login -> resend
        assert results[0] == {"type": "ERROR", "for": "READING", "code": "ERR_MISSING_SESSION_TOKEN", "seq": 2}
        assert results[-1] == {"type": "ACK", "seq": 1}
        assert emu.session_id != old_session


def test_item13_hello_drops_previous_session():
    with chain() as (emu, gw, *_):
        emu.login()
        first = emu.session_id
        emu.login()  # device reboot -> HELLO again
        assert emu.session_id != first and emu.seq == 1
        assert emu.send_reading(2400) == {"type": "ACK", "seq": 1}


# ------------------------------------------------------------------ framing rules

def test_item13_crlf_and_debug_lines_and_garbage():
    with chain() as (emu, gw, dev_end, gw_end, cap):
        dev_end.write(b"# debug line\r\n\r\n")
        dev_end.write(b'{"type":"HELLO","device_id":"SIM-DEV-ZED-001","proto":"UART_V1"}\r\n')
        assert emu.wait_reply()["type"] == "CHALLENGE"
        assert emu.request("not json") == {"type": "ERROR", "for": "LINE", "code": "GW_BAD_JSON", "seq": 0}
        assert emu.request("[1,2]")["code"] == "GW_BAD_JSON"
        assert emu.request('{"type":"PING"}') == {"type": "ERROR", "for": "LINE", "code": "GW_UNKNOWN_TYPE", "seq": 0}
        assert emu.request('{"type":"READING","device_id":"SIM-DEV-ZED-001"}')["code"] == "GW_MALFORMED"


def test_item13_line_too_long_is_rejected_and_link_recovers():
    with chain() as (emu, *_):
        emu.send_line("{" + "x" * MAX_LINE_BYTES)  # 642 bytes incl. newline
        assert emu.wait_reply() == {"type": "ERROR", "for": "LINE", "code": "GW_LINE_TOO_LONG", "seq": 0}
        assert emu.login()["type"] == "SESSION"  # the rest of the long line was discarded


def test_item13_partial_line_times_out():
    with chain(line_timeout=0.3) as (emu, gw, dev_end, *_):
        dev_end.write(b'{"type":"HEL')  # never terminated
        assert emu.wait_reply() == {"type": "ERROR", "for": "LINE", "code": "GW_LINE_TIMEOUT", "seq": 0}
        assert emu.login()["type"] == "SESSION"


def test_item13_backend_unreachable_reported():
    with make_http_client() as http:
        gw = Gateway(http, "http://127.0.0.1:9")  # nothing listens on port 9
        reply = json.loads(gw.handle_line('{"type":"HELLO","device_id":"SIM-DEV-ZED-001","proto":"UART_V1"}'))
    assert reply == {"type": "ERROR", "for": "HELLO", "code": "GW_BACKEND_UNREACHABLE", "seq": 0}


def test_item13_line_assembler_limits_unit():
    t = [0.0]
    asm = LineAssembler(max_bytes=8, timeout=2.0, clock=lambda: t[0])
    assert asm.feed(b"1234567\n") == [("line", "1234567")]          # 8 bytes incl. \n: allowed
    assert asm.feed(b"12345678") == [("error", "GW_LINE_TOO_LONG")]  # 9th byte would not fit
    assert asm.feed(b"rest\nok\n") == [("line", "ok")]               # remainder discarded
    asm.feed(b"abc")
    t[0] = 2.5
    assert asm.check_timeout() == [("error", "GW_LINE_TIMEOUT")]
    assert asm.feed(b"\xff\n") == [("error", "GW_BAD_JSON")]


def test_item13_gateway_holds_no_signing_capability():
    src = (REPO / "gateway" / "uart_gateway.py").read_text(encoding="utf-8")
    for forbidden in ("sign_evidence", "sign_telemetry", "Ed25519PrivateKey", "private_key", "seed"):
        assert forbidden not in src


# ------------------------------------------------------------------ registration script

def test_item13_registration_from_file(tmp_path):
    from app.crypto import generate_key_pair
    _, pub = generate_key_pair()
    from app.crypto import public_key_to_hex
    good = tmp_path / "dev.json"
    good.write_text(json.dumps({"device_id": "ZED-PROTO-T1", "name": "ZedBoard test",
                                "public_key_hex": public_key_to_hex(pub),
                                "expected_firmware_sha384": "ab" * 48}), encoding="utf-8")
    dry = register_zedboard.register(api, "", good, settings.admin_api_key, dry_run=True)
    assert dry["would_register"]["hardware_type"] == "ZEDBOARD_PROTOTYPE"
    assert not any(d["device_id"] == "ZED-PROTO-T1" for d in api.get("/api/devices").json())

    done = register_zedboard.register(api, "", good, settings.admin_api_key)
    assert done["hardware_type"] == "ZEDBOARD_PROTOTYPE" and done["is_simulated"] is False
    assert done["expected_measurement_alg"] == "SHA-384"

    with pytest.raises(register_zedboard.RegistrationError, match="already registered"):
        register_zedboard.register(api, "", good, settings.admin_api_key)
    with pytest.raises(register_zedboard.RegistrationError, match="ADMIN_API_KEY"):
        register_zedboard.register(api, "", good, "", replace=True)


@pytest.mark.parametrize("field,value", [
    ("expected_firmware_sha384", "ab" * 32),          # SHA-256 length
    ("expected_firmware_sha384", "AB" * 48),          # uppercase
    ("public_key_hex", "zz" * 32),
    ("device_id", "bad id"),
])
def test_item13_registration_rejects_bad_files(tmp_path, field, value):
    data = {"device_id": "ZED-PROTO-T2", "name": "x", "public_key_hex": "a" * 64,
            "expected_firmware_sha384": "b" * 96, field: value}
    f = tmp_path / "dev.json"
    f.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(register_zedboard.RegistrationError, match="invalid device file"):
        register_zedboard.load_device_file(f)


def test_item13_example_device_file_cannot_be_registered_as_is():
    with pytest.raises(register_zedboard.RegistrationError, match="invalid device file"):
        register_zedboard.load_device_file(REPO / "gateway" / "zedboard_device.example.json")


# ------------------------------------------------------------------ item 14: operator replay test

class _RecordingHttp:
    """Wraps the TestClient and records every POST the gateway makes (path, body, token)."""

    def __init__(self):
        self.client = TestClient(app)
        self.posts = []

    def post(self, url, json=None, headers=None):
        self.posts.append((url, json, (headers or {}).get("X-Device-Session-Token")))
        return self.client.post(url, json=json, headers=headers)


def _wait_for(pred, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    return False


def test_item14_operator_replay_rejected_by_server_and_logged():
    http = _RecordingHttp()
    with chain(gateway=Gateway(http, "")) as (emu, gw, dev_end, gw_end, cap):
        emu.login()
        assert emu.send_reading(2508) == {"type": "ACK", "seq": 1}
        received_before = len(emu.received_lines)
        gw.request_replay()  # what typing "r" + Enter in the gateway console does
        assert _wait_for(lambda: any("OPERATOR REPLAY TEST" in l and "ERR_SEQUENCE_REPLAYED" in l
                                     for l in cap.lines))
        # Nothing was written to the device for the replay: the next reading is still ACKed.
        assert emu.send_reading(2509) == {"type": "ACK", "seq": 2}
        assert len(emu.received_lines) == received_before + 1
    readings = [p for p in http.posts if p[0].endswith("/api/sensor/readings")]
    assert len(readings) == 3
    original, replay = readings[0], readings[1]
    assert replay == original  # identical body (same signature) and same token: nothing re-signed
    replay_lines = [l for l in cap.lines if "OPERATOR REPLAY TEST" in l]
    assert any("seq 1" in l for l in replay_lines)
    assert any("rejected as expected" in l for l in replay_lines)
    assert not any(re.search(r"dauth_[A-Za-z0-9_-]{13,}", l) for l in cap.lines)
    events = _events()
    assert any(e["event_type"] == "TELEMETRY_REJECTED_REPLAY" and e["reason_code"] == "ERR_SEQUENCE_REPLAYED"
               and e["details"].get("seq") == 1 for e in events)
    assert gw.last_replay_result == "ERR_SEQUENCE_REPLAYED"


def test_item14_replay_after_n_acks_runs_once():
    http = _RecordingHttp()
    with chain(gateway=Gateway(http, "", replay_after=2)) as (emu, gw, dev_end, gw_end, cap):
        results = emu.run([2400, 2401, 2402])
        assert results == [{"type": "ACK", "seq": 1}, {"type": "ACK", "seq": 2}, {"type": "ACK", "seq": 3}]
        assert _wait_for(lambda: gw.last_replay_result is not None)
    readings = [p for p in http.posts if p[0].endswith("/api/sensor/readings")]
    assert [p[1]["seq"] for p in readings] == [1, 2, 2, 3]  # one replay of seq 2, right after its ACK
    assert readings[2] == readings[1]
    assert gw.last_replay_result == "ERR_SEQUENCE_REPLAYED"
    assert sum("OPERATOR REPLAY TEST: re-sending" in l for l in cap.lines) == 1


def test_item14_replay_with_nothing_forwarded_sends_nothing():
    http = _RecordingHttp()
    with chain(gateway=Gateway(http, "")) as (emu, gw, dev_end, gw_end, cap):
        emu.login()
        gw.request_replay()
        assert _wait_for(lambda: any("OPERATOR REPLAY TEST" in l and "nothing to replay" in l for l in cap.lines))
    assert not any(p[0].endswith("/api/sensor/readings") for p in http.posts)
    assert gw.last_replay_result is None


def test_item14_new_session_forgets_last_reading():
    http = _RecordingHttp()
    with chain(gateway=Gateway(http, "")) as (emu, gw, dev_end, gw_end, cap):
        emu.login()
        assert emu.send_reading(2508)["type"] == "ACK"
        emu.login()  # HELLO: gateway drops the old session and its stored reading
        gw.request_replay()
        assert _wait_for(lambda: any("nothing to replay" in l for l in cap.lines))
    assert sum(p[0].endswith("/api/sensor/readings") for p in http.posts) == 1


def test_item14_console_commands():
    import io
    from gateway.uart_gateway import console_loop

    class _Gw:
        requests = 0

        def request_replay(self):
            self.requests += 1

    out = io.StringIO()
    gw = _Gw()
    console_loop(gw, io.StringIO("r\n\nhelp\nR\nx\n"), out)
    assert gw.requests == 2
    assert "r + Enter" in out.getvalue()


def test_item14_gateway_still_never_signs():
    import gateway.uart_gateway as mod
    src = (REPO / "gateway" / "uart_gateway.py").read_text(encoding="utf-8")
    for forbidden in ("sign_evidence", "sign_telemetry", "Ed25519PrivateKey", "private_key", "seed",
                      "app.crypto", "cryptography"):
        assert forbidden not in src
    assert not any(name.startswith("sign") for name in dir(mod.Gateway))


# ------------------------------------------------------------------ item 15: demo attack tools

def _sent_readings(emu):
    return [json.loads(l) for l in emu.sent_lines if l.startswith('{"type":"READING"')]


def test_item15_operator_tamper_rejected_and_device_continues():
    http = _RecordingHttp()
    with chain(gateway=Gateway(http, "")) as (emu, gw, dev_end, gw_end, cap):
        emu.login()
        assert emu.send_reading(2508) == {"type": "ACK", "seq": 1}
        gw.request_tamper()  # what typing "t" + Enter in the gateway console does
        reply = emu.send_reading(2508)
        assert reply == {"type": "ERROR", "for": "READING", "code": "ERR_INVALID_TELEMETRY_SIGNATURE", "seq": 2}
        assert emu.send_reading(2510) == {"type": "ACK", "seq": 3}  # device carries on normally
    device_sent = _sent_readings(emu)[1]
    forwarded = [p[1] for p in http.posts if p[0].endswith("/api/sensor/readings")]
    assert len(forwarded) == 3
    tampered = forwarded[1]
    assert device_sent["temperature_centi_c"] == 2508 and tampered["temperature_centi_c"] == 3508
    assert tampered["signature"] == device_sent["signature"]  # NOT re-signed
    assert {k: v for k, v in tampered.items() if k != "temperature_centi_c"} == \
           {k: v for k, v in device_sent.items() if k not in ("type", "temperature_centi_c")}
    assert forwarded[2]["temperature_centi_c"] == 2510  # only one reading was tampered with
    lines = [l for l in cap.lines if "OPERATOR TAMPER TEST" in l]
    assert any("2508 -> 3508" in l and "25.08 C -> 35.08 C" in l and "seq 2" in l for l in lines)
    assert any("rejected as expected" in l and "ERR_INVALID_TELEMETRY_SIGNATURE" in l for l in lines)
    assert any(e["event_type"] == "TELEMETRY_REJECTED_SIGNATURE" and e["details"].get("seq") == 2
               for e in _events())
    stored = api.get("/api/sensor/readings", params={"limit": 50}, headers=ADMIN).json()
    assert not any(r.get("temperature_centi_c") == 3508 for r in stored)
    assert gw.last_tamper_result == "ERR_INVALID_TELEMETRY_SIGNATURE"


def test_item15_tamper_after_n_acks_tampers_exactly_one_reading():
    http = _RecordingHttp()
    with chain(gateway=Gateway(http, "", tamper_after=1)) as (emu, gw, *_):
        results = emu.run([2508, 2600, 2700])
    assert results == [{"type": "ACK", "seq": 1},
                       {"type": "ERROR", "for": "READING", "code": "ERR_INVALID_TELEMETRY_SIGNATURE", "seq": 2},
                       {"type": "ACK", "seq": 3}]
    temps = [p[1]["temperature_centi_c"] for p in http.posts if p[0].endswith("/api/sensor/readings")]
    assert temps == [2508, 3600, 2700]


def test_item15_console_tamper_command():
    import io
    from gateway.uart_gateway import console_loop

    class _Gw:
        replays = tampers = 0

        def request_replay(self):
            self.replays += 1

        def request_tamper(self):
            self.tampers += 1

    gw = _Gw()
    out = io.StringIO()
    console_loop(gw, io.StringIO("t\nT\nr\n"), out)
    assert (gw.tampers, gw.replays) == (2, 1)
    assert "t + Enter" in out.getvalue()


def test_item15_gateway_still_never_signs():
    src = (REPO / "gateway" / "uart_gateway.py").read_text(encoding="utf-8")
    for forbidden in ("sign_evidence", "sign_telemetry", "Ed25519PrivateKey", "private_key", "seed",
                      "app.crypto", "cryptography"):
        assert forbidden not in src


def _register_test_device(device_id):
    from app.crypto import generate_key_pair, public_key_to_hex
    _, pub = generate_key_pair()
    r = api.post("/api/devices/register", headers=ADMIN, json={
        "device_id": device_id, "name": "ZedBoard test (impostor target)",
        "public_key_hex": public_key_to_hex(pub), "expected_firmware_hash": "ab" * 48,
        "hardware_type": "ZEDBOARD_PROTOTYPE"})
    assert r.status_code == 200, r.text
    return next(d for d in api.get("/api/devices").json() if d["device_id"] == device_id)


def test_item15_impostor_login_rejected_and_registration_untouched():
    from gateway.device_emulator import DEMO_SEED_HEX, impostor_report
    before = _register_test_device("ZED-PROTO-IMP-T1")
    with chain() as (emu, gw, dev_end, *_):
        imp = DeviceEmulator(dev_end, device_id="ZED-PROTO-IMP-T1", impostor=True, reply_timeout=10)
        assert imp.label == "IMPOSTOR"
        reply = imp.login()
        assert reply == {"type": "ERROR", "for": "EVIDENCE", "code": "ERR_INVALID_SIGNATURE", "seq": 0}
        assert imp.session_id is None and not gw.has_session
        report = impostor_report(imp, reply)
    after = next(d for d in api.get("/api/devices").json() if d["device_id"] == "ZED-PROTO-IMP-T1")
    assert after == before  # key, status, firmware policy, last_authenticated_at unchanged
    assert all(l.startswith("IMPOSTOR") for l in report)
    assert any("ERR_INVALID_SIGNATURE" in l and "rejected" in l for l in report)
    assert any(e["event_type"] == "VERIFY_FAILED_SIGNATURE" and e["device_id"] == "ZED-PROTO-IMP-T1"
               for e in _events())
    demo_pub = DeviceEmulator(None)._key.public_key().public_bytes_raw()
    assert imp._key.public_key().public_bytes_raw() != demo_pub
    assert bytes.fromhex(DEMO_SEED_HEX) not in (imp._key.private_bytes_raw(),)


def test_item15_impostor_keys_are_fresh_and_unregistered_id_rejected():
    a, b = DeviceEmulator(None, impostor=True), DeviceEmulator(None, impostor=True)
    assert a._key.public_key().public_bytes_raw() != b._key.public_key().public_bytes_raw()
    with chain() as (emu, gw, dev_end, *_):
        imp = DeviceEmulator(dev_end, device_id="ZED-PROTO-NOT-REGISTERED", impostor=True, reply_timeout=10)
        assert imp.login() == {"type": "ERROR", "for": "HELLO", "code": "ERR_UNKNOWN_DEVICE", "seq": 0}


def _load_unauth_script():
    import importlib.util
    path = REPO / "scripts" / "demo_unauthenticated_post.py"
    spec = importlib.util.spec_from_file_location("demo_unauthenticated_post", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_item15_unauthenticated_post_script_rejected_with_reason():
    mod = _load_unauth_script()
    body = mod.build_reading("SIM-DEV-ZED-001")
    assert set(body) == {"device_id", "protocol_version", "session_id", "seq", "timestamp",
                         "temperature_centi_c", "signature"}
    assert body["protocol_version"] == "SENSOR_V2" and len(body["signature"]) == 128
    before = len(api.get("/api/sensor/readings", params={"limit": 500}, headers=ADMIN).json())
    result = mod.post_unauthenticated(api, "", "SIM-DEV-ZED-001", admin_key=settings.admin_api_key)
    assert result["status"] == 401  # not 422: the body is well-formed, only the token is missing
    assert result["reason_code"] == "ERR_MISSING_SESSION_TOKEN"
    assert result["reason_source"] == "server audit log"
    after = len(api.get("/api/sensor/readings", params={"limit": 500}, headers=ADMIN).json())
    assert after == before


def test_item15_unauthenticated_post_script_without_admin_key_still_reports_status():
    mod = _load_unauth_script()
    result = mod.post_unauthenticated(api, "", "SIM-DEV-ZED-001", admin_key=None)
    assert result["status"] == 401
    assert result["reason_code"] in ("ERR_MISSING_SESSION_TOKEN", None)
    lines = mod.format_result(result)
    assert any("401" in l for l in lines)
    assert settings.admin_api_key not in "\n".join(lines)


def test_item15_impostor_does_not_disturb_the_real_devices_session():
    with chain() as (emu, gw, *_):
        emu.login()
        assert emu.send_reading(2508) == {"type": "ACK", "seq": 1}
        with chain() as (_, imp_gw, imp_dev_end, *__):  # attacker's own link and gateway
            imp = DeviceEmulator(imp_dev_end, device_id=DEMO_DEVICE_ID, impostor=True, reply_timeout=10)
            assert imp.login()["code"] == "ERR_INVALID_SIGNATURE"
        assert emu.send_reading(2509) == {"type": "ACK", "seq": 2}  # real session still valid
