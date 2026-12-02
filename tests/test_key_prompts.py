"""Security key prompt protocol between the app and FreeRDP (no GTK needed)."""
import hashlib
import io
import os
import pty
import select
import socket
import subprocess
import sys
import textwrap
import time

import pytest

from avd_feed_connect.gui import key_prompts as kp

PIN = "4711-unique-test-pin"


@pytest.mark.parametrize("line,expected", [
    (b"pin-request 1 host.example.com", kp.PinRequest(1, "host.example.com")),
    (b"pin-request 12 ", kp.PinRequest(12, "")),
    (b"pin-request 3 host\r", kp.PinRequest(3, "host")),
    (b"pin-abort 4", kp.PinAborted(4)),
    (b"touch-start 1733130000000000000", kp.TouchStarted(1733130000000000000)),
    (b"touch-end 5", kp.TouchEnded(5)),
])
def test_parse_valid_lines(line, expected):
    assert kp.parse_line(line) == expected


@pytest.mark.parametrize("line", [
    b"", b"Browse to: https://login.microsoftonline.com/x", b"pin-request host",
    b"pin-request -1 host", b"touch-start", b"touch-start 1 2", b"touch-end x",
    "touch-end ١".encode(), b"pin 1 1234", b"cancel 1", b"pin-abort 123456789012345678901",
])
def test_parse_rejects_other_lines(line):
    assert kp.parse_line(line) is None


def test_splitter_keeps_partial_lines_and_drops_overlong_ones():
    lines = kp.LineSplitter()
    assert lines.feed(b"touch-st") == []
    assert lines.feed(b"art 1\ntouch-end 1\npin-") == [b"touch-start 1", b"touch-end 1"]
    assert lines.feed(b"abort 2\n") == [b"pin-abort 2"]
    assert lines.feed(b"x" * (kp.MAX_LINE_BYTES + 1)) == []
    assert lines.feed(b"still the same long line\ntouch-end 3\n") == [b"touch-end 3"]
    assert lines.dropped == 1


@pytest.mark.parametrize("pin,valid", [
    ("1234", True), ("pässwörd", True), ("", False), ("12\n34", False),
    ("12\r", False), ("1\0", False), ("x" * kp.MAX_PIN_BYTES, True),
    ("x" * (kp.MAX_PIN_BYTES + 1), False), (None, False),
])
def test_pin_validation(pin, valid):
    assert kp.pin_is_valid(pin) is valid


def test_encode_pin_answer():
    assert bytes(kp.encode_pin_answer(7, "1234")) == b"pin 7 1234\n"
    with pytest.raises(ValueError) as error:
        kp.encode_pin_answer(7, "12\n34")
    assert "12" not in str(error.value)


def test_state_answers_only_the_open_request_once():
    state = kp.PromptState()
    assert state.handle(kp.PinRequest(1, "host")) == "show-pin"
    # A second request replaces the first: FreeRDP gave up on request 1.
    assert state.handle(kp.PinRequest(2, "host")) == "show-pin"
    assert state.take_pin_request(1) is False
    assert state.take_pin_request(2) is True
    assert state.take_pin_request(2) is False


def test_state_abort_closes_only_its_own_request():
    state = kp.PromptState()
    state.handle(kp.PinRequest(5, "host"))
    assert state.handle(kp.PinAborted(4)) is None
    assert state.handle(kp.PinAborted(5)) == "close-pin"
    assert state.take_pin_request(5) is False


def test_state_touch_notice_follows_the_current_wait():
    state = kp.PromptState()
    assert state.handle(kp.TouchStarted(1)) == "show-touch"
    assert state.handle(kp.TouchStarted(2)) == "show-touch"
    assert state.handle(kp.TouchEnded(1)) is None
    assert state.handle(kp.TouchEnded(2)) == "hide-touch"
    assert state.handle(kp.TouchEnded(2)) is None


@pytest.mark.parametrize("value,x11,offer", [
    (None, True, False), ("", True, False), ("sdl", True, False), ("on", True, False),
    ("app", True, True), (" APP ", True, True), ("app", False, False),
])
def test_prompts_are_opt_in_and_x11_only(value, x11, offer):
    env = {} if value is None else {kp.OPT_IN_VAR: value}
    offered, note = kp.decide(env, x11)
    assert offered is offer
    assert note.startswith("app dialogs") is offer
    if value == "app" and not x11:
        assert "Wayland" in note


def test_inherited_descriptor_variable_never_reaches_freerdp():
    env = {"PATH": "/bin", kp.ENV_VAR: "3"}
    assert kp.without_prompt_env(env) == {"PATH": "/bin"}
    assert env[kp.ENV_VAR] == "3"


def test_overlong_line_in_one_read_is_dropped():
    lines = kp.LineSplitter()
    long_line = b"pin-request 1 " + b"x" * kp.MAX_LINE_BYTES
    assert lines.feed(long_line + b"\ntouch-end 2\n") == [b"touch-end 2"]
    assert lines.dropped == 1


def test_channel_env_only_names_the_descriptor():
    channel = kp.PromptChannel()
    try:
        env = channel.child_env({"PATH": "/bin"})
        assert env == {"PATH": "/bin", kp.ENV_VAR: str(channel.child_fd())}
    finally:
        channel.close()


def test_send_after_close_reports_the_reason_without_the_pin():
    channel = kp.PromptChannel()
    channel.close()
    reason = channel.send_pin(1, PIN)
    assert reason and PIN not in reason
    assert channel.send_cancel(1)


def test_cancel_and_stale_requests_on_the_wire():
    channel = kp.PromptChannel()
    freerdp = socket.socket(fileno=os.dup(channel.child_fd()))
    channel.spawned()
    try:
        freerdp.sendall(b"pin-request 1 host\npin-request 2 host\n")
        log = io.BytesIO()
        events = channel.read_events(log)
        state = kp.PromptState()
        assert [state.handle(e) for e in events] == ["show-pin", "show-pin"]
        assert state.take_pin_request(1) is False     # replaced dialog sends nothing
        assert state.take_pin_request(2) is True
        assert channel.send_cancel(2) is None
        assert freerdp.recv(100) == b"cancel 2\n"
        freerdp.close()
        assert channel.read_events(log) is None       # FreeRDP gone: end-of-file
    finally:
        channel.close()


def test_answer_after_abort_is_not_sent():
    channel = kp.PromptChannel()
    freerdp = socket.socket(fileno=os.dup(channel.child_fd()))
    channel.spawned()
    try:
        freerdp.sendall(b"pin-request 4 host\npin-abort 4\n")
        state = kp.PromptState()
        actions = [state.handle(e) for e in channel.read_events(io.BytesIO())]
        assert actions == ["show-pin", "close-pin"]
        # The user answers the (already closing) dialog late: nothing goes out.
        assert state.take_pin_request(4) is False
        freerdp.settimeout(0.2)
        with pytest.raises(socket.timeout):
            freerdp.recv(100)
    finally:
        freerdp.close()
        channel.close()


def test_peer_death_is_reported_without_the_pin(capsys):
    channel = kp.PromptChannel()
    freerdp = socket.socket(fileno=os.dup(channel.child_fd()))
    channel.spawned()
    freerdp.close()                                   # FreeRDP died
    try:
        assert channel.read_events(io.BytesIO()) is None
        reason = channel.send_pin(1, PIN)
        assert reason and PIN not in reason
    finally:
        channel.close()
    assert channel.send_pin(1, PIN) == "the session has ended"
    out, err = capsys.readouterr()
    assert PIN not in out + err


# A stand-in for sdl-freerdp with patch 0008: it runs on a PTY like the real
# client, asks for the PIN over the socket and prints only a digest of what it
# received, then waits until the app closes the socket.
FAKE_FREERDP = textwrap.dedent("""
    import hashlib, os, socket, sys
    sock = socket.socket(fileno=int(os.environ["FREERDP_EXTERNAL_PROMPT_FD"]))
    print("[INFO][com.freerdp.client.SDL.prompt] webauthn-ui: PIN request 1 sent", flush=True)
    sock.sendall(b"touch-start 9\\ntouch-end 9\\npin-request 1 host.example.com\\n")
    answer = b""
    while not answer.endswith(b"\\n"):
        answer += sock.recv(1)
    pin = answer[len(b"pin 1 "):-1]
    print("received digest", hashlib.sha256(pin).hexdigest(), flush=True)
    sock.recv(1)   # block until the app closes its end
""")


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="needs Linux /proc")
def test_pin_reaches_freerdp_but_no_log_output_argv_or_environment(tmp_path, capsys):
    """Protocol level, runs without GTK: feed a PIN through the channel with a
    FreeRDP stand-in on a real PTY (echo left ON; this loop mirrors the
    production one, which test_gui_accounts drives where GTK is available)
    and check it is absent from the PTY copy that becomes the session log,
    the session log itself, the app's stdout and
    stderr, the child's argv and environment and every file written."""
    channel = kp.PromptChannel()
    master, slave = pty.openpty()
    log_path = tmp_path / "session.log"
    script = tmp_path / "fake_freerdp.py"
    script.write_text(FAKE_FREERDP)
    env = channel.child_env(os.environ)
    proc = subprocess.Popen([sys.executable, str(script)], env=env, stdin=slave, stdout=slave,
                            stderr=slave, start_new_session=True, close_fds=True,
                            pass_fds=(channel.child_fd(),))
    os.close(slave)
    channel.spawned()
    state = kp.PromptState()
    pty_copy = b""
    try:
        with open(log_path, "xb") as log:
            deadline = time.monotonic() + 20
            answered = False
            while b"received digest" not in pty_copy and time.monotonic() < deadline:
                ready, _, _ = select.select([master, channel], [], [], 0.5)
                if master in ready:
                    data = os.read(master, 4096)
                    log.write(data)              # what the GUI does with PTY output
                    pty_copy += data
                if channel in ready:
                    for event in channel.read_events(log) or []:
                        if state.handle(event) == "show-pin":
                            assert state.take_pin_request(event.request_id)
                            assert channel.send_pin(event.request_id, PIN) is None
                            answered = True
            assert answered
            assert hashlib.sha256(PIN.encode()).hexdigest().encode() in pty_copy
            with open(f"/proc/{proc.pid}/cmdline", "rb") as f:
                argv = f.read()
            with open(f"/proc/{proc.pid}/environ", "rb") as f:
                environ = f.read()
    finally:
        channel.close()
        proc.wait(timeout=10)
        os.close(master)

    secret = PIN.encode()
    log_text = log_path.read_bytes()
    assert b"[AVD prompt] PIN request 1 for host.example.com" in log_text
    assert b"touch wait 9 started" in log_text
    assert secret not in pty_copy
    assert secret not in log_text
    assert secret not in argv and secret not in environ
    assert PIN not in str(env)
    out, err = capsys.readouterr()
    assert PIN not in out and PIN not in err
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert secret not in path.read_bytes(), path
