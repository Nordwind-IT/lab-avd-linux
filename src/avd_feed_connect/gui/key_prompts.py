"""Security key prompts of a FreeRDP session, shown by the app (no GTK here).

When the app asks for it, the bundled sdl-freerdp (patch 0008) does not show
its own SDL dialogs for the WebAuthn security key. It asks the app instead,
over a private socket pair: the app keeps one end, FreeRDP gets the other as an
inherited descriptor named in FREERDP_EXTERNAL_PROMPT_FD.

Lines on the socket, UTF-8, ending in "\\n", <id> is a decimal number:

  FreeRDP -> app   "pin-request <id> <target>"   ask the user for the PIN
                   "pin-abort <id>"              FreeRDP stopped waiting
                   "touch-start <id>"            show "touch your security key"
                   "touch-end <id>"              hide it again
  app -> FreeRDP   "pin <id> <PIN>"              the PIN for request <id>
                   "cancel <id>"                 the user cancelled request <id>

Why a socket and not the terminal FreeRDP already runs on: the app copies
everything FreeRDP prints on its terminal into the session log, and the
terminal echoes input unless FreeRDP turned echo off in time. The socket is
never copied anywhere, so the PIN cannot end up in the log, and a late answer
cannot be echoed or read as the answer to another prompt.

Rules for this module: the PIN is never logged, printed, stored in a file or
put into the environment. Everything FreeRDP sends here is safe to log (it
never contains the PIN).

While a PIN request is open, FreeRDP sends no keys to the session and drops
its keyboard grab, so a PIN typed into the session window by mistake stays
local.
"""
import socket
import sys
import threading
from dataclasses import dataclass

ENV_VAR = "FREERDP_EXTERNAL_PROMPT_FD"
# AVD_KEY_PROMPTS=app turns the app-side prompts on; anything else keeps
# FreeRDP's own SDL dialogs (opt-in while the focus handling is new).
OPT_IN_VAR = "AVD_KEY_PROMPTS"
# FreeRDP reads answer lines of at most 511 bytes. A CTAP2 PIN has at most 63.
MAX_PIN_BYTES = 255
# Lines from FreeRDP are short; anything longer is not ours and is skipped.
MAX_LINE_BYTES = 1024


@dataclass(frozen=True)
class PinRequest:
    request_id: int
    target: str


@dataclass(frozen=True)
class PinAborted:
    request_id: int


@dataclass(frozen=True)
class TouchStarted:
    wait_id: int


@dataclass(frozen=True)
class TouchEnded:
    wait_id: int


def decide(environ, display_is_x11):
    """Whether to offer FreeRDP the app-side prompts, and the session log note
    that says why. Only with AVD_KEY_PROMPTS=app, and only when the app's own
    windows are X11 windows: then the dialog can be made transient for the
    session window and activated. On native Wayland the app has no way to
    bring a window in front of the (XWayland) session, so the PIN dialog could
    open behind it; FreeRDP's own dialog is the safer choice there."""
    if environ.get(OPT_IN_VAR, "").strip().lower() != "app":
        return False, "FreeRDP's own dialogs (AVD_KEY_PROMPTS=app uses the app's)"
    if not display_is_x11:
        return False, ("FreeRDP's own dialogs: the app runs on native Wayland and "
                       "cannot bring its dialog in front of the session")
    return True, "app dialogs offered to FreeRDP (AVD_KEY_PROMPTS=app)"


def without_prompt_env(env):
    """A copy of env without the descriptor variable, so a value inherited from
    the app's own environment can never reach FreeRDP."""
    env = dict(env)
    env.pop(ENV_VAR, None)
    return env


def _number(text):
    """A request id: plain ASCII digits only, nothing FreeRDP would not send."""
    if not text or len(text) > 20 or not all("0" <= c <= "9" for c in text):
        return None
    return int(text)


def parse_line(line):
    """Turn one line from FreeRDP (bytes, without the newline) into an event,
    or None if it is not a line of the protocol."""
    text = line.decode("utf-8", "replace").rstrip("\r")
    kind, _, rest = text.partition(" ")
    if kind == "pin-request":
        number, _, target = rest.partition(" ")
        request_id = _number(number)
        return PinRequest(request_id, target.strip()) if request_id is not None else None
    request_id = _number(rest)
    if request_id is None:
        return None
    if kind == "pin-abort":
        return PinAborted(request_id)
    if kind == "touch-start":
        return TouchStarted(request_id)
    if kind == "touch-end":
        return TouchEnded(request_id)
    return None


def describe(event):
    """One session log line for an event. Never contains a PIN: events only
    carry what FreeRDP sent, and FreeRDP never sends the PIN."""
    if isinstance(event, PinRequest):
        return f"[AVD prompt] PIN request {event.request_id} for {event.target}: showing the PIN dialog"
    if isinstance(event, PinAborted):
        return f"[AVD prompt] PIN request {event.request_id} given up by FreeRDP (timeout or disconnect)"
    if isinstance(event, TouchStarted):
        return f"[AVD prompt] touch wait {event.wait_id} started: showing the touch notice"
    return f"[AVD prompt] touch wait {event.wait_id} ended: hiding the touch notice"


class LineSplitter:
    """Collect bytes from the socket into whole lines; keep a partial line
    until the rest arrives. A line longer than MAX_LINE_BYTES is dropped,
    whether it arrives in pieces or all at once."""

    def __init__(self):
        self._partial = b""
        self._skipping = False
        self.dropped = 0

    def feed(self, data):
        lines = []
        self._partial += data
        while b"\n" in self._partial:
            line, self._partial = self._partial.split(b"\n", 1)
            if self._skipping:
                self._skipping = False
                continue
            if len(line) > MAX_LINE_BYTES:
                self.dropped += 1
                continue
            lines.append(line)
        if len(self._partial) > MAX_LINE_BYTES:
            self._partial = b""
            self._skipping = True
            self.dropped += 1
        return lines


def pin_is_valid(pin):
    """A PIN the line format can carry: not empty, no line breaks or NUL."""
    return (isinstance(pin, str) and pin != ""
            and not any(c in pin for c in "\r\n\0")
            and len(pin.encode("utf-8")) <= MAX_PIN_BYTES)


def encode_pin_answer(request_id, pin):
    """The answer line as a bytearray, so the caller can wipe it after sending."""
    if not pin_is_valid(pin):
        raise ValueError("the PIN cannot be sent (empty, too long or with a line break)")
    return bytearray(b"pin %d " % request_id) + bytearray(pin.encode("utf-8")) + bytearray(b"\n")


class PromptState:
    """Which prompt is open, so every answer goes to the right request and is
    sent at most once. Main thread only."""

    def __init__(self):
        self.pin_request = None    # PinRequest waiting for the user, or None
        self.touch_wait = None     # id of the touch wait being shown, or None

    def handle(self, event):
        """Apply one event; return what the UI has to do: "show-pin",
        "close-pin", "show-touch", "hide-touch" or None."""
        if isinstance(event, PinRequest):
            # FreeRDP asks one PIN at a time; a new request means it gave up
            # on the old one, so the old dialog is replaced.
            self.pin_request = event
            return "show-pin"
        if isinstance(event, PinAborted):
            if self.pin_request and self.pin_request.request_id == event.request_id:
                self.pin_request = None
                return "close-pin"
            return None
        if isinstance(event, TouchStarted):
            self.touch_wait = event.wait_id
            return "show-touch"
        if isinstance(event, TouchEnded) and event.wait_id == self.touch_wait:
            self.touch_wait = None
            return "hide-touch"
        return None

    def take_pin_request(self, request_id):
        """True exactly once for the request that is still open; False for a
        dialog that was replaced or aborted (its answer must not be sent)."""
        if self.pin_request is None or self.pin_request.request_id != request_id:
            return False
        self.pin_request = None
        return True

    def reset(self):
        self.pin_request = None
        self.touch_wait = None


class PromptChannel:
    """The app's end of the socket pair for one FreeRDP process.

    read_events and close run on the session reader thread, send_pin and
    send_cancel on the GTK main thread. A stream socket can be read and written
    concurrently, but it must not be closed while a send is under way (the
    descriptor number could be reused by another file): _send_lock orders them."""

    def __init__(self):
        self._sock, self._child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self._lines = LineSplitter()
        self._send_lock = threading.Lock()
        self.closed = False

    def child_fd(self):
        return self._child.fileno()

    def child_env(self, env):
        """A copy of env that tells FreeRDP which descriptor to use. Only the
        descriptor number goes into the environment."""
        env = dict(env)
        env[ENV_VAR] = str(self.child_fd())
        return env

    def spawned(self):
        """FreeRDP has its copy of the child end now; drop ours, so FreeRDP
        sees end-of-file only when the app closes its own end."""
        if self._child is not None:
            self._child.close()
            self._child = None

    def fileno(self):
        return self._sock.fileno()

    def read_events(self, log=None):
        """Read what FreeRDP sent. Returns a list of events, or None once
        FreeRDP closed the socket. Writes one line per event (and per ignored
        line) to the session log; FreeRDP never sends the PIN."""
        try:
            data = self._sock.recv(4096)
        except OSError as error:
            self._log(log, f"[AVD prompt] reading from FreeRDP failed: {error}")
            return None
        if not data:
            return None
        events = []
        dropped_before = self._lines.dropped
        for line in self._lines.feed(data):
            event = parse_line(line)
            if event is None:
                self._log(log, "[AVD prompt] ignored a line FreeRDP sent that is not a prompt request")
                continue
            self._log(log, describe(event))
            events.append(event)
        if self._lines.dropped != dropped_before:
            self._log(log, "[AVD prompt] ignored an overlong line from FreeRDP")
        return events

    def send_pin(self, request_id, pin):
        """Pass the PIN to FreeRDP. Returns None on success or the reason it
        failed (never containing the PIN)."""
        try:
            line = encode_pin_answer(request_id, pin)
        except ValueError as error:
            return str(error)
        try:
            return self._send(line)
        finally:
            # Python cannot wipe str copies, but this buffer at least is gone.
            line[:] = bytes(len(line))

    def send_cancel(self, request_id):
        """Tell FreeRDP the user cancelled. Returns None or the failure reason."""
        return self._send(b"cancel %d\n" % request_id)

    def _send(self, data):
        with self._send_lock:
            if self.closed:
                return "the session has ended"
            try:
                self._sock.sendall(data)
                return None
            except OSError as error:
                return f"{type(error).__name__}: {error.strerror or error}"

    def close(self):
        self.spawned()
        with self._send_lock:
            if not self.closed:
                self.closed = True
                self._sock.close()

    @staticmethod
    def _log(log, text):
        if log is None:
            return
        try:
            log.write((text + "\n").encode("utf-8", "replace"))
            log.flush()
        except (OSError, ValueError) as error:
            # The session log is best effort, like the PTY copy; say why.
            print(f"Could not write the session log: {type(error).__name__}", file=sys.stderr)
