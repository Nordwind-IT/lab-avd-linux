"""GTK windows for the security key prompts of one FreeRDP session.

Kept thin on purpose: which prompt is open and where an answer may go is
decided in key_prompts.py (tested without GTK). Everything here runs on the
GTK main thread; the session reader thread hands events over with
GLib.idle_add(prompts.handle, events).
"""
import sys

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gdk, GLib, Gtk  # noqa: E402

from ..i18n import _ as tr  # noqa: E402
from . import key_prompts, x11focus  # noqa: E402
from .localization import create  # noqa: E402

try:
    gi.require_version("GdkX11", "4.0")
    from gi.repository import GdkX11  # noqa: E402
except (ValueError, ImportError):
    GdkX11 = None

# Show the "click here" hint when the dialog has no keyboard focus this long
# after it opened.
FOCUS_HINT_MS = 1500


def display_is_x11():
    """True if the app's own windows are X11 windows (X11 session, or the app
    forced onto XWayland); only then can the PIN dialog be stacked above the
    session window and activated."""
    display = Gdk.Display.get_default()
    return GdkX11 is not None and isinstance(display, GdkX11.X11Display)


def _padded_box(margin, spacing):
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=spacing)
    for side in ("top", "bottom", "start", "end"):
        getattr(box, f"set_margin_{side}")(margin)
    return box


def _bring_to_front(win, session_pid):
    """Show win above the FreeRDP session window and ask for the focus. On X11
    the dialog becomes a transient of the session window (stacked above it,
    not above other apps) and is activated with the current server time."""
    win.realize()
    surface = win.get_surface()
    if session_pid and GdkX11 is not None and isinstance(surface, GdkX11.X11Surface):
        timestamp = GdkX11.x11_get_server_time(surface)
        if not x11focus.place_above_pid(surface.get_xid(), session_pid, timestamp):
            print("Security key prompt: session window not found, showing the dialog "
                  "without a parent", file=sys.stderr)
    win.present()


class KeyPrompts:
    """The PIN dialog and the touch notice for one FreeRDP session."""

    def __init__(self, channel, resource_title, session_pid=None):
        self._channel = channel
        self._resource = resource_title
        self._session_pid = session_pid
        self._state = key_prompts.PromptState()
        self._close_pin_dialog = None   # closes the open PIN dialog without answering
        self._notice = None

    def handle(self, events):
        """Show or close windows for the events FreeRDP sent (idle callback)."""
        for event in events:
            action = self._state.handle(event)
            if action == "show-pin":
                self._show_pin_dialog(event.request_id)
            elif action == "close-pin":
                self._close_pin()
            elif action == "show-touch":
                self._show_notice()
            elif action == "hide-touch":
                self._close_notice()
        return GLib.SOURCE_REMOVE

    def close_all(self):
        """The session ended or the socket closed: nothing waits any more."""
        self._state.reset()
        self._close_pin()
        self._close_notice()
        return GLib.SOURCE_REMOVE

    # ---- PIN dialog ------------------------------------------------------
    def _close_pin(self):
        if self._close_pin_dialog:
            self._close_pin_dialog()

    def _show_pin_dialog(self, request_id):
        # A new request replaces an open dialog. The state already points at
        # the new request, so the old dialog closes without sending anything.
        self._close_pin()
        # No keep-above: the dialog must not float over other apps. It is
        # stacked above the session window only (see _bring_to_front).
        win = create(Gtk.Window,
                     title=tr("Security key PIN — {resource}").format(resource=self._resource),
                     resizable=False)
        win.set_default_size(420, -1)
        box = _padded_box(22, 14)
        heading = create(Gtk.Label, label=tr("Enter the PIN of your security key"), xalign=0)
        heading.add_css_class("hero-title")
        intro = create(Gtk.Label, xalign=0, wrap=True,
                       label=tr("{resource} asks you to confirm with your security key.")
                       .format(resource=self._resource))
        intro.add_css_class("hero-sub")
        # PasswordEntry: masked, and GTK keeps its text in non-swappable memory.
        entry = Gtk.PasswordEntry()
        entry.set_hexpand(True)
        entry.set_property("placeholder-text", tr("PIN").render())
        # Shown when the window manager did not give this dialog the keyboard.
        # FreeRDP ignores keys while it waits for the PIN, so nothing typed in
        # the session window reaches the remote host; this tells the user why.
        focus_hint = create(Gtk.Label, xalign=0, wrap=True, visible=False,
                            label=tr("This window does not have the keyboard focus yet. "
                                     "Click into the PIN field, then type your PIN."))
        focus_hint.add_css_class("error")
        cancel_button = create(Gtk.Button, label=tr("Cancel"))
        ok_button = create(Gtk.Button, label=tr("Continue"))
        ok_button.add_css_class("suggested-action")
        buttons = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        buttons.set_halign(Gtk.Align.END)
        buttons.append(cancel_button)
        buttons.append(ok_button)
        for widget in (heading, intro, entry, focus_hint, buttons):
            box.append(widget)
        win.set_child(box)
        state = {"open": True, "hint_timer": 0}

        def finish(pin=None):
            """Answer once: the PIN, or cancel when pin is None. Sends nothing
            if this dialog was replaced or FreeRDP gave up on the request. The
            entry is cleared and the window closed on every path."""
            if not state["open"]:
                return
            state["open"] = False
            try:
                if self._state.take_pin_request(request_id):
                    failure = (self._channel.send_pin(request_id, pin) if pin is not None
                               else self._channel.send_cancel(request_id))
                    if failure:
                        # FreeRDP times out on its own; the reason never holds the PIN.
                        print(f"Security key prompt: could not answer FreeRDP ({failure})",
                              file=sys.stderr)
            except Exception as error:      # never leave the PIN in an open dialog
                print(f"Security key prompt: answering FreeRDP failed ({type(error).__name__})",
                      file=sys.stderr)
            finally:
                if state["hint_timer"]:
                    GLib.source_remove(state["hint_timer"])
                    state["hint_timer"] = 0
                entry.set_text("")
                if self._close_pin_dialog is close_without_answer:
                    self._close_pin_dialog = None
                win.destroy()

        def close_without_answer():
            finish()

        def submit(*_):
            pin = entry.get_text()
            if key_prompts.pin_is_valid(pin):
                finish(pin)
            else:
                entry.error_bell()

        def on_key(_controller, keyval, _keycode, _state):
            if keyval == Gdk.KEY_Escape:
                finish()
                return True
            return False

        def check_focus():
            state["hint_timer"] = 0
            if state["open"] and not win.is_active():
                focus_hint.set_visible(True)
            return GLib.SOURCE_REMOVE

        def on_active_changed(*_):
            if win.is_active():
                focus_hint.set_visible(False)
                entry.grab_focus()

        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", on_key)
        win.add_controller(keys)
        entry.connect("activate", submit)
        ok_button.connect("clicked", submit)
        cancel_button.connect("clicked", lambda *_: finish())
        win.connect("close-request", lambda *_: (finish(), True)[1])
        win.connect("destroy", lambda *_: finish())
        win.connect("notify::is-active", on_active_changed)
        self._close_pin_dialog = close_without_answer
        win.set_focus(entry)
        _bring_to_front(win, self._session_pid)
        entry.grab_focus()
        state["hint_timer"] = GLib.timeout_add(FOCUS_HINT_MS, check_focus)

    # ---- touch notice ----------------------------------------------------
    def _show_notice(self):
        if self._notice is not None:
            return
        win = create(Gtk.Window, title=tr("Security key"), resizable=False)
        box = _padded_box(18, 6)
        label = create(Gtk.Label, label=tr("Touch your security key to continue."),
                       wrap=True, xalign=0)
        box.append(label)
        win.set_child(box)
        win.connect("destroy", self._on_notice_destroyed)
        self._notice = win
        # set_visible, not present: the notice must not take the keyboard
        # focus from the session, it only informs.
        win.set_visible(True)

    def _on_notice_destroyed(self, win):
        if self._notice is win:
            self._notice = None

    def _close_notice(self):
        notice, self._notice = self._notice, None
        if notice is not None:
            notice.destroy()
