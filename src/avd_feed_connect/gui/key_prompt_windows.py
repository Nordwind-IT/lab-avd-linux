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
from . import key_prompts  # noqa: E402
from .localization import create  # noqa: E402

try:
    gi.require_version("GdkX11", "4.0")
    from gi.repository import GdkX11  # noqa: E402
except (ValueError, ImportError):
    GdkX11 = None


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


class KeyPrompts:
    """The PIN dialog and the touch notice for one FreeRDP session."""

    def __init__(self, channel, resource_title):
        self._channel = channel
        self._resource = resource_title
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
        # No transient parent: the session window belongs to FreeRDP, and a
        # parent from the launcher could stack the dialog below the session.
        # No keep-above either, the dialog must not float over other apps.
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
        cancel_button = create(Gtk.Button, label=tr("Cancel"))
        ok_button = create(Gtk.Button, label=tr("Continue"))
        ok_button.add_css_class("suggested-action")
        buttons = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        buttons.set_halign(Gtk.Align.END)
        buttons.append(cancel_button)
        buttons.append(ok_button)
        for widget in (heading, intro, entry, buttons):
            box.append(widget)
        win.set_child(box)
        open_ = [True]

        def finish(pin=None):
            """Answer once: the PIN, or cancel when pin is None. Sends nothing
            if this dialog was replaced or FreeRDP gave up on the request."""
            if not open_[0]:
                return
            open_[0] = False
            if self._state.take_pin_request(request_id):
                failure = (self._channel.send_pin(request_id, pin) if pin is not None
                           else self._channel.send_cancel(request_id))
                if failure:
                    # FreeRDP times out on its own; the reason never holds the PIN.
                    print(f"Security key prompt: could not answer FreeRDP ({failure})",
                          file=sys.stderr)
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

        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", on_key)
        win.add_controller(keys)
        entry.connect("activate", submit)
        ok_button.connect("clicked", submit)
        cancel_button.connect("clicked", lambda *_: finish())
        win.connect("close-request", lambda *_: (finish(), True)[1])
        win.connect("destroy", lambda *_: finish())
        self._close_pin_dialog = close_without_answer
        win.set_focus(entry)
        win.present()
        entry.grab_focus()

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
