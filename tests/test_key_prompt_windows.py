"""The GTK security key windows answer FreeRDP over the socket (needs a display)."""
import os
import socket

import pytest

pytest.importorskip('gi')
import gi
try:
    gi.require_version('Gtk', '4.0')
except ValueError:
    pytest.skip('GTK typelibs are unavailable', allow_module_level=True)
from gi.repository import Gtk, GLib
if not Gtk.init_check():
    pytest.skip('GTK display is unavailable', allow_module_level=True)

from avd_feed_connect.gui import key_prompts as kp
from avd_feed_connect.gui.key_prompt_windows import KeyPrompts


def drain():
    context = GLib.MainContext.default()
    for _ in range(200):
        if not context.pending():
            break
        context.iteration(False)


def windows():
    return [w for w in Gtk.Window.list_toplevels() if w.get_visible()]


@pytest.fixture
def setup():
    channel = kp.PromptChannel()
    freerdp = socket.socket(fileno=os.dup(channel.child_fd()))
    freerdp.settimeout(5)
    channel.spawned()
    prompts = KeyPrompts(channel, 'Finance PC')
    yield prompts, freerdp
    prompts.close_all()
    drain()
    freerdp.close()
    channel.close()


def pin_dialog():
    found = [w for w in windows() if 'Finance PC' in (w.get_title() or '')]
    assert len(found) == 1
    return found[0]


def find(widget, kind):
    child = widget.get_first_child()
    while child is not None:
        if isinstance(child, kind):
            return child
        result = find(child, kind)
        if result is not None:
            return result
        child = child.get_next_sibling()
    return None


def test_enter_sends_the_pin_and_closes_the_dialog(setup):
    prompts, freerdp = setup
    prompts.handle([kp.PinRequest(1, 'host')])
    drain()
    dialog = pin_dialog()
    entry = find(dialog, Gtk.PasswordEntry)
    entry.set_text('1234')
    entry.emit('activate')
    drain()
    assert freerdp.recv(100) == b'pin 1 1234\n'
    assert not [w for w in windows() if 'Finance PC' in (w.get_title() or '')]


def test_closing_the_dialog_cancels_and_a_replaced_dialog_sends_nothing(setup):
    prompts, freerdp = setup
    prompts.handle([kp.PinRequest(1, 'host'), kp.PinRequest(2, 'host')])
    drain()
    pin_dialog().close()
    drain()
    assert freerdp.recv(100) == b'cancel 2\n'


def test_aborted_request_closes_without_an_answer(setup):
    prompts, freerdp = setup
    prompts.handle([kp.PinRequest(3, 'host'), kp.PinAborted(3)])
    drain()
    assert not [w for w in windows() if 'Finance PC' in (w.get_title() or '')]
    freerdp.settimeout(0.2)
    with pytest.raises(socket.timeout):
        freerdp.recv(100)


def test_touch_notice_follows_the_wait(setup):
    prompts, _freerdp = setup
    prompts.handle([kp.TouchStarted(7)])
    drain()
    assert any(w.get_title() == 'Security key' for w in windows())
    prompts.handle([kp.TouchEnded(7)])
    drain()
    assert not any(w.get_title() == 'Security key' for w in windows())
