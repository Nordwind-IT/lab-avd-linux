"""The multi-monitor guard. FreeRDP anchors the layout at the top-left monitor, so
multi-monitor works for any primary — except a staggered layout where no monitor
sits at the top-left corner, which still wedges; there the app falls back to single."""

from avd_feed_connect import display


# (name, is_primary, x, y, w, h)
def test_single_monitor_is_fine():
    assert display.multimon_will_wedge([("eDP-1", True, 0, 0, 2560, 1600)]) is False


def test_empty_or_none_is_fine():
    assert display.multimon_will_wedge([]) is False
    assert display.multimon_will_wedge(None) is False


def test_row_of_monitors_is_fine_for_any_primary():
    # a row, middle monitor primary — the left-most sits at the corner, so FreeRDP
    # anchors there and it works (this is the case #2 fixed).
    mons = [("eDP-1", False, 0, 0, 2560, 1600),
            ("DP-2", True, 2560, 0, 1920, 1080),
            ("DP-1", False, 4480, 0, 1920, 1080)]
    assert display.multimon_will_wedge(mons) is False


def test_l_shape_with_corner_monitor_is_fine():
    # a monitor sits exactly at (min_x, min_y), so the layout can be anchored
    mons = [("A", True, 0, 0, 1920, 1080),
            ("B", False, 1920, 0, 1920, 1080),
            ("C", False, 1920, 1080, 1920, 1080)]
    assert display.multimon_will_wedge(mons) is False


def test_staggered_without_corner_monitor_wedges():
    # left-most monitor is at y=0 but the other is higher (y=-200): nothing sits at
    # (min_x, min_y) = (0, -200), so FreeRDP can't anchor without a negative origin
    mons = [("left", True, 0, 0, 1920, 1080),
            ("right", False, 1920, -200, 1920, 1080)]
    assert display.multimon_will_wedge(mons) is True


# --- remote display scale from Xft.dpi ---
def test_scale_percent_follows_dpi_in_windows_steps():
    assert display.scale_percent_from_dpi(96) == 100
    assert display.scale_percent_from_dpi("120") == 125   # KDE Plasma at 125%
    assert display.scale_percent_from_dpi(144) == 150
    assert display.scale_percent_from_dpi(192) == 200
    assert display.scale_percent_from_dpi(130) == 125     # snaps to the nearest step


def test_scale_percent_stays_in_rdp_range():
    assert display.scale_percent_from_dpi(72) == 100
    assert display.scale_percent_from_dpi(800) == 500


def test_scale_percent_rejects_unusable_values():
    for bad in (None, "", "abc", 0, -96, 5000):
        assert display.scale_percent_from_dpi(bad) is None


def test_parse_xft_dpi_reads_the_resource_database():
    text = "Xcursor.size:\t30\nXft.dpi:\t120\nXft.antialias:\t1\n"
    assert display.parse_xft_dpi(text) == "120"
    assert display.parse_xft_dpi("Xcursor.size:\t30\n") is None
    assert display.parse_xft_dpi("") is None
    assert display.parse_xft_dpi(None) is None


def test_x11_scale_percent_without_display_is_none(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    assert display.x11_scale_percent() is None
