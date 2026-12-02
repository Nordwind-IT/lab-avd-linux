#!/usr/bin/env python3
"""Check that the bundled sdl-freerdp takes over the prompt socket at start.

Patch 0008: with FREERDP_EXTERNAL_PROMPT_FD set, sdl-freerdp must check the
descriptor, set close-on-exec on it and log the external prompt right after
reading its command line, before it connects. No security key, display or
remote host is needed: FreeRDP connects to a local port that never answers.

Run inside the Flatpak build environment, for example:
    flatpak build build-dir python3 tests/manual/check_prompt_socket_init.py
Optional: --binary path/to/sdl-freerdp (default /app/bin/sdl-freerdp).
"""
import argparse
import os
import pty
import socket
import subprocess
import sys
import time

O_CLOEXEC_FLAG = 0o2000000   # the O_CLOEXEC bit as /proc/<pid>/fdinfo shows it


def fd_flags(pid, fd):
    with open(f"/proc/{pid}/fdinfo/{fd}") as info:
        for line in info:
            if line.startswith("flags:"):
                return int(line.split()[1], 8)
    raise RuntimeError("no flags line in fdinfo")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="/app/bin/sdl-freerdp")
    args = parser.parse_args()

    app_end, child_end = socket.socketpair()
    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    silent.listen(1)
    port = silent.getsockname()[1]
    fd = child_end.fileno()
    env = dict(os.environ, FREERDP_EXTERNAL_PROMPT_FD=str(fd), SDL_VIDEODRIVER="offscreen")
    # A PTY like the app uses: on a pipe FreeRDP's INFO lines (stdout) stay buffered.
    master, slave = pty.openpty()
    proc = subprocess.Popen([args.binary, f"/v:127.0.0.1:{port}", "/log-level:info",
                             "/cert:ignore", "/u:test", "/p:test"],
                            env=env, pass_fds=(fd,), stdin=slave, stdout=slave, stderr=slave)
    os.close(slave)
    child_end.close()
    os.set_blocking(master, False)

    def read_available():
        try:
            return os.read(master, 65536).decode("utf-8", "replace")
        except (BlockingIOError, OSError):
            return ""

    output = ""
    ok = False
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and proc.poll() is None:
            output += read_available()
            if "external prompt" in output:
                flags = fd_flags(proc.pid, fd)
                ok = bool(flags & O_CLOEXEC_FLAG)
                print(f"external prompt logged; fd {fd} flags {flags:o}: "
                      f"close-on-exec {'set' if ok else 'NOT set'}")
                break
            time.sleep(0.1)
        else:
            print("sdl-freerdp did not log the external prompt in time")
    finally:
        proc.kill()
        proc.wait()
        output += read_available()
        os.close(master)
        app_end.close()
        silent.close()
    for line in output.splitlines():
        if "webauthn-ui" in line:
            print("  " + line.strip())
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
