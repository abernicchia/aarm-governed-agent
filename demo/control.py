#!/usr/bin/env python3
"""Presenter control panel for demo/present.sh.

Reads a .steps file and shows the steps. Enter sends the next host/client
action to its tmux pane, so the presenter never copies commands.

usage: control.py <steps-file> <host-pane> <client-pane>

Keys:  Enter = run next action   b = go back one action   q = quit

Step file format (one step per line, '#' starts a comment):
  title: <text>     heading for the scenario
  note:  <text>     shown to the presenter, never sent
  host:  <command>  typed into the HOST pane, then Enter
  client: <command> typed into the CLIENT pane, then Enter (set DEMO_CLEAR=1 to clear first)
  stop:             Ctrl-C in the HOST pane, then wait 2 s
"""
import os
import shutil
import signal
import subprocess
import sys
import textwrap
import time

ACTIONS = ("host", "client", "stop")
KNOWN = ("title", "note") + ACTIONS


def wrap_width():
    # Use the real width of the pane, read on every redraw so a resized window
    # (zoom, full screen) is picked up. One column of margin avoids edge wrapping.
    return max(30, shutil.get_terminal_size((80, 24)).columns - 1)


def parse(path):
    steps = []
    with open(path, encoding="utf-8") as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            kind, sep, text = line.partition(":")
            kind = kind.strip().lower()
            if not sep or kind not in KNOWN:
                sys.exit(f"{path}:{n}: unknown line: {line}")
            steps.append((kind, text.strip()))
    return steps


def tmux(*args):
    # present.sh runs the demo on its own tmux server and passes its socket name.
    socket = os.environ.get("DEMO_TMUX_SOCKET")
    cmd = ["tmux", "-L", socket] if socket else ["tmux"]
    subprocess.run([*cmd, *args], check=True)


def leave_copy_mode(pane):
    # If the presenter scrolled this pane (tmux copy mode), typed keys would be
    # read as scroll/search commands and the step would never run. -q exits it.
    tmux("copy-mode", "-q", "-t", pane)


def send(pane, text):
    leave_copy_mode(pane)
    tmux("send-keys", "-t", pane, "-l", text)
    tmux("send-keys", "-t", pane, "Enter")


def run(kind, text, host, client):
    if kind == "host":
        send(host, text)
    elif kind == "client":
        # No `clear` by default: it can wipe the scrollback (iTerm2 honours the
        # clear-scrollback code), and the presenter needs to scroll back over earlier steps.
        # DEMO_CLEAR=1 restores a clean screen before each client step.
        send(client, ("clear; " if os.environ.get("DEMO_CLEAR") == "1" else "") + text)
    elif kind == "stop":
        leave_copy_mode(host)
        tmux("send-keys", "-t", host, "C-c")
        time.sleep(2)


def render(steps, action_idx, pos, title):
    width = wrap_width()
    os.system("clear")
    print(f"\033[1m{title}\033[0m")
    print(f"step {min(pos + 1, len(action_idx))} of {len(action_idx)}\n")

    if pos >= len(action_idx):
        print("Scenario finished. Press q to close the panel.")
        return

    # Show a window of steps: two done actions before, four upcoming after.
    start_action = max(0, pos - 2)
    # start right after the previous action, so the notes before the first shown action are included
    first = action_idx[start_action - 1] + 1 if start_action > 0 else 0
    last = action_idx[min(len(action_idx) - 1, pos + 4)]
    action_no = {idx: n for n, idx in enumerate(action_idx)}
    # Notes between the last finished action and the next one describe the command about
    # to run: bright green so they stand out. Other notes stay dim.
    prev_done = action_idx[pos - 1] if pos > 0 else -1
    next_action = action_idx[pos]

    for i in range(first, last + 1):
        kind, text = steps[i]
        if kind == "title":
            continue
        if kind == "note":
            body = textwrap.fill(text, width, initial_indent="   ", subsequent_indent="   ")
            upcoming = prev_done < i < next_action
            style = "\033[92m" if upcoming else "\033[2m"  # 92 = bright green
            print(f"{style}{body}\033[0m")
        else:
            n = action_no[i]
            if n < pos:
                marker, style = "✓", "\033[2m"
            elif n == pos:
                marker, style = "▶", "\033[1;33m"
            else:
                marker, style = "·", ""
            label = {"host": "HOST  ", "client": "CLIENT", "stop": "STOP  "}[kind]
            body = textwrap.fill(
                text or "(ctrl-c)",
                width,
                initial_indent=f"{marker} {label} ",
                subsequent_indent=" " * 16,
                break_on_hyphens=False,  # keep paths and flags like --no-client in one piece
            )
            print(f"{style}{body}\033[0m")
    print()
    print("Enter = run next    b = back    q = quit")
    print("Scroll: mouse wheel or trackpad over a pane.")
    print("Keyboard: ctrl-b [ then arrows/PgUp, q to return.")


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    path, host, client = sys.argv[1], sys.argv[2], sys.argv[3]
    steps = parse(path)
    title = next((t for k, t in steps if k == "title"), os.path.basename(path))
    action_idx = [i for i, (k, _) in enumerate(steps) if k in ACTIONS]
    pos = 0

    def redraw_on_resize(_signum, _frame):
        # The pane was resized (window zoom, full screen): redraw at the new width.
        render(steps, action_idx, pos, title)
        print("> ", end="", flush=True)

    signal.signal(signal.SIGWINCH, redraw_on_resize)

    while True:
        render(steps, action_idx, pos, title)
        try:
            key = input("> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            break
        if key == "q":
            break
        if key == "b":
            pos = max(0, pos - 1)
            continue
        if key == "" and pos < len(action_idx):
            kind, text = steps[action_idx[pos]]
            try:
                run(kind, text, host, client)
            except subprocess.CalledProcessError as exc:
                print(f"tmux failed: {exc}. Is the session still running?")
                input("Press Enter to continue...")
                continue
            pos += 1


if __name__ == "__main__":
    main()
