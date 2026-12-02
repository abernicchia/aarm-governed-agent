#!/usr/bin/env bash
# Presenter layout for the AARM scenarios (tmux).
#
#   usage: demo/present.sh S5
#
# Opens one tmux session with three panes:
#   left top     client  (runs `azd ai agent invoke`, grep/jq checks)
#   left bottom  host    (runs `azd ai agent run`, stays up)
#   right        control (lists the steps; Enter sends the next step to the right pane)
#
# Steps live in demo/<SCENARIO>.steps. Re-running this script replaces the session.
#
# The demo runs on its OWN tmux server (socket "aarm-demo", config demo/tmux.conf), so it
# never touches your other tmux sessions or settings. To look at it from another terminal:
#   tmux -L aarm-demo ls
# Requires tmux (brew install tmux).
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$DEMO_DIR/.." && pwd)"
SCENARIO="${1:?usage: demo/present.sh <scenario>, e.g. S5}"
STEPS="$DEMO_DIR/$SCENARIO.steps"
SOCKET="aarm-demo"
SESSION="aarm-demo"

command -v tmux >/dev/null 2>&1 || { echo "tmux not found. Install it with: brew install tmux"; exit 1; }
[ -f "$STEPS" ] || { echo "No steps file: $STEPS"; exit 1; }

# All tmux calls go to the private server. A tmux started from inside another tmux must not
# inherit that session's $TMUX.
unset TMUX
tm() { command tmux -L "$SOCKET" "$@"; }

# Start from a clean private server, so tmux.conf is read again (it is only read at server start).
tm kill-server 2>/dev/null || true

# Build the layout: control column on the right (35%), client above host on the left.
# The host gets HOST_PCT of the left column's height (default 25%, so the client gets 75%).
HOST_PCT="${DEMO_HOST_PCT:-25}"
CLIENT=$(command tmux -L "$SOCKET" -f "$DEMO_DIR/tmux.conf" new-session -d -s "$SESSION" -c "$REPO" \
  -x 200 -y 55 -P -F '#{pane_id}')
CONTROL=$(tm split-window -h -l 35% -t "$CLIENT" -c "$REPO" -P -F '#{pane_id}')
HOST=$(tm split-window -v -l "${HOST_PCT}%" -t "$CLIENT" -c "$REPO" -P -F '#{pane_id}')

tm set-option -t "$SESSION" -w pane-border-status top >/dev/null
tm select-pane -t "$HOST" -T "HOST  ·  azd ai agent run"
tm select-pane -t "$CLIENT" -T "CLIENT  ·  azd ai agent invoke"
tm select-pane -t "$CONTROL" -T "PRESENTER"

# Colored strip behind each pane title: PRESENTER green, HOST blue, CLIENT yellow.
# tmux draws this on the pane border. iTerm2 control mode does not draw that
# border; it paints each pane title bar from the session option @tab_colors
# (p3# plus 16-bit RGB), so the same three colors are stored there too.
iterm_p3() { printf 'p3#%04x%04x%04x' $(( $1 * 257 )) $(( $2 * 257 )) $(( $3 * 257 )); }
pane_num() { printf '%s' "${1#%}"; }
tm set-option -p -t "$CONTROL" pane-border-format '#[fg=black,bg=#2ea043,bold] #{pane_title} #[default]'
tm set-option -p -t "$HOST" pane-border-format '#[fg=white,bg=#1f6feb,bold] #{pane_title} #[default]'
tm set-option -p -t "$CLIENT" pane-border-format '#[fg=black,bg=#f0c000,bold] #{pane_title} #[default]'
tm set-option -t "$SESSION" @tab_colors \
  "$(pane_num "$CONTROL")=$(iterm_p3 46 160 67) $(pane_num "$HOST")=$(iterm_p3 31 111 235) $(pane_num "$CLIENT")=$(iterm_p3 240 192 0)"

# Start the control panel in the right-hand pane. It talks to the same private server.
tm send-keys -t "$CONTROL" -l "DEMO_TMUX_SOCKET='$SOCKET' python3 '$DEMO_DIR/control.py' '$STEPS' '$HOST' '$CLIENT'"
tm send-keys -t "$CONTROL" Enter

# Attach and focus the control pane.
tm select-pane -t "$CONTROL"
if [ "${TERM_PROGRAM:-}" = "iTerm.app" ]; then
  # iTerm2 control mode: every tmux pane becomes a native iTerm2 pane with its own
  # scrollbar and scrollback. Run this script from iTerm2 for this to apply.
  #
  # iTerm2 builds the window after attaching and gives it focus on its own, and it sizes
  # it from the tmux session, not from the screen. The AppleScript below waits (up to
  # about 10 seconds) for the PRESENTER pane to exist, then zooms the window ONCE and
  # selects the presenter session a few times, so the focus ends up there.
  # Do not zoom in the loop: setting `zoomed` toggles the window between zoomed and
  # normal, which made the window shake. Cmd+Enter in iTerm2 goes to macOS full screen.
  (
    osascript <<'APPLESCRIPT' >/dev/null 2>&1 || true
tell application "iTerm2"
  set zoomDone to false
  set selects to 0
  repeat 20 times
    repeat with w in windows
      repeat with t in tabs of w
        repeat with s in sessions of t
          set paneTitle to ""
          try
            set paneTitle to (variable named "tmuxPaneTitle") of s
          end try
          if (name of s contains "PRESENTER") or (paneTitle contains "PRESENTER") then
            if not zoomDone then
              tell w to set zoomed to true
              set zoomDone to true
              delay 1
            end if
            select t
            select s
            set selects to selects + 1
          end if
        end repeat
      end repeat
    end repeat
    if selects >= 4 then exit repeat
    delay 0.5
  end repeat
end tell
APPLESCRIPT
  ) &
  exec tmux -L "$SOCKET" -CC attach -t "$SESSION"
else
  exec tmux -L "$SOCKET" attach -t "$SESSION"
fi
