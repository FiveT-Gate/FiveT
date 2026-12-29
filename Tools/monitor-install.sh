#!/bin/sh
# Installs (or with --remove, removes) the maintainer's background watch of FiveT, a LaunchAgent without AI:
#   app.fivet.availability   Tools/availability-watch.py, always running: opens the watched sites every 30 seconds
# macOS keeps background jobs out of ~/Documents, so it runs a COPY in ~/.config/fivet, next to the scripts of the daily report. ./build.sh --beta refreshes the
# copies (Tools/beta-gate.py record): an old copy watches with old rules and nobody notices.
#   Tools/monitor-install.sh             install (safe to run again: only what changed is restarted)
#   Tools/monitor-install.sh --refresh   the same, but only on a Mac where it is already installed
#   Tools/monitor-install.sh --remove    stop it and remove its LaunchAgent (the logs stay)
set -eu
REPO=$(cd "$(dirname "$0")/.." && pwd)
DIR=$HOME/.config/fivet
LOGS=$HOME/Library/Logs/fivet
AGENTS=$HOME/Library/LaunchAgents
DOMAIN=gui/$(id -u)

case "${1:-}" in
  --remove)
    for l in app.fivet.availability; do
      launchctl bootout "$DOMAIN/$l" 2>/dev/null || true
      rm -f "$AGENTS/$l.plist"
    done
    echo "✓ removed"; exit 0 ;;
  --refresh) [ -f "$DIR/status-panel.py" ] || exit 0 ;;
esac

mkdir -p "$DIR" "$LOGS/avail" "$AGENTS"
CHANGED=" "
# status-panel.py loads the other four from its own folder: they always travel together.
for f in availability-watch.py report-ledger.py beta-review.py watch-beta.py status-panel.py; do
  cmp -s "$REPO/Tools/$f" "$DIR/$f" && continue
  cp "$REPO/Tools/$f" "$DIR/$f.new"
  mv "$DIR/$f.new" "$DIR/$f"
  CHANGED="$CHANGED$f "
done

# agent <label> <script> <argument or ""> <plist lines>: (re)starts it when its script or its settings changed.
agent() {
  P=$AGENTS/$1.plist
  {
    printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>\n'
    printf '  <key>Label</key><string>%s</string>\n' "$1"
    printf '  <key>ProgramArguments</key><array><string>/usr/bin/python3</string><string>-I</string><string>%s</string>' "$DIR/$2"
    [ -z "$3" ] || printf '<string>%s</string>' "$3"
    printf '</array>\n%s\n</dict></plist>\n' "$4"
  } > "$P.new"
  plutil -lint "$P.new" >/dev/null
  case "$CHANGED" in *" $2 "*) SAME= ;; *) SAME=1 ;; esac
  if [ -n "$SAME" ] && cmp -s "$P.new" "$P" && launchctl print "$DOMAIN/$1" >/dev/null 2>&1; then
    rm -f "$P.new"; echo "  $1: no change"; return
  fi
  mv "$P.new" "$P"
  launchctl bootout "$DOMAIN/$1" 2>/dev/null || true
  # launchd needs a moment to let go of the old one
  for _ in 1 2 3 4 5; do launchctl bootstrap "$DOMAIN" "$P" 2>/dev/null && { echo "  $1: started"; return; }; sleep 1; done
  echo "✗ $1 did not start: launchctl bootstrap $DOMAIN $P" >&2; return 1
}
agent app.fivet.availability availability-watch.py --run "  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>$LOGS/avail/watch.err</string>"
# The page, its job and its notifications are gone (user decision 2026-12-23: one daily report, nothing else).
launchctl bootout "$DOMAIN/app.fivet.panel" 2>/dev/null || true
rm -f "$AGENTS/app.fivet.panel.plist" "$LOGS/panel.html" "$LOGS/panel.err" "$DIR/panel-told.json"

# The daily check of the bundled programs runs copies too: refresh it when they are old.
CORES="$HOME/Library/Application Support/fivet-cores/bin"
if [ -f "$CORES/cores.py" ] && ! { cmp -s "$REPO/Tools/cores.py" "$CORES/cores.py" && cmp -s "$REPO/Tools/cores-watch.sh" "$CORES/cores-watch.sh"; }; then
  "$REPO/Tools/cores-watch-install.sh"
fi
echo "✓ the site checker runs; the daily report: python3 $DIR/status-panel.py --text"
