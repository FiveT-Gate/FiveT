#!/bin/sh
# Builds and installs the next FiveT beta, then brings back the VPNs that were up before, if FiveT has not done it itself.
# The tunnels are down for about a minute, and so is a Claude that works through them: start it in the background. Used by
# the daily beta review (knowledge/beta-process.md, "New Xray"). Log: build/beta-install.log, last line DONE or BUILD FAILED.
#   Tools/install-beta.sh          build and install
#   Tools/install-beta.sh --names  only list the VPNs it would bring back
F=/Applications/FiveT.app/Contents/MacOS/FiveT
OLD=build/previous-beta.zip   # zipped: a second FiveT.app on the disk would catch the fivet:// links
cd "$(dirname "$0")/.." || exit 1

# One name a line, kept exactly: a name can hold spaces, also at its start.
names() { sed -n 's/^connected to \(.*\) since [0-9].*/\1/p'; }
# Without an answer from FiveT (report 42: dead for 15 hours), the list comes from its log; exit 1 when that cannot tell either.
up() {
  if S=$("$F" status 2>&1); then printf '%s\n' "$S" | names; return 0; fi
  echo "FiveT did not answer: the VPNs that were up come from its log" >&2
  /usr/bin/python3 -I Tools/status-panel.py --up
}
[ "${1:-}" != --names ] || { up; exit; }

exec > build/beta-install.log 2>&1
date
if UP=$(up); then echo "up before: ${UP:-none}"; else UP=""; echo "up before: UNKNOWN, no VPN is brought back by this script"; fi
rm -f "$OLD"; ditto -c -k --keepParent /Applications/FiveT.app "$OLD"
./build.sh --beta && RESULT=DONE || RESULT="BUILD FAILED"
[ -x "$F" ] || { rm -rf /Applications/FiveT.app; ditto -x -k "$OLD" /Applications; echo "put the old app back"; }
pgrep -x FiveT >/dev/null || open /Applications/FiveT.app
sleep 20
NOW=$("$F" status 2>&1)
printf '%s\n' "$UP" | while IFS= read -r n; do
  [ -n "$n" ] || continue
  if printf '%s\n' "$NOW" | names | grep -qxF -- "$n"; then echo "back by itself: $n"; continue; fi
  # Never retry a login that just failed: the company gateway bans the address after 3 failures.
  if printf '%s\n' "$NOW" | grep -iF -- "$n" | grep -qiE "login|authenticat|stopped after"; then echo "skip $n: its login failed"; continue; fi
  "$F" connect "$n" </dev/null
done
sleep 5
/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" /Applications/FiveT.app/Contents/Info.plist
"$F" status 2>&1 | head -6
echo "$RESULT"
[ "$RESULT" = DONE ]
