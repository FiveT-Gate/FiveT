#!/bin/sh
# Fetches the Xray that ships inside FiveT.app (Contents/Helpers/xray), which runs V2Ray connections
# (VLESS, VMess, Trojan, Shadowsocks, Hysteria2), the small list of Iranian and private addresses its
# routing sends direct, and the ad blocker's site list. build.sh runs this when build/xray is missing or
# older than this file.
#
#   Tools/fetch-xray.sh      -> build/xray/{xray, geoip-lite.dat, adblock.dat, VERSION, licenses/, NOTICE.txt}
#
# Xray is patterniha's build (patterniha/Xray-core on GitHub, a fork of XTLS/Xray-core built by its CI
# with Go): it adds what "Open Some Filtered Sites Directly" (Serverless for Iran) needs, finalmask merge, the
# no-response fallback and dialMode oob, and runs every plain V2Ray config as XTLS's does. Pinned
# here by SHA-256: the same file every time, checked before use. FiveT re-signs it ad-hoc like its
# openvpn. Run from the repository folder (build.sh does).
set -eu
[ -f Tools/fetch-xray.sh ] || { echo "✗ run from the repository folder" >&2; exit 1; }

XRAY_VERSION=26.12.27
# The SHA2-256 line of the release's Xray-macos-arm64-v8a.zip.dgst, checked on 2026-12-27 (the download
# and the .dgst agree). XTLS 26.10.10 and 26.10.17 were withdrawn by the project: their built-in
# root certificate list held three roots with cracked intermediates; 26.10.21 removed them.
XRAY_SHA256=5ddad2c7515063f342158a1cb2fc659866563f2dc9b22663c96de16003997fde
XRAY_URL=https://github.com/patterniha/Xray-core/releases/download/v$XRAY_VERSION/Xray-macos-arm64-v8a.zip
# Iranian and private address ranges (categories "ir" and "private"), 38 KB, from Chocolate4U's
# Iran-v2ray-rules (GPL-3.0), which publishes a new list every day; GEO_RELEASE is its date and time.
# release.sh takes the newest one itself (python3 -I Tools/cores.py bump --auto), checked against GitHub's digest.
GEO_RELEASE=202612291300
GEO_SHA256=326ef58c98967d33f7103e650a732bcf522ae875e17dc9ac1170d6911b9444ff
GEO_URL=https://github.com/Chocolate4U/Iran-v2ray-rules/releases/download/$GEO_RELEASE/geoip-lite.dat
# Block Ads and Trackers: HaGeZi's Multi LIGHT (GPL-3.0; ads and trackers everywhere, made not to break sites) and
# PersianBlocker's Iranian ones (AGPL-3.0), merged and checked by Tools/adblock.py. HaGeZi publishes every day and deletes
# the release before it, so an old ADS_RELEASE cannot be downloaded again (the copy in build/deps stays);
# release.sh takes the newest (cores.py bump --auto). PersianBlocker changes a few times a year: pinned by commit.
ADS_RELEASE=37522026.364.29640
ADS_SHA256=e758e92948fdad58cf4c2154a4426f99495a43197f1853c58bea99dabb2eef00
ADS_URL=https://raw.githubusercontent.com/hagezi/dns-blocklists/$ADS_RELEASE
PERSIAN_COMMIT=cb87042aeaf3e08d20f14abf0c0b2f2e6a0f554e
PERSIAN_URL=https://raw.githubusercontent.com/MasterKia/PersianBlocker/$PERSIAN_COMMIT

DEPS=$PWD/build/deps
OUT=$PWD/build/xray

# Downloads $2 to build/deps/$3 (kept for next time) and checks it against $1.
fetch() {
  mkdir -p "$DEPS"
  if [ ! -f "$DEPS/$3" ] || [ "$(shasum -a 256 "$DEPS/$3" | cut -d' ' -f1)" != "$1" ]; then
    echo "▸ downloading $3"
    rm -f "$DEPS/$3.part"
    curl -fL --retry 3 -o "$DEPS/$3.part" "$2" || { rm -f "$DEPS/$3.part"; echo "✗ could not download $2" >&2; exit 1; }
    mv "$DEPS/$3.part" "$DEPS/$3"
  fi
  if [ "$(shasum -a 256 "$DEPS/$3" | cut -d' ' -f1)" != "$1" ]; then
    rm -f "$DEPS/$3"
    echo "✗ $3 does not match its SHA-256; deleted, run again" >&2
    exit 1
  fi
}
fetch $XRAY_SHA256 $XRAY_URL xray-$XRAY_VERSION-macos-arm64.zip
fetch $GEO_SHA256 $GEO_URL geoip-lite-$GEO_RELEASE.dat
ADS=ads-light-$ADS_RELEASE.txt
[ -f "$DEPS/$ADS" ] || curl -fsIL --retry 3 -o /dev/null "$ADS_URL/wildcard/light-onlydomains.txt" || {
  echo "✗ the pinned ad list ($ADS_RELEASE) is no longer published: python3 -I Tools/cores.py bump adlist, then run this again" >&2; exit 1; }
fetch $ADS_SHA256 $ADS_URL/wildcard/light-onlydomains.txt "$ADS"
fetch 2f14f0e650c2e78f7c81989e634a80417336bf524b386c9df2c7675ec733fa62 $PERSIAN_URL/PersianBlockerAds-Domains.txt persian-ads.txt
fetch ac89a30fc2ed3539326758a0b6f18680ac6028fb754584ddc4b20c081167c623 $PERSIAN_URL/PersianBlockerTrackers-Domains.txt persian-trackers.txt
fetch 443829cd159eb0c7563c82a3ff10c7fe982a43ec21a5a7eb8b56c1290c56d5a0 $PERSIAN_URL/PersianBlockerHosts.txt persian-hosts.txt
# The licence texts of the two (GPL 3 and AGPL 3).
fetch 3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986 $ADS_URL/LICENSE ads-light-LICENSE.txt
fetch 8486a10c4393cee1c25392769ddd3b2d6c242d6ec7928e1414efff7dfb2f07ef $PERSIAN_URL/LICENSE persian-LICENSE.txt

rm -rf "$OUT" "$OUT.tmp"
mkdir -p "$OUT.tmp/unzip" "$OUT.tmp/licenses"
# Only the program and its license: the zip's own geoip.dat and geosite.dat (28 MB) are not used.
unzip -q -o "$DEPS/xray-$XRAY_VERSION-macos-arm64.zip" xray LICENSE -d "$OUT.tmp/unzip"
mv "$OUT.tmp/unzip/xray" "$OUT.tmp/xray"
mv "$OUT.tmp/unzip/LICENSE" "$OUT.tmp/licenses/Xray-core-LICENSE.txt"
rmdir "$OUT.tmp/unzip"
cp "$DEPS/geoip-lite-$GEO_RELEASE.dat" "$OUT.tmp/geoip-lite.dat"
ADS_COUNT=$(python3 -I Tools/adblock.py build "$OUT.tmp/adblock.dat" "$DEPS/$ADS" "$DEPS/persian-ads.txt" "$DEPS/persian-trackers.txt" "$DEPS/persian-hosts.txt")
cp "$DEPS/ads-light-LICENSE.txt" "$OUT.tmp/licenses/adblock-GPL-3.0.txt"
cp "$DEPS/persian-LICENSE.txt" "$OUT.tmp/licenses/adblock-AGPL-3.0.txt"
chmod 755 "$OUT.tmp/xray"

# What it is: an arm64 program that reports this version and loads nothing from outside macOS.
[ "$(lipo -archs "$OUT.tmp/xray")" = "arm64" ] || { echo "✗ xray is not an arm64 program" >&2; exit 1; }
"$OUT.tmp/xray" version | head -1 | grep -q "^Xray $XRAY_VERSION " || { echo "✗ xray does not report version $XRAY_VERSION" >&2; exit 1; }
if otool -L "$OUT.tmp/xray" | tail -n +2 | grep -v -E '^\s*/(usr/lib|System/Library)/' | grep -q .; then
  echo "✗ xray loads libraries from outside macOS:" >&2
  otool -L "$OUT.tmp/xray" >&2
  exit 1
fi
# The routing FiveT gives it needs the two categories of the address list, and the ad list in a route and a DNS answer.
cat > "$OUT.tmp/check.json" <<'EOF'
{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"block"},
 {"protocol":"dns","tag":"dns-out","settings":{"rules":[{"action":"return","rCode":3,"domain":["ext:adblock.dat:ads"]}]}}],
 "routing":{"rules":[{"domain":["ext:adblock.dat:ads"],"outboundTag":"block"},{"ip":["ext:geoip-lite.dat:ir","ext:geoip-lite.dat:private"],"outboundTag":"direct"}]}}
EOF
XRAY_LOCATION_ASSET="$OUT.tmp" "$OUT.tmp/xray" run -test -c "$OUT.tmp/check.json" > "$OUT.tmp/check.log" 2>&1 \
  || { cat "$OUT.tmp/check.log" >&2; echo "✗ xray cannot read geoip-lite.dat or adblock.dat" >&2; exit 1; }
rm -f "$OUT.tmp/check.json" "$OUT.tmp/check.log"

echo "$XRAY_VERSION" > "$OUT.tmp/VERSION"
cat > "$OUT.tmp/NOTICE.txt" <<EOF
Xray-core $XRAY_VERSION (https://github.com/patterniha/Xray-core, a fork of
https://github.com/XTLS/Xray-core), Mozilla Public License 2.0: the
unmodified release build Xray-macos-arm64-v8a.zip, whose source is at the link above (tag v$XRAY_VERSION).

geoip-lite.dat (release $GEO_RELEASE of https://github.com/Chocolate4U/Iran-v2ray-rules), GNU GPL 3.0:
Iranian and private IP address ranges, read by Xray to send those addresses direct.

adblock.dat, GNU AGPL 3.0: names of ad and tracker sites, read by Xray when Block Ads and Trackers is on. A separate
data file, made on $(date +%Y-%m-%d) with Tools/adblock.py and Tools/fetch-xray.sh (in FiveT's repository) from
- HaGeZi's Multi LIGHT, release $ADS_RELEASE of https://github.com/hagezi/dns-blocklists, GNU GPL 3.0;
- PersianBlocker's ad and tracker host names, commit $PERSIAN_COMMIT of
  https://github.com/MasterKia/PersianBlocker, GNU AGPL 3.0.
Changed: merged, sorted, names already covered by a listed parent and names that broke sites left out.
EOF
mv "$OUT.tmp" "$OUT"
echo "✓ xray $XRAY_VERSION ($(du -h "$OUT/xray" | cut -f1)), geoip-lite.dat and adblock.dat ($ADS_COUNT) in $OUT"
