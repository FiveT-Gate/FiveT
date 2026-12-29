#!/usr/bin/env python3
"""Makes the ad blocker's site list (adblock.dat, Settings > "Block Ads and Trackers") that Xray reads.

  Tools/adblock.py build <out.dat> <world.txt> <persian.txt>...   merge the lists, check the result, write it
  Tools/adblock.py check <world.txt>                              only the sanity check a new world list must pass
  Tools/adblock.py --self-check

world.txt is HaGeZi's Multi LIGHT (one name a line), the persian files are PersianBlocker's *-Domains.txt and *Hosts.txt.
A name stands for itself and every name under it. fetch-xray.sh downloads (pinned) and builds; cores.py checks a new
world list with this file before it pins it. No packages, no network.
"""
import re
import sys

HOST = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}")
# PersianBlocker's hosts file also warns about coins, shops and scams it advises against. That is not ad blocking, so only
# these two of its sections are used.
SECTIONS = ("Persian Ads/Trackers/Annoyances Filters", "Site-Specific Filters")
# PersianBlocker entries left out: parts of a site that do its work (live updates, a shop's partner pages, a licence
# badge), a company's whole domain where only one name under it is a tracker, hosts its browser list blocks only on some
# paths or that also send the video itself (Varzesh3, Divar, Football360, Tavoos), and names that are not ads.
PERSIAN_SKIP = re.compile(r"(websocket|ws|trustseal|affiliate|cashback)\..+"
                          r"|sabaidea\.cloud|farakav\.com|daartads\.com"
                          r"|biz(-cdn)?\.varzesh3\.com|a-banners\.divarcdn\.com|arvanvads\.ir|tavoos\.net"
                          r"|peyvandha\.ir|jtoaxlbas\.com|ovrjkuavda\.com")
# Taken off the world list: Iranian video players and sites load wanted things from them too (names under them stay listed).
UNBLOCK = {"sabaidea.cloud", "tavoos.net", "farakav.com"}
# Never on the list, whatever an update brings (a name here, or a parent of one, stops the build): what people sign in to,
# pay with and work on, and what FiveT itself asks to see whether a VPN works.
NEVER = """google.com www.google.com accounts.google.com googleapis.com fonts.googleapis.com gstatic.com connectivitycheck.gstatic.com
www.youtube.com music.youtube.com open.spotify.com accounts.spotify.com spclient.wg.spotify.com audio-ak-spotify-com.akamaized.net audio4-fa.scdn.co
youtubei.googleapis.com youtube.com s.youtube.com googlevideo.com ytimg.com stun.l.google.com apple.com captive.apple.com icloud.com mzstatic.com swcdn.apple.com ocsp.apple.com account.apple.com clientconfig.passport.net
microsoft.com login.microsoftonline.com live.com office.com windowsupdate.com github.com githubusercontent.com gitlab.com
cloudflare.com speed.cloudflare.com cdnjs.cloudflare.com challenges.cloudflare.com one.one.one.one workers.dev pages.dev
claude.ai anthropic.com api.anthropic.com openai.com chatgpt.com oaistatic.com x.com twitter.com t.co facebook.com fbcdn.net
instagram.com cdninstagram.com whatsapp.com whatsapp.net telegram.org t.me web.telegram.org discord.com discordapp.com reddit.com
linkedin.com licdn.com netflix.com nflxvideo.net spotify.com scdn.co twitch.tv ttvnw.net tiktok.com tiktokcdn.com soundcloud.com
vimeo.com pinterest.com pinimg.com wikipedia.org amazon.com amazonaws.com cloudfront.net akamaihd.net akamaized.net fastly.net
paypal.com paypalobjects.com stripe.com js.stripe.com recaptcha.net hcaptcha.com zoom.us slack.com notion.so figma.com
steampowered.com steamcontent.com epicgames.com playstation.net xboxlive.com netbird.io
shaparak.ir bpm.shaparak.ir sep.shaparak.ir enamad.ir bmi.ir bankmellat.ir sadadpsp.ir sep.ir zarinpal.com idpay.ir digikala.com divar.ir snapp.ir snappfood.ir
tapsi.ir torob.com basalam.com aparat.com filimo.com namava.ir telewebion.com varzesh3.com ninisite.com zoomit.ir digiato.com
farsnews.ir isna.ir irna.ir bale.ai eitaa.com rubika.ir cafebazaar.ir myket.ir neshan.org balad.ir irancell.ir mci.ir
arvancloud.ir arvanstorage.ir virgool.io alibaba.ir""".split()
# On every good list; one missing means the download is not what it says.
WORLD_ADS = ["app-measurement.com", "clarity.ms", "aax.amazon-adsystem.com"]
# Dedicated ad and pixel hosts only (HaGeZi Pro). Shared player APIs must stay reachable.
STREAMING_ADS = {
    "ads.youtube.com", "ads.spotify.com", "adeventtracker.spotify.com", "adeventtrackermonitoring.spotify.com",
    "pixel.spotify.com", "pixel-static.spotify.com", "pixels.spotify.com",
}
PERSIAN_ADS = ["yektanet.com", "mediaad.org", "tapsell.ir", "sabavision.com", "najva.com", "adengine.telewebion.com"]
WORLD_COUNT = (60_000, 200_000)      # Multi LIGHT had 103,021 names on 2026-12-22


def hosts(text):
    """The names in a list; comments, headers, addresses and wildcards inside a name are left out."""
    out = set()
    for line in text.splitlines():
        h = line.split("#")[0].strip().lower().removeprefix("*.")
        if HOST.fullmatch(h):
            out.add(h)
    return out


def persian(text):
    """PersianBlocker's names: the whole file, or only SECTIONS where the file has sections."""
    if "-v " in text:
        parts = [re.search(r"v %s v-(.*?)\^ %s \^" % (re.escape(s), re.escape(s)), text, re.S) for s in SECTIONS]
        if not all(parts):
            raise ValueError("PersianBlocker's hosts file no longer has the sections FiveT uses")
        text = "\n".join(p.group(1) for p in parts)
    return {h for h in hosts(text) if not PERSIAN_SKIP.fullmatch(h)}


def listed(host, names):
    p = host.split(".")
    return any(".".join(p[i:]) in names for i in range(len(p)))


def problems(names, must):
    bad = ["%s would be blocked" % h for h in NEVER if listed(h, names)]
    bad += ["%s is not on it" % h for h in must if not listed(h, names)]
    return bad + ["it holds the whole ending .%s" % n for n in names if "." not in n]


def check_world(names):
    bad = problems(names, WORLD_ADS)
    if not WORLD_COUNT[0] <= len(names) <= WORLD_COUNT[1]:
        bad.append("%d names (%d to %d expected)" % (len(names), *WORLD_COUNT))
    if bad:
        raise ValueError("ad list refused: " + "; ".join(bad))


def varint(n):
    out = bytearray()
    while n > 127:
        out.append(n & 127 | 128)
        n >>= 7
    return bytes(out + bytes([n]))


def field(number, data):
    return varint(number << 3 | 2) + varint(len(data)) + data


def dat(names, code="ADS"):
    """Xray's site list file: GeoSiteList{GeoSite{code=1, domain=2 Domain{type=1 (2: the name and all under it), value=2}}}."""
    return field(1, field(1, code.encode()) + b"".join(field(2, b"\x08\x02" + field(2, n.encode())) for n in sorted(names)))


def merge(world, persians):
    check_world(world)
    names = world.union(STREAMING_ADS, *persians) - UNBLOCK
    bad = problems(names, WORLD_ADS + PERSIAN_ADS)
    if bad:
        raise ValueError("ad list refused: " + "; ".join(bad))
    # A name under another listed name adds nothing.
    return {n for n in names if "." not in n or not listed(n.split(".", 1)[1], names)}


def self_check():
    assert hosts("# a.com\n*.B.com\nx.y.co # note\n10.10.34.34\nan-*.c.com\n[AdBlock]\nlocalhost\n") == {"b.com", "x.y.co"}
    f = ("#---v Persian Ads/Trackers/Annoyances Filters v---#\nads.ir\nwebsocket.news.ir\nsabaidea.cloud\n#---^ Persian Ads/Trackers/Annoyances Filters ^---#\n"
         "#---v Site-Specific Filters v---#\nt.shop.ir\n#---^ Site-Specific Filters ^---#\n#---v WebAmooz Warning List v---#\ncoin.io\n")
    assert persian(f) == {"ads.ir", "t.shop.ir"}, persian(f)
    try:
        persian(f.replace("Site-Specific", "Other"))
        raise AssertionError("a file without its sections was accepted")
    except ValueError:
        pass
    assert listed("a.b.ads.ir", {"ads.ir"}) and not listed("notads.ir", {"ads.ir"})
    world = {"n%d.example.net" % i for i in range(70_000)} | set(WORLD_ADS) | {"sub.clarity.ms", "tavoos.net", "ads.tavoos.net"}
    out = merge(world, [set(PERSIAN_ADS)])
    assert STREAMING_ADS <= out
    assert problems({"spclient.wg.spotify.com", "www.youtube.com"}, []) == [
        "www.youtube.com would be blocked", "spclient.wg.spotify.com would be blocked"]
    assert "sub.clarity.ms" not in out and "clarity.ms" in out and "yektanet.com" in out
    assert "tavoos.net" not in out and "ads.tavoos.net" in out
    for wrong in (world | {"google.com"}, world | {"com"}, world - {"clarity.ms"}, set(WORLD_ADS)):
        try:
            merge(wrong, [set(PERSIAN_ADS)])
            raise AssertionError("a bad list was accepted")
        except ValueError:
            pass
    assert dat({"b.co"}) == b"\x0a\x0f\x0a\x03ADS\x12\x08\x08\x02\x12\x04b.co"
    print("adblock self-check: ok")


def read(path):
    return open(path, encoding="utf-8").read()


def main(a):
    if a == ["--self-check"]:
        self_check()
    elif len(a) == 2 and a[0] == "check":
        check_world(hosts(read(a[1])))
        print("the ad list looks right:", a[1])
    elif len(a) >= 4 and a[0] == "build":
        names = merge(hosts(read(a[2])), [persian(read(p)) for p in a[3:]])
        with open(a[1], "wb") as f:
            f.write(dat(names))
        print("%d ad and tracker names" % len(names))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ValueError as e:
        sys.exit("✗ %s" % e)
