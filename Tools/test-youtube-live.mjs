#!/usr/bin/env node
// Plays real YouTube videos through the installed FiveT while Open Some Filtered Sites Directly is on, over every V2Ray-type
// VPN it has, and brings back the VPNs that were up. An AI assistant that works through them is cut off too: start it in the
// background. About 8 minutes and 60 MB, nearly all of it on the line itself. Result: build/checks/youtube-live.txt, last line DONE.
//   caffeinate -i node Tools/test-youtube-live.mjs     every V2Ray-type VPN, one after the other
//   node Tools/test-youtube-live.mjs --here [--proxy socks5h://127.0.0.1:PORT]   what is up now (or a local copy); switches nothing
import { spawn, execFile } from 'node:child_process';
import assert from 'node:assert';
import { lookup } from 'node:dns/promises';
import fs from 'node:fs';
import { BlockList } from 'node:net';
import os from 'node:os';
import path from 'node:path';

const FIVET = '/Applications/FiveT.app/Contents/MacOS/FiveT';
const CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const OUT = path.join(import.meta.dirname, '../build/checks/youtube-live.txt');
const VIDEOS = ['dQw4w9WgXcQ', 'JGwWNGJdvx8', 'kJQP7kiw5Fk', '9bZkp7q19f0', 'RgKAFK5djSk', 'hT_nvWreIhg', 'aqz-KE-bpKQ', 'LXb3EKWsInQ'];
const SEARCHES = ['آهنگ جدید', 'اخبار امروز', 'کارتون', 'official music video'];
const PAGES = 60;   // slowly: YouTube asks an address that looks at hundreds of videos at once to log in

const sleep = ms => new Promise(r => setTimeout(r, ms));
const proxy = process.argv.includes('--proxy') ? process.argv[process.argv.indexOf('--proxy') + 1] : null;
let stop = false;
for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(s, () => { stop = true; });   // the VPNs still come back

function say(line) { console.log(line); fs.appendFileSync(OUT, line + '\n'); }
const fivet = (...args) => new Promise(r => execFile(FIVET, args, { timeout: 90000 }, (e, out, err) => r({ ok: !e, out: out + err })));
async function active() { try { return JSON.parse((await fivet('status', '--json')).out).active_connections ?? []; } catch { return []; } }

// Google's own servers are told by their address, with FiveT's own list. The names do not show it: sn-aj4g55-5h is Google's.
const google = new BlockList();
const list = fs.readFileSync(path.join(import.meta.dirname, '../Sources/fivet/V2RayConfig.swift'), 'utf8').match(/let googleNetworks = \[([^\]]+)\]/)[1];
for (const [, net, bits] of list.matchAll(/"([\d.]+)\/(\d+)"/g)) google.addSubnet(net, +bits);
const kinds = new Map();   // server -> does a provider own it? null: its name has no address, so nobody knows
const provider = server => kinds.get(server) ?? kinds.set(server, lookup(`rr1---${server}.googlevideo.com`, 4).then(a => !google.check(a.address), () => null)).get(server);
async function providerOnly(servers) { return servers.length > 0 && (await Promise.all(servers.map(provider))).every(x => x === true); }
function verdict(p) {
  if (!p.first) return 'no picture in 20 s' + (p.error ? ` (${p.error})` : '');
  if (p.height < 360) return `still at ${p.height}p after 30 s`;
  if (p.stalled > 5) return `stood still for ${p.stalled} s`;
  return null;
}
assert(google.check('74.125.154.209') && !google.check('62.212.242.13') && !await providerOnly([]));
assert(verdict({ first: 5, height: 480, stalled: 0 }) === null);
for (const bad of [{ first: 0 }, { first: 5, height: 144, stalled: 0 }, { first: 5, height: 480, stalled: 6 }]) assert(verdict(bad));

// One browser profile for the whole run, warmed up once: a new one loads YouTube's scripts (10 MB) each time, which no user's does.
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'youtube-live-'));
process.on('exit', () => fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5 }));

// Plays one video in an invisible Chrome. onlyProvider: refuses Google's own servers, so the video is one that only a
// provider's servers have, except where a provider's server itself sends the player to one of Google's.
async function play(id, onlyProvider) {
  fs.rmSync(profile + '/DevToolsActivePort', { force: true });
  const chrome = spawn(CHROME, ['--headless=new', ...(proxy ? ['--proxy-server=' + proxy.replace('socks5h', 'socks5')] : []), '--user-data-dir=' + profile, '--no-first-run',
    '--mute-audio', '--autoplay-policy=no-user-gesture-required', '--remote-debugging-port=0', '--window-size=1920,1200', 'about:blank'], { stdio: 'ignore' });
  try {
    let port;
    for (let i = 0; i < 75 && !port; i++) { await sleep(200); try { port = fs.readFileSync(profile + '/DevToolsActivePort', 'utf8').split('\n')[0]; } catch { } }
    const page = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(x => x.type === 'page');
    const ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((r, no) => { ws.onopen = r; ws.onerror = no; });
    let n = 0; const waiting = {}, asked = new Set(), handed = new Set();
    const call = (method, params = {}) => new Promise(r => { waiting[++n] = r; ws.send(JSON.stringify({ id: n, method, params })); setTimeout(r, 5000); });
    ws.onmessage = async m => {
      const d = JSON.parse(m.data), q = d.params ?? {};
      if (d.id) { waiting[d.id]?.(d.result); delete waiting[d.id]; return; }
      if (d.method === 'Fetch.requestPaused') {
        const s = serverOf(q.request.url), sent = /[?&](cms_redirect|redirect_counter|rrc|req_id)=/.test(q.request.url) || q.redirectedRequestId;
        const own = s && await provider(s) === false;
        if (own && sent) handed.add(s); else if (s && !own) asked.add(s);
        if (own && !sent) call('Fetch.failRequest', { requestId: q.requestId, errorReason: 'ConnectionRefused' });
        else call('Fetch.continueRequest', { requestId: q.requestId });
      }
    };
    await call('Page.enable');
    await call('Network.setCookie', { name: 'SOCS', value: 'CAI', domain: '.youtube.com', path: '/', secure: true });   // no cookie question in the way
    if (onlyProvider) await call('Fetch.enable', { patterns: [{ urlPattern: '*googlevideo.com/*' }] });
    const start = Date.now(), r = { id, first: 0, good: 0, height: 0, stalled: 0, error: '' }; let before = 0;
    call('Page.navigate', { url: 'https://www.youtube.com/watch?v=' + id });
    // YouTube itself starts some videos at 144p and climbs after about 18 s, over a plain VPN too: what counts is where it settles.
    for (let t = 0; t < (!r.first ? 20 : r.height < 360 ? r.first + 30 : Math.max(r.first, r.good) + 6) && !stop; t = (Date.now() - start) / 1000) {
      await sleep(500);
      const v = (await call('Runtime.evaluate', { returnByValue: true, expression:
        `(()=>{const v=document.querySelector('video');return{at:v?.currentTime||0,height:v?.videoHeight||0,error:document.querySelector('.ytp-error-content-wrap-reason,#reason')?.innerText||''}})()` }))?.result?.value;
      if (!v) continue;
      if (!r.first && v.at > 0.1) r.first = (Date.now() - start) / 1000;
      else if (r.first && v.at === before) r.stalled += 0.5;
      before = v.at; r.height = v.height || r.height; if (r.height >= 360) r.good ||= (Date.now() - start) / 1000; r.error = v.error.trim().slice(0, 80);
    }
    if (onlyProvider && !handed.size) r.error ||= asked.size ? `no answer over this VPN from ${[...asked].join(', ')}` : 'the player never asked for the video';
    return { ...r, handed: handed.size };
  } catch (e) { return { id, first: 0, error: 'the test browser: ' + (e.message ?? 'no answer') }; }
  finally { const gone = new Promise(r => chrome.once('exit', r)); chrome.kill(); await Promise.race([gone, sleep(4000)]); chrome.kill('SIGKILL'); }
}
const serverOf = url => url.match(/^https:\/\/r+\d+---(sn-[\w-]+)\.googlevideo\.com\/videoplayback/)?.[1] ?? '';

// A video that fails is followed by another one: one bad video is not a broken app.
async function judge(what, ids, onlyProvider) {
  const failed = [];
  for (const id of ids) {
    if (stop) break;
    const p = await play(id, onlyProvider), bad = verdict(p);
    const how = p.first ? `picture after ${p.first.toFixed(1)} s, ${p.height}p` + (p.good > p.first + 2 ? ` (lower for the first ${(p.good - p.first).toFixed(0)} s)` : '') + `, stood still ${p.stalled} s` + (onlyProvider ? `, handed over to ${p.handed} of Google's` : '') : '';
    if (!bad) { say(`  PASS ${what}: ${id}, ${how}` + (failed.length ? ` (after ${failed.join('; ')})` : '')); return true; }
    failed.push(`${id} ${bad}`);
  }
  say(`  ${stop ? 'STOPPED' : 'FAIL'} ${what}: ${failed.join('; ')}`);
  return false;
}

const viaCurl = proxy ? ['-x', proxy] : [];
// The servers YouTube names for a video. The page is 350 KB; it is left as soon as the link has come (about half).
const servers = id => new Promise(done => {
  const c = spawn('/usr/bin/curl', ['-sN', '--compressed', '-m', '15', ...viaCurl, '-A', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36',
    'https://www.youtube.com/watch?v=' + id]);
  let page = '', found = [];
  c.stdout.on('data', d => {
    page += d; const link = page.slice(-400000).match(/\.googlevideo\.com\/videoplayback\?[^"]*?mn=([\w%-]+)(?:\\u0026|&)/);
    if (link && !found.length) { found = link[1].split('%2C'); c.kill(); }
  });
  c.on('close', () => done(found));
});
async function realProviderOnly() {
  const ids = new Set();
  for (const q of SEARCHES) {
    const { out } = await new Promise(r => execFile('/usr/bin/curl', ['-s', '--compressed', '-m', '20', ...viaCurl, '-H', 'Content-Type: application/json', 'https://www.youtube.com/youtubei/v1/search',
      '-d', JSON.stringify({ query: q, context: { client: { clientName: 'WEB', clientVersion: '2.20251201.01.00' } } })], { maxBuffer: 1e8 }, (e, out) => r({ out: out ?? '' })));
    [...new Set([...out.matchAll(/"videoId":\s*"([\w-]{11})"/g)].map(m => m[1]))].slice(0, PAGES / SEARCHES.length).forEach(i => ids.add(i));
  }
  const list = [...ids], only = []; let named = 0;
  await Promise.all([0, 1, 2].map(async () => { while (list.length && !stop) { const id = list.pop(), s = await servers(id); if (s.length) named++; if (await providerOnly(s)) only.push(id); } }));
  if (!named) return say('  FAIL real provider-only video: YouTube named no server for any video');
  if (!only.length) return say(`  NONE real provider-only video: Google has its own copy of all ${named} videos looked at; the made-up case above stands in for it`);
  say(`  found ${only.length} of ${named} videos that only a provider's servers have`);
  await judge('real provider-only video', only.slice(0, 3), false);
}

const warmUp = () => play(VIDEOS[0], false);
async function testHere(i) {
  const pick = k => VIDEOS[(2 * i + k) % VIDEOS.length];
  await judge('normal video', [pick(0), pick(1)], false);
  await judge('made-up provider-only video', [pick(1), pick(0)], true);
}

fs.mkdirSync(path.dirname(OUT), { recursive: true }); fs.writeFileSync(OUT, '');
say(new Date().toString().slice(0, 21));
if (process.argv.includes('--here')) { await warmUp(); await testHere(0); await realProviderOnly(); say('DONE'); process.exit(0); }

const store = JSON.parse(fs.readFileSync(os.homedir() + '/Library/Application Support/fivet/connections.json', 'utf8'));
if (store.serverlessSites !== true) { say('NOT RUN: Open Some Filtered Sites Directly is off'); process.exit(1); }
const saved = JSON.parse((await fivet('list', '--json')).out).connections, up = await active();
const type = name => saved.find(c => c.name === name)?.type;
const company = up.filter(n => type(n) === 'fortigate'), vpn = up.find(n => type(n) !== 'fortigate');
// The one that is up goes last: one switch less.
const todo = saved.filter(c => c.type === 'v2ray').map(c => c.name).sort((a, b) => (a === vpn) - (b === vpn));
say('up before: ' + (up.join(', ') || 'none'));
let looked = false;
try {
  await warmUp();
  // Down first and back once at the end: each switch would log in again, and a company gateway bans an address after 3 failures.
  for (const n of company) await fivet('disconnect', n);
  for (const [i, name] of todo.entries()) {
    if (stop) break;
    say(name);
    await fivet('connect', name, '--timeout', '45');
    if (!(await active()).includes(name)) { say('  NOT TESTED: it did not connect'); continue; }
    await sleep(3000);
    await testHere(i);
    if (!looked) { looked = true; await realProviderOnly(); }
    if (!(await active()).includes(name)) say('  NOT VALID: FiveT left this VPN during the test');
  }
} catch (e) { say('FAIL the test itself: ' + e.message); }
finally {
  if (vpn) { if (!(await active()).includes(vpn)) await fivet('connect', vpn, '--timeout', '60'); }
  else for (const n of await active()) if (type(n) !== 'fortigate') await fivet('disconnect', n);
  for (const n of company) await fivet('connect', n, '--timeout', '60');
  await sleep(3000);
  const now = await active(), gone = up.filter(n => !now.includes(n));
  say(gone.length ? 'NOT BACK: ' + gone.join(', ') : 'back: ' + (up.join(', ') || 'none was up'));
  say(stop ? 'STOPPED' : 'DONE');
}
