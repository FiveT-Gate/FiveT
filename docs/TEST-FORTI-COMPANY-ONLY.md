# Test plan: "Use Forti only for company networks"

## Automatic part: `Tools/test-forti-routing.py`

```sh
python3 Tools/test-forti-routing.py build/test-config/forti-sites.json          # all scenarios, ~25 min
python3 Tools/test-forti-routing.py build/test-config/forti-sites.json --list   # list them
python3 Tools/test-forti-routing.py build/test-config/forti-sites.json --only S07,S08
```

The sites file lists, per Forti connection, the company sites that must open with it, plus the VPNs, international,
Iranian and local addresses. Keep it under `build/` (git-ignored): it names private company sites. The script drives
the installed FiveT through its CLI (`connect <name> --company-only on|off`), and after each scenario records into
`build/test-runs/<time>/` (results.jsonl + report.md):

- what FiveT reports for every tunnel (interface, routes, DNS) and the log lines of that scenario;
- the routes over each ppp/utun interface, the default route, the Mac's DNS servers;
- the address and country websites see;
- for every site: DNS answer, HTTP status, time, address, and the interface the route to it uses;
- whether the local router answers.

Checks per scenario:

| Check | Pass when |
|---|---|
| Forti up | every Forti the scenario connected is still connected |
| Company-only narrowing | no 0.0.0.0/1 + 128.0.0.0/1 on that Forti's ppp interface |
| Company sites | same HTTP status as with that Forti alone in full mode (a 403 or no answer = a site that only lets the company's address in) |
| International sites | each site that answered in the matching baseline (no VPN / VPN) answers, within 5 s |
| Exit address | the VPN's address with a VPN up; the Mac's normal one with only company-only Fortis; anything with a full-mode Forti |
| Local network | the router answers |
| Default route | never on a ppp interface |
| Clean-up | no ppp routes once everything is disconnected |

Scenarios (names from the sites file; F1, F2 = Forti connections, V1, V2 = VPNs):

1. Baselines: nothing; V1 alone.
2. Each Forti alone, full mode then company-only (learns whether the gateway sends all traffic, and the status codes of its sites).
3. Each Forti, both modes, with V1 connected before it and after it (all orders).
4. Two Fortis: F1 then F2 and F2 then F1 (company-only), V1 + F1 + F2, F1 full + F2 company-only.
5. Reconnect: F1 company-only, disconnect, connect again (same ppp name reused).
6. VPN swap: F1 company-only + V1, then V2 replaces V1.
7. VPN drop: F1 company-only + V1, then V1 disconnected.
8. Switch turned off while connected: no change until the next connect.
9. Everything disconnected: clean.

Safety built in: stops at the first failed Forti login and never retries (gateways ban an address after a few),
waits for a fresh one-time code between logins, disconnects everything at the end and puts each switch back.

## Manual part (needs hands on the Mac)

- [ ] Sleep: F1 company-only (+ V1), close the lid 2 minutes, open. Then run `--only S23` style checks again or ask
      Claude to read `status`: tunnel back, log line `company networks only: Forti carries ...` again, Google fine.
- [ ] Network change: same, switching Wi-Fi network or to a phone hotspot.
- [ ] Settings: the switch shows the value the CLI set; Export / Import Settings keeps it.
- [ ] Old helper (a Mac still on helper v10): log says it needs the newer helper; Forti works as a full tunnel.
- [ ] A company site that fails in company-only mode: turning the switch off and reconnecting fixes it.

## Not covered

- The Windows port has no such switch yet.
- Company sites on public addresses cannot be recognised automatically (see the "Company sites" check).
