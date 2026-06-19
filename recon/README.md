# Recon Toolkit — `*.hingeaws.net`

Reconnaissance playbook and tooling for the **Hinge Bug Bounty Program** (HackerOne,
invitation-only).

> ⚠️ **Run this from an environment you are authorized to use.** It will **not** run
> inside Claude Code on the web — that environment's network policy only allows
> GitHub, so all OSINT/DNS endpoints are blocked.

## Program rules baked into this toolkit

These come straight from the program terms. The tooling is split so you don't trip
over them:

| Phase | What it does | Touches Hinge live apps? | Program rule |
|-------|--------------|--------------------------|--------------|
| **Passive** (default) | Cert Transparency, public DNS data, OSINT APIs, Wayback | **No** | Always allowed |
| **Active** (opt-in) | DNS resolution, HTTP probing, light port checks | **Yes** | Hinge **prohibits automated testing** — only run if you've confirmed it's permitted for your engagement |

Additional rules to respect:
- **Do not** create accounts for testing.
- **Do not** social-engineer, phish, or DoS.
- **Do not** access third-party / other users' data.
- Keep all findings **confidential** — do not publish PoCs publicly.
- Minimize footprint; don't leave anything more vulnerable than you found it.

## Layout

```
recon/
├── README.md            # this file
├── passive_recon.sh     # OSINT-only subdomain discovery (no traffic to target)
├── active_recon.sh      # DNS resolve + HTTP probe (gated behind --i-am-authorized)
└── out/                 # results land here (gitignored)
```

## Usage

```bash
# 1. Passive only (safe, no contact with Hinge infrastructure)
./recon/passive_recon.sh hingeaws.net

# 2. Active probing — ONLY if your engagement authorizes automated testing
./recon/active_recon.sh hingeaws.net --i-am-authorized
```

## Recommended manual / passive sources

Subdomain & asset discovery (all passive — query third parties, not Hinge):
- Certificate Transparency: <https://crt.sh/?q=%25.hingeaws.net>, CertSpotter, Censys
- Public DNS datasets: SecurityTrails, DNSDumpster, AlienVault OTX, VirusTotal
- Archives: Wayback Machine, CommonCrawl
- Code/secrets leakage: GitHub code search, GitLab, gists
- ASN / netblocks: BGP.HE.net, ipinfo, Shodan/Censys (use their cached data, don't scan)

Tooling you likely already have (run locally):
- `subfinder`, `amass` (passive mode: `amass enum -passive`), `assetfinder`, `findomain`
- `httpx` for liveness, `dnsx` for resolution, `gau`/`waybackurls` for historical URLs
- `nuclei` **only** with safe/info templates and only if active testing is authorized

See `passive_recon.sh` for a dependency-light version using only `curl`/`jq`.
