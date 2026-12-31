# Threat Intel Search

Right-click an IP, domain or file hash and look it up across OSINT sources from one small panel. Add your own free API keys and it also gives you a threat score. Built for SOC analysts.

[![Firefox Add-ons](https://img.shields.io/amo/v/threat-intel-search?label=Firefox%20Add-ons&color=blue)](https://addons.mozilla.org/en-US/firefox/addon/threat-intel-search/)
[![Chrome Web Store](https://img.shields.io/chrome-web-store/v/lmjmpdlnhndlndeiofcfimainondjbcg?label=Chrome%20Web%20Store&color=blue)](https://chromewebstore.google.com/detail/threat-intel-search/lmjmpdlnhndlndeiofcfimainondjbcg)
[![Source version](https://img.shields.io/github/manifest-json/v/canmenzo/ThreatIntelSearch?label=source&color=blueviolet)](manifest.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

![An IP address selected in a firewall log, with the Threat Intel Search panel open beside it showing a score of 99, Malicious](docs/img/shot-lookup.webp)

## Install

- **Firefox, LibreWolf**: [Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/threat-intel-search/)
- **Chrome, Edge, Brave, Opera**: [Chrome Web Store](https://chromewebstore.google.com/detail/threat-intel-search/lmjmpdlnhndlndeiofcfimainondjbcg)

To install by hand, take the build from the [latest release](https://github.com/canmenzo/ThreatIntelSearch/releases/latest). Manual installs don't update themselves. To run from source, see [DEV.md](DEV.md).

## Use

Select an indicator, right-click, and pick from the menu:

- **Analyze** detects the type and opens the panel.
- **I**, **D** and **H** skip the panel and open IP, domain or hash sources in new tabs.

Defanged input works (`evil[.]com`, `hxxp://`), and so does a full URL or a whole log line. The panel flags private and reserved IPs so you don't waste a lookup on them.

| Type | Sources |
|---|---|
| IP | VirusTotal, AlienVault OTX, AbuseIPDB, MaxMind, GreyNoise, Shodan InternetDB, urlscan.io |
| Domain | VirusTotal, AlienVault OTX, AbuseIPDB, urlscan.io, SecurityTrails, Whois, crt.sh |
| Hash (MD5, SHA1, SHA256) | VirusTotal, AlienVault OTX, MalwareBazaar, Hybrid Analysis |

The links need no account. Settings let you pick which sources each type uses.

Shortcuts: `1`-`9` open a source, `O` opens all, `C` copies, `D` copies defanged, `R` refreshes the score, `Esc` closes.

![Three panels: a malicious IP address, a suspicious domain and a likely clean file hash](docs/img/shot-verdicts.webp)

## Score (optional)

Add free VirusTotal, AbuseIPDB or AlienVault OTX keys in settings. Each lookup then reads **Likely clean** (1-24), **Suspicious** (25-59) or **Malicious** (60-99), with a confidence line and one row per vendor saying what it found.

![The settings page with three API keys saved and tested](docs/img/shot-settings.webp)

### How the score works

Each vendor's answer becomes evidence for or against, and the evidence adds up to a score. A strong detection isn't averaged away by a vendor that has never seen the indicator. One weak signal alone never reads as malicious. No answers means **Not enough data**, which is not the same as clean. Treat the score as a heuristic, not a verdict.

<details>
<summary>Weights, caps and edge cases</summary>

<br>

Evidence is measured in log-odds, added to a prior and mapped to 0-100 (naive Bayes).

| Source | Covers | Toward malicious | Toward clean |
|---|---|---|---|
| VirusTotal | IP, domain, hash | engines flagging it (suspicious counts half) on a log curve, with extra weight when major engines (Microsoft, Kaspersky, ESET, Google Safebrowsing and the like) are among them; files need more hits than IPs/domains; a domain categorized as phishing or malware; sandboxes calling a file malicious; bad community reputation; domain registered in the last 30 days | zero detections; a few hits from long-tail engines only; a file with a valid signature or a known distributor (ignored once 5+ engines flag it); good reputation; domain in a top 10k / 100k list |
| AbuseIPDB | IP | abuse confidence score over the last 90 days (halved with a single reporter, and again on CDN or search-engine addresses) | allowlisted |
| AlienVault OTX | IP, domain, hash | pulse count on a log curve plus named malware families / adversaries, capped | allowlisted / known false positive for this exact domain or IP |

- "Not found", "0 reports" and "0 pulses" are absence of evidence, not proof of clean.
- Infrastructure goes stale and gets shared, so for IPs and domains: a VT scan or newest OTX pulse over a year old counts half; OTX pulses on a CDN address count for nothing; and an IP or domain tied to more than 10 unrelated malware families in OTX (cloud front doors, code hosting) counts a third. OTX allowlists inherited from a parent domain (`evil.duckdns.org` from `duckdns.org`) are ignored.
- If only one vendor had evidence and it was weak, the score is **capped at 59**, so one weak signal never reads as "malicious". Strong single-vendor evidence (e.g. 60/72 VT engines on a file) isn't capped.
- **High** confidence needs at least two vendors leaning the same way; **sources disagree** means one points to malicious and another to clean.
- When a strong detection is contradicted by another vendor (say 8 VT engines on an allowlisted address), the score is **held at 30**: calling something clean by mistake costs more than a second look.
- The scale stops at 1 and 99. A heuristic is never certain.
- No answers means a gray circle and **Not enough data**. Unknown is not the same as clean. The links work either way.
- Results are cached locally for 30 minutes (**Refresh** bypasses it). Rejected keys (401/403) are flagged in settings; rate limits (429) show in the panel.

</details>

## Privacy

No tracking and no server. API keys and cached results stay in your browser. With keys added, opening a lookup sends the indicator straight to those vendors and nobody else. Full policy: [PRIVACY.md](PRIVACY.md).

## License

[MIT](LICENSE). Do whatever you want, just don't be evil. UI icons are [Iconly](https://iconly.pro/) (Light set) by Piqo Design, via [react-iconly](https://github.com/jrgarciadev/react-iconly) (MIT).

Made by someone who got tired of clicking through 5 tabs to check an IP. Contributions welcome. Screenshots use sample data.
