# 🔎 Threat Intel Search

Right-click an IP, domain, or file hash and get a compact lookup panel: every OSINT source one click away, plus an optional threat score from your own API keys. Built for SOC analysts.

[![Firefox Add-ons](https://img.shields.io/amo/v/threat-intel-search?label=Firefox%20Add-ons&color=blue)](https://addons.mozilla.org/en-US/firefox/addon/threat-intel-search/)
[![Chrome Web Store](https://img.shields.io/chrome-web-store/v/lmjmpdlnhndlndeiofcfimainondjbcg?label=Chrome%20Web%20Store&color=blue)](https://chromewebstore.google.com/detail/threat-intel-search/lmjmpdlnhndlndeiofcfimainondjbcg)
[![Source version](https://img.shields.io/github/manifest-json/v/canmenzo/ThreatIntelSearch?label=source&color=blueviolet)](manifest.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

---

### What's new in v2.1

- **Redesigned panel**: flatter and calmer, with color reserved for the verdict. Every label is sentence case.
- **Context line** under the indicator: network owner, usage type, country, Tor exit, registrar, file type and name, taken from the vendor answers you already pay quota for.
- **Evidence you can read**: each vendor row has a meter showing how hard it pushed the score and which way, and a second line saying why.
- **Smarter score**: detections from major engines count extra, VirusTotal categories and sandbox verdicts are used, signed and vendor-distributed files lean clean, abuse reports on CDN addresses count half, and a strong detection that another vendor contradicts is held at Suspicious instead of cancelling out to clean.
- **Several indicators in one selection**: select a whole log line and the other IPs, domains and hashes in it are one click away.
- **Refang**: also handles `[://]`, `[@]`, `[at]` and `.`.
- **Shortcuts**: `R` refreshes the score, `O` opens every source.
- The right-click entries use the extension icon instead of an emoji.

---

### ✨ What's new in v2

- 🪟 **Lookup panel** from the new **Analyze** menu entry, which auto-detects the type
- 🧹 **Input cleanup**: strips quotes and URL schemes, reduces URLs to their host, defangs `evil[.]com` / `hxxp://`, and offers a one-click type switch if you picked wrong
- 🌐 **More sources**: GreyNoise, Shodan InternetDB, urlscan.io, SecurityTrails, Whois, crt.sh, MalwareBazaar, Hybrid Analysis
- 🎯 **Optional score** from your own VirusTotal / AbuseIPDB / AlienVault OTX keys, using an evidence-based (naive Bayes) model with a confidence line and per-vendor evidence rows
- ⌨️ **Shortcuts**: `1`-`9` open a source, `C` copies, `D` copies defanged, `Esc` closes

---

### 🔥 Features

- 🖱️ Right-click menu: **Analyze** opens the panel (auto-detect); **I** (IP) / **D** (Domain) / **H** (Hash) skip the panel and open sources in new tabs: the ones you picked in settings, or the classic v1 set if you haven't (IP: VirusTotal, AlienVault OTX, AbuseIPDB, MaxMind; Domain: VirusTotal, AlienVault OTX, AbuseIPDB; Hash: VirusTotal)
- 📋 Panel shows the indicator with a type badge, a score circle, one numbered button per source, and **Open all** for the type
- ☑️ Pick which sources to use for each type in settings (all are on by default)
- 🛑 Flags private, reserved, and documentation IPs so you don't waste lookups on them
- 🔗 Sources (links only, no account needed):

  | Type | Sources |
  |---|---|
  | 🌍 IP | VirusTotal, AlienVault OTX, AbuseIPDB, MaxMind, GreyNoise, Shodan InternetDB, urlscan.io |
  | 🏷️ Domain | VirusTotal, AlienVault OTX, AbuseIPDB, urlscan.io, SecurityTrails, Whois, crt.sh |
  | 🧬 Hash (MD5, SHA1, SHA256) | VirusTotal, AlienVault OTX, MalwareBazaar, Hybrid Analysis |

- 🚫 No data collection, no tracking, no servers

---

### 🎯 The score (optional)

Add free API keys in settings (gear icon in the panel). When you open a lookup, the circle fills in: **Likely clean** (1-24), **Suspicious** (25-59), or **Malicious** (60-99), with a **confidence** line (high / medium / low / sources disagree). One row per vendor shows what it found, why, and how hard it pushed the score; click a row to open that vendor's page.

#### How the score works

Each vendor's answer becomes **evidence** (log-odds): positive pushes toward malicious, negative toward clean. Evidence is added to a prior (things analysts right-click are more often bad than random traffic) and mapped to 0-100. A strong detection from one vendor isn't averaged away by another that has simply never seen the indicator, and weak signals that agree add up.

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

The score is a convenience heuristic, not a verdict.

---

### 📦 Installation

**Official stores** (recommended, auto-updates):

| Browser | Store |
|---|---|
| 🦊 Firefox, LibreWolf | [Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/threat-intel-search/) |
| 🌐 Chrome, Edge, Brave, Opera | [Chrome Web Store](https://chromewebstore.google.com/detail/threat-intel-search/lmjmpdlnhndlndeiofcfimainondjbcg) |

**Manual** (no auto-updates): grab the build from the [latest release](https://github.com/canmenzo/ThreatIntelSearch/releases/latest).

- **Firefox**: drag the `.xpi` into `about:addons`.
- **Chromium**: unzip the `-chrome` `.zip`, open `chrome://extensions`, enable **Developer mode**, **Load unpacked**.

**From source**: the repo root is the Firefox build (MV2), `chrome/` is the Chrome build (MV3). See [DEV.md](DEV.md).

---

### 🛡️ Privacy

Nothing is collected by the extension or its author. Link buttons open the vendor's site as if you typed the indicator yourself. If you add API keys, the indicator and key go straight from your browser to that vendor, only for vendors you configured and only when you open a lookup. Keys and cached results stay in local extension storage. Full policy: [PRIVACY.md](PRIVACY.md).

---

### 📄 License & credits

- MIT. Do whatever you want, just don't be evil.
- UI icons: [Iconly](https://iconly.pro/) (Light set) by Piqo Design, via [react-iconly](https://github.com/jrgarciadev/react-iconly) (MIT).
- Made by someone who got tired of clicking through 5 tabs to check an IP. Contributions welcome.
