# Loon Rules

Self-hosted, sanitized, and Trie-compressed Loon native `[Remote Rule]` lists with automated weekly upstream sync ([sync.py](sync.py)).
Every category is built from a single declarative source of truth with automatic cross-list conflict exclusion—no external patch lists required.

## Features

- **100% Loon-Native Syntax**: Built from Loon-native upstream sources (`blackmatrix7/ios_rule_script` Loon rules, `AWAvenue-Ads-Rule-Loon.module`, and `Loon0x00/LoonLiteRules`).
- **Rule Sanitization**: Globally strips `IP-CIDR6`, `URL-REGEX`, `USER-AGENT`, `PROCESS-NAME`, and logical rules (`OR` / `AND` / `NOT`), and enforces `,no-resolve` on every `IP-CIDR` and `IP-ASN` rule.
- **Cross-List Conflict Exclusion**: Automatically strips overlapping proxy domains from direct lists, direct/CN-CDN domains from proxy/game lists, shared SaaS/CDN domains from AI lists, and geo-locked/adult media domains from `GlobalMedia.list`.
- **Trie Deduplication**: Removes redundant `DOMAIN` and child `DOMAIN-SUFFIX` entries already covered by a broader parent `DOMAIN-SUFFIX` in the same file.

## Rule Sets (`rules/`)

### Ads & Telemetry Block
- `Ads.list` — AWAvenue Ads (Loon module) minus WeChat false positives (`wxa.wxs.qq.com`, `wximg.wxs.qq.com`, `safebrowsing.urlsec.qq.com`) + Chrome DoH bypass block (`chrome.cloudflare-dns.com`) + Bilibili PCDN/MCDN edge nodes + dead telemetry/blackhole domains

### AI (`rules/ai/`)
- `ai/Antigravity.list` — Antigravity (Google Cloud Code & Agent IDE endpoints, separated for independent region routing)
- `ai/Claude.list` — Anthropic / Claude domains & IP ranges (cleaned of shared SaaS/CDN domains)
- `ai/OpenAI.list` — OpenAI / ChatGPT / Sora / Codex / GitHub Copilot (cleaned of shared SaaS/CDN domains)
- `ai/Gemini.list` — Google Gemini / AI Studio / NotebookLM / DeepMind combined with general overseas AI services (Copilot, Perplexity, Poe, OpenRouter, Groq, Cursor, Windsurf, Mistral, Cohere, Hugging Face, Meta AI, xAI/Grok, etc.; excludes `Antigravity`, `Claude`, `OpenAI`, and shared SaaS/CDN domains)

### Social & Streaming
- `Telegram.list` — Telegram domains and CIDRs (with additional media CIDRs)
- `Social.list` — X (Twitter) + Facebook + Instagram + Discord + Reddit + Threads combined
- `YouTube.list` — YouTube + attestation/DRM endpoints (`jnn-pa.googleapis.com`, `widevine.com`)
- `GlobalMedia.list` — Netflix + Disney+ + GlobalMedia combined (with `AV.list` & `JAV.list` domains stripped)
- `ChinaMedia.list` — BiliBili + ChinaMedia combined (with Bilibili PCDN/MCDN domains stripped)

### Adult Media & Comics
- `JAV.list` — Japanese AV studios & JP-geolocked platforms/cover CDNs (DMM/FANZA, MGStage, DUGA, FC2, etc.) — **place before `GlobalMedia.list`; recommended policy: Japan node**
- `AV.list` — Consolidated AV streaming sources, metadata scrapers, and JavDB core/API/CDN domains — **place before `GlobalMedia.list`; recommended policy: non-Japan proxy**
- `PicACG.list` — PicACG (Bika Comic) main sites, web apps, image CDNs, fallback routes, built-in route-probe DoH domains, and init CIDRs

### Rex Player & Direct CDNs (`rules/rex/`)
- `rex/Rex-Direct.list` — Fast domestic video CDNs, direct-friendly anime sites, and SteamCN domestic game download CDNs
- `rex/Rex-Proxy.list` — Cloudflare-fronted/overseas VOD APIs, Cloudflare Workers (`workers.dev`), and image proxy (`wsrv.nl`)

### Private Trackers (`rules/pt/`)
- `pt/PT-Proxy.list` — Cloudflare-protected PT sites (`ourbits.club`, `chdbits.xyz`, `hdfans.org`, `hdsky.me`, `totheglory.im`, `pterclub.com/net`) — **must be placed before `pt/PT-Direct.list`**
- `pt/PT-Direct.list` — Domestic & direct-friendly PT sites (`PrivateTracker.list` minus `PT-Proxy` + extra trackers + `tracker`/`announce` keywords; IP-CIDRs stripped)

### Gaming & Big Tech
- `Game.list` — Steam + Epic + Sony + Nintendo combined (with SteamCN domestic download CDNs stripped)
- `Apple-Proxy.list` — Apple overseas services (Apple Intelligence / Siri / App Store / TestFlight / Apple TV+ / iCloud Private Relay; excludes shared CDN/DNS domains) — **must be placed before `Apple.list`**
- `Apple.list` — Apple China core direct services (with `Apple-Proxy.list` domains stripped)
- `Microsoft.list` — Microsoft services
- `Google.list` — Google services

### Fallback & GeoIP
- `Proxy.list` — Global proxy rules + GitHub + Cloudflare Turnstile + 1Password (with explicit direct & SteamCN domains stripped)
- `ChinaMax.list` — China core direct domains (China + LoonLiteRules + WeChat whitelist + modern domestic AI, cloud drive, office, and CDN domains; proxy overrides and IP-CIDRs stripped)
- `GeoIP-CN.list` — Standalone `GEOIP,CN` rule file (note: in Loon builds that skip remote `GEOIP` rules, add `GEOIP,CN,DIRECT` directly in local `[Rule]` before `FINAL` instead)

## Usage in Loon

Reference the raw GitHub URLs under `[Remote Rule]` in your Loon configuration:

```ini
[Remote Rule]
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/Ads.list, policy=REJECT, tag=Ads, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/ai/Antigravity.list, policy=Proxy, tag=Antigravity, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/ai/Claude.list, policy=Claude, tag=Claude, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/ai/OpenAI.list, policy=OpenAI, tag=OpenAI, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/ai/Gemini.list, policy=Gemini, tag=Gemini, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/JAV.list, policy=JP, tag=JAV, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/AV.list, policy=Proxy, tag=AV, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/GlobalMedia.list, policy=GlobalMedia, tag=GlobalMedia, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/pt/PT-Proxy.list, policy=Proxy, tag=PT-Proxy, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/pt/PT-Direct.list, policy=DIRECT, tag=PT-Direct, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/Apple-Proxy.list, policy=Proxy, tag=Apple-Proxy, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/Apple.list, policy=DIRECT, tag=Apple, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/ChinaMax.list, policy=DIRECT, tag=ChinaMax, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/Proxy.list, policy=Proxy, tag=Proxy, enabled=true
```

> [!NOTE]
> Use `policy=REJECT` (rather than `REJECT-NO-DROP`) for `Ads.list` in `[Remote Rule]`, and adjust `policy=` names to match your own Loon `[Proxy Group]` names.

## Sync Mechanism & Local Build

### Automated Weekly Sync
The GitHub Actions workflow ([.github/workflows/sync.yml](.github/workflows/sync.yml)) runs `python3 sync.py` every Sunday at `20:00 UTC` (`0 20 * * 0`) and supports manual `workflow_dispatch` triggers. Any changes under `rules/` are committed and pushed automatically.

### Running Locally
`sync.py` uses only the Python 3 standard library (no third-party packages required):

```bash
python3 sync.py
```

What `sync.py` does on each run:
1. Removes deprecated split rule files listed in `OBSOLETE_FILES`.
2. Fetches upstream `.list` and `.module` rule-sets, extracts `[Rule]` entries, converts `*.list` / `+.` domain syntax into `DOMAIN` / `DOMAIN-SUFFIX`, drops unsupported rule types, and appends `,no-resolve` to `IP-CIDR` / `IP-ASN`.
3. Applies declarative custom rules and mutual exclusions (`ADS_WHITELIST_DOMAINS`, `POLLUTED_AI_DOMAINS`, `STEAMCN` vs `Game`/`Proxy`, `AV`/`JAV` vs `GlobalMedia`, `PT-Proxy` vs `PT-Direct`, `Apple-Proxy` vs `Apple`, `ALL_PROXY_OVERRIDES` vs `ChinaMax`, etc.).
4. Runs suffix-tree (Trie) deduplication (`compress_and_dedup`) and writes formatted `.list` files with `# NAME:` and `# TOTAL:` headers.
