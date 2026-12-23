# Loon Rules

Self-hosted, sanitized, and Trie-compressed Loon native `[Remote Rule]` lists with automated weekly upstream sync ([sync.py](sync.py)).
Every category is built from a single declarative source of truth with automatic cross-list conflict exclusion—no external patch lists required.

## Features

- **100% Loon-Native Syntax**: Built from Loon-native upstream sources (`blackmatrix7/ios_rule_script` Loon rules, `AWAvenue-Ads-Rule-Loon.module`, and `Loon0x00/LoonLiteRules`).
- **Rule Sanitization**: Globally strips `IP-CIDR6`, `URL-REGEX`, `USER-AGENT`, `PROCESS-NAME`, and logical rules (`OR` / `AND` / `NOT`), and enforces `,no-resolve` on every `IP-CIDR` and `IP-ASN` rule.
- **Cross-List Conflict Exclusion**: Automatically strips overlapping proxy domains from direct lists, direct/CN-CDN domains from proxy/game lists, shared SaaS/CDN domains from AI lists, and geo-locked/adult media domains from `GlobalMedia.list`.
- **Trie Deduplication**: Removes redundant `DOMAIN` and child `DOMAIN-SUFFIX` entries already covered by a broader parent `DOMAIN-SUFFIX` in the same file.

## Rule Sets (`rules/`)

### Ads & PCDN Block
- `Ads.list` — AWAvenue Ads (Loon module) minus WeChat false positives (`wxa.wxs.qq.com`, `wximg.wxs.qq.com`, `safebrowsing.urlsec.qq.com`) + Chrome DoH bypass block (`chrome.cloudflare-dns.com`) + Bilibili PCDN/MCDN & verified domestic PCDN edge nodes (`hypercachenode.com`, `onethingpcs.com`, `xycdn.com`, `kuiniuca.com`, `pkoplink.com`, `p2p.qq.com`, `p2ptun.qq.com`, `stun.hitv.com`, Douyu P2P/STUN, etc.; forces fallback to full-speed official CDNs) + dead telemetry/blackhole domains

### AI (`rules/ai/`)
- `ai/Antigravity.list` — Antigravity (Google Cloud Code & Agent IDE endpoints + `open-vsx.org`, separated for independent fixed-node routing)
- `ai/Claude.list` — Anthropic / Claude exclusive domains (`anthropic.com`, `claude.ai`, `claude.app`, `claude.new`, `claude.site`, `claudepages.dev`, `claudestudio.com`, `antspace.dev`, `modelcontextprotocol.{com,io,net,org}`, `anthropic.auth0.com`, `anthropic.com.cdn.cloudflare.net`, `servd-anthropic-website.b-cdn.net`), outbound CIDRs (`160.79.104.0/21`, `153.61.208.0/20`), and `IP-ASN,399358,no-resolve` (strictly cleaned of shared SaaS/CDN domains like Stripe, Sentry, Intercom, Segment, Datadog, Statsig, Auth0 root, and Cloudflare Turnstile)
- `ai/OpenAI.list` — OpenAI / ChatGPT / Sora / Codex / GitHub Copilot (cleaned of shared SaaS/CDN domains)
- `ai/Gemini.list` — Google Gemini / AI Studio / NotebookLM / DeepMind combined with general overseas AI services (Copilot, Perplexity, Poe, OpenRouter, Groq, Cursor, Windsurf, Mistral, Cohere, Hugging Face, Meta AI, xAI/Grok, etc.; excludes `Antigravity`, `Claude`, `OpenAI`, and shared SaaS/CDN domains)

### Crypto Exchanges
- `Crypto-TW.list` — Platforms restricted in SG/US/HK/CN (Binance, Bybit, Gate, MEXC, KuCoin, HTX) + dedicated KYC SaaS (`sumsub.com`, `onfido.com`, `jumio.com`, `netverify.com`, `withpersona.com`). **Recommended policy: hidden `fallback` multi-node failover group ordered Taiwan → Korea (do NOT use a single-node SPOF or `url-test` IP jitter).**
- `Crypto-SG.list` — Platforms compliant & low-latency in SG/TW (Bitget, OKX, Coinbase, Kraken). **Recommended policy: hidden `fallback` multi-node failover group ordered Singapore → Taiwan.**
- Both exclude shared cloud/SDK/CAPTCHA (`qcloud.com`, `appsflyer.com`, `geetest.com`, `hcaptcha.com`, `challenges.cloudflare.com`), US/EU-only entities (`binance.us`, `bybit.eu`), and all `IP-CIDR`/`IP-ASN`.

### Social & Streaming
- `Telegram.list` — Telegram domains and CIDRs (with additional media CIDRs)
- `Social.list` — X (Twitter) + Facebook + Instagram + Discord + Reddit + Threads combined
- `YouTube.list` — YouTube + attestation/DRM endpoints (`jnn-pa.googleapis.com`, `widevine.com`)
- `GlobalMedia.list` — Netflix + Disney+ + GlobalMedia combined (with `AV.list` & `JAV.list` domains stripped, plus exact exclusion of `snssdk.com`, bare `akamaized.net`, `bstarstatic.com`, `apm-misaka.biliapi.net`, `challenges.cloudflare.com`, and `anthropic`/`claude` keywords to prevent hijacking domestic/Apple/MS/Steam/Claude traffic; TikTok `isnssdk.com` and streaming subdomains like `abematv.akamaized.net` / `hsprepack.akamaized.net` are preserved)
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
- `pt/PT-Direct.list` — Domestic & direct-friendly PT sites (`PrivateTracker.list` minus `PT-Proxy` and over-broad `DOMAIN-KEYWORD,tracker`/`announce` + extra trackers; IP-CIDRs stripped)

### Gaming & Big Tech
- `Game.list` — Steam + Epic + Sony + Nintendo combined (with SteamCN domestic download CDNs and `.cn` domestic storefronts stripped)
- `Apple-Proxy.list` — Apple overseas services (Apple Intelligence / Siri / App Store / TestFlight / Apple TV+ / iCloud Private Relay; excludes shared CDN/DNS domains) — **must be placed before `Apple.list`**
- `Apple.list` — Apple China core direct services (with `Apple-Proxy.list` domains stripped)
- `Microsoft.list` — Microsoft services
- `Google.list` — Google services

### Fallback & GeoIP
- `Proxy.list` — Global proxy rules + GitHub + Cloudflare Turnstile (covered by `cloudflare.com`) + 1Password (with explicit direct & SteamCN domains stripped)
- `ChinaMax.list` — China core direct domains (China + LoonLiteRules + WeChat whitelist + modern domestic AI/cloud drive/office/ByteDance/carrier CDNs + 15 verified domestic `IP-ASN,...,no-resolve` entries including Bilibili/Alibaba CN/Tencent/Baidu/Kuaishou/Huawei Cloud/iQIYI/Taobao/Telecom/Unicom/Mobile backbones; upstream bloated IP-CIDRs, 233 invalid IP-prefix `DOMAIN-KEYWORD`s, broad `.ms` TLD, PCDN overrides, and proxy overrides stripped)
- `GeoIP-CN.list` — Standalone `GEOIP,CN` rule file (never reference in `[Remote Rule]` on Loon `0.6.0`, which silently skips remote `GEOIP`; place `GEOIP,CN,DIRECT` in local `[Rule]` before `FINAL` instead)

## Usage in Loon

Reference the raw GitHub URLs under `[Remote Rule]` in your Loon configuration:

```ini
[Remote Rule]
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/Ads.list, policy=REJECT, tag=Ads, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/ai/Antigravity.list, policy=Antigravity, tag=Antigravity, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/ai/Claude.list, policy=Claude, tag=Claude, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/ai/OpenAI.list, policy=OpenAI, tag=OpenAI, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/ai/Gemini.list, policy=Gemini, tag=Gemini, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/Crypto-TW.list, policy=Crypto-TW-Fallback, tag=Crypto-TW, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/Crypto-SG.list, policy=Crypto-SG-Fallback, tag=Crypto-SG, enabled=true
https://raw.githubusercontent.com/wrs0918/loon-rules/main/rules/Telegram.list, policy=Telegram, tag=Telegram, enabled=true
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

> [!IMPORTANT]
> - **Loon-native red lines**: Only emit Loon-native syntax (no `PROCESS-NAME`, `URL-REGEX`, `USER-AGENT`, `IP-CIDR6`, `OR`/`AND`/`NOT`); every `IP-CIDR`/`IP-ASN` carries `,no-resolve`. Never put `GEOIP,CN` in `[Remote Rule]` (Loon `0.6.0` silently skips it); put `GEOIP,CN,DIRECT` in local `[Rule]` before `FINAL`. Keep `allow-wifi-access = true` in local gateway configs, and do not add Fake-IP QUIC negation rules (`AND,((PROTOCOL,QUIC),(NOT,((GEOIP,CN,no-resolve)))),REJECT`).
> - **Ordering & region locks**: `AV.list` (non-JP proxy) and `JAV.list` (JP node) before `GlobalMedia.list`; `Crypto-TW.list`/`Crypto-SG.list` before `GlobalMedia.list`/`Proxy.list`; `PT-Proxy.list` before `PT-Direct.list`; `Apple-Proxy.list` before `Apple.list`.
> - **Pinning a single remote node on Loon `0.6.0`**: Do **not** reference a bare remote subscription node name directly in `[Proxy Group]` (silently dropped) or `[Remote Rule]` `policy=` (silently falls back with `⚠️`). Wrap the exact node regex in a single-node `[Remote Filter]` and reference that filter from a `select` group.
> - **Remote reject policy**: Use `policy=REJECT` (rather than `REJECT-NO-DROP`) for `Ads.list` in `[Remote Rule]`. Keep private domains, subscriptions, and MitM credentials strictly in local iCloud config (no custom scripts/tokens in this public repo).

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
