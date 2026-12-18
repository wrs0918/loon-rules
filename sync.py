#!/usr/bin/env python3
"""
Build, sanitize, and Trie-compress ALL Surge rule-sets into wrs0918/surge-rules.

Architecture:
- Single source of truth for all custom rules (AI / Rex / PT / Ads / Direct / Proxy).
- Automatic cross-list conflict exclusion: Proxy overrides are automatically stripped
  from ChinaMax & PT-Direct, and Direct overrides are stripped from Proxy.
- Strips IP-CIDR6 (IPv6 disabled), URL-REGEX, and USER-AGENT slow rules globally.
- Uses curated China core domains (~3.5k) instead of bloated 123k ChinaMax
  (GEOIP,CN handles long-tail CN IPs in O(1)).
- Performs suffix-tree (Trie) deduplication within every generated list.
"""

import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RULES_DIR = ROOT / "rules"
AI_DIR = RULES_DIR / "ai"
REX_DIR = RULES_DIR / "rex"
PT_DIR = RULES_DIR / "pt"

BM7 = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge"

UPSTREAM = {
    "ads": "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/refs/heads/main/Filters/AWAvenue-Ads-Rule-Surge-RULE-SET.list",
    "openai": f"{BM7}/OpenAI/OpenAI.list",
    "claude": f"{BM7}/Claude/Claude.list",
    "gemini": f"{BM7}/Gemini/Gemini.list",
    "telegram": f"{BM7}/Telegram/Telegram.list",
    "twitter": f"{BM7}/Twitter/Twitter.list",
    "social": [
        f"{BM7}/Facebook/Facebook.list",
        f"{BM7}/Instagram/Instagram.list",
        f"{BM7}/Discord/Discord.list",
        f"{BM7}/Reddit/Reddit.list",
    ],
    "youtube": f"{BM7}/YouTube/YouTube.list",
    "netflix": f"{BM7}/Netflix/Netflix.list",
    "disney": f"{BM7}/Disney/Disney.list",
    "global_media": f"{BM7}/GlobalMedia/GlobalMedia_All_No_Resolve.list",
    "china_media": [
        f"{BM7}/BiliBili/BiliBili.list",
        f"{BM7}/ChinaMedia/ChinaMedia.list",
    ],
    "game": [
        f"{BM7}/Steam/Steam.list",
        f"{BM7}/Epic/Epic.list",
        f"{BM7}/Sony/Sony.list",
        f"{BM7}/Nintendo/Nintendo.list",
    ],
    "apple": f"{BM7}/Apple/Apple_All_No_Resolve.list",
    "microsoft": f"{BM7}/Microsoft/Microsoft.list",
    "google": f"{BM7}/Google/Google.list",
    "pt": f"{BM7}/PrivateTracker/PrivateTracker.list",
    "china": f"{BM7}/China/China_All_No_Resolve.list",
    "loon_cn_domain": "https://raw.githubusercontent.com/Loon0x00/LoonLiteRules/main/direct/ChinaDomian.list",
    "loon_wechat": "https://raw.githubusercontent.com/Loon0x00/LoonLiteRules/main/direct/WeChat.list",
    "proxy": [
        f"{BM7}/GitHub/GitHub.list",
        f"{BM7}/Proxy/Proxy_All_No_Resolve.list",
    ],
}

# ==============================================================================
# Declarative Custom Rules (Single Source of Truth)
# ==============================================================================

# 1. Shared SaaS / CDN domains that must NOT be hijacked by AI rule-sets
POLLUTED_AI_DOMAINS = {
    "algolia.net",
    "api.statsig.com",
    "auth0.com",
    "browser-intake-datadoghq.com",
    "cdn.usefathom.com",
    "challenges.cloudflare.com",
    "client-api.arkoselabs.com",
    "events.statsigapi.net",
    "featuregates.org",
    "host.livekit.cloud",
    "identrust.com",
    "intercom.io",
    "intercomcdn.com",
    "launchdarkly.com",
    "observeit.net",
    "segment.io",
    "sentry.io",
    "static.cloudflareinsights.com",
    "stripe.com",
    "turn.livekit.cloud",
}

POLLUTED_AI_IP_ASN = {
    "IP-ASN,14061",
    "IP-ASN,20473",
}

# 2. Domains falsely blocked by upstream Ad rules (causes WeChat SDK retry storms)
ADS_WHITELIST_DOMAINS = {
    "wxa.wxs.qq.com",
    "wximg.wxs.qq.com",
    "safebrowsing.urlsec.qq.com",
}

# 3. Rex 播放器规则（独立输出至 rules/rex/Rex-Direct.list 与 rules/rex/Rex-Proxy.list）
REX_DIRECT_DOMAINS = [
    # 厂长高速直连视频 CDN（实测 2.5MB/s，不烧机场流量）
    "czzyplay.com",
    "jimxtc.com",
    # 七色番直连（避开香港代理节点限流）
    "7sefun.top",
    "no3acg.com",
]

REX_PROXY_RULES = [
    # 影视/动漫 VOD API（套 Cloudflare 或海外高防 API，联通直连易超时）
    "DOMAIN-SUFFIX,changzhang.tv",
    "DOMAIN-SUFFIX,apibdzy.com",
    "DOMAIN-SUFFIX,1080zyku.com",
    "DOMAIN-SUFFIX,jyzyapi.com",
    "DOMAIN-SUFFIX,bfzyapi.com",
    "DOMAIN-SUFFIX,ffzyapi.com",
    "DOMAIN-SUFFIX,mdzyapi.com",
    # 成人模块源站与封面/视频 CDN
    "DOMAIN-SUFFIX,jable.tv",
    "DOMAIN-SUFFIX,missav.media",
    "DOMAIN-SUFFIX,missav.ws",
    "DOMAIN-SUFFIX,missav.fans",
    "DOMAIN-KEYWORD,surrit",
    "DOMAIN-SUFFIX,mrstcdn.store",
    "DOMAIN-SUFFIX,mushroomtrack.com",
    "DOMAIN-SUFFIX,dmm.co.jp",
    "DOMAIN-SUFFIX,javtrailers.com",
    "DOMAIN-SUFFIX,mgstage.com",
    "DOMAIN-SUFFIX,pornhub.com",
    "DOMAIN-SUFFIX,phncdn.com",
    "DOMAIN-SUFFIX,xhamster.com",
    "DOMAIN-SUFFIX,xhcdn.com",
    "DOMAIN-SUFFIX,xvideos.com",
    "DOMAIN-SUFFIX,xvideos-cdn.com",
    "DOMAIN-SUFFIX,eporner.com",
    "DOMAIN-SUFFIX,sb-cd.com",
    "DOMAIN-SUFFIX,wowxxx.to",
    "DOMAIN-SUFFIX,fpvcdn.com",
    "DOMAIN-SUFFIX,ahcdn.com",
    # CF Worker 模块托管与图床代理
    "DOMAIN-SUFFIX,workers.dev",
    "DOMAIN-SUFFIX,wsrv.nl",
]

# 4. PT 站规则（独立输出至 rules/pt/PT-Proxy.list 与 rules/pt/PT-Direct.list）
# 套 Cloudflare 的 PT 站（联通直连美国 CF IP 必超时，须在 PT-Direct 之前匹配）
PT_PROXY_DOMAINS = [
    "ourbits.club",
    "chdbits.xyz",
    "hdfans.org",
    "hdsky.me",
    "totheglory.im",
    "pterclub.com",
    "pterclub.net",
]

PT_DIRECT_EXTRA_RULES = [
    "DOMAIN-SUFFIX,pttime.org",
    "DOMAIN-SUFFIX,audiences.me",
    "DOMAIN-SUFFIX,rainbowisland.co",
    "DOMAIN-KEYWORD,tracker",
    "DOMAIN-KEYWORD,announce",
]

# 4.5. 日系片商与刮削元信息站点（强日区 IP 锁，独立输出至 rules/JAV.list，建议分流至日本节点）
JAV_STUDIO_DOMAINS = [
    # 主流日系片商官网（WILL/北都系 & 独立厂牌）
    "ideapocket.com",
    "dasdas.jp",
    "honnaka.jp",
    "premium-beauty.com",
    "s1s1s1.com",
    "moodyz.com",
    "madonna-av.com",
    "attackers.net",
    "kawaiikawaii.jp",
    "e-body.jp",
    "wanz-factory.com",
    "tameikegoro.jp",
    "fitch-av.com",
    "befreebe.com",
    "rookie-av.jp",
    "mvg.jp",
    "muku.tv",
    "bi-av.com",
    "oppai-av.com",
    "hmn-works.com",
    "prestige-av.com",
    "faleno.jp",
    "dahlia-av.jp",
    "sod.co.jp",
    "km-produce.com",
    "maxing.jp",
    "alicejapan.co.jp",
    # 日区官方平台（强日本 IP 地理锁）
    "dmm.co.jp",
    "fanza.com",
    "fanza.co.jp",
    "mgstage.com",
    "duga.jp",
    "getchu.com",
    "pcolle.com",
    "fc2.com",
    # 刮削元信息库与封面源
    "javbus.com",
    "javdb.com",
    "javlibrary.com",
    "javtrailers.com",
    "jav321.com",
    "av-league.com",
    "arzon.jp",
    "minnano-av.com",
    "theporndb.net",
]

# 4.6. 哔咔漫画 (PicACG) 全路线、图床与内置线路探测 DoH（独立输出至 rules/PicACG.list）
PICACG_RULES = [
    # 官方主站、API 与核心图床 (picaapi / storage1 / storage-b / s3 / img)
    "DOMAIN-SUFFIX,picacomic.com",
    "DOMAIN-SUFFIX,picacomiccn.com",
    "DOMAIN-SUFFIX,picacomic.xyz",
    "DOMAIN-SUFFIX,pica-id.com",
    # 官方网页版、导航、Wiki 与推荐服务
    "DOMAIN-SUFFIX,manhuabika.com",
    "DOMAIN-SUFFIX,picawiki.xyz",
    "DOMAIN-SUFFIX,wikawika.xyz",
    "DOMAIN-SUFFIX,tipatipa.xyz",
    "DOMAIN-SUFFIX,bikaa.xyz",
    "DOMAIN-SUFFIX,bikacdn.com",
    "DOMAIN-SUFFIX,bikaios.xyz",
    "DOMAIN-SUFFIX,bikawebapp.com",
    "DOMAIN-SUFFIX,macapi1.com",
    "DOMAIN-SUFFIX,macapi2.com",
    "DOMAIN-SUFFIX,macapi3.top",
    # 分流 1~6 反代与衍生图床 (go2778 / part26 / acbbb)
    "DOMAIN-SUFFIX,go2778.com",
    "DOMAIN-SUFFIX,part26.art",
    "DOMAIN-SUFFIX,part26.click",
    "DOMAIN-SUFFIX,part26.help",
    "DOMAIN-SUFFIX,part26.sbs",
    "DOMAIN-SUFFIX,part26.top",
    "DOMAIN-SUFFIX,acbbb.com",
    # 历史分类图床与媒体（注：pica-ad-api.diwodiwo.xyz 在更高优先级的 Ads.list 中继续保持广告拦截）
    "DOMAIN-SUFFIX,diwodiwo.xyz",
    "DOMAIN-SUFFIX,boorp.xyz",
    "DOMAIN-SUFFIX,kakaboost.com",
    # 客户端内置线路探测 DoH（走代理远端无污染解析；chrome.cloudflare-dns.com 仍在 Ads.list 拦截）
    "DOMAIN,cloudflare-dns.com",
    "DOMAIN,dns.google",
    "DOMAIN,dns.google.com",
    # 经典客户端 /init 初始化与分流 IP
    "IP-CIDR,68.183.234.72/32,no-resolve",
    "IP-CIDR,104.19.53.76/32,no-resolve",
]

# 4.7. Bilibili PCDN / MCDN 低速边缘节点（入 Ads.list 0ms DNS 秒拒，并从 ChinaMedia.list 剔除）
BILIBILI_PCDN_DOMAINS = {
    "mcdn.bilivideo.cn",
    "mcdn.bilivideo.com",
    "mcdn.bilivideo.net",
    "pcdn.bilivideo.com",
    "szbdyd.com",
}

# 5. 全局基础代理补充
ANTIGRAVITY_RULES = [
    "DOMAIN-SUFFIX,antigravity.google",
    "DOMAIN-SUFFIX,antigravity-unleash.goog",
    "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com",
    "DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com",
    "DOMAIN-SUFFIX,aicode.googleapis.com",
    "DOMAIN-SUFFIX,businessaicode.googleapis.com",
    "DOMAIN-SUFFIX,clientaicode.googleapis.com",
    "DOMAIN-SUFFIX,jetski-webchannel.googleapis.com",
    "DOMAIN-SUFFIX,antigravity.googleapis.com",
]

GLOBAL_PROXY_EXTRA_DOMAINS = [
    "githubusercontent.com",
    "challenges.cloudflare.com",
]

# 6. Slow / unused rule types stripped globally
SKIP_RULE_TYPES = {
    "IP-CIDR6",
    "URL-REGEX",
    "USER-AGENT",
}


def extract_target(rule_line: str) -> tuple[str, str]:
    parts = [p.strip() for p in rule_line.split(",")]
    if len(parts) < 2:
        return "", ""
    return parts[0].upper(), parts[1].lower().lstrip(".")


def domain_set_from_rules(rules: list[str]) -> set[str]:
    out = set()
    for r in rules:
        rtype, val = extract_target(r)
        if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val:
            out.add(val)
    return out


# 自动推导跨列表互斥集合（单一数据源，避免重复手写）
ALL_PROXY_OVERRIDES = (
    set(PT_PROXY_DOMAINS)
    | set(JAV_STUDIO_DOMAINS)
    | set(GLOBAL_PROXY_EXTRA_DOMAINS)
    | domain_set_from_rules(REX_PROXY_RULES)
    | domain_set_from_rules(ANTIGRAVITY_RULES)
    | domain_set_from_rules(PICACG_RULES)
)
ALL_DIRECT_OVERRIDES = (
    set(REX_DIRECT_DOMAINS)
    | domain_set_from_rules(PT_DIRECT_EXTRA_RULES)
    | set(ADS_WHITELIST_DOMAINS)
)


def matches_any_domain(val: str, domain_set: set[str]) -> bool:
    if not val:
        return False
    if val in domain_set:
        return True
    parts = val.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in domain_set:
            return True
    return False


def fetch_lines(url: str) -> list[str]:
    req = urllib.request.Request(url, headers={"User-Agent": "surge-rules-sync/4.0"})
    with urllib.request.urlopen(req, timeout=45) as resp:
        text = resp.read().decode("utf-8", errors="ignore")
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        rtype = line.split(",", 1)[0].strip().upper()
        if rtype in SKIP_RULE_TYPES:
            continue
        out.append(line)
    return out


def is_ai_polluted(rule_line: str) -> bool:
    rtype, val = extract_target(rule_line)
    if not rtype:
        return True
    if f"{rtype},{val.upper()}" in POLLUTED_AI_IP_ASN:
        return True
    if val in POLLUTED_AI_DOMAINS:
        return True
    return False


def compress_and_dedup(lines: list[str], strip_ip_cidr: bool = False) -> list[str]:
    """
    Deduplicates rules and removes any DOMAIN / DOMAIN-SUFFIX rule whose domain
    is already covered by a broader parent DOMAIN-SUFFIX in the same list.
    """
    suffixes = set()
    for line in lines:
        rtype, val = extract_target(line)
        if rtype == "DOMAIN-SUFFIX" and val:
            suffixes.add(val)

    def has_parent_suffix(domain: str, is_suffix_rule: bool) -> bool:
        parts = domain.split(".")
        start = 1 if is_suffix_rule else 0
        for i in range(start, len(parts)):
            parent = ".".join(parts[i:])
            if parent in suffixes and (not is_suffix_rule or parent != domain):
                return True
        return False

    seen = set()
    res = []
    for line in lines:
        rtype, val = extract_target(line)
        if not rtype:
            continue
        if strip_ip_cidr and rtype in ("IP-CIDR", "IP-ASN"):
            continue
        if rtype == "DOMAIN" and has_parent_suffix(val, False):
            continue
        if rtype == "DOMAIN-SUFFIX" and has_parent_suffix(val, True):
            continue
        norm = f"{rtype},{val}" if rtype in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD") else line
        if norm not in seen:
            seen.add(norm)
            res.append(norm if rtype in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD") else line)
    return res


def write_list(path: Path, title: str, rules: list[str], strip_ip_cidr: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    clean = compress_and_dedup(rules, strip_ip_cidr=strip_ip_cidr)
    header = [
        f"# NAME: {title}",
        f"# TOTAL: {len(clean)}",
        "",
    ]
    path.write_text("\n".join(header + clean) + "\n", encoding="utf-8")
    print(f"Wrote {path.relative_to(ROOT)} ({len(clean)} rules)")


def build_all() -> None:
    # 1. Ads (AWAvenue Ads minus WeChat false positives + Chrome DoH block)
    ads_up = [
        r for r in fetch_lines(UPSTREAM["ads"])
        if extract_target(r)[1] not in ADS_WHITELIST_DOMAINS
    ]
    ads_extra = [
        # 拦截浏览器 DoH 绕过
        "DOMAIN,chrome.cloudflare-dns.com",
        # 高频空解析/失效遥测域名（避免反复触发 DNS 失败日志）
        "DOMAIN,maplocatesdksnapshot.d.meituan.net",
        "DOMAIN,route-stats.d.meituan.net",
        "DOMAIN,metrics-picture.d.meituan.net",
        "DOMAIN,al-log.d.meituan.net",
        "DOMAIN,noresponse.audiences.me",
        "DOMAIN,status-ipv6.jpush.cn",
        "DOMAIN-SUFFIX,jddebug.com",
        "DOMAIN-SUFFIX,tiorb.com",
    ] + [f"DOMAIN-SUFFIX,{d}" for d in sorted(BILIBILI_PCDN_DOMAINS)]
    write_list(RULES_DIR / "Ads.list", "Ads & DoH Block (Cleaned)", ads_extra + ads_up)

    # 2. AI Lists (rules/ai/)
    openai_up = [r for r in fetch_lines(UPSTREAM["openai"]) if not is_ai_polluted(r)]
    openai_extra = [
        "DOMAIN-SUFFIX,chatgpt.com",
        "DOMAIN-SUFFIX,openai.com",
        "DOMAIN-SUFFIX,oaistatic.com",
        "DOMAIN-SUFFIX,oaiusercontent.com",
        "DOMAIN-SUFFIX,sora.com",
        "DOMAIN-SUFFIX,chat.com",
    ]
    write_list(AI_DIR / "OpenAI.list", "OpenAI (Cleaned)", openai_extra + openai_up)

    claude_up = [r for r in fetch_lines(UPSTREAM["claude"]) if not is_ai_polluted(r)]
    claude_extra = [
        "DOMAIN-SUFFIX,anthropic.com",
        "DOMAIN-SUFFIX,claude.ai",
        "DOMAIN-SUFFIX,claude.com",
        "DOMAIN-SUFFIX,claudeusercontent.com",
        "DOMAIN-SUFFIX,clau.de",
        "DOMAIN-SUFFIX,claudemcpclient.com",
        "DOMAIN-SUFFIX,claudemcpcontent.com",
        "IP-CIDR,160.79.104.0/21,no-resolve",
    ]
    write_list(AI_DIR / "Claude.list", "Claude (Cleaned)", claude_extra + claude_up)

    antigravity_domains = domain_set_from_rules(ANTIGRAVITY_RULES)
    gemini_up = [
        r for r in fetch_lines(UPSTREAM["gemini"])
        if not is_ai_polluted(r) and not matches_any_domain(extract_target(r)[1], antigravity_domains)
    ]
    gemini_extra = [
        "DOMAIN,ai.google.dev",
        "DOMAIN,aistudio.google.com",
        "DOMAIN,makersuite.google.com",
        "DOMAIN,generativelanguage.googleapis.com",
        "DOMAIN,alkalicore-pa.clients6.google.com",
        "DOMAIN,alkalimakersuite-pa.clients6.google.com",
        "DOMAIN,geller-pa.googleapis.com",
        "DOMAIN,proactivebackend-pa.googleapis.com",
        "DOMAIN,robinfrontend-pa.googleapis.com",
        "DOMAIN-SUFFIX,gemini.google.com",
        "DOMAIN-SUFFIX,gemini.google",
        "DOMAIN-SUFFIX,notebooklm.google.com",
        "DOMAIN-SUFFIX,notebooklm.google",
        "DOMAIN-SUFFIX,deepmind.com",
        "DOMAIN-SUFFIX,deepmind.google",
        "DOMAIN-SUFFIX,bard.google.com",
    ]
    write_list(AI_DIR / "Gemini.list", "Gemini Web / AI Studio / API (Cleaned)", gemini_extra + gemini_up)
    write_list(AI_DIR / "Antigravity.list", "Antigravity (Google Cloud Code & Agent IDE)", ANTIGRAVITY_RULES)

    muse_rules = [
        "DOMAIN-SUFFIX,muse.ai",
        "DOMAIN-SUFFIX,meta.ai",
        "DOMAIN-SUFFIX,ai.meta.com",
        "DOMAIN-SUFFIX,metaaivm.com",
        "DOMAIN-SUFFIX,metaaiusercontent.com",
    ]
    write_list(AI_DIR / "Muse.list", "Muse & Meta AI", muse_rules)

    ai_common_rules = [
        "DOMAIN,copilot.microsoft.com",
        "DOMAIN,sydney.bing.com",
        "DOMAIN-SUFFIX,edgeservices.bing.com",
        "DOMAIN,gateway.bingviz.microsoft.net",
        "DOMAIN,gateway.bingviz.microsoftapp.net",
        "DOMAIN-SUFFIX,bing-shopping.microsoft-falcon.io",
        "DOMAIN-SUFFIX,perplexity.ai",
        "DOMAIN-SUFFIX,pplx.ai",
        "DOMAIN-SUFFIX,poe.com",
        "DOMAIN-SUFFIX,openrouter.ai",
        "DOMAIN-SUFFIX,groq.com",
        "DOMAIN-SUFFIX,cursor.sh",
        "DOMAIN-SUFFIX,cursor.com",
        "DOMAIN-SUFFIX,codeium.com",
        "DOMAIN-SUFFIX,windsurf.com",
        "DOMAIN-SUFFIX,mistral.ai",
        "DOMAIN-SUFFIX,cohere.com",
        "DOMAIN-SUFFIX,huggingface.co",
        "DOMAIN-SUFFIX,dify.ai",
        "DOMAIN-SUFFIX,jasper.ai",
        "DOMAIN-SUFFIX,x.ai",
        "DOMAIN-SUFFIX,grok.com",
    ]
    write_list(AI_DIR / "AI-Common.list", "AI Common (Copilot & Overseas AI)", ai_common_rules)

    # 3. Social Media
    telegram_extra = [
        "IP-CIDR,91.105.192.0/23,no-resolve",
        "IP-CIDR,185.76.151.0/24,no-resolve",
    ]
    write_list(RULES_DIR / "Telegram.list", "Telegram", telegram_extra + fetch_lines(UPSTREAM["telegram"]))
    write_list(RULES_DIR / "Twitter.list", "Twitter / X", fetch_lines(UPSTREAM["twitter"]))
    social_rules = []
    for u in UPSTREAM["social"]:
        social_rules.extend(fetch_lines(u))
    write_list(RULES_DIR / "Social.list", "Social Media Combined", social_rules)

    # 4. Streaming Media
    youtube_extra = [
        "DOMAIN,jnn-pa.googleapis.com",
        "DOMAIN-SUFFIX,widevine.com",
    ]
    write_list(RULES_DIR / "YouTube.list", "YouTube", youtube_extra + fetch_lines(UPSTREAM["youtube"]))
    write_list(RULES_DIR / "Netflix.list", "Netflix", fetch_lines(UPSTREAM["netflix"]))
    write_list(RULES_DIR / "Disney.list", "Disney+", fetch_lines(UPSTREAM["disney"]))
    write_list(RULES_DIR / "GlobalMedia.list", "Global Media", fetch_lines(UPSTREAM["global_media"]))
    cn_media_rules = []
    for u in UPSTREAM["china_media"]:
        for r in fetch_lines(u):
            _, val = extract_target(r)
            if matches_any_domain(val, BILIBILI_PCDN_DOMAINS):
                continue
            cn_media_rules.append(r)
    write_list(RULES_DIR / "ChinaMedia.list", "China Media Combined", cn_media_rules)
    write_list(RULES_DIR / "PicACG.list", "PicACG / Bika Comic (All Routes & Image CDNs)", PICACG_RULES)

    # 5. Rex Player (rules/rex/)
    rex_direct_rules = [f"DOMAIN-SUFFIX,{d}" for d in REX_DIRECT_DOMAINS]
    write_list(REX_DIR / "Rex-Direct.list", "Rex Direct (Fast CN Video CDNs & Anime)", rex_direct_rules)
    write_list(REX_DIR / "Rex-Proxy.list", "Rex Proxy (VOD APIs & Overseas Modules)", REX_PROXY_RULES)

    # 5.5. Japanese Studios & Metadata Scrapers (rules/JAV.list)
    jav_rules = [f"DOMAIN-SUFFIX,{d}" for d in JAV_STUDIO_DOMAINS]
    write_list(RULES_DIR / "JAV.list", "Japanese Studios & Metadata Scrapers (Recommend JP Node)", jav_rules)

    # 6. Private Trackers (rules/pt/)
    pt_proxy_rules = [f"DOMAIN-SUFFIX,{d}" for d in PT_PROXY_DOMAINS]
    write_list(PT_DIR / "PT-Proxy.list", "PT Proxy (Cloudflare-Protected Trackers)", pt_proxy_rules)

    pt_proxy_set = set(PT_PROXY_DOMAINS)
    pt_direct_rules = list(PT_DIRECT_EXTRA_RULES)
    for r in fetch_lines(UPSTREAM["pt"]):
        _, val = extract_target(r)
        if matches_any_domain(val, pt_proxy_set):
            continue
        pt_direct_rules.append(r)
    write_list(PT_DIR / "PT-Direct.list", "PT Direct (Domestic & Direct-Friendly Trackers)", pt_direct_rules, strip_ip_cidr=True)

    # 7. Game & Big Tech
    game_rules = []
    for u in UPSTREAM["game"]:
        game_rules.extend(fetch_lines(u))
    write_list(RULES_DIR / "Game.list", "Game Platforms Combined", game_rules)
    write_list(RULES_DIR / "Apple.list", "Apple", fetch_lines(UPSTREAM["apple"]))
    write_list(RULES_DIR / "Microsoft.list", "Microsoft", fetch_lines(UPSTREAM["microsoft"]))
    write_list(RULES_DIR / "Google.list", "Google", fetch_lines(UPSTREAM["google"]))

    # 8. Pure Global Proxy (GitHub + Proxy_All + CF Turnstile, excluding explicit Direct overrides)
    proxy_rules = [f"DOMAIN-SUFFIX,{d}" for d in GLOBAL_PROXY_EXTRA_DOMAINS]
    for u in UPSTREAM["proxy"]:
        for r in fetch_lines(u):
            _, val = extract_target(r)
            if matches_any_domain(val, ALL_DIRECT_OVERRIDES):
                continue
            proxy_rules.append(r)
    write_list(RULES_DIR / "Proxy.list", "Global Proxy (Cleaned)", proxy_rules)

    # 9. Pure China Core Direct (WeChat whitelist + China core + LoonLiteRules + ZSpace, excluding all Proxy overrides)
    direct_rules = [
        "DOMAIN-SUFFIX,zspace.link",
    ] + [f"DOMAIN,{d}" for d in sorted(ADS_WHITELIST_DOMAINS)]
    for key in ("china", "loon_cn_domain", "loon_wechat"):
        for r in fetch_lines(UPSTREAM[key]):
            _, val = extract_target(r)
            if matches_any_domain(val, ALL_PROXY_OVERRIDES):
                continue
            direct_rules.append(r)
    clean_direct = compress_and_dedup(direct_rules, strip_ip_cidr=True)
    write_list(RULES_DIR / "ChinaMax.list", "China Core Direct (Cleaned)", clean_direct)

    # 10. GeoIP-CN (No-Resolve to prevent blocking mainland DNS on unknown overseas domains)
    (RULES_DIR / "GeoIP-CN.list").write_text(
        "# NAME: GeoIP-CN (No-Resolve)\n# TOTAL: 1\n\nGEOIP,CN,DIRECT,no-resolve\n",
        encoding="utf-8",
    )
    print("Wrote rules/GeoIP-CN.list (1 rules)")


if __name__ == "__main__":
    build_all()
