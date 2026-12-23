#!/usr/bin/env python3
"""
Build, sanitize, and Trie-compress ALL Loon native rule-sets into wrs0918/loon-rules.

Architecture:
- 100% Loon-native upstream sources (blackmatrix7/rule/Loon, AWAvenue-Loon.module, Loon0x00/LoonLiteRules).
- Single source of truth for all custom rules (AI / AV / JAV-JP / Rex / PT / PicACG / Ads / Direct / Proxy).
- Automatic cross-list conflict exclusion: Proxy overrides are stripped from ChinaMax & PT-Direct,
  Direct/SteamCN overrides are stripped from Game & Proxy, and JAV/AV domains are stripped from GlobalMedia.
- Strips IP-CIDR6, URL-REGEX, USER-AGENT, PROCESS-NAME, and Surge logical rules (OR/AND/NOT) globally.
- Enforces `no-resolve` on every IP-CIDR and IP-ASN rule so zero IP rules block DNS.
- Performs suffix-tree (Trie) deduplication within every generated list.
"""

from __future__ import annotations

import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RULES_DIR = ROOT / "rules"
AI_DIR = RULES_DIR / "ai"
REX_DIR = RULES_DIR / "rex"
PT_DIR = RULES_DIR / "pt"

BM7_LOON = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Loon"

UPSTREAM = {
    "ads": "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/refs/heads/main/Filters/AWAvenue-Ads-Rule-Loon.module",
    "openai": f"{BM7_LOON}/OpenAI/OpenAI.list",
    "claude": f"{BM7_LOON}/Claude/Claude.list",
    "gemini": f"{BM7_LOON}/Gemini/Gemini.list",
    "telegram": f"{BM7_LOON}/Telegram/Telegram.list",
    "twitter": f"{BM7_LOON}/Twitter/Twitter.list",
    "social": [
        f"{BM7_LOON}/Facebook/Facebook.list",
        f"{BM7_LOON}/Instagram/Instagram.list",
        f"{BM7_LOON}/Discord/Discord.list",
        f"{BM7_LOON}/Reddit/Reddit.list",
    ],
    "youtube": f"{BM7_LOON}/YouTube/YouTube.list",
    "netflix": f"{BM7_LOON}/Netflix/Netflix.list",
    "disney": f"{BM7_LOON}/Disney/Disney.list",
    "global_media": [
        f"{BM7_LOON}/GlobalMedia/GlobalMedia.list",
        f"{BM7_LOON}/GlobalMedia/GlobalMedia_Domain.list",
    ],
    "china_media": [
        f"{BM7_LOON}/BiliBili/BiliBili.list",
        f"{BM7_LOON}/ChinaMedia/ChinaMedia.list",
    ],
    "steam_cn": f"{BM7_LOON}/SteamCN/SteamCN.list",
    "game": [
        f"{BM7_LOON}/Steam/Steam.list",
        f"{BM7_LOON}/Epic/Epic.list",
        f"{BM7_LOON}/Sony/Sony.list",
        f"{BM7_LOON}/Nintendo/Nintendo.list",
    ],
    "apple": [
        f"{BM7_LOON}/Apple/Apple.list",
        f"{BM7_LOON}/Apple/Apple_Domain.list",
    ],
    "apple_proxy": f"{BM7_LOON}/AppleProxy/AppleProxy.list",
    "microsoft": f"{BM7_LOON}/Microsoft/Microsoft.list",
    "google": f"{BM7_LOON}/Google/Google.list",
    "pt": f"{BM7_LOON}/PrivateTracker/PrivateTracker.list",
    "china": [
        f"{BM7_LOON}/China/China.list",
        f"{BM7_LOON}/China/China_Domain.list",
    ],
    "loon_cn_domain": "https://raw.githubusercontent.com/Loon0x00/LoonLiteRules/main/direct/ChinaDomian.list",
    "loon_wechat": "https://raw.githubusercontent.com/Loon0x00/LoonLiteRules/main/direct/WeChat.list",
    "proxy": [
        f"{BM7_LOON}/GitHub/GitHub.list",
        f"{BM7_LOON}/Proxy/Proxy.list",
        f"{BM7_LOON}/Proxy/Proxy_Domain.list",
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

# 3. Rex 播放器规则（纯正规影视 VOD；成人源已全部归并至 rules/AV.list）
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
    # CF Worker 与图床代理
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
]

PT_DIRECT_EXCLUDE_EXACT = {
    ("DOMAIN-KEYWORD", "tracker"),
    ("DOMAIN-KEYWORD", "announce"),
}

# 4.2. 虚拟币交易所按区域合规拆分（TW/KR 合规 -> rules/Crypto-TW.list，SG/TW 合规 -> rules/Crypto-SG.list；配隐藏 fallback 自动故障转移，不含共享 SaaS/CDN/CAPTCHA 与美欧专属分站）
CRYPTO_TW_RULES = [
    # Binance (币安主站 / API / CDN / 镜像 / SaaS)
    "DOMAIN-SUFFIX,binance.cc",
    "DOMAIN-SUFFIX,binance.cloud",
    "DOMAIN-SUFFIX,binance.co",
    "DOMAIN-SUFFIX,binance.com",
    "DOMAIN-SUFFIX,binance.info",
    "DOMAIN-SUFFIX,binance.me",
    "DOMAIN-SUFFIX,binance.net",
    "DOMAIN-SUFFIX,binance.org",
    "DOMAIN-SUFFIX,binance.vision",
    "DOMAIN-SUFFIX,binanceapi.com",
    "DOMAIN-SUFFIX,binancecnt.com",
    "DOMAIN-SUFFIX,binancefuture.com",
    "DOMAIN-SUFFIX,binancezh.be",
    "DOMAIN-SUFFIX,binancezh.biz",
    "DOMAIN-SUFFIX,binancezh.cc",
    "DOMAIN-SUFFIX,binancezh.co",
    "DOMAIN-SUFFIX,binancezh.com",
    "DOMAIN-SUFFIX,binancezh.info",
    "DOMAIN-SUFFIX,binancezh.ink",
    "DOMAIN-SUFFIX,binancezh.kim",
    "DOMAIN-SUFFIX,binancezh.link",
    "DOMAIN-SUFFIX,binancezh.live",
    "DOMAIN-SUFFIX,binancezh.mobi",
    "DOMAIN-SUFFIX,binancezh.net",
    "DOMAIN-SUFFIX,binancezh.pro",
    "DOMAIN-SUFFIX,binancezh.sh",
    "DOMAIN-SUFFIX,binancezh.top",
    "DOMAIN-SUFFIX,bnappzh.co",
    "DOMAIN-SUFFIX,bnappzh.com",
    "DOMAIN-SUFFIX,bnappzh.mobi",
    "DOMAIN-SUFFIX,bnbchain.org",
    "DOMAIN-SUFFIX,bnbstatic.com",
    "DOMAIN-SUFFIX,bnbzh.ac",
    "DOMAIN-SUFFIX,bntrace.com",
    "DOMAIN-SUFFIX,bsappapi.cc",
    "DOMAIN-SUFFIX,bsappapi.com",
    "DOMAIN-SUFFIX,bscdnweb.com",
    "DOMAIN-SUFFIX,nftstatic.com",
    "DOMAIN-SUFFIX,poolbinance.com",
    "DOMAIN-SUFFIX,saasexch.cc",
    "DOMAIN-SUFFIX,saasexch.co",
    "DOMAIN-SUFFIX,saasexch.com",
    "DOMAIN-SUFFIX,saasexch.info",
    "DOMAIN-SUFFIX,saasexch.io",
    # Bybit (主站 / V5 API & WS / 备用全局域 & CDN)
    "DOMAIN,bybit-exchange.github.io",
    "DOMAIN,bybit.ada.support",
    "DOMAIN-SUFFIX,byabcde.com",
    "DOMAIN-SUFFIX,byapis.com",
    "DOMAIN-SUFFIX,byapps.net",
    "DOMAIN-SUFFIX,bybdc6.com",
    "DOMAIN-SUFFIX,bybit-global.com",
    "DOMAIN-SUFFIX,bybit.biz",
    "DOMAIN-SUFFIX,bybit.cloud",
    "DOMAIN-SUFFIX,bybit.com",
    "DOMAIN-SUFFIX,bybit.org",
    "DOMAIN-SUFFIX,bybitglobal.com",
    "DOMAIN-SUFFIX,bycbe.com",
    "DOMAIN-SUFFIX,bycsi.com",
    "DOMAIN-SUFFIX,byd3c3.com",
    "DOMAIN-SUFFIX,bymj.io",
    "DOMAIN-SUFFIX,bytick.com",
    # Gate (Gate.io / API & WS / 静态资源)
    "DOMAIN-SUFFIX,gate.ac",
    "DOMAIN-SUFFIX,gate.com",
    "DOMAIN-SUFFIX,gate.io",
    "DOMAIN-SUFFIX,gate.tv",
    "DOMAIN-SUFFIX,gateapi.io",
    "DOMAIN-SUFFIX,gatedata.org",
    "DOMAIN-SUFFIX,gateimg.com",
    "DOMAIN-SUFFIX,gateio.live",
    "DOMAIN-SUFFIX,gateio.services",
    "DOMAIN-SUFFIX,gateio.ws",
    # MEXC (主站 / 备用域 / 安全遥测 / App 分发)
    "DOMAIN-SUFFIX,mexc.co",
    "DOMAIN-SUFFIX,mexc.com",
    "DOMAIN-SUFFIX,mexcsensors.com",
    "DOMAIN-SUFFIX,mocortech.com",
    # KuCoin (主站 / 备用域 / 静态资源)
    "DOMAIN-SUFFIX,kcimg.com",
    "DOMAIN-SUFFIX,kcsfile.com",
    "DOMAIN-SUFFIX,kucoin.com",
    "DOMAIN-SUFFIX,kucoin.plus",
    # HTX (原 Huobi / 历史域 / 静态资源)
    "DOMAIN-SUFFIX,hbabit.com",
    "DOMAIN-SUFFIX,hbfile.net",
    "DOMAIN-SUFFIX,hbg.com",
    "DOMAIN-SUFFIX,htx.co.nz",
    "DOMAIN-SUFFIX,htx.com",
    "DOMAIN-SUFFIX,huobi.co",
    "DOMAIN-SUFFIX,huobi.com",
    "DOMAIN-SUFFIX,huobi.li",
    "DOMAIN-SUFFIX,huobi.me",
    "DOMAIN-SUFFIX,huobi.pro",
    "DOMAIN-SUFFIX,huobi.sc",
    "DOMAIN-SUFFIX,huobiasia.vip",
    "DOMAIN-SUFFIX,huobigroup.com",
    "DOMAIN-SUFFIX,huobipool.com",
    "DOMAIN-SUFFIX,huobipro.com",
    "DOMAIN-SUFFIX,huobitoken.com",
    # 专用 KYC 身份验证 SaaS（低误伤，避免验证时 IP 与主站漂移）
    "DOMAIN-SUFFIX,jumio.com",
    "DOMAIN-SUFFIX,netverify.com",
    "DOMAIN-SUFFIX,onfido.com",
    "DOMAIN-SUFFIX,sumsub.com",
    "DOMAIN-SUFFIX,withpersona.com",
]

CRYPTO_SG_RULES = [
    # Bitget (主站 / API & WS / CDN / App)
    "DOMAIN-SUFFIX,bgstatic.com",
    "DOMAIN-SUFFIX,bitget.com",
    "DOMAIN-SUFFIX,bitgetapi.com",
    "DOMAIN-SUFFIX,bitgetapp.com",
    "DOMAIN-SUFFIX,bitgetimg.com",
    # OKX (欧易 / 历史域 / 备用 DNS 镜像 / X Layer)
    "DOMAIN,okx.com.cdn.cloudflare.net",
    "DOMAIN-SUFFIX,okcoin.com",
    "DOMAIN-SUFFIX,okex.com",
    "DOMAIN-SUFFIX,oklink.com",
    "DOMAIN-SUFFIX,okx-dns.com",
    "DOMAIN-SUFFIX,okx-dns1.com",
    "DOMAIN-SUFFIX,okx-dns2.com",
    "DOMAIN-SUFFIX,okx.ac",
    "DOMAIN-SUFFIX,okx.cab",
    "DOMAIN-SUFFIX,okx.com",
    "DOMAIN-SUFFIX,xlayer.tech",
    # Coinbase (主站 / 静态资源)
    "DOMAIN-SUFFIX,cbstatic.com",
    "DOMAIN-SUFFIX,coinbase.com",
    # Kraken (主站 / 备用域 / 静态资源 / 母公司 Payward)
    "DOMAIN-SUFFIX,kraken.com",
    "DOMAIN-SUFFIX,kraken.onl",
    "DOMAIN-SUFFIX,krakenstatic.com",
    "DOMAIN-SUFFIX,payward.com",
]

# GlobalMedia.list 精确剔除项（修复 snssdk/akamaized/bstarstatic/apm-misaka 误劫持，释放 Turnstile 与 Anthropic 关键词）
GLOBAL_MEDIA_EXCLUDE_EXACT = {
    ("DOMAIN-SUFFIX", "snssdk.com"),
    ("DOMAIN-SUFFIX", "akamaized.net"),
    ("DOMAIN-SUFFIX", "bstarstatic.com"),
    ("DOMAIN", "apm-misaka.biliapi.net"),
    ("DOMAIN-SUFFIX", "challenges.cloudflare.com"),
    ("DOMAIN-KEYWORD", "anthropic"),
    ("DOMAIN-KEYWORD", "claude"),
    ("DOMAIN-SUFFIX", "anthropic.com"),
    ("DOMAIN-SUFFIX", "claude.ai"),
    ("DOMAIN-SUFFIX", "claude.com"),
    ("DOMAIN-SUFFIX", "claudeusercontent.com"),
}

# 4.5. 日区强锁封面拼接与日系片商官网（必须走日本节点，输出至 rules/JAV.list，并从 GlobalMedia 剔除）
JAV_JP_DOMAINS = [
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
    # 日区强锁封面拼接与官方平台（dmm.co.jp 覆盖 pics/awsimgsrc.dmm.co.jp，mgstage.com 覆盖 image.mgstage.com）
    "dmm.co.jp",
    "dmm.com",
    "fanza.com",
    "fanza.co.jp",
    "mgstage.com",
    "duga.jp",
    "getchu.com",
    "pcolle.com",
    "fc2.com",
    "arzon.jp",
]

# 4.55. AV 综合流媒体与 JavDB 核心大合并（必须走非日本代理「节点选择」，输出至 rules/AV.list）
AV_PROXY_RULES = [
    # JavDB 核心 API / 静态资源 / 校验（严禁日本 IP，否则报版权地区封锁）
    "DOMAIN-SUFFIX,javdb.com",
    "DOMAIN-SUFFIX,jdforrepam.com",
    "DOMAIN-SUFFIX,jdbstatic.com",
    "DOMAIN-SUFFIX,spfcas.com",
    # 播放源（JavDB 模块 + Rex 成人源统一收敛）
    "DOMAIN-SUFFIX,jable.tv",
    "DOMAIN-SUFFIX,memojav.com",
    "DOMAIN-SUFFIX,javp.cc",
    "DOMAIN-SUFFIX,javp.cc.cd",
    "DOMAIN-SUFFIX,missav.ai",
    "DOMAIN-SUFFIX,missav.ws",
    "DOMAIN-SUFFIX,missav.media",
    "DOMAIN-SUFFIX,missav.fans",
    "DOMAIN-KEYWORD,surrit",
    "DOMAIN-SUFFIX,mrstcdn.store",
    "DOMAIN-SUFFIX,mushroomtrack.com",
    # 预告片与元数据刮削
    "DOMAIN-SUFFIX,fourhoi.com",
    "DOMAIN-SUFFIX,javtrailers.com",
    "DOMAIN-SUFFIX,javbus.com",
    "DOMAIN-SUFFIX,javlibrary.com",
    "DOMAIN-SUFFIX,jav321.com",
    "DOMAIN-SUFFIX,av-league.com",
    "DOMAIN-SUFFIX,minnano-av.com",
    "DOMAIN-SUFFIX,theporndb.net",
    # 综合 / 欧美成人流媒体模块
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
]

# 4.6. 哔咔漫画 (PicACG) 全路线、图床与内置线路探测 DoH（独立输出至 rules/PicACG.list，直指「节点选择」）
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

# 4.7. Bilibili PCDN / MCDN & 已确认国内低质 PCDN 边缘节点（入 Ads.list 0ms DNS 秒拒，并从 ChinaMedia/ChinaMax 剔除）
# 注：bsccdn.net / jomodns.cn / jdcloudcdn.com / ksyungslb.com 等存在普通 CDN 共用嫌疑，暂不列入拦截
BILIBILI_PCDN_DOMAINS = {
    "mcdn.bilivideo.cn",
    "mcdn.bilivideo.com",
    "mcdn.bilivideo.net",
    "pcdn.bilivideo.com",
    "szbdyd.com",
}

EXTRA_PCDN_DOMAINS = {
    "hypercachenode.com",       # 字节/抖音边缘缓存（实测 fakeIpPool/dnsCaches 命中）
    "onethingpcs.com",          # 网心云（迅雷 PCDN）
    "xycdn.com",                # 星域云 PCDN（不误伤丁香园 dxycdn.com）
    "kuiniuca.com",             # 第三方 PCDN（实测命中）
    "pkoplink.com",             # 第三方 PCDN（实测命中）
    "saxysec.com",              # 第三方 PCDN
    "uhabo.com",                # 第三方 PCDN
    "xinqiucc.com",             # 第三方 PCDN
    "p2p.qq.com",               # 腾讯 P2P（实测 punch.p2p.qq.com 命中）
    "p2ptun.qq.com",            # 腾讯 P2P 打洞
    "stun.hitv.com",            # 芒果 TV STUN/P2P
    "stun.douyucdn.cn",         # 斗鱼 STUN/P2P
    "stun1.douyucdn.cn",
    "p2pchunk-hw.douyucdn.cn",
    "p2pchunk-ws.douyucdn.cn",
    "p2plive-ws.douyucdn.cn",
    "p2pvod-ws.douyucdn.cn",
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
    "DOMAIN-SUFFIX,open-vsx.org",
]

GLOBAL_PROXY_EXTRA_DOMAINS = [
    "githubusercontent.com",
    "challenges.cloudflare.com",
    "1password.com",
    "1passwordservices.com",
]

# 5.1. Apple 外区服务（Apple Intelligence / Siri / App Store / TestFlight / TV+ / Private Relay）
APPLE_PROXY_EXCLUDE = {
    "cdn-apple.com",
    "digicert.com",
    "apple-dns.net",
}
APPLE_PROXY_EXTRA = [
    "DOMAIN,guzzoni.apple.com",
    "DOMAIN-SUFFIX,smoot.apple.com",
    "DOMAIN,apple-relay.cloudflare.com",
    "DOMAIN,apple-relay.fastly-edge.com",
    "DOMAIN,cp4.cloudflare.com",
    "DOMAIN,tv.apple.com",
    "DOMAIN,buy.itunes.apple.com",
    "DOMAIN,amp-api.apps.apple.com",
    "DOMAIN,amp-api-edge.apps.apple.com",
    "DOMAIN,amp-api-updates.apps.apple.com",
    "DOMAIN,api.apps.apple.com",
    "DOMAIN,api-edge.apps.apple.com",
    "DOMAIN,beta.itunes.apple.com",
    "DOMAIN,testflight.apple.com",
]

# 5.5. 高频现代国内直连补充（AI / 播客 / NAS / 办公 / 网盘 / 前端镜像，控制 ChinaMax 体积适配 iOS NE）
CHINA_EXTRA_DIRECT_DOMAINS = [
    # 国内 AI 与大模型
    "deepseek.com",
    "doubao.com",
    "kimi.com",
    "moonshot.cn",
    "volcengine.com",
    "volces.com",
    "volccdn.com",
    "bytedance.com",
    "byteimg.com",
    "bytescm.com",
    "ibytedtos.com",
    "minimax.chat",
    "minimaxi.com",
    "zhipuai.cn",
    "bigmodel.cn",
    "baichuan-ai.com",
    "stepfun.com",
    "siliconflow.cn",
    "modelscope.cn",
    "coze.cn",
    "trae.com.cn",
    "wenxiaobai.com",
    "tongyi.com",
    "qianwen.com",
    # 播客、NAS 与私有云
    "xiaoyuzhoufm.com",
    "xyzcdn.net",
    "fnnas.com",
    "fnos.net",
    "zspace.cn",
    # 办公协作与网盘
    "feishu.cn",
    "feishucdn.com",
    "dingtalk.com",
    "alipan.com",
    "aliyundrive.com",
    "123pan.com",
    "123pan.cn",
    "123684.com",
    "123865.com",
    "123912.com",
    "quark.cn",
    "uc.cn",
    "115.com",
    "115cdn.com",
    "anxia.com",
    "kdocs.cn",
    "wpscdn.cn",
    "wps.cn",
    "yuque.com",
    "flomoapp.com",
    "cubox.pro",
    "wolai.com",
    "flowus.cn",
    # 国内镜像与 CDN
    "npmmirror.com",
    "bootcdn.net",
    # 实测日志高频未收录国内域名（2026-12-19 补齐）
    "wxlivecdn.com",
    "zenithspace.net",
    "zj96596.com",
    "wmzfylgdsz.com",
    "deepseeksvc.com",
    "volcengineapi.com",
    # 2026-12-23 审计补齐：释放自 GlobalMedia 误劫持的国内核心域与实测 needs_dns CDN/云/运营商
    "snssdk.com",
    "bstarstatic.com",
    "upos-hz-mirrorakam.akamaized.net",
    "p-bstarstatic.akamaized.net",
    "kwaicdn.com",
    "kwimgs.com",
    "kwai.net",
    "myhuaweicloud.com",
    "cdnhwc1.com",
    "cdnhwc2.com",
    "cdnhwczx.com",
    "bcelive.com",
    "jomocdn.com",
    "jomoxc.com",
    "jcloudcdn.com",
    "pddugc.com",
    "migufun.com",
    "wasu.tv",
    "mangotv.com",
    "xhslink.com",
    "unicom.com",
    "zhangyu.tv",
    # 2026-12-23 Phase 3：补字节/抖音国内静态与播放 CDN（剔除已覆盖的 6 条与 B站 5 条及海外 TikTok）
    "bytecdn.cn",
    "bytecdntp.com",
    "byteeffecttos.com",
    "bytemaimg.com",
    "bdxiguavod.com",
]

# 国内精确域名与已核实主力 IP-ASN（均带 no-resolve；已排除 AS45102 等海外 ASN）
CHINA_EXTRA_DIRECT_RULES = [
    "DOMAIN,apm-misaka.biliapi.net",
    "IP-ASN,140943,no-resolve",  # Bilibili 国内主体
    "IP-ASN,37963,no-resolve",   # 阿里云国内
    "IP-ASN,132203,no-resolve",  # 腾讯核心网
    "IP-ASN,133478,no-resolve",  # 腾讯云北京
    "IP-ASN,139341,no-resolve",  # 微信/QQ CDN ACE
    "IP-ASN,55967,no-resolve",   # 百度核心网
    "IP-ASN,55962,no-resolve",   # 快手
    "IP-ASN,55990,no-resolve",   # 华为云国内数据中心
    # 2026-12-23 Phase 3（RIPEstat 逐个核实 announced=True）
    "IP-ASN,133865,no-resolve",  # Beijing IQIYI Science & Technology Co., Ltd.
    "IP-ASN,24429,no-resolve",   # Zhejiang Taobao Network Co.,Ltd
    "IP-ASN,4134,no-resolve",    # CHINANET-BACKBONE（电信骨干）
    "IP-ASN,4809,no-resolve",    # CHINATELECOM-CORE-WAN-CN2
    "IP-ASN,4837,no-resolve",    # CHINA169-Backbone（联通骨干）
    "IP-ASN,9929,no-resolve",    # CUII（联通产业互联网骨干）
    "IP-ASN,9808,no-resolve",    # CHINAMOBILE-CN（移动骨干）
]

CHINA_MAX_EXCLUDE_EXACT = {
    ("DOMAIN-SUFFIX", "ms"),  # 蒙特塞拉特宽泛 TLD，避免误伤海外短域
}

# 6. Slow / Surge-only / Android-only rule types stripped globally for Loon Remote Rules
SKIP_RULE_TYPES = {
    "IP-CIDR6",
    "URL-REGEX",
    "USER-AGENT",
    "PROCESS-NAME",
    "OR",
    "AND",
    "NOT",
}

OBSOLETE_FILES = [
    AI_DIR / "AI.list",
    AI_DIR / "Muse.list",
    AI_DIR / "AI-Common.list",
    RULES_DIR / "Twitter.list",
    RULES_DIR / "Netflix.list",
    RULES_DIR / "Disney.list",
    RULES_DIR / "Crypto.list",
]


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
    | set(JAV_JP_DOMAINS)
    | domain_set_from_rules(AV_PROXY_RULES)
    | set(GLOBAL_PROXY_EXTRA_DOMAINS)
    | domain_set_from_rules(REX_PROXY_RULES)
    | domain_set_from_rules(ANTIGRAVITY_RULES)
    | domain_set_from_rules(PICACG_RULES)
    | domain_set_from_rules(CRYPTO_TW_RULES)
    | domain_set_from_rules(CRYPTO_SG_RULES)
)
BASE_DIRECT_OVERRIDES = (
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


def normalize_rule_line(line: str) -> str:
    """Normalize a single Loon rule line into pure [Remote Rule] format."""
    if "," not in line:
        # BM7 Loon *_Domain.list syntax: .example.com / +.example.com / example.com
        if line.startswith("+."):
            dom = line[2:].strip().lower()
            return f"DOMAIN-SUFFIX,{dom}" if dom else ""
        if line.startswith("."):
            dom = line[1:].strip().lower()
            return f"DOMAIN-SUFFIX,{dom}" if dom else ""
        dom = line.strip().lower()
        return f"DOMAIN,{dom}" if dom and "." in dom else ""

    parts = [p.strip() for p in line.split(",")]
    if len(parts) < 2:
        return ""
    rtype = parts[0].upper()
    if rtype in SKIP_RULE_TYPES:
        return ""
    val = parts[1].strip()
    if not val:
        return ""

    if rtype in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"):
        return f"{rtype},{val.lower().lstrip('.')}"
    if rtype in ("IP-CIDR", "IP-ASN"):
        return f"{rtype},{val},no-resolve"
    return line


def fetch_lines(url: str) -> list[str]:
    req = urllib.request.Request(url, headers={"User-Agent": "loon-rules-sync/5.0"})
    with urllib.request.urlopen(req, timeout=45) as resp:
        text = resp.read().decode("utf-8", errors="ignore")

    is_module = url.endswith(".module")
    in_rule_section = not is_module
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if is_module and line.startswith("["):
            in_rule_section = line.lower() == "[rule]"
            continue
        if not in_rule_section:
            continue
        norm = normalize_rule_line(line)
        if norm:
            out.append(norm)
    return out


def fetch_multi(urls: str | list[str]) -> list[str]:
    if isinstance(urls, str):
        return fetch_lines(urls)
    out = []
    for u in urls:
        out.extend(fetch_lines(u))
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
            res.append(norm)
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
    # 0. Remove obsolete split files replaced by consolidated Loon rule-sets
    for old in OBSOLETE_FILES:
        if old.exists():
            old.unlink()
            print(f"Removed obsolete {old.relative_to(ROOT)}")

    # 1. Ads (AWAvenue Loon module minus WeChat false positives + Chrome DoH & Bilibili PCDN block)
    ads_up = [
        r for r in fetch_multi(UPSTREAM["ads"])
        if extract_target(r)[1] not in ADS_WHITELIST_DOMAINS
    ]
    ads_extra = [
        # 拦截浏览器 DoH 绕过
        "DOMAIN,chrome.cloudflare-dns.com",
        # 高频空解析/失效遥测域名（避免反复触发 DoH 失败与 UDP 重试日志）
        "DOMAIN,maplocatesdksnapshot.d.meituan.net",
        "DOMAIN,route-stats.d.meituan.net",
        "DOMAIN,metrics-picture.d.meituan.net",
        "DOMAIN,al-log.d.meituan.net",
        "DOMAIN,noresponse.audiences.me",
        "DOMAIN,status-ipv6.jpush.cn",
        "DOMAIN,sealine.youku.com",
        "DOMAIN-SUFFIX,jddebug.com",
        "DOMAIN-SUFFIX,tiorb.com",
        # 实测隧道日志无效重试域名（2026-12-19 降噪）
        "DOMAIN,fides-pol.apple.com",
        "DOMAIN,websitereview.corp.apple.com",
    ] + [f"DOMAIN-SUFFIX,{d}" for d in sorted(BILIBILI_PCDN_DOMAINS | EXTRA_PCDN_DOMAINS)]
    write_list(RULES_DIR / "Ads.list", "Ads & DoH & PCDN Block (Loon Native)", ads_extra + ads_up)

    # 2. AI Lists (strictly split by region/risk policy: Antigravity / Claude / OpenAI+Codex / Gemini & AI)
    antigravity_domains = domain_set_from_rules(ANTIGRAVITY_RULES)
    write_list(AI_DIR / "Antigravity.list", "Antigravity (Google Cloud Code & Agent IDE)", ANTIGRAVITY_RULES)

    claude_up = [r for r in fetch_multi(UPSTREAM["claude"]) if not is_ai_polluted(r)]
    claude_extra = [
        "DOMAIN-SUFFIX,anthropic.com",
        "DOMAIN-SUFFIX,claude.ai",
        "DOMAIN-SUFFIX,claude.com",
        "DOMAIN-SUFFIX,claudeusercontent.com",
        "DOMAIN-SUFFIX,clau.de",
        "DOMAIN-SUFFIX,claudemcpclient.com",
        "DOMAIN-SUFFIX,claudemcpcontent.com",
        "DOMAIN-SUFFIX,antspace.dev",
        "DOMAIN-SUFFIX,claude.app",
        "DOMAIN-SUFFIX,claude.new",
        "DOMAIN-SUFFIX,claude.site",
        "DOMAIN-SUFFIX,claudepages.dev",
        "DOMAIN-SUFFIX,claudestudio.com",
        "DOMAIN-SUFFIX,modelcontextprotocol.com",
        "DOMAIN-SUFFIX,modelcontextprotocol.io",
        "DOMAIN-SUFFIX,modelcontextprotocol.net",
        "DOMAIN-SUFFIX,modelcontextprotocol.org",
        "DOMAIN,anthropic.auth0.com",
        "DOMAIN,anthropic.com.cdn.cloudflare.net",
        "DOMAIN,servd-anthropic-website.b-cdn.net",
        "IP-CIDR,160.79.104.0/21,no-resolve",
        "IP-CIDR,153.61.208.0/20,no-resolve",
        "IP-ASN,399358,no-resolve",
    ]
    claude_rules = claude_extra + claude_up
    claude_domains = domain_set_from_rules(claude_rules)
    write_list(AI_DIR / "Claude.list", "Claude / Anthropic (Strict US/Residential)", claude_rules)

    openai_up = [r for r in fetch_multi(UPSTREAM["openai"]) if not is_ai_polluted(r)]
    openai_extra = [
        "DOMAIN-SUFFIX,chatgpt.com",
        "DOMAIN-SUFFIX,openai.com",
        "DOMAIN-SUFFIX,oaistatic.com",
        "DOMAIN-SUFFIX,oaiusercontent.com",
        "DOMAIN-SUFFIX,sora.com",
        "DOMAIN-SUFFIX,chat.com",
        "DOMAIN-SUFFIX,githubcopilot.com",
        "DOMAIN,copilot.github.com",
    ]
    openai_rules = openai_extra + openai_up
    openai_domains = domain_set_from_rules(openai_rules)
    write_list(AI_DIR / "OpenAI.list", "OpenAI / ChatGPT / Codex / GitHub Copilot", openai_rules)

    excluded_from_gemini = antigravity_domains | claude_domains | openai_domains
    gemini_up = [
        r for r in fetch_multi(UPSTREAM["gemini"])
        if not is_ai_polluted(r) and not matches_any_domain(extract_target(r)[1], excluded_from_gemini)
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
    muse_rules = [
        "DOMAIN-SUFFIX,muse.ai",
        "DOMAIN-SUFFIX,meta.ai",
        "DOMAIN-SUFFIX,ai.meta.com",
        "DOMAIN-SUFFIX,metaaivm.com",
        "DOMAIN-SUFFIX,metaaiusercontent.com",
    ]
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
        "DOMAIN-SUFFIX,nousresearch.com",
    ]
    gemini_ai_rules = [
        r for r in (gemini_extra + gemini_up + muse_rules + ai_common_rules)
        if not matches_any_domain(extract_target(r)[1], excluded_from_gemini)
    ]
    write_list(AI_DIR / "Gemini.list", "Gemini & General AI (No HK)", gemini_ai_rules)

    # 2.5. Crypto Exchanges (split by regional compliance; backed by hidden fallback failover groups)
    write_list(RULES_DIR / "Crypto-TW.list", "Crypto Exchanges (TW/KR Compliant: Binance/Bybit/Gate/MEXC/KuCoin/HTX + KYC)", CRYPTO_TW_RULES)
    write_list(RULES_DIR / "Crypto-SG.list", "Crypto Exchanges (SG/TW Compliant: OKX/Bitget/Coinbase/Kraken)", CRYPTO_SG_RULES)

    # 3. Telegram (standalone) & Social Media (X / FB / IG / Discord / Reddit / Threads)
    telegram_extra = [
        "IP-CIDR,91.105.192.0/23,no-resolve",
        "IP-CIDR,185.76.151.0/24,no-resolve",
    ]
    write_list(RULES_DIR / "Telegram.list", "Telegram", telegram_extra + fetch_multi(UPSTREAM["telegram"]))

    social_extra = [
        "DOMAIN-SUFFIX,threads.net",
        "DOMAIN-SUFFIX,threads.com",
    ]
    social_rules = (
        fetch_multi(UPSTREAM["twitter"])
        + fetch_multi(UPSTREAM["social"])
        + social_extra
    )
    write_list(RULES_DIR / "Social.list", "Social Media (X / FB / IG / Discord / Reddit / Threads)", social_rules)

    # 4. AV & Japanese Geo-Locked Covers (strictly separated from GlobalMedia)
    jav_rules = [f"DOMAIN-SUFFIX,{d}" for d in JAV_JP_DOMAINS]
    write_list(RULES_DIR / "JAV.list", "JAV Japan-Locked Covers & Studios (Must Use JP Node)", jav_rules)
    write_list(RULES_DIR / "AV.list", "AV Streaming & JavDB Combined (Must Use Non-JP Proxy)", AV_PROXY_RULES)

    # 5. Streaming Media & PicACG
    youtube_extra = [
        "DOMAIN,jnn-pa.googleapis.com",
        "DOMAIN-SUFFIX,widevine.com",
    ]
    write_list(RULES_DIR / "YouTube.list", "YouTube", youtube_extra + fetch_multi(UPSTREAM["youtube"]))

    av_all_domains = set(JAV_JP_DOMAINS) | domain_set_from_rules(AV_PROXY_RULES)
    global_media_raw = (
        fetch_multi(UPSTREAM["netflix"])
        + fetch_multi(UPSTREAM["disney"])
        + fetch_multi(UPSTREAM["global_media"])
    )
    global_media_clean = [
        r for r in global_media_raw
        if extract_target(r) not in GLOBAL_MEDIA_EXCLUDE_EXACT
        and not matches_any_domain(extract_target(r)[1], av_all_domains)
    ]
    write_list(RULES_DIR / "GlobalMedia.list", "Global Media Combined (Netflix / Disney+ / GlobalMedia)", global_media_clean)

    cn_media_rules = [
        r for r in fetch_multi(UPSTREAM["china_media"])
        if not matches_any_domain(extract_target(r)[1], BILIBILI_PCDN_DOMAINS)
    ]
    write_list(RULES_DIR / "ChinaMedia.list", "China Media Combined", cn_media_rules)
    write_list(RULES_DIR / "PicACG.list", "PicACG / Bika Comic (All Routes & Image CDNs)", PICACG_RULES)

    # 6. Rex Direct CDN + SteamCN Domestic Game Download CDN & Pure Rex VOD Proxy
    steam_cn_rules = fetch_multi(UPSTREAM["steam_cn"])
    steam_cn_domains = domain_set_from_rules(steam_cn_rules)
    rex_direct_rules = [f"DOMAIN-SUFFIX,{d}" for d in REX_DIRECT_DOMAINS] + steam_cn_rules
    write_list(REX_DIR / "Rex-Direct.list", "Direct CDNs (Rex CN Video CDNs & SteamCN Downloads)", rex_direct_rules)
    write_list(REX_DIR / "Rex-Proxy.list", "Rex Proxy (VOD APIs & Workers)", REX_PROXY_RULES)

    # 7. Private Trackers (rules/pt/)
    pt_proxy_rules = [f"DOMAIN-SUFFIX,{d}" for d in PT_PROXY_DOMAINS]
    write_list(PT_DIR / "PT-Proxy.list", "PT Proxy (Cloudflare-Protected Trackers)", pt_proxy_rules)

    pt_proxy_set = set(PT_PROXY_DOMAINS)
    pt_direct_rules = list(PT_DIRECT_EXTRA_RULES)
    for r in fetch_multi(UPSTREAM["pt"]):
        rtype, val = extract_target(r)
        if (rtype, val) in PT_DIRECT_EXCLUDE_EXACT:
            continue
        if matches_any_domain(val, pt_proxy_set):
            continue
        pt_direct_rules.append(r)
    write_list(PT_DIR / "PT-Direct.list", "PT Direct (Domestic & Direct-Friendly Trackers)", pt_direct_rules, strip_ip_cidr=True)

    # 8. Game Store (SteamCN & .cn stripped so downloads/CN storefronts go DIRECT) & Big Tech
    def is_cn_domain_rule(rule_line: str) -> bool:
        rtype, val = extract_target(rule_line)
        return rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val.endswith(".cn")

    game_rules = [
        r for r in fetch_multi(UPSTREAM["game"])
        if not matches_any_domain(extract_target(r)[1], steam_cn_domains)
        and not is_cn_domain_rule(r)
    ]
    write_list(RULES_DIR / "Game.list", "Game Platforms Combined (SteamCN Stripped)", game_rules)

    # Apple Dual-Track: Apple-Proxy.list (overseas services) vs Apple.list (CN core direct)
    apple_proxy_raw = APPLE_PROXY_EXTRA + [
        r for r in fetch_multi(UPSTREAM["apple_proxy"])
        if extract_target(r)[1] not in APPLE_PROXY_EXCLUDE
    ]
    apple_proxy_clean = compress_and_dedup(apple_proxy_raw)
    apple_proxy_domains = domain_set_from_rules(apple_proxy_clean)
    write_list(RULES_DIR / "Apple-Proxy.list", "Apple Overseas (App Store / AI / Siri / TV+ / TestFlight / Private Relay)", apple_proxy_clean)

    apple_cn_rules = [
        r for r in fetch_multi(UPSTREAM["apple"])
        if not matches_any_domain(extract_target(r)[1], apple_proxy_domains)
    ]
    write_list(RULES_DIR / "Apple.list", "Apple CN Core Direct (Overseas Stripped)", apple_cn_rules)

    write_list(RULES_DIR / "Microsoft.list", "Microsoft", fetch_multi(UPSTREAM["microsoft"]))
    write_list(RULES_DIR / "Google.list", "Google", fetch_multi(UPSTREAM["google"]))

    # 9. Pure Global Proxy (GitHub + Proxy + CF Turnstile, excluding explicit Direct & SteamCN overrides)
    all_direct_overrides = BASE_DIRECT_OVERRIDES | steam_cn_domains
    proxy_rules = [f"DOMAIN-SUFFIX,{d}" for d in GLOBAL_PROXY_EXTRA_DOMAINS]
    for r in fetch_multi(UPSTREAM["proxy"]):
        _, val = extract_target(r)
        if matches_any_domain(val, all_direct_overrides):
            continue
        proxy_rules.append(r)
    write_list(RULES_DIR / "Proxy.list", "Global Proxy (Cleaned)", proxy_rules)

    # 10. Pure China Core Direct (WeChat whitelist + extra modern CN + verified CN ASNs + China core + LoonLiteRules + ZSpace)
    # Upstream IP-CIDR/IP-ASN are stripped to keep list compact; IP-prefix DOMAIN-KEYWORD & broad .ms TLD are stripped.
    ip_prefix_kw_re = re.compile(r"^\d+\.\d+\.")
    direct_rules = [
        "DOMAIN-SUFFIX,zspace.link",
    ] + [f"DOMAIN,{d}" for d in sorted(ADS_WHITELIST_DOMAINS)]
    for d in CHINA_EXTRA_DIRECT_DOMAINS:
        if not matches_any_domain(d, ALL_PROXY_OVERRIDES):
            direct_rules.append(f"DOMAIN-SUFFIX,{d}")
    direct_rules.extend(CHINA_EXTRA_DIRECT_RULES)
    for key in ("china", "loon_cn_domain", "loon_wechat"):
        for r in fetch_multi(UPSTREAM[key]):
            rtype, val = extract_target(r)
            if rtype in ("IP-CIDR", "IP-ASN"):
                continue
            if rtype == "DOMAIN-KEYWORD" and ip_prefix_kw_re.match(val):
                continue
            if (rtype, val) in CHINA_MAX_EXCLUDE_EXACT:
                continue
            if matches_any_domain(val, ALL_PROXY_OVERRIDES | EXTRA_PCDN_DOMAINS):
                continue
            direct_rules.append(r)
    write_list(RULES_DIR / "ChinaMax.list", "China Core Direct (Cleaned)", direct_rules, strip_ip_cidr=False)

    # 11. GeoIP-CN (Resolve unlisted domains so domestic sites under Fake-IP don't leak to FINAL proxy)
    (RULES_DIR / "GeoIP-CN.list").write_text(
        "# NAME: GeoIP-CN (Resolve Unlisted Domestic Domains)\n# TOTAL: 1\n\nGEOIP,CN\n",
        encoding="utf-8",
    )
    print("Wrote rules/GeoIP-CN.list (1 rules)")


if __name__ == "__main__":
    build_all()
