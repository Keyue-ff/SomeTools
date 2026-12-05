"""本地可解释的流量分类。

分类只依赖已经抓到的数据：域名、进程、端口、协议和代理握手特征。
不发起外部查询，也不把端口猜测当成确定结论。
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

CATEGORY_LABELS: dict[str, str] = {
    "web": "网页浏览",
    "video": "影音娱乐",
    "game": "游戏平台",
    "social": "社交通讯",
    "shopping": "购物消费",
    "cloud": "云端与办公",
    "dev": "开发与代码",
    "ai": "AI 服务",
    "update": "系统与应用更新",
    "cdn": "CDN 与静态资源",
    "ads": "广告与追踪",
    "proxy": "代理控制",
    "dns": "域名解析",
    "local": "本机与局域网",
    "realtime": "实时通信",
    "file": "文件传输",
    "network": "基础网络",
    "other": "其他流量",
    "unknown": "未识别",
}

CATEGORY_ORDER = tuple(CATEGORY_LABELS.keys())

UNKNOWN_PROCESS = "未知进程"


@dataclass(frozen=True)
class ServiceRule:
    key: str
    label: str
    category: str
    domains: tuple[str, ...] = ()
    processes: tuple[str, ...] = ()


# 域名后缀越具体，越容易命中。服务识别只负责“看起来像哪个服务”，
# 不代表验证了远端服务器身份。
SERVICE_RULES: tuple[ServiceRule, ...] = (
    ServiceRule("github", "GitHub", "dev",
                ("github.com", "githubusercontent.com", "githubassets.com", "github.io", "ghcr.io")),
    ServiceRule("gitlab", "GitLab", "dev", ("gitlab.com", "gitlab.io")),
    ServiceRule("openai", "OpenAI", "ai",
                ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com")),
    ServiceRule("anthropic", "Anthropic / Claude", "ai", ("anthropic.com", "claude.ai")),
    ServiceRule("huggingface", "Hugging Face", "ai", ("huggingface.co", "hf.co")),
    ServiceRule("gemini", "Google Gemini", "ai", ("gemini.google.com", "bard.google.com")),
    ServiceRule("copilot", "Microsoft Copilot", "ai",
                ("copilot.microsoft.com", "copilot.cloud.microsoft")),
    ServiceRule("bing", "Bing", "web", ("bing.com", "bing.net")),
    ServiceRule("npm", "npm", "dev", ("npmjs.com", "npmjs.org", "npmjs.net")),
    ServiceRule("python", "Python / PyPI", "dev", ("pypi.org", "python.org", "pythonhosted.org")),
    ServiceRule("docker", "Docker", "dev", ("docker.com", "docker.io", "dockerhub.com")),
    ServiceRule("stackoverflow", "Stack Overflow", "dev", ("stackoverflow.com", "sstatic.net")),
    ServiceRule("youtube", "YouTube", "video",
                ("youtube.com", "youtu.be", "ytimg.com", "googlevideo.com")),
    ServiceRule("google-ads", "Google 广告与追踪", "ads",
                ("doubleclick.net", "googlesyndication.com", "googleadservices.com",
                 "google-analytics.com", "googletagmanager.com")),
    ServiceRule("google-update", "Google 更新", "update", ("update.googleapis.com",)),
    ServiceRule("google", "Google", "web",
                ("google.com", "gstatic.com", "googleapis.com", "googleusercontent.com",
                 "gvt1.com", "gvt2.com", "1e100.net")),
    ServiceRule("bilibili", "哔哩哔哩", "video",
                ("bilibili.com", "bilivideo.com", "hdslb.com", "b23.tv")),
    ServiceRule("douyin", "抖音", "video",
                ("douyin.com", "douyinvod.com", "douyinpic.com", "snssdk.com")),
    ServiceRule("tiktok", "TikTok", "video",
                ("tiktok.com", "tiktokcdn.com", "ibytedapm.com")),
    ServiceRule("iqiyi", "爱奇艺", "video", ("iqiyi.com", "iqiyipic.com")),
    ServiceRule("youku", "优酷", "video", ("youku.com", "yximgs.com")),
    ServiceRule("tencent-video", "腾讯视频", "video", ("v.qq.com", "video.qq.com")),
    ServiceRule("netflix", "Netflix", "video", ("netflix.com", "nflxvideo.net", "nflximg.net")),
    ServiceRule("twitch", "Twitch", "video", ("twitch.tv", "ttvnw.net")),
    ServiceRule("douyu", "斗鱼", "video", ("douyu.com", "douyucdn.cn")),
    ServiceRule("huya", "虎牙", "video", ("huya.com", "huyacdn.com")),
    ServiceRule("spotify", "Spotify", "video", ("spotify.com", "scdn.co")),
    ServiceRule("wechat", "微信 / 企业微信", "social",
                ("weixin.qq.com", "wechat.com", "weixinbridge.com", "servicewechat.com",
                 "qpic.cn", "gtimg.cn"),
                ("wechat", "weixin", "wecom")),
    ServiceRule("tencent-qq", "腾讯 QQ", "social",
                ("qq.com", "tencent.com", "qqmail.com"),
                ("qq", "tim", "txplatform")),
    ServiceRule("weibo", "微博", "social", ("weibo.com", "weibo.cn", "sinaimg.cn")),
    ServiceRule("zhihu", "知乎", "social", ("zhihu.com", "zhimg.com")),
    ServiceRule("xiaohongshu", "小红书", "social", ("xiaohongshu.com", "xhscdn.com")),
    ServiceRule("discord", "Discord", "social", ("discord.com", "discordapp.com", "discord.gg")),
    ServiceRule("meta", "Meta / Instagram", "social",
                ("facebook.com", "fbcdn.net", "instagram.com", "cdninstagram.com")),
    ServiceRule("x", "X / Twitter", "social",
                ("x.com", "twitter.com", "twimg.com", "t.co")),
    ServiceRule("reddit", "Reddit", "social", ("reddit.com", "redd.it", "redditstatic.com")),
    ServiceRule("linkedin", "LinkedIn", "social", ("linkedin.com", "licdn.com")),
    ServiceRule("telegram", "Telegram", "social",
                ("telegram.org", "t.me", "tdesktop.com", "telesco.pe")),
    ServiceRule("whatsapp", "WhatsApp", "social", ("whatsapp.com", "whatsapp.net", "wa.me")),
    ServiceRule("slack", "Slack", "cloud", ("slack.com", "slack-edge.com")),
    ServiceRule("zoom", "Zoom", "realtime", ("zoom.us", "zoom.com", "zoomgov.com")),
    ServiceRule("teams", "Microsoft Teams", "realtime",
                ("teams.microsoft.com", "teams.live.com")),
    ServiceRule("microsoft", "Microsoft", "cloud",
                ("microsoft.com", "live.com", "office.com", "office365.com",
                 "sharepoint.com", "onedrive.com", "msn.com"),
                ("onedrive", "teams")),
    ServiceRule("windows-update", "Windows 更新", "update",
                ("windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com",
                 "windows.com")),
    ServiceRule("apple-update", "Apple 软件更新", "update",
                ("swcdn.apple.com", "mesu.apple.com")),
    ServiceRule("apple", "Apple", "cloud",
                ("apple.com", "icloud.com", "mzstatic.com", "appstore.com")),
    ServiceRule("steam", "Steam", "game",
                ("steampowered.com", "steamstatic.com", "steamcontent.com", "steamcommunity.com"),
                ("steam",)),
    ServiceRule("epic", "Epic Games", "game", ("epicgames.com", "unrealengine.com"),
                ("epicgameslauncher",)),
    ServiceRule("riot", "Riot Games", "game",
                ("riotgames.com", "riotcdn.net", "leagueoflegends.com"),
                ("riotclientservices", "leagueclient")),
    ServiceRule("blizzard", "暴雪 / Battle.net", "game",
                ("blizzard.com", "battle.net", "blizzardcdn.com"),
                ("battle.net", "blizzardbattlenet")),
    ServiceRule("alibaba-cloud", "阿里云", "cloud", ("aliyun.com", "alibabacloud.com")),
    ServiceRule("alipay", "支付宝", "shopping", ("alipay.com", "alipayobjects.com"),
                ("alipay",)),
    ServiceRule("taobao", "淘宝 / 天猫", "shopping",
                ("taobao.com", "tmall.com", "alicdn.com", "tbcdn.cn")),
    ServiceRule("jd", "京东", "shopping", ("jd.com", "360buyimg.com", "jd.hk")),
    ServiceRule("pinduoduo", "拼多多", "shopping", ("pinduoduo.com", "yangkeduo.com")),
    ServiceRule("meituan", "美团 / 大众点评", "shopping",
                ("meituan.com", "meituan.net", "dianping.com", "mtimg.com")),
    ServiceRule("amazon", "Amazon", "shopping",
                ("amazon.com", "amazon.cn", "media-amazon.com", "ssl-images-amazon.com")),
    ServiceRule("baidu", "百度", "web", ("baidu.com", "bdstatic.com", "baidupcs.com")),
    ServiceRule("netease", "网易", "web",
                ("163.com", "126.com", "126.net", "netease.com", "163yun.com")),
    ServiceRule("feishu", "飞书", "cloud", ("feishu.cn", "larksuite.com", "feishucdn.com")),
    ServiceRule("dingtalk", "钉钉", "cloud", ("dingtalk.com",), ("dingtalk",)),
    ServiceRule("notion", "Notion", "cloud", ("notion.so", "notion.com", "notion.site")),
    ServiceRule("dropbox", "Dropbox", "cloud", ("dropbox.com", "dropboxstatic.com")),
    ServiceRule("cloudflare", "Cloudflare CDN", "cdn",
                ("cloudflare.com", "cloudflare.net", "cloudflareclient.com", "cdnjs.com")),
    ServiceRule("aws", "AWS / CloudFront", "cloud",
                ("amazonaws.com", "cloudfront.net", "awsstatic.com")),
    ServiceRule("azure", "Azure", "cloud",
                ("azure.com", "azureedge.net", "azurewebsites.net", "windows.net")),
    ServiceRule("akamai", "Akamai CDN", "cdn",
                ("akamai.net", "akamaized.net", "akamaihd.net")),
    ServiceRule("fastly", "Fastly CDN", "cdn", ("fastly.net", "fastlylb.net")),
    ServiceRule("jsdelivr", "jsDelivr", "cdn", ("jsdelivr.net", "jsdelivr.com")),
    ServiceRule("unpkg", "unpkg", "cdn", ("unpkg.com",)),
    ServiceRule("adobe", "Adobe", "cloud", ("adobe.com", "adobelogin.com", "typekit.net")),
    ServiceRule("tracking", "广告与行为追踪", "ads",
                ("adnxs.com", "criteo.com", "scorecardresearch.com", "hotjar.com",
                 "facebook.net", "taboola.com", "outbrain.com")),
)

_DOMAIN_RULES: dict[str, ServiceRule] = {}
_PROCESS_RULES: dict[str, ServiceRule] = {}
for _rule in SERVICE_RULES:
    for _domain in _rule.domains:
        _DOMAIN_RULES.setdefault(_domain.lower(), _rule)
    for _process in _rule.processes:
        _PROCESS_RULES.setdefault(_process.lower(), _rule)

_PROXY_PROCESSES = {
    "clash", "mihomo", "clash-verge", "clash-win64", "verge-mihomo", "v2ray",
    "v2raya", "xray", "sing-box", "shadowsocks", "shadowsocksr", "ss-local",
    "ssr", "trojan", "hysteria", "hysteria2", "tuic", "naive", "netch",
    "winsw", "wireguard", "openvpn", "tailscale", "zerotier-one",
}

#: 供外部模块判断"这条直连是不是代理程序自己发出的"
PROXY_PROCESSES = frozenset(_PROXY_PROCESSES)

_PROCESS_CATEGORY_HINTS = {
    "chrome": "web",
    "msedge": "web",
    "firefox": "web",
    "brave": "web",
    "opera": "web",
    "spotify": "video",
    "vlc": "video",
    "potplayer": "video",
    "bilibili": "video",
    "cloudmusic": "video",
    "qqmusic": "video",
    "zoom": "realtime",
    "teams": "realtime",
    "thunder": "file",
    "qbittorrent": "file",
    "transmission": "file",
    "filezilla": "file",
    "onedrive": "cloud",
    "dropbox": "cloud",
    "steam": "game",
    "epicgameslauncher": "game",
}

_PRIVATE_SUFFIXES = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.hk", "com.tw", "com.mo", "co.uk", "org.uk", "ac.uk",
    "com.au", "net.au", "co.jp", "co.kr", "com.sg",
}

_LOCAL_DOMAIN_SUFFIXES = (".local", ".lan", ".home", ".internal")


def _normalize_domain(value: Any) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if not text or len(text) > 253 or any(char in text for char in " \t\r\n/\\@\x00"):
        return ""
    try:
        ipaddress.ip_address(text)
        return ""
    except ValueError:
        pass
    if any(not label or len(label) > 63 for label in text.split(".")):
        return ""
    return text


def registrable_domain(domain: str) -> str:
    normalized = _normalize_domain(domain)
    if not normalized:
        return ""
    labels = normalized.split(".")
    if len(labels) <= 2:
        return normalized
    if ".".join(labels[-2:]) in _PRIVATE_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def normalize_process(value: Any) -> str:
    text = str(value or "").strip().lower().replace("\\", "/").rsplit("/", 1)[-1]
    if text.endswith(".exe"):
        text = text[:-4]
    return text


def _match_service(domain: str, process: str) -> ServiceRule | None:
    if domain:
        candidate = domain
        while candidate:
            rule = _DOMAIN_RULES.get(candidate)
            if rule is not None:
                return rule
            if "." not in candidate:
                break
            candidate = candidate.split(".", 1)[1]
    if process:
        rule = _PROCESS_RULES.get(process)
        if rule is not None:
            return rule
    return None


def _is_local_address(value: str) -> bool:
    if not value:
        return False
    try:
        address = ipaddress.ip_address(str(value).split("%", 1)[0])
        return not address.is_global
    except ValueError:
        return False


def _is_local_domain(domain: str) -> bool:
    return bool(domain) and (
        domain == "localhost"
        or domain.endswith(_LOCAL_DOMAIN_SUFFIXES)
    )


def _remote_ip(record: dict[str, Any]) -> str:
    if record.get("direction") == "inbound":
        return str(record.get("src_ip") or "")
    return str(record.get("dst_ip") or record.get("src_ip") or "")


def _host_from_target(value: Any) -> str:
    text = str(value or "").strip()
    if not text or text.startswith("["):
        return ""
    if text.count(":") == 1:
        host, _, port = text.rpartition(":")
        if port.isdigit():
            text = host
    elif ":" in text:
        return ""
    return _normalize_domain(text)


def _is_encrypted(record: dict[str, Any]) -> bool:
    details = record.get("details") or {}
    app = str(record.get("app") or "").lower()
    ports = {record.get("src_port"), record.get("dst_port")}
    if app in ("tls", "quic", "http connect"):
        return True
    if details.get("tls_handshake") or details.get("tls_record"):
        return True
    if 443 in ports or 8443 in ports or 9443 in ports:
        return True
    return str(record.get("transport") or "").upper() == "UDP" and 443 in ports


def _port_category(record: dict[str, Any]) -> str:
    ports = {record.get("src_port"), record.get("dst_port")}
    transport = str(record.get("transport") or "").upper()
    if ports & {21, 22, 445, 873, 2049}:
        return "file"
    if ports & {3478, 5349, 19302} or transport == "RTP":
        return "realtime"
    if ports & {554, 1935, 8554}:
        return "video"
    if ports & {1194, 51820}:
        return "network"
    return ""


def classify_record(record: dict[str, Any]) -> dict[str, Any]:
    """为一条解析后的数据包补充类别、服务、站点分组和中文解释。"""
    details = record.get("details") or {}
    process_key = normalize_process(record.get("process"))
    proxy_type = str(record.get("proxy_type") or "")
    proxy_target = str(record.get("proxy_target") or "")
    proxy_confirmed = record.get("proxy_confidence") == "confirmed"

    dns_name = _normalize_domain(details.get("dns_qname"))
    domain_candidates = (
        record.get("dst_domain"),
        record.get("src_domain"),
        details.get("http_host"),
        details.get("tls_sni"),
        _host_from_target(proxy_target),
    )
    domain = ""
    for candidate in domain_candidates:
        normalized = _normalize_domain(candidate)
        if normalized:
            domain = normalized
            break

    app = str(record.get("app") or "").lower()
    transport = str(record.get("transport") or "").upper()
    protocol = str(record.get("protocol") or "")
    remote_ip = _remote_ip(record)
    local_endpoint = _is_local_address(remote_ip)
    proxy_process = process_key in _PROXY_PROCESSES
    service_rule = _match_service(domain, process_key)

    is_local_proxy = bool(
        proxy_confirmed
        and (
            str(record.get("direction") or "") == "local"
            or _is_local_address(str(record.get("dst_ip") or ""))
            or _is_local_address(str(record.get("src_ip") or ""))
        )
    )
    via_proxy = proxy_confirmed or is_local_proxy

    # 类别按“已经知道的目标服务”优先于通用端口判断。
    if protocol == "DNS" or app == "dns":
        category = "dns"
    elif service_rule is not None:
        category = service_rule.category
    elif proxy_confirmed:
        category = "web" if domain else "proxy"
    elif (
        (app.startswith("socks") or proxy_type or details.get("proxy_stage"))
        and not domain
        and local_endpoint
    ):
        category = "proxy"
    elif proxy_process and not domain:
        category = "proxy"
    elif local_endpoint and (not domain or _is_local_domain(domain)) and not via_proxy:
        category = "local"
    else:
        hint = _PROCESS_CATEGORY_HINTS.get(process_key)
        port_hint = _port_category(record)
        if hint:
            category = hint
        elif port_hint:
            category = port_hint
        elif app in ("http", "tls", "http connect") or _is_encrypted(record):
            category = "web"
        elif transport == "ICMP" or protocol in ("ICMP", "ICMPv6"):
            category = "network"
        elif not record.get("dst_ip") and not record.get("src_ip"):
            category = "local"
        else:
            category = "unknown"

    if app == "http connect" and not service_rule and not domain:
        category = "proxy"
    if category == "local" and via_proxy:
        category = "web"

    base_domain = registrable_domain(domain)
    service_known = service_rule is not None
    if service_rule is not None:
        service_key = f"service:{service_rule.key}"
        service_label = service_rule.label
    elif base_domain:
        service_key = f"domain:{base_domain}"
        service_label = base_domain
    elif remote_ip and not local_endpoint:
        service_key = f"endpoint:{remote_ip}"
        service_label = remote_ip
    elif remote_ip:
        service_key = f"endpoint:{remote_ip}"
        service_label = remote_ip
    else:
        service_key = ""
        service_label = ""

    site_key = ""
    site_label = ""
    if category not in ("dns", "local", "network") and remote_ip:
        if service_known and service_label:
            site_key = service_key
            site_label = service_label
        elif base_domain:
            site_key = f"domain:{base_domain}"
            site_label = base_domain
        elif not local_endpoint:
            site_key = f"endpoint:{remote_ip}"
            site_label = remote_ip

    if site_key and not site_label:
        site_label = domain or remote_ip

    encrypted = _is_encrypted(record)
    category_label = CATEGORY_LABELS.get(category, CATEGORY_LABELS["unknown"])
    process_label = process_key or UNKNOWN_PROCESS
    target = service_label or domain or remote_ip or protocol or transport

    if category == "dns":
        activity = f"DNS 解析 {dns_name}" if dns_name else "DNS 域名解析"
    elif category == "local":
        activity = "本机回环或局域网通信"
    elif category == "network":
        activity = f"{protocol or transport} 基础网络通信"
    elif category == "proxy":
        activity = "本地代理控制连接" if is_local_proxy else "代理握手或代理服务连接"
    else:
        if is_local_proxy:
            action = "经本地代理访问"
        elif via_proxy:
            action = "经代理访问"
        elif category == "ads":
            action = "连接广告或追踪服务"
        else:
            action = "访问"
        protocol_desc = "加密流量" if encrypted else (app.upper() if app and app != "—" else transport)
        if category == "ads" and target:
            activity = f"{action} {target} · {protocol_desc}"
        else:
            suffix = f" · {protocol_desc}" if protocol_desc else ""
            activity = f"{action} {target}{suffix}"
        if process_key and process_key not in target.lower() and service_known:
            activity = f"{process_key} {activity}"

    return {
        "category": category,
        "category_label": category_label,
        "service_key": service_key,
        "service_label": service_label,
        "service_domain": domain,
        "site_key": site_key,
        "site_label": site_label,
        "service_known": service_known,
        "activity": activity.strip(),
        "via_proxy": via_proxy,
        "is_local_proxy": is_local_proxy,
        "encrypted": encrypted,
        "remote_ip": remote_ip,
    }
