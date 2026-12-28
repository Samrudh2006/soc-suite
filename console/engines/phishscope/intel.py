"""Offline threat-intel tables used by the checks.

Everything here is static data bundled with the tool: no network calls, no API
keys. Lists are deliberately small and hand-maintained; each entry carries a
comment about why it is there so the scoring stays auditable.

The public-suffix table is a *subset* of the Public Suffix List covering the
multi-label suffixes that actually show up in the corpora and in everyday mail.
Anything not covered falls back to "last two labels", which is noted in the
README as an approximation.
"""

from __future__ import annotations

from urllib.parse import urlsplit

# --------------------------------------------------------------------------
# Registrable domain (eTLD+1) approximation
# --------------------------------------------------------------------------

MULTI_LABEL_SUFFIXES = {
    # generic
    "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in", "ac.in", "edu.in",
    "gov.in", "nic.in", "res.in",
    "co.za", "org.za", "net.za", "gov.za", "ac.za",
    "com.br", "net.br", "org.br", "gov.br",
    "com.mx", "org.mx", "gob.mx",
    "com.ar", "com.co", "com.pe", "com.ve", "com.ec", "com.uy",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "go.kr", "ac.kr",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.hk", "org.hk", "gov.hk",
    "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
    "com.my", "net.my", "org.my", "gov.my",
    "co.id", "or.id", "web.id", "go.id", "ac.id",
    "com.ph", "net.ph", "org.ph", "gov.ph",
    "com.vn", "net.vn", "org.vn", "gov.vn",
    "co.th", "in.th", "or.th", "go.th",
    "com.tr", "net.tr", "org.tr", "gov.tr",
    "com.sa", "net.sa", "org.sa", "gov.sa",
    "com.eg", "net.eg", "org.eg", "gov.eg",
    "com.ng", "org.ng", "gov.ng",
    "com.pk", "net.pk", "org.pk", "gov.pk",
    "com.bd", "net.bd", "org.bd", "gov.bd",
    "com.np", "org.np", "gov.np",
    "com.lk", "org.lk", "gov.lk",
    "com.ua", "net.ua", "org.ua", "gov.ua", "kiev.ua",
    "com.ru", "net.ru", "org.ru", "msk.ru", "spb.ru",
    "com.pl", "net.pl", "org.pl", "gov.pl",
    "com.es", "org.es", "nom.es", "gob.es",
    "com.it", "net.it", "org.it", "gov.it",
    "com.de", "net.de", "org.de", "verwaltung.de",
    "com.fr", "net.fr", "org.fr", "gouv.fr",
    "com.gr", "net.gr", "org.gr", "gov.gr",
    "com.pt", "org.pt", "gov.pt",
    "com.cy", "com.mt", "com.hr", "com.ro", "com.bg", "com.hu", "com.cz",
    "com.sk", "com.si", "com.ee", "com.lv", "com.lt", "com.by", "com.kz",
    "com.uz", "com.az", "com.ge", "com.am", "com.md", "com.mk", "com.al",
    "co.il", "org.il", "gov.il", "ac.il", "net.il",
    "com.qa", "com.kw", "com.bh", "com.om", "com.jo", "com.lb",
    "co.ke", "or.ke", "go.ke", "co.tz", "co.ug", "co.zw", "co.bw",
    "com.gh", "com.et", "com.sd", "com.dz", "com.ma", "com.tn", "com.ly",
    "gob.ar", "gob.cl", "gob.pe", "gob.ec",
    "gov.br", "gov.au", "gov.uk", "gov.in", "gov.sg",
    "edu.au", "edu.cn", "edu.hk", "edu.sg", "edu.my", "edu.pk", "edu.bd",
    "ac.nz", "ac.za", "ac.kr", "ac.jp", "ac.th", "ac.id", "ac.in",
    "co.uk", "me.uk", "sch.uk",
    "appspot.com", "blogspot.com", "pages.dev", "workers.dev", "web.app",
    "firebaseapp.com", "herokuapp.com", "netlify.app", "vercel.app",
    "github.io", "gitlab.io", "azurewebsites.net", "cloudfront.net",
    "amazonaws.com", "s3.amazonaws.com", "sharepoint.com", "onedrive.live.com",
    "sites.google.com", "notion.site", "weebly.com", "wixsite.com",
}

# ccTLDs that are single-label but behave like a full suffix
BARE_SUFFIXES = {
    "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "name",
    "pro", "aero", "coop", "museum", "jobs", "travel", "mobi", "asia", "cat",
    "tel", "xxx", "app", "dev", "io", "ai", "co", "me", "tv", "cc", "ws", "fm",
    "gg", "to", "sh", "la", "ly", "gd", "vc", "in", "us", "uk", "ca", "au",
    "nz", "za", "br", "mx", "ar", "cl", "pe", "co", "ve", "ec", "uy", "jp",
    "kr", "cn", "hk", "tw", "sg", "my", "id", "ph", "vn", "th", "tr", "sa",
    "ae", "eg", "ng", "ke", "pk", "bd", "np", "lk", "ru", "ua", "by", "kz",
    "uz", "az", "ge", "am", "md", "mk", "al", "pl", "es", "it", "de", "fr",
    "gr", "pt", "cy", "mt", "hr", "ro", "bg", "hu", "cz", "sk", "si", "ee",
    "lv", "lt", "fi", "se", "no", "dk", "nl", "be", "ch", "at", "ie", "is",
    "il", "qa", "kw", "bh", "om", "jo", "lb", "ir", "iq", "sy", "ye", "af",
    "et", "tz", "ug", "zw", "bw", "gh", "sd", "dz", "ma", "tn", "ly", "sn",
    "ci", "cm", "mu", "mg", "mw", "zm", "mz", "ao", "na", "rw", "so",
}


def registrable_domain(host: str) -> str:
    """Best-effort eTLD+1 for a hostname.

    ``mail.example.co.uk`` -> ``example.co.uk``. Returns the input for IP
    literals and single-label hosts.
    """
    if not host:
        return ""
    host = host.strip().strip(".").lower()
    if host.startswith("[") or _looks_like_ip(host):
        return host
    labels = host.split(".")
    if len(labels) < 2:
        return host
    for size in (4, 3, 2):
        if len(labels) > size:
            candidate = ".".join(labels[-size:])
            if candidate in MULTI_LABEL_SUFFIXES:
                return ".".join(labels[-size - 1:])
    return ".".join(labels[-2:])


def _looks_like_ip(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


# --------------------------------------------------------------------------
# Brands used for impersonation checks: (token, official registrable domains)
# --------------------------------------------------------------------------

BRANDS: dict[str, tuple[str, ...]] = {
    "microsoft": ("microsoft.com", "microsoftonline.com", "office.com", "office365.com",
                  "outlook.com", "live.com", "sharepoint.com", "azure.com", "msn.com"),
    "office365": ("office.com", "microsoft.com", "office365.com", "microsoftonline.com"),
    "outlook": ("outlook.com", "microsoft.com", "office.com", "live.com"),
    "onedrive": ("onedrive.com", "microsoft.com", "live.com"),
    "apple": ("apple.com", "icloud.com"),
    "icloud": ("icloud.com", "apple.com"),
    # googleusercontent.com and gstatic.com are where Google serves user content
    # and static assets (Groups avatars, Docs images); treating them as impostors
    # flagged ordinary mailing-list mail that embeds a Google-hosted image.
    "google": ("google.com", "gmail.com", "googlemail.com", "youtube.com", "googleapis.com",
               "googleusercontent.com", "gstatic.com", "goo.gl", "withgoogle.com"),
    "gmail": ("gmail.com", "google.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com",
               "amazon.co.jp", "amazon.ca", "amazon.com.au", "amazon.ae", "amazon.sg",
               "media-amazon.com", "ssl-images-amazon.com", "amzn.to"),
    "aws": ("aws.amazon.com", "amazonaws.com", "amazon.com"),
    "paypal": ("paypal.com", "paypal.me", "paypalobjects.com"),
    "netflix": ("netflix.com", "nflxext.com", "nflximg.com"),
    "facebook": ("facebook.com", "fb.com", "messenger.com"),
    "instagram": ("instagram.com", "facebook.com"),
    "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "linkedin": ("linkedin.com", "licdn.com"),
    "twitter": ("twitter.com", "x.com", "t.co"),
    "github": ("github.com", "githubusercontent.com", "github.io"),
    "dropbox": ("dropbox.com", "dropboxusercontent.com"),
    "docusign": ("docusign.com", "docusign.net"),
    "adobe": ("adobe.com", "adobelogin.com"),
    "zoom": ("zoom.us", "zoom.com"),
    "slack": ("slack.com", "slack-edge.com"),
    "spotify": ("spotify.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "coinbase": ("coinbase.com", "coinbase.co.uk"),
    "binance": ("binance.com", "binance.us"),
    "metamask": ("metamask.io",),
    "blockchain": ("blockchain.com",),
    "kraken": ("kraken.com",),
    "chase": ("chase.com", "jpmorgan.com"),
    "bankofamerica": ("bankofamerica.com", "bofa.com"),
    "wellsfargo": ("wellsfargo.com",),
    "citibank": ("citibank.com", "citi.com"),
    "hsbc": ("hsbc.com", "hsbc.co.uk", "hsbc.co.in"),
    "icici": ("icicibank.com", "icicibank.co.in"),
    "hdfc": ("hdfcbank.com", "hdfc.com"),
    "sbi": ("sbi.co.in", "onlinesbi.com", "sbi.com"),
    "axis": ("axisbank.com", "axisbank.co.in"),
    "kotak": ("kotak.com", "kotakbank.com"),
    "americanexpress": ("americanexpress.com", "aexp.com"),
    "amex": ("americanexpress.com", "aexp.com"),
    "mastercard": ("mastercard.com", "mastercard.us"),
    "visa": ("visa.com", "visa.co.in"),
    "dhl": ("dhl.com", "dhl.de", "dhlparcel.com"),
    "fedex": ("fedex.com", "fedex.co.in"),
    "ups": ("ups.com",),
    "usps": ("usps.com", "usps.gov"),
    "royalmail": ("royalmail.com",),
    "indiapost": ("indiapost.gov.in", "indiapost.com"),
    "irs": ("irs.gov",),
    "hmrc": ("hmrc.gov.uk", "gov.uk"),
    "incometax": ("incometax.gov.in", "incometaxindia.gov.in"),
    "nvidia": ("nvidia.com",),
    "oracle": ("oracle.com",),
    "sap": ("sap.com",),
    "salesforce": ("salesforce.com", "force.com"),
    "workday": ("workday.com", "myworkday.com"),
    "atlassian": ("atlassian.com", "atlassian.net"),
    "okta": ("okta.com", "oktapreview.com"),
    "auth0": ("auth0.com",),
    "yahoo": ("yahoo.com", "ymail.com"),
    "aol": ("aol.com",),
    "zoho": ("zoho.com", "zohomail.com"),
    "protonmail": ("protonmail.com", "proton.me"),
    "shopify": ("shopify.com", "myshopify.com"),
    "ebay": ("ebay.com", "ebay.in", "ebay.co.uk"),
    "aliexpress": ("aliexpress.com", "aliexpress.ru"),
    "alibaba": ("alibaba.com",),
    "flipkart": ("flipkart.com",),
    "myntra": ("myntra.com",),
    "swiggy": ("swiggy.com", "swiggy.in"),
    "zomato": ("zomato.com",),
    "irctc": ("irctc.co.in", "irctc.com"),
    "uber": ("uber.com", "ubercms.com"),
    "airbnb": ("airbnb.com",),
    "booking": ("booking.com",),
    "expedia": ("expedia.com",),
    "walmart": ("walmart.com",),
    "target": ("target.com",),
    "costco": ("costco.com",),
    "bestbuy": ("bestbuy.com",),
    "samsung": ("samsung.com",),
    "sony": ("sony.com", "sony.co.in"),
    "playstation": ("playstation.com", "sony.com"),
    "xbox": ("xbox.com", "microsoft.com"),
    "nintendo": ("nintendo.com", "nintendo.net"),
    "robinhood": ("robinhood.com",),
    "wise": ("wise.com", "transferwise.com"),
    "revolut": ("revolut.com",),
    "payoneer": ("payoneer.com",),
    "stripe": ("stripe.com",),
    "razorpay": ("razorpay.com",),
    "phonepe": ("phonepe.com",),
    "paytm": ("paytm.com",),
    "truecaller": ("truecaller.com",),
    "verizon": ("verizon.com", "verizonwireless.com"),
    "att": ("att.com",),
    "vodafone": ("vodafone.com", "vodafone.co.uk", "vodafone.in"),
    "airtel": ("airtel.in", "airtel.com"),
    "jio": ("jio.com", "jiomart.com"),
    "docomo": ("docomo.ne.jp",),
    "naver": ("naver.com",),
    "kakao": ("kakao.com",),
    "yandex": ("yandex.ru", "yandex.com"),
    "mailchimp": ("mailchimp.com", "list-manage.com"),
    "sendgrid": ("sendgrid.net", "sendgrid.com"),
    "godaddy": ("godaddy.com",),
    "namecheap": ("namecheap.com",),
    "cloudflare": ("cloudflare.com", "cloudflare.net"),
    "digitalocean": ("digitalocean.com",),
    "figma": ("figma.com",),
    "canva": ("canva.com",),
    "notion": ("notion.so", "notion.com", "notion.site"),
    "openai": ("openai.com", "chatgpt.com"),
    "anthropic": ("anthropic.com", "claude.ai"),
    "huggingface": ("huggingface.co",),
    "kaggle": ("kaggle.com",),
    "leetcode": ("leetcode.com",),
    "coursera": ("coursera.org",),
    "udemy": ("udemy.com",),
    "unacademy": ("unacademy.com",),
    "byju": ("byjus.com", "byju.in"),
}

# --------------------------------------------------------------------------
# URL reputation tables
# --------------------------------------------------------------------------

# Free/abusable TLDs: cheap or free registration, heavily used in phishing.
HIGH_ABUSE_TLDS = {
    "tk", "ml", "ga", "cf", "gq",          # Freenom free registrations
    "top", "work", "click", "link", "zip", "mov", "rest", "buzz", "cyou",
    "icu", "cam", "sbs", "lol", "monster", "quest", "bar", "best", "cfd",
    "surf", "beauty", "casa", "wiki", "bond", "gdn", "mom", "uno", "fit",
}

MODERATE_ABUSE_TLDS = {
    "xyz", "online", "site", "website", "space", "store", "shop", "club",
    "live", "fun", "pro", "info", "biz", "today", "life", "world", "digital",
    "support", "services", "email", "host", "press", "review", "science",
}

URL_SHORTENERS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly",
    "bl.ink", "t.ly", "s.id", "v.gd", "clck.ru", "trib.al", "lnkd.in",
    "surl.li", "urlz.fr", "shorte.st", "adf.ly", "bc.vc", "soo.gd",
    "yoururl.com", "x.co", "u.to", "gg.gg", "short.gy", "1url.com",
    "mcaf.ee", "dlvr.it", "ift.tt", "snip.ly", "zpr.io", "tny.im",
}

FREE_HOSTING = {
    "weebly.com", "wixsite.com", "blogspot.com", "wordpress.com", "github.io",
    "gitlab.io", "netlify.app", "vercel.app", "web.app", "firebaseapp.com",
    "000webhostapp.com", "herokuapp.com", "glitch.me", "repl.co", "surge.sh",
    "myshopify.com", "webnode.page", "jimdosite.com", "strikingly.com",
    "square.site", "carrd.co", "notion.site", "telegra.ph", "graph.org",
    # object storage / edge platforms: an attacker can host a landing page
    # with no account history and a URL that resolves on first try.
    "amazonaws.com", "s3-website", "scw.cloud", "appspot.com", "fly.dev",
    "onrender.com", "deno.dev", "gitbook.io", "azureedge.net", "vercel.sh",
    "pages.dev", "workers.dev", "azurewebsites.net", "cloudfront.net",
    "s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net",
    "r2.dev", "b-cdn.net", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    "loca.lt", "serveo.net", "duckdns.org", "no-ip.org", "hopto.org",
    "ddns.net", "zapto.org", "myftp.org", "sytes.net", "3utilities.com",
}

DISPOSABLE_MAIL = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
    "throwawaymail.com", "yopmail.com", "trashmail.com", "sharklasers.com",
    "getnada.com", "dispostable.com", "maildrop.cc", "mintemail.com",
    "temp-mail.org", "emailondeck.com", "fakeinbox.com", "mailnesia.com",
}

# Path/query tokens that show up on credential-harvest pages.
# Words that name a credential action. This list used to carry commerce and
# generic page words as well - billing, invoice, payment, wallet, account, update,
# session, alert, notice, security, identity, auth - and the cost of that was a
# false positive on every SaaS invoice: github.com/settings/billing scored as
# "credential-harvest wording in path: billing". A path that names a bill is not a
# path that asks for a password, so only the credential words fire, and the kit
# markers that identify a credential page in the wild (webscr, cmd) stay.
CREDENTIAL_URL_TOKENS = (
    "login", "signin", "sign-in", "sign_in", "logon", "log-in", "verify",
    "verification", "verif", "unlock", "password", "passwd", "credential",
    "recovery", "authenticate", "webscr", "cmd", "validate", "otp", "2fa", "mfa",
)

# Query parameters that make a link an open redirect if the host is trusted.
REDIRECT_PARAMS = (
    "url", "u", "redirect", "redirect_uri", "redirect_url", "next", "target",
    "dest", "destination", "return", "returnurl", "return_url", "continue",
    "goto", "link", "out", "r", "to", "forward", "callback",
)

FREE_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "ymail.com",
    "hotmail.com", "outlook.com", "live.com", "msn.com", "aol.com",
    "mail.ru", "yandex.ru", "protonmail.com", "proton.me", "zoho.com",
    "gmx.com", "gmx.de", "web.de", "rediffmail.com", "163.com", "126.com",
    "qq.com", "naver.com", "daum.net", "hanmail.net",
}

# --------------------------------------------------------------------------
# Content phrase tables (lower-case substring match)
# --------------------------------------------------------------------------

URGENCY_PHRASES = (
    "within 24 hours", "within 48 hours", "within 12 hours", "immediately",
    "urgent action", "urgent:", "final notice", "final warning", "last warning",
    "expires today", "expiring soon", "act now", "act immediately",
    "will be suspended", "will be terminated", "will be deactivated",
    "has been suspended", "has been limited", "account on hold",
    "limited time", "respond immediately", "as soon as possible",
    "avoid suspension", "avoid termination", "failure to", "legal action",
)

REWARD_PHRASES = (
    "you have won", "you've won", "congratulations", "you are a winner",
    "claim your", "claim now", "prize", "lottery", "gift card", "gift-card",
    "unclaimed", "selected as a winner", "free iphone", "reward points",
    "cash reward", "compensation fund", "inheritance", "beneficiary",
    "million dollars", "usd", "wire transfer", "bank transfer",
)

CREDENTIAL_PHRASES = (
    "verify your account", "verify your email", "confirm your identity",
    "update your payment", "update your billing", "update your account",
    "login credentials", "enter your password", "confirm your password",
    "click here to verify", "click below to verify", "re-enter your",
    "validate your account", "verify your information", "confirm your account",
    "sign in to your account", "log in to your account", "your account will be",
    "unusual activity", "unauthorized login", "security alert",
    "verify your identity", "reactivate your account", "restore your account",
)

GENERIC_GREETINGS = (
    "dear customer", "dear user", "dear valued customer", "dear account holder",
    "dear member", "dear client", "dear sir/madam", "dear sir or madam",
    "dear email user", "dear beneficiary", "dear winner", "attention:",
    "attention customer", "hello customer", "dear account owner",
)

THREAT_PHRASES = (
    "legal action", "law enforcement", "court", "fine", "penalty", "arrest",
    "permanently closed", "permanently deleted", "data loss", "unauthorized access",
    "suspicious activity", "compromised", "hacked",
)
