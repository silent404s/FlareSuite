"""Curated directory of official Abuse Web Forms & Emails for Registrars, NS/DNS Providers, and Hosting/CDN Providers."""

from typing import Dict, Any, Optional, List

BROWSER_REPORT_LINKS: List[Dict[str, str]] = [
    {
        "name": "Google Safe Browsing",
        "url": "https://safebrowsing.google.com/safebrowsing/report_phish/",
        "desc": "Blokir domain phishing di Chrome, Firefox & Safari",
    },
    {
        "name": "Microsoft SmartScreen",
        "url": "https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site-guest",
        "desc": "Blokir domain phishing di Microsoft Edge & Defender",
    },
    {
        "name": "Netcraft Report",
        "url": "https://report.netcraft.com/report",
        "desc": "Distribusi blokir ke feed anti-phishing global",
    },
]

# ---------------------------------------------------------------------------
# 1. REGISTRAR ABUSE DIRECTORY (matched by IANA ID or lowercase name keywords)
# ---------------------------------------------------------------------------
REGISTRAR_DIRECTORY: List[Dict[str, Any]] = [
    {
        "name": "GoDaddy",
        "iana_ids": ["146", "440", "1755"],
        "keywords": ["godaddy", "wild west domains", "afternic"],
        "form_url": "https://supportcenter.godaddy.com/AbuseReport",
        "email": "abuse@godaddy.com",
        "channel": "form",
        "notes": "Wajib via Web Form Abuse GoDaddy",
    },
    {
        "name": "Namecheap",
        "iana_ids": ["1068"],
        "keywords": ["namecheap"],
        "form_url": "https://support.namecheap.com/index.php?/Tickets/Submit",
        "email": "abuse@namecheap.com",
        "channel": "both",
        "notes": "Pilih departemen Legal & Abuse di form tiket atau kirim email",
    },
    {
        "name": "Spaceship",
        "iana_ids": ["3862"],
        "keywords": ["spaceship"],
        "form_url": "https://www.spaceship.com/abuse-report/",
        "email": "abuse@spaceship.com",
        "channel": "both",
        "notes": "Tersedia form abuse resmi Spaceship",
    },
    {
        "name": "Cloudflare Registrar",
        "iana_ids": ["1910"],
        "keywords": ["cloudflare"],
        "form_url": "https://abuse.cloudflare.com/phishing",
        "email": "registrar-abuse@cloudflare.com",
        "channel": "form",
        "notes": "Cloudflare memproses laporan phishing tercepat via Web Form",
    },
    {
        "name": "Gname",
        "iana_ids": ["1923", "3967"],
        "keywords": ["gname"],
        "form_url": "https://www.gname.com/complaint",
        "email": "complaint@gname.com",
        "channel": "both",
        "notes": "Kirim bukti screenshot phishing & URL brand asli",
    },
    {
        "name": "Dynadot",
        "iana_ids": ["472"],
        "keywords": ["dynadot"],
        "form_url": "https://www.dynadot.com/report-abuse",
        "email": "abuse@dynadot.com",
        "channel": "both",
        "notes": "Bisa via web form atau email abuse@dynadot.com",
    },
    {
        "name": "NameSilo",
        "iana_ids": ["1479"],
        "keywords": ["namesilo"],
        "form_url": "https://www.namesilo.com/report_abuse.php",
        "email": "abuse@namesilo.com",
        "channel": "form",
        "notes": "Gunakan form abuse NameSilo untuk respon tercepat",
    },
    {
        "name": "Porkbun",
        "iana_ids": ["1861"],
        "keywords": ["porkbun"],
        "form_url": "https://porkbun.com/abuse",
        "email": "abuse@porkbun.com",
        "channel": "both",
        "notes": "Respon cepat untuk laporan phishing jelas",
    },
    {
        "name": "Tucows / Hover / OpenSRS",
        "iana_ids": ["69"],
        "keywords": ["tucows", "opensrs", "hover"],
        "form_url": "https://tucowsdomains.com/report-abuse/",
        "email": "domainabuse@tucows.com",
        "channel": "form",
        "notes": "Gunakan portal report-abuse Tucows",
    },
    {
        "name": "Alibaba Cloud (HiChina)",
        "iana_ids": ["420", "1599", "3775"],
        "keywords": ["alibaba", "hichina", "aliyun"],
        "form_url": "https://www.alibabacloud.com/report",
        "email": "DomainAbuse@service.aliyun.com",
        "channel": "both",
        "notes": "Portal report Alibaba Cloud atau email DomainAbuse",
    },
    {
        "name": "GMO Internet / Onamae",
        "iana_ids": ["49"],
        "keywords": ["gmo internet", "onamae"],
        "form_url": "https://www.gmo.jp/en/abuse/",
        "email": "abuse@gmo.jp",
        "channel": "both",
        "notes": "",
    },
    {
        "name": "Hostinger / Hosting Concepts (Openprovider)",
        "iana_ids": ["1647", "1636"],
        "keywords": ["hostinger", "hosting concepts", "openprovider"],
        "form_url": "https://www.hostinger.com/report-abuse",
        "email": "abuse@hostinger.com",
        "channel": "form",
        "notes": "Gunakan form Hostinger Abuse",
    },
    {
        "name": "PublicDomainRegistry (PDR)",
        "iana_ids": ["303"],
        "keywords": ["publicdomainregistry", "pdr ltd"],
        "form_url": "https://publicdomainregistry.com/process-for-handling-abuse/",
        "email": "abuse-contact@publicdomainregistry.com",
        "channel": "both",
        "notes": "",
    },
    {
        "name": "NameBright (TurnCommerce)",
        "iana_ids": ["1441"],
        "keywords": ["namebright", "turncommerce"],
        "form_url": "https://www.namebright.com/Contact",
        "email": "abuse@namebright.com",
        "channel": "both",
        "notes": "",
    },
    {
        "name": "Sav.com",
        "iana_ids": ["609"],
        "keywords": ["sav.com", "sav "],
        "form_url": "https://www.sav.com/abuse",
        "email": "abuse@sav.com",
        "channel": "form",
        "notes": "",
    },
    {
        "name": "Squarespace / Google Domains",
        "iana_ids": ["3827", "895"],
        "keywords": ["squarespace", "google llc"],
        "form_url": "https://support.squarespace.com/hc/en-us/requests/new",
        "email": "abuse-complaints@squarespace.com",
        "channel": "both",
        "notes": "",
    },
    {
        "name": "Enom / Web.com / Network Solutions",
        "iana_ids": ["48", "2", "9"],
        "keywords": ["enom", "network solutions", "register.com", "web.com"],
        "form_url": "https://www.enom.com/abuse/",
        "email": "abuse@enom.com",
        "channel": "form",
        "notes": "",
    },
    {
        "name": "Key-Systems / CentralNic",
        "iana_ids": ["269", "1408"],
        "keywords": ["key-systems", "centralnic", "rrpproxy"],
        "form_url": "https://www.key-systems.net/en/abuse-report",
        "email": "abuse@key-systems.net",
        "channel": "form",
        "notes": "",
    },
    {
        "name": "NICENIC / Nicenic International",
        "iana_ids": ["3765"],
        "keywords": ["nicenic"],
        "form_url": "https://nicenic.net/abuse.php",
        "email": "abuse@nicenic.net",
        "channel": "both",
        "notes": "",
    },
    {
        "name": "DomaiNesia / Digital Registra (ID)",
        "iana_ids": ["1750"],
        "keywords": ["domainesia", "digital registra", "pandi", "rumahweb", "niagahoster", "qwords", "exabytes"],
        "form_url": "https://pandi.id/report-abuse/",
        "email": "abuse@pandi.id",
        "channel": "both",
        "notes": "Untuk domain .id bisa juga lapor langsung ke PANDI & Registrar ID",
    },
]

# ---------------------------------------------------------------------------
# 2. NS / DNS PROVIDER DIRECTORY (matched by NS hostname suffix / substring)
# ---------------------------------------------------------------------------
DNS_PROVIDER_DIRECTORY: List[Dict[str, Any]] = [
    {
        "name": "Cloudflare DNS",
        "patterns": [".ns.cloudflare.com", ".cloudflare.com"],
        "form_url": "https://abuse.cloudflare.com/phishing",
        "email": "abuse@cloudflare.com",
        "channel": "form",
        "is_cloudflare": True,
    },
    {
        "name": "GoDaddy DNS (DomainControl)",
        "patterns": [".domaincontrol.com", ".godaddy.com"],
        "form_url": "https://supportcenter.godaddy.com/AbuseReport",
        "email": "abuse@godaddy.com",
        "channel": "form",
    },
    {
        "name": "Namecheap DNS",
        "patterns": [".registrar-servers.com", ".namecheaphosting.com", ".web-hosting.com"],
        "form_url": "https://support.namecheap.com/index.php?/Tickets/Submit",
        "email": "abuse@namecheap.com",
        "channel": "both",
    },
    {
        "name": "Spaceship DNS",
        "patterns": [".spaceship.net"],
        "form_url": "https://www.spaceship.com/abuse-report/",
        "email": "abuse@spaceship.com",
        "channel": "both",
    },
    {
        "name": "AWS Route 53",
        "patterns": [".awsdns-"],
        "form_url": "https://support.aws.amazon.com/#/contacts/report-abuse",
        "email": "abuse@amazonaws.com",
        "channel": "form",
    },
    {
        "name": "DigitalOcean DNS",
        "patterns": [".digitalocean.com"],
        "form_url": "https://www.digitalocean.com/company/contact/abuse",
        "email": "abuse@digitalocean.com",
        "channel": "form",
    },
    {
        "name": "Hostinger DNS",
        "patterns": [".dns-parking.com", ".hostinger.com", ".hostinger.co.id"],
        "form_url": "https://www.hostinger.com/report-abuse",
        "email": "abuse@hostinger.com",
        "channel": "form",
    },
    {
        "name": "Google Cloud DNS",
        "patterns": [".googledomains.com", ".ns.google.com", ".goog"],
        "form_url": "https://support.google.com/code/contact/cloud_platform_report",
        "email": "network-abuse@google.com",
        "channel": "form",
    },
    {
        "name": "BunnyDNS (Bunny.net)",
        "patterns": [".bunny.net"],
        "form_url": "https://bunny.net/abuse/",
        "email": "abuse@bunny.net",
        "channel": "both",
    },
    {
        "name": "Vultr DNS",
        "patterns": [".vultr.com"],
        "form_url": "https://www.vultr.com/legal/abuse/",
        "email": "abuse@vultr.com",
        "channel": "both",
    },
    {
        "name": "Linode / Akamai DNS",
        "patterns": [".linode.com", ".akam.net", ".akamaiedge.net"],
        "form_url": "https://www.linode.com/legal-abuse/",
        "email": "abuse@linode.com",
        "channel": "both",
    },
    {
        "name": "Hetzner DNS",
        "patterns": [".hetzner.com", ".hetzner.de", ".your-server.de"],
        "form_url": "https://abuse.hetzner.com/",
        "email": "abuse@hetzner.com",
        "channel": "form",
    },
    {
        "name": "OVHcloud DNS",
        "patterns": [".ovh.net", ".ovh.ca", ".anycast.me"],
        "form_url": "https://www.ovhcloud.com/en/abuse/",
        "email": "abuse@ovh.net",
        "channel": "form",
    },
    {
        "name": "Alibaba Cloud DNS (HiChina)",
        "patterns": [".hichina.com", ".alidns.com", ".alibabadns.com"],
        "form_url": "https://www.alibabacloud.com/report",
        "email": "abuse@alibaba-inc.com",
        "channel": "both",
    },
    {
        "name": "DNSPod / Tencent Cloud DNS",
        "patterns": [".dnspod.net", ".dnspod.com"],
        "form_url": "https://www.tencentcloud.com/document/product/301/17347",
        "email": "abuse@tencent.com",
        "channel": "both",
    },
    {
        "name": "Gname DNS",
        "patterns": [".gname.net", ".gname-dns.com", ".gname-dns.net"],
        "form_url": "https://www.gname.com/complaint",
        "email": "complaint@gname.com",
        "channel": "both",
    },
    {
        "name": "Dynadot DNS",
        "patterns": [".dyna-ns.net", ".dynadot.com"],
        "form_url": "https://www.dynadot.com/report-abuse",
        "email": "abuse@dynadot.com",
        "channel": "both",
    },
    {
        "name": "NameSilo DNS",
        "patterns": [".dnsowl.com", ".namesilo.com"],
        "form_url": "https://www.namesilo.com/report_abuse.php",
        "email": "abuse@namesilo.com",
        "channel": "form",
    },
    {
        "name": "Porkbun DNS",
        "patterns": [".porkbun.com"],
        "form_url": "https://porkbun.com/abuse",
        "email": "abuse@porkbun.com",
        "channel": "both",
    },
    {
        "name": "NS1 / IBM NS1 Connect",
        "patterns": [".nsone.net"],
        "form_url": "https://ns1.com/contact",
        "email": "abuse@ns1.com",
        "channel": "email",
    },
    {
        "name": "CloudNS",
        "patterns": [".cloudns.net", ".cloudns.org"],
        "form_url": "https://www.cloudns.net/abuse/",
        "email": "abuse@cloudns.net",
        "channel": "form",
    },
    {
        "name": "Hurricane Electric DNS",
        "patterns": [".he.net"],
        "form_url": "https://he.net/contact/",
        "email": "abuse@he.net",
        "channel": "email",
    },
    {
        "name": "Niagahoster DNS",
        "patterns": [".niagahoster.com"],
        "form_url": "https://www.niagahoster.co.id/report-abuse",
        "email": "abuse@niagahoster.co.id",
        "channel": "form",
    },
    {
        "name": "DomaiNesia DNS",
        "patterns": [".domainesia.net", ".domainesia.com"],
        "form_url": "https://www.domainesia.com/laporkan-penyalahgunaan/",
        "email": "abuse@domainesia.com",
        "channel": "both",
    },
    {
        "name": "Rumahweb DNS",
        "patterns": [".rumahweb.com", ".rumahweb.org", ".rumahweb.net"],
        "form_url": "https://www.rumahweb.com/abuse/",
        "email": "abuse@rumahweb.com",
        "channel": "both",
    },
    {
        "name": "Vercel DNS",
        "patterns": [".vercel-dns.com"],
        "form_url": "https://vercel.com/abuse",
        "email": "abuse@vercel.com",
        "channel": "form",
    },
    {
        "name": "Netlify DNS",
        "patterns": [".netlify.com", ".nsone.net"],
        "form_url": "https://www.netlify.com/support/",
        "email": "fraud@netlify.com",
        "channel": "both",
    },
]

# ---------------------------------------------------------------------------
# 3. HOSTING / CDN / ASN PROVIDER DIRECTORY (matched by RDAP IP org / netname)
# ---------------------------------------------------------------------------
HOSTING_PROVIDER_DIRECTORY: List[Dict[str, Any]] = [
    {
        "name": "Cloudflare (Proxy / CDN)",
        "keywords": ["cloudflare"],
        "form_url": "https://abuse.cloudflare.com/phishing",
        "email": "abuse@cloudflare.com",
        "channel": "form",
        "is_cloudflare": True,
    },
    {
        "name": "DigitalOcean",
        "keywords": ["digitalocean", "digital ocean"],
        "form_url": "https://www.digitalocean.com/company/contact/abuse",
        "email": "abuse@digitalocean.com",
        "channel": "form",
    },
    {
        "name": "Vultr (Constant / Choopa)",
        "keywords": ["vultr", "choopa", "constant company"],
        "form_url": "https://www.vultr.com/legal/abuse/",
        "email": "abuse@vultr.com",
        "channel": "both",
    },
    {
        "name": "Amazon Web Services (AWS)",
        "keywords": ["amazon", "aws", "ec2"],
        "form_url": "https://support.aws.amazon.com/#/contacts/report-abuse",
        "email": "abuse@amazonaws.com",
        "channel": "form",
    },
    {
        "name": "Google Cloud (GCP)",
        "keywords": ["google llc", "google cloud", "gcp"],
        "form_url": "https://support.google.com/code/contact/cloud_platform_report",
        "email": "network-abuse@google.com",
        "channel": "form",
    },
    {
        "name": "Microsoft Azure",
        "keywords": ["microsoft", "azure"],
        "form_url": "https://msrc.microsoft.com/report/abuse",
        "email": "abuse@microsoft.com",
        "channel": "form",
    },
    {
        "name": "Hostinger",
        "keywords": ["hostinger"],
        "form_url": "https://www.hostinger.com/report-abuse",
        "email": "abuse@hostinger.com",
        "channel": "form",
    },
    {
        "name": "Hetzner Online",
        "keywords": ["hetzner"],
        "form_url": "https://abuse.hetzner.com/",
        "email": "abuse@hetzner.com",
        "channel": "form",
    },
    {
        "name": "OVHcloud",
        "keywords": ["ovh"],
        "form_url": "https://www.ovhcloud.com/en/abuse/",
        "email": "abuse@ovh.net",
        "channel": "form",
    },
    {
        "name": "Contabo",
        "keywords": ["contabo"],
        "form_url": "https://contabo.com/en/legal/abuse/",
        "email": "abuse@contabo.de",
        "channel": "both",
    },
    {
        "name": "Linode / Akamai",
        "keywords": ["linode", "akamai"],
        "form_url": "https://www.linode.com/legal-abuse/",
        "email": "abuse@linode.com",
        "channel": "both",
    },
    {
        "name": "Alibaba Cloud",
        "keywords": ["alibaba", "aliyun", "alicloud"],
        "form_url": "https://www.alibabacloud.com/report",
        "email": "abuse@alibaba-inc.com",
        "channel": "both",
    },
    {
        "name": "Tencent Cloud",
        "keywords": ["tencent"],
        "form_url": "https://www.tencentcloud.com/document/product/301/17347",
        "email": "abuse@tencent.com",
        "channel": "both",
    },
    {
        "name": "Oracle Cloud (OCI)",
        "keywords": ["oracle"],
        "form_url": "https://www.oracle.com/corporate/security-practices/assurance/report-abuse.html",
        "email": "abuse_ww@oracle.com",
        "channel": "both",
    },
    {
        "name": "Leaseweb",
        "keywords": ["leaseweb"],
        "form_url": "https://www.leaseweb.com/abuse-handling",
        "email": "abuse@leaseweb.com",
        "channel": "both",
    },
    {
        "name": "Scaleway / Online SAS",
        "keywords": ["scaleway", "online s.a.s", "iliad"],
        "form_url": "https://abuse.scaleway.com/",
        "email": "abuse@scaleway.com",
        "channel": "form",
    },
    {
        "name": "Namecheap Hosting",
        "keywords": ["namecheap"],
        "form_url": "https://support.namecheap.com/index.php?/Tickets/Submit",
        "email": "abuse@namecheap.com",
        "channel": "both",
    },
    {
        "name": "GoDaddy / Secureserver",
        "keywords": ["godaddy", "secureserver"],
        "form_url": "https://supportcenter.godaddy.com/AbuseReport",
        "email": "abuse@godaddy.com",
        "channel": "form",
    },
    {
        "name": "Fastly CDN",
        "keywords": ["fastly"],
        "form_url": "https://www.fastly.com/abuse",
        "email": "abuse@fastly.com",
        "channel": "both",
    },
    {
        "name": "Bunny.net CDN",
        "keywords": ["bunnyway", "bunny.net"],
        "form_url": "https://bunny.net/abuse/",
        "email": "abuse@bunny.net",
        "channel": "both",
    },
    {
        "name": "Vercel",
        "keywords": ["vercel"],
        "form_url": "https://vercel.com/abuse",
        "email": "abuse@vercel.com",
        "channel": "form",
    },
    {
        "name": "IDCloudHost / Biznet / Hosting ID",
        "keywords": ["idcloudhost", "biznet", "niagahoster", "rumahweb", "domainesia", "qwords"],
        "form_url": "",
        "email": "",
        "channel": "email",
    },
]


def match_registrar_abuse(registrar_name: str = "", iana_id: str = "") -> Optional[Dict[str, Any]]:
    """Matches a registrar by IANA ID first, then by lowercase name substring."""
    clean_iana = str(iana_id or "").strip()
    if clean_iana:
        for entry in REGISTRAR_DIRECTORY:
            if clean_iana in entry.get("iana_ids", []):
                return dict(entry)

    clean_name = (registrar_name or "").strip().lower()
    if clean_name:
        for entry in REGISTRAR_DIRECTORY:
            if any(kw in clean_name for kw in entry.get("keywords", [])):
                return dict(entry)
    return None


def match_ns_provider(nameservers: List[str]) -> Optional[Dict[str, Any]]:
    """Identifies the DNS / NS provider from a list of NS hostnames."""
    for ns in nameservers or []:
        ns_low = str(ns or "").strip().lower().rstrip(".")
        if not ns_low:
            continue
        for entry in DNS_PROVIDER_DIRECTORY:
            if any(pat in ns_low for pat in entry.get("patterns", [])):
                return dict(entry)
    return None


def match_hosting_provider(org_name: str = "", netname: str = "", abuse_email: str = "") -> Optional[Dict[str, Any]]:
    """Identifies the Hosting / CDN provider from RDAP IP org name, netname, or abuse email."""
    combined = f"{org_name or ''} {netname or ''} {abuse_email or ''}".strip().lower()
    if not combined:
        return None
    for entry in HOSTING_PROVIDER_DIRECTORY:
        if any(kw in combined for kw in entry.get("keywords", [])):
            return dict(entry)
    return None
