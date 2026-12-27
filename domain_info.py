"""PhishGuard — domain information lookup (stdlib only).

Given a URL, returns public facts about its registrable domain:
registration date/age, registrar, registrant country (when RDAP
publishes it), nameservers, IP addresses and SSL certificate
status/expiry, plus plain-English risk signals.

Sources: RDAP (rdap.org), DNS (socket.getaddrinfo) and a direct
TLS handshake on port 443. The user-supplied URL itself is never
fetched over HTTP. Private/loopback/reserved IPs are blocked so
this cannot be used to probe internal services. All lookups have
short timeouts and failures return partial data, never raise.
Results are cached in memory per domain for one hour.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import ssl
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlparse

CACHE_TTL_SECONDS = 3600
RDAP_TIMEOUT = 5
DNS_TIMEOUT = 4
SSL_TIMEOUT = 5
MAX_NAMESERVERS = 6
MAX_IPS = 6

# Common two-label public suffixes so e.g. example.co.uk stays whole.
_TWO_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "com.au", "net.au", "org.au", "co.nz", "org.nz",
    "com.pk", "org.pk", "net.pk", "gov.pk", "edu.pk",
    "co.in", "com.in", "net.in", "org.in", "gov.in",
    "com.br", "com.cn", "com.tw", "com.hk", "com.sg",
    "co.jp", "co.kr", "co.za", "com.mx", "com.ar",
    "com.tr", "com.pl", "com.ru", "com.ua", "co.id",
    "com.my", "com.ph", "com.vn", "com.bd", "com.np",
    "com.lk", "com.eg", "com.sa", "com.ae", "co.il",
}

_cache: dict[str, tuple[float, dict]] = {}
_cache_lock = threading.Lock()


def registrable_domain(hostname: str) -> str:
    hostname = (hostname or "").strip().lower().rstrip(".")
    parts = [p for p in hostname.split(".") if p]
    if len(parts) <= 2:
        return hostname
    if ".".join(parts[-2:]) in _TWO_LABEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _hostname_from_url(url: str) -> str:
    text = str(url).strip()
    if "://" not in text:
        text = "https://" + text
    return (urlparse(text).hostname or "").lower()


def _is_public_ip(ip_text: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return not (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )


def _parse_rdap_date(value):
    if not value:
        return None
    try:
        text = str(value).replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _vcard_value(entity: dict, key: str):
    vcard = entity.get("vcardArray") or []
    if len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == key:
            return item[3]
    return None


def _fetch_rdap(domain: str) -> dict:
    """Return partial dict from RDAP; empty dict on any failure."""
    out = {}
    req = urllib.request.Request(
        f"https://rdap.org/domain/{domain}",
        headers={"Accept": "application/rdap+json", "User-Agent": "PhishGuard/3.1"},
    )
    try:
        with urllib.request.urlopen(req, timeout=RDAP_TIMEOUT) as resp:
            data = json.loads(resp.read(2_000_000).decode("utf-8", "replace"))
    except Exception:
        return out
    if not isinstance(data, dict):
        return out

    for event in data.get("events") or []:
        action = (event.get("eventAction") or "").lower()
        when = _parse_rdap_date(event.get("eventDate"))
        if when is None:
            continue
        if action == "registration":
            out["registered_at"] = when
        elif action == "expiration":
            out["expires_at"] = when

    nameservers = []
    for ns in data.get("nameservers") or []:
        name = (ns.get("ldhName") or "").strip().lower().rstrip(".")
        if name and name not in nameservers:
            nameservers.append(name)
    if nameservers:
        out["nameservers"] = nameservers[:MAX_NAMESERVERS]

    for entity in data.get("entities") or []:
        roles = [str(r).lower() for r in (entity.get("roles") or [])]
        if "registrar" in roles and not out.get("registrar"):
            fn = _vcard_value(entity, "fn")
            if fn:
                out["registrar"] = str(fn)
        if "registrant" in roles and not out.get("country"):
            adr = _vcard_value(entity, "adr")
            # jCard adr value: [pobox, ext, street, city, region, code, country]
            if isinstance(adr, list) and len(adr) >= 7 and adr[6]:
                out["country"] = str(adr[6])
            else:
                country = _vcard_value(entity, "country-name")
                if country:
                    out["country"] = str(country)
        # Registrar is sometimes nested one level down.
        for sub in entity.get("entities") or []:
            sub_roles = [str(r).lower() for r in (sub.get("roles") or [])]
            if "registrar" in sub_roles and not out.get("registrar"):
                fn = _vcard_value(sub, "fn")
                if fn:
                    out["registrar"] = str(fn)
    return out


def _resolve_ips(hostname: str) -> list[str]:
    ips: list[str] = []
    try:
        infos = socket.getaddrinfo(hostname, 443, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return ips
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips[:MAX_IPS]


def _ssl_info(hostname: str, ips: list[str]) -> dict:
    """TLS handshake to a public IP with SNI; parse the certificate."""
    result = {"has_ssl": None, "valid": None, "issuer": None,
              "expires_at": None, "days_left": None}
    public_ips = [ip for ip in ips if _is_public_ip(ip)]
    if not public_ips:
        return result
    target_ip = public_ips[0]

    def handshake(context):
        with socket.create_connection((target_ip, 443), timeout=SSL_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                return tls.getpeercert()

    cert = None
    try:
        cert = handshake(ssl.create_default_context())
        result["valid"] = True
    except ssl.SSLCertVerificationError:
        # Certificate exists but does not verify; read it unverified
        # so we can still report issuer/expiry.
        result["valid"] = False
        try:
            ctx = ssl._create_unverified_context()
            cert = handshake(ctx)
        except Exception:
            cert = None
    except Exception:
        result["has_ssl"] = False
        return result

    if not cert:
        # Handshake verified but cert dict empty (rare); still has SSL.
        result["has_ssl"] = result["valid"] is True
        return result

    result["has_ssl"] = True
    issuer_parts = []
    for rdn in cert.get("issuer") or ():
        for key, value in rdn:
            if key in ("organizationName", "commonName") and value:
                issuer_parts.append(str(value))
    if issuer_parts:
        result["issuer"] = issuer_parts[0]
    not_after = cert.get("notAfter")
    if not_after:
        try:
            expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            expires = expires.replace(tzinfo=timezone.utc)
            result["expires_at"] = expires.date().isoformat()
            result["days_left"] = (expires - datetime.now(timezone.utc)).days
        except ValueError:
            pass
    return result


def _signals(info: dict) -> list[str]:
    signals = []
    age = info.get("domain_age_days")
    if info.get("is_ip_address"):
        signals.append("The link uses a raw IP address instead of a domain name — a common phishing trick.")
    elif age is None:
        signals.append("Domain registration date could not be found — treat extra carefully.")
    elif age < 30:
        signals.append(f"Domain is only {age} days old — newly registered domains are higher risk.")
    elif age < 180:
        signals.append(f"Domain is less than 6 months old ({age} days) — be cautious.")
    elif age >= 365 * 5:
        signals.append(f"Domain is well established ({age // 365} years old).")
    ssl_info = info.get("ssl") or {}
    if ssl_info.get("has_ssl") is False:
        signals.append("No SSL certificate found on port 443 — the site may not support HTTPS properly.")
    elif ssl_info.get("valid") is False:
        signals.append("SSL certificate does not verify — the connection may not be trustworthy.")
    elif ssl_info.get("days_left") is not None and ssl_info["days_left"] < 14:
        signals.append(f"SSL certificate expires in {ssl_info['days_left']} days.")
    if info.get("ip_addresses") and not info.get("has_public_ip", True) and not info.get("is_ip_address"):
        signals.append("Domain resolves to a non-public IP address — suspicious for a public website.")
    return signals


def get_domain_info(url: str) -> dict:
    hostname = _hostname_from_url(url)
    now = datetime.now(timezone.utc)

    base = {
        "domain": None,
        "hostname": hostname or None,
        "is_ip_address": False,
        "registered_at": None,
        "domain_age_days": None,
        "domain_age_years": None,
        "domain_expires_at": None,
        "registrar": None,
        "country": None,
        "nameservers": [],
        "ip_addresses": [],
        "has_public_ip": False,
        "ssl": {"has_ssl": None, "valid": None, "issuer": None,
                "expires_at": None, "days_left": None},
        "signals": [],
        "note": None,
    }
    if not hostname:
        base["note"] = "No hostname could be read from the URL."
        base["signals"] = _signals(base)
        return base

    # Raw IP host: no RDAP, and never connect to private addresses.
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        base["domain"] = hostname
        base["is_ip_address"] = True
        base["ip_addresses"] = [hostname]
        base["has_public_ip"] = _is_public_ip(hostname)
        if base["has_public_ip"]:
            base["ssl"] = _ssl_info(hostname, [hostname])
        else:
            base["note"] = "Private/local IP address — lookups skipped for safety."
        base["signals"] = _signals(base)
        return base

    if hostname in ("localhost",) or hostname.endswith(".local"):
        base["domain"] = hostname
        base["note"] = "Local hostname — lookups skipped for safety."
        base["signals"] = _signals(base)
        return base

    domain = registrable_domain(hostname)
    base["domain"] = domain

    with _cache_lock:
        cached = _cache.get(domain)
        if cached and time.time() - cached[0] < CACHE_TTL_SECONDS:
            return json.loads(json.dumps(cached[1]))

    # RDAP and DNS in parallel; SSL after DNS (needs a checked IP).
    with ThreadPoolExecutor(max_workers=2) as pool:
        rdap_future = pool.submit(_fetch_rdap, domain)
        dns_future = pool.submit(_resolve_ips, hostname)
        try:
            rdap = rdap_future.result(timeout=RDAP_TIMEOUT + 2)
        except Exception:
            rdap = {}
        try:
            ips = dns_future.result(timeout=DNS_TIMEOUT + 2)
        except Exception:
            ips = []

    base["ip_addresses"] = ips
    base["has_public_ip"] = any(_is_public_ip(ip) for ip in ips)
    if ips and base["has_public_ip"]:
        base["ssl"] = _ssl_info(hostname, ips)

    if rdap.get("registered_at"):
        registered = rdap["registered_at"]
        base["registered_at"] = registered.date().isoformat()
        age_days = max(0, (now - registered).days)
        base["domain_age_days"] = age_days
        base["domain_age_years"] = round(age_days / 365.25, 1)
    if rdap.get("expires_at"):
        base["domain_expires_at"] = rdap["expires_at"].date().isoformat()
    base["registrar"] = rdap.get("registrar")
    base["country"] = rdap.get("country")
    base["nameservers"] = rdap.get("nameservers") or []

    notes = []
    if not rdap:
        notes.append("Registration (RDAP) data unavailable for this domain.")
    if not ips:
        notes.append("Domain did not resolve to an IP address.")
    base["note"] = " ".join(notes) or None
    base["signals"] = _signals(base)

    with _cache_lock:
        _cache[domain] = (time.time(), json.loads(json.dumps(base)))
    return base
