import socket
import ipaddress
import urllib.parse
import requests

# Set default socket timeout so unshortener DNS probes never hang indefinitely
socket.setdefaulttimeout(2.5)

# Private and cloud-internal IP networks that must be blocked to prevent SSRF
BLOCKED_IP_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),       # Loopback
    ipaddress.ip_network("10.0.0.0/8"),        # RFC1918 Private Class A
    ipaddress.ip_network("172.16.0.0/12"),     # RFC1918 Private Class B
    ipaddress.ip_network("192.168.0.0/16"),    # RFC1918 Private Class C
    ipaddress.ip_network("169.254.0.0/16"),    # Link-local / AWS & GCP Metadata (169.254.169.254)
    ipaddress.ip_network("0.0.0.0/8"),         # Broadcast / this host
    ipaddress.ip_network("100.64.0.0/10"),     # Shared address space / Carrier-grade NAT
    ipaddress.ip_network("198.18.0.0/15"),     # Benchmark testing
    ipaddress.ip_network("224.0.0.0/4"),       # Multicast
    ipaddress.ip_network("240.0.0.0/4"),       # Reserved for future use
    ipaddress.ip_network("::1/128"),           # IPv6 Loopback
    ipaddress.ip_network("fc00::/7"),          # IPv6 Unique Local
    ipaddress.ip_network("fe80::/10"),         # IPv6 Link-local
]

KNOWN_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly", "is.gd",
    "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "v.gd", "qr.ae"
}

# Schemes that appear in normal email footers/markup and are never fetched.
# They have no hostname, so they must never go through SSRF URL validation
# (that misclassified tel:/mailto: footer links in real bank alerts as
# "SSRF Attack / Private Metadata Probe").
NON_WEB_SCHEMES = {"tel", "mailto", "sms", "cid", "data", "javascript", "about", "blob"}

def url_scheme(url: str) -> str:
    """Lowercase scheme of a URL; '' for relative links and #anchors."""
    if not url:
        return ""
    return urllib.parse.urlparse(url.strip()).scheme.lower()

def is_non_web_url(url: str) -> bool:
    """True for tel:/mailto:/cid:/data:/#anchor/relative links we never fetch."""
    if not url:
        return True
    stripped = url.strip()
    if stripped.startswith("#") or stripped.startswith("/"):
        return True
    scheme = url_scheme(stripped)
    return scheme in NON_WEB_SCHEMES or scheme == ""

def is_safe_ip(ip_str: str) -> bool:
    """Verifies that an IP is globally routable and NOT internal/private/loopback/cloud metadata."""
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return False
        for blocked_net in BLOCKED_IP_NETWORKS:
            if ip in blocked_net:
                return False
        return True
    except Exception:
        return False

def _parse_numeric_ip(hostname: str):
    """Parse inet_aton-style numeric IPv4 forms that ipaddress rejects but
    browsers/resolvers accept: 2130706433, 0x7f000001, 017700000001,
    127.1, 0177.0.0.1. Returns an IPv4Address, "invalid" for numeric-looking
    hosts that overflow, or None for ordinary DNS names."""
    host = hostname.strip().rstrip(".").lower()
    parts = host.split(".")
    if len(parts) > 4:
        return None
    values = []
    for part in parts:
        if not part:
            return None
        try:
            if part.startswith("0x"):
                if len(part) == 2 or any(c not in "0123456789abcdef" for c in part[2:]):
                    return None
                values.append(int(part, 16))
            elif part.isdigit():
                # Leading zero means octal in inet_aton semantics.
                if len(part) > 1 and part.startswith("0"):
                    if any(c not in "01234567" for c in part):
                        return "invalid"
                    values.append(int(part, 8))
                else:
                    values.append(int(part, 10))
            else:
                return None
        except ValueError:
            return "invalid"
    # inet_aton packing: last part fills the remaining bytes.
    limits = {1: [0xFFFFFFFF], 2: [0xFF, 0xFFFFFF], 3: [0xFF, 0xFF, 0xFFFF],
              4: [0xFF, 0xFF, 0xFF, 0xFF]}[len(values)]
    if any(v > lim for v, lim in zip(values, limits)):
        return "invalid"
    addr = 0
    for i, v in enumerate(values[:-1]):
        addr |= v << (24 - 8 * i)
    addr |= values[-1]
    return ipaddress.IPv4Address(addr)

_INTERNAL_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home", ".corp", ".lan", ".intranet")

def validate_url_target(target_url: str) -> dict:
    """
    Classify an http/https URL target for SSRF safety.

    Returns dict with category one of:
      ok              - public host, safe to fetch
      private_ip      - literal/resolved private, loopback or metadata IP (SSRF)
      dns_failure     - hostname did not resolve (unknown, NOT an SSRF attack)
      invalid         - malformed http(s) URL / no hostname
      non_web         - tel:/mailto:/etc, never fetched
      unsupported     - scheme we refuse to fetch (file:, ftp:, ...)
    """
    if is_non_web_url(target_url):
        return {"safe": False, "category": "non_web", "reason": "Non-web link; not fetched."}
    parsed = urllib.parse.urlparse(target_url.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        return {"safe": False, "category": "unsupported",
                "reason": f"Unsupported URL scheme '{parsed.scheme}' refused."}
    hostname = parsed.hostname
    if not hostname:
        return {"safe": False, "category": "invalid", "reason": "Malformed URL: no hostname."}
    hostname = hostname.rstrip(".").lower()

    # Internal names must never be fetched, whatever DNS says.
    if hostname == "localhost" or hostname.endswith(_INTERNAL_HOST_SUFFIXES):
        return {"safe": False, "category": "private_ip",
                "reason": f"SSRF Protection Blocked: Internal hostname ({hostname})"}

    # Encoded numeric IPv4 forms (2130706433, 0x7f000001, 127.1, octal)
    # resolve to real IPs in browsers/resolvers — classify them as IPs.
    numeric_ip = _parse_numeric_ip(hostname)
    if numeric_ip == "invalid":
        return {"safe": False, "category": "invalid",
                "reason": f"Malformed numeric IP host ({hostname})."}
    if numeric_ip is not None:
        if not is_safe_ip(str(numeric_ip)):
            return {"safe": False, "category": "private_ip",
                    "reason": f"SSRF Protection Blocked: Hostname is private/loopback/metadata IP ({hostname} = {numeric_ip})"}
        return {"safe": True, "category": "ok", "reason": str(numeric_ip)}

    # Literal IP hosts are checked directly against the blocklist.
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if not is_safe_ip(hostname):
            return {"safe": False, "category": "private_ip",
                    "reason": f"SSRF Protection Blocked: Hostname is private/loopback/metadata IP ({hostname})"}
        return {"safe": True, "category": "ok", "reason": hostname}

    try:
        addr_info = socket.getaddrinfo(hostname, None)
    except Exception as e:
        return {"safe": False, "category": "dns_failure",
                "reason": f"DNS resolution failed for {hostname}: {e}"}
    if not addr_info:
        return {"safe": False, "category": "dns_failure",
                "reason": f"DNS resolution failed for {hostname}"}

    resolved_ips = []
    for item in addr_info:
        ip = item[4][0]
        resolved_ips.append(ip)
        if not is_safe_ip(ip):
            return {"safe": False, "category": "private_ip",
                    "reason": f"SSRF Protection Blocked: Host '{hostname}' resolved to internal/private IP '{ip}'"}
    return {"safe": True, "category": "ok", "reason": resolved_ips[0] if resolved_ips else "OK"}

def is_safe_hostname_or_url(target_url: str) -> tuple[bool, str]:
    """Back-compat wrapper: (is_safe_to_fetch, reason)."""
    result = validate_url_target(target_url)
    return result["safe"], result["reason"]

def _result(url, resolved_url, was_shortened, hops, status, ssrf_blocked=False, block_reason=None, warning=None):
    return {
        "original_url": url,
        "resolved_url": resolved_url,
        "was_shortened": was_shortened,
        "resolved": status == "resolved",
        "resolution_status": status,  # resolved|unresolved|not_shortened|non_web|ssrf_blocked|dns_unverified|invalid|unsupported
        "destination_verified": status in ("resolved", "not_shortened"),
        "non_web": status == "non_web",
        "hops": hops,
        "ssrf_blocked": ssrf_blocked,
        "block_reason": block_reason,
        "warning": warning,
    }

def unshorten_url(url: str, max_redirects: int = 4) -> dict:
    """
    Follows HTTP redirect chains for shortened URLs with strict SSRF defense.
    Never fetches private/internal networks or non-web schemes.

    A known shortener whose destination cannot be confirmed (network error,
    non-redirect response, redirect loop, still on a shortener host after
    max_redirects) returns resolution_status='unresolved' — callers must not
    label it clean.
    """
    if is_non_web_url(url):
        return _result(url, url, False, [], "non_web")

    parsed = urllib.parse.urlparse(url.strip())
    hostname = (parsed.hostname or "").lower()
    was_shortened = hostname in KNOWN_SHORTENERS

    if not was_shortened:
        check = validate_url_target(url)
        if check["category"] == "private_ip":
            return _result(url, url, False, [], "ssrf_blocked",
                           ssrf_blocked=True, block_reason=check["reason"])
        if check["category"] == "dns_failure":
            # Unknown destination, but not evidence of an SSRF attack.
            return _result(url, url, False, [], "dns_unverified", warning=check["reason"])
        if check["category"] in ("invalid", "unsupported"):
            return _result(url, url, False, [], check["category"], warning=check["reason"])
        return _result(url, url, False, [], "not_shortened")

    current_url = url
    hops = []
    session = requests.Session()
    session.headers.update({
        "User-Agent": "ShieldMail-Security-Resolver/2.0 (+https://shieldmail.ai/security)"
    })

    for _ in range(max_redirects):
        check = validate_url_target(current_url)
        if check["category"] == "private_ip":
            return _result(url, current_url, True, hops, "ssrf_blocked",
                           ssrf_blocked=True, block_reason=check["reason"])
        if check["category"] != "ok":
            return _result(url, current_url, True, hops, "unresolved", warning=check["reason"])

        hops.append(current_url)
        try:
            resp = session.head(current_url, allow_redirects=False, timeout=3)
            if resp.status_code in (405, 501):
                resp = session.get(current_url, allow_redirects=False, timeout=3, stream=True)
                resp.close()
        except Exception as e:
            return _result(url, current_url, True, hops, "unresolved",
                           warning=f"Shortened link could not be expanded: {e}")

        if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
            next_url = urllib.parse.urljoin(current_url, resp.headers["Location"])
            if next_url == current_url:
                break
            if is_non_web_url(next_url) or url_scheme(next_url) not in ("http", "https"):
                return _result(url, current_url, True, hops, "unresolved",
                               warning="Shortened link redirects to a non-web destination.")
            current_url = next_url
            next_host = (urllib.parse.urlparse(current_url).hostname or "").lower()
            if next_host not in KNOWN_SHORTENERS:
                # Confirm the destination itself is not an SSRF target before
                # reporting it as the resolved destination.
                dest_check = validate_url_target(current_url)
                if dest_check["category"] == "private_ip":
                    return _result(url, current_url, True, hops, "ssrf_blocked",
                                   ssrf_blocked=True, block_reason=dest_check["reason"])
                if dest_check["category"] != "ok":
                    return _result(url, current_url, True, hops, "unresolved",
                                   warning=dest_check["reason"])
                return _result(url, current_url, True, hops, "resolved")
            # Redirected to another shortener: keep following.
            continue
        # Non-redirect response from a shortener: destination unconfirmed.
        break

    return _result(url, current_url, True, hops, "unresolved",
                   warning="Shortened link destination could not be verified.")
