import re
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

def is_safe_hostname_or_url(target_url: str) -> tuple[bool, str]:
    """
    Resolves hostname to IP addresses and checks each against SSRF blocklists.
    Returns (is_safe, error_or_resolved_ip).
    """
    try:
        parsed = urllib.parse.urlparse(target_url)
        hostname = parsed.hostname
        if not hostname:
            return False, "Invalid URL: No hostname"

        # A domain name is not an IP address; only apply the IP blocklist to literal IPs.
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            pass
        else:
            if not is_safe_ip(hostname):
                return False, f"SSRF Protection Blocked: Hostname is private/loopback/metadata IP ({hostname})"

        # Resolve hostname via DNS
        addr_info = socket.getaddrinfo(hostname, None)
        if not addr_info:
            return False, f"DNS resolution failed for {hostname}"

        resolved_ips = []
        for item in addr_info:
            ip = item[4][0]
            resolved_ips.append(ip)
            if not is_safe_ip(ip):
                return False, f"SSRF Protection Blocked: Host '{hostname}' resolved to internal/private IP '{ip}'"

        return True, resolved_ips[0] if resolved_ips else "OK"
    except Exception as e:
        return False, f"DNS validation error: {str(e)}"

def unshorten_url(url: str, max_redirects: int = 4) -> dict:
    """
    Follows HTTP redirect chains for shortened or redirecting URLs
    with strict SSRF defense. Never fetches private/internal networks.
    Returns dict with resolved_url, hops, was_shortened, and ssrf_blocked.
    """
    current_url = url
    hops = []
    was_shortened = False
    
    parsed = urllib.parse.urlparse(url)
    hostname = (parsed.hostname or "").lower()
    
    was_shortened = hostname in KNOWN_SHORTENERS

    if not was_shortened:
        is_safe, reason = is_safe_hostname_or_url(current_url)
        if not is_safe:
            return {
                "original_url": url,
                "resolved_url": current_url,
                "was_shortened": False,
                "hops": [],
                "ssrf_blocked": True,
                "block_reason": reason,
            }
        return {
            "original_url": url,
            "resolved_url": current_url,
            "was_shortened": False,
            "hops": [],
            "ssrf_blocked": False,
            "block_reason": None,
        }

    session = requests.Session()
    session.headers.update({
        "User-Agent": "ShieldMail-Security-Resolver/2.0 (+https://shieldmail.ai/security)"
    })

    for _ in range(max_redirects):
        # 1. SSRF Safety Check before making any outbound request
        is_safe, reason = is_safe_hostname_or_url(current_url)
        if not is_safe:
            return {
                "original_url": url,
                "resolved_url": current_url,
                "was_shortened": was_shortened,
                "hops": hops,
                "ssrf_blocked": True,
                "block_reason": reason
            }

        hops.append(current_url)
        try:
            # Send HEAD request to avoid downloading heavy payloads
            resp = session.head(current_url, allow_redirects=False, timeout=3)
            if resp.status_code in [301, 302, 303, 307, 308] and "Location" in resp.headers:
                next_loc = resp.headers["Location"]
                # Handle relative redirect locations
                next_url = urllib.parse.urljoin(current_url, next_loc)
                if next_url == current_url:
                    break
                current_url = next_url
                was_shortened = True
            else:
                break
        except Exception:
            # If HEAD fails or is rejected, break out safely
            break

    return {
        "original_url": url,
        "resolved_url": current_url,
        "was_shortened": was_shortened,
        "hops": hops,
        "ssrf_blocked": False,
        "block_reason": None
    }
