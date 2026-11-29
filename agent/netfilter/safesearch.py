"""SafeSearch DNS enforcement for Google (*.vn), YouTube, Bing, and DuckDuckGo (A & AAAA)."""

from __future__ import annotations

from agent.netfilter.matcher import normalize_domain

# Canonical SafeSearch targets
SAFESEARCH_TARGETS: dict[str, tuple[str, str, str]] = {
    # pattern -> (CNAME target, fallback A IPv4, fallback AAAA IPv6)
    "google": ("forcesafesearch.google.com", "216.239.38.120", "2001:4860:4802:32::78"),
    "youtube": ("restrict.youtube.com", "216.239.38.120", "2001:4860:4802:32::78"),
    "bing": ("strict.bing.com", "204.79.197.220", ""),
    "duckduckgo": ("safe.duckduckgo.com", "52.142.124.215", ""),
}

GOOGLE_TLDS = {
    "google.com",
    "www.google.com",
    "google.com.vn",
    "www.google.com.vn",
    "google.co.uk",
    "www.google.co.uk",
}

YOUTUBE_HOSTS = {"youtube.com", "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com"}
BING_HOSTS = {"bing.com", "www.bing.com"}
DDG_HOSTS = {"duckduckgo.com", "www.duckduckgo.com"}


def safesearch_override(fqdn: str) -> tuple[str, str, str] | None:
    """Return (cname_target, ipv4, ipv6) if domain must enforce SafeSearch via DNS."""
    norm = normalize_domain(fqdn)
    if norm in GOOGLE_TLDS:
        return SAFESEARCH_TARGETS["google"]
    if norm in YOUTUBE_HOSTS:
        return SAFESEARCH_TARGETS["youtube"]
    if norm in BING_HOSTS:
        return SAFESEARCH_TARGETS["bing"]
    if norm in DDG_HOSTS:
        return SAFESEARCH_TARGETS["duckduckgo"]
    return None
