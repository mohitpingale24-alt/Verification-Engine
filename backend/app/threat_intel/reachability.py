"""Reachability check for the five threat-intel sources (P6 wiring).

A light check — an HTTP HEAD, falling back to a 1-byte Range GET
when the host refuses HEAD — so the check never downloads the KEV
catalog (1.9 MB), the EPSS bulk file (2.9 MB) or the ATT&CK bundle
(49 MB). It answers one question: can this host reach that source
right now. It never claims the feed is fresh, complete, or valid;
only a real refresh run establishes that.

The deployment host is the Mac, and the job must NOT assume this
VM's proxy-path behaviour: urllib through the VM's egress proxy is
slow to NVD (6-8 s for a 2.5 kB response, occasional >15 s spikes),
while the Mac has no such proxy. Re-run this check on the Mac before
relying on a source there; when a source is unreachable the refresh
job fails closed (unknown / stale, never clean) and records the host
and the error.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.request

USER_AGENT = "CloudSentinel-X/4.0 P6-threat-intel"

URLS = {
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss": "https://epss.cyentia.com/epss_scores-current.csv.gz",
    "attack": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1",
    "cve_org": "https://cveawg.mitre.org/api/cve/CVE-2021-44228",
}


def check_source(source: str, timeout: int = 15, attempts: int = 2) -> dict:
    """One source's reachability: {reachable, status, seconds, method, error}.

    Transient failures (timeout / connection error) are retried once:
    the KEV and NVD paths through this VM's proxy spike (a single
    timeout does not prove the host is down — the fetchers retry the
    same way). An HTTP answer, even an error status, is a reached host
    and is not retried.
    """
    url = URLS[source]
    started = time.monotonic()
    last_error: str | None = None
    for attempt in range(1, attempts + 1):
        for method, headers in (("HEAD", {}),
                                ("GET", {"Range": "bytes=0-0"})):
            request = urllib.request.Request(
                url, method=method,
                headers={"User-Agent": USER_AGENT, **headers})
            try:
                with urllib.request.urlopen(request, timeout=timeout) as handle:
                    return {"source": source, "reachable": True,
                            "status": handle.status,
                            "seconds": round(time.monotonic() - started, 2),
                            "method": method, "error": None,
                            "attempts": attempt}
            except urllib.error.HTTPError as exc:
                # 405/501: HEAD refused — try the ranged GET. Any other
                # HTTP status is a reached host with an answer.
                if exc.code in (405, 501) and method == "HEAD":
                    continue
                return {"source": source, "reachable": True,
                        "status": exc.code,
                        "seconds": round(time.monotonic() - started, 2),
                        "method": method, "error": None,
                        "attempts": attempt}
            except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                break  # retry the whole HEAD→GET sequence once
        if attempt < attempts:
            time.sleep(2)
    return {"source": source, "reachable": False, "status": None,
            "seconds": round(time.monotonic() - started, 2),
            "method": None, "error": last_error, "attempts": attempts}


def check_all(timeout: int = 15) -> dict:
    """Reachability for every source, keyed by source name."""
    return {source: check_source(source, timeout=timeout) for source in URLS}
