import re
from collections import defaultdict

SQLI_RE = re.compile(
    r"(\bunion\b.{0,40}\bselect\b)|(\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)|"
    r"(\bselect\b.{0,40}\bfrom\b)|(\bdrop\b\s+\btable\b)|(--\s*$)|(;\s*--)|"
    r"(\bsleep\(\d+\))|(\bbenchmark\()|(\bxp_cmdshell\b)|(\binformation_schema\b)|"
    r"(\bor\b\s+1\s*=\s*1)|('\s*or\s*')",
    re.IGNORECASE,
)

XSS_RE = re.compile(
    r"(<script\b)|(javascript:)|(onerror\s*=)|(onload\s*=)|(%3cscript)|(<img\s+src=)|(document\.cookie)",
    re.IGNORECASE,
)

PATH_TRAVERSAL_RE = re.compile(
    r"(\.\./)|(\.\.%2f)|(%2e%2e%2f)|(/etc/passwd)|(/windows/system32)|(\.\.\\)",
    re.IGNORECASE,
)

CMD_INJECTION_RE = re.compile(
    r"(;\s*cat\s)|(\|\s*id\b)|(`id`)|(\$\(.*\))|(wget\s+http)|(curl\s+http)|(/bin/(ba)?sh)",
    re.IGNORECASE,
)

SENSITIVE_PATH_RE = re.compile(
    r"(\.env\b)|(\.git/config)|(wp-admin)|(wp-login)|(phpmyadmin)|(\.ssh/)|"
    r"(config\.php)|(backup\.sql)|(\.htaccess)|(\.aws/credentials)|(id_rsa)",
    re.IGNORECASE,
)

SCANNER_UA_RE = re.compile(
    r"(sqlmap)|(nikto)|(nmap)|(masscan)|(dirbuster)|(gobuster)|(acunetix)|"
    r"(nessus)|(w3af)|(zgrab)|(python-urllib)|(havij)",
    re.IGNORECASE,
)

LOGIN_PATH_RE = re.compile(r"(login|signin|wp-login|admin|auth)", re.IGNORECASE)

# --- Extended attack-pattern signatures ---
# These check path + referrer + user-agent (not just path + referrer like the
# original six) because several of them are classically delivered through
# headers rather than the URL — Log4Shell via User-Agent being the canonical
# example.

SSRF_RE = re.compile(
    r"(169\.254\.169\.254)|(metadata\.google\.internal)|"
    r"(=\s*https?%3a%2f%2f(127\.0\.0\.1|localhost|0\.0\.0\.0))|"
    r"(=\s*https?://(127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]))",
    re.IGNORECASE,
)

SSTI_RE = re.compile(
    r"(\{\{.{0,30}(7\s*\*\s*7|config|self|request|class|lipsum).{0,30}\}\})|"
    r"(\$\{.{0,30}(7\s*\*\s*7|class)\})|(<%=.{0,30}%>)|(#\{.{0,30}7\s*\*\s*7.{0,30}\})",
    re.IGNORECASE,
)

LFI_RFI_RE = re.compile(
    r"(php://(filter|input|data))|(data://text)|(expect://)|(zip://)|"
    r"([?&](page|file|include|template|doc|document)=https?(://|%3a%2f%2f))",
    re.IGNORECASE,
)

LOG4SHELL_RE = re.compile(
    r"(\$\{jndi:(ldap|ldaps|rmi|dns|iiop|corba|nis|nds)://)|(\$\{\$\{)|(\$\{lower:j\})",
    re.IGNORECASE,
)

NOSQL_INJECTION_RE = re.compile(
    r"(\$where\b)|(\[\$ne\])|(\[\$gt\])|(\[\$lt\])|(\[\$regex\])|"
    r"(\{\s*\$ne\s*:)|(\{\s*\$gt\s*:)|(\{\s*\$regex\s*:)",
    re.IGNORECASE,
)

LDAP_INJECTION_RE = re.compile(
    r"(\*\)\(.{0,20}=\*)|(\)\(\|\()|(\*\)\(uid=\*)|(\*\)\(objectclass=\*)",
    re.IGNORECASE,
)

OPEN_REDIRECT_RE = re.compile(
    r"[?&](redirect|redirect_uri|redirect_url|return|return_url|returnto|"
    r"next|dest|destination|continue)="
    r"(https?%3a%2f%2f|https?://|%2f%2f|//)",
    re.IGNORECASE,
)

CRLF_INJECTION_RE = re.compile(
    r"(%0d%0a)|(%250d%250a)|(\r\n\S)",
    re.IGNORECASE,
)

SEVERITY_DEFAULTS = {
    "SQL Injection Attempt": "Critical",
    "Cross-Site Scripting (XSS) Attempt": "High",
    "Path Traversal Attempt": "High",
    "Command Injection Attempt": "Critical",
    "Sensitive File / Admin Path Probing": "Medium",
    "Known Scanner Tool Detected": "Medium",
    "Directory / Vulnerability Scanning": "Medium",
    "Possible Brute Force Login Attempts": "High",
    "High-Volume Request Burst (Possible DoS)": "Medium",
    "Suspicious HTTP Method": "Low",
    "Elevated Server Error Rate": "Low",
    "Server-Side Request Forgery (SSRF) Attempt": "Critical",
    "Server-Side Template Injection (SSTI) Attempt": "Critical",
    "Local/Remote File Inclusion Attempt": "High",
    "Log4Shell / JNDI Injection Attempt": "Critical",
    "NoSQL Injection Attempt": "High",
    "LDAP Injection Attempt": "High",
    "Open Redirect Attempt": "Low",
    "CRLF Injection / Response Splitting Attempt": "Medium",
}


def _new_bucket():
    return {
        "count": 0,
        "first_seen": None,
        "last_seen": None,
        "sample_lines": [],
        "ips": set(),
    }


def _record(buckets, finding_type, ip, timestamp, raw_line):
    key = (finding_type, ip or "unknown")
    b = buckets[key]
    b["count"] += 1
    _touch_span(b, timestamp)
    if len(b["sample_lines"]) < 5:
        b["sample_lines"].append(raw_line)
    if ip:
        b["ips"].add(ip)


def _touch_span(span, timestamp):
    """Extend a first_seen/last_seen span with a newly observed timestamp.

    Log entries are assumed to already be in chronological (file) order, so
    the first non-empty timestamp seen becomes first_seen and the most
    recent one processed becomes last_seen.
    """
    if not timestamp:
        return
    if span["first_seen"] is None:
        span["first_seen"] = timestamp
    span["last_seen"] = timestamp


def detect(entries):
    """Run rule-based detection over parsed log entries.

    Returns a list of aggregated finding dicts, ready to hand to the AI
    analyzer for severity/summary/solution enrichment.
    """
    buckets = defaultdict(_new_bucket)

    ip_paths_404 = defaultdict(set)
    ip_404_span = defaultdict(lambda: {"first_seen": None, "last_seen": None})
    ip_auth_failures = defaultdict(int)
    ip_auth_span = defaultdict(lambda: {"first_seen": None, "last_seen": None})
    ip_total_requests = defaultdict(int)
    ip_request_span = defaultdict(lambda: {"first_seen": None, "last_seen": None})
    status_5xx_count = 0
    error_span = {"first_seen": None, "last_seen": None}
    total_entries = len(entries) or 1

    for e in entries:
        haystack = f"{e['path']} {e.get('referrer', '')}"
        # Broader haystack for attacks classically delivered via headers
        # (e.g. Log4Shell via User-Agent) rather than just the URL.
        header_haystack = f"{haystack} {e.get('user_agent', '')}"
        ip = e.get("ip")
        ts = e.get("timestamp")
        raw = e.get("raw", "")

        if SQLI_RE.search(haystack):
            _record(buckets, "SQL Injection Attempt", ip, ts, raw)
        if XSS_RE.search(haystack):
            _record(buckets, "Cross-Site Scripting (XSS) Attempt", ip, ts, raw)
        if PATH_TRAVERSAL_RE.search(haystack):
            _record(buckets, "Path Traversal Attempt", ip, ts, raw)
        if CMD_INJECTION_RE.search(haystack):
            _record(buckets, "Command Injection Attempt", ip, ts, raw)
        if SENSITIVE_PATH_RE.search(e["path"]):
            _record(buckets, "Sensitive File / Admin Path Probing", ip, ts, raw)
        if SCANNER_UA_RE.search(e.get("user_agent", "")):
            _record(buckets, "Known Scanner Tool Detected", ip, ts, raw)
        if e.get("method") in ("TRACE", "CONNECT"):
            _record(buckets, "Suspicious HTTP Method", ip, ts, raw)
        if SSRF_RE.search(header_haystack):
            _record(buckets, "Server-Side Request Forgery (SSRF) Attempt", ip, ts, raw)
        if SSTI_RE.search(header_haystack):
            _record(buckets, "Server-Side Template Injection (SSTI) Attempt", ip, ts, raw)
        if LFI_RFI_RE.search(header_haystack):
            _record(buckets, "Local/Remote File Inclusion Attempt", ip, ts, raw)
        if LOG4SHELL_RE.search(header_haystack):
            _record(buckets, "Log4Shell / JNDI Injection Attempt", ip, ts, raw)
        if NOSQL_INJECTION_RE.search(header_haystack):
            _record(buckets, "NoSQL Injection Attempt", ip, ts, raw)
        if LDAP_INJECTION_RE.search(header_haystack):
            _record(buckets, "LDAP Injection Attempt", ip, ts, raw)
        if OPEN_REDIRECT_RE.search(e["path"]):
            _record(buckets, "Open Redirect Attempt", ip, ts, raw)
        if CRLF_INJECTION_RE.search(e["path"]):
            _record(buckets, "CRLF Injection / Response Splitting Attempt", ip, ts, raw)

        if ip:
            ip_total_requests[ip] += 1
            _touch_span(ip_request_span[ip], ts)

        status = e.get("status")
        if status == 404 and ip:
            ip_paths_404[ip].add(e["path"])
            _touch_span(ip_404_span[ip], ts)
        if status in (401, 403) and ip and LOGIN_PATH_RE.search(e["path"]):
            ip_auth_failures[ip] += 1
            _touch_span(ip_auth_span[ip], ts)
        if status and status >= 500:
            status_5xx_count += 1
            _touch_span(error_span, ts)

    # Directory / vulnerability scanning: many distinct 404 paths from one IP
    for ip, paths in ip_paths_404.items():
        if len(paths) >= 15:
            b = buckets[("Directory / Vulnerability Scanning", ip)]
            b["count"] = len(paths)
            b["ips"] = {ip}
            b["sample_lines"] = list(paths)[:5]
            b["first_seen"] = ip_404_span[ip]["first_seen"]
            b["last_seen"] = ip_404_span[ip]["last_seen"]

    # Brute force: many auth failures on login-like paths from one IP
    for ip, fails in ip_auth_failures.items():
        if fails >= 10:
            b = buckets[("Possible Brute Force Login Attempts", ip)]
            b["count"] = fails
            b["ips"] = {ip}
            if not b["sample_lines"]:
                b["sample_lines"] = [f"{fails} failed auth requests from {ip}"]
            b["first_seen"] = ip_auth_span[ip]["first_seen"]
            b["last_seen"] = ip_auth_span[ip]["last_seen"]

    # High-volume burst: single IP responsible for a large share of traffic
    for ip, count in ip_total_requests.items():
        if count >= 300 or count / total_entries >= 0.3:
            b = buckets[("High-Volume Request Burst (Possible DoS)", ip)]
            b["count"] = count
            b["ips"] = {ip}
            if not b["sample_lines"]:
                b["sample_lines"] = [f"{count} requests from {ip} ({count / total_entries:.0%} of traffic)"]
            b["first_seen"] = ip_request_span[ip]["first_seen"]
            b["last_seen"] = ip_request_span[ip]["last_seen"]

    if status_5xx_count and status_5xx_count / total_entries >= 0.1:
        b = buckets[("Elevated Server Error Rate", None)]
        b["count"] = status_5xx_count
        if not b["sample_lines"]:
            b["sample_lines"] = [f"{status_5xx_count} 5xx responses out of {total_entries} requests"]
        b["first_seen"] = error_span["first_seen"]
        b["last_seen"] = error_span["last_seen"]

    findings = []
    for (finding_type, ip), b in buckets.items():
        if b["count"] == 0:
            continue
        findings.append({
            "finding_type": finding_type,
            "source_ip": ip,
            "match_count": b["count"],
            "first_seen": b["first_seen"],
            "last_seen": b["last_seen"],
            "sample_lines": b["sample_lines"],
            "default_severity": SEVERITY_DEFAULTS.get(finding_type, "Info"),
        })

    findings.sort(key=lambda f: f["match_count"], reverse=True)
    return findings
