"""Web attacks, seen in the log of the proxy in front of Juice Shop (web-sensor/).

Each request gets "signs": things that are wrong with that one request. The rules turn signs
into incidents. No rule looks at the exercise run ID: it only labels an incident afterwards,
so an attack without it is found just the same.

Not visible here: attacks that stay in the browser (DOM XSS sends nothing to the server) and
weak settings such as missing headers, which are a property of the server and not an attack.
"""
import ipaddress
import json
import re
from datetime import timedelta
from pathlib import Path
from urllib.parse import unquote_plus, urlsplit

RUN_ID = re.compile(r"RUN-\d{4}-\d{3}")
SQL = re.compile(r"'\s*(or|and)[\s('\"]|'\s*(--|;|/\*)|\bunion\s+(all\s+)?select\b|\bor\s+\d+\s*=\s*\d+", re.I)
NOSQL = re.compile(r"[\[{\"'\s]\$(gt|gte|lt|lte|ne|in|nin|where|regex|exists)\b", re.I)
XSS = re.compile(r"<\s*(script|iframe|svg)\b|<[^>]+\bon\w+\s*=|javascript:", re.I)
TRAVERSAL = re.compile(r"\.\.[/\\]|\x00|/etc/(passwd|shadow)|/proc/self|^/[^/?]+//")
CODE = re.compile(r"js/function|require\s*\(|child_process|\beval\s*\(")

# sign: (MITRE technique, name, severity, weaknesses (CWE), what happened)
RULES = {
    "sql": ("T1190", "SQL injection", "high", ["CWE-89"], "sent database commands inside normal input"),
    "nosql": ("T1190", "NoSQL injection", "high", ["CWE-943"], "sent database operators inside normal input"),
    "xss": ("T1059.007", "Cross-site scripting", "high", ["CWE-79"], "sent script code inside normal input"),
    "traversal": ("T1083", "Path traversal", "high", ["CWE-22"], "asked for files outside the public folder"),
    "code": ("T1059", "Code injection", "critical", ["CWE-78"], "hid program code inside an order"),
    "ssrf": ("T1090", "Server-side request forgery", "high", ["CWE-918"],
             "told the server to open an internal address"),
    "unsigned_token": ("T1548", "Forged login token", "critical", ["CWE-347"], "used a login token without a signature"),
    "admin_signup": ("T1068", "Sign-up as administrator", "critical", ["CWE-915"],
                     "asked for the admin role while signing up"),
    "user_list": ("T1068", "User list read without admin role", "high", ["CWE-269"],
                  "asked for the list of all users from a normal account"),
    "price": ("T1565", "Price manipulation", "high", ["CWE-840"], "sent its own price for a product"),
    "open_order": ("T1078", "Order read without login", "medium", ["CWE-639"], "read an order without logging in"),
    "other_site": ("T1189", "Request from another site", "medium", ["CWE-942", "CWE-352"],
                   "sent requests that came from a page of another site"),
    "cookie_only": ("T1189", "Cross-site request forgery", "medium", ["CWE-352"],
                    "changed data with only a cookie, as a hostile page would"),
    "redirect": ("T1204", "Open redirect", "medium", ["CWE-601"], "tried to redirect visitors to a site that is not allowed"),
}


def decoded(value):
    """Attackers encode twice (%252f) to pass simple filters, so decode until nothing changes."""
    for _ in range(3):
        plain = unquote_plus(value)
        if plain == value:
            break
        value = plain
    return value


def is_internal(url):
    host = (urlsplit(url).hostname or "").lower()
    try:
        address = ipaddress.ip_address(host)
        return address.is_private or address.is_loopback or address.is_link_local
    except ValueError:
        return bool(host) and ("." not in host or host.endswith((".internal", ".local", ".localhost")))


def signs_of(web):
    """Everything suspicious about one request."""
    method, status = web["method"], web["status"]
    raw_path, _, raw_query = web["uri"].partition("?")
    path, query = decoded(raw_path), decoded(raw_query)
    values, found = [query, path, web.get("email", "")], set()
    if any(SQL.search(v) for v in values):
        found.add("sql")
    if any(NOSQL.search(v) for v in values):
        found.add("nosql")
    if any(XSS.search(v) for v in values):
        found.add("xss")
    if TRAVERSAL.search(path) or "../" in query:
        found.add("traversal")
    if CODE.search(web.get("order", "")):
        found.add("code")
    if web.get("url") and is_internal(web["url"]):
        found.add("ssrf")
    if web.get("token_alg", "").lower() == "none":
        found.add("unsigned_token")
    clean = path.rstrip("/").lower()
    if clean == "/api/users":
        if method == "POST" and web.get("role", "").lower() == "admin":
            found.add("admin_signup")
        # An unsigned token can claim any role, so its role says nothing.
        if method == "GET" and web.get("token_role", "") not in ("admin", "") and "unsigned_token" not in found:
            found.add("user_list")
    if clean == "/api/basketitems" and method == "POST" and "price" in web.get("fields", []):
        found.add("price")
    if clean.startswith("/rest/track-order/") and status == 200 and not web.get("session"):
        found.add("open_order")
    origin = web.get("origin", "")
    if origin.startswith("http") and urlsplit(origin).netloc.lower() != web.get("host", "").lower():
        found.add("other_site")
    if method in ("POST", "PUT", "DELETE") and clean.startswith(("/api/", "/rest/")) and web.get("auth") == "cookie":
        found.add("cookie_only")
    if clean == "/redirect" and (status == 406 or "@" in urlsplit(query.partition("to=")[2]).netloc):
        found.add("redirect")
    return sorted(found)


def from_web(alert):
    """One line of the web sensor as the fields of an Event."""
    from .normalizer import clean_ip                    # here, because the normalizer imports this module
    web = alert["web"]
    path, _, query = web["uri"].partition("?")
    signs = signs_of(web)
    run_id = web.get("run_id", "")
    detail = {"method": web["method"], "path": decoded(path), "query": decoded(query), "status": int(web["status"]),
              "session": web.get("session", ""), "signs": signs, "email": web.get("email", ""),
              "run_id": run_id if RUN_ID.fullmatch(run_id) else ""}
    fields = dict(action="web_request", src_ip=clean_ip(web.get("src_ip")), detail=detail)
    if web["method"] == "POST" and path.rstrip("/") == "/rest/user/login" and not signs and web.get("email"):
        # A normal login try, so the password rules of the other machines work here too.
        fields.update(action="login", user=web["email"].strip().lower(),
                      outcome="success" if detail["status"] == 200 else "failure")
    return fields


def example(event):
    d = event.detail
    extra = f" email={d['email']}" if d["email"] and {"sql", "nosql", "xss"} & set(d["signs"]) else ""
    return f"{d['method']} {d['path']}{'?' + d['query'] if d['query'] else ''}{extra} -> {d['status']}"[:240]


def web_incident(rule, events, text, weaknesses, severity=None):
    from .detector import build, make_id
    technique, name, normal_severity = rule
    first = events[0]
    accepted = sum(e.detail["status"] < 400 for e in events)
    source = first.src_ip or "An unknown address"
    count = f"{len(events)} request" + ("s" if len(events) > 1 else "")
    reasons = [f"{source} {text} ({count}).",
               f"The server accepted {accepted} of them." if accepted else "The server refused all of them."]
    incident = build(technique, name, severity or normal_severity, events, reasons,
                     {"requests": len(events), "accepted": accepted, "weaknesses": weaknesses,
                      "examples": list(dict.fromkeys(map(example, events)))[:3]},
                     [f"ip:{first.src_ip}"] if first.src_ip else [], host=first.host, src_ip=first.src_ip)
    # Two different attacks can use the same technique, so the name is part of the ID.
    incident.incident_id = make_id("INC", name, first.host, first.src_ip, first.event_id)
    return incident


def web_attacks(events, cfg):
    from .detector import find_bursts, group_by
    minutes, incidents = cfg["web"]["window_minutes"], []
    requests = [e for e in events if e.vendor == "web"]
    # The run ID only keeps two exercises apart. Without one, everything is a single group.
    for group in group_by(requests, lambda e: (e.host, e.src_ip, e.detail["run_id"])).values():
        for sign, (technique, name, severity, weaknesses, text) in RULES.items():
            for burst in find_bursts([e for e in group if sign in e.detail["signs"]], minutes, lambda b: True):
                weak, level = list(weaknesses), severity
                if sign == "sql":
                    if any(e.detail["status"] >= 500 for e in burst):
                        weak.append("CWE-209")          # the attack made the server show an internal error
                    if any(e.detail["status"] == 200 and e.detail["path"].endswith("/user/login") for e in burst):
                        level = "critical"              # logged in without a password
                incidents.append(web_incident((technique, name, level), burst, text, weak))
        incidents += other_baskets(group, minutes) + repeated_checkout(group, cfg)
    return incidents


def other_baskets(group, minutes):
    """A customer has one basket. One session that reads several is reading those of others."""
    from .detector import find_bursts, group_by
    reads = [e for e in group if e.detail["method"] == "GET" and e.detail["session"] and e.detail["status"] == 200
             and re.fullmatch(r"/rest/basket/\d+", e.detail["path"])]
    found = []
    for by_session in group_by(reads, lambda e: e.detail["session"]).values():
        for burst in find_bursts(by_session, minutes, lambda b: len({e.detail["path"] for e in b}) > 1):
            baskets = len({e.detail["path"] for e in burst})
            found.append(web_incident(("T1078", "Baskets of other customers read", "high"), burst,
                                      f"read {baskets} different baskets in one session", ["CWE-639"]))
    return found


def repeated_checkout(group, cfg):
    """The same basket paid several times at once: a race against the check that empties it."""
    from .detector import group_by
    rule, found = cfg["rules"]["checkout_race"], []
    tries = [e for e in group if e.detail["method"] == "POST" and re.fullmatch(r"/rest/basket/\d+/checkout", e.detail["path"])]
    for by_basket in group_by(tries, lambda e: e.detail["path"]).values():
        first = [e for e in by_basket if e.time - by_basket[0].time <= timedelta(seconds=rule["window_seconds"])]
        if len(first) >= rule["min_checkouts"]:
            found.append(web_incident(("T1499", "Repeated checkout", "high"), first,
                                      "checked out the same basket several times at once", ["CWE-362"]))
    return found


class WebLog:
    """Follows the log file of the sensor. Each read returns only the new, complete lines."""

    def __init__(self, path):
        self.path, self.offset, self.broken = Path(path), 0, 0

    def read(self):
        try:
            size = self.path.stat().st_size
        except OSError:
            return []                                    # the sensor has not written anything yet
        if size < self.offset:
            self.offset = 0                              # the file was replaced
        with self.path.open("rb") as file:
            file.seek(self.offset)
            data = file.read()
        complete = data[:data.rfind(b"\n") + 1]          # the last line may still be half written
        self.offset += len(complete)
        alerts = []
        for line in complete.splitlines():
            try:
                alerts.append(json.loads(line.decode("utf-8", "replace")))
            except ValueError:
                self.broken += 1
        return alerts
