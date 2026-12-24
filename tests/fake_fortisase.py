"""A synthetic FortiSASE API for the offline tests.

The real test answers come from a live tenant, so they cannot live in a public
repo: every payload here is made up (example.test hosts, example.com users and groups),
with the shapes a real tenant returns - the {"code": 200, "data": ...} envelope,
single-object reads returning a one-element list, 404s inside an HTTP 200 with
{"code": 404, "error": {...}}.

Usage: patch the connector module's ``requests`` with ``FakeRequests()`` and
give it routes; the ``capture`` list collects one record per REST call.
"""
import json as _json
from urllib.parse import quote as _quote


class FakeResponse:
    def __init__(self, body, status_code=200):
        self._body = body
        self.status_code = status_code
        self.text = _json.dumps(body) if body != {} else (
            "{}" if status_code in (200, 201, 204) else "")

    def json(self):
        if self._body == {}:
            return {}
        return _json.loads(self.text)

    @property
    def reason(self):
        return {200: "OK", 201: "Created", 204: "No Content"}.get(self.status_code, "Error")


def _envelope(data):
    return {"code": 200, "data": data}


def _not_found(name):
    return {"code": 404, "error": {
        "code": 404, "message": f"Resource Not Found: {name}",
        "stack": None, "type": "ResourceNotFoundError"}}


# Synthetic objects (example.test hosts / example.com users: never a real tenant, user or host)
SERVICES = [{"primaryKey": "HTTP", "protocol": "TCP", "category": "General",
             "tcpPortrange": [{"destination": {"low": 80, "high": 80}}]},
            {"primaryKey": "HTTPS", "protocol": "TCP", "category": "General",
             "tcpPortrange": [{"destination": {"low": 443, "high": 443}}]}]

HOSTS = [{"primaryKey": "hq-servers", "type": "ipmask", "location": "internal",
          "subnet": "10.0.0.0/24", "$meta": {"inUse": False, "static": False}},
         {"primaryKey": "dmz-servers", "type": "fqdn", "location": "external",
          "fqdn": "dmz.example.test", "$meta": {"inUse": True, "static": False}}]

HOST_GROUPS = [{"primaryKey": "branch-blocklist", "members": [
                    {"primaryKey": "hq-servers", "datasource": "network/hosts"},
                    {"primaryKey": "dmz-servers", "datasource": "network/hosts"}]},
               {"primaryKey": "empty-group", "members": []}]

LOCAL_CATEGORIES = [{"primaryKey": "allowed-sites", "urls": ["https://a.example.test"],
                     "threatWeight": "low",
                     "$meta": {"modified": 1700000000000, "created": 1700000000000,
                                "inDeployment": "No"}}]

USERS = [{"primaryKey": "analyst@example.com", "authType": "password",
          "status": "enable", "email": "analyst@example.com",
          "$meta": {"directoryServer": []}},
         {"primaryKey": "contractor@example.com", "authType": "password",
          "status": "disable", "email": "contractor@example.com",
          "$meta": {"directoryServer": []}}]

USER_GROUPS = [{"primaryKey": "soc-team", "localUsers": [{"primaryKey": "analyst@example.com"}],
                "remoteGroups": []}]

ENDPOINTS = {"endpoints": [
    {"deviceId": 101, "host": "laptop-one", "osVersion": "Windows 11", "fctVersion": "7.4.7",
     "isManaged": True, "isQuarantined": 0, "lastSeen": "2026-12-17T00:51:25",
     "ipAddr": "203.0.113.10", "name": "Laptop One", "sn": "FCT100"},
    {"deviceId": 102, "host": "laptop-two", "osVersion": "macOS 15", "fctVersion": "7.4.7",
     "isManaged": True, "isQuarantined": 0, "lastSeen": "2026-12-17T00:51:25",
     "ipAddr": "203.0.113.11", "name": "Laptop Two", "sn": "FCT102"}]}

SINGLE_ENDPOINT = {"deviceId": 101, "uid": "0101", "host": "laptop-one", "osVersion": "Windows 11",
                   "fctVersion": "7.4.7", "isManaged": True, "isQuarantined": 0,
                   "lastSeen": "2026-12-17T00:51:25", "ipAddr": "203.0.113.10"}

SOFTWARE = {"software": [{"name": "Zoom", "version": "6.0", "publisher": "Zoom",
                          "installDate": "2025-05-04"}]}

UID_TAGS = {"uidTagLists": {
    "0101": {"members": [{"tagUid": "22222222-2222-4222-8222-222222222222",
                          "tagName": "corporate", "tagProperties": {"type": "zero_trust"}}]}}}

VULNERABILITIES = [
    {"vulnerabilityId": 9001, "title": "Example library CVE-2020-0001", "severity": "Critical",
     "category": "Applications", "patchStatus": 0, "cvss": 9.8, "cveList": ["CVE-2020-0001"]},
    {"vulnerabilityId": 9002, "title": "Example browser CVE-2020-0002", "severity": "High",
     "category": "Browsers", "patchStatus": 0, "cvss": 7.5, "cveList": ["CVE-2020-0002"]}]

VULNERABLE_ENDPOINTS = [
    {"host": "laptop-one", "username": "analyst@example.com", "osVersion": "Windows 11",
     "lastSeen": "2026-12-17T00:51:25", "scanTime": "2050-01-01T00:00:00",
     "detectedPaths": ["C:/tools/a.dll"], "uid": "FCT100"}]

SESSIONS = [{"region": "dfw-g2", "regionLabel": "Dallas", "data": []},
            {"region": "mia-f3", "regionLabel": "Miami",
             "data": [{"user": "analyst@example.com", "remoteHost": "203.0.113.9",
                       "duration": 3600, "lastestLoginTime": "2026-12-17T00:00:00"}]}]

TRAFFIC_HISTORY = {"datasets": [{"name": "Receive:Dallas:Outbound", "region": "dfw-g2",
                                 "regionLabel": "Dallas", "data": [1, 2, 3]}]}

SERVICE_CONNECTIONS = [{"id": "3f2b9420-1111-4222-8333-444444444444",
                         "name": "lab-hub", "configState": "active"}]


class FakeRequests:
    """``requests`` stand-in: routes (method, path) -> body, plus capture."""

    def __init__(self):
        self.routes = {}
        self.capture = []

    def add(self, method, path, body, status_code=200):
        self.routes[(method, path)] = (body, status_code)

    # requests.post / requests.request ------------------------------------------------
    def post(self, url, data=None, headers=None, verify=None, timeout=None):
        return self.request("POST", url, headers=headers, verify=verify, data=data)

    def request(self, method, url, headers=None, verify=None, data=None, params=None):
        record = {"method": method, "url": url, "query": dict(params) if params else {},
                  "data": _json.loads(data) if data else None}
        self.capture.append(record)
        key = (method, url.split("?")[0])
        body, status_code = self.routes.get(key, (_not_found(url), 200))
        return FakeResponse(body, status_code)


def default_routes(fake):
    """The synthetic tenant: every documented read, keyed by exact path."""
    portal = "https://portal.prod.fortisase.com"

    def g(path, data):
        fake.add("GET", portal + path, _envelope(data))

    fake.add("POST", "https://customerapiauth.fortinet.com/api/v1/oauth/token/",
             {"access_token": "synthetic-token"})

    # services
    g("/resource-api/v2/security/services", SERVICES)
    fake.add("POST", portal + "/resource-api/v2/security/services", {"code": 200, "data": {}})
    g("/resource-api/v2/security/services/HTTP", [SERVICES[0]])
    g("/resource-api/v2/security/service-groups",
      [{"primaryKey": "web", "members": [{"primaryKey": "HTTP"}]}])
    g("/resource-api/v2/security/service-categories", [{"primaryKey": "General"}])

    # hosts and groups
    g("/resource-api/v2/network/hosts", HOSTS)
    g("/resource-api/v2/network/hosts/hq-servers", [HOSTS[0]])
    g("/resource-api/v2/network/host-groups", HOST_GROUPS)
    for group in HOST_GROUPS:
        gname = _quote(group["primaryKey"], safe="")
        g(f"/resource-api/v2/network/host-groups/{gname}", [group])
        fake.add("PUT", portal + f"/resource-api/v2/network/host-groups/{gname}",
                 {"code": 200, "data": {}})
        fake.add("DELETE", portal + f"/resource-api/v2/network/host-groups/{gname}",
                 {"code": 200, "data": {}})

    # web filter and DNS
    g("/resource-api/v2/security/fortiguard-categories",
      [{"id": 26, "shortName": "Web-based email", "group": "Security Risk", "rating": 1}])
    g("/resource-api/v2/security/fortiguard-local-categories", LOCAL_CATEGORIES)
    for cat in LOCAL_CATEGORIES:
        cname = _quote(cat["primaryKey"], safe="")
        g(f"/resource-api/v2/security/fortiguard-local-categories/{cname}", [cat])
        fake.add("PUT", portal + f"/resource-api/v2/security/fortiguard-local-categories/{cname}",
                 {"code": 200, "data": {}})
        fake.add("DELETE", portal +
                 f"/resource-api/v2/security/fortiguard-local-categories/{cname}",
                 {"code": 200, "data": {}})
    g("/resource-api/v2/network/dns-rules",
      [{"name": "internal-ad", "domain": "corp.example.test", "server": "10.0.0.10",
        "status": "enable"}])

    g("/resource-api/v2/auth/users", USERS)
    for user in USERS:
        qname = _quote(user["primaryKey"], safe="")
        g(f"/resource-api/v2/auth/users/{qname}", [user])
        fake.add("PUT", portal + f"/resource-api/v2/auth/users/{qname}",
                 {"code": 200, "data": {}})
        fake.add("DELETE", portal + f"/resource-api/v2/auth/users/{qname}",
                 {"code": 200, "data": {}})
    fake.add("POST", portal + "/resource-api/v2/auth/users", {"code": 200, "data": {}})
    g("/resource-api/v2/auth/user-groups", USER_GROUPS)
    g(f"/resource-api/v2/auth/user-groups/soc-team", [USER_GROUPS[0]])

    # policies
    for slug in ("internal-policies", "internal-proxy-policies", "internal-reverse-policies",
                 "outbound-policies", "outbound-proxy-policies",
                 "endpoint-to-endpoint-policies"):
        g(f"/resource-api/v2/security/{slug}",
          [{"primaryKey": "default-policy", "action": "deny", "enabled": True,
            "destinations": [{"primaryKey": "all"}], "logTraffic": "enable"}])
    g("/resource-api/v2/endpoint/policies",
      [{"endpointPolicyName": "standard-endpoint"}])
    g("/resource-api/v2/endpoint/ztna-tag-rules",
      [{"name": "corporate-only", "tags": ["corporate"], "emsTags": []}])

    # monitor-api
    g("/monitor-api/v1/endpoints/details", ENDPOINTS)
    g("/monitor-api/v1/endpoints/details/101", SINGLE_ENDPOINT)
    g("/monitor-api/v1/endpoints/software-on-endpoint/101", SOFTWARE)
    g("/monitor-api/v1/endpoints/uid-tags", UID_TAGS)
    g("/monitor-api/v1/endpoints/vulnerabilities", VULNERABILITIES)
    g("/monitor-api/v1/endpoints/vulnerabilities/9001/endpoints", VULNERABLE_ENDPOINTS)
    g("/monitor-api/v1/user/vpn/sessions", SESSIONS)
    g("/monitor-api/v1/user/swg/sessions", SESSIONS)
    fake.add("POST", portal + "/monitor-api/v1/user/vpn/sessions/deauth",
             {"code": 200, "data": {"usernames": {"analyst@example.com": "success"}}})
    fake.add("POST", portal + "/monitor-api/v1/user/swg/sessions/deauth",
             {"code": 200, "data": {"usernames": {"analyst@example.com": "success"}}})
    fake.add("POST", portal + "/monitor-api/v1/endpoints/quarantine", {"code": 200})
    fake.add("POST", portal + "/monitor-api/v1/endpoints/unquarantine", {"code": 200})
    g("/monitor-api/v1/traffic-history", TRAFFIC_HISTORY)

    # secure private access
    g("/resource-api/v1/private-access/network-configuration",
      {"bgpDesign": "primary-secondary", "systemStatus": "configured"})
    g("/resource-api/v1/private-access/service-connections", SERVICE_CONNECTIONS)
    g("/resource-api/v1/private-access/service-connections/"
      "3f2b9420-1111-4222-8333-444444444444", [SERVICE_CONNECTIONS[0]])
    return portal


CONFIG = {
    "auth_method": "Token",
    "token": "Bearer synthetic-token",
    "server": "https://portal.prod.fortisase.com",
    "verify_ssl": True,
}
