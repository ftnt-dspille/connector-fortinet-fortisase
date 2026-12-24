"""
Copyright start
MIT License
Copyright (c) 2024 Fortinet Inc
Copyright end
"""

"""Offline tests for the FortiSASE connector operations.

Every request goes to the synthetic FortiSASE in fake_fortisase.py (monkeypatched
over the connector's ``requests``), so these run anywhere - no tenant, no
credentials. They pin two things per operation: the exact endpoint the
operation calls, and the envelope/payload behavior callers depend on (the
read-modify-write helpers, the list coercions, the URL quoting of operator
input, the monitor-api quirks that are easy to get wrong).
"""
import json
import importlib

import pytest

import tests.fake_fortisase as fake_fortisase

# the connector package name carries a dash: importlib handles what the
# import statement syntax cannot (same approach as test_fortisase_connector)
_ops = importlib.import_module('fortinet-fortisase.operations')
_auth_mod = importlib.import_module('fortinet-fortisase.fortisase_api_auth')
from connectors.core.connector import ConnectorError  # the conftest stub


@pytest.fixture
def fake(monkeypatch):
    fake = fake_fortisase.FakeRequests()
    fake_fortisase.default_routes(fake)
    monkeypatch.setattr(_auth_mod, "requests", fake)
    return fake


CONFIG = fake_fortisase.CONFIG
PORTAL = fake_fortisase.CONFIG["server"]

# bind the operations under test into this module
for _name in (
    "add_hosts_to_host_group", "add_urls_to_fortiguard_local_category",
    "create_service", "create_user", "create_to_hub_policy", "create_from_hub_policy",
    "deauth_swg_sessions", "deauth_vpn_sessions", "delete_user",
    "disable_user", "enable_user", "generic_api_call", "get_dns_rules",
    "get_endpoint", "get_endpoint_software", "get_endpoint_to_endpoint_policies",
    "get_endpoint_uid_tags", "get_endpoints", "get_endpoint_policies",
    "get_fortiguard_categories", "get_fortiguard_local_category", "get_host",
    "get_hosts",
    "get_host_group", "get_host_group_options", "get_host_groups",
    "get_host_options", "get_internal_policies", "get_internal_proxy_policies",
    "get_internal_reverse_policies", "get_local_category_options",
    "get_outbound_policies", "get_outbound_proxy_policies", "get_service",
    "get_service_categories", "get_service_groups", "get_service_options",
    "get_services", "get_spa_network_configuration", "get_spa_service_connection",
    "get_spa_service_connections", "get_swg_sessions", "get_traffic_history",
    "get_user_group", "get_user_group_options", "get_user_groups", "get_users",
    "get_user_options", "get_vpn_sessions", "get_vulnerabilities",
    "get_vulnerable_endpoints", "get_ztna_tag_rules", "quarantine_endpoints",
    "remove_hosts_from_host_group", "remove_urls_from_fortiguard_local_category",
    "unquarantine_endpoints", "update_fortiguard_local_category",
):
    globals()[_name] = getattr(_ops, _name)


# --- reads: every operation goes to its documented endpoint -----------------

def test_reads_hit_documented_endpoints(fake):
    cases = [
        (get_services, {}, "GET", "/resource-api/v2/security/services"),
        (get_service, {"service_name": "HTTP"}, "GET", "/resource-api/v2/security/services/HTTP"),
        (get_service_groups, {}, "GET", "/resource-api/v2/security/service-groups"),
        (get_service_categories, {}, "GET", "/resource-api/v2/security/service-categories"),
        (get_hosts, {}, "GET", "/resource-api/v2/network/hosts"),
        (get_host_groups, {}, "GET", "/resource-api/v2/network/host-groups"),
        (get_host_group, {"host_group": "branch-blocklist"}, "GET",
         "/resource-api/v2/network/host-groups/branch-blocklist"),
        (get_dns_rules, {}, "GET", "/resource-api/v2/network/dns-rules"),
        (get_fortiguard_categories, {}, "GET",
         "/resource-api/v2/security/fortiguard-categories"),
        (get_fortiguard_local_category, {"category": "allowed-sites"}, "GET",
         "/resource-api/v2/security/fortiguard-local-categories/allowed-sites"),
        (get_users, {}, "GET", "/resource-api/v2/auth/users"),
        (get_user_groups, {}, "GET", "/resource-api/v2/auth/user-groups"),
        (get_user_group, {"user_group": "soc-team"}, "GET",
         "/resource-api/v2/auth/user-groups/soc-team"),
        (get_internal_policies, {}, "GET", "/resource-api/v2/security/internal-policies"),
        (get_internal_proxy_policies, {}, "GET",
         "/resource-api/v2/security/internal-proxy-policies"),
        (get_internal_reverse_policies, {}, "GET",
         "/resource-api/v2/security/internal-reverse-policies"),
        (get_outbound_policies, {}, "GET", "/resource-api/v2/security/outbound-policies"),
        (get_outbound_proxy_policies, {}, "GET",
         "/resource-api/v2/security/outbound-proxy-policies"),
        (get_endpoint_to_endpoint_policies, {}, "GET",
         "/resource-api/v2/security/endpoint-to-endpoint-policies"),
        (get_endpoint_policies, {}, "GET", "/resource-api/v2/endpoint/policies"),
        (get_ztna_tag_rules, {}, "GET", "/resource-api/v2/endpoint/ztna-tag-rules"),
        (get_endpoint, {"device_id": "101"}, "GET",
         "/monitor-api/v1/endpoints/details/101"),
        (get_endpoint_software, {"device_id": "101"}, "GET",
         "/monitor-api/v1/endpoints/software-on-endpoint/101"),
        (get_vulnerabilities, {}, "GET", "/monitor-api/v1/endpoints/vulnerabilities"),
        (get_vulnerable_endpoints, {"vulnerability_id": "9001"}, "GET",
         "/monitor-api/v1/endpoints/vulnerabilities/9001/endpoints"),
        (get_vpn_sessions, {}, "GET", "/monitor-api/v1/user/vpn/sessions"),
        (get_swg_sessions, {}, "GET", "/monitor-api/v1/user/swg/sessions"),
        (get_spa_network_configuration, {}, "GET",
         "/resource-api/v1/private-access/network-configuration"),
        (get_spa_service_connections, {}, "GET",
         "/resource-api/v1/private-access/service-connections"),
        (get_spa_service_connection,
         {"service_connection_id": "3f2b9420-1111-4222-8333-444444444444"}, "GET",
         "/resource-api/v1/private-access/service-connections/"
         "3f2b9420-1111-4222-8333-444444444444"),
    ]
    for func, params, method, path in cases:
        result = func(CONFIG, params) if params else func(CONFIG, params)
        assert result.get("code") == 200, f"{func} returned {result}"
        assert fake.capture, f"{func} made no request"
        called = fake.capture[-1]
        assert called["method"] == method, f"{func}: {called['method']} != {method}"
        assert called["url"] == PORTAL + path, f"{func}: {called['url']} != {PORTAL + path}"


def test_operator_input_in_path_is_url_quoted(fake):
    fake.add("GET", PORTAL + "/resource-api/v2/network/hosts/Special%20Host%2F1",
             {"code": 200, "data": [{"primaryKey": "Special Host/1"}]})
    result = get_host(CONFIG, {"host_name": "Special Host/1"})
    assert result["data"][0]["primaryKey"] == "Special Host/1"
    assert fake.capture[-1]["url"].endswith("/hosts/Special%20Host%2F1")


def test_endpoints_read_returns_the_full_list(fake):
    get_endpoints(CONFIG, {})
    assert fake.capture[-1]["query"] == {}
    result = get_endpoints(CONFIG, {})
    assert result["data"]["endpoints"][0]["deviceId"] == 101


def test_uid_tags_are_filtered_by_the_uid_of_the_device(fake):
    get_endpoint_uid_tags(CONFIG, {"device_id": "101"})
    assert fake.capture[-1]["query"] == {"uid-list": "0101"}
    with pytest.raises(ConnectorError, match="999"):  # never the tags of every endpoint for one that is not there
        get_endpoint_uid_tags(CONFIG, {"device_id": "999"})
    get_endpoint_uid_tags(CONFIG, {})
    assert fake.capture[-1]["query"] == {}


def test_traffic_history_sends_the_api_s_own_spellings(fake):
    get_traffic_history(CONFIG, {"traffic_type": "Outbound", "period": "day"})
    assert fake.capture[-1]["query"] == {"type": "Outbound", "time_peroid": "day"}
    get_traffic_history(CONFIG, {})
    # defaults: Outbound over the last hour
    assert fake.capture[-1]["query"] == {"type": "Outbound", "time_peroid": "hour"}


def test_dropdown_helpers_return_distinct_names(fake):
    assert get_host_options(CONFIG) == ["dmz-servers", "hq-servers"]
    assert get_user_options(CONFIG) == ["analyst@example.com", "contractor@example.com"]
    assert get_user_groups(CONFIG) is not None  # only shape below
    rows = get_user_groups(CONFIG)["data"]
    assert {r["primaryKey"] for r in rows} == {"soc-team"}
    assert get_local_category_options(CONFIG) == ["allowed-sites"]
    assert get_service_options(CONFIG) == ["HTTP", "HTTPS"]
    assert get_host_group_options(CONFIG) == ["branch-blocklist", "empty-group"]


# --- required parameters refuse empty values -------------------------------

@pytest.mark.parametrize("func,params,name", [
    (get_service, {"service_name": ""}, "service_name"),
    (get_service, {}, "service_name"),
    (get_host_group, {"host_group": None}, "host_group"),
    (get_endpoint, {"device_id": ""}, "device_id"),
])
def test_required_parameters_fail_cleanly(fake, func, params, name):
    with pytest.raises(ConnectorError) as exc:
        func(CONFIG, params)
    assert name in str(exc.value)


# --- host groups: read-modify-write keeps the other members -----------------

def test_add_hosts_to_group_is_idempotent_and_appends(fake):
    result = add_hosts_to_host_group(CONFIG, {"host_group": "branch-blocklist",
                                              "hosts": ["hq-servers", "new-host"]})
    body = fake.capture[-1]
    assert body["method"] == "PUT"
    assert body["url"].endswith("/host-groups/branch-blocklist")
    primaries = [m["primaryKey"] for m in body["data"]["members"]]
    assert primaries == ["hq-servers", "dmz-servers", "new-host"]
    assert result["added_hosts"] == ["new-host"]

    # second run against the group as the first run left it: nothing new added
    fake.add("GET", PORTAL + "/resource-api/v2/network/host-groups/branch-blocklist",
             {"code": 200, "data": [{"primaryKey": "branch-blocklist", "members": [
                 {"primaryKey": "hq-servers", "datasource": "network/hosts"},
                 {"primaryKey": "dmz-servers", "datasource": "network/hosts"},
                 {"primaryKey": "new-host", "datasource": "network/hosts"}]}]})
    result = add_hosts_to_host_group(CONFIG, {"host_group": "branch-blocklist",
                                              "hosts": ["new-host"]})
    primaries = [m["primaryKey"] for m in fake.capture[-1]["data"]["members"]]
    assert primaries == ["hq-servers", "dmz-servers", "new-host"]
    assert result["added_hosts"] == []

    # comma separated string input is accepted too
    add_hosts_to_host_group(CONFIG, {"host_group": "empty-group",
                                     "hosts": "a.example.test, b.example.test"})
    primaries = [m["primaryKey"] for m in fake.capture[-1]["data"]["members"]]
    assert primaries == ["a.example.test", "b.example.test"]


def test_remove_hosts_from_group_keeps_other_members(fake):
    single = lambda members: (
        PORTAL + "/resource-api/v2/network/host-groups/branch-blocklist",
        {"code": 200, "data": [{"primaryKey": "branch-blocklist", "members": members}]})

    result = remove_hosts_from_host_group(CONFIG, {"host_group": "branch-blocklist",
                                                   "hosts": ["dmz-servers"]})
    assert [m["primaryKey"] for m in fake.capture[-1]["data"]["members"]] == ["hq-servers"]
    assert result["removed_hosts"] == ["dmz-servers"]

    members = [{"primaryKey": "hq-servers", "datasource": "network/hosts"}]
    fake.add("GET", *single(members))
    # a non-member changes nothing
    result = remove_hosts_from_host_group(CONFIG, {"host_group": "branch-blocklist",
                                                   "hosts": ["not-a-member"]})
    assert [m["primaryKey"] for m in fake.capture[-1]["data"]["members"]] == ["hq-servers"]
    assert result["removed_hosts"] == []

    # emptying the group is allowed (read from the two-member state again)
    members = [{"primaryKey": "hq-servers", "datasource": "network/hosts"},
               {"primaryKey": "dmz-servers", "datasource": "network/hosts"}]
    fake.add("GET", *single(members))
    result = remove_hosts_from_host_group(CONFIG, {"host_group": "branch-blocklist",
                                                   "hosts": ["dmz-servers", "hq-servers"]})
    assert fake.capture[-1]["data"]["members"] == []
    assert sorted(result["removed_hosts"]) == ["dmz-servers", "hq-servers"]


def test_missing_group_names_the_group(fake):
    with pytest.raises(ConnectorError) as exc:
        add_hosts_to_host_group(CONFIG, {"host_group": "no-such-group",
                                         "hosts": ["new-host"]})
    assert "no-such-group" in str(exc.value)


# --- local web-filter categories: threat weight survives, $meta does not ----

def test_local_category_add_and_remove_urls(fake):
    result = add_urls_to_fortiguard_local_category(
        CONFIG, {"category": "allowed-sites", "urls": "b.example.test\nhttps://c.example.test"})
    body = fake.capture[-1]["data"]
    assert body["urls"] == ["https://a.example.test", "b.example.test", "https://c.example.test"]
    assert "$meta" not in body
    assert body["threatWeight"] == "low"
    assert result["added_urls"] == ["b.example.test", "https://c.example.test"]

    # the category as the add left it
    fake.add("GET", PORTAL + "/resource-api/v2/security/fortiguard-local-categories/allowed-sites",
             {"code": 200, "data": [{"primaryKey": "allowed-sites",
                                     "urls": ["https://a.example.test", "b.example.test",
                                              "https://c.example.test"],
                                     "threatWeight": "low"}]})
    result = remove_urls_from_fortiguard_local_category(
        CONFIG, {"category": "allowed-sites", "urls": "b.example.test"})
    body = fake.capture[-1]["data"]
    assert body["urls"] == ["https://a.example.test", "https://c.example.test"]
    assert result["removed_urls"] == ["b.example.test"]

    with pytest.raises(ConnectorError):
        add_urls_to_fortiguard_local_category(
            CONFIG, {"category": "not-there", "urls": "x.example.test"})


def test_local_category_write_defaults_the_threat_weight(fake):
    fake.add("GET", PORTAL + "/resource-api/v2/security/fortiguard-local-categories/thin",
             {"code": 200, "data": [{"primaryKey": "thin", "urls": []}]})  # no threatWeight
    update_fortiguard_local_category(CONFIG, {"category": "thin",
                                              "urls": "x.example.test"})
    assert fake.capture[-1]["data"]["threatWeight"] == "low"


@pytest.mark.parametrize("operation", [update_fortiguard_local_category, add_urls_to_fortiguard_local_category,
                                       remove_urls_from_fortiguard_local_category])
def test_local_category_write_takes_the_threat_weight_and_says_which_one_it_wrote(fake, operation):
    fake.add("GET", PORTAL + "/resource-api/v2/security/fortiguard-local-categories/thin",
             {"code": 200, "data": [{"primaryKey": "thin", "urls": []}]})
    fake.add("PUT", PORTAL + "/resource-api/v2/security/fortiguard-local-categories/thin", {"code": 200})
    out = operation(CONFIG, {"category": "thin", "urls": "x.example.test", "threat_weight": "high"})
    assert fake.capture[-1]["data"]["threatWeight"] == "high" == out["threat_weight"] and "threat_weight_note" not in out
    fake.add("PUT", PORTAL + "/resource-api/v2/security/fortiguard-local-categories/thin", {"code": 200})
    out = operation(CONFIG, {"category": "thin", "urls": "x.example.test"})
    assert out["threat_weight"] == "low" and "does not return" in out["threat_weight_note"]


@pytest.mark.parametrize("value,host", [(None, "https://customerapiauth.fortinet.com"), ("", "https://customerapiauth.fortinet.com"),
                                        ("https://proxy.example.com/sase/", "https://proxy.example.com/sase"), ("proxy.example.com", "https://proxy.example.com")])
def test_the_sign_in_server_can_be_set_and_the_password_is_not_logged(fake, monkeypatch, value, host):
    lines = []
    monkeypatch.setattr(_auth_mod, "logger", type("L", (), {n: staticmethod(lambda *a, **k: lines.append(str(a))) for n in ("debug", "info", "error", "warning")}))
    fake.add("POST", host + "/api/v1/oauth/token/", {"access_token": "t"})
    config = {**CONFIG, "auth_method": "Username/Password", "username": "u", "password": "not-in-the-log", "client_id": "c", "auth_server": value}
    assert _auth_mod.FortiSASE(config)._get_auth_token() == "Bearer t"
    assert fake.capture[-1]["url"] == host + "/api/v1/oauth/token/"
    assert "not-in-the-log" not in "".join(lines)


# --- services and policies: json-typed parameters ------------------------

def test_create_service_parses_a_string_tcp_port_range(fake):
    create_service(CONFIG, {"primaryKey": "scan-port", "protocol": "TCP/UDP/SCTP",
                            "category": "General",
                            "tcpPortrange": '[{"destination": {"low": 28080}}]'})
    body = fake.capture[-1]["data"]
    assert body["tcpPortrange"] == [{"destination": {"low": 28080}}]
    assert body["proxy"] is False  # defaults when the checkbox is untouched
    assert set(body) == {"primaryKey", "protocol", "category", "proxy", "tcpPortrange"}
    assert fake.capture[-1]["method"] == "POST"
    assert fake.capture[-1]["url"].endswith("/security/services")

    # a real list passes through unchanged; the optional ranges ride along
    create_service(CONFIG, {"primaryKey": "scan-port", "protocol": "TCP/UDP/SCTP",
                            "category": "General",
                            "tcpPortrange": [{"destination": {"low": 28443}}],
                            "udpPortrange": '[{"destination": {"low": 161}}]'})
    body = fake.capture[-1]["data"]
    assert body["tcpPortrange"] == [{"destination": {"low": 28443}}]
    assert body["udpPortrange"] == [{"destination": {"low": 161}}]
    assert "sctpPortrange" not in body

    # malformed JSON is a ConnectorError, not an opaque API 400
    with pytest.raises(ConnectorError) as exc:
        create_service(CONFIG, {"primaryKey": "x", "protocol": "TCP/UDP/SCTP",
                                 "category": "General", "tcpPortrange": "{\"bad"})
    assert "tcpPortrange" in str(exc.value)

    # the key fields are required
    for missing in ("primaryKey", "protocol", "category", "tcpPortrange"):
        with pytest.raises(ConnectorError):
            given = {"primaryKey": "x", "protocol": "TCP/UDP/SCTP",
                     "category": "General", "tcpPortrange": "[]"}
            given.pop(missing)
            create_service(CONFIG, given)


def test_policy_creates_send_the_policy_config_body(fake):
    policy = {"primaryKey": "to-hub-only", "enabled": False,
              "destinations": [{"primaryKey": "all"}]}
    fake.add("POST", PORTAL + "/resource-api/v1/security/internal/policies",
             {"code": 200, "data": {}})
    fake.add("POST", PORTAL + "/resource-api/v1/security/internal-reverse/policies",
             {"code": 200, "data": {}})

    create_to_hub_policy(CONFIG, {"policy_config": json.dumps(policy)})
    assert fake.capture[-1]["data"] == policy  # the body IS the policy, no wrapper

    create_from_hub_policy(CONFIG, {"policy_config": policy})  # dict passes through
    assert fake.capture[-1]["data"] == policy
    assert fake.capture[-1]["url"].endswith("/internal-reverse/policies")

    with pytest.raises(ConnectorError):
        create_to_hub_policy(CONFIG, {"policy_config": "not-json"})


# --- users -------------------------------------------------------------------

def test_user_lifecycle_payloads(fake):
    create_user(CONFIG, {"username": "new.user@example.com", "password": "cleartext-pass"})
    body = fake.capture[-1]["data"]
    assert body == {"primaryKey": "new.user@example.com", "authType": "password",
                    "password": "cleartext-pass", "email": "new.user@example.com",
                    "status": "enable"}
    assert fake.capture[-1]["url"].endswith("/auth/users")

    disable_user(CONFIG, {"username": "analyst@example.com"})
    body = fake.capture[-1]["data"]
    assert body["status"] == "disable"
    assert body["email"] == "analyst@example.com"  # the read-modified record, minus $meta
    assert "$meta" not in body

    enable_user(CONFIG, {"username": "contractor@example.com"})
    assert fake.capture[-1]["data"]["status"] == "enable"

    with pytest.raises(ConnectorError):
        disable_user(CONFIG, {"username": "no-such-user@example.com"})

    delete_user(CONFIG, {"username": "analyst@example.com"})
    assert fake.capture[-1]["method"] == "DELETE"
    # the @ in the email is quoted in the path
    assert fake.capture[-1]["url"].endswith("/auth/users/analyst%40example.com")


# --- sessions and endpoints ------------------------------------------------------------

def test_deauth_splits_the_username_list(fake):
    result = deauth_vpn_sessions(CONFIG, {"usernames": "analyst@example.com, contractor@example.com"})
    body = fake.capture[-1]["data"]
    assert body == {"usernames": ["analyst@example.com", "contractor@example.com"]}
    assert fake.capture[-1]["url"].endswith("/user/vpn/sessions/deauth")
    assert result["data"]["usernames"]["analyst@example.com"] == "success"

    deauth_swg_sessions(CONFIG, {"usernames": ["a@example.com", "a@example.com", ""]})
    assert fake.capture[-1]["data"] == {"usernames": ["a@example.com"]}


def test_quarantine_declines_non_numeric_device_ids(fake):
    result = quarantine_endpoints(CONFIG, {"device_ids": "101,102"})
    assert fake.capture[-1]["data"] == {"deviceIds": [101, 102]}
    assert fake.capture[-1]["url"].endswith("/endpoints/quarantine")
    assert result == {"code": 200}

    unquarantine_endpoints(CONFIG, {"device_ids": [101]})
    assert fake.capture[-1]["data"] == {"deviceIds": [101]}

    with pytest.raises(ConnectorError):
        quarantine_endpoints(CONFIG, {"device_ids": "not-a-number"})


def test_quarantine_requires_device_ids(fake):
    with pytest.raises(ConnectorError):
        quarantine_endpoints(CONFIG, {"device_ids": ""})


# --- the generic escape hatch ---------------------------------------------------------

def test_generic_api_call_parses_string_json(fake):
    result = generic_api_call(CONFIG, {
        "method": "GET", "endpoint": "/resource-api/v2/network/hosts"})
    assert [h["primaryKey"] for h in result["data"]] == ["hq-servers", "dmz-servers"]

    generic_api_call(CONFIG, {"method": "GET", "endpoint": "/monitor-api/v1/traffic-history",
                              "data": json.dumps({"ignored": True})})
    assert fake.capture[-1]["method"] == "GET"
