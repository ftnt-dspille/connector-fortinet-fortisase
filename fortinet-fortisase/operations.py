"""
Copyright start
MIT License
Copyright (c) 2024 Fortinet Inc
Copyright end
"""

import json
import urllib.parse

from connectors.core.connector import get_logger, ConnectorError

from .constants import *
from .fortisase_api_auth import FortiSASE, check

logger = get_logger('fortinet-fortisase')


def _require(params, name, operation):
    """A required parameter: empty or missing is a ConnectorError, not a KeyError."""
    value = params.get(name)
    if value is None or value == '':
        raise ConnectorError(f"The '{name}' parameter is required for {operation}")
    return value


def _quote(value):
    """Path segments come from the operator: a name with a space or an @ must not
    break the URL."""
    return urllib.parse.quote(str(value), safe='')


def _json_value(value, name):
    """The platform passes json-typed parameters (tcpPortrange, policy_config) as
    strings: parse them so the request body carries the array or object the API
    expects, not a quoted string. A list or dict passes through unchanged."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            raise ConnectorError(
                f"The '{name}' parameter must be valid JSON, e.g. "
                f"'[{{\"destination\": {{\"low\": 80}}}}]'")
    return value


def as_list(value):
    """Accepts a list, one comma-separated (or newline-separated) string, or a single
    value, and returns the non-empty trimmed string list."""
    if value is None or value == '':
        return []
    if isinstance(value, list):
        items = value
    else:
        items = str(value).replace('\n', ',').split(',')
    seen, out = set(), []
    for item in items:
        item = str(item).strip()
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _get(co, endpoint):
    return co.make_rest_call(endpoint, 'GET')


def _data_rows(response):
    """The envelope every read answers with is {'code': ..., 'data': ...}; a missing or
    empty 'data' is an empty list."""
    if not isinstance(response, dict):
        return []
    data = response.get('data')
    if isinstance(data, list):
        return data
    return []


def _distinct_primary_keys(rows):
    return sorted({str(row.get('primaryKey')) for row in rows if isinstance(row, dict) and row.get('primaryKey')})


# - services ----------------------------------------------------------------------

def get_service(config, params):
    try:
        service_name = _require(params, 'service_name', 'get_service')
        co = FortiSASE(config)
        return _get(co, f"/resource-api/v2/security/services/{_quote(service_name)}")
    except Exception as err:
        logger.exception(f"{str(err)}")
        raise ConnectorError(f"{str(err)}")


def get_services(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/security/services")


def create_service(config, params):
    co = FortiSASE(config)
    endpoint = "/resource-api/v2/security/services"
    payload = {
        "primaryKey": _require(params, 'primaryKey', 'create_service'),
        "protocol": _require(params, 'protocol', 'create_service'),
        "category": _require(params, 'category', 'create_service'),
        "proxy": bool(params.get('proxy', False)),
        "tcpPortrange": _json_value(_require(params, 'tcpPortrange', 'create_service'),
                                    'tcpPortrange')
    }
    for port_range in ('udpPortrange', 'sctpPortrange'):
        value = params.get(port_range)
        if value not in (None, '', []):
            payload[port_range] = _json_value(value, port_range)
    return co.make_rest_call(endpoint, 'POST', data=json.dumps(payload))


def delete_service(config, params):
    co = FortiSASE(config)
    endpoint = f"/resource-api/v2/security/services/{_quote(_require(params, 'primaryKey', 'delete_service'))}"
    return co.make_rest_call(endpoint, 'DELETE')


def get_service_groups(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/security/service-groups")


def get_service_categories(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/security/service-categories")


# - address objects (hosts) and address groups (host groups) ------------------------

def get_host(config, params):
    try:
        host_name = _require(params, 'host_name', 'get_host')
        co = FortiSASE(config)
        return _get(co, f"/resource-api/v2/network/hosts/{_quote(host_name)}")
    except Exception as err:
        logger.exception(f"{str(err)}")
        raise ConnectorError(f"{str(err)}")


def get_hosts(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/network/hosts")


def create_host(config, params):
    try:
        co = FortiSASE(config)
        host_type = HOST_TYPE.get(params.get('type'))

        payload = {
            "type": host_type,
            "location": HOST_LOCATION.get(params.get('location'))
        }

        if "portal.prod.fortisase" in config.get('server'):
            endpoint = "/resource-api/v2/network/hosts"
            payload['primaryKey'] = params.get('primaryKey')
        # handle bug in portal.demo.fortisase for creating hosts
        else:
            endpoint = "/resource-api/v1/security/hosts"
            payload['name'] = params.get('primaryKey')

        # Add type-specific fields
        if host_type == 'ipmask':
            payload['subnet'] = params['subnet']
        elif host_type == 'iprange':
            payload['startIp'] = params['startIp']
            payload['endIp'] = params['endIp']
        elif host_type == 'fqdn':
            payload['fqdn'] = params['fqdn']
        elif host_type == 'geography':
            payload['countryId'] = params['countryId']

        return co.make_rest_call(endpoint, 'POST', data=json.dumps(payload))
    except Exception as err:
        logger.exception(f"Error in create_host: {str(err)}")
        raise ConnectorError(f"Error in create_host: {str(err)}")


def delete_host(config, params):
    co = FortiSASE(config)

    if "portal.prod.fortisase" in config.get('server'):
        endpoint = f"/resource-api/v2/network/hosts/{_quote(_require(params, 'primaryKey', 'delete_host'))}"
    # handle bug in portal.demo.fortisase for deleting hosts
    else:
        endpoint = f"/resource-api/v1/security/hosts/{_quote(_require(params, 'primaryKey', 'delete_host'))}"

    return co.make_rest_call(endpoint, 'DELETE')


def get_host_groups(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/network/host-groups")


def get_host_group(config, params):
    group = _require(params, 'host_group', 'get_host_group')
    co = FortiSASE(config)
    return _get(co, f"/resource-api/v2/network/host-groups/{_quote(group)}")


def _host_group_record(co, group):
    """The current host-group object, or a ConnectorError when it does not exist."""
    response = _get(co, f"/resource-api/v2/network/host-groups/{_quote(group)}")
    rows = _data_rows(response)
    if response.get('code') == 404 or not rows:
        raise ConnectorError(f"Host group '{group}' was not found on FortiSASE")
    return rows[0]


def create_host_group(config, params):
    group = _require(params, 'host_group', 'create_host_group')
    members = [{'primaryKey': host, 'datasource': 'network/hosts'}
               for host in as_list(params.get('hosts'))]
    co = FortiSASE(config)
    return co.make_rest_call('/resource-api/v2/network/host-groups', 'POST',
                             data=json.dumps({'primaryKey': group, 'members': members}))


def delete_host_group(config, params):
    group = _require(params, 'host_group', 'delete_host_group')
    co = FortiSASE(config)
    return co.make_rest_call(f"/resource-api/v2/network/host-groups/{_quote(group)}", 'DELETE')


def _put_host_group(co, group, members):
    return co.make_rest_call(f"/resource-api/v2/network/host-groups/{_quote(group)}", 'PUT',
                             data=json.dumps({'primaryKey': group, 'members': members}))


def add_hosts_to_host_group(config, params):
    """Idempotent: hosts already in the group are left alone, the rest are appended."""
    group = _require(params, 'host_group', 'add_hosts_to_host_group')
    hosts = as_list(_require(params, 'hosts', 'add_hosts_to_host_group'))
    co = FortiSASE(config)
    record = _host_group_record(co, group)
    members = [m for m in record.get('members', []) if isinstance(m, dict)]
    known = {str(m.get('primaryKey')) for m in members}
    added = [h for h in hosts if h not in known]
    for host in added:
        members.append({'primaryKey': host, 'datasource': 'network/hosts'})
    response = _put_host_group(co, group, members)
    if isinstance(response, dict):
        response['added_hosts'] = added
    return response


def remove_hosts_from_host_group(config, params):
    """Undo of add_hosts_to_host_group: takes the hosts out, keeping every other
    member. A host that is not in the group changes nothing; an empty group is
    allowed."""
    group = _require(params, 'host_group', 'remove_hosts_from_host_group')
    hosts = as_list(_require(params, 'hosts', 'remove_hosts_from_host_group'))
    co = FortiSASE(config)
    record = _host_group_record(co, group)
    members, removed = [], []
    for member in record.get('members', []):
        if isinstance(member, dict) and str(member.get('primaryKey')) in hosts:
            removed.append(str(member.get('primaryKey')))
        else:
            members.append(member)
    response = _put_host_group(co, group, members)
    if isinstance(response, dict):
        response['removed_hosts'] = removed
    return response


# - web filter categories -----------------------------------------------------------

def get_fortiguard_categories(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/security/fortiguard-categories")


def get_fortiguard_local_categories(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/security/fortiguard-local-categories")


def get_fortiguard_local_category(config, params):
    category = _require(params, 'category', 'get_fortiguard_local_category')
    co = FortiSASE(config)
    return _get(co, f"/resource-api/v2/security/fortiguard-local-categories/{_quote(category)}")


def _local_category_record(co, category):
    """The current local-category object with $meta stripped, or a ConnectorError."""
    response = _get(co, f"/resource-api/v2/security/fortiguard-local-categories/{_quote(category)}")
    rows = _data_rows(response)
    if response.get('code') == 404 or not rows:
        raise ConnectorError(f"Local web-filter category '{category}' was not found on FortiSASE")
    record = {k: v for k, v in rows[0].items() if k != '$meta'}
    return record


def _put_local_category(co, category, record, params):
    """Write a local category back. The API requires threatWeight on every write but does not return it on a
    read, so the current weight cannot be kept unless the caller names it. The answer says which weight was written."""
    weight, known = params.get('threat_weight') or record.get('threatWeight'), True
    if not weight:
        weight, known = 'low', False
    response = co.make_rest_call(
        f"/resource-api/v2/security/fortiguard-local-categories/{_quote(category)}", 'PUT',
        data=json.dumps({**record, 'threatWeight': weight}))
    if isinstance(response, dict):
        response['threat_weight'] = weight
        if not known:
            logger.warning("No threat weight given for a local category and FortiSASE does not return it: set to low")
            response['threat_weight_note'] = ("FortiSASE does not return the current threat weight, so it was set to low. "
                                              "Give Threat Weight to keep another one.")
    return response


def create_fortiguard_local_category(config, params):
    category = _require(params, 'category', 'create_fortiguard_local_category')
    payload = {
        'primaryKey': category,
        'urls': as_list(params.get('urls')),
        'threatWeight': params.get('threat_weight') or 'low'
    }
    co = FortiSASE(config)
    return co.make_rest_call('/resource-api/v2/security/fortiguard-local-categories', 'POST',
                             data=json.dumps(payload))


def update_fortiguard_local_category(config, params):
    """Read-modify-write of the whole category: the URL list given replaces the
    current one (empty keeps it)."""
    category = _require(params, 'category', 'update_fortiguard_local_category')
    co = FortiSASE(config)
    record = _local_category_record(co, category)
    if params.get('urls'):
        record['urls'] = as_list(params.get('urls'))
    return _put_local_category(co, category, record, params)


def add_urls_to_fortiguard_local_category(config, params):
    """Appends URLs to a local category, keeping the category's other URLs. Idempotent."""
    category = _require(params, 'category', 'add_urls_to_fortiguard_local_category')
    urls = as_list(_require(params, 'urls', 'add_urls_to_fortiguard_local_category'))
    co = FortiSASE(config)
    record = _local_category_record(co, category)
    current = [str(u) for u in record.get('urls', []) or []]
    added = [u for u in urls if u not in current]
    record['urls'] = current + added
    response = _put_local_category(co, category, record, params)
    if isinstance(response, dict):
        response['added_urls'] = added
    return response


def remove_urls_from_fortiguard_local_category(config, params):
    """Undo of add_urls_to_fortiguard_local_category."""
    category = _require(params, 'category', 'remove_urls_from_fortiguard_local_category')
    urls = as_list(_require(params, 'urls', 'remove_urls_from_fortiguard_local_category'))
    co = FortiSASE(config)
    record = _local_category_record(co, category)
    removed = [str(u) for u in record.get('urls', []) or [] if str(u) in urls]
    record['urls'] = [str(u) for u in record.get('urls', []) or [] if str(u) not in urls]
    response = _put_local_category(co, category, record, params)
    if isinstance(response, dict):
        response['removed_urls'] = removed
    return response


def delete_fortiguard_local_category(config, params):
    category = _require(params, 'category', 'delete_fortiguard_local_category')
    co = FortiSASE(config)
    return co.make_rest_call(
        f"/resource-api/v2/security/fortiguard-local-categories/{_quote(category)}", 'DELETE')


# - DNS rules ----------------------------------------------------------------------

def get_dns_rules(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/network/dns-rules")


# - users and user groups ------------------------------------------------------------

def get_users(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/auth/users")


def get_user(config, params):
    username = _require(params, 'username', 'get_user')
    co = FortiSASE(config)
    return _get(co, f"/resource-api/v2/auth/users/{_quote(username)}")


def _user_record(co, username):
    response = _get(co, f"/resource-api/v2/auth/users/{_quote(username)}")
    rows = _data_rows(response)
    if response.get('code') == 404 or not rows:
        raise ConnectorError(f"User '{username}' was not found on FortiSASE")
    return {k: v for k, v in rows[0].items() if k != '$meta'}


def create_user(config, params):
    """A locally managed (password) FortiSASE user. FortiSASE requires the user name
    to match the email address, so the email defaults to the user name."""
    username = _require(params, 'username', 'create_user')
    password = _require(params, 'password', 'create_user')
    payload = {
        'primaryKey': username,
        'authType': 'password',
        'password': password,
        'email': params.get('email') or username,
        'status': params.get('status') or 'enable'
    }
    co = FortiSASE(config)
    return co.make_rest_call('/resource-api/v2/auth/users', 'POST', data=json.dumps(payload))


def _set_user_status(config, params, status):
    username = _require(params, 'username', 'set_user_status')
    co = FortiSASE(config)
    record = _user_record(co, username)
    record['status'] = status
    return co.make_rest_call(f"/resource-api/v2/auth/users/{_quote(username)}", 'PUT',
                             data=json.dumps(record))


def disable_user(config, params):
    """Locks a user out of FortiSASE: the disabled user cannot sign in or hold
    sessions."""
    return _set_user_status(config, params, 'disable')


def enable_user(config, params):
    """The undo of disable_user."""
    return _set_user_status(config, params, 'enable')


def delete_user(config, params):
    username = _require(params, 'username', 'delete_user')
    co = FortiSASE(config)
    return co.make_rest_call(f"/resource-api/v2/auth/users/{_quote(username)}", 'DELETE')


def get_user_groups(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/auth/user-groups")


def get_user_group(config, params):
    group = _require(params, 'user_group', 'get_user_group')
    co = FortiSASE(config)
    return _get(co, f"/resource-api/v2/auth/user-groups/{_quote(group)}")


# - policies ------------------------------------------------------------------------

def get_internal_policies(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/security/internal-policies")


def get_internal_proxy_policies(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/security/internal-proxy-policies")


def get_internal_reverse_policies(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/security/internal-reverse-policies")


def get_outbound_policies(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/security/outbound-policies")


def get_outbound_proxy_policies(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/security/outbound-proxy-policies")


def get_endpoint_to_endpoint_policies(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/security/endpoint-to-endpoint-policies")


def create_to_hub_policy(config, params):
    co = FortiSASE(config)
    endpoint = "/resource-api/v1/security/internal/policies"
    body = _json_value(_require(params, 'policy_config', 'create_to_hub_policy'),
                       'policy_config')
    return co.make_rest_call(endpoint, 'POST', data=json.dumps(body))


def create_from_hub_policy(config, params):
    co = FortiSASE(config)
    endpoint = "/resource-api/v1/security/internal-reverse/policies"
    body = _json_value(_require(params, 'policy_config', 'create_from_hub_policy'),
                       'policy_config')
    return co.make_rest_call(endpoint, 'POST', data=json.dumps(body))


# - endpoint policies and ZTNA tag rules ----------------------------------------------

def get_endpoint_policies(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/endpoint/policies")


def get_ztna_tag_rules(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v2/endpoint/ztna-tag-rules")


# - endpoints (managed devices) --------------------------------------------------------

def get_endpoints(config, params=None):
    """Every managed endpoint. The API takes no paging on this endpoint (live-verified:
    start/limit/pageSize are all ignored and the full list comes back)."""
    co = FortiSASE(config)
    return _get(co, "/monitor-api/v1/endpoints/details")


def get_endpoint(config, params):
    device_id = _require(params, 'device_id', 'get_endpoint')
    co = FortiSASE(config)
    return _get(co, f"/monitor-api/v1/endpoints/details/{_quote(device_id)}")


def get_endpoint_software(config, params):
    device_id = _require(params, 'device_id', 'get_endpoint_software')
    co = FortiSASE(config)
    return _get(co, f"/monitor-api/v1/endpoints/software-on-endpoint/{_quote(device_id)}")


def get_endpoint_uid_tags(config, params=None):
    co = FortiSASE(config)
    query = None
    device_id = (params or {}).get('device_id')
    if device_id:
        # The API filters by the endpoint's uid, not by its device id.
        endpoint = _get(co, f"/monitor-api/v1/endpoints/details/{_quote(device_id)}").get('data')
        uid = endpoint.get('uid') if isinstance(endpoint, dict) else None
        if not uid:
            raise ConnectorError(f"Endpoint '{device_id}' was not found on FortiSASE, or it has no uid")
        query = {'uid-list': uid}
    return co.make_rest_call("/monitor-api/v1/endpoints/uid-tags", 'GET', params=query)


def get_vulnerabilities(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/monitor-api/v1/endpoints/vulnerabilities")


def get_vulnerable_endpoints(config, params):
    vulnerability_id = _require(params, 'vulnerability_id', 'get_vulnerable_endpoints')
    co = FortiSASE(config)
    return _get(co, f"/monitor-api/v1/endpoints/vulnerabilities/{_quote(vulnerability_id)}/endpoints")


# - sessions and traffic ---------------------------------------------------------------

def get_vpn_sessions(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/monitor-api/v1/user/vpn/sessions")


def get_swg_sessions(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/monitor-api/v1/user/swg/sessions")


def _deauth_sessions(co, kind, usernames):
    return co.make_rest_call(f"/monitor-api/v1/user/{kind}/sessions/deauth", 'POST',
                             data=json.dumps({'usernames': usernames}))


def deauth_vpn_sessions(config, params):
    """Drops the users' VPN sessions: the endpoint reconnects or re-authenticates to
    get a new one. Users without a session are reported as invalid, nothing fails."""
    usernames = as_list(_require(params, 'usernames', 'deauth_vpn_sessions'))
    co = FortiSASE(config)
    return _deauth_sessions(co, 'vpn', usernames)


def deauth_swg_sessions(config, params):
    """Drops the users' secure web gateway sessions."""
    usernames = as_list(_require(params, 'usernames', 'deauth_swg_sessions'))
    co = FortiSASE(config)
    return _deauth_sessions(co, 'swg', usernames)


def _device_ids(params, operation):
    devices = as_list(_require(params, 'device_ids', operation))
    out = []
    for device in devices:
        try:
            out.append(int(device))
        except (TypeError, ValueError):
            raise ConnectorError(f"'{device}' is not a numeric endpoint device id (from FortiSASE "
                                 f"Endpoints, the deviceId of an endpoint)")
    if not out:
        raise ConnectorError(f"The 'device_ids' parameter is required for {operation}")
    return out


def quarantine_endpoints(config, params):
    """Isolates endpoints from the network: only the resources needed for remediation
    stay reachable. Requires an online, managed endpoint."""
    device_ids = _device_ids(params, 'quarantine_endpoints')
    co = FortiSASE(config)
    return co.make_rest_call('/monitor-api/v1/endpoints/quarantine', 'POST',
                             data=json.dumps({'deviceIds': device_ids}))


def unquarantine_endpoints(config, params):
    """The undo of quarantine_endpoints."""
    device_ids = _device_ids(params, 'unquarantine_endpoints')
    co = FortiSASE(config)
    return co.make_rest_call('/monitor-api/v1/endpoints/unquarantine', 'POST',
                             data=json.dumps({'deviceIds': device_ids}))


def get_traffic_history(config, params=None):
    """Traffic volume history per PoP region. The API parameter is literally
    'time_peroid' (verified: the server accepts that spelling)."""
    co = FortiSASE(config)
    query = {'type': (params or {}).get('traffic_type') or 'Outbound',
             'time_peroid': (params or {}).get('period') or 'hour'}
    return co.make_rest_call('/monitor-api/v1/traffic-history', 'GET', params=query)


# - secure private access (SPA hubs) -----------------------------------------------------

def get_spa_network_configuration(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v1/private-access/network-configuration")


def get_spa_service_connections(config, params=None):
    co = FortiSASE(config)
    return _get(co, "/resource-api/v1/private-access/service-connections")


def get_spa_service_connection(config, params):
    service_connection_id = _require(params, 'service_connection_id', 'get_spa_service_connection')
    co = FortiSASE(config)
    return _get(co, f"/resource-api/v1/private-access/service-connections/{_quote(service_connection_id)}")


# - generic ----------------------------------------------------------------------------

def generic_api_call(config, params):
    try:
        method = params.get('method')
        endpoint = params.get('endpoint')
        data = params.get('data')

        co = FortiSASE(config)

        if data and isinstance(data, str):
            try:
                data = json.loads(data)
            except json.JSONDecodeError:
                raise ConnectorError("Invalid JSON in 'data' parameter")

        return co.make_rest_call(endpoint, method, data=json.dumps(data) if data else None)
    except Exception as err:
        logger.exception(f"{str(err)}")
        raise ConnectorError(f"{str(err)}")


# - dropdown options (hidden operations, one per lookup parameter) ------------------------

def get_service_options(config, params=None):
    co = FortiSASE(config)
    return _distinct_primary_keys(_data_rows(_get(co, "/resource-api/v2/security/services")))


def get_host_options(config, params=None):
    co = FortiSASE(config)
    return _distinct_primary_keys(_data_rows(_get(co, "/resource-api/v2/network/hosts")))


def get_host_group_options(config, params=None):
    co = FortiSASE(config)
    return _distinct_primary_keys(_data_rows(_get(co, "/resource-api/v2/network/host-groups")))


def get_user_options(config, params=None):
    co = FortiSASE(config)
    users = _data_rows(_get(co, "/resource-api/v2/auth/users"))
    return sorted({str(u.get('primaryKey')) for u in users if isinstance(u, dict) and u.get('primaryKey')})


def get_user_group_options(config, params=None):
    co = FortiSASE(config)
    return _distinct_primary_keys(_data_rows(_get(co, "/resource-api/v2/auth/user-groups")))


def get_local_category_options(config, params=None):
    co = FortiSASE(config)
    return _distinct_primary_keys(
        _data_rows(_get(co, "/resource-api/v2/security/fortiguard-local-categories")))


def _check_health(config):
    try:
        return check(config)
    except Exception as err:
        logger.exception(f"{str(err)}")
        raise ConnectorError(f"{str(err)}")


operations = {
    # services and address objects (upstream operations, unchanged behavior)
    'get_service': get_service,
    'get_services': get_services,
    'create_service': create_service,
    'delete_service': delete_service,
    'get_host': get_host,
    'get_hosts': get_hosts,
    'create_host': create_host,
    'delete_host': delete_host,
    'create_to_hub_policy': create_to_hub_policy,
    'create_from_hub_policy': create_from_hub_policy,
    'generic_api_call': generic_api_call,

    # address groups
    'get_host_groups': get_host_groups,
    'get_host_group': get_host_group,
    'create_host_group': create_host_group,
    'delete_host_group': delete_host_group,
    'add_hosts_to_host_group': add_hosts_to_host_group,
    'remove_hosts_from_host_group': remove_hosts_from_host_group,
    'get_service_groups': get_service_groups,
    'get_service_categories': get_service_categories,

    # web filter categories and DNS
    'get_fortiguard_categories': get_fortiguard_categories,
    'get_fortiguard_local_categories': get_fortiguard_local_categories,
    'get_fortiguard_local_category': get_fortiguard_local_category,
    'create_fortiguard_local_category': create_fortiguard_local_category,
    'update_fortiguard_local_category': update_fortiguard_local_category,
    'add_urls_to_fortiguard_local_category': add_urls_to_fortiguard_local_category,
    'remove_urls_from_fortiguard_local_category': remove_urls_from_fortiguard_local_category,
    'delete_fortiguard_local_category': delete_fortiguard_local_category,
    'get_dns_rules': get_dns_rules,

    # users and groups
    'get_users': get_users,
    'get_user': get_user,
    'get_user_groups': get_user_groups,
    'get_user_group': get_user_group,
    'create_user': create_user,
    'delete_user': delete_user,
    'disable_user': disable_user,
    'enable_user': enable_user,

    # policies
    'get_internal_policies': get_internal_policies,
    'get_internal_proxy_policies': get_internal_proxy_policies,
    'get_internal_reverse_policies': get_internal_reverse_policies,
    'get_outbound_policies': get_outbound_policies,
    'get_outbound_proxy_policies': get_outbound_proxy_policies,
    'get_endpoint_to_endpoint_policies': get_endpoint_to_endpoint_policies,
    'get_endpoint_policies': get_endpoint_policies,
    'get_ztna_tag_rules': get_ztna_tag_rules,

    # endpoints, sessions, traffic
    'get_endpoints': get_endpoints,
    'get_endpoint': get_endpoint,
    'get_endpoint_software': get_endpoint_software,
    'get_endpoint_uid_tags': get_endpoint_uid_tags,
    'get_vulnerabilities': get_vulnerabilities,
    'get_vulnerable_endpoints': get_vulnerable_endpoints,
    'get_vpn_sessions': get_vpn_sessions,
    'get_swg_sessions': get_swg_sessions,
    'deauth_vpn_sessions': deauth_vpn_sessions,
    'deauth_swg_sessions': deauth_swg_sessions,
    'quarantine_endpoints': quarantine_endpoints,
    'unquarantine_endpoints': unquarantine_endpoints,
    'get_traffic_history': get_traffic_history,

    # secure private access
    'get_spa_network_configuration': get_spa_network_configuration,
    'get_spa_service_connections': get_spa_service_connections,
    'get_spa_service_connection': get_spa_service_connection,

    # dropdown options
    'get_service_options': get_service_options,
    'get_host_options': get_host_options,
    'get_host_group_options': get_host_group_options,
    'get_user_options': get_user_options,
    'get_user_group_options': get_user_group_options,
    'get_local_category_options': get_local_category_options,
}
