"""
Copyright start
MIT License
Copyright (c) 2024 Fortinet Inc
Copyright end

Configuration operations: policies, objects, groups, security profiles, threat feeds, schedules,
DNS rules, ZTNA tag rules and edge devices.

The configuration API (/resource-api/v2) stores links as {"primaryKey", "datasource"}. These operations
take plain names and find the datasource themselves, and every change to an existing object is a
read-modify-write, because a PUT replaces the whole object.
"""

import json

from connectors.core.connector import ConnectorError

from .fortisase_api_auth import FortiSASE
from .operations_common import (as_list, data_rows, get_rows, json_value, names_of, one, quote, require)

V2 = '/resource-api/v2/'

def _unavailable(err):
    """A tenant without a feature refuses its list with 403 or 404. Anything else is a real failure."""
    return str(err).startswith(('403', '404'))


def _flag(value, default):
    """A checkbox arrives as a boolean, or as text from a playbook variable."""
    if value in (None, ''):
        return default
    return str(value).strip().lower() not in ('false', 'no', '0', 'disable', 'disabled')


# - kinds ---------------------------------------------------------------------------

POLICY_TYPES = {
    'Internet Access': 'security/outbound-policies',
    'Private Access': 'security/internal-policies',
    'From Hub': 'security/internal-reverse-policies',
    'Internet Access Proxy': 'security/outbound-proxy-policies',
    'Private Access Proxy': 'security/internal-proxy-policies',
    'Endpoint to Endpoint': 'security/endpoint-to-endpoint-policies',
}
# only these have an order that the API can change, and only over v1
MOVABLE = {'Internet Access': 'outbound', 'Private Access': 'internal', 'From Hub': 'internal-reverse'}
SOURCE_KINDS = ('network/hosts', 'network/host-groups', 'security/ip-threat-feeds', 'endpoint/ztna-tags',
                'endpoint/ztna-tag-rules', 'infra/fortigates', 'infra/extenders')
DESTINATION_KINDS = ('network/hosts', 'network/host-groups', 'security/ip-threat-feeds')
SERVICE_KINDS = ('security/services', 'security/service-groups')
USER_KINDS = ('auth/users', 'auth/user-groups')
SCHEDULE_KINDS = ('security/recurring-schedules', 'security/onetime-schedules', 'security/schedule-groups')
POLICY_FIELDS = {'sources': SOURCE_KINDS, 'destinations': DESTINATION_KINDS, 'services': SERVICE_KINDS,
                 'users': USER_KINDS}

PROFILE_TYPES = {
    'Antivirus': ('security/antivirus-profiles', 'antivirusProfile'),
    'Web Filter': ('security/web-filter-profiles', 'webFilterProfile'),
    'DNS Filter': ('security/dns-filter-profiles', 'dnsFilterProfile'),
    'Application Control': ('security/application-control-profiles', 'applicationControlProfile'),
    'Intrusion Prevention': ('security/ips-profiles', 'intrusionPreventionProfile'),
    'SSL Inspection': ('security/ssl-ssh-profiles', 'sslSshProfile'),
    'File Filter': ('security/file-filter-profiles', 'fileFilterProfile'),
    'Video Filter': ('security/video-filter-profiles', 'videoFilterProfile'),
    'DLP': ('security/dlp-profiles', 'dlpFilterProfile'),
}
FEED_TYPES = {'IP Address': 'security/ip-threat-feeds', 'Domain': 'security/domain-threat-feeds',
              'URL': 'security/url-threat-feeds'}
SCHEDULE_TYPES = {'Recurring': 'security/recurring-schedules', 'One Time': 'security/onetime-schedules',
                  'Group': 'security/schedule-groups'}
DEVICE_TYPES = {'FortiGate': 'infra/fortigates', 'FortiExtender': 'infra/extenders'}


def _kind(table, params, name, operation):
    value = require(params, name, operation)
    if value not in table:
        raise ConnectorError(f"'{value}' is not a {name.replace('_', ' ')}. Use one of: {', '.join(table)}")
    return table[value]


def _send(co, method, path, body=None):
    response = co.make_rest_call(V2 + path, method, data=None if body is None else json.dumps(body))
    if isinstance(response, dict) and response.get('code') == 404:
        error = response.get('error') or {}
        raise ConnectorError(error.get('message') or f'{path} was not found on FortiSASE')
    return response


def _editable(record):
    """A read object as a write accepts it."""
    if (record.get('$meta') or {}).get('static'):
        raise ConnectorError(f"'{record.get('primaryKey')}' is a system object and cannot be changed")
    return {k: v for k, v in record.items() if k != '$meta'}


def _links(co, names, kinds, operation):
    """Plain names as links. A name is looked up in each kind, in order."""
    wanted, found = as_list(names), {}
    for kind in kinds:
        if len(found) == len(wanted):
            break
        try:
            known = {str(row.get('primaryKey')) for row in get_rows(co, V2 + kind)}
        except ConnectorError as err:
            if _unavailable(err):
                continue
            raise
        for name in wanted:
            if name in known:
                found.setdefault(name, {'primaryKey': name, 'datasource': kind})
    missing = [n for n in wanted if n not in found]
    if missing:
        raise ConnectorError(f"{operation}: not found on FortiSASE: {', '.join(missing)}. "
                             f"Looked in {', '.join(k.split('/')[1] for k in kinds)}.")
    return [found[n] for n in wanted]


def _add_links(record, field, links):
    current = [x for x in record.get(field) or [] if isinstance(x, dict)]
    known = {(x.get('datasource'), str(x.get('primaryKey'))) for x in current}
    added = [x for x in links if (x['datasource'], x['primaryKey']) not in known]
    record[field] = current + added
    return [x['primaryKey'] for x in added]


def _drop_links(record, field, names):
    current = record.get(field) or []
    record[field] = [x for x in current if str(x.get('primaryKey')) not in names]
    return [str(x.get('primaryKey')) for x in current if str(x.get('primaryKey')) in names]


# - policies ------------------------------------------------------------------------

def get_policy(config, params):
    path = _kind(POLICY_TYPES, params, 'policy_type', 'get_policy')
    name = require(params, 'policy_name', 'get_policy')
    return _send(FortiSASE(config), 'GET', f'{path}/{quote(name)}')


def _policy_body(co, params, path, operation):
    """The fields given, as they are stored."""
    body = {}
    for field, kinds in POLICY_FIELDS.items():
        if as_list(params.get(field)):
            body[field] = _links(co, params.get(field), kinds, operation)
    if params.get('action'):
        body['action'] = str(params['action']).lower()
    if params.get('scope'):
        body['scope'] = params['scope']
    if params.get('log_traffic'):
        body['logTraffic'] = params['log_traffic']
    if params.get('comments'):
        body['comments'] = params['comments']
    if params.get('schedule'):
        body['schedule'] = _links(co, [params['schedule']], SCHEDULE_KINDS, operation)[0]
    if params.get('profile_group'):
        body['profileGroup'] = {'group': _links(co, [params['profile_group']], ('security/profile-groups',),
                                               operation)[0], 'forceCertInspection': False}
    return body


def _settle(record, path):
    """Makes the fields that depend on each other agree."""
    inspects = record.get('action') in ('accept', 'isolate')
    proxy = path.endswith('proxy-policies')
    if not inspects and path != 'security/endpoint-to-endpoint-policies':
        record.pop('profileGroup', None)
    if not inspects and record.get('logTraffic') == 'utm':
        record['logTraffic'] = 'all'
    if path in ('security/outbound-policies', 'security/internal-policies'):
        if record.get('scope') in ('thin-edge', 'specify'):
            record.setdefault('captivePortalExempt', False)
    if path == 'security/internal-reverse-policies' and record.get('scope') != 'specify':
        record.pop('destinations', None)
    if inspects and path != 'security/endpoint-to-endpoint-policies' and not record.get('profileGroup'):
        raise ConnectorError("A policy that accepts traffic needs a Profile Group")
    return record


def create_policy(config, params):
    path = _kind(POLICY_TYPES, params, 'policy_type', 'create_policy')
    name = require(params, 'policy_name', 'create_policy')
    require(params, 'action', 'create_policy')
    co = FortiSASE(config)
    record = {'primaryKey': name, 'enabled': _flag(params.get('enabled'), True),
              'logTraffic': 'all',
              'schedule': {'primaryKey': 'always', 'datasource': 'security/recurring-schedules'}}
    record.update(_policy_body(co, params, path, 'create_policy'))
    if path.endswith('proxy-policies'):
        everything = [{'primaryKey': 'all', 'datasource': 'network/hosts'}]
        record.setdefault('sources', everything)
        record.setdefault('destinations', everything)
        record.setdefault('users', [])
    elif path == 'security/endpoint-to-endpoint-policies':
        record.setdefault('users', [])
        record.setdefault('services', [{'primaryKey': 'ALL', 'datasource': 'security/services'}])
    else:
        from_hub = path == 'security/internal-reverse-policies'
        record.setdefault('scope', 'specify' if record.get('sources') and not from_hub else 'all')
        record.setdefault('sources', [])
        record.setdefault('services', [{'primaryKey': 'ALL', 'datasource': 'security/services'}])
        if path != 'security/internal-reverse-policies':
            record.setdefault('users', [])
            record.setdefault('destinations', [])
    response = _send(co, 'POST', path, _settle(record, path))
    # FortiSASE adds a policy at the bottom, where an earlier allow (a catch-all) wins over it
    position = str(params.get('position') or 'Above Catch-All').lower()
    policy_type = params.get('policy_type')
    if policy_type in MOVABLE and position != 'leave at bottom':
        response['order'] = _place(co, policy_type, name, position)
    return response


def update_policy(config, params):
    """Changes the fields given and keeps the rest. A list given replaces that list."""
    path = _kind(POLICY_TYPES, params, 'policy_type', 'update_policy')
    name = require(params, 'policy_name', 'update_policy')
    co = FortiSASE(config)
    record = _editable(one(co, f'{V2}{path}/{quote(name)}', f"Policy '{name}'"))
    record.update(_policy_body(co, params, path, 'update_policy'))
    return _send(co, 'PUT', f'{path}/{quote(name)}', _settle(record, path))


def delete_policy(config, params):
    path = _kind(POLICY_TYPES, params, 'policy_type', 'delete_policy')
    name = require(params, 'policy_name', 'delete_policy')
    return _send(FortiSASE(config), 'DELETE', f'{path}/{quote(name)}')


def set_policy_status(config, params):
    path = _kind(POLICY_TYPES, params, 'policy_type', 'set_policy_status')
    name = require(params, 'policy_name', 'set_policy_status')
    wanted = require(params, 'status', 'set_policy_status') == 'Enabled'
    co = FortiSASE(config)
    record = _editable(one(co, f'{V2}{path}/{quote(name)}', f"Policy '{name}'"))
    previous = bool(record.get('enabled'))
    record['enabled'] = wanted
    response = _send(co, 'PUT', f'{path}/{quote(name)}', record)
    response['previous_status'] = 'Enabled' if previous else 'Disabled'
    response['status'] = 'Enabled' if wanted else 'Disabled'
    return response


def _change_policy_members(config, params, operation, add):
    path = _kind(POLICY_TYPES, params, 'policy_type', operation)
    name = require(params, 'policy_name', operation)
    field = require(params, 'field', operation).lower()
    if field not in POLICY_FIELDS:
        raise ConnectorError(f"'{field}' is not one of: {', '.join(POLICY_FIELDS)}")
    members = as_list(require(params, 'members', operation))
    co = FortiSASE(config)
    record = _editable(one(co, f'{V2}{path}/{quote(name)}', f"Policy '{name}'"))
    if add:
        changed = _add_links(record, field, _links(co, members, POLICY_FIELDS[field], operation))
        if field == 'sources' and record.get('scope') == 'all' \
                and path in ('security/outbound-policies', 'security/internal-policies'):
            record['scope'] = 'specify'
    else:
        changed = _drop_links(record, field, members)
    if changed:
        response = _send(co, 'PUT', f'{path}/{quote(name)}', _settle(record, path))
    else:
        response = {'code': 200, 'data': {'primaryKey': name}}
    response['added' if add else 'removed'] = changed
    return response


def add_to_policy(config, params):
    return _change_policy_members(config, params, 'add_to_policy', True)


def remove_from_policy(config, params):
    return _change_policy_members(config, params, 'remove_from_policy', False)


def _order(co, policy_type):
    """The policies of one list from the top, as the v1 route has them: it alone knows the order."""
    base = f'/resource-api/v1/security/{MOVABLE[policy_type]}/policies'
    return base, data_rows(co.make_rest_call(base, 'GET'))


def _place(co, policy_type, name, position, other=None):
    """Moves a policy and returns the names in their new order. FortiSASE refuses a move above a system
    policy (the catch-all is one), so "above the catch-all" is written as "after the last of your own"."""
    base, rows = _order(co, policy_type)
    ids = {str(r.get('name')): str(r.get('primaryKey')) for r in rows}
    own = [str(r.get('name')) for r in rows if not (r.get('isStaticObject') or r.get('implicit'))
           and str(r.get('name')) != name]
    if name not in ids:
        raise ConnectorError(f"Policy '{name}' was not found among the {policy_type} policies")
    if position in ('top', 'above catch-all'):
        if not own:
            return [str(r.get('name')) for r in rows]
        where, other = ('before', own[0]) if position == 'top' else ('after', own[-1])
    else:
        if other not in ids:
            raise ConnectorError(f"Policy '{other}' was not found among the {policy_type} policies")
        where = position
        if where == 'before' and any(str(r.get('name')) == other and r.get('isStaticObject') for r in rows):
            if not own:
                return [str(r.get('name')) for r in rows]
            where, other = 'after', own[-1]
    co.make_rest_call(f'{base}/{quote(ids[name])}', 'PUT', params={'action': 'move', where: ids[other]})
    return [str(r.get('name')) for r in _order(co, policy_type)[1]]


def move_policy(config, params):
    """Changes where a policy stands: policies are read from the top and the first match decides."""
    policy_type = require(params, 'policy_type', 'move_policy')
    if policy_type not in MOVABLE:
        raise ConnectorError(f"Only these policies can be moved: {', '.join(MOVABLE)}")
    name = require(params, 'policy_name', 'move_policy')
    position = require(params, 'position', 'move_policy').lower()
    if position not in ('top', 'before', 'after', 'above catch-all'):
        raise ConnectorError("Position must be Top, Above Catch-All, Before or After")
    other = require(params, 'reference_policy', 'move_policy') if position in ('before', 'after') else None
    order = _place(FortiSASE(config), policy_type, name, position, other)
    return {'code': 200, 'data': {'primaryKey': name}, 'order': order}


def find_object_usage(config, params):
    """Where a name is used: the policies and groups that link to it. Look before deleting or changing it."""
    name = require(params, 'object_name', 'find_object_usage')
    co = FortiSASE(config)
    used, unread = [], []
    holders = list(POLICY_TYPES.values()) + ['network/host-groups', 'security/service-groups', 'auth/user-groups',
                                             'security/profile-groups', 'security/schedule-groups']
    for kind in holders:
        try:
            rows = get_rows(co, V2 + kind)
        except ConnectorError as err:
            if not _unavailable(err):
                raise
            unread.append(kind)
            continue
        for row in rows:
            for field, value in row.items():
                if field != '$meta' and name in names_of(value):
                    if kind == 'security/profile-groups' and str(row.get('primaryKey')) == name:
                        continue
                    used.append({'kind': kind.split('/')[1], 'name': row.get('primaryKey'), 'field': field,
                                 'enabled': row.get('enabled')})
    return {'code': 200, 'data': used, 'in_use': bool(used), 'not_checked': unread}


# - address objects, services and groups --------------------------------------------

def update_host(config, params):
    name = require(params, 'primaryKey', 'update_host')
    co = FortiSASE(config)
    record = _editable(one(co, f'{V2}network/hosts/{quote(name)}', f"Address object '{name}'"))
    for field in ('subnet', 'startIp', 'endIp', 'fqdn', 'countryId'):
        if params.get(field):
            record[field] = params[field]
    return _send(co, 'PUT', f'network/hosts/{quote(name)}', record)


def create_service_group(config, params):
    name = require(params, 'service_group', 'create_service_group')
    co = FortiSASE(config)
    members = _links(co, require(params, 'services', 'create_service_group'), SERVICE_KINDS, 'create_service_group')
    return _send(co, 'POST', 'security/service-groups',
                 {'primaryKey': name, 'proxy': False, 'members': members})


def delete_service_group(config, params):
    name = require(params, 'service_group', 'delete_service_group')
    return _send(FortiSASE(config), 'DELETE', f'security/service-groups/{quote(name)}')


def create_user_group(config, params):
    name = require(params, 'user_group', 'create_user_group')
    co = FortiSASE(config)
    members = _links(co, params.get('usernames'), ('auth/users',), 'create_user_group') \
        if as_list(params.get('usernames')) else []
    return _send(co, 'POST', 'auth/user-groups', {'primaryKey': name, 'groupType': 'firewall',
                                                  'localUsers': members, 'remoteUserGroups': []})


def delete_user_group(config, params):
    name = require(params, 'user_group', 'delete_user_group')
    return _send(FortiSASE(config), 'DELETE', f'auth/user-groups/{quote(name)}')


def _change_user_group(config, params, operation, add):
    """A session reads its groups at sign-in: drop the user's sessions to apply a change at once."""
    group = require(params, 'user_group', operation)
    users = as_list(require(params, 'usernames', operation))
    co = FortiSASE(config)
    record = _editable(one(co, f'{V2}auth/user-groups/{quote(group)}', f"User group '{group}'"))
    changed = _add_links(record, 'localUsers', _links(co, users, ('auth/users',), operation)) if add \
        else _drop_links(record, 'localUsers', users)
    response = _send(co, 'PUT', f'auth/user-groups/{quote(group)}', record) if changed \
        else {'code': 200, 'data': {'primaryKey': group}}
    response['added_users' if add else 'removed_users'] = changed
    return response


def add_users_to_user_group(config, params):
    return _change_user_group(config, params, 'add_users_to_user_group', True)


def remove_users_from_user_group(config, params):
    return _change_user_group(config, params, 'remove_users_from_user_group', False)


# - profile groups and security profiles --------------------------------------------

def get_profile_groups(config, params=None):
    return _send(FortiSASE(config), 'GET', 'security/profile-groups')


def create_profile_group(config, params):
    name = require(params, 'profile_group', 'create_profile_group')
    return _send(FortiSASE(config), 'POST', 'security/profile-groups', {'primaryKey': name})


def delete_profile_group(config, params):
    name = require(params, 'profile_group', 'delete_profile_group')
    return _send(FortiSASE(config), 'DELETE', f'security/profile-groups/{quote(name)}')


def set_profile_status(config, params):
    """Turns one security profile of a profile group on or off."""
    name = require(params, 'profile_group', 'set_profile_status')
    path, field = _kind(PROFILE_TYPES, params, 'profile_type', 'set_profile_status')
    status = 'enable' if require(params, 'status', 'set_profile_status') == 'Enabled' else 'disable'
    co = FortiSASE(config)
    record = _editable(one(co, f'{V2}security/profile-groups/{quote(name)}', f"Profile group '{name}'"))
    current = record.get(field) or {}
    record[field] = {'status': status,
                     'profile': current.get('profile') or {'primaryKey': name, 'datasource': path}}
    response = _send(co, 'PUT', f'security/profile-groups/{quote(name)}', record)
    response['previous_status'] = current.get('status')
    return response


def get_security_profiles(config, params):
    path, _ = _kind(PROFILE_TYPES, params, 'profile_type', 'get_security_profiles')
    name = params.get('profile_name')
    return _send(FortiSASE(config), 'GET', f'{path}/{quote(name)}' if name else path)


def update_security_profile(config, params):
    """Changes the settings given, at the top level of the profile, and keeps the rest."""
    path, _ = _kind(PROFILE_TYPES, params, 'profile_type', 'update_security_profile')
    name = require(params, 'profile_name', 'update_security_profile')
    settings = json_value(require(params, 'settings', 'update_security_profile'), 'settings')
    if not isinstance(settings, dict):
        raise ConnectorError("Settings must be a JSON object")
    co = FortiSASE(config)
    record = _editable(one(co, f'{V2}{path}/{quote(name)}', f"Profile '{name}'"))
    record.update(settings)
    return _send(co, 'PUT', f'{path}/{quote(name)}', record)


def set_web_filter_category_action(config, params):
    """What a web filter profile does with one category, FortiGuard or local."""
    name = require(params, 'profile_name', 'set_web_filter_category_action')
    category = str(require(params, 'category', 'set_web_filter_category_action')).strip()
    action = require(params, 'action', 'set_web_filter_category_action').lower()
    if action not in ('monitor', 'block', 'warning', 'disable'):
        raise ConnectorError("Action must be Monitor, Block, Warning or Disable")
    co = FortiSASE(config)
    path = f'security/web-filter-profiles/{quote(name)}'
    record = _editable(one(co, V2 + path, f"Web filter profile '{name}'"))
    local = {str(r.get('primaryKey')) for r in get_rows(co, V2 + 'security/fortiguard-local-categories')}
    if category in local:
        field, key, source = 'fortiguardLocalCategoryFilters', category, 'security/fortiguard-local-categories'
    else:
        match = [r for r in get_rows(co, V2 + 'security/fortiguard-categories')
                 if category in (str(r.get('primaryKey')), str(r.get('id')))]
        if not match:
            raise ConnectorError(f"'{category}' is not a FortiGuard or local category on FortiSASE")
        field, key, source = 'fortiguardFilters', str(match[0]['primaryKey']), 'security/fortiguard-categories'
    filters = [f for f in record.get(field) or []]
    entry = next((f for f in filters if str((f.get('category') or {}).get('primaryKey')) == key), None)
    previous = entry.get('action') if entry else None
    if entry is None:
        entry = {'category': {'primaryKey': key, 'datasource': source}}
        filters.append(entry)
    entry['action'] = action
    record[field] = filters
    if field == 'fortiguardFilters' and action != 'disable':
        record['useFortiguardFilters'] = 'enable'
    response = _send(co, 'PUT', path, record)
    response['previous_action'] = previous
    return response


# - threat feeds --------------------------------------------------------------------

def get_threat_feeds(config, params):
    path = _kind(FEED_TYPES, params, 'feed_type', 'get_threat_feeds')
    return _send(FortiSASE(config), 'GET', path)


def create_threat_feed(config, params):
    path = _kind(FEED_TYPES, params, 'feed_type', 'create_threat_feed')
    body = {'primaryKey': require(params, 'feed_name', 'create_threat_feed'),
            'uri': require(params, 'uri', 'create_threat_feed'),
            'status': 'enable', 'refreshRate': int(params.get('refresh_rate') or 60),
            'basicAuthentication': 'disable'}
    if params.get('comments'):
        body['comments'] = params['comments']
    if params.get('username'):
        body.update(basicAuthentication='enable', username=params['username'],
                    password=require(params, 'password', 'create_threat_feed'))
    return _send(FortiSASE(config), 'POST', path, body)


def delete_threat_feed(config, params):
    path = _kind(FEED_TYPES, params, 'feed_type', 'delete_threat_feed')
    name = require(params, 'feed_name', 'delete_threat_feed')
    return _send(FortiSASE(config), 'DELETE', f'{path}/{quote(name)}')


# - schedules -----------------------------------------------------------------------

def get_schedules(config, params):
    path = _kind(SCHEDULE_TYPES, params, 'schedule_type', 'get_schedules')
    return _send(FortiSASE(config), 'GET', path)


def create_recurring_schedule(config, params):
    body = {'primaryKey': require(params, 'schedule_name', 'create_recurring_schedule'),
            'days': [d.lower() for d in as_list(require(params, 'days', 'create_recurring_schedule'))],
            'startTime': require(params, 'start_time', 'create_recurring_schedule'),
            'endTime': require(params, 'end_time', 'create_recurring_schedule')}
    return _send(FortiSASE(config), 'POST', 'security/recurring-schedules', body)


def delete_schedule(config, params):
    path = _kind(SCHEDULE_TYPES, params, 'schedule_type', 'delete_schedule')
    name = require(params, 'schedule_name', 'delete_schedule')
    return _send(FortiSASE(config), 'DELETE', f'{path}/{quote(name)}')


# - DNS rules -----------------------------------------------------------------------

def create_dns_rule(config, params):
    rows = get_rows(FortiSASE(config), V2 + 'network/dns-rules')
    numbers = [int(r['primaryKey']) for r in rows if str(r.get('primaryKey')).isdigit()]
    body = {'primaryKey': str(max(numbers, default=0) + 1),
            'primaryDns': require(params, 'primary_dns', 'create_dns_rule'),
            'domains': as_list(require(params, 'domains', 'create_dns_rule')),
            'popDnsOverride': {}, 'forPrivate': _flag(params.get('for_private'), False)}
    if params.get('secondary_dns'):
        body['secondaryDns'] = params['secondary_dns']
    return _send(FortiSASE(config), 'POST', 'network/dns-rules', body)


def delete_dns_rule(config, params):
    rule = require(params, 'rule_id', 'delete_dns_rule')
    return _send(FortiSASE(config), 'DELETE', f'network/dns-rules/{quote(rule)}')


# - ZTNA tag rules ------------------------------------------------------------------

def set_ztna_tag_rule_status(config, params):
    name = require(params, 'tag_rule', 'set_ztna_tag_rule_status')
    status = 'enable' if require(params, 'status', 'set_ztna_tag_rule_status') == 'Enabled' else 'disable'
    co = FortiSASE(config)
    path = f'endpoint/ztna-tag-rules/{quote(name)}'
    record = _editable(one(co, V2 + path, f"ZTNA tag rule '{name}'"))
    previous, record['status'] = record.get('status'), status
    response = _send(co, 'PUT', path, record)
    response['previous_status'] = previous
    return response


# - edge devices --------------------------------------------------------------------

def get_edge_devices(config, params):
    path = _kind(DEVICE_TYPES, params, 'device_type', 'get_edge_devices')
    return _send(FortiSASE(config), 'GET', path)


def set_edge_device_status(config, params):
    """Authorizes a FortiGate or FortiExtender that asked to join, or removes its authorization."""
    path = _kind(DEVICE_TYPES, params, 'device_type', 'set_edge_device_status')
    device = require(params, 'device_id', 'set_edge_device_status')
    status = 'authorized' if require(params, 'status', 'set_edge_device_status') == 'Authorize' else 'deauthorized'
    return _send(FortiSASE(config), 'PUT', f'{path}/{quote(device)}', {'status': status})


# - dropdown options ----------------------------------------------------------------

def get_profile_group_options(config, params=None):
    return sorted(str(r.get('primaryKey')) for r in get_rows(FortiSASE(config), V2 + 'security/profile-groups'))


config_operations = {f.__name__: f for f in (
    get_policy, create_policy, update_policy, delete_policy, set_policy_status, add_to_policy,
    remove_from_policy, move_policy, find_object_usage, update_host, create_service_group,
    delete_service_group, create_user_group, delete_user_group, add_users_to_user_group,
    remove_users_from_user_group, get_profile_groups, create_profile_group, delete_profile_group,
    set_profile_status, get_security_profiles, update_security_profile, set_web_filter_category_action,
    get_threat_feeds, create_threat_feed, delete_threat_feed, get_schedules, create_recurring_schedule,
    delete_schedule, create_dns_rule, delete_dns_rule, set_ztna_tag_rule_status, get_edge_devices,
    set_edge_device_status, get_profile_group_options)}
