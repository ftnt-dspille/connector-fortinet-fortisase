"""
Copyright start
MIT License
Copyright (c) 2024 Fortinet Inc
Copyright end

The configuration operations against a small synthetic tenant: what they look up, and what they write.
"""
import importlib
import json

import pytest

import tests.fake_fortisase as fake_fortisase
from connectors.core.connector import ConnectorError

_ops = importlib.import_module('fortinet-fortisase.operations')
_config = importlib.import_module('fortinet-fortisase.operations_config')
_auth = importlib.import_module('fortinet-fortisase.fortisase_api_auth')

CONFIG = fake_fortisase.CONFIG
V2 = CONFIG['server'] + '/resource-api/v2/'
POLICY = 'security/outbound-policies'
V1 = CONFIG['server'] + '/resource-api/v1/security/outbound/policies'


@pytest.fixture
def fake(monkeypatch):
    fake = fake_fortisase.FakeRequests()
    fake_fortisase.default_routes(fake)
    monkeypatch.setattr(_auth, 'requests', fake)
    fake.add('POST', V2 + POLICY, {'code': 200, 'data': {'primaryKey': 'new'}})
    fake.add('GET', V2 + 'security/profile-groups', {'code': 200, 'data': [{'primaryKey': 'default'}]})
    fake.add('GET', V1, {'code': 200, 'data': [
        {'primaryKey': '1', 'name': 'first'}, {'primaryKey': '2', 'name': 'Allow-All', 'isStaticObject': True},
        {'primaryKey': '3', 'name': 'new'}]})
    fake.add('PUT', V1 + '/3', {'code': 200})
    return fake


def sent(fake, method):
    return [c['data'] for c in fake.capture if c['method'] == method and '/oauth/' not in c['url']]


def run(operation, **params):
    return _ops.operations[operation](CONFIG, params)


def test_every_operation_in_info_has_code():
    info = json.load(open('fortinet-fortisase/info.json'))
    names = [o['operation'] for o in info['operations']]
    assert len(names) == len(set(names)) and set(names) <= set(_ops.operations)
    assert set(_config.config_operations) <= set(names)


def test_names_become_links_and_a_deny_has_no_profile_group(fake):
    run('create_policy', policy_type='Internet Access', policy_name='new', action='Deny', sources='hq-servers',
        destinations='branch-blocklist')
    body = sent(fake, 'POST')[-1]
    assert body['sources'] == [{'primaryKey': 'hq-servers', 'datasource': 'network/hosts'}]
    assert body['destinations'] == [{'primaryKey': 'branch-blocklist', 'datasource': 'network/host-groups'}]
    assert body['scope'] == 'specify' and body['captivePortalExempt'] is False and 'profileGroup' not in body


def test_an_accept_without_a_profile_group_is_refused_before_writing(fake):
    with pytest.raises(ConnectorError, match='Profile Group'):
        run('create_policy', policy_type='Internet Access', policy_name='new', action='Accept')
    assert not [c for c in fake.capture if c['method'] == 'POST' and POLICY in c['url']]


def test_an_unknown_name_is_named(fake):
    with pytest.raises(ConnectorError, match='nothing-here'):
        run('create_policy', policy_type='Internet Access', policy_name='new', action='Deny',
            destinations='nothing-here')


def test_a_refused_lookup_is_not_reported_as_a_missing_name(fake):
    fake.add('GET', V2 + 'network/hosts', {'message': 'Unauthorized'}, 401)
    with pytest.raises(ConnectorError, match='401'):
        run('create_policy', policy_type='Internet Access', policy_name='new', action='Deny', sources='hq-servers')
    fake.add('GET', V2 + POLICY, {'message': 'Unauthorized'}, 401)
    with pytest.raises(ConnectorError, match='401'):
        run('find_object_usage', object_name='hq-servers')


def test_a_system_policy_is_left_alone(fake):
    fake.add('GET', V2 + POLICY + '/Implicit', {'code': 200, 'data': [
        {'primaryKey': 'Implicit', 'enabled': True, '$meta': {'static': True}}]})
    with pytest.raises(ConnectorError, match='system object'):
        run('set_policy_status', policy_type='Internet Access', policy_name='Implicit', status='Disabled')
    assert not sent(fake, 'PUT')


def test_where_used_finds_the_group_that_holds_a_host(fake):
    result = run('find_object_usage', object_name='hq-servers')
    assert {'kind': 'host-groups', 'name': 'branch-blocklist', 'field': 'members', 'enabled': None} in result['data']


def test_a_policy_asked_for_switched_off_is_off(fake):
    run('create_policy', policy_type='Internet Access', policy_name='new', action='Deny', enabled='false')
    assert sent(fake, 'POST')[-1]['enabled'] is False


def moves(fake):
    return [c['query'] for c in fake.capture if c['method'] == 'PUT' and c['url'].startswith(V1)]


@pytest.mark.parametrize('position, query', [
    (None, {'action': 'move', 'after': '1'}), ('Top', {'action': 'move', 'before': '1'})])
def test_a_new_policy_is_moved_above_the_catch_all(fake, position, query):
    run('create_policy', policy_type='Internet Access', policy_name='new', action='Deny', position=position)
    assert moves(fake) == [query]


def test_before_a_system_policy_means_after_your_own(fake):
    run('move_policy', policy_type='Internet Access', policy_name='new', position='Before', reference_policy='Allow-All')
    assert moves(fake) == [{'action': 'move', 'after': '1'}]
