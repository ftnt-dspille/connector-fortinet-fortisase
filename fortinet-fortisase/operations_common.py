"""
Copyright start
MIT License
Copyright (c) 2024 Fortinet Inc
Copyright end

Helpers shared by the operation modules.
"""

import json
import urllib.parse

from connectors.core.connector import ConnectorError


def require(params, name, operation):
    """A required parameter: empty or missing is a ConnectorError, not a KeyError."""
    value = params.get(name)
    if value is None or value == '':
        raise ConnectorError(f"The '{name}' parameter is required for {operation}")
    return value


def quote(value):
    """Path segments come from the operator: a name with a space or an @ must not
    break the URL."""
    return urllib.parse.quote(str(value), safe='')


def json_value(value, name):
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


def get(co, endpoint):
    return co.make_rest_call(endpoint, 'GET')


def data_rows(response):
    """The envelope every read answers with is {'code': ..., 'data': ...}; a missing or
    empty 'data' is an empty list."""
    if not isinstance(response, dict):
        return []
    data = response.get('data')
    if isinstance(data, list):
        return data
    return []


def distinct_primary_keys(rows):
    return sorted({str(row.get('primaryKey')) for row in rows if isinstance(row, dict) and row.get('primaryKey')})


def get_rows(co, path):
    """A list read, as rows. A refusal is a ConnectorError, never an empty list."""
    response = get(co, path)
    if isinstance(response, dict) and response.get('code') == 404:
        raise ConnectorError('404: ' + ((response.get('error') or {}).get('message') or f'{path} was not found'))
    return data_rows(response)


def one(co, path, what):
    """The object at path, or a ConnectorError that says what is missing."""
    response = get(co, path)
    rows = data_rows(response)
    if response.get('code') == 404 or not rows:
        raise ConnectorError(f"{what} was not found on FortiSASE")
    return rows[0]


def names_of(value):
    """Every linked primaryKey inside a value."""
    if isinstance(value, dict):
        found = {str(value['primaryKey'])} if 'primaryKey' in value else set()
        return found.union(*(names_of(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(*(names_of(v) for v in value))
    return set()
