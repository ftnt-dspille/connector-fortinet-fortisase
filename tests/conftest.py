"""Test setup for a checkout without the FortiSOAR runtime.

The connector imports its base classes from ``connectors.core`` on the platform.
Outside a box that module is missing, so the tests stand in a minimal one; the
connector code itself is unchanged.
"""
import logging
import sys
import types

try:
    import connectors.core.connector  # noqa: F401  # the platform's own module, on a box
except ImportError:
    class ConnectorError(Exception):
        pass

    class Connector(object):
        pass

    def get_logger(name):
        return logging.getLogger(name)

    _connector = types.ModuleType("connectors.core.connector")
    _connector.ConnectorError = ConnectorError
    _connector.Connector = Connector
    _connector.get_logger = get_logger
    _core = types.ModuleType("connectors.core")
    _core.connector = _connector
    _root = types.ModuleType("connectors")
    _root.core = _core
    sys.modules.update({"connectors": _root, "connectors.core": _core,
                        "connectors.core.connector": _connector})
