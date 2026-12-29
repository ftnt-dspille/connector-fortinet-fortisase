# FortiSOAR Fortinet FortiSASE connector

FortiSASE is a cloud-delivered security service edge (SSE) solution that provides always-on secure access to private applications. This connector facilitates automated operations to manage services, address objects and groups, local web-filter categories, users, endpoints, their sessions and policies: block or unblock an address on a blocklist group, quarantine endpoints, deauthorize user sessions, and pull endpoint posture, vulnerabilities and traffic data from the FortiSASE API.

- Name `fortinet-fortisase`, version 1.1.0
- Publisher: Fortinet
- Category: Network Security
- `cs_approved`: true

## Configuration

| Field | Title | Type | Required |
|---|---|---|---|
| `server` | Server URL | text | yes |
| `auth_method` | Authentication Method | select | yes |
| `auth_server` | Sign-in Server (override), with Username/Password; leave empty for FortiCloud | text | no |
| `verify_ssl` | Verify SSL | checkbox | no |

Reads need a FortiSASE API user with read access; the containment operations
(block by address group, disable a user, deauthorize sessions, quarantine
endpoints) need write access to the objects they touch.

## Operations (66)

### Services

| Operation | Title | What it does |
|---|---|---|
| `get_service` | Get Service | Retrieves a service based on the service name you have specified. |
| `get_services` | Get Services List | Retrieves a list of all services. |
| `create_service` | Create Service | Creates a new service based on the primary key, protocol, category, proxy setting and the TCP (and optionally UDP or SCTP) port ranges you have specified. |
| `delete_service` | Delete Service | Deletes a service based on the primary key you have specified. |
| `get_service_groups` | Get Service Groups | Retrieves the service groups and their service members. |
| `get_service_categories` | Get Service Categories | Retrieves the service categories. |

### Address objects and address groups

| Operation | Title | What it does |
|---|---|---|
| `get_host` | Get Host | Retrieves an address object based on the host name you have specified. |
| `get_hosts` | Get Hosts List | Retrieves the list of all address objects. |
| `create_host` | Create Host | Creates a new address object based on the host name, type and location you have specified. |
| `delete_host` | Delete Host | Deletes an address object based on the primary key you have specified. |
| `get_host_groups` | Get Host Groups | Retrieves the address groups and their members. |
| `get_host_group` | Get Host Group | Retrieves one address group and its members. |
| `create_host_group` | Create Host Group | Creates a new address group, optionally with members. |
| `delete_host_group` | Delete Host Group | Deletes an address group. |
| `add_hosts_to_host_group` | Add Hosts To Host Group | Adds address objects to an address group, keeping its other members. Idempotent. |
| `remove_hosts_from_host_group` | Remove Hosts From Host Group | Takes address objects out of an address group, keeping its other members. The undo of Add Hosts To Host Group. |

Put an address group on a deny outbound policy once and these two operations are the SOC block/unblock pair: every member of that group is blocked.

### Web filter and DNS

| Operation | Title | What it does |
|---|---|---|
| `get_fortiguard_categories` | Get FortiGuard Categories | Retrieves the FortiGuard web-filter categories with their id, group and rating. |
| `get_fortiguard_local_categories` | Get Local Web-Filter Categories | Retrieves the local web-filter categories with their URLs. |
| `get_fortiguard_local_category` | Get Local Web-Filter Category | Retrieves one local web-filter category and its URLs. |
| `create_fortiguard_local_category` | Create Local Web-Filter Category | Creates a new local web-filter category. |
| `update_fortiguard_local_category` | Update Local Web-Filter Category | Replaces the URL list (and optionally the threat weight) of a local web-filter category. |
| `add_urls_to_fortiguard_local_category` | Add URLs To Local Web-Filter Category | Appends URLs to a local web-filter category, keeping its other URLs. Idempotent. |
| `remove_urls_from_fortiguard_local_category` | Remove URLs From Local Web-Filter Category | Takes URLs out of a local web-filter category, keeping its other URLs. |
| `delete_fortiguard_local_category` | Delete Local Web-Filter Category | Deletes a local web-filter category. |
| `get_dns_rules` | Get DNS Rules | Retrieves the internal DNS rules, with their domains and DNS servers. |

### Users and user groups

| Operation | Title | What it does |
|---|---|---|
| `get_users` | Get Users | Retrieves the list of users. |
| `get_user` | Get User | Retrieves one user. |
| `create_user` | Create User | Creates a locally managed (password) user. |
| `delete_user` | Delete User | Deletes a user. |
| `disable_user` | Disable User | Locks a user out of FortiSASE (status disable): the containment for a compromised account. |
| `enable_user` | Enable User | Restores a disabled user (status enable). The undo of Disable User. |
| `get_user_groups` | Get User Groups | Retrieves the user groups with their local users and remote groups. |
| `get_user_group` | Get User Group | Retrieves one user group with its local users and remote groups. |

### Policies

| Operation | Title | What it does |
|---|---|---|
| `get_internal_policies` | Get Internal Policies | Retrieves the internal (to hub) policies. |
| `get_internal_proxy_policies` | Get Internal Proxy Policies | Retrieves the internal proxy policies. |
| `get_internal_reverse_policies` | Get Internal Reverse Policies | Retrieves the internal reverse (from hub) policies. |
| `get_outbound_policies` | Get Outbound Policies | Retrieves the outbound policies. Audit these for disabled, allow-all and non-logging policies. |
| `get_outbound_proxy_policies` | Get Outbound Proxy Policies | Retrieves the outbound proxy (secure web gateway) policies. |
| `get_endpoint_to_endpoint_policies` | Get Endpoint To Endpoint Policies | Retrieves the endpoint-to-endpoint policies. |
| `create_to_hub_policy` | Create To Hub Policy | Creates a new To Hub policy based on the policy configuration you have specified. |
| `create_from_hub_policy` | Create From Hub Policy | Creates a new From Hub policy based on the policy configuration you have specified. |
| `get_endpoint_policies` | Get Endpoint Policies | Retrieves the endpoint (profile) policies. |
| `get_ztna_tag_rules` | Get ZTNA Tag Rules | Retrieves the ZTNA tag rules. |

### Endpoints (managed devices)

| Operation | Title | What it does |
|---|---|---|
| `get_endpoints` | Get Endpoints | Retrieves the managed endpoints with their posture. |
| `get_endpoint` | Get Endpoint | Retrieves one managed endpoint by device id. |
| `get_endpoint_software` | Get Endpoint Software | Retrieves the software inventory of a managed endpoint. |
| `get_endpoint_uid_tags` | Get Endpoint UID Tags | Retrieves the UID (ZTNA) tags of managed endpoints. |
| `get_vulnerabilities` | Get Vulnerabilities | Retrieves the vulnerabilities FortiSASE found on managed endpoints. |
| `get_vulnerable_endpoints` | Get Vulnerable Endpoints | Retrieves the endpoints affected by one vulnerability. |
| `quarantine_endpoints` | Quarantine Endpoints | Isolates managed endpoints from the network. |
| `unquarantine_endpoints` | Unquarantine Endpoints | Returns quarantined endpoints to their prior managed state. The undo of Quarantine Endpoints. |

### Sessions and traffic

| Operation | Title | What it does |
|---|---|---|
| `get_vpn_sessions` | Get VPN Sessions | Retrieves the active VPN sessions per PoP region. |
| `get_swg_sessions` | Get SWG Sessions | Retrieves the active secure web gateway sessions per PoP region. |
| `deauth_vpn_sessions` | Deauthorize VPN Sessions | Drops the VPN sessions of the given users. |
| `deauth_swg_sessions` | Deauthorize SWG Sessions | Drops the secure web gateway sessions of the given users. |
| `get_traffic_history` | Get Traffic History | Retrieves the traffic volume history per PoP region. |

### Secure private access

| Operation | Title | What it does |
|---|---|---|
| `get_spa_network_configuration` | Get SPA Network Configuration | Retrieves the common secure private access network configuration. |
| `get_spa_service_connections` | Get SPA Service Connections | Retrieves the secure private access service connections (FortiGate SPA hubs). |
| `get_spa_service_connection` | Get SPA Service Connection | Retrieves one secure private access service connection. |

### Generic

| Operation | Title | What it does |
|---|---|---|
| `generic_api_call` | Generic API Call | Make a generic API call to Fortinet FortiSASE. |

The six `get_*_options` operations are hidden: they populate the dropdowns (address objects, groups, services, users, user groups, local categories) of the operations above.

## Playbooks

The connector ships three collections (rebuild `playbooks/playbooks.json` with `python3 playbooks/build.py`, which compiles `sample.yaml`, `workshop.yaml` and `playbooks.yaml` through fsrpb and pins every step to the connector's version):

- **Sample - Fortinet FortiSASE**: one single-action playbook per operation example.
- **Workshop FortiSASE** (also the NOC automation walkthrough, see `samples/`): `Add Address to FortiSASE Policy`, `Remove Address from FortiSASE Group`, `Block Indicators on FortiSASE`, `Expire FortiSASE Blocks`, `FortiSASE Policy Audit`.
- **SOC Use-Cases**: `FortiSASE - Block Host` (one-click block on a blocklist group), `FortiSASE - Disconnect User Sessions` (deauthorize VPN and SWG), `FortiSASE - Set User Status` (disable/enable a user), `FortiSASE - Enrich With Endpoint Posture` (post the endpoint's posture on the alert), `FortiSASE - Pull Vulnerability Alerts` (scheduled, deduplicated by sourceId).

## Installation

Package the `fortinet-fortisase` directory as a `.tgz` whose single top-level
directory is named `fortinet-fortisase` (matching `info.json`), and import it through
**Content Hub > Manage > Import**.

## More in this repo

- `fortinet-fortisase/playbooks/`: the playbook sources (`sample.yaml`, `workshop.yaml`, `playbooks.yaml`) and `build.py`; the imported `playbooks.json` is compiled, do not edit it by hand
- `tests/`: offline tests against a synthetic FortiSASE (`pytest`), plus live tests that need a tenant (copy `tests/.env.example` to `tests/.env`)
- `samples/`: the workshop walkthrough the sample collection was built from

## Changelog

- 1.1.1: typed input and output models for every operation (`fortinet-fortisase/typed/`), checked in the tests against the recorded FortiSASE answers.
- 1.1.0: configuration operations (35 new, 101 in all). Policies of all six kinds: create from plain names, change, delete, enable or disable, add and remove sources, destinations, services and users, and move. Find Object Usage lists the policies and groups that use a name. User and service groups, profile groups and their security profiles (including the web filter action for a category), threat feeds, schedules, DNS rules, ZTNA tag rule status, and FortiGate and FortiExtender authorization. The write operations are tested against synthetic data and a local mock. On a live tenant, creating, reading, updating and deleting a switched off Internet Access policy, adding and removing its destinations, and Find Object Usage have been run; moving a policy and the other writes have not. Eleven use-case playbooks: set up the blocklist policy, block a threat feed, set a web category's action, restrict a user and lift the restriction, audit Internet Access policies, delete an unused address object, prepare contractor access, quarantine and release a host, and authorize an edge device.
- 1.0.5: Add/Remove URLs on a local web-filter category take a threat weight and say when `low` was assumed (FortiSASE never returns the current one). Get Endpoint UID Tags returns the tags of the endpoint asked for; it used to return every endpoint. The password sign-in address can be set, for a proxy or a test server. The sign-in request, with its password, is no longer written to the debug log. Not proven: Create To Hub Policy and Create From Hub Policy were only tested offline, never against the real FortiSASE API.
- 1.0.4: broad API coverage (10 operations to 66) and use-case playbooks. Address groups with add/remove members; local web-filter categories with URL add/remove/update; users (get/create/delete/disable/enable) and user groups; all policy reads; managed endpoints (posture, software, UID tags), vulnerabilities and vulnerable endpoints; VPN/SWG sessions with deauthorize; endpoint quarantine/unquarantine; traffic history; secure private access reads; dropdown option helpers. Playbook sources moved to fsrpb YAML (`sample.yaml`, `workshop.yaml`, `playbooks.yaml`) with a `build.py`, and a new SOC use-case collection (block host, disconnect user sessions, set user status, enrich with endpoint posture, pull vulnerability alerts). Fixes a stale Create Host example in the sample playbooks and hardens the workshop playbooks' group/policy reads against null members. Also: `create_service` was never callable against the current API (live-verified): it now sends the required `proxy` property, restricts `protocol` to the API's enum (TCP/UDP/SCTP, ICMP, ICMP6, IP) with the category picked from the tenant's own service categories, parses a string `tcpPortrange` (the platform passes json-typed parameters as strings), and accepts optional UDP/SCTP port ranges. The To Hub / From Hub policy creates send the `policy_config` object itself as the request body (previously the whole parameter wrapper, which the API would reject).
- 1.0.3: `generic_api_call` (PR #4) and an operations-dispatch test.
- 1.0.2: release 1.0.2.
- 1.0.1: fixes for the Create Host action and the demo FortiSASE instance.
