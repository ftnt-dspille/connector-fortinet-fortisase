# FortiSOAR Fortinet FortiSASE connector

FortiSASE is a cloud-delivered security service edge (SSE) solution that provides always-on secure access to private applications. This connector facilitates automated operations to manage services, hosts, host groups, and policies.

- Name `fortinet-fortisase`, version 1.0.1
- Publisher: Fortinet CSE
- Category: Network Security
- `cs_approved`: true

## Configuration

| Field | Title | Type | Required |
|---|---|---|---|
| `server` | Server URL | text | yes |
| `auth_method` | Authentication Method | select | yes |
| `verify_ssl` | Verify SSL | checkbox | no |

## Operations (10)

| Operation | Title | What it does |
|---|---|---|
| `get_service` | Get Service | Retrieves a service based on the service name you have specified. |
| `get_services` | Get Services List | Retrieves a list of all services. |
| `create_service` | Create Service | Creates a new service based on the primary key, category, protocol and TCP port range you have specified. |
| `delete_service` | Delete Service | Deletes a service based on the primary key you have specified. |
| `get_host` | Get Host | Retrieves a host based on the host name you have specified. |
| `create_host` | Create Host | Creates a new host based on the host name, type and location you have specified. |
| `delete_host` | Delete Host | Deletes a host based on the primary key you have specified. |
| `create_to_hub_policy` | Create To Hub Policy | Creates a new To Hub policy based on the policy configuration you have specified. |
| `create_from_hub_policy` | Create From Hub Policy | Creates a new From Hub policy based on the policy configuration you have specified. |
| `generic_api_call` | Generic API Call | Make a generic API call to Fortinet FortiSASE |

## Installation

Package the `fortinet-fortisase` directory as a `.tgz` whose single top-level
directory is named `fortinet-fortisase` (matching `info.json`), and import it through
**Content Hub > Manage > Import**.

## More in this repo

- `fortinet-fortisase/playbooks/`: sample playbooks shipped with the connector
