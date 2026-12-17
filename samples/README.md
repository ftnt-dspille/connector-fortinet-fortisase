# Sample playbooks

`fortisase-address-to-policy.yaml` is the source of the **Workshop FortiSASE** collection;
`fortisase-address-to-policy.json` is its compiled export. Import the JSON from **Orchestration** >
**Playbooks** > **Import**. Its connector steps use the importing box's default FortiSASE configuration.

| Playbook | What it does |
|---|---|
| Add Address to FortiSASE Policy | Creates an address object, adds it to an address group, puts the group on an outbound policy |
| Block Indicators on FortiSASE | Alert action: adds the alert's IP and domain indicators to a blocklist group (put that group on a deny policy once) |
| Expire FortiSASE Blocks | Removes blocks older than N days from the blocklist group and deletes them. A schedule runs it with the defaults: the SOAR-Blocklist group, 30 days |
| Remove Address from FortiSASE Group | Undo: takes an address out of a group, optionally deletes it |
| FortiSASE Policy Audit | Read-only: disabled, allow-all and non-logging policies, and unused addresses |

All of them run through the connector's **Generic API Call** action and are safe to run again with the same
inputs. Blocks are named `SOAR-BLK-<value>-<YYYYMMDD>`, which is how the expiry playbook finds their age.

Walkthrough with screenshots: the FortiSASE lab in the FortiSOAR NOC automation workshop.

The same five playbooks ship inside the connector package as the **Workshop FortiSASE** collection built by
`fortinet-fortisase/playbooks/build.py` (source: `playbooks/workshop.yaml`). The shipped copy uses the
connector's first-class operations from 1.0.4 wherever one is an exact equivalent; only the outbound-policy
edit stays on **Generic API Call**. This copy keeps every step on **Generic API Call**, which is what the
workshop teaches. `fortisase-address-to-policy.json` is its compiled importable export; the JSON in
`fortinet-fortisase/playbooks/` is compiled from the YAML sources, not this file.
