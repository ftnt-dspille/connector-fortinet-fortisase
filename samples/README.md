# Sample playbooks

`fortisase-address-to-policy.yaml` is the source of the **Add Address to FortiSASE Policy** playbook:
it creates an address object, adds it to an address group and puts the group on an outbound policy,
all through the connector's **Generic API Call** action. Running it again with the same inputs changes nothing.

`fortisase-address-to-policy.json` is the compiled export: import it from **Orchestration** > **Playbooks** > **Import**.
Its connector steps use the importing box's default FortiSASE configuration.

These files sit outside `fortinet-fortisase/`, so they are not packaged into the connector `.tgz`.
