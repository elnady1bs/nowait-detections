# Beat this rule: The Security Group Opened for Five Minutes

| What gets past | Why | What helps |
|---|---|---|
| He writes the internet as two halves | 0.0.0.0/1 and 128.0.0.0/1 are the same as everything. | Count the addresses. Alert on every range larger than /8. |
| He changes an old rule and adds none | ModifySecurityGroupRules has another form. | A second rule for this event. |
| He opens 443 and 22 in one call | One web port in the call is enough to make the rule silent. | Look at each port alone. Our small reader cannot do it, and your SIEM can. |
| He opens it for one address, his own | It looks like the work of an administrator. | The list of addresses that your administrators use. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
