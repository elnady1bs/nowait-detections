# Beat this rule: The Preview That Asked an Inside Address

| What gets past | Why | What helps |
|---|---|---|
| He uses a door with an outside address that trusts us | The connection really goes outside. | Doors that let somebody in because of our own address: close them, or ask for a login. |
| The service works through a proxy | Our service sees only the address of the proxy. | The same rule for the log of the proxy. |
| The inside page has an address that is not on our list | We know the usual ranges and not yours. One that is easy to forget is 100.64.0.0/10, the shared range of providers and some clouds. | Write your own ranges into the rule. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
