# Hunt: The Pod That Asked for the Node's Identity

**Which pods talk to the metadata service of the cloud, and which of them have to?**

1. Take the flows from your network plugin or your sensor. The flow log of the cloud does not have them.
2. Keep the destinations 169.254.169.254 and fd00:ec2::254, or the ones of your cloud.
3. Take away the agents on the network of the node. Each name that is left needs a reason.

**Normal:** A storage driver and an agent or two.

**Strange:** A web pod. A pod that tries and gets no answer. A second address over IPv6.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 026 your-log.jsonl`
