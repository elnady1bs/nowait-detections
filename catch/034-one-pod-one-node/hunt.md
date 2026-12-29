# Hunt: One Pod, One Node, Every Namespace

**Did the identity of one of our nodes ever come from an address that is not this node?**

1. Write down the addresses of your nodes.
2. Take all requests of system:node: names, and compare the address.
3. Then take the pods that opened the folder of the kubelet, and look at what their node asked in the next ten minutes.

**Normal:** A node reads the secrets of its own pods, also many at once after a restart.

**Strange:** The name of a node with the address of a pod. A pod that opens the key, and secrets from three namespaces right after it.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 034 your-log.jsonl`
