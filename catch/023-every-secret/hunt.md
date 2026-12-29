# Hunt: The Account That Listed Every Secret

**Which accounts read the secrets of the whole cluster in the last 30 days, and which of them have to?**

1. Take the requests on secrets with the verb list or watch where the namespace is empty.
2. Group by account. A cluster with a few controllers has two or three names.
3. For each name, find the chart that brought it. Ask if it can work with one namespace.

**Normal:** An ingress or certificate controller, when it starts and then all day.

**Strange:** A monitoring account with kubectl. A list by a person. Many namespaces, one after the other.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 023 your-log.jsonl`
