# Hunt: The New Binding to Cluster-Admin

**Who has every right in our cluster today, and since when?**

1. List the bindings to cluster-admin, and all roles with a star for resources and verbs.
2. Take every create, update and patch of these objects from the last 90 days.
3. For each name in the lists, find a ticket. No ticket means a question today.

**Normal:** Two or three names from the first day of the cluster.

**Strange:** A service account of a pipeline. A new name inside an old binding. A role with a harmless name and three stars.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 024 your-log.jsonl`
