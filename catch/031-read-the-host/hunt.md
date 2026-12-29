# Hunt: The Container That Read the Host

**Which containers open files of the host, and in which folders?**

1. List the workloads with a mount of the host. The object of the pod says it.
2. For each one, write down the folders that it really opened in two weeks.
3. A folder outside this list is the alert. A mount that is larger than the list is a task.

**Normal:** A log agent in the folder of the logs. A driver in its own folder.

**Strange:** The folder of the kubelet, the folder etc, the socket of the container runtime.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 031 your-log.jsonl`
