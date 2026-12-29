# Hunt: The CronJob in kube-system

**Which jobs in our system namespaces run an image that no other workload uses?**

1. List the CronJobs in kube-system with their images. Leave the version away.
2. Compare with the images of all other workloads.
3. For each name that appears once, ask the platform team who brought it.

**Normal:** A backup and a clean-up, both from your own registry.

**Strange:** A public registry. The word latest. A change by a person and not by the pipeline.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 027 your-log.jsonl`
