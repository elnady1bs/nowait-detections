# Hunt: The Admission Webhook That Went Missing

**Was the guard at the door of our cluster away in the last 90 days, and who came in?**

1. Take every change of webhook configurations and admission policies. Leave out the tool that renews certificates.
2. Take every request with the annotation failed-open. The server writes it when a guard did not answer.
3. For each gap, list the pods that came in while it was open.

**Normal:** The renewal of a certificate. One planned update in a quarter.

**Strange:** A change of failurePolicy or of namespaceSelector. A privileged pod in the same minutes.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 030 your-log.jsonl`
