# Hunt: From a Stolen Kubeconfig to a Miner

**Which new workloads of the last 30 days run an image that nobody used before, and from which address were they started?**

1. Make the rows with catch/windows.py, or run the query. One row for each new workload: who, from where, which image, and the processor.
2. Sort by the lowest reading of the processor. Honest work takes breaks.
3. For each new address, ask the person on the phone.

**Normal:** Releases by the pipeline. Reports that are busy for an hour and then stop.

**Strange:** A certificate with a second address. An image from an unknown registry. A curve without one break.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 033 your-log.jsonl`
