# Evidence for pack 62

`recorded-events.jsonl` has 15 real CloudTrail events from the public dataset [splunk/attack_data](https://github.com/splunk/attack_data/tree/5950536c6392deaf5332da997ce41c48f4ac4e05/datasets/attack_techniques/T1562.008) (Apache 2.0): the folders `stop_delete_cloudtrail`, `update_cloudtrail` and `put_bucketlifecycle`. We kept the fields that the script reads and replaced the names of people and the account number. The names of trails and buckets are the original ones from the test accounts.

`python3 hunting/quiet_trail.py lab/quiet-trail/recorded-events.jsonl` wrote `results-2026-12-29.txt`.
