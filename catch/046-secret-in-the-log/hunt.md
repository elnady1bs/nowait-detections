# Hunt: The Secret Printed in the Build Log

**Do our stored build logs have a key in them, in any spelling?**

1. Take the build logs of the last 90 days, and a list with the fingerprints of your secrets.
2. Make the rows with catch/windows.py, or run the query. It reads each word as it is, in base64 and in hex, and also over two lines.
3. For each hit, change the key first and look for the reason after it.

**Normal:** Stars where the runner hid something. Long fingerprints of images and packages.

**Strange:** A long word in a step that only runs tests.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 046 your-log.jsonl`
