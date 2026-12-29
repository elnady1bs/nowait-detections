# Hunt: The Command Sent Through the Cloud Agent

**Which commands did somebody send to our servers through the cloud, and what did they do there?**

1. Take every SendCommand event. Write down who sent it and the id of the command.
2. Find the same id on the server. It is a folder in the path of the script that ran.
3. Make three lists: sent by the pipeline, sent by a person, and ran without a sender that you know.

**Normal:** The pipeline at night. A person with a ticket, a few times in a month.

**Strange:** A person at an hour when nobody works. A document with a new name. An id on the server that your cloud log does not have.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 013 your-log.jsonl`
