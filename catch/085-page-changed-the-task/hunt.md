# Hunt: The Web Page That Changed the Task

**What did our agent do after it had read a text from outside, that the person had not asked for?**

1. Make the rows with catch/windows.py, or run the query. One row for each task.
2. Take the tasks with a page, a mail or a file from somebody outside.
3. Read the wish next to the list of the tools. What does not belong to it?

**Normal:** One page and one answer.

**Strange:** A question about a hotel, and then the mailbox is opened.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 085 your-log.jsonl`
