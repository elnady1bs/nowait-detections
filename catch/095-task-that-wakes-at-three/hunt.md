# Hunt: The Task That Wakes at Three

**Which scheduled tasks on our servers start a program from an odd folder?**

1. Take all events 4698 of the last 90 days, or ask each server for its tasks today.
2. Write down only the program, without the name of the task.
3. Cross out the folders for programs. Read what is left.

**Normal:** Updates of products, from the folder of the product.

**Strange:** A shell, a script, a program in a folder for everybody. A task with a boring name.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 095 your-log.jsonl`
