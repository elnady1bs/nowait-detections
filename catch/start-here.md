# Start here: one hour with the packs

You need Python with PyYAML, and an export of one of your own logs. Nothing leaves your computer.

1. **Ten minutes.** Run `python3 catch/catch.py --self-test`. You see how many of our own events each rule finds. If the numbers differ from the tests, stop and tell us.
2. **Ten minutes.** Choose the log that you have today. CloudTrail: start with case 4, because root should be quiet, then case 2, case 3, case 5, case 6, case 7, case 8, case 14, case 17 and case 1. The audit log of Entra: case 10. The audit log of Kubernetes: case 25, case 24, case 23, case 30, case 21 and case 22. Flows with the name of the pod: case 26. A sensor on the nodes: case 35, case 32 and case 31. The log of a mesh or of your services: case 36 and case 37. The audit log of your code platform: case 47, because one rule is enough there, then case 49. The events in which the cloud gives out a role: case 51. A sensor on a build machine: case 52. A service that opens links for others: case 65. The exit of an assistant: case 73, because one word is enough there. The documents of an assistant: read case 71 first, because it ends without a rule. Process starts from Sysmon: case 93. Case 9, case 11, case 12, case 13, case 15, case 16, case 18, case 19, case 20, case 27, case 28, case 29, case 33, case 34, case 38, case 39, case 40, case 41, case 42, case 43, case 44, case 45, case 46, case 48, case 50, case 66, case 67, case 68, case 69, case 70, case 72 and case 74 make rows out of events first, with `python3 catch/windows.py`. If you have none of them, read `source.md` in the pack and ask for the log. That is a good result for a first hour.
3. **Twenty minutes.** Export one day as JSON, one event in each line, and run `python3 catch/catch.py 22 your-log.jsonl`. No hit can mean a quiet day or a missing field. So look at one raw event, and check that the fields in `rule.yml` are really there.
4. **Ten minutes.** Take the hits and read `noise.md`. Write down the owner of each honest one.
5. **Ten minutes.** Put `card.md` in the calendar, for two people and one hour.

After this hour you have one hunt, a list of honest events with owners, and a date.
