# The log: The Answer That Was Really a Script

**You need:** A policy for the page, Content-Security-Policy, with an address for reports. And the id of the answer in this address. We used `report-uri`. The newer `report-to` works in all large browsers since March 2026, and a browser that knows it ignores the old one. The field that has to arrive is `reports_of_the_browser`.

**Switch on:** The answer written as text. In a browser this is textContent and not innerHTML.

**The trap:** Without a policy the script runs, and nobody writes anything down.

**The cost:** Few lines. The reports of strangers can also be false, so set a limit.

**Does it arrive?** Put a bold word and a harmless picture tag into a test answer.
