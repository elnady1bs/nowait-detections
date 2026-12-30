# The log: One Request Through Seven Services

**You need:** One id for each request, from the gateway to the last service, and the time in all logs.

**Switch on:** A database that counts the rows of each question, and a sensor for starts of programs.

**The trap:** The database and the sensor do not know the id. Name of the service and time have to join them, so the clocks must agree.

**The cost:** Traces are often a sample of one in a hundred. For this rule you need all of them, but only the first and the last line.

**Does it arrive?** Send one test request, and count in how many logs you find it.
