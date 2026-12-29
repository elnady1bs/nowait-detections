# A safe test: The Message Nobody Produced

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take a test queue with a test consumer that does nothing.
2. Write one message by hand, without a line in the log of the producer.
3. Wait for the alert with the id.
4. Write one with a trace that you copied. The alert has to come again.
