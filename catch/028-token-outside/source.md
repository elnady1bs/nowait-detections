# The log: The Service Account Seen Outside

**You need:** The audit log of the API server. Level Metadata has the address and the id of the token.

**Switch on:** Turn off the automatic token for pods that never talk to the API server.

**The trap:** Behind a load balancer the address can be the one of the load balancer. Check that the real one arrives.

**The cost:** Requests of service accounts are most of the log. Keep the fields, not the bodies.

**Does it arrive?** Look at one request of a pod and find its own name in the event.
