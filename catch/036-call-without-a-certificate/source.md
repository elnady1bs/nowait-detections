# The log: The Call Without a Certificate

**You need:** The access log of the mesh, with the kind of TLS and the identity of the other side.

**Switch on:** The strict mode, one service after the other. Istio takes both kinds of calls by default.

**The trap:** In the open mode a call without a certificate is a normal line with code 200. It has no name in it.

**The cost:** Large. Keep the calls without a certificate, and count the rest.

**Does it arrive?** Call a test service without a certificate, and look at the empty field.
