# The log: The Phone That Kept Asking

**You need:** The system log of your identity provider: Okta, Entra or another one.

**Switch on:** Number matching. The person has to type a number, so a tired yes is not enough.

**The trap:** Okta wrote INVALID_CREDENTIALS for these failed pushes. In our Entra recording the text says that the user declined. One word does not work for both.

**The cost:** Small. These logs belong in every SIEM.

**Does it arrive?** Decline one push of your own and look at how your provider writes it.
