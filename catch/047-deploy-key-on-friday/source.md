# The log: The Deploy Key Added on Friday

**You need:** The audit log of your platform with the event for a new deploy key, and the field that says if it may write.

**Switch on:** A rule of the organization that no repository may have deploy keys. GitHub has this setting, and new organizations start with it.

**The trap:** At GitHub the event is called public_key.create, and it is the same for the key of a person and for a deploy key. Look at the fields.

**The cost:** A handful of lines in a year.

**Does it arrive?** Add a key to a test repository, and find it in the log.
