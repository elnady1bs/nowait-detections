# Beat this rule: The CronJob in kube-system

| What gets past | Why | What helps |
|---|---|---|
| He puts a bad image under a name that we know | The name is not new. | Signed images, and the fingerprint in the place of the version. |
| He uses a DaemonSet and not a CronJob | It is another kind of object. | The same question for each kind that starts pods. |
| He uses his own namespace | The rule looks at the system. | A list of new images for every namespace, once a day. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
