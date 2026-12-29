# Beat this rule: The Pod That Asked for the Node's Identity

| What gets past | Why | What helps |
|---|---|---|
| He starts a pod on the network of the node | It looks like the node. | Case 22: the pod that asks for the host. |
| He takes the name of the storage driver | The name is allowed. | Who may create pods in kube-system. |
| He reads the keys of another pod | No question to the metadata service. | Case 23, and small rights for each pod. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
