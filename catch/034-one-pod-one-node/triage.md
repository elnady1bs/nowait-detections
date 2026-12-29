# The first ten minutes: One Pod, One Node, Every Namespace

1. Which pod opened the key, and on which node?
2. Which secrets did this node read after it? All of them are known now.
3. Take the node out of service, and remove its certificate from use by replacing the node.
4. Change the secrets of all pods that ran there.
5. How did the pod get a window to the disk? See case 31.
