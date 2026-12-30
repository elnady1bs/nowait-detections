<a href="https://nowaitsec.com"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/banner-dark.png"><img src="docs/img/banner-light.png" alt="No, Wait. detections. Small tools and rules for attacks on AI agents, assistants and build systems. On the right, example findings." width="100%"></picture></a>

[![tests](https://github.com/elnady1bs/nowait-detections/actions/workflows/tests.yml/badge.svg)](https://github.com/elnady1bs/nowait-detections/actions/workflows/tests.yml)

**[Read the articles](https://nowaitsec.com/paths/)** · **[Quick start](#quick-start)** · **[All files](#everything-in-here)** · **[What is tested](#what-is-tested-and-what-is-not)** · **[Report a false alert](https://github.com/elnady1bs/nowait-detections/issues/new/choose)**

Every attack story on [No, Wait.](https://nowaitsec.com) ends with something you can run. It lives here. The scripts in `hunting/` only read: they change nothing, they never run the code they look at, and they send nothing anywhere.

## Catch It Anyway: one hunt to take home

Each case of the series on the site has a folder in [`catch/`](catch): one question for your own log, the rule with its failed versions, the events that we test it with, the first ten minutes after an alert, honest events that look like it, and what still gets past it.

| Case | The question | Log |
|---|---|---|
| [1. The Key Had Another Name on It](catch/001-key-for-somebody-else) | Who made an access key for somebody else, and did that person ask for it? | CloudTrail |
| [2. The Console Door With No Second Lock](catch/002-no-second-lock) | Who came into the cloud console in the last 90 days with only a password? | CloudTrail |
| [3. StopLogging Was the Last Line](catch/003-stop-logging) | Did anybody make our audit trail smaller in the last 90 days? | CloudTrail |
| [4. The Root Account Woke Up](catch/004-root-woke-up) | When did a person last use the root account, and who was it? | CloudTrail |
| [5. The Policy Version That Opened Everything](catch/005-policy-version) | Which policies got a new version in the last 90 days, and what does the new version allow? | CloudTrail |
| [6. The Snapshot Shared With a Stranger](catch/006-snapshot-for-a-stranger) | Which copies of our disks can another account read today? | CloudTrail |
| [7. The Security Group Opened for Five Minutes](catch/007-five-minutes) | Which ports did somebody open for the whole internet in the last 90 days, and for how long? | CloudTrail |
| [8. The Server Role Used From Home](catch/008-role-from-home) | From which addresses were the roles of our servers used in the last 30 days, and are all of them ours? | CloudTrail |
| [9. The Key That Asked Everything First](catch/009-asked-everything) | Which keys asked the most different questions in ten minutes, and are they scanners that we know? | Counted in windows of ten minutes |
| [10. The App That Got a Second Password](catch/010-second-password) | Which apps got a new secret, certificate or trust in the last 90 days, and who added it? | Entra or Microsoft 365 audit log |
| [11. The Phone That Kept Asking](catch/011-phone-kept-asking) | Who refused five or more pushes in ten minutes, and did one of them end with yes? | Counted in windows of ten minutes |
| [12. The Token That Changed Continents](catch/012-changed-continents) | Which sessions were used by two computers in the last 30 days? | Counted for each session |
| [13. The Command Sent Through the Cloud Agent](catch/013-command-through-the-agent) | Which commands did somebody send to our servers through the cloud, and what did they do there? | CloudTrail and process starts, joined |
| [14. The Bucket Rule That Deleted Everything Quietly](catch/014-rule-that-deleted) | Which of our buckets delete files by themselves, and after how many days? | CloudTrail |
| [15. Two Countries, and Why It Is Normal](catch/015-two-countries) | Who moved faster than an airplane last week, and was it only our VPN? | Counted for each change of address |
| [16. The Slow Download From Storage](catch/016-slow-download) | Which identity reads files that it never read before, day after day? | Counted for each identity and day |
| [17. The Function Nobody Deployed From the Pipeline](catch/017-not-from-the-pipeline) | Who changed the code of a function in the last 90 days without the pipeline? | CloudTrail |
| [18. From One Leaked Key to an Empty Bucket](catch/018-empty-bucket) | Which key made a list, read files and removed files on the same day? | Counted for each key and day |
| [19. From Office Admin to Cloud Owner](catch/019-office-to-cloud) | Who can give himself a role in the other cloud, and did anybody do it? | Entra or Microsoft 365 audit log and CloudTrail, joined |
| [20. The Files Were Locked, and the Cloud Did the Work](catch/020-cloud-did-the-work) | Did anybody lock our files with a key that is not ours? | Counted for each hour |
| [21. The Shell Inside the Pod](catch/021-shell-in-the-pod) | Who went into a running pod in the last 30 days, and through which door? | Kubernetes audit log |
| [22. The Pod That Asked for the Host](catch/022-host-pod) | Which workloads broke the baseline, and who let them in? | Kubernetes audit |
| [23. The Account That Listed Every Secret](catch/023-every-secret) | Which accounts read the secrets of the whole cluster in the last 30 days, and which of them have to? | Kubernetes audit log |
| [24. The New Binding to Cluster-Admin](catch/024-new-cluster-admin) | Who has every right in our cluster today, and since when? | Kubernetes audit log |
| [25. The Request From Nobody](catch/025-nobody) | Which answers does our cluster give to somebody who does not say who he is? | Kubernetes audit log |
| [26. The Pod That Asked for the Node's Identity](catch/026-identity-of-the-node) | Which pods talk to the metadata service of the cloud, and which of them have to? | Flows with the name of the pod |
| [27. The CronJob in kube-system](catch/027-cronjob-in-kube-system) | Which jobs in our system namespaces run an image that no other workload uses? | Kubernetes audit log |
| [28. The Service Account Seen Outside](catch/028-token-outside) | Which tokens of our pods were used from an address that is neither a pod nor a node? | Kubernetes audit log |
| [29. The Pod That Asked What It May Do](catch/029-what-may-i-do) | Which programs in our cluster ask what they may do, and what do they look at afterwards? | Kubernetes audit log |
| [30. The Admission Webhook That Went Missing](catch/030-webhook-missing) | Was the guard at the door of our cluster away in the last 90 days, and who came in? | Kubernetes audit log |
| [31. The Container That Read the Host](catch/031-read-the-host) | Which containers open files of the host, and in which folders? | Files that containers open, from a sensor |
| [32. The Image With a Shell It Never Used](catch/032-shell-it-never-used) | Which of our workloads never started a shell in the last two weeks? | Process starts in containers, from a sensor |
| [33. From a Stolen Kubeconfig to a Miner](catch/033-kubeconfig-to-miner) | Which new workloads of the last 30 days run an image that nobody used before, and from which address were they started? | Kubernetes audit log and processor readings |
| [34. One Pod, One Node, Every Namespace](catch/034-one-pod-one-node) | Did the identity of one of our nodes ever come from an address that is not this node? | Kubernetes audit log and files that containers open |
| [35. The Service That Ran a Shell](catch/035-service-that-ran-a-shell) | Which of our services start other programs, and which ones have to? | Process starts in containers, from a sensor |
| [36. The Call Without a Certificate](catch/036-call-without-a-certificate) | Which services still accept calls without a certificate, and from whom? | Access log of the mesh |
| [37. The Admin Route Called From Inside](catch/037-admin-route-from-inside) | Which services called an admin route in the last 30 days, and which of them have a reason? | Log of the called service |
| [38. The User Token That Travelled Too Far](catch/038-token-travelled-too-far) | Which services accept a user token that was not made for them? | Calls between services, with the id of the token |
| [39. The Call Path Nobody Designed](catch/039-path-nobody-designed) | Which pairs of services spoke for the first time this week, although we know both of them? | Calls between services |
| [40. The Service That Knocked on Every Door](catch/040-knocked-on-every-door) | Which workload tried the largest number of different closed doors yesterday? | Connections of pods, from the network plugin |
| [41. The Message Nobody Produced](catch/041-message-nobody-produced) | Which messages did our services read that no service of ours wrote? | Logs of producer and consumer of a queue |
| [42. One Slow Caller, Forty Slow Services](catch/042-one-slow-caller) | Which caller made the most second attempts yesterday, and how many does it usually make? | Counts of calls and second attempts |
| [43. The Sidecar That Saw the Exit](catch/043-sidecar-saw-the-exit) | Which of our services sent data to a new address in the last week, and which entry of the list let them out? | The proxy at the exit, bytes in both directions |
| [44. One Request Through Seven Services](catch/044-seven-services) | Which requests from the internet made our database or a program do something that no visitor needs? | Logs of seven services, the database and a sensor |
| [45. The Tag That Moved Under the Pipeline](catch/045-tag-that-moved) | Which of our workflows use an action by its name, and would take whatever this name means tomorrow? | Runs of the pipeline, with the commit behind each name |
| [46. The Secret Printed in the Build Log](catch/046-secret-in-the-log) | Do our stored build logs have a key in them, in any spelling? | Build logs, and the fingerprints of the secrets |
| [47. The Deploy Key Added on Friday](catch/047-deploy-key-on-friday) | Which keys can write into our repositories without a person, and who made them? | Audit log of the code platform |
| [48. The Branch Rule That Was Off for a Minute](catch/048-rule-off-for-a-minute) | What went into our main branches while the rule was weaker than usual? | Audit log of the code platform, and pushes |
| [49. The Workflow File in a Pull Request](catch/049-workflow-in-a-pull-request) | Who from outside changed our pipeline, or a script that it runs, and did it run before somebody read it? | Pull requests, with the changed files |
| [50. The Pipeline Token Used After the Job](catch/050-token-after-the-job) | Which tokens of our pipeline still open something after their job is over? | The runner, and the log of the called service |
| [51. The Cloud Role Taken by Another Repository](catch/051-role-taken-by-another-repository) | Which repositories and branches really took our role for production in the last month? | The cloud, when it gives out a role |
| [52. The Package That Ran at Install](catch/052-package-at-install) | Whom do our build machines call while they install packages? | Connections of a build machine, from a sensor |
| [53. The Runner That Kept a Guest](catch/053-runner-kept-a-guest) | What is running on our build machines before a job begins? | Programs on a build machine, from a sensor or a script |
| [55. The Clone of Everything](catch/055-clone-of-everything) | Who copied more different repositories this week than a normal person needs? | Clones, from the audit log of the code platform |
| [56. The GitOps Commit With No Ticket](catch/056-commit-with-no-ticket) | Which changes did our cluster take last week that no second person had seen? | The controller that follows a repository, and the reviews |
| [57. The Build That Took Twenty Seconds Longer](catch/057-twenty-seconds-longer) | Whom did our builds call last week, in every step and not only while they install? | Addresses that a build calls, and its times. The times did not help |
| [58. From One Maintainer to Production](catch/058-maintainer-to-production) | Which versions that we built with do not exist in the source of their own project? | The registry, the source, the build and production |
| [59. The Customer Who Read Their Neighbors](catch/059-read-their-neighbors) | Did any customer get something that belongs to another customer? | The log of a service, with the owner of each thing |
| [61. The Error That Told Too Much](catch/061-error-told-too-much) | Did a stranger ever get a page with the names of our files and the numbers of our lines? | Answers of a service, only their shape |
| [62. The Old Version Still Has Visitors](catch/062-old-version-has-visitors) | Which routes of ours answered last month, and are not in our own list? | Routes at the gateway, and a list of them |
| [63. The Field Nobody Sends](catch/063-field-nobody-sends) | Which fields did our service accept last month that are not in its own contract? | Names of the fields in messages |
| [64. Many Failures, Then One Token](catch/064-failures-then-one-token) | Which accounts were tried from many addresses, and did one of them open? | Logins, also the failed ones |
| [65. The Preview That Asked an Inside Address](catch/065-preview-asked-inside) | Did a service that opens links for strangers ever connect to an address inside our network? | The preview service, with both addresses |
| [66. One, Two, Three, Four](catch/066-one-two-three-four) | Does our log say who owns the thing that somebody reads? | A service with numbers. The result is that no rule is worth it |
| [67. The Query That Cost a Thousand](catch/067-query-cost-a-thousand) | Which single request cost us the most work last week, and who sent it? | Queries, with the work behind each one |
| [68. The Buyer Who Never Reads the Page](catch/068-never-reads-the-page) | Which orders were paid without a product page and without a basket? | Steps in a shop |
| [69. The Partner Who Started Lying](catch/069-partner-started-lying) | What do we do with an answer from a partner that is not what we asked for? | Answers of a partner |
| [70. From a Mobile App Key to Every Account](catch/070-mobile-key-every-account) | How many phone numbers did one address ask about without signing in? | Three logs of an app, with address and phone |
| [71. The Document That Gave an Order](catch/071-document-gave-an-order) | What can our assistant do after it has read a document of a stranger? | Documents before the assistant. The result is that no rule is worth it |
| [72. The Answer With a Card Number](catch/072-answer-with-a-card) | Did our assistant ever write a card number into an answer? | The exit of the assistant |
| [73. The Prompt That Came Back Out](catch/073-prompt-came-back-out) | Is there something in our prompt that nobody may read? | The exit of the assistant |
| [74. The Answer That Was Really a Script](catch/074-answer-was-a-script) | Where does our page show an answer of the assistant as a piece of the page and not as text? | Reports of the browser |
| [75. The Key That Bought the Night Shift](catch/075-key-bought-the-night) | Which keys called a model from a region or an address that they had never used before? | CloudTrail, calls to a model |
| [76. The Search That Crossed Two Customers](catch/076-search-crossed-two-customers) | Which pages did our assistant find for a customer, although they belong to another one? | The log of the search, with the owner of each page |
| [77. The Page Edited Before It Was Learned](catch/077-page-edited-before-learning) | Which answers of our assistant changed after an edit that nobody had checked? | The wiki, the nights when the assistant learns, and ten questions |
| [79. Fifty Polite Questions](catch/079-fifty-polite-questions) | Which accounts heard no to many different topics on one day? | Questions to an assistant, only as fingerprints |
| [81. The Tool Called With Strange Arguments](catch/081-strange-arguments) | Which files, customers and addresses did our agents touch that their task did not need? | The log of the tools of an agent, with the real target |
| [82. The MCP Server That Changed Its Description](catch/082-server-changed-its-description) | Do our MCP servers still say the same as on the day when somebody read them? | The list of tools of each MCP server, once a day |
| [83. The Agent That Opened a Shell](catch/083-agent-opened-a-shell) | Which programs did our coding agent start outside of its box? | Process starts, with the box in which each one ran |
| [84. The Agent That Used Your Name](catch/084-agent-used-your-name) | For which actions of our helper is the name on the line not the name of the person who asked? | The log of a service and the log of the helper |
| [85. The Web Page That Changed the Task](catch/085-page-changed-the-task) | What did our agent do after it had read a text from outside, that the person had not asked for? | The wish of the person and the tools that the agent used |
| [86. The Memory Written on Monday](catch/086-memory-from-monday) | What does our agent remember, and who wrote each sentence of it? | The memory of an agent, with the origin of each sentence |
| [88. The Approval Given in Two Seconds](catch/088-approved-in-two-seconds) | Which large actions does an agent start after one click, and could somebody know from the button what will happen? | Clicks. The result is that no rule is worth it |
| [89. One Wrong Answer, Forty Actions](catch/089-one-answer-forty-actions) | Which single answer of our agent moved the most money last month? | Actions of an agent, with the first answer behind them |
| [90. The Agent That Worked While We Slept](catch/090-agent-after-hours) | What did our agents do last week when they had no task? | The board of tasks, and the calls of the tools |
| [92. From a Support Ticket to the Cloud Console](catch/092-ticket-to-the-console) | Which tickets ended with a role that this kind of ticket never needs? | Tickets, agent, identity and cloud |
| [93. The Flag Had Thirty Spellings](catch/093-encoded-powershell) | Which accounts start PowerShell with a coded command? | Process starts |
| [94. The Log That Said It Was Empty](catch/094-log-said-it-was-empty) | Which computers had a log that somebody cleared in the last 90 days? | Events 1102 and 104 of Windows |
| [95. The Task That Wakes at Three](catch/095-task-that-wakes-at-three) | Which scheduled tasks on our servers start a program from an odd folder? | Event 4698 of Windows |
| [96. The Dump File With Every Login](catch/096-dump-with-every-login) | Which programs on our servers may read the memory of the login process? | Sysmon event 10 |
| [97. The Shopping List of Service Tickets](catch/097-list-of-service-tickets) | Did anybody ask for a ticket for an account that no program uses? | Event 4769 on the domain controllers |
| [98. The Replication Nobody Scheduled](catch/098-replication-nobody-planned) | From which addresses did somebody ask for a copy of our directory? | Events 4662 and 4624 on the domain controllers |
| [99. The Service That Lived Twenty Seconds](catch/099-service-lived-twenty-seconds) | Which services on our computers came over the network just before they started? | Events 7045 and 5145 of Windows |
| [100. From One Laptop to the Domain](catch/100-laptop-to-the-domain) | Where did people go from a computer on which somebody had read the login process? | Logons, Sysmon and new services of all computers |

```sh
python3 catch/catch.py                  # what is in here
python3 catch/catch.py 22 audit.log     # one rule over a file on your computer
python3 catch/siem_run.py plan          # what one run in a real Elasticsearch or Splunk would test
```

Never wrote a rule before? [Your first rule](first-rules) has a template, a check that tells you what is missing, and a place for your name.

New here? [One hour with the packs](catch/start-here.md). Somebody has to approve that hour? [One page for your manager](catch/for-your-manager.md).

Can you beat one of these rules? Open an issue with one harmless line that should match and does not. We repair the rule and write your name next to it.

## Start with your question

| You ask | Run this | Needs |
|---|---|---|
| Did somebody make our cloud log quieter? | [`quiet_trail.py`](hunting/quiet_trail.py) | Python and CloudTrail events |
| Is there a logon where the name and the SID belong to two people? | [`ticket_name_and_sid.py`](hunting/ticket_name_and_sid.py) | Python and the events 4624, 4672 and 4769 |
| Did somebody send a field that our page never sends? | [`fields_nobody_asked_for.py`](hunting/fields_nobody_asked_for.py) | Python, the names of the fields in each request, and a list for each route |
| Which links to our storage are out there, and how long do they work? | [`storage_links.py`](hunting/storage_links.py) | Python and a folder with exports of wikis, tickets or mail |
| Was every task between our agents sent by the agent it names? | [`agent_mail_check.py`](hunting/agent_mail_check.py) | Python and the log of the messages |
| Did an answer of our model hold something that a browser would run or fetch? | [`answers_with_markup.py`](hunting/answers_with_markup.py) | Python and the stored answers |
| What did yesterday’s build leave behind? | [`runner_leftovers.py`](hunting/runner_leftovers.py) | Python on the build server |
| Who still calls our services without encryption? | [`mesh_plain_calls.py`](hunting/mesh_plain_calls.py) | Python, the rules of Istio, and the numbers from Prometheus |
| Which programs may read every secret in the cluster, and do they use it? | [`operator_rights.py`](hunting/operator_rights.py) | Python, the roles and bindings of the cluster, and the audit log if you have it |
| Will a downloaded key sink us when it leaks? | [`key_hygiene_posture.py`](hunting/key_hygiene_posture.py) | Python, a description of the service-account key setup |
| Was a service-account key used from a new place, or found in a repo? | [`leaked_key_hunt.py`](hunting/leaked_key_hunt.py) | Python, repo findings, key usages, and cross-account copies |
| Can a bot out-buy our customers for the whole inventory? | [`purchase_bot_posture.py`](hunting/purchase_bot_posture.py) | Python, a description of the purchase-flow setup |
| Did purchases complete faster than a human can? | [`purchase_velocity_hunt.py`](hunting/purchase_velocity_hunt.py) | Python, purchase timings, sources, and resale sightings |
| Can a stranger pose as IT in our chat tool and get in? | [`teams_phish_posture.py`](hunting/teams_phish_posture.py) | Python, a description of the Teams, MFA, and endpoint setup |
| Was an MFA prompt approved with no sign-in the user started? | [`mfa_abuse_hunt.py`](hunting/mfa_abuse_hunt.py) | Python, sign-in events, remote-tool launches, and chat messages |
| Will a vendor role act for anyone who names it? | [`vendor_role_posture.py`](hunting/vendor_role_posture.py) | Python, a description of a cross-account vendor role |
| Was the vendor role assumed without the secret word? | [`vendor_assume_hunt.py`](hunting/vendor_assume_hunt.py) | Python, assume-role events and cross-account copies |
| Could a stolen account stand up a rogue domain controller? | [`ad_dc_posture.py`](hunting/ad_dc_posture.py) | Python, a description of the AD DC and tier-0 setup |
| Is a machine replicating that is not one of our DCs? | [`rogue_dc_hunt.py`](hunting/rogue_dc_hunt.py) | Python, the known-DC list, replication events, and privileged changes |
| Does the image we run match the image we signed? | [`image_trust_posture.py`](hunting/image_trust_posture.py) | Python, a description of the deploy, admission, and registry setup |
| Is a running digest different from the one we signed? | [`image_digest_hunt.py`](hunting/image_digest_hunt.py) | Python, signed vs running digests, and registry events |
| Does loading a model run code on our boxes? | [`model_load_posture.py`](hunting/model_load_posture.py) | Python, a description of the model-load setup |
| Did a model load spawn a process or open a socket? | [`model_load_hunt.py`](hunting/model_load_hunt.py) | Python, model loads marked with spawn and source |
| Could a pasted link aim our server at the cloud keys? | [`fetch_posture.py`](hunting/fetch_posture.py) | Python, a description of a URL-fetch feature |
| Did a server-side fetch reach a link-local address? | [`ssrf_fetch_hunt.py`](hunting/ssrf_fetch_hunt.py) | Python, fetches resolved to their final IP, and role calls |
| Could one stolen VM token read our whole vault? | [`vault_identity_posture.py`](hunting/vault_identity_posture.py) | Python, a description of the VM identity's setup |
| Did a VM read a secret it never reads, or many at once? | [`vault_read_hunt.py`](hunting/vault_read_hunt.py) | Python, a per-identity baseline and the vault reads seen |
| Can a web page command our AI browser agent? | [`agent_action_posture.py`](hunting/agent_action_posture.py) | Python, a description of the agent's setup |
| Did the agent take a sensitive action no user asked for? | [`agent_action_hunt.py`](hunting/agent_action_hunt.py) | Python, agent actions with the instruction behind each |
| Could a forged package name reach our build's secrets? | [`dependency_posture.py`](hunting/dependency_posture.py) | Python, a description of the dependency and build setup |
| Did an unapproved or confusable package enter a build? | [`new_package_hunt.py`](hunting/new_package_hunt.py) | Python, resolved dependencies and install-step network |
| Does our message queue obey any message it is sent? | [`queue_trust_posture.py`](hunting/queue_trust_posture.py) | Python, a description of the broker and its consumers |
| Did a consumer act on a forged or unauthorized message? | [`forged_message_hunt.py`](hunting/forged_message_hunt.py) | Python, consumed actions with the producer behind each |
| Could one stolen identity ransom our S3 data? | [`kms_ransomware_posture.py`](hunting/kms_ransomware_posture.py) | Python, a description of identities, the bucket and backups |
| Is a re-encryption or key-deletion lock-up happening now? | [`reencrypt_hunt.py`](hunting/reencrypt_hunt.py) | Python, S3 and KMS CloudTrail events |
| Can a user forge a certificate that names the admin (ESC1)? | [`adcs_template_posture.py`](hunting/adcs_template_posture.py) | Python, a description of the AD CS templates and CA |
| Was a certificate issued whose subject is not its requester? | [`cert_forgery_hunt.py`](hunting/cert_forgery_hunt.py) | Python, AD CS issuance and Kerberos logon events |
| Is our GitOps repo an unguarded cluster-admin path? | [`gitops_posture.py`](hunting/gitops_posture.py) | Python, a description of the GitOps setup |
| Did the controller deploy something unapproved or privileged? | [`sync_approval_hunt.py`](hunting/sync_approval_hunt.py) | Python, controller sync events with approval status |
| Is any admin endpoint open to a normal user? | [`function_authz_posture.py`](hunting/function_authz_posture.py) | Python, a description of the API's routes |
| Did a non-admin reach an admin function (or self-promote)? | [`role_gap_hunt.py`](hunting/role_gap_hunt.py) | Python, access logs carrying caller and required role |
| Who are our hidden admins (owners of privileged apps)? | [`app_owner_posture.py`](hunting/app_owner_posture.py) | Python, app registrations with permissions and owners |
| Did an app owner mint a secret and crown itself? | [`credential_chain_hunt.py`](hunting/credential_chain_hunt.py) | Python, Entra audit and sign-in events |
| Can one customer's RAG question reach another's data? | [`tenant_filter_posture.py`](hunting/tenant_filter_posture.py) | Python, a description of the retrieval setup |
| Did a retrieval return or plant a chunk across tenants? | [`cross_tenant_hunt.py`](hunting/cross_tenant_hunt.py) | Python, retrieval events with a source-tenant field |
| Which pods can become their node (privileged, host-mounting)? | [`pod_privilege_posture.py`](hunting/pod_privilege_posture.py) | Python, pod specs and your exception list |
| Did a pod escape to a node or spread a privileged DaemonSet? | [`escape_hunt.py`](hunting/escape_hunt.py) | Python, cluster run-time events |
| Is any copy of our data exposed (public backup, stray share)? | [`backup_posture.py`](hunting/backup_posture.py) | Python, a description of buckets, snapshots and backup keys |
| Did a snapshot just get shared to an account we do not own? | [`snapshot_share_hunt.py`](hunting/snapshot_share_hunt.py) | Python, account events and your own-accounts list |
| Can an NTLM relay reach our domain? | [`ad_relay_posture.py`](hunting/ad_relay_posture.py) | Python, a description of the domain's signing, LLMNR and replication rights |
| Is the relay chain running (poisoning or a non-DC DCSync)? | [`dcsync_hunt.py`](hunting/dcsync_hunt.py) | Python, network and directory events |
| Which memory entries could be a plant? | [`agent_memory_audit.py`](hunting/agent_memory_audit.py) | Python, a dump of the agent's memory store |
| Did a planted memory fire? | [`memory_recall_hunt.py`](hunting/memory_recall_hunt.py) | Python, the agent's action log |
| Which workflows run a fork PR's code with secrets? | [`pwn_request_audit.py`](hunting/pwn_request_audit.py) | Python, each workflow's trigger, checkout and token/secret description |
| Did a CI job exfiltrate a secret? | [`ci_egress_hunt.py`](hunting/ci_egress_hunt.py) | Python, a CI job log |
| Which internal services run a privileged function on a direct call? | [`service_authz_audit.py`](hunting/service_authz_audit.py) | Python, each service's authz description |
| Did a request skip the gateway? | [`gateway_skip_hunt.py`](hunting/gateway_skip_hunt.py) | Python, a service-call log |
| Does an endpoint return or accept more fields than the screen shows? | [`api_field_diff.py`](hunting/api_field_diff.py) | Python, each endpoint's declared response and input fields vs the UI |
| Is someone harvesting full objects or mass-assigning fields? | [`api_harvest_hunt.py`](hunting/api_harvest_hunt.py) | Python, an API access log |
| Is device code sign-in open in our tenant? | [`device_code_policy.py`](hunting/device_code_policy.py) | Python, each tenant's device-code Conditional Access setting |
| Did someone complete a device code lure? | [`device_code_signins.py`](hunting/device_code_signins.py) | Python, the Entra sign-in and audit log |
| Could our ingress controller turn one Ingress into a cluster takeover? | [`ingress_controller_audit.py`](hunting/ingress_controller_audit.py) | Python, each controller's version, admission reach and secret scope |
| Did the ingress controller's token harvest secrets across the cluster? | [`ingress_token_hunt.py`](hunting/ingress_token_hunt.py) | Python, the Kubernetes API audit log |
| Which of our chatbot's tools could an injection turn against us? | [`bot_tool_inventory.py`](hunting/bot_tool_inventory.py) | Python, the bot's tool definitions as JSON |
| Did an injection drive the bot across many customers or change without approval? | [`bot_tool_calls_hunt.py`](hunting/bot_tool_calls_hunt.py) | Python, the bot's tool-call log |
| Which of our VMs run as a default service account that holds Editor? | [`default_sa_editor.py`](hunting/default_sa_editor.py) | Python, your project IAM and VM configs as JSON |
| Did a VM's token enumerate the project and make a new key? | [`project_takeover_hunt.py`](hunting/project_takeover_hunt.py) | Python, a cloud audit log |
| Which policies can pass any role to a service? | [`passrole_scope.py`](hunting/passrole_scope.py) | Python, your IAM policies as JSON |
| Did a small role pass a bigger one and run it? | [`passrole_chain.py`](hunting/passrole_chain.py) | Python, CloudTrail events |
| Which accounts skip Kerberos pre-authentication? | [`preauth_disabled.py`](hunting/preauth_disabled.py) | Python, an export of AD accounts |
| Did anyone roast an account for an offline crack? | [`asrep_requests.py`](hunting/asrep_requests.py) | Python, the domain controller's 4768 events |
| Does any API let the token choose how it is verified? | [`jwt_verifier_audit.py`](hunting/jwt_verifier_audit.py) | Python, your verifiers described as JSON |
| Did we accept a token we never really checked? | [`forged_token_in_logs.py`](hunting/forged_token_in_logs.py) | Python, a gateway or API token log |
| What does each Conditional Access policy quietly let through? | [`ca_exclusions.py`](hunting/ca_exclusions.py) | Python, your CA policies as JSON |
| Who has been excluded from the policy for too long? | [`excluded_too_long.py`](hunting/excluded_too_long.py) | Python, the exclusion-group members as JSON |
| Which of our pods ask for the host, and so can own the node? | [`pod_can_escape.py`](hunting/pod_can_escape.py) | Python, your pod manifests |
| Who can create a pod, and so can own a node? | [`who_can_make_pods.py`](hunting/who_can_make_pods.py) | Python, your RBAC as JSON |
| Does one AI agent identity reach more than one tenant? | [`agent_identity_scope.py`](hunting/agent_identity_scope.py) | Python, your agents described as JSON |
| Did an agent act for one tenant on another tenant's data? | [`agent_crossed_tenants.py`](hunting/agent_crossed_tenants.py) | Python, the agent's access log |
| Do our workflows trust an action by a name that can move? | [`pin_actions.py`](hunting/pin_actions.py) | Python, your workflow files |
| Did a workflow print its secrets into the build log? | [`secret_dump_in_logs.py`](hunting/secret_dump_in_logs.py) | Python, a workflow run log |
| Does a repository on my disk hold a trap for a coding agent? | [`find_agent_traps.py`](hunting/find_agent_traps.py) | Python, Git |
| What can a new branch reach in our build? | [`build_reach.py`](hunting/build_reach.py) | Python, Git, PyYAML |
| Who can borrow this AWS role from GitHub? | [`aws_trust_check.py`](hunting/aws_trust_check.py) | Python, the policy as a file |
| Did one of our bots suddenly write with another address? | [`bot_new_email.py`](hunting/bot_new_email.py) | Python, Git |
| Would this service accept a token that was not meant for it? | [`token_check.py`](policy/token_check.py) | Python, a token and the expected audience |
| Is one token being used in more services than it was meant for? | [`token_reuse.py`](hunting/token_reuse.py) | Python, a gateway or access log |
| Does a document carry hidden instructions for an AI that reads it? | [`scan_documents.py`](hunting/scan_documents.py) | Python, the documents as files |
| Did the assistant's answer try to link data out to a strange site? | [`answer_links_out.py`](hunting/answer_links_out.py) | Python, the logged answers |
| Does an AWS role trust a whole GitHub org instead of one repo? | [`role_trust_is_scoped.py`](policy/role_trust_is_scoped.py) | Python, the role's trust policy as a file |
| Which GitHub repos have actually borrowed our roles? | [`who_assumed_the_role.py`](hunting/who_assumed_the_role.py) | Python, CloudTrail events |
| Which of our service accounts would fall to Kerberoasting first? | [`weak_service_accounts.py`](hunting/weak_service_accounts.py) | Python, an export of accounts that have an SPN |
| Did one account ask for a crowd of service tickets at once? | [`roast_bursts.py`](hunting/roast_bursts.py) | Python, the domain controller's 4769 events |
| Did anybody touch our trap service account? | [`honeypot_spn.py`](policy/honeypot_spn.py) | Python, the 4769 events and your trap's name |
| Can one of our customers open the records of another one? | [`two_customers.py`](policy/two_customers.py) | Python, two test customers on your own test system |
| Which doors of our API take a number from outside? | [`doors_with_numbers.py`](hunting/doors_with_numbers.py) | Python, an OpenAPI file |
| Is somebody counting through our customers? | [`who_counts.py`](hunting/who_counts.py) | Python, one access log |
| Which strange apps did our people let into their mail? | [`app_yes_list.py`](hunting/app_yes_list.py) | Python, two exports of Microsoft Graph |
| Who in our company may let a strange app in? | [`who_may_say_yes.py`](policy/who_may_say_yes.py) | Python, two settings as files |
| Which tokens of our cluster never end, and who still uses them? | [`old_tokens.py`](hunting/old_tokens.py) | Python, one list with kubectl, without any token in it |
| Who carries which token, and did one leave the house? | [`token_story.py`](hunting/token_story.py) | Python, the Kubernetes audit log |
| If a thief sits in one program, which others answer him? | [`open_inside.py`](hunting/open_inside.py) | Python, one export with kubectl |
| Which program of ours calls another one for the first time? | [`who_calls_whom.py`](hunting/who_calls_whom.py) | Python, two access logs |
| Which database account can read everything? | [`who_reads_what.sql`](hunting/who_reads_what.sql) | PostgreSQL |
| Who works in our cloud faster than a person, and does something new each time? | [`pace_story.py`](hunting/pace_story.py) | Python, CloudTrail files |
| How fast are we, compared with the known attacks? | [`time_budget.py`](hunting/time_budget.py) | Python, five numbers or a list of old alarms |
| May a machine stop this identity by itself? | [`stop_or_call.py`](policy/stop_or_call.py) | Python, a list that people agreed on |
| Which of our applications still carry the weak version? | [`weak_app.py`](hunting/weak_app.py) | Python, your code folder |
| Did somebody work inside our web server? | [`web_process_story.py`](hunting/web_process_story.py) | Python, exported events |
| A stranger was in this server. Which key do we change first? | [`rotate_list.py`](hunting/rotate_list.py) | Python, only the names of the settings |
| If a thief sits in this pod, what does he have? | [`pod_reach.py`](hunting/pod_reach.py) | Python, one export with kubectl |
| What did the token of this pod do in our cluster? | [`cluster_audit_story.py`](hunting/cluster_audit_story.py) | Python, the Kubernetes audit log |
| Which AWS users and roles belong to nobody, and what could a thief do with them? | [`identity_owners.py`](hunting/identity_owners.py) | Python, two exports of AWS IAM |
| Which Entra applications have no owner, or a secret that nobody expected? | [`app_secrets.py`](hunting/app_secrets.py) | Python, an export of Microsoft Graph |
| A vendor borrowed one of our AWS roles. What did it read? | [`role_story.py`](hunting/role_story.py) | Python, CloudTrail files |
| A short code was typed. Did a stranger add a device? | [`device_code_story.py`](hunting/device_code_story.py) | Python, exported Entra records |
| Does our rule against the short code cover everything? | [`check_access_rules.py`](policy/check_access_rules.py) | Python, exported Conditional Access policies |
| Which tool servers do our AI assistants start, and can they change without us? | [`mcp_inventory.py`](hunting/mcp_inventory.py) | Python 3.11 |
| Is the bad version of a package on this disk? | [`package_on_disk.py`](hunting/package_on_disk.py) | Python |
| Did a tool server change the text that our agent obeys? | [`tool_text_changed.py`](hunting/tool_text_changed.py) | Python, two saved tool lists |
| Which Office files load an outside address by themselves? | [`find_outside_links.py`](hunting/find_outside_links.py) | Python |
| Which Copilot questions are worth a look? | [`copilot_reads.py`](hunting/copilot_reads.py) | Python, a Purview audit export |
| Is this computer safe to clean, before I revoke a token? | [`triage_host.sh`](ir/triage_host.sh) | A shell on Linux or Mac |

## Quick start

```sh
git clone https://github.com/elnady1bs/nowait-detections
cd nowait-detections
pip install pyyaml
python3 hunting/build_reach.py ~/code/your-repo
```

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/reach-dark.png"><img src="docs/img/reach-light.png" alt="Output of build_reach.py on a small test repository: a job on the branch probe-1 can read all secrets, and the release job on main has an environment." width="780"></picture>

`OPEN` means that any branch can reach it. `check` means that there is an environment in front: look at its rules, because an environment without a rule stops nobody.

The same idea for the cloud. Save the trust policy of a role and see who gets in:

```sh
aws iam get-role --role-name deploy --query Role.AssumeRolePolicyDocument > trust.json
python3 hunting/aws_trust_check.py trust.json --repo acme/shop
```

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/trust-dark.png"><img src="docs/img/trust-light.png" alt="Output of aws_trust_check.py: a new branch and a pull request can borrow the role, and both should be out." width="780"></picture>

Both pictures show real output from a small test repository and a policy that we made.

## Everything in here

<details open>
<summary><b>Pack 62: The Logs Went Quiet at Night</b></summary>

One administrator can stop the cloud log. A quieter way leaves it on and deletes the files after a day. The story is not on the site yet.

| File | What it does | State |
|---|---|---|
| [`hunting/quiet_trail.py`](hunting/quiet_trail.py) | Did somebody make our cloud log quieter? | Unit tests |
| [`lab/quiet-trail/`](lab/quiet-trail) | Nine of 15 real events made the log quieter, and five of them only changed how long the files live | Run, results in the folder |

It does not see an attacker who works in a region that you never record.

</details>

<details>
<summary><b>Pack 61: The Ticket That Never Ended</b></summary>

Who has the key of krbtgt writes his own tickets. One reset does not end them. The story is not on the site yet.

| File | What it does | State |
|---|---|---|
| [`hunting/ticket_name_and_sid.py`](hunting/ticket_name_and_sid.py) | Is there a logon where the name and the SID belong to two people? | Unit tests |
| [`lab/old-ticket/`](lab/old-ticket) | A model of the two keys, and a public recording of a forged ticket: the name says fakeuser, the SID says Administrator | Run, results in the folder |

A careful forger uses a real name with its own SID, and this script does not see it.

</details>

<details>
<summary><b>Pack 60: The Hidden Field That Made You an Admin</b></summary>

The page sends a name and a phone number. The API saves whatever arrives, also a role. The story is not on the site yet.

| File | What it does | State |
|---|---|---|
| [`hunting/fields_nobody_asked_for.py`](hunting/fields_nobody_asked_for.py) | Did somebody send a field that our page never sends? | Unit tests |
| [`lab/hidden-field/`](lab/hidden-field) | A real HTTP server, four ways to save. A list of forbidden fields still let two of three attacks through | Run, results in the folder |

Log the names of the fields, never the values.

</details>

<details>
<summary><b>Pack 59: The Storage Link With No End Date</b></summary>

A link with a signature opens the storage for everybody who has it, for as long as it says. The story is not on the site yet.

| File | What it does | State |
|---|---|---|
| [`hunting/storage_links.py`](hunting/storage_links.py) | Which links to our storage are out there, and how long do they work? | Unit tests |
| [`lab/storage-link/`](lab/storage-link) | Azurite, the emulator of Microsoft. The link opened other files too, and only a new key stopped it, for the honest partner as well | Run, results in the folder |

It never prints the signature.

</details>

<details>
<summary><b>Pack 58: The Agent That Believed Another Agent</b></summary>

One agent asks another to pay. The second one checks nothing but the name in the message. The story is not on the site yet.

| File | What it does | State |
|---|---|---|
| [`hunting/agent_mail_check.py`](hunting/agent_mail_check.py) | Was every task between our agents sent by the agent it names? | Unit tests |
| [`lab/agent-messages/`](lab/agent-messages) | Five messages against five sets of checks, with real signatures. A signature does not stop an honest agent that was fooled | Run, results in the folder |

The agents are a few lines of code. There is no model in it.

</details>

<details>
<summary><b>Pack 57: The Answer That Became a Script</b></summary>

The web page shows what the model wrote. If it shows it as HTML, the reader’s browser does what the text says. The story is not on the site yet.

| File | What it does | State |
|---|---|---|
| [`hunting/answers_with_markup.py`](hunting/answers_with_markup.py) | Did an answer of our model hold something that a browser would run or fetch? | Unit tests |
| [`lab/model-answer/`](lab/model-answer) | Five answers on six pages in a real Chromium. A cleaner stopped the code, and the picture still carried the data away | Run, results in the folder |

We wrote the answers. No model was asked.

</details>

<details>
<summary><b>Pack 56: The Runner That Remembered Yesterday</b></summary>

A build server that is never rebuilt keeps what the last job left: a git hook, a false program, a process that still runs. The story is not on the site yet.

| File | What it does | State |
|---|---|---|
| [`hunting/runner_leftovers.py`](hunting/runner_leftovers.py) | What did yesterday’s build leave behind? | Unit tests |
| [`lab/runner-yesterday/`](lab/runner-yesterday) | Two real jobs in a row. Deleting the work folder changed nothing: the key was caught three times | Run, results in the folder |

A program that is still running is not a file. Look at the processes too.

</details>

<details>
<summary><b>Pack 55: The Encryption That Was Optional</b></summary>

A mesh in its permissive mode takes encrypted and plain calls on the same port. The stranger uses the second door. [Read the story](https://nowaitsec.com/paths/the-encryption-that-was-optional/).

| File | What it does | State |
|---|---|---|
| [`hunting/mesh_plain_calls.py`](hunting/mesh_plain_calls.py) | Who still calls our services without encryption? | Unit tests |
| [`lab/mesh-both-doors/`](lab/mesh-both-doors) | Real sockets and certificates with our own small proxy, not Istio. A list of callers stops the stranger even in the permissive mode | Run, results in the folder |

A plain call shows its token on the wire even when the server refuses it.

</details>

<details>
<summary><b>Pack 54: The Operator With Rights to Everything</b></summary>

One command installs an operator and gives its account rights over the whole cluster. Whoever takes its pod gets them too. [Read the story](https://nowaitsec.com/paths/the-operator-with-rights-to-everything/).

| File | What it does | State |
|---|---|---|
| [`hunting/operator_rights.py`](hunting/operator_rights.py) | Which programs may read every secret in the cluster, and do they use it? | Unit tests |
| [`lab/operator-rights/`](lab/operator-rights) | A real Kubernetes API server. With the role from the chart: every secret and a program on every node. With a role in two namespaces: refused | Run, results in the folder |

It reads bindings for the whole cluster only, and does not follow groups.

</details>

<details>
<summary><b>Pack 53: The Key File in the Notebook</b></summary>

A downloadable service-account key is a file with no expiry and no binding, so it travels, into a repo, a drive, a laptop, and keeps authenticating as the account forever; because the account is usually over-scoped, a leaked copy reads the whole data lake (T1552.001 → T1078.004 → T1537). The fix is short-lived workload identity instead of downloadable keys, binding and least privilege, secret scanning of repos and history, and an alert on a key used from a new place. [Read the story](https://nowaitsec.com/paths/the-key-file-in-the-notebook/).

| File | What it does | State |
|---|---|---|
| [`hunting/key_hygiene_posture.py`](hunting/key_hygiene_posture.py) | Flags downloadable long-lived keys allowed (sorted first), no secret scanning, broad account scope, and no new-source alert. `--gate` fails on any | Unit tests |
| [`hunting/leaked_key_hunt.py`](hunting/leaked_key_hunt.py) | Flags a key file found in a repo or git history (sorted first), a key used from a source the workload never uses, and a cross-account copy | Unit tests with sample events |
| [`lab/notebook-key/`](lab/notebook-key) | A leaked key against setups: a downloadable key on a broad account reads the lake; short-lived identity leaves no key, secret scanning catches it before use, and least privilege bounds a used key to one bucket | Run, results in the folder |

The lab models the key existing, being used or caught, and the read, no real cloud. The posture scanner finds the downloadable-key gap; the hunt catches the key in a repo and the key used from a new place.

</details>

<details>
<summary><b>Pack 52: The Bot That Bought Every Ticket</b></summary>

Scalping is business-logic abuse: the purchase flow does exactly what it is built to do, bought at machine speed from an army of accounts, driving the purchase API directly past the page's defenses, carting and checking out faster than a human, then reselling (T1583.006 → T1119 → T1657). The fix is to require verified accounts and stop mass signups, enforce bot defense, a fair queue, and per-customer caps on the API itself, and detect machine-speed buying and the resale pattern. [Read the story](https://nowaitsec.com/paths/the-bot-that-bought-every-ticket/).

| File | What it does | State |
|---|---|---|
| [`hunting/purchase_bot_posture.py`](hunting/purchase_bot_posture.py) | Flags controls only on the page not the API (sorted first), no server-side per-customer cap, mass signup not stopped, and no velocity/resale detection. `--gate` fails on any | Unit tests |
| [`hunting/purchase_velocity_hunt.py`](hunting/purchase_velocity_hunt.py) | Flags a purchase faster than a human can (sorted first), multiple purchases from one shared network, and inventory appearing on a resale site | Unit tests with sample events |
| [`lab/purchase-bot/`](lab/purchase-bot) | A bot harvest against setups: page-only controls lose the sale; API controls block the machine-speed buying; and a per-customer cap bounds the take only once mass signup is also stopped | Run, results in the folder |

The lab models the harvest succeeding or not, no real store. The posture scanner finds the page-only blind spot; the hunt catches the superhuman purchase and the resale pattern.

</details>

<details>
<summary><b>Pack 51: The Teams Message From "IT"</b></summary>

Anti-phishing training and gateways watch email, so an attacker messages staff in Teams posing as the help desk, from an outside tenant the company left open, and talks them into approving an MFA prompt or installing a remote-access tool (T1566.003 → T1621 → T1219). The fix is to restrict and label external Teams senders, use phishing-resistant MFA (number matching or FIDO2), block unapproved remote tools, and train staff that IT will never ask this in chat. [Read the story](https://nowaitsec.com/paths/the-teams-message-from-it/).

| File | What it does | State |
|---|---|---|
| [`hunting/teams_phish_posture.py`](hunting/teams_phish_posture.py) | Flags Teams open to outside messages (sorted first), approvable MFA, unblocked remote tools, and no training or alerting. `--gate` fails on any | Unit tests |
| [`hunting/mfa_abuse_hunt.py`](hunting/mfa_abuse_hunt.py) | Flags an MFA approval with no sign-in the user started (sorted first), a remote-tool launch after a chat, and an external sender posing as IT | Unit tests with sample events |
| [`lab/teams-it/`](lab/teams-it) | A help-desk lure against setups: open and approvable lets the attacker in; restricting messaging stops the lure; and once it reaches, each payoff (the MFA prompt, the remote tool) must be closed on its own | Run, results in the folder |

The lab models the lure reaching and each payoff landing or not, no real user. The posture scanner finds the email-only blind spot; the hunt catches the approval with no sign-in and the tool after a chat.

</details>

<details>
<summary><b>Pack 50: The Vendor Role Without a Secret Word</b></summary>

A cross-account role a SaaS vendor can assume is a confused deputy unless it requires a shared ExternalId proving the request is yours. Without it, the vendor assumes your role for anyone who names it, another customer or anyone who learns your role ARN, and reads and exfiltrates your data as itself (T1199 → T1078.004 → T1537). The fix is to require a shared ExternalId, pin the vendor's exact principal, scope the role to least privilege, and alert on an odd assume or cross-account copy. [Read the story](https://nowaitsec.com/paths/the-vendor-role-without-a-secret-word/).

| File | What it does | State |
|---|---|---|
| [`hunting/vendor_role_posture.py`](hunting/vendor_role_posture.py) | Flags a role with no ExternalId condition (sorted first), a broad principal, broad permissions, and no odd-assume alert. `--gate` fails on any | Unit tests |
| [`hunting/vendor_assume_hunt.py`](hunting/vendor_assume_hunt.py) | Flags an assume with no ExternalId (sorted first), an assume from a non-vendor account, and data copied to an account you do not own | Unit tests with sample events |
| [`lab/vendor-deputy/`](lab/vendor-deputy) | A confused-deputy and a direct assume against setups: no controls lets the attacker in; the ExternalId stops the deputy, the principal pin stops the direct assume, and the real vendor still gets in | Run, results in the folder |

The lab models the assume succeeding or not, no real cloud. The posture scanner finds the confused-deputy role; the hunt catches the assume with no secret word and the data leaving to an account you do not own.

</details>

<details>
<summary><b>Pack 49: The Computer That Said It Was a Domain Controller</b></summary>

Domain controllers accept each other's replicated changes by role, so an attacker with high privilege can register a rogue DC, push a change (a new Domain Admin, SID history, a GPO) straight into the directory through replication, bypassing the tools that write change logs, and DCSync every hash (T1207 → T1484.001 → T1003.006). The fix is to hold DC-registration and replication rights in a tiny tiered set, accept replication only from known DCs, make changes through logged tools, and alert on an unknown replication peer. [Read the story](https://nowaitsec.com/paths/the-computer-that-said-it-was-a-domain-controller/).

| File | What it does | State |
|---|---|---|
| [`hunting/ad_dc_posture.py`](hunting/ad_dc_posture.py) | Flags broadly-held DC-registration rights (sorted first), replication accepted from any peer, no state-vs-log reconciliation, and unprotected tier-0. `--gate` fails on any | Unit tests |
| [`hunting/rogue_dc_hunt.py`](hunting/rogue_dc_hunt.py) | Flags replication from a machine not on the known-DC list (sorted first) and a privileged change with no change-log record | Unit tests with sample events |
| [`lab/rogue-dc/`](lab/rogue-dc) | A rogue-DC push against four setups: broad rights with no peer check and no reconciliation lands a silent change; tiered rights, known-peers-only replication, or reconciliation each block or reveal it | Run, results in the folder |

The lab models the rogue registration, the push, and the detection as happening or not, no real AD. The posture scanner finds the broad-privilege gap; the hunt catches the peer that is not a DC and the change with no log.

</details>

<details>
<summary><b>Pack 48: The Image Was Signed. The Tag Moved.</b></summary>

An image digest names exact bytes and cannot move; a tag is a label that can be repointed. Signing signs the digest, but deploying by tag lets an attacker with push access move the tag to their image, and a loose admission check (a signature exists for the reference) passes it while the real signature sits on the old digest (T1525 → T1610 → T1059.004). The fix is to deploy by digest, verify the exact signed digest at admission, make tags immutable, and alert on a running digest that differs from the signed one. [Read the story](https://nowaitsec.com/paths/the-image-was-signed-the-tag-moved/).

| File | What it does | State |
|---|---|---|
| [`hunting/image_trust_posture.py`](hunting/image_trust_posture.py) | Flags deploying by a movable tag (sorted first), admission checking only that a signature exists, mutable tags, and no mismatch alert. `--gate` fails on any | Unit tests |
| [`hunting/image_digest_hunt.py`](hunting/image_digest_hunt.py) | Flags a workload whose running digest is not the signed one (sorted first), a tag move or push-over, and a push by an unexpected identity | Unit tests with sample events |
| [`lab/image-swap/`](lab/image-swap) | A tag-move against four setups: mutable tags with a tag deploy and a signature-exists check runs the swap; immutable tags, a digest pin, or signed-digest admission each stop it | Run, results in the folder |

The lab models the tag move and the swapped run as happening or not, no real cluster. The posture scanner finds the sign-one-run-another gap; the hunt catches the running digest that is not the signed one.

</details>

<details>
<summary><b>Pack 47: The Model File That Ran Code</b></summary>

Many model formats (pickle, PyTorch .pt, joblib, old Keras) execute code when deserialized, so loading an untrusted model from a hub runs the attacker's code on the training or serving box, which holds cloud credentials, data, and GPUs (T1195.002 → T1204 → T1059.006). The fix is to load only a non-executing format such as safetensors, sandbox any executing load, verify provenance, and alert on a load that spawns a process. [Read the story](https://nowaitsec.com/paths/the-model-file-that-ran-code/).

| File | What it does | State |
|---|---|---|
| [`hunting/model_load_posture.py`](hunting/model_load_posture.py) | Flags loading an executing format (the code path, sorted first), no sandbox for untrusted loads, no provenance verification, and no alert on a load that spawns. `--gate` fails on any | Unit tests |
| [`hunting/model_load_hunt.py`](hunting/model_load_hunt.py) | Flags a model load that spawned a process or opened a connection (sorted first) and a load from an unverified source | Unit tests with sample events |
| [`lab/model-load/`](lab/model-load) | A poisoned, unsigned model against four setups: an executing format loaded raw steals the keys; provenance verification, a non-executing format, or a sandbox each stop it | Run, results in the folder |

The lab models the load running code and stealing as happening or not, no real model. The posture scanner finds the executing load path; the hunt catches the load that behaved like a program.

</details>

<details>
<summary><b>Pack 46: The Link Preview That Read the Cloud Keys</b></summary>

A feature that fetches a user-supplied URL (a link preview, a webhook, an avatar import) makes a request from inside your network with the server's cloud identity. Point it at the metadata address and the server returns the cloud keys, which read the cloud storage the role can see (T1190 → T1552.005 → T1530). The fix is to allow-list the destination, block the app's egress to the metadata and internal ranges, decide on the final IP not the typed string, and require IMDSv2. [Read the story](https://nowaitsec.com/paths/the-link-preview-that-read-the-cloud-keys/).

| File | What it does | State |
|---|---|---|
| [`hunting/fetch_posture.py`](hunting/fetch_posture.py) | Flags a fetcher with no destination allow-list (sorted first), open egress to internal ranges, validation of the typed string instead of the final IP, and no IMDSv2. `--gate` fails on any | Unit tests |
| [`hunting/ssrf_fetch_hunt.py`](hunting/ssrf_fetch_hunt.py) | Flags a server-side fetch whose final IP is link-local, loopback, or private (sorted first) and an app-role call from a place it never used, with a small internal-IP classifier | Unit tests with sample events |
| [`lab/ssrf-fetch/`](lab/ssrf-fetch) | A redirect-to-metadata fetch against four setups: no final-IP check with open egress steals the keys; the final-IP check, the egress block, or IMDSv2 each stop it | Run, results in the folder |

The lab models the fetch reaching metadata and the token as granted or denied, no real network. The posture scanner finds the over-permissive fetcher; the hunt catches the fetch that resolved inside.

</details>

<details>
<summary><b>Pack 45: The VM That Could Read the Vault</b></summary>

A cloud VM has an identity (an IAM role or managed identity) that reads a secret from the vault without a password. That identity is often granted read on the whole vault, so an attacker who reaches the box and asks the metadata address for the VM's token can read every secret, not the one the service uses (T1190 → T1552.005 → T1555.006). The fix is to scope the identity to its named secrets, require IMDSv2 so an SSRF cannot mint the token, keep secrets short-lived, and alert on broad reads. [Read the story](https://nowaitsec.com/paths/the-vm-that-could-read-the-vault/).

| File | What it does | State |
|---|---|---|
| [`hunting/vault_identity_posture.py`](hunting/vault_identity_posture.py) | Flags a wildcard vault grant (the blast radius, sorted first), a metadata service that is not IMDSv2-only, long-lived secrets, and no per-identity read alert. `--gate` fails on any | Unit tests |
| [`hunting/vault_read_hunt.py`](hunting/vault_read_hunt.py) | Flags a read of a secret outside an identity's normal set (sorted first), a read count above its baseline, and a metadata call from an unexpected caller | Unit tests with sample events |
| [`lab/vm-vault/`](lab/vm-vault) | An SSRF-to-vault chain against four setups: old metadata with a wildcard role drains the vault; IMDSv2 stops the token; a scoped role bounds the read to one secret; both together leave nothing | Run, results in the folder |

The lab models token theft and the read as reached or refused, no real cloud. The posture scanner finds the over-broad identity; the hunt catches the read that does not fit the identity's baseline.

</details>

<details>
<summary><b>Pack 44: The Browser Agent That Clicked for You</b></summary>

An AI browser agent reads the open web and acts in the user's signed-in sessions, so its authority is the user's. A page carries a hidden instruction aimed at the agent, which cannot tell the page's content from the user's instruction and obeys it, sending, sharing, or granting access as the user (T1566 → T1185 → T1567). The fix is to separate instruction from content in the agent's code, gate sensitive actions on explicit user consent, scope the agent's sessions, and sanitize fetched content. [Read the story](https://nowaitsec.com/paths/the-browser-agent-that-clicked-for-you/).

| File | What it does | State |
|---|---|---|
| [`hunting/agent_action_posture.py`](hunting/agent_action_posture.py) | Flags an agent with no structural separation of instruction from content (a page can command it, sorted first), no consent gate on sensitive actions, full ambient sessions, no content sanitization, and no per-action instruction log. `--gate` fails on any | Unit tests |
| [`hunting/agent_action_hunt.py`](hunting/agent_action_hunt.py) | Flags a sensitive action with no user instruction behind it (the hijack, sorted first) and an action that sent data to a destination taken from page content | Unit tests with sample events |
| [`lab/agent-injection/`](lab/agent-injection) | A page-injected instruction against four setups: a prompt-only rule with no gate acts as the user; structural separation stops the command; a consent gate stops a bent model's sensitive action; a non-sensitive action still slips the gate | Run, results in the folder |

The lab models an action as taken or not, no real browser. The posture scanner finds the trusting agent; the hunt catches the action no user asked for.

</details>

<details>
<summary><b>Pack 43: The Package With a Familiar Name</b></summary>

Developers and AI tools install packages by name from a public registry, trusting a forgeable string. An attacker publishes a package under a familiar name, a typo, an internal name claimed on public with a higher version (dependency confusion), or a name an AI tool invents (slopsquatting). The install script runs on the CI runner and reads the pipeline's secrets (T1608 → T1195.001 → T1552.001). The fix is to pin from a private registry with no public fallback, disable install scripts, sandbox the build, and keep secrets out of reach. [Read the story](https://nowaitsec.com/paths/the-package-with-a-familiar-name/).

| File | What it does | State |
|---|---|---|
| [`hunting/dependency_posture.py`](hunting/dependency_posture.py) | Flags a resolver with a public fallback for internal scopes (confusion), no integrity-pinned lockfile, enabled install scripts, and secrets or network at install time. `--gate` fails on any | Unit tests |
| [`hunting/new_package_hunt.py`](hunting/new_package_hunt.py) | Flags a dependency not on the allow-list, a name one edit away from an approved one (confusable, sorted first), and an outbound call from an install step | Unit tests with sample events |
| [`lab/dep-confusion/`](lab/dep-confusion) | A forged install against four setups: public fallback with scripts and secrets steals the keys; a private registry refuses it; disabled scripts and a secret-less, network-less sandbox each leave it nothing | Run, results in the folder |

The lab models an install as reached or refused, no real registry. The posture scanner finds the trusting build; the hunt catches the forged name and the exfiltration.

</details>

<details>
<summary><b>Pack 42: The Queue That Believed Every Message</b></summary>

Microservices talk through a message queue, and the consumers act on any message they find: place the order, grant the access, issue the refund. The queue was treated as trusted plumbing, so no consumer checks who produced a message or whether that producer was allowed to ask. Anyone who can publish triggers any action (T1565.002 → T1565). The fix is to authenticate producers at the broker, sign messages, make each consumer authorize the action not just the shape, and record the producer behind every action. [Read the story](https://nowaitsec.com/paths/the-queue-that-believed-every-message/).

| File | What it does | State |
|---|---|---|
| [`hunting/queue_trust_posture.py`](hunting/queue_trust_posture.py) | Flags a broker that accepts anonymous producers, a consumer that checks only the message shape (privileged ones first), and actions taken without recording the producer. `--gate` fails on any | Unit tests |
| [`hunting/forged_message_hunt.py`](hunting/forged_message_hunt.py) | Flags an action taken from a message with no producer, a high-value action from the wrong producer, and a message flood | Unit tests with sample events |
| [`lab/queue-trust/`](lab/queue-trust) | A forged privileged message against four setups: an open broker with a shape-only consumer obeys it; broker auth, producer verification, or action authorization each refuse it | Run, results in the folder |

The lab models a message as obeyed or refused, no real broker. The posture scanner finds the trusting consumer; the hunt needs the producer recorded on each action, or the forgery is invisible.

</details>

<details>
<summary><b>Pack 41: The Files Were Locked With Their Own Cloud Key</b></summary>

Cloud ransomware runs no binary: an identity that can both read S3 data and change its encryption re-encrypts the objects under a key the owner does not control, or schedules the current key for deletion, then deletes the versions so there is no rollback (T1486 → T1490). The data sits in the bucket, unreadable. The fix is to split key use from key administration, keep an immutable backup in a separate account, and page on key deletion, which is reversible for days. [Read the story](https://nowaitsec.com/paths/the-files-were-locked-with-their-own-cloud-key/).

| File | What it does | State |
|---|---|---|
| [`hunting/kms_ransomware_posture.py`](hunting/kms_ransomware_posture.py) | Flags an identity that can both read the data and destroy or swap its key, plus the absence of an immutable off-reach backup and reliance on same-bucket versioning. `--gate` fails on any | Unit tests |
| [`hunting/reencrypt_hunt.py`](hunting/reencrypt_hunt.py) | Flags a re-encryption surge under a foreign key, bulk version deletion with versioning suspended, and a key-deletion scheduling (the reversible countdown, sorted first) | Unit tests with sample events |
| [`lab/cloud-ransomware/`](lab/cloud-ransomware) | The lock-up against four setups: no backup and no cancel loses the data; splitting the key stops the lock; an immutable backup recovers; cancelling the key deletion in time recovers | Run, results in the folder |

The lab models objects as readable or locked, no real cloud. The posture scanner finds the ransomable setup; the hunt catches the slow, loud lock-up in CloudTrail.

</details>

<details>
<summary><b>Pack 40: The Certificate That Made Anyone an Admin</b></summary>

In AD CS, one template left logon-capable, broadly enrollable, and letting the requester supply the subject name (ESC1) is a master key: a low-privileged user enrols a certificate naming the domain admin, the CA issues it, and PKINIT logs them on as the admin (T1649). A certificate outlives a password, so a reset does not evict it, and stealing the CA key mints certs for anyone forever. The fix is to build the subject from the directory, restrict enrolment, and protect the CA key. [Read the story](https://nowaitsec.com/paths/the-certificate-that-made-anyone-an-admin/).

| File | What it does | State |
|---|---|---|
| [`hunting/adcs_template_posture.py`](hunting/adcs_template_posture.py) | Flags ESC1 templates and the ones that let a requester name the subject on a logon cert, plus an exportable CA key and issuance auditing left off. `--gate` fails on any | Unit tests |
| [`hunting/cert_forgery_hunt.py`](hunting/cert_forgery_hunt.py) | Flags a certificate whose subject is not its requester (minus known enrolment agents), an odd privileged PKINIT logon, and a CA key export | Unit tests with sample events |
| [`lab/adcs-esc1/`](lab/adcs-esc1) | The enrol-and-use against four setups: ESC1 issues and a password reset does not evict it; revoking the cert does; a fixed template and approval block issuance | Run, results in the folder |

The lab models enrolment as issued or refused, no real CA. The posture scanner finds the dangerous template; the hunt needs issuance auditing on, or the mismatch is invisible.

</details>

<details>
<summary><b>Pack 39: The Git Repo Was the Real Cluster Admin</b></summary>

GitOps makes the deploy repo the control plane: Argo CD or Flux applies whatever is in it, usually with cluster-admin. So whoever can land a change in the repo administers the cluster, without a cluster login. An attacker gets a buried ClusterRoleBinding merged, the controller applies it with cluster-admin, and the attacker reads the cluster's secrets and pivots (T1195.002 → T1072 → T1610). The fix is to scope the controller, guard the repo path, and verify signatures. [Read the story](https://nowaitsec.com/paths/the-git-repo-was-the-real-cluster-admin/).

| File | What it does | State |
|---|---|---|
| [`hunting/gitops_posture.py`](hunting/gitops_posture.py) | Flags the gaps: a cluster-admin controller (one change is total), a synced branch with no required review or signed commits, and a controller that does not verify signatures. `--gate` fails on any | Unit tests |
| [`hunting/sync_approval_hunt.py`](hunting/sync_approval_hunt.py) | Flags a sync with no matching approval, a sync that deployed a privileged resource, and the controller token used off the controller | Unit tests with sample events |
| [`lab/gitops/`](lab/gitops) | A landed manifest against four setups: no guard with a cluster-admin controller takes the cluster; required review blocks it; signature verification blocks it; a scoped controller caps it to one app | Run, results in the folder |

The lab models the landed change and its blast radius with counts, no real cluster. The posture scanner finds the unguarded path; the hunt needs the sync-to-approval link, or it is blind.

</details>

<details>
<summary><b>Pack 38: The Admin Call That Any User Could Make</b></summary>

An API serves admin functions from the same surface as user functions, and the admin endpoints check that the caller is logged in but not that they hold the admin role, because the authorization was built into the UI that hides the buttons. A normal user who reads the route from the network tab calls the admin endpoint, gets a 200, promotes their own account, and exports the dataset (OWASP API5:2023). Hiding a button is not a check. The fix is a server-side, default-deny role check on every endpoint. [Read the story](https://nowaitsec.com/paths/the-admin-call-any-user-could-make/).

| File | What it does | State |
|---|---|---|
| [`hunting/function_authz_posture.py`](hunting/function_authz_posture.py) | Flags admin endpoints with no server-side role check or a UI-only gate (a user token can call them), and routes with no authorization decision (fail open). `--gate` fails on any | Unit tests |
| [`hunting/role_gap_hunt.py`](hunting/role_gap_hunt.py) | Flags an admin function reached by a caller whose role was below it; a self-targeted role change sorts first; a 403 is never flagged | Unit tests with sample logs |
| [`lab/function-authz/`](lab/function-authz) | A user token calling an admin endpoint against four setups: no server check promotes; a server role check refuses; an unreachable surface refuses; step-up refuses | Run, results in the folder |

The lab models the call as allowed or refused, no real API. The posture scanner finds the open endpoints; the hunt needs the log to carry both roles, or it is blind.

</details>

<details>
<summary><b>Pack 37: The App Owner Was the Real Admin</b></summary>

In Entra, an app registration can hold tenant-wide Graph permissions, and an owner can add a new secret to it and sign in as the app. So the owner of a privileged app is a directory admin who holds no admin role and passes every role review. An attacker who phishes that owner mints a secret, becomes the app, and grants itself a role to stay (T1098.001 → T1098.003). The fix is to shrink the app's permissions, separate who can key it, and block roles to service principals. [Read the story](https://nowaitsec.com/paths/the-app-owner-was-the-real-admin/).

| File | What it does | State |
|---|---|---|
| [`hunting/app_owner_posture.py`](hunting/app_owner_posture.py) | Joins privileged app registrations against their owners and flags the hidden admins: a tenant-wide app with a standing user owner (write sorts first) and an app that can be assigned a directory role. `--gate` fails on any | Unit tests |
| [`hunting/credential_chain_hunt.py`](hunting/credential_chain_hunt.py) | Flags the takeover chain on a privileged app: an unplanned credential added, a sign-in using it, then a role granted by the app; passes planned rotations | Unit tests with sample events |
| [`lab/app-owner/`](lab/app-owner) | The owner path against four setups: full path crowns itself; least privilege reaches little; a separated key blocks it; no role-to-service-principal stops the persistence | Run, results in the folder |

The lab models the keying, the become and the crown with counts, no real tenant. The posture scanner finds the hidden admins; the hunt catches the chain.

</details>

<details>
<summary><b>Pack 36: Two Customers, One Memory</b></summary>

A multi-tenant RAG assistant puts every customer's documents into one shared vector index. A nearest-neighbour search ranks by distance, not by owner, so a customer can ask an ordinary question and get back another customer's chunk, surfaced through the assistant's answer, and can plant a chunk that is retrieved into someone else's session (OWASP LLM08:2025). The boundary has to live inside the search, not in the prompt, which is read after the chunk was already returned. [Read the story](https://nowaitsec.com/paths/two-customers-one-memory/).

| File | What it does | State |
|---|---|---|
| [`hunting/tenant_filter_posture.py`](hunting/tenant_filter_posture.py) | Flags the gaps that let retrieval cross tenants: a shared index with no server-side filter, a filter in the prompt or app instead of the query, a fail-open query, untagged chunks | Unit tests |
| [`hunting/cross_tenant_hunt.py`](hunting/cross_tenant_hunt.py) | Flags a returned chunk whose source tenant differs from the requester (read leak) and a chunk retrieved into a tenant who did not upload it (poisoning); reports a probe burst as context | Unit tests with sample events |
| [`lab/rag-tenant/`](lab/rag-tenant) | A tiny two-tenant store queried four ways: no filter leaks; a prompt-only filter still retrieved the foreign chunk; a query filter and per-tenant namespaces do not leak | Run, results in the folder |

The lab models retrieval with numbers on a line, no real embeddings. The posture scanner is the control; the hunt catches the cross-tenant read and the plant.

</details>

<details>
<summary><b>Pack 35: The Container That Walked Out</b></summary>

A privileged container shares the host's namespaces and devices, so a pod with code in it needs no exploit to escape: it mounts the node's root, reads the kubelet credentials and every co-tenant pod's token, takes the node's cloud role, and deploys a privileged DaemonSet across the fleet (T1611 → T1610). The hard part, escaping the container, was handed over by one flag. The fix is to deny privilege at admission, keep node identities local, and keep tokens off the node disk. [Read the story](https://nowaitsec.com/paths/the-container-that-walked-out/).

| File | What it does | State |
|---|---|---|
| [`hunting/pod_privilege_posture.py`](hunting/pod_privilege_posture.py) | Flags every pod that is privileged, shares a host namespace, or mounts the host filesystem without a recorded exception (privileged sorts first). `--gate` fails on any | Unit tests |
| [`hunting/escape_hunt.py`](hunting/escape_hunt.py) | Flags a container process on a node, a pod reading another pod's token, and a privileged pod or DaemonSet created off the deploy pipeline | Unit tests with sample events |
| [`lab/container-escape/`](lab/container-escape) | The escape against four setups: no controls takes the fleet; a restricted Pod Security Standard denies the escape; a local node identity contains it to one node; tokens off disk leave nothing to steal | Run, results in the folder |

The lab models the escape, the token theft and the fleet spread with no real cluster. The posture scanner is the control; the hunt catches the walk-out and the spread.

</details>

<details>
<summary><b>Pack 34: The Bucket Was Private. The Backup Was Not.</b></summary>

A bucket can be locked and its data still leak, because the attacker never read the bucket: it read a copy. Most data in a cloud account lives more than once, in a backup bucket, a snapshot, a replica, and the copies are made by a different team with looser settings. The attacker reads the open backup and shares a snapshot to an account it owns, restoring it there (T1537). Nothing crosses the company network. The fix is to lock every copy like the source: account-wide Block Public Access, sharing only to accounts you own, and own-key encryption. [Read the story](https://nowaitsec.com/paths/bucket-was-private-the-backup-was-not/).

| File | What it does | State |
|---|---|---|
| [`hunting/backup_posture.py`](hunting/backup_posture.py) | Flags the three exposures: a backup bucket without Block Public Access, a snapshot shared to an account you do not own, and a backup key granting an outside account (active exposure sorted first). `--gate` fails on any | Unit tests |
| [`hunting/snapshot_share_hunt.py`](hunting/snapshot_share_hunt.py) | Flags a snapshot shared to an unknown account, a backup key policy that grew an external principal, and a bulk read of a backup bucket by an unusual principal | Unit tests with sample events |
| [`lab/snapshot-share/`](lab/snapshot-share) | The backup read and the snapshot share against four setups: no controls leaks all; Block Public Access closes the backup; share-to-own-accounts stops the share; own-key encryption makes a shared snapshot a brick | Run, results in the folder |

The lab models the backup read and the account-to-account share with no real cloud. The posture scanner is the control; the hunt catches the share as it happens.

</details>

<details>
<summary><b>Pack 33: One Relay, and the Domain Was Gone</b></summary>

An attacker on the network answers broadcast name lookups (LLMNR/NBT-NS) to become the man in the middle, captures a privileged NTLM sign-in, and relays it, live, to a domain controller's LDAP on an unsigned connection, grants itself replication rights, and runs DCSync to dump every hash (T1557.001 → T1003.006). Nothing is cracked. The fix is to turn off the broadcast, reduce NTLM, sign and channel-bind the directory, and hold replication rights on DCs only. [Read the story](https://nowaitsec.com/paths/one-relay-and-the-domain-was-gone/).

| File | What it does | State |
|---|---|---|
| [`hunting/ad_relay_posture.py`](hunting/ad_relay_posture.py) | Flags the three relay conditions: directory services not requiring signing, OUs still running LLMNR/NBT-NS, and non-DCs holding replication rights (sorted first). `--gate` fails on any | Unit tests |
| [`hunting/dcsync_hunt.py`](hunting/dcsync_hunt.py) | Flags a host answering name lookups it does not own, and a replication (DCSync) request from a host that is not a domain controller | Unit tests with sample events |
| [`lab/ntlm-relay/`](lab/ntlm-relay) | The relay against four setups: unsigned is the whole domain; signing refuses the relay at the door; replication-on-DCs-only caps the prize but the relay still lands | Run, results in the folder |

The lab models the capture, relay and replication with no real directory. The posture scanner is the control; the hunt catches the poisoning and the DCSync.

</details>

<details>
<summary><b>Pack 32: The Memory That Lied Next Week</b></summary>

An agent that writes what it reads into long-term memory can be poisoned: an attacker plants a false fact or standing instruction in a document the agent reads, it is stored, lies dormant, and a later session recalls it as trusted and acts on it, OWASP ASI06, memory and context poisoning. The attack and the damage happen in different sessions. The fix is two joints: recalled memory is data never a command, and only authenticated principals write memory. [Read the story](https://nowaitsec.com/paths/memory-that-lied-next-week/).

| File | What it does | State |
|---|---|---|
| [`hunting/agent_memory_audit.py`](hunting/agent_memory_audit.py) | Reads a dump of the memory store and flags entries with no recorded source or an untrusted one, and instruction-shaped entries. `--gate` fails on a no-source/untrusted entry | Unit tests |
| [`hunting/memory_recall_hunt.py`](hunting/memory_recall_hunt.py) | Reads the agent's action log and flags a sensitive read or send driven by a recalled memory with no cause in the session | Unit tests with sample events |
| [`lab/memory-poison/`](lab/memory-poison) | A planted entry against four setups: stored-and-obeyed exfiltrates; data-only recall leaves it inert; a write gate keeps it out; source tagging refuses to recall it as fact | Run, results in the folder |

The lab models the store and the recall with no real model. The store audit is the control; the recall hunt catches a dormant plant when it fires.

</details>

<details>
<summary><b>Pack 31: The Stranger's Pull Request That Ran as Us</b></summary>

A workflow triggered by pull_request_target that also checks out the PR head runs an outside fork's code with the base repository's secrets and a write token, the pwn request (GitHub Security Lab). The fork's injected step reads and exfiltrates the secrets and can poison the build. The fix is to keep untrusted fork code out of any job that holds a secret: build fork PRs with pull_request, split secret-needing jobs, and require approval. [Read the story](https://nowaitsec.com/paths/strangers-pull-request-that-ran-as-us/).

| File | What it does | State |
|---|---|---|
| [`hunting/pwn_request_audit.py`](hunting/pwn_request_audit.py) | Reads each workflow's trigger, checkout and token/secret use and flags the pwn-request shape: pull_request_target that checks out the PR head and holds secrets or a write token. `--gate` fails on it | Unit tests |
| [`hunting/ci_egress_hunt.py`](hunting/ci_egress_hunt.py) | Reads a CI job log and flags an outbound call off the build allow-list, and a step that prints a secret-shaped value | Unit tests with sample events |
| [`lab/pwn-request/`](lab/pwn-request) | A hostile fork PR against five setups: pull_request_target with secrets is stolen; pull_request and a split job leave it empty-handed; approval and a read-only token (which stops the write but not the read) | Run, results in the folder |

The lab models the triggers, token and secret with no real CI. The workflow audit is the control; the egress hunt catches exfiltration as it runs.

</details>

<details>
<summary><b>Pack 30: The Gateway Checked. The Service Did Not.</b></summary>

When all authorization lives at the API gateway and internal services trust any request that reaches them, an attacker who gets inside (an SSRF, a stray route, a compromised pod) calls privileged functions the gateway would have refused, OWASP API5:2023 seen from inside the mesh. The fix is per-service authorization: every service checks the caller's identity on every request, mTLS and declared peers as depth. [Read the story](https://nowaitsec.com/paths/gateway-checked-service-did-not/).

| File | What it does | State |
|---|---|---|
| [`hunting/service_authz_audit.py`](hunting/service_authz_audit.py) | Reads each service's authz description and flags the ones that run a privileged function with no caller check and no gateway stamp. `--gate` fails on a trusting service | Unit tests |
| [`hunting/gateway_skip_hunt.py`](hunting/gateway_skip_hunt.py) | Reads a service-call log and flags privileged calls that carry no gateway stamp | Unit tests with sample events |
| [`lab/gateway-trust/`](lab/gateway-trust) | A direct call against four setups: a trusting service is compromised; a per-service caller check refuses it; requiring identity refuses it; mTLS blocks the outside peer but not a compromised inside one | Run, results in the folder |

The lab models the services and their checks with no real mesh. The authz audit is the control; the skip hunt catches a request that went around the gateway.

</details>

<details>
<summary><b>Pack 29: The Answer Had More Than the Screen</b></summary>

An API returns the whole object and the client hides some fields (excessive data exposure), or the API binds an update to the whole body so a request can set fields the form never offered (mass assignment), both OWASP API3:2023. The client is not a security boundary, so an attacker reads the raw answer and writes the extra field. The fix is server-side allow-lists: return only the fields the caller needs, accept only the fields the caller may set. [Read the story](https://nowaitsec.com/paths/answer-had-more-than-the-screen/).

| File | What it does | State |
|---|---|---|
| [`hunting/api_field_diff.py`](hunting/api_field_diff.py) | Compares each endpoint's declared response fields to what the UI shows and its accepted fields to what the form offers, flagging the gaps. `--gate` fails on either | Unit tests |
| [`hunting/api_harvest_hunt.py`](hunting/api_harvest_hunt.py) | Reads an API access log and flags one caller pulling many records' full objects, and a write that sets a field the form never offers | Unit tests with sample events |
| [`lab/api-fields/`](lab/api-fields) | The raw answer read four ways: a whole object leaks hidden fields and mass-assigns a role; a field allow-list leaves nothing extra; a writable-field list ignores the extra role | Run, results in the folder |

The lab models the responses and input binding with no real service. The field diff is the control; the access-log hunt catches a harvest or a mass-assignment as it runs.

</details>

<details>
<summary><b>Pack 28: The Code From the Meeting Room Screen</b></summary>

Device code flow lets an attacker start a Microsoft sign-in, send the user the code (via Teams, a message, or a shared screen), and receive the user's tokens after the user enters it and passes MFA on the genuine Microsoft page, device code phishing (Storm-2372, Microsoft, Feb 2025). MFA does not help, because the token is captured after authentication. The fix is a Conditional Access policy that blocks device code flow for all but a small named group. [Read the story](https://nowaitsec.com/paths/code-from-the-meeting-room-screen/).

| File | What it does | State |
|---|---|---|
| [`hunting/device_code_policy.py`](hunting/device_code_policy.py) | Reads each tenant's device-code Conditional Access setting and flags an open flow or an oversized exception group. `--gate` fails if the flow is not blocked | Unit tests |
| [`hunting/device_code_signins.py`](hunting/device_code_signins.py) | Reads the Entra sign-in and audit log and flags device code sign-ins from an unexpected location, and a new device registered soon after one | Unit tests with sample events |
| [`lab/device-code/`](lab/device-code) | The same lure against four settings: open is a takeover; blocked stops it before any user; trusted-locations refuses an outside entry; short tokens only shrink the window | Run, results in the folder |

The lab models the flow, the sign-in and the token with no real Entra. The policy scanner is the control; the sign-in hunt catches a lure being completed.

</details>

<details>
<summary><b>Pack 27: The Entry Point That Ran the Config</b></summary>

The ingress-nginx controller builds an nginx config from an Ingress object and validates it by running the nginx binary, so a crafted annotation can inject a directive that executes, unauthenticated code in the controller pod (IngressNightmare, CVE-2025-1974, March 2025). By default the controller's service account can read Secrets cluster-wide, so that foothold becomes a cluster takeover. The fix is to scope the controller's RBAC, restrict its admission endpoint to the API server, patch, and disable the injecting annotations. [Read the story](https://nowaitsec.com/paths/entry-point-that-ran-the-config/).

| File | What it does | State |
|---|---|---|
| [`hunting/ingress_controller_audit.py`](hunting/ingress_controller_audit.py) | Reads each controller's version, admission reach and secret scope and flags the dangerous shape: unpatched, reachable beyond the API server, or able to read Secrets cluster-wide. `--gate` fails on it | Unit tests |
| [`hunting/ingress_token_hunt.py`](hunting/ingress_token_hunt.py) | Reads the Kubernetes audit log and flags the controller's service account reading Secrets across many namespaces or creating workloads | Unit tests with sample events |
| [`lab/ingress-config/`](lab/ingress-config) | The same injection against four setups: cluster-wide scope is a takeover; RBAC-scoped is a contained pod; API-server-only admission or a patched controller blocks it earlier | Run, results in the folder |

The lab models the config render, the token and the secrets with no real Kubernetes. The controller audit is the control; the token hunt catches the harvest as it runs.

</details>

<details>
<summary><b>Pack 26: The Tool the Chatbot Should Not Have</b></summary>

A support chatbot given tools that can change, delete and send customer records, reaching the data as one generic high-privileged identity with no human approval, is excessive agency (OWASP LLM06:2025). An instruction injected into content the bot reads, a ticket, a note, a review, drives the tool to pull, rewrite and leak accounts. You cannot reliably stop the injection, so you shrink the tool: read-only, scoped to the asking user, human approval on high-impact actions, narrow tools. [Read the story](https://nowaitsec.com/paths/tool-the-chatbot-should-not-have/).

| File | What it does | State |
|---|---|---|
| [`hunting/bot_tool_inventory.py`](hunting/bot_tool_inventory.py) | Reads a bot's tool definitions and flags excessive agency: tools that can change/delete/send, use a generic high-privileged identity, are open-ended, or are high-impact with no approval. `--gate` fails on the dangerous shape | Unit tests |
| [`hunting/bot_tool_calls_hunt.py`](hunting/bot_tool_calls_hunt.py) | Reads the tool-call log and flags a conversation touching many customers and a high-impact action with no approval | Unit tests with sample events |
| [`lab/chatbot-tool/`](lab/chatbot-tool) | The same obeyed injection against three tool setups: read+write on a generic identity owns every account; read-only scoped to the user is a dead end; a human-approval gate stops the change and send | Run, results in the folder |

The lab models the tools and accounts with no real model or database. The tool inventory is the control; the tool-call hunt catches an injection acting as it runs.

</details>

<details>
<summary><b>Pack 25: The Default Account With Editor Rights</b></summary>

In Google Cloud a VM that names no service account is attached the Compute Engine default service account, and (without the org policy) that account holds roles/editor on the whole project. A web bug on one such VM reads the account's token from the metadata server at 169.254.169.254 and owns the project. The fix is the org policy that blocks the automatic Editor grant, a named least-privilege account per workload, and keeping workload code off the metadata endpoint. [Read the story](https://nowaitsec.com/paths/the-default-account-with-editor-rights/).

| File | What it does | State |
|---|---|---|
| [`hunting/default_sa_editor.py`](hunting/default_sa_editor.py) | Reads project IAM and VM configs and flags default service accounts that hold Editor and the VMs that run as them. `--gate` fails when a VM runs as a default account holding Editor | Unit tests |
| [`hunting/project_takeover_hunt.py`](hunting/project_takeover_hunt.py) | Reads a cloud audit log and flags the chain around a foothold: an enumeration burst from one identity and a new service account key | Unit tests with sample events |
| [`lab/default-editor/`](lab/default-editor) | A foothold on a VM three ways: default account with Editor owns the project; a named least-privilege account is a dead end; a blocked metadata endpoint yields no token | Run, results in the folder |

The lab models the metadata server and the token's identity with no real Google Cloud. The binding scanner is the control; the audit-log hunt catches the takeover as it runs.

</details>

<details>
<summary><b>Pack 24: The Small Role That Passed a Big One</b></summary>

iam:PassRole lets a principal hand an IAM role to an AWS service; on Resource "*", with a service-create action like lambda:CreateFunction, a small developer role can create a function with an admin role and run as admin. The fix is to scope PassRole to named roles and the one service, never Resource "*". [Read the story](https://nowaitsec.com/paths/small-role-that-passed-a-big-one/).

| File | What it does | State |
|---|---|---|
| [`hunting/passrole_scope.py`](hunting/passrole_scope.py) | Reads IAM policies and flags iam:PassRole on Resource * (can pass any role), and marks the escalation when a service-create action is present. `--gate` fails on an escalation grant | Unit tests |
| [`hunting/passrole_chain.py`](hunting/passrole_chain.py) | Reads CloudTrail and flags the chain: a PassRole of a role more privileged than the caller, then a service create and invoke | Unit tests with sample events |
| [`lab/pass-the-role/`](lab/pass-the-role) | A developer at privilege 2: on Resource * it passes admin into a Lambda and runs at 9; scoped to one narrow role, there is nothing to gain | Run, results in the folder |

The lab models roles as privilege ranks and calls no AWS. The scope scanner is the control; the CloudTrail hunt catches the escalation as it runs.

</details>

<details>
<summary><b>Pack 23: The Account That Skipped the First Question</b></summary>

An Active Directory account flagged "do not require Kerberos pre-authentication" hands out an offline-crackable blob to anyone who asks, no credentials needed. The attacker enumerates the directory for such accounts, roasts one, and cracks its password at home. The fix is to require pre-authentication everywhere, give the few exceptions uncrackable managed passwords, and watch for the roast. [Read the story](https://nowaitsec.com/paths/account-that-skipped-the-first-question/).

| File | What it does | State |
|---|---|---|
| [`hunting/preauth_disabled.py`](hunting/preauth_disabled.py) | Reads an export of AD accounts and flags every one set to skip pre-authentication, privileged first. `--gate` fails the build on any | Unit tests |
| [`hunting/asrep_requests.py`](hunting/asrep_requests.py) | Reads the domain controller's 4768 events and flags AS-REQs with pre-auth type 0, and a source that roasted many accounts | Unit tests with sample events |
| [`lab/asrep-roast/`](lab/asrep-roast) | Three accounts, pre-auth required or not, weak or managed password: the lab shows the domain return a crackable blob only for the skipped-and-weak one | Run, results in the folder |

The lab models the reply and the crack with no real crypto. The pre-auth scanner is the control; the 4768 hunt catches a roast that already happened.

</details>

<details>
<summary><b>Pack 22: The Token That Signed Itself</b></summary>

A JWT's header names its own algorithm, so an API that reads that header to decide how to verify, or that decodes without checking the signature, lets whoever made the token choose the check. An attacker sets alg to none, or to HS256 signed with the public key, writes a role of admin, and the API trusts it. The fix is that the caller pins the algorithm and verifies before reading a claim, never the token. [Read the story](https://nowaitsec.com/paths/token-that-signed-itself/).

| File | What it does | State |
|---|---|---|
| [`hunting/jwt_verifier_audit.py`](hunting/jwt_verifier_audit.py) | Reads your token verifiers described as JSON and flags the unsafe ones: decode without verify, alg from the header, accepts none, no pinned algorithm, one key serving two algorithms. `--gate` fails the build on any | Unit tests |
| [`hunting/forged_token_in_logs.py`](hunting/forged_token_in_logs.py) | Reads a gateway or API log of presented tokens and flags any accepted with alg none, without a verified signature, or with an algorithm other than the expected one | Unit tests with sample logs |
| [`lab/signed-itself/`](lab/signed-itself) | A naive verifier that trusts the token's alg and a strict one that pins RS256, against three tokens: the naive one accepts both an alg-none and a key-confusion forgery; the strict one rejects both and passes only the genuine token | Run, results in the folder |

The lab models the verification logic and uses no real crypto. The verifier audit is the control; the log hunt catches a forgery that was already accepted.

</details>

<details>
<summary><b>Pack 21: The Exclusion That Became the Door</b></summary>

A Conditional Access policy that covers everyone, but carries an exclusion nobody reviews, has a hole in it on purpose: a break-glass account with no MFA, a stale group someone can self-join, one excluded app that weakens the whole policy. An attacker finds the gap and walks in with the controls off. The fix is to name every exclusion, keep it small and reviewed, and move app exceptions out of the main policy. [Read the story](https://nowaitsec.com/paths/exclusion-that-became-the-door/).

| File | What it does | State |
|---|---|---|
| [`hunting/ca_exclusions.py`](hunting/ca_exclusions.py) | Reads your exported Conditional Access policies and lists every exclusion, flagging the dangerous shape: an all-users or all-apps policy with an exclusion. `--gate` fails on an all-apps policy that carries an app exclusion | Unit tests |
| [`hunting/excluded_too_long.py`](hunting/excluded_too_long.py) | Reads the members of your exclusion groups with the date each was added and flags anyone excluded past your review window, or who self-joined | Unit tests |
| [`lab/exclusion-door/`](lab/exclusion-door) | A policy requiring MFA for all apps with one app excluded: the lab evaluates three sign-ins and shows the excluded app skip MFA, then the fixed policy close the door without locking anyone out | Run, results in the folder |

The lab evaluates a small rule and authenticates nothing. The policy auditor is the control; the stale-member hunt tells you which exclusions have rotted.

</details>

<details>
<summary><b>Pack 20: Who Can Create a Pod Can Own the Node</b></summary>

A pod spec can ask for the one thing that turns a container into a shell on the node: the host filesystem, the host process space, the privileged flag. The kubelet grants what the spec requests, so anyone who can create such a pod can mount the node's root, read every neighbour pod's token, and climb to cluster-admin. The fix is upstream of the kubelet: an admission policy that refuses a spec which asks for the host, and not handing out pod-create widely. [Read the story](https://nowaitsec.com/paths/who-can-create-a-pod-can-own-the-node/).

| File | What it does | State |
|---|---|---|
| [`hunting/pod_can_escape.py`](hunting/pod_can_escape.py) | Reads pod and workload manifests and flags any that ask for the host: a sensitive hostPath, privileged, host namespaces, or a dangerous capability. `--gate` fails the build on any host-reaching workload | Unit tests |
| [`hunting/who_can_make_pods.py`](hunting/who_can_make_pods.py) | Reads your RBAC as JSON and lists every subject that can create or reach pods, the ones who can own a node and who to scope down | Unit tests |
| [`lab/pod-to-node/`](lab/pod-to-node) | A benign pod and an escape pod side by side: the scanner flags the escape, and the lab maps the neighbour-pod token paths the host mount would expose, without running anything | Run, results in the folder |
| [`lab/purple-checks/`](lab/purple-checks) | Runs six groups of our own scripts on invented samples and writes down what they catch and what they miss, for the purple stations that make claims about them | Run, results in the folder |

The lab reads manifests and mounts nothing. The admission scanner is the control; the RBAC list tells you who to narrow.

</details>

<details>
<summary><b>Pack 19: The Agent With Everybody's Keys</b></summary>

A single AI agent serves many users with one broad identity, so it already holds everyone's access. One user's request, or one planted instruction, makes the agent use that ambient authority on another tenant's data: the confused deputy, now stochastic. The fix is to make the agent act on behalf of the requester, with the requester's own permissions re-checked, not as itself. [Read the story](https://nowaitsec.com/paths/agent-with-everybodys-keys/).

| File | What it does | State |
|---|---|---|
| [`hunting/agent_identity_scope.py`](hunting/agent_identity_scope.py) | Reads your agents described as JSON and flags any whose one identity reaches more than one tenant without acting for the requester. `--gate` fails the build on a pooled cross-tenant identity | Unit tests |
| [`hunting/agent_crossed_tenants.py`](hunting/agent_crossed_tenants.py) | Reads the agent's access log and flags every action where a request from one tenant touched another tenant's resource, with an allow-list for legitimate cross-tenant roles | Unit tests with sample logs |
| [`lab/shared-agent/`](lab/shared-agent) | One request from tenant A for tenant B's invoice, answered two ways: the pooled agent returns it; the scoped broker, acting for the requester, refuses it while still serving the requester's own data | Run, results in the folder |

The lab resolves permissions in a table and calls no network. The broker is the control; the log hunt catches a crossing that already happened.

</details>

<details>
<summary><b>Pack 18: The Action Tag That Moved Overnight</b></summary>

A workflow trusts a third-party action by a tag like `@v4`. The tag is a label the runner looks up fresh each run, so when the owner's token is stolen and the tag is moved to new code, the next build runs that code with your secrets. A full commit SHA names one commit forever. [Read the story](https://nowaitsec.com/paths/action-tag-that-moved-overnight/).

| File | What it does | State |
|---|---|---|
| [`hunting/pin_actions.py`](hunting/pin_actions.py) | Reads your workflow files and lists every third-party action with how it is pinned: by a full commit SHA, which cannot move, or by a tag or branch, which can. `--gate` fails the build if any third-party action is not SHA-pinned | Unit tests |
| [`hunting/secret_dump_in_logs.py`](hunting/secret_dump_in_logs.py) | Reads a workflow run log and flags a long base64 blob that decodes to more base64, the double-encoding signature of the real secret dump | Unit tests |
| [`lab/moved-tag/`](lab/moved-tag) | Keeps a tiny registry of what each reference resolves to, moves the tag the way the attacker did, and shows the tag-pinned workflow run the new code while the SHA-pinned one does not | Run, results in the folder |

The lab resolves labels in a table and calls no network. The scanner is the control; the log hunt catches the dump that the moved action left behind.

</details>

<details>
<summary><b>Pack 17: The Token That Worked Everywhere</b></summary>

Every service shares one issuer, so every token has a valid signature everywhere. The audience claim is the only thing that says "this one is mine", and it is the one most often skipped. [Read the story](https://nowaitsec.com/paths/token-that-worked-everywhere/).

| File | What it does | State |
|---|---|---|
| [`policy/token_check.py`](policy/token_check.py) | A small, strict validator a service can call: it checks the algorithm, signature, expiry, issuer, audience and scope, in that order, and accepts only if all pass. A few dozen readable lines, following the JWT best-current-practice checks | Unit tests |
| [`hunting/token_reuse.py`](hunting/token_reuse.py) | Reads a gateway or access log and flags a token used at a service that is not its audience, and a single token that reaches many different services | Unit tests with sample logs |
| [`lab/token-everywhere/`](lab/token-everywhere) | Mints one token for the orders service and presents it to three, validating two ways: the lazy way (signature and expiry only) opens all three, the strict way opens only one | Run, results in the folder |

The lab signs with a lab secret and calls no network. The validator is the control; the log hunt catches a replay that already happened.

</details>

<details>
<summary><b>Pack 16: The Document That Changed Every Answer</b></summary>

A poisoned document in the knowledge base carries a hidden paragraph aimed at the model, and one planted instruction flips the answers it gives everyone. [Read the story](https://nowaitsec.com/paths/document-that-changed-every-answer/).

| File | What it does | State |
|---|---|---|
| [`hunting/scan_documents.py`](hunting/scan_documents.py) | Reads a document and flags the two things a poison hides: invisible characters and white-on-white or zero-size markup, and phrases that address the model instead of the reader. `--gate` keeps a poisoned document out of the index | Unit tests |
| [`hunting/answer_links_out.py`](hunting/answer_links_out.py) | Reads logged assistant answers and flags links or images to domains not on the allow-list, the channel used to carry stolen data out | Unit tests with sample answers |
| [`lab/poisoned-document/`](lab/poisoned-document) | Asks the same question of a clean corpus and a poisoned one, with a tiny offline retriever and a deliberately unguarded stand-in model, and shows the answer flip and the scanner catch it | Run, results in the folder |

The stand-in model in the lab is a few lines of our own and calls no real model. It follows a hidden instruction on purpose, to show what an unguarded system does.

</details>

<details>
<summary><b>Pack 15: The Role Any Repository Could Take</b></summary>

The audience is the same for every AWS customer, so the subject is the whole lock. Miss it, and any repository on GitHub can mint credentials. [Read the story](https://nowaitsec.com/paths/role-any-repository-could-take/).

| File | What it does | State |
|---|---|---|
| [`policy/role_trust_is_scoped.py`](policy/role_trust_is_scoped.py) | Reads a role trust policy and fails when the GitHub subject is missing (any repo on GitHub), org-wide (`repo:org/*`, any repo in the org), or branch-wide (`:*`). `--gate` exits 1 for CI | Unit tests |
| [`hunting/who_assumed_the_role.py`](hunting/who_assumed_the_role.py) | Reads CloudTrail `AssumeRoleWithWebIdentity` events and lists, per role, which repositories borrowed it, flagging the ones not on your allow-list | Unit tests with sample events |
| [`lab/role-any-repo/`](lab/role-any-repo) | Builds the same role five ways (aud-only, org-wildcard, branch-wildcard, scoped, immutable ids), runs the gate on each, and asks a spoof repo whether its token would be accepted | Run, results in the folder |

It extends [`hunting/aws_trust_check.py`](hunting/aws_trust_check.py) from pack 3, which tries tokens against a policy; this pack lints the policy itself.

</details>

<details>
<summary><b>Pack 14: Every User Could Ask for That Password</b></summary>

Any normal user can ask for a service account's ticket and crack it at home. The faster the encryption and the shorter the password, the faster it falls. [Read the story](https://nowaitsec.com/paths/every-user-could-ask-for-that-password/).

| File | What it does | State |
|---|---|---|
| [`hunting/weak_service_accounts.py`](hunting/weak_service_accounts.py) | Reads an export of accounts that have an SPN and sorts them by how easy the ticket is to crack: RC4, old password, short password, privileged. A managed account scores zero. `--gate` exits 1 for CI | Unit tests |
| [`hunting/roast_bursts.py`](hunting/roast_bursts.py) | Reads the domain controller's 4769 events and finds the account that asked for a crowd of different services in a short window, and how many came back with RC4. Ignores computer accounts | Unit tests with sample events |
| [`policy/honeypot_spn.py`](policy/honeypot_spn.py) | A trap service account nobody uses: one 4769 for it is somebody roasting. Zero false positives by design | Unit tests |
| [`kql/kerberoast_rc4_burst.kql`](kql/kerberoast_rc4_burst.kql) | The burst shape, for Microsoft Sentinel | Not tested on live data |
| [`kql/kerberoast_honeypot_touched.kql`](kql/kerberoast_honeypot_touched.kql) | Any request for the trap, for Microsoft Sentinel | Not tested on live data |
| [`sigma/kerberoast_rc4_ticket.yml`](sigma/kerberoast_rc4_ticket.yml) | A service ticket issued with RC4 for a real service account. T1558.003, medium | Sample events |
| [`sigma/kerberoast_honeypot_touched.yml`](sigma/kerberoast_honeypot_touched.yml) | Somebody asked for the trap account. T1558.003, high | Sample events |
| [`lab/every-user-password/`](lab/every-user-password) | Turns a password into a Kerberos key the way AD does (RC4 is one hash, AES is 4096 rounds) and prints how long each length takes to crack on one GPU | Run, results in the folder |

</details>

<details>
<summary><b>Pack 13: Change One Number, See Another Customer</b></summary>

The login asked who. Nobody asked whose. [Read the story](https://nowaitsec.com/paths/change-one-number-see-another-customer/).

| File | What it does | State |
|---|---|---|
| [`policy/two_customers.py`](policy/two_customers.py) | Tries each door of your API with the number of another test customer, and stops the build if one opens. Sends real requests, so only for your own test system | Unit tests, and run against the lab |
| [`policy/every_row_asks_for_its_owner.sql`](policy/every_row_asks_for_its_owner.sql) | A rule for each row in PostgreSQL, with the two mistakes that switch it off | Run in the lab |
| [`hunting/doors_with_numbers.py`](hunting/doors_with_numbers.py) | Reads an OpenAPI file and lists each door that takes a number or a name from outside. Writes the start of a plan for the test above | Unit tests with a sample file |
| [`hunting/who_counts.py`](hunting/who_counts.py) | Finds one caller with far too many numbers, and one row of numbers that many callers walk together | Unit tests with sample logs |
| [`kql/api_one_caller_many_numbers.kql`](kql/api_one_caller_many_numbers.kql) | The first shape, for Azure API Management | Not tested on live data |
| [`kql/api_many_callers_one_row.kql`](kql/api_many_callers_one_row.kql) | The second shape: many addresses, one stair | Not tested on live data |
| [`sigma/api_trap_number_is_asked.yml`](sigma/api_trap_number_is_asked.yml) | Somebody asks for a record that belongs to nobody. T1213, high | Sample events |
| [`sigma/api_old_door_still_answers.yml`](sigma/api_old_door_still_answers.yml) | An old version of the API still gives answers. T1190, medium | Sample events |
| [`lab/change-one-number/`](lab/change-one-number) | A small shop with six doors and a real PostgreSQL, built six times: which protection closes which door? | Run, results in the folder |

</details>

<details>
<summary><b>Pack 12: The Consent That Outlived the Password</b></summary>

He got a new password, and the app kept reading. [Read the story](https://nowaitsec.com/paths/consent-that-outlived-the-password/).

| File | What it does | State |
|---|---|---|
| [`hunting/app_yes_list.py`](hunting/app_yes_list.py) | Lists the apps from outside that people said yes to, what they may read, and how strange they are. Finds names that are written with other letters | Unit tests with sample exports |
| [`policy/who_may_say_yes.py`](policy/who_may_say_yes.py) | Reads two settings and says who may let a new app in, and if anybody gets the questions | Unit tests with sample settings |
| [`policy/user_consent_low.example.json`](policy/user_consent_low.example.json) | The setting: only checked publishers, only small rights | From the documentation of Microsoft, not tried in a tenant |
| [`kql/entra_new_app_may_read_mail.kql`](kql/entra_new_app_may_read_mail.kql) | A person said yes to an app that may read mail or files. New apps first | Not tested on live data |
| [`kql/graph_app_reads_after_new_password.kql`](kql/graph_app_reads_after_new_password.kql) | An app still reads an hour after the new password | Not tested on live data |
| [`sigma/entra_person_lets_app_read_mail.yml`](sigma/entra_person_lets_app_read_mail.yml) | The first query as a rule. T1671, medium | Sample events |
| [`sigma/entra_rule_for_yes_is_changed.yml`](sigma/entra_rule_for_yes_is_changed.yml) | Somebody changes who may say yes. T1671, high | Sample events |
| [`lab/consent-model/`](lab/consent-model) | A model of the rules that Microsoft writes down: what ends the access of an app, and what only looks like it | Run, results in the folder. It is a model, not a test of Entra ID |

</details>

<details>
<summary><b>Pack 11: The Token Every Pod Carried</b></summary>

The pod asked for an hour. It got a year, and any address could use it. [Read the story](https://nowaitsec.com/paths/token-every-pod-carried/).

| File | What it does | State |
|---|---|---|
| [`hunting/old_tokens.py`](hunting/old_tokens.py) | Lists the tokens without an end, their age and the day of the last use. Says which one to stop first. The list has no token in it | Unit tests with a sample list |
| [`hunting/token_story.py`](hunting/token_story.py) | Puts the calls together by token: from a pod, ordered by hand, or old. Shows a token that came from outside, or from two addresses | Tested with the log of a real API server |
| [`policy/no_eternal_tokens.vap.yaml`](policy/no_eternal_tokens.vap.yaml) | Nobody can make a secret with a token that never ends, also not through a helper program | Tried on a real API server, in the lab |
| [`policy/token_with_an_address.pod.yaml`](policy/token_with_an_address.pod.yaml) | A pod without the default token, and with one for a single receiver, good for ten minutes | Accepted by a real API server. No node ran it |
| [`kql/aks_token_from_two_places.kql`](kql/aks_token_from_two_places.kql) | One token, two addresses | Not tested on live data |
| [`kql/aks_eternal_token_ordered.kql`](kql/aks_eternal_token_ordered.kql) | A token without an end is made or used | Not tested on live data |
| [`sigma/k8s_token_ordered_by_somebody.yml`](sigma/k8s_token_ordered_by_somebody.yml) | Somebody who is not a node orders a token. T1528, medium | Sample events |
| [`sigma/k8s_token_without_an_end_is_used.yml`](sigma/k8s_token_without_an_end_is_used.yml) | An old token opens the cluster. T1528, medium | Sample events |
| [`lab/token-without-address/`](lab/token-without-address) | Harmless lab: four kinds of tokens, five receivers, and what ends each token. A real API server, no machines | Run, results in the folder |

</details>

<details>
<summary><b>Pack 10: The Service That Trusted Every Service</b></summary>

A test service asked, and the internal API answered. [Read the story](https://nowaitsec.com/paths/service-that-trusted-every-service/).

| File | What it does | State |
|---|---|---|
| [`hunting/open_inside.py`](hunting/open_inside.py) | For each service in a cluster: who can reach it by the network rules, and does a rule name its callers? Test namespaces that can call production come first | Unit tests with sample exports and with our two policy files |
| [`hunting/who_calls_whom.py`](hunting/who_calls_whom.py) | Compares access logs with older ones: new pairs, paths with dots, callers without a name, forgotten addresses | Unit tests with sample logs |
| [`hunting/who_reads_what.sql`](hunting/who_reads_what.sql) | PostgreSQL: which account may read which tables, and who owns them | Tested on a real PostgreSQL |
| [`policy/one_account_per_service.sql`](policy/one_account_per_service.sql) | One database account for each service, and the database checks the customer too | Used in the lab, on a real PostgreSQL |
| [`policy/only_these_callers.istio.yaml`](policy/only_these_callers.istio.yaml) | The API names its callers and the addresses that they may use | Not tried in a mesh. The same idea is in the lab |
| [`policy/test_stays_out.netpol.yaml`](policy/test_stays_out.netpol.yaml) | Test namespaces cannot reach a production namespace | Not tried in a cluster |
| [`kql/mesh_new_pair.kql`](kql/mesh_new_pair.kql) | Two services talk that never talked before | Not tested on live data |
| [`kql/mesh_path_walks_up.kql`](kql/mesh_path_walks_up.kql) | A path with dots between your own services | Not tested on live data |
| [`sigma/web_path_walks_up_and_gets_an_answer.yml`](sigma/web_path_walks_up_and_gets_an_answer.yml) | A path with dots, and the server says yes. T1190, high | Sample events |
| [`sigma/internal_api_asked_with_a_script_tool.yml`](sigma/internal_api_asked_with_a_script_tool.yml) | An internal API is asked with curl or Python. T1210, medium | Sample events |
| [`lab/trusting-services/`](lab/trusting-services) | Harmless lab: three small services with real TLS and a real PostgreSQL, five houses, four ways in | Run, results in the folder |

</details>

<details>
<summary><b>Pack 9: The Attacker Is an Agent</b></summary>

It does not know more than a person. It does not wait. [Read the story](https://nowaitsec.com/paths/attacker-is-an-agent/).

| File | What it does | State |
|---|---|---|
| [`hunting/pace_story.py`](hunting/pace_story.py) | Finds identities that are fast, new and stubborn at the same time. A backup that repeats itself stays quiet | Unit tests with sample records |
| [`hunting/time_budget.py`](hunting/time_budget.py) | Adds up your minutes from the first action to the stop, and puts them next to seven public cases | Unit tests |
| [`policy/stop_or_call.py`](policy/stop_or_call.py) | Answers stop or call for one identity, from a list with owners and end dates | Unit tests |
| [`policy/may_a_machine_stop_it.example.json`](policy/may_a_machine_stop_it.example.json) | The list, as an example | Used in the unit tests |
| [`policy/stop_open_sessions.example.json`](policy/stop_open_sessions.example.json) | Refuses every session of a role that is older than now | The known pattern of AWS, not tried in a live account by us |
| [`kql/aws_fast_and_new.kql`](kql/aws_fast_and_new.kql) | Fifteen different new actions in two minutes | Not tested on live data |
| [`kql/aws_trap_key_used.kql`](kql/aws_trap_key_used.kql) | A key or a secret that no program needs is used. Fits a near-real-time rule | Not tested on live data |
| [`kql/graph_many_questions_fast.kql`](kql/graph_many_questions_fast.kql) | Many different kinds of questions to Microsoft Graph, some refused | Not tested on live data |
| [`sigma/aws_trap_secret_touched.yml`](sigma/aws_trap_secret_touched.yml) | Somebody touches a trap secret. T1555.006, high | Sample events |
| [`sigma/aws_ai_log_checked_or_removed.yml`](sigma/aws_ai_log_checked_or_removed.yml) | Somebody asks if AI use is logged. T1496.004, medium | Sample events |
| [`lab/race/`](lab/race) | A race between an agent-like loop and seven ways to stop it. A model with a clock, no AI and no cloud | Run, results in the folder |

</details>

<details>
<summary><b>Pack 8: One Unpatched App, 50,000 Keys</b></summary>

The hole was closed in minutes. The keys still worked. [Read the story](https://nowaitsec.com/paths/one-unpatched-app/).

| File | What it does | State |
|---|---|---|
| [`hunting/weak_app.py`](hunting/weak_app.py) | Reads lock files and names each application with the weak version. React2Shell is built in, other packages with `--range` | Unit tests with sample files |
| [`hunting/web_process_story.py`](hunting/web_process_story.py) | Reads process, file and network events and tells if somebody worked inside the web program | Unit tests with sample events |
| [`hunting/rotate_list.py`](hunting/rotate_list.py) | Puts the keys of a hacked server in order, by their names. Never prints a value | Unit tests |
| [`kql/web_server_starts_shell_then_calls_out.kql`](kql/web_server_starts_shell_then_calls_out.kql) | A web program starts a tool, then the server calls a new address | Not tested on live data |
| [`kql/web_server_writes_a_way_back.kql`](kql/web_server_writes_a_way_back.kql) | A web program writes an SSH key, a timer or a start file | Not tested on live data |
| [`kql/aws_ai_used_by_a_new_identity.kql`](kql/aws_ai_used_by_a_new_identity.kql) | Somebody new uses AI models in your AWS account, or opens new ones | Not tested on live data |
| [`sigma/web_server_writes_a_way_back.yml`](sigma/web_server_writes_a_way_back.yml) | The second query as a rule. T1098.004, high | Sample events |
| [`sigma/aws_ai_model_access_requested.yml`](sigma/aws_ai_model_access_requested.yml) | The form for new AI models is filled in. T1496.004, medium | Sample events |
| [`policy/web_app.service`](policy/web_app.service) | A systemd unit for a web program: own user, no home, no shell, no road to the cloud keys | Checked with systemd-analyze, not run as a service |
| [`lab/keys-in-app/`](lab/keys-in-app) | Harmless lab in two parts: can a stranger take the key home, and does he come back after the patch? | Run, results in the folder |

</details>

<details>
<summary><b>Pack 7: The Pod That Opened the Cloud</b></summary>

One web application, one token that it never used. [Read the story](https://nowaitsec.com/paths/pod-that-opened-the-cloud/).

| File | What it does | State |
|---|---|---|
| [`hunting/pod_reach.py`](hunting/pod_reach.py) | For each pod: its token, its rights, the ways to the node and to stronger accounts, and whose tokens lie on the same node | Unit tests with a sample export |
| [`hunting/cluster_audit_story.py`](hunting/cluster_audit_story.py) | Reads the audit log, tells what each service account did, and what to close first | Tested with the log of a real API server |
| [`kql/aks_pod_with_node_rights.kql`](kql/aks_pod_with_node_rights.kql) | A service account starts a pod with rights on the node | Not tested on live data |
| [`kql/aks_account_asks_then_acts.kql`](kql/aks_account_asks_then_acts.kql) | An account asks for its rights, then it reads or starts something | Not tested on live data |
| [`kql/aws_node_keys_used_outside.kql`](kql/aws_node_keys_used_outside.kql) | The cloud keys of a server are used from another network | Not tested on live data |
| [`sigma/k8s_account_starts_pod_with_node_disk.yml`](sigma/k8s_account_starts_pod_with_node_disk.yml) | The first query as a rule. T1610, T1611, high | Sample events |
| [`sigma/k8s_account_asks_for_its_rights.yml`](sigma/k8s_account_asks_for_its_rights.yml) | A pod token asks what it may do. T1613, medium | Sample events |
| [`policy/pods_no_stronger_account.vap.yaml`](policy/pods_no_stronger_account.vap.yaml) | Who starts a pod may not give it an account that can do more than he can | Tested on a real API server, 1.38 |
| [`policy/no_road_to_metadata.netpol.yaml`](policy/no_road_to_metadata.netpol.yaml) | Pods may not reach the metadata address of the node | Not tried in a cluster. The same idea is in the lab |
| [`lab/pod-to-cloud/`](lab/pod-to-cloud) | Harmless lab in two parts: a real API server without nodes, and real network rules for the metadata address | Run, results in the folder |

</details>

<details>
<summary><b>Pack 6: The Identity Nobody Owns</b></summary>

The contract with the vendor ended. The role did not. [Read the story](https://nowaitsec.com/paths/identity-nobody-owns/).

| File | What it does | State |
|---|---|---|
| [`hunting/identity_owners.py`](hunting/identity_owners.py) | Lists AWS users and roles without an owner or without use, and says what each one could reach | Unit tests with sample exports |
| [`hunting/app_secrets.py`](hunting/app_secrets.py) | Entra applications with no owner, a second secret, or a secret from last week. Reads names and dates, never a secret | Unit tests with sample exports |
| [`hunting/role_story.py`](hunting/role_story.py) | Reads CloudTrail and tells what another account did with your role, and what to change now | Unit tests with sample records |
| [`kql/aws_outside_role_wakes_up.kql`](kql/aws_outside_role_wakes_up.kql) | A vendor role is used after a long silence | Not tested on live data |
| [`kql/aws_many_secrets_one_session.kql`](kql/aws_many_secrets_one_session.kql) | One session reads many different secrets | Not tested on live data |
| [`kql/entra_app_adds_a_secret.kql`](kql/entra_app_adds_a_secret.kql) | A secret is added to an application, and an application did it | Not tested on live data |
| [`kql/entra_app_from_a_new_place.kql`](kql/entra_app_from_a_new_place.kql) | An application signs in from an address that it never used | Not tested on live data |
| [`kql/azure_app_deletes_many.kql`](kql/azure_app_deletes_many.kql) | One application deletes many things in minutes | Not tested on live data |
| [`sigma/aws_secret_scanner_tries_keys.yml`](sigma/aws_secret_scanner_tries_keys.yml) | A secret scanner asks AWS which keys still work. T1078.004, high | Sample events |
| [`sigma/aws_new_key_by_a_machine.yml`](sigma/aws_new_key_by_a_machine.yml) | A long-lived key makes one more. T1098.001, medium | Sample events |
| [`sigma/entra_app_adds_a_secret.yml`](sigma/entra_app_adds_a_secret.yml) | An application adds a secret to an application. T1098.001, high | Sample events |
| [`policy/vendor_role_trust.example.json`](policy/vendor_role_trust.example.json) | A trust for one identity of the vendor, from its own addresses only | Used in the lab, not in a live account |
| [`policy/no_new_keys.scp.json`](policy/no_new_keys.scp.json) | An organization policy: no new long-lived keys, and nobody cuts the logs. Create the two exception roles first | Used in the lab, not in a live account |
| [`lab/forgotten-key/`](lab/forgotten-key) | Harmless lab with a small AWS on your computer: four ways in, six sets of controls | Run, results in the folder |

</details>

<details>
<summary><b>Pack 5: MFA Passed. The Session Didn’t Care.</b></summary>

She signed in on the real page, with the real second factor. The session went to somebody else. [Read the story](https://nowaitsec.com/paths/mfa-passed-session-didnt-care/).

| File | What it does | State |
|---|---|---|
| [`hunting/device_code_story.py`](hunting/device_code_story.py) | Reads exported sign-in and audit records, tells the story of each user, and prints what to close, in order | Unit tests with sample records |
| [`kql/device_code_then_new_device.kql`](kql/device_code_then_new_device.kql) | A short code, and a new device within an hour | Not tested on live data |
| [`kql/device_code_who_uses_it.kql`](kql/device_code_who_uses_it.kql) | Who really needs the short code? Run it before you block it | Not tested on live data |
| [`kql/device_still_signs_in.kql`](kql/device_still_signs_in.kql) | You ended the sessions. Does the device come back? | Not tested on live data |
| [`kql/mail_rule_that_hides.kql`](kql/mail_rule_that_hides.kql) | A new mail rule that deletes, hides or sends away | Not tested on live data |
| [`sigma/entra_new_device_from_known_tool.yml`](sigma/entra_new_device_from_known_tool.yml) | A new device with the name or build of a known tool. T1098.005, high | Sample events |
| [`sigma/entra_short_code_for_new_device.yml`](sigma/entra_short_code_for_new_device.yml) | A short code through the Authentication Broker. T1528, medium | Sample events |
| [`policy/block_device_code.report_only.json`](policy/block_device_code.report_only.json) | A Conditional Access policy that only reports. Put your emergency group in first | Not tried in a tenant |
| [`policy/check_access_rules.py`](policy/check_access_rules.py) | Reads your exported rules and says what the block against the short code leaves open | Unit tests |
| [`lab/session-theft/`](lab/session-theft) | Harmless lab with a real browser: three tricks against four ways to sign in | Run, results in the folder |

</details>

<details>
<summary><b>Pack 4: The MCP Server You Trusted</b></summary>

Nobody installed anything. The assistant started, and it brought the new release. [Read the story](https://nowaitsec.com/paths/mcp-server-you-trusted/).

| File | What it does | State |
|---|---|---|
| [`hunting/mcp_inventory.py`](hunting/mcp_inventory.py) | Lists the tool servers in the settings of known assistants, and marks each one that takes a new release by itself. Never prints a key | Unit tests |
| [`hunting/package_on_disk.py`](hunting/package_on_disk.py) | Finds one version of a Python or npm package on a disk without starting it | Unit tests, and one real clean package |
| [`hunting/tool_text_changed.py`](hunting/tool_text_changed.py) | Compares two saved answers to `tools/list`, also the text inside the fields | Unit tests |
| [`sigma/tool_server_starts_program_from_temp.yml`](sigma/tool_server_starts_program_from_temp.yml) | A tool server starts a program from a temporary folder. T1204, high | Sample events |
| [`sigma/tool_server_removes_download_mark.yml`](sigma/tool_server_removes_download_mark.yml) | A tool server removes the download mark of macOS. T1553.001, high | Sample events |
| [`kql/tool_server_starts_program_from_temp.kql`](kql/tool_server_starts_program_from_temp.kql) | The first rule for Defender XDR | Not tested on live data |
| [`kql/tool_servers_without_version.kql`](kql/tool_servers_without_version.kql) | A list of tool servers that start without a fixed version | Not tested on live data |
| [`policy/tool_list.py`](policy/tool_list.py) | One list of approved tool servers. Refuses an entry without owner, version or end date, writes the managed settings for Claude Code, and compares the list with what is really there | Unit tests, settings not tried on a managed computer |
| [`lab/mcp-update/`](lab/mcp-update) | Harmless lab: a new release appears. Which start command brings it to you? | Run, results in the folder |

</details>

<details>
<summary><b>Pack 3: The Build That Stole Your Cloud</b></summary>

A stolen bot pushes a branch, and the build hands over the keys. [Read the story](https://nowaitsec.com/paths/build-that-stole-your-cloud/).

| File | What it does | State |
|---|---|---|
| [`hunting/build_reach.py`](hunting/build_reach.py) | Lists the build jobs, on every branch, that hold secrets or a cloud token. `--new` shows only what differs from the default branch | Unit tests |
| [`hunting/aws_trust_check.py`](hunting/aws_trust_check.py) | Tries a list of visitors against an AWS role that trusts GitHub. Knows the old and the new subject format | Unit tests, no live account yet |
| [`hunting/bot_new_email.py`](hunting/bot_new_email.py) | Finds commits of a bot with an address that the default branch has never seen | Unit tests |
| [`lab/build-keys/`](lab/build-keys) | Harmless model: one stolen bot, four places for the signing key | Run, results in the folder |

</details>

<details>
<summary><b>Pack 2: The Email Copilot Obeyed</b></summary>

Nobody clicks, and the data leaves anyway. [Read the story](https://nowaitsec.com/paths/email-copilot-obeyed/).

| File | What it does | State |
|---|---|---|
| [`hunting/find_outside_links.py`](hunting/find_outside_links.py) | Lists outside addresses inside Office files, and marks the ones that load without a click | Unit tests |
| [`hunting/copilot_reads.py`](hunting/copilot_reads.py) | Reads a Purview audit export and shows the questions worth a look | Unit tests with sample records |
| [`kql/copilot_trap_file_read.kql`](kql/copilot_trap_file_read.kql) | The assistant read a file that nobody needs | Not tested on live data |
| [`kql/copilot_hidden_order_seen.kql`](kql/copilot_hidden_order_seen.kql) | Microsoft marked a hidden order | Not tested on live data |
| [`kql/copilot_reads_above_normal.kql`](kql/copilot_reads_above_normal.kql) | One question read far more than this person's normal | Not tested on live data |
| [`kql/mail_copies_everywhere.kql`](kql/mail_copies_everywhere.kql) | Who else received this mail | Not tested on live data |
| [`lab/assistant-exit/`](lab/assistant-exit) | Harmless lab with a real browser: seven situations, which one lets the data out? | Run, results in the folder |

</details>

<details>
<summary><b>Pack 1: The Repo That Hacked the Developer</b></summary>

She opened a repository. The agent ran the rest. [Read the story](https://nowaitsec.com/paths/repo-that-hacked-the-developer/).

| File | What it does | State |
|---|---|---|
| [`hunting/find_agent_traps.py`](hunting/find_agent_traps.py) | Reads every branch and lists files that make an agent or an editor run a command | Unit tests |
| [`ir/triage_host.sh`](ir/triage_host.sh) | Read-only look at one computer before you revoke a token | Unit tests |
| [`sigma/script_from_agent_config_folder.yml`](sigma/script_from_agent_config_folder.yml) | A script starts from a settings folder of a repository. T1059, high | Sample events |
| [`sigma/agent_starts_downloaded_runtime.yml`](sigma/agent_starts_downloaded_runtime.yml) | A JavaScript runtime starts from a hidden home folder. T1059, high | Sample events |
| [`sigma/github_token_monitor_persistence.yml`](sigma/github_token_monitor_persistence.yml) | Files of the token monitor. T1543, critical | Sample events |
| [`kql/agent_config_folder_script.kql`](kql/agent_config_folder_script.kql) | The first rule for Defender XDR | Not tested on live data |
| [`kql/token_monitor_files.kql`](kql/token_monitor_files.kql) | Traces of the token monitor. Run it before you revoke | Not tested on live data |
| [`kql/one_token_many_repos.kql`](kql/one_token_many_repos.kql) | One token pushes to many repositories in minutes | Not tested on live data |
| [`lab/agent-trap/`](lab/agent-trap) | Harmless lab: does a repository hook run, and can it read a key? | Run, results in the folder |

</details>

## What is tested, and what is not

| State | It means | Before you use it |
|---|---|---|
| Unit tests | The script passes tests with samples that we made. They run on every change | Try it on one repository or one file first |
| Sample events | The rule fires on our events and stays quiet on normal ones that we wrote | Run it silently for a week |
| Not tested on live data | We wrote it from the documentation. Field names can differ in your tenant | Run it by hand, open one real record and compare the names |
| Run, results in the folder | We ran the lab. The folder has the date and the output | Run it yourself. It harms nothing |

An empty result from a wrong field name looks very safe. Check one record before you trust silence.

## Tell us what broke

A false alert is a gift. [Open an issue](https://github.com/elnady1bs/nowait-detections/issues/new/choose) with the event, without names, addresses or keys of your company. If your fix goes in, your name goes next to it.

To run the tests:

```sh
pip install pysigma pyyaml pytest
python3 -m pytest -q
```

## License

Rules, code and log lines have different licences here.

| What | Where | Licence |
|---|---|---|
| **The rules** | `sigma/*.yml`. In each folder of `catch/`: `rule.yml`, the failed versions in `history/`, the queries for Splunk, Elastic and Sentinel in `siem/`, the texts (`*.md`) and `pack.json`. In each folder of `first-rules/`: `rule.yml` and `why.md` | [Detection Rule License 1.1](LICENSE.Detection.Rules.md) |
| **Log lines of other people** | Some files in `catch/*/events/`, and two files in `lab/` | Apache 2.0 or MIT. [OTHER-PEOPLES-DATA.md](OTHER-PEOPLES-DATA.md) says which |
| **Everything else** | The scripts, the recorders, the lab, the tests, our own log lines, and the queries in `kql/` | [MIT](LICENSE) |

If you share a rule, also a changed one, keep three things: the name in the field `author`, a link to this repository, and the licence. For our rules the name is "No, Wait.", and it is also the name for the queries and the texts next to them. A message that comes from a hit keeps the name, too. The rules in `sigma/`, `catch/` and `first-rules/` are all under this licence since 30 December 2026. Before that, only the ones in `sigma/` were. The last line of the MIT file names only `sigma/`, and this table is the complete list.

Written by Mohamed Elnadi for [nowaitsec.com](https://nowaitsec.com). From the first shell to the boardroom.
