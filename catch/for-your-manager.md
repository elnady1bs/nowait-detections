# One page for your manager

**What this is.** Tested questions for our own logs. Each one asks whether an attack that got past a control left a trace that we would notice.

**What we ask for.** One hour for two people for each case, in a test environment. No product and no licence.

| Case | In plain words | What we will know after the hour |
|---|---|---|
| [1](001-key-for-somebody-else) | Somebody makes a cloud key in the name of a colleague | How many people can do that, and whether we notice |
| [2](002-no-second-lock) | Somebody enters the cloud console with only a password | Who still has no second lock |
| [3](003-stop-logging) | Somebody switches off the record of what happens in the cloud | Whether we notice, and who is able to do it |
| [4](004-root-woke-up) | Somebody uses the account that stands above all rules | Who opens the safe, and whether two people know |
| [5](005-policy-version) | A list of rights quietly becomes “everything” | Whether we read what changed or only that it changed |
| [6](006-snapshot-for-a-stranger) | A copy of a disk is given to another company | Which outsiders can read our disks today |
| [7](007-five-minutes) | A door to the internet is open for five minutes | Whether a door that is closed again is still found |
| [8](008-role-from-home) | A thief uses the badge of one of our servers from his home | Whether we know our own doors to the internet |
| [9](009-asked-everything) | A key asks everything that it can ask | Which keys are our own scanners, and which are not |
| [10](010-second-password) | A program gets a second password that nobody asked for | Which programs can read all mail, and who can open them |
| [11](011-phone-kept-asking) | A phone asks again and again until the person says yes | Whose password is already known to somebody |
| [12](012-changed-continents) | Somebody copies the open session of a colleague, and no password is needed | Whether two computers in one session are noticed |
| [13](013-command-through-the-agent) | Somebody gives an order to a server through the cloud, without a login | Who may give such orders, and whether we can read them |
| [14](014-rule-that-deleted) | A setting tells the storage to delete everything tomorrow | Which storage deletes by itself, and who decided that |
| [15](015-two-countries) | A person is in two countries at the same time, and mostly it is our own network | How many of these alerts are real work |
| [16](016-slow-download) | Somebody takes a few old files each day, for weeks | Whether anybody would see it before the end of the month |
| [17](017-not-from-the-pipeline) | Code is changed by hand, past the review | How many people can do that |
| [18](018-empty-bucket) | One lost key reads our files and then removes them | Whether we can follow one key from the first step to the last |
| [19](019-office-to-cloud) | An administrator of the office gives himself the cloud | Whether two teams would see two halves of one story |
| [20](020-cloud-did-the-work) | Our files are locked with a key that belongs to somebody else | How many minutes we have, and whether old versions exist |
| [21](021-shell-in-the-pod) | Somebody opens a command window inside a running program | Who may do that in production, and whether we notice |
| [22](022-host-pod) | A program asks for the whole computer that it runs on, and gets it | Which rooms of the cluster have no lock |
| [23](023-every-secret) | A program reads every password of the platform, because its box came with that right | Which programs may read all passwords, and which of them have to |
| [24](024-new-cluster-admin) | Somebody becomes the owner of the whole platform | How many owners the platform has, and who made each one |
| [25](025-nobody) | The platform answers somebody who does not say his name | What a stranger can read today |
| [26](026-identity-of-the-node) | A program borrows the badge of the machine that it runs on | Which programs can borrow it, and what the badge opens |
| [27](027-cronjob-in-kube-system) | A new nightly job appears in a room that nobody visits | Who looks after the rooms of the system |
| [28](028-token-outside) | The key of a program is used from outside the building | Whether we would notice a key that left the house |
| [29](029-what-may-i-do) | A program asks what it is allowed to do, and then opens every drawer | Which programs are curious without a reason |
| [30](030-webhook-missing) | The guard at the door was away for some minutes | Who came in when the door had no guard |
| [31](031-read-the-host) | A program reads files of the machine below it | Which programs can see more than their own room |
| [32](032-shell-it-never-used) | A command window opens in a program that never had one | Whether somebody is working inside our programs |
| [33](033-kubeconfig-to-miner) | Somebody uses a lost key, and our machines work for him | Who has such a key, and how fast we can take the rights away |
| [34](034-one-pod-one-node) | One program takes the badge of its machine and reads the passwords of its neighbors | Which programs can see the disk of a machine |
| [35](035-service-that-ran-a-shell) | A visitor makes our web shop start a program | Which services may start other programs |
| [36](036-call-without-a-certificate) | A service answers somebody who did not show a badge | Which doors are still open during the move, and until when |
| [37](037-admin-route-from-inside) | A small service uses the page for administrators, from inside | Who may use these pages, and who does |
| [38](038-token-travelled-too-far) | The pass of a customer is used in a place that it was not made for | Which services look at a pass before they accept it |
| [39](039-path-nobody-designed) | Two services talk to each other for the first time | Whether we know who should talk to whom |
| [40](040-knocked-on-every-door) | A program tries every door in the house | Whether anybody hears the knocking |
| [41](041-message-nobody-produced) | A message in the queue pays money, and nobody wrote it | Who may write messages, and who checks them |
| [42](042-one-slow-caller) | One impatient program slows down forty others | Which programs never stop asking |
| [43](043-sidecar-saw-the-exit) | Customer data leaves through a door that we left open for storage | Whom our programs may send something |
| [44](044-seven-services) | One visitor makes our database read everything | Whether we can follow one request through the house |
| [45](045-tag-that-moved) | A tool in our build changes overnight, and its name stays the same | Which tools of others we use by name only |
| [46](046-secret-in-the-log) | A key stands in a log that many people can read | Which build steps get a key and do not need it |
| [47](047-deploy-key-on-friday) | A key that can change our programs, and no person behind it | Who may give a machine the right to write |
| [48](048-rule-off-for-a-minute) | The rule “a second person looks” was off for a minute | Who may turn this rule off |
| [49](049-workflow-in-a-pull-request) | A stranger proposes a change that our build runs before anybody reads it | What runs when somebody from outside proposes a change |
| [50](050-token-after-the-job) | A pass for one job is used after the job | How long our passes live |
| [51](051-role-taken-by-another-repository) | The cloud lets a stranger in, because his name begins like ours | Which names our cloud trusts |
| [52](052-package-at-install) | A package from the internet calls somebody while it is installed | Whom our build machines may call |
| [53](053-runner-kept-a-guest) | A program of an old job still runs on our build machine | How old our build machines are |
| [55](055-clone-of-everything) | One person copies all our programs in one day | Who may read everything |
| [56](056-commit-with-no-ticket) | Our systems take a change that no second person saw | What may change them without a review |
| [57](057-twenty-seconds-longer) | A hidden step in a build sends something home | Whether we know whom our builds call. The time of a build does not show it |
| [58](058-maintainer-to-production) | A bad version of a package travels into our product | How fast we can say which product has it |
| [59](059-read-their-neighbors) | A customer reads the order of another customer | Whether our log knows who owns a thing |
| [61](061-error-told-too-much) | An error page explains our program to a stranger | Whether test settings are off in production |
| [62](062-old-version-has-visitors) | An old version is still open, and somebody uses it | Which old doors we have, and when they close |
| [63](063-field-nobody-sends) | A visitor sends one field more and becomes an administrator | Whether our programs refuse what they do not know |
| [64](064-failures-then-one-token) | Many try one account, and then somebody gets in | Who has no second factor |
| [65](065-preview-asked-inside) | Our own server opens a page inside for a stranger | What this server may reach |
| [66](066-one-two-three-four) | A customer reads one order after the other | Whether our log knows who owns a thing |
| [67](067-query-cost-a-thousand) | One request keeps our system busy for everybody | How much work one visitor may ask for |
| [68](068-never-reads-the-page) | A robot buys what our customers wanted | What is fair, one for each household or a draw |
| [69](069-partner-started-lying) | A partner sends us something wrong, and we use it | Which partners we believe without a look |
| [70](070-mobile-key-every-account) | Somebody gets from our public app into an account | How many wrong codes we allow |
| [71](071-document-gave-an-order) | A document tells our assistant what to do | What the assistant may do alone |
| [72](072-answer-with-a-card) | The assistant writes a card number into an answer | Why it can read card numbers |
| [73](073-prompt-came-back-out) | The hidden text of our assistant is outside | That nothing secret is in this text |
| [74](074-answer-was-a-script) | An answer of the assistant runs as a program in the browser | That answers are shown as text |
| [75](075-key-bought-the-night) | A stranger pays for his own work with our key | Who may call a model, and from where |
| [76](076-search-crossed-two-customers) | Our assistant finds a page of one customer for another one | Whether two customers can meet in our search |
| [77](077-page-edited-before-learning) | Somebody changes a page, and our assistant repeats it the next day | How long a wrong answer would live |
| [79](079-fifty-polite-questions) | One person asks politely, again and again, for things that our assistant must not say | Who reads the questions that were refused |
| [81](081-strange-arguments) | An agent opens a file that its task did not need | Which folders and addresses each task has |
| [82](082-server-changed-its-description) | A helper program of our agents changes its own description | Who reads the difference |
| [83](083-agent-opened-a-shell) | A coding agent starts a program next to its box | Whether our agents have a box |
| [84](084-agent-used-your-name) | A helper does something in the name of the wrong person | Whose keys our helpers hold |
| [85](085-page-changed-the-task) | A web page gives our agent a new task | What an agent can carry out of the house |
| [86](086-memory-from-monday) | Our agent does on Thursday what a stranger told it on Monday | Who may write into the memory of our agents |
| [88](088-approved-in-two-seconds) | People say yes to an agent without reading | Nothing about people. Which buttons we have to change |
| [89](089-one-answer-forty-actions) | One mistake of an agent becomes forty payments | After how many actions a person looks |
| [90](090-agent-after-hours) | An agent works on when its task is over | Whether its access ends with its task |
| [92](092-ticket-to-the-console) | A ticket from outside ends with a key for our cloud | Which role each kind of ticket needs |
| [93](093-encoded-powershell) | Somebody hides a command from the person who reads the log | How many attempts our present search does not see |
| [94](094-log-said-it-was-empty) | Somebody empties a log to hide what he did | Whether a copy of our logs is somewhere else |
| [95](095-task-that-wakes-at-three) | A program starts each night, and nobody knows it | Which folders programs may start from |
| [96](096-dump-with-every-login) | Somebody takes all passwords from one computer | Who may work as an administrator, and where |
| [97](097-list-of-service-tickets) | Somebody collects tickets to guess the passwords of our services | How old these passwords are, and if we have a trap |
| [98](098-replication-nobody-planned) | Somebody copies the passwords of the whole company | Which addresses may do this. It is a short list |
| [99](099-service-lived-twenty-seconds) | A program comes over the network, runs for twenty seconds and is gone | From which computer our administrators work |
| [100](100-laptop-to-the-domain) | Somebody goes from one laptop to the center of our network in four minutes | How fast the first alert reaches a person |

**What you get back.** For each case one of four words: prevented, alerted, logged only, or no telemetry. “Logged only” means that the proof was there and nobody was told. “No telemetry” means that we could not even prove it.

**What it does not say.** A good result covers this case and not all attacks. The queries for Sentinel, Splunk and Elastic were not run in a real SIEM by us, so the first test in our own is part of the hour.

**One decision for you.** Who owns a missing log when we find one? Without a name, the list stays a list.
