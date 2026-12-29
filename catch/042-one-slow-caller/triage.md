# The first ten minutes: One Slow Caller, Forty Slow Services

1. Which caller has the most second attempts? Slow this one down first.
2. Is it broken, or does somebody use it? Look at its last release and its callers.
3. Which route does it ask for? An expensive one makes it worse.
4. Do the others recover when it stops?
5. Give it a limit, a pause that grows, and an end.
