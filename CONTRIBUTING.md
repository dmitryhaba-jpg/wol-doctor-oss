# Contributing

This is an MIT-licensed alpha preview. Windows runtime and actual hardware wake tests remain pending. Once contribution channels are available, follow these guidelines:

1. Reproduce the problem with a minimized **synthetic fixture** or a carefully reviewed, redacted snapshot.
2. Explain the observed behavior and expected evidence without including usernames, MAC/IP, bot tokens, private URLs or raw packet captures.
3. Discuss nontrivial changes with maintainers first. Keep a proposed fix focused and add regression tests.
4. Run `python -m unittest discover -s tests -v`.
5. Do not claim hardware capability or support unless tested. Give the OS/driver/firmware and power state if the tester explicitly allows sharing a coarse hardware description.
6. No new dependencies, automatic network activity, privileges, background services, security setting changes or remote control without a reviewed design decision.

Contributions should provide actual value. No fabricated issues, activity, stars, users or test results.
