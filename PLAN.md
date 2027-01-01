# Roadmap

## v0.1 alpha preview

- [x] Define conservative evidence model: source labels, configuration observations, unverified user observations and unknown causality.
- [x] Implement dependency-free offline Python CLI: English/Russian report, JSON, safe subnet/packet checks.
- [x] Implement read-only Windows collector against documented property enums (execution unverified).
- [x] Add synthetic fixtures, tests and documented demo.
- [x] Document security and contribution guidance; adopt the MIT license.
- [x] Independently review and rerun the 26 offline Python tests on Linux.
- [ ] Validate the collector on Windows 11 with explicit permission for read-only collection; record OS, shell, actual exit and output; inspect no identifiers.
- [ ] Test an ordinary non-admin shell, permission-denied and missing-module cases. Never auto-elevate.
- [ ] Validate real hardware behavior on separately approved tests; sleep, hibernate, shutdown and BIOS are different. See validation matrix.
- [ ] Complete Windows runtime validation and review the public preview scope.

## After validation, if useful

- Review whether packet receipt via a user-supplied capture is enough; add optional explicit local-only test workflow only if demanded. Never add implicit network sending.
- Consider a native Android relay diagnostic only if testers genuinely need it: Doze, Wi-Fi switch and reboot reliability, no internet inbound ports, no arbitrary commands.
- Prepare issue templates, CI and a tagged reproducible release as appropriate.
- Maintain the project: real bug reports, regression tests, fixes, release notes, user feedback (voluntary). No telemetry by default.
- Reevaluate feature priorities from genuine reproducible feedback and maintenance needs.

Do not present an untested preview as a production release.
