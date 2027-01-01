# Validation record and proposed matrix

## Verified on Linux

- Python standard-library unit suite (26 of 26 tests passed, including an independent rerun) and actual CLI entry point on Linux, synthetic fixtures only.
- Exact 102-byte magic packet, MAC input restrictions, RFC1918 declared-subnet checks, captured-payload comparison, no sockets, redaction of injected strings, missing/unknown and contradictory settings, user-reported stages separated, deeply nested malformed JSON and UNC input rejection.
- No actual Windows, Android, relay, router, packet send or real wake was tested.

## Required Windows validation before release

| Case | Expected evidence | Result |
| --- | --- | --- |
| Windows 11 PowerShell 5.1, ordinary user | Valid JSON; restricted queries unknown | Pending |
| Windows 11 PowerShell 7 (if already installed) | Identical schema, appropriate unknown values | Pending |
| English/German/Russian display configurations | No false enum interpretation | Pending |
| Ethernet enabled, disabled, unavailable read | Correct independent query values; no settings changed | Pending |
| Wi-Fi, virtual adapters | No falsely inferred wired support | Pending |
| Sleep S3/S0ix, hibernate S4, shutdown S5 | Record only individually authorized observation; no blanket claim | Pending |
| No matching wake_armed description | Unknown rather than false disabled | Pending |
| Relay reboot, Wi-Fi disconnect | Separate failure evidence, later integration candidate | Pending |

Review raw settings locally, compare snapshot against actually displayed values, and inspect outputs for identifiers. Never install software, alter security settings, send packets, or change power states as a side effect of collection.

## Manual test concept (not executed)

1. Review the target hardware's documentation and settings. Select only your own PC on your own network.
2. While the target is awake, explicitly and separately run your trusted existing local WOL sender. If you already have permission and a trusted capture tool, inspect only the intended test's payload. Never share raw captures.
3. Compare just the 102-byte payload offline using packet-check. A valid payload is not proof it reached an asleep NIC.
4. If later testing a power state, get the owner's agreement, save work, and observe physical PC startup independently of cached ping/ARP values.
5. Record only stages actually seen; unresolved stages remain unknown.
