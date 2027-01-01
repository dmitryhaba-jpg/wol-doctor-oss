# Security and privacy (alpha preview)

## Scope and design

- This package is designed for local diagnostic use on hardware the operator owns or is authorized to manage.
- No network API calls or intentional network communication. Use only actual local input and output file paths; explicit UNC snapshot paths are rejected, but mounted drives and symlinks may be OS-managed.
- No networking code, discovery, private API, credential storage, remote execution, telemetry or update mechanism.
- The Windows collector never applies settings, opens ports, elevates, or changes power state.
- Collector output is an allowlist of enum values. The reporter additionally allowlists every field and bounds input size/adapter count. Arbitrary strings, MACs, IPs, adapter names, usernames, raw errors, credentials and logs are not echoed.
- The optional packet check accepts a private declared subnet and validates bytes offline only. Input addresses are not included in its output. Shell history may still retain commands.
- A configuration fingerprint may be distinctive even without identifiers. Review before sharing. Treat receipts and external reports as unverified, not proof.

## Reporting an issue

No verified public security contact is configured yet. If a private reporting channel is made available, use it for vulnerabilities. Do not disclose raw diagnostic data, credentials, or exploitable details in public issues. Share sanitized reproductions only. No response SLA is promised.

## Not verified

PowerShell runtime and behavior on physical Windows hardware have not been independently validated. No claim of safety for unsupported Windows versions or firmware configurations. Report known limitations honestly; no operational use until reviewed.
