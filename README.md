# WOL Doctor

**Where did Wake-on-LAN fail?**

_Alpha preview · v0.1.0-alpha · MIT · Windows runtime validation pending_

WOL Doctor is an offline, privacy-conscious Wake-on-LAN diagnostic prototype. It is designed to work alongside your existing router, WOL sender, home automation or remote desktop software.

A reported command success is not proof of a powered-on PC. WOL Doctor separates adapter and power settings, packet format, packet transmission, packet receipt, and actual boot observations. Unknown stays unknown.

## What this alpha does

| Capability | Status |
| --- | --- |
| Read-only Windows collector (physical adapters, power-management/driver keyword, wake-armed list, Fast Startup registry flag) | Implemented, awaiting Windows validation |
| Offline 102-byte magic-packet construction and validation | Python tests passed |
| Offline declared-private-IPv4 subnet consistency | Python tests passed |
| Redacted text report in English or Russian, and structured JSON | Python tests passed |
| Actual packet sending, reception or automatic boot verification | Not implemented |
| Android gateway integration | Future work, only if useful to testers |

**No network sockets, scanning, inbound ports, admin elevation, background services, API keys, telemetry, BIOS/registry changes, shutdown or reboot are part of this alpha.** The collector reads local settings only.

**Verification:** all 26 Python tests passed on Linux, including an independent rerun. The Windows PowerShell collector has been reviewed but has not been executed on Windows. Actual wake-up and packet delivery have not been tested.

## How evidence flows

```mermaid
flowchart LR
    A["Read-only Windows queries"] --> B["Allowlisted snapshot JSON"]
    B --> C["Offline report generator"]
    D["Synthetic fixture"] --> C
    E["User-reported stage observations"] --> C
    C --> F["Redacted EN / RU text or JSON"]
    G["Declared MAC, private IPv4 subnet, optional payload"] --> H["Offline packet check"]
    H --> I["Packet format and stated subnet; delivery unknown"]
```

The report generator does not send packets, infer a hardware wake from configuration, or independently verify user-reported observations.

## Quick start

Requirements: Python 3.10+ already available. No Python dependencies. Windows collection is optional; the synthetic demonstration is designed to work on Linux, macOS or Windows. This preview was verified on Linux only.

From this directory:

```sh
python wol_doctor.py demo
python wol_doctor.py demo --lang ru
python wol_doctor.py demo --json
python -m unittest discover -s tests -v
```

On Windows use `py -3` if that is how your installed Python is launched.

### Synthetic example (not a test of a real machine)

```text
WOL Doctor 0.1.0-alpha | Source: synthetic_fixture
SYNTHETIC EXAMPLE — not a hardware test.

[UNKNOWN] Adapter 1: WakeOnMagicPacket power-management setting could not be established.
[OBSERVED] Adapter 1: Standardized driver keyword *WakeOnMagicPacket reports 1 (enabled).
[CAUTION] HiberbootEnabled registry value is 1; review hybrid shutdown behavior.

Wake evidence (independent user observations):
  Packet send: UNKNOWN
  Packet receipt: UNKNOWN
  Boot observation: UNKNOWN
  Cause of wake: UNKNOWN
```

Excerpt of actual synthetic demonstration output. The demo is deliberately not presented as a successful wake.

### Optional: collect Windows data locally

**Preview status:** the collector was reviewed against Microsoft cmdlet documentation but has not been run on Windows. Run only on a PC you own/manage after reviewing the script. It does not need to be run as Administrator; restricted checks may be unavailable. Do not change execution policy or Windows security to run it.

Use the extracted project and snapshot on an actual local disk (avoid UNC, mapped network drives, cloud-mounted folders and remote symlinks). From a normal PowerShell window:

```powershell
.\windows\Collect-WolSnapshot.ps1 | Out-File -Encoding utf8 -NoClobber snapshot.json
py -3 wol_doctor.py report snapshot.json --lang en
py -3 wol_doctor.py report snapshot.json --lang ru
py -3 wol_doctor.py report snapshot.json --json
```

If the local shell policy disallows scripts, stop: the Python demo works without the collector. No bypass or auto-elevation is included. The script outputs only normalized enum fields; hardware names, usernames, addresses and raw command results are not exported. Review even the redacted report before sharing. Neither report nor snapshot is uploaded automatically. A source label is descriptive, not an authenticated proof of provenance.

The collector invokes `powercfg /a` to record whether the query ran, but intentionally does not parse localized output or infer actual S3/S4/S5/S0ix state. It only records exact positive matches from the wake-armed list; unmatched or inaccessible means unknown. The Fast Startup registry flag is not an authoritative description of effective shutdown behavior. Microsoft's power-management cmdlet may require elevated access: it is safe for the alpha to report unknown, and it never elevates.

### Offline packet check

Use synthetic addresses below to try the check without network traffic:

```sh
python wol_doctor.py packet-check --mac 02:00:00:00:00:01 --sender-ip 192.168.1.2 --target-ip 192.168.1.9 --prefix 24
```

It makes no network API calls. Work only with local files; network/UNC input paths are rejected, but OS-managed mounted paths may not be detectable. This constructs the standard packet in memory (6 bytes of FF, 16 repetitions of a unicast 6-byte MAC), checks that two declared host addresses belong to the same RFC1918 subnet, and reports a 102-byte packet. It does not check the actual interface, routes, VLAN, network isolation or whether the packet would arrive. It does not send anything.

Optionally, provide an already-captured exact 102-byte UDP payload using `--captured-hex` and the target MAC to compare bytes offline. This cannot verify where/when the payload was captured; receipt and wake remain unknown. Full frames, SecureOn variants and PCAP are intentionally unsupported. Do not paste real MAC/IP or captured payloads into issue reports. Shell command history may retain arguments locally.

### Record a manual observation

After a separately authorized manual test on your own hardware, use flags to record observations only:

```sh
python wol_doctor.py report snapshot.json --observed-send --observed-receive --observed-boot
```

Use only the flags for stages you actually observed. A successful sender call is not a receipt. A captured matching packet is not an observed boot. A responsive IP can be another host. The report never claims wake causality automatically; each observation is marked user-reported. Do not initiate power transitions if the PC is in use, and save open work before any later separately planned test.

## FAQ

- **Can it turn on my PC?** No. It helps investigate a wake attempt using your existing trusted WOL sender.
- **Does a valid packet prove the PC supports WOL from full shutdown?** No. Microsoft documents OS/hardware-dependent support, and firmware may arm a NIC independently of Windows.
- **Why so many unknowns?** Because inaccessible, localized or driver-specific values aren't reliable evidence. Reporting unknown is safer than a false diagnosis.
- **Can I share the JSON?** It is designed to contain only enumerated evidence, no MAC/IP/host name/username/token. Review it before sharing; configuration combinations may still be distinctive. Preserve the source/limitations.
- **Why not allow remote ports, remote shell or Telegram?** The alpha focuses on diagnostics rather than remote access. No external service or cloud account is required.

## Technical references

- [Microsoft: System power states](https://learn.microsoft.com/en-us/windows/win32/power/system-power-states)
- [Microsoft: Wake-on-LAN behavior](https://learn.microsoft.com/en-us/troubleshoot/windows-client/setup-upgrade-and-drivers/wake-on-lan-feature)
- [Microsoft: Powercfg command-line options](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/powercfg-command-line-options)
- [Microsoft: Get-NetAdapterPowerManagement](https://learn.microsoft.com/en-us/powershell/module/netadapter/get-netadapterpowermanagement)
- [Microsoft: adapter power-management CIM properties](https://learn.microsoft.com/en-us/windows/win32/fwp/wmi/netadaptercimprov/msft-netadapterpowermanagementsettingdata)
- [Microsoft: Get-NetAdapterAdvancedProperty](https://learn.microsoft.com/en-us/powershell/module/netadapter/get-netadapteradvancedproperty)
- [Microsoft: standardized INF power management keywords](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/standardized-inf-keywords-for-power-management)
- [Microsoft: NDIS media types](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/mib-if-row2)
- [Wireshark: WakeOnLAN](https://wiki.wireshark.org/wakeonlan)

## Project status

This is an alpha preview, not a production-ready release. The offline Python workflow has been verified on Linux; Windows execution and a real-hardware test matrix remain pending. No public usage, public release or external adoption has been established. See the validation record before using it on a real machine.

See [PLAN.md](PLAN.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/validation.md](docs/validation.md). Licensed under the [MIT License](LICENSE).
