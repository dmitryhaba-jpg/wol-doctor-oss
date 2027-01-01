#!/usr/bin/env python3
"""WOL Doctor private v0.1 alpha: offline, bounded evidence, no network I/O."""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any

VERSION = "0.1.0-alpha"
MAX_INPUT = 256 * 1024
MAX_ADAPTERS = 64
QUERY = {"ok", "unavailable", "unknown"}
SETTING = {"enabled", "disabled", "unsupported", "unknown"}
MEDIUM = {"ethernet", "wifi", "unknown"}
LINK = {"up", "down", "unknown"}
ARMED = {"listed", "unknown"}
ORIGIN = {"windows_collector", "synthetic_fixture", "unknown"}
PRIVATE = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
# Fixed fields only. Unknown/free-text input is never echoed into a report.
ADAPTER_FIELDS = {"medium": MEDIUM, "link": LINK, "magic_power": SETTING,
                  "magic_driver": SETTING, "wake_armed": ARMED}
QUERY_FIELDS = ("adapter_query", "powercfg_sleep_query", "powercfg_armed_query")


def enum(value: Any, choices: set[str]) -> str:
    return value if isinstance(value, str) and value in choices else "unknown"


def sanitize_snapshot(raw: Any) -> dict:
    """Return a new allowlisted structure; never propagate arbitrary strings/identifiers."""
    if not isinstance(raw, dict) or type(raw.get("schema_version")) is not int or raw["schema_version"] != 1:
        raise ValueError("Expected snapshot schema version 1.")
    data = {"schema_version": 1, "origin": enum(raw.get("origin"), ORIGIN)}
    for field in QUERY_FIELDS:
        data[field] = enum(raw.get(field), QUERY)
    data["fast_startup_registry"] = enum(raw.get("fast_startup_registry"), SETTING - {"unsupported"})
    rows = raw.get("adapters")
    if not isinstance(rows, list) or len(rows) > MAX_ADAPTERS:
        raise ValueError("Expected an adapters array of at most 64 items.")
    data["adapters"] = [
        {key: enum(row.get(key), choices) for key, choices in ADAPTER_FIELDS.items()}
        for row in rows if isinstance(row, dict)
    ]
    if len(data["adapters"]) != len(rows):
        raise ValueError("Every adapter entry must be an object.")
    # Contradictory claims in untrusted input cannot become positive findings.
    if data["adapter_query"] != "ok":
        data["adapters"] = []
    if data["powercfg_armed_query"] != "ok":
        for row in data["adapters"]:
            row["wake_armed"] = "unknown"
    return data


def load_snapshot(path: Path) -> dict:
    # Explicit UNC/network paths are outside the local-only design. Mounted drives
    # and symlinks are OS-managed, so the operator must choose an actual local file.
    if str(path).replace(chr(92), "/").startswith("//"):
        raise ValueError("Network/UNC file paths are not supported. Use an actual local file.")
    with path.open("rb") as file:
        body = file.read(MAX_INPUT + 1)
    if len(body) > MAX_INPUT:
        raise ValueError("Snapshot is too large.")
    try:
        # Windows PowerShell 5.1 sometimes emits UTF-16LE with a BOM.
        encoding = "utf-16" if body.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        raw = json.loads(body.decode(encoding))
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("Snapshot must be valid JSON (UTF-8 or BOM-marked UTF-16).") from None
    return sanitize_snapshot(raw)


def assess(raw: Any, *, observed_send: bool = False, observed_receive: bool = False,
           observed_boot: bool = False) -> dict:
    snapshot = sanitize_snapshot(raw)
    findings = []
    def add(code: str, level: str, adapter: int | None = None):
        findings.append({"code": code, "level": level, "adapter": adapter})
    if snapshot["adapter_query"] != "ok":
        add("adapters_unavailable", "unknown")
    elif not snapshot["adapters"]:
        add("no_physical_adapter_reported", "unknown")
    for idx, a in enumerate(snapshot["adapters"], 1):
        if a["medium"] == "wifi":
            add("wifi_hardware_dependent", "caution", idx)
        elif a["medium"] == "unknown":
            add("medium_unknown", "unknown", idx)
        if a["link"] == "down":
            add("link_down_at_collection", "caution", idx)
        if a["magic_power"] == "disabled":
            add("power_setting_disabled", "caution", idx)
        elif a["magic_power"] == "enabled":
            add("power_setting_enabled", "observed", idx)
        elif a["magic_power"] == "unsupported":
            add("power_setting_unsupported", "caution", idx)
        else:
            add("power_setting_unknown", "unknown", idx)
        if a["magic_driver"] == "disabled":
            add("driver_setting_disabled", "caution", idx)
        elif a["magic_driver"] == "enabled":
            add("driver_setting_enabled", "observed", idx)
        else:
            add("driver_setting_unknown", "unknown", idx)
        if a["wake_armed"] == "listed":
            add("wake_armed_listed", "observed", idx)
        else:
            add("wake_armed_unknown", "unknown", idx)
    startup = snapshot["fast_startup_registry"]
    add({"enabled": "fast_startup_registry_enabled", "disabled": "fast_startup_registry_disabled"}
        .get(startup, "fast_startup_registry_unknown"),
        "caution" if startup == "enabled" else "observed" if startup == "disabled" else "unknown")
    add("firmware_and_sleep_state_unverified", "unknown")
    # Stages are independent; even a boot observation cannot prove a previous packet was the cause.
    return {"tool_version": VERSION, "snapshot": snapshot, "findings": findings,
            "wake_evidence": {
                "packet_send": "user_reported" if observed_send else "unknown",
                "packet_receipt": "user_reported" if observed_receive else "unknown",
                "boot_observation": "user_reported" if observed_boot else "unknown",
                "wake_causality": "unknown"},
            "network_io": "no_network_api_calls", "identifiers_exported": False}


# Each conclusion describes exactly what was observed and provides a bounded manual check.
MESSAGES = {
    "adapters_unavailable": (
        "Physical adapter query was unavailable; settings are unknown.",
        "Запрос физических адаптеров недоступен; настройки неизвестны."),
    "no_physical_adapter_reported": (
        "Collector returned no physical adapters; support is unknown.",
        "Сбор вернул пустой список физических адаптеров; поддержка неизвестна."),
    "wifi_hardware_dependent": (
        "Wi-Fi reported; wireless wake depends on hardware, driver and power state. Check vendor docs.",
        "Обнаружен Wi-Fi; пробуждение зависит от железа, драйвера и режима питания. Проверьте документацию производителя."),
    "medium_unknown": ("Adapter medium unknown.", "Тип адаптера неизвестен."),
    "link_down_at_collection": (
        "Link reported down at collection; check the cable/switch if using Ethernet.",
        "При сборе соединение неактивно; при Ethernet проверьте кабель и коммутатор."),
    "power_setting_disabled": (
        "Power-management query reports WakeOnMagicPacket disabled; review adapter settings manually.",
        "Управление питанием сообщает, что WakeOnMagicPacket отключён; проверьте настройки вручную."),
    "power_setting_enabled": (
        "Power-management query reports WakeOnMagicPacket enabled; this does not prove a wake will occur.",
        "Управление питанием сообщает, что WakeOnMagicPacket включён; это не доказывает пробуждение."),
    "power_setting_unsupported": (
        "Power-management query reports WakeOnMagicPacket unsupported for this adapter.",
        "Управление питанием сообщает, что WakeOnMagicPacket не поддерживается этим адаптером."),
    "power_setting_unknown": (
        "WakeOnMagicPacket power-management setting could not be established.",
        "Не удалось установить настройку WakeOnMagicPacket в управлении питанием."),
    "driver_setting_disabled": (
        "Standardized driver keyword *WakeOnMagicPacket reports 0 (disabled); review vendor settings manually.",
        "Стандартный параметр драйвера *WakeOnMagicPacket равен 0 (отключён); проверьте настройки вручную."),
    "driver_setting_enabled": (
        "Standardized driver keyword *WakeOnMagicPacket reports 1 (enabled).",
        "Стандартный параметр драйвера *WakeOnMagicPacket равен 1 (включён)."),
    "driver_setting_unknown": (
        "Standardized driver keyword could not be read or was unrecognized; vendor-specific state unknown.",
        "Стандартный параметр драйвера отсутствует или неизвестен; особые настройки производителя неизвестны."),
    "wake_armed_listed": (
        "Adapter description appeared in powercfg wake_armed; this is not proof of wake from shutdown.",
        "Описание адаптера присутствует в powercfg wake_armed; это не доказательство пробуждения после выключения."),
    "wake_armed_unknown": (
        "No exact adapter-description match was established in wake_armed; absence is inconclusive.",
        "Точное совпадение описания адаптера в wake_armed не установлено; отсутствие не доказывает отключение."),
    "fast_startup_registry_enabled": (
        "HiberbootEnabled registry value is 1; review hybrid shutdown behavior. Effective behavior not verified.",
        "HiberbootEnabled в реестре равен 1; проверьте быстрый запуск. Фактическое поведение не проверено."),
    "fast_startup_registry_disabled": (
        "HiberbootEnabled registry value is 0; effective behavior is not verified.",
        "HiberbootEnabled в реестре равен 0; фактическое поведение не проверено."),
    "fast_startup_registry_unknown": (
        "Fast Startup registry value unavailable; configuration unknown.",
        "Параметр быстрого запуска в реестре недоступен; настройка неизвестна."),
    "firmware_and_sleep_state_unverified": (
        "Firmware, actual sleep state and ability to wake from S5 are not established. Review powercfg /a and firmware locally.",
        "Прошивка, фактическое состояние питания и пробуждение из S5 неизвестны. Проверьте powercfg /a и BIOS локально."),
}

WORDS = {
    "en": {"snapshot": "Source", "adapter": "Adapter", "query": "Queries",
           "evidence": "Wake evidence (independent user observations)",
           "footer": "No network API calls or settings changes. Direct identifiers are not exported. No wake is claimed.",
           "synthetic": "SYNTHETIC EXAMPLE — not a hardware test.",
           "unknown": "UNKNOWN", "observed": "OBSERVED", "caution": "CAUTION",
           "user_reported": "USER-REPORTED (not independently verified)",
           "source_note": "Configuration observations are reported by the supplied snapshot, not independently verified."},
    "ru": {"snapshot": "Источник", "adapter": "Адаптер", "query": "Запросы",
           "evidence": "Независимые наблюдения пользователя",
           "footer": "Без вызовов сетевых API и изменений настроек. Прямые идентификаторы не экспортируются. Пробуждение не утверждается.",
           "synthetic": "СИНТЕТИЧЕСКИЙ ПРИМЕР — не тест оборудования.",
           "unknown": "НЕИЗВЕСТНО", "observed": "НАБЛЮДЕНИЕ", "caution": "ВНИМАНИЕ",
           "user_reported": "СЛОВА ПОЛЬЗОВАТЕЛЯ (независимо не проверено)",
           "source_note": "Настройки берутся из предоставленного снимка и независимо не проверены."},
}
STAGE_NAMES = {
    "packet_send": ("Packet send", "Отправка пакета"),
    "packet_receipt": ("Packet receipt", "Приём пакета"),
    "boot_observation": ("Boot observation", "Наблюдение запуска"),
    "wake_causality": ("Cause of wake", "Причина пробуждения"),
}


def render(report: dict, lang: str = "en") -> str:
    words = WORDS[lang]
    i = 0 if lang == "en" else 1
    s = report["snapshot"]
    lines = [f"WOL Doctor {VERSION} | {words['snapshot']}: {s['origin']}"]
    if s["origin"] == "synthetic_fixture":
        lines.append(words["synthetic"])
    lines.append(words["source_note"])
    lines += [f"{words['query']}: adapters={s['adapter_query']}; powercfg /a={s['powercfg_sleep_query']}; wake_armed={s['powercfg_armed_query']}", ""]
    for f in report["findings"]:
        prefix = f"{words['adapter']} {f['adapter']}: " if f["adapter"] else ""
        lines.append(f"[{words[f['level']]}] {prefix}{MESSAGES[f['code']][i]}")
    lines += ["", words["evidence"] + ":"]
    for key, value in report["wake_evidence"].items():
        lines.append(f"  {STAGE_NAMES[key][i]}: {words[value]}")
    lines += ["", words["footer"]]
    return "\n".join(lines)


def parse_mac(value: str) -> bytes:
    """Accept an exact 48-bit unicast, nonzero MAC, mixed separators rejected."""
    if not re.fullmatch(r"(?:[0-9a-fA-F]{12}|(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}|(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2})", value):
        raise ValueError("MAC must have exactly six hex octets.")
    target = bytes.fromhex(value.replace(":", "").replace("-", ""))
    if target[0] & 1 or target == b"\x00" * 6:
        raise ValueError("MAC must be nonzero unicast.")
    return target


def magic_packet(mac: str) -> bytes:
    return b"\xff" * 6 + parse_mac(mac) * 16


def verify_packet(mac: str, payload: bytes) -> bool:
    return payload == magic_packet(mac)


def validate_local_network(sender: str, target: str, prefix: int) -> ipaddress.IPv4Network:
    """Validate a declared RFC1918 subnet; does not examine actual routes or interfaces."""
    if not 8 <= prefix <= 30:
        raise ValueError("Prefix must be 8–30 for this private-subnet check.")
    try:
        s, t = ipaddress.IPv4Address(sender), ipaddress.IPv4Address(target)
        network = ipaddress.IPv4Network((s, prefix), strict=False)
    except ValueError:
        raise ValueError("Use literal IPv4 addresses and a valid prefix.") from None
    if not any(network.subnet_of(private) for private in PRIVATE):
        raise ValueError("Declared subnet must be entirely inside an RFC1918 private range.")
    if t not in network or s in (network.network_address, network.broadcast_address) or t in (network.network_address, network.broadcast_address):
        raise ValueError("Sender and target must be usable host addresses in the same declared subnet.")
    if s == t:
        raise ValueError("Sender and target must be distinct addresses.")
    return network


def packet_check(args: argparse.Namespace) -> dict:
    p = magic_packet(args.mac)
    validate_local_network(args.sender_ip, args.target_ip, args.prefix)
    result = {"tool_version": VERSION, "packet_length": len(p), "packet_format": "valid",
              "declared_local_subnet": "consistent", "actual_route": "unknown",
              "packet_sent": "no", "packet_received": "unknown", "wake_verified": "unknown",
              "network_io": "no_network_api_calls", "identifiers_exported": False}
    if args.captured_hex is not None:
        # Accept exactly an unframed 102-byte payload, not a pcap or arbitrary frame.
        value = args.captured_hex.strip()
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}\s*){102}", value):
            raise ValueError("Capture input must be exactly 102 hexadecimal bytes (payload only).")
        result["supplied_payload_matches"] = verify_packet(args.mac, bytes.fromhex(value))
        result["capture_provenance"] = "user_supplied_not_verified"
    return result


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's usual errors can echo user-provided identifiers.
        super().error("Invalid command or arguments. See --help.")


def make_parser() -> argparse.ArgumentParser:
    parser = SafeParser(description="WOL Doctor: read-only/offline diagnostic alpha")
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("demo", "report"):
        p = sub.add_parser(name, help="synthetic demo" if name == "demo" else "redacted report from collector JSON")
        if name == "report":
            p.add_argument("snapshot", type=Path)
            for arg in ("send", "receive", "boot"):
                p.add_argument(f"--observed-{arg}", action="store_true", help=f"mark {arg} as user-reported only")
        p.add_argument("--lang", choices=("en", "ru"), default="en")
        p.add_argument("--json", action="store_true", help="output allowlisted JSON to stdout")
    p = sub.add_parser("packet-check", help="offline packet format and declared local-subnet check; never sends")
    p.add_argument("--mac", required=True)
    p.add_argument("--sender-ip", required=True)
    p.add_argument("--target-ip", required=True)
    p.add_argument("--prefix", type=int, required=True)
    p.add_argument("--captured-hex", help="optional manually copied 102-byte UDP payload; stays local")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = make_parser().parse_args(argv)
    try:
        if args.command == "packet-check":
            print(json.dumps(packet_check(args), indent=2))
        else:
            raw = load_snapshot(Path(__file__).with_name("fixtures") / "demo.json" if args.command == "demo" else args.snapshot)
            report = assess(raw, observed_send=getattr(args, "observed_send", False),
                            observed_receive=getattr(args, "observed_receive", False),
                            observed_boot=getattr(args, "observed_boot", False))
            print(json.dumps(report, indent=2) if args.json else render(report, args.lang))
        return 0
    except (OSError, ValueError) as error:
        # OSError messages can contain usernames/private absolute paths. Never display them.
        msg = "Could not read the snapshot." if isinstance(error, OSError) else str(error)
        print(f"Error: {msg}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
