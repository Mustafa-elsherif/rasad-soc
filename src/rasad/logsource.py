"""Which Sigma log sources an event belongs to, and the field names each source expects.

The mapping follows Sigma's Windows conventions: Sysmon event ids to categories, Security 4688
as process creation too, and services by event log channel.
"""

from __future__ import annotations

from .sigma import Event

SYSMON = "microsoft-windows-sysmon/operational"
CATEGORY = {1: ["process_creation"], 2: ["file_change"], 3: ["network_connection"],
            5: ["process_termination"], 6: ["driver_load"], 7: ["image_load"],
            8: ["create_remote_thread"], 9: ["raw_access_thread"], 10: ["process_access"],
            11: ["file_event"], 12: ["registry_event"], 13: ["registry_event", "registry_set"],
            14: ["registry_event", "registry_rename"], 15: ["create_stream_hash"],
            16: ["sysmon_status"], 17: ["pipe_created"], 18: ["pipe_created"],
            19: ["wmi_event"], 20: ["wmi_event"], 21: ["wmi_event"], 22: ["dns_query"],
            23: ["file_delete"], 24: ["clipboard_change"], 25: ["process_tampering"],
            26: ["file_delete", "file_delete_detected"]}  # fmt: skip
SERVICE = {"security": "security", "system": "system", "application": "application",
           SYSMON: "sysmon", "microsoft-windows-powershell/operational": "powershell",
           "windows powershell": "powershell-classic",
           "microsoft-windows-taskscheduler/operational": "taskscheduler",
           "microsoft-windows-wmi-activity/operational": "wmi",
           "microsoft-windows-windows defender/operational": "windefend",
           "microsoft-windows-ntlm/operational": "ntlm",
           "microsoft-windows-bits-client/operational": "bits-client",
           "microsoft-windows-codeintegrity/operational": "codeintegrity-operational",
           "microsoft-windows-windows firewall with advanced security/firewall": "firewall-as",
           "microsoft-windows-dns-client/operational": "dns-client",
           "directory service": "directory-service",
           "microsoft-windows-terminalservices-localsessionmanager/operational": "terminalservices-localsessionmanager",
           "microsoft-windows-smbclient/security": "smbclient-security",
           "microsoft-windows-dhcp-server/operational": "dhcp"}  # fmt: skip
POWERSHELL = {("powershell", 4104): "ps_script", ("powershell", 4103): "ps_module",
              ("powershell-classic", 400): "ps_classic_start",
              ("powershell-classic", 600): "ps_classic_provider_start",
              ("powershell-classic", 800): "ps_classic_script"}  # fmt: skip
# Security 4688 names its fields differently from Sysmon 1.
FROM_4688 = {"NewProcessName": "Image", "ParentProcessName": "ParentImage",
             "SubjectUserName": "User"}  # fmt: skip


def sources(e: Event) -> list[tuple[str, str]]:
    """(kind, name) pairs, where kind is "category" or "service"."""
    channel = str(e.get("Channel", "")).lower()
    try:
        eid = int(e.get("EventID", -1))
    except (TypeError, ValueError):
        eid = -1
    out = []
    service = SERVICE.get(channel)
    if service:
        out.append(("service", service))
    if channel == SYSMON:
        out += [("category", c) for c in CATEGORY.get(eid, [])]
    if service == "security" and eid == 4688:
        out.append(("category", "process_creation"))
    if (service, eid) in POWERSHELL:
        out.append(("category", POWERSHELL[service, eid]))
    return out


def for_rule(logsource: dict[str, str]) -> tuple[str, str] | None:
    """The single key a rule listens on, or None when this engine has no such events."""
    if logsource.get("product") not in (None, "windows"):
        return None
    if "category" in logsource:
        return ("category", logsource["category"])
    if "service" in logsource:
        return ("service", logsource["service"])
    return None


def view(e: Event, source: tuple[str, str]) -> Event:
    """The event with the field names a rule for this source expects."""
    if (
        source == ("category", "process_creation")
        and str(e.get("Channel", "")).lower() == "security"
    ):
        e = dict(e)
        for old, new in FROM_4688.items():
            if old in e and new not in e:
                e[new] = e[old]
    return e
