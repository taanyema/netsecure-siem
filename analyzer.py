from datetime import datetime, timedelta
from typing import Any, Dict, List


def parse_ts(ts_str: str) -> datetime:
    cleaned = ts_str.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is not None:
            return dt.astimezone().replace(tzinfo=None)
        return dt
    except ValueError:
        return datetime.utcnow()


def analyze_event(
    event: Dict[str, Any],
    recent_events: List[Dict[str, Any]],
    authorized_ips: set[str],
    brute_force_threshold: int = 5,
    window_minutes: int = 5,
) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []
    ip = event["source_ip"]
    etype = event["event_type"]
    sev = event["severity"]
    ts_str = event["timestamp"]
    ts = parse_ts(ts_str)
    window_start = ts - timedelta(minutes=window_minutes)

    if sev in ("high", "critical"):
        alerts.append(
            {
                "rule_name": f"Événement {sev.upper()} : {etype}",
                "severity": sev,
                "source_ip": ip,
                "explanation": (
                    f"Événement '{etype}' détecté pour '{event.get('username', 'unknown')}' "
                    f"depuis {ip}. Détails : {event.get('details', 'aucun détail')}."
                ),
                "timestamp": ts_str,
            }
        )

    if etype in ("login_failed", "auth_failure", "ssh_failed", "failed_login"):
        failed_in_window = [
            e
            for e in recent_events
            if e["source_ip"] == ip
            and e["event_type"] in ("login_failed", "auth_failure", "ssh_failed", "failed_login")
            and parse_ts(e["timestamp"]) >= window_start
        ]
        total_failures = len(failed_in_window) + 1
        if total_failures >= brute_force_threshold:
            alerts.append(
                {
                    "rule_name": "Détection Force Brute (Brute Force)",
                    "severity": "critical" if total_failures >= brute_force_threshold * 2 else "high",
                    "source_ip": ip,
                    "explanation": (
                        f"{total_failures} échecs d'authentification depuis {ip} "
                        f"dans une fenêtre de {window_minutes} min (seuil : {brute_force_threshold})."
                    ),
                    "timestamp": ts_str,
                }
            )

    if etype in ("privilege_escalation", "mass_download", "port_scan", "malware_detected", "suspicious_process"):
        alerts.append(
            {
                "rule_name": f"Comportement inhabituel : {etype}",
                "severity": "critical" if etype in ("privilege_escalation", "malware_detected") else "high",
                "source_ip": ip,
                "explanation": (
                    f"Activité à risque '{etype}' observée sur l'utilisateur '{event.get('username', 'unknown')}' "
                    f"depuis {ip} ({event.get('details', 'aucun détail')})."
                ),
                "timestamp": ts_str,
            }
        )

    if ip not in authorized_ips and sev in ("medium", "high", "critical"):
        alerts.append(
            {
                "rule_name": "IP Source Hors Périmètre Autorisé",
                "severity": "high" if sev == "critical" else "medium",
                "source_ip": ip,
                "explanation": (
                    f"L'adresse IP {ip} ne figure pas dans la liste des équipements autorisés "
                    f"lors de l'événement '{etype}'."
                ),
                "timestamp": ts_str,
            }
        )

    return alerts
