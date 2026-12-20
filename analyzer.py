import math
from collections import Counter
from datetime import datetime, timedelta, timezone


def parse_timestamp(ts_str):
    """Convertit un timestamp ISO en objet datetime UTC."""
    if not ts_str:
        return datetime.now(timezone.utc)
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)


def calculate_shannon_entropy(items):
    """
    Calcule l'entropie de Shannon H(X) = -sum(p_i * log2(p_i)).
    Utile pour détecter un balayage (plusieurs comptes/cibles testés).
    """
    if not items:
        return 0.0
    total = len(items)
    counts = Counter(items)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def compute_ewma(series, lam=0.3, mu0=1.0, sigma0=1.0, L=2.5):
    """
    Carte de contrôle EWMA (Exponentially Weighted Moving Average).
    - series : liste de nombres (ex: nb d'échecs par minute/lot)
    - lam : paramètre de lissage (0 < lam <= 1)
    - mu0 : moyenne de référence attendue en régime normal
    - sigma0 : écart-type de référence
    - L : facteur de largeur de la limite de contrôle (UCL)
    Retourne le dernier score Z_t, la limite supérieure UCL et un booléen d'anomalie.
    """
    if not series:
        return {"z_score": round(mu0, 4), "ucl": round(mu0 + L * sigma0, 4), "is_anomaly": False}

    z = mu0
    for i, x in enumerate(series, start=1):
        z = lam * x + (1 - lam) * z
        # Variance asymptotique corrigée pour les petits échantillons
        var_factor = (lam / (2 - lam)) * (1 - (1 - lam) ** (2 * i))
        ucl = mu0 + L * sigma0 * math.sqrt(max(var_factor, 1e-9))

    return {
        "z_score": round(z, 4),
        "ucl": round(ucl, 4),
        "is_anomaly": z > ucl,
    }


def bayesian_risk_score(event_type, in_perimeter=True, severity="low"):
    """
    Estimation bayésienne simplifiée de la probabilité qu'un événement soit un vrai incident.
    P(Incident | Preuve) = P(Preuve | Incident) * P(Incident) / P(Preuve)
    """
    # Probabilité a priori P(Incident) selon la gravité déclarée
    priors = {
        "low": 0.08,
        "medium": 0.22,
        "high": 0.45,
        "critical": 0.72,
    }
    p_prior = priors.get(str(severity).lower(), 0.15)

    # Vraisemblance liée au type d'événement
    high_risk_events = {"privilege_escalation", "malware_detected", "data_exfiltration"}
    if str(event_type).lower() in high_risk_events:
        likelihood_ratio = 3.2
    elif str(event_type).lower() == "login_failed":
        likelihood_ratio = 1.6
    else:
        likelihood_ratio = 1.0

    # Facteur contextuel : hôte hors périmètre réseau autorisé
    if not in_perimeter:
        likelihood_ratio *= 2.1

    # Mise à jour bayésienne via la cote (odds)
    prior_odds = p_prior / max(1.0 - p_prior, 1e-6)
    posterior_odds = prior_odds * likelihood_ratio
    posterior_prob = posterior_odds / (1.0 + posterior_odds)

    return round(posterior_prob, 4)


def analyze_event_batch(events, authorized_ips=None, brute_force_threshold=5, window_minutes=5, ewma_lambda=0.3):
    """
    Analyse un lot d'événements et génère les alertes enrichies statistiquement.
    Compatible avec l'architecture actuelle (app.py / database.py).
    """
    authorized_ips = set(authorized_ips or [])
    alerts = []

    if not events:
        return alerts

    # Regroupement des échecs de connexion par IP source
    failed_by_ip = {}
    usernames_by_ip = {}

    for ev in events:
        ip = ev.get("source_ip", "unknown")
        ev_type = ev.get("event_type", "unknown")
        username = ev.get("username", "unknown")
        severity = str(ev.get("severity", "low")).lower()
        details = ev.get("details", "")
        ts = parse_timestamp(ev.get("timestamp"))
        in_perimeter = ip in authorized_ips if authorized_ips else True

        # 1. Alerte périmètre réseau (hôte non autorisé)
        if authorized_ips and ip not in authorized_ips:
            risk = bayesian_risk_score(ev_type, in_perimeter=False, severity=severity)
            alerts.append({
                "timestamp": ts.isoformat(),
                "source_ip": ip,
                "severity": "HIGH" if severity in ("low", "medium") else severity.upper(),
                "rule": "IP Source Hors Périmètre Autorisé",
                "description": f"L'IP {ip} n'est pas autorisée lors de '{ev_type}'.",
                "stat_score": risk,
                "model": "Bayesian-Perimeter-v1",
            })

        # 2. Alerte événement critique direct
        if severity == "critical":
            risk = bayesian_risk_score(ev_type, in_perimeter=in_perimeter, severity="critical")
            alerts.append({
                "timestamp": ts.isoformat(),
                "source_ip": ip,
                "severity": "CRITICAL",
                "rule": f"Événement CRITICAL : {ev_type}",
                "description": f"Utilisateur '{username}' depuis {ip}. Détails : {details}",
                "stat_score": risk,
                "model": "Bayesian-Critical-v1",
            })

        # 3. Collecte pour analyse Force Brute + Entropie + EWMA
        if ev_type == "login_failed":
            failed_by_ip.setdefault(ip, []).append(ts)
            usernames_by_ip.setdefault(ip, []).append(username)

    # Analyse statistique des échecs d'authentification par IP
    window = timedelta(minutes=window_minutes)
    for ip, timestamps in failed_by_ip.items():
        timestamps.sort()
        count = len(timestamps)
        entropy = calculate_shannon_entropy(usernames_by_ip.get(ip, []))

        # Construction d'une petite série de comptage (échecs cumulés par tranche de 1 min)
        if count > 0:
            t_start = timestamps[0]
            buckets = Counter(int((t - t_start).total_seconds() // 60) for t in timestamps)
            max_bucket = max(buckets.keys()) if buckets else 0
            series = [buckets.get(i, 0) for i in range(max_bucket + 1)]
        else:
            series = []

        ewma_res = compute_ewma(series, lam=ewma_lambda, mu0=1.0, sigma0=1.0, L=2.0)
        in_perimeter = ip in authorized_ips if authorized_ips else True
        risk = bayesian_risk_score("login_failed", in_perimeter=in_perimeter, severity="high" if count >= brute_force_threshold else "medium")

        # Déclenchement si le seuil classique est atteint OU si l'EWMA signale une anomalie
        if count >= brute_force_threshold or ewma_res["is_anomaly"]:
            sev = "CRITICAL" if count >= brute_force_threshold * 2 else "HIGH"
            alerts.append({
                "timestamp": timestamps[-1].isoformat(),
                "source_ip": ip,
                "severity": sev,
                "rule": "Détection Force Brute (EWMA + Seuil)",
                "description": (
                    f"{count} échecs depuis {ip} (seuil={brute_force_threshold}/{window_minutes}min). "
                    f"EWMA={ewma_res['z_score']} (UCL={ewma_res['ucl']}), Entropie={entropy}."
                ),
                "stat_score": risk,
                "ewma": ewma_res["z_score"],
                "entropy": entropy,
                "model": "EWMA-Shannon-v1",
            })

    return alerts
