import csv
import io
import os
from datetime import datetime, timezone
from flask import Flask, Response, jsonify, render_template, request
from analyzer import analyze_event_batch
from database import get_connection, init_db

app = Flask(__name__)
init_db()

VALID_SEVERITIES = {"low", "medium", "high", "critical"}
VALID_STATUSES = {"open", "investigating", "resolved"}


def log_audit(conn, actor: str, action: str) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO audit_logs (actor, action, timestamp) VALUES (?, ?, ?)",
        (actor, action, now_iso),
    )


def get_settings_map(conn) -> dict:
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    data = {r["key"]: r["value"] for r in rows}
    return {
        "brute_force_threshold": max(1, int(data.get("brute_force_threshold", "5"))),
        "window_minutes": max(1, int(data.get("window_minutes", "5"))),
        "ewma_lambda": float(data.get("ewma_lambda", "0.3")),
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.post("/api/ingest")
def ingest_logs():
    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"error": "JSON invalide"}), 400

    records = payload if isinstance(payload, list) else [payload]
    if not records:
        return jsonify({"error": "Aucun événement fourni"}), 400

    inserted_events = 0
    created_alerts = 0
    batch_for_analysis = []
    inserted_event_ids = []

    with get_connection() as conn:
        cfg = get_settings_map(conn)
        authorized_rows = conn.execute("SELECT ip_address FROM assets WHERE authorized = 1").fetchall()
        authorized_ips = {r["ip_address"] for r in authorized_rows}

        for item in records:
            if not isinstance(item, dict):
                continue

            source_ip = str(item.get("source_ip", "")).strip()
            event_type = str(item.get("event_type", "")).strip()
            severity = str(item.get("severity", "low")).strip().lower()

            if not source_ip or not event_type:
                continue
            if severity not in VALID_SEVERITIES:
                severity = "medium"

            ts = str(item.get("timestamp") or datetime.now(timezone.utc).isoformat())
            username = str(item.get("username", "unknown")).strip() or "unknown"
            details = str(item.get("details", "")).strip()

            cur = conn.execute(
                """
                INSERT INTO events (timestamp, source_ip, username, event_type, severity, details)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ts, source_ip, username, event_type, severity, details),
            )
            event_id = cur.lastrowid
            inserted_events += 1
            inserted_event_ids.append(event_id)

            conn.execute(
                """
                INSERT INTO assets (hostname, ip_address, role, authorized, status, last_seen)
                VALUES (?, ?, 'Hôte Détecté', 0, 'online', ?)
                ON CONFLICT(ip_address) DO UPDATE SET
                    status = 'online',
                    last_seen = excluded.last_seen
                """,
                (f"HOST-{source_ip}", source_ip, ts),
            )

            batch_for_analysis.append(
                {
                    "timestamp": ts,
                    "source_ip": source_ip,
                    "username": username,
                    "event_type": event_type,
                    "severity": severity,
                    "details": details,
                }
            )

        generated = analyze_event_batch(
            batch_for_analysis,
            authorized_ips=authorized_ips,
            brute_force_threshold=cfg["brute_force_threshold"],
            window_minutes=cfg["window_minutes"],
            ewma_lambda=cfg["ewma_lambda"],
        )

        fallback_event_id = inserted_event_ids[-1] if inserted_event_ids else None
        for al in generated:
            rule_name = al.get("rule") or al.get("rule_name") or "Alerte Statistique"
            sev_norm = str(al.get("severity", "high")).lower()
            if sev_norm not in VALID_SEVERITIES:
                sev_norm = "high"
            explanation = al.get("description") or al.get("explanation") or ""
            stat_score = al.get("stat_score")
            if stat_score is not None:
                explanation = f"{explanation} [Bayes={stat_score}]".strip()

            conn.execute(
                """
                INSERT INTO alerts (event_id, rule_name, severity, source_ip, explanation, status, timestamp)
                VALUES (?, ?, ?, ?, ?, 'open', ?)
                """,
                (
                    fallback_event_id,
                    rule_name,
                    sev_norm,
                    al.get("source_ip", "unknown"),
                    explanation,
                    al.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                ),
            )
            created_alerts += 1

        log_audit(conn, "analyst", f"Ingestion de {inserted_events} événement(s) -> {created_alerts} alerte(s)")
        conn.commit()

    return jsonify(
        {
            "status": "ok",
            "events_ingested": inserted_events,
            "alerts_created": created_alerts,
            "message": f"Ingéré : {inserted_events} événement(s), {created_alerts} alerte(s) créée(s).",
        }
    ), 201


@app.get("/api/alerts")
def list_alerts():
    severity = request.args.get("severity", "").lower().strip()
    status = request.args.get("status", "").lower().strip()
    search = request.args.get("q", "").strip()

    query = "SELECT * FROM alerts WHERE 1=1"
    params = []

    if severity in VALID_SEVERITIES:
        query += " AND severity = ?"
        params.append(severity)
    if status in VALID_STATUSES:
        query += " AND status = ?"
        params.append(status)
    if search:
        query += " AND (source_ip LIKE ? OR rule_name LIKE ? OR explanation LIKE ?)"
        like_val = f"%{search}%"
        params.extend([like_val, like_val, like_val])

    query += " ORDER BY id DESC LIMIT 300"

    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
    return jsonify([dict(r) for r in rows])


@app.patch("/api/alerts/<int:alert_id>")
def update_alert_status(alert_id: int):
    data = request.get_json(silent=True) or {}
    new_status = str(data.get("status", "")).lower().strip()
    if new_status not in VALID_STATUSES:
        return jsonify({"error": "Statut invalide"}), 400

    with get_connection() as conn:
        cur = conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (new_status, alert_id))
        if cur.rowcount == 0:
            return jsonify({"error": "Alerte introuvable"}), 404
        log_audit(conn, "analyst", f"Mise à jour alerte #{alert_id} -> statut '{new_status}'")
        conn.commit()

    return jsonify({"id": alert_id, "status": new_status})


@app.get("/api/stats")
def get_stats():
    with get_connection() as conn:
        total_events = conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
        total_alerts = conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"]
        open_alerts = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE status = 'open'").fetchone()["c"]

        by_sev_rows = conn.execute(
            "SELECT severity, COUNT(*) AS c FROM alerts GROUP BY severity"
        ).fetchall()

        top_ips_rows = conn.execute(
            """
            SELECT source_ip, COUNT(*) AS alert_count
            FROM alerts
            GROUP BY source_ip
            ORDER BY alert_count DESC
            LIMIT 5
            """
        ).fetchall()

        recent_alerts = conn.execute(
            "SELECT timestamp, severity FROM alerts ORDER BY id DESC LIMIT 30"
        ).fetchall()

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in by_sev_rows:
        counts[r["severity"]] = r["c"]

    return jsonify(
        {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "by_severity": counts,
            "top_ips": [dict(r) for r in top_ips_rows],
            "timeline": [dict(r) for r in reversed(recent_alerts)],
        }
    )


@app.get("/api/assets")
def list_assets():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM assets ORDER BY authorized DESC, id ASC").fetchall()
    return jsonify([dict(r) for r in rows])


@app.post("/api/assets")
def upsert_asset():
    data = request.get_json(silent=True) or {}
    hostname = str(data.get("hostname", "")).strip() or "Nouvel-Hote"
    ip_address = str(data.get("ip_address", "")).strip()
    role = str(data.get("role", "Endpoint")).strip() or "Endpoint"
    authorized = 1 if data.get("authorized", True) else 0
    now_iso = datetime.now(timezone.utc).isoformat()

    if not ip_address:
        return jsonify({"error": "Adresse IP requise"}), 400

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO assets (hostname, ip_address, role, authorized, status, last_seen)
            VALUES (?, ?, ?, ?, 'online', ?)
            ON CONFLICT(ip_address) DO UPDATE SET
                hostname = excluded.hostname,
                role = excluded.role,
                authorized = excluded.authorized,
                last_seen = excluded.last_seen
            """,
            (hostname, ip_address, role, authorized, now_iso),
        )
        log_audit(conn, "admin", f"Équipement {ip_address} ({hostname}) enregistré (autorisé={authorized})")
        conn.commit()

    return jsonify({"status": "ok", "ip_address": ip_address}), 201


@app.get("/api/admin")
def get_admin():
    with get_connection() as conn:
        cfg = get_settings_map(conn)
        logs = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 30").fetchall()
    return jsonify({"settings": cfg, "audit_logs": [dict(r) for r in logs]})


@app.post("/api/admin/settings")
def update_settings():
    data = request.get_json(silent=True) or {}
    threshold = max(1, min(100, int(data.get("brute_force_threshold", 5))))
    window = max(1, min(120, int(data.get("window_minutes", 5))))
    ewma_lambda = max(0.05, min(1.0, float(data.get("ewma_lambda", 0.3))))

    with get_connection() as conn:
        conn.execute("REPLACE INTO settings (key, value) VALUES ('brute_force_threshold', ?)", (str(threshold),))
        conn.execute("REPLACE INTO settings (key, value) VALUES ('window_minutes', ?)", (str(window),))
        conn.execute("REPLACE INTO settings (key, value) VALUES ('ewma_lambda', ?)", (str(ewma_lambda),))
        log_audit(conn, "admin", f"Règles mises à jour : seuil={threshold}, fenêtre={window} min, λ={ewma_lambda}")
        conn.commit()

    return jsonify({"brute_force_threshold": threshold, "window_minutes": window, "ewma_lambda": ewma_lambda})


@app.get("/api/export.csv")
def export_csv():
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id, timestamp, severity, status, source_ip, rule_name, explanation FROM alerts ORDER BY id DESC"
        ).fetchall()
        log_audit(conn, "analyst", "Export CSV des alertes généré")
        conn.commit()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "timestamp", "severity", "status", "source_ip", "rule_name", "explanation"])
    for r in rows:
        writer.writerow([r["id"], r["timestamp"], r["severity"], r["status"], r["source_ip"], r["rule_name"], r["explanation"]])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=netsecure_alerts.csv"},
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
