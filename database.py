import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).with_name("siem.db")


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                username TEXT DEFAULT 'unknown',
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
                details TEXT DEFAULT '',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
                source_ip TEXT NOT NULL,
                explanation TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'investigating', 'resolved')),
                timestamp TEXT NOT NULL,
                FOREIGN KEY (event_id) REFERENCES events(id)
            );

            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hostname TEXT NOT NULL,
                ip_address TEXT NOT NULL UNIQUE,
                role TEXT DEFAULT 'Endpoint',
                authorized INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'online',
                last_seen TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            INSERT OR IGNORE INTO settings (key, value) VALUES ('brute_force_threshold', '5');
            INSERT OR IGNORE INTO settings (key, value) VALUES ('window_minutes', '5');

            INSERT OR IGNORE INTO assets (hostname, ip_address, role, authorized, status, last_seen)
            VALUES
                ('SRV-AUTH-01', '192.168.1.50', 'Serveur Auth / Logs', 1, 'online', '2026-12-16T20:00:00Z'),
                ('PC1-WORKSTATION', '192.168.1.10', 'Poste Analyste', 1, 'online', '2026-12-16T20:00:00Z'),
                ('GW-FIREWALL', '192.168.1.1', 'Passerelle Réseau', 1, 'online', '2026-12-16T20:00:00Z');

            CREATE INDEX IF NOT EXISTS idx_events_ip_time ON events(source_ip, timestamp);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
            """
        )
