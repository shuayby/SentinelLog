import sqlite3


def initialize_database():
    with sqlite3.connect("security.db") as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                threat TEXT,
                username TEXT,
                ip TEXT,
                attempts INTEGER,
                severity TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS unique_alert
            ON alerts(threat, username, ip, attempts, severity)
        """)


def save_alerts(alerts):
    with sqlite3.connect("security.db") as conn:
        for alert in alerts:
            conn.execute("""
                INSERT OR IGNORE INTO alerts
                (threat, username, ip, attempts, severity)
                VALUES (?, ?, ?, ?, ?)
            """, (
                alert["threat"],
                alert.get("username", "Unknown"),
                alert["ip"],
                alert["attempts"],
                alert["severity"]
            ))
