def read_logs():
    events = []

    with open("logs/auth.log", "r") as file:
        for line in file:
            date, time, status, username, ip = line.strip().split()

            event = {
                "date": date,
                "time": time,
                "status": status,
                "username": username,
                "ip": ip
            }

            events.append(event)

    return events


def detect_account_compromise(events):
    failed_attempts = {}
    alerts = []

    for event in events:
        key = (event["username"], event["ip"])

        if event["status"] == "FAILED":
            failed_attempts[key] = failed_attempts.get(key, 0) + 1

        elif event["status"] == "SUCCESS":
            count = failed_attempts.get(key, 0)

            if count >= 5:
                alerts.append({
                    "username": event["username"],
                    "ip": event["ip"],
                    "attempts": count,
                    "threat": "Potential Account Compromise",
                    "severity": "CRITICAL"
                })

            failed_attempts[key] = 0

    return alerts

from datetime import datetime, timedelta
from collections import defaultdict, deque


def detect_brute_force(events):
    failed_attempts = defaultdict(deque)
    alerts = []
    flagged = set()

    events = sorted(
        events,
        key=lambda e: (e["date"], e["time"])
    )

    for event in events:
        if event["status"] != "FAILED":
            continue

        ip = event["ip"]

        timestamp = datetime.strptime(
            event["date"] + " " + event["time"],
            "%Y-%m-%d %H:%M:%S"
        )

        attempts = failed_attempts[ip]
        attempts.append(timestamp)

        while attempts and timestamp - attempts[0] > timedelta(minutes=5):
            attempts.popleft()

        if len(attempts) >= 5 and ip not in flagged:
            alerts.append({
                "ip": ip,
                "attempts": len(attempts),
                "threat": "Potential Brute Force Attack",
                "severity": "HIGH"
            })

            flagged.add(ip)

    return alerts
