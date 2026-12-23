from detector import read_logs

print("Cybersecurity Log Analysis & Threat Detection System")
print("----------------------------------------")

events = read_logs()

failed = 0
successful = 0

for event in events:
    if event["status"] == "FAILED":
        failed += 1
    elif event["status"] == "SUCCESS":
        successful += 1

print(f"Total events: {len(events)}")
print(f"Successful logins: {successful}")
print(f"Failed logins: {failed}")

from detector import detect_brute_force

alerts = detect_brute_force(events)

print("\n--- SECURITY ALERTS ---")

if not alerts:
    print("No threats detected.")

for alert in alerts:
    print(f"Threat: {alert['threat']}")
    print(f"IP Address: {alert['ip']}")
    print(f"Failed Attempts: {alert['attempts']}")
    print(f"Severity: {alert['severity']}")
    print("------------------------")

print(f"Total alerts: {len(alerts)}")

from detector import detect_account_compromise

compromise_alerts = detect_account_compromise(events)

print("\n--- ACCOUNT COMPROMISE ALERTS ---")

for alert in compromise_alerts:
    print(f"Threat: {alert['threat']}")
    print(f"Username: {alert['username']}")
    print(f"IP Address: {alert['ip']}")
    print(f"Failed Attempts: {alert['attempts']}")
    print(f"Severity: {alert['severity']}")

print(f"Combined alerts: {len(alerts) + len(compromise_alerts)}")

from database import initialize_database, save_alerts

initialize_database()
save_alerts(alerts + compromise_alerts)

print("\nSecurity alerts saved to database.")
