from detector import detect_brute_force

def create_events(times):
    return [
        {
            "date": "2026-12-22",
            "time": time,
            "status": "FAILED",
            "username": "admin",
            "ip": "192.0.2.50"
        }
        for time in times
    ]

# Test 1: Brute-force attack
events = create_events([
    "09:00:00", "09:01:00",
    "09:02:00", "09:03:00",
    "09:04:00"
])

assert len(detect_brute_force(events)) == 1
print("PASS: Brute-force attack detected")

# Test 2: Normal failed login
events = create_events(["09:00:00"])

assert len(detect_brute_force(events)) == 0
print("PASS: Single failed login ignored")

# Test 3: Attempts outside time window
events = create_events([
    "09:00:00", "09:10:00",
    "09:20:00", "09:30:00",
    "09:40:00"
])

assert len(detect_brute_force(events)) == 0
print("PASS: Time window working")

print("All tests passed!")

from detector import read_logs, detect_account_compromise

events = read_logs()
alerts = detect_account_compromise(events)

assert len(alerts) == 1
assert alerts[0]["severity"] == "CRITICAL"
assert alerts[0]["username"] == "admin"

print("PASS: Account compromise detected")
print("All security tests passed!")
