from datetime import datetime, timedelta
from collections import Counter, deque, defaultdict


def detect_auth_anomalies(logs: list[dict]) -> list[dict]:
    valid_logs = []
    alerts = []
    if logs:
        for log in logs:
            source_ip = log.get("source_ip") or ""
            timestamp = log.get("timestamp") or ""
            username = log.get("username") or ""
            status = log.get("status") or ""
            if not (isinstance(timestamp, str) and isinstance(username, str) and isinstance(source_ip, str)):
                continue

            if not (timestamp and username and source_ip):
                continue
            if source_ip.startswith("10."):
                continue
            try:
                dt = datetime.fromisoformat(timestamp)
            except ValueError:
                continue

            valid_logs.append({
                "dt": dt,
                "timestamp": timestamp,
                "username": username,
                "source_ip": source_ip,
                "status": status
            })
    sorted_logs = sorted(
        valid_logs, key=lambda item: item["dt"])

    # 5 min sliding window: A single source_ip generates 5 or more failed login attempts targeting at least 3 distinct usernames within any 5-minute window.
    windows: dict[str, deque] = defaultdict(deque)
    user_counts: dict[str, Counter] = defaultdict(Counter)

    five_mins = timedelta(minutes=5)
    ten_mins = timedelta(minutes=10)

    alerts_by_key: dict[tuple[str, str], dict] = {}
    ip_alerts: dict[str, list[dict]] = defaultdict(list)

    for event in sorted_logs:
        ip = event["source_ip"]
        dt = event["dt"]
        username = event["username"]
        status = event["status"]

        if status == "FAILURE":
            window = windows[ip]
            counts = user_counts[ip]

            # 1. Evict failures strictly older than 5 minutes (inclusive boundary)
            while window and (dt - window[0]["dt"]) > five_mins:
                expired = window.popleft()
                expired_user = expired["username"]
                counts[expired_user] -= 1
                if counts[expired_user] == 0:
                    del counts[expired_user]

            window.append(event)
            counts[username] += 1

            if len(window) >= 5 and len(counts) >= 3:
                key = (ip, "CREDENTIAL_STUFFING")
                if key not in alerts_by_key:
                    alert = {
                        "source_ip": ip,
                        "rule": "CREDENTIAL_STUFFING",
                        "window_start": window[0]["timestamp"],
                        "window_end": event["timestamp"],
                        "compromise_suspected": False,
                        "_window_end_dt": dt,
                    }
                    alerts_by_key[key] = alert
                    ip_alerts[ip].append(alert)

    return alerts


def main():
    logs = [{
        "event_id": "1001",
        "timestamp": "2026-12-02T14:05:10Z",
        "source_ip": "1.4.5.2",
        "username": "alice",
        "status": "FAILURE",
        "user_agent": "aws-cli/2.15.0 Python/3.11.6 Linux/6.1.0",
    }, {
        "event_id": "1002",
        "timestamp": "2026-12-02T14:07:10Z",
        "source_ip": "1.4.5.2",
        "username": "alice",
        "status": "FAILURE",
        "user_agent": "aws-cli/2.15.0 Python/3.11.6 Linux/6.1.0",
    }
    ]
    print(detect_auth_anomalies(logs))


if __name__ == "__main__":
    main()
