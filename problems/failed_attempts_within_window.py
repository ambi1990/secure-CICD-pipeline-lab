from collections import defaultdict

# sliding window problem
# returns failed login attempts ip with timestamps


def group_failures(ip_details: list[tuple[int, str, bool]]) -> dict[str, list[int]]:
    failures = defaultdict(list)
    for timestamp, ip, attempt_success in ip_details:
        if not attempt_success:
            failures[ip].append(timestamp)
    return failures


def find_attackers(ip_details: list[tuple[int, str, bool]], threshold: int, window: int) -> list[str]:
    if threshold <= 0:
        return sorted({ip for _, ip, _ in ip_details})

    failures = group_failures(ip_details)
    print(failures)
    attackers = []
    for ip, time in failures.items():
        time.sort()
        for i in range(len(time) - threshold + 1):
            if time[i + threshold - 1] - time[i] <= window:
                attackers.append(ip)
                break
    return sorted(attackers)


def main():
    ip_login_dtls = [(1, "1.1.1.1", False), (10, "1.1.1.1",
                                             False), (20, "1.1.1.1", False), (30, "1.1.1.1", False), (50, "1.1.1.1", False),
                     (5, "2.2.2.2", False), (100, "2.2.2.2", False), (7, "3.3.3.3", True)]
    threshold_counts = 5
    window = 60
    print(find_attackers(ip_login_dtls, threshold_counts, window))


if __name__ == "__main__":
    main()
