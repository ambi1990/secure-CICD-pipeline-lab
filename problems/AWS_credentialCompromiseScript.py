# flags suspicious CreateAccessKey activity while filtering out expected automation and handling messy, out-of-order streaming log data.
from datetime import datetime, timedelta


def isAuthorisedAutoPrincipal(event: dict) -> bool:
    user_identity = event.get("userIdentity")
    if not isinstance(user_identity, dict):
        return False
    arn = user_identity.get("arn") or ""
    user_agent = event.get("userAgent") or ""
    return (isinstance(arn, str)
            and isinstance(user_agent, str)
            and arn.endswith(":user/terraform-ci") and "Terraform" in user_agent)


def getARN(event: dict) -> str | None:
    user_Identity = event.get("userIdentity")
    if isinstance(user_Identity, dict):
        return user_Identity.get("arn")
    return None


def ifValidForAlert(index: int, event: dict, events_Sorted: list[dict]) -> bool:
    isValidAlert = False
    RECON_EVENTS = {
        "GetCallerIdentity",
        "ListAttachedUserPolicies",
        "ListUsers",
    }
    IP_SPREAD_WINDOW = timedelta(minutes=10)
    LOOKBACK_TIME = timedelta(minutes=15)
    has_Prior_Recon = False
    has_multi_IP_sessionAnomaly = False

    if event.get("eventName") == "CreateAccessKey":
        eventTime = datetime.fromisoformat(event["eventTime"])
        window_start = eventTime - LOOKBACK_TIME
        window_end = eventTime
        multiIP_START = eventTime - IP_SPREAD_WINDOW
        multiIP_END = eventTime + IP_SPREAD_WINDOW
        distinct_ips: set[str] = set()
        targetIp = event.get("sourceIPAddress")
        target_arn = getARN(event)

        for prior_event in events_Sorted[:index]:
            prior_Time = datetime.fromisoformat(
                prior_event.get("eventTime"))
            if prior_Time < window_start:
                continue
            if prior_Time > window_end:
                break
            if window_start <= prior_Time <= window_end and prior_event.get("eventName") in RECON_EVENTS:
                currentIp = prior_event.get("sourceIPAddress")
                currentArn = getARN(prior_event)
                if currentIp == targetIp and currentArn == target_arn:
                    has_Prior_Recon = True

            for candidate in events_Sorted:

                # ignore failed API calls
                if candidate.get("errorCode"):
                    continue

                # ignore different ARN events
                if getARN(candidate) != target_arn:
                    continue

                candidateTime = datetime.fromisoformat(candidate["eventTime"])
                if multiIP_START <= candidateTime <= multiIP_END:
                    sourceIp = candidate["sourceIPAddress"]
                    if isinstance(sourceIp, str) and sourceIp:
                        distinct_ips.add(sourceIp)
                        if len(distinct_ips) >= 2:
                            has_multi_IP_sessionAnomaly = True
                            break
    requestParams = event.get("requestParameters") or {}
    userIdentity = event.get("userIdentity") or {}

    if requestParams and requestParams.get("userName") and userIdentity and requestParams.get("userName") != userIdentity.get("userName") or has_Prior_Recon or has_multi_IP_sessionAnomaly:
        isValidAlert = True
    return isValidAlert


def detect_suspicious_key_creation(events: list[dict]) -> list[dict]:
    alerts = []
    if events:
        events_sorted = sorted(events,
                               key=lambda event: datetime.fromisoformat(event["eventTime"]))

        for index, event in enumerate(events_sorted):
            if event["errorCode"]:
                continue

            if (
                    not event["errorCode"]
                    or not event["errorMessage"]) and not isAuthorisedAutoPrincipal(event) and event.get("eventName") == "CreateAccessKey" and ifValidForAlert(index, event, events_sorted):
                alerts.append(event)
    return alerts


def main():
    events = [
        {
            "eventID": "a1b2c3d4-0001",
            "eventTime": "2026-12-02T14:02:10Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "185.220.101.45",
            "userAgent": "aws-cli/2.15.0 Python/3.11.6 Linux/6.1.0",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::123456789012:user/alice",
                "userName": "alice"
            },
            "requestParameters": {
                "userName": "bob"
            },
            "errorCode": None
        },
        {
            "eventID": "a1b2c3d4-0002",
            "eventTime": "2026-12-02T14:00:05Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "GetCallerIdentity",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "185.220.101.45",
            "userAgent": "aws-cli/2.15.0 Python/3.11.6 Linux/6.1.0",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::123456789012:user/alice",
                "userName": "alice"
            },
            "requestParameters": None,
            "errorCode": None
        }
    ]
    print(f"Alerts are: ", detect_suspicious_key_creation(events))


if __name__ == "__main__":
    main()
