# takes list of strings like "abs, success", "bgg, failure"...and returns number of users with atleast 1 failed attempt
def count_failures(records: list[str]) -> dict[str, int]:
    user_details = {}
    for record in records:
        user, login_attempt_res = (record.strip()
                                   for record in record.split(","))
        if login_attempt_res == "failure":
            if user in user_details:
                user_details[user] += 1
            else:
                user_details[user] = 1
    return user_details


def main():
    users = ["abc, success", "abc, failure",
             "ggh, success", "hghj, failure", "hg,success"]
    print(count_failures(users))


if __name__ == "__main__":
    main()
