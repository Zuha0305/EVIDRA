from collections import defaultdict

FEATURES = ["logons", "failures", "failure_fraction", "accounts", "destinations"]


def aggregate(events):
    groups = defaultdict(lambda: [0, 0, set(), set()])
    for seconds, source, account, destination, outcome in events:
        group = groups[(int(seconds) // 300 * 300, source)]
        group[0] += 1
        group[1] += outcome == "Fail"
        if account and account != "?":
            group[2].add(account)
        if destination and destination != "?":
            group[3].add(destination)
    return [(start, source, [total, failed, failed / total, len(users), len(hosts)])
            for (start, source), (total, failed, users, hosts) in sorted(groups.items())]

