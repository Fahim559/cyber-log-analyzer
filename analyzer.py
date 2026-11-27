def read_content(filename):
    lst = []
    with open(filename, "r") as file:
        lines = file.readlines()
        for line in lines:
            line = line.strip().split()
            lst.append(line)
    return lst


def count_fail(data):
    dictionary = {}
    for value in data:
        if value[4] == "FAILED":
            if value[3] not in dictionary:
                dictionary[value[3]] = 1
            else:
                dictionary[value[3]] += 1
    return dictionary


def detect_suspicious(dictionary):
    lst = []

    for ip, value in dictionary.items():
        if value >= 5:
            lst.append(ip)

    return lst


def generate_report(data, failed_counts, suspicious_ips):
    passed = 0
    failed = 0
    total = len(data)

    for value in data:
        if value[4] == "SUCCESS":
            passed += 1
        elif value[4] == "FAILED":
            failed += 1

    print("===== SECURITY REPORT =====")
    print()
    print(f"Total events: {total}")
    print(f"Successful logins: {passed}")
    print(f"Failed logins: {failed}")
    print()

    print("Suspicious IPs:")

    if len(suspicious_ips) == 0:
        print("No suspicious activity detected.")
    else:
        for ip in suspicious_ips:
            print(f"{ip} -- {failed_counts[ip]} failed attempts")

        print()
        print("WARNING: Potential brute-force activity detected.")


def main():
    data = read_content("login_logs.txt")
    dictionary = count_fail(data)
    suspicious_ips = detect_suspicious(dictionary)

    generate_report(data, dictionary, suspicious_ips)


main()