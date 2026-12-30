
import ipaddress
from urllib.parse import urlsplit

print("===================================")
print("       PHISHING URL DETECTOR")
print("===================================")

url = input("Enter a website URL: ").strip()

try:
    parsed_url = urlsplit(url)
    hostname = parsed_url.hostname

    if (
        parsed_url.scheme not in ["http", "https"]
        or not parsed_url.netloc
        or not hostname
        or any(char.isspace() for char in url)
    ):
        print("\n[ERROR] Invalid URL format!")

    else:
        parsed_url.port

        print("\nURL format is valid!")

        risk_score = 0
        hostname = hostname.lower()

        print("\nChecking URL...\n")

        # Check 1: User information in URL
        if parsed_url.username is not None:
            print("[WARNING] URL contains user information")
            risk_score += 2

        # Check 2: URL length
        if len(url) > 75:
            print("[WARNING] URL is unusually long")
            risk_score += 1

        # Check 3: Hyphens in hostname
        if hostname.count("-") >= 3:
            print("[WARNING] Hostname contains many hyphens")
            risk_score += 1

        # Check 4: Suspicious words in hostname
        suspicious_words = [
            "login", "verify", "banking", "account"
        ]

        for word in suspicious_words:
            if word in hostname:
                print("[WARNING] Suspicious hostname word:", word)
                risk_score += 1

        # Check 5: IP address
        try:
            ipaddress.ip_address(hostname)
            print("[WARNING] Hostname is an IP address")
            risk_score += 2

        except ValueError:
            print("Domain hostname detected.")

        # Final result
        print("\n===================================")
        print("Risk Score:", risk_score)

        if risk_score == 0:
            print("Result: LOW RISK")
        elif risk_score <= 2:
            print("Result: MEDIUM RISK")
        else:
            print("Result: HIGH RISK")

        print("===================================")
        print("URL checking completed!")

except ValueError:
    print("\n[ERROR] Invalid URL or port!")
