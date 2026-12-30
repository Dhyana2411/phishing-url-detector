
import tkinter as tk
import ipaddress
from urllib.parse import urlsplit

# Store scan history
scan_history = []


# Function to detect suspicious URLs
def detect_phishing(url):
    risk_score = 0
    warnings = []

    try:
        parsed_url = urlsplit(url)
        hostname = parsed_url.hostname

        # Check URL format
        if (
            parsed_url.scheme not in ["http", "https"]
            or not parsed_url.netloc
            or not hostname
            or any(char.isspace() for char in url)
        ):
            return None, ["Invalid URL format"]

        # Check port validity
        parsed_url.port

        hostname = hostname.lower()

        # Check 1: User information
        if parsed_url.username is not None:
            warnings.append("URL contains user information")
            risk_score += 2

        # Check 2: URL length
        if len(url) > 75:
            warnings.append("URL is unusually long")
            risk_score += 1

        # Check 3: Hyphens
        if hostname.count("-") >= 3:
            warnings.append("Hostname contains many hyphens")
            risk_score += 1

        # Check 4: Suspicious words
        suspicious_words = [
            "login", "verify", "banking", "account"
        ]

        for word in suspicious_words:
            if word in hostname:
                warnings.append("Suspicious word: " + word)
                risk_score += 1

        # Check 5: IP address
        try:
            ipaddress.ip_address(hostname)
            warnings.append("Hostname uses an IP address")
            risk_score += 2
        except ValueError:
            pass

        # Check 6: Multiple subdomains
        hostname_parts = hostname.split(".")

        if len(hostname_parts) >= 5:
            warnings.append(
                "Hostname contains many subdomain levels"
            )
            risk_score += 1

        return risk_score, warnings

    except ValueError:
        return None, ["Invalid URL or port"]


# Function to check URL
def check_url():
    url = url_entry.get().strip()

    if not url:
        result_label.config(
            text="Please enter a URL!",
            fg="orange"
        )
        details_label.config(text="")
        return

    score, warnings = detect_phishing(url)

    if score is None:
        result_label.config(
            text="INVALID URL",
            fg="orange"
        )
        details_label.config(
            text="\n".join(warnings)
        )
        return

    # Classify risk
    if score == 0:
        result = "LOW RISK"
        color = "#00C853"

    elif score <= 2:
        result = "MEDIUM RISK"
        color = "#FFB300"

    else:
        result = "HIGH RISK"
        color = "#FF5252"

    # Display result
    result_label.config(
        text=f"{result}\nRisk Score: {score}",
        fg=color
    )

    if warnings:
        details_label.config(
            text="Warnings:\n" + "\n".join(warnings)
        )
    else:
        details_label.config(
            text="No suspicious patterns detected."
        )

    # Save scan history
    scan_history.append({
        "url": url,
        "score": score,
        "result": result
    })

    history_list.insert(
        tk.END,
        f"{url} | Score: {score} | {result}"
    )


# Function to clear scan history
def clear_history():
    scan_history.clear()
    history_list.delete(0, tk.END)


# Create main window
root = tk.Tk()
root.title("Phishing URL Detector")
root.geometry("750x700")
root.configure(bg="#101820")


# Application heading
title_label = tk.Label(
    root,
    text="PHISHING URL DETECTOR",
    font=("Arial", 20, "bold"),
    bg="#101820",
    fg="white"
)
title_label.pack(pady=15)


# URL instruction
instruction_label = tk.Label(
    root,
    text="Enter a URL to check its risk:",
    font=("Arial", 12),
    bg="#101820",
    fg="white"
)
instruction_label.pack(pady=8)


# URL input box
url_entry = tk.Entry(
    root,
    font=("Arial", 13),
    width=50
)
url_entry.pack(pady=8)


# Check URL button
check_button = tk.Button(
    root,
    text="CHECK URL",
    font=("Arial", 12, "bold"),
    bg="#00C853",
    fg="white",
    command=check_url
)
check_button.pack(pady=10)


# Result display
result_label = tk.Label(
    root,
    text="",
    font=("Arial", 16, "bold"),
    bg="#101820"
)
result_label.pack(pady=10)


# Warning details
details_label = tk.Label(
    root,
    text="",
    font=("Arial", 11),
    bg="#101820",
    fg="white",
    justify="left"
)
details_label.pack(pady=8)


# Scan history heading
history_heading = tk.Label(
    root,
    text="SCAN HISTORY",
    font=("Arial", 14, "bold"),
    bg="#101820",
    fg="white"
)
history_heading.pack(pady=10)


# Scan history list
history_list = tk.Listbox(
    root,
    width=85,
    height=5,
    font=("Arial", 10)
)
history_list.pack(pady=8)


# Clear history button
clear_button = tk.Button(
    root,
    text="CLEAR HISTORY",
    font=("Arial", 10, "bold"),
    bg="#FF5252",
    fg="white",
    command=clear_history
)
clear_button.pack(pady=10)


# Start application
root.mainloop()
