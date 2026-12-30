
# Phishing URL Detector

A beginner-friendly cybersecurity project built using Python and Tkinter to identify potentially suspicious URLs through rule-based risk analysis.

## Features

- URL format validation
- Risk scoring system
- Detection of suspicious keywords
- IP address detection
- Detection of URLs containing user information
- URL length analysis
- Hyphen-based hostname analysis
- Multiple subdomain detection
- Graphical User Interface using Tkinter
- Scan history
- Clear history option

## Technologies Used

- Python 3
- Tkinter
- ipaddress module
- urllib.parse module

## Risk Classification

| Risk Score | Classification |
|---|---|
| 0 | Low Risk |
| 1–2 | Medium Risk |
| 3 or above | High Risk |

## How to Run

1. Install Python 3.
2. Clone this repository.
3. Open the project folder in VS Code.
4. Run the following command:

```bash
python app.py
```

## Project Structure

```text
Phishing-URL-Detector/
│
├── app.py
├── main.py
└── README.md
```

## Disclaimer

This project uses basic rule-based detection techniques for educational purposes.

A low-risk result does not guarantee that a URL is safe. The application does not currently use live threat intelligence databases or verify website reputation.

## Learning Outcomes

- Understanding basic phishing indicators
- Python programming and URL parsing
- Implementing a rule-based risk scoring system
- Building a desktop GUI using Tkinter
- Using Git and GitHub for version control
