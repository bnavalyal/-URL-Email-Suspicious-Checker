# URL & Email Suspicious Checker

A Python PyQt5 desktop application (`url_redirect_visualizer_full.py`) paired with a static HTML feature overview poster (`security-checker.html`) that flags potentially suspicious URLs and email addresses using static heuristic rules.

## Problem Statement
Users frequently encounter phishing links and spoofed sender addresses disguised with IP hosts, shortened URLs, `@` tricks, or misleading keywords. This learning project demonstrates how static pattern checks can highlight common red flags.

## Actual Detection Logic
Implemented in `check_url()` and `check_email()` inside `url_redirect_visualizer_full.py`:

### URL Checks (`check_url`)
- Validates URL scheme and network location (`urllib.parse.urlparse`).
- Flags raw IPv4 host addresses (`http(s)://x.x.x.x`).
- Flags common URL shorteners (`bit.ly`, `tinyurl.com`, `goo.gl`, `t.co`).
- Flags `@` symbol tricks and excessive query delimiters (`?`, `=`, `&`).
- Flags basic typosquatting regex patterns (`goog1e`, `facebo0k`, `paypa1`) and suspicious keywords (`free`, `login`, `verify`, `update`, `secure`, `bank`, `paypal`, `confirm`, `account`).

### Email Checks (`check_email`)
- Validates email format via regex (`^[\w\.-]+@[\w\.-]+\.\w+$`).
- Flags common social-engineering sender keywords (`admin`, `support`, `verify`, `noreply`, `security`, `alert`).
- Flags higher-risk TLDs (`.xyz`, `.club`, `.top`, `.online`).

## Features
- Batch analysis of multiple URLs or email addresses from a text input box.
- Cumulative risk score (`0–10`) categorized as `SAFE`, `POTENTIAL`, or `SUSPICIOUS`.
- Animated summary counters, tabular issue breakdown, local `history.csv` logging, and CSV export (`pandas`).
- Static HTML/CSS project poster (`security-checker.html`).

## Technology Stack
- **Language:** Python 3
- **GUI & Data:** PyQt5, `pandas`, `urllib.parse`, `re`
- **Poster Page:** HTML5, CSS3

## Folder Structure
```text
-URL-Email-Suspicious-Checker/
├── README.md
├── .gitignore
├── requirements.txt
├── url_redirect_visualizer_full.py
└── security-checker.html
```

## Installation & Execution
```bash
git clone https://github.com/bnavalyal/-URL-Email-Suspicious-Checker.git
cd -URL-Email-Suspicious-Checker
pip install -r requirements.txt
python url_redirect_visualizer_full.py
```

## Limitations
- **Static heuristics only:** Despite the script filename (`url_redirect_visualizer_full.py`), the tool inspects input strings locally and does **not** send network requests, follow live HTTP redirects, check WHOIS/domain age, verify SSL/TLS certificates, or perform SPF/DKIM/DMARC DNS lookups.
- Rule-based keyword matching can produce false positives on legitimate URLs/emails containing words like `login` or `support`.

## Future Improvements
- Separate static syntax inspection from optional safe HTTP `HEAD` redirect tracing.
- Add unit tests for `check_url()` and `check_email()` and support external blocklist/TLD configuration.

## Author
**Bhoomika Vijay Navalyal** — B.Tech CSE (IoT & Blockchain), REVA University | [GitHub](https://github.com/bnavalyal)
