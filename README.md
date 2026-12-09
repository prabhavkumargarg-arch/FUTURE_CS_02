# FUTURE_CS_02 – Phishing Email Detection & Awareness System

**Future Interns – Cyber Security Internship | Task 2**
**Intern:** Prabhav Kumar Garg | **CIN ID:** FIT/NOV26/CS10843

This project analyses sample emails to find the warning signs of phishing, classifies each one as **Safe / Suspicious / Phishing**, explains the risks in plain business language and gives clear prevention guidelines. It also includes a small Python tool that automates the header and content checks.

## Results

| # | Sample | Impersonates | Score | Verdict |
|---|--------|--------------|-------|---------|
| 1 | Account suspension in 24 hours | Bank | 27 | 🔴 PHISHING |
| 2 | Password expires today | Company IT | 9 | 🔴 PHISHING |
| 3 | Rs. 49 parcel customs fee | Courier | 9 | 🔴 PHISHING |
| 4 | Confidential gift-card request | CEO | 11 | 🔴 PHISHING |
| 5 | Overdue invoice + attachment | Supplier | 14 | 🔴 PHISHING |
| 6 | "You have been selected" 90% off | Online shop | 5 | 🟠 SUSPICIOUS |
| 7 | Salary file shared by unknown user | File-sharing | 4 | 🟠 SUSPICIOUS |
| 8 | Order shipped confirmation | – (genuine) | 0 | 🟢 SAFE |

**Key insight:** two phishing emails (2 and 4) *pass* SPF/DKIM because the attacker owns the sending domain. Email authentication alone is not enough. Identity checks and user awareness matter just as much.

## Repository structure

```
FUTURE_CS_02/
├── 01_Sample_Emails/     8 sample .eml files with full headers (fictional, links defanged)
├── 02_Analyzer/          phish_analyzer.py – rule-based phishing detection tool
├── 03_Analysis/          Analyzer output (Markdown + JSON) with every red flag found
├── 04_Report/            Phishing_Detection_Awareness_Report.pdf – final report
├── 05_Evidence/          Screenshots: analyzer run + header analysis of every email
└── 06_Documentation/     METHODOLOGY.md, LINKEDIN_POST.md
```

![Analyzer output](05_Evidence/00_analyzer_run.png)

## What the analyzer checks

| Area | Checks |
|------|--------|
| Sender authentication | SPF, DKIM, DMARC results from `Authentication-Results` |
| Sender identity | Reply-To / Return-Path mismatch, look-alike domains (e.g. `swlftparcel` vs `swiftparcel`), executive name on free webmail |
| Content | Urgency and threats, requests for passwords/OTP/PIN/cards/gift cards, generic greetings, secrecy, too-good-to-be-true offers |
| Links | Visible text vs real destination, URL shorteners, high-abuse TLDs |
| Attachments | Double extensions (`.pdf.html`), executable/script file types |

Each red flag adds +1 to +3 points. **≥ 8 = Phishing, 3–7 = Suspicious, 0–2 = Safe.**

### Run it

```bash
cd 02_Analyzer
python3 phish_analyzer.py ../01_Sample_Emails --json ../03_Analysis/analysis_results.json --md ../03_Analysis/Email_Analysis_Results.md
```

Python 3.8+, standard library only. The tool never opens links or makes network requests.

## Prevention summary – Stop · Look · Verify

- **Stop:** feeling rushed or scared is the attacker's goal. Pause.
- **Look:** check the exact sender domain, hover over links and check attachment names.
- **Verify:** confirm unusual requests (payments, passwords, gift cards) through a channel you already trust.

Recommended organisational controls: DMARC `p=reject`, MFA everywhere, a call-back process for payment requests, external-sender banners, attachment filtering and regular phishing-awareness training.

## Tools used

Python 3 (custom analyzer) · Email header analysis · Browser tools · PDF report

## Ethics

All organisations, people, domains and IP addresses in the samples are fictional or from reserved documentation ranges. Links are defanged (`hxxps://`, `[.]`). No real users or systems were targeted.
