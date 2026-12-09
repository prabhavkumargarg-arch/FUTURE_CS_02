# Methodology – Task 2: Phishing Email Detection & Awareness

**Intern:** Prabhav Kumar Garg | **CIN ID:** FIT/NOV26/CS10843 | **Date:** 9 December 2026

## Objective
Analyse sample emails, find the warning signs of phishing, classify each email as **Safe / Suspicious / Phishing**, explain the risks in business-friendly language and give prevention and awareness guidelines.

## Sample set
Eight `.eml` samples with full headers, modelled on common real-world campaigns. All organisations, people and domains are fictional, IP addresses come from the reserved documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and links are defanged.

| # | File | Theme | Technique | Result |
|---|------|-------|-----------|--------|
| 1 | `01_bank_account_suspension.eml` | Bank account suspension | Spoofing + deceptive link + credential theft | Phishing |
| 2 | `02_it_password_expiry.eml` | IT password expiry | Look-alike domain + credential harvesting | Phishing |
| 3 | `03_parcel_delivery_fee.eml` | Courier customs fee | Typo-squatted domain + URL shortener | Phishing |
| 4 | `04_ceo_gift_card_request.eml` | CEO gift-card request | Business email compromise (no link) | Phishing |
| 5 | `05_invoice_attachment.eml` | Overdue invoice | Malicious double-extension attachment | Phishing |
| 6 | `06_marketing_newsletter.eml` | 90% off offer | Too-good-to-be-true + urgency | Suspicious |
| 7 | `07_shared_document_notice.eml` | Salary file shared | Abuse of a trusted file-sharing service | Suspicious |
| 8 | `08_legit_order_confirmation.eml` | Order shipped | Genuine email (control) | Safe |

## Tools
| Tool | Purpose |
|------|---------|
| `phish_analyzer.py` (custom, Python 3) | Email header analyzer and rule-based classifier |
| Manual header review | From / Reply-To / Return-Path / Received / Authentication-Results |
| Browser tools / text editor | Inspecting HTML to compare visible link text with the real `href` |
| PDF (ReportLab) | Final report |

## Steps
1. **Collect samples**: build realistic `.eml` files with full headers.
2. **Check authentication**: read SPF, DKIM and DMARC results.
3. **Check sender identity**: compare From vs Reply-To vs Return-Path and look for look-alike domains.
4. **Inspect links**: visible text vs real destination, URL shorteners, high-abuse TLDs (never clicked).
5. **Inspect attachments**: double extensions and file types that can run code (never opened).
6. **Check content**: urgency, threats, requests for credentials/payments, generic greetings, secrecy.
7. **Score and classify**: +1 to +3 points per red flag. ≥ 8 Phishing, 3–7 Suspicious, 0–2 Safe.
8. **Document**: write plain-language explanations, business impact and prevention guidance (report), and capture screenshots (`05_Evidence`).

## Safety & ethics
- No links visited and no attachments opened; the analyzer makes no network requests.
- All URLs are defanged (`hxxps://`, `[.]`).
- No real people, companies or mailboxes were targeted.
