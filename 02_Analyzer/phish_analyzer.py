#!/usr/bin/env python3
"""
phish_analyzer.py - Rule-based phishing email analyzer (Future Interns, Task 2)

Reads .eml files, inspects headers, body, links and attachments, scores each
red flag, and classifies the email as SAFE / SUSPICIOUS / PHISHING.

Usage:
    python3 phish_analyzer.py ../01_Sample_Emails            # print report
    python3 phish_analyzer.py ../01_Sample_Emails --json out.json --md out.md

Only the Python standard library is used. Links in the samples are "defanged"
(hxxps://, [.]) so nothing in this repo is clickable; the analyzer refangs
them internally for parsing only - it never makes network requests.
"""
import argparse
import email
import json
import re
import sys
from difflib import SequenceMatcher
from email import policy
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
# Domains the organisation / user genuinely deals with. Look-alikes of these
# are a strong phishing signal.
KNOWN_LEGIT_DOMAINS = [
    "nimbusbank.com", "acmecorp.com", "swiftparcel.com", "bookhaven.in",
]
FREEMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
    "freemail-example.com", "outlook-mail.co",
}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"}
RISKY_TLDS = {"xyz", "top", "click", "zip", "mov", "biz", "work", "rest", "country"}
BAIT_WORDS = ["secure", "verify", "login", "alert", "update", "helpdesk", "support", "account"]
DANGEROUS_EXT = {".html", ".htm", ".exe", ".js", ".vbs", ".scr", ".bat", ".iso", ".docm", ".xlsm", ".lnk"}

URGENCY_PATTERNS = [
    r"\burgent\b", r"within \d+ hours", r"\b\d+ hours\b", r"immediate(ly)?", r"suspend",
    r"final notice", r"expires? today", r"today only", r"ends at midnight",
    r"legal action", r"lockout", r"as soon as possible", r"permanently",
]
SENSITIVE_PATTERNS = [
    r"\bpin\b", r"\botp\b", r"password", r"card number", r"debit card", r"credit card",
    r"gift cards?", r"cvv", r"bank details", r"enable content",
]
GENERIC_GREETINGS = [r"dear (valued )?customer", r"^hello,?$", r"^hi there", r"dear user", r"dear sir/madam"]
AUTHORITY_TITLES = ["ceo", "md", "director", "cfo", "manager", "hr"]
SECRECY_PATTERNS = [r"confidential", r"cannot take calls", r"keep this (private|secret|confidential)", r"surprise"]

# Score thresholds
PHISHING_AT = 8
SUSPICIOUS_AT = 3


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def refang(text: str) -> str:
    return text.replace("hxxp", "http").replace("[.]", ".")


def defang(url: str) -> str:
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def domain_of(addr: str) -> str:
    m = re.search(r"@([A-Za-z0-9.\-]+)", addr or "")
    return m.group(1).lower() if m else ""


def registrable(domain: str) -> str:
    """Very small approximation of the registrable domain (last two labels,
    or three for co.in / co.uk style suffixes)."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def lookalike_of(domain: str):
    """Return the legit domain this one imitates, or None."""
    reg = registrable(domain)
    if not reg or reg in KNOWN_LEGIT_DOMAINS:
        return None
    base = reg.split(".")[0]
    for legit in KNOWN_LEGIT_DOMAINS:
        lbase = legit.split(".")[0]
        # brand embedded with extra words: nimbusbank-secure-verify.xyz
        if lbase in base.replace("-", ""):
            return legit
        # typo-squat / character swap: swlftparcel vs swiftparcel
        core = base.split("-")[0]
        if SequenceMatcher(None, core, lbase).ratio() >= 0.8:
            return legit
    return None


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href", ""), []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def auth_results(msg) -> dict:
    raw = " ".join(str(v) for v in msg.get_all("Authentication-Results", []))
    res = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(mech + r"=(\w+)", raw, re.I)
        res[mech] = m.group(1).lower() if m else "missing"
    return res


def body_text(msg):
    plain, html = [], []
    for part in msg.walk():
        if part.get_content_maintype() == "multipart" or part.get_filename():
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:
            continue
        (html if ctype == "text/html" else plain).append(content)
    html_str = "\n".join(html)
    text = "\n".join(plain) + "\n" + re.sub(r"<[^>]+>", " ", html_str)
    return text, html_str


# --------------------------------------------------------------------------
# Core analysis
# --------------------------------------------------------------------------
def analyze(path: Path) -> dict:
    msg = email.message_from_bytes(path.read_bytes(), policy=policy.default)
    findings = []

    def flag(points, category, detail):
        findings.append({"points": points, "category": category, "detail": detail})

    from_hdr = str(msg.get("From", ""))
    from_dom = domain_of(from_hdr)
    display = from_hdr.split("<")[0].strip().strip('"')
    reply_dom = domain_of(str(msg.get("Reply-To", "")))
    return_dom = domain_of(str(msg.get("Return-Path", "")))
    subject = str(msg.get("Subject", ""))
    received = " ".join(str(v) for v in msg.get_all("Received", []))

    # 1. Sender authentication -------------------------------------------
    auth = auth_results(msg)
    if auth["spf"] == "fail":
        flag(3, "Authentication", "SPF FAIL - sending server is not authorised for this domain")
    elif auth["spf"] in ("softfail", "neutral", "none", "missing"):
        flag(1, "Authentication", f"SPF {auth['spf'].upper()} - sender not clearly authorised")
    if auth["dkim"] in ("fail", "none", "missing"):
        flag(1, "Authentication", f"DKIM {auth['dkim'].upper()} - message is not digitally signed")
    if auth["dmarc"] == "fail":
        flag(3, "Authentication", "DMARC FAIL - the visible From domain is spoofed")

    # 2. Sender identity ------------------------------------------------
    if reply_dom and registrable(reply_dom) != registrable(from_dom):
        flag(2, "Sender identity", f"Reply-To ({reply_dom}) differs from From ({from_dom}) - replies go to the attacker")
    if return_dom and registrable(return_dom) != registrable(from_dom):
        flag(2, "Sender identity", f"Return-Path ({return_dom}) differs from From ({from_dom})")
    for dom in {from_dom, return_dom, reply_dom} - {""}:
        imitated = lookalike_of(dom)
        if imitated:
            flag(3, "Look-alike domain", f"{dom} imitates the real domain {imitated}")
    if registrable(from_dom) in FREEMAIL_DOMAINS and any(
        re.search(rf"\b{t}\b", display.lower()) for t in AUTHORITY_TITLES
    ):
        flag(3, "Impersonation", f"Executive/authority name '{display}' sent from a free webmail account ({from_dom})")
    if re.search(r"\bunknown\b", received, re.I) and "HELO" in received:
        flag(1, "Infrastructure", "Sent from an unidentified host (HELO from a personal PC)")

    # 3. Content ---------------------------------------------------------
    text, html = body_text(msg)
    full = (subject + "\n" + text).lower()
    hits = sorted({re.search(p, full).group(0) for p in URGENCY_PATTERNS if re.search(p, full)})
    if hits:
        flag(min(len(hits), 3), "Urgency / pressure", "Pressure language: " + ", ".join(f'"{h}"' for h in hits))
    sens = []
    for sentence in re.split(r"[.\n!?]", full):
        if "never" in sentence:   # "we will never ask for your OTP" is a GOOD sign
            continue
        sens += [re.search(p, sentence).group(0) for p in SENSITIVE_PATTERNS if re.search(p, sentence)]
    if sens:
        flag(3, "Sensitive request", "Asks for / leads to sensitive data or actions: " + ", ".join(sorted(set(sens))))
    first_line = next((l.strip().lower() for l in text.splitlines() if l.strip()), "")
    if any(re.search(p, first_line) for p in GENERIC_GREETINGS):
        flag(1, "Generic greeting", f'Impersonal greeting: "{first_line}"')
    sec = [re.search(p, full).group(0) for p in SECRECY_PATTERNS if re.search(p, full)]
    if sec:
        flag(2, "Secrecy / bypass process", "Asks to keep it secret or avoid verification: " + ", ".join(sec))
    if re.search(r"external user .*@(" + "|".join(re.escape(d) for d in FREEMAIL_DOMAINS) + ")", full):
        flag(2, "Untrusted sharer", "Document shared by an unknown external free-mail account")
    if re.search(r"salary|payroll|bonus|appraisal", subject.lower()):
        flag(1, "Curiosity lure", "Subject uses a salary/HR topic to provoke curiosity")
    if re.search(r"selected|congratulations|winner|90% off", full):
        flag(1, "Too good to be true", "Prize / unrealistic offer wording")

    # 4. Links -----------------------------------------------------------
    lp = LinkParser()
    lp.feed(html)
    links = []
    for href, label in lp.links:
        real = refang(href)
        host = (urlparse(real).hostname or "").lower()
        links.append({"href": defang(real), "text": label, "host": host})
        shown = re.search(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})", label.lower())
        if shown and registrable(shown.group(1)) != registrable(host):
            flag(3, "Deceptive link", f'Link text shows "{shown.group(1)}" but really goes to {host}')
        if host in URL_SHORTENERS:
            flag(2, "Hidden destination", f"URL shortener ({host}) hides the real website")
        if host.rsplit(".", 1)[-1] in RISKY_TLDS:
            flag(1, "Risky domain", f"Link uses a high-abuse top-level domain (.{host.rsplit('.', 1)[-1]})")
        imitated = lookalike_of(host)
        if imitated and host != from_dom:
            flag(2, "Look-alike link", f"Link domain {host} imitates {imitated}")

    # 5. Attachments -----------------------------------------------------
    attachments = []
    for part in msg.iter_attachments():
        name = part.get_filename() or ""
        attachments.append(name)
        suffixes = [s.lower() for s in Path(name).suffixes]
        if len(suffixes) >= 2:
            flag(3, "Dangerous attachment", f"Double extension '{name}' disguises the real file type ({suffixes[-1]})")
        elif suffixes and suffixes[-1] in DANGEROUS_EXT:
            flag(3, "Dangerous attachment", f"Risky attachment type '{name}'")

    score = sum(f["points"] for f in findings)
    verdict = "PHISHING" if score >= PHISHING_AT else "SUSPICIOUS" if score >= SUSPICIOUS_AT else "SAFE"
    return {
        "file": path.name, "subject": subject, "from": from_hdr, "reply_to": str(msg.get("Reply-To", "")),
        "return_path": str(msg.get("Return-Path", "")), "auth": auth, "links": links,
        "attachments": attachments, "findings": findings, "score": score, "verdict": verdict,
    }


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
def to_markdown(results) -> str:
    out = ["# Email Analysis Results\n",
           f"Generated by `phish_analyzer.py` - thresholds: PHISHING >= {PHISHING_AT}, SUSPICIOUS >= {SUSPICIOUS_AT}\n",
           "| # | File | Subject | SPF / DKIM / DMARC | Score | Verdict |",
           "|---|------|---------|--------------------|-------|---------|"]
    for i, r in enumerate(results, 1):
        a = r["auth"]
        out.append(f"| {i} | `{r['file']}` | {r['subject']} | {a['spf']} / {a['dkim']} / {a['dmarc']} | {r['score']} | **{r['verdict']}** |")
    for i, r in enumerate(results, 1):
        out += [f"\n## {i}. {r['subject']}", f"- **File:** `{r['file']}`", f"- **From:** `{r['from']}`"]
        if r["reply_to"]:
            out.append(f"- **Reply-To:** `{r['reply_to']}`")
        for l in r["links"]:
            out.append(f"- **Link:** text \"{l['text']}\" -> `{l['href']}`")
        for att in r["attachments"]:
            out.append(f"- **Attachment:** `{att}`")
        out.append(f"- **Score:** {r['score']} -> **{r['verdict']}**\n")
        if r["findings"]:
            out += ["| Points | Category | Red flag |", "|---|---|---|"]
            out += [f"| +{f['points']} | {f['category']} | {f['detail']} |" for f in r["findings"]]
        else:
            out.append("No red flags found.")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Rule-based phishing email analyzer")
    ap.add_argument("folder", help="folder containing .eml files")
    ap.add_argument("--json", help="write results as JSON")
    ap.add_argument("--md", help="write results as Markdown")
    args = ap.parse_args()

    files = sorted(Path(args.folder).glob("*.eml"))
    if not files:
        sys.exit(f"No .eml files found in {args.folder}")
    results = [analyze(f) for f in files]

    for r in results:
        print(f"[{r['verdict']:<10}] score={r['score']:>2}  {r['file']}")
        for f in r["findings"]:
            print(f"      +{f['points']} {f['category']}: {f['detail']}")
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2))
    if args.md:
        Path(args.md).write_text(to_markdown(results))


if __name__ == "__main__":
    main()
