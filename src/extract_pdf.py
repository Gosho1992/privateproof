#!/usr/bin/env python3
"""Conservative, local-only invoice text extraction. No OCR or network access."""
import json
import re
import sys
from datetime import datetime

from pypdf import PdfReader


MONTHS = {name.lower(): number for number, name in enumerate(
    ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"], 1
)}
MONTHS.update({name[:3].lower(): number for name, number in list(MONTHS.items())})


def field(value=None):
    return {"value": value, "found": value is not None and value != ""}


def date_value(text):
    # ISO dates are unambiguous. Month-name forms are also unambiguous.
    m = re.search(r"\b(20\d{2})[-/](\d{1,2})[-/](\d{1,2})\b", text)
    if m:
        try:
            return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3))).strftime("%Y-%m-%d")
        except ValueError:
            return None
    m = re.search(r"\b(\d{1,2})\s+([A-Za-z]{3,9})\s*,?\s*(20\d{2})\b", text)
    if not m:
        m = re.search(r"\b([A-Za-z]{3,9})\s+(\d{1,2}),?\s*(20\d{2})\b", text)
        if m:
            month, day, year = MONTHS.get(m.group(1).lower()), int(m.group(2)), int(m.group(3))
        else:
            return None
    else:
        day, month, year = int(m.group(1)), MONTHS.get(m.group(2).lower()), int(m.group(3))
    if not month:
        return None
    try:
        return datetime(year, month, day).strftime("%Y-%m-%d")
    except ValueError:
        return None


def labeled(pattern, text):
    for line in text.splitlines():
        match = re.search(pattern, line, re.I)
        if match:
            value = line[match.end():].strip(" :-\t")
            if value:
                return value
    return None


def extract(path):
    text = "\n".join((page.extract_text() or "") for page in PdfReader(path).pages)
    ref = labeled(r"(?:invoice\s*(?:number|no\.?|#)|reference|ref\.?)(?:\s|:)", text)
    if ref:
        ref = re.sub(r"\s+", "", ref.split()[0]).strip("#:")
    issue_line = labeled(r"(?:invoice\s+date|issue\s+date|issued\s+on)", text)
    due_line = labeled(r"(?:due\s+date|payment\s+due|payable\s+by)", text)
    total = labeled(r"(?:total\s+(?:amount|due)|amount\s+due|grand\s+total)", text)
    status = labeled(r"(?:payment\s+status|invoice\s+status|^status)", text)
    client = labeled(r"(?:^bill\s+to|^client|^customer|^billed\s+to)", text)
    if status:
        m = re.search(r"\b(paid|unpaid|overdue|pending)\b", status, re.I)
        status = m.group(1).lower() if m else None
    if client:
        client = re.sub(r"\s+", " ", client).strip()
    return {
        "fields": {
            "reference": field(ref),
            "issue_date": field(date_value(issue_line or "")),
            "due_date": field(date_value(due_line or "")),
            "total_amount": field(total),
            "payment_status": field(status),
            "client_name": field(client),
        }
    }


if __name__ == "__main__":
    try:
        print(json.dumps(extract(sys.argv[1]), ensure_ascii=False))
    except Exception as exc:
        print(json.dumps({"error": "Could not extract readable PDF text."}))
        sys.exit(1)
