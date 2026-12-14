#!/usr/bin/env python3
"""Regenerates cmd/dnshived-web/vendors.tsv, the full IEEE assignment list for the vendor page.

Usage: tools/gen-vendors.py oui.csv mam.csv oui36.csv > cmd/dnshived-web/vendors.tsv
The files are IEEE's public lists, as packaged in Debian's ieee-data (/usr/share/ieee-data).
"""
import csv
import sys

rows = {}
for path in sys.argv[1:]:
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            prefix = r["Assignment"].strip().upper()
            name = " ".join(r["Organization Name"].split())
            if prefix and name and name != "IEEE Registration Authority":
                rows.setdefault(prefix, name)

sys.stdout.reconfigure(encoding="utf-8", newline="\n")
for prefix in sorted(rows):
    sys.stdout.write("%s\t%s\n" % (prefix, rows[prefix]))
