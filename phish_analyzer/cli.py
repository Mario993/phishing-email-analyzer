"""Command-line entry point: phish-analyze <file.eml> [--json] [--markdown out.md] [--iocs out.txt]"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .parser import parse_file
from .report import analyze, to_markdown, to_text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="phish-analyze", description="Analyze a suspicious .eml file for phishing indicators.")
    ap.add_argument("emails", nargs="+", help="one or more .eml files, or a folder containing .eml files")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--markdown", metavar="DIR", help="write a Markdown report per e-mail into DIR")
    ap.add_argument("--iocs", metavar="FILE", help="write all IOCs (one per line) to FILE, e.g. for ioc-enrichment-case-tracker")
    ap.add_argument("--fail-on", choices=["suspicious", "phishing"], help="exit with code 2 if any e-mail reaches this verdict")
    args = ap.parse_args(argv)

    paths: list[Path] = []
    for item in args.emails:
        p = Path(item)
        if p.is_dir():
            found = sorted(p.glob("*.eml"))
            if not found:
                print(f"No .eml files found in folder {p}", file=sys.stderr)
            paths.extend(found)
        elif p.is_file():
            paths.append(p)
        else:
            print(f"File not found: {p}", file=sys.stderr)
    if not paths:
        print("Nothing to analyze. Pass the full path to a .eml file, e.g. "
              '"C:\\Users\\you\\Downloads\\message.eml"', file=sys.stderr)
        return 1

    worst = 0
    all_iocs: list[str] = []
    for path in paths:
        report = analyze(parse_file(path))
        print(report.to_json() if args.json else to_text(report))
        if not args.json and len(paths) > 1:
            print("-" * 60)
        if args.markdown:
            out = Path(args.markdown)
            out.mkdir(parents=True, exist_ok=True)
            (out / f"{Path(path).stem}.md").write_text(to_markdown(report), encoding="utf-8")
        for values in report.iocs.values():
            all_iocs.extend(values)
        worst = max(worst, {"LIKELY LEGITIMATE": 0, "SUSPICIOUS": 1, "LIKELY PHISHING": 2}[report.verdict])

    if args.iocs:
        Path(args.iocs).write_text("\n".join(dict.fromkeys(all_iocs)) + "\n", encoding="utf-8")
    if args.fail_on == "suspicious" and worst >= 1 or args.fail_on == "phishing" and worst == 2:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
