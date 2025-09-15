#!/usr/bin/env python3
import argparse
import os
from modules.static_analysis import scan_codebase
from modules.web_scanner import scan_website
from report_generator import generate_html_report
import json
from datetime import datetime

def parse_args():
    p = argparse.ArgumentParser(description="VulnXplore-BB: Bug Bounty Helper Tool")
    p.add_argument("--mode", choices=["code", "web", "both"], default="both", help="scan mode")
    p.add_argument("--target", required=True, help="target directory (for code) or URL (for web)")
    p.add_argument("--out", default="vulnxplore_bb_report.html", help="output HTML report file")
    p.add_argument("--threads", type=int, default=8, help="concurrency for web scanning")
    return p.parse_args()

def main():
    args = parse_args()
    report = {
        "meta": {
            "tool": "VulnXplore-BB",
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "mode": args.mode,
            "target": args.target
        },
        "results": {
            "code_findings": [],
            "web_findings": []
        }
    }

    if args.mode in ("code", "both"):
        if os.path.isdir(args.target):
            print("[*] Running static code analysis on", args.target)
            code_findings = scan_codebase(args.target)
            report["results"]["code_findings"] = code_findings
            print(f"[*] Found {len(code_findings)} suspicious items in code.")
        else:
            print("[!] For code mode the --target must be a directory path.")
    if args.mode in ("web", "both"):
        if args.target.startswith("http://") or args.target.startswith("https://"):
            print("[*] Running web scanning on", args.target)
            web_findings = scan_website(args.target)
            report["results"]["web_findings"] = web_findings
            print(f"[*] Found {len(web_findings)} web findings.")
        else:
            print("[!] For web mode the --target must be a URL starting with http/https.")

    with open("vulnxplore_bb_result.json", "w") as jf:
        json.dump(report, jf, indent=2)

    generate_html_report(report, args.out)
    print(f"[*] Report saved to {args.out} and vulnxplore_bb_result.json")

if __name__ == "__main__":
    main()
