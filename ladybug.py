#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║                        L A D Y B U G                        ║
║              Signature-Based Malware Scanner v2.0           ║
╚══════════════════════════════════════════════════════════════╝
  Built for educational purposes | Python 3.6+
  Compatible with: Kali Linux, PowerShell (Windows), macOS
"""

import os
import sys
import time
import hashlib
import re
import json
from pathlib import Path
from datetime import datetime

# ─────────────────────────────────────────────
#  ANSI COLOR CODES (works on Kali + PowerShell)
# ─────────────────────────────────────────────
class Color:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"
    BG_RED    = "\033[41m"
    BG_GREEN  = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE   = "\033[44m"

def c(text, *styles):
    """Apply color/style codes to text."""
    return "".join(styles) + str(text) + Color.RESET


# ─────────────────────────────────────────────
#  LADYBUG BANNER
# ─────────────────────────────────────────────
def print_banner():
    banner = f"""
{Color.RED}{Color.BOLD}
  ██╗      █████╗ ██████╗ ██╗   ██╗██████╗ ██╗   ██╗ ██████╗
  ██║     ██╔══██╗██╔══██╗╚██╗ ██╔╝██╔══██╗██║   ██║██╔════╝
  ██║     ███████║██║  ██║ ╚████╔╝ ██████╔╝██║   ██║██║  ███╗
  ██║     ██╔══██║██║  ██║  ╚██╔╝  ██╔══██╗██║   ██║██║   ██║
  ███████╗██║  ██║██████╔╝   ██║   ██████╔╝╚██████╔╝╚██████╔╝
  ╚══════╝╚═╝  ╚═╝╚═════╝    ╚═╝   ╚═════╝  ╚═════╝  ╚═════╝
{Color.RESET}"""
    tag  = f"  {c('◆', Color.RED)} Signature-Based Malware Scanner  {c('v2.0', Color.GRAY)}  {c('◆', Color.RED)}"
    rule = f"  {c('─' * 58, Color.GRAY)}"
    dt   = f"  {c('Session:', Color.GRAY)} {c(datetime.now().strftime('%Y-%m-%d  %H:%M:%S'), Color.CYAN)}"
    print(banner)
    print(tag)
    print(rule)
    print(dt)
    print()


# ─────────────────────────────────────────────
#  SIGNATURE DATABASE
# ─────────────────────────────────────────────
SIGNATURES = {
    "SIG-001": {
        "pattern":     r"eval\s*\(",
        "severity":    "HIGH",
        "description": "Dynamic code execution (eval) — common in obfuscated malware",
    },
    "SIG-002": {
        "pattern":     r"exec\s*\(",
        "severity":    "HIGH",
        "description": "Shell execution call — potential command injection",
    },
    "SIG-003": {
        "pattern":     r"base64\.b64decode",
        "severity":    "MEDIUM",
        "description": "Base64 decode — often used to hide malicious payloads",
    },
    "SIG-004": {
        "pattern":     r"import\s+subprocess",
        "severity":    "MEDIUM",
        "description": "subprocess import — can spawn system processes",
    },
    "SIG-005": {
        "pattern":     r"os\.system\s*\(",
        "severity":    "HIGH",
        "description": "os.system() — direct OS command execution",
    },
    "SIG-006": {
        "pattern":     r"socket\.connect\s*\(",
        "severity":    "MEDIUM",
        "description": "Raw socket connection — potential C2 communication",
    },
    "SIG-007": {
        "pattern":     r"(rm\s+-rf|del\s+/f|format\s+[A-Za-z]:)",
        "severity":    "HIGH",
        "description": "Destructive file system command detected",
    },
    "SIG-008": {
        "pattern":     r"(password|passwd|credentials|secret_key)\s*=\s*['\"].+['\"]",
        "severity":    "MEDIUM",
        "description": "Hardcoded credential string found",
    },
    "SIG-009": {
        "pattern":     r"__import__\s*\(",
        "severity":    "HIGH",
        "description": "Dynamic import — used to load hidden modules at runtime",
    },
    "SIG-010": {
        "pattern":     r"(wget|curl)\s+http",
        "severity":    "MEDIUM",
        "description": "Network download command — potential payload retrieval",
    },
}

# Hash-based detection (known-bad file hashes — MD5)
KNOWN_BAD_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e": "EICAR test file (empty)",
    "44d88612fea8a8f36de82e1278abb02f": "EICAR standard antivirus test file",
}


# ─────────────────────────────────────────────
#  FALSE-POSITIVE WHITELIST
#
#  Stored as whitelist.json in the same folder.
#  Each entry: {"file": "x.py", "sig_id": "SIG-004", "reason": "...", "added": "..."}
#  sig_id = "*"  means whitelist the entire file (ignore ALL signatures for it).
# ─────────────────────────────────────────────
WHITELIST_FILE = "whitelist.json"

def load_whitelist() -> list:
    if not os.path.isfile(WHITELIST_FILE):
        return []
    try:
        with open(WHITELIST_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return []

def save_whitelist(entries: list):
    with open(WHITELIST_FILE, "w") as f:
        json.dump(entries, f, indent=2)

def is_whitelisted(filepath: str, sig_id: str, whitelist: list) -> bool:
    """Return True if this file+signature combo is suppressed."""
    filename = os.path.basename(filepath)
    for entry in whitelist:
        if entry["file"] == filename:
            if entry["sig_id"] == "*" or entry["sig_id"] == sig_id:
                return True
    return False

def add_to_whitelist(filename: str, sig_id: str, reason: str):
    entries = load_whitelist()
    for e in entries:
        if e["file"] == filename and e["sig_id"] == sig_id:
            print(c(f"\n  ⚠  Already whitelisted: {filename} / {sig_id}", Color.YELLOW))
            return
    entries.append({
        "file":   filename,
        "sig_id": sig_id,
        "reason": reason,
        "added":  datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })
    save_whitelist(entries)
    print(c(f"\n  ✓  Whitelisted: {filename}  /  {sig_id}", Color.GREEN))


# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────
def severity_badge(level: str) -> str:
    colors = {
        "HIGH":   (Color.RED,    "▲ HIGH  "),
        "MEDIUM": (Color.YELLOW, "● MED   "),
        "LOW":    (Color.GREEN,  "▼ LOW   "),
    }
    col, label = colors.get(level, (Color.GRAY, "? UNKN  "))
    return c(f" {label}", col, Color.BOLD)

def spinner_scan(filename: str, duration: float = 0.6):
    frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    end_time = time.time() + duration
    i = 0
    while time.time() < end_time:
        frame = frames[i % len(frames)]
        print(f"\r  {c(frame, Color.CYAN)} Scanning  {c(filename, Color.WHITE)} …", end="", flush=True)
        time.sleep(0.06)
        i += 1
    print("\r" + " " * 70 + "\r", end="")

def compute_md5(filepath: str) -> str:
    h = hashlib.md5()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""

def draw_separator(char="─", width=62, color=Color.GRAY):
    print(c(char * width, color))

def section_header(title: str):
    print()
    pad = max(0, 52 - len(title))
    print(f"  {c('┌──', Color.CYAN)} {c(title, Color.CYAN, Color.BOLD)} {c('─' * pad + '┐', Color.CYAN)}")

def section_footer():
    print(f"  {c('└' + '─' * 58 + '┘', Color.CYAN)}")

def prompt(label: str, default: str = "") -> str:
    arrow = c("›", Color.RED, Color.BOLD)
    hint  = f"  {c(f'[{default}]', Color.GRAY)}" if default else ""
    val   = input(f"\n  {arrow} {c(label, Color.WHITE)}{hint}: ").strip()
    return val if val else default


# ─────────────────────────────────────────────
#  CORE SCANNER
# ─────────────────────────────────────────────
def scan_file(filepath: str, whitelist: list) -> dict:
    """
    Scan one file. Returns detections split into:
      matches    — real threats to show
      suppressed — hits silenced by the whitelist (false positives)
    """
    result = {
        "path":       filepath,
        "md5":        "",
        "matches":    [],
        "suppressed": [],
        "hash_hit":   None,
        "error":      None,
    }

    md5 = compute_md5(filepath)
    result["md5"] = md5
    if md5 in KNOWN_BAD_HASHES:
        result["hash_hit"] = KNOWN_BAD_HASHES[md5]

    try:
        with open(filepath, "r", errors="replace") as f:
            lines = f.readlines()
    except Exception as e:
        result["error"] = str(e)
        return result

    for sig_id, sig in SIGNATURES.items():
        pattern = re.compile(sig["pattern"], re.IGNORECASE)
        for line_no, line in enumerate(lines, start=1):
            if pattern.search(line):
                hit = {
                    "sig_id":      sig_id,
                    "line":        line_no,
                    "matched":     line.strip()[:120],
                    "severity":    sig["severity"],
                    "description": sig["description"],
                }
                if is_whitelisted(filepath, sig_id, whitelist):
                    result["suppressed"].append(hit)
                else:
                    result["matches"].append(hit)

    return result


# ─────────────────────────────────────────────
#  DISPLAY RESULT
# ─────────────────────────────────────────────
def display_result(result: dict):
    path       = result["path"]
    matches    = result["matches"]
    suppressed = result["suppressed"]
    hash_hit   = result["hash_hit"]
    error      = result["error"]
    filename   = os.path.basename(path)

    if error:
        print(f"  {c('✗', Color.RED)} {c(filename, Color.WHITE)}  {c(f'[ERROR: {error}]', Color.RED)}")
        return

    total = len(matches)
    high  = sum(1 for m in matches if m["severity"] == "HIGH")

    if hash_hit:
        status = c(" ☠  KNOWN MALWARE ", Color.WHITE, Color.BG_RED, Color.BOLD)
    elif total == 0:
        status = c(" ✓  CLEAN ", Color.WHITE, Color.BG_GREEN, Color.BOLD)
    elif high > 0:
        status = c(f" ✗  THREAT ({total} hit{'s' if total>1 else ''}) ", Color.WHITE, Color.BG_RED, Color.BOLD)
    else:
        status = c(f" !  SUSPICIOUS ({total} hit{'s' if total>1 else ''}) ", Color.WHITE, Color.BG_YELLOW, Color.BOLD)

    print(f"\n  {status}  {c(filename, Color.WHITE, Color.BOLD)}")
    print(f"  {c('MD5  :', Color.GRAY)} {c(result['md5'], Color.GRAY)}")
    print(f"  {c('Path :', Color.GRAY)} {c(path, Color.DIM)}")

    if hash_hit:
        print(f"  {c('!', Color.RED, Color.BOLD)} Hash matches known threat: {c(hash_hit, Color.RED)}")

    if matches:
        print()
        print(f"  {c('DETECTIONS', Color.YELLOW, Color.BOLD)}")
        draw_separator("·", 62, Color.GRAY)
        for m in matches:
            badge = severity_badge(m["severity"])
            print(f"  {badge} {c(m['sig_id'], Color.MAGENTA)}  Line {c(str(m['line']).rjust(4), Color.CYAN)}")
            print(f"  {c('└─', Color.GRAY)} {c(m['description'], Color.WHITE)}")
            print(f"     {c('»', Color.GRAY)} {c(m['matched'], Color.YELLOW)}")
            print()

    if suppressed:
        n = len(suppressed)
        print(f"  {c(f'↷  {n} hit(s) suppressed by whitelist (false-positive)', Color.GRAY)}")


# ─────────────────────────────────────────────
#  SUMMARY + REPORT EXPORT
# ─────────────────────────────────────────────
def build_summary(results: list) -> dict:
    return {
        "total_files":  len(results),
        "clean_files":  sum(1 for r in results if not r["matches"] and not r["hash_hit"] and not r["error"]),
        "threat_files": sum(1 for r in results if r["matches"] or r["hash_hit"]),
        "error_files":  sum(1 for r in results if r["error"]),
        "total_hits":   sum(len(r["matches"]) for r in results),
        "suppressed":   sum(len(r["suppressed"]) for r in results),
    }

def print_summary(results: list) -> dict:
    s = build_summary(results)
    section_header("SCAN SUMMARY")
    print(f"  │  {'Files scanned':<24} {c(str(s['total_files']),  Color.WHITE,   Color.BOLD)}")
    print(f"  │  {'Clean':<24} {c(str(s['clean_files']),  Color.GREEN,   Color.BOLD)}")
    print(f"  │  {'Threats detected':<24} {c(str(s['threat_files']), Color.RED,     Color.BOLD)}")
    print(f"  │  {'Errors':<24} {c(str(s['error_files']),  Color.YELLOW,  Color.BOLD)}")
    print(f"  │  {'Total signature hits':<24} {c(str(s['total_hits']),   Color.MAGENTA, Color.BOLD)}")
    print(f"  │  {'Suppressed (whitelist)':<24} {c(str(s['suppressed']),   Color.GRAY,    Color.BOLD)}")
    section_footer()
    if s["threat_files"] == 0 and s["error_files"] == 0:
        print(f"\n  {c('◆', Color.GREEN)} All files passed. No threats found.\n")
    else:
        print(f"\n  {c('◆', Color.RED, Color.BOLD)} Scan complete — review detections above.\n")
    return s

def export_report(results: list, summary: dict):
    """Save a plain-text report with a timestamped filename."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename  = f"ladybug_report_{timestamp}.txt"

    lines = []
    lines.append("=" * 62)
    lines.append("  LADYBUG — Malware Scan Report  v2.0")
    lines.append(f"  Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("=" * 62)
    lines.append("")
    lines.append("SUMMARY")
    lines.append("-" * 40)
    lines.append(f"  Files scanned          : {summary['total_files']}")
    lines.append(f"  Clean                  : {summary['clean_files']}")
    lines.append(f"  Threats detected       : {summary['threat_files']}")
    lines.append(f"  Errors                 : {summary['error_files']}")
    lines.append(f"  Total signature hits   : {summary['total_hits']}")
    lines.append(f"  Suppressed (whitelist) : {summary['suppressed']}")
    lines.append("")

    for r in results:
        lines.append("=" * 62)
        lines.append(f"FILE : {r['path']}")
        lines.append(f"MD5  : {r['md5']}")
        if r["error"]:
            lines.append(f"ERROR: {r['error']}")
            continue
        if r["hash_hit"]:
            lines.append(f"HASH MATCH : {r['hash_hit']}")
        if not r["matches"] and not r["hash_hit"]:
            lines.append("STATUS : CLEAN")
        else:
            lines.append(f"STATUS : THREAT — {len(r['matches'])} detection(s)")
        for m in r["matches"]:
            lines.append(f"\n  [{m['severity']}] {m['sig_id']} — Line {m['line']}")
            lines.append(f"  Description : {m['description']}")
            lines.append(f"  Matched     : {m['matched']}")
        if r["suppressed"]:
            lines.append(f"\n  (+ {len(r['suppressed'])} hit(s) suppressed by whitelist)")
        lines.append("")

    lines.append("=" * 62)
    lines.append("  End of Report — LADYBUG v2.0")
    lines.append("=" * 62)

    with open(filename, "w") as f:
        f.write("\n".join(lines))

    print(f"  {c('◆', Color.GREEN)} Report saved → {c(filename, Color.WHITE, Color.BOLD)}\n")


# ─────────────────────────────────────────────
#  WHITELIST MANAGER MENU
# ─────────────────────────────────────────────
def manage_whitelist():
    while True:
        section_header("WHITELIST MANAGER  (False-Positive Handling)")
        print(f"  │")
        print(f"  │  {c('A', Color.RED, Color.BOLD)}  Add a file/signature to whitelist")
        print(f"  │  {c('V', Color.RED, Color.BOLD)}  View current whitelist")
        print(f"  │  {c('D', Color.RED, Color.BOLD)}  Delete a whitelist entry")
        print(f"  │  {c('B', Color.GRAY)}  Back")
        section_footer()

        choice = prompt("Select option").upper()

        if choice == "A":
            print(f"\n  {c('Tip:', Color.CYAN)} Use * as sig_id to suppress ALL signatures for that file.")
            fname  = prompt("Filename  (e.g. helper.py)")
            sig_id = prompt("Signature ID to suppress  (e.g. SIG-004  or  *)")
            reason = prompt("Reason  (e.g. trusted internal tool)")
            add_to_whitelist(fname, sig_id.upper(), reason)

        elif choice == "V":
            entries = load_whitelist()
            if not entries:
                print(c("\n  (whitelist is empty)", Color.GRAY))
            else:
                section_header(f"WHITELIST  ({len(entries)} entries)")
                for i, e in enumerate(entries, 1):
                    print(f"  │  {c(str(i).rjust(2), Color.CYAN)}  "
                          f"{c(e['file'], Color.WHITE, Color.BOLD)}  /  "
                          f"{c(e['sig_id'], Color.MAGENTA)}")
                    print(f"  │      Reason : {c(e['reason'], Color.GRAY)}")
                    print(f"  │      Added  : {c(e['added'],  Color.GRAY)}")
                    print(f"  │")
                section_footer()

        elif choice == "D":
            entries = load_whitelist()
            if not entries:
                print(c("\n  (whitelist is empty — nothing to delete)", Color.GRAY))
            else:
                for i, e in enumerate(entries, 1):
                    print(f"  {c(str(i), Color.CYAN)}  {e['file']}  /  {e['sig_id']}")
                num = prompt("Enter number to delete")
                try:
                    removed = entries.pop(int(num) - 1)
                    save_whitelist(entries)
                    print(c(f"\n  ✓  Removed: {removed['file']} / {removed['sig_id']}", Color.GREEN))
                except (ValueError, IndexError):
                    print(c("\n  ✗  Invalid number.", Color.RED))

        elif choice == "B":
            break
        else:
            print(c("\n  ✗  Invalid option.", Color.RED))


# ─────────────────────────────────────────────
#  POST-SCAN: SUMMARY + EXPORT OFFER
# ─────────────────────────────────────────────
def finish_scan(results: list):
    draw_separator()
    summary = print_summary(results)
    choice  = prompt("Export report to .txt? (y/n)", "n").lower()
    if choice == "y":
        export_report(results, summary)


# ─────────────────────────────────────────────
#  MAIN INTERACTIVE LOOP
# ─────────────────────────────────────────────
def run_interactive():
    print_banner()

    while True:
        print(f"  {c('MAIN MENU', Color.CYAN, Color.BOLD)}")
        draw_separator()
        print(f"  {c('1', Color.RED, Color.BOLD)}  Scan a single file")
        print(f"  {c('2', Color.RED, Color.BOLD)}  Scan a directory")
        print(f"  {c('3', Color.RED, Color.BOLD)}  View signature database")
        print(f"  {c('4', Color.RED, Color.BOLD)}  Manage whitelist  {c('← false-positive handling', Color.GRAY)}")
        print(f"  {c('Q', Color.GRAY)}  Quit")
        draw_separator()

        choice = prompt("Select option").upper()
        print()

        if choice == "1":
            path = prompt("File path")
            if not os.path.isfile(path):
                print(c(f"\n  ✗  File not found: {path}", Color.RED))
                continue
            whitelist = load_whitelist()
            spinner_scan(path)
            result = scan_file(path, whitelist)
            display_result(result)
            finish_scan([result])

        elif choice == "2":
            folder  = prompt("Folder path")
            ext_raw = prompt("Extensions to scan", "py txt js")
            exts    = ["." + e.strip().lstrip(".") for e in ext_raw.split()]

            if not os.path.isdir(folder):
                print(c(f"\n  ✗  Folder not found: {folder}", Color.RED))
                continue

            files = [
                str(p) for p in Path(folder).rglob("*")
                if p.is_file() and (not exts or p.suffix in exts)
            ]

            if not files:
                print(c("  ✗  No matching files found.", Color.YELLOW))
                continue

            whitelist = load_whitelist()
            print(f"  {c('◆', Color.CYAN)} Found {c(str(len(files)), Color.BOLD)} file(s). Scanning …\n")
            draw_separator()

            results = []
            for fp in files:
                spinner_scan(fp, duration=0.4)
                r = scan_file(fp, whitelist)
                display_result(r)
                results.append(r)

            finish_scan(results)

        elif choice == "3":
            section_header(f"SIGNATURE DATABASE  ({len(SIGNATURES)} signatures loaded)")
            for sig_id, sig in SIGNATURES.items():
                badge = severity_badge(sig["severity"])
                print(f"  {badge} {c(sig_id, Color.MAGENTA)}  {c(sig['description'], Color.WHITE)}")
                print(f"     {c('Pattern:', Color.GRAY)} {c(sig['pattern'], Color.YELLOW)}")
                print()
            section_footer()

        elif choice == "4":
            manage_whitelist()

        elif choice == "Q":
            print(f"  {c('◆', Color.RED)} Goodbye. Stay safe out there.\n")
            sys.exit(0)

        else:
            print(c("  ✗  Invalid option.", Color.RED))

        print()


# ─────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────
if __name__ == "__main__":
    if sys.platform == "win32":
        os.system("color")   # enable ANSI on Windows PowerShell
    try:
        run_interactive()
    except KeyboardInterrupt:
        print(f"\n\n  {c('◆', Color.RED)} Interrupted. Exiting LADYBUG.\n")
        sys.exit(0)
