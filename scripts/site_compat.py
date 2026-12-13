#!/usr/bin/env python3
"""Check generated passwords against Apple's per-site password rules.

Reads passwords from stdin, one per line, and reports how many sites in
data/apple/password-rules.json accept all of them, some of them, or none.

    cargo run -q --example site_compat_gen -- 3000 | scripts/site_compat.py

Rule syntax follows Apple's password-manager-resources README. Classes:
lower, upper, digit, special (every printable ASCII character that isn't a
letter or digit, including space), ascii-printable, unicode, and custom
[...] sets. When a rule has no required or allowed clauses, any printable
ASCII character is allowed.
"""

import argparse
import json
import string
import sys
from collections import Counter
from itertools import pairwise
from pathlib import Path

DEFAULT_RULES = (
    Path(__file__).resolve().parent.parent / "data/apple/password-rules.json"
)

PRINTABLE = frozenset(chr(c) for c in range(0x20, 0x7F))
ALNUM = frozenset(string.ascii_letters + string.digits)
NAMED_CLASSES = {
    "lower": frozenset(string.ascii_lowercase),
    "upper": frozenset(string.ascii_uppercase),
    "digit": frozenset(string.digits),
    "special": PRINTABLE - ALNUM,
    "ascii-printable": PRINTABLE,
}
UNICODE = "unicode"

TOO_LONG = "too long"
TOO_SHORT = "too short"
DISALLOWED = "disallowed character"
MISSING = "missing required character"
REPEATS = "too many repeated characters"


def split_outside_brackets(text, sep):
    """Split on `sep`, ignoring separators inside a custom [...] class.

    A `]` only closes a class when the next non-space character ends the
    clause, because `]` is itself a legal class member (e.g. `[;]]`).
    """
    parts, current, in_class = [], [], False
    for i, ch in enumerate(text):
        if ch == "[" and not in_class:
            in_class = True
        elif ch == "]" and in_class:
            rest = text[i + 1 :].lstrip()
            if not rest or rest[0] in ",;":
                in_class = False
        if ch == sep and not in_class:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return parts


def parse_classes(value):
    """Return the character set for a clause value, or None for unicode."""
    chars = set()
    for item in (s.strip() for s in split_outside_brackets(value, ",")):
        if not item:
            continue
        if item == UNICODE:
            return None
        if item.startswith("[") and item.endswith("]"):
            chars |= set(item[1:-1])
        else:
            chars |= NAMED_CLASSES[item]
    return chars


def parse_rule(text):
    rule = {
        "min": 0,
        "max": None,
        "max_consecutive": None,
        "required": [],
        "allowed": set(),
        "any_char": False,
    }
    for clause in split_outside_brackets(text, ";"):
        if ":" not in clause:
            continue
        key, value = (s.strip() for s in clause.split(":", 1))
        if key == "minlength":
            rule["min"] = int(value)
        elif key == "maxlength":
            rule["max"] = int(value)
        elif key == "max-consecutive":
            rule["max_consecutive"] = int(value)
        elif key in ("required", "allowed"):
            chars = parse_classes(value)
            if chars is None:
                rule["any_char"] = True
                continue
            if key == "required":
                rule["required"].append(chars)
            rule["allowed"] |= chars
    if not rule["required"] and not rule["allowed"]:
        rule["allowed"] = set(PRINTABLE)
    return rule


def longest_run(password):
    longest = run = 1 if password else 0
    for prev, cur in pairwise(password):
        run = run + 1 if prev == cur else 1
        longest = max(longest, run)
    return longest


def failures(password, rule):
    """Return the reasons `rule` rejects `password` (empty if accepted)."""
    reasons = []
    if rule["max"] is not None and len(password) > rule["max"]:
        reasons.append(TOO_LONG)
    if len(password) < rule["min"]:
        reasons.append(TOO_SHORT)
    chars = set(password)
    if not rule["any_char"] and chars - rule["allowed"]:
        reasons.append(DISALLOWED)
    if any(not chars & required for required in rule["required"]):
        reasons.append(MISSING)
    if rule["max_consecutive"] and longest_run(password) > rule["max_consecutive"]:
        reasons.append(REPEATS)
    return reasons


def matching_domain(site, raw):
    """Return the key in `raw` whose rules apply to `site`, or None.

    A rule for `example.com` also covers every subdomain of it, unless the
    entry sets `exact-domain-match-only`. The most specific key wins.
    """
    labels = site.strip().rstrip(".").lower().split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        entry = raw.get(candidate)
        if entry is None:
            continue
        if i > 0 and entry.get("exact-domain-match-only", False):
            continue
        return candidate
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument(
        "--site",
        action="append",
        default=[],
        help="also report this site's rule and rejection rate (repeatable)",
    )
    args = parser.parse_args()

    raw = json.loads(args.rules.read_text())
    rules = {site: parse_rule(entry["password-rules"]) for site, entry in raw.items()}
    passwords = [line.rstrip("\n") for line in sys.stdin if line.strip()]
    if not passwords:
        sys.exit("site_compat: no passwords on stdin")

    reject_rate, sites_by_reason = {}, Counter()
    for site, rule in rules.items():
        rejected, reasons = 0, set()
        for password in passwords:
            found = failures(password, rule)
            if found:
                rejected += 1
                reasons.update(found)
        reject_rate[site] = rejected / len(passwords)
        sites_by_reason.update(reasons)

    always = sum(1 for r in reject_rate.values() if r == 1)
    never = sum(1 for r in reject_rate.values() if r == 0)
    print(f"passwords: {len(passwords)}  sites: {len(rules)}")
    print(f"accept all:  {never}")
    print(f"accept some: {len(rules) - always - never}")
    print(f"reject all:  {always}")
    print("\nsites rejecting at least one password, by reason:")
    for reason, count in sites_by_reason.most_common():
        print(f"  {count:4}  {reason}")

    used = sorted(set("".join(passwords)) - ALNUM)
    if used:
        print("\nsites that don't allow each symbol used:")
        counts = {
            ch: sum(
                1
                for r in rules.values()
                if not r["any_char"] and ch not in r["allowed"]
            )
            for ch in used
        }
        print(
            "  "
            + "  ".join(
                f"{ch} {n}" for ch, n in sorted(counts.items(), key=lambda kv: kv[1])
            )
        )

    for site in args.site:
        domain = matching_domain(site, raw)
        if domain is None:
            print(f"\n{site}: not in rules data")
            continue
        source = "" if domain == site else f" (rules for {domain})"
        print(f"\n{site}{source}: rejects {reject_rate[domain]:.1%}")
        print(f"  {raw[domain]['password-rules']}")


if __name__ == "__main__":
    main()
