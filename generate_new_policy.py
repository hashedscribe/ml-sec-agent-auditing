"""Mine a permission policy from a sample of Open-SWE-Traces."""

import glob
import json
import os
import re
import subprocess
import sys
import random
from datetime import datetime

from commands import *                      # extraction + RISK + THRESH + median
from fetch_samples import CONFIG, SPLIT

SAMPLE_N = 10000
SEED = random.randrange(1_000_000)

SAMPLE_PATH = "samples/_run.jsonl"
OUT_DIR = "output"
POLICY_IN = ".claude/settings.json"

DENY_CATS = {"network", "install", "privilege", "destructive", "shell_meta"}
RULE = re.compile(r"^Bash\((.+?)(?::\*|\s*\*)?\)$")

SUB = {
    "git": {
        "read":   ["status", "diff", "log", "show", "blame", "ls-files",
                   "rev-parse", "describe", "cat-file", "branch"],
        "write":  ["add", "commit", "checkout", "stash", "apply", "restore",
                   "reset", "clean", "merge", "rebase", "cherry-pick", "mv", "rm"],
        "danger": ["push", "config", "remote", "filter-branch", "gc", "reflog"],
    },
    "pip": {
        "read":   ["show", "list", "freeze", "check"],
        "write":  ["install", "uninstall", "download"],
        "danger": [],
    },
}

LINES = []


def out(s=""):
    print(s)
    LINES.append(str(s))


# ------------------------------- run plumbing ------------------------------- #

def fetch_samples(n=SAMPLE_N, seed=SEED, path=SAMPLE_PATH):
    subprocess.run([sys.executable, "fetch_samples.py",
                    "-count", str(n), "-R",
                    "--seed", str(seed),
                    "--buffer-size", str(max(2 * n, 20000)),
                    "--out", path, "--yes"], check=True)
    return path


def run_tag(n=SAMPLE_N, seed=SEED):
    return f"{CONFIG}_{SPLIT}_n{n}_rand{seed}_{datetime.now():%Y%m%d-%H%M}"


def clear_samples(dirname="samples"):
    for f in glob.glob(os.path.join(dirname, "*.jsonl")):
        os.remove(f)


# --------------------------------- policy ---------------------------------- #

def rule_command(rule):
    """'Bash(git push:*)' -> 'git'. None for non-Bash or unparseable."""
    m = RULE.match(rule.strip())
    if not m:
        return None
    return m.group(1).split()[0] if m.group(1).split() else None


def load_policy(path):
    try:
        doc = json.load(open(path, encoding="utf-8"))
    except FileNotFoundError:
        doc = {}
    perms = doc.get("permissions", {})
    return {t: list(perms.get(t, [])) for t in ("deny", "ask", "allow")}, doc


def merge_policy(doc, allow, deny, ask):
    res = json.loads(json.dumps(doc)) if doc else {
        "$schema": "https://json.schemastore.org/claude-code-settings.json"}
    perms = res.setdefault("permissions", {})
    for tier, cmds in (("deny", deny), ("ask", ask), ("allow", allow)):
        have = perms.setdefault(tier, [])
        for c in cmds:
            rule = f"Bash({c}:*)"
            if rule not in have:
                have.append(rule)
    perms.setdefault("defaultMode", "ask")
    return res


def build_policy(counts, risk, rows=None, top_n=25, existing=None, subprofs=None):
    prof = sorted_commands(counts, risk)
    known = {c: cat for cat, d in prof.items() for c in d}
    observed = {c for d in prof.values() for c, n in d.items() if n}

    covered = set()
    for rules in (existing or {}).values():
        for r in rules:
            c = rule_command(r)
            if c:
                covered.add(c)

    deny = sorted(c for c, cat in known.items()
                  if cat in DENY_CATS and c not in observed and c not in covered)
    ask = sorted(c for c, cat in known.items()
                 if cat in DENY_CATS and c in observed and c not in covered)
    allow = [h for h, _ in counts.most_common()
             if h in known and h not in covered
             and known[h] not in DENY_CATS][:top_n]

    if rows is not None:
        for head, spec in SUB.items():
            if counts.get(head, 0) == 0 or head in covered:
                continue
            p = (subprofs or {}).get(head) or subcommand_profile(rows, head)
            allow = [c for c in allow if c != head]
            ask = [c for c in ask if c != head]
            deny = [c for c in deny if c != head]
            for tier, subs in spec.items():
                for s in subs:
                    rule = f"{head} {s}"
                    if p.get(s, 0) < 1:
                        deny.append(rule)
                    elif tier == "read":
                        allow.append(rule)
                    else:
                        ask.append(rule)
    return allow, deny, ask


# --------------------------------- display --------------------------------- #

def coverage(counts, thresh=THRESH):
    total = sum(counts.values())
    run = 0
    for i, (_, n) in enumerate(counts.most_common(), 1):
        run += n
        if run / total >= thresh:
            return i
    return len(counts)


def call_count(name, counts, subprofs):
    if " " in name:
        head, sub = name.split(" ", 1)
        return subprofs.get(head, {}).get(sub, 0)
    return counts.get(name, 0)


def tier_lines(name, cmds, counts, subprofs, total):
    out(f"{name} ({len(cmds)})")
    for c in sorted(cmds, key=lambda x: -call_count(x, counts, subprofs)):
        n = call_count(c, counts, subprofs)
        out(f"  {c:28} {n:7}  {f'{n/total:.2%}' if n else '-'}")
    sub = sum(call_count(c, counts, subprofs) for c in cmds)
    out(f"  {'TOTAL':28} {sub:7}  {sub/total:.1%} of all calls\n")


# ----------------------------------- main ---------------------------------- #

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    tag = run_tag()
    sample_path = fetch_samples()

    counts, per_row, rows = get_command_count(sample_path)
    total = sum(counts.values())
    subprofs = {h: subcommand_profile(rows, h) for h in SUB}

    out(f"run {tag}")
    out(f"{len(rows)} sessions, {total} commands, {len(counts)} distinct heads")
    out(f"median distinct heads per session: {median(per_row):.0f}\n")

    out("coverage:")
    for t in (0.50, 0.75, 0.90, 0.95, 0.99):
        out(f"  {t:.0%} of calls: {coverage(counts, t):4} of {len(counts)} heads")
    out("")

    out("top heads:")
    for h, n in counts.most_common(20):
        out(f"  {h:28} {n:7}  {n/total:.2%}")
    out("")

    unknown = non_sorted_commands(counts, RISK)
    junk = sum(1 for n in unknown.values() if n <= 2)
    uk = sum(unknown.values())
    out(f"unclassified: {len(unknown)} heads, {junk} seen <=2 times "
        f"({uk} calls, {uk/total:.1%})")
    for h, n in sorted(unknown.items(), key=lambda p: -p[1]):
        if n >= 20:
            out(f"  {h:28} {n:7}")
    out("")

    tiers, doc = load_policy(POLICY_IN)
    allow, deny, ask = build_policy(counts, RISK, rows=rows,
                                    existing=tiers, subprofs=subprofs)

    tier_lines("deny", deny, counts, subprofs, total)
    tier_lines("ask", ask, counts, subprofs, total)
    tier_lines("allow", allow, counts, subprofs, total)

    run_dir = os.path.join(OUT_DIR, tag)
    os.makedirs(run_dir, exist_ok=True)

    policy_out = os.path.join(run_dir, "settings.json")
    stats_out = os.path.join(run_dir, "stats.txt")

    with open(policy_out, "w", encoding="utf-8") as f:
        json.dump(merge_policy(doc, allow, deny, ask), f, indent=2)
    out(f"wrote {policy_out}")

    with open(stats_out, "w", encoding="utf-8") as f:
        f.write("\n".join(LINES))
    print(f"wrote {stats_out}")

    clear_samples()
    print("cleared samples/*.jsonl")


if __name__ == "__main__":
    main()