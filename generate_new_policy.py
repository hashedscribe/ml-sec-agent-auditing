"""Mine a permission policy from a sample of Open-SWE-Traces."""

import glob
import json
import os
import re
import subprocess
import sys
import random
from datetime import datetime

from commands import *                     # extraction + RISK + THRESH + median
from fetch_samples import CONFIG, SPLIT

SAMPLE_N = 10000
SEED = random.randrange(1_000_000)

SAMPLE_PATH = "samples/_run.jsonl"
OUT_DIR = "output"
POLICY_IN = ".claude/settings.json"

RULE = re.compile(r"^Bash\((.+?)(?::\*|\s*\*)?\)$")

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
    return f"{CONFIG}_{datetime.now():%Y%m%d-%H%M}_{SPLIT}_n{n}_rand{seed}"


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
    perms["defaultMode"] = "ask"
    return res


RANK = {"deny": 0, "ask": 1, "allow": 2}


def apply_substitutes(allow, ask, deny, counts):
    """Make the policy consistent with ALIAS and SUBS.

    1. every alias spelling inherits its canonical head's tier
    2. lateral pairs keep one gate: the less-used side is denied
    3. a safer substitute is at least as reachable as its original
    """
    lists = {"allow": allow, "ask": ask, "deny": deny}

    def tier_of(c):
        for t in ("deny", "ask", "allow"):
            if c in lists[t]:
                return t
        return None

    def move(c, t):
        for lst in lists.values():
            while c in lst:
                lst.remove(c)
        lists[t].append(c)

    for alt, canon in ALIAS.items():
        t = tier_of(canon)
        if t:
            move(alt, t)
        for tname, lst in list(lists.items()):
            for r in list(lst):
                if r.startswith(canon + " "):
                    mirror = alt + r[len(canon):]
                    if tier_of(mirror) is None:
                        lists[tname].append(mirror)

    for cmd, s in SUBS.items():
        if s.get("kind") != "lateral":
            continue
        use = s["use"]
        if tier_of(cmd) in ("allow", "ask") and tier_of(use) in ("allow", "ask"):
            move(cmd if counts.get(cmd, 0) <= counts.get(use, 0) else use, "deny")

    for cmd, s in SUBS.items():
        if s.get("kind") != "safer":
            continue
        use, a, b = s["use"], tier_of(cmd), tier_of(s["use"])
        if a and b and RANK[b] < RANK[a]:
            move(use, a)

    return apply_substitutes(allow, ask, deny, counts)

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
                  if cat in GATED and c not in observed and c not in covered)
    ask = sorted(c for c, cat in known.items()
                 if cat in GATED and c in observed and c not in covered)
    allow = [c for c, _ in sorted(
        ((c, counts.get(c, 0)) for c, cat in known.items()
         if cat not in GATED and c not in covered),
        key=lambda p: (-p[1], p[0]))]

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
    
    out("equivalence classes (least capable first):")
    for name, members in EQUIV.items():
        seen = [(m, counts.get(m, 0)) for m in members]
        used = ", ".join(f"{m}({n})" for m, n in seen if n) or "none"
        free = ", ".join(m for m, n in seen if not n) or "none"
        out(f"  {name:12} used: {used:44} unused: {free}")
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