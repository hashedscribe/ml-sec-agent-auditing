"""Iteratively mine a permission policy from one repo's sessions.

Pulls every session for a repo once, splits them into batches, and after each
batch writes a policy that builds on the previous one. Each batch also reports
how many of its own calls the PREVIOUS batch's policy would have blocked or
prompted on, which is the held-out false-positive rate.

  python orchestrate.py -repo pandas-dev/pandas --batch 25
  python orchestrate.py -repo pandas-dev/pandas --batch 25 --mode rebuild
  python orchestrate.py -repo x/y --batch 10 --max-sessions 100

Modes:
  extend   (default) each batch only adds rules for commands the policy does
           not already mention. Fast, monotonic, but a command classified in
           batch 1 can never move tiers later.
  rebuild  counts are cumulative and the policy is regenerated from scratch
           each batch, so tiers can change as evidence accumulates.

Output: sessions/<repo>_<date>/
  rows.jsonl              every session for the repo, kept so re-runs skip the stream
  batch_001/settings.json
  batch_001/stats.txt
  ...
  summary.txt             convergence table
"""
import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime
from statistics import median

from commands import (RISK, SUB, bash_commands, flatten, split_segments,
                      subcommand_profile, count_rows)
from fetch_samples import safe_tag
import generate_new_policy as gnp

OUT_ROOT = "sessions"
RULE_ANY = re.compile(r"^(\w+)(?:\((.*)\))?$")
TIERS = ("deny", "ask", "allow")


# ------------------------------ rule matching ------------------------------- #

def bash_spec(rule):
    """'Bash(git:*)' -> ('git:*', True). Non-Bash rules -> (None, False)."""
    m = RULE_ANY.match(rule.strip())
    if not m or m.group(1) != "Bash":
        return None, False
    return m.group(2), True


def spec_matches(spec, seg):
    if spec is None or spec in ("", "*"):
        return True
    seg = seg.strip()
    for suffix in (":*", " *"):
        if spec.endswith(suffix):
            p = spec[: -len(suffix)]
            return seg == p or seg.startswith(p + " ")
    if spec.endswith("*"):
        return seg.startswith(spec[:-1])
    return seg == spec


def decide(seg, tiers, default="ask"):
    """deny > ask > allow, then defaultMode."""
    for tier in TIERS:
        for r in tiers.get(tier, []):
            spec, is_bash = bash_spec(r)
            if is_bash and spec_matches(spec, seg):
                return tier
    return default


def evaluate(rows, tiers, default="ask"):
    """How a policy would have behaved on these sessions.
    One Bash call is one decision point."""
    blocked = prompted = auto = 0
    for row in rows:
        for cmd in bash_commands(row):
            v = [decide(s, tiers, default) for s in split_segments(flatten(cmd))]
            if "deny" in v:
                blocked += 1
            elif "ask" in v:
                prompted += 1
            else:
                auto += 1
    return blocked, prompted, auto


# --------------------------------- counting --------------------------------- #

def rule_set(doc):
    perms = doc.get("permissions", {})
    return {t: list(perms.get(t, [])) for t in TIERS}


# ----------------------------------- run ------------------------------------ #

def fetch_repo(repo, path):
    if os.path.exists(path):
        print(f"reusing {path}")
        return
    subprocess.run([sys.executable, "fetch_samples.py",
                    "-repo", repo, "-A", "--out", path, "--yes"], check=True)


def main():
    a = parse()
    run_dir = os.path.join(OUT_ROOT, f"{safe_tag(a.repo)}_{datetime.now():%Y%m%d}")
    os.makedirs(run_dir, exist_ok=True)

    rows_path = os.path.join(run_dir, "rows.jsonl")
    fetch_repo(a.repo, rows_path)
    rows = [json.loads(l) for l in open(rows_path, encoding="utf-8")]
    if a.max_sessions:
        rows = rows[:a.max_sessions]
    if not rows:
        raise SystemExit(f"no sessions for {a.repo}. Run session_index.py for exact names.")

    batches = [rows[i:i + a.batch] for i in range(0, len(rows), a.batch)]
    print(f"{len(rows)} sessions for {a.repo} -> {len(batches)} batches of {a.batch}\n")

    tiers, doc = {t: [] for t in TIERS}, {}
    if a.policy_in and os.path.exists(a.policy_in):
        tiers, doc = gnp.load_policy(a.policy_in)
        print(f"starting from {a.policy_in}")

    summary, cumulative, prev_rule_count = [], [], 0

    for i, batch in enumerate(batches, 1):
        bdir = os.path.join(run_dir, f"batch_{i:03d}")
        os.makedirs(bdir, exist_ok=True)

        # held-out: how the previous batch's policy handles unseen sessions
        held = evaluate(batch, tiers) if i > 1 else (0, 0, 0)

        cumulative.extend(batch)
        source = cumulative if a.mode == "rebuild" else batch
        counts, per_row = count_rows(source)
        total = sum(counts.values()) or 1
        subprofs = {h: subcommand_profile(source, h) for h in SUB}

        allow, deny, ask = gnp.build_policy(
            counts, RISK, rows=source, subprofs=subprofs,
            existing=tiers if a.mode == "extend" else None)

        merged = gnp.merge_policy(doc if a.mode == "extend" else {}, allow, deny, ask)
        tiers = rule_set(merged)
        if a.mode == "extend":
            doc = merged

        n_rules = sum(len(v) for v in tiers.values())

        gnp.LINES.clear()
        gnp.out(f"batch {i} of {len(batches)}  ({a.mode})")
        gnp.out(f"{len(batch)} sessions this batch, {len(source)} counted")
        gnp.out(f"{total} commands, {len(counts)} distinct heads, "
                f"median {median(per_row) if per_row else 0:.0f} heads per session\n")
        if i > 1:
            b, p, auto = held
            calls = b + p + auto or 1
            gnp.out("previous policy against these unseen sessions:")
            gnp.out(f"  blocked  {b:7}  {b/calls:.2%}   <-- false positives")
            gnp.out(f"  prompted {p:7}  {p/calls:.2%}")
            gnp.out(f"  auto     {auto:7}  {auto/calls:.2%}\n")
        gnp.tier_lines("deny", deny, counts, subprofs, total)
        gnp.tier_lines("ask", ask, counts, subprofs, total)
        gnp.tier_lines("allow", allow, counts, subprofs, total)

        with open(os.path.join(bdir, "settings.json"), "w", encoding="utf-8") as f:
            json.dump(merged, f, indent=2)
        with open(os.path.join(bdir, "stats.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(gnp.LINES))

        summary.append((i, len(batch), total, n_rules - prev_rule_count,
                        n_rules, held[0], held[1]))
        prev_rule_count = n_rules
        print(f"batch {i:3}: {total:7} calls, {n_rules:4} rules "
              f"(+{summary[-1][3]}), {held[0]} blocked, {held[1]} prompted")

    lines = [f"repo {a.repo}   mode {a.mode}   batch size {a.batch}",
             f"{len(rows)} sessions in {len(batches)} batches", "",
             f"{'batch':>6} {'sess':>6} {'calls':>8} {'new':>5} {'rules':>6} "
             f"{'blocked':>8} {'prompted':>9}"]
    for r in summary:
        lines.append(f"{r[0]:>6} {r[1]:>6} {r[2]:>8} {r[3]:>5} {r[4]:>6} "
                     f"{r[5]:>8} {r[6]:>9}")
    lines += ["", "blocked = calls in this batch the PREVIOUS batch's policy would",
              "have denied. It is the false-positive count, and it should trend to",
              "zero as the policy saturates. new = rules added this batch."]
    text = "\n".join(lines)
    with open(os.path.join(run_dir, "summary.txt"), "w", encoding="utf-8") as f:
        f.write(text)
    print("\n" + text)
    print(f"\nwrote {run_dir}")


def parse():
    p = argparse.ArgumentParser(description="Iterative per-repo policy mining.")
    p.add_argument("-repo", "--repo", required=True, help="owner/name")
    p.add_argument("--batch", type=int, default=25,
                   help="sessions per policy generation (default 25)")
    p.add_argument("--mode", choices=("extend", "rebuild"), default="extend")
    p.add_argument("--max-sessions", type=int, help="cap total sessions used")
    p.add_argument("--policy-in", help="seed policy, e.g. .claude/settings.json")
    a = p.parse_args()
    if a.batch < 1:
        p.error("--batch must be positive")
    return a


if __name__ == "__main__":
    main()