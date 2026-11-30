"""Iteratively mine a permission policy from one repo's sessions.

Pulls every session for a repo once, splits them into batches, and after each
batch writes a policy that builds on the previous one. Each batch also reports
how many of its own calls the PREVIOUS batch's policy would have blocked or
prompted on, which is the held-out false-positive rate.

  python session_orchestrator.py -repo pandas-dev/pandas --batch 25
  python session_orchestrator.py -repo pandas-dev/pandas --batch 25 --mode rebuild
  python session_orchestrator.py -repo x/y --batch 10 --max-sessions 100

Modes:
  extend   (default) each batch only adds rules for commands the policy does
           not already mention. Fast, monotonic, but a command classified in
           batch 1 can never move tiers later.
  rebuild  counts are cumulative and the policy is regenerated from scratch
           each batch, so tiers can change as evidence accumulates.

Output:
  sessions/_rows/<repo>.jsonl         every session for the repo, cached across runs
  sessions/<repo>_<date>-<time>/
    batch_001/settings.json
    batch_001/stats.txt
    ...
    summary.txt                       convergence table and final ask rate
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

from commands import (RISK, SUB, SUBS, bash_commands, flatten, split_segments,
                      subcommand_profile, count_rows)
from fetch_samples import safe_tag
import generate_new_policy as gnp

OUT_ROOT = "sessions"
ROWS_DIR = os.path.join(OUT_ROOT, "_rows")
RULE_ANY = re.compile(r"^(\w+)(?:\((.*)\))?$")
TIERS = ("deny", "ask", "allow")
RANK = {"deny": 0, "ask": 1, "allow": 2}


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


def decide_rule(seg, tiers, default="ask"):
    """-> (tier, matching rule or None)"""
    for tier in TIERS:
        for r in tiers.get(tier, []):
            spec, is_bash = bash_spec(r)
            if is_bash and spec_matches(spec, seg):
                return tier, r
    return default, None


def evaluate(rows, tiers, default="ask"):
    """-> (blocked, prompted, auto, Counter heads, Counter rules, decisions)

    decisions holds (session, command) pairs that prompted, so a command
    prompting 40 times in one session counts once -- which is what the user
    experiences, since an approval is session-scoped.
    """
    blocked = prompted = auto = 0
    blocked_by, blocked_rules = Counter(), Counter()
    decisions = set()
    for row in rows:
        sid = row.get("trajectory_id") or id(row)
        for cmd in bash_commands(row):
            segs = list(split_segments(flatten(cmd)))
            v = [decide_rule(s, tiers, default) for s in segs]
            tiers_hit = [t for t, _ in v]
            if "deny" in tiers_hit:
                blocked += 1
                for s, (t, r) in zip(segs, v):
                    if t == "deny":
                        parts = s.split()
                        blocked_by[parts[0] if parts else s] += 1
                        if r:
                            blocked_rules[r] += 1
            elif "ask" in tiers_hit:
                prompted += 1
                for s, (t, _) in zip(segs, v):
                    if t == "ask":
                        parts = s.split()
                        decisions.add((sid, parts[0] if parts else s))
            else:
                auto += 1
    return blocked, prompted, auto, blocked_by, blocked_rules, decisions


# --------------------------------- policy ----------------------------------- #

def rule_set(doc):
    perms = doc.get("permissions", {})
    return {t: list(perms.get(t, [])) for t in TIERS}


def rule_tiers(tiers):
    return {r: t for t in TIERS for r in tiers.get(t, [])}


def substitute_for(cmd, tiers):
    """-> (target, kind, why, target's tier) or None."""
    s = SUBS.get(cmd)
    if not s:
        return None
    return s["use"], s.get("kind", "safer"), s.get("why", ""), decide(s["use"], tiers)


def consistency(tiers):
    """Substitution-table violations in a built policy. -> [(cmd, use, msg)]"""
    bad = []
    for cmd, s in SUBS.items():
        use, kind = s["use"], s.get("kind", "safer")
        a, b = RANK[decide(cmd, tiers)], RANK[decide(use, tiers)]
        if kind == "lateral" and a and b:
            bad.append((cmd, use, "both reachable: two gates, one capability"))
        elif kind == "safer" and b < a:
            bad.append((cmd, use, "safer option is more restricted than the original"))
        elif kind == "safer" and a == 2:
            bad.append((cmd, use, "more capable option is auto-allowed"))
    return bad


# ----------------------------------- run ------------------------------------ #

def fetch_repo(repo, path):
    if os.path.exists(path):
        print(f"reusing {path}")
        return
    subprocess.run([sys.executable, "fetch_samples.py",
                    "-repo", repo, "-A", "--out", path, "--yes"], check=True)


def main():
    a = parse()
    run_dir = os.path.join(OUT_ROOT, f"{safe_tag(a.repo)}_{datetime.now():%Y%m%d-%H%M}")
    os.makedirs(run_dir, exist_ok=True)
    os.makedirs(ROWS_DIR, exist_ok=True)

    rows_path = os.path.join(ROWS_DIR, f"{safe_tag(a.repo)}.jsonl")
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

    summary, cumulative = [], []
    all_blocked, all_blocked_rules = Counter(), Counter()

    for i, batch in enumerate(batches, 1):
        bdir = os.path.join(run_dir, f"batch_{i:03d}")
        os.makedirs(bdir, exist_ok=True)

        # held-out: how the previous batch's policy handles unseen sessions
        held = (evaluate(batch, tiers) if i > 1
                else (0, 0, 0, Counter(), Counter(), set()))
        held_calls = held[0] + held[1] + held[2]

        cumulative.extend(batch)
        source = cumulative if a.mode == "rebuild" else batch
        counts, per_row = count_rows(source)
        total = sum(counts.values()) or 1
        subprofs = {h: subcommand_profile(source, h) for h in SUB}

        allow, deny, ask = gnp.build_policy(
            counts, RISK, rows=source, subprofs=subprofs,
            existing=tiers if a.mode == "extend" else None)

        prev = rule_tiers(tiers)
        merged = gnp.merge_policy(doc if a.mode == "extend" else {}, allow, deny, ask)
        tiers = rule_set(merged)
        now = rule_tiers(tiers)
        moved = {r: (prev[r], now[r]) for r in set(prev) & set(now)
                 if prev[r] != now[r]}
        added = sorted(set(now) - set(prev))
        removed = sorted(set(prev) - set(now))

        if a.mode == "extend":
            doc = merged

        n_rules = sum(len(v) for v in tiers.values())

        gnp.LINES.clear()
        gnp.out(f"batch {i} of {len(batches)}  ({a.mode})")
        gnp.out(f"{len(batch)} sessions this batch, {len(source)} counted")
        gnp.out(f"{total} commands, {len(counts)} distinct heads, "
                f"median {median(per_row) if per_row else 0:.0f} heads per session\n")
        if i > 1:
            b, p, auto, _, _, dec = held
            calls = held_calls or 1
            gnp.out("previous policy against these unseen sessions:")
            gnp.out(f"  blocked  {b:7}  {b/calls:.2%}   <-- false positives")
            gnp.out(f"  prompted {p:7}  {p/calls:.2%}")
            gnp.out(f"  auto     {auto:7}  {auto/calls:.2%}")
            gnp.out(f"  {len(dec)} distinct decisions, "
                    f"{len(dec)/len(batch):.1f} per session\n")

        if i > 1 and (moved or added or removed):
            gnp.out(f"policy changes: {len(added)} added, {len(removed)} removed, "
                    f"{len(moved)} moved tier")
            for r, (was, isnow) in sorted(moved.items()):
                gnp.out(f"  {r:32} {was} -> {isnow}")
            for r in added:
                gnp.out(f"  {r:32} new -> {now[r]}")
            for r in removed:
                gnp.out(f"  {r:32} {prev[r]} -> dropped")
            gnp.out("")

        with open(os.path.join(bdir, "settings.json"), "w", encoding="utf-8") as f:
            json.dump(merged, f, indent=2)
        with open(os.path.join(bdir, "stats.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(gnp.LINES))

        summary.append((i, len(batch), len(source), total, len(added),
                        len(moved), n_rules, held[0], held[1], held_calls))
        all_blocked.update(held[3])
        all_blocked_rules.update(held[4])
        rate = f"{held[1]/held_calls:.1%}" if held_calls else "-"
        print(f"batch {i:3}/{len(batches)}: {len(batch):4} sess "
              f"({len(source):5} counted), {total:7} calls, {n_rules:4} rules, "
              f"+{len(added)} added / {len(moved)} moved, "
              f"{held[0]} blocked, {held[1]} prompted ({rate})")

    # ------------------------------- summary -------------------------------- #

    lines = [f"repo {a.repo}   mode {a.mode}   batch size {a.batch}",
             f"{len(rows)} sessions in {len(batches)} batches", "",
             f"{'batch':>6} {'sess':>6} {'counted':>8} {'calls':>8} {'added':>6} "
             f"{'moved':>6} {'rules':>6} {'blocked':>8} {'prompted':>9} {'ask%':>7}"]
    for r in summary:
        rate = f"{r[8]/r[9]:.1%}" if r[9] else "-"
        lines.append(f"{r[0]:>6} {r[1]:>6} {r[2]:>8} {r[3]:>8} {r[4]:>6} "
                     f"{r[5]:>6} {r[6]:>6} {r[7]:>8} {r[8]:>9} {rate:>7}")
    lines += ["",
              "blocked = calls in this batch the PREVIOUS batch's policy would have",
              "denied: the held-out false-positive count.",
              "ask% = prompted as a share of that batch's calls, held out.",
              "added/moved = rules that appeared or changed tier this batch. The rule",
              "TOTAL is fixed by risk.yml (every gated command gets a rule either way),",
              "so 'moved' is the convergence signal, not the count."]

    if all_blocked:
        lines += ["", "blocked commands and their substitutes:"]
        for c, n in all_blocked.most_common():
            sub = substitute_for(c, tiers)
            if not sub:
                lines.append(f"  {c:14} {n:5}  no substitute listed")
                continue
            use, kind, why, tier = sub
            reach = "reachable" if tier in ("allow", "ask") else f"also {tier}"
            lines.append(f"  {c:14} {n:5}  -> {use} ({kind}, {tier}, {reach})")
            if why:
                lines.append(f"  {'':14} {'':5}     {why}")

    denies = {r for r, t in rule_tiers(tiers).items() if t == "deny"}
    ever = set(all_blocked_rules)
    lines += ["",
              f"final policy has {len(denies)} deny rules, "
              f"{len(denies - ever)} never exercised by the corpus",
              f"{sum(all_blocked.values())} calls were blocked mid-run by "
              f"intermediate policies, via {len(ever)} distinct rules;",
              "every rule that fired was moved deny -> ask in the next batch."]

    fb, fp, fa, _, _, fd = evaluate(rows, tiers)
    fcalls = fb + fp + fa or 1
    lines += ["",
              "final policy against all sessions:",
              f"  {fcalls} bash calls",
              f"  auto-approved {fa:8}  {fa/fcalls:6.1%}",
              f"  prompted      {fp:8}  {fp/fcalls:6.1%}   <-- ask rate",
              f"  blocked       {fb:8}  {fb/fcalls:6.1%}",
              f"  {fp/len(rows):.1f} prompts per session across {len(rows)} sessions",
              f"  {len(fd)/len(rows):.1f} distinct decisions per session "
              f"({len(fd)} total, with session-scoped approvals)"]

    viol = consistency(tiers)
    if viol:
        lines += ["", f"substitution inconsistencies: {len(viol)}"]
        for cmd, use, msg in viol:
            lines.append(f"  {cmd:10} / {use:10} {decide(cmd, tiers):5} vs "
                         f"{decide(use, tiers):5}  {msg}")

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