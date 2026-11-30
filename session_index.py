"""Index Open-SWE-Traces by session and repo (streaming, no full download).

Why: fetch_samples.py takes random rows, so you cannot ask "show me every
session from repo X" or "how many repos are there". This makes one pass over
the stream (or a subset) and saves one line per session to a local file. After
that, everything runs offline.

Each line of the index has:
  row          position in the stream (stable only when not shuffled)
  instance_id  copied from the row if it has one
  repo         normalised "owner/name", or null
  repo_source  where the repo name came from ("row.repo", "metadata.repo",
               "instance_id", ...), so you can see how it was found
  repo_from_instance_id   what instance_id alone would give, to cross-check
  n_messages, n_bash
  meta         every short scalar field on the row (and on row["metadata"]),
               so any performance / outcome / model field is captured without
               knowing its name in advance
  commands     the raw Bash commands in order (skip with --no-commands)

Raw commands are stored, not heads, so you can fix the parser in commands.py
and re-analyse without streaming again.

The index goes in index/ and not samples/, because generate_new_policy.py
deletes samples/*.jsonl at the end of every run.

Usage:
  python session_index.py build --limit 2000        # try a subset first
  python session_index.py build                     # whole split (asks first)
  python session_index.py build --resume            # continue an interrupted build
  python session_index.py summary                   # repos, sources, outcome-like fields
  python session_index.py show --repo owner/name    # sessions for one repo

From other scripts:
  from session_index import sessions_by_repo
  by_repo = sessions_by_repo()          # {"owner/name": [record, ...]}
"""
import argparse
import json
import os
import time
from collections import Counter, defaultdict
from statistics import median

from fetch_samples import CONFIG, SPLIT, REPO_KEYS, get_path, open_stream, total_rows, confirm
from commands import bash_commands

INDEX_DIR = "index"
DEFAULT_BUFFER = 10_000
MAX_STR = 200          # longer strings (prompts, messages) are not copied into meta
MAX_DISTINCT = 50      # stop tracking a meta field once it has this many values


def default_path():
    return os.path.join(INDEX_DIR, f"session_index_{CONFIG}_{SPLIT}.jsonl")


# ------------------------------ repo detection ------------------------------ #
def norm_repo(r):
    r = r.strip()
    for p in ("https://github.com/", "http://github.com/", "github.com/"):
        if r.lower().startswith(p):
            r = r[len(p):]
    return r.removesuffix(".git").strip("/")


def iid_repo(iid):
    """'owner__repo-123' -> 'owner/repo'. None if it does not look like that."""
    if isinstance(iid, str) and "__" in iid:
        owner, rest = iid.split("__", 1)
        return f"{owner}/{rest.rsplit('-', 1)[0]}"
    return None


def find_repo(row, field=None):
    """Return (repo, source). source says which rule found it."""
    if field:
        v = get_path(row, field)
        return (norm_repo(v), f"field:{field}") if isinstance(v, str) and v else (None, None)
    meta = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    for label, src in (("row", row), ("metadata", meta)):
        for k in REPO_KEYS:
            v = src.get(k)
            if isinstance(v, str) and v:
                return norm_repo(v), f"{label}.{k}"
    r = iid_repo(row.get("instance_id"))
    return (r, "instance_id") if r else (None, None)


def scalars(d, prefix=""):
    """Short scalar values only. Skips messages, tools and other big fields."""
    out = {}
    for k, v in d.items():
        if v is None or isinstance(v, (bool, int, float)):
            out[prefix + k] = v
        elif isinstance(v, str) and len(v) <= MAX_STR:
            out[prefix + k] = v
    return out


def make_record(i, row, repo_field=None, keep_commands=True):
    meta = scalars(row)
    sub = row.get("metadata")
    if isinstance(sub, dict):
        meta.update(scalars(sub, "metadata."))
    repo, source = find_repo(row, repo_field)
    iid = row.get("instance_id") if isinstance(row.get("instance_id"), str) else None
    try:
        cmds, err = bash_commands(row), False
    except (KeyError, TypeError, AttributeError):
        cmds, err = [], True
    msgs = row.get("messages")
    rec = {
        "row": i,
        "instance_id": iid,
        "repo": repo,
        "repo_source": source,
        "repo_from_instance_id": iid_repo(iid),
        "n_messages": len(msgs) if isinstance(msgs, list) else None,
        "n_bash": len(cmds),
        "meta": meta,
    }
    if err:
        rec["parse_error"] = True
    if keep_commands:
        rec["commands"] = cmds
    return rec


# --------------------------------- reading ---------------------------------- #
def iter_index(path=None):
    with open(path or default_path(), encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def sessions_by_repo(path=None):
    out = defaultdict(list)
    for rec in iter_index(path):
        if rec["repo"]:
            out[rec["repo"]].append(rec)
    return dict(out)


# --------------------------------- build ------------------------------------ #
def build(args):
    path = args.out or default_path()
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    if args.resume and args.shuffle:
        raise SystemExit("--resume only works without --shuffle (row order must be stable)")

    if args.limit is None:
        n = total_rows()
        size = f"{n:,} rows" if n else "an unknown number of rows"
        if not confirm(f"build with no --limit streams the entire split ({size}).", args.yes):
            print("aborted")
            return

    ds = open_stream()
    start, mode = 0, "w"
    if args.resume and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            start = sum(1 for _ in f)
        mode = "a"
        ds = ds.skip(start)
        print(f"resuming after {start} rows")
    if args.shuffle:
        ds = ds.shuffle(seed=args.seed, buffer_size=args.buffer_size)

    t0, done = time.time(), start
    try:
        with open(path, mode, encoding="utf-8") as f:
            for row in ds:
                if args.limit is not None and done >= args.limit:
                    break
                rec = make_record(done, row, args.repo_field, not args.no_commands)
                f.write(json.dumps(rec) + "\n")
                done += 1
                if done % 500 == 0:
                    f.flush()
                if done % 1000 == 0:
                    print(f"  {done} rows, {time.time() - t0:.0f}s", flush=True)
    except KeyboardInterrupt:
        print(f"\ninterrupted at {done} rows. Re-run with --resume to continue.")

    print(f"wrote {done} rows to {path}\n")
    summarize(path)


# -------------------------------- summary ----------------------------------- #
def summarize(path=None, top=15):
    path = path or default_path()
    n = no_bash = errors = mismatch = compared = 0
    repos, sources = Counter(), Counter()
    bash_counts = []
    meta_vals = {}

    for rec in iter_index(path):
        n += 1
        if rec["repo"]:
            repos[rec["repo"]] += 1
            sources[rec["repo_source"]] += 1
            alt = rec.get("repo_from_instance_id")
            if alt and rec["repo_source"] != "instance_id":
                compared += 1
                mismatch += alt.lower() != rec["repo"].lower()
        else:
            sources["(none)"] += 1
        bash_counts.append(rec["n_bash"])
        no_bash += rec["n_bash"] == 0
        errors += bool(rec.get("parse_error"))
        for k, v in rec["meta"].items():
            c = meta_vals.setdefault(k, Counter())
            if c is None:
                continue
            c[repr(v)] += 1
            if len(c) > MAX_DISTINCT:
                meta_vals[k] = None

    if n == 0:
        print("index is empty")
        return
    print(f"{n} sessions, {len(repos)} distinct repos")
    print(f"median Bash calls per session: {median(bash_counts):.0f}; "
          f"{no_bash} sessions with none; {errors} rows the parser could not read")

    print("\nhow repo names were found:")
    for s, c in sources.most_common():
        print(f"  {c:7}  {s}")
    if compared:
        print(f"  instance_id disagrees with the repo field in {mismatch} of {compared} sessions")

    if repos:
        sizes = list(repos.values())
        print("\nrepos by number of sessions:")
        for label, lo, hi in (("1", 1, 1), ("2-5", 2, 5), ("6-20", 6, 20),
                              ("21-100", 21, 100), ("101+", 101, 10**12)):
            print(f"  {label:7} {sum(lo <= s <= hi for s in sizes):6} repos")
        print(f"\ntop {top} repos:")
        for r, c in repos.most_common(top):
            print(f"  {c:6}  {r}")

    cand = {k: c for k, c in meta_vals.items() if c and 2 <= len(c) <= 10}
    print("\nfields with 2-10 distinct values (outcome / performance / model candidates):")
    if not cand:
        print("  none found in the scalar fields. Check the schema with the row-printing snippet.")
    for k, c in cand.items():
        print(f"  {k}: " + ", ".join(f"{v} x{cnt}" for v, cnt in c.most_common()))
    print("\nall scalar fields seen: " + ", ".join(sorted(meta_vals)))


def show(args):
    want = args.repo.lower()
    shown = 0
    for rec in iter_index(args.index):
        if (rec["repo"] or "").lower() != want:
            continue
        meta = {k: v for k, v in rec["meta"].items() if k != "instance_id"}
        print(f"row {rec['row']:7}  {rec['instance_id']}  bash={rec['n_bash']}  {str(meta)[:120]}")
        shown += 1
        if args.limit and shown >= args.limit:
            break
    if not shown:
        print("no sessions found. Run `summary` to see exact repo names.")


# ---------------------------------- cli ------------------------------------- #
def parse():
    p = argparse.ArgumentParser(description="Per-session / per-repo index of Open-SWE-Traces.")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="stream the dataset and write the index")
    b.add_argument("--limit", type=int, help="stop after this many rows (default: whole split)")
    b.add_argument("--shuffle", action="store_true", help="random subset instead of the first rows")
    b.add_argument("--seed", type=int, default=0)
    b.add_argument("--buffer-size", type=int, default=DEFAULT_BUFFER)
    b.add_argument("--repo-field", help="row key holding the repo (dotted path ok)")
    b.add_argument("--no-commands", action="store_true", help="do not store raw commands (smaller file)")
    b.add_argument("--resume", action="store_true", help="continue an interrupted build")
    b.add_argument("--out", help=f"output path (default {default_path()})")
    b.add_argument("--yes", action="store_true", help="skip confirmation")

    s = sub.add_parser("summary", help="print repo and field stats from an existing index")
    s.add_argument("--index", default=None)
    s.add_argument("--top", type=int, default=15)

    w = sub.add_parser("show", help="list sessions for one repo")
    w.add_argument("--repo", required=True)
    w.add_argument("--index", default=None)
    w.add_argument("--limit", type=int, default=50)

    a = p.parse_args()
    if getattr(a, "limit", None) is not None and a.limit < 1:
        p.error("--limit must be positive")
    return a


if __name__ == "__main__":
    a = parse()
    if a.cmd == "build":
        build(a)
    elif a.cmd == "summary":
        summarize(a.index, a.top)
    else:
        show(a)