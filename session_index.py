"""List the repos in Open-SWE-Traces (streaming, nothing cached to disk).

  python session_index.py --limit 2000    # try a subset first
  python session_index.py                 # whole split (asks first)

  from session_index import repos
  names = repos()                         # ["owner/name", ...] from the saved csv
"""
import argparse
import csv
import os
from collections import Counter

from fetch_samples import (CONFIG, SPLIT, REPO_KEYS, get_path, open_stream,
                           total_rows, confirm)

OUT_DIR = "index"


def default_path():
    return os.path.join(OUT_DIR, f"repos_{CONFIG}_{SPLIT}.csv")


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


def scan(limit=None, repo_field=None):
    """Stream the split and tally repos. -> (repo counts, detection sources)"""
    counts, sources = Counter(), Counter()
    try:
        for i, row in enumerate(open_stream()):
            if limit is not None and i >= limit:
                break
            r, src = find_repo(row, repo_field)
            if r:
                counts[r] += 1
                sources[src] += 1
            else:
                sources["(none)"] += 1
            if (i + 1) % 5000 == 0:
                print(f"  {i + 1} rows, {len(counts)} repos", flush=True)
    except KeyboardInterrupt:
        print("\ninterrupted, keeping what was scanned so far")
    return counts, sources


def write_csv(counts, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["repo", "sessions"])
        for r, c in counts.most_common():
            w.writerow([r, c])


def repos(path=None):
    """Repo names from a previous scan, most sessions first."""
    with open(path or default_path(), encoding="utf-8") as f:
        return [row[0] for row in list(csv.reader(f))[1:]]


def main():
    p = argparse.ArgumentParser(description="List repos in Open-SWE-Traces.")
    p.add_argument("--limit", type=int, help="stop after this many rows")
    p.add_argument("--repo-field", help="row key holding the repo (dotted path ok)")
    p.add_argument("--out", help=f"csv path (default {default_path()})")
    p.add_argument("--top", type=int, default=25)
    p.add_argument("--yes", action="store_true")
    a = p.parse_args()

    if a.limit is None:
        n = total_rows()
        size = f"{n:,} rows" if n else "an unknown number of rows"
        if not confirm(f"scanning the whole split reads {size}.", a.yes):
            print("aborted")
            return

    counts, sources = scan(a.limit, a.repo_field)
    if not counts:
        print("no repo field found on any row. Pass --repo-field.")
        print("sources tried:", dict(sources))
        return

    path = a.out or default_path()
    write_csv(counts, path)

    print(f"\n{sum(counts.values())} sessions, {len(counts)} distinct repos")
    print("how repo names were found:")
    for s, c in sources.most_common():
        print(f"  {c:7}  {s}")
    print(f"\ntop {a.top} repos:")
    for r, c in counts.most_common(a.top):
        print(f"  {c:6}  {r}")
    print(f"\nwrote {path}")


if __name__ == "__main__":
    main()