import json, re, shlex
from collections import Counter
from statistics import median
import yaml

RISK  = yaml.safe_load(open("./risk.yml"))
SUB   = RISK.pop("subcommands", {})
GATED = set(RISK.pop("gated", []))
SUBS  = RISK.pop("substitutes", {})
ALIAS = RISK.pop("aliases", {})

PATH = "samples/sample_v2.0_claudecode.jsonl"
THRESH = 0.95

# splits commands that are joint with &&, ||, etc.
SEPS = re.compile(r"&&|\|\||[;|]")
# << 'EOF', <<EOF etc
HEREDOC = re.compile(r"<<-?\s*['\"]?(\w+)['\"]?")
# env variables being declared 
ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

PREFIX = {"sudo", "env", "nohup", "time", "exec", "command", "xargs"}

def split_segments(cmd):
    """Split on && || ; | & and newlines, but never inside quotes."""
    out, buf, q, i = [], [], None, 0
    while i < len(cmd):
        c = cmd[i]
        if q:
            buf.append(c)
            if c == q and cmd[i - 1] != "\\":
                q = None
            i += 1
        elif c in "'\"":
            q = c
            buf.append(c)
            i += 1
        elif cmd[i:i + 2] in ("&&", "||"):
            out.append("".join(buf)); buf = []; i += 2
        elif c in ";|\n" or (c == "&" and cmd[i-1:i] != ">" and cmd[i+1:i+2] != ">"):
            out.append("".join(buf)); buf = []; i += 1
        else:
            buf.append(c)
            i += 1
    out.append("".join(buf))
    return [s.strip() for s in out if s.strip()]

def bash_commands(row):
    out = []
    # have to pull from messages but Bash enabled in tools implies that Claude has full access
    for m in row["messages"]:
        for c in m.get("tool_calls") or []:
            name = c.get("name") or c.get("function", {}).get("name")
            # only pulling bash tools
            if name != "Bash":
                continue
            
            # pulls tool name from list and cleans up
            args = c.get("input") or c.get("arguments") or c.get("function", {}).get("arguments")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    continue
            if isinstance(args, dict) and args.get("command"):
                out.append(args["command"])
    return out

def segments(cmd):
    # checks if there is a HEREDOC marker, if so, ignore the rest of the file
    # suspect if the LLM tries to sneak in commnds into file and then run the file that it wrote
    m = HEREDOC.search(cmd)
    if m:
        cmd = cmd[:m.start()]
    
    # strips seperators
    for part in split_segments(cmd):
        part = part.strip().lstrip("(").strip()
        if part and "\n" not in part:
            yield part

def flatten(cmd):
    """Cut heredoc bodies and surface commands nested in $(...) or backticks,
    so `echo $(curl x)` counts curl. Claude Code applies deny/ask rules to
    nested commands too, so the trace analysis should see them."""
    m = HEREDOC.search(cmd)
    if m:
        cmd = cmd[:m.start()]
    return cmd.replace("$(", ";").replace("`", ";")

def heads(cmd):
    for seg in split_segments(flatten(cmd)):
        parts = seg.split()
        while parts and ("=" in parts[0] or parts[0] in PREFIX):
            if parts[0] in PREFIX:
                yield parts[0]          # count the wrapper
            parts = parts[1:]
        if parts and parts[0] == "timeout":
            yield "timeout"
            parts = parts[2:]
        if parts:
            h = parts[0].strip("()[]{}'\"`")
            if "/" in h:
                h = h.rsplit("/", 1)[-1]
            h = ALIAS.get(h, h)
            if h:
                yield h
                
def load_rows(path):
    return [json.loads(l) for l in open(path, encoding="utf-8")]

def count_rows(rows):
    counts, per_row = Counter(), []
    for row in rows:
        seen = set()
        for cmd in bash_commands(row):
            for h in heads(cmd):
                counts[h] += 1
                seen.add(h)
        if seen:
            per_row.append(len(seen))
    return counts, per_row

def get_command_count(path):          # keep for callers that pass a path
    rows = load_rows(path)
    counts, per_row = count_rows(rows)
    return counts, per_row, rows

def non_sorted_commands(counts, risk):
    known = {c for cmds in risk.values() for c in cmds}
    return {h: n for h, n in counts.items() if h not in known}

def sorted_commands(counts, risk):
    return {
        cat: {c: counts.get(c, 0) for c in cmds}
        for cat, cmds in risk.items()
    }
        
def subcommand_profile(rows, target):
    prof = Counter()
    for row in rows:
        for cmd in bash_commands(row):
            for seg in split_segments(cmd):
                parts = seg.split()
                while parts and ("=" in parts[0] or parts[0] in PREFIX):
                    parts = parts[1:]
                if parts and parts[0] == target:
                    sub = parts[1] if len(parts) > 1 else "(bare)"
                    prof[sub.lstrip("-") if sub.startswith("--") else sub] += 1
    return prof