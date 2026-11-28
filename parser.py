"""Dockerfile parsing helpers shared by the rules engine and the fixer."""
import re
import shlex

SECRET_RE = re.compile(
    r"(PASS(WORD|WD)?|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL)", re.I
)

# port -> (service, severity)
RISKY_PORTS = {
    21: ("FTP", "High"),
    22: ("SSH", "High"),
    23: ("Telnet", "High"),
    2375: ("Docker daemon API (unencrypted)", "High"),
    3389: ("RDP", "High"),
    3306: ("MySQL", "Medium"),
    5432: ("PostgreSQL", "Medium"),
    6379: ("Redis", "Medium"),
    9200: ("Elasticsearch", "Medium"),
    11211: ("Memcached", "Medium"),
    27017: ("MongoDB", "Medium"),
}


def parse_dockerfile(text):
    """Return a list of instructions: {cmd, args, line, end}. Joins `\\` continuations."""
    lines = text.splitlines()
    ins, i = [], 0
    while i < len(lines):
        s = lines[i].strip()
        if not s or s.startswith("#"):
            i += 1
            continue
        start, buf = i + 1, s
        while buf.endswith("\\") and i + 1 < len(lines):
            buf = buf[:-1].rstrip()
            i += 1
            nxt = lines[i].strip()
            buf += " " + ("" if nxt.startswith("#") else nxt)
        buf = buf.rstrip("\\").strip()
        parts = buf.split(None, 1)
        ins.append(
            {"cmd": parts[0].upper(), "args": parts[1].strip() if len(parts) > 1 else "",
             "line": start, "end": i + 1}
        )
        i += 1
    return ins


def split_from(args):
    toks = args.split()
    flags = [t for t in toks if t.startswith("--")]
    rest = [t for t in toks if not t.startswith("--")]
    image = rest[0] if rest else ""
    alias = rest[2] if len(rest) >= 3 and rest[1].upper() == "AS" else None
    return flags, image, alias


def split_image(image):
    """-> (name, tag, has_digest)"""
    if "@" in image:
        return image, None, True
    last = image.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = image.rsplit(":", 1)
        return name, tag, False
    return image, None, False


def stage_aliases(ins):
    out = set()
    for x in ins:
        if x["cmd"] == "FROM":
            alias = split_from(x["args"])[2]
            if alias:
                out.add(alias.lower())
    return out


def final_stage(ins):
    idx = max((i for i, x in enumerate(ins) if x["cmd"] == "FROM"), default=-1)
    return ins[idx:] if idx >= 0 else ins


def env_pairs(args):
    """-> ([(key, value|None)], legacy_form). Handles `ENV K=V A=B` and `ENV K value`."""
    try:
        toks = shlex.split(args)
    except ValueError:
        toks = args.split()
    if toks and "=" not in toks[0]:
        return [(toks[0], " ".join(toks[1:]))], True
    pairs = []
    for t in toks:
        k, _, v = t.partition("=")
        pairs.append((k, v if "=" in t else None))
    return pairs, False


def parse_port_token(tok):
    m = re.match(r"^(\d+)(?:-(\d+))?(?:/(?:tcp|udp|sctp))?$", tok)
    if not m:
        return None
    lo = int(m.group(1))
    return lo, int(m.group(2) or lo)


def risky_in_token(tok):
    r = parse_port_token(tok)
    if not r:
        return []
    return [p for p in RISKY_PORTS if r[0] <= p <= r[1]]


def snip(x):
    s = f"{x['cmd']} {x['args']}"
    return s if len(s) <= 140 else s[:137] + "..."
