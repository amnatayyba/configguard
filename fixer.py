"""Generates a corrected Dockerfile. Only changes what can be changed safely."""
import re
import shlex

from .parser import (SECRET_RE, env_pairs, final_stage, parse_dockerfile, parse_port_token,
                     risky_in_token, split_from, split_image, stage_aliases)

PINS = {
    "python": "3.12-slim", "node": "20-slim", "ubuntu": "24.04", "debian": "bookworm-slim",
    "alpine": "3.20", "nginx": "1.27-alpine", "golang": "1.22-alpine", "redis": "7-alpine",
    "postgres": "16-alpine", "mysql": "8.4", "mongo": "7.0", "httpd": "2.4-alpine",
    "eclipse-temurin": "21-jre",
}
PIPE_SHELL_RE = re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b")
CURL_K_RE = re.compile(r"(curl\b[^|;&]*?)\s(?:-k|--insecure)(?=\s|$)")
SUDO_RE = re.compile(r"(^|&&\s*|;\s*|\|\|\s*)sudo\s+")


def fix_from(args, aliases):
    """-> (new_args, note|None)"""
    flags, image, alias = split_from(args)
    if not image or image.lower() == "scratch" or "$" in image or image.lower() in aliases:
        return args, None
    name, tag, digest = split_image(image)
    if digest:
        return args, None
    base = name.rsplit("/", 1)[-1]
    if tag in (None, "latest"):
        if base in PINS:
            tag = PINS[base]
        else:
            return args, f"# TODO: pin '{image}' to a specific version tag"
    elif base in ("python", "node") and re.match(r"^\d+(\.\d+)*$", tag):
        tag += "-slim"
    else:
        return args, None
    parts = flags + [f"{name}:{tag}"] + (["AS", alias] if alias else [])
    return " ".join(parts), None


def is_local_add(args):
    toks = [t for t in args.split() if not t.startswith("--")]
    if len(toks) < 2:
        return False
    srcs = toks[:-1]
    if any(s.startswith(("http://", "https://")) for s in srcs):
        return False
    return not any(re.search(r"\.(tar|tgz|tar\.gz|gz|bz2|xz|zip)$", s) for s in srcs)


def is_broad_copy(args):
    toks = [t for t in args.split() if not t.startswith("--")]
    return len(toks) >= 2 and toks[:-1] in (["."], ["./"])


def fix_env(cmd, args):
    pairs, legacy = env_pairs(args)
    bad = [(k, v) for k, v in pairs if v and not v.startswith("$") and SECRET_RE.search(k)]
    if not bad:
        return None
    keep = [(k, v) for k, v in pairs if (k, v) not in bad]
    msg = ("# REMOVED: hardcoded secret (" + ", ".join(k for k, _ in bad) +
           "). Pass it at runtime (docker run -e / Docker secrets).")
    if not keep or legacy:
        return [msg]
    return [msg, cmd + " " + " ".join(f"{k}={shlex.quote(v)}" if v is not None else k for k, v in keep)]


def fix_expose(args):
    toks = args.split()
    bad = [t for t in toks if risky_in_token(t)]
    if not bad:
        return None
    keep = [t for t in toks if t not in bad]
    msg = "# REMOVED: unsafe exposed port(s) " + " ".join(bad) + " (do not expose admin/database ports)"
    return [msg, "EXPOSE " + " ".join(keep)] if keep else [msg]


def fix_run(s):
    s = re.sub(r"(chmod\s+(?:-[A-Za-z]+\s+)*)777\b", r"\g<1>755", s)
    s = SUDO_RE.sub(r"\1", s)
    s = CURL_K_RE.sub(r"\1", s)
    s = re.sub(r"\s--no-check-certificate", "", s)
    if "apt-get install" in s:
        s = re.sub(r"(apt-get\s+install)(?![^&;|]*--no-install-recommends)",
                   r"\1 --no-install-recommends", s)
        if "rm -rf /var/lib/apt/lists" not in s:
            s += " && rm -rf /var/lib/apt/lists/*"
    if re.search(r"pip3?\s+install", s) and "--no-cache-dir" not in s:
        s = re.sub(r"(pip3?\s+install)", r"\1 --no-cache-dir", s)
    return s


def transform(x, aliases):
    cmd, args, pre = x["cmd"], x["args"], []
    if cmd == "FROM":
        args, note = fix_from(args, aliases)
        if note:
            pre.append(note)
    elif cmd == "ADD":
        if is_local_add(args):
            cmd = "COPY"
    elif cmd in ("ENV", "ARG"):
        res = fix_env(cmd, args)
        if res is not None:
            return res
    elif cmd == "EXPOSE":
        res = fix_expose(args)
        if res is not None:
            return res
    elif cmd == "RUN":
        if PIPE_SHELL_RE.search(args):
            pre.append("# SECURITY: review manually - download the script, verify its checksum, then run it")
        args = fix_run(args)
    if cmd == "COPY" and is_broad_copy(args):
        pre.append("# NOTE: make sure .dockerignore excludes .env, .git and other secrets")
    new = f"{cmd} {args}".strip()
    if not pre and new == f"{x['cmd']} {x['args']}":
        return None
    return pre + [new]


def fix_dockerfile(text):
    ins = parse_dockerfile(text)
    if not ins:
        return text
    lines = text.splitlines()
    aliases = stage_aliases(ins)
    stage = final_stage(ins)

    from_ins = stage[0] if stage[0]["cmd"] == "FROM" else None
    base = fix_from(from_ins["args"], aliases)[0] if from_ins else ""
    alpine = "alpine" in base.lower()
    users = [x for x in stage if x["cmd"] == "USER"]
    root = (not users) or users[-1]["args"].split(":")[0].strip().lower() in ("root", "0")
    has_health = any(x["cmd"] == "HEALTHCHECK" and x["args"].strip().upper() != "NONE" for x in ins)

    safe_ports = []
    for x in stage:
        if x["cmd"] == "EXPOSE":
            for t in x["args"].split():
                r = parse_port_token(t)
                if r and not risky_in_token(t):
                    safe_ports.append(r[0])
    port = safe_ports[0] if safe_ports else 8000

    block = []
    if root:
        mk = ("addgroup -S app && adduser -S -G app app" if alpine
              else "groupadd -r app && useradd -r -g app app")
        block += ["# Run as an unprivileged user (check file ownership / ports < 1024 if the app breaks)",
                  f"RUN {mk}", "USER app"]
    if not has_health:
        block += ["# TODO: adjust port/path to your app's health endpoint (needs curl in the image)",
                  f"HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD curl -f http://localhost:{port}/ || exit 1"]

    entry = [x for x in stage if x["cmd"] in ("CMD", "ENTRYPOINT")]
    insert_before = min(entry, key=lambda x: x["line"]) if entry else None

    by_start = {x["line"]: x for x in ins}
    out, i = [], 1
    while i <= len(lines):
        x = by_start.get(i)
        if x is None:
            out.append(lines[i - 1])
            i += 1
            continue
        if x is insert_before:
            out.extend(block)
        new = transform(x, aliases)
        out.extend(lines[x["line"] - 1:x["end"]] if new is None else new)
        i = x["end"] + 1
    if insert_before is None:
        out.extend(block)
    return "\n".join(out) + "\n"
