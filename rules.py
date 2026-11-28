"""Detection rules. Each rule: list[instruction] -> list[finding]."""
import re

from .fixer import CURL_K_RE, PIPE_SHELL_RE, PINS, SUDO_RE, is_broad_copy, is_local_add
from .parser import (RISKY_PORTS, SECRET_RE, env_pairs, final_stage, risky_in_token, snip,
                     split_from, split_image, stage_aliases)

SEV_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}


def F(rid, title, sev, line, desc, fix, snippet="", autofix=True):
    return {"id": rid, "title": title, "severity": sev, "line": line, "description": desc,
            "fix": fix, "snippet": snippet, "autofix": autofix}


def r_unpinned(ins):
    out, aliases = [], stage_aliases(ins)
    for x in ins:
        if x["cmd"] != "FROM":
            continue
        _, image, _ = split_from(x["args"])
        if not image or image.lower() == "scratch" or "$" in image or image.lower() in aliases:
            continue
        name, tag, digest = split_image(image)
        if not digest and tag in (None, "latest"):
            out.append(F("CG001", "Base image is not pinned", "Medium", x["line"],
                         f"'{image}' resolves to whatever is newest at build time, so builds are not "
                         "reproducible and may pull in unreviewed changes.",
                         "Pin a specific version, e.g. python:3.12-slim.", snip(x),
                         autofix=name.rsplit('/', 1)[-1] in PINS))
    return out


def r_heavy_base(ins):
    out = []
    for x in ins:
        if x["cmd"] != "FROM":
            continue
        _, image, _ = split_from(x["args"])
        name, tag, _ = split_image(image)
        if tag and name.rsplit("/", 1)[-1] in ("python", "node") and re.match(r"^\d+(\.\d+)*$", tag):
            out.append(F("CG013", "Full-size base image", "Low", x["line"],
                         "The default image ships many extra packages, which enlarges the attack surface.",
                         f"Use the -slim variant, e.g. {image}-slim.", snip(x)))
    return out


def r_root(ins):
    stage = final_stage(ins)
    if not stage:
        return []
    users = [x for x in stage if x["cmd"] == "USER"]
    last = users[-1] if users else None
    if last is None or last["args"].split(":")[0].strip().lower() in ("root", "0"):
        x = last or stage[0]
        return [F("CG002", "Container runs as root", "High", x["line"],
                  "Without a USER instruction the app runs as root. If it is compromised, "
                  "the attacker gets root inside the container.",
                  "Create an unprivileged user and switch to it with USER.", snip(x))]
    return []


def r_secrets(ins):
    out = []
    for x in ins:
        if x["cmd"] not in ("ENV", "ARG"):
            continue
        for k, v in env_pairs(x["args"])[0]:
            if v and not v.startswith("$") and SECRET_RE.search(k):
                out.append(F("CG003", f"Hardcoded secret in {x['cmd']} ({k})",
                             "High" if x["cmd"] == "ENV" else "Medium", x["line"],
                             "Values set in the Dockerfile are stored in the image layers and visible "
                             "to anyone who can pull the image.",
                             "Remove it and pass the value at runtime (-e, env file, or Docker secrets).",
                             snip(x)))
    return out


def r_ports(ins):
    out = []
    for x in ins:
        if x["cmd"] != "EXPOSE":
            continue
        for t in x["args"].split():
            for p in risky_in_token(t):
                svc, sev = RISKY_PORTS[p]
                out.append(F("CG004", f"Risky port exposed: {p} ({svc})", sev, x["line"],
                             f"Exposing {svc} makes the service reachable if the port is published.",
                             "Remove the EXPOSE for this port; keep it internal or behind a private network.",
                             snip(x)))
    return out


def run_rule(fn):
    def rule(ins):
        out = []
        for x in ins:
            if x["cmd"] == "RUN":
                out.extend(fn(x))
        return out
    return rule


@run_rule
def r_chmod(x):
    if re.search(r"chmod\s+(?:-[A-Za-z]+\s+)*777\b", x["args"]):
        return [F("CG005", "World-writable permissions (chmod 777)", "High", x["line"],
                  "Any user or process in the container can modify these files.",
                  "Use the least permissions needed, e.g. 755 for directories or 644 for files.", snip(x))]
    return []


@run_rule
def r_pipe(x):
    if PIPE_SHELL_RE.search(x["args"]):
        return [F("CG006", "Remote script piped into a shell", "High", x["line"],
                  "Running unverified downloaded code during the build is a supply-chain risk.",
                  "Download the file, verify its checksum or signature, then execute it.", snip(x),
                  autofix=False)]
    return []


@run_rule
def r_sudo(x):
    if SUDO_RE.search(x["args"]):
        return [F("CG011", "sudo used in RUN", "Medium", x["line"],
                  "Build steps already run as root, so sudo is unnecessary and hints at a privilege mix-up.",
                  "Remove sudo.", snip(x))]
    return []


@run_rule
def r_tls(x):
    if CURL_K_RE.search(x["args"]) or "--no-check-certificate" in x["args"]:
        return [F("CG014", "TLS certificate verification disabled", "Medium", x["line"],
                  "Downloads can be intercepted or replaced by an attacker.",
                  "Remove -k / --insecure / --no-check-certificate.", snip(x))]
    return []


@run_rule
def r_apt(x):
    s = x["args"]
    if "apt-get install" not in s:
        return []
    issues = []
    if not re.search(r"apt-get\s+install[^&;|]*--no-install-recommends", s):
        issues.append("--no-install-recommends is missing")
    if "rm -rf /var/lib/apt/lists" not in s:
        issues.append("the apt cache is not cleaned")
    if not issues:
        return []
    return [F("CG008", "apt-get install is not hardened", "Low", x["line"],
              "Extra recommended packages and a leftover cache grow the image: " + "; ".join(issues) + ".",
              "Add --no-install-recommends and finish with rm -rf /var/lib/apt/lists/*.", snip(x))]


@run_rule
def r_pip(x):
    if re.search(r"pip3?\s+install", x["args"]) and "--no-cache-dir" not in x["args"]:
        return [F("CG009", "pip cache kept in the image", "Low", x["line"],
                  "Cached wheels make the image larger for no benefit.",
                  "Add --no-cache-dir to pip install.", snip(x))]
    return []


def r_add(ins):
    out = []
    for x in ins:
        if x["cmd"] != "ADD":
            continue
        toks = [t for t in x["args"].split() if not t.startswith("--")]
        if any(t.startswith(("http://", "https://")) for t in toks[:-1]):
            out.append(F("CG007", "ADD downloads a remote file", "Medium", x["line"],
                         "Remote content is fetched with no checksum verification.",
                         "Download with curl/wget in a RUN step and verify a checksum.", snip(x),
                         autofix=False))
        elif is_local_add(x["args"]):
            out.append(F("CG007", "ADD used instead of COPY", "Low", x["line"],
                         "ADD has implicit behaviour (auto-extract, URLs) that can surprise you.",
                         "Use COPY for plain local files.", snip(x)))
    return out


def r_healthcheck(ins):
    if not ins or any(x["cmd"] == "HEALTHCHECK" and x["args"].strip().upper() != "NONE" for x in ins):
        return []
    x = final_stage(ins)[-1]
    return [F("CG010", "No HEALTHCHECK defined", "Low", x["line"],
              "Without a health check, an orchestrator cannot tell a hung container from a healthy one.",
              "Add a HEALTHCHECK instruction for your app.", snip(x))]


def r_broad_copy(ins):
    return [F("CG012", "Whole build context copied (COPY . .)", "Low", x["line"],
              "This can copy .env files, .git history and keys into the image.",
              "Add a .dockerignore and copy only what is needed.", snip(x), autofix=False)
            for x in ins if x["cmd"] == "COPY" and is_broad_copy(x["args"])]


RULES = [r_unpinned, r_heavy_base, r_root, r_secrets, r_ports, r_chmod, r_pipe, r_sudo, r_tls,
         r_apt, r_pip, r_add, r_healthcheck, r_broad_copy]


def run_rules(ins):
    findings = []
    for rule in RULES:
        findings.extend(rule(ins))
    return sorted(findings, key=lambda f: (SEV_ORDER[f["severity"]], f["line"]))
