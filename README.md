# ConfigGuard

**Cloud Configuration Security Analyzer**: scan a Dockerfile for insecure settings, understand why each one matters, and download a corrected version.

Built for the **Naukri Quest | Student Week 2026** hackathon (MLSA CUI Lahore).

| | |
|---|---|
| **Live demo** | https://amnatayyba.github.io/configguard/ |
| **Requirements document** | [ConfigGuard_Requirements.pdf](ConfigGuard_Requirements.pdf) |
| **Repository** | https://github.com/amnatayyba/configguard |

## The problem

Developers often set up cloud applications with insecure configurations: containers running as root, passwords written into files, SSH or database ports left open, overly permissive file permissions. These mistakes are usually found after deployment, when the damage is already done.

## The solution

Upload or paste a Dockerfile. ConfigGuard:

1. Parses every instruction with its line number
2. Runs 14 security rules and classifies each finding as High, Medium or Low
3. Gives a security score out of 100
4. Explains why each finding matters and how to fix it
5. Generates a corrected Dockerfile, re-scores it, and shows a side-by-side diff
6. Lets you download the fixed file

Your file is processed in memory and is never stored.

## Screenshots

| Score | Findings | Diff |
|---|---|---|
| ![Score](score.png) | ![Findings](findings.png) | ![Diff](diff.png) |

## Demo

1. Open the live demo and click **Try the insecure sample**
2. The sample scores **15/100** with 14 findings
3. Review the findings, then scroll to the corrected Dockerfile and diff
4. After the generated fixes the score rises to **77/100**
5. Two items are left for manual review (`curl | bash` and `COPY . .`) because fixing them automatically would not be safe
6. Download the corrected Dockerfile

## Three domains

| Domain | Implementation |
|---|---|
| Web Development | File upload and analysis dashboard |
| Cybersecurity | Configuration security checks, severity levels and scoring |
| Cloud / DevOps | Docker configuration analysis and deployment-ready output |

## What it checks

| ID | Check | Severity | Auto-fixed |
|---|---|---|---|
| CG001 | Base image not pinned (`latest` or no tag) | Medium | Yes, for known images |
| CG002 | Container runs as root | High | Yes |
| CG003 | Hardcoded secret in ENV or ARG | High / Medium | Yes (removed) |
| CG004 | Risky port exposed (SSH, FTP, Telnet, RDP, databases) | High / Medium | Yes |
| CG005 | World-writable permissions (`chmod 777`) | High | Yes |
| CG006 | Remote script piped into a shell (`curl \| bash`) | High | No, manual review |
| CG007 | `ADD` instead of `COPY`, or remote ADD | Low / Medium | Local ADD only |
| CG008 | apt-get install without `--no-install-recommends` or cache cleanup | Low | Yes |
| CG009 | pip install without `--no-cache-dir` | Low | Yes |
| CG010 | No HEALTHCHECK defined | Low | Yes (template) |
| CG011 | `sudo` used in RUN | Medium | Yes |
| CG012 | Whole build context copied (`COPY . .`) | Low | No, note added |
| CG013 | Full-size python or node base image | Low | Yes |
| CG014 | TLS certificate verification disabled (`curl -k`) | Medium | Yes |

**Scoring:** `score = 100 × e^(−penalty / 70)`, where penalty is 15 per High finding, 8 per Medium and 3 per Low. A file with no findings scores 100.

## Two ways to run it

### 1. Browser version (no install)

Open `index.html` in any browser, or use the live demo. The analyzer runs entirely in JavaScript.

### 2. FastAPI version

```bash
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux / macOS
pip install -r requirements.txt
uvicorn main:app --reload
```

Open http://127.0.0.1:8000 and click **Load sample**.

The FastAPI app serves the same dashboard (`index.html`) at `/`.

**Endpoints**

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Dashboard |
| GET | `/api/sample` | Built-in insecure sample Dockerfile |
| POST | `/api/analyze` | Analyze a Dockerfile (body: `{ "content": "..." }`) |

## Project structure

```
configguard/
├── index.html                    # browser version (live demo, also served by the FastAPI app)
├── main.py                       # FastAPI routes
├── parser.py                     # Dockerfile parser
├── rules.py                      # the 14 detection rules
├── fixer.py                      # corrected-file generator
├── scoring.py                    # score and grade
├── insecure.Dockerfile           # demo input
├── requirements.txt
├── score.png, findings.png, diff.png      # screenshots
├── ConfigGuard_Requirements.pdf  # requirements document
├── ConfigGuard_Presentation.pptx # presentation
└── README.md
```

## Tech stack

HTML, CSS and JavaScript on the front end; Python 3 with FastAPI and Uvicorn on the back end; a rule-based parser using regular expressions for the analysis. No database, no login, no AI: the rules are deterministic, so every result is explainable and repeatable.

## Limitations

- Only Dockerfiles are analyzed in this version
- Rules are pattern-based and can miss unusual syntax or flag harmless lines
- Generated fixes are a starting point: check file ownership for the non-root user and adjust the HEALTHCHECK command to your app
- When the fixer changes a multi-line `RUN`, it joins it into one line

## Future scope

- `docker-compose.yml`, Kubernetes and Terraform support
- GitHub Actions / CI integration
- PDF and JSON report export
- More rules and adjustable severity

## Team

| Name | GitHub |
|---|---|
| Amna Tayyba Iftikhar | [@amnatayyba](https://github.com/amnatayyba) |
| Urwa Abdur Rehman | |
| Laiba Khalid | |

*Naukri Quest | Student Week 2026, MLSA CUI Lahore*
