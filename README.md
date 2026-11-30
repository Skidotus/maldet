# MalDet — Malware & Supply Chain Detection System

A web-based static analysis tool that scans public GitHub repositories for malware,
vulnerable dependencies, and supply chain attacks using multiple detection engines
combined with machine learning (ML) risk classification. It gives two separate
verdicts (how **vulnerable** the code is, and whether it looks **malicious**) and a
trust score out of 100.

**Live at [maldet-fyp.my](https://maldet-fyp.my)**, with a browser extension for
Chrome and Firefox.

> Final Year Project (FYP): *Development of an AI-Driven Malware Detection and Trust
> Scoring System for GitHub Repositories*. Diploma in Cyber Security Technology,
> German-Malaysian Institute, 2026.

---

## Features

- Multi-tool static analysis (Bandit, Semgrep, YARA, ClamAV, GuardDog), run one scan at a time through a queue
- Two separate verdicts, vulnerability and malicious pattern, plus a trust score out of 100 (a score, not a probability)
- YARA: MalDet's own behaviour rules (download-then-run, hidden execution, persistence) plus 5,129 YARA Forge fingerprints of known malware and hacking tools
- MITRE ATT&CK technique labels on behaviour findings, linked to MITRE's pages
- Disguised file names: `invoice.pdf.exe`, look-alike letters, hidden text-direction characters
- Hidden-payload decoding: base64, hex, escaped and compressed layers are unwrapped and re-scanned by YARA and ClamAV, so code shipped as an encoded string is still checked
- Reads UTF-16 scripts (how Windows PowerShell often saves them), so changing a file's text format does not hide it
- Rule files, antivirus signature files and blocklists are recognised as references to threats, not threats, so security projects are not rated as malware for describing it
- Supply chain attack detection (OSV CVE lookups across requirements.txt, poetry.lock, pyproject.toml and Pipfile, plus a custom dependency checker for typosquats, direct-URL installs and unpinned versions; version ranges are not reported when a lockfile is present)
- ML noise classification (Random Forest): every finding gets a likelihood of being real, which weights the score
- Indicators of compromise extracted from flagged files and install scripts, with CSV and JSON export
- Optional threat-intel lookups against abuse.ch (MalwareBazaar, URLhaus, ThreatFox)
- Plain-English findings summary written by a local LLM (Ollama, optional); it explains, it never changes a verdict
- Honest results: an engine that is missing, times out or fails adds a visible "scan incomplete" finding instead of an empty list, and the lowest level reads "Nothing found", never "Safe"
- Safe to point at hostile code: nothing from a scanned repository is run, imported or installed, and symlinks are removed before any engine reads the clone
- Report page with a filterable findings log, risk trend chart, CSV export and a printable report
- Browser extension (Chrome and Firefox, Mozilla-signed) that shows on a GitHub page when MalDet last scanned the repository

---

## How well it works: verification

Every claim above was measured, not assumed. This table puts the numbers in one place,
each with the size of the sample behind it, because a percentage means little without
it. The full method and caveats for each row are in [NOTES.md](NOTES.md).

| What was checked | Result | Sample | Date |
|---|---|---|---|
| Automated tests | 204 pass | the whole suite (`tests/`) | 2026-11-30 |
| Noise classifier: are flagged findings real? | precision 0.52, recall 0.62, F1 0.56 (baseline 0.28 if every finding is assumed real) | 168 findings reviewed by hand¹ | 2026-09-19 |
| AI summaries: nine automatic checks (made-up numbers, files, advisories or tools, contradicting the risk level, claiming "safe", format) | 15 of 20 fully clean; 2 still call a repo "safe" | 20 repos across all risk levels, qwen3.5:2b | 2026-11-09 |
| Hidden-payload decoding | 0 false alarms; 49 new matches in 26 files, 17 of which no engine had flagged before | 23 popular clean repos + 20 offensive repos² | 2026-11-09 |
| UTF-16 script reading | 1 new real match, 0 changes in clean repos | same 43 repos | 2026-11-09 |
| Rule files and blocklists not counted as threats | 0 of 542 flagged files in real tools excused; a blocklist repo went Critical (180) to Medium (20) on the live site | same 43 repos, plus 2 repos it was built for | 2026-11-09 |
| ClamAV on source repositories | 293 files flagged in 10 of 20 offensive repos, 0 in 23 clean | same 43 repos | 2026-11-07 |
| Memory on the 4GB server | peak 1,958 MB of 3,915 MB during a full scan | one scan of a 2GB repository | 2026-11-09 |
| Full rescan of the live site | 175 of 184 malware verdicts unchanged; 7 rose, 5 of them offensive or malware repos; a malware collection a timed-out scan had stored as Safe is now Critical | 184 of 196 repositories rescanned | 2026-11-09 |
| Blind check of the LLM-made training labels | 33 of 35 agree (94%, Cohen's kappa 0.89); 15 of 50 marked unsure | 50 findings, labelled without seeing the LLM's answer | 2026-11-16 |
| Classifier trained on those labels (not shipped) | AUC 0.78 → 0.84, precision 0.52 → 0.67, recall 0.62 → 0.51 | same 168 hand-reviewed findings | 2026-11-16 |
| Dependency findings after reporting version ranges once per manifest, and not at all with a lockfile | 1,850 → 416 | 188 repositories rescanned | 2026-11-30 |
| Disguised file name check | 0 matches | 171,791 ordinary file names (a Python environment, `/usr/lib`, `/usr/share`) | 2026-11-09 |

What these numbers are **not**:

1. The 168 hand-reviewed labels were suggested by an AI and confirmed by the author,
   not reviewed independently, so the classifier figures rest on that.
2. The detection rows measure **agreement**, not proven accuracy: nobody verified every
   flagged file, and "clean" means 23 popular, well-known projects, not a random sample
   of GitHub.

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python 3.12, Flask, gunicorn; a separate scan worker process |
| Database | MySQL 8.0 |
| Static Analysis | Bandit, Semgrep, YARA (+ YARA Forge), ClamAV 1.4.6, GuardDog |
| Supply Chain | pip-audit (OSV advisories), custom dependency checker |
| Threat intelligence | abuse.ch MalwareBazaar, URLhaus, ThreatFox (optional) |
| Machine Learning | scikit-learn (Random Forest) |
| Language model | Ollama, qwen3.5:2b (optional, local) |
| Frontend | Jinja templates, Bootstrap 5, vanilla JavaScript, Chart.js; light and dark themes |
| Extension | Chrome and Firefox (Manifest V3) |
| Deployment | Docker Compose (db, web app, worker) behind Apache with HTTPS on a 4GB VPS |

---

## Quick start with Docker (recommended)

If you just want MalDet running, use this. It needs **Docker** and **git**,
and nothing else — no Python, no virtualenv, no MySQL setup, no installing
`yara`/`clamav`/`7z`/`guarddog`, no `semgrep login`.

### Installing Docker

Already have it? Run `docker --version` — if that prints a version number,
skip to the next section.

**Ubuntu / Debian**

```bash
sudo apt update
sudo apt install -y docker.io docker-compose-v2 docker-buildx
sudo usermod -aG docker $USER
```

Then **log out and log back in.** This is the step everyone skips, and
without it the very next `docker` command fails with `permission denied
while trying to connect to the Docker daemon socket` even though Docker is
installed correctly — group membership only applies to new login sessions.
In a hurry, `newgrp docker` grants it to the current terminal only.

All three packages are needed: `docker.io` is the engine itself,
`docker-compose-v2` provides the `docker compose` command, and
`docker-buildx` is the build backend that `docker compose up` uses to build
the image.

**Windows**

Install [Docker Desktop](https://www.docker.com/products/docker-desktop/).
It requires **WSL2**, which the installer normally sets up for you; on some
machines it also needs virtualisation enabled in the BIOS. Run the commands
below from PowerShell or a WSL terminal.

**macOS**

Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) —
the Apple Silicon build for M1/M2/M3 Macs, the Intel build otherwise.

Docker Desktop bundles Compose and Buildx already, so Windows and macOS need
nothing beyond it.

**Check it works**

```bash
docker run --rm hello-world
```

A short "Hello from Docker!" message means you're ready.

### Getting MalDet running

```bash
git clone https://github.com/Skidotus/maldet.git
cd maldet
cp .env.example .env
```

Open `.env` and paste in a GitHub token (see below — it takes a minute and
needs no permissions). Then:

```bash
docker compose up
```

Open **http://localhost:5000**. The dashboard arrives already populated with
~20 real scanned repositories spanning "Nothing found" through Critical, so
there's something to look at immediately.

After that, `docker compose up` starts in seconds and `docker compose down`
stops it. Anything you scan yourself persists between restarts.

### The GitHub token

MalDet only reads *public* repository metadata, so the token needs **no
scopes at all** — its only job is raising GitHub's API rate limit from 60
requests/hour to 5,000.

1. github.com → Settings → Developer settings → Personal access tokens →
   **Tokens (classic)**
2. **Generate new token**, tick **nothing** under scopes
3. Paste it into `.env` as `GITHUB_TOKEN=`

Use your own; don't reuse a teammate's.

Optionally add a free `SEMGREP_APP_TOKEN` from semgrep.dev for Semgrep's full
ruleset. Without it Semgrep still runs on community rules — fewer findings,
no errors.

### What to expect the first time

- **10–20 minutes and ~1.5 GB**: building the image and downloading ClamAV's
  signature database (~110 MB). Both are cached, so it only happens once.
  In a hurry? Set `SKIP_FRESHCLAM=1` in `.env`: ClamAV then has no signatures,
  so every report carries a "ClamAV scan incomplete" finding, and the other
  engines are unaffected.
- **~2 GB disk** total once settled, across the image, database and signatures.
- **Give Docker 4 GB of RAM.** The default 2 GB is tight; Semgrep is
  memory-hungry on large repositories. On Docker Desktop: Settings →
  Resources.

### Notes and gotchas

- The dashboard is published to `127.0.0.1` only — reachable from this
  machine's browser, not from anything else on the network. That's
  deliberate.
- **Port 5000 already in use?** Usually a locally-running `python3 app.py`.
  Stop it, or set `MALDET_PORT=5001` in `.env`.
- **Windows** needs WSL2 for Docker Desktop. That's normally automatic, but
  on some machines it requires enabling virtualisation in the BIOS.
- **Apple Silicon Macs** are fine — every tool has an ARM build.
- Your credentials are generated inside the container from `.env` at startup.
  If you already have a local `config.py`, it is left untouched.

---

## System Requirements (manual install)

Only needed if you're setting up without Docker — to develop against the code
directly, for instance.

- OS: Ubuntu 22.04+
- RAM: 4GB minimum (8GB recommended)
- Disk: 20GB free space
- Python: 3.10+
- MySQL: 8.0+

---

## Installation (Fresh Setup, without Docker)

### 1. Clone the repository

```bash
git clone https://github.com/Skidotus/maldet.git
cd maldet
```

### 2. Install system dependencies

```bash
sudo apt update && sudo apt upgrade -y

sudo apt install -y \
  git \
  python3 \
  python3-pip \
  python3-venv \
  mysql-server \
  p7zip-full \
  yara \
  clamav \
  clamav-daemon \
  curl \
  build-essential
```

### 3. Update ClamAV virus signatures

```bash
sudo systemctl stop clamav-freshclam
sudo freshclam
sudo systemctl start clamav-freshclam
```

### 4. Create and activate virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

You should see `(venv)` at the start of your terminal line.

### 5. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 6a. Install GuardDog (separate virtualenv — do not skip the reason)

GuardDog detects supply-chain malware: obfuscated payloads, install-time
network calls, credential access, reverse shells. It gets its **own**
virtualenv: it requires click >=8.4.1, and Semgrep pinned click ~=8.1.8 until
1.182.1, so putting both in `venv/` silently upgraded click and broke Semgrep.
Current versions agree on click 8.4.2, but the separate environment is what is
tested, so keep it.

```bash
python3 -m venv .venv-guarddog
.venv-guarddog/bin/pip install guarddog
.venv-guarddog/bin/guarddog --version
```

Nothing else to configure — the scanner finds it automatically. If you skip
this step scans still run, and each report carries a "GuardDog scan
incomplete" finding.

### 6b. Install Ollama (optional — plain-English summaries)

Writes a short plain-English paragraph explaining each scan's findings. It
runs locally, needs no API key or account, and works offline.

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen3.5:2b
```

Pull exactly this model, or set `MALDET_OLLAMA_MODEL` to whatever you did
pull — the scanner looks for `qwen3.5:2b` and silently falls back to the
rule-based summary if it is missing, so a wrong model looks like the feature
doing nothing.

**Skip this if you're short on RAM.** The model needs roughly 3GB resident
and generation is CPU-only without a GPU, taking 20-60 seconds per scan. On
a 4GB machine it does not fit alongside Semgrep (which peaks near 2GB) — set
`MALDET_OLLAMA_DISABLE=1` there instead. Without Ollama, scans run exactly
as before and the detail page shows the rule-based summary — nothing breaks.

Set `MALDET_OLLAMA_DISABLE=1` to turn it off without uninstalling, or
`MALDET_OLLAMA_MODEL` to use a different model.

### 7. Log in to Semgrep (required before the first scan)

```bash
semgrep login
```

Sign up free at https://semgrep.dev and authorise when the browser opens.
Without it Semgrep withholds the matched code, and findings show the text
`requires login` instead of a snippet.

### 8. Set up MySQL database

```bash
sudo mysql_secure_installation
```

Then log into MySQL:

```bash
sudo mysql -u root -p
```

Run:

```sql
CREATE USER 'fypuser'@'localhost' IDENTIFIED BY 'your_password_here';
GRANT ALL PRIVILEGES ON fyp_scanner.* TO 'fypuser'@'localhost';
FLUSH PRIVILEGES;
EXIT;
```

Import the schema:

```bash
mysql -u fypuser -p < schema.sql
```

### 9. Configure credentials

```bash
cp config.example.py config.py
nano config.py
```

Fill in your values:

```python
GITHUB_TOKEN = "your_github_personal_access_token"
DB_HOST      = "localhost"
DB_USER      = "fypuser"
DB_PASSWORD  = "your_db_password"
DB_NAME      = "fyp_scanner"
```

> `config.py` is gitignored and will never be pushed to GitHub.

### 10. Verify everything is installed

```bash
python3 --version
bandit --version
semgrep --version
yara --version
clamscan --version
.venv-guarddog/bin/guarddog --version
mysql --version
mysql -u fypuser -p fyp_scanner -e "SHOW TABLES;"
```

### 11. Run the app

```bash
source venv/bin/activate
python3 app.py
```

This starts the web app **and** a scan worker in the same process, which is
enough for local use. (On the server they are separate: gunicorn serves the
site and `worker.py` runs the scans. If you run `worker.py` yourself locally,
set `MALDET_INLINE_WORKER=0` so there is only one worker.)

Open your browser at:

```
http://localhost:5000
```

---

## How to Get API Keys

### GitHub Personal Access Token

1. Go to https://github.com/settings/tokens
2. Click **Generate new token (classic)**
3. Name: `maldet`
4. Expiration: 90 days
5. Tick **no scopes**: MalDet only reads public repositories, and the token's
   only job is raising GitHub's rate limit. A token that can do less is safer
   if it ever leaks.
6. Copy the token into `config.py` (or `.env` for Docker)

### abuse.ch Auth-Key (optional)

Turns on the threat-intel lookups described below. Without it they are skipped
and IOCs are still extracted.

1. Get a free key at https://auth.abuse.ch/
2. Docker: set `ABUSECH_AUTH_KEY` in `.env`, then `docker compose up -d`
3. Without Docker: `export ABUSECH_AUTH_KEY=...` before starting the worker,
   because `.env` is only read by Docker Compose

Never put the key in a committed file.

---

## Indicators of Compromise

Every scan pulls indicators out of the files it has reason to distrust and lists
them on the report page, with **Download IOCs (CSV)** and **(JSON)** buttons.

**Types:** `url`, `domain`, `ipv4`, `discord_webhook`, `telegram_bot_token`,
`btc_wallet`, `eth_wallet`, and `sha256` for every file ClamAV or YARA flagged.
Base64 strings longer than 40 characters are decoded and searched for URLs and IPs.

**What is read:** files ClamAV or YARA flagged, plus `setup.py`, `setup.cfg`,
`pyproject.toml` and the install hooks in `package.json` (`preinstall`, `install`,
`postinstall`, `prepare`, `prepublish`). Binary files and files over 2MB are hashed
but not searched. Paths the noise filter ignores (tests, docs, examples and so on)
are skipped.

**What is left out:** common developer domains, private and reserved IPs, version
strings, and project metadata such as homepage links, authors and maintainers.

**Threat intel:** with `ABUSECH_AUTH_KEY` set, file hashes are checked against
MalwareBazaar, URLs against URLhaus, and domains and IP addresses against
ThreatFox. Those four kinds of indicator from the scanned repository are sent to
abuse.ch; webhooks, bot tokens and wallets never leave the machine. Up to 50 of
each are checked per scan, within 60 seconds, and lookups stop for that scan if
abuse.ch answers with a rate limit. A match is added to the findings and raises
the malicious-pattern verdict. Without the key the report says once that the list
was not compared with known-malware lists, and drops the threat-intel column. abuse.ch can limit
heavy accounts for up to 72 hours under its Fair Use Policy, so leave the key unset
for bulk runs such as `batch_scan.py`.

| Match | Added to the score | Malware verdict |
|---|---|---|
| MalwareBazaar (this exact file is known malware) | 101 | Critical |
| URLhaus or ThreatFox (this URL, domain or IP is listed as malicious) | 36 each, up to 72 in total | High |

A failed lookup or extraction never fails a scan. Extraction has a 60-second limit
(`MALDET_IOC_TIMEOUT`). The page only says "No indicators of compromise found" when
extraction finished; otherwise it says what happened instead.

Existing databases need the new tables once. `schema.sql` is safe to re-run:

```bash
mysql -u <user> -p <database> < schema.sql
```

Run the tests with `python3 -m unittest discover -s tests -t .`

---

## Project Structure

Most files sit in the top folder, which makes it look busier than it is. Only
about 18 of them are the running system; the rest are research and maintenance
scripts and their data, grouped below. (Moving them into folders is planned;
they are flat today because the scripts import `scanner.py` and `db_connect.py`
from the top folder.)

### The running system

```text
maldet/
├── app.py                  # Flask web app (routes); runs an inline scan worker in local dev
├── worker.py               # Scan worker: the only process that runs scans on the server
├── job_queue.py            # Persistent scan queue (scan_jobs table)
├── scanner.py              # Scan pipeline: runs every detector, filters, scores, saves
├── dep_checker.py          # Dependencies: CVEs (pip-audit/OSV), typosquats, unpinned installs
├── payload_decoder.py      # Hidden payloads: peels base64/hex/compression, never executes
├── ioc_extractor.py        # Indicators of compromise + abuse.ch threat-intel lookups
├── reference_files.py      # Recognises rule files and blocklists, so they are not "threats"
├── filename_tricks.py      # Disguised file names (invoice.pdf.exe, look-alike letters)
├── llm_summary.py          # Plain-English summary via a local Ollama model
├── backfill_summaries.py   # Writes summaries for stored scans (worker.py imports it)
├── db_connect.py           # The one place that knows where MySQL is
├── rules.yar               # MalDet's own YARA behaviour rules, with ATT&CK techniques
├── schema.sql              # Database schema: source of truth for a fresh DB
├── config.example.py       # Credentials template (copy to config.py, which is gitignored)
├── requirements.txt
├── Dockerfile, docker-compose.yml, .env.example
│
├── templates/              # base, index, scan, scan_status, detail, history, report (PDF)
├── static/                 # css, js, images, downloadable browser-extension bundles
├── rules/forge/            # YARA Forge core rules (5,129), refreshed by update_yara_forge.py
├── model/                  # risk_classifier.pkl: the trained Random Forest
├── extension/              # Browser extension (Chrome + Firefox) and its build script
├── docker/                 # Container entrypoint, Apache/Caddy reverse-proxy examples
├── db/                     # export_seed.py and the seed data Docker loads on first start
└── tests/                  # 204 unit tests: python3 -m unittest discover -s tests -t .
```

### Research, maintenance and documentation

| Group | Files |
|---|---|
| **Docs** | `README.md` (this file), `NOTES.md` (measurements, decisions, limitations), `PRODUCT.md` (scope), `CLAUDE.md` (architecture notes for AI-assisted development) |
| **Classifier training and evaluation** | `train_classifier.py`, `evaluate_classifier.py`, `build_eval_sample.py`, `review_labels.py`, `build_train_sample.py`, `add_train_labels.py`, `train_on_agent_labels.py`, `blind_check.py`, `calibrate_thresholds.py`, `calibrate_category_thresholds.py`, `inspect_classifier.py`, `inspect_classifier2.py` |
| **AI summary evaluation** | `evaluate_summaries.py` |
| **Corpus maintenance** | `rescan_via_queue.py`, `batch_scan.py`, `recompute_scores.py`, `recompute_category_scores.py`, `rescan_yara_dep.py`, `mark_rescanned.py`, `dedupe_repositories.py`, `update_yara_forge.py` |
| **Data and results** | `eval_sample.json` (168 hand-reviewed findings: the classifier's test set), `train_sample.json` + `train_labels.jsonl` (LLM-labelled training sample), `blind_check.json` (the blind human check of those labels), `guided_review.json` (label review in progress), `malware_repos.txt` (known-malicious repos used for training), `summary_eval*.json` (AI summary evaluation runs) |
| **Presentation** | `design/deck/maldet-deck.html` (FYP deck, self-contained HTML), `design/og-card/` (the link-preview image) |

Note: `train_sample.json` and `eval_sample.json` contain code snippets copied
from the malicious repositories that were scanned, which is why MalDet's scan of
its own repository flags them.

---

## Utility scripts

These are tools run by hand, not part of the running system. Nothing imports most of
them, which makes them look deletable, but several are the **audit trail for
numbers that appear in the report**, so check this table before removing any.

### Classifier & evaluation

| Script | What it does | Still needed? |
|---|---|---|
| `train_classifier.py` | Trains the Random Forest that scores each finding with P(real issue). Produces `model/risk_classifier.pkl`. | **Yes**: rerun to retrain |
| `build_eval_sample.py` | Builds a stratified random sample of real findings into `eval_sample.json` for hand labeling. | **Yes**: rerun to resample |
| `review_labels.py` | Terminal tool for hand-labeling `eval_sample.json` (fills `human_label`). | **Yes**: labels still incomplete |
| `evaluate_classifier.py` | Computes real precision / recall / F1 against the hand-checked labels. Source of the 0.52 / 0.62 figures. | **Yes**: rerun after labeling |
| `build_train_sample.py` | Draws 515 findings, stratified by tool and severity, for an LLM to label (`train_sample.json`). | **Yes**: source of the label experiment |
| `add_train_labels.py` | Appends the LLM's real/noise labels to `train_labels.jsonl`, refusing duplicates. | **Yes**: same experiment |
| `train_on_agent_labels.py` | Trains a candidate model on the LLM labels and compares it with the shipped one (AUC 0.78 → 0.84, recall 0.62 → 0.51; not shipped). | **Yes**: source of those figures |
| `blind_check.py` | Shows 50 of the LLM-labelled findings without its answer and measures agreement (94%, kappa 0.89). | **Yes**: source of those figures |
| `inspect_classifier.py` | Ad-hoc debugging: prints one repo's high-severity findings ranked by model confidence. Hardcodes `repo_id=9`. | No: throwaway, kept in git history |
| `inspect_classifier2.py` | Near-duplicate of the above, one day later. | No: throwaway |

### AI summaries

| Script | What it does | Still needed? |
|---|---|---|
| `backfill_summaries.py` | Writes AI summaries for stored scans without rescanning; `--watch` keeps it running for new scans. The live server cannot host the model, so this runs on a laptop through an SSH tunnel. | **Yes**: how the live site gets summaries |
| `evaluate_summaries.py` | Scores summaries against nine mechanical checks (invented numbers, files or tools, calling a repo safe…). Source of "15 of 20". | **Yes**: rerun after a prompt change |

### Threshold calibration: keep these

| Script | What it does | Still needed? |
|---|---|---|
| `calibrate_thresholds.py` | Derives the overall `Safe/Low/Medium/High/Critical` cutoffs from the real corpus. **`scanner.py` cites it in a comment as the source of those numbers.** | **Yes**: this is where 20/80/300 came from |
| `calibrate_category_thresholds.py` | Same, per axis. The two axes have very different score scales, so one threshold set for both would make malware always look mild. | **Yes**: justifies the per-axis split |

### Corpus maintenance

| Script | What it does | Still needed? |
|---|---|---|
| `rescan_via_queue.py` | Rescans every stored repo **through the scan queue**, one at a time, recording each repo's result before and after. Safe on the live server: visitors wait behind at most one rescan. | **Yes**: how the live site is rescanned |
| `batch_scan.py` | Runs the full pipeline over many repos in its own process. Do not use beside a running worker on the 4GB server. | Local use only |
| `recompute_scores.py` | Recomputes `risk_scores` and backfills `scan_results.confidence` without rescanning. | Occasionally: after a scoring change |
| `recompute_category_scores.py` | Same, for the two per-axis scores. | Occasionally |
| `rescan_yara_dep.py` | Re-runs **only** YARA + dep_checker against stored repos. Cannot fix Bandit/Semgrep data. | Occasionally |
| `mark_rescanned.py` | Bumps `scanned_at` and appends a `scan_history` row after a targeted rescan. | Occasionally |
| `dedupe_repositories.py` | Consolidates duplicate `(owner, repo_name)` rows, keeping the newest. | Rarely: a past cleanup |
| `update_yara_forge.py` | Downloads the latest YARA Forge core release into `rules/forge/`, refusing one the local yara cannot compile. | When refreshing the rules |

### Deployment

| Script | What it does | Still needed? |
|---|---|---|
| `db/export_seed.py` | Exports a slice of the live DB as `db/seed_data.sql.gz`, which Docker loads into a fresh MySQL container. | **Yes**: rerun when the seed goes stale |
| `extension/build.sh` + `extension/package.py` | Assemble the Chrome and Firefox extensions (`extension/dist/`), then zip them into `static/downloads/` for the site's download section. | **Yes**: after an extension change |

### Generated / disposable

`__pycache__/` (bytecode, regenerates), `batch_scan.log` (scan run history, gitignored),
`config.py` and `.env` (your credentials, gitignored).

---

## System Workflow

```text
Visitor submits a GitHub URL (the form carries a CSRF token)
↓
app.py checks the URL and the repository's size, and queues a job (scan_jobs table)
↓
worker.py picks up the job (one scan at a time); the page shows live progress
↓
Fetch repository information (GitHub API) → shallow clone → remove symlinks
↓
Extract archives (zip/7z/rar, trying the password "infected") → remove symlinks again
↓
Run the detectors
    Bandit · Semgrep · YARA (own rules + YARA Forge) · ClamAV · GuardDog
    File name check · Hidden-payload decoder (re-scanned by YARA and ClamAV)
    Dependency checker (pip-audit/OSV, typosquats, unpinned installs)
↓
Filter noise (tests, docs, examples; vendored code downgraded) and mark
rule files and blocklists as references
↓
Classifier scores each finding's likelihood of being real
↓
Extract indicators of compromise → optional abuse.ch lookups
↓
Score the two verdicts (vulnerability, malicious pattern) → save to MySQL
↓
Delete the clone → report page; the AI summary is added afterwards if Ollama is available
```

---

## Collaborator Guide

### Every time you start working

```bash
cd maldet
source venv/bin/activate
python3 app.py
```

### Adding a new detection tool

1. Write your function in `scanner.py`
2. Return findings in this format:

```python
{
    "tool": "your_tool_name",
    "severity": "high" | "medium" | "low",
    "issue_text": "Description of the issue",
    "filename": "path/to/file",
    "line_number": 0,
    "code_snippet": "relevant code here"
}
```

3. Call your function inside `scan_repo()` and append it to `findings`,
   before `filter_noise()` runs.
4. If the tool is missing, times out or fails, return
   `engine_incomplete_finding(...)` instead of an empty list, so a broken
   engine never looks like a clean result.
5. Register the tool's name in `scanner.TOOL_CATEGORY` (which verdict it
   counts towards) and in `templates/detail.html`'s `engines` table, and add
   its stage to `templates/scan_status.html` with the exact `report()` text.
6. Add tests in `tests/`, in both directions: things it must catch and
   things it must leave alone.
7. If it needs a new Python package, add that one line to `requirements.txt`.
   Do not use `pip freeze`, which would pin every package in your
   environment.

### Changing the database

- Update `schema.sql` whenever you modify the database.
- Do not change the database structure without updating the schema file.

Reload the schema:

```bash
mysql -u fypuser -p < schema.sql
```

### Branch rules

- `main` → stable code; it is what the live server runs
- `haikal` → the working branch, merged into `main` by pull request
- `feature/xxx` or `fix/xxx` → one change per branch, pull-requested
  straight into `main`

There is no `dev` branch: it was retired in August 2026.

Example:

```bash
git checkout -b feature/dep-checker origin/main
git add dep_checker.py tests/test_dep_checker.py
git commit -m "Add dependency checker"
git push -u origin feature/dep-checker
```

Then open a Pull Request into `main` on GitHub.

### Pull Request rules

- Run the tests before creating a PR: `python3 -m unittest discover -s tests -t .`
- One feature per PR.
- Update the README if installation steps change, and `schema.sql` if the
  database changes.
- Never commit `config.py`, `.env`, `venv/` or any credentials. The one
  `.pkl` that belongs in git is `model/risk_classifier.pkl`, the trained
  model the scanner loads.

---

## Common Issues & Fixes

### (venv) not showing

```bash
source venv/bin/activate
```

### Semgrep not detecting anything

```bash
semgrep login
```

### ClamAV signatures outdated

```bash
sudo systemctl stop clamav-freshclam
sudo freshclam
sudo systemctl start clamav-freshclam
```

### MySQL connection refused

```bash
sudo systemctl start mysql
```

### Git push asking for password

Use your GitHub Personal Access Token instead of your GitHub account password.

To save it:

```bash
git config --global credential.helper store
```

### Repository clone timeout

- Check your internet connection.
- Make sure your GitHub token is valid and has not expired.
- Very large repositories are slow: the scan form warns at 1,000 MB and
  refuses at 5,000 MB (`MALDET_REPO_WARN_MB`, `MALDET_REPO_MAX_MB`).

### A report says an engine's "scan incomplete"

That engine did not run or did not finish, and the report says so rather
than pretending it found nothing. The finding's snippet holds the engine's
own error. Common causes: the tool is not installed, ClamAV has no
signatures yet (`SKIP_FRESHCLAM=1`), or a scan hit its time limit
(`MALDET_YARA_TIMEOUT`, default 300s per rule set).

---

## Team

- **Haikal Hakimi** (Skidotus): team lead, back-end developer
- **Abdul Ariff**: front-end developer
- **Aleena Syakila**: technical writer and presenter
- **Adam Akmal**: research and documentation support

## Supervisor

- Sir Muhammad Luqman

## Institution

- German-Malaysian Institute: Diploma in Cyber Security Technology

---

## License

Academic use only — Final Year Project (Diploma).
