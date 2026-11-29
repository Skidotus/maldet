import os
import re
import subprocess
import shutil
import json
import tempfile
import requests
import pymysql
from config import GITHUB_TOKEN, DB_HOST, DB_USER, DB_PASSWORD, DB_NAME
from db_connect import DB_PORT
from dep_checker import check_dependencies
import ioc_extractor
import llm_summary
import payload_decoder
import reference_files
import filename_tricks

HEADERS   = {"Authorization": f"token {GITHUB_TOKEN}"} #recall token later
# Not a hardcoded "/tmp/..." literal: gettempdir() honours TMPDIR, which is
# what a container sets, and the directory itself is created by
# ensure_scratch_dir() rather than trusted to already be safe.
CLONE_DIR = os.path.join(tempfile.gettempdir(), "maldet_scan_temp")


def ensure_scratch_dir(path):
    """Create `path` as a private directory, or refuse to use it.

    The system temp directory is world-writable, so plain
    makedirs(exist_ok=True) will adopt whatever is already sitting at that
    name -- including a directory another user created first, or a symlink
    pointing somewhere else entirely. Everything written underneath is an
    untrusted repository's own files, so that is worth one check: bail if it
    is not a real directory we own, and force 0700 so nothing else can read
    a clone mid-scan or swap a file under a detector.
    """
    if os.path.islink(path) or (os.path.exists(path) and not os.path.isdir(path)):
        raise RuntimeError(f"Scratch path {path} exists and is not a directory")
    os.makedirs(path, mode=0o700, exist_ok=True)
    # makedirs' mode is masked by umask, and it leaves an existing directory's
    # permissions alone, so set them explicitly either way.
    os.chmod(path, 0o700)
    if hasattr(os, "getuid") and os.stat(path).st_uid != os.getuid():
        raise RuntimeError(f"Scratch path {path} is not owned by this user")
    return path

#DB

def get_db():
    return pymysql.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME,
        cursorclass=pymysql.cursors.DictCursor
    )


# pull repo info from API

def get_repo_info(repo):
    try:
        url = f"https://api.github.com/repos/{repo}"
        data = requests.get(url, headers=HEADERS, timeout=10).json()
        if "name" not in data:
            raise ValueError(f"Repo not found or private: {repo}")
        return {
            "name" : data["name"],
            "owner": data["owner"]["login"],
            "language" : data.get("language", "Unknown"),
            "stars" : data.get("stargazers_count", 0),
            "last_pushed" :data.get("pushed_at", "")[:19].replace("T", " ")
        }
    except Exception as e:
        raise RuntimeError(f"Failed to get repo info : {e}")
    

#Clone repo

# Scans run in a worker process, so a longer timeout no longer means a longer
# blocked request. Raised from 300s after the 2026-10-07 rescan lost three
# large repos to it; 900s did not save them either, and the cause turned out
# to be the dull one after two wrong guesses, so it is recorded here to stop
# a third.
#
# It is not server-side pack generation, and not rate limiting. Observed with
# `git clone --progress`: git sits in "Receiving objects" transferring
# steadily at 36-45 KiB/s. Measured on the same connection, sustained over
# 60s each: codeload.github.com 46 KB/s, raw.githubusercontent.com 124 KB/s,
# a CDN 119 KB/s. The clone rate matches codeload almost exactly, so this is
# simply a slow link whose slowest path happens to be the one git pack data
# comes from. At 40 KB/s, 719MB takes ~5 hours and 2,172MB takes ~15.
#
# Nothing is wrong with those repositories, and no timeout fixes a link.
# They want a faster connection -- the deployment VPS, not this dev VM -- so
# rescanning them belongs with the VPS work rather than with a bigger number
# here. 900s remains a compromise: generous for a normal repo on a poor
# connection, short enough not to hold the worker for an hour.
CLONE_TIMEOUT = int(os.environ.get("MALDET_CLONE_TIMEOUT", "900"))

def clone_repo(repo):
    ensure_scratch_dir(CLONE_DIR)
    path = os.path.join(CLONE_DIR, repo.replace("/", "_"))
    if os.path.exists(path):
        shutil.rmtree(path)
    print(f"Cloning {repo}...")
    try:
        result = subprocess.run(
            ["git", "clone", "--depth=1",
             # Check symlinks out as small text files holding the target
             # path, never as links. See remove_symlinks().
             "-c", "core.symlinks=false",
             f"https://github.com/{repo}.git", path],
            capture_output=True, timeout=CLONE_TIMEOUT
        )
    except subprocess.TimeoutExpired:
        # git leaves the partial clone on disk when killed for a timeout —
        # clean it up now rather than leaving debris under CLONE_DIR
        shutil.rmtree(path, ignore_errors=True)
        raise RuntimeError(
            f"Clone timed out after {CLONE_TIMEOUT}s — "
            "the repository may be too large for a shallow clone."
        )
    if result.returncode != 0:
        raise RuntimeError(f"Clone failed: {result.stderr.decode()}")
    remove_symlinks(path)
    return path


def remove_symlinks(root):
    """Delete every symlink under `root` and return how many there were.

    Git stores symlinks, and their target can be any path on this machine. A
    repository containing `x.py -> /app/config.py` made Bandit read this
    server's own config.py, flag DB_PASSWORD as a hardcoded password and save
    those lines as the finding's code snippet, which the report page then
    published. YARA follows links the same way. So no detector is ever shown
    one: the clone asks git not to create them (core.symlinks=false), and
    this sweep removes any that exist anyway, including ones an extracted
    archive brings with it. Only the link is removed, never its target."""
    removed = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            full = os.path.join(current, name)
            if os.path.islink(full):
                try:
                    os.unlink(full)
                    removed += 1
                except OSError as e:
                    # A link that cannot be removed must not be scanned.
                    raise RuntimeError(f"Could not remove symlink in clone: {e}")
        # Do not walk into a directory that was a link (already removed).
        dirs[:] = [d for d in dirs if os.path.isdir(os.path.join(current, d))]
    if removed:
        print(f"    Removed {removed} symlink(s) from the scan directory")
    return removed


#Extract archives

def extract_archives(repo_path, password="infected"):
    print(" Extracting archives...")
    count = 0
    for root, dirs, files in os.walk(repo_path):
        for file in files:
            # lower() so an uppercase/mixed-case extension (.ZIP, .Rar) isn't
            # skipped — a trivial evasion otherwise, and malicious archives
            # are exactly where that matters. '.rar' was previously written
            # as 'rar' with no dot, which matched any filename ending in
            # those three letters rather than the extension.
            if file.lower().endswith(('.zip', '.7z', '.rar')):
                filepath = os.path.join(root,file)
                ext = file.rsplit('.', 1)[-1]
                extract_dir = filepath.replace(f'.{ext}' , '_extracted')
                try:
                    result = subprocess.run(
                        ['7z' , 'x' , f'-p{password}',
                         filepath, f'-o{extract_dir}' , '-y'],
                         capture_output=True, text=True, timeout=30
                    )
                    if result.returncode == 0:
                        count += 1
                        print(f"    Extracted: {file}")
                    else:
                        print(f"    Skipped: {file}")
                except Exception as e:
                    print(f"    Archive error ({file}): {e}")
                finally:
                    # Archives can carry symlinks too, and a failed or
                    # timed-out extraction may have written some already.
                    if os.path.isdir(extract_dir) and not os.path.islink(extract_dir):
                        remove_symlinks(extract_dir)
    print(f"    Extracted {count} archive(s)")

def engine_incomplete_finding(tool, name, why, detail=""):
    """A visible marker for an engine that did not run, or did not finish.

    Every engine used to print its failure to the worker's log and return an
    empty list, which the report cannot tell apart from "ran and found
    nothing". YARA got yara_incomplete_finding() after a timeout made WebKit
    look clean; this is the same idea for the other engines.

    `why` is a fixed phrase per cause, so issue_text is stable (it is the
    classifier's rule-frequency key). Anything that varies between scans,
    such as the engine's own error message, goes in `detail`, shown as the
    snippet. Medium, like the YARA marker: enough that the affected verdict
    cannot read "Nothing found" while a whole engine is missing from it."""
    return {
        "tool":         tool,
        "severity":     "medium",
        "issue_text":   (f"{name} scan incomplete: {name} {why}, so its checks are "
                         f"missing or partial in this report. Having no {name} "
                         f"findings here does not mean there is nothing to find."),
        "filename":     "",
        "line_number":  0,
        "code_snippet": (detail or "").strip()[:500],
    }


WHY_NOT_INSTALLED = "is not installed on this server"
WHY_NO_OUTPUT     = "produced no readable output"
WHY_FAILED        = "could not be run"


def why_timed_out(seconds):
    return f"stopped at its {seconds}s time limit"


# Bandit functionality

BANDIT_TIMEOUT = int(os.environ.get("MALDET_BANDIT_TIMEOUT", "120"))


def run_bandit(path):
    print("  Running Bandit...")
    findings = []
    result = None
    try:
        result = subprocess.run(
            ["bandit", "-r", path, "-f", "json", "-q"],
            capture_output=True, text=True, timeout=BANDIT_TIMEOUT
        )
        data = json.loads(result.stdout)
        for issue in data.get("results", []):
            findings.append({
                "tool":         "bandit",
                "severity":     issue["issue_severity"].lower(),
                "issue_text":   issue["issue_text"],
                "filename":     issue["filename"].replace(path, ""),
                "line_number":  issue.get("line_number", 0),
                "code_snippet": issue.get("code", "").strip(),
                # Bandit's own estimate of how likely the match is a real
                # problem rather than a pattern coincidence.
                "tool_confidence": normalize_tool_confidence(issue.get("issue_confidence")),
            })
    except FileNotFoundError:
        print("    Bandit SKIPPED: bandit is not installed")
        findings.append(engine_incomplete_finding("bandit", "Bandit", WHY_NOT_INSTALLED))
    except subprocess.TimeoutExpired:
        print(f"    Bandit DID NOT FINISH: timed out after {BANDIT_TIMEOUT}s")
        findings.append(engine_incomplete_finding("bandit", "Bandit",
                                                  why_timed_out(BANDIT_TIMEOUT)))
    except json.JSONDecodeError:
        # Not "no Python files": Bandit prints valid JSON with an empty
        # result list for those. Unreadable output means it broke.
        print("    Bandit DID NOT RUN: no readable output")
        findings.append(engine_incomplete_finding(
            "bandit", "Bandit", WHY_NO_OUTPUT, result.stderr if result else ""))
    except Exception as e:
        print(f"    Bandit error: {e}")
        findings.append(engine_incomplete_finding("bandit", "Bandit", WHY_FAILED,
                                                  type(e).__name__))
    print(f"    Bandit found {len(findings)} issues")
    return findings

#severity functionality

def normalize_severity(severity):
    severity = severity.lower()
    if severity in ["error", "high", "critical"]:
        return "high"
    elif severity in ["warning", "medium"]:
        return "medium"
    elif severity in ["info", "low", "note"]:
        return "low"
    else:
        return "low"


def normalize_tool_confidence(value):
    """Bandit and Semgrep both rate their own matches LOW/MEDIUM/HIGH.
    Anything else -- missing, or a tool that has no such rating -- is None,
    which the classifier sees as "unknown".

    Anything that is not a string counts as missing. In a DataFrame mixing
    Bandit/Semgrep findings (which have a confidence) with YARA or
    dep_checker ones (which do not), pandas stores the gaps as NaN -- a
    float, which is truthy, so `(value or "").strip()` crashed every real
    scan at the scoring step."""
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    return value if value in ("low", "medium", "high") else None

# dep_checker's issue_text always embeds the specific package/version/CVE id
# (e.g. "Loose version constraint: 'requests>=2.0'"), so no two are ever
# textually identical — unlike bandit/semgrep/yara, which emit fixed rule
# descriptions. The FP classifier (train_classifier.py) needs a stable
# "finding type" key instead of raw text for both training and live scoring,
# so this lives here as the shared, canonical definition.
DEP_CHECKER_CATEGORIES = [
    ("CVE found:", "CVE found in dependency"),
    ("Direct URL install detected", "Direct URL install"),
    ("Typosquatting:", "Typosquatting"),
    ("Unpinned dependency:", "Unpinned dependency"),
    ("Loose version constraint:", "Loose version constraint"),
    # setup.py/npm-hook findings embed a variable name/hook/class before the
    # fixed wording (e.g. "setup.py calls {name}(...)"), so these are matched
    # as a substring anywhere in the text rather than a startswith prefix —
    # added when check_setup_py/check_npm_install_hooks were introduced,
    # since without these they all fell into "dep_checker: other" together,
    # burying exactly the rare install-time-execution findings this exists
    # to surface.
    ("setup.py overrides the install process", "setup.py install-command override"),
    ("setup.py calls", "setup.py dangerous install-time call"),
    ("runs automatically on npm install and", "npm install hook (dangerous pattern)"),
    ("worth a manual look", "npm install hook (informational)"),
]

def frequency_key(tool, issue_text):
    if tool == "dep_checker":
        for marker, category in DEP_CHECKER_CATEGORIES:
            if marker in issue_text:
                return category
        return "dep_checker: other"
    return issue_text

#Filter noise for less false positive
#Check back later for improvement. Consult with group member.

NOISE_RULES = [
    "Try, Except, Pass detected.",
    "Use of assert detected.",
    "Possible hardcoded password: 'password'",
    "Possible hardcoded password: 'secret'",
    "Consider possible security implications associated with pickle module.",
    "Consider possible security implications associated with md5 module.",
    "Standard pseudo-random generators are not suitable for security/cryptographic purposes.",
    "Audit url open for permitted schemes.",
    "A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary code.",
]

# Whole path SEGMENTS (directory or file names) that mark a finding as
# scaffolding rather than real application code.
#
# These are matched as complete segments, never as substrings. The previous
# version of this check was `any(p in filename.lower() for p in IGNORE_PATHS)`
# over a list that included "doc" and "test", which silently discarded every
# finding in:
#     /Dockerfile, /docker-compose.yml, /docker/*   ("doc" inside "docker")
#     /documents.py, /doctor.py                     ("doc" again)
#     /latest.py, /testimonials.py                  ("test" inside them)
# Dockerfiles are squarely in scope for this tool — curl|sh piping, baked-in
# secrets, running as root — so that was a real false-negative hole, and it
# hit 813 distinct filenames in the scan corpus. Segment matching fixes it
# without loosening the actual test/docs exclusions.
IGNORE_PATH_SEGMENTS = frozenset({
    "test", "tests", "testing", "__tests__",
    "doc", "docs",
    "example", "examples",
    "migration", "migrations",
    "locale", "locales",
    "fixture", "fixtures",
})

# Files that are test scaffolding by their own name regardless of directory:
# pytest's test_*.py / conftest.py, Go's *_test.go, JS/TS's *.test.js and
# *.spec.ts. Anchored so "latest.py" and "testimonials.py" don't match.
IGNORE_FILENAME_RE = re.compile(
    r"""^(?:
          test_[^/]*                  # test_foo.py
        | conftest\.py                 # pytest fixture module
        | [^/]*_test\.[a-z0-9]+        # foo_test.go, foo_test.py
        | [^/]*\.(?:test|spec)\.[a-z0-9]+  # foo.test.js, foo.spec.ts
    )$""",
    re.VERBOSE | re.IGNORECASE,
)


def is_ignored_path(filename):
    """True if this finding sits in test/docs/example scaffolding rather than
    real application code.

    Shared with train_classifier.py's weak labeling on purpose — this logic
    used to be written out twice, and when the substring bug above was
    present in both copies the classifier was actively *trained* to treat
    Dockerfile findings as noise. One definition, one place to fix.
    """
    parts = [p for p in (filename or "").lower().replace("\\", "/").split("/") if p]
    if not parts:
        return False
    # any directory along the path
    if any(p in IGNORE_PATH_SEGMENTS for p in parts[:-1]):
        return True
    basename = parts[-1]
    return (basename in IGNORE_PATH_SEGMENTS
            or bool(IGNORE_FILENAME_RE.match(basename)))


# Directories that hold code the repository's author copied in rather than
# wrote: vendored libraries, installed packages, and build output. Same
# whole-segment matching as IGNORE_PATH_SEGMENTS, for the same reason.
VENDOR_PATH_SEGMENTS = frozenset({
    "vendor", "vendors", "third_party", "thirdparty", "third-party",
    "node_modules", "bower_components", "site-packages",
    "dist", "build",
})

# Minified or bundled files: machine-generated, one enormous line, and
# almost always a copy of somebody else's library.
VENDOR_FILENAME_RE = re.compile(
    r"[.-]min\.(?:js|css|mjs)$|\.bundle\.(?:js|mjs)$", re.IGNORECASE
)


def is_vendored_path(filename):
    """True if this finding sits in code the repo copied in, not code its
    author wrote. Unlike is_ignored_path() this never drops a finding: a
    committed node_modules is a classic place to hide a payload, so
    filter_noise() only lowers the severity of *vulnerability* findings here
    and leaves the malware detectors alone. Shared with train_classifier.py
    as a feature, so scan-time and training-time cannot disagree."""
    parts = [p for p in (filename or "").lower().replace("\\", "/").split("/") if p]
    if not parts:
        return False
    if any(p in VENDOR_PATH_SEGMENTS for p in parts[:-1]):
        return True
    return bool(VENDOR_FILENAME_RE.search(parts[-1]))


SEVERITY_ONE_STEP_DOWN = {"high": "medium", "medium": "low", "low": "low"}


def filter_noise(findings):
    filtered = []

    for f in findings:
        # Skip known low-value Bandit rules
        if f["issue_text"] in NOISE_RULES:
            continue

        # Skip ALL findings from test/docs/locale files
        if is_ignored_path(f["filename"]):
            continue

        # Downgrade SHA1/MD5 from high to medium
        if any(h in f["issue_text"] for h in ["SHA1", "sha1", "MD5", "md5"]):
            f["severity"] = "medium"

        # Downgrade chmod from high to medium
        if "Chmod" in f["issue_text"] or "chmod" in f["issue_text"]:
            f["severity"] = "medium"

        # Copied-in library code: a coding flaw there is the library's, not
        # this author's, so vulnerability findings drop one step. Malware
        # findings keep their severity -- see is_vendored_path().
        if is_vendored_path(f["filename"]) and finding_category(f) == "vulnerability":
            sev = normalize_severity(f.get("severity") or "low")
            f["severity"] = SEVERITY_ONE_STEP_DOWN[sev]

        # YARA severities used to be hardcoded in run_yara() and manually
        # downgraded here for the noisy ones (detect_downloader,
        # detect_credential_harvester). Severity now comes straight from
        # each rule's own meta.severity in rules.yar — detect_downloader is
        # "low" from the start, and detect_credential_harvester earned back
        # "high" by requiring a network-send signal too, not just an env
        # read. Downgrading here would undo that precision, so it's gone.

        filtered.append(f)

    return filtered

#Semgrep functionality


# Ceiling for semgrep's own memory use, in MB. Tunable because the right
# value is hardware-dependent: generous on a dev box, essential on the 4GB
# VPS this deploys to.
SEMGREP_MAX_MEMORY_MB = int(os.environ.get("MALDET_SEMGREP_MAX_MEMORY", "1500"))


SEMGREP_TIMEOUT = int(os.environ.get("MALDET_SEMGREP_TIMEOUT", "300"))


def run_semgrep(path):
    print("  Running Semgrep (this may take a few minutes)...")
    findings = []
    result = None
    try:
        result = subprocess.run(
            ["semgrep", "--config=auto", path, "--json", "--quiet",
             # Measured at 1,976MB peak on a trivial directory -- the largest
             # single consumer in the pipeline, against 4GB on the deployment
             # VPS. Semgrep skips files it cannot fit in this budget rather
             # than failing, so the cost of the cap is a few unscanned large
             # files instead of the OOM killer taking out MySQL mid-scan.
             "--max-memory", str(SEMGREP_MAX_MEMORY_MB)],
            capture_output=True, text=True, timeout=SEMGREP_TIMEOUT
        )

        # Show stderr so we can see what Semgrep is doing
        if result.stderr:
            print(f"    Semgrep status: {result.stderr[:200]}")

        data = json.loads(result.stdout)
        for issue in data.get("results", []):
            findings.append({
                "tool":         "semgrep",
                "severity": normalize_severity(issue.get("extra", {}).get("severity", "low")),
                "issue_text":   issue.get("extra", {}).get("message", ""),
                "filename":     issue.get("path", "").replace(path, ""),
                "line_number":  issue.get("start", {}).get("line", 0),
                "code_snippet": issue.get("extra", {}).get("lines", "").strip(),
                # Registry rules carry the rule author's confidence in their
                # metadata; many older rules omit it (stored as NULL).
                "tool_confidence": normalize_tool_confidence(
                    issue.get("extra", {}).get("metadata", {}).get("confidence")),
            })
        # 0 is a normal run and 1 is "findings" under --error. Anything
        # higher is semgrep's own failure (2 fatal, 7 no rules fetched, ...):
        # it still prints JSON, usually with no results, which read as clean.
        if result.returncode >= 2:
            errors = data.get("errors") or []
            detail = (errors[0].get("message") if errors and isinstance(errors[0], dict)
                      else "") or result.stderr
            print(f"    Semgrep DID NOT FINISH: exit code {result.returncode}")
            findings.append(engine_incomplete_finding(
                "semgrep", "Semgrep", "stopped with an error", detail))
    except FileNotFoundError:
        print("    Semgrep SKIPPED: semgrep is not installed")
        findings.append(engine_incomplete_finding("semgrep", "Semgrep", WHY_NOT_INSTALLED))
    except json.JSONDecodeError:
        print("    Semgrep DID NOT RUN: no readable output")
        findings.append(engine_incomplete_finding(
            "semgrep", "Semgrep", WHY_NO_OUTPUT, result.stderr if result else ""))
    except subprocess.TimeoutExpired:
        print(f"    Semgrep DID NOT FINISH: timed out after {SEMGREP_TIMEOUT}s")
        findings.append(engine_incomplete_finding("semgrep", "Semgrep",
                                                  why_timed_out(SEMGREP_TIMEOUT)))
    except Exception as e:
        print(f"    Semgrep error: {e}")
        findings.append(engine_incomplete_finding("semgrep", "Semgrep", WHY_FAILED,
                                                  type(e).__name__))
    print(f"    Semgrep found {len(findings)} issues")
    return findings

    # YARA

YARA_MATCH_LINE = re.compile(r"^(\S+)\s+\[(.*?)\]\s+(.+)$")

# Per rule set. The previous 120s/180s limits were exceeded by the two
# largest repos in the corpus (WebKit; vxunderground/MalwareSourceCode, a
# malware collection), and a timeout used to discard everything YARA had
# already printed -- the repo then showed no YARA findings at all, which
# reads exactly like a clean result.
YARA_TIMEOUT = int(os.environ.get("MALDET_YARA_TIMEOUT", "300"))


def _run_yara_capture(cmd, timeout=None):
    """Run yara and return (stdout, timed_out). On a timeout the matches
    printed before the kill are kept rather than thrown away; a final line
    cut off mid-write is dropped, since it may name a truncated path.

    stdbuf -oL makes yara write each match as it finds it. Without it, yara
    block-buffers stdout into the pipe and a kill loses the whole buffer --
    measured: 0 of the matches already found survived a timeout without
    stdbuf, versus all of them with it."""
    if shutil.which("stdbuf"):
        cmd = ["stdbuf", "-oL"] + cmd
    try:
        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=timeout or YARA_TIMEOUT)
        if result.returncode != 0 and result.stderr.strip():
            print(f"    YARA stderr: {result.stderr.strip()[:200]}")
        return result.stdout, False
    except subprocess.TimeoutExpired as e:
        out = e.stdout or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        if out and not out.endswith("\n"):
            out = out[:out.rfind("\n") + 1]
        return out, True


def yara_incomplete_finding(rule_set, seconds):
    """A visible marker for a YARA run that hit its time limit, so a partial
    scan can never pass for a clean one."""
    return {
        "tool":         "yara",
        "severity":     "medium",
        "issue_text":   (f"YARA scan incomplete: the {rule_set} rules stopped after the "
                         f"{seconds}s time limit on this repository, so YARA results are "
                         f"partial. Matches found before the limit are listed; the rest "
                         f"of the repository was not checked by these rules."),
        "filename":     "",
        "line_number":  0,
        "code_snippet": "",
    }


def run_yara(path):
    print("  Running YARA...")
    rules_file = os.path.join(os.path.dirname(__file__), "rules.yar")
    findings   = []
    if not os.path.exists(rules_file):
        print("    YARA: rules.yar not found, skipping")
        return findings
    try:
        # -m prints each rule's meta (severity, description) alongside the
        # match, so severity lives in rules.yar itself — adding a rule
        # there doesn't need a code change here.
        stdout, timed_out = _run_yara_capture(["yara", "-m", "-r", rules_file, path])
        if timed_out:
            print(f"    YARA: timed out after {YARA_TIMEOUT}s, keeping partial results")
            findings.append(yara_incomplete_finding("MalDet behaviour", YARA_TIMEOUT))
        for line in stdout.strip().split("\n"):
            if not line:
                continue
            match = YARA_MATCH_LINE.match(line)
            if not match:
                continue
            rule_name, meta_str, filename = match.groups()
            meta = dict(re.findall(r'(\w+)="([^"]*)"', meta_str))

            findings.append({
                "tool":         "yara",
                "severity":     meta.get("severity", "medium"),
                "issue_text":   f"YARA rule matched: {rule_name} — {meta.get('description', '')}",
                "filename":     filename.replace(path, ""),
                "line_number":  0,
                "code_snippet": ""
            })
    except Exception as e:
        print(f"    YARA error: {e}")
    print(f"    YARA found {len(findings)} matches")

    forge = run_yara_forge(path)
    return findings + forge


# MITRE ATT&CK: the shared catalogue of attacker techniques that security
# teams name findings by. Each rules.yar rule carries `attack = "T1105,..."`
# in its meta; a finding is labelled from that at render time, by the rule
# name in its issue_text, so stored findings from before the labels existed
# get them too and nothing in the database or the classifier changes. Only
# MalDet's own behaviour rules are labelled: Forge rules fingerprint known
# tools rather than techniques, and a match in a rule file or blocklist
# describes a technique rather than using one. The names are ATT&CK's own
# (v15); a technique ID links to attack.mitre.org.
ATTACK_NAMES = {
    "T1027":     "Obfuscated Files or Information",
    "T1055":     "Process Injection",
    "T1059":     "Command and Scripting Interpreter",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1105":     "Ingress Tool Transfer",
    "T1115":     "Clipboard Data",
    "T1140":     "Deobfuscate/Decode Files or Information",
    "T1496":     "Resource Hijacking",
    "T1497":     "Virtualization/Sandbox Evasion",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1543.001": "Create or Modify System Process: Launch Agent",
    "T1546.004": "Event Triggered Execution: Unix Shell Configuration Modification",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1555.003": "Credentials from Password Stores: Credentials from Web Browsers",
    "T1622":     "Debugger Evasion",
}
RULES_PATH = os.path.join(os.path.dirname(__file__), "rules.yar")
_rule_attack = None


def _load_rule_attack():
    """{rule name: [technique ids]} from rules.yar's meta, read once."""
    global _rule_attack
    if _rule_attack is None:
        _rule_attack = {}
        try:
            with open(RULES_PATH, encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            return _rule_attack
        for name, body in re.findall(r"^rule (\w+)\s*\{(.*?)^\s*strings:", text, re.M | re.S):
            m = re.search(r'^\s*attack\s*=\s*"([^"]*)"', body, re.M)
            if m:
                _rule_attack[name] = [t.strip() for t in m.group(1).split(",") if t.strip()]
    return _rule_attack


def attack_techniques(issue_text):
    """ATT&CK techniques for a finding, as [{id, name, url}], or []."""
    text = issue_text or ""
    if text.startswith("Reference in a "):
        return []
    m = re.search(r"\bYARA rule matched: (\w+)", text)
    if not m:
        return []
    return [{"id": t, "name": ATTACK_NAMES.get(t, ""),
             "url": "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"}
            for t in _load_rule_attack().get(m.group(1), [])]


# YARA Forge (https://github.com/YARAHQ/yara-forge): ~5,000 curated public
# rules that fingerprint KNOWN malware families and hacking tools, alongside
# rules.yar's behaviour rules (which are what catch new code). Measured
# 2026-11-03 over 174 scanned repos: hits in 15, every one a malware sample
# collection or offensive tool, none in ordinary code; 97 files flagged that
# ClamAV and rules.yar both missed. Refreshed by update_yara_forge.py; see
# rules/forge/README.md for version and licensing (per-rule, attribution
# required).
FORGE_RULES_PATH = os.path.join(os.path.dirname(__file__), "rules", "forge", "yara-rules-core.yar")
_forge_meta = None

# Forge carries a 0-100 `score` instead of rules.yar's severity. Core only
# contains rules scoring 65+, and 75 is by far the most common.
FORGE_HIGH_SCORE = 75


def _load_forge_meta():
    """rule name -> {score, description}, parsed once from the rules file.
    Read from the file rather than via `yara -m` because Forge descriptions
    contain brackets and quotes that the one-line -m output cannot be split
    on reliably."""
    global _forge_meta
    if _forge_meta is None:
        _forge_meta = {}
        with open(FORGE_RULES_PATH, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        for m in re.finditer(r"^rule\s+(\w+)[^{]*\{\s*meta:(.*?)\n\s*(?:strings|condition)\s*:",
                             text, re.S | re.M):
            body = m.group(2)
            score = re.search(r"\bscore\s*=\s*(\d+)", body)
            desc = re.search(r'\bdescription\s*=\s*"((?:[^"\\]|\\.)*)"', body)
            _forge_meta[m.group(1)] = {
                "score": int(score.group(1)) if score else FORGE_HIGH_SCORE,
                "description": desc.group(1).replace('\\"', '"') if desc else "",
            }
    return _forge_meta


def forge_severity(rule_name, score):
    """Hacking tools (HKTL_ in the rule name, the signature-base convention)
    are medium whatever their score: red-team frameworks and pentest
    references legitimately contain them, and that is a different claim
    from "this repository is malware"."""
    if "HKTL_" in rule_name:
        return "medium"
    return "high" if score >= FORGE_HIGH_SCORE else "medium"


def run_yara_forge(path):
    print("  Running YARA Forge rules...")
    findings = []
    if not os.path.exists(FORGE_RULES_PATH):
        print("    YARA Forge: rules/forge/yara-rules-core.yar not found, skipping")
        return findings
    try:
        meta = _load_forge_meta()
        # -w: Forge rules trip YARA's performance warnings by the hundred,
        # which would bury any real error on stderr.
        stdout, timed_out = _run_yara_capture(["yara", "-w", "-r", FORGE_RULES_PATH, path])
        if timed_out:
            print(f"    YARA Forge: timed out after {YARA_TIMEOUT}s, keeping partial results")
            findings.append(yara_incomplete_finding("YARA Forge", YARA_TIMEOUT))
        for line in stdout.splitlines():
            rule_name, _, filename = line.partition(" ")
            if not filename:
                continue
            m = meta.get(rule_name, {"score": FORGE_HIGH_SCORE, "description": ""})
            label = " [hacking tool]" if "HKTL_" in rule_name else ""
            findings.append({
                "tool":         "yara",
                "severity":     forge_severity(rule_name, m["score"]),
                # Stable per rule (no file name or score in it), because
                # the FP classifier keys its rule-frequency lookup on this.
                "issue_text":   f"YARA Forge rule matched: {rule_name}{label} — {m['description']}",
                "filename":     filename.replace(path, ""),
                "line_number":  0,
                "code_snippet": "",
            })
    except Exception as e:
        print(f"    YARA Forge error: {e}")
    print(f"    YARA Forge found {len(findings)} matches")
    return findings

#ClamAV

# clamscan loads ~3.6M signatures (~39s, see NOTES.md) before it reads a
# single file, so the timeout has to cover that as well as the scan itself.
CLAMAV_TIMEOUT = int(os.environ.get("MALDET_CLAMAV_TIMEOUT", "300"))


def run_clamav(path):
    """Scan with clamscan. Exit codes: 0 clean, 1 virus found, 2 error.

    Every way of not scanning is reported as such rather than as "0 threats".
    The commonest is a missing signature database (a Docker deployment with
    SKIP_FRESHCLAM=1): clamscan then exits 2 on the first line, and parsing
    only the FOUND lines used to turn that into a clean result on every scan.
    """
    print("  Running ClamAV...")
    findings = []
    try:
        result = subprocess.run(
            ["clamscan", "-r", path, "--no-summary"],
            capture_output=True, text=True, timeout=CLAMAV_TIMEOUT
        )
    except FileNotFoundError:
        print("    ClamAV SKIPPED: clamscan is not installed")
        return [engine_incomplete_finding("clamav", "ClamAV", WHY_NOT_INSTALLED)]
    except subprocess.TimeoutExpired:
        print(f"    ClamAV DID NOT FINISH: timed out after {CLAMAV_TIMEOUT}s "
              "(raise MALDET_CLAMAV_TIMEOUT)")
        return [engine_incomplete_finding("clamav", "ClamAV",
                                          why_timed_out(CLAMAV_TIMEOUT))]
    except Exception as e:
        print(f"    ClamAV error: {e}")
        return [engine_incomplete_finding("clamav", "ClamAV", WHY_FAILED,
                                          type(e).__name__)]

    for line in result.stdout.strip().split("\n"):
        if line.endswith(" FOUND"):
            # "<path>: <signature> FOUND" -- split on the last ": " so a
            # colon inside the file path cannot shift the fields.
            file_part, _, sig = line.rpartition(": ")
            findings.append({
                "tool":         "clamav",
                "severity":     "high",
                "issue_text":   f"ClamAV detected: {sig[:-len(' FOUND')].strip()}",
                "filename":     file_part.replace(path, "").strip(),
                "line_number":  0,
                "code_snippet": ""
            })

    if result.returncode == 2 and not findings:
        reason = next((l.strip() for l in result.stderr.splitlines() if l.strip()),
                      "unknown error")
        if "database" in reason.lower():
            reason += " -- signatures missing; run freshclam (or SKIP_FRESHCLAM=0)"
        print(f"    ClamAV DID NOT RUN: {reason}")
        return [engine_incomplete_finding("clamav", "ClamAV",
                                          "stopped with an error", reason)]
    if result.returncode == 2:
        # Some files could not be read, but the scan itself ran.
        print("    ClamAV finished with errors on some files")
    print(f"    ClamAV found {len(findings)} threats")
    return findings

#GuardDog (Datadog) — supply-chain malware heuristics

# GuardDog cannot share this project's virtualenv: it requires click >=8.4.1
# while semgrep pins click ~=8.1.8, and installing it alongside silently
# upgrades click out from under semgrep. It therefore lives in its own
# environment and is invoked as an external command, exactly like yara,
# clamscan and 7z already are. PATH is checked first so a system or Docker
# install wins; the project-local venv is the developer fallback.
GUARDDOG_TIMEOUT = 300
_GUARDDOG_LOCAL = os.path.join(os.path.dirname(__file__), ".venv-guarddog", "bin", "guarddog")


def _guarddog_bin():
    found = shutil.which("guarddog")
    if found:
        return found
    if os.path.exists(_GUARDDOG_LOCAL):
        return _GUARDDOG_LOCAL
    return None


def _guarddog_severity(rule, location, risk_map):
    """GuardDog separates what code *can* do from what it *is* doing, and only
    treats the two together as a real risk — that correlation is the whole
    reason to run it rather than more pattern rules. So a rule that the
    correlation engine surfaced in `risks` carries the severity it assigned;
    an uncorrelated `threat-` rule is medium; anything else is low."""
    risk_severity = risk_map.get((rule, location))
    if risk_severity:
        return normalize_severity(risk_severity)
    return "medium" if rule.startswith("threat-") else "low"


def run_guarddog(path):
    print("  Running GuardDog...")
    findings = []
    binary = _guarddog_bin()
    if binary is None:
        print("    GuardDog SKIPPED: guarddog is not installed")
        return [engine_incomplete_finding("guarddog", "GuardDog", WHY_NOT_INSTALLED)]

    # The ecosystem argument only changes which *metadata* rules apply, and
    # metadata rules need a registry lookup we don't do for a cloned repo.
    # The source-code rules are shared, so `pypi` here scans JavaScript
    # exactly as `npm` would — verified against the same sample.
    cmd = [binary, "pypi", "scan", path, "--output-format", "json"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=GUARDDOG_TIMEOUT)
        # The kernel sandbox is on by default and aborts the scan where it
        # isn't available (common in containers and CI). Retry unsandboxed
        # rather than losing the detector entirely — we are reading files,
        # not executing the package.
        if not result.stdout.strip():
            result = subprocess.run(cmd + ["--no-sandbox"], capture_output=True,
                                    text=True, timeout=GUARDDOG_TIMEOUT)
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        print("    GuardDog DID NOT RUN: no readable output")
        return [engine_incomplete_finding("guarddog", "GuardDog", WHY_NO_OUTPUT,
                                          result.stderr)]
    except subprocess.TimeoutExpired:
        print(f"    GuardDog DID NOT FINISH: timed out after {GUARDDOG_TIMEOUT}s")
        return [engine_incomplete_finding("guarddog", "GuardDog",
                                          why_timed_out(GUARDDOG_TIMEOUT))]
    except Exception as e:
        print(f"    GuardDog error: {e}")
        return [engine_incomplete_finding("guarddog", "GuardDog", WHY_FAILED,
                                          type(e).__name__)]

    # (rule, location) -> severity, for the correlated risks
    risk_map = {
        (r.get("threat_rule"), r.get("threat_location")): r.get("severity")
        for r in data.get("risks", []) or []
    }
    correlated_rules = {rule for rule, _ in risk_map}

    for rule, entries in (data.get("results") or {}).items():
        # A bare capability ("this code can open a socket") is not a finding —
        # by GuardDog's own model it only means something paired with a threat
        # indicator. Reporting them unfiltered would bury the real hits under
        # thousands of low-severity rows, which is the exact problem the rest
        # of this pipeline exists to solve.
        if not entries or (not rule.startswith("threat-")
                           and rule not in correlated_rules):
            continue
        for entry in entries:
            location = entry.get("location", "") or ""
            filename, _, line = location.rpartition(":")
            if not filename:            # no line number in the location
                filename, line = location, "0"
            message = (entry.get("message") or "").strip()
            findings.append({
                "tool":         "guarddog",
                "severity":     _guarddog_severity(rule, location, risk_map),
                "issue_text":   f"{message} [{rule}]" if message
                                else f"GuardDog rule: {rule}",
                "filename":     "/" + filename.lstrip("/"),
                "line_number":  int(line) if line.isdigit() else 0,
                "code_snippet": (entry.get("code") or "").strip(),
            })

    print(f"    GuardDog found {len(findings)} issues")
    return findings

#False-positive classifier (train_classifier.py)

THREAT_INTEL_TOOL = ioc_extractor.THREAT_INTEL_TOOL
FILENAME_TOOL = filename_tricks.TOOL
# Findings that skip the noise classifier and keep p_real 1.0; see score_findings().
EXACT_TOOLS = (THREAT_INTEL_TOOL, FILENAME_TOOL)

MODEL_ARTIFACT_PATH = os.path.join(os.path.dirname(__file__), "model", "risk_classifier.pkl")
_model_artifact = None

def _load_model_artifact():
    global _model_artifact
    if _model_artifact is None:
        if os.path.exists(MODEL_ARTIFACT_PATH):
            import joblib
            _model_artifact = joblib.load(MODEL_ARTIFACT_PATH)
        else:
            _model_artifact = False  # sentinel: tried once, not found
    return _model_artifact or None


# The columns the classifier is trained on, in order. Models saved before
# tool_confidence / is_vendored / tool agreement existed have no
# "feature_cols" entry and fall back to LEGACY_FEATURE_COLUMNS, so an old
# risk_classifier.pkl keeps scoring correctly until it is retrained.
LEGACY_FEATURE_COLUMNS = ["tool", "severity_norm", "repo_frequency",
                          "snippet_length", "issue_text"]
FEATURE_COLUMNS = LEGACY_FEATURE_COLUMNS + [
    "tool_confidence", "is_vendored", "tools_on_line", "tools_on_file",
]


def add_finding_features(df):
    """Adds every per-finding classifier feature except repo_frequency (which
    needs the whole corpus, or the saved lookup) to a DataFrame of findings.
    The one definition used by both train_classifier.py and score_findings(),
    so training and live scoring cannot compute a feature differently.

    tools_on_line / tools_on_file count how many *different* detectors
    flagged the same line / file in the same repo. Two independent tools
    agreeing is far more likely to be a real problem than one rule firing
    alone. Findings with no line number (YARA, ClamAV, manifest checks) count
    as 1 on the line, and are judged by the file-level count instead.
    Without a repo_id column (a live scan, which is one repo) all rows are
    treated as the same repo."""
    import pandas as pd

    for col, default in (("repo_id", 0), ("filename", ""), ("code_snippet", ""),
                         ("line_number", 0), ("tool_confidence", None)):
        if col not in df:
            df[col] = default

    df["tool"]         = df["tool"].fillna("")
    df["issue_text"]   = df["issue_text"].fillna("")
    df["filename"]     = df["filename"].fillna("")
    df["code_snippet"] = df["code_snippet"].fillna("")
    df["severity_norm"]  = df["severity"].fillna("low").apply(normalize_severity)
    df["snippet_length"] = df["code_snippet"].str.len()
    df["tool_confidence"] = (df["tool_confidence"]
                             .apply(normalize_tool_confidence).fillna("unknown"))
    df["is_vendored"] = df["filename"].apply(is_vendored_path).astype(int)

    # Tools disagree on a leading slash ("/requirements.txt" vs
    # "requirements.txt"), which would stop them ever matching.
    k = pd.DataFrame({
        "_repo": df["repo_id"],
        "_file": df["filename"].str.lstrip("/"),
        "_line": pd.to_numeric(df["line_number"], errors="coerce").fillna(0).astype(int),
        "_tool": df["tool"],
    }, index=df.index)
    df["tools_on_file"] = k.groupby(["_repo", "_file"])["_tool"].transform("nunique")
    on_line = k.groupby(["_repo", "_file", "_line"])["_tool"].transform("nunique")
    df["tools_on_line"] = on_line.where(k["_line"] > 0, 1)
    return df


def score_findings(findings):
    """Attaches f["p_real"] = P(real issue, not noise) to each finding using
    the trained classifier. Falls back to p_real=1.0 (no discount, same as
    the old count-everything-equally behavior) if the model hasn't been
    trained yet, so scanning still works without it.

    `findings` must be one repo's findings (or carry repo_id), since the
    tool-agreement features compare each finding to the others passed in.

    A threat-intel match skips the classifier and stays at 1.0: it is an exact
    lookup rather than a heuristic, the model has never seen the tool, and it
    is the one kind of finding that noise-scoring should never talk down.
    Disguised-file-name findings are treated the same way: four exact checks
    that matched none of 171,791 ordinary file names, which the model has no
    training data for either."""
    for f in findings:
        if f["tool"] in EXACT_TOOLS:
            f["p_real"] = 1.0
    all_findings = findings
    findings = [f for f in all_findings if f["tool"] not in EXACT_TOOLS]
    if not findings:
        return all_findings

    artifact = _load_model_artifact()
    if artifact is None:
        for f in findings:
            f["p_real"] = 1.0
        return all_findings

    import pandas as pd
    pipeline          = artifact["pipeline"]
    freq_lookup       = artifact["frequency_lookup"]
    default_frequency = artifact["default_frequency"]
    feature_cols      = artifact.get("feature_cols", LEGACY_FEATURE_COLUMNS)

    df = pd.DataFrame([{
        "repo_id":         f.get("repo_id", 0),
        "tool":            f["tool"],
        "severity":        f.get("severity", "low"),
        "issue_text":      f.get("issue_text") or "",
        "filename":        f.get("filename") or "",
        "line_number":     f.get("line_number") or 0,
        "code_snippet":    f.get("code_snippet") or "",
        "tool_confidence": f.get("tool_confidence"),
    } for f in findings])
    df = add_finding_features(df)
    df["repo_frequency"] = [
        freq_lookup.get((t, frequency_key(t, txt)), default_frequency)
        for t, txt in zip(df["tool"], df["issue_text"])
    ]

    probs = pipeline.predict_proba(df[feature_cols])[:, 1]
    for f, p in zip(findings, probs):
        f["p_real"] = round(float(p), 4)
    return all_findings

#Risk Score calcualtor

SEVERITY_WEIGHT = {"high": 10, "medium": 3, "low": 1}

# A confirmed threat-intel match is worth more than one heuristic "high", which
# at 10 points reads as only Low on the malware axis. The thresholds themselves
# are untouched; these are chosen to land just past them (malware axis: over 100
# is Critical, over 35 is High).
#   MalwareBazaar: this exact file is a known malware sample. 101 = Critical.
#   URLhaus: a URL here is known to have served malware, which is strong but
#   does not prove this repository is the attacker: a security tool or a blocklist
#   can legitimately contain one. 36 = High, capped at 72 so it stays there.
#   ThreatFox (a domain or IP listed as malware infrastructure) is the same
#   kind of evidence and is weighted the same: everything that is not a
#   MalwareBazaar hash shares the URL points and the one cap.
# Worked out from the stored tool and source, not attached to the finding, so
# recompute_scores.py reaches the same number from scan_results alone.
TI_HASH_POINTS = 101
TI_URL_POINTS = 36
TI_URL_POINTS_CAP = 72


def _threat_intel_points(findings):
    matches = [f for f in findings if f["tool"] == THREAT_INTEL_TOOL]
    hashes = sum((f.get("issue_text") or "").startswith(ioc_extractor.SOURCE_MALWAREBAZAAR)
                 for f in matches)
    urls = len(matches) - hashes
    return hashes * TI_HASH_POINTS + min(urls * TI_URL_POINTS, TI_URL_POINTS_CAP)


def _score_findings(findings):
    high   = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low    = sum(1 for f in findings if f["severity"] == "low")

    # Each finding is weighted by how likely the classifier thinks it's a
    # real issue rather than noise, instead of counting every finding
    # equally — replaces the old fixed medium/low caps, which were a blunt
    # fix for the same false-positive-flooding problem this solves directly.
    weighted_score = sum(
        SEVERITY_WEIGHT.get(f["severity"], 1) * f.get("p_real", 1.0)
        for f in findings if f["tool"] != THREAT_INTEL_TOOL
    ) + _threat_intel_points(findings)
    return high, medium, low, round(weighted_score)


def calculate_risk(findings):
    high, medium, low, score = _score_findings(findings)

    # Thresholds recalibrated against the real 196-repo corpus for this
    # formula — see calibrate_thresholds.py. Not the same numbers as the
    # old raw-count formula, since the scale of the score itself changed.
    # Chosen to give a decreasing Safe > Low > Medium > High > Critical
    # shape against real data (13/57/40/26/15 repos respectively).
    if score == 0:     level = "Safe"
    elif score <= 20:  level = "Low"
    elif score <= 80:  level = "Medium"
    elif score <= 300: level = "High"
    else:              level = "Critical"

    return high, medium, low, score, level


# Bandit/Semgrep flag insecure *coding patterns* an attacker could later
# exploit (vulnerability scanning); YARA/ClamAV/dep_checker flag patterns
# that suggest the code itself is trying to do something malicious. These
# are different threat models — "the author made a mistake" vs "the author
# meant it" — and blending them into one score hides which kind of risk is
# actually present. See NOTES.md for the full reasoning.
TOOL_CATEGORY = {
    "bandit":      "vulnerability",
    "semgrep":     "vulnerability",
    "yara":        "malicious_pattern",
    "clamav":      "malicious_pattern",
    "dep_checker": "malicious_pattern",
    "guarddog":    "malicious_pattern",
    "virustotal":  "malicious_pattern",  # legacy tool name from old scans
    THREAT_INTEL_TOOL: "malicious_pattern",
    FILENAME_TOOL: "malicious_pattern",
}

def finding_category(f):
    """Almost always just TOOL_CATEGORY[tool] — except dep_checker's CVE
    findings (from pip-audit), which are a known bug in otherwise-legitimate
    software, not a sign the package is malicious. That's the same
    "attacker exploits a flaw" threat model as Bandit/Semgrep, so it belongs
    on the vulnerability axis even though the rest of dep_checker
    (typosquatting, install-time hooks, etc.) is genuinely malicious-intent
    focused."""
    if f["tool"] == "dep_checker" and (f.get("issue_text") or "").startswith("CVE found:"):
        return "vulnerability"
    return TOOL_CATEGORY.get(f["tool"], "malicious_pattern")

def _level_for(score, thresholds):
    low_max, med_max, high_max = thresholds
    if score == 0:      return "Safe"
    elif score <= low_max:  return "Low"
    elif score <= med_max:  return "Medium"
    elif score <= high_max: return "High"
    else:                   return "Critical"


# What a visitor reads for each stored level. Only "Safe" differs. A static
# scan can fail to find problems; it cannot show that a repository is safe
# (code can be packed, staged, fetched at run time, or simply new to every
# rule), so the lowest band says what actually happened. Idea from FlatScan,
# whose lowest band reads "No strong indicators. Not a clean verdict."
# The stored value stays "Safe": thresholds, the database, the extension API
# and the evaluation scripts all key on it, and renaming it would mean
# migrating every saved scan for a change that is only ever about wording.
LEVEL_LABELS = {"Safe": "Nothing found"}


def level_label(level):
    return LEVEL_LABELS.get(level, level)

# Calibrated separately per axis against real data (calibrate_thresholds.py)
# — malicious_pattern findings are far lower-volume than vulnerability ones
# (bandit/semgrep dominate raw counts), so reusing the blended thresholds
# here would make malware findings always look artificially mild.
CATEGORY_THRESHOLDS = {
    "vulnerability":     (20, 80, 300),
    "malicious_pattern": (15, 35, 100),
}

# --- Trust score (0-100) -----------------------------------------------------
#
# A bounded, monotonic restatement of the two risk scores, for people who
# want one number. It is deliberately NOT a probability ("73% likely
# malicious" would need a calibrated repo-level model and labelled repos,
# which MalDet does not have) -- it is a score out of 100, like a credit
# score, where 100 means nothing of note was found.
#
# Each axis maps its unbounded risk score into the band of its risk level,
# interpolating within the level's threshold range, so the number can never
# disagree with the level the page shows next to it:
#     Safe 100 | Low 99-70 | Medium 69-50 | High 49-25 | Critical 24-0
# Critical decays as 24 * high_max / score, so it approaches 0 but every
# extra finding still lowers it.
#
# The headline combines the axes asymmetrically: vulnerability findings can
# lower trust no further than VULN_TRUST_FLOOR, and only malicious-pattern
# findings can take it below. Vulnerability volume grows with codebase size
# (django is Critical on that axis) and says "badly written", not
# "hostile"; without the floor, django scored 17 while a repository of live
# malware samples scored 39.
TRUST_BANDS = {"Low": (99, 70), "Medium": (69, 50), "High": (49, 25)}
VULN_TRUST_FLOOR = 40


def axis_trust(score, thresholds):
    score = float(score or 0)
    if score <= 0:
        return 100
    low_max, med_max, high_max = thresholds
    level = _level_for(score, thresholds)
    if level == "Critical":
        return max(0, min(24, round(24 * high_max / score)))
    lo, hi = {"Low": (0, low_max), "Medium": (low_max, med_max),
              "High": (med_max, high_max)}[level]
    top, bottom = TRUST_BANDS[level]
    return round(top - (score - lo) / (hi - lo) * (top - bottom))


def trust_level(trust):
    """The risk level whose band a trust score sits in -- for colour and
    wording, so a trust of 40 reads as High risk wherever it appears."""
    if trust >= 100: return "Safe"
    if trust >= 70:  return "Low"
    if trust >= 50:  return "Medium"
    if trust >= 25:  return "High"
    return "Critical"


def trust_score(vuln_score, malware_score):
    """Trust out of 100 from the two stored axis scores. Returns None when
    there is no score at all (a scan that died before scoring), rather than
    a 100 that would read as "checked, nothing found"."""
    if vuln_score is None and malware_score is None:
        return None
    vuln = axis_trust(vuln_score, CATEGORY_THRESHOLDS["vulnerability"])
    malware = axis_trust(malware_score, CATEGORY_THRESHOLDS["malicious_pattern"])
    vuln_effect = max(vuln, VULN_TRUST_FLOOR)
    trust = min(malware, vuln_effect)
    if trust >= 100:
        limited_by = None
    elif malware <= vuln_effect:
        limited_by = "malicious_pattern"
    else:
        limited_by = "vulnerability"
    return {
        "trust": trust,
        "level": trust_level(trust),
        "vuln": vuln,
        "malware": malware,
        "limited_by": limited_by,
        # True when the vulnerability axis alone would have scored lower
        # and the floor held it up -- the page says so instead of hiding it.
        "vuln_floored": vuln < VULN_TRUST_FLOOR,
    }


def calculate_category_risk(findings):
    """Same weighted-score math as calculate_risk(), computed separately
    per detection category instead of blended into one number."""
    result = {}
    for category in ("vulnerability", "malicious_pattern"):
        subset = [f for f in findings if finding_category(f) == category]
        high, medium, low, score = _score_findings(subset)
        level = _level_for(score, CATEGORY_THRESHOLDS[category])
        result[category] = {
            "high": high, "medium": medium, "low": low,
            "score": score, "level": level,
        }
    return result

#DB Functionality

# A finding that overflows its column kills the *entire* save, not just its
# own row: byt3bl33d3r/CrackMapExec lost a 4-minute scan and all ~20K of its
# other findings to MySQL error 1406 on one oversized code_snippet. Offensive
# and malicious repos are full of minified or generated source that puts a
# whole file on one line, so this is normal input here, not an edge case.
# Truncating the one value that doesn't fit is strictly better than
# discarding the repo.
#
# The two helpers differ because MySQL measures the two column types
# differently: TEXT caps at 65,535 *bytes*, while VARCHAR(n) caps at n
# *characters*. These tables are utf8mb4, so a string that passes a
# character-count check can still overflow a TEXT column once encoded.

_TRUNCATED = "...[truncated]"


def _fit_text(value, max_bytes=65535):
    """Trim a value to fit a TEXT column, which is limited in bytes."""
    text = "" if value is None else str(value)
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    budget = max_bytes - len(_TRUNCATED.encode("utf-8"))
    # errors="ignore" drops the partial multi-byte character the byte-slice
    # may have cut in half.
    return encoded[:budget].decode("utf-8", "ignore") + _TRUNCATED


def _fit_varchar(value, max_chars):
    """Trim a value to fit a VARCHAR column, which is limited in characters."""
    text = "" if value is None else str(value)
    if len(text) <= max_chars:
        return text
    return text[:max_chars - len(_TRUNCATED)] + _TRUNCATED


# Findings per INSERT. Large enough that a six-figure repo is a few hundred
# round trips instead of 157k, small enough to stay well inside MySQL's
# default 64MB max_allowed_packet even when every row carries a long
# issue_text and code snippet.
FINDING_INSERT_BATCH = 500


_tool_confidence_column = None

def _has_tool_confidence_column(cursor):
    """Whether scan_results has the tool_confidence column (schema.sql).
    Checked rather than assumed because columns here are added by hand with
    ALTER TABLE: a deployment that has not run it yet keeps scanning, just
    without storing the tools' confidence, instead of every save failing on
    an unknown column. Cached per process; restart the worker after the
    ALTER to start storing it."""
    global _tool_confidence_column
    if _tool_confidence_column is None:
        cursor.execute("""
            SELECT COUNT(*) AS n FROM information_schema.COLUMNS
            WHERE TABLE_SCHEMA = DATABASE()
              AND TABLE_NAME = 'scan_results' AND COLUMN_NAME = 'tool_confidence'
        """)
        row = cursor.fetchone()
        n = row["n"] if isinstance(row, dict) else row[0]
        _tool_confidence_column = bool(n)
        if not _tool_confidence_column:
            print("    Note: scan_results.tool_confidence missing -- see schema.sql; "
                  "tool confidence not stored")
    return _tool_confidence_column


def _save_iocs(cursor, scan_id, repo_id, result):
    """Stores one scan's IOCs inside save_to_db()'s transaction, behind a
    savepoint: a problem here (above all a database that has not had the new
    tables added) loses the IOCs and never the scan. Being in that transaction
    also means a failed scan leaves no IOCs pointing at it."""
    cursor.execute("SAVEPOINT save_iocs")
    try:
        # first_seen survives a rescan: "when did this repo start containing
        # that" is the question the column answers, not "when was it last read".
        cursor.execute("""
            SELECT i.ioc_type, i.value, MIN(i.first_seen) AS first_seen
            FROM iocs i JOIN scan_history h ON h.id = i.scan_id
            WHERE h.repo_id = %s
            GROUP BY i.ioc_type, i.value
        """, (repo_id,))
        earlier = {(r["ioc_type"], r["value"]): r["first_seen"] for r in cursor.fetchall()}
        cursor.execute("SELECT NOW() AS now")
        now = cursor.fetchone()["now"]

        rows = [(scan_id, i["ioc_type"], i["value"], _fit_varchar(i["file_path"], 500),
                 i["file_count"], earlier.get((i["ioc_type"], i["value"]), now),
                 i["ti_match"], i["ti_source"])
                for i in result["iocs"]]
        for start in range(0, len(rows), FINDING_INSERT_BATCH):
            cursor.executemany("""
                INSERT INTO iocs
                    (scan_id, ioc_type, value, file_path, file_count, first_seen,
                     ti_match, ti_source)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """, rows[start:start + FINDING_INSERT_BATCH])
        cursor.execute("""
            INSERT INTO ioc_runs (scan_id, status, ti_status, files_scanned, files_hashed, note)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (scan_id, result["status"], result["ti_status"], result["files_scanned"],
              result["files_hashed"], _fit_varchar(result["note"], 255) if result["note"] else None))
    except Exception as e:
        cursor.execute("ROLLBACK TO SAVEPOINT save_iocs")
        if isinstance(e, pymysql.MySQLError) and e.args and e.args[0] == 1146:
            print("    IOCs not saved: the iocs tables are missing. Apply schema.sql to "
                  "this database (safe to re-run) and restart the worker.")
            return
        print(f"    IOCs not saved: {type(e).__name__}: {e}")
        # Say so, or the page goes on showing the previous scan's indicators
        # as if they were this one's.
        try:
            cursor.execute("""
                INSERT INTO ioc_runs (scan_id, status, ti_status, files_scanned, files_hashed, note)
                VALUES (%s, 'failed', 'off', 0, 0, 'could not save indicators')
            """, (scan_id,))
        except pymysql.MySQLError:
            pass


def save_to_db(repo_info, findings, high, medium, low, score, level, category_risk,
               llm_text=None, llm_status=None, ioc_result=None):
    db     = get_db()
    cursor = db.cursor()

    try:
        # Atomic upsert, relying on the UNIQUE KEY on (owner, repo_name).
        # The old approach here — SELECT for an existing row, then INSERT
        # or UPDATE depending on the result — has a real race condition:
        # two scans of the same repo landing close together can both miss
        # seeing each other's row and both INSERT, since the SELECT and
        # the INSERT aren't atomic together. That's exactly how ~45
        # duplicate repository rows (some repos scanned a dozen+ times
        # under different ids) accumulated in production before this fix.
        # ON DUPLICATE KEY UPDATE makes the insert-or-update decision
        # atomic at the database level instead of two round trips the
        # application has to coordinate itself.
        cursor.execute("""
            INSERT INTO repositories (repo_name, owner, language, stars, last_pushed, scanned_at)
            VALUES (%s, %s, %s, %s, %s, NOW())
            ON DUPLICATE KEY UPDATE
                language=VALUES(language),
                stars=VALUES(stars),
                last_pushed=VALUES(last_pushed),
                scanned_at=NOW(),
                id=LAST_INSERT_ID(id)
        """, (repo_info["name"], repo_info["owner"],
              repo_info["language"], repo_info["stars"],
              repo_info["last_pushed"]))
        repo_id = cursor.lastrowid

        cursor.execute("DELETE FROM scan_results WHERE repo_id=%s", (repo_id,))
        cursor.execute("DELETE FROM risk_scores   WHERE repo_id=%s", (repo_id,))

        # No commit here, deliberately. There used to be one, which made the
        # upsert and the two DELETEs durable before a single finding had been
        # written -- so any failure in the inserts below left the repository
        # row present with no findings and no risk_scores row. That does not
        # surface as an error anywhere: it renders as a clean, Safe repo. A
        # false clean is the worst result a security scanner can produce, and
        # it has happened at least once already (CrackMapExec).
        #
        # Everything from the upsert to scan_history is now one transaction,
        # so a failed scan leaves the previous scan's results untouched
        # rather than destroying them. InnoDB's MVCC means readers keep
        # seeing the old complete scan until this commits, which is also
        # better for the web UI during a rescan than briefly seeing none.
        #
        # Inserted in batches rather than row by row because the transaction
        # is now held open across all of them, and the largest repo in the
        # corpus has ~157k findings -- one round trip each would hold it open
        # for minutes. The batch size bounds the packet, not the transaction.
        with_conf = _has_tool_confidence_column(cursor)
        rows = [
            (repo_id,
             _fit_varchar(f["tool"], 50),
             _fit_varchar(f["severity"], 20),
             f.get("p_real"),
             _fit_text(f["issue_text"]),
             _fit_varchar(f["filename"], 500),
             f.get("line_number", 0),
             _fit_text(f.get("code_snippet", "")))
            + ((f.get("tool_confidence"),) if with_conf else ())
            for f in findings
        ]
        insert_sql = ("""
                INSERT INTO scan_results
                    (repo_id, tool, severity, confidence, issue_text,
                     filename, line_number, code_snippet, tool_confidence)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """ if with_conf else """
                INSERT INTO scan_results
                    (repo_id, tool, severity, confidence, issue_text,
                     filename, line_number, code_snippet)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """)
        for start in range(0, len(rows), FINDING_INSERT_BATCH):
            cursor.executemany(insert_sql, rows[start:start + FINDING_INSERT_BATCH])

        # Save risk score — high_count/medium_count/low_count/final_score/
        # risk_level stay as the blended "overall" figure (kept only for
        # scan_history trend continuity); vuln_*/malware_* are the two
        # honest, separate axes the UI actually shows.
        vuln    = category_risk["vulnerability"]
        malware = category_risk["malicious_pattern"]
        cursor.execute("""
            INSERT INTO risk_scores
                (repo_id, high_count, medium_count, low_count,
                 final_score, risk_level,
                 vuln_high, vuln_medium, vuln_low, vuln_score, vuln_level,
                 malware_high, malware_medium, malware_low, malware_score, malware_level,
                 llm_summary, llm_summary_status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (repo_id, high, medium, low, score, level,
              vuln["high"], vuln["medium"], vuln["low"], vuln["score"], vuln["level"],
              malware["high"], malware["medium"], malware["low"], malware["score"], malware["level"],
              _fit_text(llm_text) if llm_text else None,
              # "pending" only when a summary is actually expected, so the
              # page never shows a spinner for a scan that will not produce
              # one. llm_summary.is_available() checks Ollama is reachable
              # and has the model, not merely that it is not disabled.
              # Defaults to "unavailable", NOT "pending". Only a caller that
              # will actually generate the summary may claim one is coming --
              # worker.py sets "pending" itself just before it starts. A
              # default of "pending" stranded every caller that does not
              # generate (batch_scan.py, a direct scan_repo()) with a row the
              # detail page spins on until a worker restart clears it.
              llm_status if llm_status is not None else
              ("done" if llm_text else "unavailable")))

        # Save to history
        cursor.execute("""
            INSERT INTO scan_history
                (repo_id, risk_level, final_score)
            VALUES (%s, %s, %s)
        """, (repo_id, level, score))

        if ioc_result is not None:
            _save_iocs(cursor, cursor.lastrowid, repo_id, ioc_result)

        db.commit()
        return repo_id

    except Exception as e:
        db.rollback()
        raise RuntimeError(f"DB save failed: {e}")
    finally:
        cursor.close()
        db.close()

#IOC extraction


#Disguised file names — invoice.pdf.exe, look-alike letters, direction characters

def run_filename_check(path):
    """Disguised file names (see filename_tricks.py). Reads the directory
    listing only. Like every engine it can only lose its own results, and a
    failure is reported as "scan incomplete" rather than as no findings."""
    print("  Checking file names...")
    try:
        findings = filename_tricks.find_disguised_names(path, is_ignored=is_ignored_path)
    except Exception as e:
        print(f"    File name check error: {type(e).__name__}: {e}")
        return [engine_incomplete_finding(FILENAME_TOOL, "File name check", WHY_FAILED,
                                          type(e).__name__)]
    print(f"    File name check found {len(findings)} disguised names")
    return findings


#Hidden payloads — decode encoded layers, then run the malware engines on them

HIDDEN_PREFIX = "Hidden payload: "


def run_decoded_payloads(path, findings):
    """YARA and ClamAV over code a repository hides behind encoding layers.

    payload_decoder writes every decoded layer that looks like code (or like
    an executable) to a scratch directory; the engines scan that, and each
    match is reported against the original file and line, with the decoding
    chain and the decoded text as the snippet. A match is dropped when the
    same rule already fired on the same file in plain sight, so a payload
    YARA could already read is not counted twice.

    Like every engine, it can only lose its own results: a failure prints and
    returns what it has rather than failing the scan."""
    print("  Decoding hidden payloads...")
    results = []
    out_dir = None
    try:
        out_dir = tempfile.mkdtemp(prefix="payloads_", dir=ensure_scratch_dir(CLONE_DIR))
        decoded = payload_decoder.extract_payloads(path, out_dir, is_ignored=is_ignored_path)
        payloads = decoded["payloads"]
        print(f"    Decoded {len(payloads)} payloads from {decoded['files_read']} files "
              f"({decoded['status']}{', ' + decoded['note'] if decoded['note'] else ''})")
        if decoded["status"] == "partial":
            results.append({
                "tool":         "yara",
                "severity":     "low",
                "issue_text":   (f"{HIDDEN_PREFIX}decoding incomplete ({decoded['note']}), "
                                 "so some encoded strings in this repository were not checked."),
                "filename":     "",
                "line_number":  0,
                "code_snippet": "",
            })
        if not payloads:
            return results
        seen = {(f["issue_text"], f["filename"]) for f in findings}
        for f in run_yara(out_dir) + run_clamav(out_dir):
            info = payloads.get(os.path.basename(f["filename"]))
            if info is None:
                # A "scan incomplete" marker. Skipped when the main pass
                # already raised the same one (ClamAV not installed is not
                # news twice).
                if not f["filename"] and (f["issue_text"], "") not in seen:
                    f["issue_text"] = HIDDEN_PREFIX + f["issue_text"]
                    results.append(f)
                continue
            if (f["issue_text"], info["filename"]) in seen:
                continue
            seen.add((f["issue_text"], info["filename"]))
            results.append({
                **f,
                "issue_text":   HIDDEN_PREFIX + f["issue_text"],
                "filename":     info["filename"],
                "line_number":  info["line"],
                "code_snippet": f"[decoded: {info['chain']}]\n{info['preview']}",
            })
    except Exception as e:
        print(f"    Payload decoding error: {type(e).__name__}: {e}")
    finally:
        if out_dir:
            shutil.rmtree(out_dir, ignore_errors=True)
    print(f"    Hidden payloads: {len(results)} new matches")
    return results


#Reference files — rule files, signature databases and blocklists

def run_reference_guard(path, findings):
    """Marks YARA/ClamAV matches that sit in files which describe threats
    rather than carry them (see reference_files.py). They stay on the report,
    as low and labelled; weigh_references() then stops them counting. Like
    every engine it can only lose its own effect: on any error nothing is
    marked and the scan carries on."""
    try:
        marked = reference_files.mark_references(path, findings)
        if marked:
            print(f"  Reference files: {marked} matches are in rule files or lists, not code")
    except Exception as e:
        print(f"    Reference check error: {type(e).__name__}: {e}")


def weigh_references(findings):
    """A rule file or blocklist cannot run, so its matches add nothing to the
    score. Done through p_real (the classifier's 'is this real' estimate),
    which both scores already multiply by and the report already shows as
    'likely noise', rather than by deleting the findings."""
    for f in findings:
        if f.get("reference"):
            f["p_real"] = 0.0


def run_ioc_extraction(path, findings):
    """Indicators of compromise for this scan. Like every other engine it can
    only ever lose its own results: any failure comes back as status 'failed',
    which the detail page reports rather than showing "none found". Lookups have
    their own try, so a threat-intel problem cannot cost the extraction."""
    print("  Extracting IOCs...")
    try:
        result = ioc_extractor.extract_iocs(path, findings, is_ignored=is_ignored_path)
    except Exception as e:
        print(f"    IOC extraction error: {type(e).__name__}: {e}")
        return {"iocs": [], "status": "failed", "note": "extraction failed",
                "files_scanned": 0, "files_hashed": 0, "ti_status": "off"}
    try:
        result["ti_status"] = ioc_extractor.enrich_with_threat_intel(result["iocs"])
    except Exception as e:
        # Type only: this path has the API key in scope.
        print(f"    Threat intel error: {type(e).__name__}")
        result["ti_status"] = "failed"
    print(f"    IOCs: {len(result['iocs'])} indicators from {result['files_scanned']} files "
          f"read and {result['files_hashed']} hashed ({result['status']}, "
          f"threat intel {result['ti_status']})")
    return result


#main Scan function

def scan_repo(repo, archive_password="infected", on_progress=None):
    print(f"\n{'='*50}\nScanning: {repo}\n{'='*50}")

    def report(stage):
        if on_progress:
            on_progress(stage)

    report("Fetching repository info")
    repo_info = get_repo_info(repo)

    report("Cloning repository")
    path = clone_repo(repo)

    try:
        report("Extracting archives")
        extract_archives(path, archive_password)

        findings = []

        report("Running Bandit")
        findings += run_bandit(path)

        report("Running Semgrep")
        findings += run_semgrep(path)

        report("Running YARA")
        findings += run_yara(path)

        report("Running ClamAV")
        findings += run_clamav(path)

        report("Running GuardDog")
        findings += run_guarddog(path)

        report("Checking file names")
        findings += run_filename_check(path)

        report("Decoding hidden payloads")
        findings += run_decoded_payloads(path, findings)

        report("Checking dependencies")
        findings += check_dependencies(path)

        report("Filtering results")
        findings = filter_noise(findings)
        print(f"  Findings after filter: {len(findings)}")
        # Before IOC extraction, so a blocklist's thousands of domains are not
        # published as this repository's indicators.
        run_reference_guard(path, findings)

        # After filter_noise so IOCs come from the same flagged files the
        # report lists; before scoring so a threat-intel match counts.
        report("Extracting IOCs")
        ioc_result = run_ioc_extraction(path, findings)
        findings += ioc_extractor.threat_intel_findings(ioc_result["iocs"])

        report("Scoring findings")
        findings = score_findings(findings)
        weigh_references(findings)

        report("Calculating risk score")
        high, medium, low, score, level = calculate_risk(findings)
        category_risk = calculate_category_risk(findings)

        # The LLM deliberately does NOT run here. Generation is 20-60s on
        # CPU, and inside the scan that is 20-60s the visitor spends staring
        # at a progress bar after the results already exist. The scan saves
        # and returns; whoever called it generates the summary afterwards and
        # the detail page shows a placeholder until it lands (see
        # worker.py and app.py's /api/summary route).
        report("Saving results")
        repo_id = save_to_db(repo_info, findings,
                             high, medium, low, score, level, category_risk,
                             ioc_result=ioc_result)

    finally:
        # clear temp folder
        if os.path.exists(path):
            shutil.rmtree(path)

    print(f"\n  Risk Score : {score}")
    print(f"  Risk Level : {level}")

    return {
        "repo_id":          repo_id,
        "name":             repo_info["name"],
        "owner":            repo_info["owner"],
        "language":         repo_info["language"],
        "stars":            repo_info["stars"],
        "high":             high,
        "medium":           medium,
        "low":              low,
        "score":            score,
        "risk_level":       level,
        "archive_password": archive_password
    }