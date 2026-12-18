#!/usr/bin/env python3
"""
AWS Continuum S3 source test (agentic-work).

Zips local ``agentic-work`` source (git-tracked, secrets excluded), uploads to
the Continuum S3 bucket, then exercises the same flow as ``test_github_repo.py``:

  1. Resolve existing S3 integration (default name ``continuum-s3``)
  2. Ensure Continuum Collector (create if missing; reuse Active)
  3. Ensure S3 environment (default ``agentic-work``; reuse if present)
  4. Ensure collector data-access IAM role + AssociateCollector
  5. Re-upload zip every run so the scan sees current source
  6. If a scan is already in progress, wait on it; otherwise create_code_scan
  7. Wait (30s progress logs) and print findings / issues

Usage:
  python test_s3_code.py
  python test_s3_code.py --findings
  python test_s3_code.py --no-wait
  python test_s3_code.py --dry-run
  python test_s3_code.py --integration-id <id>
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import Counter
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

region = "us-west-2"
CODE_PREFIX = "code/"
CONTEXT_PREFIX = "context/"
PATCH_PREFIX = "continuum-patches/"
INTEGRATION_ROLE_PATH = "/continuum/integrations/"
COLLECTOR_ROLE_PATH = "/continuum/"
COLLECTOR_ROLE_PREFIX = "ContinuumCollectorDataAccess"
DEFAULT_SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agentic-work")
DEFAULT_APP = "agentic-work"
DEFAULT_INTEGRATION_NAME = "continuum-s3"
DEFAULT_SCAN_FREQUENCY = "PT0H"
DEFAULT_PATCH_POLICY = "DISABLED"

SCAN_DONE = {"SUCCEEDED", "FAILED"}
SCAN_IN_PROGRESS = {
    "PENDING",
    "BUILDING",
    "SCANNING",
    "VALIDATING",
    "IN_PROGRESS",
    "QUEUED",
    "RUNNING",
}

EXCLUDE_RE = re.compile(r"(^|/)(\.env[^/]*|config\.json|[^/]*_config\.json|\.DS_Store)$")
INCLUDE_RE = re.compile(
    r"\.(py|js|jsx|ts|tsx|sh|toml|txt|yaml|yml|sql)$"
    r"|(^|/)Dockerfile$|(^|/)requirements[^/]*$|(^|/)package\.json$"
)

STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
FINDINGS_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "findings_s3.json"
)
S3_STATE_KEY = "s3"


def setup_logging(log_level=logging.INFO):
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[logging.StreamHandler()],
    )
    return logging.getLogger(__name__)


logger = setup_logging()


class Names:
    def __init__(self, app: str, account_id: str):
        self.app = app
        self.account_id = account_id
        self.bucket = f"continuum-src-{account_id}-{region}"
        self.integration_role = f"ContinuumIntegrationRole-{app}"
        self.environment = app
        self.zip_key = f"{CODE_PREFIX}{app}.zip"

    @property
    def integration_role_arn(self) -> str:
        return (
            f"arn:aws:iam::{self.account_id}:role"
            f"{INTEGRATION_ROLE_PATH}{self.integration_role}"
        )


# ---------------------------------------------------------------- state
def load_state() -> Dict[str, Any]:
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_s3_state(update: Dict[str, Any], *, also_top_level: bool = True) -> None:
    """Merge under config.json['s3']; optionally keep legacy top-level S3 keys."""
    state = load_state()
    s3 = dict(state.get(S3_STATE_KEY) or {})
    s3.update(update)
    state[S3_STATE_KEY] = s3
    if also_top_level:
        # Keep uninstaller / older scripts working.
        for key in (
            "projectName",
            "region",
            "accountId",
            "bucket",
            "zip_key",
            "role_name",
            "role_arn",
            "integration_id",
            "integration_name",
            "environment_id",
            "environment_name",
        ):
            if key in update:
                state[key] = update[key]
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    logger.info(f"✓ Saved s3 state to {STATE_FILE}")


# -------------------------------------------------------------- helpers
def _paginate(fn, list_key: str = "items", **kwargs) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    token: Optional[str] = None
    while True:
        resp = fn(**kwargs, **({"nextToken": token} if token else {}))
        items += resp.get(list_key, []) or []
        token = resp.get("nextToken")
        if not token:
            return items


def find_by_name(items: List[Dict[str, Any]], name: str) -> Optional[Dict[str, Any]]:
    return next((i for i in items if i.get("name") == name), None)


# ------------------------------------------------------------- source / zip
def list_source_files(source_dir: str) -> List[str]:
    out = subprocess.run(
        ["git", "-C", source_dir, "ls-files", "-z"], capture_output=True, check=True
    ).stdout.decode("utf-8", "surrogateescape")
    files = [p for p in out.split("\0") if p]
    return sorted(p for p in files if not EXCLUDE_RE.search(p) and INCLUDE_RE.search(p))


def build_zip(source_dir: str, files: List[str], zip_path: str) -> int:
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in files:
            full = os.path.join(source_dir, rel)
            if os.path.isfile(full):
                zf.write(full, rel)
    with zipfile.ZipFile(zip_path) as zf:
        bad = [n for n in zf.namelist() if EXCLUDE_RE.search(n)]
    if bad:
        raise RuntimeError(f"Secret-like files found in archive: {bad[:5]}")
    return os.path.getsize(zip_path)


def ensure_bucket(s3, names: Names) -> None:
    try:
        s3.head_bucket(Bucket=names.bucket)
        logger.info(f"  Bucket exists: {names.bucket}")
    except ClientError as e:
        if e.response["Error"]["Code"] not in ("404", "NoSuchBucket", "NotFound"):
            raise
        s3.create_bucket(
            Bucket=names.bucket,
            CreateBucketConfiguration={"LocationConstraint": region},
        )
        logger.info(f"✓ Created bucket: {names.bucket}")
    s3.put_public_access_block(
        Bucket=names.bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_encryption(
        Bucket=names.bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    s3.put_bucket_versioning(
        Bucket=names.bucket, VersioningConfiguration={"Status": "Enabled"}
    )


def upload_source(s3, names: Names, source_dir: str, files: List[str]) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        zip_path = os.path.join(tmp, f"{names.app}.zip")
        size = build_zip(source_dir, files, zip_path)
        logger.info(f"✓ Built zip ({size / 1024 / 1024:.1f} MB, {len(files)} files)")
        ensure_bucket(s3, names)
        s3.upload_file(zip_path, names.bucket, names.zip_key)
        logger.info(f"✓ Uploaded s3://{names.bucket}/{names.zip_key}")


# ----------------------------------------------------------- Continuum S3
def resolve_s3_integration(
    cv,
    *,
    name: str,
    explicit_id: Optional[str] = None,
) -> Dict[str, Any]:
    if explicit_id:
        integ = cv.get_integration(integrationId=explicit_id)
        # get_integration may wrap under "integration"
        item = integ.get("integration") or integ
        logger.info(
            f"  Using integration id: {item.get('integrationId') or explicit_id} "
            f"name={item.get('name')} type={item.get('integrationType')}"
        )
        return {
            "integrationId": item.get("integrationId") or explicit_id,
            "name": item.get("name"),
            "integrationType": item.get("integrationType"),
        }

    state = load_state()
    state_id = (state.get(S3_STATE_KEY) or {}).get("integration_id") or state.get(
        "integration_id"
    )
    integrations = _paginate(cv.list_integrations)
    match = find_by_name(integrations, name)
    if not match and state_id:
        match = next((i for i in integrations if i.get("integrationId") == state_id), None)
    if not match:
        # Prefer any S3 integration already in the account.
        s3_ones = [i for i in integrations if i.get("integrationType") == "S3"]
        if len(s3_ones) == 1:
            match = s3_ones[0]
            logger.info(
                f"  Integration name '{name}' not found; using sole S3 integration "
                f"{match['name']}"
            )
    if not match:
        names = ", ".join(
            f"{i.get('name')}({i.get('integrationType')})" for i in integrations
        ) or "(none)"
        sys.exit(
            f"S3 integration '{name}' not found. Existing: {names}\n"
            "Create it in the console (S3) or pass --integration-id <id>.\n"
            "CLI create-integration has been rejected with 401/403 in this account."
        )
    if match.get("integrationType") != "S3":
        sys.exit(
            f"Integration '{match.get('name')}' is type {match.get('integrationType')}, "
            "expected S3"
        )
    logger.info(
        f"  Integration: {match['name']} ({match['integrationId']}) type=S3"
    )
    return match


def ensure_s3_environment(
    cv,
    *,
    name: str,
    integration_id: str,
    frequency: str,
    patch_policy: str,
) -> tuple[str, bool]:
    existing = find_by_name(_paginate(cv.list_environments), name)
    if existing:
        logger.info(
            f"  Environment exists (reuse): {existing['name']} ({existing['environmentId']})"
        )
        return existing["environmentId"], False

    resp = cv.create_environment(
        name=name,
        configuration={
            "codeConfiguration": {
                "sourceConfiguration": {
                    "s3Sources": [
                        {
                            "integrationId": integration_id,
                            "codePrefix": CODE_PREFIX,
                            "contextPrefix": CONTEXT_PREFIX,
                        }
                    ]
                },
                "environmentConfiguration": {
                    "scanFrequency": frequency,
                    "patchCreationPolicy": patch_policy,
                },
            }
        },
    )
    env_id = resp["environmentId"]
    logger.info(
        f"✓ Created environment: {name} ({env_id}) — first scan starts automatically"
    )
    return env_id, True


# ----------------------------------------------------------- AWS context
def ensure_collector(cv) -> Dict[str, Any]:
    existing = _paginate(cv.list_collectors)
    active = [c for c in existing if c.get("status") == "ACTIVE"]
    if active:
        c = active[0]
        logger.info(f"  Collector exists (ACTIVE): {c['collectorId']}")
        return c
    if existing:
        c = existing[0]
        logger.info(f"  Collector exists (status={c.get('status')}): {c['collectorId']}")
        return c
    try:
        resp = cv.create_collector(type="AWS_COLLECTOR")
    except ClientError as e:
        again = _paginate(cv.list_collectors)
        if again:
            logger.info(f"  Using collector after create race: {again[0]['collectorId']}")
            return again[0]
        raise
    collector_id = resp.get("collectorId") or resp.get("collector", {}).get("collectorId")
    if not collector_id:
        again = _paginate(cv.list_collectors)
        if not again:
            sys.exit("create_collector returned no id")
        return again[0]
    logger.info(f"✓ Created collector: {collector_id}")
    return {
        "collectorId": collector_id,
        "collectorArn": resp.get("collectorArn")
        or resp.get("collector", {}).get("collectorArn"),
        "status": resp.get("status", "CREATING"),
    }


def wait_collector_active(cv, collector_id: str, timeout: int = 300) -> str:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        c = cv.get_collector(collectorId=collector_id)
        status = c.get("status") or c.get("collector", {}).get("status")
        if status != last:
            logger.info(f"  collector status: {status}")
            last = status
        if status == "ACTIVE":
            return status
        if status in {"FAILED", "DELETED"}:
            sys.exit(f"Collector entered terminal status {status}")
        time.sleep(10)
    logger.warning(f"Collector not ACTIVE after {timeout}s (last={last}); continuing")
    return last or "UNKNOWN"


def collector_role_name(env_name: str) -> str:
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in env_name)
    return f"{COLLECTOR_ROLE_PREFIX}-{safe}"


def ensure_collector_data_access_role(
    iam, *, account_id: str, env_id: str, env_name: str, collector_arn: str
) -> str:
    role_name = collector_role_name(env_name)
    env_arn = f"arn:aws:continuum:{region}:{account_id}:environments/{env_id}"
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowContinuumRuntime",
                "Effect": "Allow",
                "Principal": {"Service": "continuum.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": account_id},
                    "ArnLike": {"aws:SourceArn": env_arn},
                },
            }
        ],
    }
    permissions = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AuthorizeCollectorData",
                "Effect": "Allow",
                "Action": "continuum:GetCollectorDataAccessAuthorization",
                "Resource": collector_arn,
            }
        ],
    }
    created = False
    try:
        iam.create_role(
            RoleName=role_name,
            Path=COLLECTOR_ROLE_PATH,
            AssumeRolePolicyDocument=json.dumps(trust),
            Description=f"Continuum collector data access for environment {env_name}",
        )
        created = True
        logger.info(f"✓ Created collector data-access role: {role_name}")
    except ClientError as e:
        if e.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
        iam.update_assume_role_policy(
            RoleName=role_name, PolicyDocument=json.dumps(trust)
        )
        logger.info(f"  Role exists, trust refreshed for env {env_id}: {role_name}")
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="ContinuumCollectorDataAccess",
        PolicyDocument=json.dumps(permissions),
    )
    arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
    if created:
        logger.info("  Waiting 15s for IAM propagation...")
        time.sleep(15)
    return arn


def ensure_collector_associated(
    cv, *, environment_id: str, collector_arn: str, role_arn: str
) -> None:
    associated = cv.list_associated_collectors(environmentId=environment_id).get(
        "associatedCollectors", []
    )
    if any(a.get("collectorArn") == collector_arn for a in associated):
        logger.info(f"  Collector already associated with environment {environment_id}")
        return
    resp = cv.associate_collector(
        environmentId=environment_id,
        collectorArn=collector_arn,
        collectorDataAccessRoleArn=role_arn,
    )
    assoc = resp.get("associatedCollector") or {}
    logger.info(
        f"✓ Associated collector {assoc.get('collectorId') or collector_arn} "
        f"with environment {environment_id}"
    )


# ---------------------------------------------------------------- scan
def list_scans(cv, environment_id: str) -> List[Dict[str, Any]]:
    return cv.list_code_scans(environmentId=environment_id).get("scans", []) or []


def find_in_progress_scan(scans: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    running = [s for s in scans if (s.get("status") or "").upper() in SCAN_IN_PROGRESS]
    if not running:
        return None
    return max(running, key=lambda s: s["createdAt"])


def latest_scan(scans: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not scans:
        return None
    return max(scans, key=lambda s: s["createdAt"])


def latest_scan_id(cv, environment_id: str, timeout: int = 120) -> Optional[str]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        scans = list_scans(cv, environment_id)
        if scans:
            return latest_scan(scans)["scanRunId"]
        time.sleep(5)
    return None


def ensure_scan(cv, environment_id: str) -> Optional[str]:
    scans = list_scans(cv, environment_id)
    in_prog = find_in_progress_scan(scans)
    if in_prog:
        scan_id = in_prog["scanRunId"]
        logger.info(
            f"  Scan already in progress ({in_prog.get('status')}): {scan_id} — waiting on it"
        )
        return scan_id

    try:
        resp = cv.create_code_scan(environmentId=environment_id)
        scan_id = resp.get("scanRunId")
        if scan_id:
            logger.info(f"✓ Started code scan: {scan_id}")
            return scan_id
    except ClientError as e:
        if e.response["Error"]["Code"] == "ServiceQuotaExceededException":
            logger.info("  create_code_scan deferred — waiting on in-progress scan")
            again = find_in_progress_scan(list_scans(cv, environment_id))
            if again:
                return again["scanRunId"]
            return latest_scan_id(cv, environment_id)
        raise

    return latest_scan_id(cv, environment_id)


def _fmt_elapsed(seconds: float) -> str:
    total = max(0, int(seconds))
    m, s = divmod(total, 60)
    h, m = divmod(m, 60)
    if h:
        return f"{h}h {m:02d}m {s:02d}s"
    return f"{m:02d}m {s:02d}s"


def wait_for_scan(cv, environment_id: str, scan_id: str, max_minutes: int) -> str:
    started = time.time()
    deadline = started + max_minutes * 60
    last = None
    while time.time() < deadline:
        scan = cv.get_code_scan(environmentId=environment_id, scanRunId=scan_id)["scan"]
        status = scan["status"]
        elapsed = _fmt_elapsed(time.time() - started)
        remaining = _fmt_elapsed(deadline - time.time())
        if status != last:
            logger.info(
                f"  [{elapsed}] scan {scan_id[:8]}… status: {status} "
                f"(poll every 30s, timeout left {remaining})"
            )
            last = status
        else:
            logger.info(
                f"  [{elapsed}] scan {scan_id[:8]}… still {status} "
                f"(timeout left {remaining})"
            )
        if status in SCAN_DONE:
            if status == "FAILED":
                logger.error(
                    f"✗ Scan failed after {elapsed} at {scan.get('failureStage')}: "
                    f"{scan.get('failureMessage')}"
                )
            else:
                logger.info(f"✓ Scan finished: {status} (elapsed {elapsed})")
            return status
        time.sleep(30)
    logger.warning(
        f"Timed out after {max_minutes} min; last status {last}. "
        "Re-run with --findings later."
    )
    return last or "UNKNOWN"


def _severity_counts(items: List[Dict[str, Any]]) -> str:
    counts = Counter(
        (i.get("severity") or i.get("severityLevel") or "?").upper() for i in items
    )
    if not counts:
        return "(none)"
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "?"]
    parts = [f"{k} {counts[k]}" for k in order if k in counts]
    for k, v in counts.items():
        if k not in order:
            parts.append(f"{k} {v}")
    return ", ".join(parts)


def show_findings(cv, environment_id: str) -> None:
    findings = _paginate(cv.list_code_findings, environmentId=environment_id)
    issues = _paginate(cv.list_code_issues, environmentId=environment_id)
    logger.info(f"Findings: {len(findings)}  [{_severity_counts(findings)}]")
    logger.info(f"Issues:   {len(issues)}  [{_severity_counts(issues)}]")
    status_f = Counter((f.get("status") or "?").upper() for f in findings)
    status_i = Counter((i.get("status") or "?").upper() for i in issues)
    if findings:
        logger.info(f"  finding statuses: {dict(status_f)}")
    if issues:
        logger.info(f"  issue statuses:   {dict(status_i)}")
    for label, items in (("Findings", findings), ("Issues", issues)):
        if not items:
            continue
        logger.info(f"  {label} sample (up to 5):")
        for item in items[:5]:
            title = item.get("title") or item.get("ruleId") or item.get("findingId") or "?"
            sev = item.get("severity") or item.get("severityLevel") or "?"
            logger.info(f"    [{sev}] {title}")
    with open(FINDINGS_FILE, "w", encoding="utf-8") as f:
        json.dump({"findings": findings, "issues": issues}, f, indent=2, default=str)
    logger.info(f"✓ Full results written to {FINDINGS_FILE}")


# ------------------------------------------------------------------- main
def main():
    parser = argparse.ArgumentParser(
        description="Continuum S3 test: zip agentic-work → S3 → scan (+ AWS context)"
    )
    parser.add_argument(
        "--source",
        default=DEFAULT_SOURCE,
        help="Git project to zip (default: ../agentic-work)",
    )
    parser.add_argument("--app-name", default=DEFAULT_APP)
    parser.add_argument("--env-name", default=None, help="Defaults to --app-name")
    parser.add_argument("--integration-name", default=DEFAULT_INTEGRATION_NAME)
    parser.add_argument(
        "--integration-id",
        help="Use this S3 integration id (skips name lookup / create)",
    )
    parser.add_argument(
        "--scan-frequency",
        default=DEFAULT_SCAN_FREQUENCY,
        choices=["P1D", "P2D", "P7D", "PT0H"],
    )
    parser.add_argument(
        "--patch-policy",
        default=DEFAULT_PATCH_POLICY,
        choices=["ENABLED", "DISABLED"],
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-wait", action="store_true")
    parser.add_argument("--wait-minutes", type=int, default=90)
    parser.add_argument("--findings", action="store_true")
    parser.add_argument(
        "--skip-aws-context",
        action="store_true",
        help="Skip Continuum Collector create/associate",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Ignored (kept for compatibility; the script never prompts)",
    )
    args = parser.parse_args()

    source_dir = os.path.abspath(args.source)
    app = args.app_name
    env_name = args.env_name or app

    files = list_source_files(source_dir)
    if args.dry_run:
        logger.info(f"{len(files)} files would be uploaded from {source_dir}:")
        for p in files:
            print(p)
        return

    account_id = boto3.client("sts", region_name=region).get_caller_identity()["Account"]
    names = Names(app, account_id)
    cv = boto3.client("continuum", region_name=region)
    iam = boto3.client("iam", region_name=region)
    s3 = boto3.client("s3", region_name=region)

    if args.findings:
        state = load_state()
        s3_state = state.get(S3_STATE_KEY) or {}
        env_id = (
            s3_state.get("environment_id")
            or state.get("environment_id")
            or (find_by_name(_paginate(cv.list_environments), env_name) or {}).get(
                "environmentId"
            )
        )
        if not env_id:
            sys.exit("No S3 environment found. Run without --findings first.")
        show_findings(cv, env_id)
        return

    if not files:
        sys.exit(f"No scannable files in {source_dir} (is it a git repository?)")

    logger.info(
        f"Account {account_id}, region {region}\n"
        f"  source={source_dir}  files={len(files)}\n"
        f"  integration={args.integration_name}  env={env_name}\n"
        f"  s3://{names.bucket}/{names.zip_key}\n"
        "  Starting (usage-based Continuum charges may apply)"
    )

    # 1) Zip → S3 (always refresh source before scan)
    upload_source(s3, names, source_dir, files)

    # 2) S3 integration (console-created; do not invent a new one here)
    integ = resolve_s3_integration(
        cv, name=args.integration_name, explicit_id=args.integration_id
    )
    integration_id = integ["integrationId"]

    # 3) AWS context — Continuum Collector
    collector_id = None
    collector_arn = None
    collector_role_arn = None
    if not args.skip_aws_context:
        collector = ensure_collector(cv)
        collector_id = collector["collectorId"]
        collector_arn = collector.get("collectorArn") or (
            f"arn:aws:continuum:{region}:{account_id}:collectors/{collector_id}"
        )
        if collector.get("status") != "ACTIVE":
            wait_collector_active(cv, collector_id)

    # 4) Environment (reuse if present)
    env_id, created = ensure_s3_environment(
        cv,
        name=env_name,
        integration_id=integration_id,
        frequency=args.scan_frequency,
        patch_policy=args.patch_policy,
    )

    # 5) Associate AWS context with this environment
    if not args.skip_aws_context and collector_arn:
        collector_role_arn = ensure_collector_data_access_role(
            iam,
            account_id=account_id,
            env_id=env_id,
            env_name=env_name,
            collector_arn=collector_arn,
        )
        ensure_collector_associated(
            cv,
            environment_id=env_id,
            collector_arn=collector_arn,
            role_arn=collector_role_arn,
        )

    save_s3_state(
        {
            "projectName": app,
            "region": region,
            "accountId": account_id,
            "bucket": names.bucket,
            "zip_key": names.zip_key,
            "role_name": names.integration_role,
            "role_arn": names.integration_role_arn,
            "integration_id": integration_id,
            "integration_name": integ.get("name") or args.integration_name,
            "environment_id": env_id,
            "environment_name": env_name,
            "environment_created": created,
            "source_dir": source_dir,
            "file_count": len(files),
            "collector_id": collector_id,
            "collector_arn": collector_arn,
            "collector_data_access_role_arn": collector_role_arn,
            "scan_frequency": args.scan_frequency,
            "patch_creation_policy": args.patch_policy,
        }
    )

    # 6) Scan — wait if already running, else start
    scan_id = ensure_scan(cv, env_id)
    if not scan_id:
        logger.warning("No scan id. Check later with: python test_s3_code.py --findings")
        return
    if args.no_wait:
        logger.info(f"Scan {scan_id} in progress. Fetch later with --findings.")
        return
    if wait_for_scan(cv, env_id, scan_id, args.wait_minutes) == "SUCCEEDED":
        show_findings(cv, env_id)
    else:
        logger.info("Scan did not succeed; try --findings later.")


if __name__ == "__main__":
    main()
