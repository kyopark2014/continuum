#!/usr/bin/env python3
"""
AWS Continuum GitHub environment test.

Creates (or reuses) a Continuum environment that scans
``kyopark2014/cde-pilot`` via the existing GitHub integration named
``kyopark2014``. Does **not** reuse the S3 environment ``agentic-work`` —
a dedicated environment (default name ``cde-pilot``) is used.

Continuum accepts **private repositories only**. A public repo fails
CreateEnvironment with ValidationException.

Also wires Continuum **AWS context** (Collector + IAM data-access role +
AssociateCollector) so infrastructure inventory can calibrate findings.
There is at most one AWS_COLLECTOR per account/region; if Active already,
that collector is reused. A **new** collector data-access role is created
for this environment.

Flow:
  1. Resolve GitHub integration ``kyopark2014``
  2. Ensure Continuum Collector (create if missing)
  3. Ensure GitHub environment (create only if missing)
  4. Ensure collector data-access IAM role + AssociateCollector
  5. If a scan is already in progress, wait on it; otherwise create_code_scan
  6. Wait and print findings / issues summary

Usage:
  python test_github_rep.py
  python test_github_rep.py --findings
  python test_github_rep.py --no-wait
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from collections import Counter
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

region = "us-west-2"
INTEGRATION_NAME = "kyopark2014"
REPOSITORY = "kyopark2014/cde-pilot"
DEFAULT_ENV_NAME = "cde-pilot"
DEFAULT_SCAN_FREQUENCY = "PT0H"
ROLE_PATH = "/continuum/"
ROLE_NAME_PREFIX = "ContinuumCollectorDataAccess"
SCAN_DONE = {"SUCCEEDED", "FAILED"}
# Statuses that mean a scan is still running (do not start another).
SCAN_IN_PROGRESS = {
    "PENDING",
    "BUILDING",
    "SCANNING",
    "VALIDATING",
    "IN_PROGRESS",
    "QUEUED",
    "RUNNING",
}

STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
FINDINGS_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "findings_github.json"
)
GITHUB_STATE_KEY = "github"


def setup_logging(log_level=logging.INFO):
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[logging.StreamHandler()],
    )
    return logging.getLogger(__name__)


logger = setup_logging()


# ---------------------------------------------------------------- state
def load_state() -> Dict[str, Any]:
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_github_state(update: Dict[str, Any]) -> None:
    """Merge GitHub test ids under config.json['github'] (leave S3 keys alone)."""
    state = load_state()
    github = dict(state.get(GITHUB_STATE_KEY) or {})
    github.update(update)
    state[GITHUB_STATE_KEY] = github
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    logger.info(f"✓ Saved github state to {STATE_FILE}")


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


# ----------------------------------------------------------- Continuum
def resolve_github_integration(cv, name: str = INTEGRATION_NAME) -> Dict[str, Any]:
    integrations = _paginate(cv.list_integrations)
    match = find_by_name(integrations, name)
    if not match:
        names = ", ".join(i.get("name", "?") for i in integrations) or "(none)"
        sys.exit(
            f"GitHub integration '{name}' not found. Existing: {names}\n"
            "Create it in the console first (Shared resources → Integrations)."
        )
    if match.get("integrationType") != "GITHUB":
        sys.exit(
            f"Integration '{name}' is type {match.get('integrationType')}, expected GITHUB"
        )
    logger.info(
        f"  Integration: {match['name']} ({match['integrationId']}) type=GITHUB"
    )
    return match


def ensure_collector(cv) -> Dict[str, Any]:
    """One AWS_COLLECTOR per account/region. Create if missing, else reuse Active."""
    existing = _paginate(cv.list_collectors)
    active = [c for c in existing if c.get("status") == "ACTIVE"]
    if active:
        c = active[0]
        logger.info(f"  Collector exists (ACTIVE): {c['collectorId']}")
        return c
    if existing:
        c = existing[0]
        logger.info(
            f"  Collector exists (status={c.get('status')}): {c['collectorId']}"
        )
        return c
    try:
        resp = cv.create_collector(type="AWS_COLLECTOR")
    except ClientError as e:
        code = e.response["Error"]["Code"]
        logger.error(f"✗ create_collector failed: {code}: {e.response['Error'].get('Message', '')}")
        # Race: another caller created it; re-list.
        again = _paginate(cv.list_collectors)
        if again:
            logger.info(f"  Using collector found after create race: {again[0]['collectorId']}")
            return again[0]
        raise
    collector_id = resp.get("collectorId") or resp.get("collector", {}).get("collectorId")
    collector_arn = resp.get("collectorArn") or resp.get("collector", {}).get("collectorArn")
    if not collector_id:
        # Some shapes only return ids via list.
        again = _paginate(cv.list_collectors)
        if not again:
            sys.exit("create_collector returned no id and list_collectors is empty")
        logger.info(f"✓ Created collector: {again[0]['collectorId']}")
        return again[0]
    out = {
        "collectorId": collector_id,
        "collectorArn": collector_arn
        or f"arn:aws:continuum:{region}:{boto3.client('sts').get_caller_identity()['Account']}:collectors/{collector_id}",
        "type": "AWS_COLLECTOR",
        "status": resp.get("status", "CREATING"),
    }
    logger.info(f"✓ Created collector: {collector_id}")
    return out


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


def ensure_github_environment(
    cv,
    *,
    name: str,
    integration_id: str,
    repository: str,
    frequency: str,
    patch_policy: str,
) -> tuple[str, bool]:
    """Return (environment_id, created). Reuses an existing env with the same name."""
    existing = find_by_name(_paginate(cv.list_environments), name)
    if existing:
        logger.info(
            f"  Environment exists (reuse): {existing['name']} ({existing['environmentId']})"
        )
        return existing["environmentId"], False

    try:
        resp = cv.create_environment(
            name=name,
            configuration={
                "codeConfiguration": {
                    "sourceConfiguration": {
                        "repositorySources": [
                            {
                                "integrationId": integration_id,
                                "repository": repository,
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
    except ClientError as e:
        code = e.response["Error"]["Code"]
        msg = e.response["Error"].get("Message", "")
        if code == "ValidationException" and "public" in msg.lower():
            sys.exit(
                f"✗ Continuum rejected repository '{repository}': it is public.\n"
                "  Continuum supports only private repositories (a proposed fix on a\n"
                "  public repo would disclose the vulnerability).\n"
                "  Make the repo private, or pass --repository owner/private-repo."
            )
        logger.error(f"✗ create_environment failed: {code}: {msg}")
        raise
    env_id = resp["environmentId"]
    logger.info(
        f"✓ Created environment: {name} ({env_id}) — first scan starts automatically"
    )
    return env_id, True


def collector_role_name(env_name: str) -> str:
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in env_name)
    return f"{ROLE_NAME_PREFIX}-{safe}"


def ensure_collector_data_access_role(
    iam, *, account_id: str, env_id: str, env_name: str, collector_arn: str
) -> str:
    """Create/update IAM role Continuum assumes for collector inventory access."""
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
            Path=ROLE_PATH,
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
    try:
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
    except ClientError as e:
        logger.error(
            f"✗ associate_collector failed: {e.response['Error']['Code']}: "
            f"{e.response['Error'].get('Message', '')}"
        )
        raise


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
    """Prefer an in-progress scan (wait on it). Otherwise start a new one.

    If the newest scan already finished, start another so re-runs produce fresh
    results. create_environment's auto-scan is treated the same as in-progress.
    """
    scans = list_scans(cv, environment_id)
    in_prog = find_in_progress_scan(scans)
    if in_prog:
        scan_id = in_prog["scanRunId"]
        status = in_prog.get("status")
        logger.info(
            f"  Scan already in progress ({status}): {scan_id} — waiting on it"
        )
        return scan_id

    try:
        resp = cv.create_code_scan(environmentId=environment_id)
        scan_id = resp.get("scanRunId")
        if scan_id:
            logger.info(f"✓ Started code scan: {scan_id}")
            return scan_id
    except ClientError as e:
        code = e.response["Error"]["Code"]
        msg = e.response["Error"].get("Message", "")
        if code == "ServiceQuotaExceededException":
            logger.info(
                f"  create_code_scan deferred ({code}): waiting on in-progress scan"
            )
            again = find_in_progress_scan(list_scans(cv, environment_id))
            if again:
                logger.info(f"  Using in-progress scan: {again['scanRunId']}")
                return again["scanRunId"]
            scan_id = latest_scan_id(cv, environment_id)
            if scan_id:
                logger.info(f"  Using latest scan: {scan_id}")
                return scan_id
        raise

    # create returned no id — fall back to whatever Continuum listed.
    scan_id = latest_scan_id(cv, environment_id)
    if scan_id:
        logger.info(f"  Using scan: {scan_id}")
    else:
        logger.warning("No scan found yet")
    return scan_id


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
    counts = Counter((i.get("severity") or i.get("severityLevel") or "?").upper() for i in items)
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
    # Sample titles (no source snippets — those go only to the local file).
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
        description="Continuum GitHub env test (kyopark2014/cde-pilot + AWS context)"
    )
    parser.add_argument(
        "--env-name",
        default=DEFAULT_ENV_NAME,
        help=f"Environment name (default: {DEFAULT_ENV_NAME}; not the S3 env 'agentic-work')",
    )
    parser.add_argument("--repository", default=REPOSITORY)
    parser.add_argument("--integration-name", default=INTEGRATION_NAME)
    parser.add_argument(
        "--scan-frequency",
        default=DEFAULT_SCAN_FREQUENCY,
        choices=["P1D", "P2D", "P7D", "PT0H"],
    )
    parser.add_argument(
        "--patch-policy",
        default="DISABLED",
        choices=["ENABLED", "DISABLED"],
        help="Whether Continuum opens PRs for remediations",
    )
    parser.add_argument("--no-wait", action="store_true")
    parser.add_argument("--wait-minutes", type=int, default=90)
    parser.add_argument(
        "--findings",
        action="store_true",
        help="Only fetch findings for the GitHub environment and exit",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Ignored (kept for compatibility; the script never prompts)",
    )
    parser.add_argument(
        "--skip-aws-context",
        action="store_true",
        help="Skip Continuum Collector create/associate (code scan only)",
    )
    args = parser.parse_args()

    if args.env_name == "agentic-work":
        sys.exit(
            "Refusing env-name 'agentic-work' (that is the existing S3 environment). "
            f"Use the default '{DEFAULT_ENV_NAME}' or another new name."
        )

    account_id = boto3.client("sts", region_name=region).get_caller_identity()["Account"]
    cv = boto3.client("continuum", region_name=region)
    iam = boto3.client("iam", region_name=region)

    if args.findings:
        github = load_state().get(GITHUB_STATE_KEY) or {}
        env_id = github.get("environment_id") or (
            find_by_name(_paginate(cv.list_environments), args.env_name) or {}
        ).get("environmentId")
        if not env_id:
            sys.exit("No GitHub environment found. Run without --findings first.")
        show_findings(cv, env_id)
        return

    logger.info(
        f"Account {account_id}, region {region}\n"
        f"  integration={args.integration_name}  repo={args.repository}\n"
        f"  env={args.env_name}\n"
        "  Starting (usage-based Continuum charges may apply)"
    )

    # 1) GitHub integration (console-created)
    integ = resolve_github_integration(cv, args.integration_name)
    integration_id = integ["integrationId"]

    # 2) AWS context — Continuum Collector
    collector_id = None
    collector_arn = None
    role_arn = None
    if not args.skip_aws_context:
        collector = ensure_collector(cv)
        collector_id = collector["collectorId"]
        collector_arn = collector.get("collectorArn") or (
            f"arn:aws:continuum:{region}:{account_id}:collectors/{collector_id}"
        )
        if collector.get("status") != "ACTIVE":
            wait_collector_active(cv, collector_id)

    # 3) Environment (reuse if present)
    env_id, created = ensure_github_environment(
        cv,
        name=args.env_name,
        integration_id=integration_id,
        repository=args.repository,
        frequency=args.scan_frequency,
        patch_policy=args.patch_policy,
    )

    # 4) Associate AWS context with THIS environment (new role for this env)
    if not args.skip_aws_context and collector_arn:
        role_arn = ensure_collector_data_access_role(
            iam,
            account_id=account_id,
            env_id=env_id,
            env_name=args.env_name,
            collector_arn=collector_arn,
        )
        ensure_collector_associated(
            cv,
            environment_id=env_id,
            collector_arn=collector_arn,
            role_arn=role_arn,
        )

    save_github_state(
        {
            "region": region,
            "accountId": account_id,
            "integration_id": integration_id,
            "integration_name": args.integration_name,
            "repository": args.repository,
            "environment_id": env_id,
            "environment_name": args.env_name,
            "environment_created": created,
            "collector_id": collector_id,
            "collector_arn": collector_arn,
            "collector_data_access_role_arn": role_arn,
            "scan_frequency": args.scan_frequency,
            "patch_creation_policy": args.patch_policy,
        }
    )

    # 5) Scan — if one is already running, wait on it; otherwise start a new one.
    scan_id = ensure_scan(cv, env_id)
    if not scan_id:
        logger.warning("No scan id. Check later with: python test_github_rep.py --findings")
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
