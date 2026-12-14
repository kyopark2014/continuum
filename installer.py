#!/usr/bin/env python3
"""
AWS Continuum Installer using boto3.

Sets up a code-vulnerability scan of a local project with AWS Continuum, using the
Amazon S3 integration type:

    local project --(git ls-files, secrets excluded)--> zip --> S3 bucket (code/)
    IAM role (/continuum/integrations/) + External ID (Secrets Manager)
    Continuum integration --> environment --> scan --> findings

Style follows agentic-work/installer.py (standalone boto3 script, setup_logging,
argparse, confirmation prompts, state written to config.json). Delete everything
again with uninstaller.py.

IMPORTANT
  * Creating an environment immediately starts the first scan (even with scan
    frequency PT0H) and Continuum is a pay-per-use service. The script asks for
    confirmation before that step unless --yes is given.
  * The zip is uploaded to AWS. Files named .env*, config.json, *_config.json are
    excluded, but review --dry-run output before uploading a project you have not
    audited.
  * create-integration was rejected (HTTP 401) through the CLI in the account this
    was developed against, while the console worked. If boto3 gets the same
    answer, the script prints the console values and you re-run with
    --integration-id <id>.
"""

import argparse
import json
import logging
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import zipfile
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

# Configuration
region = "us-west-2"
CODE_PREFIX = "code/"
CONTEXT_PREFIX = "context/"
PATCH_PREFIX = "continuum-patches/"
ROLE_PATH = "/continuum/integrations/"
DEFAULT_SCAN_FREQUENCY = "PT0H"  # P1D | P2D | P7D | PT0H (recurring scans off)
SCAN_DONE = {"SUCCEEDED", "FAILED"}

# Files that must never be uploaded.
EXCLUDE_RE = re.compile(r"(^|/)(\.env[^/]*|config\.json|[^/]*_config\.json|\.DS_Store)$")
# Source and build files worth scanning.
INCLUDE_RE = re.compile(
    r"\.(py|js|jsx|ts|tsx|sh|toml|txt|yaml|yml|sql)$"
    r"|(^|/)Dockerfile$|(^|/)requirements[^/]*$|(^|/)package\.json$"
)

STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
FINDINGS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "findings.json")


def setup_logging(log_level=logging.INFO):
    """Setup logging configuration."""
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[logging.StreamHandler()],
    )
    return logging.getLogger(__name__)


logger = setup_logging()


class Names:
    """All resource names derive from the app name, so uninstaller.py can find them."""

    def __init__(self, app: str, account_id: str):
        self.app = app
        self.account_id = account_id
        self.bucket = f"continuum-src-{account_id}-{region}"
        self.role = f"ContinuumIntegrationRole-{app}"
        self.secret = f"continuum/{app}/integration-external-id"
        self.integration = f"{app}-s3"
        self.environment = app
        self.zip_key = f"{CODE_PREFIX}{app}.zip"

    @property
    def role_arn(self) -> str:
        return f"arn:aws:iam::{self.account_id}:role{ROLE_PATH}{self.role}"


# ---------------------------------------------------------------- state file
def load_state() -> Dict[str, Any]:
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_state(update: Dict[str, Any]) -> None:
    """Merge resource ids into config.json (ids only, never the External ID)."""
    state = load_state()
    state.update(update)
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    logger.info(f"✓ Saved state to {STATE_FILE}")


def confirm(message: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    return input(f"{message} (yes/no): ").strip().lower() == "yes"


# ------------------------------------------------------------- source / zip
def list_source_files(source_dir: str) -> List[str]:
    """Tracked files only (git ls-files), minus secrets, plus source types."""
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
    # Defense in depth: re-check what actually went into the archive.
    with zipfile.ZipFile(zip_path) as zf:
        bad = [n for n in zf.namelist() if EXCLUDE_RE.search(n)]
    if bad:
        raise RuntimeError(f"Secret-like files found in archive: {bad[:5]}")
    return os.path.getsize(zip_path)


# --------------------------------------------------------------------- S3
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


# ----------------------------------------------------------- External ID
def trust_policy(external_id: str) -> Dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ContinuumAccess",
                "Effect": "Allow",
                "Principal": {"Service": "continuum.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
            }
        ],
    }


def _external_id_from_role(iam, role_name: str) -> Optional[str]:
    try:
        doc = iam.get_role(RoleName=role_name)["Role"]["AssumeRolePolicyDocument"]
        return doc["Statement"][0]["Condition"]["StringEquals"]["sts:ExternalId"]
    except (ClientError, KeyError, IndexError):
        return None


def get_or_create_external_id(iam, secrets_client, names: Names) -> str:
    """Secrets Manager is the single source of truth for the External ID.

    If the secret is missing but the role already exists (for example created by
    hand), adopt the role's value instead of generating a new one, so an existing
    integration is not broken by a trust-policy change.
    """
    try:
        return secrets_client.get_secret_value(SecretId=names.secret)["SecretString"]
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    value = _external_id_from_role(iam, names.role)
    origin = "adopted from existing role trust policy"
    if not value:
        value = "cv-" + secrets.token_hex(16)
        origin = "generated"
    secrets_client.create_secret(
        Name=names.secret,
        SecretString=value,
        Description="External ID for the AWS Continuum S3 integration role",
    )
    logger.info(f"✓ Stored External ID in Secrets Manager ({origin}): {names.secret}")
    return value


# ------------------------------------------------------------------- IAM
def ensure_integration_role(iam, names: Names, external_id: str) -> str:
    permissions = {
        "Version": "2012-10-17",
        "Statement": [
            {  # Must be unconditional: Continuum uses it to validate bucket access.
                "Sid": "ListSourceBucket",
                "Effect": "Allow",
                "Action": ["s3:ListBucket"],
                "Resource": f"arn:aws:s3:::{names.bucket}",
            },
            {
                "Sid": "ReadSourcePrefixes",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                "Resource": [
                    f"arn:aws:s3:::{names.bucket}/{CODE_PREFIX}*",
                    f"arn:aws:s3:::{names.bucket}/{CONTEXT_PREFIX}*",
                ],
            },
            {
                "Sid": "DeliverContinuumPatches",
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"],
                "Resource": f"arn:aws:s3:::{names.bucket}/{PATCH_PREFIX}*",
            },
        ],
    }
    created = False
    try:
        iam.create_role(
            RoleName=names.role,
            Path=ROLE_PATH,
            AssumeRolePolicyDocument=json.dumps(trust_policy(external_id)),
            Description="Lets AWS Continuum read source code from the project bucket",
        )
        created = True
        logger.info(f"✓ Created role: {names.role}")
    except ClientError as e:
        if e.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
        iam.update_assume_role_policy(
            RoleName=names.role, PolicyDocument=json.dumps(trust_policy(external_id))
        )
        logger.info(f"  Role exists, trust policy refreshed: {names.role}")
    iam.put_role_policy(
        RoleName=names.role,
        PolicyName="ContinuumIntegrationAccess",
        PolicyDocument=json.dumps(permissions),
    )
    arn = iam.get_role(RoleName=names.role)["Role"]["Arn"]
    if f"role{ROLE_PATH}" not in arn:
        raise RuntimeError(f"Role ARN does not use {ROLE_PATH}: {arn}")
    if created:
        logger.info("  Waiting 20s for IAM propagation...")
        time.sleep(20)
    return arn


# -------------------------------------------------------------- Continuum
def _paginate(fn, **kwargs) -> List[Dict[str, Any]]:
    items, token = [], None
    while True:
        resp = fn(**kwargs, **({"nextToken": token} if token else {}))
        items += resp.get("items", [])
        token = resp.get("nextToken")
        if not token:
            return items


def find_by_name(items: List[Dict[str, Any]], name: str) -> Optional[Dict[str, Any]]:
    return next((i for i in items if i.get("name") == name), None)


def ensure_integration(
    cv, names: Names, role_arn: str, external_id: str, explicit_id: Optional[str]
) -> str:
    if explicit_id:
        cv.get_integration(integrationId=explicit_id)  # fail early on a bad id
        logger.info(f"  Using integration: {explicit_id}")
        return explicit_id

    existing = find_by_name(_paginate(cv.list_integrations), names.integration)
    if existing:
        logger.info(f"  Integration exists: {existing['integrationId']}")
        return existing["integrationId"]

    try:
        resp = cv.create_integration(
            name=names.integration,
            providerConfiguration={
                "s3": {
                    "bucket": names.bucket,
                    "roleArn": role_arn,
                    "externalId": external_id,
                }
            },
        )
    except ClientError as e:
        code = e.response["Error"]["Code"]
        logger.error(f"✗ create_integration failed: {code}: {e.response['Error'].get('Message', '')}")
        logger.error(
            "\nCreate the integration in the console instead:\n"
            "  https://console.aws.amazon.com/continuum/  →  Shared resources → Integrations → Add integration\n"
            f"    Source provider : Amazon S3\n"
            f"    S3 bucket       : {names.bucket}\n"
            f"    IAM role ARN    : {role_arn}\n"
            "    External ID     : copy it, do not retype:\n"
            f"      aws secretsmanager get-secret-value --region {region} "
            f"--secret-id {names.secret} --query SecretString --output text\n"
            "Then re-run:  python installer.py --source <dir> --integration-id <id>\n"
        )
        sys.exit(1)
    logger.info(f"✓ Created integration: {resp['integrationId']}")
    return resp["integrationId"]


def ensure_environment(cv, names: Names, integration_id: str, frequency: str) -> str:
    existing = find_by_name(_paginate(cv.list_environments), names.environment)
    if existing:
        logger.info(f"  Environment exists: {existing['environmentId']}")
        return existing["environmentId"]
    resp = cv.create_environment(
        name=names.environment,
        configuration={
            "codeConfiguration": {
                "sourceConfiguration": {
                    "s3Sources": [{"integrationId": integration_id, "codePrefix": CODE_PREFIX}]
                },
                "environmentConfiguration": {"scanFrequency": frequency},
            }
        },
    )
    logger.info(f"✓ Created environment: {resp['environmentId']} (first scan starts automatically)")
    return resp["environmentId"]


def latest_scan_id(cv, environment_id: str, timeout: int = 120) -> Optional[str]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        scans = cv.list_code_scans(environmentId=environment_id).get("scans", [])
        if scans:
            return max(scans, key=lambda s: s["createdAt"])["scanRunId"]
        time.sleep(5)
    return None


def wait_for_scan(cv, environment_id: str, scan_id: str, max_minutes: int) -> str:
    deadline = time.time() + max_minutes * 60
    last = None
    while time.time() < deadline:
        scan = cv.get_code_scan(environmentId=environment_id, scanRunId=scan_id)["scan"]
        status = scan["status"]
        if status != last:
            logger.info(f"  scan {scan_id[:8]}… status: {status}")
            last = status
        if status in SCAN_DONE:
            if status == "FAILED":
                logger.error(
                    f"✗ Scan failed at {scan.get('failureStage')}: {scan.get('failureMessage')}"
                )
            return status
        time.sleep(30)
    logger.warning(f"Timed out after {max_minutes} min; last status {last}. Re-run with --findings later.")
    return last or "UNKNOWN"


def show_findings(cv, environment_id: str) -> None:
    findings = _paginate(cv.list_code_findings, environmentId=environment_id)
    issues = _paginate(cv.list_code_issues, environmentId=environment_id)
    logger.info(f"Findings: {len(findings)}   Issues: {len(issues)}")
    # Findings can quote source code, so keep them in a local, git-ignored file.
    with open(FINDINGS_FILE, "w", encoding="utf-8") as f:
        json.dump({"findings": findings, "issues": issues}, f, indent=2, default=str)
    logger.info(f"✓ Full results written to {FINDINGS_FILE}")


# ------------------------------------------------------------------- main
def main():
    parser = argparse.ArgumentParser(description="AWS Continuum Installer (S3 integration)")
    parser.add_argument("--source", default="../agentic-work",
                        help="Git project to scan (default: ../agentic-work)")
    parser.add_argument("--app-name", help="Name used for resources (default: source directory name)")
    parser.add_argument("--dry-run", action="store_true",
                        help="List the files that would be uploaded, then stop. Creates nothing.")
    parser.add_argument("--integration-id",
                        help="Use an integration created in the console (skips create-integration)")
    parser.add_argument("--scan-frequency", default=DEFAULT_SCAN_FREQUENCY,
                        choices=["P1D", "P2D", "P7D", "PT0H"])
    parser.add_argument("--no-wait", action="store_true", help="Do not wait for the scan to finish")
    parser.add_argument("--wait-minutes", type=int, default=60)
    parser.add_argument("--findings", action="store_true",
                        help="Only fetch findings of the existing environment and exit")
    parser.add_argument("--rescan", action="store_true",
                        help="Start a new scan of the existing environment (re-uploads source first)")
    parser.add_argument("--yes", action="store_true", help="Skip confirmation prompts")
    args = parser.parse_args()

    source_dir = os.path.abspath(args.source)
    app = args.app_name or os.path.basename(source_dir.rstrip("/"))

    # --dry-run needs no AWS access at all.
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
    secrets_client = boto3.client("secretsmanager", region_name=region)

    if args.findings:
        env_id = load_state().get("environment_id") or (
            find_by_name(_paginate(cv.list_environments), names.environment) or {}
        ).get("environmentId")
        if not env_id:
            sys.exit("No environment found. Run the installer first.")
        show_findings(cv, env_id)
        return

    logger.info(f"Account {account_id}, region {region}, app '{app}', {len(files)} source files")
    if not files:
        sys.exit(f"No scannable files found in {source_dir} (is it a git repository?)")

    if not confirm(
        f"Upload {len(files)} files from {source_dir} to s3://{names.bucket}/{names.zip_key} "
        "and start a Continuum scan (usage-based charges apply)?",
        args.yes,
    ):
        logger.info("Cancelled.")
        return

    # 1) source -> S3
    with tempfile.TemporaryDirectory() as tmp:
        zip_path = os.path.join(tmp, f"{app}.zip")
        size = build_zip(source_dir, files, zip_path)
        logger.info(f"✓ Built {zip_path} ({size / 1024 / 1024:.1f} MB)")
        ensure_bucket(s3, names)
        s3.upload_file(zip_path, names.bucket, names.zip_key)
        logger.info(f"✓ Uploaded s3://{names.bucket}/{names.zip_key}")

    # 2) rescan of an existing setup: new scan only
    env = find_by_name(_paginate(cv.list_environments), names.environment)
    if args.rescan:
        if not env:
            sys.exit("No existing environment to rescan. Run without --rescan first.")
        scan = cv.create_code_scan(environmentId=env["environmentId"])
        scan_id = scan.get("scanRunId") or latest_scan_id(cv, env["environmentId"])
        if not args.no_wait and scan_id:
            wait_for_scan(cv, env["environmentId"], scan_id, args.wait_minutes)
        show_findings(cv, env["environmentId"])
        return

    # 3) IAM + integration + environment
    external_id = get_or_create_external_id(iam, secrets_client, names)
    role_arn = ensure_integration_role(iam, names, external_id)
    integration_id = ensure_integration(cv, names, role_arn, external_id, args.integration_id)
    env_id = ensure_environment(cv, names, integration_id, args.scan_frequency)

    save_state({
        "projectName": app,
        "region": region,
        "accountId": account_id,
        "bucket": names.bucket,
        "zip_key": names.zip_key,
        "role_name": names.role,
        "role_arn": role_arn,
        "external_id_secret": names.secret,
        "integration_id": integration_id,
        "integration_name": names.integration,
        "environment_id": env_id,
        "environment_name": names.environment,
    })

    # 4) scan
    scan_id = latest_scan_id(cv, env_id)
    if not scan_id:
        logger.warning("No scan found yet. Check later with: python installer.py --findings")
        return
    if args.no_wait:
        logger.info(f"Scan {scan_id} started. Fetch results later with --findings.")
        return
    if wait_for_scan(cv, env_id, scan_id, args.wait_minutes) == "SUCCEEDED":
        show_findings(cv, env_id)


if __name__ == "__main__":
    main()
