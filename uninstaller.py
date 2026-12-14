#!/usr/bin/env python3
"""
AWS Continuum Uninstaller.

Deletes the resources created by installer.py, in dependency order:

    1. Continuum environment   (an integration cannot be deleted while one references it)
    2. Continuum integration
    3. IAM role + inline policy
    4. Secrets Manager secret holding the External ID
    5. S3 objects of this app (the bucket itself only when empty, or with --delete-bucket)

Deletion is irreversible. Without --yes the script lists what it found and asks
for confirmation first. Use --dry-run to only list.
"""

import argparse
import json
import logging
import os
import sys
import time
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

region = "us-west-2"
ROLE_PATH = "/continuum/integrations/"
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


def load_state() -> Dict[str, Any]:
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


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


def _is_missing(e: ClientError) -> bool:
    return e.response["Error"]["Code"] in (
        "ResourceNotFoundException", "NoSuchEntity", "NoSuchBucket", "404", "NotFound",
    )


class Names:
    """Must stay in sync with installer.Names."""

    def __init__(self, app: str, account_id: str):
        self.app = app
        self.bucket = f"continuum-src-{account_id}-{region}"
        self.role = f"ContinuumIntegrationRole-{app}"
        self.secret = f"continuum/{app}/integration-external-id"
        self.integration = f"{app}-s3"
        self.environment = app
        self.zip_key = f"code/{app}.zip"


# ------------------------------------------------------------- discovery
def discover(cv, iam, s3, secrets_client, names: Names, state: Dict[str, Any]) -> Dict[str, Any]:
    """Look up what actually exists. Ids saved in config.json are preferred, names are the fallback."""
    found: Dict[str, Any] = {}

    envs = _paginate(cv.list_environments)
    env = next((e for e in envs if e["environmentId"] == state.get("environment_id")), None) \
        or find_by_name(envs, names.environment)
    if env:
        found["environment"] = env

    integs = _paginate(cv.list_integrations)
    # An integration made in the console has a different name, so also follow the
    # reference from our environment (its S3 source) and the bucket it points at.
    referenced = set()
    if env:
        try:
            cfg = cv.get_environment(environmentId=env["environmentId"]).get("configuration", {})
            sources = cfg.get("codeConfiguration", {}).get("sourceConfiguration", {}).get("s3Sources", [])
            referenced = {s["integrationId"] for s in sources}
        except ClientError as e:
            if not _is_missing(e):
                raise
    integ = (
        next((i for i in integs if i["integrationId"] == state.get("integration_id")), None)
        or next((i for i in integs if i["integrationId"] in referenced), None)
        or find_by_name(integs, names.integration)
    )
    if integ:
        found["integration"] = integ

    try:
        iam.get_role(RoleName=names.role)
        found["role"] = names.role
    except ClientError as e:
        if not _is_missing(e):
            raise

    try:
        secrets_client.describe_secret(SecretId=names.secret)
        found["secret"] = names.secret
    except ClientError as e:
        if not _is_missing(e):
            raise

    try:
        s3.head_bucket(Bucket=names.bucket)
        found["bucket"] = names.bucket
    except ClientError as e:
        if e.response["Error"]["Code"] not in ("404", "NoSuchBucket", "NotFound"):
            raise
    return found


def print_plan(found: Dict[str, Any], names: Names, delete_bucket: bool) -> None:
    logger.info("Resources found:")
    if "environment" in found:
        logger.info(f"  Continuum environment : {found['environment']['name']} ({found['environment']['environmentId']})")
    if "integration" in found:
        logger.info(f"  Continuum integration : {found['integration']['name']} ({found['integration']['integrationId']})")
    if "role" in found:
        logger.info(f"  IAM role              : {found['role']}")
    if "secret" in found:
        logger.info(f"  Secret (External ID)  : {found['secret']}")
    if "bucket" in found:
        scope = "the whole bucket" if delete_bucket else f"object {names.zip_key} (bucket only if empty afterwards)"
        logger.info(f"  S3                    : {found['bucket']} -> {scope}")
    if not found:
        logger.info("  (nothing)")


# --------------------------------------------------------------- deletion
def delete_environment(cv, environment_id: str, timeout: int = 300) -> bool:
    try:
        cv.delete_environment(environmentId=environment_id)
    except ClientError as e:
        if _is_missing(e):
            return True
        logger.error(f"✗ delete_environment failed: {e}")
        return False
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not any(e["environmentId"] == environment_id for e in _paginate(cv.list_environments)):
            logger.info(f"✓ Deleted environment {environment_id}")
            return True
        time.sleep(5)
    logger.warning(f"Environment {environment_id} is still listed after {timeout}s")
    return False


def delete_integration(cv, integration_id: str) -> bool:
    try:
        cv.delete_integration(integrationId=integration_id)
        logger.info(f"✓ Deleted integration {integration_id}")
        return True
    except ClientError as e:
        if _is_missing(e):
            return True
        # ConflictException: an environment (possibly not ours) still references it.
        logger.error(f"✗ delete_integration failed: {e.response['Error']['Code']}: "
                     f"{e.response['Error'].get('Message', '')}")
        return False


def delete_role(iam, role_name: str) -> None:
    try:
        for name in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role_name, PolicyName=name)
        for p in iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=role_name, PolicyArn=p["PolicyArn"])
        iam.delete_role(RoleName=role_name)
        logger.info(f"✓ Deleted role {role_name}")
    except ClientError as e:
        if not _is_missing(e):
            logger.error(f"✗ Could not delete role {role_name}: {e}")


def delete_secret(secrets_client, secret_id: str) -> None:
    try:
        secrets_client.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
        logger.info(f"✓ Deleted secret {secret_id}")
    except ClientError as e:
        if not _is_missing(e):
            logger.error(f"✗ Could not delete secret {secret_id}: {e}")


def _delete_versions(s3, bucket: str, prefix: str = "", key: Optional[str] = None) -> int:
    """Delete every version and delete marker (the bucket is versioned)."""
    count = 0
    paginator = s3.get_paginator("list_object_versions")
    for page in paginator.paginate(Bucket=bucket, Prefix=key or prefix):
        batch = [
            {"Key": o["Key"], "VersionId": o["VersionId"]}
            for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
            if key is None or o["Key"] == key
        ]
        for i in range(0, len(batch), 1000):
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch[i:i + 1000], "Quiet": True})
            count += len(batch[i:i + 1000])
    return count


def delete_s3(s3, names: Names, delete_bucket: bool) -> None:
    bucket = names.bucket
    try:
        if delete_bucket:
            n = _delete_versions(s3, bucket)
            logger.info(f"✓ Removed {n} object versions from {bucket}")
        else:
            n = _delete_versions(s3, bucket, key=names.zip_key)
            logger.info(f"✓ Removed {n} versions of {names.zip_key}")
        remaining = s3.list_object_versions(Bucket=bucket, MaxKeys=1)
        if remaining.get("Versions") or remaining.get("DeleteMarkers"):
            logger.info(f"  Bucket {bucket} still holds other objects (other apps or patches); kept. "
                        "Use --delete-bucket to remove everything.")
            return
        s3.delete_bucket(Bucket=bucket)
        logger.info(f"✓ Deleted bucket {bucket}")
    except ClientError as e:
        if not _is_missing(e):
            logger.error(f"✗ S3 cleanup failed: {e}")


# ------------------------------------------------------------------- main
def main():
    parser = argparse.ArgumentParser(description="AWS Continuum Uninstaller")
    parser.add_argument("--app-name", help="Name used by installer.py (default: from config.json, else 'agentic-work')")
    parser.add_argument("--dry-run", action="store_true", help="List what would be deleted, then stop")
    parser.add_argument("--delete-bucket", action="store_true",
                        help="Delete the whole bucket including other objects (default: only this app's zip)")
    parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt and proceed with deletion")
    args = parser.parse_args()

    state = load_state()
    app = args.app_name or state.get("projectName") or "agentic-work"
    account_id = boto3.client("sts", region_name=region).get_caller_identity()["Account"]
    names = Names(app, account_id)

    cv = boto3.client("continuum", region_name=region)
    iam = boto3.client("iam", region_name=region)
    s3 = boto3.client("s3", region_name=region)
    secrets_client = boto3.client("secretsmanager", region_name=region)

    logger.info(f"Account {account_id}, region {region}, app '{app}'")
    found = discover(cv, iam, s3, secrets_client, names, state)
    print_plan(found, names, args.delete_bucket)
    if not found:
        return
    if args.dry_run:
        return

    if not args.yes:
        if input("\nThis cannot be undone. Are you sure you want to continue? (yes/no): ").strip().lower() != "yes":
            logger.info("Cancelled.")
            return

    # Order matters: environment -> integration -> role -> secret -> bucket.
    env_ok = True
    if "environment" in found:
        env_ok = delete_environment(cv, found["environment"]["environmentId"])
    if "integration" in found:
        if env_ok:
            if not delete_integration(cv, found["integration"]["integrationId"]):
                logger.warning("Integration kept; the role and bucket it uses are kept too.")
                return
        else:
            logger.warning("Environment still exists, so the integration, role and bucket are kept.")
            return
    if "role" in found:
        delete_role(iam, found["role"])
    if "secret" in found:
        delete_secret(secrets_client, found["secret"])
    if "bucket" in found:
        delete_s3(s3, names, args.delete_bucket)

    for path in (STATE_FILE, FINDINGS_FILE):
        if os.path.exists(path):
            os.remove(path)
            logger.info(f"✓ Removed local file {os.path.basename(path)}")
    logger.info("Done.")


if __name__ == "__main__":
    main()
