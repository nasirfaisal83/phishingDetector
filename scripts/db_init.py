"""Operator helper: initialize the runtime secret and the private RDS schema without public DB access.

    cd backend && .venv/bin/python ../scripts/db_init.py secret    # stage 1: create or reuse the app password
    cd backend && .venv/bin/python ../scripts/db_init.py migrate   # stage 2: through scripts/tunnel.sh
    cd backend && .venv/bin/python ../scripts/db_init.py status    # read-only checks

Rules:
- Uses the operator's AWS identity (deploy.local.env profile) and refuses any account but the expected one.
- The app password is generated once with `secrets` (CSPRNG), stored directly in Secrets Manager and
  never printed. A re-run reuses the existing value.
- The RDS-managed master secret is read only here, on the operator laptop, never on a host.
- TLS hostname verification stays on through the tunnel: host=<RDS DNS name>, hostaddr=127.0.0.1,
  sslmode=verify-full against the regional RDS CA bundle.
- Errors are redacted to error class and SQLSTATE.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import boto3  # noqa: E402  (ops dependency group)
import psycopg  # noqa: E402
from botocore.exceptions import BotoCoreError, ClientError  # noqa: E402

from app.migrate import apply_migrations, ensure_runtime_role, latest_version  # noqa: E402

APP_ROLE = "phishing_app"


def die(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def load_env() -> dict[str, str]:
    path = ROOT / "deploy.local.env"
    if not path.is_file():
        die("create deploy.local.env from deploy.local.env.example")
    env: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip().strip('"')
    for key in ("AWS_PROFILE", "AWS_REGION", "EXPECTED_ACCOUNT_ID"):
        if not env.get(key):
            die(f"{key} missing in deploy.local.env")
    return env


def tf_outputs() -> dict[str, object]:
    try:
        raw = subprocess.run(  # noqa: S603
            ["terraform", f"-chdir={ROOT / 'infra'}", "output", "-json"],  # noqa: S607
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        die("could not read Terraform outputs (has stage 1 been applied from this machine?)")
    return {k: v.get("value") for k, v in json.loads(raw).items()}


def session(env: dict[str, str]) -> boto3.Session:
    s = boto3.Session(profile_name=env["AWS_PROFILE"], region_name=env["AWS_REGION"])
    try:
        account = s.client("sts").get_caller_identity()["Account"]
    except (BotoCoreError, ClientError):
        die(f"no valid AWS session for profile {env['AWS_PROFILE']} (try: aws sso login)")
    if account != env["EXPECTED_ACCOUNT_ID"]:
        die(f"credentials are for account ********{account[-4:]}, not the expected demo account. Refusing.")
    print(f"==> account ********{account[-4:]}, region {env['AWS_REGION']}")
    return s


def read_app_password(sm, arn: str) -> str | None:
    try:
        value = sm.get_secret_value(SecretId=arn)["SecretString"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None  # the secret exists but has no value yet
        die(f"cannot read the app secret ({exc.response['Error']['Code']})")
    return value or None


def cmd_secret(sess: boto3.Session, out: dict) -> None:
    sm = sess.client("secretsmanager")
    arn = str(out["app_secret_arn"])
    if read_app_password(sm, arn):
        print("==> app secret already has a value: reused (not printed)")
        return
    sm.put_secret_value(SecretId=arn, SecretString=secrets.token_urlsafe(32))
    print("==> app secret created with a new random value (not printed)")


def ca_bundle(region: str) -> Path:
    cache = Path.home() / ".cache" / "phishing-detector"
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / f"rds-ca-{region}.pem"
    if not path.is_file():
        url = f"https://truststore.pki.rds.amazonaws.com/{region}/{region}-bundle.pem"
        with urllib.request.urlopen(url, timeout=20) as response:  # noqa: S310 - fixed public HTTPS URL
            path.write_bytes(response.read())
    return path


def conninfo(out: dict, region: str, port: str, user: str, password: str) -> str:
    return psycopg.conninfo.make_conninfo(
        host=str(out["db_endpoint"]),  # certificate is verified against this name
        hostaddr="127.0.0.1",  # ...while the bytes travel through the local tunnel
        port=port,
        dbname="phishing",
        user=user,
        password=password,
        sslmode="verify-full",
        sslrootcert=str(ca_bundle(region)),
        connect_timeout="10",
        application_name="phishing-db-init",
    )


def redact(exc: Exception) -> str:
    return f"{type(exc).__name__} sqlstate={getattr(exc, 'sqlstate', None)}"


def cmd_migrate(sess: boto3.Session, out: dict, env: dict[str, str]) -> None:
    sm = sess.client("secretsmanager")
    app_password = read_app_password(sm, str(out["app_secret_arn"]))
    if not app_password:
        die("the app secret has no value; run `db_init.py secret` first")
    master_arn = out.get("db_master_secret_arn")
    if not master_arn:
        die("no RDS-managed master secret ARN in Terraform outputs")
    master = json.loads(sm.get_secret_value(SecretId=str(master_arn))["SecretString"])
    port = env.get("TUNNEL_LOCAL_PORT", "15432")
    region = env["AWS_REGION"]
    try:
        with psycopg.connect(conninfo(out, region, port, master["username"], master["password"])) as conn:
            applied = apply_migrations(conn)
            ensure_runtime_role(conn, APP_ROLE, app_password)
        print(f"==> migrations applied: {applied or 'none (already current)'}; runtime role reconciled")
        with psycopg.connect(conninfo(out, region, port, APP_ROLE, app_password)) as app_conn:
            version = app_conn.execute("SELECT max(version) FROM schema_migrations").fetchone()[0]
            try:
                app_conn.execute("DELETE FROM scans")
                die("runtime role was able to DELETE; grants are too broad")
            except psycopg.errors.InsufficientPrivilege:
                app_conn.rollback()
        print(f"==> runtime role verified: schema {version} (expected {latest_version()}), DELETE denied as intended")
    except psycopg.OperationalError as exc:
        die(f"cannot connect through 127.0.0.1:{port}. Is scripts/tunnel.sh running? ({redact(exc)})")
    except psycopg.Error as exc:
        die(f"database step failed ({redact(exc)})")


def cmd_status(sess: boto3.Session, out: dict) -> None:
    sm = sess.client("secretsmanager")
    has_value = bool(read_app_password(sm, str(out["app_secret_arn"])))
    print(f"app secret has a value: {has_value}")
    print(f"db endpoint: {out.get('db_endpoint')}")
    print(f"app tier enabled: {out.get('app_enabled')}")
    print(f"expected schema version: {latest_version()}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["secret", "migrate", "status"])
    args = parser.parse_args()
    env = load_env()
    os.environ.pop("AWS_ACCESS_KEY_ID", None)  # use the named profile, never stray static keys
    os.environ.pop("AWS_SECRET_ACCESS_KEY", None)
    sess = session(env)
    out = tf_outputs()
    if args.command == "secret":
        cmd_secret(sess, out)
    elif args.command == "migrate":
        cmd_migrate(sess, out, env)
    else:
        cmd_status(sess, out)


if __name__ == "__main__":
    main()
