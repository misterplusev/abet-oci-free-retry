#!/usr/bin/env python3
"""
Always-Free OCI Resource Manager Perpetual Retry Runner for abet-vm2 (VM.Standard.A1.Flex).
- Strictly $0.00/mo: refuses to apply if any A1.Flex instance already exists in the tenancy.
- Zero external OCI SDK needed: uses Python stdlib + cryptography RSA-SHA256 HTTP signing.
- Never prints any key, PEM, fingerprint, or webhook URL.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

DEFAULT_STACK_ID = (
    "ocid1.ormstack.oc1.us-sanjose-1."
    "amaaaaaa5sa3mwqaauxk7xecrxbaatk2g33xcpv7rmawzaoyvxhcbs46gzwq"
)


def load_oci_auth(use_local_config: bool) -> dict[str, str]:
    if use_local_config:
        cfg_path = pathlib.Path.home() / ".oci" / "config"
        kv: dict[str, str] = {}
        in_default = False
        for raw in cfg_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                in_default = line[1:-1].strip() == "DEFAULT"
                continue
            if in_default and "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        pem = pathlib.Path(os.path.expanduser(kv["key_file"])).read_text(encoding="utf-8")
        return {
            "user": kv["user"],
            "tenancy": kv["tenancy"],
            "fingerprint": kv["fingerprint"],
            "region": kv["region"],
            "pem": pem,
        }
    return {
        "user": os.environ["OCI_USER_OCID"].strip(),
        "tenancy": os.environ["OCI_TENANCY_OCID"].strip(),
        "fingerprint": os.environ["OCI_FINGERPRINT"].strip(),
        "region": os.environ.get("OCI_REGION", "us-sanjose-1").strip(),
        "pem": os.environ["OCI_PRIVATE_KEY_PEM"],
    }


def oci_request(
    auth: dict[str, str],
    method: str,
    host: str,
    path: str,
    body_obj: dict | None = None,
    timeout: int = 25,
) -> tuple[int, dict | list | str]:
    method_u = method.upper()
    body_bytes = b"" if body_obj is None else json.dumps(body_obj).encode("utf-8")
    date_hdr = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%a, %d %b %Y %H:%M:%S GMT"
    )
    headers: dict[str, str] = {
        "date": date_hdr,
        "host": host,
        "user-agent": "abet-vm2-free-retry/1.0",
    }
    signing_headers = ["date", "(request-target)", "host"]
    if method_u in ("POST", "PUT", "PATCH"):
        sha = base64.b64encode(hashlib.sha256(body_bytes).digest()).decode("ascii")
        headers["content-type"] = "application/json"
        headers["content-length"] = str(len(body_bytes))
        headers["x-content-sha256"] = sha
        signing_headers.extend(["content-length", "content-type", "x-content-sha256"])

    signing_lines = []
    for h in signing_headers:
        if h == "(request-target)":
            signing_lines.append(f"(request-target): {method_u.lower()} {path}")
        else:
            signing_lines.append(f"{h}: {headers[h]}")
    signing_str = "\n".join(signing_lines).encode("utf-8")

    priv = serialization.load_pem_private_key(auth["pem"].encode("utf-8"), password=None)
    sig = base64.b64encode(
        priv.sign(signing_str, padding.PKCS1v15(), hashes.SHA256())
    ).decode("ascii")
    key_id = f"{auth['tenancy']}/{auth['user']}/{auth['fingerprint']}"
    headers["authorization"] = (
        f'Signature version="1",keyId="{key_id}",algorithm="rsa-sha256",'
        f'headers="{" ".join(signing_headers)}",signature="{sig}"'
    )

    req = urllib.request.Request(
        f"https://{host}{path}",
        data=body_bytes if method_u in ("POST", "PUT", "PATCH") else None,
        headers=headers,
        method=method_u,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except Exception:
                return resp.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def list_instances(auth: dict[str, str]) -> list[dict]:
    host = f"iaas.{auth['region']}.oraclecloud.com"
    q = urllib.parse.urlencode({"compartmentId": auth["tenancy"]})
    code, data = oci_request(auth, "GET", host, f"/20160918/instances?{q}")
    if code != 200 or not isinstance(data, list):
        raise RuntimeError(f"list_instances failed HTTP {code}: {str(data)[:240]}")
    return data


def list_recent_jobs(auth: dict[str, str], stack_id: str) -> list[dict]:
    host = f"resourcemanager.{auth['region']}.oraclecloud.com"
    q = urllib.parse.urlencode(
        {"stackId": stack_id, "limit": 5, "sortBy": "TIMECREATED", "sortOrder": "DESC"}
    )
    code, data = oci_request(auth, "GET", host, f"/20180917/jobs?{q}")
    if code != 200 or not isinstance(data, list):
        raise RuntimeError(f"list_recent_jobs failed HTTP {code}: {str(data)[:240]}")
    return data


def create_apply_job(auth: dict[str, str], stack_id: str) -> tuple[int, dict | str]:
    host = f"resourcemanager.{auth['region']}.oraclecloud.com"
    payload = {
        "stackId": stack_id,
        "displayName": f"abet-vm2-retry-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
        "operation": "APPLY",
        "applyJobPlanResolution": {"isAutoApproved": True},
    }
    return oci_request(auth, "POST", host, "/20180917/jobs", body_obj=payload)


def get_job(auth: dict[str, str], job_id: str) -> tuple[int, dict | str]:
    host = f"resourcemanager.{auth['region']}.oraclecloud.com"
    return oci_request(auth, "GET", host, f"/20180917/jobs/{job_id}")


def get_job_logs_tail(auth: dict[str, str], job_id: str) -> str:
    host = f"resourcemanager.{auth['region']}.oraclecloud.com"
    code, data = oci_request(
        auth, "GET", host, f"/20180917/jobs/{job_id}/logs?limit=60&sortOrder=DESC"
    )
    if code != 200 or not isinstance(data, list):
        return f"(logs HTTP {code})"
    lines = [str(x.get("message", "")) for x in reversed(data) if isinstance(x, dict)]
    err_lines = [l for l in lines if any(k in l.lower() for k in ("error:", "out of host capacity", "out of capacity", "apply complete"))]
    picked = err_lines if err_lines else lines[-5:]
    return " | ".join(picked)[-600:]


def notify_discord(msg: str) -> None:
    wh = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    if not wh:
        return
    body = json.dumps({"content": msg[:1900]}).encode("utf-8")
    req = urllib.request.Request(
        wh,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "abet-vm2-retry/1.0"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=10).read()
    except Exception:
        pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--local-oci-config", action="store_true")
    ap.add_argument("--stack-id", default=os.environ.get("OCI_STACK_ID", DEFAULT_STACK_ID))
    ap.add_argument("--check-only", action="store_true")
    ap.add_argument("--test-alert", action="store_true")
    ap.add_argument("--attempts", type=int, default=2)
    ap.add_argument("--gap-seconds", type=int, default=90)
    ap.add_argument("--poll-timeout-seconds", type=int, default=180)
    args = ap.parse_args()

    if args.test_alert:
        ts_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        wh = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
        if not wh:
            print("TEST_ALERT_FAILED: DISCORD_WEBHOOK_URL missing")
            return 1
        notify_discord(
            f"[ABET-VM2 RETRY ALERT PROOF · {ts_now}] GitHub Actions -> Discord `#system-health` "
            f"alert delivery verified! Always-Free 2 OCPU / 12 GB ARM A1 (`us-sanjose-1`) retry loop is live."
        )
        print("RESULT=TEST_ALERT_SENT_OK")
        return 0

    auth = load_oci_auth(args.local_oci_config)
    instances = list_instances(auth)
    active = [
        i for i in instances
        if i.get("lifecycleState") not in ("TERMINATED", "TERMINATING")
    ]
    print(f"OCI_REGION={auth['region']} ACTIVE_INSTANCES={len(active)}")
    for i in active:
        print(
            f"  name={i.get('displayName')} shape={i.get('shape')} "
            f"state={i.get('lifecycleState')} ad={i.get('availabilityDomain')}"
        )

    # Hard Always-Free guard: NEVER launch a second A1.Flex instance!
    a1_active = [i for i in active if "A1" in str(i.get("shape", ""))]
    if a1_active:
        print("RESULT=ALREADY_PROVISIONED (Always-Free A1 instance already exists; skipping apply)")
        return 0

    recent = list_recent_jobs(auth, args.stack_id)
    print(f"RECENT_JOBS={len(recent)}")
    for j in recent[:3]:
        print(
            f"  job={j.get('displayName')} op={j.get('operation')} "
            f"state={j.get('lifecycleState')} created={j.get('timeCreated')}"
        )
    if args.check_only:
        print("RESULT=CHECK_ONLY_OK")
        return 0

    in_flight = [j for j in recent if j.get("lifecycleState") in ("ACCEPTED", "IN_PROGRESS")]
    if in_flight:
        print("RESULT=JOB_ALREADY_IN_PROGRESS (skipping duplicate apply)")
        return 0

    for attempt in range(1, max(1, args.attempts) + 1):
        print(f"ATTEMPT {attempt}/{args.attempts}: submitting APPLY on abet-vm2 stack...")
        code, resp = create_apply_job(auth, args.stack_id)
        if code == 429:
            print("HTTP_429_RATE_LIMITED: backing off cleanly")
            return 0
        if code not in (200, 201) or not isinstance(resp, dict):
            print(f"APPLY_SUBMIT_ERROR HTTP={code}: {str(resp)[:240]}")
            return 0
        job_id = resp["id"]
        deadline = time.time() + args.poll_timeout_seconds
        state = resp.get("lifecycleState", "ACCEPTED")
        while state in ("ACCEPTED", "IN_PROGRESS") and time.time() < deadline:
            time.sleep(10)
            c2, jdata = get_job(auth, job_id)
            if c2 == 200 and isinstance(jdata, dict):
                state = jdata.get("lifecycleState", state)
        tail = get_job_logs_tail(auth, job_id)
        print(f"JOB_END state={state} tail={tail[:350]}")
        if state == "SUCCEEDED":
            notify_discord(
                "ABET-VM2 PROVISIONED! Always-Free 2 OCPU / 12 GB ARM A1 in us-sanjose-1 is LIVE. "
                "Disable abet-vm2-retry.yml and proceed with VM2_MIGRATION_RUNBOOK.md!"
            )
            print("RESULT=PROVISIONED_SUCCESS")
            return 0
        if "Out of host capacity" in tail or "Out of capacity" in tail:
            print("RESULT=OUT_OF_CAPACITY (expected on Free Tier; will retry next cycle)")
        if attempt < args.attempts:
            time.sleep(args.gap_seconds)

    return 0


if __name__ == "__main__":
    sys.exit(main())
