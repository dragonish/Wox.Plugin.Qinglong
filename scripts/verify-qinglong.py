#!/usr/bin/env python3
"""Verify Qinglong last-run fields against a live panel.

Reads QL_BASE_URL, QL_CLIENT_ID, QL_CLIENT_SECRET and optional QL_TASK_ID
from environment variables first, then from the repository .env file.

By default only abnormal tasks and a summary are printed. Pass --verbose (-v)
to print every task before the summary.
"""

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
TIMEOUT_SECONDS = 15
# Values above ~31 years are clearly Unix timestamps, not task durations.
TIMESTAMP_LIKE = 1_000_000_000


class VerifyError(Exception):
    pass


def load_env_file(path):
    values = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def get_setting(name, file_values):
    if name in os.environ:
        return os.environ[name].strip()
    return file_values.get(name, "").strip()


def normalize_base_url(value):
    base_url = value.strip().rstrip("/")
    if not base_url:
        raise VerifyError("QL_BASE_URL is empty")
    if "://" not in base_url:
        base_url = "http://" + base_url
    scheme, rest = base_url.split("://", 1)
    if scheme.lower() not in ("http", "https") or not rest:
        raise VerifyError("QL_BASE_URL must be an http or https address")
    if base_url.endswith("/open"):
        base_url = base_url[: -len("/open")].rstrip("/")
    return base_url


def request_envelope(url, method="GET", token=None, body=None):
    headers = {"Accept": "application/json"}
    data = None
    if token:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        data = body.encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            raw = response.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise VerifyError(f"HTTP {exc.code} from {url}: {detail[:200]}")
    except URLError as exc:
        raise VerifyError(f"Could not reach {url}: {exc.reason}")
    except OSError as exc:
        raise VerifyError(f"Request to {url} failed: {exc}")

    try:
        payload = json.loads(raw)
    except ValueError as exc:
        raise VerifyError(f"Response from {url} is not JSON: {exc}")
    if not isinstance(payload, dict):
        raise VerifyError(f"Response from {url} is not a JSON object")

    code = payload.get("code", 200)
    if code != 200:
        message = payload.get("message") or payload.get("msg") or ""
        raise VerifyError(f"Qinglong API error {code}: {message}")
    return payload.get("data")


def fetch_token(base_url, client_id, client_secret):
    query = urlencode({"client_id": client_id, "client_secret": client_secret})
    data = request_envelope(f"{base_url}/open/auth/token?{query}")
    if not isinstance(data, dict):
        raise VerifyError("Token response data is not an object")
    token = data.get("token")
    if not isinstance(token, str) or not token:
        raise VerifyError("Token response has no token")
    return token


def extract_tasks(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("data", "list", "crons", "items", "rows"):
            tasks = data.get(key)
            if isinstance(tasks, list):
                return tasks
    raise VerifyError("Cron list response has no task array")


def read_optional_int(task, key):
    value = task.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise VerifyError(
            f"Task {task.get('id')} field {key} is not a number: {value!r}"
        )
    if isinstance(value, float) and not value.is_integer():
        raise VerifyError(
            f"Task {task.get('id')} field {key} is not an integer: {value!r}"
        )
    return int(value)


def format_duration(seconds):
    hours, remainder = divmod(seconds, 3600)
    minutes, secs = divmod(remainder, 60)
    pretty = f"{secs}s"
    if minutes or hours:
        pretty = f"{minutes}m {pretty}"
    if hours:
        pretty = f"{hours}h {pretty}"
    return pretty


def format_timestamp(seconds):
    try:
        return (
            datetime.fromtimestamp(seconds).astimezone().isoformat(timespec="seconds")
        )
    except (OverflowError, OSError, ValueError):
        return "invalid timestamp"


def verify_task(task):
    task_id = task.get("id")
    name = task.get("name") or task.get("command") or ""
    run_at = read_optional_int(task, "last_execution_time")
    duration = read_optional_int(task, "last_running_time")
    errors = []

    if run_at is not None and 0 < run_at < TIMESTAMP_LIKE:
        errors.append(
            f"last_execution_time={run_at} does not look like a Unix timestamp "
            "in seconds"
        )
    if duration is not None and duration >= TIMESTAMP_LIKE:
        errors.append(
            f"last_running_time={duration} looks like a timestamp instead of a "
            "duration (fields may be swapped)"
        )

    return {
        "id": task_id,
        "name": name,
        "run_at": run_at,
        "duration": duration,
        "errors": errors,
    }


def print_task(result):
    task_id = result["id"]
    name = result["name"]
    run_at = result["run_at"]
    duration = result["duration"]
    print("Task #{}{}".format(task_id, " " + str(name) if name else ""))
    if run_at is None:
        print("  last_execution_time: null")
    else:
        print(
            f"  last_execution_time: {run_at} -> {format_timestamp(run_at)} "
            "(last run at)"
        )
    if duration is None:
        print("  last_running_time: null")
    else:
        print(
            f"  last_running_time: {duration} -> {format_duration(duration)} "
            "(last duration)"
        )
    for message in result["errors"]:
        print("ERROR: " + message)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Verify Qinglong last-run fields. By default only abnormal tasks "
            "and a summary are printed."
        )
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="print every task before the summary",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    file_values = load_env_file(ROOT / ".env")
    base_url = normalize_base_url(get_setting("QL_BASE_URL", file_values))
    client_id = get_setting("QL_CLIENT_ID", file_values)
    client_secret = get_setting("QL_CLIENT_SECRET", file_values)
    if not client_id or not client_secret:
        raise VerifyError(
            "QL_CLIENT_ID and QL_CLIENT_SECRET are required "
            "(set them in the environment or copy .env.example to .env)"
        )

    task_filter = get_setting("QL_TASK_ID", file_values)
    filter_id = None
    if task_filter:
        try:
            filter_id = int(task_filter)
        except ValueError:
            raise VerifyError("QL_TASK_ID must be an integer")

    token = fetch_token(base_url, client_id, client_secret)
    data = request_envelope(f"{base_url}/open/crons", token=token)
    tasks = extract_tasks(data)
    if filter_id is not None:
        tasks = [task for task in tasks if task.get("id") == filter_id]
        if not tasks:
            raise VerifyError(f"Task {filter_id} was not found")

    if not tasks:
        print("OK: checked 0 task(s), 0 abnormal; no cron tasks returned by Qinglong.")
        return 0

    results = [verify_task(task) for task in tasks]
    abnormal = [result for result in results if result["errors"]]

    if args.verbose:
        for result in results:
            print_task(result)
    else:
        for index, result in enumerate(abnormal):
            if index:
                print()
            print_task(result)

    print()
    if abnormal:
        passed = len(results) - len(abnormal)
        print(
            f"Summary: checked {len(results)} task(s), {len(abnormal)} abnormal, "
            f"{passed} passed."
        )
        return 1

    print(
        f"OK: checked {len(results)} task(s), 0 abnormal; "
        "last_execution_time is the run time and last_running_time is the duration."
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except VerifyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
