"""OCI Ampere A1 (or any shape) capacity sniper for GitHub Actions and local runs."""

from __future__ import annotations

import copy
import datetime as dt
import json
import os
import random
import re
import secrets
import signal
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TERMINAL_STATES = {"TERMINATED", "TERMINATING"}
OCID_PATTERN = re.compile(r"ocid1\.([a-z0-9_-]+)\.([a-z0-9_-]+)\.([a-z0-9_-]*)\.([a-z0-9]+)", re.IGNORECASE)
DEFAULT_INTERVAL_SECONDS = 120
MIN_INTERVAL_SECONDS = 10
DEFAULT_MAX_DURATION_SECONDS = 19800  # 5.5 hours (safely under GHA 6-hour limit)
DEFAULT_REQUEST_TIMEOUT_SECONDS = 30
DEFAULT_BACKOFF_429_SECONDS = 120
DEFAULT_BACKOFF_MAX_SECONDS = 600
MAX_CONSECUTIVE_CONFLICTS = 5
MAX_CONSECUTIVE_FATAL_CHECK_ERRORS = 5
WAIT_RUNNING_TIMEOUT_SECONDS = 180
WAIT_RUNNING_POLL_SECONDS = 10

EXIT_SUCCESS = 0
EXIT_FATAL = 1
EXIT_TIMEOUT = 2


class ConfigError(ValueError):
    """Raised when configuration or credentials are missing or invalid."""


@dataclass(frozen=True)
class OciAuth:
    user: str
    fingerprint: str
    tenancy: str
    region: str
    private_key_pem: str | None = None
    key_file: str | None = None
    pass_phrase: str | None = None
    iaas_endpoint: str | None = None

    @property
    def base_url(self) -> str:
        if self.iaas_endpoint:
            return self.iaas_endpoint.rstrip("/") + "/20160918"
        return f"https://iaas.{self.region}.oraclecloud.com/20160918"


@dataclass(frozen=True)
class Settings:
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS
    jitter_seconds: int = 0
    max_duration_seconds: int = DEFAULT_MAX_DURATION_SECONDS
    max_attempts: int = 0
    request_timeout_seconds: int = DEFAULT_REQUEST_TIMEOUT_SECONDS
    backoff_429_seconds: int = DEFAULT_BACKOFF_429_SECONDS
    backoff_max_seconds: int = DEFAULT_BACKOFF_MAX_SECONDS
    dry_run: bool = False
    stop_on_existing_shape: bool = True
    wait_for_running: bool = True
    mask_ids: bool = True
    discord_webhook_url: str | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def log(msg: str) -> None:
    print(f"[{utc_now()}] {msg}", flush=True)


def parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


def parse_int(name: str, value: str | None, default: int, minimum: int = 0) -> int:
    if value is None or value.strip() == "":
        return default
    try:
        parsed = int(value.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {value!r}") from exc
    if parsed < minimum:
        raise ConfigError(f"{name} must be >= {minimum}, got {parsed}")
    return parsed


def redact_ocids(text: str, mask_ids: bool = True) -> str:
    if not mask_ids or not text:
        return text

    def _replace(match: re.Match[str]) -> str:
        resource_type = match.group(1)
        unique = match.group(4)
        suffix = unique[-6:] if len(unique) > 6 else unique
        return f"ocid1.{resource_type}.***{suffix}"

    return OCID_PATTERN.sub(_replace, text)


def format_id(value: str | None, mask_ids: bool = True) -> str:
    if not value:
        return "unknown"
    return redact_ocids(value, mask_ids=mask_ids)


def normalize_private_key(raw_key: str) -> str:
    key = raw_key.strip()
    if not key:
        raise ConfigError("OCI_PRIVATE_KEY is empty.")
    # Handle keys pasted with escaped "\n" sequences in a single line.
    if "\\n" in key and "\n" not in key:
        key = key.replace("\\n", "\n")
    key = key.replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"
    if "PRIVATE KEY-----" not in key:
        raise ConfigError("OCI_PRIVATE_KEY does not look like a PEM private key.")
    return key


def load_auth_from_env_or_config(env: dict[str, str] | None = None) -> OciAuth:
    env_map = os.environ if env is None else env
    user = env_map.get("OCI_USER_OCID", "").strip()
    fingerprint = env_map.get("OCI_FINGERPRINT", "").strip()
    tenancy = env_map.get("OCI_TENANCY_OCID", "").strip()
    region = env_map.get("OCI_REGION", "").strip()
    raw_key = env_map.get("OCI_PRIVATE_KEY", "")
    key_file = env_map.get("OCI_KEY_FILE", "").strip() or None
    pass_phrase = env_map.get("OCI_KEY_PASSPHRASE", "").strip() or None
    iaas_endpoint = env_map.get("OCI_IAAS_ENDPOINT", "").strip() or None

    any_env_auth = any([user, fingerprint, tenancy, region, raw_key.strip(), key_file])
    if any_env_auth:
        missing = []
        if not user:
            missing.append("OCI_USER_OCID")
        if not fingerprint:
            missing.append("OCI_FINGERPRINT")
        if not tenancy:
            missing.append("OCI_TENANCY_OCID")
        if not region:
            missing.append("OCI_REGION")
        if not raw_key.strip() and not key_file:
            missing.append("OCI_PRIVATE_KEY (or OCI_KEY_FILE)")
        if missing:
            raise ConfigError(f"Missing required OCI auth environment variable(s): {', '.join(missing)}")
        pem = normalize_private_key(raw_key) if raw_key.strip() else None
        if pem is None and key_file and not Path(key_file).expanduser().is_file():
            raise ConfigError(f"OCI_KEY_FILE does not exist: {key_file}")
        return OciAuth(
            user=user,
            fingerprint=fingerprint,
            tenancy=tenancy,
            region=region,
            private_key_pem=pem,
            key_file=str(Path(key_file).expanduser()) if key_file else None,
            pass_phrase=pass_phrase,
            iaas_endpoint=iaas_endpoint,
        )

    config_path = Path(env_map.get("OCI_CONFIG_FILE", "~/.oci/config")).expanduser()
    profile = env_map.get("OCI_CONFIG_PROFILE", "DEFAULT").strip() or "DEFAULT"
    if not config_path.is_file():
        raise ConfigError(
            "No OCI auth env vars set and OCI config file not found "
            f"at {config_path}. Set OCI_USER_OCID, OCI_FINGERPRINT, OCI_TENANCY_OCID, "
            "OCI_REGION, and OCI_PRIVATE_KEY."
        )
    import oci  # imported lazily for lightweight tests

    cfg = oci.config.from_file(file_location=str(config_path), profile_name=profile)
    oci.config.validate_config(cfg)
    return OciAuth(
        user=cfg["user"],
        fingerprint=cfg["fingerprint"],
        tenancy=cfg["tenancy"],
        region=cfg["region"],
        key_file=str(Path(cfg["key_file"]).expanduser()),
        pass_phrase=cfg.get("pass_phrase"),
        iaas_endpoint=iaas_endpoint,
    )


def load_payload(env: dict[str, str] | None = None) -> dict[str, Any]:
    env_map = os.environ if env is None else env
    raw_json = env_map.get("OCI_LAUNCH_PAYLOAD_JSON", "").strip()
    payload_file = env_map.get("PAYLOAD_FILE", "").strip()

    if raw_json:
        try:
            payload = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"OCI_LAUNCH_PAYLOAD_JSON is invalid JSON: {exc}") from exc
    else:
        candidate = Path(payload_file) if payload_file else Path("payload.json")
        if not candidate.is_file():
            raise ConfigError(
                "Missing launch payload. Set OCI_LAUNCH_PAYLOAD_JSON env var "
                f"or create {candidate} (see payload.example.json)."
            )
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ConfigError(f"{candidate} contains invalid JSON: {exc}") from exc

    if not isinstance(payload, dict):
        raise ConfigError("Launch payload must be a JSON object.")

    payload = copy.deepcopy(payload)
    _apply_payload_overrides(payload, env_map)
    validate_payload(payload)
    return payload


def _apply_payload_overrides(payload: dict[str, Any], env_map: dict[str, str]) -> None:
    display_name = env_map.get("DISPLAY_NAME", "").strip()
    if display_name:
        payload["displayName"] = display_name

    availability_domain = env_map.get("AVAILABILITY_DOMAIN", "").strip()
    if availability_domain:
        payload["availabilityDomain"] = availability_domain

    ocpus_raw = env_map.get("OCPUS", "").strip()
    memory_raw = env_map.get("MEMORY_GB", "").strip()
    if ocpus_raw or memory_raw:
        shape_config = payload.setdefault("shapeConfig", {})
        if not isinstance(shape_config, dict):
            raise ConfigError("payload.shapeConfig must be a JSON object.")
        if ocpus_raw:
            try:
                ocpus_val = float(ocpus_raw)
            except ValueError as exc:
                raise ConfigError(f"OCPUS must be numeric, got {ocpus_raw!r}") from exc
            shape_config["ocpus"] = int(ocpus_val) if ocpus_val.is_integer() else ocpus_val
        if memory_raw:
            try:
                memory_val = float(memory_raw)
            except ValueError as exc:
                raise ConfigError(f"MEMORY_GB must be numeric, got {memory_raw!r}") from exc
            shape_config["memoryInGBs"] = int(memory_val) if memory_val.is_integer() else memory_val

    boot_gb_raw = env_map.get("BOOT_VOLUME_GB", "").strip()
    if boot_gb_raw:
        source_details = payload.setdefault("sourceDetails", {})
        if not isinstance(source_details, dict):
            raise ConfigError("payload.sourceDetails must be a JSON object.")
        source_details["bootVolumeSizeInGBs"] = parse_int("BOOT_VOLUME_GB", boot_gb_raw, 100, minimum=50)


def validate_payload(payload: dict[str, Any]) -> None:
    required_top = ("availabilityDomain", "compartmentId", "shape", "sourceDetails", "createVnicDetails")
    missing = [key for key in required_top if not payload.get(key)]
    if missing:
        raise ConfigError(f"Launch payload missing required field(s): {', '.join(missing)}")

    source = payload["sourceDetails"]
    if not isinstance(source, dict):
        raise ConfigError("payload.sourceDetails must be a JSON object.")
    source_type = source.get("sourceType", "image")
    if source_type == "image" and not source.get("imageId"):
        raise ConfigError("payload.sourceDetails.imageId is required when sourceType is 'image'.")

    vnic = payload["createVnicDetails"]
    if not isinstance(vnic, dict) or not vnic.get("subnetId"):
        raise ConfigError("payload.createVnicDetails.subnetId is required.")


def load_settings(shape: str, env: dict[str, str] | None = None) -> Settings:
    env_map = os.environ if env is None else env
    default_stop_shape = shape == "VM.Standard.A1.Flex"
    return Settings(
        interval_seconds=parse_int(
            "INTERVAL_SECONDS",
            env_map.get("INTERVAL_SECONDS"),
            DEFAULT_INTERVAL_SECONDS,
            minimum=MIN_INTERVAL_SECONDS,
        ),
        jitter_seconds=parse_int("JITTER_SECONDS", env_map.get("JITTER_SECONDS"), 0, minimum=0),
        max_duration_seconds=parse_int(
            "MAX_DURATION_SECONDS",
            env_map.get("MAX_DURATION_SECONDS"),
            DEFAULT_MAX_DURATION_SECONDS,
            minimum=0,
        ),
        max_attempts=parse_int("MAX_ATTEMPTS", env_map.get("MAX_ATTEMPTS"), 0, minimum=0),
        request_timeout_seconds=parse_int(
            "REQUEST_TIMEOUT_SECONDS",
            env_map.get("REQUEST_TIMEOUT_SECONDS"),
            DEFAULT_REQUEST_TIMEOUT_SECONDS,
            minimum=5,
        ),
        backoff_429_seconds=parse_int(
            "BACKOFF_429_SECONDS",
            env_map.get("BACKOFF_429_SECONDS"),
            DEFAULT_BACKOFF_429_SECONDS,
            minimum=10,
        ),
        backoff_max_seconds=parse_int(
            "BACKOFF_MAX_SECONDS",
            env_map.get("BACKOFF_MAX_SECONDS"),
            DEFAULT_BACKOFF_MAX_SECONDS,
            minimum=30,
        ),
        dry_run=parse_bool(env_map.get("DRY_RUN"), default=False),
        stop_on_existing_shape=parse_bool(env_map.get("STOP_ON_EXISTING_SHAPE"), default=default_stop_shape),
        wait_for_running=parse_bool(env_map.get("WAIT_FOR_RUNNING"), default=True),
        mask_ids=parse_bool(env_map.get("MASK_IDS"), default=True),
        discord_webhook_url=env_map.get("DISCORD_WEBHOOK_URL", "").strip() or None,
        telegram_bot_token=env_map.get("TELEGRAM_BOT_TOKEN", "").strip() or None,
        telegram_chat_id=env_map.get("TELEGRAM_CHAT_ID", "").strip() or None,
    )


def build_oci_signer(auth: OciAuth) -> tuple[Any, str | None]:
    """Create an OCI request signer and return (signer, temp_key_path_to_cleanup)."""
    import oci

    temp_path: str | None = None
    key_location = auth.key_file
    if auth.private_key_pem is not None:
        fd, temp_path = tempfile.mkstemp(prefix="oci_api_key_", suffix=".pem")
        try:
            try:
                os.chmod(temp_path, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(auth.private_key_pem)
        except Exception:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise
        key_location = temp_path

    if not key_location:
        raise ConfigError("No OCI private key provided.")

    signer = oci.signer.Signer(
        tenancy=auth.tenancy,
        user=auth.user,
        fingerprint=auth.fingerprint,
        private_key_file_location=key_location,
        pass_phrase=auth.pass_phrase,
    )
    return signer, temp_path


def cleanup_temp_file(path: str | None) -> None:
    if not path:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def parse_error_body(response: Any) -> tuple[str, str]:
    try:
        body = response.json()
        if isinstance(body, dict):
            return str(body.get("code", "")), str(body.get("message", ""))
    except Exception:
        pass
    text = getattr(response, "text", "") or ""
    return "", text.strip()[:300]


def parse_retry_after(headers: Any) -> int | None:
    if not headers:
        return None
    raw = headers.get("Retry-After") or headers.get("retry-after")
    if raw is None:
        return None
    try:
        val = int(str(raw).strip())
        return val if val > 0 else None
    except ValueError:
        return None


def classify_launch_response(status_code: int, code: str, message: str) -> str:
    """Classify an OCI LaunchInstance HTTP response.

    Returns one of: 'success', 'capacity', 'rate_limit', 'conflict', 'ambiguous', 'fatal'.
    """
    if status_code in (200, 201):
        return "success"

    code_lower = code.lower()
    msg_lower = message.lower()

    if status_code == 429 or code_lower == "toomanyrequests":
        return "rate_limit"

    if "out of host capacity" in msg_lower or "out of capacity" in msg_lower:
        return "capacity"

    if status_code == 409:
        return "conflict"

    if status_code in (500, 502, 503, 504):
        return "ambiguous"

    return "fatal"


def list_active_instances(
    session: Any,
    signer: Any,
    auth: OciAuth,
    compartment_id: str,
    timeout: int,
) -> list[dict[str, Any]]:
    instances: list[dict[str, Any]] = []
    page: str | None = None
    url = f"{auth.base_url}/instances"
    while True:
        params: dict[str, Any] = {"compartmentId": compartment_id, "limit": 100}
        if page:
            params["page"] = page
        resp = session.get(url, params=params, auth=signer, timeout=timeout)
        if resp.status_code != 200:
            code, message = parse_error_body(resp)
            raise RuntimeError(f"LIST_INSTANCES_HTTP_{resp.status_code}:{code}:{message}")
        batch = resp.json()
        if not isinstance(batch, list):
            raise RuntimeError("Unexpected response format when listing instances.")
        for item in batch:
            if isinstance(item, dict) and item.get("lifecycleState") not in TERMINAL_STATES:
                instances.append(item)
        page = resp.headers.get("opc-next-page") if getattr(resp, "headers", None) else None
        if not page:
            break
    return instances


def find_matching_instance(
    instances: list[dict[str, Any]],
    payload: dict[str, Any],
    stop_on_existing_shape: bool,
) -> tuple[dict[str, Any], str] | None:
    target_name = payload.get("displayName")
    target_shape = payload.get("shape")
    if target_name:
        for inst in instances:
            if inst.get("lifecycleState") in TERMINAL_STATES:
                continue
            if inst.get("displayName") == target_name:
                return inst, f"displayName '{target_name}'"
    if stop_on_existing_shape and target_shape:
        for inst in instances:
            if inst.get("lifecycleState") in TERMINAL_STATES:
                continue
            if inst.get("shape") == target_shape:
                return inst, f"shape '{target_shape}'"
    return None


def wait_for_instance_running(
    session: Any,
    signer: Any,
    auth: OciAuth,
    instance: dict[str, Any],
    compartment_id: str,
    timeout: int,
    stop_event: threading.Event,
) -> tuple[dict[str, Any], str | None]:
    instance_id = instance.get("id")
    if not instance_id:
        return instance, None

    deadline = time.monotonic() + WAIT_RUNNING_TIMEOUT_SECONDS
    current = instance
    while current.get("lifecycleState") not in {"RUNNING", "TERMINATED", "TERMINATING"}:
        if stop_event.is_set() or time.monotonic() >= deadline:
            break
        stop_event.wait(WAIT_RUNNING_POLL_SECONDS)
        try:
            resp = session.get(f"{auth.base_url}/instances/{instance_id}", auth=signer, timeout=timeout)
            if resp.status_code == 200:
                current = resp.json()
        except Exception:
            continue

    public_ip = fetch_public_ip(session, signer, auth, compartment_id, instance_id, timeout)
    return current, public_ip


def fetch_public_ip(
    session: Any,
    signer: Any,
    auth: OciAuth,
    compartment_id: str,
    instance_id: str,
    timeout: int,
) -> str | None:
    try:
        resp = session.get(
            f"{auth.base_url}/vnicAttachments",
            params={"compartmentId": compartment_id, "instanceId": instance_id},
            auth=signer,
            timeout=timeout,
        )
        if resp.status_code != 200:
            return None
        attachments = resp.json()
        if not isinstance(attachments, list):
            return None
        for att in attachments:
            if not isinstance(att, dict) or att.get("lifecycleState") != "ATTACHED":
                continue
            vnic_id = att.get("vnicId")
            if not vnic_id:
                continue
            vnic_resp = session.get(f"{auth.base_url}/vnics/{vnic_id}", auth=signer, timeout=timeout)
            if vnic_resp.status_code == 200:
                vnic_data = vnic_resp.json()
                ip = vnic_data.get("publicIp") if isinstance(vnic_data, dict) else None
                if ip:
                    return str(ip)
    except Exception:
        return None
    return None


def send_notifications(session: Any, settings: Settings, message: str) -> None:
    if settings.discord_webhook_url:
        try:
            resp = session.post(
                settings.discord_webhook_url,
                json={"content": message[:1900]},
                timeout=10,
            )
            if resp.status_code >= 300:
                log(f"Warning: Discord notification returned HTTP {resp.status_code}.")
        except Exception:
            log("Warning: Failed to send Discord notification.")

    if settings.telegram_bot_token and settings.telegram_chat_id:
        try:
            url = f"https://api.telegram.org/bot{settings.telegram_bot_token}/sendMessage"
            resp = session.post(
                url,
                json={"chat_id": settings.telegram_chat_id, "text": message[:4000]},
                timeout=10,
            )
            if resp.status_code >= 300:
                log(f"Warning: Telegram notification returned HTTP {resp.status_code}.")
        except Exception:
            log("Warning: Failed to send Telegram notification.")


def write_github_output(values: dict[str, str]) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            for key, val in values.items():
                fh.write(f"{key}={val}\n")
    except OSError:
        log("Warning: Could not write to GITHUB_OUTPUT.")


def write_github_summary(markdown: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(markdown.rstrip() + "\n")
    except OSError:
        log("Warning: Could not write to GITHUB_STEP_SUMMARY.")


def describe_target(payload: dict[str, Any], auth: OciAuth, mask_ids: bool) -> str:
    shape = payload.get("shape", "unknown")
    sc = payload.get("shapeConfig") or {}
    ocpus = sc.get("ocpus", "?")
    mem = sc.get("memoryInGBs", "?")
    boot = (payload.get("sourceDetails") or {}).get("bootVolumeSizeInGBs", "default")
    name = payload.get("displayName", "unnamed")
    ad = payload.get("availabilityDomain", "unknown")
    subnet = format_id((payload.get("createVnicDetails") or {}).get("subnetId"), mask_ids)
    return (
        f"name={name}, shape={shape} ({ocpus} OCPU, {mem} GB RAM, {boot} GB boot), "
        f"region={auth.region}, AD={ad}, subnet={subnet}"
    )


def format_success_message(
    instance: dict[str, Any],
    public_ip: str | None,
    reason: str,
    attempts: int,
    mask_ids: bool,
) -> str:
    name = instance.get("displayName", "unknown")
    shape = instance.get("shape", "unknown")
    state = instance.get("lifecycleState", "unknown")
    ocid = format_id(instance.get("id"), mask_ids=mask_ids)
    lines = [
        f"OCI Sniper SUCCESS ({reason})",
        f"Display Name: {name}",
        f"Shape: {shape}",
        f"State: {state}",
        f"OCID: {ocid}",
        f"Attempts: {attempts}",
    ]
    if public_ip:
        lines.append(f"Public IP: {public_ip}")
    return "\n".join(lines)


def _compute_sleep(
    base_wait: int,
    jitter_seconds: int,
    elapsed_in_attempt: float,
    rng: random.Random,
) -> float:
    jitter = rng.uniform(0, jitter_seconds) if jitter_seconds > 0 else 0.0
    wait = base_wait + jitter - elapsed_in_attempt
    return max(1.0, wait)


def _finish(
    exit_code: int,
    result: str,
    attempts: int,
    summary_lines: list[str],
) -> int:
    created = "true" if result in {"created", "existing"} else "false"
    write_github_output(
        {
            "created": created,
            "result": result,
            "attempts": str(attempts),
        }
    )
    write_github_summary("\n".join(summary_lines))
    return exit_code


def _is_fatal_list_error(err: Exception) -> bool:
    text = str(err)
    return any(
        text.startswith(prefix)
        for prefix in ("LIST_INSTANCES_HTTP_400:", "LIST_INSTANCES_HTTP_401:", "LIST_INSTANCES_HTTP_403:", "LIST_INSTANCES_HTTP_404:")
    )


def run_sniper(
    auth: OciAuth,
    payload: dict[str, Any],
    settings: Settings,
    session: Any,
    signer: Any,
    stop_event: threading.Event | None = None,
    clock: Any = time.monotonic,
    rng: random.Random | None = None,
) -> int:
    stop = stop_event if stop_event is not None else threading.Event()
    rand = rng if rng is not None else random.Random()
    compartment_id = payload["compartmentId"]
    target_desc = describe_target(payload, auth, settings.mask_ids)
    log(f"Starting OCI sniper: {target_desc}")
    log(
        f"Settings: interval={settings.interval_seconds}s, jitter={settings.jitter_seconds}s, "
        f"max_duration={settings.max_duration_seconds}s, max_attempts={settings.max_attempts}, "
        f"dry_run={settings.dry_run}, stop_on_existing_shape={settings.stop_on_existing_shape}"
    )

    # Pre-flight auth + idempotency check.
    try:
        existing = list_active_instances(session, signer, auth, compartment_id, settings.request_timeout_seconds)
    except Exception as exc:
        msg = redact_ocids(str(exc), settings.mask_ids)
        log(f"Fatal pre-flight error listing instances: {msg}")
        send_notifications(session, settings, f"OCI Sniper FATAL pre-flight error:\n{msg}")
        return _finish(
            EXIT_FATAL,
            "fatal",
            0,
            ["### OCI Sniper Failed (Pre-flight)", "", f"- Error: `{msg}`"],
        )

    log(f"Pre-flight check OK. Found {len(existing)} active instance(s) in compartment.")
    match = find_matching_instance(existing, payload, settings.stop_on_existing_shape)
    if match is not None:
        inst, matched_by = match
        log(
            f"Matching active instance already exists ({matched_by}): "
            f"name={inst.get('displayName')}, state={inst.get('lifecycleState')}, "
            f"ocid={format_id(inst.get('id'), settings.mask_ids)}"
        )
        return _finish(
            EXIT_SUCCESS,
            "existing",
            0,
            [
                "### OCI Sniper Stopped — Instance Already Exists",
                "",
                f"- Matched by: {matched_by}",
                f"- Display Name: `{inst.get('displayName', 'unknown')}`",
                f"- Shape: `{inst.get('shape', 'unknown')}`",
                f"- State: `{inst.get('lifecycleState', 'unknown')}`",
                f"- OCID: `{format_id(inst.get('id'), settings.mask_ids)}`",
            ],
        )

    if settings.dry_run:
        log("DRY_RUN is enabled; auth and payload validated cleanly. Skipping launch.")
        return _finish(
            EXIT_TIMEOUT,
            "dry_run",
            0,
            [
                "### OCI Sniper Dry Run Passed",
                "",
                f"- Target: `{target_desc}`",
                f"- Active instances found: `{len(existing)}`",
                "- No launch request was sent.",
            ],
        )

    start_time = clock()
    attempts = 0
    consecutive_429 = 0
    consecutive_conflicts = 0
    consecutive_list_errors = 0
    retry_token = secrets.token_hex(16)
    need_existing_recheck = False
    launch_url = f"{auth.base_url}/instances"

    while not stop.is_set():
        if settings.max_attempts > 0 and attempts >= settings.max_attempts:
            log(f"Reached MAX_ATTEMPTS ({settings.max_attempts}) without capacity. Exiting cleanly.")
            return _finish(
                EXIT_TIMEOUT,
                "timeout",
                attempts,
                [
                    "### OCI Sniper Window Completed (No Capacity Yet)",
                    "",
                    f"- Attempts: `{attempts}`",
                    f"- Elapsed: `{int(clock() - start_time)}s`",
                ],
            )

        if need_existing_recheck:
            try:
                active = list_active_instances(session, signer, auth, compartment_id, settings.request_timeout_seconds)
                consecutive_list_errors = 0
                found = find_matching_instance(active, payload, settings.stop_on_existing_shape)
                if found is not None:
                    inst, matched_by = found
                    public_ip = None
                    if settings.wait_for_running:
                        inst, public_ip = wait_for_instance_running(
                            session, signer, auth, inst, compartment_id, settings.request_timeout_seconds, stop
                        )
                    log_msg = format_success_message(
                        inst,
                        public_ip if not settings.mask_ids else None,
                        f"discovered after retry via {matched_by}",
                        attempts,
                        settings.mask_ids,
                    )
                    log(log_msg.replace("\n", " | "))
                    notify_msg = format_success_message(
                        inst,
                        public_ip,
                        f"discovered after retry via {matched_by}",
                        attempts,
                        mask_ids=False,
                    )
                    send_notifications(session, settings, notify_msg)
                    return _finish(
                        EXIT_SUCCESS,
                        "created",
                        attempts,
                        [
                            "### OCI Sniper Succeeded!",
                            "",
                            f"- Display Name: `{inst.get('displayName', 'unknown')}`",
                            f"- Shape: `{inst.get('shape', 'unknown')}`",
                            f"- State: `{inst.get('lifecycleState', 'unknown')}`",
                            f"- OCID: `{format_id(inst.get('id'), settings.mask_ids)}`",
                            f"- Attempts: `{attempts}`",
                        ],
                    )
                need_existing_recheck = False
            except Exception as exc:
                consecutive_list_errors += 1
                msg = redact_ocids(str(exc), settings.mask_ids)
                log(f"Warning: re-check after ambiguous response failed ({msg}).")
                if _is_fatal_list_error(exc) or consecutive_list_errors >= MAX_CONSECUTIVE_FATAL_CHECK_ERRORS:
                    send_notifications(session, settings, f"OCI Sniper FATAL error checking instances:\n{msg}")
                    return _finish(
                        EXIT_FATAL,
                        "fatal",
                        attempts,
                        ["### OCI Sniper Failed", "", f"- Error checking instances: `{msg}`"],
                    )
                wait = _compute_sleep(settings.interval_seconds, settings.jitter_seconds, 0.0, rand)
                if not _wait_or_stop(stop, wait, start_time, settings.max_duration_seconds, clock):
                    return _timeout_finish(attempts, start_time, clock)
                continue

        attempt_started = clock()
        attempts += 1
        base_wait = settings.interval_seconds
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "opc-retry-token": retry_token,
        }

        try:
            resp = session.post(
                launch_url,
                json=payload,
                headers=headers,
                auth=signer,
                timeout=settings.request_timeout_seconds,
            )
        except Exception as exc:
            msg = redact_ocids(str(exc), settings.mask_ids)
            log(f"Attempt #{attempts}: network error ({msg}); will re-check existing instances with same retry token.")
            need_existing_recheck = True
            if settings.max_attempts > 0 and attempts >= settings.max_attempts:
                return _timeout_finish(attempts, start_time, clock)
            wait = _compute_sleep(base_wait, settings.jitter_seconds, clock() - attempt_started, rand)
            if not _wait_or_stop(stop, wait, start_time, settings.max_duration_seconds, clock):
                return _timeout_finish(attempts, start_time, clock)
            continue

        code, message = parse_error_body(resp)
        safe_msg = redact_ocids(message, settings.mask_ids)
        outcome = classify_launch_response(resp.status_code, code, message)

        if outcome == "success":
            instance = resp.json() if hasattr(resp, "json") else {}
            log(
                f"Attempt #{attempts}: SUCCESS! HTTP {resp.status_code} "
                f"name={instance.get('displayName')} state={instance.get('lifecycleState')} "
                f"ocid={format_id(instance.get('id'), settings.mask_ids)}"
            )
            public_ip = None
            if settings.wait_for_running and isinstance(instance, dict):
                instance, public_ip = wait_for_instance_running(
                    session, signer, auth, instance, compartment_id, settings.request_timeout_seconds, stop
                )
            log(
                format_success_message(
                    instance,
                    public_ip if not settings.mask_ids else None,
                    "launched",
                    attempts,
                    settings.mask_ids,
                ).replace("\n", " | ")
            )
            send_notifications(
                session,
                settings,
                format_success_message(instance, public_ip, "launched", attempts, mask_ids=False),
            )
            return _finish(
                EXIT_SUCCESS,
                "created",
                attempts,
                [
                    "### OCI Sniper Succeeded!",
                    "",
                    f"- Display Name: `{instance.get('displayName', 'unknown')}`",
                    f"- Shape: `{instance.get('shape', 'unknown')}`",
                    f"- State: `{instance.get('lifecycleState', 'unknown')}`",
                    f"- OCID: `{format_id(instance.get('id'), settings.mask_ids)}`",
                    f"- Attempts: `{attempts}`",
                    f"- Elapsed: `{int(clock() - start_time)}s`",
                ],
            )

        if outcome == "capacity":
            consecutive_429 = 0
            consecutive_conflicts = 0
            retry_token = secrets.token_hex(16)
            log(f"Attempt #{attempts}: Out of capacity (HTTP {resp.status_code} {code}). Next try in ~{base_wait}s.")
        elif outcome == "rate_limit":
            consecutive_429 += 1
            consecutive_conflicts = 0
            retry_token = secrets.token_hex(16)
            retry_after = parse_retry_after(getattr(resp, "headers", None))
            if retry_after is not None:
                base_wait = max(retry_after, settings.interval_seconds)
            else:
                base_wait = min(
                    settings.backoff_429_seconds * (2 ** (consecutive_429 - 1)),
                    settings.backoff_max_seconds,
                )
            log(
                f"Attempt #{attempts}: Rate limited (HTTP {resp.status_code} {code}). "
                f"Backing off for ~{base_wait}s (streak={consecutive_429})."
            )
        elif outcome == "conflict":
            consecutive_conflicts += 1
            need_existing_recheck = True
            if consecutive_conflicts >= MAX_CONSECUTIVE_CONFLICTS:
                err_line = f"Too many consecutive HTTP 409 conflicts ({code}): {safe_msg}"
                log(f"Attempt #{attempts}: FATAL — {err_line}")
                send_notifications(session, settings, f"OCI Sniper FATAL error:\n{err_line}")
                return _finish(
                    EXIT_FATAL,
                    "fatal",
                    attempts,
                    ["### OCI Sniper Failed", "", f"- Error: `{err_line}`"],
                )
            log(f"Attempt #{attempts}: Conflict (HTTP 409 {code}): {safe_msg}. Will re-check existing instances.")
        elif outcome == "ambiguous":
            consecutive_429 = 0
            consecutive_conflicts = 0
            need_existing_recheck = True
            log(
                f"Attempt #{attempts}: Transient/ambiguous error (HTTP {resp.status_code} {code}): "
                f"{safe_msg}. Will re-check existing instances with same retry token."
            )
        else:
            err_line = f"HTTP {resp.status_code} ({code}): {safe_msg}"
            log(f"Attempt #{attempts}: FATAL — {err_line}")
            send_notifications(session, settings, f"OCI Sniper FATAL error (stopped):\n{err_line}")
            return _finish(
                EXIT_FATAL,
                "fatal",
                attempts,
                [
                    "### OCI Sniper Failed (Fatal Error)",
                    "",
                    f"- Attempts: `{attempts}`",
                    f"- Error: `{err_line}`",
                ],
            )

        if settings.max_attempts > 0 and attempts >= settings.max_attempts:
            return _timeout_finish(attempts, start_time, clock)

        wait = _compute_sleep(base_wait, settings.jitter_seconds, clock() - attempt_started, rand)
        if not _wait_or_stop(stop, wait, start_time, settings.max_duration_seconds, clock):
            return _timeout_finish(attempts, start_time, clock)

    return _timeout_finish(attempts, start_time, clock, stopped_by_signal=True)


def _wait_or_stop(
    stop: threading.Event,
    wait_seconds: float,
    start_time: float,
    max_duration_seconds: int,
    clock: Any,
) -> bool:
    if max_duration_seconds > 0:
        elapsed = clock() - start_time
        remaining = max_duration_seconds - elapsed
        if remaining <= wait_seconds:
            return False
    return not stop.wait(wait_seconds)


def _timeout_finish(attempts: int, start_time: float, clock: Any, stopped_by_signal: bool = False) -> int:
    elapsed = int(clock() - start_time)
    if stopped_by_signal:
        log(f"Shutdown signal received after {attempts} attempt(s) ({elapsed}s). Exiting cleanly.")
        title = "### OCI Sniper Stopped by Signal"
    else:
        log(f"Reached MAX_DURATION_SECONDS window after {attempts} attempt(s) ({elapsed}s). Ready for next run.")
        title = "### OCI Sniper Window Completed (No Capacity Yet)"
    return _finish(
        EXIT_TIMEOUT,
        "timeout",
        attempts,
        [title, "", f"- Attempts: `{attempts}`", f"- Elapsed: `{elapsed}s`"],
    )


def main() -> int:
    import requests

    stop_event = threading.Event()

    def _handle_signal(signum: int, _frame: Any) -> None:
        log(f"Received signal {signum}; shutting down gracefully...")
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle_signal)
        except (OSError, ValueError):
            pass

    temp_key_path: str | None = None
    try:
        auth = load_auth_from_env_or_config()
        payload = load_payload()
        settings = load_settings(payload["shape"])
        signer, temp_key_path = build_oci_signer(auth)
        with requests.Session() as session:
            return run_sniper(auth, payload, settings, session=session, signer=signer, stop_event=stop_event)
    except ConfigError as exc:
        log(f"Configuration error: {exc}")
        return _finish(
            EXIT_FATAL,
            "fatal",
            0,
            ["### OCI Sniper Configuration Error", "", f"- Error: `{exc}`"],
        )
    finally:
        cleanup_temp_file(temp_key_path)


if __name__ == "__main__":
    sys.exit(main())
