from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

import sniper


SAMPLE_PAYLOAD: dict[str, Any] = {
    "availabilityDomain": "TEST:AP-HYDERABAD-1-AD-1",
    "compartmentId": "ocid1.tenancy.oc1..aaaaaaaaexampletenancy123456",
    "metadata": {"ssh_authorized_keys": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQexample test@host"},
    "displayName": "instance-test-a1",
    "sourceDetails": {
        "sourceType": "image",
        "imageId": "ocid1.image.oc1.ap-hyderabad-1.aaaaaaaaexampleimage123456",
        "bootVolumeSizeInGBs": 100,
        "bootVolumeVpusPerGB": 10,
    },
    "shape": "VM.Standard.A1.Flex",
    "shapeConfig": {"ocpus": 2, "memoryInGBs": 12},
    "createVnicDetails": {
        "assignPublicIp": True,
        "subnetId": "ocid1.subnet.oc1.ap-hyderabad-1.aaaaaaaaexamplesubnet123456",
        "assignPrivateDnsRecord": True,
        "assignIpv6Ip": False,
    },
}

SAMPLE_AUTH = sniper.OciAuth(
    user="ocid1.user.oc1..aaaaaaaaexampleuser123456",
    fingerprint="aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
    tenancy="ocid1.tenancy.oc1..aaaaaaaaexampletenancy123456",
    region="ap-hyderabad-1",
    private_key_pem="-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n",
)


class FakeResponse:
    def __init__(self, status_code: int, body: Any = None, headers: dict[str, str] | None = None, text: str = ""):
        self.status_code = status_code
        self._body = body
        self.headers = headers or {}
        self.text = text

    def json(self) -> Any:
        if self._body is None:
            raise ValueError("No JSON body")
        return self._body


class FakeSession:
    def __init__(self, get_results: list[Any], post_results: list[Any]):
        self.get_results = list(get_results)
        self.post_results = list(post_results)
        self.get_calls: list[tuple[str, dict[str, Any]]] = []
        self.post_calls: list[tuple[str, dict[str, Any]]] = []

    def get(self, url: str, params: dict[str, Any] | None = None, **_kwargs: Any) -> FakeResponse:
        self.get_calls.append((url, {"params": params}))
        item = self.get_results.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def post(self, url: str, json: Any = None, headers: dict[str, str] | None = None, **_kwargs: Any) -> FakeResponse:
        self.post_calls.append((url, {"json": json, "headers": headers or {}}))
        item = self.post_results.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class InstantStopEvent(threading.Event):
    def __init__(self, clock: FakeClock | None = None) -> None:
        super().__init__()
        self.waits: list[float] = []
        self.clock = clock

    def wait(self, timeout: float | None = None) -> bool:
        if timeout is not None:
            self.waits.append(timeout)
            if self.clock is not None:
                self.clock.now += timeout
        return self.is_set()


class SniperHelpersTests(unittest.TestCase):
    def test_normalize_private_key_escaped_newlines(self) -> None:
        raw = "-----BEGIN PRIVATE KEY-----\\nABC\\n-----END PRIVATE KEY-----"
        normalized = sniper.normalize_private_key(raw)
        self.assertEqual(normalized, "-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----\n")

    def test_normalize_private_key_crlf_and_validation(self) -> None:
        raw = "  -----BEGIN RSA PRIVATE KEY-----\r\nABC\r\n-----END RSA PRIVATE KEY-----  "
        self.assertTrue(sniper.normalize_private_key(raw).endswith("\n"))
        self.assertNotIn("\r", sniper.normalize_private_key(raw))
        with self.assertRaises(sniper.ConfigError):
            sniper.normalize_private_key("not a pem key")

    def test_redact_ocids_handles_empty_and_regional(self) -> None:
        tenancy = "ocid1.tenancy.oc1..aaaaaaaaexampletenancy987654"
        subnet = "ocid1.subnet.oc1.ap-hyderabad-1.aaaaaaaaexamplesubnet654321"
        redacted = sniper.redact_ocids(f"t={tenancy} s={subnet}", mask_ids=True)
        self.assertIn("ocid1.tenancy.***987654", redacted)
        self.assertIn("ocid1.subnet.***654321", redacted)
        self.assertNotIn("exampletenancy", redacted)
        self.assertNotIn("examplesubnet", redacted)
        self.assertEqual(sniper.redact_ocids(tenancy, mask_ids=False), tenancy)

    def test_load_payload_env_and_overrides(self) -> None:
        env = {
            "OCI_LAUNCH_PAYLOAD_JSON": json.dumps(SAMPLE_PAYLOAD),
            "DISPLAY_NAME": "custom-name",
            "OCPUS": "1",
            "MEMORY_GB": "6",
            "BOOT_VOLUME_GB": "50",
        }
        payload = sniper.load_payload(env)
        self.assertEqual(payload["displayName"], "custom-name")
        self.assertEqual(payload["shapeConfig"], {"ocpus": 1, "memoryInGBs": 6})
        self.assertEqual(payload["sourceDetails"]["bootVolumeSizeInGBs"], 50)
        # Original constant must not be mutated.
        self.assertEqual(SAMPLE_PAYLOAD["displayName"], "instance-test-a1")

    def test_load_payload_rejects_missing_fields(self) -> None:
        with self.assertRaises(sniper.ConfigError):
            sniper.load_payload({"OCI_LAUNCH_PAYLOAD_JSON": json.dumps({"shape": "VM.Standard.A1.Flex"})})

    def test_load_auth_validates_missing_vars(self) -> None:
        with self.assertRaises(sniper.ConfigError):
            sniper.load_auth_from_env_or_config({"OCI_REGION": "ap-hyderabad-1"})

    def test_load_auth_from_env(self) -> None:
        auth = sniper.load_auth_from_env_or_config(
            {
                "OCI_USER_OCID": SAMPLE_AUTH.user,
                "OCI_FINGERPRINT": SAMPLE_AUTH.fingerprint,
                "OCI_TENANCY_OCID": SAMPLE_AUTH.tenancy,
                "OCI_REGION": SAMPLE_AUTH.region,
                "OCI_PRIVATE_KEY": SAMPLE_AUTH.private_key_pem or "",
            }
        )
        self.assertEqual(auth.base_url, "https://iaas.ap-hyderabad-1.oraclecloud.com/20160918")

    def test_classify_launch_response(self) -> None:
        self.assertEqual(sniper.classify_launch_response(200, "", ""), "success")
        self.assertEqual(sniper.classify_launch_response(201, "", ""), "success")
        self.assertEqual(
            sniper.classify_launch_response(500, "InternalError", "Out of host capacity."),
            "capacity",
        )
        self.assertEqual(
            sniper.classify_launch_response(400, "InternalError", "Out of capacity for shape"),
            "capacity",
        )
        self.assertEqual(sniper.classify_launch_response(429, "TooManyRequests", "Too many requests"), "rate_limit")
        self.assertEqual(sniper.classify_launch_response(409, "Conflict", "Already exists"), "conflict")
        self.assertEqual(sniper.classify_launch_response(503, "ServiceUnavailable", "Busy"), "ambiguous")
        self.assertEqual(sniper.classify_launch_response(401, "NotAuthenticated", "Bad key"), "fatal")
        self.assertEqual(sniper.classify_launch_response(400, "LimitExceeded", "Quota reached"), "fatal")
        self.assertEqual(sniper.classify_launch_response(404, "NotAuthorizedOrNotFound", "Missing subnet"), "fatal")

    def test_find_matching_instance_ignores_terminated(self) -> None:
        instances = [
            {"displayName": "instance-test-a1", "shape": "VM.Standard.A1.Flex", "lifecycleState": "TERMINATED"},
            {"displayName": "Study", "shape": "VM.Standard.E2.1.Micro", "lifecycleState": "RUNNING"},
        ]
        self.assertIsNone(sniper.find_matching_instance(instances, SAMPLE_PAYLOAD, stop_on_existing_shape=True))

        instances.append({"displayName": "other-a1", "shape": "VM.Standard.A1.Flex", "lifecycleState": "PROVISIONING"})
        match = sniper.find_matching_instance(instances, SAMPLE_PAYLOAD, stop_on_existing_shape=True)
        self.assertIsNotNone(match)
        self.assertIn("shape", match[1])
        self.assertIsNone(sniper.find_matching_instance(instances, SAMPLE_PAYLOAD, stop_on_existing_shape=False))


class SniperFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._gh_output = Path(self._tmpdir.name) / "github_output.txt"
        self._gh_summary = Path(self._tmpdir.name) / "github_summary.md"
        self._orig_env = {
            "GITHUB_OUTPUT": os.environ.get("GITHUB_OUTPUT"),
            "GITHUB_STEP_SUMMARY": os.environ.get("GITHUB_STEP_SUMMARY"),
        }
        os.environ["GITHUB_OUTPUT"] = str(self._gh_output)
        os.environ["GITHUB_STEP_SUMMARY"] = str(self._gh_summary)

    def tearDown(self) -> None:
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmpdir.cleanup()

    def _read_outputs(self) -> dict[str, str]:
        data: dict[str, str] = {}
        for line in self._gh_output.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                data[k] = v
        return data

    def test_preflight_stops_if_existing_a1(self) -> None:
        session = FakeSession(
            get_results=[
                FakeResponse(
                    200,
                    [
                        {
                            "id": "ocid1.instance.oc1.ap-hyderabad-1.aaaaaaaaexisting123456",
                            "displayName": "existing-arm",
                            "shape": "VM.Standard.A1.Flex",
                            "lifecycleState": "RUNNING",
                        }
                    ],
                )
            ],
            post_results=[],
        )
        code = sniper.run_sniper(
            SAMPLE_AUTH,
            SAMPLE_PAYLOAD,
            sniper.Settings(interval_seconds=65, max_duration_seconds=300),
            session=session,
            signer=object(),
        )
        self.assertEqual(code, sniper.EXIT_SUCCESS)
        self.assertEqual(len(session.post_calls), 0)
        self.assertEqual(self._read_outputs()["created"], "true")
        self.assertEqual(self._read_outputs()["result"], "existing")

    def test_dry_run_skips_launch(self) -> None:
        session = FakeSession(get_results=[FakeResponse(200, [])], post_results=[])
        code = sniper.run_sniper(
            SAMPLE_AUTH,
            SAMPLE_PAYLOAD,
            sniper.Settings(dry_run=True),
            session=session,
            signer=object(),
        )
        self.assertEqual(code, sniper.EXIT_TIMEOUT)
        self.assertEqual(len(session.post_calls), 0)
        self.assertEqual(self._read_outputs()["result"], "dry_run")

    def test_retries_capacity_then_succeeds_and_notifies(self) -> None:
        clock = FakeClock()
        stop = InstantStopEvent(clock)
        session = FakeSession(
            get_results=[
                FakeResponse(200, []),  # pre-flight
                FakeResponse(
                    200,
                    {
                        "id": "ocid1.instance.oc1.ap-hyderabad-1.aaaaaaaawon123456",
                        "displayName": "instance-test-a1",
                        "shape": "VM.Standard.A1.Flex",
                        "lifecycleState": "RUNNING",
                    },
                ),  # poll running
                FakeResponse(200, [{"lifecycleState": "ATTACHED", "vnicId": "vnic-1"}]),  # vnicAttachments
                FakeResponse(200, {"publicIp": "140.238.1.2"}),  # vnic
            ],
            post_results=[
                FakeResponse(500, {"code": "InternalError", "message": "Out of host capacity."}),
                FakeResponse(429, {"code": "TooManyRequests", "message": "Too many"}, headers={"Retry-After": "90"}),
                FakeResponse(
                    200,
                    {
                        "id": "ocid1.instance.oc1.ap-hyderabad-1.aaaaaaaawon123456",
                        "displayName": "instance-test-a1",
                        "shape": "VM.Standard.A1.Flex",
                        "lifecycleState": "PROVISIONING",
                    },
                ),
                FakeResponse(200, {"ok": True}),  # Discord webhook
            ],
        )
        settings = sniper.Settings(
            interval_seconds=65,
            max_duration_seconds=3600,
            wait_for_running=True,
            discord_webhook_url="https://discord.example/api/webhooks/1/2",
        )
        code = sniper.run_sniper(
            SAMPLE_AUTH,
            SAMPLE_PAYLOAD,
            settings,
            session=session,
            signer=object(),
            stop_event=stop,
            clock=clock,
        )
        self.assertEqual(code, sniper.EXIT_SUCCESS)
        self.assertEqual(self._read_outputs()["created"], "true")
        self.assertEqual(self._read_outputs()["attempts"], "3")
        self.assertEqual(stop.waits[:2], [65.0, 90.0])

        # Verify distinct retry tokens across non-ambiguous retries.
        launch_posts = [c for c in session.post_calls if c[0].endswith("/instances")]
        self.assertEqual(len(launch_posts), 3)
        tokens = [c[1]["headers"]["opc-retry-token"] for c in launch_posts]
        self.assertEqual(len(set(tokens)), 3)

        # Verify webhook notification includes full details & IP.
        webhook_post = [c for c in session.post_calls if "discord.example" in c[0]][0]
        self.assertIn("140.238.1.2", webhook_post[1]["json"]["content"])
        self.assertIn("aaaaaaaawon123456", webhook_post[1]["json"]["content"])

        # Summary must redact OCIDs by default.
        summary = self._gh_summary.read_text(encoding="utf-8")
        self.assertIn("ocid1.instance.***123456", summary)
        self.assertNotIn("aaaaaaaawon123456", summary)

    def test_timeout_keeps_same_retry_token_and_rechecks_existing(self) -> None:
        clock = FakeClock()
        stop = InstantStopEvent(clock)
        session = FakeSession(
            get_results=[
                FakeResponse(200, []),  # pre-flight
                FakeResponse(200, []),  # re-check after timeout: still none
            ],
            post_results=[
                TimeoutError("read timed out"),
                FakeResponse(
                    200,
                    {
                        "id": "ocid1.instance.oc1.ap-hyderabad-1.aaaaaaaaok123456",
                        "displayName": "instance-test-a1",
                        "shape": "VM.Standard.A1.Flex",
                        "lifecycleState": "RUNNING",
                    },
                ),
            ],
        )
        code = sniper.run_sniper(
            SAMPLE_AUTH,
            SAMPLE_PAYLOAD,
            sniper.Settings(interval_seconds=65, max_duration_seconds=600, wait_for_running=False),
            session=session,
            signer=object(),
            stop_event=stop,
            clock=clock,
        )
        self.assertEqual(code, sniper.EXIT_SUCCESS)
        tokens = [c[1]["headers"]["opc-retry-token"] for c in session.post_calls]
        self.assertEqual(len(tokens), 2)
        self.assertEqual(tokens[0], tokens[1])
        self.assertEqual(len(session.get_calls), 2)

    def test_timeout_discovers_instance_created_on_server(self) -> None:
        clock = FakeClock()
        stop = InstantStopEvent(clock)
        session = FakeSession(
            get_results=[
                FakeResponse(200, []),  # pre-flight
                FakeResponse(
                    200,
                    [
                        {
                            "id": "ocid1.instance.oc1.ap-hyderabad-1.aaaaaaaacreated1",
                            "displayName": "instance-test-a1",
                            "shape": "VM.Standard.A1.Flex",
                            "lifecycleState": "RUNNING",
                        }
                    ],
                ),
            ],
            post_results=[TimeoutError("connection dropped")],
        )
        code = sniper.run_sniper(
            SAMPLE_AUTH,
            SAMPLE_PAYLOAD,
            sniper.Settings(interval_seconds=65, max_duration_seconds=600, wait_for_running=False),
            session=session,
            signer=object(),
            stop_event=stop,
            clock=clock,
        )
        self.assertEqual(code, sniper.EXIT_SUCCESS)
        self.assertEqual(len(session.post_calls), 1)
        self.assertEqual(self._read_outputs()["created"], "true")

    def test_max_duration_returns_exit_timeout(self) -> None:
        clock = FakeClock()
        stop = InstantStopEvent(clock)
        session = FakeSession(
            get_results=[FakeResponse(200, [])],
            post_results=[
                FakeResponse(500, {"code": "InternalError", "message": "Out of host capacity."}),
                FakeResponse(500, {"code": "InternalError", "message": "Out of host capacity."}),
            ],
        )
        code = sniper.run_sniper(
            SAMPLE_AUTH,
            SAMPLE_PAYLOAD,
            sniper.Settings(interval_seconds=65, max_duration_seconds=100),
            session=session,
            signer=object(),
            stop_event=stop,
            clock=clock,
        )
        self.assertEqual(code, sniper.EXIT_TIMEOUT)
        self.assertEqual(self._read_outputs()["created"], "false")
        self.assertEqual(self._read_outputs()["result"], "timeout")
        self.assertEqual(self._read_outputs()["attempts"], "2")

    def test_fatal_error_fails_fast(self) -> None:
        session = FakeSession(
            get_results=[FakeResponse(200, [])],
            post_results=[FakeResponse(400, {"code": "LimitExceeded", "message": "Service limit reached"})],
        )
        code = sniper.run_sniper(
            SAMPLE_AUTH,
            SAMPLE_PAYLOAD,
            sniper.Settings(interval_seconds=65, max_duration_seconds=300),
            session=session,
            signer=object(),
        )
        self.assertEqual(code, sniper.EXIT_FATAL)
        self.assertEqual(self._read_outputs()["result"], "fatal")
        self.assertEqual(len(session.post_calls), 1)

    def test_max_attempts_on_network_error_exits_without_sleeping(self) -> None:
        clock = FakeClock()
        stop = InstantStopEvent(clock)
        session = FakeSession(
            get_results=[FakeResponse(200, [])],
            post_results=[TimeoutError("timeout")],
        )
        code = sniper.run_sniper(
            SAMPLE_AUTH,
            SAMPLE_PAYLOAD,
            sniper.Settings(interval_seconds=65, max_duration_seconds=300, max_attempts=1),
            session=session,
            signer=object(),
            stop_event=stop,
            clock=clock,
        )
        self.assertEqual(code, sniper.EXIT_TIMEOUT)
        self.assertEqual(stop.waits, [])


if __name__ == "__main__":
    unittest.main()
