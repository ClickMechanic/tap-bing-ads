"""Security tests for the Bing Ads SOAP client's on-disk WSDL cache.

Discovery and sync build service clients that store parsed WSDL definitions
under the shared temporary directory. Another local user who creates that
directory first can replace the cached definition. These tests fail while a
replaced cache is still deserialized inside the tap process.
"""

import getpass
import os
import pickle
import subprocess
import tempfile
import unittest
from unittest import mock

import tap_bing_ads
from tap_bing_ads import (
    create_sdk_client,
    discover_core_objects,
    discover_reports,
    test_credentials,
)

# Services constructed by discover and by sync. Each one loads its own WSDL.
SYNC_SERVICES = (
    "CustomerManagementService",  # test_credentials, sync_accounts_stream
    "CampaignManagementService",  # sync_core_objects
    "ReportingService",  # sync_reports
)


def record_untrusted_cache_execution(marker_path):
    """Side effect invoked only if an untrusted cache object is deserialized."""
    with open(marker_path, "w", encoding="utf-8") as handle:
        handle.write("executed")
    return None


class _UntrustedCacheRecord(object):
    def __init__(self, marker_path):
        self.marker_path = marker_path

    def __reduce__(self):
        return (record_untrusted_cache_execution, (self.marker_path,))


class _PlaceholderAuthentication(object):
    def enrich_headers(self, headers):
        headers["AuthenticationToken"] = "placeholder-access-token"


class SharedTempPickleCacheTests(unittest.TestCase):
    """Replaced shared-temp cache entries must not run inside the tap process."""

    def setUp(self):
        self._previous_tempdir = tempfile.tempdir
        self._previous_tmpdir_env = os.environ.get("TMPDIR")
        self._previous_config = dict(tap_bing_ads.CONFIG)
        self.root = tempfile.mkdtemp(prefix="tap-bing-ads-cache-")
        os.chmod(self.root, 0o1777)
        self.attacker_dir = os.path.join(self.root, "attacker-cache")
        self.sentinel = os.path.join(self.root, "untrusted-cache-executed")
        self._run_as_other_user("mkdir", "-p", self.attacker_dir)
        self._run_as_other_user("chmod", "777", self.attacker_dir)
        suds_parent = os.path.join(self.root, "suds")
        self._run_as_other_user("mkdir", "-p", suds_parent)
        self.cache_link = os.path.join(suds_parent, getpass.getuser())
        self._run_as_other_user("ln", "-s", self.attacker_dir, self.cache_link)
        tempfile.tempdir = self.root
        os.environ["TMPDIR"] = self.root
        tap_bing_ads.CONFIG.update({
            "customer_id": "placeholder-customer",
            "developer_token": "placeholder-developer-token",
            "oauth_client_id": "placeholder-client-id",
            "oauth_client_secret": "placeholder-client-secret",
            "refresh_token": "placeholder-refresh-token",
        })

    def tearDown(self):
        tempfile.tempdir = self._previous_tempdir
        if self._previous_tmpdir_env is None:
            os.environ.pop("TMPDIR", None)
        else:
            os.environ["TMPDIR"] = self._previous_tmpdir_env
        tap_bing_ads.CONFIG.clear()
        tap_bing_ads.CONFIG.update(self._previous_config)
        subprocess.run(
            ["sudo", "-n", "rm", "-rf", self.root],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def test_discover_core_objects_does_not_execute_replaced_cache(self):
        result = self._exercise(discover_core_objects)
        self.assertGreaterEqual(len(result), 4)

    def test_discover_reports_does_not_execute_replaced_cache(self):
        result = self._exercise(discover_reports)
        self.assertGreater(len(result), 0)

    def test_credential_check_does_not_execute_replaced_cache(self):
        with mock.patch.object(
                tap_bing_ads,
                "get_authentication",
                return_value=_PlaceholderAuthentication()):
            self._exercise(lambda: test_credentials(["placeholder-account"]))

    def test_sync_service_clients_do_not_execute_replaced_cache(self):
        for service in SYNC_SERVICES:
            with self.subTest(service=service):
                self._reset_attacker_cache()
                with mock.patch.object(
                        tap_bing_ads,
                        "get_authentication",
                        return_value=_PlaceholderAuthentication()):
                    client = self._exercise(
                        lambda service=service: create_sdk_client(
                            service, "placeholder-account"))
                self.assertIsNotNone(client.soap_client)

    def _exercise(self, operation):
        self._reset_attacker_cache()
        first = operation()
        self._replace_cache_objects()
        try:
            second = operation()
        except Exception:
            if os.path.exists(self.sentinel):
                self.fail(
                    "a cache object replaced by another local user ran during "
                    "SOAP client setup")
            raise
        self.assertFalse(
            os.path.exists(self.sentinel),
            "a cache object replaced by another local user ran during SOAP "
            "client setup")
        return second if second is not None else first

    def _replace_cache_objects(self):
        payload = pickle.dumps(
            _UntrustedCacheRecord(self.sentinel),
            protocol=2)
        replaced = False
        for name in os.listdir(self.attacker_dir):
            if not (name.startswith("suds-") and name.endswith(".px")):
                continue
            destination = os.path.join(self.attacker_dir, name)
            self._run_as_other_user("rm", "-f", destination)
            self._run_as_other_user("tee", destination, input_bytes=payload)
            self._run_as_other_user("chmod", "644", destination)
            self.assertNotEqual(os.stat(destination).st_uid, os.getuid())
            replaced = True
        if replaced:
            # A mismatched cache version file makes the client delete entries
            # before reading them. Keep the file the product itself wrote.
            version_path = os.path.join(self.attacker_dir, "version")
            self.assertTrue(os.path.isfile(version_path))

    def _reset_attacker_cache(self):
        if os.path.isdir(self.attacker_dir):
            for name in os.listdir(self.attacker_dir):
                self._run_as_other_user(
                    "rm", "-f", os.path.join(self.attacker_dir, name))
        if os.path.exists(self.sentinel):
            os.remove(self.sentinel)
        self.assertTrue(os.path.islink(self.cache_link))
        self.assertEqual(os.path.realpath(self.cache_link), self.attacker_dir)

    @staticmethod
    def _run_as_other_user(*args, input_bytes=None):
        completed = subprocess.run(
            ["sudo", "-n", "-u", "nobody", *args],
            input=input_bytes,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE)
        return completed
