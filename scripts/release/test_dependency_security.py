"""Regression gate for the captured public Dependabot advisories.

Checks every matching lock entry, including build and non-host target dependencies.
This version-range gate does not establish exploitability or replace fresh audits.
Only the stable numeric versions and comparison syntax in the captured advisories
are supported; unsupported syntax fails closed rather than silently passing.
"""

from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tomllib
import unittest
from unittest.mock import patch
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT = json.loads(Path(__file__).with_name("dependency-alerts.json").read_text())
# Bound independently to the original GitHub API capture, not a trimmed test list.
CAPTURED_ALERT_COUNT = 33
CAPTURED_RECORDS_SHA256 = "a7f032eab8adccfe11d1d6c108a9db2db20682c9261d48cd5bf03506fbc3b9ef"


def version_tuple(value):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise ValueError(f"Unsupported stable version: {value!r}")
    return tuple(int(part) for part in value.split("."))


def affected(version, vulnerable_range):
    value = version_tuple(version)
    results = []
    for clause in vulnerable_range.split(","):
        match = re.fullmatch(r"\s*(>=|<=|>|<|=)\s*([0-9]+\.[0-9]+\.[0-9]+)\s*", clause)
        if not match:
            raise ValueError(f"Unsupported advisory range: {vulnerable_range!r}")
        operator, boundary = match.groups()
        target = version_tuple(boundary)
        results.append({">=": value >= target, "<=": value <= target,
                        ">": value > target, "<": value < target, "=": value == target}[operator])
    return all(results)


@lru_cache(maxsize=16)
def yarn_resolutions(text):
    node = shutil.which("node")
    if node is None:
        raise RuntimeError("Node.js is required to parse Yarn locks")
    result = subprocess.run([node, str(Path(__file__).with_name("read-yarn-lock.mjs"))],
                            input=text, text=True, capture_output=True, timeout=30, check=False)
    if result.returncode:
        raise ValueError("Invalid Yarn lock: " + result.stderr[:400])
    resolutions = json.loads(result.stdout)
    if not isinstance(resolutions, list) or not all(isinstance(value, str) for value in resolutions):
        raise ValueError("Invalid Yarn parser response")
    return tuple(resolutions)


def locator_identity(locator, depth=0):
    if depth > 8:
        raise ValueError("Nested Yarn locator exceeds review budget")
    match = re.fullmatch(r"((?:@[^/@:\s]+/)?[^@:/\s]+)@([a-z-]+):(.+)", locator)
    if not match:
        raise ValueError(f"Unsupported Yarn locator: {locator}")
    name, protocol, reference = match.groups()
    if protocol == "workspace":
        return name, None, False
    if protocol == "patch":
        target, version, _ = locator_identity(unquote(reference.split("#", 1)[0]), depth + 1)
        return target, version, True
    if protocol != "npm":
        raise ValueError(f"Unsupported Yarn protocol: {protocol}")
    if "@" in reference:
        alias = re.fullmatch(r"((?:@[^/@:\s]+/)?[^@:/\s]+)@(.+)", reference)
        if not alias:
            raise ValueError(f"Unsupported npm alias: {reference}")
        name, reference = alias.groups()
    return name, reference, False


def yarn_versions(text, package):
    versions = []
    for locator in yarn_resolutions(text):
        target, version, patched = locator_identity(locator)
        if target == package:
            if patched or version is None:
                raise ValueError(f"Guarded non-registry/patch locator requires review: {locator}")
            version_tuple(version)
            versions.append(version)
    return versions


def installed_versions(manifest, package):
    path = ROOT / manifest
    text = path.read_text(encoding="utf-8")
    if path.name == "Cargo.lock":
        return [entry["version"] for entry in tomllib.loads(text)["package"]
                if entry["name"] == package]
    if path.name == "yarn.lock":
        return yarn_versions(text, package)
    if path.name == "package.json":
        data = json.loads(text)
        return [data[group][package] for group in ("dependencies", "devDependencies")
                if package in data.get(group, {})]
    raise ValueError(f"Unsupported manifest: {manifest}")


class RangeReaderTests(unittest.TestCase):
    def test_inclusive_and_exclusive_boundaries(self):
        self.assertTrue(affected("8.0.0", ">= 8.0.0, < 8.23.0"))
        self.assertFalse(affected("8.23.0", ">= 8.0.0, < 8.23.0"))
        self.assertTrue(affected("9.0.4", "<= 9.0.4"))
        self.assertFalse(affected("9.0.5", "<= 9.0.4"))
        self.assertTrue(affected("6.4.4", "= 6.4.4"))
        self.assertFalse(affected("6.4.5", "= 6.4.4"))
        self.assertTrue(affected("14.0.5", ">= 13.0.5, <= 14.0.5"))
        self.assertFalse(affected("14.0.6", ">= 13.0.5, <= 14.0.5"))

    def test_unknown_ranges_and_versions_fail_closed(self):
        for value in ("1.0", "1.0.0-beta.1", "^1.0.0", "bad"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                affected(value, ">= 1.0.0")
        for value in ("*", "< 2.0.0 || >= 3.0.0", ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                affected("1.0.0", value)

    def test_reads_every_yarn_resolution_not_requested_ranges(self):
        text = ('"zip@npm:^8":\n  version: 8.6.0\n  resolution: "zip@npm:8.6.0"\n\n'
                '"zip@npm:^9":\n  version: 9.0.5\n  resolution: "zip@npm:9.0.5"\n')
        for newline in ("\n", "\r\n"):
            with self.subTest(newline=newline):
                self.assertEqual(yarn_versions(text.replace("\n", newline), "zip"),
                                 ["8.6.0", "9.0.5"])
        with self.assertRaises(ValueError):
            yarn_versions('  resolution: "zip@patch:unsupported"\n', "zip")
        with self.assertRaises(ValueError):
            yarn_versions('  resolution: "zip@npm:broken\n', "zip")

    def test_snapshot_has_unique_complete_alert_identities(self):
        alerts = SNAPSHOT["alerts"]
        self.assertTrue(alerts)
        self.assertEqual(len(alerts), CAPTURED_ALERT_COUNT)
        bound = json.dumps(sorted(alerts, key=lambda value: value["number"]),
                           sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(hashlib.sha256(bound).hexdigest(), CAPTURED_RECORDS_SHA256)
        self.assertEqual(len(alerts), len({entry["number"] for entry in alerts}))
        for entry in alerts:
            with self.subTest(alert=entry["number"]):
                path = Path(entry["manifest"])
                self.assertFalse(path.is_absolute())
                self.assertNotIn("..", path.parts)
                self.assertIn(entry["ecosystem"], ("npm", "rust"))
                self.assertTrue(entry["ghsa"].startswith("GHSA-"))
                self.assertFalse(affected(entry["first_patched"]["identifier"],
                                          entry["vulnerable_range"]))

    def test_single_quoted_yarn_resolutions_are_not_missed(self):
        text = ('"tar@npm:safe":\n  resolution: "tar@npm:8.1.7"\n'
                '"tar@npm:unsafe":\n  resolution: \'tar@npm:7.5.22\'\n')
        self.assertEqual(yarn_versions(text, "tar"), ["8.1.7", "7.5.22"])

    def test_npm_alias_target_versions_are_not_missed(self):
        text = ('"tar@npm:safe":\n  resolution: "tar@npm:8.1.7"\n'
                '"legacy-tar@npm:tar@7.5.22":\n  resolution: "legacy-tar@npm:tar@7.5.22"\n')
        self.assertEqual(yarn_versions(text, "tar"), ["8.1.7", "7.5.22"])

    def test_guarded_patch_aliases_require_review(self):
        text = ('"tar@npm:safe":\n  resolution: "tar@npm:8.1.7"\n'
                '"legacy-tar@patch:tar":\n  resolution: "legacy-tar@patch:tar@npm%3A7.5.22#change"\n')
        with self.assertRaises(ValueError):
            yarn_versions(text, "tar")

    def test_removing_an_alert_cannot_pass_completeness(self):
        with patch.dict(SNAPSHOT, {"alerts": SNAPSHOT["alerts"][:1]}):
            with self.assertRaises(AssertionError):
                self.test_snapshot_has_unique_complete_alert_identities()

    def test_changing_an_alert_identity_cannot_pass_completeness(self):
        altered = [dict(entry) for entry in SNAPSHOT["alerts"]]
        altered[0]["ghsa"] = "GHSA-aaaa-bbbb-cccc"
        with patch.dict(SNAPSHOT, {"alerts": altered}):
            with self.assertRaises(AssertionError):
                self.test_snapshot_has_unique_complete_alert_identities()


class CapturedDependencyAlerts(unittest.TestCase):
    pass


def advisory_test(alert):
    def check(self):
        versions = installed_versions(alert["manifest"], alert["package"])
        # All guarded families remain required in this source. An intentional
        # removal needs a reviewed snapshot change, not a silently empty check.
        self.assertTrue(versions, f'Missing locked family: {alert["package"]}')
        for version in versions:
            with self.subTest(version=version):
                self.assertFalse(affected(version, alert["vulnerable_range"]),
                                 f'#{alert["number"]} {alert["ghsa"]}: '
                                 f'{alert["manifest"]} locks {alert["package"]}@{version}')
    return check


for _alert in SNAPSHOT["alerts"]:
    setattr(CapturedDependencyAlerts, f'test_alert_{_alert["number"]}_{_alert["package"]}',
            advisory_test(_alert))

if __name__ == "__main__":
    unittest.main()
