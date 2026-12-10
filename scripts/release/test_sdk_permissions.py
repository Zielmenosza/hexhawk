"""Preserve accepted SDK grants across dependency upgrades; not live IPC proof."""
import copy
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
# Mechanically expanded from main capability + generated ACL at accepted commit
# a1f4671ce703e25043be1cdaf4af4b268c1671d4. Descriptions/record versions are
# excluded; command, scope and platform semantics remain in the digest.
BASELINE_COUNT = 94
BASELINE_SHA256 = "2b989bb34d879e235c69921380c121acdd43c0c423313a5ae1baba2c8b00ee92"


def expand(acl, permission, seen=()):
    if permission in seen:
        raise ValueError("Cyclic SDK permission set")
    namespace, identifier = permission.rsplit(":", 1)
    manifest = acl[namespace]
    if identifier == "default":
        references = manifest["default_permission"]["permissions"]
    elif identifier in manifest["permission_sets"]:
        references = manifest["permission_sets"][identifier]["permissions"]
    else:
        entry = manifest["permissions"][identifier]
        return {permission: {key: value for key, value in entry.items()
                             if key not in ("description", "identifier", "version")}}
    result = {}
    for reference in references:
        qualified = reference if ":" in reference else namespace + ":" + reference
        result.update(expand(acl, qualified, (*seen, permission)))
    return result


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def fixture():
    return {"demo": {"default_permission": {"permissions": ["allow-read"]},
                     "permission_sets": {}, "permissions": {
                         "allow-read": {"identifier": "allow-read", "description": "Read",
                                        "commands": {"allow": ["read"], "deny": []},
                                        "scope": {"allow": [{"path": "authored"}], "deny": []}}}}}


class SdkPermissionTests(unittest.TestCase):
    def test_main_scope_is_local_and_single_window(self):
        folder = ROOT / "src-tauri/capabilities"
        self.assertEqual(sorted(path.name for path in folder.iterdir() if path.is_file()), ["main.json"])
        cap = json.loads((folder / "main.json").read_text())
        self.assertEqual(set(cap), {"$schema", "identifier", "description", "local", "windows", "permissions"})
        self.assertEqual(cap["identifier"], "main-window")
        self.assertIs(cap["local"], True)
        self.assertEqual(cap["windows"], ["main"])
        self.assertEqual(len(cap["permissions"]), len(set(cap["permissions"])))
        config = json.loads((ROOT / "src-tauri/tauri.conf.json").read_text())
        self.assertNotIn("capabilities", config["app"]["security"])

    def test_current_sdk_grants_exactly_match_accepted_baseline(self):
        cap = json.loads((ROOT / "src-tauri/capabilities/main.json").read_text())
        acl = json.loads((ROOT / "src-tauri/gen/schemas/acl-manifests.json").read_text())
        effective = {}
        for permission in cap["permissions"]:
            effective.update(expand(acl, permission))
        self.assertEqual(len(effective), BASELINE_COUNT)
        self.assertEqual(digest(effective), BASELINE_SHA256)

    def test_resolves_defaults_and_preserves_scope_and_commands(self):
        acl = fixture()
        record = expand(acl, "demo:default")["demo:allow-read"]
        self.assertEqual(record, {"commands": {"allow": ["read"], "deny": []},
                                  "scope": {"allow": [{"path": "authored"}], "deny": []}})

    def test_detects_new_transitive_default_grants(self):
        acl = fixture()
        before = digest(expand(acl, "demo:default"))
        acl["demo"]["permissions"]["allow-write"] = {"commands": {"allow": ["write"]}}
        acl["demo"]["default_permission"]["permissions"].append("allow-write")
        self.assertNotEqual(digest(expand(acl, "demo:default")), before)

    def test_detects_command_scope_and_platform_changes(self):
        original = fixture()
        before = digest(expand(original, "demo:default"))
        for field, value in (("commands", {"allow": ["write"]}), ("scope", {"allow": ["*"]}),
                             ("platforms", ["windows"])):
            acl = copy.deepcopy(original)
            acl["demo"]["permissions"]["allow-read"][field] = value
            with self.subTest(field=field):
                self.assertNotEqual(digest(expand(acl, "demo:default")), before)

    def test_cycles_and_unknown_permissions_fail_closed(self):
        acl = fixture()
        acl["demo"]["default_permission"]["permissions"] = ["default"]
        with self.assertRaises(ValueError):
            expand(acl, "demo:default")
        with self.assertRaises(KeyError):
            expand(fixture(), "demo:missing")


if __name__ == "__main__":
    unittest.main()
