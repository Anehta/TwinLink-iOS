# SPDX-License-Identifier: GPL-3.0-or-later
from datetime import datetime, timedelta, timezone
from pathlib import Path
import plistlib
from tempfile import TemporaryDirectory
import unittest
from profiles import KIND, SUFFIX, TUNNEL, ProfileError, verify_pair
from sign import configure


def example(suffix=""):
    return {
        "Platform": ["iOS"],
        "TeamIdentifier": ["EXAMPLE"],
        "ApplicationIdentifierPrefix": ["EXAMPLE"],
        "ExpirationDate": datetime.now(timezone.utc) + timedelta(days=1),
        "ProvisionedDevices": ["test-device"],
        "DeveloperCertificates": [b"example"],
        "Entitlements": {
            "application-identifier": "EXAMPLE.org.example.test" + suffix,
            "com.apple.developer.team-identifier": "EXAMPLE",
            TUNNEL: [KIND],
            "keychain-access-groups": ["EXAMPLE.*"],
            "get-task-allow": False,
        },
    }


class ProfileTests(unittest.TestCase):
    def test_compatible(self):
        pair = verify_pair(example(), example(SUFFIX))
        self.assertEqual(pair.group, "EXAMPLE.org.example.test.shared")
        self.assertEqual(pair.entitlements(True)["application-identifier"], "EXAMPLE.org.example.test" + SUFFIX)
        self.assertEqual(pair.entitlements(False)[TUNNEL], [KIND])

    def test_two_distinct_explicit_targets(self):
        # A fixed App ID cannot authorize both binaries, even with identical capabilities.
        for suffix in ("", "Sibling", ".", ".*", ".Tunnel..Provider"):
            with self.subTest(suffix=suffix), self.assertRaises(ProfileError):
                verify_pair(example(), example(suffix))

    def test_other_team_naming_convention(self):
        pair = verify_pair(example(), example(".vpn.provider"))
        self.assertEqual(pair.tunnel, pair.base + ".vpn.provider")
        root = Path(__file__).parent.parent
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for extension, name in [(False, "App"), (True, "Extension")]:
                target = tmp / name
                target.mkdir()
                info = target / "Info.plist"
                info.write_bytes((root / "Support" / (name + ".plist")).read_bytes())
                profile = tmp / (name + ".mobileprovision")
                raw = ("synthetic profile " + name).encode()
                profile.write_bytes(raw)
                ent = plistlib.loads(configure(target, profile, pair, extension, tmp).read_bytes())
                expected = pair.tunnel if extension else pair.base
                values = plistlib.loads(info.read_bytes())
                self.assertEqual(values["CFBundleIdentifier"], expected)
                self.assertEqual(ent["application-identifier"], pair.prefix + "." + expected)
                self.assertEqual(ent["keychain-access-groups"], [values["TwinKeychainGroup"]])
                self.assertEqual(ent[TUNNEL], [KIND])
                self.assertEqual((target / "embedded.mobileprovision").read_bytes(), raw)
                self.assertEqual(profile.read_bytes(), raw)

    def test_incompatible(self):
        tests = [
            ("ExpirationDate", datetime.now(timezone.utc)-timedelta(days=1)),
            ("ProvisionedDevices", []),
            ("ProvisionedDevices", ["different"]),
            ("DeveloperCertificates", [b"other"]),
            ("Platform", ["macOS"]),
            ("ApplicationIdentifierPrefix", ["OTHER"]),
            ("TeamIdentifier", ["OTHER"]),
        ]
        for key, bad in tests:
            with self.subTest(key=key):
                ext = example(SUFFIX)
                ext[key] = bad
                with self.assertRaises(ProfileError):
                    verify_pair(example(), ext)

    def test_entitlements(self):
        for key, value in [(TUNNEL, []), ("application-identifier", "EXAMPLE.*"),
                           ("application-identifier", "EXAMPLE.org.example.wrong"),
                           ("get-task-allow", True), ("keychain-access-groups", [])]:
            with self.subTest(key=key):
                ext = example(SUFFIX)
                ext["Entitlements"][key] = value
                with self.assertRaises(ProfileError):
                    verify_pair(example(), ext)


if __name__ == "__main__":
    unittest.main()
