# SPDX-License-Identifier: GPL-3.0-or-later
from datetime import datetime, timedelta, timezone
import unittest
from profiles import KIND, SUFFIX, TUNNEL, ProfileError, verify_pair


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
