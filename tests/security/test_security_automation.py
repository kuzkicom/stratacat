#!/usr/bin/env python3
"""Unit tests for Stratacat's automated security & patch-pruning pipeline."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts/security"))

import security_lib as lib  # noqa: E402
import importlib.util  # noqa: E402


def _load_harvester():
    spec = importlib.util.spec_from_file_location(
        "harvest_security_feeds",
        REPO_ROOT / "scripts/security/harvest-security-feeds.py",
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


HARVESTER = _load_harvester()


class SecurityAutomationTests(unittest.TestCase):
    def test_pinned_mozilla_key_matches_config_fingerprint(self):
        cfg = lib.load_sources_config(REPO_ROOT / "config/security-sources.toml")
        key_path = REPO_ROOT / cfg["mozilla_esr"]["pgp_key_file"]
        expected = cfg["mozilla_esr"]["pgp_fingerprint"]
        self.assertTrue(key_path.is_file())
        out = subprocess.check_output(
            ["gpg", "--show-keys", "--with-colons", str(key_path)],
            text=True,
        )
        fpr = ""
        for line in out.splitlines():
            cols = line.split(":")
            if cols and cols[0] == "fpr":
                fpr = cols[9].upper()
                break
        self.assertEqual(fpr, expected)

    def test_pgp_verification_accepts_valid_and_rejects_tampered_or_wrong_fpr(self):
        with tempfile.TemporaryDirectory(prefix="stratacat-test-gpg-") as tmpdir:
            tmp = pathlib.Path(tmpdir)
            gnupg = tmp / "gnupg"
            gnupg.mkdir(mode=0o700)
            env = {**os.environ, "GNUPGHOME": str(gnupg), "LC_ALL": "C"}

            batch = (
                "%no-protection\n"
                "Key-Type: eddsa\n"
                "Key-Curve: ed25519\n"
                "Name-Real: Stratacat Test Signer\n"
                "Name-Email: test@stratacat.invalid\n"
                "Expire-Date: 1y\n"
                "%commit\n"
            )
            subprocess.run(
                ["gpg", "--batch", "--generate-key"],
                input=batch,
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            listed = subprocess.check_output(
                ["gpg", "--batch", "--with-colons", "--list-keys"],
                env=env,
                text=True,
            )
            fpr = next(
                row.split(":")[9].upper()
                for row in listed.splitlines()
                if row.startswith("fpr:")
            )
            pub_key = tmp / "pub.asc"
            pub_key.write_bytes(
                subprocess.check_output(["gpg", "--batch", "--armor", "--export", fpr], env=env)
            )

            sums = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  source/firefox-153.9.0esr.source.tar.xz\n"
            sums_file = tmp / "SHA256SUMS"
            asc_file = tmp / "SHA256SUMS.asc"
            sums_file.write_bytes(sums)
            subprocess.run(
                ["gpg", "--batch", "--armor", "--detach-sign", "-o", str(asc_file), str(sums_file)],
                env=env,
                check=True,
                capture_output=True,
            )
            asc = asc_file.read_bytes()

            res = lib.verify_mozilla_pgp_signature(sums, asc, pub_key, fpr)
            self.assertEqual(res["primary_fingerprint"], fpr)
            self.assertEqual(res["status"], "verified")

            # Tampered checksum must fail hard.
            tampered = sums.replace(b"aaaa", b"bbbb", 1)
            with self.assertRaises(RuntimeError):
                lib.verify_mozilla_pgp_signature(tampered, asc, pub_key, fpr)

            # Wrong pinned fingerprint must fail hard.
            wrong_fpr = "0" * 40
            with self.assertRaises(RuntimeError):
                lib.verify_mozilla_pgp_signature(sums, asc, pub_key, wrong_fpr)

    def test_mfsa_parser_and_numeric_sort(self):
        names = ["mfsa2026-99.yml", "mfsa2026-138.yml", "mfsa2026-100.yml", "mfsa2025-199.yml"]
        ordered = sorted(names, key=lib.mfsa_sort_key, reverse=True)
        self.assertEqual(ordered, ["mfsa2026-138.yml", "mfsa2026-100.yml", "mfsa2026-99.yml", "mfsa2025-199.yml"])

        sample = """
announced: December 08, 2026
impact: high
fixed_in:
- Firefox ESR 153.9
title: Security Vulnerabilities fixed in Firefox ESR 153.9
advisories:
  CVE-2026-147139:
    title: 'Privilege escalation in ML component'
    impact: critical
    reporter: Researcher
    bugs:
      - url: 2095086
      - url: https://bugzilla.mozilla.org/show_bug.cgi?id=2078992
  CVE-2026-147140:
    title: "Use-after-free in networking"
    impact: high
    bugs:
      - url: 2088888
"""
        parsed = lib.parse_mfsa_yaml(sample, filename="mfsa2026-138.yml")
        self.assertEqual(parsed["id"], "MFSA2026-138")
        self.assertEqual(parsed["fixed_in"], ["Firefox ESR 153.9"])
        self.assertEqual(len(parsed["advisories"]), 2)
        self.assertEqual(parsed["advisories"][0]["cve"], "CVE-2026-147139")
        self.assertEqual(parsed["advisories"][0]["impact"], "critical")
        self.assertEqual(parsed["advisories"][0]["bugs"], ["2095086", "2078992"])

    def test_upstream_lock_roundtrip_preserves_formatting(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            lock = pathlib.Path(tmpdir) / "upstream.lock"
            lock.write_text(
                '# comment\nUPSTREAM_VERSION=153.8.0esr\nUBLOCK_ORIGIN_VERSION="1.77.4"\n',
                encoding="utf-8",
            )
            lib.update_upstream_lock(
                lock,
                {"UPSTREAM_VERSION": "153.9.0esr", "UBLOCK_ORIGIN_VERSION": "1.78.0"},
            )
            text = lock.read_text(encoding="utf-8")
            self.assertIn("# comment\n", text)
            self.assertIn("UPSTREAM_VERSION=153.9.0esr\n", text)
            self.assertIn('UBLOCK_ORIGIN_VERSION="1.78.0"\n', text)

    def test_amo_download_validation(self):
        url, sha = lib.validate_amo_download(
            "https://addons.mozilla.org/firefox/downloads/file/5316374/ublock_origin-1.77.4.xpi",
            "sha256:" + ("a" * 64),
            ["addons.mozilla.org"],
        )
        self.assertEqual(sha, "a" * 64)
        self.assertTrue(url.endswith(".xpi"))

        for bad_url, bad_hash in [
            ("http://addons.mozilla.org/a.xpi", "sha256:" + ("a" * 64)),
            ("https://evil.example/a.xpi", "sha256:" + ("a" * 64)),
            ("https://addons.mozilla.org/a.zip", "sha256:" + ("a" * 64)),
            ("https://addons.mozilla.org/a.xpi", "sha256:not-hex"),
        ]:
            with self.assertRaises(ValueError):
                lib.validate_amo_download(bad_url, bad_hash, ["addons.mozilla.org"])

    def test_konform_denylist_filters_excluded_features(self):
        cfg = lib.load_sources_config(REPO_ROOT / "config/security-sources.toml")
        pats = cfg["konform_browser"]["ignore_patterns"]
        self.assertTrue(lib.matches_any_glob("pictureinpicture-fix.patch", pats))
        self.assertTrue(lib.matches_any_glob("sidebar-ui.patch", pats))
        self.assertTrue(lib.matches_any_glob("addon-install-and-update-limitations.patch", pats))
        self.assertTrue(lib.matches_any_glob("ml-only-local-chatbot.patch", pats))
        self.assertFalse(lib.matches_any_glob("bug2099999-necko-uaf-fix.patch", pats))

    def test_backport_pruning_and_dry_run_series(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = pathlib.Path(tmpdir)
            tree = tmp / "firefox"
            tree.mkdir()
            (tree / "a.txt").write_text("line1\nfixed-upstream\nline3\n", encoding="utf-8")
            (tree / "b.txt").write_text("alpha\nold-bug\ngamma\n", encoding="utf-8")

            patches_dir = tmp / "patches"
            (patches_dir / "backports").mkdir(parents=True)
            landed_patch = patches_dir / "backports/bug1001-already-landed.patch"
            landed_patch.write_text(
                "# Stratacat-Backport-Bug: 1001\n"
                "# Stratacat-Backport-Summary: Already in ESR\n"
                "diff --git a/a.txt b/a.txt\n"
                "--- a/a.txt\n"
                "+++ b/a.txt\n"
                "@@ -1,3 +1,3 @@\n"
                " line1\n"
                "-old-vuln\n"
                "+fixed-upstream\n"
                " line3\n",
                encoding="utf-8",
            )
            needed_patch = patches_dir / "backports/bug1002-still-needed.patch"
            needed_patch.write_text(
                "# Stratacat-Backport-Bug: 1002\n"
                "# Stratacat-Backport-Summary: Still needed\n"
                "diff --git a/b.txt b/b.txt\n"
                "--- a/b.txt\n"
                "+++ b/b.txt\n"
                "@@ -1,3 +1,3 @@\n"
                " alpha\n"
                "-old-bug\n"
                "+new-fix\n"
                " gamma\n",
                encoding="utf-8",
            )
            series = patches_dir / "series"
            series.write_text(
                "backports/bug1001-already-landed.patch\n"
                "backports/bug1002-still-needed.patch\n",
                encoding="utf-8",
            )

            pruned = lib.prune_landed_backports(tree, patches_dir, series, dry_run=False)
            self.assertEqual([p["patch"] for p in pruned], ["backports/bug1001-already-landed.patch"])
            self.assertFalse(landed_patch.exists())
            self.assertTrue(needed_patch.exists())
            self.assertEqual(lib.parse_series(series), ["backports/bug1002-still-needed.patch"])

            check = lib.dry_run_patch_series(tree, patches_dir, series)
            self.assertTrue(check["all_clean"])
            self.assertEqual(check["passed"], 1)

    def test_strip_non_production_hunks(self):
        raw = (
            "From deadbeef Mon Sep 17 00:00:00 2001\nSubject: Bug 123\n\n"
            "diff --git a/netwerk/base/Foo.cpp b/netwerk/base/Foo.cpp\n"
            "--- a/netwerk/base/Foo.cpp\n+++ b/netwerk/base/Foo.cpp\n@@ -1 +1 @@\n-a\n+b\n"
            "diff --git a/testing/web-platform/foo.html b/testing/web-platform/foo.html\n"
            "--- a/testing/web-platform/foo.html\n+++ b/testing/web-platform/foo.html\n@@ -1 +1 @@\n-x\n+y\n"
        )
        stripped = HARVESTER.strip_non_production_hunks(raw)
        self.assertIn("netwerk/base/Foo.cpp", stripped)
        self.assertNotIn("testing/web-platform", stripped)

    def test_tracked_backport_bugs_reads_repo_series(self):
        bugs = lib.collect_tracked_backport_bugs(REPO_ROOT / "patches", REPO_ROOT / "patches/series")
        self.assertIn("2045809", bugs)
        self.assertIn("2076423", bugs)
        self.assertIn("2081937", bugs)

    def test_harvester_handles_missing_new_year_mfsa_directory_and_spans_year_boundary(self):
        import urllib.error
        from unittest import mock

        cfg = lib.load_sources_config(REPO_ROOT / "config/security-sources.toml")
        fake_now = mock.MagicMock()
        fake_now.year = 2027

        esr_yml = """
announced: December 08, 2026
impact: high
fixed_in:
- Firefox ESR 153.9
title: Security Vulnerabilities fixed in Firefox ESR 153.9
advisories:
  CVE-2026-999001:
    title: Already fixed in ESR
    impact: high
    bugs:
      - url: 1111111
"""
        rapid_yml = """
announced: December 18, 2026
impact: high
fixed_in:
- Firefox 162.0.2
title: Security Vulnerabilities fixed in Firefox 162.0.2
advisories:
  CVE-2026-999001:
    title: Already fixed in ESR
    impact: high
    bugs:
      - url: 1111111
  CVE-2026-999002:
    title: Unfixed rapid-release bug
    impact: high
    bugs:
      - url: 2222222
"""

        def fake_get_json(url):
            if "/announce/2027" in url:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            if "/announce/2026" in url:
                return [{"name": "mfsa2026-140.yml"}, {"name": "mfsa2026-138.yml"}]
            if "bugzilla.mozilla.org" in url:
                raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, None)
            raise AssertionError(f"Unexpected JSON URL: {url}")

        def fake_get_text(url):
            if url.endswith("/announce/2026/mfsa2026-138.yml"):
                return esr_yml
            if url.endswith("/announce/2026/mfsa2026-140.yml"):
                return rapid_yml
            raise AssertionError(f"Unexpected text URL: {url}")

        with (
            mock.patch.object(HARVESTER, "http_get_json", side_effect=fake_get_json),
            mock.patch.object(HARVESTER, "http_get_text", side_effect=fake_get_text),
            mock.patch.object(HARVESTER.datetime, "datetime") as mock_dt,
        ):
            mock_dt.now.return_value = fake_now
            gaps = HARVESTER.harvest_mozilla_rapid_release_gaps(
                cfg, "153.9.0esr", tracked_bugs=set(), triaged_bugs=set(), patched_tree=None
            )

        self.assertEqual([g["cve"] for g in gaps], ["CVE-2026-999002"])
        self.assertEqual(gaps[0]["bug_id"], "2222222")

    def test_konform_watch_subdirs_tracks_future_rapid_release_dirs(self):
        from unittest import mock

        cfg = lib.load_sources_config(REPO_ROOT / "config/security-sources.toml")

        def fake_get_json(url):
            if url.endswith("/releases?limit=3"):
                return [{"tag_name": "153.9.0.102", "published_at": "2027-01-01T00:00:00Z", "html_url": "https://example.invalid/rel"}]
            if "/contents/patches/moz-backports?" in url:
                return [
                    {"type": "dir", "name": "esr153.10-next", "path": "patches/moz-backports/esr153.10-next"},
                    {"type": "dir", "name": "r160", "path": "patches/moz-backports/r160"},
                    {"type": "dir", "name": "r163", "path": "patches/moz-backports/r163"},
                    {"type": "dir", "name": "r164", "path": "patches/moz-backports/r164"},
                    {"type": "dir", "name": "r165", "path": "patches/moz-backports/r165"},
                ]
            if "/contents/patches/moz-backports/r165?" in url:
                return [{"name": "bug3333333-new-fix.patch", "path": "patches/moz-backports/r165/bug3333333-new-fix.patch", "html_url": "https://example.invalid/p"}]
            if "/contents/patches/moz-backports/" in url:
                return []
            raise AssertionError(f"Unexpected URL: {url}")

        with mock.patch.object(HARVESTER, "http_get_json", side_effect=fake_get_json):
            res = HARVESTER.harvest_konform(cfg, {"konform_last_release": "153.9.0.101"}, tracked_bugs=set())

        self.assertEqual([s["bugs"] for s in res["new_backport_signals"]], ["3333333"])

    def test_release_signal_skips_prereleases_and_drafts(self):
        from unittest import mock

        payload = [
            {"tag_name": "17.0a2", "prerelease": True, "draft": False, "html_url": "https://example.invalid/17.0a2"},
            {"tag_name": "16.0.3", "prerelease": False, "draft": False, "html_url": "https://example.invalid/16.0.3"},
        ]
        with mock.patch.object(HARVESTER, "http_get_json", return_value=payload):
            res = HARVESTER.harvest_release_signal("Mullvad Browser", "https://api.github.com/repos/mullvad/mullvad-browser/releases?per_page=10", "16.0.3")
        self.assertEqual(res["latest_release"], "16.0.3")
        self.assertFalse(res["has_update"])


if __name__ == "__main__":
    unittest.main()
