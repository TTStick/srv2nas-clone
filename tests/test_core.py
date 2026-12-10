import base64
import hashlib
import io
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import snapshots
import ssh_ops
from security import decrypt_secret, encrypt_secret
from utils import (
    APP_TIMEZONE,
    ValidationError,
    cron_for_schedule,
    describe_schedule,
    ensure_within,
    format_local,
    human_size,
    parse_excludes,
    parse_iso,
    previous_schedule_time,
    source_label,
    validate_bwlimit,
    validate_days,
    validate_host,
    validate_http_url,
    validate_job_name,
    validate_local_subdir,
    validate_remote_path,
    validate_schedule,
    validate_server_name,
    validate_username,
)


class ValidationTests(unittest.TestCase):
    def test_remote_path_accepts_unicode_and_spaces(self):
        self.assertEqual(validate_remote_path("/srv/游戏 data/"), "/srv/游戏 data")

    def test_remote_path_rejects_unsafe_values(self):
        for value in ("/", "relative/path", "/srv/game\nrm -rf /", ""):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    validate_remote_path(value)

    def test_local_subdir_rejects_traversal(self):
        self.assertEqual(validate_local_subdir("game/中文"), "game/中文")
        for value in ("../etc", "/absolute", "a/../b", ""):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    validate_local_subdir(value)

    def test_host_and_username(self):
        self.assertEqual(validate_host("203.0.113.10"), "203.0.113.10")
        self.assertEqual(validate_host("host.docker.internal"), "host.docker.internal")
        self.assertEqual(validate_host("::1"), "::1")
        self.assertEqual(validate_username("backup_user"), "backup_user")
        for bad_host in ("-oProxyCommand=bad", "*", "a,b", "[::1]", "evil#host", "a b"):
            with self.subTest(host=bad_host):
                with self.assertRaises(ValidationError):
                    validate_host(bad_host)
        for bad_user in ("root;reboot", "-oProxyCommand=bad", "-backup"):
            with self.subTest(user=bad_user):
                with self.assertRaises(ValidationError):
                    validate_username(bad_user)

    def test_names_reject_control_characters(self):
        with self.assertRaises(ValidationError):
            validate_server_name("server\nname")
        with self.assertRaises(ValidationError):
            validate_job_name("job\x00name")

    def test_schedule(self):
        kind, time_value, days = validate_schedule("weekly", "03:30", ["0", "2", "6", "2"])
        self.assertEqual((kind, time_value, days), ("weekly", "03:30", "0,2,6"))
        self.assertEqual(cron_for_schedule(kind, time_value, days), {"day_of_week": "mon,wed,sun", "hour": 3, "minute": 30})
        self.assertEqual(describe_schedule(kind, time_value, days), "每周一、周三、周日 03:30")
        with self.assertRaises(ValidationError):
            validate_schedule("weekly", "03:30", [])

    def test_source_labels_are_unique(self):
        used = set()
        self.assertEqual(source_label("/srv/site", used), "site")
        self.assertEqual(source_label("/srv/site/", used), "site-2")
        self.assertEqual(source_label("/srv/游戏 服", used), "游戏_服")

    def test_sizes_and_dates(self):
        self.assertEqual(human_size(0), "0 B")
        self.assertIn("MB", human_size(5 * 1024 * 1024))
        parsed = parse_iso("2026-12-10T02:00:00+00:00")
        self.assertEqual(parsed.tzinfo, timezone.utc)
        self.assertEqual(format_local(parsed, "%Y-%m-%d"), "2026-12-10")

    def test_transfer_options(self):
        self.assertEqual(parse_excludes("cache/\n\n*.log"), ["cache/", "*.log"])
        self.assertEqual(validate_bwlimit("2048"), 2048)
        with self.assertRaises(ValidationError):
            validate_bwlimit("-1")
        self.assertEqual(validate_days("30", "天数", 1, 365), 30)
        self.assertEqual(validate_http_url("https://ntfy.sh/topic"), "https://ntfy.sh/topic")
        with self.assertRaises(ValidationError):
            validate_http_url("file:///etc/passwd", "通知地址")

    def test_previous_schedule_time(self):
        now = datetime(2026, 12, 10, 10, 20, tzinfo=APP_TIMEZONE)
        self.assertEqual(
            previous_schedule_time("daily", "03:30", "", now).strftime("%Y-%m-%d %H:%M"),
            "2026-12-10 03:30",
        )
        self.assertEqual(
            previous_schedule_time("weekly", "03:30", "0,2", now).strftime("%Y-%m-%d %H:%M"),
            "2026-12-09 03:30",  # Wednesday
        )
        before = datetime(2026, 12, 10, 2, 0, tzinfo=APP_TIMEZONE)
        self.assertEqual(
            previous_schedule_time("daily", "03:30", "", before).strftime("%Y-%m-%d %H:%M"),
            "2026-12-09 03:30",
        )

    def test_ensure_within(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "child").mkdir()
            self.assertEqual(ensure_within(root, root / "child"), (root / "child").resolve())
            with self.assertRaises(ValidationError):
                ensure_within(root, root.parent / "outside")


class RemoteCommandLimitTests(unittest.TestCase):
    def test_output_cap_and_timeout(self):
        original_args = ssh_ops._ssh_args
        original_env = ssh_ops._ssh_env
        try:
            ssh_ops._ssh_args = lambda server, command=None: ["/bin/sh", "-c", command]
            ssh_ops._ssh_env = lambda server: os.environ.copy()
            capped = ssh_ops.run_remote({}, "yes X", timeout=5)
            self.assertEqual(capped.returncode, 125)
            self.assertLessEqual(len(capped.stdout.encode("utf-8")), ssh_ops.MAX_REMOTE_OUTPUT + 8192)
            timed = ssh_ops.run_remote({}, "sleep 5", timeout=1)
            self.assertEqual(timed.returncode, 124)
            self.assertIn("超时", timed.stdout)
        finally:
            ssh_ops._ssh_args = original_args
            ssh_ops._ssh_env = original_env


class RsyncOptionTests(unittest.TestCase):
    def test_transfer_options_are_passed_to_rsync(self):
        captured = {}

        class FakeProcess:
            def __init__(self, args, **kwargs):
                captured["args"] = args
                self.stdout = io.StringIO("")
                self.returncode = 0

            def wait(self):
                return 0

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "dest"
            with patch.object(ssh_ops, "ensure_ssh_tools", lambda: None), \
                 patch.object(ssh_ops, "build_ssh_wrapper", lambda server: Path("/tmp/wrapper")), \
                 patch.object(ssh_ops, "_ssh_env", lambda server: {}), \
                 patch.object(ssh_ops.subprocess, "Popen", FakeProcess):
                code = ssh_ops.rsync_pull(
                    {"host": "example.com", "username": "backup"},
                    "/srv/game",
                    destination,
                    None,
                    True,
                    lambda message: None,
                    excludes=["cache/", "*.log"],
                    bwlimit_kb=2048,
                    compress=True,
                )
        self.assertEqual(code, 0)
        args = captured["args"]
        self.assertIn("-z", args)
        self.assertIn("--bwlimit=2048", args)
        self.assertIn("--exclude=cache/", args)
        self.assertIn("--exclude=*.log", args)
        self.assertTrue(args[-2].endswith(":/srv/game/"))


class SnapshotTests(unittest.TestCase):
    def test_browse_download_and_symlink_guards(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            job_dir = root / "job"
            snapshot = job_dir / "20261210-120000"
            (snapshot / "game").mkdir(parents=True)
            (snapshot / "game" / "hello.txt").write_text("hello", encoding="utf-8")
            outside = root / "outside.txt"
            outside.write_text("outside", encoding="utf-8")
            (snapshot / "game" / "outside-link").symlink_to(outside)
            (job_dir / ".20261210-130000-r1.partial").mkdir()
            job = {"local_subdir": "job"}
            with patch.object(snapshots, "BACKUP_ROOT", root):
                self.assertEqual([item["name"] for item in snapshots.list_snapshots(job)], ["20261210-120000"])
                self.assertEqual(len(snapshots.list_partials(job)), 1)
                tree = snapshots.browse(job, "20261210-120000", "game")
                self.assertEqual({entry["name"] for entry in tree["entries"]}, {"hello.txt", "outside-link"})
                resolved = snapshots.resolve_file(job, "20261210-120000", "game/hello.txt")
                self.assertEqual(resolved.read_text(encoding="utf-8"), "hello")
                self.assertIsNone(snapshots.resolve_file(job, "20261210-120000", "game/outside-link"))
                with self.assertRaises(ValidationError):
                    snapshots.browse(job, "20261210-120000", "../")
                with self.assertRaises(ValidationError):
                    snapshots.resolve_file(job, "20261210-120000", "../../outside.txt")
                for index in range(3):
                    (snapshot / "game" / f"extra-{index}.txt").write_text("x", encoding="utf-8")
                with patch.object(snapshots, "MAX_BROWSE_ENTRIES", 2):
                    limited = snapshots.browse(job, "20261210-120000", "game")
                self.assertTrue(limited["truncated"])
                self.assertEqual(len(limited["entries"]), 2)
                snapshots.delete_snapshot(job, "20261210-120000")
                self.assertFalse(snapshot.exists())
                self.assertTrue(outside.exists())


class SecurityAndFingerprintTests(unittest.TestCase):
    def test_round_trip_encryption(self):
        token = encrypt_secret("p@ssword-中文")
        self.assertIsNotNone(token)
        self.assertEqual(decrypt_secret(token), "p@ssword-中文")

    def test_openssh_fingerprint(self):
        raw = b"unit-test-key"
        key = base64.b64encode(raw).decode("ascii")
        expected = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
        self.assertEqual(ssh_ops._fingerprint(key), expected)

    def test_known_hosts_token(self):
        self.assertEqual(ssh_ops.host_token("example.com", 22), "example.com")
        self.assertEqual(ssh_ops.host_token("example.com", 2222), "[example.com]:2222")

    def test_host_ssh_agent_is_removed(self):
        with patch.dict(os.environ, {"SSH_AUTH_SOCK": "/tmp/host-agent.sock", "SSH_AGENT_PID": "123"}, clear=False):
            env = ssh_ops._ssh_env({"auth_type": "key"})
        self.assertNotIn("SSH_AUTH_SOCK", env)
        self.assertNotIn("SSH_AGENT_PID", env)
        self.assertNotIn("SSH_ASKPASS", env)

    def test_key_file_must_stay_inside_key_dir(self):
        with tempfile.TemporaryDirectory() as directory:
            key_dir = Path(directory) / "keys"
            key_dir.mkdir()
            key_file = key_dir / "server_1_ed25519"
            key_file.write_text("private", encoding="utf-8")
            key_file.chmod(0o600)
            outside = Path(directory) / "outside"
            outside.write_text("host-key", encoding="utf-8")
            (key_dir / "link").symlink_to(outside)
            original = ssh_ops.KEY_DIR
            try:
                ssh_ops.KEY_DIR = key_dir
                info = ssh_ops.key_file_info({"private_key_file": "server_1_ed25519"})
                self.assertTrue(info["present"])
                self.assertTrue(info["private"])
                self.assertEqual(info["mode"], "0600")
                self.assertFalse(ssh_ops.key_file_info({"private_key_file": "link"})["present"])
            finally:
                ssh_ops.KEY_DIR = original

    def test_ssh_wrapper_is_container_only(self):
        import json
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key_dir = root / "keys"
            known_dir = root / "known_hosts"
            tmp_dir = root / "tmp"
            home_dir = root / "home"
            for path in (key_dir, known_dir, tmp_dir, home_dir):
                path.mkdir()
            key_file = key_dir / "server_1_ed25519"
            key_file.write_text("dummy-private-key", encoding="utf-8")
            key_file.chmod(0o600)
            host_keys = json.dumps([
                {"type": "ssh-ed25519", "key": "AAAA", "fingerprint": "SHA256:test"}
            ])
            server = {
                "id": 1,
                "host": "example.com",
                "port": 2222,
                "username": "backup",
                "auth_type": "key",
                "private_key_file": key_file.name,
                "host_keys": host_keys,
            }
            with patch.object(ssh_ops, "KEY_DIR", key_dir), \
                 patch.object(ssh_ops, "KNOWN_HOSTS_DIR", known_dir), \
                 patch.object(ssh_ops, "TMP_DIR", tmp_dir), \
                 patch.object(ssh_ops, "HOME_DIR", home_dir):
                wrapper = ssh_ops.build_ssh_wrapper(server)
                body = wrapper.read_text(encoding="utf-8")
                known_hosts = (known_dir / "server_1.known_hosts").read_text(encoding="utf-8")
            self.assertIn("-F /dev/null", body)
            self.assertIn("IdentityAgent=none", body)
            self.assertIn("IdentitiesOnly=yes", body)
            self.assertIn(f"IdentityFile={key_file}", body)
            self.assertNotIn("~/.ssh", body)
            self.assertIn("[example.com]:2222", known_hosts)


if __name__ == "__main__":
    unittest.main()
