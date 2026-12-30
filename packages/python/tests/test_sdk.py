import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from windows_setup_doctor import load_report, parse_report, scan

REPORT = {
    "schemaVersion": 1,
    "workspace": "fixture",
    "platform": "windows",
    "findings": [{"code": "NODE", "title": "Different Node", "severity": "warning", "fix": "", "detail": "fixture"}],
}

class AdapterTests(unittest.TestCase):
    def test_schema(self):
        self.assertEqual(parse_report(json.dumps(REPORT)), REPORT)
        self.assertEqual(parse_report(("\ufeff" + json.dumps(REPORT)).encode()), REPORT)
        with self.assertRaises(ValueError):
            parse_report(json.dumps(REPORT | {"schemaVersion": True}))
        with self.assertRaises(ValueError):
            parse_report(json.dumps(REPORT | {"findings": [{"code": "missing"}]}))

    def test_saved_report_and_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "saved report.json"
            file.write_text(json.dumps(REPORT))
            self.assertEqual(load_report(file), REPORT)
            run = subprocess.run([sys.executable, "-m", "windows_setup_doctor", "read", str(file)], capture_output=True, check=True)
            self.assertEqual(json.loads(run.stdout), REPORT)
            file.write_bytes(b"x" * (4 * 1024 * 1024 + 1))
            with self.assertRaisesRegex(ValueError, "4 MiB"):
                load_report(file)

    def test_text_report_and_json_default(self):
        report = REPORT | {
            "findings": [
                {
                    "code": "NODE",
                    "severity": "warn\x1b[31m",
                    "title": "Node\r\nversion",
                    "detail": "Look\x00here\x7f\x9b\ud800",
                    "fix": "Try\x07this",
                },
                REPORT["findings"][0],
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "report.json"
            file.write_text(json.dumps(report))
            cmd = [sys.executable, "-m", "windows_setup_doctor", "read", str(file)]
            default = subprocess.run(cmd, capture_output=True, check=True)
            self.assertEqual(json.loads(default.stdout), report)
            run = subprocess.run(cmd + ["--text"], capture_output=True, check=True)
            self.assertEqual(
                run.stdout.decode().splitlines(),
                [
                    "[warn [31m] Node  version: Look here   ",
                    "  Suggested fix: Try this",
                    "[warning] Different Node: fixture",
                ],
            )
            self.assertEqual(run.stderr, b"")

    def test_text_empty_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "report.json"
            file.write_text(json.dumps(REPORT | {"findings": []}))
            run = subprocess.run(
                [sys.executable, "-m", "windows_setup_doctor", "read", str(file), "--text"],
                capture_output=True,
                check=True,
            )
            self.assertEqual(run.stdout.decode().strip(), "No findings in the checks that ran.")

    @unittest.skipIf(sys.platform == "win32", "Test fixture is a POSIX launcher; Windows needs a native fixture")
    def test_native_adapter(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "trusted fixture"
            workspace = Path(directory) / "a folder & more"
            file.write_text(
                "#!/bin/sh\ntest \"$1\" = scan && test \"$2\" = --workspace && "
                f"test \"$3\" = '{workspace}' && test \"$4\" = --format && test \"$5\" = json || exit 12\n"
                f"printf '%s' '{json.dumps(REPORT)}'\n"
            )
            file.chmod(0o700)
            self.assertEqual(scan(workspace, executable=file), REPORT)
            command = [
                sys.executable, "-m", "windows_setup_doctor", "scan",
                "--workspace", str(workspace), "--exe", str(file),
            ]
            default = subprocess.run(command, capture_output=True, check=True)
            self.assertEqual(json.loads(default.stdout), REPORT)
            text = subprocess.run(command + ["--text"], capture_output=True, check=True)
            self.assertEqual(text.stdout.decode().strip(), "[warning] Different Node: fixture")
            file.write_text(
                "#!/bin/sh\ntest \"$6\" = --redact || exit 13\n"
                f"printf '%s' '{json.dumps(REPORT)}'\n"
            )
            redacted = subprocess.run(command + ["--text", "--redact"], capture_output=True, check=True)
            self.assertEqual(redacted.stdout.decode().strip(), "[warning] Different Node: fixture")
            with self.assertRaisesRegex(ValueError, "absolute"):
                scan(workspace, executable=file, editor_python="unsafe-relative")
            with self.assertRaisesRegex(ValueError, "Timeout"):
                scan(workspace, executable=file, timeout=0)

    def test_rejects_relative_executable(self):
        with self.assertRaisesRegex(ValueError, "absolute"):
            scan(executable="unsafe-relative")


if __name__ == "__main__":
    unittest.main()
