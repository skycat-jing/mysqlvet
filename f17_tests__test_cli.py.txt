import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from mysqlvet.cli import main

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")
CNF = os.path.join(EXAMPLES, "my.cnf")
SQL = os.path.join(EXAMPLES, "grants.sql")
CLEAN_CNF = os.path.join(EXAMPLES, "clean_my.cnf")
CLEAN_SQL = os.path.join(EXAMPLES, "clean_grants.sql")


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, text, name="my.cnf"):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_examples_exit_one(self):
        code, out, _ = self.run_cli([CNF, SQL])
        self.assertEqual(code, 1)
        self.assertIn("skip-grant-tables", out)
        self.assertIn("grant-all-privileges", out)

    def test_clean_examples_exit_zero(self):
        code, out, _ = self.run_cli([CLEAN_CNF, CLEAN_SQL])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([CNF, SQL, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_low(self):
        path = self.write("[mysqld]\nlog_bin_trust_function_creators = 1\n")
        code, _, _ = self.run_cli([path])
        self.assertEqual(code, 0)
        code, _, _ = self.run_cli([path, "--fail-on", "low"])
        self.assertEqual(code, 1)

    def test_json_output(self):
        code, out, _ = self.run_cli([CNF, SQL, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 2)
        self.assertGreater(payload["summary"]["high"], 0)
        self.assertTrue(any(f["rule"] == "bind-all" for f in payload["findings"]))

    def test_missing_file_exits_two(self):
        code, _, _ = self.run_cli(["/nonexistent/my.cnf"])
        self.assertEqual(code, 2)

    def test_directory_scan(self):
        path = self.write("GRANT ALL ON *.* TO 'root'@'%';\n", "grants.sql")
        code, out, _ = self.run_cli([os.path.dirname(path)])
        self.assertEqual(code, 1)
        self.assertIn("grant-root-remote", out)

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("skip-grant-tables", out)

    def test_source_is_in_output(self):
        _, out, _ = self.run_cli([SQL, "--fail-on", "never"])
        self.assertIn("grants.sql:", out)


if __name__ == "__main__":
    unittest.main()
