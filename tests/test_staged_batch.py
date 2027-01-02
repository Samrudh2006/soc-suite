#!/usr/bin/env python3
"""The staging sweep asks git once, not once per file, and still names a path it could not hash.

Measured 2027-01-02 on sakshi: the bare sweep over 299 tracked files took 2,410 ms and spent it in
599 git processes, two per file - `git ls-files -s -- <path>` and `git hash-object <path>`. The same
two questions asked of the whole tree at once cost 5 ms and 146 ms. The per-file loop was not doing
anything the batch calls cannot, so the sweep now reads the index in one call and hashes every path
in one call.

Two properties are worth a test rather than a timing, because a timing test fails on a busy box and
passes when the code is wrong:

  * one hash-object call for N files, not N. Counting invocations is the property the speed comes
    from, and it is exact.
  * a batch that cannot express a path falls back to hashing paths one at a time, and says so. The
    input format is one path per line, so a path containing a newline cannot go through it. A path
    the sweep quietly skipped would be the exact defect this guard exists to catch.

The fallback case builds a file whose name holds a newline. git stores such a name, so the batch
returns fewer hashes than paths and the guard must notice and still reach the same verdict.
"""
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_staged.py")


def run(cwd, *args):
    return subprocess.run(["git", "-C", cwd] + list(args), capture_output=True,
                          encoding="utf-8", errors="replace")


class BatchedSweep(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        run(self.repo, "init", "-q", ".")
        run(self.repo, "config", "user.name", "Venkata Satya Samrudh Dwivedula")
        run(self.repo, "config", "user.email", "samrudhdwivedula12@gmail.com")
        for name in ("a.txt", "b.txt", "c.txt", "d.txt", "e.txt"):
            self.write(name, "one\n")
        run(self.repo, "add", "-A")
        run(self.repo, "commit", "-qm", "init")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = os.path.join(self.repo, name)
        os.makedirs(os.path.dirname(path), exist_ok=True) if os.path.dirname(path) else None
        with open(path, "w") as handle:
            handle.write(text)

    def guard(self, *args):
        return subprocess.run([sys.executable, SCRIPT, "--root", self.repo] + list(args),
                              capture_output=True, encoding="utf-8", errors="replace")

    def test_one_hash_object_call_for_the_whole_tree(self):
        """Counting invocations, not seconds: this is the property the speed comes from."""
        probe = os.path.join(self.repo, "probe.py")
        with open(probe, "w") as handle:
            handle.write(
                "import collections, subprocess, sys\n"
                "sys.path.insert(0, %r)\n"
                "import check_staged\n"
                "calls = collections.Counter()\n"
                "real = subprocess.run\n"
                "def counting(*a, **k):\n"
                "    argv = a[0] if a else k.get('args')\n"
                "    if isinstance(argv, list) and 'hash-object' in argv:\n"
                "        calls['stdin-paths' if '--stdin-paths' in argv else 'per-path'] += 1\n"
                "    return real(*a, **k)\n"
                "check_staged.subprocess.run = counting\n"
                "code = check_staged.main(['--root', %r])\n"
                "print(code, dict(calls))\n"
                % (os.path.join(ROOT, "scripts"), self.repo))
        out = subprocess.run([sys.executable, probe], capture_output=True, encoding="utf-8",
                             errors="replace")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        last = out.stdout.strip().splitlines()[-1]
        self.assertIn("'stdin-paths': 1", last, last)
        self.assertNotIn("'per-path'", last, last)

    @unittest.skipIf(os.name == "nt",
                     "Windows cannot create a file whose name holds a newline (open() answers "
                     "Errno 22), so the --stdin-paths fallback has no input to exercise on that "
                     "platform. The fallback itself is unchanged by this skip; what is lost here is "
                     "the proof of it on Windows, and that is stated rather than passed over.")
    def test_a_path_the_batch_cannot_carry_falls_back_and_is_still_checked(self):
        # git stores a name with a newline in it; --stdin-paths reads one path per line, so the
        # batch cannot express it. The guard must fall back rather than skip the path.
        awkward = os.path.join(self.repo, "odd\nname.txt")
        with open(awkward, "w") as handle:
            handle.write("one\n")
        run(self.repo, "add", "-A")
        run(self.repo, "commit", "-qm", "awkward")
        result = self.guard()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("note  the batched hash-object was not usable", result.stdout)
        # And the fallback still sees an edit to that file: a silent skip would pass here.
        with open(awkward, "w") as handle:
            handle.write("two\n")
        result = self.guard()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("odd", result.stderr)


if __name__ == "__main__":
    unittest.main()
