import os
import subprocess
import sys
import unittest


class CitedSourceTests(unittest.TestCase):
    def test_every_cited_result_path_is_in_the_repo(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        result = subprocess.run([sys.executable, os.path.join(root, "scripts", "check_cited_sources.py")],
                                cwd=root, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
