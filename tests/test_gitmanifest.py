import hashlib
import os
import subprocess
import tempfile
import unittest

from keyanchor.gitmanifest import GitError, file_digest, tree_manifest


def git(repo, *args):
    subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@t", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull})


class TreeManifestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        git(self.repo, "init", "-q")
        os.makedirs(os.path.join(self.repo, "dir with space"))
        for name, content in (("a.txt", b"alpha\n"), ("dir with space/b.bin", bytes(range(256)))):
            with open(os.path.join(self.repo, name), "wb") as fh:
                fh.write(content)
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-q", "-m", "one")
        git(self.repo, "tag", "v1")

    def tearDown(self):
        self.tmp.cleanup()

    def test_stable_and_content_sensitive(self):
        commit, digest, count = tree_manifest(self.repo, "v1")
        self.assertEqual(count, 2)
        self.assertEqual(tree_manifest(self.repo, commit)[1], digest)
        with open(os.path.join(self.repo, "a.txt"), "wb") as fh:
            fh.write(b"alpha changed\n")
        git(self.repo, "commit", "-q", "-am", "two")
        self.assertNotEqual(tree_manifest(self.repo, "HEAD")[1], digest)
        self.assertEqual(tree_manifest(self.repo, "v1")[1], digest)

    def test_unknown_ref(self):
        with self.assertRaises(GitError):
            tree_manifest(self.repo, "nope")

    def test_file_digest(self):
        digest, size = file_digest(os.path.join(self.repo, "a.txt"))
        self.assertEqual((digest, size), (hashlib.sha256(b"alpha\n").hexdigest(), 6))


if __name__ == "__main__":
    unittest.main()
