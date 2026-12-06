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

    def test_manifest_follows_spec_for_every_entry_kind(self):
        # SPEC §3.1 written out with `git ls-tree -r`: executable, symlink, submodule, nested and odd names.
        os.makedirs(os.path.join(self.repo, "a", "deep"))
        for name in ("a-b", "a/deep/c"):
            with open(os.path.join(self.repo, name), "w") as fh:
                fh.write(name)
        os.chmod(os.path.join(self.repo, "a-b"), 0o755)
        os.symlink("a.txt", os.path.join(self.repo, "link"))
        git(self.repo, "add", ".")
        git(self.repo, "update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",sub")
        blob = subprocess.run(["git", "-C", self.repo, "hash-object", "-w", "--stdin"], input=b"latin\n",
                              capture_output=True, check=True).stdout.strip()
        subprocess.run([b"git", b"-C", self.repo.encode(), b"update-index", b"--add", b"--cacheinfo",
                        b"100644," + blob + b",caf\xe9"], capture_output=True, check=True)  # not UTF-8
        git(self.repo, "commit", "-q", "-m", "kinds")
        entries = []
        listing = subprocess.run(["git", "-C", self.repo, "ls-tree", "-r", "-z", "--full-tree", "HEAD"],
                                 capture_output=True, check=True).stdout
        for record in (r for r in listing.split(b"\0") if r):
            meta, path = record.split(b"\t", 1)
            mode, kind, sha = meta.split(b" ")
            if kind == b"blob":
                content = subprocess.run(["git", "-C", self.repo, "cat-file", "blob", sha], capture_output=True).stdout
                entries.append((path, mode + b" blob " + hashlib.sha256(content).hexdigest().encode() + b" " + path))
            else:
                entries.append((path, mode + b" " + kind + b" sha1:" + sha + b" " + path))
        manifest = b"keyanchor-tree-v1\n" + b"".join(line + b"\n" for _, line in sorted(entries))
        self.assertEqual(len(entries), 7)
        self.assertEqual(tree_manifest(self.repo, "HEAD")[1:], (hashlib.sha256(manifest).hexdigest(), 7))

    def test_replacement_objects_do_not_change_the_manifest(self):
        _, digest, _ = tree_manifest(self.repo, "v1")
        blob = subprocess.run(["git", "-C", self.repo, "rev-parse", "v1:a.txt"], capture_output=True, check=True).stdout
        other = subprocess.run(["git", "-C", self.repo, "hash-object", "-w", "--stdin"], input=b"forged\n",
                               capture_output=True, check=True).stdout
        git(self.repo, "replace", blob.decode().strip(), other.decode().strip())
        self.assertEqual(tree_manifest(self.repo, "v1")[1], digest)

    def test_file_digest(self):
        digest, size = file_digest(os.path.join(self.repo, "a.txt"))
        self.assertEqual((digest, size), (hashlib.sha256(b"alpha\n").hexdigest(), 6))


if __name__ == "__main__":
    unittest.main()
