"""Whole-history countersignatures (SPEC §3.2): temporary git repos, a stand-in report, no network."""
import os
import subprocess
import tempfile
import unittest

from keyanchor import history, ots
from keyanchor.gitmanifest import GitError
from keyanchor.store import Loaded
from keyanchor.verify import Report, StatementResult

DATE = 1_700_000_000


def git(repo, *args, date=DATE):
    stamp = f"@{date} +0100"
    return subprocess.run(
        ["git", "-C", repo, *args], check=True, capture_output=True,
        env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
             "GIT_COMMITTER_EMAIL": "t@t", "GIT_AUTHOR_DATE": stamp, "GIT_COMMITTER_DATE": stamp,
             "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}).stdout.decode().strip()


def write(repo, name, content):
    with open(os.path.join(repo, name), "w") as fh:
        fh.write(content)


def build(repo, message1="one", b_content="beta\n", date2=DATE + 100, swap_merge=False, object_format=None):
    """c1 - c2 - m - c4 on main, with c3 on a side branch from c1 merged into m. Tags name every commit."""
    os.makedirs(repo)
    git(repo, "init", "-q", "-b", "main", *([f"--object-format={object_format}"] if object_format else []))
    write(repo, "a.txt", "alpha\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", message1)
    git(repo, "tag", "c1")
    write(repo, "b.txt", b_content)
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "two", date=date2)
    git(repo, "tag", "c2")
    git(repo, "checkout", "-q", "-b", "side", "c1")
    write(repo, "c.txt", "gamma\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "three", date=DATE + 200)
    git(repo, "tag", "c3")
    if swap_merge:  # the same merge, parents in the other order
        git(repo, "merge", "-q", "--no-ff", "-m", "merge", "main", date=DATE + 300)
        git(repo, "checkout", "-q", "-B", "main")
    else:
        git(repo, "checkout", "-q", "main")
        git(repo, "merge", "-q", "--no-ff", "-m", "merge", "side", date=DATE + 300)
    git(repo, "tag", "m")
    write(repo, "d.txt", "delta\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "four", date=DATE + 400)
    git(repo, "tag", "c4")
    return repo


def report(entries, status="verified"):
    """A store with one countersignature carrying these items, with the given verdict."""
    address = "ab" * 32
    result = StatementResult(address, "countersign", anchor=ots.AnchorResult("anchored", height=950_000))
    loaded = Loaded(address, b"", {"type": "countersign", "items": entries})
    return Report({address: result}, [], {address: status}, status, {address: loaded})


class HistoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = build(os.path.join(self.tmp.name, "signed"))
        self.item = history.item(history.walk(self.repo, "main"))

    def check(self, repo, ref="main", entries=None):
        (subject,) = history.check(report(entries or [self.item]), [ref], repo)
        return subject

    def test_item_covers_every_commit_once(self):
        self.assertEqual((self.item["kind"], self.item["ref"], self.item["commits"]), ("git-history", "main", 5))
        self.assertEqual(self.item["commit"], git(self.repo, "rev-parse", "main"))
        self.assertEqual(len(self.item["leaves"]), 5 * history.PREFIX)
        self.assertEqual(self.item["history_sha256"], history.walk(self.repo, "c4").leaves[self.item["commit"]])

    def test_same_history_is_verified(self):
        clone = os.path.join(self.tmp.name, "clone")
        git(self.tmp.name, "clone", "-q", "--no-local", self.repo, clone)
        subject = self.check(clone, "origin/main")
        self.assertEqual(subject.status, "verified", subject.notes)
        self.assertIn("5 commits", subject.label)
        self.assertEqual(self.check(clone, "origin/main", [self.item, {"kind": "git-history"}]).status, "verified")

    def test_leaves_never_rest_on_git_ids(self):
        # A SHA-256 repository with the same content has other git ids for every object, but the same history.
        try:
            other = build(os.path.join(self.tmp.name, "sha256"), object_format="sha256")
        except subprocess.CalledProcessError:
            self.skipTest("git without SHA-256 repositories")
        walked = history.walk(other, "main")
        self.assertEqual(len(walked.commit), 64)
        self.assertEqual(history.item(walked)["history_sha256"], self.item["history_sha256"])

    def test_new_commits_on_top_keep_the_signed_part_verified(self):
        write(self.repo, "e.txt", "epsilon\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-q", "-m", "five")
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "six")
        subject = self.check(self.repo)
        self.assertEqual(subject.status, "verified")
        self.assertIn("2 newer commits on top are not countersigned yet", subject.notes)

    def test_rewritten_history_is_refuted_naming_the_first_changed_commit(self):
        cases = {"amended old message": ({"message1": "one, reworded"}, "c1"),
                 "changed old file": ({"b_content": "beta changed\n"}, "c2"),
                 "changed author date": ({"date2": DATE + 101}, "c2"),
                 "reordered merge parents": ({"swap_merge": True}, "m")}
        for index, (name, (change, first)) in enumerate(cases.items()):
            with self.subTest(name):
                repo = build(os.path.join(self.tmp.name, f"changed{index}"), **change)
                subject = self.check(repo)
                self.assertEqual(subject.status, "refuted")
                changed = git(repo, "rev-parse", first)
                self.assertTrue(any(note.startswith(f"first changed commit: {changed[:12]} from 2023-11-")
                                    for note in subject.notes), subject.notes)

    def test_first_changed_commit_reports_how_much_differs(self):
        repo = build(os.path.join(self.tmp.name, "reworded"), message1="one, reworded")
        notes = self.check(repo).notes
        self.assertIn(f'first changed commit: {git(repo, "rev-parse", "c1")[:12]} from 2023-11-14 "one, reworded"', notes)
        self.assertIn("5 of 5 commits differ from the countersigned main", notes)

    def test_a_ref_older_than_the_signed_tip_is_not_covered(self):
        subject = self.check(self.repo, "c2")
        self.assertEqual(subject.status, "refuted")
        self.assertIn("c2 is older than the countersigned main: 3 countersigned commits are not here", subject.notes)

    def test_status_follows_the_countersignature(self):
        (subject,) = history.check(report([self.item], status="pending"), ["main"], self.repo)
        self.assertEqual(subject.status, "pending")

    def test_shallow_clone_is_refused(self):
        shallow = os.path.join(self.tmp.name, "shallow")
        git(self.tmp.name, "clone", "-q", "--depth", "1", "file://" + self.repo, shallow)
        with self.assertRaisesRegex(GitError, "shallow clone"):
            history.walk(shallow, "HEAD")
        subject = self.check(shallow, "HEAD")
        self.assertEqual(subject.status, "unverifiable")
        self.assertIn("git fetch --unshallow", subject.notes[0])

    def test_empty_repository_and_unknown_ref(self):
        empty = os.path.join(self.tmp.name, "empty")
        os.makedirs(empty)
        git(empty, "init", "-q")
        for repo, ref in ((empty, "HEAD"), (self.repo, "nope"), (self.repo, "--all")):
            with self.subTest(ref), self.assertRaisesRegex(GitError, "names no commit"):
                history.walk(repo, ref)

    def test_malformed_items_are_refuted_not_a_crash(self):
        bad = [{"kind": "git-history", "history_sha256": ["x"], "leaves": 5},
               {"kind": "git-history", "history_sha256": {}, "leaves": "abc"},
               {"kind": "git-history", "leaves": ["a"] * 12}]
        subject = self.check(self.repo, entries=bad)
        self.assertEqual(subject.status, "refuted")
        self.assertEqual(subject.notes, ["no countersignature in this store covers this exact content"])

    def test_replacement_refs_do_not_change_the_history(self):
        git(self.repo, "replace", "-f", git(self.repo, "rev-parse", "c1"), git(self.repo, "rev-parse", "c3"))
        self.assertEqual(history.item(history.walk(self.repo, "main"))["history_sha256"], self.item["history_sha256"])


class CommitLeafTest(unittest.TestCase):
    RAW = (b"tree " + b"1" * 40 + b"\nparent " + b"2" * 40 + b"\nparent " + b"3" * 40 +
           b"\nauthor t <t@t> 1700000000 +0100\ncommitter t <t@t> 1700000000 +0100\nencoding ISO-8859-1\n"
           b"gpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lH\n -----END SSH SIGNATURE-----\n\ncaf\xe9\n")

    def test_every_header_and_the_message_are_covered(self):
        tree, parents, headers, message = history.parse_commit(self.RAW)
        self.assertEqual((tree, parents), (b"1" * 40, [b"2" * 40, b"3" * 40]))
        self.assertEqual([name for name, _ in headers], [b"author", b"committer", b"encoding", b"gpgsig"])
        self.assertEqual(headers[3][1], b"-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----")
        self.assertEqual(message, b"caf\xe9\n")  # not UTF-8: hashed as base64, never a crash
        leaf = history.commit_leaf("aa" * 32, ["bb" * 32], headers, message)
        variants = [history.commit_leaf("ac" * 32, ["bb" * 32], headers, message),
                    history.commit_leaf("aa" * 32, ["bc" * 32], headers, message),
                    history.commit_leaf("aa" * 32, ["bb" * 32], headers[:3], message),
                    history.commit_leaf("aa" * 32, ["bb" * 32], headers, b"cafe\n"),
                    history.commit_leaf("aa" * 32, ["bb" * 32], headers, "caf\xe9\n".encode())]
        self.assertEqual(len({leaf, *variants}), 6)

    def test_parent_lines_must_follow_the_tree_line(self):
        # git shows only parents right after `tree`; one further down would be hashed but hidden from git log
        t = b"tree " + b"1" * 40
        pa, pb = b"parent " + b"a" * 40, b"parent " + b"b" * 40
        who = b"author t <t@t> 1 +0000\ncommitter t <t@t> 1 +0000"
        self.assertEqual(len(history.parse_commit(b"\n".join([t, pa, pb, who]) + b"\n\nmsg\n")[1]), 2)
        for raw in ([t, pa, who, pb], [pa, t, who], [t, who, pa]):
            with self.assertRaises(GitError):
                history.parse_commit(b"\n".join(raw) + b"\n\nmsg\n")

    def test_a_commit_needs_exactly_one_tree(self):
        with self.assertRaises(GitError):
            history.parse_commit(b"author t <t@t> 1 +0000\n\nmsg\n")
        with self.assertRaises(GitError):
            history.parse_commit(b"tree a\ntree b\n\nmsg\n")


if __name__ == "__main__":
    unittest.main()
