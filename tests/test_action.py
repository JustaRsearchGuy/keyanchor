"""action.yml must stay listable in the GitHub Marketplace, which reads it from each release tag."""
import os
import re
import unittest

ACTION = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "action.yml")


class ActionMetadataTest(unittest.TestCase):
    def test_marketplace_accepts_the_metadata(self):
        with open(ACTION, encoding="utf-8") as fh:
            text = fh.read()
        top = dict(re.findall(r'^(name|description):\s*"?(.*?)"?\s*$', text, re.M))
        self.assertTrue(top.get("name"))
        self.assertLess(len(top.get("description", "")), 125)  # the Marketplace rejects longer ones
        self.assertRegex(text, r"(?m)^branding:\n  icon: \S+\n  color: \S+$")

    def test_auto_commit_is_an_opt_in_input_passed_to_the_upgrade_step(self):
        with open(ACTION, encoding="utf-8") as fh:
            text = fh.read()
        self.assertRegex(text, r'(?m)^  auto-commit:\n    description: .*contents: write.*\n    default: "false"$')
        upgrade = text[text.index("    - name: Upgrade"):]
        self.assertIn("        KA_AUTO_COMMIT: ${{ inputs.auto-commit }}\n", upgrade)
        self.assertIn("steps.upgrade.outputs.commit", text)

    def test_the_action_ships_no_symlinks(self):
        # Forgejo's runner copies the Action's files twice in host mode and fails on a link that is already there.
        root = os.path.dirname(ACTION)
        for folder in ("bin", "scripts", "keyanchor"):
            for path, _, names in os.walk(os.path.join(root, folder)):
                self.assertEqual([n for n in names if os.path.islink(os.path.join(path, n))], [], path)


class ActionScriptTest(unittest.TestCase):
    """scripts/action-verify.sh with a stand-in keyanchor that records its arguments."""

    def run_action(self, explorer, offline="false", exit_code=0, fail_on_pending="false", trust=""):
        """Returns (keyanchor's arguments, the step's exit code, its status output)."""
        import json
        import subprocess
        import tempfile
        root = os.path.dirname(ACTION)
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "bin"))
            fake = os.path.join(d, "bin", "keyanchor")
            with open(fake, "w") as fh:
                fh.write("import json, sys\njson.dump(sys.argv[1:], open(sys.argv[0] + '.args', 'w'))\nprint('ok')\n"
                         f"sys.exit({exit_code})\n")
            env = dict(os.environ, GITHUB_ACTION_PATH=d, KA_DIR=".keyanchor", KA_REFS="", KA_FILES="",
                       KA_EXPLORER=explorer, KA_FAIL_ON_PENDING=fail_on_pending, KA_OFFLINE=offline,
                       KA_TRUST_TSA=trust,
                       GITHUB_STEP_SUMMARY=os.path.join(d, "summary"), GITHUB_OUTPUT=os.path.join(d, "output"))
            proc = subprocess.run(["bash", os.path.join(root, "scripts", "action-verify.sh")], env=env,
                                  capture_output=True)
            with open(fake + ".args") as fh, open(os.path.join(d, "output")) as out:
                return json.load(fh), proc.returncode, out.read().strip()

    def test_explorer_lines_become_explorer_flags(self):
        self.assertNotIn("--explorer", self.run_action("")[0])  # empty: keyanchor's two default explorers
        args = self.run_action("https://a.example/api\n\n  https://b.example/api \r\n")[0]
        self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == "--explorer"],
                         ["https://a.example/api", "https://b.example/api"])

    def test_offline_checks_stored_headers_and_never_asks_an_explorer(self):
        args = self.run_action("https://a.example/api", offline="true")[0]
        self.assertIn("--offline", args)
        self.assertNotIn("--explorer", args)

    def test_provisional_passes_like_pending_unless_pending_fails(self):
        args, code, status = self.run_action("", exit_code=4, trust=".keyanchor/tsa-root.pem\r\n\n")
        self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == "--trust-tsa"], [".keyanchor/tsa-root.pem"])
        self.assertEqual((code, status), (0, "status=provisional"))
        self.assertEqual(self.run_action("", exit_code=4, fail_on_pending="true")[1:], (4, "status=provisional"))


FAKE_KEYANCHOR = """import os, sys
mode = os.environ["FAKE_UPGRADE"]
assert sys.argv[1:] == ["--dir", ".keyanchor", "upgrade"], sys.argv
def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").write(text)
if mode in ("anchor", "partial", "offline"):
    write(".keyanchor/statements/a.ots", "bitcoin " + os.environ.get("FAKE_BLOCK", "900000"))
    write(".keyanchor/headers/" + os.environ.get("FAKE_BLOCK", "900000") + ".hdr", "header")
if mode == "offline":
    print("calendar unreachable", file=sys.stderr)
    sys.exit(2)
print("a anchored in Bitcoin block 900,000" if mode == "anchor" else "a still waiting for Bitcoin")
sys.exit(0 if mode in ("anchor", "none") else 3)
"""

FAKE_GH = """import json, os, sys
args = sys.argv[1:]
open(os.environ["FAKE_GH_LOG"], "a").write(json.dumps(args) + "\\n")
state = os.environ["FAKE_GH_STATE"]
if args[:2] == ["repo", "view"]:
    print("main")
elif args[:2] == ["pr", "list"]:
    print(open(state).read() if os.path.exists(state) else "")
elif args[:2] == ["pr", "create"]:
    open(state, "w").write("https://github.com/o/r/pull/1")
    print("https://github.com/o/r/pull/1")
"""


class ActionUpgradeTest(unittest.TestCase):
    """scripts/action-upgrade.sh in a real git checkout with a local bare remote, a stand-in keyanchor and gh."""

    BRANCH = "keyanchor/bitcoin-proofs"

    def setUp(self):
        import sys
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.tmp.name
        self.remote, self.work, act, fakebin = (os.path.join(d, n) for n in ("remote.git", "work", "act", "fakebin"))
        for path in (os.path.join(act, "bin"), fakebin):
            os.makedirs(path)
        with open(os.path.join(act, "bin", "keyanchor"), "w") as fh:
            fh.write(FAKE_KEYANCHOR)
        with open(os.path.join(fakebin, "gh"), "w") as fh:
            fh.write("#!" + sys.executable + "\n" + FAKE_GH)
        os.chmod(os.path.join(fakebin, "gh"), 0o755)
        self.gh_log = os.path.join(d, "gh.log")
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
                        PATH=fakebin + os.pathsep + os.environ["PATH"], GITHUB_ACTION_PATH=act,
                        KA_DIR=".keyanchor", KA_TOKEN="secret", GITHUB_REPOSITORY="o/r",
                        GITHUB_SERVER_URL="https://github.com", GITHUB_RUN_ID="7",
                        GITHUB_STEP_SUMMARY=os.path.join(d, "summary"), GITHUB_OUTPUT=os.path.join(d, "output"),
                        FAKE_GH_LOG=self.gh_log, FAKE_GH_STATE=os.path.join(d, "gh.state"))
        self.git(d, "init", "-q", "--bare", self.remote)
        self.git(d, "init", "-q", "-b", "main", self.work)
        os.makedirs(os.path.join(self.work, ".keyanchor", "statements"))
        with open(os.path.join(self.work, ".keyanchor", "statements", "a.ots"), "w") as fh:
            fh.write("pending")
        self.git(self.work, "add", "-A")
        self.git(self.work, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init")
        self.git(self.work, "remote", "add", "origin", self.remote)
        self.git(self.work, "push", "-q", "origin", "main")

    def git(self, cwd, *args):
        import subprocess
        return subprocess.run(["git", *args], cwd=cwd, env=self.env, check=True, capture_output=True,
                              text=True).stdout.strip()

    def run_upgrade(self, mode, **env):
        import subprocess
        for name in ("summary", "output"):
            open(os.path.join(self.tmp.name, name), "w").close()
        root = os.path.dirname(ACTION)
        proc = subprocess.run(["bash", os.path.join(root, "scripts", "action-upgrade.sh")], cwd=self.work,
                              env=dict(self.env, FAKE_UPGRADE=mode, **env), capture_output=True, text=True)
        with open(os.path.join(self.tmp.name, "output")) as fh:
            outputs = dict(line.split("=", 1) for line in fh.read().splitlines())
        with open(os.path.join(self.tmp.name, "summary")) as fh:
            return proc, outputs, fh.read()

    def gh_calls(self):
        import json
        if not os.path.exists(self.gh_log):
            return []
        with open(self.gh_log) as fh:
            return [json.loads(line) for line in fh]

    def remote_branch(self):
        return self.git(self.remote, "for-each-ref", "--format=%(objectname)", "refs/heads/" + self.BRANCH)

    def fresh_checkout(self):
        self.git(self.work, "reset", "-q", "--hard")
        self.git(self.work, "clean", "-qfd")

    def test_new_proofs_are_pushed_and_proposed(self):
        head = self.git(self.work, "rev-parse", "HEAD")
        proc, out, summary = self.run_upgrade("anchor")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(out, {"status": "upgraded", "pull-request": "https://github.com/o/r/pull/1"})
        self.assertIn("Opened pull request: https://github.com/o/r/pull/1", summary)
        self.assertIn("anchored in Bitcoin block 900,000", summary)
        pushed = self.remote_branch()
        self.assertEqual(self.git(self.remote, "rev-parse", pushed + "^"), head)  # one commit on the base
        self.assertEqual(self.git(self.remote, "log", "-1", "--format=%an <%ae>|%cn", pushed),
                         "github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>|github-actions[bot]")
        self.assertEqual(self.git(self.remote, "diff", "--name-only", head, pushed).splitlines(),
                         [".keyanchor/headers/900000.hdr", ".keyanchor/statements/a.ots"])
        self.assertEqual(self.git(self.work, "rev-parse", "HEAD"), head)  # the job's checkout stays where it was
        self.assertEqual(self.git(self.work, "symbolic-ref", "--short", "HEAD"), "main")
        create = [c for c in self.gh_calls() if c[:2] == ["pr", "create"]]
        self.assertEqual(len(create), 1)
        self.assertEqual(create[0][create[0].index("--base") + 1], "main")
        self.assertEqual(create[0][create[0].index("--head") + 1], self.BRANCH)

    def test_open_pull_request_is_updated_never_duplicated(self):
        self.run_upgrade("anchor")
        first = self.remote_branch()
        self.fresh_checkout()
        proc, out, summary = self.run_upgrade("anchor")  # same proofs again: no force-push, no new notification
        self.assertEqual(self.git(self.work, "rev-parse", "--is-shallow-repository"), "false")  # later steps need history
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.remote_branch(), first)
        self.assertEqual(out["pull-request"], "https://github.com/o/r/pull/1")
        self.assertIn("already open", summary)
        self.fresh_checkout()
        proc, out, summary = self.run_upgrade("anchor", FAKE_BLOCK="900001")  # more proofs: same branch, same PR
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotEqual(self.remote_branch(), first)
        self.assertIn("900001.hdr", self.git(self.remote, "ls-tree", "-r", "--name-only", self.remote_branch()))
        self.assertIn("Updated pull request: https://github.com/o/r/pull/1", summary)
        calls = self.gh_calls()
        self.assertEqual(sum(c[:2] == ["pr", "create"] for c in calls), 1)
        self.assertEqual(sum(c[:2] == ["pr", "edit"] for c in calls), 1)

    def test_no_new_proofs_change_nothing(self):
        for mode, status in (("pending", "pending"), ("none", "unchanged")):
            with self.subTest(mode):
                proc, out, summary = self.run_upgrade(mode)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertEqual(out, {"status": status})
                self.assertIn("still waiting" if mode == "pending" else "already in Bitcoin", summary)
        self.assertEqual(self.remote_branch(), "")
        self.assertEqual(self.gh_calls(), [])

    def test_some_proofs_still_waiting_still_proposes_the_finished_ones(self):
        proc, out, _ = self.run_upgrade("partial")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(out["status"], "upgraded")
        self.assertNotEqual(self.remote_branch(), "")

    def test_unreachable_network_warns_without_failing(self):
        proc, out, summary = self.run_upgrade("offline")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(out, {"status": "error"})
        self.assertIn("::warning", proc.stdout)
        self.assertIn("calendar unreachable", summary)
        self.assertEqual(self.remote_branch(), "")  # half-done runs commit nothing; the next run retries
        self.assertEqual(self.gh_calls(), [])

    def test_base_is_the_checked_out_branch_or_else_the_default_branch(self):
        self.git(self.work, "checkout", "-q", "-b", "release")
        self.run_upgrade("anchor")
        create = [c for c in self.gh_calls() if c[:2] == ["pr", "create"]][0]
        self.assertEqual(create[create.index("--base") + 1], "release")
        self.assertFalse(any(c[:2] == ["repo", "view"] for c in self.gh_calls()))
        os.remove(self.gh_log)
        os.remove(self.env["FAKE_GH_STATE"])
        self.fresh_checkout()
        self.git(self.work, "checkout", "-q", "--detach")
        proc, out, _ = self.run_upgrade("anchor", FAKE_BLOCK="900001")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(any(c[:2] == ["repo", "view"] for c in self.gh_calls()))
        create = [c for c in self.gh_calls() if c[:2] == ["pr", "create"]][0]
        self.assertEqual(create[create.index("--base") + 1], "main")

    def test_setup_errors_fail_the_job(self):
        proc, _, _ = self.run_upgrade("anchor", KA_DIR="missing")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("no keyanchor folder", proc.stdout)
        self.git(self.work, "remote", "set-url", "origin", os.path.join(self.tmp.name, "gone.git"))
        proc, _, summary = self.run_upgrade("anchor")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("contents: write", summary)
        self.assertEqual(self.gh_calls(), [])

    def test_auto_commit_pushes_onto_the_branch_without_a_pull_request(self):
        head = self.git(self.work, "rev-parse", "HEAD")
        proc, out, summary = self.run_upgrade("anchor", KA_AUTO_COMMIT="true")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        main = self.git(self.remote, "rev-parse", "refs/heads/main")
        self.assertEqual(out, {"status": "upgraded", "commit": main})
        self.assertEqual(self.git(self.remote, "rev-parse", main + "^"), head)  # one commit on top, no force
        self.assertEqual(self.git(self.remote, "diff", "--name-only", head, main).splitlines(),
                         [".keyanchor/headers/900000.hdr", ".keyanchor/statements/a.ots"])
        self.assertIn(f"Committed the new proofs to main: {main}", summary)
        self.assertEqual(self.remote_branch(), "")  # no proof branch
        self.assertEqual(self.gh_calls(), [])  # no pull request

    def test_auto_commit_only_when_exactly_true(self):
        for value in ("false", "True", "yes", ""):
            with self.subTest(value):
                proc, out, _ = self.run_upgrade("anchor", KA_AUTO_COMMIT=value, FAKE_BLOCK=str(900000 + len(value)))
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("pull-request", out)
                self.fresh_checkout()
        self.assertEqual(len(self.git(self.remote, "rev-list", "refs/heads/main").splitlines()), 1)

    def test_auto_commit_leaves_a_moved_branch_alone(self):
        other = os.path.join(self.tmp.name, "other")
        self.git(self.tmp.name, "clone", "-q", "-b", "main", self.remote, other)  # the bare remote's HEAD may name master
        self.git(other, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "moved")
        self.git(other, "push", "-q", "origin", "main")
        moved = self.git(self.remote, "rev-parse", "refs/heads/main")
        proc, out, summary = self.run_upgrade("anchor", KA_AUTO_COMMIT="true")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)  # a warning, the next run retries
        self.assertEqual(out, {"status": "error"})
        self.assertIn("main moved during the run", summary)
        self.assertEqual(self.git(self.remote, "rev-parse", "refs/heads/main"), moved)  # never force-pushed

    def test_auto_commit_without_write_access_fails_the_job(self):
        hook = os.path.join(self.remote, "hooks", "pre-receive")
        with open(hook, "w") as fh:
            fh.write("#!/bin/sh\necho 'protected branch' >&2\nexit 1\n")
        os.chmod(hook, 0o755)
        proc, out, summary = self.run_upgrade("anchor", KA_AUTO_COMMIT="true")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("contents: write", summary)
        self.assertNotIn("commit", out)

    def test_auto_commit_refuses_a_detached_checkout(self):
        # A pull request's merge commit or a tag is not a branch tip: its child must never land on the default branch.
        before = self.git(self.remote, "rev-parse", "refs/heads/main")
        self.git(self.work, "checkout", "-q", "--detach")
        proc, out, summary = self.run_upgrade("anchor", KA_AUTO_COMMIT="true")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("auto-commit needs a branch checkout", summary)
        self.assertNotIn("commit", out)
        self.assertEqual(self.git(self.remote, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(self.gh_calls(), [])

    def test_pull_request_mode_on_forgejo_or_gitea_says_to_use_auto_commit(self):
        for runner in ("FORGEJO_ACTIONS", "GITEA_ACTIONS"):
            with self.subTest(runner):
                proc, out, summary = self.run_upgrade("anchor", **{runner: "true"})
                self.assertEqual(proc.returncode, 1)
                self.assertIn("set auto-commit: true", summary)
                self.assertEqual(self.gh_calls(), [])
        proc, out, _ = self.run_upgrade("anchor", KA_AUTO_COMMIT="true", FORGEJO_ACTIONS="true")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(out["status"], "upgraded")
