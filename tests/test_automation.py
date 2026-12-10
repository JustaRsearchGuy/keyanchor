"""The automation the guided setup writes (roadmap items 24, 25): GitHub workflows, a GitLab CI job."""
import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from keyanchor import __version__, automation, setup
from keyanchor.store import Store

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUIDE = os.path.join(ROOT, "docs", "GUIDE.md")
ENV = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)


def git(cwd, *args, env=None):
    return subprocess.run(["git", *args], cwd=cwd, env=env or ENV, check=True, capture_output=True,
                          text=True).stdout.strip()


def guide_block(first_line):
    """The YAML block of docs/GUIDE.md that starts with first_line."""
    with open(GUIDE, encoding="utf-8") as fh:
        blocks = re.findall(r"```yaml\n(.*?)```", fh.read(), re.S)
    (block,) = [b for b in blocks if b.startswith(first_line + "\n")]
    return block


def script_commands(text):
    """The commands of the job's `script:` list as a YAML parser reads them: single-quoted entries unquoted,
    plain ones checked for what would end or change a plain scalar."""
    script = text.split("  script:\n")[1].split("  allow_failure:\n")[0]
    commands = []
    for line in script.splitlines():
        assert line.startswith("    - "), line
        item = line[len("    - "):]
        if item.startswith("'"):
            assert item.endswith("'") and "'" not in item[1:-1].replace("''", ""), line
            commands.append(item[1:-1].replace("''", "'"))
        else:
            assert not re.search(r": | #|:$|^[^A-Za-z0-9./$]|\s$", item), line
            commands.append(item)
    return commands


def run(fn, answers=""):
    out = io.StringIO()
    with mock.patch("sys.stdin", io.StringIO(answers)), contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(out):
        result = fn()
    return result, out.getvalue()


class TemplateTest(unittest.TestCase):
    def test_workflows_are_the_guide_text_pinned_to_a_version(self):
        for name, make in (("keyanchor.yml", automation.verify_workflow),
                           ("keyanchor-upgrade.yml", automation.upgrade_workflow)):
            block = guide_block(f"# .github/workflows/{name}")
            (version,) = re.findall(r"JustaRsearchGuy/keyanchor@v(\S+)", block)
            self.assertEqual(make(version), block, name)  # the setup writes what the guide documents
            self.assertIn(f"JustaRsearchGuy/keyanchor@v{__version__}\n", make(__version__))

    def test_gitlab_template_is_the_guide_text(self):
        block = guide_block("# .gitlab-ci.yml")
        (version,) = re.findall(r'"keyanchor==(\S+)"', block)
        self.assertEqual(automation.gitlab_ci(version), block)
        self.assertIn(f'pip install --quiet "keyanchor=={__version__}"', automation.gitlab_ci(__version__))

    def test_auto_commit_workflow_asks_for_write_access_only(self):
        text = automation.upgrade_workflow("1.2.3", auto_commit=True)
        self.assertIn("          auto-commit: true\n", text)
        self.assertIn("  contents: write", text)
        self.assertNotIn("pull-requests", text)
        self.assertNotIn("auto-commit", automation.upgrade_workflow("1.2.3"))  # pull requests stay the default

    def test_a_proof_folder_elsewhere_is_passed_as_dir(self):
        for text in (automation.verify_workflow("1.2.3", "sub dir/.keyanchor"),
                     automation.upgrade_workflow("1.2.3", True, "sub dir/.keyanchor")):
            self.assertIn('          dir: "sub dir/.keyanchor"\n', text)
        self.assertIn("--dir 'it'\\''s/.keyanchor' upgrade", automation.gitlab_ci("1.2.3", "it's/.keyanchor"))
        self.assertIn('          dir: "d/\U0001F600"\n', automation.verify_workflow("1.2.3", "d/\U0001F600"))

    def test_gitlab_script_entries_are_one_yaml_string_each(self):
        # A plain YAML scalar ends at ': ' or ' #': GitLab rejects a file whose script entry became a mapping.
        commands = script_commands(automation.gitlab_ci("1.2.3"))
        self.assertIn('git -c user.name="$GITLAB_USER_NAME" -c user.email="$GITLAB_USER_EMAIL" commit -q '
                      '-m "keyanchor: add Bitcoin proofs"', commands)
        for store, quoted in (("a #b/.keyanchor", "'a #b/.keyanchor'"), ("a: b/.keyanchor", "'a: b/.keyanchor'"),
                              ("-x/.keyanchor", "./-x/.keyanchor")):
            commands = script_commands(automation.gitlab_ci("1.2.3", store))
            self.assertIn(f"code=0; keyanchor --dir {quoted} upgrade || code=$?", commands)
            self.assertIn(f"git add -A -- {quoted}", commands)

    def test_remote_urls(self):
        for url, expected in (
                ("https://github.com/o/r.git", ("github.com", "o/r")),
                ("https://x-access-token:t@GitHub.com/o/r", ("github.com", "o/r")),
                ("git@github.com:o/r.git", ("github.com", "o/r")),
                ("github.com:o/r", ("github.com", "o/r")),
                ("ssh://git@gitlab.example.com:2222/group/sub/r.git", ("gitlab.example.com", "group/sub/r")),
                ("/srv/git/r.git", ("", "")),
                ("file:///srv/git/r.git", ("", "srv/git/r")),
                ("https://[::1", ("", ""))):  # hostile: no traceback
            self.assertEqual(automation.remote_host(url), expected, url)
        self.assertEqual([automation.kind_of(h) for h in ("github.com", "ssh.github.com", "gitlab.com",
                                                           "gitlab.gnome.org", "github.com.evil.example",
                                                           "codeberg.org", "")],
                         ["GitHub", "GitHub", "GitLab", "GitLab", None, None, None])


class RepoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = os.path.join(self.tmp.name, "project")
        self.store = os.path.join(self.repo, ".keyanchor")
        os.makedirs(self.store)
        git(self.repo, "init", "-q")
        patch = mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull})
        patch.start()
        self.addCleanup(patch.stop)

    def origin(self, url):
        git(self.repo, "remote", "add", "origin", url)
        return automation.find(self.store)

    def read(self, path):
        with open(os.path.join(self.repo, path), encoding="utf-8") as fh:
            return fh.read()

    def test_only_github_and_gitlab_origins_get_automation(self):
        self.assertIsNone(automation.find(self.store))  # no origin
        found = self.origin("git@github.com:octo/project.git")
        self.assertEqual((found.kind, found.slug, found.store), ("GitHub", "octo/project", ".keyanchor"))
        git(self.repo, "remote", "set-url", "origin", "https://codeberg.org/octo/project.git")
        self.assertIsNone(automation.find(self.store))
        git(self.repo, "remote", "set-url", "origin", "https://gitlab.com/octo/project.git")
        self.assertEqual(automation.find(self.store).kind, "GitLab")
        outside = os.path.join(self.tmp.name, "elsewhere", ".keyanchor")
        os.makedirs(outside)
        self.assertIsNone(automation.find(outside))  # not in any repository
        self.assertIsNone(automation.find(os.path.join(self.tmp.name, "gone", ".keyanchor")))

    def test_setup_writes_pinned_workflows_and_the_next_steps(self):
        repo = self.origin("https://github.com/octo/project.git")
        _, out = run(lambda: setup._add_automation(repo), "1\n")  # pull requests
        self.assertEqual(self.read(automation.VERIFY_WORKFLOW), automation.verify_workflow(__version__))
        self.assertEqual(self.read(automation.UPGRADE_WORKFLOW), automation.upgrade_workflow(__version__))
        self.assertIn(f"@v{__version__}", self.read(automation.UPGRADE_WORKFLOW))
        self.assertIn("Allow GitHub Actions to create and approve pull requests", out)
        self.assertIn("https://github.com/octo/project/actions/workflows/keyanchor.yml/badge.svg", out)
        self.assertTrue(automation.present(repo))

    def test_setup_auto_commit_is_an_explicit_choice(self):
        repo = self.origin("https://github.com/octo/project.git")
        _, out = run(lambda: setup._add_automation(repo), "2\n")
        self.assertIn("auto-commit: true", self.read(automation.UPGRADE_WORKFLOW))
        self.assertIn("protected branch", out)
        _, out = run(lambda: setup._add_automation(automation.find(self.store)), "3\n")  # no: nothing changes
        self.assertIn("no workflows added", out)

    def test_existing_files_are_never_replaced_without_asking(self):
        repo = self.origin("https://github.com/octo/project.git")
        os.makedirs(os.path.join(self.repo, ".github", "workflows"))
        with open(os.path.join(self.repo, automation.VERIFY_WORKFLOW), "w") as fh:
            fh.write("mine\n")
        _, out = run(lambda: setup._add_automation(repo), "1\n\n")  # pull requests; "replace?" Enter = no
        self.assertEqual(self.read(automation.VERIFY_WORKFLOW), "mine\n")
        self.assertIn("kept your .github/workflows/keyanchor.yml", out)
        self.assertEqual(self.read(automation.UPGRADE_WORKFLOW), automation.upgrade_workflow(__version__))
        _, out = run(lambda: setup._add_automation(repo), "1\ny\n")  # again: the same file is not asked about
        self.assertEqual(self.read(automation.VERIFY_WORKFLOW), automation.verify_workflow(__version__))
        self.assertIn(".github/workflows/keyanchor-upgrade.yml is already up to date", out)
        self.assertEqual(out.count("already exists"), 1)

    def test_a_symlinked_file_is_replaced_never_written_through(self):
        repo = self.origin("https://github.com/octo/project.git")
        target = os.path.join(self.tmp.name, "outside.yml")
        with open(target, "w") as fh:
            fh.write("outside\n")
        os.makedirs(os.path.join(self.repo, ".github", "workflows"))
        os.symlink(target, os.path.join(self.repo, automation.VERIFY_WORKFLOW))
        run(lambda: setup._add_automation(repo), "1\ny\n")
        with open(target) as fh:
            self.assertEqual(fh.read(), "outside\n")
        self.assertFalse(os.path.islink(os.path.join(self.repo, automation.VERIFY_WORKFLOW)))

    def test_gitlab_origin_gets_the_ci_file_and_the_schedule_steps(self):
        repo = self.origin("git@gitlab.com:octo/project.git")
        _, out = run(lambda: setup._add_automation(repo), "\n")  # Enter = yes
        self.assertEqual(self.read(automation.GITLAB_CI), automation.gitlab_ci(__version__))
        for step in ("project access token", "KEYANCHOR_TOKEN", "Pipeline schedules", "17 */4 * * *",
                     "https://gitlab.com/octo/project/-/pipeline_schedules", "commit .gitlab-ci.yml and push"):
            self.assertIn(step, out)
        self.assertFalse(os.path.exists(os.path.join(self.repo, ".github")))

    def test_an_unrelated_gitlab_ci_is_kept_and_not_counted_as_on(self):
        repo = self.origin("https://gitlab.com/octo/project.git")
        with open(os.path.join(self.repo, ".gitlab-ci.yml"), "w") as fh:
            fh.write("test:\n  script: make\n")
        self.assertFalse(automation.present(repo))
        run(lambda: setup._add_automation(repo), "y\nn\n")
        self.assertEqual(self.read(".gitlab-ci.yml"), "test:\n  script: make\n")

    def test_first_run_question_given_up_points_to_the_menu(self):
        self.origin("https://github.com/octo/project.git")
        args = mock.Mock(dir=self.store)
        _, out = run(lambda: setup._offer_automation(args), "\x1b\n")  # Esc
        self.assertRegex(out, r"later: `keyanchor` \S+ GitHub automation")  # → or -> by terminal
        self.assertFalse(os.path.exists(os.path.join(self.repo, ".github")))

    def test_menu_offers_it_after_the_other_items(self):
        self.origin("https://github.com/octo/project.git")
        args = mock.Mock(dir=self.store)
        with mock.patch.object(setup, "_header"), mock.patch.object(setup, "_touch_key", return_value=None):
            code, out = run(lambda: setup._menu(args, Store(self.store)), "7\n1\n8\n")  # automation, PRs, quit
        self.assertEqual(code, 0, out)
        self.assertIn("7 GitHub automation (off)", out)
        self.assertIn("GitHub automation (on)", out)  # the menu shown again after writing
        self.assertTrue(os.path.exists(os.path.join(self.repo, automation.UPGRADE_WORKFLOW)))


class GitlabJobTest(unittest.TestCase):
    """The script lines of the .gitlab-ci.yml job, run by bash the way a GitLab runner does, with a stand-in
    keyanchor and pip, against a local remote that the job's push URL is rewritten to."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.tmp.name
        self.remote, self.work, fakebin = (os.path.join(d, n) for n in ("remote.git", "work", "bin"))
        os.makedirs(fakebin)
        for name, body in (("keyanchor", "import os, sys\nassert sys.argv[1:] == ['--dir', '.keyanchor', 'upgrade']\n"
                                         "if os.environ['FAKE'] == 'anchor':\n"
                                         "    open('.keyanchor/a.ots', 'w').write('bitcoin')\n"
                                         "sys.exit({'anchor': 0, 'none': 0, 'pending': 3, 'down': 2}[os.environ['FAKE']])\n"),
                           ("pip", "import sys\nopen(sys.argv[0] + '.args', 'w').write(' '.join(sys.argv[1:]))\n")):
            with open(os.path.join(fakebin, name), "w") as fh:
                fh.write("#!" + sys.executable + "\n" + body)
            os.chmod(os.path.join(fakebin, name), 0o755)
        self.pip_args = os.path.join(fakebin, "pip.args")
        git(d, "init", "-q", "--bare", self.remote)
        git(self.remote, "config", "receive.advertisePushOptions", "true")
        git(d, "init", "-q", "-b", "main", self.work)
        os.makedirs(os.path.join(self.work, ".keyanchor"))
        with open(os.path.join(self.work, ".keyanchor", "a.ots"), "w") as fh:
            fh.write("pending")
        git(self.work, "add", "-A")
        git(self.work, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init")
        git(self.work, "push", "-q", self.remote, "main")
        git(self.work, "checkout", "-q", "--detach")  # GitLab checks out the commit, not the branch
        self.env = dict(ENV, PATH=fakebin + os.pathsep + os.environ["PATH"], CI_SERVER_PROTOCOL="https",
                        CI_REPOSITORY_URL="https://gitlab-ci-token:job@gitlab.example/o/r.git",
                        KEYANCHOR_TOKEN="secret", CI_COMMIT_BRANCH="main", GITLAB_USER_NAME="Octo",
                        GITLAB_USER_EMAIL="octo@example.com", GIT_CONFIG_COUNT="1",
                        GIT_CONFIG_KEY_0=f"url.{self.remote}.insteadOf",
                        GIT_CONFIG_VALUE_0="https://keyanchor:secret@gitlab.example/o/r.git")
        self.env["CI_COMMIT_SHA"] = git(self.work, "rev-parse", "HEAD")

    def job(self, fake, **env):
        text = automation.gitlab_ci("1.2.3")
        self.assertIn("exit_codes: [75]", text)
        return subprocess.run(["bash", "-eo", "pipefail", "-c", "\n".join(script_commands(text))], cwd=self.work,
                              env=dict(self.env, FAKE=fake, **env), capture_output=True, text=True)

    def main(self):
        return git(self.remote, "rev-parse", "refs/heads/main")

    def test_finished_proofs_are_committed_and_pushed(self):
        before = self.main()
        proc = self.job("anchor")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        after = self.main()
        self.assertEqual(git(self.remote, "rev-parse", after + "^"), before)
        self.assertEqual(git(self.remote, "log", "-1", "--format=%an <%ae>|%s", after),
                         "Octo <octo@example.com>|keyanchor: add Bitcoin proofs")
        with open(self.pip_args) as fh:
            self.assertEqual(fh.read(), "install --quiet keyanchor==1.2.3")

    def test_pending_or_nothing_new_commits_nothing(self):
        before = self.main()
        for fake in ("pending", "none"):
            proc = self.job(fake)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("no new Bitcoin proofs", proc.stdout)
        self.assertEqual(self.main(), before)

    def test_unreachable_calendar_is_an_allowed_failure_and_commits_nothing(self):
        before = self.main()
        proc = self.job("down")
        self.assertEqual(proc.returncode, 75, proc.stdout + proc.stderr)
        self.assertIn("the next run tries again", proc.stdout)
        self.assertEqual(self.main(), before)

    def test_a_schedule_on_a_tag_stops_before_doing_anything(self):
        before = self.main()
        proc = self.job("anchor", CI_COMMIT_BRANCH="")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("on a branch", proc.stdout)
        self.assertFalse(os.path.exists(self.pip_args))
        self.assertEqual(self.main(), before)

    def test_a_branch_that_moved_is_a_warning_and_never_overwritten(self):
        other = os.path.join(self.tmp.name, "other")
        git(self.tmp.name, "clone", "-q", "-b", "main", self.remote, other)  # the bare remote's HEAD may name master
        git(other, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "moved")
        git(other, "push", "-q", "origin", "main")
        moved = self.main()
        proc = self.job("anchor")
        self.assertEqual(proc.returncode, 75, proc.stdout + proc.stderr)
        self.assertIn("main moved during the run", proc.stdout)
        self.assertEqual(self.main(), moved)

    def test_a_refused_push_fails_the_job_and_says_what_the_token_needs(self):
        hook = os.path.join(self.remote, "hooks", "pre-receive")
        with open(hook, "w") as fh:
            fh.write("#!/bin/sh\nexit 1\n")
        os.chmod(hook, 0o755)
        proc = self.job("anchor")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("KEYANCHOR_TOKEN needs the Maintainer role", proc.stdout)


if __name__ == "__main__":
    unittest.main()
