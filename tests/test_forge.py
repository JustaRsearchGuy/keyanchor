"""Other code hosts vouching for the SSH key (roadmap item 20): profile URL -> USER.keys."""
import unittest

from keyanchor import forge
from keyanchor.github import GithubError

ED = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


class ForgeTest(unittest.TestCase):
    def test_profile_pages_map_to_their_key_lists(self):
        for profile, url in (
                ("https://codeberg.org/octo", "https://codeberg.org/octo.keys"),
                ("https://gitlab.com/octo/", "https://gitlab.com/octo.keys"),
                ("https://git.example.com:3000/octo", "https://git.example.com:3000/octo.keys"),
                ("https://example.com/forgejo/octo", "https://example.com/forgejo/octo.keys")):  # under a path
            found = forge.keys_url(profile)
            self.assertEqual((found.url, found.user), (url, "octo"))
        self.assertEqual(forge.keys_url("https://Codeberg.org/octo").host, "codeberg.org")

    def test_only_https_profile_pages(self):
        # The key list is what vouches for the SSH key: never over plain HTTP, never a crafted URL.
        for bad in ("http://codeberg.org/octo", "https://codeberg.org", "https://codeberg.org/octo?x=1",
                    "https://codeberg.org/octo#keys", "https://codeberg.org/-octo", "ftp://codeberg.org/octo",
                    "https://user@codeberg.org/octo", "codeberg.org/octo"):
            with self.assertRaises(GithubError, msg=bad):
                forge.keys_url(bad)
        for pasted in ("https://codeberg.org/octo.keys", "https://sr.ht/~octo.keys", "https://meta.sr.ht/~octo.keys"):
            with self.assertRaisesRegex(GithubError, "without .keys", msg=pasted):
                forge.keys_url(pasted)
        for bad in ("http://codeberg.org/octo.keys",):  # still HTTPS first
            with self.assertRaises(GithubError, msg=bad):
                forge.keys_url(bad)

    def test_fetch_keeps_valid_keys_only(self):
        asked = []

        def get(url, accept):
            asked.append(url)
            return f"# comment\n\n{ED} octo@laptop\nnot a key\n{ED}\n".encode()
        found = forge.fetch_keys("https://codeberg.org/octo", get)
        self.assertEqual((asked, found.keys), (["https://codeberg.org/octo.keys"], [ED]))

    def test_unknown_user(self):
        with self.assertRaises(GithubError) as caught:
            forge.fetch_keys("https://codeberg.org/nobody", lambda url, accept: None)
        self.assertIn("nobody not found on codeberg.org", str(caught.exception))

    def test_sourcehut_and_launchpad_profiles(self):
        # roadmap item 26: their user pages start with ~; the stored user is the bare name.
        for profile, host, url in (
                ("https://meta.sr.ht/~octo", "meta.sr.ht", "https://meta.sr.ht/~octo.keys"),
                ("https://sr.ht/~octo/", "meta.sr.ht", "https://meta.sr.ht/~octo.keys"),
                ("https://git.sr.ht/~octo", "meta.sr.ht", "https://meta.sr.ht/~octo.keys"),  # same account
                ("https://launchpad.net/~octo", "launchpad.net", "https://launchpad.net/~octo/+sshkeys"),
                ("https://Launchpad.net:443/~octo", "launchpad.net", "https://launchpad.net/~octo/+sshkeys"),
                ("https://code.launchpad.net/~octo", "launchpad.net", "https://launchpad.net/~octo/+sshkeys"),
                ("https://launchpad.net./~octo", "launchpad.net", "https://launchpad.net/~octo/+sshkeys"),
                ("https://meta.example.org/~octo", "meta.example.org", "https://meta.example.org/~octo.keys")):
            found = forge.keys_url(profile)
            self.assertEqual((found.host, found.user, found.url), (host, "octo", url), profile)
        # names these two hosts allow and the others do not
        self.assertEqual(forge.keys_url("https://launchpad.net/~a+b").url, "https://launchpad.net/~a+b/+sshkeys")
        self.assertEqual(forge.keys_url("https://sr.ht/~_octo").url, "https://meta.sr.ht/~_octo.keys")
        with self.assertRaises(GithubError):
            forge.keys_url("https://codeberg.org/a+b")

    def test_sourcehut_and_launchpad_need_the_tilde_profile(self):
        for bad in ("https://sr.ht/octo", "https://launchpad.net/octo", "https://launchpad.net/~octo/+sshkeys",
                    "https://sr.ht/~octo/repo", "https://launchpad.net/~", "https://sr.ht/~~octo",
                    "https://launchpad.net/~octo%2F..", "https://launchpad.net/~-octo", "http://launchpad.net/~octo"):
            with self.assertRaises(GithubError, msg=bad):
                forge.keys_url(bad)

    def test_hostile_profiles_fail_with_a_message_never_a_traceback(self):
        for bad in ("https://[::1/~octo", "https://[zz]/~octo", "", "   ", "~octo", "https://\u0441r.ht/~octo",
                    "https://sr.ht/~\u043ecto", "https://sr.ht/~octo\x00", "https://launchpad.net/~" + "a" * 200,
                    "https://launchpad.net:99999999/~octo"):
            with self.assertRaises(GithubError, msg=repr(bad)):
                forge.keys_url(bad)

    def test_launchpad_key_list_is_fetched_from_sshkeys(self):
        asked = []

        def get(url, accept):
            asked.append(url)
            return f"{ED} octo@laptop\n".encode()
        found = forge.fetch_keys("https://launchpad.net/~octo", get)
        self.assertEqual((asked, found.keys, found.user), (["https://launchpad.net/~octo/+sshkeys"], [ED], "octo"))


if __name__ == "__main__":
    unittest.main()
