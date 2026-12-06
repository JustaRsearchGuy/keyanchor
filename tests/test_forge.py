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


if __name__ == "__main__":
    unittest.main()
