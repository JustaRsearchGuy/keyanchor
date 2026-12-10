# keyanchor format and verification — `keyanchor/v1`

Status: draft, tracks keyanchor 0.1. Everything here is what the reference implementation in this
repository writes and accepts; a second implementation that follows this document must reach the same
verdicts. Key words MUST/SHOULD as in RFC 2119.

## 1. Store layout

A store is a directory (default `.keyanchor/`) with a subdirectory `statements/` and, optionally, `headers/`
and `bundle.json`:

```
statements/<address>.json        statement bytes (§2)
statements/<address>.<role>.sig  one SSHSIG signature per required role (§4)
statements/<address>.ots         OpenTimestamps proof of <address> (§5)
statements/<address>.<id>.tsr    RFC 3161 time-stamp token for <address>, any number (§5.2)
headers/<height>.hdr             80-byte Bitcoin block header at <height>, for offline checks (§5.1)
bundle.json                      the whole store as one bundle (§8), a convenience copy
```

`<address>` is the lowercase hex SHA-256 of the exact `.json` bytes; `<height>` is decimal without leading
zeros; `<id>` is the first 16 lowercase hex digits of the SHA-256 of the token's bytes. Files are immutable
once written, except `.ots`, which `upgrade` replaces with a more complete proof of the same digest. Headers
are public chain data; a verifier trusts none of them without §5.1. `bundle.json` is rewritten by every
command that changes the store (never by a verification); it exists so a host that serves only plain files
can serve the whole proof as one file (§8). A verifier of a store directory MUST ignore it.

## 2. Statement bytes

A statement is a JSON object serialized as the RFC 8785 (JCS) canonical form of a restricted subset:

- Values: strings, integers with |n| ≤ 2^53 − 1, objects, arrays. No floats, booleans or `null`.
- Object member names: ASCII strings. Nesting depth ≤ 8.
- Members sorted by name, no insignificant whitespace, UTF-8 without escaping non-ASCII characters;
  string escapes as JCS (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, other controls as lowercase `\u00xx`).

A verifier MUST reject bytes that are not identical to the canonical re-serialization of their parse
(this rejects duplicate keys, whitespace, alternative escapes and invalid Unicode).

Public keys are written as `"<type> <base64>"` exactly as in an OpenSSH `.pub` file without the comment,
and the type name MUST match the type inside the base64 blob.

## 3. Statement types

Every statement has `"schema": "keyanchor/v1"`, `"type"` and `"created_at"` (integer Unix seconds,
informational only, never used for ordering). Further required members:

| `type` | members | required signature roles |
|---|---|---|
| `binding` | `classical_key`, `pq_key`; optional `identity`, `claims` | `classical`, `pq` |
| `rotation` | `predecessor` (address of a binding or rotation), `pq_key` | `predecessor`, `self` |
| `revocation` | `revokes` (address of a binding or rotation), `reason` (string) | `authority` |
| `countersign` | `signer` (address of a binding or rotation), `items` (non-empty array of objects) | `signer` |

Key types. `classical_key`: `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`, `ecdsa-sha2-nistp256/384/521`,
`sk-ecdsa-sha2-nistp256@openssh.com`, `ssh-rsa`. `pq_key`: `ssh-mldsa44-ed25519` (OpenSSH ≥ 10.6). The
experimental `ssh-mldsa44-ed25519@openssh.com` of OpenSSH 10.4–10.5 MUST be refuted: OpenSSH 10.6+ cannot
verify it, so accepting it would make verdicts depend on the verifier's OpenSSH version.

`identity` (binding, optional): `{"github": {"user", "source", "url", "fetched_at", "keys"}}` where
`source` is `signing` (commit-signing keys API) or `auth` (login keys) and `keys` is the sorted list of
normalized public keys fetched at `fetched_at`; or `{"forge": {"host", "user", "url", "fetched_at", "keys"}}`
for another host (GitLab, Codeberg, Forgejo, Gitea, also self-hosted; SourceHut; Launchpad), where `url` is the
HTTPS key list that was fetched: `<profile>.keys`, `https://meta.sr.ht/~USER.keys` for SourceHut or
`https://launchpad.net/~USER/+sshkeys` for Launchpad, and `user` is the name without `~`. Verifiers that do
not know an entry ignore it. `claims` (optional): object of string values, e.g.
`{"dns": "_keyanchor.example.com"}`; informational.

`items` (countersign) entries:

```json
{"kind": "git-tree", "ref": "v1.0", "commit": "<sha1 hex>", "tree_sha256": "<hex>", "files": 42}
{"kind": "file", "name": "app.tar.gz", "sha256": "<hex>", "size": 1234}
```

`ref`, `commit` and `name` are informational. Only `tree_sha256` and `sha256` are matched (§7).

### 3.1 Tree manifest `keyanchor-tree-v1`

`tree_sha256` is the SHA-256 of:

```
keyanchor-tree-v1\n
<line>\n   for every entry of git ls-tree -r --full-tree <commit>, sorted by path bytes
```

with `<line>` = `<mode> blob <sha256 of blob content> <path>` for files and symlinks, and
`<mode> commit sha1:<id> <path>` for submodules (only a SHA-1 id exists for those).

### 3.2 Commit history `keyanchor-commit-v1`

A countersign item of kind `git-history` covers every commit reachable from a ref:

```json
{"kind": "git-history", "ref": "main", "commit": "<git id of the tip>", "commits": 99, "history_sha256": "<hex>", "leaves": "<hex>"}
```

`history_sha256` is the leaf of the tip commit. `commits` is the number of commits reachable from the tip.
`leaves` is the first 12 hex digits of every one of their leaves, sorted ascending and concatenated
(12 × `commits` characters). `ref`, `commit`, `commits` and `leaves` are informational: only
`history_sha256` is matched (§7.1), and `leaves` only points at a changed commit.

The leaf of a commit C is the lowercase hex SHA-256 of the statement bytes (§2) of:

```json
{"format": "keyanchor-commit-v1", "tree_sha256": "<T>", "parents": ["<P1>", "..."], "headers": [["<name>", "<value>"], "..."], "message": "<M>"}
```

- `T` is the `keyanchor-tree-v1` digest (§3.1) of C's tree.
- `P1 …` are the leaves of C's parents, in the order of C's `parent` lines; an empty array for a root
  commit. C MUST start with exactly one `tree` header, directly followed by all of its `parent` headers;
  a verifier MUST treat any other commit (a second `tree`, or a `parent` after another header) as
  malformed, because git would show it with different parents than the ones hashed.
- `headers` holds every header of C except `tree` and `parent`, in stored order. The name is the text
  before the first space of the header line, the value the text after it. A line that starts with a space
  continues the previous header: it is appended to that value as `\n` followed by the line without its
  first space (as git writes `gpgsig` and `mergetag`). So `author` and `committer` are covered with name,
  email, Unix time and timezone exactly as stored, and so are `encoding`, `gpgsig`, `gpgsig-sha256`,
  `mergetag` and any other header.
- `M` is every byte after the first empty line, or empty if C has none.
- Every name, value and message is a JSON string when its bytes are valid UTF-8, otherwise the object
  `{"base64": "<standard base64 with padding>"}`.

Commits MUST be read as stored in the object database, ignoring replacement refs (`git replace`) and
grafts: parents are C's own `parent` lines. A shallow clone lacks commits, so a verifier MUST NOT compute a
history there and reports it as unverifiable, like a ref that names no commit.

Git ids are used only to find objects. No leaf contains one (except a submodule's id, as in §3.1), so the
same commits in a SHA-256 repository get the same leaves, and a SHA-1 collision cannot change what a leaf
covers.

No separate Merkle root is needed. Each leaf contains its parents' leaves, so the leaves form a hash chain
like git's own ids, and the tip's leaf already depends on the content of every reachable commit. A Merkle
tree over a list of commits would add proofs for single commits, but a verifier always rehashes the whole
history anyway. What a single digest cannot do is say *where* two histories differ; `leaves` covers that,
at 12 bytes per commit (about 12 kB per thousand commits). Twelve hex digits tell a history's commits
apart; someone who grinds a matching prefix can only mislead that pointer, never the verdict.

## 4. Signatures

Each role's signature is an armored OpenSSH SSHSIG (`ssh-keygen -Y sign`) over the statement bytes with
namespace `keyanchor-v1-<type>` (e.g. `keyanchor-v1-binding`). The verifying key per role:

| role | key |
|---|---|
| binding `classical` / `pq` | the statement's `classical_key` / `pq_key` |
| rotation `predecessor` | `pq_key` of the statement named by `predecessor` |
| rotation `self` | the statement's own `pq_key` |
| revocation `authority` | `pq_key` of the statement named by `revokes` |
| countersign `signer` | `pq_key` of the statement named by `signer` |

## 5. Anchors

`<address>.ots` is a standard detached OpenTimestamps proof (file hash op SHA-256) whose digest is the
32 bytes of `<address>`. A Bitcoin attestation for height *h* is valid iff the proof's message at that
attestation equals the Merkle root of block *h* (in internal byte order). The anchor of a statement is the
**lowest** valid height; if any Bitcoin attestation fails the Merkle check the anchor is refuted, and if
any cannot be checked the anchor is unverifiable. Proofs with only pending (calendar) attestations are
pending. Verifiers SHOULD read each block from two independent sources and treat any disagreement or
missing answer as unverifiable, so one wrong source cannot make a false anchor pass.

All ordering in §6 uses block height. Block header times are not monotonic and MUST NOT be used to order.

### 5.1 Offline anchors

Without access to the chain, a verifier MAY check a Bitcoin attestation for height *h* against the stored
header H of block *h* instead. It is valid offline iff all of:

1. H is exactly 80 bytes and its Merkle root (bytes 36–67) equals the proof's message at the attestation;
2. `h ≥ 975744` (2016 × 484): keyanchor did not exist earlier, and older difficulty is far cheaper to mine;
3. H's `nBits` (bytes 72–75, little-endian) is a valid positive compact target, equal to Bitcoin's `nBits`
   for the period `h // 2016` when the verifier knows it, otherwise its target is at most 4 times the
   target of the newest period the verifier knows;
4. SHA-256d(H), read as a little-endian integer, is at most that target.

A missing or failing header makes the attestation unverifiable offline, never refuted: only the chain can
refute. The header time may be shown. An anchor valid offline MUST be reported as checked offline.

Neither the header nor the proof covers *h*, so offline *h* is only a claim: anyone can relabel a real
anchor to another height of the same difficulty period, or to any height after the newest period the
verifier knows. Therefore, when any anchor was checked offline, a chain whose classical key has more than
one binding, or a store with any rotation or revocation, is *unverifiable* (§6), and so are the
countersignatures of its members: their order is decided only online. Bindings, rotations and revocations
count here when their signatures verify and their anchor is valid offline or could not be checked offline.
One order stays decided offline: a countersignature by the chain's only key is accepted even if an online
check would place it before that key's binding. Only that key's holder can make such a countersignature,
and they could sign the same content again at any time.

### 5.2 Time-stamp tokens

`<address>.<id>.tsr` is an RFC 3161 time-stamp token: a DER CMS `ContentInfo` holding `SignedData`. Tokens
come from time servers the statement's author chose, and they count only for verifiers who trust those
servers. They add evidence and never take any away: a token never refutes, never changes or replaces a
Bitcoin anchor, and never decides the order of key events. Bitcoin alone decides who was first.

A verifier chooses a set of trusted certificates (a time server's root or intermediate); with none, no
token counts. A token is *valid* for that verifier iff all of:

1. its file name matches its bytes (`<id>`) and it is at most 256 KiB;
2. it is a `SignedData` with exactly one `SignerInfo` that carries its signer's certificate, over
   `eContentType` id-ct-TSTInfo (1.2.840.113549.1.9.16.1.4) with a primitive `eContent`; the TSTInfo has
   version 1 and a `messageImprint` with hash algorithm SHA-256 (2.16.840.1.101.3.4.2.1) whose
   `hashedMessage` is the 32 bytes of `<address>`;
3. the `SignerInfo` signature algorithm, and the signature algorithm of every certificate in the token, is
   pure ML-DSA (2.16.840.1.101.3.4.3.17 to .19, RFC 9881) or SLH-DSA (2.16.840.1.101.3.4.3.20 to .31,
   RFC 9909), and the public key algorithm in the signer certificate's `SubjectPublicKeyInfo` is exactly the
   `SignerInfo` signature algorithm (a verifier checks the signature with the certificate's key, so a
   classical key under a post-quantum label must not count). A trusted certificate counts only with an
   ML-DSA or SLH-DSA public key. Classical signatures and keys (RSA, ECDSA, EdDSA) are refused because a
   quantum computer could forge them, exactly when keyanchor matters;
4. the signature verifies, and the signer's certificate chains to a trusted certificate (which may be an
   intermediate) using only the token's certificates and the trusted ones, never a system trust store; every
   certificate on the chain is valid at the token's `genTime`, and the signer's certificate has the critical
   extended key usage id-kp-timeStamping alone. CMS signed attributes are verified as CMS requires.

A token that fails a rule is ignored. A verifier that cannot run rule 4 (the reference implementation calls
OpenSSL 3.5 or newer: `openssl cms -verify -purpose timestampsign -partial_chain -attime <genTime>`) reports
the token as not checked and treats it as not valid. Revocation of time-server certificates is not checked;
trust only servers whose keys you expect to stay safe.

A statement's *trusted time* is the earliest `genTime` among its valid tokens. A statement is
**provisional** iff its bytes, members and signatures verify, its anchor is pending, missing or unstamped
(never unverifiable or refuted), it has a trusted time, and:

- `binding`: it is the only binding with valid signatures for its `classical_key`, and no rotation or
  revocation with valid signatures names it (as `predecessor` or `revokes`), whatever their anchors;
- `countersign`: its `signer` is a binding as just described (the only one for its key, named by no rotation
  or revocation), and that binding either is verified as the whole chain (§6: the chain's only member) or is
  provisional with a trusted time not later than the countersignature's;
- `rotation`, `revocation`: never. Their order relative to each other and to countersignatures decides
  authority, and only Bitcoin may decide order.

With one binding and no key events, the binding's post-quantum key is the chain's only key and only its
holder can countersign, so the moment a countersignature reaches Bitcoin changes no one's authority (as the
exception in §5.1). Provisional is not a promise: once anchors are valid, §6 alone judges, and a
countersignature that Bitcoin places before its binding is refuted then. Once a statement's anchor is valid,
its tokens are extra evidence only.

## 6. Chain resolution

A statement is *usable* when its bytes, members and all signatures verify and its anchor is valid.

1. **Bindings.** Group usable bindings by `classical_key`. The one with the lowest anchor height is the
   chain root; later ones are ignored. If the two lowest share a height, the chain is *unverifiable*. A
   binding with `identity.github` or `identity.forge` whose `keys` lacks `classical_key` is refuted.
2. **Revocations.** For a chain member M, `revoked(M)` is the lowest height among usable revocations
   whose `revokes` is M's address.
3. **Rotations.** From the chain tip T, consider usable rotations with `predecessor` = T. A rotation at
   height *h* is admissible iff `h > height(T)` and (`revoked(T)` undefined or `h < revoked(T)`);
   inadmissible ones are refuted. The admissible one with the lowest height becomes the new tip; a tie at
   the lowest height stops the chain as *unverifiable*. Repeat.
4. **In force at height h:** the last chain member with `height ≤ h`, unless its `revoked ≤ h`.
5. **Countersignatures.** Verified iff usable and its `signer` is the member in force at the
   countersignature's anchor height. If the signer's chain is not decided (pending or unverifiable), the
   countersignature takes that status; if the signer belongs to no chain, it is refuted. A countersignature
   whose anchor is not valid yet is pending, or provisional when §5.2 says so.

Statuses rank `verified < provisional < pending < unverifiable < refuted`. A chain whose only binding is
provisional (§5.2) is provisional, and a provisional statement counts as provisional instead of pending. A
store's overall status is the worst status of any statement, anchor, chain or countersignature. An empty
store is unverifiable.

## 7. Content checks

To check a file F: compute SHA-256(F) and collect countersign items of kind `file` with that `sha256`. To
check a git ref R: compute `tree_sha256` of R (§3.1) and collect items of kind `git-tree` with it. The
result is the best status among the countersignatures carrying a matching item, or refuted if there is
none. Matching is by content only: commit ids, ref names and file names never decide.

### 7.1 History checks

To check the history of a ref R: compute the leaf (§3.2) of every commit reachable from R and collect
items of kind `git-history` whose `history_sha256` equals one of these leaves. The result is the best
status among the countersignatures carrying such an item, or refuted if there is none. So a history stays
covered while the countersigned tip is R or an ancestor of R: commits added on top are allowed, and a
verifier SHOULD say how many are not covered yet. Any change at or below the countersigned tip changes the
tip's leaf. A ref older than the countersigned tip is not covered, because only prefixes of its leaf are
signed.

When no item matches, a verifier SHOULD point at the change: take the `git-history` item that shares the
most leaf prefixes with R's commits (on a tie, the one whose `ref` is R), walk R's commits parents before
children, and report the first commit whose leaf prefix is not in that item's `leaves`. All of its
parents match, so its own message, headers, tree or parent order changed. If every commit matches, R is
older than the countersigned history. These hints never change the result.

## 8. Release bundles

A bundle carries a whole store in one JSON file: `{"format": FORMAT, "files": {NAME: BASE64}}`. With
`"format": "keyanchor-bundle/v1"`, every NAME is exactly `<address>.json`, `<address>.ots` or
`<address>.<role>.sig` (§1); `"keyanchor-bundle/v2"` additionally allows `<height>.hdr` (§1), which go to
`headers/`; `"keyanchor-bundle/v3"` additionally allows `<address>.<id>.tsr` (§1, §5.2), which go to
`statements/`. BASE64 is the file's bytes. A verifier MUST reject any other name or format (no directories, no
other characters), SHOULD cap the bundle size, writes the files into an empty store, and then verifies that
store as in §5–§7. Writers SHOULD use v3 only when they have time-stamp tokens, otherwise v2 only when they
have headers, otherwise v1, so older verifiers can read it. The verifier evaluates only the supplied
statements. A valid bundle can omit earlier bindings or revocations. Applications MUST establish the
expected signer independently.

A store's `bundle.json` (§1) is such a bundle of that store, written by the same rules. Fetched on its own
(for example from a repository's plain-file URL), it is verified like any other bundle and is exactly as
untrusted.

## 9. CLI exit codes

`0` verified · `1` refuted · `2` unverifiable or usage error · `3` pending · `4` provisional (§5.2).

## 10. Proof next to a file

`keyanchor finder sign` writes the proof for a file F to `F.keyanchor` (F's full name plus `.keyanchor`). It
is a release bundle (§8) holding the signer's bindings, rotations and revocations, the stored block headers,
and one countersignature covering F, never other countersignatures. A verifier checks it as the bundle of §8
with F as the content of §7; nothing else about the format differs. A proof holding more than one identity
(§6) cannot show which one signed F: a verifier MUST NOT name a signer for it and SHOULD report it as
unverifiable.

## 11. Conformance vectors

`spec/vectors/<case>/` holds one case each: `bundle.json`, the exact bytes a verifier receives as a release
bundle (§8), and `case.json`:

| member | meaning |
|---|---|
| `description` | what the case tests |
| `mode` | `chain`: the Bitcoin chain is the `chain` member; `offline`: no chain, only the bundle's headers (§5.1) |
| `chain` | `chain` mode: `{"<height>": "<Merkle root>"}`, hex in internal byte order (the bytes the proof's message must equal). A height not listed cannot be read: its anchors are unverifiable |
| `difficulty` | `offline` mode: `{"<period>": nBits}`, the difficulty periods (`height // 2016`) the verifier knows |
| `trust_tsa` | optional: PEM certificates (strings) the verifier trusts for time-stamp tokens (§5.2); absent means none. A verifier that cannot check tokens (§5.2 rule 4) cannot run these cases |
| `subjects` | content to check (§7): `{"kind": "file", "sha256": …}` or `{"kind": "git-tree", "tree_sha256": …}`, matched against countersign items of that kind |
| `expected` | `{"bundle": "rejected"}` when §8 requires rejecting the bundle; otherwise `overall` (the store's status, §6), `countersigns` (`{address: status}` for every countersign statement, §6.5) and `subjects` (one status per subject, in order, §7) |

A conforming verifier reaches every `expected` value; the wording of its output is free. Chain cases use
synthetic anchors (one appended nonce and a SHA-256 step per proof) on a stand-in chain; offline cases use
this repository's real proofs and headers; time-server cases use throwaway ML-DSA-65 and ECDSA time servers.
Any change to §2–§8 updates the vectors in the same change.
`scripts/make-vectors.py` regenerates them and refuses to write a case on which the reference
implementation disagrees.
