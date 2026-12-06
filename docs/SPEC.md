# keyanchor format and verification — `keyanchor/v1`

Status: draft, tracks keyanchor 0.1. Everything here is what the reference implementation in this
repository writes and accepts; a second implementation that follows this document must reach the same
verdicts. Key words MUST/SHOULD as in RFC 2119.

## 1. Store layout

A store is a directory (default `.keyanchor/`) with one subdirectory `statements/`:

```
statements/<address>.json        statement bytes (§2)
statements/<address>.<role>.sig  one SSHSIG signature per required role (§4)
statements/<address>.ots         OpenTimestamps proof of <address> (§5)
```

`<address>` is the lowercase hex SHA-256 of the exact `.json` bytes. Files are immutable once written,
except `.ots`, which `upgrade` replaces with a more complete proof of the same digest.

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
normalized public keys fetched at `fetched_at`. `claims` (optional): object of string values, e.g.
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
<line>\n   for every entry of `git ls-tree -r --full-tree <commit>`, sorted by path bytes
```

with `<line>` = `<mode> blob <sha256 of blob content> <path>` for files and symlinks, and
`<mode> commit sha1:<id> <path>` for submodules (only a SHA-1 id exists for those).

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
pending.

All ordering in §6 uses block height. Block header times are not monotonic and MUST NOT be used to order.

## 6. Chain resolution

A statement is *usable* when its bytes, members and all signatures verify and its anchor is valid.

1. **Bindings.** Group usable bindings by `classical_key`. The one with the lowest anchor height is the
   chain root; later ones are ignored. If the two lowest share a height, the chain is *unverifiable*. A
   binding with `identity.github` whose `keys` lacks `classical_key` is refuted.
2. **Revocations.** For a chain member M, `revoked(M)` is the lowest height among usable revocations
   whose `revokes` is M's address.
3. **Rotations.** From the chain tip T, consider usable rotations with `predecessor` = T. A rotation at
   height *h* is admissible iff `h > height(T)` and (`revoked(T)` undefined or `h < revoked(T)`);
   inadmissible ones are refuted. The admissible one with the lowest height becomes the new tip; a tie at
   the lowest height stops the chain as *unverifiable*. Repeat.
4. **In force at height h:** the last chain member with `height ≤ h`, unless its `revoked ≤ h`.
5. **Countersignatures.** Verified iff usable and its `signer` is the member in force at the
   countersignature's anchor height. If the signer's chain is not decided (pending or unverifiable), the
   countersignature takes that status; if the signer belongs to no chain, it is refuted.

Statuses rank `verified < pending < unverifiable < refuted`; a store's overall status is the worst status of
any statement, anchor, chain or countersignature. An empty store is unverifiable.

## 7. Content checks

To check a file F: compute SHA-256(F) and collect countersign items of kind `file` with that `sha256`. To
check a git ref R: compute `tree_sha256` of R (§3.1) and collect items of kind `git-tree` with it. The
result is the best status among the countersignatures carrying a matching item, or refuted if there is
none. Matching is by content only: commit ids, ref names and file names never decide.

## 8. Release bundles

A bundle carries a whole store in one JSON file: `{"format": "keyanchor-bundle/v1", "files": {NAME: BASE64}}`
where every NAME is exactly `<address>.json`, `<address>.ots` or `<address>.<role>.sig` (§1) and BASE64 is
the file's bytes. A verifier MUST reject any other name (no directories, no other characters), SHOULD cap
the bundle size, writes the files into an empty store, and then verifies that store as in §5–§7. The verifier evaluates only the supplied statements. A valid bundle can omit earlier bindings or revocations. Applications must establish the expected signer independently.

## 9. CLI exit codes

`0` verified · `1` refuted · `2` unverifiable or usage error · `3` pending.
