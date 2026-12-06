# vc-trust-samples

**TEST ONLY.** Public trust material, sample credentials and a static verifier for the
Lorem Ipsum demo issuer. Nothing here is issued by MOSIP, by any government, or by any identity
authority. The holders are fictional, the identifiers are synthetic (`TEST-NID-…`) and the faces
are drawn procedurally.

This repository is the publisher half of the national-ID and trust-sample programme: the issuer
(product) lives in `jainhitesh9998/inji-certify`; this repository only consumes and publishes what
the issuer signs, plus the verification evidence a third party needs.

Served at **https://pki.loremipsum.co.in** (GitHub Pages, custom domain — never a `github.io` URL:
a repository rename would break every certificate whose CRL distribution point points here).

---

## What is published, and what never is

Published, from `site/` only:

| Path | Contents | Work package |
|---|---|---|
| `site/trust/` | Public certificates and CRLs: IACA, document signers (`mdl-dsc`, `nid-dsc`), SD-JWT issuer CA and signer | S-02 |
| `site/credentials/` | Sample credentials in each encoding, with decoded forms and faces | S-02 |
| `site/status/` | Dated status-list snapshots, labelled with their expiry (never live status) | S-02 |
| `site/vct/` | SD-JWT VC Type Metadata, JSON Schema and CDDL, byte-identical to the issuer repository | S-02 |
| `site/verify/` | The static verifier page (no CDN, strict CSP) | S-04 |
| `site/results/` | The independent verification matrix | S-03 |
| `site/trust-list.json` | The trust list the verifier reads | S-01 (empty), S-02 (populated) |

Never published — invariant I3:

- private keys and key stores (PKCS#8, SEC1, PKCS#1, PKCS#12/PFX, JKS, JCEKS, OpenSSH, PuTTY,
  JWK and COSE_Key private members);
- key-store secrets, credentials and holder secrets;
- symlinks, nested repositories, and any path that leaves this tree or names a custody directory.

`tools/leakscan.py` refuses the encodings of those listed under [What the scan detects](#what-the-scan-detects).
It is a mechanical aid, not a proof: see [Limits](#limits).

**Everything in this repository is public.** A commit is a publication: assume every byte is read
by strangers, cached by a CDN and indexed. If it cannot be published, it does not go in the tree —
not in a branch, not in a stash, not in a comment, not in a commit that a later commit deletes.

## Custody rule

Signing keys are never in this repository, on Pages, or in CI.

| Material | Lives only in |
|---|---|
| Offline PKI (IACA, SD-JWT issuer CA, CRLs, offline key stores) | `~/.certify-mdl/offline` on the issuer host (the Mac mini) |
| Deployable signers (`mdl-dsc`, `nid-dsc`, `nid-sdjwt`) | `~/.certify-mdl/deploy/issuer.p12` on the issuer host |
| Holder keys used by the verification harness | `~/.vc-trust-samples/holders/` (mode 0600), outside every checkout |

Rules that follow from that:

1. No code in this repository opens a key, derives a key, or reads a custody directory. The
   harness may create holder keys in `~/.vc-trust-samples/holders/`; it publishes only the
   corresponding public JWK.
2. Nothing that opens a key runs in GitHub Actions. A workflow in this repository may only read
   public data; anything that touches a signer runs on the issuer host by hand.
3. A key store is never copied into this tree "temporarily" to test something. Generate a
   throwaway key in a temporary directory instead — that is what the test suite does: every key,
   key store, certificate and CRL it needs is generated at test time (locally and in CI) in a
   temporary directory that is deleted afterwards, and nothing that looks like a secret is ever
   committed, not even a fake one.
4. Public material is published, not patched: certificates and CRLs arrive as bytes from the
   offline ceremony and are compared by sha256, never re-encoded in a script.

The leak scan is the mechanical half of this rule; the rule above is what actually keeps keys out.

## Layout: Pages serves `site/`, not the repository root

Deploying the repository root would publish `tools/`, `tests/`, this README and everything the
tests generate. So Pages is deployed by `.github/workflows/pages.yml`, in three jobs:

1. `deployed` (permissions `contents: read`, `actions: read` and `deployments: read`, the only job
   with the last two) runs `tools/ci/pages-deployed.py`, as checked out from main, to find the
   commit Pages last deployed: the head of the newest successful `pages.yml` run on main that has
   a successful `github-pages` deployment (D-S01-11);
2. `build` (`needs: deployed`; permissions `contents: read` only) checks out the full history,
   asserts that `site/` is a real directory and not a symlink, installs the hash-pinned
   dependencies, runs gitleaks over the whole history and the tree, runs `leakscan.py` over every
   commit, over the whole tree (so `site/` gets its format rules) and over `site/` on its own,
   with vendor listings approved only from what Pages last deployed, on a push and on a manual run
   alike, and never from the tree's own manifest (D-S01-1, D-S01-7), and only then uploads
   **`site/`** with `actions/upload-pages-artifact`;
3. `deploy` (`needs: build`; the only job with `pages: write` and `id-token: write`) deploys that
   artefact with `actions/deploy-pages`, and only from `refs/heads/main`.

A failed lookup fails `deployed`, so nothing is built or deployed.

```text
site/
  CNAME              pki.loremipsum.co.in
  .nojekyll          serve paths that start with an underscore
  index.html         TEST ONLY landing page, strict CSP, no external resources
  trust-list.json    { "version": 1, "entries": [] } until S-02 populates it
tools/               leakscan.py, its requirements, the vendor manifest, check-hooks.sh, CI helpers — never published
tests/               the test suite; fixtures are generated at run time, except tests/data/
                     (byte copies of S-02 inputs) — never published
.githooks/           pre-commit, pre-merge-commit and pre-push hooks — never published
.github/workflows/   CI — never published
```

Every action in both workflows is pinned by full commit SHA, so a moved tag cannot change what
runs against a publication. gitleaks is an exact release binary whose sha256 is checked against
the release's own checksums file (`tools/ci/install-gitleaks.sh`).

Residual risk, noted and accepted: `actions/upload-pages-artifact` is a composite action, and the
pinned commit itself calls `actions/upload-artifact@v4` **by tag**. A moved `v4` tag would change
the step that uploads `site/` (after every scan has passed, so it cannot hide a scanned file, but
it could alter or exfiltrate the artefact). Pinning it would mean forking the composite action;
revisit if GitHub publishes a SHA-pinned release.

### Repository settings (apply when the GitHub repository is created)

- **Before the repository is created, delete the local backup ref:**
  `git update-ref -d refs/backup/pre-squash` in the owner's clone (see [History](#history)), and
  at the latest right after the first push of `main`. It holds the pre-squash commits. Never push
  from this clone with `git push --mirror` (or a `refs/*` refspec): that would publish the backup
  ref and every other local ref. Push `main` and tags by name.
- **Settings → Environments → `github-pages` → Deployment branches and tags: "Selected branches",
  `main` only.** The workflow also refuses any other ref, but the environment rule is what stops a
  workflow edited on another branch from deploying.
- Settings → Pages → Source: "GitHub Actions"; custom domain `pki.loremipsum.co.in`, enforce HTTPS.
- Branch protection on `main`: require the `leak scan and unit tests` check.
- **Settings → Code security → Secret scanning: enable it and enable push protection.** The local
  hooks are opt-in per clone and `--no-verify` skips them; push protection is the one guard that
  runs on GitHub's side *before* a pushed commit becomes visible, for the provider-token patterns
  GitHub knows. It complements, not replaces, the leak scan (it does not know key stores, JWKs or
  COSE_Keys).
- **Settings → Rules → Rulesets: a tag ruleset that restricts tag creation, update and deletion
  to the owner.** The pre-push hook refuses a tag that names a blob or a tree (the history scan
  cannot see inside one), but `--no-verify` skips it, and CI sees a pushed tag only when GitHub
  creates a push event for it, so only a server-side rule stops it before it is public. Push tags
  one to three at a time: **GitHub creates no push event for tags when more than three are pushed
  at once**, so the push-triggered job scans none of them (where the repository push policy is
  available, limit the branch and tag updates per push to three). The daily `sweep.yml` (also run
  by hand from the Actions tab) scans every branch, every tag and every pull request head the
  repository has, so such a tag is refused at the latest the next day; until then it is public.
  GitHub disables it after 60 days without activity: see [CI](#ci).

## Local setup (required for every clone)

Every step is required; a clone that skips step 3 can commit and push without any local guard.

1. Python 3.11 or newer, and the scan's two third-party packages (`cryptography` for X.509,
   `cbor2` for published CBOR), installed from a requirements file that pins every package,
   including the transitive ones, and the sha256 of every wheel:

   ```sh
   python3 -m venv ~/.venvs/vc-trust-samples          # keep it OUTSIDE the checkout
   ~/.venvs/vc-trust-samples/bin/pip install --require-hashes --only-binary=:all: -r tools/requirements.txt
   ```

2. Optionally, gitleaks at exactly the version CI pins (`GITLEAKS_VERSION` in
   `tools/ci/install-gitleaks.sh`), verified against the release's checksums file. The pre-push
   hook runs it when it is on `PATH` (or named by `GITLEAKS=/path/to/gitleaks`), and refuses to
   push with any other version.

3. **Turn the hooks on, and check that they are on:**

   ```sh
   git config core.hooksPath .githooks
   sh tools/check-hooks.sh                            # exit 0 only when the hooks are active
   ```

   `tools/check-hooks.sh` fails (exit 1) when `core.hooksPath` does not point at this clone's
   `.githooks` or a hook is not executable. `tools/publish.py` (S-02) runs it first and refuses to
   write anything when it fails.

Without the Python packages the scan still runs, and exits `2` (could not run) as soon as it meets
a published file that needs one of them.

Put the virtualenv outside the checkout all the same. Inside a git checkout a tree scan skips every
untracked file git ignores outside `site/` (`.venv/`, `__pycache__`, `*.pyc` and `.DS_Store` are in
`.gitignore`; `.git/info/exclude` and the global excludes file count too), because git commits none
of them unless one is added with `git add -f`, and then it is tracked and scanned like any other
file (D-S01-17). Outside a git checkout, or under `site/`, which Pages uploads as a directory, every
file is scanned, and library sources contain the words the deny rules look for, so a virtualenv
there makes the scan fail — correctly, if unhelpfully. Run the tests with
`PYTHONDONTWRITEBYTECODE=1` too, so that a copy of the tree outside git stays clean:

```sh
PYTHONDONTWRITEBYTECODE=1 ~/.venvs/vc-trust-samples/bin/python -m unittest discover -s tests
```

## Running the leak scan

```sh
python3 tools/leakscan.py                  # the whole working tree (not its .git, nor ignored files outside site/)
python3 tools/leakscan.py --tree site      # one directory; site/ rules still apply to site/
python3 tools/leakscan.py --staged         # exactly what the next commit would record
python3 tools/leakscan.py --range A..B     # every blob any commit in A..B adds or changes, and its message
python3 tools/leakscan.py --range HEAD     # ... in the whole history, with no vendor listing approved
python3 tools/leakscan.py --range HEAD --approved-from origin/main   # ... listings published on origin/main approved
python3 tools/leakscan.py --range A..B --approved-only --approved-from D   # ... listings from D's history only, not A's
python3 tools/leakscan.py --approved-only --approved-from D             # the tree; listings from D's history, not the tree's manifest
sh tools/check-hooks.sh                    # exit 0 only when this clone runs the hooks
```

In `--range` mode a vendored file gets the narrow rule set only through a listing published
before the range (D-S01-1): a line of any version of `tools/vendor-manifest.txt` in the history of
the range's base (the commits a revision excludes: `A` in `A..B`) or of an `--approved-from REV`.
A listing that the range itself adds approves nothing in that range, so a library is listed in
one push and vendored in the next. `--approved-only` drops the base: only the `--approved-from`
revisions approve (none without one). `--exclude-remote NAME` skips the commits already on that
remote's tracking branches; a commit it skips is not a base and approves nothing; it needs
`--range`. A tree scan (the default, or `--tree`) narrows vendored files by the tree's own
manifest, unless `--approved-from` or `--approved-only` is given: then by the listings in the
history of the `--approved-from` revisions alone (none without one), as the Pages build and CI
do. The hooks and CI pass these options (see [Hooks](#hooks) and [CI](#ci)).

Inside a git checkout a tree scan skips each untracked file or directory git ignores (`git ls-files
--others --ignored --exclude-standard`), except under `site/`: such a file reaches a commit only
through `git add -f`, and then it is tracked, so the tree scan reads it and `--staged` and `--range`
refuse it; Pages uploads `site/` as a directory, tracked or not, so nothing under it is skipped. A
directory that git ignores as a whole (a pattern such as `__pycache__/`) and that is named with
`--tree` is scanned in full, every file under it included, unless it holds a file added by force
(then git lists its untracked files one by one, and they are skipped); files that git ignores one
by one (`*.p12`) are skipped under any other named directory, as under the root. When git cannot list the ignored files, nothing is skipped
(D-S01-17).

Whether a file is "published" is decided relative to the repository root, so `--tree site`,
`--tree site/trust` and the default whole-tree scan all apply the `site/` rules to `site/` (and a
directory called `site` anywhere else in the repository is not published). Outside a git checkout,
the nearest directory named `site` at or above the scanned directory is the published tree, so
`--tree x/site/trust` is published too.

Exit status is `0` when clean, `1` on any finding, `2` when the scan could not run (a missing
dependency, a git failure, a bad argument, or any unexpected error). Findings go to stdout, one per
line, tab separated, and the summary goes to stderr:

```text
<rule>	<path>	<detail>
```

In `--range` mode the path is `<commit>:<path>`, `<commit>:(commit message)` or
`<tag>:(tag message)`. The detail names the location (a line, a byte
offset, a JSON path, the chain of decodes that led there) and never prints the offending bytes — a
leak guard that echoes the secret into a CI log has made the leak worse.

### What the scan detects

Every file goes through three layers. A vendored file listed in `tools/vendor-manifest.txt` with
its exact sha256 (in `--range` mode, listed before the range) gets a narrower set (see
[Decisions](#decisions), D-S01-1); every other file, including a listed file whose bytes changed,
gets all of them.

**Path rules**, on every entry:

| Rule | Refuses |
|---|---|
| `path.symlink` | any symlink (in the tree, the index or a commit), including a file replaced by one |
| `path.special` | a FIFO, socket or device; it is never opened |
| `path.submodule` | a gitlink (mode 160000), a nested `.git`, or a `.gitmodules` file |
| `path.unreadable` | a directory or file that cannot be read (never skipped silently) |
| `path.unscannable` | a file larger than 8 MiB; it is refused, not partially read |
| `path.forbidden-name` | `*.p12`, `*.pfx`, `*.pkcs12`, `*.jks`, `*.jceks`, `*.keystore`, `*.bks`, `*.bcfks`, `*.key`, `*.p8`, `*.pk8`, `*.pkcs8`, `*.ppk`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519` (and `_sk` variants), `.env`, `.env.*` — case-insensitive |
| `path.custody` | a path naming `.certify-mdl` or `.vc-trust-samples/holders` |
| `path.escapes-repo` | a path with `..`, an absolute path, or one that resolves outside the scanned root |
| `path.gitattributes` | a `.gitattributes` with a `filter=`, `diff=`, `merge=` or `working-tree-encoding=` attribute |
| `path.lfs-pointer` | a Git LFS pointer file (the real content would bypass the scan) |
| `path.unmerged` | an unmerged index entry |
| `path.extension` | under `site/`, anything outside the published allow-list |

**Content probes**, on every file, over its raw bytes and, recursively, over everything they decode
to:

- *Text views*: the bytes as they are (every byte is one character, so a pattern matches exactly
  where a bytes pattern would, whatever the encoding or a stray invalid byte), a UTF-16 or UTF-32
  decode when a byte-order mark or NUL interleaving suggests one, the bytes with NULs removed, and
  an unescaped copy of each (`\uXXXX`, `\xXX` and other JSON/JS escapes, C and Python octal
  escapes `\0` to `\377`, HTML character references, percent-encoding). When the file is UTF-8
  text or a view holds four or more `\xXX`, `\u00XX` or three-digit octal escapes, its unescaped
  copy also goes back to bytes (one byte per character up to U+00FF, `?` for anything above) and
  through every probe as a decoded blob, so a key written as a string of `\x30\x81…` escapes in a
  script, or as escapes mixed with raw bytes in a binary file, is read as DER. A file that is not
  plain ASCII and is UTF-8 (or holds four or more such escapes) is also decoded as UTF-8,
  unescaped and read one byte per code point (a byte that is not UTF-8 stays itself), so a Python
  `repr` or a `JSON.stringify` of DER, which writes the printable characters U+00A1 to U+00FF as
  themselves (two bytes each in UTF-8), is read as the DER too (D-S01-9).
- *Text rules*, over every view:

  | Rule | Refuses |
  |---|---|
  | `text.private-key` | the PEM private-key marker (upper case, as in every PEM label) |
  | `text.encrypted-key` | the PEM encrypted-key marker |
  | `text.secret-word` | the key-store secret words, case-insensitive: the spec's word and its short and phrase forms, keytool's store and key options and their `pwd` abbreviations, and the same names with a hyphen or an underscore between their parts when no letter precedes them (`keystore` and `truststore` excepted) and, for the store and key options, none follows (so a store option spelled with a hyphen is refused; `monkey-…`, `bypass-…` and an identifier that goes on with a verb are not); and a secret given as a value: OpenSSL's `-passin`, `-passout` or `-pass` option with a literal `pass:` source (the next argument, quoted or not, or with the value quoted after the colon as in `pass:"…"`, or a quoted `"pass:"` joined to a literal string or number, by the shell or by `+`, `.`, `..`, `&`, `||`, `~` or `.concat(`, also after a shell line continuation; inside quotes the value may start with spaces; the `env:`, `file:` and `fd:` sources, `stdin` and a shell variable name no value and pass), and a PIN given a value: in environment-variable form with `=` (an upper-case `PIN` that is the name or its last part, or `PIN_VALUE`, with any value of four or more characters), in a PKCS#11 URI's `pin-value` attribute (any literal value), assigned with `=` or `:` in code, YAML, JSON or a compose file's `environment:` map (`pin` in any case, alone, quoted as a key, or as the last part of a name such as `user_pin`, `so-pin` or `SOFTHSM2_SO_PIN`; in camel case after a lower-case letter, such as `userPin` or `soPin`; either with or without a `_code`, `Code`, `_value` or `Value` suffix), or as the value of a `--pin`, `-pin`, `--so-pin` or `--new-pin` option (the next argument, also in an argument list or after a line continuation, or after `=`). In those last three forms a value is a literal when it is quoted (4 to 64 characters; spaces and tabs inside are allowed, but not as the first character, which is also no quote or `$`; a value that is a whole template, `%NAME%`, a printf conversion such as `%04d` or `%(pin)06d`, `%{name}`, `#{name}` or `#{call()}`, a `str.format` field with an optional format spec such as `{name}`, `{0:06d}`, `{10:04d}`, `{0.attr}` or `{config[pin]}`, or one starting `{{` or `{%`, is none) or unquoted with a digit (4 to 64 characters, ending at whitespace); an unquoted value with no digit, a variable (`$PIN`, `${PIN}`, `"$PIN"`) or a template is none, so `pinned`, `spinning`, `pin_length`, YAML's `false`, `null` and `~` and a PIN named without a value pass. The exact lists are `_SECRET_WORDS` and `_SECRET_VALUE_FORMS`, assembled from fragments so the tool does not refuse itself |
  | `text.private-key-hex` | 28 or more bytes of hex (a raw scalar needs no DER structure here) under a private-key label: openssl's `-text` labels for private parts (`priv`, the RSA private exponent, primes, exponents and coefficient, ML-DSA's `seed`), `private-key`, `privKey` and `priv_key` (any case), `d` or `D`, and `SEED` (not `Seed`, which is openssl ecparam's public curve seed), unquoted, with the hex on the label's line or the lines below it (a `0x` prefix, or a YAML block scalar's `\|` or `>` after the colon, allowed), colon- or space-separated or plain, or as any hex dump the scan reads (below) on the lines right under the label; the hex must hold a letter `a`–`f`, so a decimal number (a BigInt literal) passes. `pub`, `modulus`, a certificate's signature and fingerprints have no such label |
  | `text.certify-secret` | a Certify property whose name ends in that word, case-insensitive |
  | `text.jwk-private-member` | a quoted JWK private member followed by a colon (the spec's literal rule) |
  | `text.jwk-member-near-kty` | a JWK private member written loosely (JS object literal, Python dict, YAML: quoted or not, `:` or `=`; or a member assignment such as `jwk.d = "…"`) whose value starts with 16 base64url characters, within 4096 characters of a `kty`; SVG path data (`d="M12 2C…"`) and code such as `const d = new Date()` do not count |
  | `text.jwk-member-key-sized` | `d`, `k` or `priv` written loosely with a base64url value whose length is exactly that of a private scalar or MAC key (32, 48, 56, 57, 64 or 66 bytes), wherever the `kty` is |
  | `text.private-member-assignment` | a member named like a private key, seed or mnemonic (the names of `json.private-member-name`) assigned a quoted value of 32+ base64/hex/base58 characters or 12+ words |
  | `text.cose-key-private` | a COSE_Key private label (-4, or -1 as a byte string for a symmetric key) in CBOR diagnostic notation, near a kty label |
  | `text.putty-key` | a PuTTY key-file header |

- *JSON*: every JSON object or array found anywhere in a text view — a whole file, a line of
  NDJSON, a `<script>` block — is parsed (so escapes and a byte-order mark do not hide a member
  name) and walked. `json.jwk-private-member` refuses a JWK with a private member for its `kty`
  (EC/OKP `d`; RSA `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`; oct `k`; AKP `priv`), or any of those
  members in a JWK-shaped object with no or an unknown `kty`; `json.cose-key-private` refuses a
  COSE_Key projected to JSON with a private label; `json.private-member-name` refuses a member
  named, case-insensitively, `privateKey`/`secretKey` (also with `-` or `_`, and with a
  `Multibase`, `Base58`, `Base64`, `Hex`, `Jwk` or `Pem` suffix), `seed` or `mnemonic`, whose value
  can carry a key (16+ characters, a number of 20+ digits, or a non-empty object or array).
  Every string of 16 or more characters is rescanned, so stringified JSON is parsed again at the
  next level, and a string that is a `z` (base58btc) or `u` (base64url) multibase value is
  decoded; `multibase.private-key` refuses one that holds a multicodec private key (codes
  0x1300–0x13ff, such as `ed25519-priv` or `p256-priv`, with a key-sized payload).
- *CBOR*: a blob that starts like a CBOR item (every published `.mdoc` and `.cwt`, every byte
  string inside one, every tag-24 item), and every text-keyed map holding a `kty` key anywhere in
  a blob, is read with a bounded structural reader that follows the grammar but no tag semantics
  (so a tag `cbor2` cannot interpret, or a shared-reference cycle, hides nothing) and walked:
  `cbor.jwk-private-member` and `cbor.private-member-name` apply the JSON rules to text-keyed
  maps; `cbor.cose-key-private` refuses an integer-keyed map that is a COSE_Key with a private
  label, whatever the encoding width of its labels, kty or lengths; every byte or text string of
  16 or more is rescanned.
- *Encodings*: every base64 or base64url run of 40 or more characters (line breaks allowed, so PEM
  bodies and wrapped MIME count; all four alignments, so a glued prefix does not hide it; a JWT or
  SD-JWT splits into runs at `.` and `~`); every run of base64 pieces of any length joined across
  whitespace, literal or escaped line breaks (`\n`, `\r\n`, `\t`) and backslash line continuations,
  40 or more characters in all (a key wrapped at 1, 4, 8 or 12 characters inside a JSON string, a
  JS template literal or a text file; PEM armour lines are masked first, so a PEM body is decoded
  once, from its first character), unless more than seven eighths of it is lower-case letters
  (prose, D-S01-14); every run of two or more comment or quote lines (`#`, `//`, `>`, a block
  comment's `*`, `;`) that each end in one base64 piece, the first line's other text and every
  prefix stripped (at most 32 spaces or tabs around a prefix), joined and decoded the same way
  (D-S01-16); every complete base64 or base64url value of 8 to 39 characters (standard or URL-safe
  alphabet, padded or not; `=` padding is not read, so a wrong one hides nothing; on its own, or
  joined across line breaks, comment prefixes or from short quoted literals, at every alignment
  whose length can be base64) that decodes to mostly printable text (printable ASCII; for UTF-8,
  printable ASCII counting each character once, or, when it holds a word of four ASCII letters,
  letters, marks, numbers, punctuation and spaces of any script) or that holds `pass`, `pwd` or `pin` in its bytes or its bytes without NULs,
  which the text rules then read, so an encoded key-store secret line is refused whatever the
  script or encoding of the secret (values that decode to binary, such as JWK coordinates, nonces
  and salts, are left alone, D-S01-15, D-S01-16); every hex run of 32 or more bytes (plain or
  `:`-separated); every hex dump of 32 or more bytes joined across its lines (`xxd`, `xxd -p`,
  `hexdump -C`, `hexdump` and `od -x` also read as little-endian 16-bit words, `od -tx1` with or
  without offsets, openssl's wrapped colon-separated bytes: groups of hex digits separated by
  spaces or a colon, the offset column dropped when each offset is the one before plus the bytes
  of the line before, the ASCII gutter and trailing colons dropped, D-S01-16; when the gutter itself
  reads as hex, as xxd prints a row of bytes that are hex digits, each row's data is the bytes its
  offset steps by and what follows after two or more spaces is its gutter, D-S01-17),
  every base32 run of 64 or more characters (either case, all eight alignments), every Base45 run
  (RFC 9285; the Claim 169 QR alphabet) of 60 or more characters, every `z`/`u` multibase run of 40
  or more, every quoted base85 or ascii85 literal of 50 or more, and two or more short quoted
  base64/hex literals joined by `,`, `+` or whitespace alone (a JSON array of fragments, a JS
  concatenation, C's and Python's adjacent literals across lines and backslash line continuations;
  only the decoded bytes are rescanned), and every stretch of 32 or more byte values separated by
  `,` or `;`
  (decimal 0–255, `0x` hex, or Java's signed -128..-1, each optionally cast with `(byte)`: a JS
  array or `Uint8Array`, a Python list, a C or Java initialiser; whitespace and `//`, `/* */` or
  `#` comments of up to 1024 characters may sit on either side of a separator, and a number inside
  a comment is not a value; a list holding a number beyond a byte is split there, and each stretch
  of 32 or more byte values on either side counts on its own) are decoded and rescanned with every
  rule.
- *Compression*: every zlib stream (RFC 1950 header, no preset dictionary) and every gzip member
  (RFC 1952 magic and deflate method; any XFL and OS byte; the scan parses FEXTRA, FNAME, FCOMMENT
  and FHCRC itself and ignores the reserved flag bits and the header CRC, as Python's `gzip`
  module does) is inflated. Its output is rescanned with every rule at offset 0 of a blob, and for
  a gzip member that directly follows a member that counts (the next member of a multi-member
  file), even when cut short or corrupted (the output up to the break counts); at any other offset
  when it ends with a matching checksum (Adler-32; for gzip, CRC-32 and ISIZE). A stream at
  another offset whose checksum is broken or missing has its output, 16 bytes or more, read by the
  binary rules below and decoded no further (D-S01-4, D-S01-6). At offset 0 of every blob
  a raw deflate stream, a raw LZMA2 stream and a `.lzma` stream are tried too, but never on the
  output of one of those three (headerless junk must not snowball); zlib and gzip output has had a
  header checked, so they are tried on it. Each part of a PNG (the
  joined `IDAT` stream, every chunk other than `IHDR`, `PLTE`, `IDAT` and `IEND`) and of a JPEG
  (every marker segment before the first scan) is a blob of its own, wherever the file lives.
  One stream may inflate to at most 8 MiB; more is `scan.limit`.
- *Binary rules*, over the raw bytes and every decoded form:

  | Rule | Refuses |
  |---|---|
  | `bin.pkcs8-private-key` | PKCS#8 PrivateKeyInfo / OneAsymmetricKey DER at any offset |
  | `bin.encrypted-private-key` | PKCS#8 EncryptedPrivateKeyInfo (PBES1, PBES2, PKCS#12 PBE) at any offset |
  | `bin.ec-private-key` | SEC1 ECPrivateKey at any offset |
  | `bin.rsa-private-key` | PKCS#1 RSAPrivateKey (and the OpenSSL DSA form) at any offset; an RSAPublicKey starts with the modulus and is not matched |
  | `bin.pkcs12` | a PKCS#12 PFX at any offset, DER or BER indefinite-length |
  | `bin.key-container-oid` | a PKCS#12 key-bag OID or any PKCS#5 or PKCS#12 PBE (encryption under a secret word) OID |
  | `bin.jks`, `bin.jceks` | a JKS or JCEKS key-store header |
  | `bin.openssh-key` | the binary OpenSSH key-file header |
  | `bin.cose-key-private` | a CBOR COSE_Key map at any offset, in any encoding width, with a private label for its kty (OKP and EC2 `-4` with a `crv` that is an integer or a text string; RSA `-3` to `-12` with a byte-string `n`; Symmetric `-1` as a byte string; AKP `-2`). The `-1` shape check is what keeps random bytes in photos and compressed streams from passing for a key; a map without it (an RSA kty with no modulus, an EC2 kty whose `-1` is a byte string) is not a COSE_Key |
  | `bin.compressed` | a zip, xz, 7z, bzip2, zstd or rar container anywhere in the file, whatever it is called; gzip is inflated and scanned instead (*Compression* above, D-S01-6) |

- Recursion is bounded: at most 8 nested decodes, 96 MiB of decoded content, 2 million JSON and
  CBOR values and 100,000 short base64 values that decode to text per file, a work bound on JSON
  probing, and CBOR nesting up to 400 levels (cbor2's own bound; deeper is not CBOR). Hitting a
  bound is a finding (`scan.limit`), never a silent pass.

**Format rules**, on published files (`site/` only). The allow-list is exactly `.pem`, `.der`,
`.crl`, `.json`, `.cddl`, `.jpg`, `.fac`, `.mdoc`, `.sdjwt`, `.cwt`, `.jwt`, `.png`, `.html`, `.js`,
`.css` (the programme plan's list), `.diag` (CBOR diagnostic notation, S-02's decoded mdoc), `.wasm`
under `site/vendor/` only (S-04's zxing-wasm), plus the extensionless `CNAME` and `.nojekyll`. Each
extension must parse completely as its format:

| Rule | Requires |
|---|---|
| `x509.pem` | `.pem`: CERTIFICATE blocks and whitespace only; every certificate parses as strict DER |
| `x509.der` | `.der`: exactly one DER certificate or CRL, nothing appended |
| `x509.crl` | `.crl`: X509 CRL PEM blocks and whitespace only, or exactly one DER CRL |
| `format.jpeg` | `.jpg`: SOI, well-formed segments and entropy-coded data, EOI as the last two bytes |
| `format.png` | `.png`: signature, IHDR first, valid CRC on every chunk, no compressed text chunk (`zTXt`, compressed `iTXt`), at least one IDAT, nothing after IEND |
| `format.cbor` | `.mdoc`, `.cwt`: one CBOR item (decoded by `cbor2`) and nothing after it |
| `format.fac` | `.fac`: ISO/IEC 19794-5:2005 header (`FAC\0`, `010\0`), record length equal to the file length, every facial block's length consistent, its JPEG strictly valid (or a JPEG 2000 signature), nothing after the last block |
| `format.jwt` | `.jwt`: compact JWS grammar; `.sdjwt`: JWS, `~`-separated disclosures, optional key-binding JWT. Header and payload are JSON objects, disclosures are JSON arrays of 2 or 3, and every decoded part (signature included) is rescanned, however short |
| `format.json` | `.json`: UTF-8 without a byte-order mark, parses as JSON |
| `format.text` | `.cddl`, `.diag`, `.html`, `.js`, `.css`: UTF-8, no NUL bytes |
| `format.wasm` | `.wasm` (under `site/vendor/` only): the WebAssembly magic `\0asm` and version 1 |
| `format.cname`, `format.nojekyll` | `CNAME` is exactly `pki.loremipsum.co.in` (one optional newline); `.nojekyll` is empty |

Publishing a new kind of file is a deliberate change to `tools/leakscan.py`, reviewed as such.
`.txt` and `.md` are not published: nothing in the plan needs them, and free text is where a
secret hides most easily.

### Limits

The scan recognises the encodings above and nothing else. It does not detect, among others:

- a bare value with no key structure around it: a raw 32-byte scalar or seed as hex or base64 is
  byte-for-byte the shape of a SHA-256 digest, and the published material is full of those
  (`trust-list.json`, `vct#integrity`, the issuer's own CDDL comment `; sha256 a91e…`), so a
  private key written that way passes unless a member name, a private-key label in front of its
  hex (`text.private-key-hex`), a multicodec prefix or a JWK/COSE shape gives it away; a hex dump
  of a raw scalar with no label passes too, and so does a labelled one under a label the scan does
  not know or with a line of other text between the label and the hex;
- a key in pixel data, a key split across files or commits, a key encrypted with a key it cannot
  see or masked (XOR with a constant, an added offset), and an encoding it does not decode:
  base32hex, quoted-printable, UTF-7, base85 outside a quoted literal, or an `f` (base16)
  multibase key under a member name that is not a secret name;
- a base64 value shorter than 8 characters (5 bytes or fewer, shorter than every secret word); a
  base64 value of 8 to 39 characters that decodes to binary or to text that is not mostly printable
  (more than one byte in eight outside printable ASCII, tab and line breaks; for UTF-8, more than
  one character in eight outside printable ASCII and, with a word of four ASCII letters, outside
  the letters, marks, numbers, punctuation and spaces of any script) and holds none of `pass`, `pwd` and `pin` (with or
  without NULs between the letters), so a secret named in another script, or written with no
  secret word next to it, passes, as does any binary key of 29 bytes or fewer written as a base64
  value of its own (a symmetric COSE_Key holding a 16-byte key is 21 bytes, 28 characters); and a
  run of joined base64 pieces of which more than seven eighths are lower-case letters (D-S01-14:
  English prose joins into such runs everywhere, and decoding all of it costs seconds per file),
  so a key written in lower-case base32 split into words, or a base64 key interleaved with enough
  lower-case filler, passes;
- compression it cannot recognise: Brotli and raw LZMA1 (neither has a header or a magic number,
  so random bytes "decode" for a while, and every offset of every blob would have to be tried;
  Brotli also has no decoder in the standard library or the pinned requirements), a zstd frame
  whose magic number was stripped, raw deflate or LZMA2 that does not start a blob or a PNG/JPEG
  part (after a one-byte prefix, for instance), and text (a PEM block, a JWK, base64) inside a zlib
  stream or gzip member at a non-zero offset whose checksum is broken: only the binary rules read
  that output;
- a key written as HTML numeric character references (HTML maps `&#128;` to `&#159;` and `&#0;`
  to other characters, so the bytes do not survive the unescaping);
- byte lists in another spelling (measured on a PKCS#8 key; decimal, `0x` hex and `(byte)` casts
  are read): octal (`0o60`, or C's `060`), binary (`0b110000`), a `+` sign (`+48`), a `u` suffix
  (`48u`) or a fraction (`48.0`) on each value; a comment between a cast and its value
  (`(byte) /* c */ 0x30`); a comment between two values whose text is longer than 1024 characters
  (not counting `//`, `#`, `/*` and `*/`); or a list broken into runs shorter than 32 values (one
  key split over two arrays or two statements, for instance);
- escapes in a file that is not UTF-8 when there are fewer than four of them: the file is read
  with the escapes as written, so a binary file holding a key with one to three of its bytes
  escaped (`\x30` for the first `0x30`, say) and the rest raw passes;
- fragments joined in any way other than adjacent quoted literals with `,`, `+` or whitespace,
  base64 pieces separated only by whitespace, escaped line breaks or tabs and line continuations,
  or one base64 piece per comment or quote line: a PEM body split across HTML attributes or JSON
  array members with other punctuation between them (`"MC4C", 1, "AQAw"`), base64 pieces
  separated by a comment or by `=` inside an unquoted value (`c3Rv=cmVw…`; between joined quoted
  literals, `=` is dropped), comment lines with more than one piece each, a prefix the scan does
  not know (`--`, `%`, `REM`) or a `- ` list prefix (YAML or Markdown list items: `-` is a base64url
  character, so it joins the value), an empty comment line inside a run of prefixed lines (it ends
  the run), more than 32 spaces or tabs around a prefix, a Base45 payload split into pieces;
- hex in layouts other than the dumps above: hex on `#` comment lines or other comment or quote
  lines, a dump whose offsets do not step by the bytes of each line (a block that starts with a
  line of other hex, or `od` without `-v` and `hexdump -C`, which write `*` for repeated lines;
  read as written, offsets included, so a key in it passes), octal dumps (`od -b`, `od -o` and
  od's default), byte orders other than big-endian bytes and little-endian 16-bit words
  (`od -tx4`, `xxd -e`, `hexdump -e` formats), an ASCII gutter longer than 80 characters, and
  lines of hex followed by other text with no offset column (the shape of a checksum list, so it
  is not read as a dump, labelled or not); a private-key label with more than 32 spaces or tabs
  before its colon. When a dump's gutter reads as hex, the last row's gutter is told apart from
  data by its length (one character per byte, as xxd prints it); a last row whose gutter starts or
  ends with a space can have its gutter read as data, which puts bytes after the dump's last byte
  but hides nothing before it;
- a credential that does not use one of the secret words or value forms, such as an API token, a
  secret under another name, an OpenSSL secret given with `-k` or in a configuration file, a PIN
  under another name (`passcode`, a token secret), a PIN with no digit that is neither quoted nor
  assigned with `=` under an upper-case name (so a word under an upper-case `PIN` key in YAML or a
  compose file's `environment:` map passes), a quoted PIN value with a leading space, a PIN whose
  value is longer than 64 characters or is on the line after its name, and a PIN given as the next
  argument of an option other than `--pin`, `-pin`, `--so-pin` and `--new-pin` (`--user-pin`, for
  instance; with `=` it is read); gitleaks adds its own rule set for provider tokens and generic
  high-entropy assignments, but it is not a complete list either;
- a COSE_Key or DER structure crafted to defeat the bounded probes (the COSE probe reads at most a
  few hundred CBOR items per candidate map), a COSE_Key whose kty is a text string or an OKP or EC2
  COSE_Key without `crv` (the shape checks of D-S01-4 need them), or a text-keyed CBOR map with a
  secret member name that sits at a non-zero offset of an unstructured blob.

What the rules impose on published content (refusals by design, not leaks):

- no JSON document, JSON Schemas included, may have a member named `d`, `p`, `q`, `dp`, `dq` or
  `qi`: `text.jwk-private-member` is the spec's literal rule and refuses the quoted name followed by
  a colon wherever it appears, and next to `kty` (a schema's `properties` naming both, say)
  `json.jwk-private-member` refuses it too. S-02's `claim169-1` profile schemas name neither;
  `tests/data/claim169-1/` holds byte copies of them (inji-certify `b52147b5`,
  `docs/design/schemas/claim169-1/`) and `PublishedSchemaTests` requires them to scan clean;
- if `@noble/curves` is ever vendored: the round-3 review reports that it carries a truncated
  PKCS#8 DER template (the prefix it puts in front of a raw key), which the DER rules may read as a
  private key. A listing does not switch DER rules off, so that library needs a measured scan
  before it is vendored and, if the template fires, a reviewed change to `tools/leakscan.py`. Not
  measured here: nothing vendors it yet.

## Hooks

The hooks are **required** for every clone ([Local setup](#local-setup-required-for-every-clone),
step 3) but git cannot enforce them: `--no-verify` bypasses every one of them, which is why CI scans
every commit of every push again, and why push protection should be on (repository settings).
`tools/check-hooks.sh` reports whether this clone runs them; S-02's `publish.py` refuses to run
without them.

| Hook | Runs | Scans |
|---|---|---|
| `pre-commit` | before each commit | `--staged`: the index entries the commit would record, read from the index (`git cat-file`), not from disk |
| `pre-merge-commit` | before git records a merge commit (git does not run pre-commit then) | the merged index (`--staged`), then every commit the merge brings in (`--range HEAD..<merged head>`, with listings approved only from origin's main as this clone last saw it: `--approved-only --approved-from refs/remotes/origin/main`; never from another remote's main, which is not the publication, nor from HEAD's own side, which may hold a listing that was never pushed), so a key added and deleted on the other branch is refused, and a branch that lists and vendors a file in its own commits is refused too |
| `pre-push` | before each push | every commit the push sends and every commit and tag message on the way (`--range <remote>..<local>`; for a new branch, every commit not already on the remote's tracking branches), with vendor listings approved only from the remote's main as it was before this push (`--approved-only --approved-from refs/remotes/<remote>/main`); never from the branch's previous tip on the remote (a push every check refused may be that tip) or another branch, whether the remote has it already or gets it in the same push; a ref that is not a commit (a tag pointing at a blob or a tree) is refused; gitleaks over the same commits when it is installed, at the pinned version only |

The hooks approve from main as this clone last fetched it; CI approves from what Pages last
deployed (D-S01-10). A hook has no API token and must work offline, so it cannot ask which commit
Pages deployed. Deployments come from main, so main as fetched holds the deployed commit: with an
up-to-date fetch a hook passes everything CI passes, and it may pass a file whose listing reached
main but was never deployed (a push refused by CI, or one whose Pages run has not finished). CI
and the Pages build refuse that file until a deployment holds the listing; the hooks are the early,
local half of the guard, CI the gate.

A fast-forward merge records no merge commit and runs no hook; the pre-push hook covers it. If
`~/.venvs/vc-trust-samples/bin/python` exists the hooks use it; otherwise say which interpreter to
use:

```sh
LEAKSCAN_PYTHON=~/.venvs/vc-trust-samples/bin/python git commit
```

### History

There is no history baseline: every commit, its message, and every annotated tag must pass every
rule, and `--range` accepts no exceptions. The pre-publication history (two S-01 commits, one of
which predates the round-1 rules) was squashed into a single root commit before the repository was
first pushed (D-S01-2). A local backup ref, `refs/backup/pre-squash`, keeps the old commits in the
owner's clone only. Delete it with `git update-ref -d refs/backup/pre-squash` once the squash is
accepted: before the repository is created, and at the latest right after the first push of `main`
([Repository settings](#repository-settings-apply-when-the-github-repository-is-created)). Never
push it, and never push from this clone with `git push --mirror`, which would.

## CI

| Workflow | Trigger | Steps |
|---|---|---|
| `leakscan.yml` | every push (branches and tags, deletions included) and pull request | `deployed` (every run; the workflow's only `actions: read` and `deployments: read`, and it runs nothing but `tools/ci/pages-deployed.py`, checked out from main whatever the ref or pull request): the commit Pages last deployed (D-S01-11). `leak scan and unit tests` (`contents: read` only; it runs when `deployed` failed too, with nothing approved): full-history checkout; hash-pinned wheels; the range to scan (`tools/ci/push-range.sh`: the pushed commits, the pull request's commits, or the whole history for a new branch, a forced push or a tag) and the published history that approves vendor listings (`push-range.sh --approved-from`, handed with `--approved-only` to the range scan and to both whole-tree scans: what Pages last deployed and nothing else, for main, any other branch, a tag and a pull request alike, D-S01-10); gitleaks over that range and over the tree; `leakscan.py --range` over that range; for a pushed tag, `leakscan.py --range <pushed object> --exclude-remote origin` (the tag object chain, each message scanned and a tag naming a blob or a tree refused, and any commit the tag brings that no branch has). The pushed object is `github.event.after`, not the ref: actions/checkout fetches an annotated tag again as `+<commit>:refs/tags/<name>`, so in the clone the ref names the commit, while the tag object stays in the object store. The step fails when that object is missing or is not a 40- or 64-digit object name; for a lightweight tag it also reads the remote's ref back with `git fetch` and scans it if it has become a tag object. A push that deletes a tag (`after` all zeros, or `deleted` in the event) sends no object: the step says so and passes. Then the whole-tree scan; unit tests (the pre-push hook test runs that same gitleaks binary); the whole-tree scan again, so a stray test artefact fails the build (one git would commit: an untracked file git ignores outside `site/` is skipped, D-S01-17) |
| `sweep.yml` | daily (`schedule`) and by hand (`workflow_dispatch`) | `deployed`, as in `leakscan.yml`. `sweep every ref` (`contents: read` only): full-history checkout and `tools/ci/sweep.sh`: fails on any ref `git ls-remote origin` lists outside `refs/heads/`, `refs/tags/` and GitHub's `refs/pull/<n>/head` and `refs/pull/<n>/merge`; scans every branch's whole history, every tag with `--range <tag> --exclude-remote origin`, and every pull request head (fetched as `refs/leakscan/pull/<n>/head`) with `--exclude-remote origin`, listings approved from what Pages last deployed (D-S01-8, D-S01-13); then gitleaks over `--all`, pull request heads included |
| `pages.yml` | push to `main`, manual dispatch | `deployed`, as in `leakscan.yml` (a failed lookup builds nothing); `build`: the guards listed under [Layout](#layout-pages-serves-site-not-the-repository-root), then upload `site/`; vendor listings approved, in the history scan and in both tree scans, only from what Pages last deployed (`push-range.sh --approved-from`), on every run, never from the run's own commit, from main before the push or from the tree's own manifest (D-S01-7); `deploy`: needs `build`, deploys from `main` only |

**The sweep stops after 60 days without activity.** GitHub's documentation: "In a public
repository, scheduled workflows are automatically disabled when no repository activity has
occurred in 60 days", and a disabled workflow runs on no event at all. That is why the sweep is a
workflow of its own: `leakscan.yml` and `pages.yml` have no schedule, so they keep scanning every
push, pull request and deployment. To notice it, look for the banner on the `sweep` workflow in
the Actions tab, or ask for its state (`active` while it runs; `disabled_inactivity` once GitHub
has disabled it):

```sh
gh api repos/OWNER/REPO/actions/workflows/sweep.yml --jq .state
gh workflow list --all
```

To re-enable it, use **Enable workflow** on that page or `gh workflow enable sweep.yml`, then run
it once by hand (`gh workflow run sweep.yml`): refs pushed while it was disabled have not been
swept.

### Pages lockout

Every workflow approves vendor listings only from the commit `tools/ci/pages-deployed.py` finds:
the head of the newest successful `pages.yml` run on main with a successful `github-pages`
deployment of that commit. If that history is ever lost (the repository is re-created or moved,
its workflow runs or deployments are deleted, or every recent candidate fails the check),
the lookup finds nothing, `DEPLOYED` is empty and nothing is approved. That is fail-closed by
design, and it locks Pages out once a vendored library is in history: every run scans the whole
history, so every commit that vendored a file is refused, the Pages build never passes again, and
no new deployment can restore the lookup. The `deployed` job's log then says
`last deployed: nothing`, and every scan refuses the vendored files.

Recovery is a reviewed commit on main, nothing else (D-S01-12):

1. Pick the commit B to approve from: the newest commit on main whose history you have reviewed
   and that holds the listings, normally the one Pages served last. Check it locally:
   `python3 tools/leakscan.py --range B --approved-only --approved-from B` must be clean, and every
   vendored file must still match its upstream release.
2. In one commit on main, through the usual review, set `BOOTSTRAP = "<B, all 40 digits>"` in
   `tools/ci/pages-deployed.py`. While the lookup finds nothing, every workflow then approves from
   B (each `deployed` job runs the script as checked out from main, so a branch or a pull request
   cannot set it for itself); the push's Pages run passes and deploys.
3. In the next commit, set `BOOTSTRAP = ""` again. The lookup now finds that deployment, and the
   script warns on every run while both are set.

Why not a `workflow_dispatch` input or a repository variable: GitHub's documentation says anyone
with write access to a repository can create its variables and run its workflows, so either would
be an approval that skips the review a change to main gets; whoever can change main can already
change the guard itself, so a reviewed commit adds no new way in. Main's root commit, the other
fixed anchor, lists no library, and a signed tag would need a signer key pinned in the repository
and kept somewhere. By default `BOOTSTRAP` is empty and nothing is approved.

## Decisions

Recorded here for S-01 review rounds 2 to 8 (2026-12-07); the coordinator copies them to
the inji-certify decision log.

- **D-S01-1 — Vendored libraries get a narrower rule set through a sha256 manifest in
  `tools/vendor-manifest.txt`, and a listing counts only once it is published.** S-04 vendors
  `pkijs`, `@peculiar/x509`, `@owf/mdoc`, `zxing-wasm` and `barcode-detector`, whose sources use
  the secret words, hold JSON-quoted members named like JWK private members in objects that are no
  JWK, keep 64-hex digests in one-letter minified variables and spell PEM labels in string
  constants. A file listed by its exact path (under `site/vendor/` only) and the sha256 of its
  bytes is scanned with every rule; five word and literal rules are narrowed for it
  (`VENDOR_NARROWED_RULES`) and none is switched off (`VENDOR_OFF_RULES` is empty):
  `text.private-key` needs a BEGIN line with a base64 body; `text.encrypted-key` needs a
  `Proc-Type: 4,…` header; `text.secret-word` needs a member or variable named with a secret word
  and assigned a quoted value of six or more characters that is not itself a secret word (an
  option name, a message or a constant holding the word passes; a key-store secret written into an
  option does not); `text.jwk-private-member` needs the quoted `d`, `p`, `q`, `dp`, `dq` or `qi`
  to hold a string that starts with 16 base64url characters (a number passes); and
  `text.jwk-member-key-sized` applies as it is, except that an all-hex value in a template literal
  does not count (`zxing-wasm`'s `dist/cjs/full/index.js` keeps a 64-hex digest that way; the
  same digits in a quoted string do count). `text.certify-secret` stays on. Measured on the five
  packages as published on npm (pkijs 4.0.1, @peculiar/x509 3.1.0, @owf/mdoc 0.11.0, zxing-wasm
  3.1.8, barcode-detector 3.2.5; their 29 `.js`, `.mjs`, `.cjs` and `.wasm` files, npm integrity
  verified): unlisted, they trip `text.secret-word`, `text.jwk-private-member`,
  `text.jwk-member-key-sized` and the two PEM markers and nothing else (10 findings); listed, they
  scan clean. The other rules stay as they are, the loose-syntax ones included
  (`text.jwk-member-near-kty`, `text.private-member-assignment`, `text.cose-key-private`,
  `json.private-member-name`, `cbor.private-member-name`), so a listed file still refuses a JWK
  or a lone private member written as code (quoted or not, near a `kty` or with a key-sized
  value, a 64-hex value in a string included), a seed, a key-store secret assigned to an option,
  a Certify secret property, PEM blocks, DER structures, key stores, COSE_Keys, JWKs that parse as
  JSON or CBOR, multicodec keys and everything decoded or inflated. Round 4 measured the review's
  twelve listed repro files: all twelve are refused (round 3's scanner refused seven).
  *Why `tools/` and not `site/vendor/MANIFEST.sha256`:* the manifest configures the guard, not the
  publication, so it is reviewed with `leakscan.py`, is not served by Pages, and does not add an
  extension to the published allow-list; its `sha256sum` format still lets anyone run
  `shasum -a 256 -c tools/vendor-manifest.txt`.
  *Why it is not self-approving:* a listing only narrows those five rules, never a key-material
  rule; a file that is not listed, or whose bytes no longer match, gets every rule; an entry
  outside `site/vendor/`, a duplicate or a malformed line voids the whole manifest
  (`vendor.manifest`, reported by the scan of the push that records it); and `--range` takes
  listings only from history published before the range: every line of every version of the
  manifest reachable from the range's base or from an `--approved-from` revision. The hooks and
  CI pass published history only, with `--approved-only`, so never the range base or another
  branch: the pre-push hook passes `refs/remotes/<remote>/main` as it stood before the push (git
  moves it only on a fetch or after a successful push), the pre-merge-commit hook origin's main
  and not HEAD's side; CI passes, in every run of every workflow (main, any other branch, a tag, a
  pull request, the sweep and every Pages build), the commit Pages last deployed from main
  (`tools/ci/pages-deployed.py`, D-S01-7, D-S01-10, D-S01-11). So a listing takes effect once
  Pages has deployed it: push the listing to main, wait for its deployment, then push the file,
  on main or on any branch. Locally, `--staged` and tree scans judge content that is not pushed
  yet and read the manifest next to it; the pre-push hook and CI judge it again when it is pushed,
  and CI's tree scans take CI's approvals, not the tree's manifest. Every published version
  counts, so an old line still approves the bytes it named: upgrade a library under a new
  versioned path (`site/vendor/pkijs-4.0.2/…`) and drop the old line, never change bytes under a
  path that stays listed. The listing stays a visible change to the guard, reviewed like a change
  to `leakscan.py`. `.wasm` is published only under `site/vendor/`
  and must start with `\0asm` version 1.
- **D-S01-2 — No history baseline; the history was rewritten once, before the first push.** The
  baseline let `--range` accept reviewed findings in old blobs, which is a list a committer can
  extend in the same commit as the finding. Nothing had been pushed, so the two S-01 commits were
  replaced by one root commit holding the final tree; the baseline file and its code are gone.
  From now on history is append-only and must be clean commit by commit.
- **D-S01-3 — CBOR is walked with our own bounded structural reader, not with `cbor2`'s decoded
  objects.** `cbor2` applies tag semantics (dates, regular expressions, MIME messages, shared
  references that can build cycles) and rejects what it cannot interpret, so a crafted tag would
  stop it from reaching a key next to it. The reader follows only the CBOR grammar, with the same
  400-level nesting bound as `cbor2`. `cbor2` stays the strict validator of published `.mdoc` and
  `.cwt` files (`format.cbor`).
- **D-S01-4 — Junk must not become a finding.** Decoders that accept almost any input (raw
  deflate, raw LZMA2, the structural CBOR reader) produce output from random bytes now and then,
  and a chain of such output used to reach the nesting bound (`scan.limit`). So a zlib stream or a
  gzip member away from offset 0 is decoded further only with a valid checksum (Adler-32; CRC-32
  and ISIZE) or as the next member of a multi-member gzip file that counts; without one, its
  output gets the binary rules (key structures, which random bytes do not form) and nothing else
  (round 4: a key behind one broken byte of a trailer is no longer missed). Headerless decoders
  never run on their own output, raw LZMA1 is not tried, and a COSE_Key needs the member its kty
  makes mandatory (`crv` or `n`). Measured on 12,000 random binaries of 64 bytes to 64 KiB (about
  175 MB, four fixed seeds): no finding. Re-measured in round 4 on 12,000 more (393 MB, seeds
  1952 to 1955, a third with gzip and zlib headers planted at random offsets): no finding, and on
  seed 1952 the round-3 scanner takes about as long (97 s against 100 s).
- **D-S01-5 — `seed` and `mnemonic` are secret member names.** Only an exact (case-insensitive)
  member name counts, and only with a value that can carry a key, so `faceSeed`, `"seed": 42` or
  `"seed": null` pass; a published sample that needs a seed for its procedural face names it
  otherwise.
- **D-S01-6 — gzip is inflated and scanned, not refused by its header.** Round 2 refused a gzip
  header in `bin.compressed` and never read the member, and its header pattern allowed only XFL 0,
  2 or 4 and OS 0–13 or 255: a member that zlib 1.2.12 or later writes on Apple (OS 0x13), one with
  OS 0x0e or XFL 0x01 passed unread, at offset 0 or inside any decoded blob. Widening the pattern
  would still refuse without reading, and RFC 1952 lets an encoder put any value in XFL and OS. So
  `bin.compressed` no longer names gzip; every member whose magic and method (deflate) are right is
  inflated and rescanned with every rule, under D-S01-4's junk rule: at offset 0, or right after a
  member that counts, even when cut short; elsewhere when its CRC-32 and ISIZE verify, and
  otherwise with the binary rules on its output. The header is parsed by the scan, not by zlib
  (round 4): zlib refuses a member with a reserved flag bit set or a header CRC that does not
  match, and Python's `gzip` module reads both, so a member written that way passed unread. The
  cost: a gzip member that holds nothing secret is no longer refused for being one. Measured: all
  24 gzip cases of the round-3 review's corpus are refused by a key rule; round 2's scanner, run
  on macOS (where Python's `gzip` module writes OS 0x13), reported none of them. Round 4: all 61
  files of the round-4 review's gzip corpus are refused (the round-3 scanner refused 42). The
  false-positive corpus and the vendored libraries scan as before.
- **D-S01-7 — The Pages build, and main's own leak-scan job, approve vendor listings only from
  what Pages last deployed.** Round 4 approved main's run and the Pages build from main before
  the push (`BEFORE`). The round-5 review showed that `BEFORE` is not a judged commit: a push P1
  (with `--no-verify`) that adds a listing and `site/vendor/lib.js` holding a key-store secret in
  a comment is refused by every check, and an empty push P2 on top of it was approved from P1
  (P1's listing is in `BEFORE`'s history, and the tree scans read the tree's own manifest), so it
  deployed. The same happens when P1's Pages run never ran: the `pages` concurrency group keeps one
  pending run and replaces it with the next. A deployment is the one commit known to have passed
  the whole build, so the build now reads the latest successful `github-pages` deployment from
  main on every run (`pages-deployed.py`; `deployments: read` on the build job) and approves
  listings from its history alone (`push-range.sh --pages`, `--approved-only`), in the history
  scan and in both tree scans (in a tree scan, `--approved-from` replaces the tree's manifest).
  By induction, the first deployment approved nothing and each later one passed the full scan with
  the listings of the one before, so a listing narrows a file only once a deployment holds the
  listing, never in the push that adds it. `leakscan.yml` on main follows the same rule, in the
  range scan and both tree scans, so main's check does not go green on P2 while Pages refuses it,
  and the check that branch protection requires is never what approves; the lookup runs in a
  separate `deployed` job with `deployments: read`, so the job that runs the unit tests and the
  scanned content keeps `contents: read` only. If the lookup fails, `DEPLOYED` is empty and
  nothing is approved, which only refuses more (and the failed job shows). Round 6 extended the
  rule to every other ref and to pull requests (D-S01-10) and changed how the deployment is found
  (D-S01-11). The cost: a listing must be deployed before its file is pushed (a file pushed
  earlier is refused by every check, and passes on the next Pages run after the deployment). History is append-only (D-S01-2); a rewrite that drops the deployed commit
  from every branch leaves nothing approved until that commit is fetched again, so keep it
  reachable (a tag) if a rewrite ever happens.
- **D-S01-8 — A scheduled sweep scans every branch and tag.** GitHub creates no push event for
  tags when more than three are pushed at once, and none for a push whose head commit asks to
  skip CI, so no push-triggered job sees those refs. A `sweep` job, daily and on manual dispatch
  (`sweep.yml` since round 6, D-S01-13): gitleaks over `--all`, and `tools/ci/sweep.sh`, which
  scans every branch's whole history and every tag with `--range <tag> --exclude-remote origin`
  (the tag chain and its messages, a tag that names a blob or a tree, and the commits no branch
  has), approving listings from what Pages last deployed (D-S01-7). The job has `contents: read`
  only and pinned actions. A tag that no push event reported is public until the next sweep; the
  tag ruleset (repository settings) is what keeps one from being pushed at all.
- **D-S01-9 — Byte escapes count from four, octal included, and a UTF-8 file is also read one
  code point per byte.** Round 4 read an escaped string as bytes when the file was UTF-8 or a
  view held 16 byte escapes. The round-5 review's corpus (`genesc.py`) showed three gaps: a binary
  file holding a key as 8 to 15 escapes among raw bytes, a Python `repr` or a `JSON.stringify` of
  DER that writes U+00A1 to U+00FF as themselves (two bytes each in UTF-8), and C octal escapes.
  Now octal escapes `\0` to `\377` are unescaped; a view with four or more `\xXX`, `\u00XX` or
  three-digit octal escapes is read as bytes (a lone `\0` or a one- or two-digit octal escape does
  not count toward the four: a regex backreference or a stray backslash in binary data is as
  likely); and a file that is not ASCII and is UTF-8 (or holds four such escapes) is decoded as
  UTF-8, unescaped and read one byte per code point. Measured: the review's 28 `genesc.py` files
  and a wider corpus of 540 (20 keys; 4 to 16 escapes, PKCS#8 and SEC1; reprs, one with a stray
  byte that is not UTF-8; octal; byte lists with comments) are all refused (4e88ace3 refused 20
  and 194). The false-positive corpus (`gen_fp.py`) and the vendored libraries, listed and
  unlisted, give exactly the findings they gave before; the vendored libraries scan about 0.3 s
  slower (4.2 to 4.3 s instead of 3.9 to 4.0 s over two runs: the UTF-8 view of the JS files that
  hold non-ASCII; the `.wasm` files hold no byte escapes). Random binaries: 3,000 (178 MB, seeds 2101 and 2102) with 4 to 63 escapes planted
  in each give no finding and scan about twice as slowly as on 4e88ace3 (each one now takes the
  escape views); 400 without planted escapes (23 MB, seed 2201) give no finding in the same time.
- **D-S01-10 — Every ref and every pull request approves vendor listings from what Pages last
  deployed, and nothing else.** Round 5 kept, for any ref but main, the ref's previous tip
  (`BEFORE`) and origin/main, and for a pull request its base and origin/main, because nothing
  deploys from them. The round-6 review's repro (`br.sh`): push P1 to `feat`, listing
  `site/vendor/lib.js` and adding it with a key-store secret in a comment (red), then an unrelated
  P2 (green: approved from P1). The same holds for a listing pushed to a branch and then the file
  (both green), for a pull request opened on top of such a branch, and for a tag or a new branch
  on top of a refused push to main (approved from origin/main). A green check on any of them says
  the content passed when it did not. Now `push-range.sh --approved-from` prints `DEPLOYED` alone
  for every event, the `deployed` job runs on every event (in `leakscan.yml`, `sweep.yml` and
  `pages.yml`), and an empty `DEPLOYED` approves nothing. The `deployed` job checks out main and
  runs `pages-deployed.py` from it, so the job that holds `actions: read` and
  `deployments: read` never runs a branch's or a pull request's code. The hooks drop the range
  base too (`--approved-only`, the pre-push hook) and every remote's main but origin's (the
  pre-merge-commit hook), and still approve from main as fetched rather than from the deployment:
  a hook has no API token and must work offline; main as fetched holds the deployed commit, so
  with an up-to-date fetch a hook passes everything CI passes and may pass a file CI then refuses
  ([Hooks](#hooks)). The cost: a library can be tried on a branch only after its listing is
  deployed, as on main.
- **D-S01-11 — The commit Pages last deployed is the head of the newest successful `pages.yml`
  run on main that has a successful `github-pages` deployment.** Round 5 read the newest
  `github-pages` deployment from ref `main` with any `success` status. Any job naming
  `environment: github-pages`, or a deployment created through the REST API, could set it; a tag
  named `main` reports the same short ref; and the lookup could make up to 1,000 status requests
  (ten pages of deployments, one request each) while reading only the first 100 statuses. Now
  `pages-deployed.py` lists `GET /repos/{owner}/{repo}/actions/workflows/pages.yml/runs?branch=main&status=success`
  (`actions: read`), keeps a run only when its event is `push` or `workflow_dispatch`, its
  `head_branch` is exactly `main` or `refs/heads/main`, its status `completed`, its conclusion
  `success` and its `head_sha` 40 hex digits, newest first by `created_at`, and requires a
  `github-pages` deployment of that sha from ref `main` or `refs/heads/main` with a `success`
  status (`deployments: read`). A manual `pages.yml` run on a tag named `main` reports
  `head_branch` `main` but deploys nothing (its deploy job needs `refs/heads/main`), so the
  cross-check refuses it. The five newest commits are tried in turn, and at most 23 requests are
  made: three pages of 100 runs (a later page only when the earlier ones hold no candidate), then
  per commit one page of deployments and the statuses of its three newest. A newer deployment
  marks an older one `inactive`, and GitHub keeps a deployment's earlier statuses for 90 days only,
  so an older commit may fail the check; the newest deployment's `success` is its latest status.
  Any HTTP error, an answer that is not the documented JSON shape, or a 24th request exits non-zero
  and approves nothing. Only `deployed` jobs hold `actions: read` and `deployments: read`; the
  Pages `build` job is back to `contents: read`. Measured against a local stand-in for the API
  (`PagesDeployedTests`); not yet against GitHub, as the repository does not exist yet.
- **D-S01-12 — A lost deployment history is recovered by one reviewed commit on main.** With no
  verified deployment, `DEPLOYED` is empty, nothing is approved, and once a vendored library is
  in history the Pages build refuses every run, so Pages can never deploy again by itself. The
  recovery value is `BOOTSTRAP` in `tools/ci/pages-deployed.py`: empty by default; when set to
  the full name of a commit on main, it is printed only when the lookup finds nothing, never over
  a verified deployment, and never when the API fails. It is set in one reviewed commit and
  cleared in the next ([Pages lockout](#pages-lockout)). A `workflow_dispatch` input or a
  repository variable was rejected: GitHub's documentation says anyone with write access can set
  repository variables and run workflows, so either would approve without the review a change to
  main gets. Every `deployed` job runs the script from main, so a branch or a pull request cannot
  set `BOOTSTRAP` for itself.
- **D-S01-13 — The sweep fails on refs it does not scan, scans pull request heads, and runs in a
  workflow of its own.** Round 5's sweep saw only what actions/checkout fetches (`refs/heads/*`
  as `refs/remotes/origin/*`, and `refs/tags/*`); a backup ref pushed by `git push --mirror`,
  `refs/notes/*` or any other namespace went unseen, and a fork's pull request commits are on no
  branch. `sweep.sh` now lists `git ls-remote origin` and fails, naming each, on any ref other
  than `HEAD`, `refs/heads/*`, `refs/tags/*`, `refs/pull/<n>/head` and `refs/pull/<n>/merge`;
  fetches every advertised pull request head as `refs/leakscan/pull/<n>/head` (outside
  `refs/remotes/origin`, so `--exclude-remote origin` does not skip it) and scans the commits no
  branch has; and fails when a head it lists cannot be fetched. gitleaks over `--all` runs after
  it, so it covers those heads too. A merge ref is GitHub's merge of a head into its base and
  brings nothing else. GitHub disables a public repository's scheduled workflows after 60 days
  without activity, and a disabled workflow runs on no event at all, so the sweep moved from
  `leakscan.yml` to `sweep.yml`: the push and pull request scan has no schedule and is never
  disabled that way ([CI](#ci) says how to notice and re-enable the sweep).
- **D-S01-14 — Base64 is joined across line breaks, escapes and whitespace with no minimum per
  line, PEM armour is masked first, and a joined run that is prose is not decoded.** Round 7 showed
  an Ed25519 PKCS#8 key, base64-encoded and wrapped at 8 characters inside a JSON string (and at 4
  or 12, and P-256 and RSA keys), passing the pre-commit, pre-push (with gitleaks 8.30.1) and
  pre-merge-commit hooks, every scan of the Pages build and the sweep: a run was joined across a
  line break only when each line held 16 or more characters. A second pass now joins pieces of any
  length separated by whitespace, literal line breaks, the escapes `\n`, `\r` and `\t`, and
  backslash line continuations, and decodes the joined characters, 40 or more, at all four
  alignments like any other run. The joined characters are what is left once the gaps are removed,
  not the alphabet characters of the run: an escape's letter (the `n` of `\n`) is no part of the
  value. A file that is not UTF-8 is unescaped once, so in it this gap is what reads a key whose
  line breaks are escaped twice (`\\n`); a UTF-8 file's unescaped view is rescanned and unescaped
  again. A mutation check found that a draft took the letters for base64 and missed the
  twice-escaped key. The first pass is unchanged (contiguous runs and lines of 16 or more, decoded
  as written), so the offset-0 probes of raw deflate, LZMA2 and CBOR see the bytes they saw before,
  and a joined run that spans exactly a first-pass run is not decoded twice. Before either pass,
  every `-----BEGIN …-----` and `-----END …-----` line is replaced with dots of the same length:
  `-` is base64url, so `CERTIFICATE-----` is a 16-character line that joined the body; a draft
  without the mask decoded every PEM body twice (+110 % on the PKI corpus), and the base tool
  missed raw deflate base64-encoded under a CERTIFICATE armour because the decoded run started
  inside the label, not at the deflate stream (now refused, with a test). A joined run of which
  more than seven eighths are lower-case letters is prose and is not decoded: words separated by
  spaces join into runs everywhere, and a draft that decoded them took 20 s on 8 MiB of prose (the
  base tool 1.9 s, this one 2.8 s). Base64 of any key is about 40 % lower-case letters, and a
  40-character run of random base64 is more than seven eighths lower-case with a probability of
  about 10<sup>-10</sup>. A joined run starts only where a piece starts (a lookbehind); a draft without
  it backtracked quadratically (40 s on the five vendored packages), and an 80,000-character token
  is now matched in about a millisecond (the test allows two seconds; without the lookbehind it
  fails). Its quantifiers are possessive as well, three to four times faster on adversarial text
  but not needed for linearity: every gap starts with a character outside the alphabet.
- **D-S01-15 — Short base64 values are decoded when they decode to text, so the text rules read
  them.** Round 7 showed a key-store secret word and a seven-character value, base64-encoded (24
  characters), passing every guard: nothing under 40 characters was decoded. Every complete base64
  or base64url value of 8 to 39 characters is now decoded: a token with no base64 character on
  either side, a joined run under 40 characters, or short quoted literals joined by `,` or `+`;
  standard or URL-safe alphabet; padded or not, the `=` padding not read; at all four alignments
  whose length can be base64 (not one more than a multiple of four), so a glued prefix does not
  hide it. A draft that let the padding choose the alignment passed the review's secret with `==`
  where `=` belongs (the only valid alignment was then a wrong one), with or without a glued
  prefix; a mutation check found it. Its bytes are kept only when they are mostly text: at most one
  byte in eight outside printable ASCII, tab, CR and LF (for valid UTF-8, one character in eight,
  each non-ASCII character counting as one). That decoded text is rescanned with every rule, the
  text rules included, and is decoded further (base64 of the base64 is refused). Eight characters
  are six bytes, the length of the shortest secret word. JWK coordinates, nonces, salts, digests
  and key identifiers decode to binary and are left alone, so no binary value is rescanned through
  this path; minified identifiers rarely decode to text, and when they do the text rules find
  nothing in it. A file may hold at most 100,000 short values that decode to text; more is
  `scan.limit`, never a silent pass (330,000 unique encoded `k=v` values in 8 MiB stop there in 4.5
  s). Measured, base tool against this one, best of three `--tree` runs on one machine: the five
  vendored packages of D-S01-1 unlisted 3.8 s → 4.8 s and listed 3.9 s → 4.8 s; a wider vendor set
  an earlier round measured (jose, noble, cbor-x, asn1js and the Claim 169 libraries too) unlisted
  4.5 s → 5.5 s and listed 4.6 s → 5.6 s; four `gen_fp.py` corpora 0.34–0.39 s → 0.36–0.41 s; real
  certificates and CRLs (macOS system roots as PEM, DER and one bundle, the system's
  `/etc/ssl/cert.pem` with its text, the inji-certify PKI fuzz corpus and trust-anchor test files,
  generated P-256, P-384 and RSA CRLs of up to 5,000 entries as PEM and DER, an `x5c` JSON chain)
  4.9 s → 5.6 s; the inji-certify goldens and the Claim 169 schemas 0.12 s → 0.13 s. Every corpus
  gives exactly the findings it gave before (by-design refusals only: `.mjs`, a schema naming `d`,
  and noble's hex PKCS#8 P-256 header template, which the binary rules read as a key structure);
  the most short text decodes in one file is 285 (`pkijs`'s bundle), and none of them is a finding.
- **D-S01-16 — Short values that decode to text in any script, hex dumps, labelled private hex,
  secrets given as values and base64 behind comment prefixes are read; the joiners cost what the
  content they decode costs.** Round 8 showed five gaps, each passing leakscan and gitleaks 8.30.1.
  (A) A key-store secret line whose value is not ASCII (`Grüßé77!`, a CJK or a Devanagari value),
  base64-encoded in 24 to 39 characters: D-S01-15 kept a short decode only when at most one byte in
  eight was outside printable ASCII, and every non-ASCII character is two or three bytes of UTF-8. A
  short decode is now also kept when it is UTF-8 with a word of four ASCII letters and at most one
  character in eight outside the letters, marks, numbers, punctuation and spaces of any script, or
  holds `pass`, `pwd` or `pin` in its bytes or in its bytes without NULs (UTF-16); the old test (for
  UTF-8, at most one character in eight outside printable ASCII) still applies, so nothing the base
  tool kept is dropped. A decode with none of these, such as a JWK coordinate, a nonce, a salt or a
  name in another script with no ASCII word, is still left alone, and the 100,000 short-text cap
  still bounds the work (8 MiB of short values that each decode to a CJK name with an ASCII word, or
  of random bytes holding a hint, stop there as `scan.limit`). (B) A private key written as a hex
  dump: openssl's `-text` `priv:` block, `xxd -p`, `xxd`, `hexdump -C` and `od -An -tx1` of PKCS#8
  DER or of a raw scalar. Hex was read only within a line. Every block of consecutive lines of hex
  groups is now joined and decoded. The offset column is dropped only when each offset (hex or
  octal, all of one width) is the one before plus the bytes of the line before; with no such column,
  a block whose lines carry other text after the hex is a list of digests and names (`SHA256SUMS`),
  not a dump, and is skipped: a draft that joined those lines took 32.4 s instead of 25.6 s on 8 MiB
  of checksums. Four-digit groups with no gutter (`hexdump`, `od -x`) are also read as little-endian
  16-bit words; a draft that swapped `xxd`'s two-byte groups too, which are in byte order, spent 4.5
  s more on 8 MiB of `xxd` output (28.6 s). A raw scalar has no DER structure, so 28 or more bytes
  of hex with a hex letter under a private-key label (openssl's `priv`, the RSA private exponent,
  primes, exponents and coefficient, ML-DSA's `seed`, `private-key` and `d`; 28 is a P-224 scalar,
  and a 32-byte scalar whose leading zero bytes are dropped stays above it) are
  `text.private-key-hex` on the label alone, in openssl's layout or in any dump the scan joins. The
  rule looks for the colon first and back at most 48 characters for the label, one scan for a
  literal rather than a pattern tried at every position. `pub`, `modulus`, a certificate's signature
  block, fingerprints, lockfile and manifest hashes, git object names and the vendored libraries
  have no such label: a corpus of 72 such files (git logs and raw objects, `Cargo.lock`, `go.sum`,
  `package-lock.json`, `yarn.lock`, `poetry.lock`, `SHA256SUMS`, this repository's workflows with
  their pinned SHAs, Unicode names, and `x509 -text`, `asn1parse`, public-key `-text`, fingerprint
  and `xxd`, `hexdump -C` and `od` dumps of Ed25519, P-256, P-384 and RSA certificates and CRLs)
  gives the base tool's findings, two commit messages in a git log that name the secret word. (C)
  The key-store options spelled with a hyphen, OpenSSL's `pass:` source, keytool's `pwd`
  abbreviations and PINs given values: the word rule now has the `pwd` forms and the hyphen and
  underscore forms with letter boundaries, and four value forms (`_SECRET_VALUE_FORMS`) read an
  OpenSSL option with a literal `pass:` source and a PIN with a value, in environment-variable form,
  in a PKCS#11 URI or in code, while `pinned`, `spinning`, a PIN read from a variable and the `env:`
  and `file:` sources pass. The word rule was case-insensitive, and Python's `re` finds no literal
  prefix in such a pattern, so it tried it at every position; it is now written with explicit case
  classes (with the characters case folding adds: U+0130, U+0131, U+017F and U+212A) behind one
  class of first letters, which `re` skips to, and a fuzz test holds it to the case-insensitive
  pattern. The code form's lookahead is bounded at 64 characters: a draft without the bound was
  quadratic (167 s on one adversarial line). (D) Base64 wrapped at fewer than 40 characters a line
  behind a comment or quote prefix (`#`, `//`, `>`, a block comment's `*`), or as adjacent string
  literals on separate lines with nothing between them: the joiner of D-S01-14 stopped at the prefix
  and the literal joiner wanted `,` or `+`. Each block of two or more such lines now has its
  prefixes replaced with spaces of the same width before the base64 passes run, as PEM armour is, so
  the block is decoded once by the joiners that exist; a draft that decoded the blocks in a pass of
  their own took 50 s on 8 MiB of prefixed base64 (the base tool 21 s). Literals separated by
  whitespace alone are joined. (E) This file said a joined run is not decoded when at least seven
  eighths of it are lower-case letters, while the code decodes one at exactly seven eighths and
  skips it only above; the text now says "more than seven eighths" everywhere, and a test holds it.
  Measured against the base tool (`a394ac05`), best of three `--tree` runs (five for the vendored
  packages): the five vendored packages of D-S01-1 unlisted 5.44 s → 5.51 s and listed 5.50 s → 5.57
  s (the narrowed words rule, compiled case-insensitively, had made the listed run 5.79 s; it now
  has the first-letter class too, held to the case-insensitive pattern by a fuzz test), two
  `gen_fp.py` corpora 0.40 s → 0.41 s and 0.36 s both, the 72-file corpus above 4.17 s → 4.33 s (its
  certificate dumps are now decoded), all with the base tool's findings; a reproduction of round 8's
  cases (89 keys and secrets, 11 negatives) is caught 89 times (the base tool 4) with no negative
  refused. On 8 MiB worst cases, one run each, the cases the base tool already decoded are
  unchanged: random text 16.9 s → 17.0 s, random base64 words 40.5 s → 40.3 s, prose 2.4 s both,
  encoded `k=v` values 10.2 s both (both stop at the short-text cap), checksum lines 25.7 s → 26.1
  s, unprefixed base64 lines 30.4 s → 29.7 s, the bytes of a dump as one hex string 10.0 s → 9.6 s.
  Layouts the base tool did not decode now cost what the content they decode costs: `xxd` of 3 MiB
  of random bytes 17.1 s → 24.3 s, `hexdump -C` 21.5 s → 24.0 s and `od -tx1` 6.4 s both;
  `#`-prefixed base64 lines 20.2 s → 31.8 s; short prefixed values 3.5 s → 24.5 s (unprefixed: 24.8
  s and 23.6 s); short literals on separate lines 3.5 s → 25.4 s (unquoted: 34.6 s and 34.5 s).
  Nothing is slower than the base tool's slowest case. 8 MiB of openssl-style `pub:` blocks of
  random bytes (2.6 s → 4.5 s) stops at the nesting depth: one block read as raw deflate yields a
  run of backslashes that each unescaping halves, which the base tool does as well for a run of
  about 256 backslashes or more (it stopped there on the prefixed case, through a decode of one
  line); it fails closed and is left as it is. Every new branch has a mutation check (35 mutants,
  one per branch or guard); each fails a test but one, which only skips swapping `xxd`'s groups, a
  decode that is garbage, and is measured instead (above).
- **D-S01-17 — A dump's offsets place its gutter, PINs are read where tools and configuration
  files write them, and a tree scan skips what git ignores outside `site/`.** Round 9's reviewers
  found five gaps. (1) `xxd` prints a byte that is a printable character in its gutter, so a row of
  bytes that are hex digits (0x30–0x39, 0x41–0x46, 0x61–0x66) ends in a gutter of hex digits, which
  the line pattern reads as more data; the offsets then no longer step by each row's bytes, and the
  whole dump was skipped (a P-256 key whose scalar is 32 bytes of 0x61, as PKCS#8 or SEC1, under
  `xxd`, `xxd -g1` and `xxd -c8`; `hexdump -C` brackets its gutter with `|` and was refused). When
  the offsets do not step by the rows as read, the scan now reads them as the offset column (one
  width of 4 to 16 digits, hex or octal, rising) and takes from each row but the last exactly the
  bytes its offset steps by; what follows, after two or more spaces, is the gutter, whatever its
  characters. The last row's gutter is the text after the split whose length is the number of bytes
  before it (xxd's gutter has one character per byte), else nothing. A row with more data than its
  step, or data that ends without two spaces after it, is no dump of this kind. The tests make
  the dumps at run time, with the real `xxd` and `hexdump` when installed and always with a Python
  emulation of their layouts that matches the real tools byte for byte (checked on xxd 2025-08-24
  and macOS hexdump). (2) A secret value with a space: OpenSSL reads everything after `pass:`, so a
  quoted `pass:` source whose value starts with a space is a literal; and a quoted PIN may hold
  spaces and tabs. A quoted PIN must not start with a space, though: a draft that allowed one read
  the text between a quoted `pin=` in prose and the next quote as a value, this file's own test
  comments included. An unquoted value still ends at whitespace. (3) PINs given with `:` (YAML,
  JSON, a compose file's `environment:` map), in camel case (`userPin`, `soPin`), with a `code`
  suffix, and as the argument of `--pin`, `-pin`, `--so-pin` and `--new-pin` (softhsm2-util,
  pkcs11-tool). What counts as a literal is round 8's rule for code (quoted, or unquoted with a
  digit), so YAML's `false`, `null` and `~`, a word, a variable and a template pass; the
  environment-variable form, which reads a value with no digit, still needs `=`, because an
  upper-case `PIN:` in prose or a table is followed by words. A quoted value's first character is
  also no quote or `$`, and a quoted value that is a whole template (`%NAME%`, a printf
  conversion such as `%04d` or `%(pin)06d`, `%{name}`, `#{name}`, a `str.format` field such as
  `{name}`, `{0:06d}` or `{config[pin]}`, or one starting `{{` or `{%`) is a reference, so `"$PIN"`, `"%PIN%"` and
  `"{{ pin }}"` pass while `"%1234"` and `"{1234"` are refused (a first draft treated every value
  starting with `%` or `{` as a reference; the round-9 review caught it). The option form needs
  `--pin`, a lone `-pin` or `--so-pin` or `--new-pin`: a word that ends in `-pin` (a 40-pin header)
  is followed by numbers. Cheap neighbours, done in this round: a shell line continuation between
  `-passout` and its source or between `--pin` and its value, adjacent literals joined across
  backslash continuations, and the labels `privKey`, `priv_key`, `SEED` and `D` with a `0x` prefix
  or a YAML block scalar (`Seed`, openssl ecparam's public curve seed, stays unlabelled). Left as
  [Limits](#limits) says: an empty comment line inside wrapped base64, `- ` list prefixes, octal
  `od` output, hex on comment lines, `xxd -e`, and `*` lines of `od` and `hexdump -C`. (4) The two
  mutants round 8 left alive die: `MIN_LABELLED_HEX` at 27 or 29 (a labelled 28-byte scalar is
  refused and a 27-byte one is not, in openssl's layout, plain on the label's line and as an `xxd`
  dump), and the one-row guard of `_dump_offsets` returning yes (a single line of four-digit groups
  holding an Ed25519 key with no offset column). (5) This file promised PIN coverage the code
  lacked; the rule table and [Limits](#limits) now say what the code reads. A whole-tree scan of a
  working copy refused the compiled `tests/__pycache__` (nine findings: compiled, the test module
  spells what its source assembles from fragments). Inside a git checkout a tree scan now skips
  each untracked file or directory that git ignores (`git ls-files --others --ignored
  --exclude-standard --directory`), except under `site/`, which Pages uploads as a directory,
  tracked or not; an ignored file reaches a commit only through `git add -f`, and then it is
  tracked, so the tree scan reads it, and `--staged` and `--range` refuse it. This reverses the
  earlier rule that `.gitignore` exempts nothing: a key left untracked and ignored in a working copy,
  outside `site/`, is no longer reported by a tree scan, and a test artefact that git ignores no
  longer fails CI's second whole-tree scan; neither can reach the published repository by itself.
  Outside git, or when git cannot list the files, nothing is skipped; a directory git ignores as a
  whole and named with `--tree` is scanned in full, every file under it included (files that git
  ignores one by one are skipped only under a named directory that git does not ignore as a
  whole, or that holds a file added by force). The round-9 review found three more defects, fixed in the same round: the last row's
  gutter split copied the rest of the line at every two-space split (quadratic: an 8 MiB row of
  them ran for minutes, now 3.6 s and 17.3 s for the two reviewers' inputs, each in the bounds
  tests), and it now cuts the gutter as xxd prints it, the last n characters after blanks, so a
  gutter that starts with a space (byte 0x20) no longer leaves the gutter in the data (a test
  decodes 3,000 random dumps of hex digits and spaces exactly); a value quoted after the colon,
  `pass:"…"`, is a literal `pass:` source (but a quoted `"pass:"` followed by a concatenation,
  `"pass:"+pw`, is not); and `--new-pin` has a test. The round-10 review found the template rule
  too narrow (`"%04d"`, `"{pin:04d}"`, `"{config[pin]}"` and `"%(pin)04d"` were refused) and the
  quote after `pass:` read from a quoted `"pass:"`; both are fixed with tests. The round-11 review
  found that fix too broad: a quoted `"pass:"` whose shell word goes on (`"pass:"changeit`,
  `"pass:"'changeit'`) or that is joined to a literal (`"pass:"+"4829"`) is a literal again, while
  one joined to a variable (`"pass:"+pw`, `"pass:"$PW`) is not; and the template shapes are
  narrowed (a printf width of at most three digits with a conversion letter, a `str.format` spec
  from its grammar, `#{}` around a name, a one-digit field index), so `"%1234d"`, `"{:1234}"`,
  `"{12}"` and `"#{4829}"` are literals, each with a test. The round-12 review found more joins of
  a quoted `"pass:"` to a literal (a value starting with a space, `.concat("4829")`, `+` across a
  line break, a backtick or a number, `''x`, `\ x`, `$'x'`, PHP's `.`, a Python string prefix such
  as `r"pass:x"`) and a false positive (`"pass:" "-in"`, two arguments): a join is now `+`, `.`,
  `..`, `&`, `||`, `~` or `.concat(` with any blanks or line breaks around it, followed by a string
  or a number (a variable, `.encode()` or `.$pw` is none), and adjacent quotes join only with no
  blank between them; templates also take `#{call()}`, `{0.attr}` and a two-digit field index
  before a spec, conversion or index (`{10:04d}`), and `{12}` stays a literal. The round-13 review
  found two regressions and a gap in the tests, fixed with tests: quoted strings separated by
  blanks are joined again (Python, C and C++ join adjacent literals), unless the next starts with
  `-` or `$` (the shell's next argument); a value starting with a single `{` right after an
  f-string's quote is an interpolation, so `f"pass:{pw}"` passes while `f"pass:4829"`,
  `f"pass:{{x}}"` and `pass:{s3cret}` outside an f-string are refused (a first draft of this fix
  passed every value starting with `{`; the round-14 review caught it); an empty `{}` (a format or
  xargs placeholder) or a whole PHP variable (`{$pw}`, `{$this->pw}`, `{$a['k']}`; a name and each
  `->` step up to 64 characters, an index up to 64, at most four steps) right after `pass:` is a
  variable too, but only where the value ends: in a quoted source at the closing quote with no
  word, quote, `$` or `+` joined after it; in an unquoted one at a blank, a shell operator, the end
  of the text or a quote that ends an enclosing string; and a PHP variable also before more PHP
  interpolation or an escape (`"pass:{$pw}\n"`, `{$a}{$b}`). Rounds 16 to 18 narrowed drafts that
  passed `pass:{}S3cret!`, `'pass:{} S3cret!'`, `'pass:{$a}S3cret!'`, `pass:{}\!S3cret` and
  `'pass:{}{S3cret!}'`. Still not read: a placeholder joined to a literal by an operator or by
  Python's adjacent literals (`"pass:{}" + "x"`, `"pass:{}" "x"`), text after a PHP variable's
  escape or further interpolation (`"pass:{$pw}\nx"`), and a closing quote that does not match the
  opening one; refused though harmless: `{}` followed by an escape or a tab inside quotes
  (`"pass:{}\n".format(pw)`), a blank before the placeholder (`"pass: {}".format(pw)`),
  `"pass:{}"+pw`, and a PHP index key with other punctuation. Round 19 added a source in escaped
  quotes inside an enclosing string (`"... -passin \"pass:{}\" ..."`); round 20 made it end only
  at the same escaped quote followed by a blank, a shell operator, an escape, the enclosing
  string's closing quote or the end of the text, so `\"pass:{}\",x` and `\"pass:{}\".x` are
  refused; and `"pass:"{x}` in the shell is a literal.
  Round 21 (both reviewers: ready) left these rare shapes unread, all from the rule that lets a
  second quote close an enclosing string: a placeholder source followed by an empty or opposite
  quote and then punctuation (`"pass:{}"".x`, `'pass:{}'',x`, `"pass:{}"'.x`, `pass:{}"".x`,
  `'pass:{}'".x"`), and an escaped source closed by the other quote type
  (`exec("... \"pass:{}\"'.x'")`), which the shell joins into one word. A known slow input,
  older than these rounds: a quoted literal with no whitespace and many `\"` escapes is scanned
  in quadratic time (about 2 s for 50 KB of `\"`-dense text), since each quote starts a match that
  runs to the end of the run.
  An f-string that holds the whole command (the source `pass:` then `{pw}` mid-string) is refused, as is
  `"pass:{}"` with anything inside the braces: the scanner cannot tell those from a shell word;
  `f"pass:{4829}"`, a literal inside an interpolation, and a prefixed triple-quoted string
  (`f"""pass:x"""`) are not read; a backslash ending a line is a shell
  continuation, not the start of a value; `#{...}` takes a call with no argument or one name
  (`#{x(1234)}` is a literal); and each join operator has a refused case. The tests cover the
  shapes named here, not every shape the patterns read.
  Still not read: a join by a function other than `.concat` (`String.join`, `format`), and
  `"pass:".s3cret` (a shell word that goes on after a dot). Every fix has a test that
  fails on `7b969ce6` (round 8's review snapshot, not in the published history),
  and the mutation checks cover the branches named here: 29 mutants by the round-9
  coder (the three above and 26 of round 9's code) and the reviewers' own, each failing a test
  except a few the reviewers judged equivalent or defensive (the octal base of the gutter split,
  which real tools never reach, and the two-blank minimum before the last row's gutter); this is
  not a claim that every mutant dies; the block-scalar branch of the label pattern first survived
  (the dump label covered its cases) and has a test of its own (`d: |` then a `0x` value). Measured
  against `7b969ce6`, one run each on 8 MiB: `xxd` of bytes that are hex digits (every gutter hex)
  42.8 s → 24.8 s (the base tool joined offsets, data and gutters into one run and decoded it; this
  one decodes the data alone), `xxd` of 0x61 bytes 25.5 s → 24.4 s, `xxd -g1` of hex-digit bytes
  24.4 s → 27.6 s, `xxd -c8` 19.2 s → 8.8 s; 200,000 YAML PIN lines with random values 13.3 s → 13.0
  s (one finding now); a line of PIN names with colons 1.8 s → 3.0 s, quoted JSON PIN keys 2.0 s →
  2.1 s, `--pin` options 6.3 s → 6.6 s, a PIN name and 8 MB of spaces 2.1 s → 2.0 s, camel-case names
  1.4 s → 1.5 s. Every new pattern is possessive or bounded by `MAX_PIN_VALUE`, and the bounds tests
  run each on 400 KB of its worst case. A local corpus of 43 MB (19 lockfiles: `package-lock.json`
  and `go.sum`; 1,500 YAML, JSON, properties, shell and Markdown files of the MOSIP and Inji
  checkouts; the system's root certificates and their `-text` output; this repository's workflows)
  gives the base tool's 239 findings plus one: a six-digit PIN in a Postman collection's request
  body, which this round's JSON form exists to refuse; 59.8 s → 60.3 s.

## Licensing

- **Code** (everything outside `site/`): Apache License 2.0 — see `LICENSE`.
- **Sample data** (everything under `site/`, including certificates, CRLs, sample credentials,
  decoded forms, schemas and the synthetic faces): **CC0 1.0 Universal** (public-domain
  dedication). The data is synthetic and carries no rights; take it, fork it, test against it.

Certificates and CRLs under `site/trust/` are public keys and signed public statements. Their
private keys are not in this repository and never will be (see the custody rule).

## Status and next steps

- S-01 (this package): repository, layout, leak guard, hooks, CI, Pages workflow; review rounds 1
  and 2 (decoded and compressed content, CBOR walking, secret member names, vendor manifest,
  message and ref checks, history squashed), 3 (gzip read, byte lists decoded, vendor listings
  approved only once published, pushed tags scanned in CI) and 4 (a pushed tag scanned by its
  pushed object in the clone actions/checkout leaves; listings approved only from main as
  published before the push; listed files keep every rule, five narrowed; gzip headers parsed by
  the scan and broken members read by the binary rules; byte lists split at values beyond a byte;
  escaped strings read as bytes) and 5 (Pages and main's leak-scan job approve listings only from
  what Pages deployed, tree scans included; a daily sweep of every branch and tag; a tag deletion
  passes; byte escapes from four, octal escapes and UTF-8 code points read as bytes; comments in
  byte lists; the pre-merge-commit hook approves from the remotes' main only) and 6 (every ref and
  pull request approves from what Pages deployed alone, and the hooks from the publication
  remote's main alone; the deployment is the newest successful `pages.yml` run on main with a
  matching deployment, found in at most 23 requests; a reviewed `BOOTSTRAP` for a lost deployment
  history; the sweep fails on refs it does not scan, scans pull request heads and runs in its own
  workflow) and 7 (base64 joined across line breaks, escapes and whitespace with no minimum per
  line, PEM armour masked, and short base64 values decoded when they decode to text) and 8 (short
  values that decode to text in any script or hold a secret hint, hex dumps joined across lines,
  hex under a private-key label, OpenSSL `pass:` arguments and PINs with values, hyphenated store
  and key options, base64 behind comment prefixes and adjacent literals) and 9 (a dump's gutter told
  apart by its offsets when it reads as hex, secret values with spaces, PINs in YAML, JSON, camel
  case and command-line options, two surviving mutants killed, ignored untracked files skipped by
  tree scans outside `site/`).
- **Open TODO (S-01 acceptance, after the repository is created and first deployed):** record with
  `curl -I` the Pages content types for `.crl`, `.der`, `.pem`, `.jwt`, `.json` and `.cddl`, as the
  programme plan asks (F16, D-N26). It must be done before S-02 publishes anything whose content
  type matters (TSL §8.2, `vct` retrieval).
- **Open TODO (when the repository is created):** apply the [repository settings](#repository-settings-apply-when-the-github-repository-is-created).
- **Open TODO (after the first deployment):** check `tools/ci/pages-deployed.py` against the real
  API: the `deployed` job of the next `leakscan.yml` run must print the deployed commit, and the
  `head_branch`, `event` and deployment `ref` it reads must be as D-S01-11 describes. Until then
  it is measured only against the local stand-in.
- S-02 publishes the trust material; S-03 the harness; S-04 the verifier page; S-05 freshness.
