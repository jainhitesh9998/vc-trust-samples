#!/usr/bin/env python3
"""leakscan - the leak guard for the vc-trust-samples publication.

Programme invariant I3: no private key, PKCS#12 file, key-store secret or
holder secret is ever written into this repository or onto Pages.  This tool
is the mechanical half of that invariant; the custody rule in README.md is
the half a human has to keep.  It recognises the encodings listed below and
nothing else: a secret in a form it does not know (encrypted with a key it
cannot see, hidden in pixel data, a bare 32-byte value that looks exactly
like a digest) passes.

Layers
------
1. Path rules, on every entry: symlinks, special files, nested repositories
   and gitlinks, key-store file names, custody directories, .gitattributes
   that install filters or drivers, Git LFS pointers, and, under site/, the
   published allow-list of extensions.
2. Content probes, on every file, over its raw bytes and over every decoded
   form of them, recursively:
     text views   the bytes as-is (latin-1, so every byte is one character and
                  a pattern matches exactly where a bytes pattern would), the
                  UTF-16/UTF-32 decode when a byte-order mark or NUL
                  interleaving suggests it, the bytes with NULs removed, and
                  an unescaped copy of each (JSON/JS escapes, C octal
                  escapes, HTML character references, percent-encoding),
                  which is also rescanned as bytes (escapes such as \\x30
                  spell bytes); a blob that is UTF-8 (or holds byte escapes)
                  is also decoded, unescaped and rescanned one byte per code
                  point, so a repr of DER that writes U+00A1..U+00FF as
                  themselves is read as the DER;
     text rules   private-key and encrypted-key PEM markers, the key-store
                  secret words (case-insensitive, hyphenated and underscored
                  forms too) and secrets given as values (OpenSSL's literal
                  secret source, a PIN assigned a value), hex blocks
                  labelled as a private key (openssl -text's private
                  blocks, a d or private-key label), Certify secret property
                  names, JWK private members written as JSON literals, JWK
                  private members written loosely (JS, Python, YAML, member
                  assignments) within reach of a kty member or with a
                  key-sized value, secret member names assigned a key-like
                  value, COSE_Key private labels in CBOR diagnostic notation;
     JSON         every JSON value found anywhere in a text view (a whole
                  file, NDJSON lines, a script block in HTML) is parsed and
                  walked: a JWK or a JSON-projected COSE_Key with a private
                  member, or a member named like a private key, a seed or a
                  mnemonic, is refused, and every string is rescanned (and
                  decoded when it is multibase), so stringified JSON and
                  escaped member names are seen;
     CBOR         every blob that starts like a CBOR item, every byte string
                  inside one, and every text-keyed map found near a "kty" key,
                  is read with a bounded structural reader (no tag semantics)
                  and walked: text-keyed maps get the JWK and member-name
                  rules, integer-keyed maps are checked as COSE_Keys whatever
                  their encoding, and every byte or text string is rescanned;
     encodings    every base64/base64url run of 40 or more characters (all
                  four alignments; a JWT or SD-JWT splits into runs at '.'
                  and '~'), counted after joining its pieces across
                  whitespace, \n, \r and \t escapes and backslash line
                  continuations with no minimum per piece (PEM armour lines
                  masked; a joined run more than seven eighths lower-case
                  letters is prose and is not decoded), and pieces on
                  comment or quote lines (#, //, >, *, ;) joined as if the
                  prefixes were not there; every shorter base64 value of 8 or more
                  characters (a piece, a joined run, joined literals,
                  prefixed lines) that decodes to text in any script (with
                  an ASCII word) or holds the start of a secret word, so the
                  text rules read an encoded secret; every hex run of 32 or
                  more bytes, and every hex dump of as many (xxd, xxd -p,
                  hexdump -C, hexdump and od -x as 16-bit words, od -tx1,
                  openssl's colon-separated lines) joined across its lines
                  without offsets, gutters and colons; every base32 run of
                  64 or more characters, every Base45 run (RFC 9285) of 60
                  or more, base58btc and base64url multibase values,
                  base85/ascii85 string literals, runs of short quoted
                  literals joined with ',', '+' or whitespace, and lists of
                  byte values separated by ',' or ';' (decimal, 0x hex,
                  signed or cast with (byte), as in a JS Uint8Array or a Java
                  byte[]; //, /* */ and # comments around a separator; every
                  stretch of 32 or more between values out of byte range) are
                  decoded and rescanned;
     compression  zlib streams and gzip members at any offset (any flag
                  bits), and raw deflate, raw LZMA2 and .lzma streams at the
                  start of any blob, are inflated (within the decode budget)
                  and rescanned; away from offset 0 (and from the end of a
                  gzip member that counts) only a stream that ends with a
                  matching checksum is rescanned, and what any other one
                  inflated to gets the binary rules only; raw LZMA1 and
                  Brotli have no header to recognise and are not tried;
     binary       DER private-key structures at every offset (PKCS#8,
                  EncryptedPrivateKeyInfo, SEC1 EC, PKCS#1 RSA/DSA, PKCS#12,
                  BER indefinite lengths included), PKCS#12 bag and
                  PBE (PKCS#5, PKCS#12) OIDs, JKS/JCEKS/OpenSSH key-store
                  magic, COSE_Key maps with a private label, multicodec
                  private keys, and container formats the scan cannot read
                  (zip, xz, 7z, bzip2, zstd, rar) anywhere in the file, which
                  are refused.
   Recursion is bounded (MAX_DEPTH decodes, MAX_DECODED bytes per file, a
   work bound on JSON and CBOR walking, MAX_SHORT_TEXTS short base64 values
   that decode to text per file); hitting a bound is a finding
   (scan.limit), never a silent pass.
3. Format rules, on published files (under site/): .pem holds CERTIFICATE
   blocks and whitespace only; .der is one certificate or CRL; .crl is one
   PEM or DER CRL; .jpg runs from SOI to EOI with nothing after; .png has
   valid chunk CRCs, no compressed text chunks and nothing after IEND; .mdoc
   and .cwt decode completely as CBOR; .fac is an ISO/IEC 19794-5:2005 facial
   record whose length is the file length; .jwt and .sdjwt match the compact
   grammar and every part is decoded and rescanned; .json parses; text files
   (.cddl, .diag, .html, .js, .css) are UTF-8 without NULs; .wasm exists only
   under site/vendor and starts with the WebAssembly magic and version 1;
   CNAME is exactly the custom domain; .nojekyll is empty.

Vendored files listed by path and sha256 in tools/vendor-manifest.txt (only
paths under site/vendor/) are scanned with every rule, five word and literal
heuristics narrowed to stricter forms (VENDOR_NARROWED_RULES: a PEM marker
needs a real block, a secret word an assigned quoted value, a quoted JWK
member a key-like string, and a key-sized member value is not a hex digest
in a template literal); a file that is not listed, or whose sha256 differs,
gets every rule as it is.  A listing never approves the change that adds it:
in --range, only listings recorded in history that was already published
count (the range's base and --approved-from, or --approved-from alone with
--approved-only; the hooks pass the remote's main as published before the
push, CI passes what Pages last deployed for main and for the Pages build),
so a new listing takes effect in a later push.  A tree scan reads the tree's
own manifest unless --approved-from or --approved-only replaces it with
listings from history.

Output is one line per finding, tab separated:

    <rule>\\t<path>\\t<detail>

The detail names where the rule fired (a line, a byte offset, a JSON path,
the chain of decodes); it never contains the offending bytes.

Modes
-----
  (default)          the working tree of the enclosing git repository (or the
                     current directory), skipping only its own .git
  --tree DIR         DIR and everything under it; whether a file is published
                     is decided relative to the repository root (or, outside
                     git, to the parent of the nearest directory named site).
                     With --approved-from REV (or --approved-only), vendor
                     listings come from the history of each REV (none
                     without one), not from the tree's own manifest
  --staged           exactly what the next commit would record: every index
                     entry that differs from HEAD, read from the index
  --range REV ...    every blob added or changed by every commit in
                     `git rev-list REV...` (A..B, or one commit for its whole
                     history), merges against each parent, plus the message
                     of every commit and every annotated tag named; a REV
                     that resolves to a blob or a tree is refused.  With
                     --exclude-remote NAME, commits already on that remote's
                     tracking branches are skipped.  There is no baseline:
                     every commit must pass every rule.  Vendor listings
                     count only from the history of the range's base (the
                     commits a REV excludes, e.g. A in A..B, but not the
                     branches --exclude-remote skips) and of each
                     --approved-from REV; a whole history with neither
                     approves nothing.  --approved-only drops the base: only
                     the --approved-from revisions approve.

Exit status: 0 clean, 1 findings, 2 the scan could not run (a dependency is
missing, git failed, or anything unexpected happened).

The deny patterns below are assembled from fragments on purpose: this file
is scanned by its own rules, and a guard whose source trips the guard is
worse than useless.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import bisect
import codecs
import hashlib
import html
import io
import json
import lzma
import os
import re
import stat
import subprocess
import sys
import unicodedata
import zlib
from pathlib import Path

# --------------------------------------------------------------------------
# Published allow-list (site/ only; everything else in the repo is source).
# --------------------------------------------------------------------------

SITE_DIR = "site"
VENDOR_DIR = "site/vendor"
VENDOR_MANIFEST = "tools/vendor-manifest.txt"
#: The one host name site/CNAME may hold (GitHub Pages custom domain).
EXPECTED_CNAME = "pki.loremipsum.co.in"

ALLOWED_SITE_EXTENSIONS = frozenset(
    {
        ".pem",
        ".der",
        ".crl",
        ".json",
        ".cddl",
        ".diag",
        ".jpg",
        ".fac",
        ".mdoc",
        ".sdjwt",
        ".cwt",
        ".jwt",
        ".png",
        ".html",
        ".js",
        ".css",
    }
)

# Published only under site/vendor/ (the S-04 bundle's WebAssembly).
VENDOR_ONLY_EXTENSIONS = frozenset({".wasm"})

# Extensionless files GitHub Pages reads.
ALLOWED_SITE_NAMES = frozenset({"CNAME", ".nojekyll"})

# --------------------------------------------------------------------------
# Deny lists and bounds.
# --------------------------------------------------------------------------

# Key material never belongs in a repository, whatever its content.  Matched
# case-insensitively against the last path component.
FORBIDDEN_NAME_SUFFIXES = (
    ".p12",
    ".pfx",
    ".pkcs12",
    ".jks",
    ".jceks",
    ".keystore",
    ".bks",
    ".bcfks",
    ".key",
    ".p8",
    ".pk8",
    ".pkcs8",
    ".ppk",
)
FORBIDDEN_NAMES = frozenset(
    {
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ecdsa_sk",
        "id_ed25519",
        "id_ed25519_sk",
        ".env",
    }
)
FORBIDDEN_NAME_PREFIXES = (".env.",)

# Directories that hold key material outside every checkout.  A path that
# names one of them inside the scanned tree means custody has been broken.
FORBIDDEN_PATH_MARKERS = (".certify-mdl", ".vc-trust-samples/holders")

MAX_READ = 8 * 1024 * 1024  # a larger file is refused, not partially read
MAX_DEPTH = 8  # nested decodes per file
MAX_DECODED = 96 * 1024 * 1024  # decoded bytes rescanned per file
MAX_JSON_NODES = 2_000_000  # JSON values walked per file
MIN_BASE64_RUN = 40  # characters, joined across line breaks; a bare SEC1 P-256 key is 52
MIN_SHORT_BASE64 = 8  # characters (6 bytes, the shortest secret word) of a shorter value, decoded only to text
MAX_SHORT_TEXTS = 100_000  # short base64 values that decode to text, per file
MIN_HEX_BYTES = 32
MIN_LABELLED_HEX = 28  # bytes of hex after a private-key label (a P-224 scalar; openssl prints 32 for P-256)
MAX_DUMP_GUTTER = 80  # characters of a hex dump's ASCII column (xxd -c 64 prints 64)
MAX_PREFIX_INDENT = 32  # spaces or tabs around a comment or quote prefix of wrapped base64
MAX_LABEL_GAP = 32  # spaces or tabs between a private-key label and its colon
MAX_PIN_VALUE = 64  # characters of a PIN assigned in code
MIN_CHILD_STRING = 16  # JSON strings shorter than this are not rescanned
KTY_WINDOW = 4096  # characters either side of a loose JWK member
MAX_INFLATE = MAX_READ  # one compressed stream may inflate to at most this
MIN_INFLATED = 16  # shorter inflated output is not rescanned
MIN_BASE32_RUN = 64  # characters (40 bytes)
MIN_BASE45_RUN = 60  # characters (40 bytes)
MIN_BASE85_LITERAL = 50  # characters (40 bytes)
MIN_JOINED = 40  # characters of short literals joined together
MIN_INT_LIST = 32  # comma-separated byte values decoded as bytes
MAX_LIST_COMMENT = 1024  # characters of one comment between two byte values
MIN_BYTE_ESCAPES = 4  # \xXX, \u00XX or \ooo escapes that make a non-UTF-8 view bytes
MAX_CBOR_DEPTH = 400  # nesting levels the CBOR reader follows (cbor2's own bound)


class ScanError(Exception):
    """The scan could not run; the exit status is 2."""


def _cat(*parts: str) -> str:
    """Join fragments into a pattern at run time, never at compile time."""
    return "".join(parts)


def _bcat(*parts: bytes) -> bytes:
    """The same for byte patterns, so neither this file nor its compiled
    bytecode spells a magic number the scan refuses (unescaped, the raw
    pattern rb"...\\x00" is the magic itself)."""
    return b"".join(parts)


# --------------------------------------------------------------------------
# Text rules: applied to every text view of every blob.
# --------------------------------------------------------------------------

_PK_MARKER = _cat("PRIV", "ATE", " KEY")
_ENC_MARKER = _cat("ENCR", "YPTED")
# Python's IGNORECASE also folds U+0130 and U+0131 into i, U+017F into s
# and U+212A into k.  A pattern written for IGNORECASE is compiled without
# it, each ASCII letter spelled as the class of everything IGNORECASE
# matches for it (_case_classes), so that a pattern whose alternatives start
# with letters can start with one class of all of them (_first_letter_class):
# the search then skips ahead to a candidate letter, which IGNORECASE
# prevents.  The matches are the same; a test compares them.
_CASE_FOLDS = dict(i="\u0130\u0131", k="\u212a", s="\u017f")


def _case_classes(pattern: str) -> str:
    """An IGNORECASE pattern (ASCII letters, groups, lookarounds and simple
    classes only) as the same pattern without the flag."""
    out = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if pattern.startswith("(?", index):
            end = index + 2
            while pattern[end] in "<=!:":
                end += 1
            out.append(pattern[index:end])
            index = end
        elif char == "[":
            end = pattern.index("]", index + 1)
            body = pattern[index + 1 : end]
            if "a-z" in body:
                body = body.replace("a-z", "A-Za-z" + "".join(_CASE_FOLDS.values()))
            out.append(f"[{body}]")
            index = end + 1
        elif char == "\\":
            out.append(pattern[index : index + 2])
            index += 2
        elif char.isascii() and char.isalpha():
            lower = char.lower()
            out.append(f"[{lower}{lower.upper()}{_CASE_FOLDS.get(lower, '')}]")
            index += 1
        else:
            out.append(char)
            index += 1
    return "".join(out)


def _first_letter_class(pattern: str) -> str:
    """An IGNORECASE pattern whose top-level alternatives each start with a
    letter, as one class of those letters followed by each alternative's
    rest behind a lookbehind on its own letter, without the flag."""
    alternatives, depth, current = [], 0, ""
    for char in pattern:
        depth += char == "("
        depth -= char == ")"
        if char == "|" and depth == 0:
            alternatives.append(current)
            current = ""
        else:
            current += char
    alternatives.append(current)
    letters = "".join(dict.fromkeys(_case_classes(alternative[0])[1:-1] for alternative in alternatives))
    rests = "|".join(f"(?<={_case_classes(alternative[0])}){_case_classes(alternative[1:])}" for alternative in alternatives)
    return f"[{letters}](?:{rests})"


# The spec's word and its short and phrase forms; keytool's store and key
# options and their "pwd" abbreviations; and the same names with a hyphen or
# an underscore between their parts, when no letter precedes or follows them
# (a word that merely ends in "key" or "store", other than a key store or a
# trust store, or an identifier that goes on with a verb such as "passes",
# does not count).
_SECRET_WORDS = "|".join(
    (
        # The boundary checks are lookbehinds after the stem, so every
        # alternative starts with its stem and the search skips ahead to one
        # (a leading lookbehind makes it try every position).
        _cat("pass", "(?:(?<![a-z]pass)[-_])?", "(?:wor", "d|wd|phrase)"),
        _cat("store", "(?:pass|pwd|[-_](?:(?<![a-z]store[-_])|(?<=keystore[-_])|(?<=truststore[-_]))(?:pass|pwd)(?![a-z]))"),
        _cat("key", "(?:pass|pwd|[-_](?<![a-z]key[-_])(?:pass|pwd)(?![a-z]))"),
    )
)
# A literal PIN value: a quoted one of 4 to MAX_PIN_VALUE characters, which
# may hold spaces and tabs but no line break, no $ (a shell variable) and not
# its own quote, and whose first character is no space (the quote that
# closes a quoted "pin=" in prose), no quote or backtick (the next literal of
# a line of code) and no $, % or { (a variable or a template: "$PIN",
# "%PIN%", "{{ pin }}"); or an unquoted one of 4 to MAX_PIN_VALUE characters
# with a digit, which ends at whitespace or a delimiter.  Every repeat is
# bounded by MAX_PIN_VALUE, so a candidate reads at most that far: an
# unbounded digit lookahead read the rest of a long token from every "pin="
# in it (quadratic; the round-8 bounds test took minutes on 400 KB).
_PIN_UNQUOTED = r"[^\s\"'`$;&|<>(),.\[\]{}]"
# A quoted value that is a whole template, not a literal, each closed by the
# value's quote: %NAME% (Windows), a printf conversion with optional flags,
# width and precision, alone or after a %(name) key (%04d, %(pin)06d, %-6s),
# %{name} (Ruby, Puppet), #{expr} (Ruby), a str.format field with an optional
# index, conversion and spec ({pin}, {}, {0:06d}, {config[pin]}, {pin!r}),
# and anything starting {{ or {% (Jinja, Go, Helm).  "%1234", "{1234" and
# "{pin}1234" are literals (round 9: a leading % or { was a reference).
_PRINTF_SPEC = r"[-+ #0]{0,5}[0-9]{0,3}(?:\.[0-9]{1,3})?[diouxXeEfFgGcrsa]"
_PIN_TEMPLATE = (
    r"(?:%[A-Za-z_]\w{0,63}%"
    rf"|%(?:\([A-Za-z_]\w{{0,63}}\))?{_PRINTF_SPEC}"
    r"|%\{[A-Za-z_][\w.]{0,63}\}"
    r"|#\{[A-Za-z_@$][\w.@$:\[\]]{0,63}(?:\((?:[A-Za-z_:@][\w.:@]{0,63})?\))?\}"
    r"|\{(?:[A-Za-z_][\w.]{0,63}|[0-9]{1,2}(?=[\[!:.])(?:\.[A-Za-z_]\w{0,63})?|[0-9])?(?:\[[\w.]{1,64}\]){0,4}(?:![rsa])?"
    r"(?::(?:[^{}\"'\r\n]?[<>=^])?[-+ ]?#?0?[0-9]{0,3}[,_]?(?:\.[0-9]{1,3})?[bcdeEfFgGnosxX%]?)?\})"
)
_PIN_LITERAL = (
    rf"(?:\"(?![\s\"'`$]|\{{[{{%]|{_PIN_TEMPLATE}\")[^\"\r\n$]{{4,{MAX_PIN_VALUE}}}\""
    rf"|'(?![\s\"'`$]|\{{[{{%]|{_PIN_TEMPLATE}')[^'\r\n$]{{4,{MAX_PIN_VALUE}}}'"
    rf"|(?={_PIN_UNQUOTED}{{0,{MAX_PIN_VALUE - 1}}}[0-9]){_PIN_UNQUOTED}{{4,{MAX_PIN_VALUE}}}+"
    r"(?=[\s\"'`$;&|<>),\]{}]|\Z))"
)
# A PIN's name, written for IGNORECASE (compiled with _case_classes): pin with
# no letter, digit or $ before it (so user_pin, so-pin, config.pin, "pin" and
# --pin count; spin and $PIN do not), with an optional value or code suffix
# (pin_code, pinCode, PIN_VALUE); nothing but the assignment may follow it, so
# pinned and pin_length do not count.
_PIN_NAME = _cat("p", "in", r"(?<![a-z0-9$]p", "in)", "(?:[-_]?(?:value|code))?")
# The same in camel case after a lower-case letter: userPin, soPIN, newPinCode.
_PIN_CAMEL_NAME = _cat("P", r"(?<=[a-z]P)(?:in|IN)(?:Value|Code|VALUE|CODE)?")
# An assignment: an optional closing quote (a JSON or Python key), then = (not
# ==, => or =~) or : (not ::, := or :/), with spaces or tabs around it.
_PIN_ASSIGN = r"[\"']?[ \t]*+(?:=(?![=>~])|:(?![:=/]))[ \t]*+"
# A key-store secret given as a value rather than named by a word: OpenSSL's
# secret argument in its literal form (the "pass:" source after the -passin,
# -passout or -pass option; the env, file and fd sources and stdin name no
# value, and neither does a shell variable; the option and its source may be
# separate quoted arguments, on separate lines or across a shell line
# continuation; inside quotes the value may start with spaces, as OpenSSL
# reads everything after the colon), and a PIN given a value: in
# environment-variable form (an upper-case PIN that is the name or its last
# part after a separator, as in a HSM's environment, assigned with =), in a
# PKCS#11 URI's pin-value attribute (any literal value), assigned with = or :
# in code, YAML, JSON or a compose file's environment map (pin in any case,
# userPin and soPin in camel case, with or without a value or code suffix), or
# as the argument after a --pin, -pin, --so-pin or --new-pin option.  In the
# last three forms the value is a _PIN_LITERAL.  "pinned", "spinning", a PIN
# read from a variable or a template and a property named after a PIN
# without a value do not count.
# Each form starts with its literal stem and checks its left boundary in a
# lookbehind after it, so the search skips ahead to the stem; one search per
# form costs less than one search for their alternation, which has no literal
# to skip to.
# Placeholders in an OpenSSL pass: source, not values (see below): an empty
# {} (a format or xargs placeholder) and a whole PHP variable ({$pw},
# {$this->pw}, {$a['k']}).  _VALUE_ENDS_AT_QUOTE is a closing quote with no
# shell word joined after it; _MORE_PHP is more PHP interpolation or an
# escape after a variable ("{$pw}\n", "{$a}{$b}"; the unescaped view turns
# \n into a line break).
_EMPTY_PLACEHOLDER = r"\{\}"
_PHP_PLACEHOLDER = r"\{\$[A-Za-z_]\w{0,63}(?:->\w{1,64}|\[[\w'\"$-]{0,64}\]){0,4}\}"
# A second quote right after is an enclosing string's own closing quote
# when code punctuation or the line's end follows it (the unescaped view of
# "... \"pass:{}\"".format(pw) and of exec("... \"pass:{$pw}\"");).
_VALUE_ENDS_AT_QUOTE = r"[\"'`](?:(?![\w@!#%^*~/=:?{\\\"'`$+-])|[\"'`](?=[);,\].\r\n]|\Z))"
_MORE_PHP = r"(?=[\r\n]|\\[nrt]|\{\$|\$[A-Za-z_])"
_SECRET_VALUE_FORMS = (
    (
        _cat(
            # A Python string prefix may open the source (r"pass:x").
            "-", "pass", r"(?<![\w-]-pass)(?:in|out)?[\s=\"',\\]++(?:[rRbBfFuU]{1,2}[\"'])?", "pass:",
            r"(?:(?<=[\"']", r"pass:)[ \t]++",
            # pass:"x", pass:" x", pass:`x`, pass:''x (the shell joins them).
            r"|(?<![\"']", r"pass:)(?:[\"'`][ \t]*+|[\"'`]{2})",
            # A quoted "pass:" whose shell word goes on ("pass:"changeit,
            # "pass:"\ x, "pass:"'x', "pass:"''x, "pass:"$'x') or that is
            # joined to a literal string or number by an operator, across
            # lines too (+, ., .., &, ||, ~, .concat(...)), still has a
            # literal value; one joined to a variable ("pass:"+pw,
            # .concat(pw), "pass:".$pw, "pass:"$PW, "pass:".encode()) or
            # ending an argument ("pass:", "-in" or "pass:" "-in") does not.
            r"|(?<=[\"']", r"pass:)[\"'](?=[\w@!#%^*~/=:?{-]|\\[^\r\n])",
            r"|(?<=[\"']", r"pass:)[\"'](?:\$?[\"'][ \t]*+|[\"']{2})",
            # Python, C and C++ join adjacent literals across blanks; a next
            # string that starts with - or $ is the shell's next argument.
            r"|(?<=[\"']", r"pass:)[\"'][ \t]++[\"'](?![-$])",
            r"|(?<=[\"']", r"pass:)[\"']\s*+(?:\+|\.\.?|&|\|\||~|\.concat\()\s*+(?:[\"'`][ \t]*+|(?=[0-9]))",
            # A value starting with one { right after an f-string's quote is
            # an interpolation (f"pass:{pw}"; rf" is covered, its f is just
            # before the quote).  So are a placeholder right after pass:
            # where the value ends: in a quoted source, at the closing quote
            # with no shell word joined after it ("pass:{}".format(pw)); in an
            # unquoted one, at a blank, a shell operator, the end of the text
            # or a quote that ends an enclosing string (pass:{} -in k,
            # "... pass:{$pw}"); and a PHP variable followed by more PHP
            # interpolation or an escape ("pass:{$pw}\n", {$a}{$b}).
            # Anywhere else, or doubled (f"pass:{{x}}"), a { is part of a
            # literal: {}S3cret!, '{} S3cret!', '{}'S3cret, {}\!x, {}{x},
            # {$a}S3cret, 'pass: {} x'.
            r")?(?![\s\"'`$]|\Z",
            r"|(?<=[\"']", r"pass:)(?:" + _EMPTY_PLACEHOLDER + _VALUE_ENDS_AT_QUOTE,
            r"|" + _PHP_PLACEHOLDER + r"(?:" + _VALUE_ENDS_AT_QUOTE + r"|" + _MORE_PHP + r"))",
            # A source opened by an escaped quote inside an enclosing string
            # ends at the same escaped quote ("... -passin \"pass:{}\" ...")
            # followed by what ends a shell word there: a blank, a shell
            # operator, an escape, the enclosing string's own closing quote or
            # the end of the text.  Still inside that string, no method call
            # can follow, so ., ,, [, ] and } after it join the word.
            r"|(?:(?<=\\\"", r"pass:)(?:" + _EMPTY_PLACEHOLDER + r"|" + _PHP_PLACEHOLDER + r")\\\"",
            r"|(?<=\\'", r"pass:)(?:" + _EMPTY_PLACEHOLDER + r"|" + _PHP_PLACEHOLDER + r")\\')",
            r"(?=[\s;&|)<>]|\\[nrt]|" + _VALUE_ENDS_AT_QUOTE + r"|\Z)",
            r"|(?<=[^\"']", r"pass:)(?:(?:" + _EMPTY_PLACEHOLDER + r"|" + _PHP_PLACEHOLDER + r")(?=[\s;&|)<>]|\Z|" + _VALUE_ENDS_AT_QUOTE + r")",
            r"|" + _PHP_PLACEHOLDER + r"(?=\\[nrt]|\{\$|\$[A-Za-z_]))",
            r"|\{(?!\{)(?:(?<=[fF][\"']", r"pass:\{)|(?<=[fF][rR][\"']", r"pass:\{)))",
        ),
        "an OpenSSL secret argument with a literal value",
    ),
    (
        _cat("P", "IN", r"(?<![A-Za-z0-9$]P", "IN)", r"(?:_VALUE)?[ \t]*=(?![=>~])[ \t]*[\"']?(?![\s\"'$%{])[^\s\"'`;&|<>]{4}"),
        "a PIN assigned a value in environment-variable form",
    ),
    (
        # RFC 7512's pin-value names nothing but a PIN, so any literal value
        # counts; $ (a shell variable) does not.
        _cat("pin-", "value", r"(?<![\w-]pin-value)[ \t]*=[ \t]*(?![\s\"'`$;&|<>]|\Z)"),
        "a PIN in a PKCS#11 URI",
    ),
    (
        _case_classes(_PIN_NAME) + _PIN_ASSIGN + _PIN_LITERAL,
        "a PIN assigned a value in code, YAML or JSON",
    ),
    (
        _PIN_CAMEL_NAME + _PIN_ASSIGN + _PIN_LITERAL,
        "a PIN assigned a value under a camel-case name",
    ),
    (
        # The option's stem is -pin; --pin, -pin and --so-pin or --new-pin
        # count, a word that ends in -pin (2-pin) does not.  The value is the
        # next argument: after spaces, tabs or shell line continuations, or a
        # closing quote and a comma (an argument list).
        _cat(
            "-p", "in", r"(?:(?<![\w-]-p", "in)|(?<=--p", "in)|(?<=--so-p", "in)|(?<=--new-p", "in))",
            r"(?:[\"']?[ \t]*+,[ \t]*+|(?:[ \t]|\\\r?\n)++)",
        )
        + _PIN_LITERAL,
        "a PIN given as a command-line option's value",
    ),
)
_JWK_LITERAL_NAMES = "(?:d|p|q|dp|dq|qi)"

# (rule, pattern, detail, vendor_narrowed).  For a vendored file listed in
# the vendor manifest, NARROW_TEXT_RULES replace each narrowed rule with a
# stricter pattern.
TEXT_RULES = (
    (
        "text.private-key",
        re.compile(_PK_MARKER),
        "a private-key marker",
        True,
    ),
    (
        "text.encrypted-key",
        re.compile(_ENC_MARKER),
        "an encrypted-key marker",
        True,
    ),
    (
        "text.secret-word",
        re.compile(_first_letter_class(_SECRET_WORDS)),  # _SECRET_WORDS, case-insensitive
        "a key-store secret word (case-insensitive)",
        True,
    ),
    # The same rule for a secret given as a value; never narrowed, as each
    # form already needs the value.
    *(("text.secret-word", re.compile(form), detail, False) for form, detail in _SECRET_VALUE_FORMS),
    (
        "text.certify-secret",
        re.compile(_cat("CERTIFY_", "[^\\n]*", "PASS", "(?:WOR", "D|WD)"), re.IGNORECASE),
        "a Certify secret property name",
        False,
    ),
    (
        "text.jwk-private-member",
        re.compile(_cat('"', _JWK_LITERAL_NAMES, '"', r"\s*:")),
        "a JWK private member written as a JSON literal",
        True,
    ),
    (
        "text.putty-key",
        re.compile(_cat("PuTTY-User-", "Key-File-")),
        "a PuTTY key-file header",
        False,
    ),
)

# For vendored files: a PEM private-key block needs its BEGIN line and a
# base64 body (a library may name the label in a string constant); an
# encrypted key needs the legacy Proc-Type header; a secret word counts when
# a member or variable named with it is assigned a quoted value of six or
# more characters (libraries name options and messages after the words, a
# secret written into one is an assignment); and a quoted JWK private member
# counts when its value is a string that starts with 16 base64url
# characters (zxing-wasm keeps a member named d with a number in an object
# that is no JWK).
NARROW_TEXT_RULES = (
    (
        "text.private-key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*" + _PK_MARKER + r"-----\s*"
            r"(?:[A-Za-z-]+:[^\n]*\n\s*)*[A-Za-z0-9+/=]{16,}"
        ),
        "a PEM private-key block",
    ),
    (
        "text.encrypted-key",
        re.compile(r"Proc-Type:\s*4,\s*" + _ENC_MARKER),
        "an encrypted PEM key header",
    ),
    (
        "text.secret-word",
        # As the words rule: the first letters as one class (no IGNORECASE),
        # so the search skips to them.
        re.compile(
            _first_letter_class(_SECRET_WORDS) + r"\w*[\"'`]?\s*(?::(?!:)|=(?![=>]))\s*[\"'`]"
            "(?!(?i:" + _SECRET_WORDS + r")\w*[\"'`])[^\"'`\r\n]{6,}"
        ),
        "a key-store secret word assigned a quoted value",
    ),
    (
        "text.jwk-private-member",
        re.compile(_cat('"', _JWK_LITERAL_NAMES, '"', r"\s*:\s*\"[A-Za-z0-9_-]{16}")),
        "a JWK private member written as a JSON literal with a key-like value",
    ),
)

# A JWK private member written loosely: JS object literals, Python dict
# reprs, YAML.  Only a finding when a kty member is within KTY_WINDOW, and
# only with a value that starts with 16 base64url characters (quoted or not):
# a member's value is the key, while `d="M12 2C..."` (SVG path data),
# `const d = new Date()` or `{ d: d.toISOString() }` are everyday markup and
# code next to a verifier's `jwk.kty` checks.
_LOOSE_LEAD = r"(?:(?<=[{,(\s])|^)"
_JWK_PRIVATE_NAMES = _cat("d|p|q|dp|dq|qi|k|pr", "iv")
JWK_MEMBER_LOOSE = re.compile(
    _LOOSE_LEAD
    + r"(?P<q>['\"]?)(?:"
    + _JWK_PRIVATE_NAMES
    + r")(?P=q)\s*(?::(?!:)|=(?![=>]))\s*['\"`]?[A-Za-z0-9_-]{16}",
    re.MULTILINE,
)
KTY_MEMBER = re.compile(_LOOSE_LEAD + r"(?P<q>['\"]?)kty(?P=q)\s*[:=]", re.MULTILINE)
# The same written as member assignments: jwk.d = "...", jwk["d"] = "...".
# The private side needs a string value of 16 or more base64url characters,
# because `.k = ` and `.d = ` are everyday JavaScript.
JS_KTY_ASSIGN = re.compile(r"(?:\.kty|\[\s*['\"]kty['\"]\s*\])\s*=(?![=>])")
JS_PRIVATE_ASSIGN = re.compile(
    r"(?:\.(?:" + _JWK_PRIVATE_NAMES + r")|\[\s*['\"](?:" + _JWK_PRIVATE_NAMES + r")['\"]\s*\])"
    r"\s*=(?![=>])\s*['\"`][A-Za-z0-9_-]{16,}"
)
# A scalar private member (d, k, priv) written loosely with a value whose
# base64url length is exactly a private scalar's or a MAC key's, wherever the
# kty is: 32, 48, 56, 57, 64 or 66 bytes.  In a listed vendored file a value
# that is all hex digits in a template literal does not count: zxing-wasm
# 3.1.8 keeps its WebAssembly digest as var d=`<64 hex digits>`.
JWK_MEMBER_KEY_SIZED = re.compile(
    r"(?:(?<=[{,(\s.;])|^)(?P<q>['\"]?)(?:d|k|" + _cat("pr", "iv") + r")(?P=q)"
    r"\s*(?::(?!:)|=(?![=>]))\s*(?P<open>['\"`]?)(?P<value>[A-Za-z0-9_-]{43,88})=*(?![A-Za-z0-9+/_=-])",
    re.MULTILINE,
)
KEY_SIZED_LENGTHS = frozenset({43, 64, 75, 76, 86, 88})

# Member names that hold a private key, a seed or a mnemonic, whatever the
# encoding of the value (Multikey secretKeyMultibase, privateKeyJwk, ...).
SECRET_MEMBER_NAME = re.compile(
    _cat("(?:pri", "vate|sec", "ret)[-_]?key") + "(?:multibase|base58|base64|hex|jwk|pem)?|seed|mnemonic",
    re.IGNORECASE,
)
# The same names assigned a key-like literal outside JSON: 32 or more
# base64/hex/base58 characters, or a mnemonic of 12 or more words.
TEXT_SECRET_ASSIGN = re.compile(
    r"(?<![A-Za-z0-9_])['\"]?(?:"
    + _cat("(?:pri", "vate|sec", "ret)[-_]?key") + "(?:multibase|base58|base64|hex|jwk|pem)?|seed|mnemonic"
    + r")['\"]?\s*(?::(?!:)|=(?![=>]))\s*['\"`](?:[A-Za-z0-9+/=_-]{32,}|(?:[a-z]+ ){11,}[a-z]+)",
    re.IGNORECASE,
)

# COSE_Key private labels in CBOR diagnostic notation (RFC 8949 section 8):
# label -4 (d of OKP, EC2, RSA) or label -1 as a byte string (k of a
# symmetric key), near a kty (label 1) of 1..4.
COSE_DIAG_PRIVATE = re.compile(
    _LOOSE_LEAD + r"-(?P<label>[14])\s*:\s*(?:h|b64|b32|h32)['\"]", re.MULTILINE
)
COSE_DIAG_KTY = re.compile(_LOOSE_LEAD + r"1\s*:\s*(?P<kty>[1-4])(?![0-9])", re.MULTILINE)

#: Rules a listing in the vendor manifest narrows for that file (never
#: switches off).  Only rules that match words and literal spellings real
#: libraries use: the PEM labels in string constants, option names and
#: messages with the secret words, a JSON-quoted member named d in an object
#: that is no JWK (zxing-wasm 3.1.8), and a minifier's variable d holding a
#: 64-hex digest in a template literal (zxing-wasm 3.1.8 dist/cjs/full).
#: Every other rule applies to a listed file as it is.
VENDOR_NARROWED_RULES = frozenset({rule for rule, _, _ in NARROW_TEXT_RULES} | {"text.jwk-member-key-sized"})
#: Rules a listing switches off entirely: none.
VENDOR_OFF_RULES = frozenset(
    {rule for rule, _, _, narrowed in TEXT_RULES if narrowed} - {rule for rule, _, _ in NARROW_TEXT_RULES}
)

#: JWK private members per key type (RFC 7517, RFC 7518, RFC 8037, and the
#: AKP type of draft-ietf-cose-dilithium).
JWK_PRIVATE_MEMBERS = {
    "EC": frozenset({"d"}),
    "OKP": frozenset({"d"}),
    "RSA": frozenset({"d", "p", "q", "dp", "dq", "qi", "oth"}),
    "oct": frozenset({"k"}),
    "AKP": frozenset({_cat("pr", "iv")}),
}
ALL_PRIVATE_MEMBERS = frozenset().union(*JWK_PRIVATE_MEMBERS.values())
# Members that make an object a JWK when its kty is missing or unknown.
JWK_SHAPE_MEMBERS = frozenset({"kty", "crv", "n", "k", "x5c", "key_ops"})


# --------------------------------------------------------------------------
# Binary rules.
# --------------------------------------------------------------------------

MAGIC_RULES = (
    (
        "bin.jks",
        re.compile(rb"\xfe\xed\xfe\xed\x00\x00\x00[\x01\x02]"),
        "a Java KeyStore (JKS) header",
    ),
    (
        "bin.jceks",
        re.compile(rb"\xce\xce\xce\xce\x00\x00\x00[\x01\x02]"),
        "a JCEKS key-store header",
    ),
    (
        "bin.openssh-key",
        re.compile(_bcat(rb"openssh-key-v1", rb"\x00")),
        "an OpenSSH key-file header",
    ),
    (
        # gzip is not here: every gzip member is inflated and rescanned (see
        # compressed_children), and a header-shape rule either misses real
        # encoders (zlib 1.2.12+ writes OS 0x13 on Apple) or, reduced to the
        # 4-byte magic, fires on random bytes (README, D-S01-6).
        "bin.compressed",
        re.compile(
            _bcat(
                rb"PK", rb"\x03\x04|PK", rb"\x05\x06",  # zip
                rb"|\xfd", rb"7zXZ\x00",  # xz
                rb"|7z", rb"\xbc\xaf\x27\x1c",  # 7z
                rb"|BZh[1-9](?:1AY&SY|\x17rE8P\x90)",  # bzip2
                rb"|\x28\xb5", rb"\x2f\xfd",  # zstd
                rb"|Rar!", rb"\x1a\x07",  # rar
            ),
            re.DOTALL,
        ),
        "a compressed or archive stream, whose content the scan cannot read",
    ),
    (
        "bin.key-container-oid",
        re.compile(
            # PKCS#12 keyBag / pkcs8ShroudedKeyBag (1.2.840.113549.1.12.10.1.1-2)
            rb"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01[\x01\x02]"
            # any PKCS#5 OID (PBES1, PBES2, PBKDF2, PBMAC1) or PKCS#12 PBE id
            rb"|\x06[\x09\x0a]\x2a\x86\x48\x86\xf7\x0d\x01(?:\x05|\x0c\x01)",
        ),
        "a PKCS#12 key-bag or a PKCS#5/PKCS#12 PBE OID",
    ),
)

DER_RULE_DETAIL = {
    "bin.pkcs8-private-key": "PKCS#8 PrivateKeyInfo structure",
    "bin.encrypted-private-key": "PKCS#8 EncryptedPrivateKeyInfo structure",
    "bin.ec-private-key": "SEC1 EC private key structure",
    "bin.rsa-private-key": "PKCS#1 RSA (or DSA) private key structure",
    "bin.pkcs12": "PKCS#12 PFX structure",
}

# A DER/BER length: short form, indefinite (0x80), or long form up to 4 bytes.
_DER_LEN = rb"(?:[\x00-\x80]|\x81[\x00-\xff]|\x82[\x00-\xff]{2}|\x83[\x00-\xff]{3}|\x84[\x00-\xff]{4})"
# SEQUENCE { INTEGER version (0, 1 or 3), ... }: PKCS#8, SEC1, PKCS#1, PKCS#12.
_DER_VERSIONED = re.compile(rb"(?=\x30" + _DER_LEN + rb"\x02\x01[\x00\x01\x03])", re.DOTALL)
# SEQUENCE { SEQUENCE { OID pkcs-5.* | pkcs-12PbeIds.*, ... }, OCTET STRING }.
_DER_PBE = re.compile(
    rb"(?=\x30"
    + _DER_LEN
    + rb"\x30"
    + _DER_LEN
    + rb"\x06[\x09-\x0b]\x2a\x86\x48\x86\xf7\x0d\x01(?:\x05|\x0c\x01))",
    re.DOTALL,
)
_PKCS7_PREFIX = bytes.fromhex("2a864886f70d0107")  # 1.2.840.113549.1.7


def _der_head(data: bytes, off: int):
    """(tag, content offset, length or None if indefinite) of a BER item."""
    if off + 2 > len(data):
        return None
    tag = data[off]
    if tag & 0x1F == 0x1F:
        return None
    first = data[off + 1]
    off += 2
    if first < 0x80:
        return tag, off, first
    if first == 0x80:
        return (tag, off, None) if tag & 0x20 else None
    count = first & 0x7F
    if count > 4 or off + count > len(data):
        return None
    return tag, off + count, int.from_bytes(data[off : off + count], "big")


def _der_skip(data: bytes, off: int, depth: int = 0):
    """Offset just past the BER item at off, or None."""
    head = _der_head(data, off)
    if head is None:
        return None
    _, start, length = head
    if length is not None:
        end = start + length
        return end if end <= len(data) else None
    if depth >= 16:
        return None
    pos = start
    for _ in range(4096):
        if data[pos : pos + 2] == b"\x00\x00":
            return pos + 2
        pos = _der_skip(data, pos, depth + 1)
        if pos is None:
            return None
    return None


def _der_children(data: bytes, off: int, count: int):
    """Up to `count` (tag, content offset, length) children of the SEQUENCE at off.

    Tolerates truncation: the last child returned may run past the data.
    """
    head = _der_head(data, off)
    if head is None or head[0] != 0x30:
        return []
    _, pos, length = head
    end = len(data) if length is None else min(len(data), pos + length)
    out = []
    while len(out) < count and pos < end:
        if length is None and data[pos : pos + 2] == b"\x00\x00":
            break
        child = _der_head(data, pos)
        if child is None:
            break
        out.append(child)
        pos = _der_skip(data, pos)
        if pos is None:
            break
    return out


def _classify_versioned(data: bytes, off: int):
    kids = _der_children(data, off, 4)
    if len(kids) < 2:
        return None
    tag0, start0, len0 = kids[0]
    if tag0 != 0x02 or len0 != 1:
        return None
    version = data[start0]
    tag1, start1, len1 = kids[1]
    if version == 3 and tag1 == 0x30:
        # PFX: version 3, then a ContentInfo whose contentType is PKCS#7.
        oid = _der_head(data, start1)
        if oid and oid[0] == 0x06 and data[oid[1] : oid[1] + 8] == _PKCS7_PREFIX:
            return "bin.pkcs12"
        return None
    if version in (0, 1) and tag1 == 0x30 and len(kids) >= 3:
        # PrivateKeyInfo: version, AlgorithmIdentifier { OID, ... }, OCTET STRING.
        oid = _der_head(data, start1)
        tag2, _, len2 = kids[2]
        if oid and oid[0] == 0x06 and tag2 in (0x04, 0x24) and (len2 is None or len2 >= 16):
            return "bin.pkcs8-private-key"
        return None
    if version == 1 and tag1 == 0x04 and len1 is not None and 16 <= len1 <= 133:
        # ECPrivateKey: version 1, the scalar, then optional [0] and [1].
        if len(kids) == 2 or kids[2][0] in (0xA0, 0xA1):
            return "bin.ec-private-key"
        return None
    if (
        version in (0, 1)
        and tag1 == 0x02
        and len1 is not None
        and len1 >= 32
        and len(kids) >= 4
        and kids[2][0] == 0x02
        and kids[3][0] == 0x02
    ):
        # RSAPrivateKey: version, then the modulus and further INTEGERs.  A
        # PKCS#1 RSAPublicKey starts with the modulus itself (never a
        # one-byte version), so it is not matched.
        return "bin.rsa-private-key"
    return None


def _classify_pbe(data: bytes, off: int):
    kids = _der_children(data, off, 2)
    if len(kids) == 2 and kids[0][0] == 0x30 and kids[1][0] in (0x04, 0x24):
        return "bin.encrypted-private-key"
    return None


def der_private_structures(data: bytes):
    """Yield (rule, offset) for each kind of DER key structure, first offset only."""
    seen = set()
    for pattern, classify in ((_DER_VERSIONED, _classify_versioned), (_DER_PBE, _classify_pbe)):
        for match in pattern.finditer(data):
            kind = classify(data, match.start())
            if kind is not None and kind not in seen:
                seen.add(kind)
                yield kind, match.start()


# --------------------------------------------------------------------------
# COSE_Key probe at every offset: a bounded CBOR reader, no dependency.
# --------------------------------------------------------------------------

#: COSE_Key private labels per kty (RFC 9052 section 7, RFC 9053 section 7,
#: RFC 8230 section 4 for RSA, and the AKP type of draft-ietf-cose-dilithium).
#: A map is only a COSE_Key candidate when it also has the member that kty
#: makes mandatory for a private key: crv (-1, an integer) for OKP and EC2,
#: n (-1, a byte string) for RSA; random binary data otherwise forms such a
#: map now and then.
COSE_PRIVATE_LABELS = {
    1: frozenset({-4}),  # OKP: d
    2: frozenset({-4}),  # EC2: d
    3: frozenset(range(-12, -2)),  # RSA: d, p, q, dP, dQ, qInv, other, r_i, d_i, t_i
    4: frozenset({-1}),  # Symmetric: k
    7: frozenset({-2}),  # AKP: priv
}

# A map head of any width (2 or more pairs, or indefinite).
_CBOR_MAP_START = re.compile(rb"[\xa2-\xbb\xbf]")
# Cheap pre-filter, whatever the encoding width: a small negative integer
# label followed by a byte string or a tag.
_COSE_PRIVATE_HINT = re.compile(
    rb"(?:[\x20-\x37]|\x38[\x00-\x0b]|\x39\x00[\x00-\x0b]|\x3a\x00\x00\x00[\x00-\x0b]|\x3b\x00{7}[\x00-\x0b])"
    rb"[\x40-\x5b\x5f\xc0-\xdb]"
)


def _cbor_head(data: bytes, off: int):
    """(major type, argument or None if indefinite, next offset) or None."""
    if off >= len(data):
        return None
    initial = data[off]
    major, info = initial >> 5, initial & 0x1F
    off += 1
    if info < 24:
        return major, info, off
    if info <= 27:
        size = 1 << (info - 24)
        if off + size > len(data):
            return None
        return major, int.from_bytes(data[off : off + size], "big"), off + size
    if info == 31 and major in (2, 3, 4, 5):
        return major, None, off
    return None


def _cbor_skip(data: bytes, off: int, work: list, depth: int = 0):
    """Offset just past the CBOR item at off, or None (also when work runs out)."""
    work[0] -= 1
    if work[0] < 0 or depth > 4:
        return None
    head = _cbor_head(data, off)
    if head is None:
        return None
    major, arg, pos = head
    if major in (0, 1, 7):
        return pos
    if major in (2, 3):
        if arg is None:
            while pos < len(data) and data[pos] != 0xFF:
                pos = _cbor_skip(data, pos, work, depth + 1)
                if pos is None:
                    return None
            return pos + 1 if pos < len(data) else None
        end = pos + arg
        return end if end <= len(data) else None
    if major == 6:
        return _cbor_skip(data, pos, work, depth + 1)
    items = None if arg is None else arg * (2 if major == 5 else 1)
    count = 0
    while True:
        if items is None:
            if pos >= len(data):
                return None
            if data[pos] == 0xFF:
                return pos + 1
        elif count >= items:
            return pos
        pos = _cbor_skip(data, pos, work, depth + 1)
        if pos is None:
            return None
        count += 1


def _cbor_int(data: bytes, off: int):
    """The integer at off, in any encoding width, or None."""
    head = _cbor_head(data, off)
    if head is None or head[1] is None:
        return None
    if head[0] == 0:
        return head[1]
    if head[0] == 1:
        return -1 - head[1]
    return None


def _cose_private_value(data: bytes, off: int) -> bool:
    """A byte string of 16 or more bytes (or indefinite), bare or under one tag."""
    head = _cbor_head(data, off)
    if head is not None and head[0] == 6:
        head = _cbor_head(data, head[2])
    return head is not None and head[0] == 2 and (head[1] is None or head[1] >= 16)


def _cose_key_at(data: bytes, off: int):
    head = _cbor_head(data, off)
    if head is None or head[0] != 5:
        return None
    _, pairs, pos = head
    if pairs is not None and pairs > 32:
        return None
    work = [256]
    ktys = []
    private = []
    minus_one = None  # "int", "text", "bytes" or None: crv for OKP/EC2, n for RSA
    index = 0
    while pairs is None or index < pairs:
        if pairs is None and pos < len(data) and data[pos] == 0xFF:
            break
        key = _cbor_int(data, pos)
        value_off = _cbor_skip(data, pos, work)
        if value_off is None:
            return None
        if key == 1:
            kty = _cbor_int(data, value_off)
            if kty is not None:
                ktys.append(kty)
        elif key is not None and key < 0:
            if _cose_private_value(data, value_off):
                private.append(key)
            if key == -1:
                if _cbor_int(data, value_off) is not None:
                    minus_one = "int"
                elif value_off < len(data) and data[value_off] >> 5 == 3:
                    minus_one = "text"
                elif _cose_private_value(data, value_off):
                    minus_one = "bytes"
                else:
                    minus_one = None
        pos = _cbor_skip(data, value_off, work)
        if pos is None:
            return None
        index += 1
        if index > 32:
            return None
    for kty in ktys:
        if not _cose_shape(kty, minus_one):
            continue
        found = sorted(COSE_PRIVATE_LABELS.get(kty, frozenset()).intersection(private))
        if found:
            return f"kty {kty} with private label {found[0]}"
    return None


def _cose_shape(kty: int, minus_one) -> bool:
    """Whether label -1 is what a private key of this kty must carry: crv
    (int / tstr, RFC 9053 section 7.1) for OKP and EC2, the modulus n or the
    key k (bstr) for RSA and Symmetric."""
    if kty in (1, 2):
        return minus_one in ("int", "text")
    if kty in (3, 4):
        return minus_one == "bytes"
    return True


def cose_private_key(data: bytes):
    """(offset, description) of the first COSE_Key map with a private label.

    No canonical-encoding pre-filter: labels, kty and lengths may use any
    width the CBOR grammar allows.
    """
    if _COSE_PRIVATE_HINT.search(data) is None:
        return None
    for match in _CBOR_MAP_START.finditer(data):
        hit = _cose_key_at(data, match.start())
        if hit is not None:
            return match.start(), hit
    return None


# --------------------------------------------------------------------------
# Structural CBOR reader for walking (no tag semantics, no dependency).
#
# cbor2 interprets tags (dates, regular expressions, MIME messages, shared
# references that can form cycles) and rejects an item it cannot interpret;
# this reader only follows the grammar, so neither an odd tag nor a cycle
# hides what is inside.  cbor2 stays the strict validator of published
# .mdoc and .cwt files (format.cbor).
# --------------------------------------------------------------------------


class CborMap(list):
    """A CBOR map as a list of (key, value) pairs: keys may repeat or be unhashable."""


class CborTag:
    __slots__ = ("tag", "value")

    def __init__(self, tag: int, value) -> None:
        self.tag = tag
        self.value = value


class _CborLimit(Exception):
    pass


_CBOR_SIMPLE = {20: False, 21: True, 22: None, 23: None}


def cbor_read(data: bytes, off: int, budget: list, depth: int = 0):
    """(value, next offset) of the CBOR item at off, or None when malformed.

    budget is a one-element list of items left; _CborLimit when it runs out.
    """
    budget[0] -= 1
    if budget[0] < 0:
        raise _CborLimit("items")
    if depth > MAX_CBOR_DEPTH:
        return None  # deeper than cbor2 accepts: not CBOR for this purpose
    head = _cbor_head(data, off)
    if head is None:
        return None
    major, arg, pos = head
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        if arg is None:
            chunks = []
            while True:
                if pos >= len(data):
                    return None
                if data[pos] == 0xFF:
                    pos += 1
                    break
                chunk = _cbor_head(data, pos)
                if chunk is None or chunk[0] != major or chunk[1] is None or chunk[2] + chunk[1] > len(data):
                    return None
                chunks.append(data[chunk[2] : chunk[2] + chunk[1]])
                pos = chunk[2] + chunk[1]
            raw = b"".join(chunks)
        else:
            if pos + arg > len(data):
                return None
            raw = data[pos : pos + arg]
            pos += arg
        return (raw if major == 2 else raw.decode("utf-8", "surrogateescape")), pos
    if major == 6:
        inner = cbor_read(data, pos, budget, depth + 1)
        if inner is None:
            return None
        return CborTag(arg, inner[0]), inner[1]
    if major == 7:
        if arg is None:
            return None
        return _CBOR_SIMPLE.get(arg) if data[off] & 0x1F < 25 else 0.0, pos
    if arg is not None and arg > len(data) - pos:
        return None  # more items than bytes left
    out = CborMap() if major == 5 else []
    count = 0
    while arg is None or count < arg:
        if arg is None:
            if pos >= len(data):
                return None
            if data[pos] == 0xFF:
                pos += 1
                break
        first = cbor_read(data, pos, budget, depth + 1)
        if first is None:
            return None
        pos = first[1]
        if major == 5:
            second = cbor_read(data, pos, budget, depth + 1)
            if second is None:
                return None
            pos = second[1]
            out.append((first[0], second[0]))
        else:
            out.append(first[0])
        count += 1
    return out, pos


# --------------------------------------------------------------------------
# Findings and the per-file recursion state.
# --------------------------------------------------------------------------


class Finding:
    __slots__ = ("rule", "path", "detail")

    def __init__(self, rule: str, path: str, detail: str) -> None:
        self.rule = rule
        self.path = path
        self.detail = detail

    def line(self) -> str:
        return f"{self.rule}\t{self.path}\t{self.detail}"

    def sort_key(self):
        return (self.path, self.rule, self.detail)


class FileScan:
    """Findings for one file (first detail per rule) and its shared bounds."""

    def __init__(self, display: str, narrow: bool = False) -> None:
        self.display = display
        self.narrow = narrow  # a vendored file listed in the vendor manifest
        self.found: dict[str, str] = {}
        self.budget = MAX_DECODED
        self.json_nodes = MAX_JSON_NODES
        self.short_texts = MAX_SHORT_TEXTS
        self.seen: set[bytes] = set()
        self.headerless: set[bytes] = set()  # digests of raw deflate/LZMA2 output
        self.extra: list[tuple[bytes, str]] = []

    def add(self, rule: str, detail: str, where: str = "") -> None:
        if rule not in self.found:
            self.found[rule] = detail + (f" (via {where[3:]})" if where else "")

    def findings(self):
        return [Finding(rule, self.display, detail) for rule, detail in self.found.items()]


# --------------------------------------------------------------------------
# Text views.
# --------------------------------------------------------------------------

_ESCAPES = re.compile(
    r"\\u\{(?P<brace>[0-9A-Fa-f]{1,6})\}|\\u(?P<u>[0-9A-Fa-f]{4})|\\x(?P<x>[0-9A-Fa-f]{2})"
    r"|\\(?P<o>[0-7]{1,3})"  # C, Python and legacy JS octal, \0 included
    r"|\\(?P<c>[\"'/\\nrt])"
)
_PERCENT = re.compile(r"%(?P<x>[0-9A-Fa-f]{2})")
_SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t"}


def _unescape_one(match: re.Match) -> str:
    for group in ("brace", "u", "x"):
        value = match.group(group)
        if value is not None:
            code = int(value, 16)
            return chr(code) if code <= 0x10FFFF else ""
    octal = match.group("o")
    if octal is not None:
        return chr(int(octal, 8))  # up to U+01FF; beyond U+00FF it is '?' as bytes
    char = match.group("c")
    return _SIMPLE_ESCAPES.get(char, char)


def _unescape(text: str) -> str:
    if "%" in text:
        text = _PERCENT.sub(lambda m: chr(int(m.group("x"), 16)), text)
    if "&" in text:
        text = html.unescape(text)
    if "\\" in text:
        text = _ESCAPES.sub(_unescape_one, text)
    return text


def _wide_encoding(data: bytes):
    """(codec, BOM length) when the bytes look like UTF-16 or UTF-32."""
    if data[:4] == b"\xff\xfe\x00\x00":
        return "utf-32-le", 4
    if data[:4] == b"\x00\x00\xfe\xff":
        return "utf-32-be", 4
    if data[:2] == b"\xff\xfe":
        return "utf-16-le", 2
    if data[:2] == b"\xfe\xff":
        return "utf-16-be", 2
    sample = data[:65536]
    half = len(sample) // 2
    if half >= 2:
        even = sample[0::2].count(0)
        odd = sample[1::2].count(0)
        if odd > 0.3 * half and odd > 4 * even:
            return "utf-16-le", 0
        if even > 0.3 * half and even > 4 * odd:
            return "utf-16-be", 0
    return None


# Escapes that spell one byte each in JS, JSON, Python and C string literals
# (three-digit octal only: a lone \0 or \1 is as likely a regex backreference
# or a stray backslash in binary data as a byte).
_BYTE_ESCAPES = re.compile(r"\\x[0-9A-Fa-f]{2}|\\u00[0-9A-Fa-f]{2}|\\[0-3][0-7]{2}")


def _bytes_or_question(error):
    """Encode error handler: a lone surrogate from a surrogateescape decode
    is the byte it stood for; any other character beyond U+00FF is '?'."""
    if not isinstance(error, UnicodeEncodeError):
        raise error
    chunk = error.object[error.start : error.end]
    return bytes(ord(char) - 0xDC00 if 0xDC80 <= ord(char) <= 0xDCFF else 0x3F for char in chunk), error.end


codecs.register_error("leakscan.bytes", _bytes_or_question)


def _is_utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _at_least(pattern: re.Pattern, text: str, count: int) -> bool:
    for found, _ in enumerate(pattern.finditer(text), 1):
        if found >= count:
            return True
    return False


def text_views(data: bytes):
    """Distinct (label, text, as_bytes) views of one blob.

    as_bytes marks an unescaped view that is also rescanned as bytes, because
    escapes such as \\x30\\x81 spell bytes: the unescaped view of a UTF-8
    blob, or of any view holding MIN_BYTE_ESCAPES escapes that each spell a
    byte (a string of escapes and raw bytes in a binary file).  The
    unescaped view of another binary blob differs only where random bytes
    look like an escape; rescanning it would repeat the blob.  See also
    utf8_view_bytes, which reads a UTF-8 blob one code point per byte.
    """
    candidates = [("", data.decode("latin-1"))]
    wide = _wide_encoding(data)
    if wide is not None:
        codec, bom = wide
        candidates.append((codec, data[bom:].decode(codec, "replace")))
    if b"\x00" in data:
        candidates.append(("NUL-stripped", data.replace(b"\x00", b"").decode("latin-1")))
    views = []
    seen = set()
    for label, text in candidates:
        for view_label, view, escaped in ((label, text, False), (f"{label} unescaped".strip(), _unescape(text), True)):
            if view in seen:
                continue
            seen.add(view)
            as_bytes = escaped and (
                (not label and _is_utf8(data)) or _at_least(_BYTE_ESCAPES, text, MIN_BYTE_ESCAPES)
            )
            views.append((view_label, view, as_bytes))
    return views


def utf8_view_bytes(data: bytes):
    """The blob decoded as UTF-8 and unescaped, one byte per code point.

    A repr or a JSON/JS string of binary data writes the printable
    characters U+00A1..U+00FF as themselves, which in a UTF-8 file are two
    bytes each; the latin-1 views keep those two bytes, so the DER they spell
    is broken.  Here each code point up to U+00FF is one byte again (escapes
    too), anything above is '?'.  Only for a blob that is not ASCII and is
    either UTF-8 or holds MIN_BYTE_ESCAPES byte escapes; in that second case
    a byte that is not UTF-8 is kept as itself, so one stray byte cannot
    hide the rest.  None when there is nothing to add.
    """
    if data.isascii():
        return None  # the latin-1 views already read it this way
    if _is_utf8(data):
        text = data.decode("utf-8")
    elif _at_least(_BYTE_ESCAPES, data.decode("latin-1"), MIN_BYTE_ESCAPES):
        text = data.decode("utf-8", "surrogateescape")
    else:
        return None
    return _unescape(text).encode("latin-1", "leakscan.bytes")


# --------------------------------------------------------------------------
# Encoded runs.
# --------------------------------------------------------------------------

_B64_CHAR = r"[A-Za-z0-9+/_-]"
_B64_BREAK = r"(?:\r?\n|\\r\\n|\\n)[ \t]*"
# A contiguous run of MIN_BASE64_RUN, or lines of 16 or more joined across
# line breaks (a PEM body, wrapped MIME): each is decoded on its own, so what
# it holds starts at offset 0 of a decode (the offset raw deflate, LZMA and a
# CBOR item are read at).
B64_RUN = re.compile(
    rf"(?:{_B64_CHAR}{{16,}}{_B64_BREAK})+{_B64_CHAR}+|{_B64_CHAR}{{{MIN_BASE64_RUN},}}"
)
_B64_STRIP = re.compile(r"\s+|\\[rn]")
# Two or more pieces of any length joined by what may sit between the pieces
# of one wrapped value: whitespace (a line break, indentation, spaces, tabs),
# the \n, \r and \t escapes of a JSON or JS string, and a backslash line
# continuation.  A piece has no minimum length, so a value wrapped at one
# character per line is one run; the length that counts is that of the
# joined characters.  Every gap starts with a character outside the
# alphabet, a run starts only where a piece starts, and nothing is given back
# (possessive quantifiers), so the scan is linear in the text.
_B64_GAP = r"(?:\s|\\[nrt]|\\\r?\n)"
B64_JOINED = re.compile(rf"(?<![A-Za-z0-9+/_-]){_B64_CHAR}++(?:{_B64_GAP}++{_B64_CHAR}++)+")
# A joined run's characters are what is left once its gaps are removed (not
# its alphabet characters: the n of a \n escape is no part of the value).
_B64_GAPS = re.compile(_B64_GAP)
# Prose is a run of pieces too, and almost all lower case; base64 of a binary
# value is not (about 40% of its characters are lower-case letters, and the
# DER of every key starts with upper-case ones).  A joined run is decoded
# only when at least one character in eight is something else, which keeps
# an 8 MiB page of prose from turning into 24 MiB of decodes.
_DROP_LOWER = str.maketrans("", "", "abcdefghijklmnopqrstuvwxyz")
# One piece of MIN_SHORT_BASE64 to MIN_BASE64_RUN - 1 characters, whatever
# surrounds it; '=' padding after it is not read (_short_text_decodings).
B64_SHORT = re.compile(
    rf"(?<![A-Za-z0-9+/_-]){_B64_CHAR}{{{MIN_SHORT_BASE64},{MIN_BASE64_RUN - 1}}}(?![A-Za-z0-9+/_-])"
)
# Base64 wrapped into comment or quote lines: each line holds a prefix (#,
# //, >, a block comment's *, or ;), then one piece.  The first line may
# hold other text before its piece ("# key: MIGH...").  In every block of
# two or more such lines the prefixes (with their indentation and the
# spacing after them) are replaced by spaces before the base64 passes run
# (_mask_line_prefixes), so the lines join as the same lines without
# prefixes would: one run, decoded once (a draft that decoded the joined
# block next to its lines did the work twice: 21 s to 50 s on 8 MiB).  At
# most MAX_PREFIX_INDENT characters of indentation and of spacing after the
# prefix are read, and every quantifier but the first line's label is
# possessive.  // is exactly two characters, so a piece that starts with /
# keeps it.
_LINE_PREFIX = r"(?:#++|//|>(?:[ \t]{0,8}+>)*+|\*|;++)"
_PREFIXED_LINE = rf"[ \t]{{0,{MAX_PREFIX_INDENT}}}+{_LINE_PREFIX}[ \t]{{0,{MAX_PREFIX_INDENT}}}+"
_PREFIXED_LABEL = r"(?:[^\n]*[ \t:=])?"
_PREFIXED_TAIL = r"=*+[ \t]*+\r?$"
_B64_PREFIXED_BLOCK = (
    rf"{_PREFIXED_LINE}{_PREFIXED_LABEL}{_B64_CHAR}++{_PREFIXED_TAIL}"
    rf"(?:\n{_PREFIXED_LINE}{_B64_CHAR}++{_PREFIXED_TAIL})+"
)
# A block that starts a line is searched as the text's start (B64_PREFIXED,
# matched there only) and as the block after a line break (group 1 of
# B64_PREFIXED_AFTER_LF): the search skips ahead to the line break, a
# literal, where ^ in MULTILINE mode is tried at every character
# (_line_blocks).
B64_PREFIXED = re.compile(rf"^{_B64_PREFIXED_BLOCK}", re.MULTILINE)
B64_PREFIXED_AFTER_LF = re.compile(rf"\n({_B64_PREFIXED_BLOCK})", re.MULTILINE)
_LINE_PREFIX_ONLY = re.compile(_PREFIXED_LINE)
# PEM armour lines are no part of the base64 around them: the body of a
# block is decoded from its first character, as one run, and once.
_PEM_ARMOUR = re.compile(r"-----(?:BEGIN|END) [A-Z0-9 ]{1,64}-----")
_URLSAFE = str.maketrans("-_", "+/")
# Bytes that count as text in a short decode: printable ASCII, tab, CR, LF.
_TEXT_BYTES = bytes(range(0x20, 0x7F)) + b"\t\n\r"
HEX_RUN = re.compile(
    rf"[0-9A-Fa-f]{{{2 * MIN_HEX_BYTES},}}|(?:[0-9A-Fa-f]{{2}}[: ]){{{MIN_HEX_BYTES - 1},}}[0-9A-Fa-f]{{2}}"
)
# A hex dump, line by line: groups of hex digits separated by spaces or a
# colon, an optional trailing colon (openssl's -text output), and an
# optional ASCII gutter after two or more spaces (xxd's characters,
# hexdump -C's |...|), read possessively: a greedy gutter after a long run
# of spaces backtracked through every split of the line (minutes on one
# line of 200,000 spaces).  That covers xxd (any -g), xxd -p, hexdump -C,
# hexdump and od -x (16-bit words), od -tx1 with or without its offsets,
# and openssl's wrapped colon-separated bytes.  An offset column is a group
# like any other here, and so is a gutter that reads as hex (xxd prints the
# byte 0x61 as "a"); hex_dump_children tells them apart.  Every group and
# separator is possessive and the gutter is bounded, so a line costs time
# linear in its length.
_DUMP_GROUPS = r"[0-9A-Fa-f]{2,}+(?:(?::[ \t]*+|[ \t]++)[0-9A-Fa-f]{2,}+)*"
_DUMP_GUTTER = rf"(?:[ \t]{{2,}}+[^\n]{{1,{MAX_DUMP_GUTTER}}}+)?[ \t]*+\r?"
_DUMP_LINE = rf"[ \t]*+{_DUMP_GROUPS}:?{_DUMP_GUTTER}$"
_HEX_DUMP_BLOCK = rf"{_DUMP_LINE}(?:\n{_DUMP_LINE})*"
HEX_DUMP = re.compile(rf"^{_HEX_DUMP_BLOCK}", re.MULTILINE)  # as B64_PREFIXED
HEX_DUMP_AFTER_LF = re.compile(rf"\n({_HEX_DUMP_BLOCK})", re.MULTILINE)
_DUMP_LINE_GROUPS = re.compile(
    rf"[ \t]*+(?P<groups>{_DUMP_GROUPS}):?(?P<gutter>[ \t]{{2,}}+[^\n]{{1,{MAX_DUMP_GUTTER}}}+)?[ \t]*+\r?\Z"
)
_HEX_GROUP = re.compile(r"[0-9A-Fa-f]+")
_HEX_LETTER = re.compile(r"[A-Fa-f]")
# A hex block labelled as a private key: openssl -text output (priv:, the
# RSA privateExponent, prime and exponent blocks and coefficient, ML-DSA's
# seed) and the same written as YAML or notes (private-key:, privKey:,
# priv_key:, d: or D:, SEED:), with MIN_LABELLED_HEX bytes or more on the
# label's line or the lines below it (colons, spaces or nothing between the
# bytes; wrapped lines indented; a 0x prefix, or a YAML block scalar's | or >
# after the colon, allowed).  openssl ecparam's "Seed:" is the curve's public
# seed, so only seed and SEED count.  A
# raw scalar has no DER structure to give it away, so the label is the
# finding.  Unquoted only: a quoted member is the JSON and JWK rules' job.
# public blocks (pub:, modulus:, a certificate's signature) have no such
# label.
# The search runs colon first: HEX_AFTER_COLON finds the bytes after any
# colon (a literal it skips ahead to), and labelled_private_hex checks the
# label before that colon (PRIVATE_LABEL_BEFORE, within MAX_LABEL_GAP spaces
# or tabs), ten times faster than a search for the labels' first letters.
# Each label is written x(?<![\w.$-]x)...: its left boundary checked after
# its first letter (a lookbehind sees before the search window).
_PRIVATE_HEX_LABEL = (
    r"[pP](?<![\w.$-][pP])(?:(?i:riv(?:ate)?(?:[-_ ]?key)?)|rivateExponent|rime[12])"
    r"|e(?<![\w.$-]e)xponent[12]|c(?<![\w.$-]c)oefficient|s(?<![\w.$-]s)eed|S(?<![\w.$-]S)EED|[dD](?<![\w.$-][dD])"
)
HEX_AFTER_COLON = re.compile(
    r":(?![:=])[ \t]*+(?:[|>][-+]?[ \t]*+)?(?:\r?\n[ \t]*+)?(?:0[xX])?"
    rf"(?P<hex>[0-9A-Fa-f]{{2}}(?:(?::?[ \t]*\r?\n[ \t]*|:|[ \t]+)?[0-9A-Fa-f]{{2}}){{{MIN_LABELLED_HEX - 1},}}+)"
)
PRIVATE_LABEL_BEFORE = re.compile(rf"(?:{_PRIVATE_HEX_LABEL})[ \t]{{0,{MAX_LABEL_GAP}}}\Z")
# A private-key label alone on the line right above a hex dump (searched
# within a short window before the dump; the dump starts a line).
_DUMP_LABEL = re.compile(rf"(?:{_PRIVATE_HEX_LABEL})[ \t]*:[ \t]*(?:[|>][-+]?[ \t]*)?\r?\n\Z")
B32_RUN = re.compile(rf"[A-Z2-7]{{{MIN_BASE32_RUN},}}=*|[a-z2-7]{{{MIN_BASE32_RUN},}}=*")
B45_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
_B45_INDEX = {char: index for index, char in enumerate(B45_ALPHABET)}
B45_RUN = re.compile(rf"[0-9A-Z $%*+\-./:]{{{MIN_BASE45_RUN},}}")
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {char: index for index, char in enumerate(B58_ALPHABET)}
_B58_BODY = re.compile(r"[1-9A-HJ-NP-Za-km-z]+")
# Multibase (W3C Controlled Identifiers): 'z' base58btc, 'u' base64url.
MULTIBASE_RUN = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:z[1-9A-HJ-NP-Za-km-z]{40,4096}|u[A-Za-z0-9_-]{40,})(?![A-Za-z0-9+/_-])"
)
# A multicodec private-key code (0x1300..0x13ff: ed25519-priv, p256-priv,
# secp256k1-priv, rsa-priv, ...) as the varint at the start of a value.
MULTICODEC_PRIVATE = re.compile(rb"[\x80-\xff][\x26\x27]")
#: Private key lengths after the varint (Ed25519, X25519, P-256, secp256k1,
#: P-384, X448, Ed448, a 64-byte expanded key, P-521).
MULTICODEC_KEY_LENGTHS = frozenset({32, 48, 56, 57, 64, 66})
RSA_PRIVATE_CODE = 0x1305
# A quoted literal with no whitespace (JSON/JS escapes allowed), and the two
# base85 alphabets its unescaped content may use (RFC 1924, Adobe ascii85).
_QUOTED_LITERAL = re.compile(
    rf"\"((?:[^\"\\\s]|\\.){{{MIN_BASE85_LITERAL},}})\"|'((?:[^'\\\s]|\\.){{{MIN_BASE85_LITERAL},}})'"
)
_LITERAL_ESCAPE = re.compile(r"\\(.)")
_B85_ALPHABET = re.compile(r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]+")
_A85_ALPHABET = re.compile(r"[!-uz]+")
# Two or more short quoted base64/hex literals joined by ',' or '+' (a JSON
# array of fragments, a JS string concatenation) or by whitespace alone (C's
# and Python's adjacent string literals, across lines too).
_JOINED_LITERALS = re.compile(
    r"(?:[\"'][A-Za-z0-9+/=_-]++[\"'](?:\s|\\\r?\n)*+(?:[,+](?:\s|\\\r?\n)*+)?)+[\"'][A-Za-z0-9+/=_-]++[\"']"
)
_LITERAL_BODY = re.compile(r"[\"']([A-Za-z0-9+/=_-]+)[\"']")
_ALL_HEX = re.compile(r"[0-9A-Fa-f]+")
# MIN_INT_LIST or more byte values separated by ',' or ';': a JS array or
# Uint8Array, a Python list, a C or Java initialiser (0x hex, decimal, or
# signed -128..-1, each optionally cast with Java's (byte)).  Whitespace and
# comments (//, /* */ and #, each up to MAX_LIST_COMMENT characters) may sit
# on either side of a separator.  Every alternative of _INT_GAP starts with
# its own character, so the pattern cannot backtrack catastrophically.
_INT_VALUE = r"(?:0[xX][0-9A-Fa-f]{1,2}|-?[0-9]{1,3})"
_INT_ITEM = r"(?:\(byte\)[ \t]*)?" + _INT_VALUE
_INT_COMMENT = (
    rf"//[^\n]{{0,{MAX_LIST_COMMENT}}}\n"
    rf"|/\*(?:[^*]|\*(?!/)){{0,{MAX_LIST_COMMENT}}}\*/"
    rf"|#[^\n]{{0,{MAX_LIST_COMMENT}}}\n"
)
_INT_GAP = rf"(?:[ \t\r\n]|{_INT_COMMENT})*"
INT_LIST = re.compile(
    rf"(?<![\w.$-]){_INT_ITEM}(?:{_INT_GAP}[,;]{_INT_GAP}{_INT_ITEM}){{{MIN_INT_LIST - 1},}}(?![\w.$])"
)
_INT_COMMENTS = re.compile(_INT_COMMENT)
_INT_VALUES = re.compile(_INT_VALUE)


def int_list_segments(run: str):
    """The bytes each stretch of MIN_INT_LIST or more byte values spells.

    A value out of byte range (a sentinel, a length, a 16-bit entry) ends one
    stretch and starts the next, so it cannot void the values around it.
    Numbers inside comments are not values.
    """
    segment = bytearray()
    for item in _INT_VALUES.findall(_INT_COMMENTS.sub(" ", run)):
        value = int(item, 16) if item[:2] in ("0x", "0X") else int(item, 10)
        if -128 <= value <= 255:
            segment.append(value & 0xFF)
            continue
        if len(segment) >= MIN_INT_LIST:
            yield bytes(segment)
        segment = bytearray()
    if len(segment) >= MIN_INT_LIST:
        yield bytes(segment)


def _base64_decodings(run: str, minimum: int = MIN_BASE64_RUN):
    """(alignment, bytes) for each of the four alignments of a run."""
    chars = _B64_STRIP.sub("", run).translate(_URLSAFE)
    for shift in range(4):
        body = chars[shift:]
        if len(body) % 4 == 1:
            body = body[:-1]
        if len(body) < minimum - 3:
            break
        body += "=" * (-len(body) % 4)
        try:
            yield shift, base64.b64decode(body, validate=True)
        except (binascii.Error, ValueError):
            continue


def _printable_char(char: str) -> bool:
    """Printable text in any script: printable ASCII, tab, CR, LF, or a
    letter, mark, number, punctuation mark or space separator (Unicode
    general categories L*, M*, N*, P* and Zs)."""
    if char < "\x80":
        return " " <= char < "\x7f" or char in "\t\n\r"
    category = unicodedata.category(char)
    return category[0] in "LMNP" or category == "Zs"


def _unicode_text(data: bytes) -> bool:
    """Valid UTF-8, not all ASCII, in which at most one character in eight
    is not printable ASCII (a394ac05's test: a word with an umlaut); or
    which holds a word of four ASCII letters and at most one character in
    eight that is not printable text in some script (_printable_char).  So
    a key-store secret in Latin, CJK or Devanagari letters after a secret
    word is text however many bytes each character takes; control
    characters, private-use and unassigned code points, surrogates and
    symbols count against it.  The ASCII word is what every text rule but
    the one-letter JWK members needs to fire; without it, random bytes that
    happen to decode to letters of some script (a minified identifier's
    decode often does) would be rescanned for nothing."""
    if data.isascii():
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    ascii_part = text.encode("ascii", "ignore")
    if 8 * (len(text) - len(ascii_part) + len(ascii_part.translate(None, _TEXT_BYTES))) <= len(text):
        return True
    if not _ASCII_WORD.search(ascii_part):
        return False
    other = sum(1 for char in text if not _printable_char(char))
    return 8 * other <= len(text)


# A short decode that is not text is kept all the same when its bytes, or
# its bytes with NULs removed (UTF-16), hold the start of a key-store secret
# word or a PIN: a secret written in Latin-1, UTF-16 or next to binary bytes
# is then read by the text rules.  The hint is broad on purpose; the rules
# decide.
_SECRET_HINT = re.compile(rb"(?i)pass|pwd|pin")
_ASCII_WORD = re.compile(rb"[A-Za-z]{4}")


def _kept_short_decode(data: bytes) -> bool:
    """Whether a short decode is rescanned: it is text (at most one byte in
    eight outside printable ASCII, tab, CR and LF, or _unicode_text), or it
    holds a secret hint, as it is or with its NULs removed.  Everything
    a394ac05 kept is kept: its test was the byte test and the first test of
    _unicode_text."""
    if 8 * len(data.translate(None, _TEXT_BYTES)) <= len(data):
        return True
    if _unicode_text(data) or _SECRET_HINT.search(data):
        return True
    return b"\x00" in data and _SECRET_HINT.search(data.replace(b"\x00", b"")) is not None


def _short_text_decodings(chars: str):
    """(alignment, bytes) for each alignment of a short base64 value, from
    MIN_SHORT_BASE64 characters, whose length can be base64 (not one more
    than a multiple of four) and that decodes to text or holds a secret hint
    (_kept_short_decode).  Any '=' padding is ignored: a wrong padding must
    not pick a misaligned decode and hide the right one.  Random words,
    nonces, salts and the x and y of a JWK decode to binary and are dropped,
    so only text (a secret word, an assignment, a Certify property, another
    encoding) is rescanned.  The characters come from the base64 alphabet
    (the caller's pattern), so no validation pass."""
    raw = chars.translate(_URLSAFE).encode("ascii")
    for shift in range(4):
        body = raw[shift:]
        if len(body) < MIN_SHORT_BASE64:
            break
        if len(body) % 4 == 1:
            continue  # no base64 has this length
        decoded = binascii.a2b_base64(body + b"=" * (-len(body) % 4))
        if _kept_short_decode(decoded):
            yield shift, decoded


def short_text_children(fs: FileScan, chars: str, label: str):
    """The short decodes of one value, counted against MAX_SHORT_TEXTS."""
    for shift, decoded in _short_text_decodings(chars):
        fs.short_texts -= 1
        if fs.short_texts < 0:
            fs.add("scan.limit", f"more than {MAX_SHORT_TEXTS} short base64 values that decode to text", label)
            return
        yield decoded, label + (f"+{shift}" if shift else "")


def base45_segments(text: str):
    """RFC 9285 decodes of the stretches of a run whose groups are in range.

    An out-of-range group (text around the payload, or the wrong alignment)
    ends one stretch and starts the next, so a payload glued to other text
    still decodes.
    """
    segment = bytearray()
    for index in range(0, len(text) - 1, 3):
        group = text[index : index + 3]
        value = sum(_B45_INDEX[char] * 45**power for power, char in enumerate(group))
        if value <= (0xFFFF if len(group) == 3 else 0xFF):
            segment += value.to_bytes(len(group) - 1, "big")
            continue
        if len(segment) >= MIN_CHILD_STRING:
            yield bytes(segment)
        segment = bytearray()
    if len(segment) >= MIN_CHILD_STRING:
        yield bytes(segment)


def base58_decode(text: str) -> bytes:
    number = 0
    for char in text:
        number = number * 58 + _B58_INDEX[char]
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * (len(text) - len(text.lstrip("1"))) + body


def multibase_decode(value: str):
    """The bytes of a 'z' or 'u' multibase value, or None."""
    body = value[1:]
    if value[:1] == "z" and _B58_BODY.fullmatch(body) and len(body) <= 4096:
        return base58_decode(body)
    if value[:1] == "u" and re.fullmatch(r"[A-Za-z0-9_-]+", body) and len(body) % 4 != 1:
        try:
            return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        except (binascii.Error, ValueError):
            return None
    return None


def multibase_children(fs: FileScan, value: str, where: str, children: list) -> None:
    decoded = multibase_decode(value)
    if decoded is None or len(decoded) < MIN_CHILD_STRING:
        return
    if MULTICODEC_PRIVATE.match(decoded):
        code = (decoded[0] & 0x7F) | (decoded[1] << 7)
        payload = decoded[2:]
        if len(payload) in MULTICODEC_KEY_LENGTHS or (code == RSA_PRIVATE_CODE and payload[:1] == b"\x30"):
            fs.add("multibase.private-key", f"a multibase value holding multicodec private key 0x{code:04x}", where)
    children.append((decoded, f"{where} > multibase"))


def base64_children(fs: FileScan, text: str, where: str):
    """Every base64 value in a text view.

    1. Each B64_RUN (a contiguous run of MIN_BASE64_RUN or more, or lines of
       16 or more joined across line breaks), decoded at all four alignments.
    2. Each run of two or more pieces joined across any gaps (B64_JOINED):
       MIN_BASE64_RUN or more joined characters are decoded at all four
       alignments, unless the run is a B64_RUN already; a shorter run of
       MIN_SHORT_BASE64 or more is decoded only when it decodes to text.
    3. Each piece of MIN_SHORT_BASE64 to MIN_BASE64_RUN - 1 characters
       (B64_SHORT), wherever it is, decoded when it decodes to text: a value
       inside a run of words starts at its own alignment.
    PEM armour lines are masked first, with characters that are neither
    base64 nor a gap, and the prefixes of comment and quote lines that each
    hold one piece with spaces (_mask_line_prefixes), so the char offsets
    stay those of the text.
    """
    if "-----" in text:
        text = _PEM_ARMOUR.sub(lambda match: "." * len(match.group(0)), text)
    text = _mask_line_prefixes(text)
    spans = set()
    for match in B64_RUN.finditer(text):
        spans.add(match.span())
        for shift, decoded in _base64_decodings(match.group(0)):
            label = f"base64 at char {match.start()}" + (f"+{shift}" if shift else "")
            yield decoded, f"{where} > {label}"
    for match in B64_JOINED.finditer(text):
        if match.end() - match.start() < MIN_SHORT_BASE64:
            continue  # fewer than MIN_SHORT_BASE64 characters, gaps included
        chars = _B64_GAPS.sub("", match.group(0))
        if len(chars) >= MIN_BASE64_RUN:
            if match.span() not in spans and 8 * len(chars.translate(_DROP_LOWER)) >= len(chars):
                for shift, decoded in _base64_decodings(chars):
                    label = f"wrapped base64 at char {match.start()}" + (f"+{shift}" if shift else "")
                    yield decoded, f"{where} > {label}"
        elif len(chars) >= MIN_SHORT_BASE64:
            yield from short_text_children(fs, chars, f"{where} > short base64 at char {match.start()}")
    for match in B64_SHORT.finditer(text):
        yield from short_text_children(fs, match.group(0), f"{where} > short base64 at char {match.start()}")


def _line_blocks(first: re.Pattern, after_lf: re.Pattern, text: str):
    """(start, block) for each block that starts a line: `first` matched at
    the start of the text, then `after_lf` (a line break, then the block as
    group 1) from there on."""
    pos = 0
    match = first.match(text)
    if match is not None:
        yield 0, match.group(0)
        pos = match.end()
    for match in after_lf.finditer(text, pos):
        yield match.start(1), match.group(1)


def labelled_private_hex(text: str):
    """The first hex block of MIN_LABELLED_HEX bytes or more labelled as a
    private key (HEX_AFTER_COLON after PRIVATE_LABEL_BEFORE) that holds a
    letter a-f, or None.  A decimal number (a BigInt literal) is no hex
    dump: 28 random bytes hold a letter a-f but with a probability of
    10^-13."""
    for match in HEX_AFTER_COLON.finditer(text):
        colon = match.start()
        if PRIVATE_LABEL_BEFORE.search(text, max(0, colon - 16 - MAX_LABEL_GAP), colon) and _HEX_LETTER.search(
            match.group("hex")
        ):
            return match
    return None


def _mask_line_prefixes(text: str) -> str:
    """The text with the prefix of every line of each B64_PREFIXED block
    (indentation, the comment or quote prefix, the spacing after it)
    replaced by as many spaces; the first line's label, if any, stays."""
    if "\n" not in text or not ("#" in text or "//" in text or ">" in text or "*" in text or ";" in text):
        return text  # two lines at least, and a prefix
    out = []
    done = 0
    for start, block in _line_blocks(B64_PREFIXED, B64_PREFIXED_AFTER_LF, text):
        offset = start
        for line in block.split("\n"):
            width = _LINE_PREFIX_ONLY.match(line).end()
            out += (text[done:offset], " " * width)
            done = offset + width
            offset += len(line) + 1
    if not out:
        return text
    out.append(text[done:])
    return "".join(out)


def _dump_offsets(rows) -> bool:
    """Whether the first group of every row of a hex dump is its offset
    column: the same width, 4 to 16 digits, on every row; every row but the
    last holds data after it; and each offset (hex, or od's octal) is the
    one before plus the bytes the row before holds (the last step may be
    shorter: hexdump pads an odd last byte to a word).  A dump of one row
    needs the offset zero."""
    firsts = [row[0] for row in rows]
    width = len(firsts[0])
    if not 4 <= width <= 16 or any(len(first) != width for first in firsts):
        return False
    if any(len(row) < 2 for row in rows[:-1]) or len(rows[0]) < 2:
        return False
    if len(rows) == 1:
        return not firsts[0].strip("0")
    sizes = [sum(map(len, row[1:])) // 2 for row in rows[:-1]]
    for base in (16, 8):
        try:
            values = [int(first, base) for first in firsts]
        except ValueError:
            continue
        steps = [later - earlier for earlier, later in zip(values, values[1:])]
        if steps[:-1] == sizes[:-1] and 0 < steps[-1] <= sizes[-1]:
            return True
    return False


_GUTTER_GAP = re.compile(r"[ \t]{2}")
_BLANKS = re.compile(r"[ \t]*+")


def _gutter_rows(lines):
    """The data groups of each row of a dump whose ASCII gutter reads as hex,
    or None.  xxd prints the byte 0x61 as "a", so a row of such bytes ends
    in a gutter of hex letters that the line pattern takes for more data,
    and the offsets no longer step by each row's bytes.  Here the offset
    column (the first group of every row: one width of 4 to 16 digits, hex
    or od's octal, rising) says how many bytes each row but the last holds:
    its data is exactly that many bytes of groups after the offset, and what
    follows them, after two or more spaces, is its gutter, whatever its
    characters.  The last row's gutter is the text after the split whose
    length is the number of bytes before it (xxd's gutter has one character
    per byte), else none (hexdump -C's gutter is bracketed by |, which the
    line pattern never takes for hex).  A dump of one row needs the offset
    zero, as in _dump_offsets."""
    rows = [
        [(match.group(0), match.end()) for match in _HEX_GROUP.finditer(line.string, line.start("groups"), line.end("groups"))]
        for line in lines
    ]
    firsts = [row[0][0] for row in rows]
    width = len(firsts[0])
    if not 4 <= width <= 16 or any(len(first) != width for first in firsts) or any(len(row) < 2 for row in rows[:-1]):
        return None
    for base in (16, 8):
        try:
            values = [int(first, base) for first in firsts]
        except ValueError:
            continue
        steps = [later - earlier for earlier, later in zip(values, values[1:])]
        if any(step <= 0 for step in steps) or (not steps and values[0]):
            continue
        data = []
        for line, row, step in zip(lines, rows, steps):
            digits, end = 0, 0
            while digits < 2 * step and end + 1 < len(row):
                end += 1
                digits += len(row[end][0])
            if digits != 2 * step or (end + 1 < len(row) and not _GUTTER_GAP.match(line.string, row[end][1])):
                break  # this base's steps are not the rows' bytes
            data.append([group for group, _ in row[1 : end + 1]])
        else:
            line, row = lines[-1], rows[-1]
            end, digits = len(row) - 1, 0
            # xxd prints the last row's gutter as its last characters, one
            # per byte, after at least two blanks, and the gutter may itself
            # start with blanks (bytes 0x20).  So the split after the groups
            # of n bytes is the gutter's when nothing but blanks lies between
            # it and the last n characters.  Positions are compared, not
            # copies of the rest (a copy per split was quadratic).
            rest_end = len(line.string.rstrip("\r"))
            for index in range(1, len(row)):
                digits += len(row[index][0])
                split = row[index][1]
                if index + 1 < len(row) and not _GUTTER_GAP.match(line.string, split):
                    continue
                start = rest_end - digits // 2
                if digits % 2 == 0 and start >= split + 2 and _BLANKS.match(line.string, split).end() >= start:
                    end = index
                    break
            data.append([group for group, _ in row[1 : end + 1]])
            return data
    return None


def hex_dump_children(fs: FileScan, text: str, where: str):
    """The bytes of every hex dump (HEX_DUMP) of MIN_HEX_BYTES or more: its
    groups joined across lines, without the ASCII gutter and the trailing
    colons, and without the offset column when the first groups are one
    (_dump_offsets, or _gutter_rows when the gutter reads as hex; lines with
    a gutter but no offsets are no dump); when
    every group but the last is four digits and there is no gutter, also
    read as 16-bit little-endian words (hexdump's and od -x's default).  A
    dump of one line that is a run is HEX_RUN's too; the scan's digest
    check drops the repeat.  A dump of MIN_LABELLED_HEX bytes or more on
    the lines right below a private-key label (_DUMP_LABEL) is
    text.private-key-hex, whatever its layout, as labelled_private_hex is
    for the layouts it reads itself."""
    if len(text) < 2 * MIN_LABELLED_HEX:
        return  # too short for either
    for start, block in _line_blocks(HEX_DUMP, HEX_DUMP_AFTER_LF, text):
        lines = [_DUMP_LINE_GROUPS.match(line) for line in block.split("\n")]
        rows = [_HEX_GROUP.findall(line.group("groups")) for line in lines]
        name = ""
        gutter = any(line.group("gutter") for line in lines)
        if _dump_offsets(rows):
            rows, name = [row[1:] for row in rows], " without offsets"
        elif (split := _gutter_rows(lines)) is not None:
            # A gutter that reads as hex (xxd of bytes that are hex digits):
            # the offsets say where each row's data ends.
            rows, name, gutter = split, " without offsets and gutter", True
        elif gutter:
            # A dump tool that prints a gutter prints offsets too (xxd,
            # hexdump -C): hex then text with no offsets is a list of
            # digests and names (SHA256SUMS), which a draft joined into
            # megabytes of decodes.
            continue
        groups = [group for row in rows for group in row]
        digits = "".join(groups)
        if (
            len(digits) >= 2 * MIN_LABELLED_HEX
            and "text.private-key-hex" not in fs.found
            and _DUMP_LABEL.search(text, max(0, start - 2 * MAX_PREFIX_INDENT), start)
            and _HEX_LETTER.search(digits)
        ):
            fs.add(
                "text.private-key-hex",
                f"{MIN_LABELLED_HEX} or more bytes of hex labelled as a private key at line {_line(text, start)}",
                where,
            )
        if len(digits) < 2 * MIN_HEX_BYTES:
            continue
        label = f"{where} > hex dump at char {start}{name}"
        yield bytes.fromhex(digits[: len(digits) & ~1]), label
        if not gutter and len(groups) > 1 and all(len(group) == 4 for group in groups[:-1]):
            # hexdump's and od -x's words; xxd's groups of two bytes come
            # with a gutter and are in byte order already
            swapped = "".join(group[2:] + group[:2] if len(group) == 4 else group for group in groups)
            yield bytes.fromhex(swapped[: len(swapped) & ~1]), label + " as 16-bit words"


def encoded_children(fs: FileScan, text: str, where: str):
    yield from base64_children(fs, text, where)
    for match in HEX_RUN.finditer(text):
        digits = re.sub(r"[: ]", "", match.group(0))
        for shift in (0, 1):
            body = digits[shift:]
            body = body[: len(body) - len(body) % 2]
            if len(body) < 2 * MIN_HEX_BYTES:
                continue
            label = f"hex at char {match.start()}" + (f"+{shift}" if shift else "")
            yield bytes.fromhex(body), f"{where} > {label}"
    yield from hex_dump_children(fs, text, where)
    for match in B32_RUN.finditer(text):
        body = match.group(0).rstrip("=").upper()
        for shift in range(8):
            chunk = body[shift:]
            chunk = chunk[: len(chunk) - len(chunk) % 8]
            if len(chunk) < MIN_BASE32_RUN - 8:
                break
            label = f"base32 at char {match.start()}" + (f"+{shift}" if shift else "")
            try:
                yield base64.b32decode(chunk), f"{where} > {label}"
            except (binascii.Error, ValueError):
                continue
    for match in B45_RUN.finditer(text):
        run = match.group(0)
        if run.count(" ") * 4 > len(run):
            continue  # prose or padding, not a payload: a space is 1 of 45 digits
        for shift in range(3):
            label = f"base45 at char {match.start()}" + (f"+{shift}" if shift else "")
            for segment in base45_segments(run[shift:]):
                yield segment, f"{where} > {label}"
    children: list = []
    for match in MULTIBASE_RUN.finditer(text):
        multibase_children(fs, match.group(0), f"{where} > multibase at char {match.start()}", children)
    yield from children
    for match in _QUOTED_LITERAL.finditer(text):
        literal = _LITERAL_ESCAPE.sub(r"\1", match.group(1) or match.group(2))
        for alphabet, decode, name in (
            (_B85_ALPHABET, base64.b85decode, "base85"),
            (_A85_ALPHABET, base64.a85decode, "ascii85"),
        ):
            if len(literal) < MIN_BASE85_LITERAL or not alphabet.fullmatch(literal):
                continue
            try:
                decoded = decode(literal)
            except ValueError:
                continue
            yield decoded, f"{where} > {name} literal at char {match.start()}"
    for match in _JOINED_LITERALS.finditer(text):
        joined = "".join(_LITERAL_BODY.findall(match.group(0)))
        label = f"joined literals at char {match.start()}"
        if len(joined) < MIN_JOINED:
            core = joined.replace("=", "")  # padding is no constraint, wherever it sits
            if len(core) >= MIN_SHORT_BASE64:
                yield from short_text_children(fs, core, f"{where} > {label} as short base64")
            continue
        if _ALL_HEX.fullmatch(joined) and len(joined) % 2 == 0:
            yield bytes.fromhex(joined), f"{where} > {label} as hex"
        for shift, decoded in _base64_decodings(joined, MIN_JOINED):
            yield decoded, f"{where} > {label} as base64" + (f"+{shift}" if shift else "")
    for match in INT_LIST.finditer(text):
        for index, decoded in enumerate(int_list_segments(match.group(0))):
            yield decoded, f"{where} > integer list at char {match.start()}" + (f" part {index + 1}" if index else "")


# --------------------------------------------------------------------------
# Compressed streams.
# --------------------------------------------------------------------------

# zlib headers (RFC 1950): CM 8, CINFO 0..7, FCHECK valid, no preset dictionary.
ZLIB_HEADER = re.compile(
    b"|".join(
        re.escape(bytes([cmf]))
        + b"["
        + b"".join(re.escape(bytes([flg])) for flg in range(256) if (cmf * 256 + flg) % 31 == 0 and not flg & 0x20)
        + b"]"
        for cmf in range(0x08, 0x80, 0x10)
    )
)


def _inflate(data: bytes, wbits: int, limit: int):
    """(output, over_limit, complete, end) of the deflate stream at the start of data.

    complete: the stream ended, and its checksum matched (zlib: Adler-32,
    which zlib checks before it reports the end; raw deflate has none).
    end: the offset just past the stream when it ended, else None.

    The output is kept up to the first error, byte for byte: a stream that is
    corrupted or cut short after the secret still yields the secret.
    """
    stream = zlib.decompressobj(wbits)
    out = []
    size = 0
    view = memoryview(data)

    def feed(piece) -> bool:
        nonlocal size
        produced = stream.decompress(piece, limit - size + 1)
        while produced:
            out.append(produced)
            size += len(produced)
            if size > limit:
                return False
            if not stream.unconsumed_tail:
                break
            produced = stream.decompress(stream.unconsumed_tail, limit - size + 1)
        return True

    pos = 0
    step = 4096
    while pos < len(data) and not stream.eof:
        saved = stream.copy()
        saved_size, saved_len = size, len(out)
        try:
            if not feed(view[pos : pos + step]):
                return b"".join(out), True, False, None
            pos += step
            continue
        except zlib.error:
            pass
        if step == 1:
            break
        stream = saved
        size = saved_size
        del out[saved_len:]
        step = 64 if step > 64 else 1
    end = min(pos, len(data)) - len(stream.unused_data) if stream.eof else None
    return b"".join(out), False, stream.eof, end


def _unlzma(data: bytes, kind: str, limit: int):
    """(output, over_limit) of a raw LZMA2 or a .lzma stream at the start of data.

    Raw LZMA1 is not tried: it has no header to recognise and no size, so
    any run of zero bytes "decodes" to an unbounded stream.
    """
    if kind == "alone":
        stream = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=1 << 28)
    else:
        stream = lzma.LZMADecompressor(
            format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}]
        )
    out = []
    size = 0
    pos = 0
    try:
        while not stream.eof:
            if stream.needs_input:
                if pos >= len(data):
                    break
                piece, pos = data[pos : pos + 256], pos + 256
            else:
                piece = b""
            produced = stream.decompress(piece, max_length=limit - size + 1)
            out.append(produced)
            size += len(produced)
            if size > limit:
                return b"".join(out), True, False
    except lzma.LZMAError:
        pass
    return b"".join(out), False, stream.eof


# gzip members (RFC 1952): ID1 ID2 and CM 8.  The rest of the header is
# parsed here (_gzip_deflate_start), not by zlib: zlib refuses a member with a
# reserved flag bit set or a header CRC that does not match, and decoders
# that read such a member anyway (Python's gzip module ignores both) would
# otherwise hide it.  MTIME, XFL and OS are not checked: encoders write any
# value there (zlib 1.2.12+ writes OS 0x13 on Apple).
GZIP_MAGIC = re.compile(rb"\x1f\x8b\x08")
_GZIP_FHCRC, _GZIP_FEXTRA, _GZIP_FNAME, _GZIP_FCOMMENT = 0x02, 0x04, 0x08, 0x10


def _gzip_deflate_start(data: bytes, off: int):
    """Offset of the deflate data of the gzip member at off, or None."""
    if off + 10 > len(data):
        return None
    flags = data[off + 3]
    pos = off + 10
    if flags & _GZIP_FEXTRA:
        if pos + 2 > len(data):
            return None
        pos += 2 + int.from_bytes(data[pos : pos + 2], "little")
    for flag in (_GZIP_FNAME, _GZIP_FCOMMENT):
        if flags & flag:
            end = data.find(b"\x00", pos)
            if end < 0:
                return None
            pos = end + 1
    if flags & _GZIP_FHCRC:
        pos += 2
    return pos if pos <= len(data) else None


def _gunzip(data: bytes, off: int, limit: int):
    """(output, over_limit, complete, following) of the gzip member at off.

    complete: the deflate stream ended and the trailer's CRC-32 and ISIZE
    match.  following: where the next member of a multi-member file would
    start (just past the 8-byte trailer, whether or not it matches) when the
    deflate stream ended, else None.
    """
    start = _gzip_deflate_start(data, off)
    if start is None:
        return b"", False, False, None
    output, over, ended, end = _inflate(memoryview(data)[start:], -15, limit)
    if over or not ended:
        return output, over, False, None
    trailer = data[start + end : start + end + 8]
    if len(trailer) < 8:
        return output, False, False, None
    complete = trailer == zlib.crc32(output).to_bytes(4, "little") + (len(output) & 0xFFFFFFFF).to_bytes(4, "little")
    return output, False, complete, start + end + 8


def compressed_children(fs: FileScan, data: bytes, where: str, digest: bytes):
    """Inflated forms of zlib and gzip streams, and of raw streams at offset 0.

    Junk that happens to look like a stream must not snowball into a chain of
    decodes, so: a zlib stream or a gzip member at offset 0 counts even when
    cut short or corrupted (its output up to the break is rescanned), and so
    does a gzip member that directly follows one that counts (the next member
    of a multi-member file); a stream anywhere else counts only when it ends
    with a matching Adler-32 (zlib) or CRC-32 and ISIZE (gzip), and when it
    does not, what it inflated to gets the binary key rules but is not
    decoded any further.  Raw deflate, raw LZMA2 and .lzma (no header to
    recognise) are tried at offset 0 only, and never on what one of them
    produced.
    """
    candidates = [(match.start(), "zlib", 15) for match in ZLIB_HEADER.finditer(data)]
    candidates += [(match.start(), "gzip", None) for match in GZIP_MAGIC.finditer(data)]
    candidates.sort(key=lambda candidate: candidate[0])
    if data and digest not in fs.headerless:
        candidates.append((0, "raw deflate", -15))
        if data[0] == 0x01 or data[0] >= 0xE0:
            candidates.append((0, "raw LZMA2", "lzma2"))
        if data[0] == 0x5D and len(data) > 13:
            candidates.append((0, ".lzma", "alone"))
    members = {0}  # where a gzip member counts as if it were at offset 0
    for offset, name, kind in candidates:
        limit = min(MAX_INFLATE, max(fs.budget, 0))
        following = None
        if name == "gzip":
            output, over, complete, following = _gunzip(data, offset, limit)
        elif isinstance(kind, int):
            output, over, complete, _ = _inflate(memoryview(data)[offset:], kind, limit)
        else:
            output, over, complete = _unlzma(data, kind, limit)
        if offset and not complete and not (name == "gzip" and offset in members):
            if len(output) >= MIN_INFLATED:
                fs.budget -= len(output)
                if fs.budget < 0:
                    fs.add("scan.limit", f"more than {MAX_DECODED} decoded bytes", where)
                    return
                probe_binary(fs, output, f"{where} > {name} at byte {offset}, checksum not verified")
            continue
        if following is not None:
            members.add(following)
        if over:
            fs.add("scan.limit", f"a {name} stream at byte {offset} inflates beyond {limit} bytes", where)
            return
        if len(output) >= MIN_INFLATED:
            if name not in ("zlib", "gzip"):
                fs.headerless.add(hashlib.blake2b(output, digest_size=16).digest())
            yield output, f"{where} > {name} at byte {offset}"


# --------------------------------------------------------------------------
# JSON, wherever it appears.
# --------------------------------------------------------------------------


def _refuse_constant(name: str):
    raise ValueError(f"not JSON: {name}")


_JSON = json.JSONDecoder(
    parse_int=str, parse_float=str, parse_constant=_refuse_constant, strict=False
)
# Only an object with a string key, or an array of strings, objects or arrays,
# can hold a JWK or a string worth rescanning.
_JSON_START = re.compile(r'\{\s*"|\[\s*["{\[]')


class _CheapDecodeError(json.JSONDecodeError):
    """JSONDecodeError without its line count.

    The stock class counts newlines from the start of the document on every
    failure, which makes probing every candidate in a large text quadratic.
    """

    def __init__(self, msg, doc, pos):  # noqa: D107 - same signature as the base
        ValueError.__init__(self, msg)
        self.msg, self.doc, self.pos, self.lineno, self.colno = msg, None, pos, 0, 0


class _cheap_json_errors:
    """Swap in _CheapDecodeError while probing.

    CPython's decoder looks json.decoder.JSONDecodeError up at raise time; on
    an interpreter that does not, probing is only slower, never different.
    """

    def __enter__(self):
        self.saved = json.decoder.JSONDecodeError
        json.decoder.JSONDecodeError = _CheapDecodeError

    def __exit__(self, *exc):
        json.decoder.JSONDecodeError = self.saved
        return False
_SAFE_KEY = re.compile(r"[A-Za-z_$@#][A-Za-z0-9_$@#.-]{0,31}")


def json_documents(fs: FileScan, text: str, where: str):
    """Yield (offset, value) for every JSON array or object in the text."""
    if "{" not in text and "[" not in text:
        return
    work_left = 16 * len(text) + (1 << 20)
    pos = 0
    while True:
        match = _JSON_START.search(text, pos)
        if match is None:
            return
        start = match.start()
        try:
            with _cheap_json_errors():
                value, end = _JSON.raw_decode(text, start)
        except json.JSONDecodeError as error:
            work_left -= max(1, error.pos - start)
            if work_left < 0:
                fs.add("scan.limit", "JSON probing exceeded its work bound", where)
                return
            pos = start + 1
            continue
        except RecursionError:
            fs.add("scan.limit", f"JSON nested too deeply to inspect at char {start}", where)
            return
        except ValueError:
            pos = start + 1
            continue
        if value:
            yield start, value
        pos = max(end, start + 1)


def _private_members(node: dict):
    """(rule, description) when a JSON object is a JWK or COSE_Key with private parts."""
    members = ALL_PRIVATE_MEMBERS.intersection(node)
    if members:
        kty = node.get("kty")
        if isinstance(kty, str) and kty in JWK_PRIVATE_MEMBERS:
            private = sorted(members & JWK_PRIVATE_MEMBERS[kty])
            if private:
                return "json.jwk-private-member", f"member(s) {', '.join(private)} of a JWK (kty={kty})"
        elif JWK_SHAPE_MEMBERS.intersection(node):
            shown = "unstated" if kty is None else "unrecognised"
            return (
                "json.jwk-private-member",
                f"member(s) {', '.join(sorted(members))} of a JWK (kty {shown})",
            )
    # A COSE_Key projected to JSON (labels as strings): kty 1..4 and label -4,
    # or a symmetric key with label -1.
    if "-4" in node or "-1" in node:
        kty = str(node.get("1", ""))
        if (kty in ("1", "2", "3") and "-4" in node) or (kty == "4" and "-1" in node):
            return "json.cose-key-private", f"a COSE_Key (kty {kty}) with a private label"
    return None


def _holds_something(value) -> bool:
    """A value that can carry key material: 16+ characters or bytes, a big
    integer, or a non-empty container.  Short strings, small numbers (JSON
    numbers arrive as their digits), booleans and null cannot."""
    if isinstance(value, CborTag):
        return _holds_something(value.value)
    if isinstance(value, (str, bytes)):
        return len(value.strip()) >= MIN_CHILD_STRING
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, int):
        return abs(value) >= 1 << 64
    if isinstance(value, (dict, list)):
        return len(value) > 0
    return False


def _secret_member(fs: FileScan, rule: str, key, value, path: str, where: str) -> None:
    if rule in fs.found or not isinstance(key, str):
        return
    if SECRET_MEMBER_NAME.fullmatch(key) and _holds_something(value):
        shown = key if _SAFE_KEY.fullmatch(key) else "a secret-named member"
        fs.add(rule, f"member {shown} (a private key, seed or mnemonic) at {path}", where)


def walk_json(fs: FileScan, root, where: str, children: list):
    stack = [(root, "$")]
    while stack:
        node, path = stack.pop()
        fs.json_nodes -= 1
        if fs.json_nodes < 0:
            fs.add("scan.limit", f"more than {MAX_JSON_NODES} JSON values", where)
            return
        if isinstance(node, dict):
            hit = _private_members(node)
            if hit is not None:
                fs.add(hit[0], f"{hit[1]} at {path}", where)
            for index, (key, value) in enumerate(node.items()):
                shown = key if _SAFE_KEY.fullmatch(key) else f"<key {index}>"
                child_path = f"{path}.{shown}"
                _secret_member(fs, "json.private-member-name", key, value, child_path, where)
                if len(key) >= MIN_CHILD_STRING:
                    children.append(
                        (key.encode("utf-8", "surrogatepass"), f"{where} > JSON key at {child_path}")
                    )
                stack.append((value, child_path))
        elif isinstance(node, list):
            for index, value in enumerate(node):
                stack.append((value, f"{path}[{index}]"))
        elif isinstance(node, str) and len(node) >= MIN_CHILD_STRING:
            child_where = f"{where} > JSON string at {path}"
            children.append((node.encode("utf-8", "surrogatepass"), child_where))
            multibase_children(fs, node, child_where, children)


# --------------------------------------------------------------------------
# CBOR, wherever it appears.
# --------------------------------------------------------------------------

# A CBOR text key "kty" (a JWK written as CBOR), wherever it sits in a blob.
_CBOR_KTY_KEY = re.compile(rb"\x63kty")
_CBOR_ITEM_START = frozenset(range(0x40, 0x60)) | frozenset(range(0x80, 0xE0))


def _cbor_label(key, index: int) -> str:
    if isinstance(key, int) and not isinstance(key, bool):
        return str(key)
    if isinstance(key, str) and _SAFE_KEY.fullmatch(key):
        return key
    return f"<key {index}>"


def _check_cbor_map(fs: FileScan, pairs: CborMap, path: str, where: str) -> None:
    textual = {key: value for key, value in pairs if isinstance(key, str)}
    if textual:
        hit = _private_members(textual)
        if hit is not None:
            fs.add(hit[0].replace("json.", "cbor.", 1), f"{hit[1]} at {path}", where)
        for key, value in pairs:
            _secret_member(fs, "cbor.private-member-name", key, value, f"{path}.{_cbor_label(key, 0)}", where)
    ktys = [value for key, value in pairs if type(key) is int and key == 1 and type(value) is int]
    minus_one = None
    for key, value in pairs:
        if type(key) is int and key == -1:
            if type(value) is int:
                minus_one = "int"
            elif isinstance(value, str):
                minus_one = "text"
            elif _holds_something(value):
                minus_one = "bytes"
            else:
                minus_one = None
    for kty in ktys:
        if not _cose_shape(kty, minus_one):
            continue
        labels = COSE_PRIVATE_LABELS.get(kty, frozenset())
        found = sorted(
            key for key, value in pairs if type(key) is int and key in labels and _holds_something(value)
        )
        if found:
            fs.add("cbor.cose-key-private", f"a COSE_Key (kty {kty}) with private label {found[0]} at {path}", where)
            return


def walk_cbor(fs: FileScan, root, where: str, children: list) -> None:
    stack = [(root, "$")]
    while stack:
        node, path = stack.pop()
        fs.json_nodes -= 1
        if fs.json_nodes < 0:
            fs.add("scan.limit", f"more than {MAX_JSON_NODES} JSON and CBOR values", where)
            return
        if isinstance(node, CborMap):
            _check_cbor_map(fs, node, path, where)
            for index, (key, value) in enumerate(node):
                child_path = f"{path}.{_cbor_label(key, index)}"
                if isinstance(key, (CborMap, list, CborTag, bytes)) or (isinstance(key, str) and len(key) >= MIN_CHILD_STRING):
                    stack.append((key, f"{path}.<key {index}>"))
                stack.append((value, child_path))
        elif isinstance(node, list):
            for index, value in enumerate(node):
                stack.append((value, f"{path}[{index}]"))
        elif isinstance(node, CborTag):
            stack.append((node.value, f"{path}<tag {node.tag}>"))
        elif isinstance(node, bytes) and len(node) >= MIN_CHILD_STRING:
            children.append((node, f"{where} > CBOR bytes at {path}"))
        elif isinstance(node, str) and len(node) >= MIN_CHILD_STRING:
            child_where = f"{where} > CBOR text at {path}"
            children.append((node.encode("utf-8", "surrogateescape"), child_where))
            multibase_children(fs, node, child_where, children)


def cbor_documents(fs: FileScan, data: bytes, where: str):
    """(label, value) of the CBOR item at the start of data, and of every
    text-keyed map that holds a "kty" key anywhere in it."""
    starts = []
    if data and data[0] in _CBOR_ITEM_START:
        starts.append(0)
    for count, match in enumerate(_CBOR_KTY_KEY.finditer(data)):
        if count >= 64:
            break
        low = max(0, match.start() - 512)
        starts.extend(m.start() for m in _CBOR_MAP_START.finditer(data, low, match.start() + 1) if m.start())
    for start in dict.fromkeys(starts):
        budget = [max(fs.json_nodes, 0)]
        try:
            item = cbor_read(data, start, budget)
        except _CborLimit as error:
            fs.add("scan.limit", f"CBOR at byte {start} exceeds the reader's {error} bound", where)
            item = None
        fs.json_nodes = budget[0]
        if item is None:
            continue
        if start and not (isinstance(item[0], CborMap) and any(key == "kty" for key, _ in item[0])):
            continue
        yield start, item[0]


# --------------------------------------------------------------------------
# The recursive content scan.
# --------------------------------------------------------------------------


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _near(positions: list, offset: int, window: int) -> bool:
    index = bisect.bisect_left(positions, offset - window)
    return index < len(positions) and positions[index] <= offset + window


def _first_near(matches, positions: list, window: int):
    for match in matches:
        if _near(positions, match.start(), window):
            return match
    return None


def probe_text(fs: FileScan, text: str, where: str, children: list):
    if fs.narrow:
        rules = NARROW_TEXT_RULES + tuple(rule[:3] for rule in TEXT_RULES if not rule[3])
    else:
        rules = tuple(rule[:3] for rule in TEXT_RULES)
    for rule, pattern, detail in rules:
        if rule in fs.found:
            continue
        match = pattern.search(text)
        if match is not None:
            fs.add(rule, f"{detail} at line {_line(text, match.start())}", where)

    probe_text_heuristics(fs, text, where)

    for offset, value in json_documents(fs, text, where):
        walk_json(fs, value, f"{where} > JSON at char {offset}", children)

    children.extend(encoded_children(fs, text, where))


def probe_text_heuristics(fs: FileScan, text: str, where: str):
    """The loose-syntax rules: JWK members written as code, secret member
    assignments, COSE_Keys in diagnostic notation.  A listed vendored file
    gets all of them; only text.jwk-member-key-sized is narrowed for it."""
    if "kty" in text and "text.jwk-member-near-kty" not in fs.found:
        kty_positions = sorted(
            [m.start() for m in KTY_MEMBER.finditer(text)] + [m.start() for m in JS_KTY_ASSIGN.finditer(text)]
        )
        if kty_positions:
            match = _first_near(JWK_MEMBER_LOOSE.finditer(text), kty_positions, KTY_WINDOW) or _first_near(
                JS_PRIVATE_ASSIGN.finditer(text), kty_positions, KTY_WINDOW
            )
            if match is not None:
                fs.add(
                    "text.jwk-member-near-kty",
                    f"a JWK private member within {KTY_WINDOW} characters of a kty"
                    f" at line {_line(text, match.start())}",
                    where,
                )

    if "text.jwk-member-key-sized" not in fs.found:
        for match in JWK_MEMBER_KEY_SIZED.finditer(text):
            value = match.group("value")
            if fs.narrow and match.group("open") == "`" and _ALL_HEX.fullmatch(value):
                continue  # a digest in a listed file (see JWK_MEMBER_KEY_SIZED)
            if len(value) in KEY_SIZED_LENGTHS:
                fs.add(
                    "text.jwk-member-key-sized",
                    f"a JWK private member with a key-sized base64url value at line {_line(text, match.start())}",
                    where,
                )
                break

    if "text.private-key-hex" not in fs.found and len(text) > 2 * MIN_LABELLED_HEX:
        match = labelled_private_hex(text)
        if match is not None:
            fs.add(
                "text.private-key-hex",
                f"{MIN_LABELLED_HEX} or more bytes of hex labelled as a private key at line {_line(text, match.start())}",
                where,
            )

    if "text.private-member-assignment" not in fs.found:
        match = TEXT_SECRET_ASSIGN.search(text)
        if match is not None:
            fs.add(
                "text.private-member-assignment",
                f"a private key, seed or mnemonic member assigned a key-like value at line {_line(text, match.start())}",
                where,
            )

    if "text.cose-key-private" not in fs.found and re.search(r"-[14]\s*:", text):
        ktys = {"1-3": [], "4": []}
        for match in COSE_DIAG_KTY.finditer(text):
            ktys["4" if match.group("kty") == "4" else "1-3"].append(match.start())
        for match in COSE_DIAG_PRIVATE.finditer(text):
            positions = ktys["1-3"] if match.group("label") == "4" else ktys["4"]
            if _near(positions, match.start(), KTY_WINDOW):
                fs.add(
                    "text.cose-key-private",
                    f"a COSE_Key private label in CBOR diagnostic notation"
                    f" at line {_line(text, match.start())}",
                    where,
                )
                break


def probe_binary(fs: FileScan, data: bytes, where: str):
    for kind, offset in der_private_structures(data):
        fs.add(kind, f"{DER_RULE_DETAIL[kind]} at byte {offset}", where)
    for rule, pattern, detail in MAGIC_RULES:
        if rule in fs.found:
            continue
        match = pattern.search(data)
        if match is not None:
            fs.add(rule, f"{detail} at byte {match.start()}", where)
    if "bin.cose-key-private" not in fs.found:
        hit = cose_private_key(data)
        if hit is not None:
            fs.add("bin.cose-key-private", f"a CBOR COSE_Key ({hit[1]}) at byte {hit[0]}", where)


def scan_blob(fs: FileScan, data: bytes, depth: int, where: str):
    """Every content probe over one byte string, then over what it decodes to."""
    digest = hashlib.blake2b(data, digest_size=16).digest()
    if digest in fs.seen:
        return
    fs.seen.add(digest)
    if depth:
        fs.budget -= len(data)
        if fs.budget < 0:
            fs.add("scan.limit", f"more than {MAX_DECODED} decoded bytes", where)
            return
    probe_binary(fs, data, where)
    children: list = []
    for offset, value in cbor_documents(fs, data, where):
        walk_cbor(fs, value, f"{where} > CBOR at byte {offset}" if offset else f"{where} > CBOR", children)
    children.extend(compressed_children(fs, data, where, digest))
    unescaped = []
    for label, text, as_bytes in text_views(data):
        probe_text(fs, text, f"{where} > {label} text" if label else where, children)
        if as_bytes:
            # Escapes can spell bytes ("\x30\x81...", "0"): the unescaped
            # view is rescanned as bytes, one character per byte (a character
            # beyond U+00FF becomes '?', so it cannot void the rest).  Queued
            # last, so it never deepens the decodes found above.
            unescaped.append((text.encode("latin-1", "replace"), f"{where} > {label} bytes"))
    code_points = utf8_view_bytes(data)
    if code_points is not None:
        unescaped.append((code_points, f"{where} > UTF-8 unescaped bytes"))
    children.extend(unescaped)
    for child, child_where in children:
        if depth + 1 > MAX_DEPTH:
            fs.add("scan.limit", f"encodings nested deeper than {MAX_DEPTH}", child_where)
            return
        scan_blob(fs, child, depth + 1, child_where)
        if "scan.limit" in fs.found and fs.budget < 0:
            return


# --------------------------------------------------------------------------
# Published formats (site/ only).
# --------------------------------------------------------------------------


def _x509():
    try:
        from cryptography import x509  # noqa: PLC0415 - optional dependency
    except ModuleNotFoundError as error:
        raise ScanError(
            "the 'cryptography' package is required to validate published "
            "certificates; install tools/requirements.txt"
        ) from error
    return x509


def _cbor2():
    try:
        import cbor2  # noqa: PLC0415 - optional dependency
    except ModuleNotFoundError as error:
        raise ScanError(
            "the 'cbor2' package is required to validate published CBOR; "
            "install tools/requirements.txt"
        ) from error
    return cbor2


_PEM_WS = re.compile(rb"[ \t\r\n]*")
_PEM_BLOCK = re.compile(
    rb"-----BEGIN (?P<label>[A-Z0-9 ]+)-----\r?\n"
    rb"(?P<body>(?:[A-Za-z0-9+/=]+\r?\n)+)"
    rb"-----END (?P=label)-----"
)


def _strict_pem(data: bytes, label: bytes, loader, what: str):
    """Problems with a file that must be `label` PEM blocks and whitespace only."""
    pos = _PEM_WS.match(data, 0).end()
    count = 0
    while pos < len(data):
        block = _PEM_BLOCK.match(data, pos)
        if block is None:
            return [f"content other than {what} PEM blocks and whitespace at byte {pos}"]
        if block.group("label") != label:
            return [f"a PEM block that is not {what} at byte {pos}"]
        try:
            der = base64.b64decode(b"".join(block.group("body").split()), validate=True)
            loader(der)
        except Exception:
            return [f"a {what} block at byte {pos} that does not parse strictly"]
        count += 1
        pos = _PEM_WS.match(data, block.end()).end()
    if count == 0:
        return [f"no {what} PEM block"]
    return []


def check_pem(data: bytes):
    x509 = _x509()
    return [("x509.pem", p) for p in _strict_pem(data, b"CERTIFICATE", x509.load_der_x509_certificate, "CERTIFICATE")]


def check_der(data: bytes):
    x509 = _x509()
    for loader in (x509.load_der_x509_certificate, x509.load_der_x509_crl):
        try:
            loader(data)
        except Exception:
            continue
        return []
    return [("x509.der", "neither one DER X.509 certificate nor one DER CRL")]


def check_crl(data: bytes):
    x509 = _x509()
    if data.lstrip()[:5] == b"-----":
        return [("x509.crl", p) for p in _strict_pem(data, b"X509 CRL", x509.load_der_x509_crl, "X509 CRL")]
    try:
        x509.load_der_x509_crl(data)
    except Exception:
        return [("x509.crl", "neither a PEM nor a DER CRL")]
    return []


def jpeg_problems(data: bytes):
    """SOI, well-formed segments and entropy-coded data, EOI as the last two bytes."""
    if data[:2] != b"\xff\xd8":
        return ["does not start with SOI"]
    pos, size = 2, len(data)
    while True:
        if pos >= size:
            return ["ends before EOI"]
        if data[pos] != 0xFF:
            return [f"expected a marker at byte {pos}"]
        while pos < size and data[pos] == 0xFF:
            pos += 1
        if pos >= size:
            return ["ends inside a marker"]
        marker = data[pos]
        pos += 1
        if marker == 0xD9:
            if pos != size:
                return [f"{size - pos} bytes after EOI"]
            return []
        if marker in (0x00, 0xD8):
            return [f"unexpected marker 0x{marker:02x} at byte {pos - 1}"]
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            continue
        if pos + 2 > size:
            return ["truncated segment length"]
        length = int.from_bytes(data[pos : pos + 2], "big")
        if length < 2 or pos + length > size:
            return [f"segment 0x{marker:02x} at byte {pos - 2} overruns the file"]
        pos += length
        if marker == 0xDA:
            # Entropy-coded data runs to the next marker that is neither a
            # stuffed zero nor a restart marker.
            while True:
                found = data.find(b"\xff", pos)
                if found < 0 or found + 1 >= size:
                    return ["unterminated entropy-coded segment"]
                following = data[found + 1]
                if following == 0x00 or 0xD0 <= following <= 0xD7:
                    pos = found + 2
                    continue
                if following == 0xFF:
                    pos = found + 1
                    continue
                pos = found
                break


def check_jpeg(data: bytes):
    return [("format.jpeg", p) for p in jpeg_problems(data)]


_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_TYPE = re.compile(rb"[A-Za-z]{4}")


def check_png(data: bytes):
    if not data.startswith(_PNG_SIGNATURE):
        return [("format.png", "no PNG signature")]
    pos, index, seen_idat = 8, 0, False
    while True:
        if pos + 12 > len(data):
            return [("format.png", "ends before IEND")]
        length = int.from_bytes(data[pos : pos + 4], "big")
        kind = data[pos + 4 : pos + 8]
        if length > 0x7FFFFFFF or pos + 12 + length > len(data):
            return [("format.png", f"chunk {index} overruns the file")]
        if not _PNG_TYPE.fullmatch(kind):
            return [("format.png", f"chunk {index} has an invalid type")]
        body = data[pos + 8 : pos + 8 + length]
        crc = int.from_bytes(data[pos + 8 + length : pos + 12 + length], "big")
        name = kind.decode("ascii")
        if zlib.crc32(kind + body) != crc:
            return [("format.png", f"chunk {index} ({name}) has a bad CRC")]
        if index == 0 and kind != b"IHDR":
            return [("format.png", "the first chunk is not IHDR")]
        if kind == b"zTXt" or (kind == b"iTXt" and body.split(b"\x00", 1)[-1][:1] == b"\x01"):
            return [("format.png", f"a compressed text chunk ({name}), whose content the scan cannot read")]
        seen_idat = seen_idat or kind == b"IDAT"
        pos += 12 + length
        index += 1
        if kind == b"IEND":
            if pos != len(data):
                return [("format.png", f"{len(data) - pos} bytes after IEND")]
            if not seen_idat:
                return [("format.png", "no IDAT chunk")]
            return []


def check_cbor(data: bytes):
    cbor2 = _cbor2()
    stream = io.BytesIO(data)
    try:
        cbor2.CBORDecoder(stream).decode()
    except Exception as error:  # cbor2 raises several types; all mean "not CBOR"
        return [("format.cbor", f"does not decode as CBOR ({type(error).__name__})")]
    if stream.tell() != len(data):
        return [("format.cbor", f"{len(data) - stream.tell()} bytes after the CBOR item")]
    return []


def check_fac(data: bytes):
    """ISO/IEC 19794-5:2005 facial record: header, then one block per image."""
    if len(data) < 14 or data[:8] != b"FAC\x00010\x00":
        return [("format.fac", "not an ISO/IEC 19794-5:2005 facial record header")]
    total = int.from_bytes(data[8:12], "big")
    if total != len(data):
        return [("format.fac", f"record length {total} is not the file length {len(data)}")]
    images = int.from_bytes(data[12:14], "big")
    if images == 0:
        return [("format.fac", "no facial image")]
    pos = 14
    for index in range(images):
        if pos + 20 > len(data):
            return [("format.fac", f"facial block {index} is truncated")]
        block = int.from_bytes(data[pos : pos + 4], "big")
        points = int.from_bytes(data[pos + 4 : pos + 6], "big")
        info = pos + 20 + 8 * points
        if block < 32 + 8 * points or pos + block > len(data):
            return [("format.fac", f"facial block {index} has an invalid length")]
        image_type = data[info + 1]
        image = data[info + 12 : pos + block]
        if image_type == 0:
            problems = jpeg_problems(image)
            if problems:
                return [("format.fac", f"facial block {index} JPEG: {problems[0]}")]
        elif image_type == 1:
            if not (image.startswith(b"\x00\x00\x00\x0cjP  \r\n\x87\n") or image.startswith(b"\xff\x4f\xff\x51")):
                return [("format.fac", f"facial block {index} is not JPEG 2000")]
        else:
            return [("format.fac", f"facial block {index} has unknown image data type {image_type}")]
        pos += block
    if pos != len(data):
        return [("format.fac", f"{len(data) - pos} bytes after the last facial block")]
    return []


_B64URL = r"[A-Za-z0-9_-]+"
_JWS = rf"{_B64URL}\.{_B64URL}\.{_B64URL}"
_JWT_FILE = re.compile(rf"(?P<jws>{_JWS})\r?\n?")
_SDJWT_FILE = re.compile(rf"(?P<jws>{_JWS})(?P<disclosures>(?:~{_B64URL})*)~(?P<kb>{_JWS})?\r?\n?")


def _b64url(segment: str):
    if len(segment) % 4 == 1:
        return None
    try:
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (binascii.Error, ValueError):
        return None


def check_jws(fs: FileScan, data: bytes, sd: bool):
    """Compact-grammar check; every decoded part is queued for rescanning."""
    kind = "SD-JWT" if sd else "JWT"
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return [("format.jwt", f"not an ASCII {kind}")]
    match = (_SDJWT_FILE if sd else _JWT_FILE).fullmatch(text)
    if match is None:
        return [("format.jwt", f"does not match the compact {kind} grammar")]
    tokens = [("issuer-signed JWT", match.group("jws"))]
    if sd and match.group("kb"):
        tokens.append(("key-binding JWT", match.group("kb")))
    problems = []
    for name, token in tokens:
        for part, segment in zip(("header", "payload", "signature"), token.split(".")):
            decoded = _b64url(segment)
            if decoded is None:
                problems.append(("format.jwt", f"the {name} {part} is not base64url"))
                continue
            fs.extra.append((decoded, f" > {name} {part}"))
            if part != "signature":
                try:
                    value = json.loads(decoded, parse_int=str, parse_float=str, parse_constant=_refuse_constant)
                except (ValueError, RecursionError, UnicodeDecodeError):
                    value = None
                if not isinstance(value, dict):
                    problems.append(("format.jwt", f"the {name} {part} is not a JSON object"))
    if sd:
        for index, segment in enumerate(filter(None, match.group("disclosures").split("~"))):
            decoded = _b64url(segment)
            if decoded is None:
                problems.append(("format.jwt", f"disclosure {index} is not base64url"))
                continue
            fs.extra.append((decoded, f" > disclosure {index}"))
            try:
                value = json.loads(decoded, parse_int=str, parse_float=str, parse_constant=_refuse_constant)
            except (ValueError, RecursionError, UnicodeDecodeError):
                value = None
            if not (isinstance(value, list) and len(value) in (2, 3)):
                problems.append(("format.jwt", f"disclosure {index} is not a JSON array of 2 or 3"))
    return problems[:1]


def check_json_file(data: bytes):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return [("format.json", "not UTF-8")]
    if text.startswith("\ufeff"):
        return [("format.json", "starts with a byte-order mark")]
    try:
        json.loads(text, parse_int=str, parse_float=str, parse_constant=_refuse_constant)
    except (ValueError, RecursionError):
        return [("format.json", "does not parse as JSON")]
    return []


def check_text_file(data: bytes):
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return [("format.text", "not UTF-8")]
    if b"\x00" in data:
        return [("format.text", "contains NUL bytes")]
    return []


def check_cname(data: bytes):
    if data not in (EXPECTED_CNAME.encode("ascii"), EXPECTED_CNAME.encode("ascii") + b"\n"):
        return [("format.cname", f"CNAME must hold exactly {EXPECTED_CNAME}")]
    return []


_WASM_HEADER = b"\x00asm\x01\x00\x00\x00"


def check_wasm(data: bytes):
    if not data.startswith(_WASM_HEADER):
        return [("format.wasm", "not a WebAssembly binary (magic \\0asm, version 1)")]
    return []


def check_nojekyll(data: bytes):
    return [("format.nojekyll", ".nojekyll must be empty")] if data else []


FORMAT_CHECKS = {
    ".pem": check_pem,
    ".der": check_der,
    ".crl": check_crl,
    ".jpg": check_jpeg,
    ".png": check_png,
    ".mdoc": check_cbor,
    ".cwt": check_cbor,
    ".fac": check_fac,
    ".json": check_json_file,
    ".cddl": check_text_file,
    ".diag": check_text_file,
    ".html": check_text_file,
    ".js": check_text_file,
    ".css": check_text_file,
    ".wasm": check_wasm,
}


def site_rules(fs: FileScan, rel: str, data: bytes | None):
    """Allow-list and strict format of a published file."""
    name = rel.rsplit("/", 1)[-1]
    if name in ALLOWED_SITE_NAMES:
        if data is not None:
            check = check_cname if name == "CNAME" else check_nojekyll
            for rule, detail in check(data):
                fs.add(rule, detail)
        return
    suffix = os.path.splitext(name)[1].lower()
    if suffix in VENDOR_ONLY_EXTENSIONS:
        if not rel.startswith(VENDOR_DIR + "/"):
            fs.add("path.extension", f"extension {suffix} is published only under {VENDOR_DIR}/")
            return
    elif suffix not in ALLOWED_SITE_EXTENSIONS:
        fs.add("path.extension", f"extension {suffix or '(none)'} is not in the published allow-list")
        return
    if data is None:
        return
    if suffix in (".jwt", ".sdjwt"):
        problems = check_jws(fs, data, sd=suffix == ".sdjwt")
    else:
        problems = FORMAT_CHECKS[suffix](data)
    for rule, detail in problems:
        fs.add(rule, detail)


# --------------------------------------------------------------------------
# Path rules.
# --------------------------------------------------------------------------

_GITATTRIBUTES_RISKY = re.compile(rb"(?<![\w-])(?:filter|diff|merge|working-tree-encoding)=")
_LFS_POINTER = re.compile(rb"\A\s*version https://(?:git-lfs\.github\.com|hawser\.github\.com)/spec/")


def path_rules(fs: FileScan, rel: str):
    name = rel.rsplit("/", 1)[-1]
    lowered = name.lower()
    if lowered.endswith(FORBIDDEN_NAME_SUFFIXES) or lowered in FORBIDDEN_NAMES or lowered.startswith(FORBIDDEN_NAME_PREFIXES):
        fs.add("path.forbidden-name", "a key-store or credential file name")
    for marker in FORBIDDEN_PATH_MARKERS:
        if marker in rel.lower():
            fs.add("path.custody", f"path names the custody directory {marker}")
    parts = rel.split("/")
    if ".." in parts or rel.startswith("/") or os.path.isabs(rel):
        fs.add("path.escapes-repo", "path leaves the scanned root")
    if name == ".gitmodules":
        fs.add("path.submodule", "submodule configuration")


def content_path_rules(fs: FileScan, rel: str, data: bytes):
    if rel.rsplit("/", 1)[-1] == ".gitattributes" and _GITATTRIBUTES_RISKY.search(data):
        fs.add("path.gitattributes", "a filter, diff, merge or encoding attribute changes what git stores or shows")
    if _LFS_POINTER.match(data):
        fs.add("path.lfs-pointer", "a Git LFS pointer: the real content is stored elsewhere")


def is_published(rel: str) -> bool:
    return rel == SITE_DIR or rel.startswith(SITE_DIR + "/")


def container_parts(data: bytes):
    """(bytes, label) of the parts of a PNG or JPEG, wherever the file lives.

    PNG: the concatenated IDAT stream and every chunk other than IHDR, PLTE,
    IDAT and IEND.  JPEG: every marker segment before the first scan.  Each
    part is rescanned from its own first byte, so a raw deflate stream in a
    private chunk or a comment is inflated.  Best effort: parsing stops at
    the first malformed chunk or segment (format rules report those).
    """
    parts = []
    if data.startswith(_PNG_SIGNATURE):
        pos, idat = 8, []
        while pos + 12 <= len(data) and len(parts) < 4096:
            length = int.from_bytes(data[pos : pos + 4], "big")
            kind = data[pos + 4 : pos + 8]
            if pos + 12 + length > len(data):
                break
            body = data[pos + 8 : pos + 8 + length]
            if kind == b"IDAT":
                idat.append(body)
            elif kind not in (b"IHDR", b"PLTE", b"IEND") and body:
                parts.append((body, f" > PNG chunk {kind.decode('latin-1')!r} at byte {pos}"))
            pos += 12 + length
            if kind == b"IEND":
                break
        if idat:
            parts.append((b"".join(idat), " > PNG image data"))
    elif data[:2] == b"\xff\xd8":
        pos = 2
        while pos + 4 <= len(data) and data[pos] == 0xFF and len(parts) < 4096:
            marker = data[pos + 1]
            if marker in (0xD9, 0xDA) or 0xD0 <= marker <= 0xD7 or marker in (0x00, 0x01, 0xFF):
                break
            length = int.from_bytes(data[pos + 2 : pos + 4], "big")
            if length < 2 or pos + 2 + length > len(data):
                break
            if length > 2:
                parts.append((data[pos + 4 : pos + 2 + length], f" > JPEG segment 0x{marker:02x} at byte {pos}"))
            pos += 2 + length
    return parts


def scan_file(rel: str, data: bytes, *, display: str | None = None, narrow: bool = False):
    """All rules for one readable file; rel is relative to the repository root.

    narrow: a vendored file listed in the vendor manifest with this content.
    """
    fs = FileScan(display or rel, narrow=narrow)
    path_rules(fs, rel)
    content_path_rules(fs, rel, data)
    if is_published(rel):
        site_rules(fs, rel, data)
    fs.extra.extend(container_parts(data))
    scan_blob(fs, data, 0, "")
    for child, where in fs.extra:
        scan_blob(fs, child, 1, where)
    return fs.findings()


def scan_message(kind: str, oid: str, data: bytes):
    """Every content rule over a commit or tag object (headers and message)."""
    fs = FileScan(f"{oid[:12]}:({kind} message)")
    scan_blob(fs, data, 0, "")
    return fs.findings()


def scan_unreadable(rel: str, rule: str, detail: str, *, display: str | None = None):
    """Path rules for an entry whose content is not read, plus why."""
    fs = FileScan(display or rel)
    fs.add(rule, detail)
    path_rules(fs, rel)
    if is_published(rel) and rule != "path.unreadable":
        site_rules(fs, rel, None)
    return fs.findings()


# --------------------------------------------------------------------------
# Working tree.
# --------------------------------------------------------------------------


def _realpath(path) -> Path:
    return Path(os.path.realpath(path))


def _inside(path: Path, root: Path) -> bool:
    try:
        _realpath(path).relative_to(_realpath(root))
    except ValueError:
        return False
    return True


def _toplevel(directory: Path):
    """The git work-tree root containing directory, or None."""
    try:
        result = subprocess.run(
            ("git", "-C", str(directory), "rev-parse", "--show-toplevel"),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except OSError:
        return None
    if result.returncode != 0:
        return None
    return _realpath(result.stdout.decode("utf-8", "surrogateescape").strip())


def tree_base(scan_root: Path) -> Path:
    """The directory that paths, and so site/, are relative to.

    Inside git: the repository root.  Outside git: the parent of the nearest
    directory named site at or above the scanned directory (so x/site/sub is
    published), else the scanned directory itself.
    """
    top = _toplevel(scan_root)
    if top is not None and _inside(scan_root, top):
        return top
    for candidate in (scan_root, *scan_root.parents):
        if candidate.name == SITE_DIR:
            return candidate.parent
    return scan_root


# --------------------------------------------------------------------------
# The vendor manifest.
# --------------------------------------------------------------------------

_MANIFEST_LINE = re.compile(r"(?P<sha>[0-9a-f]{64})  (?P<path>\S(?:.*\S)?)")


def parse_vendor_manifest(data: bytes):
    """({path: sha256}, problem or None).  Any problem voids the whole manifest."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return {}, "not UTF-8"
    entries = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        match = _MANIFEST_LINE.fullmatch(line)
        if match is None:
            return {}, f"line {number} is not '<sha256>  <path>'"
        path = match.group("path")
        parts = path.split("/")
        if (
            not path.startswith(VENDOR_DIR + "/")
            or any(part in ("", ".", "..") for part in parts)
            or "\\" in path
        ):
            return {}, f"line {number} names a path outside {VENDOR_DIR}/"
        if path in entries:
            return {}, f"line {number} lists {path} twice"
        entries[path] = match.group("sha")
    return entries, None


class VendorManifest:
    """Which vendored files get the narrow rule set: exact path and sha256.

    approved holds (path, sha256) pairs: the lines of one manifest (tree and
    staged scans), or every line of every manifest version recorded in
    already-published history (--range, see approved_listings).
    """

    def __init__(self, entries=None, problem=None, display=VENDOR_MANIFEST, approved=None) -> None:
        self.entries = entries or {}
        self.problem = problem
        self.display = display
        self.approved = frozenset(self.entries.items() if approved is None else approved)
        self.paths = frozenset(path for path, _ in self.approved)

    @classmethod
    def from_bytes(cls, data, display=VENDOR_MANIFEST):
        if data is None:
            return cls(display=display)
        entries, problem = parse_vendor_manifest(data)
        return cls(entries, problem, display)

    def narrow(self, rel: str, data: bytes) -> bool:
        return rel in self.paths and (rel, hashlib.sha256(data).hexdigest()) in self.approved

    def findings(self):
        if self.problem is None:
            return []
        return [
            Finding(
                "vendor.manifest",
                self.display,
                f"{self.problem}; the manifest is ignored, every vendored file gets every rule",
            )
        ]


def _read_capped(path: Path):
    """('ok', bytes) | ('large', size) | ('special', None) | ('error', message)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        return "error", error.strerror or type(error).__name__
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return "special", None
        if info.st_size > MAX_READ:
            return "large", info.st_size
        chunks = []
        remaining = MAX_READ + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > MAX_READ:
            return "large", len(data)
        return "ok", data
    except OSError as error:
        return "error", error.strerror or type(error).__name__
    finally:
        os.close(fd)


def tree_manifest(base: Path) -> VendorManifest:
    path = base / VENDOR_MANIFEST
    if not os.path.lexists(path):
        return VendorManifest()
    status, value = _read_capped(path)
    if status != "ok":
        return VendorManifest(problem="cannot be read as a regular file")
    return VendorManifest.from_bytes(value)


def ignored_untracked(base: Path) -> frozenset:
    """The untracked paths git ignores in the work tree whose root is base
    (an ignored directory once, ending in /), or nothing: outside git, or
    when git cannot list them (then every file is scanned).  A tree scan
    skips them outside site/: git commits none of them unless one is added
    by force, and then it is tracked, and --staged and --range read it.
    Under site/ nothing is skipped, because Pages uploads that directory as
    it is, tracked or not."""
    if _toplevel(base) != base:
        return frozenset()
    try:
        result = subprocess.run(
            ("git", "-C", str(base), "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except OSError:
        return frozenset()
    if result.returncode != 0:
        return frozenset()
    return frozenset(path for path in result.stdout.decode("utf-8", "surrogateescape").split("\0") if path)


def scan_tree(scan_root: Path, base: Path, approval: VendorManifest | None = None):
    """Every entry under scan_root but the untracked ones git ignores outside
    site/ (ignored_untracked).  Vendored files are narrowed by the tree's
    own manifest, or, when approval is given (--approved-from or
    --approved-only), by those listings alone; a manifest in the tree that
    does not parse is reported either way."""
    manifest = tree_manifest(base)
    findings = list(manifest.findings())
    if approval is not None:
        manifest = approval
    ignored = ignored_untracked(base)
    root_git = base / ".git"
    stack = [scan_root]
    while stack:
        current = stack.pop()
        current_rel = current.relative_to(base).as_posix()
        try:
            with os.scandir(current) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
        except OSError as error:
            findings.extend(
                scan_unreadable(current_rel, "path.unreadable", f"directory cannot be listed ({error.strerror})")
            )
            continue
        for entry in entries:
            path = Path(entry.path)
            rel = path.relative_to(base).as_posix()
            if path == root_git:
                continue
            if ignored and not is_published(rel) and (rel in ignored or f"{rel}/" in ignored):
                continue  # untracked and ignored by git, outside site/
            try:
                mode = os.lstat(path).st_mode
            except OSError as error:
                findings.extend(scan_unreadable(rel, "path.unreadable", f"cannot stat ({error.strerror})"))
                continue
            if stat.S_ISLNK(mode):
                findings.extend(scan_unreadable(rel, "path.symlink", "a symlink can point outside the tree"))
                continue
            if entry.name == ".git":
                findings.extend(scan_unreadable(rel, "path.submodule", "a nested repository or submodule"))
                continue
            if stat.S_ISDIR(mode):
                stack.append(path)
                continue
            if not stat.S_ISREG(mode):
                findings.extend(scan_unreadable(rel, "path.special", "not a regular file"))
                continue
            if not _inside(path, scan_root):
                findings.extend(scan_unreadable(rel, "path.escapes-repo", "resolved path leaves the scanned root"))
                continue
            status, value = _read_capped(path)
            if status == "ok":
                findings.extend(scan_file(rel, value, narrow=manifest.narrow(rel, value)))
            elif status == "large":
                findings.extend(scan_unreadable(rel, "path.unscannable", f"larger than {MAX_READ} bytes"))
            elif status == "special":
                findings.extend(scan_unreadable(rel, "path.special", "not a regular file"))
            else:
                findings.extend(scan_unreadable(rel, "path.unreadable", f"cannot read ({value})"))
    return findings


# --------------------------------------------------------------------------
# Git: the index and commit ranges.
# --------------------------------------------------------------------------


def _git(repo: Path, *args: str, stdin: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(
            ("git", "-C", str(repo)) + args,
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as error:
        raise ScanError(f"cannot run git: {error}") from error
    if result.returncode != 0:
        raise ScanError(
            f"git {' '.join(args[:2])} failed: " + result.stderr.decode("utf-8", "replace").strip()
        )
    return result.stdout


class ObjectReader:
    """Reads objects through one `git cat-file --batch` process."""

    def __init__(self, repo: Path) -> None:
        try:
            self.process = subprocess.Popen(
                ("git", "-C", str(repo), "cat-file", "--batch"),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except OSError as error:
            raise ScanError(f"cannot run git cat-file: {error}") from error

    def read_any(self, oid: str):
        """(type, bytes or None when larger than MAX_READ)."""
        self.process.stdin.write(oid.encode("ascii") + b"\n")
        self.process.stdin.flush()
        header = self.process.stdout.readline().split()
        if len(header) != 3:
            raise ScanError(f"git cat-file could not read object {oid}")
        kind = header[1].decode("ascii", "replace")
        size = int(header[2])
        if size > MAX_READ:
            remaining = size + 1
            while remaining:
                chunk = self.process.stdout.read(min(remaining, 1 << 20))
                if not chunk:
                    raise ScanError("git cat-file ended early")
                remaining -= len(chunk)
            return kind, None
        data = self.process.stdout.read(size)
        if len(data) != size or self.process.stdout.read(1) != b"\n":
            raise ScanError(f"git cat-file returned a short object {oid}")
        return kind, data

    def read(self, oid: str, expected: str = "blob"):
        """The object's bytes, or None when it is larger than MAX_READ."""
        kind, data = self.read_any(oid)
        if kind != expected:
            raise ScanError(f"git object {oid} is a {kind}, not a {expected}")
        return data

    def close(self) -> None:
        if self.process.stdin:
            self.process.stdin.close()
        self.process.wait()


def scan_object(reader: ObjectReader, rel: str, mode: str, oid: str, display: str, manifest: VendorManifest):
    """All rules for one index or tree entry."""
    if mode == "160000":
        return scan_unreadable(rel, "path.submodule", "a gitlink (submodule)", display=display)
    if mode == "120000":
        return scan_unreadable(rel, "path.symlink", "a symlink can point outside the tree", display=display)
    if not mode.startswith("100"):
        return scan_unreadable(rel, "path.special", f"unexpected git mode {mode}", display=display)
    data = reader.read(oid)
    if data is None:
        return scan_unreadable(rel, "path.unscannable", f"larger than {MAX_READ} bytes", display=display)
    return scan_file(rel, data, display=display, narrow=manifest.narrow(rel, data))


def _manifest_at(repo: Path, reader: ObjectReader, treeish: str, display: str) -> VendorManifest:
    """The vendor manifest recorded in a commit (treeish) or in the index ('')."""
    if treeish:
        listing = _git(repo, "ls-tree", "-z", "--full-tree", treeish, "--", VENDOR_MANIFEST)
    else:
        listing = _git(repo, "ls-files", "-z", "-s", "--", VENDOR_MANIFEST)
    entry = listing.split(b"\0", 1)[0]
    if not entry:
        return VendorManifest(display=display)
    meta = entry.split(b"\t", 1)[0].split()
    mode = meta[0].decode()
    oid = (meta[2] if treeish else meta[1]).decode()
    if not mode.startswith("100") or (not treeish and meta[2] != b"0"):
        return VendorManifest(problem="is not a regular file", display=display)
    data = reader.read(oid)
    if data is None:
        return VendorManifest(problem=f"is larger than {MAX_READ} bytes", display=display)
    return VendorManifest.from_bytes(data, display)


def _parse_raw(output: bytes):
    """Yield (commit or None, new mode, new oid, status, path) from -z --raw output."""
    tokens = output.split(b"\0")
    commit = None
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if not token:
            continue
        if token.startswith(b":"):
            meta = token[1:].split(b" ")
            if index >= len(tokens):
                raise ScanError("truncated git diff output")
            path = tokens[index].decode("utf-8", "surrogateescape")
            index += 1
            yield commit, meta[1].decode(), meta[3].decode(), meta[4].decode(), path
        else:
            commit = token.decode()


def _empty_tree(repo: Path) -> str:
    return _git(repo, "hash-object", "-t", "tree", "--stdin", stdin=b"").decode().strip()


def scan_staged(repo: Path):
    """Every index entry the next commit would add or change."""
    head = subprocess.run(
        ("git", "-C", str(repo), "rev-parse", "-q", "--verify", "HEAD^{commit}"),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    base = head.stdout.decode().strip() if head.returncode == 0 else _empty_tree(repo)
    output = _git(repo, "diff-index", "--cached", "--raw", "-z", "-r", "--no-renames", "--diff-filter=d", base)
    findings = []
    reader = ObjectReader(repo)
    try:
        manifest = _manifest_at(repo, reader, "", VENDOR_MANIFEST)
        findings.extend(manifest.findings())
        for _, mode, oid, status, path in _parse_raw(output):
            if status.startswith("U") or set(oid) == {"0"}:
                findings.extend(scan_unreadable(path, "path.unmerged", "an unmerged index entry"))
                continue
            findings.extend(scan_object(reader, path, mode, oid, path, manifest))
    finally:
        reader.close()
    return findings


_REV = re.compile(r"[^\s-][^\s]*")


def _endpoint_findings(repo: Path, reader: ObjectReader, revision: str):
    """(findings, bases) for one --range revision.

    Refuses a revision that resolves to anything but a commit and scans the
    message of every annotated tag on the way to it.  bases are the commits
    the revision excludes (A in A..B): the published history a listing must
    already be in.
    """
    findings = []
    resolved = _git(repo, "rev-parse", "--revs-only", "--end-of-options", revision).decode().split()
    bases = [line[1:] for line in resolved if line.startswith("^")]
    for line in resolved:
        oid = line.lstrip("^")
        for _ in range(16):
            kind, data = reader.read_any(oid)
            if kind != "tag":
                break
            if data is None:
                findings.append(Finding("scan.limit", f"{oid[:12]}:(tag message)", f"larger than {MAX_READ} bytes"))
                break
            findings.extend(scan_message("tag", oid, data))
            target = re.match(rb"object ([0-9a-f]{40,64})\n", data)
            if target is None:
                raise ScanError(f"cannot parse tag object {oid}")
            oid = target.group(1).decode()
        else:
            kind = "chain of tags"
        if kind != "commit":
            findings.append(
                Finding(
                    "ref.not-a-commit",
                    revision,
                    f"resolves to a {kind}, which a commit-history scan cannot cover; push commits only",
                )
            )
    return findings, bases


def approved_listings(repo: Path, reader: ObjectReader, bases, approved_from) -> VendorManifest:
    """The vendor listings a --range scan accepts: every line of every
    manifest version recorded in the history of a commit that is already
    published.  Those commits are the range's base (the commits a revision
    excludes, e.g. A in A..B; never the remote branches --exclude-remote
    skips) and each --approved-from revision.  A version that does not parse
    contributes nothing.  A listing in the range itself never counts, so the
    push that adds a listing cannot use it.
    """
    revisions = list(bases)
    for revision in approved_from:
        revisions.append(_git(repo, "rev-parse", "--verify", "-q", revision + "^{commit}").decode().strip())
    revisions = list(dict.fromkeys(revisions))
    if not revisions:
        return VendorManifest(display="approved listings")
    output = _git(
        repo, "log", "--format=%H", "--full-history", "--stdin", "--", VENDOR_MANIFEST,
        stdin="\n".join(revisions).encode() + b"\n",
    )
    approved = set()
    for commit in dict.fromkeys(output.decode().split()):
        manifest = _manifest_at(repo, reader, commit, f"{commit[:12]}:{VENDOR_MANIFEST}")
        if manifest.problem is None:
            approved |= manifest.approved
    return VendorManifest(display="approved listings", approved=approved)


def _check_revisions(revisions) -> None:
    for revision in revisions:
        if not _REV.fullmatch(revision):
            raise ScanError(f"not a revision: {revision!r}")


def tree_approval(scan_root: Path, approved_from) -> VendorManifest:
    """The listings a tree scan accepts with --approved-from/--approved-only:
    every line of every manifest version in the history of each
    --approved-from revision (none without one), never the tree's own."""
    if not approved_from:
        return VendorManifest(display="approved listings")
    _check_revisions(approved_from)
    repo = _toplevel(scan_root)
    if repo is None or not _inside(scan_root, repo):
        raise ScanError("--approved-from needs the scanned tree to be inside a git work tree")
    reader = ObjectReader(repo)
    try:
        return approved_listings(repo, reader, (), approved_from)
    finally:
        reader.close()


def scan_range(repo: Path, revisions, exclude_remotes, approved_from=(), approved_only=False):
    """Every blob that any commit in the range adds or changes, and every
    commit and tag message on the way.  approved_only: listings count from
    approved_from alone, not from the range's base."""
    _check_revisions(list(revisions) + list(approved_from))
    for remote in exclude_remotes:
        if not _REV.fullmatch(remote):
            raise ScanError(f"not a remote name: {remote!r}")
    findings = []
    base = []
    reader = ObjectReader(repo)
    try:
        for revision in revisions:
            found, excluded = _endpoint_findings(repo, reader, revision)
            findings.extend(found)
            base.extend(excluded)
        args = ["rev-list", "--reverse"]
        if exclude_remotes:
            args += ["--not"] + [f"--remotes={remote}" for remote in exclude_remotes] + ["--not"]
        args += ["--end-of-options"] + list(revisions)
        commits = _git(repo, *args).decode().split()
        for commit in commits:
            data = reader.read(commit, "commit")
            if data is None:
                findings.append(Finding("scan.limit", f"{commit[:12]}:(commit message)", f"larger than {MAX_READ} bytes"))
            else:
                findings.extend(scan_message("commit", commit, data))
        if not commits:
            return findings
        approval = approved_listings(repo, reader, () if approved_only else base, approved_from)
        output = _git(
            repo,
            "diff-tree",
            "--stdin",
            "-r",
            "-z",
            "-m",
            "--root",
            "--no-renames",
            "--diff-filter=d",
            stdin="\n".join(commits).encode() + b"\n",
        )
        done = set()
        for commit, mode, oid, _status, path in _parse_raw(output):
            commit = commit or "?"
            if (path, mode, oid) in done:
                continue
            done.add((path, mode, oid))
            if path == VENDOR_MANIFEST and mode.startswith("100"):
                # A manifest this range records approves nothing yet, but one
                # that does not parse is reported now, not in the next push.
                data = reader.read(oid)
                if data is not None:
                    findings.extend(VendorManifest.from_bytes(data, f"{commit[:12]}:{VENDOR_MANIFEST}").findings())
            findings.extend(scan_object(reader, path, mode, oid, f"{commit[:12]}:{path}", approval))
    finally:
        reader.close()
    return findings


# --------------------------------------------------------------------------
# CLI.
# --------------------------------------------------------------------------


def _repo_root() -> Path:
    top = _toplevel(Path.cwd())
    return top if top is not None else _realpath(Path.cwd())


def _git_root() -> Path:
    top = _toplevel(Path.cwd())
    if top is None:
        raise ScanError("not inside a git work tree")
    return top


def run(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="leakscan",
        description="Refuse to publish key material, key-store secrets or holder secrets.",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--staged", action="store_true", help="scan what the next commit would record")
    group.add_argument("--tree", metavar="DIR", help="scan DIR")
    group.add_argument(
        "--range",
        metavar="REV",
        action="append",
        help="scan every commit in `git rev-list REV...` (repeatable)",
    )
    parser.add_argument(
        "--exclude-remote",
        metavar="NAME",
        action="append",
        default=[],
        help="with --range: skip commits already on NAME's tracking branches",
    )
    parser.add_argument(
        "--approved-from",
        metavar="REV",
        action="append",
        default=[],
        help="REV is already published; vendor listings in its history count"
        " (with --range, besides the range's base; in a tree scan, instead of the tree's manifest)",
    )
    parser.add_argument(
        "--approved-only",
        action="store_true",
        help="vendor listings count only from --approved-from (none without it):"
        " never from a range's base or the scanned tree's manifest",
    )
    args = parser.parse_args(argv)
    if args.exclude_remote and not args.range:
        parser.error("--exclude-remote needs --range")
    if args.staged and (args.approved_from or args.approved_only):
        parser.error("--approved-from and --approved-only need --range or a tree scan")

    if args.staged:
        root = _git_root()
        findings = scan_staged(root)
        where = f"index of {root}"
    elif args.range:
        root = _git_root()
        findings = scan_range(root, args.range, args.exclude_remote, args.approved_from, args.approved_only)
        where = f"commits {' '.join(args.range)} of {root}"
    else:
        scan_root = _realpath(args.tree) if args.tree else _repo_root()
        if not scan_root.is_dir():
            parser.error(f"not a directory: {scan_root}")
        base = tree_base(scan_root)
        approval = None
        if args.approved_from or args.approved_only:
            approval = tree_approval(scan_root, args.approved_from)
        findings = scan_tree(scan_root, base, approval)
        where = str(scan_root)

    findings.sort(key=Finding.sort_key)
    for finding in findings:
        print(finding.line())
    sys.stderr.write(f"leakscan: {len(findings)} finding(s) in {where}\n")
    return 1 if findings else 0


def main(argv=None) -> int:
    """Exit 0 clean, 1 findings, 2 when the scan could not run, whatever the cause."""
    try:
        return run(argv)
    except SystemExit:
        raise
    except ScanError as error:
        sys.stderr.write(f"leakscan: {error}\n")
        return 2
    except BaseException as error:  # noqa: BLE001 - fail closed on anything unexpected
        sys.stderr.write(f"leakscan: internal error ({type(error).__name__}); the scan did not complete\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
