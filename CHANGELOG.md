# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**Pre-1.0, breaking changes land in MINOR releases.** The version number is not
promising otherwise until 1.0.

## [Unreleased]

## [0.2.0] - 2026-12-31

### Security

- **An app can now say whether an input is contents or a file name.** A string given to `read()` could be either,
  and the package guessed, so contents that somebody sent, and that are really the name of a file, were read as
  that file. The new option `source` ends the guess: `source="bytes"` never looks at the disk, `source="path"`
  opens a local file and fails when it is not there. `read_unredacted()` and `page_count()` take it too.
  **Consumer action:** pass `source="bytes"` wherever the contents come from an upload, a user or a model:
  `read(contents, source="bytes")`. Nothing to do where you pass a file name of your own.
- **An address such as `https://...` is never opened as a file**, with or without the option.

### Fixed

- Preserve the third-party checker exit code through checkout cleanup on Windows CI; a failed check can no longer report success.

### Changed

- Tests: the fancy-conformance pin moved from 0.71.0 to 0.72.0 (dev-only). No runtime change; nothing to do.
- Tests: the fancy-conformance pin moved from 0.70.0 to 0.71.0 (dev-only). No runtime change; nothing to do.
- **The reader now matches PHP fine-print 0.9.0** (`version()["phpReference"]`),
  up from 0.7.0. PHP changed only its writer in between, so no result changes.
  The parity corpus was harvested again from the 0.9.0 suite: 826 PDFs, 60 of
  them new, including files with incremental updates and signing fields.
  Nothing to do.
- Tests: the fancy-conformance pin moved from 0.69.0 to 0.70.0 (dev-only). No runtime change; nothing to do.
- Tests: the shared `fine-print/php-semantics` suite from `fancy-conformance` now
  runs here for the 6 rows that apply to a reader. The writer rows (84 there, and
  all of `writer-model` and `writer-bytes`) are printed as skipped, because this
  package has no writer. Test-only; nothing to do.
- **CI: the lab-certificate gate verifies against the lab's rotated key list.**
  The lab's first signing key is retired: certificates it already issued still
  verify, and nothing new it signs ever can. Consumers do nothing.

- **Releases need a lab-run certificate.** `publish.yml` gains a read-only
  `lab-certificate` job that every publishing job needs: a tag is published only
  when the fancy-labs lab has certified that exact version and commit. Consumers
  do nothing; this changes how releases are cut, not what the package does.
- **Docs:** `AGENTS.md` is now the guide to using this package (install, its entries on the Fancy MCP catalog server, API essentials, traps). The contributor notes it held moved to `CONTRIBUTING.md`, and `CLAUDE.md` is now a symlink to it. The README points to the MCP server and to `AGENTS.md`. No code changed; nothing to do.
- CI: re-pin org third-party allowlist to 2614224

## [0.1.0] - 2026-11-07

The first release, and it is **the reader only**: there is no writer and no
renderer yet. It is a port of PHP fine-print 0.7.0's reader
(`PHP_REFERENCE = "0.7.0"`), held to PHP by a live oracle rather than by claim.
Pre-1.0: the API may still change in a minor release.

### Added

- `read(data, *, policy, threshold, excerpts, limits, words)` and
  `read_unredacted(data, *, threshold, excerpts, limits, words)`: PHP's
  `Agent::read` / `Agent::readUnredacted`, with the same result shape, the same
  redaction policies (`redact` by default, `flag`, `discard`), thresholds,
  findings, notices and refusals (`{"ok": false, "refused": {reason, message}}`).
  `words=True` gives each page `{text, x0, x1, top, bottom}` boxes, redacted as
  the page text is (the pdfplumber `extract_words` shape).
- `page_count(data, limits)`, which raises `RefusedException` as PHP's does.
- `Document`, the host's raw view: `open()`, `pages()`, `page_text(n)`,
  `text(n)`, `page_words(n)`, `page_text_with_words(n)`, `metadata()`,
  `xmp()`, `outline()`, `annotations(n)`, `active_content()`,
  `encryption()`, `warnings()`, `repaired()`, `version()`.
- Every PHP guard, with PHP's limits, reasons and messages: file bytes,
  objects, nesting depth, stream bytes, the decompression ratio and its floor,
  total decoded bytes, operators, form depth, pages, time and memory. One
  refusal type, `RefusedException`, and the 12 PHP reasons.
- Text extraction as PHP's: Flate, LZW, ASCII85, ASCIIHex and RunLength with
  the PNG and TIFF predictors; simple and Type0 fonts, the four base encodings,
  `/Differences` and glyph names, `ToUnicode` and encoding CMaps; `TJ`
  kerning and the layout's word and paragraph gaps; the CTM, `/Rotate` and the
  crop box; form XObjects; hidden, white, tiny and off-page text.
- Empty-password decryption (RC4, AES-128, AES-256; R2 to R6) with our own
  RC4 and AES, the active-content scanner and the agent-read guard.
- `tests/test_parity_php.py`: PHP fine-print and this port read the same 801
  files (harvested from PHP's own test suite by
  `scripts/harvest_php_corpus.php`) through six read variants and must agree,
  words within 1e-6 pt. A missing PHP fails the suite.

### Changed

- CI checks the PHP reference out at `v0.7.0` (was `v0.5.0`).

### Known differences from PHP

- Memory is ACCOUNTED, not measured (plan decision D7), so a read near
  `memoryBytes` may refuse at a slightly different point; PHP's second check,
  the headroom under `memory_limit`, has no Python counterpart.
- A page-tree warning about a direct (unreferenced) node names it by an object
  id, which differs between runtimes.
- Python bounds two loops PHP leaves unbudgeted (reported upstream): the
  painted-ground lookup behind white-text detection, and a cross-reference
  stream's rows when `/Index` holds a non-integer count.
