# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-11-30

### Changed
- Follow talaan-core 0.4.0 (subschema, computed operational attributes, nested groups, migrated password hashes).

## [0.3.0] - 2026-11-30

### Changed
- The CloudEvent `id` is now stable, `<seq>-<at_ms>`, instead of a random UUID: the same change always has the
  same id, so receivers can drop duplicates by (`source`, `id`). A Talaan cluster resends recent events after a
  leader change (at-least-once delivery).
- Follow talaan-core 0.3.0; rust-version 1.90.

## [0.2.0] - 2026-11-29

### Changes
- One queue per receiver: a slow or failing receiver no longer delays the others.
- Renames are announced as `talaan.entry.renamed`.

## [0.1.1] - 2026-11-29

### Changed
- Follow talaan-core 0.1.1.

## [0.1.0] - 2026-11-29

### Added
- First release, split out of the Talaan workspace.
