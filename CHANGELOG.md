# Changelog

All notable changes to Password Strength Checker are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/). Each release on GitHub uses the section of its version as release notes.

## [0.2.0] - 2026-12-15

First release with ready-to-run binaries for Linux, Windows and macOS. The binaries are not signed yet: see the release notes for how to open them.

### Editions and licences

- Open core model. The Community edition is licensed under Apache-2.0. The Enterprise edition adds security policies, the `audit` command for CI/CD and report exports under a commercial licence with a 30-day evaluation.
- `--licenses` and the About tab show the licences, data attributions and third-party notices included in each binary.
- Privacy policy in English and Spanish, shown with `--privacy` and in the About tab.
- `--version` shows the version of each command-line tool.

### Breaking changes

- `audit`, `--policy` and `--export` moved from `password-strength-checker` to the Enterprise command `password-strength-enterprise`, and the policy and report types moved to the `password-strength-enterprise` crate.

### Analysis

- Strength is estimated from the number of guesses an attacker needs, choosing the cheapest way to explain the password, in the style of zxcvbn.
- Ranked dictionaries of leaked passwords, English words, and Spanish and US names and surnames.
- Detectors for sequences, repeats, keyboard paths, dates and years, leetspeak, reversed and accented words, and copies of earlier parts.
- Optional, local comparison with personal details you provide.
- The estimator is validated against a labelled set of 84 passwords and against zxcvbn.

### Desktop application

- New design with Atkinson Hyperlegible fonts and light and dark themes that follow the system.
- Guess map: shows which parts of a password a pattern explains and which are guessed character by character, without showing any character.
- Password generator, optional breach check in the background and, in the Enterprise edition, security policies and report exports.
- Runs on Linux (Wayland and X11), Windows and macOS.

### Breach check

- Optional check against Pwned Passwords that sends only five characters of the password's SHA-1 hash and identifies the application in its `User-Agent`.

### Security

- Passwords and personal details are kept in protected buffers and wiped from the memory the application controls when they are no longer needed.

## [0.1.0] - 2026-12-13

- Initial release: password length analysis, complexity scoring, eight pattern detectors and security recommendations.

[0.2.0]: https://github.com/ikeerr07/password-strength-checker/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ikeerr07/password-strength-checker/releases/tag/v0.1.0
