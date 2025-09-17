# Shai-Hulud Supply-Chain Scanner

`leto-ii-shai-hulud` is a fast, single-binary Rust tool for auditing large source trees for
indicators tied to the September 2025 npm compromise (“Shai-Hulud”). It merges the breadth of
the reference Bash script with the performance of a parallel file walker, without ever invoking
package managers or installing dependencies.

## Highlights

- Discovers Git repositories (default depth 5) and scans each in parallel via Rayon.
- Detects the published SHA256 IoC, malicious `shai-hulud-workflow.yml`, tainted package versions,
  compromised namespaces, and suspicious lockfile churn.
- Parses `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, and
  `package.json` without running npm/yarn/pnpm.
- Optional `--paranoid` heuristics catch typosquatting, suspicious network exfil commands,
  and credential-harvesting scripts.
- Emits human-readable (`text`), JSON, or CSV output with progress bars, and supports
  `--fail-on-find` for CI integration (exit code `2`).

## Installation

Clone the repo and build with Cargo:

```bash
cargo build --release
```

The optimized binary will be at `target/release/leto-ii-shai-hulud`.

## Usage

```
leto-ii-shai-hulud [OPTIONS] [PATH]

Arguments:
  [PATH]  Root directory to scan (defaults to current directory)

Options:
      --max-depth <N>          Max depth for Git discovery (default: 5)
      --all                    Skip Git pruning; scan the entire tree directly
      --format <text|json|csv> Output format (default: text)
      --fail-on-find           Exit with status 2 when findings are produced
      --no-package-json        Skip direct `package.json` inspection
      --paranoid               Enable extra typosquat / net-exfil heuristics
      --threads <N>            Override Rayon worker count
      --packages-file <FILE>   Additional `name:version` IoC list
      --no-progress            Disable progress indicators (useful for CI)
      --exclude <PATTERN>...   Extra substring filters (applied to path components)
  -v, --verbose               Increase logging (repeatable)
  -h, --help                  Print help
  -V, --version               Show version
```

### Examples

- Scan a monorepo farm with default settings:

  ```bash
  leto-ii-shai-hulud ~/git-fleet
  ```

- Audit without pruning (e.g., non-git sources) and emit JSON for CI pipelines:

  ```bash
  leto-ii-shai-hulud --all --format json --fail-on-find /mnt/code
  ```

- Run paranoid mode with a custom package list:

  ```bash
  leto-ii-shai-hulud --paranoid --packages-file extras/compromised-packages.txt .
  ```

## Indicators Covered

- **Lockfiles / package.json**: Checks against the embedded package@version table and merges any
  `compromised-packages.txt` (local, alongside the binary, or provided via `--packages-file`).
- **Malicious workflow**: Flags `shai-hulud-workflow.yml` anywhere in the repo.
- **SHA256 IoC**: Streams `.js`, `.ts`, and `.json` files and matches the known malicious hash.
- **Namespace warnings**: Highlights packages from compromised namespaces (e.g., `@ctrl`,
  `@crowdstrike`).
- **Lockfile integrity**: Notes recently touched lockfiles that reference `@ctrl` packages.
- **Typosquat / net-exfil (paranoid)**: Detects non-ASCII package names, near misses on popular
  packages, suspicious postinstall scripts, curl/wget certutil droplets, and trufflehog-based
  credential harvesting.
- **Git metadata**: Reports branches containing `shai-hulud` within `.git/refs/heads`.

## Output & Exit Codes

- **text**: Colorized, repo-grouped rundown with severity labels.
- **json**: Structured summary (`summary` + `findings`) for downstream tooling.
- **csv**: Wide CSV format for spreadsheets or quick filtering.

Exit status is `0` on success, `1` on unexpected errors, and `2` when
`--fail-on-find` is set and at least one finding is emitted.

## Performance Tips

- Use `--threads` to cap CPU consumption in constrained environments.
- Provide `--no-progress` in CI to avoid TTY-driven progress rendering.
- Add targeted `--exclude` filters to skip heavy vendor caches beyond the built-in defaults.

## Limitations

- Only static file analysis is performed—no dependency installs or git operations.
- PNPM parser covers common `/name/version` and `name@version` entries but may miss exotic keys.
- Paranoid mode favors catching suspicious patterns over absolute precision; review Medium
  findings manually.

## License

This project does not yet specify a license. Reach out to the maintainers before
redistributing or reusing the code.
