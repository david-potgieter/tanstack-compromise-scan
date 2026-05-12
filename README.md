# tanstack-compromise-scan

Scans `bun.lock` files for TanStack packages compromised in the [GHSA-g7cv-rxg3-hmpx](https://github.com/TanStack/router/security/advisories/GHSA-g7cv-rxg3-hmpx) supply chain attack (May 11, 2026).

## What happened

On May 11, 2026 at ~19:20 UTC, malicious versions of TanStack Router and related packages were published to npm. The packages contained credential-stealing code capable of exfiltrating secrets from affected environments. The compromised versions were yanked from npm quickly, but any project that ran `bun install` during that window may have resolved one of the bad versions.

## What this script does

It walks a directory tree looking for `bun.lock` files (skipping `node_modules` and `.git`), then checks each one for the exact package/version strings from the advisory. It prints a per-project result and exits with code `1` if any compromised package is found.

## Requirements

- **bash** 3.2+ (macOS, Linux, WSL — not native Windows CMD/PowerShell)
- **bun** lockfile format (`bun.lock`)
- No external dependencies beyond standard Unix tools (`find`, `grep`)

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/tanstack-compromise-scan.git
cd tanstack-compromise-scan
chmod +x check-tanstack-advisory.sh
```

## Usage

```bash
# Scan the current directory tree
bash check-tanstack-advisory.sh

# Scan a specific path
bash check-tanstack-advisory.sh /path/to/your/project

# Suppress color output
NO_COLOR=1 bash check-tanstack-advisory.sh
```

Example output when clean:

```
TanStack supply chain advisory checker (GHSA-g7cv-rxg3-hmpx)
Searching under: /your/project
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
OK  /your/project

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Scanned 1 bun.lock file(s)
No vulnerable packages found.
```

Example output when a hit is found:

```
VULNERABLE /your/project
    @tanstack/react-router@1.169.5

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Scanned 1 bun.lock file(s)
1 vulnerable package(s) found — rotate credentials immediately!

Remediation:
  1. Update to patched versions (see advisory for each package)
  2. Delete node_modules + bun.lock, then run: bun install
  3. Rotate all credentials (AWS, GCP, npm, GitHub tokens, SSH keys)
  4. Review cloud audit logs for activity after May 11 2026 19:20 UTC
```

## Limitations

This script only scans `bun.lock` files. It will not work with `package-lock.json` (npm) or `yarn.lock` because those formats store package names and versions in different structures — the exact string match used here won't find anything.

If you use npm or Yarn, see the [Adapting for other package managers](#adapting-for-other-package-managers) section below.

## Adapting for other package managers

The script needs two changes per lockfile format: the `find` target filename, and the grep pattern that matches a resolved package+version.

If you use Claude, paste this prompt:

> I have a bash script that scans `bun.lock` files for exact package@version strings using `grep -qF "\"${pair}\""`. I need to adapt it to also scan `package-lock.json` (npm) and/or `yarn.lock` files. The list of malicious pairs is in the format `@tanstack/package@1.2.3`, one per line. Please update the script to detect which lockfile format is present and use the correct grep pattern for each. Here is the script: [paste script]

Key format differences to be aware of:

**`package-lock.json`** — version is split across two lines:
```json
"node_modules/@tanstack/react-router": {
  "version": "1.169.5",
```

**`yarn.lock`** — version appears after the package specifier:
```
"@tanstack/react-router@npm:1.169.5":
  version: 1.169.5
```

**`bun.lock`** (current) — package and version appear together in a quoted array entry:
```
["@tanstack/react-router@1.169.5",
```

## Manually inspecting a suspect version

If you want to verify whether a specific package version is malicious without installing it, use `npm pack` — it downloads the tarball without running any install scripts:

```bash
npm pack @tanstack/react-router@1.169.5   # downloads tarball only, no scripts run
tar -xzf tanstack-react-router-1.169.5.tgz
cat package/package.json | grep -A3 optionalDependencies
ls -la package/router_init.js
```

The malicious versions contained a `router_init.js` file and declared it via `optionalDependencies` as a mechanism to execute on install. If you see `router_init.js` present or suspicious entries under `optionalDependencies`, the version is compromised.

Clean up after inspection:

```bash
rm -rf package *.tgz
```

Credit: technique via [TanStack/router#7383](https://github.com/TanStack/router/issues/7383).

## If you find a hit

Refer to the official resources for remediation steps and full context:

- [TanStack post mortem](https://tanstack.com/blog/npm-supply-chain-compromise-postmortem)
- [GitHub security advisory (GHSA-g7cv-rxg3-hmpx)](https://github.com/TanStack/router/security/advisories/GHSA-g7cv-rxg3-hmpx)
- [TanStack/router#7383](https://github.com/TanStack/router/issues/7383)

## Compromised packages

The following packages had two malicious versions each published:

| Package | Malicious versions |
|---|---|
| `@tanstack/react-router` | 1.169.5, 1.169.8 |
| `@tanstack/router-core` | 1.169.5, 1.169.8 |
| `@tanstack/solid-router` | 1.169.5, 1.169.8 |
| `@tanstack/vue-router` | 1.169.5, 1.169.8 |
| `@tanstack/history` | 1.161.9, 1.161.12 |
| `@tanstack/router-cli` | 1.166.46, 1.166.49 |
| `@tanstack/router-generator` | 1.166.45, 1.166.48 |
| `@tanstack/router-plugin` | 1.167.38, 1.167.41 |
| `@tanstack/router-vite-plugin` | 1.166.53, 1.166.56 |
| `@tanstack/router-devtools` | 1.166.16, 1.166.19 |
| `@tanstack/router-devtools-core` | 1.167.6, 1.167.9 |
| `@tanstack/router-utils` | 1.161.11, 1.161.14 |
| `@tanstack/react-start` | 1.167.68, 1.167.71 |
| `@tanstack/react-start-client` | 1.166.51, 1.166.54 |
| `@tanstack/react-start-server` | 1.166.55, 1.166.58 |
| `@tanstack/react-start-rsc` | 0.0.47, 0.0.50 |
| `@tanstack/solid-start` | 1.167.65, 1.167.68 |
| `@tanstack/solid-start-client` | 1.166.50, 1.166.53 |
| `@tanstack/solid-start-server` | 1.166.54, 1.166.57 |
| `@tanstack/vue-start` | 1.167.61, 1.167.64 |
| `@tanstack/vue-start-client` | 1.166.46, 1.166.49 |
| `@tanstack/vue-start-server` | 1.166.50, 1.166.53 |
| `@tanstack/react-router-devtools` | 1.166.16, 1.166.19 |
| `@tanstack/solid-router-devtools` | 1.166.16, 1.166.19 |
| `@tanstack/vue-router-devtools` | 1.166.16, 1.166.19 |
| `@tanstack/react-router-ssr-query` | 1.166.15, 1.166.18 |
| `@tanstack/solid-router-ssr-query` | 1.166.15, 1.166.18 |
| `@tanstack/vue-router-ssr-query` | 1.166.15, 1.166.18 |
| `@tanstack/router-ssr-query-core` | 1.168.3, 1.168.6 |
| `@tanstack/start-client-core` | 1.168.5, 1.168.8 |
| `@tanstack/start-server-core` | 1.167.33, 1.167.36 |
| `@tanstack/start-plugin-core` | 1.169.23, 1.169.26 |
| `@tanstack/start-fn-stubs` | 1.161.9, 1.161.12 |
| `@tanstack/start-static-server-functions` | 1.166.44, 1.166.47 |
| `@tanstack/start-storage-context` | 1.166.38, 1.166.41 |
| `@tanstack/eslint-plugin-router` | 1.161.9, 1.161.12 |
| `@tanstack/eslint-plugin-start` | 0.0.4, 0.0.7 |
| `@tanstack/arktype-adapter` | 1.166.12, 1.166.15 |
| `@tanstack/valibot-adapter` | 1.166.12, 1.166.15 |
| `@tanstack/zod-adapter` | 1.166.12, 1.166.15 |
| `@tanstack/virtual-file-routes` | 1.161.10, 1.161.13 |
| `@tanstack/nitro-v2-vite-plugin` | 1.154.12, 1.154.15 |

See the [full advisory](https://github.com/TanStack/router/security/advisories/GHSA-g7cv-rxg3-hmpx) for patched versions.

## License

MIT
