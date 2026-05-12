#!/usr/bin/env bash
# Checks all bun.lock files under a search root for @tanstack packages
# compromised in GHSA-g7cv-rxg3-hmpx (supply chain attack, May 11 2026)

set -euo pipefail

SEARCH_ROOT="${1:-$PWD}"

# All malicious "package@version" pairs from the advisory
MALICIOUS_PAIRS="
@tanstack/arktype-adapter@1.166.12
@tanstack/arktype-adapter@1.166.15
@tanstack/eslint-plugin-router@1.161.9
@tanstack/eslint-plugin-router@1.161.12
@tanstack/eslint-plugin-start@0.0.4
@tanstack/eslint-plugin-start@0.0.7
@tanstack/history@1.161.9
@tanstack/history@1.161.12
@tanstack/nitro-v2-vite-plugin@1.154.12
@tanstack/nitro-v2-vite-plugin@1.154.15
@tanstack/react-router@1.169.5
@tanstack/react-router@1.169.8
@tanstack/react-router-devtools@1.166.16
@tanstack/react-router-devtools@1.166.19
@tanstack/react-router-ssr-query@1.166.15
@tanstack/react-router-ssr-query@1.166.18
@tanstack/react-start@1.167.68
@tanstack/react-start@1.167.71
@tanstack/react-start-client@1.166.51
@tanstack/react-start-client@1.166.54
@tanstack/react-start-rsc@0.0.47
@tanstack/react-start-rsc@0.0.50
@tanstack/react-start-server@1.166.55
@tanstack/react-start-server@1.166.58
@tanstack/router-cli@1.166.46
@tanstack/router-cli@1.166.49
@tanstack/router-core@1.169.5
@tanstack/router-core@1.169.8
@tanstack/router-devtools@1.166.16
@tanstack/router-devtools@1.166.19
@tanstack/router-devtools-core@1.167.6
@tanstack/router-devtools-core@1.167.9
@tanstack/router-generator@1.166.45
@tanstack/router-generator@1.166.48
@tanstack/router-plugin@1.167.38
@tanstack/router-plugin@1.167.41
@tanstack/router-ssr-query-core@1.168.3
@tanstack/router-ssr-query-core@1.168.6
@tanstack/router-utils@1.161.11
@tanstack/router-utils@1.161.14
@tanstack/router-vite-plugin@1.166.53
@tanstack/router-vite-plugin@1.166.56
@tanstack/solid-router@1.169.5
@tanstack/solid-router@1.169.8
@tanstack/solid-router-devtools@1.166.16
@tanstack/solid-router-devtools@1.166.19
@tanstack/solid-router-ssr-query@1.166.15
@tanstack/solid-router-ssr-query@1.166.18
@tanstack/solid-start@1.167.65
@tanstack/solid-start@1.167.68
@tanstack/solid-start-client@1.166.50
@tanstack/solid-start-client@1.166.53
@tanstack/solid-start-server@1.166.54
@tanstack/solid-start-server@1.166.57
@tanstack/start-client-core@1.168.5
@tanstack/start-client-core@1.168.8
@tanstack/start-fn-stubs@1.161.9
@tanstack/start-fn-stubs@1.161.12
@tanstack/start-plugin-core@1.169.23
@tanstack/start-plugin-core@1.169.26
@tanstack/start-server-core@1.167.33
@tanstack/start-server-core@1.167.36
@tanstack/start-static-server-functions@1.166.44
@tanstack/start-static-server-functions@1.166.47
@tanstack/start-storage-context@1.166.38
@tanstack/start-storage-context@1.166.41
@tanstack/valibot-adapter@1.166.12
@tanstack/valibot-adapter@1.166.15
@tanstack/virtual-file-routes@1.161.10
@tanstack/virtual-file-routes@1.161.13
@tanstack/vue-router@1.169.5
@tanstack/vue-router@1.169.8
@tanstack/vue-router-devtools@1.166.16
@tanstack/vue-router-devtools@1.166.19
@tanstack/vue-router-ssr-query@1.166.15
@tanstack/vue-router-ssr-query@1.166.18
@tanstack/vue-start@1.167.61
@tanstack/vue-start@1.167.64
@tanstack/vue-start-client@1.166.46
@tanstack/vue-start-client@1.166.49
@tanstack/vue-start-server@1.166.50
@tanstack/vue-start-server@1.166.53
@tanstack/zod-adapter@1.166.12
@tanstack/zod-adapter@1.166.15
"

if [[ -n "${NO_COLOR:-}" ]]; then
  RED='' GREEN='' BOLD='' RESET=''
else
  RED='\033[0;31m' GREEN='\033[0;32m' BOLD='\033[1m' RESET='\033[0m'
fi

found_lockfiles=0
total_hits=0

printf "\n${BOLD}TanStack supply chain advisory checker (GHSA-g7cv-rxg3-hmpx)${RESET}\n"
printf "Searching under: %s\n" "$SEARCH_ROOT"
printf "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"

while IFS= read -r lockfile; do
  found_lockfiles=$((found_lockfiles + 1))
  project_dir="$(dirname "$lockfile")"
  hits=""

  while IFS= read -r pair; do
    [[ -z "$pair" ]] && continue
    # bun.lock resolved entries look like: ["@tanstack/pkg@1.2.3",
    # Grep for the exact string inside a quoted array value
    if grep -qF "\"${pair}\"" "$lockfile" 2>/dev/null; then
      hits="${hits}    ${pair}\n"
      total_hits=$((total_hits + 1))
    fi
  done <<< "$MALICIOUS_PAIRS"

  if [[ -n "$hits" ]]; then
    printf "\n${RED}${BOLD}VULNERABLE${RESET} %s\n" "$project_dir"
    printf "  ${RED}%b${RESET}" "$hits"
  else
    printf "${GREEN}OK${RESET}  %s\n" "$project_dir"
  fi

done < <(find "$SEARCH_ROOT" -name "bun.lock" \
  -not -path "*/node_modules/*" \
  -not -path "*/.git/*" \
  2>/dev/null | sort)

printf "\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
printf "Scanned ${BOLD}%d${RESET} bun.lock file(s)\n" "$found_lockfiles"

if [[ $found_lockfiles -eq 0 ]]; then
  printf "${BOLD}Warning:${RESET} no bun.lock files found under %s\n" "$SEARCH_ROOT"
  exit 0
fi

if [[ $total_hits -gt 0 ]]; then
  printf "${RED}${BOLD}%d vulnerable package(s) found.${RESET}\n\n" "$total_hits"
  printf "Remediation:\n"
  printf "  1. Update to patched versions (see advisory for each package)\n"
  printf "  2. Delete node_modules + bun.lock, then run: bun install\n"
  printf "  3. Review cloud audit logs for activity after May 11 2026 19:20 UTC\n"
  printf "  4. See https://tanstack.com/blog/npm-supply-chain-compromise-postmortem\n"
  exit 1
else
  printf "${GREEN}${BOLD}No vulnerable packages found.${RESET}\n"
fi
