#!/bin/bash
# SPDX-FileCopyrightText: 2026 Robert Flanagan and macadmin-toolbox contributors
# SPDX-License-Identifier: MIT
#
# Name:      test-select-lints.sh
# Purpose:   Pin the path rules in tools/select-lints.sh, one case per rule,
#            including the relevant and irrelevant changes CI must tell apart.
# Context:   Runs in the `changes` job of .github/workflows/lint.yml before the
#            selector is trusted, and locally: bash tools/test-select-lints.sh
# Tested on: bash 3.2 (macOS), bash 5 (Ubuntu CI runners)

set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
selector="$here/select-lints.sh"
pass=0
fail=0

# expect "<label>" "<shellcheck zsh markdown license>" [path ...]
expect() {
  local label="$1" want="$2"
  shift 2
  local got rc=0 want_out
  if [ "$#" -eq 0 ]; then
    got=$(bash "$selector" < /dev/null) || rc=$?
  else
    got=$(printf '%s\0' "$@" | bash "$selector") || rc=$?
  fi
  # The whole output, keys included: the workflow reads each key by name, so a
  # renamed key would skip its lint while the values still matched.
  set -- $want
  want_out=$(printf 'shellcheck=%s\nzsh=%s\nmarkdown=%s\nlicense=%s' "$1" "$2" "$3" "$4")
  if [ "$rc" -eq 0 ] && [ "$got" = "$want_out" ]; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1))
    printf 'FAIL %s: rc=%s want [%s] got [%s]\n' "$label" "$rc" "$want_out" "$got" >&2
  fi
}

A="true true true true"

# Irrelevant: workflow-only changes, the case that motivated the selector.
expect "security workflows only" "false false false false" \
  .github/workflows/security-scan-core.yml .github/workflows/security-scan.yml
expect "codeql workflow" "false false false false" .github/workflows/codeql.yml
expect "dependabot config" "false false false false" .github/dependabot.yml
expect "json config" "false false false false" "configs/some profile.json"

# Changes to how the lints run select every lint.
expect "lint workflow" "$A" .github/workflows/lint.yml
expect "selector itself" "$A" tools/select-lints.sh
expect "no paths" "$A"
expect "empty path only" "$A" ""

# Relevant: each content type selects its own lints and the license check.
expect "shell script" "true false false true" "jamf/Extension Attributes/x/y.sh"
expect "bash script" "true false false true" tools/a.bash
expect "zsh script" "false true false true" "jamf/Extension Attributes/x/y.zsh"
expect "markdown" "false false true true" README.md
expect "python" "false false false true" tools/a.py
expect "extensionless" "false false false true" "jamf/Extension Attributes/x/LICENSE"
expect "license checker" "true false false true" tools/check-license-headers.sh
expect "shellcheck config" "true false false false" .shellcheckrc
expect "markdownlint config" "false false true false" .markdownlint-cli2.jsonc
expect "dotless shellcheckrc" "true false false true" tools/shellcheckrc
expect "package.json" "false false true false" package.json
expect "npmrc" "false false true false" .npmrc
expect "gitattributes" "$A" .gitattributes
expect "nested gitattributes" "$A" jamf/.gitattributes

# A mixed change is the union, and a path outside lint.yml with a similar name
# does not select everything.
expect "mixed" "true true true true" a.sh b.zsh c.md
expect "other lint.yml" "false false false false" other/.github/workflows/lint.yml

printf '%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]
