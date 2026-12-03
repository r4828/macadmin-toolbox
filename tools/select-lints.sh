#!/bin/bash
# SPDX-FileCopyrightText: 2026 Robert Flanagan and macadmin-toolbox contributors
# SPDX-License-Identifier: MIT
#
# Name:      select-lints.sh
# Purpose:   Decide which content lints a change needs, from the paths it
#            touches. Reads NUL-delimited paths on stdin and prints one
#            `<job>=true|false` line per lint job.
# Context:   Called by the `changes` job in .github/workflows/lint.yml with the
#            pull request's changed paths (both sides of every rename). Tested
#            by tools/test-select-lints.sh.
# Tested on: bash 3.2 (macOS), bash 5 (Ubuntu CI runners)
#
# Every rule errs toward running a lint. A job is skipped only when no changed
# path can be one of its inputs: a file it checks, its checker or its config.
# No input at all (an empty diff, or a diff that could not be read) runs every
# job, so an error in the caller cannot turn into a skipped lint.
#
# Workflow files are deliberately not an input to the content lints: CodeQL and
# the security scan cover them. The two exceptions are lint.yml itself and this
# script, because a change to either changes how every lint runs.

set -uo pipefail

shellcheck=false
zsh=false
markdown=false
license=false
seen=0

while IFS= read -r -d '' path; do
  [ -n "$path" ] || continue
  seen=1
  base="${path##*/}"

  case "$path" in
    .github/workflows/lint.yml|tools/select-lints.sh)
      shellcheck=true; zsh=true; markdown=true; license=true
      continue ;;
  esac

  # .gitattributes can rewrite any file on checkout (eol, encoding), so a
  # change to it may break a checker or a checked file.
  case "$base" in
    .gitattributes)
      shellcheck=true; zsh=true; markdown=true; license=true
      continue ;;
  esac

  case "$base" in
    *.sh|*.bash) shellcheck=true; license=true ;;
    *.zsh) zsh=true; license=true ;;
    *.md) markdown=true; license=true ;;
    *.py|*.rb|*.pl) license=true ;;
    .shellcheckrc|shellcheckrc) shellcheck=true ;;
    # markdownlint-cli2 reads its config from these, and npx reads .npmrc
    # when it installs the pinned CLI.
    .markdownlint*|package.json|.npmrc) markdown=true ;;
  esac

  # The license check also reads extensionless files that open with a shebang.
  # A deleted or renamed-away file cannot be opened to look, so any
  # extensionless name counts.
  case "$base" in
    *.*) ;;
    *) license=true ;;
  esac

  [ "$path" = tools/check-license-headers.sh ] && license=true
done

if [ "$seen" -eq 0 ]; then
  shellcheck=true; zsh=true; markdown=true; license=true
fi

printf 'shellcheck=%s\nzsh=%s\nmarkdown=%s\nlicense=%s\n' \
  "$shellcheck" "$zsh" "$markdown" "$license"
