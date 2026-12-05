#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Validates the "## Security review" section of a PR description,
# including its documentation item.
# Usage: PR_BODY="..." scripts/check-security-review.sh
set -euo pipefail

# Normalise line endings and strip HTML comments (template hints).
body="$(printf '%s' "${PR_BODY:-}" | tr -d '\r' | perl -0pe 's/<!--.*?-->//gs')"
section="$(printf '%s\n' "$body" | awk '/^## Security review/{f=1;next} /^---$/{f=0} /^## /{if(f)f=0} f')"

fail() { echo "::error::$1"; exit 1; }

[ -n "$section" ] || fail "PR description is missing the '## Security review' section from the template."

boundaries="$(printf '%s\n' "$section" | sed -n 's/^\*\*Boundaries touched:\*\*[[:space:]]*//p' | head -1)"
if ! printf '%s' "$boundaries" | grep -Eq '(^|[^A-Za-z0-9])B[1-9][0-9]*([^0-9]|$)' &&
   ! printf '%s' "$boundaries" | grep -Eiq '^none:[[:space:]]*[^[:space:]]+'; then
  fail "Fill in '**Boundaries touched:**' with boundary IDs (e.g. B1, B4) or 'none: <justification>'."
fi

checked="$(printf '%s\n' "$section" | grep -Eci '^- \[x\]' || true)"
unchecked="$(printf '%s\n' "$section" | grep -Ec '^- \[ \]' || true)"
if [ "$checked" -eq 0 ] || [ "$unchecked" -ne 0 ]; then
  fail "Security review checklist incomplete ($checked checked, $unchecked unchecked). Check every item; explain N/A items in the notes."
fi

# The documentation rule (AGENTS.md, "Every change must"): its item must be
# there and checked, not deleted from the template. No `grep -q`: it would
# stop reading early, and printf's SIGPIPE would fail the pipeline.
if ! printf '%s\n' "$section" | grep -Ei '^- \[x\] .*all the documentation this change affects' >/dev/null; then
  fail "Check the documentation item ('I updated all the documentation this change affects ...'). Update every doc the change affects; if none, say why in the notes."
fi

echo "Security review section complete: boundaries [$boundaries], $checked items checked."
