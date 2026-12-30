#!/bin/sh
# Review the pull request's diff with opencode on the AI provider: review.sh DIFF OUT [KNOWN].
# KNOWN is what is already proven of the change, for the reviewer to build on.
# With no AI provider configured (AI_BASE_URL, AI_API_KEY), it says so and
# writes nothing, and nothing is posted.
set -eu
diff=$1 out=$2 known=${3:-}
if [ -z "${AI_BASE_URL:-}" ] || [ -z "${AI_API_KEY:-}" ]; then
  echo "no AI provider configured: set the variables AI_BASE_URL and AI_MODEL and the secret AI_API_KEY"
  exit 0
fi
if [ ! -s "$diff" ]; then
  echo '{"summary": "The pull request changes nothing to review.", "comments": []}' > "$out"
  exit 0
fi
# The message comes first: --file takes every argument after it.
config_dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
sh "$config_dir/../agent/opencode.sh" "$config_dir/opencode.json" -- \
  "Review this pull request. The attached file is its diff against the base branch.${known:+ $known}" \
  --pure --agent reviewer --file "$diff" > "$out"
echo "review: $(wc -c < "$out") bytes"
