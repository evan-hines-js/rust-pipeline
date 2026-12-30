#!/bin/sh
# Ask opencode on the AI provider to explain the failed logs: ask.sh DIR.
# Reads DIR/failures.md (explain.py read), writes DIR/explanation.md. The
# agent starts through opencode.sh, the one way the review runs it too: a clean
# environment holding the model's key and nothing else. If the model gives
# no answer (unreachable, refused, timed out), it says why and writes
# nothing, so nothing is posted; the step never fails.
set -u
dir=$1
if [ ! -s "$dir/failures.md" ]; then
  echo "no failed logs to explain"
  exit 0
fi
if [ -z "${AI_BASE_URL:-}" ] || [ -z "${AI_API_KEY:-}" ]; then
  echo "no AI provider configured: set the variables AI_BASE_URL and AI_MODEL and the secret AI_API_KEY"
  exit 0
fi
# The model asked, for the job's ai_model output.
printf '%s\n' "${AI_MODEL:-}" > "$dir/model"
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
# The message comes first: --file takes every argument after it.
if timeout 300 sh "$here/../agent/opencode.sh" "$here/agent.json" -- \
     "Explain why this CI run failed. The attached file holds each failed job's log, around its failure." \
     --pure --agent explainer --file "$dir/failures.md" > "$dir/answer.out" 2> "$dir/agent.err"; then
  mv "$dir/answer.out" "$dir/explanation.md"
  echo "explanation: $(wc -c < "$dir/explanation.md") bytes"
else
  status=$?
  rm -f "$dir/answer.out"
  echo "::warning::failure explanation: the model gave no answer (exit $status); nothing is posted"
  # Why, as opencode said it, redacted.
  tail -n 5 "$dir/agent.err" | python3 -I "$here/explain.py" redact | sed 's/^/  /'
fi
exit 0
