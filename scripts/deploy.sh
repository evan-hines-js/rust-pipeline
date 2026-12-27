#!/usr/bin/env bash
# Deploy an image by recording it in the deployment repository: clone it,
# set the one line `image:` of one YAML file to it, at the
# indentation the file gives it, commit, push. What runs where is what that
# repository says; whatever applies it (Argo CD, or the pipeline's next step) never
# decides a version itself.
#
#   IMAGE                  the image, by digest
#   ENVIRONMENT            the protected environment that approved it
#   DEPLOYMENT_REPOSITORY  the deployment repository's HTTPS clone URL
#   DEPLOYMENT_FILE        the YAML file in it, such as production/app.yaml
#   DEPLOYMENT_TOKEN       a token that may push to it (Bitbucket: an HTTP
#                          access token with repository write)
#
# Another deploy may push first: the commit is made again on top of theirs,
# up to five times. A file that already names the artifact changes nothing.
set -euo pipefail
# git presents this script's own token, not the job's: a job's checkout may
# hand git a header for the checked-out repository through GIT_CONFIG_*
# (Brokkr does, for Bitbucket), and a header scoped to that repository's URL
# outranks -c http.extraHeader, even where this script pushes to it.
unset GIT_CONFIG_COUNT
: "${IMAGE:?}" "${DEPLOYMENT_REPOSITORY:?}" "${DEPLOYMENT_FILE:?}" "${DEPLOYMENT_TOKEN:?}" "${ENVIRONMENT:?}"
case "$IMAGE" in *@sha256:*) ;; *) echo "IMAGE must name a digest: $IMAGE" >&2; exit 1 ;; esac
key=image
value="$IMAGE"

work="$RUNNER_TEMP/deployment"
rm -rf "$work"
# The token travels in a header, never in the URL, so no log or remote config holds it.
git() { command git -c http.extraHeader="Authorization: Bearer $DEPLOYMENT_TOKEN" "$@"; }
git clone --quiet --depth 1 "$DEPLOYMENT_REPOSITORY" "$work"
cd "$work"
test -f "$DEPLOYMENT_FILE" || { echo "$DEPLOYMENT_FILE is not in the deployment repository" >&2; exit 1; }

message="Deploy $value

Approved in environment ${ENVIRONMENT:?} for ${GITHUB_REPOSITORY:-} at ${GITHUB_SHA:-},
by run ${GITHUB_RUN_ID:-}."
for attempt in 1 2 3 4 5; do
  lines=$(grep -c "^ *$key:" "$DEPLOYMENT_FILE" || true)
  [ "$lines" = 1 ] || { echo "$DEPLOYMENT_FILE has $lines lines $key:, not one" >&2; exit 1; }
  sed -i -E "s|^( *)$key:.*|\\1$key: $value|" "$DEPLOYMENT_FILE"
  if git diff --quiet; then
    echo "$DEPLOYMENT_FILE already deploys $value"
    exit 0
  fi
  git -c user.name="Rust pipeline" -c user.email="rust-pipeline@noreply.invalid" \
    commit --quiet --all --message "$message"
  if git push --quiet origin HEAD; then
    echo "Deployed: $DEPLOYMENT_FILE now names $value ($(git rev-parse --short HEAD))"
    exit 0
  fi
  echo "Someone else deployed first (attempt $attempt); making the change again on top of theirs"
  git fetch --quiet --depth 1 origin HEAD
  git reset --quiet --hard FETCH_HEAD
done
echo "Could not push to the deployment repository after 5 attempts" >&2
exit 1
