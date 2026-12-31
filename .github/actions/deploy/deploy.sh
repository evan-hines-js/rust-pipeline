#!/usr/bin/env bash
# Deploy an image by recording it in the deployment repository: clone it,
# set the one line `image:` of one YAML file to it, at the
# indentation the file gives it, and, where the product keeps its chart beside
# its code, replace the chart there with the built commit's; commit both as
# one, push. What runs where is what that
# repository says; whatever applies it (Argo CD, or the pipeline's next step) never
# decides a version itself.
#
#   IMAGE                  the image, by digest
#   ENVIRONMENT            the protected environment that approved it
#   DEPLOYMENT_REPOSITORY  the deployment repository's HTTPS clone URL
#   DEPLOYMENT_FILE        the YAML file in it, such as production/app.yaml
#   DEPLOYMENT_TOKEN       a token that may push to it (Bitbucket: an HTTP
#                          access token with repository write)
#   CHART                  the chart's directory, the same path in the product's
#                          repository (checked out at GITHUB_WORKSPACE) and in
#                          the deployment repository; none when empty
#
# Another deploy may push first: the commit is made again on top of theirs,
# up to five times. What is already deployed makes no commit.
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
CHART="${CHART:-}"
refuse() { echo "$1" >&2; exit 1; }
case "/$CHART/" in
  //) ;;
  *//* | */./* | */../* | */.git/*) refuse "CHART must be a plain path inside the repository: $CHART" ;;
esac

work="$RUNNER_TEMP/deployment"
rm -rf "$work"
# The token travels in a header, never in the URL, so no log or remote config holds it.
git() { command git -c http.extraHeader="Authorization: Bearer $DEPLOYMENT_TOKEN" "$@"; }
git clone --quiet --depth 1 "$DEPLOYMENT_REPOSITORY" "$work"
if [ -n "$CHART" ]; then
  # As the built commit holds it: files alone, so nothing it names is
  # outside it.
  modes=$(git -C "$GITHUB_WORKSPACE" ls-tree -r "$GITHUB_SHA" -- "$CHART/" | cut -d ' ' -f 1 | sort -u)
  [ -n "$modes" ] || refuse "$CHART is not a directory of the commit built, $GITHUB_SHA"
  case "$modes" in *120000* | *160000*) refuse "$CHART holds something other than plain files" ;; esac
fi
cd "$work"
test -f "$DEPLOYMENT_FILE" || { echo "$DEPLOYMENT_FILE is not in the deployment repository" >&2; exit 1; }

# The chart, replaced whole: a file the product removed is removed here.
replace_chart() {
  part="$CHART"
  while [ "$part" != . ]; do
    [ ! -L "$part" ] || refuse "$part is a link in the deployment repository"
    part=$(dirname "$part")
  done
  case "$(cd "$(dirname "$DEPLOYMENT_FILE")" && pwd -P)/" in
    "$(pwd -P)/$CHART/"*) refuse "the chart $CHART would replace $DEPLOYMENT_FILE, which names the image" ;;
  esac
  rm -rf "./$CHART"
  mkdir -p "$(dirname "./$CHART")"
  cp -R "$GITHUB_WORKSPACE/$CHART" "./$CHART"
  # Also what the deployment repository ignores: the chart is the product's.
  git --literal-pathspecs add --all --force "./$CHART"
}

message="Deploy $value

Approved in environment ${ENVIRONMENT:?} for ${GITHUB_REPOSITORY:-} at ${GITHUB_SHA:-},
by run ${GITHUB_RUN_ID:-}."
for attempt in 1 2 3 4 5; do
  lines=$(grep -c "^ *$key:" "$DEPLOYMENT_FILE" || true)
  [ "$lines" = 1 ] || { echo "$DEPLOYMENT_FILE has $lines lines $key:, not one" >&2; exit 1; }
  sed -E "s|^( *)$key:.*|\\1$key: $value|" "$DEPLOYMENT_FILE" > "$RUNNER_TEMP/deployment-file"
  cat "$RUNNER_TEMP/deployment-file" > "$DEPLOYMENT_FILE"
  git --literal-pathspecs add "./$DEPLOYMENT_FILE"
  [ -z "$CHART" ] || replace_chart
  if git diff --cached --quiet; then
    echo "$DEPLOYMENT_FILE already deploys $value${CHART:+, with its chart $CHART}"
    exit 0
  fi
  git -c user.name="Rust pipeline" -c user.email="rust-pipeline@noreply.invalid" \
    commit --quiet --message "$message"
  if git push --quiet origin HEAD; then
    echo "Deployed: $DEPLOYMENT_FILE now names $value${CHART:+, with its chart $CHART} ($(git rev-parse --short HEAD))"
    exit 0
  fi
  echo "Someone else deployed first (attempt $attempt); making the change again on top of theirs"
  git fetch --quiet --depth 1 origin HEAD
  git reset --quiet --hard FETCH_HEAD
done
echo "Could not push to the deployment repository after 5 attempts" >&2
exit 1
