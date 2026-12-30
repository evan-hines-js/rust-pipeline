#!/bin/sh
# Run opencode on the AI provider: opencode.sh CONFIG [NAME=VALUE...] -- OPENCODE-ARGS...
# The provider is any OpenAI-compatible chat endpoint, AI_BASE_URL, serving
# AI_MODEL, with the key AI_API_KEY (provider.json, completed from them).
# opencode starts with a clean environment: the model's key, the sandbox's
# proxy and trust, the NAME=VALUE pairs given, and nothing else, so the
# job's repository token (in git's environment) and any other step's
# credential never reach the agent. The pool's sandbox policy should let only
# opencode reach the model. Its answer is on stdout; what it does, on stderr.
set -eu
config=$1
shift
home="${RUNNER_TEMP:-/tmp}/opencode-home"
mkdir -p "$home"
: "${AI_BASE_URL:?the AI provider's OpenAI-compatible endpoint (vars.AI_BASE_URL)}"
: "${AI_MODEL:?the AI provider's model (vars.AI_MODEL)}"
: "${AI_API_KEY:?the AI provider's key (secrets.AI_API_KEY)}"
python3 -I -c 'import json, sys
with open(sys.argv[1]) as provider, open(sys.argv[2]) as agent:
    config = json.load(provider)
    config["provider"]["ai"]["options"]["baseURL"] = sys.argv[3]
    config["provider"]["ai"]["models"] = {sys.argv[4]: {}}
    config["model"] = "ai/" + sys.argv[4]
    print(json.dumps({**config, **json.load(agent)}))' \
  "$(dirname "$0")/provider.json" "$config" "$AI_BASE_URL" "$AI_MODEL" > "$home/agent.json"
clean="PATH=/usr/local/bin:/usr/bin:/bin
HOME=$home"
while [ "$1" != "--" ]; do clean="$clean
$1"; shift; done
shift
for name in HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy \
            SSL_CERT_FILE SSL_CERT_DIR NODE_EXTRA_CA_CERTS CURL_CA_BUNDLE GIT_SSL_CAINFO REQUESTS_CA_BUNDLE; do
  eval "value=\${$name-}"
  if [ -n "$value" ]; then clean="$clean
$name=$value"; fi
done
# The extra pairs and proxy settings, one per line, as env's arguments.
IFS='
'
# shellcheck disable=SC2086
exec env -i $clean XDG_CONFIG_HOME="$home/.config" XDG_DATA_HOME="$home/.local/share" \
  XDG_CACHE_HOME="$home/.cache" XDG_STATE_HOME="$home/.local/state" \
  OPENCODE_CONFIG="$home/agent.json" OPENCODE_DISABLE_MODELS_FETCH=1 OPENCODE_DISABLE_AUTOUPDATE=1 \
  OPENCODE_DISABLE_LSP_DOWNLOAD=1 OPENCODE_DISABLE_DEFAULT_PLUGINS=1 \
  AI_API_KEY="$AI_API_KEY" opencode run "$@"
