# The Rust pipeline

Reusable GitHub Actions workflows that build and look after your projects, for [Brokkr](https://github.com/evan-hines-js/brokkr), a self-hosted CI server.

| Workflow | What it does |
| --- | --- |
| [`rust.yml`](#build-test-and-ship) | Tests, scans, signs and deploys a Rust project |
| [`update-watch.yml`](#daily-dependency-updates) | Opens one tested pull request a day with your dependency updates, for Cargo, Maven, npm and pip |
| [`code-review.yml`](#ai-code-review) | Reviews each pull request with your AI provider |
| [`explain-failure.yml`](#failure-explanations) | Comments on a pull request whose run failed, with the likely cause and a fix |

## Use it

Call a workflow from yours, pinned to a commit of this repository, as the examples below do. If your Brokkr loads actions from a mirror rather than github.com, mirror this repository there too. The commit stays the same.

## Build, test and ship

| Job | What it does |
| --- | --- |
| `workflows` | Checks your workflows for security problems with zizmor |
| `deny` | Checks your dependencies with cargo-deny, using your `.github/deny.toml` |
| `check` | Runs your tests: the `check` stage of your Dockerfile, or each stage you list in `check-targets`, in parallel. Anything a stage writes to `/report` is saved as an artifact, even if it fails |
| `console` | Runs your browser tests, if you have any |
| `scan` | Scans your source with Trivy. A critical vulnerability fails the build |
| `image` | Builds, scans and pushes your container image, then signs it with SLSA provenance |
| `deploy` | Waits for approval, verifies the signature, then updates the image in your deployment repository, along with your Helm chart if you want |

Pull requests stop after the image is built and scanned. Nothing is pushed or deployed.

Call it from your workflow:

```yaml
jobs:
  build:
    permissions:
      contents: read
      id-token: write
      attestations: write
    uses: evan-hines-js/rust-pipeline/.github/workflows/rust.yml@<commit>
    with:
      dockerfile: Dockerfile
      image: team/product
      workflow: .github/workflows/release.yml
```

See `.github/workflows/rust.yml` for all the inputs.

### Deploying a Helm chart

If your Helm chart lives in the same repository as your code, set `chart` to its directory. Each deploy copies that directory to the same path in your deployment repository, in the same commit as the new image. Files you've deleted from the chart are deleted there too.

`DEPLOYMENT_FILE`, the file that names the image, has to be outside the chart's directory.

### What it needs

- Runners labeled `brokkr-build`, with rootless Buildah. Browser tests run on runners labeled `browser`.
- The variables `REGISTRY`, `BROKKR_ORIGIN` and `BROKKR_ORG`.
- If your Brokkr reads this pipeline from a mirror with another name: the variable `PIPELINE_REPOSITORY`, set for the organization, with that name. On Bitbucket it is `EVAN_HINES_JS/rust-pipeline`. Deploys check that this pipeline signed the image, and the signature carries that name.
- To deploy: the variables `DEPLOYMENT_REPOSITORY` and `DEPLOYMENT_FILE`, and the secret `DEPLOYMENT_TOKEN`.
- To update a running Kubernetes Deployment directly (`rollout`): the variables `KUBE_SERVER`, `KUBE_CA` and `KUBE_NAMESPACE`, and the secret `KUBE_TOKEN`.
- The third-party actions the pipeline uses, such as `actions/checkout` and `sigstore/cosign-installer`, available from the same Git server.

## Daily dependency updates

Once a day, the update watch compares your dependencies with [OSV](https://osv.dev)'s advisories and with newer releases, and opens one pull request that brings everything up to date:

- **What you depend on** moves to its newest release, major versions included, once it has been out for three days. A bad release is mostly found out by then. A fix for a known vulnerability doesn't wait.
- **What that pulls in** follows, as far as your dependencies allow.
- **Your Rust toolchain and Git submodules** move to their newest release too.
- **Your Dockerfiles** get the newest base images, and the newest releases of the tools they download. See [below](#dockerfiles).

Every lockfile in the repository is covered. Scripts make the changes. Your AI provider is asked only when your tests then fail, or a new version needs your code or its features changed, and it reviews the result. When there is nothing to update, no AI runs.

Each pull request has passed your own tests. A test that fails in the sandbox without the update too is named in the pull request, and neither blocks it nor is changed. Any other failure, and none is opened. While one is open for the same updates, it is left alone. Newer updates replace what it holds, unless you have committed to its branch: then it is yours, and they wait until you merge or close it.

```yaml
name: Update watch
on:
  schedule:
    - cron: "17 5 * * *"
  workflow_dispatch: {}
permissions:
  contents: read
jobs:
  update:
    permissions:
      actions: read
      contents: read
      security-events: write
      pull-requests: write
    uses: evan-hines-js/rust-pipeline/.github/workflows/update-watch.yml@<commit>
    secrets:
      AI_API_KEY: ${{ secrets.AI_API_KEY }}
      WATCH_READ_TOKEN: ${{ secrets.WATCH_READ_TOKEN }}
      WATCH_WRITE_TOKEN: ${{ secrets.WATCH_WRITE_TOKEN }}
```

Its inputs, all optional:

| Input | Value |
| --- | --- |
| `untested` | Packages of a Cargo workspace to leave out of the tests, such as `'["needs-root"]'`. The pull request names them |
| `held` | Dependencies to keep below a release for now, and why. Every report and pull request lists them |
| `vendored` | The script that moves crates you carry with your own changes, and the folders it writes. See below |
| `generated` | The script that writes files from your code, such as Kubernetes resource definitions, and what it writes: `'{"run": "scripts/generate", "writes": ["deploy/crds"]}'`. It is run after every change, without network access |
| `checks` | Scripts of your own that must pass too, such as `'["scripts/check-driver"]'`. Each runs from the repository's root, without network access; crates of every lockfile are already downloaded |
| `vet` | If you use [cargo-vet](https://mozilla.github.io/cargo-vet/), its version, such as `'0.10.5'`. Each update then exempts the new versions no audit covers, and the pull request names them. Your `cargo vet` check no longer stops an unaudited version in an update; it records it. Leave this out to audit or exempt them yourself |
| `maven-repository` | Your mirror of Maven Central |
| `kind` | `mirrors` for a repository that runs Brokkr's [mirror sync](https://github.com/evan-hines-js/brokkr/tree/main/examples/mirrors). It then patches each mirror whose entry in `mirrors.json` has `watch`, for advisories only |
| `trees` | Pinned source trees your build reads beside the repository. `watch.py` describes the format |
| `findings`, `checked` | What your own checks found, for the update to repair |

For example, to keep one dependency back:

```yaml
    with:
      held: '{"reqwest": {"below": "0.13.0", "why": "our proxy needs the old TLS setup"}}'
```

If you carry changed copies of published crates under `[patch.crates-io]`, name your script that brings those changes onto a new release:

```yaml
    with:
      vendored: '{"run": "scripts/update-vendor.py", "writes": ["patches", "vendor"]}'
```

It is run as `scripts/update-vendor.py CRATE=VERSION...`, with the published crates already in Cargo's download cache. Where a change no longer fits, it leaves conflict markers, prints which files hold them and exits with an error. Your AI provider resolves those, and the script is run again to finish. A change is never left out to get there.

### Dockerfiles

Every `Dockerfile` and `Containerfile` in the repository is read:

- **Base images** move to the newest tag of the same form: `golang:1.26.9-bookworm` to `golang:1.27.5-bookworm`. They never go past what the publisher calls `latest`, so you don't get a preview. A pinned digest is refreshed too.
- **Tools** from a GitHub release or a `git clone --branch` move to the newest tag, once it is three days old. If you pin a checksum or a commit, it moves too, but only when your current one matches the current download.

For a download from anywhere else, name the Git repository that tags its releases:

```dockerfile
# releases: https://gitlab.torproject.org/tpo/core/tor
ARG TOR_VERSION=0.4.9.17
```

The images themselves are not built here, so let your own checks on the pull request build them. Anything that can't be moved safely is named in the report and left as it is. That includes a new Debian release, which changes the packages you install. To stay on an older image on purpose, use `held`.

Set these for the repository:

| Name | Kind | Value |
| --- | --- | --- |
| `WATCH_POOL` | variable | The runner label for the jobs that hold a repository token. Where it isn't set, nothing runs |
| `AGENT_POOL` | variable | The runner label of your sandbox pool, where the project's code runs |
| `WATCH_ORG` | variable | Your organization's name on Brokkr |
| `BROKKR_ORIGIN` | variable | Brokkr's address |
| `REPOSITORY_HOST_URL` | variable | Your Git host: `https://github.com`, your Gitea's address, or your Bitbucket's with `/scm` at the end |
| `REPOSITORY_HOST_PUBLIC` | variable | Your Git host's address in a browser, where it differs |
| `AI_BASE_URL`, `AI_MODEL` | variables | Your AI provider's OpenAI-compatible endpoint, and the model |
| `WATCH_MERGE` | variable | `true` to let simple updates merge by themselves, on GitHub and Gitea. See below |
| `WATCH_QUIET` | variable | Workday hours in which nothing is pushed, proposed or merged, such as `09:00-17:00 Europe/Oslo` |
| `AI_API_KEY` | secret | The provider's key |
| `WATCH_READ_TOKEN` | secret | For GitHub, Gitea or a mirror sync: a token that can read the repositories |

Then create the environment `automation`, limited to the default branch, with the secret `WATCH_WRITE_TOKEN`: a token that can push a branch and open a pull request, and on GitHub or Gitea write commit statuses, so the pull request shows the tests it passed.

On Gitea and Bitbucket, make that token with another account than the one Brokkr is connected with. Brokkr starts no workflow for a pull request its own account made, so your own checks wouldn't run.

| Job | Runs the project's code | Holds |
| --- | --- | --- |
| `scan` | No | The token that reads |
| `patch` | Yes, in a sandbox | The AI provider's key |
| `verify` | Yes, in a sandbox | Nothing |
| `review` | No | The AI provider's key |
| `publish` | No | The token that pushes |
| `merge` | No | The token that pushes |

### Updates that merge by themselves

With `WATCH_MERGE` set to `true`, a pull request on GitHub or Gitea is merged without you when all of this is true:

- Only versions changed: manifests, lock files, the Rust toolchain and, with `vet`, `cargo vet`'s exemptions. No code, `Dockerfile` or submodule.
- No test failed in the sandbox, not even one that fails without the update too.
- The AI review had no comment.
- Every release it brings in has been out for three days, by its registry's own date. A fix that can't wait is therefore yours to merge, and so is any Maven update, as Maven's registry gives no date.
- Your default branch didn't move while the update was tested.
- Every check on the pull request passed.

Anything else waits for you, and the run says why. It merges only the commit it tested, so if you push to the pull request, it's yours to merge. If you have no checks of your own, the tests in the sandbox are the only ones.

In the sandbox pool's policy, allow each package tool to reach its registry, and `opencode` to reach your AI provider. Every run leaves the artifact `dependency-check`, with what it found.

## AI code review

One summary comment on each pull request, and a comment on each line the review has something to say about. It posts to Bitbucket.

```yaml
name: Code review
on:
  pull_request:
    types: [opened, synchronize]
permissions:
  contents: read
jobs:
  review:
    uses: evan-hines-js/rust-pipeline/.github/workflows/code-review.yml@<commit>
    secrets:
      AI_API_KEY: ${{ secrets.AI_API_KEY }}
```

It needs `AGENT_POOL`, `REPOSITORY_HOST_URL` and the `AI_` settings above. The step that runs the model holds its key and no repository token. The step that posts holds the job's token and no key.

## Failure explanations

When a pull request's run fails, this reads the end of each failed job's log, asks your AI provider what went wrong, and posts one comment. A later failure updates that comment. It never fails the run that calls it.

Add it as the last job of a workflow, after every other job:

```yaml
  explain:
    needs: [build, test]
    if: failure() && github.event_name == 'pull_request'
    permissions:
      actions: read
      contents: read
    uses: evan-hines-js/rust-pipeline/.github/workflows/explain-failure.yml@<commit>
    secrets:
      AI_API_KEY: ${{ secrets.AI_API_KEY }}
```

It needs the same settings as the code review. The failed jobs' names, their failed steps, and at most 300 lines of each log go to the provider. Tokens and passwords are masked first.

## Scripts

The workflows run the actions of a commit they name. After you commit a change to an action, run `python3 -B rust_pipeline.py pin`, commit that too, and push both together.

| Script | What it does |
| --- | --- |
| `predicate.py` | Writes the SLSA provenance from the job's ID token |
| `sigstore.py` | Signs images, and verifies the provenance of images and files |
| `attach.sh` | Attaches a signature bundle to an image in the registry |
| `deploy.sh` | Updates the image, and your chart, in the deployment repository |

You can also run `sigstore.py verify` yourself to check an image before you deploy it.

## Development

You need Python 3.9 or later and Git. The tests don't need a network connection.

```sh
make test
```

## License

[Apache 2.0](LICENSE)
