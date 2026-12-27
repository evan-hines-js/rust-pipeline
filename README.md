# The Rust pipeline

A reusable GitHub Actions workflow that builds, checks, scans, signs and deploys a Rust product on Brokkr, a self-hosted CI server that runs GitHub Actions workflows.

| Job | What it does |
| --- | --- |
| `workflows` | zizmor over your workflows, under one policy |
| `deny` | cargo-deny with your `.github/deny.toml` |
| `check` | Your Dockerfile's `check` stage, or each stage you list in `check-targets`, side by side and named by its stage. What a stage writes to `/report` is kept as the artifact `report-<stage>`, also when it fails |
| `console` | Your browser tests, if you name a script |
| `scan` | Trivy over the source. A critical advisory stops the build |
| `image` | Builds the image, scans it, pushes it by digest, and signs its SLSA provenance |
| `deploy` | Waits for a reviewer, verifies the provenance, and records the image in a deployment repository, with your chart if you name one |

A pull request stops after the image is built and scanned.

## Use it

1. Publish it to your action source, as the repository `PIPELINES/rust`:

   ```sh
   python3 -B rust_pipeline.py write /tmp/rust-pipeline
   git -C /tmp/rust-pipeline push --tags https://git.example.com/scm/pipelines/rust.git main
   ```

   Each version is a commit named by its content, so the same source always gives the same commit. The workflow's actions refer to `PIPELINES/rust`; the repository needs that name.
2. Call it, pinned to the reference `python3 -B rust_pipeline.py pin` prints:

   ```yaml
   jobs:
     build:
       permissions:
         contents: read
         id-token: write
         attestations: write
       uses: PIPELINES/rust/.github/workflows/rust.yml@<commit>
       with:
         dockerfile: Dockerfile
         image: team/product
         workflow: .github/workflows/release.yml
   ```

`.github/workflows/rust.yml` describes every input.

### Deploy your chart with your image

If your Helm chart lives beside your code, name its directory in `chart`. A deploy then puts that directory, as it was in the commit you built, at the same path in the deployment repository. The chart and the image land in one commit. Files you deleted from the chart are deleted there too.

Keep `DEPLOYMENT_FILE`, which names the image, outside that directory.

## What it needs

- Runners labelled `brokkr-build`, with rootless Buildah. The `console` job runs on `browser`.
- The variables `REGISTRY`, `BROKKR_ORIGIN` and `BROKKR_ORG`. To deploy, also `DEPLOYMENT_REPOSITORY` and `DEPLOYMENT_FILE`, with the secret `DEPLOYMENT_TOKEN`.
- To roll a Deployment, `KUBE_SERVER`, `KUBE_CA` and `KUBE_NAMESPACE`, with the secret `KUBE_TOKEN`.
- Your action source must also hold the actions the pipeline uses, such as `actions/checkout` and `sigstore/cosign-installer`.

## The scripts

`scripts/` holds what the actions run. `rust_pipeline.py` copies each script beside its action when it publishes.

| Script | What it does |
| --- | --- |
| `predicate.py` | Writes the SLSA provenance predicate from the job's ID token |
| `sigstore.py` | Signs an image, and verifies an image's or a file's provenance |
| `attach.sh` | Attaches a Sigstore bundle to an image in its registry |
| `deploy.sh` | Sets the image in one file of the deployment repository, and replaces your chart there with the one you built |

You can run `sigstore.py verify` on its own to check an image before you deploy it.

## Tests

```sh
make test
```

They need Python 3.9 or newer and git, and no network.
