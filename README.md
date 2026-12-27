# The Rust pipeline

A reusable GitHub Actions workflow for Rust projects. It tests, scans, signs and deploys your project, and runs on [Brokkr](https://github.com/evan-hines-js/brokkr), a self-hosted CI server.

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

## Getting started

1. Publish the pipeline to the Git server Brokkr loads actions from. The repository has to be called `PIPELINES/rust`:

   ```sh
   python3 -B rust_pipeline.py write /tmp/rust-pipeline
   git -C /tmp/rust-pipeline push --tags https://git.example.com/scm/pipelines/rust.git main
   ```

   Publishing the same source always produces the same commit.
2. Call it from your workflow. `python3 -B rust_pipeline.py pin` prints the exact reference to use:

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

See `.github/workflows/rust.yml` for all the inputs.

### Deploying a Helm chart

If your Helm chart lives in the same repository as your code, set `chart` to its directory. Each deploy copies that directory to the same path in your deployment repository, in the same commit as the new image. Files you've deleted from the chart are deleted there too.

`DEPLOYMENT_FILE`, the file that names the image, has to be outside the chart's directory.

## Requirements

- Runners labeled `brokkr-build`, with rootless Buildah. Browser tests run on runners labeled `browser`.
- The variables `REGISTRY`, `BROKKR_ORIGIN` and `BROKKR_ORG`.
- To deploy: the variables `DEPLOYMENT_REPOSITORY` and `DEPLOYMENT_FILE`, and the secret `DEPLOYMENT_TOKEN`.
- To update a running Kubernetes Deployment directly (`rollout`): the variables `KUBE_SERVER`, `KUBE_CA` and `KUBE_NAMESPACE`, and the secret `KUBE_TOKEN`.
- The third-party actions the pipeline uses, such as `actions/checkout` and `sigstore/cosign-installer`, available from the same Git server.

## Scripts

The actions run the scripts in `scripts/`. Publishing copies each one next to the action that uses it.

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
