# Contributing

## Branches

`main` always works. Nothing is committed to it directly; every change is a branch and a pull request.

| Branch | For |
|---|---|
| `feature/<name>` | something new, also documentation and releases |
| `fix/<name>` | a correction |

1. `git switch -c feature/my-change main`
2. Make the change and add a line under `## Unreleased` in [CHANGELOG.md](CHANGELOG.md) if users notice it. Add that heading if it is missing.
3. Run the checks:
   ```sh
   cargo fmt --all
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo test --workspace --all-features
   ```
4. Open a pull request to `main`. Merge it when CI passes on macOS, Linux and Windows.

## Releases

All crates have the same version.

1. Prepare the version on a branch and merge it like any other change:
   ```sh
   git switch -c feature/release-0.2.0 main
   scripts/prepare-release.sh 0.2.0
   ```
2. Tag the merged commit:
   ```sh
   git switch main && git pull
   git tag -a v0.2.0 -m "Cassia 0.2.0"
   git push origin v0.2.0
   ```
3. The [release workflow](.github/workflows/release.yml) checks that the tag fits the version and is on `main`, runs all tests, builds the programs and makes a **draft** release with the text from the changelog.
4. Publish the crates. This cannot be undone:
   ```sh
   cargo publish --workspace --dry-run
   cargo publish --workspace
   ```
5. Look at the draft on GitHub and publish it.

To try the builds without a release, start the workflow by hand on any branch.
