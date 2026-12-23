# Homebrew Distribution (`andreimerlescu/homebrew-tap`)

`fleet` (`v0.0.1`, Go standard library only with zero external Go module dependencies) is packaged as a Homebrew Cask via GoReleaser v2 (`homebrew_casks:` in `distribution/.goreleaser.yaml`) and published **exclusively** through a manual GitHub Actions `workflow_dispatch` run (`.github/workflows/release-homebrew.yml`).

## One-Time Repository Setup

1. Ensure the tap repository `https://github.com/andreimerlescu/homebrew-tap` exists with a `Casks/` directory on its `main` branch.
2. Create a fine-grained GitHub Personal Access Token scoped **only** to `andreimerlescu/homebrew-tap` with `Contents: Read and write` permission.
3. Store that token as the GitHub Actions repository secret `HOMEBREW_TAP_TOKEN` on `andreimerlescu/fleet`.

## Publishing a Release

1. Update `VERSION` (e.g., `v0.0.1`) and `CHANGELOG.md`, commit, and push.
2. Open **Actions → Release & Publish Homebrew Cask → Run workflow**.
3. Optionally test first with `dry_run: true` (runs GoReleaser in `--snapshot --clean` mode without pushing tags or modifying the tap).
4. Run with `dry_run: false` to verify tests/docrefs, tag `VERSION`, create the GitHub Release with SHA-256 checksums, and push `Casks/fleet.rb` to `andreimerlescu/homebrew-tap`.

## Installing via Homebrew

```bash
brew tap andreimerlescu/tap
brew install --cask fleet
fleet version
```
