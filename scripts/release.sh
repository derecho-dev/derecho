#!/usr/bin/env bash
# Cut a Derecho release from dev -> main -> v<version> tag on Gitea (origin).
# Usage:
#   ./scripts/release.sh 0.9.4
#   ./scripts/release.sh 0.9.4 --dry-run
set -euo pipefail

DRY_RUN=0
VERSION=""
for arg in "$@"; do
  case "$arg" in
    --dry-run|-n) DRY_RUN=1 ;;
    -h|--help)
      sed -n '2,6p' "$0"
      exit 0
      ;;
    *)
      if [ -n "$VERSION" ]; then
        echo "error: unexpected argument: $arg" >&2
        exit 2
      fi
      VERSION="${arg#v}"
      ;;
  esac
done

if [ -z "$VERSION" ]; then
  echo "usage: $0 <version> [--dry-run]" >&2
  exit 2
fi

if ! printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  echo "error: invalid semver version: $VERSION" >&2
  exit 1
fi

TAG="v${VERSION}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

BRANCH="$(git symbolic-ref --short HEAD 2>/dev/null || true)"
if [ "$BRANCH" != "dev" ]; then
  echo "error: must run from the dev branch (currently on '${BRANCH:-detached}')" >&2
  exit 1
fi

if [ -n "$(git status --porcelain)" ]; then
  echo "error: working tree is not clean; commit or stash changes first" >&2
  exit 1
fi

if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null; then
  echo "error: tag ${TAG} already exists" >&2
  exit 1
fi

if ! git merge-base --is-ancestor main dev; then
  echo "error: main is not an ancestor of dev; sync dev with main before releasing" >&2
  exit 1
fi

CUR_VER="$(awk '/^\[workspace\.package\]/{f=1;next} /^\[/{f=0} f && /^version[[:space:]]*=/{gsub(/["[:space:]]/, "", $3); print $3; exit}' Cargo.toml)"
echo "Preparing release: ${CUR_VER} -> ${VERSION} (tag ${TAG})"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] Running local checks without modifying files or git refs..."
  cargo fmt --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  echo "[dry-run] Would bump Cargo.toml (${CUR_VER} -> ${VERSION}), refresh Cargo.lock, commit on dev, ff-merge main, tag ${TAG}, and push dev + main + ${TAG} to origin."
  exit 0
fi

# Bump [workspace.package] version in Cargo.toml
python3 - "$VERSION" <<'PY'
import re, sys
new_ver = sys.argv[1]
path = "Cargo.toml"
text = open(path, encoding="utf-8").read()
out, n = re.subn(
    r'(?ms)(^\[workspace\.package\][^\[]*?^version\s*=\s*")([^"]+)(")',
    rf'\g<1>{new_ver}\g<3>',
    text,
    count=1,
)
if n != 1:
    raise SystemExit("error: failed to locate [workspace.package] version in Cargo.toml")
open(path, "w", encoding="utf-8").write(out)
PY

# Refresh Cargo.lock for workspace crates without network calls
cargo update --workspace --offline

echo "=== Running local release checks ==="
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

git add Cargo.toml Cargo.lock
git commit -m "Release ${TAG}"

git checkout main
git merge --ff-only dev
git tag -a "${TAG}" -m "Release ${TAG}"

echo "=== Pushing dev, main, and ${TAG} to origin (git.nrsil.io) ==="
git push origin dev main "${TAG}"
git checkout dev

echo ""
echo "Release ${TAG} pushed to Gitea (origin)."
echo "  Gitea Actions: https://git.nrsil.io/kyle/derecho/actions"
echo "  GitHub Mirror: https://github.com/derecho-dev/derecho/releases/tag/${TAG}"
echo "  R2 Manifest:   https://dl.derecho.dev/manifest.json"
