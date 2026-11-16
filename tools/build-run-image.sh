#!/usr/bin/env bash
# Build the public slim RUN image (runtime/Dockerfile.run) from `git archive HEAD` and print its digest
# and a content manifest.
#
#   tools/build-run-image.sh [TAG]          build only (default TAG: the git short sha)
#   PUSH=1 tools/build-run-image.sh [TAG]   also push to $RUN_IMAGE_REPO and print the registry digest
#
# Reproducibility (review F6): SOURCE_DATE_EPOCH = the commit time, layer timestamps rewritten to it
# (BuildKit >= 0.13 `rewrite-timestamp`), no .pyc at build. Two builds of the same commit SHOULD give the
# same image id, but that has not been demonstrated yet. What a third party can always compare is the
# CONTENT manifest printed below (installed packages = the hash-locked wheels, dataset SHA256SUMS, runner
# and contract sha256): "same content" is the claim, "same digest" only once shown.
#
# Publishing is an owner step, not automatic: push to ghcr.io/thebotclub/archlab-run (a public package),
# then set ARCHLAB_RUN_IMAGE=<repo>@sha256:<digest> in the core deployment. New CPU projects then check and
# run in that image and Seal-2 names its digest; projects sealed earlier keep the image their Seal-2 names.
# Needs a local docker with buildx (linux/amd64). No credentials are read by this script.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=${RUN_IMAGE_REPO:-ghcr.io/thebotclub/archlab-run}
TAG=${1:-$(git rev-parse --short=12 HEAD)}
[ -z "$(git status --porcelain -- runtime)" ] || { echo "refusing: uncommitted changes under runtime/" >&2; exit 3; }
SDE=$(git log -1 --format=%ct HEAD)
# the build context is exactly the committed runtime/ directory, streamed as a tar (no temp dir)
git archive --format=tar --mtime="@$SDE" HEAD:runtime \
  | docker buildx build --platform linux/amd64 --provenance=false --sbom=false \
      --build-arg SOURCE_DATE_EPOCH="$SDE" \
      --output "type=docker,name=$REPO:$TAG,rewrite-timestamp=true" \
      -f Dockerfile.run -
echo "local image id: $(docker image inspect --format '{{.Id}}' "$REPO:$TAG")"
echo "== content manifest (compare this across rebuilds)"
docker run --rm --network none --entrypoint sh "$REPO:$TAG" -c \
  'python -m pip list --format=freeze --disable-pip-version-check; sha256sum /opt/archlab/runner.py /opt/archlab/CONTRACT.md; cat /opt/archlab/data/SHA256SUMS'
if [ "${PUSH:-0}" = "1" ]; then
  docker push "$REPO:$TAG"
  DIGEST=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$REPO:$TAG" | grep "^$REPO@sha256:" | head -1)
  [ -n "$DIGEST" ] || { echo "no registry digest after the push" >&2; exit 1; }
  echo "sealable image: $DIGEST"
  echo "next: set ARCHLAB_RUN_IMAGE=$DIGEST in the core deployment"
else
  echo "not pushed (PUSH=1 pushes); the sealable registry digest exists only after a push"
fi
