#!/usr/bin/env sh
set -eu

OUT_FILE="${1:-sbom.cyclonedx.json}"
docker run --rm -v "$PWD:/app" -v ir_node_modules:/app/node_modules -w /app node:24-alpine \
  npm sbom --sbom-format cyclonedx > "$OUT_FILE"
echo "Generated CycloneDX SBOM at $OUT_FILE"
