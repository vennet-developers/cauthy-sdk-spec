#!/bin/sh
# Every check of this repository, on this machine: what is pushed was checked
# here. The same ones are in .github/workflows/ci.yml, which is off unless the
# repository's variable CI_CHECKS is `on`.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "conformance"
cd "$root/conformance"
go vet ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
go test -race ./...
cmp ../protocol/routes.yaml internal/routes/routes.yaml
go run ./cmd/gen-openapi ../protocol/routes.yaml "$tmp/auth-bff.yaml"
diff -u ../openapi/auth-bff.yaml "$tmp/auth-bff.yaml"
go run ./cmd/gen-vectors ../vectors/keys "$tmp"
diff -u ../vectors/jwks.json "$tmp/jwks.json"
diff -u ../vectors/tokens.json "$tmp/tokens.json"
# It writes in the folder it reads: on a copy, so a stale file is told, not mended.
cp -R ../vectors "$tmp/vectors"
go run ./cmd/gen-key-vectors "$tmp/vectors"
diff -u ../vectors/cauthy-key.json "$tmp/vectors/cauthy-key.json"
go run ./cmd/gen-apitypes ../openapi/cauthy.yaml "$tmp/types.gen.go"
diff -u ../go/cauthyapi/types.gen.go "$tmp/types.gen.go"
test "$(grep -c '^  - { id:' ../protocol/routes.yaml)" = 75

echo "the Go types, with the standard library only"
cd "$root/go"
go vet ./...
# With the runner's Go: these types ask for an old one, and its own faults are not theirs.
GOTOOLCHAIN="go$(sed -n 's/^go //p' ../conformance/go.mod)" go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
go test ./...
test ! -f go.sum

echo "the vectors, with cauthy-auth 0.42.0 and WebCrypto"
cd "$root"
npm install --prefix "$tmp/sdk" --ignore-scripts --no-audit --no-fund cauthy-auth@0.42.0 jose@5.10.0
CAUTHY_AUTH_DIR="$tmp/sdk/node_modules/cauthy-auth" VECTORS_REPORT="$tmp/findings.json" \
  node --test vectors/verify.test.mjs
diff -u conformance/reports/cauthy-auth-0.42.0.vectors.json "$tmp/findings.json"
node --test vectors/cauthy-key.test.mjs

echo "the documents and the types of @cauthyhq/spec"
npx --yes @redocly/cli@2.71.0 lint --config openapi/redocly.yaml openapi/cauthy.yaml
cd "$root/packages/spec"
npm ci --no-audit --no-fund
npm audit --audit-level=high
npx openapi-typescript ../../openapi/cauthy.yaml -o "$tmp/cauthy.d.ts"
npx openapi-typescript ../../openapi/auth-bff.yaml -o "$tmp/auth-bff.d.ts"
diff -u cauthy.d.ts "$tmp/cauthy.d.ts"
diff -u auth-bff.d.ts "$tmp/auth-bff.d.ts"
npm run typecheck
