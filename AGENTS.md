# cauthy-sdk-spec

<!-- harness: start 9af52a9631a3. Written by `harness sync`; do not edit inside. -->
**Checks of this project**
- `cd conformance && go vet ./... && go test ./... && cmp ../protocol/routes.yaml internal/routes/routes.yaml && t=$(mktemp -d) && go run ./cmd/gen-openapi ../protocol/routes.yaml "$t/auth-bff.yaml" && diff -u ../openapi/auth-bff.yaml "$t/auth-bff.yaml" && go run ./cmd/gen-apitypes ../openapi/cauthy.yaml "$t/types.gen.go" && diff -u ../go/cauthyapi/types.gen.go "$t/types.gen.go"` (conformance)
- `cd go && go vet ./... && go test ./... && test ! -f go.sum` (go)
- `cd packages/spec && npm ci --no-audit --no-fund && t=$(mktemp -d) && npx openapi-typescript ../../openapi/cauthy.yaml -o "$t/cauthy.d.ts" && npx openapi-typescript ../../openapi/auth-bff.yaml -o "$t/auth-bff.d.ts" && diff -u cauthy.d.ts "$t/cauthy.d.ts" && diff -u auth-bff.d.ts "$t/auth-bff.d.ts" && npm run typecheck && npx --yes @redocly/cli@2.71.0 lint --config ../../openapi/redocly.yaml ../../openapi/cauthy.yaml` (spec)
<!-- harness: end -->
