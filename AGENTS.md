# fasthands

Single-binary Go CLI, stdlib only. Scaffolded by `cli new`, and `cli check .` is the
gate that keeps it on the canonical layout.

## Rules
- No third-party dependencies. `cli/go.mod` must stay free of `require`. Stdlib `flag`
  plus a switch on `os.Args` is the whole command layer, and it is enough.
- Every command takes `--json`. Human output is never the integration protocol.

- Run `cli check .` before committing. Fix what it reports rather than editing the rule.

## Gates

    cd cli && gofmt -l . && go vet ./... && go build ./... && go test ./... -count=1
