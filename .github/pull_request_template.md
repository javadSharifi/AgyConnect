## Description

Please include a summary of the changes and the related issue (if any).

Fixes #

## Type of Change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Breaking change (fix or feature that would cause existing functionality to change)
- [ ] Documentation / translation update

## Testing

Describe the tests you ran to verify your changes:

```bash
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build ./cmd/agyconnect
```

- [ ] Tested on macOS
- [ ] Tested on Windows
- [ ] Tested on Linux

## Checklist

- [ ] I have read [INVARIANTS.md](INVARIANTS.md) and preserved all engineering invariants
- [ ] I have added or updated Go unit tests for my changes where applicable
- [ ] I have updated relevant documentation (`README.md`, `README.*.md`, `docs/`) if needed
- [ ] I have verified no personal configs, tokens, or local logs (`proxy.log`, `agy-kit.log`, `healthy_configs.txt`) are included
