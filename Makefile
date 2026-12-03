.PHONY: test vet cross-vet fmt-check validate scan-examples check build hooks art art-cover

fmt-check:
	@test -z "$$(gofmt -l cmd internal)" || { echo "Run gofmt on: $$(gofmt -l cmd internal)"; exit 1; }

vet:
	go vet ./...

cross-vet:
	GOOS=windows go vet ./...
	GOOS=linux go vet ./...

test:
	go test -race ./...

validate:
	go run ./cmd/pqc validate .

scan-examples:
	@echo "Scanning examples/before (expecting findings)..."
	@go run ./cmd/pqc scan examples/before --fail-on high >/dev/null && { echo "ERROR: examples/before unexpectedly passed"; exit 1; } || true
	@echo "Scanning examples/after (expecting clean pass)..."
	go run ./cmd/pqc scan examples/after --fail-on high

check: fmt-check vet cross-vet test validate scan-examples

build:
	go build -o bin/pqc ./cmd/pqc

hooks:
	lefthook install

art:
	npm --prefix docs/art/generator run build

art-cover:
	npm --prefix docs/art/generator run cover
