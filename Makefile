.PHONY: build test bench cover lint clean install

BINARY = godentify
MODULE = github.com/plume/godentify

build:
	go build -o $(BINARY) ./cmd/godentify/

install:
	go install ./cmd/godentify/

test:
	go test -v ./...

bench:
	go test -bench=. -benchmem ./...

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report: coverage.html"

lint:
	@command -v golangci-lint >/dev/null 2>&1 || { echo "Install: go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest"; exit 1; }
	golangci-lint run ./...

clean:
	rm -f $(BINARY) coverage.out coverage.html
