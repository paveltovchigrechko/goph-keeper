VERSION ?= dev
BUILD_DATE ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
BIN_DIR ?= bin

CLIENT_LDFLAGS = -X main.Version=$(VERSION) -X main.BuildDate=$(BUILD_DATE)

.PHONY: all test cover build-server build-client build-client-all clean

all: build-server build-client

test:
	go test -race -v ./...

cover:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

build-server:
	mkdir -p $(BIN_DIR)
	go build -o $(BIN_DIR)/gophkeeper-server ./cmd/server

build-client:
	mkdir -p $(BIN_DIR)
	go build -ldflags "$(CLIENT_LDFLAGS)" -o $(BIN_DIR)/gophkeeper ./cmd/client

build-client-all:
	mkdir -p $(BIN_DIR)
	GOOS=linux GOARCH=amd64 go build -ldflags "$(CLIENT_LDFLAGS)" -o $(BIN_DIR)/gophkeeper-linux-amd64 ./cmd/client
	GOOS=darwin GOARCH=amd64 go build -ldflags "$(CLIENT_LDFLAGS)" -o $(BIN_DIR)/gophkeeper-darwin-amd64 ./cmd/client
	GOOS=darwin GOARCH=arm64 go build -ldflags "$(CLIENT_LDFLAGS)" -o $(BIN_DIR)/gophkeeper-darwin-arm64 ./cmd/client
	GOOS=windows GOARCH=amd64 go build -ldflags "$(CLIENT_LDFLAGS)" -o $(BIN_DIR)/gophkeeper-windows-amd64 ./cmd/client

clean:
	rm -rf $(BIN_DIR) coverage.out