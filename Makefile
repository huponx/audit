GO      ?= go
BIN     ?= bin
IMAGE_TAG  ?= dev
IMAGE_REPO ?= ghcr.io/huponx
# database of `make db` at the repo root (V88 creates the audit tables); the tests create a schema of their own in it
TEST_DB    ?= postgres://postgres:postgres@localhost:5432/audit?sslmode=disable
TEST_REDIS ?= redis://localhost:6379/15

.PHONY: help tidy upgrade outdated test vet build run run-worker docker docker-audit docker-worker clean

help:
	@printf '%s\n' \
		'tidy       go mod tidy' \
		'upgrade    upgrade the dependencies (PATCH=1: patch releases only), tidy, build and test' \
		'outdated   list the dependencies that have a newer version' \
		'test       go test -race ./... (the database and Redis tests are skipped without AUDIT_TEST_POSTGRES_URL / AUDIT_TEST_REDIS_URL)' \
		'vet        go vet ./...' \
		'build      audit and audit-worker into $(BIN)/' \
		'run        go run ./cmd/audit (reads the environment, see .env.example)' \
		'run-worker go run ./cmd/audit-worker' \
		'docker     build both images (IMAGE_TAG=dev)'

tidy:
	GOWORK=off $(GO) mod tidy

PATCH ?=
upgrade:
	GOWORK=off $(GO) get -u$(if $(PATCH),=patch) ./...
	GOWORK=off $(GO) mod tidy
	GOWORK=off $(GO) build ./...
	GOWORK=off $(GO) test ./...

outdated:
	@GOWORK=off $(GO) list -u -m -f '{{if and .Update (not .Indirect)}}{{.Path}} {{.Version}} -> {{.Update.Version}}{{end}}' all

test:
	AUDIT_TEST_POSTGRES_URL='$(TEST_DB)' AUDIT_TEST_REDIS_URL='$(TEST_REDIS)' $(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

build:
	@mkdir -p $(BIN)
	$(GO) build -o $(BIN)/audit ./cmd/audit
	$(GO) build -o $(BIN)/audit-worker ./cmd/audit-worker

run:
	$(GO) run ./cmd/audit

run-worker:
	$(GO) run ./cmd/audit-worker

clean:
	rm -rf $(BIN)

docker: docker-audit docker-worker

docker-audit:
	docker build -f build/audit/Dockerfile -t $(IMAGE_REPO)/audit:$(IMAGE_TAG) .

docker-worker:
	docker build -f build/audit-worker/Dockerfile -t $(IMAGE_REPO)/audit-worker:$(IMAGE_TAG) .
