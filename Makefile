.PHONY: build validate test assertions

GFWLIST ?=

build:
	go run ./cmd/route-rules build $(if $(GFWLIST),--gfwlist "$(GFWLIST)",)

validate:
	go run ./cmd/route-rules validate $(if $(GFWLIST),--gfwlist "$(GFWLIST)",)

assertions:
	go run ./cmd/route-rules test-assertions --dist dist $(if $(GFWLIST),--gfwlist "$(GFWLIST)",--skip-lists)
	$(if $(GFWLIST),go run ./cmd/route-rules test-assertions --dist dist --gfwlist "$(GFWLIST)" --file tests/assertions-gfwlist.tsv,)

test:
	go test -race ./...
