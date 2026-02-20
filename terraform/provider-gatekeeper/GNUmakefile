default: build

build:
	go build -o terraform-provider-gatekeeper

install: build
	mkdir -p ~/.terraform.d/plugins/registry.terraform.io/gatekeeper-oauth/gatekeeper/0.1.0/$$(go env GOOS)_$$(go env GOARCH)
	cp terraform-provider-gatekeeper ~/.terraform.d/plugins/registry.terraform.io/gatekeeper-oauth/gatekeeper/0.1.0/$$(go env GOOS)_$$(go env GOARCH)/

test:
	go test ./... -v -timeout 120s

testacc:
	TF_ACC=1 go test ./... -v -timeout 120s

docs:
	go generate ./...

clean:
	rm -f terraform-provider-gatekeeper

.PHONY: default build install test testacc docs clean
