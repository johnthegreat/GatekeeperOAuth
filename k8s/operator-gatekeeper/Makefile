IMG ?= gatekeeper-operator:latest

.PHONY: all
all: build

build:
	go build -o bin/manager main.go

run: build
	./bin/manager

docker-build:
	docker build -t ${IMG} .

docker-push:
	docker push ${IMG}

test:
	go test ./... -v -coverprofile cover.out

install:
	kubectl apply -f config/crd/bases/

uninstall:
	kubectl delete -f config/crd/bases/

deploy: install
	kubectl apply -f config/rbac/
	kubectl apply -f config/manager/

undeploy:
	kubectl delete -f config/manager/
	kubectl delete -f config/rbac/

generate:
	go generate ./...

.PHONY: build run docker-build docker-push test install uninstall deploy undeploy generate
