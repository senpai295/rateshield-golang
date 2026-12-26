.PHONY: build test vet run clean

test:
	go test -race -v ./...

vet:
	go vet ./...

run:
	go run ./example/main.go

clean:
	rm -rf bin dist
