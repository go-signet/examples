// Run from go-obo: go run ./cmd/cli
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/go-signet/examples/go-obo/internal/demo"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	c, err := demo.LoadConfig("cli")
	if err != nil {
		return err
	}
	return demo.RunCLI(ctx, c, os.Stdout)
}
