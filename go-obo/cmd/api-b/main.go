// Run from go-obo: go run ./cmd/api-b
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
	c, err := demo.LoadConfig("api-b")
	if err != nil {
		return err
	}
	app, err := demo.NewAPI(ctx, c, true)
	if err != nil {
		return err
	}
	return demo.Serve(ctx, c.BAddr, app.Handler())
}
