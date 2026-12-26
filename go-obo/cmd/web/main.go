// Run from go-obo: go run ./cmd/web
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
	c, err := demo.LoadConfig("web")
	if err != nil {
		return err
	}
	app, err := demo.NewWeb(ctx, c)
	if err != nil {
		return err
	}
	go app.RunMaintenance(ctx)
	return demo.Serve(ctx, c.WebAddr, app.Handler())
}
