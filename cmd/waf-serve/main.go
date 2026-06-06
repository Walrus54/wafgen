// waf-serve runs one comparison config (see internal/infrastructure/corazaconf)
// as a long-lived HTTP server, so an external scanner such as GoTestWAF can
// drive it. The backend is a trivial 200-OK echo; Coraza in front denies with
// 403 (its default interruption status), which is GoTestWAF's default
// block-status code.
//
//	waf-serve -config crs-pl2 -rules whitelist.conf -addr :8080
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	corazahttp "github.com/corazawaf/coraza/v3/http"

	"github.com/walrus/wafcurs/internal/infrastructure/corazaconf"
)

func main() {
	var (
		config = flag.String("config", "wafcurs", "comparison config: baseline|wafcurs|crs-pl1..4|both")
		rules  = flag.String("rules", "", "wafcurs whitelist.conf (required for wafcurs/both)")
		addr   = flag.String("addr", ":8080", "listen address")
	)
	flag.Parse()

	waf, err := corazaconf.Build(*config, *rules)
	if err != nil {
		log.Fatalf("build %s: %v", *config, err)
	}

	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	})
	srv := &http.Server{Addr: *addr, Handler: corazahttp.WrapHandler(waf, backend)}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
	}()

	log.Printf("waf-serve: config=%s addr=%s", *config, *addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
		os.Exit(1)
	}
}
