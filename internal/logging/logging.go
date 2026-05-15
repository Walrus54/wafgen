// Package logging configures the project's slog logger.
//
// Every CLI calls Setup once with the -log-level flag value; downstream
// packages call slog.Info / slog.Warn / slog.Error directly. The default
// handler writes JSON to stderr, but Setup honours `text` for human-
// readable output (handy in dev).
package logging

import (
	"log/slog"
	"os"
	"strings"
)

// Setup installs a slog default handler. `level` is one of debug, info,
// warn, error (case-insensitive); empty defaults to info. `format` is
// `json` or `text`; empty defaults to json. Returns the leveler so
// callers can swap level at runtime if they expose a control plane.
func Setup(level, format string) *slog.LevelVar {
	lvl := new(slog.LevelVar)
	lvl.Set(parseLevel(level))

	opts := &slog.HandlerOptions{Level: lvl}
	var h slog.Handler
	switch strings.ToLower(format) {
	case "text":
		h = slog.NewTextHandler(os.Stderr, opts)
	default:
		h = slog.NewJSONHandler(os.Stderr, opts)
	}
	slog.SetDefault(slog.New(h))
	return lvl
}

func parseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
