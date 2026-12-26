//Copyright (c) 2026 Muhammed Ahmed

package logger

import (
	"log/slog"
	"os"
)

// New returns a text logger that writes to standard output at the given level.
func New(level slog.Level) *slog.Logger {
	h := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: level,
	})
	return slog.New(h)
}
