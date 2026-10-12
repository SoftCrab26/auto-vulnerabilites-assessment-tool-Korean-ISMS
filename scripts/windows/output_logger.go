package main

import (
	"fmt"
	"os"
	"time"
)

// scanLogger always writes to the caller's stdout first. File logging is a
// separate best-effort operation so an output-directory problem can never hide
// progress from a PowerShell or Command Prompt session.
type scanLogger struct {
	file *os.File
}

func (logger scanLogger) Print(message string) {
	logger.Printf("%s", message)
}

func (logger scanLogger) Printf(format string, values ...any) {
	line := fmt.Sprintf("[Secuwow Scanner] %s %s", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, values...))
	_, _ = fmt.Fprintln(os.Stdout, line)
	if logger.file != nil {
		if _, err := fmt.Fprintln(logger.file, line); err == nil {
			_ = logger.file.Sync()
		}
	}
}
