package pivsigner

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// touchPrompts belongs to the whole signing request, including its retry. Only
// the caller observing success dismisses it; a worker outliving cancellation
// must leave the missed request visible.
type touchPrompts struct {
	mu       sync.Mutex
	close    []func(bool)
	finished bool
	success  bool
}

func (p *touchPrompts) add(close func(bool)) {
	p.mu.Lock()
	if !p.finished {
		p.close = append(p.close, close)
		p.mu.Unlock()
		return
	}
	success := p.success
	p.mu.Unlock()
	close(success)
}

func (p *touchPrompts) finish(success bool) {
	p.mu.Lock()
	if p.finished {
		p.mu.Unlock()
		return
	}
	p.finished, p.success = true, success
	close := p.close
	p.close = nil
	p.mu.Unlock()
	for _, f := range close {
		f(success)
	}
}

func (h *Hardware) touchPrompt(message string) func(bool) {
	if h.touchPromptFunc != nil {
		return h.touchPromptFunc(message)
	}
	if h.notifyFunc != nil || len(h.Notify) == 0 || filepath.Base(h.Notify[0]) != "notify-send" {
		h.notify(message)
		return func(bool) {}
	}
	return startTouchPrompt(h.Notify, message, h.logger(), runNotificationCommand)
}

type notificationCommand func(context.Context, string, ...string) ([]byte, error)

func runNotificationCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	// Bound waits for inherited stdout pipes as well as the command itself.
	cmd.WaitDelay = 100 * time.Millisecond
	return cmd.Output()
}

func startTouchPrompt(argv []string, message string, logger *slog.Logger, run notificationCommand) func(bool) {
	completed := make(chan bool, 1)
	var once sync.Once
	go deliverTouchPrompt(argv, message, logger, run, completed)
	return func(success bool) { once.Do(func() { completed <- success }) }
}

func deliverTouchPrompt(argv []string, message string, logger *slog.Logger, run notificationCommand, completed <-chan bool) {
	args := append([]string{"--print-id", "--expire-time=0"}, argv[1:]...)
	args = append(args, message)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	out, err := run(ctx, argv[0], args...)
	cancel()
	if err != nil {
		logger.Warn("desktop touch notification failed", "error", err)
		return
	}
	id, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 32)
	if err != nil || id == 0 {
		logger.Warn("desktop touch notification returned an invalid ID")
		return
	}
	if success := <-completed; !success {
		return
	}
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = run(ctx, "busctl", "--user", "--timeout=2s", "call",
		"org.freedesktop.Notifications", "/org/freedesktop/Notifications",
		"org.freedesktop.Notifications", "CloseNotification", "u", fmt.Sprint(id))
	if err != nil {
		logger.Warn("desktop touch notification dismissal failed", "error", err)
	}
}
