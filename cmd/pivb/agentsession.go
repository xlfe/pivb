package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/xlfe/pivb/internal/agentsession"
	"github.com/xlfe/pivb/internal/attachment"
	"github.com/xlfe/pivb/internal/config"
	"github.com/xlfe/pivb/internal/tokenapi"
)

type delegationFlags []agentsession.Delegation

func (d *delegationFlags) String() string { return fmt.Sprint([]agentsession.Delegation(*d)) }

func (d *delegationFlags) Set(input string) error {
	alias, label, ok := strings.Cut(input, "=")
	if !ok || alias == "" || label == "" {
		return errors.New("expected <alias>=<source-label>")
	}
	*d = append(*d, agentsession.Delegation{Alias: alias, SourceLabel: label})
	return nil
}

func agentSessionCommand(configPath, wifSocket string, args []string) error {
	const usage = "usage: pivb agent-session [--host] [--route-socket <path>] (--alias <alias> --source-label <label> | --delegate <alias>=<label> ...) -- <command> [args...]"
	separator := -1
	for i, arg := range args {
		if arg == "--" {
			separator = i
			break
		}
	}
	if separator < 0 {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet("agent-session", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var delegations delegationFlags
	fs.Var(&delegations, "delegate", "fixed alias and operator label as <alias>=<source-label> (repeatable)")
	host := fs.Bool("host", false, "configure a trusted host child")
	alias := fs.String("alias", "", "configured alias to delegate")
	sourceLabel := fs.String("source-label", "", "operator context as <agent>:<project>/<role>")
	routeSocket := fs.String("route-socket", "", "trusted-host ZKA workspace PIVB route socket")
	if err := fs.Parse(args[:separator]); err != nil {
		return err
	}
	if fs.NArg() != 0 || separator+1 >= len(args) ||
		(len(delegations) == 0 && (*alias == "" || *sourceLabel == "")) ||
		(len(delegations) > 0 && (*alias != "" || *sourceLabel != "")) {
		return errors.New(usage)
	}
	if *routeSocket != "" && !filepath.IsAbs(*routeSocket) {
		return errors.New("--route-socket must be an absolute Unix socket path")
	}
	attachmentContext, err := attachment.FromEnvironment(os.Getenv)
	if err != nil {
		return fmt.Errorf("%s: %w", tokenapi.CodeRouteRequired, err)
	}
	attachmentContext, err = attachment.WithExplicitRoute(attachmentContext, *routeSocket)
	if err != nil {
		return fmt.Errorf("%s: %w", tokenapi.CodeRouteRequired, err)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		return errors.New("XDG_RUNTIME_DIR is not set")
	}
	if err := agentsession.Run(agentsession.Options{
		Config: cfg, Alias: *alias, SourceLabel: *sourceLabel, Delegations: delegations, Host: *host,
		WIFSocket: wifSocket, Attachment: attachmentContext, RuntimeDir: runtimeDir,
		Command: args[separator+1:],
	}); err != nil {
		return err
	}
	return nil
}

func propagateChildExit(exit *agentsession.ChildExitError) {
	if exit.Signal != 0 {
		signal.Reset(exit.Signal)
		_ = syscall.Kill(os.Getpid(), exit.Signal)
		// A blocked or ignored signal must still produce the conventional
		// process status rather than falling through to a successful return.
		time.Sleep(time.Second)
		os.Exit(128 + int(exit.Signal))
	}
	os.Exit(exit.Code)
}
