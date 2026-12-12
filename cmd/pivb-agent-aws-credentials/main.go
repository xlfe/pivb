package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/xlfe/pivb/internal/sessionapi"
	"github.com/xlfe/pivb/internal/tokenapi"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("pivb-agent-aws-credentials", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socket := flags.String("socket", "", "absolute delegated session socket path")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !filepath.IsAbs(*socket) {
		fmt.Fprintln(stderr, tokenapi.CodeEnv)
		return 1
	}
	result, err := sessionapi.FetchAWS(context.Background(), *socket)
	if err != nil {
		var apiErr *tokenapi.APIError
		if errors.As(err, &apiErr) {
			fmt.Fprintln(stderr, apiErr)
			return 1
		}
		fmt.Fprintln(stderr, tokenapi.CodeUnavailable)
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		fmt.Fprintln(stderr, tokenapi.CodeInternal)
		return 1
	}
	return 0
}
