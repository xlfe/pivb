package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/xlfe/pivb/internal/sessionapi"
	"github.com/xlfe/pivb/internal/tokenapi"
)

func main() {
	socket := flag.String("socket", "", "absolute delegated session socket path")
	flag.Parse()
	if flag.NArg() != 0 || !filepath.IsAbs(*socket) {
		fmt.Fprintln(os.Stderr, tokenapi.CodeEnv)
		os.Exit(1)
	}
	result, err := sessionapi.FetchAWS(context.Background(), *socket)
	if err != nil {
		code := tokenapi.CodeUnavailable
		var apiErr *tokenapi.APIError
		if errors.As(err, &apiErr) {
			code = apiErr.Code
			if apiErr.Message != "" {
				fmt.Fprintf(os.Stderr, "%s %s\n", code, apiErr.Message)
				os.Exit(1)
			}
		}
		fmt.Fprintln(os.Stderr, code)
		os.Exit(1)
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, tokenapi.CodeInternal)
		os.Exit(1)
	}
}
