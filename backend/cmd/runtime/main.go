package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/domainry/praxis-git-broker/internal/composition"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--healthcheck" {
		if err := runHealthcheck(os.Args[2]); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	options, err := composition.OptionsFromEnvironment()
	if err == nil {
		err = composition.Run(options)
	}
	if err != nil {
		slog.Error("praxis-git-broker stopped", "error", err)
		os.Exit(1)
	}
}

func runHealthcheck(target string) error {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme != "http" || parsed.Opaque != "" || parsed.User != nil {
		return errors.New("invalid healthcheck url")
	}
	switch parsed.Hostname() {
	case "127.0.0.1", "localhost":
	default:
		return errors.New("healthcheck host must be loopback")
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Get(parsed.String())
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected healthcheck status: %d", response.StatusCode)
	}
	return nil
}
