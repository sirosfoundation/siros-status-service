// Command healthcheck probes the local service's /healthz endpoint and
// exits 0 when it answers 200, 1 otherwise. It is the container image's
// HEALTHCHECK: the runtime image is built FROM scratch, so there is no
// shell, wget or curl to do this job.
//
// The port comes from HTTP_ADDR, the same variable the four services
// listen on. A deployment sets it per service (":8080" in every
// fly.*.toml); left unset, the probe fails, because the services' local
// dev defaults differ (8080-8083) and the probe cannot know which one runs.
package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

const probeTimeout = 2 * time.Second

func main() {
	if err := probe(os.Getenv("HTTP_ADDR"), &http.Client{Timeout: probeTimeout}); err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		os.Exit(1)
	}
}

// probeURL turns a listen address into the URL that reaches it from
// inside the container. A wildcard or empty host means the service
// listens on every interface, so loopback reaches it.
func probeURL(httpAddr string) (string, error) {
	if httpAddr == "" {
		return "", errors.New("HTTP_ADDR is not set")
	}
	host, port, err := net.SplitHostPort(httpAddr)
	if err != nil {
		return "", fmt.Errorf("HTTP_ADDR %q: %w", httpAddr, err)
	}
	if port == "" {
		return "", fmt.Errorf("HTTP_ADDR %q has no port", httpAddr)
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz", nil
}

func probe(httpAddr string, client *http.Client) error {
	url, err := probeURL(httpAddr)
	if err != nil {
		return err
	}
	resp, err := client.Get(url) //nolint:gosec // the URL is built from the container's own listen address
	if err != nil {
		return err
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d", url, resp.StatusCode)
	}
	return nil
}
