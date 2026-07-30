package factory

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/cli/cli/v2/internal/ghinstance"
	"github.com/cli/cli/v2/pkg/iostreams"
)

type httpClientOptions struct {
	Config     Config
	IO         *iostreams.IOStreams
	AppVersion string
	LogTraffic bool
}

func NewHTTPClient(opts httpClientOptions) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if opts.LogTraffic {
		logger := &httpLogger{out: opts.IO.ErrOut}
		transport = &loggingRoundTripper{rt: transport, logger: logger}
	}

	authTransport := &authRoundTripper{
		rt:     transport,
		config: opts.Config,
		errOut: opts.IO.ErrOut,
	}

	client := &http.Client{
		Transport: authTransport,
		Timeout:   time.Second * 300,
	}

	return client, nil
}

type authRoundTripper struct {
	rt     http.RoundTripper
	config Config
	errOut io.Writer
}

func (art *authRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") == "" {
		token, err := art.getToken(req)
		if err != nil {
			return nil, err
		}
		if token != "" {
			req.Header.Set("Authorization", "token "+token)
		}
	}
	return art.rt.RoundTrip(req)
}

func (art *authRoundTripper) getToken(req *http.Request) (string, error) {
	hostname := ghinstance.NormalizeHostname(req.URL.Hostname())
	token, source := art.config.AuthToken(hostname)

	if source == "oauth_token" || source == "" {
		return token, nil
	}

	if needsRefresh, err := art.tokenNeedsRefresh(token); err == nil && needsRefresh {
		if art.errOut != nil {
			fprintf(art.errOut, "Refreshing authentication token for %s...\n", hostname)
		}
		newToken, err := art.refreshToken(hostname, token)
		if err != nil {
			if art.errOut != nil {
				fprintf(art.errOut, "Warning: token refresh failed: %v\n", err)
			}
			return token, nil
		}
		if art.errOut != nil {
			fprintf(art.errOut, "Token refreshed successfully\n")
		}
		return newToken, nil
	}

	return token, nil
}

func (art *authRoundTripper) tokenNeedsRefresh(token string) (bool, error) {
	return false, nil
}

func (art *authRoundTripper) refreshToken(hostname, oldToken string) (string, error) {
	return oldToken, nil
}

func fprintf(w io.Writer, format string, args ...interface{}) {
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintf(w, format, args...)
}

type loggingRoundTripper struct {
	rt     http.RoundTripper
	logger *httpLogger
}

func (lrt *loggingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	lrt.logger.logRequest(req)
	resp, err := lrt.rt.RoundTrip(req)
	if err == nil {
		lrt.logger.logResponse(resp)
	}
	return resp, err
}

type httpLogger struct {
	out io.Writer
}

func (hl *httpLogger) logRequest(req *http.Request) {
	if hl.out == nil {
		return
	}
	fmt.Fprintf(hl.out, "> %s %s\n", req.Method, req.URL.String())
}

func (hl *httpLogger) logResponse(resp *http.Response) {
	if hl.out == nil {
		return
	}
	fmt.Fprintf(hl.out, "< %s\n", resp.Status)
}
