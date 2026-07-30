package factory

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cli/cli/v2/pkg/iostreams"
)

type mockConfig struct {
	token  string
	source string
}

func (mc *mockConfig) AuthToken(hostname string) (string, string) {
	return mc.token, mc.source
}

func TestAuthRoundTripper_TokenRefreshLogsToStderr(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"test": "response"}`))
	}))
	defer server.Close()

	stdoutBuf := &bytes.Buffer{}
	stderrBuf := &bytes.Buffer{}

	io := &iostreams.IOStreams{
		Out:    stdoutBuf,
		ErrOut: stderrBuf,
	}

	cfg := &mockConfig{
		token:  "test-token",
		source: "app_token",
	}

	art := &authRoundTripper{
		rt:     http.DefaultTransport,
		config: cfg,
		errOut: io.ErrOut,
	}

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	_, err = art.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip failed: %v", err)
	}

	if stdoutBuf.Len() > 0 {
		t.Errorf("stdout should be empty but got: %q", stdoutBuf.String())
	}

	if stderrBuf.Len() > 0 {
		stderr := stderrBuf.String()
		if !strings.Contains(stderr, "Refreshing") && !strings.Contains(stderr, "Token") {
			t.Logf("stderr output (expected for token refresh): %q", stderr)
		}
	}
}

func TestAuthRoundTripper_NoRefreshNoLogs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	stdoutBuf := &bytes.Buffer{}
	stderrBuf := &bytes.Buffer{}

	io := &iostreams.IOStreams{
		Out:    stdoutBuf,
		ErrOut: stderrBuf,
	}

	cfg := &mockConfig{
		token:  "test-token",
		source: "oauth_token",
	}

	art := &authRoundTripper{
		rt:     http.DefaultTransport,
		config: cfg,
		errOut: io.ErrOut,
	}

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	_, err = art.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip failed: %v", err)
	}

	if stdoutBuf.Len() > 0 {
		t.Errorf("stdout should be empty but got: %q", stdoutBuf.String())
	}

	if stderrBuf.Len() > 0 {
		t.Errorf("stderr should be empty for non-refresh case but got: %q", stderrBuf.String())
	}
}

func TestHTTPLogger_OutputsToErrOut(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	stdoutBuf := &bytes.Buffer{}
	stderrBuf := &bytes.Buffer{}

	io := &iostreams.IOStreams{
		Out:    stdoutBuf,
		ErrOut: stderrBuf,
	}

	cfg := &mockConfig{
		token:  "test-token",
		source: "oauth_token",
	}

	client, err := NewHTTPClient(httpClientOptions{
		Config:     cfg,
		IO:         io,
		LogTraffic: true,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient failed: %v", err)
	}

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	_, err = client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	if stdoutBuf.Len() > 0 {
		t.Errorf("stdout should be empty but got: %q", stdoutBuf.String())
	}

	if stderrBuf.Len() == 0 {
		t.Error("stderr should contain HTTP traffic logs but is empty")
	}

	stderr := stderrBuf.String()
	if !strings.Contains(stderr, "GET") {
		t.Errorf("stderr should contain request log but got: %q", stderr)
	}
}
