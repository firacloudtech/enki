package sbom

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// dropConn answers with a closed connection, which surfaces in the client as a
// transport error rather than an HTTP status.
func dropConn(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	_ = conn.Close()
}

func TestTransientTransportFailureIsRetried(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hits == 1 {
			dropConn(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[]}`))
	}))
	defer srv.Close()

	c := &httpClient{hc: srv.Client()}
	var out osvBatchResponse
	if err := c.doJSON(context.Background(), http.MethodPost, srv.URL, osvBatchRequest{}, &out); err != nil {
		t.Fatalf("a single dropped connection must be retried: %v", err)
	}
	if hits != 2 {
		t.Fatalf("hits = %d, want the request attempted twice", hits)
	}
}

func TestPersistentTransportFailureGivesUpWithinTheBound(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		dropConn(w)
	}))
	defer srv.Close()

	c := &httpClient{hc: srv.Client()}
	var out osvBatchResponse
	if err := c.doJSON(context.Background(), http.MethodPost, srv.URL, osvBatchRequest{}, &out); err == nil {
		t.Fatal("an endpoint that never answers must not report success")
	}
	if hits != 3 {
		t.Fatalf("hits = %d, want the documented three attempts", hits)
	}
}

func TestClientErrorsAreNotRetried(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Error(w, "no such advisory", http.StatusNotFound)
	}))
	defer srv.Close()

	c := &httpClient{hc: srv.Client()}
	var out osvBatchResponse
	if err := c.doJSON(context.Background(), http.MethodGet, srv.URL, nil, &out); err == nil {
		t.Fatal("HTTP 404 must be an error")
	}
	if hits != 1 {
		t.Fatalf("hits = %d, a rejected request must not be replayed", hits)
	}
}

func TestCancelledContextIsNotRetried(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		dropConn(w)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := &httpClient{hc: &http.Client{Timeout: 2 * time.Second}}
	var out osvBatchResponse
	if err := c.doJSON(ctx, http.MethodPost, srv.URL, osvBatchRequest{}, &out); err == nil {
		t.Fatal("a cancelled call must report the cancellation")
	}
	if hits > 1 {
		t.Fatalf("hits = %d, work cancelled by the caller must not be retried", hits)
	}
}
