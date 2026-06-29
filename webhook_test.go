package webhook_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gotech-hub/go-webhook"
)

func event() *webhook.Event {
	return &webhook.Event{
		ID:      "evt-001",
		Type:    "order.placed",
		Payload: []byte(`{"order_id":"123"}`),
	}
}

func TestDispatcher_Send_Success(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := webhook.NewDispatcher()
	if err := d.Send(context.Background(), srv.URL, event()); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if string(gotBody) != `{"order_id":"123"}` {
		t.Errorf("unexpected body: %s", gotBody)
	}
}

func TestDispatcher_Send_WithSignature(t *testing.T) {
	secret := []byte("s3cr3t")
	var sig string
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sig = r.Header.Get("X-Webhook-Signature")
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := webhook.NewDispatcher(webhook.WithSecret(secret))
	_ = d.Send(context.Background(), srv.URL, event())

	if !webhook.Verify(body, sig, secret) {
		t.Errorf("signature verification failed: got %q", sig)
	}
}

func TestDispatcher_Retry_OnServerError(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := webhook.NewDispatcher(
		webhook.WithMaxAttempts(3),
		webhook.WithTimeout(2*time.Second),
	)
	if err := d.Send(context.Background(), srv.URL, event()); err != nil {
		t.Fatalf("expected success after retry, got: %v", err)
	}
	if attempts != 3 {
		t.Errorf("expected 3 attempts, got %d", attempts)
	}
}

func TestDispatcher_ExhaustsAttempts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	d := webhook.NewDispatcher(webhook.WithMaxAttempts(2))
	err := d.Send(context.Background(), srv.URL, event())
	if err == nil {
		t.Error("expected error after all attempts fail")
	}
}

func TestVerify_InvalidSignature(t *testing.T) {
	if webhook.Verify([]byte("payload"), "sha256=badhex", []byte("secret")) {
		t.Error("expected false for wrong signature")
	}
}
