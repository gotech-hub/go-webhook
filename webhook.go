// Package webhook delivers signed HTTP webhook events to subscriber URLs with
// automatic retry and HMAC-SHA256 request signing.
//
//	d := webhook.NewDispatcher(
//	    webhook.WithSecret([]byte("signing-secret")),
//	    webhook.WithMaxAttempts(3),
//	    webhook.WithTimeout(5*time.Second),
//	)
//	err := d.Send(ctx, "https://partner.example.com/hooks", &webhook.Event{
//	    ID:    idgen.NewULID(),
//	    Type:  "order.placed",
//	    Payload: orderJSON,
//	})
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/http"
	"time"
)

// Event is the payload sent to a webhook subscriber.
type Event struct {
	ID        string          // unique event ID (use go-idgen)
	Type      string          // e.g. "order.placed"
	Payload   []byte          // JSON body
	Timestamp time.Time
}

// Option configures a Dispatcher.
type Option func(*Dispatcher)

// WithSecret sets the HMAC-SHA256 signing secret. When set, each request
// includes an X-Webhook-Signature header: "sha256=<hex>".
func WithSecret(secret []byte) Option { return func(d *Dispatcher) { d.secret = secret } }

// WithMaxAttempts sets the total delivery attempts (default 3).
func WithMaxAttempts(n int) Option { return func(d *Dispatcher) { d.maxAttempts = n } }

// WithTimeout sets the per-attempt HTTP request timeout (default 10s).
func WithTimeout(t time.Duration) Option { return func(d *Dispatcher) { d.timeout = t } }

// WithHTTPClient replaces the default http.Client.
func WithHTTPClient(c *http.Client) Option { return func(d *Dispatcher) { d.client = c } }

// Dispatcher sends webhook events with retry and optional HMAC signing.
type Dispatcher struct {
	secret      []byte
	maxAttempts int
	timeout     time.Duration
	client      *http.Client
}

// NewDispatcher creates a Dispatcher with sensible defaults.
func NewDispatcher(opts ...Option) *Dispatcher {
	d := &Dispatcher{maxAttempts: 3, timeout: 10 * time.Second}
	for _, o := range opts {
		o(d)
	}
	if d.client == nil {
		d.client = &http.Client{Timeout: d.timeout}
	}
	return d
}

// Send delivers event to url, retrying on non-2xx responses or network errors.
// Returns nil on the first successful delivery (2xx response).
func (d *Dispatcher) Send(ctx context.Context, url string, event *Event) error {
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	var lastErr error
	for attempt := 0; attempt < d.maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if attempt > 0 {
			wait := jitter(200*time.Millisecond, 5*time.Second, attempt-1)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		lastErr = d.attempt(ctx, url, event)
		if lastErr == nil {
			return nil
		}
	}
	return fmt.Errorf("webhook: all %d attempts failed for %s: %w", d.maxAttempts, url, lastErr)
}

func (d *Dispatcher) attempt(ctx context.Context, url string, event *Event) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(event.Payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Webhook-Event", event.Type)
	req.Header.Set("X-Webhook-ID", event.ID)
	req.Header.Set("X-Webhook-Timestamp", event.Timestamp.Format(time.RFC3339))
	if len(d.secret) > 0 {
		req.Header.Set("X-Webhook-Signature", sign(event.Payload, d.secret))
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook: subscriber returned %d", resp.StatusCode)
	}
	return nil
}

// Verify checks that the X-Webhook-Signature header in r matches the HMAC of
// the request body using secret. Use this in webhook receiver handlers.
func Verify(body []byte, signature string, secret []byte) bool {
	expected := sign(body, secret)
	return hmac.Equal([]byte(expected), []byte(signature))
}

func sign(payload, secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func jitter(base, max time.Duration, attempt int) time.Duration {
	exp := base * (1 << attempt)
	if exp > max || exp <= 0 {
		exp = max
	}
	return exp + time.Duration(rand.Int63n(int64(exp)/4+1)) //nolint:gosec
}
