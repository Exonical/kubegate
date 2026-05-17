package keto

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Exonical/kubegate/internal/metrics"
)

// Client wraps the Ory Keto check API.
type Client struct {
	httpClient *http.Client
	readURL    string
}

// CheckRequest represents a Keto permission check request.
type CheckRequest struct {
	Namespace string      `json:"namespace"`
	Object    string      `json:"object"`
	Relation  string      `json:"relation"`
	SubjectID *string     `json:"subject_id,omitempty"`
	SubjectSet *SubjectSet `json:"subject_set,omitempty"`
}

// SubjectSet represents a Keto subject set (group#relation).
type SubjectSet struct {
	Namespace string `json:"namespace"`
	Object    string `json:"object"`
	Relation  string `json:"relation"`
}

// CheckResponse represents a Keto permission check response.
type CheckResponse struct {
	Allowed bool `json:"allowed"`
}

// NewClient creates a new Keto client.
func NewClient(readURL string, timeout time.Duration) *Client {
	return &Client{
		httpClient: &http.Client{
			Timeout: timeout,
		},
		readURL: readURL,
	}
}

// Check performs a permission check against the Keto read API.
// It asks: "Does subject have relation on namespace:object?"
func (c *Client) Check(ctx context.Context, req CheckRequest) (bool, error) {
	start := time.Now()

	body, err := json.Marshal(req)
	if err != nil {
		return false, fmt.Errorf("marshaling check request: %w", err)
	}

	url := fmt.Sprintf("%s/relation-tuples/check/openapi", c.readURL)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("creating HTTP request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		metrics.KetoRequestsTotal.WithLabelValues("error").Inc()
		metrics.KetoRequestDuration.Observe(time.Since(start).Seconds())
		return false, fmt.Errorf("executing check request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		metrics.KetoRequestsTotal.WithLabelValues("error").Inc()
		metrics.KetoRequestDuration.Observe(time.Since(start).Seconds())
		return false, fmt.Errorf("reading response body: %w", err)
	}

	duration := time.Since(start).Seconds()
	metrics.KetoRequestDuration.Observe(duration)

	if resp.StatusCode == http.StatusOK {
		var checkResp CheckResponse
		if err := json.Unmarshal(respBody, &checkResp); err != nil {
			metrics.KetoRequestsTotal.WithLabelValues("error").Inc()
			return false, fmt.Errorf("unmarshaling check response: %w", err)
		}
		if checkResp.Allowed {
			metrics.KetoRequestsTotal.WithLabelValues("allowed").Inc()
		} else {
			metrics.KetoRequestsTotal.WithLabelValues("denied").Inc()
		}
		return checkResp.Allowed, nil
	}

	if resp.StatusCode == http.StatusForbidden {
		metrics.KetoRequestsTotal.WithLabelValues("denied").Inc()
		return false, nil
	}

	metrics.KetoRequestsTotal.WithLabelValues("error").Inc()
	return false, fmt.Errorf("keto returned status %d: %s", resp.StatusCode, string(respBody))
}

// CheckPermission is a convenience wrapper that checks if a subject (user ID)
// has a permission (relation) on a given namespace:object.
func (c *Client) CheckPermission(ctx context.Context, ketoNamespace, object, relation, subjectID string) (bool, error) {
	return c.Check(ctx, CheckRequest{
		Namespace: ketoNamespace,
		Object:    object,
		Relation:  relation,
		SubjectID: &subjectID,
	})
}

// CheckPermissionSubjectSet checks if a subject set (e.g., Group#members)
// has a permission on a given namespace:object.
func (c *Client) CheckPermissionSubjectSet(ctx context.Context, ketoNamespace, object, relation string, ss SubjectSet) (bool, error) {
	return c.Check(ctx, CheckRequest{
		Namespace:  ketoNamespace,
		Object:     object,
		Relation:   relation,
		SubjectSet: &ss,
	})
}
