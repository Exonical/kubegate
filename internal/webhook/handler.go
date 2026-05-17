package webhook

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"

	"github.com/Exonical/kubegate/internal/decision"

	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Handler processes SubjectAccessReview webhook requests from the Kubernetes API server.
type Handler struct {
	engine *decision.Engine
	logger *slog.Logger
}

// NewHandler creates a new webhook handler.
func NewHandler(engine *decision.Engine, logger *slog.Logger) *Handler {
	return &Handler{
		engine: engine,
		logger: logger,
	}
}

// ServeHTTP handles the authorization webhook endpoint.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		h.logger.Error("failed to read request body", "error", err)
		h.writeErrorResponse(w, "failed to read request body")
		return
	}
	defer r.Body.Close()

	var sar authorizationv1.SubjectAccessReview
	if err := json.Unmarshal(body, &sar); err != nil {
		h.logger.Error("failed to unmarshal SubjectAccessReview", "error", err)
		h.writeErrorResponse(w, "invalid SubjectAccessReview")
		return
	}

	if sar.APIVersion == "" {
		sar.APIVersion = "authorization.k8s.io/v1"
	}
	if sar.Kind == "" {
		sar.Kind = "SubjectAccessReview"
	}

	authzReq := h.parseSAR(sar)
	result := h.engine.Evaluate(r.Context(), authzReq)
	h.writeSARResponse(w, sar, result)
}

// parseSAR extracts an AuthzRequest from a SubjectAccessReview.
func (h *Handler) parseSAR(sar authorizationv1.SubjectAccessReview) decision.AuthzRequest {
	req := decision.AuthzRequest{
		User:   sar.Spec.User,
		Groups: sar.Spec.Groups,
	}

	if sar.Spec.ResourceAttributes != nil {
		ra := sar.Spec.ResourceAttributes
		req.Namespace = ra.Namespace
		req.Verb = ra.Verb
		req.Resource = ra.Resource
		req.Group = ra.Group
		req.Subresource = ra.Subresource
		req.Name = ra.Name
	}

	if sar.Spec.NonResourceAttributes != nil {
		req.NonResourcePath = sar.Spec.NonResourceAttributes.Path
		req.IsNonResource = true
	}

	return req
}

// writeSARResponse writes a SubjectAccessReview response.
func (h *Handler) writeSARResponse(w http.ResponseWriter, sar authorizationv1.SubjectAccessReview, result decision.Result) {
	sar.Status = authorizationv1.SubjectAccessReviewStatus{
		Allowed: result.Allowed,
		Denied:  result.Denied,
		Reason:  result.Reason,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	if err := json.NewEncoder(w).Encode(sar); err != nil {
		h.logger.Error("failed to write SAR response", "error", err)
	}
}

// writeErrorResponse writes a deny response for internal errors.
func (h *Handler) writeErrorResponse(w http.ResponseWriter, reason string) {
	resp := authorizationv1.SubjectAccessReview{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "authorization.k8s.io/v1",
			Kind:       "SubjectAccessReview",
		},
		Status: authorizationv1.SubjectAccessReviewStatus{
			Allowed: false,
			Denied:  true,
			Reason:  reason,
		},
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	if err := json.NewEncoder(w).Encode(resp); err != nil {
		h.logger.Error("failed to write error response", "error", err)
	}
}
