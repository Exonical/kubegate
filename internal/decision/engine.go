package decision

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/Exonical/kubegate/internal/config"
	"github.com/Exonical/kubegate/internal/keto"
	"github.com/Exonical/kubegate/internal/metrics"
)

// Result represents an authorization decision.
type Result struct {
	Allowed bool
	Denied  bool
	Reason  string
}

// NoOpinion returns a result indicating the webhook has no opinion.
func NoOpinion(reason string) Result {
	return Result{Allowed: false, Denied: false, Reason: reason}
}

// Allow returns an explicit allow result.
func Allow(reason string) Result {
	return Result{Allowed: true, Denied: false, Reason: reason}
}

// Deny returns an explicit deny result.
func Deny(reason string) Result {
	return Result{Allowed: false, Denied: true, Reason: reason}
}

// RequestScope classifies the type of authorization request.
type RequestScope int

const (
	ScopeTenant   RequestScope = iota // Request targets a tenant namespace
	ScopePlatform                     // Cluster-scoped or system namespace request
	ScopeSystem                       // Request from a system service account
)

func (s RequestScope) String() string {
	switch s {
	case ScopeTenant:
		return "tenant"
	case ScopePlatform:
		return "platform"
	case ScopeSystem:
		return "system"
	default:
		return "unknown"
	}
}

// NormalizedPermission represents the permission level required.
type NormalizedPermission string

const (
	PermRead   NormalizedPermission = "read"
	PermWrite  NormalizedPermission = "write"
	PermManage NormalizedPermission = "manage"
)

// Engine evaluates authorization decisions by consulting Ory Keto.
type Engine struct {
	ketoClient *keto.Client
	config     config.TenancyConfig
	cache      *DecisionCache
	logger     *slog.Logger
}

// NewEngine creates a new decision engine.
func NewEngine(ketoClient *keto.Client, tenancyConfig config.TenancyConfig, cache *DecisionCache, logger *slog.Logger) *Engine {
	return &Engine{
		ketoClient: ketoClient,
		config:     tenancyConfig,
		cache:      cache,
		logger:     logger,
	}
}

// AuthzRequest represents a parsed authorization request from a SubjectAccessReview.
type AuthzRequest struct {
	User      string
	Groups    []string
	Namespace string
	Verb      string
	Resource  string
	Group     string // API group
	Subresource string
	Name      string

	// For non-resource requests
	NonResourcePath string
	IsNonResource   bool
}

// Evaluate processes an authorization request and returns a decision.
func (e *Engine) Evaluate(ctx context.Context, req AuthzRequest) Result {
	start := time.Now()

	scope := e.classifyScope(req)
	e.logger.Info("evaluating request",
		"user", req.User,
		"namespace", req.Namespace,
		"verb", req.Verb,
		"resource", req.Resource,
		"scope", scope.String(),
	)

	var result Result
	switch scope {
	case ScopeSystem:
		result = NoOpinion("system user — delegating to RBAC")
	case ScopePlatform:
		result = e.evaluatePlatform(ctx, req)
	case ScopeTenant:
		result = e.evaluateTenant(ctx, req)
	default:
		result = Deny("unknown scope")
	}

	decision := "noopinion"
	if result.Allowed {
		decision = "allowed"
	} else if result.Denied {
		decision = "denied"
	}

	metrics.AuthzRequestsTotal.WithLabelValues(decision, scope.String()).Inc()
	metrics.AuthzRequestDuration.WithLabelValues(decision).Observe(time.Since(start).Seconds())

	e.logger.Info("authorization decision",
		"user", req.User,
		"namespace", req.Namespace,
		"verb", req.Verb,
		"resource", req.Resource,
		"decision", decision,
		"reason", result.Reason,
	)

	return result
}

// classifyScope determines whether a request is tenant, platform, or system scoped.
func (e *Engine) classifyScope(req AuthzRequest) RequestScope {
	// System users (system:node:*, system:serviceaccount:kube-system:*, etc.)
	for _, prefix := range e.config.SystemUserPrefixes {
		if strings.HasPrefix(req.User, prefix) {
			return ScopeSystem
		}
	}

	// Non-resource requests are platform scope
	if req.IsNonResource {
		return ScopePlatform
	}

	// Cluster-scoped requests (no namespace) are platform scope
	if req.Namespace == "" {
		return ScopePlatform
	}

	// Tenant namespace requests
	if strings.HasPrefix(req.Namespace, e.config.NamespacePrefix) {
		return ScopeTenant
	}

	// Everything else is platform scope
	return ScopePlatform
}

// evaluatePlatform handles platform-scoped requests.
func (e *Engine) evaluatePlatform(ctx context.Context, req AuthzRequest) Result {
	// Platform admins get explicit allow for platform resources
	if e.isPlatformAdmin(req.Groups) {
		return Allow("platform admin — allowed for platform-scoped resource")
	}

	// Non-platform-admin users requesting platform resources: no opinion, let RBAC decide
	return NoOpinion("non-tenant request — delegating to RBAC")
}

// evaluateTenant handles tenant-scoped requests.
func (e *Engine) evaluateTenant(ctx context.Context, req AuthzRequest) Result {
	// Platform admins bypass tenant checks
	if e.isPlatformAdmin(req.Groups) {
		return Allow("platform admin — allowed for tenant namespace")
	}

	permission := e.mapVerbToPermission(req)

	// Check cache first
	if e.cache != nil {
		cacheKey := e.buildCacheKey(req.User, req.Namespace, string(permission))
		if cached, ok := e.cache.Get(cacheKey); ok {
			metrics.CacheHitsTotal.WithLabelValues("hit").Inc()
			if cached {
				return Allow(fmt.Sprintf("cached allow: %s %s on %s", req.User, permission, req.Namespace))
			}
			return Deny(fmt.Sprintf("cached deny: %s lacks %s on %s", req.User, permission, req.Namespace))
		}
		metrics.CacheHitsTotal.WithLabelValues("miss").Inc()
	}

	// Check user-level permission in Keto
	allowed, err := e.checkKetoPermission(ctx, req.User, req.Groups, req.Namespace, permission)
	if err != nil {
		e.logger.Error("keto check failed",
			"error", err,
			"user", req.User,
			"namespace", req.Namespace,
		)
		return Deny(fmt.Sprintf("authorization check failed: %v", err))
	}

	// Cache the decision
	if e.cache != nil {
		cacheKey := e.buildCacheKey(req.User, req.Namespace, string(permission))
		e.cache.Set(cacheKey, allowed)
	}

	if allowed {
		return Allow(fmt.Sprintf("keto: %s has %s on %s", req.User, permission, req.Namespace))
	}

	return Deny(fmt.Sprintf("keto: %s lacks %s on %s", req.User, permission, req.Namespace))
}

// checkKetoPermission checks both user-direct and group-based permissions.
func (e *Engine) checkKetoPermission(ctx context.Context, user string, groups []string, namespace string, permission NormalizedPermission) (bool, error) {
	ketoNamespace := "KubeNamespace"
	ketoObject := namespace
	ketoRelation := string(permission)
	ketoSubject := fmt.Sprintf("User:%s", user)

	// Check direct user permission
	allowed, err := e.ketoClient.CheckPermission(ctx, ketoNamespace, ketoObject, ketoRelation, ketoSubject)
	if err != nil {
		return false, fmt.Errorf("checking user permission: %w", err)
	}
	if allowed {
		return true, nil
	}

	// Check group-based permissions
	for _, group := range groups {
		ketoGroup := NormalizeGroupName(group)
		if ketoGroup == "" {
			continue
		}

		allowed, err = e.ketoClient.CheckPermissionSubjectSet(ctx, ketoNamespace, ketoObject, ketoRelation, keto.SubjectSet{
			Namespace: "Group",
			Object:    ketoGroup,
			Relation:  "members",
		})
		if err != nil {
			e.logger.Warn("group permission check failed",
				"error", err,
				"group", ketoGroup,
				"namespace", namespace,
			)
			continue
		}
		if allowed {
			return true, nil
		}
	}

	return false, nil
}

// mapVerbToPermission maps Kubernetes verbs to normalized permissions.
func (e *Engine) mapVerbToPermission(req AuthzRequest) NormalizedPermission {
	// RBAC-sensitive resources always require manage
	if isManageResource(req.Resource, req.Group) {
		return PermManage
	}

	switch req.Verb {
	case "get", "list", "watch":
		return PermRead
	case "create", "update", "patch", "delete", "deletecollection":
		return PermWrite
	default:
		return PermManage
	}
}

// isManageResource returns true for resources that require admin-level access.
// Checks both resource name and API group to prevent false matches on CRDs
// that happen to share names with built-in RBAC/networking resources.
func isManageResource(resource, apiGroup string) bool {
	switch apiGroup {
	case "rbac.authorization.k8s.io":
		switch resource {
		case "roles", "rolebindings", "clusterroles", "clusterrolebindings":
			return true
		}
	case "networking.k8s.io":
		if resource == "networkpolicies" {
			return true
		}
	case "":
		switch resource {
		case "resourcequotas", "limitranges":
			return true
		}
	}
	return false
}

// isPlatformAdmin checks if any of the user's groups is the platform admin group.
func (e *Engine) isPlatformAdmin(groups []string) bool {
	for _, g := range groups {
		if g == e.config.PlatformAdminGroup {
			return true
		}
	}
	return false
}

// NormalizeGroupName converts an OIDC group name to a Keto-compatible group identifier.
// Example: "oidc:k8s:tenant:alpha:developer" → "oidc-k8s-tenant-alpha-developer"
func NormalizeGroupName(group string) string {
	if group == "" {
		return ""
	}
	return strings.ReplaceAll(group, ":", "-")
}

func (e *Engine) buildCacheKey(user, namespace, permission string) string {
	return fmt.Sprintf("%s|%s|%s", user, namespace, permission)
}
