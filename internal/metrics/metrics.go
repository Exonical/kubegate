package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// AuthzRequestsTotal counts authorization requests by decision and scope.
	AuthzRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "kubegate",
			Subsystem: "authz",
			Name:      "requests_total",
			Help:      "Total authorization requests processed.",
		},
		[]string{"decision", "scope"},
	)

	// AuthzRequestDuration measures authorization request latency.
	AuthzRequestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: "kubegate",
			Subsystem: "authz",
			Name:      "request_duration_seconds",
			Help:      "Authorization request duration in seconds.",
			Buckets:   prometheus.DefBuckets,
		},
		[]string{"decision"},
	)

	// KetoRequestsTotal counts Keto API calls by result.
	KetoRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "kubegate",
			Subsystem: "keto",
			Name:      "requests_total",
			Help:      "Total Keto permission check requests.",
		},
		[]string{"result"},
	)

	// KetoRequestDuration measures Keto API call latency.
	KetoRequestDuration = promauto.NewHistogram(
		prometheus.HistogramOpts{
			Namespace: "kubegate",
			Subsystem: "keto",
			Name:      "request_duration_seconds",
			Help:      "Keto permission check duration in seconds.",
			Buckets:   prometheus.DefBuckets,
		},
	)

	// CacheHitsTotal counts cache hits and misses.
	CacheHitsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "kubegate",
			Subsystem: "cache",
			Name:      "hits_total",
			Help:      "Total cache lookups by result.",
		},
		[]string{"result"},
	)

	// CacheSize tracks the current number of cache entries.
	CacheSize = promauto.NewGauge(
		prometheus.GaugeOpts{
			Namespace: "kubegate",
			Subsystem: "cache",
			Name:      "size",
			Help:      "Current number of entries in the decision cache.",
		},
	)
)
