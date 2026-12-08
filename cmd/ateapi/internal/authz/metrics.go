// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package authz

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.ate.dev/substrate/internal/apierror"
	"go.ate.dev/substrate/internal/ateattr"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	authzCheckDurationMetric = "ate.authz.check.duration"
	authzWriteDurationMetric = "ate.authz.write.duration"
)

type Instruments struct {
	checkDuration metric.Float64Histogram
	writeDuration metric.Float64Histogram
}

func NewInstruments(meter metric.Meter) (*Instruments, error) {
	authzCheckDuration, err := meter.Float64Histogram(
		authzCheckDurationMetric,
		metric.WithUnit("s"),
		metric.WithDescription("Duration of OpenFGA authorization check."),
		metric.WithExplicitBucketBoundaries(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
	)
	if err != nil {
		return nil, fmt.Errorf("create %s histogram: %w", authzCheckDurationMetric, err)
	}

	authzWriteDuration, err := meter.Float64Histogram(
		authzWriteDurationMetric,
		metric.WithUnit("s"),
		metric.WithDescription("Duration of OpenFGA tuple reconciliation."),
		metric.WithExplicitBucketBoundaries(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
	)
	if err != nil {
		return nil, fmt.Errorf("create %s histogram: %w", authzWriteDurationMetric, err)
	}

	return &Instruments{
		checkDuration: authzCheckDuration,
		writeDuration: authzWriteDuration,
	}, nil
}

func (i *Instruments) recordAuthzCheckDuration(ctx context.Context, relation string, object string, principalKind string, allowed bool, err error, start time.Time) {
	if i == nil || i.checkDuration == nil {
		return
	}

	attrs := make([]attribute.KeyValue, 0, 4)
	attrs = append(attrs, ateattr.AuthzRelation.String(relation))
	objectType, _, _ := strings.Cut(object, ":")
	attrs = append(attrs, ateattr.AuthzObjectType.String(objectType))
	attrs = append(attrs, ateattr.AuthzPrincipalKind.String(principalKind))
	if err != nil {
		attrs = append(attrs, ateattr.ErrorTypeKey.String(apierror.Code(err).String()))
	} else {
		if allowed {
			attrs = append(attrs, ateattr.AuthzDecision.String("allowed"))
		} else {
			attrs = append(attrs, ateattr.AuthzDecision.String("denied"))
		}
	}
	i.checkDuration.Record(ctx, time.Since(start).Seconds(), metric.WithAttributes(attrs...))
}
