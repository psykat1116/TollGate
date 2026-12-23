// Package waferr defines the firewall's own rejections. Each one carries the
// HTTP status and the rule ID reported as {"error":{"rule":<id>}} and
// X-WAF-Match.
package waferr

import (
	"errors"
	"fmt"
	"net/http"
)

// Error is a rejection made by the firewall itself (not by the origin).
type Error struct {
	Status int
	Rule   string
}

func (e *Error) Error() string { return fmt.Sprintf("%d %s", e.Status, e.Rule) }

// Request-side rejections, raised before detection or forwarding.
var (
	InvalidRequest = &Error{http.StatusBadRequest, "invalid_request"}
	BodyTooLarge   = &Error{http.StatusRequestEntityTooLarge, "body_too_large"}
	Unsupported    = &Error{http.StatusUnsupportedMediaType, "unsupported_body"}
)

// Origin-side rejections, raised before any origin byte reaches the client.
var (
	OriginUnavailable = &Error{http.StatusBadGateway, "origin_unavailable"}
	ResponseTooLarge  = &Error{http.StatusBadGateway, "response_too_large"}
	ResponseLeak      = &Error{http.StatusForbidden, "response_leak"}
)

// From returns err as an *Error; any other error counts as an invalid request.
func From(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}

	return InvalidRequest
}
