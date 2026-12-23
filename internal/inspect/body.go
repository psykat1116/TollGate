package inspect

import (
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"tollgate/internal/jsonx"
	"tollgate/internal/waferr"
)

// ReadBody buffers the request body. With a positive limit it reads at most
// limit+1 bytes: exactly limit is accepted, anything more is too large. The
// limit counts original bytes, not decoded characters. A limit of 0 means no
// limit.
func ReadBody(r *http.Request, limit int64) ([]byte, error) {
	if limit <= 0 {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, waferr.InvalidRequest
		}
		return body, nil
	}

	if r.ContentLength > limit {
		return nil, waferr.BodyTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, waferr.InvalidRequest
	}
	if int64(len(body)) > limit {
		return nil, waferr.BodyTooLarge
	}
	return body, nil
}

// BodyInputs parses a nonempty body by media type and returns the decoded
// values to inspect:
//
//	application/json                  every string value, at any depth
//	application/x-www-form-urlencoded every decoded parameter value
//	text/plain                        the text as is
//
// An empty body contributes nothing and needs no media type. A body that
// cannot be fully inspected is rejected: 415 for an unsupported media type
// or Content-Encoding, 400 for invalid UTF-8 or a malformed body.
func BodyInputs(h http.Header, body []byte) ([]string, error) {
	if len(body) == 0 {
		return nil, nil
	}

	for _, enc := range h.Values("Content-Encoding") {
		for e := range strings.SplitSeq(enc, ",") {
			if e = strings.TrimSpace(e); e != "" && !strings.EqualFold(e, "identity") {
				return nil, waferr.Unsupported
			}
		}
	}

	// mime.ParseMediaType lowercases the type and strips parameters such as
	// "; charset=utf-8".
	mediaType, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return nil, waferr.Unsupported
	}

	var parse func([]byte) ([]string, error)
	switch mediaType {
	case "application/json":
		parse = jsonValues
	case "application/x-www-form-urlencoded":
		parse = formValues
	case "text/plain":
		parse = func(b []byte) ([]string, error) { return []string{string(b)}, nil }
	default:
		return nil, waferr.Unsupported
	}

	if !utf8.Valid(body) {
		return nil, waferr.InvalidRequest
	}
	return parse(body)
}

// jsonValues returns every string value, rejecting malformed JSON, trailing
// data, NaN/Infinity and duplicate keys (the firewall and the application
// could pick different values for a duplicated key).
func jsonValues(body []byte) ([]string, error) {
	values, err := jsonx.StrictValues(body)
	if err != nil {
		return nil, waferr.InvalidRequest
	}
	return values, nil
}

// formValues decodes each parameter value once ('+' as space), keeping
// repetitions. A field without '=' contributes an empty value. Names are
// validated but not inspected.
func formValues(body []byte) ([]string, error) {
	var values []string
	for part := range strings.SplitSeq(string(body), "&") {
		name, value, _ := strings.Cut(part, "=")
		if _, err := DecodeComponent(name); err != nil {
			return nil, err
		}
		decoded, err := DecodeComponent(value)
		if err != nil {
			return nil, err
		}
		values = append(values, decoded)
	}
	return values, nil
}
