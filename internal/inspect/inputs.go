// Package inspect builds the "inspection view" of a request: decoded,
// normalized copies of its parts that rules are matched against. The view is
// only for matching; the forwarded request is never changed.
package inspect

import (
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"tollgate/internal/waferr"
)

// Options select how a request is turned into inspection inputs. They come
// from the policy file.
type Options struct {
	// Normalize decodes path, query and headers once, then applies NFKC and
	// case folding. Without it, the raw request target is inspected as is.
	Normalize bool
	// Headers lists header names (case-insensitive) to inspect when
	// normalizing.
	Headers []string
	// ParseBody parses the body by media type (JSON, form, text) instead of
	// inspecting it as one raw string.
	ParseBody bool
}

// Inputs returns the strings rules are matched against. Each string is an
// independent input, so a rule term can never match across two of them.
// Malformed encodings return a *waferr.Error (400 or 415).
func Inputs(r *http.Request, body []byte, opts Options) ([]string, error) {
	// r.URL.Path is already percent-decoded exactly once by net/http (and
	// '+' is kept as '+'). Malformed path escapes are rejected by the server
	// before the handler runs; here we only need to check the UTF-8.
	path := r.URL.Path
	if !utf8.ValidString(path) {
		return nil, waferr.InvalidRequest
	}

	// With body parsing, a nonempty body is parsed by media type and an
	// empty one adds nothing. Without it, the raw body is one input.
	bodyInputs := []string{string(body)}
	if opts.ParseBody {
		var err error
		if bodyInputs, err = BodyInputs(r.Header, body); err != nil {
			return nil, err
		}
	}

	if !opts.Normalize {
		// Raw target plus body inputs, literal matching.
		return append([]string{r.RequestURI}, bodyInputs...), nil
	}

	inputs := []string{path}
	queryInputs, err := QueryInputs(r.URL.RawQuery)
	if err != nil {
		return nil, err
	}
	inputs = append(inputs, queryInputs...)
	inputs = append(inputs, headerInputs(r, opts.Headers)...)
	inputs = append(inputs, bodyInputs...)

	// NFKC, then case folding, on every input. Policy terms are already in
	// this canonical form. A Caser is stateful, so make one per request.
	fold := cases.Fold()
	for i, in := range inputs {
		inputs[i] = fold.String(norm.NFKC.String(in))
	}
	return inputs, nil
}

// headerInputs returns every occurrence of each configured header as a
// separate input, not percent-decoded and not split on commas.
func headerInputs(r *http.Request, names []string) []string {
	var inputs []string
	for _, name := range names {
		if strings.EqualFold(name, "Host") {
			inputs = append(inputs, r.Host) // net/http moves Host out of r.Header
			continue
		}
		for key, values := range r.Header {
			if strings.EqualFold(key, name) {
				inputs = append(inputs, values...)
			}
		}
	}
	return inputs
}

// QueryInputs splits the raw query on '&'. For name=value (split at the
// first '='), only the value is inspected; a bare parameter is inspected
// whole. Names and values are validated, decoded exactly once with '+' as
// space, and repetitions are kept as separate inputs.
//
// net/url's Query() is not used because it silently drops malformed pairs and
// cannot tell a bare parameter from an empty value.
func QueryInputs(rawQuery string) ([]string, error) {
	if rawQuery == "" {
		return nil, nil
	}

	var inputs []string
	for part := range strings.SplitSeq(rawQuery, "&") {
		name, value, hasValue := strings.Cut(part, "=")
		if !hasValue {
			decoded, err := DecodeComponent(part)
			if err != nil {
				return nil, err
			}
			inputs = append(inputs, decoded)
			continue
		}

		// Names are validated but are not inspection inputs.
		if _, err := DecodeComponent(name); err != nil {
			return nil, err
		}
		decoded, err := DecodeComponent(value)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, decoded)
	}
	return inputs, nil
}

// DecodeComponent percent-decodes a query or form component once ('+'
// becomes space) and rejects malformed escapes and invalid UTF-8.
func DecodeComponent(s string) (string, error) {
	decoded, err := url.QueryUnescape(s)
	if err != nil || !utf8.ValidString(decoded) {
		return "", waferr.InvalidRequest
	}
	return decoded, nil
}
