package mapfile

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Paths, as Tollgate matches them.
//
// A gateway hands Tollgate the request target as the client sent it,
// undecoded. Tollgate and the backend must agree on which route a path is, or
// a paid route reached by another spelling would pass as unmapped. So a path
// is matched in one normal form, and a path that backends read in more than
// one way is refused:
//   - the query is dropped;
//   - each segment is percent-decoded, and literal segments are compared
//     without regard to case;
//   - empty segments are dropped, so "//" and a trailing "/" change nothing;
//   - a "." or ".." segment, an encoded "/" or "\" (%2F, %5C), a raw "\" and
//     a bad percent-encoding are refused.

// ErrPath is a request path Tollgate refuses to match.
var ErrPath = errors.New("the path cannot be matched")

// SplitPath is a request target's path as segments, decoded, in the normal
// form above.
func SplitPath(target string) ([]string, error) {
	p, _, _ := strings.Cut(target, "?")
	p, _, _ = strings.Cut(p, "#")
	if !strings.HasPrefix(p, "/") {
		return nil, fmt.Errorf("%w: it does not start with /", ErrPath)
	}
	if strings.ContainsRune(p, '\\') {
		return nil, fmt.Errorf("%w: it holds a backslash", ErrPath)
	}
	segments := []string{}
	for _, raw := range strings.Split(p[1:], "/") {
		if raw == "" {
			continue
		}
		lower := strings.ToLower(raw)
		if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
			return nil, fmt.Errorf("%w: it holds an encoded slash", ErrPath)
		}
		s, err := url.PathUnescape(raw)
		if err != nil {
			// Said in Tollgate's words: the client is answered with it.
			return nil, fmt.Errorf("%w: it holds a bad percent-encoding", ErrPath)
		}
		if s == "." || s == ".." {
			return nil, fmt.Errorf("%w: it holds a dot segment", ErrPath)
		}
		segments = append(segments, s)
	}
	return segments, nil
}

// paramName is a template parameter's name: a CEL identifier, since it is
// read as route.<name>.
var paramName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Template is a route's path template, such as /v1/invoices/{id}/pay: each
// segment a literal or a parameter, {name}, that matches any one segment.
type Template struct {
	raw      string
	segments []segment
}

type segment struct {
	literal string
	param   string
}

// ParseTemplate parses a path template.
func ParseTemplate(raw string) (*Template, error) {
	if !strings.HasPrefix(raw, "/") {
		return nil, errors.New("a path template starts with /")
	}
	t := &Template{raw: raw}
	if raw == "/" {
		return t, nil
	}
	seen := map[string]bool{}
	for _, s := range strings.Split(raw[1:], "/") {
		switch {
		case s == "":
			return nil, errors.New("a path template has no empty segment: no // and no trailing /")
		case s == "." || s == "..":
			return nil, fmt.Errorf("a path template has no %q segment", s)
		case strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}"):
			name := s[1 : len(s)-1]
			if !paramName.MatchString(name) {
				return nil, fmt.Errorf("the parameter %q is not a name of letters, digits and _", s)
			}
			if seen[name] {
				return nil, fmt.Errorf("the parameter {%s} is named twice", name)
			}
			seen[name] = true
			t.segments = append(t.segments, segment{param: name})
		case strings.ContainsAny(s, "{}"):
			return nil, fmt.Errorf("the segment %q: a parameter is a whole segment, such as {id}", s)
		case strings.ContainsAny(s, "\\?#%"):
			return nil, fmt.Errorf("the segment %q: write a literal segment decoded, without \\, ?, # or %%", s)
		default:
			t.segments = append(t.segments, segment{literal: s})
		}
	}
	return t, nil
}

// String is the template as written.
func (t *Template) String() string { return t.raw }

// Params are the template's parameter names, in order.
func (t *Template) Params() []string {
	var out []string
	for _, s := range t.segments {
		if s.param != "" {
			out = append(out, s.param)
		}
	}
	return out
}

// Match matches a path's segments, as SplitPath returns them; the
// parameters' values when it matches.
func (t *Template) Match(segments []string) (map[string]string, bool) {
	if len(segments) != len(t.segments) {
		return nil, false
	}
	params := map[string]string{}
	for i, value := range segments {
		s := t.segments[i]
		if s.param != "" {
			params[s.param] = value
			continue
		}
		if !strings.EqualFold(s.literal, value) {
			return nil, false
		}
	}
	return params, true
}

// covers is whether t matches every path other matches.
func (t *Template) covers(other *Template) bool {
	if len(t.segments) != len(other.segments) {
		return false
	}
	for i, s := range t.segments {
		o := other.segments[i]
		if s.param != "" {
			continue
		}
		if o.param != "" || !strings.EqualFold(s.literal, o.literal) {
			return false
		}
	}
	return true
}
