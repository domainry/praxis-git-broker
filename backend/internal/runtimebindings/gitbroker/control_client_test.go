package gitbroker

import (
	"net/http"
	"testing"
)

func TestControlResolutionJSON(t *testing.T) {
	for _, tt := range []struct {
		headers []string
		valid   bool
	}{
		{[]string{"application/json; charset=utf-8"}, true},
		{[]string{"application/json; charset=UTF-8"}, true},
		{[]string{"application/json"}, true},
		{nil, false},
		{[]string{"application/json", "text/html"}, false},
		{[]string{"application/json; charset=latin1"}, false},
		{[]string{"application/json; charset=utf-8; extra=1"}, false},
		{[]string{"text/plain; charset=utf-8"}, false},
	} {
		if got := validControlJSON(http.Header{"Content-Type": tt.headers}); got != tt.valid {
			t.Errorf("%q: got %v", tt.headers, got)
		}
	}
}
