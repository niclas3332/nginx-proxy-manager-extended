package analytics

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

func TestParseCondRoundTrip(t *testing.T) {
	for _, c := range []struct {
		in     string
		values []string
		out    string // "" = in
	}{
		{`user_agent:contains:Mozilla/5.0 (X11\, Linux)`, []string{"Mozilla/5.0 (X11, Linux)"}, ""},
		{`path:is:/a\\b,/c`, []string{`/a\b`, "/c"}, ""},
		{`path:prefix:/x\y`, []string{`/x\y`}, `path:prefix:/x\\y`}, // a lone backslash stays a backslash
		{"country:not:de,FR", []string{"DE", "FR"}, "country:not:DE,FR"},
		{"domain:contains:Exam", []string{"exam"}, "domain:contains:exam"},
		{"method:is:get", []string{"GET"}, "method:is:GET"},
		{"status:between:400,499", []string{"400", "499"}, ""},
		{"ip:is:::ffff:203.0.113.0/120", []string{"203.0.113.0/24"}, "ip:is:203.0.113.0/24"},
		{"ip:is:2001:db8::1", []string{"2001:db8::1"}, ""},
		{"bot:is:TRUE", []string{"true"}, "bot:is:true"},
	} {
		got, err := ParseCond(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if !slices.Equal(got.Values, c.values) {
			t.Fatalf("%s: values %q, want %q", c.in, got.Values, c.values)
		}
		want := c.out
		if want == "" {
			want = c.in
		}
		if got.String() != want {
			t.Fatalf("%s: String() = %q, want %q", c.in, got.String(), want)
		}
		again, err := ParseCond(got.String())
		if err != nil || !slices.Equal(again.Values, got.Values) || again.Field != got.Field || again.Op != got.Op {
			t.Fatalf("%s: second parse %+v, err %v", c.in, again, err)
		}
	}
}

func TestParseCondsErrors(t *testing.T) {
	many := "path:is:" + strings.TrimSuffix(strings.Repeat("/a,", 21), ",")
	for _, c := range []struct {
		in    []string
		field string
	}{
		{[]string{"country:contains:DE"}, "filter[0]"},
		{[]string{"path:is:/", "status:between:500,400"}, "filter[1]"},
		{[]string{"path:is:/", "path:is:/b", many}, "filter[2]"},
		{[]string{"status:between:400"}, "filter[0]"},
		{[]string{"color:is:red"}, "filter[0]"},
		{[]string{"path:/a"}, "filter[0]"},
		{[]string{"path:is:"}, "filter[0]"},
		{[]string{"path:is:/a,,/b"}, "filter[0]"},
		{[]string{"ip:is:203.0.113.9/24"}, "filter[0]"},
		{[]string{"status:is:99"}, "filter[0]"},
		{[]string{"device:is:phone"}, "filter[0]"},
		{[]string{"asn:is:0"}, "filter[0]"},
		{[]string{"status_class:is:6"}, "filter[0]"},
		{[]string{"country:is:DEU"}, "filter[0]"},
		{[]string{"path:is:/a\x00"}, "filter[0]"},
		{slices.Repeat([]string{"path:is:/"}, 21), "filter"},
	} {
		_, err := ParseConds(c.in)
		var verr *hosts.ValidationError
		if !errors.As(err, &verr) || verr.Field != c.field {
			t.Fatalf("%q: err %v, want field %s", c.in, err, c.field)
		}
	}
	if _, err := ParseConds([]string{"path:prefix:/api", "status:between:400,499", "bot:not:true"}); err != nil {
		t.Fatal(err)
	}
}
