package hosts

import "testing"

// TestResponseValidate pins the allowed answers: blocked 400–599 without 444/499, limited 429 or 503, a site by ID
// (by name only in the fleet default), inherit only on hosts.
func TestResponseValidate(t *testing.T) {
	const site = "0190ab12-0000-7000-8000-0000000000f1"
	for _, c := range []struct {
		r       Response
		limited bool
		byName  bool
		ok      bool
	}{
		{Response{Kind: ResponseClose}, false, false, true},
		{Response{Kind: ResponseStatus}, false, false, true}, // default 403 page
		{Response{Kind: ResponseStatus, Status: 451, Body: ResponseBodyEmpty}, false, false, true},
		{Response{Kind: ResponseStatus, Status: 444}, false, false, false},
		{Response{Kind: ResponseStatus, Status: 302}, false, false, false},
		{Response{Kind: ResponseStatus, Status: 403}, true, false, false},
		{Response{Kind: ResponseStatus, Status: 503}, true, false, true},
		{Response{Kind: ResponseStatus, Body: "html"}, false, false, false},
		{Response{Kind: ResponseSite, SiteID: site}, false, false, true},
		{Response{Kind: ResponseSite}, false, false, false},
		{Response{Kind: ResponseSite, SiteName: "sorry"}, false, false, false},
		{Response{Kind: ResponseSite, SiteName: "sorry"}, true, true, true},
		{Response{Kind: "redirect"}, false, false, false},
	} {
		r := c.r
		err := r.Normalize("r", c.limited, c.byName)
		if err == nil {
			err = r.Validate("r", c.limited, c.byName)
		}
		if (err == nil) != c.ok {
			t.Errorf("%+v limited=%v byName=%v: err %v, want ok=%v", c.r, c.limited, c.byName, err, c.ok)
		}
	}
	rs := Responses{Blocked: Response{Kind: ResponseInherit}, Limited: Response{Kind: ResponseClose}}
	if rs.Normalize(false) == nil {
		t.Errorf("inherit is accepted in the instance setting")
	}
	h := Host{Kind: KindStream, BlockResponse: &Response{Kind: ResponseClose}}
	if h.validResponses() == nil {
		t.Errorf("a stream host accepts a block response")
	}
}
