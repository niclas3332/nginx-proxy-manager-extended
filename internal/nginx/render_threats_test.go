package nginx

import (
	"strings"
	"testing"
)

// The access log field blk names AppSec and captcha refusals: the AppSec check copies the block header of the AppSec
// socket into $npme_blk, and the captcha rewrite sets captcha first.
func TestRenderThreatClasses(t *testing.T) {
	f := mustRender(t, crowdsecState(), crowdsecOptions(opts(), "/tmp/npme"))
	proxy := string(f["http/"+idA+".conf"])
	mustContain(t, "proxy", proxy, "auth_request_set $npme_blk $upstream_http_x_npme_appsec;",
		"set $npme_blk captcha;\n        rewrite ^ /.npme-captcha last;")
	if i, j := strings.Index(proxy, "auth_request /.npme-appsec;"), strings.Index(proxy, "auth_request_set $npme_blk"); i < 0 || j < i {
		t.Errorf("auth_request_set must follow auth_request:\n%s", proxy)
	}
	plain := string(f["http/"+idB+".conf"])
	if strings.Contains(plain, "auth_request_set") {
		t.Errorf("a host without AppSec copies the AppSec header:\n%s", plain)
	}
	mustContain(t, "nginx.conf", string(f["nginx.conf"]), `"blk":"$npme_blk$npme_limited"`)
}
