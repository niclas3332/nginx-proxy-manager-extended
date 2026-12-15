package proxy

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	cloudflareV4URL = "https://www.cloudflare.com/ips-v4"
	cloudflareV6URL = "https://www.cloudflare.com/ips-v6"
)

// RefreshCloudflare refreshes the CIDRs of all cloudflare profiles with AutoUpdate once at start and
// then every `every`, until ctx is done. fetch returns the body of a URL; bodies are untrusted and parsed strictly.
// On any fetch or parse error the old ranges stay.
func RefreshCloudflare(ctx context.Context, svc *Service, fetch func(ctx context.Context, url string) (string, error), every time.Duration, log *slog.Logger) {
	refreshCloudflareOnce(ctx, svc, fetch, log)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			refreshCloudflareOnce(ctx, svc, fetch, log)
		}
	}
}

func refreshCloudflareOnce(ctx context.Context, svc *Service, fetch func(context.Context, string) (string, error), log *slog.Logger) {
	var ranges []string
	for _, url := range []string{cloudflareV4URL, cloudflareV6URL} {
		body, err := fetch(ctx, url)
		if err != nil {
			log.Warn("cloudflare ranges: fetch failed, keeping old ranges", "url", url, "error", err)
			return
		}
		r, err := hosts.ParseCloudflareRanges(body)
		if err != nil {
			log.Warn("cloudflare ranges: invalid response, keeping old ranges", "url", url, "error", err)
			return
		}
		ranges = append(ranges, r...)
	}
	if len(ranges) > 500 {
		log.Warn("cloudflare ranges: too many prefixes, keeping old ranges", "count", len(ranges))
		return
	}
	profiles, err := svc.ListProxyProfiles(ctx)
	if err != nil {
		log.Warn("cloudflare ranges: list profiles failed", "error", err)
		return
	}
	actor := Actor{Principal: authz.Principal{Kind: authz.PrincipalAnonymous, Label: "system"}}
	for _, p := range profiles {
		if p.Kind != "cloudflare" || !p.AutoUpdate || sameCIDRs(p.CIDRs, ranges) {
			continue
		}
		p.CIDRs = slices.Clone(ranges)
		if _, err := svc.UpdateProxyProfile(ctx, actor, p.ID, p, false); err != nil {
			log.Warn("cloudflare ranges: update failed", "profile", p.ID, "error", err)
			continue
		}
		log.Info("cloudflare ranges updated", "profile", p.ID, "prefixes", len(ranges))
	}
}

// sameCIDRs compares two CIDR sets, ignoring order, duplicates and spelling.
func sameCIDRs(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, s := range in {
			if p, err := netip.ParsePrefix(s); err == nil {
				s = p.Masked().String()
			}
			out = append(out, s)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}
