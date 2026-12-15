package proxy

import (
	"context"
	"log/slog"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	cloudflareV4URL = "https://www.cloudflare.com/ips-v4"
	cloudflareV6URL = "https://www.cloudflare.com/ips-v6"
)

// RefreshCloudflare refreshes the CIDRs of all cloudflare profiles with AutoUpdate once at start and
// then every `every` (default 24h if not positive), until ctx is done. fetch returns the body of a URL; bodies are untrusted and parsed strictly.
// On any fetch or parse error the old ranges stay.
func RefreshCloudflare(ctx context.Context, svc *Service, fetch func(ctx context.Context, url string) (string, error), every time.Duration, log *slog.Logger) {
	if every <= 0 {
		every = 24 * time.Hour
	}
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
	if len(ranges) > hosts.MaxCloudflareRanges {
		log.Warn("cloudflare ranges: too many prefixes, keeping old ranges", "count", len(ranges))
		return
	}
	actor := Actor{Principal: authz.Principal{Kind: authz.PrincipalAnonymous, Label: "system"}}
	n, err := svc.RefreshCloudflareRanges(ctx, actor, ranges)
	if err != nil {
		log.Warn("cloudflare ranges: update failed", "error", err)
	}
	if n > 0 {
		log.Info("cloudflare ranges updated", "profiles", n, "prefixes", len(ranges))
	}
}
