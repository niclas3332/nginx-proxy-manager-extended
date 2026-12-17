package notify

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
)

const (
	expiryFirstRun = 2 * time.Minute
	expiryInterval = 6 * time.Hour
	expiryCritical = 3 * 24 * time.Hour
)

// expiryLoop runs checkExpiry 2 minutes after the start and then every 6 hours until ctx ends.
func (s *Service) expiryLoop(ctx context.Context) {
	wait := expiryFirstRun
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if err := s.checkExpiry(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("checking certificate expiry failed", "error", err)
		}
		wait = expiryInterval
	}
}

// checkExpiry publishes cert.expiring for every certificate with a PEM that expires within the
// cert_expiry_days setting or is already expired (Ruling 19). The key is <id>:<not_after unix>:<stage>: a
// renewed certificate is a new key, and each stage (warning, critical at 3 days or less, expired) notifies
// once even when the rule never repeats.
func (s *Service) checkExpiry(ctx context.Context) error {
	if s.certs == nil {
		return nil
	}
	st, err := s.repo.LoadSettings(ctx)
	if err != nil {
		return err
	}
	list, err := s.certs.ListCertificates(ctx)
	if err != nil {
		return err
	}
	var hostList []hostRef
	if s.hosts != nil {
		hs, err := s.hosts.ListHosts(ctx)
		if err != nil {
			s.log.Error("listing hosts for the expiry check failed, events carry no hosts", "error", err)
		}
		for _, h := range hs {
			hostList = append(hostList, hostRef{id: h.ID, certID: h.CertificateID})
		}
	}
	now := s.now()
	for _, c := range list {
		if !c.Ready() || c.NotAfter.IsZero() {
			continue
		}
		left := c.NotAfter.Sub(now)
		if left > time.Duration(st.CertExpiryDays)*24*time.Hour {
			continue
		}
		var hostIDs []string
		for _, h := range hostList {
			if h.certID == c.ID {
				hostIDs = append(hostIDs, h.id)
			}
		}
		days := max(int(left/(24*time.Hour)), 0)
		stage := "warning"
		switch {
		case left <= 0:
			stage = "expired"
		case left <= expiryCritical:
			stage = "critical"
		}
		e := events.Event{
			Type: events.CertExpiring,
			Key:  c.ID + ":" + strconv.FormatInt(c.NotAfter.Unix(), 10) + ":" + stage,
			Fields: map[string]string{
				"certificate_id": c.ID, "certificate_name": c.Name, "domains": strings.Join(c.Domains, ","),
				"not_after": c.NotAfter.UTC().Format(time.RFC3339), "days_left": strconv.Itoa(days),
			},
			HostIDs: hostIDs,
			Path:    "/certificates/" + c.ID,
		}
		if stage == "expired" {
			e.Severity = events.Critical
			e.Title = "Certificate expired: " + c.Name
			e.Message = "The certificate " + c.Name + " expired on " + e.Fields["not_after"] + "."
		} else {
			e.Severity = events.Warning
			if stage == "critical" {
				e.Severity = events.Critical
			}
			e.Title = "Certificate expires in " + strconv.Itoa(days) + " days: " + c.Name
			e.Message = "The certificate " + c.Name + " expires on " + e.Fields["not_after"] + "."
		}
		s.Publish(e)
	}
	return nil
}

type hostRef struct{ id, certID string }
