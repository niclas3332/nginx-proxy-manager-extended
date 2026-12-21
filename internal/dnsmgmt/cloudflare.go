package dnsmgmt

import (
	"context"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/cfapi"
)

// newCloudflare is the default provider factory: Cloudflare only.
func newCloudflare(provider string, values map[string]string) (Provider, error) {
	if provider != ProviderCloudflare {
		return nil, ErrUnsupported
	}
	c, err := cfapi.New(values)
	if err != nil {
		return nil, err
	}
	return cloudflare{c}, nil
}

// NewCloudflareProvider returns the Cloudflare provider of a client (tests use a client with WithBaseURL).
func NewCloudflareProvider(c *cfapi.Client) Provider { return cloudflare{c} }

type cloudflare struct{ c *cfapi.Client }

func fromCF(r cfapi.Record) Record {
	return Record{ID: r.ID, Type: r.Type, Name: r.Name, Content: r.Content, Proxied: r.Proxied, Proxiable: r.Proxiable,
		TTL: r.TTL, Comment: r.Comment, ModifiedOn: r.ModifiedOn}
}

func (p cloudflare) ListZones(ctx context.Context) ([]Zone, error) {
	list, err := p.c.ListZones(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Zone, len(list))
	for i, z := range list {
		out[i] = Zone{ID: z.ID, Name: z.Name, Status: z.Status}
	}
	return out, nil
}

func (p cloudflare) ListRecords(ctx context.Context, zoneID string) ([]Record, error) {
	list, err := p.c.ListRecords(ctx, zoneID, "")
	if err != nil {
		return nil, err
	}
	out := make([]Record, len(list))
	for i, r := range list {
		out[i] = fromCF(r)
	}
	return out, nil
}

func input(r Record, comment bool) cfapi.RecordInput {
	proxied := r.Proxied
	in := cfapi.RecordInput{Type: r.Type, Name: r.Name, Content: r.Content, TTL: r.TTL, Proxied: &proxied}
	if comment {
		c := r.Comment
		in.Comment = &c
	}
	return in
}

func (p cloudflare) CreateRecord(ctx context.Context, zoneID string, r Record) (Record, error) {
	out, err := p.c.CreateRecord(ctx, zoneID, input(r, true))
	return fromCF(out), err
}

func (p cloudflare) UpdateRecord(ctx context.Context, zoneID string, r Record, setComment bool) (Record, error) {
	out, err := p.c.UpdateRecord(ctx, zoneID, r.ID, input(r, setComment))
	return fromCF(out), err
}

func (p cloudflare) DeleteRecord(ctx context.Context, zoneID, recordID string) error {
	return p.c.DeleteRecord(ctx, zoneID, recordID)
}

func (p cloudflare) SetProxied(ctx context.Context, zoneID, recordID string, proxied bool) (Record, error) {
	out, err := p.c.SetProxied(ctx, zoneID, recordID, proxied)
	return fromCF(out), err
}
