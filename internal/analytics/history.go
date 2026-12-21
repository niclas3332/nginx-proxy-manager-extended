package analytics

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// CollectorDoc is one accesslog-collector document: the nginx fields of one
// request plus its timestamp. Values are JSON strings, numbers or null.
type CollectorDoc map[string]json.RawMessage

// Text returns the value of key as text: a string as is, a number in its JSON
// form. null, "-", "", a missing key and every other JSON type give "".
func (d CollectorDoc) Text(key string) string {
	raw := d[key]
	if len(raw) == 0 {
		return ""
	}
	var v string
	switch raw[0] {
	case '"':
		if err := json.Unmarshal(raw, &v); err != nil {
			return ""
		}
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		v = string(raw)
	default:
		return ""
	}
	return dash(v)
}

// HistoryInput is what HistoryRow needs besides the document.
type HistoryInput struct {
	HostID   string    // the npme host the document's host is mapped to
	Snap     *Snapshot // hosts at import time (domain and privacy level)
	Settings Settings  // global analytics settings at import time
	Salt     []byte    // visitor salt of the document's UTC day, kept in memory for the job only
	Geo      *GeoIP    // nil: no lookup
	// Own are the own prefixes at import time (the traffic class TrafficOwn, see Classify).
	Own []netip.Prefix
}

// HistoryRow maps a collector document to a row (Ruling 24). It returns the
// request time and false when the row is skipped: the host's privacy level is
// off, or the agent is a bot and the settings drop bots. It fails when
// timestamp, status or the client IP is missing or invalid, a number field is
// not a number or the salt is empty. Under anonymize_after a row whose
// truncation is already due is stored truncated at once.
func HistoryRow(d CollectorDoc, in HistoryInput) (Row, time.Time, bool, error) {
	t, err := time.Parse(time.RFC3339Nano, d.Text("timestamp"))
	if err != nil {
		return Row{}, time.Time{}, false, fmt.Errorf("timestamp: %w", err)
	}
	t = t.UTC()
	if len(in.Salt) == 0 {
		return Row{}, t, false, errors.New("history row: no visitor salt")
	}
	level := in.Snap.Level(in.HostID, in.Settings)
	if level == "off" {
		return Row{}, t, false, nil
	}

	r := Request{TS: t.UnixMilli(), HostID: in.HostID}
	if r.Status, err = strconv.Atoi(d.Text("status")); err != nil {
		return Row{}, t, false, fmt.Errorf("status: %w", err)
	}
	ip, err := netip.ParseAddr(d.Text("cf_connecting_ip"))
	if err != nil {
		if ip, err = netip.ParseAddr(d.Text("remote_addr")); err != nil {
			return Row{}, t, false, fmt.Errorf("remote_addr: %w", err)
		}
	}
	r.IP = ip.Unmap()
	out := d.Text("bytes_sent")
	if out == "" {
		out = d.Text("body_bytes_sent")
	}
	if r.BytesOut, err = parseCount(out); err != nil {
		return Row{}, t, false, fmt.Errorf("bytes_sent: %w", err)
	}
	if r.RequestMS, err = parseSeconds(d.Text("request_time")); err != nil {
		return Row{}, t, false, fmt.Errorf("request_time: %w", err)
	}
	r.RequestMS = max(r.RequestMS, 0)
	if r.UpstreamMS, err = parseUpstreamTime(d.Text("upstream_response_time")); err != nil {
		return Row{}, t, false, fmt.Errorf("upstream_response_time: %w", err)
	}
	r.UpstreamAddr = clean(lastValue(d.Text("upstream")), maxUpstreamAddr)
	r.UpstreamError = r.Status == 502 || r.Status == 504
	r.LongLived = longLived(r.Status, "") // the collector has no response Content-Type: only WebSocket upgrades

	host := d.Text("http_host")
	if host == "" {
		host = d.Text("server_name")
	}
	r.Domain = clean(in.Snap.Domain(r.HostID, host, r.TS), maxField)
	path, query, _ := strings.Cut(d.Text("request_uri"), "?")
	r.Path = clean(StripPathParams(path), maxPath)
	r.Query = clean(StripQuery(query), maxQuery)
	r.Method = clean(d.Text("request_method"), maxField)
	r.UA = clean(d.Text("http_user_agent"), maxUA)
	r.Referrer, r.ReferrerDomain = cleanReferrer(d.Text("http_referer"))
	r.RequestID = clean(d.Text("request_id"), maxField)
	r.CFRay = clean(d.Text("cf_ray"), maxField)
	r.CFCountry = clean(d.Text("cf_ipcountry"), maxField)

	Classify(&r, in.Snap, in.Own) // the collector has no blk: refused by a check only as deny, misdirected or honeypot
	client := ClassifyUA(r.UA)
	if client.Bot && in.Settings.Bots == "drop" {
		return Row{}, t, false, nil
	}

	var geo Geo
	if g := (Geo{Country: d.Text("geoip2_country_code"), Region: d.Text("geoip2_data_subdivision_1_name"),
		City: d.Text("geoip2_city_name"), ASNOrg: d.Text("geoip2_asn_org")}); g.Country != "" || g.Region != "" ||
		g.City != "" || g.ASNOrg != "" || d.Text("geoip2_asn_number") != "" {
		if n, err := strconv.ParseUint(d.Text("geoip2_asn_number"), 10, 32); err == nil {
			g.ASN = uint32(n)
		}
		geo = g
	} else if in.Geo != nil {
		geo = in.Geo.Lookup(r.IP)
	}
	geo.Country = clean(geo.Country, maxField)
	geo.Region = clean(geo.Region, maxField)
	geo.City = clean(geo.City, maxField)
	geo.ASNOrg = clean(geo.ASNOrg, maxField)
	if geo.Country == "" {
		geo.Country = r.CFCountry
	}

	row := Row{Request: r, Geo: geo, Client: client}
	ipText := r.IP.String()
	row.Visitor = VisitorHash(in.Salt, ipText, r.UA, r.Domain)
	switch level {
	case "full":
		row.IP = ipText
	case "anonymous":
		row.IP, row.IPState = TruncateIP(r.IP), 1
	case "no_ip":
		row.IPState = 2
	default: // anonymize_after
		row.IP = ipText
		row.IPAnonAt = r.TS + int64(in.Settings.AnonymizeDays)*dayMS
		if row.IPAnonAt <= time.Now().UnixMilli() {
			row.IP, row.IPState = TruncateIP(r.IP), 1
		}
	}
	return row, t, true, nil
}

// HistoryDeps is what a history import uses of the analytics service.
type HistoryDeps struct {
	Writer   *Writer
	Jobs     *Jobs
	Snapshot func() *Snapshot // hosts with privacy levels; all off while the stored settings are invalid
	Settings func() Settings
	Own      func() []netip.Prefix // own prefixes of the live pipeline (traffic class own)
	Geo      *GeoIP
	Reader   *sql.DB
	KV       func(ctx context.Context, key string) (string, bool, error) // an_kv on the reader
	SetKV    func(ctx context.Context, key, value string) error          // an_kv through the writer
}
