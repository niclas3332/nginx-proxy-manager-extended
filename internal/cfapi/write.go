package cfapi

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxErrorText is the longest Cloudflare error text an APIError keeps.
const maxErrorText = 200

// APIError is an error answer of the Cloudflare API (not 401, 403 or 404) with the first error Cloudflare names. The
// message is scrubbed of every credential value and cut to 200 characters; it never holds the URL or the body.
type APIError struct {
	Status  int
	Code    int    // Cloudflare's error code (0 = none)
	Message string // Cloudflare's error text, scrubbed ("" = none)
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("the Cloudflare API answered HTTP %d", e.Status)
	}
	if e.Code != 0 {
		return fmt.Sprintf("the Cloudflare API answered HTTP %d: %s (code %d)", e.Status, e.Message, e.Code)
	}
	return fmt.Sprintf("the Cloudflare API answered HTTP %d: %s", e.Status, e.Message)
}

// apiError reads the errors of an error answer.
func (c *Client) apiError(status int, raw []byte) error {
	var env struct {
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	e := &APIError{Status: status}
	if json.Unmarshal(raw, &env) == nil && len(env.Errors) > 0 {
		e.Code = env.Errors[0].Code
		e.Message = c.scrub(env.Errors[0].Message)
	}
	return e
}

// scrub removes every credential value (at least 6 bytes) and control characters from a text of Cloudflare and cuts
// it to maxErrorText bytes.
func (c *Client) scrub(msg string) string {
	vals := make([]string, 0, len(c.values))
	for _, v := range c.values {
		if v = strings.TrimSpace(v); len(v) >= 6 {
			vals = append(vals, v)
		}
	}
	slices.SortFunc(vals, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	for _, v := range vals {
		msg = strings.ReplaceAll(msg, v, "***")
	}
	msg = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(msg, ""))
	msg = strings.TrimSpace(msg)
	if len(msg) > maxErrorText {
		cut := maxErrorText
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut]
	}
	return msg
}

// RecordInput is the body of a record create or overwrite. On an update, Comment, Tags and Settings left out (nil)
// are taken from the stored record (UpdateRecord reads it first), so the PUT never clears them.
type RecordInput struct {
	Type     string          `json:"type"`
	Name     string          `json:"name"`
	Content  string          `json:"content"`
	TTL      int             `json:"ttl"`
	Proxied  *bool           `json:"proxied,omitempty"`
	Comment  *string         `json:"comment,omitempty"`
	Tags     []string        `json:"tags,omitempty"`
	Settings json.RawMessage `json:"settings,omitempty"`
}

// GetRecord reads one record.
func (c *Client) GetRecord(ctx context.Context, zoneID, recordID string) (Record, error) {
	if !validID(zoneID) || !validID(recordID) {
		return Record{}, ErrNotFound
	}
	var out Record
	if _, err := c.Do(ctx, http.MethodGet, "/zones/"+zoneID+"/dns_records/"+recordID, nil, nil, false, &out); err != nil {
		return Record{}, err
	}
	return out, nil
}

// keptSettings are the stored settings for a record of type typ: flatten_cname only stays on a CNAME (Cloudflare
// refuses it on other types); the other settings stay as they are.
func keptSettings(raw json.RawMessage, typ string) json.RawMessage {
	if len(raw) == 0 || strings.EqualFold(typ, "CNAME") {
		return raw
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return raw
	}
	if _, ok := m["flatten_cname"]; !ok {
		return raw
	}
	delete(m, "flatten_cname")
	if len(m) == 0 {
		return nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return b
}

// CreateRecord creates a record in the zone.
func (c *Client) CreateRecord(ctx context.Context, zoneID string, in RecordInput) (Record, error) {
	if !validID(zoneID) {
		return Record{}, ErrNotFound
	}
	var out Record
	if _, err := c.Do(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", nil, in, false, &out); err != nil {
		return Record{}, err
	}
	return out, nil
}

// UpdateRecord overwrites a record (PUT with the whole record), so a type change (CNAME → A) works too. It reads the
// record first and sends its comment, tags and settings back unchanged where in leaves them out (nil).
func (c *Client) UpdateRecord(ctx context.Context, zoneID, recordID string, in RecordInput) (Record, error) {
	cur, err := c.GetRecord(ctx, zoneID, recordID)
	if err != nil {
		return Record{}, err
	}
	if in.Comment == nil {
		in.Comment = &cur.Comment
	}
	if in.Tags == nil {
		in.Tags = cur.Tags
	}
	if in.Settings == nil {
		in.Settings = keptSettings(cur.Settings, in.Type)
	}
	var out Record
	if _, err := c.Do(ctx, http.MethodPut, "/zones/"+zoneID+"/dns_records/"+recordID, nil, in, false, &out); err != nil {
		return Record{}, err
	}
	return out, nil
}

// SetProxied turns Cloudflare's proxy of a record on or off (PATCH of the proxied field only).
func (c *Client) SetProxied(ctx context.Context, zoneID, recordID string, proxied bool) (Record, error) {
	return c.patch(ctx, zoneID, recordID, map[string]any{"proxied": proxied})
}

// SetComment changes the comment of a record (PATCH of the comment field only; content, proxied, TTL, tags and
// settings stay).
func (c *Client) SetComment(ctx context.Context, zoneID, recordID, comment string) (Record, error) {
	return c.patch(ctx, zoneID, recordID, map[string]any{"comment": comment})
}

func (c *Client) patch(ctx context.Context, zoneID, recordID string, body map[string]any) (Record, error) {
	if !validID(zoneID) || !validID(recordID) {
		return Record{}, ErrNotFound
	}
	var out Record
	if _, err := c.Do(ctx, http.MethodPatch, "/zones/"+zoneID+"/dns_records/"+recordID, nil, body, false, &out); err != nil {
		return Record{}, err
	}
	return out, nil
}

// DeleteRecord removes a record.
func (c *Client) DeleteRecord(ctx context.Context, zoneID, recordID string) error {
	if !validID(zoneID) || !validID(recordID) {
		return ErrNotFound
	}
	_, err := c.Do(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+recordID, nil, nil, false, nil)
	return err
}
