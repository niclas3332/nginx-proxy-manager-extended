package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
)

var (
	telegramBaseURL = "https://api.telegram.org"
	pushoverURL     = "https://api.pushover.net/1/messages.json"
)

const maxProviderText = 200

func sendWebhook(ctx context.Context, env *sendEnv, ch Channel, m Message) error {
	tmpl, contentType, err := webhookTemplate(ch)
	if err != nil {
		return &SendError{Text: "invalid template", Permanent: true}
	}
	body, err := renderTemplate(tmpl, m.Data)
	if err != nil {
		return &SendError{Text: "invalid template", Permanent: true}
	}
	hdr := http.Header{}
	if name := ch.Config["header_name"]; name != "" {
		hdr.Set(name, ch.Secrets["header_value"])
	}
	status, _, err := postBody(ctx, env.HTTP, ch.Secrets["url"], contentType, body, hdr)
	if err != nil {
		return err
	}
	return statusError(status)
}

func severityPriority(s events.Severity, info, warning, critical int) int {
	switch s {
	case events.Critical:
		return critical
	case events.Warning:
		return warning
	}
	return info
}

func postJSON(ctx context.Context, env *sendEnv, target string, payload any, hdr http.Header) (int, []byte, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, &SendError{Text: "invalid message", Permanent: true}
	}
	return postBody(ctx, env.HTTP, target, "application/json", b, hdr)
}

func sendNtfy(ctx context.Context, env *sendEnv, ch Channel, m Message) error {
	payload := map[string]any{
		"topic":    ch.Secrets["topic"],
		"title":    truncateRunes(m.Title, 250),
		"message":  truncateRunes(m.Body, 4000),
		"priority": severityPriority(m.Severity, 3, 4, 5),
		"tags":     []string{"npme", string(m.Severity)},
	}
	if m.URL != "" {
		payload["click"] = m.URL
	}
	hdr := http.Header{}
	if t := ch.Secrets["token"]; t != "" {
		hdr.Set("Authorization", "Bearer "+t)
	}
	status, _, err := postJSON(ctx, env, ch.Config["server_url"]+"/", payload, hdr)
	if err != nil {
		return err
	}
	return statusError(status)
}

func sendGotify(ctx context.Context, env *sendEnv, ch Channel, m Message) error {
	payload := map[string]any{
		"title":    truncateRunes(m.Title, 250),
		"message":  truncateRunes(m.Body, 4000),
		"priority": severityPriority(m.Severity, 2, 5, 8),
	}
	if m.URL != "" {
		payload["extras"] = map[string]any{"client::notification": map[string]any{"click": map[string]any{"url": m.URL}}}
	}
	hdr := http.Header{"X-Gotify-Key": {ch.Secrets["app_token"]}}
	status, _, err := postJSON(ctx, env, ch.Config["server_url"]+"/message", payload, hdr)
	if err != nil {
		return err
	}
	return statusError(status)
}

func sendTelegram(ctx context.Context, env *sendEnv, ch Channel, m Message) error {
	payload := map[string]any{
		"chat_id":              ch.Config["chat_id"],
		"text":                 truncateRunes(m.Title+"\n\n"+m.Body, 4096),
		"disable_notification": m.Severity == events.Info,
		"link_preview_options": map[string]any{"is_disabled": true},
	}
	target := telegramBaseURL + "/bot" + ch.Secrets["bot_token"] + "/sendMessage"
	status, head, err := postJSON(ctx, env, target, payload, nil)
	if err != nil {
		return err
	}
	var ans struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if json.Unmarshal(head, &ans) == nil && ans.OK && status/100 == 2 {
		return nil
	}
	if ans.Description != "" {
		return &SendError{Text: providerText(ans.Description, ch), Permanent: permanentStatus(status)}
	}
	if e := statusError(status); e != nil {
		return e
	}
	return &SendError{Text: "unexpected answer"}
}

func sendPushover(ctx context.Context, env *sendEnv, ch Channel, m Message) error {
	form := url.Values{
		"token":    {ch.Secrets["app_token"]},
		"user":     {ch.Secrets["user_key"]},
		"title":    {truncateRunes(m.Title, 250)},
		"message":  {truncateRunes(m.Body, 1024)},
		"priority": {strconv.Itoa(severityPriority(m.Severity, -1, 0, 1))},
	}
	if d := ch.Config["device"]; d != "" {
		form.Set("device", d)
	}
	if m.URL != "" {
		form.Set("url", truncateRunes(m.URL, 512))
		form.Set("url_title", "Open in npme")
	}
	status, head, err := postBody(ctx, env.HTTP, pushoverURL, "application/x-www-form-urlencoded", []byte(form.Encode()), nil)
	if err != nil {
		return err
	}
	var ans struct {
		Status int      `json:"status"`
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(head, &ans) == nil && ans.Status == 1 && status/100 == 2 {
		return nil
	}
	if len(ans.Errors) > 0 {
		return &SendError{Text: providerText(strings.Join(ans.Errors, "; "), ch), Permanent: permanentStatus(status)}
	}
	if e := statusError(status); e != nil {
		return e
	}
	return &SendError{Text: "unexpected answer"}
}

func permanentStatus(status int) bool {
	return status >= 400 && status < 500 && status != 408 && status != 429
}

// providerText is a description the provider sent: scrubbed of the channel's secrets, single line, cut.
func providerText(s string, ch Channel) string {
	s = certs.Scrub(s, ch.Secrets)
	s = strings.Join(strings.Fields(s), " ")
	return truncateRunes(s, maxProviderText)
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
