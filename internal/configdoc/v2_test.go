package configdoc

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

func TestParseV1AndV2(t *testing.T) {
	v1 := "apiVersion: npme/v1\nkind: Config\nnetworks:\n  - name: office\n    cidrs: [192.0.2.0/24]\n"
	d, err := Parse([]byte(v1))
	if err != nil || len(d.Networks) != 1 || d.Networks[0].Name != "office" {
		t.Fatalf("v1: %+v %v", d, err)
	}

	var pe *ParseError
	_, err = Parse([]byte(v1 + "settings:\n  analytics: {raw_retention_days: 30}\n"))
	if !errors.As(err, &pe) || !strings.Contains(pe.Msg, "needs apiVersion npme/v2") {
		t.Fatalf("v1 with settings: %v", err)
	}

	v2 := "apiVersion: npme/v2\nkind: Config\nsettings:\n  analytics: {raw_retention_days: 30, made_up: 1}\n"
	d, err = Parse([]byte(v2))
	if err != nil || d.Settings["analytics"]["raw_retention_days"] != 30 || d.Settings["analytics"]["made_up"] != 1 {
		t.Fatalf("v2: %+v %v", d.Settings, err)
	}

	alias := "apiVersion: npme/v2\nkind: Config\nsettings:\n  analytics: &a {raw_retention_days: 30}\n  errors: *a\n"
	if _, err := Parse([]byte(alias)); !errors.As(err, &pe) || !strings.Contains(pe.Msg, "anchors") {
		t.Fatalf("alias in settings: %v", err)
	}
}

// fakeREST answers operations from handlers: op → func(params, body) (answer, error).
type fakeREST struct {
	ops    map[string]func(params map[string]string, body any) (any, error)
	fields map[string][]string
}

func (f *fakeREST) Call(_ context.Context, op string, params map[string]string, body, out any) error {
	h, ok := f.ops[op]
	if !ok {
		return &RESTError{Status: 404, Code: "not_found", Detail: "no such operation " + op}
	}
	ans, err := h(params, body)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	b, _ := json.Marshal(ans)
	return json.Unmarshal(b, out)
}

func (f *fakeREST) BodyFields(op string) ([]string, map[string]bool) { return f.fields[op], nil }

func TestImportPartialRerun(t *testing.T) {
	sites := map[string]string{} // name → ID
	scanner := map[string]any{"enabled": false, "threshold": 5.0, "stored_invalid": false}
	r := &fakeREST{
		fields: map[string][]string{"update-scanner-settings": {"enabled", "threshold"}, "create-site": {"name"}},
		ops: map[string]func(map[string]string, any) (any, error){
			"list-sites": func(map[string]string, any) (any, error) {
				var list []map[string]string
				for name, id := range sites {
					list = append(list, map[string]string{"id": id, "name": name})
				}
				return map[string]any{"sites": list}, nil
			},
			"create-site": func(params map[string]string, body any) (any, error) {
				name := body.(map[string]any)["name"].(string)
				if params["dry_run"] != "true" {
					sites[name] = "site-" + name
				}
				return map[string]any{"site": map[string]string{"id": "site-" + name, "name": name}}, nil
			},
			"get-scanner-settings": func(map[string]string, any) (any, error) { return scanner, nil },
			"update-scanner-settings": func(params map[string]string, body any) (any, error) {
				b := body.(map[string]any)
				if params["dry_run"] == "true" {
					return b, nil
				}
				if canonical(b["threshold"]) == "1" { // only the real save fails
					return nil, &RESTError{Status: 422, Code: "invalid_input", Detail: "threshold: too low."}
				}
				scanner["enabled"], scanner["threshold"] = b["enabled"], b["threshold"]
				return b, nil
			},
		},
	}
	old := sections
	t.Cleanup(func() { sections = old })
	sections = []section{
		{key: "sites", stage: StageHosting, plan: func(_ context.Context, p *Planner, d Doc) error {
			for _, s := range d.Sites {
				it := p.Item(KindSite, s.Name)
				if id, _, ok := p.Names.ID(KindSite, s.Name); ok && id != "" {
					it.Status = StatusUnchanged
					continue
				}
				it.Status = StatusNew
				p.Names.AddPending(KindSite, s.Name)
				p.Queue(it, "create-site", nil, map[string]any{"name": s.Name}, nil)
			}
			return nil
		}},
		{key: "settings", stage: StageSettings, plan: planSettings},
	}
	doc := func(threshold int) Doc {
		return Doc{APIVersion: APIVersion, Kind: KindConfig, Sites: []Site{{Name: "docs"}},
			Settings: map[string]map[string]any{"scanner": {"enabled": true, "threshold": threshold}}}
	}
	ctx := context.Background()

	_, err := ImportV2(ctx, nil, nil, r, proxy.Actor{}, doc(1), false)
	var pe *PartialError
	if !errors.Is(err, ErrPartial) || !errors.As(err, &pe) || pe.Kind != KindSetting || pe.Name != "scanner" {
		t.Fatalf("first run: %v", err)
	}
	if d := pe.Detail("threshold: too low."); d != `Saved: sites and apps. Failed: setting "scanner": threshold: too low.` {
		t.Errorf("detail %q", d)
	}
	if sites["docs"] == "" || scanner["enabled"] != false {
		t.Fatalf("after the first run: sites %v scanner %v", sites, scanner)
	}

	res, err := ImportV2(ctx, nil, nil, r, proxy.Actor{}, doc(7), false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, it := range res.Plan.Items {
		got[it.Kind+"/"+it.Name] = it.Status
	}
	if got["site/docs"] != StatusUnchanged || got["setting/scanner"] != StatusUpdate || len(sites) != 1 {
		t.Fatalf("second run: %v sites %v", got, sites)
	}
	if scanner["enabled"] != true || canonical(scanner["threshold"]) != "7" {
		t.Fatalf("scanner settings not applied: %v", scanner)
	}
}

// An operation of stage 3–6 that fails before anything was saved answers its problem with the item named (P18 m5).
func TestImportFailureNamesItem(t *testing.T) {
	r := &fakeREST{ops: map[string]func(map[string]string, any) (any, error){
		"list-notification-channels": func(map[string]string, any) (any, error) { return map[string]any{"channels": []any{}}, nil },
		"list-notification-rules":    func(map[string]string, any) (any, error) { return map[string]any{"rules": []any{}}, nil },
		"create-notification-channel": func(params map[string]string, _ any) (any, error) {
			if params["dry_run"] == "true" {
				return map[string]any{}, nil
			}
			return nil, &RESTError{Status: 422, Code: "invalid_input", Detail: "The server does not answer."}
		},
	}}
	d := Doc{APIVersion: APIVersion, Kind: KindConfig, Notifications: &Notifications{Channels: []Channel{{Name: "Pager", Body: map[string]any{"type": "ntfy"}}}}}
	_, err := ImportV2(context.Background(), nil, nil, r, proxy.Actor{}, d, false)
	var re *RESTError
	if !errors.As(err, &re) || re.Code != "invalid_input" || re.Detail != `notification channel "Pager": The server does not answer.` {
		t.Fatalf("error: %v", err)
	}
}
