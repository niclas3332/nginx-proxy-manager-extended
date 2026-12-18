package osv

import (
	"errors"
	"math"
	"strings"
)

// Label returns the severity label, the score (highest valid CVSS 3 score; when there is none, the highest valid
// CVSS 4 score; 0 when none) and whether the record is a malicious-package report.
func Label(v Vuln) (label string, score float64, malicious bool) {
	for _, s := range v.Severity {
		if s.Type != "CVSS_V3" {
			continue
		}
		if sc, err := CVSS3BaseScore(s.Score); err == nil && sc > score {
			score = sc
		}
	}
	if score == 0 {
		for _, s := range v.Severity {
			if s.Type != "CVSS_V4" {
				continue
			}
			if sc, err := CVSS4Score(s.Score); err == nil && sc > score {
				score = sc
			}
		}
	}
	if strings.HasPrefix(v.ID, "MAL-") {
		return "critical", score, true
	}
	switch strings.ToUpper(v.DatabaseSeverity) {
	case "CRITICAL":
		return "critical", score, false
	case "HIGH":
		return "high", score, false
	case "MODERATE", "MEDIUM":
		return "medium", score, false
	case "LOW":
		return "low", score, false
	}
	switch {
	case score >= 9.0:
		return "critical", score, false
	case score >= 7.0:
		return "high", score, false
	case score >= 4.0:
		return "medium", score, false
	case score > 0:
		return "low", score, false
	}
	return "unknown", score, false
}

var errVector = errors.New("invalid CVSS 3 vector")

// CVSS3BaseScore computes the CVSS 3.0/3.1 base score of a vector; all eight base metrics are required.
func CVSS3BaseScore(vector string) (float64, error) {
	parts := strings.Split(vector, "/")
	if len(parts) < 9 || (parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1") {
		return 0, errVector
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, val, ok := strings.Cut(p, ":")
		if !ok || k == "" || val == "" {
			return 0, errVector
		}
		if _, dup := m[k]; dup {
			return 0, errVector
		}
		m[k] = val
	}
	changed := false
	switch m["S"] {
	case "U":
	case "C":
		changed = true
	default:
		return 0, errVector
	}
	av, ok1 := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac, ok2 := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	prv, ok3 := pr[m["PR"]]
	ui, ok4 := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, ok5 := cia[m["C"]]
	i, ok6 := cia[m["I"]]
	a, ok7 := cia[m["A"]]
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
		return 0, errVector
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, nil
	}
	expl := 8.22 * av * ac * prv * ui
	if changed {
		return roundUp(math.Min(1.08*(impact+expl), 10)), nil
	}
	return roundUp(math.Min(impact+expl, 10)), nil
}

// roundUp is Roundup from CVSS 3.1 Appendix A.
func roundUp(x float64) float64 {
	i := int64(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return float64(i/10000+1) / 10
}

// FixedVersion returns the smallest fixed version for the highest installed version, or "".
func FixedVersion(v Vuln, ecosystem, name string, installed []string, cmp func(a, b string) int) string {
	if len(installed) == 0 {
		return ""
	}
	top := installed[0]
	for _, s := range installed[1:] {
		if cmp(s, top) > 0 {
			top = s
		}
	}
	best := ""
	for _, a := range v.Affected {
		if a.Package.Ecosystem != ecosystem {
			continue
		}
		if ecosystem == "Packagist" {
			if !strings.EqualFold(a.Package.Name, name) {
				continue
			}
		} else if a.Package.Name != name {
			continue
		}
		for _, r := range a.Ranges {
			if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
				continue
			}
			intro, have := "", false
			for _, e := range r.Events {
				switch {
				case e.Introduced != "":
					intro, have = e.Introduced, true
				case e.Fixed != "":
					if have && cmp(intro, top) <= 0 && cmp(top, e.Fixed) < 0 && (best == "" || cmp(e.Fixed, best) < 0) {
						best = e.Fixed
					}
					have = false
				case e.LastAffected != "":
					have = false
				}
			}
		}
	}
	return best
}
