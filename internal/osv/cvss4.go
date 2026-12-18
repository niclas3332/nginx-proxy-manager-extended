package osv

import (
	"errors"
	"math"
	"strings"
)

// CVSS 4.0 base/threat/environmental score: a port of the FIRST reference calculator (cvss_score.js, see the
// source note in cvss4_table.go) following section 8 of the specification (MacroVector lookup, then the
// severity distance to the next lower MacroVectors).

var errVector4 = errors.New("invalid CVSS 4 vector")

var cvss4Values = map[string]string{
	"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
	"VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN",
	"E": "XAPU", "CR": "XHML", "IR": "XHML", "AR": "XHML",
	"MAV": "XNALP", "MAC": "XLH", "MAT": "XNP", "MPR": "XNLH", "MUI": "XNPA",
	"MVC": "XHLN", "MVI": "XHLN", "MVA": "XHLN", "MSC": "XHLN", "MSI": "XSHLN", "MSA": "XSHLN",
	"S": "XNP", "AU": "XNY", "R": "XAUI", "V": "XDC", "RE": "XLMH", "U": "X",
}

var cvss4Mandatory = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}

var (
	cvss4AV = map[string]float64{"N": 0, "A": 0.1, "L": 0.2, "P": 0.3}
	cvss4PR = map[string]float64{"N": 0, "L": 0.1, "H": 0.2}
	cvss4UI = map[string]float64{"N": 0, "P": 0.1, "A": 0.2}
	cvss4AC = map[string]float64{"L": 0, "H": 0.1}
	cvss4AT = map[string]float64{"N": 0, "P": 0.1}
	cvss4V  = map[string]float64{"H": 0, "L": 0.1, "N": 0.2}
	cvss4SC = map[string]float64{"H": 0.1, "L": 0.2, "N": 0.3}
	cvss4SI = map[string]float64{"S": 0, "H": 0.1, "L": 0.2, "N": 0.3}
	cvss4R  = map[string]float64{"H": 0, "M": 0.1, "L": 0.2}
)

// CVSS4Score computes the CVSS 4.0 score of a vector string. The eleven base metrics are required; threat,
// environmental and supplemental metrics are optional (X = not defined, with the specification defaults).
func CVSS4Score(vector string) (float64, error) {
	parts := strings.Split(vector, "/")
	if len(parts) < 12 || parts[0] != "CVSS:4.0" {
		return 0, errVector4
	}
	vec := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok || k == "" || v == "" {
			return 0, errVector4
		}
		allowed, known := cvss4Values[k]
		if !known || len(v) != 1 || !strings.Contains(allowed, v) {
			if !(k == "U" && isCVSS4U(v)) {
				return 0, errVector4
			}
		}
		if _, dup := vec[k]; dup {
			return 0, errVector4
		}
		vec[k] = v
	}
	for _, k := range cvss4Mandatory {
		if _, ok := vec[k]; !ok {
			return 0, errVector4
		}
	}
	m := func(metric string) string {
		sel := vec[metric]
		switch metric {
		case "E":
			if sel == "" || sel == "X" {
				return "A"
			}
		case "CR", "IR", "AR":
			if sel == "" || sel == "X" {
				return "H"
			}
		}
		if mod, ok := vec["M"+metric]; ok && mod != "X" {
			return mod
		}
		return sel
	}

	// MacroVector
	var eq1, eq2, eq3, eq4, eq5, eq6 byte
	switch {
	case m("AV") == "N" && m("PR") == "N" && m("UI") == "N":
		eq1 = '0'
	case (m("AV") == "N" || m("PR") == "N" || m("UI") == "N") && m("AV") != "P":
		eq1 = '1'
	default:
		eq1 = '2'
	}
	if m("AC") == "L" && m("AT") == "N" {
		eq2 = '0'
	} else {
		eq2 = '1'
	}
	switch {
	case m("VC") == "H" && m("VI") == "H":
		eq3 = '0'
	case m("VC") == "H" || m("VI") == "H" || m("VA") == "H":
		eq3 = '1'
	default:
		eq3 = '2'
	}
	switch {
	case m("MSI") == "S" || m("MSA") == "S":
		eq4 = '0'
	case m("SC") == "H" || m("SI") == "H" || m("SA") == "H":
		eq4 = '1'
	default:
		eq4 = '2'
	}
	switch m("E") {
	case "A":
		eq5 = '0'
	case "P":
		eq5 = '1'
	default:
		eq5 = '2'
	}
	if (m("CR") == "H" && m("VC") == "H") || (m("IR") == "H" && m("VI") == "H") || (m("AR") == "H" && m("VA") == "H") {
		eq6 = '0'
	} else {
		eq6 = '1'
	}

	// No impact on any system.
	allNone := true
	for _, k := range []string{"VC", "VI", "VA", "SC", "SI", "SA"} {
		if m(k) != "N" {
			allNone = false
		}
	}
	if allNone {
		return 0, nil
	}

	mv := string([]byte{eq1, eq2, eq3, eq4, eq5, eq6})
	value, ok := cvss4Lookup[mv]
	if !ok {
		return 0, errVector4
	}
	score := func(a, b, c, d, e, f byte) float64 {
		if v, ok := cvss4Lookup[string([]byte{a, b, c, d, e, f})]; ok {
			return v
		}
		return math.NaN()
	}
	s1 := score(eq1+1, eq2, eq3, eq4, eq5, eq6)
	s2 := score(eq1, eq2+1, eq3, eq4, eq5, eq6)
	var s36 float64
	switch {
	case eq3 == '1' && eq6 == '1', eq3 == '0' && eq6 == '1':
		s36 = score(eq1, eq2, eq3+1, eq4, eq5, eq6)
	case eq3 == '1' && eq6 == '0':
		s36 = score(eq1, eq2, eq3, eq4, eq5, eq6+1)
	case eq3 == '0' && eq6 == '0':
		l := score(eq1, eq2, eq3, eq4, eq5, eq6+1)
		r := score(eq1, eq2, eq3+1, eq4, eq5, eq6)
		if l > r {
			s36 = l
		} else {
			s36 = r
		}
	default:
		s36 = score(eq1, eq2, eq3+1, eq4, eq5, eq6+1)
	}
	s4 := score(eq1, eq2, eq3, eq4+1, eq5, eq6)
	s5 := score(eq1, eq2, eq3, eq4, eq5+1, eq6)

	// Highest-severity vectors of the MacroVector, composed; the first one at least as severe as the vector.
	var maxVectors []string
	for _, a := range cvss4MaxComposed.eq1[eq1] {
		for _, b := range cvss4MaxComposed.eq2[eq2] {
			for _, c := range cvss4MaxComposed.eq3eq6[eq3][eq6] {
				for _, d := range cvss4MaxComposed.eq4[eq4] {
					for _, e := range cvss4MaxComposed.eq5[eq5] {
						maxVectors = append(maxVectors, a+b+c+d+e)
					}
				}
			}
		}
	}
	var dAV, dPR, dUI, dAC, dAT, dVC, dVI, dVA, dSC, dSI, dSA, dCR, dIR, dAR float64
	for _, mvec := range maxVectors {
		mx := map[string]string{}
		for _, p := range strings.Split(strings.TrimSuffix(mvec, "/"), "/") {
			k, v, _ := strings.Cut(p, ":")
			mx[k] = v
		}
		dAV = cvss4AV[m("AV")] - cvss4AV[mx["AV"]]
		dPR = cvss4PR[m("PR")] - cvss4PR[mx["PR"]]
		dUI = cvss4UI[m("UI")] - cvss4UI[mx["UI"]]
		dAC = cvss4AC[m("AC")] - cvss4AC[mx["AC"]]
		dAT = cvss4AT[m("AT")] - cvss4AT[mx["AT"]]
		dVC = cvss4V[m("VC")] - cvss4V[mx["VC"]]
		dVI = cvss4V[m("VI")] - cvss4V[mx["VI"]]
		dVA = cvss4V[m("VA")] - cvss4V[mx["VA"]]
		dSC = cvss4SC[m("SC")] - cvss4SC[mx["SC"]]
		dSI = cvss4SI[m("SI")] - cvss4SI[mx["SI"]]
		dSA = cvss4SI[m("SA")] - cvss4SI[mx["SA"]]
		dCR = cvss4R[m("CR")] - cvss4R[mx["CR"]]
		dIR = cvss4R[m("IR")] - cvss4R[mx["IR"]]
		dAR = cvss4R[m("AR")] - cvss4R[mx["AR"]]
		if dAV < 0 || dPR < 0 || dUI < 0 || dAC < 0 || dAT < 0 || dVC < 0 || dVI < 0 || dVA < 0 ||
			dSC < 0 || dSI < 0 || dSA < 0 || dCR < 0 || dIR < 0 || dAR < 0 {
			continue
		}
		break
	}
	cur1 := dAV + dPR + dUI
	cur2 := dAC + dAT
	cur36 := dVC + dVI + dVA + dCR + dIR + dAR
	cur4 := dSC + dSI + dSA

	const step = 0.1
	max1 := cvss4MaxSeverity.eq1[eq1] * step
	max2 := cvss4MaxSeverity.eq2[eq2] * step
	max36 := cvss4MaxSeverity.eq3eq6[eq3][eq6] * step
	max4 := cvss4MaxSeverity.eq4[eq4] * step

	n := 0
	sum := 0.0
	if a := value - s1; !math.IsNaN(a) {
		n++
		sum += a * (cur1 / max1)
	}
	if a := value - s2; !math.IsNaN(a) {
		n++
		sum += a * (cur2 / max2)
	}
	if a := value - s36; !math.IsNaN(a) {
		n++
		sum += a * (cur36 / max36)
	}
	if a := value - s4; !math.IsNaN(a) {
		n++
		sum += a * (cur4 / max4)
	}
	if a := value - s5; !math.IsNaN(a) {
		n++ // EQ5 always contributes 0
	}
	if n > 0 {
		value -= sum / float64(n)
	}
	value = math.Min(math.Max(value, 0), 10)
	return math.Round(value*10) / 10, nil
}

// isCVSS4U accepts the Provider Urgency values Clear, Green, Amber and Red.
func isCVSS4U(v string) bool {
	switch v {
	case "Clear", "Green", "Amber", "Red":
		return true
	}
	return false
}
