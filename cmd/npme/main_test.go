package main

import (
	"bytes"
	"regexp"
	"testing"
)

func TestGenkeyOutput(t *testing.T) {
	re := regexp.MustCompile(`^[A-Za-z0-9]{48}\n$`)
	var a, b bytes.Buffer
	if err := genkey(&a); err != nil {
		t.Fatal(err)
	}
	if err := genkey(&b); err != nil {
		t.Fatal(err)
	}
	if !re.MatchString(a.String()) {
		t.Errorf("unexpected output %q", a.String())
	}
	if a.String() == b.String() {
		t.Error("two keys are identical")
	}
}
