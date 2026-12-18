package netset

import (
	"testing"

	libnetset "github.com/nadoo/netset"
)

func TestParseNFTSetConfig(t *testing.T) {
	tests := []struct {
		name       string
		value      string
		family     libnetset.Family
		familyName string
		table      string
		setName    string
	}{
		{name: "defaults", value: "proxy", family: libnetset.FamilyINet, familyName: "inet", table: "glider", setName: "proxy"},
		{name: "default family", value: "custom/proxy", family: libnetset.FamilyINet, familyName: "inet", table: "custom", setName: "proxy"},
		{name: "full", value: "ip/custom/proxy", family: libnetset.FamilyIPv4, familyName: "ip", table: "custom", setName: "proxy"},
		{name: "case insensitive family", value: "INET/custom/proxy", family: libnetset.FamilyINet, familyName: "inet", table: "custom", setName: "proxy"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config, err := parseNFTSetConfig(test.value)
			if err != nil {
				t.Fatal(err)
			}
			if config.family != test.family || config.familyName != test.familyName || config.table != test.table || config.name != test.setName {
				t.Fatalf("parseNFTSetConfig(%q) = %#v", test.value, config)
			}
		})
	}
}

func TestParseNFTSetConfigErrors(t *testing.T) {
	for _, value := range []string{"", "/proxy", "custom/", "inet//proxy", "inet/custom/proxy/extra", "unknown/custom/proxy", "inet/custom/proxy\x00"} {
		t.Run(value, func(t *testing.T) {
			if _, err := parseNFTSetConfig(value); err == nil {
				t.Fatalf("parseNFTSetConfig(%q) succeeded", value)
			}
		})
	}
}
