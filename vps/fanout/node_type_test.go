package main

import "testing"

func TestNormalizeNodeType(t *testing.T) {
	cases := map[string]string{"": nodeTypeVLESSReality, "vless-reality": nodeTypeVLESSReality, "ss2022": nodeTypeSS2022, "SOCKS5": nodeTypeSOCKS5}
	for in, want := range cases {
		got, err := normalizeNodeType(in)
		if err != nil || got != want {
			t.Fatalf("normalizeNodeType(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := normalizeNodeType("openvpn"); err == nil {
		t.Fatal("unsupported node type accepted")
	}
}
