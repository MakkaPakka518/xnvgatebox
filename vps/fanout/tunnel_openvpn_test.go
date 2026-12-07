package main

import (
	"strings"
	"testing"
)

func TestOpenVPNSupportsDataCiphers(t *testing.T) {
	cases := []struct {
		version string
		want    bool
	}{
		{"OpenVPN 2.4.12 x86_64-pc-linux-gnu [SSL (OpenSSL)]", false},
		{"OpenVPN 2.5.9 x86_64-pc-linux-gnu [SSL (OpenSSL)]", true},
		{"OpenVPN 2.6.12 x86_64-pc-linux-gnu [SSL (OpenSSL)]", true},
		{"OpenVPN 3.0.0", true},
		{"unexpected output", false},
	}
	for _, tc := range cases {
		if got := openvpnSupportsDataCiphers(tc.version); got != tc.want {
			t.Errorf("openvpnSupportsDataCiphers(%q)=%v want %v", tc.version, got, tc.want)
		}
	}
}

func TestSanitizeOpenVPNConfigRemovesDataCiphers(t *testing.T) {
	config := "client\r\nproto tcp\r\ndata-ciphers AES-128-CBC\r\ncipher AES-128-CBC\r\n"
	got := sanitizeOpenVPNConfig(config)
	if strings.Contains(strings.ToLower(got), "data-ciphers") {
		t.Fatalf("data-ciphers not removed: %q", got)
	}
	if !strings.Contains(got, "cipher AES-128-CBC") || !strings.Contains(got, "proto tcp") {
		t.Fatalf("unrelated config removed: %q", got)
	}
}
