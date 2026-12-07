package main

import "testing"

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
