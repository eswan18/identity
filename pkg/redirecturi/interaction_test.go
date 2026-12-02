package redirecturi

import "testing"

func TestNeedsUserInteraction(t *testing.T) {
	tests := []struct {
		uri  string
		want bool
	}{
		{"https://app.example.com/callback", false},
		{"https://staging.footstrike.run/auth/callback", false},
		{"footstrike://oauth/callback", true},     // private-use scheme: any app can claim it
		{"com.example.app:/oauth2redirect", true}, // reverse-domain private-use scheme
		{"http://127.0.0.1:53124/callback", true}, // loopback: any local program
		{"http://localhost:8080/callback", true},
		{"http://[::1]:8080/callback", true},
		{"https://localhost/callback", true},
		{"https://127.0.0.1/callback", true},
		{"https://0x7f.1/callback", true}, // numeric host browsers may read as loopback
		{"http://app.example.com/callback", true},
		{"::not a uri::", true},
	}
	for _, tt := range tests {
		if got := NeedsUserInteraction(tt.uri); got != tt.want {
			t.Errorf("NeedsUserInteraction(%q) = %v, want %v", tt.uri, got, tt.want)
		}
	}
}
