package service

import "testing"

func TestValidateWorkerEndpoint(t *testing.T) {
	good := map[string]string{
		"http://127.0.0.1:9091":   "http://127.0.0.1:9091",
		"https://w1.example/":     "https://w1.example",
		"https://w1.example:9443": "https://w1.example:9443",
		"http://[::1]:9091/":      "http://[::1]:9091",
	}
	for in, want := range good {
		got, err := validateWorkerEndpoint(in)
		if err != nil || got != want {
			t.Errorf("validateWorkerEndpoint(%q) = %q, %v; want %q, nil", in, got, err, want)
		}
	}
	bad := []string{
		"",
		"ftp://w1.example",
		"w1.example:9091",
		"http://",
		"http://user:pass@w1.example",
		"http://w1.example/internal",
		"http://w1.example?x=1",
		"http://w1.example/#frag",
		"http://w1.example/ with space",
		"http://w1.example/\n",
	}
	for _, in := range bad {
		if got, err := validateWorkerEndpoint(in); err == nil {
			t.Errorf("validateWorkerEndpoint(%q) = %q, want error", in, got)
		}
	}
}
