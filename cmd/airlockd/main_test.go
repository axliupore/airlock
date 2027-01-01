package main

import "testing"

func TestIsLoopbackAddr(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:8080": true,
		"[::1]:8080":     true,
		"localhost:8080": true,
		":8080":          false,
		"0.0.0.0:8080":   false,
		"[::]:8080":      false,
		"10.0.0.5:8080":  false,
		"not-an-addr":    false,
	}
	for addr, want := range cases {
		if got := isLoopbackAddr(addr); got != want {
			t.Errorf("isLoopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestIsWildcardAddr(t *testing.T) {
	cases := map[string]bool{
		":8080":          true,
		"0.0.0.0:8080":   true,
		"[::]:8080":      true,
		"127.0.0.1:8080": false,
		"localhost:8080": false,
		"10.0.0.5:8080":  false,
	}
	for addr, want := range cases {
		if got := isWildcardAddr(addr); got != want {
			t.Errorf("isWildcardAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}
