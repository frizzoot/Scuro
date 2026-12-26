package app

import "testing"

// LoginPortCases: the CLI (pickSSHPort) and the dashboard (sshPortFor,
// the New VM actions) both take their login port from LoginPort.
var LoginPortCases = []struct {
	Ports     []int
	Port      int
	Confirmed bool
}{
	{nil, 0, false},
	{[]int{22}, 22, true},
	{[]int{8080, 2222}, 2222, true},
	{[]int{8080, 22, 2222}, 22, true},
	{[]int{8080}, 8080, false},
	{[]int{80, 443}, 0, false},
}

func TestLoginPort(t *testing.T) {
	for _, c := range LoginPortCases {
		port, ok := LoginPort(c.Ports)
		if port != c.Port || ok != c.Confirmed {
			t.Errorf("%v: got %d %v, want %d %v", c.Ports, port, ok, c.Port, c.Confirmed)
		}
	}
}
