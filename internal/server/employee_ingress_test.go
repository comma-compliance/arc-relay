package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEmployeeIngress(t *testing.T) {
	const base = "https://mcp.example"
	const registration = "odoo-catalog-staging-user-pilot"
	const endpoint = "/mcp/" + registration
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	for _, bad := range []string{"", "other"} {
		if _, err := employeeIngress(next, base, bad); err == nil {
			t.Fatal("invalid registration accepted")
		}
	}
	h, err := employeeIngress(next, base, registration)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, url string
		want        int
	}{
		{"GET", base + "/.well-known/oauth-authorization-server", 204},
		{"GET", base + "/.well-known/oauth-protected-resource" + endpoint, 204},
		{"POST", base + endpoint, 204}, {"GET", base + endpoint, 404}, {"POST", base + endpoint + "2", 404},
		{"GET", base + "/api/servers", 404}, {"GET", "https://other.example/login", 404},
		{"GET", base + "/authorize", 204}, {"POST", base + "/oauth/authorize", 204}, {"POST", base + "/register", 204}, {"POST", base + "/token", 204},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.url, nil))
		if w.Code != tc.want {
			t.Errorf("%s: %d", tc.url, w.Code)
		}
	}
	req := httptest.NewRequest("POST", base+endpoint, nil)
	req.ContentLength = 13 << 20
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 413 {
		t.Fatal(w.Code)
	}
}
func TestEmployeeAdmission(t *testing.T) {
	for _, tc := range []struct {
		path  string
		burst int
	}{{"/register", 2}, {"/token", 4}, {"/login", 6}, {"/mcp/odoo-catalog-staging-user-pilot", 40}} {
		calls := 0
		h, err := employeeIngress(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }), "https://mcp.example", "odoo-catalog-staging-user-pilot")
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i <= tc.burst; i++ {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("POST", "https://mcp.example"+tc.path, nil))
			if i == tc.burst && (w.Code != 429 || calls != tc.burst) {
				t.Fatal("admission limit was not applied")
			}
		}
	}
}

func TestEmployeeConcurrency(t *testing.T) {
	const base = "https://mcp.example"
	const name = "odoo-catalog-staging-user-pilot"
	entered := make(chan struct{}, 13)
	release := make(chan struct{})
	handler, err := employeeIngress(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(204)
	}), base, name)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 13)
	run := func() {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("POST", base+"/mcp/"+name, nil))
		done <- w.Code
	}
	for i := 0; i < 12; i++ {
		go run()
	}
	for i := 0; i < 12; i++ {
		select {
		case <-entered:
		case <-done:
			close(release)
			t.Fatal("early rejection")
		}
	}
	go run()
	select {
	case code := <-done:
		if code != 429 {
			t.Errorf("busy response %d", code)
		}
	case <-entered:
		close(release)
		t.Fatal("exceeded capacity")
	}
	close(release)
	for i := 0; i < 12; i++ {
		if <-done != 204 {
			t.Fatal("accepted request failed")
		}
	}
	run()
	if <-done != 204 {
		t.Fatal("capacity not restored")
	}
}

func TestPCStagingRegistration(t *testing.T) {
	for name, want := range map[string]bool{
		"odoo-pc-assessment-staging-user-pilot":    true,
		"odoo-pc-assessment-staging":               false,
		"odoo-pc-assessment-production-user-pilot": false,
	} {
		if employeeRegistration.MatchString(name) != want || odooOriginRegistration(name) != want {
			t.Errorf("unexpected PC assessment registration policy for %s", name)
		}
	}
}
