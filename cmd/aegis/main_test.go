package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aegis/internal/clock"
	"aegis/internal/jwtx"
	"aegis/internal/pki"
	"aegis/internal/proxy"
	jose "github.com/go-jose/go-jose/v4"
)

type fixture struct {
	dir, config string
	ca          pki.Pair
	robot       pki.Pair
	next        jose.JSONWebKey
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T, upstream string) fixture {
	t.Helper()
	dir := t.TempDir()
	c := clock.Real{}
	caPair, err := pki.NewCA(c, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.ParseCA(c, caPair)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ca.IssueServer([]string{"localhost", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	robot, err := ca.IssueClient("robot", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := pki.NewAssertionKey()
	if err != nil {
		t.Fatal(err)
	}
	_, nextPub, err := pki.NewAssertionKey()
	if err != nil {
		t.Fatal(err)
	}
	next, err := jwtx.PublicJWKFromPEM(nextPub)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"server.crt": server.Certificate, "server.key": server.Key, "ca.crt": caPair.Certificate,
		"assertion.key": key, "next.pub": nextPub, "revoked.txt": nil,
		"policy.yaml": []byte("rules:\n  - path_prefix: /protected\n    methods: [GET]\n    machines: [\"spiffe://aegis/service/robot\"]\n"),
	} {
		write(t, filepath.Join(dir, name), data)
	}
	config := filepath.Join(dir, "aegis.yaml")
	write(t, config, []byte(fmt.Sprintf(`listen: 127.0.0.1:0
public_url: https://localhost:8443
tls_cert: %[1]s/server.crt
tls_key: %[1]s/server.key
assertion_key: %[1]s/assertion.key
assertion_published_keys: [%[1]s/next.pub]
upstream: %[2]s
audience: app
policy: %[1]s/policy.yaml
mtls:
  listen: 127.0.0.1:0
  ca: %[1]s/ca.crt
  revocations: %[1]s/revoked.txt
`, dir, upstream)))
	return fixture{dir, config, caPair, robot, next}
}

func start(t *testing.T, config string) []net.Addr {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	addrs := make(chan []net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, config, func(a []net.Addr) { addrs <- a }) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("gateway shutdown timed out")
		}
	})
	select {
	case a := <-addrs:
		return a
	case err := <-done:
		done <- nil
		t.Fatalf("gateway failed to start: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("gateway startup timed out")
	}
	return nil
}

func TestGatewayFromConfig(t *testing.T) {
	var upstreamVerify *jwtx.Verifier
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := upstreamVerify.Verify(r.Context(), r.Header.Get(proxy.AssertionHeader), "")
		if err != nil {
			http.Error(w, "bad assertion", 401)
			return
		}
		_, _ = fmt.Fprintf(w, "%s %s", claims.Subject, r.URL.Path)
	}))
	defer upstream.Close()
	f := newFixture(t, upstream.URL)
	addrs := start(t, f.config)
	if len(addrs) != 2 {
		t.Fatalf("expected browser and mTLS listeners, got %d", len(addrs))
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(f.ca.Certificate)
	browser := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"}}}
	base := "https://" + addrs[0].String()

	res, err := browser.Get(base + "/healthz")
	if err != nil || res.StatusCode != http.StatusNoContent {
		t.Fatalf("healthz failed: %v", err)
	}
	res.Body.Close()
	res, err = browser.Get(base + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	var set jose.JSONWebKeySet
	if err = json.NewDecoder(res.Body).Decode(&set); err != nil || len(set.Keys) != 2 || set.Keys[1].KeyID != f.next.KeyID {
		t.Fatalf("JWKS did not publish the rotation key: %v", err)
	}
	res.Body.Close()
	active := set.Keys[0]
	zero := time.Duration(0)
	upstreamVerify, err = jwtx.NewVerifier(clock.Real{}, "https://localhost:8443", "app", &zero, func(_ context.Context, kid, alg string) (any, error) {
		if kid != active.KeyID || alg != "ES256" {
			return nil, fmt.Errorf("unknown key")
		}
		return active.Key, nil
	}, jose.ES256)
	if err != nil {
		t.Fatal(err)
	}

	robot, err := f.robot.TLS()
	if err != nil {
		t.Fatal(err)
	}
	machine := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{robot}}}}
	get := func(path string) (int, string) {
		t.Helper()
		res, err := machine.Get("https://" + addrs[1].String() + path)
		if err != nil {
			return 0, err.Error()
		}
		defer res.Body.Close()
		var body strings.Builder
		buf := make([]byte, 512)
		n, _ := res.Body.Read(buf)
		body.Write(buf[:n])
		return res.StatusCode, body.String()
	}
	if code, body := get("/protected"); code != 200 || body != "spiffe://aegis/service/robot /protected" {
		t.Fatalf("machine request failed: %d %s", code, body)
	}
	if code, body := get("/protected/docs/"); code != 200 || !strings.HasSuffix(body, "/protected/docs/") {
		t.Fatalf("trailing-slash request failed: %d %s", code, body)
	}
	if code, _ := get("/other"); code != 403 {
		t.Fatalf("default deny not applied: %d", code)
	}
	leaf, err := pki.ParseCertificate(f.robot.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	if err = pki.Revoke(filepath.Join(f.dir, "revoked.txt"), pki.SerialHex(leaf)); err != nil {
		t.Fatal(err)
	}
	if code, _ := get("/protected"); code == 200 {
		t.Fatal("revoked client certificate accepted")
	}
}

func TestStartupErrorsNameTheirCause(t *testing.T) {
	f := newFixture(t, "http://127.0.0.1:1")
	write(t, filepath.Join(f.dir, "policy.yaml"), []byte("rules: [{bogus: true}]"))
	err := run(context.Background(), f.config, nil)
	if err == nil || !strings.Contains(err.Error(), "invalid initial policy") || !strings.Contains(err.Error(), "bogus") {
		t.Fatalf("policy error lacks its cause: %v", err)
	}
	f = newFixture(t, "http://127.0.0.1:1")
	write(t, filepath.Join(f.dir, "next.pub"), f.ca.Certificate)
	if err = run(context.Background(), f.config, nil); err == nil || !strings.Contains(err.Error(), "published assertion key") {
		t.Fatalf("bad published key accepted: %v", err)
	}
}
