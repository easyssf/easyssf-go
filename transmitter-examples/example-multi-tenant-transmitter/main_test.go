package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/transmitter"
)

// application is the example behind a server of httptest, with the tenants acme and globex.
func application(t *testing.T) (*httptest.Server, *TenantDirectory) {
	t.Helper()
	var tenants *TenantDirectory
	var handler http.Handler
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(server.Close)
	tenants = NewTenantDirectory(context.Background(), server.URL, slog.New(slog.DiscardHandler))
	t.Cleanup(tenants.Close)
	for _, name := range []string{"acme", "globex"} {
		if _, err := tenants.Add(name, name+"-token"); err != nil {
			t.Fatal(err)
		}
	}
	endpoints, err := transmitter.NewEndpoints(tenants, tenants)
	if err != nil {
		t.Fatal(err)
	}
	handler = routes(tenants, endpoints)
	return server, tenants
}

func call(t *testing.T, method, url, token, body string) (int, map[string]any) {
	t.Helper()
	request, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	content, _ := io.ReadAll(response.Body)
	answer := map[string]any{}
	_ = json.Unmarshal(content, &answer)
	return response.StatusCode, answer
}

func TestEveryTenantIsATransmitterOfItsOwn(t *testing.T) {
	server, _ := application(t)
	status, acme := call(t, "GET", server.URL+"/.well-known/ssf-configuration/tenants/acme", "", "")
	if status != 200 || acme["issuer"] != server.URL+"/tenants/acme" || acme["jwks_uri"] != server.URL+"/tenants/acme/jwks" {
		t.Fatalf("%d %v", status, acme)
	}
	// the receiver of acme creates its stream; at globex its token is refused
	status, stream := call(t, "POST", server.URL+"/tenants/acme/streams", "acme-token", `{"delivery":{"method":"urn:ietf:rfc:8936"}}`)
	if status != 201 {
		t.Fatalf("%d %v", status, stream)
	}
	if status, _ := call(t, "GET", server.URL+"/tenants/globex/streams", "acme-token", ""); status != 401 {
		t.Fatalf("the token of acme is one at globex: %d", status)
	}
	// something happens to a user of acme: the receivers of acme learn of it, and nobody else
	status, published := call(t, "POST", server.URL+"/admin/tenants/acme/users/alice/revoke-sessions", "", "")
	if sets, _ := published["sets"].([]any); status != 200 || len(sets) != 1 {
		t.Fatalf("%d %v", status, published)
	}
	if _, elsewhere := call(t, "POST", server.URL+"/admin/tenants/globex/users/alice/revoke-sessions", "", ""); len(elsewhere["sets"].([]any)) != 0 {
		t.Fatalf("%v", elsewhere)
	}
	status, polled := call(t, "POST", server.URL+"/tenants/acme/poll/"+stream["stream_id"].(string), "acme-token", `{}`)
	if sets, _ := polled["sets"].(map[string]any); status != 200 || len(sets) != 1 {
		t.Fatalf("%d %v", status, polled)
	}
}

func TestTenantIsAddedAndRemovedWhileTheApplicationRuns(t *testing.T) {
	server, tenants := application(t)
	status, added := call(t, "POST", server.URL+"/admin/tenants/initech", "", "")
	token, _ := added["receiver_token"].(string)
	if status != 201 || token == "" || added["ssf_configuration"] != server.URL+"/.well-known/ssf-configuration/tenants/initech" {
		t.Fatalf("%d %v", status, added)
	}
	if status, _ := call(t, "POST", server.URL+"/admin/tenants/initech", "", ""); status != 409 {
		t.Fatalf("a tenant is added twice: %d", status)
	}
	if status, _ := call(t, "POST", server.URL+"/admin/tenants/Not_A_Name", "", ""); status != 400 {
		t.Fatalf("%d", status)
	}
	// a transmitter at once, with a receiver of its own
	if status, _ := call(t, "POST", server.URL+"/tenants/initech/streams", token, `{"delivery":{"method":"urn:ietf:rfc:8936"}}`); status != 201 {
		t.Fatalf("%d", status)
	}
	if status, _ := call(t, "DELETE", server.URL+"/admin/tenants/initech", "", ""); status != 204 {
		t.Fatalf("%d", status)
	}
	// its endpoints are gone, and so are its streams in the store the tenants share
	if status, _ := call(t, "GET", server.URL+"/.well-known/ssf-configuration/tenants/initech", "", ""); status != 404 {
		t.Fatalf("%d", status)
	}
	if tenants.Find("initech") != nil || len(tenants.All()) != 2 {
		t.Fatal("the tenant is still there")
	}
	again, err := tenants.Add("initech", "another-token")
	if err != nil {
		t.Fatal(err)
	}
	if streams, _ := again.Transmitter.Streams().EventStreams(context.Background()); len(streams) != 0 {
		t.Fatalf("a tenant of the same name finds %d streams of the one before", len(streams))
	}
}
