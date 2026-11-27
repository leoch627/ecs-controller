package cloud

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestRPCSignature(t *testing.T) {
	var received url.Values
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.URL.Query()
		_, _ = w.Write([]byte(`{"RequestId":"r-1"}`))
	}))
	defer httpServer.Close()
	client := &RPCClient{Endpoint: httpServer.URL, Version: "2014-05-26", AccessKey: "AKID", Secret: "SECRET", HTTPClient: httpServer.Client()}
	if _, err := client.Call(context.Background(), "DescribeRegions", map[string]string{"RegionId": "cn-hongkong"}); err != nil {
		t.Fatal(err)
	}
	if received.Get("Signature") == "" || received.Get("SignatureMethod") != "HMAC-SHA1" {
		t.Fatalf("missing signature fields: %v", received)
	}
	canonical := canonicalQuery(received)
	stringToSign := "GET&%2F&" + percentEncode(canonical)
	h := hmac.New(sha1.New, []byte("SECRET&"))
	_, _ = h.Write([]byte(stringToSign))
	expected := base64.StdEncoding.EncodeToString(h.Sum(nil))
	if received.Get("Signature") != expected {
		t.Fatalf("signature mismatch: got %s want %s", received.Get("Signature"), expected)
	}
}

func TestRPCTreatsCode200AsSuccess(t *testing.T) {
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"RequestId":"r-1","Code":"200","Datapoints":"[]"}`))
	}))
	defer httpServer.Close()
	client := &RPCClient{Endpoint: httpServer.URL, Version: "2019-01-01", AccessKey: "AKID", Secret: "SECRET", HTTPClient: httpServer.Client()}
	if _, err := client.Call(context.Background(), "DescribeMetricList", nil); err != nil {
		t.Fatalf("successful CMS response was treated as an error: %v", err)
	}
}

func TestRPCTreatsSuccessCodeAsSuccess(t *testing.T) {
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"RequestId":"r-1","Code":"Success","Message":"Successful!"}`))
	}))
	defer httpServer.Close()
	client := &RPCClient{Endpoint: httpServer.URL, Version: "2017-12-14", Product: "BssOpenApi", AccessKey: "AKID", Secret: "SECRET", HTTPClient: httpServer.Client()}
	if _, err := client.Call(context.Background(), "QueryAccountBalance", nil); err != nil {
		t.Fatalf("successful BSS response was treated as an error: %v", err)
	}
}

func TestRPCDoesNotRetryMutatingActions(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"Code":"InternalError","Message":"temporary"}`))
	}))
	defer server.Close()
	client := &RPCClient{Endpoint: server.URL, Version: "2014-05-26", AccessKey: "AKID", Secret: "SECRET", HTTPClient: server.Client()}
	if _, err := client.Call(context.Background(), "RunInstances", nil); err == nil {
		t.Fatal("mutating RPC unexpectedly succeeded")
	}
	if calls != 1 {
		t.Fatalf("mutating RPC was retried %d times", calls)
	}
}

// dnsTimeout mirrors the lookup failure Docker's embedded resolver reports
// when its upstream does not answer.
func dnsTimeout(*http.Request) (*http.Response, error) {
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "i/o timeout", Name: "ecs.cn-hongkong.aliyuncs.com", Server: "127.0.0.11:53", IsTimeout: true}}
}

func TestRPCTransportErrorOmitsSignedQuery(t *testing.T) {
	client := &RPCClient{Endpoint: "https://ecs.cn-hongkong.aliyuncs.com/", Version: "2014-05-26", AccessKey: "LTAIexampleKEY", Secret: "SECRET", HTTPClient: &http.Client{Transport: permissionTestTransport(dnsTimeout)}}
	_, err := client.callOnce(context.Background(), "DescribeInstances", map[string]string{"RegionId": "cn-hongkong"})
	if err == nil {
		t.Fatal("expected a transport error")
	}
	message := err.Error()
	for _, leaked := range []string{"LTAIexampleKEY", "AccessKeyId", "Signature"} {
		if strings.Contains(message, leaked) {
			t.Fatalf("transport error leaks %q: %s", leaked, message)
		}
	}
	if !strings.Contains(message, "https://ecs.cn-hongkong.aliyuncs.com/") || !strings.Contains(message, "i/o timeout") {
		t.Fatalf("transport error lost its endpoint or cause: %s", message)
	}
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsTimeout {
		t.Fatalf("redaction dropped the wrapped DNS error: %v", err)
	}
}

func TestIsCredentialErrorIgnoresTransportErrors(t *testing.T) {
	signedURL := "https://ecs.cn-hongkong.aliyuncs.com/?AccessKeyId=LTAIexampleKEY&Action=DescribeInstances&Signature=abc%3D"
	transportErr := &url.Error{Op: "Get", URL: signedURL, Err: &net.DNSError{Err: "i/o timeout", Name: "ecs.cn-hongkong.aliyuncs.com", Server: "127.0.0.11:53", IsTimeout: true}}
	if IsCredentialError(transportErr) {
		t.Fatalf("DNS timeout was classified as a credential error: %v", transportErr)
	}
	if IsCredentialError(fmt.Errorf("describe instance: %w", transportErr)) {
		t.Fatal("wrapped DNS timeout was classified as a credential error")
	}
	if !IsCredentialError(&APIError{Code: "InvalidAccessKeyId.NotFound", HTTPStatus: 404}) {
		t.Fatal("invalid AccessKey API error was not classified as a credential error")
	}
	if !IsCredentialError(errors.New("SignatureDoesNotMatch: specified signature is not matched")) {
		t.Fatal("plain signature error no longer matches the message fallback")
	}
}
