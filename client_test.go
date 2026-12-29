package geass

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func serve(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client, err := New(server.URL, "gsw_test")
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func answer(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func TestARequest(t *testing.T) {
	var method, path, auth string
	var body map[string]any
	client := serve(t, func(w http.ResponseWriter, r *http.Request) {
		method, path, auth = r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&body)
		answer(w, 200, `{"ok": true, "created": [{"kind": "app", "name": "web"}], "aNewField": 1}`)
	})
	got, err := client.Templates.Deploy(t.Context(), "a b", &TemplateDeployParams{Project: "p1", Environment: "production"})
	if err != nil {
		t.Fatal(err)
	}
	if method != "POST" || path != "/api/v1/templates/a%20b/deploy" || auth != "Bearer gsw_test" {
		t.Errorf("sent %s %s with %q", method, path, auth)
	}
	if want := map[string]any{"project": "p1", "environment": "production"}; !reflect.DeepEqual(body, want) {
		t.Errorf("the body was %v", body)
	}
	if len(got.Created) != 1 || got.Created[0].Name != "web" {
		t.Errorf("read %+v", got)
	}
}

func TestWhatIsNotSaidIsNotSent(t *testing.T) {
	var body string
	client := serve(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body = string(raw)
		answer(w, 200, `{}`)
	})
	for want, params := range map[string]*AppUpdateParams{
		`{}`:                      nil,
		`{"waitForCI":false}`:     {WaitForCI: Ptr(false)},
		`{"functionTriggers":[]}`: {FunctionTriggers: []FunctionTrigger{}},
	} {
		if _, err := client.Apps.Update(t.Context(), "web", params); err != nil || body != want {
			t.Errorf("sent %s, want %s (%v)", body, want, err)
		}
	}
	_, err := client.Connections.Create(t.Context(), &ConnectionCreateParams{Name: "do", Provider: "DigitalOcean", Extra: map[string]any{"size": "small", "name": "x"}})
	if err != nil || body != `{"name":"do","provider":"DigitalOcean","size":"small"}` {
		t.Errorf("sent %s (%v)", body, err)
	}
	if _, err := client.Apps.Delete(t.Context(), "web"); err != nil || body != `{"confirmName":"web"}` {
		t.Errorf("sent %s (%v)", body, err)
	}
}

func TestAQuery(t *testing.T) {
	var query string
	client := serve(t, func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		answer(w, 200, `{"lines": []}`)
	})
	_, err := client.Apps.Logs(t.Context(), "web", &AppLogsParams{Since: Ptr("15m"), Query: Ptr("a b")})
	if err != nil || query != "q=a+b&since=15m" {
		t.Errorf("sent %q (%v)", query, err)
	}
}

func TestAnError(t *testing.T) {
	client := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		answer(w, 403, `{"error": "this token does not have the scope apps:write", "code": "missing_scope"}`)
	})
	_, err := client.Apps.Create(t.Context(), &AppCreateParams{})
	var refused *Error
	if !errors.As(err, &refused) || refused.Code != "missing_scope" || !IsForbidden(err) || IsNotFound(err) {
		t.Errorf("got %v", err)
	}
	if !strings.Contains(err.Error(), "apps:write") {
		t.Errorf("the message is %q", err)
	}
}

func TestWhatIsSentAgain(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		write  bool
		want   int32
	}{
		"a read of a server that is away": {503, false, 3},
		"a write of one that is away":     {503, true, 1},
		"a write that came too often":     {429, true, 3},
		"a read that is refused":          {404, false, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			client := serve(t, func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.Header().Set("Retry-After", "0")
				answer(w, c.status, "<html>")
			})
			var err error
			if c.write {
				_, err = client.Projects.Create(t.Context(), nil)
			} else {
				_, err = client.Projects.List(t.Context())
			}
			if err == nil || requests.Load() != c.want {
				t.Errorf("%d requests, want %d (%v)", requests.Load(), c.want, err)
			}
			if strings.Contains(err.Error(), "html") {
				t.Errorf("a page is no message: %v", err)
			}
		})
	}
}

func TestAStream(t *testing.T) {
	client := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, ": hello\n\ndata: {\"line\":\"one\"}\n\ndata: {\"line\":\"two\"}\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var lines []string
	for line, err := range client.Apps.StreamLogs(ctx, "web", nil) {
		if err != nil {
			t.Fatal(err)
		}
		if lines = append(lines, line.Line); len(lines) == 2 {
			break
		}
	}
	if !reflect.DeepEqual(lines, []string{"one", "two"}) {
		t.Errorf("read %v", lines)
	}
}

func TestWaiting(t *testing.T) {
	var reads atomic.Int32
	client := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "broken"):
			answer(w, 200, `{"state": "failed", "message": "it crashed"}`)
		case reads.Add(1) < 3:
			answer(w, 200, `{"state": "deploying", "build": {"phase": "Running"}}`)
		default:
			answer(w, 200, `{"state": "running", "ready": true, "build": {"phase": "Succeeded"}}`)
		}
	})
	options := &WaitOptions{Interval: time.Millisecond}
	if status, err := client.Apps.WaitUntilReady(t.Context(), "web", options); err != nil || !status.Ready || reads.Load() != 3 {
		t.Errorf("got %+v, %v after %d reads", status, err, reads.Load())
	}
	if _, err := client.Apps.WaitUntilReady(t.Context(), "broken", options); !errors.Is(err, ErrDeployFailed) || !strings.Contains(err.Error(), "it crashed") {
		t.Errorf("got %v", err)
	}
}

func TestTheAddress(t *testing.T) {
	for address, ok := range map[string]bool{
		"https://geass.example.com": true, "https://geass.example.com/api/v1/": true, "http://localhost:8080": true,
		"http://geass.example.com": false, "geass.example.com": false, "": false,
	} {
		if _, err := New(address, "t"); (err == nil) != ok {
			t.Errorf("%q: %v", address, err)
		}
	}
	if _, err := New("http://192.168.1.10", "t"); err == nil || !strings.Contains(err.Error(), "WithInsecureHTTP") {
		t.Errorf("the error does not say how to choose it: %v", err)
	}
	if _, err := New("http://192.168.1.10", "t", WithInsecureHTTP()); err != nil {
		t.Error(err)
	}
	if _, err := New("https://geass.example.com", " "); err == nil {
		t.Error("a client without a token was made")
	}
}

func TestANameIsOnlyAName(t *testing.T) {
	asked := 0
	client := serve(t, func(w http.ResponseWriter, _ *http.Request) { asked++; answer(w, 200, `{}`) })
	for _, name := range []string{"", ".", "..", "a/b", `a\b`, "a?b", "a#b", "a%b"} {
		if _, err := client.Apps.Get(t.Context(), name); err == nil {
			t.Errorf("%q was taken as a name", name)
		}
	}
	if asked != 0 {
		t.Errorf("%d requests were sent", asked)
	}
	if _, err := client.Users.Delete(t.Context(), "ada+ci@example.com"); err != nil {
		t.Error(err)
	}
}

type sendWith func(*http.Request) (*http.Response, error)

func (f sendWith) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestARedirectIsFollowedOnTheSameServerOnly(t *testing.T) {
	for to, follows := range map[string]bool{
		"https://geass.example.com/moved":      true,
		"https://geass.example.com:443/moved":  true,
		"http://geass.example.com/moved":       false,
		"https://geass.example.com:8443/moved": false,
		"https://other.example.com/moved":      false,
	} {
		requests := 0
		client, err := New("https://geass.example.com", "t", WithHTTPClient(&http.Client{Transport: sendWith(func(*http.Request) (*http.Response, error) {
			requests++
			rec := httptest.NewRecorder()
			if requests == 1 {
				rec.Header().Set("Location", to)
				rec.WriteHeader(http.StatusTemporaryRedirect)
			} else {
				answer(rec, 200, `{}`)
			}
			return rec.Result(), nil
		})}))
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Projects.List(t.Context())
		if (err == nil) != follows || (requests == 2) != follows {
			t.Errorf("%s: %d requests, %v", to, requests, err)
		}
	}
}

func TestASecretIsSentAsItIsOnlyToAGeassThatTakesItSo(t *testing.T) {
	mine, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hasKey := `{"publicKey": "` + base64.StdEncoding.EncodeToString(mine.PublicKey().Bytes()) + `"}`
	for name, c := range map[string]struct {
		status       int
		body         string
		sent, sealed bool
	}{
		"it keeps secrets itself, or is too old to have keys": {404, `{"error": "no", "code": "not_found"}`, true, false},
		"it has a key":                      {200, hasKey, true, true},
		"it is hosted and has no key yet":   {404, `{"error": "no", "code": "secrets_key_missing"}`, false, false},
		"its key is empty":                  {200, `{}`, false, false},
		"it could not read the key":         {500, `{"error": "no", "code": "internal_error"}`, false, false},
		"something else answered":           {404, `<html>`, false, false},
		"the token may not ask for the key": {403, `{"error": "no", "code": "missing_scope"}`, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			reads := 0
			var values []string
			client := serve(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/secrets/key" {
					reads++
					answer(w, c.status, c.body)
					return
				}
				var body struct{ Value string }
				_ = json.NewDecoder(r.Body).Decode(&body)
				values = append(values, body.Value)
				answer(w, 200, `{"ok": true}`)
			})
			client.retries = 0
			for range 2 {
				if _, err := client.Apps.SetSecret(t.Context(), "web", "KEY", "s3cret"); (err == nil) != c.sent {
					t.Fatalf("got %v", err)
				}
			}
			if !c.sent {
				if len(values) != 0 {
					t.Errorf("sent %q", values)
				}
				return
			}
			if reads != 1 || len(values) != 2 {
				t.Errorf("the key was read %d times for %d secrets", reads, len(values))
			}
			for _, value := range values {
				if strings.HasPrefix(value, "gsenc1:") != c.sealed || !c.sealed && value != "s3cret" {
					t.Errorf("sent %q", value)
				}
			}
		})
	}
}

func TestAServerThatHadAKeyIsNotSentASecretWithoutOne(t *testing.T) {
	mine, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reads, writes := 0, 0
	client := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/secrets/key" {
			writes++
			answer(w, 200, `{"ok": true}`)
			return
		}
		if reads++; reads > 1 {
			answer(w, 404, `{"error": "no", "code": "not_found"}`)
			return
		}
		answer(w, 200, `{"publicKey": "`+base64.StdEncoding.EncodeToString(mine.PublicKey().Bytes())+`"}`)
	})
	if _, err := client.Apps.SetSecret(t.Context(), "web", "KEY", "s3cret"); err != nil {
		t.Fatal(err)
	}
	client.sealing.readUntil = time.Now().Add(-time.Second)
	if _, err := client.Apps.SetSecret(t.Context(), "web", "KEY", "s3cret"); err == nil || reads != 2 || writes != 1 {
		t.Errorf("%d reads and %d writes: %v", reads, writes, err)
	}
}

func TestASecretIsEncryptedForItsServiceWhenTheServersOpenThat(t *testing.T) {
	mine, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(mine.PublicKey().Bytes())
	for body, prefix := range map[string]string{
		`{"publicKey": "` + key + `"}`:              "gsenc1:",
		`{"publicKey": "` + key + `", "format": 1}`: "gsenc1:",
		`{"publicKey": "` + key + `", "format": 2}`: "gsenc2:",
	} {
		client := serve(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/secrets/key" {
				answer(w, 200, body)
				return
			}
			var sent struct{ Value string }
			_ = json.NewDecoder(r.Body).Decode(&sent)
			if !strings.HasPrefix(sent.Value, prefix) {
				t.Errorf("sent %q for %s", sent.Value, body)
			}
			answer(w, 200, `{"ok": true}`)
		})
		if _, err := client.Apps.SetSecret(t.Context(), "web", "KEY", "s3cret"); err != nil {
			t.Fatal(err)
		}
	}
}
