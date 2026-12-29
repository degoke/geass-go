package geass

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// SetSecret sets a secret variable of a service. It applies at the next deploy. On a hosted Geass, the value is encrypted
// here, to a key that only your own servers have. A Geass that keeps secrets itself gets the value as it is. If it is not
// clear which of the two answers, nothing is sent. Scope: variables:write.
func (s *AppsService) SetSecret(ctx context.Context, name, key, value string) (*SecretsChange, error) {
	publicKey, format, err := s.sealingKey(ctx)
	if err != nil {
		return nil, err
	}
	if publicKey != "" {
		if value, err = seal(publicKey, format, name, value); err != nil {
			return nil, fmt.Errorf("geass: encrypt the secret: %w", err)
		}
	}
	return s.sendSecret(ctx, name, &AppSendSecretParams{Key: key, Value: value})
}

const (
	// sealingKeyLifetime is how long a client uses the key it read. It is short, because new servers have a new key.
	sealingKeyLifetime = time.Minute
	// codeSecretsKeyMissing is the code of a hosted Geass that has no server yet, and so no key.
	codeSecretsKeyMissing = "secrets_key_missing"
)

// sealingKey remembers what the server said about encrypting secrets.
type sealingKey struct {
	mu sync.Mutex
	// publicKey is empty for a Geass that keeps secrets itself.
	publicKey string
	format    int32
	readUntil time.Time
	// seals says the server gave a key at some time, so a secret is never sent to it as it is.
	seals bool
}

// sealingKey is the key to encrypt secrets to and the newest format the servers open, or "" when the server says that it
// takes them as they are.
func (s *AppsService) sealingKey(ctx context.Context) (publicKey string, format int32, err error) {
	k := &s.client.sealing
	k.mu.Lock()
	defer k.mu.Unlock()
	if time.Now().Before(k.readUntil) {
		return k.publicKey, k.format, nil
	}
	answer, err := s.secretsKey(ctx)
	switch {
	case err == nil && answer.PublicKey == "":
		return "", 0, errors.New("geass: the server gave no key to encrypt the secret with, so it was not sent")
	case err == nil:
		publicKey, format, k.seals = answer.PublicKey, answer.Format, true
	case !takesSecretsAsTheyAre(err):
		return "", 0, err
	case k.seals:
		return "", 0, fmt.Errorf("geass: the server gave a key to encrypt secrets with before, and has none now, so the secret was not sent: %w", err)
	}
	k.publicKey, k.format, k.readUntil = publicKey, format, time.Now().Add(sealingKeyLifetime)
	return publicKey, format, nil
}

// takesSecretsAsTheyAre is whether an answer to the read of the key is that of a Geass that keeps secrets itself, or that is
// too old to know the operation. Both say not_found. A hosted one without a key has a code of its own, and a 404 with no
// code is not from Geass.
func takesSecretsAsTheyAre(err error) bool {
	var answer *Error
	return errors.As(err, &answer) && answer.Status == http.StatusNotFound && answer.Code != "" && answer.Code != codeSecretsKeyMissing
}

// seal encrypts a secret of a service to a public key: "gsenc2:" and the base64 of a P-256 public key made for this value, a
// nonce, and the AES-256-GCM of the value, under a key from the two public keys. The name of the service is a part of what
// the servers check, so the value opens for that service only. An older Geass opens "gsenc1:", which has no name in it.
func seal(publicKey string, format int32, app, value string) (string, error) {
	prefix, info, bound := "gsenc2:", "geass sealed v2", []byte(app)
	if format < 2 {
		prefix, info, bound = "gsenc1:", "geass sealed v1", nil
	}
	raw, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil {
		return "", err
	}
	to, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return "", err
	}
	mine, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	shared, err := mine.ECDH(to)
	if err != nil {
		return "", err
	}
	point := mine.PublicKey().Bytes()
	key, err := hkdf.Key(sha256.New, shared, nil, info+string(point), 32)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := append(point, nonce...)
	return prefix + base64.StdEncoding.EncodeToString(gcm.Seal(out, nonce, []byte(value), bound)), nil
}

// ErrDeployFailed says that a deploy ended without a service that works.
var ErrDeployFailed = errors.New("the deploy failed")

// WaitOptions change how WaitUntilReady waits.
type WaitOptions struct {
	// Interval is the time between two reads of the status. The default is 3 seconds.
	Interval time.Duration
	// OnStatus is told each status, to show progress.
	OnStatus func(*AppStatus)
}

// WaitUntilReady waits until a service runs what was deployed. It answers ErrDeployFailed if the deploy failed. The
// context is the time limit: give it one. Scope: apps:read.
func (s *AppsService) WaitUntilReady(ctx context.Context, name string, options *WaitOptions) (*AppStatus, error) {
	if options == nil {
		options = &WaitOptions{}
	}
	interval := options.Interval
	if interval <= 0 {
		interval = 3 * time.Second
	}
	for {
		status, err := s.Status(ctx, name)
		if err != nil {
			return nil, err
		}
		if options.OnStatus != nil {
			options.OnStatus(status)
		}
		build := ""
		if status.Build != nil {
			build = status.Build.Phase
		}
		switch {
		case status.State == "failed" || build == "Failed":
			reason := status.Message
			if status.Build != nil && status.Build.FailureReason != "" {
				reason = status.Build.FailureReason
			}
			return status, fmt.Errorf("geass: %s: %w: %s", name, ErrDeployFailed, reason)
		case status.Ready && status.PendingChanges == 0 && (build == "" || build == "Succeeded"):
			return status, nil
		}
		select {
		case <-ctx.Done():
			return status, fmt.Errorf("geass: %s is not ready (it is %s): %w", name, status.State, ctx.Err())
		case <-time.After(interval):
		}
	}
}
