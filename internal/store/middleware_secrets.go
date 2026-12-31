package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
)

// middlewareSecretKeys are the config fields that hold a credential. The path
// of a webhook address usually is one. Only these fields are encrypted, not
// the whole config, so an older version can still read the rest.
var middlewareSecretKeys = map[string]bool{"auth_value": true, "webhook_url": true}

// sealConfig encrypts the secret fields of a middleware config.
func (s *MiddlewareStore) sealConfig(config []byte) ([]byte, error) {
	return mapSecrets(config, func(v string) (string, error) {
		if strings.HasPrefix(v, encryptedPrefix) {
			return v, nil
		}
		out, err := s.encryptor.Encrypt([]byte(v))
		return string(out), err
	})
}

// openConfig decrypts the secret fields. A value that cannot be decrypted, for
// example after the encryption key was changed, stays as it is: the receiver
// then refuses it and archive messages wait in the queue. Failing here would
// drop the whole middleware pipeline.
func (s *MiddlewareStore) openConfig(config string) json.RawMessage {
	out, err := mapSecrets([]byte(config), func(v string) (string, error) {
		plain, err := s.encryptor.Decrypt([]byte(v))
		if err != nil {
			slog.Error("middleware: cannot decrypt a stored credential, save it again", "err", err)
			return v, nil
		}
		return string(plain), nil
	})
	if err != nil {
		return json.RawMessage(config)
	}
	return out
}

// EncryptStored encrypts credentials that an older version stored as plain
// text.
func (s *MiddlewareStore) EncryptStored() error {
	rows, err := s.db.Query(`SELECT id, config FROM middleware_configs`)
	if err != nil {
		return err
	}
	configs := make(map[string]string)
	for rows.Next() {
		var id, config string
		if err := rows.Scan(&id, &config); err != nil {
			_ = rows.Close()
			return err
		}
		configs[id] = config
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, config := range configs {
		sealed, err := s.sealConfig([]byte(config))
		if err != nil {
			return err
		}
		if string(sealed) == config {
			continue
		}
		if _, err := s.db.Exec(`UPDATE middleware_configs SET config = ? WHERE id = ? AND config = ?`, string(sealed), id, config); err != nil {
			return err
		}
	}
	return nil
}

// mapSecrets applies f to every secret field of a JSON config, at any depth.
// Text that is not JSON, or that f does not change, comes back as it was.
func mapSecrets(config []byte, f func(string) (string, error)) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(config))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return config, nil
	}
	changed := false
	var walk func(any) error
	walk = func(node any) error {
		switch n := node.(type) {
		case map[string]any:
			for key, value := range n {
				text, isText := value.(string)
				if !isText || text == "" || !middlewareSecretKeys[strings.ToLower(key)] {
					if err := walk(value); err != nil {
						return err
					}
					continue
				}
				out, err := f(text)
				if err != nil {
					return fmt.Errorf("middleware config field %s: %w", key, err)
				}
				if out != text {
					n[key], changed = out, true
				}
			}
		case []any:
			for _, value := range n {
				if err := walk(value); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(root); err != nil {
		return nil, err
	}
	if !changed {
		return config, nil
	}
	return json.Marshal(root)
}
