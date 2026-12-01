package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

const SharePrefix = "vless-sw://"

// EncodeShareLink serializes a validated client configuration without query logs
// or plaintext credentials in the URL authority component.
func EncodeShareLink(client Client) (string, error) {
	client.setDefaults()
	if err := client.Validate(); err != nil {
		return "", err
	}
	data, err := json.Marshal(client)
	if err != nil {
		return "", err
	}
	return SharePrefix + base64.RawURLEncoding.EncodeToString(data), nil
}

func DecodeShareLink(link string) (Client, error) {
	var client Client
	if !strings.HasPrefix(link, SharePrefix) {
		return client, errors.New("share link must use vless-sw://")
	}
	encoded := strings.TrimPrefix(link, SharePrefix)
	if encoded == "" || strings.ContainsAny(encoded, "/?#") {
		return client, errors.New("invalid share link payload")
	}
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return client, errors.New("invalid share link encoding")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&client); err != nil {
		return Client{}, err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Client{}, errors.New("multiple JSON values in share link")
	}
	client.setDefaults()
	return client, client.Validate()
}
