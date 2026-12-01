package config

import (
	"os"
	"path/filepath"
	"testing"
)

const secondTestUUID = "0e14877f-9df4-4a4f-851d-f2db6b2ff24f"

func TestOfflineUserManagement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	initial := []byte(`listen: :443
certs:
  - {sni: decoy.example, cert: cert.pem, key: key.pem}
users: []
decoy_root: /var/www/decoy
`)
	if err := os.WriteFile(path, initial, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerForEdit(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.AddUser(testUUIDForConfig, "30mbps"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.AddUser(testUUIDForConfig, ""); err == nil {
		t.Fatal("duplicate user accepted")
	}
	if err := SaveServer(path, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadServer(path)
	if err != nil || len(loaded.Users) != 1 || loaded.Users[0].Rate != "30mbps" {
		t.Fatalf("saved users = %#v, err=%v", loaded.Users, err)
	}
	if err := loaded.DeleteUser(secondTestUUID); err == nil {
		t.Fatal("deleting an absent user succeeded")
	}
	if err := loaded.DeleteUser(testUUIDForConfig); err != nil {
		t.Fatal(err)
	}
	if len(loaded.Users) != 0 {
		t.Fatal("user was not deleted")
	}
}

func TestGenerateUUIDAndClientConfig(t *testing.T) {
	uuid, err := GenerateUUID()
	if err != nil || validateUUID(uuid) != nil {
		t.Fatalf("generated UUID %q: %v", uuid, err)
	}
	server := Server{
		Certs:   []Certificate{{SNI: "decoy.example"}},
		Users:   []User{{UUID: uuid}},
		Shaping: Shaping{Padding: "adaptive", Cover: "aggressive"},
	}
	client, err := server.ClientForUser(uuid, "sw.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if client.Carrier != CarrierH2Tunnel || client.SNI != "decoy.example" || client.Shaping.Cover != "aggressive" {
		t.Fatalf("generated client = %#v", client)
	}
}

const testUUIDForConfig = "3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4"
