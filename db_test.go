package main

import (
	"os"
	"testing"
)

func TestInitSchema(t *testing.T) {
	os.Remove("./test_schema.db")
	defer os.Remove("./test_schema.db")

	db := NewSQLCipher()
	if err := db.Open("./test_schema.db", []byte("testkey")); err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer db.Close()

	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema failed: %v", err)
	}

	rows, err := db.Query("SELECT name FROM sqlite_master WHERE type='table'")
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	defer rows.Close()

	tables := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		tables[name] = true
	}

	if !tables["secrets"] {
		t.Error("secrets table not created")
	}
	if !tables["devices"] {
		t.Error("devices table not created")
	}
}

func TestMockTPM(t *testing.T) {
	m := &mockTPM{}

	data := []byte("test sealed data")
	if err := m.Seal(data); err != nil {
		t.Fatalf("Seal failed: %v", err)
	}

	out, err := m.Unseal()
	if err != nil {
		t.Fatalf("Unseal failed: %v", err)
	}
	if string(out) != string(data) {
		t.Errorf("Unseal returned wrong data: got %s, want %s", string(out), string(data))
	}

	empty, err := m.IsEmpty()
	if err != nil {
		t.Fatalf("IsEmpty failed: %v", err)
	}
	if empty {
		t.Error("IsEmpty should return false after Seal")
	}

	key, err := m.GenerateSigningKey()
	if err != nil {
		t.Fatalf("GenerateSigningKey failed: %v", err)
	}
	if len(key) == 0 {
		t.Error("GenerateSigningKey returned empty")
	}

	sig, err := m.Sign(data)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if string(sig) != string(data) {
		t.Errorf("Sign returned wrong data")
	}

	valid, err := m.VerifySignature(data, sig)
	if err != nil {
		t.Fatalf("VerifySignature failed: %v", err)
	}
	if !valid {
		t.Error("VerifySignature should return true for mock")
	}
}

func TestMockTPMEmpty(t *testing.T) {
	os.Remove("./.sealed")
	defer os.Remove("./.sealed")

	m := &mockTPM{}
	
	empty1, err := m.IsEmpty()
	if err != nil {
		t.Fatalf("IsEmpty before seal failed: %v", err)
	}
	if !empty1 {
		t.Error("IsEmpty should return true when no sealed file exists")
	}

	if err := m.Seal([]byte("test")); err != nil {
		t.Fatalf("Seal failed: %v", err)
	}

	empty2, err := m.IsEmpty()
	if err != nil {
		t.Fatalf("IsEmpty after seal failed: %v", err)
	}
	if empty2 {
		t.Error("IsEmpty should return false after Seal")
	}
}