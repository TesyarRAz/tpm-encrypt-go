package main

import (
	"encoding/json"
	"errors"
	"os"
	"time"
)

type SignatureData struct {
	PublicKey  []byte    `json:"public_key"`
	Signature []byte    `json:"signature"`
	SignedData []byte    `json:"signed_data"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

const signatureFilePath = "./signature.json"

var errSignatureExpired = errors.New("signature expired")

func SaveSignature(data *SignatureData) error {
	data.CreatedAt = time.Now()
	data.ExpiresAt = data.CreatedAt.Add(24 * time.Hour)

	bytes, err := json.Marshal(data)
	if err != nil {
		return err
	}

	return os.WriteFile(signatureFilePath, bytes, 0600)
}

func LoadSignature() (*SignatureData, error) {
	bytes, err := os.ReadFile(signatureFilePath)
	if err != nil {
		return nil, err
	}

	var data SignatureData
	if err := json.Unmarshal(bytes, &data); err != nil {
		return nil, err
	}

	return &data, nil
}

func CheckExpiration(data *SignatureData) error {
	if time.Now().After(data.ExpiresAt) {
		return errSignatureExpired
	}
	return nil
}