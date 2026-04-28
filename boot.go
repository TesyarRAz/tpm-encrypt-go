package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
)

type BootConfig struct {
	DBPath    string
	TPMDevice string
}

type BootResult struct {
	ID        string
	Secret    []byte
	FirstBoot bool
}

type Boot struct {
	tpmProvider TPMProvider
	db          Database
	config      *BootConfig
}

func NewBoot(cfg *BootConfig, tpmProvider TPMProvider, dbHandle Database) *Boot {
	return &Boot{
		tpmProvider: tpmProvider,
		db:          dbHandle,
		config:      cfg,
	}
}

func (b *Boot) Run() (*BootResult, error) {
	_, err := os.Open(b.config.DBPath)
	if err != nil {
		if os.IsNotExist(err) {
			return b.firstBoot()
		}
	}

	return b.subsequentBoot()
}

func (b *Boot) firstBoot() (*BootResult, error) {
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}

	sealed := append(id, secret...)
	if err := b.tpmProvider.Seal(sealed); err != nil {
		return nil, err
	}

	pubKey, err := b.tpmProvider.GenerateSigningKey()
	if err != nil {
		return nil, err
	}

	sig, err := b.tpmProvider.Sign(sealed)
	if err != nil {
		return nil, err
	}

	sigData := &SignatureData{
		PublicKey:  pubKey,
		Signature: sig,
		SignedData: sealed,
	}
	if err := SaveSignature(sigData); err != nil {
		return nil, err
	}

	if err := b.db.Open(b.config.DBPath, secret); err != nil {
		return nil, err
	}

	if err := b.db.InitSchema(); err != nil {
		return nil, err
	}

	for i := range secret {
		secret[i] = 0
	}

	return &BootResult{
		ID:        hex.EncodeToString(id),
		Secret:   nil,
		FirstBoot: true,
	}, nil
}

func (b *Boot) subsequentBoot() (*BootResult, error) {
	sigData, err := LoadSignature()
	if err != nil {
		return nil, err
	}

	if err := CheckExpiration(sigData); err != nil {
		return nil, err
	}

	valid, err := b.tpmProvider.VerifySignature(sigData.SignedData, sigData.Signature)
	if err != nil || !valid {
		return nil, errors.New("signature verification failed")
	}

	data, err := b.tpmProvider.Unseal()
	if err != nil {
		return nil, err
	}

	if len(data) < 64 {
		return nil, errors.New("invalid sealed data")
	}

	id := data[:32]
	secret := data[32:64]

	if err := b.db.Open(b.config.DBPath, secret); err != nil {
		return nil, err
	}

	if err := b.db.InitSchema(); err != nil {
		return nil, err
	}

	for i := range secret {
		secret[i] = 0
	}

	return &BootResult{
		ID:        hex.EncodeToString(id),
		Secret:   nil,
		FirstBoot: false,
	}, nil
}
