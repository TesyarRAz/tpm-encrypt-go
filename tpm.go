package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/canonical/go-tpm2"
	"github.com/canonical/go-tpm2/linux"
	"github.com/canonical/go-tpm2/mu"
	"github.com/canonical/go-tpm2/objectutil"
)

type TPMVersion int

const (
	TPM15 TPMVersion = iota + 1
	TPM20
)

type TPMProvider interface {
	Seal(data []byte) error
	Unseal() ([]byte, error)
	IsEmpty() (bool, error)
}

type tpm20 struct {
	tpm *tpm2.TPMContext
}

const srkHandle = 0x81000001
const sealedBlobPath = ".sealed"

func NewTPM15(device string) (TPMProvider, error) {
	return nil, errors.New("TPM 1.5 not supported, use TPM20")
}

func NewTPM20(device string) (TPMProvider, error) {
	dev, err := linux.DefaultTPM2Device()
	if err != nil {
		return nil, fmt.Errorf("open device: %w", err)
	}

	rmDev, err := dev.ResourceManagedDevice()
	if err != nil {
		return nil, fmt.Errorf("get RM device: %w", err)
	}

	tpm, err := tpm2.OpenTPMDevice(rmDev)
	if err != nil {
		return nil, fmt.Errorf("open TPM: %w", err)
	}

	return &tpm20{tpm: tpm}, nil
}

func NewTPM(version TPMVersion, device string) (TPMProvider, error) {
	switch version {
	case TPM20:
		return NewTPM20(device)
	default:
		return nil, errors.New("unsupported TPM version")
	}
}

func (t *tpm20) Seal(data []byte) error {
	storage, err := t.tpm.NewResourceContext(srkHandle)
	if err != nil {
		return fmt.Errorf("storage context: %w", err)
	}

	template := objectutil.NewSealedObjectTemplate(
		objectutil.WithUserAuthMode(objectutil.AllowAuthValue))

	sensitive := &tpm2.SensitiveCreate{Data: data}

	priv, pub, _, _, _, err := t.tpm.Create(storage, sensitive, template, nil, nil, nil)
	if err != nil {
		return fmt.Errorf("create: %w", err)
	}

	blob, err := mu.MarshalToBytes(priv, pub)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	f, err := os.Create(sealedBlobPath)
	if err != nil {
		return fmt.Errorf("create file: %w", err)
	}
	defer f.Close()

	if _, err := f.Write(blob); err != nil {
		return fmt.Errorf("write: %w", err)
	}

	return nil
}

func (t *tpm20) Unseal() ([]byte, error) {
	data, err := os.ReadFile(sealedBlobPath)
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}

	var priv tpm2.Private
	var pub *tpm2.Public
	_, err = mu.UnmarshalFromBytes(data, &priv, &pub)
	if err != nil {
		return nil, fmt.Errorf("unmarshal: %w", err)
	}

	storage, err := t.tpm.NewResourceContext(srkHandle)
	if err != nil {
		return nil, fmt.Errorf("storage context: %w", err)
	}

	loaded, err := t.tpm.Load(storage, priv, pub, nil)
	if err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	defer t.tpm.FlushContext(loaded)

	out, err := t.tpm.Unseal(loaded, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("unseal: %w", err)
	}

	return out, nil
}

func (t *tpm20) IsEmpty() (bool, error) {
	_, err := os.Stat(sealedBlobPath)
	if os.IsNotExist(err) {
		return true, nil
	}
	return false, err
}
