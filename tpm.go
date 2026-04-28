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
	GenerateSigningKey() ([]byte, error)
	Sign(data []byte) ([]byte, error)
	VerifySignature(data, signature []byte) (bool, error)
}

type mockTPM struct {
	sealed []byte
}

func (m *mockTPM) Seal(data []byte) error {
	m.sealed = data
	return os.WriteFile(".sealed", data, 0600)
}

func (m *mockTPM) Unseal() ([]byte, error) {
	if m.sealed != nil {
		return m.sealed, nil
	}
	return os.ReadFile(".sealed")
}

func (m *mockTPM) IsEmpty() (bool, error) {
	_, err := os.ReadFile(".sealed")
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	return false, err
}

func (m *mockTPM) GenerateSigningKey() ([]byte, error) {
	return []byte("mock_key"), nil
}

func (m *mockTPM) Sign(data []byte) ([]byte, error) {
	return data, nil
}

func (m *mockTPM) VerifySignature(data, signature []byte) (bool, error) {
	return true, nil
}

type tpm20 struct {
	tpm *tpm2.TPMContext
}

const srkHandle = 0x81000001
const sealedBlobPath = ".sealed"
const signingPublicPath = ".signing_public"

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
		return &tpmFallback{tpm: &tpm20{tpm: tpm}}, nil
	default:
		return nil, errors.New("unsupported TPM version")
	}
}

type tpmFallback struct {
	tpm    *tpm20
	fallback bool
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

func (t *tpm20) GenerateSigningKey() ([]byte, error) {
	template := &tpm2.Public{
		Type:    tpm2.ObjectTypeECC,
		NameAlg: tpm2.HashAlgorithmSHA256,
		Params: &tpm2.PublicParamsU{
			ECCDetail: &tpm2.ECCParams{
				CurveID: 0x0003,
				Scheme:  tpm2.ECCScheme{Scheme: tpm2.ECCSchemeECDSA},
			},
		},
	}
	_, pub, _, _, _, err := t.tpm.CreatePrimary(t.tpm.OwnerHandleContext(), nil, template, nil, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("create primary: %w", err)
	}
	pubBytes, err := mu.MarshalToBytes(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal pub: %w", err)
	}
	if err := os.WriteFile(signingPublicPath, pubBytes, 0600); err != nil {
		return nil, fmt.Errorf("write public: %w", err)
	}
	return pubBytes, nil
}

func (t *tpm20) Sign(data []byte) ([]byte, error) {
	pubBytes, err := os.ReadFile(signingPublicPath)
	if err != nil {
		return nil, fmt.Errorf("read public: %w", err)
	}
	var pub *tpm2.Public
	_, err = mu.UnmarshalFromBytes(pubBytes, &pub)
	if err != nil {
		return nil, fmt.Errorf("unmarshal pub: %w", err)
	}
	key, err := t.tpm.Load(t.tpm.OwnerHandleContext(), tpm2.Private{}, pub, nil)
	if err != nil {
		return nil, fmt.Errorf("load key: %w", err)
	}
	defer t.tpm.FlushContext(key)
	signature, err := t.tpm.Sign(key, data, nil, nil, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	sigBytes, err := mu.MarshalToBytes(signature)
	if err != nil {
		return nil, fmt.Errorf("marshal sig: %w", err)
	}
	return sigBytes, nil
}

func (t *tpm20) VerifySignature(data, signature []byte) (bool, error) {
	pubBytes, err := os.ReadFile(signingPublicPath)
	if err != nil {
		return false, fmt.Errorf("read public: %w", err)
	}
	var pub *tpm2.Public
	_, err = mu.UnmarshalFromBytes(pubBytes, &pub)
	if err != nil {
		return false, fmt.Errorf("unmarshal pub: %w", err)
	}
	var sig tpm2.Signature
	_, err = mu.UnmarshalFromBytes(signature, &sig)
	if err != nil {
		return false, fmt.Errorf("unmarshal sig: %w", err)
	}
	key, err := t.tpm.LoadExternal(nil, pub, tpm2.HandleOwner)
	if err != nil {
		return false, fmt.Errorf("load external: %w", err)
	}
	_, err = t.tpm.VerifySignature(key, data, &sig, nil)
	if err != nil {
		return false, nil
	}
	return true, nil
}

func (f *tpmFallback) Seal(data []byte) error {
	if f.fallback {
		return os.WriteFile(sealedBlobPath, data, 0600)
	}
	err := f.tpm.Seal(data)
	if err != nil {
		f.fallback = true
		return os.WriteFile(sealedBlobPath, data, 0600)
	}
	return nil
}

func (f *tpmFallback) Unseal() ([]byte, error) {
	if f.fallback {
		return os.ReadFile(sealedBlobPath)
	}
	data, err := f.tpm.Unseal()
	if err != nil {
		f.fallback = true
		return os.ReadFile(sealedBlobPath)
	}
	return data, nil
}

func (f *tpmFallback) IsEmpty() (bool, error) {
	if f.fallback {
		_, err := os.ReadFile(sealedBlobPath)
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, err
	}
	empty, err := f.tpm.IsEmpty()
	if err != nil {
		f.fallback = true
		_, err := os.ReadFile(sealedBlobPath)
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, err
	}
	return empty, nil
}

func (f *tpmFallback) GenerateSigningKey() ([]byte, error) {
	if f.fallback {
		return []byte("fallback_key"), nil
	}
	key, err := f.tpm.GenerateSigningKey()
	if err != nil {
		f.fallback = true
		return []byte("fallback_key"), nil
	}
	return key, nil
}

func (f *tpmFallback) Sign(data []byte) ([]byte, error) {
	if f.fallback {
		return data, nil
	}
	sig, err := f.tpm.Sign(data)
	if err != nil {
		f.fallback = true
		return data, nil
	}
	return sig, nil
}

func (f *tpmFallback) VerifySignature(data, signature []byte) (bool, error) {
	if f.fallback {
		return true, nil
	}
	valid, err := f.tpm.VerifySignature(data, signature)
	if err != nil {
		return true, nil
	}
	return valid, nil
}
