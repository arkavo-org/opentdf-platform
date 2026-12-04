package security

import (
	"context"
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/service/trust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testKMSKeyARN = "arn:aws:kms:us-east-1:111122223333:key/0b9d3a4e-1111-2222-3333-444455556666"

// wrapDEKForTest produces an `mlkem-wrapped` envelope the way the SDKs do.
func wrapDEKForTest(t *testing.T, ek *mlkem.EncapsulationKey1024, dek []byte) []byte {
	t.Helper()
	ss, ct := ek.Encapsulate()
	gcm, err := ocrypto.NewAESGcm(ss)
	require.NoError(t, err)
	encDEK, err := gcm.Encrypt(dek)
	require.NoError(t, err)
	der, err := asn1.Marshal(mlkemEnvelope{KEMCiphertext: ct, EncryptedDEK: encDEK})
	require.NoError(t, err)
	return der
}

func writeMLKEMSeedPEM(t *testing.T, dk *mlkem.DecapsulationKey1024) string {
	t.Helper()
	inner, err := asn1.MarshalWithParams(dk.Bytes(), "tag:0,implicit")
	require.NoError(t, err)
	der, err := asn1.Marshal(kemPKCS8{
		Version:    0,
		Algorithm:  kemAlgorithmIdentifier{Algorithm: OIDMLKEM1024},
		PrivateKey: inner,
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "kas-mlkem1024-private.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	return path
}

// assertDEK checks that pk holds dek, by decrypting a payload sealed with dek.
func assertDEK(t *testing.T, pk ocrypto.ProtectedKey, dek []byte) {
	t.Helper()
	gcm, err := ocrypto.NewAESGcm(dek)
	require.NoError(t, err)
	iv := make([]byte, ocrypto.GcmStandardNonceSize)
	sealed, err := gcm.EncryptWithIV(iv, []byte("payload"))
	require.NoError(t, err)
	plain, err := pk.DecryptAESGCM(iv, sealed[len(iv):], 16)
	require.NoError(t, err)
	assert.Equal(t, []byte("payload"), plain)
}

type fakeKMS struct {
	dk        *mlkem.DecapsulationKey1024
	keySpec   kmstypes.KeySpec
	keyUsage  kmstypes.KeyUsageType
	publicDER []byte
	decapErr  error

	lastDecapsulate *kms.DecapsulateInput
}

func newFakeKMS(t *testing.T) *fakeKMS {
	t.Helper()
	dk, err := mlkem.GenerateKey1024()
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(mlkem1024PublicKeyPEM(dk.EncapsulationKey().Bytes())))
	return &fakeKMS{
		dk:        dk,
		keySpec:   kmstypes.KeySpecMlKem1024,
		keyUsage:  kmstypes.KeyUsageTypeEncapsulateDecapsulate,
		publicDER: block.Bytes,
	}
}

func (f *fakeKMS) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	return &kms.GetPublicKeyOutput{
		KeyId:     in.KeyId,
		KeySpec:   f.keySpec,
		KeyUsage:  f.keyUsage,
		PublicKey: f.publicDER,
	}, nil
}

func (f *fakeKMS) Decapsulate(_ context.Context, in *kms.DecapsulateInput, _ ...func(*kms.Options)) (*kms.DecapsulateOutput, error) {
	f.lastDecapsulate = in
	if f.decapErr != nil {
		return nil, f.decapErr
	}
	ss, err := f.dk.Decapsulate(in.SharedSecretCiphertextBlob)
	if err != nil {
		return nil, err
	}
	return &kms.DecapsulateOutput{KeyId: in.KeyId, SharedSecret: ss}, nil
}

func withFakeKMS(t *testing.T, f *fakeKMS) {
	t.Helper()
	orig := newKMSClient
	newKMSClient = func(_ context.Context, _ string) (kmsAPI, error) { return f, nil }
	t.Cleanup(func() { newKMSClient = orig })
}

func TestMLKEMLocalKeyDecrypt(t *testing.T) {
	dk, err := mlkem.GenerateKey1024()
	require.NoError(t, err)
	sc, err := loadKeys([]KeyPairInfo{{
		Algorithm: AlgorithmMLKEM1024,
		KID:       "mlkem1",
		Private:   writeMLKEMSeedPEM(t, dk),
	}})
	require.NoError(t, err)

	dek := []byte("0123456789abcdef0123456789abcdef")
	pk, err := sc.Decrypt(t.Context(), "mlkem1", wrapDEKForTest(t, dk.EncapsulationKey(), dek), nil)
	require.NoError(t, err)
	assertDEK(t, pk, dek)

	pemStr, err := sc.MLKEMPublicKey("mlkem1")
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(pemStr))
	require.NotNil(t, block)
	raw, err := parseMLKEM1024SPKI(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, dk.EncapsulationKey().Bytes(), raw)
}

func TestMLKEMKMSKeyDecrypt(t *testing.T) {
	f := newFakeKMS(t)
	withFakeKMS(t, f)

	sc, err := loadKeys([]KeyPairInfo{{
		Algorithm: AlgorithmMLKEM1024,
		KID:       "mlkem1",
		KMSKeyID:  testKMSKeyARN,
	}})
	require.NoError(t, err)

	dek := []byte("fedcba9876543210fedcba9876543210")
	pk, err := sc.Decrypt(t.Context(), "mlkem1", wrapDEKForTest(t, f.dk.EncapsulationKey(), dek), nil)
	require.NoError(t, err)
	assertDEK(t, pk, dek)

	require.NotNil(t, f.lastDecapsulate)
	assert.Equal(t, testKMSKeyARN, aws.ToString(f.lastDecapsulate.KeyId))
	assert.Equal(t, kmstypes.EncapsulationAlgorithmSpecMlKem, f.lastDecapsulate.EncapsulationAlgorithm)
	assert.Len(t, f.lastDecapsulate.SharedSecretCiphertextBlob, mlkem1024CiphertextSize)

	pemStr, err := sc.MLKEMPublicKey("mlkem1")
	require.NoError(t, err)
	assert.Equal(t, mlkem1024PublicKeyPEM(f.dk.EncapsulationKey().Bytes()), pemStr)
}

func TestMLKEMKMSKeyChecks(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(f *fakeKMS)
	}{
		{"wrong key spec", func(f *fakeKMS) { f.keySpec = kmstypes.KeySpecMlKem768 }},
		{"wrong key usage", func(f *fakeKMS) { f.keyUsage = kmstypes.KeyUsageTypeEncryptDecrypt }},
		{"bad public key", func(f *fakeKMS) { f.publicDER = []byte{0x30, 0x00} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeKMS(t)
			tc.mutate(f)
			withFakeKMS(t, f)
			_, err := loadKeys([]KeyPairInfo{{Algorithm: AlgorithmMLKEM1024, KID: "mlkem1", KMSKeyID: testKMSKeyARN}})
			require.ErrorIs(t, err, ErrMLKEMKey)
		})
	}
}

func TestMLKEMKeyConfigErrors(t *testing.T) {
	_, err := loadKeys([]KeyPairInfo{{Algorithm: AlgorithmMLKEM1024, KID: "mlkem1"}})
	require.Error(t, err)

	_, err = loadKeys([]KeyPairInfo{{Algorithm: AlgorithmMLKEM1024, KID: "mlkem1", KMSKeyID: testKMSKeyARN, Private: "/nonexistent"}})
	require.Error(t, err)

	_, err = loadKeys([]KeyPairInfo{{Algorithm: AlgorithmRSA2048, KID: "r1", KMSKeyID: testKMSKeyARN}})
	require.ErrorContains(t, err, "kms_key_id is only supported")
}

func TestMLKEMDecryptRejectsBadInput(t *testing.T) {
	f := newFakeKMS(t)
	withFakeKMS(t, f)
	sc, err := loadKeys([]KeyPairInfo{{Algorithm: AlgorithmMLKEM1024, KID: "mlkem1", KMSKeyID: testKMSKeyARN}})
	require.NoError(t, err)

	dek := []byte("0123456789abcdef0123456789abcdef")
	good := wrapDEKForTest(t, f.dk.EncapsulationKey(), dek)

	t.Run("ephemeral key given", func(t *testing.T) {
		_, err := sc.Decrypt(t.Context(), "mlkem1", good, []byte{1})
		require.Error(t, err)
	})
	t.Run("trailing bytes", func(t *testing.T) {
		_, err := sc.Decrypt(t.Context(), "mlkem1", append(append([]byte{}, good...), 0), nil)
		require.ErrorIs(t, err, ErrMLKEMEnvelope)
	})
	t.Run("short ciphertext", func(t *testing.T) {
		der, err := asn1.Marshal(mlkemEnvelope{KEMCiphertext: make([]byte, 1088), EncryptedDEK: []byte{1}})
		require.NoError(t, err)
		_, err = sc.Decrypt(t.Context(), "mlkem1", der, nil)
		require.ErrorIs(t, err, ErrMLKEMEnvelope)
	})
	t.Run("not asn1", func(t *testing.T) {
		_, err := sc.Decrypt(t.Context(), "mlkem1", []byte("not der"), nil)
		require.ErrorIs(t, err, ErrMLKEMEnvelope)
	})
	t.Run("tampered DEK", func(t *testing.T) {
		var env mlkemEnvelope
		_, err := asn1.Unmarshal(good, &env)
		require.NoError(t, err)
		env.EncryptedDEK[len(env.EncryptedDEK)-1] ^= 0xff
		der, err := asn1.Marshal(env)
		require.NoError(t, err)
		_, err = sc.Decrypt(t.Context(), "mlkem1", der, nil)
		require.Error(t, err)
	})
	t.Run("kms refuses", func(t *testing.T) {
		f.decapErr = errors.New("AccessDeniedException")
		defer func() { f.decapErr = nil }()
		_, err := sc.Decrypt(t.Context(), "mlkem1", good, nil)
		require.ErrorContains(t, err, "AccessDeniedException")
	})
}

func TestInProcessProviderMLKEM(t *testing.T) {
	f := newFakeKMS(t)
	withFakeKMS(t, f)
	sc, err := loadKeys([]KeyPairInfo{{Algorithm: AlgorithmMLKEM1024, KID: "mlkem1", KMSKeyID: testKMSKeyARN}})
	require.NoError(t, err)
	p := NewSecurityProviderAdapter(sc, []string{"mlkem1"}, nil)

	kd, err := p.FindKeyByAlgorithm(t.Context(), AlgorithmMLKEM1024, false)
	require.NoError(t, err)
	assert.Equal(t, trust.KeyIdentifier("mlkem1"), kd.ID())

	kd, err = p.FindKeyByID(t.Context(), "mlkem1")
	require.NoError(t, err)
	assert.Equal(t, ocrypto.KeyType(AlgorithmMLKEM1024), kd.Algorithm())

	pemStr, err := kd.ExportPublicKey(t.Context(), trust.KeyTypePKCS8)
	require.NoError(t, err)
	assert.Equal(t, mlkem1024PublicKeyPEM(f.dk.EncapsulationKey().Bytes()), pemStr)

	keys, err := p.ListKeys(t.Context())
	require.NoError(t, err)
	require.Len(t, keys, 1)

	dek := []byte("0123456789abcdef0123456789abcdef")
	pk, err := p.Decrypt(t.Context(), kd, wrapDEKForTest(t, f.dk.EncapsulationKey(), dek), nil)
	require.NoError(t, err)
	assertDEK(t, pk, dek)

	_, err = p.Decrypt(t.Context(), kd, wrapDEKForTest(t, f.dk.EncapsulationKey(), dek), []byte{1})
	require.Error(t, err)
}
