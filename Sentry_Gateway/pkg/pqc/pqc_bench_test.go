// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package pqc_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/asai/cicada/sentry/pkg/pqc"
)

var benchPayload = []byte("hold-ref-2026-12-06|APPROVE|nonce-8f91e04b|2026-12-06T23:00:00Z|a1b2c3d4e5f60718293a4b5c6d7e8f90")

func BenchmarkEd25519_KeyGen(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := ed25519.GenerateKey(rand.Reader); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEd25519_Sign(b *testing.B) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = ed25519.Sign(priv, benchPayload)
	}
}

func BenchmarkEd25519_Verify(b *testing.B) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	sig := ed25519.Sign(priv, benchPayload)
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if !ed25519.Verify(pub, benchPayload, sig) {
			b.Fatal("verify failed")
		}
	}
}

func BenchmarkMLDSA65_KeyGen(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := pqc.GenerateMLDSA65Keypair(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLDSA65_Sign(b *testing.B) {
	_, priv, err := pqc.GenerateMLDSA65Keypair()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := pqc.SignMLDSA65(priv, benchPayload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLDSA65_Verify(b *testing.B) {
	pub, priv, err := pqc.GenerateMLDSA65Keypair()
	if err != nil {
		b.Fatal(err)
	}
	sig, err := pqc.SignMLDSA65(priv, benchPayload)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := pqc.VerifyMLDSA65(pub, benchPayload, sig); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLDSA87_KeyGen(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := pqc.GenerateMLDSA87Keypair(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLDSA87_Sign(b *testing.B) {
	_, priv, err := pqc.GenerateMLDSA87Keypair()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := pqc.SignMLDSA87(priv, benchPayload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLDSA87_Verify(b *testing.B) {
	pub, priv, err := pqc.GenerateMLDSA87Keypair()
	if err != nil {
		b.Fatal(err)
	}
	sig, err := pqc.SignMLDSA87(priv, benchPayload)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := pqc.VerifyMLDSA87(pub, benchPayload, sig); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSLHDSA_SHA2_128f_KeyGen(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := pqc.GenerateSLHDSAKeypair(pqc.AlgSLHDSASHA2128f); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSLHDSA_SHA2_128f_Sign(b *testing.B) {
	_, priv, err := pqc.GenerateSLHDSAKeypair(pqc.AlgSLHDSASHA2128f)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := pqc.SignSLHDSA(pqc.AlgSLHDSASHA2128f, priv, benchPayload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSLHDSA_SHA2_128f_Verify(b *testing.B) {
	pub, priv, err := pqc.GenerateSLHDSAKeypair(pqc.AlgSLHDSASHA2128f)
	if err != nil {
		b.Fatal(err)
	}
	sig, err := pqc.SignSLHDSA(pqc.AlgSLHDSASHA2128f, priv, benchPayload)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := pqc.VerifySLHDSA(pqc.AlgSLHDSASHA2128f, pub, benchPayload, sig); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSLHDSA_SHA2_256s_Verify(b *testing.B) {
	pub, priv, err := pqc.GenerateSLHDSAKeypair(pqc.AlgSLHDSASHA2256s)
	if err != nil {
		b.Fatal(err)
	}
	sig, err := pqc.SignSLHDSA(pqc.AlgSLHDSASHA2256s, priv, benchPayload)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := pqc.VerifySLHDSA(pqc.AlgSLHDSASHA2256s, pub, benchPayload, sig); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCrossFamily_Verify_MLDSA87_SLHDSA128f(b *testing.B) {
	mlPub, mlPriv, err := pqc.GenerateMLDSA87Keypair()
	if err != nil {
		b.Fatal(err)
	}
	slhPub, slhPriv, err := pqc.GenerateSLHDSAKeypair(pqc.AlgSLHDSASHA2128f)
	if err != nil {
		b.Fatal(err)
	}
	mlSig, err := pqc.SignMLDSA87(mlPriv, benchPayload)
	if err != nil {
		b.Fatal(err)
	}
	slhSig, err := pqc.SignSLHDSA(pqc.AlgSLHDSASHA2128f, slhPriv, benchPayload)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := pqc.VerifyCrossFamily(pqc.AlgMLDSA87, mlPub, mlSig, pqc.AlgSLHDSASHA2128f, slhPub, slhSig, benchPayload, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLKEM768_KeyGen(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := pqc.GenerateMLKEM768Keypair(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLKEM768_EncapDecap(b *testing.B) {
	pub, priv, err := pqc.GenerateMLKEM768Keypair()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ct, _, err := pqc.EncapsulateMLKEM768(pub)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := pqc.DecapsulateMLKEM768(priv, ct); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLKEM1024_KeyGen(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := pqc.GenerateMLKEM1024Keypair(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLKEM1024_EncapDecap(b *testing.B) {
	pub, priv, err := pqc.GenerateMLKEM1024Keypair()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ct, _, err := pqc.EncapsulateMLKEM1024(pub)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := pqc.DecapsulateMLKEM1024(priv, ct); err != nil {
			b.Fatal(err)
		}
	}
}
