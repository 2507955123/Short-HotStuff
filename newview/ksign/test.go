package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"math/big"
	"time"
)

type Share struct {
	X *big.Int
	Y *big.Int
}

func main() {
	privKey, _ := rsa.GenerateKey(rand.Reader, 1024) //2048, 3072,4096
	pubKey := &privKey.PublicKey

	//φ(N) = (p-1)*(q-1)
	phiN := new(big.Int).Mul(
		new(big.Int).Sub(privKey.Primes[0], big.NewInt(1)),
		new(big.Int).Sub(privKey.Primes[1], big.NewInt(1)),
	)

	n, t := 100, 67
	shares, factorial := splitKey(privKey.D, phiN, n, t)

	selectedShares := shares[:t]

	message := []byte("Threshold RSA Signature")
	partialSigs := make([]*big.Int, t)
	for i := range partialSigs {
		partialSigs[i] = signWithShare(message, selectedShares[i], pubKey.N)
	}
	start := time.Now()
	combinedSig := combineSigs(partialSigs, selectedShares, factorial, pubKey.N)
	valid := verifySig(pubKey, message, combinedSig, factorial)
	fmt.Printf("Signature valid: %v\n", valid)
	elapsed := time.Since(start).Milliseconds()
	fmt.Printf("Parallel computation time: %d ms\n", elapsed)
}

func splitKey(d, phiN *big.Int, n, t int) ([]Share, *big.Int) {
	shares := make([]Share, n)
	poly := make([]*big.Int, t)
	poly[0] = d // a0 = d mod φ(N)

	for i := 1; i < t; i++ {
		coef, _ := rand.Int(rand.Reader, phiN)
		poly[i] = coef
	}

	fact := big.NewInt(1)
	for i := 1; i <= n; i++ {
		fact.Mul(fact, big.NewInt(int64(i)))
	}

	for i := range shares {
		x := big.NewInt(int64(i + 1))
		y := evalPoly(poly, x, phiN)
		shares[i] = Share{X: x, Y: y}
	}

	return shares, fact
}

func evalPoly(coeffs []*big.Int, x, mod *big.Int) *big.Int {
	res := big.NewInt(0)
	for i, c := range coeffs {
		term := new(big.Int).Exp(x, big.NewInt(int64(i)), mod)
		term.Mul(term, c).Mod(term, mod)
		res.Add(res, term)
	}
	return res.Mod(res, mod)
}

func signWithShare(msg []byte, share Share, N *big.Int) *big.Int {
	h := sha256.Sum256(msg)
	return new(big.Int).Exp(new(big.Int).SetBytes(h[:]), share.Y, N)
}

func combineSigs(sigs []*big.Int, shares []Share, fact, N *big.Int) *big.Int {
	res := big.NewInt(1)
	for i := range shares {
		denom, numer := big.NewInt(1), big.NewInt(1)
		for j := range shares {
			if i == j {
				continue
			}
			numer.Mul(numer, shares[j].X)
			denom.Mul(denom, new(big.Int).Sub(shares[j].X, shares[i].X))
		}
		lambda := new(big.Int).Div(fact, denom)
		lambda.Mul(lambda, numer)
		res.Mul(res, new(big.Int).Exp(sigs[i], lambda, N)).Mod(res, N)
	}
	return res
}

func verifySig(pk *rsa.PublicKey, msg []byte, sig, fact *big.Int) bool {
	h := sha256.Sum256(msg)
	hPow := new(big.Int).Exp(new(big.Int).SetBytes(h[:]), fact, pk.N)
	sigPow := new(big.Int).Exp(sig, big.NewInt(int64(pk.E)), pk.N)
	return sigPow.Cmp(hPow) == 0
}
