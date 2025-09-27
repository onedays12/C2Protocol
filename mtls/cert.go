//go:build ignore
// +build ignore

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"time"
)

// 固定组织名
var orgName = "System Center Operations Manager"

func main() {

	// 生成私钥和证书，并用自己的私钥签发自己的证书（自签）
	caPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(randomBytes(20)),
		Subject: pkix.Name{
			Organization:  []string{orgName},
			Country:       []string{"US"},
			Province:      []string{""},
			Locality:      []string{"Redmond"}, // 随便写
			StreetAddress: []string{""},
			PostalCode:    []string{""},
		},
		NotBefore: time.Now(), NotAfter: time.Now().AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
		IsCA: true,
		IPAddresses: []net.IP{
			net.IPv4(127, 0, 0, 1),
			net.IPv4(192, 168, 3, 1),
			net.IPv4(203, 0, 113, 1), // RFC 5737 测试地址
		},
	}
	caCertDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	caCert, _ := x509.ParseCertificate(caCertDER)
	saveCert("ca.pem", caCertDER)
	saveKey("ca-key.pem", caPriv)

	// 生成server的私钥和证书，用CA的私钥签发server的证书
	servPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	servTmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(randomBytes(20)),
		Subject: pkix.Name{
			Organization: []string{orgName},
			Country:      []string{"US"},
			Locality:     []string{"Redmond"},
		},
		NotBefore: time.Now(), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"abcplus.xyz"},
		IPAddresses: []net.IP{
			net.IPv4(127, 0, 0, 1),
			net.IPv4(192, 168, 3, 1),
			net.IPv4(203, 0, 113, 2), // <-- RFC 5737 文档公网
		},
	}
	servDER, _ := x509.CreateCertificate(rand.Reader, servTmpl, caCert, &servPriv.PublicKey, caPriv)
	saveCert("server.pem", servDER)
	saveKey("server-key.pem", servPriv)

	// 生成client的私钥和证书，用CA的私钥签发client的证书
	cliPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(randomBytes(20)),
		Subject: pkix.Name{
			Organization: []string{orgName}, // 固定值
			Country:      []string{"US"},
			Locality:     []string{"Redmond"},
		},
		NotBefore: time.Now(), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, // 必须为 ClientAuth
	}
	cliDER, _ := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliPriv.PublicKey, caPriv)
	saveCert("client.pem", cliDER)
	saveKey("client-key.pem", cliPriv)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func saveCert(name string, der []byte) {
	f, _ := os.Create(name)
	pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	f.Close()
}
func saveKey(name string, key *ecdsa.PrivateKey) {
	b, _ := x509.MarshalECPrivateKey(key)
	f, _ := os.Create(name)
	pem.Encode(f, &pem.Block{Type: "EC PRIVATE KEY", Bytes: b})
	f.Close()
}
