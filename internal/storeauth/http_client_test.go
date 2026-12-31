package storeauth

import (
	"testing"
	"time"
)

func TestAppleRootCertificate(t *testing.T) {
	certificate, err := appleRootCA(time.Now())
	if err != nil {
		t.Fatalf("appleRootCA: %v", err)
	}
	if certificate.Subject.CommonName != "Apple Root CA" || !certificate.IsCA {
		t.Fatalf("unexpected Apple root certificate: subject=%q isCA=%t", certificate.Subject.CommonName, certificate.IsCA)
	}
}
