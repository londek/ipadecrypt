//nolint:wsl // Trust setup follows certificate validation order.
package storeauth

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// apple_root_ca.cer is Apple Root CA, the trust anchor of Apple's
// authentication services. It is the legacy
// https://www.apple.com/appleca/AppleIncRootCertificate.cer certificate.
//
//go:embed apple_root_ca.cer
var appleRootCertificate []byte

// NewHTTPClient returns the isolated client used for Apple authentication.
func NewHTTPClient(jar http.CookieJar) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: systemRootsWithApple()}

	return &http.Client{
		Transport: transport,
		Jar:       jar,
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func isUnknownAuthority(err error) bool {
	var unknown x509.UnknownAuthorityError

	return errors.As(err, &unknown)
}

// systemRootsWithApple returns the host trust store plus Apple's root CA. The
// root is embedded because Apple's CDN does not serve the legacy certificate
// download in every region (it answers 403/404 in mainland China), which made
// every first sign-in fail before it reached the Store.
func systemRootsWithApple() *x509.CertPool {
	roots, _ := x509.SystemCertPool()
	if roots == nil {
		roots = x509.NewCertPool()
	}

	if certificate, err := appleRootCA(time.Now()); err == nil {
		roots.AddCert(certificate)
	}

	return roots
}

func appleRootCA(now time.Time) (*x509.Certificate, error) {
	certificate, err := x509.ParseCertificate(appleRootCertificate)
	if err != nil {
		return nil, fmt.Errorf("parse Apple root: %w", err)
	}
	if !validAppleRoot(certificate, now) {
		return nil, errors.New("bundled Apple root is invalid")
	}

	return certificate, nil
}

func installAppleRoot(client *http.Client) error {
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		return errors.New("apple authentication transport is unsupported")
	}

	config := transport.TLSClientConfig
	if config == nil {
		config = &tls.Config{}
	}

	updated := transport.Clone()
	updated.TLSClientConfig = config.Clone()
	updated.TLSClientConfig.RootCAs = systemRootsWithApple()
	updated.TLSClientConfig.MinVersion = tls.VersionTLS12
	transport.CloseIdleConnections()
	client.Transport = updated

	return nil
}

func validAppleRoot(certificate *x509.Certificate, now time.Time) bool {
	if certificate == nil || !certificate.IsCA || !certificate.BasicConstraintsValid ||
		certificate.KeyUsage&x509.KeyUsageCertSign == 0 || certificate.Subject.CommonName != "Apple Root CA" ||
		!bytes.Equal(certificate.RawSubject, certificate.RawIssuer) || now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
		return false
	}

	for _, organization := range certificate.Subject.Organization {
		if organization == "Apple Inc." {
			return true
		}
	}

	return false
}
