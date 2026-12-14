package certlife

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
)

// ACMClient is the part of the ACM API used here.
type ACMClient interface {
	DescribeCertificate(context.Context, *acm.DescribeCertificateInput, ...func(*acm.Options)) (*acm.DescribeCertificateOutput, error)
	ImportCertificate(context.Context, *acm.ImportCertificateInput, ...func(*acm.Options)) (*acm.ImportCertificateOutput, error)
	RequestCertificate(context.Context, *acm.RequestCertificateInput, ...func(*acm.Options)) (*acm.RequestCertificateOutput, error)
}

// ReimportACM replaces an imported ACM certificate with a newly issued one
// under the same ARN, so load balancers, CloudFront and API Gateway that
// use the ARN pick it up without a change. ACM-issued (Amazon) certificates
// cannot be replaced this way: request a new one with RequestACM.
func ReimportACM(ctx context.Context, c ACMClient, arn string, is *Issued) (*acmtypes.CertificateDetail, error) {
	d, err := c.DescribeCertificate(ctx, &acm.DescribeCertificateInput{CertificateArn: aws.String(arn)})
	if err != nil {
		return nil, fmt.Errorf("certlife: ACM %s: %w", arn, err)
	}
	if d.Certificate != nil && d.Certificate.Type != acmtypes.CertificateTypeImported {
		return nil, fmt.Errorf("certlife: ACM %s is %s, not imported: ACM renews its own certificates; to change the key algorithm request a new one (rewrap cert acm-request) and point its users at the new ARN", arn, d.Certificate.Type)
	}
	in := &acm.ImportCertificateInput{CertificateArn: aws.String(arn), Certificate: is.LeafPEM(), PrivateKey: is.KeyPEM}
	if chain := is.IntermediatesPEM(); len(chain) > 0 {
		in.CertificateChain = chain
	}
	if _, err := c.ImportCertificate(ctx, in); err != nil {
		return nil, fmt.Errorf("certlife: ACM import into %s: %w", arn, err)
	}
	d, err = c.DescribeCertificate(ctx, &acm.DescribeCertificateInput{CertificateArn: aws.String(arn)})
	if err != nil {
		return nil, err
	}
	if d.Certificate == nil || d.Certificate.Serial == nil || !strings.EqualFold(strings.ReplaceAll(*d.Certificate.Serial, ":", ""), fmt.Sprintf("%x", is.Leaf.SerialNumber)) {
		// Serial formats differ between ACM and emulators: fall back to the expiry.
		if d.Certificate == nil || d.Certificate.NotAfter == nil || !d.Certificate.NotAfter.Equal(is.Leaf.NotAfter) {
			return d.Certificate, errors.New("certlife: ACM does not show the new certificate after the import")
		}
	}
	return d.Certificate, nil
}

// ACMKeyAlgorithms maps Rewrap key types to ACM's names.
var ACMKeyAlgorithms = map[string]acmtypes.KeyAlgorithm{
	"ecdsa-p256": acmtypes.KeyAlgorithmEcPrime256v1,
	"ecdsa-p384": acmtypes.KeyAlgorithmEcSecp384r1,
	"rsa-3072":   acmtypes.KeyAlgorithmRsa3072,
	"rsa-4096":   acmtypes.KeyAlgorithmRsa4096,
}

// RequestACM asks ACM for a new certificate with a stronger key, validated
// by DNS. It returns the new ARN; the DNS records to create are listed by
// DescribeCertificate once ACM has generated them.
func RequestACM(ctx context.Context, c ACMClient, domains []string, keyType string) (string, error) {
	if len(domains) == 0 {
		return "", errors.New("certlife: no domain names")
	}
	alg, ok := ACMKeyAlgorithms[keyType]
	if !ok {
		return "", fmt.Errorf("certlife: ACM key type %q: one of ecdsa-p256, ecdsa-p384, rsa-3072, rsa-4096", keyType)
	}
	token := "rewrap" + strings.NewReplacer(".", "", "*", "", "-", "").Replace(domains[0])
	if len(token) > 32 {
		token = token[:32]
	}
	in := &acm.RequestCertificateInput{DomainName: aws.String(domains[0]), ValidationMethod: acmtypes.ValidationMethodDns, KeyAlgorithm: alg,
		IdempotencyToken: aws.String(token)}
	if len(domains) > 1 {
		in.SubjectAlternativeNames = domains
	}
	out, err := c.RequestCertificate(ctx, in)
	if err != nil {
		return "", fmt.Errorf("certlife: ACM request: %w", err)
	}
	return aws.ToString(out.CertificateArn), nil
}
