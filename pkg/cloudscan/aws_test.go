package cloudscan

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

type fakeKMS struct {
	keys  map[string]kmstypes.KeyMetadata
	pages [][]string
	calls int
}

func (f *fakeKMS) ListKeys(_ context.Context, in *kms.ListKeysInput, _ ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	page := 0
	if in.Marker != nil {
		page = int((*in.Marker)[0] - '0')
	}
	out := &kms.ListKeysOutput{}
	for _, id := range f.pages[page] {
		out.Keys = append(out.Keys, kmstypes.KeyListEntry{KeyId: aws.String(id)})
	}
	if page+1 < len(f.pages) {
		out.Truncated, out.NextMarker = true, aws.String(string(rune('0'+page+1)))
	}
	return out, nil
}

func (f *fakeKMS) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	f.calls++
	m, ok := f.keys[*in.KeyId]
	if !ok {
		return nil, errors.New("AccessDeniedException")
	}
	m.KeyId = in.KeyId
	return &kms.DescribeKeyOutput{KeyMetadata: &m}, nil
}

type fakeACM struct{ asked []acmtypes.KeyAlgorithm }

func (f *fakeACM) ListCertificates(_ context.Context, in *acm.ListCertificatesInput, _ ...func(*acm.Options)) (*acm.ListCertificatesOutput, error) {
	if in.Includes != nil {
		f.asked = in.Includes.KeyTypes
	}
	exp := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	return &acm.ListCertificatesOutput{CertificateSummaryList: []acmtypes.CertificateSummary{
		{CertificateArn: aws.String("arn:aws:acm:eu-west-1:1:certificate/rsa"), DomainName: aws.String("www.example.com"), KeyAlgorithm: acmtypes.KeyAlgorithmRsa2048, NotAfter: &exp, InUse: aws.Bool(true)},
		{CertificateArn: aws.String("arn:aws:acm:eu-west-1:1:certificate/ec"), DomainName: aws.String("api.example.com"), KeyAlgorithm: acmtypes.KeyAlgorithmEcPrime256v1, NotAfter: &exp},
	}}, nil
}

type fakeELB struct{}

func (fakeELB) DescribeLoadBalancers(_ context.Context, _ *elb.DescribeLoadBalancersInput, _ ...func(*elb.Options)) (*elb.DescribeLoadBalancersOutput, error) {
	return &elb.DescribeLoadBalancersOutput{LoadBalancers: []elbtypes.LoadBalancer{
		{LoadBalancerArn: aws.String("arn:lb/web"), LoadBalancerName: aws.String("web"), DNSName: aws.String("web-1.elb.amazonaws.com"), Scheme: elbtypes.LoadBalancerSchemeEnumInternetFacing},
	}}, nil
}

func (fakeELB) DescribeSSLPolicies(_ context.Context, in *elb.DescribeSSLPoliciesInput, _ ...func(*elb.Options)) (*elb.DescribeSSLPoliciesOutput, error) {
	policies := map[string]elbtypes.SslPolicy{
		"ELBSecurityPolicy-TLS13-1-2-2021-06":    {SslProtocols: []string{"TLSv1.2", "TLSv1.3"}, Ciphers: []elbtypes.Cipher{{Name: aws.String("ECDHE-RSA-AES128-GCM-SHA256")}}},
		"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09": {SslProtocols: []string{"TLSv1.2", "TLSv1.3"}, Ciphers: []elbtypes.Cipher{{Name: aws.String("ECDHE-RSA-AES128-GCM-SHA256")}}},
		"ELBSecurityPolicy-TLS13-1-0-PQ-2025-09": {SslProtocols: []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"},
			Ciphers: []elbtypes.Cipher{{Name: aws.String("ECDHE-RSA-AES128-GCM-SHA256")}, {Name: aws.String("AES128-SHA")}}},
	}
	out := &elb.DescribeSSLPoliciesOutput{}
	for _, n := range in.Names {
		p := policies[n]
		p.Name = aws.String(n)
		out.SslPolicies = append(out.SslPolicies, p)
	}
	return out, nil
}

func (fakeELB) DescribeListeners(_ context.Context, in *elb.DescribeListenersInput, _ ...func(*elb.Options)) (*elb.DescribeListenersOutput, error) {
	return &elb.DescribeListenersOutput{Listeners: []elbtypes.Listener{
		{ListenerArn: aws.String("l1"), Port: aws.Int32(443), Protocol: elbtypes.ProtocolEnumHttps, SslPolicy: aws.String("ELBSecurityPolicy-TLS13-1-2-2021-06")},
		{ListenerArn: aws.String("l2"), Port: aws.Int32(8443), Protocol: elbtypes.ProtocolEnumHttps, SslPolicy: aws.String("ELBSecurityPolicy-TLS13-1-2-PQ-2025-09")},
		{ListenerArn: aws.String("l3"), Port: aws.Int32(80), Protocol: elbtypes.ProtocolEnumHttp},
		{ListenerArn: aws.String("l4"), Port: aws.Int32(9443), Protocol: elbtypes.ProtocolEnumTls, SslPolicy: aws.String("ELBSecurityPolicy-TLS13-1-0-PQ-2025-09")},
	}}, nil
}

func clients() []AWSRegion {
	k := &fakeKMS{
		pages: [][]string{{"sym", "rsa-enc"}, {"ec-sign", "mlkem", "mldsa", "denied", "gone"}},
		keys: map[string]kmstypes.KeyMetadata{
			"sym":     {KeySpec: kmstypes.KeySpecSymmetricDefault, KeyUsage: kmstypes.KeyUsageTypeEncryptDecrypt, KeyManager: kmstypes.KeyManagerTypeCustomer, KeyState: kmstypes.KeyStateEnabled},
			"rsa-enc": {KeySpec: kmstypes.KeySpecRsa2048, KeyUsage: kmstypes.KeyUsageTypeEncryptDecrypt, KeyManager: kmstypes.KeyManagerTypeCustomer, KeyState: kmstypes.KeyStateEnabled},
			"ec-sign": {KeySpec: kmstypes.KeySpecEccNistP256, KeyUsage: kmstypes.KeyUsageTypeSignVerify, KeyManager: kmstypes.KeyManagerTypeCustomer, KeyState: kmstypes.KeyStateEnabled},
			"mlkem":   {KeySpec: kmstypes.KeySpec("ML_KEM_768"), KeyUsage: kmstypes.KeyUsageType("ENCAPSULATE_DECAPSULATE"), KeyManager: kmstypes.KeyManagerTypeCustomer, KeyState: kmstypes.KeyStateEnabled},
			"mldsa":   {KeySpec: kmstypes.KeySpecMlDsa65, KeyUsage: kmstypes.KeyUsageTypeSignVerify, KeyManager: kmstypes.KeyManagerTypeCustomer, KeyState: kmstypes.KeyStateEnabled},
			"gone":    {KeySpec: kmstypes.KeySpecRsa4096, KeyUsage: kmstypes.KeyUsageTypeEncryptDecrypt, KeyManager: kmstypes.KeyManagerTypeCustomer, KeyState: kmstypes.KeyStatePendingDeletion},
		},
	}
	return []AWSRegion{{Region: "eu-west-1", KMS: k, ACM: &fakeACM{}, ELB: fakeELB{}}}
}

func TestAWS(t *testing.T) {
	cs := clients()
	res := ScanAWS(context.Background(), cs, scan.Options{SecrecyYears: 10})
	by := map[string]scan.Finding{}
	for _, f := range res.Findings {
		by[f.Location] = f
	}
	want := map[string]struct {
		qv   bool
		risk algo.Risk
	}{
		"aws://kms/eu-west-1/key/sym":         {false, algo.RiskNone},
		"aws://kms/eu-west-1/key/rsa-enc":     {true, algo.RiskCritical}, // encryption, 10-year secrecy
		"aws://kms/eu-west-1/key/ec-sign":     {true, algo.RiskHigh},
		"aws://kms/eu-west-1/key/mlkem":       {false, algo.RiskNone},
		"aws://kms/eu-west-1/key/mldsa":       {false, algo.RiskNone},
		"aws://acm/eu-west-1/certificate/rsa": {true, algo.RiskHigh},
		"aws://acm/eu-west-1/certificate/ec":  {true, algo.RiskHigh},
		"aws://elbv2/eu-west-1/web:443":       {true, algo.RiskCritical},
		"aws://elbv2/eu-west-1/web:8443":      {false, algo.RiskNone},
	}
	for loc, w := range want {
		f, ok := by[loc]
		if !ok {
			t.Errorf("missing %s (have %v)", loc, keys(by))
			continue
		}
		if f.QuantumVulnerable != w.qv || f.Risk != w.risk {
			t.Errorf("%s: qv %v risk %v, want %v %v", loc, f.QuantumVulnerable, f.Risk, w.qv, w.risk)
		}
	}
	if _, ok := by["aws://kms/eu-west-1/key/gone"]; ok {
		t.Error("keys pending deletion should not be reported")
	}
	if _, ok := by["aws://elbv2/eu-west-1/web:80"]; ok {
		t.Error("plain HTTP listener reported as TLS")
	}
	if l := by["aws://elbv2/eu-west-1/web:443"]; !strings.Contains(l.Advice, "PQ") || l.Labels["confidence"] == "" || l.Labels["internet_facing"] != "yes" {
		t.Errorf("listener advice/labels: %+v", l)
	}
	if len(res.ErrorList) != 1 || !strings.Contains(res.ErrorList[0], "denied") {
		t.Errorf("errors: %v", res.ErrorList)
	}
	if len(cs[0].ACM.(*fakeACM).asked) < 7 {
		t.Error("ACM ListCertificates must ask for every key type (it returns only RSA by default)")
	}
	if res.Source != "aws://eu-west-1" || res.Summary.Findings != len(res.Findings) {
		t.Errorf("source %s summary %+v", res.Source, res.Summary)
	}
}

func keys(m map[string]scan.Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

type deniedKMS struct{}

func (deniedKMS) ListKeys(context.Context, *kms.ListKeysInput, ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	return nil, errors.New("AccessDeniedException")
}
func (deniedKMS) DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	return nil, errors.New("AccessDeniedException")
}

type deniedACM struct{}

func (deniedACM) ListCertificates(context.Context, *acm.ListCertificatesInput, ...func(*acm.Options)) (*acm.ListCertificatesOutput, error) {
	return nil, errors.New("AccessDeniedException")
}

type deniedELB struct{}

func (deniedELB) DescribeLoadBalancers(context.Context, *elb.DescribeLoadBalancersInput, ...func(*elb.Options)) (*elb.DescribeLoadBalancersOutput, error) {
	return nil, errors.New("AccessDenied")
}
func (deniedELB) DescribeSSLPolicies(context.Context, *elb.DescribeSSLPoliciesInput, ...func(*elb.Options)) (*elb.DescribeSSLPoliciesOutput, error) {
	return nil, errors.New("AccessDenied")
}
func (deniedELB) DescribeListeners(context.Context, *elb.DescribeListenersInput, ...func(*elb.Options)) (*elb.DescribeListenersOutput, error) {
	return nil, errors.New("AccessDenied")
}

func TestAWSDeniedIsNotAssessed(t *testing.T) {
	res := ScanAWS(context.Background(), []AWSRegion{{Region: "us-east-1", KMS: deniedKMS{}, ACM: deniedACM{}, ELB: deniedELB{}}}, scan.Options{})
	if res.Assessment != scan.AssessmentNone || res.Score != 0 {
		t.Fatalf("every API denied: assessment %q score %d", res.Assessment, res.Score)
	}
	full := ScanAWS(context.Background(), clients(), scan.Options{SecrecyYears: 10})
	if full.Assessment != scan.AssessmentPartial || full.Summary.Objects < 9 {
		t.Fatalf("one denied key: assessment %q objects %d", full.Assessment, full.Summary.Objects)
	}
}

// A policy with "PQ" in its name can still allow TLS 1.0 and RSA key
// transport: the name alone must not make it safe.
func TestELBPolicyDetailsCount(t *testing.T) {
	res := ScanAWS(context.Background(), clients(), scan.Options{SecrecyYears: 10})
	for _, f := range res.Findings {
		if f.Location == "aws://elbv2/eu-west-1/web:9443" {
			n := ""
			for _, a := range f.Algorithms {
				n += a.Name + ","
			}
			if f.Risk < algo.RiskHigh || !strings.Contains(n, "TLS 1.0") || !strings.Contains(f.Labels["ssl_protocols"], "TLSv1.1") || !strings.Contains(n, "RSA") {
				t.Fatalf("PQ-named policy allowing TLS 1.0 and RSA key transport: risk %v algos %s labels %v", f.Risk, n, f.Labels)
			}
			return
		}
	}
	t.Fatal("listener on 9443 missing")
}
