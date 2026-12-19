// Package cloudscan inventories cryptography configured in cloud accounts,
// using read-only API calls: KMS key types, certificate key algorithms and
// load balancer TLS policies.
package cloudscan

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	apigw "github.com/aws/aws-sdk-go-v2/service/apigateway"
	apigw2 "github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	clb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Formats of cloud findings.
const (
	FormatKMSKey      = "Cloud KMS key"
	FormatCloudCert   = "Cloud certificate"
	FormatLBListener  = "Load balancer TLS listener"
	AWSPermissionsDoc = "kms:ListKeys, kms:DescribeKey, acm:ListCertificates, elasticloadbalancing:DescribeLoadBalancers, elasticloadbalancing:DescribeListeners, elasticloadbalancing:DescribeSSLPolicies, elasticloadbalancing:DescribeLoadBalancerPolicies, cloudfront:ListDistributions, apigateway:GET"
)

// KMSAPI is the subset of the KMS client used (read-only).
type KMSAPI interface {
	ListKeys(context.Context, *kms.ListKeysInput, ...func(*kms.Options)) (*kms.ListKeysOutput, error)
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
}

// ACMAPI is the subset of the ACM client used (read-only).
type ACMAPI interface {
	ListCertificates(context.Context, *acm.ListCertificatesInput, ...func(*acm.Options)) (*acm.ListCertificatesOutput, error)
}

// ELBAPI is the subset of the Elastic Load Balancing v2 client used (read-only).
type ELBAPI interface {
	DescribeLoadBalancers(context.Context, *elb.DescribeLoadBalancersInput, ...func(*elb.Options)) (*elb.DescribeLoadBalancersOutput, error)
	DescribeListeners(context.Context, *elb.DescribeListenersInput, ...func(*elb.Options)) (*elb.DescribeListenersOutput, error)
	DescribeSSLPolicies(context.Context, *elb.DescribeSSLPoliciesInput, ...func(*elb.Options)) (*elb.DescribeSSLPoliciesOutput, error)
}

// AWSRegion holds the clients for one region. Nil clients are skipped.
type AWSRegion struct {
	Region string
	KMS    KMSAPI
	ACM    ACMAPI
	ELB    ELBAPI
	// Classic Load Balancers, API Gateway custom domains (REST, and HTTP
	// and WebSocket APIs), and CloudFront, which is global: set it on one
	// region only.
	CLB          ClassicELBAPI
	APIGateway   APIGatewayAPI
	APIGatewayV2 APIGatewayV2API
	CloudFront   CloudFrontAPI
}

// NewAWS builds clients for the given regions from the default credential
// chain (environment, profile, SSO, instance role).
func NewAWS(ctx context.Context, regions []string) ([]AWSRegion, error) {
	return NewAWSWithRole(ctx, regions, "")
}

// NewAWSWithRole is NewAWS in another account: the default credentials
// assume roleARN (a read-only role) first. An empty roleARN uses the
// default credentials as they are.
func NewAWSWithRole(ctx context.Context, regions []string, roleARN string) ([]AWSRegion, error) {
	base, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}
	var creds aws.CredentialsProvider
	if roleARN != "" {
		stsCfg := base.Copy()
		if stsCfg.Region == "" {
			stsCfg.Region = "us-east-1"
		}
		creds = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(stsCfg), roleARN, func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = "rewrap-scanner"
		}))
	}
	var out []AWSRegion
	for _, r := range regions {
		cfg := base.Copy()
		cfg.Region = r
		if creds != nil {
			cfg.Credentials = creds
		}
		reg := AWSRegion{Region: r, KMS: kms.NewFromConfig(cfg), ACM: acm.NewFromConfig(cfg), ELB: elb.NewFromConfig(cfg),
			CLB: clb.NewFromConfig(cfg), APIGateway: apigw.NewFromConfig(cfg), APIGatewayV2: apigw2.NewFromConfig(cfg)}
		if len(out) == 0 {
			reg.CloudFront = cloudfront.NewFromConfig(cfg)
		}
		out = append(out, reg)
	}
	return out, nil
}

// ScanAWS inventories every region. API errors are recorded per call and do
// not stop the scan (a missing permission hides only that part).
func ScanAWS(ctx context.Context, regions []AWSRegion, o scan.Options) *scan.Result {
	var names []string
	for _, r := range regions {
		names = append(names, r.Region)
	}
	res := &scan.Result{Tool: "rewrap", Version: scan.ToolVersion, Source: "aws://" + strings.Join(names, ","), Started: time.Now().UTC(), Secrecy: o.SecrecyYears,
		Summary: scan.Summary{ByRisk: map[string]int{}, ByFormat: map[string]int{}, ByMigrate: map[string]int{}}}
	add := func(f *scan.Finding) { res.Add(*f.Finalize(o), algo.RiskNone) }
	seen := func() { res.Summary.Objects++ } // every resource examined, found or not
	fail := func(region, what string, err error) { res.AddError(fmt.Sprintf("%s %s: %v", region, what, err)) }
	for _, r := range regions {
		if r.KMS != nil {
			scanKMS(ctx, r, add, seen, fail)
		}
		if r.ACM != nil {
			scanACM(ctx, r, add, seen, fail)
		}
		if r.ELB != nil {
			scanELB(ctx, r, add, seen, fail)
		}
		if r.CLB != nil {
			scanClassicELB(ctx, r, add, seen, fail)
		}
		if r.APIGateway != nil {
			scanAPIGateway(ctx, r, add, seen, fail)
		}
		if r.APIGatewayV2 != nil {
			scanAPIGatewayV2(ctx, r, add, seen, fail)
		}
		if r.CloudFront != nil {
			scanCloudFront(ctx, r, add, seen, fail)
		}
	}
	res.Finish()
	return res
}

// kmsAlgorithm maps a KMS key spec and usage to a name the classifier knows.
func kmsAlgorithm(spec kmstypes.KeySpec, usage kmstypes.KeyUsageType) string {
	s := string(spec)
	sign := usage == kmstypes.KeyUsageTypeSignVerify
	switch {
	case s == "SYMMETRIC_DEFAULT":
		return "AES-256-GCM"
	case strings.HasPrefix(s, "HMAC_"):
		return "HMAC-SHA" + strings.TrimPrefix(s, "HMAC_")
	case strings.HasPrefix(s, "ML_KEM_"):
		return "ML-KEM-" + strings.TrimPrefix(s, "ML_KEM_")
	case strings.HasPrefix(s, "ML_DSA_"):
		return "ML-DSA-" + strings.TrimPrefix(s, "ML_DSA_")
	case strings.HasPrefix(s, "RSA_"):
		if sign {
			return "RSA-" + strings.TrimPrefix(s, "RSA_") + " signature"
		}
		return "RSA-" + strings.TrimPrefix(s, "RSA_")
	case s == "ECC_NIST_EDWARDS25519":
		return "Ed25519"
	case strings.HasPrefix(s, "ECC_"):
		curve := map[string]string{"ECC_NIST_P256": "P-256", "ECC_NIST_P384": "P-384", "ECC_NIST_P521": "P-521", "ECC_SECG_P256K1": "secp256k1"}[s]
		if sign {
			return "ECDSA-" + curve
		}
		return "ECDH-" + curve
	}
	return s
}

func scanKMS(ctx context.Context, r AWSRegion, add func(*scan.Finding), seen func(), fail func(string, string, error)) {
	in := &kms.ListKeysInput{}
	for {
		out, err := r.KMS.ListKeys(ctx, in)
		if err != nil {
			fail(r.Region, "kms:ListKeys", err)
			return
		}
		for _, k := range out.Keys {
			seen()
			d, err := r.KMS.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: k.KeyId})
			if err != nil {
				fail(r.Region, "kms:DescribeKey "+aws.ToString(k.KeyId), err)
				continue
			}
			m := d.KeyMetadata
			if m.KeyState == kmstypes.KeyStatePendingDeletion || m.KeyState == kmstypes.KeyStatePendingReplicaDeletion {
				continue
			}
			a := algo.Classify(kmsAlgorithm(m.KeySpec, m.KeyUsage))
			if a.QuantumVulnerable {
				a.Advice = "Quantum-vulnerable KMS key. For encryption, use a symmetric key (SYMMETRIC_DEFAULT) or an ML-KEM key; for signatures, plan a move to an ML-DSA key and re-sign what must stay verifiable."
			}
			f := &scan.Finding{Location: fmt.Sprintf("aws://kms/%s/key/%s", r.Region, aws.ToString(m.KeyId)), Format: FormatKMSKey,
				Algorithms: []algo.Info{a}, Migrate: scan.MigrateManual,
				Detail: fmt.Sprintf("%s key, usage %s, %s-managed", m.KeySpec, m.KeyUsage, strings.ToLower(string(m.KeyManager))),
				Labels: map[string]string{"key_spec": string(m.KeySpec), "key_usage": string(m.KeyUsage), "key_manager": string(m.KeyManager),
					"key_state": string(m.KeyState), "description": aws.ToString(m.Description), "confidence": "high"}}
			add(f)
		}
		if !out.Truncated || out.NextMarker == nil {
			return
		}
		in.Marker = out.NextMarker
	}
}

func certAlgorithm(k acmtypes.KeyAlgorithm) string {
	s := string(k)
	switch {
	case strings.HasPrefix(s, "RSA_"):
		return "RSA-" + strings.TrimPrefix(s, "RSA_") + " signature"
	case s == "EC_prime256v1":
		return "ECDSA-P-256"
	case s == "EC_secp384r1":
		return "ECDSA-P-384"
	case s == "EC_secp521r1":
		return "ECDSA-P-521"
	}
	return s
}

func scanACM(ctx context.Context, r AWSRegion, add func(*scan.Finding), seen func(), fail func(string, string, error)) {
	// Without Includes, ListCertificates returns only RSA_1024 and RSA_2048
	// certificates; ask for every key type.
	in := &acm.ListCertificatesInput{Includes: &acmtypes.Filters{KeyTypes: acmtypes.KeyAlgorithm("").Values()}}
	for {
		out, err := r.ACM.ListCertificates(ctx, in)
		if err != nil {
			fail(r.Region, "acm:ListCertificates", err)
			return
		}
		for _, c := range out.CertificateSummaryList {
			seen()
			arn := aws.ToString(c.CertificateArn)
			id := arn[strings.LastIndex(arn, "/")+1:]
			a := algo.Classify(certAlgorithm(c.KeyAlgorithm))
			f := &scan.Finding{Location: fmt.Sprintf("aws://acm/%s/certificate/%s", r.Region, id), Format: FormatCloudCert,
				Algorithms: []algo.Info{a}, Migrate: scan.MigrateManual,
				Detail: fmt.Sprintf("%s certificate for %s", c.KeyAlgorithm, aws.ToString(c.DomainName)),
				Labels: map[string]string{"subject": aws.ToString(c.DomainName), "arn": arn, "in_use": yesNo(aws.ToBool(c.InUse)), "confidence": "high"}}
			if c.NotAfter != nil {
				f.Labels["not_after"] = c.NotAfter.UTC().Format(time.RFC3339)
			}
			add(f)
		}
		if out.NextToken == nil {
			return
		}
		in.NextToken = out.NextToken
	}
}

// policyDetails adds what a TLS security policy allows: old protocol
// versions and RSA key transport suites are reported whatever its name says.
func policyDetails(ctx context.Context, r AWSRegion, name string, cache map[string]*elbtypes.SslPolicy, f *scan.Finding) {
	p, ok := cache[name]
	if !ok {
		out, err := r.ELB.DescribeSSLPolicies(ctx, &elb.DescribeSSLPoliciesInput{Names: []string{name}})
		if err == nil && len(out.SslPolicies) > 0 {
			p = &out.SslPolicies[0]
		}
		cache[name] = p
	}
	if p == nil {
		f.Labels["policy_details"] = "unavailable (needs elasticloadbalancing:DescribeSSLPolicies)"
		return
	}
	f.Labels["ssl_protocols"] = strings.Join(p.SslProtocols, ",")
	for _, v := range p.SslProtocols {
		switch v {
		case "TLSv1", "TLSv1.0":
			f.Algorithms = append(f.Algorithms, algo.Classify("TLS 1.0"))
		case "TLSv1.1":
			f.Algorithms = append(f.Algorithms, algo.Classify("TLS 1.1"))
		case "SSLv3":
			f.Algorithms = append(f.Algorithms, algo.Classify("SSL 3.0"))
		}
	}
	var rsaKex []string
	for _, c := range p.Ciphers {
		n := aws.ToString(c.Name)
		// OpenSSL-style names: ECDHE-/DHE- prefixes are ephemeral key
		// exchange, TLS_ names are TLS 1.3 suites; the rest are RSA key
		// transport.
		if n != "" && !strings.HasPrefix(n, "ECDHE-") && !strings.HasPrefix(n, "DHE-") && !strings.HasPrefix(n, "TLS_") {
			rsaKex = append(rsaKex, n)
		}
	}
	if len(rsaKex) > 0 {
		a := algo.Classify("RSA")
		a.Advice = "The policy allows RSA key transport suites (" + strings.Join(rsaKex, ", ") + "): no forward secrecy, quantum-vulnerable. Choose a policy without them."
		f.Algorithms = append(f.Algorithms, a)
		f.Labels["rsa_key_transport"] = strings.Join(rsaKex, ",")
	}
}

func scanELB(ctx context.Context, r AWSRegion, add func(*scan.Finding), seen func(), fail func(string, string, error)) {
	in := &elb.DescribeLoadBalancersInput{}
	policies := map[string]*elbtypes.SslPolicy{}
	for {
		out, err := r.ELB.DescribeLoadBalancers(ctx, in)
		if err != nil {
			fail(r.Region, "elasticloadbalancing:DescribeLoadBalancers", err)
			return
		}
		for _, lb := range out.LoadBalancers {
			ls, err := r.ELB.DescribeListeners(ctx, &elb.DescribeListenersInput{LoadBalancerArn: lb.LoadBalancerArn})
			if err != nil {
				seen() // the load balancer could not be examined
				fail(r.Region, "elasticloadbalancing:DescribeListeners "+aws.ToString(lb.LoadBalancerName), err)
				continue
			}
			for _, l := range ls.Listeners {
				if l.Protocol != elbtypes.ProtocolEnumHttps && l.Protocol != elbtypes.ProtocolEnumTls {
					continue
				}
				seen()
				policy := aws.ToString(l.SslPolicy)
				pq := strings.Contains(policy, "PQ")
				var a algo.Info
				if pq {
					a = algo.Classify("X25519MLKEM768")
				} else {
					a = algo.Classify("ECDHE")
					a.Advice = "This listener's TLS policy has no post-quantum key exchange: recorded traffic can be decrypted later. Switch to a security policy with PQ in its name (`rewrap remediate aws-elb`), after `rewrap pqcheck` confirms clients' paths tolerate it."
				}
				f := &scan.Finding{Location: fmt.Sprintf("aws://elbv2/%s/%s:%d", r.Region, aws.ToString(lb.LoadBalancerName), aws.ToInt32(l.Port)),
					Format: FormatLBListener, Algorithms: []algo.Info{a}, Migrate: scan.MigrateManual,
					Detail: fmt.Sprintf("%s listener on %s, policy %s", l.Protocol, aws.ToString(lb.DNSName), policy),
					Labels: map[string]string{"ssl_policy": policy, "dns_name": aws.ToString(lb.DNSName), "listener_arn": aws.ToString(l.ListenerArn),
						"internet_facing": yesNo(lb.Scheme == elbtypes.LoadBalancerSchemeEnumInternetFacing),
						"confidence":      "medium: post-quantum support from the security policy name; confirm with rewrap scan tls://" + aws.ToString(lb.DNSName) + fmt.Sprintf(":%d", aws.ToInt32(l.Port))}}
				policyDetails(ctx, r, policy, policies, f)
				add(f)
			}
		}
		if out.NextMarker == nil {
			return
		}
		in.Marker = out.NextMarker
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
