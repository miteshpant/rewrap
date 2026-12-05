package cloudscan

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	apigw "github.com/aws/aws-sdk-go-v2/service/apigateway"
	apigw2 "github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	clb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Formats of the edge findings.
const (
	FormatCDN        = "CDN distribution"
	FormatAPIGateway = "API gateway domain"
)

// ClassicELBAPI is the subset of the Classic Load Balancer client used.
type ClassicELBAPI interface {
	DescribeLoadBalancers(context.Context, *clb.DescribeLoadBalancersInput, ...func(*clb.Options)) (*clb.DescribeLoadBalancersOutput, error)
	DescribeLoadBalancerPolicies(context.Context, *clb.DescribeLoadBalancerPoliciesInput, ...func(*clb.Options)) (*clb.DescribeLoadBalancerPoliciesOutput, error)
}

// CloudFrontAPI is the subset of the CloudFront client used (global).
type CloudFrontAPI interface {
	ListDistributions(context.Context, *cloudfront.ListDistributionsInput, ...func(*cloudfront.Options)) (*cloudfront.ListDistributionsOutput, error)
}

// APIGatewayAPI is the subset of the API Gateway (REST APIs) client used.
type APIGatewayAPI interface {
	GetDomainNames(context.Context, *apigw.GetDomainNamesInput, ...func(*apigw.Options)) (*apigw.GetDomainNamesOutput, error)
}

// APIGatewayV2API is the subset of the API Gateway v2 (HTTP and WebSocket
// APIs) client used.
type APIGatewayV2API interface {
	GetDomainNames(context.Context, *apigw2.GetDomainNamesInput, ...func(*apigw2.Options)) (*apigw2.GetDomainNamesOutput, error)
}

// classicKex is the verdict for endpoints that cannot negotiate a
// post-quantum key exchange whatever their configuration.
func classicKex(advice string) algo.Info {
	a := algo.Classify("ECDHE")
	a.Advice = advice
	return a
}

func scanClassicELB(ctx context.Context, r AWSRegion, add func(*scan.Finding), seen func(), fail func(string, string, error)) {
	in := &clb.DescribeLoadBalancersInput{}
	for {
		out, err := r.CLB.DescribeLoadBalancers(ctx, in)
		if err != nil {
			fail(r.Region, "elasticloadbalancing:DescribeLoadBalancers (Classic)", err)
			return
		}
		for _, lb := range out.LoadBalancerDescriptions {
			for _, ld := range lb.ListenerDescriptions {
				if ld.Listener == nil {
					continue
				}
				proto := strings.ToUpper(aws.ToString(ld.Listener.Protocol))
				if proto != "HTTPS" && proto != "SSL" {
					continue
				}
				seen()
				name := aws.ToString(lb.LoadBalancerName)
				f := &scan.Finding{Location: fmt.Sprintf("aws://elb/%s/%s:%d", r.Region, name, ld.Listener.LoadBalancerPort),
					Format: FormatLBListener, Migrate: scan.MigrateManual,
					Algorithms: []algo.Info{classicKex("Classic Load Balancers cannot negotiate post-quantum key exchange: recorded traffic can be decrypted later. Move this listener to an Application or Network Load Balancer with a PQ security policy (`rewrap remediate aws-elb`).")},
					Detail:     fmt.Sprintf("%s listener on %s (Classic Load Balancer)", proto, aws.ToString(lb.DNSName)),
					Labels: map[string]string{"dns_name": aws.ToString(lb.DNSName), "pq_key_exchange": "no", "load_balancer": "classic",
						"internet_facing": yesNo(aws.ToString(lb.Scheme) == "internet-facing")}}
				classicPolicy(ctx, r, name, ld.PolicyNames, f)
				add(f)
			}
		}
		if out.NextMarker == nil {
			return
		}
		in.Marker = out.NextMarker
	}
}

// classicPolicy reads the listener's SSL negotiation policy: protocol
// versions and RSA key transport ciphers it enables.
func classicPolicy(ctx context.Context, r AWSRegion, lb string, names []string, f *scan.Finding) {
	if len(names) == 0 {
		return
	}
	out, err := r.CLB.DescribeLoadBalancerPolicies(ctx, &clb.DescribeLoadBalancerPoliciesInput{LoadBalancerName: aws.String(lb), PolicyNames: names})
	if err != nil {
		f.Labels["policy_details"] = "unavailable (needs elasticloadbalancing:DescribeLoadBalancerPolicies)"
		return
	}
	var rsaKex, protos []string
	for _, p := range out.PolicyDescriptions {
		if aws.ToString(p.PolicyTypeName) != "SSLNegotiationPolicyType" {
			continue
		}
		f.Labels["ssl_policy"] = aws.ToString(p.PolicyName)
		for _, a := range p.PolicyAttributeDescriptions {
			n, v := aws.ToString(a.AttributeName), aws.ToString(a.AttributeValue)
			if n == "Reference-Security-Policy" {
				f.Labels["reference_policy"] = v
				continue
			}
			if v != "true" || n == "Server-Defined-Cipher-Order" {
				continue
			}
			switch n {
			case "Protocol-SSLv3":
				f.Algorithms, protos = append(f.Algorithms, algo.Classify("SSL 3.0")), append(protos, "SSLv3")
			case "Protocol-TLSv1":
				f.Algorithms, protos = append(f.Algorithms, algo.Classify("TLS 1.0")), append(protos, "TLSv1")
			case "Protocol-TLSv1.1":
				f.Algorithms, protos = append(f.Algorithms, algo.Classify("TLS 1.1")), append(protos, "TLSv1.1")
			case "Protocol-TLSv1.2":
				protos = append(protos, "TLSv1.2")
			default:
				if !strings.HasPrefix(n, "ECDHE-") && !strings.HasPrefix(n, "DHE-") && !strings.HasPrefix(n, "Protocol-") {
					rsaKex = append(rsaKex, n)
				}
			}
		}
	}
	f.Labels["ssl_protocols"] = strings.Join(protos, ",")
	if len(rsaKex) > 0 {
		sort.Strings(rsaKex)
		a := algo.Classify("RSA")
		a.Advice = "The policy enables RSA key transport ciphers (" + strings.Join(rsaKex, ", ") + "): no forward secrecy, quantum-vulnerable."
		f.Algorithms = append(f.Algorithms, a)
		f.Labels["rsa_key_transport"] = strings.Join(rsaKex, ",")
	}
}

// cloudFrontLegacy lists the old protocol versions a viewer certificate's
// minimum protocol version still allows.
func cloudFrontLegacy(vc *cftypes.ViewerCertificate) (string, []string) {
	if vc == nil || aws.ToBool(vc.CloudFrontDefaultCertificate) {
		return "TLSv1 (default *.cloudfront.net certificate)", []string{"TLS 1.0", "TLS 1.1"}
	}
	v := string(vc.MinimumProtocolVersion)
	switch vc.MinimumProtocolVersion {
	case cftypes.MinimumProtocolVersionSSLv3:
		return v, []string{"SSL 3.0", "TLS 1.0", "TLS 1.1"}
	case cftypes.MinimumProtocolVersionTLSv1, cftypes.MinimumProtocolVersionTLSv12016:
		return v, []string{"TLS 1.0", "TLS 1.1"}
	case cftypes.MinimumProtocolVersionTLSv112016:
		return v, []string{"TLS 1.1"}
	}
	return v, nil
}

func scanCloudFront(ctx context.Context, r AWSRegion, add func(*scan.Finding), seen func(), fail func(string, string, error)) {
	in := &cloudfront.ListDistributionsInput{}
	for {
		out, err := r.CloudFront.ListDistributions(ctx, in)
		if err != nil {
			fail("global", "cloudfront:ListDistributions", err)
			return
		}
		if out.DistributionList == nil {
			return
		}
		for _, d := range out.DistributionList.Items {
			seen()
			host := aws.ToString(d.DomainName)
			if d.Aliases != nil && len(d.Aliases.Items) > 0 {
				host = d.Aliases.Items[0]
			}
			minV, legacy := cloudFrontLegacy(d.ViewerCertificate)
			f := &scan.Finding{Location: "aws://cloudfront/" + aws.ToString(d.Id), Format: FormatCDN, Migrate: scan.MigrateManual,
				Detail: fmt.Sprintf("CloudFront distribution %s, minimum protocol %s", host, minV),
				Labels: map[string]string{"domain": host, "minimum_protocol": minV, "pq_key_exchange": "unknown",
					"confidence": "low: the API does not expose key exchange; confirm with rewrap scan tls://" + host}}
			a := algo.Classify("TLS 1.2")
			a.Advice = "The CloudFront API does not say which key exchange viewers get: run `rewrap scan tls://" + host + "` to check for post-quantum key exchange."
			f.Algorithms = append(f.Algorithms, a)
			for _, v := range legacy {
				l := algo.Classify(v)
				l.Advice = "The minimum protocol version " + minV + " still allows " + v + ": choose TLSv1.2_2021 or later."
				f.Algorithms = append(f.Algorithms, l)
			}
			add(f)
		}
		if !aws.ToBool(out.DistributionList.IsTruncated) || out.DistributionList.NextMarker == nil {
			return
		}
		in.Marker = out.DistributionList.NextMarker
	}
}

// apiPolicyFinding judges an API Gateway custom domain by its security
// policy: TLS_1_0 allows TLS 1.0 and 1.1; only the *_PQ_* policies offer
// post-quantum key exchange.
func apiPolicyFinding(region, domain, policy, kind string) *scan.Finding {
	f := &scan.Finding{Location: fmt.Sprintf("aws://apigateway/%s/%s", region, domain), Format: FormatAPIGateway, Migrate: scan.MigrateManual,
		Detail: fmt.Sprintf("%s custom domain %s, security policy %s", kind, domain, policy),
		Labels: map[string]string{"security_policy": policy, "domain": domain, "pq_key_exchange": "no",
			"confidence": "medium: from the security policy name; confirm with rewrap scan tls://" + domain}}
	if strings.Contains(policy, "_PQ_") {
		f.Labels["pq_key_exchange"] = "yes"
		f.Algorithms = append(f.Algorithms, algo.Classify("X25519MLKEM768"))
	} else {
		f.Algorithms = append(f.Algorithms, classicKex("This security policy has no post-quantum key exchange. For REST APIs choose a SecurityPolicy_TLS13_1_2_PQ_* policy; HTTP and WebSocket APIs offer none yet, so front them with a CloudFront distribution or REST API that does."))
	}
	if policy == "TLS_1_0" {
		f.Algorithms = append(f.Algorithms, algo.Classify("TLS 1.0"), algo.Classify("TLS 1.1"))
	}
	return f
}

func scanAPIGateway(ctx context.Context, r AWSRegion, add func(*scan.Finding), seen func(), fail func(string, string, error)) {
	in := &apigw.GetDomainNamesInput{}
	for {
		out, err := r.APIGateway.GetDomainNames(ctx, in)
		if err != nil {
			fail(r.Region, "apigateway:GET /domainnames", err)
			return
		}
		for _, d := range out.Items {
			seen()
			add(apiPolicyFinding(r.Region, aws.ToString(d.DomainName), string(d.SecurityPolicy), "REST API"))
		}
		if out.Position == nil {
			return
		}
		in.Position = out.Position
	}
}

func scanAPIGatewayV2(ctx context.Context, r AWSRegion, add func(*scan.Finding), seen func(), fail func(string, string, error)) {
	in := &apigw2.GetDomainNamesInput{}
	for {
		out, err := r.APIGatewayV2.GetDomainNames(ctx, in)
		if err != nil {
			fail(r.Region, "apigateway:GET /v2/domainnames", err)
			return
		}
		for _, d := range out.Items {
			seen()
			policy := ""
			for _, c := range d.DomainNameConfigurations {
				if p := string(c.SecurityPolicy); policy == "" || p == "TLS_1_0" {
					policy = p // the weakest configuration decides
				}
			}
			add(apiPolicyFinding(r.Region, aws.ToString(d.DomainName), policy, "HTTP/WebSocket API"))
		}
		if out.NextToken == nil {
			return
		}
		in.NextToken = out.NextToken
	}
}
