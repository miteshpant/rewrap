package cloudscan

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	apigw "github.com/aws/aws-sdk-go-v2/service/apigateway"
	apigwtypes "github.com/aws/aws-sdk-go-v2/service/apigateway/types"
	apigw2 "github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	apigw2types "github.com/aws/aws-sdk-go-v2/service/apigatewayv2/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	clb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing"
	clbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing/types"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

type fakeCLB struct{}

func (fakeCLB) DescribeLoadBalancers(context.Context, *clb.DescribeLoadBalancersInput, ...func(*clb.Options)) (*clb.DescribeLoadBalancersOutput, error) {
	return &clb.DescribeLoadBalancersOutput{LoadBalancerDescriptions: []clbtypes.LoadBalancerDescription{{
		LoadBalancerName: aws.String("legacy"), DNSName: aws.String("legacy.elb.example"), Scheme: aws.String("internet-facing"),
		ListenerDescriptions: []clbtypes.ListenerDescription{
			{Listener: &clbtypes.Listener{Protocol: aws.String("HTTPS"), LoadBalancerPort: 443}, PolicyNames: []string{"ELBSecurityPolicy-2016-08"}},
			{Listener: &clbtypes.Listener{Protocol: aws.String("HTTP"), LoadBalancerPort: 80}},
		}}}}, nil
}

func (fakeCLB) DescribeLoadBalancerPolicies(_ context.Context, in *clb.DescribeLoadBalancerPoliciesInput, _ ...func(*clb.Options)) (*clb.DescribeLoadBalancerPoliciesOutput, error) {
	attr := func(n, v string) clbtypes.PolicyAttributeDescription {
		return clbtypes.PolicyAttributeDescription{AttributeName: aws.String(n), AttributeValue: aws.String(v)}
	}
	return &clb.DescribeLoadBalancerPoliciesOutput{PolicyDescriptions: []clbtypes.PolicyDescription{{
		PolicyName: aws.String(in.PolicyNames[0]), PolicyTypeName: aws.String("SSLNegotiationPolicyType"),
		PolicyAttributeDescriptions: []clbtypes.PolicyAttributeDescription{
			attr("Protocol-TLSv1", "true"), attr("Protocol-TLSv1.1", "true"), attr("Protocol-TLSv1.2", "true"), attr("Protocol-SSLv3", "false"),
			attr("ECDHE-RSA-AES128-GCM-SHA256", "true"), attr("AES128-SHA", "true"), attr("DES-CBC3-SHA", "false"),
			attr("Server-Defined-Cipher-Order", "true"), attr("Reference-Security-Policy", "ELBSecurityPolicy-2016-08"),
		}}}}, nil
}

type fakeCF struct{}

func (fakeCF) ListDistributions(context.Context, *cloudfront.ListDistributionsInput, ...func(*cloudfront.Options)) (*cloudfront.ListDistributionsOutput, error) {
	return &cloudfront.ListDistributionsOutput{DistributionList: &cftypes.DistributionList{IsTruncated: aws.Bool(false), Items: []cftypes.DistributionSummary{
		{Id: aws.String("OLD"), DomainName: aws.String("d1.cloudfront.net"), Aliases: &cftypes.Aliases{Items: []string{"www.example.com"}},
			ViewerCertificate: &cftypes.ViewerCertificate{MinimumProtocolVersion: cftypes.MinimumProtocolVersionTLSv12016}},
		{Id: aws.String("NEW"), DomainName: aws.String("d2.cloudfront.net"),
			ViewerCertificate: &cftypes.ViewerCertificate{MinimumProtocolVersion: cftypes.MinimumProtocolVersionTLSv122021, ACMCertificateArn: aws.String("arn")}},
		{Id: aws.String("DEFAULT"), DomainName: aws.String("d3.cloudfront.net"),
			ViewerCertificate: &cftypes.ViewerCertificate{CloudFrontDefaultCertificate: aws.Bool(true)}},
	}}}, nil
}

type fakeAPIGW struct{}

func (fakeAPIGW) GetDomainNames(context.Context, *apigw.GetDomainNamesInput, ...func(*apigw.Options)) (*apigw.GetDomainNamesOutput, error) {
	return &apigw.GetDomainNamesOutput{Items: []apigwtypes.DomainName{
		{DomainName: aws.String("old.api.example"), SecurityPolicy: apigwtypes.SecurityPolicyTls10},
		{DomainName: aws.String("pq.api.example"), SecurityPolicy: apigwtypes.SecurityPolicySecurityPolicyTls1312Pq202509},
	}}, nil
}

type fakeAPIGW2 struct{}

func (fakeAPIGW2) GetDomainNames(context.Context, *apigw2.GetDomainNamesInput, ...func(*apigw2.Options)) (*apigw2.GetDomainNamesOutput, error) {
	return &apigw2.GetDomainNamesOutput{Items: []apigw2types.DomainName{{DomainName: aws.String("http.api.example"),
		DomainNameConfigurations: []apigw2types.DomainNameConfiguration{{SecurityPolicy: apigw2types.SecurityPolicyTls12}}}}}, nil
}

func TestAWSEdgeServices(t *testing.T) {
	r := []AWSRegion{{Region: "us-east-1", CLB: fakeCLB{}, CloudFront: fakeCF{}, APIGateway: fakeAPIGW{}, APIGatewayV2: fakeAPIGW2{}}}
	res := ScanAWS(context.Background(), r, scan.Options{SecrecyYears: 10})
	by := map[string]scan.Finding{}
	for _, f := range res.Findings {
		by[f.Location] = f
	}
	has := func(f scan.Finding, name string) bool {
		for _, a := range f.Algorithms {
			if a.Name == name {
				return true
			}
		}
		return false
	}
	// Classic ELB cannot negotiate post-quantum key exchange at all.
	l, ok := by["aws://elb/us-east-1/legacy:443"]
	if !ok || !l.QuantumVulnerable || l.Risk != algo.RiskCritical || !has(l, "TLS 1.0") || !has(l, "TLS 1.1") || l.Labels["rsa_key_transport"] != "AES128-SHA" {
		t.Errorf("classic ELB: %+v", l)
	}
	if !strings.Contains(l.Advice, "Classic") {
		t.Errorf("classic ELB advice: %q", l.Advice)
	}
	if _, ok := by["aws://elb/us-east-1/legacy:80"]; ok {
		t.Error("plain HTTP listener reported")
	}
	// CloudFront: protocol floor from the API; key exchange must be probed.
	if f := by["aws://cloudfront/OLD"]; !has(f, "TLS 1.0") || !has(f, "TLS 1.1") || !strings.Contains(f.Labels["confidence"], "tls://www.example.com") {
		t.Errorf("CloudFront TLSv1_2016: %+v", f)
	}
	if f := by["aws://cloudfront/NEW"]; has(f, "TLS 1.0") || has(f, "TLS 1.1") || f.Labels["pq_key_exchange"] != "unknown" {
		t.Errorf("CloudFront TLSv1.2_2021: %+v", f)
	}
	if f := by["aws://cloudfront/DEFAULT"]; !has(f, "TLS 1.0") {
		t.Errorf("CloudFront default certificate allows TLS 1.0: %+v", f)
	}
	// API Gateway: the security policy decides.
	if f := by["aws://apigateway/us-east-1/old.api.example"]; !f.QuantumVulnerable || !has(f, "TLS 1.0") {
		t.Errorf("API Gateway TLS_1_0: %+v", f)
	}
	if f := by["aws://apigateway/us-east-1/pq.api.example"]; f.QuantumVulnerable || f.Risk != algo.RiskNone {
		t.Errorf("API Gateway PQ policy: %+v", f)
	}
	if f := by["aws://apigateway/us-east-1/http.api.example"]; !f.QuantumVulnerable || has(f, "TLS 1.0") {
		t.Errorf("HTTP API TLS_1_2: %+v", f)
	}
	if len(res.ErrorList) != 0 {
		t.Errorf("errors: %v", res.ErrorList)
	}
}
