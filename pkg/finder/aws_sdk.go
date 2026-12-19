// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	apigw "github.com/aws/aws-sdk-go-v2/service/apigateway"
	apigw2 "github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// AWSPermissions lists the read-only calls AWS discovery makes.
const AWSPermissions = "sts:GetCallerIdentity, sts:AssumeRole (member accounts), organizations:ListAccounts (with --organization), ec2:DescribeRegions, s3:ListAllMyBuckets, rds:DescribeDBInstances, rds:DescribeDBClusters, elasticloadbalancing:DescribeLoadBalancers, elasticloadbalancing:DescribeListeners, apigateway:GET, cloudfront:ListDistributions, route53:ListHostedZones and route53:ListResourceRecordSets (with --dns)"

type sdkAWS struct{ cfg aws.Config }

// NewAWSAccess reads AWS through the SDK's default credential chain
// (environment, profile, SSO, instance role).
func NewAWSAccess(ctx context.Context) (AWSAccess, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1" // global calls; regional ones set their own
	}
	return &sdkAWS{cfg}, nil
}

func (a *sdkAWS) in(region string) aws.Config {
	c := a.cfg.Copy()
	if region != "" {
		c.Region = region
	}
	return c
}

func (a *sdkAWS) CallerAccount(ctx context.Context) (string, error) {
	out, err := sts.NewFromConfig(a.cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", err
	}
	return aws.ToString(out.Account), nil
}

func (a *sdkAWS) OrgAccounts(ctx context.Context) ([]AWSAccount, error) {
	var out []AWSAccount
	p := organizations.NewListAccountsPaginator(organizations.NewFromConfig(a.cfg), &organizations.ListAccountsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, acct := range page.Accounts {
			active := string(acct.State) == "ACTIVE" || (acct.State == "" && string(acct.Status) == "ACTIVE")
			out = append(out, AWSAccount{ID: aws.ToString(acct.Id), Name: aws.ToString(acct.Name), Active: active})
		}
	}
	return out, nil
}

func (a *sdkAWS) Assume(ctx context.Context, roleARN string) (AWSAccess, error) {
	c := a.cfg.Copy()
	c.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(a.cfg), roleARN, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName = "rewrap-finder"
	}))
	next := &sdkAWS{c}
	if _, err := next.CallerAccount(ctx); err != nil { // fail now, not on every later call
		return nil, err
	}
	return next, nil
}

func (a *sdkAWS) Regions(ctx context.Context) ([]string, error) {
	out, err := ec2.NewFromConfig(a.cfg).DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
	if err != nil {
		return nil, err
	}
	var r []string
	for _, reg := range out.Regions {
		r = append(r, aws.ToString(reg.RegionName))
	}
	return r, nil
}

func (a *sdkAWS) Buckets(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	p := s3.NewListBucketsPaginator(s3.NewFromConfig(a.cfg), &s3.ListBucketsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, b := range page.Buckets {
			out[aws.ToString(b.Name)] = aws.ToString(b.BucketRegion)
		}
	}
	return out, nil
}

func (a *sdkAWS) Databases(ctx context.Context, region string) ([]AWSDatabase, error) {
	c := rds.NewFromConfig(a.in(region))
	var out []AWSDatabase
	ip := rds.NewDescribeDBInstancesPaginator(c, &rds.DescribeDBInstancesInput{})
	for ip.HasMorePages() {
		page, err := ip.NextPage(ctx)
		if err != nil {
			return out, err
		}
		for _, d := range page.DBInstances {
			if d.DBClusterIdentifier != nil || d.Endpoint == nil {
				continue // cluster members are listed by their cluster's endpoint
			}
			out = append(out, AWSDatabase{ID: aws.ToString(d.DBInstanceIdentifier), Engine: aws.ToString(d.Engine), Host: aws.ToString(d.Endpoint.Address),
				Port: int(aws.ToInt32(d.Endpoint.Port)), DBName: aws.ToString(d.DBName)})
		}
	}
	cp := rds.NewDescribeDBClustersPaginator(c, &rds.DescribeDBClustersInput{})
	for cp.HasMorePages() {
		page, err := cp.NextPage(ctx)
		if err != nil {
			return out, err
		}
		for _, d := range page.DBClusters {
			out = append(out, AWSDatabase{ID: aws.ToString(d.DBClusterIdentifier), Engine: aws.ToString(d.Engine), Host: aws.ToString(d.Endpoint),
				Port: int(aws.ToInt32(d.Port)), DBName: aws.ToString(d.DatabaseName)})
		}
	}
	return out, nil
}

func (a *sdkAWS) Endpoints(ctx context.Context, region string) ([]AWSEndpoint, error) {
	cfg := a.in(region)
	var out []AWSEndpoint
	var firstErr error
	keep := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	lb := elb.NewFromConfig(cfg)
	p := elb.NewDescribeLoadBalancersPaginator(lb, &elb.DescribeLoadBalancersInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			keep(err)
			break
		}
		for _, l := range page.LoadBalancers {
			ls, err := lb.DescribeListeners(ctx, &elb.DescribeListenersInput{LoadBalancerArn: l.LoadBalancerArn})
			if err != nil {
				keep(err)
				continue
			}
			for _, li := range ls.Listeners {
				if p := string(li.Protocol); p == "HTTPS" || p == "TLS" {
					out = append(out, AWSEndpoint{Host: aws.ToString(l.DNSName), Port: int(aws.ToInt32(li.Port)), Kind: "load-balancer"})
				}
			}
		}
	}
	if d, err := apigw.NewFromConfig(cfg).GetDomainNames(ctx, &apigw.GetDomainNamesInput{}); err != nil {
		keep(err)
	} else {
		for _, n := range d.Items {
			out = append(out, AWSEndpoint{Host: aws.ToString(n.DomainName), Kind: "api-gateway"})
		}
	}
	if d, err := apigw2.NewFromConfig(cfg).GetDomainNames(ctx, &apigw2.GetDomainNamesInput{}); err != nil {
		keep(err)
	} else {
		for _, n := range d.Items {
			out = append(out, AWSEndpoint{Host: aws.ToString(n.DomainName), Kind: "api-gateway"})
		}
	}
	return out, firstErr
}

func (a *sdkAWS) CloudFront(ctx context.Context) ([]AWSEndpoint, error) {
	var out []AWSEndpoint
	p := cloudfront.NewListDistributionsPaginator(cloudfront.NewFromConfig(a.in("us-east-1")), &cloudfront.ListDistributionsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, err
		}
		if page.DistributionList == nil {
			continue
		}
		for _, d := range page.DistributionList.Items {
			out = append(out, AWSEndpoint{Host: aws.ToString(d.DomainName), Kind: "cloudfront"})
			if d.Aliases != nil {
				for _, alias := range d.Aliases.Items {
					out = append(out, AWSEndpoint{Host: alias, Kind: "cloudfront"})
				}
			}
		}
	}
	return out, nil
}

func (a *sdkAWS) DNSNames(ctx context.Context) ([]string, error) {
	c := route53.NewFromConfig(a.in("us-east-1"))
	var out []string
	zp := route53.NewListHostedZonesPaginator(c, &route53.ListHostedZonesInput{})
	for zp.HasMorePages() {
		page, err := zp.NextPage(ctx)
		if err != nil {
			return out, err
		}
		for _, z := range page.HostedZones {
			rp := route53.NewListResourceRecordSetsPaginator(c, &route53.ListResourceRecordSetsInput{HostedZoneId: z.Id})
			for rp.HasMorePages() {
				rs, err := rp.NextPage(ctx)
				if err != nil {
					return out, err
				}
				for _, r := range rs.ResourceRecordSets {
					switch string(r.Type) {
					case "A", "AAAA", "CNAME":
						out = append(out, strings.ReplaceAll(aws.ToString(r.Name), `\052`, "*"))
					}
				}
			}
		}
	}
	return out, nil
}
