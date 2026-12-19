// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/miteshpant/rewrap/pkg/sources"
)

// AWSAccount is an account of an AWS Organization.
type AWSAccount struct {
	ID, Name string
	Active   bool
}

// AWSDatabase is an RDS instance or Aurora cluster endpoint.
type AWSDatabase struct {
	ID, Engine, Host, DBName string
	Port                     int
}

// AWSEndpoint is a host name that serves TLS: a load balancer listener, a
// CloudFront distribution or an API Gateway custom domain.
type AWSEndpoint struct {
	Host, Kind string
	Port       int
}

// AWSAccess is what AWS discovery reads, all of it list and describe calls.
// NewAWSAccess implements it with the AWS SDK; tests use a fake.
type AWSAccess interface {
	CallerAccount(ctx context.Context) (string, error)
	OrgAccounts(ctx context.Context) ([]AWSAccount, error)
	Assume(ctx context.Context, roleARN string) (AWSAccess, error)
	Regions(ctx context.Context) ([]string, error)
	Buckets(ctx context.Context) (map[string]string, error) // name → region
	Databases(ctx context.Context, region string) ([]AWSDatabase, error)
	Endpoints(ctx context.Context, region string) ([]AWSEndpoint, error) // load balancers and API Gateway
	CloudFront(ctx context.Context) ([]AWSEndpoint, error)
	DNSNames(ctx context.Context) ([]string, error) // Route 53 A, AAAA and CNAME record names
}

// AWSOptions select what AWS discovery covers.
type AWSOptions struct {
	// Organization lists every active account of the organization and
	// assumes RoleName in each (the account the credentials belong to is
	// read directly).
	Organization bool
	RoleName     string
	Accounts     []string // limit to these account IDs
	Regions      []string // default: every region enabled in each account
	DNS          bool     // also add every Route 53 record name as a TLS endpoint
}

// DefaultAWSRole is the read-only role assumed in member accounts unless
// another is named (docs/binaries.md has its policy).
const DefaultAWSRole = "RewrapReadOnly"

// AWS adds, for each account and region: an aws source (the scanner reads
// its KMS keys, certificates and TLS policies), every S3 bucket, every RDS
// and Aurora PostgreSQL or MySQL endpoint, and every TLS host name of its
// load balancers, API Gateway custom domains and CloudFront distributions.
// With DNS, every Route 53 record name too: endpoints nobody listed. A
// permission that is missing hides only that part, and is reported.
func (f *Finder) AWS(ctx context.Context, base AWSAccess, o AWSOptions) error {
	caller, err := base.CallerAccount(ctx)
	if err != nil {
		return fmt.Errorf("aws: who am I (sts:GetCallerIdentity): %w", err)
	}
	role := o.RoleName
	if role == "" {
		role = DefaultAWSRole
	}
	accounts := []AWSAccount{{ID: caller, Active: true}}
	if o.Organization {
		all, err := base.OrgAccounts(ctx)
		if err != nil {
			return fmt.Errorf("aws: list the organization's accounts (organizations:ListAccounts, from the management or a delegated administrator account): %w", err)
		}
		accounts = all
	}
	want := map[string]bool{}
	for _, a := range o.Accounts {
		want[a] = true
	}
	for _, a := range accounts {
		if len(want) > 0 && !want[a.ID] {
			continue
		}
		if !a.Active {
			f.Skip(fmt.Sprintf("aws account %s (%s): not active", a.ID, a.Name))
			continue
		}
		access, roleARN := base, ""
		if a.ID != caller {
			roleARN = fmt.Sprintf("arn:aws:iam::%s:role/%s", a.ID, role)
			if access, err = base.Assume(ctx, roleARN); err != nil {
				f.Skip(fmt.Sprintf("aws account %s: cannot assume %s: %v", a.ID, roleARN, err))
				continue
			}
		}
		f.awsAccount(ctx, access, a, roleARN, o)
	}
	return nil
}

func (f *Finder) awsAccount(ctx context.Context, access AWSAccess, a AWSAccount, roleARN string, o AWSOptions) {
	labels := func(region string) map[string]string {
		l := map[string]string{"account": a.ID}
		if region != "" {
			l["region"] = region
		}
		if roleARN != "" {
			l["role-arn"] = roleARN
		}
		return l
	}
	fail := func(what string, err error) { f.Skip(fmt.Sprintf("aws account %s: %s: %v", a.ID, what, err)) }
	regions := o.Regions
	if len(regions) == 0 {
		var err error
		if regions, err = access.Regions(ctx); err != nil {
			fail("list regions (ec2:DescribeRegions)", err)
			return
		}
	}
	sort.Strings(regions)
	for _, r := range regions {
		f.Add(sources.Source{Type: sources.TypeAWS, Location: "aws://" + a.ID + "/" + r, FoundBy: "aws", Labels: labels(r)})
	}
	if buckets, err := access.Buckets(ctx); err != nil {
		fail("list buckets (s3:ListAllMyBuckets)", err)
	} else {
		for name, region := range buckets {
			f.Add(sources.Source{Type: sources.TypeS3, Location: "s3://" + name + "/", FoundBy: "aws", Labels: labels(region)})
		}
	}
	other := 0
	for _, r := range regions {
		dbs, err := access.Databases(ctx, r)
		if err != nil {
			fail(r+": list databases (rds:DescribeDBInstances, rds:DescribeDBClusters)", err)
		}
		for _, d := range dbs {
			typ := ""
			switch {
			case strings.Contains(d.Engine, "postgres"):
				typ = sources.TypePostgres
			case strings.Contains(d.Engine, "mysql"), strings.Contains(d.Engine, "mariadb"):
				typ = sources.TypeMySQL
			}
			if typ == "" || d.Host == "" {
				other++
				continue
			}
			l := labels(r)
			l["db-instance"] = d.ID
			f.Add(sources.Source{Type: typ, Location: typ + "://" + net.JoinHostPort(d.Host, strconv.Itoa(d.Port)) + "/" + d.DBName, FoundBy: "aws", Labels: l})
		}
		eps, err := access.Endpoints(ctx, r)
		if err != nil {
			fail(r+": list load balancers and API Gateway domains", err)
		}
		f.awsEndpoints(eps, labels(r))
	}
	if other > 0 {
		f.Note(fmt.Sprintf("aws account %s: %d databases of engines the scanner does not read (Oracle, SQL Server, …)", a.ID, other))
	}
	if eps, err := access.CloudFront(ctx); err != nil {
		fail("list CloudFront distributions (cloudfront:ListDistributions)", err)
	} else {
		f.awsEndpoints(eps, labels(""))
	}
	if o.DNS {
		names, err := access.DNSNames(ctx)
		if err != nil {
			fail("list Route 53 records (route53:ListHostedZones, route53:ListResourceRecordSets)", err)
		}
		wild := 0
		for _, n := range names {
			n = strings.TrimSuffix(strings.ToLower(n), ".")
			if strings.Contains(n, "*") || n == "" {
				wild++
				continue
			}
			l := labels("")
			f.Add(sources.Source{Type: sources.TypeTLS, Location: "tls://" + net.JoinHostPort(n, "443"), FoundBy: "dns", Labels: l})
		}
		if wild > 0 {
			f.Note(fmt.Sprintf("aws account %s: %d wildcard DNS records left out", a.ID, wild))
		}
	}
}

func (f *Finder) awsEndpoints(eps []AWSEndpoint, labels map[string]string) {
	for _, e := range eps {
		l := map[string]string{}
		for k, v := range labels {
			l[k] = v
		}
		if e.Kind != "" {
			l["aws-resource"] = e.Kind
		}
		port := e.Port
		if port == 0 {
			port = 443
		}
		f.Add(sources.Source{Type: sources.TypeTLS, Location: "tls://" + net.JoinHostPort(strings.ToLower(e.Host), strconv.Itoa(port)), FoundBy: "aws", Labels: l})
	}
}
