package finder

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/sources"
)

type fakeAWS struct {
	account   string
	org       []AWSAccount
	assumeOK  map[string]bool
	members   map[string]*fakeAWS
	bucketErr error
}

func (f *fakeAWS) CallerAccount(context.Context) (string, error)     { return f.account, nil }
func (f *fakeAWS) OrgAccounts(context.Context) ([]AWSAccount, error) { return f.org, nil }
func (f *fakeAWS) Assume(_ context.Context, arn string) (AWSAccess, error) {
	for id, m := range f.members {
		if strings.Contains(arn, "::"+id+":") {
			return m, nil
		}
	}
	return nil, errors.New("AccessDenied")
}
func (f *fakeAWS) Regions(context.Context) ([]string, error) {
	return []string{"us-east-1", "eu-west-1"}, nil
}
func (f *fakeAWS) Buckets(context.Context) (map[string]string, error) {
	if f.bucketErr != nil {
		return nil, f.bucketErr
	}
	return map[string]string{f.account + "-backups": "eu-west-1"}, nil
}
func (f *fakeAWS) Databases(_ context.Context, region string) ([]AWSDatabase, error) {
	if region != "eu-west-1" {
		return nil, nil
	}
	return []AWSDatabase{
		{ID: "pay", Engine: "aurora-postgresql", Host: "pay.cluster-x.eu-west-1.rds.amazonaws.com", Port: 5432, DBName: "payments"},
		{ID: "hr", Engine: "mysql", Host: "hr.x.eu-west-1.rds.amazonaws.com", Port: 3306},
		{ID: "erp", Engine: "oracle-ee", Host: "erp.x.eu-west-1.rds.amazonaws.com", Port: 1521},
	}, nil
}
func (f *fakeAWS) Endpoints(_ context.Context, region string) ([]AWSEndpoint, error) {
	return []AWSEndpoint{{Host: "lb-" + region + ".elb.amazonaws.com", Port: 8443, Kind: "load-balancer"}}, nil
}
func (f *fakeAWS) CloudFront(context.Context) ([]AWSEndpoint, error) {
	return []AWSEndpoint{{Host: "d1.cloudfront.net", Kind: "cloudfront"}, {Host: "WWW.Example.com", Kind: "cloudfront"}}, nil
}
func (f *fakeAWS) DNSNames(context.Context) ([]string, error) {
	return []string{"api.example.com.", "*.dev.example.com.", "www.example.com."}, nil
}

func byLocation(l *sources.List) map[string]sources.Source {
	m := map[string]sources.Source{}
	for _, s := range l.Sources {
		m[s.Location] = s
	}
	return m
}

func TestAWSOneAccount(t *testing.T) {
	f := New()
	if err := f.AWS(context.Background(), &fakeAWS{account: "111111111111"}, AWSOptions{DNS: true}); err != nil {
		t.Fatal(err)
	}
	l := f.List("test")
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	got := byLocation(l)
	for _, want := range []string{
		"aws://111111111111/eu-west-1", "aws://111111111111/us-east-1",
		"s3://111111111111-backups/",
		"postgres://pay.cluster-x.eu-west-1.rds.amazonaws.com:5432/payments",
		"mysql://hr.x.eu-west-1.rds.amazonaws.com:3306/",
		"tls://lb-eu-west-1.elb.amazonaws.com:8443",
		"tls://d1.cloudfront.net:443",
		"tls://api.example.com:443",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing %s", want)
		}
	}
	if s := got["s3://111111111111-backups/"]; s.Labels["region"] != "eu-west-1" || s.Labels["account"] != "111111111111" {
		t.Errorf("bucket labels: %v", s.Labels)
	}
	// Found by CloudFront and by DNS: one source, both discoveries.
	if s := got["tls://www.example.com:443"]; s.FoundBy != "aws,dns" {
		t.Errorf("www.example.com found_by %q", s.FoundBy)
	}
	for loc := range got {
		if strings.Contains(loc, "erp.") || strings.Contains(loc, "*") {
			t.Errorf("listed %s", loc)
		}
	}
	notes := strings.Join(f.Notes(), "\n")
	if !strings.Contains(notes, "1 databases of engines the scanner does not read") || !strings.Contains(notes, "1 wildcard DNS records") {
		t.Errorf("notes: %s", notes)
	}
}

func TestAWSOrganization(t *testing.T) {
	member := &fakeAWS{account: "222222222222"}
	mgmt := &fakeAWS{account: "111111111111",
		org:     []AWSAccount{{ID: "111111111111", Active: true}, {ID: "222222222222", Active: true}, {ID: "333333333333", Active: true}, {ID: "444444444444", Active: false}},
		members: map[string]*fakeAWS{"222222222222": member}}
	f := New()
	if err := f.AWS(context.Background(), mgmt, AWSOptions{Organization: true, Regions: []string{"eu-west-1"}}); err != nil {
		t.Fatal(err)
	}
	got := byLocation(f.List("test"))
	m, ok := got["aws://222222222222/eu-west-1"]
	if !ok || m.Labels["role-arn"] != "arn:aws:iam::222222222222:role/RewrapReadOnly" {
		t.Fatalf("member account: %+v", m)
	}
	if _, ok := got["aws://111111111111/eu-west-1"]; !ok {
		t.Error("the management account itself is missing")
	}
	if _, ok := got["aws://111111111111/us-east-1"]; ok {
		t.Error("a region outside --region was listed")
	}
	skipped := strings.Join(f.Skipped(), "\n")
	if !strings.Contains(skipped, "333333333333: cannot assume") || !strings.Contains(skipped, "444444444444") {
		t.Errorf("skipped: %s", skipped)
	}
}

// A missing permission hides one part, not the rest.
func TestAWSPartialPermissions(t *testing.T) {
	f := New()
	f.AWS(context.Background(), &fakeAWS{account: "111111111111", bucketErr: errors.New("AccessDenied")}, AWSOptions{Regions: []string{"eu-west-1"}})
	got := byLocation(f.List("test"))
	if _, ok := got["tls://lb-eu-west-1.elb.amazonaws.com:8443"]; !ok {
		t.Error("load balancers missing after a bucket permission error")
	}
	if !strings.Contains(strings.Join(f.Skipped(), "\n"), "s3:ListAllMyBuckets") {
		t.Errorf("the missing permission was not named: %v", f.Skipped())
	}
}
