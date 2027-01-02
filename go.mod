module github.com/miteshpant/rewrap

go 1.26.0

toolchain go1.27.5

// v0.1.0 to v0.3.0 were published under Apache-2.0 and AGPL-3.0 and are
// superseded by v0.4.0, the first release under FSL-1.1-ALv2. Retracted so
// that go get @latest and go list skip them; they remain downloadable.
retract [v0.1.0, v0.3.0]

require (
	filippo.io/age v1.4.0
	github.com/ProtonMail/go-crypto v1.5.2
	github.com/aws/aws-sdk-go-v2 v1.51.4
	github.com/aws/aws-sdk-go-v2/config v1.34.5
	github.com/aws/aws-sdk-go-v2/credentials v1.22.5
	github.com/aws/aws-sdk-go-v2/service/acm v1.56.4
	github.com/aws/aws-sdk-go-v2/service/apigateway v1.55.5
	github.com/aws/aws-sdk-go-v2/service/apigatewayv2 v1.48.5
	github.com/aws/aws-sdk-go-v2/service/cloudfront v1.81.3
	github.com/aws/aws-sdk-go-v2/service/ec2 v1.358.2
	github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing v1.44.5
	github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2 v1.68.5
	github.com/aws/aws-sdk-go-v2/service/kms v1.66.2
	github.com/aws/aws-sdk-go-v2/service/organizations v1.66.5
	github.com/aws/aws-sdk-go-v2/service/rds v1.139.4
	github.com/aws/aws-sdk-go-v2/service/route53 v1.76.4
	github.com/aws/aws-sdk-go-v2/service/s3 v1.119.5
	github.com/aws/aws-sdk-go-v2/service/sts v1.57.5
	github.com/cloudflare/circl v1.6.5
	github.com/coreos/go-oidc/v3 v3.22.0
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/go-sql-driver/mysql v1.11.0
	github.com/jackc/pgx/v5 v5.14.1
	github.com/johannesboyne/gofakes3 v1.4.0
	github.com/miekg/pkcs11 v1.1.2
	golang.org/x/crypto v0.62.0
	golang.org/x/oauth2 v0.38.0
	golang.org/x/sys v0.51.0
	modernc.org/sqlite v1.64.0
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	filippo.io/hpke v0.4.0 // indirect
	github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream v1.8.4 // indirect
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.19 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.22 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.22 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.22 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.34 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/checksum v1.11.23 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.22 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/s3shared v1.21.4 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.16.5 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.41.5 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.46.5 // indirect
	github.com/aws/smithy-go v1.33.1 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/ryszard/goskiplist v0.0.0-20150312221310-2dfbae5fcf46 // indirect
	go.shabbyrobe.org/gocovmerge v0.0.0-20230507111327-fa4f82cfbf4d // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)
