package kms

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/miteshpant/rewrap/pkg/rwp"
)

// AWSConfig configures AWS KMS.
type AWSConfig struct {
	KeyID    string `json:"key_id"` // key ARN (recommended) or alias ARN
	Region   string `json:"region,omitempty"`
	Endpoint string `json:"endpoint,omitempty"` // for LocalStack and tests
}

// AWS wraps data keys with an AWS KMS symmetric key (AES-256-GCM inside KMS).
type AWS struct {
	keyID  string
	client *kms.Client
}

// NewAWS builds an AWS KMS provider using the standard credential chain.
func NewAWS(c AWSConfig) (*AWS, error) {
	if c.KeyID == "" {
		return nil, errors.New("aws kms: key_id is required")
	}
	opts := []func(*config.LoadOptions) error{}
	if c.Region != "" {
		opts = append(opts, config.WithRegion(c.Region))
	}
	cfg, err := config.LoadDefaultConfig(context.Background(), opts...)
	if err != nil {
		return nil, err
	}
	client := kms.NewFromConfig(cfg, func(o *kms.Options) {
		if c.Endpoint != "" {
			o.BaseEndpoint = aws.String(c.Endpoint)
		}
	})
	return &AWS{keyID: c.KeyID, client: client}, nil
}

// Type implements Provider.
func (a *AWS) Type() string { return "kms:aws" }

var awsContext = map[string]string{"rewrap": "v1"}

// Wrap implements rwp.Wrapper.
func (a *AWS) Wrap(dek []byte) (rwp.Recipient, error) {
	c, cancel := ctx()
	defer cancel()
	out, err := a.client.Encrypt(c, &kms.EncryptInput{KeyId: aws.String(a.keyID), Plaintext: dek, EncryptionContext: awsContext})
	if err != nil {
		return rwp.Recipient{}, err
	}
	return rwp.Recipient{Type: a.Type(), KID: a.keyID, Wrapped: out.CiphertextBlob}, nil
}

// Unwrap implements rwp.Unwrapper.
func (a *AWS) Unwrap(r rwp.Recipient) ([]byte, error) {
	if !mine(r, a.Type(), a.keyID) {
		return nil, rwp.ErrNotForMe
	}
	c, cancel := ctx()
	defer cancel()
	out, err := a.client.Decrypt(c, &kms.DecryptInput{KeyId: aws.String(a.keyID), CiphertextBlob: r.Wrapped, EncryptionContext: awsContext})
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}
