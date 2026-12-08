package access

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

const (
	takedownKeyAttr      = "policyUuid"
	takedownStateAttr    = "state"
	takedownStateActive  = "active"
	takedownProjection   = takedownKeyAttr + ", #st"
	takedownFilter       = "#st = :st"
	takedownStateNameRef = "#st"
	takedownStateValRef  = ":st"
)

// dynamoScanAPI is the one DynamoDB call the store makes.
type dynamoScanAPI interface {
	Scan(ctx context.Context, in *dynamodb.ScanInput, optFns ...func(*dynamodb.Options)) (*dynamodb.ScanOutput, error)
}

// dynamoTakedownStore reads active takedowns with a filtered Scan that
// projects only the key and state attributes.
type dynamoTakedownStore struct {
	client dynamoScanAPI
	table  string
}

// newTakedownStore builds the DynamoDB store, using the default AWS
// credential chain (environment, shared config, instance role). A package
// variable so tests can see whether it is called.
var newTakedownStore = func(ctx context.Context, cfg TakedownsConfig) (TakedownStore, error) {
	var opts []func(*awsconfig.LoadOptions) error
	if cfg.Region != "" {
		opts = append(opts, awsconfig.WithRegion(cfg.Region))
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("aws config load failed: %w", err)
	}
	return &dynamoTakedownStore{client: dynamodb.NewFromConfig(awsCfg), table: cfg.Table}, nil
}

// ScanActive pages through the whole table. Any page error fails the whole
// scan, so a partial list is never returned. An item whose policyUuid is not
// a string is returned as an empty uuid, which the list skips as malformed.
func (s *dynamoTakedownStore) ScanActive(ctx context.Context) ([]string, error) {
	var ids []string
	var startKey map[string]types.AttributeValue
	for {
		out, err := s.client.Scan(ctx, s.scanInput(startKey))
		if err != nil {
			return nil, fmt.Errorf("takedown scan: %w", err)
		}
		for _, item := range out.Items {
			id, ok := item[takedownKeyAttr].(*types.AttributeValueMemberS)
			if !ok {
				ids = append(ids, "")
				continue
			}
			ids = append(ids, id.Value)
		}
		if len(out.LastEvaluatedKey) == 0 {
			return ids, nil
		}
		startKey = out.LastEvaluatedKey
	}
}

// scanInput is the Scan request for one page; startKey is nil for the first.
func (s *dynamoTakedownStore) scanInput(startKey map[string]types.AttributeValue) *dynamodb.ScanInput {
	return &dynamodb.ScanInput{
		TableName:                aws.String(s.table),
		Select:                   types.SelectSpecificAttributes,
		ProjectionExpression:     aws.String(takedownProjection),
		FilterExpression:         aws.String(takedownFilter),
		ExpressionAttributeNames: map[string]string{takedownStateNameRef: takedownStateAttr},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			takedownStateValRef: &types.AttributeValueMemberS{Value: takedownStateActive},
		},
		ExclusiveStartKey: startKey,
	}
}
