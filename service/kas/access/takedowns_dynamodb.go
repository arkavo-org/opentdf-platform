package access

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	takedownScopeAttr    = "scope"
	takedownBindingsAttr = "policyBindings"
	takedownScopeNameRef = "#sc"
	// takedownScopeRecording is the one scope that narrows a takedown. Any
	// other value, or none, covers everything under the uuid.
	takedownScopeRecording = "recording"
	takedownScopeAll       = "all"
	takedownProjection     = takedownKeyAttr + ", #st, #sc, " + takedownBindingsAttr
	takedownFilter         = "#st = :st"
	takedownStateNameRef   = "#st"
	takedownStateValRef    = ":st"
)

// dynamoScanAPI is the one DynamoDB call the store makes.
type dynamoScanAPI interface {
	Scan(ctx context.Context, in *dynamodb.ScanInput, optFns ...func(*dynamodb.Options)) (*dynamodb.ScanOutput, error)
}

// dynamoTakedownStore reads active takedowns with a filtered Scan that
// projects only the key, state, scope and policy bindings.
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
// a string is returned with an empty uuid, which the list skips as malformed.
func (s *dynamoTakedownStore) ScanActive(ctx context.Context) ([]Takedown, error) {
	var takedowns []Takedown
	var startKey map[string]types.AttributeValue
	for {
		out, err := s.client.Scan(ctx, s.scanInput(startKey))
		if err != nil {
			return nil, fmt.Errorf("takedown scan: %w", err)
		}
		for _, item := range out.Items {
			takedowns = append(takedowns, takedownFromItem(item))
		}
		if len(out.LastEvaluatedKey) == 0 {
			return takedowns, nil
		}
		startKey = out.LastEvaluatedKey
	}
}

// takedownFromItem reads one item. A recording takedown must list at least
// one binding and every one must be base64 of 32 bytes; otherwise the item
// covers the whole uuid, so a malformed item never releases what it names, and is
// marked Unreadable, as is one with an unknown scope. An item with no scope is
// from before scopes and covers the uuid as meant.
func takedownFromItem(item map[string]types.AttributeValue) Takedown {
	id, ok := item[takedownKeyAttr].(*types.AttributeValueMemberS)
	if !ok {
		return Takedown{}
	}
	whole := Takedown{PolicyUUID: id.Value}
	raw, scoped := item[takedownScopeAttr]
	scope, isString := raw.(*types.AttributeValueMemberS)
	if !scoped || (isString && scope.Value == takedownScopeAll) {
		return whole
	}
	whole.Unreadable = true
	if !isString || scope.Value != takedownScopeRecording {
		return whole
	}
	list, ok := item[takedownBindingsAttr].(*types.AttributeValueMemberL)
	if !ok || len(list.Value) == 0 {
		return whole
	}
	bindings := make([][]byte, 0, len(list.Value))
	for _, v := range list.Value {
		s, isString := v.(*types.AttributeValueMemberS)
		if !isString {
			return whole
		}
		b, err := base64.StdEncoding.DecodeString(s.Value)
		if err != nil || len(b) != sha256.Size {
			return whole
		}
		bindings = append(bindings, b)
	}
	return Takedown{PolicyUUID: id.Value, Recording: true, Bindings: bindings}
}

// scanInput is the Scan request for one page; startKey is nil for the first.
func (s *dynamoTakedownStore) scanInput(startKey map[string]types.AttributeValue) *dynamodb.ScanInput {
	return &dynamodb.ScanInput{
		TableName:                aws.String(s.table),
		Select:                   types.SelectSpecificAttributes,
		ProjectionExpression:     aws.String(takedownProjection),
		FilterExpression:         aws.String(takedownFilter),
		ExpressionAttributeNames: map[string]string{takedownStateNameRef: takedownStateAttr, takedownScopeNameRef: takedownScopeAttr},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			takedownStateValRef: &types.AttributeValueMemberS{Value: takedownStateActive},
		},
		ExclusiveStartKey: startKey,
	}
}
