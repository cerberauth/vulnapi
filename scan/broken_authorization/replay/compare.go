package replay

import (
	"encoding/json"
	"reflect"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/finding"
)

// similarity is the share of the body two responses not in JSON must have in
// common to return the same object.
const similarity = 0.95

// volatileFields change between two answers returning the same object.
var volatileFields = []string{"timestamp", "requestId", "request_id", "traceId", "trace_id", "date", "nonce"}

// sameObject reports whether replay returns what baseline does: the same
// status, and the same JSON document or a near identical body.
func sameObject(baseline, replay *finding.Response) bool {
	if baseline.GetStatusCode() != replay.GetStatusCode() {
		return false
	}

	first, firstOK := document(baseline.GetBody().Bytes())
	second, secondOK := document(replay.GetBody().Bytes())
	if firstOK && secondOK {
		return reflect.DeepEqual(first, second)
	}

	return len(harnessx.CompareSimilarity(similarity)(
		harnessx.Snapshot{StatusCode: baseline.GetStatusCode(), Body: baseline.GetBody().Bytes()},
		harnessx.Snapshot{StatusCode: replay.GetStatusCode(), Body: replay.GetBody().Bytes()},
	)) == 0
}

func document(body []byte) (any, bool) {
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		return nil, false
	}
	strip(value)
	return value, true
}

func strip(value any) {
	switch v := value.(type) {
	case map[string]any:
		for _, field := range volatileFields {
			delete(v, field)
		}
		for _, child := range v {
			strip(child)
		}
	case []any:
		for _, child := range v {
			strip(child)
		}
	}
}
