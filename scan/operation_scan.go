package scan

import "github.com/cerberauth/vulnapi/operation"

type OperationScan struct {
	Operation *operation.Operation
	CheckID   string
	CheckName string
}
