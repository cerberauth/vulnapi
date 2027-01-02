package tlsfetch

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHostFindingKeepsTheLibraryConfidence(t *testing.T) {
	host := &Host{Address: "https://example.com:443", Observations: []harnessx.Observation{
		{Confidence: harnessx.ConfidenceFirm, Metadata: map[string]string{probebase.MetadataCode: "a"}},
		{Metadata: map[string]string{probebase.MetadataCode: "b"}},
	}}

	f := host.findingFor([]string{"a"}, "confirmed")
	require.NotNil(t, f)
	assert.Equal(t, reportx.ConfidenceFirm, f.Confidence)
	assert.Equal(t, reportx.ConfidenceConfirmed, host.findingFor([]string{"a", "b"}, "confirmed").Confidence)
	assert.Nil(t, host.findingFor([]string{"c"}, "confirmed"))
}

func TestCodeCheckReportsTheConfidence(t *testing.T) {
	check := NewCodeCheck(checkdef.CheckDef{ID: "tls.test", Name: "Test", Confidence: "confirmed"}, CheckID, "a")
	fetched := harnessx.DataResult(&Result{Hosts: []*Host{{Address: "https://example.com:443", Observations: []harnessx.Observation{
		{Confidence: harnessx.ConfidenceTentative, Metadata: map[string]string{probebase.MetadataCode: "a"}},
	}}}})
	fetched.CheckID = CheckID

	result, err := check.Run(t.Context(), harnessx.Target{}, harnessx.NewStaticResultStore(fetched))

	require.NoError(t, err)
	findings, ok := result.Data.([]*finding.Finding)
	require.True(t, ok)
	require.Len(t, findings, 1)
	assert.Equal(t, reportx.ConfidenceTentative, findings[0].Confidence)
}
