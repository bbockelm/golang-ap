package advertise

import (
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/bbockelm/golang-ap/internal/condorversion"
)

// TestAdsCarryCondorVersion: the Scheduler and Submitter ads publish
// condorversion.String() as CondorVersion. C++ tools locating the schedd by
// its ad, and the negotiator reading the Submitter ad, gate protocol
// features on it.
func TestAdsCarryCondorVersion(t *testing.T) {
	a := New(Options{
		Name:      "schedd@example",
		Machine:   "example",
		StartTime: time.Unix(0, 0),
		AddressFn: func() string { return "<127.0.0.1:9618>" },
	})
	want := condorversion.String()
	for name, ad := range map[string]*classad.ClassAd{
		"Scheduler": a.buildAd(),
		"Submitter": a.buildSubmitterAd(Submitter{Name: "alice@example"}),
	} {
		if got, ok := ad.EvaluateAttrString("CondorVersion"); !ok || got != want {
			t.Errorf("%s ad CondorVersion = %q (present %v), want %q", name, got, ok, want)
		}
	}
}
