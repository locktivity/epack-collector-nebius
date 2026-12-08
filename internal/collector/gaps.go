package collector

import (
	"errors"
	"fmt"

	"github.com/locktivity/epack/componentsdk"
)

// gapLog records each value the collector leaves out of its artifact in the
// run's recorder. The SDK writes the gaps into the collector result, with
// the code componentsdk.Classify gives each error and the call it came from.
// Its methods mark themselves with Recorder.Helper, so each gap's source
// names the line that called them.
type gapLog struct {
	rec *componentsdk.Recorder
	// errs keeps each left-out value's error by pointer, so a normalized
	// value computed from it can be left out with the same gap.
	errs map[string]error
}

func newGapLog(rec *componentsdk.Recorder) gapLog {
	return gapLog{rec: rec, errs: map[string]error{}}
}

// errAt is the error that left the value at pointer out, or nil.
func (l gapLog) errAt(pointer string) error {
	return l.errs[pointer]
}

// notCollected records the value at pointer as left out because of err.
func (l gapLog) notCollected(err error, pointer string) {
	l.rec.Helper()
	l.errs[pointer] = err
	l.rec.NotCollected(location(pointer), err)
}

// notCollectedCode records the value at pointer as left out with a code the
// collector chose, such as unsupported for a value Nebius never reports.
func (l gapLog) notCollectedCode(code componentsdk.Code, detail, pointer string) {
	l.rec.Helper()
	l.errs[pointer] = componentsdk.CodeError(code, errors.New(detail))
	l.rec.NotCollectedCode(location(pointer), code, detail)
}

// partial records the value at pointer as left out because unmeasured of
// the items it covers could not be read, err being the first failure.
func (l gapLog) partial(unmeasured int, err error, pointer string) {
	l.rec.Helper()
	l.errs[pointer] = err
	l.rec.Partial(location(pointer), unmeasured, err)
}

// notRead is a value the collector can't place, such as a role it doesn't
// recognize, which could count either way.
func notRead(format string, args ...any) error {
	return componentsdk.CodeError(componentsdk.CodeNotRead, fmt.Errorf(format, args...))
}

func location(pointer string) componentsdk.Location {
	return componentsdk.Location{Path: artifactPath, Pointer: pointer}
}
