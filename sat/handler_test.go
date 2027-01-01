package sat

import (
	"testing"
	"time"

	"github.com/autarchy-ai/props/event"
	f "github.com/autarchy-ai/props/formula"
	"github.com/autarchy-ai/props/handler"
	"github.com/stretchr/testify/assert"
)

func TestTimeoutHandlerWithDuration(t *testing.T) {
	assert := assert.New(t)
	fac := f.NewFactory()
	ph := GeneratePigeonHole(fac, 10)
	solver := NewSolver(fac)
	solver.Add(ph)
	duration, _ := time.ParseDuration("500ms")
	satHandler := handler.NewTimeoutWithDuration(duration)

	sResult := solver.Call(Params().Handler(satHandler))

	assert.False(sResult.OK())
	assert.True(sResult.Canceled())
	assert.NotEqual(event.Nothing, sResult.state.CancelCause)
	assert.False(sResult.Sat())

	ph = GeneratePigeonHole(fac, 2)
	solver = NewSolver(fac)
	solver.Add(ph)
	duration, _ = time.ParseDuration("2s")
	satHandler = handler.NewTimeoutWithDuration(duration)

	sResult = solver.Call(Params().Handler(satHandler))

	assert.True(sResult.OK())
	assert.False(sResult.Canceled())
	assert.Equal(event.Nothing, sResult.state.CancelCause)
	assert.False(sResult.Sat())
}

func TestTimeoutHandlerWithEnd(t *testing.T) {
	assert := assert.New(t)
	fac := f.NewFactory()
	ph := GeneratePigeonHole(fac, 10)
	solver := NewSolver(fac)
	solver.Add(ph)
	duration, _ := time.ParseDuration("500ms")
	end := time.Now().Add(duration)
	handler := *handler.NewTimeoutWithEnd(end)

	sResult := solver.Call(Params().Handler(handler))

	assert.False(sResult.OK())
	assert.True(sResult.Canceled())
	assert.NotEqual(event.Nothing, sResult.state.CancelCause)
	assert.False(sResult.Sat())
}

func TestOptimizationTimeoutHandler(t *testing.T) {
	assert := assert.New(t)
	fac := f.NewFactory()
	nq := GenerateNQueens(fac, 25)
	vars := f.VariablesAsLiterals(f.Variables(fac, nq).Content())
	solver := NewSolver(fac)
	solver.Add(nq)
	duration, _ := time.ParseDuration("500ms")
	end := time.Now().Add(duration)
	optHandler := handler.NewTimeoutWithEnd(end)

	result, state := solver.MaximizeWithHandler(vars, optHandler)

	assert.False(state.Success)
	assert.NotEqual(event.Nothing, state.CancelCause)
	assert.NotNil(result)

	nq = GenerateNQueens(fac, 4)
	vars = f.VariablesAsLiterals(f.Variables(fac, nq).Content())
	solver = NewSolver(fac)
	solver.Add(nq)
	duration, _ = time.ParseDuration("2h")
	optHandler = handler.NewTimeoutWithDuration(duration)

	result, state = solver.MaximizeWithHandler(vars, optHandler)

	assert.True(state.Success)
	assert.Equal(event.Nothing, state.CancelCause)
	assert.NotNil(result)
}

type conflictLimitHandler struct {
	limit     int
	conflicts int
}

func (h *conflictLimitHandler) ShouldResume(e event.Event) bool {
	if e == event.SatConflictDetected {
		h.conflicts++
		return h.conflicts <= h.limit
	}
	return true
}

func TestConflictLimitHandlerCancelsImmediately(t *testing.T) {
	assert := assert.New(t)
	fac := f.NewFactory()
	ph := GeneratePigeonHole(fac, 10)
	solver := NewSolver(fac)
	solver.Add(ph)

	hdl := &conflictLimitHandler{limit: 5}
	sResult := solver.Call(Params().Handler(hdl))

	assert.False(sResult.OK())
	assert.True(sResult.Canceled())
	assert.Equal(event.SatConflictDetected, sResult.State().CancelCause)
	assert.False(sResult.Sat())
	assert.Equal(6, hdl.conflicts)

	// Confirm the same solver unwinds cleanly to decision level 0 after
	// cancellation and can complete a subsequent uncanceled call.
	phSmall := GeneratePigeonHole(fac, 4)
	solverSmall := NewSolver(fac)
	solverSmall.Add(phSmall)
	canceled := solverSmall.Call(Params().Handler(&conflictLimitHandler{limit: 1}))
	assert.False(canceled.OK())
	assert.True(canceled.Canceled())
	assert.Equal(event.SatConflictDetected, canceled.State().CancelCause)

	completed := solverSmall.Call(Params())
	assert.True(completed.OK())
	assert.False(completed.Canceled())
	assert.False(completed.Sat())
}
