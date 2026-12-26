package app

// HintError is an error with one hint line for the person.
type HintError struct {
	Msg, Hint string
}

func (e *HintError) Error() string { return e.Msg }
