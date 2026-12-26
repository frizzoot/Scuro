package cli

import (
	"fmt"
	"io"

	"scuro/internal/app"
	"scuro/internal/term"
)

// writeMemberReview prints what stays allowed after a member leaves.
func writeMemberReview(w io.Writer, v app.MemberReview) {
	fmt.Fprintf(w, "Removal of %s from %s\n", v.Name, term.Clean(v.Project))
	term.UINote(w, "%s", v.Summary())
	if rows := v.Rows(); len(rows) > 0 {
		term.UIRows(w, rows...)
	}
}
