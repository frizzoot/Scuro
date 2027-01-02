package cli

import (
	"flag"
	"fmt"
	"io"
	"os"

	"scuro/internal/app"
	"scuro/internal/term"
)

// ReadProjectDeletion reads the personal project ref, checked, and lists
// its directory, for the review of deleting it.
func ReadProjectDeletion(be app.Backend, ref string) (app.ProjectDeletion, error) {
	path, _, err := app.PersonalProjectDir(ref)
	if err != nil {
		return app.ProjectDeletion{}, err
	}
	return app.ReviewProjectDeletion(app.ReadProject(path, be)), nil
}

// writeProjectDeletion prints what deleting a project takes away and keeps.
func writeProjectDeletion(w, stderr io.Writer, d app.ProjectDeletion) {
	fmt.Fprintf(w, "Deletion of the project %s\n", term.Clean(d.Name))
	term.UIRows(w, d.Rows()...)
	if d.Problem != "" {
		term.UIWarn(stderr, "The project file cannot be read: %s", term.Clean(d.Problem))
	}
	if d.ListProblem != "" {
		term.UIWarn(stderr, "The project directory cannot be listed: %s", term.Clean(d.ListProblem))
	}
}

// projectDelete is scuro project delete.
func projectDelete(be app.Backend, args []string, out, errs io.Writer, fail func(error) int) int {
	fs := flag.NewFlagSet("project delete", flag.ContinueOnError)
	fs.SetOutput(errs)
	fs.Usage = flagUsage(fs, errs)
	dry := fs.Bool("dry-run", false, "show what the deletion takes away and keeps, and delete nothing")
	yes := fs.Bool("y", false, "delete without asking")
	asJSON := fs.Bool("json", false, "print the review as JSON")
	base := fs.String("base", "", "delete only what -dry-run -json reported with this base value")
	rest, err := parseAnywhere(fs, args)
	if err != nil || len(rest) != 1 {
		fmt.Fprint(errs, usageOf("project delete"))
		return 2
	}
	if !checkBaseFlag(fs, *base, *dry, errs) {
		return 2
	}
	if *asJSON && !*dry && !*yes {
		term.UIErr(errs, "-json needs -dry-run or -y", "A deletion with -json does not ask")
		return 2
	}
	ref := rest[0]
	review, err := ReadProjectDeletion(be, ref)
	if err != nil {
		return fail(err)
	}
	if *dry {
		if *asJSON {
			return writeJSONObject(out, errs, review.JSON(true))
		}
		writeProjectDeletion(out, errs, review)
		term.UINote(out, "Nothing was deleted")
		return 0
	}
	if *base != "" && *base != review.Base() {
		return fail(app.ErrProjectChanged)
	}
	if !*yes {
		if canPrompt(out) {
			writeProjectDeletion(out, errs, review)
		}
		ok, code := confirmAction(os.Stdin, out, errs, false, "This deletes the project file permanently. Run it in a terminal to confirm, or add -y",
			"Nothing was deleted", review.Question())
		if !ok {
			return code
		}
		*base = review.Base()
	}
	done, err := app.DeleteProject(be, ref, *base)
	if err != nil {
		return fail(err)
	}
	if *asJSON {
		return writeJSONObject(out, errs, done.JSON(false))
	}
	term.UIOK(out, "Deleted the project %s", term.Clean(done.Name))
	folder := "Kept, with the other files"
	if done.FolderGone {
		folder = "Deleted"
	}
	term.UIRows(out, [2]string{"Directory", folder})
	term.UINote(out, "No VM or policy was changed")
	return 0
}
