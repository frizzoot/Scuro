package daemon

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

type recordHelper struct{ reqs []helperipc.Request }

func (h *recordHelper) Do(r helperipc.Request) (*helperipc.Response, error) {
	h.reqs = append(h.reqs, r)
	return &helperipc.Response{}, nil
}

func TestRemoveImageRefusesSavedUsers(t *testing.T) {
	h := &recordHelper{}
	d := &Daemon{VMs: NewRegistry(), Helper: h}
	if err := d.saved().Put(SavedVM{Name: "web", Image: "base", Policy: infoPolicy}); err != nil {
		t.Skipf("cannot save in this setup: %v", err)
	}
	r := d.removeImage("base", "")
	if !strings.Contains(r.Error, "web") || len(h.reqs) != 0 {
		t.Fatalf("saved user must block: %+v reqs=%v", r, h.reqs)
	}
	r = d.removeImage("other", "")
	if r.Error != "" || len(h.reqs) != 1 || h.reqs[0].Op != helperipc.OpImageRemove || h.reqs[0].Name != "other" {
		t.Fatalf("unused image: %+v reqs=%v", r, h.reqs)
	}
}

func TestImageOwnerRule(t *testing.T) {
	h := &recordHelper{}
	d := &Daemon{VMs: NewRegistry(), Helper: h, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	// No recorded owner: any allowed uid may delete, as before.
	if err := d.canChangeImage(1000, "base"); err != nil {
		t.Fatalf("unowned image: %v", err)
	}
	if err := d.imageOwners().set("base", 1005); err != nil {
		t.Fatal(err)
	}
	if err := d.canChangeImage(1005, "base"); err != nil {
		t.Fatalf("owner: %v", err)
	}
	if err := d.canChangeImage(0, "base"); err != nil {
		t.Fatalf("root: %v", err)
	}
	if err := d.canChangeImage(1000, "base"); err == nil || !strings.Contains(err.Error(), "only they or root") {
		t.Fatalf("other user must be refused: %v", err)
	}
	d.NoOwners = true
	if err := d.canChangeImage(1000, "base"); err != nil {
		t.Fatalf("owners off: %v", err)
	}
	d.NoOwners = false
	d.imageOwners().forget("base")
	if err := d.canChangeImage(1000, "base"); err != nil {
		t.Fatalf("after delete: %v", err)
	}
}

type imagesHelper struct{}

func (imagesHelper) Do(r helperipc.Request) (*helperipc.Response, error) {
	return &helperipc.Response{Images: []helperipc.ImageInfo{{Name: "base"}, {Name: "mine"}}}, nil
}

func TestImageListNamesTheOwner(t *testing.T) {
	d := &Daemon{VMs: NewRegistry(), Helper: imagesHelper{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := d.imageOwners().set("base", 0); err != nil {
		t.Fatal(err)
	}
	r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpImages})
	if r.Error != "" || len(r.Images) != 2 {
		t.Fatalf("%+v", r)
	}
	if r.Images[0].Owner == "" || r.Images[1].Owner != "" {
		t.Fatalf("only an image with a recorded signer has an owner: %+v", r.Images)
	}
	d.NoOwners = true
	if r = d.DoAs(1000, helperipc.Request{Op: helperipc.OpImages}); r.Images[0].Owner != "" {
		t.Fatalf("owners are off: %+v", r.Images)
	}
}

func TestImageOwnershipReadFailureDeniesMutation(t *testing.T) {
	d, _ := newD()
	var err error
	d.Saved, err = OpenSaved(t.TempDir(), d.Log)
	if err != nil {
		t.Fatal(err)
	}
	owners := d.imageOwners()
	if err := owners.set("base", 1000); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(owners.dir, "base"), []byte("unavailable"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.canChangeImage(1000, "base"); err == nil {
		t.Fatal("unreadable ownership was treated as a shared image")
	}
}

func TestImageSignRefusesOtherFields(t *testing.T) {
	h := &recordHelper{}
	d := &Daemon{VMs: NewRegistry(), Helper: h, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpImageSign, Name: "base", Force: true}); r.Error == "" || len(h.reqs) != 0 {
		t.Fatalf("%+v reqs=%v", r, h.reqs)
	}
}
