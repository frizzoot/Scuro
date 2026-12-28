package daemon

import (
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/router"
)

func TestNetActivityAccess(t *testing.T) {
	d, _ := newLife(t)
	v := &router.VM{Name: "web", Instance: "BOOT", CID: 9, Owner: 1000}
	d.VMs.Add(v)
	since := v.Activity()
	req := helperipc.Request{Op: helperipc.OpNetActivity, Name: "web"}
	for _, uid := range []int{0, 1000} {
		r := d.DoAs(uid, req)
		if r.Error != "" || r.NetActivity == nil || r.NetActivity.Instance != "BOOT" || r.NetActivity.Epoch != since.Epoch || r.NetActivity.Entries == nil {
			t.Fatalf("uid %d: %+v", uid, r)
		}
	}
	bound := req
	bound.ExpectedInstance = "BOOT"
	if r := d.DoAs(1000, bound); r.Error != "" {
		t.Fatal(r.Error)
	}
	for name, c := range map[string]struct {
		uid  int
		edit func(*helperipc.Request)
		want string
	}{
		"other user":   {1001, func(*helperipc.Request) {}, "belongs to"},
		"other boot":   {1000, func(r *helperipc.Request) { r.ExpectedInstance = "OLD" }, "restarted or was replaced"},
		"extra field":  {1000, func(r *helperipc.Request) { r.Lines = 3 }, "accepts only"},
		"not running":  {0, func(r *helperipc.Request) { r.Name = "gone" }, "is not running"},
		"unknown name": {1000, func(r *helperipc.Request) { r.Name = "gone" }, "not running"},
	} {
		r := req
		c.edit(&r)
		if got := d.DoAs(c.uid, r); got.NetActivity != nil || !strings.Contains(got.Error, c.want) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
