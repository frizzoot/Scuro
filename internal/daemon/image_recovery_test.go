package daemon

import (
	"reflect"
	"scuro/internal/helperipc"
	"testing"
)

func TestImageRecoveryRootBoundary(t *testing.T) {
	for _, op := range []string{helperipc.OpImageRecover, helperipc.OpImageReconcile} {
		t.Run(op, func(t *testing.T) { imageWorkRootBoundary(t, op) })
	}
}

func imageWorkRootBoundary(t *testing.T, op string) {
	t.Helper()
	h := &recordHelper{}
	d := &Daemon{Helper: h, NoOwners: true}
	req := helperipc.Request{Op: op, Image: "base"}
	for _, uid := range []int{1000, 1001} {
		if r := d.DoAs(uid, req); r.Error == "" {
			t.Fatal("non-root recovery accepted")
		}
	}
	for _, r := range []helperipc.Request{
		{Op: op, Image: "../base"},
		{Op: op, Image: "base", Name: "unexpected"},
		{Op: op, Image: "base", All: true},
		{Op: op, Image: "base", Force: true},
	} {
		if resp := d.DoAs(0, r); resp.Error == "" {
			t.Fatal("stray recovery fields accepted", r)
		}
	}
	if op == helperipc.OpImageReconcile && d.DoAs(0, helperipc.Request{Op: op}).Error == "" {
		t.Fatal("unscoped reconciliation accepted")
	}
	if len(h.reqs) != 0 {
		t.Fatal("refused requests reached root helper")
	}
	if r := d.DoAs(0, req); r.Error != "" || len(h.reqs) != 1 || !reflect.DeepEqual(h.reqs[0], req) {
		t.Fatal("root request not passed precisely", r, h.reqs)
	}
}
