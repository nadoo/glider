package service

import (
	"errors"
	"testing"
)

type stubService struct {
	args []string
}

func (s *stubService) Run() {}

func TestRegisterAndNew(t *testing.T) {
	const name = "testsvc_unit"
	t.Cleanup(func() {
		delete(creators, name)
	})

	Register("TestSvc_Unit", func(args ...string) (Service, error) {
		if len(args) > 0 && args[0] == "fail" {
			return nil, errors.New("boom")
		}
		return &stubService{args: args}, nil
	})

	svc, err := New("TESTSVC_UNIT,arg1,arg2")
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	stub, ok := svc.(*stubService)
	if !ok {
		t.Fatalf("unexpected service type %T", svc)
	}
	if len(stub.args) != 2 || stub.args[0] != "arg1" || stub.args[1] != "arg2" {
		t.Fatalf("args = %v, want [arg1 arg2]", stub.args)
	}

	if _, err := New(name + ",fail"); err == nil || err.Error() != "boom" {
		t.Fatalf("New error = %v, want boom", err)
	}

	if _, err := New("nonexistent_service_xyz"); err == nil {
		t.Fatal("New succeeded for unknown service")
	}
}
