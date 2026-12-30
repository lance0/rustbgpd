package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "example.com/rustbgpd-client/rustbgpdv1"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestValidateEndpoint(t *testing.T) {
	for _, tc := range []struct {
		socket, target, tokenFile string
		ok                        bool
	}{
		{"", "", "", false},
		{"/run/rustbgpd/grpc.sock", "127.0.0.1:50051", "token", false},
		{"", "127.0.0.1:50051", "", false},
		{"", "192.0.2.1:50051", "token", false},
		{"", "[::1]:50051", "token", true},
		{"", "localhost:50051", "token", true},
		{"/run/rustbgpd/grpc.sock", "", "", true},
		{"/run/rustbgpd/grpc.sock", "", "token", true},
	} {
		err := validateEndpoint(tc.socket, tc.target, tc.tokenFile)
		if (err == nil) != tc.ok {
			t.Errorf("validateEndpoint(%q, %q, %q) = %v, want ok=%v", tc.socket, tc.target, tc.tokenFile, err, tc.ok)
		}
	}
}

func TestErrorInfoReason(t *testing.T) {
	rich, err := status.New(codes.FailedPrecondition, "lease expired").WithDetails(
		&errdetails.ErrorInfo{Reason: "GENERATION_NOT_LIVE", Domain: "rustbgpd"})
	if err != nil {
		t.Fatal(err)
	}
	if got := reason(mutation("renew", rich.Err())); got != "GENERATION_NOT_LIVE" {
		t.Fatalf("wrapped reason = %q", got)
	}
	other, err := status.New(codes.FailedPrecondition, "other").WithDetails(
		&errdetails.ErrorInfo{Reason: "IGNORED", Domain: "elsewhere"})
	if err != nil {
		t.Fatal(err)
	}
	if got := reason(other.Err()); got != "" {
		t.Fatalf("foreign domain reason = %q", got)
	}
}

func TestOwnerAndKeyMatching(t *testing.T) {
	for owner, want := range map[string]bool{
		"go-controller-example": true, "a": true, "A.b_c-9": true,
		"": false, strings.Repeat("a", 65): false, "bad owner": false, "guarded:x": false,
	} {
		if got := ownerRegexp.MatchString(owner); got != want {
			t.Errorf("owner %q matched = %v, want %v", owner, got, want)
		}
	}
}

func TestRevisionSurvivesRestartAndClockRollback(t *testing.T) {
	dir := t.TempDir()
	const future = 1 << 63
	first, err := reserveRevision(dir, future)
	if err != nil || first != future+1 {
		t.Fatalf("replacement revision %d: %v", first, err)
	}
	next, err := reserveRevision(dir, 0)
	if err != nil || next != first+1 {
		t.Fatalf("after expiry got %d: %v", next, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "revision"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := reserveRevision(dir, 0); err == nil {
		t.Fatal("corrupt counter must not reset")
	}
}

func TestRenewalSchedule(t *testing.T) {
	var timer leaseTimer
	start := time.Unix(100, 0)
	gen := &pb.LeaseGeneration{Incarnation: 1, Sequence: 1}
	timer.due(start, gen, 9000)
	timer.due(start.Add(time.Second), &pb.LeaseGeneration{Incarnation: 1, Sequence: 1}, 8000)
	if !timer.next.Equal(start.Add(3 * time.Second)) {
		t.Fatal("poll moved renewal", timer.next)
	}
	timer.due(start, &pb.LeaseGeneration{Incarnation: 2, Sequence: 1}, 6000)
	if !timer.next.Equal(start.Add(2 * time.Second)) {
		t.Fatal("new daemon did not reset schedule", timer.next)
	}
}

type fakeRib struct {
	pb.RibServiceClient
	listRoutes func(context.Context, *pb.ListRoutesRequest) (*pb.ListRoutesResponse, error)
	listFlows  func(context.Context, *pb.ListFlowSpecRequest) (*pb.ListFlowSpecResponse, error)
}

func (f *fakeRib) ListReceivedRoutes(ctx context.Context, req *pb.ListRoutesRequest, _ ...grpc.CallOption) (*pb.ListRoutesResponse, error) {
	return f.listRoutes(ctx, req)
}

func (f *fakeRib) ListFlowSpecRoutes(ctx context.Context, req *pb.ListFlowSpecRequest, _ ...grpc.CallOption) (*pb.ListFlowSpecResponse, error) {
	return f.listFlows(ctx, req)
}

type fakeInj struct {
	pb.InjectionServiceClient
	addPath    func(context.Context, *pb.AddLeasedPathRequest) (*pb.AddLeasedPathResponse, error)
	addGuarded func(context.Context, *pb.AddGuardedFlowSpecRequest) (*pb.AddGuardedFlowSpecResponse, error)
	deleted    *pb.DeleteGuardedFlowSpecRequest
}

func (f *fakeInj) IssueMutationWindow(context.Context, *pb.IssueMutationWindowRequest, ...grpc.CallOption) (*pb.IssueMutationWindowResponse, error) {
	return &pb.IssueMutationWindowResponse{Window: &pb.MutationWindow{Incarnation: 9, Sequence: 1}}, nil
}

func (f *fakeInj) AddLeasedPath(ctx context.Context, req *pb.AddLeasedPathRequest, _ ...grpc.CallOption) (*pb.AddLeasedPathResponse, error) {
	return f.addPath(ctx, req)
}

func (f *fakeInj) AddGuardedFlowSpec(ctx context.Context, req *pb.AddGuardedFlowSpecRequest, _ ...grpc.CallOption) (*pb.AddGuardedFlowSpecResponse, error) {
	return f.addGuarded(ctx, req)
}

func TestLostAddReplyReadsBackApplied(t *testing.T) {
	gen := &pb.LeaseGeneration{Incarnation: 7, Sequence: 3}
	remaining := uint32(12000)
	rev := uint64(1)
	rib := &fakeRib{}
	reads := 0
	rib.listRoutes = func(context.Context, *pb.ListRoutesRequest) (*pb.ListRoutesResponse, error) {
		reads++
		if reads == 1 {
			return &pb.ListRoutesResponse{}, nil
		}
		return &pb.ListRoutesResponse{Routes: []*pb.Route{{
			Prefix: routePrefix, PrefixLength: routePrefixLen, NextHop: "0.0.0.0",
			PeerAddress: "0.0.0.0", Communities: []uint32{blackholeComm}, InjectionOwner: "test",
			LeaseGeneration: gen, LeaseRemainingMs: &remaining,
		}}}, nil
	}
	inj := &fakeInj{addPath: func(context.Context, *pb.AddLeasedPathRequest) (*pb.AddLeasedPathResponse, error) {
		return nil, status.Error(codes.Unavailable, "reply lost after commit")
	}}
	c := &controller{owner: "test", rib: rib, inj: inj, state: t.TempDir()}
	var timer leaseTimer
	ctx := context.Background()
	if err := c.reconcilePath(ctx, &timer); status.Code(err) != codes.Unavailable {
		t.Fatalf("lost path reply: %v", err)
	}
	if err := c.reconcilePath(ctx, &timer); err != nil || timer.gen != gen {
		t.Fatalf("path not adopted: %v", err)
	}
	flowReads := 0
	rib.listFlows = func(context.Context, *pb.ListFlowSpecRequest) (*pb.ListFlowSpecResponse, error) {
		flowReads++
		if flowReads == 1 {
			return &pb.ListFlowSpecResponse{ReceivedView: true}, nil
		}
		row := &pb.ReceivedFlowSpecRouteEntry{Route: &pb.FlowSpecRouteEntry{
			AfiSafi: flowAfiSafi, Components: []*pb.FlowSpecComponent{{Type: 1, Prefix: flowPrefix}},
			Actions:             []*pb.FlowSpecAction{{Action: &pb.FlowSpecAction_TrafficRate{TrafficRate: &pb.FlowSpecTrafficRate{Rate: 0}}}},
			ExtendedCommunities: []uint64{0x8006000000000000},
			InjectionOwner:      "guarded:test", AdmissionRevision: &rev,
			LeaseGeneration: gen, LeaseRemainingMs: &remaining,
		}}
		return &pb.ListFlowSpecResponse{ReceivedView: true, ReceivedRoutes: []*pb.ReceivedFlowSpecRouteEntry{row}}, nil
	}
	inj.addGuarded = func(_ context.Context, req *pb.AddGuardedFlowSpecRequest) (*pb.AddGuardedFlowSpecResponse, error) {
		rev = req.AdmissionRevision
		return nil, status.Error(codes.Internal, "reply lost after commit")
	}
	timer = leaseTimer{}
	if err := c.reconcileFlow(ctx, &timer); status.Code(err) != codes.Internal {
		t.Fatalf("lost flow reply: %v", err)
	}
	if err := c.reconcileFlow(ctx, &timer); err != nil || timer.gen != gen {
		t.Fatalf("flow not adopted: %v", err)
	}
}

func (f *fakeInj) DeletePath(context.Context, *pb.DeletePathRequest, ...grpc.CallOption) (*pb.DeletePathResponse, error) {
	return nil, status.Error(codes.Unavailable, "path delete failed")
}

func (f *fakeInj) DeleteGuardedFlowSpec(_ context.Context, req *pb.DeleteGuardedFlowSpecRequest, _ ...grpc.CallOption) (*pb.DeleteGuardedFlowSpecResponse, error) {
	f.deleted = req
	return &pb.DeleteGuardedFlowSpecResponse{}, nil
}

func TestPathRestartsAfterDaemonRestart(t *testing.T) {
	tokens := []string{"", "old", ""}
	want := &pb.Route{PeerAddress: "0.0.0.0", Prefix: routePrefix, PrefixLength: routePrefixLen}
	rib := &fakeRib{listRoutes: func(_ context.Context, req *pb.ListRoutesRequest) (*pb.ListRoutesResponse, error) {
		if len(tokens) == 0 || req.PageToken != tokens[0] {
			t.Fatalf("unexpected token %q; remaining %v", req.PageToken, tokens)
		}
		tokens = tokens[1:]
		switch len(tokens) {
		case 2:
			return &pb.ListRoutesResponse{NextPageToken: "old"}, nil
		case 1:
			return nil, status.Error(codes.InvalidArgument, "foreign token")
		default:
			return &pb.ListRoutesResponse{Routes: []*pb.Route{want}}, nil
		}
	}}
	c := controller{rib: rib}
	if got, err := c.readPath(context.Background()); err != nil || got != want {
		t.Fatalf("readPath: %v, %v", got, err)
	}
}

func TestInvalidFirstPageIsFinal(t *testing.T) {
	refused := status.Error(codes.InvalidArgument, "invalid filter")
	calls := 0
	check := func() {
		calls++
		if calls > 1 {
			t.Fatal("retried invalid first page")
		}
	}
	c := controller{rib: &fakeRib{
		listRoutes: func(context.Context, *pb.ListRoutesRequest) (*pb.ListRoutesResponse, error) {
			check()
			return nil, refused
		},
		listFlows: func(context.Context, *pb.ListFlowSpecRequest) (*pb.ListFlowSpecResponse, error) {
			check()
			return nil, refused
		},
	}}
	if _, err := c.readPath(context.Background()); err != refused {
		t.Fatalf("readPath: %v", err)
	}
	calls = 0
	if _, err := c.readFlow(context.Background()); err != refused {
		t.Fatalf("readFlow: %v", err)
	}
}

func TestWithdrawRestartsWalkDespitePathFailure(t *testing.T) {
	tokens := []string{"", "stale", "", "old", "", "new"}
	rev := uint64(42)
	inj := &fakeInj{}
	rib := &fakeRib{listFlows: func(_ context.Context, req *pb.ListFlowSpecRequest) (*pb.ListFlowSpecResponse, error) {
		if len(tokens) == 0 || req.PageToken != tokens[0] {
			t.Fatalf("unexpected token %q; remaining %v", req.PageToken, tokens)
		}
		tokens = tokens[1:]
		page := &pb.ListFlowSpecResponse{ReceivedView: true}
		switch len(tokens) {
		case 5:
			page.NextPageToken = "stale"
		case 4:
			return nil, status.Error(codes.InvalidArgument, "foreign token")
		case 3:
			page.NextPageToken = "old"
		case 2:
			return nil, status.Error(codes.Aborted, "changed")
		case 1:
			page.NextPageToken = "new"
		case 0:
			page.ReceivedRoutes = []*pb.ReceivedFlowSpecRouteEntry{{Route: &pb.FlowSpecRouteEntry{
				AfiSafi: flowAfiSafi, Components: []*pb.FlowSpecComponent{{Type: 1, Prefix: flowPrefix}},
				InjectionOwner: "guarded:test", AdmissionRevision: &rev,
			}}}
		}
		return page, nil
	}}
	c := controller{inj: inj, rib: rib, owner: "test"}
	if err := c.withdraw(context.Background()); status.Code(err) != codes.Unavailable || inj.deleted.GetAdmissionRevision() != rev {
		t.Fatalf("withdraw: %v, guarded delete %v", err, inj.deleted)
	}
}
