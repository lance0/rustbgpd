// Keep one leased blackhole path and one guarded FlowSpec rule alive.
// See ../README.md for stub generation, listener setup and revision storage.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	pb "example.com/rustbgpd-client/rustbgpdv1"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	callTimeout    = 5 * time.Second
	leaseSeconds   = 20
	blackholeComm  = 65535*65536 + 666 // 65535:666
	routePrefix    = "198.51.100.7"
	routePrefixLen = 32
	flowPrefix     = "203.0.113.7/32"
	flowAfiSafi    = pb.AddressFamily_ADDRESS_FAMILY_IPV4_FLOWSPEC
)

var ownerRegexp = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func validateEndpoint(socket, target, tokenFile string) error {
	if (socket == "") == (target == "") {
		return errors.New("give exactly one of --socket or --target")
	}
	if socket != "" {
		if !filepath.IsAbs(socket) {
			return errors.New("--socket must be an absolute path")
		}
		return nil
	}
	host, port, err := net.SplitHostPort(target)
	_, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || !(host == "localhost" || net.ParseIP(host).IsLoopback()) || tokenFile == "" {
		return errors.New("use loopback host:port and --token-file; this example has no TLS")
	}
	return nil
}

func reason(err error) string {
	for _, detail := range status.Convert(err).Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.Domain == "rustbgpd" {
			return info.Reason
		}
	}
	return ""
}

// Never infer non-delivery from UNAVAILABLE: the connection may have broken
// after commit. Every retry starts with a read, including after a lost renewal.
func mutation(name string, err error) error {
	if err == nil {
		return nil
	}
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded, codes.Internal, codes.Unknown, codes.Canceled:
		return fmt.Errorf("%s outcome unknown; read back before retry: %w", name, err)
	}
	return fmt.Errorf("%s refused: %w", name, err)
}

type controller struct {
	inj   pb.InjectionServiceClient
	rib   pb.RibServiceClient
	owner string
	state string
}

// Reserve before sending, even if the reply never arrives. One writer owns
// this directory. A clock alone can go backwards between process starts.
func reserveRevision(dir string, observed uint64) (uint64, error) {
	path := filepath.Join(dir, "revision")
	data, err := os.ReadFile(path)
	if err == nil {
		last, err := strconv.ParseUint(string(data), 10, 64)
		if err != nil {
			return 0, err
		}
		observed = max(observed, last)
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	if observed+1 == 0 {
		return 0, errors.New("admission revisions exhausted")
	}
	next := max(observed+1, uint64(time.Now().UnixNano()))
	f, err := os.CreateTemp(dir, "revision-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(f.Name())
	_, err = fmt.Fprint(f, next)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return 0, err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return 0, err
	}
	d, err := os.Open(dir)
	if err != nil {
		return 0, err
	}
	defer d.Close()
	return next, d.Sync()
}

// Each owner has its own loop so a slow walk or a refused path cannot
// prevent the other lease from renewing. Never postpone renewal on a poll.
type leaseTimer struct {
	gen  *pb.LeaseGeneration
	next time.Time
}

func (t *leaseTimer) schedule(start time.Time, gen *pb.LeaseGeneration, remaining uint32) {
	t.gen = gen
	t.next = start.Add(time.Duration(remaining) * time.Millisecond / 3)
}

func (t *leaseTimer) due(start time.Time, gen *pb.LeaseGeneration, remaining uint32) bool {
	if !proto.Equal(t.gen, gen) || t.next.IsZero() {
		t.schedule(start, gen, remaining)
	}
	return !time.Now().Before(t.next)
}

// A restarted daemon can reject a token issued by its predecessor.
func restartWalk(ctx context.Context, token string, err error) bool {
	code := status.Code(err)
	return ctx.Err() == nil && (code == codes.Aborted || (token != "" && code == codes.InvalidArgument))
}

func (c *controller) readPath(ctx context.Context) (*pb.Route, error) {
	req := &pb.ListRoutesRequest{NeighborAddress: "0.0.0.0", AfiSafi: pb.AddressFamily_ADDRESS_FAMILY_IPV4_UNICAST,
		PrefixFilter: routePrefix, PrefixFilterLength: routePrefixLen, PageSize: 100}
	for {
		page, err := c.rib.ListReceivedRoutes(ctx, req)
		if err != nil {
			if restartWalk(ctx, req.PageToken, err) {
				req.PageToken = ""
				continue
			}
			return nil, err
		}
		for _, r := range page.Routes {
			if r.PeerAddress == "0.0.0.0" && r.Prefix == routePrefix && r.PrefixLength == routePrefixLen && r.PathId == 0 {
				return r, nil
			}
		}
		req.PageToken = page.NextPageToken
		if req.PageToken == "" {
			return nil, nil
		}
	}
}

func (c *controller) reconcilePath(ctx context.Context, timer *leaseTimer) error {
	start := time.Now()
	r, err := c.readPath(ctx)
	if err != nil {
		return err
	}
	if r != nil && r.InjectionOwner == c.owner && r.LeaseGeneration != nil && r.GetLeaseRemainingMs() > 0 &&
		r.NextHop == "0.0.0.0" && r.Origin == 0 && len(r.AsPath) == 0 && r.LocalPrefAttr == nil && r.MedAttr == nil &&
		len(r.Communities) == 1 && r.Communities[0] == blackholeComm && len(r.ExtendedCommunities) == 0 && len(r.LargeCommunities) == 0 {
		if !timer.due(start, r.LeaseGeneration, r.GetLeaseRemainingMs()) {
			return nil
		}
		start = time.Now()
		resp, err := c.inj.RenewLease(ctx, &pb.RenewLeaseRequest{Owner: c.owner, Generation: r.LeaseGeneration, LeaseSeconds: leaseSeconds})
		if err != nil {
			return mutation("RenewLease", err)
		}
		timer.schedule(start, resp.Generation, resp.LeaseRemainingMs)
		return nil
	}
	*timer = leaseTimer{}
	resp, err := c.inj.AddLeasedPath(ctx, &pb.AddLeasedPathRequest{
		Path:  &pb.AddPathRequest{Prefix: routePrefix, PrefixLength: routePrefixLen, NextHop: "0.0.0.0", Communities: []uint32{blackholeComm}},
		Lease: &pb.InjectionLease{Owner: c.owner, LeaseSeconds: leaseSeconds},
	})
	if err == nil {
		log.Printf("path %s/%d: %s", routePrefix, routePrefixLen, resp.GetResult().GetOutcome())
	}
	return mutation("AddLeasedPath", err)
}

func (c *controller) readFlow(ctx context.Context) (*pb.FlowSpecRouteEntry, error) {
	req := &pb.ListFlowSpecRequest{AfiSafi: flowAfiSafi, ReceivedPeerAddress: "0.0.0.0", PageSize: 100}
	for {
		page, err := c.rib.ListFlowSpecRoutes(ctx, req)
		if err != nil {
			if restartWalk(ctx, req.PageToken, err) {
				req.PageToken = ""
				continue
			}
			return nil, err
		}
		if !page.ReceivedView {
			return nil, errors.New("daemon did not return the received FlowSpec view")
		}
		for _, row := range page.ReceivedRoutes {
			r := row.Route
			if r.GetAfiSafi() == flowAfiSafi && r.Rd == "" && len(r.Components) == 1 {
				if key := r.Components[0]; key.Type == 1 && key.Prefix == flowPrefix && key.Offset == 0 {
					return r, nil
				}
			}
		}
		req.PageToken = page.NextPageToken
		if req.PageToken == "" {
			return nil, nil
		}
	}
}

func (c *controller) deleteFlow(ctx context.Context, row *pb.FlowSpecRouteEntry) error {
	_, err := c.inj.DeleteGuardedFlowSpec(ctx, &pb.DeleteGuardedFlowSpecRequest{
		Owner: c.owner, AfiSafi: flowAfiSafi, Components: row.Components, AdmissionRevision: row.GetAdmissionRevision(),
	})
	return mutation("DeleteGuardedFlowSpec", err)
}

func (c *controller) reconcileFlow(ctx context.Context, timer *leaseTimer) error {
	start := time.Now()
	r, err := c.readFlow(ctx)
	if err != nil {
		return err
	}
	owned := r != nil && r.InjectionOwner == "guarded:"+c.owner && r.GetAdmissionRevision() != 0
	// The raw list includes the traffic-rate action itself (ASN 0, rate 0).
	renew := owned && r.LeaseGeneration != nil && r.GetLeaseRemainingMs() > 0 && len(r.Communities) == 0 &&
		len(r.Ipv6ExtendedCommunities) == 0 && len(r.ExtendedCommunities) == 1 && r.ExtendedCommunities[0] == 0x8006000000000000
	if renew && !timer.due(start, r.LeaseGeneration, r.GetLeaseRemainingMs()) {
		return nil
	}
	if owned && !renew {
		if err := c.deleteFlow(ctx, r); err != nil {
			return err
		}
	}
	window, err := c.inj.IssueMutationWindow(ctx, &pb.IssueMutationWindowRequest{Owner: c.owner, WindowSeconds: 30})
	if err != nil {
		return err
	}
	if renew {
		start = time.Now()
		resp, err := c.inj.RenewGuardedLease(ctx, &pb.RenewGuardedLeaseRequest{
			Owner: c.owner, Generation: r.LeaseGeneration, LeaseSeconds: leaseSeconds, Window: window.Window,
		})
		if err != nil {
			return mutation("RenewGuardedLease", err)
		}
		timer.schedule(start, resp.Generation, resp.LeaseRemainingMs)
		return nil
	}
	*timer = leaseTimer{}
	rev, err := reserveRevision(c.state, r.GetAdmissionRevision())
	if err != nil {
		return fmt.Errorf("reserve revision: %w", err)
	}
	_, err = c.inj.AddGuardedFlowSpec(ctx, &pb.AddGuardedFlowSpecRequest{
		Rule: &pb.AddFlowSpecRequest{
			AfiSafi: flowAfiSafi, Components: []*pb.FlowSpecComponent{{Type: 1, Prefix: flowPrefix}},
			Actions: []*pb.FlowSpecAction{{Action: &pb.FlowSpecAction_TrafficRate{TrafficRate: &pb.FlowSpecTrafficRate{Rate: 0}}}},
		},
		Lease: &pb.InjectionLease{Owner: c.owner, LeaseSeconds: leaseSeconds}, Window: window.Window, AdmissionRevision: rev,
	})
	if err == nil {
		log.Printf("added guarded FlowSpec %s revision %d", flowPrefix, rev)
	}
	return mutation("AddGuardedFlowSpec", err)
}

func run(ctx context.Context, reconcile func(context.Context, *leaseTimer) error) error {
	var timer leaseTimer
	for ctx.Err() == nil {
		// Bound the entire pass, not just each individual page.
		pass, cancel := context.WithTimeout(ctx, callTimeout)
		err := reconcile(pass, &timer)
		cancel()
		delay := min(2*time.Second, time.Until(timer.next)) // read immediately after an add
		if err != nil && ctx.Err() == nil {
			switch status.Code(err) {
			case codes.PermissionDenied, codes.Unauthenticated, codes.InvalidArgument, codes.Unimplemented:
				return err
			case codes.Unknown:
				if _, ok := status.FromError(err); !ok {
					return err
				}
			}
			if why := reason(err); why != "" {
				log.Printf("%v [%s]; restarting from first page", err, why)
			} else {
				log.Printf("%v; restarting from first page", err)
			}
			delay = time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
	return nil
}

func (c *controller) withdraw(ctx context.Context) error {
	path, cancel := context.WithTimeout(ctx, callTimeout)
	_, err := c.inj.DeletePath(path, &pb.DeletePathRequest{Owner: c.owner, Prefix: routePrefix, PrefixLength: routePrefixLen, AllowMissing: true})
	cancel()
	flow, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	r, readErr := c.readFlow(flow)
	if readErr == nil && r.GetInjectionOwner() == "guarded:"+c.owner {
		readErr = c.deleteFlow(flow, r)
	}
	return errors.Join(mutation("DeletePath", err), readErr)
}

func main() {
	socket := flag.String("socket", "", "absolute Unix socket path")
	target := flag.String("target", "", "loopback TCP host:port")
	tokenFile := flag.String("token-file", "", "bearer token file")
	owner := flag.String("owner", "go-controller-example", "dedicated lease owner")
	flag.Parse()
	if err := validateEndpoint(*socket, *target, *tokenFile); err != nil {
		log.Fatal(err)
	}
	if !ownerRegexp.MatchString(*owner) {
		log.Fatal("--owner must be 1-64 bytes of A-Za-z0-9._-")
	}
	home, err := os.UserConfigDir()
	if err != nil {
		log.Fatal(err)
	}
	state := filepath.Join(home, "rustbgpd-go-controller", "owner-"+*owner)
	if err := os.MkdirAll(state, 0700); err != nil {
		log.Fatal(err)
	}
	lock, err := os.Open(state)
	if err != nil {
		log.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		log.Fatalf("cannot lock owner directory: %v", err)
	}
	base := context.Background()
	if *tokenFile != "" {
		data, err := os.ReadFile(*tokenFile)
		if err != nil {
			log.Fatal(err)
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			log.Fatal("empty bearer token")
		}
		base = metadata.AppendToOutgoingContext(base, "authorization", "Bearer "+token)
	}
	address := *target
	opts := []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 20 * time.Second})}
	if *socket != "" {
		address = "unix://" + *socket
		opts = append(opts, grpc.WithAuthority("localhost"))
	}
	conn, err := grpc.NewClient(address, opts...)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	c := controller{inj: pb.NewInjectionServiceClient(conn), rib: pb.NewRibServiceClient(conn), owner: *owner, state: state}
	ctx, stop := signal.NotifyContext(base, os.Interrupt, syscall.SIGTERM)
	done := make(chan error, 2)
	go func() { done <- run(ctx, c.reconcilePath) }()
	go func() { done <- run(ctx, c.reconcileFlow) }()
	err = <-done
	stop()
	if err = errors.Join(err, <-done); err != nil {
		log.Fatal(err)
	}
	if err := c.withdraw(base); err != nil {
		log.Fatalf("withdrawal incomplete; leaving remaining entries to expire: %v", err)
	}
}
