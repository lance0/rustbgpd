// A small read-only rustbgpd.v1 client: an event watch, paged neighbors,
// filtered best-route paging, and explanation of the first match over a Unix
// socket or TCP. It follows events until interrupted, reopening the watch and
// refreshing the snapshot after a gap, disconnect, or daemon restart.
// Generated stubs are not committed; see README.md for the exact command.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	pb "example.com/rustbgpd-client/rustbgpdv1"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	callTimeout   = 5 * time.Second
	retryAttempts = 4
	initialDelay  = 500 * time.Millisecond
	maxDelay      = 5 * time.Second
)

type client struct {
	ctx   context.Context
	conn  *grpc.ClientConn
	token string
}

func main() {
	socket := flag.String("socket", "", "rustbgpd Unix socket path")
	target := flag.String("target", "", "rustbgpd TCP host:port (instead of --socket)")
	filter := flag.String("filter", "198.51.100.0/24", "best-route prefix filter")
	tokenFile := flag.String("token-file", "", "file holding the bearer token")
	tlsCA := flag.String("tls-ca", "", "PEM CA bundle for the daemon's server certificate")
	tlsCert := flag.String("tls-cert", "", "client certificate PEM for mutual TLS")
	tlsKey := flag.String("tls-key", "", "client private key PEM for mutual TLS")
	flag.Parse()

	if (*socket == "") == (*target == "") {
		fail(errors.New("give exactly one of --socket or --target"))
	}
	if (*tlsCA != "" || *tlsCert != "" || *tlsKey != "") && *target == "" {
		fail(errors.New("TLS options require --target"))
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		fail(errors.New("--tls-cert and --tls-key must be supplied together"))
	}
	if *tlsCert != "" && *tlsCA == "" {
		fail(errors.New("--tls-cert and --tls-key require --tls-ca"))
	}
	if *tokenFile != "" && *target != "" && *tlsCA == "" && !loopback(*target) {
		fail(errors.New("--token-file requires --tls-ca unless --target is on this host (localhost, 127.0.0.1)"))
	}
	_, network, err := net.ParseCIDR(*filter)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: --filter:", err)
		os.Exit(2)
	}

	token, err := readToken(*tokenFile)
	if err != nil {
		fail(err)
	}
	conn, err := dial(*socket, *target, *tlsCA, *tlsCert, *tlsKey)
	if err != nil {
		fail(err)
	}
	defer conn.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	c := &client{ctx: ctx, conn: conn, token: token}
	if err := c.run(*filter, network); err != nil {
		fail(err)
	}
}

// loopback reports whether a plaintext connection to target stays on this host.
func loopback(target string) bool {
	host, _, err := net.SplitHostPort(target)
	return err == nil && (host == "localhost" || net.ParseIP(host).IsLoopback())
}

func readToken(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("empty bearer token file %s", path)
	}
	return token, nil
}

func dial(socket, target, ca, cert, key string) (*grpc.ClientConn, error) {
	address := target
	if socket != "" {
		address = "unix://" + socket
	}
	var opts []grpc.DialOption
	if ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates found in %s", ca)
		}
		config := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
		if cert != "" {
			pair, err := tls.LoadX509KeyPair(cert, key)
			if err != nil {
				return nil, err
			}
			config.Certificates = []tls.Certificate{pair}
		}
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(config)))
	} else {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	// Match the daemon's TCP listener so a cut connection on the watch stream
	// is detected.
	opts = append(opts, grpc.WithKeepaliveParams(keepalive.ClientParameters{
		Time: 30 * time.Second, Timeout: 20 * time.Second,
	}))
	return grpc.NewClient(address, opts...)
}

func (c *client) auth(ctx context.Context) context.Context {
	if c.token == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+c.token)
}

func (c *client) callContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(c.ctx, callTimeout)
	return c.auth(ctx), cancel
}

func retryable(code codes.Code) bool {
	return code == codes.Unavailable || code == codes.DeadlineExceeded || code == codes.ResourceExhausted
}

func sleep(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func unary[T any](c *client, what string, call func(context.Context) (T, error)) (T, error) {
	var result T
	delay := initialDelay
	for attempt := 1; ; attempt++ {
		ctx, cancel := c.callContext()
		var err error
		result, err = call(ctx)
		cancel()
		if err == nil {
			return result, nil
		}
		if c.ctx.Err() != nil {
			return result, c.ctx.Err()
		}
		code := status.Code(err)
		if code == codes.Aborted || !retryable(code) || attempt == retryAttempts {
			return result, err
		}
		fmt.Fprintf(os.Stderr, "%s: %v; retrying in %s\n", what, err, delay)
		if !sleep(c.ctx, delay) {
			return result, c.ctx.Err()
		}
		delay = min(delay*2, maxDelay)
	}
}

func (c *client) run(filter string, network *net.IPNet) error {
	prefixLen, _ := network.Mask.Size()
	prefix := network.IP.String()
	neighbors := pb.NewNeighborServiceClient(c.conn)
	rib := pb.NewRibServiceClient(c.conn)
	events := pb.NewEventServiceClient(c.conn)
	delay := initialDelay
	for c.ctx.Err() == nil {
		streamCtx, cancel := context.WithCancel(c.ctx)
		stream, err := events.WatchEvents(c.auth(streamCtx), &pb.WatchEventsRequest{
			Categories: []pb.EventCategory{pb.EventCategory_EVENT_CATEGORY_ROUTE},
		})
		if err == nil {
			// Response headers arrive only after the daemon subscribed to every
			// requested source.
			_, err = stream.Header()
		}
		if err != nil {
			cancel()
			if c.ctx.Err() != nil {
				return nil
			}
			if !retryable(status.Code(err)) {
				return err
			}
			fmt.Fprintf(os.Stderr, "watch open: %v; retrying in %s\n", err, delay)
			if !sleep(c.ctx, delay) {
				return nil
			}
			delay = min(delay*2, maxDelay)
			continue
		}
		// Snapshot after subscribing so a change between the listing and the
		// watch is replayed by the buffered stream.
		if err := c.snapshot(neighbors, rib, filter, prefix, prefixLen); err != nil {
			cancel()
			if c.ctx.Err() != nil {
				return nil
			}
			if !retryable(status.Code(err)) {
				return err
			}
			fmt.Fprintf(os.Stderr, "snapshot: %v; reconnecting in %s\n", err, delay)
			if !sleep(c.ctx, delay) {
				return nil
			}
			delay = min(delay*2, maxDelay)
			continue
		}
		delay = initialDelay
		for {
			event, err := stream.Recv()
			if err != nil {
				cancel()
				if c.ctx.Err() != nil {
					return nil
				}
				if err != io.EOF && !retryable(status.Code(err)) {
					return err
				}
				fmt.Fprintf(os.Stderr, "watch ended: %v; reconnecting in %s\n", err, delay)
				if !sleep(c.ctx, delay) {
					return nil
				}
				delay = min(delay*2, maxDelay)
				break
			}
			if event.EventType == pb.BgpEventType_BGP_EVENT_TYPE_STREAM_LAGGED {
				cancel()
				fmt.Fprintln(os.Stderr, "watch gap: reopening the stream and refreshing the snapshot")
				delay = initialDelay
				break
			}
			fmt.Printf("event %s %s\n", event.EventType, event.Summary)
		}
	}
	return nil
}

func (c *client) snapshot(neighbors pb.NeighborServiceClient, rib pb.RibServiceClient, filter, prefix string, prefixLen int) error {
	// 1. List neighbors, one row per page.
	for token, pages, rows := "", 0, 0; ; {
		resp, err := unary(c, "ListNeighbors", func(ctx context.Context) (*pb.ListNeighborsResponse, error) {
			return neighbors.ListNeighbors(ctx, &pb.ListNeighborsRequest{PageSize: 1, PageToken: token})
		})
		if err != nil {
			if token != "" && status.Code(err) == codes.InvalidArgument {
				token, pages, rows = "", 0, 0
				continue
			}
			return err
		}
		pages++
		rows += len(resp.Neighbors)
		if resp.NextPageToken == "" {
			fmt.Printf("neighbors: %d rows in %d pages\n", rows, pages)
			break
		}
		token = resp.NextPageToken
	}

	// 2. Read best routes within the filter, one route per page.
	var first *pb.Route
	for token, rows := "", 0; ; {
		resp, err := unary(c, "ListBestRoutes", func(ctx context.Context) (*pb.ListRoutesResponse, error) {
			return rib.ListBestRoutes(ctx, &pb.ListRoutesRequest{
				PrefixFilter: prefix, PrefixFilterLength: uint32(prefixLen),
				LongerPrefixes: true, PageSize: 1, PageToken: token,
			})
		})
		if err != nil {
			if code := status.Code(err); code == codes.Aborted || (token != "" && code == codes.InvalidArgument) {
				fmt.Fprintln(os.Stderr, "route listing changed; restarting walk")
				token, rows, first = "", 0, nil
				continue
			}
			return err
		}
		rows += len(resp.Routes)
		if first == nil && len(resp.Routes) > 0 {
			first = resp.Routes[0]
		}
		if resp.NextPageToken == "" {
			fmt.Printf("best routes in %s: %d\n", filter, rows)
			break
		}
		token = resp.NextPageToken
	}

	// 3. Explain the first matching best route when one is present.
	if first == nil {
		fmt.Println("explain: no matching best route")
		return nil
	}
	explained, err := unary(c, "ExplainBestPath", func(ctx context.Context) (*pb.ExplainBestPathResponse, error) {
		return rib.ExplainBestPath(ctx, &pb.ExplainBestPathRequest{
			Prefix: first.Prefix, PrefixLength: first.PrefixLength,
		})
	})
	if err != nil {
		// The route can be withdrawn between the listing and this call.
		if status.Code(err) == codes.NotFound {
			fmt.Println("explain: no matching best route")
			return nil
		}
		return err
	}
	fmt.Printf("explain %s/%d: reason=%s\n", first.Prefix, first.PrefixLength, explained.BestReason)
	return nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
