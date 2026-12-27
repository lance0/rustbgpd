// A small read-only rustbgpd.v1 client: paged neighbors, filtered best-route
// paging, explanation of the first match, and metrics over a Unix socket.
// Generated stubs are not committed; see README.md for the exact command.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	pb "example.com/rustbgpd-client/rustbgpdv1"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	socket := flag.String("socket", "", "rustbgpd Unix socket path (required)")
	filter := flag.String("filter", "198.51.100.0/24", "best-route prefix filter")
	flag.Parse()
	if *socket == "" {
		fmt.Fprintln(os.Stderr, "error: --socket is required")
		os.Exit(2)
	}
	_, network, err := net.ParseCIDR(*filter)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: --filter:", err)
		os.Exit(2)
	}
	prefixLen, _ := network.Mask.Size()
	prefix := network.IP.String()

	conn, err := grpc.NewClient("unix://"+*socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		fail(err)
	}
	defer conn.Close()
	callCtx := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 5*time.Second)
	}
	neighbors := pb.NewNeighborServiceClient(conn)
	rib := pb.NewRibServiceClient(conn)

	// 1. List neighbors, one row per page.
	for token, pages, rows := "", 0, 0; ; {
		ctx, cancel := callCtx()
		resp, err := neighbors.ListNeighbors(ctx, &pb.ListNeighborsRequest{PageSize: 1, PageToken: token})
		cancel()
		if err != nil {
			fail(err)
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
	rows := 0
	for token := ""; ; {
		ctx, cancel := callCtx()
		resp, err := rib.ListBestRoutes(ctx, &pb.ListRoutesRequest{
			PrefixFilter: prefix, PrefixFilterLength: uint32(prefixLen),
			LongerPrefixes: true, PageSize: 1, PageToken: token,
		})
		cancel()
		if err != nil {
			fail(err)
		}
		rows += len(resp.Routes)
		if first == nil && len(resp.Routes) > 0 {
			first = resp.Routes[0]
		}
		if resp.NextPageToken == "" {
			break
		}
		token = resp.NextPageToken
	}
	fmt.Printf("best routes in %s: %d\n", *filter, rows)

	// 3. Explain the first matching best route when one is present.
	if first != nil {
		ctx, cancel := callCtx()
		explained, err := rib.ExplainBestPath(ctx, &pb.ExplainBestPathRequest{
			Prefix: first.Prefix, PrefixLength: first.PrefixLength,
		})
		cancel()
		if err != nil {
			fail(err)
		}
		fmt.Printf("explain %s/%d: reason=%s\n", first.Prefix, first.PrefixLength, explained.BestReason)
	} else {
		fmt.Println("explain: no matching best route")
	}

	// 4. Read daemon metrics.
	ctx, cancel := callCtx()
	metrics, err := pb.NewControlServiceClient(conn).GetMetrics(ctx, &pb.MetricsRequest{})
	cancel()
	if err != nil {
		fail(err)
	}
	fmt.Printf("metrics: %d bytes\n", len(metrics.PrometheusText))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
