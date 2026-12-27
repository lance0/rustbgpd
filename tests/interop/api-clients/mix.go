package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	pb "comparison/gen"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func main() {
	conn, err := grpc.NewClient("unix://"+os.Getenv("SOCKET"), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		os.Exit(1)
	}
	defer conn.Close()
	inj := pb.NewInjectionServiceClient(conn)
	read := bufio.NewScanner(os.Stdin)
	for read.Scan() {
		fields := strings.Fields(read.Text())
		if len(fields) != 2 || (fields[0] != "add" && fields[0] != "del") {
			fmt.Println("ERR INVALID_ARGUMENT")
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var opErr error
		if fields[0] == "add" {
			_, opErr = inj.AddLeasedPath(ctx, &pb.AddLeasedPathRequest{
				Path:  &pb.AddPathRequest{Prefix: fields[1], PrefixLength: 32, NextHop: "192.0.2.1"},
				Lease: &pb.InjectionLease{Owner: "go", LeaseSeconds: 1800},
			})
		} else {
			_, opErr = inj.DeletePath(ctx, &pb.DeletePathRequest{Prefix: fields[1], PrefixLength: 32, Owner: "go"})
		}
		cancel()
		if opErr == nil {
			fmt.Println("OK")
		} else {
			fmt.Println("ERR", status.Code(opErr))
		}
	}
}
