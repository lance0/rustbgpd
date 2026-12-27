#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <grpcpp/grpcpp.h>
#include "rustbgpd.grpc.pb.h"

int main() {
    namespace pb = rustbgpd::v1;
    grpc::ChannelArguments args;
    args.SetString(GRPC_ARG_DEFAULT_AUTHORITY, "localhost");
    auto channel = grpc::CreateCustomChannel(std::string("unix:") + std::getenv("SOCKET"),
                                             grpc::InsecureChannelCredentials(), args);
    auto client = pb::InjectionService::NewStub(channel);
    std::string verb, prefix;
    while (std::cin >> verb >> prefix) {
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(10));
        grpc::Status status;
        if (verb == "add") {
            pb::AddLeasedPathRequest req;
            req.mutable_path()->set_prefix(prefix);
            req.mutable_path()->set_prefix_length(32);
            req.mutable_path()->set_next_hop("192.0.2.1");
            req.mutable_lease()->set_owner("cpp");
            req.mutable_lease()->set_lease_seconds(1800);
            pb::AddLeasedPathResponse response;
            status = client->AddLeasedPath(&ctx, req, &response);
        } else if (verb == "del") {
            pb::DeletePathRequest req;
            req.set_prefix(prefix);
            req.set_prefix_length(32);
            req.set_owner("cpp");
            pb::DeletePathResponse response;
            status = client->DeletePath(&ctx, req, &response);
        } else {
            return 2;
        }
        if (status.ok()) std::cout << "OK" << std::endl;
        else std::cout << "ERR " << status.error_code() << std::endl;
    }
}
