import io.grpc.ManagedChannel;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.netty.channel.EventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.epoll.EpollDomainSocketChannel;
import io.grpc.netty.shaded.io.netty.channel.epoll.EpollEventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.unix.DomainSocketAddress;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.concurrent.TimeUnit;
import com.rustbgpd.v1.AddLeasedPathRequest;
import com.rustbgpd.v1.AddPathRequest;
import com.rustbgpd.v1.DeletePathRequest;
import com.rustbgpd.v1.InjectionLease;
import com.rustbgpd.v1.InjectionServiceGrpc;

/** Minimal mix adapter: stdin lines "add IP" / "del IP", one OK or ERR CODE per line. */
public final class JavaMix {
  public static void main(String[] args) throws Exception {
    String socket = System.getenv("SOCKET");
    EventLoopGroup group = new EpollEventLoopGroup(1);
    ManagedChannel channel = NettyChannelBuilder.forAddress(new DomainSocketAddress(socket))
        .eventLoopGroup(group)
        .channelType(EpollDomainSocketChannel.class)
        .usePlaintext()
        .overrideAuthority("localhost")
        .build();
    try (BufferedReader in = new BufferedReader(new InputStreamReader(System.in))) {
      String line;
      while ((line = in.readLine()) != null) {
        line = line.trim();
        if (line.isEmpty()) continue;
        String[] parts = line.split("\\s+");
        try {
          if (parts.length != 2) throw new IllegalArgumentException();
          var stub = InjectionServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
          if (parts[0].equals("add")) {
            AddPathRequest path = AddPathRequest.newBuilder()
                .setPrefix(parts[1]).setPrefixLength(32).setNextHop("192.0.2.1").build();
            stub.addLeasedPath(AddLeasedPathRequest.newBuilder().setPath(path)
                .setLease(InjectionLease.newBuilder().setOwner("java").setLeaseSeconds(1800)).build());
          } else if (parts[0].equals("del")) {
            stub.deletePath(DeletePathRequest.newBuilder()
                .setPrefix(parts[1]).setPrefixLength(32).setOwner("java").build());
          } else throw new IllegalArgumentException();
          System.out.println("OK");
        } catch (IllegalArgumentException e) {
          System.out.println("ERR INVALID_ARGUMENT");
        } catch (StatusRuntimeException e) {
          System.out.println("ERR " + e.getStatus().getCode().name());
        }
        System.out.flush();
      }
    } finally {
      channel.shutdownNow();
      group.shutdownGracefully();
    }
  }
}
