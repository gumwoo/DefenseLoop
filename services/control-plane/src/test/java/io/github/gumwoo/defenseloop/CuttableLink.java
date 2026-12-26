package io.github.gumwoo.defenseloop;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * 앱과 DB 사이의 TCP를 그대로 전하다가, 시키면 소리 없이 끊는다. 노드의 통신이 끊긴 것처럼 어느 쪽에도 닫혔다고 알리지 않는다.
 *
 * <p>끊을 때 있던 연결은 다시 이어도 살아나지 않는다. 끊긴 동안 DB가 닫은 연결을 앱이 끝내 모르는 경우다. 끊긴 동안 새로 맺은 연결도 같다.
 */
final class CuttableLink implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(CuttableLink.class);

    private record Connection(Socket app, Socket database) {}

    private final ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
    private final ExecutorService threads = Executors.newVirtualThreadPerTaskExecutor();
    private final Set<Connection> connections = ConcurrentHashMap.newKeySet();
    private final Set<Connection> silent = ConcurrentHashMap.newKeySet();
    private final URI database;
    private volatile boolean cut;

    /** @param jdbcUrl 이을 DB의 주소 */
    CuttableLink(String jdbcUrl) throws IOException {
        database = URI.create(jdbcUrl.substring("jdbc:".length()));
        threads.execute(this::accept);
    }

    /** 이 중계기를 거치는 DB 주소. */
    String url() {
        return "jdbc:postgresql://" + server.getInetAddress().getHostAddress() + ":" + server.getLocalPort()
                + database.getPath();
    }

    synchronized void cut() {
        cut = true;
        silent.addAll(connections);
    }

    /** 새로 맺는 연결부터 다시 전한다. */
    synchronized void restore() {
        cut = false;
    }

    /** 끊긴 연결을 닫아 준다. 시험이 실패했을 때, 그 답을 기다리는 앱이 꺼지지 못하는 것을 막는다. */
    void release() {
        restore();
        silent.forEach(CuttableLink::close);
    }

    private void accept() {
        try {
            while (true) {
                Connection connection =
                        new Connection(server.accept(), new Socket(database.getHost(), database.getPort()));
                synchronized (this) {
                    connections.add(connection);
                    if (cut) {
                        silent.add(connection);
                    }
                }
                threads.execute(() -> relay(connection, connection.app(), connection.database()));
                threads.execute(() -> relay(connection, connection.database(), connection.app()));
            }
        } catch (IOException e) {
            if (!server.isClosed()) {
                // 이 뒤로 맺는 연결은 답을 받지 못한다. 시험이 시간 초과로만 실패하면 이유를 알 수 없다.
                log.error("중계기가 멈췄다", e);
            }
        }
    }

    private void relay(Connection connection, Socket from, Socket to) {
        byte[] buffer = new byte[8192];
        try {
            int read;
            while ((read = from.getInputStream().read(buffer)) >= 0) {
                if (!silent.contains(connection)) {
                    to.getOutputStream().write(buffer, 0, read);
                }
            }
        } catch (IOException e) {
            // 한쪽이 끊었다.
        }
        if (!silent.contains(connection)) {
            close(connection);
        }
    }

    private static void close(Connection connection) {
        try (connection.app;
                connection.database) {
            // 닫기만 한다.
        } catch (IOException e) {
            // 이미 닫혔다.
        }
    }

    @Override
    public void close() throws IOException {
        server.close();
        connections.forEach(CuttableLink::close);
        threads.shutdownNow();
    }
}
