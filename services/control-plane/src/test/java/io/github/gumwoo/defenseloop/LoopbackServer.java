package io.github.gumwoo.defenseloop;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;

/** 이 PC에서만 붙을 수 있는 HTTP 서버. 외부 API 흉내에 쓴다. */
public final class LoopbackServer {

    private LoopbackServer() {}

    /** 빈 포트에 띄운다. 모든 경로를 handler가 받는다. */
    public static HttpServer start(HttpHandler handler) {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.createContext("/", handler);
            server.start();
            return server;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
