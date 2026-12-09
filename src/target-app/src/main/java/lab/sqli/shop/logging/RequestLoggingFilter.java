package lab.sqli.shop.logging;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Logs every request with a UTC timestamp, its parameters, the status code and the
 * processing time, so that latency can be measured per configuration (Phase 5/6).
 * Runs near the start of the chain (before the detector), so the measured time includes the detector filter (Phase 4).
 *
 * The X-Lab-Label header (sent by the traffic generators) is copied to the log for
 * ground-truth labelling. The detector must never read this header.
 */
@Component
// Runs right after Spring Boot's CharacterEncodingFilter (HIGHEST_PRECEDENCE), so form bodies are
// decoded as UTF-8. The detector filter (Phase 4) must use a later order, e.g. HIGHEST_PRECEDENCE + 20.
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class RequestLoggingFilter extends OncePerRequestFilter {

    private final RequestLogWriter writer;
    private final String build;

    public RequestLoggingFilter(RequestLogWriter writer, @Value("${lab.build}") String build) {
        this.writer = writer;
        this.build = build;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Instant start = Instant.now();
        long t0 = System.nanoTime();
        String requestId = request.getHeader("X-Request-Id");
        if (requestId == null || requestId.isBlank()) {
            requestId = UUID.randomUUID().toString();
        }
        response.setHeader("X-Request-Id", requestId);
        // Reading parameters locks in the body encoding, so make sure it is UTF-8 first.
        if (request.getCharacterEncoding() == null) {
            request.setCharacterEncoding("UTF-8");
        }
        String params = encode(request.getParameterMap());
        try {
            chain.doFilter(request, response);
        } finally {
            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            writer.write(List.of(
                    start.toString(), requestId, build, request.getRemoteAddr(), request.getMethod(),
                    request.getRequestURI(), params, String.valueOf(response.getStatus()),
                    String.format(java.util.Locale.ROOT, "%.3f", ms),
                    nullToEmpty(request.getHeader("X-Lab-Label")),
                    nullToEmpty(request.getHeader("User-Agent"))));
        }
    }

    /** Re-encodes all query and form parameters as k=v&k=v, so the raw payload is preserved. */
    static String encode(Map<String, String[]> params) {
        StringBuilder sb = new StringBuilder();
        params.forEach((k, values) -> {
            for (String v : values) {
                if (sb.length() > 0) {
                    sb.append('&');
                }
                sb.append(URLEncoder.encode(k, StandardCharsets.UTF_8)).append('=')
                  .append(URLEncoder.encode(v, StandardCharsets.UTF_8));
            }
        });
        return sb.toString();
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
