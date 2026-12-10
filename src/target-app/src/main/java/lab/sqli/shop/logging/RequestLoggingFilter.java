package lab.sqli.shop.logging;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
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

import lab.sqli.shop.detector.DetectorFilter;

/**
 * Logs every request with a UTC timestamp, its parameters, the status code, the processing time
 * and the detector decision, so that latency and detection can be measured per configuration.
 *
 * Order: runs after Spring's CharacterEncodingFilter (so form bodies are decoded as UTF-8) and
 * before the DetectorFilter (HIGHEST_PRECEDENCE + 20), so the measured time includes the detector.
 *
 * The X-Lab-Label header (sent by the traffic generators) is copied to the log for
 * ground-truth labelling. The detector never reads this header.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class RequestLoggingFilter extends OncePerRequestFilter {

    private final RequestLogWriter writer;
    private final String build;
    private final boolean detectorEnabled;

    public RequestLoggingFilter(RequestLogWriter writer,
                                @Value("${lab.build}") String build,
                                @Value("${lab.detector.enabled:false}") boolean detectorEnabled) {
        this.writer = writer;
        this.build = build;
        this.detectorEnabled = detectorEnabled;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (request.getCharacterEncoding() == null) {
            request.setCharacterEncoding("UTF-8");
        }
        Instant start = Instant.now();
        long t0 = System.nanoTime();
        String requestId = request.getHeader("X-Request-Id");
        if (requestId == null || requestId.isBlank()) {
            requestId = UUID.randomUUID().toString();
        }
        response.setHeader("X-Request-Id", requestId);
        String params = encode(request.getParameterMap());
        try {
            chain.doFilter(request, response);
        } finally {
            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            Object decision = request.getAttribute(DetectorFilter.ATTR_DECISION);
            Object rules = request.getAttribute(DetectorFilter.ATTR_RULES);
            writer.write(List.of(
                    start.toString(), requestId, build,
                    detectorEnabled ? "on" : "off",
                    request.getRemoteAddr(), request.getMethod(), request.getRequestURI(), params,
                    String.valueOf(response.getStatus()),
                    String.format(Locale.ROOT, "%.3f", ms),
                    decision == null ? (detectorEnabled ? "skipped" : "off") : decision.toString(),
                    rules == null ? "" : rules.toString(),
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
