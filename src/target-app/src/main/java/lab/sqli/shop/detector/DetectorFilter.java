package lab.sqli.shop.detector;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Servlet filter that runs the signature-based detector on every request (paper, Section 2.4).
 *
 * Configuration (application.yml / environment):
 *   lab.detector.enabled  (LAB_DETECTOR_ENABLED)  true/false, default false
 *   lab.detector.mode     (LAB_DETECTOR_MODE)     "log"   -> only record an alert, request continues
 *                                                 "block" -> return HTTP 403
 *   lab.detector.rules    (LAB_DETECTOR_RULES)    rule set version, default v1
 *
 * Inspected inputs: request path, every parameter name and value (query string and form body),
 * cookies, and the User-Agent, Referer and X-Forwarded-For headers.
 * NOT inspected: X-Lab-Label and X-Request-Id (ground-truth labels of the experiment).
 *
 * Runs after the RequestLoggingFilter (HIGHEST_PRECEDENCE + 10), so the logged latency includes
 * the detector, and the decision is handed to the logger via request attributes.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class DetectorFilter extends OncePerRequestFilter {

    public static final String ATTR_DECISION = "lab.detector.decision";   // clean | alert | block
    public static final String ATTR_RULES = "lab.detector.rules";         // e.g. "R1;R7"

    static final List<String> INSPECTED_HEADERS = List.of("User-Agent", "Referer", "X-Forwarded-For");

    private static final Logger log = LoggerFactory.getLogger(DetectorFilter.class);

    private final SignatureDetector detector;
    private final boolean enabled;
    private final boolean blockMode;

    public DetectorFilter(SignatureDetector detector,
                          @Value("${lab.detector.enabled:false}") boolean enabled,
                          @Value("${lab.detector.mode:log}") String mode) {
        this.detector = detector;
        this.enabled = enabled;
        if (!mode.equals("log") && !mode.equals("block")) {
            throw new IllegalArgumentException("lab.detector.mode must be 'log' or 'block', got: " + mode);
        }
        this.blockMode = mode.equals("block");
        log.info("Signature detector enabled={} mode={} rules={} ({} rules)",
                enabled, mode, detector.ruleSet().version(), detector.ruleSet().rules().size());
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !enabled || "/health".equals(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        List<Detection> hits = detector.inspectAll(collectInputs(request));

        if (hits.isEmpty()) {
            request.setAttribute(ATTR_DECISION, "clean");
            chain.doFilter(request, response);
            return;
        }

        String rules = ruleIds(hits);
        request.setAttribute(ATTR_RULES, rules);
        log.warn("SQLi signature match rules={} locations={} method={} uri={}",
                rules, locations(hits), request.getMethod(), request.getRequestURI());

        if (blockMode) {
            request.setAttribute(ATTR_DECISION, "block");
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setContentType("application/json");
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            // Generic message: do not tell the attacker which rule matched.
            response.getWriter().write("{\"error\":\"Request blocked\"}");
            return;
        }
        request.setAttribute(ATTR_DECISION, "alert");
        chain.doFilter(request, response);
    }

    /** Collects every inspected input as location -> values. */
    static Map<String, List<String>> collectInputs(HttpServletRequest request) {
        Map<String, List<String>> inputs = new LinkedHashMap<>();
        inputs.put("path", List.of(request.getRequestURI()));
        request.getParameterMap().forEach((name, values) -> {
            inputs.put("param-name:" + name, List.of(name));
            inputs.put("param:" + name, List.of(values));
        });
        Cookie[] cookies = request.getCookies();
        if (cookies != null) {
            for (Cookie c : cookies) {
                inputs.put("cookie:" + c.getName(), List.of(c.getName(), c.getValue()));
            }
        }
        for (String header : INSPECTED_HEADERS) {
            List<String> values = Collections.list(request.getHeaders(header));
            if (!values.isEmpty()) {
                inputs.put("header:" + header, values);
            }
        }
        return inputs;
    }

    static String ruleIds(List<Detection> hits) {
        Set<String> ids = new LinkedHashSet<>();
        hits.forEach(h -> ids.add(h.ruleId()));
        return ids.stream().sorted((a, b) -> Integer.compare(num(a), num(b))).collect(Collectors.joining(";"));
    }

    private static String locations(List<Detection> hits) {
        return hits.stream().map(Detection::location).distinct().collect(Collectors.joining(","));
    }

    private static int num(String id) {
        String digits = id.replaceAll("\\D", "");
        return digits.isEmpty() ? Integer.MAX_VALUE : Integer.parseInt(digits);
    }
}
