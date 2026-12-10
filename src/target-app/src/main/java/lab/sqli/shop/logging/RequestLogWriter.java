package lab.sqli.shop.logging;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;


import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import jakarta.annotation.PreDestroy;

/** Appends one CSV line per request to the request log (one file per build). */
@Component
public final class RequestLogWriter {

    static final List<String> HEADER = List.of(
            "timestamp_utc", "request_id", "build", "detector", "client_ip", "method", "path", "params",
            "status", "duration_ms", "detector_decision", "detector_rules", "lab_label", "user_agent");

    private final BufferedWriter out;

    public RequestLogWriter(@Value("${lab.request-log}") String file) {
        try {
            Path path = Path.of(file);
            if (path.getParent() != null) {
                Files.createDirectories(path.getParent());
            }
            rotateIfHeaderChanged(path);
            boolean isNew = !Files.exists(path) || Files.size(path) == 0;
            out = Files.newBufferedWriter(path, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            if (isNew) {
                write(HEADER);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot open request log " + file, e);
        }
    }

    public synchronized void write(List<String> fields) {
        try {
            StringBuilder line = new StringBuilder();
            for (int i = 0; i < fields.size(); i++) {
                if (i > 0) {
                    line.append(',');
                }
                line.append(csv(fields.get(i)));
            }
            out.write(line.toString());
            out.newLine();
            out.flush();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** If an old log has a different header (older lab version), move it aside instead of mixing formats. */
    private static void rotateIfHeaderChanged(Path path) throws IOException {
        if (!Files.exists(path) || Files.size(path) == 0) {
            return;
        }
        String first;
        try (var reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            first = reader.readLine();
        }
        if (!String.join(",", HEADER).equals(first)) {
            Path old = path.resolveSibling(path.getFileName() + ".old-" + System.currentTimeMillis());
            Files.move(path, old);
        }
    }

    static String csv(String value) {
        if (value == null) {
            return "";
        }
        String v = value.replace("\r", "\\r").replace("\n", "\\n");
        if (v.contains(",") || v.contains("\"")) {
            return "\"" + v.replace("\"", "\"\"") + "\"";
        }
        return v;
    }

    @PreDestroy
    public synchronized void close() throws IOException {
        out.close();
    }
}
