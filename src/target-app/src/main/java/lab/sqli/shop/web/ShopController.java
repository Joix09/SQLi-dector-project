package lab.sqli.shop.web;

import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import lab.sqli.shop.repository.ShopRepository;

/**
 * Endpoints are identical in both builds. Parameters are taken as raw strings on purpose,
 * so that the repository of each build decides how the value reaches the database.
 */
@RestController
public class ShopController {

    private final ShopRepository repo;
    private final String build;
    private final String detector;
    private final String rules;

    public ShopController(ShopRepository repo,
                          @Value("${lab.build}") String build,
                          @Value("${lab.detector.enabled:false}") boolean detectorEnabled,
                          @Value("${lab.detector.mode:log}") String detectorMode,
                          @Value("${lab.detector.rules:v1}") String rules) {
        this.repo = repo;
        this.build = build;
        this.detector = detectorEnabled ? detectorMode : "off";
        this.rules = detectorEnabled ? rules : "-";
    }

    /** Shows which configuration is running, e.g. {"build":"vulnerable","detector":"log","rules":"v1"}. */
    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "ok", "build", build, "detector", detector, "rules", rules);
    }

    /** POST /login (form fields username, password). 200 on success, 401 otherwise. */
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestParam String username, @RequestParam String password) {
        return repo.login(username, password)
                .<ResponseEntity<?>>map(u -> ResponseEntity.ok(Map.of("success", true, "user", u)))
                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("success", false)));
    }

    /** GET /products?id=  (numeric context)  or  GET /products?sort=  (ORDER BY context). */
    @GetMapping("/products")
    public ResponseEntity<?> products(@RequestParam(required = false) String id,
                                      @RequestParam(required = false) String sort) {
        if (id != null) {
            return ResponseEntity.ok(repo.findById(id));
        }
        return ResponseEntity.ok(repo.listAll(sort == null || sort.isBlank() ? "id" : sort));
    }

    /** GET /search?q=  (string inside LIKE). */
    @GetMapping("/search")
    public ResponseEntity<?> search(@RequestParam String q) {
        return ResponseEntity.ok(repo.search(q));
    }

    /** POST /reviews (form fields productId, author, text). Stores the author for later use. */
    @PostMapping("/reviews")
    public ResponseEntity<?> addReview(@RequestParam String productId, @RequestParam String author,
                                       @RequestParam String text) {
        return ResponseEntity.status(HttpStatus.CREATED).body(repo.addReview(productId, author, text));
    }

    @GetMapping("/reviews")
    public ResponseEntity<?> reviews(@RequestParam String productId) {
        return ResponseEntity.ok(repo.reviewsFor(productId));
    }

    /** GET /reviews/{id}/author-stats  (second-order: reuses the stored author name). */
    @GetMapping("/reviews/{id}/author-stats")
    public ResponseEntity<?> authorStats(@PathVariable String id) {
        return ResponseEntity.ok(repo.authorStats(id));
    }
}
