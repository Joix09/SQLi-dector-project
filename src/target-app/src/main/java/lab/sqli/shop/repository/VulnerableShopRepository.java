package lab.sqli.shop.repository;

import java.util.List;
import java.util.Optional;

import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import lab.sqli.shop.model.AuthorStats;
import lab.sqli.shop.model.Product;
import lab.sqli.shop.model.Review;
import lab.sqli.shop.model.UserAccount;

/**
 * DELIBERATELY VULNERABLE build. User input is concatenated into SQL strings
 * (dynamic SQL statements), exactly the anti-pattern described in Section 1.2 of the paper.
 * Only active with the Spring profile "vulnerable". LAB USE ONLY.
 */
@Repository
@Profile("vulnerable")
public class VulnerableShopRepository implements ShopRepository {

    private final JdbcTemplate jdbc;

    public VulnerableShopRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<UserAccount> login(String username, String password) {
        // String context, two injectable parameters (tautology / comment payloads).
        String sql = "SELECT id::text, username, role FROM users WHERE username = '" + username
                + "' AND password_hash = md5('" + password + "')";
        return jdbc.query(sql, Mappers.USER).stream().findFirst();
    }

    @Override
    public List<Product> findById(String id) {
        // Numeric context: no quotes around the value.
        String sql = "SELECT " + Mappers.PRODUCT_COLUMNS + " FROM products WHERE id = " + id;
        return jdbc.query(sql, Mappers.PRODUCT);
    }

    @Override
    public List<Product> search(String query) {
        // String context inside a LIKE pattern.
        String sql = "SELECT " + Mappers.PRODUCT_COLUMNS
                + " FROM products WHERE name ILIKE '%" + query + "%' ORDER BY id";
        return jdbc.query(sql, Mappers.PRODUCT);
    }

    @Override
    public List<Product> listAll(String sort) {
        // ORDER BY context: identifiers cannot be bound as parameters, so developers often concatenate.
        String sql = "SELECT " + Mappers.PRODUCT_COLUMNS + " FROM products ORDER BY " + sort;
        return jdbc.query(sql, Mappers.PRODUCT);
    }

    @Override
    public Review addReview(String productId, String author, String text) {
        // The INSERT itself is parameterized (the developer thought this was enough),
        // so a malicious author name is stored intact -> second-order injection later.
        long pid = Long.parseLong(productId.trim());
        return jdbc.query(
                "INSERT INTO reviews (product_id, author, text) VALUES (?, ?, ?) RETURNING " + Mappers.REVIEW_COLUMNS,
                Mappers.REVIEW, pid, author, text).get(0);
    }

    @Override
    public List<Review> reviewsFor(String productId) {
        long pid = Long.parseLong(productId.trim());
        return jdbc.query("SELECT " + Mappers.REVIEW_COLUMNS + " FROM reviews WHERE product_id = ? ORDER BY id",
                Mappers.REVIEW, pid);
    }

    @Override
    public List<AuthorStats> authorStats(String reviewId) {
        long rid = Long.parseLong(reviewId.trim());
        List<String> authors = jdbc.query("SELECT author FROM reviews WHERE id = ?", (rs, n) -> rs.getString(1), rid);
        if (authors.isEmpty()) {
            return List.of();
        }
        // Second-order: the stored value is trusted and concatenated into a new query.
        String sql = "SELECT author, COUNT(*)::text, MAX(created_at)::text FROM reviews WHERE author = '"
                + authors.get(0) + "' GROUP BY author";
        return jdbc.query(sql, Mappers.AUTHOR_STATS);
    }
}
