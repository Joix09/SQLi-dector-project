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
import lab.sqli.shop.validation.InputValidator;

/**
 * SECURE build: every value is bound as a parameter (prepared statement), and allow-list
 * validation is used for the parts of a query that cannot be parameterized (ORDER BY).
 * Only active with the Spring profile "secure".
 */
@Repository
@Profile("secure")
public class SecureShopRepository implements ShopRepository {

    private final JdbcTemplate jdbc;

    public SecureShopRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<UserAccount> login(String username, String password) {
        String u = InputValidator.username(username);
        String p = InputValidator.password(password);
        return jdbc.query("SELECT id::text, username, role FROM users WHERE username = ? AND password_hash = md5(?)",
                Mappers.USER, u, p).stream().findFirst();
    }

    @Override
    public List<Product> findById(String id) {
        long pid = InputValidator.id(id);
        return jdbc.query("SELECT " + Mappers.PRODUCT_COLUMNS + " FROM products WHERE id = ?", Mappers.PRODUCT, pid);
    }

    @Override
    public List<Product> search(String query) {
        String pattern = "%" + InputValidator.escapeLike(InputValidator.searchTerm(query)) + "%";
        return jdbc.query("SELECT " + Mappers.PRODUCT_COLUMNS + " FROM products WHERE name ILIKE ? ESCAPE '\\' ORDER BY id",
                Mappers.PRODUCT, pattern);
    }

    @Override
    public List<Product> listAll(String sort) {
        // The ORDER BY fragment comes from a fixed allow-list, never from the user.
        String orderBy = InputValidator.sortClause(sort);
        return jdbc.query("SELECT " + Mappers.PRODUCT_COLUMNS + " FROM products ORDER BY " + orderBy, Mappers.PRODUCT);
    }

    @Override
    public Review addReview(String productId, String author, String text) {
        long pid = InputValidator.id(productId);
        String a = InputValidator.authorName(author);
        String t = InputValidator.reviewText(text);
        return jdbc.query(
                "INSERT INTO reviews (product_id, author, text) VALUES (?, ?, ?) RETURNING " + Mappers.REVIEW_COLUMNS,
                Mappers.REVIEW, pid, a, t).get(0);
    }

    @Override
    public List<Review> reviewsFor(String productId) {
        long pid = InputValidator.id(productId);
        return jdbc.query("SELECT " + Mappers.REVIEW_COLUMNS + " FROM reviews WHERE product_id = ? ORDER BY id",
                Mappers.REVIEW, pid);
    }

    @Override
    public List<AuthorStats> authorStats(String reviewId) {
        long rid = InputValidator.id(reviewId);
        List<String> authors = jdbc.query("SELECT author FROM reviews WHERE id = ?", (rs, n) -> rs.getString(1), rid);
        if (authors.isEmpty()) {
            return List.of();
        }
        // Stored data is treated as untrusted too: bound as a parameter.
        return jdbc.query("SELECT author, COUNT(*)::text, MAX(created_at)::text FROM reviews WHERE author = ? GROUP BY author",
                Mappers.AUTHOR_STATS, authors.get(0));
    }
}
