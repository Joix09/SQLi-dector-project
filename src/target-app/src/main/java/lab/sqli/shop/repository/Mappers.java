package lab.sqli.shop.repository;

import org.springframework.jdbc.core.RowMapper;

import lab.sqli.shop.model.AuthorStats;
import lab.sqli.shop.model.Product;
import lab.sqli.shop.model.Review;
import lab.sqli.shop.model.UserAccount;

/** Row mappers shared by both builds. Columns are read by index, as strings. */
final class Mappers {

    private Mappers() {}

    static final RowMapper<Product> PRODUCT = (rs, n) -> new Product(
            rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5));

    static final RowMapper<UserAccount> USER = (rs, n) -> new UserAccount(
            rs.getString(1), rs.getString(2), rs.getString(3));

    static final RowMapper<Review> REVIEW = (rs, n) -> new Review(
            rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5));

    static final RowMapper<AuthorStats> AUTHOR_STATS = (rs, n) -> new AuthorStats(
            rs.getString(1), rs.getString(2), rs.getString(3));

    static final String PRODUCT_COLUMNS = "id::text, name, description, price::text, category";
    static final String REVIEW_COLUMNS = "id::text, product_id::text, author, text, created_at::text";
}
