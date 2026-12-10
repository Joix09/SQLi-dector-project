package lab.sqli.shop.repository;

import java.util.List;
import java.util.Optional;

import lab.sqli.shop.model.AuthorStats;
import lab.sqli.shop.model.Product;
import lab.sqli.shop.model.Review;
import lab.sqli.shop.model.UserAccount;

/**
 * Data access for the shop. There are exactly two implementations, one per build:
 * {@link VulnerableShopRepository} and {@link SecureShopRepository}. The controller and
 * the data are identical, so the query construction is the only difference between builds.
 *
 * Injection contexts (see Table 4 of the paper):
 *   login        - string context, two parameters
 *   findById     - numeric context
 *   search       - string inside LIKE
 *   listAll      - ORDER BY identifier
 *   authorStats  - second-order (stored author name reused in a later query)
 */
public interface ShopRepository {

    Optional<UserAccount> login(String username, String password);

    List<Product> findById(String id);

    List<Product> search(String query);

    List<Product> listAll(String sort);

    Review addReview(String productId, String author, String text);

    List<Review> reviewsFor(String productId);

    List<AuthorStats> authorStats(String reviewId);
}
