package lab.sqli.shop;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Target web shop for the SQL injection lab.
 *
 * The same code base runs as two builds, selected with the Spring profile:
 *   vulnerable - queries are built by string concatenation (deliberately insecure)
 *   secure     - the same queries use parameters and allow-list input validation
 *
 * LAB USE ONLY. Never deploy the vulnerable build outside the isolated Docker network.
 */
@SpringBootApplication
public class ShopApplication {
    public static void main(String[] args) {
        SpringApplication.run(ShopApplication.class, args);
    }
}
