package lab.sqli.shop.model;

/** All fields are strings on purpose: rows are mapped by column index so that the
 *  vulnerable build behaves like a typical app when extra (UNION) rows come back. */
public record Product(String id, String name, String description, String price, String category) {}
