package lab.sqli.shop.model;

public record Review(String id, String productId, String author, String text, String createdAt) {}
