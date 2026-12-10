-- Schema of the lab shop. Applied identically to shop_vuln and shop_secure.
CREATE TABLE users (
    id            SERIAL PRIMARY KEY,
    username      VARCHAR(50)  NOT NULL UNIQUE,
    password_hash CHAR(32)     NOT NULL,          -- md5, LAB ONLY (keeps the login query simple)
    email         VARCHAR(120) NOT NULL,
    role          VARCHAR(20)  NOT NULL DEFAULT 'customer'
);

CREATE TABLE products (
    id          SERIAL PRIMARY KEY,
    name        VARCHAR(100)  NOT NULL,
    description VARCHAR(500)  NOT NULL,
    price       NUMERIC(10,2) NOT NULL,
    category    VARCHAR(50)   NOT NULL
);

CREATE TABLE reviews (
    id         SERIAL PRIMARY KEY,
    product_id INTEGER       NOT NULL REFERENCES products(id),
    author     VARCHAR(200)  NOT NULL,             -- wide on purpose: stores second-order payloads intact
    text       VARCHAR(1000) NOT NULL,
    created_at TIMESTAMPTZ   NOT NULL DEFAULT now()
);

-- "Secret" table that should never be readable through the shop: a target for data-extraction tests.
CREATE TABLE payment_cards (
    id          SERIAL PRIMARY KEY,
    user_id     INTEGER     NOT NULL REFERENCES users(id),
    card_holder VARCHAR(100) NOT NULL,
    card_number VARCHAR(19)  NOT NULL,             -- fake test numbers only
    expiry      CHAR(5)      NOT NULL
);
