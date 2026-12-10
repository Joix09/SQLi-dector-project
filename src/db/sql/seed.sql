-- Generated test data only. No real personal data.
INSERT INTO users (username, password_hash, email, role) VALUES
  ('admin',      md5('Adm1n-Lab-2026'), 'admin@lab-shop.test',  'admin'),
  ('alice',      md5('alice123'),       'alice@lab-shop.test',  'customer'),
  ('bob',        md5('bob123'),         'bob@lab-shop.test',    'customer'),
  ('sean.obrien',md5('obrien123'),      'sean@lab-shop.test',   'customer'),
  ('carol',      md5('carol123'),       'carol@lab-shop.test',  'customer');

INSERT INTO products (name, description, price, category) VALUES
  ('Desk lamp',            'LED desk lamp with three brightness levels',        24.99, 'home'),
  ('Floor lamp',           'Tall floor lamp, warm white light',                 59.90, 'home'),
  ('Office chair',         'Ergonomic office chair, select a size at checkout', 149.00, 'furniture'),
  ('Standing desk',        'Electric standing desk, 120 x 60 cm',               329.00, 'furniture'),
  ('Mechanical keyboard',  'Tenkeyless keyboard with brown switches',           89.50, 'electronics'),
  ('Wireless mouse',       'Silent wireless mouse, 1-2 days delivery',          19.99, 'electronics'),
  ('USB-C hub',            '7-in-1 USB-C hub with HDMI and card reader',        34.95, 'electronics'),
  ('Monitor 27"',          '27 inch QHD monitor, union of style and speed',     279.00, 'electronics'),
  ('Notebook A5',          'Dotted notebook, 120 pages',                        6.50, 'stationery'),
  ('Fountain pen',         'Steel nib fountain pen, drop shipping available',   29.00, 'stationery'),
  ('Coffee mug',           'Ceramic mug, 350 ml',                               9.90, 'kitchen'),
  ('French press',         'Glass French press, 1 litre',                       27.40, 'kitchen'),
  ('Water bottle',         'Insulated steel bottle, 750 ml',                    22.00, 'outdoor'),
  ('Hiking backpack',      '30 litre backpack with rain cover',                 74.99, 'outdoor'),
  ('Headphones',           'Over-ear noise cancelling headphones',              199.00, 'electronics'),
  ('Webcam',               '1080p webcam with privacy shutter',                 45.00, 'electronics'),
  ('Plant pot',            'Ceramic plant pot, 20 cm',                          14.50, 'home'),
  ('Wall clock',           'Silent wall clock, 30 cm',                          18.75, 'home'),
  ('Cable organiser',      'Set of 10 reusable cable ties',                     7.99, 'electronics'),
  ('Desk mat',             'Felt desk mat, 90 x 40 cm',                         21.00, 'furniture');

INSERT INTO reviews (product_id, author, text) VALUES
  (1,  'Alice',        'Bright enough for late study sessions.'),
  (1,  'Seán O''Brien', 'Good lamp; the cable could be longer.'),
  (3,  'Bob',          'Comfortable, but select the larger size.'),
  (5,  'Carol',        'Great keyboard -- loud but satisfying.'),
  (15, 'Alice',        'Noise cancelling works well on trains.');

INSERT INTO payment_cards (user_id, card_holder, card_number, expiry) VALUES
  (1, 'Lab Admin',     '4000-0000-0000-0002', '12/29'),
  (2, 'Alice Example', '4000-0000-0000-0010', '06/28'),
  (3, 'Bob Example',   '5555-0000-0000-0004', '01/30');
