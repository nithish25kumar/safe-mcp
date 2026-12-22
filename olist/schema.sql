-- Tables for the Olist dataset. Its ninth file, geolocation (about a million rows of coordinates), is left out.
create table customers (
  customer_id text primary key,
  customer_unique_id text not null,
  customer_zip_code_prefix text,
  customer_city text,
  customer_state text
);
create table sellers (
  seller_id text primary key,
  seller_zip_code_prefix text,
  seller_city text,
  seller_state text
);
create table category_names (
  product_category_name text primary key,
  product_category_name_english text not null
);
create table products (
  product_id text primary key,
  product_category_name text,
  product_name_length int,
  product_description_length int,
  product_photos_qty int,
  product_weight_g int,
  product_length_cm int,
  product_height_cm int,
  product_width_cm int
);
create table orders (
  order_id text primary key,
  customer_id text not null references customers,
  order_status text not null check (order_status in
    ('created', 'approved', 'processing', 'invoiced', 'shipped', 'delivered', 'canceled', 'unavailable')),
  order_purchase_timestamp timestamp not null,
  order_approved_at timestamp,
  order_delivered_carrier_date timestamp,
  order_delivered_customer_date timestamp,
  order_estimated_delivery_date timestamp
);
create table order_items (
  order_id text references orders,
  order_item_id int,
  product_id text not null references products,
  seller_id text not null references sellers,
  shipping_limit_date timestamp,
  price numeric(10, 2) not null,
  freight_value numeric(10, 2) not null,
  primary key (order_id, order_item_id)
);
create table order_payments (
  order_id text references orders,
  payment_sequential int,
  payment_type text not null,
  payment_installments int,
  payment_value numeric(10, 2) not null,
  primary key (order_id, payment_sequential)
);
create table order_reviews (
  review_id text,
  order_id text references orders,
  review_score int not null check (review_score between 1 and 5),
  review_comment_title text,
  review_comment_message text,
  review_creation_date timestamp,
  review_answer_timestamp timestamp,
  primary key (review_id, order_id)  -- the same review_id can cover several orders
);
create index on orders (customer_id);
create index on order_items (product_id);
create index on order_reviews (order_id);

-- Supabase can publish tables in "public" through its web API. This keeps that API out; safe-mcp still gets in.
alter table customers enable row level security;
alter table sellers enable row level security;
alter table category_names enable row level security;
alter table products enable row level security;
alter table orders enable row level security;
alter table order_items enable row level security;
alter table order_payments enable row level security;
alter table order_reviews enable row level security;
