"""Load the Olist e-commerce dataset into a new, empty Postgres or Supabase database.

    uv run python olist/load.py            downloads the dataset from Kaggle
    uv run python olist/load.py my.zip     uses a copy you downloaded yourself

If it stops partway, run it again: finished tables are kept and skipped.
"""

import csv
import io
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

import psycopg
from psycopg import sql

from safe_mcp.db import ask_admin

URL = "https://www.kaggle.com/api/v1/datasets/download/olistbr/brazilian-ecommerce"
PAGE = "https://www.kaggle.com/datasets/olistbr/brazilian-ecommerce"
ATTEMPTS = 5
FILES = {  # in an order that satisfies the links between tables
    "customers": "olist_customers_dataset.csv",
    "sellers": "olist_sellers_dataset.csv",
    "category_names": "product_category_name_translation.csv",
    "products": "olist_products_dataset.csv",
    "orders": "olist_orders_dataset.csv",
    "order_items": "olist_order_items_dataset.csv",
    "order_payments": "olist_order_payments_dataset.csv",
    "order_reviews": "olist_order_reviews_dataset.csv",
}


CACHE = Path(__file__).parent / "olist.zip"


def progress(label: str, done: int, total: int):
    if sys.stdout.isatty():
        print(f"\r  {label}: {min(100, 100 * done // max(total, 1))}%  ", end="", flush=True)


def download() -> Path:
    """Download once and keep the file, so running this again does not download it again."""
    if CACHE.exists():
        return CACHE
    print("Downloading the dataset from Kaggle (about 45 MB)...")
    part = CACHE.with_suffix(".part")
    try:
        urllib.request.urlretrieve(URL, part, lambda n, size, total: progress("download", n * size, total))
    except OSError as e:
        raise SystemExit(f"\nCould not download it ({e}).\nDownload it in your browser from {PAGE}\n"
                         "and run this again with the path to the zip file.")
    print()
    return part.replace(CACHE)


def prepare(conn):
    """Create the tables, or accept the ones an earlier run of this script created."""
    existing = {t for t, in conn.execute("select tablename from pg_tables where schemaname = 'public'")}
    if not existing:
        conn.execute((Path(__file__).parent / "schema.sql").read_text())
    elif existing != set(FILES):
        raise SystemExit("Stopped, nothing was changed: this database already has other tables ("
                         + ", ".join(sorted(existing - set(FILES))[:5]) + "). Use a new, empty project.")


def load_table(conn, archive: zipfile.ZipFile, table: str):
    """Load one table in one transaction, so it is either complete or empty."""
    if conn.execute(sql.SQL("select exists (select from {})").format(sql.Identifier(table))).fetchone()[0]:
        print(f"  {table}: already loaded")
        return
    conn.execute("set local statement_timeout = 0")
    info = archive.getinfo(FILES[table])
    with archive.open(info) as raw:
        header = raw.readline().decode("utf-8-sig")
        # The dataset misspells "length" in two column names.
        columns = [c.strip().replace("lenght", "length") for c in next(csv.reader(io.StringIO(header)))]
        names = sql.SQL(", ").join(map(sql.Identifier, columns))
        copy = sql.SQL("copy {} ({}) from stdin with (format csv, force_null ({}))").format(
            sql.Identifier(table), names, names)
        with conn.cursor() as cur:
            with cur.copy(copy) as out:
                while chunk := raw.read(1 << 16):
                    out.write(chunk)
                    progress(table, raw.tell(), info.file_size)
            rows = cur.rowcount
    conn.commit()
    print(f"\r  {table}: {rows:,} rows")


def load(url: str, archive: zipfile.ZipFile):
    with psycopg.connect(url, prepare_threshold=None, connect_timeout=15) as conn:
        prepare(conn)
        conn.commit()
        for table in FILES:
            load_table(conn, archive, table)
        conn.execute("analyze " + ", ".join(FILES))
        size = conn.execute("select pg_size_pretty(pg_database_size(current_database()))").fetchone()[0]
    print(f"Done. The database is now {size}.")


def main():
    url = ask_admin()
    psycopg.connect(url, connect_timeout=15).close()  # a wrong password should fail before the download
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else download()
    print("Uploading. This can take 20 minutes or more on a slow connection. Keep this window open.")
    with zipfile.ZipFile(path) as archive:
        for attempt in range(1, ATTEMPTS + 1):
            try:
                return load(url, archive)
            except psycopg.OperationalError:
                if attempt == ATTEMPTS:
                    raise
                print("\n  Connection lost. Finished tables are safe. Trying again...")
                time.sleep(5)


if __name__ == "__main__":
    try:
        main()
    except psycopg.OperationalError as e:
        raise SystemExit(f"Could not connect to the database: {e}\nRun this again to continue where it stopped.")
    except KeyboardInterrupt:
        raise SystemExit("\nStopped. Finished tables are saved. Run this again to continue.")
