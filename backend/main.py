from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field


BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
FRONTEND_DIR = ROOT_DIR / "frontend"
DATA_DIR = Path(tempfile.gettempdir()) / "zepto_clone"
DATA_DIR.mkdir(exist_ok=True)
DB_PATH = DATA_DIR / "zepto.db"

app = FastAPI(title="Zepto Clone", version="1.0.0")


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def now_iso() -> str:
    return datetime.utcnow().isoformat(timespec="seconds") + "Z"


def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        120_000,
    ).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    candidate = hash_password(password, salt)
    return hmac.compare_digest(candidate, stored)


def row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return dict(row)


def seed_database() -> None:
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS categories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                slug TEXT NOT NULL UNIQUE
            );

            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                price REAL NOT NULL,
                image_url TEXT NOT NULL,
                category_id INTEGER NOT NULL,
                in_stock INTEGER NOT NULL DEFAULT 1,
                rating REAL NOT NULL DEFAULT 4.5,
                badge TEXT,
                FOREIGN KEY (category_id) REFERENCES categories(id)
            );

            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                customer_name TEXT NOT NULL,
                phone TEXT NOT NULL,
                address TEXT NOT NULL,
                total REAL NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS order_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id INTEGER NOT NULL,
                product_id INTEGER NOT NULL,
                quantity INTEGER NOT NULL,
                price REAL NOT NULL,
                FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE,
                FOREIGN KEY (product_id) REFERENCES products(id)
            );
            """
        )

        cur = conn.execute("SELECT COUNT(*) AS count FROM categories")
        if cur.fetchone()["count"] == 0:
            categories = [
                ("Fruits & Veg", "fruits-veg"),
                ("Dairy & Eggs", "dairy-eggs"),
                ("Snacks", "snacks"),
                ("Beverages", "beverages"),
                ("Household", "household"),
            ]
            conn.executemany(
                "INSERT INTO categories (name, slug) VALUES (?, ?)",
                categories,
            )

        cur = conn.execute("SELECT COUNT(*) AS count FROM products")
        if cur.fetchone()["count"] == 0:
            category_ids = {
                row["slug"]: row["id"]
                for row in conn.execute("SELECT id, slug FROM categories")
            }
            products = [
                (
                    "Banana Bunch",
                    "Fresh bananas picked for smoothies and snacks.",
                    49.0,
                    "https://images.unsplash.com/photo-1571771894821-ce9b6c11b08e?auto=format&fit=crop&w=800&q=80",
                    category_ids["fruits-veg"],
                    1,
                    4.7,
                    "Fresh",
                ),
                (
                    "Green Apples",
                    "Crisp and juicy apples, perfect for lunchboxes.",
                    89.0,
                    "https://images.unsplash.com/photo-1567306226416-28f0efdc88ce?auto=format&fit=crop&w=800&q=80",
                    category_ids["fruits-veg"],
                    1,
                    4.6,
                    "Top Pick",
                ),
                (
                    "Organic Milk",
                    "Daily fresh milk with a smooth, rich taste.",
                    62.0,
                    "https://images.unsplash.com/photo-1563636619-e9143da7973b?auto=format&fit=crop&w=800&q=80",
                    category_ids["dairy-eggs"],
                    1,
                    4.8,
                    "Popular",
                ),
                (
                    "Farm Eggs",
                    "A dozen free-range eggs for breakfast and baking.",
                    96.0,
                    "https://images.unsplash.com/photo-1518569656558-1f25e69d2f41?auto=format&fit=crop&w=800&q=80",
                    category_ids["dairy-eggs"],
                    1,
                    4.5,
                    "Value",
                ),
                (
                    "Masala Chips",
                    "Crispy spicy chips for an instant snack break.",
                    35.0,
                    "https://images.unsplash.com/photo-1566478989037-eec170784d0b?auto=format&fit=crop&w=800&q=80",
                    category_ids["snacks"],
                    1,
                    4.4,
                    "Hot",
                ),
                (
                    "Cold Coffee",
                    "Iced coffee with a creamy finish.",
                    79.0,
                    "https://images.unsplash.com/photo-1511920170033-f8396924c348?auto=format&fit=crop&w=800&q=80",
                    category_ids["beverages"],
                    1,
                    4.7,
                    "Cool",
                ),
                (
                    "Dishwash Liquid",
                    "Tough on grease, gentle on hands.",
                    109.0,
                    "https://images.unsplash.com/photo-1583947215259-38e31be8751f?auto=format&fit=crop&w=800&q=80",
                    category_ids["household"],
                    1,
                    4.3,
                    "Household",
                ),
            ]
            conn.executemany(
                """
                INSERT INTO products
                (name, description, price, image_url, category_id, in_stock, rating, badge)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                products,
            )

        cur = conn.execute("SELECT COUNT(*) AS count FROM users")
        if cur.fetchone()["count"] == 0:
            conn.execute(
                """
                INSERT INTO users (name, email, password_hash, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    "Test User",
                    "test@zepto.com",
                    hash_password("test123"),
                    now_iso(),
                ),
            )


@app.on_event("startup")
def on_startup() -> None:
    seed_database()


class AuthPayload(BaseModel):
    name: Optional[str] = None
    email: EmailStr
    password: str = Field(min_length=4)


class OrderItem(BaseModel):
    product_id: int
    quantity: int = Field(ge=1)


class OrderPayload(BaseModel):
    user_id: Optional[int] = None
    customer_name: str = Field(min_length=2)
    phone: str = Field(min_length=6)
    address: str = Field(min_length=6)
    items: list[OrderItem]


@app.get("/")
def home() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")


app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/categories")
def get_categories() -> list[dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute("SELECT id, name, slug FROM categories ORDER BY name").fetchall()
    return [row_to_dict(row) for row in rows]


@app.get("/api/products")
def get_products(category: Optional[str] = None, q: Optional[str] = None) -> list[dict[str, Any]]:
    sql = """
        SELECT
            p.id, p.name, p.description, p.price, p.image_url,
            p.in_stock, p.rating, p.badge,
            c.name AS category_name, c.slug AS category_slug
        FROM products p
        JOIN categories c ON c.id = p.category_id
        WHERE 1 = 1
    """
    params: list[Any] = []
    if category:
        sql += " AND c.slug = ?"
        params.append(category)
    if q:
        sql += " AND (p.name LIKE ? OR p.description LIKE ?)"
        params.extend([f"%{q}%", f"%{q}%"])
    sql += " ORDER BY p.name"

    with get_connection() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [row_to_dict(row) for row in rows]


@app.get("/api/products/{product_id}")
def get_product(product_id: int) -> dict[str, Any]:
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT
                p.id, p.name, p.description, p.price, p.image_url,
                p.in_stock, p.rating, p.badge,
                c.name AS category_name, c.slug AS category_slug
            FROM products p
            JOIN categories c ON c.id = p.category_id
            WHERE p.id = ?
            """,
            (product_id,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Product not found")
    return row_to_dict(row)


@app.post("/api/auth/register")
def register(payload: AuthPayload) -> dict[str, Any]:
    name = payload.name or payload.email.split("@", 1)[0].replace(".", " ").title()
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE email = ?",
            (payload.email.lower(),),
        ).fetchone()
        if existing:
            raise HTTPException(status_code=400, detail="Email already registered")
        cursor = conn.execute(
            """
            INSERT INTO users (name, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (name, payload.email.lower(), hash_password(payload.password), now_iso()),
        )
        user_id = cursor.lastrowid
    return {"id": user_id, "name": name, "email": payload.email.lower()}


@app.post("/api/auth/login")
def login(payload: AuthPayload) -> dict[str, Any]:
    with get_connection() as conn:
        user = conn.execute(
            "SELECT id, name, email, password_hash FROM users WHERE email = ?",
            (payload.email.lower(),),
        ).fetchone()
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"id": user["id"], "name": user["name"], "email": user["email"]}


@app.post("/api/orders")
def create_order(payload: OrderPayload) -> dict[str, Any]:
    if not payload.items:
        raise HTTPException(status_code=400, detail="Cart is empty")

    product_ids = [item.product_id for item in payload.items]
    with get_connection() as conn:
        placeholders = ",".join(["?"] * len(product_ids))
        products = conn.execute(
            f"SELECT id, price, in_stock FROM products WHERE id IN ({placeholders})",
            product_ids,
        ).fetchall()
        products_by_id = {row["id"]: row for row in products}

        total = 0.0
        normalized_items: list[tuple[int, int, float]] = []
        for item in payload.items:
            product = products_by_id.get(item.product_id)
            if not product:
                raise HTTPException(status_code=404, detail=f"Product {item.product_id} not found")
            if not product["in_stock"]:
                raise HTTPException(status_code=400, detail=f"Product {item.product_id} is out of stock")
            line_total = float(product["price"]) * item.quantity
            total += line_total
            normalized_items.append((item.product_id, item.quantity, float(product["price"])))

        cursor = conn.execute(
            """
            INSERT INTO orders (user_id, customer_name, phone, address, total, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                payload.user_id,
                payload.customer_name,
                payload.phone,
                payload.address,
                round(total, 2),
                now_iso(),
            ),
        )
        order_id = cursor.lastrowid
        conn.executemany(
            """
            INSERT INTO order_items (order_id, product_id, quantity, price)
            VALUES (?, ?, ?, ?)
            """,
            [(order_id, product_id, quantity, price) for product_id, quantity, price in normalized_items],
        )

    return {"order_id": order_id, "total": round(total, 2), "message": "Order placed successfully"}


@app.get("/api/orders/{order_id}")
def get_order(order_id: int) -> dict[str, Any]:
    with get_connection() as conn:
        order = conn.execute(
            """
            SELECT id, user_id, customer_name, phone, address, total, created_at
            FROM orders
            WHERE id = ?
            """,
            (order_id,),
        ).fetchone()
        if not order:
            raise HTTPException(status_code=404, detail="Order not found")
        items = conn.execute(
            """
            SELECT oi.product_id, oi.quantity, oi.price, p.name
            FROM order_items oi
            JOIN products p ON p.id = oi.product_id
            WHERE oi.order_id = ?
            ORDER BY oi.id
            """,
            (order_id,),
        ).fetchall()
    return {
        **row_to_dict(order),
        "items": [row_to_dict(row) for row in items],
    }
