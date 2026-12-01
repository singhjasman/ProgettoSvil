
from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session, abort, Response, g
)

from database import connect_db

from werkzeug.security import generate_password_hash, check_password_hash

from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

from email.message import EmailMessage

from dotenv import load_dotenv

from pathlib import Path

import os
import smtplib
import pymysql

from datetime import datetime
from decimal import Decimal, InvalidOperation
from functools import wraps


# ==========================================
# CONFIGURAZIONE
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env")

app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY", "solo-per-sviluppo")

# Dimensione massima di una richiesta (foto comprese)
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024


# ==========================================
# INFORMAZIONI AZIENDALI
# ==========================================

COMPANY = {
    "name": os.getenv("COMPANY_NAME", "ReUse"),
    "email": os.getenv("COMPANY_EMAIL", "info@esempio.it"),
    "phone": os.getenv("COMPANY_PHONE", "Numero da inserire"),
    "address": os.getenv("COMPANY_ADDRESS", "Indirizzo da inserire")
}


# ==========================================
# VERIFICA EMAIL - TOKEN
# ==========================================

serializer = URLSafeTimedSerializer(app.secret_key)


def create_verification_token(email):
    return serializer.dumps(
        email,
        salt="email-verification"
    )


def read_verification_token(token):
    return serializer.loads(
        token,
        salt="email-verification",
        max_age=24 * 60 * 60
    )


# ==========================================
# INVIO EMAIL
# ==========================================

def send_verification_email(email, token):

    verification_link = url_for(
        "verify_email",
        token=token,
        _external=True
    )

    message = EmailMessage()

    message["Subject"] = "Conferma la tua email - ReUse"
    message["From"] = os.getenv("MAIL_SENDER", os.getenv("MAIL_USER"))
    message["To"] = email

    message.set_content(
        f"""Ciao!

Per verificare il tuo indirizzo email e attivare il tuo account ReUse,
apri questo link:

{verification_link}

Il link scade tra 24 ore.

Se non hai richiesto la registrazione, ignora questa email.
"""
    )

    mail_host = os.getenv("MAIL_HOST")
    mail_port = int(os.getenv("MAIL_PORT", "587"))
    mail_user = os.getenv("MAIL_USER")
    mail_password = os.getenv("MAIL_PASSWORD")

    if not all([mail_host, mail_user, mail_password]):
        raise RuntimeError(
            "Configurazione email incompleta nel file .env"
        )

    with smtplib.SMTP(mail_host, mail_port) as server:
        server.starttls()
        server.login(mail_user, mail_password)
        server.send_message(message)


# ==========================================
# HOMEPAGE
# ==========================================

@app.route("/")
def home():

    latest_products = []

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT p.id, p.name, p.price, p.category, p.created_at,
                       (p.image IS NOT NULL) AS has_image
                FROM products p
                JOIN users u ON u.id = p.user_id
                WHERE p.status = %s AND u.is_active = 1
                ORDER BY p.id DESC
                LIMIT 4
                """,
                (STATUS_AVAILABLE,)
            )
            latest_products = cursor.fetchall()

    except pymysql.MySQLError:
        app.logger.exception("Errore nel caricamento degli ultimi annunci")

    finally:
        connection.close()

    return render_template(
        "index.html",
        products=latest_products,
        categories=CATEGORIES
    )


# ==========================================
# REGISTRAZIONE
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash("Compila tutti i campi.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("La password deve contenere almeno 8 caratteri.")
            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)

        connection = connect_db()

        try:
            with connection.cursor() as cursor:

                cursor.execute(
                    "SELECT id FROM users WHERE email = %s",
                    (email,)
                )

                if cursor.fetchone():
                    flash("Questa email è già registrata.")
                    return redirect(url_for("register"))

                cursor.execute(
                    """
                    INSERT INTO users
                        (username, email, password, role, is_verified)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (username, email, password_hash, "user", False)
                )

            connection.commit()

        except pymysql.MySQLError:
            connection.rollback()
            app.logger.exception("Errore durante la registrazione")
            flash("Errore durante la registrazione.")
            return redirect(url_for("register"))

        finally:
            connection.close()

        token = create_verification_token(email)

        try:
            send_verification_email(email, token)

        except Exception:
            app.logger.exception("Invio email di verifica non riuscito")

            flash(
                "Account creato, ma l'email non è stata inviata. "
                "Controlla la configurazione email e richiedi un nuovo link."
            )

            return redirect(url_for("resend_verification"))

        flash(
            "Registrazione completata. Controlla la tua email "
            "per verificare l'account."
        )

        return redirect(url_for("login"))

    return render_template("register.html")


# ==========================================
# VERIFICA EMAIL
# ==========================================

@app.route("/verify/<token>")
def verify_email(token):

    try:
        email = read_verification_token(token)

    except SignatureExpired:
        flash("Il link di verifica è scaduto. Richiedi un nuovo link.")
        return redirect(url_for("resend_verification"))

    except BadSignature:
        flash("Il link di verifica non è valido.")
        return redirect(url_for("login"))

    connection = connect_db()

    try:
        with connection.cursor() as cursor:

            cursor.execute(
                """
                UPDATE users
                SET is_verified = TRUE
                WHERE email = %s
                """,
                (email,)
            )

        connection.commit()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore durante la verifica email")
        flash("Non è stato possibile verificare l'email.")
        return redirect(url_for("login"))

    finally:
        connection.close()

    flash("Email verificata. Ora puoi effettuare il login.")
    return redirect(url_for("login"))


# ==========================================
# RICHIESTA NUOVO LINK DI VERIFICA
# ==========================================

@app.route("/resend-verification", methods=["GET", "POST"])
def resend_verification():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()

        if not email:
            flash("Inserisci la tua email.")
            return redirect(url_for("resend_verification"))

        connection = connect_db()

        try:
            with connection.cursor() as cursor:

                cursor.execute(
                    """
                    SELECT email, is_verified
                    FROM users
                    WHERE email = %s
                    """,
                    (email,)
                )

                user = cursor.fetchone()

        except pymysql.MySQLError:
            app.logger.exception("Errore durante la ricerca dell'account")
            flash("Errore durante la richiesta. Riprova.")
            return redirect(url_for("resend_verification"))

        finally:
            connection.close()

        if user and not user["is_verified"]:

            token = create_verification_token(email)

            try:
                send_verification_email(email, token)

            except Exception:
                app.logger.exception("Invio del nuovo link non riuscito")

        flash(
            "Se l'account esiste ed è da verificare, "
            "riceverai un nuovo link."
        )

        return redirect(url_for("login"))

    # ATTENZIONE: il tuo file si chiama verificamail.html
    return render_template("verificamail.html")


# ==========================================
# LOGIN
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        connection = connect_db()

        try:
            with connection.cursor() as cursor:

                cursor.execute(
                    """
                    SELECT id, username, email, password, role,
                           is_verified, is_active
                    FROM users
                    WHERE email = %s
                    """,
                    (email,)
                )

                user = cursor.fetchone()

        except pymysql.MySQLError:
            app.logger.exception("Errore durante il login")
            flash("Errore di connessione al database.")
            return redirect(url_for("login"))

        finally:
            connection.close()

        if user and check_password_hash(user["password"], password):

            if not user["is_active"]:
                flash("Questo account è stato disattivato.")
                return redirect(url_for("login"))

            if not user["is_verified"]:
                flash("Devi verificare la tua email prima di accedere.")
                return redirect(url_for("resend_verification"))

            session.clear()
            session["user_id"] = user["id"]

            flash("Accesso effettuato.")
            return redirect(url_for("dashboard"))

        flash("Email o password non corretti.")
        return redirect(url_for("login"))

    return render_template("login.html")


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        flash("Effettua il login per continuare.")
        return redirect(url_for("login"))

    connection = connect_db()

    try:
        with connection.cursor() as cursor:

            # Recupera i dati dell'utente
            cursor.execute(
                """
                SELECT id, username, email, role, is_verified
                FROM users
                WHERE id = %s
                """,
                (session["user_id"],)
            )

            user = cursor.fetchone()

            if not user:
                session.clear()
                flash("Account non trovato. Effettua nuovamente il login.")
                return redirect(url_for("login"))

            # Recupera gli annunci dell'utente
            cursor.execute(
                """
                SELECT id, name, description, price, category, status, created_at,
                       (image IS NOT NULL) AS has_image
                FROM products
                WHERE user_id = %s
                ORDER BY id DESC
                """,
                (user["id"],)
            )

            products = cursor.fetchall()

    except pymysql.MySQLError:
        app.logger.exception("Errore durante il caricamento della dashboard")
        flash("Non è stato possibile caricare la dashboard.")
        return redirect(url_for("login"))

    finally:
        connection.close()

    return render_template(
        "dashboard.html",
        user=user,
        products=products,
        company=COMPANY
    )


# ==========================================
# LOGOUT
# ==========================================

@app.route("/logout")
def logout():

    session.clear()

    flash("Hai effettuato la disconnessione.")

    return redirect(url_for("home"))


# ==========================================
# PRODOTTI - COSTANTI E FUNZIONI DI SUPPORTO
# ==========================================

CATEGORIES = [
    {"name": "Elettronica", "icon": "📱"},
    {"name": "Abbigliamento", "icon": "👕"},
    {"name": "Casa e arredamento", "icon": "🛋️"},
    {"name": "Sport e hobby", "icon": "⚽"},
]

CATEGORY_NAMES = [c["name"] for c in CATEGORIES]

STATUS_AVAILABLE = "available"
STATUS_SOLD = "sold"

MAX_IMAGE_BYTES = 3 * 1024 * 1024


def sniff_image_mime(data):
    """Riconosce il tipo di immagine dai primi byte del file."""
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def read_uploaded_image(file_storage):
    """Legge la foto caricata. Restituisce (bytes | None, errore)."""
    if file_storage is None or not file_storage.filename:
        return None, None

    data = file_storage.read()

    if not data:
        return None, None

    if len(data) > MAX_IMAGE_BYTES:
        return None, "La foto è troppo grande (massimo 3 MB)."

    if sniff_image_mime(data) is None:
        return None, "Formato foto non valido (usa JPG, PNG, WEBP o GIF)."

    return data, None


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Effettua il login per continuare.")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped_view


def get_product(product_id):
    """Restituisce un prodotto con il nome del venditore, oppure None."""
    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT p.id, p.name, p.description, p.price, p.category,
                       p.status, p.user_id, p.created_at, u.username AS seller, u.is_active AS seller_active,
                       (p.image IS NOT NULL) AS has_image
                FROM products p
                JOIN users u ON u.id = p.user_id
                WHERE p.id = %s
                """,
                (product_id,)
            )
            return cursor.fetchone()

    finally:
        connection.close()


def read_product_form(form):
    """Legge e valida il form annuncio. Restituisce (dati, errore)."""
    name = form.get("name", "").strip()
    description = form.get("description", "").strip()
    category = form.get("category", "").strip()
    price_raw = form.get("price", "").strip().replace(",", ".")

    data = {
        "name": name,
        "description": description,
        "category": category,
        "price": price_raw,
    }

    if not name or not description or not category or not price_raw:
        return data, "Compila tutti i campi."

    if len(name) > 150:
        return data, "Il titolo può contenere al massimo 150 caratteri."

    if category not in CATEGORY_NAMES:
        return data, "Seleziona una categoria valida."

    try:
        price = Decimal(price_raw)
    except InvalidOperation:
        return data, "Inserisci un prezzo valido."

    if price < 0 or price > Decimal("999999.99"):
        return data, "Il prezzo non è valido."

    data["price"] = price.quantize(Decimal("0.01"))

    return data, None


# ==========================================
# ELENCO PRODOTTI (RICERCA + FILTRI)
# ==========================================

@app.route("/products")
def products_list():

    search = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    sort = request.args.get("sort", "recent")

    query = """
        SELECT p.id, p.name, p.description, p.price, p.category, p.created_at,
               u.username AS seller,
               (p.image IS NOT NULL) AS has_image
        FROM products p
        JOIN users u ON u.id = p.user_id
        WHERE p.status = %s AND u.is_active = 1
    """
    params = [STATUS_AVAILABLE]

    if search:
        query += " AND (p.name LIKE %s OR p.description LIKE %s)"
        like = f"%{search}%"
        params.extend([like, like])

    if category in CATEGORY_NAMES:
        query += " AND p.category = %s"
        params.append(category)

    order = {
        "price_asc": "p.price ASC",
        "price_desc": "p.price DESC",
    }.get(sort, "p.id DESC")

    query += f" ORDER BY {order}"

    connection = connect_db()
    products = []

    try:
        with connection.cursor() as cursor:
            cursor.execute(query, params)
            products = cursor.fetchall()

    except pymysql.MySQLError:
        app.logger.exception("Errore nel caricamento dei prodotti")
        flash("Non è stato possibile caricare gli annunci.")

    finally:
        connection.close()

    return render_template(
        "products.html",
        products=products,
        categories=CATEGORIES,
        search=search,
        selected_category=category,
        sort=sort
    )


# ==========================================
# DETTAGLIO PRODOTTO
# ==========================================

@app.route("/products/<int:product_id>")
def product_detail(product_id):

    product = get_product(product_id)

    if not product:
        abort(404)

    is_owner = session.get("user_id") == product["user_id"]

    # Un annuncio venduto resta visibile solo al proprietario
    hidden = (
        product["status"] != STATUS_AVAILABLE
        or not product["seller_active"]
    )

    if hidden and not is_owner and not is_admin():
        abort(404)

    in_cart = False

    if "user_id" in session and not is_owner:
        in_cart = is_in_cart(session["user_id"], product_id)

    return render_template(
        "product_detail.html",
        product=product,
        is_owner=is_owner,
        in_cart=in_cart,
        STATUS_AVAILABLE=STATUS_AVAILABLE
    )


# ==========================================
# PUBBLICA ANNUNCIO
# ==========================================

@app.route("/products/new", methods=["GET", "POST"])
@login_required
def product_new():

    form_data = {"name": "", "description": "", "category": "", "price": ""}

    if request.method == "POST":

        form_data, error = read_product_form(request.form)
        image_data, image_error = read_uploaded_image(
            request.files.get("image")
        )
        error = error or image_error

        if error:
            flash(error)
            return render_template(
                "product_form.html",
                categories=CATEGORIES,
                product=form_data,
                editing=False
            )

        connection = connect_db()

        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO products
                        (user_id, name, description, price,
                         category, image, status)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        session["user_id"],
                        form_data["name"],
                        form_data["description"],
                        form_data["price"],
                        form_data["category"],
                        image_data,
                        STATUS_AVAILABLE,
                    )
                )
                new_id = cursor.lastrowid

            connection.commit()

        except pymysql.MySQLError:
            connection.rollback()
            app.logger.exception("Errore durante la pubblicazione")
            flash("Errore durante la pubblicazione dell'annuncio.")
            return render_template(
                "product_form.html",
                categories=CATEGORIES,
                product=form_data,
                editing=False
            )

        finally:
            connection.close()

        flash("Annuncio pubblicato.")
        return redirect(url_for("product_detail", product_id=new_id))

    return render_template(
        "product_form.html",
        categories=CATEGORIES,
        product=form_data,
        editing=False
    )


# ==========================================
# MODIFICA ANNUNCIO
# ==========================================

@app.route("/products/<int:product_id>/edit", methods=["GET", "POST"])
@login_required
def product_edit(product_id):

    product = get_product(product_id)

    if not product:
        abort(404)

    if product["user_id"] != session["user_id"]:
        abort(403)

    if request.method == "POST":

        form_data, error = read_product_form(request.form)
        form_data["id"] = product_id
        form_data["has_image"] = product["has_image"]
        image_data, image_error = read_uploaded_image(
            request.files.get("image")
        )
        error = error or image_error
        remove_image = request.form.get("remove_image") == "1"

        if error:
            flash(error)
            return render_template(
                "product_form.html",
                categories=CATEGORIES,
                product=form_data,
                editing=True
            )

        connection = connect_db()

        try:
            with connection.cursor() as cursor:
                sql = """
                    UPDATE products
                    SET name = %s, description = %s,
                        price = %s, category = %s
                """
                params = [
                    form_data["name"],
                    form_data["description"],
                    form_data["price"],
                    form_data["category"],
                ]

                if image_data is not None:
                    sql += ", image = %s"
                    params.append(image_data)
                elif remove_image:
                    sql += ", image = NULL"

                sql += " WHERE id = %s AND user_id = %s"
                params.extend([product_id, session["user_id"]])

                cursor.execute(sql, params)

            connection.commit()

        except pymysql.MySQLError:
            connection.rollback()
            app.logger.exception("Errore durante la modifica")
            flash("Errore durante il salvataggio.")
            return render_template(
                "product_form.html",
                categories=CATEGORIES,
                product=form_data,
                editing=True
            )

        finally:
            connection.close()

        flash("Annuncio aggiornato.")
        return redirect(url_for("product_detail", product_id=product_id))

    return render_template(
        "product_form.html",
        categories=CATEGORIES,
        product=product,
        editing=True
    )


# ==========================================
# SEGNA COME VENDUTO / DISPONIBILE
# ==========================================

@app.route("/products/<int:product_id>/toggle-sold", methods=["POST"])
@login_required
def product_toggle_sold(product_id):

    product = get_product(product_id)

    if not product:
        abort(404)

    if product["user_id"] != session["user_id"]:
        abort(403)

    new_status = (
        STATUS_SOLD if product["status"] == STATUS_AVAILABLE
        else STATUS_AVAILABLE
    )

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "UPDATE products SET status = %s WHERE id = %s AND user_id = %s",
                (new_status, product_id, session["user_id"])
            )

        connection.commit()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore nel cambio di stato")
        flash("Non è stato possibile aggiornare lo stato.")
        return redirect(url_for("my_products"))

    finally:
        connection.close()

    flash(
        "Annuncio segnato come venduto."
        if new_status == STATUS_SOLD
        else "Annuncio di nuovo disponibile."
    )

    return redirect(url_for("my_products"))


# ==========================================
# ELIMINA ANNUNCIO
# ==========================================

@app.route("/products/<int:product_id>/delete", methods=["POST"])
@login_required
def product_delete(product_id):

    product = get_product(product_id)

    if not product:
        abort(404)

    if product["user_id"] != session["user_id"]:
        abort(403)

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM products WHERE id = %s AND user_id = %s",
                (product_id, session["user_id"])
            )

        connection.commit()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore durante l'eliminazione")
        flash("Non è stato possibile eliminare l'annuncio.")
        return redirect(url_for("my_products"))

    finally:
        connection.close()

    flash("Annuncio eliminato.")
    return redirect(url_for("my_products"))


# ==========================================
# I MIEI ANNUNCI
# ==========================================

@app.route("/my-products")
@login_required
def my_products():

    connection = connect_db()
    products = []

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, name, description, price, category, status, created_at,
                       (image IS NOT NULL) AS has_image
                FROM products
                WHERE user_id = %s
                ORDER BY id DESC
                """,
                (session["user_id"],)
            )
            products = cursor.fetchall()

    except pymysql.MySQLError:
        app.logger.exception("Errore nel caricamento dei miei annunci")
        flash("Non è stato possibile caricare i tuoi annunci.")

    finally:
        connection.close()

    return render_template(
        "my_products.html",
        products=products,
        STATUS_AVAILABLE=STATUS_AVAILABLE
    )


# ==========================================
# FOTO PRODOTTO
# ==========================================

@app.route("/products/<int:product_id>/image")
def product_image(product_id):

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT image FROM products WHERE id = %s",
                (product_id,)
            )
            row = cursor.fetchone()

    except pymysql.MySQLError:
        app.logger.exception("Errore nel caricamento della foto")
        return Response(status=500)

    finally:
        connection.close()

    if not row or not row["image"]:
        return Response(status=404)

    mime = sniff_image_mime(row["image"]) or "application/octet-stream"

    return Response(
        row["image"],
        mimetype=mime,
        headers={"Cache-Control": "private, max-age=60"}
    )


# ==========================================
# CARRELLO
# ==========================================

@app.before_request
def load_current_user():
    """Carica l'utente loggato in g.user (e lo scollega se disattivato)."""
    g.user = None

    if request.endpoint in ("static", "product_image"):
        return

    if "user_id" not in session:
        return

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, username, email, role, is_verified, is_active
                FROM users
                WHERE id = %s
                """,
                (session["user_id"],)
            )
            user = cursor.fetchone()

    except pymysql.MySQLError:
        app.logger.exception("Errore nel caricamento dell'utente")
        return

    finally:
        connection.close()

    if not user or not user["is_active"]:
        session.clear()
        flash("Il tuo account non è più attivo.")
        return

    g.user = user


@app.context_processor
def inject_globals():
    """Variabili disponibili in tutti i template (navbar)."""
    cart_count = 0
    unread_count = 0

    if g.get("user"):
        connection = connect_db()

        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT COUNT(*) AS n FROM cart_items WHERE user_id = %s",
                    (g.user["id"],)
                )
                cart_count = cursor.fetchone()["n"]

                cursor.execute(
                    """
                    SELECT COUNT(*) AS n FROM messages
                    WHERE recipient_id = %s AND is_read = 0
                    """,
                    (g.user["id"],)
                )
                unread_count = cursor.fetchone()["n"]

        except pymysql.MySQLError:
            app.logger.exception("Errore nei contatori della navbar")

        finally:
            connection.close()

    return {
        "cart_count": cart_count,
        "unread_count": unread_count,
        "current_user": g.get("user"),
        "now": datetime.now(),
    }


def is_in_cart(user_id, product_id):
    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id FROM cart_items
                WHERE user_id = %s AND product_id = %s
                """,
                (user_id, product_id)
            )
            return cursor.fetchone() is not None

    except pymysql.MySQLError:
        app.logger.exception("Errore nel controllo del carrello")
        return False

    finally:
        connection.close()


@app.route("/cart")
@login_required
def cart():

    connection = connect_db()
    items = []

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT p.id, p.name, p.price, p.category, p.status,
                       (p.image IS NOT NULL) AS has_image,
                       u.username AS seller
                FROM cart_items c
                JOIN products p ON p.id = c.product_id
                JOIN users u ON u.id = p.user_id
                WHERE c.user_id = %s
                ORDER BY c.added_at DESC
                """,
                (session["user_id"],)
            )
            items = cursor.fetchall()

    except pymysql.MySQLError:
        app.logger.exception("Errore nel caricamento del carrello")
        flash("Non è stato possibile caricare il carrello.")

    finally:
        connection.close()

    total = sum(
        (i["price"] for i in items if i["status"] == STATUS_AVAILABLE),
        Decimal("0.00")
    )

    return render_template(
        "cart.html",
        items=items,
        total=total,
        STATUS_AVAILABLE=STATUS_AVAILABLE
    )


@app.route("/cart/add/<int:product_id>", methods=["POST"])
@login_required
def cart_add(product_id):

    product = get_product(product_id)

    if (
        not product
        or product["status"] != STATUS_AVAILABLE
        or not product["seller_active"]
    ):
        flash("Questo annuncio non è più disponibile.")
        return redirect(url_for("products_list"))

    if product["user_id"] == session["user_id"]:
        flash("Non puoi acquistare un tuo annuncio.")
        return redirect(url_for("product_detail", product_id=product_id))

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id FROM cart_items
                WHERE user_id = %s AND product_id = %s
                """,
                (session["user_id"], product_id)
            )

            if cursor.fetchone():
                flash("Questo articolo è già nel carrello.")
                return redirect(url_for("cart"))

            cursor.execute(
                "INSERT INTO cart_items (user_id, product_id) VALUES (%s, %s)",
                (session["user_id"], product_id)
            )

        connection.commit()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore nell'aggiunta al carrello")
        flash("Non è stato possibile aggiungere l'articolo.")
        return redirect(url_for("product_detail", product_id=product_id))

    finally:
        connection.close()

    flash("Articolo aggiunto al carrello.")
    return redirect(url_for("cart"))


@app.route("/cart/remove/<int:product_id>", methods=["POST"])
@login_required
def cart_remove(product_id):

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                DELETE FROM cart_items
                WHERE user_id = %s AND product_id = %s
                """,
                (session["user_id"], product_id)
            )

        connection.commit()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore nella rimozione dal carrello")
        flash("Non è stato possibile rimuovere l'articolo.")

    finally:
        connection.close()

    return redirect(url_for("cart"))


# ==========================================
# CHECKOUT E ACQUISTI
# ==========================================

@app.route("/checkout", methods=["POST"])
@login_required
def checkout():

    user_id = session["user_id"]

    connection = connect_db()

    try:
        with connection.cursor() as cursor:

            # Blocca le righe per evitare doppi acquisti dello stesso oggetto
            cursor.execute(
                """
                SELECT p.id, p.name, p.price, p.status, p.user_id
                FROM cart_items c
                JOIN products p ON p.id = c.product_id
                WHERE c.user_id = %s
                FOR UPDATE
                """,
                (user_id,)
            )

            rows = cursor.fetchall()

            valid = [
                r for r in rows
                if r["status"] == STATUS_AVAILABLE and r["user_id"] != user_id
            ]

            if not valid:
                cursor.execute(
                    "DELETE FROM cart_items WHERE user_id = %s",
                    (user_id,)
                )
                connection.commit()
                flash(
                    "Il carrello è vuoto o gli articoli non sono "
                    "più disponibili."
                )
                return redirect(url_for("cart"))

            total = sum((r["price"] for r in valid), Decimal("0.00"))

            cursor.execute(
                "INSERT INTO orders (buyer_id, total) VALUES (%s, %s)",
                (user_id, total)
            )
            order_id = cursor.lastrowid

            cursor.executemany(
                """
                INSERT INTO order_items
                    (order_id, product_id, product_name, unit_price)
                VALUES (%s, %s, %s, %s)
                """,
                [(order_id, r["id"], r["name"], r["price"]) for r in valid]
            )

            ids = [r["id"] for r in valid]
            placeholders = ", ".join(["%s"] * len(ids))

            cursor.execute(
                f"UPDATE products SET status = %s WHERE id IN ({placeholders})",
                [STATUS_SOLD, *ids]
            )

            # Toglie gli articoli venduti dai carrelli di tutti
            cursor.execute(
                f"DELETE FROM cart_items WHERE product_id IN ({placeholders})",
                ids
            )

            cursor.execute(
                "DELETE FROM cart_items WHERE user_id = %s",
                (user_id,)
            )

        connection.commit()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore durante il checkout")
        flash("Errore durante l'acquisto. Riprova.")
        return redirect(url_for("cart"))

    finally:
        connection.close()

    flash("Acquisto completato. Grazie!")
    return redirect(url_for("orders"))


@app.route("/orders")
@login_required
def orders():

    connection = connect_db()
    order_list = []

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, total, status, order_date
                FROM orders
                WHERE buyer_id = %s
                ORDER BY id DESC
                """,
                (session["user_id"],)
            )
            order_list = cursor.fetchall()

            if order_list:
                ids = [o["id"] for o in order_list]
                placeholders = ", ".join(["%s"] * len(ids))

                cursor.execute(
                    f"""
                    SELECT order_id, product_id, product_name, unit_price
                    FROM order_items
                    WHERE order_id IN ({placeholders})
                    """,
                    ids
                )

                grouped = {}
                for item in cursor.fetchall():
                    grouped.setdefault(item["order_id"], []).append(item)

                for order in order_list:
                    order["lines"] = grouped.get(order["id"], [])

    except pymysql.MySQLError:
        app.logger.exception("Errore nel caricamento degli acquisti")
        flash("Non è stato possibile caricare i tuoi acquisti.")

    finally:
        connection.close()

    return render_template("orders.html", orders=order_list)


# ==========================================
# RUOLI: ADMIN
# ==========================================

def is_admin():
    user = g.get("user")
    return bool(user) and user["role"] == "admin"


def admin_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Effettua il login per continuare.")
            return redirect(url_for("login"))
        if not is_admin():
            abort(403)
        return view(*args, **kwargs)
    return wrapped_view


# ==========================================
# MESSAGGI
# ==========================================

@app.route("/messages")
@login_required
def messages_inbox():

    me = session["user_id"]
    rows = []

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT m.product_id, m.sender_id, m.recipient_id, m.body,
                       m.is_read, m.created_at,
                       p.name AS product_name,
                       us.username AS sender_name,
                       ur.username AS recipient_name
                FROM messages m
                JOIN products p ON p.id = m.product_id
                JOIN users us ON us.id = m.sender_id
                JOIN users ur ON ur.id = m.recipient_id
                WHERE m.sender_id = %s OR m.recipient_id = %s
                ORDER BY m.id DESC
                """,
                (me, me)
            )
            rows = cursor.fetchall()

    except pymysql.MySQLError:
        app.logger.exception("Errore nel caricamento dei messaggi")
        flash("Non è stato possibile caricare i messaggi.")

    finally:
        connection.close()

    # Raggruppa per conversazione (annuncio + altra persona).
    # I messaggi sono già dal più recente: il primo trovato è l'ultimo.
    conversations = {}

    for m in rows:
        if m["sender_id"] == me:
            other_id, other_name = m["recipient_id"], m["recipient_name"]
        else:
            other_id, other_name = m["sender_id"], m["sender_name"]

        key = (m["product_id"], other_id)
        conv = conversations.get(key)

        if conv is None:
            conv = {
                "product_id": m["product_id"],
                "product_name": m["product_name"],
                "other_id": other_id,
                "other_name": other_name,
                "last_body": m["body"],
                "last_date": m["created_at"],
                "last_mine": m["sender_id"] == me,
                "unread": 0,
            }
            conversations[key] = conv

        if m["recipient_id"] == me and not m["is_read"]:
            conv["unread"] += 1

    return render_template(
        "messages.html",
        conversations=list(conversations.values())
    )


@app.route("/messages/<int:product_id>/<int:other_id>", methods=["GET", "POST"])
@login_required
def conversation(product_id, other_id):

    me = session["user_id"]

    if other_id == me:
        abort(404)

    product = get_product(product_id)

    if not product:
        abort(404)

    # La conversazione deve coinvolgere il venditore dell'annuncio
    if product["user_id"] not in (me, other_id):
        abort(403)

    connection = connect_db()

    try:
        with connection.cursor() as cursor:

            cursor.execute(
                "SELECT id, username, is_active FROM users WHERE id = %s",
                (other_id,)
            )
            other = cursor.fetchone()

            if not other:
                abort(404)

            if request.method == "POST":

                body = request.form.get("body", "").strip()

                if not body:
                    flash("Scrivi un messaggio.")
                elif len(body) > 2000:
                    flash("Il messaggio può contenere al massimo 2000 caratteri.")
                elif not other["is_active"]:
                    flash("Questo utente non è più attivo.")
                else:
                    cursor.execute(
                        """
                        INSERT INTO messages
                            (sender_id, recipient_id, product_id, body)
                        VALUES (%s, %s, %s, %s)
                        """,
                        (me, other_id, product_id, body)
                    )
                    connection.commit()

                return redirect(
                    url_for(
                        "conversation",
                        product_id=product_id,
                        other_id=other_id
                    )
                )

            # GET: segna come letti i messaggi ricevuti
            cursor.execute(
                """
                UPDATE messages SET is_read = 1
                WHERE product_id = %s AND sender_id = %s
                  AND recipient_id = %s AND is_read = 0
                """,
                (product_id, other_id, me)
            )
            connection.commit()

            cursor.execute(
                """
                SELECT id, sender_id, body, created_at
                FROM messages
                WHERE product_id = %s
                  AND ((sender_id = %s AND recipient_id = %s)
                    OR (sender_id = %s AND recipient_id = %s))
                ORDER BY id ASC
                """,
                (product_id, me, other_id, other_id, me)
            )
            thread = cursor.fetchall()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore nella conversazione")
        flash("Non è stato possibile completare l'operazione.")
        return redirect(url_for("messages_inbox"))

    finally:
        connection.close()

    return render_template(
        "conversation.html",
        product=product,
        other=other,
        thread=thread,
        me=me
    )


# ==========================================
# PROFILO
# ==========================================

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():

    me = session["user_id"]

    if request.method == "POST":

        username = request.form.get("username", "").strip()

        if not username or len(username) > 50:
            flash("Il nome utente deve avere da 1 a 50 caratteri.")
            return redirect(url_for("profile"))

        connection = connect_db()

        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE users SET username = %s WHERE id = %s",
                    (username, me)
                )

            connection.commit()

        except pymysql.MySQLError:
            connection.rollback()
            app.logger.exception("Errore nell'aggiornamento del profilo")
            flash("Non è stato possibile salvare il profilo.")
            return redirect(url_for("profile"))

        finally:
            connection.close()

        flash("Profilo aggiornato.")
        return redirect(url_for("profile"))

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, username, email, role, is_verified
                FROM users WHERE id = %s
                """,
                (me,)
            )
            user = cursor.fetchone()

            cursor.execute(
                """
                SELECT
                  (SELECT COUNT(*) FROM products
                    WHERE user_id = %s AND status = %s) AS active_listings,
                  (SELECT COUNT(*) FROM products
                    WHERE user_id = %s AND status = %s) AS sold_listings,
                  (SELECT COUNT(*) FROM orders
                    WHERE buyer_id = %s) AS purchases
                """,
                (me, STATUS_AVAILABLE, me, STATUS_SOLD, me)
            )
            stats = cursor.fetchone()

    except pymysql.MySQLError:
        app.logger.exception("Errore nel caricamento del profilo")
        flash("Non è stato possibile caricare il profilo.")
        return redirect(url_for("dashboard"))

    finally:
        connection.close()

    if not user:
        session.clear()
        return redirect(url_for("login"))

    return render_template("profile.html", user=user, stats=stats)


# ==========================================
# IMPOSTAZIONI
# ==========================================

def password_matches(user_id, password):
    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT password FROM users WHERE id = %s",
                (user_id,)
            )
            row = cursor.fetchone()

    except pymysql.MySQLError:
        app.logger.exception("Errore nel controllo della password")
        return False

    finally:
        connection.close()

    return bool(row) and check_password_hash(row["password"], password)


@app.route("/settings")
@login_required
def settings():
    return render_template("settings.html")


@app.route("/settings/password", methods=["POST"])
@login_required
def settings_password():

    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")

    if not password_matches(session["user_id"], current):
        flash("La password attuale non è corretta.")
        return redirect(url_for("settings"))

    if len(new) < 8:
        flash("La nuova password deve contenere almeno 8 caratteri.")
        return redirect(url_for("settings"))

    if new != confirm:
        flash("Le due password non coincidono.")
        return redirect(url_for("settings"))

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "UPDATE users SET password = %s WHERE id = %s",
                (generate_password_hash(new), session["user_id"])
            )

        connection.commit()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore nel cambio password")
        flash("Non è stato possibile cambiare la password.")
        return redirect(url_for("settings"))

    finally:
        connection.close()

    flash("Password aggiornata.")
    return redirect(url_for("settings"))


@app.route("/settings/email", methods=["POST"])
@login_required
def settings_email():

    new_email = request.form.get("new_email", "").strip().lower()
    password = request.form.get("password", "")

    if "@" not in new_email or len(new_email) > 150:
        flash("Inserisci un indirizzo email valido.")
        return redirect(url_for("settings"))

    if new_email == g.user["email"]:
        flash("Questa è già la tua email.")
        return redirect(url_for("settings"))

    if not password_matches(session["user_id"], password):
        flash("La password non è corretta.")
        return redirect(url_for("settings"))

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT id FROM users WHERE email = %s",
                (new_email,)
            )

            if cursor.fetchone():
                flash("Questa email è già in uso.")
                return redirect(url_for("settings"))

            # La nuova email va verificata prima di poter accedere
            cursor.execute(
                "UPDATE users SET email = %s, is_verified = 0 WHERE id = %s",
                (new_email, session["user_id"])
            )

        connection.commit()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore nel cambio email")
        flash("Non è stato possibile cambiare l'email.")
        return redirect(url_for("settings"))

    finally:
        connection.close()

    session.clear()

    try:
        send_verification_email(new_email, create_verification_token(new_email))

    except Exception:
        app.logger.exception("Invio email di verifica non riuscito")
        flash(
            "Email aggiornata, ma non è stato possibile inviare il link. "
            "Richiedine uno nuovo."
        )
        return redirect(url_for("resend_verification"))

    flash(
        "Email aggiornata. Controlla la nuova casella di posta e "
        "conferma l'indirizzo prima di accedere."
    )
    return redirect(url_for("login"))


@app.route("/settings/deactivate", methods=["POST"])
@login_required
def settings_deactivate():

    if is_admin():
        flash("Un account admin non può essere disattivato da qui.")
        return redirect(url_for("settings"))

    if not password_matches(
        session["user_id"], request.form.get("password", "")
    ):
        flash("La password non è corretta.")
        return redirect(url_for("settings"))

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "UPDATE users SET is_active = 0 WHERE id = %s",
                (session["user_id"],)
            )
            cursor.execute(
                "DELETE FROM cart_items WHERE user_id = %s",
                (session["user_id"],)
            )

        connection.commit()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore nella disattivazione dell'account")
        flash("Non è stato possibile disattivare l'account.")
        return redirect(url_for("settings"))

    finally:
        connection.close()

    session.clear()
    flash("Il tuo account è stato disattivato.")
    return redirect(url_for("home"))


# ==========================================
# ADMIN
# ==========================================

ORDER_STATUSES = ["confirmed", "shipped", "completed"]


@app.route("/admin")
@admin_required
def admin_index():

    stats = {}

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                  (SELECT COUNT(*) FROM users) AS users,
                  (SELECT COUNT(*) FROM users
                    WHERE is_verified = 1) AS verified_users,
                  (SELECT COUNT(*) FROM users
                    WHERE is_active = 0) AS inactive_users,
                  (SELECT COUNT(*) FROM products
                    WHERE status = %s) AS active_products,
                  (SELECT COUNT(*) FROM products
                    WHERE status = %s) AS sold_products,
                  (SELECT COUNT(*) FROM orders) AS orders_count,
                  (SELECT COALESCE(SUM(total), 0) FROM orders) AS revenue
                """,
                (STATUS_AVAILABLE, STATUS_SOLD)
            )
            stats = cursor.fetchone()

    except pymysql.MySQLError:
        app.logger.exception("Errore nelle statistiche admin")
        flash("Non è stato possibile caricare le statistiche.")

    finally:
        connection.close()

    return render_template("admin_index.html", stats=stats)


@app.route("/admin/users")
@admin_required
def admin_users():

    search = request.args.get("q", "").strip()

    query = """
        SELECT id, username, email, role, is_verified, is_active
        FROM users
    """
    params = []

    if search:
        query += " WHERE username LIKE %s OR email LIKE %s"
        like = f"%{search}%"
        params.extend([like, like])

    query += " ORDER BY id DESC LIMIT 200"

    connection = connect_db()
    users = []

    try:
        with connection.cursor() as cursor:
            cursor.execute(query, params)
            users = cursor.fetchall()

    except pymysql.MySQLError:
        app.logger.exception("Errore nell'elenco utenti")
        flash("Non è stato possibile caricare gli utenti.")

    finally:
        connection.close()

    return render_template("admin_users.html", users=users, search=search)


@app.route("/admin/users/<int:user_id>/<action>", methods=["POST"])
@admin_required
def admin_user_action(user_id, action):

    actions = {
        "toggle-active": (
            "UPDATE users SET is_active = 1 - is_active WHERE id = %s",
            "Stato dell'account aggiornato.",
            False,
        ),
        "toggle-admin": (
            "UPDATE users SET role = IF(role = 'admin', 'user', 'admin') "
            "WHERE id = %s",
            "Ruolo aggiornato.",
            False,
        ),
        "verify": (
            "UPDATE users SET is_verified = 1 WHERE id = %s",
            "Email segnata come verificata.",
            True,
        ),
    }

    if action not in actions:
        abort(404)

    sql, message, allow_self = actions[action]

    if user_id == session["user_id"] and not allow_self:
        flash("Non puoi modificare il tuo stesso account da qui.")
        return redirect(url_for("admin_users"))

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(sql, (user_id,))

        connection.commit()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore nell'azione admin sugli utenti")
        flash("Operazione non riuscita.")
        return redirect(url_for("admin_users"))

    finally:
        connection.close()

    flash(message)
    return redirect(url_for("admin_users"))


@app.route("/admin/products")
@admin_required
def admin_products():

    search = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()

    query = """
        SELECT p.id, p.name, p.price, p.category, p.status,
               u.username AS seller
        FROM products p
        JOIN users u ON u.id = p.user_id
        WHERE 1 = 1
    """
    params = []

    if search:
        query += " AND (p.name LIKE %s OR u.username LIKE %s)"
        like = f"%{search}%"
        params.extend([like, like])

    if status in (STATUS_AVAILABLE, STATUS_SOLD):
        query += " AND p.status = %s"
        params.append(status)

    query += " ORDER BY p.id DESC LIMIT 200"

    connection = connect_db()
    products = []

    try:
        with connection.cursor() as cursor:
            cursor.execute(query, params)
            products = cursor.fetchall()

    except pymysql.MySQLError:
        app.logger.exception("Errore nell'elenco prodotti admin")
        flash("Non è stato possibile caricare gli annunci.")

    finally:
        connection.close()

    return render_template(
        "admin_products.html",
        products=products,
        search=search,
        status=status,
        STATUS_AVAILABLE=STATUS_AVAILABLE
    )


@app.route("/admin/products/<int:product_id>/<action>", methods=["POST"])
@admin_required
def admin_product_action(product_id, action):

    if action == "delete":
        sql = "DELETE FROM products WHERE id = %s"
        params = (product_id,)
        message = "Annuncio eliminato."

    elif action == "toggle-status":
        sql = (
            "UPDATE products SET status = IF(status = %s, %s, %s) "
            "WHERE id = %s"
        )
        params = (STATUS_AVAILABLE, STATUS_SOLD, STATUS_AVAILABLE, product_id)
        message = "Stato dell'annuncio aggiornato."

    else:
        abort(404)

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(sql, params)

        connection.commit()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore nell'azione admin sugli annunci")
        flash("Operazione non riuscita.")
        return redirect(url_for("admin_products"))

    finally:
        connection.close()

    flash(message)
    return redirect(url_for("admin_products"))


@app.route("/admin/orders")
@admin_required
def admin_orders():

    order_list = []

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT o.id, o.total, o.status, o.order_date,
                       u.username AS buyer, u.email AS buyer_email
                FROM orders o
                JOIN users u ON u.id = o.buyer_id
                ORDER BY o.id DESC
                LIMIT 100
                """
            )
            order_list = cursor.fetchall()

            if order_list:
                ids = [o["id"] for o in order_list]
                placeholders = ", ".join(["%s"] * len(ids))

                cursor.execute(
                    f"""
                    SELECT order_id, product_name, unit_price
                    FROM order_items
                    WHERE order_id IN ({placeholders})
                    """,
                    ids
                )

                grouped = {}
                for item in cursor.fetchall():
                    grouped.setdefault(item["order_id"], []).append(item)

                for order in order_list:
                    order["lines"] = grouped.get(order["id"], [])

    except pymysql.MySQLError:
        app.logger.exception("Errore nell'elenco ordini admin")
        flash("Non è stato possibile caricare gli ordini.")

    finally:
        connection.close()

    return render_template(
        "admin_orders.html",
        orders=order_list,
        statuses=ORDER_STATUSES
    )


@app.route("/admin/orders/<int:order_id>/status", methods=["POST"])
@admin_required
def admin_order_status(order_id):

    status = request.form.get("status", "")

    if status not in ORDER_STATUSES:
        abort(404)

    connection = connect_db()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "UPDATE orders SET status = %s WHERE id = %s",
                (status, order_id)
            )

        connection.commit()

    except pymysql.MySQLError:
        connection.rollback()
        app.logger.exception("Errore nell'aggiornamento dell'ordine")
        flash("Operazione non riuscita.")
        return redirect(url_for("admin_orders"))

    finally:
        connection.close()

    flash("Stato dell'ordine aggiornato.")
    return redirect(url_for("admin_orders"))


# ==========================================
# PAGINE DI ERRORE
# ==========================================

@app.errorhandler(403)
def forbidden(error):
    flash("Non hai il permesso di eseguire questa azione.")
    return redirect(url_for("home"))


@app.errorhandler(413)
def too_large(error):
    flash("Il file è troppo grande (massimo 6 MB).")
    return redirect(url_for("product_new"))


@app.errorhandler(404)
def not_found(error):
    flash("Pagina non trovata.")
    return redirect(url_for("home"))


# ==========================================
# AVVIO APPLICAZIONE
# ==========================================

if __name__ == "__main__":
    app.run(debug=True)
