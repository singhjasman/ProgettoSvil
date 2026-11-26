
from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session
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


# ==========================================
# CONFIGURAZIONE
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env")

app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY", "solo-per-sviluppo")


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
    return render_template("index.html")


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
                    SELECT id, username, email, password, role, is_verified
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
                SELECT id, name, description, price, category, status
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
# AVVIO APPLICAZIONE
# ==========================================

if __name__ == "__main__":
    app.run(debug=True)
