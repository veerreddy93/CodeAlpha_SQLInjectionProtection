from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
import bcrypt

from encryption import encrypt_data, decrypt_data

app = Flask(__name__)
app.secret_key = "codealpha_secure_project"

DATABASE = "database.db"


# -----------------------------
# Database
# -----------------------------
def init_db():

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""

        CREATE TABLE IF NOT EXISTS users(

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT NOT NULL,

            email TEXT UNIQUE NOT NULL,

            phone TEXT NOT NULL,

            password BLOB NOT NULL

        )

    """)

    conn.commit()
    conn.close()


init_db()


# -----------------------------
# Home
# -----------------------------
@app.route("/")
def home():

    return redirect(url_for("login"))


# -----------------------------
# Register
# -----------------------------
@app.route("/register", methods=["GET", "POST"])
def register():

    message = None

    if request.method == "POST":

        username = request.form["username"]

        email = request.form["email"].lower()

        phone = request.form["phone"]

        password = request.form["password"]

        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE email=?",
            (email,)
        )

        existing = cursor.fetchone()

        if existing:

            message = "Email already exists."

        else:

            encrypted_phone = encrypt_data(phone)

            hashed_password = bcrypt.hashpw(
                password.encode(),
                bcrypt.gensalt()
            )

            cursor.execute("""

                INSERT INTO users(

                    username,

                    email,

                    phone,

                    password

                )

                VALUES(?,?,?,?)

            """,

            (

                username,

                email,

                encrypted_phone,

                hashed_password

            ))

            conn.commit()
            conn.close()

            return redirect(url_for("login"))

        conn.close()

    return render_template(

        "register.html",

        message=message

    )


# -----------------------------
# Login
# -----------------------------
@app.route("/login", methods=["GET", "POST"])
def login():

    message = None

    if request.method == "POST":

        email = request.form["email"].strip().lower()
        password = request.form["password"]

        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT id, username, email, phone, password
            FROM users
            WHERE email = ?
            """,
            (email,)
        )

        user = cursor.fetchone()

        print("\n========== LOGIN DEBUG ==========")
        print("USER FROM DATABASE:", user)

        if user:
            print("Tuple Length:", len(user))
        else:
            print("No user found")

        print("=================================\n")

        conn.close()

        if user is None:
            message = "User not found."

        elif len(user) != 5:
            message = "Database schema mismatch."

        else:

            stored_password = user[4]

            # Convert memoryview to bytes if needed
            if isinstance(stored_password, memoryview):
                stored_password = stored_password.tobytes()

            elif isinstance(stored_password, str):
                stored_password = stored_password.encode("utf-8")

            try:

                if bcrypt.checkpw(
                    password.encode("utf-8"),
                    stored_password
                ):

                    session["id"] = user[0]

                    return redirect(url_for("dashboard"))

                else:

                    message = "Incorrect Password"

            except Exception as e:

                print("Password Verification Error:", e)

                message = "Password verification failed."

    return render_template(
        "login.html",
        message=message
    )


# -----------------------------
# Dashboard
# -----------------------------
@app.route("/dashboard")
def dashboard():

    if "id" not in session:

        return redirect(url_for("login"))

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(

        "SELECT * FROM users WHERE id=?",

        (session["id"],)

    )

    user = cursor.fetchone()

    conn.close()

    decrypted_phone = decrypt_data(user[3])

    return render_template(

        "dashboard.html",

        username=user[1],

        email=user[2],

        encrypted_phone=user[3],

        phone=decrypted_phone

    )


# -----------------------------
# Users
# -----------------------------
@app.route("/users")
def users():

    if "id" not in session:

        return redirect(url_for("login"))

    conn = sqlite3.connect(DATABASE)

    cursor = conn.cursor()

    cursor.execute("SELECT * FROM users")

    rows = cursor.fetchall()

    conn.close()

    data = []

    for row in rows:

        data.append({

            "id": row[0],

            "username": row[1],

            "email": row[2],

            "phone": decrypt_data(row[3])

        })

    return render_template(

        "users.html",

        users=data

    )


# -----------------------------
# Logout
# -----------------------------
@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# -----------------------------
# Run
# -----------------------------
if __name__ == "__main__":
    app.run(debug=True, port=5001)