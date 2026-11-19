from flask import Flask, request, render_template_string
import sqlite3
import subprocess
import os
import urllib.request

# A deliberately vulnerable practice target, same idea as DVWA or Juice Shop.
# Local only - do not run this anywhere public.

app = Flask(__name__)


def init_db():
    if os.path.exists("sandbox.db"):
        os.remove("sandbox.db")
    conn = sqlite3.connect("sandbox.db")
    c = conn.cursor()
    c.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT)")
    c.execute("INSERT INTO users VALUES (1, 'admin', 'secret123')")
    c.execute("INSERT INTO users VALUES (2, 'alice', 'alicepw')")
    conn.commit()
    conn.close()


@app.route("/login", methods=["GET", "POST"])
def login():
    result = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        conn = sqlite3.connect("sandbox.db")
        c = conn.cursor()
        try:
            c.execute(query)
            user = c.fetchone()
            result = f"LOGIN SUCCESS - welcome {user[1]}" if user else "LOGIN FAILED"
        except Exception as e:
            result = f"SQL ERROR: {e}"
        conn.close()
    return render_template_string("""
        <h2>Login</h2>
        <form method="POST">
            Username: <input name="username"><br>
            Password: <input name="password"><br>
            <button>Login</button>
        </form>
        <p>{{ result }}</p>
    """, result=result)


@app.route("/search")
def search():
    query = request.args.get("q", "")
    return render_template_string("""
        <h2>Search</h2>
        <form><input name="q"><button>Search</button></form>
        <p>You searched for: """ + query + """</p>
    """)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    try:
        output = subprocess.check_output(f"echo Pinging {host}", shell=True, text=True)
    except Exception as e:
        output = str(e)
    return f"<h2>Ping</h2><pre>{output}</pre>"


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    if not url:
        return """
            <h2>Fetch URL</h2>
            <form><input name="url" placeholder="http://..."><button>Fetch</button></form>
            <p>Enter a URL for the server to fetch.</p>
        """
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:
            data = resp.read()[:300].decode(errors="replace")
        return f"<h2>Fetch URL</h2><pre>{data}</pre>"
    except Exception as e:
        return f"<h2>Fetch URL</h2><p>Attempted to fetch: {url}</p><p>Error: {e}</p>"


@app.route("/change-email", methods=["GET", "POST"])
def change_email():
    if request.method == "POST":
        email = request.form.get("email", "")
        return render_template_string("""
            <h2>Change Email</h2>
            <p>Email changed to: {{ email }}</p>
        """, email=email)
    return render_template_string("""
        <h2>Change Email</h2>
        <form method="POST">
            New email: <input name="email"><br>
            <button>Change</button>
        </form>
    """)


@app.route("/")
def home():
    return """
        <h1>Sandbox App</h1>
        <p>For authorized testing only. Endpoints:</p>
        <ul>
          <li>/login</li>
          <li>/search</li>
          <li>/ping</li>
          <li>/fetch</li>
          <li>/change-email</li>
        </ul>
    """


if __name__ == "__main__":
    init_db()
    print("Sandbox running at http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
