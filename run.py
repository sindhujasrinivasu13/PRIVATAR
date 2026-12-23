"""Entry point for running the Privatar web application locally.

Run:
    python run.py

Then open:
    http://127.0.0.1:5000
"""

import os

from app.web import create_app

app = create_app()

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    host = os.getenv("HOST", "127.0.0.1")
    debug = os.getenv("FLASK_ENV", "production").lower() == "development"
    print(f"Starting PRIVATAR at http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)
