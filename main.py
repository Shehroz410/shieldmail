"""
ShieldMail AI - Firebase Functions Entrypoint (Python 2nd Gen)
Bridges the Flask WSGI application with Google Cloud Functions & Firebase Hosting.
"""
import sys
from pathlib import Path

# Add project root to sys.path
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

try:
    from firebase_functions import https_fn
    from werkzeug.wrappers import Response
    from app import app as flask_app

    @https_fn.on_request(region="us-central1", max_instances=10, memory=512)
    def server(req: https_fn.Request) -> https_fn.Response:
        """Handles all incoming HTTP requests via Firebase Hosting rewrite."""
        return Response.from_app(flask_app, req.environ)

except ImportError:
    # Standard WSGI fallback (e.g. Gunicorn / Cloud Run / Local development)
    from app import app as server

if __name__ == "__main__":
    from app import app
    app.run(host="0.0.0.0", port=5000, debug=True)
