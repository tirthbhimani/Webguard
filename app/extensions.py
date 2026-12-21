"""
app/extensions.py
=================
Flask extension instances created here (not yet bound to an app).

BEGINNER NOTE:
  Flask extensions (db, login_manager) need to be initialised with
  "db = SQLAlchemy()" BEFORE any model file imports them.
  But the Flask app object is created in __init__.py, which also
  imports models.

  If we put "db = SQLAlchemy(app)" in __init__.py, models.py would
  need to import __init__.py, and __init__.py imports models.py —
  that's a circular import, and Python can't resolve it.

  The standard solution is this file:
    1. Create the extension objects here (no app attached yet).
    2. Import them in models.py and routes.
    3. In __init__.py, call db.init_app(app) to bind them to the app.

Developed by Bhimani Hub.
"""

from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect

# SQLAlchemy database object – used by all models
db = SQLAlchemy()

# Flask-Login manager – handles user sessions
login_manager = LoginManager()

# Configure login_manager defaults
login_manager.login_view = "auth.login"          # redirect here if not logged in
login_manager.login_message = "Please log in to access this page."
login_manager.login_message_category = "warning"

# Flask-WTF CSRF protection object
csrf = CSRFProtect()
