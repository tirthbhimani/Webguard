"""
run.py
======
Application entry point.

BEGINNER NOTE:
  This is the ONLY file you need to run to start the web server.
  Just type: python run.py

  What it does:
    1. Imports the application factory from app/__init__.py.
    2. Creates the Flask app object.
    3. Starts the built-in Flask development server.

  The development server:
    - Listens on http://127.0.0.1:5000 by default.
    - Automatically reloads when you save a Python file (debug mode).
    - Should NEVER be used to serve a public internet application.

Developed by Bhimani Hub.
"""

from app import create_app

# Create the application using the factory function.
# The environment (development/production) is read from the FLASK_ENV
# variable in your .env file.
app = create_app()

if __name__ == "__main__":
    # host="0.0.0.0" makes the server accessible from other devices on
    # the same network.  For a purely local tool, you can use "127.0.0.1".
    app.run(host="127.0.0.1", port=5000)
