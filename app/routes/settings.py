"""
app/routes/settings.py
======================
User account & safe security configuration view.

Never displays SECRET_KEY, ZAP_API_KEY, password hashes, or .env contents.

Developed by Bhimani Hub.
"""

import re

from flask import Blueprint, current_app, flash, redirect, render_template, url_for
from flask_login import current_user, login_required
from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Length, Regexp

from app.config import is_localhost_url
from app.extensions import db
from app.models import User

settings_bp = Blueprint("settings", __name__, url_prefix="/settings")

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


class UpdateEmailForm(FlaskForm):
    email = StringField(
        "Email Address",
        validators=[
            DataRequired(),
            Length(max=120),
            Regexp(_EMAIL_RE, message="Please enter a valid email address."),
        ],
    )
    submit = SubmitField("Update Email")


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField("Current Password", validators=[DataRequired()])
    new_password = PasswordField(
        "New Password",
        validators=[DataRequired(), Length(min=8, message="Minimum 8 characters required.")],
    )
    confirm_password = PasswordField("Confirm New Password", validators=[DataRequired()])
    submit = SubmitField("Change Password")


@settings_bp.route("/", methods=["GET", "POST"])
@login_required
def index():
    email_form = UpdateEmailForm(prefix="email", email=current_user.email)
    pw_form = ChangePasswordForm(prefix="pw")

    if email_form.submit.data and email_form.validate_on_submit():
        new_email = email_form.email.data.strip().lower()
        existing = User.query.filter_by(email=new_email).first()
        if existing and existing.id != current_user.id:
            flash("That email address is already in use.", "danger")
        else:
            current_user.email = new_email
            db.session.commit()
            flash("Email address updated.", "success")
            return redirect(url_for("settings.index"))

    if pw_form.submit.data and pw_form.validate_on_submit():
        if not current_user.check_password(pw_form.current_password.data):
            flash("Current password is incorrect.", "danger")
        elif pw_form.new_password.data != pw_form.confirm_password.data:
            flash("New password and confirmation do not match.", "danger")
        else:
            current_user.set_password(pw_form.new_password.data)
            db.session.commit()
            flash("Password updated successfully.", "success")
            return redirect(url_for("settings.index"))

    zap_url = current_app.config.get("ZAP_BASE_URL", "http://localhost:8080")
    security_info = {
        "csrf_enabled": bool(current_app.config.get("WTF_CSRF_ENABLED")),
        "session_httponly": bool(current_app.config.get("SESSION_COOKIE_HTTPONLY")),
        "session_samesite": current_app.config.get("SESSION_COOKIE_SAMESITE", "Lax"),
        "session_secure": bool(current_app.config.get("SESSION_COOKIE_SECURE")),
        "active_scan_enabled": bool(current_app.config.get("ENABLE_ACTIVE_SCAN", False)),
        "zap_localhost_only": is_localhost_url(zap_url),
        "zap_api_key_configured": bool(current_app.config.get("ZAP_API_KEY")),
        "zap_base_url": zap_url if is_localhost_url(zap_url) else "(Blocked non-localhost URL)",
    }

    return render_template(
        "settings/index.html",
        email_form=email_form,
        pw_form=pw_form,
        security_info=security_info,
    )
