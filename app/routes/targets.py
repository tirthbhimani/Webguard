"""
app/routes/targets.py
=====================
Target management routes: list, add, view, edit, safe delete.

Historical scan preservation:
  Targets with existing scans are NOT deleted so assessment history is preserved.

Developed by Bhimani Hub.
"""

from flask import Blueprint, flash, redirect, render_template, url_for
from flask_login import current_user, login_required
from flask_wtf import FlaskForm
from wtforms import BooleanField, StringField, SubmitField, TextAreaField
from wtforms.validators import URL, DataRequired, Length, Optional

from app.extensions import db
from app.models import Target

targets_bp = Blueprint("targets", __name__, url_prefix="/targets")


class TargetForm(FlaskForm):
    name = StringField(
        "Target Name",
        validators=[DataRequired(), Length(max=128)],
        description="A friendly name, e.g. 'OWASP Juice Shop Local'",
    )
    url = StringField(
        "Target URL",
        validators=[
            DataRequired(),
            URL(
                require_tld=False,
                message="Please enter a valid URL (e.g. http://localhost:3000).",
            ),
            Length(max=512),
        ],
        description="The base URL to assess, e.g. http://localhost:3000",
    )
    description = TextAreaField(
        "Description / Notes",
        validators=[Optional(), Length(max=1024)],
    )
    authorization_note = StringField(
        "Authorization Basis",
        validators=[Optional(), Length(max=256)],
        description="e.g. 'Local lab environment' or 'Written permission from owner'",
    )
    authorized = BooleanField(
        "I confirm that I am the owner of, or have explicit written "
        "authorization to perform security testing on, this target.",
    )
    submit = SubmitField("Save Target")


@targets_bp.route("/")
@login_required
def list_targets():
    targets = Target.query.filter_by(user_id=current_user.id).order_by(
        Target.created_at.desc()
    ).all()
    return render_template("targets/list.html", targets=targets)


@targets_bp.route("/add", methods=["GET", "POST"])
@login_required
def add_target():
    form = TargetForm()
    if form.validate_on_submit():
        if not form.authorized.data:
            flash("You must confirm authorization before adding a target.", "danger")
            return render_template("targets/add.html", form=form, editing=False)

        target = Target(
            name=form.name.data.strip(),
            url=form.url.data.strip().rstrip("/"),
            description=(form.description.data or "").strip(),
            authorization_note=(form.authorization_note.data or "").strip(),
            authorized=True,
            user_id=current_user.id,
        )
        db.session.add(target)
        db.session.commit()
        flash(f"Target '{target.name}' added successfully.", "success")
        return redirect(url_for("targets.list_targets"))

    return render_template("targets/add.html", form=form, editing=False)


@targets_bp.route("/<int:target_id>")
@login_required
def view_target(target_id: int):
    target = Target.query.filter_by(
        id=target_id, user_id=current_user.id
    ).first_or_404()
    scans = target.scans.order_by(db.text("created_at DESC")).all()
    return render_template("targets/view.html", target=target, scans=scans)


@targets_bp.route("/<int:target_id>/edit", methods=["GET", "POST"])
@login_required
def edit_target(target_id: int):
    target = Target.query.filter_by(
        id=target_id, user_id=current_user.id
    ).first_or_404()
    form = TargetForm(obj=target)
    if form.validate_on_submit():
        if not form.authorized.data:
            flash("Authorization confirmation is required.", "danger")
            return render_template("targets/add.html", form=form, editing=True, target=target)
        target.name = form.name.data.strip()
        target.url = form.url.data.strip().rstrip("/")
        target.description = (form.description.data or "").strip()
        target.authorization_note = (form.authorization_note.data or "").strip()
        target.authorized = True
        db.session.commit()
        flash(f"Target '{target.name}' updated.", "success")
        return redirect(url_for("targets.view_target", target_id=target.id))

    return render_template("targets/add.html", form=form, editing=True, target=target)


@targets_bp.route("/<int:target_id>/delete", methods=["POST"])
@login_required
def delete_target(target_id: int):
    target = Target.query.filter_by(
        id=target_id, user_id=current_user.id
    ).first_or_404()

    scan_count = target.scans.count()
    if scan_count > 0:
        flash(
            f"Cannot delete '{target.name}' because it has {scan_count} historical scan(s). "
            "Historical scan records are preserved for audit traceability.",
            "warning",
        )
        return redirect(url_for("targets.list_targets"))

    name = target.name
    db.session.delete(target)
    db.session.commit()
    flash(f"Target '{name}' deleted.", "info")
    return redirect(url_for("targets.list_targets"))
