"""Flask-WTF forms. Every browser form is CSRF-protected."""
from flask_wtf import FlaskForm
from wtforms import BooleanField, SelectField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length, Optional


class ProjectForm(FlaskForm):
    name = StringField("Project name", validators=[DataRequired(), Length(max=100)])
    root_path = StringField("Full project folder path", validators=[DataRequired(), Length(max=500)])
    submit = SubmitField("Add project")


class ScanForm(FlaskForm):
    allow_network = BooleanField("Allow opt-in network checks (dependency scan)")
    submit = SubmitField("Start security scan")


class FindingStatusForm(FlaskForm):
    status = SelectField(
        "Status",
        choices=[
            ("open", "Open"),
            ("in_progress", "In progress"),
            ("resolved", "Resolved"),
            ("accepted_risk", "Accepted risk"),
        ],
    )
    note = TextAreaField("Remediation note", validators=[Optional(), Length(max=2000)])
    submit = SubmitField("Save status")
