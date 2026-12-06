"""Flask-WTF forms. Every browser form is CSRF-protected."""
from flask_wtf import FlaskForm
from wtforms import (
    BooleanField, HiddenField, IntegerField, PasswordField, SelectField,
    StringField, SubmitField, TextAreaField,
)
from wtforms.validators import DataRequired, EqualTo, Length, NumberRange, Optional


class WindowsLoginForm(FlaskForm):
    username = StringField(
        "Username", validators=[DataRequired(), Length(max=200)]
    )
    password = PasswordField(
        "Password", validators=[DataRequired(), Length(max=500)]
    )
    submit = SubmitField("Sign in")


class LocalSetupForm(FlaskForm):
    username = StringField(
        "CyberShield username", validators=[DataRequired(), Length(max=200)]
    )
    new_password = PasswordField(
        "New local password",
        validators=[DataRequired(), Length(min=12, max=500)],
    )
    confirm_password = PasswordField(
        "Confirm password",
        validators=[
            DataRequired(),
            EqualTo("new_password", message="The passwords do not match."),
        ],
    )
    submit = SubmitField("Create local password")


class LogoutForm(FlaskForm):
    submit = SubmitField("Sign out")


class ProjectForm(FlaskForm):
    name = StringField("Project name", validators=[DataRequired(), Length(max=100)])
    root_path = StringField("Full project folder path", validators=[DataRequired(), Length(max=500)])
    submit = SubmitField("Add project")


class ScanForm(FlaskForm):
    allow_network = BooleanField("Allow opt-in network checks (dependency scan)")
    submit = SubmitField("Start security scan")


class BreakerSettingsForm(FlaskForm):
    enabled = BooleanField("Shield Breaker master switch")
    mode = SelectField(
        "Mode",
        choices=[
            ("detect", "Detect only — log suspicious requests"),
            ("block", "Block — enforce rate limits and the breaker"),
        ],
    )
    ip_limit_requests = IntegerField("Requests per IP / window", validators=[NumberRange(min=1)])
    ip_limit_window_s = IntegerField("IP window (seconds)", validators=[NumberRange(min=1)])
    ip_block_s = IntegerField("IP block duration (seconds)", validators=[NumberRange(min=1)])
    site_max_rps = IntegerField("Site max requests/second", validators=[NumberRange(min=1)])
    site_max_connections = IntegerField("Max simultaneous connections", validators=[NumberRange(min=1)])
    site_max_latency_ms = IntegerField("Max backend latency (ms)", validators=[NumberRange(min=1)])
    sustain_s = IntegerField("Sustained window (seconds)", validators=[NumberRange(min=1)])
    cooldown_initial_s = IntegerField("Initial cooldown (seconds)", validators=[NumberRange(min=1)])
    cooldown_max_s = IntegerField("Maximum cooldown (seconds)", validators=[NumberRange(min=1)])
    allowlist = TextAreaField("Allowlist — one IP or CIDR per line", validators=[Optional()])
    submit = SubmitField("Save Guard settings")

    def validate(self, extra_validators=None):
        if not super().validate(extra_validators):
            return False
        initial = self.cooldown_initial_s.data
        maximum = self.cooldown_max_s.data
        if initial is not None and maximum is not None and maximum < initial:
            self.cooldown_max_s.errors.append(
                "Maximum cooldown must be at least the initial cooldown."
            )
            return False
        return True


class BreakerActionForm(FlaskForm):
    trip = SubmitField("Manual trip (close the site)")
    reset = SubmitField("Manual reset (reopen the site)")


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
