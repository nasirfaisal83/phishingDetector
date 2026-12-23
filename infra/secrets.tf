# An empty container for the runtime database password. Terraform never writes a value, so the
# password never enters state. scripts/db_init.py generates it once (operator identity) and reuses it.

resource "aws_secretsmanager_secret" "app_db" {
  name                    = "${local.name}/db/app-runtime"
  description             = "Runtime login for the phishing_app PostgreSQL role (value set by scripts/db_init.py)"
  recovery_window_in_days = var.secret_recovery_window_days
}
