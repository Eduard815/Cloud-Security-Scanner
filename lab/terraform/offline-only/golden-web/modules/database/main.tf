variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_security_group" "db" {
  name        = "db"
  description = "db"
}

resource "aws_db_instance" "orders" {
  identifier              = "orders-db"
  engine                  = "postgres"
  instance_class          = "db.t4g.micro"
  allocated_storage       = 20
  username                = "lab"
  password                = var.db_password
  publicly_accessible     = false
  storage_encrypted       = true
  backup_retention_period = 1
  deletion_protection     = false
  vpc_security_group_ids  = [aws_security_group.db.id]
  tags = {
    owner                 = "data-team"
    "cspm:classification" = "sensitive"
    "cspm:criticality"    = "critical"
    "cspm:visibility"     = "private"
  }
}
