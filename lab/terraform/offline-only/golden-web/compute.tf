resource "aws_instance" "web" {
  count                       = 2
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.web.id]
  iam_instance_profile        = aws_iam_instance_profile.web.name
  user_data                   = local.user_data

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = count.index == 0 ? var.http_tokens : "required"
  }

  root_block_device {
    encrypted   = count.index == 1
    volume_size = 8
    volume_type = "gp3"
  }

  tags = { Name = "web-${count.index + 1}", owner = "web-team" }
}

resource "aws_ebs_volume" "data" {
  availability_zone = "eu-central-1a"
  size              = 20
  encrypted         = true
  tags              = { owner = "web-team" }
}

resource "aws_lambda_function" "thumbnailer" {
  function_name = "thumbnailer"
  runtime       = "python3.12"
  handler       = "app.handler"
  role          = aws_iam_role.web.arn
  filename      = "thumbnailer.zip"
}
