resource "terraform_data" "demo_server" {
  input = {
    name        = "demo-server"
    environment = "development"
  }
}
