resource "aws_s3_bucket_public_access_block" "bad" {
  bucket                  = "tf-exposed-bucket"
  block_public_acls       = false
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = true
}

resource "aws_instance" "web" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens                 = "optional"
    http_put_response_hop_limit = 2
  }
}

resource "azurerm_storage_account" "bad" {
  name                     = "tfbadstore"
  https_traffic_only_enabled = false
  allow_nested_items_to_be_public = true
  min_tls_version          = "TLS1_0"
}

resource "google_container_cluster" "primary" {
  name = "tf-gke"

  workload_identity_config {
    workload_pool = ""
  }

  node_config {
    workload_metadata_config {
      mode = "GCE_METADATA"
    }
  }
}

resource "google_compute_instance" "vm" {
  name = "tf-gce"
  metadata = {
    disable-legacy-endpoints = "false"
  }
}
