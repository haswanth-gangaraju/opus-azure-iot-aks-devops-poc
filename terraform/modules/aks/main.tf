terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.90"
    }
  }
}

variable "cluster_name"       { type = string }
variable "resource_group_name" { type = string }
variable "location"            { type = string   default = "uksouth" }
variable "kubernetes_version"  { type = string   default = "1.29" }
variable "node_count_min"      { type = number   default = 2 }
variable "node_count_max"      { type = number   default = 8 }
variable "vm_size"             { type = string   default = "Standard_D4s_v3" }
variable "network_policy"      { type = string   default = "calico" }

resource "azurerm_kubernetes_cluster" "main" {
  name                = var.cluster_name
  location            = var.location
  resource_group_name = var.resource_group_name
  dns_prefix          = var.cluster_name
  kubernetes_version  = var.kubernetes_version

  default_node_pool {
    name                = "system"
    vm_size             = var.vm_size
    enable_auto_scaling = true
    min_count           = var.node_count_min
    max_count           = var.node_count_max
    os_disk_size_gb     = 128

    upgrade_settings {
      max_surge = "33%"
    }
  }

  identity {
    type = "SystemAssigned"
  }

  network_profile {
    network_plugin    = "azure"
    network_policy    = var.network_policy
    load_balancer_sku = "standard"
  }

  key_vault_secrets_provider {
    secret_rotation_enabled  = true
    secret_rotation_interval = "2m"
  }

  oms_agent {
    log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id
  }

  azure_policy_enabled             = true
  http_application_routing_enabled = false

  tags = {
    environment = "production"
    managed_by  = "terraform"
  }
}

resource "azurerm_log_analytics_workspace" "main" {
  name                = "${var.cluster_name}-law"
  location            = var.location
  resource_group_name = var.resource_group_name
  sku                 = "PerGB2018"
  retention_in_days   = 30
}

output "cluster_id"       { value = azurerm_kubernetes_cluster.main.id }
output "kube_config"      { value = azurerm_kubernetes_cluster.main.kube_config_raw  sensitive = true }
output "principal_id"     { value = azurerm_kubernetes_cluster.main.identity[0].principal_id }
